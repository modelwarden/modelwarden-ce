//! Native Ollama transport, normalized into Chat frames before safety processing.
use serde_json::{Map, Value};

mod ndjson;
pub use ndjson::NdjsonDecoder;
pub(crate) mod client_stream;
mod transport;
#[cfg(test)]
pub(crate) use transport::response_format;
pub(crate) use transport::{forward, is_native, native_endpoint, prepare_native_request};

#[cfg(test)]
mod tests;

/// Fixed diagnostics: upstream data and request fields may contain credentials
/// or private verification tokens and must never enter Display/Debug output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecError {
    InvalidRequest,
    UnsupportedParameter,
    InvalidMessage,
    InvalidImage,
    InvalidToolArguments,
    ConflictingOption,
    InvalidLimit,
    FrameTooLarge,
    ClientIncompleteEventTooLarge,
    ClientSnapshotTooLarge,
    ClientOutputItemLimit,
    MalformedFrame,
    InvalidResponse,
    UpstreamError,
    MissingTerminal,
    StreamFailed,
    FirstFrameTimeout,
    ReadFailed,
}

impl std::fmt::Display for CodecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidRequest => "invalid native Ollama request",
            Self::UnsupportedParameter => {
                "request control is not supported by the native Ollama adapter"
            }
            Self::InvalidMessage => "invalid native Ollama message",
            Self::InvalidImage => "native Ollama images require valid base64 image data",
            Self::InvalidToolArguments => "native Ollama tool arguments must be valid JSON objects",
            Self::ConflictingOption => "conflicting native Ollama request controls",
            Self::InvalidLimit => "native Ollama frame limit must be positive",
            Self::FrameTooLarge => "native Ollama response frame exceeds its byte limit",
            Self::ClientIncompleteEventTooLarge => {
                "native Ollama client stream incomplete SSE event exceeds its byte limit"
            }
            Self::ClientSnapshotTooLarge => {
                "native Ollama client response snapshot exceeds its byte limit"
            }
            Self::ClientOutputItemLimit => {
                "native Ollama client response exceeds its output item limit"
            }
            Self::MalformedFrame => "native Ollama response contains malformed JSON",
            Self::InvalidResponse => "invalid native Ollama response frame",
            Self::UpstreamError => "native Ollama upstream reported an error",
            Self::MissingTerminal => "native Ollama stream ended before a terminal frame",
            Self::StreamFailed => "native Ollama decoder has already failed",
            Self::FirstFrameTimeout => "native Ollama first response frame timed out",
            Self::ReadFailed => "native Ollama response read failed",
        })
    }
}

impl std::error::Error for CodecError {}

/// Convert Chat messages and generation controls to the native /api/chat
/// schema. Absent stream means false for a Chat caller, unlike Ollama's native
/// default. Unsupported constraints fail explicitly before any upstream call.
pub fn from_chat_request(body: &Value) -> Result<Value, CodecError> {
    let source = body.as_object().ok_or(CodecError::InvalidRequest)?;
    let model = source
        .get("model")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(CodecError::InvalidRequest)?;
    let messages = source
        .get("messages")
        .and_then(Value::as_array)
        .filter(|m| !m.is_empty())
        .ok_or(CodecError::InvalidRequest)?;
    let stream = match source.get("stream") {
        None => false,
        Some(Value::Bool(stream)) => *stream,
        _ => return Err(CodecError::InvalidRequest),
    };
    for key in source.keys() {
        if !matches!(
            key.as_str(),
            "model"
                | "messages"
                | "stream"
                | "tools"
                | "tool_choice"
                | "parallel_tool_calls"
                | "n"
                | "temperature"
                | "top_p"
                | "top_k"
                | "seed"
                | "stop"
                | "max_tokens"
                | "max_completion_tokens"
                | "presence_penalty"
                | "frequency_penalty"
                | "response_format"
                | "reasoning_effort"
                | "options"
                | "think"
                | "format"
                | "keep_alive"
                | "logprobs"
                | "top_logprobs"
                | "truncate"
                | "shift"
                | "stream_options"
        ) {
            return Err(CodecError::UnsupportedParameter);
        }
    }
    if source.get("n").is_some_and(|v| v.as_u64() != Some(1))
        || source.get("parallel_tool_calls").is_some_and(|v| v != true)
    {
        return Err(CodecError::UnsupportedParameter);
    }
    if let Some(options) = source.get("stream_options") {
        let options = options.as_object().ok_or(CodecError::InvalidRequest)?;
        if options
            .iter()
            .any(|(k, v)| k != "include_usage" || !v.is_boolean())
        {
            return Err(CodecError::UnsupportedParameter);
        }
    }
    let mut target = Map::new();
    target.insert("model".into(), model.into());
    target.insert(
        "messages".into(),
        Value::Array(messages.iter().map(message).collect::<Result<_, _>>()?),
    );
    target.insert("stream".into(), stream.into());
    for key in [
        "think",
        "format",
        "keep_alive",
        "logprobs",
        "top_logprobs",
        "truncate",
        "shift",
    ] {
        if let Some(value) = source.get(key) {
            let valid = match key {
                "think" => {
                    value.is_boolean()
                        || matches!(value.as_str(), Some("low" | "medium" | "high" | "max"))
                }
                "format" => value == "json" || value.is_object(),
                "keep_alive" => value.is_string() || value.as_i64().is_some(),
                "logprobs" | "truncate" | "shift" => value.is_boolean(),
                "top_logprobs" => value.as_u64().is_some(),
                _ => false,
            };
            if !valid {
                return Err(CodecError::InvalidRequest);
            }
            target.insert(key.into(), value.clone());
        }
    }
    match source.get("tool_choice") {
        None => {}
        Some(Value::String(choice)) if choice == "auto" || choice == "none" => {}
        _ => return Err(CodecError::UnsupportedParameter),
    }
    if let Some(tools) = source.get("tools") {
        let tools = tools.as_array().ok_or(CodecError::InvalidRequest)?;
        for tool in tools {
            if tool["type"] != "function"
                || !tool["function"]["name"].is_string()
                || !tool["function"]["parameters"].is_object()
            {
                return Err(CodecError::InvalidRequest);
            }
            if tool["function"]["strict"] == true {
                return Err(CodecError::UnsupportedParameter);
            }
        }
        if source.get("tool_choice").is_none_or(|v| v != "none") {
            target.insert("tools".into(), Value::Array(tools.clone()));
        }
    }
    let mut options = match source.get("options") {
        None => Map::new(),
        Some(Value::Object(options)) => options.clone(),
        _ => return Err(CodecError::InvalidRequest),
    };
    for (input, output) in [
        ("temperature", "temperature"),
        ("top_p", "top_p"),
        ("top_k", "top_k"),
        ("seed", "seed"),
        ("presence_penalty", "presence_penalty"),
        ("frequency_penalty", "frequency_penalty"),
        ("max_tokens", "num_predict"),
        ("max_completion_tokens", "num_predict"),
    ] {
        if let Some(value) = source.get(input) {
            if !value.is_number()
                || (output == "num_predict" && value.as_u64().is_none_or(|n| n == 0))
            {
                return Err(CodecError::InvalidRequest);
            }
            insert_matching(&mut options, output, value.clone())?;
        }
    }
    if let Some(stop) = source.get("stop") {
        let stop = if stop.is_string() {
            Value::Array(vec![stop.clone()])
        } else {
            let array = stop
                .as_array()
                .filter(|a| a.iter().all(Value::is_string))
                .ok_or(CodecError::InvalidRequest)?;
            Value::Array(array.clone())
        };
        insert_matching(&mut options, "stop", stop)?;
    }
    if !options.is_empty() {
        target.insert("options".into(), Value::Object(options));
    }
    if let Some(format) = source.get("response_format") {
        let format = match format["type"].as_str() {
            Some("json_object") => Value::String("json".into()),
            Some("json_schema") if format["json_schema"]["schema"].is_object() => {
                // Ollama's `format` takes the schema alone and carries no
                // strictness switch, so `strict: true` is refused instead of
                // being answered unenforced (defence in depth: Phase A refuses
                // it before dispatch). Absent/false keeps today's mapping.
                if format["json_schema"]["strict"] == Value::Bool(true) {
                    return Err(CodecError::UnsupportedParameter);
                }
                format["json_schema"]["schema"].clone()
            }
            Some("text") => Value::Null,
            _ => return Err(CodecError::UnsupportedParameter),
        };
        if format.is_null() {
            if target.contains_key("format") {
                return Err(CodecError::ConflictingOption);
            }
        } else {
            insert_matching(&mut target, "format", format)?;
        }
    }
    if let Some(effort) = source.get("reasoning_effort") {
        let think = match effort.as_str() {
            Some("none") => Value::Bool(false),
            Some("low" | "medium" | "high" | "max") => effort.clone(),
            _ => return Err(CodecError::UnsupportedParameter),
        };
        insert_matching(&mut target, "think", think)?;
    }
    Ok(Value::Object(target))
}

fn insert_matching(
    map: &mut Map<String, Value>,
    key: &str,
    value: Value,
) -> Result<(), CodecError> {
    if map.get(key).is_some_and(|previous| previous != &value) {
        return Err(CodecError::ConflictingOption);
    }
    map.insert(key.into(), value);
    Ok(())
}

fn message(value: &Value) -> Result<Value, CodecError> {
    let source = value.as_object().ok_or(CodecError::InvalidMessage)?;
    if source.keys().any(|key| {
        !matches!(
            key.as_str(),
            "role" | "content" | "tool_calls" | "tool_call_id" | "name" | "reasoning_content"
        )
    }) {
        return Err(CodecError::UnsupportedParameter);
    }
    let role = match source.get("role").and_then(Value::as_str) {
        Some("developer") => "system",
        Some(role @ ("system" | "user" | "assistant" | "tool")) => role,
        _ => return Err(CodecError::InvalidMessage),
    };
    if role != "tool" && source.contains_key("name") {
        return Err(CodecError::UnsupportedParameter);
    }
    let mut text = String::new();
    let mut images = Vec::new();
    match source.get("content") {
        Some(Value::String(content)) => text.push_str(content),
        Some(Value::Array(blocks)) => {
            for block in blocks {
                match block["type"].as_str() {
                    Some("text") => {
                        if block
                            .as_object()
                            .is_some_and(|map| map.keys().any(|key| key != "type" && key != "text"))
                        {
                            return Err(CodecError::UnsupportedParameter);
                        }
                        text.push_str(block["text"].as_str().ok_or(CodecError::InvalidMessage)?);
                    }
                    Some("image_url") => {
                        let image = block["image_url"]
                            .as_object()
                            .ok_or(CodecError::InvalidImage)?;
                        if image.keys().any(|key| key != "url" && key != "detail")
                            || image.get("detail").is_some_and(|value| value != "auto")
                            || block.as_object().is_some_and(|map| {
                                map.keys().any(|key| key != "type" && key != "image_url")
                            })
                        {
                            return Err(CodecError::UnsupportedParameter);
                        }
                        images.push(image_data(
                            image
                                .get("url")
                                .and_then(Value::as_str)
                                .ok_or(CodecError::InvalidImage)?,
                        )?);
                    }
                    _ => return Err(CodecError::UnsupportedParameter),
                }
            }
        }
        None | Some(Value::Null)
            if role == "assistant" && source.get("tool_calls").is_some_and(Value::is_array) => {}
        _ => return Err(CodecError::InvalidMessage),
    }
    let mut result = serde_json::json!({"role":role,"content":text});
    if !images.is_empty() {
        result["images"] = Value::Array(images);
    }
    if let Some(calls) = source.get("tool_calls") {
        let calls = calls.as_array().ok_or(CodecError::InvalidMessage)?;
        let mut converted = Vec::new();
        for call in calls {
            if call["type"] != "function" || !call["function"]["name"].is_string() {
                return Err(CodecError::InvalidMessage);
            }
            let arguments = match &call["function"]["arguments"] {
                Value::String(encoded) => serde_json::from_str::<Value>(encoded)
                    .map_err(|_| CodecError::InvalidToolArguments)?,
                value => value.clone(),
            };
            if !arguments.is_object() {
                return Err(CodecError::InvalidToolArguments);
            }
            let mut native = serde_json::json!({"function":{"name":call["function"]["name"],"arguments":arguments}});
            if let Some(id) = call.get("id") {
                if !id.is_string() {
                    return Err(CodecError::InvalidMessage);
                }
                native["id"] = id.clone();
            }
            converted.push(native);
        }
        result["tool_calls"] = Value::Array(converted);
    }
    for (key, target) in [
        ("tool_call_id", "tool_call_id"),
        ("name", "tool_name"),
        ("reasoning_content", "thinking"),
    ] {
        if let Some(value) = source.get(key) {
            if !value.is_string() {
                return Err(CodecError::InvalidMessage);
            }
            result[target] = value.clone();
        }
    }
    Ok(result)
}

fn image_data(url: &str) -> Result<Value, CodecError> {
    use base64::Engine;
    let data = url
        .strip_prefix("data:image/")
        .ok_or(CodecError::InvalidImage)?;
    let (kind, data) = data
        .split_once(";base64,")
        .ok_or(CodecError::InvalidImage)?;
    if kind.is_empty()
        || !kind
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
        || data.is_empty()
        || base64::engine::general_purpose::STANDARD
            .decode(data)
            .is_err()
    {
        return Err(CodecError::InvalidImage);
    }
    Ok(Value::String(data.into()))
}
