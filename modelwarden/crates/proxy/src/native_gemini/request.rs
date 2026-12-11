use super::CodecError;
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};

/// Convert an admitted Chat request, including its injected system instruction.
/// Reject controls without a defined mapping instead of silently losing them.
pub(crate) fn from_chat_request(body: &Value) -> Result<Value, CodecError> {
    let source = body.as_object().ok_or(CodecError::InvalidRequest)?;
    let messages = source
        .get("messages")
        .and_then(Value::as_array)
        .filter(|m| !m.is_empty())
        .ok_or(CodecError::InvalidRequest)?;
    if source
        .get("model")
        .and_then(Value::as_str)
        .is_none_or(str::is_empty)
        || source.get("stream").is_some_and(|v| !v.is_boolean())
    {
        return Err(CodecError::InvalidRequest);
    }
    for key in source.keys() {
        if !matches!(
            key.as_str(),
            "model"
                | "messages"
                | "stream"
                | "stream_options"
                | "tools"
                | "tool_choice"
                | "parallel_tool_calls"
                | "n"
                | "temperature"
                | "top_p"
                | "top_k"
                | "max_tokens"
                | "max_completion_tokens"
                | "stop"
                | "seed"
                | "presence_penalty"
                | "frequency_penalty"
                | "response_format"
                | "generationConfig"
                | "safetySettings"
                | "cachedContent"
        ) {
            return Err(CodecError::UnsupportedParameter);
        }
    }
    if source.get("n").is_some_and(|n| n.as_u64() != Some(1))
        || source.get("parallel_tool_calls").is_some_and(|v| v != true)
    {
        return Err(CodecError::UnsupportedParameter);
    }
    if let Some(options) = source.get("stream_options") {
        let options = options.as_object().ok_or(CodecError::InvalidRequest)?;
        if options
            .iter()
            .any(|(key, value)| key != "include_usage" || !value.is_boolean())
        {
            return Err(CodecError::UnsupportedParameter);
        }
    }
    let mut contents = Vec::new();
    let mut system = Vec::new();
    let mut calls = HashMap::<String, String>::new();
    let mut resolved = HashSet::new();
    for message in messages {
        let role = message["role"].as_str().ok_or(CodecError::InvalidMessage)?;
        if matches!(role, "system" | "developer") {
            let parts = content_parts(&message["content"])?;
            if parts.iter().any(|p| p.get("text").is_none()) || message.get("tool_calls").is_some()
            {
                return Err(CodecError::InvalidMessage);
            }
            system.extend(parts);
            continue;
        }
        let mut parts = if role == "tool" {
            let id = message["tool_call_id"]
                .as_str()
                .ok_or(CodecError::InvalidToolHistory)?;
            let name = calls.get(id).ok_or(CodecError::InvalidToolHistory)?;
            if !resolved.insert(id.to_owned())
                || message
                    .get("name")
                    .is_some_and(|n| n.as_str() != Some(name))
            {
                return Err(CodecError::InvalidToolHistory);
            }
            let content = message.get("content").ok_or(CodecError::InvalidMessage)?;
            let result = content
                .as_str()
                .and_then(|s| serde_json::from_str::<Value>(s).ok())
                .unwrap_or_else(|| content.clone());
            let response = if result.is_object() {
                result
            } else {
                json!({"result":result})
            };
            vec![json!({"functionResponse":{"id":id,"name":name,"response":response}})]
        } else {
            if !matches!(role, "user" | "assistant") {
                return Err(CodecError::InvalidMessage);
            }
            if message["content"].is_null() {
                Vec::new()
            } else {
                content_parts(&message["content"])?
            }
        };
        if role == "assistant" {
            parts = restore_signed_text(message, parts)?;
        }
        if let Some(tool_calls) = message.get("tool_calls") {
            if role != "assistant" {
                return Err(CodecError::InvalidToolHistory);
            }
            for call in tool_calls
                .as_array()
                .ok_or(CodecError::InvalidToolHistory)?
            {
                let id = call["id"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or(CodecError::InvalidToolHistory)?;
                let name = call["function"]["name"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or(CodecError::InvalidToolHistory)?;
                if call["type"] != "function" || calls.insert(id.into(), name.into()).is_some() {
                    return Err(CodecError::InvalidToolHistory);
                }
                let args = match &call["function"]["arguments"] {
                    Value::String(raw) => serde_json::from_str::<Value>(raw)
                        .map_err(|_| CodecError::InvalidToolHistory)?,
                    value => value.clone(),
                };
                if !args.is_object() {
                    return Err(CodecError::InvalidToolHistory);
                }
                let mut part = json!({"functionCall":{"id":id,"name":name,"args":args}});
                if let Some(signature) = call.pointer("/extra_content/google/thought_signature") {
                    if !signature.is_string() {
                        return Err(CodecError::InvalidToolHistory);
                    }
                    part["thoughtSignature"] = signature.clone();
                }
                parts.push(part);
            }
        }
        if parts.is_empty() {
            return Err(CodecError::InvalidMessage);
        }
        contents.push(json!({"role":if role == "assistant" {"model"} else {"user"},"parts":parts}));
    }
    if contents.is_empty() {
        return Err(CodecError::InvalidRequest);
    }
    let mut output = json!({"contents":contents});
    if !system.is_empty() {
        output["systemInstruction"] = json!({"parts":system});
    }
    let mut generation = match source.get("generationConfig") {
        None => Map::new(),
        Some(Value::Object(value)) => value.clone(),
        _ => return Err(CodecError::InvalidRequest),
    };
    if generation
        .get("candidateCount")
        .is_some_and(|n| n.as_u64() != Some(1))
    {
        return Err(CodecError::UnsupportedParameter);
    }
    for (input, target) in [
        ("temperature", "temperature"),
        ("top_p", "topP"),
        ("top_k", "topK"),
        ("seed", "seed"),
        ("presence_penalty", "presencePenalty"),
        ("frequency_penalty", "frequencyPenalty"),
    ] {
        if let Some(value) = source.get(input) {
            if !value.is_number() {
                return Err(CodecError::InvalidRequest);
            }
            insert_matching(&mut generation, target, value.clone())?;
        }
    }
    // the baseline's rule (Worker/Gemini-Live, 2026-11-01): `max_tokens` and
    // `max_completion_tokens` are the same control under two spellings, so when
    // a client sends both the smaller cap wins instead of refusing with
    // `ConflictingControl`. A request that cannot exceed the tighter cap is
    // what the caller asked for, and OpenAI accepts the body.
    let mut output_cap: Option<(u64, Value)> = None;
    for key in ["max_tokens", "max_completion_tokens"] {
        if let Some(value) = source.get(key) {
            let Some(cap) = value.as_u64().filter(|cap| *cap > 0) else {
                return Err(CodecError::InvalidRequest);
            };
            if output_cap
                .as_ref()
                .is_none_or(|(current, _)| cap < *current)
            {
                output_cap = Some((cap, value.clone()));
            }
        }
    }
    if let Some((_, value)) = output_cap {
        insert_matching(&mut generation, "maxOutputTokens", value)?;
    }
    if let Some(stop) = source.get("stop") {
        let stops = if stop.is_string() {
            vec![stop.clone()]
        } else {
            stop.as_array().ok_or(CodecError::InvalidRequest)?.clone()
        };
        if stops.iter().any(|s| !s.is_string()) {
            return Err(CodecError::InvalidRequest);
        }
        insert_matching(&mut generation, "stopSequences", Value::Array(stops))?;
    }
    if let Some(format) = source.get("response_format") {
        match format["type"].as_str() {
            Some("text") => {
                insert_matching(&mut generation, "responseMimeType", json!("text/plain"))?
            }
            Some("json_object") => insert_matching(
                &mut generation,
                "responseMimeType",
                json!("application/json"),
            )?,
            Some("json_schema") if format["json_schema"]["schema"].is_object() => {
                // `strict: true` is a schema contract Gemini's
                // `responseJsonSchema` cannot keep, so it is refused rather
                // than answered unenforced (defence in depth: Phase A refuses
                // it before dispatch). `strict: false` or an absent flag is
                // the OpenAI default and maps exactly as before; `name` is
                // still dropped.
                if format["json_schema"]["strict"] == json!(true) {
                    return Err(CodecError::UnsupportedParameter);
                }
                insert_matching(
                    &mut generation,
                    "responseMimeType",
                    json!("application/json"),
                )?;
                insert_matching(
                    &mut generation,
                    "responseJsonSchema",
                    format["json_schema"]["schema"].clone(),
                )?;
            }
            _ => return Err(CodecError::UnsupportedParameter),
        }
    }
    if !generation.is_empty() {
        output["generationConfig"] = Value::Object(generation);
    }
    if let Some(tools) = source.get("tools") {
        let mut declarations = Vec::new();
        for tool in tools.as_array().ok_or(CodecError::InvalidRequest)? {
            let function = &tool["function"];
            // Gemini defect 1 (Worker/Gemini-Live, 2026-11-01), amendments 1
            // and 4: `strict` is a schema contract control and Gemini's
            // `parametersJsonSchema` carries no strictness switch, so
            // `strict: true` stays refused rather than silently answered
            // unenforced. `strict: false` is the OpenAI default (a no-op), so
            // it is simply not copied into the declaration.
            //
            // Amendment 4 (review #6837): the flag has to be a real boolean.
            // `"strict": "true"`, `1` or `{}` says nothing Gemini can keep
            // either, so it is refused instead of being silently dropped —
            // only an absent or explicit null `strict` is the default shape.
            if tool["type"] != "function"
                || !function["name"].is_string()
                || !function
                    .get("strict")
                    .is_none_or(|strict| strict.is_null() || strict == &Value::Bool(false))
            {
                return Err(CodecError::UnsupportedParameter);
            }
            let mut declaration = json!({"name":function["name"]});
            // Protocol conversion represents an omitted optional description as null.
            if let Some(description) = function.get("description").filter(|value| !value.is_null())
            {
                if !description.is_string() {
                    return Err(CodecError::InvalidRequest);
                }
                declaration["description"] = description.clone();
            }
            if let Some(parameters) = function.get("parameters") {
                if !parameters.is_object() {
                    return Err(CodecError::InvalidRequest);
                }
                declaration["parametersJsonSchema"] = parameters.clone();
            }
            declarations.push(declaration);
        }
        if !declarations.is_empty() {
            output["tools"] = json!([{"functionDeclarations":declarations}]);
        }
    }
    if let Some(choice) = source.get("tool_choice") {
        output["toolConfig"] = match choice.as_str() {
            Some("auto") => json!({"functionCallingConfig":{"mode":"AUTO"}}),
            Some("none") => json!({"functionCallingConfig":{"mode":"NONE"}}),
            Some("required") => json!({"functionCallingConfig":{"mode":"ANY"}}),
            _ if choice["type"] == "function" && choice["function"]["name"].is_string() => {
                json!({"functionCallingConfig":{"mode":"ANY","allowedFunctionNames":[choice["function"]["name"]]}})
            }
            _ => return Err(CodecError::UnsupportedParameter),
        };
    }
    for key in ["safetySettings", "cachedContent"] {
        if let Some(value) = source.get(key) {
            if (key == "safetySettings" && !value.is_array())
                || (key == "cachedContent" && !value.is_string())
            {
                return Err(CodecError::InvalidRequest);
            }
            output[key] = value.clone();
        }
    }
    Ok(output)
}

fn insert_matching(
    target: &mut Map<String, Value>,
    key: &str,
    value: Value,
) -> Result<(), CodecError> {
    if target.get(key).is_some_and(|existing| existing != &value) {
        return Err(CodecError::ConflictingControl);
    }
    target.insert(key.into(), value);
    Ok(())
}

/// Signed non-tool parts carry exact byte offsets in their own visible or
/// reasoning channel. Never guess which occurrence of repeated text was signed.
fn restore_signed_text(message: &Value, parts: Vec<Value>) -> Result<Vec<Value>, CodecError> {
    let reasoning = match message.get("reasoning_content") {
        None | Some(Value::Null) => "",
        Some(value) => value.as_str().ok_or(CodecError::InvalidMessage)?,
    };
    let Some(signed) = message.pointer("/extra_content/google/signed_text_parts") else {
        let mut parts = parts;
        if !reasoning.is_empty() {
            parts.push(json!({"thought":true,"text":reasoning}));
        }
        return Ok(parts);
    };
    if parts.iter().any(|part| !part["text"].is_string()) {
        return Err(CodecError::InvalidMessage);
    }
    let visible = parts
        .iter()
        .map(|part| part["text"].as_str().unwrap())
        .collect::<String>();
    let signed = signed.as_array().ok_or(CodecError::InvalidMessage)?;
    let mut restored = Vec::new();
    for (thought, text) in [(false, visible.as_str()), (true, reasoning)] {
        let mut cursor = 0usize;
        for item in signed {
            let part = &item["part"];
            let fields = part.as_object().ok_or(CodecError::InvalidMessage)?;
            if fields
                .keys()
                .any(|key| !matches!(key.as_str(), "text" | "thought" | "thoughtSignature"))
                || !part["text"].is_string()
                || !part["thoughtSignature"].is_string()
                || part.get("thought").is_some_and(|v| !v.is_boolean())
            {
                return Err(CodecError::InvalidMessage);
            }
            if (part["thought"] == true) != thought {
                continue;
            }
            let offset = item["offset"]
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .ok_or(CodecError::InvalidMessage)?;
            let content = part["text"].as_str().unwrap();
            let end = offset
                .checked_add(content.len())
                .ok_or(CodecError::InvalidMessage)?;
            if offset < cursor || text.get(offset..end) != Some(content) {
                return Err(CodecError::InvalidMessage);
            }
            if offset > cursor {
                let prefix = text.get(cursor..offset).ok_or(CodecError::InvalidMessage)?;
                let mut part = json!({"text":prefix});
                if thought {
                    part["thought"] = json!(true);
                }
                restored.push(part);
            }
            restored.push(part.clone());
            cursor = end;
        }
        if cursor < text.len() {
            let mut part = json!({"text":&text[cursor..]});
            if thought {
                part["thought"] = json!(true);
            }
            restored.push(part);
        }
    }
    Ok(restored)
}

fn content_parts(content: &Value) -> Result<Vec<Value>, CodecError> {
    if let Some(text) = content.as_str() {
        return Ok(vec![json!({"text":text})]);
    }
    let mut parts = Vec::new();
    for part in content.as_array().ok_or(CodecError::InvalidMessage)? {
        match part["type"].as_str() {
            Some("text") if part["text"].is_string() => parts.push(json!({"text":part["text"]})),
            Some("image_url") => {
                use base64::Engine;
                let url = part["image_url"]["url"]
                    .as_str()
                    .ok_or(CodecError::InvalidMessage)?;
                let (mime, data) = url
                    .strip_prefix("data:")
                    .and_then(|data| data.split_once(";base64,"))
                    .ok_or(CodecError::InvalidMessage)?;
                if !matches!(
                    mime,
                    "image/png" | "image/jpeg" | "image/webp" | "image/heic" | "image/heif"
                ) || base64::engine::general_purpose::STANDARD
                    .decode(data)
                    .is_err()
                    || data.is_empty()
                {
                    return Err(CodecError::InvalidMessage);
                }
                parts.push(json!({"inlineData":{"mimeType":mime,"data":data}}));
            }
            _ => return Err(CodecError::InvalidMessage),
        }
    }
    Ok(parts)
}
