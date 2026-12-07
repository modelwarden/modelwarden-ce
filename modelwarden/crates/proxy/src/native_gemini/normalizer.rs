use super::CodecError;
use serde_json::{Value, json};
use std::collections::HashSet;

pub(crate) struct Normalizer {
    id: String,
    model: String,
    created: i64,
    ids: HashSet<String>,
    next_tool: usize,
    visible_bytes: usize,
    reasoning_bytes: usize,
    pub(super) terminal: bool,
}

impl Normalizer {
    pub(crate) fn new(model: &str) -> Self {
        Self {
            id: format!("chatcmpl-{}", uuid::Uuid::new_v4()),
            model: model.into(),
            created: chrono::Utc::now().timestamp(),
            ids: HashSet::new(),
            next_tool: 0,
            visible_bytes: 0,
            reasoning_bytes: 0,
            terminal: false,
        }
    }

    pub(crate) fn convert(&mut self, frame: Value, stream: bool) -> Result<Value, CodecError> {
        if !frame.is_object() || frame.get("error").is_some() || frame.get("choices").is_some() {
            return Err(CodecError::InvalidResponse);
        }
        let mut message = json!({"role":"assistant"});
        let mut finish = Value::Null;
        if let Some(reason) = frame.pointer("/promptFeedback/blockReason") {
            if !reason.is_string()
                || frame
                    .get("candidates")
                    .is_some_and(|c| c.as_array().is_none_or(|c| !c.is_empty()))
            {
                return Err(CodecError::InvalidResponse);
            }
            finish = json!("content_filter");
            self.terminal = true;
        } else if let Some(candidates) = frame.get("candidates") {
            let candidates = candidates.as_array().ok_or(CodecError::InvalidResponse)?;
            if candidates.len() > 1 || (self.terminal && !candidates.is_empty()) {
                return Err(CodecError::InvalidResponse);
            }
            if let Some(candidate) = candidates.first() {
                if !candidate.is_object()
                    || candidate
                        .get("index")
                        .is_some_and(|i| i.as_u64() != Some(0))
                {
                    return Err(CodecError::InvalidResponse);
                }
                let mut text = String::new();
                let mut reasoning = String::new();
                let mut calls = Vec::new();
                let mut signed_text = Vec::new();
                if let Some(content) = candidate.get("content") {
                    if !content.is_object()
                        || content.get("role").is_some_and(|role| role != "model")
                    {
                        return Err(CodecError::InvalidResponse);
                    }
                    // A terminal candidate may carry an empty content object:
                    // Gemini 3.x answers `{"content":{},"finishReason":"MAX_TOKENS"}`
                    // when thinking used the whole output budget (Worker/Gemini-Live
                    // #4105). That is the same answer as a terminal candidate without
                    // content, a length finish with no visible text, so it must not
                    // read as invalid (which fails over and bills the thinking again).
                    // Parts that are not an array, or no parts on a candidate that
                    // does not finish, stay invalid.
                    let parts: &[Value] = match content.get("parts") {
                        Some(parts) => parts.as_array().ok_or(CodecError::InvalidResponse)?,
                        None if candidate.get("finishReason").is_some() => &[],
                        None => return Err(CodecError::InvalidResponse),
                    };
                    for part in parts {
                        if self.terminal || !part.is_object() {
                            return Err(CodecError::InvalidResponse);
                        }
                        if part.as_object().unwrap().keys().any(|key| {
                            !matches!(
                                key.as_str(),
                                "text" | "thought" | "thoughtSignature" | "functionCall"
                            )
                        }) {
                            return Err(CodecError::InvalidResponse);
                        }
                        if let Some(call) = part.get("functionCall") {
                            if part.get("text").is_some() || part["thought"] == true {
                                return Err(CodecError::InvalidResponse);
                            }
                            if call.as_object().is_none_or(|fields| {
                                fields
                                    .keys()
                                    .any(|key| !matches!(key.as_str(), "id" | "name" | "args"))
                            }) {
                                return Err(CodecError::InvalidResponse);
                            }
                            let name = call["name"]
                                .as_str()
                                .filter(|s| !s.is_empty())
                                .ok_or(CodecError::InvalidResponse)?;
                            if self.next_tool >= 1024 {
                                return Err(CodecError::FrameTooLarge);
                            }
                            let index = self.next_tool;
                            self.next_tool += 1;
                            let id = match call.get("id") {
                                None => format!("gemini:{index}:{name}"),
                                Some(value) => value
                                    .as_str()
                                    .filter(|s| !s.is_empty())
                                    .ok_or(CodecError::InvalidResponse)?
                                    .into(),
                            };
                            if !self.ids.insert(id.clone()) {
                                return Err(CodecError::InvalidResponse);
                            }
                            // Preserve malformed arguments for the existing fail-closed
                            // parser rather than turning invalid data into an empty object.
                            let args = call.get("args").cloned().unwrap_or_else(|| json!({}));
                            let arguments = args
                                .as_str()
                                .map(str::to_owned)
                                .unwrap_or_else(|| args.to_string());
                            let mut tool = json!({"index":index,"id":id,"type":"function","function":{"name":name,"arguments":arguments}});
                            if let Some(signature) = part.get("thoughtSignature") {
                                if !signature.is_string() {
                                    return Err(CodecError::InvalidResponse);
                                }
                                tool["extra_content"] =
                                    json!({"google":{"thought_signature":signature}});
                            }
                            calls.push(tool);
                        } else if let Some(value) = part.get("text") {
                            let value = value.as_str().ok_or(CodecError::InvalidResponse)?;
                            let offset = if part["thought"] == true {
                                reasoning.push_str(value);
                                let offset = self.reasoning_bytes;
                                self.reasoning_bytes = offset
                                    .checked_add(value.len())
                                    .ok_or(CodecError::FrameTooLarge)?;
                                offset
                            } else {
                                text.push_str(value);
                                let offset = self.visible_bytes;
                                self.visible_bytes = offset
                                    .checked_add(value.len())
                                    .ok_or(CodecError::FrameTooLarge)?;
                                offset
                            };
                            if part.get("thoughtSignature").is_some() {
                                if !part["thoughtSignature"].is_string() {
                                    return Err(CodecError::InvalidResponse);
                                }
                                signed_text.push(json!({"offset":offset,"part":part}));
                            }
                        } else {
                            // Unsupported modalities must not disappear from a successful
                            // response. Their native representation needs a real adapter.
                            return Err(CodecError::InvalidResponse);
                        }
                    }
                }
                if !text.is_empty() {
                    message["content"] = json!(text);
                }
                if !reasoning.is_empty() {
                    message["reasoning_content"] = json!(reasoning);
                }
                if !signed_text.is_empty() {
                    message["extra_content"] = json!({"google":{"signed_text_parts":signed_text}});
                }
                if !calls.is_empty() {
                    message["tool_calls"] = Value::Array(calls);
                }
                if let Some(reason) = candidate.get("finishReason") {
                    let reason = reason.as_str().ok_or(CodecError::InvalidResponse)?;
                    let translated = match reason {
                        "STOP" if !self.ids.is_empty() => "tool_calls",
                        "STOP" => "stop",
                        "MAX_TOKENS" => "length",
                        "SAFETY" | "RECITATION" | "BLOCKLIST" | "PROHIBITED_CONTENT" | "SPII"
                        | "IMAGE_SAFETY" => "content_filter",
                        _ => return Err(CodecError::InvalidResponse),
                    };
                    finish = json!(translated);
                    self.terminal = true;
                }
            }
        } else if frame.get("usageMetadata").is_none() {
            return Err(CodecError::InvalidResponse);
        }
        if !stream && !self.terminal {
            return Err(CodecError::MissingTerminal);
        }
        let mut choice = json!({"index":0,"finish_reason":finish});
        choice[if stream { "delta" } else { "message" }] = message;
        let mut output = json!({"id":self.id,"created":self.created,"model":self.model,"object":if stream {"chat.completion.chunk"} else {"chat.completion"},"choices":[choice]});
        if let Some(usage) = frame.get("usageMetadata") {
            let input = usage["promptTokenCount"].as_u64();
            let tool_use_prompt = usage["toolUsePromptTokenCount"].as_u64();
            let output_count = usage["candidatesTokenCount"].as_u64();
            let thoughts = usage["thoughtsTokenCount"].as_u64();
            let mut mapped = serde_json::Map::new();
            if let Some(prompt_base) = input {
                mapped.insert(
                    "prompt_tokens".into(),
                    json!(prompt_base.saturating_add(tool_use_prompt.unwrap_or(0))),
                );
            } else if let Some(tool_prompt) = tool_use_prompt {
                mapped.insert("prompt_tokens".into(), json!(tool_prompt));
            }
            match (output_count, thoughts) {
                (Some(candidates), Some(thought_tokens)) => {
                    mapped.insert(
                        "completion_tokens".into(),
                        json!(candidates.saturating_add(thought_tokens)),
                    );
                }
                (Some(candidates), None) => {
                    mapped.insert("completion_tokens".into(), json!(candidates));
                }
                (None, Some(thought_tokens)) => {
                    mapped.insert("completion_tokens".into(), json!(thought_tokens));
                }
                (None, None) => {}
            }
            if let Some(total) = usage.get("totalTokenCount").and_then(Value::as_u64) {
                mapped.insert("total_tokens".into(), json!(total));
            } else if let (Some(p), Some(c)) = (
                mapped.get("prompt_tokens").and_then(Value::as_u64),
                mapped.get("completion_tokens").and_then(Value::as_u64),
            ) {
                mapped.insert("total_tokens".into(), json!(p.saturating_add(c)));
            }
            // Report only the counters the provider actually supplied.
            if let Some(cached) = usage.get("cachedContentTokenCount") {
                mapped.insert(
                    "prompt_tokens_details".into(),
                    json!({"cached_tokens": cached.clone()}),
                );
            }
            if let Some(thoughts_raw) = usage.get("thoughtsTokenCount") {
                mapped.insert(
                    "completion_tokens_details".into(),
                    json!({"reasoning_tokens": thoughts_raw.clone()}),
                );
            }
            output["usage"] = Value::Object(mapped);
        }
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::Normalizer;
    use serde_json::{Value, json};

    fn convert(frame: Value, stream: bool) -> Value {
        Normalizer::new("gemini-test")
            .convert(frame, stream)
            .unwrap_or_else(|_| panic!("normalizer rejected a valid frame"))
    }

    fn buffered_usage(usage: Value) -> Value {
        json!({
            "candidates": [{
                "index": 0,
                "content": {"role": "model", "parts": [{"text": "hi"}]},
                "finishReason": "STOP"
            }],
            "usageMetadata": usage
        })
    }

    /// Both native framing paths: usage-only streaming frame, buffered terminal frame.
    fn outputs(usage: Value) -> Vec<Value> {
        vec![
            convert(json!({"usageMetadata": usage.clone()}), true),
            convert(buffered_usage(usage), false),
        ]
    }

    fn cached(usage: &Value) -> Option<&Value> {
        usage.pointer("/prompt_tokens_details/cached_tokens")
    }

    #[test]
    fn absent_cache_counter_stays_absent() {
        let native =
            json!({"promptTokenCount": 10, "candidatesTokenCount": 4, "totalTokenCount": 14});
        for output in outputs(native) {
            let usage = &output["usage"];
            assert_eq!(
                cached(usage),
                None,
                "absent native cache counter must omit cached_tokens: {output}"
            );
            assert_eq!(usage["prompt_tokens"], json!(10), "other counts unchanged");
            assert_eq!(
                usage["completion_tokens"],
                json!(4),
                "other counts unchanged"
            );
            assert_eq!(usage["total_tokens"], json!(14), "other counts unchanged");
            assert!(
                usage.get("completion_tokens_details").is_none(),
                "absent native thoughts counter must omit reasoning_tokens: {output}"
            );
        }
    }

    #[test]
    fn explicit_zero_cache_counter_is_reported_as_zero() {
        let native =
            json!({"promptTokenCount": 10, "cachedContentTokenCount": 0, "totalTokenCount": 10});
        for output in outputs(native) {
            assert_eq!(
                cached(&output["usage"]),
                Some(&json!(0)),
                "an explicitly reported zero must survive: {output}"
            );
        }
    }

    #[test]
    fn supplied_positive_cache_counter_is_reported() {
        let native = json!({"promptTokenCount": 1024, "cachedContentTokenCount": 768, "totalTokenCount": 1024});
        for output in outputs(native) {
            assert_eq!(
                cached(&output["usage"]),
                Some(&json!(768)),
                "supplied cache count must survive: {output}"
            );
        }
    }

    #[test]
    fn malformed_cache_counter_is_preserved_not_zeroed() {
        for supplied in [json!("768"), json!(-1), json!(1.5), Value::Null] {
            let mut native = json!({"promptTokenCount": 10, "totalTokenCount": 10});
            native["cachedContentTokenCount"] = supplied.clone();
            for output in outputs(native) {
                let cached_tokens = cached(&output["usage"]);
                assert_eq!(
                    cached_tokens,
                    Some(&supplied),
                    "malformed counter must be passed through verbatim: {output}"
                );
                assert_ne!(
                    cached_tokens,
                    Some(&json!(0)),
                    "malformed counter must never become a fabricated zero: {output}"
                );
            }
        }
    }
}
