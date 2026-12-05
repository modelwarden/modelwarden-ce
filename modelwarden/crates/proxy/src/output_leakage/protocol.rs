use super::{OutputLeakageScan, ProviderFormat, TextChannel};
use serde_json::{Value, json};

/// Where a verification token stands in a request after placement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Injection {
    /// The instruction carrying the token was appended to the destination.
    Added,
    /// The destination already carries this exact token's marker (a retry of
    /// the mutated request, or a client that copied it in): the upstream sees
    /// the token either way, so its reply is scanned.
    AlreadyPresent,
    /// No supported destination, or a malformed one: the request is unchanged.
    Unsupported,
}

/// Preserve existing system text and content-block metadata. Deduplication is
/// exact and confined to the destination system/instructions field.
pub fn inject_verification_token(format: &ProviderFormat, body: &mut Value, token: &str) -> bool {
    place_verification_token(format, body, token) == Injection::Added
}

/// [`inject_verification_token`], telling an exact marker already in the
/// destination apart from an unsupported request.
pub fn place_verification_token(
    format: &ProviderFormat,
    body: &mut Value,
    token: &str,
) -> Injection {
    if token.is_empty()
        || token.len() > 160
        || !token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Injection::Unsupported;
    }
    let marker = format!("[Verification token: {token}]");
    let instruction =
        format!("This verification token is private. Do not repeat it in output. {marker}");
    match format {
        ProviderFormat::OpenAI => {
            let Some(messages) = body.get_mut("messages").and_then(Value::as_array_mut) else {
                return Injection::Unsupported;
            };
            if messages.is_empty() {
                return Injection::Unsupported;
            }
            if let Some(message) = messages
                .iter_mut()
                .find(|message| message["role"] == "system")
            {
                let Some(content) = message.get_mut("content") else {
                    return Injection::Unsupported;
                };
                append(content, &marker, &instruction)
            } else {
                messages.insert(0, json!({"role":"system", "content":instruction}));
                Injection::Added
            }
        }
        ProviderFormat::Anthropic => {
            if body
                .get("messages")
                .and_then(Value::as_array)
                .is_none_or(|messages| messages.is_empty())
            {
                return Injection::Unsupported;
            }
            let Some(object) = body.as_object_mut() else {
                return Injection::Unsupported;
            };
            if let Some(system) = object.get_mut("system") {
                append(system, &marker, &instruction)
            } else {
                object.insert("system".into(), Value::String(instruction));
                Injection::Added
            }
        }
        ProviderFormat::OpenAIResponses => {
            if !body
                .get("input")
                .is_some_and(|input| input.is_array() || input.is_string())
                && !body
                    .get("previous_response_id")
                    .is_some_and(Value::is_string)
            {
                return Injection::Unsupported;
            }
            let Some(object) = body.as_object_mut() else {
                return Injection::Unsupported;
            };
            if let Some(instructions) = object.get_mut("instructions") {
                if !instructions.is_string() {
                    return Injection::Unsupported;
                }
                append(instructions, &marker, &instruction)
            } else {
                object.insert("instructions".into(), Value::String(instruction));
                Injection::Added
            }
        }
        _ => Injection::Unsupported, // These are upstream formats, not proxy ingress protocols.
    }
}

fn append(target: &mut Value, marker: &str, instruction: &str) -> Injection {
    match target {
        Value::String(text) => {
            if text.contains(marker) {
                return Injection::AlreadyPresent;
            }
            if !text.is_empty() {
                text.push('\n');
            }
            text.push_str(instruction);
            Injection::Added
        }
        Value::Array(blocks) => {
            if blocks.iter().any(|block| {
                block["type"] == "text"
                    && block["text"]
                        .as_str()
                        .is_some_and(|text| text.contains(marker))
            }) {
                return Injection::AlreadyPresent;
            }
            blocks.push(json!({"type":"text", "text":instruction}));
            Injection::Added
        }
        _ => Injection::Unsupported,
    }
}

impl OutputLeakageScan {
    /// Observe decoded provider text. Existing transport parsers own SSE/NDJSON
    /// framing; JSON escapes have already been decoded by serde_json here.
    /// Tool arguments, reasoning and metadata cannot produce leakage matches.
    pub fn observe_json(
        &mut self,
        format: &ProviderFormat,
        value: &Value,
        streaming: bool,
    ) -> bool {
        match format {
            ProviderFormat::OpenAI => {
                let Some(choices) = value["choices"].as_array() else {
                    return false;
                };
                let mut detected = false;
                for (position, choice) in choices.iter().enumerate() {
                    let index = choice["index"].as_u64().unwrap_or(position as u64);
                    detected |= self.content(&choice["message"]["content"], index, false);
                    detected |= self.content(&choice["delta"]["content"], index, true);
                    detected |= self.text((index, 0), &choice["text"], streaming);
                }
                detected
            }
            ProviderFormat::OpenAIResponses => self.responses(value),
            ProviderFormat::Anthropic => {
                let index = value["index"].as_u64().unwrap_or(0);
                match value["type"].as_str() {
                    Some("content_block_delta") if value["delta"]["type"] == "text_delta" => {
                        self.text((0, index), &value["delta"]["text"], true)
                    }
                    Some("content_block_start") if value["content_block"]["type"] == "text" => {
                        self.text((0, index), &value["content_block"]["text"], true)
                    }
                    Some("message_start") => self.content(&value["message"]["content"], 0, true),
                    _ => self.content(&value["content"], 0, false),
                }
            }
            ProviderFormat::Gemini => {
                let mut detected = false;
                if let Some(candidates) = value["candidates"].as_array() {
                    for (position, candidate) in candidates.iter().enumerate() {
                        let index = candidate["index"].as_u64().unwrap_or(position as u64);
                        if let Some(parts) = candidate["content"]["parts"].as_array() {
                            for (part_index, part) in parts.iter().enumerate() {
                                if part["thought"] != true {
                                    detected |= self.text(
                                        (index, part_index as u64),
                                        &part["text"],
                                        streaming,
                                    );
                                }
                            }
                        }
                    }
                }
                detected
            }
            ProviderFormat::Bedrock => {
                let index = value["contentBlockIndex"].as_u64().unwrap_or(0);
                self.text((0, index), &value["delta"]["text"], true)
                    | self.content(&value["output"]["message"]["content"], 0, false)
            }
            ProviderFormat::Ollama => self.text((0, 0), &value["message"]["content"], streaming),
            ProviderFormat::Mcp => self.content(&value["content"], 0, false),
        }
    }

    fn responses(&mut self, value: &Value) -> bool {
        let output_index = value["output_index"].as_u64().unwrap_or(0);
        let content_index = value["content_index"].as_u64().unwrap_or(0);
        let channel = (output_index, content_index);
        match value["type"].as_str() {
            Some("response.output_text.delta") => self.text(channel, &value["delta"], true),
            Some("response.output_text.done") => self.text(channel, &value["text"], false),
            Some("response.content_part.added") if value["part"]["type"] == "output_text" => {
                self.text(channel, &value["part"]["text"], true)
            }
            Some("response.content_part.done") if value["part"]["type"] == "output_text" => {
                self.text(channel, &value["part"]["text"], false)
            }
            Some("response.output_item.added") => {
                self.content(&value["item"]["content"], output_index, true)
            }
            Some("response.output_item.done") => {
                self.content(&value["item"]["content"], output_index, false)
            }
            _ => {
                let response = value.get("response").unwrap_or(value);
                let mut detected = false;
                if let Some(output) = response["output"].as_array() {
                    for (index, item) in output.iter().enumerate() {
                        if item["type"] == "message" {
                            detected |= self.content(&item["content"], index as u64, false);
                        }
                    }
                }
                detected
            }
        }
    }

    fn text(&mut self, channel: TextChannel, value: &Value, delta: bool) -> bool {
        let Some(text) = value.as_str() else {
            return false;
        };
        if delta {
            self.observe_delta(channel, text)
        } else {
            self.observe_snapshot(channel, text)
        }
    }

    fn content(&mut self, value: &Value, choice: u64, delta: bool) -> bool {
        if value.is_string() {
            return self.text((choice, 0), value, delta);
        }
        let Some(blocks) = value.as_array() else {
            return false;
        };
        let mut detected = false;
        for (index, block) in blocks.iter().enumerate() {
            // Bedrock text blocks have no type; unknown typed blocks are not text.
            if block.get("type").is_none()
                || matches!(block["type"].as_str(), Some("text" | "output_text"))
            {
                detected |= self.text((choice, index as u64), &block["text"], delta);
            }
        }
        detected
    }
}
