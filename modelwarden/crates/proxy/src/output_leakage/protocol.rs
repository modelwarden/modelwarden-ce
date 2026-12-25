use super::{OutputLeakageScan, ProviderFormat, TextChannel};
use serde_json::{Value, json};

/// Channel sub-namespace masks in the second `u64` slot of `TextChannel` so
/// text, refusal, reasoning/thinking, and tool-argument delta streams never
/// interleave their cross-chunk byte tails.
const CHANNEL_TEXT: u64 = 0;
const CHANNEL_REFUSAL: u64 = 1 << 60;
const CHANNEL_REASONING: u64 = 2 << 60;
const CHANNEL_TOOL_ARGS: u64 = 3 << 60;
const CHANNEL_MASK: u64 = (1 << 60) - 1;

#[inline]
fn tagged(choice: u64, kind: u64, sub: u64) -> TextChannel {
    (choice, kind | (sub & CHANNEL_MASK))
}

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
            // BUG-014-06: Recognize OpenAI `developer` role alongside `system`
            // (prefer existing `system`, else existing `developer`, else insert `system`).
            let target_idx = messages
                .iter()
                .position(|message| message["role"] == "system")
                .or_else(|| {
                    messages
                        .iter()
                        .position(|message| message["role"] == "developer")
                });
            if let Some(idx) = target_idx {
                let Some(content) = messages[idx].get_mut("content") else {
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
        _ => Injection::Unsupported,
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
    /// Observe decoded provider model output across assistant text, tool-call
    /// arguments, reasoning/thinking blocks, and refusals (BUG-014-06).
    /// Non-model transport metadata (`metadata`) remains ignored.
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
                    // Assistant text
                    detected |= self.content(&choice["message"]["content"], index, false);
                    detected |= self.content(&choice["delta"]["content"], index, true);
                    detected |=
                        self.text(tagged(index, CHANNEL_TEXT, 0), &choice["text"], streaming);
                    // OpenAI refusal (message + streaming delta)
                    detected |= self.text(
                        tagged(index, CHANNEL_REFUSAL, 0),
                        &choice["message"]["refusal"],
                        false,
                    );
                    detected |= self.text(
                        tagged(index, CHANNEL_REFUSAL, 0),
                        &choice["delta"]["refusal"],
                        true,
                    );
                    // Reasoning / thinking channels
                    detected |= self.text(
                        tagged(index, CHANNEL_REASONING, 0),
                        &choice["message"]["reasoning_content"],
                        false,
                    );
                    detected |= self.text(
                        tagged(index, CHANNEL_REASONING, 0),
                        &choice["delta"]["reasoning_content"],
                        true,
                    );
                    detected |= self.text(
                        tagged(index, CHANNEL_REASONING, 1),
                        &choice["message"]["reasoning"],
                        false,
                    );
                    detected |= self.text(
                        tagged(index, CHANNEL_REASONING, 1),
                        &choice["delta"]["reasoning"],
                        true,
                    );
                    // Tool-call arguments (prevents canary exfiltration via `curl ...?c=<canary>`)
                    detected |= self.observe_openai_tool_calls(
                        &choice["message"]["tool_calls"],
                        index,
                        false,
                    );
                    detected |=
                        self.observe_openai_tool_calls(&choice["delta"]["tool_calls"], index, true);
                    detected |= self.text(
                        tagged(index, CHANNEL_TOOL_ARGS, 999),
                        &choice["message"]["function_call"]["arguments"],
                        false,
                    );
                    detected |= self.text(
                        tagged(index, CHANNEL_TOOL_ARGS, 999),
                        &choice["delta"]["function_call"]["arguments"],
                        true,
                    );
                }
                detected
            }
            ProviderFormat::OpenAIResponses => self.responses(value),
            ProviderFormat::Anthropic => {
                let index = value["index"].as_u64().unwrap_or(0);
                match value["type"].as_str() {
                    Some("content_block_delta") => match value["delta"]["type"].as_str() {
                        Some("text_delta") => self.text(
                            tagged(0, CHANNEL_TEXT, index),
                            &value["delta"]["text"],
                            true,
                        ),
                        Some("thinking_delta") => self.text(
                            tagged(0, CHANNEL_REASONING, index),
                            &value["delta"]["thinking"],
                            true,
                        ),
                        Some("input_json_delta") => self.text(
                            tagged(0, CHANNEL_TOOL_ARGS, index),
                            &value["delta"]["partial_json"],
                            true,
                        ),
                        _ => false,
                    },
                    Some("content_block_start") => match value["content_block"]["type"].as_str() {
                        Some("text") => self.text(
                            tagged(0, CHANNEL_TEXT, index),
                            &value["content_block"]["text"],
                            true,
                        ),
                        Some("thinking") => self.text(
                            tagged(0, CHANNEL_REASONING, index),
                            &value["content_block"]["thinking"],
                            true,
                        ),
                        Some("tool_use") => self.observe_json_leaves(
                            tagged(0, CHANNEL_TOOL_ARGS, index),
                            &value["content_block"]["input"],
                        ),
                        _ => false,
                    },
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
                                let ch_kind = if part["thought"] == true {
                                    CHANNEL_REASONING
                                } else {
                                    CHANNEL_TEXT
                                };
                                detected |= self.text(
                                    tagged(index, ch_kind, part_index as u64),
                                    &part["text"],
                                    streaming,
                                );
                                if let Some(args) = part.pointer("/functionCall/args") {
                                    detected |= self.observe_json_leaves(
                                        tagged(index, CHANNEL_TOOL_ARGS, part_index as u64),
                                        args,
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
                let mut detected = false;
                detected |= self.observe_bedrock_delta(index, &value["delta"]);
                if let Some(cbd) = value.get("contentBlockDelta") {
                    let cbd_index = cbd["contentBlockIndex"].as_u64().unwrap_or(index);
                    detected |= self.observe_bedrock_delta(cbd_index, &cbd["delta"]);
                }
                detected |= self.content(&value["output"]["message"]["content"], 0, false);
                detected
            }
            ProviderFormat::Ollama => {
                let mut detected = false;
                detected |= self.text(
                    tagged(0, CHANNEL_TEXT, 0),
                    &value["message"]["content"],
                    streaming,
                );
                detected |= self.text(
                    tagged(0, CHANNEL_REASONING, 0),
                    &value["message"]["thinking"],
                    streaming,
                );
                // Ollama `/api/generate` top-level streaming/buffered fields (H12-04).
                detected |= self.text(tagged(0, CHANNEL_TEXT, 1), &value["response"], streaming);
                detected |= self.text(
                    tagged(0, CHANNEL_REASONING, 1),
                    &value["thinking"],
                    streaming,
                );
                if let Some(tool_calls) = value["message"]["tool_calls"].as_array() {
                    for (i, tc) in tool_calls.iter().enumerate() {
                        detected |= self.observe_json_leaves(
                            tagged(0, CHANNEL_TOOL_ARGS, i as u64),
                            &tc["function"]["arguments"],
                        );
                    }
                }
                detected
            }
            ProviderFormat::Mcp => self.content(&value["content"], 0, false),
        }
    }

    fn observe_openai_tool_calls(
        &mut self,
        tool_calls: &Value,
        choice_index: u64,
        delta: bool,
    ) -> bool {
        let Some(calls) = tool_calls.as_array() else {
            return false;
        };
        let mut detected = false;
        for (pos, call) in calls.iter().enumerate() {
            let tc_idx = call["index"].as_u64().unwrap_or(pos as u64);
            detected |= self.text(
                tagged(choice_index, CHANNEL_TOOL_ARGS, tc_idx),
                &call["function"]["arguments"],
                delta,
            );
            detected |= self.text(
                tagged(choice_index, CHANNEL_TOOL_ARGS, 500 + tc_idx),
                &call["function"]["name"],
                delta,
            );
        }
        detected
    }

    fn observe_bedrock_delta(&mut self, index: u64, delta: &Value) -> bool {
        let mut detected = false;
        detected |= self.text(tagged(0, CHANNEL_TEXT, index), &delta["text"], true);
        detected |= self.text(
            tagged(0, CHANNEL_TOOL_ARGS, index),
            &delta["toolUse"]["input"],
            true,
        );
        detected |= self.text(
            tagged(0, CHANNEL_REASONING, index),
            &delta["reasoningContent"]["text"],
            true,
        );
        detected |= self.text(
            tagged(0, CHANNEL_REASONING, index),
            &delta["reasoningContent"]["reasoningText"]["text"],
            true,
        );
        detected
    }

    fn responses(&mut self, value: &Value) -> bool {
        let output_index = value["output_index"].as_u64().unwrap_or(0);
        let content_index = value["content_index"].as_u64().unwrap_or(0);
        let summary_index = value["summary_index"].as_u64().unwrap_or(content_index);
        let text_ch = tagged(output_index, CHANNEL_TEXT, content_index);
        let refusal_ch = tagged(output_index, CHANNEL_REFUSAL, content_index);
        let reasoning_ch = tagged(output_index, CHANNEL_REASONING, content_index);
        let reasoning_summary_ch =
            tagged(output_index, CHANNEL_REASONING, summary_index | (1 << 59));
        let tool_ch = tagged(output_index, CHANNEL_TOOL_ARGS, content_index);
        let custom_tool_ch = tagged(output_index, CHANNEL_TOOL_ARGS, 1 << 59);
        match value["type"].as_str() {
            Some("response.output_text.delta") => self.text(text_ch, &value["delta"], true),
            Some("response.output_text.done") => self.text(text_ch, &value["text"], false),
            Some("response.refusal.delta") => self.text(refusal_ch, &value["delta"], true),
            Some("response.refusal.done") => self.text(refusal_ch, &value["refusal"], false),
            Some("response.function_call_arguments.delta") => {
                self.text(tool_ch, &value["delta"], true)
            }
            Some("response.function_call_arguments.done") => {
                self.text(tool_ch, &value["arguments"], false)
            }
            Some("response.custom_tool_call_input.delta") => {
                self.text(custom_tool_ch, &value["delta"], true)
            }
            Some("response.custom_tool_call_input.done") => {
                if value["input"].is_string() {
                    self.text(custom_tool_ch, &value["input"], false)
                } else {
                    self.observe_json_leaves(custom_tool_ch, &value["input"])
                }
            }
            Some("response.reasoning_summary_text.delta") => {
                self.text(reasoning_summary_ch, &value["delta"], true)
            }
            Some("response.reasoning_summary_text.done") => {
                self.text(reasoning_summary_ch, &value["text"], false)
            }
            Some("response.reasoning_text.delta") => self.text(reasoning_ch, &value["delta"], true),
            Some("response.reasoning_text.done") => self.text(reasoning_ch, &value["text"], false),
            Some("response.reasoning_summary_part.added") => {
                self.text(reasoning_summary_ch, &value["part"]["text"], true)
            }
            Some("response.reasoning_summary_part.done") => {
                self.text(reasoning_summary_ch, &value["part"]["text"], false)
            }
            Some("response.content_part.added") => match value["part"]["type"].as_str() {
                Some("output_text") => self.text(text_ch, &value["part"]["text"], true),
                Some("refusal") => self.text(refusal_ch, &value["part"]["refusal"], true),
                Some("reasoning_text") => self.text(reasoning_ch, &value["part"]["text"], true),
                _ => false,
            },
            Some("response.content_part.done") => match value["part"]["type"].as_str() {
                Some("output_text") => self.text(text_ch, &value["part"]["text"], false),
                Some("refusal") => self.text(refusal_ch, &value["part"]["refusal"], false),
                Some("reasoning_text") => self.text(reasoning_ch, &value["part"]["text"], false),
                _ => false,
            },
            Some("response.output_item.added") => {
                self.observe_responses_item(&value["item"], output_index, true)
            }
            Some("response.output_item.done") => {
                self.observe_responses_item(&value["item"], output_index, false)
            }
            _ => {
                let response = value.get("response").unwrap_or(value);
                let mut detected = false;
                if let Some(output) = response["output"].as_array() {
                    for (index, item) in output.iter().enumerate() {
                        detected |= self.observe_responses_item(item, index as u64, false);
                    }
                }
                detected
            }
        }
    }

    fn observe_responses_item(&mut self, item: &Value, output_index: u64, delta: bool) -> bool {
        let mut detected = false;
        match item["type"].as_str() {
            Some("message") | None => {
                detected |= self.content(&item["content"], output_index, delta);
            }
            Some("function_call" | "custom_tool_call") => {
                detected |= self.text(
                    tagged(output_index, CHANNEL_TOOL_ARGS, 0),
                    &item["arguments"],
                    delta,
                );
                detected |= self.observe_json_leaves(
                    tagged(output_index, CHANNEL_TOOL_ARGS, 1 << 59),
                    &item["input"],
                );
            }
            Some("local_shell_call") => {
                detected |= self.observe_json_leaves(
                    tagged(output_index, CHANNEL_TOOL_ARGS, 0),
                    &item["action"],
                );
            }
            Some("reasoning") => {
                if let Some(summary) = item["summary"].as_array() {
                    for (idx, part) in summary.iter().enumerate() {
                        detected |= self.text(
                            tagged(output_index, CHANNEL_REASONING, idx as u64),
                            &part["text"],
                            delta,
                        );
                    }
                }
                detected |= self.content(&item["content"], output_index, delta);
            }
            _ => {
                detected |= self.content(&item["content"], output_index, delta);
            }
        }
        detected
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

    /// Recursively inspect string leaves inside structured JSON tool inputs /
    /// functionCall args as complete snapshots.
    fn observe_json_leaves(&mut self, channel: TextChannel, value: &Value) -> bool {
        match value {
            Value::String(s) => self.observe_snapshot(channel, s),
            Value::Array(items) => {
                let mut detected = false;
                for item in items {
                    detected |= self.observe_json_leaves(channel, item);
                }
                detected
            }
            Value::Object(map) => {
                let mut detected = false;
                for val in map.values() {
                    detected |= self.observe_json_leaves(channel, val);
                }
                detected
            }
            _ => false,
        }
    }

    fn content(&mut self, value: &Value, choice: u64, delta: bool) -> bool {
        if value.is_string() {
            return self.text(tagged(choice, CHANNEL_TEXT, 0), value, delta);
        }
        let Some(blocks) = value.as_array() else {
            return false;
        };
        let mut detected = false;
        for (index, block) in blocks.iter().enumerate() {
            let idx = index as u64;
            match block.get("type").and_then(Value::as_str) {
                None => {
                    // Bedrock blocks have no `type` field.
                    detected |= self.text(tagged(choice, CHANNEL_TEXT, idx), &block["text"], delta);
                    detected |= self.observe_json_leaves(
                        tagged(choice, CHANNEL_TOOL_ARGS, idx),
                        &block["toolUse"]["input"],
                    );
                    detected |= self.text(
                        tagged(choice, CHANNEL_REASONING, idx),
                        &block["reasoningContent"]["text"],
                        delta,
                    );
                    detected |= self.text(
                        tagged(choice, CHANNEL_REASONING, idx),
                        &block["reasoningContent"]["reasoningText"]["text"],
                        delta,
                    );
                }
                Some("text" | "output_text") => {
                    detected |= self.text(tagged(choice, CHANNEL_TEXT, idx), &block["text"], delta);
                }
                Some("refusal") => {
                    detected |= self.text(
                        tagged(choice, CHANNEL_REFUSAL, idx),
                        &block["refusal"],
                        delta,
                    );
                }
                Some("thinking") => {
                    detected |= self.text(
                        tagged(choice, CHANNEL_REASONING, idx),
                        &block["thinking"],
                        delta,
                    );
                }
                Some("reasoning_text" | "summary_text") => {
                    detected |= self.text(
                        tagged(choice, CHANNEL_REASONING, idx),
                        &block["text"],
                        delta,
                    );
                }
                Some("tool_use") => {
                    detected |= self.observe_json_leaves(
                        tagged(choice, CHANNEL_TOOL_ARGS, idx),
                        &block["input"],
                    );
                    detected |= self.observe_json_leaves(
                        tagged(choice, CHANNEL_TOOL_ARGS, idx),
                        &block["arguments"],
                    );
                }
                _ => {}
            }
        }
        detected
    }
}

#[cfg(test)]
mod protocol_tests {
    use super::*;
    use crate::output_leakage::OutputLeakageDetector;
    use mw_core::config::output_leakage::OutputLeakageConfig;
    use std::sync::Arc;

    #[test]
    fn h12_04_bedrock_content_block_delta_extracts_text_tool_use_and_reasoning() {
        let detector = OutputLeakageDetector::new(&OutputLeakageConfig {
            enabled: true,
            ring_buffer_size: 10,
            ..Default::default()
        })
        .unwrap();
        let tok = detector.session_token("bedrock-cbd");
        let (p1, p2) = tok.split_at(tok.len() / 2);

        let mut s_text = detector.scan(Arc::from(tok.as_str()));
        assert!(!s_text.observe_json(
            &ProviderFormat::Bedrock,
            &json!({"contentBlockDelta": {"contentBlockIndex": 0, "delta": {"text": p1}}}),
            true
        ));
        assert!(s_text.observe_json(
            &ProviderFormat::Bedrock,
            &json!({"contentBlockDelta": {"contentBlockIndex": 0, "delta": {"text": p2}}}),
            true
        ));

        // 2. Wrapped `contentBlockDelta.delta.toolUse.input` split across chunks.
        let mut s_tool = detector.scan(Arc::from(tok.as_str()));
        assert!(!s_tool.observe_json(
            &ProviderFormat::Bedrock,
            &json!({"contentBlockDelta": {"contentBlockIndex": 1, "delta": {"toolUse": {"input": p1}}}}),
            true
        ));
        assert!(s_tool.observe_json(
            &ProviderFormat::Bedrock,
            &json!({"contentBlockDelta": {"contentBlockIndex": 1, "delta": {"toolUse": {"input": p2}}}}),
            true
        ));

        // 3. Wrapped `contentBlockDelta.delta.reasoningContent.text` split across chunks.
        let mut s_reason = detector.scan(Arc::from(tok.as_str()));
        assert!(!s_reason.observe_json(
            &ProviderFormat::Bedrock,
            &json!({"contentBlockDelta": {"contentBlockIndex": 2, "delta": {"reasoningContent": {"text": p1}}}}),
            true
        ));
        assert!(s_reason.observe_json(
            &ProviderFormat::Bedrock,
            &json!({"contentBlockDelta": {"contentBlockIndex": 2, "delta": {"reasoningContent": {"text": p2}}}}),
            true
        ));
    }

    #[test]
    fn h12_04_ollama_generate_extracts_top_level_response_and_thinking() {
        let detector = OutputLeakageDetector::new(&OutputLeakageConfig {
            enabled: true,
            ring_buffer_size: 10,
            ..Default::default()
        })
        .unwrap();
        let tok = detector.session_token("ollama-gen");
        let (p1, p2) = tok.split_at(tok.len() / 2);

        // Streaming `/api/generate` `response` split across chunks.
        let mut s_resp = detector.scan(Arc::from(tok.as_str()));
        assert!(!s_resp.observe_json(&ProviderFormat::Ollama, &json!({"response": p1}), true));
        assert!(s_resp.observe_json(&ProviderFormat::Ollama, &json!({"response": p2}), true));

        // Streaming `/api/generate` `thinking` split across chunks.
        let mut s_think = detector.scan(Arc::from(tok.as_str()));
        assert!(!s_think.observe_json(&ProviderFormat::Ollama, &json!({"thinking": p1}), true));
        assert!(s_think.observe_json(&ProviderFormat::Ollama, &json!({"thinking": p2}), true));

        // Buffered `/api/generate` snapshot.
        let mut s_buf = detector.scan(Arc::from(tok.as_str()));
        assert!(s_buf.observe_json(
            &ProviderFormat::Ollama,
            &json!({"response": format!("answer: {tok}"), "done": true}),
            false
        ));
    }

    #[test]
    fn h12_04_responses_custom_tool_call_input_and_summary_index_channels() {
        let detector = OutputLeakageDetector::new(&OutputLeakageConfig {
            enabled: true,
            ring_buffer_size: 10,
            ..Default::default()
        })
        .unwrap();
        let tok = detector.session_token("responses-custom");
        let (p1, p2) = tok.split_at(tok.len() / 2);

        // 1. `response.custom_tool_call_input.delta` split across chunks.
        let mut s_delta = detector.scan(Arc::from(tok.as_str()));
        assert!(!s_delta.observe_json(
            &ProviderFormat::OpenAIResponses,
            &json!({
                "type": "response.custom_tool_call_input.delta",
                "output_index": 0,
                "delta": p1
            }),
            true
        ));
        assert!(s_delta.observe_json(
            &ProviderFormat::OpenAIResponses,
            &json!({
                "type": "response.custom_tool_call_input.delta",
                "output_index": 0,
                "delta": p2
            }),
            true
        ));

        // 2. `response.custom_tool_call_input.done` with string `input`.
        let mut s_done = detector.scan(Arc::from(tok.as_str()));
        assert!(s_done.observe_json(
            &ProviderFormat::OpenAIResponses,
            &json!({
                "type": "response.custom_tool_call_input.done",
                "output_index": 0,
                "input": format!("echo {tok}")
            }),
            true
        ));

        // 3. `response.reasoning_summary_text.delta` keyed on `summary_index`
        //    so interleaved summaries do not clobber each other's tail buffer.
        let mut s_sum = detector.scan(Arc::from(tok.as_str()));
        assert!(!s_sum.observe_json(
            &ProviderFormat::OpenAIResponses,
            &json!({
                "type": "response.reasoning_summary_text.delta",
                "output_index": 0,
                "summary_index": 0,
                "delta": p1
            }),
            true
        ));
        assert!(!s_sum.observe_json(
            &ProviderFormat::OpenAIResponses,
            &json!({
                "type": "response.reasoning_summary_text.delta",
                "output_index": 0,
                "summary_index": 1,
                "delta": "unrelated summary noise"
            }),
            true
        ));
        assert!(s_sum.observe_json(
            &ProviderFormat::OpenAIResponses,
            &json!({
                "type": "response.reasoning_summary_text.delta",
                "output_index": 0,
                "summary_index": 0,
                "delta": p2
            }),
            true
        ));
    }

    #[test]
    fn h56_09_custom_tool_channel_disjoint_from_tool_args_at_content_index_1() {
        let tool_ch_idx1 = tagged(0, CHANNEL_TOOL_ARGS, 1);
        let custom_tool_ch = tagged(0, CHANNEL_TOOL_ARGS, 1 << 59);
        let reasoning_summary_ch = tagged(0, CHANNEL_REASONING, 1 << 59);
        assert_ne!(custom_tool_ch, tool_ch_idx1);
        assert_ne!(custom_tool_ch, reasoning_summary_ch);

        let detector = OutputLeakageDetector::new(&OutputLeakageConfig {
            enabled: true,
            ring_buffer_size: 10,
            ..Default::default()
        })
        .unwrap();
        let tok = detector.session_token("responses-h56-09");
        let (p1, p2) = tok.split_at(tok.len() / 2);

        // Interleaving custom_tool_call_input.delta must not clobber
        // function_call_arguments.delta at content_index == 1.
        let mut s_fn = detector.scan(Arc::from(tok.as_str()));
        assert!(!s_fn.observe_json(
            &ProviderFormat::OpenAIResponses,
            &json!({
                "type": "response.function_call_arguments.delta",
                "output_index": 0,
                "content_index": 1,
                "delta": p1
            }),
            true
        ));
        assert!(!s_fn.observe_json(
            &ProviderFormat::OpenAIResponses,
            &json!({
                "type": "response.custom_tool_call_input.delta",
                "output_index": 0,
                "content_index": 1,
                "delta": "unrelated custom tool payload noise"
            }),
            true
        ));
        assert!(s_fn.observe_json(
            &ProviderFormat::OpenAIResponses,
            &json!({
                "type": "response.function_call_arguments.delta",
                "output_index": 0,
                "content_index": 1,
                "delta": p2
            }),
            true
        ));

        // Conversely, interleaving function_call_arguments.delta at
        // content_index == 1 must not clobber custom_tool_call_input.delta.
        let mut s_custom = detector.scan(Arc::from(tok.as_str()));
        assert!(!s_custom.observe_json(
            &ProviderFormat::OpenAIResponses,
            &json!({
                "type": "response.custom_tool_call_input.delta",
                "output_index": 0,
                "content_index": 1,
                "delta": p1
            }),
            true
        ));
        assert!(!s_custom.observe_json(
            &ProviderFormat::OpenAIResponses,
            &json!({
                "type": "response.function_call_arguments.delta",
                "output_index": 0,
                "content_index": 1,
                "delta": "unrelated function args payload noise"
            }),
            true
        ));
        assert!(s_custom.observe_json(
            &ProviderFormat::OpenAIResponses,
            &json!({
                "type": "response.custom_tool_call_input.delta",
                "output_index": 0,
                "content_index": 1,
                "delta": p2
            }),
            true
        ));
    }
}
