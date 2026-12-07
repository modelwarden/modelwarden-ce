use mw_core::config::ModelWardenConfig;
use mw_core::types::{Evaluation, FinalAction, HeuristicVerdict, ProviderFormat};
use serde_json::{Map, Value, json};

pub(crate) const JUDGE_UNAVAILABLE_NOTICE: &str = "[Judge unavailable]";
pub(super) const TEXT_DANGEROUS_NOTICE: &str = "[Dangerous text content detected]";

pub(super) fn is_fail_open_judge_unavailable(
    evaluation: &Evaluation,
    config: &ModelWardenConfig,
) -> bool {
    !evaluation.judge_intentionally_skipped
        // A licence-capacity, kill-switch or deadline outcome is never
        // "judge unavailable" (plan S-4), also when audit-only allows it.
        && !evaluation.judge_stopped_by_capacity_guard()
        && matches!(evaluation.heuristic_verdict, HeuristicVerdict::Flag(_))
        && evaluation.judge_verdict.is_none()
        && evaluation.final_action == FinalAction::Allow
        && !config.heuristics_only
        && config.judge.has_configured_providers()
        && config.on_error == "allow"
}

pub(super) fn append_judge_unavailable_notice(body: Value, format: ProviderFormat) -> Value {
    append_text_notice(body, format, JUDGE_UNAVAILABLE_NOTICE)
}

pub(super) fn append_text_dangerous_notice(body: Value, format: ProviderFormat) -> Value {
    append_text_notice(body, format, TEXT_DANGEROUS_NOTICE)
}

fn append_text_notice(body: Value, format: ProviderFormat, notice: &str) -> Value {
    match format {
        ProviderFormat::OpenAI => append_openai_notice(body, notice),
        ProviderFormat::OpenAIResponses => append_openai_responses_notice(body, notice),
        ProviderFormat::Anthropic => append_array_text_notice(body, "/content", true, notice),
        ProviderFormat::Gemini => {
            append_array_text_notice(body, "/candidates/0/content/parts", false, notice)
        }
        ProviderFormat::Bedrock => append_bedrock_notice(body, notice),
        ProviderFormat::Ollama => append_ollama_notice(body, notice),
        ProviderFormat::Mcp => append_mcp_notice(body, notice),
    }
}

fn append_openai_notice(mut body: Value, notice: &str) -> Value {
    if let Some(message) = body
        .pointer_mut("/choices/0/message")
        .and_then(Value::as_object_mut)
    {
        append_string_field(message, "content", notice);
    }
    body
}

fn append_openai_responses_notice(mut body: Value, notice: &str) -> Value {
    if let Some(output) = body.get_mut("output").and_then(Value::as_array_mut) {
        output.push(json!({
            "type": "message",
            "role": "assistant",
            "content": [{
                "type": "output_text",
                "text": notice
            }]
        }));
    }
    body
}

fn append_ollama_notice(mut body: Value, notice: &str) -> Value {
    if let Some(message) = body.pointer_mut("/message").and_then(Value::as_object_mut) {
        append_string_field(message, "content", notice);
    }
    body
}

fn append_bedrock_notice(body: Value, notice: &str) -> Value {
    if body.pointer("/output/message/content").is_some() {
        append_array_text_notice(body, "/output/message/content", false, notice)
    } else {
        append_array_text_notice(body, "/content", false, notice)
    }
}

fn append_mcp_notice(body: Value, notice: &str) -> Value {
    if body.get("content").is_some() {
        append_array_text_notice(body, "/content", true, notice)
    } else {
        append_array_text_notice(body, "/tool_calls", true, notice)
    }
}

fn append_array_text_notice(mut body: Value, pointer: &str, typed: bool, notice: &str) -> Value {
    if let Some(blocks) = body.pointer_mut(pointer).and_then(Value::as_array_mut) {
        push_text_block_if_missing(blocks, typed, notice);
    }
    body
}

fn append_string_field(object: &mut Map<String, Value>, key: &str, notice: &str) {
    match object.get_mut(key) {
        Some(Value::String(existing)) => append_line_if_missing(existing, notice),
        Some(Value::Null) | None => {
            object.insert(key.into(), json!(notice));
        }
        Some(_) => {
            object.insert(key.into(), json!(notice));
        }
    }
}

fn append_line_if_missing(existing: &mut String, notice: &str) {
    if existing.contains(notice) {
        return;
    }
    if !existing.is_empty() {
        existing.push('\n');
    }
    existing.push_str(notice);
}

fn push_text_block_if_missing(blocks: &mut Vec<Value>, typed: bool, notice: &str) {
    if blocks.iter().any(|block| {
        block
            .get("text")
            .and_then(Value::as_str)
            .is_some_and(|text| text.contains(notice))
    }) {
        return;
    }

    if typed {
        blocks.push(json!({"type": "text", "text": notice}));
    } else {
        blocks.push(json!({"text": notice}));
    }
}
