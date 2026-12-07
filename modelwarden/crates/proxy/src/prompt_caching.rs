//! Automatic prompt caching for Anthropic Messages upstreams (`prompt_caching.*`; owner Worker/Settings-All
//! #2352: saved settings must work). A large request gets explicit `cache_control` breakpoints, so a
//! provider that caches prompts can reuse the stable prefix on the next turn:
//! - the last system block (render order is tools, system, messages, so this covers tools and system),
//!   or the last tool definition when there is no system prompt;
//! - the newest message's last block that can carry one (the conversation so far).
//!
//! Explicit block markers, never the top-level automatic field: the legacy Bedrock integration rejects that
//! field, and third-party Anthropic-compatible endpoints may too. A request may hold at most four markers,
//! and a longer TTL must come before a shorter one, so with `defer_to_client` a request that already has
//! any marker is left alone; without it, only the newest-message marker is added, at the very end (5 min
//! is the shortest TTL, so the order stays valid), and only within the limit of four. A request that asks
//! for Anthropic's automatic caching (a top-level `cache_control`) is always left alone: its breakpoint
//! already sits on the last block, and Anthropic answers one of ours there with another TTL, or a fifth
//! slot, with a 400.

use serde_json::{Map, Value, json};

/// The most breakpoints one Messages request may carry.
const MAX_BREAKPOINTS: usize = 4;

/// What one binding does with large requests; `None` on the entry means nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PromptCachingPlan {
    /// Estimated prompt tokens (bytes / 4) below which a request is left alone.
    pub min_tokens: u64,
    /// Leave a request alone when the client already placed any marker.
    pub defer_to_client: bool,
}

/// The outgoing body with breakpoints added, or the same bytes when nothing applies.
pub fn apply(plan: Option<&PromptCachingPlan>, path: &str, body: Vec<u8>) -> Vec<u8> {
    let Some(plan) = plan else {
        return body;
    };
    if !path.trim_end_matches('/').ends_with("/messages") {
        return body;
    }
    if approximate_tokens(&body) < plan.min_tokens {
        return body;
    }
    let Ok(mut value) = serde_json::from_slice::<Value>(&body) else {
        return body;
    };
    let Some(object) = value.as_object_mut() else {
        return body;
    };
    if !mark(object, plan) {
        return body;
    }
    serde_json::to_vec(&value).unwrap_or(body)
}

fn approximate_tokens(body: &[u8]) -> u64 {
    (body.len() as u64).div_ceil(4)
}

fn mark(object: &mut Map<String, Value>, plan: &PromptCachingPlan) -> bool {
    if object.contains_key("cache_control") {
        return false;
    }
    let existing = count_markers(object);
    if existing > 0 && plan.defer_to_client {
        return false;
    }
    let mut room = MAX_BREAKPOINTS.saturating_sub(existing);
    let mut changed = false;
    // A prefix marker only when the client placed none: ours must never precede a longer-lived one.
    if existing == 0 && room > 0 && mark_prefix(object) {
        room -= 1;
        changed = true;
    }
    if room > 0 && mark_newest_message(object) {
        changed = true;
    }
    changed
}

fn marker() -> Value {
    json!({"type": "ephemeral"})
}

fn is_marked(block: &Value) -> bool {
    block.get("cache_control").is_some()
}

fn count_markers(object: &Map<String, Value>) -> usize {
    let blocks = |value: Option<&Value>| match value {
        Some(Value::Array(items)) => items.iter().map(markers_in_block).sum(),
        _ => 0,
    };
    let mut count = blocks(object.get("tools")) + blocks(object.get("system"));
    if let Some(Value::Array(messages)) = object.get("messages") {
        count += messages
            .iter()
            .map(|message| blocks(message.get("content")))
            .sum::<usize>();
    }
    count
}

/// A block's own marker plus those on the blocks a `tool_result` carries, which take a slot too.
fn markers_in_block(block: &Value) -> usize {
    let nested = match (
        block.get("type").and_then(Value::as_str),
        block.get("content"),
    ) {
        (Some("tool_result"), Some(Value::Array(items))) => {
            items.iter().filter(|item| is_marked(item)).count()
        }
        _ => 0,
    };
    usize::from(is_marked(block)) + nested
}

/// A block that can carry a breakpoint: not thinking, not empty text.
fn markable(block: &Value) -> bool {
    match block.get("type").and_then(Value::as_str) {
        Some("thinking") | Some("redacted_thinking") => false,
        Some("text") => block
            .get("text")
            .and_then(Value::as_str)
            .is_some_and(|text| !text.trim().is_empty()),
        Some(_) => true,
        None => false,
    }
}

/// Marks the last block of `content` that can carry a breakpoint; a non-empty string becomes one text
/// block. Returns false when nothing can be marked or the last markable block already carries a marker,
/// itself or inside it: Anthropic refuses one on a `tool_result` whose content has its own (400 "cache_control
/// may not be specified within `tool_result.content`", seen live 2026-10-27).
fn mark_last_block(content: &mut Value) -> bool {
    match content {
        Value::String(text) if !text.trim().is_empty() => {
            *content =
                json!([{"type": "text", "text": std::mem::take(text), "cache_control": marker()}]);
            true
        }
        Value::Array(blocks) => match blocks.iter_mut().rev().find(|block| markable(block)) {
            Some(block) if markers_in_block(block) == 0 => match block.as_object_mut() {
                Some(block) => {
                    block.insert("cache_control".into(), marker());
                    true
                }
                None => false,
            },
            _ => false,
        },
        _ => false,
    }
}

fn mark_prefix(object: &mut Map<String, Value>) -> bool {
    if let Some(system) = object.get_mut("system")
        && mark_last_block(system)
    {
        return true;
    }
    match object.get_mut("tools") {
        Some(Value::Array(tools)) => match tools.last_mut().and_then(Value::as_object_mut) {
            Some(tool) => {
                tool.insert("cache_control".into(), marker());
                true
            }
            None => false,
        },
        _ => false,
    }
}

fn mark_newest_message(object: &mut Map<String, Value>) -> bool {
    match object.get_mut("messages") {
        Some(Value::Array(messages)) => {
            match messages.last_mut().and_then(|m| m.get_mut("content")) {
                Some(content) => mark_last_block(content),
                None => false,
            }
        }
        _ => false,
    }
}

/// The body leaving for `entry` at `path`, with breakpoints when the request's immutable config
/// asks for them. Only native Anthropic Messages bindings (excluding Bedrock Anthropic endpoints)
/// receive breakpoints; a transparent binding (the proxy is disabled) is forwarded byte for byte.
pub(crate) fn apply_to_outgoing_with_config(
    entry: &mw_core::types::ProviderEntry,
    path: &str,
    config: Option<&mw_core::config::PromptCachingConfig>,
    body: Vec<u8>,
) -> Vec<u8> {
    if entry.transparent_forward
        || entry.format != mw_core::types::ProviderFormat::Anthropic
        || crate::forward::endpoint_is_bedrock(&entry.endpoint)
    {
        return body;
    }
    let plan = config.and_then(|cfg| {
        cfg.enabled.then(|| PromptCachingPlan {
            min_tokens: u64::from(cfg.min_token_threshold),
            defer_to_client: cfg.defer_to_client,
        })
    });
    apply(plan.as_ref(), path, body)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAN: PromptCachingPlan = PromptCachingPlan {
        min_tokens: 10,
        defer_to_client: true,
    };

    fn body(value: Value) -> Vec<u8> {
        serde_json::to_vec(&value).unwrap()
    }

    fn applied(plan: &PromptCachingPlan, value: Value) -> Value {
        serde_json::from_slice(&apply(Some(plan), "/v1/messages", body(value))).unwrap()
    }

    fn markers(value: &Value) -> usize {
        count_markers(value.as_object().unwrap())
    }

    fn conversation() -> Value {
        json!({
            "model": "m", "max_tokens": 100,
            "system": "You are a careful coding agent working in a large repository.",
            "messages": [
                {"role": "user", "content": "Read the file and summarise it, please."},
                {"role": "assistant", "content": [{"type": "text", "text": "Done."}]},
                {"role": "user", "content": "Now explain the second function in detail."}
            ]
        })
    }

    #[test]
    fn off_small_or_not_messages_leaves_the_bytes_identical() {
        let original = body(conversation());
        assert_eq!(apply(None, "/v1/messages", original.clone()), original);
        let large = PromptCachingPlan {
            min_tokens: 1_000_000,
            ..PLAN
        };
        assert_eq!(
            apply(Some(&large), "/v1/messages", original.clone()),
            original
        );
        assert_eq!(
            apply(Some(&PLAN), "/v1/chat/completions", original.clone()),
            original
        );
        assert_eq!(
            apply(Some(&PLAN), "/v1/messages", b"not json".to_vec()),
            b"not json".to_vec()
        );
    }

    #[test]
    fn a_large_request_gets_a_prefix_and_a_conversation_breakpoint() {
        let out = applied(&PLAN, conversation());
        assert_eq!(out["system"][0]["type"], "text");
        assert_eq!(
            out["system"][0]["cache_control"],
            json!({"type": "ephemeral"})
        );
        assert_eq!(out["system"][0]["text"], conversation()["system"]);
        let last = &out["messages"][2]["content"][0];
        assert_eq!(last["cache_control"], json!({"type": "ephemeral"}));
        assert_eq!(last["text"], "Now explain the second function in detail.");
        assert!(
            out["messages"][1]["content"][0]
                .get("cache_control")
                .is_none()
        );
        assert_eq!(markers(&out), 2);
        assert!(
            out.get("cache_control").is_none(),
            "never the top-level field"
        );
    }

    #[test]
    fn without_a_system_prompt_the_last_tool_carries_the_prefix_breakpoint() {
        let mut request = conversation();
        request.as_object_mut().unwrap().remove("system");
        request["tools"] =
            json!([{"name": "a", "input_schema": {}}, {"name": "b", "input_schema": {}}]);
        let out = applied(&PLAN, request);
        assert!(out["tools"][0].get("cache_control").is_none());
        assert_eq!(
            out["tools"][1]["cache_control"],
            json!({"type": "ephemeral"})
        );
        assert_eq!(markers(&out), 2);
    }

    #[test]
    fn a_client_marker_is_left_alone_when_deferring() {
        let mut request = conversation();
        request["system"] = json!([{"type": "text", "text": "x", "cache_control": {"type": "ephemeral", "ttl": "1h"}}]);
        let original = body(request);
        assert_eq!(
            apply(Some(&PLAN), "/v1/messages", original.clone()),
            original
        );
    }

    #[test]
    fn without_deferring_only_the_end_is_added_and_never_past_four() {
        let own = PromptCachingPlan {
            defer_to_client: false,
            ..PLAN
        };
        let mut request = conversation();
        request["system"] = json!([{"type": "text", "text": "x", "cache_control": {"type": "ephemeral", "ttl": "1h"}}]);
        let out = applied(&own, request.clone());
        assert_eq!(
            out["system"][0]["cache_control"]["ttl"], "1h",
            "the client's marker is untouched"
        );
        assert_eq!(
            out["messages"][2]["content"][0]["cache_control"],
            json!({"type": "ephemeral"})
        );
        assert_eq!(markers(&out), 2);

        let marked = |text: &str| json!({"type": "text", "text": text, "cache_control": {"type": "ephemeral"}});
        request["messages"] = json!([
            {"role": "user", "content": [marked("a"), marked("b"), marked("c")]},
            {"role": "user", "content": "the newest question"}
        ]);
        let full = body(request);
        assert_eq!(
            apply(Some(&own), "/v1/messages", full.clone()),
            full,
            "four already: nothing added"
        );
    }

    /// Anthropic: "If the last block has an explicit `cache_control` with a different TTL, the API returns
    /// a 400 error"; automatic caching also takes one of the four slots.
    #[test]
    fn a_top_level_automatic_marker_is_left_alone_in_both_modes() {
        let own = PromptCachingPlan {
            defer_to_client: false,
            ..PLAN
        };
        for ttl in [
            json!({"type": "ephemeral", "ttl": "1h"}),
            json!({"type": "ephemeral"}),
        ] {
            let mut request = conversation();
            request["cache_control"] = ttl.clone();
            let original = body(request);
            for plan in [&PLAN, &own] {
                assert_eq!(
                    apply(Some(plan), "/v1/messages", original.clone()),
                    original,
                    "{ttl} defer={}",
                    plan.defer_to_client
                );
            }
        }
    }

    #[test]
    fn markers_inside_a_tool_result_count_toward_four() {
        let own = PromptCachingPlan {
            defer_to_client: false,
            ..PLAN
        };
        let marked = |text: &str| json!({"type": "text", "text": text, "cache_control": {"type": "ephemeral"}});
        let mut request = conversation();
        request["messages"] = json!([
            {"role": "user", "content": [marked("a"), marked("b"), marked("c")]},
            {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "read", "input": {}}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": [marked("d")]}]},
            {"role": "user", "content": "the newest question"}
        ]);
        let full = body(request);
        assert_eq!(
            apply(Some(&own), "/v1/messages", full.clone()),
            full,
            "four already, one of them inside a tool_result: nothing added"
        );
    }

    #[test]
    fn a_tool_result_with_a_marker_inside_gets_none_of_its_own() {
        let own = PromptCachingPlan {
            defer_to_client: false,
            ..PLAN
        };
        let mut request = conversation();
        request["messages"] = json!([
            {"role": "user", "content": "Read the note."},
            {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "read", "input": {}}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": [
                {"type": "text", "text": "Note D.", "cache_control": {"type": "ephemeral"}}
            ]}]}
        ]);
        let original = body(request);
        assert_eq!(
            apply(Some(&own), "/v1/messages", original.clone()),
            original,
            "the newest block already holds the client's marker inside it"
        );
    }

    #[test]
    fn thinking_and_empty_text_blocks_are_skipped() {
        let mut request = conversation();
        request["messages"] = json!([{"role": "assistant", "content": [
            {"type": "text", "text": "kept"},
            {"type": "text", "text": ""},
            {"type": "thinking", "thinking": "", "signature": "s"}
        ]}]);
        let out = applied(&PLAN, request);
        let content = &out["messages"][0]["content"];
        assert_eq!(content[0]["cache_control"], json!({"type": "ephemeral"}));
        assert!(content[1].get("cache_control").is_none());
        assert!(content[2].get("cache_control").is_none());
    }

    #[test]
    fn empty_or_whitespace_system_falls_through_to_tools_marker() {
        for sys in [
            json!(""),
            json!("   "),
            json!([]),
            json!([{"type": "text", "text": "   "}]),
        ] {
            let mut request = conversation();
            request["system"] = sys.clone();
            request["tools"] = json!([
                {"name": "read", "description": "read a file", "input_schema": {"type": "object"}},
                {"name": "write", "description": "write a file", "input_schema": {"type": "object"}}
            ]);
            let out = applied(&PLAN, request);
            let last_tool = out["tools"].as_array().unwrap().last().unwrap();
            assert_eq!(
                last_tool["cache_control"],
                json!({"type": "ephemeral"}),
                "empty/whitespace system={sys} must allow prefix breakpoint on tools: {out}"
            );
        }
    }
}
