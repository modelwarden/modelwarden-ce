//! Automatic prompt caching for Anthropic Messages upstreams (`prompt_caching.*`; owner Worker/Settings-All
//! #2352: saved settings must work). A large request gets explicit `cache_control` breakpoints, so a
//! provider that caches prompts can reuse the stable prefix on the next turn:
//! - the last system block (render order is tools, system, messages, so this covers tools and system),
//!   or the last tool definition when there is no system prompt;
//! - the newest message's last block that can carry one (the conversation so far).
//!
//! Explicit block markers, never the top-level automatic field: the legacy Bedrock integration rejects that
//! field, and third-party Anthropic-compatible endpoints may too. A request may hold at most four markers,
//! and Anthropic enforces monotonic non-increasing TTL order (a `"1h"` marker cannot follow an earlier
//! `"5m"` or untagged ephemeral marker). With `defer_to_client = true`, any request that already carries a
//! marker is left untouched; with `defer_to_client = false`, client markers are untouched, proxy prefix
//! injection is skipped so we never insert ahead of a client marker, and the newest-message breakpoint is
//! added within the 4-marker limit — clamping `"1h"` down to `"5m"` if any preceding client marker uses a
//! shorter/untagged TTL. A request that asks for Anthropic's automatic caching (a top-level
//! `cache_control`) is always left alone.

use mw_core::config::AnthropicCacheTtl;
use serde_json::{Map, Value, json};

/// The most breakpoints one Messages request may carry.
const MAX_BREAKPOINTS: usize = 4;

/// What one binding does with large requests; `None` on the entry means nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PromptCachingPlan {
    /// Estimated prompt tokens (bytes / 4) below which a request is left alone.
    pub min_tokens: u64,
    /// Configured ephemeral TTL for proxy-injected breakpoints.
    pub ttl: AnthropicCacheTtl,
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
    let existing_ttls = collect_marker_ttls(object);
    let existing = existing_ttls.len();
    if existing > 0 && plan.defer_to_client {
        return false;
    }
    let mut room = MAX_BREAKPOINTS.saturating_sub(existing);
    if room == 0 {
        return false;
    }
    let mut changed = false;
    // A prefix marker only when the client placed none: ours must never precede a longer-lived one.
    if existing == 0 && mark_prefix(object, plan.ttl) {
        room -= 1;
        changed = true;
    }
    // Anthropic rejects a 1h breakpoint placed after an earlier 5m (or untagged ephemeral) marker.
    let trailing_ttl = existing_ttls
        .iter()
        .copied()
        .min()
        .map_or(plan.ttl, |preceding| plan.ttl.min(preceding));
    if room > 0 && mark_newest_message(object, trailing_ttl) {
        changed = true;
    }
    changed
}

fn marker(ttl: AnthropicCacheTtl) -> Value {
    match ttl {
        AnthropicCacheTtl::FiveMinutes => json!({"type": "ephemeral"}),
        AnthropicCacheTtl::OneHour => json!({"type": "ephemeral", "ttl": "1h"}),
    }
}

fn marker_ttl(cache_control: &Value) -> AnthropicCacheTtl {
    match cache_control.get("ttl").and_then(Value::as_str) {
        Some("1h") => AnthropicCacheTtl::OneHour,
        _ => AnthropicCacheTtl::FiveMinutes,
    }
}

fn is_marked(block: &Value) -> bool {
    block.get("cache_control").is_some()
}

fn collect_markers_in_block(block: &Value, out: &mut Vec<AnthropicCacheTtl>) {
    if let Some(cc) = block.get("cache_control") {
        out.push(marker_ttl(cc));
    }
    if let (Some("tool_result"), Some(Value::Array(items))) = (
        block.get("type").and_then(Value::as_str),
        block.get("content"),
    ) {
        for item in items {
            if let Some(cc) = item.get("cache_control") {
                out.push(marker_ttl(cc));
            }
        }
    }
}

fn collect_marker_ttls(object: &Map<String, Value>) -> Vec<AnthropicCacheTtl> {
    let mut out = Vec::new();
    for section in [object.get("tools"), object.get("system")] {
        if let Some(Value::Array(items)) = section {
            for block in items {
                collect_markers_in_block(block, &mut out);
            }
        }
    }
    if let Some(Value::Array(messages)) = object.get("messages") {
        for message in messages {
            if let Some(Value::Array(items)) = message.get("content") {
                for block in items {
                    collect_markers_in_block(block, &mut out);
                }
            }
        }
    }
    out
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
fn mark_last_block(content: &mut Value, ttl: AnthropicCacheTtl) -> bool {
    match content {
        Value::String(text) if !text.trim().is_empty() => {
            *content = json!([{
                "type": "text",
                "text": std::mem::take(text),
                "cache_control": marker(ttl),
            }]);
            true
        }
        Value::Array(blocks) => {
            let Some(target_idx) = blocks.iter().rposition(markable) else {
                return false;
            };
            // Never mark a block that already has a marker (itself or inside tool_result), and never
            // insert a marker ahead of any later client marker in the same content array.
            if blocks[target_idx..]
                .iter()
                .any(|block| markers_in_block(block) > 0)
            {
                return false;
            }
            match blocks[target_idx].as_object_mut() {
                Some(block) => {
                    block.insert("cache_control".into(), marker(ttl));
                    true
                }
                None => false,
            }
        }
        _ => false,
    }
}

fn mark_prefix(object: &mut Map<String, Value>, ttl: AnthropicCacheTtl) -> bool {
    if let Some(system) = object.get_mut("system")
        && mark_last_block(system, ttl)
    {
        return true;
    }
    match object.get_mut("tools") {
        Some(Value::Array(tools)) => match tools.last_mut().and_then(Value::as_object_mut) {
            Some(tool) => {
                tool.insert("cache_control".into(), marker(ttl));
                true
            }
            None => false,
        },
        _ => false,
    }
}

fn mark_newest_message(object: &mut Map<String, Value>, ttl: AnthropicCacheTtl) -> bool {
    match object.get_mut("messages") {
        Some(Value::Array(messages)) => {
            match messages.last_mut().and_then(|m| m.get_mut("content")) {
                Some(content) => mark_last_block(content, ttl),
                None => false,
            }
        }
        _ => false,
    }
}

/// Stably sort `tools[]` by canonical tool name across Anthropic Messages
/// (`name`), OpenAI Chat (`function.name` / `name`), and OpenAI Responses
/// (`name` / `type`), migrating any trailing-tool `cache_control` breakpoint
/// cleanly to the new last tool while preserving `<= 4` breakpoints and
/// monotonic non-increasing TTL order (`1h` before `5m`).
///
/// Returns `true` only when `tools[]` order or trailing marker placement
/// actually changed; already-sorted arrays are left untouched.
pub fn stabilize_tools(object: &mut Map<String, Value>) -> bool {
    let Some(Value::Array(tools)) = object.get_mut("tools") else {
        return false;
    };
    if tools.len() <= 1 {
        return false;
    }
    let already_sorted = tools.windows(2).all(|w| {
        mw_core::observability::canonical_tool_name(&w[0])
            <= mw_core::observability::canonical_tool_name(&w[1])
    });
    if already_sorted {
        return false;
    }

    // Lift any trailing-tool `cache_control` breakpoint so it stays at the end
    // of `tools[]` after canonical sorting (matching Anthropic's tool-prefix
    // cache breakpoint convention).
    let trailing_cc = tools
        .last_mut()
        .and_then(Value::as_object_mut)
        .and_then(|last| last.remove("cache_control"));

    tools.sort_by(|a, b| {
        mw_core::observability::canonical_tool_name(a)
            .cmp(mw_core::observability::canonical_tool_name(b))
    });

    if let Some(trailing) = trailing_cc
        && let Some(new_last) = tools.last_mut().and_then(Value::as_object_mut)
    {
        if let Some(existing) = new_last.get("cache_control") {
            let clamped = marker_ttl(existing).min(marker_ttl(&trailing));
            new_last.insert("cache_control".into(), marker(clamped));
        } else {
            new_last.insert("cache_control".into(), trailing);
        }
    }

    // Enforce monotonic non-increasing TTL across `tools[]` (`1h` before `5m`).
    let mut seen_five_min = false;
    for tool in tools.iter_mut() {
        if let Some(obj) = tool.as_object_mut()
            && let Some(cc) = obj.get("cache_control")
        {
            match marker_ttl(cc) {
                AnthropicCacheTtl::FiveMinutes => seen_five_min = true,
                AnthropicCacheTtl::OneHour if seen_five_min => {
                    obj.insert(
                        "cache_control".into(),
                        marker(AnthropicCacheTtl::FiveMinutes),
                    );
                }
                AnthropicCacheTtl::OneHour => {}
            }
        }
    }

    true
}

/// The outgoing body with optional deterministic `tools[]` stabilization and
/// Anthropic `cache_control` breakpoints applied, or the exact original bytes
/// when nothing applies.
pub fn apply_with_stabilize(
    plan: Option<&PromptCachingPlan>,
    stabilize_tool_order: bool,
    path: &str,
    body: Vec<u8>,
) -> Vec<u8> {
    let should_mark = plan.is_some()
        && path.trim_end_matches('/').ends_with("/messages")
        && plan.is_some_and(|p| approximate_tokens(&body) >= p.min_tokens);
    if !stabilize_tool_order && !should_mark {
        return body;
    }
    let Ok(mut value) = serde_json::from_slice::<Value>(&body) else {
        return body;
    };
    let Some(object) = value.as_object_mut() else {
        return body;
    };
    let mut changed = false;
    if stabilize_tool_order && stabilize_tools(object) {
        changed = true;
    }
    if should_mark
        && let Some(plan) = plan
        && mark(object, plan)
    {
        changed = true;
    }
    if !changed {
        return body;
    }
    serde_json::to_vec(&value).unwrap_or(body)
}

/// The body leaving for `entry` at `path`, with optional deterministic
/// `tools[]` stabilization (across Anthropic Messages, OpenAI Chat, and OpenAI
/// Responses) and breakpoints when the request's immutable config asks for
/// them. A transparent binding (the proxy is disabled) or a config with both
/// `enabled == false` and `stabilize_tool_order == false` is forwarded byte for
/// byte.
pub(crate) fn apply_to_outgoing_with_config(
    entry: &mw_core::types::ProviderEntry,
    path: &str,
    config: Option<&mw_core::config::PromptCachingConfig>,
    body: Vec<u8>,
) -> Vec<u8> {
    if entry.transparent_forward {
        return body;
    }
    let Some(cfg) = config else {
        return body;
    };
    let should_stabilize = cfg.stabilize_tool_order
        && matches!(
            entry.format,
            mw_core::types::ProviderFormat::Anthropic
                | mw_core::types::ProviderFormat::OpenAI
                | mw_core::types::ProviderFormat::OpenAIResponses
                | mw_core::types::ProviderFormat::Bedrock
        );
    let plan = if cfg.enabled
        && entry.format == mw_core::types::ProviderFormat::Anthropic
        && !crate::forward::endpoint_is_bedrock(&entry.endpoint)
    {
        Some(PromptCachingPlan {
            min_tokens: u64::from(cfg.min_token_threshold),
            ttl: cfg.ttl,
            defer_to_client: cfg.defer_to_client,
        })
    } else {
        None
    };
    if !should_stabilize && plan.is_none() {
        return body;
    }
    apply_with_stabilize(plan.as_ref(), should_stabilize, path, body)
}

/// Build a strictly digest-only [`mw_core::observability::PromptPrefixFingerprint`]
/// for a proxied request turn when `config.prompt_caching.track_prefix_breaks`
/// is enabled. Stores zero raw prompt text or tool schemas.
pub(crate) fn build_prefix_fingerprint(
    request_body: Option<&Value>,
    entry: &mw_core::types::ProviderEntry,
    config: &mw_core::config::ModelWardenConfig,
    upstream_model: &str,
) -> Option<mw_core::observability::PromptPrefixFingerprint> {
    if !config.prompt_caching.track_prefix_breaks {
        return None;
    }
    let body = request_body?;
    let object = body.as_object()?;
    let existing_ttls = collect_marker_ttls(object);
    let has_one_hour_marker = existing_ttls.contains(&AnthropicCacheTtl::OneHour)
        || object
            .get("cache_control")
            .is_some_and(|cc| marker_ttl(cc) == AnthropicCacheTtl::OneHour);
    let proxy_injects_one_hour = config.prompt_caching.enabled
        && config.prompt_caching.ttl == AnthropicCacheTtl::OneHour
        && !entry.transparent_forward
        && entry.format == mw_core::types::ProviderFormat::Anthropic
        && !crate::forward::endpoint_is_bedrock(&entry.endpoint)
        && (existing_ttls.is_empty() || !config.prompt_caching.defer_to_client);
    let effective_ttl_secs = if has_one_hour_marker || proxy_injects_one_hour {
        3600
    } else {
        mw_core::observability::DEFAULT_CACHE_TTL_SECS
    };
    let preamble_injected = crate::tool_def_inspect::request_contains_preamble(body);
    let stabilize = config.prompt_caching.stabilize_tool_order
        && !entry.transparent_forward
        && matches!(
            entry.format,
            mw_core::types::ProviderFormat::Anthropic
                | mw_core::types::ProviderFormat::OpenAI
                | mw_core::types::ProviderFormat::OpenAIResponses
                | mw_core::types::ProviderFormat::Bedrock
        );
    let provider_model_key = format!("{}/{}", entry.name, upstream_model);
    Some(
        mw_core::observability::extract_prefix_fingerprint_with_tool_order(
            body,
            provider_model_key,
            preamble_injected,
            effective_ttl_secs,
            0,
            stabilize,
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAN: PromptCachingPlan = PromptCachingPlan {
        min_tokens: 10,
        ttl: AnthropicCacheTtl::FiveMinutes,
        defer_to_client: true,
    };

    fn body(value: Value) -> Vec<u8> {
        serde_json::to_vec(&value).unwrap()
    }

    fn applied(plan: &PromptCachingPlan, value: Value) -> Value {
        serde_json::from_slice(&apply(Some(plan), "/v1/messages", body(value))).unwrap()
    }

    fn markers(value: &Value) -> usize {
        collect_marker_ttls(value.as_object().unwrap()).len()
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

    #[test]
    fn one_hour_ttl_marks_prefix_and_newest_when_no_client_markers_exist() {
        let plan = PromptCachingPlan {
            min_tokens: 10,
            ttl: AnthropicCacheTtl::OneHour,
            defer_to_client: true,
        };
        let out = applied(&plan, conversation());
        assert_eq!(
            out["system"][0]["cache_control"],
            json!({"type": "ephemeral", "ttl": "1h"})
        );
        assert_eq!(
            out["messages"][2]["content"][0]["cache_control"],
            json!({"type": "ephemeral", "ttl": "1h"})
        );
        assert_eq!(markers(&out), 2);
    }

    #[test]
    fn one_hour_ttl_without_deferring_clamps_after_earlier_five_minute_or_untagged_marker() {
        let one_hour_plan = PromptCachingPlan {
            min_tokens: 10,
            ttl: AnthropicCacheTtl::OneHour,
            defer_to_client: false,
        };

        // Preceded by client 1h -> keeps 1h on trailing proxy breakpoint.
        let mut with_1h = conversation();
        with_1h["system"] = json!([
            {"type": "text", "text": "fixed prefix", "cache_control": {"type": "ephemeral", "ttl": "1h"}}
        ]);
        let out_1h = applied(&one_hour_plan, with_1h);
        assert_eq!(
            out_1h["system"][0]["cache_control"],
            json!({"type": "ephemeral", "ttl": "1h"})
        );
        assert_eq!(
            out_1h["messages"][2]["content"][0]["cache_control"],
            json!({"type": "ephemeral", "ttl": "1h"})
        );

        // Preceded by client untagged ephemeral (5m default) -> clamps trailing breakpoint to 5m.
        let mut with_untagged = conversation();
        with_untagged["system"] = json!([
            {"type": "text", "text": "fixed prefix", "cache_control": {"type": "ephemeral"}}
        ]);
        let out_untagged = applied(&one_hour_plan, with_untagged);
        assert_eq!(
            out_untagged["messages"][2]["content"][0]["cache_control"],
            json!({"type": "ephemeral"})
        );

        // Preceded by client 1h in system AND explicit 5m inside tool_result -> clamps to 5m.
        let mut with_nested_5m = conversation();
        with_nested_5m["system"] = json!([
            {"type": "text", "text": "fixed prefix", "cache_control": {"type": "ephemeral", "ttl": "1h"}}
        ]);
        with_nested_5m["messages"] = json!([
            {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "read", "input": {}}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": [
                {"type": "text", "text": "nested 5m", "cache_control": {"type": "ephemeral", "ttl": "5m"}}
            ]}]},
            {"role": "user", "content": "Follow-up prompt that should clamp to 5m."}
        ]);
        let out_nested = applied(&one_hour_plan, with_nested_5m);
        assert_eq!(
            out_nested["messages"][2]["content"][0]["cache_control"],
            json!({"type": "ephemeral"})
        );
    }

    #[derive(Clone, Copy)]
    struct SplitMix64(u64);

    impl SplitMix64 {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn next_range(&mut self, bound: usize) -> usize {
            (self.next() as usize) % bound
        }
    }

    fn prop_seed() -> u64 {
        std::env::var("MW_PROP_SEED")
            .ok()
            .and_then(|raw| {
                let raw = raw.trim();
                raw.strip_prefix("0x")
                    .or_else(|| raw.strip_prefix("0X"))
                    .map_or_else(
                        || raw.parse::<u64>().ok(),
                        |hex| u64::from_str_radix(hex, 16).ok(),
                    )
            })
            .unwrap_or(0x056C_A011_2026_1213)
    }

    #[derive(Clone, Copy)]
    enum ClientMarkerKind {
        Untagged,
        FiveMinutes,
        OneHour,
    }

    impl ClientMarkerKind {
        fn into_json(self) -> Value {
            match self {
                Self::Untagged => json!({"type": "ephemeral"}),
                Self::FiveMinutes => json!({"type": "ephemeral", "ttl": "5m"}),
                Self::OneHour => json!({"type": "ephemeral", "ttl": "1h"}),
            }
        }
    }

    fn collect_marker_positions(
        object: &Map<String, Value>,
    ) -> Vec<(String, Value, AnthropicCacheTtl)> {
        let mut out = Vec::new();
        for (section, key) in [("tools", "tools"), ("system", "system")] {
            if let Some(Value::Array(items)) = object.get(key) {
                for (idx, block) in items.iter().enumerate() {
                    if let Some(cc) = block.get("cache_control") {
                        out.push((format!("{section}[{idx}]"), cc.clone(), marker_ttl(cc)));
                    }
                }
            }
        }
        if let Some(Value::Array(messages)) = object.get("messages") {
            for (m_idx, message) in messages.iter().enumerate() {
                if let Some(Value::Array(items)) = message.get("content") {
                    for (b_idx, block) in items.iter().enumerate() {
                        if let Some(cc) = block.get("cache_control") {
                            out.push((
                                format!("messages[{m_idx}].content[{b_idx}]"),
                                cc.clone(),
                                marker_ttl(cc),
                            ));
                        }
                        if let (Some("tool_result"), Some(Value::Array(nested))) = (
                            block.get("type").and_then(Value::as_str),
                            block.get("content"),
                        ) {
                            for (n_idx, item) in nested.iter().enumerate() {
                                if let Some(cc) = item.get("cache_control") {
                                    out.push((
                                        format!(
                                            "messages[{m_idx}].content[{b_idx}].content[{n_idx}]"
                                        ),
                                        cc.clone(),
                                        marker_ttl(cc),
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
        out
    }

    #[test]
    fn prop_anthropic_cache_ttl_and_breakpoint_invariants() {
        let seed = prop_seed();
        eprintln!("prompt_caching prop seed=0x{seed:016x}");
        let cases: usize = std::env::var("MW_PROP_CASES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(400);
        let mut rng = SplitMix64(seed);

        for case in 0..cases {
            let n_tools = rng.next_range(4);
            let n_system = rng.next_range(4);
            let n_msgs = 1 + rng.next_range(5);

            let mut tools: Vec<Value> = (0..n_tools)
                .map(|i| json!({"name": format!("tool_{i}"), "input_schema": {"type": "object"}}))
                .collect();
            let mut system: Vec<Value> = (0..n_system)
                .map(|i| json!({"type": "text", "text": format!("system instruction block {i} with enough tokens for caching")}))
                .collect();
            let mut messages: Vec<Value> = (0..n_msgs)
                .map(|m| {
                    let n_blocks = 1 + rng.next_range(4);
                    let blocks: Vec<Value> = (0..n_blocks)
                        .map(|b| {
                            let kind = rng.next_range(5);
                            if kind == 0 {
                                json!({"type": "thinking", "thinking": "internal thought", "signature": "sig"})
                            } else if kind == 1 {
                                json!({"type": "tool_result", "tool_use_id": format!("t_{m}_{b}"), "content": [
                                    {"type": "text", "text": format!("tool result payload {m}:{b}")}
                                ]})
                            } else {
                                json!({"type": "text", "text": format!("message {m} block {b} conversation payload")})
                            }
                        })
                        .collect();
                    let role = if m % 2 == 0 { "user" } else { "assistant" };
                    json!({"role": role, "content": blocks})
                })
                .collect();

            // Optionally collapse the newest message into a plain string as clients often send.
            if rng.next_range(4) == 0
                && let Some(last) = messages.last_mut()
            {
                last["content"] = json!("final user turn as a plain string with prompt content");
            }

            // Collect all eligible candidate marker slots in exact evaluation order.
            #[derive(Clone, Copy)]
            enum Slot {
                Tool(usize),
                System(usize),
                MsgBlock(usize, usize),
                ToolResultNested(usize, usize, usize),
            }
            let mut slots = Vec::new();
            for t in 0..tools.len() {
                slots.push(Slot::Tool(t));
            }
            for s in 0..system.len() {
                slots.push(Slot::System(s));
            }
            for (m, msg) in messages.iter().enumerate() {
                if let Some(Value::Array(blocks)) = msg.get("content") {
                    for (b, block) in blocks.iter().enumerate() {
                        if markable(block) {
                            slots.push(Slot::MsgBlock(m, b));
                        }
                        if block.get("type").and_then(Value::as_str) == Some("tool_result")
                            && let Some(Value::Array(nested)) = block.get("content")
                        {
                            for n in 0..nested.len() {
                                slots.push(Slot::ToolResultNested(m, b, n));
                            }
                        }
                    }
                }
            }

            // Place 0..=8 distinct client markers across candidate slots with mixed 5m/1h/unset TTLs.
            let target_markers = rng.next_range(9).min(slots.len());
            for i in 0..slots.len() {
                let j = i + rng.next_range(slots.len() - i);
                slots.swap(i, j);
            }
            let chosen = &slots[..target_markers];
            let force_valid_client = rng.next_range(3) == 0;
            let mut saw_five_in_order = false;

            // Sort chosen back into evaluation order if force_valid_client so valid client ordering holds.
            let mut ordered_slots: Vec<Slot> = chosen.to_vec();
            if force_valid_client {
                ordered_slots.truncate(target_markers.min(4));
                ordered_slots.sort_by_key(|slot| match *slot {
                    Slot::Tool(t) => (0usize, t, 0usize, 0usize),
                    Slot::System(s) => (1usize, s, 0usize, 0usize),
                    Slot::MsgBlock(m, b) => (2usize, m, b, 0usize),
                    Slot::ToolResultNested(m, b, n) => (2usize, m, b, n + 1),
                });
            }

            for slot in ordered_slots {
                let kind = if force_valid_client {
                    if saw_five_in_order {
                        if rng.next_range(2) == 0 {
                            ClientMarkerKind::FiveMinutes
                        } else {
                            ClientMarkerKind::Untagged
                        }
                    } else {
                        match rng.next_range(3) {
                            0 => ClientMarkerKind::OneHour,
                            1 => {
                                saw_five_in_order = true;
                                ClientMarkerKind::FiveMinutes
                            }
                            _ => {
                                saw_five_in_order = true;
                                ClientMarkerKind::Untagged
                            }
                        }
                    }
                } else {
                    match rng.next_range(3) {
                        0 => ClientMarkerKind::Untagged,
                        1 => ClientMarkerKind::FiveMinutes,
                        _ => ClientMarkerKind::OneHour,
                    }
                };
                let cc = kind.into_json();
                match slot {
                    Slot::Tool(t) => {
                        tools[t]
                            .as_object_mut()
                            .unwrap()
                            .insert("cache_control".into(), cc);
                    }
                    Slot::System(s) => {
                        system[s]
                            .as_object_mut()
                            .unwrap()
                            .insert("cache_control".into(), cc);
                    }
                    Slot::MsgBlock(m, b) => {
                        // Do not violate Anthropic's rule of putting cache_control both on tool_result and inside it.
                        let block = messages[m]["content"][b].as_object_mut().unwrap();
                        let nested_marked = block
                            .get("content")
                            .and_then(Value::as_array)
                            .is_some_and(|arr| arr.iter().any(is_marked));
                        if !nested_marked {
                            block.insert("cache_control".into(), cc);
                        }
                    }
                    Slot::ToolResultNested(m, b, n) => {
                        let parent_marked = is_marked(&messages[m]["content"][b]);
                        if !parent_marked {
                            messages[m]["content"][b]["content"][n]
                                .as_object_mut()
                                .unwrap()
                                .insert("cache_control".into(), cc);
                        }
                    }
                }
            }

            let mut req_obj = Map::new();
            req_obj.insert("model".into(), json!("claude-sonnet-4-5"));
            req_obj.insert("max_tokens".into(), json!(1024));
            if !tools.is_empty() {
                req_obj.insert("tools".into(), Value::Array(tools));
            }
            if !system.is_empty() {
                req_obj.insert("system".into(), Value::Array(system));
            }
            req_obj.insert("messages".into(), Value::Array(messages));
            let req_val = Value::Object(req_obj);
            let raw = serde_json::to_vec(&req_val).unwrap();

            let input_positions = collect_marker_positions(req_val.as_object().unwrap());
            let input_count = input_positions.len();

            for ttl in [AnthropicCacheTtl::FiveMinutes, AnthropicCacheTtl::OneHour] {
                for defer_to_client in [true, false] {
                    let plan = PromptCachingPlan {
                        min_tokens: 1,
                        ttl,
                        defer_to_client,
                    };
                    let out_bytes = apply(Some(&plan), "/v1/messages", raw.clone());
                    let out_val: Value = serde_json::from_slice(&out_bytes).unwrap();
                    let out_positions = collect_marker_positions(out_val.as_object().unwrap());

                    // Rule (a): never leave client >= 4 markers modified, and never exceed 4 breakpoints when <= 4 input markers.
                    if input_count >= MAX_BREAKPOINTS || (input_count > 0 && defer_to_client) {
                        assert_eq!(
                            out_bytes, raw,
                            "seed=0x{seed:016x} case={case} must preserve body when input_count={input_count} defer={defer_to_client}"
                        );
                        continue;
                    }
                    assert!(
                        out_positions.len() <= MAX_BREAKPOINTS,
                        "seed=0x{seed:016x} case={case} exceeded 4 breakpoints: got {} ({out_positions:?})",
                        out_positions.len()
                    );

                    // Proxy-added markers never precede client markers and never create a 5m -> 1h inversion.
                    if input_count == 0 {
                        assert!(
                            out_positions.windows(2).all(|w| w[0].2 >= w[1].2),
                            "seed=0x{seed:016x} case={case} zero-client output violated monotonic TTL: {out_positions:?}"
                        );
                    } else {
                        assert!(
                            out_positions.len() == input_count
                                || out_positions.len() == input_count + 1,
                            "seed=0x{seed:016x} case={case} unexpected marker delta: in={input_count} out={}",
                            out_positions.len()
                        );
                        // Every existing client marker remains first in identical order and value.
                        for idx in 0..input_count {
                            assert_eq!(
                                out_positions[idx].1, input_positions[idx].1,
                                "seed=0x{seed:016x} case={case} client marker {idx} altered or preceded by proxy marker: in={input_positions:?} out={out_positions:?}"
                            );
                        }
                        if let Some(added) = out_positions.get(input_count) {
                            for earlier in &out_positions[..input_count] {
                                assert!(
                                    earlier.2 >= added.2,
                                    "seed=0x{seed:016x} case={case} proxy added {:?} after earlier {:?}: out={out_positions:?}",
                                    added,
                                    earlier
                                );
                            }
                        }
                    }

                    // Whenever input markers satisfied Anthropic's rules, output satisfies BOTH global invariants unconditionally.
                    let client_valid = input_count <= MAX_BREAKPOINTS
                        && input_positions.windows(2).all(|w| w[0].2 >= w[1].2);
                    if client_valid {
                        assert!(out_positions.len() <= MAX_BREAKPOINTS);
                        assert!(
                            out_positions.windows(2).all(|w| w[0].2 >= w[1].2),
                            "seed=0x{seed:016x} case={case} global monotonic invariant failed: {out_positions:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn stabilize_off_and_caching_off_is_strictly_byte_identical() {
        let raw = br#"{  "model": "claude-sonnet-4", "tools": [{"name": "zeta"}, {"name": "alpha"}], "messages": [{"role": "user", "content": "hello"}]  }"#.to_vec();
        let entry = mw_core::types::ProviderEntry {
            name: "anthropic".into(),
            endpoint: "https://api.anthropic.com".into(),
            format: mw_core::types::ProviderFormat::Anthropic,
            model: "claude-sonnet-4".into(),
            ..Default::default()
        };
        let cfg = mw_core::config::PromptCachingConfig::default();
        assert!(!cfg.enabled);
        assert!(!cfg.stabilize_tool_order);
        let out = apply_to_outgoing_with_config(&entry, "/v1/messages", Some(&cfg), raw.clone());
        assert_eq!(out, raw, "outgoing bytes must be strictly byte-identical");
    }

    #[test]
    fn stabilize_tools_supports_anthropic_openai_chat_and_responses() {
        let mut anthropic = json!({
            "model": "claude-sonnet-4",
            "tools": [
                {"name": "zeta", "input_schema": {"type": "object"}},
                {"name": "alpha", "input_schema": {"type": "object"}, "cache_control": {"type": "ephemeral", "ttl": "1h"}}
            ],
            "messages": [{"role": "user", "content": "hi"}]
        });
        assert!(stabilize_tools(anthropic.as_object_mut().unwrap()));
        assert_eq!(anthropic["tools"][0]["name"], "alpha");
        assert!(anthropic["tools"][0].get("cache_control").is_none());
        assert_eq!(anthropic["tools"][1]["name"], "zeta");
        assert_eq!(
            anthropic["tools"][1]["cache_control"],
            json!({"type": "ephemeral", "ttl": "1h"})
        );

        let mut chat = json!({
            "model": "gpt-5",
            "tools": [
                {"type": "function", "function": {"name": "write_file", "parameters": {}}},
                {"type": "function", "function": {"name": "bash", "parameters": {}}},
                {"type": "function", "function": {"name": "read_file", "parameters": {}}}
            ],
            "messages": [{"role": "user", "content": "hi"}]
        });
        assert!(stabilize_tools(chat.as_object_mut().unwrap()));
        let names: Vec<&str> = chat["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(mw_core::observability::canonical_tool_name)
            .collect();
        assert_eq!(names, vec!["bash", "read_file", "write_file"]);

        let mut responses = json!({
            "model": "gpt-5",
            "tools": [
                {"type": "function", "name": "z_tool", "parameters": {}},
                {"type": "function", "name": "a_tool", "parameters": {}}
            ],
            "input": "hi"
        });
        assert!(stabilize_tools(responses.as_object_mut().unwrap()));
        assert_eq!(responses["tools"][0]["name"], "a_tool");
        assert_eq!(responses["tools"][1]["name"], "z_tool");
    }

    #[test]
    fn prop_stabilize_tool_order_500_case_permutation_sweep() {
        let seed = prop_seed() ^ 0x57AB_1112_0000_0500;
        let mut rng = SplitMix64(seed);
        let cases = 500usize;

        for case in 0..cases {
            let n_tools = 2 + rng.next_range(9);
            let wire_kind = case % 3;

            let base_tools: Vec<Value> = (0..n_tools)
                .map(|i| {
                    let name = format!("tool_{:02}_{}", (i * 7 + case) % 97, i);
                    match wire_kind {
                        0 => json!({
                            "name": name,
                            "description": format!("desc {case}:{i}"),
                            "input_schema": {"type": "object", "properties": {"k": {"type": "string"}}}
                        }),
                        1 => json!({
                            "type": "function",
                            "function": {
                                "name": name,
                                "description": format!("desc {case}:{i}"),
                                "parameters": {"type": "object", "properties": {"k": {"type": "string"}}}
                            }
                        }),
                        _ => json!({
                            "type": "function",
                            "name": name,
                            "description": format!("desc {case}:{i}"),
                            "parameters": {"type": "object", "properties": {"k": {"type": "string"}}}
                        }),
                    }
                })
                .collect();

            let mut perm_a = base_tools.clone();
            let mut perm_b = base_tools.clone();
            for perm in [&mut perm_a, &mut perm_b] {
                for i in 0..perm.len() {
                    let j = i + rng.next_range(perm.len() - i);
                    perm.swap(i, j);
                }
            }

            let trailing_ttl = match rng.next_range(3) {
                0 => None,
                1 => Some(AnthropicCacheTtl::FiveMinutes),
                _ => Some(AnthropicCacheTtl::OneHour),
            };
            if wire_kind == 0
                && let Some(ttl) = trailing_ttl
            {
                for perm in [&mut perm_a, &mut perm_b] {
                    perm.last_mut()
                        .unwrap()
                        .as_object_mut()
                        .unwrap()
                        .insert("cache_control".into(), marker(ttl));
                }
            }

            let build_req = |tools: Vec<Value>| -> Value {
                match wire_kind {
                    0 => {
                        let sys_block = if trailing_ttl == Some(AnthropicCacheTtl::FiveMinutes) {
                            json!([{"type": "text", "text": "System prompt with enough length to pass threshold easily.", "cache_control": {"type": "ephemeral"}}])
                        } else {
                            json!([{"type": "text", "text": "System prompt with enough length to pass threshold easily."}])
                        };
                        json!({
                            "model": "claude-sonnet-4",
                            "max_tokens": 512,
                            "system": sys_block,
                            "tools": tools,
                            "messages": [
                                {"role": "user", "content": "Please inspect the repository and summarize."}
                            ]
                        })
                    }
                    1 => json!({
                        "model": "gpt-5",
                        "tools": tools,
                        "messages": [
                            {"role": "system", "content": "System prompt."},
                            {"role": "user", "content": "Hello"}
                        ]
                    }),
                    _ => json!({
                        "model": "gpt-5",
                        "instructions": "System prompt.",
                        "tools": tools,
                        "input": [{"role": "user", "content": "Hello"}]
                    }),
                }
            };

            let req_a = build_req(perm_a);
            let req_b = build_req(perm_b);
            let plan = PromptCachingPlan {
                min_tokens: 1,
                ttl: if rng.next_range(2) == 0 {
                    AnthropicCacheTtl::FiveMinutes
                } else {
                    AnthropicCacheTtl::OneHour
                },
                defer_to_client: rng.next_range(2) == 0,
            };
            let path = match wire_kind {
                0 => "/v1/messages",
                1 => "/v1/chat/completions",
                _ => "/v1/responses",
            };
            let use_plan = wire_kind == 0 && rng.next_range(2) == 0;
            let out_a: Value = serde_json::from_slice(&apply_with_stabilize(
                use_plan.then_some(&plan),
                true,
                path,
                serde_json::to_vec(&req_a).unwrap(),
            ))
            .unwrap();
            let out_b: Value = serde_json::from_slice(&apply_with_stabilize(
                use_plan.then_some(&plan),
                true,
                path,
                serde_json::to_vec(&req_b).unwrap(),
            ))
            .unwrap();

            let fp_in = mw_core::observability::extract_prefix_fingerprint(
                &req_a,
                "p/m".into(),
                false,
                300,
                1000,
            );
            let fp_a = mw_core::observability::extract_prefix_fingerprint(
                &out_a,
                "p/m".into(),
                false,
                300,
                1000,
            );
            let fp_b = mw_core::observability::extract_prefix_fingerprint(
                &out_b,
                "p/m".into(),
                false,
                300,
                1000,
            );

            assert_eq!(
                fp_a.tools_ordered_sha256, fp_b.tools_ordered_sha256,
                "seed={seed:#x} case={case} wire={wire_kind}: stabilized permutations must yield identical tools_ordered_sha256"
            );
            assert_eq!(
                fp_a.tools_set_sha256, fp_in.tools_set_sha256,
                "seed={seed:#x} case={case} wire={wire_kind}: tool schema multiset must be preserved"
            );
            assert_eq!(
                fp_b.tools_set_sha256, fp_in.tools_set_sha256,
                "seed={seed:#x} case={case} wire={wire_kind}: tool schema multiset must be preserved"
            );

            if wire_kind == 0 {
                for out in [&out_a, &out_b] {
                    let positions = collect_marker_positions(out.as_object().unwrap());
                    assert!(
                        positions.len() <= MAX_BREAKPOINTS,
                        "seed={seed:#x} case={case}: exceeded 4 breakpoints: {positions:?}"
                    );
                    assert!(
                        positions.windows(2).all(|w| w[0].2 >= w[1].2),
                        "seed={seed:#x} case={case}: violated monotonic TTL order: {positions:?}"
                    );
                    if let Some(ttl) = trailing_ttl {
                        let last_tool = out["tools"].as_array().unwrap().last().unwrap();
                        assert!(
                            last_tool.get("cache_control").is_some(),
                            "seed={seed:#x} case={case}: trailing tool breakpoint must migrate to new last tool (ttl={ttl:?})"
                        );
                    }
                }
            }
        }
    }
}
