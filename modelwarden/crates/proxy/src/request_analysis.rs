use mw_core::{
    config::ModelWardenConfig,
    types::{ProviderEntry, RouteProviderDiscoverySnapshot},
};
use serde_json::Value;

use crate::failover_log::{RequestCapability, StrictField};
use crate::protocol_bridge::WireProtocol;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ImageCapabilityTier {
    Capable,
    Unknown,
    Incapable,
}

/// Discovery belongs to the one admitted binding; unrelated rows cannot lend support.
fn known_discovery<'a>(
    entry: &ProviderEntry,
    discovery: Option<&'a RouteProviderDiscoverySnapshot>,
) -> Option<&'a RouteProviderDiscoverySnapshot> {
    let paired = discovery.filter(|snapshot| {
        snapshot.provider_ref == entry.name && snapshot.priority == entry.priority
    });
    debug_assert!(
        discovery.is_none() || paired.is_some(),
        "discovery snapshot must belong to the admitted binding"
    );
    paired.filter(|snapshot| {
        snapshot.observation_status == mw_core::types::DiscoveryObservationStatus::Known
    })
}

pub(crate) fn image_capability_tier(
    config: &ModelWardenConfig,
    entry: &ProviderEntry,
    discovery: Option<&RouteProviderDiscoverySnapshot>,
) -> ImageCapabilityTier {
    let discovery = known_discovery(entry, discovery);
    if entry.account_ref.is_none() {
        return ImageCapabilityTier::Incapable;
    }
    match capability_tier_for_model(config, &entry.name) {
        ImageCapabilityTier::Unknown => discovery
            .and_then(|snapshot| snapshot.capabilities.as_ref())
            .and_then(|capabilities| capabilities.pointer("/input/image"))
            .and_then(Value::as_bool)
            .map_or(ImageCapabilityTier::Unknown, |supported| {
                if supported {
                    ImageCapabilityTier::Capable
                } else {
                    ImageCapabilityTier::Incapable
                }
            }),
        declared => declared,
    }
}

/// Does any part carry a block of type `ty`, descending ONE level into
/// Anthropic `tool_result.content[]` arrays? D4 caps nesting at this depth:
/// tool results are machine-generated data whose inner images must join the
/// historical pool, but deeper shapes are out of scope.
fn parts_have_type(parts: &[Value], ty: &str) -> bool {
    parts.iter().any(|part| {
        let direct = part.get("type").and_then(Value::as_str) == Some(ty);
        let nested = part.get("type").and_then(Value::as_str) == Some("tool_result")
            && part
                .get("content")
                .and_then(Value::as_array)
                .is_some_and(|inner| parts_have_type(inner, ty));
        direct || nested
    })
}

fn content_parts_have_type(item: &Value, ty: &str) -> bool {
    item.get("content")
        .and_then(Value::as_array)
        .is_some_and(|content| parts_have_type(content, ty))
}

/// Remove image blocks from a `tool_result` block's inner content array,
/// preserving sibling (text) blocks. D4 caps nesting at exactly this level.
fn strip_tool_result_inner_images(part: &mut Value, image_type: &str) {
    if part.get("type").and_then(Value::as_str) != Some("tool_result") {
        return;
    }
    let Some(inner) = part.get_mut("content").and_then(Value::as_array_mut) else {
        return;
    };
    inner.retain(|p| p.get("type").and_then(Value::as_str) != Some(image_type));
}

pub(crate) fn request_has_images(protocol: WireProtocol, body: &Value) -> bool {
    let image_type = match protocol {
        WireProtocol::ChatCompletions => "image_url",
        WireProtocol::Messages => "image",
        WireProtocol::Responses => "input_image",
    };
    match protocol {
        WireProtocol::ChatCompletions | WireProtocol::Messages => body
            .get("messages")
            .and_then(Value::as_array)
            .is_some_and(|messages| {
                messages
                    .iter()
                    .any(|item| content_parts_have_type(item, image_type))
            }),
        WireProtocol::Responses => {
            body.get("input")
                .and_then(Value::as_array)
                .is_some_and(|input| {
                    input.iter().any(|item| {
                        content_parts_have_type(item, image_type)
                            || item.get("type").and_then(Value::as_str) == Some(image_type)
                    })
                })
        }
    }
}

/// Does the request carry tool definitions? Chat Completions also accepted
/// the legacy top-level `functions` array.
pub(crate) fn request_has_tool_definitions(body: &Value) -> bool {
    ["tools", "functions"].iter().any(|field| {
        body.get(*field)
            .and_then(Value::as_array)
            .is_some_and(|items| !items.is_empty())
    })
}

/// Does the request carry a document/file part? The wire type differs by
/// protocol; [`content_parts_have_type`] also descends one level into
/// Anthropic `tool_result.content[]`, matching the image detector.
pub(crate) fn request_has_documents(protocol: WireProtocol, body: &Value) -> bool {
    let file_type = match protocol {
        WireProtocol::ChatCompletions => "file",
        WireProtocol::Messages => "document",
        WireProtocol::Responses => "input_file",
    };
    match protocol {
        WireProtocol::ChatCompletions | WireProtocol::Messages => body
            .get("messages")
            .and_then(Value::as_array)
            .is_some_and(|messages| {
                messages
                    .iter()
                    .any(|item| content_parts_have_type(item, file_type))
            }),
        WireProtocol::Responses => {
            body.get("input")
                .and_then(Value::as_array)
                .is_some_and(|input| {
                    input.iter().any(|item| {
                        content_parts_have_type(item, file_type)
                            || item.get("type").and_then(Value::as_str) == Some(file_type)
                    })
                })
        }
    }
}

/// The capabilities a client request needs from every binding it may use.
/// Empty when the request needs neither tool definitions nor document input.
pub(crate) fn request_required_capabilities(
    protocol: WireProtocol,
    body: Option<&Value>,
) -> Vec<crate::failover_log::RequestCapability> {
    use crate::failover_log::RequestCapability;
    let Some(body) = body else {
        return Vec::new();
    };
    let mut needed = Vec::new();
    if request_has_tool_definitions(body) {
        needed.push(RequestCapability::Tools);
    }
    if request_has_documents(protocol, body) {
        needed.push(RequestCapability::Documents);
    }
    needed
}

/// Determine the index range of the latest user segment in a Responses
/// `input` array.  The latest user segment is the trailing contiguous
/// run of direct (role-less, non-function) items after the last
/// boundary (any role-bearing or function_call/function_call_output
/// item).  If no direct items follow the last boundary, and that
/// boundary is a `role=user` message, the segment is that message
/// alone.  If there are no boundaries at all, all items form the
/// segment.
fn responses_latest_user_segment_range(input: &[Value]) -> Option<std::ops::Range<usize>> {
    if input.is_empty() {
        return None;
    }
    fn is_boundary(item: &Value) -> bool {
        item.get("role").is_some()
            || matches!(
                item.get("type").and_then(Value::as_str),
                Some("function_call") | Some("function_call_output")
            )
    }
    fn is_direct(item: &Value) -> bool {
        item.get("role").is_none()
            && !matches!(
                item.get("type").and_then(Value::as_str),
                Some("function_call") | Some("function_call_output")
            )
    }
    let last_boundary = input.iter().rposition(is_boundary);
    match last_boundary {
        None => Some(0..input.len()),
        Some(boundary_idx) => {
            let direct_start = boundary_idx + 1;
            if direct_start >= input.len() {
                if input[boundary_idx].get("role").and_then(Value::as_str) == Some("user") {
                    return Some(boundary_idx..boundary_idx + 1);
                }
                return None;
            }
            let end = (direct_start..input.len())
                .take_while(|&i| is_direct(&input[i]))
                .last()
                .map(|i| i + 1)
                .unwrap_or(direct_start);
            if end > direct_start {
                Some(direct_start..end)
            } else if input[boundary_idx].get("role").and_then(Value::as_str) == Some("user") {
                Some(boundary_idx..boundary_idx + 1)
            } else {
                None
            }
        }
    }
}

pub(crate) fn body_has_current_message_image(protocol: WireProtocol, body: &Value) -> bool {
    let image_type = match protocol {
        WireProtocol::ChatCompletions => "image_url",
        WireProtocol::Messages => "image",
        WireProtocol::Responses => "input_image",
    };
    // Deliberately TOP-LEVEL ONLY (no tool_result descent): per D2d,
    // tool-derived images are machine-generated historical data and never
    // satisfy the current-message requirement — not even when the
    // tool_result sits inside the latest user message.
    let content_has_image = |item: &Value| {
        item.get("content")
            .and_then(Value::as_array)
            .is_some_and(|content| {
                content
                    .iter()
                    .any(|part| part.get("type").and_then(Value::as_str) == Some(image_type))
            })
    };
    let item_has_direct_image =
        |item: &Value| item.get("type").and_then(Value::as_str) == Some(image_type);
    match protocol {
        WireProtocol::ChatCompletions | WireProtocol::Messages => body
            .get("messages")
            .and_then(Value::as_array)
            .and_then(|messages| {
                messages
                    .iter()
                    .rev()
                    .find(|item| item.get("role").and_then(Value::as_str) == Some("user"))
            })
            .is_some_and(content_has_image),
        WireProtocol::Responses => {
            body.get("input")
                .and_then(Value::as_array)
                .is_some_and(|input| {
                    let Some(range) = responses_latest_user_segment_range(input) else {
                        return false;
                    };
                    input[range]
                        .iter()
                        .any(|item| content_has_image(item) || item_has_direct_image(item))
                })
        }
    }
}

pub(crate) fn strip_historical_images(protocol: WireProtocol, body: &Value) -> Value {
    let mut stripped = body.clone();
    let image_type = match protocol {
        WireProtocol::ChatCompletions => "image_url",
        WireProtocol::Messages => "image",
        WireProtocol::Responses => "input_image",
    };
    // D4: for Messages, also descend into tool_result blocks and remove
    // nested image blocks while preserving their sibling (text) content.
    let strip_nested_tool_results = protocol == WireProtocol::Messages;
    let strip_item_images = |item: &mut Value| {
        let Some(content) = item.get_mut("content").and_then(Value::as_array_mut) else {
            return;
        };
        if strip_nested_tool_results {
            for part in content.iter_mut() {
                strip_tool_result_inner_images(part, image_type);
            }
        }
        content.retain(|part| part.get("type").and_then(Value::as_str) != Some(image_type));
    };
    let items = match protocol {
        WireProtocol::ChatCompletions | WireProtocol::Messages => stripped.get_mut("messages"),
        WireProtocol::Responses => stripped.get_mut("input"),
    };
    let Some(items) = items.and_then(Value::as_array_mut) else {
        return stripped;
    };
    let preserve_range = match protocol {
        WireProtocol::ChatCompletions | WireProtocol::Messages => {
            let latest_user_index = items
                .iter()
                .rposition(|item| item.get("role").and_then(Value::as_str) == Some("user"));
            latest_user_index.map(|i| i..i + 1)
        }
        WireProtocol::Responses => responses_latest_user_segment_range(items),
    };
    let Some(preserve_range) = preserve_range else {
        for index in (0..items.len()).rev() {
            if protocol == WireProtocol::Responses
                && items[index].get("role").is_none()
                && items[index].get("type").and_then(Value::as_str) == Some(image_type)
            {
                items.remove(index);
            } else {
                strip_item_images(&mut items[index]);
            }
        }
        return stripped;
    };
    for index in (0..items.len()).rev() {
        if preserve_range.contains(&index) {
            // The latest user segment is protected EXCEPT for its
            // tool_result blocks: tool-derived images are historical data
            // regardless of position (D2d), so they are stripped here too,
            // with every other part left byte-equal.
            if strip_nested_tool_results {
                strip_latest_user_nested_tool_images(&mut items[index], image_type);
            }
            continue;
        }
        if protocol == WireProtocol::Responses
            && items[index].get("role").is_none()
            && items[index].get("type").and_then(Value::as_str) == Some(image_type)
        {
            items.remove(index);
        } else {
            strip_item_images(&mut items[index]);
        }
    }
    stripped
}

/// Preserve-range-safe mutation for the latest user segment: descend into
/// `tool_result` blocks ONLY and drop their nested image blocks. Direct
/// parts (text and any direct images the client attached this turn) stay
/// exactly as received.
fn strip_latest_user_nested_tool_images(item: &mut Value, image_type: &str) {
    let Some(content) = item.get_mut("content").and_then(Value::as_array_mut) else {
        return;
    };
    for part in content.iter_mut() {
        if part.get("type").and_then(Value::as_str) == Some("tool_result") {
            strip_tool_result_inner_images(part, image_type);
        }
    }
}

/// Resolve a model binding's image tier for the shared entry classifier.
fn capability_tier_for_model(config: &ModelWardenConfig, name: &str) -> ImageCapabilityTier {
    let Some(model) = config.provider_models.get(name) else {
        return ImageCapabilityTier::Incapable;
    };
    match &model.capabilities {
        None => ImageCapabilityTier::Unknown,
        Some(capabilities) => match capabilities.input.as_ref() {
            Some(input) if input.image => ImageCapabilityTier::Capable,
            Some(_) => ImageCapabilityTier::Incapable,
            None => ImageCapabilityTier::Unknown,
        },
    }
}

/// One binding's explicit answer for a request capability: the operator's
/// declaration first, then an authenticated Known discovery snapshot. `None`
/// means neither source answered, which request-time filtering treats as
/// capable (never drop a binding that simply did not report).
fn binding_capability(
    config: &ModelWardenConfig,
    entry: &ProviderEntry,
    discovery: Option<&RouteProviderDiscoverySnapshot>,
    declared: impl Fn(&mw_core::config::CapabilityDeclaration) -> Option<bool>,
    pointer: &str,
) -> Option<bool> {
    if let Some(value) = config
        .provider_models
        .get(&entry.name)
        .and_then(|model| model.capabilities.as_ref())
        .and_then(declared)
    {
        return Some(value);
    }
    known_discovery(entry, discovery)
        .and_then(|snapshot| snapshot.capabilities.as_ref())
        .and_then(|capabilities| capabilities.pointer(pointer))
        .and_then(Value::as_bool)
}

fn capability_support(
    config: &ModelWardenConfig,
    entry: &ProviderEntry,
    discovery: Option<&RouteProviderDiscoverySnapshot>,
    capability: crate::failover_log::RequestCapability,
) -> Option<bool> {
    use crate::failover_log::RequestCapability;
    match capability {
        RequestCapability::Tools => binding_capability(
            config,
            entry,
            discovery,
            |declared| declared.toolcall,
            "/toolcall",
        ),
        RequestCapability::Documents => binding_capability(
            config,
            entry,
            discovery,
            |declared| declared.input.as_ref().map(|input| input.pdf),
            "/input/pdf",
        ),
    }
}

/// One binding's explicit answer for the parameters forward time can drop:
/// the operator declaration first, then a Known discovery snapshot. `None`
/// means unknown, and forward keeps the parameter.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct BindingParameterSupport {
    pub temperature: Option<bool>,
    pub parallel_tool_calls: Option<bool>,
    pub verbosity: Option<bool>,
}

impl BindingParameterSupport {
    /// True when at least one parameter must be dropped for this binding.
    pub(crate) fn has_drops(&self) -> bool {
        self.temperature == Some(false)
            || self.parallel_tool_calls == Some(false)
            || self.verbosity == Some(false)
    }
}

/// Resolve the parameters this binding explicitly cannot take. Same source
/// order as [`binding_capability`]: operator declaration first, then the
/// Known discovery snapshot. Web search has no single request parameter (it
/// is a `tools` entry / `web_search_options` object), so it is not dropped.
pub(crate) fn binding_parameter_support(
    config: &ModelWardenConfig,
    entry: &ProviderEntry,
    discovery: Option<&RouteProviderDiscoverySnapshot>,
) -> BindingParameterSupport {
    BindingParameterSupport {
        temperature: binding_capability(
            config,
            entry,
            discovery,
            |declared| declared.temperature,
            "/temperature",
        ),
        parallel_tool_calls: binding_capability(
            config,
            entry,
            discovery,
            |declared| declared.parallel_tool_calls,
            "/parallel_tool_calls",
        ),
        verbosity: binding_capability(
            config,
            entry,
            discovery,
            |declared| declared.verbosity,
            "/verbosity",
        ),
    }
}

/// Advisory only: unsupported ordinary capabilities never remove the sole binding.
pub(crate) struct CapabilityWarning {
    pub required: Vec<RequestCapability>,
}

pub(crate) fn capability_warning(
    config: &ModelWardenConfig,
    entry: Option<&ProviderEntry>,
    discovery: Option<&RouteProviderDiscoverySnapshot>,
    protocol: WireProtocol,
    body: Option<&Value>,
) -> Option<CapabilityWarning> {
    let required = request_required_capabilities(protocol, body);
    if required.is_empty() {
        return None;
    }
    let unsupported = entry.is_none_or(|entry| {
        required.iter().copied().any(|capability| {
            capability_support(config, entry, discovery, capability) == Some(false)
        })
    });
    unsupported.then_some(CapabilityWarning { required })
}

/// The strict structured-output guarantee a client request asks for, read from
/// the client body on the client's own wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StrictStructuredOutput {
    /// No structured-output request, `strict: false`, `strict: null` or an
    /// absent `strict`: best effort, forwarded exactly as before.
    BestEffort,
    /// `strict: true`: the request demands a guarantee.
    Required { field: StrictField },
    /// `strict` carried a non-boolean value (`"true"`, `1`, `{}`). Refused,
    /// never coerced into either mode.
    NonBoolean { field: StrictField },
}

/// Detect the strict structured-output requirement in a client body.
///
/// Only a boolean `true` demands a guarantee; `false`, `null` and an absent
/// field leave today's best-effort behaviour untouched. A non-boolean value is
/// its own outcome so the caller can refuse it instead of guessing.
pub(crate) fn strict_structured_output(
    protocol: WireProtocol,
    body: &Value,
) -> StrictStructuredOutput {
    let (format_pointer, strict_pointer, field) = match protocol {
        WireProtocol::Responses => (
            "/text/format",
            "/text/format/strict",
            StrictField::ResponsesTextFormat,
        ),
        WireProtocol::ChatCompletions => (
            "/response_format",
            "/response_format/json_schema/strict",
            StrictField::ChatResponseFormat,
        ),
        // The Messages wire has no response-format field, so a Messages client
        // cannot ask for a strict JSON schema.
        WireProtocol::Messages => return StrictStructuredOutput::BestEffort,
    };
    let Some(format) = body.pointer(format_pointer).and_then(Value::as_object) else {
        return StrictStructuredOutput::BestEffort;
    };
    if format.get("type").and_then(Value::as_str) != Some("json_schema") {
        return StrictStructuredOutput::BestEffort;
    }
    match body.pointer(strict_pointer) {
        None | Some(Value::Null) | Some(Value::Bool(false)) => StrictStructuredOutput::BestEffort,
        Some(Value::Bool(true)) => StrictStructuredOutput::Required { field },
        Some(_) => StrictStructuredOutput::NonBoolean { field },
    }
}

/// How well one binding can guarantee a strict structured-output request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StrictBindingSupport {
    /// The binding receives the client's Responses body on its own wire,
    /// unchanged **and on a native Responses endpoint**: a Responses-wire entry
    /// whose base URL is OpenAI's own API
    /// ([`crate::forward::endpoint_is_enforced_openai_api`]) or that the
    /// operator's ChatGPT trust policy marked as a subscription backend
    /// ([`crate::forward::is_chatgpt_subscription_backend`], from
    /// `route::provider_entries`). Nothing is translated, so the upstream reads
    /// `text.format` exactly as sent; such a binding is never filtered. Any
    /// other Responses-wire host is `Unknown` — a local or custom
    /// Responses-compatible server proves nothing about `strict` (C2).
    PassThrough,
    /// A Chat-wire OpenAI-format binding on OpenAI's own HTTPS API base
    /// (`https://api.openai.com`, default port, no userinfo), the one upstream
    /// whose structured outputs honour `strict`
    /// (<https://platform.openai.com/docs/guides/structured-outputs>). The check
    /// is on the parsed URL ([`crate::forward::endpoint_is_enforced_openai_api`]),
    /// never on the binding's name, alias or display label.
    Enforced,
    /// Everything else: DeepSeek, CommandCode, OpenRouter, Mistral, Ollama,
    /// Anthropic, native Gemini, any custom or look-alike URL, and any binding
    /// whose response format the bridge would have to translate.
    Unknown,
}

/// Classify one binding for a strict structured-output request.
///
/// Deliberately built in, with no configuration field: no toggle may turn an
/// unproved claim into an enforced one.
///
/// A Responses client reaches an enforced Chat binding through the Phase B
/// `text.format` map (`protocol_bridge::responses_text_to_chat`), which copies
/// `strict` into `response_format.json_schema.strict` verbatim — so the
/// guarantee survives the bridge. The filter only consults this classifier for
/// a request that actually carries `strict: true`, so the pair is admitted
/// exactly when the bridged body carries `strict: true`.
///
/// A Messages-wire binding is never `Enforced`, whatever its host: the Messages
/// map refuses `strict: true` rather than pretending to keep it.
pub(crate) fn strict_binding_support(
    entry: &ProviderEntry,
    client_protocol: WireProtocol,
) -> StrictBindingSupport {
    let provider_protocol = crate::protocol_bridge::effective_provider_protocol(entry);
    if client_protocol == WireProtocol::Responses
        && provider_protocol == WireProtocol::Responses
        && (crate::forward::endpoint_is_enforced_openai_api(&entry.endpoint)
            || crate::forward::is_chatgpt_subscription_backend(entry))
    {
        return StrictBindingSupport::PassThrough;
    }
    if provider_protocol == WireProtocol::ChatCompletions
        && entry.format == mw_core::types::ProviderFormat::OpenAI
        && crate::forward::endpoint_is_enforced_openai_api(&entry.endpoint)
    {
        return StrictBindingSupport::Enforced;
    }
    StrictBindingSupport::Unknown
}

/// A required strict guarantee fails closed; other forms keep downstream handling.
pub(crate) fn check_strict_binding(
    client_protocol: WireProtocol,
    entry: Option<&ProviderEntry>,
    body: Option<&Value>,
) -> Result<(), StrictField> {
    let Some(body) = body else {
        return Ok(());
    };
    let StrictStructuredOutput::Required { field } =
        strict_structured_output(client_protocol, body)
    else {
        return Ok(());
    };
    if entry.is_some_and(|entry| {
        matches!(
            strict_binding_support(entry, client_protocol),
            StrictBindingSupport::PassThrough | StrictBindingSupport::Enforced
        )
    }) {
        Ok(())
    } else {
        Err(field)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn detects_images_in_each_supported_protocol() {
        let chat = json!({
            "messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": "https://example.test/image.png"}}]}]
        });
        let messages = json!({
            "messages": [{"role": "user", "content": [{"type": "image", "source": {"type": "base64", "data": "abc"}}]}]
        });
        let responses = json!({
            "input": [{"role": "user", "content": [{"type": "input_image", "image_url": "https://example.test/image.png"}]}]
        });

        assert!(request_has_images(WireProtocol::ChatCompletions, &chat));
        assert!(request_has_images(WireProtocol::Messages, &messages));
        assert!(request_has_images(WireProtocol::Responses, &responses));
    }

    #[test]
    fn string_content_and_input_do_not_count_as_images() {
        let chat = json!({"messages": [{"role": "user", "content": "image_url"}]});
        let messages = json!({"messages": [{"role": "user", "content": "image"}]});
        let responses = json!({"input": "input_image"});

        assert!(!request_has_images(WireProtocol::ChatCompletions, &chat));
        assert!(!request_has_images(WireProtocol::Messages, &messages));
        assert!(!request_has_images(WireProtocol::Responses, &responses));
    }

    #[test]
    fn video_only_requests_are_not_images_and_remain_unchanged() {
        for (protocol, body) in [
            (
                WireProtocol::ChatCompletions,
                json!({
                    "messages": [{"role": "user", "content": [{
                        "type": "video_url", "video_url": {"url": "data:video/mp4;base64,AAA"}
                    }]}]
                }),
            ),
            (
                WireProtocol::Messages,
                json!({
                    "messages": [{"role": "user", "content": [{
                        "type": "video", "source": {"type": "base64", "media_type": "video/mp4", "data": "AAA"}
                    }]}]
                }),
            ),
            (
                WireProtocol::Responses,
                json!({
                    "input": [{"role": "user", "content": [{
                        "type": "input_video", "video_url": "data:video/mp4;base64,AAA"
                    }]}]
                }),
            ),
        ] {
            assert!(!request_has_images(protocol, &body));
            assert!(!body_has_current_message_image(protocol, &body));
            assert_eq!(strip_historical_images(protocol, &body), body);
        }
    }

    #[test]
    fn current_message_detection_uses_the_last_user_message() {
        let chat = json!({
            "messages": [
                {"role": "user", "content": [{"type": "image_url", "image_url": {"url": "old"}}]},
                {"role": "user", "content": "latest"},
                {"role": "assistant", "content": [{"type": "image_url", "image_url": {"url": "assistant"}}]},
                {"role": "tool", "content": "result"}
            ]
        });
        let messages = json!({
            "messages": [
                {"role": "user", "content": [{"type": "image", "source": {"type": "base64", "data": "old"}}]},
                {"role": "user", "content": [{"type": "text", "text": "latest"}]},
                {"role": "assistant", "content": [{"type": "image", "source": {"type": "base64", "data": "assistant"}}]}
            ]
        });
        let responses = json!({
            "input": [
                {"role": "user", "content": [{"type": "input_image", "image_url": "old"}]},
                {"type": "function_call_output", "call_id": "call_1", "output": "result"},
                {"role": "user", "content": [{"type": "input_text", "text": "latest"}]},
                {"role": "assistant", "content": [{"type": "input_image", "image_url": "assistant"}]}
            ]
        });

        assert!(!body_has_current_message_image(
            WireProtocol::ChatCompletions,
            &chat
        ));
        assert!(!body_has_current_message_image(
            WireProtocol::Messages,
            &messages
        ));
        assert!(!body_has_current_message_image(
            WireProtocol::Responses,
            &responses
        ));
    }

    #[test]
    fn current_message_detection_supports_each_protocol_and_direct_responses_input() {
        let chat = json!({
            "messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": "current"}}]}]
        });
        let messages = json!({
            "messages": [{"role": "user", "content": [{"type": "image", "source": {"type": "base64", "data": "current"}}]}]
        });
        let responses = json!({
            "input": [{"role": "user", "content": [{"type": "input_image", "image_url": "current"}]}]
        });
        let direct_responses = json!({
            "input": [{"type": "input_text", "text": "current"}, {"type": "input_image", "image_url": "current"}]
        });
        let direct_image = json!({
            "input": [{"type": "input_image", "image_url": "current"}]
        });

        assert!(body_has_current_message_image(
            WireProtocol::ChatCompletions,
            &chat
        ));
        assert!(body_has_current_message_image(
            WireProtocol::Messages,
            &messages
        ));
        assert!(body_has_current_message_image(
            WireProtocol::Responses,
            &responses
        ));
        assert!(body_has_current_message_image(
            WireProtocol::Responses,
            &direct_responses
        ));
        assert_eq!(
            strip_historical_images(WireProtocol::Responses, &direct_responses),
            direct_responses
        );
        assert!(body_has_current_message_image(
            WireProtocol::Responses,
            &direct_image
        ));
        assert_eq!(
            strip_historical_images(WireProtocol::Responses, &direct_image),
            direct_image
        );
    }

    #[test]
    fn responses_historical_direct_image_is_not_current_and_is_stripped() {
        let body = json!({
            "input": [
                {"type": "input_image", "image_url": "historical"},
                {"role": "user", "content": [{"type": "input_text", "text": "latest"}]}
            ]
        });

        assert!(request_has_images(WireProtocol::Responses, &body));
        assert!(!body_has_current_message_image(
            WireProtocol::Responses,
            &body
        ));
        assert_eq!(
            strip_historical_images(WireProtocol::Responses, &body),
            json!({
                "input": [
                    {"role": "user", "content": [{"type": "input_text", "text": "latest"}]}
                ]
            })
        );
    }

    #[test]
    fn responses_mixed_role_image_then_direct_text_is_current_text_only() {
        let body = json!({
            "input": [
                {"role": "user", "content": [{"type": "input_image", "image_url": "old"}]},
                {"type": "input_text", "text": "latest direct text"}
            ]
        });
        assert!(request_has_images(WireProtocol::Responses, &body));
        assert!(!body_has_current_message_image(
            WireProtocol::Responses,
            &body
        ));
        let stripped = strip_historical_images(WireProtocol::Responses, &body);
        assert_eq!(
            stripped,
            json!({
                "input": [
                    {"role": "user", "content": []},
                    {"type": "input_text", "text": "latest direct text"}
                ]
            })
        );
    }

    #[test]
    fn responses_mixed_role_text_then_direct_image_is_current_image() {
        let body = json!({
            "input": [
                {"role": "user", "content": [{"type": "input_text", "text": "old message"}]},
                {"type": "input_image", "image_url": "https://example.test/current.png"}
            ]
        });
        assert!(request_has_images(WireProtocol::Responses, &body));
        assert!(body_has_current_message_image(
            WireProtocol::Responses,
            &body
        ));
        let stripped = strip_historical_images(WireProtocol::Responses, &body);
        assert_eq!(
            stripped,
            json!({
                "input": [
                    {"role": "user", "content": [{"type": "input_text", "text": "old message"}]},
                    {"type": "input_image", "image_url": "https://example.test/current.png"}
                ]
            })
        );
    }

    #[test]
    fn responses_direct_image_after_role_user_image_is_current() {
        let body = json!({
            "input": [
                {"role": "user", "content": [{"type": "input_image", "image_url": "old"}]},
                {"type": "input_image", "image_url": "https://example.test/current.png"}
            ]
        });
        assert!(body_has_current_message_image(
            WireProtocol::Responses,
            &body
        ));
        let stripped = strip_historical_images(WireProtocol::Responses, &body);
        assert_eq!(
            stripped,
            json!({
                "input": [
                    {"role": "user", "content": []},
                    {"type": "input_image", "image_url": "https://example.test/current.png"}
                ]
            })
        );
    }

    #[test]
    fn responses_segment_boundary_stops_at_function_call() {
        let body = json!({
            "input": [
                {"role": "user", "content": [{"type": "input_text", "text": "old"}]},
                {"type": "function_call", "name": "tool", "call_id": "c1", "arguments": "{}"},
                {"type": "function_call_output", "call_id": "c1", "output": "result"},
                {"type": "input_image", "image_url": "https://example.test/current.png"}
            ]
        });
        assert!(body_has_current_message_image(
            WireProtocol::Responses,
            &body
        ));
        let stripped = strip_historical_images(WireProtocol::Responses, &body);
        assert_eq!(
            stripped.pointer("/input/0/content/0/type"),
            Some(&json!("input_text"))
        );
        assert_eq!(
            stripped.pointer("/input/3/type"),
            Some(&json!("input_image"))
        );
    }

    #[test]
    fn responses_no_role_items_direct_only_preserves_all() {
        let body = json!({
            "input": [
                {"type": "input_text", "text": "hello"},
                {"type": "input_image", "image_url": "https://example.test/img.png"}
            ]
        });
        assert!(body_has_current_message_image(
            WireProtocol::Responses,
            &body
        ));
        assert_eq!(
            strip_historical_images(WireProtocol::Responses, &body),
            body
        );
    }

    #[test]
    fn responses_mixed_role_text_then_direct_text_no_image_not_current() {
        let body = json!({
            "input": [
                {"role": "user", "content": [{"type": "input_image", "image_url": "old"}]},
                {"type": "input_text", "text": "follow up"},
                {"type": "input_text", "text": "more text"}
            ]
        });
        assert!(!body_has_current_message_image(
            WireProtocol::Responses,
            &body
        ));
    }

    #[test]
    fn responses_terminal_function_call_output_strips_all_images() {
        let body = json!({
            "input": [
                {"role": "user", "content": [
                    {"type": "input_text", "text": "describe"},
                    {"type": "input_image", "image_url": "https://example.test/old.png"}
                ]},
                {"type": "function_call", "name": "tool", "call_id": "c1", "arguments": "{}"},
                {"type": "function_call_output", "call_id": "c1", "output": "result"}
            ]
        });
        assert!(request_has_images(WireProtocol::Responses, &body));
        assert!(!body_has_current_message_image(
            WireProtocol::Responses,
            &body
        ));
        let stripped = strip_historical_images(WireProtocol::Responses, &body);
        assert_eq!(
            stripped.pointer("/input/0/content/0/type"),
            Some(&json!("input_text"))
        );
        assert_eq!(stripped.pointer("/input/0/content/1"), None);
        assert_eq!(
            stripped.pointer("/input/1/type"),
            Some(&json!("function_call"))
        );
        assert_eq!(
            stripped.pointer("/input/2/type"),
            Some(&json!("function_call_output"))
        );
        assert_eq!(stripped.pointer("/input/2/output"), Some(&json!("result")));
    }

    #[test]
    fn responses_terminal_assistant_strips_all_images() {
        let body = json!({
            "input": [
                {"role": "user", "content": [
                    {"type": "input_text", "text": "describe"},
                    {"type": "input_image", "image_url": "https://example.test/old.png"}
                ]},
                {"role": "assistant", "content": [
                    {"type": "output_text", "text": "here is the answer"}
                ]}
            ]
        });
        assert!(request_has_images(WireProtocol::Responses, &body));
        assert!(!body_has_current_message_image(
            WireProtocol::Responses,
            &body
        ));
        let stripped = strip_historical_images(WireProtocol::Responses, &body);
        assert_eq!(
            stripped.pointer("/input/0/content/0/type"),
            Some(&json!("input_text"))
        );
        assert_eq!(stripped.pointer("/input/0/content/1"), None);
        assert_eq!(stripped.pointer("/input/1/role"), Some(&json!("assistant")));
        assert_eq!(
            stripped.pointer("/input/1/content/0/type"),
            Some(&json!("output_text"))
        );
        assert_eq!(
            stripped.pointer("/input/1/content/0/text"),
            Some(&json!("here is the answer"))
        );
    }

    #[test]
    fn responses_terminal_function_call_output_with_direct_image_strips_all() {
        let body = json!({
            "input": [
                {"type": "input_image", "image_url": "https://example.test/direct.png"},
                {"type": "function_call", "name": "tool", "call_id": "c1", "arguments": "{}"},
                {"type": "function_call_output", "call_id": "c1", "output": "result"}
            ]
        });
        assert!(request_has_images(WireProtocol::Responses, &body));
        assert!(!body_has_current_message_image(
            WireProtocol::Responses,
            &body
        ));
        let stripped = strip_historical_images(WireProtocol::Responses, &body);
        assert!(stripped.pointer("/input").is_some());
        assert_eq!(
            stripped.pointer("/input/0/type"),
            Some(&json!("function_call"))
        );
        assert_eq!(
            stripped.pointer("/input/1/type"),
            Some(&json!("function_call_output"))
        );
        assert_eq!(stripped.pointer("/input/2"), None);
    }

    #[test]
    fn responses_no_segment_preserves_non_image_direct_items() {
        let body = json!({
            "input": [
                {"role": "user", "content": [{"type": "input_image", "image_url": "old"}]},
                {"role": "assistant", "content": [{"type": "output_text", "text": "reply"}]},
                {"type": "input_text", "text": "orphan direct text"},
                {"type": "function_call_output", "call_id": "c1", "output": "done"}
            ]
        });
        assert!(!body_has_current_message_image(
            WireProtocol::Responses,
            &body
        ));
        let stripped = strip_historical_images(WireProtocol::Responses, &body);
        assert_eq!(stripped.pointer("/input/0/content"), Some(&json!([])));
        assert_eq!(
            stripped.pointer("/input/1/content/0/type"),
            Some(&json!("output_text"))
        );
        assert_eq!(
            stripped.pointer("/input/2/type"),
            Some(&json!("input_text"))
        );
        assert_eq!(
            stripped.pointer("/input/2/text"),
            Some(&json!("orphan direct text"))
        );
        assert_eq!(
            stripped.pointer("/input/3/type"),
            Some(&json!("function_call_output"))
        );
    }

    #[test]
    fn strip_historical_images_preserves_current_images_and_videos() {
        let chat = json!({
            "messages": [
                {"role": "user", "content": [
                    {"type": "text", "text": "old"},
                    {"type": "image_url", "image_url": {"url": "old-image"}},
                    {"type": "video_url", "video_url": {"url": "old-video"}}
                ]},
                {"role": "assistant", "content": [
                    {"type": "image_url", "image_url": {"url": "assistant-image"}},
                    {"type": "text", "text": "answer"}
                ]},
                {"role": "user", "content": [
                    {"type": "image_url", "image_url": {"url": "current-image"}},
                    {"type": "video_url", "video_url": {"url": "current-video"}}
                ]},
                {"role": "tool", "content": "result"}
            ]
        });
        let messages = json!({
            "messages": [
                {"role": "user", "content": [
                    {"type": "image", "source": {"type": "base64", "data": "old-image"}},
                    {"type": "video", "source": {"type": "base64", "data": "old-video"}}
                ]},
                {"role": "assistant", "content": [{"type": "image", "source": {"type": "base64", "data": "assistant-image"}}]},
                {"role": "user", "content": [{"type": "image", "source": {"type": "base64", "data": "current-image"}}]}
            ]
        });
        let responses = json!({
            "input": [
                {"role": "user", "content": [
                    {"type": "input_image", "image_url": "old-image"},
                    {"type": "input_video", "video_url": "old-video"}
                ]},
                {"role": "assistant", "content": [{"type": "input_image", "image_url": "assistant-image"}]},
                {"role": "user", "content": [{"type": "input_image", "image_url": "current-image"}]},
                {"type": "input_image", "image_url": "direct-image"}
            ]
        });

        let stripped_chat = strip_historical_images(WireProtocol::ChatCompletions, &chat);
        let stripped_messages = strip_historical_images(WireProtocol::Messages, &messages);
        let stripped_responses = strip_historical_images(WireProtocol::Responses, &responses);

        assert_eq!(
            stripped_chat.pointer("/messages/0/content/0/type"),
            Some(&json!("text"))
        );
        assert_eq!(
            stripped_chat.pointer("/messages/0/content/1/type"),
            Some(&json!("video_url"))
        );
        assert_eq!(
            stripped_chat.pointer("/messages/1/content/0/type"),
            Some(&json!("text"))
        );
        assert_eq!(
            stripped_chat.pointer("/messages/2/content/0/type"),
            Some(&json!("image_url"))
        );
        assert_eq!(
            chat.pointer("/messages/0/content/1/type"),
            Some(&json!("image_url"))
        );

        assert_eq!(
            stripped_messages.pointer("/messages/0/content/0/type"),
            Some(&json!("video"))
        );
        assert_eq!(
            stripped_messages.pointer("/messages/1/content"),
            Some(&json!([]))
        );
        assert_eq!(
            stripped_messages.pointer("/messages/2/content/0/type"),
            Some(&json!("image"))
        );

        assert_eq!(
            stripped_responses.pointer("/input/0/content/0/type"),
            Some(&json!("input_video"))
        );
        assert_eq!(
            stripped_responses.pointer("/input/1/content"),
            Some(&json!([]))
        );
        assert_eq!(
            stripped_responses.pointer("/input/2/content"),
            Some(&json!([]))
        );
        assert_eq!(
            stripped_responses.pointer("/input/3/type"),
            Some(&json!("input_image"))
        );
        assert_eq!(
            stripped_responses.pointer("/input/3/image_url"),
            Some(&json!("direct-image"))
        );
    }

    #[test]
    fn missing_or_empty_request_content_is_graceful_and_unchanged() {
        for (protocol, body) in [
            (WireProtocol::ChatCompletions, json!({})),
            (WireProtocol::Messages, json!({"messages": []})),
            (WireProtocol::Responses, json!({"input": []})),
            (WireProtocol::Responses, json!({"input": "text"})),
        ] {
            assert!(!request_has_images(protocol, &body));
            assert!(!body_has_current_message_image(protocol, &body));
            assert_eq!(strip_historical_images(protocol, &body), body);
        }
    }

    // -----------------------------------------------------------------
    // Shared image-routing policy tests
    // -----------------------------------------------------------------

    use mw_core::config::{
        CapabilityDeclaration, ModalitySet, ModelWardenConfig, ProviderModelConfig,
    };
    use mw_core::types::{ProviderEntry, ProviderFormat};

    fn make_config(image_capable: &[bool], drop_historical: bool) -> ModelWardenConfig {
        let tiers: Vec<Option<bool>> = image_capable.iter().map(|b| Some(*b)).collect();
        make_config_tiers(&tiers, drop_historical)
    }

    /// `Some(image)` declares capabilities explicitly; `None` omits the
    /// declaration entirely (unknown tier).
    fn make_config_tiers(
        declarations: &[Option<bool>],
        drop_historical: bool,
    ) -> ModelWardenConfig {
        let mut config = ModelWardenConfig::default_valid();
        let route = config.route.entry("test-model".to_string()).or_default();
        for (i, declaration) in declarations.iter().enumerate() {
            let name = format!("provider-{i}");
            route.push(mw_core::config::ProviderConfig::reference(
                &name,
                (i + 1) as u32,
            ));
            config.provider_models.insert(
                name.clone(),
                ProviderModelConfig {
                    transport_inferred: false,
                    account_ref: format!("acct-{i}"),
                    transport_ref: "chat".to_string(),
                    model: "upstream".to_string(),
                    capabilities: declaration.map(|image| CapabilityDeclaration {
                        input: Some(ModalitySet {
                            text: true,
                            image,
                            video: false,
                            audio: false,
                            pdf: false,
                        }),
                        output: Some(ModalitySet::default()),
                        ..Default::default()
                    }),
                    context_window: None,
                    catalog_filled: false,
                },
            );
        }
        config.proxy.drop_historical_image_fallback = drop_historical;
        config
    }

    fn prepare_image_fixture(
        config: &ModelWardenConfig,
        entry: ProviderEntry,
        body: Value,
    ) -> Result<
        crate::image_routing::PreparedImageRequest,
        crate::image_routing::ImagePreparationRefusal,
    > {
        let binding = crate::route::SingleBinding::for_test(
            crate::route::MatchedRouteFacts {
                identity: crate::route::RouteIdentity {
                    requested_model: "test-model".into(),
                    canonical: Some("test-model".into()),
                    route_key: "test-model".into(),
                },
                credential_generation: std::sync::Arc::new(
                    mw_core::provider_credentials::PreparedProviderCredentials::prepare_sync(
                        config,
                    )
                    .unwrap(),
                ),
            },
            entry,
            None,
        );
        crate::image_routing::prepare_image_request(
            config,
            &binding,
            WireProtocol::ChatCompletions,
            body,
        )
    }

    fn make_entries(count: usize) -> Vec<ProviderEntry> {
        (0..count).map(make_entry).collect()
    }

    fn make_entry(i: usize) -> ProviderEntry {
        ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: format!("provider-{i}"),
            endpoint: format!("http://upstream-{i}"),
            api_key: String::new(),
            auth: None,
            format: ProviderFormat::OpenAI,
            priority: (i + 1) as u32,
            model: String::new(),
            chatgpt_subscription: false,
            account_ref: Some(format!("acct-{i}")),
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
        }
    }

    fn discovered_image_snapshot(
        i: usize,
        status: mw_core::types::DiscoveryObservationStatus,
        image: Option<bool>,
    ) -> mw_core::types::RouteProviderDiscoverySnapshot {
        mw_core::types::RouteProviderDiscoverySnapshot {
            route_key: "test-model".into(),
            binding_index: i,
            provider_ref: format!("provider-{i}"),
            priority: (i + 1) as u32,
            observation_status: status,
            numeric_limits: std::collections::HashMap::new(),
            capabilities: image.map(|image| {
                json!({
                    "input": {"text": true, "image": image},
                    "output": {"text": true}
                })
            }),
        }
    }

    #[test]
    fn authenticated_discovery_fills_an_undeclared_image_capability() {
        use mw_core::types::DiscoveryObservationStatus;
        let config = make_config_tiers(&[None, None], false);
        let first = make_entry(0);
        let second = make_entry(1);
        let capable = discovered_image_snapshot(0, DiscoveryObservationStatus::Known, Some(true));
        let incapable =
            discovered_image_snapshot(1, DiscoveryObservationStatus::Known, Some(false));
        assert_eq!(
            image_capability_tier(&config, &first, Some(&capable)),
            ImageCapabilityTier::Capable
        );
        assert_eq!(
            image_capability_tier(&config, &second, Some(&incapable)),
            ImageCapabilityTier::Incapable
        );
    }

    #[test]
    fn reasoning_only_declaration_falls_through_to_image_discovery_or_unknown() {
        use mw_core::types::DiscoveryObservationStatus;

        let mut config = make_config_tiers(&[None], false);
        config
            .provider_models
            .get_mut("provider-0")
            .expect("provider model")
            .capabilities = Some(CapabilityDeclaration {
            reasoning: Some(true),
            ..Default::default()
        });
        let entry = make_entry(0);

        assert_eq!(
            image_capability_tier(&config, &entry, None),
            ImageCapabilityTier::Unknown,
            "omitted input is unknown, not an explicit image=false"
        );

        let discovered_true =
            discovered_image_snapshot(0, DiscoveryObservationStatus::Known, Some(true));
        assert_eq!(
            image_capability_tier(&config, &entry, Some(&discovered_true)),
            ImageCapabilityTier::Capable,
            "reasoning-only declaration must defer image support to discovery"
        );

        let discovered_false =
            discovered_image_snapshot(0, DiscoveryObservationStatus::Known, Some(false));
        assert_eq!(
            image_capability_tier(&config, &entry, Some(&discovered_false)),
            ImageCapabilityTier::Incapable,
            "known discovery may establish that omitted input.image is unsupported"
        );
    }

    #[test]
    fn operator_image_declaration_wins_over_discovery() {
        use mw_core::types::DiscoveryObservationStatus;

        let config = make_config(&[false, true], false);
        let entries = make_entries(2);
        let snapshots = [
            discovered_image_snapshot(0, DiscoveryObservationStatus::Known, Some(true)),
            discovered_image_snapshot(1, DiscoveryObservationStatus::Known, Some(false)),
        ];

        assert_eq!(
            image_capability_tier(&config, &entries[0], Some(&snapshots[0])),
            ImageCapabilityTier::Incapable,
            "an explicit false declaration must not be upgraded"
        );
        assert_eq!(
            image_capability_tier(&config, &entries[1], Some(&snapshots[1])),
            ImageCapabilityTier::Capable,
            "an explicit true declaration must not be downgraded"
        );
    }

    #[test]
    fn failed_unknown_and_mismatched_discovery_never_claim_capability() {
        use mw_core::types::DiscoveryObservationStatus;

        let config = make_config_tiers(&[None], false);
        let entry = make_entry(0);
        for status in [
            DiscoveryObservationStatus::Unknown,
            DiscoveryObservationStatus::Failed,
            DiscoveryObservationStatus::AuthFailed,
            DiscoveryObservationStatus::Blocked,
        ] {
            let snapshot = discovered_image_snapshot(0, status, Some(true));
            assert_eq!(
                image_capability_tier(&config, &entry, Some(&snapshot)),
                ImageCapabilityTier::Unknown
            );
        }

        let mut mismatched =
            discovered_image_snapshot(0, DiscoveryObservationStatus::Known, Some(true));
        mismatched.provider_ref = "another-provider".into();
        if cfg!(debug_assertions) {
            assert!(
                std::panic::catch_unwind(|| image_capability_tier(
                    &config,
                    &entry,
                    Some(&mismatched)
                ))
                .is_err()
            );
        } else {
            assert_eq!(
                image_capability_tier(&config, &entry, Some(&mismatched)),
                ImageCapabilityTier::Unknown
            );
        }
    }

    fn entry_without_account_ref(i: usize) -> ProviderEntry {
        let mut entry = make_entry(i);
        entry.account_ref = None;
        entry
    }

    fn current_image_body() -> Value {
        json!({"messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": "current"}}]}]})
    }

    fn historical_image_body() -> Value {
        json!({"messages": [
            {"role": "user", "content": [{"type": "image_url", "image_url": {"url": "old"}}]},
            {"role": "assistant", "content": "reply"},
            {"role": "user", "content": "latest text"}
        ]})
    }

    fn text_only_body() -> Value {
        json!({"messages": [{"role": "user", "content": "just text"}]})
    }

    #[test]
    fn policy_current_image_routes_to_capable_only() {
        let config = make_config(&[true, false], false);
        let body = current_image_body();
        let capable = prepare_image_fixture(&config, make_entry(0), body.clone()).unwrap();
        assert_eq!(capable.body, body);
        assert!(capable.record_health);
        assert_eq!(
            capable.failure_family,
            crate::image_routing::ImageFailureFamily::Current
        );
        assert!(matches!(
            prepare_image_fixture(&config, make_entry(1), body),
            Err(crate::image_routing::ImagePreparationRefusal::UnsupportedCurrentImage)
        ));
    }

    #[test]
    fn policy_historical_toggle_true_tries_capable_then_noncapable() {
        let config = make_config(&[true, false], true);
        let body = historical_image_body();
        let capable = prepare_image_fixture(&config, make_entry(0), body.clone()).unwrap();
        let incapable = prepare_image_fixture(&config, make_entry(1), body.clone()).unwrap();
        assert_eq!(capable.body, body);
        assert_eq!(
            incapable.body,
            strip_historical_images(WireProtocol::ChatCompletions, &body)
        );
        assert!(capable.record_health && incapable.record_health);
        assert_eq!(
            capable.failure_family,
            crate::image_routing::ImageFailureFamily::Historical
        );
        assert_eq!(
            incapable.failure_family,
            crate::image_routing::ImageFailureFamily::Historical
        );
    }

    #[test]
    fn policy_historical_toggle_false_routes_to_all() {
        let config = make_config_tiers(&[Some(true), None, Some(false)], false);
        let body = historical_image_body();
        for i in 0..3 {
            let prepared = prepare_image_fixture(&config, make_entry(i), body.clone()).unwrap();
            assert_eq!(prepared.body, body);
            assert!(prepared.record_health);
            assert_eq!(
                prepared.failure_family,
                crate::image_routing::ImageFailureFamily::Plain
            );
        }
    }

    #[test]
    fn policy_text_only_no_images_routes_to_all() {
        let config = make_config_tiers(&[Some(true), None, Some(false)], false);
        let body = text_only_body();
        for i in 0..3 {
            let prepared = prepare_image_fixture(&config, make_entry(i), body.clone()).unwrap();
            assert_eq!(prepared.body, body);
            assert!(prepared.record_health);
            assert_eq!(
                prepared.failure_family,
                crate::image_routing::ImageFailureFamily::Plain
            );
        }
    }

    #[test]
    fn policy_inline_provider_stays_noncapable_via_partition() {
        let config = make_config(&[true], false);
        assert_eq!(
            image_capability_tier(&config, &entry_without_account_ref(0), None),
            ImageCapabilityTier::Incapable
        );
    }

    #[test]
    fn partition_unknown_tier_unknown_class_is_last_resort_group() {
        let config = make_config_tiers(&[None], false);
        assert_eq!(
            image_capability_tier(&config, &make_entry(0), None),
            ImageCapabilityTier::Unknown
        );
    }

    #[test]
    fn partition_unknown_tier_declared_false_goes_to_incapable() {
        let config = make_config(&[false], false);
        assert_eq!(
            image_capability_tier(&config, &make_entry(0), None),
            ImageCapabilityTier::Incapable
        );
    }

    #[test]
    fn partition_unknown_tier_account_ref_none_with_declared_caps_is_incapable() {
        let config = make_config(&[true], false);
        assert_eq!(
            image_capability_tier(&config, &entry_without_account_ref(0), None),
            ImageCapabilityTier::Incapable
        );
    }

    #[test]
    fn policy_current_image_unknown_last_resort() {
        let config = make_config_tiers(&[None], true);
        let body = current_image_body();
        let prepared = prepare_image_fixture(&config, make_entry(0), body.clone()).unwrap();
        assert_eq!(prepared.body, body);
        assert!(!prepared.record_health);
        assert_eq!(
            prepared.failure_family,
            crate::image_routing::ImageFailureFamily::UnknownCurrent
        );
    }

    #[test]
    fn policy_current_image_no_capable_returns_none() {
        let config = make_config(&[false], false);
        assert!(matches!(
            prepare_image_fixture(&config, make_entry(0), current_image_body()),
            Err(crate::image_routing::ImagePreparationRefusal::UnsupportedCurrentImage)
        ));
    }

    #[test]
    fn time_exclusion_image_intersection_matches_capable_excluded_entries() {
        let config = make_config(&[true, false], false);
        assert_eq!(
            image_capability_tier(&config, &make_entry(0), None),
            ImageCapabilityTier::Capable
        );
        assert_eq!(
            image_capability_tier(&config, &make_entry(1), None),
            ImageCapabilityTier::Incapable
        );
    }

    #[test]
    fn time_exclusion_image_intersection_requires_account_ref_and_declaration() {
        let config = make_config(&[true], false);
        assert_eq!(
            image_capability_tier(&config, &entry_without_account_ref(0), None),
            ImageCapabilityTier::Incapable
        );
        assert_eq!(
            image_capability_tier(&config, &make_entry(99), None),
            ImageCapabilityTier::Incapable
        );
    }

    #[test]
    fn time_exclusion_unknown_tier_model_counts_as_covering() {
        let config = make_config_tiers(&[None], false);
        assert_eq!(
            image_capability_tier(&config, &make_entry(0), None),
            ImageCapabilityTier::Unknown
        );
        assert!(prepare_image_fixture(&config, make_entry(0), current_image_body()).is_ok());
    }

    // ----- D4: tool-result-nested image detection/stripping (Messages) -----

    fn nested_image_block() -> Value {
        json!({
            "type": "image",
            "source": {"type": "base64", "media_type": "image/png", "data": "aGk="}
        })
    }

    fn tool_result_with_image() -> Value {
        json!({
            "type": "tool_result",
            "tool_use_id": "tu_1",
            "content": [
                {"type": "text", "text": "screenshot analysis"},
                nested_image_block()
            ]
        })
    }

    fn messages_body_with_nested_tool_image() -> Value {
        json!({
            "messages": [
                {"role": "user", "content": [nested_image_block()]},
                {"role": "assistant", "content": [{"type": "tool_use", "id": "tu_1", "name": "shot"}]},
                {"role": "user", "content": [tool_result_with_image()]},
                {"role": "user", "content": [{"type": "text", "text": "latest question"}]}
            ]
        })
    }

    #[test]
    fn detects_tool_result_nested_image_as_historical() {
        // Isolate the nesting: this body's ONLY image lives inside the
        // latest user message's tool_result — no direct image anywhere.
        let nested_only = json!({
            "messages": [
                {"role": "assistant", "content": [{"type": "text", "text": "running"}]},
                {"role": "user", "content": [tool_result_with_image()]},
                {"role": "user", "content": [{"type": "text", "text": "latest question"}]}
            ]
        });
        // The nested block is still an image present in the request →
        // historical pool sees it.
        assert!(request_has_images(WireProtocol::Messages, &nested_only));
        // D2d: tool-derived images NEVER satisfy the current-message check,
        // even when the tool_result sits inside the latest user message.
        assert!(!body_has_current_message_image(
            WireProtocol::Messages,
            &nested_only
        ));

        // Combined body (older direct image + nested): both classify as
        // historical-only since the latest user turn is text.
        let combined = messages_body_with_nested_tool_image();
        assert!(request_has_images(WireProtocol::Messages, &combined));
        assert!(!body_has_current_message_image(
            WireProtocol::Messages,
            &combined
        ));
    }

    #[test]
    fn tool_result_string_content_is_graceful() {
        let body = json!({
            "messages": [
                {"role": "user", "content": [{
                    "type": "tool_result",
                    "tool_use_id": "tu_1",
                    "content": "plain string result"
                }]}
            ]
        });
        assert!(!request_has_images(WireProtocol::Messages, &body));
        assert!(!body_has_current_message_image(
            WireProtocol::Messages,
            &body
        ));
        let stripped = strip_historical_images(WireProtocol::Messages, &body);
        assert_eq!(stripped, body);
    }

    #[test]
    fn strips_nested_tool_images_preserving_latest_user_text() {
        let body = messages_body_with_nested_tool_image();
        let stripped = strip_historical_images(WireProtocol::Messages, &body);

        // Message 0 (older direct image): image removed entirely.
        let older = stripped["messages"][0]["content"].as_array().unwrap();
        assert!(older.is_empty());

        // Message 2 (nested tool_result): image block dropped, sibling text
        // preserved; the tool_result block itself survives.
        let tool_msg = &stripped["messages"][2];
        let inner = tool_msg["content"][0]["content"].as_array().unwrap();
        assert_eq!(
            inner
                .iter()
                .map(|p| p["type"].as_str().unwrap())
                .collect::<Vec<_>>(),
            vec!["text"]
        );
        assert_eq!(inner[0]["text"], json!("screenshot analysis"));
        assert_eq!(tool_msg["content"][0]["tool_use_id"], json!("tu_1"));

        // Latest user text untouched byte-for-byte at the JSON level.
        let latest = &body["messages"][3];
        assert_eq!(&stripped["messages"][3], latest);
    }

    #[test]
    fn latest_user_message_nested_tool_image_stripped_but_text_kept() {
        // Integration-caught gap: nesting INSIDE the preserved latest user
        // segment must still be stripped (D2d position-independence) while
        // its sibling text and the direct text part stay byte-equal.
        let body = json!({
            "messages": [
                {"role": "user", "content": [{"type": "text", "text": "take a shot"}]},
                {"role": "assistant", "content": [{"type": "tool_use", "id": "tu_1", "name": "shot"}]},
                {"role": "user", "content": [
                    json!({"type": "tool_result", "tool_use_id": "tu_1", "content": [
                        {"type": "text", "text": "analysis"},
                        nested_image_block()
                    ]}),
                    {"type": "text", "text": "what happened?"}
                ]}
            ]
        });
        assert!(!body_has_current_message_image(
            WireProtocol::Messages,
            &body
        ));
        let stripped = strip_historical_images(WireProtocol::Messages, &body);

        let latest = &stripped["messages"][2];
        let inner = latest["content"][0]["content"].as_array().unwrap();
        assert_eq!(inner.len(), 1);
        assert_eq!(inner[0]["text"], json!("analysis"));
        assert_eq!(latest["content"][1]["text"], json!("what happened?"));
    }

    #[test]
    fn detects_tool_definitions_in_each_protocol_and_rejects_empty_or_absent_arrays() {
        assert!(request_has_tool_definitions(&json!({
            "tools": [{"type": "function", "function": {"name": "x"}}]
        })));
        assert!(request_has_tool_definitions(&json!({
            "tools": [{"name": "x"}]
        })));
        assert!(request_has_tool_definitions(&json!({
            "functions": [{"name": "legacy"}]
        })));
        assert!(!request_has_tool_definitions(&json!({"tools": []})));
        assert!(!request_has_tool_definitions(&json!({
            "messages": [{"role": "user", "content": "no tools"}]
        })));
    }

    #[test]
    fn detects_document_parts_per_protocol_including_nested_tool_results() {
        let chat = json!({
            "messages": [{"role": "user", "content": [{
                "type": "file",
                "file": {"filename": "a.pdf", "file_data": "data:application/pdf;base64,AAA"}
            }]}]
        });
        let messages = json!({
            "messages": [
                {"role": "user", "content": [{
                    "type": "document",
                    "source": {"type": "base64", "media_type": "application/pdf", "data": "AAA"}
                }]},
                {"role": "user", "content": [{
                    "type": "tool_result", "tool_use_id": "tu_1",
                    "content": [{"type": "document", "source": {"type": "text", "data": "notes"}}]
                }]}
            ]
        });
        let responses_direct = json!({
            "input": [{"type": "input_file", "file_id": "file_1"}]
        });
        let responses_content = json!({
            "input": [{"role": "user", "content": [{"type": "input_file", "file_id": "file_1"}]}]
        });
        let text_only = json!({"messages": [{"role": "user", "content": "plain"}]});

        assert!(request_has_documents(WireProtocol::ChatCompletions, &chat));
        assert!(request_has_documents(WireProtocol::Messages, &messages));
        assert!(request_has_documents(
            WireProtocol::Responses,
            &responses_direct
        ));
        assert!(request_has_documents(
            WireProtocol::Responses,
            &responses_content
        ));
        assert!(!request_has_documents(
            WireProtocol::ChatCompletions,
            &text_only
        ));
    }

    fn entry(name: &str) -> ProviderEntry {
        ProviderEntry {
            name: name.into(),
            ..Default::default()
        }
    }

    fn config_with(
        entries: &[(&str, mw_core::config::CapabilityDeclaration)],
    ) -> ModelWardenConfig {
        let mut config = ModelWardenConfig::default_valid();
        for (name, capabilities) in entries {
            config.provider_models.insert(
                (*name).into(),
                mw_core::config::ProviderModelConfig {
                    account_ref: "acct".into(),
                    transport_ref: "chat".into(),
                    model: "m".into(),
                    capabilities: Some(capabilities.clone()),
                    ..Default::default()
                },
            );
        }
        config
    }

    fn toolcall(value: Option<bool>) -> mw_core::config::CapabilityDeclaration {
        mw_core::config::CapabilityDeclaration {
            toolcall: value,
            ..Default::default()
        }
    }

    #[test]
    fn parameter_support_reads_the_declaration_first_and_then_a_known_snapshot() {
        let declared = mw_core::config::CapabilityDeclaration {
            temperature: Some(false),
            parallel_tool_calls: Some(true),
            verbosity: None,
            ..Default::default()
        };
        let config = config_with(&[("declared", declared)]);
        assert_eq!(
            config.provider_models["declared"]
                .capabilities
                .as_ref()
                .unwrap()
                .temperature,
            Some(false)
        );
        let support = binding_parameter_support(&config, &entry("declared"), None);
        assert_eq!(support.temperature, Some(false));
        assert_eq!(support.parallel_tool_calls, Some(true));
        assert_eq!(support.verbosity, None);

        let config = ModelWardenConfig::default_valid();
        let snapshots = vec![mw_core::types::RouteProviderDiscoverySnapshot {
            route_key: "route".into(),
            binding_index: 0,
            provider_ref: "discovered".into(),
            priority: 1,
            observation_status: mw_core::types::DiscoveryObservationStatus::Known,
            numeric_limits: std::collections::HashMap::new(),
            capabilities: Some(json!({
                "temperature": false,
                "parallel_tool_calls": false,
                "verbosity": true
            })),
        }];
        let discovered = ProviderEntry {
            priority: 1,
            ..entry("discovered")
        };
        let support = binding_parameter_support(&config, &discovered, Some(&snapshots[0]));
        assert_eq!(support.temperature, Some(false));
        assert_eq!(support.parallel_tool_calls, Some(false));
        assert_eq!(support.verbosity, Some(true));

        // A non-Known snapshot is not evidence.
        let mut unknown = snapshots.clone();
        unknown[0].observation_status = mw_core::types::DiscoveryObservationStatus::Failed;
        assert_eq!(
            binding_parameter_support(&config, &discovered, Some(&unknown[0])),
            BindingParameterSupport::default()
        );
    }

    #[test]
    fn tools_request_skips_only_explicit_false_and_keeps_unknown() {
        let config = config_with(&[
            ("false", toolcall(Some(false))),
            ("unknown", toolcall(None)),
            ("true", toolcall(Some(true))),
        ]);
        let body = json!({"tools":[{"type":"function","function":{"name":"x"}}]});
        let warning = capability_warning(
            &config,
            Some(&entry("false")),
            None,
            WireProtocol::ChatCompletions,
            Some(&body),
        )
        .unwrap();
        assert_eq!(warning.required, vec![RequestCapability::Tools]);
        for name in ["unknown", "true"] {
            assert!(
                capability_warning(
                    &config,
                    Some(&entry(name)),
                    None,
                    WireProtocol::ChatCompletions,
                    Some(&body)
                )
                .is_none()
            );
        }
        assert!(
            capability_warning(
                &config,
                Some(&entry("false")),
                None,
                WireProtocol::ChatCompletions,
                Some(&json!({"messages":[{"role":"user","content":"hi"}]}))
            )
            .is_none()
        );
    }

    #[test]
    fn all_incapable_tools_request_falls_back_to_trying_every_binding() {
        let config = config_with(&[("one", toolcall(Some(false)))]);
        let body = json!({"tools":[{"type":"function","function":{"name":"x"}}],"messages":[{"role":"user","content":[{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"AAA"}}]}]});
        let needed = request_required_capabilities(WireProtocol::Messages, Some(&body));
        assert_eq!(
            needed,
            vec![RequestCapability::Tools, RequestCapability::Documents]
        );
        assert_eq!(
            capability_warning(
                &config,
                Some(&entry("one")),
                None,
                WireProtocol::Messages,
                Some(&body)
            )
            .unwrap()
            .required,
            needed
        );
        assert_eq!(
            capability_warning(&config, None, None, WireProtocol::Messages, Some(&body))
                .unwrap()
                .required,
            needed
        );
    }

    #[test]
    fn document_request_skips_an_explicitly_pdf_incapable_binding() {
        use crate::failover_log::RequestCapability;
        let config = config_with(&[
            (
                "no-pdf",
                mw_core::config::CapabilityDeclaration {
                    input: Some(mw_core::config::ModalitySet {
                        text: true,
                        pdf: false,
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            ),
            (
                "pdf",
                mw_core::config::CapabilityDeclaration {
                    input: Some(mw_core::config::ModalitySet {
                        text: true,
                        pdf: true,
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            ),
        ]);
        let body = json!({
            "messages": [{"role": "user", "content": [{
                "type": "document",
                "source": {"type": "base64", "media_type": "application/pdf", "data": "AAA"}
            }]}]
        });
        assert_eq!(
            capability_warning(
                &config,
                Some(&entry("no-pdf")),
                None,
                WireProtocol::Messages,
                Some(&body)
            )
            .unwrap()
            .required,
            vec![RequestCapability::Documents]
        );
        assert!(
            capability_warning(
                &config,
                Some(&entry("pdf")),
                None,
                WireProtocol::Messages,
                Some(&body)
            )
            .is_none()
        );
    }

    #[test]
    fn known_discovery_snapshot_can_supply_an_explicit_false() {
        let config = ModelWardenConfig::default_valid();
        let providers = [entry("snapshotted"), entry("unknown-status")];
        let snapshots = [
            mw_core::types::RouteProviderDiscoverySnapshot {
                route_key: "route".into(),
                binding_index: 0,
                provider_ref: "snapshotted".into(),
                priority: 0,
                observation_status: mw_core::types::DiscoveryObservationStatus::Known,
                numeric_limits: Default::default(),
                capabilities: Some(json!({"toolcall": false})),
            },
            mw_core::types::RouteProviderDiscoverySnapshot {
                route_key: "route".into(),
                binding_index: 1,
                provider_ref: "unknown-status".into(),
                priority: 0,
                observation_status: mw_core::types::DiscoveryObservationStatus::Unknown,
                numeric_limits: Default::default(),
                capabilities: Some(json!({"toolcall": false})),
            },
        ];
        let body = json!({"tools": [{"type": "function", "function": {"name": "x"}}]});
        assert!(
            capability_warning(
                &config,
                Some(&providers[0]),
                Some(&snapshots[0]),
                WireProtocol::ChatCompletions,
                Some(&body)
            )
            .is_some()
        );
        assert!(
            capability_warning(
                &config,
                Some(&providers[1]),
                Some(&snapshots[1]),
                WireProtocol::ChatCompletions,
                Some(&body)
            )
            .is_none()
        );
    }

    #[test]
    fn chat_role_tool_trailing_images_detected_and_stripped_as_historical() {
        let body = json!({
            "messages": [
                {"role": "user", "content": [{"type": "text", "text": "run it"}]},
                {"role": "assistant", "content": "ok"},
                {"role": "tool", "content": [{"type": "image_url", "image_url": {"url": "https://example.test/shot.png"}}]},
                {"role": "user", "content": [{"type": "text", "text": "what happened?"}]}
            ]
        });
        assert!(request_has_images(WireProtocol::ChatCompletions, &body));
        assert!(!body_has_current_message_image(
            WireProtocol::ChatCompletions,
            &body
        ));
        let stripped = strip_historical_images(WireProtocol::ChatCompletions, &body);
        let tool_content = stripped["messages"][2]["content"].as_array().unwrap();
        assert!(tool_content.is_empty());
        assert_eq!(
            &stripped["messages"][3], &body["messages"][3],
            "latest user message untouched"
        );
    }

    fn bound_entry(
        name: &str,
        format: mw_core::types::ProviderFormat,
        endpoint: &str,
    ) -> ProviderEntry {
        ProviderEntry {
            name: name.into(),
            format,
            endpoint: endpoint.into(),
            account_ref: Some("acct".into()),
            ..Default::default()
        }
    }

    fn responses_strict(strict: serde_json::Value) -> serde_json::Value {
        json!({
            "model": "codex-route",
            "instructions": "be brief",
            "input": [{"role": "user", "content": "hi"}],
            "text": {
                "format": {
                    "type": "json_schema",
                    "name": "codex_output_schema",
                    "schema": {"type": "object", "properties": {}},
                    "strict": strict
                },
                "verbosity": "low"
            }
        })
    }

    fn chat_strict(strict: serde_json::Value) -> serde_json::Value {
        json!({
            "model": "chat-route",
            "messages": [{"role": "user", "content": "hi"}],
            "response_format": {
                "type": "json_schema",
                "json_schema": {
                    "name": "out",
                    "schema": {"type": "object", "properties": {}},
                    "strict": strict
                }
            }
        })
    }

    #[test]
    fn strict_requirement_needs_a_boolean_true() {
        use crate::failover_log::StrictField;
        assert_eq!(
            strict_structured_output(WireProtocol::Responses, &responses_strict(json!(true))),
            StrictStructuredOutput::Required {
                field: StrictField::ResponsesTextFormat
            }
        );
        assert_eq!(
            strict_structured_output(WireProtocol::ChatCompletions, &chat_strict(json!(true))),
            StrictStructuredOutput::Required {
                field: StrictField::ChatResponseFormat
            }
        );
        for best_effort in [json!(false), json!(null)] {
            assert_eq!(
                strict_structured_output(
                    WireProtocol::Responses,
                    &responses_strict(best_effort.clone())
                ),
                StrictStructuredOutput::BestEffort
            );
            assert_eq!(
                strict_structured_output(WireProtocol::ChatCompletions, &chat_strict(best_effort)),
                StrictStructuredOutput::BestEffort
            );
        }
        // Absent `strict`, absent `text`, and a non-json_schema format.
        let mut absent = responses_strict(json!(true));
        absent["text"]["format"]
            .as_object_mut()
            .unwrap()
            .remove("strict");
        assert_eq!(
            strict_structured_output(WireProtocol::Responses, &absent),
            StrictStructuredOutput::BestEffort
        );
        assert_eq!(
            strict_structured_output(WireProtocol::Responses, &json!({ "input": "hi" })),
            StrictStructuredOutput::BestEffort
        );
        assert_eq!(
            strict_structured_output(
                WireProtocol::Responses,
                &json!({"text": {"format": {"type": "json_object", "strict": true}}})
            ),
            StrictStructuredOutput::BestEffort
        );
        // The Messages wire cannot express the field at all.
        assert_eq!(
            strict_structured_output(
                WireProtocol::Messages,
                &json!({"response_format": {"type": "json_schema", "json_schema": {"strict": true}}})
            ),
            StrictStructuredOutput::BestEffort
        );
    }

    #[test]
    fn non_boolean_strict_is_its_own_outcome_and_names_the_field() {
        use crate::failover_log::StrictField;
        for not_a_boolean in [json!("true"), json!(1), json!({})] {
            assert_eq!(
                strict_structured_output(
                    WireProtocol::Responses,
                    &responses_strict(not_a_boolean.clone())
                ),
                StrictStructuredOutput::NonBoolean {
                    field: StrictField::ResponsesTextFormat
                }
            );
            assert_eq!(
                strict_structured_output(
                    WireProtocol::ChatCompletions,
                    &chat_strict(not_a_boolean)
                ),
                StrictStructuredOutput::NonBoolean {
                    field: StrictField::ChatResponseFormat
                }
            );
        }
        assert_eq!(
            StrictField::ResponsesTextFormat.path(),
            "text.format.strict"
        );
        assert_eq!(
            StrictField::ChatResponseFormat.path(),
            "response_format.json_schema.strict"
        );
    }

    #[test]
    fn strict_support_is_pass_through_enforced_or_unknown_by_construction() {
        use mw_core::types::ProviderFormat;
        // The one enforced shape: Chat request, Chat-wire OpenAI-format
        // binding, OpenAI's own host.
        assert_eq!(
            strict_binding_support(
                &bound_entry(
                    "openai",
                    ProviderFormat::OpenAI,
                    "https://api.openai.com/v1"
                ),
                WireProtocol::ChatCompletions
            ),
            StrictBindingSupport::Enforced
        );
        // A look-alike host is not OpenAI.
        assert_eq!(
            strict_binding_support(
                &bound_entry(
                    "lookalike",
                    ProviderFormat::OpenAI,
                    "https://api.openai.com.evil.example/v1"
                ),
                WireProtocol::ChatCompletions
            ),
            StrictBindingSupport::Unknown
        );
        // Every other OpenAI-format binding is unknown, however named.
        for endpoint in [
            "https://api.deepseek.com/v1",
            "https://api.cmdcode.test/v1",
            "https://openrouter.ai/api/v1",
            "https://api.mistral.ai/v1",
            "http://127.0.0.1:11434/v1",
            "",
        ] {
            assert_eq!(
                strict_binding_support(
                    &bound_entry(endpoint, ProviderFormat::OpenAI, endpoint),
                    WireProtocol::ChatCompletions
                ),
                StrictBindingSupport::Unknown,
                "{endpoint} is not OpenAI's own host"
            );
        }
        // Non-OpenAI formats stay unknown even on OpenAI's host: the bridge
        // would translate the request, so the guarantee is not provable here.
        for format in [
            ProviderFormat::Anthropic,
            ProviderFormat::Gemini,
            ProviderFormat::Ollama,
            ProviderFormat::OpenAIResponses,
        ] {
            assert_eq!(
                strict_binding_support(
                    &bound_entry("other", format, "https://api.openai.com/v1"),
                    WireProtocol::ChatCompletions
                ),
                StrictBindingSupport::Unknown
            );
        }
        // C2: PassThrough is native only — OpenAI's own Responses API, or a
        // binding the operator's ChatGPT trust policy marked as a subscription
        // backend. Nothing else on the Responses wire qualifies.
        assert_eq!(
            strict_binding_support(
                &bound_entry(
                    "openai-responses",
                    ProviderFormat::OpenAIResponses,
                    "https://api.openai.com/v1"
                ),
                WireProtocol::Responses
            ),
            StrictBindingSupport::PassThrough
        );
        let mut subscription = bound_entry(
            "chatgpt",
            ProviderFormat::OpenAIResponses,
            "https://chatgpt.com/backend-api/codex",
        );
        subscription.chatgpt_subscription = true;
        assert_eq!(
            strict_binding_support(&subscription, WireProtocol::Responses),
            StrictBindingSupport::PassThrough,
            "the trust policy's flag is the PassThrough evidence"
        );
        // A spoofed look-alike whose flag is false proves nothing.
        assert_eq!(
            strict_binding_support(
                &bound_entry(
                    "spoof",
                    ProviderFormat::OpenAIResponses,
                    "https://chatgpt.com.evil.example/v1"
                ),
                WireProtocol::Responses
            ),
            StrictBindingSupport::Unknown
        );
        for endpoint in [
            "https://responses.example.test/v1",
            "http://127.0.0.1:9/v1",
            "http://127.0.0.1:8080/v1",
        ] {
            assert_eq!(
                strict_binding_support(
                    &bound_entry("local", ProviderFormat::OpenAIResponses, endpoint),
                    WireProtocol::Responses
                ),
                StrictBindingSupport::Unknown,
                "{endpoint} is a Responses-wire host with no trust evidence"
            );
        }
        // AMENDMENT 2 item 1: the Responses -> Chat `api.openai.com` pair is
        // Enforced now that the bridge maps `text.format` (and copies `strict`).
        assert_eq!(
            strict_binding_support(
                &bound_entry(
                    "bridged",
                    ProviderFormat::OpenAI,
                    "https://api.openai.com/v1"
                ),
                WireProtocol::Responses
            ),
            StrictBindingSupport::Enforced
        );
        // ... and stays Unknown when the host is not OpenAI's own.
        assert_eq!(
            strict_binding_support(
                &bound_entry(
                    "bridged-elsewhere",
                    ProviderFormat::OpenAI,
                    "https://api.example.test/v1"
                ),
                WireProtocol::Responses
            ),
            StrictBindingSupport::Unknown
        );
        // AMENDMENT 2 item 3: a Messages-wire binding is never Enforced,
        // whatever its host — B2 refuses `strict: true` there.
        assert_eq!(
            strict_binding_support(
                &bound_entry(
                    "messages",
                    ProviderFormat::Anthropic,
                    "https://api.openai.com/v1"
                ),
                WireProtocol::Responses
            ),
            StrictBindingSupport::Unknown,
            "a Messages-wire binding must never be Enforced"
        );
        assert_eq!(
            strict_binding_support(
                &bound_entry(
                    "messages",
                    ProviderFormat::Anthropic,
                    "https://api.openai.com/v1"
                ),
                WireProtocol::ChatCompletions
            ),
            StrictBindingSupport::Unknown,
            "a Messages-wire binding must never be Enforced"
        );
        // An Anthropic binding is a bridge on both wires.
        assert_eq!(
            strict_binding_support(
                &bound_entry(
                    "anthropic",
                    ProviderFormat::Anthropic,
                    "https://api.anthropic.com"
                ),
                WireProtocol::ChatCompletions
            ),
            StrictBindingSupport::Unknown
        );
    }

    /// AMENDMENT 2 item 1, end to end at unit level: the captured Codex shape on
    /// a Responses -> Chat `api.openai.com` binding is kept by the filter,
    /// bridged, and the Chat body carries `response_format` with
    /// `strict: true` and no `text`.
    #[test]
    fn a_codex_request_survives_the_enforced_responses_to_chat_bridge() {
        use mw_core::types::ProviderFormat;
        let binding = bound_entry(
            "openai",
            ProviderFormat::OpenAI,
            "https://api.openai.com/v1",
        );
        let body = json!({
            "model": "codex-route",
            "instructions": "Answer in JSON.",
            "input": [{"role": "user", "content": "say hi"}],
            "text": {
                "format": {
                    "type": "json_schema",
                    "name": "codex_output_schema",
                    "schema": {"type": "object", "properties": {}},
                    "strict": true
                },
                "verbosity": "low"
            }
        });
        assert!(check_strict_binding(WireProtocol::Responses, Some(&binding), Some(&body)).is_ok());

        let bridged = crate::protocol_bridge::convert_request(
            WireProtocol::Responses,
            crate::protocol_bridge::effective_provider_protocol(&binding),
            body,
        )
        .expect("the Phase B text map must carry the captured Codex shape");
        assert_eq!(
            bridged["response_format"],
            json!({
                "type": "json_schema",
                "json_schema": {
                    "name": "codex_output_schema",
                    "schema": {"type": "object", "properties": {}},
                    "strict": true
                }
            })
        );
        assert_eq!(bridged["verbosity"], json!("low"));
        assert!(bridged.get("text").is_none(), "text is always removed");
    }

    /// AMENDMENT 1 item 1: the enforced host is the parsed URL's authority —
    /// scheme `https`, no userinfo, the default port and a dot-free
    /// `api.openai.com` — never the binding's name, alias or label.
    #[test]
    fn enforced_openai_host_is_read_from_the_parsed_url_only() {
        use mw_core::types::ProviderFormat;
        let support = |name: &str, endpoint: &str| {
            strict_binding_support(
                &bound_entry(name, ProviderFormat::OpenAI, endpoint),
                WireProtocol::ChatCompletions,
            )
        };

        // Enforced: the canonical base and its case-insensitive spelling.
        for endpoint in [
            "https://api.openai.com/v1",
            "https://API.OpenAI.com/v1",
            "https://api.openai.com:443/v1",
            "https://api.openai.com",
            "https://api.openai.com/v1/chat/completions",
        ] {
            assert_eq!(
                support("binding", endpoint),
                StrictBindingSupport::Enforced,
                "{endpoint} is OpenAI's own API"
            );
        }

        // Unknown: every near miss the reviewers named, plus the trailing-dot
        // FQDN form, which is refused deliberately.
        for endpoint in [
            "https://api.openai.com.example.test/v1",
            "https://user@api.openai.com/v1",
            "https://user:pass@api.openai.com/v1",
            "https://api.openai.com@evil.example.test/v1",
            "https://evil.example.test/api.openai.com/v1",
            "http://api.openai.com/v1",
            "https://api.openai.com:8443/v1",
            "https://api.openai.com./v1",
            "https://API.OPENAI.COM./v1",
            "api.openai.com/v1",
        ] {
            assert_eq!(
                support("binding", endpoint),
                StrictBindingSupport::Unknown,
                "{endpoint} must not count as OpenAI's API"
            );
        }

        // A binding named or aliased "openai" whose URL is elsewhere.
        for name in ["openai", "api.openai.com", "OPENAI-strict"] {
            assert_eq!(
                support(name, "https://api.example.test/v1"),
                StrictBindingSupport::Unknown,
                "the binding name must never decide the guarantee"
            );
        }
    }

    #[test]
    fn strict_filter_fails_closed_and_keeps_best_effort_untouched() {
        use mw_core::types::ProviderFormat;
        for binding in [
            bound_entry(
                "deepseek",
                ProviderFormat::OpenAI,
                "https://api.deepseek.com/v1",
            ),
            bound_entry(
                "anthropic",
                ProviderFormat::Anthropic,
                "https://api.anthropic.com",
            ),
        ] {
            assert_eq!(
                check_strict_binding(
                    WireProtocol::Responses,
                    Some(&binding),
                    Some(&responses_strict(json!(true)))
                ),
                Err(StrictField::ResponsesTextFormat)
            );
            for body in [
                responses_strict(json!(false)),
                responses_strict(json!(null)),
                responses_strict(json!("invalid")),
                json!({"input":"hi"}),
            ] {
                assert!(
                    check_strict_binding(WireProtocol::Responses, Some(&binding), Some(&body))
                        .is_ok()
                );
            }
        }
        assert_eq!(
            check_strict_binding(
                WireProtocol::Responses,
                None,
                Some(&responses_strict(json!(true)))
            ),
            Err(StrictField::ResponsesTextFormat)
        );
    }

    #[test]
    fn strict_filter_skips_the_unknown_binding_and_keeps_the_guaranteeing_one() {
        use mw_core::types::ProviderFormat;
        for (protocol, unknown, guaranteed, body, field) in [
            (
                WireProtocol::Responses,
                bound_entry(
                    "unknown",
                    ProviderFormat::OpenAI,
                    "https://api.deepseek.com/v1",
                ),
                bound_entry(
                    "native",
                    ProviderFormat::OpenAIResponses,
                    "https://api.openai.com/v1",
                ),
                responses_strict(json!(true)),
                StrictField::ResponsesTextFormat,
            ),
            (
                WireProtocol::ChatCompletions,
                bound_entry(
                    "unknown",
                    ProviderFormat::OpenAI,
                    "https://api.mistral.ai/v1",
                ),
                bound_entry(
                    "openai",
                    ProviderFormat::OpenAI,
                    "https://api.openai.com/v1",
                ),
                chat_strict(json!(true)),
                StrictField::ChatResponseFormat,
            ),
        ] {
            assert_eq!(
                check_strict_binding(protocol, Some(&unknown), Some(&body)),
                Err(field)
            );
            assert!(check_strict_binding(protocol, Some(&guaranteed), Some(&body)).is_ok());
        }
        assert_eq!(
            crate::failover_log::SkipReason::StrictResponseFormatUnproven {
                field: StrictField::ResponsesTextFormat
            }
            .detail(),
            "skipped: binding does not prove a strict JSON schema for text.format.strict"
        );
    }
}
