use std::collections::HashMap;

use mw_core::{config::ModelWardenConfig, types::ProviderEntry};
use serde_json::Value;

use crate::failover_log::StrictField;
use crate::protocol_bridge::WireProtocol;

/// Capability tier of a provider entry for image routing.
///
/// - [`ImageCapabilityTier::Capable`]: bound (`account_ref` present) and
///   declared `capabilities.input.image == true`.
/// - [`ImageCapabilityTier::Unknown`]: bound but no declared input direction
///   for the model binding — capability state can still come from discovery.
/// - [`ImageCapabilityTier::Incapable`]: declared `image == false`, or no
///   `account_ref` binding / unresolvable model name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ImageCapabilityTier {
    Capable,
    Unknown,
    Incapable,
}

/// Classify one entry using an explicit input direction first and the
/// authenticated per-binding discovery snapshot when input was omitted.
/// Matching both provider identity and priority keeps duplicate model
/// bindings from borrowing another binding's catalog result.
pub(crate) fn image_capability_tier_with_discovery(
    config: &ModelWardenConfig,
    entry: &ProviderEntry,
    snapshots: &[mw_core::types::RouteProviderDiscoverySnapshot],
) -> ImageCapabilityTier {
    if entry.account_ref.is_none() {
        return ImageCapabilityTier::Incapable;
    }
    match capability_tier_for_model(config, &entry.name) {
        ImageCapabilityTier::Unknown => snapshots
            .iter()
            .find(|snapshot| {
                snapshot.provider_ref == entry.name
                    && snapshot.priority == entry.priority
                    && snapshot.observation_status
                        == mw_core::types::DiscoveryObservationStatus::Known
            })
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

/// Single shared predicate for "this entry can serve current-message
/// images". [`partition_image_capability`] remains the planner-side truth;
/// route resolution reuses this exact predicate for its pre-filter
/// starvation probe (`RouteResolution::unfiltered_has_capable`) so the two
/// views cannot drift.
pub(crate) fn entry_is_image_capable_with_discovery(
    config: &ModelWardenConfig,
    entry: &ProviderEntry,
    snapshots: &[mw_core::types::RouteProviderDiscoverySnapshot],
) -> bool {
    image_capability_tier_with_discovery(config, entry, snapshots) == ImageCapabilityTier::Capable
}

pub(crate) fn entry_can_serve_current_image_with_discovery(
    config: &ModelWardenConfig,
    entry: &ProviderEntry,
    snapshots: &[mw_core::types::RouteProviderDiscoverySnapshot],
) -> bool {
    matches!(
        image_capability_tier_with_discovery(config, entry, snapshots),
        ImageCapabilityTier::Capable | ImageCapabilityTier::Unknown
    )
}

/// Per-entry health-recording flag derived from the capability tier (D2c):
/// unknown-tier failures must not write provider-health cooldowns; capable
/// and incapable entries record normally.
pub(crate) fn records_provider_health(tier: ImageCapabilityTier) -> bool {
    tier != ImageCapabilityTier::Unknown
}

/// A routing group: entries plus a parallel per-entry health-record slice
/// aligned by index. `record_health[i]` is `false` ONLY for unknown-tier
/// entries.
#[derive(Debug, Clone)]
pub(crate) struct ProviderGroup {
    pub entries: Vec<ProviderEntry>,
    pub record_health: Vec<bool>,
}

impl ProviderGroup {
    fn new(entries: Vec<ProviderEntry>, record_health: Vec<bool>) -> Self {
        debug_assert_eq!(entries.len(), record_health.len());
        Self {
            entries,
            record_health,
        }
    }

    fn from_pairs(pairs: impl IntoIterator<Item = (ProviderEntry, bool)>) -> Self {
        let pairs: Vec<(ProviderEntry, bool)> = pairs.into_iter().collect();
        Self::new(
            pairs.iter().map(|(entry, _)| entry.clone()).collect(),
            pairs.into_iter().map(|(_, record)| record).collect(),
        )
    }

    fn all_records(entries: Vec<ProviderEntry>) -> Self {
        Self::new(entries.clone(), vec![true; entries.len()])
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn prefer_fallbacks(&mut self, preferred: impl Fn(&ProviderEntry) -> bool) {
        if self.entries.len() < 3 || self.entries.len() != self.record_health.len() {
            return;
        }
        let mut pairs: Vec<_> = std::mem::take(&mut self.entries)
            .into_iter()
            .zip(std::mem::take(&mut self.record_health))
            .collect();
        // The selected primary stays first, and configured order survives
        // within each fallback class. Health flags move with their entries.
        pairs[1..].sort_by_cached_key(|(entry, _)| !preferred(entry));
        (self.entries, self.record_health) = pairs.into_iter().unzip();
    }
}

pub(crate) struct ImageCapabilityPartition {
    pub capable: ProviderGroup,
    pub unknown: ProviderGroup,
    /// Kept available for partition-level tests; resolver traffic goes
    /// through the interleaved `non_capable` group.
    #[allow(dead_code)]
    pub incapable: ProviderGroup,
    /// Merged last-resort group (unknown + incapable) preserving the
    /// original relative order across both sub-tiers.
    pub non_capable: ProviderGroup,
}

/// Partition entries into capable / unknown / incapable groups while
/// preserving relative order within each group.
#[cfg(test)]
pub(crate) fn partition_image_capability(
    config: &ModelWardenConfig,
    providers: &[ProviderEntry],
) -> ImageCapabilityPartition {
    partition_image_capability_with_discovery(config, providers, &[])
}

fn partition_image_capability_with_discovery(
    config: &ModelWardenConfig,
    providers: &[ProviderEntry],
    snapshots: &[mw_core::types::RouteProviderDiscoverySnapshot],
) -> ImageCapabilityPartition {
    let mut capable = Vec::new();
    let mut unknown = Vec::new();
    let mut incapable = Vec::new();
    let mut non_capable = Vec::new();
    for entry in providers {
        let tier = image_capability_tier_with_discovery(config, entry, snapshots);
        let record = records_provider_health(tier);
        match tier {
            ImageCapabilityTier::Capable => capable.push((entry.clone(), true)),
            ImageCapabilityTier::Unknown => {
                unknown.push((entry.clone(), record));
                non_capable.push((entry.clone(), record));
            }
            ImageCapabilityTier::Incapable => {
                incapable.push((entry.clone(), record));
                non_capable.push((entry.clone(), record));
            }
        }
    }
    ImageCapabilityPartition {
        capable: ProviderGroup::from_pairs(capable),
        unknown: ProviderGroup::from_pairs(unknown),
        incapable: ProviderGroup::from_pairs(incapable),
        non_capable: ProviderGroup::from_pairs(non_capable),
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

/// Responses stores a function's returned parts in `output`, separately
/// from user content and from built-in tools with different schemas.
pub(crate) fn response_tool_output_parts(item: &Value) -> &[Value] {
    if item["type"] == "function_call_output"
        && let Some(parts) = item.get("output").and_then(Value::as_array)
    {
        return parts;
    }
    &[]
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
                            || response_tool_output_parts(item)
                                .iter()
                                .any(|part| part["type"] == image_type)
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
        item.get("role").and_then(Value::as_str).is_some()
            || matches!(
                item.get("type").and_then(Value::as_str),
                Some("function_call") | Some("function_call_output")
            )
    }
    fn is_direct(item: &Value) -> bool {
        item.get("role").and_then(Value::as_str).is_none()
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
        if protocol == WireProtocol::Responses
            && item["type"] == "function_call_output"
            && let Some(parts) = item.get_mut("output").and_then(Value::as_array_mut)
        {
            let before = parts.len();
            parts.retain(|part| part["type"] != image_type);
            if before > 0 && parts.is_empty() {
                item["output"] = Value::String(String::new());
            }
        }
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
                && items[index].get("role").and_then(Value::as_str).is_none()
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
            && items[index].get("role").and_then(Value::as_str).is_none()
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

// ---------------------------------------------------------------------------
// Shared image-routing policy
// ---------------------------------------------------------------------------

/// Which provider group to try first in the image-routing decision.
///
/// Time-exclusion 503 handling reads the exclusion set from the route
/// resolution directly (see [`time_excluded_covers_image_capable`]); the
/// plan itself needs no copy of it.
#[derive(Debug, Clone)]
pub(crate) enum ImageRoutingPlan {
    /// Current message has an image — try image-capable providers first,
    /// then unknown-tier providers as last resort (D2b).  `image_error_for_non_capable`
    /// is the error message to use when all image-capable providers fail and no
    /// non-capable fallback is allowed.
    CurrentImage {
        image_capable: ProviderGroup,
        unknown_capable: ProviderGroup,
    },
    /// Historical images with `drop_historical_image_fallback` enabled —
    /// try image-capable first, then strip and try the rest (unknown +
    /// incapable, in original relative order) on failure.
    HistoricalFallback {
        image_capable: ProviderGroup,
        non_image_capable: ProviderGroup,
    },
    /// No image constraints — route to all providers in priority order.
    All { providers: ProviderGroup },
}

impl ImageRoutingPlan {
    pub(crate) fn prefer_native_thinking(
        &mut self,
        level: mw_core::thinking::ThinkingLevel,
        is_healthy: impl Fn(&ProviderEntry) -> bool,
    ) {
        let preferred = |entry: &ProviderEntry| {
            is_healthy(entry) && crate::thinking_wire::natively_supports_level(entry, level)
        };
        match self {
            Self::CurrentImage {
                image_capable,
                unknown_capable,
            } => {
                image_capable.prefer_fallbacks(preferred);
                unknown_capable.prefer_fallbacks(preferred);
            }
            Self::HistoricalFallback {
                image_capable,
                non_image_capable,
            } => {
                image_capable.prefer_fallbacks(preferred);
                non_image_capable.prefer_fallbacks(preferred);
            }
            Self::All { providers } => providers.prefer_fallbacks(preferred),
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
    snapshots: &[mw_core::types::RouteProviderDiscoverySnapshot],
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
    snapshots
        .iter()
        .find(|snapshot| {
            snapshot.provider_ref == entry.name
                && snapshot.priority == entry.priority
                && snapshot.observation_status == mw_core::types::DiscoveryObservationStatus::Known
        })
        .and_then(|snapshot| snapshot.capabilities.as_ref())
        .and_then(|capabilities| capabilities.pointer(pointer))
        .and_then(Value::as_bool)
}

fn capability_support(
    config: &ModelWardenConfig,
    entry: &ProviderEntry,
    snapshots: &[mw_core::types::RouteProviderDiscoverySnapshot],
    capability: crate::failover_log::RequestCapability,
) -> Option<bool> {
    use crate::failover_log::RequestCapability;
    match capability {
        RequestCapability::Tools => binding_capability(
            config,
            entry,
            snapshots,
            |declared| declared.toolcall,
            "/toolcall",
        ),
        RequestCapability::Documents => binding_capability(
            config,
            entry,
            snapshots,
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
    snapshots: &[mw_core::types::RouteProviderDiscoverySnapshot],
) -> BindingParameterSupport {
    BindingParameterSupport {
        temperature: binding_capability(
            config,
            entry,
            snapshots,
            |declared| declared.temperature,
            "/temperature",
        ),
        parallel_tool_calls: binding_capability(
            config,
            entry,
            snapshots,
            |declared| declared.parallel_tool_calls,
            "/parallel_tool_calls",
        ),
        verbosity: binding_capability(
            config,
            entry,
            snapshots,
            |declared| declared.verbosity,
            "/verbosity",
        ),
    }
}

/// Per-binding parameter support keyed by the binding identity the resolved
/// entry carries. Built once per forwarding stage; forward time reads it by
/// `(name, priority)`.
pub(crate) fn parameter_support_map<'a>(
    config: &ModelWardenConfig,
    entries: impl IntoIterator<Item = &'a ProviderEntry>,
    snapshots: &[mw_core::types::RouteProviderDiscoverySnapshot],
) -> HashMap<(String, u32), BindingParameterSupport> {
    entries
        .into_iter()
        .map(|entry| {
            (
                (entry.name.clone(), entry.priority),
                binding_parameter_support(config, entry, snapshots),
            )
        })
        .collect()
}

/// The result of request-time capability filtering.
pub(crate) struct CapabilityFilterOutcome {
    /// Bindings to route to. The full input list when `fallback` is non-empty.
    pub providers: Vec<ProviderEntry>,
    /// Explicitly incapable bindings, with the reason, when at least one
    /// capable/unknown binding remains. Empty on fallback (those bindings are
    /// attempted, so skip rows would contradict their attempt rows).
    pub excluded: Vec<(ProviderEntry, crate::failover_log::SkipReason)>,
    /// Needed capabilities that every binding explicitly lacks. Non-empty
    /// means today's behaviour was kept: try every binding.
    pub fallback: Vec<crate::failover_log::RequestCapability>,
}

/// Skip bindings that explicitly report they cannot serve a capability this
/// request needs. Unknown support stays usable; if every binding is excluded,
/// fall back to the whole list rather than failing the request.
pub(crate) fn filter_bindings_for_request(
    config: &ModelWardenConfig,
    providers: Vec<ProviderEntry>,
    snapshots: &[mw_core::types::RouteProviderDiscoverySnapshot],
    protocol: WireProtocol,
    body: Option<&Value>,
) -> CapabilityFilterOutcome {
    use crate::failover_log::SkipReason;
    let needed = request_required_capabilities(protocol, body);
    if needed.is_empty() {
        return CapabilityFilterOutcome {
            providers,
            excluded: Vec::new(),
            fallback: Vec::new(),
        };
    }
    let mut survivors = Vec::with_capacity(providers.len());
    let mut excluded = Vec::new();
    for entry in &providers {
        let missing = needed.iter().copied().find(|capability| {
            capability_support(config, entry, snapshots, *capability) == Some(false)
        });
        match missing {
            Some(capability) => {
                excluded.push((entry.clone(), SkipReason::CapabilityMissing { capability }))
            }
            None => survivors.push(entry.clone()),
        }
    }
    if survivors.is_empty() {
        return CapabilityFilterOutcome {
            providers,
            excluded: Vec::new(),
            fallback: needed,
        };
    }
    CapabilityFilterOutcome {
        providers: survivors,
        excluded,
        fallback: Vec::new(),
    }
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
/// A Messages-wire binding is never `Enforced`, whatever its host: the
/// Messages map refuses `strict: true` (B2) rather than pretending to keep it.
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

/// The result of request-time strict structured-output filtering.
pub(crate) struct StrictFilterOutcome {
    /// Bindings the request may use. Empty when `unsatisfied` is set: a
    /// guarantee request is never quietly downgraded to best effort.
    pub providers: Vec<ProviderEntry>,
    /// Excluded bindings, with the reason, recorded as skip rows.
    pub excluded: Vec<(ProviderEntry, crate::failover_log::SkipReason)>,
    /// Set when a strict guarantee was required and no binding remains: the
    /// caller refuses the request before any upstream call.
    pub unsatisfied: Option<StrictField>,
}

/// Skip bindings that cannot guarantee the strict structured output this
/// request demands. Unlike [`filter_bindings_for_request`] this is fail-closed:
/// when nothing remains the request is refused, never retried across bindings
/// that would silently treat `strict: true` as best effort.
pub(crate) fn filter_bindings_for_strict_output(
    client_protocol: WireProtocol,
    providers: Vec<ProviderEntry>,
    body: Option<&Value>,
) -> StrictFilterOutcome {
    use crate::failover_log::SkipReason;
    let keep_all = |providers: Vec<ProviderEntry>| StrictFilterOutcome {
        providers,
        excluded: Vec::new(),
        unsatisfied: None,
    };
    let Some(body) = body else {
        return keep_all(providers);
    };
    let StrictStructuredOutput::Required { field } =
        strict_structured_output(client_protocol, body)
    else {
        return keep_all(providers);
    };
    let mut survivors = Vec::with_capacity(providers.len());
    let mut excluded = Vec::new();
    for entry in &providers {
        match strict_binding_support(entry, client_protocol) {
            StrictBindingSupport::PassThrough | StrictBindingSupport::Enforced => {
                survivors.push(entry.clone())
            }
            StrictBindingSupport::Unknown => excluded.push((
                entry.clone(),
                SkipReason::StrictResponseFormatUnproven { field },
            )),
        }
    }
    if survivors.is_empty() {
        return StrictFilterOutcome {
            providers: Vec::new(),
            excluded,
            unsatisfied: Some(field),
        };
    }
    StrictFilterOutcome {
        providers: survivors,
        excluded,
        unsatisfied: None,
    }
}

/// Whether an actual excluded binding could satisfy the current-image plan.
/// Inspect exact candidates so a same-name sibling is never added by identity.
#[cfg(test)]
pub(crate) fn time_excluded_covers_image_capable(
    config: &ModelWardenConfig,
    time_excluded_entries: &[ProviderEntry],
) -> bool {
    time_excluded_covers_image_capable_with_discovery(config, time_excluded_entries, &[])
}

pub(crate) fn time_excluded_covers_image_capable_with_discovery(
    config: &ModelWardenConfig,
    time_excluded_entries: &[ProviderEntry],
    snapshots: &[mw_core::types::RouteProviderDiscoverySnapshot],
) -> bool {
    time_excluded_entries
        .iter()
        .any(|entry| entry_can_serve_current_image_with_discovery(config, entry, snapshots))
}

/// Decide the image-routing plan given the request body and provider set.
///
/// This function encapsulates the protocol-independent decision/policy
/// layer.  It does **not** perform any body conversion or upstream
/// forwarding — handlers remain responsible for those protocol-specific
/// concerns.
///
/// Returns `None` when the current message has an image but no
/// image-capable provider exists, signalling the handler to return a 400 —
/// or a 503 when the exclusion was caused by time-window schedules (checked
/// via [`time_excluded_covers_image_capable`] at the call site).
#[cfg(test)]
pub(crate) fn resolve_image_routing_plan(
    config: &ModelWardenConfig,
    providers: &[ProviderEntry],
    protocol: WireProtocol,
    body: Option<&Value>,
) -> Option<ImageRoutingPlan> {
    resolve_image_routing_plan_with_discovery(config, providers, &[], protocol, body)
}

pub(crate) fn resolve_image_routing_plan_with_discovery(
    config: &ModelWardenConfig,
    providers: &[ProviderEntry],
    snapshots: &[mw_core::types::RouteProviderDiscoverySnapshot],
    protocol: WireProtocol,
    body: Option<&Value>,
) -> Option<ImageRoutingPlan> {
    let current_message_has_image =
        body.is_some_and(|b| body_has_current_message_image(protocol, b));
    let request_has_images = body.is_some_and(|b| request_has_images(protocol, b));

    if current_message_has_image {
        let partition = partition_image_capability_with_discovery(config, providers, snapshots);
        if partition.capable.is_empty() && partition.unknown.is_empty() {
            return None;
        }
        Some(ImageRoutingPlan::CurrentImage {
            image_capable: partition.capable,
            unknown_capable: partition.unknown,
        })
    } else if request_has_images && config.proxy.drop_historical_image_fallback {
        let partition = partition_image_capability_with_discovery(config, providers, snapshots);
        Some(ImageRoutingPlan::HistoricalFallback {
            image_capable: partition.capable,
            non_image_capable: partition.non_capable,
        })
    } else {
        Some(ImageRoutingPlan::All {
            providers: ProviderGroup::all_records(providers.to_vec()),
        })
    }
}

/// Extract the primary provider list from a routing plan (the first group
/// to try).  For `HistoricalFallback` this is `image_capable`; for the
/// other variants it is the single embedded group.
#[cfg(test)]
pub(crate) fn plan_primary_group(plan: &ImageRoutingPlan) -> &[ProviderEntry] {
    match plan {
        ImageRoutingPlan::CurrentImage { image_capable, .. } => &image_capable.entries,
        ImageRoutingPlan::HistoricalFallback { image_capable, .. } => &image_capable.entries,
        ImageRoutingPlan::All { providers, .. } => &providers.entries,
    }
}

/// Extract the fallback (non-capable) provider list from a routing plan,
/// if the plan is `HistoricalFallback`.
#[cfg(test)]
pub(crate) fn plan_fallback_group(plan: &ImageRoutingPlan) -> Option<&[ProviderEntry]> {
    match plan {
        ImageRoutingPlan::HistoricalFallback {
            non_image_capable, ..
        } => Some(&non_image_capable.entries),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn seeded_thinking_preference_is_a_stable_fallback_partition() {
        use mw_core::thinking::{ThinkingLevel, ThinkingProfile, WireLevel};

        const SEED: u64 = 29_242_044;
        let mut sample = SEED;
        for case in 0..128 {
            let count = 3 + case % 12;
            let mut identities = Vec::new();
            let mut entries = Vec::new();
            let mut records = Vec::new();
            for index in 0..count {
                sample = sample.wrapping_mul(6364136223846793005).wrapping_add(1);
                let exact = sample >> 63 != 0;
                let healthy = (sample >> 62) & 1 != 0;
                let record = (sample >> 61) & 1 != 0;
                let level = if exact {
                    ThinkingLevel::High
                } else {
                    ThinkingLevel::Low
                };
                entries.push(ProviderEntry {
                    priority: index as u32,
                    thinking_profile: Some(ThinkingProfile::new(
                        [(level, WireLevel::Str(level.as_str().into()))]
                            .into_iter()
                            .collect(),
                    )),
                    ..Default::default()
                });
                records.push(record);
                identities.push((healthy, exact));
            }
            let mut plan = ImageRoutingPlan::All {
                providers: ProviderGroup::new(entries, records.clone()),
            };
            plan.prefer_native_thinking(ThinkingLevel::High, |entry| {
                identities[entry.priority as usize].0
            });
            let ImageRoutingPlan::All { providers } = plan else {
                unreachable!()
            };
            let preferred = |index: &usize| identities[*index] == (true, true);
            let expected: Vec<_> = std::iter::once(0)
                .chain((1..count).filter(preferred))
                .chain((1..count).filter(|index| !preferred(index)))
                .map(|index| (index as u32, records[index]))
                .collect();
            let actual: Vec<_> = providers
                .entries
                .iter()
                .map(|entry| entry.priority)
                .zip(providers.record_health)
                .collect();
            assert_eq!(
                actual, expected,
                "seed={SEED} case={case} eligibility={identities:?}"
            );
        }
    }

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
                    default_parameters: None,
                },
            );
        }
        config.proxy.drop_historical_image_fallback = drop_historical;
        config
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
            claude_subscription_endpoint: false,
            account_ref: Some(format!("acct-{i}")),
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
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
        let entries = make_entries(2);
        let snapshots = vec![
            discovered_image_snapshot(0, DiscoveryObservationStatus::Known, Some(true)),
            discovered_image_snapshot(1, DiscoveryObservationStatus::Known, Some(false)),
        ];

        assert_eq!(
            image_capability_tier_with_discovery(&config, &entries[0], &snapshots),
            ImageCapabilityTier::Capable
        );
        assert_eq!(
            image_capability_tier_with_discovery(&config, &entries[1], &snapshots),
            ImageCapabilityTier::Incapable
        );
        let plan = resolve_image_routing_plan_with_discovery(
            &config,
            &entries,
            &snapshots,
            WireProtocol::ChatCompletions,
            Some(&current_image_body()),
        )
        .expect("a discovered image-capable binding should produce a plan");
        let ImageRoutingPlan::CurrentImage {
            image_capable,
            unknown_capable,
        } = plan
        else {
            panic!("current image should use the current-image plan");
        };
        assert_eq!(image_capable.entries.len(), 1);
        assert_eq!(image_capable.entries[0].name, "provider-0");
        assert!(unknown_capable.entries.is_empty());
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
            image_capability_tier_with_discovery(&config, &entry, &[]),
            ImageCapabilityTier::Unknown,
            "omitted input is unknown, not an explicit image=false"
        );

        let discovered_true =
            discovered_image_snapshot(0, DiscoveryObservationStatus::Known, Some(true));
        assert_eq!(
            image_capability_tier_with_discovery(&config, &entry, &[discovered_true]),
            ImageCapabilityTier::Capable,
            "reasoning-only declaration must defer image support to discovery"
        );

        let discovered_false =
            discovered_image_snapshot(0, DiscoveryObservationStatus::Known, Some(false));
        assert_eq!(
            image_capability_tier_with_discovery(&config, &entry, &[discovered_false]),
            ImageCapabilityTier::Incapable,
            "known discovery may establish that omitted input.image is unsupported"
        );
    }

    #[test]
    fn operator_image_declaration_wins_over_discovery() {
        use mw_core::types::DiscoveryObservationStatus;

        let config = make_config(&[false, true], false);
        let entries = make_entries(2);
        let snapshots = vec![
            discovered_image_snapshot(0, DiscoveryObservationStatus::Known, Some(true)),
            discovered_image_snapshot(1, DiscoveryObservationStatus::Known, Some(false)),
        ];

        assert_eq!(
            image_capability_tier_with_discovery(&config, &entries[0], &snapshots),
            ImageCapabilityTier::Incapable,
            "an explicit false declaration must not be upgraded"
        );
        assert_eq!(
            image_capability_tier_with_discovery(&config, &entries[1], &snapshots),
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
                image_capability_tier_with_discovery(&config, &entry, &[snapshot]),
                ImageCapabilityTier::Unknown
            );
        }

        let mut mismatched =
            discovered_image_snapshot(0, DiscoveryObservationStatus::Known, Some(true));
        mismatched.provider_ref = "another-provider".into();
        assert_eq!(
            image_capability_tier_with_discovery(&config, &entry, &[mismatched]),
            ImageCapabilityTier::Unknown
        );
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
        let providers = make_entries(2);
        let plan = resolve_image_routing_plan(
            &config,
            &providers,
            WireProtocol::ChatCompletions,
            Some(&current_image_body()),
        )
        .expect("plan exists");
        let group = plan_primary_group(&plan);
        assert_eq!(group.len(), 1);
        assert_eq!(group[0].name, "provider-0");
    }

    #[test]
    fn policy_historical_toggle_true_tries_capable_then_noncapable() {
        let config = make_config(&[true, false], true);
        let providers = make_entries(2);
        let plan = resolve_image_routing_plan(
            &config,
            &providers,
            WireProtocol::ChatCompletions,
            Some(&historical_image_body()),
        )
        .expect("plan exists");
        let primary = plan_primary_group(&plan);
        assert_eq!(primary.len(), 1);
        assert_eq!(primary[0].name, "provider-0");
        let fallback = plan_fallback_group(&plan).expect("fallback exists");
        assert_eq!(fallback.len(), 1);
        assert_eq!(fallback[0].name, "provider-1");
    }

    #[test]
    fn policy_historical_toggle_false_routes_to_all() {
        let config = make_config(&[true, false], false);
        let providers = make_entries(2);
        let plan = resolve_image_routing_plan(
            &config,
            &providers,
            WireProtocol::ChatCompletions,
            Some(&historical_image_body()),
        )
        .expect("plan exists");
        let group = plan_primary_group(&plan);
        assert_eq!(group.len(), 2);
        assert_eq!(group[0].name, "provider-0");
        assert_eq!(group[1].name, "provider-1");
        assert!(plan_fallback_group(&plan).is_none());
    }

    #[test]
    fn policy_text_only_no_images_routes_to_all() {
        let config = make_config(&[true, false], true);
        let providers = make_entries(2);
        let plan = resolve_image_routing_plan(
            &config,
            &providers,
            WireProtocol::ChatCompletions,
            Some(&text_only_body()),
        )
        .expect("plan exists");
        let group = plan_primary_group(&plan);
        assert_eq!(group.len(), 2);
        assert_eq!(group[0].name, "provider-0");
        assert_eq!(group[1].name, "provider-1");
    }

    #[test]
    fn policy_inline_provider_stays_noncapable_via_partition() {
        let config = make_config(&[false], false);
        let providers = make_entries(1);
        let partition = partition_image_capability(&config, &providers);
        assert!(partition.capable.is_empty());
        assert_eq!(partition.incapable.entries.len(), 1);
        assert_eq!(
            partition.incapable.record_health,
            vec![true],
            "incapable entries keep cooling normally"
        );
    }

    #[test]
    fn partition_unknown_tier_unknown_class_is_last_resort_group() {
        // account_ref present but no CapabilityDeclaration at all.
        let config = make_config_tiers(&[None], true);
        let providers = make_entries(1);
        let partition = partition_image_capability(&config, &providers);
        assert!(partition.capable.is_empty());
        assert!(partition.incapable.is_empty());
        assert_eq!(partition.unknown.entries.len(), 1);
        assert_eq!(
            partition.unknown.record_health,
            vec![false],
            "unknown-tier entries must not record provider-health cooldowns"
        );
    }

    #[test]
    fn partition_unknown_tier_declared_false_goes_to_incapable() {
        let config = make_config_tiers(&[Some(false)], true);
        let providers = make_entries(1);
        let partition = partition_image_capability(&config, &providers);
        assert!(partition.capable.is_empty());
        assert!(partition.unknown.is_empty());
        assert_eq!(partition.incapable.entries.len(), 1);
        assert_eq!(partition.incapable.record_health, vec![true]);
    }

    #[test]
    fn partition_unknown_tier_account_ref_none_with_declared_caps_is_incapable() {
        // Capabilities ARE declared for provider-0, but the entry has no
        // account_ref binding — unreachable model binding → incapable.
        let config = make_config_tiers(&[Some(true)], true);
        let providers = vec![entry_without_account_ref(0)];
        let partition = partition_image_capability(&config, &providers);
        assert!(partition.capable.is_empty());
        assert!(partition.unknown.is_empty());
        assert_eq!(partition.incapable.entries.len(), 1);
        assert_eq!(partition.incapable.record_health, vec![true]);
    }

    #[test]
    fn partition_unknown_group_preserves_relative_ordering() {
        // Mixed tiers with reversed priorities; both unknown-tier entries
        // must appear in post-evaluation order within the unknown group.
        let config = make_config_tiers(&[None, Some(false), Some(true), None], true);
        let mut providers = make_entries(4);
        providers[0].priority = 40;
        providers[3].priority = 10;

        let partition = partition_image_capability(&config, &providers);
        assert_eq!(
            partition
                .unknown
                .entries
                .iter()
                .map(|e| e.name.as_str())
                .collect::<Vec<_>>(),
            vec!["provider-0", "provider-3"],
            "unknown group preserves post-evaluation order"
        );
        assert_eq!(partition.unknown.record_health, vec![false, false]);

        // Fallback absorption keeps interleaved order across unknown+incapable.
        let plan = resolve_image_routing_plan(
            &config,
            &providers,
            WireProtocol::ChatCompletions,
            Some(&historical_image_body()),
        )
        .expect("plan exists");
        let fallback = plan_fallback_group(&plan).expect("fallback exists");
        assert_eq!(
            fallback.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
            vec!["provider-0", "provider-1", "provider-3"]
        );
    }

    #[test]
    fn policy_current_image_unknown_last_resort() {
        // Only an unknown-tier provider is available — current-image
        // requests still produce a plan (unknown tried as last resort).
        let config = make_config_tiers(&[None], false);
        let providers = make_entries(1);
        let plan = resolve_image_routing_plan(
            &config,
            &providers,
            WireProtocol::ChatCompletions,
            Some(&current_image_body()),
        )
        .expect("plan must exist when unknown tier is non-empty");
        match &plan {
            ImageRoutingPlan::CurrentImage {
                image_capable,
                unknown_capable,
            } => {
                assert!(image_capable.is_empty());
                assert_eq!(unknown_capable.entries.len(), 1);
                assert_eq!(unknown_capable.record_health, vec![false]);
            }
            other => panic!("expected CurrentImage plan, got {other:?}"),
        }

        // With a capable provider present it stays in the primary group
        // and the unknown one trails separately.
        let config = make_config_tiers(&[Some(true), None], false);
        let providers = make_entries(2);
        let plan = resolve_image_routing_plan(
            &config,
            &providers,
            WireProtocol::ChatCompletions,
            Some(&current_image_body()),
        )
        .expect("plan exists");
        let ImageRoutingPlan::CurrentImage {
            image_capable,
            unknown_capable,
        } = &plan
        else {
            panic!("expected CurrentImage plan, got {plan:?}")
        };
        assert_eq!(image_capable.entries.len(), 1);
        assert_eq!(image_capable.record_health, vec![true]);
        assert_eq!(unknown_capable.entries.len(), 1);
        assert_eq!(unknown_capable.record_health, vec![false]);
    }

    #[test]
    fn policy_current_image_no_capable_returns_none() {
        // Declared-false only: capable AND unknown groups are empty.
        let config = make_config(&[false], false);
        let providers = make_entries(1);
        let plan = resolve_image_routing_plan(
            &config,
            &providers,
            WireProtocol::ChatCompletions,
            Some(&current_image_body()),
        );
        assert!(
            plan.is_none(),
            "no capable or unknown provider with current image must return None"
        );
    }

    #[test]
    fn pin_ordering_from_time_evaluation_survives_partition() {
        // Simulates post-evaluation order: provider-0 arrives FIRST despite
        // a higher priority number (as a time-window pin would place it).
        // partition_image_capable must preserve relative order within each
        // group so failover follows the time-evaluator's pin-first ordering,
        // not raw priority.
        let config = make_config(&[true, true], true);
        let mut providers = make_entries(2);
        providers[0].priority = 5;
        assert!(providers[0].priority > providers[1].priority);

        // CurrentImage path: pinned stays ahead of normal.
        let plan = resolve_image_routing_plan(
            &config,
            &providers,
            WireProtocol::ChatCompletions,
            Some(&current_image_body()),
        )
        .expect("plan exists");
        let group = plan_primary_group(&plan);
        assert_eq!(group.len(), 2);
        assert_eq!(
            group[0].name, "provider-0",
            "pin-first order must survive re-partition"
        );
        assert_eq!(group[0].priority, 5);
        assert_eq!(group[1].name, "provider-1");

        // HistoricalFallback path: both groups preserve post-eval order.
        let plan = resolve_image_routing_plan(
            &config,
            &providers,
            WireProtocol::ChatCompletions,
            Some(&historical_image_body()),
        )
        .expect("plan exists");
        let primary = plan_primary_group(&plan);
        assert_eq!(primary[0].name, "provider-0");
        assert_eq!(primary[1].name, "provider-1");

        // All path: same preservation.
        let plan = resolve_image_routing_plan(
            &config,
            &providers,
            WireProtocol::ChatCompletions,
            Some(&text_only_body()),
        )
        .expect("plan exists");
        let all = plan_primary_group(&plan);
        assert_eq!(all[0].name, "provider-0");
        assert_eq!(all[1].name, "provider-1");
    }

    fn excluded(name: &str, account_ref: Option<&str>) -> ProviderEntry {
        let mut entry = make_entry(0);
        entry.name = name.to_string();
        entry.account_ref = account_ref.map(str::to_string);
        entry
    }

    #[test]
    fn time_exclusion_image_intersection_matches_capable_excluded_entries() {
        // provider-0 declared image-capable, provider-1 text-only.
        let config = make_config(&[true, false], false);

        let capable_only = Vec::from([excluded("provider-0", Some("acct-0"))]);
        assert!(time_excluded_covers_image_capable(&config, &capable_only));

        let text_only = Vec::from([excluded("provider-1", Some("acct-1"))]);
        assert!(!time_excluded_covers_image_capable(&config, &text_only));

        let mixed = Vec::from([
            excluded("provider-1", Some("acct-1")),
            excluded("provider-0", Some("acct-0")),
        ]);
        assert!(time_excluded_covers_image_capable(&config, &mixed));

        assert!(
            !time_excluded_covers_image_capable(&config, &[]),
            "empty exclusion set must never block image requests"
        );
    }

    #[test]
    fn time_exclusion_image_intersection_requires_account_ref_and_declaration() {
        let config = make_config(&[true], false);

        // No account_ref: partition rule ignores such entries entirely.
        let no_account = Vec::from([excluded("provider-0", None)]);
        assert!(!time_excluded_covers_image_capable(&config, &no_account));

        // Unknown name (no model binding at all): never matches any tier.
        let unknown_name = Vec::from([excluded("ghost-provider", Some("acct-x"))]);
        assert!(!time_excluded_covers_image_capable(&config, &unknown_name));
    }

    #[test]
    fn time_exclusion_unknown_tier_model_counts_as_covering() {
        // provider-0 has an account_ref but NO CapabilityDeclaration →
        // unknown tier. Excluding it empties capable∪unknown just like a
        // declared-capable exclusion, so it must count as covering.
        let config = make_config_tiers(&[None], false);
        let unknown_tier = Vec::from([excluded("provider-0", Some("acct-0"))]);
        assert!(time_excluded_covers_image_capable(&config, &unknown_tier));

        // Declared-false models still do not cover.
        let incapable_config = make_config(&[false], false);
        let declared_false = Vec::from([excluded("provider-0", Some("acct-0"))]);
        assert!(!time_excluded_covers_image_capable(
            &incapable_config,
            &declared_false
        ));

        // Unknown tier WITHOUT account_ref is still non-covering.
        let no_binding = Vec::from([excluded("ghost-provider", None)]);
        assert!(!time_excluded_covers_image_capable(&config, &no_binding));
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
        let support = binding_parameter_support(&config, &entry("declared"), &[]);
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
        let support = binding_parameter_support(&config, &discovered, &snapshots);
        assert_eq!(support.temperature, Some(false));
        assert_eq!(support.parallel_tool_calls, Some(false));
        assert_eq!(support.verbosity, Some(true));

        // A non-Known snapshot is not evidence.
        let mut unknown = snapshots.clone();
        unknown[0].observation_status = mw_core::types::DiscoveryObservationStatus::Failed;
        assert_eq!(
            binding_parameter_support(&config, &discovered, &unknown),
            BindingParameterSupport::default()
        );
    }

    #[test]
    fn tools_request_skips_only_explicit_false_and_keeps_unknown() {
        use crate::failover_log::{RequestCapability, SkipReason};
        let config = config_with(&[
            ("false", toolcall(Some(false))),
            ("unknown", toolcall(None)),
            ("true", toolcall(Some(true))),
        ]);
        let providers = vec![entry("false"), entry("unknown"), entry("true")];
        let body = json!({"tools": [{"type": "function", "function": {"name": "x"}}]});

        let outcome = filter_bindings_for_request(
            &config,
            providers.clone(),
            &[],
            WireProtocol::ChatCompletions,
            Some(&body),
        );
        assert_eq!(
            outcome
                .providers
                .iter()
                .map(|provider| provider.name.as_str())
                .collect::<Vec<_>>(),
            ["unknown", "true"]
        );
        assert_eq!(outcome.excluded.len(), 1);
        assert_eq!(outcome.excluded[0].0.name, "false");
        assert_eq!(
            outcome.excluded[0].1,
            SkipReason::CapabilityMissing {
                capability: RequestCapability::Tools
            }
        );
        assert!(outcome.fallback.is_empty());

        // A request without tool definitions keeps every binding.
        let no_tools = filter_bindings_for_request(
            &config,
            providers,
            &[],
            WireProtocol::ChatCompletions,
            Some(&json!({"messages": [{"role": "user", "content": "hi"}]})),
        );
        assert_eq!(no_tools.providers.len(), 3);
        assert!(no_tools.excluded.is_empty());
    }

    #[test]
    fn all_incapable_tools_request_falls_back_to_trying_every_binding() {
        use crate::failover_log::RequestCapability;
        let config = config_with(&[
            ("one", toolcall(Some(false))),
            ("two", toolcall(Some(false))),
        ]);
        let outcome = filter_bindings_for_request(
            &config,
            vec![entry("one"), entry("two")],
            &[],
            WireProtocol::ChatCompletions,
            Some(&json!({"tools": [{"type": "function", "function": {"name": "x"}}]})),
        );
        assert_eq!(outcome.providers.len(), 2);
        assert!(
            outcome.excluded.is_empty(),
            "attempted bindings get no skip rows"
        );
        assert_eq!(outcome.fallback, vec![RequestCapability::Tools]);
    }

    #[test]
    fn document_request_skips_an_explicitly_pdf_incapable_binding() {
        use crate::failover_log::{RequestCapability, SkipReason};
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
        let outcome = filter_bindings_for_request(
            &config,
            vec![entry("no-pdf"), entry("pdf")],
            &[],
            WireProtocol::Messages,
            Some(&body),
        );
        assert_eq!(outcome.providers.len(), 1);
        assert_eq!(outcome.providers[0].name, "pdf");
        assert_eq!(
            outcome.excluded[0].1,
            SkipReason::CapabilityMissing {
                capability: RequestCapability::Documents
            }
        );
    }

    #[test]
    fn known_discovery_snapshot_can_supply_an_explicit_false() {
        let config = ModelWardenConfig::default_valid();
        let providers = vec![entry("snapshotted"), entry("unknown-status")];
        let snapshots = vec![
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
        let outcome = filter_bindings_for_request(
            &config,
            providers,
            &snapshots,
            WireProtocol::ChatCompletions,
            Some(&body),
        );
        assert_eq!(outcome.providers.len(), 1);
        assert_eq!(outcome.providers[0].name, "unknown-status");
        assert_eq!(outcome.excluded[0].0.name, "snapshotted");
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
        let outcome = filter_bindings_for_strict_output(
            WireProtocol::Responses,
            vec![binding.clone()],
            Some(&body),
        );
        assert!(outcome.unsatisfied.is_none());
        assert_eq!(outcome.providers.len(), 1, "the enforced binding is kept");
        assert!(outcome.excluded.is_empty());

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
        use crate::failover_log::{SkipReason, StrictField};
        use mw_core::types::ProviderFormat;
        let unknown = vec![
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
        ];
        let outcome = filter_bindings_for_strict_output(
            WireProtocol::Responses,
            unknown.clone(),
            Some(&responses_strict(json!(true))),
        );
        assert!(
            outcome.providers.is_empty(),
            "a strict request is never sent to a binding that cannot guarantee it"
        );
        assert_eq!(outcome.unsatisfied, Some(StrictField::ResponsesTextFormat));
        assert_eq!(outcome.excluded.len(), 2);
        assert!(outcome.excluded.iter().all(|(_, reason)| matches!(
            reason,
            SkipReason::StrictResponseFormatUnproven {
                field: StrictField::ResponsesTextFormat
            }
        )));

        // Best effort (false, null, absent, non-structured) is unchanged.
        for body in [
            responses_strict(json!(false)),
            responses_strict(json!(null)),
            json!({"input": "hi"}),
        ] {
            let outcome = filter_bindings_for_strict_output(
                WireProtocol::Responses,
                unknown.clone(),
                Some(&body),
            );
            assert_eq!(outcome.providers.len(), 2, "{body}");
            assert!(outcome.excluded.is_empty());
            assert_eq!(outcome.unsatisfied, None);
        }
    }

    #[test]
    fn strict_filter_skips_the_unknown_binding_and_keeps_the_guaranteeing_one() {
        use mw_core::types::ProviderFormat;
        let outcome = filter_bindings_for_strict_output(
            WireProtocol::Responses,
            vec![
                bound_entry(
                    "deepseek",
                    ProviderFormat::OpenAI,
                    "https://api.deepseek.com/v1",
                ),
                bound_entry(
                    "native",
                    ProviderFormat::OpenAIResponses,
                    "https://api.openai.com/v1",
                ),
            ],
            Some(&responses_strict(json!(true))),
        );
        assert!(outcome.unsatisfied.is_none());
        assert_eq!(outcome.providers.len(), 1);
        assert_eq!(outcome.providers[0].name, "native");
        assert_eq!(outcome.excluded.len(), 1);
        assert_eq!(outcome.excluded[0].0.name, "deepseek");
        assert_eq!(
            outcome.excluded[0].1.detail(),
            "skipped: binding does not prove a strict JSON schema for text.format.strict"
        );

        // The Chat spelling partitions the same way.
        let outcome = filter_bindings_for_strict_output(
            WireProtocol::ChatCompletions,
            vec![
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
            ],
            Some(&chat_strict(json!(true))),
        );
        assert_eq!(outcome.providers.len(), 1);
        assert_eq!(outcome.providers[0].name, "openai");
        assert_eq!(outcome.excluded[0].0.name, "unknown");
    }

    #[test]
    fn strip_historical_images_treats_null_role_as_absent_direct_image() {
        let with_later_user = json!({
            "input": [
                {"role": null, "type": "input_image", "image_url": "https://example.test/old.png"},
                {"role": "user", "content": [{"type": "input_text", "text": "latest"}]}
            ]
        });
        assert!(request_has_images(
            WireProtocol::Responses,
            &with_later_user
        ));
        let stripped = strip_historical_images(WireProtocol::Responses, &with_later_user);
        let items = stripped["input"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["role"], "user");
        assert!(!request_has_images(WireProtocol::Responses, &stripped));

        let no_user = json!({
            "input": [
                {"role": null, "type": "input_image", "image_url": "https://example.test/only.png"},
                {"role": "assistant", "content": [{"type": "output_text", "text": "done"}]}
            ]
        });
        let stripped_no_user = strip_historical_images(WireProtocol::Responses, &no_user);
        let items_no_user = stripped_no_user["input"].as_array().unwrap();
        assert_eq!(items_no_user.len(), 1);
        assert_eq!(items_no_user[0]["role"], "assistant");
        assert!(!request_has_images(
            WireProtocol::Responses,
            &stripped_no_user
        ));
    }
}
