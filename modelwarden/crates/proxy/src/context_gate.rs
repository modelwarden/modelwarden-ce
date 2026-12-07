//! Conservative request-context admission.
//!
//! Provider tokenizers are not available at this layer. Compact JSON size is
//! therefore useful diagnostic evidence, not an authoritative token count.
//! The pre-flight gate only removes a binding when the effective output
//! reserve alone is already larger than the binding's context window. Input
//! overflow remains provider-authoritative through the existing reactive 400
//! failover path.

use std::io::{self, Write};

use mw_core::types::ProviderEntry;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::protocol_bridge::{WireProtocol, convert_request};

const APPROXIMATE_BYTES_PER_TOKEN: u64 = 4;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextEstimateMethod {
    /// Historical JSONL records written before structured accounting.
    #[default]
    LegacyRawBodyBytesDiv3,
    /// Compact serialization of the parsed, post-preprocessing request,
    /// divided by four. This is advisory because tokenizers differ.
    ParsedCompactJsonBytesDiv4,
}

impl ContextEstimateMethod {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::LegacyRawBodyBytesDiv3 => "legacy raw-body bytes/3",
            Self::ParsedCompactJsonBytesDiv4 => "parsed compact-JSON bytes/4",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextEstimateConfidence {
    /// Historical records did not state uncertainty.
    #[default]
    LegacyUnspecified,
    /// Model-specific tokenization is unavailable.
    TokenizerUncertain,
    /// Tokenization and media accounting are both provider-specific.
    TokenizerAndMediaUncertain,
    /// Protocol conversion failed, so the original parsed shape is only a
    /// bounded diagnostic fallback.
    ConversionUncertain,
}

impl ContextEstimateConfidence {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::LegacyUnspecified => "legacy confidence unspecified",
            Self::TokenizerUncertain => "tokenizer-uncertain",
            Self::TokenizerAndMediaUncertain => "tokenizer/media-uncertain",
            Self::ConversionUncertain => "protocol-conversion-uncertain",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextTransport {
    #[default]
    Unknown,
    ChatCompletions,
    Responses,
    Messages,
}

impl From<WireProtocol> for ContextTransport {
    fn from(protocol: WireProtocol) -> Self {
        match protocol {
            WireProtocol::ChatCompletions => Self::ChatCompletions,
            WireProtocol::Responses => Self::Responses,
            WireProtocol::Messages => Self::Messages,
        }
    }
}

impl ContextTransport {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Unknown => "unknown/legacy transport",
            Self::ChatCompletions => "Chat Completions",
            Self::Responses => "Responses",
            Self::Messages => "Messages",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextGateBasis {
    /// Historical records hard-gated on the bytes/3 estimate.
    #[default]
    LegacyEstimatedInput,
    /// A valid client-authored output field exceeded the context window.
    ExplicitOutputReserve,
    /// A deterministic protocol-bridge output default exceeded the window.
    BridgeOutputDefault,
}

impl ContextGateBasis {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::LegacyEstimatedInput => "legacy estimated input",
            Self::ExplicitOutputReserve => "explicit output reserve",
            Self::BridgeOutputDefault => "protocol bridge output default",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputReserve {
    Explicit(u64),
    BridgeDefault(u64),
    Absent,
    Invalid,
}

impl OutputReserve {
    fn hard_gate(self, limit: u64) -> Option<(u64, ContextGateBasis)> {
        match self {
            Self::Explicit(tokens) if tokens > limit => {
                Some((tokens, ContextGateBasis::ExplicitOutputReserve))
            }
            Self::BridgeDefault(tokens) if tokens > limit => {
                Some((tokens, ContextGateBasis::BridgeOutputDefault))
            }
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ContextEstimate {
    pub(crate) input_estimate: u64,
    output_reserve: OutputReserve,
    pub(crate) method: ContextEstimateMethod,
    pub(crate) confidence: ContextEstimateConfidence,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ContextSkip {
    pub(crate) limit: u64,
    pub(crate) limit_source: mw_core::types::ContextWindowSource,
    pub(crate) input_estimate: u64,
    pub(crate) output_reserve: u64,
    pub(crate) method: ContextEstimateMethod,
    pub(crate) confidence: ContextEstimateConfidence,
    pub(crate) basis: ContextGateBasis,
    pub(crate) effective_transport: ContextTransport,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ContextRequest {
    chat: Option<ContextEstimate>,
    responses: Option<ContextEstimate>,
    messages: Option<ContextEstimate>,
    native_controls: NativeOutputControls,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct NativeOutputControls {
    ollama: ParsedNumber,
    gemini: ParsedNumber,
}

impl NativeOutputControls {
    fn from_body(body: &Value) -> Self {
        Self {
            ollama: parse_optional_u64(body.pointer("/options/num_predict")),
            gemini: parse_optional_u64(body.pointer("/generationConfig/maxOutputTokens")),
        }
    }

    fn preserves_explicit_reserve(self, entry: &ProviderEntry, reserve: OutputReserve) -> bool {
        let native = if crate::native_ollama::native_endpoint(entry) {
            self.ollama
        } else if crate::native_gemini::native_endpoint(entry) {
            self.gemini
        } else {
            return true;
        };
        match native {
            ParsedNumber::Absent => !entry.transparent_forward,
            ParsedNumber::Valid(native) => {
                matches!(reserve, OutputReserve::Explicit(generic) if generic == native)
            }
            ParsedNumber::Invalid => false,
        }
    }
}

impl ContextRequest {
    /// Builds all three target-protocol accounting variants from the parsed,
    /// post-DLP/tool-injection request. Converted values are dropped
    /// immediately; request content is never retained by this structure.
    #[cfg(test)]
    pub(crate) fn from_parsed(client_protocol: WireProtocol, body: &Value) -> Self {
        let client_reserve = parse_output_reserve(client_protocol, body);
        Self::from_parsed_for_targets(client_protocol, body, client_reserve, TargetProtocols::ALL)
    }

    /// Builds only variants that can affect a positive-window binding in the
    /// resolved set. Unknown and zero windows cannot hard-gate and therefore
    /// incur no conversion or serialization work.
    pub(crate) fn for_providers(
        client_protocol: WireProtocol,
        body: &Value,
        providers: &[ProviderEntry],
    ) -> Self {
        let client_reserve = parse_output_reserve(client_protocol, body);
        Self::from_parsed_for_targets(
            client_protocol,
            body,
            client_reserve,
            TargetProtocols::for_providers(client_reserve, providers),
        )
    }

    /// Reuse accounting only when the stage body is unchanged and every
    /// positive-window stage binding's target protocol is present. Historical
    /// image stripping or a cooldown bypass that restores a new target builds
    /// a fresh snapshot from the actual body dispatched for that stage.
    pub(crate) fn for_stage_providers(
        self,
        client_protocol: WireProtocol,
        original: Option<&Value>,
        stage: Option<&Value>,
        providers: &[ProviderEntry],
    ) -> Self {
        let body = stage.or(original).unwrap_or(&Value::Null);
        let client_reserve = parse_output_reserve(client_protocol, body);
        let targets = TargetProtocols::for_providers(client_reserve, providers);
        let body_changed = matches!((stage, original), (Some(stage), Some(original)) if stage != original)
            || matches!((stage, original), (Some(_), None));
        if !body_changed && self.covers(targets) {
            return self;
        }
        let empty = Value::Object(Default::default());
        Self::from_parsed_for_targets(
            client_protocol,
            stage.or(original).unwrap_or(&empty),
            client_reserve,
            targets,
        )
    }

    fn from_parsed_for_targets(
        client_protocol: WireProtocol,
        body: &Value,
        client_reserve: OutputReserve,
        targets: TargetProtocols,
    ) -> Self {
        if targets.is_empty() {
            return Self::default();
        }
        Self {
            chat: targets.chat.then(|| {
                estimate_target(
                    client_protocol,
                    WireProtocol::ChatCompletions,
                    body,
                    client_reserve,
                )
            }),
            responses: targets.responses.then(|| {
                estimate_target(
                    client_protocol,
                    WireProtocol::Responses,
                    body,
                    client_reserve,
                )
            }),
            messages: targets.messages.then(|| {
                estimate_target(
                    client_protocol,
                    WireProtocol::Messages,
                    body,
                    client_reserve,
                )
            }),
            native_controls: NativeOutputControls::from_body(body),
        }
    }

    fn covers(self, targets: TargetProtocols) -> bool {
        (!targets.chat || self.chat.is_some())
            && (!targets.responses || self.responses.is_some())
            && (!targets.messages || self.messages.is_some())
    }

    fn for_protocol(self, protocol: WireProtocol) -> Option<ContextEstimate> {
        match protocol {
            WireProtocol::ChatCompletions => self.chat,
            WireProtocol::Responses => self.responses,
            WireProtocol::Messages => self.messages,
        }
    }

    fn hard_gate_for_entry(
        self,
        entry: &ProviderEntry,
        limit: u64,
    ) -> Option<(ContextEstimate, u64, ContextGateBasis, WireProtocol)> {
        if crate::forward::is_chatgpt_subscription_backend(entry) {
            return None;
        }
        if crate::protocol_bridge::transport_family_can_vary(entry) {
            let chat = self.for_protocol(WireProtocol::ChatCompletions)?;
            let messages = self.for_protocol(WireProtocol::Messages)?;
            let chat_gate = chat.output_reserve.hard_gate(limit)?;
            let messages_gate = messages.output_reserve.hard_gate(limit)?;
            let effective = crate::protocol_bridge::effective_provider_protocol(entry);
            let estimate = self.for_protocol(effective)?;
            return (chat_gate == messages_gate).then_some((
                estimate,
                chat_gate.0,
                chat_gate.1,
                effective,
            ));
        }
        let effective = crate::protocol_bridge::effective_provider_protocol(entry);
        let estimate = self.for_protocol(effective)?;
        if !self
            .native_controls
            .preserves_explicit_reserve(entry, estimate.output_reserve)
        {
            return None;
        }
        let (output_reserve, basis) = estimate.output_reserve.hard_gate(limit)?;
        Some((estimate, output_reserve, basis, effective))
    }

    /// Reuse the request-level budget for an unchanged stage body, but
    /// account from the actual transformed body used by historical-image
    /// fallback. This keeps dispatch diagnostics aligned with forwarded JSON.
    #[cfg(test)]
    pub(crate) fn for_stage_body(
        self,
        client_protocol: WireProtocol,
        original: Option<&Value>,
        stage: Option<&Value>,
    ) -> Self {
        match (stage, original) {
            (Some(stage), Some(original)) if stage != original => {
                Self::from_parsed(client_protocol, stage)
            }
            (Some(stage), None) => Self::from_parsed(client_protocol, stage),
            _ => self,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct TargetProtocols {
    chat: bool,
    responses: bool,
    messages: bool,
}

impl TargetProtocols {
    #[cfg(test)]
    const ALL: Self = Self {
        chat: true,
        responses: true,
        messages: true,
    };

    fn for_providers(client_reserve: OutputReserve, providers: &[ProviderEntry]) -> Self {
        let mut targets = Self::default();
        for entry in providers.iter().filter(|entry| {
            entry.context_window.is_some_and(|limit| limit > 0)
                && !crate::forward::is_chatgpt_subscription_backend(entry)
        }) {
            let effective = crate::protocol_bridge::effective_provider_protocol(entry);
            targets.insert(effective);
            if !crate::protocol_bridge::transport_family_can_vary(entry) {
                continue;
            }
            let limit = entry.context_window.expect("filtered positive window");
            if matches!(client_reserve, OutputReserve::Explicit(tokens) if tokens > limit) {
                // Protocol conversion preserves a valid explicit reservation
                // across both flip-eligible families. Actual exclusion still
                // requires both converted estimates to prove the same gate.
                targets.chat = true;
                targets.messages = true;
            }
        }
        targets
    }

    fn insert(&mut self, protocol: WireProtocol) {
        match protocol {
            WireProtocol::ChatCompletions => self.chat = true,
            WireProtocol::Responses => self.responses = true,
            WireProtocol::Messages => self.messages = true,
        }
    }

    fn is_empty(self) -> bool {
        !self.chat && !self.responses && !self.messages
    }
}

/// Applies only proven hard skips. Approximate input estimates remain
/// advisory and therefore cannot remove a provider binding.
pub(crate) fn apply_context_gate(
    providers: Vec<ProviderEntry>,
    request: &ContextRequest,
) -> (Vec<ProviderEntry>, Vec<(ProviderEntry, ContextSkip)>) {
    let mut survivors = Vec::new();
    let mut undersized = Vec::new();
    for entry in providers {
        let skip = entry.context_window.and_then(|limit| {
            (limit > 0)
                .then(|| request.hard_gate_for_entry(&entry, limit))
                .flatten()
                .map(|(estimate, output_reserve, basis, effective)| ContextSkip {
                    limit,
                    limit_source: entry.context_window_source.unwrap_or_default(),
                    input_estimate: estimate.input_estimate,
                    output_reserve,
                    method: estimate.method,
                    confidence: estimate.confidence,
                    basis,
                    effective_transport: effective.into(),
                })
        });
        if let Some(skip) = skip {
            undersized.push((entry, skip));
        } else {
            survivors.push(entry);
        }
    }
    (survivors, undersized)
}

fn estimate_target(
    client_protocol: WireProtocol,
    target_protocol: WireProtocol,
    body: &Value,
    client_reserve: OutputReserve,
) -> ContextEstimate {
    if client_protocol == target_protocol {
        return estimate_value(body, client_reserve);
    }

    let Ok(converted) = convert_request(client_protocol, target_protocol, body.clone()) else {
        return ContextEstimate {
            input_estimate: approximate_tokens(compact_json_bytes(body)),
            output_reserve: OutputReserve::Invalid,
            method: ContextEstimateMethod::ParsedCompactJsonBytesDiv4,
            confidence: ContextEstimateConfidence::ConversionUncertain,
        };
    };

    let output_reserve = match client_reserve {
        OutputReserve::Invalid => OutputReserve::Invalid,
        OutputReserve::Absent
            if client_protocol == WireProtocol::ChatCompletions
                && target_protocol == WireProtocol::Messages =>
        {
            match parse_output_reserve(target_protocol, &converted) {
                OutputReserve::Explicit(4_096) => OutputReserve::BridgeDefault(4_096),
                _ => OutputReserve::Invalid,
            }
        }
        OutputReserve::Absent => OutputReserve::Absent,
        _ => parse_output_reserve(target_protocol, &converted),
    };
    estimate_value(&converted, output_reserve)
}

fn estimate_value(value: &Value, output_reserve: OutputReserve) -> ContextEstimate {
    ContextEstimate {
        input_estimate: approximate_tokens(compact_json_bytes(value)),
        output_reserve,
        method: ContextEstimateMethod::ParsedCompactJsonBytesDiv4,
        confidence: if contains_multimodal_data(value) {
            ContextEstimateConfidence::TokenizerAndMediaUncertain
        } else {
            ContextEstimateConfidence::TokenizerUncertain
        },
    }
}

fn parse_output_reserve(protocol: WireProtocol, body: &Value) -> OutputReserve {
    let Some(object) = body.as_object() else {
        return OutputReserve::Invalid;
    };
    match protocol {
        WireProtocol::ChatCompletions => {
            let completion = parse_optional_u64(object.get("max_completion_tokens"));
            let legacy = parse_optional_u64(object.get("max_tokens"));
            match (completion, legacy) {
                (ParsedNumber::Absent, ParsedNumber::Absent) => OutputReserve::Absent,
                (ParsedNumber::Valid(tokens), ParsedNumber::Absent)
                | (ParsedNumber::Absent, ParsedNumber::Valid(tokens)) => {
                    OutputReserve::Explicit(tokens)
                }
                (ParsedNumber::Valid(left), ParsedNumber::Valid(right)) if left == right => {
                    OutputReserve::Explicit(left)
                }
                _ => OutputReserve::Invalid,
            }
        }
        WireProtocol::Responses => match parse_optional_u64(object.get("max_output_tokens")) {
            ParsedNumber::Absent => OutputReserve::Absent,
            ParsedNumber::Valid(tokens) => OutputReserve::Explicit(tokens),
            ParsedNumber::Invalid => OutputReserve::Invalid,
        },
        WireProtocol::Messages => match parse_optional_u64(object.get("max_tokens")) {
            ParsedNumber::Absent => OutputReserve::Absent,
            ParsedNumber::Valid(tokens) => OutputReserve::Explicit(tokens),
            ParsedNumber::Invalid => OutputReserve::Invalid,
        },
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum ParsedNumber {
    #[default]
    Absent,
    Valid(u64),
    Invalid,
}

fn parse_optional_u64(value: Option<&Value>) -> ParsedNumber {
    const MAX_SAFE_JSON_INTEGER: u64 = 9_007_199_254_740_991;
    match value {
        None => ParsedNumber::Absent,
        Some(value) => value
            .as_u64()
            .filter(|tokens| *tokens <= MAX_SAFE_JSON_INTEGER)
            .map(ParsedNumber::Valid)
            .unwrap_or(ParsedNumber::Invalid),
    }
}

#[derive(Default)]
struct SaturatingByteCounter(u64);

impl Write for SaturatingByteCounter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .saturating_add(u64::try_from(buffer.len()).unwrap_or(u64::MAX));
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn compact_json_bytes(value: &Value) -> u64 {
    let mut counter = SaturatingByteCounter::default();
    if serde_json::to_writer(&mut counter, value).is_err() {
        u64::MAX
    } else {
        counter.0
    }
}

fn approximate_tokens(bytes: u64) -> u64 {
    bytes / APPROXIMATE_BYTES_PER_TOKEN
        + u64::from(!bytes.is_multiple_of(APPROXIMATE_BYTES_PER_TOKEN))
}

/// Estimated input tokens for a serialized request body. Forwarded bodies are
/// compact JSON, so this matches the context gate's parsed-bytes estimate.
/// Used to size the response-header and first-SSE-event waits.
pub(crate) fn approximate_input_tokens(body: &[u8]) -> u64 {
    approximate_tokens(u64::try_from(body.len()).unwrap_or(u64::MAX))
}

fn contains_multimodal_data(value: &Value) -> bool {
    let mut stack = vec![value];
    while let Some(value) = stack.pop() {
        match value {
            Value::Array(values) => stack.extend(values),
            Value::Object(values) => {
                for (key, value) in values {
                    if matches!(
                        key.as_str(),
                        "image_url" | "input_image" | "input_audio" | "audio" | "video_url"
                    ) || (key == "type"
                        && value.as_str().is_some_and(|kind| {
                            matches!(
                                kind,
                                "image" | "image_url" | "input_image" | "input_audio" | "video"
                            )
                        }))
                    {
                        return true;
                    }
                    if value.as_str().is_some_and(|text| {
                        text.starts_with("data:image/")
                            || text.starts_with("data:audio/")
                            || text.starts_with("data:video/")
                    }) {
                        return true;
                    }
                    stack.push(value);
                }
            }
            _ => {}
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;

    use super::*;
    use serde_json::json;

    struct CountingAllocator;

    thread_local! {
        static COUNT_ALLOCATIONS: Cell<bool> = const { Cell::new(false) };
        static ALLOCATION_COUNT: Cell<u64> = const { Cell::new(0) };
        static GROSS_ALLOCATED_BYTES: Cell<u64> = const { Cell::new(0) };
    }

    #[global_allocator]
    static TEST_ALLOCATOR: CountingAllocator = CountingAllocator;

    unsafe impl GlobalAlloc for CountingAllocator {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let pointer = unsafe { System.alloc(layout) };
            record_allocation(pointer, layout.size());
            pointer
        }

        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            let pointer = unsafe { System.alloc_zeroed(layout) };
            record_allocation(pointer, layout.size());
            pointer
        }

        unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
            unsafe { System.dealloc(pointer, layout) };
        }

        unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            let pointer = unsafe { System.realloc(pointer, layout, new_size) };
            record_allocation(pointer, new_size);
            pointer
        }
    }

    fn record_allocation(pointer: *mut u8, size: usize) {
        if pointer.is_null() || !COUNT_ALLOCATIONS.with(Cell::get) {
            return;
        }
        ALLOCATION_COUNT.with(|count| count.set(count.get().saturating_add(1)));
        GROSS_ALLOCATED_BYTES.with(|bytes| {
            bytes.set(
                bytes
                    .get()
                    .saturating_add(u64::try_from(size).unwrap_or(u64::MAX)),
            );
        });
    }

    fn entry(format: mw_core::types::ProviderFormat, limit: Option<u64>) -> ProviderEntry {
        ProviderEntry {
            name: "binding".into(),
            format,
            context_window: limit,
            ..Default::default()
        }
    }

    #[test]
    fn approximate_input_never_hard_skips_without_authoritative_tokens() {
        let request = ContextRequest::from_parsed(
            WireProtocol::ChatCompletions,
            &json!({
                "model": "route",
                "messages": [{"role": "tool", "content": "x".repeat(3_100_000)}],
                "max_completion_tokens": 128_000
            }),
        );
        let (survivors, skipped) = apply_context_gate(
            vec![entry(
                mw_core::types::ProviderFormat::OpenAI,
                Some(1_000_000),
            )],
            &request,
        );
        assert_eq!(survivors.len(), 1);
        assert!(request.chat.expect("chat estimate").input_estimate > 700_000);
        assert!(skipped.is_empty());
    }

    #[test]
    fn native_incident_sized_accounting_does_not_clone_the_body() {
        let body = json!({
            "model": "route",
            "messages": [{"role": "tool", "content": "x".repeat(3_100_000)}],
            "max_completion_tokens": 128_000
        });
        let provider = entry(mw_core::types::ProviderFormat::OpenAI, Some(1_000_000));

        ALLOCATION_COUNT.set(0);
        GROSS_ALLOCATED_BYTES.set(0);
        COUNT_ALLOCATIONS.set(true);
        let request = ContextRequest::for_providers(
            WireProtocol::ChatCompletions,
            &body,
            std::slice::from_ref(&provider),
        );
        COUNT_ALLOCATIONS.set(false);

        assert!(request.chat.is_some());
        assert!(
            GROSS_ALLOCATED_BYTES.get() < 64 * 1024,
            "native accounting allocated {} bytes",
            GROSS_ALLOCATED_BYTES.get()
        );
    }

    #[test]
    fn cross_protocol_accounting_allocation_is_linear_in_payload_size() {
        let payload_bytes = 256 * 1024;
        let body = json!({
            "model": "route",
            "messages": [{"role": "tool", "content": "x".repeat(payload_bytes)}],
            "max_completion_tokens": 256
        });
        let provider = entry(
            mw_core::types::ProviderFormat::OpenAIResponses,
            Some(1_000_000),
        );

        std::hint::black_box(ContextRequest::for_providers(
            WireProtocol::ChatCompletions,
            &body,
            std::slice::from_ref(&provider),
        ));
        ALLOCATION_COUNT.set(0);
        GROSS_ALLOCATED_BYTES.set(0);
        COUNT_ALLOCATIONS.set(true);
        let request = std::hint::black_box(ContextRequest::for_providers(
            WireProtocol::ChatCompletions,
            &body,
            std::slice::from_ref(&provider),
        ));
        COUNT_ALLOCATIONS.set(false);
        std::hint::black_box(request);

        let ceiling = u64::try_from(payload_bytes * 8 + 64 * 1024).unwrap();
        assert!(
            GROSS_ALLOCATED_BYTES.get() <= ceiling,
            "cross-protocol accounting allocated {} bytes for {payload_bytes} payload bytes (ceiling {ceiling})",
            GROSS_ALLOCATED_BYTES.get()
        );
    }

    #[test]
    fn context_overflow_matcher_allocates_nothing() {
        let body = br#"{"error":{"message":"maximum context length is 8192 tokens"}}"#;
        std::hint::black_box(crate::forward::body_matches_context_overflow(body));

        ALLOCATION_COUNT.set(0);
        GROSS_ALLOCATED_BYTES.set(0);
        COUNT_ALLOCATIONS.set(true);
        let matched = std::hint::black_box(crate::forward::body_matches_context_overflow(body));
        COUNT_ALLOCATIONS.set(false);

        assert!(matched);
        assert_eq!(ALLOCATION_COUNT.get(), 0, "matcher allocated");
        assert_eq!(GROSS_ALLOCATED_BYTES.get(), 0, "matcher allocated bytes");
    }

    #[test]
    fn explicit_output_reserve_alone_can_prove_a_binding_impossible() {
        let request = ContextRequest::from_parsed(
            WireProtocol::Responses,
            &json!({"model": "route", "input": "hi", "max_output_tokens": 257}),
        );
        let (survivors, skipped) = apply_context_gate(
            vec![entry(
                mw_core::types::ProviderFormat::OpenAIResponses,
                Some(256),
            )],
            &request,
        );
        assert!(survivors.is_empty());
        assert_eq!(skipped.len(), 1);
        assert_eq!(skipped[0].1.output_reserve, 257);
        assert_eq!(skipped[0].1.basis, ContextGateBasis::ExplicitOutputReserve);
    }

    #[test]
    fn chatgpt_subscription_ignores_reservations_removed_before_forwarding() {
        for (client_protocol, body) in [
            (
                WireProtocol::ChatCompletions,
                json!({"model": "route", "messages": [], "max_completion_tokens": 257}),
            ),
            (
                WireProtocol::Responses,
                json!({"model": "route", "input": [], "max_output_tokens": 257}),
            ),
            (
                WireProtocol::Messages,
                json!({"model": "route", "messages": [], "max_tokens": 257}),
            ),
        ] {
            let request = ContextRequest::from_parsed(client_protocol, &body);
            let mut subscription =
                entry(mw_core::types::ProviderFormat::OpenAIResponses, Some(256));
            subscription.chatgpt_subscription = true;

            let (survivors, skipped) = apply_context_gate(vec![subscription], &request);

            assert_eq!(survivors.len(), 1, "{client_protocol:?}");
            assert!(skipped.is_empty(), "{client_protocol:?}");
        }

        let request = ContextRequest::from_parsed(
            WireProtocol::Responses,
            &json!({"model": "route", "input": [], "max_output_tokens": 257}),
        );
        let (survivors, skipped) = apply_context_gate(
            vec![entry(
                mw_core::types::ProviderFormat::OpenAIResponses,
                Some(256),
            )],
            &request,
        );
        assert!(survivors.is_empty());
        assert_eq!(skipped.len(), 1);
        assert_eq!(skipped[0].1.basis, ContextGateBasis::ExplicitOutputReserve);
    }

    #[test]
    fn messages_bridge_default_is_accounted_for_transport_stable_binding() {
        let request = ContextRequest::from_parsed(
            WireProtocol::ChatCompletions,
            &json!({"model": "route", "messages": [{"role": "user", "content": "hi"}]}),
        );
        let mut stable_messages = entry(mw_core::types::ProviderFormat::Anthropic, Some(1_024));
        stable_messages.transparent_forward = true;
        let providers = vec![
            entry(mw_core::types::ProviderFormat::OpenAI, Some(1_024)),
            stable_messages,
        ];
        let (survivors, skipped) = apply_context_gate(providers, &request);
        assert_eq!(survivors.len(), 1);
        assert_eq!(survivors[0].format, mw_core::types::ProviderFormat::OpenAI);
        assert_eq!(skipped.len(), 1);
        assert_eq!(skipped[0].1.output_reserve, 4_096);
        assert_eq!(skipped[0].1.basis, ContextGateBasis::BridgeOutputDefault);
    }

    #[test]
    fn protocol_inapplicable_maxima_never_become_bridge_defaults() {
        for (client_protocol, body, target_format) in [
            (
                WireProtocol::Responses,
                json!({"model": "route", "input": "hi", "max_tokens": 257}),
                mw_core::types::ProviderFormat::OpenAI,
            ),
            (
                WireProtocol::ChatCompletions,
                json!({"model": "route", "messages": [], "max_output_tokens": 257}),
                mw_core::types::ProviderFormat::OpenAIResponses,
            ),
        ] {
            let mut provider = entry(target_format, Some(256));
            provider.transparent_forward = true;
            let request = ContextRequest::for_providers(
                client_protocol,
                &body,
                std::slice::from_ref(&provider),
            );

            let (survivors, skipped) = apply_context_gate(vec![provider], &request);

            assert_eq!(survivors.len(), 1, "{client_protocol:?}: {body}");
            assert!(skipped.is_empty(), "{client_protocol:?}: {body}");
        }
    }

    #[test]
    fn reactive_family_flip_requires_hard_proof_across_both_families() {
        let body = json!({
            "model": "route",
            "messages": [{"role": "user", "content": "hi"}]
        });
        let authored = entry(mw_core::types::ProviderFormat::Anthropic, Some(1_024));
        let request = ContextRequest::for_providers(
            WireProtocol::ChatCompletions,
            &body,
            std::slice::from_ref(&authored),
        );

        let (survivors, skipped) = apply_context_gate(vec![authored], &request);

        assert_eq!(survivors.len(), 1);
        assert!(skipped.is_empty());
    }

    #[test]
    fn enabled_anthropic_bridge_default_is_not_transport_stable() {
        let body = json!({
            "model": "route",
            "messages": [{"role": "user", "content": "hi"}]
        });
        let authored = entry(mw_core::types::ProviderFormat::Anthropic, Some(4_095));
        let request = ContextRequest::for_providers(
            WireProtocol::ChatCompletions,
            &body,
            std::slice::from_ref(&authored),
        );

        let (survivors, skipped) = apply_context_gate(vec![authored], &request);

        assert_eq!(survivors.len(), 1);
        assert!(skipped.is_empty());
    }

    #[test]
    fn inferred_transport_requires_hard_proof_across_both_learnable_families() {
        let body = json!({
            "model": "route",
            "messages": [{"role": "user", "content": "hi"}]
        });
        let mut inferred = entry(mw_core::types::ProviderFormat::Anthropic, Some(1_024));
        inferred.transport_inferred = true;
        let request = ContextRequest::for_providers(
            WireProtocol::ChatCompletions,
            &body,
            std::slice::from_ref(&inferred),
        );

        let (survivors, skipped) = apply_context_gate(vec![inferred], &request);

        assert_eq!(survivors.len(), 1);
        assert!(skipped.is_empty());
    }

    #[test]
    fn inferred_transport_hard_skips_when_both_families_prove_same_reserve() {
        let body = json!({
            "model": "route",
            "messages": [{"role": "user", "content": "hi"}],
            "max_completion_tokens": 500
        });
        let mut inferred = entry(mw_core::types::ProviderFormat::Anthropic, Some(256));
        inferred.transport_inferred = true;
        let request = ContextRequest::for_providers(
            WireProtocol::ChatCompletions,
            &body,
            std::slice::from_ref(&inferred),
        );
        let expected_messages = request.messages.expect("messages accounting");
        let chat = request.chat.expect("chat accounting");

        let (survivors, skipped) = apply_context_gate(vec![inferred], &request);

        assert!(survivors.is_empty());
        assert_eq!(skipped.len(), 1);
        assert_eq!(skipped[0].1.output_reserve, 500);
        assert_eq!(skipped[0].1.basis, ContextGateBasis::ExplicitOutputReserve);
        assert_eq!(
            skipped[0].1.input_estimate,
            expected_messages.input_estimate
        );
        assert_ne!(chat.input_estimate, expected_messages.input_estimate);
    }

    #[test]
    fn absent_zero_conflicting_or_invalid_output_fields_do_not_hard_skip() {
        for body in [
            json!({"model": "route", "messages": []}),
            json!({"model": "route", "messages": [], "max_tokens": 0}),
            json!({"model": "route", "messages": [], "max_tokens": null}),
            json!({"model": "route", "messages": [], "max_tokens": 900, "max_completion_tokens": 901}),
            json!({"model": "route", "messages": [], "max_tokens": -1}),
            json!({"model": "route", "messages": [], "max_tokens": 1.5}),
            json!({"model": "route", "messages": [], "max_tokens": "900"}),
            json!({"model": "route", "messages": [], "max_tokens": 9_007_199_254_740_992_u64}),
        ] {
            let request = ContextRequest::from_parsed(WireProtocol::ChatCompletions, &body);
            let (survivors, skipped) = apply_context_gate(
                vec![entry(mw_core::types::ProviderFormat::OpenAI, Some(1))],
                &request,
            );
            assert_eq!(survivors.len(), 1);
            assert!(skipped.is_empty());
        }
    }

    #[test]
    fn parsed_accounting_ignores_raw_whitespace_and_escape_spelling() {
        let literal: Value =
            serde_json::from_str(r#"{"model":"r","messages":[{"role":"user","content":"你好"}]}"#)
                .unwrap();
        let escaped: Value = serde_json::from_str(r#" { "model" : "r", "messages" : [ { "role" : "user", "content" : "\u4f60\u597d" } ] } "#).unwrap();
        let left = ContextRequest::from_parsed(WireProtocol::ChatCompletions, &literal);
        let right = ContextRequest::from_parsed(WireProtocol::ChatCompletions, &escaped);
        let left_chat = left.chat.expect("chat estimate");
        let right_chat = right.chat.expect("chat estimate");
        assert_eq!(left_chat.input_estimate, right_chat.input_estimate);
        assert_eq!(
            left_chat.confidence,
            ContextEstimateConfidence::TokenizerUncertain
        );
    }

    #[test]
    fn multimodal_and_huge_tool_data_stay_advisory() {
        let body = json!({
            "model": "route",
            "messages": [
                {"role": "tool", "content": "z".repeat(1_000_000)},
                {"role": "user", "content": [{"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}}]}
            ],
            "max_tokens": 32
        });
        let request = ContextRequest::from_parsed(WireProtocol::ChatCompletions, &body);
        assert_eq!(
            request.chat.expect("chat estimate").confidence,
            ContextEstimateConfidence::TokenizerAndMediaUncertain
        );
        let (survivors, skipped) = apply_context_gate(
            vec![entry(mw_core::types::ProviderFormat::OpenAI, Some(64))],
            &request,
        );
        assert_eq!(survivors.len(), 1);
        assert!(skipped.is_empty());
    }

    #[test]
    fn multimodal_shapes_receive_media_uncertainty_without_fetching() {
        for body in [
            json!({
                "model": "route",
                "messages": [{"role": "user", "content": [{
                    "type": "image_url",
                    "image_url": {"url": "https://media.invalid/image.png"}
                }]}]
            }),
            json!({
                "model": "route",
                "input": [{"role": "user", "content": [{
                    "type": "input_audio",
                    "audio": {"data": "data:audio/wav;base64,AAAA"}
                }]}]
            }),
            json!({
                "model": "route",
                "input": [{"role": "user", "content": [{
                    "type": "input_video",
                    "video_url": "https://media.invalid/video.mp4"
                }]}]
            }),
            json!({
                "model": "route",
                "messages": [{
                    "role": "tool",
                    "content": {"result": [{
                        "type": "input_image",
                        "image_url": "https://media.invalid/nested.png"
                    }]}
                }]
            }),
        ] {
            let request = ContextRequest::from_parsed(WireProtocol::ChatCompletions, &body);
            assert_eq!(
                request.chat.expect("chat estimate").confidence,
                ContextEstimateConfidence::TokenizerAndMediaUncertain,
                "{body}"
            );
        }
    }

    #[test]
    fn transformed_stage_body_gets_its_own_accounting_snapshot() {
        let original = json!({
            "model": "route",
            "messages": [
                {"role": "user", "content": [{"type": "image_url", "image_url": {"url": format!("data:image/png;base64,{}", "A".repeat(10_000))}}]},
                {"role": "assistant", "content": "seen"},
                {"role": "user", "content": "continue"}
            ],
            "max_tokens": 32
        });
        let stripped = crate::request_analysis::strip_historical_images(
            WireProtocol::ChatCompletions,
            &original,
        );
        let request = ContextRequest::from_parsed(WireProtocol::ChatCompletions, &original);
        assert_eq!(
            request,
            request.for_stage_body(
                WireProtocol::ChatCompletions,
                Some(&original),
                Some(&original)
            )
        );
        let transformed = request.for_stage_body(
            WireProtocol::ChatCompletions,
            Some(&original),
            Some(&stripped),
        );
        let original_chat = request.chat.expect("chat estimate");
        let transformed_chat = transformed.chat.expect("chat estimate");
        assert!(transformed_chat.input_estimate < original_chat.input_estimate);
        assert_eq!(
            transformed_chat.output_reserve,
            original_chat.output_reserve
        );
    }

    #[test]
    fn lazy_accounting_skips_non_gating_routes_and_expands_for_restored_protocols() {
        let body = json!({
            "model": "route",
            "messages": [{"role": "user", "content": "hello"}],
            "max_completion_tokens": 257
        });
        let request = ContextRequest::for_providers(
            WireProtocol::ChatCompletions,
            &body,
            &[
                entry(mw_core::types::ProviderFormat::OpenAI, None),
                entry(mw_core::types::ProviderFormat::Anthropic, Some(0)),
            ],
        );
        assert_eq!(request.chat, None);
        assert_eq!(request.responses, None);
        assert_eq!(request.messages, None);

        let restored = entry(mw_core::types::ProviderFormat::Anthropic, Some(256));
        let expanded = request.for_stage_providers(
            WireProtocol::ChatCompletions,
            Some(&body),
            Some(&body),
            std::slice::from_ref(&restored),
        );
        assert!(expanded.chat.is_some());
        assert_eq!(expanded.responses, None);
        assert!(expanded.messages.is_some());
        let (survivors, skipped) = apply_context_gate(vec![restored], &expanded);
        assert!(survivors.is_empty());
        assert_eq!(skipped[0].1.output_reserve, 257);
    }

    #[test]
    fn native_only_or_conflicting_output_fields_remain_provider_authoritative() {
        for (format, endpoint, body) in [
            (
                mw_core::types::ProviderFormat::Ollama,
                "http://127.0.0.1:11434/api/chat",
                json!({
                    "model": "route",
                    "messages": [],
                    "options": {"num_predict": 257}
                }),
            ),
            (
                mw_core::types::ProviderFormat::Gemini,
                "http://127.0.0.1/models/gemini:generateContent",
                json!({
                    "model": "route",
                    "messages": [],
                    "generationConfig": {"maxOutputTokens": 257}
                }),
            ),
            (
                mw_core::types::ProviderFormat::Ollama,
                "http://127.0.0.1:11434/api/chat",
                json!({
                    "model": "route",
                    "messages": [],
                    "max_completion_tokens": 257,
                    "options": {"num_predict": 1}
                }),
            ),
            (
                mw_core::types::ProviderFormat::Gemini,
                "http://127.0.0.1/models/gemini:generateContent",
                json!({
                    "model": "route",
                    "messages": [],
                    "max_completion_tokens": 257,
                    "generationConfig": {"maxOutputTokens": 1}
                }),
            ),
        ] {
            let mut provider = entry(format, Some(256));
            provider.endpoint = endpoint.into();
            let request = ContextRequest::for_providers(
                WireProtocol::ChatCompletions,
                &body,
                std::slice::from_ref(&provider),
            );
            let (survivors, skipped) = apply_context_gate(vec![provider], &request);
            assert_eq!(survivors.len(), 1);
            assert!(skipped.is_empty());
        }
    }

    #[test]
    fn transparent_native_generic_only_controls_remain_provider_authoritative() {
        for (format, endpoint, body) in [
            (
                mw_core::types::ProviderFormat::Ollama,
                "http://127.0.0.1:11434/api/chat",
                json!({
                    "model": "route",
                    "messages": [],
                    "max_completion_tokens": 257
                }),
            ),
            (
                mw_core::types::ProviderFormat::Gemini,
                "http://127.0.0.1/models/gemini:generateContent",
                json!({
                    "model": "route",
                    "messages": [],
                    "max_completion_tokens": 257
                }),
            ),
        ] {
            let mut provider = entry(format, Some(256));
            provider.endpoint = endpoint.into();
            provider.transparent_forward = true;
            let request = ContextRequest::for_providers(
                WireProtocol::ChatCompletions,
                &body,
                std::slice::from_ref(&provider),
            );

            let (survivors, skipped) = apply_context_gate(vec![provider], &request);

            assert_eq!(survivors.len(), 1);
            assert!(skipped.is_empty());
        }
    }

    #[test]
    fn transparent_native_matching_controls_retain_hard_proof() {
        for (format, endpoint, body) in [
            (
                mw_core::types::ProviderFormat::Ollama,
                "http://127.0.0.1:11434/api/chat",
                json!({
                    "model": "route",
                    "messages": [],
                    "max_completion_tokens": 257,
                    "options": {"num_predict": 257}
                }),
            ),
            (
                mw_core::types::ProviderFormat::Gemini,
                "http://127.0.0.1/models/gemini:generateContent",
                json!({
                    "model": "route",
                    "messages": [],
                    "max_completion_tokens": 257,
                    "generationConfig": {"maxOutputTokens": 257}
                }),
            ),
        ] {
            let mut provider = entry(format, Some(256));
            provider.endpoint = endpoint.into();
            provider.transparent_forward = true;
            let request = ContextRequest::for_providers(
                WireProtocol::ChatCompletions,
                &body,
                std::slice::from_ref(&provider),
            );

            let (survivors, skipped) = apply_context_gate(vec![provider], &request);

            assert!(survivors.is_empty());
            assert_eq!(skipped.len(), 1);
        }
    }

    #[test]
    fn matching_generic_and_native_output_controls_retain_hard_proof() {
        for (format, endpoint, body) in [
            (
                mw_core::types::ProviderFormat::Ollama,
                "http://127.0.0.1:11434/api/chat",
                json!({
                    "model": "route",
                    "messages": [],
                    "max_completion_tokens": 257,
                    "options": {"num_predict": 257}
                }),
            ),
            (
                mw_core::types::ProviderFormat::Gemini,
                "http://127.0.0.1/models/gemini:generateContent",
                json!({
                    "model": "route",
                    "messages": [],
                    "max_completion_tokens": 257,
                    "generationConfig": {"maxOutputTokens": 257}
                }),
            ),
        ] {
            let mut provider = entry(format, Some(256));
            provider.endpoint = endpoint.into();
            let request = ContextRequest::for_providers(
                WireProtocol::ChatCompletions,
                &body,
                std::slice::from_ref(&provider),
            );

            let (survivors, skipped) = apply_context_gate(vec![provider], &request);

            assert!(survivors.is_empty());
            assert_eq!(skipped.len(), 1);
            assert_eq!(skipped[0].1.output_reserve, 257);
            assert_eq!(skipped[0].1.basis, ContextGateBasis::ExplicitOutputReserve);
        }
    }

    #[test]
    fn estimates_and_counters_saturate_without_wrapping() {
        assert_eq!(approximate_tokens(u64::MAX), u64::MAX / 4 + 1);
        let mut counter = SaturatingByteCounter(u64::MAX - 1);
        counter.write_all(&[1, 2, 3]).unwrap();
        assert_eq!(counter.0, u64::MAX);
    }

    #[test]
    #[ignore = "measurement harness; run explicitly with --ignored --nocapture"]
    fn measure_context_request_cost() {
        let cases = [
            (
                "small",
                json!({
                    "model": "route",
                    "messages": [{"role": "user", "content": "hello"}],
                    "max_completion_tokens": 256
                }),
            ),
            (
                "incident_tool_history",
                json!({
                    "model": "route",
                    "messages": [{
                        "role": "tool",
                        "tool_call_id": "call_large",
                        "content": "a".repeat(3_100_000)
                    }],
                    "max_completion_tokens": 128_000
                }),
            ),
            (
                "large_media_reference",
                json!({
                    "model": "route",
                    "messages": [{
                        "role": "user",
                        "content": [
                            {"type": "text", "text": "describe"},
                            {"type": "image_url", "image_url": {
                                "url": format!("https://media.invalid/{}.png", "m".repeat(1_000_000))
                            }}
                        ]
                    }],
                    "max_completion_tokens": 256
                }),
            ),
        ];
        let protocols = [
            WireProtocol::ChatCompletions,
            WireProtocol::Responses,
            WireProtocol::Messages,
        ];

        for (case, chat_body) in cases {
            for protocol in protocols {
                let body = if protocol == WireProtocol::ChatCompletions {
                    chat_body.clone()
                } else {
                    convert_request(WireProtocol::ChatCompletions, protocol, chat_body.clone())
                        .expect("measurement fixture converts")
                };
                let provider_format = match protocol {
                    WireProtocol::ChatCompletions => mw_core::types::ProviderFormat::OpenAI,
                    WireProtocol::Responses => mw_core::types::ProviderFormat::OpenAIResponses,
                    WireProtocol::Messages => mw_core::types::ProviderFormat::Anthropic,
                };
                let provider = entry(provider_format, Some(1_000_000));
                for mode in ["eager_all_targets", "resolved_single_target"] {
                    let measure = || match mode {
                        "eager_all_targets" => ContextRequest::from_parsed(protocol, &body),
                        _ => ContextRequest::for_providers(
                            protocol,
                            &body,
                            std::slice::from_ref(&provider),
                        ),
                    };
                    std::hint::black_box(measure());
                    ALLOCATION_COUNT.set(0);
                    GROSS_ALLOCATED_BYTES.set(0);
                    COUNT_ALLOCATIONS.set(true);
                    let started = std::time::Instant::now();
                    let request = std::hint::black_box(measure());
                    let elapsed = started.elapsed();
                    COUNT_ALLOCATIONS.set(false);
                    std::hint::black_box(request);
                    println!(
                        "context_request_measurement mode={mode} case={case} protocol={protocol:?} elapsed_us={} allocations={} gross_allocated_bytes={}",
                        elapsed.as_micros(),
                        ALLOCATION_COUNT.get(),
                        GROSS_ALLOCATED_BYTES.get(),
                    );
                }
            }
        }
    }
}
