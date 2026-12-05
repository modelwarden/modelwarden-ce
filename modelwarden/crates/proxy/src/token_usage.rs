use crate::stream_sse::parse_sse;
use mw_core::types::ProviderFormat;
use serde_json::Value;

/// A protocol-authoritative terminal disposition observed in a complete
/// native SSE frame. This is deliberately separate from usage validity:
/// malformed usage must never hide a later explicit
/// provider failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NativeStreamDisposition {
    Completed,
    Failed(NativeStreamFailure),
    Incomplete(NativeStreamIncompleteReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NativeStreamFailureKind {
    ChatError,
    AnthropicError,
    ResponsesError,
    ResponsesFailed,
    ResponsesCancelled,
}

impl NativeStreamFailureKind {
    pub(crate) fn classification(self) -> &'static str {
        match self {
            Self::ChatError => "chat_error",
            Self::AnthropicError => "anthropic_error",
            Self::ResponsesError => "responses_error",
            Self::ResponsesFailed => "responses_failed",
            Self::ResponsesCancelled => "responses_cancelled",
        }
    }
}

/// A classified in-band failure. `context_overflow` is the only fact kept
/// about the failing frame's request semantics; the upstream payload itself is
/// never retained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NativeStreamFailure {
    pub(crate) kind: NativeStreamFailureKind,
    pub(crate) context_overflow: bool,
}

impl NativeStreamFailure {
    fn classified(kind: NativeStreamFailureKind, data: &str) -> Self {
        Self {
            kind,
            context_overflow: crate::forward::body_matches_context_overflow(data.as_bytes()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NativeStreamIncompleteReason {
    MaxTokens,
    MaxOutputTokens,
    ContentFilter,
    Other,
}

fn incomplete_reason(value: &Value) -> NativeStreamIncompleteReason {
    let reason = value
        .pointer("/response/incomplete_details/reason")
        .or_else(|| value.pointer("/incomplete_details/reason"))
        .and_then(Value::as_str);
    match reason {
        Some("max_tokens") => NativeStreamIncompleteReason::MaxTokens,
        Some("max_output_tokens") => NativeStreamIncompleteReason::MaxOutputTokens,
        Some("content_filter") => NativeStreamIncompleteReason::ContentFilter,
        _ => NativeStreamIncompleteReason::Other,
    }
}

fn explicit_error(value: &Value) -> bool {
    value.get("error").is_some_and(|error| !error.is_null())
        || value
            .pointer("/response/error")
            .is_some_and(|error| !error.is_null())
}

pub(crate) fn classify_terminal(
    format: ProviderFormat,
    event: Option<&str>,
    data: &str,
    value: Option<&Value>,
) -> Option<NativeStreamDisposition> {
    match format {
        ProviderFormat::OpenAI | ProviderFormat::Ollama => {
            if data == "[DONE]" {
                return Some(NativeStreamDisposition::Completed);
            }
            if event == Some("error") {
                return Some(NativeStreamDisposition::Failed(
                    NativeStreamFailure::classified(NativeStreamFailureKind::ChatError, data),
                ));
            }
            let value = value?;
            (explicit_error(value) || value.get("type").and_then(Value::as_str) == Some("error"))
                .then_some(NativeStreamDisposition::Failed(
                    NativeStreamFailure::classified(NativeStreamFailureKind::ChatError, data),
                ))
        }
        ProviderFormat::Anthropic => {
            if event == Some("error") {
                return Some(NativeStreamDisposition::Failed(
                    NativeStreamFailure::classified(NativeStreamFailureKind::AnthropicError, data),
                ));
            }
            let value = value?;
            let event_type = event.or_else(|| value.get("type").and_then(Value::as_str));
            match event_type {
                Some("error") => Some(NativeStreamDisposition::Failed(
                    NativeStreamFailure::classified(NativeStreamFailureKind::AnthropicError, data),
                )),
                Some("message_stop") => Some(NativeStreamDisposition::Completed),
                _ => None,
            }
        }
        ProviderFormat::OpenAIResponses => {
            if event == Some("error") {
                return Some(NativeStreamDisposition::Failed(
                    NativeStreamFailure::classified(NativeStreamFailureKind::ResponsesError, data),
                ));
            }
            if event == Some("response.failed") {
                return Some(NativeStreamDisposition::Failed(
                    NativeStreamFailure::classified(NativeStreamFailureKind::ResponsesFailed, data),
                ));
            }
            if event == Some("response.cancelled") {
                return Some(NativeStreamDisposition::Failed(
                    NativeStreamFailure::classified(
                        NativeStreamFailureKind::ResponsesCancelled,
                        data,
                    ),
                ));
            }
            if event == Some("response.incomplete") && value.is_none() {
                return Some(NativeStreamDisposition::Incomplete(
                    NativeStreamIncompleteReason::Other,
                ));
            }
            let value = value?;
            let event_type = event.or_else(|| value.get("type").and_then(Value::as_str));
            // Explicit error evidence wins over an incomplete status/reason in
            // the same envelope. Never infer an operational error from an
            // unknown future incomplete reason alone.
            if event_type == Some("error")
                || value.get("type").and_then(Value::as_str) == Some("error")
            {
                return Some(NativeStreamDisposition::Failed(
                    NativeStreamFailure::classified(NativeStreamFailureKind::ResponsesError, data),
                ));
            }
            if event_type == Some("response.failed")
                || value.pointer("/response/status").and_then(Value::as_str) == Some("failed")
                || explicit_error(value)
            {
                return Some(NativeStreamDisposition::Failed(
                    NativeStreamFailure::classified(NativeStreamFailureKind::ResponsesFailed, data),
                ));
            }
            if event_type == Some("response.cancelled")
                || value.pointer("/response/status").and_then(Value::as_str) == Some("cancelled")
            {
                return Some(NativeStreamDisposition::Failed(
                    NativeStreamFailure::classified(
                        NativeStreamFailureKind::ResponsesCancelled,
                        data,
                    ),
                ));
            }
            if event_type == Some("response.incomplete")
                || value.pointer("/response/status").and_then(Value::as_str) == Some("incomplete")
            {
                return Some(NativeStreamDisposition::Incomplete(incomplete_reason(
                    value,
                )));
            }
            if event_type == Some("response.completed") {
                return Some(
                    if value.pointer("/response/status").and_then(Value::as_str)
                        == Some("completed")
                    {
                        NativeStreamDisposition::Completed
                    } else {
                        NativeStreamDisposition::Incomplete(NativeStreamIncompleteReason::Other)
                    },
                );
            }
            None
        }
        _ => None,
    }
}

/// The bytes an oversized event's skipping keeps to find its blank line: the
/// longest blank line (CRLF CRLF) and the byte that decides a final lone CR,
/// as [`crate::stream_sse::event_end_after_push`] reads them.
const DISCARD_TAIL: usize = 6;

/// Bounded native SSE terminal and failure monitor. No token or cache counts
/// are collected; the provider bytes remain owned by the response path.
#[derive(Debug, Clone, Default)]
pub(crate) struct NativeStreamMonitor {
    incomplete_event: Vec<u8>,
    discarding_oversized_event: bool,
    discard_tail: [u8; DISCARD_TAIL],
    discard_tail_len: usize,
    invalid: bool,
    terminal_seen: bool,
    terminal_disposition: Option<NativeStreamDisposition>,
    failure_reported: bool,
}

impl NativeStreamMonitor {
    pub(crate) fn invalidate(&mut self) {
        self.invalid = true;
        self.incomplete_event.clear();
    }

    /// One byte of an oversized event being skipped: the skipping ends at the
    /// event's blank line, found by the framer's own rule (every form the SSE
    /// specification gives). A byte that decided a lone CR is the next event's
    /// first, so it is kept.
    fn observe_discard_byte(&mut self, byte: u8) -> bool {
        if self.discard_tail_len < self.discard_tail.len() {
            self.discard_tail[self.discard_tail_len] = byte;
            self.discard_tail_len += 1;
        } else {
            self.discard_tail.copy_within(1.., 0);
            self.discard_tail[DISCARD_TAIL - 1] = byte;
        }
        let tail = &self.discard_tail[..self.discard_tail_len];
        let Some(end) = crate::stream_sse::event_end_after_push(tail) else {
            return false;
        };
        let next = tail[end..].to_vec();
        self.discarding_oversized_event = false;
        self.discard_tail_len = 0;
        self.incomplete_event.extend_from_slice(&next);
        true
    }

    pub(crate) fn terminal_disposition(&self) -> Option<NativeStreamDisposition> {
        self.terminal_disposition
    }

    pub(crate) fn take_unreported_failure(&mut self) -> Option<NativeStreamFailure> {
        let NativeStreamDisposition::Failed(failure) = self.terminal_disposition? else {
            return None;
        };
        if self.failure_reported {
            return None;
        }
        self.failure_reported = true;
        Some(failure)
    }

    pub(crate) fn observe_sse_event(&mut self, format: ProviderFormat, raw_event: &[u8]) {
        if self.terminal_seen {
            return;
        }
        let Some(sse) = parse_sse(raw_event) else {
            return;
        };
        let data = sse.data.trim();
        let parsed = serde_json::from_str::<Value>(data).ok();
        if let Some(disposition) =
            classify_terminal(format, sse.event.as_deref(), data, parsed.as_ref())
        {
            self.terminal_seen = true;
            self.terminal_disposition = Some(disposition);
        }
    }

    pub(crate) fn observe_sse_chunk(
        &mut self,
        format: ProviderFormat,
        chunk: &[u8],
        max_incomplete_event_bytes: usize,
    ) {
        if self.terminal_seen {
            return;
        }
        // Copy at most one bounded frame at a time. This avoids retaining an
        // arbitrarily large transport chunk and avoids repeatedly draining a
        // large Vec from the front when one chunk contains many frames.
        let reserve = chunk.len().min(
            max_incomplete_event_bytes
                .saturating_add(1)
                .saturating_sub(self.incomplete_event.len()),
        );
        if self.incomplete_event.try_reserve(reserve).is_err() {
            self.invalidate();
            return;
        }
        for byte in chunk {
            if self.discarding_oversized_event {
                self.observe_discard_byte(*byte);
                continue;
            }
            self.incomplete_event.push(*byte);
            if self.incomplete_event.len() > max_incomplete_event_bytes {
                self.invalid = true;
                self.discarding_oversized_event = true;
                self.discard_tail_len = 0;
                let tail_start = self.incomplete_event.len().saturating_sub(DISCARD_TAIL);
                let tail = self.incomplete_event[tail_start..].to_vec();
                self.incomplete_event.clear();
                for byte in tail {
                    self.observe_discard_byte(byte);
                }
                continue;
            }

            // The framer's own rule, one byte at a time: every blank-line form,
            // and a lone CR decided by the byte after it, which opens the next
            // event (LF LF and CRLF CRLF alone missed every other form).
            if let Some(end) = crate::stream_sse::event_end_after_push(&self.incomplete_event) {
                let next = self.incomplete_event.split_off(end);
                let event = std::mem::replace(&mut self.incomplete_event, next);
                self.observe_sse_event(format.clone(), &event);
                if self.terminal_seen {
                    return;
                }
            }
        }
    }

    /// The stream has ended: what the chunk framer still holds is closed input,
    /// so an event whose blank line ends in a lone CR is complete now; on live
    /// input it waited for a byte that never came.
    pub(crate) fn observe_sse_end(&mut self, format: ProviderFormat) {
        if self.terminal_seen || self.discarding_oversized_event {
            return;
        }
        if crate::stream_sse::is_one_complete_sse_event(&self.incomplete_event) {
            let event = std::mem::take(&mut self.incomplete_event);
            self.observe_sse_event(format, &event);
        }
    }

    pub(crate) fn observe_sse_event_bounded(
        &mut self,
        format: ProviderFormat,
        raw_event: &[u8],
        max_event_bytes: usize,
    ) {
        if self.terminal_seen {
            return;
        }
        if raw_event.len() > max_event_bytes {
            self.invalidate();
            return;
        }
        self.observe_sse_event(format, raw_event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(name: Option<&str>, data: &str) -> Vec<u8> {
        let event = name
            .map(|name| format!("event: {name}\n"))
            .unwrap_or_default();
        format!("{event}data: {data}\n\n").into_bytes()
    }

    /// The pass-through monitor's terminal disposition and validity are the
    /// same whatever blank-line form ends the events and wherever the
    /// transport splits them. Each stream (terminal or failure, per format),
    /// with an oversized event first to be skipped or without, is fed in random
    /// chunks (seeded: `MW_SWEEP_SEED`, `MW_SWEEP_CASES`).
    #[test]
    fn sweep_usage_is_the_same_under_every_blank_line_form_and_split() {
        const BLANKS: [&str; 8] = [
            "\n\n", "\n\r\n", "\n\r", "\r\n\n", "\r\n\r\n", "\r\n\r", "\r\r\n", "\r\r",
        ];
        let streams: [(&str, ProviderFormat, &[&str]); 7] = [
            (
                "openai usage",
                ProviderFormat::OpenAI,
                &[
                    r#"data: {"choices":[{"index":0,"delta":{"content":"hi"}}]}"#,
                    r#"data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":11,"completion_tokens":7,"total_tokens":18}}"#,
                    "data: [DONE]",
                ],
            ),
            // The terminal alone, right after an oversized event: every byte of it
            // counts (a lone CR's deciding byte is its first).
            (
                "openai terminal first",
                ProviderFormat::OpenAI,
                &["data: [DONE]"],
            ),
            (
                "openai failure",
                ProviderFormat::OpenAI,
                &[
                    r#"data: {"choices":[{"index":0,"delta":{"content":"hi"}}]}"#,
                    "event: error\ndata: {\"error\":{\"message\":\"private\"}}",
                ],
            ),
            (
                "anthropic usage",
                ProviderFormat::Anthropic,
                &[
                    "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":11,\"output_tokens\":1}}}",
                    "event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":7}}",
                    "event: message_stop\ndata: {\"type\":\"message_stop\"}",
                ],
            ),
            (
                "anthropic failure",
                ProviderFormat::Anthropic,
                &[
                    "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"x\"}}",
                ],
            ),
            (
                "responses usage",
                ProviderFormat::OpenAIResponses,
                &[
                    "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"usage\":{\"input_tokens\":11,\"output_tokens\":7,\"total_tokens\":18}}}",
                ],
            ),
            (
                "responses failure",
                ProviderFormat::OpenAIResponses,
                &[
                    "event: response.failed\ndata: {\"type\":\"response.failed\",\"response\":{\"status\":\"failed\",\"error\":{\"code\":\"server_error\",\"message\":\"x\"}}}",
                ],
            ),
        ];
        let setting = |name: &str, default: u64| {
            std::env::var(name)
                .ok()
                .and_then(|value| value.parse().ok())
                .unwrap_or(default)
        };
        let seed = setting("MW_SWEEP_SEED", 26391);
        let cases = setting("MW_SWEEP_CASES", 12);
        let mut state = seed;
        let mut below = |n: usize| {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            ((z ^ (z >> 31)) % n as u64) as usize
        };
        let render = |events: &[&str], blank: &str| -> Vec<u8> {
            let line_end = if blank.starts_with("\r\n") {
                "\r\n"
            } else {
                &blank[..1]
            };
            events
                .iter()
                .map(|event| format!("{}{blank}", event.replace('\n', line_end)))
                .collect::<String>()
                .into_bytes()
        };
        let observed = |format: &ProviderFormat, chunks: &[&[u8]], limit: usize| {
            let mut capture = NativeStreamMonitor::default();
            for chunk in chunks {
                capture.observe_sse_chunk(format.clone(), chunk, limit);
            }
            // The upstream ends, as the pass-through stream's EOF tells the monitor.
            capture.observe_sse_end(format.clone());
            (
                capture.terminal_disposition,
                capture.invalid,
                capture.terminal_seen,
            )
        };
        let mut wrong = Vec::new();
        for (name, format, events) in streams {
            let limit_fit = events.iter().map(|event| event.len() + 8).max().unwrap();
            let padding = format!("data: {{\"padding\":\"{}\"}}", "x".repeat(2 * limit_fit));
            for oversized in [false, true] {
                let mut all: Vec<&str> = Vec::new();
                if oversized {
                    all.push(&padding);
                }
                all.extend_from_slice(events);
                let limit = if oversized { limit_fit } else { 1 << 20 };
                let lf = render(&all, "\n\n");
                let baseline = observed(&format, &[&lf], limit);
                assert!(
                    baseline.0.is_some(),
                    "{name}: the LF stream reached no terminal: {baseline:?}"
                );
                assert!(
                    baseline.1 || !oversized,
                    "{name}: the LF stream's oversized event left the monitor valid"
                );
                for blank in BLANKS {
                    let stream = render(&all, blank);
                    for case in 0..cases {
                        let mut chunks: Vec<&[u8]> = Vec::new();
                        let mut at = 0;
                        while at < stream.len() {
                            let size = if case == 0 {
                                stream.len()
                            } else {
                                (1 + below(8)).min(stream.len() - at)
                            };
                            chunks.push(&stream[at..at + size]);
                            at += size;
                        }
                        let seen = observed(&format, &chunks, limit);
                        if seen != baseline {
                            let sizes: Vec<usize> =
                                chunks.iter().map(|chunk| chunk.len()).collect();
                            wrong.push(format!(
                                "seed={seed} {name} oversized={oversized} {blank:?} case={case} sizes={sizes:?}\n  LF   {baseline:?}\n  this {seen:?}"
                            ));
                            break;
                        }
                    }
                }
            }
        }
        assert!(
            wrong.is_empty(),
            "{} differ:\n{}",
            wrong.len(),
            wrong.join("\n")
        );
    }

    #[test]
    fn malformed_usage_does_not_hide_later_explicit_failure() {
        let mut capture = NativeStreamMonitor::default();
        capture.observe_sse_event(
            ProviderFormat::OpenAI,
            &event(None, r#"{"usage":{"prompt_tokens":-1}}"#),
        );
        capture.observe_sse_event(
            ProviderFormat::OpenAI,
            &event(
                Some("error"),
                r#"{"error":{"message":"must never reach diagnostics"}}"#,
            ),
        );

        assert_eq!(
            capture.terminal_disposition(),
            Some(NativeStreamDisposition::Failed(NativeStreamFailure {
                kind: NativeStreamFailureKind::ChatError,
                context_overflow: false,
            }))
        );
        assert_eq!(
            capture.take_unreported_failure(),
            Some(NativeStreamFailure {
                kind: NativeStreamFailureKind::ChatError,
                context_overflow: false,
            })
        );
        assert_eq!(capture.take_unreported_failure(), None);
    }

    #[test]
    fn openrouter_in_band_context_overflow_is_flagged() {
        let data = r#"{"id":"gen-1","object":"chat.completion.chunk","created":1,"model":"m","provider":"P","error":{"code":400,"message":"This endpoint's maximum context length is 128000 tokens. However, you requested about 140000 tokens.","metadata":{"error_type":"context_length_exceeded"}},"choices":[{"index":0,"delta":{"content":""},"finish_reason":"error"}]}"#;
        let mut capture = NativeStreamMonitor::default();
        capture.observe_sse_event(ProviderFormat::OpenAI, &event(None, data));
        assert_eq!(
            capture.take_unreported_failure(),
            Some(NativeStreamFailure {
                kind: NativeStreamFailureKind::ChatError,
                context_overflow: true,
            })
        );
    }

    #[test]
    fn rate_limit_in_band_failure_is_not_context_overflow() {
        let mut capture = NativeStreamMonitor::default();
        capture.observe_sse_event(
            ProviderFormat::OpenAI,
            &event(
                None,
                r#"{"error":{"code":429,"message":"Rate limit exceeded","metadata":{"error_type":"rate_limit_exceeded"}}}"#,
            ),
        );
        assert_eq!(
            capture.take_unreported_failure(),
            Some(NativeStreamFailure {
                kind: NativeStreamFailureKind::ChatError,
                context_overflow: false,
            })
        );
    }

    #[test]
    fn anthropic_overloaded_in_band_failure_is_not_context_overflow() {
        let mut capture = NativeStreamMonitor::default();
        capture.observe_sse_event(
            ProviderFormat::Anthropic,
            &event(
                Some("error"),
                r#"{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}"#,
            ),
        );
        assert_eq!(
            capture.take_unreported_failure(),
            Some(NativeStreamFailure {
                kind: NativeStreamFailureKind::AnthropicError,
                context_overflow: false,
            })
        );
    }

    #[test]
    fn oversized_frame_discard_still_finds_later_error_same_chunk() {
        let mut capture = NativeStreamMonitor::default();
        let mut chunk = format!("data: {{\"padding\":\"{}\"}}\n\n", "x".repeat(80)).into_bytes();
        let error = event(Some("error"), r#"{"error":{"message":"private"}}"#);
        let limit = 64;
        assert!(chunk.len() > limit);
        assert!(error.len() <= limit);
        chunk.extend(error);

        capture.observe_sse_chunk(ProviderFormat::OpenAI, &chunk, limit);
        assert!(capture.invalid);
        assert_eq!(
            capture.terminal_disposition(),
            Some(NativeStreamDisposition::Failed(NativeStreamFailure {
                kind: NativeStreamFailureKind::ChatError,
                context_overflow: false,
            }))
        );
    }

    #[test]
    fn oversized_frame_discard_tracks_split_delimiter_before_error() {
        let mut capture = NativeStreamMonitor::default();
        let first = format!("data: {{\"padding\":\"{}\"}}\n", "x".repeat(80));
        let error = event(Some("error"), r#"{"error":{"message":"private"}}"#);
        let limit = 64;
        assert!(first.len() > limit);
        assert!(error.len() <= limit);
        capture.observe_sse_chunk(ProviderFormat::OpenAI, first.as_bytes(), limit);
        assert_eq!(capture.terminal_disposition(), None);

        let mut second = b"\n".to_vec();
        second.extend(error);
        capture.observe_sse_chunk(ProviderFormat::OpenAI, &second, limit);
        assert!(capture.invalid);
        assert_eq!(
            capture.terminal_disposition(),
            Some(NativeStreamDisposition::Failed(NativeStreamFailure {
                kind: NativeStreamFailureKind::ChatError,
                context_overflow: false,
            }))
        );
    }

    #[test]
    fn responses_incomplete_is_non_operational_without_explicit_error() {
        for (reason, expected) in [
            ("max_tokens", NativeStreamIncompleteReason::MaxTokens),
            (
                "max_output_tokens",
                NativeStreamIncompleteReason::MaxOutputTokens,
            ),
            (
                "content_filter",
                NativeStreamIncompleteReason::ContentFilter,
            ),
            ("future_reason", NativeStreamIncompleteReason::Other),
        ] {
            let mut capture = NativeStreamMonitor::default();
            capture.observe_sse_event(
                ProviderFormat::OpenAIResponses,
                &event(
                    Some("response.incomplete"),
                    &serde_json::json!({
                        "type": "response.incomplete",
                        "response": {
                            "status": "incomplete",
                            "incomplete_details": {"reason": reason}
                        }
                    })
                    .to_string(),
                ),
            );
            assert_eq!(
                capture.terminal_disposition(),
                Some(NativeStreamDisposition::Incomplete(expected))
            );
            assert_eq!(capture.take_unreported_failure(), None);
        }
    }

    #[test]
    fn responses_explicit_error_precedes_nested_incomplete_status() {
        let mut capture = NativeStreamMonitor::default();
        capture.observe_sse_event(
            ProviderFormat::OpenAIResponses,
            &event(
                Some("response.incomplete"),
                r#"{"type":"response.incomplete","response":{"status":"incomplete","incomplete_details":{"reason":"max_tokens"},"error":{"code":"server_error","message":"private"}}}"#,
            ),
        );
        assert_eq!(
            capture.terminal_disposition(),
            Some(NativeStreamDisposition::Failed(NativeStreamFailure {
                kind: NativeStreamFailureKind::ResponsesFailed,
                context_overflow: false,
            }))
        );
    }

    #[test]
    fn chat_finish_reason_is_not_an_authoritative_stream_terminal() {
        let mut capture = NativeStreamMonitor::default();
        capture.observe_sse_event(
            ProviderFormat::OpenAI,
            &event(None, r#"{"choices":[{"finish_reason":"stop"}]}"#),
        );
        assert_eq!(capture.terminal_disposition(), None);
        capture.observe_sse_event(ProviderFormat::OpenAI, &event(None, "[DONE]"));
        assert_eq!(
            capture.terminal_disposition(),
            Some(NativeStreamDisposition::Completed)
        );
    }
}
