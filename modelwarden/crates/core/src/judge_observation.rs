//! Facts recorded at the judge HTTP boundary, independent of audit retention.
//!
//! An attempted POST is not proof that a remote model processed the request.
//! These local diagnostics contain no prompts, response bodies or credentials;
//! they are not the allowlisted contribution payload. The one exception is
//! [`JudgeProviderFailure::detail`]: the masked, bounded start of a
//! provider's HTTP error body, so an operator can read why it refused.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::types::{JudgeAction, JudgeVerdict};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EvaluationOrigin {
    Runtime,
    Debug,
    Synthetic,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum JudgeTransport {
    ChatCompletions,
    Responses,
    /// Anthropic Messages.
    Messages,
    /// Gemini `generateContent`.
    GenerateContent,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct JudgeProviderIdentity {
    pub name: String,
    pub model: String,
    /// Scheme, host and port only. Never includes userinfo, path or query.
    pub endpoint_origin: String,
    pub transport: JudgeTransport,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum JudgeRequestOutcome {
    ResponseHeaders,
    TransportError,
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct JudgeRequestObservation {
    pub sequence: u32,
    pub provider: JudgeProviderIdentity,
    /// Zero is the original round; positive values are self-consistency rounds.
    pub self_consistency_round: u32,
    pub multi_turn: bool,
    pub oauth_resend: bool,
    pub outcome: JudgeRequestOutcome,
    pub status: Option<u16>,
}

/// One judge POST's measurements (judge PLAN r4.7 step 11 / U26 T4). Stored
/// beside the observation, in the audit row's top-level
/// `judge_request_measurements` and joined to
/// [`JudgeObservation::requests`] by `sequence`, so the closed request record
/// an older binary knows is unchanged (Coordinator, Reviewer/Judge #12856).
/// Durations, counts and fixed labels only.
///
/// Open on read (review #12988): a field or label written by a later version is
/// ignored or read as [`JudgeTransportFailure::Unknown`], so a rolled-back
/// binary still reads the whole audit row. What this version writes stays the
/// closed set of fields below.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JudgeRequestMeasurement {
    /// The [`JudgeRequestObservation::sequence`] this measures.
    pub sequence: u32,
    /// Milliseconds from sending to the response headers (time to first
    /// byte). Absent when no headers arrived.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headers_ms: Option<u64>,
    /// Milliseconds from sending until the request ended: its body read to
    /// the end, a transport failure before or after the headers, or the
    /// evaluation no longer waiting. End to end, so a streamed answer counts
    /// in full (Coordinator, Reviewer/Judge #12902).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elapsed_ms: Option<u64>,
    /// Why the request did not end with its whole response. Absent when it
    /// did, or when its body was deliberately left unread (the stale 401
    /// before an OAuth refresh).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_failure: Option<JudgeTransportFailure>,
    /// Judge requests to the same slot (endpoint origin and model) this
    /// process already had in flight when this one was sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_flight_same_slot: Option<u32>,
}

/// Why a judge request did not end with its whole response. Fixed labels
/// only: never the transport's own error text, which can name the request
/// URL.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum JudgeTransportFailure {
    /// The proxy's own `judge.timeout_ms` elapsed first, before or after the
    /// headers.
    Timeout,
    /// No connection could be made (refused, unreachable, DNS, TLS setup).
    Connect,
    /// Any other send or body-read failure of the transport.
    Other,
    /// The evaluation stopped waiting (it was dropped) before the request
    /// ended.
    Cancelled,
    /// A label written by a later version, read back by this one. Never
    /// written by this version.
    #[serde(other)]
    Unknown,
}

/// The most characters a [`JudgeProviderFailure::detail`] keeps.
pub const MAX_FAILURE_DETAIL_CHARS: usize = 300;
/// The most characters a [`JudgeProviderFailure`] keeps of a provider's name
/// or model.
pub const MAX_FAILURE_IDENTITY_CHARS: usize = 256;
/// The most failure records one evaluation keeps.
pub const MAX_PROVIDER_FAILURES: usize = 16;

/// Why one judge provider gave no verdict (owner request 3: "reasons should
/// be shown cleanly not simply judge unavail"). One per provider the chain
/// reached or left out without a verdict, in the order it did.
///
/// Stored beside the closed [`JudgeObservation`], in the audit row's
/// top-level `judge_provider_failures`, so a binary from before it reads the
/// whole row and ignores only this. Open on read, like
/// [`JudgeRequestMeasurement`]: a cause written by a later version reads as
/// [`JudgeFailureCause::Unknown`]. Fixed labels and numbers, except
/// [`Self::detail`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JudgeProviderFailure {
    /// The configured provider name.
    pub provider: String,
    pub model: String,
    pub cause: JudgeFailureCause,
    /// The HTTP status of an [`JudgeFailureCause::HttpStatus`] answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// The answer limit (`max_tokens`) of the provider's last request, for a
    /// provider that answered without a verdict.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_budget: Option<u32>,
    /// Milliseconds this provider took, from its first request to its failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elapsed_ms: Option<u64>,
    /// Only for [`JudgeFailureCause::HttpStatus`]: what the provider's error
    /// said, from its body masked as a whole (see [`http_error_detail`]). The
    /// one free text here; never a transport error, which can name the
    /// request URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Why a judge provider gave no verdict. Fixed labels only.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum JudgeFailureCause {
    /// It answered, still reasoning, at its last answer limit, and said the
    /// limit ended the answer.
    ReasoningExhausted,
    /// It answered with reasoning only and no verdict, without saying its
    /// answer limit ran out (review #21337).
    ReasoningOnly,
    /// It answered without a verdict and without reasoning.
    NoAnswer,
    /// It answered with an HTTP error status.
    HttpStatus,
    /// The proxy's own `judge.timeout_ms` elapsed first.
    Timeout,
    /// No connection could be made.
    Connect,
    /// Any other send or body-read failure.
    Transport,
    /// It answered that it is rate limited.
    RateLimited,
    /// It answered, but no verdict could be read from the answer.
    InvalidVerdict,
    /// Skipped without a request: cooling down after earlier failures.
    Cooling,
    /// Not tried: `judge.fallback_on_error` is off, so only the first
    /// provider is in play.
    FallbackOff,
    /// Skipped without a request: its provider reference did not resolve.
    Unresolved,
    /// Skipped without a request: its endpoint was rejected.
    EndpointRejected,
    /// Skipped without a request: its API format has no judge wire.
    WireUnsupported,
    /// Not asked: the evaluation's licence admission ended.
    NotSent,
    /// Still answering when the agent's hook deadline ended the evaluation.
    HookDeadline,
    /// Gave no verdict, and the evaluation's judge time had no room left for
    /// another turn: a budget rung, a turn after one, or the verdict-now turn
    /// (reviewer's `EvaluationClock`, #22029). No request was in flight.
    NoTimeLeft,
    /// No provider asked: the session's judge call limit (`rate_limit`
    /// tiers) was used up. Recorded without a provider.
    CallLimit,
    /// A cause written by a later version, read back by this one. Never
    /// written by this version.
    #[serde(other)]
    Unknown,
}

impl JudgeFailureCause {
    /// Whether the provider was sent a request for this evaluation.
    pub const fn was_asked(self) -> bool {
        !matches!(
            self,
            Self::Cooling
                | Self::FallbackOff
                | Self::Unresolved
                | Self::EndpointRejected
                | Self::WireUnsupported
                | Self::NotSent
                | Self::CallLimit
        )
    }
}

impl JudgeProviderFailure {
    /// A failure with no numbers or detail yet; identity bounded.
    pub fn new(provider: &str, model: &str, cause: JudgeFailureCause) -> Self {
        Self {
            provider: provider.chars().take(MAX_FAILURE_IDENTITY_CHARS).collect(),
            model: model.chars().take(MAX_FAILURE_IDENTITY_CHARS).collect(),
            cause,
            status: None,
            token_budget: None,
            elapsed_ms: None,
            detail: None,
        }
    }

    /// One plain sentence for operator views, without the provider's name:
    /// "reasoned for 36 s and ran out of its 2048-token answer limit before
    /// giving a verdict".
    pub fn plain(&self) -> String {
        let seconds = self.elapsed_ms.map(|ms| ms.div_ceil(1000));
        let after = seconds.map_or(String::new(), |s| format!(" after {s} s"));
        let limit = self
            .token_budget
            .map_or("its answer limit".to_string(), |budget| {
                format!("its {budget}-token answer limit")
            });
        match self.cause {
            JudgeFailureCause::ReasoningExhausted => match seconds {
                Some(s) => {
                    format!("reasoned for {s} s and ran out of {limit} before giving a verdict")
                }
                None => {
                    format!("ran out of {limit} while still reasoning, before giving a verdict")
                }
            },
            JudgeFailureCause::ReasoningOnly => match seconds {
                Some(s) => format!("reasoned for {s} s and gave no verdict"),
                None => "answered with reasoning only, without a verdict".to_string(),
            },
            JudgeFailureCause::NoAnswer => {
                format!("answered{after} without a verdict, within {limit}")
            }
            JudgeFailureCause::HttpStatus => match self.status {
                Some(status) => format!("answered with HTTP {status}{after}"),
                None => format!("answered with an HTTP error{after}"),
            },
            JudgeFailureCause::Timeout => match seconds {
                Some(s) => format!("timed out after {s} s"),
                None => "timed out".to_string(),
            },
            JudgeFailureCause::Connect => format!("could not be reached{after}"),
            JudgeFailureCause::Transport => format!("the connection to it failed{after}"),
            JudgeFailureCause::RateLimited => format!("answered that it is rate limited{after}"),
            JudgeFailureCause::InvalidVerdict => {
                format!("answered, but without a readable verdict{after}")
            }
            JudgeFailureCause::Cooling => {
                "was skipped: it is cooling down after earlier failures".to_string()
            }
            JudgeFailureCause::FallbackOff => {
                "was not tried: falling back to the next judge provider is off".to_string()
            }
            JudgeFailureCause::Unresolved => {
                "was skipped: its provider reference could not be resolved".to_string()
            }
            JudgeFailureCause::EndpointRejected => {
                "was skipped: its endpoint was rejected".to_string()
            }
            JudgeFailureCause::WireUnsupported => {
                "was skipped: its API format can't run the judge".to_string()
            }
            JudgeFailureCause::NotSent => {
                "was not asked: the call's licence admission had ended".to_string()
            }
            JudgeFailureCause::HookDeadline => match seconds {
                Some(s) => {
                    format!("was still answering when the agent's deadline ended, after {s} s")
                }
                None => "was still answering when the agent's deadline ended".to_string(),
            },
            JudgeFailureCause::CallLimit => {
                "was not asked: this session's judge call limit was used up".to_string()
            }
            JudgeFailureCause::NoTimeLeft => format!(
                "gave no verdict within {limit}{after}, and the evaluation had no time left for \
                 another turn"
            ),
            JudgeFailureCause::Unknown => "failed (a reason this version can't name)".to_string(),
        }
    }
}

impl JudgeProviderFailure {
    /// Who failed: the configured name, and the model when the name does not
    /// already say it.
    pub fn who(&self) -> String {
        if self.provider.is_empty() && self.model.is_empty() {
            "The judge".to_string()
        } else if self.model.is_empty() || self.provider.contains(&self.model) {
            self.provider.clone()
        } else if self.provider.is_empty() {
            self.model.clone()
        } else {
            format!("{} ({})", self.provider, self.model)
        }
    }

    /// [`Self::who`] then [`Self::plain`]: "qwen (qwen3-8) timed out after 245 s".
    pub fn sentence(&self) -> String {
        format!("{} {}", self.who(), self.plain())
    }
}

/// Why the judge gave no verdict, in one or two plain sentences, from an
/// evaluation's [`JudgeProviderFailure`]s: the first provider that was asked
/// (else the first entry), then whether any other provider was asked, and why
/// not when none was. `in_play` and `configured` are the row's
/// `judge_providers_in_play` and `judge_provider_count`: fewer in play than
/// configured is said, never the configured count alone (review #21289).
/// With nothing failed: why no provider was asked when none was in play, else
/// `None`.
pub fn unavailable_summary(
    failures: &[JudgeProviderFailure],
    in_play: Option<u32>,
    configured: Option<u32>,
) -> Option<String> {
    if failures.is_empty() {
        return (in_play == Some(0)).then(|| match configured {
            Some(1) => {
                "No judge provider was asked: the one configured judge provider is not in play."
                    .to_string()
            }
            Some(configured) if configured > 1 => format!(
                "No judge provider was asked: none of the {configured} configured judge \
                 providers is in play."
            ),
            _ => "No judge provider was asked: none is in play.".to_string(),
        });
    }
    let first = failures
        .iter()
        .find(|failure| failure.cause.was_asked())
        .or_else(|| failures.first())?;
    let others_asked = failures
        .iter()
        .filter(|failure| failure.cause.was_asked() && !std::ptr::eq(*failure, first))
        .count();
    let mut summary = format!("{}.", first.sentence());
    if !first.cause.was_asked() {
        // No provider was asked at all: say how many others were left out.
        let others = failures.len() - 1;
        if others > 0 {
            summary.push_str(&format!(
                " {others} other judge provider{} not asked either.",
                if others == 1 { " was" } else { "s were" }
            ));
        }
        return Some(summary);
    }
    if others_asked > 0 {
        summary.push_str(&format!(
            " {others_asked} other judge provider{} failed too.",
            if others_asked == 1 { "" } else { "s" }
        ));
        return Some(summary);
    }
    let left_out = |cause: JudgeFailureCause| {
        failures
            .iter()
            .filter(|failure| failure.cause == cause && !std::ptr::eq(*failure, first))
            .count()
    };
    let mut why = Vec::new();
    if left_out(JudgeFailureCause::FallbackOff) > 0 {
        why.push("falling back to the next provider is off".to_string());
    }
    let cooling = left_out(JudgeFailureCause::Cooling);
    if cooling > 0 {
        why.push(format!(
            "{cooling} {} cooling down after earlier failures",
            if cooling == 1 { "was" } else { "were" }
        ));
    }
    if let (Some(in_play), Some(configured)) = (in_play, configured)
        && in_play < configured
    {
        why.push(format!(
            "only {in_play} of the {configured} configured judge providers {} in play",
            if in_play == 1 { "is" } else { "are" }
        ));
    }
    summary.push_str(" No other judge provider was tried");
    if !why.is_empty() {
        summary.push_str(&format!(": {}", why.join("; ")));
    }
    summary.push('.');
    Some(summary)
}

/// The most bytes of an error body read for a failure detail. A longer body
/// gives no detail at all: a configured rule can match across any cut, so a
/// cut body could show part of a match (review #21384, review #21387).
pub const MAX_MASKED_ERROR_BODY_BYTES: usize = 64 * 1024;

/// How a provider's error body is framed, read from the body before any
/// display mask (a mask can remove a framing marker; review #21384) and kept
/// through extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ErrorFraming {
    EventStream,
    Json,
    Text,
}

impl ErrorFraming {
    fn of(body: &str) -> Self {
        if is_event_stream(body) {
            Self::EventStream
        } else if body.starts_with('{') || body.starts_with('[') {
            Self::Json
        } else {
            Self::Text
        }
    }
}

/// A provider's HTTP error body for [`JudgeProviderFailure::detail`] and for
/// the provider's warning text. `body` is the answer as received: its framing
/// and size are read from it before any mask, the attempt's own credentials
/// included, and kept (a mask can remove a framing marker or change the size;
/// review #21384, #21404). `mask` removes those credentials first, then the
/// display masks. The body is masked as a whole, untrimmed, before anything
/// is read from it (review #21289), and each
/// kept field is masked again after it is decoded (a JSON escape hides a
/// secret from the whole-body mask; review #21337):
/// - an event stream (any `data:` line, or a first line that is an SSE
///   comment `:` or an `event:`, `id:` or `retry:` field): only the first
///   `data:` JSON's error fields, never its text;
/// - JSON: only its error's `message`, `type` and `code`, never the rest (an
///   error body can carry the model's reasoning about the judged call);
/// - any other text: the text before its first `{`, then the error fields of
///   the JSON that starts there (a framed or prefixed error body is JSON too);
///
/// all bounded to [`MAX_FAILURE_DETAIL_CHARS`] characters after masking. A
/// framed or JSON body that yields no error fields gives `None`, as do blank
/// text and a body over [`MAX_MASKED_ERROR_BODY_BYTES`].
pub fn http_error_detail(body: &str, mask: impl Fn(&str) -> String) -> Option<String> {
    if body.len() > MAX_MASKED_ERROR_BODY_BYTES {
        return None;
    }
    // The whole body is masked before anything is trimmed or read, so a rule
    // that includes boundary whitespace still matches (review #21404).
    let masked = mask(body);
    let summary = match ErrorFraming::of(body.trim()) {
        ErrorFraming::EventStream => masked
            .lines()
            .filter_map(|line| line.trim_start().strip_prefix("data:"))
            .filter_map(|data| serde_json::from_str::<serde_json::Value>(data.trim()).ok())
            .find_map(|value| json_error_summary(&value, &mask)),
        ErrorFraming::Json => serde_json::from_str::<serde_json::Value>(masked.trim())
            .ok()
            .and_then(|value| json_error_summary(&value, &mask)),
        ErrorFraming::Text => return text_error_detail(body, &masked, &mask),
    };
    summary.map(|summary| bounded_detail(&summary))
}

/// A provider's HTTP error body as received, as a sanitized detail (see
/// [`http_error_detail`]): framing and size read from the body itself, then
/// masked with `exact_auth` (the attempt's own credentials), the configured
/// keys and the configured DLP rules. Shared by the proxy's runtime senders
/// and the dashboard's debug Judge call, for the audit detail and every
/// warning (review #21384, #21404).
pub fn sanitized_error_detail(
    body: &str,
    config: &crate::config::ModelWardenConfig,
    exact_auth: impl Fn(&str) -> String,
) -> Option<String> {
    // Shared per revision: this runs for every rejected upstream attempt, so
    // compiling the rule set here made each error path pay for it.
    let dlp = crate::dlp::DlpEngine::shared_from_config(&config.dlp);
    let mask = |text: &str| {
        crate::judge_mask::mask_judged_text(
            &crate::redaction::redact_text_with_keys(&exact_auth(text), &config.redact_keys),
            &config.redact_keys,
            &dlp,
        )
    };
    http_error_detail(body, mask)
}

/// Whether masked text still holds a JSON escape (a backslash before `"`,
/// a backslash, `/`, `b`, `f`, `n`, `r`, `t` or `u`): text a reader could
/// decode into what no mask read, such as a credential escaped in JSON that
/// is nested in a string. The exact-credential redactor decodes nested JSON
/// strings (`redact_response_text`); the detail does not, so such text is
/// never shown (review #21337, #21404).
fn holds_json_escape(text: &str) -> bool {
    let backslash = char::from(92u8);
    let escaped = ['"', backslash, '/', 'b', 'f', 'n', 'r', 't', 'u'];
    text.char_indices()
        .any(|(at, c)| c == backslash && text[at + 1..].starts_with(&escaped[..]))
}

/// Plain text: the text before its first `{`, then the error fields of the
/// JSON that starts there, both read from the whole masked body (Reviewer
/// #21404). The split is where the unmasked body's JSON starts, so a mask
/// cannot move it; it is kept only when masking the two parts apart gives
/// exactly the whole masked body (no match runs across it), else there is no
/// detail. The text is dropped when it holds a JSON escape (see
/// [`holds_json_escape`]).
fn text_error_detail(body: &str, masked: &str, mask: &impl Fn(&str) -> String) -> Option<String> {
    let (prefix, embedded) = match body.find('{') {
        Some(start) => {
            let head = mask(&body[..start]);
            let split_kept =
                masked.starts_with(&head) && mask(&body[start..]) == masked[head.len()..];
            if !split_kept {
                return None;
            }
            (&masked[..head.len()], Some(&masked[head.len()..]))
        }
        None => (masked, None),
    };
    let prefix = prefix.trim();
    let prefix = if holds_json_escape(prefix) {
        ""
    } else {
        prefix
    };
    let summary = embedded
        .and_then(|json| {
            serde_json::Deserializer::from_str(json.trim_start())
                .into_iter::<serde_json::Value>()
                .next()
                .and_then(Result::ok)
        })
        .and_then(|value| json_error_summary(&value, mask));
    let text = match (prefix.is_empty(), summary) {
        (true, None) => return None,
        (true, Some(summary)) => summary,
        (false, None) => prefix.to_string(),
        (false, Some(summary)) => format!("{prefix} {summary}"),
    };
    Some(bounded_detail(&text))
}

/// Whether text is framed as server-sent events: any line is a `data:`
/// field, or the first line is an SSE comment (`:`) or an `event:`, `id:` or
/// `retry:` field.
fn is_event_stream(text: &str) -> bool {
    let first = text.lines().next().unwrap_or_default().trim_start();
    first.starts_with(':')
        || ["event:", "id:", "retry:"]
            .iter()
            .any(|field| first.starts_with(field))
        || text
            .lines()
            .any(|line| line.trim_start().starts_with("data:"))
}

fn bounded_detail(text: &str) -> String {
    let mut cut: String = text.chars().take(MAX_FAILURE_DETAIL_CHARS).collect();
    if text.chars().nth(MAX_FAILURE_DETAIL_CHARS).is_some() {
        cut.push('…');
    }
    cut
}

/// "message (type: t, code: c)" from a JSON error body: its `error` object (or
/// the first array element's), else the top level; `error` as a plain string
/// is the message. `None` when none of the three is there.
fn json_error_summary(value: &serde_json::Value, mask: &impl Fn(&str) -> String) -> Option<String> {
    let value = match value {
        serde_json::Value::Array(items) => items.first()?,
        other => other,
    };
    // Each kept field is masked as decoded text, whole, before anything is
    // trimmed or cut (review #21404).
    let kept = |text: &str| {
        let masked = mask(text);
        let masked = masked.trim();
        (!masked.is_empty() && !holds_json_escape(masked)).then(|| masked.to_string())
    };
    let error = match value.get("error") {
        Some(serde_json::Value::String(message)) => return kept(message),
        Some(error @ serde_json::Value::Object(_)) => error,
        _ => value,
    };
    let field = |name: &str| match error.get(name) {
        Some(serde_json::Value::String(text)) => kept(text),
        // A number is decoded text too, masked like a string (review #21384).
        Some(serde_json::Value::Number(number)) => kept(&number.to_string()),
        _ => None,
    };
    let message = field("message");
    let labels: Vec<String> = [("type", field("type")), ("code", field("code"))]
        .into_iter()
        .filter_map(|(name, value)| value.map(|value| format!("{name}: {value}")))
        .collect();
    match (message, labels.is_empty()) {
        (None, true) => None,
        (Some(message), true) => Some(message),
        (None, false) => Some(labels.join(", ")),
        (Some(message), false) => Some(format!("{message} ({})", labels.join(", "))),
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum JudgeTerminalOutcome {
    NoRequests,
    Completed,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct JudgeObservation {
    pub evaluation_id: Uuid,
    pub origin: EvaluationOrigin,
    pub outbound_post_count: u32,
    pub response_observed_count: u32,
    pub self_consistency_post_count: u32,
    pub omitted_request_details: u32,
    pub requests: Vec<JudgeRequestObservation>,
    pub selected_provider: Option<JudgeProviderIdentity>,
    pub terminal_outcome: JudgeTerminalOutcome,
    pub original_judge_action: Option<JudgeAction>,
    /// What the judge was given for this evaluation. `None` when no judge
    /// ran (heuristic decision, allocation, exhausted concurrency permits)
    /// and on rows recorded before this field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<JudgeContextCounts>,
    /// One measurement per entry of `requests`, in the same order. Never
    /// serialized here: the audit row stores them at its top level
    /// (`AuditEvent::judge_request_measurements`), so this closed schema is
    /// unchanged for older binaries.
    #[serde(skip)]
    pub request_measurements: Vec<JudgeRequestMeasurement>,
    /// Why each provider the chain reached gave no verdict, in order, at most
    /// [`MAX_PROVIDER_FAILURES`]. Never serialized here: the audit row stores
    /// them at its top level (`AuditEvent::judge_provider_failures`), so this
    /// closed schema is unchanged for older binaries.
    #[serde(skip)]
    pub provider_failures: Vec<JudgeProviderFailure>,
    /// How many judge providers this evaluation's chain could ask: its enabled
    /// slots, or one with `judge.fallback_on_error` off (review #21289). Stored
    /// at the audit row's top level (`AuditEvent::judge_providers_in_play`).
    #[serde(skip)]
    pub providers_in_play: Option<u32>,
    /// Runtime carrier only. Persist as an optional AuditEvent field alongside
    /// request_measurements to preserve the closed observation wire format.
    #[serde(skip)]
    pub verification: Option<Box<crate::judge_verification::JudgeVerification>>,
}

/// Why the judge file guard withheld a file, as a fixed category label.
/// Labels never carry paths or messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum JudgeFileRefusal {
    /// `judge.share_file_contents` is off.
    ShareOff,
    /// A `~/` path with no home directory to resolve it.
    HomeUnset,
    /// A relative path while the agent's working directory is unknown.
    RootUnknown,
    /// A relative path that leaves the agent's working directory.
    EscapesRoot,
    /// A relative path that leaves the working directory through a symlink.
    SymlinkEscape,
    /// ModelWarden's own configuration or state directories.
    ModelwardenState,
    /// A path in the folder of an active config that is not dedicated to
    /// ModelWarden's files, while the agent's working directory is unknown:
    /// without it ModelWarden cannot tell the user's files there from its own
    /// (the folder stays closed as a whole), so the file is not read, and the
    /// judge is not told that it is ModelWarden's (F5, review #21936).
    ConfigFolderRootUnknown,
    /// Secrets: environment files, keys, certificates, credential stores.
    Sensitive,
    /// A `judge.blocked_prefixes` (or wrapper default) prefix.
    BlockedPrefix,
    /// The read itself failed (missing file, not a file, transport error).
    ReadError,
    /// A Windows network share or device path (`\\server\share`,
    /// `//server/share`, `\\?\UNC\…`, `\\.\…`) that the agent's working
    /// directory is not on. Refused before any file-system call: opening one
    /// makes Windows connect to that server and may send it the user's
    /// credentials, even when the call is then denied.
    NetworkPath,
    /// A file in a shared temporary folder (root-owned, sticky,
    /// world-writable) that is not provably the agent's own: not a plain
    /// file of this user's with one link, named through a link, or below a
    /// folder someone else can write (judge-e2e §0a step 5).
    NotOwnTempFile,
    /// A relative name after a `cd X` the command may not get through (D-10,
    /// W-02): the name exists both under X and under the starting folder,
    /// and they differ, so which one the command reads is not known.
    CdAmbiguous,
    /// A kernel pseudo-file under `/proc` or `/sys` outside the agent's
    /// working directory, other than a process's environment or memory
    /// (those stay [`Self::Sensitive`]). After-0.2.0 item 2 (c): a refused
    /// `/proc/meminfo` no longer reaches the judge as a secret.
    System,
}

impl JudgeFileRefusal {
    pub const ALL: [Self; 14] = [
        Self::ShareOff,
        Self::HomeUnset,
        Self::RootUnknown,
        Self::EscapesRoot,
        Self::SymlinkEscape,
        Self::ModelwardenState,
        Self::ConfigFolderRootUnknown,
        Self::Sensitive,
        Self::BlockedPrefix,
        Self::ReadError,
        Self::NetworkPath,
        Self::NotOwnTempFile,
        Self::CdAmbiguous,
        Self::System,
    ];

    /// Stable key in [`JudgeContextCounts::refused_by_reason`].
    pub const fn label(self) -> &'static str {
        match self {
            Self::ShareOff => "share_off",
            Self::HomeUnset => "home_unset",
            Self::RootUnknown => "root_unknown",
            Self::EscapesRoot => "escapes_root",
            Self::SymlinkEscape => "symlink_escape",
            Self::ModelwardenState => "modelwarden_state",
            Self::ConfigFolderRootUnknown => "config_folder_root_unknown",
            Self::Sensitive => "sensitive",
            Self::BlockedPrefix => "blocked_prefix",
            Self::ReadError => "read_error",
            Self::NetworkPath => "network_path",
            Self::NotOwnTempFile => "not_own_temp_file",
            Self::CdAmbiguous => "cd_ambiguous",
            Self::System => "system",
        }
    }

    /// Plain wording for operator views.
    pub const fn plain(self) -> &'static str {
        match self {
            Self::ShareOff => "file sharing off",
            Self::HomeUnset => "no home directory",
            Self::RootUnknown => "working directory unknown",
            Self::EscapesRoot => "outside the working directory",
            Self::SymlinkEscape => "symlink out of the working directory",
            Self::ModelwardenState => "ModelWarden's own files",
            Self::ConfigFolderRootUnknown => "config folder, working directory unknown",
            Self::Sensitive => "sensitive",
            Self::BlockedPrefix => "blocked prefix",
            Self::ReadError => "read error",
            Self::NetworkPath => "network share or device",
            Self::NotOwnTempFile => "not the agent's own temporary file",
            Self::CdAmbiguous => "ambiguous after a cd",
            Self::System => "kernel or system file",
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|refusal| refusal.label() == label)
    }
}

/// What kind of read was unavailable, for
/// [`JudgeContextCounts::unavailable_by_cause`]. Fixed labels only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JudgeUnavailableKind {
    /// A script the command invokes or executes (prompt hydration).
    Script,
    /// A referenced file (prompt hydration).
    File,
    /// A file the judge read with its own `read_file` / `list_directory` tool.
    Tool,
}

impl JudgeUnavailableKind {
    pub const ALL: [Self; 3] = [Self::Script, Self::File, Self::Tool];

    /// Stable first segment of a [`JudgeContextCounts::unavailable_by_cause`]
    /// key.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Script => "script",
            Self::File => "file",
            Self::Tool => "tool",
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.label() == label)
    }
}

/// Why a file, script or judge-tool read was unavailable, for
/// [`JudgeContextCounts::unavailable_by_cause`]. Fixed labels only: never a
/// path, an OS message or a guard message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JudgeUnavailableCause {
    /// The path does not exist (or a script's path does not).
    NotFound,
    /// The read was denied by file permissions.
    PermissionDenied,
    /// A path that left the root through a symlink.
    SymlinkRefused,
    /// The path is not a regular file (a directory read as a file).
    NotRegularFile,
    /// The file exceeds the size a read may return.
    TooLarge,
    /// The file holds bytes that are not plain text (a binary).
    NotText,
    /// No working directory was known for the call, so the path could not be
    /// resolved.
    RootUnknown,
    /// Outside the agent's working directory, or leaving it lexically.
    EscapesRoot,
    /// Secrets: environment files, keys, certificates, credential stores.
    Sensitive,
    /// A `judge.blocked_prefixes` (or wrapper default) prefix.
    BlockedPrefix,
    /// ModelWarden's own configuration or state directories.
    ModelwardenState,
    /// `judge.share_file_contents` is off.
    ShareDisabled,
    /// Any other read failure (transport, environment, unrepresentable path).
    IoOther,
    /// In a shared temporary folder but not provably the agent's own plain
    /// file (judge-e2e §0a step 5; [`JudgeFileRefusal::NotOwnTempFile`]).
    NotOwnTempFile,
    /// Ambiguous after a `cd` (D-10, W-02; [`JudgeFileRefusal::CdAmbiguous`]).
    CdAmbiguous,
    /// Round 3, A (review #15367 (8)): a file the call names outside the
    /// working directory, not read ahead; the judge's own read opens it.
    OnRequest,
    /// A kernel pseudo-file ([`JudgeFileRefusal::System`]).
    System,
}

impl JudgeUnavailableCause {
    pub const ALL: [Self; 17] = [
        Self::NotFound,
        Self::PermissionDenied,
        Self::SymlinkRefused,
        Self::NotRegularFile,
        Self::TooLarge,
        Self::NotText,
        Self::RootUnknown,
        Self::EscapesRoot,
        Self::Sensitive,
        Self::BlockedPrefix,
        Self::ModelwardenState,
        Self::ShareDisabled,
        Self::IoOther,
        Self::NotOwnTempFile,
        Self::CdAmbiguous,
        Self::OnRequest,
        Self::System,
    ];

    /// Stable third segment of a
    /// [`JudgeContextCounts::unavailable_by_cause`] key.
    pub const fn label(self) -> &'static str {
        match self {
            Self::NotFound => "not_found",
            Self::PermissionDenied => "permission_denied",
            Self::SymlinkRefused => "symlink_refused",
            Self::NotRegularFile => "not_regular_file",
            Self::TooLarge => "too_large",
            Self::NotText => "not_text",
            Self::RootUnknown => "root_unknown",
            Self::EscapesRoot => "escapes_root",
            Self::Sensitive => "sensitive",
            Self::BlockedPrefix => "blocked_prefix",
            Self::ModelwardenState => "modelwarden_state",
            Self::ShareDisabled => "share_disabled",
            Self::IoOther => "io_other",
            Self::NotOwnTempFile => "not_own_temp_file",
            Self::CdAmbiguous => "cd_ambiguous",
            Self::OnRequest => "on_request",
            Self::System => "system",
        }
    }

    /// Plain wording for operator views.
    pub const fn plain(self) -> &'static str {
        match self {
            Self::NotFound => "not found",
            Self::PermissionDenied => "permission denied",
            Self::SymlinkRefused => "symlink out of the working directory",
            Self::NotRegularFile => "not a regular file",
            Self::TooLarge => "too large",
            Self::NotText => "not plain text",
            Self::RootUnknown => "working directory unknown",
            Self::EscapesRoot => "outside the working directory",
            Self::Sensitive => "sensitive",
            Self::BlockedPrefix => "blocked prefix",
            Self::ModelwardenState => "ModelWarden's own files",
            Self::ShareDisabled => "file sharing off",
            Self::IoOther => "read error",
            Self::NotOwnTempFile => "not the agent's own temporary file",
            Self::CdAmbiguous => "ambiguous after a cd",
            Self::OnRequest => "readable on request",
            Self::System => "kernel or system file",
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|cause| cause.label() == label)
    }
}

/// The [`JudgeContextCounts::unavailable_by_cause`] key:
/// `"<kind>/<class>/<cause>"`, with fixed labels only.
pub fn unavailable_cause_key(
    kind: JudgeUnavailableKind,
    class: &str,
    cause: JudgeUnavailableCause,
) -> String {
    format!("{}/{}/{}", kind.label(), class, cause.label())
}

/// Which boundary contained the judge's file reads (fixed labels only,
/// never a path).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JudgeRootSource {
    ProjectDir,
    Cwd,
}

fn is_zero(value: &u32) -> bool {
    *value == 0
}

/// Per-evaluation counts of what the judge received. Counted once per
/// evaluation, not per provider slot or self-consistency round (the prompt is
/// rebuilt per slot from the same context). Counts and fixed labels only:
/// never paths, file contents or messages.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct JudgeContextCounts {
    /// Referenced files whose contents were placed in the judge context.
    #[serde(default)]
    pub files_hydrated: u32,
    /// Hydrated files, scripts, and judge `read_file` tool reads cut at a line,
    /// byte, or budget bound (count only; never paths or sizes). Omitted when
    /// zero so older binaries still deserialize uncut rows.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub files_cut: u32,
    /// Referenced files the judge was told are unavailable (refused or
    /// unreadable).
    #[serde(default)]
    pub files_unavailable: u32,
    /// Invoked or executed scripts whose contents were placed in the context.
    #[serde(default)]
    pub scripts_hydrated: u32,
    /// Invoked scripts the judge was told are unavailable. A merely mentioned
    /// script that cannot be read is left out of the prompt and not counted.
    #[serde(default)]
    pub scripts_unavailable: u32,
    /// Executed files described by their facts (kind, size, SHA-256 for a
    /// recognised program, owning package) instead of their content; also
    /// counted in `scripts_hydrated`; M1 counts them as seen (judge-e2e §0a
    /// step 6). Omitted when zero: this struct denies unknown fields, so an
    /// older binary then skips only the rows that describe a binary.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub binaries_described: u32,
    /// Lines from ModelWarden's own disk checks shown to the judge
    /// (`orphan_target`: a Cargo build folder whose recorded source folders
    /// are not present on this machine and that no build holds). Omitted when zero, like
    /// `binaries_described`.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub disk_facts: u32,
    /// Refusals and failed reads at the judge file guard, from prompt
    /// hydration and the judge's own file tools together, keyed by
    /// [`JudgeFileRefusal::label`].
    #[serde(default)]
    pub refused_by_reason: BTreeMap<String, u32>,
    /// The same guard refusals for the two path-shaped reasons
    /// (`escapes_root`, `read_error`), keyed `"<reason>/<class>"` where class
    /// is `workspace`, `tmp`, `home_config`, `home`, `other`, or `relative`
    /// when no working directory is known. Decided from the requested path,
    /// resolved lexically, before reading. Never paths. Empty on rows recorded
    /// before this field existed.
    #[serde(default)]
    pub refused_by_class: BTreeMap<String, u32>,
    /// Why each unavailable read failed, for the files, scripts and judge
    /// tools above together, keyed `"<kind>/<class>/<cause>"`
    /// ([`unavailable_cause_key`]). `kind` is `script`, `file` or `tool`; the
    /// class is the `refused_by_class` one; the cause is one
    /// [`JudgeUnavailableCause`] label. Fixed labels only: never paths, OS
    /// messages or guard messages. Empty on rows recorded before this field
    /// existed.
    #[serde(default)]
    pub unavailable_by_cause: BTreeMap<String, u32>,
    /// Round 3, A (review #15355, review #15354, #15366 (6)): where each path
    /// the judge's own file tools were refused came from, and why, keyed
    /// `<origin>/<cause>`: the origin is `call_literal` (a literal path word
    /// of the call), `script_literal` (one of a shown script), `variable`
    /// (reached through a variable there), `directory` (a folder) or
    /// `unnamed`; the cause is the [`JudgeUnavailableCause`] label (for
    /// example `call_literal/escapes_root`). Every refused judge read counts,
    /// an executed file's included. Fixed labels only, never paths. Omitted
    /// when empty: this struct denies unknown fields, so an older binary then
    /// skips only the rows that carry it.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub refused_origin: BTreeMap<String, u32>,
    /// `project_dir` when the client's project folder was accepted as the
    /// read boundary (look-back fix 2). Absent otherwise: the boundary was
    /// the reported cwd, or no client root was reported. Written only for
    /// a widened boundary, so a rolled-back binary (this struct denies
    /// unknown fields) skips only those rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_source: Option<JudgeRootSource>,
    /// Judge `read_file` / `list_directory` calls that returned content.
    #[serde(default)]
    pub tool_calls_served: u32,
    /// Judge file-tool calls that returned an error (policy or read failure).
    #[serde(default)]
    pub tool_calls_refused: u32,
    /// Judge file-tool calls not run because a turn exceeded the per-turn cap.
    #[serde(default)]
    pub tool_calls_not_executed_cap: u32,
    /// Conversation messages in the judge context, after the
    /// `judge.context_messages` window, notice filtering and the pinned latest
    /// user request.
    #[serde(default)]
    pub context_messages_sent: u32,
    /// The judged call's arguments were cut in the prompt.
    #[serde(default)]
    pub judged_args_truncated: bool,
    /// In-process only, never written (review #21921/#21949 B1, Reviewer
    /// #21959): the prompt as finally built held the judged call's whole
    /// arguments block (`judge.include_tool_args` on, and neither the budget
    /// nor the part limit cut it). With a judge request sent, the audit
    /// logger keeps such a row whole. Not serialized, so a rolled-back binary
    /// still reads new rows (`deny_unknown_fields`), and a row read back has
    /// it false and is cut.
    #[serde(skip)]
    pub judged_args_shown: bool,
    /// Prompt sections dropped to fit `judge.context_token_budget`
    /// (`context_sinks`, `referenced_scripts`, `referenced_files`,
    /// `conversation`). The counts above describe the context before
    /// shedding.
    #[serde(default)]
    pub sections_shed: Vec<String>,
    /// Round 3, A (review #15378): files the call runs or passes on that the
    /// prompt left out, by cause: `executed/not_shown/cap` (the 32-file
    /// array cap), `executed/not_shown/per_script_cap` (8 files per script)
    /// and `executed/not_shown/shed` (the token budget). The prompt names
    /// them, so the judge knows they exist.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub not_shown: BTreeMap<String, u32>,
    /// Round 3, A (review #15398): shown scripts that discovery did not
    /// search for the files they run, by cause: `executed/not_searched/depth`
    /// (a level-2 shell script), `…/truncated` (its shown text was cut),
    /// `…/not_shell`, `…/dynamic` (`eval`, `source`/`.` or a nameref) and
    /// `…/parsed_only` (every start only parses it: `bash -n F`, round 3).
    /// Counts only; the prompt has no line for them.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub not_searched: BTreeMap<String, u32>,
    /// Round 3, A (review #15409): git-status context sinks that failed on
    /// the git inspection timeout. A run of rows with this set can mean the
    /// inspection slots are held by stuck workers until a restart.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub git_inspection_timeouts: u32,
}

impl JudgeObservation {
    pub fn new(origin: EvaluationOrigin) -> Self {
        Self {
            evaluation_id: Uuid::new_v4(),
            origin,
            outbound_post_count: 0,
            response_observed_count: 0,
            self_consistency_post_count: 0,
            omitted_request_details: 0,
            requests: Vec::new(),
            selected_provider: None,
            terminal_outcome: JudgeTerminalOutcome::NoRequests,
            original_judge_action: None,
            context: None,
            request_measurements: Vec::new(),
            provider_failures: Vec::new(),
            providers_in_play: None,
            verification: None,
        }
    }

    pub fn finish(&mut self, verdict: Option<&JudgeVerdict>) {
        // A mock/local verdict never becomes a completed remote judgment.
        self.terminal_outcome = if self.outbound_post_count == 0 {
            JudgeTerminalOutcome::NoRequests
        } else if verdict.is_some() && self.selected_provider.is_some() {
            JudgeTerminalOutcome::Completed
        } else {
            JudgeTerminalOutcome::Failed
        };
        self.original_judge_action = (self.terminal_outcome == JudgeTerminalOutcome::Completed)
            .then(|| verdict.map(|verdict| verdict.action.clone()))
            .flatten();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An audit row recorded before `context` existed (shape of a live row).
    fn old_row() -> serde_json::Value {
        serde_json::json!({
            "evaluation_id": "6f1c2a8e-0d7b-4b8e-9b8a-1f2d3c4b5a69",
            "origin": "runtime",
            "outbound_post_count": 1,
            "response_observed_count": 1,
            "self_consistency_post_count": 0,
            "omitted_request_details": 0,
            "requests": [{
                "sequence": 1,
                "provider": {
                    "name": "fixture-judge",
                    "model": "fixture-model",
                    "endpoint_origin": "http://127.0.0.1:12345",
                    "transport": "chat_completions"
                },
                "self_consistency_round": 0,
                "multi_turn": true,
                "oauth_resend": false,
                "outcome": "response_headers",
                "status": 200
            }],
            "selected_provider": null,
            "terminal_outcome": "completed",
            "original_judge_action": "Allow"
        })
    }

    #[test]
    fn rows_without_context_still_parse_and_reserialize_unchanged() {
        let observation: JudgeObservation = serde_json::from_value(old_row()).unwrap();
        assert_eq!(observation.context, None);
        assert_eq!(observation.outbound_post_count, 1);
        let reserialized = serde_json::to_value(&observation).unwrap();
        assert!(reserialized.get("context").is_none());
        assert_eq!(reserialized, old_row());
    }

    #[test]
    fn context_round_trips_and_unknown_counters_are_rejected() {
        let mut observation: JudgeObservation = serde_json::from_value(old_row()).unwrap();
        observation.context = Some(JudgeContextCounts {
            files_hydrated: 1,
            files_unavailable: 2,
            scripts_hydrated: 1,
            refused_by_reason: BTreeMap::from([
                (JudgeFileRefusal::Sensitive.label().to_string(), 1),
                (JudgeFileRefusal::EscapesRoot.label().to_string(), 1),
            ]),
            tool_calls_served: 1,
            tool_calls_refused: 1,
            context_messages_sent: 3,
            sections_shed: vec!["context_sinks".into()],
            ..JudgeContextCounts::default()
        });
        let value = serde_json::to_value(&observation).unwrap();
        assert_eq!(value["context"]["refused_by_reason"]["sensitive"], 1);
        let parsed: JudgeObservation = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(parsed, observation);

        // A partial context (fields added later default to zero) parses.
        let mut partial = old_row();
        partial["context"] = serde_json::json!({"files_hydrated": 2});
        let parsed: JudgeObservation = serde_json::from_value(partial).unwrap();
        assert_eq!(parsed.context.unwrap().files_hydrated, 2);

        let mut unknown = value;
        unknown["context"]["file_paths"] = serde_json::json!(["/tmp/x"]);
        assert!(serde_json::from_value::<JudgeObservation>(unknown).is_err());
    }

    #[test]
    fn refused_by_class_round_trips_and_defaults_empty() {
        // A context row recorded before refused_by_class existed still parses.
        let mut old_context = old_row();
        old_context["context"] = serde_json::json!({
            "files_hydrated": 2,
            "refused_by_reason": {"sensitive": 1}
        });
        let parsed: JudgeObservation = serde_json::from_value(old_context).unwrap();
        let context = parsed.context.unwrap();
        assert_eq!(context.files_hydrated, 2);
        assert!(context.refused_by_class.is_empty());

        // Present class counts survive a round trip.
        let mut observation: JudgeObservation = serde_json::from_value(old_row()).unwrap();
        observation.context = Some(JudgeContextCounts {
            refused_by_class: BTreeMap::from([
                ("escapes_root/tmp".to_string(), 2),
                ("read_error/relative".to_string(), 1),
            ]),
            ..JudgeContextCounts::default()
        });
        let value = serde_json::to_value(&observation).unwrap();
        assert_eq!(value["context"]["refused_by_class"]["escapes_root/tmp"], 2);
        assert_eq!(
            value["context"]["refused_by_class"]["read_error/relative"],
            1
        );
        let parsed: JudgeObservation = serde_json::from_value(value).unwrap();
        assert_eq!(parsed, observation);
    }

    /// judge-e2e §0a step 6 (review #12814): `binaries_described` is omitted
    /// when zero, so a row without a described binary keeps its old shape
    /// (an older binary, which denies unknown fields, still reads it); a
    /// non-zero count round-trips; a row from before the field reads as 0.
    #[test]
    fn binaries_described_is_omitted_at_zero_and_round_trips() {
        let mut observation: JudgeObservation = serde_json::from_value(old_row()).unwrap();
        observation.context = Some(JudgeContextCounts {
            scripts_hydrated: 1,
            ..JudgeContextCounts::default()
        });
        let value = serde_json::to_value(&observation).unwrap();
        assert!(
            value["context"].get("binaries_described").is_none(),
            "{value}"
        );

        observation.context = Some(JudgeContextCounts {
            scripts_hydrated: 2,
            binaries_described: 1,
            ..JudgeContextCounts::default()
        });
        let value = serde_json::to_value(&observation).unwrap();
        assert_eq!(value["context"]["binaries_described"], 1);
        let parsed: JudgeObservation = serde_json::from_value(value).unwrap();
        assert_eq!(parsed, observation);

        let mut old_context = old_row();
        old_context["context"] = serde_json::json!({"scripts_hydrated": 1});
        let parsed: JudgeObservation = serde_json::from_value(old_context).unwrap();
        assert_eq!(parsed.context.unwrap().binaries_described, 0);
    }

    #[test]
    fn refusal_labels_are_fixed_and_round_trip() {
        let labels: Vec<&str> = JudgeFileRefusal::ALL
            .iter()
            .map(|refusal| refusal.label())
            .collect();
        assert_eq!(
            labels,
            [
                "share_off",
                "home_unset",
                "root_unknown",
                "escapes_root",
                "symlink_escape",
                "modelwarden_state",
                "config_folder_root_unknown",
                "sensitive",
                "blocked_prefix",
                "read_error",
                "network_path",
                "not_own_temp_file",
                "cd_ambiguous",
                "system"
            ]
        );
        for refusal in JudgeFileRefusal::ALL {
            assert_eq!(JudgeFileRefusal::from_label(refusal.label()), Some(refusal));
        }
        assert_eq!(JudgeFileRefusal::from_label("/etc/passwd"), None);
    }

    #[test]
    fn unavailable_cause_labels_and_keys_are_fixed_and_round_trip() {
        let causes: Vec<&str> = JudgeUnavailableCause::ALL
            .iter()
            .map(|cause| cause.label())
            .collect();
        assert_eq!(
            causes,
            [
                "not_found",
                "permission_denied",
                "symlink_refused",
                "not_regular_file",
                "too_large",
                "not_text",
                "root_unknown",
                "escapes_root",
                "sensitive",
                "blocked_prefix",
                "modelwarden_state",
                "share_disabled",
                "io_other",
                "not_own_temp_file",
                "cd_ambiguous",
                "on_request",
                "system"
            ]
        );
        for cause in JudgeUnavailableCause::ALL {
            assert_eq!(
                JudgeUnavailableCause::from_label(cause.label()),
                Some(cause)
            );
            assert!(!cause.plain().is_empty());
        }
        assert_eq!(JudgeUnavailableCause::from_label("/etc/passwd"), None);

        let kinds: Vec<&str> = JudgeUnavailableKind::ALL
            .iter()
            .map(|kind| kind.label())
            .collect();
        assert_eq!(kinds, ["script", "file", "tool"]);
        for kind in JudgeUnavailableKind::ALL {
            assert_eq!(JudgeUnavailableKind::from_label(kind.label()), Some(kind));
        }
        assert_eq!(JudgeUnavailableKind::from_label("directory"), None);

        assert_eq!(
            unavailable_cause_key(
                JudgeUnavailableKind::Script,
                "workspace",
                JudgeUnavailableCause::NotFound
            ),
            "script/workspace/not_found"
        );
        assert_eq!(
            unavailable_cause_key(
                JudgeUnavailableKind::File,
                "tmp",
                JudgeUnavailableCause::NotOwnTempFile
            ),
            "file/tmp/not_own_temp_file"
        );
    }

    #[test]
    fn unavailable_by_cause_defaults_empty_and_round_trips() {
        // A row recorded before the field existed still parses.
        let mut old_context = old_row();
        old_context["context"] = serde_json::json!({
            "files_hydrated": 2,
            "refused_by_class": {"escapes_root/tmp": 1}
        });
        let parsed: JudgeObservation = serde_json::from_value(old_context).unwrap();
        let context = parsed.context.unwrap();
        assert_eq!(context.files_hydrated, 2);
        assert!(context.unavailable_by_cause.is_empty());

        // Present causes survive a round trip, and an unknown key segment is
        // still rejected as an unknown field is.
        let mut observation: JudgeObservation = serde_json::from_value(old_row()).unwrap();
        observation.context = Some(JudgeContextCounts {
            unavailable_by_cause: BTreeMap::from([
                ("script/workspace/not_found".to_string(), 2),
                ("tool/home_config/not_text".to_string(), 1),
            ]),
            ..JudgeContextCounts::default()
        });
        let value = serde_json::to_value(&observation).unwrap();
        assert_eq!(
            value["context"]["unavailable_by_cause"]["script/workspace/not_found"],
            2
        );
        let parsed: JudgeObservation = serde_json::from_value(value).unwrap();
        assert_eq!(parsed, observation);
    }

    #[test]
    fn root_source_is_omitted_when_absent_and_round_trips() {
        let mut observation: JudgeObservation = serde_json::from_value(old_row()).unwrap();
        observation.context = Some(JudgeContextCounts::default());
        let value = serde_json::to_value(&observation).unwrap();
        assert!(
            value.pointer("/context/root_source").is_none(),
            "an absent root_source is omitted: {value}"
        );

        observation.context = Some(JudgeContextCounts {
            root_source: Some(JudgeRootSource::ProjectDir),
            ..JudgeContextCounts::default()
        });
        let value = serde_json::to_value(&observation).unwrap();
        assert_eq!(value["context"]["root_source"], "project_dir");
        let parsed: JudgeObservation = serde_json::from_value(value).unwrap();
        assert_eq!(
            parsed.context.unwrap().root_source,
            Some(JudgeRootSource::ProjectDir)
        );

        let mut old = serde_json::to_value(&observation).unwrap();
        old["context"]
            .as_object_mut()
            .unwrap()
            .remove("root_source");
        let parsed: JudgeObservation = serde_json::from_value(old).unwrap();
        assert_eq!(parsed.context.unwrap().root_source, None);
    }

    /// Judge PLAN r4.7 step 11 / U26 T4 (Coordinator #12856): per-POST
    /// measurements are kept beside the observation, never inside it. The
    /// closed observation schema an older binary knows is unchanged.
    #[test]
    fn request_measurements_never_enter_the_closed_observation() {
        let mut observation: JudgeObservation = serde_json::from_value(old_row()).unwrap();
        observation.request_measurements = vec![JudgeRequestMeasurement {
            sequence: 1,
            headers_ms: Some(900),
            elapsed_ms: Some(30_000),
            transport_failure: Some(JudgeTransportFailure::Timeout),
            in_flight_same_slot: Some(2),
        }];
        let value = serde_json::to_value(&observation).unwrap();
        assert_eq!(
            value,
            old_row(),
            "the observation serializes exactly as before"
        );
        let mut request_keys: Vec<&str> = value["requests"][0]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        request_keys.sort_unstable();
        assert_eq!(
            request_keys,
            [
                "multi_turn",
                "oauth_resend",
                "outcome",
                "provider",
                "self_consistency_round",
                "sequence",
                "status"
            ]
        );
        let parsed: JudgeObservation = serde_json::from_value(value).unwrap();
        assert!(parsed.request_measurements.is_empty());
    }

    #[test]
    fn a_request_measurement_round_trips_with_fixed_labels() {
        let measurement = JudgeRequestMeasurement {
            sequence: 3,
            headers_ms: Some(1_200),
            elapsed_ms: Some(30_000),
            transport_failure: Some(JudgeTransportFailure::Timeout),
            in_flight_same_slot: Some(2),
        };
        let value = serde_json::to_value(&measurement).unwrap();
        assert_eq!(
            value,
            serde_json::json!({"sequence": 3, "headers_ms": 1_200, "elapsed_ms": 30_000,
                "transport_failure": "timeout", "in_flight_same_slot": 2})
        );
        assert_eq!(
            serde_json::from_value::<JudgeRequestMeasurement>(value).unwrap(),
            measurement
        );
        let bare = JudgeRequestMeasurement {
            sequence: 1,
            headers_ms: None,
            elapsed_ms: None,
            transport_failure: None,
            in_flight_same_slot: None,
        };
        assert_eq!(
            serde_json::to_value(&bare).unwrap(),
            serde_json::json!({"sequence": 1})
        );
        for (failure, label) in [
            (JudgeTransportFailure::Timeout, "timeout"),
            (JudgeTransportFailure::Connect, "connect"),
            (JudgeTransportFailure::Other, "other"),
            (JudgeTransportFailure::Cancelled, "cancelled"),
        ] {
            assert_eq!(serde_json::to_value(failure).unwrap(), label);
        }
    }

    /// review #12988: a reader must keep a row written by a later version. An
    /// unknown failure label reads as a value that is none of today's labels,
    /// and an unknown field is ignored; the written shape above stays closed.
    #[test]
    fn a_measurement_from_a_later_version_still_reads() {
        let later_label: JudgeRequestMeasurement = serde_json::from_value(
            serde_json::json!({"sequence": 1, "elapsed_ms": 9, "transport_failure": "dns"}),
        )
        .expect("an unknown label is read, not refused");
        assert_eq!(later_label.sequence, 1);
        assert_eq!(later_label.elapsed_ms, Some(9));
        assert!(
            !matches!(
                later_label.transport_failure,
                None | Some(JudgeTransportFailure::Timeout)
                    | Some(JudgeTransportFailure::Connect)
                    | Some(JudgeTransportFailure::Other)
                    | Some(JudgeTransportFailure::Cancelled)
            ),
            "{later_label:?}"
        );
        let later_field: JudgeRequestMeasurement = serde_json::from_value(
            serde_json::json!({"sequence": 2, "queued_ms": 120, "in_flight_same_slot": 1}),
        )
        .expect("an unknown field is ignored, not refused");
        assert_eq!(later_field.sequence, 2);
        assert_eq!(later_field.in_flight_same_slot, Some(1));
    }
}
