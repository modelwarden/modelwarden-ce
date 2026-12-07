//! Request shaping without provider or model cases (plan
//! `request-shaping-minimal-bodies-20261129.md`, slice 1).
//!
//! A host that refuses one optional request field answers 400 (or 422) naming
//! it. This module reads such a rejection, by wire protocol only, into one
//! fix: drop the field, or rename it to its partner in the same class (the
//! Chat cap `max_tokens` ⇄ `max_completion_tokens`, `seed` ⇄ `random_seed`).
//! What one (endpoint, model, protocol) accepts is data, learned from that
//! endpoint's own rejection and kept only after a resend with the fix
//! succeeded; it is never a code branch on a provider or model name.
//!
//! Safety (plan § Safety):
//! - only the parsed `error.param`, `error.message`, `error.code`/`type` and
//!   the 422 `detail[].loc`/`type` are read, never the raw bytes;
//! - only names on this module's per-protocol lists can be fixed, matched
//!   exactly; free text never becomes a field name or a value;
//! - a rename needs the structured `param` or `loc`: a host that ignores
//!   unknown fields would answer 2xx to the other spelling, so a rename made
//!   from echoed prose could silently drop the cap;
//! - the cap, the messages or input, `tools`, `response_format`, `stream`,
//!   `model` and `store` are on no list, so a refusal of one of them is never
//!   fixed here (the slot fails over, as before).

use crate::judge_core::ProviderTransport;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{OnceLock, RwLock};

/// One change to a request body's top-level fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FieldFix {
    /// Send the request without this field; the host's default applies.
    Drop(&'static str),
    /// Send the same value under the class partner's name.
    Rename {
        from: &'static str,
        to: &'static str,
    },
}

impl FieldFix {
    /// The field the host refused.
    pub fn field(self) -> &'static str {
        match self {
            Self::Drop(field) | Self::Rename { from: field, .. } => field,
        }
    }

    /// Apply to `body`; whether it changed. A rename never overwrites a field
    /// already present under the partner's name.
    pub fn apply(self, body: &mut Value) -> bool {
        let Some(object) = body.as_object_mut() else {
            return false;
        };
        match self {
            Self::Drop(field) => object.remove(field).is_some(),
            Self::Rename { from, to } => {
                if object.contains_key(to) {
                    return false;
                }
                match object.remove(from) {
                    Some(value) => {
                        object.insert(to.to_owned(), value);
                        true
                    }
                    None => false,
                }
            }
        }
    }
}

/// The fields one protocol's requests may lose or rename.
struct ProtocolFields {
    droppable: &'static [&'static str],
    renames: &'static [(&'static str, &'static str)],
}

/// Per wire protocol, never per provider. Effort fields are absent on
/// purpose: the effort retry (with learned levels) owns them.
fn fields_for(transport: ProviderTransport) -> ProtocolFields {
    match transport {
        ProviderTransport::ChatCompletions => ProtocolFields {
            droppable: &[
                "temperature",
                "top_p",
                "seed",
                "frequency_penalty",
                "presence_penalty",
                "parallel_tool_calls",
                "logprobs",
                "top_logprobs",
                "user",
                "safety_identifier",
                "stream_options",
                "verbosity",
            ],
            renames: &[
                ("max_tokens", "max_completion_tokens"),
                ("max_completion_tokens", "max_tokens"),
                ("seed", "random_seed"),
                ("random_seed", "seed"),
            ],
        },
        ProviderTransport::OpenAiResponses => ProtocolFields {
            droppable: &[
                "temperature",
                "top_p",
                "parallel_tool_calls",
                "top_logprobs",
                "user",
                "safety_identifier",
            ],
            renames: &[],
        },
        ProviderTransport::AnthropicMessages => ProtocolFields {
            droppable: &["temperature", "top_p", "top_k"],
            renames: &[],
        },
        // Its knobs sit inside `generationConfig`; slice 1 learns none.
        ProviderTransport::GeminiGenerateContent => ProtocolFields {
            droppable: &[],
            renames: &[],
        },
    }
}

impl ProtocolFields {
    fn droppable(&self, name: &str) -> Option<&'static str> {
        self.droppable.iter().copied().find(|field| *field == name)
    }

    fn rename(&self, name: &str) -> Option<(&'static str, &'static str)> {
        self.renames.iter().copied().find(|(from, _)| *from == name)
    }
}

/// Phrases and codes that say a field is not accepted at all (as opposed to,
/// say, a value out of range).
const UNSUPPORTED_PHRASES: &[&str] = &[
    "unsupported",
    "not supported",
    "does not support",
    "deprecated",
    "unknown parameter",
    "unrecognized",
    "not permitted",
    "extra inputs",
    "not allowed",
];
const UNSUPPORTED_CODES: &[&str] = &[
    "unsupported_parameter",
    "unsupported_value",
    "unknown_parameter",
    "extra_forbidden",
];
/// The codes that say the named parameter itself is not accepted, by the
/// wire protocol's own contract for `param` (OpenAI) or a 422 `loc`
/// (pydantic). Only these may rename (review #22981): `unsupported_value`
/// says the spelling is accepted and the value refused, so it may drop a
/// listed knob such as `temperature`, never move the cap.
const FIELD_CODES: &[&str] = &[
    "unsupported_parameter",
    "unknown_parameter",
    "extra_forbidden",
];

/// The fix one rejection asks for, or `None` when it is not a shape error
/// this module may fix. `sent` is the body that was refused.
pub fn classify_rejection(
    transport: ProviderTransport,
    status: u16,
    error_body: &[u8],
    sent: &Value,
) -> Option<FieldFix> {
    if status != 400 && status != 422 {
        return None;
    }
    let value: Value = serde_json::from_slice(error_body).ok()?;
    let fields = fields_for(transport);
    let present = |name: &str| sent.get(name).is_some();

    // Structured names: `error.param` (or a top-level `param`), and a 422's
    // `detail[].loc == ["body", <field>]` with an extra-field type.
    let error = value
        .get("error")
        .filter(|error| error.is_object())
        .unwrap_or(&value);
    let text = |key: &str| error.get(key).and_then(Value::as_str);
    let message = text("message").map(str::to_ascii_lowercase);
    let code_says = [text("code"), text("type")]
        .into_iter()
        .flatten()
        .any(|code| UNSUPPORTED_CODES.contains(&code));
    let message_says = message
        .as_deref()
        .is_some_and(|message| UNSUPPORTED_PHRASES.iter().any(|p| message.contains(p)));

    // Each structured name carries its own evidence: whether that exact
    // field is refused as a parameter (`field_level`, which alone may
    // rename), or only the error's code or message says "unsupported"
    // (a drop of a listed knob).
    // review #23045: an explicit value refusal anywhere in the error (its
    // `code` or `type`) says the spelling is accepted, so nothing in the
    // same error may rename, whatever else it carries.
    let value_refused = [text("code"), text("type")]
        .into_iter()
        .flatten()
        .any(|code| code == "unsupported_value");
    let param_field_level = !value_refused
        && [text("code"), text("type")]
            .into_iter()
            .flatten()
            .any(|code| FIELD_CODES.contains(&code));
    // A `param` with no "unsupported" code or phrase is some other error
    // about that field; nothing else in the body may act for it.
    if text("param").is_some() && !(code_says || message_says) {
        return None;
    }
    let mut structured: Vec<(&str, bool)> = text("param")
        .map(|param| (param, param_field_level))
        .into_iter()
        .collect();
    // A `detail[].loc` is the 422 validation shape (review #23045): at any
    // other status it is not read.
    if status == 422
        && let Some(details) = value.get("detail").and_then(Value::as_array)
    {
        for detail in details {
            let Some(kind) = detail
                .get("type")
                .and_then(Value::as_str)
                .filter(|kind| UNSUPPORTED_CODES.contains(kind))
            else {
                continue;
            };
            let loc = detail.get("loc").and_then(Value::as_array);
            if let Some([Value::String(body), Value::String(field)]) = loc.map(Vec::as_slice)
                && body == "body"
            {
                structured.push((field, !value_refused && FIELD_CODES.contains(&kind)));
            }
        }
    }
    if !structured.is_empty() {
        let [(name, field_level)] = structured.as_slice() else {
            return None;
        };
        if !present(name) {
            return None;
        }
        if let Some((from, to)) = fields.rename(name) {
            return (*field_level && !present(to)).then_some(FieldFix::Rename { from, to });
        }
        return fields.droppable(name).map(FieldFix::Drop);
    }

    // Prose only: a drop of exactly one quoted droppable field that was sent.
    // Never a rename (see the module note).
    let message = message?;
    if !message_says {
        return None;
    }
    let mut named = fields.droppable.iter().copied().filter(|field| {
        present(field)
            && ['\'', '`', '"']
                .iter()
                .any(|quote| message.contains(&format!("{quote}{field}{quote}")))
    });
    let field = named.next()?;
    named.next().is_none().then_some(FieldFix::Drop(field))
}

/// The fixes a successful resend proved: the listed fields `prepared` sent
/// that `resent` dropped or renamed (same value under the partner's name).
pub fn proven_fixes(
    transport: ProviderTransport,
    prepared: &Value,
    resent: &Value,
) -> Vec<FieldFix> {
    let fields = fields_for(transport);
    let has = |body: &Value, name: &str| body.get(name).is_some();
    let mut fixes = Vec::new();
    for &(from, to) in fields.renames {
        if has(prepared, from)
            && !has(prepared, to)
            && !has(resent, from)
            && resent.get(to) == prepared.get(from)
        {
            fixes.push(FieldFix::Rename { from, to });
        }
    }
    for &field in fields.droppable {
        let renamed = fixes.iter().any(|fix| fix.field() == field);
        if !renamed && has(prepared, field) && !has(resent, field) {
            fixes.push(FieldFix::Drop(field));
        }
    }
    fixes
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FactKey {
    endpoint: String,
    model: String,
    protocol: &'static str,
}

fn protocol_key(transport: ProviderTransport) -> &'static str {
    match transport {
        ProviderTransport::ChatCompletions => "chat_completions",
        ProviderTransport::OpenAiResponses => "responses",
        ProviderTransport::AnthropicMessages => "messages",
        ProviderTransport::GeminiGenerateContent => "generate_content",
    }
}

/// Both renames name the same two fields, in either direction.
fn same_pair(left: FieldFix, right: FieldFix) -> bool {
    match (left, right) {
        (FieldFix::Rename { from: a, to: b }, FieldFix::Rename { from: c, to: d }) => {
            (a, b) == (c, d) || (a, b) == (d, c)
        }
        _ => false,
    }
}

fn transport_from_protocol_key(key: &str) -> Option<ProviderTransport> {
    match key {
        "chat_completions" => Some(ProviderTransport::ChatCompletions),
        "responses" => Some(ProviderTransport::OpenAiResponses),
        "messages" => Some(ProviderTransport::AnthropicMessages),
        "generate_content" => Some(ProviderTransport::GeminiGenerateContent),
        _ => None,
    }
}

pub const FIELD_FACTS_SCHEMA_VERSION: u16 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PersistedFieldFix {
    Drop { field: String },
    Rename { from: String, to: String },
}

impl PersistedFieldFix {
    fn from_fix(fix: FieldFix) -> Self {
        match fix {
            FieldFix::Drop(field) => Self::Drop {
                field: field.to_owned(),
            },
            FieldFix::Rename { from, to } => Self::Rename {
                from: from.to_owned(),
                to: to.to_owned(),
            },
        }
    }

    fn to_fix(&self, transport: ProviderTransport) -> Option<FieldFix> {
        let fields = fields_for(transport);
        match self {
            Self::Drop { field } => fields.droppable(field).map(FieldFix::Drop),
            Self::Rename { from, to } => fields
                .rename(from)
                .filter(|(_, allowed_to)| *allowed_to == to.as_str())
                .map(|(allowed_from, allowed_to)| FieldFix::Rename {
                    from: allowed_from,
                    to: allowed_to,
                }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedFieldEntry {
    pub endpoint: String,
    pub model: String,
    pub protocol: String,
    pub fixes: Vec<PersistedFieldFix>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldFactsEnvelope {
    pub schema_version: u16,
    pub entries: Vec<PersistedFieldEntry>,
}

/// Bounds for the learned facts: keys come from configured slots, so the
/// bound only stops a runaway.
const MAX_FACT_KEYS: usize = 1024;

/// Learned fixes per (endpoint, model, protocol), persisted to the
/// `judge-field-facts.json` sidecar so parameter refusals survive restarts
/// (`BUG-019-12`).
#[derive(Debug, Default)]
pub struct FieldFacts {
    facts: RwLock<HashMap<FactKey, BTreeSet<FieldFix>>>,
    version: AtomicU64,
}

impl FieldFacts {
    pub fn global() -> &'static Self {
        static FACTS: OnceLock<FieldFacts> = OnceLock::new();
        FACTS.get_or_init(Self::default)
    }

    fn key(endpoint: &str, model: &str, transport: ProviderTransport) -> FactKey {
        FactKey {
            endpoint: endpoint.trim_end_matches('/').to_owned(),
            model: model.to_owned(),
            protocol: protocol_key(transport),
        }
    }

    pub fn version(&self) -> u64 {
        self.version.load(Ordering::Acquire)
    }

    pub fn snapshot(&self) -> Vec<PersistedFieldEntry> {
        let facts = self.facts.read().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<PersistedFieldEntry> = facts
            .iter()
            .map(|(k, fixes)| PersistedFieldEntry {
                endpoint: k.endpoint.clone(),
                model: k.model.clone(),
                protocol: k.protocol.to_owned(),
                fixes: fixes
                    .iter()
                    .copied()
                    .map(PersistedFieldFix::from_fix)
                    .collect(),
            })
            .collect();
        out.sort_by(|a, b| {
            (&a.endpoint, &a.model, &a.protocol).cmp(&(&b.endpoint, &b.model, &b.protocol))
        });
        out
    }

    pub fn encode_sidecar(&self) -> Vec<u8> {
        let envelope = FieldFactsEnvelope {
            schema_version: FIELD_FACTS_SCHEMA_VERSION,
            entries: self.snapshot(),
        };
        serde_json::to_vec_pretty(&envelope).unwrap_or_default()
    }

    pub fn replace_from_sidecar(&self, bytes: &[u8]) -> Result<usize, String> {
        let envelope: FieldFactsEnvelope =
            serde_json::from_slice(bytes).map_err(|e| format!("invalid JSON: {e}"))?;
        if envelope.schema_version != FIELD_FACTS_SCHEMA_VERSION {
            return Err(format!(
                "unsupported schema version {}",
                envelope.schema_version
            ));
        }
        let mut next: HashMap<FactKey, BTreeSet<FieldFix>> = HashMap::new();
        for entry in envelope.entries.into_iter().take(MAX_FACT_KEYS) {
            let Some(transport) = transport_from_protocol_key(&entry.protocol) else {
                continue;
            };
            let key = Self::key(&entry.endpoint, &entry.model, transport);
            let set = next.entry(key).or_default();
            for persisted in entry.fixes {
                if let Some(fix) = persisted.to_fix(transport) {
                    set.retain(|known| known.field() != fix.field() && !same_pair(*known, fix));
                    set.insert(fix);
                }
            }
        }
        let count = next.len();
        *self.facts.write().unwrap_or_else(|e| e.into_inner()) = next;
        self.version.fetch_add(1, Ordering::Release);
        Ok(count)
    }

    /// Remember a proven fix.
    pub fn learn(&self, endpoint: &str, model: &str, transport: ProviderTransport, fix: FieldFix) {
        let mut facts = self.facts.write().unwrap_or_else(|e| e.into_inner());
        let key = Self::key(endpoint, model, transport);
        if !facts.contains_key(&key) && facts.len() >= MAX_FACT_KEYS {
            return;
        }
        // A fix replaces any learned fix of the same field and, for a rename,
        // of its whole pair (review #22981 point 2): a host that went back to
        // `max_tokens` keeps only that direction.
        let set = facts.entry(key).or_default();
        let before = set.clone();
        set.retain(|known| known.field() != fix.field() && !same_pair(*known, fix));
        set.insert(fix);
        if *set != before {
            self.version.fetch_add(1, Ordering::Release);
        }
    }

    pub fn knows(
        &self,
        endpoint: &str,
        model: &str,
        transport: ProviderTransport,
        fix: FieldFix,
    ) -> bool {
        self.facts
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&Self::key(endpoint, model, transport))
            .is_some_and(|set| set.contains(&fix))
    }

    /// Apply the learned fixes `keep` allows (the owner's declaration wins
    /// over a learned fact); the fixes that changed `body`.
    pub fn apply(
        &self,
        endpoint: &str,
        model: &str,
        transport: ProviderTransport,
        body: &mut Value,
        keep: impl Fn(FieldFix) -> bool,
    ) -> Vec<FieldFix> {
        let facts = self.facts.read().unwrap_or_else(|e| e.into_inner());
        let Some(set) = facts.get(&Self::key(endpoint, model, transport)) else {
            return Vec::new();
        };
        set.iter()
            .copied()
            .filter(|fix| keep(*fix))
            .filter(|fix| fix.apply(body))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const CHAT: ProviderTransport = ProviderTransport::ChatCompletions;
    const RESPONSES: ProviderTransport = ProviderTransport::OpenAiResponses;
    const MESSAGES: ProviderTransport = ProviderTransport::AnthropicMessages;
    const GEMINI: ProviderTransport = ProviderTransport::GeminiGenerateContent;

    fn chat_body() -> Value {
        json!({"model": "m", "messages": [{"role": "user", "content": "x"}],
            "temperature": 0.1, "max_tokens": 1024, "tools": []})
    }

    /// The terra message as observed (11-28), in OpenAI's documented error
    /// shape with `param` and `code`. Synthesized around the observed text:
    /// the raw body was never captured.
    const TERRA: &[u8] = br#"{"error":{"message":"Unsupported parameter: 'max_tokens' is not supported with this model. Use 'max_completion_tokens' instead.","type":"invalid_request_error","param":"max_tokens","code":"unsupported_parameter"}}"#;

    #[test]
    fn the_terra_cap_rejection_renames_the_cap() {
        let fix = classify_rejection(CHAT, 400, TERRA, &chat_body()).unwrap();
        assert_eq!(
            fix,
            FieldFix::Rename {
                from: "max_tokens",
                to: "max_completion_tokens"
            }
        );
        let mut body = chat_body();
        assert!(fix.apply(&mut body));
        assert_eq!(body["max_completion_tokens"], 1024);
        assert!(body.get("max_tokens").is_none());
    }

    #[test]
    fn known_refusals_drop_the_field() {
        let openai_value = br#"{"error":{"message":"Unsupported value: 'temperature' does not support 0.1 with this model. Only the default (1) value is supported.","type":"invalid_request_error","param":"temperature","code":"unsupported_value"}}"#;
        assert_eq!(
            classify_rejection(CHAT, 400, openai_value, &chat_body()),
            Some(FieldFix::Drop("temperature"))
        );
        // Anthropic: prose only, the field in backticks.
        let anthropic = br#"{"type":"error","error":{"type":"invalid_request_error","message":"`temperature` is deprecated for this model."}}"#;
        let messages = json!({"model": "m", "max_tokens": 512, "temperature": 0.1, "messages": []});
        assert_eq!(
            classify_rejection(MESSAGES, 400, anthropic, &messages),
            Some(FieldFix::Drop("temperature"))
        );
        // Mistral: a 422 naming the field by location.
        let mistral = br#"{"object":"error","message":{"detail":[{"type":"extra_forbidden","loc":["body","parallel_tool_calls"],"msg":"Extra inputs are not permitted"}]},"detail":[{"type":"extra_forbidden","loc":["body","parallel_tool_calls"],"msg":"Extra inputs are not permitted"}]}"#;
        let mut body = chat_body();
        body["parallel_tool_calls"] = json!(false);
        assert_eq!(
            classify_rejection(CHAT, 422, mistral, &body),
            Some(FieldFix::Drop("parallel_tool_calls"))
        );
    }

    #[test]
    fn what_is_not_a_fixable_shape_error_stays_unfixed() {
        let body = chat_body();
        let cases: &[(u16, &[u8])] = &[
            // Echoed prose naming the cap, without a structured param: no
            // rename from prose.
            (400, br#"{"error":{"message":"'max_tokens' is not supported; use 'max_completion_tokens'"}}"#),
            // A never-touched field.
            (400, br#"{"error":{"message":"Unsupported parameter: 'tools'","param":"tools","code":"unsupported_parameter"}}"#),
            // A required header is not a body field (opencode, 11-29).
            (400, br#"{"error":{"message":"Request is missing `x-opencode-session`"}}"#),
            // A value out of range is not "unsupported".
            (400, br#"{"error":{"message":"temperature must be at most 2","param":"temperature"}}"#),
            // A named field that was not sent.
            (400, br#"{"error":{"message":"Unsupported parameter: 'top_p'","param":"top_p","code":"unsupported_parameter"}}"#),
            // Not JSON.
            (400, b"Bad Request"),
            // Other statuses.
            (401, TERRA),
            (429, TERRA),
            (500, TERRA),
        ];
        for (status, error) in cases {
            assert_eq!(
                classify_rejection(CHAT, *status, error, &body),
                None,
                "{}",
                String::from_utf8_lossy(error)
            );
        }
        // Two sent droppable fields named in prose: ambiguous, nothing fixed.
        let mut two = chat_body();
        two["top_p"] = json!(1);
        let ambiguous = br#"{"error":{"message":"'temperature' and 'top_p' are not supported"}}"#;
        assert_eq!(classify_rejection(CHAT, 400, ambiguous, &two), None);
        // `store` is never dropped from a Responses body.
        let responses = json!({"model": "m", "input": [], "store": false, "temperature": 0.1});
        let store = br#"{"error":{"message":"Unsupported parameter: 'store'","param":"store","code":"unsupported_parameter"}}"#;
        assert_eq!(classify_rejection(RESPONSES, 400, store, &responses), None);
        // review #22981: the cap moves only on evidence about that exact
        // parameter. A cap `param` with an unrelated or empty `detail`, or
        // with no unsupported code or phrase, renames nothing; nor does
        // `unsupported_value`, which says the spelling is accepted.
        for cap in [
            &br#"{"error":{"message":"Invalid request","param":"max_tokens"},"detail":[]}"#[..],
            br#"{"error":{"message":"Invalid request","param":"max_tokens"},"detail":"see docs"}"#,
            br#"{"error":{"message":"max_tokens is too large","param":"max_tokens","code":"invalid_value"}}"#,
            br#"{"error":{"message":"Unsupported value: 'max_tokens' must be at most 4096.","param":"max_tokens","code":"unsupported_value"}}"#,
            br#"{"detail":[{"type":"unsupported_value","loc":["body","max_tokens"],"msg":"value refused"}]}"#,
        ] {
            assert_eq!(
                classify_rejection(CHAT, 400, cap, &body),
                None,
                "{}",
                String::from_utf8_lossy(cap)
            );
            assert_eq!(classify_rejection(CHAT, 422, cap, &body), None);
        }
        // A cap `param` with no evidence, beside a location for another
        // field, fixes nothing.
        let mixed = br#"{"error":{"message":"Invalid request","param":"max_tokens"},"detail":[{"type":"extra_forbidden","loc":["body","temperature"]}]}"#;
        assert_eq!(classify_rejection(CHAT, 422, mixed, &body), None);
        // review #23045: a typed location is read only at 422, and an
        // explicit value refusal blocks a rename whatever else the error
        // carries.
        let cap_loc = br#"{"detail":[{"type":"extra_forbidden","loc":["body","max_tokens"],"msg":"Extra inputs are not permitted"}]}"#;
        assert_eq!(classify_rejection(CHAT, 400, cap_loc, &body), None);
        for conflicting in [
            &br#"{"error":{"message":"Unsupported value: 'max_tokens'","param":"max_tokens","code":"unsupported_value","type":"unsupported_parameter"}}"#[..],
            br#"{"error":{"message":"Unsupported value: 'max_tokens'","param":"max_tokens","code":"unsupported_parameter","type":"unsupported_value"}}"#,
            br#"{"error":{"message":"Unsupported value","code":"unsupported_value"},"detail":[{"type":"extra_forbidden","loc":["body","max_tokens"]}]}"#,
        ] {
            for status in [400, 422] {
                assert_eq!(
                    classify_rejection(CHAT, status, conflicting, &body),
                    None,
                    "{status} {}",
                    String::from_utf8_lossy(conflicting)
                );
            }
        }
        // A 422 location for the cap with an extra-field type does rename.
        assert_eq!(
            classify_rejection(CHAT, 422, cap_loc, &body),
            Some(FieldFix::Rename {
                from: "max_tokens",
                to: "max_completion_tokens"
            })
        );
        // The Messages cap is required by the protocol: never renamed.
        let messages = json!({"model": "m", "max_tokens": 512, "messages": []});
        let cap = br#"{"error":{"message":"Unsupported parameter: 'max_tokens'","param":"max_tokens","code":"unsupported_parameter"}}"#;
        assert_eq!(classify_rejection(MESSAGES, 400, cap, &messages), None);
    }

    /// Works with every judge: for each protocol's own body, no fix touches
    /// the cap's value, the messages or input, tools, `stream`, `model` or
    /// `store`, whichever field a rejection names.
    #[test]
    fn no_protocol_loses_its_cap_or_contract() {
        let bodies = [
            (CHAT, chat_body()),
            (
                RESPONSES,
                json!({"model": "m", "input": [], "store": false, "temperature": 0.1,
                    "max_output_tokens": 1024, "tools": [], "stream": false}),
            ),
            (
                MESSAGES,
                json!({"model": "m", "max_tokens": 512, "temperature": 0.1, "messages": [],
                    "tools": [], "stream": false}),
            ),
            (
                GEMINI,
                json!({"contents": [], "generationConfig": {"temperature": 0.1, "maxOutputTokens": 512}}),
            ),
        ];
        let named = [
            "model",
            "messages",
            "input",
            "contents",
            "tools",
            "stream",
            "store",
            "max_tokens",
            "max_completion_tokens",
            "max_output_tokens",
            "generationConfig",
            "temperature",
        ];
        for (transport, body) in bodies {
            let cap = ["max_tokens", "max_output_tokens", "generationConfig"]
                .into_iter()
                .find_map(|field| body.get(field).cloned());
            for field in named {
                let error =
                    json!({"error": {"message": format!("Unsupported parameter: '{field}'"),
                    "param": field, "code": "unsupported_parameter"}})
                    .to_string();
                let mut changed = body.clone();
                if let Some(fix) = classify_rejection(transport, 400, error.as_bytes(), &body) {
                    fix.apply(&mut changed);
                }
                for kept in [
                    "model", "messages", "input", "contents", "tools", "stream", "store",
                ] {
                    assert_eq!(changed.get(kept), body.get(kept), "{transport:?} {field}");
                }
                let cap_after = [
                    "max_tokens",
                    "max_completion_tokens",
                    "max_output_tokens",
                    "generationConfig",
                ]
                .into_iter()
                .find_map(|field| changed.get(field).cloned());
                assert_eq!(cap_after, cap, "{transport:?} lost its cap on {field}");
            }
        }
    }

    #[test]
    fn a_resend_proves_only_what_it_changed() {
        let prepared = chat_body();
        let mut resent = prepared.clone();
        FieldFix::Rename {
            from: "max_tokens",
            to: "max_completion_tokens",
        }
        .apply(&mut resent);
        FieldFix::Drop("temperature").apply(&mut resent);
        assert_eq!(
            proven_fixes(CHAT, &prepared, &resent),
            vec![
                FieldFix::Rename {
                    from: "max_tokens",
                    to: "max_completion_tokens"
                },
                FieldFix::Drop("temperature")
            ]
        );
        assert!(proven_fixes(CHAT, &prepared, &prepared).is_empty());
        // A changed value under the partner's name is not this rename.
        let mut other = prepared.clone();
        other.as_object_mut().unwrap().remove("max_tokens");
        other["max_completion_tokens"] = json!(9);
        assert!(
            !proven_fixes(CHAT, &prepared, &other)
                .iter()
                .any(|fix| matches!(fix, FieldFix::Rename { .. }))
        );
    }

    #[test]
    fn learned_fixes_apply_per_endpoint_model_and_protocol_and_yield_to_the_owner() {
        let facts = FieldFacts::default();
        let endpoint = "https://judge.example.test/v1/";
        facts.learn(endpoint, "m-learn", CHAT, FieldFix::Drop("temperature"));
        facts.learn(
            endpoint,
            "m-learn",
            CHAT,
            FieldFix::Rename {
                from: "max_tokens",
                to: "max_completion_tokens",
            },
        );
        let mut body = chat_body();
        let applied = facts.apply(
            "https://judge.example.test/v1",
            "m-learn",
            CHAT,
            &mut body,
            |_| true,
        );
        assert_eq!(applied.len(), 2);
        assert!(body.get("temperature").is_none());
        assert_eq!(body["max_completion_tokens"], 1024);

        // Another model, endpoint or protocol learns nothing from it.
        for (endpoint, model, transport) in [
            ("https://judge.example.test/v1", "m-other", CHAT),
            ("https://other.example.test/v1", "m-learn", CHAT),
            ("https://judge.example.test/v1", "m-learn", RESPONSES),
        ] {
            let mut body = chat_body();
            assert!(
                facts
                    .apply(endpoint, model, transport, &mut body, |_| true)
                    .is_empty()
            );
            assert_eq!(body, chat_body());
        }

        // review #22981 point 2: the host goes back to `max_tokens`. The
        // accepted reversal replaces the pair's learned direction, so a
        // fresh body keeps `max_tokens`.
        facts.learn(
            endpoint,
            "m-learn",
            CHAT,
            FieldFix::Rename {
                from: "max_completion_tokens",
                to: "max_tokens",
            },
        );
        let mut fresh = chat_body();
        facts.apply(endpoint, "m-learn", CHAT, &mut fresh, |_| true);
        assert_eq!(fresh["max_tokens"], 1024);
        assert!(fresh.get("max_completion_tokens").is_none());
        assert!(!facts.knows(
            endpoint,
            "m-learn",
            CHAT,
            FieldFix::Rename {
                from: "max_tokens",
                to: "max_completion_tokens"
            }
        ));
        facts.learn(
            endpoint,
            "m-learn",
            CHAT,
            FieldFix::Rename {
                from: "max_tokens",
                to: "max_completion_tokens",
            },
        );

        // The owner declared the field supported: the learned drop yields.
        let mut body = chat_body();
        facts.apply(endpoint, "m-learn", CHAT, &mut body, |fix| {
            fix.field() != "temperature"
        });
        assert_eq!(body["temperature"], 0.1);
    }
}
