use std::collections::HashSet;
use std::fmt;

use mw_core::types::{ProviderFormat, ProviderResponse, ToolCall};
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value, json};

pub mod anthropic;
pub mod bedrock;
pub mod gemini;
pub mod mcp;
pub mod ollama;
pub mod openai;
pub mod responses;

pub const OPENAI_PARSER_VERSION: &str = "openai-v1";
pub const ANTHROPIC_PARSER_VERSION: &str = "anthropic-v1";
pub const GEMINI_PARSER_VERSION: &str = "gemini-v1";
pub const BEDROCK_PARSER_VERSION: &str = "bedrock-v1";
pub const OLLAMA_PARSER_VERSION: &str = "ollama-v1";
pub const MCP_PARSER_VERSION: &str = "mcp-v1";

pub trait ProviderHandler {
    fn parse(&self, body: Value) -> ProviderResponse;
}

pub(crate) fn provider_name(format: &ProviderFormat) -> &'static str {
    match format {
        ProviderFormat::OpenAI => "openai",
        ProviderFormat::OpenAIResponses => "openai_responses",
        ProviderFormat::Anthropic => "anthropic",
        ProviderFormat::Gemini => "gemini",
        ProviderFormat::Bedrock => "bedrock",
        ProviderFormat::Ollama => "ollama",
        ProviderFormat::Mcp => "mcp",
    }
}

pub(crate) fn response(
    format: ProviderFormat,
    body: Value,
    tool_calls: Vec<ToolCall>,
    text_content: Option<String>,
    stop_reason: Option<String>,
) -> ProviderResponse {
    ProviderResponse {
        format,
        body,
        tool_calls,
        text_content,
        stop_reason,
        model: String::new(),
    }
}

pub(crate) fn derived_call_id(format: &ProviderFormat, index: usize, name: &str) -> String {
    format!("{}:{index}:{name}", provider_name(format))
}

fn json_type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn malformed_arguments_envelope(raw: &str, error: impl Into<String>) -> Value {
    json!({
        "_raw_arguments": raw,
        "_parse_error": error.into(),
    })
}

pub(crate) fn is_malformed_arguments_envelope(value: &Value) -> bool {
    value.get("_raw_arguments").is_some_and(Value::is_string)
        && value.get("_parse_error").is_some_and(Value::is_string)
}

/// Recursively search `value` (including inside arrays and nested objects) for
/// a parser-produced malformed-arguments diagnostic envelope and return its
/// `_parse_error` message.
pub(crate) fn find_malformed_arguments_error(value: &Value) -> Option<&str> {
    if is_malformed_arguments_envelope(value) {
        return value.get("_parse_error").and_then(Value::as_str);
    }
    match value {
        Value::Array(items) => items.iter().find_map(find_malformed_arguments_error),
        Value::Object(map) => map.values().find_map(find_malformed_arguments_error),
        _ => None,
    }
}

/// Recursive `DeserializeSeed` for `serde_json::Value` that rejects duplicate
/// object keys and case-folded key collisions at every depth.
struct StrictJsonValueSeed;

impl<'de> DeserializeSeed<'de> for StrictJsonValueSeed {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictJsonValueVisitor)
    }
}

struct StrictJsonValueVisitor;

impl<'de> Visitor<'de> for StrictJsonValueVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any valid JSON value without duplicate object keys")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(Number::from(v)))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(Number::from(v)))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Value, E>
    where
        E: de::Error,
    {
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite JSON number"))
    }

    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut vec = Vec::new();
        while let Some(elem) = seq.next_element_seed(StrictJsonValueSeed)? {
            vec.push(elem);
        }
        Ok(Value::Array(vec))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut out = Map::new();
        let mut seen_lower = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            let value = map.next_value_seed(StrictJsonValueSeed)?;
            if out.contains_key(&key) {
                return Err(de::Error::custom(format!(
                    "duplicate JSON object key: {key:?}"
                )));
            }
            let folded = key.to_ascii_lowercase();
            if !seen_lower.insert(folded) {
                return Err(de::Error::custom(format!(
                    "case-folded duplicate JSON object key: {key:?}"
                )));
            }
            out.insert(key, value);
        }
        Ok(Value::Object(out))
    }
}

/// Parse a JSON string strictly: rejects duplicate object keys, case-folded
/// object key collisions at any depth, and trailing non-whitespace bytes.
pub(crate) fn parse_json_strict_value(raw: &str) -> Result<Value, String> {
    let mut deserializer = serde_json::Deserializer::from_str(raw);
    let value = StrictJsonValueSeed
        .deserialize(&mut deserializer)
        .map_err(|error| error.to_string())?;
    deserializer
        .end()
        .map_err(|error| format!("trailing characters after JSON value: {error}"))?;
    Ok(value)
}

/// Parse an ingress client request body rejecting duplicate JSON object keys
/// (exact or case-folded at any depth). Returns `Ok(None)` for invalid UTF-8 or
/// syntactically invalid JSON so callers preserve their existing
/// `"Missing or invalid model field"` error shape.
pub(crate) fn parse_request_json_no_dup_keys(body: &[u8]) -> Result<Option<Value>, String> {
    let Ok(raw) = std::str::from_utf8(body) else {
        return Ok(None);
    };
    if serde_json::from_str::<Value>(raw).is_err() {
        return Ok(None);
    }
    parse_json_strict_value(raw).map(Some)
}

/// Single-pass `DeserializeSeed` for full provider JSON envelopes (SSE `data:`
/// or buffered HTTP bodies) that detects duplicate or case-folded duplicate
/// keys inside inline tool argument objects (`args`, `input`, `arguments`) and
/// replaces any poisoned argument object with an inspectable `_raw_arguments`
/// / `_parse_error` envelope preserving every duplicate entry.
#[derive(Clone, Copy)]
struct ToolDupCheckingSeed {
    in_tool_args: bool,
}

impl<'de> DeserializeSeed<'de> for ToolDupCheckingSeed {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        deserializer.deserialize_any(ToolDupCheckingVisitor {
            in_tool_args: self.in_tool_args,
        })
    }
}

struct ToolDupCheckingVisitor {
    in_tool_args: bool,
}

impl<'de> Visitor<'de> for ToolDupCheckingVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any valid JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(Number::from(v)))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(Number::from(v)))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Value, E>
    where
        E: de::Error,
    {
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite JSON number"))
    }

    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut vec = Vec::new();
        while let Some(elem) = seq.next_element_seed(ToolDupCheckingSeed {
            in_tool_args: self.in_tool_args,
        })? {
            vec.push(elem);
        }
        Ok(Value::Array(vec))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        if !self.in_tool_args {
            let mut out = Map::new();
            while let Some(key) = map.next_key::<String>()? {
                if out.contains_key(&key) {
                    return Err(de::Error::custom(format!(
                        "duplicate JSON object key: {key:?}"
                    )));
                }
                let child_is_tool_args = matches!(
                    key.as_str(),
                    "args" | "input" | "arguments" | "action" | "operation"
                );
                let value = map.next_value_seed(ToolDupCheckingSeed {
                    in_tool_args: child_is_tool_args,
                })?;
                out.insert(key, value);
            }
            return Ok(Value::Object(out));
        }

        let mut entries: Vec<(String, Value)> = Vec::new();
        let mut seen_exact: HashSet<String> = HashSet::new();
        let mut seen_lower: HashSet<String> = HashSet::new();
        let mut dup_error: Option<String> = None;

        while let Some(key) = map.next_key::<String>()? {
            let value = map.next_value_seed(ToolDupCheckingSeed { in_tool_args: true })?;
            if dup_error.is_none() {
                if !seen_exact.insert(key.clone()) {
                    dup_error = Some(format!("duplicate JSON object key: {key:?}"));
                } else if !seen_lower.insert(key.to_ascii_lowercase()) {
                    dup_error = Some(format!("case-folded duplicate JSON object key: {key:?}"));
                } else if let Some(nested_err) = find_malformed_arguments_error(&value) {
                    dup_error = Some(nested_err.to_string());
                }
            }
            entries.push((key, value));
        }

        if let Some(error) = dup_error {
            let raw_pairs = format_raw_object_entries(&entries);
            return Ok(malformed_arguments_envelope(&raw_pairs, error));
        }

        let mut out = Map::with_capacity(entries.len());
        for (key, value) in entries {
            out.insert(key, value);
        }
        Ok(Value::Object(out))
    }
}

fn format_raw_object_entries(entries: &[(String, Value)]) -> String {
    let mut out = String::from("{");
    for (idx, (key, value)) in entries.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let encoded_key = serde_json::to_string(key).unwrap_or_else(|_| format!("{key:?}"));
        out.push_str(&encoded_key);
        out.push(':');
        out.push_str(&value.to_string());
    }
    out.push('}');
    out
}

/// Parse a provider JSON payload (SSE frame `data:` or buffered response body)
/// while detecting duplicate/case-folded keys inside inline tool argument
/// objects (`args`, `input`, `arguments`) and rejecting trailing bytes.
pub(crate) fn parse_json_value_checking_tool_dups(raw: &str) -> Result<Value, String> {
    let mut deserializer = serde_json::Deserializer::from_str(raw);
    let value = ToolDupCheckingSeed {
        in_tool_args: false,
    }
    .deserialize(&mut deserializer)
    .map_err(|error| error.to_string())?;
    deserializer
        .end()
        .map_err(|error| format!("trailing characters after JSON value: {error}"))?;
    Ok(value)
}

/// Recursively verify an already-parsed JSON `Value` contains no case-folded
/// object key collisions (used when inline JSON was parsed outside
/// [`parse_json_value_checking_tool_dups`]).
fn check_case_folded_key_collisions(value: &Value) -> Result<(), String> {
    match value {
        Value::Object(map) => {
            let mut seen_lower = HashSet::with_capacity(map.len());
            for (key, child) in map {
                if !seen_lower.insert(key.to_ascii_lowercase()) {
                    return Err(format!("case-folded duplicate JSON object key: {key:?}"));
                }
                check_case_folded_key_collisions(child)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                check_case_folded_key_collisions(item)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

pub(crate) fn parse_json_arguments(raw: &str) -> Value {
    if raw.trim().is_empty() {
        return json!({});
    }
    match parse_json_strict_value(raw) {
        Ok(Value::Object(map)) => Value::Object(map),
        Ok(other) => malformed_arguments_envelope(
            raw,
            format!(
                "tool arguments must be a JSON object, got {}",
                json_type_name(&other)
            ),
        ),
        Err(error) => malformed_arguments_envelope(raw, error),
    }
}

pub(crate) fn string_field(value: &Value, key: &str) -> Option<String> {
    value.get(key)?.as_str().map(String::from)
}

pub(crate) fn first_present_string(value: &Value, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| string_field(value, key))
}

pub(crate) fn join_texts(texts: Vec<String>) -> Option<String> {
    let joined = texts
        .into_iter()
        .filter(|text| !text.is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    (!joined.is_empty()).then_some(joined)
}

pub(crate) fn arguments_from_value(value: Option<&Value>) -> Value {
    match value {
        Some(Value::String(raw)) => parse_json_arguments(raw),
        Some(Value::Object(map)) => {
            let obj = Value::Object(map.clone());
            if is_malformed_arguments_envelope(&obj) {
                return obj;
            }
            if let Some(nested_err) = find_malformed_arguments_error(&obj) {
                return malformed_arguments_envelope(&obj.to_string(), nested_err);
            }
            if let Err(error) = check_case_folded_key_collisions(&obj) {
                return malformed_arguments_envelope(&obj.to_string(), error);
            }
            obj
        }
        Some(other) => malformed_arguments_envelope(
            &other.to_string(),
            format!(
                "tool arguments must be a JSON object, got {}",
                json_type_name(other)
            ),
        ),
        None => json!({}),
    }
}

#[cfg(test)]
mod request_dup_key_tests {
    use super::parse_request_json_no_dup_keys;

    #[test]
    fn request_ingress_rejects_exact_and_case_folded_duplicate_keys() {
        let exact = br#"{"model":"a","model":"b","messages":[]}"#;
        assert!(parse_request_json_no_dup_keys(exact).is_err());

        let folded = br#"{"model":"a","Model":"b","messages":[]}"#;
        assert!(parse_request_json_no_dup_keys(folded).is_err());

        let nested = br#"{"model":"a","meta":{"x":1,"x":2}}"#;
        assert!(parse_request_json_no_dup_keys(nested).is_err());

        assert!(
            parse_request_json_no_dup_keys(b"{bad json")
                .unwrap()
                .is_none()
        );
        assert!(
            parse_request_json_no_dup_keys(&[0xFF, 0xFE])
                .unwrap()
                .is_none()
        );

        let valid = parse_request_json_no_dup_keys(br#"{"model":"gpt-5","messages":[]}"#)
            .unwrap()
            .expect("valid json");
        assert_eq!(valid["model"], "gpt-5");
    }
}
