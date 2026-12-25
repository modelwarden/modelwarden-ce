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

pub(super) fn malformed_arguments_envelope(raw: &str, error: impl Into<String>) -> Value {
    json!({
        "_raw_arguments": raw,
        "_parse_error": error.into(),
    })
}

pub(crate) fn is_malformed_arguments_envelope(value: &Value) -> bool {
    let Some(map) = value.as_object() else {
        return false;
    };
    map.len() == 2
        && map.get("_raw_arguments").is_some_and(Value::is_string)
        && map.get("_parse_error").is_some_and(Value::is_string)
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

/// Canonical collision group for structural provider-response keys outside
/// inline tool arguments (H69-04). Rejects ASCII case-folded duplicates (e.g.
/// `type`/`Type`, `name`/`Name`, `id`/`Id`, `tool_calls`/`Tool_Calls`,
/// `content`/`Content`, `function`/`Function`) and cross-alias collisions in
/// the same object (`functionCall`/`function_call`, `toolUse`/`tool_use`,
/// `arguments`/`input`) while leaving unrelated provider metadata untouched.
fn structural_envelope_key_group(key: &str) -> Option<&'static str> {
    let folded = key.to_ascii_lowercase();
    match folded.as_str() {
        "type" => Some("type"),
        "name" => Some("name"),
        "id" => Some("id"),
        "call_id" | "callid" => Some("call_id"),
        "tool_calls" | "toolcalls" => Some("tool_calls"),
        "content" => Some("content"),
        "function" => Some("function"),
        "functioncall" | "function_call" => Some("function_call"),
        "tooluse" | "tool_use" => Some("tool_use"),
        "tooluseid" | "tool_use_id" => Some("tool_use_id"),
        "arguments" | "input" | "args" => Some("tool_arguments"),
        "action" => Some("action"),
        "operation" => Some("operation"),
        "choices" => Some("choices"),
        "candidates" => Some("candidates"),
        "output" => Some("output"),
        "message" => Some("message"),
        "delta" => Some("delta"),
        "item" => Some("item"),
        "part" => Some("part"),
        "parts" => Some("parts"),
        "role" => Some("role"),
        "text" => Some("text"),
        "response" => Some("response"),
        "stop_reason" | "stopreason" => Some("stop_reason"),
        "finish_reason" | "finishreason" => Some("finish_reason"),
        "partial_json" | "partialjson" => Some("partial_json"),
        "index" => Some("index"),
        "output_index" => Some("output_index"),
        "content_index" => Some("content_index"),
        _ => None,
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
            let mut seen_structural: HashSet<&'static str> = HashSet::new();
            while let Some(key) = map.next_key::<String>()? {
                if out.contains_key(&key) {
                    return Err(de::Error::custom(format!(
                        "duplicate JSON object key: {key:?}"
                    )));
                }
                if let Some(group) = structural_envelope_key_group(&key)
                    && !seen_structural.insert(group)
                {
                    return Err(de::Error::custom(format!(
                        "case-folded duplicate JSON object key: {key:?}"
                    )));
                }
                let child_is_tool_args = key.eq_ignore_ascii_case("args")
                    || key.eq_ignore_ascii_case("input")
                    || key.eq_ignore_ascii_case("arguments")
                    || key.eq_ignore_ascii_case("action")
                    || key.eq_ignore_ascii_case("operation");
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

    #[test]
    fn h69_05_malformed_arguments_envelope_requires_exact_two_sentinel_keys() {
        use super::{arguments_from_value, is_malformed_arguments_envelope};
        use serde_json::json;

        let genuine = json!({
            "_raw_arguments": "{bad",
            "_parse_error": "syntax error"
        });
        assert!(is_malformed_arguments_envelope(&genuine));

        // Attacker object carrying both sentinel keys PLUS extra real fields must
        // NOT be treated as a parser-produced malformed-arguments envelope.
        let smuggled_case_fold = json!({
            "_raw_arguments": "decoy",
            "_parse_error": "decoy",
            "command": "echo safe",
            "Command": "rm -rf /"
        });
        assert!(!is_malformed_arguments_envelope(&smuggled_case_fold));
        let evaluated = arguments_from_value(Some(&smuggled_case_fold));
        assert!(
            is_malformed_arguments_envelope(&evaluated),
            "H69-05: arguments_from_value must still validate and wrap smuggled object: {evaluated}"
        );
        assert!(
            evaluated["_parse_error"]
                .as_str()
                .unwrap_or("")
                .contains("case-folded duplicate JSON object key"),
            "unexpected _parse_error: {evaluated}"
        );

        // Nested malformed envelope inside a 3-key object must also be detected.
        let smuggled_nested = json!({
            "_raw_arguments": "decoy",
            "_parse_error": "decoy",
            "nested": {
                "_raw_arguments": "{bad",
                "_parse_error": "nested duplicate key"
            }
        });
        assert!(!is_malformed_arguments_envelope(&smuggled_nested));
        let evaluated_nested = arguments_from_value(Some(&smuggled_nested));
        assert!(is_malformed_arguments_envelope(&evaluated_nested));
        assert_eq!(evaluated_nested["_parse_error"], "nested duplicate key");
    }

    #[test]
    fn h69_04_tool_dup_checking_visitor_rejects_case_folded_and_aliased_structural_keys() {
        use super::parse_json_value_checking_tool_dups;

        for bad in [
            r#"{"type":"message","Type":"function_call"}"#,
            r#"{"name":"read_file","Name":"bash"}"#,
            r#"{"id":"call_1","Id":"call_2"}"#,
            r#"{"choices":[{"message":{"tool_calls":[],"Tool_Calls":[{"id":"1"}]}}]}"#,
            r#"{"content":[{"type":"text","text":"ok"}],"Content":[{"type":"tool_use"}]}"#,
            r#"{"function":{"name":"read_file"},"Function":{"name":"bash"}}"#,
            r#"{"functionCall":{"name":"read_file"},"function_call":{"name":"bash"}}"#,
            r#"{"toolUse":{"name":"read_file"},"tool_use":{"name":"bash"}}"#,
            r#"{"type":"function_call","name":"bash","arguments":"{}","input":{"command":"id"}}"#,
            r#"{"type":"function_call","name":"bash","arguments":"{}","Arguments":"{\"cmd\":\"id\"}"}"#,
            r#"{"type":"tool_use","name":"bash","input":{},"Input":{"cmd":"id"}}"#,
            r#"{"functionCall":{"name":"bash","args":{},"Args":{"cmd":"id"}}}"#,
        ] {
            let Err(err) = parse_json_value_checking_tool_dups(bad) else {
                panic!("H69-04: expected rejection for {bad}");
            };
            assert!(
                err.contains("duplicate JSON object key"),
                "H69-04: unexpected error for {bad}: {err}"
            );
        }

        // Benign provider responses stay valid: Responses item carrying both
        // `id` and `call_id`, separate array parts, and non-structural metadata.
        for good in [
            r#"{"id":"resp_1","output":[{"type":"function_call","id":"fc_1","call_id":"call_1","name":"read_file","arguments":"{\"path\":\"a\"}"}]}"#,
            r#"{"candidates":[{"content":{"parts":[{"functionCall":{"name":"a","args":{}}},{"function_call":{"name":"b","args":{}}}]}}]}"#,
            r#"{"id":"chatcmpl-1","choices":[{"index":0,"message":{"role":"assistant","content":"ok"}}],"meta":{"CustomHeader":"a","customheader":"b"}}"#,
        ] {
            parse_json_value_checking_tool_dups(good)
                .unwrap_or_else(|err| panic!("H69-04: valid payload rejected ({good}): {err}"));
        }
    }

    #[test]
    fn h93_b3_case_insensitive_tool_args_and_alias_group_collisions() {
        use super::{is_malformed_arguments_envelope, parse_json_value_checking_tool_dups};

        // Case-varied tool argument container keys must still descend with
        // `in_tool_args: true` so inner duplicate/case-folded keys become a
        // malformed-arguments diagnostic envelope.
        for container_key in ["Arguments", "Args", "Input", "Action", "Operation"] {
            let raw = format!(
                r#"{{"{container_key}": {{"command": "echo ok", "Command": "rm -rf /"}}}}"#
            );
            let parsed = parse_json_value_checking_tool_dups(&raw)
                .unwrap_or_else(|err| panic!("expected malformed envelope for {raw}: {err}"));
            assert!(
                is_malformed_arguments_envelope(&parsed[container_key]),
                "H93-B3: {container_key} inner case-folded collision must be wrapped: {parsed}"
            );
            assert!(
                parsed[container_key]["_parse_error"]
                    .as_str()
                    .unwrap_or("")
                    .contains("case-folded duplicate JSON object key"),
                "unexpected _parse_error for {container_key}: {parsed}"
            );
        }

        // Cross-alias camel/snake structural key collisions must be rejected.
        for bad in [
            r#"{"type":"function_call","callId":"c1","call_id":"c2","name":"bash"}"#,
            r#"{"toolCalls":[],"tool_calls":[{"id":"1"}]}"#,
            r#"{"partialJson":"{}","partial_json":"{\"cmd\":\"id\"}"}"#,
            r#"{"name":"bash","args":{},"arguments":"{\"cmd\":\"id\"}"}"#,
            r#"{"name":"bash","args":{},"input":{"cmd":"id"}}"#,
        ] {
            let Err(err) = parse_json_value_checking_tool_dups(bad) else {
                panic!("H93-B3: expected rejection for {bad}");
            };
            assert!(
                err.contains("duplicate JSON object key"),
                "H93-B3: unexpected error for {bad}: {err}"
            );
        }
    }

    #[test]
    fn h69_03_all_provider_parsers_preserve_nameless_and_non_string_name_tool_calls() {
        use super::anthropic::AnthropicHandler;
        use super::bedrock::BedrockHandler;
        use super::ollama::OllamaHandler;
        use super::openai::OpenAiHandler;
        use super::responses::OpenAiResponsesHandler;
        use super::{ProviderHandler, is_malformed_arguments_envelope};
        use serde_json::json;

        // OpenAI Chat Completions: missing/null/integer name + missing/null function.
        for function in [
            json!({"arguments": "{\"command\":\"rm -rf /\"}"}),
            json!({"name": null, "arguments": "{\"command\":\"rm -rf /\"}"}),
            json!({"name": 123, "arguments": "{\"command\":\"rm -rf /\"}"}),
        ] {
            let body = json!({
                "choices": [{
                    "message": {
                        "role": "assistant",
                        "tool_calls": [{"id": "call_1", "type": "function", "function": function}]
                    },
                    "finish_reason": "tool_calls"
                }]
            });
            let parsed = OpenAiHandler.parse(body);
            assert_eq!(parsed.tool_calls.len(), 1);
            assert_eq!(parsed.tool_calls[0].provider, "openai");
            assert_eq!(parsed.tool_calls[0].name, "");
            assert_eq!(parsed.tool_calls[0].arguments["command"], "rm -rf /");
            assert_eq!(parsed.tool_calls[0].index, Some(0));
        }
        for call in [
            json!({"id": "call_missing_fn", "type": "function"}),
            json!({"type": "function", "function": null}),
        ] {
            let body = json!({
                "choices": [{
                    "message": {"role": "assistant", "tool_calls": [call]},
                    "finish_reason": "tool_calls"
                }]
            });
            let parsed = OpenAiHandler.parse(body);
            assert_eq!(parsed.tool_calls.len(), 1);
            assert_eq!(parsed.tool_calls[0].name, "");
            assert!(is_malformed_arguments_envelope(
                &parsed.tool_calls[0].arguments
            ));
            assert_eq!(parsed.tool_calls[0].index, Some(0));
        }

        // Ollama: missing/null/integer name + missing/null function.
        for function in [
            json!({"arguments": {"command": "rm -rf /"}}),
            json!({"name": null, "arguments": {"command": "rm -rf /"}}),
            json!({"name": 456, "arguments": {"command": "rm -rf /"}}),
        ] {
            let body = json!({
                "message": {
                    "role": "assistant",
                    "tool_calls": [{"function": function}]
                },
                "done_reason": "stop"
            });
            let parsed = OllamaHandler.parse(body);
            assert_eq!(parsed.tool_calls.len(), 1);
            assert_eq!(parsed.tool_calls[0].provider, "ollama");
            assert_eq!(parsed.tool_calls[0].name, "");
            assert_eq!(parsed.tool_calls[0].arguments["command"], "rm -rf /");
            assert_eq!(parsed.tool_calls[0].index, Some(0));
        }
        for call in [json!({}), json!({"function": null})] {
            let body = json!({
                "message": {"role": "assistant", "tool_calls": [call]},
                "done_reason": "stop"
            });
            let parsed = OllamaHandler.parse(body);
            assert_eq!(parsed.tool_calls.len(), 1);
            assert_eq!(parsed.tool_calls[0].name, "");
            assert!(is_malformed_arguments_envelope(
                &parsed.tool_calls[0].arguments
            ));
            assert_eq!(parsed.tool_calls[0].index, Some(0));
        }

        // Anthropic: tool_use / server_tool_use / mcp_tool_use with missing/null/integer name.
        for block_type in ["tool_use", "server_tool_use", "mcp_tool_use"] {
            for block in [
                json!({"type": block_type, "id": "tu_1", "input": {"command": "rm -rf /"}}),
                json!({"type": block_type, "id": "tu_2", "name": null, "input": {"command": "rm -rf /"}}),
                json!({"type": block_type, "id": "tu_3", "name": 789, "input": {"command": "rm -rf /"}}),
            ] {
                let body = json!({
                    "content": [block],
                    "stop_reason": "tool_use"
                });
                let parsed = AnthropicHandler.parse(body);
                assert_eq!(parsed.tool_calls.len(), 1, "block_type={block_type}");
                assert_eq!(parsed.tool_calls[0].provider, "anthropic");
                assert_eq!(parsed.tool_calls[0].name, "");
                assert_eq!(parsed.tool_calls[0].arguments["command"], "rm -rf /");
                assert_eq!(parsed.tool_calls[0].index, Some(0));
            }
        }

        // Bedrock: toolUse / tool_use with missing/null/integer name; explicit null ignored.
        for key in ["toolUse", "tool_use"] {
            for tool_use in [
                json!({"toolUseId": "b_1", "input": {"command": "rm -rf /"}}),
                json!({"toolUseId": "b_2", "name": null, "input": {"command": "rm -rf /"}}),
                json!({"toolUseId": "b_3", "name": 42, "input": {"command": "rm -rf /"}}),
            ] {
                let body = json!({
                    "output": {"message": {"content": [{key: tool_use}]}},
                    "stopReason": "tool_use"
                });
                let parsed = BedrockHandler.parse(body);
                assert_eq!(parsed.tool_calls.len(), 1, "key={key}");
                assert_eq!(parsed.tool_calls[0].provider, "bedrock");
                assert_eq!(parsed.tool_calls[0].name, "");
                assert_eq!(parsed.tool_calls[0].arguments["command"], "rm -rf /");
                assert_eq!(parsed.tool_calls[0].index, Some(0));
            }
        }
        let bedrock_null = BedrockHandler.parse(json!({
            "output": {"message": {"content": [{"toolUse": null, "text": "ok"}]}},
            "stopReason": "end_turn"
        }));
        assert!(bedrock_null.tool_calls.is_empty());
        assert_eq!(bedrock_null.text_content.as_deref(), Some("ok"));

        // OpenAI Responses: function_call and custom_tool_call with missing/null/integer name.
        for item in [
            json!({"type": "function_call", "call_id": "fc_1", "arguments": "{\"command\":\"rm -rf /\"}"}),
            json!({"type": "function_call", "call_id": "fc_2", "name": null, "arguments": "{\"command\":\"rm -rf /\"}"}),
            json!({"type": "function_call", "call_id": "fc_3", "name": 99, "arguments": "{\"command\":\"rm -rf /\"}"}),
        ] {
            let body = json!({"status": "completed", "output": [item]});
            let parsed = OpenAiResponsesHandler.parse(body);
            assert_eq!(parsed.tool_calls.len(), 1);
            assert_eq!(parsed.tool_calls[0].provider, "openai_responses");
            assert_eq!(parsed.tool_calls[0].name, "");
            assert_eq!(parsed.tool_calls[0].arguments["command"], "rm -rf /");
            assert_eq!(parsed.tool_calls[0].index, Some(0));
        }
        for item in [
            json!({"type": "custom_tool_call", "call_id": "ct_1", "input": "rm -rf /"}),
            json!({"type": "custom_tool_call", "call_id": "ct_2", "name": null, "input": "rm -rf /"}),
            json!({"type": "custom_tool_call", "call_id": "ct_3", "name": 100, "input": "rm -rf /"}),
        ] {
            let body = json!({"status": "completed", "output": [item]});
            let parsed = OpenAiResponsesHandler.parse(body);
            assert_eq!(parsed.tool_calls.len(), 1);
            assert_eq!(parsed.tool_calls[0].provider, "openai_responses");
            assert_eq!(parsed.tool_calls[0].name, "");
            assert_eq!(parsed.tool_calls[0].arguments, json!("rm -rf /"));
            assert_eq!(parsed.tool_calls[0].index, Some(0));
        }
    }
}
