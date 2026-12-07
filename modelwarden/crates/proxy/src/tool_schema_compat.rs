//! Recognize request-specific schema rejections for provider failover.

use serde_json::Value;

const BODY_WINDOW_BYTES: usize = 8 * 1024;

/// Match a schema error only when the caller sent tools. Inspect error fields
/// rather than echoed request data. Leave unrelated or ambiguous 400s alone.
pub(crate) fn body_rejects_request_tool_schema(body: &[u8], sent_body: &Value) -> bool {
    if body.len() > BODY_WINDOW_BYTES {
        return false;
    }
    let Ok(body) = serde_json::from_slice::<Value>(body) else {
        return false;
    };
    let Some(error) = body.get("error") else {
        return false;
    };
    let names = sent_tool_names(sent_body);
    if names.is_empty() {
        return false;
    }

    let mut evidence = SchemaError::default();
    evidence.read(error, sent_body, &names);
    evidence
        .explicit_location
        .unwrap_or(evidence.schema_signal && !evidence.unrelated_location)
}

#[derive(Default)]
struct SchemaError {
    explicit_location: Option<bool>,
    schema_signal: bool,
    unrelated_location: bool,
}

impl SchemaError {
    fn read(&mut self, error: &Value, sent: &Value, names: &[&str]) {
        // Some gateways serialize the error value itself as JSON. Only unpack
        // this form when the complete value of `error` is that string.
        let serialized;
        let error = match error.as_str() {
            Some(text) if text.trim_start().starts_with('{') => {
                let Ok(value) = serde_json::from_str::<Value>(text) else {
                    return;
                };
                serialized = value;
                serialized.get("error").unwrap_or(&serialized)
            }
            _ => error,
        };
        self.read_fields(error, sent);
        let Some(message) = error.as_str().or_else(|| error.get("message")?.as_str()) else {
            return;
        };
        // Commandcode embeds a typed backend error after this exact header.
        // An input echo can contain the same JSON, including code and param.
        let carrier = serialized_prefill_error(error, message);
        let message = carrier
            .as_ref()
            .and_then(|x| x.get("message"))
            .and_then(Value::as_str)
            .unwrap_or(message);
        if let Some(payload) = message.strip_prefix(PREFILL_HEADER) {
            if let Ok(inner) = serde_json::from_str::<Value>(payload)
                && inner.get("object").and_then(Value::as_str) == Some("error")
                && inner.get("type").and_then(Value::as_str) == Some("BadRequest")
                && inner.get("code").and_then(Value::as_u64) == Some(400)
                && let Some(diagnostic) = inner.get("message").and_then(Value::as_str)
            {
                if let Some(carrier) = &carrier {
                    self.read_fields(carrier, sent);
                }
                self.read_fields(&inner, sent);
                self.read_diagnostic(diagnostic, sent, names);
            }
        } else {
            self.read_diagnostic(message, sent, names);
        }
    }

    fn read_fields(&mut self, error: &Value, sent: &Value) {
        if let Some(param) = error.get("param").filter(|p| !p.is_null()) {
            // An explicit location (including an unrecognized type) decides
            // ahead of the code and prose. Nested wrappers must agree.
            let matches = param
                .as_str()
                .is_some_and(|p| sent_schema_path(p.trim(), sent));
            self.explicit_location = Some(self.explicit_location.unwrap_or(true) && matches);
        }
        self.schema_signal |=
            error.get("code").and_then(Value::as_str) == Some("invalid_function_parameters");
    }

    fn read_diagnostic(&mut self, message: &str, sent: &Value, names: &[&str]) {
        // A diagnostic can end in a dump of the offending request object.
        let diagnostic = message.split_once('{').map_or(message, |(text, _)| text);
        for token in diagnostic.split(path_delimiter) {
            let path = token.strip_suffix('.').unwrap_or(token);
            if sent_schema_path(path, sent) {
                self.schema_signal = true;
            } else if unrelated_path(path) {
                self.unrelated_location = true;
            }
        }
        self.schema_signal |= named_schema_rejection(diagnostic, names);
    }
}

const PREFILL_HEADER: &str = "Prefill server error (400 Bad Request):";

/// Some providers put the entire Prefill gateway rejection in the outer
/// invalid-request error's message. Only unpack this observed carrier.
/// The caller validates its backend error before trusting the carrier's fields.
fn serialized_prefill_error(outer: &Value, message: &str) -> Option<Value> {
    if outer.get("type")?.as_str()? != "invalid_request_error"
        || !message.trim_start().starts_with('{')
    {
        return None;
    }
    let mut envelope: Value = serde_json::from_str(message).ok()?;
    let fields = envelope.as_object_mut()?;
    if fields.len() != 1 {
        return None;
    }
    let error = fields.remove("error")?;
    if error.get("type")?.as_str()? == "invalid_request_error"
        && error.get("code")?.as_str()? == "bad_request"
        && error.get("message")?.as_str()?.starts_with(PREFILL_HEADER)
    {
        Some(error)
    } else {
        None
    }
}

fn named_schema_rejection(message: &str, names: &[&str]) -> bool {
    let Some(start) = message.find(['\'', '"', '`']) else {
        return false;
    };
    let (heading, quoted) = message.split_at(start);
    let quote = quoted.as_bytes()[0] as char;
    let Some((name, reason)) = quoted[1..].split_once(quote) else {
        return false;
    };
    let heading = heading.trim();
    names.contains(&name)
        && (heading.eq_ignore_ascii_case("invalid schema for function")
            || heading.eq_ignore_ascii_case("invalid schema for tool")
            || (heading.eq_ignore_ascii_case("schema of")
                && reason
                    .split(|c: char| !c.is_alphanumeric())
                    .find(|word| !word.is_empty())
                    .is_some_and(|word| word.eq_ignore_ascii_case("refused"))))
}

fn path_delimiter(c: char) -> bool {
    c.is_whitespace() || "'\"`:,;(){}<>=".contains(c)
}

fn unrelated_path(path: &str) -> bool {
    if path == "tool_call_id" || path.starts_with("response_format.") {
        return true;
    }
    [
        "messages",
        "input",
        "contents",
        "tool_calls",
        "tools",
        "functions",
    ]
    .iter()
    .any(|root| {
        path.strip_prefix(root).is_some_and(|tail| {
            let tail = tail.strip_prefix('[').or_else(|| tail.strip_prefix('.'));
            tail.is_some_and(|s| s.as_bytes().first().is_some_and(u8::is_ascii_digit))
        })
    })
}

/// Parse the whole location, rooted at the request tool list. Both dotted and
/// bracket indexes occur on the wire. Keep hyphens, dollar signs and other
/// property-name characters intact: a field name must match in full.
fn sent_schema_path(path: &str, sent: &Value) -> bool {
    if !path.starts_with("tools") && !path.starts_with("functions") {
        return false;
    }
    let mut parts = Vec::new();
    for field in path.split('.') {
        let mut subscripts = field.split('[');
        let key = subscripts.next().unwrap_or_default();
        if key.is_empty() || key.contains(']') || key.contains(path_delimiter) {
            return false;
        }
        parts.push(key);
        for subscript in subscripts {
            let Some(index) = subscript.strip_suffix(']') else {
                return false;
            };
            if index.is_empty() || !index.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            parts.push(index);
        }
    }
    let [root @ ("tools" | "functions"), index, rest @ ..] = parts.as_slice() else {
        return false;
    };
    let Some(tool) = entry(sent.get(*root), index) else {
        return false;
    };
    if *root == "functions" {
        return matches!(rest, ["parameters", ..]) && has_named_schema(tool, "parameters");
    }
    match rest {
        ["function", "parameters", ..] => tool
            .get("function")
            .is_some_and(|f| has_named_schema(f, "parameters")),
        ["parameters", ..] => has_named_schema(tool, "parameters"),
        ["input_schema", ..] | ["custom", "input_schema", ..] => {
            has_named_schema(tool, "input_schema")
        }
        [
            list @ ("functionDeclarations" | "function_declarations"),
            index,
            field @ ("parameters" | "parametersJsonSchema"),
            ..,
        ] => entry(tool.get(*list), index).is_some_and(|f| has_named_schema(f, field)),
        _ => false,
    }
}

fn entry<'a>(list: Option<&'a Value>, index: &str) -> Option<&'a Value> {
    if !index.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    list?.as_array()?.get(index.parse::<usize>().ok()?)
}

fn has_named_schema(tool: &Value, field: &str) -> bool {
    tool.get("name")
        .and_then(Value::as_str)
        .is_some_and(|n| !n.is_empty())
        && tool.get(field).is_some()
}

/// The function tool names in a body sent upstream, in the shapes of the wire
/// families the bridge sends: Chat (`tools[].function.name`), Messages and
/// Responses (`tools[].name`), legacy Chat `functions[].name`, and Gemini
/// (`tools[].functionDeclarations[].name`).
fn sent_tool_names(sent_body: &Value) -> Vec<&str> {
    let mut names = Vec::new();
    for tool in sent_body
        .get("tools")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        push_name(
            &mut names,
            tool.get("function")
                .and_then(|function| function.get("name")),
        );
        push_name(&mut names, tool.get("name"));
        for key in ["functionDeclarations", "function_declarations"] {
            for declaration in tool
                .get(key)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                push_name(&mut names, declaration.get("name"));
            }
        }
    }
    for function in sent_body
        .get("functions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        push_name(&mut names, function.get("name"));
    }
    names
}

fn push_name<'a>(names: &mut Vec<&'a str>, value: Option<&'a Value>) {
    if let Some(name) = value
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
    {
        names.push(name);
    }
}

#[cfg(test)]
mod tests;
