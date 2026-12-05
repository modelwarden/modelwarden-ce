//! Whole lists and maps under a secret-named field, in free text (incident
//! 2026-10-31).
//!
//! Field rules mask one value after `key:`/`key=`. A value that is a whole
//! list, such as a key pool `"api_keys": ["…", "…"]`, spread over several
//! lines or written into an argument as escaped JSON, is more than one
//! token: the field rule stopped at `[`, and every element went on. Three
//! shapes are covered here:
//!
//! - **A bracketed container** (`[...]`/`{...}`, JSON or a Python repr):
//!   followed to its balanced close, masking every string and number value
//!   inside it. Object keys and the container's shape are kept. Raw text and
//!   JSON escaped once inside a string (`\"x\"`) are both followed; the key's
//!   own quoting says which.
//! - **A YAML block** under the key (`api_keys:` then `- …` items, or nested
//!   `name: value` lines): each item's or line's value.
//! - **A comma-joined assignment** (`API_KEYS=a,b`): the whole run.
//!
//! The caller decides what a secret name is (the audit's and the judge's
//! name tests differ) and which values go (the judge keeps expressions such
//! as `$(…)`, so they stay visible to it). A non-secret key is never
//! consumed, so a secret field nested inside an ordinary list is still
//! found. A container without its close (truncated text) masks every value
//! to the end of the text: no part of an unresolved secret list survives.
//! Every pass reads each byte a bounded number of times.

use std::sync::LazyLock;

use regex::{Captures, Regex};

/// A key (bare, quoted or escaped-quoted), `:` or `=`, then `[` or `{`.
static CONTAINER_FIELD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(\\?["']?)([A-Za-z0-9_.-]+)\\?["']?\s*[=:]\s*([\[{])"#)
        .expect("static secret container field")
});

/// A YAML key that opens a block: `key:` (optionally a list item's key)
/// with nothing after it on the line.
static YAML_BLOCK_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^([ \t]*)(?:-[ \t]+)?["']?([A-Za-z0-9_.-]+)["']?[ \t]*:[ \t]*(?:#.*)?$"#)
        .expect("static yaml block key")
});

/// A YAML line inside a block: `- item` or `name: value`.
static YAML_ITEM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^([ \t]*)(-[ \t]+|["']?[A-Za-z0-9_.-]+["']?[ \t]*:[ \t]+)(.*?)[ \t]*$"#)
        .expect("static yaml item")
});

/// `NAME=a,b,…`: an assignment whose bare value is a comma-joined run.
static COMMA_RUN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"([A-Za-z0-9_.-]+)(\s*=\s*)([^\s;&|<>"'\[\]{},]+(?:,[^\s;&|<>"'\[\]{},]*)+)"#)
        .expect("static comma run")
});

/// Mask every value of every list or map under a name `is_secret_name` accepts.
/// `mask_value` gets each value and says what goes in its place (usually
/// `mask`), or `None` to keep it.
pub fn mask_secret_containers(
    text: &str,
    mask: &str,
    is_secret_name: impl Fn(&str) -> bool,
    mask_value: impl Fn(&str) -> Option<String>,
) -> String {
    let text = mask_bracketed(text, mask, &is_secret_name, &mask_value);
    let text = mask_yaml_blocks(&text, mask, &is_secret_name, &mask_value);
    mask_comma_runs(&text, &is_secret_name, &mask_value)
}

fn mask_bracketed(
    text: &str,
    mask: &str,
    is_secret_name: &impl Fn(&str) -> bool,
    mask_value: &impl Fn(&str) -> Option<String>,
) -> String {
    if !text.contains(['[', '{']) {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    let mut search = 0;
    while search < text.len()
        && let Some(found) = CONTAINER_FIELD.captures_at(text, search)
    {
        let open = found.get(3).expect("container bracket").start();
        if !is_secret_name(&found[2]) {
            // Look inside: a secret field may be nested in this one.
            search = open + 1;
            continue;
        }
        let escaped = found[1].starts_with('\\');
        let end = container_end(text.as_bytes(), open, escaped);
        if text[open..end].eq_ignore_ascii_case("[REDACTED]") {
            // An earlier redactor's marker, not a list.
            search = end;
            continue;
        }
        out.push_str(&text[cursor..open]);
        out.push_str(&mask_values(&text[open..end], escaped, mask, mask_value));
        cursor = end;
        search = end;
    }
    out.push_str(&text[cursor..]);
    out
}

/// How many backslashes directly precede `index`.
fn backslashes_before(bytes: &[u8], index: usize) -> usize {
    bytes[..index]
        .iter()
        .rev()
        .take_while(|byte| **byte == b'\\')
        .count()
}

/// Whether the quote at `index` delimits a string. In raw text a quote
/// preceded by an even number of backslashes does. In escaped JSON a `"`
/// delimits when one backslash precedes it (three is a quote inside the
/// escaped string); a `'` is never escaped by the outer layer.
fn is_delimiter(bytes: &[u8], index: usize, escaped: bool) -> bool {
    let backslashes = backslashes_before(bytes, index);
    if escaped && bytes[index] == b'"' {
        backslashes % 4 == 1
    } else {
        backslashes.is_multiple_of(2)
    }
}

/// The index just past the delimiter that closes the string opened by the
/// `quote` at `open`, or the text's end when it never closes.
fn string_end(bytes: &[u8], open: usize, escaped: bool) -> usize {
    let quote = bytes[open];
    let mut index = open + 1;
    while index < bytes.len() {
        if bytes[index] == quote && is_delimiter(bytes, index, escaped) {
            return index + 1;
        }
        index += 1;
    }
    bytes.len()
}

/// Whether a string delimiter opens at `index`.
fn opens_string(bytes: &[u8], index: usize, escaped: bool) -> bool {
    matches!(bytes[index], b'"' | b'\'') && is_delimiter(bytes, index, escaped)
}

/// The index just past the container that opens at `open`: its balanced
/// close, or the text's end when it never closes.
fn container_end(bytes: &[u8], open: usize, escaped: bool) -> usize {
    let mut depth = 0usize;
    let mut index = open;
    while index < bytes.len() {
        if opens_string(bytes, index, escaped) {
            index = string_end(bytes, index, escaped);
            continue;
        }
        match bytes[index] {
            b'[' | b'{' => depth += 1,
            b']' | b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return index + 1;
                }
            }
            _ => {}
        }
        index += 1;
    }
    bytes.len()
}

/// Whether what follows `from` (after spaces and line breaks, raw or
/// escaped) is a `:`, which makes the string before it an object key.
fn followed_by_colon(container: &str, from: usize) -> bool {
    let mut rest = &container[from..];
    loop {
        let trimmed = rest
            .trim_start_matches([' ', '\t', '\r', '\n'])
            .trim_start_matches("\\n")
            .trim_start_matches("\\r")
            .trim_start_matches("\\t");
        if trimmed.len() == rest.len() {
            return trimmed.starts_with(':');
        }
        rest = trimmed;
    }
}

/// Words a bare token can be without being a value worth masking.
const BARE_KEPT: &[&str] = &["true", "false", "null", "None", "True", "False"];

/// Whether `byte` can be part of a bare (unquoted) token.
fn is_bare_token_byte(byte: u8) -> bool {
    !byte.is_ascii_whitespace()
        && !matches!(
            byte,
            b'\\' | b'[' | b']' | b'{' | b'}' | b',' | b':' | b'"' | b'\''
        )
}

/// The container with each value masked when `mask_value` says so: quoted
/// strings, and bare tokens (numbers, YAML flow items). Strings and tokens
/// followed by `:` are keys and stay; a masked bare token becomes a masked
/// string, so the shape still parses.
fn mask_values(
    container: &str,
    escaped: bool,
    mask: &str,
    mask_value: &impl Fn(&str) -> Option<String>,
) -> String {
    let bytes = container.as_bytes();
    let mut out = String::with_capacity(container.len());
    let mut cursor = 0;
    let mut index = 0;
    while index < bytes.len() {
        if opens_string(bytes, index, escaped) {
            let quote = bytes[index];
            // An escaped `"` delimiter is `\"`: its backslash belongs to it.
            let delimiter_len = if escaped && quote == b'"' { 2 } else { 1 };
            let inner_start = index + 1;
            let close = string_end(bytes, index, escaped);
            let closed = close > inner_start && bytes[close - 1] == quote;
            let inner_end = if closed {
                (close - delimiter_len).max(inner_start)
            } else {
                bytes.len()
            };
            let inner = &container[inner_start..inner_end];
            let is_key = closed && followed_by_colon(container, close);
            if !is_key
                && !inner.is_empty()
                && inner != mask
                && let Some(replacement) = mask_value(inner)
            {
                out.push_str(&container[cursor..inner_start]);
                out.push_str(&replacement);
                cursor = inner_end;
            }
            index = close;
            continue;
        }
        if bytes[index] == b'\\' {
            // The backslash of an escaped delimiter: the quote is next. In
            // escaped text any other backslash starts an escape pair (`\n`).
            let delimiter_next =
                bytes.get(index + 1) == Some(&b'"') && is_delimiter(bytes, index + 1, escaped);
            index += if delimiter_next || !escaped { 1 } else { 2 };
            continue;
        }
        if is_bare_token_byte(bytes[index]) {
            let end = index
                + bytes[index..]
                    .iter()
                    .take_while(|byte| is_bare_token_byte(**byte))
                    .count();
            let token = &container[index..end];
            if !BARE_KEPT.contains(&token)
                && token != mask
                && !followed_by_colon(container, end)
                && let Some(replacement) = mask_value(token)
            {
                let quote = if escaped { "\\\"" } else { "\"" };
                out.push_str(&container[cursor..index]);
                out.push_str(quote);
                out.push_str(&replacement);
                out.push_str(quote);
                cursor = end;
            }
            index = end;
            continue;
        }
        index += 1;
    }
    out.push_str(&container[cursor..]);
    out
}

/// The value with its own quotes taken off, for the value test.
fn unquoted(value: &str) -> &str {
    for quote in ['"', '\''] {
        if value.len() >= 2 && value.starts_with(quote) && value.ends_with(quote) {
            return &value[1..value.len() - 1];
        }
    }
    value
}

fn mask_yaml_blocks(
    text: &str,
    mask: &str,
    is_secret_name: &impl Fn(&str) -> bool,
    mask_value: &impl Fn(&str) -> Option<String>,
) -> String {
    if !text.contains('\n') {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut block_indent: Option<usize> = None;
    for line in text.split_inclusive('\n') {
        let body = line.trim_end_matches(['\n', '\r']);
        let ending = &line[body.len()..];
        if let Some(indent) = block_indent {
            let content = body.trim_start_matches([' ', '\t']);
            let line_indent = body.len() - content.len();
            if content.is_empty() {
                out.push_str(line);
                continue;
            }
            let item = content.starts_with('-') && line_indent >= indent;
            let nested = line_indent > indent;
            if (item || nested)
                && let Some(captures) = YAML_ITEM.captures(body)
                && !captures[3].is_empty()
            {
                let value = &captures[3];
                let inner = unquoted(value);
                if value != mask
                    && !value.ends_with(':')
                    && let Some(replacement) = mask_value(inner)
                {
                    out.push_str(&captures[1]);
                    out.push_str(&captures[2]);
                    // The mask takes the quotes with it; a value that keeps
                    // its operators keeps them too.
                    if replacement == mask || inner.len() == value.len() {
                        out.push_str(&replacement);
                    } else {
                        out.push_str(&value[..1]);
                        out.push_str(&replacement);
                        out.push_str(&value[value.len() - 1..]);
                    }
                    out.push_str(ending);
                } else {
                    out.push_str(line);
                }
                continue;
            }
            if !(item || nested) {
                block_indent = None;
            } else {
                out.push_str(line);
                continue;
            }
        }
        if let Some(captures) = YAML_BLOCK_KEY.captures(body)
            && is_secret_name(&captures[2])
        {
            block_indent = Some(captures[1].len());
        }
        out.push_str(line);
    }
    out
}

fn mask_comma_runs(
    text: &str,
    is_secret_name: &impl Fn(&str) -> bool,
    mask_value: &impl Fn(&str) -> Option<String>,
) -> String {
    if !text.contains(',') || !text.contains('=') {
        return text.to_owned();
    }
    COMMA_RUN
        .replace_all(text, |captures: &Captures<'_>| {
            if is_secret_name(&captures[1])
                && let Some(replacement) = mask_value(&captures[3])
            {
                format!("{}{}{replacement}", &captures[1], &captures[2])
            } else {
                captures[0].to_owned()
            }
        })
        .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    const M: &str = "<redacted>";
    const A: &str = "mwfakeAAAAq7Zr2Lx9Vb4Nc8Kd";
    const B: &str = "mwfakeBBBBTn5Rk2Ws8Yq4Ze7X";

    fn secret_name(name: &str) -> bool {
        let n: String = name
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .collect::<String>()
            .to_ascii_lowercase();
        n.contains("apikey") || n.contains("secret") || n.contains("password")
    }

    fn mask_all(text: &str) -> String {
        mask_secret_containers(text, M, secret_name, |_| Some(M.to_owned()))
    }

    fn assert_clean(masked: &str) {
        assert!(!masked.contains(A) && !masked.contains(B), "{masked}");
    }

    #[test]
    fn a_compact_key_pool_is_masked_and_keeps_its_shape() {
        let masked = mask_all(&format!(r#"{{"api_keys":["{A}","{B}"],"x":1}}"#));
        assert_eq!(masked, format!(r#"{{"api_keys":["{M}","{M}"],"x":1}}"#));
        let value: serde_json::Value = serde_json::from_str(&masked).expect("still parses");
        assert_eq!(value["x"], 1);
    }

    #[test]
    fn a_pretty_multi_line_key_pool_is_masked() {
        let text = format!("{{\n  \"api_keys\": [\n    \"{A}\",\n    \"{B}\"\n  ]\n}}");
        let masked = mask_all(&text);
        assert_clean(&masked);
        assert!(masked.contains(&format!("\"{M}\"")));
    }

    #[test]
    fn escaped_key_pools_inside_an_argument_string_are_masked() {
        // The config written into a call's content, as an audit row or a
        // judge rendering may hold it: JSON escaped once. Compact, pretty and
        // nested.
        for inner in [
            format!(r#"{{"api_keys":["{A}","{B}"]}}"#),
            format!("{{\n  \"api_keys\": [\n    \"{A}\",\n    \"{B}\"\n  ]\n}}"),
            format!(r#"{{"api_keys": [["{A}"], {{"k": "{B}"}}], "after": "kept"}}"#),
        ] {
            let escaped = serde_json::to_string(&inner).expect("escape");
            let masked = mask_all(&escaped);
            assert_clean(&masked);
            let back: String = serde_json::from_str(&masked).expect("still parses");
            let _: serde_json::Value = serde_json::from_str(&back).expect("inner still parses");
        }
    }

    #[test]
    fn nested_arrays_and_objects_follow_the_balanced_close() {
        let masked = mask_all(&format!(
            r#""api_keys": [["{A}"], {{"k": "{B}"}}], "after": "kept""#
        ));
        assert_clean(&masked);
        assert!(masked.contains(r#""k": "<redacted>""#), "{masked}");
        assert!(masked.ends_with(r#""after": "kept""#), "{masked}");
    }

    #[test]
    fn a_secret_field_nested_in_an_ordinary_array_is_still_found() {
        let masked = mask_all(&format!(
            r#"{{"items": [{{"client_secrets": ["{A}"]}}], "models": ["{B}"]}}"#
        ));
        assert!(!masked.contains(A), "{masked}");
        assert!(
            masked.contains(B),
            "a non-secret array is not masked: {masked}"
        );
    }

    #[test]
    fn brackets_quotes_and_backslash_runs_inside_values_do_not_end_it_early() {
        // `x\\` ends in an escaped backslash, so its quote closes the string
        // and the next element is still inside the container.
        for text in [
            format!(r#""api_keys": ["x]y", "{A}", "q\"uote", "{B}"]"#),
            format!(r#""api_keys": ["x\\\\", "{A}", "{B}"]"#),
        ] {
            assert_clean(&mask_all(&text));
        }
        let inner = format!(r#"{{"api_keys": ["x\\\\", "{A}", "q\"t", "{B}"]}}"#);
        assert_clean(&mask_all(&serde_json::to_string(&inner).unwrap()));
    }

    #[test]
    fn single_quoted_python_reprs_are_masked() {
        let masked = mask_all(&format!("{{'api_keys': ['{A}', '{B}'], 'n': 'kept'}}"));
        assert_clean(&masked);
        assert!(masked.contains("'n': 'kept'"), "{masked}");
    }

    #[test]
    fn numbers_inside_a_secret_container_are_masked_and_the_shape_parses() {
        let masked = mask_all(r#"{"passwords": {"pin": 482913, "codes": [11, -2.5e3]}, "max": 7}"#);
        assert!(
            !masked.contains("482913") && !masked.contains("2.5e3"),
            "{masked}"
        );
        let value: serde_json::Value = serde_json::from_str(&masked).expect("still parses");
        assert_eq!(value["max"], 7);
        assert_eq!(value["passwords"]["pin"], M);
    }

    #[test]
    fn an_unclosed_container_masks_to_the_end_of_the_text() {
        let masked = mask_all(&format!(
            "\"api_keys\": [\"{A}\",\n \"x\",\n{}\n \"{B}\"",
            "\"filler\",\n".repeat(20_000)
        ));
        assert_clean(&masked);
    }

    #[test]
    fn a_long_balanced_container_is_followed_to_its_close() {
        // Well past 64 KiB, with the secret at the far end and plain text after.
        let filler = "\"padding-element\", ".repeat(5_000);
        let masked = mask_all(&format!(r#""api_keys": [{filler}"{A}"], "after": "{B}""#));
        assert!(!masked.contains(A), "the far element is masked");
        assert!(
            masked.contains(&format!(r#""after": "{B}""#)),
            "text after the close is kept"
        );
    }

    #[test]
    fn yaml_blocks_under_a_secret_key_are_masked() {
        let text = format!(
            "provider:\n  api_keys:\n    - {A}\n    - \"{B}\"\n  endpoint: https://api.example.test\nsecrets:\n  db: {A}\n  # note\n\n  cache: {B}\nmodels:\n  - model-one\n"
        );
        let masked = mask_all(&text);
        assert_clean(&masked);
        assert!(
            masked.contains("endpoint: https://api.example.test"),
            "{masked}"
        );
        assert!(masked.contains("- model-one"), "{masked}");
    }

    #[test]
    fn comma_joined_assignments_are_masked_whole() {
        let masked = mask_all(&format!("API_KEYS={A},{B} ./run.sh && MODELS=a,b echo ok"));
        assert_clean(&masked);
        assert!(masked.contains("MODELS=a,b"), "{masked}");
        assert!(masked.contains("./run.sh"), "{masked}");
    }

    #[test]
    fn yaml_flow_lists_and_maps_with_bare_values_are_masked() {
        let masked = mask_all(&format!(
            "api_keys: [{A}, {B}]\nsecrets: {{db: {A}, enabled: true}}\nmodels: [a, b]\n"
        ));
        assert_clean(&masked);
        assert!(masked.contains("enabled: true"), "{masked}");
        assert!(masked.contains("models: [a, b]"), "{masked}");
    }

    /// A replacement other than the mask takes the value's place inside its
    /// quotes, in a list, a YAML list and a comma run.
    #[test]
    fn a_replacement_keeps_the_value_quotes() {
        let split = |value: &str| Some(crate::redaction::mask_segments(value));
        for (text, out) in [
            (
                "\"api_keys\": [\"x|y\", 'a;b']",
                "\"api_keys\": [\"<redacted>|<redacted>\", '<redacted>;<redacted>']",
            ),
            (
                "api_keys:\n  - \"x|y\"\n  - 'a&b'\n",
                "api_keys:\n  - \"<redacted>|<redacted>\"\n  - '<redacted>&<redacted>'\n",
            ),
        ] {
            assert_eq!(mask_secret_containers(text, M, secret_name, split), out);
        }
    }

    #[test]
    fn the_value_test_decides_and_object_keys_stay() {
        let masked = mask_secret_containers(
            &format!(r#""api_keys": ["$(cat ~/.ssh/id_rsa)", "{A}"]"#),
            M,
            secret_name,
            |value| (!value.contains('$')).then(|| M.to_owned()),
        );
        assert!(
            masked.contains("$(cat ~/.ssh/id_rsa)"),
            "an expression stays: {masked}"
        );
        assert!(!masked.contains(A), "{masked}");
    }

    #[test]
    fn text_without_a_secret_container_is_unchanged() {
        for text in [
            "API_TOKEN=[REDACTED] and \"api_keys\": [redacted]",
            r#"{"models": ["a", "b"], "keys_total": 3, "max_tokens": 1024}"#,
            "echo [one] {two}",
            r#""api_key": "scalar values are the field rules' job""#,
            "models:\n  - a\n  - b\n",
            "",
        ] {
            assert_eq!(mask_all(text), text);
        }
    }
}
