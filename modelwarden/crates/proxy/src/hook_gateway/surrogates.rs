//! Lone UTF-16 surrogate escapes in hook bodies.
//!
//! A plugin that clips text by UTF-16 length can cut an emoji in half, and
//! `JSON.stringify` then writes the lone half as an escape such as `\ud83d`.
//! serde_json rejects that string, so the whole check failed with HTTP 400 and
//! the plugin blocked the call, for as long as the clipped message stayed in
//! its context. Each lone surrogate escape becomes `\ufffd`, the replacement
//! character JavaScript itself writes when it encodes such a string as UTF-8.
//! Valid pairs and every other byte are kept as they are.

use axum::body::Bytes;

const REPLACEMENT: &[u8; 6] = b"\\ufffd";

/// `body` with every lone surrogate escape replaced by `\ufffd`; the same
/// buffer when it has none.
pub(super) fn replace_lone_surrogate_escapes(body: Bytes) -> Bytes {
    let lone = lone_surrogate_escapes(&body);
    if lone.is_empty() {
        return body;
    }
    let mut repaired = body.to_vec();
    for index in lone {
        repaired[index..index + REPLACEMENT.len()].copy_from_slice(REPLACEMENT);
    }
    Bytes::from(repaired)
}

/// The byte offsets of the `\uXXXX` escapes that encode a lone surrogate.
fn lone_surrogate_escapes(body: &[u8]) -> Vec<usize> {
    let mut lone = Vec::new();
    let mut index = 0;
    while index < body.len() {
        if body[index] != b'\\' {
            index += 1;
            continue;
        }
        match unicode_escape(body, index) {
            Some(0xD800..=0xDBFF)
                if matches!(unicode_escape(body, index + 6), Some(0xDC00..=0xDFFF)) =>
            {
                index += 12;
            }
            Some(0xD800..=0xDFFF) => {
                lone.push(index);
                index += 6;
            }
            Some(_) => index += 6,
            // `\\`, `\"`, `\n` and the like: the escaped byte never starts an escape.
            None => index += 2,
        }
    }
    lone
}

/// The UTF-16 unit of the `\uXXXX` escape at `index`, if one starts there.
fn unicode_escape(body: &[u8], index: usize) -> Option<u16> {
    let escape = body.get(index..index + 6)?;
    if escape[0] != b'\\' || escape[1] != b'u' || !escape[2..].iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    u16::from_str_radix(std::str::from_utf8(&escape[2..]).ok()?, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repaired(body: &str) -> String {
        String::from_utf8(replace_lone_surrogate_escapes(Bytes::from(body.to_owned())).to_vec())
            .unwrap()
    }

    fn parses(body: &str) -> Option<String> {
        serde_json::from_str::<String>(body).ok()
    }

    #[test]
    fn a_lone_high_or_low_surrogate_becomes_the_replacement_character() {
        for (body, expected) in [
            (r#""x\ud83d…""#, "x\u{FFFD}…"),
            (r#""\uD83D""#, "\u{FFFD}"),
            (r#""a\ude00b""#, "a\u{FFFD}b"),
            (r#""\ud83d\u0041""#, "\u{FFFD}A"),
            (r#""\ud83d\ud83d\ude00""#, "\u{FFFD}\u{1F600}"),
            (r#""\ude00\ud83d""#, "\u{FFFD}\u{FFFD}"),
            (r#""\ud83d""#, "\u{FFFD}"),
        ] {
            assert_eq!(parses(body), None, "serde_json rejects {body} as sent");
            assert_eq!(parses(&repaired(body)).as_deref(), Some(expected), "{body}");
        }
    }

    #[test]
    fn valid_pairs_and_other_escapes_are_kept_byte_for_byte() {
        for body in [
            r#""\ud83d\ude00""#,
            r#""\uD83D\uDE00 and \u00e9""#,
            r#""a backslash then text: \\ud83d""#,
            r#""\\\ud83d\ude00\"\n""#,
            r#"{"tool_input":{"command":"echo 😀"}}"#,
            r#""\u+fff""#,
            r#""ends in \ud8"#,
            "",
        ] {
            let body_bytes = Bytes::from(body.to_owned());
            let out = replace_lone_surrogate_escapes(body_bytes.clone());
            assert_eq!(out, body_bytes, "{body}");
            assert_eq!(out.as_ptr(), body_bytes.as_ptr(), "no copy for {body}");
        }
    }

    #[test]
    fn an_escaped_backslash_before_a_lone_surrogate_does_not_hide_it() {
        // `\\` is a literal backslash; the `\ud83d` after it is a real escape.
        let body = r#""\\\ud83d""#;
        assert_eq!(parses(body), None);
        assert_eq!(parses(&repaired(body)).as_deref(), Some("\\\u{FFFD}"));
    }
}
