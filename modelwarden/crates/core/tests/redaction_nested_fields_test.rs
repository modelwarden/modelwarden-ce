//! review #19707 (review #19705), round 4: a configured key's `name=value` held
//! inside another, non-sensitive field's value (`allowed: launch_code=…`,
//! `label=launch_code=…`, `cmd="launch_code=…"`) is masked by the nested field
//! overlay, which runs last on each text path and only replaces a value that
//! is one token (no quote, white space, backslash, separator, `,}]` or shell
//! operator) with `<redacted>`. Anything it does not take stays exactly as
//! master leaves it (design `redaction-19707-r4-design.md`; review #19917).
//!
//! Each row asserts the exact output of plain text (Mask) and of a file's text
//! (Keep). The rows only use functions that exist on round 3 (`aee06019`), so
//! this file is also the public half of the fail-first there.

use mw_core::redaction::{
    redact_file_text_with_keys, redact_file_text_with_keys_base, redact_json,
    redact_text_with_keys, redact_text_with_keys_base,
};
use serde_json::json;

const SECRET: &str = "orbit-delta-7";
const PASSWORD: &str = "hunter2-quartz";

fn keys() -> Vec<String> {
    vec!["launch_code".to_string()]
}

/// Both text paths give `expected` for `input`.
#[track_caller]
fn exact(input: &str, keys: &[String], expected: &str) {
    assert_eq!(
        redact_text_with_keys(input, keys),
        expected,
        "Mask, {input:?}"
    );
    assert_eq!(
        redact_file_text_with_keys(input, keys),
        expected,
        "Keep, {input:?}"
    );
}

/// The masked text on both paths: the secret is gone, the outer field's name
/// stays.
#[track_caller]
fn masked(input: &str, outer: &str) {
    for (path, out) in [
        ("Mask", redact_text_with_keys(input, &keys())),
        ("Keep", redact_file_text_with_keys(input, &keys())),
    ] {
        assert!(
            !out.contains(SECRET),
            "{path}: {input:?} kept the secret: {out:?}"
        );
        assert!(
            !out.contains(PASSWORD),
            "{path}: {input:?} kept the password: {out:?}"
        );
        assert!(
            out.contains(outer),
            "{path}: {input:?} lost {outer:?}: {out:?}"
        );
    }
}

#[test]
fn a_configured_key_after_a_label_and_colon_is_masked() {
    exact(
        &format!("allowed: launch_code={SECRET}"),
        &keys(),
        "allowed: launch_code=<redacted>",
    );
}

#[test]
fn a_configured_key_after_a_label_and_equals_is_masked() {
    exact(
        &format!("label=launch_code={SECRET}"),
        &keys(),
        "label=launch_code=<redacted>",
    );
}

#[test]
fn a_configured_key_after_a_flag_is_masked() {
    masked(&format!("deploy --flag launch_code={SECRET}"), "--flag");
}

#[test]
fn a_configured_key_after_a_quoted_label_is_masked() {
    masked(
        &format!(r#"{{"label": launch_code={SECRET}}}"#),
        r#""label""#,
    );
}

/// A token next to either end of a quoted value is masked inside it, and the
/// value keeps both its quotes, in each of the three forms.
#[test]
fn a_configured_key_inside_a_quoted_value_is_masked_and_the_quotes_stay() {
    let keys = keys();
    exact(
        &format!(r#"allowed: "launch_code={SECRET} now""#),
        &keys,
        r#"allowed: "launch_code=<redacted> now""#,
    );
    exact(
        &format!("cmd='head launch_code={SECRET}' after"),
        &keys,
        "cmd='head launch_code=<redacted>' after",
    );
    exact(
        &format!(r#"--opt "--launch_code {SECRET} tail" x"#),
        &keys,
        r#"--opt "--launch_code <redacted> tail" x"#,
    );
    exact(
        &format!(r#"{{"o": "x 'launch_code': {SECRET}", "p": 1}}"#),
        &keys,
        r#"{"o": "x 'launch_code': <redacted>", "p": 1}"#,
    );
    // A quoted child value keeps its own quotes too.
    exact(
        &format!(r#"cmd="launch_code='{SECRET}' tail""#),
        &keys,
        r#"cmd="launch_code='<redacted>' tail""#,
    );
}

#[test]
fn a_built_in_name_after_a_label_is_masked_in_each_form() {
    for input in [
        format!("allowed: password={PASSWORD}"),
        format!("label=password={PASSWORD}"),
        format!("deploy --flag password={PASSWORD}"),
        format!(r#"{{"label": password={PASSWORD}}}"#),
    ] {
        masked(&input, "l");
    }
}

#[test]
fn nested_values_without_a_sensitive_name_are_unchanged() {
    for input in [
        "url=https://example.test/path?page=2&sort=asc",
        "data=YWJjZGVm==",
        "label: a=b",
        "deploy --flag x=y",
        r#"{"label": mode=fast}"#,
        "a=b=c=d=e",
        r#"cmd="a=1 b='c d' e""#,
    ] {
        exact(input, &keys(), input);
    }
}

/// review #19887 (round 3's block), in review #19895's shape: a quoted-name
/// field inside a kept quoted assignment or long-argument value, whose bare
/// value would run into that value's closing quote. The value is no token, so
/// the overlay leaves the text as master does, closing quote included.
#[test]
fn a_child_value_running_into_a_foreign_closing_quote_is_left_as_master_leaves_it() {
    let keys = keys();
    for input in [
        r#"cmd="'k':x'launch_code':ab" tail"#,
        r#"--opt "'k':x'launch_code':ab" tail"#,
        r#"cmd='"k":x"launch_code":ab' tail"#,
    ] {
        exact(input, &keys, input);
    }
    // Its twin with a token value inside the quotes is masked, and the
    // closing quote stays.
    exact(
        r#"cmd="'k': x 'launch_code': ab y" tail"#,
        &keys,
        r#"cmd="'k': x 'launch_code': <redacted> y" tail"#,
    );
}

/// A value that is not one token is left as master leaves it: nothing shorter
/// is masked, and no quote, backslash or operator is touched.
#[test]
fn a_value_that_is_not_one_token_is_left_as_master_leaves_it() {
    let keys = keys();
    for input in [
        r#"cmd="x launch_code='a b' y""#,
        r#"cmd="x launch_code=ab\" y" z"#,
        r#"cmd="launch_code='a|b' x""#,
        r#"cmd="x launch_code='' y""#,
    ] {
        exact(input, &keys, input);
    }
}

/// Nothing shorter than a word is masked: a bare value whose run stops at a
/// quote or a shell operator inside its word (`don't`, `a|b`, `ab'`, `ab;x`)
/// is left as master leaves it (table items 7 and 8).
#[test]
fn a_value_whose_word_goes_on_is_left_as_master_leaves_it() {
    for input in [
        r#"cmd="launch_code=don't x""#,
        r#"cmd="launch_code=a|b x""#,
        r#"cmd="x launch_code=ab' y""#,
        r#"cmd="launch_code=ab;x""#,
    ] {
        exact(input, &keys(), input);
    }
}

/// Round 5 (review #19926 finding 3): the same whole-word rule after a quoted
/// value's closing quote. A quoted piece followed by more of its word
/// (`'ab'cd`, `'ab';`, `'ab')`) is left as master leaves it; its twins, ended
/// by White_Space or by the owner's own closing quote, are masked.
#[test]
fn a_quoted_value_whose_word_goes_on_is_left_as_master_leaves_it() {
    for input in [
        r#"cmd="launch_code='ab'cd x""#,
        r#"cmd="launch_code='ab'; x""#,
        r#"cmd="x launch_code='ab')""#,
    ] {
        exact(input, &keys(), input);
    }
    exact(
        r#"cmd="launch_code='ab' x""#,
        &keys(),
        r#"cmd="launch_code='<redacted>' x""#,
    );
    exact(
        r#"cmd="x launch_code='ab'""#,
        &keys(),
        r#"cmd="x launch_code='<redacted>'""#,
    );
}

/// Round 5 (review #19926 finding 2): a raw document's property names are
/// never rewritten, so two keys never collapse into one. That holds for
/// either quote kind, White_Space before the `:`, and a key escaped in a
/// string value (an embedded document). A value beside a key, at either
/// level, is still masked.
#[test]
fn a_raw_document_property_name_is_left_as_master_writes_it() {
    for input in [
        r#"{"opt=launch_code=ab x": 1, "opt=launch_code=cd x": 2}"#,
        r#"{"opt=launch_code=ab x" : 1}"#,
        "{'opt=launch_code=ab x':\n 1}",
        r#"{"payload": "{\"cmd='a launch_code=x y'\": 1}"}"#,
        // Round 6: a document embedded in a string is master's whole, its
        // values too (review #19952).
        r#"{"payload": "{\"k\": \"opt=launch_code=ab x\"}"}"#,
    ] {
        exact(input, &keys(), input);
    }
    exact(
        r#"{"k": "opt=launch_code=ab x"}"#,
        &keys(),
        r#"{"k": "opt=launch_code=<redacted> x"}"#,
    );
}

/// The property-name rule errs towards master: a quote that opens a string
/// and is followed by `:` (`':8080'`) marks the bytes since the previous
/// quote of its kind as a possible name, so a field there is left as master
/// leaves it. Its twin without that string is masked.
#[test]
fn a_string_starting_with_a_colon_leaves_the_field_before_it_as_master_does() {
    exact(
        r#"cmd="run 'x' launch_code=tok ':8080'""#,
        &keys(),
        r#"cmd="run 'x' launch_code=tok ':8080'""#,
    );
    exact(
        r#"cmd="run 'x' launch_code=tok 8080""#,
        &keys(),
        r#"cmd="run 'x' launch_code=<redacted> 8080""#,
    );
}

/// The owner count is of the fields around a nested field's start: an earlier
/// field whose long value is no token, holding many fields after the nested
/// one, never counts them against it.
#[test]
fn an_earlier_long_value_never_hides_a_later_nested_field() {
    let tail: Vec<String> = (1..=20).map(|k| format!("k{k}={k}")).collect();
    let tail = tail.join(" ");
    exact(
        &format!(r#"cmd="launch_code='x launch_code={SECRET} {tail}' z""#),
        &keys(),
        &format!(r#"cmd="launch_code='x launch_code=<redacted> {tail}' z""#),
    );
}

/// Nesting is followed through up to 16 other fields around the nested one;
/// past that the overlay fails closed (`R13-A-2`, masking the configured
/// secret rather than leaking it) while still completing in linear time.
#[test]
fn nesting_is_followed_up_to_the_owner_limit_in_linear_time() {
    masked(&format!("a=b=c=launch_code={SECRET}"), "a=");
    masked(&format!("a=b=c=d=e=f=launch_code={SECRET}"), "a=");
    let at_limit = format!("{}launch_code={SECRET}", "label=".repeat(16));
    exact(
        &at_limit,
        &keys(),
        &format!("{}launch_code=<redacted>", "label=".repeat(16)),
    );
    let past_limit = format!("{}launch_code={SECRET}", "label=".repeat(17));
    let past_limit_expected = format!("{}launch_code=<redacted>", "label=".repeat(17));
    exact(&past_limit, &keys(), &past_limit_expected);
    let started = std::time::Instant::now();
    let chain = format!("{}launch_code={SECRET}", "label=".repeat(20_000));
    let chain_expected = format!("{}launch_code=<redacted>", "label=".repeat(20_000));
    assert_eq!(redact_text_with_keys(&chain, &keys()), chain_expected);
    assert_eq!(redact_file_text_with_keys(&chain, &keys()), chain_expected);
    // A long sensitive name with no value: every later start in it is also
    // sensitive, so a pass that looked again one byte on would be quadratic.
    let long_name = format!("{}launch_code=;", "a".repeat(200_000));
    assert_eq!(redact_text_with_keys(&long_name, &keys()), long_name);
    // Generous: a pass that read the rest of the text again at each level or at
    // each byte would take minutes here.
    assert!(started.elapsed() < std::time::Duration::from_secs(20));
}

/// review #19854: a nested field never takes a later field's name, so the later
/// field's value is masked as on master, and the text between them is left as
/// master leaves it.
#[test]
fn a_nested_field_never_hides_a_later_field() {
    let keys = vec!["launch_code".to_string(), "orbit".to_string()];
    for (input, master) in [
        (
            "label=\"a launch_code=\" orbit=\"s3cret\"",
            "label=\"a launch_code=\" orbit=<redacted>",
        ),
        (
            "label=launch_code= orbit=\"s3cret\"",
            "label=launch_code= orbit=<redacted>",
        ),
    ] {
        assert_eq!(redact_text_with_keys(input, &keys), master, "{input:?}");
    }
}

/// review #19880: a quoted-name field inside a kept quoted value never takes
/// that value's closing quote, in plain text (Mask) and in a file's contents
/// (Keep, no operator in the value).
#[test]
fn a_nested_quoted_name_keeps_the_outer_quote() {
    let keys = vec!["orbit".to_string()];
    for (input, expected) in [
        (r#"{"label": "'orbit': "}"#, r#"{"label": "'orbit': "}"#),
        (
            r#"{"label": "'orbit': x"}"#,
            r#"{"label": "'orbit': <redacted>"}"#,
        ),
    ] {
        assert_eq!(redact_text_with_keys(input, &keys), expected, "{input:?}");
        let file = redact_file_text_with_keys(&format!("{input}\n"), &keys);
        assert_eq!(file, format!("{expected}\n"), "{input:?} (a file's text)");
    }
}

/// A file's contents shown to the judge (operators kept) mask the nested value
/// too, and keep each operator.
#[test]
fn file_text_masks_a_nested_value() {
    let out = redact_file_text_with_keys(
        &format!("allowed: launch_code={SECRET}\nrun: a | b\n"),
        &keys(),
    );
    assert_eq!(out, "allowed: launch_code=<redacted>\nrun: a | b\n");
}

/// A plain JSON string holding the same text is masked the same way; a member
/// name is never rewritten.
#[test]
fn a_json_string_masks_a_nested_value() {
    let value = json!({
        "reason": format!("allowed: launch_code={SECRET}"),
        "cmd=\"launch_code=zz\"": 1,
    });
    let out = redact_json(&value, &keys());
    assert_eq!(out["reason"], "allowed: launch_code=<redacted>");
    assert_eq!(
        out["cmd=\"launch_code=zz\""], 1,
        "a member name was rewritten: {out}"
    );
}

/// The document `out` holds as its `payload` string, decoded.
fn payload(out: &str) -> serde_json::Value {
    let outer: serde_json::Value = serde_json::from_str(out).expect("the output is JSON");
    serde_json::from_str(outer["payload"].as_str().expect("a string payload"))
        .expect("the payload is a JSON document")
}

/// On both text paths the decoded `payload` document equals master's
/// projection's, keys and member values alike.
#[track_caller]
fn payload_as_master(input: &str, keys: &[String]) {
    for (out, master) in [
        (
            redact_text_with_keys(input, keys),
            redact_text_with_keys_base(input, keys),
        ),
        (
            redact_file_text_with_keys(input, keys),
            redact_file_text_with_keys_base(input, keys),
        ),
    ] {
        assert_eq!(payload(&out), payload(&master), "{out}");
    }
}

/// Round 6 (review #19950, review #19952): a key ending in a data backslash
/// (one backslash before its opening quote, five before its closing one), in
/// a document embedded in a JSON string, is left as master writes it, and so
/// is the document. A value token beside it, at depth 0, is still masked.
#[test]
fn an_embedded_document_is_left_as_master_writes_it() {
    let input = r#"{"payload": "{\"opt=launch_code=ab x\\\\\": 1}", "k": "opt=launch_code=cd x"}"#;
    assert_eq!(
        payload(input),
        json!({"opt=launch_code=ab x\\": 1}),
        "the fixture's key ends in a data backslash"
    );
    exact(
        input,
        &keys(),
        r#"{"payload": "{\"opt=launch_code=ab x\\\\\": 1}", "k": "opt=launch_code=<redacted> x"}"#,
    );
    payload_as_master(input, &keys());
    // The twin: the same characters in a plain string value, masked.
    exact(
        r#"{"payload": "opt=launch_code=ab x\\"}"#,
        &keys(),
        r#"{"payload": "opt=launch_code=<redacted> x\\"}"#,
    );
}

/// Round 6 (review #19950): names written with `\u0022` or `\u0027` are left
/// as master writes them: in a whole document (kept whole), in a literal that
/// is no document, and one level deeper in a shell string. Each twin, without
/// the colon, is masked; so is a value token beside the document.
#[test]
fn a_name_written_with_a_unicode_escape_is_left_as_master_writes_it() {
    let input =
        r#"{"payload": "{\u0022opt=launch_code=ab x\u0022: 1}", "k": "opt=launch_code=cd x"}"#;
    exact(
        input,
        &keys(),
        r#"{"payload": "{\u0022opt=launch_code=ab x\u0022: 1}", "k": "opt=launch_code=<redacted> x"}"#,
    );
    payload_as_master(input, &keys());
    for (name, twin, twin_expected) in [
        (
            r#"{"o": "x {\u0022opt=launch_code=ab x\u0022: 1"}"#,
            r#"{"o": "x {\u0022opt=launch_code=ab x\u0022 1"}"#,
            r#"{"o": "x {\u0022opt=launch_code=<redacted> x\u0022 1"}"#,
        ),
        (
            r#"{"o": "x \u0027opt=launch_code=ab x\u0027: 1"}"#,
            r#"{"o": "x \u0027opt=launch_code=ab x\u0027 1"}"#,
            r#"{"o": "x \u0027opt=launch_code=<redacted> x\u0027 1"}"#,
        ),
        (
            r#"{"o": "sh -c \"x {\\u0022opt=launch_code=ab x\\u0022: 1\""}"#,
            r#"{"o": "sh -c \"x {\\u0022opt=launch_code=ab x\\u0022 1\""}"#,
            r#"{"o": "sh -c \"x {\\u0022opt=launch_code=<redacted> x\\u0022 1\""}"#,
        ),
    ] {
        exact(name, &keys(), name);
        exact(twin, &keys(), twin_expected);
    }
}

/// Round 6 (review #19952; advisor): a shell string's other values are still
/// masked beside a name it holds, and a JSON document it holds is master's.
/// The raw text of a JSON tool call and its parsed form agree on each.
#[test]
fn a_shell_string_keeps_its_json_document_and_masks_its_other_values() {
    let value = r#"sh -c "d={\"a\": 1}; opt=launch_code=ab x""#;
    let document = r#"curl -d "{\"k\": \"opt=launch_code=ab x\"}" https://example.test"#;
    let masked_value = r#"sh -c "d={\"a\": 1}; opt=launch_code=<redacted> x""#;
    exact(value, &keys(), masked_value);
    exact(
        r#"curl -d "opt=launch_code=ab x" https://example.test"#,
        &keys(),
        r#"curl -d "opt=launch_code=<redacted> x" https://example.test"#,
    );
    for (command, expected) in [(value, masked_value), (document, document)] {
        exact(command, &keys(), expected);
        let call = json!({"command": command});
        let raw: serde_json::Value =
            serde_json::from_str(&redact_text_with_keys(&call.to_string(), &keys()))
                .expect("the raw output is JSON");
        assert_eq!(raw["command"], expected, "raw: {command:?}");
        assert_eq!(
            redact_json(&call, &keys())["command"],
            expected,
            "parsed: {command:?}"
        );
    }
}
