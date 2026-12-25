//! review #19707 round 4, rows C2a and C2b (design `redaction-19707-r4-design.md`,
//! part 4): on the judge's two paths the nested field overlay runs last, on the
//! text master's projection gives: master's field rules, then DLP, and on a
//! file's contents the secret-named pass. Each row states master's projection
//! (the tip's functions without the overlay) and the tip's output, for the
//! conversation context and for a file's contents.

use super::*;

fn config(extras: &[&str]) -> ModelWardenConfig {
    let mut config = ModelWardenConfig::default_valid();
    config.redact_keys = vec!["launch_code".to_owned()];
    config.dlp.secret_patterns_extras = extras.iter().map(|p| (*p).to_owned()).collect();
    config
}

/// Master's judge projections: (conversation, file).
fn master(text: &str, config: &ModelWardenConfig) -> (String, String) {
    let dlp = mw_core::dlp::DlpEngine::from_config(&config.dlp);
    (
        redact_with(text, &config.redact_keys, &dlp, false),
        secret_names::redact_secret_named_assignments(&redact_with(
            text,
            &config.redact_keys,
            &dlp,
            true,
        )),
    )
}

/// The tip's judge projections: (conversation, file).
fn tip(text: &str, config: &ModelWardenConfig) -> (String, String) {
    let dlp = mw_core::dlp::DlpEngine::from_config(&config.dlp);
    (
        redact_all_for_judge([text], config).remove(0),
        redact_file_text(text, &config.redact_keys, &dlp),
    )
}

#[track_caller]
fn row(text: &str, config: &ModelWardenConfig, master_out: (&str, &str), tip_out: (&str, &str)) {
    let (conversation, file) = master(text, config);
    assert_eq!(conversation, master_out.0, "master, conversation: {text:?}");
    assert_eq!(file, master_out.1, "master, file: {text:?}");
    let (conversation, file) = tip(text, config);
    assert_eq!(conversation, tip_out.0, "tip, conversation: {text:?}");
    assert_eq!(file, tip_out.1, "tip, file: {text:?}");
}

/// C2a: a harmless custom Secret rule whose match spans a nested value and its
/// context, or part of it. The old match stays masked, the overlay adds a mask
/// only where a whole token is left, and every other byte equals master's.
#[test]
fn c2a_a_custom_dlp_match_around_or_inside_a_nested_value() {
    // The match takes the nested field and the context before it.
    let both = config(&["QQ[0-9]+ launch_code=[a-z]+"]);
    let out = "cmd=\"<redacted> tail\" end";
    row(
        "cmd=\"QQ1 launch_code=ab tail\" end",
        &both,
        (out, out),
        (out, out),
    );
    // The match takes the context only: the nested token is masked after it.
    let context = config(&["QQ[0-9]+"]);
    let before = "cmd=\"<redacted> launch_code=ab tail\" end";
    let after = "cmd=\"<redacted> launch_code=<redacted> tail\" end";
    row(
        "cmd=\"QQ1 launch_code=ab tail\" end",
        &context,
        (before, before),
        (after, after),
    );
    // The match takes part of the value. The field's bare run stops at the
    // marker's `<`, inside the word `xx-<redacted>-yy`, so nothing shorter is
    // masked: the text stays master's, the old match masked.
    let part = config(&["zq-[0-9]+"]);
    let out = "cmd=\"launch_code=xx-<redacted>-yy tail\" end";
    row(
        "cmd=\"launch_code=xx-zq-12-yy tail\" end",
        &part,
        (out, out),
        (out, out),
    );
    // The match takes the end of the value: the marker ends at White_Space, and
    // the run still stops inside the word at its `<`: master's text.
    let end = config(&["zq-[0-9]+"]);
    let out = "cmd=\"launch_code=xx-<redacted> tail\" end";
    row(
        "cmd=\"launch_code=xx-zq-12 tail\" end",
        &end,
        (out, out),
        (out, out),
    );
    // The match runs from the value across the owner's closing quote: the
    // owner no longer closes, so nothing is nested, and the text stays
    // master's.
    let across = config(&["ab tail\" en"]);
    let out = "cmd=\"launch_code=<redacted>d";
    row(
        "cmd=\"launch_code=ab tail\" end",
        &across,
        (out, out),
        (out, out),
    );
}

/// C2b: a secret-named assignment beside or around a nested candidate, on a
/// file's contents. The parser's output equals master's (it reads master's
/// text); the overlay then masks only what it leaves.
/// Commit 5d3d5b2e0 (Wave 10) added `DB_PASS` to shared conversation redaction,
/// so use `MYSQL_PWD` (file-only `secret_names.rs`) for the file-vs-conversation
/// boundary.
#[test]
fn c2b_a_secret_named_assignment_beside_or_around_a_nested_value() {
    let config = config(&[]);
    // Beside: each is masked by its own rule.
    let text = "export MYSQL_PWD=fixture-db-value\nopt=launch_code=ab x\n";
    row(
        text,
        &config,
        (text, "export MYSQL_PWD=<redacted>\nopt=launch_code=ab x\n"),
        (
            "export MYSQL_PWD=fixture-db-value\nopt=launch_code=<redacted> x\n",
            "export MYSQL_PWD=<redacted>\nopt=launch_code=<redacted> x\n",
        ),
    );
    // Around: the parser masks the whole literal first on a file's contents;
    // the conversation context keeps its rule, and the overlay masks the
    // nested token there.
    let text = "export MYSQL_PWD=\"x launch_code=ab\"";
    row(
        text,
        &config,
        (text, "export MYSQL_PWD=<redacted>"),
        (
            "export MYSQL_PWD=\"x launch_code=<redacted>\"",
            "export MYSQL_PWD=<redacted>",
        ),
    );
}

/// C3 through the judge's raw-text entries (review #19926 finding 2): a raw
/// document's property names stay as master writes them, so two names never
/// collapse into one, at either level; a value beside a key is still masked.
#[test]
fn c3_raw_document_names_through_the_judge_text_entries() {
    let config = config(&[]);
    for text in [
        r#"{"opt=launch_code=ab x": 1, "opt=launch_code=cd x": 2}"#,
        r#"{"payload": "{\"cmd='a launch_code=x y'\": 1}"}"#,
    ] {
        row(text, &config, (text, text), (text, text));
    }
    let text = r#"{"k": "opt=launch_code=ab x"}"#;
    let out = r#"{"k": "opt=launch_code=<redacted> x"}"#;
    row(text, &config, (text, text), (out, out));
}

/// The decoded `payload` document of each tip projection equals master's
/// projection's, keys and member values alike.
#[track_caller]
fn payload_as_master(text: &str, config: &ModelWardenConfig) {
    let payload = |shown: &str| -> serde_json::Value {
        let outer: serde_json::Value = serde_json::from_str(shown).expect("JSON");
        serde_json::from_str(outer["payload"].as_str().expect("a string payload"))
            .expect("a JSON document")
    };
    let (master_conversation, master_file) = master(text, config);
    let (conversation, file) = tip(text, config);
    assert_eq!(
        payload(&conversation),
        payload(&master_conversation),
        "{conversation}"
    );
    assert_eq!(payload(&file), payload(&master_file), "{file}");
}

/// Round 6 (review #19950) through the judge's raw-text entries: a key ending
/// in a data backslash (one backslash before its opening quote, five before
/// its closing one) and its document stay master's; the value token beside
/// the document is masked.
#[test]
fn c3_a_key_ending_in_a_data_backslash_through_the_judge_text_entries() {
    let config = config(&[]);
    let text = r#"{"payload": "{\"opt=launch_code=ab x\\\\\": 1}", "k": "opt=launch_code=cd x"}"#;
    let out =
        r#"{"payload": "{\"opt=launch_code=ab x\\\\\": 1}", "k": "opt=launch_code=<redacted> x"}"#;
    row(text, &config, (text, text), (out, out));
    payload_as_master(text, &config);
}

/// Round 6 (review #19950) through the judge's raw-text entries: names
/// written with `\u0022` stay master's, in a whole document and in a literal
/// that is no document; the twin without the colon and the value token
/// beside the document are masked.
#[test]
fn c3_names_written_with_a_unicode_escape_through_the_judge_text_entries() {
    let config = config(&[]);
    let text =
        r#"{"payload": "{\u0022opt=launch_code=ab x\u0022: 1}", "k": "opt=launch_code=cd x"}"#;
    let out = r#"{"payload": "{\u0022opt=launch_code=ab x\u0022: 1}", "k": "opt=launch_code=<redacted> x"}"#;
    row(text, &config, (text, text), (out, out));
    payload_as_master(text, &config);
    let text = r#"{"o": "x {\u0022opt=launch_code=ab x\u0022: 1"}"#;
    row(text, &config, (text, text), (text, text));
    let text = r#"{"o": "x {\u0022opt=launch_code=ab x\u0022 1"}"#;
    let out = r#"{"o": "x {\u0022opt=launch_code=<redacted> x\u0022 1"}"#;
    row(text, &config, (text, text), (out, out));
}
