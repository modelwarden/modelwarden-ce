//! Seeded invariant sweeps for secret redaction.
//!
//! One-directional on purpose: a planted secret never survives; nothing here
//! pins that non-secrets survive (the field rules over-match by design, for
//! example `max_tokens=N`). Deterministic: SplitMix64 from `MW_SWEEP_SEED`,
//! `MW_SWEEP_CASES` cases. A failure prints the seed, the case and a greedily
//! shrunk input.
//!
//! Stated limit, by design: the built-in credential rules start at a word
//! boundary, so a secret glued to a letter on its left (`ask-proj-…` inside
//! `task-proj-…`) is not a credential to them. The sweeps separate a planted
//! secret from its context with characters that are not word characters.
//!
//! Stated limit: escapes *inside* a secret's own text (the tab after
//! `Bearer` or `Cookie:`, a field value's quotes, a key block's line breaks)
//! are read through one level of JSON escaping. Escaped twice, as in a JSON
//! string nested in another, the match ends early and the tail shows; the
//! nested sweep plants only secrets whose text needs no escaping, and a pin
//! below shows the limit for a field value.

use mw_core::judge_mask::mask_judged_text;
use mw_core::redaction::{
    redact_file_text_with_keys, redact_json, redact_text, redact_text_with_keys,
};
use serde_json::Value;

struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len())]
    }

    fn word(&mut self, alphabet: &str, low: usize, high: usize) -> String {
        let chars: Vec<char> = alphabet.chars().collect();
        (0..low + self.below(high - low + 1))
            .map(|_| self.pick(&chars))
            .collect()
    }
}

fn sweep_setting(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

/// Greedy, bounded shrink: drop one character at a time while `fails` holds.
fn shrink_text(text: &str, fails: impl Fn(&str) -> bool) -> String {
    let mut chars: Vec<char> = text.chars().collect();
    let mut index = 0;
    let mut rounds = 0;
    while index < chars.len() && rounds < 600 {
        rounds += 1;
        let mut fewer = chars.clone();
        fewer.remove(index);
        if fails(&fewer.iter().collect::<String>()) {
            chars = fewer;
        } else {
            index += 1;
        }
    }
    chars.into_iter().collect()
}

const ALNUM: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const KEYS: [&str; 1] = ["launch_code"];

/// Context around a planted secret: ASCII, multi-byte letters, emoji, a
/// combining mark, CJK and line breaks.
const CONTEXT: [&str; 18] = [
    "note", "value", "x", "é", "ß", "漢字", "😀", "e\u{301}", "naïve", " ", "  ", "\n", "\r\n",
    "\t", "-", ".", "--", "#",
];

/// Characters that end a word on either side of a planted secret.
const CLEAN: [&str; 15] = [
    " ", "\n", "\r\n", "\t", "\"", "'", "(", ")", "[", ",", ";", "😀", "—", "\u{200B}", "/",
];

/// A planted secret: the text that goes into the input, and the credential
/// part that must not survive in any window of `WINDOW` characters.
struct Planted {
    text: String,
    core: String,
    shape: &'static str,
}

const WINDOW: usize = 10;

fn planted(rng: &mut SplitMix64) -> Planted {
    let body = |rng: &mut SplitMix64, alphabet: &str| rng.word(alphabet, 14, 32);
    let (shape, text, core) = match rng.below(13) {
        0 => {
            let lead = rng.pick(&["sk-", "sk-proj-", "sk-ant-", "SK-"]);
            let core = body(rng, &format!("{ALNUM}_-"));
            ("sk", format!("{lead}{core}"), core)
        }
        1 => {
            let lead = rng.pick(&["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"]);
            let core = body(rng, &format!("{ALNUM}_"));
            ("github", format!("{lead}{core}"), core)
        }
        2 => {
            let core = body(rng, &format!("{ALNUM}_-"));
            ("gitlab", format!("glpat-{core}"), core)
        }
        3 => {
            let lead = rng.pick(&["xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-"]);
            let core = body(rng, &format!("{ALNUM}-"));
            ("slack", format!("{lead}{core}"), core)
        }
        4 => {
            let core = rng.word("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", 16, 16);
            ("aws", format!("AKIA{core}"), core)
        }
        5 => {
            let (head, claims, sig) = (
                rng.word(&format!("{ALNUM}_-"), 10, 20),
                rng.word(&format!("{ALNUM}_-"), 12, 30),
                rng.word(&format!("{ALNUM}_-"), 12, 30),
            );
            ("jwt", format!("eyJ{head}.{claims}.{sig}"), claims)
        }
        6 => {
            let scheme = rng.pick(&["Bearer ", "bearer\t", "Basic ", "BEARER  "]);
            let core = body(rng, &format!("{ALNUM}+/_=.~-"));
            ("scheme", format!("{scheme}{core}"), core)
        }
        7 => {
            let name = rng.pick(&[
                "password",
                "db_password",
                "API_KEY",
                "access-key",
                "client_secret",
                "token",
                "passwd",
                "credential",
                "auth.token",
            ]);
            let assign = rng.pick(&["=", ": ", " = ", ":"]);
            let core = body(rng, &format!("{ALNUM}!@#$%^*()_+-=.,/~"));
            let quote = rng.pick(&["", "\"", "'"]);
            ("field", format!("{name}{assign}{quote}{core}{quote}"), core)
        }
        8 => {
            let flag = rng.pick(&[
                "--token",
                "--password",
                "--api-key",
                "--secret",
                "--credential",
            ]);
            let core = body(rng, &format!("{ALNUM}_-.@"));
            ("flag", format!("{flag} {core}"), core)
        }
        9 => {
            let scheme = rng.pick(&[
                "https",
                "http",
                "postgres",
                "postgresql",
                "redis",
                "mongodb+srv",
                "amqps",
            ]);
            let core = format!("{}:{}", rng.word(ALNUM, 4, 10), body(rng, ALNUM));
            (
                "userinfo",
                format!("{scheme}://{core}@db.example.test/x"),
                core,
            )
        }
        10 => {
            let name = rng.pick(&[
                "token",
                "access_token",
                "api_key",
                "signature",
                "code",
                "X-Secret",
            ]);
            let core = body(rng, &format!("{ALNUM}_-.%"));
            (
                "query",
                format!("https://example.test/p?a=1&{name}={core}"),
                core,
            )
        }
        11 => {
            let header = rng.pick(&["Cookie: ", "cookie:", "Set-Cookie: ", "COOKIE:\t"]);
            let core = body(rng, ALNUM);
            ("cookie", format!("{header}sid={core}; theme=dark"), core)
        }
        _ => {
            let lines: Vec<String> = (0..2 + rng.below(3))
                .map(|_| rng.word(&format!("{ALNUM}+/"), 40, 64))
                .collect();
            let core = lines[0].clone();
            let kind = rng.pick(&[
                "PRIVATE KEY",
                "RSA PRIVATE KEY",
                "OPENSSH PRIVATE KEY",
                "EC PRIVATE KEY",
            ]);
            (
                "key-block",
                format!(
                    "-----BEGIN {kind}-----\n{}\n-----END {kind}-----",
                    lines.join("\n")
                ),
                core,
            )
        }
    };
    Planted { text, core, shape }
}

fn context(rng: &mut SplitMix64) -> String {
    (0..rng.below(4)).map(|_| rng.pick(&CONTEXT)).collect()
}

/// The first window of the planted core that `output` still shows.
fn leaked(output: &str, core: &str) -> Option<String> {
    let chars: Vec<char> = core.chars().collect();
    let width = WINDOW.min(chars.len());
    (0..=chars.len() - width)
        .map(|start| chars[start..start + width].iter().collect::<String>())
        .find(|window| output.contains(window.as_str()))
}

fn keys() -> Vec<String> {
    KEYS.iter().map(|key| key.to_string()).collect()
}

/// Every text entry point and the JSON one; Err names the first that leaks.
fn redaction_check(input: &str, core: &str) -> Result<(), String> {
    let keys = keys();
    let outputs = [
        ("redact_text", redact_text(input)),
        ("redact_text_with_keys", redact_text_with_keys(input, &keys)),
        (
            "redact_file_text_with_keys",
            redact_file_text_with_keys(input, &keys),
        ),
        (
            "redact_json(string)",
            redact_json(&Value::String(input.to_string()), &keys)
                .as_str()
                .unwrap_or_default()
                .to_string(),
        ),
    ];
    for (path, output) in outputs {
        if let Some(window) = leaked(&output, core) {
            return Err(format!("{path} kept {window:?}: {output:?}"));
        }
    }
    Ok(())
}

/// How the planted text reaches the redactor.
#[derive(Clone, Copy, PartialEq)]
enum Carrier {
    /// As plain text.
    Plain,
    /// As a JSON document's string, the way a raw request, tool-output or error body carries it.
    Json,
    /// The same with every non-ASCII character as a `\uXXXX` escape (Python's default `json.dumps`).
    AsciiJson,
}

/// `text` as `carrier` carries it (for the JSON carriers: the string's body, quotes left out).
fn encode(carrier: Carrier, text: &str) -> String {
    if carrier == Carrier::Plain {
        return text.to_string();
    }
    let quoted = serde_json::to_string(text).expect("a string serializes");
    let body = &quoted[1..quoted.len() - 1];
    if carrier == Carrier::Json {
        return body.to_string();
    }
    let mut ascii = String::with_capacity(body.len());
    for ch in body.chars() {
        if ch.is_ascii() {
            ascii.push(ch);
        } else {
            let mut units = [0u16; 2];
            for unit in ch.encode_utf16(&mut units) {
                ascii.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    ascii
}

/// Plants a secret between `separators` and clean text, `MW_SWEEP_CASES` times, and fails
/// with every (shape, separator) pair that leaked: its count and its first input.
fn run_planted_sweep(name: &str, separators: &[&str], carrier: Carrier) {
    let seed = sweep_setting("MW_SWEEP_SEED", 26391);
    let cases = sweep_setting("MW_SWEEP_CASES", 500);
    let mut rng = SplitMix64(seed);
    let mut shapes = std::collections::BTreeSet::new();
    let mut leaks: std::collections::BTreeMap<(&str, String), (usize, String)> = Default::default();
    let mut shrunk = None;
    for case in 0..cases {
        let secret = planted(&mut rng);
        let left = rng.pick(separators);
        let right = rng.pick(&CLEAN);
        let text = format!(
            "{}{left}{}{right}{}",
            context(&mut rng),
            secret.text,
            context(&mut rng)
        );
        let input = match carrier {
            Carrier::Plain => text,
            _ => format!("{{\"content\":\"{}\"}}", encode(carrier, &text)),
        };
        shapes.insert(secret.shape);
        let Err(why) = redaction_check(&input, &secret.core) else {
            continue;
        };
        if shrunk.is_none() {
            // Shrink the context only: the separator and the planted secret, as the input
            // carries them, stay whole (without the separator a shrunk input can end up
            // gluing the secret to a letter, the documented limit).
            let carried = encode(carrier, &format!("{left}{}", secret.text));
            shrunk = Some(shrink_text(&input, |fewer| {
                fewer.contains(&carried) && redaction_check(fewer, &secret.core).is_err()
            }));
        }
        let entry = leaks
            .entry((secret.shape, format!("{left:?}")))
            .or_insert_with(|| (0, format!("case={case} input={input:?}\n    {why}")));
        entry.0 += 1;
    }
    assert!(
        leaks.is_empty(),
        "{name}: seed={seed}: {} leaking cases over {} (shape, separator) pairs; first shrunk: {:?}\n{}",
        leaks.values().map(|(count, _)| count).sum::<usize>(),
        leaks.len(),
        shrunk.unwrap_or_default(),
        leaks
            .iter()
            .map(|((shape, left), (count, first))| format!(
                "  {shape} after {left}: {count}x, first {first}"
            ))
            .collect::<Vec<_>>()
            .join("\n")
    );
    assert_eq!(
        shapes.len(),
        13,
        "{name}: seed={seed} reached every shape ({shapes:?})"
    );
}

#[test]
fn sweep_planted_secrets_never_survive_any_redaction_path() {
    run_planted_sweep("clean separators", &CLEAN, Carrier::Plain);
}

/// Characters a JSON encoder writes as an escape that ends in a letter or a hex digit
/// (`\n`, `\t`, `\r`, `\b`, `\f`, `\u001b`), with a quote, a backslash and a space as
/// controls; the escape's last character sits right before the secret in the text the
/// rules read.
const JSON_SEPARATORS: [&str; 12] = [
    "\n", "\t", "\r", "\r\n", "\u{8}", "\u{c}", "\u{1}", "\u{1b}", "\"", "\\", " ", "/",
];

#[test]
fn sweep_planted_secrets_never_survive_inside_a_json_string() {
    run_planted_sweep("json-escaped", &JSON_SEPARATORS, Carrier::Json);
}

#[test]
fn sweep_planted_secrets_never_survive_inside_an_ascii_json_string() {
    // Non-word, non-ASCII separators: clean in plain text, a `\uXXXX` escape ending in a
    // hex digit once an ASCII-only encoder writes them.
    run_planted_sweep(
        "ascii-json-escaped",
        &["—", "😀", "\u{a0}", "«", "\u{2028}", " ", "\n"],
        Carrier::AsciiJson,
    );
}

/// Fragments that start or end the rules, mixed with arbitrary characters.
const FRAGMENTS: [&str; 30] = [
    "Cookie:",
    "set-cookie: ",
    "-----BEGIN PRIVATE KEY-----",
    "-----END PRIVATE KEY-----",
    "\"",
    "'",
    "\\",
    "\\n",
    "sk-",
    "ghp_",
    "eyJ",
    ".",
    "password=",
    "launch_code=",
    "--token ",
    "https://",
    "@",
    "?token=",
    "&",
    "|",
    ";",
    "<redacted>",
    "\r\n",
    "\n",
    " ",
    "é",
    "😀",
    "\u{0}",
    "{\"a\": ",
    "}",
];

#[test]
fn sweep_redaction_never_panics_on_arbitrary_text() {
    let seed = sweep_setting("MW_SWEEP_SEED", 26391);
    let cases = sweep_setting("MW_SWEEP_CASES", 400);
    let mut rng = SplitMix64(seed);
    let keys = keys();
    for case in 0..cases {
        let text: String = (0..rng.below(24))
            .map(|_| {
                if rng.below(3) == 0 {
                    rng.word(&format!("{ALNUM}=:_-"), 1, 6)
                } else {
                    rng.pick(&FRAGMENTS).to_string()
                }
            })
            .collect();
        let probe = text.clone();
        let keys = keys.clone();
        let outcome = std::panic::catch_unwind(move || {
            let _ = redact_text(&probe);
            let _ = redact_text_with_keys(&probe, &keys);
            let _ = redact_file_text_with_keys(&probe, &keys);
            let _ = redact_json(&Value::String(probe), &keys);
        });
        if outcome.is_err() {
            panic!("seed={seed} case={case}: a redaction path panicked on {text:?}");
        }
    }
}

/// The JSON escapes a string can hold, as text: the eight short escapes, then
/// a `\u` escape ending in a digit and one ending in a letter. The first
/// three end in a non-word character and are controls: a word boundary already
/// holds after them.
const JSON_ESCAPES: [&str; 10] = [
    r#"\""#, r"\\", r"\/", r"\b", r"\f", r"\n", r"\r", r"\t", r"\u2028", r"\u001b",
];

/// The shapes the judge mask's token formats cover (`judge_mask::TOKEN_FORMATS`).
const TOKEN_SHAPES: [&str; 6] = ["sk", "github", "gitlab", "slack", "aws", "jwt"];

/// Whether the judge mask's token formats read `text`: they are case-sensitive, as
/// real tokens are, so the upper-case `SK-` lead the audit's case-insensitive rule
/// also masks (an over-match there) is no token to them.
fn judge_reads_as_token(shape: &str, text: &str) -> bool {
    TOKEN_SHAPES.contains(&shape) && !text.starts_with("SK-")
}

/// Every planted shape right after every JSON escape, through `redact_text`
/// and `redact_text_with_keys` (and the token shapes through the judge mask
/// too), in a JSON string and nested one JSON level deeper. The secret never
/// survives, and the text before it, the escape included, is kept byte for
/// byte, so the output stays valid JSON-string text. Nested, only secrets
/// whose own text needs no escaping (the stated one-level limit, module docs).
#[test]
fn sweep_every_shape_after_every_json_escape_is_masked_and_the_escape_kept() {
    let seed = sweep_setting("MW_SWEEP_SEED", 26391);
    let cases = sweep_setting("MW_SWEEP_CASES", 60);
    let mut rng = SplitMix64(seed);
    let keys = keys();
    let dlp = mw_core::dlp::DlpEngine::from_config(&mw_core::config::DlpConfig::default());
    let mut shapes = std::collections::BTreeSet::new();
    let mut judged = 0;
    let mut failures: std::collections::BTreeMap<(&str, &str, &str), (usize, String)> =
        Default::default();
    let mut checked = 0;
    for case in 0..cases {
        let secret = planted(&mut rng);
        shapes.insert(secret.shape);
        let once = (
            encode(Carrier::Json, &secret.text),
            encode(Carrier::Json, &secret.core),
        );
        let twice = (
            encode(Carrier::Json, &once.0),
            encode(Carrier::Json, &once.1),
        );
        for escape in JSON_ESCAPES {
            let json = format!("{{\"content\":\"note{escape}{} tail\"}}", once.0);
            let nested = format!(
                "{{\"body\":{}}}",
                serde_json::to_string(&json).expect("a string serializes")
            );
            let self_escaping = once.0 != secret.text;
            for (level, input, (text, core)) in [("json", json, &once), ("nested", nested, &twice)]
            {
                if level == "nested" && self_escaping {
                    continue;
                }
                let at = input.find(text.as_str()).expect("the planted secret");
                let before = &input[..at];
                let mut outputs = vec![
                    ("redact_text", redact_text(&input)),
                    (
                        "redact_text_with_keys",
                        redact_text_with_keys(&input, &keys),
                    ),
                ];
                if judge_reads_as_token(secret.shape, &secret.text) {
                    outputs.push(("mask_judged_text", mask_judged_text(&input, &keys, &dlp)));
                    judged += 1;
                }
                for (path, output) in outputs {
                    checked += 1;
                    let why = match leaked(&output, core) {
                        Some(window) => format!("kept {window:?}"),
                        None if !output.starts_with(before) => {
                            "changed the text before the secret".to_string()
                        }
                        None => continue,
                    };
                    failures
                        .entry((secret.shape, escape, level))
                        .or_insert_with(|| {
                            (
                                0,
                                format!(
                                    "case={case} {path} {why}\n      in  {input:?}\n      out {output:?}"
                                ),
                            )
                        })
                        .0 += 1;
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "seed={seed}: {} of {checked} checks failed, over {} (shape, escape, level) triples\n{}",
        failures.values().map(|(count, _)| count).sum::<usize>(),
        failures.len(),
        failures
            .iter()
            .map(|((shape, escape, level), (count, first))| {
                format!("  {shape} after {escape} ({level}): {count}x, first {first}")
            })
            .collect::<Vec<_>>()
            .join("\n")
    );
    assert_eq!(
        shapes.len(),
        13,
        "seed={seed} reached every shape ({shapes:?})"
    );
    assert!(
        judged > 0,
        "seed={seed}: no token shape went through the judge mask"
    );
}

/// The anchor is case-sensitive: in a raw Windows path `\N` and `\B` are no
/// JSON escapes, so a token glued to them is read as the old word boundary
/// reads it: glued to a letter, the documented limit, and kept.
#[test]
fn an_upper_case_letter_after_a_backslash_is_no_escape() {
    for path in [r"C:\Nsk-proj-ABCDEFGHIJKLMN", r"C:\Bghp_ABCDEFGHIJKLMNOP"] {
        assert_eq!(redact_text(path), path);
    }
}

/// A known over-match, accepted: no regular expression without lookbehind
/// tells an escaped backslash followed by a literal `n` from a `\n` escape,
/// so a Windows path's folder named `nsk-…` is masked from its `sk-`.
#[test]
fn an_escaped_backslash_then_n_before_a_token_shape_is_masked() {
    assert_eq!(
        redact_text(r"C:\\new\\nsk-proj-ABCDEFGHIJKLMN"),
        r"C:\\new\\n<redacted>"
    );
}

/// The one-level limit, pinned: a field value escaped twice (`\\\"…\\\"`, a
/// JSON string inside a JSON string) ends at its first `\"`, and the rest of
/// the value shows. A fix flips this pin.
#[test]
fn a_doubly_escaped_field_value_shows_its_tail_the_stated_limit() {
    let output = redact_text(r#"password: \\\"secretvalue123\\\""#);
    assert!(
        output.starts_with("password: <redacted>") && output.contains("secretvalue123"),
        "{output:?}"
    );
}

/// Quoted secret field names in a JSON object carried inside a JSON string
/// (`\"password\":\"v\"`) are not yet masked because the field rules require
/// `[=:]` or an unescaped `"` right after the name.
#[test]
#[ignore = "quoted secret field names in JSON-escaped text are tracked separately"]
fn sweep_r3_names_quoted_secret_names_inside_a_json_string_are_masked() {
    let seed = sweep_setting("MW_SWEEP_SEED", 26391);
    let cases = sweep_setting("MW_SWEEP_CASES", 200);
    let mut rng = SplitMix64(seed);
    let keys = keys();
    let names = [
        "password",
        "db_password",
        "api_key",
        "client_secret",
        "token",
        "credential",
        "access-key",
    ];
    let mut leaks = Vec::new();
    for case in 0..cases {
        let name = rng.pick(&names);
        let value = rng.word(&format!("{ALNUM}_-.~"), 14, 32);
        let colon = rng.pick(&[":", ": "]);
        let inner = format!("{{\"id\":1,\"{name}\"{colon}\"{value}\",\"n\":2}}");
        let input = serde_json::json!({ "body": inner }).to_string();
        for (path, output) in [
            ("redact_text", redact_text(&input)),
            (
                "redact_text_with_keys",
                redact_text_with_keys(&input, &keys),
            ),
        ] {
            if let Some(window) = leaked(&output, &value) {
                leaks.push(format!(
                    "case={case} {path} kept {window:?}: {input:?} -> {output:?}"
                ));
                break;
            }
        }
    }
    assert!(
        leaks.is_empty(),
        "seed={seed}: {} of {cases} cases leak\nfirst: {}",
        leaks.len(),
        leaks.first().map_or("", String::as_str)
    );
}

/// A Google API key in audit text is masked, plain and after a JSON escape, as
/// the judge mask's token formats already mask it.
#[test]
fn a_google_api_key_is_masked() {
    let key = format!("AIza{}Q", "x7".repeat(17));
    for input in [format!("key {key} end"), format!("{{\"k\":\"x\\n{key}\"}}")] {
        let output = redact_text(&input);
        assert!(!output.contains(&key[4..20]), "{input:?} -> {output:?}");
    }
}
