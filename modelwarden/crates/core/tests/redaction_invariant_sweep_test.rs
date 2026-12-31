//! Seeded invariant sweeps for secret redaction (standing testing rule,
//! review #26227; property backfill Batch A (a), #26391).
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
//! Stated limit, ruled (review #26558): escapes *inside* a secret's own text (the
//! tab after `Bearer` or `Cookie:`, a field value's quotes, a key block's line
//! breaks) are read through one level of JSON escaping. Escaped twice, as in a
//! JSON string nested in another, the match ends early and the tail shows; the
//! nested sweep plants only secrets whose text needs no escaping, and a pin below
//! shows the limit for a field value. A field under a quoted name is read at any
//! depth of escaping (R3-names, review #27158): its sweeps plant one and two levels.

mod redaction_f1a_foundations;

use mw_core::judge_mask::mask_judged_text;
use mw_core::redaction::{
    nested_field_overlay, nested_field_overlay_prefix, redact_file_text_with_keys,
    redact_file_text_with_keys_base, redact_json, redact_text, redact_text_with_keys,
    redact_text_with_keys_base,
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
            "redact_text_with_keys_base",
            redact_text_with_keys_base(input, &keys),
        ),
        (
            "redact_file_text_with_keys",
            redact_file_text_with_keys(input, &keys),
        ),
        (
            "redact_file_text_with_keys_base",
            redact_file_text_with_keys_base(input, &keys),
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

#[test]
fn sweep_a_cut_never_shows_part_of_a_masked_value() {
    let seed = sweep_setting("MW_SWEEP_SEED", 26391);
    let cases = sweep_setting("MW_SWEEP_CASES", 120);
    let mut rng = SplitMix64(seed);
    let keys = keys();
    let mut cuts_through = 0;
    for case in 0..cases {
        let token = rng.word(&format!("{ALNUM}-"), 8, 20);
        let outer = rng.pick(&["allowed: ", "label=", "note: ", "cmd=\"", "{\"label\": "]);
        let after = rng.pick(&["", " ", "\n", ",", "}", "\""]);
        let text = format!(
            "{}{outer}launch_code={token}{after}{}",
            context(&mut rng),
            context(&mut rng)
        );
        let full = nested_field_overlay(&text, &keys);
        if nested_field_overlay_prefix(&text, &keys, text.len()) != full {
            panic!(
                "seed={seed} case={case} {text:?}: the prefix overlay at full length differs from the overlay"
            );
        }
        if full.contains(&token) {
            continue; // not a token the overlay takes: master's rules decide it, out of this sweep's scope
        }
        let start = text.find(&format!("launch_code={token}")).unwrap_or(0) + "launch_code=".len();
        for keep in (0..=text.len()).filter(|at| text.is_char_boundary(*at)) {
            let shown = nested_field_overlay_prefix(&text, &keys, keep);
            if keep > start + 3 && keep < start + token.len() {
                cuts_through += 1;
                let part = &text[start..keep];
                if shown.contains(part) {
                    panic!(
                        "seed={seed} case={case} keep={keep}: the cut shows {part:?} of the masked value: {shown:?} (text {text:?})"
                    );
                }
            }
        }
    }
    assert!(
        cuts_through > 0,
        "seed={seed}: no cut ran through a masked value"
    );
}

/// Fragments that start or end the rules, mixed with arbitrary characters.
const FRAGMENTS: [&str; 30] = [
    "Cookie:",
    "set-cookie: ",
    concat!("-----BEGIN ", "PRIVATE KEY-----"),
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
            let _ = redact_json(&Value::String(probe.clone()), &keys);
            let cuts: Vec<usize> = (0..=probe.len())
                .filter(|at| probe.is_char_boundary(*at))
                .collect();
            for keep in cuts.iter().step_by(cuts.len().div_ceil(12).max(1)) {
                let _ = nested_field_overlay_prefix(&probe, &keys, *keep);
            }
        });
        if outcome.is_err() {
            panic!("seed={seed} case={case}: a redaction path panicked on {text:?}");
        }
    }
}

/// The JSON escapes a string can hold, as text (review #26483): the eight short
/// escapes, then a `\u` escape ending in a digit and one ending in a letter. The
/// first three end in a non-word character and are controls: a word boundary
/// already holds after them.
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

/// review #26483, #26558: every planted shape right after every JSON escape, through
/// `redact_text` and `redact_text_with_keys` (and the token shapes through the
/// judge mask too), in a JSON string and nested one JSON level deeper. The secret
/// never survives, and the text before it, the escape included, is kept byte for
/// byte, so the output stays valid JSON-string text. Nested, only secrets whose own
/// text needs no escaping (the stated one-level limit, module docs).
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

/// The anchor is case-sensitive (review #26558): in a raw Windows path `\N` and `\B`
/// are no JSON escapes, so a token glued to them is read as the old word boundary
/// reads it: glued to a letter, the documented limit, and kept.
#[test]
fn an_upper_case_letter_after_a_backslash_is_no_escape() {
    for path in [
        concat!(r"C:\Nsk", "-proj-ABCDEFGHIJKLMN"),
        concat!(r"C:\Bgh", "p_ABCDEFGHIJKLMNOP"),
    ] {
        assert_eq!(redact_text(path), path);
    }
}

/// A known over-match, accepted (review #26483): no regular expression without
/// lookbehind tells an escaped backslash followed by a literal `n` from a `\n`
/// escape, so a Windows path's folder named `nsk-…` is masked from its `sk-`.
#[test]
fn an_escaped_backslash_then_n_before_a_token_shape_is_masked() {
    assert_eq!(
        redact_text(concat!(r"C:\\new\\nsk", "-proj-ABCDEFGHIJKLMN")),
        r"C:\\new\\n<redacted>"
    );
}

/// The one-level limit, pinned (review #26558): a field value escaped twice
/// (`\\\"…\\\"`, a JSON string inside a JSON string) ends at its first `\"`, and the
/// rest of the value shows. A fix flips this pin.
#[test]
fn a_doubly_escaped_field_value_shows_its_tail_the_stated_limit() {
    let output = redact_text(r#"password: \\\"secretvalue123\\\""#);
    assert!(
        output.starts_with("password: <redacted>") && output.contains("secretvalue123"),
        "{output:?}"
    );
}

/// R3-names (review #26623, ruled #27158): names whose string value every path
/// masks: a built-in word anywhere in the name, or a name of the built-in key list.
const R3_TEXT_NAMES: [&str; 12] = [
    "password",
    "db_password",
    "api_key",
    "client_secret",
    "token",
    "credential",
    "access-key",
    "github_token",
    "Password",
    "x.api-key",
    "private_key",
    "authorization",
];

/// Names whose literal value every path masks: the name is a built-in word or ends
/// with `_word` or `-word`, or it is in the built-in key list.
const R3_LITERAL_NAMES: [&str; 8] = [
    "token",
    "otp_token",
    "password",
    "api_key",
    "db-password",
    "credential",
    "secret",
    "private_key",
];

/// Names that only `KEYS` makes secret: masked on the keyed paths.
const R3_CONFIGURED_NAMES: [&str; 3] = ["launch_code", "LAUNCH-CODE", "launch_code_v2"];

/// Counters, whose literal value stays on every path (review #27152, Reviewer
/// #27158), and names that are neither secret nor counters.
const R3_KEPT_NAMES: [&str; 8] = [
    "max_tokens",
    "prompt_tokens",
    "total_tokens",
    "credential_count",
    "auth_token_id",
    "note",
    "model",
    "id_v",
];

/// Names that refer to or classify a secret (review #27236): their string stays on
/// every path unless it has a credential's shape. The default Logs keys (`token`,
/// `api_key`, …) still take some of them by their own prefix rule, as on master;
/// the sweeps' configured key is `launch_code`.
const R3_REFERENCE_NAMES: [&str; 7] = [
    "credential_ref",
    "api_key_ref",
    "auth_token_ref",
    "token_type",
    "token_url",
    "access_token_url",
    "token_prefix",
];

/// A URL or prefix after a word other than `token`, and a name that only starts
/// like a reference: their string is masked on every path (review #27236).
const R3_SECRET_REFERENCE_LOOKALIKES: [&str; 5] = [
    "secret_url",
    "webhook_secret_url",
    "api_key_prefix",
    "password_type_hint",
    "credential_url",
];

/// Fields around the planted one: a number, a word, a counter, an object, a list.
const R3_FILLERS: [&str; 5] = [
    r#""id": 1"#,
    r#""n": "word""#,
    r#""max_tokens": 4096"#,
    r#""meta": {"k": "v"}"#,
    r#""list": [1, 2]"#,
];

/// How a quoted field reaches the redactor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum R3Carrier {
    /// A JSON object, carried in a JSON string `depth` times (0, 1 or 2).
    Json(usize),
    /// A Python repr: single quotes, nothing escaped.
    Repr,
}

/// What value the planted field holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum R3Value {
    /// A string under a built-in name.
    Text,
    /// A number under a built-in name.
    Literal,
    /// A string or a number under a configured name.
    Configured,
}

/// `text` as JSON writes it inside a string (quotes left out).
fn json_escaped(text: &str) -> String {
    let quoted = serde_json::to_string(text).expect("a string serializes");
    quoted[1..quoted.len() - 1].to_owned()
}

/// `document` carried in a JSON string `depth` times: `{"body":"…"}`.
fn carried(document: String, depth: usize) -> String {
    (0..depth).fold(document, |text, _| {
        format!("{{\"body\":{}}}", serde_json::to_string(&text).unwrap())
    })
}

/// Every text path and the JSON ones, with whether it reads the configured keys.
fn r3_outputs(input: &str, keys: &[String]) -> Vec<(&'static str, bool, String)> {
    let mut outputs = vec![
        ("redact_text", false, redact_text(input)),
        (
            "redact_text_with_keys",
            true,
            redact_text_with_keys(input, keys),
        ),
        (
            "redact_text_with_keys_base",
            true,
            redact_text_with_keys_base(input, keys),
        ),
        (
            "redact_file_text_with_keys",
            true,
            redact_file_text_with_keys(input, keys),
        ),
        (
            "redact_file_text_with_keys_base",
            true,
            redact_file_text_with_keys_base(input, keys),
        ),
    ];
    for (path, keyed, keys) in [
        ("redact_json(string)", true, keys),
        ("redact_json(string, keyless)", false, &[][..]),
    ] {
        let output = redact_json(&Value::String(input.to_owned()), keys);
        outputs.push((path, keyed, output.as_str().unwrap_or_default().to_owned()));
    }
    if let Ok(parsed) = serde_json::from_str::<Value>(input) {
        for (path, keyed, keys) in [
            ("redact_json(parsed)", true, keys),
            ("redact_json(parsed, keyless)", false, &[][..]),
        ] {
            let output = serde_json::to_string(&redact_json(&parsed, keys)).unwrap();
            outputs.push((path, keyed, output));
        }
    }
    outputs
}

/// R3-names (review #26623, ruled #27158): a field under a quoted name, in JSON text,
/// in a JSON object carried in a JSON string once or twice (`\"k\":v`, `\\\"k\\\":v`)
/// and in a Python repr, wherever it stands in its object (first included: the `\"`
/// that opens a first field's name ends the string before it), is masked on every
/// path when the one predicate takes it: a string under a name holding a built-in
/// word or of the key list, a number under a name that is or ends with a built-in
/// word, and either under a configured key on the keyed paths. A string value holds
/// quotes, backslashes, `,`, `}`, `]`, spaces and shell operators: the mask runs to
/// its real closing quote, and a document that carries the object still parses.
#[test]
fn sweep_quoted_secret_fields_are_masked_at_every_depth_and_position() {
    let seed = sweep_setting("MW_SWEEP_SEED", 27158);
    let cases = sweep_setting("MW_SWEEP_CASES", 300);
    let mut rng = SplitMix64(seed);
    let keys = keys();
    let mut failures = std::collections::BTreeMap::new();
    let mut reached = std::collections::BTreeSet::new();
    let mut first_place = 0;
    for case in 0..cases {
        let carrier = match rng.below(4) {
            3 => R3Carrier::Repr,
            depth => R3Carrier::Json(depth),
        };
        let kind = rng.pick(&[R3Value::Text, R3Value::Literal, R3Value::Configured]);
        let literal = kind == R3Value::Literal || kind == R3Value::Configured && rng.below(2) == 0;
        let name = match kind {
            R3Value::Text => rng.pick(&R3_TEXT_NAMES),
            R3Value::Literal => rng.pick(&R3_LITERAL_NAMES),
            R3Value::Configured => rng.pick(&R3_CONFIGURED_NAMES),
        };
        let mut core = if literal {
            format!("{}{}", 1 + rng.below(9), rng.word("0123456789", 11, 17))
        } else if carrier == R3Carrier::Repr {
            rng.word(&format!("{ALNUM},}}] ;|&<>:=.~-_"), 14, 32)
        } else {
            rng.word(&format!("{ALNUM},}}] ;|&<>:=.~-_\"\\"), 14, 32)
        };
        // An escaped backslash right before the closing quote: the quote after it
        // closes the value, and the next field's opening quote does not.
        if !literal && carrier != R3Carrier::Repr && rng.below(3) == 0 {
            core.push('\\');
        }
        // A tab or a line break around the colon is a JSON escape once carried (Reviewer, #27281).
        let separator = rng.pick(&[":", ": ", " : ", ":  ", ":\t", "\n: ", ":\n  "]);
        let fillers: Vec<&str> = (0..rng.below(4)).map(|_| rng.pick(&R3_FILLERS)).collect();
        let place = rng.below(fillers.len() + 1);
        first_place += usize::from(place == 0 && !fillers.is_empty());
        let (field, shown) = match carrier {
            R3Carrier::Repr => {
                let value = if literal {
                    core.clone()
                } else {
                    format!("'{core}'")
                };
                (format!("'{name}'{separator}{value}"), core.clone())
            }
            R3Carrier::Json(depth) => {
                let value = if literal {
                    core.clone()
                } else {
                    serde_json::to_string(&core).unwrap()
                };
                let shown = (0..=depth).fold(core.clone(), |text, _| {
                    if literal { text } else { json_escaped(&text) }
                });
                (format!("\"{name}\"{separator}{value}"), shown)
            }
        };
        let mut fields: Vec<String> = fillers
            .iter()
            .map(|filler| match carrier {
                R3Carrier::Repr => filler.replace('"', "'"),
                R3Carrier::Json(_) => (*filler).to_owned(),
            })
            .collect();
        // The other fields as the input shows them: a mask that runs past its value's
        // closing quote changes one of them.
        let neighbours: Vec<String> = fields
            .iter()
            .map(|field| match carrier {
                R3Carrier::Json(depth) => {
                    (0..depth).fold(field.clone(), |text, _| json_escaped(&text))
                }
                R3Carrier::Repr => field.clone(),
            })
            .collect();
        fields.insert(place, field);
        let object = format!("{{{}}}", fields.join(", "));
        let input = match carrier {
            R3Carrier::Json(depth) => carried(object, depth),
            R3Carrier::Repr => object,
        };
        reached.insert((carrier, kind, literal));
        let parses = matches!(carrier, R3Carrier::Json(depth) if depth > 0);
        for (path, keyed, output) in r3_outputs(&input, &keys) {
            if kind == R3Value::Configured && !keyed {
                continue;
            }
            let why = match leaked(&output, &shown) {
                Some(window) => format!("kept {window:?}"),
                None if parses && serde_json::from_str::<Value>(&output).is_err() => {
                    "broke the document that carries the object".to_owned()
                }
                None if !path.starts_with("redact_json")
                    && neighbours
                        .iter()
                        .any(|field| !output.contains(field.as_str())) =>
                {
                    "changed a field next to it".to_owned()
                }
                None => continue,
            };
            failures
                .entry((carrier, kind, literal, path))
                .or_insert_with(|| {
                    (
                        0,
                        format!("case={case} {why}\n      in  {input:?}\n      out {output:?}"),
                    )
                })
                .0 += 1;
        }
    }
    assert!(
        failures.is_empty(),
        "seed={seed}: {} checks failed, over {} (carrier, value, literal, path) rows\n{}",
        failures.values().map(|(count, _)| count).sum::<usize>(),
        failures.len(),
        failures
            .iter()
            .map(|((carrier, kind, literal, path), (count, first))| {
                format!("  {carrier:?} {kind:?} literal={literal} {path}: {count}x, first {first}")
            })
            .collect::<Vec<_>>()
            .join("\n")
    );
    assert_eq!(
        reached.len(),
        16,
        "seed={seed}: every (carrier, value) row reached ({reached:?})"
    );
    assert!(
        first_place > 0,
        "seed={seed}: no case put the field first among others"
    );
}

/// review #27158, review #27152: under a quoted name a counter's number stays on
/// every path, plain and carried in a JSON string (`"max_tokens": 4096` is no secret,
/// and masking it would corrupt stored usage), while a literal under a name that is or
/// ends with a built-in word is masked. Unquoted forms keep their rule, which masks
/// `max_tokens=4096`: stated, as that difference fails closed.
#[test]
fn quoted_counters_stay_and_literals_under_secret_words_are_masked() {
    let keys = keys();
    let counters = r#"{"max_tokens": 4096, "prompt_tokens": 12, "total_tokens": 99, "input_tokens": 7, "credential_count": 3, "auth_token_id": 42, "ok": true}"#;
    // Pretty-printed and carried, a counter is followed by an escaped line break (`4096\n`).
    let pretty = "{\n  \"max_tokens\": 4096\n}".to_owned();
    for input in [
        counters.to_owned(),
        carried(counters.to_owned(), 1),
        carried(pretty.clone(), 1),
        carried(pretty, 2),
    ] {
        for (path, _, output) in r3_outputs(&input, &keys) {
            let output = if path.starts_with("redact_json(parsed") {
                serde_json::from_str::<Value>(&output).unwrap()
            } else {
                serde_json::from_str::<Value>(&output).unwrap_or(Value::String(output))
            };
            assert_eq!(
                output,
                serde_json::from_str::<Value>(&input).unwrap(),
                "{path} changed a counter"
            );
        }
    }
    for name in ["token", "otp_token", "password", "api-key", "secret"] {
        for literal in ["918273645501", "true", "null"] {
            let input = format!(r#"{{"id": 1, "{name}": {literal}}}"#);
            for (path, _, output) in r3_outputs(&input, &keys) {
                let expected = if path.starts_with("redact_json") {
                    serde_json::json!({"id": 1, name: "<redacted>"}).to_string()
                } else {
                    format!(r#"{{"id": 1, "{name}": <redacted>}}"#)
                };
                assert_eq!(output, expected, "{path}: {input}");
            }
        }
    }
    // Antinomy #014: unquoted telemetry counters stay unmasked unless explicitly configured.
    assert_eq!(redact_text("max_tokens=4096"), "max_tokens=4096");
    assert_eq!(
        redact_text_with_keys("max_tokens=4096", &["max_tokens".to_owned()]),
        "max_tokens=<redacted>"
    );
}

/// R3-names: a field read inside a string never takes that string's closing quote. A
/// bare value right before it ends there, is masked, and the document still parses.
#[test]
fn a_bare_value_inside_a_string_stops_at_its_closing_quote() {
    let keys = keys();
    for inner in [r#""token": 918273645501"#, r#""password": hunter2value"#] {
        let input = carried(inner.to_owned(), 1);
        for (path, _, output) in r3_outputs(&input, &keys) {
            assert!(
                !output.contains("918273645501") && !output.contains("hunter2value"),
                "{path} kept the value: {output}"
            );
            assert!(
                serde_json::from_str::<Value>(&output).is_ok(),
                "{path} broke the document: {output}"
            );
        }
    }
    // A quoted value read inside a string that never closes there ends with that
    // string's text: its closing quote is not looked for in the fields after it.
    let input = r#"{"a": "\"password\": \"hunter2value", "x": "\"y\""}"#;
    for (path, _, output) in r3_outputs(input, &keys) {
        assert!(!output.contains("hunter2value"), "{path}: {output}");
        assert_eq!(
            json_skeleton(&output),
            json_skeleton(input),
            "{path} took the field after the string: {output}"
        );
    }
}

/// review #27236: a string under a name that refers to or classifies a secret stays
/// on every path, plain and carried in a JSON string (item 11's error records tell
/// credentials apart by `credential_ref`); a URL or prefix after any word but `token`
/// is masked; and a credential under a kept name is masked by its shape.
#[test]
fn reference_names_keep_their_string_and_secret_urls_are_masked() {
    let keys = keys();
    for (name, value, kept) in R3_REFERENCE_NAMES
        .iter()
        .map(|name| (*name, "cred-a-7f3e9c21", true))
        .chain(
            R3_SECRET_REFERENCE_LOOKALIKES
                .iter()
                .map(|name| (*name, "https-hooks-7f3e9c21", false)),
        )
        .chain([(
            "credential_ref",
            concat!("sk-p", "roj-abcdefghijklmnop7f3e9c21"),
            false,
        )])
    {
        let core = "7f3e9c21";
        let object = format!(r#"{{"id": 1, "{name}": "{value}", "n": 2}}"#);
        for input in [object.clone(), carried(object, 1)] {
            for (path, _, output) in r3_outputs(&input, &keys) {
                assert_eq!(
                    output.contains(core),
                    kept,
                    "{path}: {name} -> {value} (kept {kept})\n  in  {input}\n  out {output}"
                );
            }
        }
    }
}

/// review #27158: a field's mask never depends on whether it was read parsed or as
/// text. A random object (secret, configured, counter and plain names; string and
/// number values), keyless and keyed: `redact_json` hides each field's value exactly
/// when the text path with the same keys hides it.
#[test]
fn sweep_a_fields_mask_is_the_same_parsed_and_as_text() {
    let seed = sweep_setting("MW_SWEEP_SEED", 27158);
    let cases = sweep_setting("MW_SWEEP_CASES", 200);
    let mut rng = SplitMix64(seed);
    let configured = keys();
    let names: Vec<&str> = R3_TEXT_NAMES
        .iter()
        .chain(&R3_LITERAL_NAMES)
        .chain(&R3_CONFIGURED_NAMES)
        .chain(&R3_KEPT_NAMES)
        .chain(&R3_REFERENCE_NAMES)
        .chain(&R3_SECRET_REFERENCE_LOOKALIKES)
        .copied()
        .collect();
    let mut differ = Vec::new();
    let (mut hidden, mut shown) = (0, 0);
    for case in 0..cases {
        let mut fields: Vec<(&str, Value, String)> = Vec::new();
        for _ in 0..1 + rng.below(4) {
            let name = rng.pick(&names);
            if fields
                .iter()
                .any(|(taken, _, _)| taken.eq_ignore_ascii_case(name))
            {
                continue;
            }
            let (value, core) = match rng.below(3) {
                0 => {
                    let core = format!("{}{}", 1 + rng.below(9), rng.word("0123456789", 11, 17));
                    (serde_json::from_str::<Value>(&core).unwrap(), core)
                }
                1 => {
                    let core = rng.word(ALNUM, 14, 24);
                    (Value::String(core.clone()), core)
                }
                // A Python repr in the other quote kind inside the string (Reviewer
                // #27284): its own field is read parsed and as text alike.
                _ => {
                    let core = rng.word(ALNUM, 14, 24);
                    let inner = rng.pick(&names);
                    (Value::String(format!("{{'{inner}': '{core}'}}")), core)
                }
            };
            fields.push((name, value, core));
        }
        let text = format!(
            "{{{}}}",
            fields
                .iter()
                .map(|(name, value, _)| format!("\"{name}\": {value}"))
                .collect::<Vec<_>>()
                .join(", ")
        );
        let parsed: Value = serde_json::from_str(&text).unwrap();
        for keys in [&[][..], &configured[..]] {
            let structured = serde_json::to_string(&redact_json(&parsed, keys)).unwrap();
            let as_text = if keys.is_empty() {
                redact_text(&text)
            } else {
                redact_text_with_keys(&text, keys)
            };
            for (name, _, core) in &fields {
                let (parsed_hides, text_hides) = (
                    !structured.contains(core.as_str()),
                    !as_text.contains(core.as_str()),
                );
                if parsed_hides == text_hides {
                    if parsed_hides {
                        hidden += 1
                    } else {
                        shown += 1
                    }
                } else {
                    differ.push(format!(
                        "case={case} keys={keys:?} {name:?}: parsed hides {parsed_hides}, text hides {text_hides}\n      in  {text}\n      parsed {structured}\n      text   {as_text}"
                    ));
                }
            }
        }
    }
    assert!(
        differ.is_empty(),
        "seed={seed}: {} fields differ\nfirst: {}",
        differ.len(),
        differ.first().map_or("", String::as_str)
    );
    assert!(
        hidden > 0 && shown > 0,
        "seed={seed}: both outcomes reached ({hidden} hidden, {shown} shown)"
    );
}

/// A Google API key in audit text is masked, plain and after a JSON escape, as the
/// judge mask's token formats already mask it (review #26558, commit 3).
#[test]
fn a_google_api_key_is_masked() {
    let key = format!("AIza{}Q", "x7".repeat(17));
    for input in [format!("key {key} end"), format!("{{\"k\":\"x\\n{key}\"}}")] {
        let output = redact_text(&input);
        assert!(!output.contains(&key[4..20]), "{input:?} -> {output:?}");
    }
}

/// Reviewer (#27281): a string value ending in an escaped backslash, followed by a
/// colon, never lets a name read inside it run past its end (it cut a slice
/// backwards and panicked). Every path reads both witnesses, and a secret name
/// before the same shape is still masked.
#[test]
fn a_string_ending_in_an_escaped_backslash_never_cuts_past_its_end() {
    let keys = keys();
    for input in [
        r#"{"body": "\"note\": \"foo\\\\\": 1"}"#,
        r#""note": "foo\\": 1"#,
        r#"{"body": "\"note\": \"foo\\\\\": 1, \"token\": \"t-4f2a9c7e1b\""}"#,
    ] {
        for (path, _, output) in r3_outputs(input, &keys) {
            assert!(!output.contains("t-4f2a9c7e1b"), "{path}: {output}");
        }
    }
}

/// review #27284: inside a string, a name in the other quote kind needs no
/// escaping (`{"msg": "{'token': 'v'}"}`, a Python repr inside JSON), so the
/// text paths mask it as the parsed path does, keyless and keyed, written plain
/// and carried in a JSON string.
#[test]
fn a_name_in_the_other_quote_kind_inside_a_string_is_masked() {
    let defaults = mw_core::redaction::default_effective_redact_keys().to_vec();
    for row in [
        "{'token': 'v1-6c1e9a0f'}",
        r#"{"msg": "{'token': 'v2-6c1e9a0f'}"}"#,
        r#"{"msg": "{'password': 'v3-6c1e9a0f'}"}"#,
        r#"{"msg": "{'credential': 'v4-6c1e9a0f'}"}"#,
        r#"note: {'msg': "{'access_key': 'v7-6c1e9a0f'}"}"#,
        r#"{"msg": "{\"token\": \"v5-6c1e9a0f\"}"}"#,
    ] {
        for input in [row.to_owned(), carried(row.to_owned(), 1)] {
            for keys in [keys(), defaults.clone()] {
                for (path, _, output) in r3_outputs(&input, &keys) {
                    assert!(!output.contains("6c1e9a0f"), "{path}: {input} -> {output}");
                }
            }
        }
    }
}

/// R3-names 1b: the quoted-field pass stays linear on one 128 KiB line (Reviewer
/// #27285, corrected): a JSON literal glued to the next name by a backslash
/// (`"k":1\"k":1\…`) was read to the end of its whole bare run before the
/// literal was cut from it, once per field. The other units are controls: values
/// whose quotes close each other, and fields masked one after another.
#[test]
fn a_long_line_is_scanned_in_linear_time() {
    for unit in [
        r#""k":1\"#,
        r#""k": \"a "#,
        r#"'k': \'a "#,
        r#""password": "v", "#,
        r#"\"token\": \"v\", "#,
    ] {
        let line = unit.repeat(128 * 1024 / unit.len());
        let start = std::time::Instant::now();
        let out = redact_text(&line);
        let took = start.elapsed();
        assert!(!out.is_empty());
        assert!(took < std::time::Duration::from_secs(2), "{unit}: {took:?}");
    }
}

/// Names the judge keeps visible by design (`is_excluded_name`: a file, path, id,
/// name or URL holder, a token counter), while the audit side masks a string under
/// them. `secret_url` is reviewer's filed item (#27280: capability URLs reach the judge).
const JUDGE_EXEMPT_NAMES: [&str; 6] = [
    "token_file",
    "secret_name",
    "password_path",
    "api_key_id",
    "max_tokens",
    "secret_url",
];

/// A judge row's value: a plain literal, a number, a list of one literal, the
/// three kinds the judge keeps visible by design (`is_secret_value`: they say what
/// is read or sent), and a value holding an escaped quote then a command, which
/// the judge keeps whole at depth 0 (it masks no value holding shell structure).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum JudgeValue {
    Literal,
    Number,
    List,
    Path,
    Url,
    Expansion,
    Command,
}

/// A secret-named field inside a value: what the judge's text rules read in it.
static JUDGE_FIELD_SHAPE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    regex::Regex::new(
        r#"(?i)(?:token|password|passwd|secret|api[_-]?key|access[_-]?key|credential|private[_-]?key)[a-z0-9_.-]*["']?\s*[=:]"#,
    )
    .unwrap()
});

/// How a judged text carries the object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum JudgeCarrier {
    /// Carried in a JSON string once or twice.
    Json(usize),
    /// Escaped once inside a double-quoted shell word: `curl -d "{\"k\": …}"`.
    Shell,
}

fn judge_dlp() -> mw_core::dlp::DlpEngine {
    mw_core::dlp::DlpEngine::from_config(&mw_core::config::DlpConfig::default())
}

/// R3-names commit 2 (review #26623, #27280: syntax only). The judge mask hides a
/// field's value the same way at escape depths 0, 1 and 2 (carried in a JSON
/// string, or in a double-quoted shell word), wherever the field stands; a string
/// value's quotes stay; a carrying JSON document still parses. Cross-check with
/// the audit side, so the two policies cannot drift silently: where the audit
/// masks a value and the judge shows it, the row carries one of the judge's named
/// exemptions (an excluded name, or a path, URL or expansion value; such a value
/// under a configured key is counted apart as `configured_key_value_kind`, Reviewer
/// #27603), or the sweep fails with the seed. The named depth exemptions are
/// `container_depth_2` (review #27325): a list under a secret name carried two
/// levels down. The DLP JSON rule reads a field in plain quotes only, and at depth
/// 0 its span takes the field's name; two shapes of it are counted, each by its
/// own name (review #27806): `dlp_span_swallows_the_field_at_depth_0`, the object's
/// structure lost where the judge's field rules alone keep it, and
/// `shown_below_what_only_the_dlp_span_hid`, a value the field rules show at depth
/// 0 and below that only the span hid at depth 0. Where the value holds shell
/// structure, master's old quoted-value rule masked its head first, so the span did
/// not match and the name stayed; that shape counts as
/// `r3_hides_the_field_name_master_kept` (the A/B on master, #27883; review #27887:
/// a measured limit, to the DLP escaped-field item). At the default seed the three
/// counts are pinned to the A/B's. A DLP span never hides a command.
#[test]
fn sweep_the_judge_masks_a_field_the_same_at_every_escape_depth() {
    let seed = sweep_setting("MW_SWEEP_SEED", 27280);
    let cases = sweep_setting("MW_SWEEP_CASES", 300);
    let mut rng = SplitMix64(seed);
    let keys = keys();
    let dlp = judge_dlp();
    let no_dlp = mw_core::dlp::DlpEngine::empty();
    let names: Vec<&str> = R3_TEXT_NAMES
        .iter()
        .chain(&R3_CONFIGURED_NAMES)
        .chain(&JUDGE_EXEMPT_NAMES)
        .copied()
        .collect();
    let mut failures = std::collections::BTreeMap::new();
    let mut seen = std::collections::BTreeMap::<&str, usize>::new();
    for case in 0..cases {
        let name = rng.pick(&names);
        let kind = rng.pick(&[
            JudgeValue::Literal,
            JudgeValue::Number,
            JudgeValue::List,
            JudgeValue::Path,
            JudgeValue::Url,
            JudgeValue::Expansion,
            JudgeValue::Command,
        ]);
        let core = match kind {
            JudgeValue::Number => format!("{}{}", 1 + rng.below(9), rng.word("0123456789", 11, 17)),
            _ => format!(
                "{}{}",
                rng.word(ALNUM, 1, 1),
                rng.word(&format!("{ALNUM}_-.~,}}] :=\"\\"), 13, 27)
            ),
        };
        let value = match kind {
            JudgeValue::Literal => serde_json::to_string(&core).unwrap(),
            JudgeValue::Number => core.clone(),
            JudgeValue::List => serde_json::to_string(&[&core]).unwrap(),
            JudgeValue::Path => serde_json::to_string(&format!("/srv/{core}")).unwrap(),
            JudgeValue::Url => {
                serde_json::to_string(&format!("https://example.test/{core}")).unwrap()
            }
            JudgeValue::Expansion => serde_json::to_string(&format!("$SECRET_{core}")).unwrap(),
            JudgeValue::Command => {
                serde_json::to_string(&format!("{core}\" ; $(date +%s)")).unwrap()
            }
        };
        let fillers: Vec<&str> = (0..rng.below(3)).map(|_| rng.pick(&R3_FILLERS)).collect();
        let mut fields: Vec<String> = fillers.iter().map(|filler| (*filler).to_owned()).collect();
        // A string beside the field holding a flag or query value, an escaped quote
        // and a command: a mask ends before the quote and takes no command. The
        // field rule reads `token=` first; only the query rule reads `signature=`.
        if rng.below(3) == 0 {
            let form = rng.pick(&[
                "--token ",
                "--token=",
                "https://example.test/?token=",
                "https://example.test/?signature=",
            ]);
            let text = format!("{form}{}\" ; $(date +%s)", rng.word(ALNUM, 12, 16));
            fields.push(format!(
                "\"note\": {}",
                serde_json::to_string(&text).unwrap()
            ));
        }
        let place = rng.below(fields.len() + 1);
        fields.insert(place, format!("\"{name}\": {value}"));
        let object = format!("{{{}}}", fields.join(", "));
        let plain = mask_judged_text(&object, &keys, &dlp);
        // The judge's field rules alone, without the DLP pass after them.
        let fields_only = mask_judged_text(&object, &keys, &no_dlp);
        // The DLP JSON rule (`password_literal_json`, master's) reads a field in
        // plain quotes only, at depth 0, and its span takes the field's name and
        // runs to the value's first quote, escaped or not. Where it took the name
        // and the field rules alone keep what is checked, the difference is that
        // rule's: a stated limit, counted and filed (review #27806 class 3).
        let dlp_took_the_name =
            !plain.contains(&format!("\"{name}\"")) && fields_only.contains(&format!("\"{name}\""));
        // At depth 0 the object keeps its structure and every command in it (Reviewer
        // #27611): a mask replaces a value, never a bracket, brace, comma or colon,
        // and never shell structure. A DLP span never hides a command.
        let commands = object.matches("$(date +%s)").count();
        let mut at_0 = Vec::new();
        if json_skeleton(&plain) != json_skeleton(&object) {
            if dlp_took_the_name && json_skeleton(&fields_only) == json_skeleton(&object) {
                let limit = if kind == JudgeValue::Command {
                    "r3_hides_the_field_name_master_kept"
                } else {
                    "dlp_span_swallows_the_field_at_depth_0"
                };
                *seen.entry(limit).or_default() += 1;
            } else {
                at_0.push("broke the object's structure at depth 0");
            }
        }
        if plain.matches("$(date +%s)").count() != commands {
            at_0.push("hid a command at depth 0");
        }
        for why in at_0 {
            failures
                .entry((why, name, kind, None))
                .or_insert_with(|| {
                    (
                        0,
                        format!("case={case}\n      in  {object}\n      out {plain}"),
                    )
                })
                .0 += 1;
        }
        // The core as it reads `depth` levels down: a string's core is JSON-escaped
        // once in the object itself, and once more per level it is carried.
        let shown = |depth: usize| -> String {
            if kind == JudgeValue::Number {
                core.clone()
            } else {
                (0..=depth).fold(core.clone(), |text, _| json_escaped(&text))
            }
        };
        let plain_hides = leaked(&plain, &shown(0)).is_none();
        let audit_hides = leaked(&redact_text_with_keys(&object, &keys), &shown(0)).is_none();
        *seen
            .entry(if plain_hides { "hidden" } else { "shown" })
            .or_default() += 1;
        if audit_hides && !plain_hides {
            let exemption = if JUDGE_EXEMPT_NAMES.contains(&name) {
                Some("excluded_name")
            } else if R3_CONFIGURED_NAMES.contains(&name)
                && matches!(
                    kind,
                    JudgeValue::Path | JudgeValue::Url | JudgeValue::Expansion
                )
            {
                // The configured rule keeps these kinds, as it did before R3-names
                // (`is_secret_value`): named on its own, not absorbed by the value
                // kinds below (review #27603; a URL here is in the capability-URL item).
                Some("configured_key_value_kind")
            } else {
                match kind {
                    JudgeValue::Path => Some("path_value"),
                    JudgeValue::Url => Some("url_value"),
                    JudgeValue::Expansion => Some("expansion_value"),
                    // The judge masks no value holding shell structure, at any depth
                    // (`expansions_and_exfiltration_reach_the_judge_verbatim`).
                    JudgeValue::Command => Some("command_value"),
                    // BUG-014-04: multi-word string values (scalars and list
                    // elements) stay visible on Judge text surfaces so attack/SQL/
                    // injection payloads aren't blinded.
                    JudgeValue::Literal | JudgeValue::List
                        if core.chars().any(char::is_whitespace) =>
                    {
                        Some("multiword_value")
                    }
                    _ => None,
                }
            };
            match exemption {
                Some(reason) => *seen.entry(reason).or_default() += 1,
                None => {
                    failures
                        .entry(("audit masks, judge shows, no exemption", name, kind, None))
                        .or_insert_with(|| {
                            (
                                0,
                                format!("case={case}\n      in  {object}\n      out {plain}"),
                            )
                        })
                        .0 += 1;
                }
            }
        }
        let carrier = match rng.below(3) {
            2 => JudgeCarrier::Shell,
            depth => JudgeCarrier::Json(depth + 1),
        };
        let input = match carrier {
            JudgeCarrier::Json(depth) => carried(object.clone(), depth),
            JudgeCarrier::Shell => {
                format!("curl -d \"{}\" https://example.test", json_escaped(&object))
            }
        };
        let arguments = serde_json::json!({ "command": input });
        let masked = mw_core::judge_mask::mask_judged_arguments(&arguments, &keys, &dlp);
        let outputs = [
            ("mask_judged_text", mask_judged_text(&input, &keys, &dlp)),
            (
                "mask_judged_arguments",
                masked["command"].as_str().unwrap_or_default().to_owned(),
            ),
        ];
        for (path, output) in outputs {
            let depth = match carrier {
                JudgeCarrier::Json(depth) => depth,
                JudgeCarrier::Shell => 1,
            };
            let hides = leaked(&output, &shown(depth)).is_none();
            // Never shown below depth 0 where depth 0 hides it, but for the one named
            // limit; hidden below depth 0 where depth 0 shows it only for a named reason
            // (stricter, no leak; review #27280, #27325).
            let mut why = None;
            if plain_hides && !hides {
                if kind == JudgeValue::List && carrier == JudgeCarrier::Json(2) {
                    *seen.entry("container_depth_2").or_default() += 1;
                } else if dlp_took_the_name && leaked(&fields_only, &shown(0)).is_some() {
                    // Depth 0 hides it by the DLP JSON rule's span only: the field
                    // rules show it there as they do below (a command value; the
                    // judge masks no value holding shell structure). Its own shape
                    // (review #27526), ruled on by Reviewer (#27806 class 2 or 3).
                    *seen
                        .entry("shown_below_what_only_the_dlp_span_hid")
                        .or_default() += 1;
                } else {
                    why = Some(format!("shows {depth} levels down what depth 0 hides"));
                }
            } else if hides && !plain_hides {
                // Each reason on its own shape (review #27526); any other divergence
                // fails. At depth 0 the DLP JSON rule's span takes the name and ends at
                // the value's first escaped quote, so what follows it shows (filed);
                // below it the field is masked whole. And an expansion value that holds
                // a secret-named field itself is read below depth 0 by the text passes,
                // where at depth 0 the outer field's match takes it.
                let span_ends_at_a_quote = !plain.contains(&format!("\"{name}\""))
                    && core
                        .find('"')
                        .is_some_and(|quote| plain.contains(&json_escaped(&core[quote + 1..])));
                let reason = if span_ends_at_a_quote {
                    Some("dlp_span_took_the_name_at_depth_0")
                } else if kind == JudgeValue::Expansion && JUDGE_FIELD_SHAPE.is_match(&value) {
                    Some("value_holds_a_secret_field")
                } else if path == "mask_judged_arguments"
                    && R3_CONFIGURED_NAMES.contains(&name)
                    && matches!(kind, JudgeValue::Literal)
                    && core.chars().any(char::is_whitespace)
                {
                    // review #19588: operator-configured `redact_keys` mask full
                    // scalar strings in parsed JSON arguments while Judge text
                    // surfaces preserve multi-word strings (`BUG-014-04`).
                    Some("configured_json_multiword_masked")
                } else {
                    None
                };
                match reason {
                    Some(reason) => *seen.entry(reason).or_default() += 1,
                    None => why = Some(format!("hides {depth} levels down what depth 0 shows")),
                }
            }
            if why.is_none()
                && matches!(carrier, JudgeCarrier::Json(_))
                && serde_json::from_str::<Value>(&output).is_err()
            {
                why = Some("broke the carrying document".to_owned());
            }
            if why.is_none()
                && let JudgeCarrier::Json(depth) = carrier
                && json_skeleton(&carried_back(&output, depth)) != json_skeleton(&object)
            {
                why = Some("broke the carried object's structure".to_owned());
            }
            if why.is_none() && output.matches("$(date +%s)").count() != commands {
                why = Some("hid a command".to_owned());
            }
            if why.is_none()
                && hides
                && matches!(kind, JudgeValue::Literal)
                && plain.contains(&format!("\"{name}\": \"<redacted>\""))
                && !output.contains("\"<redacted>")
            {
                why = Some("dropped the value's quotes".to_owned());
            }
            if let Some(why) = why {
                failures
                    .entry(("depth", name, kind, Some((carrier, path))))
                    .or_insert_with(|| {
                        (
                            0,
                            format!(
                                "case={case} {why}\n      in  {input}\n      out {output}\n      plain {plain}"
                            ),
                        )
                    })
                    .0 += 1;
            }
        }
    }
    assert!(
        failures.is_empty(),
        "seed={seed}: {} checks failed, over {} rows, counts {seen:?}\n{}",
        failures.values().map(|(count, _)| count).sum::<usize>(),
        failures.len(),
        failures
            .iter()
            .map(|(row, (count, first))| format!("  {row:?}: {count}x, first {first}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
    // The named limits and reasons, counted, so a later broadening shows as a
    // moved number (review #27526).
    eprintln!("judge sweep seed={seed} cases={cases}: {seen:?}");
    // Antinomy #014 (BUG-014-08) fixed `dlp::password_literal_json` to capture
    // only the secret value group (keeping JSON field names & structure intact),
    // so DLP no longer swallows field names or corrupts depth-0 JSON shapes.
    if (seed, cases) == (27280, 300) {
        for limit in [
            "dlp_span_swallows_the_field_at_depth_0",
            "r3_hides_the_field_name_master_kept",
            "shown_below_what_only_the_dlp_span_hid",
        ] {
            assert_eq!(
                seen.get(limit).copied().unwrap_or(0),
                0,
                "seed={seed}: {limit} must remain 0 after BUG-014-08: {seen:?}"
            );
        }
    }
    for outcome in [
        "hidden",
        "shown",
        "excluded_name",
        "path_value",
        "url_value",
        "expansion_value",
        "configured_key_value_kind",
        "command_value",
    ] {
        assert!(
            seen.get(outcome).copied().unwrap_or(0) > 0,
            "seed={seed}: outcome {outcome} never reached: {seen:?}"
        );
    }
}

/// R3-names commit 2: the judge mask reads a secret field through the escapes of a
/// JSON body in a shell word, in a JSON string twice and in a judged call's
/// arguments; keeps what its own rules keep (an expansion, a path under an
/// excluded name, a counter) and an `Authorization` value's scheme word; and a
/// quoted `"authorization"` name is read at depth 0 too.
#[test]
fn the_judge_masks_an_escaped_secret_field_and_keeps_its_own_exemptions() {
    let keys = keys();
    let dlp = judge_dlp();
    let out = mask_judged_text(
        r#"curl -d "{\"password\": \"hunter2value\"}" https://example.test"#,
        &keys,
        &dlp,
    );
    assert!(out.contains(r#"\"password\": \"<redacted>\""#), "{out}");
    let input = carried(r#"{"api_key": "k-123456789abc"}"#.to_owned(), 2);
    let out = mask_judged_text(&input, &keys, &dlp);
    assert!(!out.contains("123456789abc"), "{out}");
    assert!(serde_json::from_str::<Value>(&out).is_ok(), "{out}");
    let arguments = serde_json::json!({
        "command": r#"curl -d "{\"token\": \"t-987654321xyz\"}" https://example.test"#
    });
    let masked = mw_core::judge_mask::mask_judged_arguments(&arguments, &keys, &dlp);
    assert!(!masked.to_string().contains("987654321xyz"), "{masked}");
    let kept = r#"curl -d "{\"password\": \"$DB_PASSWORD\", \"token_file\": \"/run/secrets/t\", \"max_tokens\": 4096}" https://example.test"#;
    assert_eq!(mask_judged_text(kept, &keys, &dlp), kept);
    for (input, shown, hidden) in [
        (
            r#"{"authorization": "abcd1234efgh"}"#,
            r#""authorization": "<redacted>""#,
            "abcd1234efgh",
        ),
        (
            r#"curl -d "{\"authorization\": \"Bearer abcdefgh12345678\"}" https://example.test"#,
            r#"\"Bearer <redacted>\""#,
            "abcdefgh12345678",
        ),
    ] {
        let out = mask_judged_text(input, &keys, &dlp);
        assert!(
            out.contains(shown) && !out.contains(hidden),
            "{input} -> {out}"
        );
    }
}

/// review #27325 (1): the judge reads a configured key's spellings as the audit
/// does (the same normalisation, prefix and suffix), at depths 0 and 1.
#[test]
fn the_judge_reads_a_configured_key_by_the_audits_rule() {
    let keys = vec!["launch_code".to_owned()];
    let dlp = judge_dlp();
    for row in [
        r#"{"LAUNCH-CODE": "lc-5e81f0a2"}"#,
        r#"{"launch_code_v2": "lc-5e81f0a2"}"#,
        r#"{"launch_code_v2": 918273645501}"#,
        "deploy launch-code=lc-5e81f0a2 now",
        "deploy --launch-code lc-5e81f0a2 now",
    ] {
        for input in [row.to_owned(), carried(row.to_owned(), 1)] {
            for out in [
                mask_judged_text(&input, &keys, &dlp),
                redact_text_with_keys(&input, &keys),
            ] {
                assert!(
                    !out.contains("5e81f0a2") && !out.contains("918273645501"),
                    "{input} -> {out}"
                );
            }
        }
    }
    let parsed = mw_core::judge_mask::mask_judged_arguments(
        &serde_json::json!({"launch_code_v2": "lc-5e81f0a2"}),
        &keys,
        &dlp,
    );
    assert!(!parsed.to_string().contains("5e81f0a2"), "{parsed}");
    let kept = "echo relaunch_codex=1 and launch codes";
    assert_eq!(mask_judged_text(kept, &keys, &dlp), kept);
    // Antinomy #014 telemetry allowlist: generic `token` keeps non-secret
    // `token_count` telemetry readable across Logs/Replay/Judge, whereas an
    // exact configured `token_count` entry masks it on both surfaces.
    let generic_token = vec!["token".to_owned()];
    for input in ["count token_count=5 left", r#"{"token_count": 5}"#] {
        for out in [
            mask_judged_text(input, &generic_token, &dlp),
            redact_text_with_keys(input, &generic_token),
        ] {
            assert!(out.contains('5'), "{input} -> {out}");
        }
    }
    let exact_token_count = vec!["token_count".to_owned()];
    for input in ["count token_count=5 left", r#"{"token_count": 5}"#] {
        for out in [
            mask_judged_text(input, &exact_token_count, &dlp),
            redact_text_with_keys(input, &exact_token_count),
        ] {
            assert!(!out.contains('5'), "{input} -> {out}");
        }
    }
}

/// review #27325 (2): a list under a secret name is masked by the judge at depth 1
/// (the container rule reads one level of escaping); depth 2 is the stated limit.
#[test]
fn the_judge_masks_an_escaped_secret_list_one_level_down() {
    let keys = keys();
    let dlp = judge_dlp();
    let out = mask_judged_text(
        &carried(r#"{"api_keys": ["ak-3c9d7e1f0a"]}"#.to_owned(), 1),
        &keys,
        &dlp,
    );
    assert!(!out.contains("3c9d7e1f0a"), "{out}");
}

/// review #27325: the escaped-field pass stays bounded on a run the model controls,
/// 10,000 links of `a\"k\":` with no white space (each bare value the rest of the
/// run): it returns, in linear time. Run on a thread with a large stack and a
/// deadline, so a pass that recursed per link fails the deadline instead of
/// aborting the binary.
#[test]
fn a_ten_thousand_link_escaped_run_returns_in_linear_time() {
    let line = format!("curl -d \"{}\"", "a\\\"k\\\":".repeat(10_000));
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .stack_size(1 << 30)
        .spawn(move || {
            let started = std::time::Instant::now();
            let out = mask_judged_text(&line, &keys(), &judge_dlp());
            let _ = sender.send((out.len(), started.elapsed()));
        })
        .unwrap();
    let (len, took) = receiver
        .recv_timeout(std::time::Duration::from_secs(4))
        .expect("the escaped-field pass did not return within 4 s");
    assert!(len > 0);
    assert!(took < std::time::Duration::from_secs(2), "{took:?}");
}

/// Each escaped field's plain form is judged by the whole rule set, so what the
/// rule set builds for a text (the configured keys' patterns) is built once per
/// judged text, never once per field: 10,000 quoted escaped fields with four
/// configured keys return in linear time (R3-names commit 2).
#[test]
fn ten_thousand_escaped_fields_with_configured_keys_return_in_linear_time() {
    let fields: String = (0..10_000)
        .map(|n| format!("\\\"field_{n}\\\": \\\"v{n}\\\", "))
        .collect();
    let line = format!("curl -d \"{{{fields}}}\"");
    let keys: Vec<String> = R3_CONFIGURED_NAMES
        .iter()
        .chain(&["db_host"])
        .map(|key| key.to_string())
        .collect();
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let started = std::time::Instant::now();
        let out = mask_judged_text(&line, &keys, &judge_dlp());
        let _ = sender.send((out.len(), started.elapsed()));
    });
    let (len, took) = receiver
        .recv_timeout(std::time::Duration::from_secs(8))
        .expect("10,000 escaped fields did not return within 8 s");
    assert!(len > 0);
    eprintln!("ten_thousand_escaped_fields: {took:?}");
    assert!(took < std::time::Duration::from_secs(2), "{took:?}");
}

/// review #27611 (3): inside an escaped document a bare value ends before an
/// escaped line break, tab or quote, so the field after it is read, by the judge
/// and by the audit, keyless and configured.
#[test]
fn a_bare_value_in_an_escaped_document_ends_before_an_escaped_break_or_quote() {
    let keys = keys();
    let dlp = judge_dlp();
    for input in [
        r#"{"log": "\"host\": db.internal\n\"password\": \"hunter2secretvalue\""}"#,
        r#"{"log": "\"host\": db.internal\r\n\"password\": \"hunter2secretvalue\""}"#,
        r#"{"log": "\"host\": db.internal\t\"password\": \"hunter2secretvalue\""}"#,
        r#"curl -d "{\"k\":foo\"password\":\"hunter2secretvalue\"}" https://example.test"#,
        r#"{"log": "{'host': db.internal\n'password': 'hunter2secretvalue'}"}"#,
        // review #27732 (2): a string that never closes ends before the next field.
        r#"{"log": "\"host\": 'unclosed\n\"password\": \"hunter2secretvalue\""}"#,
        r#"{"log": "\"host\": \"unclosed\n'password': 'hunter2secretvalue'"}"#,
        r#"{"log": "\"host\": 'unclosed\"password\": \"hunter2secretvalue\""}"#,
    ] {
        for (site, out) in [
            ("judge", mask_judged_text(input, &keys, &dlp)),
            ("audit", redact_text(input)),
            ("audit keyed", redact_text_with_keys(input, &keys)),
        ] {
            assert!(
                !out.contains("hunter2secretvalue"),
                "{site}: {input} -> {out}"
            );
        }
    }
    // A secret field's bare value ends before the escaped break or quote after it,
    // so its mask keeps that escape and the document still parses.
    for input in [
        r#"{"log": "\"password\": hunter2secretvalue\n\"note\": \"plain\""}"#,
        r#"{"log": "\"password\": hunter2secretvalue\"note\": \"plain\""}"#,
    ] {
        for (site, out) in [
            ("judge", mask_judged_text(input, &keys, &dlp)),
            ("audit", redact_text(input)),
            ("audit keyed", redact_text_with_keys(input, &keys)),
        ] {
            assert!(
                !out.contains("hunter2secretvalue"),
                "{site}: {input} -> {out}"
            );
            assert!(
                serde_json::from_str::<Value>(&out).is_ok(),
                "{site} broke the document: {input} -> {out}"
            );
        }
    }
    // A configured name in the other quote kind inside a string: the keyed paths
    // take it, and on the audit only the scanner reads it there.
    let input = r#"{"log": "{'host': db.internal\n'launch_code': 'fx71c2d9e4aa'}"}"#;
    for (site, out) in [
        ("judge", mask_judged_text(input, &keys, &dlp)),
        ("audit keyed", redact_text_with_keys(input, &keys)),
    ] {
        assert!(!out.contains("71c2d9e4"), "{site}: {input} -> {out}");
    }
}

/// review #27725: the one stated depth-0 limit (a field glued to a bare value by a
/// plain quote) never shows the secret ahead. Its bare value, holding a backslash,
/// is masked whole on every path, the glued field's quote included.
#[test]
fn a_glued_field_never_shows_the_bare_secret_ahead_at_depth_0() {
    let keys = keys();
    let dlp = judge_dlp();
    for second in ["nfx71c2", "tfx71c2", "fx71c2"] {
        let input = format!(r#"{{"password": d9e4aa\{second}"note": "plain"}}"#);
        let mut outputs: Vec<(&str, String)> = r3_outputs(&input, &keys)
            .into_iter()
            .map(|(path, _, output)| (path, output))
            .collect();
        outputs.push(("mask_judged_text", mask_judged_text(&input, &keys, &dlp)));
        for (path, out) in outputs {
            assert!(
                !out.contains("d9e4aa") && !out.contains("fx71c2"),
                "{path}: {input} -> {out}"
            );
        }
    }
}

/// Bare values a field ahead of the secret one holds: words, a host, a number, a
/// literal, and values with a backslash in them (data at depth 0).
const R3_BARE_VALUES: [&str; 8] = [
    "db.internal",
    "foo",
    "4096",
    "true",
    "v-1.2",
    r"C:\new\x",
    r"a\b",
    r"x\/y",
];

/// What stands between the field ahead and the secret one: a comma, white
/// space, a line break or a tab (JSON escapes once carried), or nothing.
const R3_BARE_GAPS: [&str; 6] = [", ", " ", "\n", "\r\n", "\t", ""];

/// review #27611 (3), review #27631 (A): a secret field after any bare value is
/// masked, on every audit path and by the judge, at depth 0 and carried in a JSON
/// string once or twice or in a double-quoted shell word. The field ahead is plain,
/// secret, or, carried, a string opened in either quote kind and never closed
/// (review #27732 (2), review #27750); a secret one's bare value holding a backslash
/// is masked whole at every depth (at depth 0 a backslash is data, and a carried
/// literal backslash stays one). Two named, counted limits, each by its own
/// shape: on the audit paths, read at depth 0, a field glued to a bare value by a
/// plain quote (`"k": foo"password": …`), or to an unclosed string
/// (`"k": 'open"password": …`); both are master's run there.
#[test]
fn sweep_a_secret_field_after_any_bare_value_is_masked() {
    let seed = sweep_setting("MW_SWEEP_SEED", 27631);
    let cases = sweep_setting("MW_SWEEP_CASES", 300);
    let mut rng = SplitMix64(seed);
    let keys = keys();
    let dlp = judge_dlp();
    let mut failures = std::collections::BTreeMap::new();
    let mut reached = std::collections::BTreeSet::new();
    let mut seen = std::collections::BTreeMap::<&str, usize>::new();
    for case in 0..cases {
        let ahead = match rng.below(4) {
            0 => "secret",
            1 => rng.pick(&["unclosed '", "unclosed \""]),
            _ => "plain",
        };
        let (ahead_name, bare, hidden_ahead) = if ahead == "secret" {
            // The part after the backslash may start with `n`, `r` or `t`: a literal
            // backslash before it stays data at every depth, never a line break.
            let first = rng.word(ALNUM, 10, 14);
            let second = format!(
                "{}{}",
                rng.pick(&["n", "r", "t", ""]),
                rng.word(ALNUM, 10, 14)
            );
            let bare = format!("{first}\\{second}");
            (rng.pick(&R3_LITERAL_NAMES), bare, vec![first, second])
        } else if let Some(quote) = ahead.strip_prefix("unclosed ") {
            let name = rng.pick(&["host", "note", "k", "model"]);
            (
                name,
                format!("{quote}{}", rng.word(ALNUM, 6, 10)),
                Vec::new(),
            )
        } else {
            let name = rng.pick(&["host", "note", "k", "model"]);
            (name, rng.pick(&R3_BARE_VALUES).to_owned(), Vec::new())
        };
        let gap = rng.pick(&R3_BARE_GAPS);
        let name = rng.pick(&R3_TEXT_NAMES);
        let core = format!("{}{}", rng.word(ALNUM, 1, 1), rng.word(ALNUM, 13, 23));
        let document = format!("{{\"{ahead_name}\": {bare}{gap}\"{name}\": \"{core}\"}}");
        // An unclosed string is read in escaped text only: at depth 0 it is
        // master's run.
        let depth = if ahead.starts_with("unclosed") {
            1 + rng.below(3)
        } else {
            rng.below(4)
        };
        let input = match depth {
            3 => format!(
                "curl -d \"{}\" https://example.test",
                json_escaped(&document)
            ),
            depth => carried(document.clone(), depth),
        };
        reached.insert((depth, ahead, gap));
        let mut outputs: Vec<(&str, String)> = r3_outputs(&input, &keys)
            .into_iter()
            .map(|(path, _, output)| (path, output))
            .collect();
        outputs.push(("mask_judged_text", mask_judged_text(&input, &keys, &dlp)));
        for (path, output) in outputs {
            let ahead_leak = hidden_ahead
                .iter()
                .find_map(|part| leaked(&output, part))
                .map(|window| format!("showed part of the bare secret, {window:?}"));
            let following = leaked(&output, &core)
                .map(|window| format!("showed the secret field's {window:?}"));
            // Master's quoted-name pass reads a bare value at depth 0 on over a plain
            // quote (the nested overlay's base is pinned on it), so on the audit paths
            // a field glued to one is left to the site rules there, which miss it;
            // `redact_json` reads a carried string at depth 0. A stated limit, counted
            // and filed; the judge masks it. It covers the following field only: the
            // secret ahead showing is a failure on every path (review #27725). Each
            // shape counts under its own name (review #27526, #27768): an unclosed
            // string ahead, read at depth 0, is master's run as well.
            let at_depth_0 = depth == 0 || path.starts_with("redact_json");
            if ahead_leak.is_none()
                && following.is_some()
                && gap.is_empty()
                && at_depth_0
                && path != "mask_judged_text"
            {
                let limit = if ahead.starts_with("unclosed") {
                    "unclosed_string_read_at_depth_0"
                } else {
                    "glued_to_a_plain_quote_at_depth_0"
                };
                *seen.entry(limit).or_default() += 1;
                continue;
            }
            let Some(why) = ahead_leak.or(following) else {
                continue;
            };
            failures
                .entry((depth, ahead, gap, path))
                .or_insert_with(|| {
                    (
                        0,
                        format!("case={case} {why}\n      in  {input}\n      out {output}"),
                    )
                })
                .0 += 1;
        }
    }
    eprintln!("bare value sweep seed={seed} cases={cases}: {seen:?}");
    assert!(
        failures.is_empty(),
        "seed={seed}: {} checks failed, over {} (depth, ahead, gap, path) rows, counts {seen:?}\n{}",
        failures.values().map(|(count, _)| count).sum::<usize>(),
        failures.len(),
        failures
            .iter()
            .map(|(row, (count, first))| format!("  {row:?}: {count}x, first {first}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
    for (ahead, depths) in [
        ("plain", 0..4),
        ("secret", 0..4),
        ("unclosed '", 1..4),
        ("unclosed \"", 1..4),
    ] {
        for depth in depths {
            assert!(
                reached.iter().any(|row| row.0 == depth && row.1 == ahead),
                "seed={seed}: depth {depth}, {ahead} ahead never reached"
            );
        }
    }
    for gap in R3_BARE_GAPS {
        assert!(
            reached.iter().any(|row| row.2 == gap),
            "seed={seed}: gap {gap:?} never reached"
        );
        assert!(
            reached
                .iter()
                .any(|row| row.1.starts_with("unclosed") && row.2 == gap),
            "seed={seed}: gap {gap:?} never reached after an unclosed string"
        );
    }
}

/// The JSON structure of `text` outside its strings: its brackets, braces,
/// commas and colons, in order. A mask may replace a value, never take one of
/// these (review #27611: a value run that took a `[`, `}` or `,`).
fn json_skeleton(text: &str) -> String {
    let mut out = String::new();
    let (mut in_string, mut escaped) = (false, false);
    for c in text.chars() {
        if in_string {
            match c {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '"' => in_string = false,
                _ => {}
            }
        } else if c == '"' {
            in_string = true;
        } else if matches!(c, '{' | '}' | '[' | ']' | ',' | ':') {
            out.push(c);
        }
    }
    out
}

/// The document a judged text carries `depth` levels down, in the first string
/// field of each carrying object ([`carried`]).
fn carried_back(text: &str, depth: usize) -> String {
    (0..depth).fold(text.to_owned(), |text, _| {
        serde_json::from_str::<Value>(&text)
            .ok()
            .and_then(|carrier| {
                carrier
                    .as_object()
                    .and_then(|fields| fields.values().find_map(Value::as_str))
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| format!("(no carrier) {text}"))
    })
}

/// review #27611 (1): an array or object under a configured key keeps its brackets
/// and its strings are masked, at depth 0 and carried once.
#[test]
fn a_container_under_a_configured_key_keeps_its_brackets() {
    let keys: Vec<String> = R3_CONFIGURED_NAMES
        .iter()
        .map(|key| key.to_string())
        .collect();
    let dlp = judge_dlp();
    for document in [
        r#"{"launch_code": ["fx71c2d9e4aa", "fx83b1c0f7bb"]}"#,
        r#"{"LAUNCH-CODE": ["fx71c2d9e4aa"], "n": 1}"#,
        r#"{"launch_code_v2": {"inner": "fx71c2d9e4aa"}}"#,
    ] {
        for depth in 0..=1 {
            let input = carried(document.to_owned(), depth);
            let out = mask_judged_text(&input, &keys, &dlp);
            assert!(
                !out.contains("71c2d9e4") && !out.contains("83b1c0f7"),
                "depth {depth}: {input} -> {out}"
            );
            assert_eq!(
                json_skeleton(&carried_back(&out, depth)),
                json_skeleton(document),
                "depth {depth}: {input} -> {out}"
            );
        }
    }
}

/// review #27611 (2): a bare value under a quoted authorization name ends before
/// the `,`, `}` or `]` after it, as a secret field's does.
#[test]
fn a_bare_authorization_value_keeps_the_documents_structure() {
    let keys = keys();
    let dlp = judge_dlp();
    for document in [
        r#"{"authorization": 123456789}"#,
        r#"{"authorization": 123456789, "n": "word"}"#,
        r#"[{"Proxy-Authorization": 123456789}]"#,
    ] {
        let out = mask_judged_text(document, &keys, &dlp);
        assert!(!out.contains("123456789"), "{document} -> {out}");
        assert_eq!(
            json_skeleton(&out),
            json_skeleton(document),
            "{document} -> {out}"
        );
    }
}

/// review #27611 (4): a secret value read through its escapes keeps the shell
/// structure in it (the judge masks no value that holds an expansion or an
/// operator, at any depth); a flag or query value inside a JSON string ends
/// before the string's escaped quote, so the carrying document still parses.
#[test]
fn an_escaped_value_keeps_its_shell_structure_and_its_carrier() {
    let keys = keys();
    let dlp = judge_dlp();
    // An inert command after an escaped quote in a secret-named value.
    for (input, kept) in [
        (
            r#"{"cmd": "{\"db_pass\": \"a\\\" ; $(date +%s)\"}"}"#,
            "; $(date +%s)",
        ),
        (r#"{"body": "{\"db_pass\": \"fx-71c2;\\\"d9e4\"}"}"#, ";"),
        (r#"{"db_pass": "a\" ; $(date +%s)"}"#, "; $(date +%s)"),
    ] {
        let arguments: Value = serde_json::from_str(input).unwrap();
        let masked = mw_core::judge_mask::mask_judged_arguments(&arguments, &keys, &dlp);
        for (site, out) in [
            ("text", mask_judged_text(input, &keys, &dlp)),
            ("arguments", masked.to_string()),
        ] {
            assert!(out.contains(kept), "{site}: {input} -> {out}");
            assert!(
                serde_json::from_str::<Value>(&out).is_ok(),
                "{site}: {input} -> {out}"
            );
        }
    }
    for (input, hidden) in [
        (
            r#"{"cmd": "curl \"https://example.test/?token=fx71c2d9e4aa\""}"#,
            "71c2d9e4",
        ),
        (r#"{"cmd": "run \"--token fx71c2d9e4aa\""}"#, "71c2d9e4"),
        (r#"{"cmd": "run \"--token=fx71c2d9e4aa\""}"#, "71c2d9e4"),
        // A query value under a name only the query rule reads (`signature`,
        // `key`: the field rule takes `token` first) ends before the escaped quote.
        (
            r#"{"cmd": "curl \"https://example.test/?signature=fx71c2d9e4aa\""}"#,
            "71c2d9e4",
        ),
        (
            r#"{"cmd": "curl \"https://example.test/?key=fx71c2d9e4aa\""}"#,
            "71c2d9e4",
        ),
        (
            r#"{"cmd": "[\"password=fx71c2d9e4aa\\\" more\"]"}"#,
            "71c2d9e4",
        ),
        (
            r#"{"body": "{\"note\": \"--token \\\"fx71c2d9e4aa\\\"\"}"}"#,
            "",
        ),
    ] {
        let out = mask_judged_text(input, &keys, &dlp);
        assert!(
            serde_json::from_str::<Value>(&out).is_ok(),
            "{input} -> {out}"
        );
        assert_eq!(
            json_skeleton(&carried_back(&out, 1)),
            json_skeleton(&carried_back(input, 1)),
            "{input} -> {out}"
        );
        if !hidden.is_empty() {
            assert!(!out.contains(hidden), "{input} -> {out}");
        }
    }
}

/// Names every site reads as secret for a comma run (`NAME=a,b`, incident #3983's
/// rule): the judge's words, and the audit's built-in names with their plurals.
const COMMA_RUN_NAMES: [&str; 5] = [
    "API_KEYS",
    "DB_PASSWORDS",
    "ACCESS_TOKENS",
    "client_secrets",
    "SECRETS",
];

/// Documents holding a comma run in a string: at the string's end, before more
/// text, in a list, and as the literal of an expansion under a secret name.
const COMMA_RUN_FORMS: [&str; 4] = [
    r#"{"cmd": "export {NAME}={RUN}"}"#,
    r#"{"cmd": "{NAME}={RUN} ./run.sh", "n": 1}"#,
    r#"{"env": ["{NAME}={RUN}"]}"#,
    r#"{"meta": {"k": "v"}, "token": "${NAME}={RUN}"}"#,
];

/// Round E (the judge sweep, seed 27280, case 256; review #27806 class 1): a comma
/// run under a secret name (`$SECRET_x=a,b`) at the end of a string carried two
/// levels down took the backslashes of the quote closing that string into its
/// mask, and the carrying document no longer parsed. A comma run in a JSON
/// string, at depth 0, carried once or twice, or in a double-quoted shell word,
/// is masked on every audit path and by the judge; the judge's mask takes no
/// backslash and no quote, and a carrying document parses to the same
/// structure. The first row is case 256 as round E wrote it, on the judge paths.
/// Seeded: `MW_SWEEP_SEED` (default 27806), `MW_SWEEP_CASES` (default 160).
#[test]
fn sweep_a_comma_run_under_a_secret_name_keeps_its_carrier() {
    let seed = sweep_setting("MW_SWEEP_SEED", 27806);
    let cases = sweep_setting("MW_SWEEP_CASES", 160);
    let mut rng = SplitMix64(seed);
    let keys = keys();
    let dlp = judge_dlp();
    // (case, form, document, carrier, the run's parts, whether the audit paths are read)
    let mut rows = vec![(
        "case 256".to_owned(),
        3,
        r#"{"meta": {"k": "v"}, "token": "$SECRET_kxMLtB=79hS.kALw,Cg8"}"#.to_owned(),
        JudgeCarrier::Json(2),
        vec!["79hS.kALw,Cg8".to_owned()],
        false,
    )];
    for case in 0..cases {
        let form = rng.below(COMMA_RUN_FORMS.len());
        let name = rng.pick(&COMMA_RUN_NAMES);
        let parts: Vec<String> = (0..2 + rng.below(3))
            .map(|_| rng.word(ALNUM, 8, 14))
            .collect();
        let document = COMMA_RUN_FORMS[form]
            .replace("{NAME}", name)
            .replace("{RUN}", &parts.join(","));
        let carrier = match rng.below(4) {
            3 => JudgeCarrier::Shell,
            depth => JudgeCarrier::Json(depth),
        };
        rows.push((format!("case {case}"), form, document, carrier, parts, true));
    }
    let mut failures = std::collections::BTreeMap::new();
    let mut reached = std::collections::BTreeSet::new();
    for (case, form, document, carrier, parts, audit) in rows {
        reached.insert((form, carrier));
        let input = match carrier {
            JudgeCarrier::Json(depth) => carried(document.clone(), depth),
            JudgeCarrier::Shell => {
                format!(
                    "curl -d \"{}\" https://example.test",
                    json_escaped(&document)
                )
            }
        };
        let arguments = serde_json::json!({ "command": input });
        let masked = mw_core::judge_mask::mask_judged_arguments(&arguments, &keys, &dlp);
        let mut outputs = vec![
            (
                "mask_judged_text",
                true,
                mask_judged_text(&input, &keys, &dlp),
            ),
            (
                "mask_judged_arguments",
                true,
                masked["command"].as_str().unwrap_or_default().to_owned(),
            ),
        ];
        if audit {
            outputs.extend(
                r3_outputs(&input, &keys)
                    .into_iter()
                    .map(|(path, _, output)| (path, false, output)),
            );
        }
        for (path, judge, output) in outputs {
            let mut why = parts
                .iter()
                .find_map(|part| leaked(&output, part))
                .map(|window| format!("showed {window:?}"));
            if why.is_none() && judge {
                for mark in ['\\', '"'] {
                    if output.matches(mark).count() != input.matches(mark).count() {
                        why = Some(format!("took a {mark:?}"));
                    }
                }
            }
            if why.is_none()
                && judge
                && let JudgeCarrier::Json(depth) = carrier
                && (serde_json::from_str::<Value>(&output).is_err()
                    || json_skeleton(&carried_back(&output, depth)) != json_skeleton(&document))
            {
                why = Some("broke the carrying document".to_owned());
            }
            if let Some(why) = why {
                failures
                    .entry((form, carrier, path))
                    .or_insert_with(|| {
                        (
                            0,
                            format!("{case} {why}\n      in  {input}\n      out {output}"),
                        )
                    })
                    .0 += 1;
            }
        }
    }
    assert!(
        failures.is_empty(),
        "seed={seed}: {} checks failed, over {} (form, carrier, path) rows\n{}",
        failures.values().map(|(count, _)| count).sum::<usize>(),
        failures.len(),
        failures
            .iter()
            .map(|(row, (count, first))| format!("  {row:?}: {count}x, first {first}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
    for form in 0..COMMA_RUN_FORMS.len() {
        for carrier in [
            JudgeCarrier::Json(0),
            JudgeCarrier::Json(1),
            JudgeCarrier::Json(2),
            JudgeCarrier::Shell,
        ] {
            assert!(
                reached.contains(&(form, carrier)),
                "seed={seed}: form {form} never reached {carrier:?}"
            );
        }
    }
}

/// A 2-, 3- and 4-byte character, built from its code point so the source, and
/// any tool call that carries it, stays ASCII (review #28224).
const WIDE_CHARS: [u32; 3] = [0xE9, 0x20AC, 0x1F600];

/// Where the wide character stands: in a neighbouring string, in a secret
/// string's tail, in a secret bare value, as a bare element of a secret-named
/// container, and in a secret string that never closes (always the last field).
const WIDE_SHAPES: [&str; 5] = [
    r#""note": "{NOISE}""#,
    r#""token": "{X}{NOISE}""#,
    r#""token": {X}{NOISE}"#,
    r#""api_keys": [{NOISE}, "{X}"]"#,
    r#""token": "{X}{NOISE}"#,
];

/// review #28224: master's container mask stepped two bytes after a backslash in
/// escaped text, split a wide character and panicked (3758, 2026-12-05). R3's
/// quoted-field scanner and every mask it leads to step by whole characters: a
/// 2-, 3- or 4-byte character after 0 to 4 backslashes, wherever it stands
/// ([`WIDE_SHAPES`]), at depths 0 to 2, carried as JSON writes it and with its
/// backslashes as written (odd counts included), panics no audit path and
/// neither judge path, and a clean secret field in the same object stays hidden
/// on every one. Seeded: `MW_SWEEP_SEED` (default 28224), `MW_SWEEP_CASES`
/// (default 40, the floor's first odd container at the default seed is case 35;
/// `MW_SWEEP_FULL=1` runs 80); a failure prints the seed, the case and its input.
#[test]
fn sweep_a_wide_character_after_backslashes_never_splits_a_mask() {
    const MARK: &str = "WIDE_MARK_Q";
    let seed = sweep_setting("MW_SWEEP_SEED", 28224);
    let full = std::env::var("MW_SWEEP_FULL").is_ok_and(|value| value == "1");
    let cases = sweep_setting("MW_SWEEP_CASES", if full { 80 } else { 40 });
    let mut rng = SplitMix64(seed);
    let keys = keys();
    let dlp = judge_dlp();
    let mut reached = [false; WIDE_SHAPES.len()];
    // The container with an odd backslash run as written: the step master's
    // container mask split before 74635c7de.
    let mut odd_in_a_container = 0;
    let mut failures = Vec::new();
    // review #28260: a split's panic message quotes the text it split. While the
    // cases run, a panic prints escaped, and so does every failure below, so no
    // log line carries a backslash before a wide character.
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(|info| {
        eprintln!("panicked: {}", info.to_string().escape_default());
    }));
    for case in 0..cases {
        let wide = char::from_u32(rng.pick(&WIDE_CHARS)).expect("a code point");
        let lead = rng.word(ALNUM, 0, 3);
        let slashes = rng.below(5);
        let noise = format!(
            "{lead}{}{wide}{}",
            "\\".repeat(slashes),
            rng.word(ALNUM, 0, 3)
        );
        let core = rng.word(ALNUM, 12, 16);
        let shape = rng.below(WIDE_SHAPES.len());
        reached[shape] = true;
        if shape == 3 && slashes % 2 == 1 {
            odd_in_a_container += 1;
        }
        let noisy = WIDE_SHAPES[shape]
            .replace("{X}", &rng.word(ALNUM, 6, 10))
            .replace("{NOISE}", MARK);
        let mut fields = vec![format!("\"password\": \"{core}\"")];
        if rng.below(2) == 0 {
            fields.push(rng.pick(&R3_FILLERS).to_owned());
        }
        let at = if shape == WIDE_SHAPES.len() - 1 {
            fields.len()
        } else {
            rng.below(fields.len() + 1)
        };
        fields.insert(at, noisy);
        let document = format!("{{{}}}", fields.join(", "));
        for depth in 0..=2 {
            let mut inputs = vec![carried(document.replace(MARK, &noise), depth)];
            if depth > 0 {
                inputs.push(carried(document.clone(), depth).replace(MARK, &noise));
            }
            for input in inputs {
                let outputs = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let arguments = serde_json::json!({ "command": input });
                    let masked =
                        mw_core::judge_mask::mask_judged_arguments(&arguments, &keys, &dlp);
                    let mut outputs = r3_outputs(&input, &keys);
                    outputs.push((
                        "mask_judged_text",
                        true,
                        mask_judged_text(&input, &keys, &dlp),
                    ));
                    outputs.push((
                        "mask_judged_arguments",
                        true,
                        masked["command"].as_str().unwrap_or_default().to_owned(),
                    ));
                    outputs
                }));
                let why = match outputs {
                    Err(_) => Some("a path panicked".to_owned()),
                    Ok(outputs) => outputs.into_iter().find_map(|(path, _, output)| {
                        leaked(&output, &core).map(|window| {
                            format!("{path} showed {window:?}: {}", output.escape_default())
                        })
                    }),
                };
                if let Some(why) = why {
                    failures.push(format!(
                        "seed={seed} case={case} shape={shape} depth={depth}: {why}\n      in  {}",
                        input.escape_default()
                    ));
                }
            }
        }
    }
    std::panic::set_hook(previous);
    assert!(
        failures.is_empty(),
        "{} failures; the first: {}",
        failures.len(),
        failures.first().map_or("", String::as_str)
    );
    for (shape, drawn) in reached.iter().enumerate() {
        assert!(*drawn, "seed={seed}: shape {shape} was never drawn");
    }
    assert!(
        odd_in_a_container > 0,
        "seed={seed}: no container held an odd backslash run before its wide character"
    );
}

/// review #28653, review #28661, review #28664 (Train 2.1): a single-quoted value under
/// a secret name whose `\'` the shell reads as its close (`'token': 'v\' ; date +%s ;
/// echo '`, one value to JSON and Python reprs) never hides the command after it on a
/// file's contents shown to the judge, and no path shows the shell's string: closed
/// later or not at all (`'v\';date +%s` runs to a blank), before an operator or a
/// command substitution. Where no command can stand after the `\'` (neither of those
/// there, a double-quoted word, a comment), every path hides the whole value.
/// Built-in names on every path, configured ones where the keys are passed; one or
/// three backslashes. Seeded: `MW_SWEEP_SEED` (default 28661), `MW_SWEEP_CASES`
/// (default 200); a failure prints the seed, the case and its input. Red on
/// `85d9f51a4` for every `Command` and `Unclosed` case.
#[test]
fn sweep_a_shell_closed_single_quote_never_hides_a_command() {
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    enum Shape {
        Command,
        Unclosed,
        NoOperator,
        InDouble,
        InComment,
    }
    // The text between the shell's close and the value's, and the command words in it.
    const COMMANDS: [(&str, &[&str]); 6] = [
        (" ; date +%s ; echo ", &[" ; date +%s ; echo "]),
        (" | cat ; printf %s ", &[" | cat ; printf %s "]),
        (" && date +%s || ", &[" && date +%s || "]),
        (" > out.txt ; date ", &[" > out.txt ; date "]),
        (" $(date +%s) ", &[" $(date +%s) "]),
        (" `date +%s` ", &[" `date +%s` "]),
    ];
    // With no close after it, what follows the shell's close glued to it.
    const GLUED: [(&str, &[&str]); 6] = [
        (";date +%s", &[";date +%s"]),
        ("|cat", &["|cat"]),
        ("&&date", &["&&date"]),
        (">out.txt", &[">out.txt"]),
        ("$(date +%s)", &["$(date +%s)"]),
        ("`date`", &["`date`"]),
    ];
    // Text before the field that leaves no string open.
    const PREFIXES: [&str; 4] = ["echo ", "", "x=1; echo ", "printf '%s\\n' "];
    let seed = sweep_setting("MW_SWEEP_SEED", 28661);
    let cases = sweep_setting("MW_SWEEP_CASES", 200);
    let mut rng = SplitMix64(seed);
    let keys = keys();
    let mut failures = std::collections::BTreeMap::new();
    let mut reached = std::collections::BTreeSet::new();
    for case in 0..cases {
        let shape = rng.pick(&[
            Shape::Command,
            Shape::Command,
            Shape::Unclosed,
            Shape::NoOperator,
            Shape::InDouble,
            Shape::InComment,
        ]);
        let configured = rng.below(4) == 0;
        let name = if configured {
            rng.pick(&R3_CONFIGURED_NAMES)
        } else {
            rng.pick(&R3_TEXT_NAMES)
        };
        let core = rng.word(ALNUM, 12, 20);
        let slashes = "\\".repeat(1 + 2 * rng.below(2));
        let separator = rng.pick(&[":", ": ", " : "]);
        let marker = rng.word(ALNUM, 12, 16);
        let (gap, words): (String, &[&str]) = match shape {
            Shape::Command => {
                let (gap, words) = rng.pick(&COMMANDS);
                (gap.to_owned(), words)
            }
            Shape::Unclosed => {
                let (gap, words) = rng.pick(&GLUED);
                (gap.to_owned(), words)
            }
            Shape::NoOperator => (format!(" {marker} "), &[]),
            Shape::InDouble | Shape::InComment => (format!(" ; {marker} ; "), &[]),
        };
        let field = if shape == Shape::Unclosed {
            let after = rng.pick(&["", " done"]);
            format!("'{name}'{separator}'{core}{slashes}'{gap}{after}")
        } else {
            let after = rng.pick(&["", "b", " done"]);
            format!("'{name}'{separator}'{core}{slashes}'{gap}'{after}")
        };
        let line = match shape {
            Shape::InDouble => format!("echo \"{field}\""),
            Shape::InComment => format!("# {field}"),
            _ => format!("{}{field}", rng.pick(&PREFIXES)),
        };
        reached.insert((shape, configured));
        let mut outputs = vec![
            (
                "redact_file_text_with_keys",
                true,
                redact_file_text_with_keys(&line, &keys),
            ),
            (
                "redact_file_text_with_keys_base",
                true,
                redact_file_text_with_keys_base(&line, &keys),
            ),
            (
                "redact_text_with_keys",
                false,
                redact_text_with_keys(&line, &keys),
            ),
        ];
        if !configured {
            outputs.push((
                "redact_file_text_with_keys (no keys)",
                true,
                redact_file_text_with_keys(&line, &[]),
            ));
            outputs.push(("redact_text", false, redact_text(&line)));
        }
        for (path, file_view, output) in outputs {
            let why = if let Some(window) = leaked(&output, &core) {
                format!("showed the shell's string ({window:?})")
            } else if shape != Shape::Command
                && let Some(window) = leaked(&output, &marker)
            {
                format!("showed the value's text after its \\' ({window:?})")
            } else if let Some(word) = words
                .iter()
                .find(|word| file_view && !output.contains(**word))
            {
                format!("hid the command {word:?}")
            } else {
                continue;
            };
            failures
                .entry((shape, path))
                .or_insert_with(|| {
                    (
                        0,
                        format!(
                            "case={case} {why}\n      in  {}\n      out {}",
                            line.escape_default(),
                            output.escape_default()
                        ),
                    )
                })
                .0 += 1;
        }
    }
    assert!(
        failures.is_empty(),
        "seed={seed}: {} checks failed\n{}",
        failures.values().map(|(count, _)| count).sum::<usize>(),
        failures
            .iter()
            .map(|((shape, path), (count, first))| format!(
                "  {shape:?} {path}: {count}x, first {first}"
            ))
            .collect::<Vec<_>>()
            .join("\n")
    );
    for shape in [
        Shape::Command,
        Shape::Unclosed,
        Shape::NoOperator,
        Shape::InDouble,
        Shape::InComment,
    ] {
        assert!(
            reached.contains(&(shape, false)),
            "seed={seed}: no {shape:?} case under a built-in name"
        );
    }
    assert!(
        reached.contains(&(Shape::Command, true)),
        "seed={seed}: no Command case under a configured name"
    );
}

#[test]
fn judge_mask_preserves_unquoted_zero_arg_code_calls_while_masking_secrets() {
    use mw_core::dlp::DlpEngine;
    use mw_core::judge_mask::mask_judged_text;

    let seed = sweep_setting("MW_SWEEP_SEED", 20261210);
    let cases = sweep_setting("MW_SWEEP_CASES", 300);
    let mut rng = SplitMix64(seed);
    let dlp = DlpEngine::empty();

    // Regression pin for screenshot event b56b615d (`per_token = collections.Counter()` / `rem_tokens = collections.Counter()`).
    let py = "per_token = collections.Counter()\nrem_tokens = collections.Counter()\n";
    let masked_py = mask_judged_text(py, &[], &dlp);
    assert_eq!(
        masked_py, py,
        "unquoted qualified constructor calls must stay visible to the Judge"
    );
    let masked_file_py = redact_file_text_with_keys(py, &[]);
    assert_eq!(
        masked_file_py, py,
        "hydrated script text must also keep unquoted constructor calls visible"
    );

    let secret_names = [
        "per_token",
        "rem_tokens",
        "api_token",
        "auth_token",
        "secret_map",
        "password_cache",
    ];
    let modules = [
        "collections",
        "std::collections",
        "os",
        "evil_mod",
        "pkg.sub",
    ];
    let funcs = [
        "Counter",
        "new",
        "getcwd",
        "steal_creds",
        "defaultdict",
        "HashMap::new",
    ];
    let builtins = [
        "dict()",
        "list()",
        "set()",
        "Counter()",
        "defaultdict(int)",
        "collections.defaultdict(list)",
    ];

    for case in 0..cases {
        let var = rng.pick(&secret_names);
        let call = if rng.below(3) == 0 {
            rng.pick(&builtins).to_string()
        } else {
            let m = rng.pick(&modules);
            let f = rng.pick(&funcs);
            let sep = if m.contains("::") || f.contains("::") {
                "::"
            } else {
                "."
            };
            format!("{m}{sep}{f}()")
        };

        // 1. Unquoted qualified/stdlib call MUST remain visible (anti-blindness + no false Ask),
        // even when configured `redact_keys` are active (`apply_field_rules` + `nested_field_overlay_for_judge`).
        let configured = vec!["custom_api_key".to_string()];
        let unquoted = format!("{var} = {call}");
        let out_unquoted = mask_judged_text(&unquoted, &configured, &dlp);
        assert_eq!(
            out_unquoted, unquoted,
            "seed={seed} case={case}: unquoted call was wrongly redacted: {out_unquoted:?}"
        );
        let out_file = redact_file_text_with_keys(&unquoted, &configured);
        assert_eq!(
            out_file, unquoted,
            "seed={seed} case={case}: file view wrongly redacted unquoted call: {out_file:?}"
        );
        let nested_in_cmd = format!("python3 -c \"x = 1; {var} = {call}\"");
        let out_nested_file = redact_file_text_with_keys(&nested_in_cmd, &configured);
        assert_eq!(
            out_nested_file, nested_in_cmd,
            "seed={seed} case={case}: nested judge file view wrongly redacted unquoted call: {out_nested_file:?}"
        );

        // 2. Quoted value, parsed JSON string, query param, and Cookie value with the exact same text
        // MUST still be redacted (no secret bypass).
        let quote = rng.pick(&["\"", "'"]);
        let quoted = format!("{var} = {quote}{call}{quote}");
        let out_quoted = mask_judged_text(&quoted, &configured, &dlp);
        assert!(
            out_quoted.contains("<redacted>"),
            "seed={seed} case={case}: quoted value escaped masking: {out_quoted:?}"
        );
        let parsed_arg = serde_json::json!({ var: call });
        let masked_arg = mw_core::judge_mask::mask_judged_arguments(&parsed_arg, &configured, &dlp);
        assert_eq!(
            masked_arg[var].as_str(),
            Some("<redacted>"),
            "seed={seed} case={case}: parsed JSON secret string escaped masking: {masked_arg}"
        );
        let query_str = format!("https://example.test/api?token={call}");
        let masked_query = mask_judged_text(&query_str, &configured, &dlp);
        assert!(
            masked_query.contains("token=<redacted>"),
            "seed={seed} case={case}: query secret escaped masking: {masked_query:?}"
        );
        let cookie_str = format!("Cookie: sid={call}");
        let masked_cookie = mask_judged_text(&cookie_str, &configured, &dlp);
        assert!(
            masked_cookie.contains("sid=<redacted>"),
            "seed={seed} case={case}: cookie secret escaped masking: {masked_cookie:?}"
        );

        // 3. Single-segment secret ending in `()` (e.g. `p4ssw0rd()`) MUST still be redacted.
        let fake_pass = format!("{}()", rng.word(ALNUM, 8, 16));
        let pass_line = format!("{var} = {fake_pass}");
        let out_pass = mask_judged_text(&pass_line, &configured, &dlp);
        assert!(
            out_pass.contains("<redacted>") && !out_pass.contains(&fake_pass),
            "seed={seed} case={case}: single-segment secret ending in () leaked: {out_pass:?}"
        );
    }
}

/// Bug 2 deterministic seeded property/invariant sweep: verifies benign
/// Python/JS code expressions, `context_token_budget=32000` / compound
/// telemetry keys, regex-pattern names/values (including exact Dec 10 event
/// `80cae7f0` lines), and `Bearer` regex/placeholder shapes stay readable on
/// Judge surfaces while real credentials, JWTs, PEM keys, `Bearer` tokens,
/// quoted non-regex string literals, and JSON `Value::Number` under secret
/// containers NEVER survive any redaction surface.
#[test]
fn sweep_bug2_code_expressions_telemetry_and_real_secrets() {
    let seed = sweep_setting("MW_SWEEP_SEED", 20261211);
    let cases = sweep_setting("MW_SWEEP_CASES", 180);
    let mut rng = SplitMix64(seed);
    let dlp = judge_dlp();
    let default_keys: Vec<String> = ["api_key", "token", "secret", "password", "authorization"]
        .into_iter()
        .map(str::to_owned)
        .collect();

    // 0. Exact Dec 10 event `80cae7f0` regression lines + `context_token_budget=32000`.
    let event_80cae7f0 = concat!(
        "\"windows_credential_sweep_new\": r\"(?i)...HKLM\\\\(?:SAM|SYSTEM|SECURITY)\",\n",
        "\"windows_lolbin_download_exec\": r\"(?i)...[A-Za-z0-9+/=]{20,}\",\n",
        "context_token_budget=32000\n",
    );
    for (surface, out) in [
        (
            "mask_judged_text",
            mask_judged_text(event_80cae7f0, &default_keys, &dlp),
        ),
        (
            "redact_file_text_with_keys",
            redact_file_text_with_keys(event_80cae7f0, &default_keys),
        ),
        (
            "redact_file_text_with_keys_base",
            redact_file_text_with_keys_base(event_80cae7f0, &default_keys),
        ),
    ] {
        assert_eq!(
            out, event_80cae7f0,
            "seed={seed}: {surface} over-redacted event 80cae7f0 / context_token_budget: {out:?}"
        );
    }
    let arg_80cae7f0 = serde_json::json!({ "content": event_80cae7f0 });
    let masked_80cae7f0 =
        mw_core::judge_mask::mask_judged_arguments(&arg_80cae7f0, &default_keys, &dlp);
    assert_eq!(
        masked_80cae7f0["content"].as_str(),
        Some(event_80cae7f0),
        "seed={seed}: mask_judged_arguments over-redacted event 80cae7f0: {masked_80cae7f0}"
    );

    let secret_vars = [
        "token",
        "api_token",
        "api_key",
        "password",
        "secret",
        "credential",
    ];
    let telemetry_prefixes = ["context", "prompt", "output", "judge", "session", "max"];
    let telemetry_suffixes = [
        "budget", "limit", "count", "usage", "max", "min", "total", "used",
    ];
    let regex_name_suffixes = ["_re", "_regex", "_pattern", "_pat"];
    let code_exprs = [
        r#"data.get("token")"#,
        r#"re.compile(r"(?i)bearer\s+\S+")"#,
        "parts[0]",
        "cfg.api_token",
        "obj.attr",
        "a.b()",
        "a[b]",
        "None",
        "True",
        "False",
        "null",
        "undefined",
        "true",
        "false",
        "self",
        "this",
        "cls",
        "32000",
        "0",
    ];
    let bearer_placeholders = [
        "Bearer [A-Za-z0-9+/=]{20,}",
        r"Bearer \S+",
        r"Bearer \w+",
        "Bearer <token>",
        "Bearer access_token",
    ];

    for case in 0..cases {
        // A. Compound telemetry keys NEVER turn into `<redacted>`.
        let pref = rng.pick(&telemetry_prefixes);
        let suff = rng.pick(&telemetry_suffixes);
        let num = 100 + rng.below(65_000);
        let telem_line = format!("{pref}_token_{suff}={num}");
        for (surface, out) in [
            (
                "mask_judged_text",
                mask_judged_text(&telem_line, &default_keys, &dlp),
            ),
            (
                "redact_file_text_with_keys",
                redact_file_text_with_keys(&telem_line, &default_keys),
            ),
            (
                "redact_text_with_keys",
                redact_text_with_keys(&telem_line, &default_keys),
            ),
        ] {
            assert_eq!(
                out, telem_line,
                "seed={seed} case={case}: {surface} over-redacted telemetry key {telem_line:?} -> {out:?}"
            );
        }

        // B. Benign Python/JS code expressions + call punctuation preserved on Judge surfaces.
        let var = rng.pick(&secret_vars);
        let expr = rng.pick(&code_exprs);
        let code_line = format!("{var} = {expr}");
        for (surface, out) in [
            (
                "mask_judged_text",
                mask_judged_text(&code_line, &default_keys, &dlp),
            ),
            (
                "redact_file_text_with_keys",
                redact_file_text_with_keys(&code_line, &default_keys),
            ),
        ] {
            assert_eq!(
                out, code_line,
                "seed={seed} case={case}: {surface} mutated benign code {code_line:?} -> {out:?}"
            );
        }

        // Call-site bare capture stops at `,` and `)`: `fn(token=val, y=1)` never eats `, y=1)`.
        let raw_val = format!("fx{}", rng.word(ALNUM, 10, 14));
        let call_line = format!("fn({var}={raw_val}, y=1)");
        for (surface, out) in [
            (
                "mask_judged_text",
                mask_judged_text(&call_line, &default_keys, &dlp),
            ),
            (
                "redact_file_text_with_keys",
                redact_file_text_with_keys(&call_line, &default_keys),
            ),
        ] {
            assert!(
                !out.contains(&raw_val) && out.contains(", y=1)"),
                "seed={seed} case={case}: {surface} corrupted call punctuation on {call_line:?} -> {out:?}"
            );
        }

        // Regex-named judge exclusions (`_re`, `_regex`, `_pattern`, `_pat`) stay readable.
        let rsuf = rng.pick(&regex_name_suffixes);
        let rline = format!(r#""{var}{rsuf}": r"(?i)(?:key|pass)\s*=\s*\S+""#);
        let out_r = redact_file_text_with_keys(&rline, &default_keys);
        assert_eq!(
            out_r, rline,
            "seed={seed} case={case}: regex-named field over-redacted: {rline:?} -> {out_r:?}"
        );

        // Bearer regex / code placeholders stay readable.
        let bp = rng.pick(&bearer_placeholders);
        for (surface, out) in [
            (
                "mask_judged_text",
                mask_judged_text(bp, &default_keys, &dlp),
            ),
            (
                "redact_file_text_with_keys",
                redact_file_text_with_keys(bp, &default_keys),
            ),
        ] {
            assert_eq!(
                out, bp,
                "seed={seed} case={case}: {surface} over-redacted bearer placeholder {bp:?} -> {out:?}"
            );
        }

        // C. REAL credentials MUST NEVER survive any surface (Judge or Zero-Leak Audit).
        let rand_secret = format!("Zy9{}", rng.word(ALNUM, 12, 18));
        let sk = format!("sk-proj-{}", rng.word(ALNUM, 20, 28));
        let akia = format!(
            "AKIA{}",
            rng.word("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", 16, 16)
        );
        let jwt = format!(
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI{}\".{}",
            rng.word(ALNUM, 12, 16),
            rng.word(ALNUM, 16, 22)
        )
        .replace('"', "");
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----",
            rng.word(ALNUM, 24, 32)
        );
        let secret_cases = [
            (format!("API_KEY={rand_secret}"), rand_secret.clone()),
            (format!("password={rand_secret}"), rand_secret.clone()),
            (format!(r#"api_key = "{rand_secret}""#), rand_secret.clone()),
            (format!("Bearer {jwt}"), jwt.clone()),
            (format!("Bearer {sk}"), sk.clone()),
            (format!("token={akia}"), akia.clone()),
            (pem.clone(), pem[28..44].to_string()),
        ];
        for (input, needle) in secret_cases {
            for (surface, out) in [
                (
                    "mask_judged_text",
                    mask_judged_text(&input, &default_keys, &dlp),
                ),
                (
                    "redact_file_text_with_keys",
                    redact_file_text_with_keys(&input, &default_keys),
                ),
                (
                    "redact_text_with_keys",
                    redact_text_with_keys(&input, &default_keys),
                ),
            ] {
                assert!(
                    !out.contains(&needle),
                    "seed={seed} case={case}: {surface} LEAKED {needle:?} in {input:?} -> {out:?}"
                );
            }
        }

        // JSON `Value::Number` under `in_secret_container` MUST stay masked in `mask_judged_arguments`.
        let pin = 100_000_000u64 + (rng.next() % 899_999_999);
        let json_secret = serde_json::json!({
            "secrets": [pin],
            "password": pin,
        });
        let masked_json =
            mw_core::judge_mask::mask_judged_arguments(&json_secret, &default_keys, &dlp);
        let rendered = masked_json.to_string();
        assert!(
            !rendered.contains(&pin.to_string()),
            "seed={seed} case={case}: JSON secret container/field number LEAKED {pin}: {rendered}"
        );
    }

    // D. Positive allowlist for plural `*_tokens` telemetry keys:
    //    Multi-token security keys MUST stay masked under Zero-Leak (`Operators::Mask`)
    //    AND Judge surfaces, while known LLM/metering plural `*_tokens` keys stay visible.
    let secret_plural_token_keys = [
        "used_reset_tokens",
        "used_recovery_tokens",
        "used_invite_tokens",
        "total_admin_tokens",
        "max_csrf_tokens",
        "max_jwt_tokens",
        "total_github_tokens",
        "min_signing_tokens",
    ];
    for key in secret_plural_token_keys {
        let secret_val = format!("tok_{}", rng.word(ALNUM, 12, 16));
        let assign_line = format!("{key}={secret_val}");
        let json_line = format!(r#"{{"{key}": "{secret_val}"}}"#);
        let json_val = serde_json::json!({ key: secret_val });
        for (surface, out) in [
            ("redact_text(assign)", redact_text(&assign_line)),
            (
                "redact_text_with_keys(assign)",
                redact_text_with_keys(&assign_line, &default_keys),
            ),
            ("redact_text(json)", redact_text(&json_line)),
            (
                "redact_text_with_keys(json)",
                redact_text_with_keys(&json_line, &default_keys),
            ),
            (
                "redact_json",
                redact_json(&json_val, &default_keys).to_string(),
            ),
            (
                "redact_file_text_with_keys(assign)",
                redact_file_text_with_keys(&assign_line, &default_keys),
            ),
            (
                "redact_file_text_with_keys(json)",
                redact_file_text_with_keys(&json_line, &default_keys),
            ),
            (
                "mask_judged_text(assign)",
                mask_judged_text(&assign_line, &default_keys, &dlp),
            ),
            (
                "mask_judged_text(json)",
                mask_judged_text(&json_line, &default_keys, &dlp),
            ),
        ] {
            assert!(
                !out.contains(&secret_val),
                "seed={seed}: {surface} LEAKED multi-token security key {key:?}: {out:?}"
            );
        }
    }
    for benign_plural in [
        "max_tokens=4096",
        "max_output_tokens=8192",
        "total_reasoning_tokens=1536",
        "used_prompt_tokens=2048",
        "max_context_tokens=32000",
        "cached_input_tokens=512",
    ] {
        assert_eq!(
            redact_text_with_keys(benign_plural, &default_keys),
            benign_plural,
            "seed={seed}: benign LLM plural token telemetry over-redacted"
        );
        assert_eq!(
            redact_file_text_with_keys(benign_plural, &default_keys),
            benign_plural,
            "seed={seed}: benign LLM plural token telemetry over-redacted on Judge surface"
        );
    }

    // E. Cross-field `is_python_raw_regex_at` limit boundary & `level > 0`
    //    Python string prefix secret literals:
    //    1. Unclosed `r'` inside a JSON string MUST NOT scan past the string's
    //       closing quote into a later field (`"other": "' \\s*'"`).
    let cross_field = r#"{"log": "{'token': r'MY_SECRET", "other": "' \s*'}"}"#;
    for (surface, out) in [
        (
            "redact_file_text_with_keys",
            redact_file_text_with_keys(cross_field, &default_keys),
        ),
        (
            "redact_text_with_keys",
            redact_text_with_keys(cross_field, &default_keys),
        ),
    ] {
        assert!(
            !out.contains("MY_SECRET"),
            "seed={seed}: {surface} LEAKED cross-field unclosed raw string secret: {out:?}"
        );
        assert!(
            out.contains(r#""other": "' \s*'}"#),
            "seed={seed}: {surface} corrupted following JSON field: {out:?}"
        );
    }

    //    2. Non-regex `b'...'`, `r'...'`, and interpolation-free `f'...'` secret
    //       literals MUST NEVER be spared at `level > 0` or top-level under
    //       `Operators::Keep` or `Operators::Mask`.
    for prefix in [
        "b", "B", "r", "R", "u", "U", "f", "F", "rb", "br", "rf", "fr",
    ] {
        let secret_val = format!("MyRealSecret{}", rng.word(ALNUM, 8, 12));
        let nested_json = format!(r#"{{"log": "{{'token': {prefix}'{secret_val}'}}"}}"#);
        let top_assign = format!("token = {prefix}'{secret_val}'");
        for (label, input) in [("nested_json", &nested_json), ("top_assign", &top_assign)] {
            for (surface, out) in [
                (
                    "redact_file_text_with_keys",
                    redact_file_text_with_keys(input, &default_keys),
                ),
                (
                    "mask_judged_text",
                    mask_judged_text(input, &default_keys, &dlp),
                ),
                (
                    "redact_text_with_keys",
                    redact_text_with_keys(input, &default_keys),
                ),
            ] {
                assert!(
                    !out.contains(&secret_val),
                    "seed={seed}: {surface} ({label}, prefix={prefix}) LEAKED {secret_val:?}: {out:?}"
                );
            }
        }
    }

    //    3. Genuine raw regexes and interpolated f-strings stay readable on Judge surfaces.
    let nested_raw_regex = r#"{"log": "{'token': r'(?i)HKLM\\\\(?:SAM|SYSTEM)'}"}"#;
    assert_eq!(
        redact_file_text_with_keys(nested_raw_regex, &default_keys),
        nested_raw_regex,
        "seed={seed}: genuine nested raw regex over-redacted"
    );
    let interp_fstring = r#"token = f"Bearer {user_token}""#;
    for (surface, out) in [
        (
            "redact_file_text_with_keys",
            redact_file_text_with_keys(interp_fstring, &default_keys),
        ),
        (
            "mask_judged_text",
            mask_judged_text(interp_fstring, &default_keys, &dlp),
        ),
    ] {
        assert_eq!(
            out, interp_fstring,
            "seed={seed}: {surface} over-redacted interpolated f-string: {out:?}"
        );
    }
}

/// Deterministic seeded property/invariant sweep for Judge-surface regex
/// preservation (2026-12-30 incident: `sed -E "s/(Bearer |key=|token=|api-key=)[^ \"]+/\\1REDACTED/gi"`).
///
/// Proves two simultaneous invariants:
/// 1. Secret-redaction / search regexes over secret-named keys, flags, and
///    query parameters stay byte-for-byte intact on Judge surfaces
///    (`mask_judged_text` and `redact_file_text_with_keys`).
/// 2. Real and adversarial credentials shaped near regex syntax (`)Secret`,
///    `"[^"Secret"`, `\SSecret`, `My$ecret(1)&2`, canonical tokens) NEVER
///    survive `mask_judged_text`, `redact_file_text_with_keys`, or
///    `redact_text_with_keys`.
#[test]
fn sweep_judge_preserves_secret_redaction_regexes_while_masking_real_secrets() {
    let seed = sweep_setting("MW_SWEEP_SEED", 2026_1230);
    let cases = sweep_setting("MW_SWEEP_CASES", 200);
    let mut rng = SplitMix64(seed);
    let default_keys = vec![
        "api_key".to_owned(),
        "token".to_owned(),
        "secret".to_owned(),
        "password".to_owned(),
        "authorization".to_owned(),
    ];
    let dlp = judge_dlp();

    // Exact incident pins.
    let exact_regex_pins = [
        r#"sudo journalctl -u basalt-judge.service -n 20 --no-pager | sed -E "s/(Bearer |key=|token=|api-key=)[^ \"]+/\\1REDACTED/gi""#,
        r#"sed -E 's/api-key="[^"]+"/api-key="[REDACTED]"/g'"#,
        r#"sed -E 's/(api-key=)"[^"]+"/\1"REDACTED"/g'"#,
        r#"sed -E "s/(Bearer|key=|token=|api-key=)[A-Za-z0-9_-]+/\\1REDACTED/gi""#,
        r#"rg --no-heading 'token=\S+'"#,
        r#"sed -E 's/password=([^" ]+)/password=[REDACTED]/g'"#,
        r#"grep -E '(--api-key=|--token=)[^ ]+'"#,
        r#"rg '\?api_key=[^&]+'"#,
        r#"sed -E 's/(Authorization:|api-key=)[^ \"]+/\\1REDACTED/gi'"#,
    ];
    for pin in exact_regex_pins {
        for (surface, out) in [
            (
                "mask_judged_text",
                mask_judged_text(pin, &default_keys, &dlp),
            ),
            (
                "redact_file_text_with_keys",
                redact_file_text_with_keys(pin, &default_keys),
            ),
        ] {
            assert_eq!(
                out, pin,
                "seed={seed}: {surface} mangled regex pin {pin:?} -> {out:?}"
            );
        }
    }

    let key_names = [
        "api-key",
        "api_key",
        "token",
        "access_token",
        "password",
        "secret",
    ];
    let regex_rhs = [
        r#")[^ \"]+"#,
        r")[A-Za-z0-9_-]+",
        r")\S+",
        r"([^&\s]+)",
        r"(?:[0-9a-f]{32})",
        r"\S+",
        r"\w{16,}",
        r".*",
        r".+?",
        r#""[^"]+""#,
    ];

    for case in 0..cases {
        let key = rng.pick(&key_names);
        let rhs = rng.pick(&regex_rhs);
        let pattern_cmd = if rhs.starts_with(')') {
            format!(r#"sed -E "s/(Bearer |key=|{key}={rhs}/\\1REDACTED/gi""#)
        } else {
            format!(r#"rg -n '{key}={rhs}' app.log"#)
        };
        for (surface, out) in [
            (
                "mask_judged_text",
                mask_judged_text(&pattern_cmd, &default_keys, &dlp),
            ),
            (
                "redact_file_text_with_keys",
                redact_file_text_with_keys(&pattern_cmd, &default_keys),
            ),
        ] {
            assert_eq!(
                out, pattern_cmd,
                "seed={seed} case={case}: {surface} mangled regex {pattern_cmd:?} -> {out:?}"
            );
        }

        // Adversarial secrets shaped right next to regex characters MUST NEVER leak.
        let rand_secret = format!("Zx9{}", rng.word(ALNUM, 12, 16));
        let sk = format!("sk-proj-{}", rng.word(ALNUM, 20, 24));
        let akia = format!(
            "AKIA{}",
            rng.word("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", 16, 16)
        );
        let adversarial_cases = [
            (format!("{key}=){rand_secret}"), rand_secret.clone()),
            (
                format!(r#"{key}="[^\"]{rand_secret}""#),
                rand_secret.clone(),
            ),
            (format!("{key}=[^{rand_secret}]"), rand_secret.clone()),
            (format!("{key}=).*{rand_secret}"), rand_secret.clone()),
            (format!("{key}=.*{rand_secret}"), rand_secret.clone()),
            (format!("{key}=)/{rand_secret}"), rand_secret.clone()),
            (format!(r"{key}=\S{rand_secret}"), rand_secret.clone()),
            (
                format!("{key}=My$ecret({rand_secret})&2"),
                rand_secret.clone(),
            ),
            (format!("Bearer {sk}"), sk.clone()),
            (format!("?{key}={akia}"), akia.clone()),
        ];
        for (input, needle) in adversarial_cases {
            for (surface, out) in [
                (
                    "mask_judged_text",
                    mask_judged_text(&input, &default_keys, &dlp),
                ),
                (
                    "redact_file_text_with_keys",
                    redact_file_text_with_keys(&input, &default_keys),
                ),
                (
                    "redact_text_with_keys",
                    redact_text_with_keys(&input, &default_keys),
                ),
            ] {
                assert!(
                    !out.contains(&needle),
                    "seed={seed} case={case}: {surface} LEAKED {needle:?} in {input:?} -> {out:?}"
                );
            }
        }
        for bracket_input in [
            format!("{key}=)[{rand_secret}]"),
            format!(r"{key}=)\S+/{rand_secret}"),
        ] {
            for (surface, out) in [
                (
                    "mask_judged_text",
                    mask_judged_text(&bracket_input, &default_keys, &dlp),
                ),
                (
                    "redact_text_with_keys",
                    redact_text_with_keys(&bracket_input, &default_keys),
                ),
            ] {
                assert!(
                    !out.contains(&rand_secret),
                    "seed={seed} case={case}: {surface} LEAKED {rand_secret:?} in {bracket_input:?} -> {out:?}"
                );
            }
        }
    }
}
