//! F1-A foundation regression and deterministic property tests.
//! Each focused class stays below two seconds in the default configuration.

use mw_core::config::dlp::DlpConfig;
use mw_core::dlp::DlpEngine;
use mw_core::redaction::{redact_json, redact_text};
use serde_json::json;

struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() as usize) % bound
    }
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

/// F1-A deterministic seeded property: every shared-view obfuscation of a
/// canonical token must be masked, idempotently, within the focused-test budget.
#[test]
fn f1a_seeded_shared_view_obfuscation_property_under_two_seconds() {
    let started = std::time::Instant::now();
    let seed = env_u64("MW_PROP_SEED", 0xF1A0_2026_1227_0001);
    let cases = env_u64("MW_PROP_CASES", 48) as usize;
    let mut rng = SplitMix64(seed);
    let secret = "sk-proj-ABCDEFGHIJKLMNOPQRSTuvwxyzn012345";
    let invisibles = [
        "\u{200B}",
        "\u{3164}",
        "\u{2800}",
        "\u{115F}",
        "\u{009B}0K",
        "\x07",
        "\x7F",
    ];

    for case in 0..cases {
        let mut candidate = String::new();
        for (index, ch) in secret.chars().enumerate() {
            if rng.below(5) == 0 {
                candidate.push_str(invisibles[rng.below(invisibles.len())]);
            }
            match (case % 4, ch) {
                (1, 'A') => candidate.push('\u{1D504}'),
                (1, '2') => candidate.push('\u{00B2}'),
                (1, 'n') => candidate.push('\u{207F}'),
                (2, 'w') => candidate.push('\u{051D}'),
                (2, 'I') => candidate.push('\u{04C0}'),
                _ => candidate.push(ch),
            }
            if index % 7 == 0 && rng.below(3) == 0 {
                candidate.push_str(invisibles[rng.below(invisibles.len())]);
            }
        }
        let out = redact_text(&candidate);
        assert!(
            out.contains("<redacted>") && !out.contains("uvwxyzn012345"),
            "seed={seed:#x} case={case} leaked obfuscated canonical token\ninput={candidate:?}\nout={out:?}"
        );
        assert_eq!(
            redact_text(&out),
            out,
            "seed={seed:#x} case={case} not idempotent"
        );
    }
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "F1-A property exceeded 2s: {:?}",
        started.elapsed()
    );
}

#[test]
fn f1a_padding_beyond_leaf_budget_cannot_hide_split_secret() {
    let started = std::time::Instant::now();
    let mut object = serde_json::Map::new();
    for index in 0..513 {
        object.insert(format!("pad{index}"), json!("x"));
    }
    object.insert("part1".into(), json!("sk-proj-ABC"));
    object.insert("part2".into(), json!("DEFGHIJKLMNOPQRSTuvwxyzn012345"));
    let value = serde_json::Value::Object(object);
    let out = mw_core::redaction::redact_json(&value, &[]);
    let rendered = serde_json::to_string(&out).unwrap();
    assert!(
        !rendered.contains("sk-proj-ABC") && !rendered.contains("DEFGHIJKLMNOPQRSTuvwxyzn012345"),
        "padding hid a split canonical secret: {rendered}"
    );
    assert!(rendered.contains("<redacted>"), "{rendered}");
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
}

#[test]
fn f1a_assignment_operator_variants_never_leak_rhs() {
    let started = std::time::Instant::now();
    for operator in [":=", "=>", "+=", "||=", "??="] {
        let input = format!("password{operator}hunter2");
        let out = redact_text(&input);
        assert!(
            !out.contains("hunter2") && out.contains("<redacted>") && out.contains(operator),
            "operator {operator:?} leaked or was corrupted: {input:?} -> {out:?}"
        );
    }
    let comparison = "password==hunter2";
    assert_eq!(
        redact_text(comparison),
        comparison,
        "== is not an assignment"
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
}

fn f1a_test_base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let value = (chunk[0] as u32) << 16
            | (chunk.get(1).copied().unwrap_or(0) as u32) << 8
            | chunk.get(2).copied().unwrap_or(0) as u32;
        out.push(ALPHABET[((value >> 18) & 63) as usize] as char);
        out.push(ALPHABET[((value >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[((value >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(value & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn f1a_non_utf8_base64() -> String {
    f1a_test_base64(&[
        0xff, 0xfe, 0xfd, 0xfc, 0xfb, 0xfa, 0xf9, 0xf8, 0xf7, 0xf6, 0xf5, 0xf4,
    ])
}

fn f1a_control_filtered_base64() -> String {
    f1a_test_base64(b"benign\x01payload")
}

#[test]
fn f1a_base64_candidate_count_length_and_decoded_byte_bounds_fail_closed() {
    let started = std::time::Instant::now();
    let engine = DlpEngine::from_config(&DlpConfig::default());

    let small = "YWJjZGVmZ2hpamts"; // 12 decoded bytes
    let count_input = vec![small; 65].join(" ");
    let (_, count_exceeded) = engine.scan_bounded(&count_input);
    assert!(count_exceeded, "65th base64 candidate was silently skipped");

    let long_input = format!("{}A", "AB".repeat(4_096));
    let (_, length_exceeded) = engine.scan_bounded(&long_input);
    assert!(
        length_exceeded,
        "overlong base64 candidate was silently skipped"
    );
    for homogeneous_padding in ["f".repeat(45), "R".repeat(100 * 1024)] {
        let (_, padding_exceeded) = engine.scan_bounded(&homogeneous_padding);
        assert!(!padding_exceeded, "single-byte padding became a candidate");
    }

    let encoded = f1a_test_base64(&vec![b'A'; 6_000]);
    assert!(encoded.len() <= 8_192);
    let bytes_input = vec![encoded; 11].join(" ");
    let (_, bytes_exceeded) = engine.scan_bounded(&bytes_input);
    assert!(bytes_exceeded, "decoded-byte budget exhaustion was silent");

    let result = engine.scan_subject(&count_input, false, &DlpConfig::default().actions);
    assert!(result.bounds_exceeded && !result.is_clear());
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
}

#[test]
fn f1a_rlo_budget_exhaustion_masks_instead_of_scanning_partial_views() {
    let started = std::time::Instant::now();
    let input = format!("\u{202E}{}", "A".repeat(262_144));
    let views = mw_core::scan_view::build_reversed_rlo_views(&input);
    assert!(views.bounds_exceeded);
    assert_eq!(redact_text(&input), mw_core::secret_corpus::MASK);
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
}

#[test]
fn f1a_base64_exhaustion_also_marks_every_later_candidate() {
    let engine = DlpEngine::from_config(&DlpConfig::default());
    let benign = "YWJjZGVmZ2hpamts"; // 12 decoded bytes, varied content
    let secret = "sk-proj-ABCDEFGHIJKLMNOPQRSTuvwxyzn012345";
    let encoded_secret = f1a_test_base64(secret.as_bytes());
    let input = std::iter::repeat_n(benign, 65)
        .chain(std::iter::once(encoded_secret.as_str()))
        .collect::<Vec<_>>()
        .join(" ");

    let (_, bounds_exceeded, bounds_spans) = engine.scan_bounded_with_spans(&input);
    assert!(bounds_exceeded);
    assert!(
        bounds_spans
            .iter()
            .any(|&(start, end)| input.get(start..end) == Some(encoded_secret.as_str())),
        "the candidate after the exhausted budget was not marked: {bounds_spans:?}"
    );

    let masked = mw_core::judge_mask::mask_judged_text(&input, &[], &engine);
    assert!(
        !masked.contains(&encoded_secret),
        "a candidate after budget exhaustion remained readable: {masked}"
    );
}

#[test]
fn f1a_base64_invalid_padding_does_not_consume_secret_budget() {
    let engine = DlpEngine::from_config(&DlpConfig::default());
    let non_utf8 = f1a_non_utf8_base64();
    let invalid_syntax = "ABCDEFGHIJKLMNOPQ"; // 17 data chars: invalid base64 length.
    let secret = "sk-proj-ABCDEFGHIJKLMNOPQRSTuvwxyzn012345";
    let encoded_secret = f1a_test_base64(secret.as_bytes());
    let input = std::iter::repeat_n(non_utf8.as_str(), 40)
        .chain(std::iter::repeat_n(invalid_syntax, 40))
        .chain(std::iter::once(encoded_secret.as_str()))
        .collect::<Vec<_>>()
        .join(" ");

    let (hits, bounds_exceeded, bounds_spans) = engine.scan_bounded_with_spans(&input);
    assert!(
        !bounds_exceeded && bounds_spans.is_empty(),
        "undecodable padding consumed the secret budget: {bounds_exceeded}, {bounds_spans:?}"
    );
    assert!(
        hits.iter().any(|hit| {
            hit.category == mw_core::dlp::DlpCategory::Secret
                && input.get(hit.start..hit.end) == Some(encoded_secret.as_str())
        }),
        "the valid candidate after invalid padding was not scanned: {hits:?}"
    );

    let masked = mw_core::judge_mask::mask_judged_text(&input, &[], &engine);
    assert!(masked.contains(&non_utf8), "invalid padding was rewritten");
    assert!(
        masked.contains(invalid_syntax),
        "invalid padding was rewritten"
    );
    assert!(
        !masked.contains(&encoded_secret),
        "encoded secret remained readable"
    );
}

#[test]
fn f1a_base64_control_filtered_padding_does_not_consume_secret_budget() {
    let engine = DlpEngine::from_config(&DlpConfig::default());
    let control = f1a_control_filtered_base64();
    let secret = "sk-proj-ABCDEFGHIJKLMNOPQRSTuvwxyzn012345";
    let encoded_secret = f1a_test_base64(secret.as_bytes());
    let input = std::iter::repeat_n(control.as_str(), 65)
        .chain(std::iter::once(encoded_secret.as_str()))
        .collect::<Vec<_>>()
        .join(" ");

    let (hits, bounds_exceeded, bounds_spans) = engine.scan_bounded_with_spans(&input);
    assert!(
        !bounds_exceeded && bounds_spans.is_empty(),
        "control-filtered padding consumed the secret budget: {bounds_exceeded}, {bounds_spans:?}"
    );
    assert!(
        hits.iter().any(|hit| {
            hit.category == mw_core::dlp::DlpCategory::Secret
                && input.get(hit.start..hit.end) == Some(encoded_secret.as_str())
        }),
        "the valid candidate after control-filtered padding was not scanned: {hits:?}"
    );

    let masked = mw_core::judge_mask::mask_judged_text(&input, &[], &engine);
    assert!(
        masked.contains(&control),
        "control-filtered padding was rewritten"
    );
    assert!(
        !masked.contains(&encoded_secret),
        "encoded secret remained readable"
    );
}

#[test]
fn f1a_base64_post_budget_marks_every_later_structural_candidate() {
    let engine = DlpEngine::from_config(&DlpConfig::default());
    let benign = "YWJjZGVmZ2hpamts";
    let non_utf8 = f1a_non_utf8_base64();
    let invalid_syntax = "ABCDEFGHIJKLMNOPQ";
    let secret = "sk-proj-ABCDEFGHIJKLMNOPQRSTuvwxyzn012345";
    let encoded_secret = f1a_test_base64(secret.as_bytes());
    let input = std::iter::repeat_n(benign, 64)
        .chain(std::iter::repeat_n(non_utf8.as_str(), 8))
        .chain(std::iter::repeat_n(invalid_syntax, 8))
        .chain(std::iter::once(encoded_secret.as_str()))
        .collect::<Vec<_>>()
        .join(" ");

    let (_, bounds_exceeded, bounds_spans) = engine.scan_bounded_with_spans(&input);
    assert!(bounds_exceeded, "the valid candidate count bound was lost");
    let masked = mw_core::judge_mask::mask_judged_text(&input, &[], &engine);
    for candidate in [non_utf8.as_str(), invalid_syntax, encoded_secret.as_str()] {
        assert!(
            bounds_spans
                .iter()
                .any(|&(start, end)| input.get(start..end) == Some(candidate)),
            "a structural candidate after count exhaustion was not marked: {candidate:?}, {bounds_spans:?}"
        );
        assert!(
            !masked.contains(candidate),
            "a structural candidate after count exhaustion remained readable: {candidate:?}"
        );
    }
}

#[test]
fn f1a_base64_post_budget_marks_utf16_encoded_secret_without_decoding() {
    let engine = DlpEngine::from_config(&DlpConfig::default());
    let benign = "YWJjZGVmZ2hpamts";
    let secret = "sk-proj-ABCDEFGHIJKLMNOPQRSTuvwxyzn012345";
    // U+FFFF makes the decoded byte stream invalid UTF-8; plain ASCII UTF-16LE
    // would contain NULs, which are valid UTF-8 and allowed by the old filter.
    let utf16_input = format!("\u{FFFF}{secret}\u{FFFF}");
    let utf16_bytes: Vec<u8> = utf16_input
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    let encoded_utf16 = f1a_test_base64(&utf16_bytes);
    let input = std::iter::repeat_n(benign, 64)
        .chain(std::iter::once(encoded_utf16.as_str()))
        .collect::<Vec<_>>()
        .join(" ");

    let (_, bounds_exceeded, bounds_spans) = engine.scan_bounded_with_spans(&input);
    assert!(
        bounds_exceeded,
        "the post-budget UTF-16 candidate passed through without a bounds verdict"
    );
    assert!(
        bounds_spans
            .iter()
            .any(|&(start, end)| input.get(start..end) == Some(encoded_utf16.as_str())),
        "the UTF-16 candidate was not shape-marked: {bounds_spans:?}"
    );
    let masked = mw_core::judge_mask::mask_judged_text(&input, &[], &engine);
    assert!(
        !masked.contains(&encoded_utf16),
        "the post-budget UTF-16 candidate remained readable"
    );
}

#[test]
fn f1a_base64_classification_work_ceiling_still_fails_closed() {
    let started = std::time::Instant::now();
    let engine = DlpEngine::from_config(&DlpConfig::default());
    let non_utf8 = f1a_non_utf8_base64(); // 16 candidate bytes, 12 non-UTF-8 decoded bytes.
    let secret = "sk-proj-ABCDEFGHIJKLMNOPQRSTuvwxyzn012345";
    let encoded_secret = f1a_test_base64(secret.as_bytes());
    // 33,000 * 16 = 528,000 candidate bytes, above the derived 524,288-byte
    // classification ceiling (8,192 * 64), without using valid text candidates.
    let input = std::iter::repeat_n(non_utf8.as_str(), 33_000)
        .chain(std::iter::once(encoded_secret.as_str()))
        .collect::<Vec<_>>()
        .join(" ");

    let (_, bounds_exceeded, bounds_spans) = engine.scan_bounded_with_spans(&input);
    assert!(bounds_exceeded, "classification work exhaustion was silent");
    assert!(
        bounds_spans
            .iter()
            .any(|&(start, end)| input.get(start..end) == Some(encoded_secret.as_str())),
        "the candidate beyond the work ceiling was not marked: {bounds_spans:?}"
    );
    let masked = mw_core::judge_mask::mask_judged_text(&input, &[], &engine);
    assert!(
        !masked.contains(&encoded_secret),
        "encoded secret remained readable"
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
}

#[test]
fn f1a_depth_bound_preserves_shallow_split_spans_and_masks_deep_subtree() {
    let mut deep = serde_json::json!("DEEP_SIBLING_SENTINEL");
    for _ in 0..70 {
        deep = serde_json::json!({"nested": deep});
    }
    let value = serde_json::json!({
        "a": "sk-proj-ABC",
        "b": "DEFGHIJKLMNOPQRSTuvwxyzn012345",
        "z": deep,
    });

    let out = redact_json(&value, &[]);
    let rendered = serde_json::to_string(&out).unwrap();
    assert!(
        out.is_object(),
        "depth excess masked the whole root: {rendered}"
    );
    assert!(!rendered.contains("sk-proj-ABC"), "{rendered}");
    assert!(
        !rendered.contains("DEFGHIJKLMNOPQRSTuvwxyzn012345"),
        "{rendered}"
    );
    assert!(
        !rendered.contains("DEEP_SIBLING_SENTINEL"),
        "over-depth subtree was not masked: {rendered}"
    );
    assert!(rendered.contains("<redacted>"), "{rendered}");
}

const F1A_SPLIT_HEAD: &str = "sk-proj-ABC";
const F1A_SPLIT_TAIL: &str = "DEFGHIJKLMNOPQRSTuvwxyzn012345";

#[test]
fn f1a_depth_bound_masks_shallow_fragment_when_deep_tail_is_omitted() {
    for reverse in [true, false] {
        let deep_leaf = if reverse {
            F1A_SPLIT_HEAD
        } else {
            F1A_SPLIT_TAIL
        };
        let mut deep = serde_json::json!(deep_leaf);
        for _ in 0..70 {
            deep = serde_json::json!({"nested": deep});
        }
        let value = if reverse {
            serde_json::json!({"z": deep, "a": F1A_SPLIT_TAIL})
        } else {
            serde_json::json!({"a": F1A_SPLIT_HEAD, "z": deep})
        };

        let out = redact_json(&value, &[]);
        let rendered = serde_json::to_string(&out).unwrap();
        assert!(out.is_object(), "reverse={reverse}: {rendered}");
        assert!(
            !rendered.contains(F1A_SPLIT_HEAD),
            "reverse={reverse}: shallow head fragment remained readable: {rendered}"
        );
        assert!(
            !rendered.contains(F1A_SPLIT_TAIL),
            "reverse={reverse}: shallow tail fragment remained readable: {rendered}"
        );
        assert_eq!(
            redact_json(&out, &[]),
            out,
            "reverse={reverse}: depth masking was not idempotent"
        );
    }
}

#[test]
fn f1a_depth_bound_masks_shallow_siblings_and_obfuscated_original_spans() {
    let mut deep = serde_json::json!(F1A_SPLIT_TAIL);
    for _ in 0..70 {
        deep = serde_json::json!({"nested": deep});
    }
    let value = serde_json::json!({
        "a": "sk-\u{200B}proj-ABC",
        "ok": "ordinary words",
        "z": deep,
    });

    let out = redact_json(&value, &[]);
    let rendered = serde_json::to_string(&out).unwrap();
    assert!(out.is_object(), "{rendered}");
    assert_eq!(out["a"], serde_json::json!(mw_core::secret_corpus::MASK));
    assert_eq!(out["ok"], serde_json::json!(mw_core::secret_corpus::MASK));
    assert!(!rendered.contains("proj"), "{rendered}");
    assert!(!rendered.contains("ordinary words"), "{rendered}");
    assert!(!rendered.contains(F1A_SPLIT_TAIL), "{rendered}");
    assert_eq!(
        redact_json(&out, &[]),
        out,
        "depth masking was not idempotent"
    );
}

#[test]
fn f1a_embedded_depth_bound_masks_shallow_fragment() {
    let mut deep = serde_json::json!(F1A_SPLIT_TAIL);
    for _ in 0..70 {
        deep = serde_json::json!({"nested": deep});
    }
    let inner = serde_json::json!({"a": F1A_SPLIT_HEAD, "z": deep}).to_string();
    let value = serde_json::json!({"payload": inner});

    let out = redact_json(&value, &[]);
    let rendered = serde_json::to_string(&out).unwrap();
    assert!(out.is_object(), "{rendered}");
    assert!(!rendered.contains(F1A_SPLIT_HEAD), "{rendered}");
    assert!(!rendered.contains(F1A_SPLIT_TAIL), "{rendered}");
    assert!(rendered.contains("<redacted>"), "{rendered}");
    let payload = out["payload"].as_str().expect("payload remains a string");
    let parsed: serde_json::Value =
        serde_json::from_str(payload).expect("masked embedded payload remains valid JSON");
    assert!(parsed.is_object(), "{parsed}");
    assert_eq!(
        redact_json(&out, &[]),
        out,
        "embedded depth masking was not idempotent"
    );
}

#[test]
fn f1a_batch_depth_bound_matches_independent_redaction() {
    let mut deep = serde_json::json!(F1A_SPLIT_TAIL);
    for _ in 0..70 {
        deep = serde_json::json!({"nested": deep});
    }
    let value = serde_json::json!({"a": F1A_SPLIT_HEAD, "z": deep});
    let batch = mw_core::redaction::JsonBatchRedactor::new(&[]);

    let first = batch.redact(&value);
    let second = batch.redact(&value);
    let independent = redact_json(&value, &[]);
    assert_eq!(first, independent);
    assert_eq!(second, independent);
    let rendered = serde_json::to_string(&first).unwrap();
    assert!(!rendered.contains(F1A_SPLIT_HEAD), "{rendered}");
    assert!(!rendered.contains(F1A_SPLIT_TAIL), "{rendered}");
}
