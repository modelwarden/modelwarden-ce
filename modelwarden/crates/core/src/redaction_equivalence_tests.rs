//! Frozen pre-optimization oracle and inert configured-key performance corpus.
use super::*;

/// R3-names (review #26623, #27158) moved the quoted-name rule out of the field
/// patterns into [`quoted_fields::mask_quoted_fields`], run keyless too. This
/// reference runs that pass where the shipped code does, so the comparison
/// still checks everything around it; the rule itself is checked by the
/// redaction invariant sweeps (`tests/redaction_invariant_sweep_test.rs`).
fn legacy_quoted_fields(text: String, keys: &[String]) -> String {
    quoted_fields::mask_quoted_fields(&text, &RedactionContext::new(keys), Operators::Mask)
        .into_owned()
}

fn legacy_redact_text(input: &str) -> String {
    redact_text(input)
}

/// Mask configured sensitive fields in assignments and command arguments as
/// well as the credential patterns recognized by `legacy_redact_text`.
fn legacy_redact_text_with_keys(input: &str, keys: &[String]) -> String {
    static FIELDS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
        [
            r#"(?i)([a-z0-9_.-]+)(\s*[=:]\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s;&|<>"']+)"#,
            r#"(?i)(--[a-z0-9_.-]+)(\s+)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s;&|<>"']+)"#,
        ]
        .iter()
        .map(|pattern| Regex::new(pattern).expect("diagnostic field expression"))
        .collect()
    });
    let text = legacy_redact_text(input);
    if keys.is_empty() {
        return text;
    }
    let text = FIELDS.iter().fold(text, |text, pattern| {
        pattern
            .replace_all(&text, |capture: &regex::Captures<'_>| {
                let key = capture[1].trim_start_matches('-');
                if legacy_is_sensitive_key(key, keys) {
                    format!("{}{}{}", &capture[1], &capture[2], MASK)
                } else {
                    capture[0].to_owned()
                }
            })
            .into_owned()
    });
    legacy_quoted_fields(text, keys)
}

fn legacy_redact_json(value: &Value, configured_keys: &[String]) -> Value {
    legacy_redact_value(value, configured_keys, 0, 0)
}

fn legacy_normalized_key(key: &str) -> String {
    key.chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

fn legacy_is_sensitive_key(key: &str, configured_keys: &[String]) -> bool {
    let normalized = legacy_normalized_key(key);
    [
        "password",
        "passwordverifier",
        "adminbearer",
        "hmackey",
        "passwd",
        "secret",
        "apikey",
        "accesstoken",
        "refreshtoken",
        "authorization",
        "cookie",
        "privatekey",
        "licensetoken",
        "approvaltoken",
    ]
    .iter()
    .any(|key| normalized == *key || normalized.ends_with(key))
        || configured_keys
            .iter()
            .any(|configured| crate::secret_corpus::matches_configured_key(key, configured))
}

fn legacy_redact_value(
    value: &Value,
    keys: &[String],
    depth: usize,
    embedded_depth: usize,
) -> Value {
    if depth > 64 || embedded_depth > 16 {
        return Value::String(MASK.into());
    }
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, value)| {
                    // R3-names: the object-key rule is the quoted-name predicate.
                    let kind = quoted_fields::ValueKind::of(value);
                    let value = if legacy_is_sensitive_key(key, keys)
                        || quoted_fields::masks_field(key, kind, &RedactionContext::new(keys))
                    {
                        Value::String(MASK.into())
                    } else {
                        legacy_redact_value(value, keys, depth + 1, embedded_depth)
                    };
                    // Object keys can themselves contain copied credentials.
                    (legacy_redact_text_with_keys(key, keys), value)
                })
                .collect(),
        ),
        Value::Array(values) => Value::Array(
            values
                .iter()
                .map(|value| legacy_redact_value(value, keys, depth + 1, embedded_depth))
                .collect(),
        ),
        Value::String(text) => {
            // Preserve JSON encoded in a string as a string, including nested
            // strings, without trusting that its field names are the outer ones.
            let trimmed = text.trim();
            if (trimmed.starts_with('{') || trimmed.starts_with('[') || trimmed.starts_with('"'))
                && let Ok(parsed) = serde_json::from_str::<Value>(trimmed)
            {
                let projected = legacy_redact_value(&parsed, keys, depth + 1, embedded_depth + 1);
                if projected != parsed {
                    return Value::String(
                        serde_json::to_string(&projected).unwrap_or_else(|_| MASK.into()),
                    );
                }
            }
            Value::String(legacy_redact_text_with_keys(text, keys))
        }
        _ => value.clone(),
    }
}

fn representative_values() -> Vec<Value> {
    vec![
        serde_json::json!({
            "timestamp":"2026-09-13T12:00:00Z", "event_id":"fixture-event", "session_id":"fixture-session",
            "provider":"fixture-provider", "model":"fixture-model", "module":"audit", "level":"info",
            "tool_name":"read_file", "tool_args":{"path":"/workspace/readme.md","limit":100},
            "message":"request completed status=200 route=primary", "final_action":"allowed",
            "risk_level":"low", "judge_reasoning":"ordinary explanation", "wire_format":"openai",
            "request_id":"fixture-request", "duration_ms":12.5, "success":true, "optional":null
        }),
        serde_json::json!({
            "timestamp":"2026-09-13T12:30:00Z", "module":"component", "level":"warn",
            "message":"retry attempt=2 fixture_secret=synthetic-private-value status=429",
            "data":{"route":"fixture-route", "headers":{"Authorization":"Bearer synthetic-value", "Content-Type":"application/json"},
                "args":["--fixture-secret synthetic-value", "ordinary words", "trace_id=public-fixture"],
                "nested":"{\"fixture_secret\":\"synthetic-value\",\"safe\":42}"}
        }),
        serde_json::json!({
            "timestamp":"2026-09-13T13:00:00Z", "module":"audit", "level":"error",
            "message":"A plain sentence with no assignments or flags.",
            "policy":{"enabled":true,"max_retries":3,"name":"fixture-policy"},
            "items":[{"name":"first","count":1},{"name":"second","count":2}],
            "metadata":{"fixture-secret-suffix":"synthetic-value","prefix_fixture_secret":"synthetic-value","safe":"ordinary"}
        }),
    ]
}

#[test]
fn configured_key_projection_matches_frozen_reference() {
    let key_sets = [
        vec![],
        vec![String::new()],
        vec!["!!!".to_owned()],
        vec!["fixture_secret".to_owned(), "trace-id".to_owned()],
        vec![
            "CUSTOM-key".to_owned(),
            "authorization".to_owned(),
            "séssion".to_owned(),
        ],
        vec![
            "api_key".to_owned(),
            "token".to_owned(),
            "secret".to_owned(),
            "password".to_owned(),
            "authorization".to_owned(),
        ],
    ];
    let mut values = representative_values();
    values.push(serde_json::json!({
        "CUSTOM_key":"synthetic-value", "prefixCUSTOM_key":"synthetic-value", "CUSTOM_keySuffix":"synthetic-value",
        "prefixCUSTOM_keySuffix":"unchanged", "session":"ordinary", "séssion":"ordinary",
        "Bearer synthetic-key-one":"first", "Bearer synthetic-key-two":"second",
        "array":[null,true,42,serde_json::json!(u64::MAX),serde_json::json!(i64::MIN)],
        "embedded":"{\"CUSTOM_key\":\"synthetic-value\",\"safe\":\"words\"}"
    }));
    let mut deep = serde_json::json!({"fixture_secret":"synthetic-value"});
    for _ in 0..70 {
        deep = serde_json::json!({"nested":deep});
    }
    values.push(deep);
    let texts = [
        "ordinary words",
        "",
        "public: ordinary",
        "--public ordinary",
        "fixture_secret='synthetic value' public=keep",
        "--fixture-secret \"synthetic value\"",
        "\"fixture_secret\":\"synthetic-value\",\"safe\":42",
        "séssion=ordinary",
        "CUSTOM-key=one prefixCUSTOM-key=two CUSTOM-keySuffix=three prefixCUSTOM-keySuffix=four",
        "authorization=\"Bearer synthetic-value\"; public=keep",
        "Cookie: synthetic=value\r\nPublic: keep",
        "https://fixture:synthetic@example.invalid/path?fixture_secret=synthetic&safe=keep",
        "2026-09-13T12:00:00Z",
        "fixture_secret=one\n--fixture-secret two\n'fixture_secret': 'three'",
        concat!(
            "-----BEGIN ",
            "PRIVATE KEY-----synthetic-----END PRIVATE KEY-----"
        ),
        r#""private_key":"synthetic-value""#,
        r#""passwordverifier":"synthetic-value""#,
    ];
    for keys in &key_sets {
        for value in &values {
            let expected = legacy_redact_json(value, keys);
            let actual = redact_json(value, keys);
            assert_eq!(
                serde_json::to_string(&actual).unwrap(),
                serde_json::to_string(&expected).unwrap()
            );
        }
        for text in texts {
            assert_eq!(
                redact_text_with_keys(text, keys),
                legacy_redact_text_with_keys(text, keys)
            );
        }
    }
}

#[test]
fn raw_nonempty_keys_activate_builtin_field_masking() {
    let text = "private_key=synthetic-value";
    assert_eq!(redact_text_with_keys(text, &[]), text);
    for keys in [vec![String::new()], vec!["!!!".to_owned()]] {
        let expected = format!("private_key={MASK}");
        assert_eq!(legacy_redact_text_with_keys(text, &keys), expected);
        assert_eq!(redact_text_with_keys(text, &keys), expected);
    }
    // R3-names (review #27158): a quoted name is masked by the one predicate on
    // every path, keyless included, so no key list is needed for it.
    let quoted = r#""private_key":"synthetic-value""#;
    for keys in [vec![], vec![String::new()]] {
        assert_eq!(
            redact_text_with_keys(quoted, &keys),
            format!("\"private_key\":{MASK}")
        );
    }
}

#[test]
fn configured_key_context_does_not_outlive_a_public_call() {
    let value = serde_json::json!({"custom_field": "synthetic-value", "message": "--custom-field synthetic-value"});
    let text = "custom_field=synthetic-value";
    for keys in [
        vec!["custom_field".to_owned()],
        vec![],
        vec!["other_field".to_owned()],
        vec!["CUSTOM-field".to_owned()],
        vec![],
    ] {
        assert_eq!(
            redact_json(&value, &keys),
            legacy_redact_json(&value, &keys)
        );
        assert_eq!(
            redact_text_with_keys(text, &keys),
            legacy_redact_text_with_keys(text, &keys)
        );
    }
}

#[test]
fn configured_field_syntax_matches_frozen_reference() {
    let key_sets = [
        vec![],
        vec!["!!!".to_owned()],
        vec!["custom_field".to_owned()],
        vec!["custom_field".to_owned(), "custom".to_owned()],
    ];
    for name in [
        "CUSTOM_field",
        "private_key",
        "public",
        "prefix_custom_field",
    ] {
        for value in [
            "synthetic-value",
            "'synthetic value'",
            "\"synthetic value\"",
            "Bearer synthetic-value",
        ] {
            let forms = [
                format!("{name}={value}; public=keep"),
                format!("{name} : {value} | public"),
                format!("--{name}\t{value}"),
                format!("--{name}\u{0085}{value}"),
                format!("\"{name}\":{value},\"public\":42"),
                format!("'{name}'\u{2028}: {value}}}"),
                format!("ordinary [{name}={value}] --{name} {value}"),
            ];
            for text in forms {
                for keys in &key_sets {
                    assert_eq!(
                        redact_text_with_keys(&text, keys),
                        legacy_redact_text_with_keys(&text, keys),
                        "field syntax differs: {text:?}, keys={keys:?}"
                    );
                }
            }
        }
    }
}

#[test]
#[ignore = "opt-in deterministic redaction benchmark; no files, network or provider calls"]
fn profile_configured_key_redaction() {
    let iterations = std::env::var("MW_REDACTION_BENCH_ITERATIONS")
        .ok()
        .and_then(|x| x.parse::<usize>().ok())
        .unwrap_or(5000);
    assert!((1..=100000).contains(&iterations));
    let values = representative_values();
    let keys: Vec<String> = [
        "api_key",
        "token",
        "secret",
        "password",
        "authorization",
        "fixture_secret",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    for value in &values {
        assert_eq!(redact_json(value, &keys), legacy_redact_json(value, &keys));
    }
    let mut samples = Vec::new();
    for _ in 0..3 {
        let started = std::time::Instant::now();
        for _ in 0..iterations {
            for value in &values {
                std::hint::black_box(redact_json(
                    std::hint::black_box(value),
                    std::hint::black_box(&keys),
                ));
            }
        }
        samples.push(started.elapsed().as_secs_f64() * 1000.0);
    }
    println!(
        "{}",
        serde_json::json!({"benchmark":"configured_key_redaction","iterations_per_sample":iterations,"values_per_iteration":values.len(),"configured_key_count":keys.len(),"samples_ms":samples})
    );
}

#[test]
#[ignore = "opt-in deterministic public text benchmark; no external effects"]
fn profile_public_text_redaction() {
    let cases = [
        ("ordinary", "A plain sentence with no assignments or flags."),
        ("timestamp", "2026-09-13T12:00:00Z"),
        (
            "public_assignment",
            "request completed status=200 route=primary",
        ),
        (
            "custom_field",
            "--custom-field 'synthetic value' public=keep",
        ),
    ];
    let keys: Vec<String> = [
        "api_key",
        "token",
        "secret",
        "password",
        "authorization",
        "custom_field",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    for (name, text) in cases {
        assert_eq!(
            redact_text_with_keys(text, &keys),
            legacy_redact_text_with_keys(text, &keys)
        );
        let mut legacy_ms = Vec::new();
        let mut current_ms = Vec::new();
        for sample in 0..3 {
            // Alternate order so startup and cache effects do not always favor one implementation.
            for legacy in if sample % 2 == 0 {
                [true, false]
            } else {
                [false, true]
            } {
                let started = std::time::Instant::now();
                for _ in 0..10000 {
                    let output = if legacy {
                        legacy_redact_text_with_keys(
                            std::hint::black_box(text),
                            std::hint::black_box(&keys),
                        )
                    } else {
                        redact_text_with_keys(
                            std::hint::black_box(text),
                            std::hint::black_box(&keys),
                        )
                    };
                    std::hint::black_box(output);
                }
                let elapsed = started.elapsed().as_secs_f64() * 1000.0;
                if legacy {
                    legacy_ms.push(elapsed);
                } else {
                    current_ms.push(elapsed);
                }
            }
        }
        println!(
            "{}",
            serde_json::json!({"benchmark":"public_text_redaction", "scenario":name, "iterations_per_sample":10000, "legacy_ms":legacy_ms, "current_ms":current_ms})
        );
    }
}
