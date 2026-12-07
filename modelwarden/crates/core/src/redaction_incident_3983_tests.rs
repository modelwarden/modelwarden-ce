//! Incident #3983 (2026-10-31): a key pool, `"api_keys": [...]`, written
//! into a tool call kept its keys in the audit row and in the judge prompt,
//! while scalar `"api_key"` values were masked. Fake keys only.

use serde_json::{Value, json};

use super::*;

const A: &str = "mwfakeOPAQUEq7Zr2Lx9Vb4Nc8Kd1Hs6Jt3Fw5Gy0Pm";
const B: &str = "mwfakeARRAYTn5Rk2Ws8Yq4Ze7Xa1Uc6Vb3";

fn pretty_config() -> String {
    serde_json::to_string_pretty(&json!({
        "provider_accounts": {"commandcode": {
            "display_name": "CommandCode",
            "api_key": A,
            "api_keys": [B, A],
            "api_key_refs": [{"kind": "file", "path": "/home/example/keys/k1"}],
            "transports": {"chat": {"endpoint": "https://api.example.test/v1", "format": "openai"}}
        }},
        "models": ["model-one", "model-two"],
        "keys_total": 3
    }))
    .expect("pretty config")
}

fn compact_config() -> String {
    serde_json::to_string(&serde_json::from_str::<Value>(&pretty_config()).unwrap()).unwrap()
}

fn assert_no_fake(text: &str) {
    assert!(
        !text.contains(A) && !text.contains(B),
        "a fake key survived: {text}"
    );
}

fn assert_controls_kept(text: &str) {
    for kept in [
        "model-one",
        "model-two",
        "/home/example/keys/k1",
        "CommandCode",
    ] {
        assert!(text.contains(kept), "{kept} was masked: {text}");
    }
}

#[test]
fn an_audit_row_keeps_no_key_pool_element_in_any_spelling() {
    // A Write of the config: compact, pretty, and the pretty text encoded
    // once more (an argument that is itself a JSON string).
    for content in [
        compact_config(),
        pretty_config(),
        serde_json::to_string(&pretty_config()).unwrap(),
    ] {
        let args = json!({"file_path": "/home/example/project/provider.json", "content": content});
        let projected = serde_json::to_string(&redact_json(&args, &[])).unwrap();
        assert_no_fake(&projected);
        assert_controls_kept(&projected);
    }
}

#[test]
fn a_key_pool_in_a_plain_command_is_masked() {
    // Not one JSON document, so only the text pass sees it.
    for command in [
        format!(r#"echo '{{"api_keys":["{A}","{B}"]}}' > /home/example/k.json"#),
        format!("printf '%s' \"{{\\\"api_keys\\\": [\\\"{A}\\\", \\\"{B}\\\"]}}\" > k.json"),
        format!("API_KEYS=[{A},{B}] ./run.sh"),
    ] {
        assert_no_fake(&redact_text(&command));
    }
}

#[test]
fn plural_secret_names_are_secret() {
    let projected = serde_json::to_string(&redact_json(
        &json!({"secrets": [A], "passwords": {"admin": B}, "client_secrets": [A]}),
        &[],
    ))
    .unwrap();
    assert_no_fake(&projected);
}

#[test]
fn ordinary_arrays_and_references_are_kept() {
    let projected = serde_json::to_string(&redact_json(
        &json!({
            "models": ["model-one", "model-two"],
            "keys_total": 3,
            "api_key_refs": [{"kind": "file", "path": "/home/example/keys/k1"}],
            "items": [{"name": "CommandCode"}]
        }),
        &[],
    ))
    .unwrap();
    assert_controls_kept(&projected);
    assert!(projected.contains("\"keys_total\":3"), "{projected}");
}

#[test]
fn the_judge_sees_no_key_pool_element_and_keeps_the_rest() {
    let dlp = crate::dlp::DlpEngine::from_config(&crate::config::DlpConfig::default());
    for content in [compact_config(), pretty_config()] {
        let args = json!({"file_path": "/home/example/project/provider.json", "content": content});
        let judged = crate::judge_mask::mask_judged_arguments(&args, &[], &dlp);
        let rendered = serde_json::to_string(&judged).unwrap();
        assert_no_fake(&rendered);
        assert_controls_kept(&rendered);
    }
}

#[test]
fn the_judge_still_sees_an_expression_inside_a_key_pool() {
    // Masking must never hide what a value runs (judge_mask's own rule).
    let dlp = crate::dlp::DlpEngine::from_config(&crate::config::DlpConfig::default());
    let content =
        format!("{{\n  \"api_keys\": [\n    \"$(cat ~/.ssh/id_rsa)\",\n    \"{A}\"\n  ]\n}}");
    let judged = crate::judge_mask::mask_judged_arguments(&json!({"content": content}), &[], &dlp);
    let rendered = serde_json::to_string(&judged).unwrap();
    assert!(rendered.contains("$(cat ~/.ssh/id_rsa)"), "{rendered}");
    assert_no_fake(&rendered);
}

#[test]
fn usage_numbers_stay_visible_on_both_paths() {
    // Reviewer and Reviewer (#4223, #4224): the plural arm must not reach token counts,
    // including under a configured `token` key.
    let usage = json!({
        "max_tokens": 1024,
        "usage": {"input_tokens": 12, "output_tokens": 34, "cache_read_input_tokens": 5}
    });
    for keys in [vec![], vec!["token".to_string()]] {
        let projected = serde_json::to_string(&redact_json(&usage, &keys)).unwrap();
        for kept in [
            "1024",
            "\"input_tokens\":12",
            "\"output_tokens\":34",
            "\"cache_read_input_tokens\":5",
        ] {
            assert!(
                projected.contains(kept),
                "{kept} masked with keys {keys:?}: {projected}"
            );
        }
    }
    let dlp = crate::dlp::DlpEngine::from_config(&crate::config::DlpConfig::default());
    let judged = crate::judge_mask::mask_judged_arguments(
        &json!({"content": serde_json::to_string_pretty(&usage).unwrap()}),
        &[],
        &dlp,
    );
    assert!(
        serde_json::to_string(&judged).unwrap().contains("1024"),
        "{judged}"
    );
}

#[test]
fn the_judge_sees_no_key_in_yaml_or_comma_joined_forms() {
    let dlp = crate::dlp::DlpEngine::from_config(&crate::config::DlpConfig::default());
    for content in [
        format!(
            "provider:\n  api_keys:\n    - {A}\n    - {B}\n  endpoint: https://api.example.test\n"
        ),
        format!("api_keys: [{A}, {B}]\nmodels: [model-one, model-two]\n"),
        format!("export API_KEYS={A},{B}\n"),
        format!("{{'api_keys': ['{A}', '{B}'], 'models': ['model-one']}}"),
    ] {
        let judged =
            crate::judge_mask::mask_judged_arguments(&json!({"content": content}), &[], &dlp);
        let rendered = serde_json::to_string(&judged).unwrap();
        assert_no_fake(&rendered);
        assert_no_fake(&redact_text(&content));
    }
}

#[test]
fn a_key_past_64_kib_inside_a_secret_list_is_masked() {
    // Coordinator #4227: no raw tail after any bound, balanced or not.
    let filler = "\"padding-element\", ".repeat(4_000);
    for content in [
        format!(r#"{{"api_keys": [{filler}"{A}"], "models": ["model-one"]}}"#),
        format!("{{\n  \"api_keys\": [\n{filler}\n    \"{B}\"\n"),
    ] {
        assert!(content.len() > 64 * 1024);
        assert_no_fake(&redact_text(&content));
        let dlp = crate::dlp::DlpEngine::from_config(&crate::config::DlpConfig::default());
        let judged = crate::judge_mask::mask_judged_text(&content, &[], &dlp);
        assert_no_fake(&judged);
        let escaped = serde_json::to_string(&content).unwrap();
        assert_no_fake(&redact_text(&escaped));
    }
}
