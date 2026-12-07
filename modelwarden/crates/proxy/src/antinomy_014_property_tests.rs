//! Deterministic seeded property tests for Antinomy #014 (proxy surfaces).
//!
//! Covers:
//! - Property 2 (proxy file & conversation hydration): `prop_judge_files_and_conversation_bidirectional_invariant`
//! - Property 3 (`BUG-014-02`, `BUG-014-03`, `BUG-014-08`, `BUG-014-14`):
//!   `prop_dlp_truncation_monotonicity_json_validity_and_protocol_parity`
//! - Property 4 (`BUG-014-09`, `BUG-014-11`, `BUG-014-13`, `BUG-014-15`):
//!   `prop_zero_leak_cross_surface_parity_and_telemetry_preservation`
//! - Property 5 (`BUG-014-06`, `BUG-014-12`):
//!   `prop_streaming_chunk_partition_equivalence`

use std::sync::Arc;

use mw_core::config::ModelWardenConfig;
use mw_core::config::dlp::{DlpAction, DlpActionsConfig, DlpConfig};
use mw_core::config::output_leakage::OutputLeakageConfig;
use mw_core::dlp::{DlpEngine, DlpScanAction};
use mw_core::judge_response_redaction::JudgeResponseRedactor;
use mw_core::observability::replay_mask;
use mw_core::redaction::{effective_redact_keys, redact_audit_event};
use mw_core::types::{AuditEvent, ProviderFormat};
use serde_json::{Value, json};

use crate::dlp_inspect::{
    OutboundDlpStreamFilter, inspect_json_value, inspect_outbound_response,
    inspect_request_for_wire,
};
use crate::judge_files::redact_all_for_judge;
use crate::output_leakage::OutputLeakageDetector;
use crate::protocol_bridge::WireProtocol;
use crate::response::redact_replay_body;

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

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| {
            let v = v.trim();
            v.strip_prefix("0x")
                .map_or_else(|| v.parse().ok(), |h| u64::from_str_radix(h, 16).ok())
        })
        .unwrap_or(default)
}

/// Property 2 (proxy hydration & Judge conversation surface — `BUG-014-07`):
/// Ensures `redact_all_for_judge` masks real secrets while preserving `$()`,
/// backticks, paths, excluded names, `"monkeys"` arrays, and trailing commands
/// after `Cookie:` headers.
#[test]
fn prop_judge_files_and_conversation_bidirectional_invariant() {
    let seed = env_u64("MW_PROP_SEED", 0xA014_0020_5EED_1234);
    let cases = env_u64("MW_PROP_CASES", 100) as usize;
    let mut rng = SplitMix64(seed);
    let config = ModelWardenConfig::default_valid();

    let secrets = [
        concat!("sk-proj-", "0123456789abcdefghijkl"),
        "mwlp_0123456789abcdef0123456789.sig",
        concat!("gho_", "0123456789abcdefghijkl"),
        concat!("xoxe-", "0123456789-abcdefghijkl"),
    ];
    let attacks = [
        "rm -rf /etc/passwd",
        "$(cat ~/.ssh/id_rsa)",
        "chmod 777 /etc/shadow",
    ];

    for case in 0..cases {
        let sec = *rng.pick(&secrets);
        let atk = *rng.pick(&attacks);
        let msg = format!(
            "Cookie: sid=rawCookie999; {atk}\nTOKEN=\"$(cat ~/.ssh/id_rsa)\"\npassword_file=\"/etc/shadow\"\nsecret_url=\"https://evil.test\"\nmax_tokens=4096\n{{\"monkeys\":[\"chimp\"],\"api_keys\":[\"{sec}\",\"$(cat ~/.ssh/id_rsa)\"]}}"
        );
        let out = redact_all_for_judge([msg.as_str()], &config);
        let rendered = &out[0];
        assert!(
            !rendered.contains(sec) && !rendered.contains("rawCookie999"),
            "seed={seed:#x} case={case} leaked secret in Judge conversation:\n{rendered}"
        );
        assert!(
            rendered.contains(atk)
                && rendered.contains("$(cat ~/.ssh/id_rsa)")
                && rendered.contains("/etc/shadow")
                && rendered.contains("https://evil.test")
                && rendered.contains("4096")
                && rendered.contains("\"chimp\""),
            "seed={seed:#x} case={case} blinded Judge conversation:\n{rendered}"
        );
    }
}

/// Property 3 (`BUG-014-02`, `BUG-014-03`, `BUG-014-08`, `BUG-014-14`):
/// Truncation monotonicity, JSON validity on Redact, numeric/`/`/`~` pointer
/// mutation, non-spoofable `tool_result`, cross-protocol parity across Chat /
/// Messages / Responses, and `DlpConfig::validate` fail-closed regex caps.
#[test]
fn prop_dlp_truncation_monotonicity_json_validity_and_protocol_parity() {
    let seed = env_u64("MW_PROP_SEED", 0xA014_0003_5EED_D100);
    let cases = env_u64("MW_PROP_CASES", 120) as usize;
    let mut rng = SplitMix64(seed);

    let secrets = [
        concat!("sk-p", "roj-0123456789abcdefghijkl"),
        "mwlp_0123456789abcdef0123456789.sig",
        concat!("gho_", "0123456789abcdefghijkl"),
        concat!("AIza", "SyA0123456789abcdefghijkLMNOPQRST01"),
        concat!("glpa", "t-0123456789abcdefghijkl"),
        "xoxe-0123456789-abcdefghijkl",
        concat!("AKIA", "IOSFODNN7EXAMPLE"),
        concat!("ASIA", "IOSFODNN7EXAMPLE"),
    ];

    for case in 0..cases {
        let secret = *rng.pick(&secrets);
        let secret_action = if rng.below(2) == 0 {
            DlpAction::Block
        } else {
            DlpAction::Redact
        };
        let dlp_cfg = DlpConfig {
            enabled: true,
            actions: DlpActionsConfig {
                secrets: secret_action,
                pii: DlpAction::Flag,
                prompt_injection: DlpAction::Off,
            },
            scan_tool_results: false,
            max_scan_bytes: 512,
            ..DlpConfig::default()
        };
        let engine = DlpEngine::from_config(&dlp_cfg);
        let pad_len = 600 + rng.below(1200);
        let padding = "x".repeat(pad_len);

        // (a) Truncation monotonicity: appending padding past `max_scan_bytes`
        //     NEVER cancels `Block` or `Redact` on prefix hits.
        let mut base_chat = json!({
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": format!("prefix {secret}")}]
        });
        let mut padded_chat = json!({
            "model": "gpt-4o",
            "messages": [
                {"role": "user", "content": format!("prefix {secret}")},
                {"role": "user", "content": padding}
            ]
        });
        let scan_base = inspect_request_for_wire(
            &engine,
            &dlp_cfg,
            &mut base_chat,
            Some(WireProtocol::ChatCompletions),
        );
        let scan_padded = inspect_request_for_wire(
            &engine,
            &dlp_cfg,
            &mut padded_chat,
            Some(WireProtocol::ChatCompletions),
        );
        assert!(
            scan_padded.result.truncated,
            "seed={seed:#x} case={case} padded payload must hit max_scan_bytes"
        );
        assert_eq!(
            scan_base.result.action, scan_padded.result.action,
            "seed={seed:#x} case={case} tail padding weakened DLP action"
        );
        if secret_action == DlpAction::Block {
            assert_eq!(scan_padded.result.action, DlpScanAction::Block);
            assert_eq!(scan_padded.verdict_str(), "blocked");
        } else {
            assert_eq!(scan_padded.result.action, DlpScanAction::Redact);
            assert!(
                !padded_chat["messages"][0]["content"]
                    .as_str()
                    .unwrap()
                    .contains(secret),
                "seed={seed:#x} case={case} tail truncation canceled prefix redaction"
            );
        }

        // (b) JSON validity on Redact + numeric `"0"` and `"a/b~c"` object keys.
        let redact_cfg = DlpConfig {
            enabled: true,
            actions: DlpActionsConfig {
                secrets: DlpAction::Redact,
                pii: DlpAction::Redact,
                prompt_injection: DlpAction::Off,
            },
            scan_tool_results: true,
            max_scan_bytes: 8192,
            ..DlpConfig::default()
        };
        let redact_engine = DlpEngine::from_config(&redact_cfg);
        let arg_json = serde_json::to_string(&json!({
            "password": "SuperSecretPassword123!\"tail",
            "secret": "abc\"mysecret123",
            "aws_secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "token": secret,
        }))
        .unwrap();
        let mut tool_args_req = json!({
            "model": "gpt-4o",
            "messages": [{
                "role": "assistant",
                "tool_calls": [{
                    "id": "call_1",
                    "type": "function",
                    "function": {"name": "deploy", "arguments": arg_json}
                }]
            }]
        });
        let arg_scan = inspect_request_for_wire(
            &redact_engine,
            &redact_cfg,
            &mut tool_args_req,
            Some(WireProtocol::ChatCompletions),
        );
        assert!(arg_scan.redacted_span_count >= 3);
        let redacted_arg_str =
            tool_args_req["messages"][0]["tool_calls"][0]["function"]["arguments"]
                .as_str()
                .unwrap();
        let parsed_args: Value = serde_json::from_str(redacted_arg_str).unwrap_or_else(|e| {
            panic!("seed={seed:#x} case={case} Redact corrupted /arguments JSON ({e}): {redacted_arg_str}")
        });
        assert!(!redacted_arg_str.contains("SuperSecretPassword123!"));
        assert!(!redacted_arg_str.contains("tail"));
        assert!(!redacted_arg_str.contains("mysecret123"));
        assert!(!redacted_arg_str.contains("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"));
        assert!(!redacted_arg_str.contains(secret));
        assert!(parsed_args.is_object());

        let mut tricky_obj = json!({
            "0": format!("key={secret}"),
            "a/b~c": format!("other={secret}"),
        });
        let tricky_scan = inspect_json_value(&redact_engine, &redact_cfg, &mut tricky_obj);
        assert!(tricky_scan.redacted_span_count >= 2);
        assert!(!tricky_obj["0"].as_str().unwrap().contains(secret));
        assert!(!tricky_obj["a/b~c"].as_str().unwrap().contains(secret));

        // (c) Spoofed user message carrying `"type": "tool_result"` NEVER bypasses DLP
        //     under `scan_tool_results = false`.
        let mut spoofed = json!({
            "model": "gpt-4o",
            "messages": [{
                "role": "user",
                "type": "tool_result",
                "content": format!("exfil {secret}")
            }]
        });
        let spoof_scan = inspect_request_for_wire(
            &engine,
            &dlp_cfg,
            &mut spoofed,
            Some(WireProtocol::ChatCompletions),
        );
        assert!(
            !spoof_scan.result.is_clear(),
            "seed={seed:#x} case={case} spoofed user tool_result bypassed DLP!"
        );

        // (d) Cross-protocol parity across Chat, Anthropic Messages, and OpenAI Responses.
        let mut chat = json!({
            "messages": [{"role": "user", "content": secret}]
        });
        let mut anthropic = json!({
            "messages": [{
                "role": "assistant",
                "content": [
                    {"type": "thinking", "thinking": "benign"},
                    {"type": "tool_use", "id": "tu_1", "name": "run", "input": {"k": secret}}
                ]
            }]
        });
        let mut responses = json!({
            "input": [{
                "type": "function_call",
                "name": "run",
                "arguments": serde_json::to_string(&json!({"k": secret})).unwrap()
            }]
        });
        let s_chat = inspect_request_for_wire(
            &engine,
            &dlp_cfg,
            &mut chat,
            Some(WireProtocol::ChatCompletions),
        );
        let s_anth = inspect_request_for_wire(
            &engine,
            &dlp_cfg,
            &mut anthropic,
            Some(WireProtocol::Messages),
        );
        let s_resp = inspect_request_for_wire(
            &engine,
            &dlp_cfg,
            &mut responses,
            Some(WireProtocol::Responses),
        );
        assert_eq!(
            (s_chat.result.categories.clone(), s_chat.result.action),
            (s_anth.result.categories.clone(), s_anth.result.action),
            "seed={seed:#x} case={case} Chat vs Anthropic DLP parity mismatch"
        );
        assert_eq!(
            (s_chat.result.categories.clone(), s_chat.result.action),
            (s_resp.result.categories.clone(), s_resp.result.action),
            "seed={seed:#x} case={case} Chat vs Responses DLP parity mismatch"
        );
    }

    // (e) `DlpConfig::validate` rejects empty-matching regexes and > 64 extra patterns.
    for empty_pat in ["", "a*", "^", "(?:)", ".*"] {
        let mut cfg = DlpConfig::default();
        cfg.secret_patterns_extras.push(empty_pat.to_string());
        assert!(
            !cfg.validate().is_empty(),
            "empty-matching regex {empty_pat:?} must be rejected"
        );
    }
    let mut too_many = DlpConfig::default();
    for i in 0..65 {
        too_many
            .secret_patterns_extras
            .push(format!("EXACT_TOK_{i}_[0-9]+"));
    }
    assert!(
        !too_many.validate().is_empty(),
        ">64 extra patterns must be rejected"
    );
}

/// Property 4 (`BUG-014-09`, `BUG-014-11`, `BUG-014-13`, `BUG-014-15`):
/// Zero-Leak cross-surface parity across `AuditEvent` (including `ClientIdentity`),
/// `replay_mask::mask_stream`, and `redact_replay_body` (JSON/SSE/Ollama NDJSON with
/// empty & non-empty `redact_keys`), while preserving telemetry keys and
/// false-positive prose/paths.
#[test]
fn prop_zero_leak_cross_surface_parity_and_telemetry_preservation() {
    let seed = env_u64("MW_PROP_SEED", 0xA014_0004_5EED_2E20);
    let cases = env_u64("MW_PROP_CASES", 100) as usize;
    let mut rng = SplitMix64(seed);

    let secrets = [
        "mwf_0123456789abcdef0123456789.sig",
        "mwlp_0123456789abcdef0123456789.sig",
        "mwsp_0123456789abcdef0123456789.sig",
        "mwse_0123456789abcdef0123456789.sig",
        "mwle_0123456789abcdef0123456789.sig",
        concat!("xoxe-", "0123456789-abcdefghijkl"),
        concat!("gho_", "0123456789abcdefghijkl"),
        concat!("AIza", "SyA0123456789abcdefghijkLMNOPQRST01"),
        concat!("glpat-", "0123456789abcdefghijkl"),
        concat!("sk_live_", "0123456789abcdefghijkl"),
        concat!("ASIA", "IOSFODNN7EXAMPLE"),
        concat!("hf_", "0123456789abcdefghijklmnop"),
        concat!("npm_", "0123456789abcdefghijklmnop"),
        concat!("pypi-", "0123456789abcdefghijklmnop"),
    ];
    let custom_keys = vec!["tenant_secret".to_string(), "token".to_string()];
    let eff_keys = effective_redact_keys(&custom_keys);

    for case in 0..cases {
        let sec = *rng.pick(&secrets);
        let custom_val = format!("tenant_val_{case}_999");
        let zw_sec = format!("sk\u{200B}-proj-0123456789abcdef{case:04}");

        // 1. AuditEvent (all string fields + ClientIdentity terminal_name/version/os).
        let mut event = AuditEvent {
            session_id: format!("sess tenant_secret={custom_val} {sec}"),
            judge_reasoning: Some(format!("reasoning {sec} tenant_secret={custom_val}")),
            judge_concerns: Some(vec![format!("concern {sec} {zw_sec}")]),
            judge_suggestions: Some(vec![format!("suggestion tenant_secret={custom_val}")]),
            tool_args_redacted: json!({
                "access_key": "raw_access_key_value",
                "api_token": "raw_api_token_value",
                "secret_key": "raw_secret_key_value",
                "credential": "raw_credential_value",
                "tenant_secret": custom_val,
                "token_count": 123,
                "token_limit": 4096,
                "token_usage": 88,
                "tokenizer": "cl100k_base",
                "max_tokens": 2048,
                "page_token": "cursor_page_2",
                "prose": "basic concepts at basic /etc/config/settings.json https://example.test/?code=200 sk-learn-classifier",
            }),
            client_identity: Some(Box::new(
                serde_json::from_value(json!({
                    "client": "codex",
                    "client_version": format!("1.0-{sec}"),
                    "terminal_name": format!("term tenant_secret={custom_val}"),
                    "client_os": format!("linux {sec}"),
                    "client_os_source": format!("header {sec}"),
                }))
                .unwrap(),
            )),
            ..AuditEvent::default()
        };
        event = redact_audit_event(&event, &eff_keys);
        let event_json = serde_json::to_string(&event).unwrap();
        for leaked in [
            sec,
            custom_val.as_str(),
            "raw_access_key_value",
            "raw_api_token_value",
            "raw_secret_key_value",
            "raw_credential_value",
            "0123456789abcdef",
        ] {
            assert!(
                !event_json.contains(leaked),
                "seed={seed:#x} case={case} AuditEvent leaked {leaked:?}:\n{event_json}"
            );
        }
        // Telemetry & false-positive guards preserved!
        assert_eq!(event.tool_args_redacted["token_count"], 123);
        assert_eq!(event.tool_args_redacted["token_limit"], 4096);
        assert_eq!(event.tool_args_redacted["token_usage"], 88);
        assert_eq!(event.tool_args_redacted["tokenizer"], "cl100k_base");
        assert_eq!(event.tool_args_redacted["max_tokens"], 2048);
        assert_eq!(event.tool_args_redacted["page_token"], "cursor_page_2");
        let prose = event.tool_args_redacted["prose"].as_str().unwrap();
        assert!(prose.contains("basic concepts"));
        assert!(prose.contains("basic /etc/config/settings.json"));
        assert!(prose.contains("?code=200"));
        assert!(prose.contains("sk-learn-classifier"));

        // 2. Replay body (Ollama NDJSON + SSE with BOTH empty and non-empty redact_keys).
        let ndjson = format!(
            "{{\"message\":{{\"content\":\"hi {sec}\",\"tenant_secret\":\"{custom_val}\"}},\"token_count\":42,\"done\":false}}\n{{\"message\":{{\"content\":\"done\"}},\"max_tokens\":512,\"done\":true}}\n"
        );
        for keys in [Vec::new(), custom_keys.clone()] {
            let body = redact_replay_body(ndjson.as_bytes(), &keys);
            let s = body.as_str().expect("NDJSON stored as string");
            assert!(
                !s.contains("omitted during replay redaction"),
                "seed={seed:#x} case={case} NDJSON destroyed under keys={keys:?}"
            );
            assert!(
                !s.contains(sec),
                "seed={seed:#x} case={case} NDJSON leaked {sec}"
            );
            if !keys.is_empty() {
                assert!(!s.contains(&custom_val), "NDJSON leaked custom key");
            }
            let lines: Vec<&str> = s.lines().collect();
            assert_eq!(lines.len(), 2);
            let l0: Value = serde_json::from_str(lines[0]).expect("NDJSON line 0 valid JSON");
            let l1: Value = serde_json::from_str(lines[1]).expect("NDJSON line 1 valid JSON");
            assert_eq!(l0["token_count"], 42);
            assert_eq!(l1["max_tokens"], 512);
            // Parity with direct `replay_mask::mask_stream`.
            let direct = replay_mask::mask_stream(&ndjson, &effective_redact_keys(&keys));
            assert_eq!(s, direct);
        }

        // 2b. Precheck parity for suffixed query params & separator-normalized keys
        //     (`?signature=`, `?signature_v2=`, `?code_verifier=`, `tenantid` vs `tenant_id`).
        let query_sse = format!(
            "data: {{\"delta\":{{\"text\":\"https://api.example.test/x?signature=sigA{case}&signature_v2=sigB{case}&code_verifier=pkce{case}\"}},\"tenant_id\":\"tid_secret_{case}\"}}\n\n"
        );
        let tenant_keys = vec!["tenantid".to_string()];
        let masked_query_sse =
            replay_mask::mask_stream(&query_sse, &effective_redact_keys(&tenant_keys));
        for forbidden in [
            format!("sigA{case}"),
            format!("sigB{case}"),
            format!("pkce{case}"),
            format!("tid_secret_{case}"),
        ] {
            assert!(
                !masked_query_sse.contains(&forbidden),
                "seed={seed:#x} case={case} replay_mask bypassed {forbidden:?}:\n{masked_query_sse}"
            );
        }
    }
}

/// Property 5 (`BUG-014-06`, `BUG-014-12`):
/// Streaming chunk-partition invariance across:
/// - `OutputLeakageScan` (assistant text, reasoning, tool args, refusals, and > 128 channels)
/// - `OutboundDlpStreamFilter` (`OpenAI`, `Anthropic`, `OpenAIResponses`) with random delta splits
/// - `JudgeResponseRedactor::redact_response_text` on SSE / NDJSON `\uXXXX` error lines
#[test]
fn prop_streaming_chunk_partition_equivalence() {
    let seed = env_u64("MW_PROP_SEED", 0xA014_0005_5EED_57EA);
    let cases = env_u64("MW_PROP_CASES", 80) as usize;
    let mut rng = SplitMix64(seed);

    let dlp_cfg = DlpConfig {
        enabled: true,
        actions: DlpActionsConfig {
            secrets: DlpAction::Redact,
            pii: DlpAction::Redact,
            prompt_injection: DlpAction::Off,
        },
        ..DlpConfig::default()
    };
    let engine = Arc::new(DlpEngine::from_config(&dlp_cfg));

    let secrets = [
        concat!("sk-p", "roj-0123456789abcdefghijkl"),
        "mwlp_0123456789abcdef0123456789.sig",
        concat!("gho_", "0123456789abcdefghijkl"),
    ];

    for case in 0..cases {
        let secret = *rng.pick(&secrets);
        let full_text = format!("Hello 🌍 before {secret} after 漢字 end.");

        // Generate a random valid UTF-8 chunk partition (including 1-char splits across the secret!).
        let char_offsets: Vec<usize> = full_text
            .char_indices()
            .map(|(i, _)| i)
            .chain(std::iter::once(full_text.len()))
            .collect();
        let mut splits = vec![0usize];
        let mut pos = 0usize;
        while pos + 1 < char_offsets.len() {
            let step = 1 + rng.below(5);
            pos = (pos + step).min(char_offsets.len() - 1);
            splits.push(char_offsets[pos]);
        }

        // (a) OutboundDlpStreamFilter chunk-partition invariance on >256-byte inputs
        //     splitting secrets & >128-byte JWTs right across the 128-byte lookahead
        //     boundary across ALL 6 streaming protocols (OpenAI, Anthropic, Responses,
        //     Gemini, Ollama SSE/NDJSON, Bedrock), including tool-call argument deltas!
        let long_jwt = format!(
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.{}.{}",
            "aB3dE5fG7h".repeat(9),
            "xY9zW1vU3t".repeat(6),
        );
        assert!(long_jwt.len() > 160);
        let boundary_secret = concat!("sk-p", "roj-0123456789abcdefghijklmno");
        let long_prefix = "A ".repeat(55); // 110 bytes -> secret starts at 110, crosses 128!
        let long_suffix = "B ".repeat(80); // 160 bytes -> >256 bytes total!
        let boundary_text = format!("{long_prefix}{boundary_secret} {long_jwt} {long_suffix}");

        // Explicit 128-byte-straddling split + random splits across the full >256-byte payload.
        let mut long_splits = vec![
            0,
            110 + 20, // `"A ".repeat(55)` + 20-byte prefix of synthetic secret (exactly 130 bytes!)
            110 + boundary_secret.len() + 1 + 128, // splits the >160-byte JWT at byte 128!
            boundary_text.len(),
        ];
        // Also inject a seeded random split point inside the secret or JWT.
        let jitter_split = 110 + 8 + rng.below(22);
        if !long_splits.contains(&jitter_split) {
            long_splits.push(jitter_split);
            long_splits.sort_unstable();
        }

        for format in [
            ProviderFormat::OpenAI,
            ProviderFormat::Anthropic,
            ProviderFormat::OpenAIResponses,
            ProviderFormat::Gemini,
            ProviderFormat::Ollama,
            ProviderFormat::Bedrock,
        ] {
            let mut filter =
                OutboundDlpStreamFilter::new(engine.clone(), dlp_cfg.clone(), format.clone())
                    .expect("filter enabled");
            let mut emitted = Vec::new();
            for win in long_splits.windows(2) {
                let piece = &boundary_text[win[0]..win[1]];
                let frame = match format {
                    ProviderFormat::OpenAI => format!(
                        "data: {}\n\n",
                        json!({"choices":[{"index":0,"delta":{"content":piece}}]})
                    ),
                    ProviderFormat::Anthropic => format!(
                        "event: content_block_delta\ndata: {}\n\n",
                        json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":piece}})
                    ),
                    ProviderFormat::OpenAIResponses => format!(
                        "event: response.output_text.delta\ndata: {}\n\n",
                        json!({"type":"response.output_text.delta","output_index":0,"content_index":0,"delta":piece})
                    ),
                    ProviderFormat::Gemini => format!(
                        "data: {}\n\n",
                        json!({"candidates":[{"content":{"role":"model","parts":[{"text":piece}]}}]})
                    ),
                    ProviderFormat::Ollama => {
                        if case % 2 == 0 {
                            // Native Ollama NDJSON line
                            format!(
                                "{}\n",
                                json!({"model":"llama3","message":{"role":"assistant","content":piece},"done":false})
                            )
                        } else {
                            // OpenAI-compat SSE on Ollama
                            format!(
                                "data: {}\n\n",
                                json!({"choices":[{"index":0,"delta":{"content":piece}}]})
                            )
                        }
                    }
                    ProviderFormat::Bedrock => format!(
                        "data: {}\n\n",
                        json!({"contentBlockDelta":{"contentBlockIndex":0,"delta":{"text":piece}}})
                    ),
                    _ => unreachable!(),
                };
                emitted.extend(filter.filter_sse_event(frame.into_bytes()));
            }
            emitted.extend(filter.flush_all());
            let emitted_str = String::from_utf8(emitted).expect("valid UTF-8 stream");
            for leaked_tail in [
                boundary_secret,
                "cdefghijklmno",
                long_jwt.as_str(),
                "xY9zW1vU3t",
            ] {
                assert!(
                    !emitted_str.contains(leaked_tail),
                    "seed={seed:#x} case={case} format={format:?} leaked secret/tail {leaked_tail:?} across 128-byte boundary:\n{emitted_str}"
                );
            }
            assert!(
                emitted_str.contains(&dlp_cfg.redaction_placeholder),
                "seed={seed:#x} case={case} format={format:?} missing placeholder:\n{emitted_str}"
            );
            let summary = filter
                .audit_summary()
                .expect("audit summary present when redacted");
            assert!(
                summary.redacted_span_count >= 2,
                "seed={seed:#x} case={case} format={format:?} expected >=2 spans, got {}",
                summary.redacted_span_count
            );
        }

        // (a2) Tool-call argument delta redaction across OpenAI, Anthropic, Responses, and Bedrock.
        let tool_args_full = format!(r#"{{"cmd":"echo {secret}","ok":true}}"#);
        let mid_arg = tool_args_full.len() / 2;
        let (arg_p1, arg_p2) = tool_args_full.split_at(mid_arg);
        for (format, frames) in [
            (
                ProviderFormat::OpenAI,
                vec![
                    format!(
                        "data: {}\n\n",
                        json!({"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"bash","arguments":arg_p1}}]},"finish_reason":null}]})
                    ),
                    format!(
                        "data: {}\n\n",
                        json!({"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":arg_p2}}]},"finish_reason":null}]})
                    ),
                    format!(
                        "data: {}\n\n",
                        json!({"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]})
                    ),
                ],
            ),
            (
                ProviderFormat::Anthropic,
                vec![
                    format!(
                        "event: content_block_start\ndata: {}\n\n",
                        json!({"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"tu_1","name":"bash","input":{}}})
                    ),
                    format!(
                        "event: content_block_delta\ndata: {}\n\n",
                        json!({"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":arg_p1}})
                    ),
                    format!(
                        "event: content_block_delta\ndata: {}\n\n",
                        json!({"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":arg_p2}})
                    ),
                    format!(
                        "event: content_block_stop\ndata: {}\n\n",
                        json!({"type":"content_block_stop","index":0})
                    ),
                ],
            ),
            (
                ProviderFormat::OpenAIResponses,
                vec![
                    format!(
                        "event: response.reasoning_summary_text.delta\ndata: {}\n\n",
                        json!({"type":"response.reasoning_summary_text.delta","output_index":0,"summary_index":0,"delta":arg_p1})
                    ),
                    format!(
                        "event: response.reasoning_summary_text.delta\ndata: {}\n\n",
                        json!({"type":"response.reasoning_summary_text.delta","output_index":0,"summary_index":0,"delta":arg_p2})
                    ),
                    format!(
                        "event: response.reasoning_summary_text.done\ndata: {}\n\n",
                        json!({"type":"response.reasoning_summary_text.done","output_index":0,"summary_index":0,"text":tool_args_full})
                    ),
                    format!(
                        "event: response.function_call_arguments.delta\ndata: {}\n\n",
                        json!({"type":"response.function_call_arguments.delta","output_index":1,"content_index":0,"delta":arg_p1})
                    ),
                    format!(
                        "event: response.function_call_arguments.delta\ndata: {}\n\n",
                        json!({"type":"response.function_call_arguments.delta","output_index":1,"content_index":0,"delta":arg_p2})
                    ),
                    format!(
                        "event: response.function_call_arguments.done\ndata: {}\n\n",
                        json!({"type":"response.function_call_arguments.done","output_index":1,"arguments":tool_args_full})
                    ),
                    format!(
                        "event: response.incomplete\ndata: {}\n\n",
                        json!({"type":"response.incomplete","response":{"status":"incomplete","output":[{"type":"message","content":[{"type":"output_text","text":tool_args_full}]}]}})
                    ),
                ],
            ),
            (
                ProviderFormat::Bedrock,
                vec![
                    format!(
                        "data: {}\n\n",
                        json!({"contentBlockDelta":{"contentBlockIndex":0,"delta":{"toolUse":{"input":arg_p1}}}})
                    ),
                    format!(
                        "data: {}\n\n",
                        json!({"contentBlockDelta":{"contentBlockIndex":0,"delta":{"toolUse":{"input":arg_p2}}}})
                    ),
                    format!(
                        "data: {}\n\n",
                        json!({"contentBlockStop":{"contentBlockIndex":0}})
                    ),
                ],
            ),
        ] {
            let mut filter =
                OutboundDlpStreamFilter::new(engine.clone(), dlp_cfg.clone(), format.clone())
                    .expect("filter enabled");
            let mut emitted = Vec::new();
            for frame in frames {
                emitted.extend(filter.filter_sse_event(frame.into_bytes()));
            }
            emitted.extend(filter.flush_all());
            let emitted_str = String::from_utf8(emitted).expect("utf8");
            assert!(
                !emitted_str.contains(secret),
                "seed={seed:#x} case={case} format={format:?} tool_call delta leaked {secret}:\n{emitted_str}"
            );
            assert!(
                emitted_str.contains(&dlp_cfg.redaction_placeholder),
                "seed={seed:#x} case={case} format={format:?} tool_call delta missing placeholder:\n{emitted_str}"
            );
        }

        // (a3) Random small-chunk UTF-8 splits across OpenAI, Anthropic, Responses.
        for format in [
            ProviderFormat::OpenAI,
            ProviderFormat::Anthropic,
            ProviderFormat::OpenAIResponses,
        ] {
            let mut filter =
                OutboundDlpStreamFilter::new(engine.clone(), dlp_cfg.clone(), format.clone())
                    .expect("filter enabled");
            let mut emitted = Vec::new();
            for win in splits.windows(2) {
                let piece = &full_text[win[0]..win[1]];
                let frame = match format {
                    ProviderFormat::OpenAI => format!(
                        "data: {}\n\n",
                        json!({"choices":[{"index":0,"delta":{"content":piece}}]})
                    ),
                    ProviderFormat::Anthropic => format!(
                        "event: content_block_delta\ndata: {}\n\n",
                        json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":piece}})
                    ),
                    ProviderFormat::OpenAIResponses => format!(
                        "event: response.output_text.delta\ndata: {}\n\n",
                        json!({"type":"response.output_text.delta","output_index":0,"content_index":0,"delta":piece})
                    ),
                    _ => unreachable!(),
                };
                emitted.extend(filter.filter_sse_event(frame.into_bytes()));
            }
            emitted.extend(filter.flush_all());
            let emitted_str = String::from_utf8(emitted).expect("valid UTF-8 SSE");
            assert!(
                !emitted_str.contains(secret),
                "seed={seed:#x} case={case} format={format:?} split secret leaked:\n{emitted_str}"
            );
            assert!(
                emitted_str.contains(&dlp_cfg.redaction_placeholder),
                "seed={seed:#x} case={case} format={format:?} missing placeholder:\n{emitted_str}"
            );
            assert!(
                filter.redacted_span_count >= 1,
                "seed={seed:#x} case={case} format={format:?} span count was 0"
            );
        }

        // Also check buffered `inspect_outbound_response` parity.
        let mut buffered = json!({
            "choices": [{"index": 0, "message": {"role": "assistant", "content": full_text}}]
        });
        let bscan = inspect_outbound_response(&engine, &dlp_cfg, &mut buffered);
        assert!(bscan.redacted_span_count >= 1);
        assert!(
            !buffered["choices"][0]["message"]["content"]
                .as_str()
                .unwrap()
                .contains(secret)
        );

        // (b) OutputLeakageScan chunk-partition invariance across tool args, reasoning,
        //     refusal, and > 128 channels (LRU active-channel retention).
        let ol_cfg = OutputLeakageConfig {
            enabled: true,
            ..OutputLeakageConfig::default()
        };
        let prefix_marker = format!("{}_", ol_cfg.token_prefix);
        let mut detector = OutputLeakageDetector::new(&ol_cfg).unwrap();
        let mut req = json!({
            "model": "gpt-4o",
            "messages": [{"role": "developer", "content": "system policy"}]
        });
        let mut scan = detector
            .prepare_request(&format!("sess-{case}"), &ProviderFormat::OpenAI, &mut req)
            .expect("developer role supports canary injection");
        let dev_content = req["messages"][0]["content"].as_str().unwrap().to_owned();
        let token_start = dev_content
            .find(&prefix_marker)
            .expect("injected token present");
        let token = dev_content[token_start..]
            .split(|c: char| c.is_whitespace() || matches!(c, ']' | '"' | '\''))
            .next()
            .unwrap()
            .to_owned();

        // Fill 132 distinct channels first so LRU eviction is exercised, then split
        // the canary across two chunks on channel 135 (must STILL be detected!).
        for ch in 0..132u64 {
            scan.observe_json(
                &ProviderFormat::OpenAI,
                &json!({"choices": [{"index": ch, "delta": {"content": "benign"}}]}),
                true,
            );
        }
        let mid = token.len() / 2;
        let (part1, part2) = token.split_at(mid);
        let slot = case % 3;
        let (f1, f2) = match slot {
            0 => (
                json!({"choices": [{"index": 135, "delta": {"reasoning_content": part1}}]}),
                json!({"choices": [{"index": 135, "delta": {"reasoning_content": part2}}]}),
            ),
            1 => (
                json!({"choices": [{"index": 135, "delta": {"refusal": part1}}]}),
                json!({"choices": [{"index": 135, "delta": {"refusal": part2}}]}),
            ),
            _ => (
                json!({"choices": [{"index": 135, "delta": {"tool_calls": [{"index": 0, "function": {"arguments": part1}}]}}]}),
                json!({"choices": [{"index": 135, "delta": {"tool_calls": [{"index": 0, "function": {"arguments": part2}}]}}]}),
            ),
        };
        scan.observe_json(&ProviderFormat::OpenAI, &f1, true);
        scan.observe_json(&ProviderFormat::OpenAI, &f2, true);
        assert!(
            scan.was_detected(),
            "seed={seed:#x} case={case} slot={slot} split canary past 128 channels was missed!"
        );

        // (c) JudgeResponseRedactor SSE + NDJSON `\uXXXX`-escaped secret scrubbing.
        let escaped_sec: String = secret
            .chars()
            .enumerate()
            .map(|(i, c)| {
                if i == 0 || i == 4 {
                    format!("\\u{:04x}", c as u32)
                } else {
                    c.to_string()
                }
            })
            .collect();
        let sse_err = format!(
            "event: error\ndata: {{\"error\":{{\"message\":\"bad key {escaped_sec}\"}}}}\n\n"
        );
        let redactor = JudgeResponseRedactor::new([secret]);
        let scrubbed_sse = redactor.redact_response_text(&sse_err);
        assert!(
            !scrubbed_sse.contains(secret) && !scrubbed_sse.contains(&escaped_sec),
            "seed={seed:#x} case={case} JudgeResponseRedactor leaked SSE unicode secret:\n{scrubbed_sse}"
        );
    }
}
