use super::*;
use crate::wrapper_client::{LoopbackWrapper, WrapperConfig};
use mw_core::command_facts::FactsCache;
use mw_core::types::ToolCall;
use serde_json::json;

fn bash_call(command: &str) -> ToolCall {
    ToolCall {
        provider: "openai".into(),
        call_id: "ui-bounds-test".into(),
        name: "bash".into(),
        arguments: json!({ "command": command }),
        index: Some(0),
    }
}

#[test]
fn bounds_honor_config_and_reserve_lookahead_headroom() {
    let mut cfg = ModelWardenConfig::default_valid();
    cfg.judge.script_inspection_lines = 0;
    cfg.judge.context_token_budget = 10_000_000;

    let scoped = executed::scoped_file_read_bounds(&cfg);
    assert_eq!(scoped.max_lines, None);
    assert_eq!(scoped.max_bytes, executed::EXECUTED_FILE_MAX_BOUND_BYTES);
    assert_eq!(
        executed::executed_file_max_bytes(&cfg),
        executed::EXECUTED_FILE_MAX_BOUND_BYTES
    );

    let widened = executed::lookahead_read_bounds(scoped);
    assert_eq!(widened.max_bytes, executed::EXECUTED_FILE_BACKSTOP_BYTES);
    assert!(widened.max_bytes > scoped.max_bytes);
}

#[tokio::test]
async fn local_read_redacts_secret_straddling_byte_cut() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let file = root.join("deploy.sh");
    let secret = ["sk-proj-", "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"].concat();
    // Place the secret so it straddles the 512-byte cut boundary.
    let prefix = format!("#!/usr/bin/env bash\n# {}\n", "a".repeat(480));
    let body = format!("{prefix}TOKEN={secret}\necho done\n");
    std::fs::write(&file, &body).unwrap();

    let mut cfg = ModelWardenConfig::default_valid();
    cfg.judge.script_inspection_lines = 0;
    cfg.judge.context_token_budget = 128; // 512 bytes

    let wrapper = LoopbackWrapper::with_config(WrapperConfig::for_workspace(root.clone()));
    let guard = JudgeFileGuard::new(&wrapper, Ok(root.clone()), &cfg);
    let response = guard.read_file("deploy.sh").await.unwrap();

    assert_eq!(response.truncated, Some(true));
    assert!(
        !response.content.contains("sk-proj-"),
        "straddling secret prefix must never leak across byte cut: {}",
        response.content
    );
    assert!(
        !response.content.contains("ABCDEF"),
        "straddling secret body must never leak across byte cut: {}",
        response.content
    );
}

#[tokio::test]
async fn local_read_redacts_pem_straddling_line_cut() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let file = root.join("config.txt");
    let pem_header = ["-----BEGIN ", "PRIVATE KEY-----"].concat();
    let pem_footer = ["-----END ", "PRIVATE KEY-----"].concat();
    // 9 raw lines; line 4 cuts right inside the PEM block. After the 3-line PEM
    // block collapses into a single redaction marker, 7 redacted lines remain,
    // so bounding back to 4 lines still truncates line7..line9.
    let body = format!(
        "line1\nline2\n{pem_header}\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n{pem_footer}\nline6\nline7\nline8\nline9\n"
    );
    std::fs::write(&file, &body).unwrap();

    let mut cfg = ModelWardenConfig::default_valid();
    cfg.judge.script_inspection_lines = 4; // cuts right inside the PEM block
    cfg.judge.context_token_budget = 4000;

    let wrapper = LoopbackWrapper::with_config(WrapperConfig::for_workspace(root.clone()));
    let guard = JudgeFileGuard::new(&wrapper, Ok(root.clone()), &cfg);
    let response = guard.read_file("config.txt").await.unwrap();

    assert_eq!(response.truncated, Some(true));
    assert!(
        !response.content.contains("MIIEvQIBADAN"),
        "PEM body straddling line cut must be redacted whole: {}",
        response.content
    );
    assert!(
        !response.content.contains("line7"),
        "lines past the 4-line bound must stay cut: {}",
        response.content
    );
}

#[tokio::test]
async fn local_read_tail_safety_prevents_fetch_edge_leak_after_prefix_shrinkage() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let mut cfg = ModelWardenConfig::default_valid();
    cfg.judge.script_inspection_lines = 0;
    let bound = executed::scoped_file_read_bounds(&cfg).max_bytes;
    let fetch_cut = bound + executed::REDACTION_LOOKAHEAD_BYTES;

    // Many long tokens shrink the redacted lookahead buffer well below `bound`
    // while another token starts 10 bytes before the wrapper's fetch cutoff.
    let long_tok = format!("sk-ant-api03-{} ", "Z".repeat(200));
    let mut body = String::with_capacity(fetch_cut + 2_048);
    while body.len() + long_tok.len() <= fetch_cut - 10 {
        body.push_str(&long_tok);
    }
    let pad = (fetch_cut - 10) - body.len();
    if pad > 0 {
        body.push_str(&"q".repeat(pad - 1));
        body.push(' ');
    }
    assert_eq!(body.len(), fetch_cut - 10);
    body.push_str(concat!("AKIA", "FETCHEDGE9999999 trailing\n"));
    body.push_str(&"x".repeat(2_048));
    std::fs::write(root.join("shrink.log"), &body).unwrap();

    let wrapper = LoopbackWrapper::with_config(WrapperConfig::for_workspace(root.clone()));
    let guard = JudgeFileGuard::new(&wrapper, Ok(root.clone()), &cfg);
    let response = guard.read_file("shrink.log").await.unwrap();
    assert_eq!(response.truncated, Some(true));
    assert!(
        !response.content.contains("AKIA"),
        "half-cut token at fetch edge leaked after prefix shrinkage: {}",
        response.content
    );
}

#[tokio::test]
async fn scoped_read_honors_script_inspection_lines_zero_and_positive() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let file = root.join("long.sh");
    let lines: Vec<String> = (1..=250).map(|i| format!("echo line_{i}")).collect();
    std::fs::write(&file, lines.join("\n")).unwrap();

    let mut cfg = ModelWardenConfig::default_valid();
    cfg.judge.script_inspection_lines = 10;
    cfg.judge.context_token_budget = 4000;
    let wrapper = LoopbackWrapper::with_config(WrapperConfig::for_workspace(root.clone()));
    let guard = JudgeFileGuard::new(&wrapper, Ok(root.clone()), &cfg)
        .for_command(&bash_call("cat long.sh"), &FactsCache::new());
    let limited = guard.read_file("long.sh").await.unwrap();
    assert_eq!(limited.truncated, Some(true));
    assert_eq!(limited.content.lines().count(), 10);

    cfg.judge.script_inspection_lines = 0;
    let guard_unlimited = JudgeFileGuard::new(&wrapper, Ok(root.clone()), &cfg)
        .for_command(&bash_call("cat long.sh"), &FactsCache::new());
    let whole = guard_unlimited.read_file("long.sh").await.unwrap();
    assert_eq!(whole.truncated, Some(false));
    assert_eq!(whole.content.lines().count(), 250);
}
