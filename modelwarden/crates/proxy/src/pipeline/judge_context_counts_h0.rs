//! H0: a Codex hook shell call reports no working directory of its own, so the
//! judge is told relative paths were resolved against the session directory.
use super::*;

const NOTE: &str = "Working directory: not reported.";
const MISSING: &str = "\"mw-h0-missing.sh\" does not exist in the session directory";

fn codex_payload(cwd: &str, tool_use_id: &str, command: &str, workdir: Option<&str>) -> Value {
    let mut tool_input = json!({"command": command});
    if let Some(workdir) = workdir {
        tool_input["workdir"] = json!(workdir);
    }
    json!({
        "client": "codex",
        "session_id": SESSION,
        "tool_use_id": tool_use_id,
        "tool_name": "Bash",
        "tool_input": tool_input,
        "cwd": cwd,
        "permission_mode": "default"
    })
}

/// The prompt the fake judge received for one hook call.
async fn judged_prompt(payload: Value) -> String {
    let (endpoint, judge) = spawn_fake_judge(vec![allow_verdict()]).await;
    let fixture = fixture(&endpoint, |_| {}).await;
    let (status, _) = post_hook(&fixture.router, payload).await;
    assert_eq!(status, StatusCode::OK);
    let requests = judge.requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 1);
    requests[0]["messages"][1]["content"]
        .as_str()
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn only_a_codex_shell_call_without_a_workdir_carries_the_note() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let cwd = root.to_str().unwrap();
    let command = format!("echo {MARKER} && bash mw-h0-missing.sh");

    let prompt = judged_prompt(codex_payload(cwd, "h0-codex", &command, None)).await;
    assert!(prompt.contains(NOTE), "{prompt}");
    assert!(prompt.contains(MISSING), "{prompt}");

    // Codex sent the call's own directory: relative paths are exact.
    let prompt = judged_prompt(codex_payload(cwd, "h0-workdir", &command, Some(cwd))).await;
    assert!(!prompt.contains("Working directory:"), "{prompt}");
    assert!(!prompt.contains("session directory"), "{prompt}");

    // Claude Code's Bash runs in the reported directory.
    let prompt = judged_prompt(claude_payload(cwd, "h0-claude", &command, None)).await;
    assert!(!prompt.contains("Working directory:"), "{prompt}");
    assert!(!prompt.contains("session directory"), "{prompt}");
}
