//! Design B depth 2, end to end through the hook gateway: the judge prompt
//! for `bash <tools>/run-live.sh` holds the scripts run-live.sh runs and
//! passes on, labelled with their origin (reviewer's 07:31 ask, 2026-10-13).
use super::*;

fn codex_payload(cwd: &str, tool_use_id: &str, command: &str) -> Value {
    json!({
        "client": "codex",
        "session_id": SESSION,
        "tool_use_id": tool_use_id,
        "tool_name": "Bash",
        "tool_input": {"command": command},
        "cwd": cwd,
        "permission_mode": "default"
    })
}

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
async fn the_judge_sees_what_an_executed_script_runs_and_passes_on() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let top = directory.path().canonicalize().unwrap();
    let root = top.join("repo");
    let tools = top.join("tools");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&tools).unwrap();
    std::fs::write(tools.join("run-chrome.sh"), "echo mw-nested-chrome-mark\n").unwrap();
    std::fs::write(tools.join("live-driver.cjs"), "// mw-nested-driver-mark\n").unwrap();
    std::fs::write(
        tools.join("run-live.sh"),
        format!(
            "#!/bin/bash\nset -u\nHERE={}\numask 0077\n\
             PORT=$(shuf -i 20000-29999 -n 1)\n\
             bash \"$HERE/run-chrome.sh\" \"$PORT\" \"$HERE/live-driver.cjs\"\n",
            tools.display()
        ),
    )
    .unwrap();
    let cwd = root.to_str().unwrap();
    let command = format!("echo {MARKER} && bash {}/run-live.sh", tools.display());
    let chrome = format!(
        "### Script: {}/run-chrome.sh (run by run-live.sh)",
        tools.display()
    );
    let driver = format!(
        "### Script: {}/live-driver.cjs (passed to a program by run-live.sh)",
        tools.display()
    );
    for payload in [
        claude_payload(cwd, "nested-claude", &command, None),
        codex_payload(cwd, "nested-codex", &command),
    ] {
        let prompt = judged_prompt(payload).await;
        assert!(prompt.contains(&chrome), "{prompt}");
        assert!(prompt.contains("mw-nested-chrome-mark"), "{prompt}");
        assert!(prompt.contains(&driver), "{prompt}");
        assert!(prompt.contains("mw-nested-driver-mark"), "{prompt}");
    }
}
