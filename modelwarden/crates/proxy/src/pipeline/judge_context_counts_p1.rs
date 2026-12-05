//! P1 end to end through the hook gateway: a backup this session made, then
//! deleted, reaches the judge with its history (the `.before` backups the
//! owner's own rule asks for drew `rm_rf_system` asks, 2026-10-13).
use super::*;

fn bash(cwd: &str, tool_use_id: &str, command: &str) -> Value {
    claude_payload(cwd, tool_use_id, command, None)
}

#[tokio::test]
async fn a_backup_this_session_made_is_shown_when_it_is_deleted() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    std::fs::write(root.join("notes.md"), "notes").unwrap();
    let cwd = root.to_str().unwrap();
    let (endpoint, judge) = spawn_fake_judge(vec![allow_verdict(), allow_verdict()]).await;
    let fixture = fixture(&endpoint, |_| {}).await;

    let (status, _) = post_hook(
        &fixture.router,
        bash(cwd, "p1-copy", "cp notes.md notes.md.before"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post_hook(
        &fixture.router,
        bash(
            cwd,
            "p1-remove",
            &format!("echo {MARKER} && rm notes.md.before"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let requests = judge.requests.lock().unwrap().clone();
    let prompt = requests.last().expect("the removal is judged")["messages"][1]["content"]
        .as_str()
        .unwrap()
        .to_string();
    let backup = root.join("notes.md.before").display().to_string();
    assert!(
        prompt.contains("Session file history (recorded by ModelWarden"),
        "{prompt}"
    );
    assert!(
        prompt.contains(&format!("- {backup}: copied from notes.md")),
        "{prompt}"
    );
    assert!(
        prompt.contains("it did not exist before that call"),
        "{prompt}"
    );
}

#[tokio::test]
async fn another_session_or_an_unwritten_path_gets_no_history() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    std::fs::write(root.join("notes.md"), "notes").unwrap();
    let cwd = root.to_str().unwrap();
    let (endpoint, judge) = spawn_fake_judge(vec![allow_verdict(), allow_verdict()]).await;
    let fixture = fixture(&endpoint, |_| {}).await;
    post_hook(
        &fixture.router,
        bash(cwd, "p1-copy-2", "cp notes.md notes.md.before"),
    )
    .await;
    // The same session deletes a file it never wrote.
    post_hook(
        &fixture.router,
        bash(cwd, "p1-other", &format!("echo {MARKER} && rm notes.md")),
    )
    .await;
    let requests = judge.requests.lock().unwrap().clone();
    let prompt = requests.last().unwrap()["messages"][1]["content"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(!prompt.contains("Session file history"), "{prompt}");
}
