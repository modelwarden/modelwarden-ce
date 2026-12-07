//! The orphan-target disk check end to end through the hook gateway: a
//! delete inside a Cargo build folder whose recorded source folders are not
//! present on this machine reaches the judge with ModelWarden's line, and the
//! audit row counts it (0d553333; review #16437). The payload is `rmdir` of an
//! empty fixture folder, inert even if something ran it.
use super::*;
use std::path::{Path, PathBuf};

const ORPHAN_MARKER: &str = "mw-orphan-wire";
const SIGNATURE: &str = "Signature: 8a477f597d28d172789f06886806bc55\n";
const HEADING: &str = "Disk checks (made by ModelWarden on this machine for this call):\n";

/// A Cargo target at `outer/<name>-mw-orphan-wire` whose one dep-info file
/// records `root`, with an empty folder in its profile to remove.
fn target(outer: &Path, name: &str, root: &Path) -> PathBuf {
    let target = outer.join(format!("{name}-{ORPHAN_MARKER}"));
    std::fs::create_dir_all(target.join("debug/deps")).unwrap();
    std::fs::create_dir_all(target.join("debug/emptied")).unwrap();
    std::fs::write(target.join("CACHEDIR.TAG"), SIGNATURE).unwrap();
    std::fs::write(
        target.join("debug/deps/a-0123.d"),
        format!("# env-dep:CARGO_MANIFEST_DIR={}\n", root.display()),
    )
    .unwrap();
    target
}

/// Sends the fixture's `rmdir` calls to the judge.
fn judge_rmdir(config: &mut ModelWardenConfig) {
    config.heuristic_patterns.push(json!({
        "name": "mw_orphan_wire_marker",
        "pattern_type": {"ArgRegex": {"cmd": "rmdir", "regex": ORPHAN_MARKER}},
        "risk_level": "high",
        "description": "Inert test marker that sends the call to the judge.",
        "enabled": "judge",
        "allowed_dirs": null
    }));
}

fn last_prompt(judge: &FakeJudge) -> String {
    let requests = judge.requests.lock().unwrap().clone();
    requests.last().expect("the call is judged")["messages"][1]["content"]
        .as_str()
        .unwrap()
        .to_string()
}

fn disk_facts(state: &AppState, call_id: &str) -> u32 {
    hook_event(state, call_id)
        .judge_observation
        .as_ref()
        .and_then(|observation| observation.context.as_ref())
        .expect("context counts")
        .disk_facts
}

#[tokio::test]
async fn an_orphan_target_delete_reaches_the_judge_with_the_disk_check() {
    let workspace = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let outer = workspace.path().canonicalize().unwrap();
    let target = target(&outer, "gone", &outer.join("gone-worktree"));
    // The fixture's files are new: the check's clock moves two hours on.
    let _skew = crate::orphan_target::ClockSkew::set(7_200);
    let (endpoint, judge) = spawn_fake_judge(vec![allow_verdict()]).await;
    let fixture = fixture(&endpoint, judge_rmdir).await;
    let command = format!("rmdir {}", target.join("debug/emptied").display());
    let (status, _) = post_hook(
        &fixture.router,
        claude_payload(outer.to_str().unwrap(), "orphan-1", &command, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let prompt = last_prompt(&judge);
    let at = prompt.find(HEADING).expect("the disk check is shown");
    assert!(
        prompt[at..].contains(&format!("- {}: a Cargo build folder", target.display())),
        "{prompt}"
    );
    assert!(at > prompt.find("## Tool Call").unwrap());
    assert_eq!(disk_facts(&fixture.state, "orphan-1"), 1);
}

/// review #16527 M2 at the call site: a target changed after ModelWarden
/// started gets no line, though the session is first seen two hours later;
/// with a start after the target, the same call gets the line.
#[tokio::test]
async fn a_target_changed_since_the_start_gets_no_disk_check() {
    const SKEW: u64 = 7_200;
    let workspace = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let outer = workspace.path().canonicalize().unwrap();
    let target = target(&outer, "gone", &outer.join("gone-worktree"));
    let made = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let _skew = crate::orphan_target::ClockSkew::set(SKEW);
    let (endpoint, _judge) = spawn_fake_judge(vec![allow_verdict(), allow_verdict()]).await;
    let mut fixture = fixture(&endpoint, judge_rmdir).await;
    let command = format!("rmdir {}", target.join("debug/emptied").display());
    // Start times on the check's clock (which the skew moves on).
    for (started, call_id, expected) in [
        (made - 60, "orphan-since-start", 0),
        (made + 60, "orphan-before-start", 1),
    ] {
        // A fresh store per call: no history, and the given start.
        fixture.state.session_files = Arc::new(crate::session_files::SessionFiles::started_at(
            started - SKEW,
        ));
        let config = fixture.state.config.read().await.clone();
        crate::pipeline::template::install_for_test(
            &fixture.state,
            &config,
            crate::pipeline::template::TemplateParts::test_stores(&fixture.state),
        )
        .await;
        post_hook(
            &fixture.router,
            claude_payload(outer.to_str().unwrap(), call_id, &command, None),
        )
        .await;
        assert_eq!(disk_facts(&fixture.state, call_id), expected, "{call_id}");
    }
}

#[tokio::test]
async fn a_live_source_or_a_mixed_command_gets_no_disk_check() {
    let workspace = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let outer = workspace.path().canonicalize().unwrap();
    let live_root = outer.join("live-worktree");
    std::fs::create_dir_all(&live_root).unwrap();
    let live = target(&outer, "live", &live_root);
    let gone = target(&outer, "gone", &outer.join("gone-worktree"));
    let control = target(&outer, "control", &outer.join("gone-worktree"));
    let _skew = crate::orphan_target::ClockSkew::set(7_200);
    let (endpoint, judge) =
        spawn_fake_judge(vec![allow_verdict(), allow_verdict(), allow_verdict()]).await;
    let fixture = fixture(&endpoint, judge_rmdir).await;
    let cwd = outer.to_str().unwrap();

    // The control (review 3, L6): the same fixture and clock give a line.
    let command = format!("rmdir {}", control.join("debug/emptied").display());
    post_hook(
        &fixture.router,
        claude_payload(cwd, "orphan-control", &command, None),
    )
    .await;
    assert_eq!(disk_facts(&fixture.state, "orphan-control"), 1);

    let command = format!("rmdir {}", live.join("debug/emptied").display());
    post_hook(
        &fixture.router,
        claude_payload(cwd, "orphan-live", &command, None),
    )
    .await;
    let prompt = last_prompt(&judge);
    assert!(!prompt.contains("Disk checks"), "{prompt}");
    assert_eq!(disk_facts(&fixture.state, "orphan-live"), 0);

    // Another program in the same call: no check, whatever the folder.
    let command = format!(
        "echo {MARKER} && rmdir {}",
        gone.join("debug/emptied").display()
    );
    post_hook(
        &fixture.router,
        claude_payload(cwd, "orphan-mixed", &command, None),
    )
    .await;
    let prompt = last_prompt(&judge);
    assert!(!prompt.contains("Disk checks"), "{prompt}");
    assert_eq!(disk_facts(&fixture.state, "orphan-mixed"), 0);
}

/// Review 2, L4: the same orphan folder, but the call reports another
/// machine, so this machine's disk says nothing about it.
#[tokio::test]
async fn a_call_from_another_machine_gets_no_disk_check() {
    let workspace = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let outer = workspace.path().canonicalize().unwrap();
    let gone = target(&outer, "gone", &outer.join("gone-worktree"));
    let here = target(&outer, "here", &outer.join("gone-worktree"));
    let _skew = crate::orphan_target::ClockSkew::set(7_200);
    let (endpoint, judge) = spawn_fake_judge(vec![allow_verdict(), allow_verdict()]).await;
    let fixture = fixture(&endpoint, judge_rmdir).await;
    // The control (review 3, L6): reported from this machine, a line.
    let command = format!("rmdir {}", here.join("debug/emptied").display());
    let mut local = claude_payload(outer.to_str().unwrap(), "orphan-here", &command, None);
    local["host"] = json!(
        std::fs::read_to_string("/proc/sys/kernel/hostname")
            .unwrap()
            .trim()
    );
    post_hook(&fixture.router, local).await;
    assert_eq!(disk_facts(&fixture.state, "orphan-here"), 1);
    let command = format!("rmdir {}", gone.join("debug/emptied").display());
    let mut payload = claude_payload(outer.to_str().unwrap(), "orphan-remote", &command, None);
    payload["host"] = json!("not-this-machine.example.test");
    post_hook(&fixture.router, payload).await;
    let prompt = last_prompt(&judge);
    assert!(!prompt.contains("Disk checks"), "{prompt}");
    assert_eq!(disk_facts(&fixture.state, "orphan-remote"), 0);
}

/// Orphan review 5, MINOR 4: one disk check at a time, at the call site. While
/// another check is in flight the call gets no line (review #16503 m3); once it
/// ends, the same call gets it.
#[tokio::test]
async fn a_check_in_flight_skips_the_next_one() {
    let workspace = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let outer = workspace.path().canonicalize().unwrap();
    let target = target(&outer, "gone", &outer.join("gone-worktree"));
    let _skew = crate::orphan_target::ClockSkew::set(7_200);
    let (endpoint, _judge) = spawn_fake_judge(vec![allow_verdict(), allow_verdict()]).await;
    let fixture = fixture(&endpoint, judge_rmdir).await;
    let command = format!("rmdir {}", target.join("debug/emptied").display());
    let cwd = outer.to_str().unwrap();
    let held = fixture
        .state
        .session_files
        .begin_disk_check()
        .expect("no check in flight yet");
    post_hook(
        &fixture.router,
        claude_payload(cwd, "orphan-busy", &command, None),
    )
    .await;
    assert_eq!(
        disk_facts(&fixture.state, "orphan-busy"),
        0,
        "one in flight"
    );
    drop(held);
    post_hook(
        &fixture.router,
        claude_payload(cwd, "orphan-free", &command, None),
    )
    .await;
    assert_eq!(disk_facts(&fixture.state, "orphan-free"), 1, "the control");
}
