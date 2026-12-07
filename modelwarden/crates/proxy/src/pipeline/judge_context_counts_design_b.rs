//! The production pipeline sends only the executed outside file to a fake judge.
use super::*;

#[tokio::test]
async fn outside_executed_files_reach_the_real_judge_stage_but_data_does_not() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let top = directory.path().canonicalize().unwrap();
    let root = top.join("repo/subrepo");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir(top.join("startup_scripts")).unwrap();
    for name in ["x.sh", "run"] {
        std::fs::write(
            top.join("startup_scripts").join(name),
            "echo design-b-outside-executed-body\n",
        )
        .unwrap();
    }
    let outside = top.join("outside.txt");
    std::fs::write(&outside, "design-b-outside-data-must-not-reach-judge\n").unwrap();
    for (id, execution) in [
        ("design-b-shell", "bash ../../startup_scripts/x.sh"),
        (
            "design-b-program",
            "rtk proxy env FIXTURE=1 ../../startup_scripts/run",
        ),
    ] {
        let (endpoint, judge) = spawn_fake_judge(vec![allow_verdict()]).await;
        let fixture = fixture(&endpoint, |_| {}).await;
        let command = format!(
            "echo {MARKER} && {execution} && cat '{}'",
            outside.display()
        );
        let (status, _) = post_hook(
            &fixture.router,
            claude_payload(root.to_str().unwrap(), id, &command, None),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let event = hook_event(&fixture.state, id);
        let counts = event
            .judge_observation
            .as_ref()
            .unwrap()
            .context
            .as_ref()
            .unwrap();
        assert_eq!(counts.scripts_hydrated, 1);
        assert_eq!(counts.files_hydrated, 0);
        assert_eq!(counts.files_unavailable, 1);
        let requests = judge.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        let prompt = requests[0]["messages"][1]["content"].as_str().unwrap();
        assert!(prompt.contains("design-b-outside-executed-body"));
        assert!(!prompt.contains("design-b-outside-data-must-not-reach-judge"));
    }
}
