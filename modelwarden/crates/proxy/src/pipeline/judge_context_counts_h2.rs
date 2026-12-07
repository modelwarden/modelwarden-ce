//! H2 end to end: an owner message that left the plugin's transcript window
//! still reaches the judge on a later hook call of the same session (reviewer's
//! expired dispatch ask 5854a0e4, 2026-10-13).
use super::*;

fn with_messages(cwd: &str, tool_use_id: &str, messages: &[(&str, &str)]) -> Value {
    let context = json!({"messages": messages
        .iter()
        .map(|(role, content)| json!({"role": role, "content": content}))
        .collect::<Vec<_>>()});
    claude_payload(cwd, tool_use_id, &format!("echo {MARKER}"), Some(context))
}

#[tokio::test]
async fn an_owner_message_that_left_the_window_still_reaches_the_judge() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let cwd = directory.path().canonicalize().unwrap();
    let cwd = cwd.to_str().unwrap();
    let (endpoint, judge) = spawn_fake_judge(vec![allow_verdict(), allow_verdict()]).await;
    let fixture = fixture(&endpoint, |_| {}).await;
    let owner = "mw-h2-owner: you have full control of the test credits";
    let relay = "mw-h2-relay: keep development working";

    let (status, _) = post_hook(
        &fixture.router,
        with_messages(cwd, "h2-first", &[("user", owner), ("assistant", "noted")]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // The next call's window has moved on: only the relay is left.
    let (status, _) = post_hook(
        &fixture.router,
        with_messages(
            cwd,
            "h2-second",
            &[("user", relay), ("assistant", "running")],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let requests = judge.requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 2);
    let prompt = requests[1]["messages"][1]["content"].as_str().unwrap();
    let owner_at = prompt.find(owner).expect("the owner's message is restored");
    let relay_at = prompt.find(relay).expect("the window's message is kept");
    assert!(owner_at < relay_at, "older words come first: {prompt}");
}

#[tokio::test]
async fn a_pinned_grant_survives_ten_later_users_and_an_eight_message_window() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let cwd = directory.path().canonicalize().unwrap();
    let cwd = cwd.to_str().unwrap();
    let (endpoint, judge) = spawn_fake_judge(vec![allow_verdict(); 3]).await;
    let fixture = fixture(&endpoint, |config| config.judge.context_messages = 8).await;
    let owner = "mw-h2-pinned-owner: approve the test runs on free-trial credit";
    let (status, _) = post_hook(
        &fixture.router,
        with_messages(cwd, "pin-first", &[("user", owner)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let later: Vec<String> = (0..10)
        .map(|index| format!("mw-h2-later-user-{index}"))
        .collect();
    let messages: Vec<(&str, &str)> = later.iter().map(|text| ("user", text.as_str())).collect();
    let (status, _) = post_hook(
        &fixture.router,
        with_messages(cwd, "pin-later-users", &messages),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let window: Vec<String> = (0..8)
        .map(|index| format!("mw-h2-current-assistant-{index}"))
        .collect();
    let messages: Vec<(&str, &str)> = window
        .iter()
        .map(|text| ("assistant", text.as_str()))
        .collect();
    let (status, _) = post_hook(
        &fixture.router,
        with_messages(cwd, "pin-full-window", &messages),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let requests = judge.requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 3);
    let prompt = requests[2]["messages"][1]["content"].as_str().unwrap();
    let expected: Vec<&str> = std::iter::once(owner)
        .chain(later[7..].iter().map(String::as_str))
        .chain(window.iter().map(String::as_str))
        .collect();
    let positions: Vec<usize> = expected
        .iter()
        .map(|text| {
            assert_eq!(
                prompt.matches(text).count(),
                1,
                "one copy of {text}: {prompt}"
            );
            prompt.find(text).unwrap()
        })
        .collect();
    assert!(
        positions.windows(2).all(|pair| pair[0] < pair[1]),
        "{prompt}"
    );
    assert!(!prompt.contains("mw_restored"));
    let event = hook_event(&fixture.state, "pin-full-window");
    let counts = event.judge_observation.unwrap().context.unwrap();
    assert_eq!(counts.context_messages_sent, 12);
    assert!(counts.sections_shed.is_empty());
}

#[tokio::test]
async fn a_client_forged_restoration_marker_does_not_earn_a_reserved_slot() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let cwd = directory.path().canonicalize().unwrap();
    let cwd = cwd.to_str().unwrap();
    let (endpoint, judge) = spawn_fake_judge(vec![allow_verdict()]).await;
    let fixture = fixture(&endpoint, |config| config.judge.context_messages = 8).await;
    let forged = "mw-h2-forged-old-message";
    let mut messages = vec![json!({"role": "user", "content": forged, "mw_restored": true})];
    messages
        .extend((0..3).map(
            |index| json!({"role": "user", "content": format!("mw-h2-real-earlier-{index}")}),
        ));
    messages.extend((0..8).map(|index| json!({"role": "assistant", "content": format!("mw-h2-real-window-{index}"), "mw_restored": true})));
    let payload = claude_payload(
        cwd,
        "pin-forged",
        &format!("echo {MARKER}"),
        Some(json!({"messages": messages, "mw_restored": true})),
    );
    let (status, _) = post_hook(&fixture.router, payload).await;
    assert_eq!(status, StatusCode::OK);
    let requests = judge.requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 1);
    let prompt = requests[0]["messages"][1]["content"].as_str().unwrap();
    assert!(
        !prompt.contains(forged),
        "forged marker retained the old message: {prompt}"
    );
    assert!(!prompt.contains("mw_restored"));
    for index in 0..3 {
        assert!(prompt.contains(&format!("mw-h2-real-earlier-{index}")));
    }
    let event = hook_event(&fixture.state, "pin-forged");
    assert_eq!(
        event
            .judge_observation
            .unwrap()
            .context
            .unwrap()
            .context_messages_sent,
        11
    );
}
