//! S2 end to end on the production router: a flagged call refused by the
//! licence judge limit is denied with the capacity reason on buffered, native
//! streamed and bridged responses (never "Judge unavailable"), and such denials
//! never count toward the session denial limit. The judge endpoint is
//! never reached: the only licence slot is held. Since S4 (buffered) and S9a
//! (streams and the bridge) a call waits for a slot (Live, `judge.timeout_ms`)
//! and is refused with `license_capacity_timeout` when none frees in time.

use super::*;
use mw_core::types::{LICENSE_CAPACITY_TIMEOUT, LicenseCapacityOutcome};

const LIMIT_FINGERPRINT: &str = "judge_admission:concurrency_limit";
const GENERIC_FINGERPRINT: &str = "judge_terminal:unavailable_for_flagged_call";

/// (translated upstream, client streams): buffered, native stream, bridge.
const PATHS: [(bool, bool); 3] = [(false, false), (false, true), (true, true)];

async fn capacity_world(
    translated: bool,
) -> (World, crate::judge_concurrency::JudgeConcurrencyPermit) {
    let world = World::new(translated, |config| {
        config.heuristics_only = false;
        // Every call goes to the judge, so every call needs a licence slot.
        config.judge.review_policy = mw_core::config::JudgeReviewPolicy::AllTools;
        config.judge.provider_chain = vec![
            serde_json::from_value(json!({
                "name": "capacity-judge", "model": "capacity-model",
                "endpoint": "http://127.0.0.1:9", "api_key": "synthetic-capacity-key"
            }))
            .unwrap(),
        ];
        config.on_error = "allow".into();
        // Test-scaled: a buffered call's slot wait ends after 200 ms.
        config.judge.timeout_ms = 200;
        config.loop_prevention.behavioral.max_tool_calls = 100;
        config.loop_prevention.max_denials_per_session = 2;
        config.loop_prevention.drop_connection_on_denial_limit = true;
    })
    .await;
    // Free capacity is one slot; holding it exhausts the limiter for every
    // admission (admission resizes the limiter to the same capacity).
    let held = world
        .build
        .state
        .judge_concurrency
        .try_acquire_detailed()
        .expect("the fixture's only slot is free");
    (world, held)
}

fn fingerprints(world: &World) -> Vec<String> {
    world
        .build
        .error_store
        .lock()
        .unwrap()
        .all(0, 100)
        .iter()
        .map(|error| error.fingerprint.clone().unwrap_or_default())
        .collect()
}

#[tokio::test]
async fn capacity_refusal_is_denied_with_the_capacity_reason_on_every_response_path() {
    for (translated, stream) in PATHS {
        let case = format!("translated={translated}, stream={stream}");
        let (world, _held) = capacity_world(translated).await;
        let text = world.call(Some("capacity-reason"), stream).await;
        assert!(text.contains("[Judge capacity full]"), "{case}: {text}");
        assert!(!text.contains("Judge unavailable"), "{case}: {text}");
        let events = world.build.audit_store.get_events(0, 10);
        assert_eq!(events.len(), 1, "{case}");
        let (outcome, label) = (LicenseCapacityOutcome::Timeout, LICENSE_CAPACITY_TIMEOUT);
        assert_eq!(events[0].license_capacity_outcome, Some(outcome), "{case}");
        assert_eq!(
            events[0].judge_skip_reason.as_deref(),
            Some(label),
            "{case}"
        );
        let errors = fingerprints(&world);
        assert_eq!(
            errors
                .iter()
                .filter(|fingerprint| *fingerprint == LIMIT_FINGERPRINT)
                .count(),
            1,
            "{case}: {errors:?}"
        );
        assert!(
            !errors
                .iter()
                .any(|fingerprint| fingerprint == GENERIC_FINGERPRINT),
            "{case}: {errors:?}"
        );
    }
}

#[tokio::test]
async fn capacity_denials_do_not_count_toward_the_session_denial_limit() {
    for (translated, stream) in PATHS {
        let case = format!("translated={translated}, stream={stream}");
        let (world, _held) = capacity_world(translated).await;
        // The limit is 2 strikes: a third counted denial would drop the session.
        for attempt in 1..=4 {
            let (status, body) = world
                .exchange_protocol(
                    Some("capacity-strikes"),
                    stream,
                    "Return one synthetic read_file call.",
                    "/v1/chat/completions",
                )
                .await;
            let body = body.unwrap_or_else(|error| {
                panic!("{case}, attempt {attempt}: the stream was terminated: {error}")
            });
            let text = String::from_utf8_lossy(&body);
            assert_eq!(status, StatusCode::OK, "{case}, attempt {attempt}: {text}");
            assert!(
                text.contains("[Judge capacity full]"),
                "{case}, attempt {attempt}: {text}"
            );
            assert!(
                !text.contains("session_denial_limit_exceeded"),
                "{case}, attempt {attempt}: {text}"
            );
        }
        assert_eq!(
            world.receiver.0.lock().unwrap().len(),
            4,
            "{case}: every request was forwarded"
        );
        assert!(
            !world
                .build
                .state
                .session_denial_tracker
                .is_dropped("capacity-strikes", true),
            "{case}"
        );
    }
}

/// Hang guard for a condition another task makes true.
async fn until(mut condition: impl FnMut() -> bool) {
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        while !condition() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("hang guard: condition never became true");
}

/// S4: the global pipeline waits for a licence slot as Live, so a buffered call
/// queues behind hooks (FIFO) instead of failing fast.
#[tokio::test]
async fn buffered_call_waits_for_capacity_behind_queued_hooks() {
    let mut judge = crate::pipeline::gated_http_judge::spawn().await;
    let world = Arc::new(
        World::new(false, |config| {
            judge.configure(config);
            // Every call needs the judge, so every call needs the Free slot.
            config.judge.review_policy = mw_core::config::JudgeReviewPolicy::AllTools;
            config.loop_prevention.behavioral.max_tool_calls = 100;
        })
        .await,
    );
    let limiter = world.build.state.judge_concurrency.clone();
    let post_hook = |tool_use_id: &str| {
        let router = world.build.router.clone();
        let body = json!({
            "client": "claude-code",
            "session_id": uuid::Uuid::new_v4().to_string(),
            "tool_use_id": tool_use_id,
            "tool_name": "Bash",
            "tool_input": {"command": "ls -la", "description": "S4 buffered capacity"},
            "cwd": "/tmp",
            "permission_mode": "default"
        });
        tokio::spawn(async move {
            router
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/v1/hooks/tool-call")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
        })
    };
    let first = post_hook("toolu_first");
    let first_prompt = judge.arrival().await;
    assert!(!first_prompt.contains("behavioral-fixture"));
    let queued = post_hook("toolu_queued");
    until(|| limiter.waiting_live() == 1).await;
    let buffered_world = Arc::clone(&world);
    let buffered =
        tokio::spawn(async move { buffered_world.call(Some("buffered-capacity"), false).await });
    until(|| limiter.waiting_live() == 2).await;
    judge.release(1);
    let next = judge.arrival().await;
    assert!(
        !next.contains("behavioral-fixture"),
        "the hook queued first is served first: {next}"
    );
    judge.release(1);
    let last = judge.arrival().await;
    assert!(last.contains("behavioral-fixture"), "{last}");
    judge.release(1);
    let text = tokio::time::timeout(std::time::Duration::from_secs(20), buffered)
        .await
        .expect("hang guard")
        .unwrap();
    assert!(!text.contains("[Judge capacity full]"), "{text}");
    for hook in [first, queued] {
        let status = tokio::time::timeout(std::time::Duration::from_secs(20), hook)
            .await
            .expect("hang guard")
            .unwrap();
        assert_eq!(status, StatusCode::OK);
    }
    assert_eq!(judge.high_water(), 1);
}

/// S9a (waiting part): a stream's or a bridged stream's judge call that finds
/// every licence slot busy waits as Live and is judged once a slot frees.
#[tokio::test]
async fn stream_and_bridge_judge_calls_wait_for_capacity() {
    for translated in [false, true] {
        let mut judge = crate::pipeline::gated_http_judge::spawn().await;
        let world = Arc::new(
            World::new(translated, |config| {
                judge.configure(config);
                config.judge.review_policy = mw_core::config::JudgeReviewPolicy::AllTools;
                config.loop_prevention.behavioral.max_tool_calls = 100;
            })
            .await,
        );
        let limiter = world.build.state.judge_concurrency.clone();
        let held = limiter
            .try_acquire_detailed()
            .expect("the fixture's only slot is free");
        let streaming_world = Arc::clone(&world);
        let stream =
            tokio::spawn(async move { streaming_world.call(Some("stream-wait"), true).await });
        until(|| limiter.waiting_live() == 1).await;
        drop(held);
        let prompt = judge.arrival().await;
        assert!(
            prompt.contains("behavioral-fixture"),
            "translated={translated}"
        );
        judge.release(1);
        let text = tokio::time::timeout(std::time::Duration::from_secs(20), stream)
            .await
            .expect("hang guard")
            .unwrap();
        assert!(
            !text.contains("[Judge capacity full]"),
            "translated={translated}: {text}"
        );
        assert!(
            text.contains("behavioral-fixture"),
            "translated={translated}: {text}"
        );
        assert_eq!(limiter.snapshot().active_permits, 0);
        let events = world.build.audit_store.get_events(0, 10);
        assert_eq!(events.len(), 1, "translated={translated}");
        assert_eq!(
            events[0].license_capacity_outcome,
            Some(LicenseCapacityOutcome::GrantedAfterWait),
            "translated={translated}"
        );
    }
}
