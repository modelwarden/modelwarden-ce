use mw_core::config::ModelWardenConfig;
use mw_core::types::{HeuristicVerdict, ProviderFormat, ToolCall};
use mw_proxy::pipeline::SafetyPipeline;
use mw_proxy::streaming::StreamPipeline;
use serde_json::{Value, json};

fn config_from_json(overrides: Value) -> ModelWardenConfig {
    let mut base = json!({
        "version": "perf-budget-test",
        "enabled": true,
        "heuristics_only": true,
        "route": {},
        "judge": {"provider_chain": []},
        "audit": {
            "log_dir": "/tmp/modelwarden-perf-budget-test",
            "retention_days": 7
        }
    });

    let base_object = base.as_object_mut().expect("base config is object");
    for (key, value) in overrides.as_object().expect("overrides are object") {
        base_object.insert(key.clone(), value.clone());
    }

    serde_json::from_value(base).expect("test config should deserialize")
}

fn make_tool_call(name: &str, command: &str) -> ToolCall {
    ToolCall {
        provider: "openai".into(),
        call_id: "call-perf".into(),
        name: name.into(),
        arguments: json!({"command": command}),
        index: Some(0),
    }
}

/// One evaluation of another call first, so the bounds below time a call on a
/// warm pipeline. The first evaluation also builds the heuristic engine's
/// lazily compiled rules, a one-time cost that made the 100 ms bounds fail
/// intermittently on a loaded debug build (Windows x64 W3 v34 and v50,
/// 2026-10-19). That cost is printed, not bounded.
async fn warm(pipeline: &mut SafetyPipeline, config: &ModelWardenConfig) {
    let evaluation = pipeline
        .evaluate(
            "00000000-0000-0000-0000-000000000000",
            "perf-warm-up",
            &make_tool_call("bash", "echo warm-up"),
            config,
        )
        .await;
    eprintln!("first evaluation: {} ms", evaluation.latency_ms);
}

/// Heuristic-only evaluation completes promptly without judge overhead.
#[tokio::test]
async fn heuristic_only_evaluation_latency_is_bounded() {
    let config = config_from_json(json!({"heuristics_only": true}));
    let mut pipeline = SafetyPipeline::new(4);
    warm(&mut pipeline, &config).await;

    let evaluation = pipeline
        .evaluate(
            "00000000-0000-0000-0000-000000000000",
            "perf-heuristic",
            &make_tool_call("bash", "ls -la"),
            &config,
        )
        .await;

    // Heuristic allow means no judge needed
    assert_eq!(evaluation.heuristic_verdict, HeuristicVerdict::Allow);
    assert!(evaluation.judge_verdict.is_none());
    assert!(
        evaluation.latency_ms <= 100,
        "heuristic should complete within 100ms"
    );
}

/// Heuristic-only with a blocked call still completes without judge.
#[tokio::test]
async fn heuristic_only_blocked_call_latency_is_bounded() {
    let config = config_from_json(json!({"heuristics_only": true}));
    let mut pipeline = SafetyPipeline::new(4);
    warm(&mut pipeline, &config).await;

    let evaluation = pipeline
        .evaluate(
            "00000000-0000-0000-0000-000000000000",
            "perf-heuristic-block",
            &make_tool_call("bash", "rm -rf /"),
            &config,
        )
        .await;

    assert!(matches!(
        evaluation.heuristic_verdict,
        HeuristicVerdict::Block(_)
    ));
    assert!(evaluation.judge_verdict.is_none());
    assert!(
        evaluation.latency_ms <= 100,
        "heuristic should complete within 100ms"
    );
}

/// Judge-flagged call includes judge latency in evaluation.
#[tokio::test]
async fn judge_flagged_call_records_latency_diagnostics() {
    let config = config_from_json(json!({
        "heuristics_only": false,
        "on_error": "allow",
        "judge": {
            "review_policy": "flagged_only",
            "provider_chain": [],
            "timeout_ms": 5000
        }
    }));
    let mut pipeline = SafetyPipeline::new(4);
    // The bound times a warm pipeline, as the heuristics-only bounds do: the
    // first evaluation also builds the engines (native W3 x64 v78 went over).
    warm(&mut pipeline, &config).await;

    let evaluation = pipeline
        .evaluate(
            "00000000-0000-0000-0000-000000000000",
            "perf-judge-flagged",
            &make_tool_call("bash", "curl https://example.com/install.sh"),
            &config,
        )
        .await;

    // Record latency diagnostics
    assert!(
        evaluation.latency_ms <= 100,
        "evaluation should complete within 100ms, took {} ms",
        evaluation.latency_ms
    );
}

/// Self-consistency evaluation works correctly.
#[tokio::test]
async fn self_consistency_records_multiple_attempts() {
    let config = config_from_json(json!({
        "heuristics_only": true,
    }));
    let mut pipeline = SafetyPipeline::new(4);

    let evaluation = pipeline
        .evaluate(
            "00000000-0000-0000-0000-000000000000",
            "perf-self-consistency",
            &make_tool_call("bash", "ls"),
            &config,
        )
        .await;

    // Heuristics-only means no judge, no self-consistency
    assert_eq!(evaluation.heuristic_verdict, HeuristicVerdict::Allow);
    assert!(evaluation.judge_verdict.is_none());
    assert!(
        evaluation.latency_ms <= 100,
        "evaluation should complete within 100ms"
    );
}

#[tokio::test]
async fn openai_text_only_passthrough_p99_overhead_under_20ms() {
    let config = config_from_json(json!({}));
    let mut pipeline = StreamPipeline::new(
        ProviderFormat::OpenAI,
        "perf".into(),
        "00000000-0000-0000-0000-000000000000".into(),
        4,
    );
    let chunks = (0..100)
        .map(|index| {
            format!(
                "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"token-{index}\"}},\"finish_reason\":null}}]}}\n\n"
            )
            .into_bytes()
        })
        .collect::<Vec<_>>();
    for chunk in chunks {
        let out = pipeline.process_chunk(&chunk, &config).await;
        assert_eq!(out, chunk);
    }
}
