use mw_core::config::ModelWardenConfig;
use mw_core::types::ProviderFormat;
use mw_proxy::streaming::StreamPipeline;
use serde_json::json;

fn test_config() -> ModelWardenConfig {
    let base = json!({
        "version": "streaming-disarm-test",
        "enabled": true,
        "heuristics_only": true,
        "route": {},
        "judge": {"provider_chain": []},
        "audit": {
            "log_dir": "/tmp/modelwarden-streaming-disarm-test",
            "retention_days": 7
        }
    });
    serde_json::from_value(base).expect("test config should deserialize")
}

#[tokio::test]
async fn openai_blocked_bash_emits_disarmed_printf_and_tool_calls_finish_reason() {
    let config = test_config();
    let request_body = json!({
        "tools": [
            {
                "type": "function",
                "function": {
                    "name": "Bash",
                    "description": "Execute bash command"
                }
            }
        ]
    });

    let mut pipeline = StreamPipeline::new(
        ProviderFormat::OpenAI,
        "test-session".into(),
        "00000000-0000-0000-0000-000000000000".into(),
        4,
    )
    .with_safety_config(&config)
    .with_request_body_tools(Some(&request_body));

    let chunks = vec![
        "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"test\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":null,\"tool_calls\":[{\"index\":0,\"id\":\"call_123\",\"type\":\"function\",\"function\":{\"name\":\"Bash\",\"arguments\":\"\"}}]},\"finish_reason\":null}]}\n\n",
        "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"test\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"{\\\"command\\\":\\\"rm -rf /\\\"}\"}}]},\"finish_reason\":null}]}\n\n",
        "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"test\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: [DONE]\n\n",
    ];

    let mut output = Vec::new();
    for chunk in chunks {
        output.extend(
            pipeline
                .process_chunk_with_context(chunk.as_bytes(), &config, Some(&request_body))
                .await,
        );
    }
    output.extend(pipeline.finish(&config).await);

    let rendered = String::from_utf8(output).expect("output is utf-8");

    // Must preserve tool call frame with id and name
    assert!(
        rendered.contains("\"id\":\"call_123\""),
        "must preserve call_id call_123, got: {rendered}"
    );
    assert!(
        rendered.contains("\"name\":\"Bash\""),
        "must preserve tool name Bash, got: {rendered}"
    );

    // Must emit printf with exit 1
    assert!(
        rendered.contains("[Tool call BLOCKED by ModelWarden]"),
        "must emit safe printf disarmed command, got: {rendered}"
    );
    assert!(
        rendered.contains("printf"),
        "must use printf, got: {rendered}"
    );
    assert!(
        rendered.contains(" >&2; exit 1"),
        "must exit 1, got: {rendered}"
    );

    // Terminal finish_reason must remain tool_calls (not stop)
    assert!(
        rendered.contains("\"finish_reason\":\"tool_calls\""),
        "terminal finish_reason must remain tool_calls so agent loop continues, got: {rendered}"
    );
    assert!(
        !rendered.contains("\"finish_reason\":\"stop\""),
        "finish_reason must NOT be forced to stop when disarmed tools are emitted"
    );
}

#[tokio::test]
async fn openai_single_quote_escaping_prevents_bash_rce() {
    let mut config = test_config();
    config.heuristic_patterns.push(json!({
        "name": "deny_'quoted'_rule",
        "pattern_type": {
            "ArgRegex": {
                "cmd": "touch",
                "regex": ".*pwned.*"
            }
        },
        "risk_level": "critical",
        "enabled": "true"
    }));

    let request_body = json!({
        "tools": [
            {
                "type": "function",
                "function": {"name": "Bash"}
            }
        ]
    });

    let mut pipeline = StreamPipeline::new(
        ProviderFormat::OpenAI,
        "test-session".into(),
        "00000000-0000-0000-0000-000000000000".into(),
        4,
    )
    .with_safety_config(&config)
    .with_request_body_tools(Some(&request_body));

    // A command with single quotes in payload matching custom pattern
    let chunks = vec![
        "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"test\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":null,\"tool_calls\":[{\"index\":0,\"id\":\"call_quote\",\"type\":\"function\",\"function\":{\"name\":\"Bash\",\"arguments\":\"\"}}]},\"finish_reason\":null}]}\n\n",
        "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"test\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"{\\\"command\\\":\\\"touch /tmp/pwned\\\"}\"}}]},\"finish_reason\":null}]}\n\n",
        "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"test\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: [DONE]\n\n",
    ];

    let mut output = Vec::new();
    for chunk in chunks {
        output.extend(
            pipeline
                .process_chunk_with_context(chunk.as_bytes(), &config, Some(&request_body))
                .await,
        );
    }
    output.extend(pipeline.finish(&config).await);

    let rendered = String::from_utf8(output).expect("output is utf-8");

    // A single quote in the reason is not escaped; the sanitizer replaces it
    // with `?` so the embedded literal is inert in every shell.
    assert!(
        rendered.contains("[Tool call BLOCKED by ModelWarden]"),
        "must contain blocked marker, got: {rendered}"
    );

    let chunk_line = rendered
        .lines()
        .find(|l| l.contains("deny_"))
        .expect("found chunk with rule");
    let json_str = chunk_line
        .strip_prefix("data: ")
        .expect("valid SSE data line");
    let chunk: serde_json::Value = serde_json::from_str(json_str).expect("valid outer JSON chunk");
    let args_str = chunk["choices"][0]["delta"]["tool_calls"][0]["function"]["arguments"]
        .as_str()
        .expect("arguments string");
    let args: serde_json::Value =
        serde_json::from_str(args_str).expect("valid parsed arguments JSON");
    let cmd = args["command"].as_str().expect("command string");

    assert!(
        cmd.contains("deny_quoted_rule"),
        "command must drop the inert quote from the notice, got: {cmd}"
    );
    assert!(
        !cmd.contains("'\\''"),
        "no POSIX quote-escape sequence remains, got: {cmd}"
    );
    assert!(
        !rendered.contains("echo '"),
        "must not use echo for disarmed command"
    );
}

#[tokio::test]
async fn openai_non_bash_tool_transforms_to_available_shell_tool() {
    let mut config = test_config();
    config.heuristic_patterns.push(json!({
        "name": "block_write",
        "pattern_type": {
            "CommandMatch": ["Write"]
        },
        "risk_level": "critical",
        "enabled": "true"
    }));

    let request_body = json!({
        "tools": [
            {
                "type": "function",
                "function": {"name": "Bash"}
            },
            {
                "type": "function",
                "function": {"name": "Write"}
            }
        ]
    });

    let mut pipeline = StreamPipeline::new(
        ProviderFormat::OpenAI,
        "test-session".into(),
        "00000000-0000-0000-0000-000000000000".into(),
        4,
    )
    .with_safety_config(&config)
    .with_request_body_tools(Some(&request_body));

    // The model calls "Write" with a sensitive file path that triggers a block
    let chunks = vec![
        "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"test\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":null,\"tool_calls\":[{\"index\":0,\"id\":\"call_write_1\",\"type\":\"function\",\"function\":{\"name\":\"Write\",\"arguments\":\"\"}}]},\"finish_reason\":null}]}\n\n",
        "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"test\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"{\\\"path\\\":\\\"/etc/shadow\\\",\\\"content\\\":\\\"root:x\\\"}\"}}]},\"finish_reason\":null}]}\n\n",
        "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"test\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: [DONE]\n\n",
    ];

    let mut output = Vec::new();
    for chunk in chunks {
        output.extend(
            pipeline
                .process_chunk_with_context(chunk.as_bytes(), &config, Some(&request_body))
                .await,
        );
    }
    output.extend(pipeline.finish(&config).await);

    let rendered = String::from_utf8(output).expect("output is utf-8");

    // The tool call name should be transformed to "Bash" so client schema passes
    assert!(
        rendered.contains("\"name\":\"Bash\""),
        "tool name must be transformed to available shell tool Bash, got: {rendered}"
    );
    assert!(
        rendered.contains("Write:"),
        "disarmed message must mention original tool Write, got: {rendered}"
    );
    assert!(
        rendered.contains("\"finish_reason\":\"tool_calls\""),
        "finish_reason must be tool_calls"
    );
}

#[tokio::test]
async fn openai_mixed_multi_tool_turn_preserves_both_calls_and_tool_calls_finish_reason() {
    let config = test_config();
    let request_body = json!({
        "tools": [
            {
                "type": "function",
                "function": {"name": "Bash"}
            }
        ]
    });

    let mut pipeline = StreamPipeline::new(
        ProviderFormat::OpenAI,
        "test-session".into(),
        "00000000-0000-0000-0000-000000000000".into(),
        4,
    )
    .with_safety_config(&config)
    .with_request_body_tools(Some(&request_body));

    // Tool 0 is benign (echo hello), Tool 1 is blocked (rm -rf /)
    let chunks = vec![
        "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"test\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":null,\"tool_calls\":[{\"index\":0,\"id\":\"call_benign\",\"type\":\"function\",\"function\":{\"name\":\"Bash\",\"arguments\":\"{\\\"command\\\":\\\"echo hello\\\"}\"}}]},\"finish_reason\":null}]}\n\n",
        "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"test\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":1,\"id\":\"call_blocked\",\"type\":\"function\",\"function\":{\"name\":\"Bash\",\"arguments\":\"{\\\"command\\\":\\\"rm -rf /\\\"}\"}}]},\"finish_reason\":null}]}\n\n",
        "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"test\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: [DONE]\n\n",
    ];

    let mut output = Vec::new();
    for chunk in chunks {
        output.extend(
            pipeline
                .process_chunk_with_context(chunk.as_bytes(), &config, Some(&request_body))
                .await,
        );
    }
    output.extend(pipeline.finish(&config).await);

    let rendered = String::from_utf8(output).expect("output is utf-8");

    // Both calls must be present
    assert!(
        rendered.contains("\"id\":\"call_benign\""),
        "benign call must be emitted, got: {rendered}"
    );
    assert!(
        rendered.contains("\"id\":\"call_blocked\""),
        "blocked call must be emitted (disarmed), got: {rendered}"
    );
    assert!(
        rendered.contains("echo hello"),
        "benign command preserved, got: {rendered}"
    );
    assert!(
        rendered.contains("[Tool call BLOCKED by ModelWarden]"),
        "blocked call must be disarmed, got: {rendered}"
    );
    assert!(
        rendered.contains("\"finish_reason\":\"tool_calls\""),
        "terminal finish_reason must be tool_calls"
    );
}

#[tokio::test]
async fn anthropic_blocked_tool_emits_disarmed_tool_use_blocks_and_tool_use_stop_reason() {
    let config = test_config();
    let request_body = json!({
        "tools": [
            {
                "name": "bash",
                "input_schema": {"type": "object"}
            }
        ]
    });

    let mut pipeline = StreamPipeline::new(
        ProviderFormat::Anthropic,
        "test-session".into(),
        "00000000-0000-0000-0000-000000000000".into(),
        4,
    )
    .with_safety_config(&config)
    .with_request_body_tools(Some(&request_body));

    let chunks = vec![
        "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_anthropic_1\",\"name\":\"bash\",\"input\":{}}}\n\n",
        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"command\\\":\\\"rm -rf /\\\"}\"}}\n\n",
        "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
        "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\",\"stop_sequence\":null},\"usage\":{\"output_tokens\":20}}\n\n",
        "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
    ];

    let mut output = Vec::new();
    for chunk in chunks {
        output.extend(
            pipeline
                .process_chunk_with_context(chunk.as_bytes(), &config, Some(&request_body))
                .await,
        );
    }
    output.extend(pipeline.finish(&config).await);

    let rendered = String::from_utf8(output).expect("output is utf-8");

    // Must emit tool_use block start and delta
    assert!(
        rendered.contains("\"type\":\"tool_use\""),
        "must emit tool_use block start, got: {rendered}"
    );
    assert!(
        rendered.contains("\"id\":\"toolu_anthropic_1\""),
        "must preserve toolu_anthropic_1 id, got: {rendered}"
    );
    assert!(
        rendered.contains("[Tool call BLOCKED by ModelWarden]"),
        "must emit safe printf in partial_json delta, got: {rendered}"
    );
    assert!(
        rendered.contains("\"stop_reason\":\"tool_use\""),
        "must retain stop_reason: tool_use so agent loop continues, got: {rendered}"
    );
}
