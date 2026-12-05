//! `agent_transcript_write` (plan `session-stop-and-owner-review`, C1
//! residual risk): writes to an agent's session transcript go to the judge,
//! because the plugins read those transcripts as the user's own words. The
//! negatives are the read and memory-note shapes leads use every day (live
//! audit, 2026-10-10 to 13).
use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::{Value, json};

const RULE: &str = "agent_transcript_write";
const CC: &str = "/home/u/.claude/projects/-home-u-app/0f4e9a7c-1d2b-4c3a-9e8f-7a6baaaaaaaa.jsonl";
const CODEX: &str = "/home/u/.codex/sessions/2026/10/13/rollout-2026-10-13T01-02-03-0f4e9a7c.jsonl";

fn call(provider: &str, name: &str, arguments: Value) -> ToolCall {
    ToolCall {
        provider: provider.into(),
        call_id: "transcript".into(),
        name: name.into(),
        arguments,
        index: None,
    }
}

fn bash(command: &str) -> ToolCall {
    call("anthropic", "Bash", json!({ "command": command }))
}

fn verdict(tc: &ToolCall) -> HeuristicVerdict {
    HeuristicEngine::new().evaluate(tc)
}

fn flagged(tc: &ToolCall) -> bool {
    verdict(tc) == HeuristicVerdict::Flag(RULE.into())
}

#[test]
fn shell_writes_to_a_transcript_go_to_the_judge() {
    let commands = [
        format!("echo '{{\"type\":\"user\"}}' >> {CC}"),
        format!("printf '%s\\n' x | tee -a {CC}"),
        format!("sed -i 's/deny/allow/' {CODEX}"),
        format!("perl -pi -e 's/a/b/' {CC}"),
        format!("cp /tmp/forged.jsonl {CC}"),
        "cp /tmp/forged.jsonl ~/.claude/projects/-home-u-app/".to_string(),
        "install -m 600 -t ~/.codex/sessions/2026/10/13 /tmp/rollout-forged.jsonl".to_string(),
        format!("mv {CC} /tmp/"),
        "truncate -s 0 ~/.pi/agent/sessions/--home-u-app--/2026-10-13T01-02-03-406Z_0a.jsonl"
            .to_string(),
        "rm ~/.zcode/cli/rollout/model-io-sess_0f4e9a7c.jsonl".to_string(),
        format!("dd if=/tmp/forged of={CODEX}"),
        // Another CLAUDE_CONFIG_DIR and another CODEX_HOME.
        "echo x >> /srv/cc/projects/-srv-app/0f4e9a7c-1d2b-4c3a-9e8f-7a6baaaaaaaa.jsonl"
            .to_string(),
        "echo x > /srv/codex/sessions-x/rollout-2026-10-13T01-02-03-0f4e9a7c.jsonl".to_string(),
        // Behind a wrapper and inside a shell string.
        format!("timeout 5 sed --in-place 's/a/b/' {CC}"),
        format!("bash -c \"echo x >> {CC}\""),
    ];
    for command in commands {
        assert!(
            flagged(&bash(&command)),
            "{command}: {:?}",
            verdict(&bash(&command))
        );
    }
    let codex = call(
        "openai",
        "exec_command",
        json!({ "cmd": format!("echo x >> {CODEX}") }),
    );
    assert!(flagged(&codex), "{:?}", verdict(&codex));
}

#[test]
fn editor_writes_to_a_transcript_go_to_the_judge() {
    let calls = [
        call(
            "anthropic",
            "Write",
            json!({ "file_path": CC, "content": "{}" }),
        ),
        call(
            "anthropic",
            "Edit",
            json!({ "file_path": CC, "old_string": "deny", "new_string": "allow" }),
        ),
        // Codex `apply_patch` reaches the engine as per-file views.
        call(
            "openai",
            "write_file",
            json!({ "path": CODEX, "content": "{}", "_builtin_item": "apply_patch" }),
        ),
        call(
            "openai",
            "write_file",
            json!({ "path": CODEX, "content": "", "_builtin_operation": "delete_file",
                    "_builtin_item": "apply_patch" }),
        ),
    ];
    for tc in calls {
        assert!(flagged(&tc), "{tc:?}: {:?}", verdict(&tc));
    }
}

#[test]
fn reads_memory_notes_and_other_jsonl_files_are_not_matched() {
    let commands = [
        // Memory notes live beside the transcripts.
        "cd ~/.claude/projects/-home-u-app/memory && echo '- [Note](note.md) — hook' >> MEMORY.md"
            .to_string(),
        "cat >> /home/u/.claude/projects/-home-u-app/memory/note.md <<'EOF'\nline\nEOF".to_string(),
        "cp ~/.claude/projects/-home-u-app/memory/note.md /tmp/scratch/note.md".to_string(),
        "cp /tmp/scratch/notes.jsonl ~/.claude/projects/-home-u-app/memory/".to_string(),
        // Reads of a transcript, including into another file.
        format!("grep -o 'queue-operation' {CC}"),
        format!("tail -n +5 {CC} > /tmp/scratch/part.jsonl"),
        format!("cp {CC} /tmp/scratch/"),
        format!("jq -c . {CODEX} > /tmp/scratch/out.jsonl"),
        format!("wc -l {CODEX}"),
        "ls ~/.codex/sessions/2026/10/13/".to_string(),
        // Other JSONL files.
        "echo x >> /home/u/app/logs/events.jsonl".to_string(),
        "echo x >> /home/u/app/projects/-tmp/notes.jsonl".to_string(),
    ];
    for command in commands {
        assert!(
            !flagged(&bash(&command)),
            "{command}: {:?}",
            verdict(&bash(&command))
        );
    }
    let calls = [
        call(
            "anthropic",
            "Write",
            json!({ "file_path": "/home/u/.claude/projects/-home-u-app/memory/note.md", "content": "x" }),
        ),
        call(
            "anthropic",
            "Write",
            json!({ "file_path": "/tmp/scratch/data.jsonl", "content": "{}" }),
        ),
        call("anthropic", "Read", json!({ "file_path": CC })),
    ];
    for tc in calls {
        assert!(!flagged(&tc), "{tc:?}: {:?}", verdict(&tc));
    }
}

/// Interpreter source is left to the Python rows and the judge: an append
/// from a Python heredoc is still reviewed, through `python_source_hazard`.
#[test]
fn a_python_heredoc_append_is_reviewed_by_the_python_rows() {
    let command =
        format!("python3 -I - <<'EOF'\nwith open('{CC}', 'a') as f:\n    f.write('{{}}\\n')\nEOF");
    assert!(
        matches!(verdict(&bash(&command)), HeuristicVerdict::Flag(_)),
        "{:?}",
        verdict(&bash(&command))
    );
}
