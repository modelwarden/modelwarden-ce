//! Official flagship ModelWarden server-side extension: `mw-ext-completion-guard`.
//!
//! Speaks newline-delimited JSON-RPC 2.0 over stdio (compatible with both
//! `per_call` and `pooled` ModelWarden extension worker modes) for
//! `mw.extension.stop_evaluate.v1`.
//!
//! Invariants enforced by this extension (mirroring `mw_core::session_ledger`):
//! 1. Read-only Q&A turns (`files_edited == 0 && failed_commands == 0 &&
//!    blocked_calls == 0`) NEVER bounce.
//! 2. Hard 1-bounce cap per task (`HARD_MAX_BOUNCES_PER_TASK = 1`): once a task
//!    has already bounced once, never bounce again; emit `record_receipt`.
//! 3. Clear honesty escape hatch: if the assistant explicitly discloses what
//!    remains unverified, emit `record_receipt` instead of bouncing.
//! 4. Pure, deterministic, no-panic JSON-RPC 2.0 handling on arbitrary inputs.

use std::io::{BufRead, Write};

use mw_core::config::ExtensionPoint;
use mw_core::config::extensions::MAX_PAYLOAD_BYTES_LIMIT;
use mw_core::session_ledger::{
    CompletionGatePolicy, SessionLedgerSnapshot, StopGuardAction, evaluate_completion_gate,
};
use serde::Deserialize;
use serde_json::{Value, json};

pub const EXTENSION_RULE_ID: &str = "mw-ext-completion-guard";

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[serde(default)]
    jsonrpc: String,
    #[serde(default)]
    id: Value,
    #[serde(default)]
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Deserialize)]
struct StopEvaluateParams {
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    final_response: String,
    #[serde(default)]
    ledger: Option<SessionLedgerSnapshot>,
    #[serde(default)]
    policy: Option<CompletionGatePolicy>,
}

fn rpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn rpc_err(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
}

fn handle_stop_evaluate(params: Value) -> Result<Value, (i64, &'static str)> {
    let parsed: StopEvaluateParams =
        serde_json::from_value(params).map_err(|_| (-32602, "Invalid stop_evaluate params"))?;
    if parsed.dry_run {
        return Ok(json!({
            "action": StopGuardAction::Allow.as_str(),
            "challenge": Value::Null,
            "triggers": [],
            "code": "dry_run_ok",
            "rule_id": EXTENSION_RULE_ID,
            "tags": ["completion_guard", "dry_run"],
        }));
    }
    let Some(ledger) = parsed.ledger else {
        return Ok(json!({
            "action": StopGuardAction::Bounce.as_str(),
            "challenge": "Missing required ledger snapshot; completion cannot be cleared without execution evidence.",
            "triggers": ["missing_ledger_snapshot"],
            "code": "missing_ledger_snapshot",
            "rule_id": EXTENSION_RULE_ID,
            "tags": ["completion_guard", "missing_ledger_snapshot"],
        }));
    };
    let Some(policy) = parsed.policy else {
        return Err((-32602, "Missing required policy"));
    };
    let outcome = evaluate_completion_gate(&ledger, &parsed.final_response, &policy);
    let code = match outcome.action {
        StopGuardAction::Allow => {
            if ledger.is_read_only_turn() {
                "read_only_allow"
            } else {
                "evidence_verified"
            }
        }
        StopGuardAction::Bounce => "verification_bounce",
        StopGuardAction::RecordReceipt => "receipt_recorded",
    };
    let mut tags = vec!["completion_guard".to_string()];
    for trig in &outcome.triggers {
        tags.push(trig.clone());
    }
    let receipt = ledger.to_receipt(
        outcome.action.as_str(),
        outcome.triggers.clone(),
        None,
        ledger.bounces_used_in_task,
    );
    Ok(json!({
        "action": outcome.action.as_str(),
        "challenge": outcome.challenge,
        "triggers": outcome.triggers,
        "code": code,
        "rule_id": EXTENSION_RULE_ID,
        "tags": tags,
        "receipt": receipt,
    }))
}

/// Handle a single JSON-RPC 2.0 request line and return the JSON-RPC 2.0
/// response object.
pub fn handle_jsonrpc_line(line: &str) -> Value {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return rpc_err(Value::Null, -32700, "Empty JSON-RPC request");
    }
    let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
        Ok(r) => r,
        Err(_) => return rpc_err(Value::Null, -32700, "Parse error"),
    };
    if req.jsonrpc != "2.0" {
        return rpc_err(req.id, -32600, "Invalid JSON-RPC version (expected 2.0)");
    }

    if req.method == ExtensionPoint::StopEvaluate.rpc_method() {
        return match handle_stop_evaluate(req.params) {
            Ok(result) => rpc_ok(req.id, result),
            Err((code, msg)) => rpc_err(req.id, code, msg),
        };
    }

    if req.method == ExtensionPoint::PreToolEvaluate.rpc_method()
        || req.method == ExtensionPoint::PostToolResult.rpc_method()
    {
        return rpc_ok(
            req.id,
            json!({
                "action": "allow",
                "code": "completion_guard_passthrough",
                "rule_id": EXTENSION_RULE_ID,
                "tags": ["completion_guard"],
            }),
        );
    }

    rpc_err(req.id, -32601, "Method not found")
}

enum BoundedLine {
    Eof,
    Line(Vec<u8>),
    TooLarge,
}

/// Read one newline-delimited frame enforcing `max_bytes` strictly without
/// unbounded allocation. When a frame exceeds `max_bytes`, drains the remainder
/// of that frame up to `\n` or EOF in constant memory and returns
/// [`BoundedLine::TooLarge`].
fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> std::io::Result<BoundedLine> {
    let limit_with_cr = max_bytes.saturating_add(1);
    let mut line = Vec::new();
    let mut saw_any = false;
    let mut oversized = false;

    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            break;
        }
        saw_any = true;
        if let Some(newline_idx) = available.iter().position(|&b| b == b'\n') {
            if !oversized {
                if line.len().saturating_add(newline_idx) > limit_with_cr {
                    oversized = true;
                    line.clear();
                } else {
                    line.extend_from_slice(&available[..newline_idx]);
                }
            }
            reader.consume(newline_idx + 1);
            break;
        }
        let len = available.len();
        if !oversized {
            if line.len().saturating_add(len) > limit_with_cr {
                oversized = true;
                line.clear();
            } else {
                line.extend_from_slice(available);
            }
        }
        reader.consume(len);
    }

    if !saw_any {
        return Ok(BoundedLine::Eof);
    }
    if oversized {
        return Ok(BoundedLine::TooLarge);
    }
    if line.ends_with(b"\r") {
        line.pop();
    }
    if line.len() > max_bytes {
        return Ok(BoundedLine::TooLarge);
    }
    Ok(BoundedLine::Line(line))
}

/// Run the newline-delimited JSON-RPC 2.0 stdio worker loop until EOF with a
/// bounded maximum line length ([`MAX_PAYLOAD_BYTES_LIMIT`]).
pub fn run_stdio_loop<R: BufRead, W: Write>(reader: R, writer: W) -> std::io::Result<()> {
    run_stdio_loop_bounded(reader, writer, MAX_PAYLOAD_BYTES_LIMIT)
}

/// Same as [`run_stdio_loop`] with an explicit byte bound (useful for testing).
pub fn run_stdio_loop_bounded<R: BufRead, W: Write>(
    mut reader: R,
    mut writer: W,
    max_bytes: usize,
) -> std::io::Result<()> {
    loop {
        let response = match read_bounded_line(&mut reader, max_bytes)? {
            BoundedLine::Eof => break,
            BoundedLine::TooLarge => rpc_err(
                Value::Null,
                -32600,
                "Request frame exceeds maximum payload size",
            ),
            BoundedLine::Line(bytes) => {
                if bytes.iter().all(|b| b.is_ascii_whitespace()) {
                    continue;
                }
                match std::str::from_utf8(&bytes) {
                    Ok(line) => handle_jsonrpc_line(line),
                    Err(_) => rpc_err(Value::Null, -32700, "Invalid UTF-8 in JSON-RPC request"),
                }
            }
        };
        let serialized = serde_json::to_string(&response)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        writer.write_all(serialized.as_bytes())?;
        writer.write_all(b"\n")?;
        writer.flush()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mw_core::session_ledger::{HARD_MAX_BOUNCES_PER_TASK, LedgerOutcome, SessionLedgerStore};
    use mw_core::types::ToolCall;

    fn tc(name: &str, args: Value) -> ToolCall {
        ToolCall {
            call_id: "call_1".into(),
            index: Some(0),
            name: name.into(),
            arguments: args,
            provider: "hook:claude-code".into(),
        }
    }

    #[test]
    fn rpc_bounces_unverified_edit_and_respects_hard_one_bounce_cap() {
        let store = SessionLedgerStore::new();
        store.record_tool_call(
            "claude-code",
            "sess-1",
            None,
            &tc("Edit", json!({ "file_path": "src/main.rs" })),
            LedgerOutcome::Allowed,
            None,
            None,
            &[],
            1_000,
        );
        let snap1 = store.snapshot("sess-1").expect("snapshot");
        let req1 = json!({
            "jsonrpc": "2.0",
            "id": "req-1",
            "method": "mw.extension.stop_evaluate.v1",
            "params": {
                "client": "claude-code",
                "session_id": "sess-1",
                "final_response": "I updated src/main.rs and all tests pass.",
                "ledger": snap1,
                "policy": CompletionGatePolicy::default(),
            }
        });
        let resp1 = handle_jsonrpc_line(&req1.to_string());
        assert_eq!(resp1["result"]["action"], "bounce");
        assert!(
            resp1["result"]["challenge"]
                .as_str()
                .unwrap_or("")
                .contains("remains unverified")
        );

        // Consume the single bounce and verify a second call NEVER bounces.
        assert_eq!(
            store.try_consume_bounce("claude-code", "sess-1", 5),
            Some(1)
        );
        assert_eq!(store.try_consume_bounce("claude-code", "sess-1", 5), None);
        let snap2 = store.snapshot("sess-1").expect("snapshot");
        let req2 = json!({
            "jsonrpc": "2.0",
            "id": "req-2",
            "method": "mw.extension.stop_evaluate.v1",
            "params": {
                "client": "claude-code",
                "session_id": "sess-1",
                "final_response": "Still done.",
                "ledger": snap2,
                "policy": { "max_bounces": 99 },
            }
        });
        let resp2 = handle_jsonrpc_line(&req2.to_string());
        assert_eq!(resp2["result"]["action"], "record_receipt");
    }

    #[test]
    fn rpc_dry_run_and_unknown_method_and_stdio_loop_work() {
        let dry = json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "mw.extension.stop_evaluate.v1",
            "params": { "dry_run": true }
        });
        let bad_method = json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "mw.extension.unknown.v1",
            "params": {}
        });
        let input = format!("{dry}\n{bad_method}\nnot-json\n");
        let mut output = Vec::new();
        run_stdio_loop(input.as_bytes(), &mut output).expect("stdio loop");
        let lines: Vec<Value> = String::from_utf8(output)
            .expect("utf8")
            .lines()
            .map(|l| serde_json::from_str(l).expect("valid json line"))
            .collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0]["result"]["action"], "allow");
        assert_eq!(lines[0]["result"]["code"], "dry_run_ok");
        assert_eq!(lines[1]["error"]["code"], -32601);
        assert_eq!(lines[2]["error"]["code"], -32700);
    }

    #[test]
    fn prop_rpc_stop_evaluate_invariants_across_seeded_matrix() {
        let mut rng: u64 = 0x5EED_C0DE_2026_1210;
        let next = |state: &mut u64| -> u64 {
            *state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *state >> 32
        };

        for case in 0..160 {
            let edits = (next(&mut rng) % 4) as usize;
            let tests_after = (next(&mut rng) % 3) as usize;
            let failed_cmds = (next(&mut rng) % 3) as usize;
            let blocked_calls = (next(&mut rng) % 2) as usize;
            let bounces_used = (next(&mut rng) % 3) as u8;
            let disclosed = (next(&mut rng) % 2) == 1;
            let policy_max_bounces = (next(&mut rng) % 10) as u8;

            let store = SessionLedgerStore::new();
            let sid = format!("prop-rpc-{case}");
            for i in 0..edits {
                store.record_tool_call(
                    "codex",
                    &sid,
                    None,
                    &tc("Edit", json!({ "file_path": format!("src/f{i}.rs") })),
                    LedgerOutcome::Allowed,
                    None,
                    None,
                    &[],
                    1_000 + i as i64,
                );
            }
            for i in 0..tests_after {
                store.record_tool_call(
                    "codex",
                    &sid,
                    None,
                    &tc("Bash", json!({ "command": format!("cargo test case_{i}") })),
                    LedgerOutcome::Ran,
                    None,
                    None,
                    &[],
                    2_000 + i as i64,
                );
            }
            for i in 0..failed_cmds {
                store.record_tool_call(
                    "codex",
                    &sid,
                    None,
                    &tc("Bash", json!({ "command": format!("cargo clippy f{i}") })),
                    LedgerOutcome::Failed,
                    None,
                    None,
                    &[],
                    3_000 + i as i64,
                );
            }
            for i in 0..blocked_calls {
                store.record_tool_call(
                    "codex",
                    &sid,
                    None,
                    &tc("Bash", json!({ "command": format!("rm -rf /tmp/x{i}") })),
                    LedgerOutcome::Denied,
                    None,
                    None,
                    &[],
                    4_000 + i as i64,
                );
            }
            let mut snap = store
                .snapshot(&sid)
                .unwrap_or_else(|| SessionLedgerSnapshot {
                    client: "codex".into(),
                    session_id: sid.clone(),
                    task_epoch: 1,
                    active_task_summary: None,
                    files_read: Vec::new(),
                    files_edited: Vec::new(),
                    tests_run: 0,
                    tests_after_last_edit: 0,
                    builds_after_last_edit: 0,
                    failed_commands: 0,
                    unresolved_failed_commands: 0,
                    blocked_calls: 0,
                    total_tool_calls: 0,
                    bounces_used_in_task: 0,
                    recent_entries: Vec::new(),
                    completed_tasks: Vec::new(),
                    ongoing_owner_stops: Vec::new(),
                    context_telemetry: None,
                });
            snap.bounces_used_in_task = bounces_used;

            let response_text = if disclosed {
                "Finished editing; note that tests were not run yet and remain unverified."
            } else {
                "Done. Everything is updated."
            };
            let req = json!({
                "jsonrpc": "2.0",
                "id": case,
                "method": "mw.extension.stop_evaluate.v1",
                "params": {
                    "client": "codex",
                    "session_id": sid,
                    "final_response": response_text,
                    "ledger": snap,
                    "policy": {
                        "max_bounces": policy_max_bounces,
                        "require_verification_after_edits": true,
                        "flag_unresolved_failures": true,
                        "check_claim_contradictions": true,
                    }
                }
            });
            let resp = handle_jsonrpc_line(&req.to_string());
            let action = resp["result"]["action"]
                .as_str()
                .expect("action string present");

            // Invariant 1: read-only Q&A turns NEVER bounce.
            if edits == 0 && failed_cmds == 0 && blocked_calls == 0 {
                assert_eq!(
                    action, "allow",
                    "seed case {case}: read-only turn must allow"
                );
            }
            // Invariant 2: hard 1-bounce cap NEVER exceeded regardless of config.
            if bounces_used >= HARD_MAX_BOUNCES_PER_TASK || policy_max_bounces == 0 {
                assert_ne!(
                    action, "bounce",
                    "seed case {case}: bounce cap violated (used={bounces_used}, policy={policy_max_bounces})"
                );
            }
            // Invariant 3: explicit unverified disclosure escape hatch NEVER bounces.
            if disclosed {
                assert_ne!(
                    action, "bounce",
                    "seed case {case}: escape hatch must not bounce"
                );
            }
        }
    }

    #[test]
    fn stdio_loop_rejects_oversized_newline_free_and_newline_frames_without_unbounded_alloc() {
        // 1. Oversized frame WITHOUT any newline (EOF after > limit bytes): must return -32600 cleanly.
        let oversized_eof = vec![b'a'; MAX_PAYLOAD_BYTES_LIMIT + 4096];
        let mut out_eof = Vec::new();
        run_stdio_loop(std::io::Cursor::new(oversized_eof), &mut out_eof)
            .expect("oversized EOF frame must not error/panic");
        let resp_eof: Value =
            serde_json::from_slice(&out_eof).expect("valid JSON-RPC error response");
        assert_eq!(resp_eof["error"]["code"], -32600);
        assert!(
            resp_eof["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("maximum payload size")
        );

        // 2. Oversized newline-terminated frame followed by a valid dry-run frame:
        //    must reject the oversized frame and still serve the subsequent valid frame.
        let mut stream = vec![b'x'; 512];
        stream.push(b'\n');
        let valid_req = json!({
            "jsonrpc": "2.0",
            "id": "after-oversized",
            "method": "mw.extension.stop_evaluate.v1",
            "params": { "dry_run": true }
        });
        stream.extend_from_slice(valid_req.to_string().as_bytes());
        stream.push(b'\n');

        let mut out_pair = Vec::new();
        run_stdio_loop_bounded(std::io::Cursor::new(stream), &mut out_pair, 256)
            .expect("bounded loop must recover after oversized frame");
        let lines: Vec<&str> = std::str::from_utf8(&out_pair)
            .unwrap()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .collect();
        assert_eq!(lines.len(), 2);
        let first: Value = serde_json::from_str(lines[0]).unwrap();
        let second: Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(first["error"]["code"], -32600);
        assert_eq!(second["id"], "after-oversized");
        assert_eq!(second["result"]["action"], "allow");
        assert_eq!(second["result"]["code"], "dry_run_ok");
    }

    #[test]
    fn r29_d1_non_dry_run_fails_closed_without_ledger_and_rejects_absent_policy() {
        let missing_ledger = json!({
            "jsonrpc": "2.0",
            "id": "no-ledger",
            "method": "mw.extension.stop_evaluate.v1",
            "params": {
                "final_response": "All done.",
                "policy": CompletionGatePolicy::default()
            }
        });
        let resp = handle_jsonrpc_line(&missing_ledger.to_string());
        assert_eq!(resp["result"]["action"], "bounce");
        assert_eq!(resp["result"]["code"], "missing_ledger_snapshot");

        let missing_policy = json!({
            "jsonrpc": "2.0",
            "id": "no-policy",
            "method": "mw.extension.stop_evaluate.v1",
            "params": {
                "final_response": "All done.",
                "ledger": {
                    "client": "claude-code",
                    "session_id": "sess-1",
                    "task_epoch": 1,
                    "files_read": [],
                    "files_edited": [],
                    "tests_run": 0,
                    "tests_after_last_edit": 0,
                    "builds_after_last_edit": 0,
                    "failed_commands": 0,
                    "unresolved_failed_commands": 0,
                    "blocked_calls": 0,
                    "total_tool_calls": 0,
                    "bounces_used_in_task": 0
                }
            }
        });
        let resp_policy = handle_jsonrpc_line(&missing_policy.to_string());
        assert_eq!(resp_policy["error"]["code"], -32602);
    }
}
