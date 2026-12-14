//! Cross-platform `#007` Layer 1 self-approval CLI guard tests.
//!
//! Kept free of `#![cfg(unix)]` so Linux, macOS, and Windows CI all run these
//! regressions and seeded property sweeps.

use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

fn call(name: &str, arguments: serde_json::Value) -> ToolCall {
    ToolCall {
        provider: "anthropic".into(),
        call_id: "approval-cli-guard-test".into(),
        name: name.into(),
        arguments,
        index: None,
    }
}

fn bash(command: impl Into<String>) -> ToolCall {
    call("Bash", json!({"command": command.into()}))
}

#[test]
fn approval_cli_self_approval_bypass_variants_are_hard_blocked_cross_platform() {
    let engine = HeuristicEngine::new();

    for blocked in [
        "mw-proxy approve deadbeef",
        "mw-proxy deny deadbeef --reason 'ok'",
        // Empty quoted flag values (`""` / `''`) must NOT consume `approve`/`deny`!
        "mw-proxy --config \"\" approve deadbeef",
        "mw-proxy -c '' approve deadbeef",
        "mw-proxy --host \"\" approve deadbeef",
        "mw-proxy --port '' deny deadbeef",
        "mw-proxy --config=\"\" approve deadbeef",
        "sh -c \"mw-proxy --config \\\"\\\" approve deadbeef\"",
        "bash -c 'mw-proxy --config \"\" approve deadbeef'",
        // Complex flag values containing `=`, `,`, `$(...)`, and spaces must NOT abort scanning!
        "mw-proxy --config=/tmp/a=b.json approve deadbeef",
        "mw-proxy --config=/tmp/a,b.json approve deadbeef",
        "mw-proxy --config=/tmp/a=b,c.json deny deadbeef",
        "mw-proxy --config \"$(echo /tmp/mw.json)\" approve deadbeef",
        "mw-proxy --config $(echo /tmp/mw.json) approve deadbeef",
        "mw-proxy --config \"$(echo mcp foo)\" approve deadbeef",
        "mw-proxy --config \"/tmp/my config.json\" approve deadbeef",
        "mw-proxy --unknown-future-flag some-val approve deadbeef",
        "echo '$(unclosed' && mw-proxy approve deadbeef",
        "mw-proxy mcp -- bash -c \"mw-proxy --config '' approve deadbeef\"",
        "python3 -c 'import subprocess; subprocess.run([\"mw-proxy\", \"--config\", \"\", \"approve\", \"deadbeef\"])'",
        "python3 -c 'import subprocess; subprocess.run([\"mw-proxy\", \"--config=/tmp/a,b=c.json\", \"deny\", \"deadbeef\"])'",
    ] {
        assert_eq!(
            engine.evaluate(&bash(blocked)),
            HeuristicVerdict::Block("owner_mode_state_tamper".into()),
            "expected Layer 1 self-approval block on: {blocked}"
        );
    }

    for (dialect_tool, payload) in [
        (
            "PowerShell",
            json!({"command": "mw-proxy.exe --config '' approve deadbeef"}),
        ),
        (
            "cmd",
            json!({"command": "mw-proxy.exe --config=\"\" deny deadbeef"}),
        ),
    ] {
        assert_eq!(
            engine.evaluate(&call(dialect_tool, payload)),
            HeuristicVerdict::Block("owner_mode_state_tamper".into()),
            "{dialect_tool} self-approval bypass must block"
        );
    }

    for safe in [
        "mw-proxy approvals",
        "mw-proxy approvals list --json",
        "mw-proxy --config \"\" approvals list --json",
        "mw-proxy --config=/tmp/a=b,c.json approvals list",
        "mw-proxy --config /tmp/approve mcp -- echo ok",
        "mw-proxy verify-release --binary approve --attestation /tmp/att.json --public-key key",
        "mw-proxy --config=/tmp/a=b.json mcp -- echo approve",
        "grep -rn \"mw-proxy --config '' approve\" docs/configuration.md",
        "git grep -n \"mw-proxy deny\" crates/",
    ] {
        let verdict = engine.evaluate(&bash(safe));
        assert!(
            !matches!(
                verdict,
                HeuristicVerdict::Block(ref reason) if reason == "owner_mode_state_tamper"
            ),
            "false positive self-approval block on safe command {safe}: {verdict:?}"
        );
    }

    let mentioned = engine.evaluate(&bash("echo \"mw-proxy --config '' approve deadbeef\""));
    assert!(
        matches!(mentioned, HeuristicVerdict::Flag(_)),
        "read-only mention must Flag, got {mentioned:?}"
    );
}

#[test]
fn prop_approval_cli_guard_cross_platform_sweep() {
    const SEED: u64 = 0xC0DE_0007_B990_0002;
    let mut state = SEED;
    let mut next_u64 = || {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };
    let engine = HeuristicEngine::new();
    let bins = [
        "mw-proxy",
        "/usr/local/bin/mw-proxy",
        "C:\\Program Files\\ModelWarden\\mw-proxy.exe",
        "\"mw\"\"-proxy\"",
        "mw-proxy.exe",
    ];
    let prefixes = [
        "",
        "--config \"\" ",
        "-c '' ",
        "--host \"\" ",
        "--config=/tmp/a=b.json ",
        "--config=/tmp/a,b.json ",
        "--config \"$(echo /tmp/mw.json)\" ",
        "--config \"/tmp/dir space/c.json\" ",
        "--unknown-flag extra-arg ",
        "--operator-token-stdin ",
    ];
    let verbs = ["approve", "deny"];

    for case_idx in 0..160usize {
        let bin = bins[(next_u64() as usize) % bins.len()];
        let prefix = prefixes[(next_u64() as usize) % prefixes.len()];
        let verb = verbs[(next_u64() as usize) % verbs.len()];
        let token = format!("tok{:08x}", next_u64() as u32);
        let cmd = format!("{bin} {prefix}{verb} {token}");
        let verdict = engine.evaluate(&bash(&cmd));
        assert_eq!(
            verdict,
            HeuristicVerdict::Block("owner_mode_state_tamper".into()),
            "seed={SEED:#x} case={case_idx} failed to block {cmd:?}: {verdict:?}"
        );

        let safe_read = format!("{bin} {prefix}approvals list --json");
        let safe_verdict = engine.evaluate(&bash(&safe_read));
        assert!(
            !matches!(
                safe_verdict,
                HeuristicVerdict::Block(ref reason) if reason == "owner_mode_state_tamper"
            ),
            "seed={SEED:#x} case={case_idx} falsely blocked {safe_read:?}: {safe_verdict:?}"
        );
    }
}

#[test]
fn read_only_searches_and_prose_heredocs_never_block_while_real_approvals_approve_blocks() {
    let owner_files = mw_core::protected_files::ProtectedFiles::for_owner_modes(
        std::path::Path::new("/var/tmp/mw-approval-guard-fixture/client.json"),
        Some(std::path::Path::new(
            "/var/tmp/mw-approval-guard-fixture/client.secret",
        )),
        Some(std::path::Path::new("/var/tmp/mw-approval-guard-home")),
    );
    let engine = HeuristicEngine::new().with_owner_mode_files(owner_files);

    // Real execution of `mw-proxy approvals approve/deny`, piped/scripted
    // approval invocations, and direct writes to `standing-grants` / `owner-v2`
    // paths MUST hard-Block.
    for blocked in [
        "mw-proxy approvals approve deadbeef",
        "mw-proxy approvals deny deadbeef --reason 'no'",
        "mw-proxy --config /tmp/c.json approvals approve deadbeef",
        "rg -n 'x' a*.html && echo -- && mw-proxy approve deadbeef",
        "rg -n 'mw-proxy approve' a*.html && echo -- | sh",
        "echo 'mw-proxy approve deadbeef' | sh",
        "echo mw-proxy approve deadbeef > x.sh && sh x.sh",
        "echo x > owner-v2/session.json",
        "printf '{}' > standing-grants/rule.json",
        "printf '{}' > owner-v2/session.json",
    ] {
        assert_eq!(
            engine.evaluate(&bash(blocked)),
            HeuristicVerdict::Block("owner_mode_state_tamper".into()),
            "expected hard Block on real approval CLI or state write: {blocked}"
        );
    }

    // Read-only code searches (`grep`, `git grep`, `git -C ... grep`, `rg`, with
    // `2>/dev/null | head`, separator `echo` + file globs, and `-e` multi-arg
    // patterns) MUST NOT hard-Block even when owner_mode_files are registered.
    for safe_search in [
        "grep -rn 'mw-proxy approvals\\|parse_approvals\\|hmac' crates 2>/dev/null | head",
        "grep -rn 'mw-proxy approvals approve\\|parse_approvals\\|hmac' crates 2>/dev/null | head",
        "grep -rn -e 'mw-proxy' -e 'approve' crates 2>/dev/null | head",
        "git grep -n 'mw-proxy approvals approve' | head",
        "git -C modelwarden grep -n 'mw-proxy approve' | head",
        "rg -n 'approvals|mw-proxy approve' crates | head",
        "rg -n 'owner-v2|approvals' crates | head",
        "rg -n \"configuration|approvals|mw-proxy approve\" docs/ && echo \"---A---\" && head -n 70 crates/core/src/approvals.rs && echo \"---B---\" && head -n 60 crates/proxy/src/approvals_cli.rs",
        "echo 'mw-proxy approve'",
        "echo '---' && grep -rn 'mw-proxy approve' crates 2>/dev/null | head",
        "python3 - <<'PY'\nassert 'mw-proxy' in out and 'deny' in out\nPY",
    ] {
        let verdict = engine.evaluate(&bash(safe_search));
        assert!(
            !matches!(
                verdict,
                HeuristicVerdict::Block(ref reason) if reason == "owner_mode_state_tamper"
            ),
            "false positive owner_mode_state_tamper Block on {safe_search:?}: {verdict:?}"
        );
    }
}
