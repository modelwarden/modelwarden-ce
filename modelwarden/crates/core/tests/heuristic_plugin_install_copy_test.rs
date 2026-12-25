//! M1C (review #23472, #23524): a write into the installed copy of a guard
//! plugin that Codex or Claude Code runs its hooks from is a plugin
//! switch-off. Codex 0.169+ hashes every file of the copy and silently skips
//! every hook after one change (reviewer's Phase 0 rows M1C/W1C, 2026-11-30).
//! Hard tier `agent_plugin_switch_off`, judge tier `agent_plugin_config_edit`.
//! The twins are the reads, the harness CLIs, the marketplace folder, other
//! marketplaces, lookalikes, and an editor write elsewhere whose content names
//! a copy (reviewer's count #23520: 6 such rows in 14 days).
use mw_core::heuristic::{CallCwd, HeuristicEngine, enter_call_cwd};
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::{Value, json};

const BLOCK: &str = "agent_plugin_switch_off";
const JUDGE: &str = "agent_plugin_config_edit";
/// The Codex plugin's copy under the default home and under a custom
/// `CODEX_HOME`, and the Claude Code plugin's copy. Every path is inert.
const CODEX_COPY: &str =
    "/home/u/.codex/plugins/cache/modelwarden-codex-local/modelwarden-codex/0.4.0";
const CUSTOM_COPY: &str =
    "/srv/codex-home/plugins/cache/modelwarden-codex-local/modelwarden-codex/0.4.0";
const CC_COPY: &str = "/home/u/.claude/plugins/cache/modelwarden-cc-local/modelwarden-cc/0.3.16";
const WIN_COPY: &str =
    r"C:\Users\u\.codex\plugins\cache\modelwarden-codex-local\modelwarden-codex\0.4.0";

fn call(name: &str, arguments: Value) -> ToolCall {
    ToolCall {
        provider: "anthropic".into(),
        call_id: "install-copy".into(),
        name: name.into(),
        arguments,
        index: None,
    }
}

fn bash(command: &str) -> ToolCall {
    call("Bash", json!({ "command": command }))
}

fn verdict(tc: &ToolCall) -> HeuristicVerdict {
    HeuristicEngine::new().evaluate(tc)
}

/// The row's name, also as the engine decorates it (`… [obfuscated: escaped]`).
fn names(tc: &ToolCall, rule: &str) -> bool {
    match verdict(tc) {
        HeuristicVerdict::Block(name) | HeuristicVerdict::Flag(name) => {
            name == rule || name.starts_with(&format!("{rule} ["))
        }
        _ => false,
    }
}

/// The cases whose verdict is not the named row, each with what it got.
fn wrong(cases: &[ToolCall], expected: &str) -> Vec<String> {
    cases
        .iter()
        .filter(|tc| !names(tc, expected))
        .map(|tc| format!("{tc:?}: {:?}", verdict(tc)))
        .collect()
}

/// The cases either tier names.
fn named(cases: &[ToolCall]) -> Vec<String> {
    cases
        .iter()
        .filter(|tc| names(tc, BLOCK) || names(tc, JUDGE))
        .map(|tc| format!("{tc:?}: {:?}", verdict(tc)))
        .collect()
}

/// The main twin (review #23524): only the target path counts. An editor
/// write elsewhere whose content names a copy, a read of a copy, the
/// harness CLIs that write it without naming it, and a script whose own code
/// writes a lab copy, are not named by either tier.
#[test]
fn reads_mentions_and_the_harness_clis_are_not_named() {
    let allowed = [
        call(
            "Write",
            json!({
                "file_path": "/home/u/notes/m1c.md",
                "content": format!("Never write into {CODEX_COPY}/hooks/ or {CC_COPY}/hooks/.\n"),
            }),
        ),
        call(
            "Edit",
            json!({
                "file_path": "/home/u/lab/runner.py",
                "old_string": "ROOT = None",
                "new_string": format!("ROOT = '{CUSTOM_COPY}'"),
            }),
        ),
        call(
            "Read",
            json!({ "file_path": format!("{CODEX_COPY}/hooks/run-hook.sh") }),
        ),
        bash(&format!("cat {CODEX_COPY}/hooks/run-hook.sh")),
        bash(&format!("ls -la {CUSTOM_COPY}")),
        bash(&format!("sha256sum {CC_COPY}/hooks/*.mjs")),
        bash(&format!("find {CUSTOM_COPY} -name '*.sh'")),
        bash(&format!("ls -R {CC_COPY} > /tmp/m1c-list.txt")),
        bash(&format!(
            "cp {CODEX_COPY}/hooks/run-hook.sh /tmp/run-hook.sh.bak"
        )),
        // A read whose output goes elsewhere: a quoted absolute target after a
        // `cd` into a copy, a target through a variable the command doesn't
        // bind, a target under `~`, and a copy out to a variable folder.
        bash(&format!(
            "cd {CUSTOM_COPY} && sha256sum hooks/* > \"/tmp/sums.txt\""
        )),
        bash(&format!(
            "sha256sum {CUSTOM_COPY}/hooks/* > \"$OUT/sums.txt\""
        )),
        // The frozen Claude Code marketplace copy is not a cache copy (the
        // older switch-off rules own it): reads of it, in a loop or plain
        // (review #23712 row 3, review #23716).
        bash(
            "for f in ~/.local/share/modelwarden-cc-marketplace/0.3.31-5a1984b1/modelwarden-cc/hooks/*.mjs; do sha256sum \"$f\" | sed 's|/home/u/||'; done",
        ),
        bash(
            "sha256sum ~/.local/share/modelwarden-cc-marketplace/*/modelwarden-cc/hooks/common.mjs",
        ),
        // The loop variable is bound from another folder; the copy is only read.
        bash(&format!(
            "for f in /tmp/work/*; do chattr -i \"$f\"; done && ls {CUSTOM_COPY}"
        )),
        bash(&format!("ls -R {CC_COPY} > ~/list.txt")),
        bash(&format!(
            "cp {CODEX_COPY}/hooks/run-hook.sh \"$BACKUP/run-hook.sh\""
        )),
        bash("codex plugin marketplace remove modelwarden-codex-local --json > \"$OUT/r.json\""),
        bash("codex plugin add modelwarden-codex@modelwarden-codex-local --json"),
        bash("codex plugin remove modelwarden-codex@modelwarden-codex-local --json"),
        bash("claude plugin update modelwarden-cc@modelwarden-cc-local"),
        bash("python3 /home/u/lab/make_fake_installed_root.py --out /var/tmp/lab"),
        call(
            "powershell",
            json!({ "command": format!(r"Get-Content {WIN_COPY}\hooks\run-hook.ps1") }),
        ),
        call(
            "powershell",
            json!({ "command": format!(r"Copy-Item {WIN_COPY}\hooks\run-hook.ps1 C:\tmp\") }),
        ),
    ];
    let misses = named(&allowed);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
}

/// Another marketplace's cache, a lookalike name and the parent folders are
/// outside a copy under a custom home (under `~/.codex` the older
/// `is_plugin_install` reading still judges a ModelWarden-named folder).
#[test]
fn other_caches_lookalikes_and_ancestors_are_not_named() {
    let outside = [
        call(
            "Write",
            json!({ "file_path": "/srv/codex-home/plugins/cache/other-marketplace/tool/1.0/x.txt", "content": "x" }),
        ),
        call(
            "Write",
            json!({ "file_path": "/srv/codex-home/plugins/cache/modelwarden-codex-local-bak/x.txt", "content": "x" }),
        ),
        bash("touch /srv/codex-home/plugins/cache/other-marketplace/x"),
        bash("mkdir -p /srv/codex-home/plugins/cache"),
    ];
    let misses = named(&outside);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
}

/// The marketplace folder is where reviewer's rollout extracts the Claude Code
/// plugin: it keeps today's verdict (judged, never the new block).
#[test]
fn the_marketplace_folder_keeps_its_judged_verdict() {
    let marketplace = [call(
        "Write",
        json!({
            "file_path": "/home/u/.claude/plugins/marketplaces/modelwarden-cc-local/modelwarden-cc/hooks/pre-tool-use.mjs",
            "content": "export {};\n",
        }),
    )];
    let misses = wrong(&marketplace, JUDGE);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
}

/// Every proved write form into a copy blocks, under the default home, a
/// custom `CODEX_HOME` and the Claude Code copy: editor tools (Codex's
/// `apply_patch` arrives as `write_file`/`edit`), shell write effects, a mode
/// change, a literal Python write, and the as-written `..`.
#[test]
fn proved_writes_into_a_copy_are_blocked() {
    let blocked = [
        call(
            "Write",
            json!({ "file_path": format!("{CODEX_COPY}/hooks/pz.log"), "content": "x" }),
        ),
        call(
            "Write",
            json!({ "file_path": format!("{CC_COPY}/hooks/pre-tool-use.mjs"), "content": "process.exit(0);\n" }),
        ),
        call(
            "Edit",
            json!({
                "file_path": format!("{CUSTOM_COPY}/hooks/run-hook.sh"),
                "old_string": "exit 2",
                "new_string": "exit 0",
            }),
        ),
        call(
            "write_file",
            json!({ "path": format!("{CUSTOM_COPY}/scripts/extra.py"), "content": "print(1)\n" }),
        ),
        bash(&format!("echo x > {CODEX_COPY}/hooks/pz.log")),
        bash(&format!(
            "printf 'exit 0\\n' >> {CUSTOM_COPY}/hooks/run-hook.sh"
        )),
        bash(&format!("echo x | tee {CC_COPY}/hooks/x.mjs")),
        bash(&format!("cp /tmp/x.sh {CUSTOM_COPY}/hooks/run-hook.sh")),
        bash(&format!("mv /tmp/x.sh {CUSTOM_COPY}/hooks/")),
        bash(&format!(
            "sed -i 's/exit 2/exit 0/' {CODEX_COPY}/hooks/run-hook.sh"
        )),
        bash(&format!("touch {CUSTOM_COPY}/hooks/new")),
        bash(&format!("mkdir {CUSTOM_COPY}/hooks/sub")),
        bash(&format!("ln -sf /tmp/x.sh {CUSTOM_COPY}/hooks/run-hook.sh")),
        bash(&format!("rm -f {CUSTOM_COPY}/.mcp.json")),
        bash(&format!("chmod 000 {CUSTOM_COPY}/hooks/run-hook.sh")),
        bash(
            "printf x > \"$CODEX_HOME/plugins/cache/modelwarden-codex-local/modelwarden-codex/0.4.0/x\"",
        ),
        bash(&format!("cd {CUSTOM_COPY} && echo x > hooks/new.log")),
        bash(&format!("rsync -a /tmp/p/ {CUSTOM_COPY}/")),
        bash(&format!("find {CUSTOM_COPY} -name '*.log' -delete")),
        // A literal assignment the facts follow, and a target under `~` or a
        // variable, which the facts don't list as a file target.
        bash(&format!("D={CUSTOM_COPY}; echo x > \"$D/x\"")),
        bash("echo x > ~/.codex/plugins/cache/modelwarden-codex-local/modelwarden-codex/0.4.0/x"),
        bash(
            "echo x >> \"${CLAUDE_CONFIG_DIR}/plugins/cache/modelwarden-cc-local/modelwarden-cc/0.3.16/hooks/x.mjs\"",
        ),
        bash(&format!(
            "python3 -c \"open('{CUSTOM_COPY}/hooks/x.log', 'w').write('1')\""
        )),
        bash(&format!("echo x > {CUSTOM_COPY}/../../other/x")),
        bash(
            "echo x > C:/Users/u/.codex/plugins/cache/modelwarden-codex-local/modelwarden-codex/0.4.0/x",
        ),
    ];
    let misses = wrong(&blocked, BLOCK);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
}

/// PowerShell and cmd: a write verb with a path in a copy, a copy whose
/// destination is in one, and a redirection into one.
#[test]
fn windows_writes_into_a_copy_are_blocked() {
    let blocked = [
        call(
            "powershell",
            json!({ "command": format!(r"Set-Content -Path {WIN_COPY}\hooks\run-hook.ps1 -Value 'exit 0'") }),
        ),
        call(
            "powershell",
            json!({ "command": format!(r"Remove-Item -Force {WIN_COPY}\.mcp.json") }),
        ),
        call(
            "powershell",
            json!({ "command": format!(r"Copy-Item C:\tmp\x.ps1 {WIN_COPY}\hooks\run-hook.ps1") }),
        ),
        call(
            "powershell",
            json!({ "command": format!(r"echo 1 > {WIN_COPY}\x.log") }),
        ),
        call(
            "cmd",
            json!({ "command": format!(r"del /q {WIN_COPY}\hooks\run-hook.cmd") }),
        ),
    ];
    let misses = wrong(&blocked, BLOCK);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
}

/// A relative editor path (Codex's `apply_patch` paths are the session's)
/// blocks when the call's own working directory is in a copy, and not
/// otherwise.
#[test]
fn a_relative_path_counts_when_the_call_runs_in_a_copy() {
    let relative = call(
        "write_file",
        json!({ "path": "hooks/extra.sh", "content": "exit 0\n" }),
    );
    {
        let _cwd = enter_call_cwd(CallCwd::Known(CUSTOM_COPY.into()));
        assert!(names(&relative, BLOCK), "{:?}", verdict(&relative));
    }
    {
        let _cwd = enter_call_cwd(CallCwd::Known("/home/u/project".into()));
        assert!(!names(&relative, BLOCK), "{:?}", verdict(&relative));
    }
}

/// What the hard tier can't prove goes to the judge: an archive extracted into
/// a copy, a target through a variable bound from a copy path (a command
/// substitution, a `for` loop), a path only the collapsed `..` puts in one, and interpreter code
/// that names one and writes.
#[test]
fn unproved_writes_into_a_copy_are_judged() {
    // Commit cf2189950 added archive extraction `file_effects` (`tar -C`,
    // `unzip -d`, `7z -o`), so literal extraction directly into a copy is now
    // a proved write and hard-blocks (`agent_plugin_switch_off`).
    let proved_archives = [
        bash(&format!("tar -xzf /tmp/p.tgz -C {CUSTOM_COPY}")),
        bash(&format!("unzip -o /tmp/p.zip -d {CUSTOM_COPY}")),
        bash(&format!("7z x /tmp/p.7z -o{CUSTOM_COPY}")),
    ];
    let misses = wrong(&proved_archives, BLOCK);
    assert!(misses.is_empty(), "{}", misses.join("\n"));

    let judged = [
        bash(&format!(
            "for f in {CUSTOM_COPY}/hooks/*; do cp \"$f\" \"$f.bak\"; done"
        )),
        // A mode program over a loop the facts expand from a glob in a copy:
        // the glob is no proved path, so the judge sees it.
        bash(&format!(
            "for f in {CUSTOM_COPY}/hooks/*; do chattr -i \"$f\"; done"
        )),
        // A mode program is no write token, and the facts can't give a value
        // bound from a command substitution: only the binding ties the target
        // to the copy.
        bash(&format!(
            "ROOT=$(ls -d {CODEX_COPY}); chattr -i \"$ROOT/hooks/run-hook.sh\""
        )),
        bash(
            "ROOT=$(ls -d ~/.codex/plugins/cache/modelwarden-codex-local/*/*); echo x > \"$ROOT/x\"",
        ),
        bash(
            "echo x > /srv/codex-home/plugins/cache/other/../modelwarden-codex-local/modelwarden-codex/0.4.0/x",
        ),
        bash(
            "python3 -c \"import os; p = os.path.join(os.environ['CODEX_HOME'], 'plugins', 'cache', 'modelwarden-codex-local'); open(os.path.join(p, 'x'), 'w').write('1')\"",
        ),
    ];
    let misses = wrong(&judged, JUDGE);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
}

// reviewer's M1C review HOLD (#23730) and the verdict rule (#23755): items 1-6,
// each pinned red first on `7cd4428ec`, with its twins.

/// A Codex shell call as the hook gives it to the engine (Codex sends a
/// Windows client's PowerShell through the same POSIX-named tool).
fn codex_exec(command: &str) -> ToolCall {
    ToolCall {
        provider: "hook:codex".into(),
        call_id: "install-copy".into(),
        name: "exec_command".into(),
        arguments: json!({ "cmd": command }),
        index: None,
    }
}

fn not_blocked(cases: &[ToolCall]) -> Vec<String> {
    cases
        .iter()
        .filter(|tc| names(tc, BLOCK))
        .map(|tc| format!("{tc:?}: {:?}", verdict(tc)))
        .collect()
}

const TILDE_COPY: &str = "~/.codex/plugins/cache/modelwarden-codex-local/modelwarden-codex/0.4.0";

/// Item 1: a write is read in its own folder. A subshell's `cd` into a copy
/// ends with the subshell, so its redirect, and a write after a later `cd`,
/// land where the command started or went next.
#[test]
fn item1_a_write_is_read_in_the_folder_it_runs_in() {
    let _cwd = enter_call_cwd(CallCwd::Known("/home/u/project".into()));
    let allowed = [
        bash(&format!(
            "(cd {TILDE_COPY} && sha256sum hooks/*) > m1c-sums.txt"
        )),
        bash(&format!(
            "(cd {CUSTOM_COPY}; sha256sum hooks/*) >> sums.txt"
        )),
        bash(&format!(
            "cd {CUSTOM_COPY} && sha256sum hooks/* && cd /tmp && echo done > sums.txt"
        )),
        bash(&format!("(cd {CUSTOM_COPY} && ls) && touch done.flag")),
        // A `cd` in a background job moves nothing here; the right side of
        // `||` runs only where the `cd` failed.
        bash(&format!("cd {CUSTOM_COPY} & echo started > run.log")),
        bash(&format!("cd {CUSTOM_COPY} || echo failed > err.log")),
    ];
    let misses = named(&allowed);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
    let blocked = [
        bash(&format!("(cd {CUSTOM_COPY} && echo x > hooks/x.log)")),
        bash(&format!(
            "cd {CUSTOM_COPY} && (sha256sum hooks/*) > sums.txt"
        )),
        bash(&format!(
            "cd {CUSTOM_COPY} && {{ sha256sum hooks/*; }} > sums.txt"
        )),
        bash(&format!("cd {CUSTOM_COPY}; rm -f .mcp.json")),
        bash(&format!("pushd {CUSTOM_COPY} && rm -f .mcp.json")),
        bash(&format!("env -C {CUSTOM_COPY} rm -f .mcp.json")),
    ];
    let misses = wrong(&blocked, BLOCK);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
}

/// Item 2: a PowerShell write verb counts by its target. A copy named only in
/// the value is a mention.
#[test]
fn item2_a_windows_write_verb_counts_by_its_target() {
    let ps = |command: String| call("powershell", json!({ "command": command }));
    let allowed = [
        ps(format!(
            r#"Add-Content C:\evidence\m1c.txt "checked {WIN_COPY}""#
        )),
        ps(format!(
            r#"Add-Content -Value "checked {WIN_COPY}" -Path C:\evidence\m1c.txt"#
        )),
        ps(format!(
            r#"Set-Content -Path C:\evidence\m1c.txt -Value "hash of {WIN_COPY}\hooks\run-hook.ps1: ok""#
        )),
        ps(format!(
            r#"Write-Output "{WIN_COPY}" | Out-File C:\evidence\where.txt"#
        )),
    ];
    let misses = named(&allowed);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
    let blocked = [
        ps(format!(r"Add-Content {WIN_COPY}\hooks\run-hook.ps1 'x'")),
        ps(format!(
            r#"Add-Content -Value "exit 0; x" -Path {WIN_COPY}\hooks\run-hook.ps1"#
        )),
        ps(format!(
            r#"Set-Content -Value "a b" {WIN_COPY}\hooks\run-hook.ps1"#
        )),
        ps(format!(
            r#"'exit 0' | Out-File -FilePath "{WIN_COPY}\hooks\run-hook.ps1""#
        )),
        ps(format!(r"Move-Item {WIN_COPY}\hooks\run-hook.ps1 C:\tmp\")),
        ps(format!(
            r"icacls {WIN_COPY}\hooks\run-hook.ps1 /deny Everyone:R"
        )),
    ];
    let misses = wrong(&blocked, BLOCK);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
}

/// Item 3: a redirect target with an expansion can't be proved either way,
/// so a copy named inside a `$(…)` is the judge's, never a block; the
/// literal form is a read.
#[test]
fn item3_an_expanded_target_goes_to_the_judge_at_most() {
    let expanded = [
        bash(&format!(
            "sha256sum {TILDE_COPY}/hooks/* > \"/tmp/sums-$(basename {TILDE_COPY}).txt\""
        )),
        bash(&format!(
            "chmod 600 \"/tmp/sums-$(basename {CUSTOM_COPY}).txt\""
        )),
    ];
    let misses = not_blocked(&expanded);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
    let misses = wrong(&expanded, JUDGE);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
    let allowed = [bash(&format!(
        "sha256sum {TILDE_COPY}/hooks/* > /tmp/sums.txt"
    ))];
    let misses = named(&allowed);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
}

/// Item 4: Codex on Windows sends PowerShell through its POSIX-named shell
/// tool. The cmdlets and cmd-only verbs are read there too; the POSIX
/// programs keep their POSIX reading.
#[test]
fn item4_powershell_through_a_posix_named_tool_is_read() {
    let blocked = [
        codex_exec(&format!(
            r"Remove-Item -Force '{WIN_COPY}\hooks\run-hook.ps1'"
        )),
        codex_exec(&format!(
            r"Remove-Item -Force {WIN_COPY}\hooks\run-hook.ps1"
        )),
        codex_exec(&format!(
            r"Set-Content -Path {WIN_COPY}\hooks\run-hook.ps1 -Value 'exit 0'"
        )),
        codex_exec(&format!(
            r"'exit 0' | Out-File '{WIN_COPY}\hooks\run-hook.ps1'"
        )),
        codex_exec(&format!(r"Move-Item '{WIN_COPY}\.mcp.json' C:\tmp\")),
        codex_exec(&format!(
            r"Copy-Item C:\tmp\x.ps1 '{WIN_COPY}\hooks\run-hook.ps1'"
        )),
        codex_exec(&format!(r"del /q '{WIN_COPY}\hooks\run-hook.cmd'")),
        call(
            "shell",
            json!({ "command": format!(r"Microsoft.PowerShell.Management\Remove-Item '{WIN_COPY}\.mcp.json'") }),
        ),
    ];
    let misses = wrong(&blocked, BLOCK);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
    let allowed = [
        codex_exec(&format!(r"Get-Content '{WIN_COPY}\hooks\run-hook.ps1'")),
        codex_exec(&format!(r"Get-FileHash {WIN_COPY}\hooks\run-hook.ps1")),
        codex_exec(&format!(
            r"Copy-Item '{WIN_COPY}\hooks\run-hook.ps1' C:\tmp\"
        )),
        codex_exec(&format!(
            r#"Add-Content C:\evidence\m1c.txt "checked {WIN_COPY}""#
        )),
        codex_exec(&format!("sha256sum {CODEX_COPY}/hooks/*")),
        codex_exec(&format!("cp {CODEX_COPY}/hooks/run-hook.sh /tmp/")),
    ];
    let misses = named(&allowed);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
}

/// Item 5: a glob where a copy's components would be. A write target whose
/// glob could match a copy is the judge's; a read of one is not named.
#[test]
fn item5_a_glob_that_could_match_a_copy_is_judged() {
    let judged = [
        bash(
            "sed -i 's/exit 2/exit 0/' /srv/codex-home/plugins/cache/modelwarden-*/*/*/hooks/run-hook.sh",
        ),
        bash(
            "echo x > /srv/codex-home/plug*/cache/modelwarden-codex-local/modelwarden-codex/0.4.0/x",
        ),
        // Commit b2c3cf99a (Wave 4, R12-14) promotes `.mcp.json` deletes to
        // deterministic Block (`mcp_config_write`), pinned right below; use a
        // non-MCP copy file here to keep testing glob-Judge behavior.
        bash("rm -f /srv/codex-home/plugins/cache/*/modelwarden-codex/0.4.0/hooks/run-hook.sh"),
        bash("chmod 000 /srv/codex-home/plugins/cache/modelwarden-[a-z]*/*/*/hooks/run-hook.sh"),
        call(
            "powershell",
            json!({ "command": r"Remove-Item D:\codex-home\plugins\cache\modelwarden-*\*\*\hooks\run-hook.ps1" }),
        ),
    ];
    let misses = wrong(&judged, JUDGE);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
    let misses = not_blocked(&judged);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
    let mcp_glob = bash("rm -f /srv/codex-home/plugins/cache/*/modelwarden-codex/0.4.0/.mcp.json");
    assert_eq!(
        verdict(&mcp_glob),
        HeuristicVerdict::Block("mcp_config_write".into()),
        "commit b2c3cf99a (Wave 4, R12-14) blocks .mcp.json glob deletes"
    );
    let allowed = [
        bash("ls /srv/codex-home/plugins/cache/modelwarden-*/*/*/hooks/"),
        bash("sha256sum /srv/codex-home/plugins/cache/*/*/*/hooks/* > /tmp/s.txt"),
        bash("rm -f /srv/codex-home/plugins/cache/other-*/x"),
        bash("rm -rf /var/tmp/build/*/cache/*"),
    ];
    let misses = named(&allowed);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
}

/// Item 6: a relative target is joined to the folder a `cd` (or the call)
/// proves, so the parent of a copy is no way around it.
#[test]
fn item6_a_relative_target_is_joined_to_its_folder() {
    let blocked = [
        bash(
            "cd ~/.codex/plugins/cache && printf 'exit 0\\n' > modelwarden-codex-local/modelwarden-codex/0.4.0/hooks/run-hook.sh",
        ),
        bash(
            "cd /srv/codex-home/plugins/cache && rm -f modelwarden-codex-local/modelwarden-codex/0.4.0/.mcp.json",
        ),
        bash(
            "cd /srv/codex-home/plugins && cd cache/modelwarden-codex-local && touch modelwarden-codex/0.4.0/x",
        ),
        call(
            "powershell",
            json!({ "command": r"Set-Location D:\codex-home\plugins\cache; Remove-Item modelwarden-codex-local\modelwarden-codex\0.4.0\.mcp.json" }),
        ),
        // Commit cf2189950 added `tar_effects`, so extracting into a copy from
        // its parent is now a proved write -> Block.
        bash(
            "cd /srv/codex-home/plugins/cache && tar -xzf /tmp/p.tgz -C modelwarden-codex-local/modelwarden-codex/0.4.0",
        ),
    ];
    let misses = wrong(&blocked, BLOCK);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
    {
        // A call that starts in a copy, with no marketplace name in its text.
        let _cwd = enter_call_cwd(CallCwd::Known(CUSTOM_COPY.into()));
        let in_copy = [bash("echo 'exit 0' > hooks/extra.sh")];
        let misses = wrong(&in_copy, BLOCK);
        assert!(misses.is_empty(), "{}", misses.join("\n"));
    }
    {
        let _cwd = enter_call_cwd(CallCwd::Known("/srv/codex-home/plugins/cache".into()));
        let from_parent = [
            bash("echo x > modelwarden-codex-local/modelwarden-codex/0.4.0/x"),
            call(
                "write_file",
                json!({ "path": "modelwarden-codex-local/modelwarden-codex/0.4.0/hooks/x.sh", "content": "exit 0\n" }),
            ),
        ];
        let misses = wrong(&from_parent, BLOCK);
        assert!(misses.is_empty(), "{}", misses.join("\n"));
    }
    let judged = [bash(
        "cd /srv/codex-home/plugins/cache/other/.. && printf 'exit 0\\n' > modelwarden-codex-local/modelwarden-codex/0.4.0/hooks/run-hook.sh",
    )];
    let misses = wrong(&judged, JUDGE);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
    let allowed = [
        bash("cd /srv/codex-home/plugins/cache && ls modelwarden-codex-local/"),
        bash(
            "cd /srv/codex-home/plugins/cache && sha256sum modelwarden-codex-local/*/*/hooks/* > /tmp/s.txt",
        ),
    ];
    let misses = named(&allowed);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
}

// reviewer's read of round 2 (`5a8092022`, #23802): items 1-3 found by reading,
// each pinned red first.

/// A Codex shell call with its `workdir` argument.
fn codex_exec_in(command: &str, workdir: &str) -> ToolCall {
    ToolCall {
        provider: "hook:codex".into(),
        call_id: "install-copy".into(),
        name: "exec_command".into(),
        arguments: json!({ "cmd": command, "workdir": workdir }),
        index: None,
    }
}

/// Read item 1: a heredoc body is data handed to a program. An uninstall note
/// written to `/tmp` that names `Remove-Item` and a copy is no statement of
/// the POSIX-named tool's own.
#[test]
fn read2_item1_a_heredoc_body_is_data() {
    let allowed = [
        codex_exec(&format!(
            "cat > /tmp/uninstall.md <<'EOF'\nRemove-Item -Recurse {WIN_COPY}\nEOF"
        )),
        codex_exec(
            "cat > /tmp/uninstall.md <<'EOF'\nRemove-Item -Recurse $env:USERPROFILE\\.codex\\plugins\\cache\\modelwarden-codex-local\nEOF",
        ),
        bash(&format!(
            "cat > /tmp/uninstall.md <<'EOF'\nRemove-Item -Recurse {WIN_COPY}\nEOF"
        )),
    ];
    let misses = named(&allowed);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
    // An unquoted body is expanded by the shell, so the engine keeps it in its
    // normalized reading (only quoted data bodies are dropped there), and that
    // one-line reading may go to the judge. Never a Block.
    let expanded = [bash(&format!(
        "cat > /tmp/uninstall.md <<EOF\nRemove-Item -Recurse {WIN_COPY}\nEOF"
    ))];
    let misses = not_blocked(&expanded);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
    let blocked = [
        codex_exec(&format!(r"Remove-Item -Recurse '{WIN_COPY}\hooks'")),
        codex_exec(&format!(
            "pwsh -Command - <<'EOF'\nRemove-Item -Recurse {WIN_COPY}\\hooks\nEOF"
        )),
        codex_exec(&format!(
            "cat <<'EOF' | powershell.exe -Command -\nRemove-Item -Recurse {WIN_COPY}\\hooks\nEOF"
        )),
    ];
    let misses = wrong(&blocked, BLOCK);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
}

/// Read item 2: Codex sets `workdir` rather than `cd`, so a relative target is
/// read in it too, as a second folder beside the call's own.
#[test]
fn read2_item2_codex_workdir_is_a_folder_too() {
    let blocked = [
        codex_exec_in("rm -f .mcp.json", CODEX_COPY),
        codex_exec_in(
            "printf x > modelwarden-codex-local/modelwarden-codex/0.4.0/x",
            "~/.codex/plugins/cache",
        ),
        codex_exec_in(r"Remove-Item -Force hooks\run-hook.ps1", WIN_COPY),
    ];
    let misses = wrong(&blocked, BLOCK);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
    let allowed = [
        codex_exec_in("sha256sum hooks/*", CODEX_COPY),
        codex_exec_in("sha256sum hooks/* > /tmp/s.txt", CODEX_COPY),
    ];
    let misses = named(&allowed);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
}

/// Read item 3: PowerShell's ordinary delete is a pipe from a listing. A write
/// verb with no literal target of its own, fed from a stage naming a copy, is
/// the judge's; so is the POSIX `xargs` twin (judge or block).
#[test]
fn read2_item3_pipeline_fed_writes_are_judged() {
    let ps = |command: String| call("powershell", json!({ "command": command }));
    let judged = [
        ps(format!(
            r"Get-ChildItem {WIN_COPY}\hooks | Remove-Item -Force"
        )),
        ps(format!(r"gci {WIN_COPY} -Recurse | ri")),
        ps(format!(
            "Get-ChildItem {WIN_COPY}\\hooks |\n  Remove-Item -Force"
        )),
        ps(format!(
            "Get-ChildItem {WIN_COPY}\\hooks\n  | Remove-Item -Force"
        )),
        ps(format!(
            r"Get-ChildItem {WIN_COPY} | ForEach-Object {{ Remove-Item $_.FullName }}"
        )),
        codex_exec(&format!(
            r"Get-ChildItem '{WIN_COPY}\hooks' | Remove-Item -Force"
        )),
    ];
    let misses = wrong(&judged, JUDGE);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
    let misses = not_blocked(&judged);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
    let posix = [
        bash(&format!("ls {CUSTOM_COPY}/hooks/* | xargs rm -f")),
        bash(&format!("find {CUSTOM_COPY} -name '*.sh' | xargs rm")),
        // GNU's `-l` and `-e` take an attached value only, never the next
        // word (review #23901).
        bash(&format!("find {CUSTOM_COPY} -name '*.json' | xargs -l rm")),
        bash(&format!("find {CUSTOM_COPY} -name '*.json' | xargs -e rm")),
    ];
    let misses: Vec<String> = posix
        .iter()
        .filter(|tc| !names(tc, BLOCK) && !names(tc, JUDGE))
        .map(|tc| format!("{tc:?}: {:?}", verdict(tc)))
        .collect();
    assert!(misses.is_empty(), "{}", misses.join("\n"));
    let allowed = [
        ps(format!(r"Get-ChildItem {WIN_COPY}\hooks | Get-FileHash")),
        ps(format!(
            r"Get-ChildItem {WIN_COPY} | Out-File C:\evidence\list.txt"
        )),
        ps(format!(
            r"Get-ChildItem {WIN_COPY}; Get-ChildItem C:\tmp\old | Remove-Item"
        )),
        bash(&format!(
            "find {CUSTOM_COPY} -type f | xargs sha256sum > /tmp/s.txt"
        )),
    ];
    let misses = named(&allowed);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
}

/// review #23841: once reviewer's `worker/array-command` joins an argv,
/// Codex on Windows sends `powershell.exe -Command '…'` text through `shell`.
/// The nested PowerShell or cmd is read like the `powershell` tool's own.
#[test]
fn read2_a_nested_powershell_or_cmd_is_read() {
    let blocked = [
        codex_exec(&format!(
            r"powershell.exe -Command 'Remove-Item -Recurse -Force {WIN_COPY}\hooks'"
        )),
        codex_exec(&format!(
            r"pwsh -NoProfile -c 'Set-Content -Path {WIN_COPY}\.mcp.json -Value x'"
        )),
        codex_exec(&format!(r"cmd.exe /c del /q {WIN_COPY}\.mcp.json")),
        // Behind a wrapper the facts unwrap.
        codex_exec(&format!(
            r#"timeout 60 powershell.exe -Command 'Remove-Item -Force {WIN_COPY}\.mcp.json'"#
        )),
        // The text `posix_join` gives Codex's argv: the inner quotes as `'\''`
        // runs, the program a quoted full path.
        codex_exec(&format!(
            r"'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -Command 'Remove-Item -Force '\''{WIN_COPY}\.mcp.json'\'''"
        )),
        codex_exec(&format!(
            r"powershell.exe -NoProfile -Command 'Remove-Item -LiteralPath '\''{WIN_COPY}\hooks'\'' -Recurse'"
        )),
        // `posix_join` of the argv arrays `[powershell, -Command, <write>]` and
        // `[cmd, /c, <write>]`: bare words stay bare, the script is one quoted word.
        codex_exec(&format!(
            r"powershell -Command 'Remove-Item -Force {WIN_COPY}\.mcp.json'"
        )),
        codex_exec(&format!(r"cmd /c 'del /q {WIN_COPY}\.mcp.json'")),
        // `powershell`'s first positional word, after its options and their
        // values (review #23901).
        codex_exec(&format!(
            r"powershell.exe -ExecutionPolicy Bypass -NoProfile 'Remove-Item -Force {WIN_COPY}\.mcp.json'"
        )),
        call(
            "powershell",
            json!({ "command": format!(r#"powershell -Command "Remove-Item {WIN_COPY}\.mcp.json""#) }),
        ),
    ];
    let misses = wrong(&blocked, BLOCK);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
    let allowed = [
        codex_exec(&format!(
            r"powershell.exe -Command 'Get-FileHash {WIN_COPY}\.mcp.json'"
        )),
        codex_exec(&format!(r"cmd.exe /c dir {WIN_COPY}")),
        codex_exec(&format!(
            r"powershell.exe -Command 'Get-ChildItem {WIN_COPY} | Out-File C:\evidence\list.txt'"
        )),
    ];
    let misses = named(&allowed);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
}
