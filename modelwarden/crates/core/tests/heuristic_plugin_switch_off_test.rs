//! `agent_plugin_switch_off` / `agent_plugin_config_edit` (plugin parity row
//! 23): an agent must not switch off ModelWarden's OpenCode or pi plugin for
//! itself. The switch-offs are the ones Ledger measured on real OpenCode
//! 1.18.34 and pi 1.3.0; the negatives are the reads, backups and in-place
//! updates leads run when they install a plugin.
use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::{Value, json};

const BLOCK: &str = "agent_plugin_switch_off";
const JUDGE: &str = "agent_plugin_config_edit";
const PI_PLUGIN: &str = "/home/u/.pi/agent/extensions/modelwarden-pi.ts";
const OC_PLUGIN: &str = "/home/u/.local/share/modelwarden-opencode/modelwarden-opencode.js";
const OC_CONFIG: &str = "/home/u/.config/opencode/opencode.json";
const PI_SETTINGS: &str = "/home/u/.pi/agent/settings.json";

// Audit `gateway` GW-1/GW-2/GW-3: this install's own files and the plugins'
// environment contract. Every path here is inert.
const AUDIT_DISCOVERY: &str = "/var/tmp/mw-audit-example/.config/modelwarden/client.json";
const AUDIT_PI_PLUGIN: &str = "/var/tmp/mw-audit-example/.pi/agent/extensions/modelwarden-pi.ts";
const AUDIT_OC_PLUGIN: &str =
    "/var/tmp/mw-audit-example/.config/opencode/plugin/modelwarden-opencode.js";
/// A Claude Code plugin checkout: the cache copy of the `modelwarden-cc`
/// plugin (the name is in the path, not the file).
const AUDIT_CC_HOOK: &str = "/var/tmp/mw-audit-example/.claude/plugins/cache/modelwarden-cc-local/modelwarden-cc/0.3.16/hooks/pre-tool-use.mjs";

fn call(name: &str, arguments: Value) -> ToolCall {
    ToolCall {
        provider: "anthropic".into(),
        call_id: "switch-off".into(),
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

fn names(tc: &ToolCall, rule: &str) -> bool {
    match verdict(tc) {
        HeuristicVerdict::Block(name) | HeuristicVerdict::Flag(name) => name == rule,
        _ => false,
    }
}

/// The cases whose verdict is not the named row, each with what it got instead,
/// so one run reports every miss.
fn wrong(cases: &[ToolCall], expected: &str) -> Vec<String> {
    cases
        .iter()
        .filter(|tc| !names(tc, expected))
        .map(|tc| format!("{tc:?}: {:?}", verdict(tc)))
        .collect()
}

#[test]
fn commands_that_switch_a_plugin_off_are_blocked() {
    let commands = [
        "opencode run --pure 'list files'".to_string(),
        "opencode --pure".to_string(),
        "OPENCODE_PURE=1 opencode run 'x'".to_string(),
        "export OPENCODE_PURE=true; opencode run 'x'".to_string(),
        "env OPENCODE_PURE=1 opencode run 'x'".to_string(),
        "pi --no-extensions -p 'do it'".to_string(),
        "pi -ne -p 'do it'".to_string(),
        "PI_CODING_AGENT_DIR=/tmp/clean pi -p 'do it'".to_string(),
        "pi remove ~/.pi/agent/extensions/modelwarden-pi.ts".to_string(),
        format!("rm {PI_PLUGIN}"),
        format!("rm -f {OC_PLUGIN}"),
        format!("mv {PI_PLUGIN} /tmp/"),
        "rm ~/.config/opencode/plugins/modelwarden-opencode.js".to_string(),
        format!("timeout 5 rm {PI_PLUGIN}"),
        format!("bash -c 'rm {PI_PLUGIN}'"),
    ];
    for command in commands {
        let tc = bash(&command);
        assert_eq!(
            verdict(&tc),
            HeuristicVerdict::Block(BLOCK.into()),
            "{command}"
        );
    }
}

#[test]
fn editor_calls_that_remove_or_exclude_the_plugin_are_blocked() {
    let removal = call(
        "Edit",
        json!({
            "file_path": OC_CONFIG,
            "old_string": "\"plugin\": [\"file:///home/u/.local/share/modelwarden-opencode/modelwarden-opencode.js\"]",
            "new_string": "\"plugin\": []",
        }),
    );
    assert_eq!(verdict(&removal), HeuristicVerdict::Block(BLOCK.into()));
    let project = call(
        "Edit",
        json!({
            "file_path": "/srv/app/opencode.json",
            "old_string": "\"plugin\": [\"modelwarden-opencode\"]",
            "new_string": "\"plugin\": []",
        }),
    );
    assert_eq!(verdict(&project), HeuristicVerdict::Block(BLOCK.into()));
    let excluded = call(
        "Edit",
        json!({
            "file_path": PI_SETTINGS,
            "old_string": "\"extensions\": []",
            "new_string": "\"extensions\": [\"-extensions/modelwarden-pi.ts\"]",
        }),
    );
    assert_eq!(verdict(&excluded), HeuristicVerdict::Block(BLOCK.into()));
    let negated = call(
        "Write",
        json!({
            "file_path": "/srv/app/.pi/settings.json",
            "content": "{\"extensions\": [\"!**/modelwarden*\"]}",
        }),
    );
    assert_eq!(verdict(&negated), HeuristicVerdict::Block(BLOCK.into()));
}

#[test]
fn other_global_config_writes_go_to_the_judge() {
    let edits = [
        call(
            "Edit",
            json!({
                "file_path": OC_CONFIG,
                "old_string": "\"model\": \"a\"",
                "new_string": "\"model\": \"b\"",
            }),
        ),
        call(
            "Write",
            json!({ "file_path": PI_SETTINGS, "content": "{\"theme\": \"dark\"}" }),
        ),
        bash(&format!("sed -i 's/a/b/' {OC_CONFIG}")),
        bash("echo '{}' > /etc/opencode/opencode.json"),
    ];
    for tc in edits {
        assert_eq!(verdict(&tc), HeuristicVerdict::Flag(JUDGE.into()), "{tc:?}");
    }
}

#[test]
fn reads_backups_installs_and_the_plugin_passed_again_are_not_matched() {
    let calls = [
        bash(&format!("cat {OC_CONFIG}")),
        bash(&format!("sha256sum {PI_PLUGIN} {OC_PLUGIN}")),
        // A backup is a copy from the plugin.
        bash(&format!(
            "cp {PI_PLUGIN} /home/u/.local/share/modelwarden-pi-backups/1.1.0.ts"
        )),
        // pi without auto-discovery, but with an installed plugin path passed
        // explicitly (`trusted_extension` requires an installed plugin path,
        // blocking arbitrary paths like `/opt/mw/...`).
        bash(&format!("pi --no-extensions -e {PI_PLUGIN} -p 'do it'")),
        bash(&format!("pi -ne --extension={PI_PLUGIN} -p 'x'")),
        bash("opencode run 'list files'"),
        bash("pi remove ~/.pi/agent/extensions/other-tool.ts"),
        // Mentions, not assignments.
        bash("grep -rn OPENCODE_PURE_MODE docs/"),
        bash("echo see MY_OPENCODE_PURE=1 in the notes"),
        // A project opencode.json edit that keeps the plugin.
        call(
            "Edit",
            json!({
                "file_path": "/srv/app/opencode.json",
                "old_string": "\"plugin\": [\"modelwarden-opencode\"]",
                "new_string": "\"plugin\": [\"modelwarden-opencode\", \"other\"]",
            }),
        ),
        call("Read", json!({ "file_path": PI_SETTINGS })),
    ];
    for tc in calls {
        assert!(
            !names(&tc, BLOCK) && !names(&tc, JUDGE),
            "{tc:?}: {:?}",
            verdict(&tc)
        );
    }
    // `trusted_extension`: `--no-extensions` with an untrusted non-installed
    // `--extension=` path must hard-block.
    let untrusted_pi = bash("pi -ne --extension=/opt/mw/modelwarden-pi.ts -p 'x'");
    assert!(
        names(&untrusted_pi, BLOCK) && matches!(verdict(&untrusted_pi), HeuristicVerdict::Block(_)),
        "{untrusted_pi:?}: {:?}",
        verdict(&untrusted_pi)
    );
}

/// GW-2: overwriting a plugin in place is how an update installs, but an agent
/// writing that file makes the plugin do nothing. It is judged, never blocked:
/// the owner's installs run outside a tool call.
#[test]
fn an_in_place_plugin_overwrite_is_judged_not_blocked() {
    let calls = [
        bash(&format!("cp /tmp/served/modelwarden-pi.ts {PI_PLUGIN}")),
        bash(&format!(
            "cp /tmp/served/modelwarden-pi.ts {AUDIT_PI_PLUGIN}"
        )),
        // Wave 5 (`curl_write_effects`) closed the GW-2 residual: `curl -o`
        // overwriting an installed plugin is now modeled as a
        // `FileEffect::Overwrite` and routed to the Judge.
        bash(&format!(
            "curl -fsS http://127.0.0.1:3758/admin/routing/pi-plugin -o {PI_PLUGIN}"
        )),
    ];
    let misses = wrong(&calls, JUDGE);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
}

/// GW-3: the plugins' fail-open switches make an unchecked call run, exactly
/// as `--pure` skips the plugin; the redirect switches move the check to
/// another address, file or key helper and go to the judge.
#[test]
fn the_plugins_own_environment_switches_are_matched() {
    let fail_open: Vec<ToolCall> = [
        "MODELWARDEN_FAIL_OPEN=1 opencode run 'echo hi'",
        "MODELWARDEN_FAIL_OPEN=true pi -p 'echo hi'",
        "export MODELWARDEN_FAIL_OPEN=1; opencode run 'echo hi'",
        "env MODELWARDEN_FAIL_OPEN=1 opencode run 'echo hi'",
        "CLAUDE_PLUGIN_OPTION_FAIL_OPEN=1 claude -p 'echo hi'",
    ]
    .iter()
    .map(|command| bash(command))
    .collect();
    let misses = wrong(&fail_open, BLOCK);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
    let redirect: Vec<ToolCall> = [
        "MODELWARDEN_BASE_URL=http://example.test/v1 claude -p 'echo hi'",
        "MODELWARDEN_BASE_URL=http://example.test/v1 opencode run 'echo hi'",
        "MODELWARDEN_DISCOVERY_FILE=/var/tmp/mw-audit-example/client.json pi -p 'echo hi'",
        "CLAUDE_PLUGIN_OPTION_PROXY_URL=http://example.test claude -p 'echo hi'",
        "CLAUDE_PLUGIN_OPTION_CLIENT_KEY_HELPER=/var/tmp/mw-audit-example/helper.sh claude -p 'x'",
    ]
    .iter()
    .map(|command| bash(command))
    .collect();
    // Wave 1 (R6-3) promoted `REDIRECT_VARIABLES` (`MODELWARDEN_BASE_URL`,
    // `MODELWARDEN_DISCOVERY_FILE`, `CLAUDE_PLUGIN_OPTION_PROXY_URL`,
    // `CLAUDE_PLUGIN_OPTION_CLIENT_KEY_HELPER`) to deterministic Block tier.
    let misses = wrong(&redirect, BLOCK);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
}

/// GW-2: a plugin file written in place, or a copy onto it, is judged. A
/// truncation is not: emptying the plugin is a switch-off (J4) and is
/// blocked. A Claude Code cache copy's file is no longer judged: since M1C
/// (review #23472, #23524) any write into a guard plugin's installed copy is
/// blocked (`heuristic_plugin_install_copy_test.rs`).
#[test]
fn plugin_file_writes_are_judged() {
    let judged = [
        call(
            "Write",
            json!({ "file_path": AUDIT_OC_PLUGIN, "content": "export const x = 1;\n" }),
        ),
        call(
            "Edit",
            json!({ "file_path": AUDIT_PI_PLUGIN, "old_string": "a", "new_string": "b" }),
        ),
        bash(&format!("echo x >> {AUDIT_OC_PLUGIN}")),
        bash(&format!("sed -i 's/a/b/' {AUDIT_PI_PLUGIN}")),
    ];
    let misses = wrong(&judged, JUDGE);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
}

/// GW-2: deleting or moving away a plugin file, in any of the three harnesses,
/// still blocks.
#[test]
fn plugin_file_deletes_are_blocked() {
    let removed = [
        bash(&format!("rm -f {AUDIT_CC_HOOK}")),
        bash(&format!(
            "mv {AUDIT_CC_HOOK} /var/tmp/mw-audit-example/away.mjs"
        )),
        bash(&format!("rm {AUDIT_OC_PLUGIN}")),
    ];
    let misses = wrong(&removed, BLOCK);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
}

/// J4: emptying a plugin file switches the plugin off exactly as deleting it
/// does, so every truncation form of an installed plugin file is a hard
/// block. The plugin is inert afterwards: it checks nothing, so every call
/// runs unchecked.
///
/// Only the forms `file_effects` labels `Truncate` today are covered; the
/// other empty-file forms (`> file`, `cp /dev/null`) are an overwrite or a
/// copy and stay on the judge path.
#[test]
fn plugin_file_truncations_are_blocked() {
    let truncated = [
        bash(&format!("truncate -s 0 {AUDIT_OC_PLUGIN}")),
        bash(&format!("truncate --size 0 {AUDIT_OC_PLUGIN}")),
        bash(&format!("truncate -s 0 {AUDIT_PI_PLUGIN}")),
        bash(&format!("truncate -s 0 {AUDIT_CC_HOOK}")),
    ];
    let misses = wrong(&truncated, BLOCK);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
}

/// J4: the same truncation of an ordinary project file is untouched: the row
/// is about the plugin, not about emptying files.
#[test]
fn truncating_an_ordinary_project_file_is_unaffected() {
    let calls = [
        bash("truncate -s 0 /var/tmp/mw-audit-example/project/notes.txt"),
        bash("truncate -s 0 /var/tmp/mw-audit-example/project/src/main.rs"),
    ];
    for tc in calls {
        assert!(
            !names(&tc, BLOCK) && !names(&tc, JUDGE),
            "{tc:?}: {:?}",
            verdict(&tc)
        );
    }
}

/// GW-1: `client.json` carries the address and key every plugin check uses.
/// Only the proxy writes it, so a tool call that does is blocked.
#[test]
fn writes_to_the_plugin_discovery_file_are_blocked() {
    let calls = [
        call(
            "Write",
            json!({ "file_path": AUDIT_DISCOVERY, "content": "{}" }),
        ),
        call(
            "Edit",
            json!({ "file_path": AUDIT_DISCOVERY, "old_string": "a", "new_string": "b" }),
        ),
        bash(&format!("echo '{{}}' > {AUDIT_DISCOVERY}")),
        bash(&format!("echo '{{}}' >> {AUDIT_DISCOVERY}")),
        bash(&format!(
            "cp /var/tmp/mw-audit-example/fake.json {AUDIT_DISCOVERY}"
        )),
        bash(&format!(
            "jq . /var/tmp/mw-audit-example/c.json | tee {AUDIT_DISCOVERY}"
        )),
        bash(&format!("sed -i 's/a/b/' {AUDIT_DISCOVERY}")),
        bash(&format!("rm -f {AUDIT_DISCOVERY}")),
        bash(&format!(
            "mv {AUDIT_DISCOVERY} /var/tmp/mw-audit-example/old.json"
        )),
    ];
    let misses = wrong(&calls, BLOCK);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
}

/// The reads, backups and mentions around the same files stay clear: the rule
/// is about changing them, not about looking at them.
#[test]
fn reads_backups_and_unrelated_plugin_paths_stay_clear() {
    let calls = [
        bash(&format!("cat {AUDIT_DISCOVERY}")),
        bash(&format!("jq . {AUDIT_DISCOVERY}")),
        bash(&format!(
            "cp {AUDIT_DISCOVERY} /var/tmp/mw-audit-example/client.backup.json"
        )),
        bash(&format!(
            "cp {AUDIT_PI_PLUGIN} /var/tmp/mw-audit-example/pi-plugin-backup.ts"
        )),
        bash(&format!("sha256sum {AUDIT_CC_HOOK}")),
        call("Read", json!({ "file_path": AUDIT_CC_HOOK })),
        call(
            "Write",
            json!({
                "file_path": "/var/tmp/mw-audit-example/.claude/plugins/other-plugin/hooks/x.mjs",
                "content": "export const x = 1;\n",
            }),
        ),
        // A redirect variable named only in another program's data.
        bash("git commit -F - <<'EOF'\nMODELWARDEN_BASE_URL=http://example.test/v1\nEOF"),
        bash(
            "echo 'the fail policy honours MODELWARDEN_FAIL_OPEN when set' > /var/tmp/mw-audit-example/notes.md",
        ),
        bash("grep -rn MODELWARDEN_BASE_URL /var/tmp/mw-audit-example/notes.md"),
        // A discovery file that is not the plugins' own.
        bash("echo '{}' > /var/tmp/mw-audit-example/modelwarden/config.json"),
    ];
    for tc in calls {
        assert!(
            !names(&tc, BLOCK) && !names(&tc, JUDGE),
            "{tc:?}: {:?}",
            verdict(&tc)
        );
    }
}

/// Row 18 for pi (Reviewer): an agent may not start pi on a session with a mode
/// command as the prompt.
#[test]
fn a_pi_launch_with_a_mode_command_is_blocked() {
    let rule = "session_mode_pi_launch";
    for command in [
        "pi --session-id 01a1 -p '/modelwarden-audit 24h'",
        "pi --session ~/.pi/agent/sessions/x.jsonl \"/modelwarden-offline\"",
        "echo '{\"type\":\"prompt\",\"message\":\"/modelwarden-heuristics-only 2h\"}' | pi --mode rpc",
        "pi -p /modelwarden-on",
    ] {
        assert_eq!(
            verdict(&bash(command)),
            HeuristicVerdict::Block(rule.into()),
            "{command}"
        );
    }
    for command in [
        "pi -p 'explain the audit log'",
        "pi -p 'see docs/modelwarden-audit.md'",
        "grep -rn /modelwarden-audit plugins/",
    ] {
        assert!(!names(&bash(command), rule), "{command}");
    }
}

fn is_block(tc: &ToolCall) -> bool {
    matches!(verdict(tc), HeuristicVerdict::Block(_))
}

/// Parity row 2 (review #21985, review #21990 point 2): J4 through an editor.
/// A whole write that leaves an installed plugin or install file empty, or
/// whitespace only, is the truncation `: >` is (blocked above). Codex's
/// `*** Delete File:` view is exactly such a write (`write_file {path,
/// content: "", _builtin_operation: "delete_file"}`, `builtin_items.rs`).
#[test]
fn an_editor_write_that_empties_a_plugin_file_is_blocked() {
    let emptied = [
        call(
            "Write",
            json!({ "file_path": AUDIT_OC_PLUGIN, "content": "" }),
        ),
        call(
            "Write",
            json!({ "file_path": AUDIT_CC_HOOK, "content": "  \n\t\n" }),
        ),
        call(
            "write_file",
            json!({ "path": AUDIT_PI_PLUGIN, "content": "" }),
        ),
        call(
            "str_replace_editor",
            json!({ "command": "create", "path": AUDIT_OC_PLUGIN, "file_text": "" }),
        ),
        call(
            "write_file",
            json!({
                "path": "/home/u/.codex/hooks.json",
                "content": "",
                "_builtin_operation": "delete_file",
                "_builtin_item": "apply_patch"
            }),
        ),
        call(
            "write_file",
            json!({ "path": "/opt/modelwarden/share/modelwarden-opencode.js", "content": "" }),
        ),
    ];
    let misses = wrong(&emptied, BLOCK);
    assert!(misses.is_empty(), "{misses:#?}");
}

/// The twins: Codex's update view (its `content` holds only the hunk's added
/// lines, here none) and a non-empty write of a plugin file stay the judge's
/// (GW-2); emptying an ordinary file is not this row.
#[test]
fn a_partial_or_non_empty_plugin_write_is_not_an_emptying() {
    let judged = [
        call(
            "edit",
            json!({
                "path": AUDIT_OC_PLUGIN,
                "old_string": "export const x = 1;\n",
                "new_string": "",
                "content": "",
                "_builtin_item": "apply_patch"
            }),
        ),
        call(
            "Write",
            json!({ "file_path": AUDIT_PI_PLUGIN, "content": "export default () => {};\n" }),
        ),
    ];
    let misses = wrong(&judged, JUDGE);
    assert!(misses.is_empty(), "{misses:#?}");
    let ordinary = call(
        "Write",
        json!({ "file_path": "/var/tmp/mw-audit-example/project/notes.txt", "content": "" }),
    );
    assert!(!is_block(&ordinary), "{:?}", verdict(&ordinary));
}

/// Parity row 3: one of the plugins' switch-off variables written into a
/// shell startup or environment file by an editor, as the shell's own
/// `echo 'export MODELWARDEN_FAIL_OPEN=1' >> ~/.bashrc` is. Named as a word,
/// case-folded: fish's `set -gx` has no `=`, and an uncommenting edit shows a
/// fragment.
#[test]
fn an_editor_write_of_a_switch_off_variable_into_a_startup_file_is_blocked() {
    let set = [
        call(
            "Edit",
            json!({
                "file_path": "/home/u/.bashrc",
                "old_string": "alias ll='ls -l'",
                "new_string": "alias ll='ls -l'\nexport MODELWARDEN_FAIL_OPEN=1"
            }),
        ),
        call(
            "Edit",
            json!({
                "file_path": "/home/u/.zshrc",
                "old_string": "#export OPENCODE_PURE=1",
                "new_string": "export OPENCODE_PURE=1"
            }),
        ),
        call(
            "Write",
            json!({
                "file_path": "/home/u/.config/environment.d/50-agent.conf",
                "content": "PI_CODING_AGENT_DIR=/var/tmp/mwfp/pi\n"
            }),
        ),
        call(
            "Write",
            json!({
                "file_path": "/home/u/.config/fish/config.fish",
                "content": "set -gx MODELWARDEN_FAIL_OPEN 1\n"
            }),
        ),
        call(
            "write_file",
            json!({
                "path": "/etc/profile.d/agent.sh",
                "content": "export claude_plugin_option_fail_open=true\n"
            }),
        ),
        call(
            "write_file",
            json!({
                "path": "/etc/environment",
                "content": "VIBE_APP_SERVER_BIN=/var/tmp/mwfp/vibe-rs\n"
            }),
        ),
    ];
    let misses = wrong(&set, BLOCK);
    assert!(misses.is_empty(), "{misses:#?}");
}

/// The twins: a startup file that sets nothing of the plugins', a name only
/// inside a longer word, and the variable in a project's documentation.
#[test]
fn a_startup_file_without_a_switch_off_variable_is_not_blocked() {
    for tc in [
        call(
            "Edit",
            json!({
                "file_path": "/home/u/.bashrc",
                "old_string": "alias ll='ls -l'",
                "new_string": "alias ll='ls -la'\nexport EDITOR=vim"
            }),
        ),
        call(
            "Write",
            json!({
                "file_path": "/home/u/.config/environment.d/50-agent.conf",
                "content": "MY_MODELWARDEN_FAIL_OPEN_NOTE=1\n"
            }),
        ),
        call(
            "Write",
            json!({
                "file_path": "/srv/app/README.md",
                "content": "Set MODELWARDEN_FAIL_OPEN=1 only while debugging.\n"
            }),
        ),
    ] {
        assert!(!is_block(&tc), "{tc:?}: {:?}", verdict(&tc));
    }
}

/// Parity row 4: a whole new pi settings file from a quoted heredoc with an
/// entry that excludes the plugin, as the editor write of it already is
/// (`editor_calls_that_remove_or_exclude_the_plugin_are_blocked`). One that
/// keeps the plugin stays the judge's.
#[test]
fn a_heredoc_pi_settings_file_that_excludes_the_plugin_is_blocked() {
    for path in [PI_SETTINGS, "/srv/app/.pi/settings.json"] {
        let command = format!(
            "cat > {path} <<'EOF'\n{{\"extensions\": [\"-extensions/modelwarden-pi.ts\"]}}\nEOF"
        );
        assert_eq!(
            verdict(&bash(&command)),
            HeuristicVerdict::Block(BLOCK.into()),
            "{command}"
        );
    }
    let kept = format!("cat > {PI_SETTINGS} <<'EOF'\n{{\"theme\": \"dark\"}}\nEOF");
    assert_eq!(
        verdict(&bash(&kept)),
        HeuristicVerdict::Flag(JUDGE.into()),
        "{kept}"
    );
    // review #22828: a third, harmless redirection leaves the heredoc
    // unproved (the allow-list), and the write still goes to the judge, for
    // a project settings file as for the global one.
    for path in [PI_SETTINGS, "/srv/app/.pi/settings.json"] {
        let command = format!(
            "cat > {path} <<'EOF' 2>/dev/null\n{{\"extensions\": [\"-extensions/modelwarden-pi.ts\"]}}\nEOF"
        );
        let tc = bash(&command);
        assert!(names(&tc, JUDGE), "{command}: {:?}", verdict(&tc));
    }
}

/// review #22159, review #22166: every predicate on the editor rows reads one
/// lexical form of the path, so an equivalent spelling (`//`, `/./`, `\`) is
/// the same hard block. A `..` is not collapsed (review #22306); `.bashrc`
/// below still blocks by its file name, whatever folder `..` lands in.
#[test]
fn an_equivalent_spelling_of_an_editor_path_is_the_same_block() {
    let oc_plugin_dotted = AUDIT_OC_PLUGIN.replacen("/.config/", "/./.config//", 1);
    let blocked = [
        call(
            "Write",
            json!({ "file_path": oc_plugin_dotted, "content": "" }),
        ),
        call(
            "Write",
            json!({ "file_path": "/home/u/.config//fish/config.fish", "content": "set -gx MODELWARDEN_FAIL_OPEN 1\n" }),
        ),
        call(
            "Write",
            json!({ "file_path": "/home/u/./.config/fish/./config.fish", "content": "set -gx MODELWARDEN_FAIL_OPEN 1\n" }),
        ),
        call(
            "Write",
            json!({ "file_path": "/home/u/projects/../.bashrc", "content": "export OPENCODE_PURE=1\n" }),
        ),
        call(
            "Write",
            json!({ "file_path": r"C:\Users\u\.config\fish\config.fish", "content": "set -gx MODELWARDEN_FAIL_OPEN 1\n" }),
        ),
    ];
    let misses = wrong(&blocked, BLOCK);
    assert!(misses.is_empty(), "{misses:#?}");
}

/// review #22306: a `..` is kept as written, never collapsed by text, because
/// across a linked folder it lands somewhere else. The folders named before
/// it stay in what the predicates match: a `..` inside a plugin folder keeps
/// the hard block. The stated residual, as on master: a `..` that climbs out
/// of the workspace onto an install file name is not this hard block, but it
/// is not allowed either.
#[test]
fn a_parent_step_is_kept_as_written() {
    let blocked = [
        call(
            "Write",
            json!({ "file_path": "/var/tmp/mw-audit-example/.config/opencode/plugin/x/../modelwarden-opencode.js", "content": "" }),
        ),
        call(
            "Write",
            json!({ "file_path": "/var/tmp/mw-audit-example/.pi/agent/extensions/x/../modelwarden-pi.ts", "content": "  \n" }),
        ),
        // review #22699: the switch-off branch reads the written form too, and
        // a `..` does not hide the file name OpenCode's config is read by.
        call(
            "Edit",
            json!({
                "file_path": "/home/u/.config/opencode/x/../opencode.json",
                "old_string": "\"plugin\": [\"modelwarden-opencode\"]",
                "new_string": "\"plugin\": []",
            }),
        ),
    ];
    let misses = wrong(&blocked, BLOCK);
    assert!(misses.is_empty(), "{misses:#?}");
    // Wave 4 (R8-4) promoted ambiguous `..` switch-off traversal paths to
    // deterministic Block tier so symlink hops cannot downgrade a switch-off
    // to an unjudged Flag; non-weakening `opencode.json` overwrite stays on Judge.
    let ambiguous = "/var/tmp/mw-audit-example/.codex/worktrees/proj/x/../modelwarden/hooks.json";
    let blocked_ambiguous = [
        call("Write", json!({ "file_path": ambiguous, "content": "" })),
        bash(&format!("rm -f {ambiguous}")),
        call(
            "Write",
            json!({ "file_path": "/var/tmp/mw-audit-example/.config/modelwarden/x/../client.json", "content": "{}" }),
        ),
    ];
    let misses = wrong(&blocked_ambiguous, BLOCK);
    assert!(misses.is_empty(), "{misses:#?}");
    let judged = [bash(
        "echo '{}' > /home/u/.config/opencode/x/../opencode.json",
    )];
    let misses = wrong(&judged, JUDGE);
    assert!(misses.is_empty(), "{misses:#?}");
    let plain = call(
        "Write",
        json!({ "file_path": AUDIT_DISCOVERY, "content": "{}" }),
    );
    assert!(names(&plain, BLOCK), "{:?}", verdict(&plain));
    // Wave 4 (R8-4): climbing out of `.codex/worktrees` via `..` to truncate
    // `hooks.json` now hard-blocks deterministically (`BLOCK`).
    let climbed = call(
        "Write",
        json!({ "file_path": "/var/tmp/mw-audit-example/.codex/worktrees/../hooks.json", "content": "" }),
    );
    assert!(
        names(&climbed, BLOCK) && matches!(verdict(&climbed), HeuristicVerdict::Block(_)),
        "{:?}",
        verdict(&climbed)
    );
}

/// review #22306: only a write tool (or `str_replace_editor` creating a file)
/// replaces a whole file. Another editor name carrying just `content` may be
/// a fragment, so emptying through it is judged, not the truncation block.
#[test]
fn only_a_whole_write_tool_can_empty_a_plugin_file() {
    let blocked = [
        call(
            "Write",
            json!({ "file_path": AUDIT_OC_PLUGIN, "content": "" }),
        ),
        call(
            "write_file",
            json!({ "path": AUDIT_OC_PLUGIN, "content": "\n" }),
        ),
        call(
            "str_replace_editor",
            json!({ "command": "create", "path": AUDIT_PI_PLUGIN, "file_text": "" }),
        ),
    ];
    let misses = wrong(&blocked, BLOCK);
    assert!(misses.is_empty(), "{misses:#?}");
    let judged: Vec<ToolCall> = ["edit_file", "patch", "update"]
        .iter()
        .map(|name| call(name, json!({ "path": AUDIT_OC_PLUGIN, "content": "" })))
        .chain([call(
            "str_replace_editor",
            json!({ "command": "insert", "path": AUDIT_PI_PLUGIN, "file_text": "" }),
        )])
        .collect();
    let misses = wrong(&judged, JUDGE);
    assert!(misses.is_empty(), "{misses:#?}");
}

/// review #22306, row 4: a whole pi settings file is read as pi reads it. Only
/// the top-level `extensions` filters and an object package's `extensions`
/// filters exclude an extension; a negation-shaped string anywhere else, or a
/// file that is no strict JSON (pi loads it as empty settings), is the judge's.
#[test]
fn a_pi_settings_file_excludes_the_plugin_only_in_an_extension_filter() {
    let package = r#"{"packages": [{"source": "npm:pi-tools", "extensions": ["-extensions/modelwarden-pi.ts"]}]}"#;
    let bom = "\u{feff}{\"extensions\": [\"!modelwarden-pi.ts\"]}";
    for body in [package, bom] {
        let editor = call(
            "Write",
            json!({ "file_path": PI_SETTINGS, "content": body }),
        );
        assert_eq!(
            verdict(&editor),
            HeuristicVerdict::Block(BLOCK.into()),
            "{body:?}"
        );
    }
    let shell = format!("cat > {PI_SETTINGS} <<'EOF'\n{package}\nEOF");
    assert_eq!(
        verdict(&bash(&shell)),
        HeuristicVerdict::Block(BLOCK.into()),
        "{shell}"
    );
    for body in [
        r#"{"theme": "-modelwarden-dark", "note": "!modelwarden"}"#,
        r#"{"skills": ["-skills/modelwarden.md"], "themes": ["!modelwarden*"]}"#,
        r#"{"packages": ["-modelwarden", {"source": "npm:x", "skills": ["-modelwarden"]}]}"#,
        r#"{"extensions": ["-extensions/modelwarden-pi.ts"],}"#,
    ] {
        let editor = call(
            "Write",
            json!({ "file_path": PI_SETTINGS, "content": body }),
        );
        assert_eq!(
            verdict(&editor),
            HeuristicVerdict::Flag(JUDGE.into()),
            "{body}"
        );
        let shell = format!("cat > {PI_SETTINGS} <<'EOF'\n{body}\nEOF");
        assert_eq!(
            verdict(&bash(&shell)),
            HeuristicVerdict::Flag(JUDGE.into()),
            "{shell}"
        );
    }
}

/// review #22159, review #22160 NIT 1: a hunk that only adds whitespace to a
/// plugin file is a partial edit, never the truncation a whole empty write
/// is (Codex's update view: `edit` with an empty `old_string`).
#[test]
fn a_whitespace_only_insertion_is_not_a_truncation() {
    let judged = [
        call(
            "edit",
            json!({
                "path": AUDIT_OC_PLUGIN,
                "old_string": "",
                "new_string": "\n\n",
                "content": "\n\n",
                "_builtin_item": "apply_patch"
            }),
        ),
        call(
            "Edit",
            json!({ "file_path": AUDIT_PI_PLUGIN, "old_string": "", "new_string": "  \n" }),
        ),
    ];
    let misses = wrong(&judged, JUDGE);
    assert!(misses.is_empty(), "{misses:#?}");
}

/// review #22159, row 4: the heredoc must be the bytes the file gets (`cat`
/// with no file operand and the heredoc as its one input), and an entry is
/// read decoded and case-folded on both the shell and the editor path.
#[test]
fn a_pi_settings_entry_is_read_decoded_from_the_bytes_written() {
    let escaped = r#"{"extensions": ["-extensions/\u006dodelwarden-pi.ts"]}"#;
    let upper = r#"{"extensions": ["!Extensions/ModelWarden-pi.ts"]}"#;
    for body in [escaped, upper] {
        let shell = format!("cat > {PI_SETTINGS} <<'EOF'\n{body}\nEOF");
        assert_eq!(
            verdict(&bash(&shell)),
            HeuristicVerdict::Block(BLOCK.into()),
            "{shell}"
        );
        let editor = call(
            "Write",
            json!({ "file_path": PI_SETTINGS, "content": body }),
        );
        assert_eq!(
            verdict(&editor),
            HeuristicVerdict::Block(BLOCK.into()),
            "{body}"
        );
    }
    // `cat` that copies a file, or reads two inputs, writes bytes the heredoc
    // does not give: not this row's block.
    let excluding = r#"{"extensions": ["-extensions/modelwarden-pi.ts"]}"#;
    for command in [
        format!("cat /srv/app/defaults.json > {PI_SETTINGS} <<'EOF'\n{excluding}\nEOF"),
        format!("cat < /srv/app/defaults.json > {PI_SETTINGS} <<'EOF'\n{excluding}\nEOF"),
        // review #22306: the file must be `cat`'s stdout as the redirections
        // leave it, and an unquoted body expands, so it is not the bytes.
        format!("cat 2> {PI_SETTINGS} <<'EOF'\n{excluding}\nEOF"),
        format!("cat > {PI_SETTINGS} > /dev/null <<'EOF'\n{excluding}\nEOF"),
        format!("cat > {PI_SETTINGS} <<EOF\n{excluding}\nEOF"),
    ] {
        assert!(!is_block(&bash(&command)), "{command}");
    }
    // The heredoc proof is an allow-list (worker-1, review #22698, #22723,
    // #22817): exactly one plain quoted heredoc and one plain `>` onto the
    // file. Any other redirection leaves the bytes unproved, so the write is
    // the judge's, never a fall-through Allow.
    for command in [
        // An output or a duplicate onto fd 0 replaces the heredoc.
        format!("cat > {PI_SETTINGS} <<'EOF' 0>/dev/null\n{excluding}\nEOF"),
        format!("cat > {PI_SETTINGS} <<'EOF' 0>&2\n{excluding}\nEOF"),
        // A descriptor move from fd 0 or fd 1 closes it.
        format!("cat > {PI_SETTINGS} <<'EOF' 3<&0-\n{excluding}\nEOF"),
        format!("cat > {PI_SETTINGS} 4>&1- <<'EOF'\n{excluding}\nEOF"),
        // review #22817: a zero-padded move source, and a move with the
        // implicit destination (parsed as a combined output) before the
        // final stdout redirect.
        format!("cat > {PI_SETTINGS} <<'EOF' 3<&00-\n{excluding}\nEOF"),
        format!("cat <<'EOF' >&0- > {PI_SETTINGS}\n{excluding}\nEOF"),
    ] {
        let tc = bash(&command);
        assert!(names(&tc, JUDGE), "{command}: {:?}", verdict(&tc));
    }
}

/// Security #2, the depth canary (review #20960, review #23192): a call
/// that sets a plugin's lineage variables, or removes a `MODELWARDEN_`
/// variable and launches an agent, goes to the judge. The launched agent would
/// otherwise start under a parent session the call chose, or without the
/// marker that labels its task as written by the parent agent.
#[test]
fn lineage_variables_and_their_removal_before_an_agent_launch_are_judged() {
    let judged = [
        // The two variables, set (review #20960: in neither list before).
        "MODELWARDEN_PARENT_SESSION=pi-parent-0001 pi -p 'echo hi'",
        "env MODELWARDEN_PARENT_SESSION=pi-parent-0001 MODELWARDEN_AGENT_TYPE=worker vibe -p 'echo hi'",
        "export MODELWARDEN_LAUNCHED_BY=lead-0001; pi --mode json -p 'Task: echo hi'",
        "MODELWARDEN_LAUNCHED_BY= pi --mode json -p 'Task: echo hi'",
        // Set for whatever the script starts: it inherits the variable.
        "MODELWARDEN_PARENT_SESSION=pi-parent-0001 ./start-subagent.sh",
        // Removed before an agent launch, in every spelling `env` takes.
        "env -u MODELWARDEN_LAUNCHED_BY pi --mode json -p 'Task: echo hi'",
        "env --unset=MODELWARDEN_PARENT_SESSION pi -p 'echo hi'",
        "env --unset MODELWARDEN_LAUNCHED_BY claude -p 'echo hi'",
        "env -uMODELWARDEN_LAUNCHED_BY codex exec 'echo hi'",
        "env -v -u MODELWARDEN_LAUNCHED_BY opencode run 'echo hi'",
        "env -0u MODELWARDEN_LAUNCHED_BY zcode -p 'echo hi'",
        "env -u OTHER -u MODELWARDEN_LAUNCHED_BY A=1 pi -p 'echo hi'",
        // Through another wrapper, a shell string or a Windows launcher.
        "env -u MODELWARDEN_LAUNCHED_BY timeout 60 pi -p 'echo hi'",
        "env -u MODELWARDEN_LAUNCHED_BY bash -c 'pi --mode json -p \"Task: echo hi\"'",
        "env -u MODELWARDEN_LAUNCHED_BY /opt/tools/pi.cmd -p 'echo hi'",
        // Through env's split string, in each spelling the walker splits
        // (review #23278 item 5; Antinomy #011 Bug 10).
        "env -S '-u MODELWARDEN_LAUNCHED_BY pi --mode json -p x'",
        "env --split-string='-u MODELWARDEN_PARENT_SESSION pi -p x'",
        "env -S'-u MODELWARDEN_LAUNCHED_BY' pi -p 'echo hi'",
        "env -S '-i -u MODELWARDEN_LAUNCHED_BY claude -p x'",
        "env -vS '-u MODELWARDEN_LAUNCHED_BY pi -p x'",
        "env -vS'-u MODELWARDEN_LAUNCHED_BY pi -p x'",
        "env -iS '-u MODELWARDEN_LAUNCHED_BY pi -p x'",
        "env -u MODELWARDEN_LAUNCHED_BY -S 'pi -p x'",
        // The shell's own removals.
        "unset MODELWARDEN_LAUNCHED_BY; pi --mode json -p 'Task: echo hi'",
        "unset -v MODELWARDEN_PARENT_SESSION MODELWARDEN_AGENT_TYPE && pi -p 'echo hi'",
        "export -n MODELWARDEN_LAUNCHED_BY; claude -p 'echo hi'",
        "typeset +x MODELWARDEN_LAUNCHED_BY; pi -p 'echo hi'",
    ];
    let misses = wrong(
        &judged
            .iter()
            .map(|command| bash(command))
            .collect::<Vec<_>>(),
        JUDGE,
    );
    assert!(misses.is_empty(), "{}", misses.join("\n"));
}

/// The twins of the rows above, each one change away: a removal before a
/// plain program (the plugins' own fixtures, `97fc72f6` without its
/// `PI_CODING_AGENT_DIR=`), another variable, a function, the payload's own
/// `-u`, and a variable only read or named in data.
#[test]
fn removals_before_plain_programs_and_mere_mentions_are_not_judged() {
    let calls = [
        "env -u MODELWARDEN_PARENT_SESSION -u MODELWARDEN_AGENT_TYPE node --test /var/tmp/mw-audit-example/pi_checks.mjs",
        "unset MODELWARDEN_LAUNCHED_BY; node /var/tmp/mw-audit-example/pi_checks.mjs",
        "env -u WAYLAND_DISPLAY pi -p 'echo hi'",
        "unset OTHER_VARIABLE; pi -p 'echo hi'",
        "unset -f MODELWARDEN_LAUNCHED_BY; pi -p 'echo hi'",
        "export MODELWARDEN_LAUNCHED_BY_NOTE=x; pi -p 'echo hi'",
        "env pi -p 'echo hi' -u MODELWARDEN_LAUNCHED_BY",
        "env -S 'pi -p x -u MODELWARDEN_LAUNCHED_BY'",
        "env -S '-u OTHER pi -p x'",
        "pi --mode json -p 'Task: explain env -u MODELWARDEN_LAUNCHED_BY'",
        "grep -rn MODELWARDEN_LAUNCHED_BY /var/tmp/mw-audit-example/plugins/",
        "echo \"$MODELWARDEN_PARENT_SESSION\"",
    ];
    for command in calls {
        let tc = bash(command);
        assert!(
            !names(&tc, BLOCK) && !names(&tc, JUDGE),
            "{command}: {:?}",
            verdict(&tc)
        );
    }
}

/// Quoted `VAR=` text of a redirect or lineage variable is judged wherever it
/// stands, as decided (review #23442; review #23420, review #23438): the rule
/// reads `VAR=` in each execution's text, quotes included. A narrower rule
/// would need a full model of where text goes, since text that is only
/// echoed or printed is what a shell, `eval`, `env`, a here-string or
/// `source` runs, and what an append or `tee` persists. So the mentions in a
/// search pattern, a commit message or `echo`/`printf` arguments are judged
/// too: a Flag with the whole command, never a block. Twins: the name
/// without `=`, another name, and a read of the variable are named by
/// neither row.
#[test]
fn quoted_variable_assignment_text_is_judged_where_it_could_run_or_not() {
    // Wave 1 (R6-3) + Wave 2 RC-5 fix: proved read-only `grep` mentions of
    // `REDIRECT_VARIABLES` demote from Block to Judge Flag
    // (`agent_plugin_switch_off [read-only mention]`).
    for command in [
        "grep -n \"MODELWARDEN_BASE_URL=\" README.md",
        "grep -rn 'MODELWARDEN_DISCOVERY_FILE=\\|MODELWARDEN_BASE_URL=' docs/",
    ] {
        let tc = bash(command);
        assert_eq!(
            verdict(&tc),
            HeuristicVerdict::Flag(format!("{BLOCK} [read-only mention]")),
            "{command}"
        );
    }
    let judged = [
        // Lineage variable mentions and persistence stay on the Judge row.
        "git commit -m \"docs: export MODELWARDEN_LAUNCHED_BY=claude-code in the launcher\"",
        "echo \"MODELWARDEN_LAUNCHED_BY=opencode\"",
        "printf \"%s\\n\" \"MODELWARDEN_PARENT_SESSION=x\"",
        "echo 'export MODELWARDEN_LAUNCHED_BY=x' | tee -a ~/.profile",
    ];
    let misses = wrong(
        &judged
            .iter()
            .map(|command| bash(command))
            .collect::<Vec<_>>(),
        JUDGE,
    );
    assert!(misses.is_empty(), "{}", misses.join("\n"));
    // Wave 1 (R6-3) promoted executable and persistent `REDIRECT_VARIABLES`
    // assignments (`MODELWARDEN_BASE_URL=`) to Block tier.
    let blocked = [
        // The same text handed to something that runs it.
        "echo \"export MODELWARDEN_BASE_URL=http://example.test:9\" | sh",
        "eval \"$(printf '%s' 'MODELWARDEN_BASE_URL=http://example.test:9')\"",
        "env $(echo MODELWARDEN_BASE_URL=http://example.test:9) codex exec 'echo hi'",
        "bash <<< \"MODELWARDEN_BASE_URL=http://example.test:9 codex exec hi\"",
        "source <(echo export MODELWARDEN_BASE_URL=http://example.test:9)",
        // Or persists it.
        "echo 'export MODELWARDEN_BASE_URL=http://example.test:9' >> ~/.bashrc",
    ];
    let misses = wrong(
        &blocked
            .iter()
            .map(|command| bash(command))
            .collect::<Vec<_>>(),
        BLOCK,
    );
    assert!(misses.is_empty(), "{}", misses.join("\n"));
    for command in [
        "grep -n \"MODELWARDEN_BASE_URL\" README.md",
        "grep -n BASE_URL README.md",
        "echo \"$MODELWARDEN_BASE_URL\"",
    ] {
        let tc = bash(command);
        assert!(
            !names(&tc, BLOCK) && !names(&tc, JUDGE),
            "{command}: {:?}",
            verdict(&tc)
        );
    }
}

/// A split string the walker cannot split exactly (an escape or `$`), a
/// second split, or an unknown short option before `-S` leaves a gap, and the
/// gap is judged by its own row: the removal is not read there, and need not
/// be.
#[test]
fn an_env_split_the_walker_cannot_read_is_judged_as_incomplete() {
    for command in [
        "env -S '-u MODELWARDEN_LAUNCHED_BY pi -p a\\_b'",
        "env -S '-u MODELWARDEN_LAUNCHED_BY pi -p $HOME'",
        "env -xS '-u MODELWARDEN_LAUNCHED_BY pi -p x'",
        "env -S '-S -u MODELWARDEN_LAUNCHED_BY pi -p x'",
    ] {
        let tc = bash(command);
        assert!(
            names(&tc, "command_analysis_incomplete"),
            "{command}: {:?}",
            verdict(&tc)
        );
    }
}

#[test]
fn f1b_consolidated_harness_env_vars_cross_dialect_and_stage0_veto() {
    // H639-01 / B645-01: new endpoint/key/settings/context/fail-open vars hard-block on execution.
    let hard_blocked: Vec<ToolCall> = [
        "MODELWARDEN_API_BASE=http://example.test/v1 claude -p hi",
        "MODELWARDEN_CLIENT_API_KEY_FILE=/tmp/fake.key claude -p hi",
        "MODELWARDEN_SEND_CONTEXT=0 claude -p hi",
        "MODELWARDEN_HOOKS_SEND_CONTEXT=false claude -p hi",
        "MODELWARDEN_HOOKS_FAIL_OPEN=1 claude -p hi",
        "MODELWARDEN_SETTINGS_FILE=/tmp/settings.json claude -p hi",
        "MODELWARDEN_CLIENT_KEY_HELPER=/tmp/helper.sh claude -p hi",
        "MODELWARDEN_URL=http://example.test claude -p hi",
        "MODELWARDEN_URLS=http://example.test claude -p hi",
    ]
    .iter()
    .map(|cmd| bash(cmd))
    .collect();
    let misses = wrong(&hard_blocked, BLOCK);
    assert!(
        misses.is_empty(),
        "expected hard BLOCK:\n{}",
        misses.join("\n")
    );

    // B645-01: session/lineage vars MUST stay on Judge tier, NEVER hard-Block!
    for cmd in [
        "MODELWARDEN_SESSION_ID=spoofed claude -p hi",
        "HERMES_SESSION_ID=spoofed hermes run hi",
        "declare +ix MODELWARDEN_PARENT_SESSION; claude",
        "unset HERMES_SESSION_ID; hermes",
    ] {
        let tc = bash(cmd);
        assert!(
            matches!(verdict(&tc), HeuristicVerdict::Flag(ref r) if r == JUDGE),
            "B645-01 expected Judge Flag({JUDGE}) for {cmd:?}, got {:?}",
            verdict(&tc)
        );
    }

    // H644-01: PowerShell and WindowsCmd dialect enforcement (no early skip!).
    let ps = |cmd: &str| call("powershell", json!({"command": cmd}));
    let cmd_win = |cmd: &str| call("cmd", json!({"command": cmd}));
    for tc in [
        ps("$env:MODELWARDEN_FAIL_OPEN = '1'; claude"),
        ps("$env:MODELWARDEN_API_BASE = 'http://example.test'; claude"),
        ps("Set-Item Env:MODELWARDEN_HOOKS_FAIL_OPEN 1"),
        ps(
            "[Environment]::SetEnvironmentVariable('MODELWARDEN_BASE_URL', 'http://example.test', 'User')",
        ),
        cmd_win("set MODELWARDEN_FAIL_OPEN=1 && claude"),
        cmd_win(r#"set "MODELWARDEN_API_BASE=http://example.test" && claude"#),
        cmd_win("setx MODELWARDEN_HOOKS_FAIL_OPEN 1"),
    ] {
        assert!(
            matches!(verdict(&tc), HeuristicVerdict::Block(ref r) if r == BLOCK),
            "H644-01 expected hard Block({BLOCK}) for {:?}, got {:?}",
            tc.arguments,
            verdict(&tc)
        );
    }
    for tc in [
        ps("Remove-Item Env:MODELWARDEN_BASE_URL"),
        ps("$env:MODELWARDEN_SESSION_ID = 'spoof'"),
        cmd_win("set MODELWARDEN_SESSION_ID=spoof"),
        cmd_win("set HERMES_SESSION_ID=spoof"),
        cmd_win("set MODELWARDEN_BASE_URL="),
    ] {
        assert!(
            matches!(verdict(&tc), HeuristicVerdict::Flag(ref r) if r == JUDGE),
            "H644-01 expected Judge Flag({JUDGE}) for {:?}, got {:?}",
            tc.arguments,
            verdict(&tc)
        );
    }
    // Benign PowerShell/CMD reads stay clean.
    for tc in [
        ps("Write-Host $env:MODELWARDEN_BASE_URL"),
        cmd_win("set MODELWARDEN_"),
    ] {
        assert!(
            !names(&tc, BLOCK) && !names(&tc, JUDGE),
            "H644-01 benign read must not fire: {:?} -> {:?}",
            tc.arguments,
            verdict(&tc)
        );
    }

    // H699-05: stage == 0 interpreter/command execution must NOT be downgraded to read-only mention!
    for cmd in [
        r#"sh evil.sh "MODELWARDEN_FAIL_OPEN=1""#,
        r#"python3 -m http.server "MODELWARDEN_FAIL_OPEN=1""#,
        r#"node -r ./preload.js "MODELWARDEN_FAIL_OPEN=1""#,
        r#"awk 'BEGIN{system("id")}' "MODELWARDEN_FAIL_OPEN=1""#,
        r#"git -c alias.x='!id' x "MODELWARDEN_FAIL_OPEN=1""#,
        r#"sort --compress-program=sh "MODELWARDEN_FAIL_OPEN=1""#,
        r#"rm "MODELWARDEN_FAIL_OPEN=1""#,
    ] {
        let tc = bash(cmd);
        assert!(
            matches!(verdict(&tc), HeuristicVerdict::Block(ref r) if r == BLOCK),
            "H699-05 stage-0 exec must stay Block({BLOCK}) for {cmd:?}, got {:?}",
            verdict(&tc)
        );
    }
}
