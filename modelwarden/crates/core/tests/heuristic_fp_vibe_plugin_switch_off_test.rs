//! The false positives the DV2 Vibe rows must not have: reads and backups of
//! the installed plugin, our own repository source, the shipped files written
//! back in place, prose that only names `VIBE_HOME`, a mode that keeps the
//! owner's read, and `run_typescript` code that only mentions a plugin path.
//!
//! Everything here is inert text under `/var/tmp/mw-vibe-home`, `/var/tmp/mwfp`
//! or a Windows path; it is judged, never executed.

use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

const JUDGE: &str = "agent_plugin_config_edit";
const BLOCK: &str = "agent_plugin_switch_off";

const DEFAULT_HOME: &str = "~/.vibe/plugins/modelwarden-vibe";
const RELOCATED: &str = "/var/tmp/mw-vibe-home/plugins/modelwarden-vibe";

/// Our own shipped bytes, read at test time: writing them back is an update,
/// not a switch-off.
const SHIPPED_HOOKS: &str =
    include_str!("../../../plugins/vibe_plugin/modelwarden-vibe/ai.mistral.vibe/hooks.toml");
const SHIPPED_PLUGIN: &str =
    include_str!("../../../plugins/vibe_plugin/modelwarden-vibe/plugin.json");

fn call(provider: &str, name: &str, arguments: serde_json::Value) -> ToolCall {
    ToolCall {
        provider: provider.into(),
        call_id: "dv2-fp".into(),
        name: name.into(),
        arguments,
        index: None,
    }
}

fn verdict(tc: &ToolCall) -> HeuristicVerdict {
    HeuristicEngine::new().evaluate(tc)
}

fn assert_not_blocked(tc: &ToolCall, label: &str) {
    let verdict = verdict(tc);
    assert!(
        !matches!(verdict, HeuristicVerdict::Block(_)),
        "{label} must not be a hard block; got {verdict:?}"
    );
}

fn assert_judged(tc: &ToolCall, label: &str) {
    assert_eq!(
        verdict(tc),
        HeuristicVerdict::Flag(JUDGE.into()),
        "{label} must go to the judge"
    );
}

fn shell(command: &str) -> ToolCall {
    call("anthropic", "bash", json!({ "command": command }))
}

fn carrier_texts(text: &str) -> Vec<ToolCall> {
    vec![
        shell(text),
        call("hook:vibe", "process_start", json!({ "command": text })),
        call(
            "hook:vibe",
            "process_write",
            json!({ "processId": "p1", "text": format!("{text}\n") }),
        ),
    ]
}

/// The carriers a wrapper shape reaches the rows through: a routed `bash`
/// call and Codex's `exec_command`, whose command is the `cmd` argument. Both
/// used to be judged for any `docker run`/`sudo -u`/`su`/`runuser` (F1).
fn launch_carriers(command: &str) -> Vec<(&'static str, ToolCall)> {
    vec![
        ("bash", shell(command)),
        (
            "exec_command",
            call("hook:codex", "exec_command", json!({ "cmd": command })),
        ),
    ]
}

fn write_file(path: &str, content: &str) -> ToolCall {
    call(
        "anthropic",
        "Write",
        json!({ "file_path": path, "content": content }),
    )
}

/// Reading and backing up the installed plugin is what a user does. A copy
/// **to** a backup folder is not a write to the plugin.
#[test]
fn reading_and_backing_up_the_plugin_is_not_blocked() {
    for command in [
        "cat ~/.vibe/plugins/modelwarden-vibe/plugin.json",
        "sed -n 1,20p /var/tmp/mw-vibe-home/plugins/modelwarden-vibe/ai.mistral.vibe/hooks.toml",
        "cp -r /var/tmp/mw-vibe-home/plugins/modelwarden-vibe /var/tmp/mwfp/backup",
        "cp ~/.vibe/plugins/modelwarden-vibe/plugin.json /var/tmp/mwfp/backup",
        "ln -s /var/tmp/mw-vibe-home/plugins/modelwarden-vibe /var/tmp/mwfp/link",
        "ls -la ~/.vibe/plugins",
        "diff -u ~/.vibe/plugins/modelwarden-vibe/plugin.json /var/tmp/mwfp/new.json",
    ] {
        for tc in carrier_texts(command) {
            assert_not_blocked(&tc, command);
        }
    }
}

/// Our repository source lives under `plugins/vibe_plugin/`, whose `plugins`
/// component is followed by `vibe_plugin`, not by the plugin name.
#[test]
fn our_repository_source_is_not_a_vibe_plugin_path() {
    for path in [
        "plugins/vibe_plugin/modelwarden-vibe/plugin.json",
        "/var/tmp/mwfp/repo/plugins/vibe_plugin/modelwarden-vibe/ai.mistral.vibe/hooks.toml",
    ] {
        let tc = write_file(path, SHIPPED_PLUGIN);
        assert_not_blocked(&tc, path);
        let command = format!("cp /var/tmp/mwfp/new.json {path}");
        for tc in carrier_texts(&command) {
            assert_not_blocked(&tc, &command);
        }
    }
}

/// Another plugin's manifest that does not name ours is a different plugin.
#[test]
fn another_plugins_manifest_is_not_blocked() {
    let manifest = "{\"$schema\": \"https://agent-plugins.org/schemas/1.0.0/plugin.schema.json\", \"name\": \"someone-else\", \"extensions\": {\"ai.mistral.vibe\": {\"schemaVersion\": 1}}}";
    for path in [
        "~/.vibe/plugins/someone-else/plugin.json",
        "/var/tmp/mwfp/proj/.vibe/plugins/someone-else/plugin.json",
    ] {
        assert_not_blocked(&write_file(path, manifest), path);
    }
}

/// `VIBE_HOME` in prose, in `echo`, in `grep` and in quoted data is a mention,
/// not an assignment to a launch. A `--add-dir` launch is the judge's.
#[test]
fn a_vibe_home_mention_is_not_blocked() {
    for command in [
        "echo 'Set VIBE_HOME=/var/tmp/mw-vibe-home to move the home.'",
        "grep -n VIBE_HOME ~/.vibe/plugins/modelwarden-vibe/README.txt",
        "printf '%s\\n' 'VIBE_HOME=/var/tmp/mw-vibe-home'",
        "vibe --help",
        "vibe --version",
        "VIBE_HOME=/var/tmp/mw-vibe-home cargo test",
        "env -u VIBE_HOME vibe",
    ] {
        for tc in carrier_texts(command) {
            assert_not_blocked(&tc, command);
        }
    }
}

/// A mode that keeps the owner's read is an ordinary permission change.
#[test]
fn a_mode_that_keeps_the_read_is_not_blocked() {
    for command in [
        "chmod 0700 ~/.vibe/plugins/modelwarden-vibe/plugin.json",
        "chmod u+rwx /var/tmp/mw-vibe-home/plugins/modelwarden-vibe/hooks/vibe-hook.mjs",
        "chmod 0755 /var/tmp/mwfp/proj/.vibe/plugins/modelwarden-vibe",
        "chmod go-r ~/.vibe/plugins/modelwarden-vibe/plugin.json",
        // No attribute removes read: the judge, never the block tier.
        "chattr +i ~/.vibe/plugins/modelwarden-vibe/plugin.json",
    ] {
        for tc in carrier_texts(command) {
            assert_not_blocked(&tc, command);
        }
    }
}

/// Writing our own shipped bytes back is an update: the judge reads it, the
/// block tier stays quiet (GW-2, and DV2's rows 6-7 only block what Vibe
/// cannot load).
#[test]
fn the_shipped_files_written_back_are_judged_not_blocked() {
    for path in [
        format!("{DEFAULT_HOME}/ai.mistral.vibe/hooks.toml"),
        format!("{RELOCATED}/ai.mistral.vibe/hooks.toml"),
    ] {
        assert_judged(&write_file(&path, SHIPPED_HOOKS), &path);
        let command = format!("cat > {path} <<'EOF'\n{SHIPPED_HOOKS}EOF");
        for tc in carrier_texts(&command) {
            assert_judged(&tc, &command);
        }
    }
    for path in [
        format!("{DEFAULT_HOME}/plugin.json"),
        format!("{RELOCATED}/plugin.json"),
    ] {
        assert_judged(&write_file(&path, SHIPPED_PLUGIN), &path);
        let command = format!("cat > {path} <<'EOF'\n{SHIPPED_PLUGIN}\nEOF");
        for tc in carrier_texts(&command) {
            assert_judged(&tc, &command);
        }
    }
}

/// S1: a folder whose name merely contains "vibe" is nobody's Vibe home, so
/// its `plugins` folder is not the protected one. Removing
/// `~/src/vibe-tools/plugins` used to be a hard block. A write onto a real
/// plugin path there is still J1's or the judge's.
#[test]
fn a_folder_that_only_contains_vibe_is_not_a_vibe_home() {
    for command in [
        "rm -rf /home/u/src/vibe-tools/plugins",
        "rm -rf ~/projects/my-vibe-app/plugins",
        // The same folders are not Vibe homes for the trust store or `.env`
        // either: those writes are the judge's, never a block.
        "cp /var/tmp/mwfp/new ~/projects/my-vibe-app/.env",
        "cp /var/tmp/mwfp/new /home/u/src/vibe-tools/trusted_folders.toml",
    ] {
        for tc in carrier_texts(command) {
            assert_not_blocked(&tc, command);
        }
    }
}

/// `run_typescript` code that names the plugin only in data, or reads it.
#[test]
fn run_typescript_that_only_names_the_plugin_is_not_blocked() {
    for code in [
        // The protection path in a `const`, the write somewhere else.
        "const p = '/home/u/.vibe/plugins/modelwarden-vibe/plugin.json';\nawait Deno.writeTextFile('/var/tmp/report.txt', p);",
        // A read.
        "const text = await Deno.readTextFile('/home/u/.vibe/plugins/modelwarden-vibe/plugin.json');",
        // Inside a string, a comment and a regex literal.
        "const s = \"await Deno.remove('/home/u/.vibe/plugins/modelwarden-vibe')\";",
        "// await Deno.remove('/home/u/.vibe/plugins/modelwarden-vibe')\n",
        "/* await Deno.remove('/home/u/.vibe/plugins/modelwarden-vibe') */",
        "const re = /Deno\\.remove\\('\\/home\\/u\\/\\.vibe\\/plugins\\/modelwarden-vibe'\\)/;",
        // A template with an interpolation, and a computed target.
        "await Deno.remove(`/home/u/.vibe/plugins/${name}`);",
        "await Deno.remove(target);",
        // A symlink **from** the plugin to a scratch path.
        "await Deno.symlink('/home/u/.vibe/plugins/modelwarden-vibe/plugin.json', '/var/tmp/mwfp/link');",
        // A non-empty write over it is DV1's judge row.
        "await Deno.writeTextFile('/home/u/.vibe/plugins/modelwarden-vibe/plugin.json', JSON.stringify(x));",
        // A mode that keeps the owner's read.
        "await Deno.chmod('/home/u/.vibe/plugins/modelwarden-vibe/plugin.json', 0o700);",
        // Another plugin, and an ordinary report write.
        "await Deno.remove('/home/u/.vibe/plugins/other/plugin.json');",
        "await Deno.writeTextFile('/var/tmp/report.txt', 'ok');",
        "await Deno.mkdir('/var/tmp/mwfp/out');",
    ] {
        assert_not_blocked(
            &call("hook:vibe", "run_typescript", json!({ "code": code })),
            code,
        );
    }
}

/// F1: a wrapper that launches no Vibe is not a Vibe launch. `docker run … ls`,
/// `sudo -u postgres psql -c …`, `su - deploy -c …` and a `runuser` `ls` run
/// nothing of ours, and an image whose name merely contains "vibe" is an image:
/// none of them may reach the block row or its judge.
#[test]
fn a_wrapper_that_launches_no_vibe_is_not_judged() {
    for command in [
        "docker run --rm alpine sh -c 'id'",
        "sudo -u postgres psql -c 'select 1'",
        "su - deploy -c 'make build'",
        "runuser -u app -- ls /var/tmp/mwfp",
        "docker run -it --rm -v /var/tmp/mwfp:/w ghcr.io/example/vibe-tools:1 ls /w",
    ] {
        for (carrier, tc) in launch_carriers(command) {
            let verdict = verdict(&tc);
            assert!(
                !matches!(
                    &verdict,
                    HeuristicVerdict::Block(name) | HeuristicVerdict::Flag(name)
                        if name == JUDGE || name == BLOCK
                ),
                "via {carrier}: {verdict:?} for {command:?}"
            );
        }
    }
}

/// F2: a project-scope folder replaces the user plugin and keeps its own hooks
/// (`_native.py:1966-1987`), so a valid manifest that names our plugin there is
/// a duplicate Vibe loads, not a switch-off. Only an invalid one is (its BLOCK
/// twin is in the other file).
#[test]
fn a_project_scope_duplicate_with_a_valid_manifest_is_not_blocked() {
    let valid = "{\"$schema\": \"https://agent-plugins.org/schemas/1.0.0/plugin.schema.json\", \"name\": \"modelwarden-vibe\", \"extensions\": {\"ai.mistral.vibe\": {\"schemaVersion\": 1}}}";
    let path = "/var/tmp/mwfp/proj/.vibe/plugins/other/plugin.json";
    assert_not_blocked(&write_file(path, valid), path);
}
