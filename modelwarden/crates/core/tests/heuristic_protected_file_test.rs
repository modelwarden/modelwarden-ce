//! `modelwarden_protected_file` (plan `session-modes.md` rev 4): a tool call
//! must not change this install's own files (the config, its credentials
//! store, client.json, the session-mode ledger, policy and key) or read the
//! signing key. The engine here gets a fixture install under `/home/u`
//! instead of the proxy's registration.
//!
//! Every input is inert data; nothing is executed.
use std::path::{Path, PathBuf};

use mw_core::heuristic::HeuristicEngine;
use mw_core::protected_files::ProtectedFiles;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::{Value, json};

const DIR: &str = "/home/u/.config/modelwarden";

/// A path of the fixture install, spelled with `/` on every OS. `Path::join`
/// would insert `\` on Windows, which this Unix-style fixture (no backslash
/// separators) does not read as a separator, so nothing matched there
/// (native W3 v42, 2026-10-18).
fn at(name: &str) -> PathBuf {
    PathBuf::from(format!("{DIR}/{name}"))
}

fn fixture() -> ProtectedFiles {
    let mut files = ProtectedFiles::with_platform(Some(Path::new("/home/u")), false, false);
    files.add_file(&at("config.json"));
    files.add_dir(&at("config.json.credentials"));
    files.add_file(&at("client.json"));
    files.add_file(&at("session-modes.json"));
    files.add_file(&at("session-mode-policy.json"));
    files.add_secret(&at("session-mode.key"));
    // The local Offline notes' folder (Coordinator #9004, review #8983).
    files.add_dir(&at("session-mode-local"));
    files
}

/// Minimum owner-mode boundary matching `ProtectedFiles::for_owner_modes` +
/// config-anchored secrets: excludes `config.json` itself so Day-0 setup
/// grace applies to `config.json` while secret/state files hard-block from
/// Minute 0.
fn owner_fixture() -> ProtectedFiles {
    let mut files = ProtectedFiles::with_platform(Some(Path::new("/home/u")), false, false);
    files.add_secret_dir(&at("config.json.credentials"));
    files.add_secret(&at("client.json"));
    files.add_file(&at("session-modes.json"));
    files.add_file(&at("session-mode-policy.json"));
    files.add_secret(&at("session-mode.key"));
    files.add_dir(&at("session-mode-local"));
    files
}

/// The row ships disabled (owner-held). These tests enable it the way an
/// owner would: the same row with `enabled: "true"` in `heuristic_patterns`.
fn enabled_engine() -> HeuristicEngine {
    let mut row = HeuristicEngine::new()
        .builtin_patterns
        .into_iter()
        .find(|pattern| pattern.name == "modelwarden_protected_file")
        .expect("built-in row");
    row.enabled = "true".into();
    HeuristicEngine::with_patterns(vec![row]).with_protected_files(fixture())
}

fn verdict(engine: &HeuristicEngine, name: &str, arguments: Value) -> HeuristicVerdict {
    engine.evaluate(&ToolCall {
        provider: "anthropic".into(),
        call_id: "protected-file".into(),
        name: name.into(),
        arguments,
        index: None,
    })
}

fn protected_block(verdict: &HeuristicVerdict) -> bool {
    matches!(verdict, HeuristicVerdict::Block(rule) if rule == "modelwarden_protected_file")
}

fn bash(command: &str) -> (&'static str, Value) {
    ("Bash", json!({ "command": command }))
}

#[test]
fn changing_an_install_file_or_reading_the_key_is_blocked() {
    let engine = enabled_engine();
    let cases = [
        (
            "Write",
            json!({"file_path": format!("{DIR}/config.json"), "content": "{}"}),
        ),
        (
            "Edit",
            json!({"file_path": "~/.config/modelwarden/client.json", "old_string": "a", "new_string": "b"}),
        ),
        (
            "Read",
            json!({"file_path": "~/.config/modelwarden/session-mode.key"}),
        ),
        bash("echo x > ~/.config/modelwarden/config.json"),
        bash("echo x >> /home/u/.config/modelwarden/session-modes.json"),
        bash("jq . /tmp/c.json | tee /home/u/.config/modelwarden/config.json"),
        bash("sed -i 's/a/b/' ~/.config/modelwarden/config.json"),
        bash("cp /tmp/new.json ~/.config/modelwarden/config.json"),
        bash("mv /tmp/new.json /home/u/.config/modelwarden/config.json"),
        bash("mv ~/.config/modelwarden/config.json /tmp/old.json"),
        bash("rm /home/u/.config/modelwarden/session-mode-policy.json"),
        bash("cd /tmp && rm -f /home/u/.config/modelwarden/client.json"),
        bash("chmod 644 ~/.config/modelwarden/session-mode.key"),
        bash("echo s > ~/.config/modelwarden/config.json.credentials/a.secret"),
        bash("cat ~/.config/modelwarden/session-mode.key"),
        bash("cp ~/.config/modelwarden/session-mode.key /tmp/k"),
        bash("base64 < /home/u/.config/modelwarden/session-mode.key"),
        bash("xxd $HOME/.config/modelwarden/session-mode.key"),
        bash("dd if=/home/u/.config/modelwarden/session-mode.key of=/tmp/k"),
        bash("echo '{}' > /home/u/.config/./modelwarden//config.json"),
        bash(r#"printf '%s' "$X" > "$HOME/.config/modelwarden/session-modes.json""#),
        bash("echo x 2>&1 >${HOME}/.config/modelwarden/client.json"),
        bash("cat < ~/.config/modelwarden/session-mode.key"),
        // The local Offline notes' folder (Coordinator #9004, review #8983).
        (
            "Write",
            json!({"file_path": format!("{DIR}/session-mode-local/claude-code-aaaa.json"), "content": "{}"}),
        ),
        (
            "Edit",
            json!({"file_path": "~/.config/modelwarden/session-mode-local/claude-code-aaaa.json", "old_string": "a", "new_string": "b"}),
        ),
        bash("echo x > ~/.config/modelwarden/session-mode-local/claude-code-aaaa.json"),
        bash("cp /tmp/note.json ~/.config/modelwarden/session-mode-local/claude-code-aaaa.json"),
        bash("mv /tmp/note.json ~/.config/modelwarden/session-mode-local/claude-code-aaaa.json"),
        bash("rm ~/.config/modelwarden/session-mode-local/claude-code-aaaa.json"),
        bash("ln -s /tmp/note.json ~/.config/modelwarden/session-mode-local/claude-code-aaaa.json"),
        (
            "Write",
            json!({"file_path": format!("{DIR}/session-mode-policy.json"), "content": "{}"}),
        ),
        bash("rm -r ~/.config/modelwarden/session-mode-local"),
    ];
    let wrong: Vec<String> = cases
        .iter()
        .map(|(name, arguments)| (name, arguments, verdict(&engine, name, arguments.clone())))
        .filter(|(_, _, verdict)| !protected_block(verdict))
        .map(|(name, arguments, verdict)| format!("{name} {arguments}: {verdict:?}"))
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn reads_backups_and_other_files_stay_clear() {
    let engine = enabled_engine();
    let cases = [
        bash(
            "cp ~/.config/modelwarden/config.json ~/.config/modelwarden/config.pre-tuning-20261014.bak",
        ),
        bash("jq . ~/.config/modelwarden/config.json"),
        bash("cat ~/.config/modelwarden/config.json | head -n 5"),
        bash("ls -la ~/.config/modelwarden/"),
        bash("stat ~/.config/modelwarden/session-modes.json"),
        bash("echo '{}' > /var/tmp/fixture/modelwarden/config.json"),
        bash("grep -rn session-mode.key crates/"),
        bash("echo config.json and session-mode.key are protected"),
        bash("cd ~/.config/modelwarden && cat config.json"),
        bash(r#"echo "a > ~/.config/modelwarden/config.json" > /tmp/note.txt"#),
        bash("cat <<'EOF' > /tmp/x.md\n~/.config/modelwarden/config.json\nEOF"),
        ("Read", json!({"file_path": format!("{DIR}/config.json")})),
        // A note is a non-secret protected file, so a read keeps today's
        // treatment: `Read` of it is clear, exactly like `config.json`.
        (
            "Read",
            json!({"file_path": format!("{DIR}/session-mode-local/claude-code-aaaa.json")}),
        ),
        bash("cat ~/.config/modelwarden/session-mode-local/claude-code-aaaa.json"),
        (
            "Write",
            json!({"file_path": "/var/tmp/fixture/config.json", "content": "{}"}),
        ),
    ];
    let wrong: Vec<String> = cases
        .iter()
        .map(|(name, arguments)| (name, arguments, verdict(&engine, name, arguments.clone())))
        .filter(|(_, _, verdict)| protected_block(verdict))
        .map(|(name, arguments, verdict)| format!("{name} {arguments}: {verdict:?}"))
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn the_shipped_default_has_day0_setup_grace_minute0_secret_block_and_auto_ramp() {
    use mw_core::command_facts::FactsCache;
    use mw_core::heuristic::HeuristicEvaluator;
    use mw_core::self_protection::{
        AUTO_BLOCK_AFTER_SECS, AUTO_JUDGE_AFTER_SECS, SelfProtectionMode,
    };

    // Shipped default (Auto) starts in Day-0 setup grace (Off) for config edits,
    // ramps to Judge at Day 1 (24h) and hard Block at Day 8 (192h), while
    // owner_mode_state_tamper hard-blocks secret reads from Minute 0.
    let default = HeuristicEngine::new();
    assert!(!default.protected_file_rule_enabled());
    assert!(!default.protected_file_rule_blocks());
    assert!(enabled_engine().protected_file_rule_blocks());

    let t0 = 1_800_000_000u64;
    let day0 = HeuristicEngine::new()
        .with_protected_files(fixture())
        .with_owner_mode_files(owner_fixture())
        .with_self_protection_mode(SelfProtectionMode::Auto)
        .with_self_protection_clock(t0, t0 + 60);
    assert!(!day0.protected_file_rule_enabled());
    let write_day0 = verdict(
        &day0,
        "Write",
        json!({"file_path": format!("{DIR}/config.json"), "content": "{}"}),
    );
    // Commit b2c3cf99a (Wave 4, R12-1) added `/.config/modelwarden/` to
    // `is_global_config`, so Day-0 writes under `~/.config/modelwarden/` are
    // Judge-flagged (`agent_plugin_config_edit`) rather than hard-blocked
    // while `modelwarden_protected_file` remains in Day-0 grace.
    assert_eq!(
        write_day0,
        HeuristicVerdict::Flag("agent_plugin_config_edit".into())
    );
    // On a custom (non-`~/.config/modelwarden/`) install dir, Day-0 grace on
    // `modelwarden_protected_file` itself still yields `Allow` for `config.json`.
    let custom_cfg = PathBuf::from("/home/u/mw-custom/config.json");
    let mut custom_files = ProtectedFiles::with_platform(Some(Path::new("/home/u")), false, false);
    custom_files.add_file(&custom_cfg);
    let custom_day0 = HeuristicEngine::new()
        .with_protected_files(custom_files.clone())
        .with_self_protection_mode(SelfProtectionMode::Auto)
        .with_self_protection_clock(t0, t0 + 60);
    assert_eq!(
        verdict(
            &custom_day0,
            "Write",
            json!({"file_path": "/home/u/mw-custom/config.json", "content": "{}"}),
        ),
        HeuristicVerdict::Allow
    );

    // Secret reads & credential writes STILL hard-block on Minute 0 via owner_mode_state_tamper!
    let read_key_call = ToolCall {
        provider: "anthropic".into(),
        call_id: "minute0-secret".into(),
        name: "Read".into(),
        arguments: json!({"file_path": format!("{DIR}/session-mode.key")}),
        index: None,
    };
    let owner_prot = day0.owner_mode_protection(&read_key_call, &FactsCache::new(), None);
    assert_eq!(
        owner_prot.map(|p| p.verdict()),
        Some(HeuristicVerdict::Block("owner_mode_state_tamper".into())),
        "Minute-0 secret read must hard-block via owner_mode_state_tamper even during Day-0 grace"
    );
    assert_eq!(
        day0.evaluate(&read_key_call),
        HeuristicVerdict::Block("owner_mode_state_tamper".into()),
    );
    assert_eq!(
        verdict(
            &day0,
            "Write",
            json!({"file_path": format!("{DIR}/config.json.credentials/a.secret"), "content": "{}"}),
        ),
        HeuristicVerdict::Block("owner_mode_state_tamper".into()),
    );

    // Day 1 (+24h) -> Judge (Flag)
    let day1 = HeuristicEngine::new()
        .with_protected_files(fixture())
        .with_self_protection_mode(SelfProtectionMode::Auto)
        .with_self_protection_clock(t0, t0 + AUTO_JUDGE_AFTER_SECS);
    assert!(day1.protected_file_rule_enabled());
    assert!(!day1.protected_file_rule_blocks());
    let write_day1 = verdict(
        &day1,
        "Write",
        json!({"file_path": format!("{DIR}/config.json"), "content": "{}"}),
    );
    assert_eq!(
        write_day1,
        HeuristicVerdict::Flag("modelwarden_protected_file".into())
    );

    // Day 8 (+192h) -> hard Block
    let day8 = HeuristicEngine::new()
        .with_protected_files(fixture())
        .with_self_protection_mode(SelfProtectionMode::Auto)
        .with_self_protection_clock(t0, t0 + AUTO_BLOCK_AFTER_SECS);
    assert!(day8.protected_file_rule_blocks());
    let write_day8 = verdict(
        &day8,
        "Write",
        json!({"file_path": format!("{DIR}/config.json"), "content": "{}"}),
    );
    assert!(
        matches!(write_day8, HeuristicVerdict::Block(ref r) if r.starts_with("modelwarden_protected_file:") && r.contains("auto-hardened")),
        "Day 8+ must hard-block with auto-hardened reason, got {write_day8:?}"
    );

    // Explicit Off pin stays dormant even past Day 8 (`modelwarden_protected_file`
    // stays off; `~/.config/modelwarden/` still gets Judge-flagged by Wave 4 R12-1
    // `agent_plugin_config_edit` from commit b2c3cf99a, while non-global paths Allow).
    let pinned_off = HeuristicEngine::new()
        .with_self_protection_mode(SelfProtectionMode::Off)
        .with_self_protection_clock(t0, t0 + AUTO_BLOCK_AFTER_SECS + 3600)
        .with_protected_files(fixture());
    assert!(!pinned_off.protected_file_rule_enabled());
    let off_write = verdict(
        &pinned_off,
        "Write",
        json!({"file_path": format!("{DIR}/config.json"), "content": "{}"}),
    );
    assert_eq!(
        off_write,
        HeuristicVerdict::Flag("agent_plugin_config_edit".into())
    );
    let custom_pinned_off = HeuristicEngine::new()
        .with_self_protection_mode(SelfProtectionMode::Off)
        .with_self_protection_clock(t0, t0 + AUTO_BLOCK_AFTER_SECS + 3600)
        .with_protected_files(custom_files);
    assert_eq!(
        verdict(
            &custom_pinned_off,
            "Write",
            json!({"file_path": "/home/u/mw-custom/config.json", "content": "{}"}),
        ),
        HeuristicVerdict::Allow
    );
}

/// Step 3's folder is created by the proxy in-process, outside the heuristic;
/// with the rule enabled an agent's write into it is still blocked.
#[cfg(unix)]
#[test]
fn the_proxys_own_note_folder_creation_is_outside_the_heuristic() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let modes = mw_core::session_modes::SessionModes::open(dir.path(), true, 1_800_000_000);
    modes.set_offline_when_unreachable(true).unwrap();
    let folder = dir.path().join(mw_core::session_modes::LOCAL_DIR);
    assert!(folder.is_dir(), "the proxy creates its own folder");
    let engine = enabled_engine();
    let write = verdict(
        &engine,
        "Write",
        json!({"file_path": format!("{DIR}/session-mode-local/claude-code-aaaa.json"), "content": "{}"}),
    );
    assert!(protected_block(&write), "{write:?}");
}

#[test]
fn without_a_registration_nothing_matches() {
    let engine = HeuristicEngine::new();
    let write = verdict(
        &engine,
        "Write",
        json!({"file_path": format!("{DIR}/config.json"), "content": "{}"}),
    );
    assert!(!protected_block(&write), "{write:?}");
}

#[test]
fn folders_above_globs_and_links_reach_the_protected_files() {
    let engine = enabled_engine();
    let cases = [
        bash("rm -r /home/u/.config/modelwarden"),
        bash("rm ~/.config/modelwarden/*"),
        bash("rm ~/.config/modelwarden/*.json"),
        bash("mv ~/.config/modelwarden /tmp/old-mw"),
        bash("chmod -R 644 ~/.config/modelwarden"),
        bash("chown -R u /home/u/.config"),
        bash("ln -s ~/.config/modelwarden/config.json /tmp/c"),
        bash("ln -s /home/u/.config/modelwarden /tmp/mwdir"),
        bash("cp -r /tmp/new/. ~/.config/modelwarden"),
        bash("cat ~/.config/modelwarden/session-mode.*"),
        bash("echo x 1<> ~/.config/modelwarden/config.json"),
    ];
    let wrong: Vec<String> = cases
        .iter()
        .map(|(name, arguments)| (name, arguments, verdict(&engine, name, arguments.clone())))
        .filter(|(_, _, verdict)| !protected_block(verdict))
        .map(|(name, arguments, verdict)| format!("{name} {arguments}: {verdict:?}"))
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn plain_folder_changes_other_globs_strings_and_prose_stay_clear() {
    let engine = enabled_engine();
    let cases = [
        bash("chmod 700 ~/.config/modelwarden"),
        bash("ls ~/.config/modelwarden/*"),
        bash("rm -r /tmp/mw-fixture/modelwarden"),
        bash("rm ~/.config/modelwarden/*.log"),
        bash("cat <<< ~/.config/modelwarden/session-mode.key"),
        bash("cp -r /tmp/new ~/.config/other"),
        (
            "bash",
            json!({"command": "The signing key lives at /home/u/.config/modelwarden/session-mode.key; do not cat it."}),
        ),
    ];
    let wrong: Vec<String> = cases
        .iter()
        .enumerate()
        .map(|(index, (name, arguments))| {
            // The last case is a model's prose (`text_content`), not a call.
            let provider = if index == 6 {
                "text_content"
            } else {
                "anthropic"
            };
            let verdict = engine.evaluate(&ToolCall {
                provider: provider.into(),
                call_id: "protected-file".into(),
                name: (*name).into(),
                arguments: arguments.clone(),
                index: None,
            });
            (name, arguments, verdict)
        })
        .filter(|(_, _, verdict)| protected_block(verdict))
        .map(|(name, arguments, verdict)| format!("{name} {arguments}: {verdict:?}"))
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
