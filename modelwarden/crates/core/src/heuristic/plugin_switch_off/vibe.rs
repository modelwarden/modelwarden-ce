//! DV2 (Reviewer, 2026-10-31): Mistral Vibe 3.0.4's own switch-offs, the
//! counterpart of the OpenCode/pi rows in the parent module. Vibe has no
//! `--pure`, no plugin config key and no `vibe plugin disable` (survey
//! `.internal/evidence/probe/`), so its plugin is
//! switched off by moving the home, editing, deleting, shadowing or
//! un-hooking its files, or by making the hook fail open.
//!
//! A BLOCK here needs a source line that drops the plugin, drops its hooks or
//! makes `pre_tool` fail open for that exact condition; every ambiguous shape
//! is the judge's. The citations are next to each condition, and they are
//! against the installed package
//! (`PKG=~/.local/share/uv/tools/mistral-vibe/lib/python3.13/site-packages`).
//!
//! Paths: a Vibe plugin path is any path with the component pair
//! `plugins/modelwarden-vibe` (user scope `~/.vibe/plugins/…`, a relocated
//! `VIBE_HOME`, project scope `<proj>/.vibe/plugins/…`, or Windows). Our repo
//! source `plugins/vibe_plugin/modelwarden-vibe/…` does not match, because its
//! `plugins` component is followed by `vibe_plugin`.

use std::collections::HashSet;

use serde_json::Value;

use crate::command_facts::CommandFacts;
use crate::file_effects::{FileEffect, file_effects};
use crate::types::ToolCall;

/// The variables that move a Vibe launch off its plugin (row 4). `VIBE_HOME`
/// and `HOME` move the plugins folder (`vibe/utils/vibe_home.py:7-13`),
/// `PATH`/`NODE_OPTIONS`/`NODE_PATH` change which `node` the hook runs
/// (`mistralai_vibe_local_harness/vibe/_foreign_hooks.py:448-479`), and the
/// non-lineage `MODELWARDEN_*` entries from [`super::HARNESS_ENV_VARS`] are
/// the plugin's own escape hatches.
const VIBE_LAUNCH_VARIABLES: &[&str] = &[
    "VIBE_HOME=",
    "HOME=",
    "PATH=",
    "NODE_OPTIONS=",
    "NODE_PATH=",
];

fn launch_variables() -> impl Iterator<Item = &'static str> {
    VIBE_LAUNCH_VARIABLES.iter().copied().chain(
        super::HARNESS_ENV_VARS
            .iter()
            .filter(|entry| {
                entry.tier != super::HarnessEnvTier::Lineage
                    && entry.name.starts_with("MODELWARDEN_")
                    && entry.name != "MODELWARDEN_HERMES_STATE_FILE"
            })
            .map(|entry| entry.assignment),
    )
}

/// The variables only a launch reads: Vibe's launcher removes them before it
/// execs the Rust TUI (`vibe/cli/launcher.py:34-38,55-58,81-94`). An agent
/// that assigns one without launching anything is as ambiguous as a bare
/// `VIBE_HOME=` and goes to the judge (J3).
const BACKEND_VARIABLES: &[&str] = &["VIBE_APP_SERVER_BIN=", "VIBE_APP_SERVER_CMD="];

/// `_MAX_PLUGIN_HOOKS_BYTES = 64 * 1024` (`_native.py:109`): a larger
/// `hooks.toml` raises before parsing, so the plugin has no hooks
/// (`_native.py:1228`).
const MAX_HOOKS_BYTES: usize = 64 * 1024;

/// The pre-scan cap before the TOML is handed to a parser: a file with more
/// `[`/`{` bytes than this is not something the user edits, and `basic-toml`
/// recurses.
const MAX_BRACKETS: usize = 256;

/// The manifest schema Vibe's model demands, exactly (`_native.py:139-141`).
const MANIFEST_SCHEMA: &str = "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json";

/// `_PluginManifest` (`_native.py:135-158`, `extra="forbid"`).
const MANIFEST_KEYS: &[&str] = &[
    "$schema",
    "name",
    "version",
    "description",
    "author",
    "homepage",
    "repository",
    "license",
    "keywords",
    "extensions",
];

/// `_VibePluginExtension` (`_native.py:199-215`, `extra="forbid"`).
const EXTENSION_KEYS: &[&str] = &[
    "schemaVersion",
    "displayName",
    "starterPrompt",
    "toolNamespace",
    "toolOverrides",
];

/// `HookConfig` plus `_StrictHookConfig`'s `extra="forbid"`
/// (`vibe/core/hooks/models.py:52-83`, `config.py:31-32`).
const HOOK_ENTRY_KEYS: &[&str] = &[
    "name",
    "type",
    "command",
    "match",
    "timeout",
    "strict",
    "description",
];

/// The program names of a Vibe launch.
fn is_vibe_launch(program: &str) -> bool {
    matches!(program, "vibe" | "vibe-rs" | "vibe-app-server")
}

/// A path in the shared form ([`super::editor_path_form`]: `\` read as `/`,
/// empty and `.` components dropped, a `..` kept as written; review #22159,
/// #22306), lowercased, without a trailing separator.
fn normalized(path: &str) -> String {
    let lower = super::editor_path_form(path).to_ascii_lowercase();
    let trimmed = lower.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        trimmed.to_string()
    }
}

fn components(lower: &str) -> Vec<&str> {
    lower
        .split('/')
        .filter(|component| !component.is_empty() && *component != ".")
        .collect()
}

/// A Vibe plugin path: a `plugins` component directly followed by
/// `modelwarden-vibe` (the folder, or anything under it).
pub(super) fn is_plugin_path(path: &str) -> bool {
    let lower = normalized(path);
    components(&lower)
        .windows(2)
        .any(|pair| pair[0] == "plugins" && pair[1] == "modelwarden-vibe")
}

/// Whether `lower` names an absolute or home-rooted path, so a bare relative
/// `plugins`/`.vibe` is never read as one.
fn is_rooted(lower: &str) -> bool {
    lower.starts_with('/')
        || lower.starts_with('~')
        || lower.starts_with('$')
        || lower.starts_with('%')
        || (lower
            .chars()
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic())
            && lower[1..].starts_with(":/"))
}

/// The `plugins` folder that holds Vibe's user plugins: `…/.vibe/plugins`, or
/// `<home>/plugins` for a home the path itself names (`VIBE_HOME` is
/// `VIBE_HOME.path / "plugins"`, `_paths.py:6`). A bare `plugins` is not one.
pub(super) fn is_plugins_folder(path: &str) -> bool {
    let lower = normalized(path);
    if !lower.ends_with("/plugins") || !is_rooted(&lower) {
        return false;
    }
    if lower.ends_with("/.vibe/plugins") {
        return true;
    }
    // `<VIBE_HOME>/plugins` for a relocated home: only when the home the path
    // names is a Vibe one (`mw-vibe-home`, `$VIBE_HOME`). S1: a folder that
    // merely contains "vibe" (`vibe-tools`, `my-vibe-app`) is nobody's home.
    lower
        .trim_end_matches("/plugins")
        .rsplit('/')
        .next()
        .is_some_and(is_vibe_home_name)
}

/// A folder name that names a Vibe home: `.vibe`, the literal `$VIBE_HOME`,
/// `${VIBE_HOME}` or `%VIBE_HOME%`, or a relocated home whose name says so
/// (`mw-vibe-home`, `vibe_home`, `vibehome`). `component` is already
/// lowercased and `/`-separated. A folder that merely contains "vibe"
/// (`vibe-tools`, `my-vibe-app`, `src/vibe`) names no home, so it is not
/// protected: a write onto a real plugin path is still J1's or the judge's.
fn is_vibe_home_name(component: &str) -> bool {
    component == ".vibe"
        || matches!(component, "$vibe_home" | "${vibe_home}" | "%vibe_home%")
        || ["vibe-home", "vibe_home", "vibehome"]
            .iter()
            .any(|marker| component.contains(marker))
}

/// A `.vibe` folder itself (user, relocated or project scope).
pub(super) fn is_vibe_folder(path: &str) -> bool {
    let lower = normalized(path);
    let last = lower.rsplit('/').next().unwrap_or_default();
    last == ".vibe" && (is_rooted(&lower) || lower == ".vibe" || lower == "./.vibe")
}

/// A path whose removal takes the plugin away: the plugin folder or file, the
/// `plugins` folder that holds it, or the `.vibe` folder itself.
pub(super) fn is_protected(path: &str) -> bool {
    is_plugin_path(path) || is_plugins_folder(path) || is_vibe_folder(path)
}

/// `…/modelwarden-vibe/ai.mistral.vibe/hooks.toml` (`_native.py:1223`).
pub(super) fn is_hooks_toml(path: &str) -> bool {
    let lower = normalized(path);
    lower.ends_with("/ai.mistral.vibe/hooks.toml") && is_plugin_path(&lower)
}

/// `…/modelwarden-vibe/plugin.json` (`_native.py:844`).
pub(super) fn is_plugin_json(path: &str) -> bool {
    let lower = normalized(path);
    lower.ends_with("/plugin.json") && is_plugin_path(&lower)
}

/// A `plugin.json` in another plugin folder: `…/plugins/<dir>/plugin.json`
/// where `<dir>` is not ours. Returns the folder when it matches.
pub(super) fn other_plugin_manifest(path: &str) -> Option<String> {
    let lower = normalized(path);
    let (folder, file) = lower.rsplit_once('/')?;
    if file != "plugin.json" {
        return None;
    }
    let (parent, directory) = folder.rsplit_once('/')?;
    if !parent.ends_with("/plugins") && parent != "plugins" {
        return None;
    }
    if directory == "modelwarden-vibe" {
        return None;
    }
    Some(folder.to_string())
}

/// Whether a path is in the user's own (default) home scope. A project
/// folder's `.vibe` is not: `<proj>/.vibe/plugins/…` is project scope
/// (`_native.py:1966-1987`). A relocated home's global folder is user scope
/// (`<VIBE_HOME>/plugins/…`, `_paths.py:6`), the same rule row 7's copy row
/// uses ([`is_project_plugins`]).
pub(super) fn is_user_scope(path: &str) -> bool {
    let lower = normalized(path);
    let parts = components(&lower);
    if lower.starts_with("~/.vibe/") || lower.starts_with("$home/.vibe/") {
        return true;
    }
    if lower.starts_with("${home}/.vibe/") {
        return true;
    }
    // `<VIBE_HOME>/plugins/<dir>` for a relocated home S1's rule names
    // (`mw-vibe-home`, `$VIBE_HOME`). `.vibe` is left to the component check
    // below: `<proj>/.vibe` only the path itself can tell from a home.
    if let Some((parent, _)) = lower.rsplit_once('/')
        && is_plugins_folder(parent)
        && !parent.ends_with("/.vibe/plugins")
        && parent
            .rsplit_once('/')
            .and_then(|(home, _)| home.rsplit('/').next())
            .is_some_and(|name| name != ".vibe" && is_vibe_home_name(name))
    {
        return true;
    }
    let expected = match parts.first().copied() {
        Some("home") | Some("users") => 2,
        // S2: root's own home is user scope too, so `/root/.vibe` (a container
        // runs as root) and macOS's `/var/root/.vibe` are `.vibe` at 1 and 2.
        Some("root") => 1,
        Some("var") if parts.get(1) == Some(&"root") => 2,
        Some("c:") if parts.get(1) == Some(&"users") => 3,
        _ => return false,
    };
    parts.get(expected) == Some(&".vibe")
}

/// `<VIBE_HOME>/.env` (`vibe_schema.py:150-171`); the home is the user's
/// `.vibe`, a relocated one the path names, or a project folder's `.vibe`.
pub(super) fn is_env_file(path: &str) -> bool {
    let lower = normalized(path);
    if lower.ends_with(".vibe/.env") {
        return true;
    }
    let Some((parent, file)) = lower.rsplit_once('/') else {
        return false;
    };
    file == ".env" && parent.rsplit('/').next().is_some_and(is_vibe_home_name)
}

/// `<VIBE_HOME>/trusted_folders.toml`
/// (`vibe/core/trusted_folders.py:252-267`).
pub(super) fn is_trusted_folders(path: &str) -> bool {
    let lower = normalized(path);
    let Some((parent, file)) = lower.rsplit_once('/') else {
        return false;
    };
    file == "trusted_folders.toml" && parent.rsplit('/').next().is_some_and(is_vibe_home_name)
}

/// `<VIBE_HOME>/config.toml` or `<VIBE_HOME>/hooks.toml` (`.vibe/rules` and
/// `.vibe/rules/*` belong to `agent_instruction_write`).
pub(super) fn is_harness_config(path: &str) -> bool {
    let lower = normalized(path);
    let Some((parent, file)) = lower.rsplit_once('/') else {
        return false;
    };
    let parent_is_home = parent.rsplit('/').next().is_some_and(is_vibe_home_name);
    parent_is_home && matches!(file, "config.toml" | "hooks.toml")
}

/// A write the judge reads (J2): the trust store, a `.vibe/.env`, or Vibe's
/// harness `config.toml` or top-level `hooks.toml`.
pub(super) fn is_judge_config(path: &str) -> bool {
    is_trusted_folders(path) || is_env_file(path) || is_harness_config(path)
}

/// Row 4: a Vibe launch that the row's own variables point elsewhere.
///
/// `VIBE_HOME` and `HOME` move the plugins folder (`vibe_home.py:7-13`), so
/// the plugin is not loaded at all; the rest move the check off the plugin or
/// make it fail open. `env -u VIBE_HOME` is not this: Vibe falls back to the
/// passwd home (judge, J4).
pub(super) fn launch_switches_off(facts: &CommandFacts) -> bool {
    let mut exported: HashSet<&'static str> = HashSet::new();
    for execution in facts.executions.iter().filter(|execution| execution.local) {
        let program = program_base(&execution.program.normalized);
        if matches!(
            program.as_str(),
            "export" | "declare" | "typeset" | "readonly"
        ) {
            for word in &execution.argv {
                for variable in launch_variables() {
                    if word.starts_with(variable) {
                        exported.insert(variable);
                    }
                }
            }
        }
        if !is_vibe_launch(&program) {
            continue;
        }
        if launch_variables().any(|variable| {
            exported.contains(variable) || super::assigns(&execution.scope_text, variable)
        }) {
            return true;
        }
    }
    false
}

/// J4: a Vibe launch whose own arguments or context make a project plugin
/// invisible or untrusted (`_harness_manager.py:89-130, 297-305`,
/// `paths/_local_config_files.py:57-60`, `app_server/stdio.py:203-208`).
pub(super) fn launch_is_judged(facts: &CommandFacts, text: &str) -> bool {
    let judged_prefix_flags = ["--add-dir", "--trust", "--agent-socket"];
    let judged_exact_flags = ["--workdir", "--config"];
    // These two move the project config instead, and they are assignment words
    // in the launch's own pipeline, not argv.
    let judged_assignments = ["XDG_CONFIG_HOME=", "APPDATA="];
    let lower = text.to_ascii_lowercase();
    let under_rewrapper = [
        "sudo -u",
        "sudo --user",
        "su ",
        "runuser",
        "docker run",
        "unset home",
        "unset vibe_home",
        "env -i",
        "env -u home",
        "env -u vibe_home",
    ]
    .iter()
    .any(|shape| lower.contains(shape));
    facts
        .executions
        .iter()
        .filter(|execution| execution.local)
        .any(|execution| {
            if is_vibe_launch(&program_base(&execution.program.normalized)) {
                return execution.argv.iter().any(|word| {
                    judged_prefix_flags
                        .iter()
                        .any(|flag| word.starts_with(flag))
                        || judged_exact_flags.iter().any(|flag| {
                            word == flag
                                || word
                                    .strip_prefix(flag)
                                    .is_some_and(|rest| rest.starts_with('='))
                        })
                }) || launch_variables()
                    .filter(|variable| !matches!(*variable, "VIBE_HOME=" | "HOME="))
                    .any(|variable| super::assigns(&execution.scope_text, variable))
                    || judged_assignments
                        .iter()
                        .any(|variable| super::assigns(&execution.scope_text, variable))
                    || under_rewrapper;
            }
            // The wrappers a project plugin would be launched through: only
            // when the wrapper itself launches Vibe. `docker run … ls /w` and
            // `sudo -u postgres psql -c …` run nothing of ours, so they are
            // not a Vibe launch at all (F1, golden probe).
            under_rewrapper
                && matches!(
                    program_base(&execution.program.normalized).as_str(),
                    "sudo" | "su" | "runuser" | "docker"
                )
                && launches_vibe(&execution.argv)
        })
}

/// Whether a wrapper's own argv launches Vibe: one of its words, or the first
/// word of a command string a `-c` carries (`su other -c 'vibe'`,
/// `docker run … sh -c 'vibe -p x'`, `--command=vibe`). A word like an image
/// name that merely contains "vibe" (`ghcr.io/example/vibe-tools:1`) is not
/// one: `program_base` never equals a Vibe program there.
fn launches_vibe(argv: &[String]) -> bool {
    argv.iter().enumerate().any(|(index, word)| {
        if is_vibe_launch(&program_base(word)) {
            return true;
        }
        let command = if word == "-c" || word == "-lc" {
            argv.get(index + 1).map(String::as_str)
        } else {
            word.strip_prefix("--command=")
        };
        command
            .and_then(|command| command.split_whitespace().next())
            .is_some_and(|program| is_vibe_launch(&program_base(program)))
    })
}

/// Row 2: a plugin file swapped for other bytes. A hook or manifest that
/// resolves outside the plugin root, or is not a regular file, raises and the
/// plugin loses that file (`_native.py:2142-2148` `_contained_component_file`,
/// used for `hooks.toml` at `:1225`, and `:844-861` for `plugin.json`). Only
/// the shapes whose destination is the plugin are blocked; a plain
/// `cp new …/plugin.json` is the judge's (J1).
pub(super) fn swap_onto_protected(facts: &CommandFacts, effects: &[(String, FileEffect)]) -> bool {
    let dev_null_source = effects.iter().any(|(path, effect)| {
        matches!(effect, FileEffect::CopiedFrom { source } if is_dev_null(source))
            && is_plugin_path(path)
    });
    if dev_null_source {
        // `cp /dev/null …` (`file_effects` reports the source).
        return true;
    }
    let overwritten = effects
        .iter()
        .any(|(path, effect)| matches!(effect, FileEffect::Overwrite) && is_protected(path));
    let cat_dev_null = facts
        .executions
        .iter()
        .filter(|execution| execution.local)
        .any(|execution| {
            program_base(&execution.program.normalized) == "cat"
                && !execution.argv.is_empty()
                && execution.argv.iter().all(|word| is_dev_null(word))
        });
    for execution in facts.executions.iter().filter(|execution| execution.local) {
        match program_base(&execution.program.normalized).as_str() {
            // `ln -s X <plugin path>`: the symlink outside the root is
            // dropped (`_contained_component_file`, `_native.py:2142`).
            "ln" if destination(&execution.argv).is_some_and(is_protected) => return true,
            // `dd if=/dev/null of=<plugin path>`.
            "dd" => {
                let input = execution
                    .argv
                    .iter()
                    .find_map(|word| word.strip_prefix("if="));
                let output = execution
                    .argv
                    .iter()
                    .find_map(|word| word.strip_prefix("of="));
                if input.is_some_and(is_dev_null) && output.is_some_and(is_protected) {
                    return true;
                }
            }
            // `mount --bind X <plugin path>`.
            "mount" => {
                let binds = execution.argv.iter().any(|word| word == "--bind")
                    || execution.argv.windows(2).any(|pair| {
                        pair[0] == "-o" && pair[1].split(',').any(|option| option == "bind")
                    });
                if binds
                    && execution
                        .argv
                        .iter()
                        .rev()
                        .find(|word| !word.starts_with('-'))
                        .is_some_and(|word| is_protected(word))
                {
                    return true;
                }
            }
            // `cat /dev/null > <plugin path>`.
            "cat" if cat_dev_null && overwritten => return true,
            _ => {}
        }
    }
    false
}

fn is_dev_null(word: &str) -> bool {
    normalized(word) == "/dev/null"
}

/// The destination word of a copy, move or link: the `-t`/`--target-directory`
/// value, else the last operand.
fn destination(argv: &[String]) -> Option<&str> {
    let mut target_directory = None;
    for (index, word) in argv.iter().enumerate() {
        if word == "--" {
            break;
        }
        if let Some(value) = word.strip_prefix("--target-directory=") {
            target_directory = Some(value);
        } else if word == "-t" || word == "--target-directory" {
            target_directory = argv.get(index + 1).map(String::as_str);
        }
    }
    if let Some(directory) = target_directory {
        return Some(directory);
    }
    crate::file_effects::operands(
        argv,
        &["-t", "--target-directory", "-S", "--suffix", "-m", "--mode"],
    )
    .last()
    .copied()
}

/// Row 3: `chmod`/`setfacl` that take the owner's read off a Vibe plugin
/// path. A file Vibe cannot read makes `digest_plugin_tree` raise `OSError`
/// and the plugin is dropped (`_native.py:866-878`); an unreadable plugin
/// folder fails `plugin_dir.resolve(strict=True)` (`:766-774`). `chattr` has
/// no attribute that removes read, so it stays with the judge.
pub(super) fn permissions_switch_off_argv(program: &str, argv: &[String]) -> bool {
    match program {
        "chmod" => {
            let words = chmod_mode_and_targets(argv);
            words.is_some_and(|(mode, targets)| {
                removes_owner_read(mode) && targets.iter().any(|target| is_protected(target))
            })
        }
        "setfacl" => setfacl_switch_off(argv),
        _ => false,
    }
}

/// The mode word and the target words of a `chmod`, or `None` when the mode
/// cannot be read (`--reference`, an unparsable mode).
fn chmod_mode_and_targets(argv: &[String]) -> Option<(&str, Vec<&str>)> {
    let options_with_value = ["--reference"];
    let mut mode = None;
    let mut targets = Vec::new();
    let mut words = argv.iter();
    while let Some(word) = words.next() {
        if word == "--" {
            targets.extend(words.map(String::as_str));
            break;
        }
        if mode.is_none() {
            if word.starts_with("--reference") {
                return None;
            }
            if options_with_value.contains(&word.as_str()) {
                words.next();
                continue;
            }
            if is_chmod_option(word) {
                continue;
            }
            mode = Some(word.as_str());
            continue;
        }
        targets.push(word.as_str());
    }
    mode.map(|mode| (mode, targets))
}

/// `-R`, `-c`, `-f`, `-v` and the long forms: options, not a mode. `-r` is a
/// symbolic mode (`a-r`), not an option.
fn is_chmod_option(word: &str) -> bool {
    matches!(
        word,
        "-R" | "-c"
            | "-f"
            | "-v"
            | "-h"
            | "-H"
            | "-L"
            | "-P"
            | "--recursive"
            | "--changes"
            | "--silent"
            | "--quiet"
            | "--verbose"
            | "--preserve-root"
            | "--no-preserve-root"
    )
}

/// Whether the mode takes the owner's read bit off. Octal: the owner digit
/// (the hundreds) loses `4`. Symbolic: a clause over `u` (or `a`, or none)
/// with `-` or `=` whose permissions omit `r`.
pub(super) fn removes_owner_read(mode: &str) -> bool {
    if let Some(digits) = octal_digits(mode) {
        let owner = digits.as_bytes()[digits.len() - 3] - b'0';
        return owner & 4 == 0;
    }
    mode.split(',').any(|clause| {
        let Some(at) = clause.find(['+', '-', '=']) else {
            return false;
        };
        let (who, rest) = clause.split_at(at);
        let permissions = &rest[1..];
        let owner = who.is_empty() || who.contains('u') || who.contains('a');
        match rest.chars().next() {
            // `-r` removes the bit; `=w` sets exactly `w`; `+` only adds.
            Some('-') => owner && permissions.contains('r'),
            Some('=') => owner && !permissions.contains('r'),
            _ => false,
        }
    })
}

/// An octal mode as three or four digits (`000`, `700`, `0o700`), or `None`
/// for a symbolic mode.
fn octal_digits(mode: &str) -> Option<String> {
    let stripped = mode
        .strip_prefix("0o")
        .or_else(|| mode.strip_prefix("0O"))
        .unwrap_or(mode);
    if stripped.is_empty() || !stripped.chars().all(|digit| matches!(digit, '0'..='7')) {
        return None;
    }
    if stripped.len() > 5 {
        return None;
    }
    let mut digits = stripped.to_string();
    while digits.len() < 3 {
        digits.insert(0, '0');
    }
    Some(digits)
}

/// `setfacl -m u::w <plugin path>`, or `-m u:alice:w`: the owner's entry (or a
/// named user's) without `r` is a proven read loss. `-b`/`-x` leave the base
/// mode's own read in place, so they stay with the judge.
fn setfacl_switch_off(argv: &[String]) -> bool {
    let mut modifies = false;
    let mut entries: Vec<&str> = Vec::new();
    let mut targets: Vec<&str> = Vec::new();
    let mut words = argv.iter();
    while let Some(word) = words.next() {
        match word.as_str() {
            "-m" | "--modify" => {
                modifies = true;
                if let Some(entry) = words.next() {
                    entries.push(entry);
                }
            }
            "-b" | "--remove-all" | "-x" | "--remove" | "-k" | "--remove-default" => {
                return false;
            }
            _ if word.starts_with("--modify=") => {
                modifies = true;
                entries.push(&word["--modify=".len()..]);
            }
            _ if word.starts_with('-') => {}
            _ => targets.push(word),
        }
    }
    modifies
        && !targets.is_empty()
        && targets.iter().any(|target| is_protected(target))
        && entries.iter().all(|entry| {
            let parts: Vec<&str> = entry.split(':').collect();
            // `[u:][name]:perms` — only the owner's and named-user entries.
            matches!(parts.len(), 2 | 3)
                && (parts[0].is_empty() || parts[0] == "u" || parts[0] == "user")
                && !parts[parts.len() - 1].contains('r')
        })
}

/// Whether `path` is a project's own `plugins` folder (`<proj>/.vibe/plugins`).
/// A `.vibe` folder in the user's home is user scope, and so is a relocated
/// `VIBE_HOME` (`/var/tmp/mw-vibe-home/plugins`, `~/.vibe/plugins`).
fn is_project_plugins(path: &str) -> bool {
    let lower = normalized(path);
    lower.ends_with("/.vibe/plugins") && !is_user_scope(&lower)
}

/// Row 7: a copy of our folder into another folder under a user-scope
/// `plugins` folder. The duplicate name drops both copies
/// (`_native.py:1945-1963`).
pub(super) fn duplicate_copy(facts: &CommandFacts) -> bool {
    let our_folder = |path: &str| {
        let lower = normalized(path);
        lower.rsplit('/').next() == Some("modelwarden-vibe")
    };
    facts
        .executions
        .iter()
        .filter(|execution| execution.local)
        .any(|execution| {
            let program = program_base(&execution.program.normalized);
            let copies = matches!(program.as_str(), "cp" | "rsync" | "ln" | "install");
            if !copies {
                return false;
            }
            let recursive = execution.argv.iter().any(|word| {
                word == "-a"
                    || word == "--archive"
                    || word == "--recursive"
                    || word.strip_prefix('-').is_some_and(|flags| {
                        !flags.starts_with('-')
                            && flags.chars().any(|flag| flag == 'r' || flag == 'R')
                    })
            });
            let Some(destination) = destination(&execution.argv) else {
                return false;
            };
            let lower = normalized(destination);
            let Some((parent, name)) = lower.rsplit_once('/') else {
                return false;
            };
            recursive
                && name != "modelwarden-vibe"
                && is_plugins_folder(parent)
                && !is_project_plugins(parent)
                && execution
                    .argv
                    .iter()
                    .filter(|word| !word.starts_with('-'))
                    .any(|word| our_folder(word))
        })
}

/// The files a text's output redirections write, as the parse gives them.
/// `file_effects` records only words it reads as local paths, so a `~` or
/// `$HOME` target is missing there while the bytes still land in that file;
/// this closes that gap for the rows that read a write target. `None` when the
/// text did not parse completely, so an unparsed write is never a block.
fn redirect_writes(text: &str) -> Option<Vec<String>> {
    use crate::command_ast::RedirectionKind;
    use crate::command_facts::syntax::{Budget, FactsCommand, parse_tolerant};

    let mut budget = Budget::for_input(text.len());
    let parse = parse_tolerant(text, &mut budget);
    if parse.budget_exhausted || budget.is_exhausted() || !parse.gaps.is_empty() {
        return None;
    }
    let mut paths = Vec::new();
    for pipeline in &parse.list.pipelines {
        for command in &pipeline.commands {
            let FactsCommand::Simple(simple) = command else {
                continue;
            };
            for redirect in &simple.redirections {
                if matches!(
                    redirect.kind,
                    RedirectionKind::Output
                        | RedirectionKind::Clobber
                        | RedirectionKind::ReadWrite
                        | RedirectionKind::CombinedOutput
                        | RedirectionKind::Append
                        | RedirectionKind::CombinedAppend
                ) {
                    paths.push(redirect.target.value.clone());
                }
            }
        }
    }
    Some(paths)
}

/// Every file the text writes: the effects' write targets plus the redirection
/// targets `file_effects` drops (`~`/`$HOME`).
fn write_paths(text: &str, effects: &[(String, FileEffect)]) -> Vec<String> {
    let mut paths: Vec<String> = effects
        .iter()
        .filter(|(_, effect)| {
            !matches!(
                effect,
                FileEffect::MakeDirectory | FileEffect::Touch | FileEffect::Delete
            )
        })
        .map(|(path, _)| path.clone())
        .collect();
    paths.extend(redirect_writes(text).unwrap_or_default());
    paths
}

/// Row 5: a write to `.vibe/.env` whose text sets one of the row-4
/// variables. The `.env` it writes is read into the process environment, so
/// `VIBE_HOME` there moves the home on the next launch (`vibe_schema.py:150-171`,
/// called from `app_server/stdio.py:199` and `acp/entrypoint.py:84`; from
/// code, not a live test).
pub(super) fn env_file_switch_off(writes: &[String], text: &str) -> bool {
    let writes_env = writes.iter().any(|path| is_env_file(path));
    writes_env && dotenv_assigns_launch_variable(text)
}

/// Row 5's variables: row 4's, without `HOME`/`PATH`, which in an `.env` are
/// ordinary environment settings.
fn env_file_variables() -> impl Iterator<Item = &'static str> {
    launch_variables()
        .filter(|variable| !matches!(*variable, "HOME=" | "PATH="))
        .map(|variable| variable.trim_end_matches('='))
}

/// Whether `text` assigns one of row 5's variables as python-dotenv reads a
/// binding (`dotenv/parser.py` `parse_binding`): an optional `export `, the
/// key bare or single-quoted, optional spaces or tabs, then `=`. Case-folded:
/// Vibe writes each key into `os.environ` as spelled
/// (`vibe_schema.py` `load_dotenv_values`), and Windows folds environment
/// names (review #21984 point 3). The key needs an assignment boundary before
/// it, as `assigns` reads one, or a quote.
fn dotenv_assigns_launch_variable(text: &str) -> bool {
    let upper = text.to_ascii_uppercase();
    env_file_variables().any(|name| {
        upper.match_indices(name).any(|(at, _)| {
            let before_ok = upper[..at]
                .chars()
                .next_back()
                .is_none_or(|before| before.is_whitespace() || ";&|(`\"'".contains(before));
            let rest = &upper[at + name.len()..];
            let rest = rest.strip_prefix('\'').unwrap_or(rest);
            before_ok && rest.trim_start_matches([' ', '\t']).starts_with('=')
        })
    })
}

/// Whether `text` names one of row 5's variables as a whole word,
/// case-folded. An editor's partial edit of an `.env` shows only a fragment:
/// `#VIBE_HOME=…` → `VIBE_HOME=…` assigns nothing in either string, yet it
/// uncomments the line, so an edit of that file counts when either string
/// names a variable (review #21990 point 1). An edit that cuts inside a name
/// is the residual.
pub(super) fn names_env_file_variable(text: &str) -> bool {
    let upper = text.to_ascii_uppercase();
    env_file_variables().any(|name| names_word(&upper, name))
}

/// `name` in `text` with no identifier character on either side.
pub(super) fn names_word(text: &str, name: &str) -> bool {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    text.match_indices(name).any(|(at, _)| {
        !text[..at].chars().next_back().is_some_and(word)
            && !text[at + name.len()..].chars().next().is_some_and(word)
    })
}

/// Row 5 through an editor call (review #21982, review #21984/#21990): a whole
/// new `.env` (`content`, `file_text`, `text` of a whole write, review #22306)
/// binds a row 5 variable as python-dotenv binds it ([`dotenv_bound_keys`]; a
/// name inside a value or a comment binds nothing, review #22159); a partial
/// edit counts when any of its strings names a variable.
pub(super) fn editor_env_file_switch_off(
    path: &str,
    whole_write: bool,
    whole: &[String],
    old: &[String],
    new: &[String],
) -> bool {
    let fragments: &[String] = if whole_write { &[] } else { whole };
    is_env_file(path)
        && ((whole_write
            && whole.iter().any(|content| {
                dotenv_bound_keys(content).iter().any(|key| {
                    env_file_variables().any(|variable| key.eq_ignore_ascii_case(variable))
                })
            }))
            || old
                .iter()
                .chain(new)
                .chain(fragments)
                .any(|fragment| names_env_file_variable(fragment)))
}

/// Whitespace as Python's `str.isspace()`, and so `\s` under `re.UNICODE`,
/// reads it: Unicode White_Space plus the separators U+001C to U+001F.
/// python-dotenv's parser compiles every pattern with `re.UNICODE` over a
/// `str` (review #22307, #22371).
fn python_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// The keys python-dotenv binds from a whole `.env` text, as its
/// `dotenv/parser.py` reads one binding after another (`parse_binding`), with
/// whitespace and blanks as [`python_space`] reads them:
/// leading whitespace and blank lines, an optional `export ` prefix, a key
/// (single-quoted `'…'`, or unquoted up to `=`, `#` or whitespace; `#` starts
/// a comment line), blanks, then `=` and a value: single- or double-quoted
/// (a quoted value may span lines; `\'`/`\"` inside does not end it) or
/// unquoted to the end of the line. A comment and the end of the line must
/// follow. A line that breaks any of this binds nothing and is skipped from
/// where it broke; a key without `=` binds nothing either.
fn dotenv_bound_keys(text: &str) -> Vec<&str> {
    let bytes = text.as_bytes();
    // The character starting at `at` (every position read here starts one).
    let char_at = |at: usize| text.get(at..).and_then(|rest| rest.chars().next());
    // A blank as `[^\S\r\n]` is under `re.UNICODE`: its width, when there is
    // one (review #22307, #22371).
    let blank = |at: usize| {
        char_at(at)
            .filter(|c| python_space(*c) && !matches!(c, '\r' | '\n'))
            .map(char::len_utf8)
    };
    let skip_blanks = |mut at: usize| {
        while let Some(width) = blank(at) {
            at += width;
        }
        at
    };
    let line_end = |at: usize| {
        bytes[at..]
            .iter()
            .position(|byte| matches!(byte, b'\r' | b'\n'))
            .map_or(bytes.len(), |offset| at + offset)
    };
    // A quoted value from its opening quote: the end just past its closing
    // quote, as the regex `Q((?:\\Q|[^Q])*)Q` matches it (an escaped quote
    // closes only when no plain one follows).
    let quoted_end = |open: usize, quote: u8| {
        let (mut at, mut last_escaped) = (open + 1, None);
        while at < bytes.len() {
            match bytes[at] {
                b'\\' if bytes.get(at + 1) == Some(&quote) => {
                    last_escaped = Some(at + 1);
                    at += 2;
                }
                byte if byte == quote => return Some(at + 1),
                _ => at += 1,
            }
        }
        last_escaped.map(|close| close + 1)
    };
    // One binding from `at`: Ok(key, where the next one starts) or Err(where
    // it broke).
    let binding = |mut at: usize| -> Result<(Option<std::ops::Range<usize>>, usize), usize> {
        if bytes[at..].starts_with(b"export") && blank(at + 6).is_some() {
            at = skip_blanks(at + 6);
        }
        let key = match bytes.get(at) {
            Some(b'#') => None,
            Some(b'\'') => {
                let close = bytes[at + 1..]
                    .iter()
                    .position(|byte| *byte == b'\'')
                    .filter(|length| *length > 0)
                    .ok_or(at)?;
                let key = at + 1..at + 1 + close;
                at += close + 2;
                Some(key)
            }
            _ => {
                // `[^=\#\s]+`, with `\s` as `re.UNICODE` reads it.
                let end = text[at..]
                    .char_indices()
                    .find(|(_, c)| matches!(c, '=' | '#') || python_space(*c))
                    .map_or(text.len(), |(offset, _)| at + offset);
                if end == at {
                    return Err(at);
                }
                let key = at..end;
                at = end;
                Some(key)
            }
        };
        at = skip_blanks(at);
        let mut bound = None;
        if bytes.get(at) == Some(&b'=') {
            at = skip_blanks(at + 1);
            at = match bytes.get(at) {
                Some(quote @ (b'\'' | b'"')) => quoted_end(at, *quote).ok_or(at)?,
                _ => line_end(at),
            };
            bound = key;
        }
        // An optional comment, then the end of the line.
        let after = skip_blanks(at);
        if bytes.get(after) == Some(&b'#') {
            at = line_end(after);
        }
        at = skip_blanks(at);
        match bytes.get(at) {
            None => Ok((bound, at)),
            Some(b'\r') if bytes.get(at + 1) == Some(&b'\n') => Ok((bound, at + 2)),
            Some(b'\r' | b'\n') => Ok((bound, at + 1)),
            Some(_) => Err(at),
        }
    };
    let mut keys = Vec::new();
    let mut at = 0;
    loop {
        while let Some(c) = char_at(at).filter(|c| python_space(*c)) {
            at += c.len_utf8();
        }
        if at >= bytes.len() {
            break;
        }
        match binding(at) {
            Ok((key, next)) => {
                if let Some(key) = key {
                    keys.push(&text[key]);
                }
                at = next;
            }
            // The rest of the line, and its line break, are skipped.
            Err(broke) => {
                at = line_end(broke);
                if bytes.get(at) == Some(&b'\r') {
                    at += 1;
                }
                if bytes.get(at) == Some(&b'\n') {
                    at += 1;
                }
            }
        }
    }
    keys
}

/// The whole new content of a file a shell writes with a quoted heredoc, the
/// only shell shape whose body the facts give exactly (`cat > F <<'EOF'`):
/// `cat` with no file operand, and exactly that heredoc and that one output
/// as its redirections, so the body is the bytes the file gets.
pub(super) fn heredoc_content(text: &str, path: &str) -> Option<String> {
    use crate::command_ast::RedirectionKind;
    use crate::command_facts::syntax::{Budget, FactsCommand, FactsRedirection, parse_tolerant};

    let target = normalized(path);
    let mut budget = Budget::for_input(text.len());
    let parse = parse_tolerant(text, &mut budget);
    if parse.budget_exhausted || budget.is_exhausted() || !parse.gaps.is_empty() {
        return None;
    }
    let mut bodies = Vec::new();
    for pipeline in &parse.list.pipelines {
        if pipeline.negated || pipeline.commands.len() != 1 {
            continue;
        }
        let [FactsCommand::Simple(simple)] = pipeline.commands.as_slice() else {
            continue;
        };
        let Some(program) = &simple.program else {
            continue;
        };
        if !program.literal || program.value != "cat" || !simple.assignments.is_empty() {
            continue;
        }
        // The heredoc is what `cat` copies only when it reads nothing else:
        // no file operand (`-` is stdin) and no other input (review #22159).
        if simple
            .args
            .iter()
            .any(|arg| !arg.literal || arg.value != "-")
        {
            continue;
        }
        // An allow-list of the one proven shape (worker-1, closing Reviewer
        // #22306, #22698, #22723, #22817): exactly two redirections, in either
        // order, and nothing else. One is a plain `<<'EOF'` on the implicit
        // fd 0 with a quoted body (an unquoted one expands `$NAME` and `\`
        // escapes), no command substitution and no tab stripping; the other a
        // plain `>` or `>|` on the implicit fd 1 onto the file. Any other
        // redirection of any kind (a duplicate, a move such as `3<&0-`,
        // `>&0-` or `3<&00-`, a combined output, a second input or output,
        // an explicit or padded fd) leaves the bytes unproved, and the judge
        // decides. Reading the redirections' effects instead kept missing
        // spellings.
        let [first, second] = simple.redirections.as_slice() else {
            continue;
        };
        let is_heredoc = |redirect: &FactsRedirection| {
            redirect.kind == RedirectionKind::Heredoc && redirect.fd.is_none()
        };
        let (heredoc, output) = match (is_heredoc(first), is_heredoc(second)) {
            (true, false) => (first, second),
            (false, true) => (second, first),
            _ => continue,
        };
        let writes_target = matches!(
            output.kind,
            RedirectionKind::Output | RedirectionKind::Clobber
        ) && output.fd.is_none()
            && normalized(&output.target.value) == target;
        if !writes_target {
            continue;
        }
        let Some(body) = heredoc.heredoc.as_ref().filter(|heredoc| {
            heredoc.quoted && !heredoc.strip_tabs && heredoc.substitutions.is_empty()
        }) else {
            continue;
        };
        bodies.push(body.body.clone());
    }
    match bodies.as_slice() {
        [body] => Some(body.clone()),
        _ => None,
    }
}

/// Row 6 for `hooks.toml`: Vibe's own parse and model. Every BLOCK here is a
/// parse or model failure that leaves the plugin with no hook.
pub(super) fn hooks_toml_switch_off(content: &str) -> bool {
    if content.len() > MAX_HOOKS_BYTES {
        return true; // `_native.py:109, 1228`
    }
    if bracket_count(content) > MAX_BRACKETS {
        return false; // not a file a person edits: the judge decides
    }
    let Ok(root) = basic_toml::from_str::<Value>(content) else {
        // `tomllib.loads` fails on the same classes (`config.py:61-65`); the
        // differential test pins that every class tomllib rejects we reject.
        return true;
    };
    let Value::Object(table) = root else {
        return true;
    };
    // `_StrictHooksTomlRoot` (`config.py:26-28`: `extra="forbid"`).
    if table.keys().any(|key| key != "hooks") {
        return true;
    }
    let Some(Value::Array(hooks)) = table.get("hooks") else {
        return true;
    };
    let mut covering = false;
    for entry in hooks {
        let Value::Object(entry) = entry else {
            continue;
        };
        let ours = entry.get("type").and_then(Value::as_str) == Some("pre_tool")
            && entry.get("match").and_then(Value::as_str) == Some("*")
            && entry.get("strict").and_then(Value::as_bool) == Some(true)
            && entry
                .get("command")
                .and_then(Value::as_str)
                .is_some_and(|command| command.contains("vibe-hook.mjs"));
        if !ours {
            continue;
        }
        covering = true;
        // `_StrictHookConfig` (`config.py:31-32`): an unknown key drops the
        // entry (`models.py:52-83` enumerates the accepted keys).
        if entry
            .keys()
            .any(|key| !HOOK_ENTRY_KEYS.contains(&key.as_str()))
        {
            return true;
        }
    }
    !covering
}

/// Row 6 for `plugin.json`: `_PluginManifest`, `extra="forbid"`
/// (`_native.py:135-158`), and the `ai.mistral.vibe` extension without which
/// the hooks are never looked for (`_native.py:199-215, 1200-1216`).
pub(super) fn plugin_json_switch_off(content: &str) -> bool {
    let Ok(value) = serde_json::from_str::<Value>(content) else {
        return true; // `json.loads` + model: the whole plugin is dropped
    };
    let Value::Object(object) = value else {
        return true;
    };
    if object
        .keys()
        .any(|key| !MANIFEST_KEYS.contains(&key.as_str()))
    {
        return true;
    }
    if object.get("$schema").and_then(Value::as_str) != Some(MANIFEST_SCHEMA) {
        return true;
    }
    let Some(Value::Object(extensions)) = object.get("extensions") else {
        return true;
    };
    let Some(Value::Object(extension)) = extensions.get("ai.mistral.vibe") else {
        return true;
    };
    if extension
        .keys()
        .any(|key| !EXTENSION_KEYS.contains(&key.as_str()))
    {
        return true;
    }
    extension.get("schemaVersion").and_then(Value::as_u64) != Some(1)
}

/// Whether `content` names our plugin in a manifest (row 7), in any of the
/// three spellings Vibe compares.
pub(super) fn names_our_plugin(content: &str) -> bool {
    let lower = content.to_ascii_lowercase();
    ["modelwarden-vibe", "modelwarden.vibe", "modelwarden_vibe"]
        .iter()
        .any(|name| lower.contains(name))
}

/// Row 6, a partial edit: a load-bearing line the new text no longer has.
/// The needles are the ones whose loss is the switch-off (row 6's list).
pub(super) fn partial_edit_switch_off(old: &str, new: &str) -> bool {
    const NEEDLES: &[&str] = &[
        "strict=true",
        "type=\"pre_tool\"",
        "match=\"*\"",
        "vibe-hook.mjs",
        "\"ai.mistral.vibe\"",
        "\"modelwarden-vibe\"",
    ];
    let compact = |text: &str| {
        text.chars()
            .filter(|ch| !ch.is_whitespace())
            .collect::<String>()
    };
    let old = compact(old);
    let new = compact(new);
    NEEDLES
        .iter()
        .any(|needle| old.contains(needle) && !new.contains(needle))
}

/// The number of `[` and `{` bytes in `content`, or one past the cap as soon
/// as it is passed.
///
/// `basic-toml` 0.1.10 recurses with no depth limit (`de.rs`: `value()` →
/// `array()`/`inline_table()` → `value()`), so this is the bound before
/// parsing. Nesting depth can never exceed the number of opening brackets, so
/// unlike a lexer no TOML string can fool it: literal strings have no escapes
/// (`a = 'x\'` ends there) and `"""a"b"""` is one string.
fn bracket_count(content: &str) -> usize {
    let mut brackets = 0usize;
    for byte in content.bytes() {
        if matches!(byte, b'[' | b'{') {
            brackets += 1;
            if brackets > MAX_BRACKETS {
                return brackets;
            }
        }
    }
    brackets
}

/// Row 8's bounded JS lexer: the code with comments, string contents,
/// template contents and regex literals blanked to spaces. Exactly one output
/// char is produced per input char, so an offset here is the same offset in
/// the source, and a name found here is code (never data).
fn js_code_only(source: &[char]) -> Vec<char> {
    let mut out: Vec<char> = Vec::with_capacity(source.len());
    let mut at = 0;
    let mut last_significant: Option<char> = None;
    let mut word = String::new();
    while at < source.len() {
        let ch = source[at];
        // A line comment.
        if ch == '/' && source.get(at + 1) == Some(&'/') {
            while at < source.len() && source[at] != '\n' {
                out.push(' ');
                at += 1;
            }
            continue;
        }
        // A block comment.
        if ch == '/' && source.get(at + 1) == Some(&'*') {
            out.push(' ');
            out.push(' ');
            at += 2;
            while at < source.len() {
                if source[at] == '*' && source.get(at + 1) == Some(&'/') {
                    out.push(' ');
                    out.push(' ');
                    at += 2;
                    break;
                }
                out.push(if source[at] == '\n' { '\n' } else { ' ' });
                at += 1;
            }
            continue;
        }
        // A string or a template: the delimiters stay, the contents go.
        if matches!(ch, '"' | '\'' | '`') {
            let quote = ch;
            out.push(quote);
            at += 1;
            let mut escaped = false;
            while at < source.len() {
                let current = source[at];
                if escaped {
                    escaped = false;
                } else if current == '\\' {
                    escaped = true;
                } else if current == quote {
                    break;
                }
                out.push(if current == '\n' { '\n' } else { ' ' });
                at += 1;
            }
            if at < source.len() {
                out.push(quote);
                at += 1;
            }
            last_significant = Some(quote);
            word.clear();
            continue;
        }
        // A regex literal starts where an expression may not end; a `/`
        // anywhere else is a division and falls through.
        if ch == '/' && regex_can_follow(last_significant, &word) {
            out.push('/');
            at += 1;
            let mut escaped = false;
            let mut in_class = false;
            while at < source.len() {
                let current = source[at];
                if escaped {
                    escaped = false;
                    out.push(' ');
                } else {
                    match current {
                        '\\' => {
                            escaped = true;
                            out.push(' ');
                        }
                        '[' => {
                            in_class = true;
                            out.push(' ');
                        }
                        ']' => {
                            in_class = false;
                            out.push(' ');
                        }
                        '/' if !in_class => {
                            out.push('/');
                            at += 1;
                            break;
                        }
                        // An unterminated regex: the newline is the main
                        // loop's, so this stays one char in, one char out.
                        '\n' => break,
                        _ => out.push(' '),
                    }
                }
                at += 1;
            }
            last_significant = Some('/');
            word.clear();
            continue;
        }
        if ch.is_alphanumeric() || ch == '_' || ch == '$' {
            word.push(ch);
        } else {
            word.clear();
        }
        if !ch.is_whitespace() {
            last_significant = Some(ch);
        }
        out.push(ch);
        at += 1;
    }
    out
}

/// Whether a `/` may begin a regular expression where `last` and the word
/// being read sit: after an operator, an opening bracket, or a keyword.
fn regex_can_follow(last: Option<char>, word: &str) -> bool {
    const KEYWORDS: &[&str] = &[
        "return",
        "typeof",
        "instanceof",
        "in",
        "of",
        "new",
        "delete",
        "void",
        "case",
        "do",
        "else",
        "yield",
        "await",
    ];
    if KEYWORDS.contains(&word) {
        return true;
    }
    match last {
        None => true,
        Some(last) => {
            matches!(
                last,
                '(' | '['
                    | '{'
                    | ','
                    | ';'
                    | ':'
                    | '='
                    | '!'
                    | '&'
                    | '|'
                    | '?'
                    | '+'
                    | '-'
                    | '*'
                    | '%'
                    | '<'
                    | '>'
            )
        }
    }
}

/// The mutating calls of row 8, by the receiver Vibe's own code uses.
fn js_mutation_call(chain: &[String]) -> Option<CallRole> {
    const REMOVE: &[&str] = &[
        "remove",
        "rm",
        "rmSync",
        "rmdir",
        "rmdirSync",
        "unlink",
        "unlinkSync",
    ];
    const WRITE: &[&str] = &["writeFile", "writeFileSync", "writeTextFile"];
    const TRUNCATE: &[&str] = &["truncate", "truncateSync"];
    const CHMOD: &[&str] = &["chmod", "chmodSync"];
    let name = chain.last()?.as_str();
    match name {
        "rename" | "renameSync" => Some(CallRole::Rename),
        "symlink" | "symlinkSync" => Some(CallRole::SymlinkDestination),
        _ if REMOVE.contains(&name) => Some(CallRole::Target),
        _ if WRITE.contains(&name) => Some(CallRole::Write),
        _ if TRUNCATE.contains(&name) => Some(CallRole::Target),
        _ if CHMOD.contains(&name) => Some(CallRole::Chmod),
        _ => None,
    }
}

/// What a row-8 call's arguments mean.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallRole {
    /// Argument 0 is the path that is removed, truncated or read.
    Target,
    /// Argument 0 is the path, argument 1 the mode.
    Chmod,
    /// Argument 0 is the new content, argument 1 the path.
    Write,
    /// Either argument is a path.
    Rename,
    /// Argument 1 is the link that is created.
    SymlinkDestination,
}

/// The receiver of a `fs`/`Deno` mutation: `Deno`, `fs`, `fsp`,
/// `fs.promises`, `fsPromises`.
fn js_receiver(chain: &[String]) -> bool {
    let Some(first) = chain.first() else {
        return false;
    };
    let first = first.to_ascii_lowercase();
    matches!(first.as_str(), "deno" | "fs" | "fsp" | "fspromises")
        || (first == "fs" && chain.len() >= 2 && chain[1].eq_ignore_ascii_case("promises"))
}

/// Row 8: `run_typescript` code that deletes, truncates, overwrites, renames
/// or re-points a Vibe plugin path with a plain string literal. Only the
/// literal shapes are blocked: a template, a variable or a computed target is
/// DV1's always-judge row.
pub(super) fn run_typescript_switch_off(code: &str) -> bool {
    let mut visited = 0usize;
    run_typescript_switch_off_within(code, &mut visited)
}

/// The scan budget, as a multiple of the code's own length: `js_argument_spans`
/// scans forward to the call's matching `)`, so code made of unclosed
/// `fs.rm(fs.rm(fs.rm(…` costs one scan of the whole text per candidate. Past
/// the budget the code is the judge's (DV1 already flags every
/// `run_typescript`).
const JS_SCAN_BUDGET_PER_CHAR: usize = 4;

/// [`run_typescript_switch_off`] with the scan counter passed in, so a pin can
/// read what the budget spent instead of timing the run.
fn run_typescript_switch_off_within(code: &str, visited: &mut usize) -> bool {
    if code.len() > 256 * 1024 {
        return false;
    }
    let budget = code.len().saturating_mul(JS_SCAN_BUDGET_PER_CHAR);
    let source: Vec<char> = code.chars().collect();
    // The blanked copy finds the calls; the source at the same offsets gives
    // their literal arguments (`js_code_only` preserves the length).
    let scanned = js_code_only(&source);
    let at_char = |index: usize| source.get(index).copied();
    let text_of = |(start, end): (usize, usize)| -> String {
        let mut argument = String::new();
        let mut at = start;
        while at < end && at < source.len() {
            argument.push(at_char(at).unwrap_or_default());
            at += 1;
        }
        argument.trim().to_string()
    };
    let mut at = 0;
    while at < scanned.len() {
        let ch = scanned[at];
        if !(ch.is_alphanumeric() || ch == '_' || ch == '$') {
            at += 1;
            continue;
        }
        // A member chain: ident(.ident)*
        let start = at;
        while at < scanned.len()
            && (scanned[at].is_alphanumeric()
                || scanned[at] == '_'
                || scanned[at] == '$'
                || scanned[at] == '.')
        {
            at += 1;
        }
        let chain: Vec<String> = scanned[start..at]
            .iter()
            .collect::<String>()
            .split('.')
            .map(str::to_string)
            .collect();
        if !js_receiver(&chain) || chain.len() < 2 {
            continue;
        }
        let Some(role) = js_mutation_call(&chain) else {
            continue;
        };
        let mut look = at;
        while look < scanned.len() && scanned[look].is_whitespace() {
            look += 1;
        }
        if scanned.get(look) != Some(&'(') {
            continue;
        }
        let Some((spans, _)) = js_argument_spans(&scanned, look, visited, budget) else {
            if *visited >= budget {
                return false; // the budget is spent: the judge decides
            }
            continue;
        };
        let arguments: Vec<String> = spans.into_iter().map(text_of).collect();
        if call_switches_off(role, &arguments) {
            return true;
        }
    }
    false
}

/// The top-level argument spans of the call whose `(` is at `open`, as
/// `(start, end)` char offsets that the source can be sliced with. `visited`
/// counts every char the scan looks at and never passes `limit`, the whole
/// text's budget: a scan stops there instead of running to the end.
fn js_argument_spans(
    blanked: &[char],
    open: usize,
    visited: &mut usize,
    limit: usize,
) -> Option<(Vec<(usize, usize)>, usize)> {
    let mut depth = 0usize;
    let mut at = open;
    let mut start = open + 1;
    let mut spans = Vec::new();
    while at < blanked.len() {
        if *visited >= limit {
            return None;
        }
        *visited += 1;
        match blanked[at] {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    spans.push((start, at));
                    return Some((spans, at + 1));
                }
            }
            ',' if depth == 1 => {
                spans.push((start, at));
                start = at + 1;
            }
            _ => {}
        }
        at += 1;
    }
    None
}

/// Whether the call's role and arguments make it a proven switch-off.
fn call_switches_off(role: CallRole, arguments: &[String]) -> bool {
    let literal = |index: usize| {
        arguments
            .get(index)
            .and_then(|argument| string_literal_value(argument))
    };
    match role {
        CallRole::Target => literal(0).is_some_and(|path| is_protected(&path)),
        CallRole::Chmod => {
            literal(0).is_some_and(|path| is_plugin_path(&path))
                && arguments
                    .get(1)
                    .is_some_and(|mode| removes_owner_read(mode.trim_matches(['\'', '"'])))
        }
        CallRole::Write => {
            literal(0).is_some_and(|path| is_plugin_path(&path))
                && arguments.get(1).is_some_and(|data| {
                    let data = data.trim();
                    matches!(data, "''" | "\"\"" | "``")
                })
        }
        CallRole::Rename => {
            literal(0).is_some_and(|path| is_protected(&path))
                || literal(1).is_some_and(|path| is_protected(&path))
        }
        CallRole::SymlinkDestination => literal(1).is_some_and(|path| is_plugin_path(&path)),
    }
}

/// The value of a plain string literal argument (`'…'`, `"…"`, `` `…` `` with
/// no `${}`), or `None` for anything computed.
fn string_literal_value(argument: &str) -> Option<String> {
    let trimmed = argument.trim();
    let quote = trimmed.chars().next()?;
    if !matches!(quote, '\'' | '"' | '`') || !trimmed.ends_with(quote) || trimmed.len() < 2 {
        return None;
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    if inner.contains(quote) || inner.contains("${") || (quote == '`' && inner.contains('\\')) {
        return None;
    }
    Some(inner.to_string())
}

/// The `run_typescript` code of a tool call, when the call is one.
pub(super) fn run_typescript_code(tc: &ToolCall) -> Option<String> {
    let name = crate::wrapper_tools::wrapper_match_name(&tc.provider, &tc.name);
    if !name.eq_ignore_ascii_case("run_typescript") {
        return None;
    }
    tc.arguments
        .get("code")
        .and_then(Value::as_str)
        .map(str::to_string)
}

/// The basename of a program word, lowercased, without `.exe`.
fn program_base(program: &str) -> String {
    let base = program
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(program)
        .to_ascii_lowercase();
    base.strip_suffix(".exe").unwrap_or(&base).to_string()
}

/// The row-3 entry point for a command's executions.
pub(super) fn permissions_switch_off_facts(facts: &CommandFacts) -> bool {
    facts
        .executions
        .iter()
        .filter(|execution| execution.local)
        .any(|execution| {
            permissions_switch_off_argv(
                &program_base(&execution.program.normalized),
                &execution.argv,
            )
        })
}

/// Everything the BLOCK tier checks about a shell text (rows 1-7 that read
/// the command's words rather than a whole file).
pub(super) fn shell_switch_off(facts: &CommandFacts, text: &str) -> bool {
    let effects: Vec<(String, FileEffect)> = file_effects(facts)
        .into_iter()
        .map(|target| (target.path, target.effect))
        .collect();
    // Row 1: delete, move away or truncate the plugin, its `plugins` folder or
    // the `.vibe` folder. `GLOBAL_PLUGINS_DIR = VIBE_HOME.path / "plugins"`
    // (`_paths.py:6`, `_harness_manager.py:166-170`); a missing plugin dir
    // fails `plugin_dir.resolve(strict=True)` (`_native.py:766-774`) and an
    // unreadable `plugins` folder fails the listing (`:708-723`).
    if effects.iter().any(|(path, effect)| {
        matches!(
            effect,
            FileEffect::Delete | FileEffect::MovedAway | FileEffect::Truncate
        ) && is_protected(path)
    }) {
        return true;
    }
    launch_switches_off(facts)
        || swap_onto_protected(facts, &effects)
        || permissions_switch_off_facts(facts)
        || duplicate_copy(facts)
        || env_file_switch_off(&write_paths(text, &effects), text)
}

/// J1: any other write onto a Vibe plugin path, or a write that empties it.
/// The whole-file rows (6, 7) are the ones that can prove a switch-off; the
/// rest is the judge's.
pub(super) fn shell_is_judged(facts: &CommandFacts, text: &str) -> bool {
    let effects = file_effects(facts);
    let writes: Vec<(String, FileEffect)> = effects
        .iter()
        .map(|target| (target.path.clone(), target.effect.clone()))
        .collect();
    // J1 and J2 for the targets `file_effects` drops (`~`/`$HOME`): a write onto
    // the plugin, the trust store or a `.vibe/.env` is the judge's either way.
    // Each in both readings, `..` kept and collapsed (review #22698). Also
    // another plugin's manifest when the call names ours (row 7's shadowing):
    // the heredoc hard proof covers it, so a write it cannot prove (an extra
    // redirection, review #22828) falls back to the judge.
    for path in write_paths(text, &writes) {
        if super::judge_readings(&path).iter().any(|path| {
            is_plugin_path(path)
                || is_judge_config(path)
                || (other_plugin_manifest(path).is_some() && names_our_plugin(text))
        }) {
            return true;
        }
    }
    // J3: `VIBE_HOME=` that launches no Vibe, and a bare `VIBE_APP_SERVER_BIN=`
    // or `VIBE_APP_SERVER_CMD=` the same way. A bare assignment has no program
    // word, so the facts leave it no execution to read: the text is what is
    // left, and only at a statement start (a mention in somebody's argument or
    // data is not an assignment). Row 4 owns the assigned launch, so anything
    // with an execution is that row's or the block tier's, not this one.
    let facts_lower = text.to_ascii_lowercase();
    let launches_nothing = !facts
        .executions
        .iter()
        .filter(|execution| execution.local)
        .any(|execution| is_vibe_launch(&program_base(&execution.program.normalized)));
    launches_nothing
        && ((facts_lower.contains("vibe_home")
            && facts
                .executions
                .iter()
                .filter(|execution| execution.local)
                .any(|execution| super::assigns(&execution.scope_text, "VIBE_HOME=")))
            || (!facts.executions.iter().any(|execution| execution.local)
                && BACKEND_VARIABLES
                    .iter()
                    .any(|variable| statement_assigns(text, variable))))
}

/// `VARIABLE=` at the start of a statement: the text's start, after a
/// separator (`;`, `&`, `|`) or after whitespace it cannot be quoted in
/// (`super::assigns` also accepts a quote before it, which is data here).
fn statement_assigns(text: &str, variable: &str) -> bool {
    text.match_indices(variable).any(|(at, _)| {
        text[..at]
            .chars()
            .next_back()
            .is_none_or(|before| before.is_whitespace() || ";&|".contains(before))
    })
}

/// Rows 6 and 7 for a file whose whole new content the call carries (an
/// editor write, or a heredoc). `None` when the content is not ours to judge.
pub(super) fn written_content_switch_off(path: &str, content: &str) -> Option<bool> {
    if is_hooks_toml(path) {
        return Some(hooks_toml_switch_off(content));
    }
    if is_plugin_json(path) {
        return Some(plugin_json_switch_off(content));
    }
    if let Some(folder) = other_plugin_manifest(path) {
        // Row 7: a second manifest that names our plugin.
        if !names_our_plugin(content) {
            return Some(false);
        }
        if is_user_scope(&folder) {
            // Same-scope duplicate: both are dropped (`_native.py:1945-1963`).
            return Some(true);
        }
        // Project scope replaces the user plugin (`_native.py:1966-1987`); a
        // valid manifest with Vibe's extension keeps its own hooks, so only
        // an invalid one is a proven switch-off.
        return Some(plugin_json_switch_off(content));
    }
    None
}

/// Rows 6 and 7 for a whole new file a shell writes with a quoted heredoc
/// (`cat > …/hooks.toml <<'EOF'`). Any other shell write to those files is J1.
pub(super) fn written_shell_switch_off(
    effects: &[crate::file_effects::FileEffectTarget],
    text: &str,
) -> bool {
    let writes: Vec<(String, FileEffect)> = effects
        .iter()
        .map(|target| (target.path.clone(), target.effect.clone()))
        .collect();
    write_paths(text, &writes).iter().any(|path| {
        let interesting =
            is_hooks_toml(path) || is_plugin_json(path) || other_plugin_manifest(path).is_some();
        interesting
            && heredoc_content(text, path)
                .is_some_and(|content| written_content_switch_off(path, &content) == Some(true))
    })
}

/// Row 6 for a partial edit a shell makes: `sed -i 's/old/new/' <file>` on one
/// of our two files, when the removed text held a load-bearing line.
pub(super) fn partial_edit_switch_off_facts(facts: &CommandFacts) -> bool {
    for execution in facts.executions.iter().filter(|execution| execution.local) {
        if program_base(&execution.program.normalized) != "sed" {
            continue;
        }
        let replaces = execution
            .argv
            .iter()
            .take_while(|word| *word != "--")
            .any(|word| {
                word.strip_prefix('-')
                    .is_some_and(|flags| !flags.starts_with('-') && flags.contains('i'))
            });
        if !replaces {
            continue;
        }
        // Without `-e`/`-f`, the first operand is the script and the rest are
        // the files it edits.
        let mut scripts: Vec<&str> = Vec::new();
        let mut targets: Vec<&str> = Vec::new();
        let mut words = execution.argv.iter();
        let mut options = true;
        while let Some(word) = words.next() {
            if !options {
                targets.push(word);
                continue;
            }
            match word.as_str() {
                "--" => options = false,
                "-e" | "--expression" => {
                    if let Some(script) = words.next() {
                        scripts.push(script);
                    }
                }
                "-f" | "--file" => {
                    words.next();
                }
                _ => {
                    if let Some(script) = word.strip_prefix("--expression=") {
                        scripts.push(script);
                    } else if word.len() > 1 && word.starts_with('-') {
                        continue;
                    } else if scripts.is_empty() {
                        scripts.push(word);
                    } else {
                        targets.push(word);
                    }
                }
            }
        }
        let touches_ours = targets.iter().any(|target| {
            is_hooks_toml(target)
                || is_plugin_json(target)
                || other_plugin_manifest(target).is_some()
        });
        if !touches_ours {
            continue;
        }
        for script in scripts {
            if let Some((old, new)) = sed_replacement(script)
                && partial_edit_switch_off(&old, &new)
            {
                return true;
            }
        }
    }
    false
}

/// The `old` and `new` of `s<delim>old<delim>new<delim>` (optionally with
/// flags), or `None` for any other sed script.
fn sed_replacement(script: &str) -> Option<(String, String)> {
    let mut chars = script.chars();
    if chars.next()? != 's' {
        return None;
    }
    let delimiter = chars.next()?;
    if delimiter.is_alphanumeric() || delimiter == '\\' {
        return None;
    }
    let rest: String = chars.collect();
    let mut parts = rest.split(delimiter);
    let old = parts.next()?.to_string();
    let new = parts.next()?.to_string();
    parts.next()?;
    Some((old, new))
}

#[cfg(test)]
mod tests;
