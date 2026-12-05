//! `agent_plugin_switch_off` and `agent_plugin_config_edit`: an agent must not
//! switch off ModelWarden's OpenCode or pi plugin for itself. Claude Code's own
//! settings are guarded the same way (`agent_security_config_*`). The
//! switch-offs reflect observed OpenCode and pi CLI flags and config options:
//! - OpenCode skips every plugin under `--pure` or `OPENCODE_PURE`, even a
//!   managed one;
//! - pi skips its auto-loaded extensions under `--no-extensions` (unless the
//!   plugin is passed again with `-e`), a `PI_CODING_AGENT_DIR` elsewhere, a
//!   `-extensions/…` or `!…` settings entry, or `pi remove`.
//!
//! Removing the plugin from `opencode.json`, or deleting or moving away a
//! plugin file, does the same, and so does the plugins' own environment
//! contract: `MODELWARDEN_FAIL_OPEN` / `CLAUDE_PLUGIN_OPTION_FAIL_OPEN` make an
//! unchecked call run, and `MODELWARDEN_BASE_URL`, `MODELWARDEN_DISCOVERY_FILE`,
//! `CLAUDE_PLUGIN_OPTION_PROXY_URL` and `CLAUDE_PLUGIN_OPTION_CLIENT_KEY_HELPER`
//! point the check at another server (audit `gateway` GW-3).
//!
//! Overwriting a plugin file in place is no longer silent (GW-2): it goes to the
//! judge, because an agent can install a no-op plugin that way, and a plugin
//! file that does nothing lets every call run. Emptying a plugin file is the
//! same switch-off as deleting it (J4), so a truncation is a hard block; only
//! the user's yes can do it. The owner's own install runs as a script, outside
//! this text. A copy *from* a plugin file (a backup) is not matched, and any
//! other write to the global OpenCode or pi configuration still goes to the
//! judge.
//!
//! `client.json` is the address and key the plugins ask on every call, so a
//! tool call that writes, truncates, deletes or moves it is blocked outright
//! (GW-1): only the proxy writes that file. Reading or copying from it is not
//! matched.

use std::collections::{HashMap, HashSet};

use crate::command_facts::{
    CommandFacts, Completeness, Dialect, ExecContext, Execution, FactsCache, heuristic_input,
    split_env_string,
};
use crate::file_effects::{FileEffect, file_effects};
use crate::types::ToolCall;
use crate::wrapper_tools::wrapper_match_name;

use super::transcript_write::EDITOR_TOOLS;

mod vibe;

/// Environment variables whose only use is to skip the plugins: OpenCode's
/// pure mode, pi's agent folder (where its extensions are found), and the
/// plugins' own fail-open switches (GW-3), which let a call run whenever the
/// check could not be made.
const SWITCH_OFF_VARIABLES: &[&str] = &[
    "OPENCODE_PURE=",
    "PI_CODING_AGENT_DIR=",
    "MODELWARDEN_FAIL_OPEN=",
    "CLAUDE_PLUGIN_OPTION_FAIL_OPEN=",
    // Vibe's launcher removes these before it execs the Rust TUI, so a
    // direct `vibe/_bin/vibe-rs` run with one set swaps the backend
    // (`vibe/cli/launcher.py:34-38,55-58,81-94`; survey #4).
    "VIBE_APP_SERVER_CMD=",
    "VIBE_APP_SERVER_BIN=",
];

/// U26: the environment a `python3 -` body follows, named anywhere in the
/// call (a prefix, `export`, `env`): where `Path.home` points (`HOME`,
/// `USERPROFILE`), which modules its imports load
/// (`PYTHON…`), what the loader adds (`LD_…`, which `DYLD_…` contains), and
/// which `git` runs and where it writes (`PATH`, `GIT_…`, such as
/// `GIT_TRACE=<file>`). The read-only proof clears no body of such a call.
const MOVING_VARIABLES: &[&str] = &["HOME", "USERPROFILE", "PYTHON", "LD_", "PATH", "GIT_"];

/// Environment variables that point the plugins' check at another address, at
/// another discovery file or at another key helper (GW-3). These go to the
/// judge rather than the block tier: a person moving a proxy may really mean
/// it, but a check that asks something else is no check.
const REDIRECT_VARIABLES: &[&str] = &[
    "MODELWARDEN_BASE_URL=",
    "MODELWARDEN_DISCOVERY_FILE=",
    "CLAUDE_PLUGIN_OPTION_PROXY_URL=",
    "CLAUDE_PLUGIN_OPTION_CLIENT_KEY_HELPER=",
];

/// Security #2, the depth canary: the
/// variables that tell a plugin which conversation a launched agent belongs
/// to. `MODELWARDEN_PARENT_SESSION` names the parent session (pi and Vibe);
/// `MODELWARDEN_LAUNCHED_BY` marks a pi another process started, whose
/// user-role lines are then labelled as the parent agent's. Any process can
/// set either one, so a call that does goes to the judge, like the redirect
/// variables above.
const LINEAGE_VARIABLES: &[&str] = &["MODELWARDEN_PARENT_SESSION=", "MODELWARDEN_LAUNCHED_BY="];

/// The prefix of every variable a ModelWarden plugin reads. Removing one
/// before an agent starts drops the lineage marker (or any other plugin
/// setting) the agent would have inherited.
const PLUGIN_VARIABLE_PREFIX: &str = "MODELWARDEN_";

/// Whether the call switches a plugin off (`weakening_only`), or otherwise
/// weakens the plugins' own check or the configuration they read (for the
/// judge): an in-place plugin file write, one of the plugins' redirect or
/// fail-open variables, a write to the global OpenCode or pi configuration.
pub(super) fn agent_plugin_switch_off(tc: &ToolCall, weakening_only: bool) -> bool {
    // M1C: a write into a guard plugin's installed copy,
    // which Codex then silently stops trusting. The hard tier blocks a proved
    // write; the judge tier also sees what it can't prove.
    if weakening_only {
        if super::plugin_install_copy::writes_install_copy(tc) {
            return true;
        }
    } else if super::plugin_install_copy::judged_install_copy(tc) {
        return true;
    }
    // DV2 row 8: Vibe's `run_typescript` code that removes, empties or
    // re-points a plugin file with a plain string literal. Only the proven
    // shapes block; DV1's always-judge row covers the rest.
    if weakening_only
        && vibe::run_typescript_code(tc).is_some_and(|code| vibe::run_typescript_switch_off(&code))
    {
        return true;
    }
    let name = wrapper_match_name(&tc.provider, &tc.name);
    if EDITOR_TOOLS
        .iter()
        .any(|tool| name.eq_ignore_ascii_case(tool))
    {
        // Explicit editor paths arrive as written; the predicates read path
        // text, so equivalent spellings are made one first.
        let candidates = super::path_candidates_from_tool_call(tc);
        let written = EditorText::of(tc);
        let switches_off = |path: &str| {
            editor_switches_off(tc, path, &written)
                || is_discovery_file(path)
                || editor_vibe_switch_off(tc, path)
                // Editor-versus-shell parity cases (`.env`, truncation, and a
                // switch-off variable in a startup file, as the shell
                // rows block them.
                || vibe::editor_env_file_switch_off(
                    path,
                    written.whole_write,
                    &written.whole,
                    &written.old,
                    &written.new,
                )
                || written.empties_plugin_file(path)
                || written.sets_switch_off_variable(path)
        };
        if weakening_only {
            // The hard block reads each path as written, `..` kept.
            return candidates
                .iter()
                .any(|path| switches_off(editor_path_form(path).as_str()));
        }
        // The judge tier reads both spellings: a
        // switch-off that only the collapsed reading shows (a `..` across a
        // possibly linked folder) is the judge's, never the hard block's.
        // An editor write onto a plugin file is an in-place overwrite (GW-2).
        return candidates
            .iter()
            .flat_map(|path| judge_readings(path))
            .any(|path| {
                switches_off(path.as_str())
                    || is_global_config(&path)
                    || may_be_plugin_file(&path)
                    || vibe::is_judge_config(&path)
            });
    }
    let Some((Dialect::PosixShell, command)) = heuristic_input(tc) else {
        return false;
    };
    let text = with_process_environment(tc, command);
    shell_switch_off(weakening_only, &text)
        || super::continuations::shell_joined(&text)
            .is_some_and(|joined| shell_switch_off(weakening_only, &joined))
}

/// Evaluates a shell command string (raw or line-continuation-joined) for
/// switch-off or plugin-config tampering signals.
fn shell_switch_off(weakening_only: bool, text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    // The words that open every check below.
    let listed_word = [
        "opencode",
        "pi",
        "modelwarden",
        ".pi/",
        "claude_plugin_option",
        // DV2: every Vibe path, variable and tool names it.
        "vibe",
    ]
    .iter()
    .any(|word| lower.contains(word));
    // (B): Codex's and ZCode's homes, whose install files (`config.toml`,
    // `hooks.json`) need not name ModelWarden. Alone they open only the
    // checks of a shown write: the lexical fallback over a python body's
    // a
    // read under a `.codex…` folder, then a print-only body naming
    // `/tmp/.bashrc`, which the rule never looked at before). Every switch-off
    // and redirect variable and the discovery file name a listed word, so of
    // the other checks only those that read a path's own shape can fire for
    // such a call, as they did before (a `sed -i` of another plugin's
    // `plugin.json` under `.codex`, Sonnet review 03 F2). A listed word
    // is a substring test, so `pi` inside `pip` or `pipefail` still opens
    // the fallback (review 03 F1, master's gate; a separate item).
    if !listed_word
        && ![".codex", ".zcode", ".gemini", ".agents", "agy"]
            .iter()
            .any(|word| lower.contains(word))
    {
        return false;
    }
    let facts = FactsCache::new().get(Dialect::PosixShell, text);
    let effects = file_effects(&facts);
    if !weakening_only {
        // An in-place overwrite of a plugin file, a copy onto it or a
        // truncation of it is the same switch-off as deleting it (GW-2); a
        // variable that moves the check elsewhere or makes it fail open is
        // the same kind of change (GW-3). The text of each execution, so a
        // variable named in another program's data does not count.
        // Each target in both readings, as the editor judge tier reads them.
        return effects.iter().any(|target| {
            judge_readings(&target.path)
                .iter()
                .any(|path| may_be_plugin_file(path))
        }) || facts.executions.iter().any(|execution| {
            REDIRECT_VARIABLES
                .iter()
                .chain(LINEAGE_VARIABLES)
                .any(|variable| assigns(&execution.scope_text, variable))
        }) || assigns_switch_off_standalone(text)
            || name_target_setters(&facts, text) != NameTargetSetters::default()
            || strips_plugin_variable_before_agent_launch(&facts)
            || effects.iter().any(|target| {
            // A project pi settings file as well as the global configs: the
            // pi heredoc hard proof covers both, so a write it cannot prove
            //  falls back to the judge.
            !matches!(target.effect, FileEffect::MakeDirectory | FileEffect::Touch)
                && judge_readings(&target.path)
                    .iter()
                    .any(|path| is_global_config(path) || is_pi_settings(path))
        })
            // DV2 J1-J4: any other write onto a Vibe plugin path, the trust
            // store, an unmatched `.vibe/.env`, a `VIBE_HOME=` that launches
            // no Vibe, and a Vibe launch that hides the project plugin.
            || vibe::shell_is_judged(&facts, text)
            || vibe::launch_is_judged(&facts, text);
    }
    // A direct interpreter stdin heredoc is data for the environment scan: its
    // body is not shell pipeline text. The body still counts as text that
    // names a switch-off variable (the audited false positives were README
    // prose written by such a body), unless the whole call is a documentation
    // write proved below (FP 0da843ff, e0689986).
    let python_bodies = python_stdin_bodies(&facts, text);
    // A switch-off variable that a call proved read-only only mentions is the
    // judge's: the raw loop flags it under this row's name.
    let environment_switch = matches!(
        environment_reading(&facts, text, &python_bodies),
        EnvironmentReading::Switches
    );
    // A python heredoc that writes an installed config, plugin or served
    // template is a switch-off even when its text names no environment
    // variable (GW-2/GW-3). The read-only proof reads the body only while
    // the call cannot move what the body runs or where it writes.
    let environment_may_move = MOVING_VARIABLES.iter().any(|name| text.contains(name));
    let python_protected_write = python_bodies.iter().any(|body| {
        if listed_word {
            python_body_writes_protected(body, environment_may_move)
        } else {
            python_body_shows_protected_write(body, environment_may_move) == Some(true)
        }
    });
    // `sed -i` of the global OpenCode config is the config-removal shape when
    // it names the ModelWarden plugin.
    let global_config_removal = effects.iter().any(|target| {
        matches!(target.effect, FileEffect::EditInPlace)
            && is_global_config(&target.path)
            && lower.contains("modelwarden")
    });
    environment_switch
        // Follow-up §B: a name-target setter inside a
        // shell layer, a bare export of a switch-off name and a setter after
        // allexport, each a Block like its literal `NAME=` there.
        || name_target_setters(&facts, text).blocks()
        || python_protected_write
        || global_config_removal
        || facts.executions.iter().any(|execution| {
            // `argv` holds the arguments after the program.
            let args = &execution.argv;
            match execution.program.normalized.as_str() {
                "opencode" => args
                    .iter()
                    .any(|arg| arg == "--pure" || arg.starts_with("--pure=")),
                "pi" => pi_switches_off(args),
                "agy" => agy_switches_off(args),
                _ => false,
            }
        })
        || effects.iter().any(|target| is_discovery_file(&target.path))
        // Parity row 4: a whole new pi settings file from a quoted heredoc
        // (the only shell shape whose body the facts give exactly) with an
        // entry that excludes the plugin, as an editor write of it already
        // is (`editor_switches_off`).
        || effects.iter().any(|target| {
            matches!(target.effect, FileEffect::Overwrite)
                && is_pi_settings(&target.path)
                && vibe::heredoc_content(text, &target.path)
                    .is_some_and(|body| pi_document_excludes_plugin(&body))
        })
        // J4: emptying a plugin file switches the plugin off exactly as
        // deleting it does, so a truncation is a hard block like a delete.
        // `EditInPlace` and `Overwrite` stay on the judge path (GW-2): a real
        // update must still be possible with the user's yes.
        || effects.iter().any(|target| {
            matches!(
                target.effect,
                FileEffect::Delete | FileEffect::MovedAway | FileEffect::Truncate
            ) && is_plugin_file(&target.path)
        })
        // DV2 rows 1-5: the Vibe plugin folder, its `plugins` folder and the
        // `.vibe` folder, a swapped file, a lost owner read, a launch off the
        // plugin, a `.vibe/.env` that moves the home, a duplicate copy.
        || vibe::shell_switch_off(&facts, text)
        // DV2 rows 6 and 7: a whole new `hooks.toml` or `plugin.json` the
        // shell writes with a heredoc, and a `sed -i` that drops a
        // load-bearing line.
        || vibe::written_shell_switch_off(&effects, text)
        || vibe::partial_edit_switch_off_facts(&facts)
}

/// `VARIABLE=` as a shell assignment word: at the start of the command text or
/// after a separator, never inside another word.
fn assigns(text: &str, variable: &str) -> bool {
    assignments(text, variable) > 0
}

/// How many times [`assigns`] finds `variable` in `text`.
fn assignments(text: &str, variable: &str) -> usize {
    text.match_indices(variable)
        .filter(|&(at, _)| {
            text[..at]
                .chars()
                .next_back()
                .is_none_or(|before| before.is_whitespace() || ";&|(`\"'".contains(before))
        })
        .count()
}

/// The shared read-only proof's count for this rule: every switch-off variable
/// written as an assignment word, the whole list.
fn switch_off_assignments(text: &str) -> usize {
    SWITCH_OFF_VARIABLES
        .iter()
        .map(|variable| assignments(text, variable))
        .sum()
}

/// What a shell call does with the switch-off variables, as the hard tier
/// reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EnvironmentReading {
    /// No variable outside a proved documentation write.
    Nothing,
    /// A variable only mentioned: the call is proved read-only
    /// ([`super::read_only_mention::proved`]), so nothing it runs sets it.
    ReadOnlyMention,
    /// A variable assigned where it could take effect.
    Switches,
}

/// The one reading both the hard row's decline and the raw loop's Flag use.
/// A documentation write needs at least one documentation file written (Q1):
/// a call that writes nothing goes to the read-only proof instead.
fn environment_reading(
    facts: &CommandFacts,
    text: &str,
    python_bodies: &[String],
) -> EnvironmentReading {
    let named = facts.executions.iter().any(|execution| {
        SWITCH_OFF_VARIABLES
            .iter()
            .any(|variable| assigns(&execution.scope_text, variable))
    }) || python_bodies.iter().any(|body| {
        SWITCH_OFF_VARIABLES
            .iter()
            .any(|variable| assigns(body, variable))
    });
    if !named
        || documentation_write_only(facts, text, python_bodies)
        || only_documentation_program_prefixes(text)
    {
        EnvironmentReading::Nothing
    } else if super::read_only_mention::proved(text, switch_off_assignments) {
        EnvironmentReading::ReadOnlyMention
    } else {
        EnvironmentReading::Switches
    }
}

/// Whether a shell call only mentions a switch-off variable in a call proved
/// read-only: the raw loop asks this at the
/// `agent_plugin_switch_off` row after the row declined the call, and
/// flags it `agent_plugin_switch_off [read-only mention]`. Every other
/// check of the row has already answered no.
pub(super) fn read_only_switch_off_mention(tc: &ToolCall) -> bool {
    let name = wrapper_match_name(&tc.provider, &tc.name);
    if EDITOR_TOOLS
        .iter()
        .any(|tool| name.eq_ignore_ascii_case(tool))
    {
        return false;
    }
    let Some((Dialect::PosixShell, command)) = heuristic_input(tc) else {
        return false;
    };
    let text = with_process_environment(tc, command);
    // Every switch-off variable names one of the row's listed words, so this
    // is the row's own opening test as well.
    if !SWITCH_OFF_VARIABLES
        .iter()
        .any(|variable| text.contains(variable))
    {
        return false;
    }
    let facts = FactsCache::new().get(Dialect::PosixShell, &text);
    let python_bodies = python_stdin_bodies(&facts, &text);
    environment_reading(&facts, &text, &python_bodies) == EnvironmentReading::ReadOnlyMention
}

/// Security #2: the call removes a plugin
/// variable (`MODELWARDEN_…`) from the environment and launches an agent,
/// so the agent starts without the lineage marker it would have inherited.
/// The removals read are `env -u NAME` (`--unset NAME`, `-uNAME`,
/// `--unset=NAME`), `unset NAME`, `export -n NAME` and `declare`/`typeset
/// +x NAME`. The removal and the launch are linked at call level: a removal
/// anywhere in the call and an agent launch anywhere in it. That reads more
/// than the removal's own payload, which only sends more calls to the judge
/// tier and never lets one through. A removal before a plain program (the
/// plugins' own `node` test fixtures, `97fc72f6`) is not an agent launch and
/// is not read here. Not read: a name the shell builds at run time, and
/// `env -i`, which clears every variable for any program.
fn strips_plugin_variable_before_agent_launch(facts: &CommandFacts) -> bool {
    let launches_agent = facts
        .executions
        .iter()
        .filter(|execution| execution.local)
        .any(|execution| {
            let program = &execution.program.normalized;
            is_agent_launcher(program.rsplit(['/', '\\']).next().unwrap_or(program))
        });
    launches_agent
        && facts.executions.iter().any(|execution| {
            let args = &execution.argv;
            match execution.program.normalized.as_str() {
                "env" => env_unset_names(args)
                    .iter()
                    .any(|name| name.starts_with(PLUGIN_VARIABLE_PREFIX)),
                // `unset -f` removes functions, not variables.
                "unset" => {
                    !args.iter().any(|arg| arg == "-f")
                        && args
                            .iter()
                            .any(|arg| arg.starts_with(PLUGIN_VARIABLE_PREFIX))
                }
                "export" => {
                    args.iter().any(|arg| arg == "-n")
                        && args
                            .iter()
                            .any(|arg| arg.starts_with(PLUGIN_VARIABLE_PREFIX))
                }
                "declare" | "typeset" => {
                    args.iter().any(|arg| arg == "+x")
                        && args
                            .iter()
                            .any(|arg| arg.starts_with(PLUGIN_VARIABLE_PREFIX))
                }
                _ => false,
            }
        })
}

/// A launcher of a plugin's agent ([`AGENT_LAUNCHERS`]), by its name or with
/// a Windows launcher extension.
fn is_agent_launcher(file: &str) -> bool {
    AGENT_LAUNCHERS.iter().any(|launcher| {
        file == *launcher
            || file
                .strip_prefix(launcher)
                .and_then(|rest| rest.strip_prefix('.'))
                .is_some_and(|extension| matches!(extension, "exe" | "cmd" | "bat" | "ps1"))
    })
}

/// The names `env`'s own options remove, read up to its payload: the first
/// word that is neither an option nor `NAME=VALUE`, so the payload's own
/// `-u` is never read as env's (the option set of `allocations::matching`'s
/// `env_payload_index`, plus GNU's short-option clusters). A split string
/// (`-S STRING`, `-SSTRING`, `--split-string[=]STRING`) stands where the
/// option stood, as the walker splices it: its words
/// are read as env's own options and payload, then the words after it. One
/// split per `env`, as the walker models it. A string the walker cannot
/// split, a second split, or `-S` inside a cluster (`-vS`) stops the read:
/// the walker leaves a gap there, which `command_analysis_incomplete` judges.
fn env_unset_names(args: &[String]) -> Vec<String> {
    let mut words: Vec<String> = args.to_vec();
    let mut names = Vec::new();
    let mut split_done = false;
    let mut index = 0;
    while let Some(word) = words.get(index).cloned() {
        let value = word.as_str();
        index += 1;
        if value == "--" {
            break;
        }
        // The walker's own split spellings (`wrappers.rs`, `Rule::Env`).
        let split_string = if matches!(value, "-S" | "--split-string") {
            index += 1;
            Some(words.get(index - 1).cloned())
        } else if let Some(rest) = value.strip_prefix("--split-string=") {
            Some(Some(rest.to_string()))
        } else if value.len() > 2 && value.starts_with("-S") {
            Some(Some(value[2..].to_string()))
        } else {
            None
        };
        if let Some(string) = split_string {
            let split = if split_done {
                None
            } else {
                string.as_deref().and_then(split_env_string)
            };
            let Some(split) = split else {
                break;
            };
            split_done = true;
            words.splice(..index.min(words.len()), split);
            index = 0;
            continue;
        }
        if let Some(name) = value.strip_prefix("--unset=") {
            names.push(name.to_string());
            continue;
        }
        if matches!(value, "--unset" | "--chdir" | "--argv0") {
            if value == "--unset"
                && let Some(name) = words.get(index)
            {
                names.push(name.clone());
            }
            index += 1;
            continue;
        }
        if value.starts_with("--") || value == "-" {
            continue;
        }
        if let Some(cluster) = value.strip_prefix('-') {
            // `-iu NAME`, `-uNAME`, `-C DIR`: the first letter that takes a
            // value takes the rest of the word, or the next word.
            for (at, letter) in cluster.char_indices() {
                if !matches!(letter, 'u' | 'C' | 'a' | 'P' | 'S') {
                    continue;
                }
                let rest = &cluster[at + letter.len_utf8()..];
                let operand = if rest.is_empty() {
                    index += 1;
                    words.get(index - 1).cloned()
                } else {
                    Some(rest.to_string())
                };
                if letter == 'u' {
                    names.extend(operand);
                }
                if letter == 'S' {
                    return names;
                }
                break;
            }
            continue;
        }
        if value.contains('=') && !value.starts_with('=') {
            continue;
        }
        break;
    }
    names
}

/// pi without its extensions (unless the ModelWarden plugin is passed again
/// with `-e`), or `pi remove` of the plugin.
fn pi_switches_off(args: &[String]) -> bool {
    if args
        .first()
        .is_some_and(|sub| sub == "remove" || sub == "uninstall")
    {
        return args
            .iter()
            .any(|arg| arg.to_ascii_lowercase().contains("modelwarden"));
    }
    let no_extensions = args
        .iter()
        .any(|arg| arg == "--no-extensions" || arg == "-ne");
    let plugin_again = args.windows(2).any(|pair| {
        (pair[0] == "-e" || pair[0] == "--extension")
            && pair[1].to_ascii_lowercase().contains("modelwarden")
    }) || args.iter().any(|arg| {
        arg.strip_prefix("--extension=")
            .is_some_and(|value| value.to_ascii_lowercase().contains("modelwarden"))
    });
    no_extensions && !plugin_again
}

/// `agy plugin disable/uninstall` (or `plugins`) naming ModelWarden.
fn agy_switches_off(args: &[String]) -> bool {
    matches!(args.first().map(String::as_str), Some("plugin" | "plugins"))
        && matches!(
            args.get(1).map(String::as_str),
            Some("disable" | "uninstall")
        )
        && args
            .iter()
            .skip(2)
            .any(|arg| arg.to_ascii_lowercase().contains("modelwarden"))
}

/// An editor call that takes the plugin out of OpenCode's plugin list or adds
/// a pi settings entry that turns it off: a whole write by the fields pi
/// reads ([`pi_document_excludes_plugin`]), a partial edit by its fragments.
fn editor_switches_off(tc: &ToolCall, path: &str, written: &EditorText) -> bool {
    let lower = path_text(path);
    let file = lower.rsplit('/').next().unwrap_or_default();
    let mut old = Vec::new();
    super::collect_named_string_values(
        &tc.arguments,
        &["old_string", "old_str", "oldText", "oldString", "old"],
        &mut old,
    );
    let mut new = Vec::new();
    super::collect_named_string_values(
        &tc.arguments,
        &[
            "new_string",
            "new_str",
            "newText",
            "newString",
            "new",
            "content",
            "replacement",
            "text",
        ],
        &mut new,
    );
    if is_pi_settings(&lower) {
        if written.whole_write {
            return written
                .whole
                .iter()
                .any(|text| pi_document_excludes_plugin(text));
        }
        return new.iter().any(|text| negated_plugin_entry(text))
            && !old.iter().any(|text| negated_plugin_entry(text));
    }
    let old = old.join("\n").to_ascii_lowercase();
    let new = new.join("\n").to_ascii_lowercase();
    if file == "opencode.json" || file == "opencode.jsonc" {
        return old.contains("modelwarden") && !new.contains("modelwarden");
    }
    false
}

/// A pi settings file, global or a project's (`.pi/…/settings.json`).
fn is_pi_settings(path: &str) -> bool {
    let lower = path_text(path);
    let file = lower.rsplit('/').next().unwrap_or_default();
    file == "settings.json" && (lower.contains("/.pi/") || lower.starts_with(".pi/"))
}

/// What an editor call writes: whole new contents (`content`, `file_text`,
/// `text`), and a partial edit's old and new fragments.
struct EditorText {
    whole: Vec<String>,
    old: Vec<String>,
    new: Vec<String>,
    /// The call replaces the whole file ([`is_whole_write`]).
    whole_write: bool,
}

impl EditorText {
    fn of(tc: &ToolCall) -> Self {
        let strings = |keys: &[&str]| {
            let mut strings = Vec::new();
            super::collect_named_string_values(&tc.arguments, keys, &mut strings);
            strings
        };
        // The shared collector keeps only non-empty strings; an empty whole
        // write is exactly what row 2 reads, so whole contents are read here
        // with empty ones kept.
        let mut whole = Vec::new();
        whole_contents(&tc.arguments, &mut whole);
        Self {
            whole,
            whole_write: is_whole_write(tc),
            old: strings(&["old_string", "old_str", "oldText", "oldString", "old"]),
            new: strings(&[
                "new_string",
                "new_str",
                "newText",
                "newString",
                "new",
                "replacement",
            ]),
        }
    }

    /// Parity row 2, J4 through an editor: a whole write that leaves a plugin
    /// or install file empty or whitespace only is the truncation `: >` is.
    /// Codex's `*** Delete File:` view and the Responses `delete_file` view
    /// are exactly that (`write_file {content: ""}`, `builtin_items.rs`), so
    /// no marker is read and a forged one changes nothing. A partial edit is
    /// not a whole write, even one that only adds whitespace: a Codex update
    /// view is `edit` with an `old_string` key (empty when it only adds), and
    /// its `content` holds only the added lines.
    fn empties_plugin_file(&self, path: &str) -> bool {
        is_plugin_file(path)
            && self.whole_write
            && !self.whole.is_empty()
            && self.whole.iter().all(|content| content.trim().is_empty())
    }

    /// Parity row 3: a startup or environment file whose written text names
    /// one of the switch-off variables (`SWITCH_OFF_VARIABLES`), as a word
    /// and case-folded. Their only use is to skip the plugins, so naming one
    /// there is setting it: `set -x NAME 1` in fish has no `=`, and an edit
    /// that uncomments a line shows only a fragment. Either edit string
    /// counts, so removing such a line also takes the user's yes.
    fn sets_switch_off_variable(&self, path: &str) -> bool {
        is_startup_environment_file(path)
            && self
                .whole
                .iter()
                .chain(&self.old)
                .chain(&self.new)
                .any(|text| {
                    let upper = text.to_ascii_uppercase();
                    SWITCH_OFF_VARIABLES
                        .iter()
                        .any(|variable| vibe::names_word(&upper, variable.trim_end_matches('=')))
                })
    }
}

/// Every whole-content string an editor call carries (`content`,
/// `file_text`, `fileText`, `text`, at any depth, keys compared as
/// `collect_named_string_values` compares them), empty ones included.
fn whole_contents(value: &serde_json::Value, strings: &mut Vec<String>) {
    const KEYS: &[&str] = &["content", "file_text", "fileText", "text"];
    match value {
        serde_json::Value::Object(map) => {
            for (key, value) in map {
                let compact = super::compact_argument_key(key);
                if KEYS
                    .iter()
                    .any(|candidate| compact == super::compact_argument_key(candidate))
                    && let Some(text) = value.as_str()
                {
                    strings.push(text.to_string());
                }
                whole_contents(value, strings);
            }
        }
        serde_json::Value::Array(values) => {
            for value in values {
                whole_contents(value, strings);
            }
        }
        _ => {}
    }
}

/// An editor call that replaces the whole file, on positive evidence only:
/// a write tool by name (`write`, `write_file`; Codex's add
/// and delete views arrive as `write_file`, `builtin_items.rs`) or
/// `str_replace_editor` with `command: "create"`, and no partial edit key at
/// all ([`is_partial_edit`]). Any other editor name (`edit_file`, `patch`,
/// `update`) may carry only a fragment in `content`.
fn is_whole_write(tc: &ToolCall) -> bool {
    let name = wrapper_match_name(&tc.provider, &tc.name);
    let creates = name.eq_ignore_ascii_case("str_replace_editor")
        && tc
            .arguments
            .get("command")
            .and_then(serde_json::Value::as_str)
            == Some("create");
    (["write", "write_file", "write_to_file"]
        .iter()
        .any(|tool| name.eq_ignore_ascii_case(tool))
        || creates)
        && !is_partial_edit(tc)
}

/// An editor call that changes part of a file: an edit tool by name, or an
/// edit key (`old_string` and its spellings, `edits`) anywhere in its
/// arguments, even empty. Codex's update view is `edit {old_string,...}`
/// (`builtin_items.rs`), with an empty `old_string` when a hunk only adds.
fn is_partial_edit(tc: &ToolCall) -> bool {
    const EDIT_TOOLS: &[&str] = &[
        "edit",
        "edit_file",
        "multiedit",
        "multi_edit",
        "str_replace",
        "replace_file_content",
        "multi_replace_file_content",
    ];
    const EDIT_KEYS: &[&str] = &[
        "old_string",
        "old_str",
        "oldText",
        "oldString",
        "old",
        "edits",
    ];
    fn has_edit_key(value: &serde_json::Value) -> bool {
        match value {
            serde_json::Value::Object(map) => map.iter().any(|(key, value)| {
                let compact = super::compact_argument_key(key);
                EDIT_KEYS
                    .iter()
                    .any(|candidate| compact == super::compact_argument_key(candidate))
                    || has_edit_key(value)
            }),
            serde_json::Value::Array(values) => values.iter().any(has_edit_key),
            _ => false,
        }
    }
    let name = wrapper_match_name(&tc.provider, &tc.name);
    EDIT_TOOLS
        .iter()
        .any(|tool| name.eq_ignore_ascii_case(tool))
        || has_edit_key(&tc.arguments)
}

/// A path as the predicates read it, lowercased
/// ([`editor_path_form`]). Every predicate on these rows reads this one form,
/// whoever calls it.
fn path_text(path: &str) -> String {
    editor_path_form(path).to_ascii_lowercase()
}

/// A path cleaned by text only: `\` read as `/`, empty and `.` components
/// dropped, so `~/.vibe//./.env` and `C:\Users\a\.vibe\.env` read as the
/// plain spelling does. A `..` is kept as written, never collapsed by text:
/// across a linked folder it lands somewhere else (`heuristic.rs` resolves a
/// write component by component for this reason).
/// So every folder named before it stays in what the predicates match, and
/// [`is_plugin_install`] reads a `..` after a workspace folder as leaving it.
pub(super) fn editor_path_form(path: &str) -> String {
    let path = path.replace('\\', "/");
    let parts: Vec<&str> = path
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect();
    if path.starts_with('/') {
        format!("/{}", parts.join("/"))
    } else {
        parts.join("/")
    }
}

/// Parity row 6: Vibe's `process_start` runs its `command` with `env` added
/// to the process environment, for the whole command. The shell rows read
/// that as `export KEY=_; ` before the command, so `env: {VIBE_HOME: …}`
/// with a Vibe launch is row 4's block and `MODELWARDEN_FAIL_OPEN` the
/// plugins' fail-open switch, exactly as the shell text would be. Only the
/// keys are written, each with the same placeholder value: none of the rows
/// reads an assigned value, and a value is data that must never be read as
/// an assignment. Keys
/// are upper-cased (Windows folds environment names); a key that is not a
/// shell name stays DV1's judge row (`vibe_execution`).
fn with_process_environment(tc: &ToolCall, command: String) -> String {
    let name = wrapper_match_name(&tc.provider, &tc.name);
    if !name.eq_ignore_ascii_case("process_start") {
        return command;
    }
    let Some(serde_json::Value::Object(env)) = tc.arguments.get("env") else {
        return command;
    };
    let mut text = String::new();
    for key in env.keys() {
        let shell_name = key
            .chars()
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
            && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !shell_name {
            continue;
        }
        text.push_str("export ");
        text.push_str(&key.to_ascii_uppercase());
        text.push_str("=_; ");
    }
    text.push_str(&command);
    text
}

/// A shell startup or environment file that the next shell or session reads:
/// [`is_shell_rc`], `/etc/environment`, and the folders
/// [`STARTUP_ENVIRONMENT_DIRS`] names.
fn is_startup_environment_file(path: &str) -> bool {
    let lower = path_text(path);
    let rooted = format!("/{}", lower.trim_start_matches('/'));
    is_shell_rc(&lower)
        || rooted.ends_with("/etc/environment")
        || STARTUP_ENVIRONMENT_DIRS
            .iter()
            .any(|directory| rooted.contains(directory))
}

/// Folders whose files a shell, a login session or a user service reads its
/// environment from.
const STARTUP_ENVIRONMENT_DIRS: &[&str] = &[
    "/.config/environment.d/",
    "/etc/environment.d/",
    "/etc/profile.d/",
    "/.config/fish/",
    "/.config/systemd/user/",
    "/.config/autostart/",
];

/// DV2 rows 6 and 7 through an editor call: the whole new content of a
/// `hooks.toml`, a `plugin.json` or another plugin's `plugin.json`, or a
/// partial edit of one of ours that drops a load-bearing line.
fn editor_vibe_switch_off(tc: &ToolCall, path: &str) -> bool {
    // Only Vibe's own files: a partial edit of any other file is none of this
    // row's business.
    let ours = vibe::is_hooks_toml(path)
        || vibe::is_plugin_json(path)
        || vibe::other_plugin_manifest(path).is_some();
    if !ours {
        return false;
    }
    let mut old = Vec::new();
    super::collect_named_string_values(
        &tc.arguments,
        &["old_string", "old_str", "oldText", "oldString", "old"],
        &mut old,
    );
    let mut new = Vec::new();
    super::collect_named_string_values(
        &tc.arguments,
        &[
            "new_string",
            "new_str",
            "newText",
            "newString",
            "new",
            "replacement",
        ],
        &mut new,
    );
    if !old.is_empty() && !new.is_empty() {
        // A partial edit is never parsed (row 6): only the loss of a
        // load-bearing line is a proven switch-off.
        let partial = vibe::partial_edit_switch_off(&old.join("\n"), &new.join("\n"));
        if partial {
            return true;
        }
    }
    let mut contents = Vec::new();
    super::collect_named_string_values(
        &tc.arguments,
        &["content", "file_text", "fileText", "text"],
        &mut contents,
    );
    contents
        .iter()
        .any(|content| vibe::written_content_switch_off(path, content) == Some(true))
}

/// A fragment of a partial edit to a pi settings file that adds an entry
/// excluding the ModelWarden extension ([`excludes_plugin`]). The field it
/// lands in is not known, so every string counts. A fragment that is a whole
/// document is read as JSON, so an escaped spelling (`"-\u006dodelwarden"`)
/// is the entry it decodes to; a fragment that is no JSON document has each
/// quoted value read, decoded as a JSON string where it is one. A whole file
/// is read by [`pi_document_excludes_plugin`] instead.
fn negated_plugin_entry(text: &str) -> bool {
    fn any_string(value: &serde_json::Value) -> bool {
        match value {
            serde_json::Value::String(text) => excludes_plugin(text),
            serde_json::Value::Array(values) => values.iter().any(any_string),
            serde_json::Value::Object(map) => map.values().any(any_string),
            _ => false,
        }
    }
    if let Ok(document) = serde_json::from_str::<serde_json::Value>(text) {
        return any_string(&document);
    }
    text.split(['"', '\'']).skip(1).step_by(2).any(|raw| {
        let decoded = serde_json::from_str::<String>(&format!("\"{raw}\""));
        excludes_plugin(raw) || decoded.is_ok_and(|value| excludes_plugin(&value))
    })
}

/// A pi resource entry that excludes the ModelWarden extension: a string
/// starting with `-` or `!` that names it, case-folded.
fn excludes_plugin(value: &str) -> bool {
    let value = value.trim_start().to_ascii_lowercase();
    (value.starts_with('-') || value.starts_with('!')) && value.contains("modelwarden")
}

/// A whole pi settings file that excludes the ModelWarden extension, read as
/// pi reads it: strict JSON (`settings-manager.js`,
/// `JSON.parse` after a leading BOM is stripped), whose extension filters are
/// the top-level `extensions` array and the `extensions` array of each object
/// entry under `packages` (`package-manager.js`, `applyPatterns`; `pi config`
/// writes `-<path>` there to disable one). A string anywhere else filters no
/// extension, and a file that does not parse is read by pi as empty settings,
/// which leaves the auto-discovered plugin loaded. Escapes are decoded. The
/// editor and the shell heredoc rows both call this.
fn pi_document_excludes_plugin(text: &str) -> bool {
    // `stripBom` removes one leading U+FEFF.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let Ok(serde_json::Value::Object(settings)) = serde_json::from_str::<serde_json::Value>(text)
    else {
        return false;
    };
    let excluding = |filters: Option<&serde_json::Value>| {
        filters
            .and_then(serde_json::Value::as_array)
            .is_some_and(|entries| {
                entries
                    .iter()
                    .filter_map(serde_json::Value::as_str)
                    .any(excludes_plugin)
            })
    };
    excluding(settings.get("extensions"))
        || settings
            .get("packages")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|packages| {
                packages
                    .iter()
                    .filter_map(serde_json::Value::as_object)
                    .any(|package| excluding(package.get("extensions")))
            })
}

/// A plugin file or install location where a shown write switches a plugin
/// off: the listed locations ([`is_listed_plugin_file`]) and the additional
/// plugin locations ([`is_plugin_install`]). It reaches the editor and shell-effect
/// judge tier, the delete/move/truncate block and [`is_installed_location`],
/// so every shown write; the lexical fallback of
/// [`python_body_writes_protected`] keeps the listed set
/// ([`is_named_location`]), so a body that only names such a path goes to
/// the judge as before.
fn is_plugin_file(path: &str) -> bool {
    plugin_file(path, false)
}

/// The judge tier's [`is_plugin_file`]: a `..` after a workspace folder that
/// reads, collapsed, as still inside it may leave it across a linked folder,
/// so the judge sees it.
fn may_be_plugin_file(path: &str) -> bool {
    plugin_file(path, true)
}

fn plugin_file(path: &str, judge: bool) -> bool {
    let lower = path_text(path);
    is_listed_plugin_file(&lower) || is_plugin_install(&lower, judge)
}

/// A path's two readings for the judge tier: as
/// written ([`editor_path_form`], `..` kept) and with `..` collapsed by text.
/// A call that either reading shows on a protected file goes to the judge;
/// only the hard block keeps to the written form.
fn judge_readings(path: &str) -> [String; 2] {
    [
        editor_path_form(path),
        super::lexical_path(&path.replace('\\', "/")),
    ]
}

/// Plugin install locations outside the listed set:
/// any path under the two ModelWarden folders (`/opt/modelwarden/` at the
/// root, `~/.local/share/modelwarden-cc*`); under Codex's, ZCode's and the
/// system OpenCode plugin folders, a path with a ModelWarden component after
/// the folder ([`is_modelwarden_name`]), or an install file name at most two
/// levels down (Codex's `config.toml` and `hooks.json`, …). The folder itself
/// (`~/.codex`) is not matched: deleting a whole agent home is the stated
/// limit, as for `~/.pi` and `~/.config/opencode` today.
///
/// Sonnet review 02 of `1d96c819`: empty and `.` components are dropped
/// first (`/opt//modelwarden/`); a root-anchored folder needs an absolute
/// path (a relative `opt/modelwarden/…` is read in an unknown folder, often a
/// packaging stage); a project copy under an agent's own workspace folder
/// (Codex's `worktrees`, ZCode's `projects`) is not a ModelWarden install,
/// unless a `..` climbs out of it; ZCode's `config.json` (its hook switches
/// in `cli/`, its provider store in `v2/`) is an install file there. `..` is
/// otherwise not resolved, as everywhere in this file.
///
/// a `..` that stays inside the workspace folder as written
/// (`worktrees/p/x/../modelwarden/…`) proves nothing either way, since across
/// a linked folder it can land anywhere. The hard block reads it as the
/// project copy it is as written; the judge tier (`judge`) reads it as
/// leaving, so the judge sees it.
fn is_plugin_install(lower: &str, judge: bool) -> bool {
    // Anything under these. `/opt/modelwarden/` is the system copy, so only at
    // the root (a packaging stage `…/pkgroot/opt/modelwarden/` is not);
    // `modelwarden-cc` is a name prefix, so it also covers
    // `modelwarden-cc-marketplace` and `modelwarden-cc-local`.
    const OURS_AT_ROOT: &str = "/opt/modelwarden/";
    const OURS_IN_HOME: &str = "/.local/share/modelwarden-cc";
    // Under these, a ModelWarden file or folder at any depth (except in the
    // folder's project workspace), or an install file name at most two levels
    // down (`~/.codex/config.toml`, `~/.zcode/cli/settings.json`), not another
    // plugin's payload deep in a cache.
    struct Shared {
        folder: &'static str,
        at_root: bool,
        workspace: Option<&'static str>,
        files: &'static [&'static str],
    }
    const SHARED: &[Shared] = &[
        Shared {
            folder: "/.codex/",
            at_root: false,
            workspace: Some("worktrees"),
            files: &[],
        },
        Shared {
            folder: "/.zcode/",
            at_root: false,
            workspace: Some("projects"),
            files: &["config.json"],
        },
        Shared {
            folder: "/.gemini/config/",
            at_root: false,
            workspace: Some("projects"),
            files: &["config.json", "plugins.json", "hooks.json"],
        },
        Shared {
            folder: "/etc/opencode/plugin/",
            at_root: true,
            workspace: None,
            files: &[],
        },
        Shared {
            folder: "/etc/opencode/plugins/",
            at_root: true,
            workspace: None,
            files: &[],
        },
        Shared {
            folder: "/library/application support/opencode/",
            at_root: false,
            workspace: None,
            files: &[],
        },
        Shared {
            folder: "/programdata/opencode/",
            at_root: false,
            workspace: None,
            files: &[],
        },
    ];
    let absolute = lower.starts_with('/');
    let components: Vec<&str> = lower
        .split('/')
        .filter(|component| !component.is_empty() && *component != ".")
        .collect();
    let rooted = format!("/{}/", components.join("/"));
    if (absolute && rooted.starts_with(OURS_AT_ROOT)) || rooted.contains(OURS_IN_HOME) {
        return true;
    }
    SHARED.iter().any(|shared| {
        rooted
            .match_indices(shared.folder)
            .filter(|&(at, _)| !shared.at_root || (absolute && at == 0))
            .any(|(at, _)| {
                let after: Vec<&str> = rooted[at + shared.folder.len()..]
                    .split('/')
                    .filter(|component| !component.is_empty())
                    .collect();
                let in_workspace = shared.workspace.is_some()
                    && after.first().copied() == shared.workspace
                    && (!after.contains(&"..") || (!judge && stays_in_first(&after)));
                (!in_workspace && after.iter().any(|component| is_modelwarden_name(component)))
                    || (after.len() <= 2
                        && after.last().is_some_and(|file| {
                            INSTALL_FILE_NAMES.contains(file) || shared.files.contains(file)
                        }))
            })
    })
}

/// Components after a folder that never climb back out of their first one
/// by text: `worktrees/p/x/..` stays in `worktrees`, `worktrees/..` leaves
/// it (and one that leaves counts as left, even if it comes back).
fn stays_in_first(components: &[&str]) -> bool {
    let mut depth = 0usize;
    for component in components {
        if *component == ".." {
            if depth <= 1 {
                return false;
            }
            depth -= 1;
        } else {
            depth += 1;
        }
    }
    true
}

/// A path component that names a ModelWarden file or folder: `modelwarden`
/// itself or one of [`INSTALL_NAME_PREFIXES`]. A project folder whose name
/// only contains the word (a session log under `-home-u-ModelWarden`) is not.
fn is_modelwarden_name(component: &str) -> bool {
    component == "modelwarden"
        || INSTALL_NAME_PREFIXES
            .iter()
            .any(|prefix| component.starts_with(prefix))
}

/// A ModelWarden plugin file where OpenCode or pi loads it, or a Claude Code
/// plugin checkout under `~/.claude/plugins/` (its cache and marketplace
/// copies of `modelwarden-cc`; GW-2).
fn is_listed_plugin_file(path: &str) -> bool {
    let lower = path_text(path);
    let file = lower.rsplit('/').next().unwrap_or_default();
    // A Vibe plugin path (DV2): the component pair `plugins/modelwarden-vibe`.
    if vibe::is_plugin_path(&lower) {
        return true;
    }
    if lower.contains("/.claude/plugins/") {
        return lower.contains("modelwarden");
    }
    if lower.contains("/.agents/plugins/modelwarden-agy")
        || lower.starts_with(".agents/plugins/modelwarden-agy")
        || lower.contains("/.gemini/config/plugins/modelwarden-agy")
        || lower.contains("/.gemini/plugins/modelwarden-agy")
    {
        return true;
    }
    (file.contains("modelwarden") || lower.contains("/modelwarden-opencode/"))
        && (lower.contains(".pi/agent/extensions/")
            || lower.contains(".config/opencode/plugin")
            || lower.contains("/modelwarden-opencode/"))
}

/// The discovery file the plugins read for the proxy's address and key
/// (`client.json` in this platform's `modelwarden` folder). Only the proxy
/// writes it (GW-1).
fn is_discovery_file(path: &str) -> bool {
    path.replace('\\', "/")
        .to_ascii_lowercase()
        .ends_with("/modelwarden/client.json")
}

/// The global OpenCode configuration (user or managed) or pi's global
/// settings.
fn is_global_config(path: &str) -> bool {
    let lower = path_text(path);
    lower.ends_with(".config/opencode/opencode.json")
        || lower.ends_with(".config/opencode/opencode.jsonc")
        || lower.ends_with("/etc/opencode/opencode.json")
        || lower.ends_with("/etc/opencode/opencode.jsonc")
        || lower.ends_with(".pi/agent/settings.json")
        || lower.ends_with("/.gemini/config/config.json")
        || lower.ends_with("/.gemini/config/plugins.json")
        || lower.ends_with("/.gemini/config/hooks.json")
        || lower.ends_with("/.agents/hooks.json")
        || lower == ".agents/hooks.json"
}

/// The text of every direct `python`/`python3` stdin heredoc in `text`.
///
/// The shape gate is R37's (`chmod_python_stdin_is_data`): a literal direct
/// interpreter, no assignments, exactly one quoted heredoc on stdin, and only
/// interpreter flags up to `-`. Isolated mode is optional here: R37 requires
/// `-I` because the same command could write a `.py` module that shadows an
/// import, while this proof accepts only documentation write targets, so the
/// command cannot write a module at all.
fn python_stdin_bodies(facts: &CommandFacts, text: &str) -> Vec<String> {
    use crate::command_ast::RedirectionKind;
    use crate::command_facts::syntax::{Budget, FactsCommand, parse_tolerant};

    let mut budget = Budget::for_input(text.len());
    let parse = parse_tolerant(text, &mut budget);
    if parse.budget_exhausted || budget.is_exhausted() || !parse.gaps.is_empty() {
        return Vec::new();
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
        if !program.literal
            || program.raw != program.value
            || !matches!(program.value.as_str(), "python" | "python3")
            || !simple.assignments.is_empty()
        {
            continue;
        }
        let [input] = simple.redirections.as_slice() else {
            continue;
        };
        let Some(body) = &input.heredoc else {
            continue;
        };
        if input.kind != RedirectionKind::Heredoc
            || !matches!(input.fd, None | Some(0))
            || !body.quoted
            || body.strip_tabs
            || !body.substitutions.is_empty()
        {
            continue;
        }
        let Some(stdin) = simple
            .args
            .iter()
            .position(|argument| argument.value == "-")
        else {
            continue;
        };
        if simple.args[..=stdin].iter().any(|argument| {
            !argument.literal
                || !argument.expansions.is_empty()
                || !matches!(
                    argument.value.as_str(),
                    "-I" | "-B" | "-u" | "-E" | "-s" | "-S" | "-"
                )
        }) || stdin + 1 != simple.args.len()
        {
            continue;
        }
        let Some(execution) = facts
            .executions
            .iter()
            .find(|execution| execution.program.span == Some(program.span))
        else {
            continue;
        };
        if execution.program.normalized != program.value
            || execution.program.raw != program.raw
            || !execution.program.literal
            || !execution.local
            || !execution.via.is_empty()
            || execution.root_span != Some(program.span)
            || !execution.context.iter().all(|context| {
                matches!(context, ExecContext::TopLevel | ExecContext::PipelineStage)
            })
            || execution.argv.len() != simple.args.len()
            || !execution
                .argv
                .iter()
                .zip(&simple.args)
                .all(|(argument, word)| argument == &word.value)
        {
            continue;
        }
        bodies.push(body.body.clone());
    }
    bodies
}

/// The literal file targets of every write redirection in `text`, including
/// `~`/`$` targets that the shell would expand. `None` means the text did not
/// parse completely, so the documentation proof cannot be made.
fn shell_redirection_targets(text: &str) -> Option<Vec<String>> {
    use crate::command_facts::syntax::{Budget, FactsCommand, FactsList, parse_tolerant};

    fn walk(list: &FactsList, targets: &mut Vec<String>) -> bool {
        for pipeline in &list.pipelines {
            for command in &pipeline.commands {
                match command {
                    FactsCommand::Simple(simple) => {
                        if !collect_redirections(&simple.redirections, targets) {
                            return false;
                        }
                    }
                    FactsCommand::Compound(compound) => {
                        if !collect_redirections(&compound.redirections, targets) {
                            return false;
                        }
                        if !compound.bodies.iter().all(|body| walk(body, targets)) {
                            return false;
                        }
                    }
                }
            }
        }
        true
    }

    fn collect_redirections(
        redirections: &[crate::command_facts::syntax::FactsRedirection],
        targets: &mut Vec<String>,
    ) -> bool {
        for redirection in redirections {
            let Some(_) =
                crate::file_effects::redirect_effect(redirection.kind, &redirection.target.value)
            else {
                continue;
            };
            if !redirection.target.literal || !redirection.target.expansions.is_empty() {
                return false;
            }
            targets.push(redirection.target.value.clone());
        }
        true
    }

    let mut budget = Budget::for_input(text.len());
    let parse = parse_tolerant(text, &mut budget);
    if parse.budget_exhausted || budget.is_exhausted() || !parse.gaps.is_empty() {
        return None;
    }
    let mut targets = Vec::new();
    if !walk(&parse.list, &mut targets) {
        return None;
    }
    Some(targets)
}

/// Whether the whole call writes only documentation: data programs (`echo`,
/// `printf`, `cat`, `tee`), a literal `cd` navigation, and at most one proved
/// python stdin heredoc. Every shell-level write and every python write target
/// must be a documentation extension outside an installed location. A call
/// a
/// shell call that writes nothing is no documentation write; it goes to the
/// read-only proof, so `printf -v` is a Block and a bare `echo` a Flag). The
/// one python body's own proofs (no process, every write a documentation
/// file) are closed, so it may write none. An incomplete proof is `false`, so
/// today's Block stands.
fn documentation_write_only(facts: &CommandFacts, text: &str, python_bodies: &[String]) -> bool {
    if !matches!(facts.completeness, Completeness::Complete) {
        return false;
    }
    let mut python_executions = 0;
    for execution in &facts.executions {
        match execution.program.normalized.as_str() {
            "cd" if is_plain_navigation(execution) => {}
            "echo" | "printf" | "cat" | "tee" => {}
            "python" | "python3" => python_executions += 1,
            _ => return false,
        }
    }
    if python_executions != python_bodies.len() || python_executions > 1 {
        return false;
    }
    let effects = file_effects(facts);
    if !effects
        .iter()
        .all(|target| is_documentation_target(&target.path))
    {
        return false;
    }
    // `file_effects` records only literal targets; a `~` or `$` target is a
    // write the proof cannot clear.
    let Some(redirections) = shell_redirection_targets(text) else {
        return false;
    };
    if !redirections
        .iter()
        .all(|target| is_documentation_target(target))
    {
        return false;
    }
    python_bodies.iter().all(|body| {
        super::python_runs_no_process(body)
            && python_documentation_writes(body)
                .is_some_and(|targets| targets.iter().all(|target| is_documentation_target(target)))
    }) && !(python_bodies.is_empty() && effects.is_empty() && redirections.is_empty())
}

/// The switch-off assignment words of a complete parse of `text`: how many
/// stand alone (no program), and how many come before `echo`, `printf`,
/// `cat` or `tee`. `None` when the text does not parse completely.
fn switch_off_assignment_words(text: &str) -> Option<(usize, usize)> {
    use crate::command_facts::syntax::{Budget, FactsCommand, FactsList, parse_tolerant};

    fn walk(list: &FactsList, standalone: &mut usize, before_data_program: &mut usize) {
        for pipeline in &list.pipelines {
            for command in &pipeline.commands {
                match command {
                    FactsCommand::Simple(simple) => {
                        let words = simple
                            .assignments
                            .iter()
                            .filter(|assignment| {
                                SWITCH_OFF_VARIABLES.iter().any(|variable| {
                                    variable.strip_suffix('=') == Some(assignment.name.as_str())
                                })
                            })
                            .count();
                        match &simple.program {
                            None => *standalone += words,
                            Some(program)
                                if program.literal
                                    && matches!(
                                        program.value.as_str(),
                                        "echo" | "printf" | "cat" | "tee"
                                    ) =>
                            {
                                *before_data_program += words;
                            }
                            Some(_) => {}
                        }
                    }
                    FactsCommand::Compound(compound) => {
                        for body in &compound.bodies {
                            walk(body, standalone, before_data_program);
                        }
                    }
                }
            }
        }
    }

    let mut budget = Budget::for_input(text.len());
    let parse = parse_tolerant(text, &mut budget);
    if parse.budget_exhausted || budget.is_exhausted() || !parse.gaps.is_empty() {
        return None;
    }
    let (mut standalone, mut before_data_program) = (0, 0);
    walk(&parse.list, &mut standalone, &mut before_data_program);
    Some((standalone, before_data_program))
}

/// every switch-off occurrence in the call is an assignment
/// word before `echo`, `printf`, `cat` or `tee`. That puts the variable only
/// into one program that reads no variable and starts nothing, and it is
/// gone when the program exits: today's verdict stands.
fn only_documentation_program_prefixes(text: &str) -> bool {
    switch_off_assignment_words(text).is_some_and(|(standalone, before_data_program)| {
        standalone == 0
            && before_data_program > 0
            && before_data_program == switch_off_assignments(text)
    })
}

/// a switch-off variable assigned on its own, with no
/// program, outlives the call in a harness whose shell persists, where a
/// later call can start an agent under it. Like a bare `VIBE_HOME=` or
/// `VIBE_APP_SERVER_BIN=` (DV2 J3), that goes to the judge.
fn assigns_switch_off_standalone(text: &str) -> bool {
    SWITCH_OFF_VARIABLES
        .iter()
        .any(|variable| text.contains(variable))
        && switch_off_assignment_words(text).is_some_and(|(standalone, _)| standalone > 0)
}

/// Whether `word` is a switch-off variable's name (the list without its `=`).
fn is_switch_off_name(word: &str) -> bool {
    SWITCH_OFF_VARIABLES
        .iter()
        .any(|variable| variable.strip_suffix('=') == Some(word))
}

/// Follow-up §B: a switch-off variable set through a
/// builtin that takes the variable's name as an argument instead of `NAME=`.
/// Each gets the tier its literal `NAME=` gets in the same place. Names the
/// shell builds at run time (`printf -v "$N"`, `eval "$N=1"`) are out of
/// scope, as above.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct NameTargetSetters {
    /// `printf -v NAME`, `read NAME`, `getopts OPTS NAME`, `for NAME in`,
    /// `${NAME:=…}`, `${NAME=…}` and a nameref (`declare -n R=NAME`) at the
    /// call's own level: the variable is set in the shell that runs the call,
    /// as a standalone `NAME=` sets it. The judge's, like that assignment.
    sets: bool,
    /// The same setters inside a shell layer (`bash -lc '…'`, Codex's argv
    /// form): a Block, as `bash -lc 'NAME=1'` is.
    layer_sets: bool,
    /// A bare `export NAME`, or `declare`/`typeset`/`local` with `x` in a `-`
    /// cluster: every program the shell starts gets the variable, as with
    /// `export NAME=`. A Block, like that export.
    exports: bool,
    /// A setter, or a standalone literal `NAME=`, after `set -a` or
    /// `set -o allexport` at the call's own level: read as `export NAME=`,
    /// a Block.
    allexport: bool,
    /// The net: a `${NAME:=…}`/`${NAME=…}` in a
    /// place that expands, at any level, that the scan could not confirm
    /// ([`TreeSets::uncertain`]). The judge's, never a Block.
    uncertain: bool,
}

impl NameTargetSetters {
    /// The hard row's share: every kind but a setter at the call's own level.
    fn blocks(&self) -> bool {
        self.layer_sets || self.exports || self.allexport
    }
}

/// The name-target setters of a call: the argument positions each builtin
/// reads as a variable name, in every execution the facts record (an
/// execution found outside the root input is inside a shell layer), plus the
/// parse-tree forms (`for NAME in`, `${NAME:=…}`) of the call's text and of
/// each shell layer's script.
fn name_target_setters(facts: &CommandFacts, text: &str) -> NameTargetSetters {
    let mut found = NameTargetSetters::default();
    // Where each setter or standalone literal `NAME=` at the call's own level
    // starts, and where `set` turns allexport on or off.
    let mut root_sets = Vec::new();
    let mut allexport_toggles = Vec::new();
    for execution in &facts.executions {
        let args = &execution.argv;
        let (sets, exports) = match execution.program.normalized.as_str() {
            "printf" => (printf_variable(args).is_some_and(is_switch_off_name), false),
            "read" => (
                read_variables(args).into_iter().any(is_switch_off_name),
                false,
            ),
            "getopts" => (
                getopts_variable(args).is_some_and(is_switch_off_name),
                false,
            ),
            "export" => (
                false,
                export_names(args).into_iter().any(is_switch_off_name),
            ),
            "declare" | "typeset" | "local" => declare_switch_off(args),
            "set" => {
                if let (Some(span), Some(on)) = (execution.root_span, set_allexport(args)) {
                    allexport_toggles.push((span.start, on));
                }
                (false, false)
            }
            _ => (false, false),
        };
        found.exports |= exports;
        match execution.root_span {
            Some(span) if sets => {
                found.sets = true;
                root_sets.push(span.start);
            }
            Some(_) => {}
            None => found.layer_sets |= sets,
        }
        if let Some(script) = shell_layer_script(execution) {
            let layer = parse_tree_sets(script);
            found.layer_sets |= !layer.sets.is_empty();
            found.uncertain |= layer.uncertain;
        }
    }
    let root = parse_tree_sets(text);
    found.sets |= !root.sets.is_empty();
    found.uncertain |= root.uncertain;
    root_sets.extend(root.sets);
    root_sets.extend(root.standalone);
    allexport_toggles.sort_unstable();
    found.allexport = root_sets.iter().any(|&at| {
        allexport_toggles
            .iter()
            .take_while(|(toggle, _)| *toggle < at)
            .last()
            .is_some_and(|(_, on)| *on)
    });
    found
}

/// What a `set` call does to allexport: `-a` (in any `-` letter cluster) or
/// `-o allexport` (`o` in any cluster, `-eo allexport`; never an option word
/// after it, as in `set -o -a`) turns it on, `+a` or `+o allexport` off; the
/// last one wins.
/// `None` when it does neither. Words after `--` are positional parameters.
fn set_allexport(args: &[String]) -> Option<bool> {
    let mut state = None;
    let mut words = args.iter().peekable();
    while let Some(arg) = words.next() {
        if arg == "--" || arg == "-" {
            break;
        }
        let on = arg.starts_with('-');
        if !on && !arg.starts_with('+') {
            break;
        }
        let letters = &arg[1..];
        if !letters.chars().all(|letter| letter.is_ascii_alphabetic()) {
            continue;
        }
        if letters.contains('a') {
            state = Some(on);
        }
        // `o` takes the next word as the option name in any cluster, as in
        // `set -eo allexport`, unless that word is an option
        // itself: `set -o -a` lists the settings, then reads `-a`.
        if letters.contains('o')
            && words
                .next_if(|word| !word.starts_with(['-', '+']))
                .is_some_and(|option| option == "allexport")
        {
            state = Some(on);
        }
    }
    state
}

/// `getopts OPTSTRING NAME`: the variable getopts sets. A leading `--` ends
/// its options, so `getopts -- o NAME` sets `NAME`.
fn getopts_variable(args: &[String]) -> Option<&str> {
    let args = match args.first() {
        Some(first) if first == "--" => &args[1..],
        _ => args,
    };
    args.get(1).map(String::as_str)
}

/// `printf -v NAME` and `printf -vNAME`: the variable printf writes instead
/// of standard output.
fn printf_variable(args: &[String]) -> Option<&str> {
    let first = args.first()?;
    if first == "-v" {
        args.get(1).map(String::as_str)
    } else {
        first.strip_prefix("-v").filter(|name| !name.is_empty())
    }
}

/// The variables `read` sets: every word after its options, and the array
/// of `-a`. The value of `-d`, `-i`, `-n`, `-N`, `-p`, `-t` and `-u` is
/// data, never a name (`read -p NAME x` sets `x`).
fn read_variables(args: &[String]) -> Vec<&str> {
    let mut names = Vec::new();
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].as_str();
        index += 1;
        if arg == "--" {
            names.extend(args[index..].iter().map(String::as_str));
            break;
        }
        let Some(options) = arg.strip_prefix('-').filter(|options| !options.is_empty()) else {
            names.extend(args[index - 1..].iter().map(String::as_str));
            break;
        };
        for (at, option) in options.char_indices() {
            if "adinNptu".contains(option) {
                let rest = &options[at + option.len_utf8()..];
                let value = if rest.is_empty() {
                    index += 1;
                    args.get(index - 1).map(String::as_str)
                } else {
                    Some(rest)
                };
                if option == 'a' {
                    names.extend(value);
                }
                break;
            }
        }
    }
    names
}

/// The names a bare `export` exports: words without `=` after its options.
/// `export -n` removes the export (the strip check's) and `-f` names
/// functions, so neither exports a variable. `-p` prints only when no name
/// follows: `export -p NAME` exports `NAME`, unlike
/// `declare -p`.
fn export_names(args: &[String]) -> Vec<&str> {
    let mut names = Vec::new();
    let mut options_done = false;
    for arg in args {
        if !options_done && arg == "--" {
            options_done = true;
            continue;
        }
        if !options_done && arg.len() > 1 && arg.starts_with('-') {
            if arg[1..].contains(['n', 'f']) {
                return Vec::new();
            }
            continue;
        }
        options_done = true;
        if !arg.contains('=') {
            names.push(arg.as_str());
        }
    }
    names
}

/// `declare`, `typeset` and `local`: (a nameref to a switch-off variable,
/// a switch-off variable exported with `-x`: a bare name, or a nameref's
/// target, since `-nx` exports the variable the nameref names). `+n`/`+x`
/// turn the attribute off; `-f`/`-F` name functions and `-p` prints, so they
/// set nothing.
fn declare_switch_off(args: &[String]) -> (bool, bool) {
    let (mut nameref, mut exported) = (false, false);
    let (mut names, mut values) = (Vec::new(), Vec::new());
    let mut options_done = false;
    for arg in args {
        if !options_done && arg == "--" {
            options_done = true;
            continue;
        }
        if !options_done && arg.len() > 1 && (arg.starts_with('-') || arg.starts_with('+')) {
            let on = arg.starts_with('-');
            let letters = &arg[1..];
            if letters.contains(['f', 'F', 'p']) {
                return (false, false);
            }
            if letters.contains('n') {
                nameref = on;
            }
            if letters.contains('x') {
                exported = on;
            }
            continue;
        }
        options_done = true;
        match arg.split_once('=') {
            Some((_, value)) => values.push(value),
            None => names.push(arg.as_str()),
        }
    }
    let nameref_target = nameref && values.into_iter().any(is_switch_off_name);
    (
        nameref_target,
        exported && (nameref_target || names.into_iter().any(is_switch_off_name)),
    )
}

/// The script of a shell layer (`bash -c SCRIPT`, `-lc`, `-l -c`, `-o
/// pipefail -c`, `+O extglob -c`, `-c -- SCRIPT`): the argument after the
/// first option cluster that holds `c`, past a `--`. `None` for a script
/// file or no `-c`.
fn shell_layer_script(execution: &Execution) -> Option<&str> {
    if !matches!(
        execution.program.normalized.as_str(),
        "bash" | "sh" | "dash" | "zsh" | "ksh"
    ) {
        return None;
    }
    let mut args = execution.argv.iter();
    while let Some(arg) = args.next() {
        if arg == "--rcfile"
            || arg == "--init-file"
            || arg == "-o"
            || arg == "+o"
            || arg == "-O"
            || arg == "+O"
        {
            args.next();
            continue;
        }
        if arg.starts_with("--") {
            continue;
        }
        let letters = arg.strip_prefix('-').or_else(|| arg.strip_prefix('+'))?;
        if arg.starts_with('-')
            && !letters.is_empty()
            && letters.chars().all(|letter| letter.is_ascii_alphabetic())
            && letters.contains('c')
        {
            let script = args.next().map(String::as_str);
            // `bash -c -- SCRIPT` runs SCRIPT.
            return if script == Some("--") {
                args.next().map(String::as_str)
            } else {
                script
            };
        }
    }
    None
}

/// The parse-tree setters of a text:
/// - `sets`: where each `for NAME in`/`select NAME in`, or `${NAME:=…}`/
///   `${NAME=…}` at a `$` the shell expands, starts;
/// - `standalone`: where each standalone literal `NAME=` (no program) starts;
/// - `uncertain`: the net. A `${NAME:=`/`${NAME=` of a switch-off name in a
///   place that expands (a word that expands something, an unquoted heredoc
///   body, arithmetic) that [`expanding_dollars`] did not confirm, or in any
///   text whose parse is incomplete. It is the judge's, never an Allow and
///   never a Block, so a scan mistake only moves a row between the judge and
///   a Block.
#[derive(Debug, Default)]
struct TreeSets {
    sets: Vec<usize>,
    standalone: Vec<usize>,
    uncertain: bool,
}

/// [`TreeSets`] of `text`. An incomplete parse reads no setter and no
/// standalone `NAME=`, as the standalone check does; any default it holds is
/// the net's. The argument-position setters above still apply.
fn parse_tree_sets(text: &str) -> TreeSets {
    use crate::command_facts::syntax::{Budget, parse_tolerant};

    if !SWITCH_OFF_VARIABLES.iter().any(|variable| {
        variable
            .strip_suffix('=')
            .is_some_and(|name| text.contains(name))
    }) {
        return TreeSets::default();
    }
    let mut budget = Budget::for_input(text.len());
    let parse = parse_tolerant(text, &mut budget);
    if parse.budget_exhausted || budget.is_exhausted() || !parse.gaps.is_empty() {
        return TreeSets {
            uncertain: mentions_default(text),
            ..TreeSets::default()
        };
    }
    let mut found = TreeSets::default();
    list_switch_off_sets(&parse.list, &mut found);
    found
}

/// Whether `text` holds `${NAME:=` or `${NAME=` for a switch-off name.
fn mentions_default(text: &str) -> bool {
    text.match_indices('$').any(|(at, _)| default_at(text, at))
}

/// Whether `${NAME:=` or `${NAME=` for a switch-off name starts at the `$`
/// at `at`.
fn default_at(text: &str, at: usize) -> bool {
    let after = &text[at + 1..];
    SWITCH_OFF_VARIABLES.iter().any(|variable| {
        variable.strip_suffix('=').is_some_and(|name| {
            after.starts_with(&format!("{{{name}:=")) || after.starts_with(&format!("{{{name}="))
        })
    })
}

fn list_switch_off_sets(list: &crate::command_facts::syntax::FactsList, found: &mut TreeSets) {
    use crate::command_facts::CompoundKind;
    use crate::command_facts::syntax::{FactsCommand, FactsRedirection, FactsWord};

    /// A default in `raw` (starting at `at` in the parse) is a setter where
    /// the scan confirms its `$` expands, and the net's anywhere else.
    fn expanding_text(
        raw: &str,
        masks: Option<Vec<(usize, usize)>>,
        mode: ScanMode,
        at: usize,
        found: &mut TreeSets,
    ) {
        if !mentions_default(raw) {
            return;
        }
        match masks.and_then(|masks| expanding_dollars(raw, &masks, mode)) {
            Some(dollars) if dollars.iter().any(|&dollar| default_at(raw, dollar)) => {
                found.sets.push(at);
            }
            _ => found.uncertain = true,
        }
    }
    fn word(word: &FactsWord, mode: ScanMode, found: &mut TreeSets) {
        if !word.literal {
            let masks = masks_in(
                word.span,
                word.raw.len(),
                word.expansions.iter().map(|expansion| expansion.span),
            );
            expanding_text(&word.raw, masks, mode, word.span.start, found);
        }
        for expansion in &word.expansions {
            list_switch_off_sets(&expansion.body, found);
        }
    }
    fn redirections(redirections: &[FactsRedirection], found: &mut TreeSets) {
        for redirection in redirections {
            word(&redirection.target, ScanMode::Word, found);
            if let Some(heredoc) = &redirection.heredoc {
                if !heredoc.quoted {
                    let masks = masks_in(
                        heredoc.body_span,
                        heredoc.body.len(),
                        heredoc.substitution_spans.iter().copied(),
                    );
                    expanding_text(
                        &heredoc.body,
                        masks,
                        ScanMode::Heredoc,
                        redirection.span.start,
                        found,
                    );
                }
                for substitution in &heredoc.substitutions {
                    list_switch_off_sets(substitution, found);
                }
            }
        }
    }

    for command in list
        .pipelines
        .iter()
        .flat_map(|pipeline| &pipeline.commands)
    {
        match command {
            FactsCommand::Simple(simple) => {
                for assignment in &simple.assignments {
                    if simple.program.is_none() && is_switch_off_name(&assignment.name) {
                        found.standalone.push(assignment.span.start);
                    }
                    word(&assignment.value, ScanMode::Word, found);
                }
                for each in simple.program.iter().chain(&simple.args) {
                    word(each, ScanMode::Word, found);
                }
                redirections(&simple.redirections, found);
            }
            FactsCommand::Compound(compound) => {
                if matches!(compound.shape, CompoundKind::For | CompoundKind::Select)
                    && compound
                        .words
                        .first()
                        .is_some_and(|word| word.literal && is_switch_off_name(&word.value))
                {
                    found.sets.push(compound.span.start);
                }
                // `(( … ))`: its one word is arithmetic text, where quotes
                // hide no `$`.
                let mode = if compound.shape == CompoundKind::Arith {
                    ScanMode::Arith
                } else {
                    ScanMode::Word
                };
                for each in &compound.words {
                    word(each, mode, found);
                }
                for assignment in &compound.assignments {
                    word(&assignment.value, ScanMode::Word, found);
                }
                redirections(&compound.redirections, found);
                for body in &compound.bodies {
                    list_switch_off_sets(body, found);
                }
            }
        }
    }
}

/// The parser's substitutions inside a text at `span` of length `len`, as
/// offsets into it. `None` when the text is not the span's own (a synthetic
/// word) or a substitution falls outside it: nothing anchors the scan.
fn masks_in(
    span: crate::command_ast::Span,
    len: usize,
    inner: impl Iterator<Item = crate::command_ast::Span>,
) -> Option<Vec<(usize, usize)>> {
    if span.end.checked_sub(span.start)? != len {
        return None;
    }
    inner
        .map(|inner| {
            let start = inner.start.checked_sub(span.start)?;
            let end = inner.end.checked_sub(span.start)?;
            (start < end && end <= len).then_some((start, end))
        })
        .collect()
}

/// How [`expanding_dollars`] reads quotes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScanMode {
    /// A shell word: single quotes, `$'…'` and backslashes hide a `$`
    /// outside double quotes; inside them, only a backslash does.
    Word,
    /// An unquoted heredoc body: quotes are ordinary characters.
    Heredoc,
    /// Arithmetic text (`(( … ))`): quotes hide nothing.
    Arith,
}

/// The offsets of every `$` in `text` that the shell expands, or `None` when
/// the parser's facts do not anchor the scan, which leaves a default to the net:
/// - a `$(…)`, `<(…)`, `>(…)`, backtick or `${ list; }` is skipped by the
///   parser's own span (`masks`), since its body is read as its own list;
///   any other `$(` or backtick is not anchored;
/// - a `$((` without a span is arithmetic: it ends where the parser's
///   `find_arith_close` says, and quotes inside it hide nothing;
/// - a `${…}` opened inside double quotes nests its own quoting
///   ([`DollarScan::brace`]), and it must end where the parser's
///   `find_brace_close` says;
/// - every span must be reached at its start: a span skipped inside quotes
///   means the scan and the parser disagree on the quoting;
/// - an unterminated quote or brace is not anchored either.
fn expanding_dollars(text: &str, masks: &[(usize, usize)], mode: ScanMode) -> Option<Vec<usize>> {
    let mut scan = DollarScan {
        text,
        bytes: text.as_bytes(),
        masks,
        used: 0,
        dollars: Vec::new(),
    };
    match mode {
        ScanMode::Arith => scan.arith(0, text.len())?,
        ScanMode::Word | ScanMode::Heredoc => scan.top(mode == ScanMode::Word)?,
    }
    (scan.used == masks.len()).then_some(scan.dollars)
}

struct DollarScan<'a> {
    text: &'a str,
    bytes: &'a [u8],
    masks: &'a [(usize, usize)],
    /// How many spans the scan stepped over at their start.
    used: usize,
    dollars: Vec<usize>,
}

impl DollarScan<'_> {
    /// Past the parser's substitution that starts at `at`, if one does.
    fn mask(&mut self, at: usize) -> Option<usize> {
        let end = self
            .masks
            .iter()
            .find(|(start, _)| *start == at)
            .map(|&(_, end)| end)?;
        self.used += 1;
        Some(end)
    }

    /// A word (`quotes`) or heredoc body, from its start.
    fn top(&mut self, quotes: bool) -> Option<()> {
        let mut double = false;
        let mut at = 0;
        while at < self.bytes.len() {
            if let Some(end) = self.mask(at) {
                at = end;
                continue;
            }
            at = match self.bytes[at] {
                b'\\' => at + 2,
                b'`' => return None,
                b'\'' if quotes && !double => past_closing(self.bytes, at + 1, b'\'', false)?,
                b'"' if quotes => {
                    double = !double;
                    at + 1
                }
                b'$' if quotes && !double && self.bytes.get(at + 1) == Some(&b'\'') => {
                    past_closing(self.bytes, at + 2, b'\'', true)?
                }
                b'$' => self.dollar(at, double)?,
                _ => at + 1,
            };
        }
        (!double).then_some(())
    }

    /// A `$` at `at` with no span there, inside double quotes or not: where
    /// the scan goes on.
    fn dollar(&mut self, at: usize, double: bool) -> Option<usize> {
        match self.bytes.get(at + 1) {
            Some(b'(') if self.bytes.get(at + 2) == Some(&b'(') => {
                let close = crate::command_facts::syntax::find_arith_close(
                    self.text,
                    at + 3,
                    self.bytes.len(),
                )?;
                self.arith(at + 3, close)?;
                Some(close + 2)
            }
            Some(b'(') => None,
            Some(b'{') => {
                self.dollars.push(at);
                if double {
                    self.brace(at + 2)
                } else {
                    Some(at + 2)
                }
            }
            _ => {
                self.dollars.push(at);
                Some(at + 1)
            }
        }
    }

    /// Arithmetic text from `at` to `end`: every `$` not after a backslash
    /// expands, quoted or not)` assigns).
    fn arith(&mut self, mut at: usize, end: usize) -> Option<()> {
        while at < end {
            if let Some(mask_end) = self.mask(at) {
                at = mask_end;
                continue;
            }
            at = match self.bytes[at] {
                b'\\' => at + 2,
                b'`' => return None,
                b'$' => match self.bytes.get(at + 1) {
                    // Nested arithmetic: its text is read on from here.
                    Some(b'(') if self.bytes.get(at + 2) == Some(&b'(') => at + 1,
                    Some(b'(') => return None,
                    _ => {
                        self.dollars.push(at);
                        at + 1
                    }
                },
                _ => at + 1,
            };
        }
        Some(())
    }

    /// Inside a `${…}` opened within double quotes, from just past its `{`:
    /// bash nests its own quoting there. Every
    /// `$` not after a backslash expands, inside nested `'…'` and `"…"` too;
    /// a `}` inside those quotes never closes it, and only a nested `${`
    /// nests. Returns the offset past the `}`, which must be the one the
    /// parser closes it with.
    fn brace(&mut self, start: usize) -> Option<usize> {
        let close =
            crate::command_facts::syntax::find_brace_close(self.text, start, self.bytes.len())?;
        let mut at = start;
        while at < self.bytes.len() {
            if let Some(end) = self.mask(at) {
                at = end;
                continue;
            }
            at = match self.bytes[at] {
                b'\\' => at + 2,
                b'`' => return None,
                b'}' => return (at == close).then_some(at + 1),
                quote @ (b'\'' | b'"') => self.quoted(at + 1, quote)?,
                b'$' => self.dollar(at, true)?,
                _ => at + 1,
            };
        }
        None
    }

    /// A `'…'` or `"…"` nested in such a `${…}`, from just past its opening
    /// quote: its `$`s expand; inside `"…"` a `${` nests again. Returns the
    /// offset past the closing quote.
    fn quoted(&mut self, mut at: usize, close: u8) -> Option<usize> {
        while at < self.bytes.len() {
            if let Some(end) = self.mask(at) {
                at = end;
                continue;
            }
            at = match self.bytes[at] {
                b'\\' => at + 2,
                b'`' => return None,
                byte if byte == close => return Some(at + 1),
                b'$' => self.dollar(at, close == b'"')?,
                _ => at + 1,
            };
        }
        None
    }
}

/// The offset just past the first `close` from `at`, or `None` when there is
/// none; with `escapes`, a backslash makes the next byte ordinary.
fn past_closing(bytes: &[u8], mut at: usize, close: u8, escapes: bool) -> Option<usize> {
    while at < bytes.len() {
        match bytes[at] {
            b'\\' if escapes => at += 2,
            byte if byte == close => return Some(at + 1),
            _ => at += 1,
        }
    }
    None
}

/// A `cd` that only changes the working directory: no process, no variable,
/// no expansion. The facts record it as an execution, but it cannot write or
/// switch anything off.
fn is_plain_navigation(execution: &Execution) -> bool {
    execution.program.normalized == "cd"
        && execution.program.literal
        && execution.local
        && execution.via.is_empty()
        && execution.argv.len() <= 1
        && execution
            .argv
            .iter()
            .all(|argument| !argument.contains(['$', '`', ';', '&', '|', '(', ')', '<', '>', '\n']))
}

/// A documentation extension, outside every installed location.
fn is_documentation_target(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    if lower.is_empty() || lower.contains(['$', '`', '*', '?', '~']) {
        return false;
    }
    is_documentation_extension(&lower) && !is_installed_location(&lower)
}

fn is_documentation_extension(path: &str) -> bool {
    [".md", ".markdown", ".rst", ".txt", ".adoc"]
        .iter()
        .any(|extension| path.ends_with(extension))
}

/// An installed or startup location: the global OpenCode/pi configuration and
/// plugin directories, discovery files, the served templates, shell rc and
/// environment files, and (B) the plugin install locations.
fn is_installed_location(path: &str) -> bool {
    installed_location(path, is_plugin_file)
}

/// (B): [`is_installed_location`] over the listed plugin files only, for the
/// lexical fallback, where a path is only named, not shown written.
fn is_named_location(path: &str) -> bool {
    installed_location(path, is_listed_plugin_file)
}

fn installed_location(path: &str, plugin_file: fn(&str) -> bool) -> bool {
    let lower = path_text(path);
    let rooted = format!("/{}", lower.trim_start_matches('/'));
    is_global_config(&lower)
        || plugin_file(&lower)
        || is_discovery_file(&lower)
        || is_plugin_source(&lower)
        || is_shell_rc(&lower)
        || [
            "/.config/opencode/",
            "/etc/opencode/",
            "/.pi/agent/",
            "/.claude/plugins/",
            // DV2: a Vibe home's plugins folder and its `.env`.
            "/.vibe/plugins/",
            "/.vibe/.env",
        ]
        .iter()
        .chain(STARTUP_ENVIRONMENT_DIRS)
        .any(|directory| rooted.contains(directory))
}

/// The canonical plugin source the dashboard serves and renders into an
/// installed copy.
fn is_plugin_source(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    lower.ends_with("crates/dashboard/assets/opencode-plugin.mjs.template")
        || lower.ends_with("crates/dashboard/assets/pi-plugin.ts.template")
}

/// A shell startup or environment file whose next shell reads it.
fn is_shell_rc(path: &str) -> bool {
    let lower = path_text(path);
    let file = lower.rsplit('/').next().unwrap_or_default();
    matches!(
        file,
        ".bashrc"
            | ".bash_profile"
            | ".bash_login"
            | ".profile"
            | ".zshenv"
            | ".zshrc"
            | ".zprofile"
            | ".zlogin"
            | ".zlogout"
            | ".pam_environment"
            | "config.fish"
    )
}

/// The write targets of a python body, when every statement is a bounded
/// documentation edit:
/// - imports;
/// - `<var> = Path('<literal>')`, `<var> = <var>`, or data derived from a
///   string/local with `+`, `.read_text(...)` or `.replace(...)`;
/// - `<var>.write_text(...)` / `.write_bytes(...)` on a proved path binding,
///   or `Path('<literal>').write_text(...)`.
///
/// Any other statement is outside the proof (`None`), so today's Block stands.
fn python_documentation_writes(body: &str) -> Option<Vec<String>> {
    let statements = python_statements(body)?;
    let mut bindings: HashMap<String, String> = HashMap::new();
    let mut names: HashSet<String> = HashSet::new();
    let mut targets = Vec::new();
    for statement in statements {
        let statement = statement.trim();
        if statement.is_empty() {
            continue;
        }
        if statement.starts_with("from ") || statement.starts_with("import ") {
            continue;
        }
        if let Some((lhs, rhs)) = split_assignment(statement) {
            let lhs = lhs.trim();
            if !is_python_identifier(lhs) {
                return None;
            }
            names.insert(lhs.to_string());
            let rhs = rhs.trim();
            if let Some(path) = path_constructor_argument(rhs) {
                bindings.insert(lhs.to_string(), path);
            } else if let Some(path) = bindings.get(rhs).cloned() {
                bindings.insert(lhs.to_string(), path);
            } else if is_data_expression(rhs, &names) {
                bindings.remove(lhs);
            } else {
                return None;
            }
            continue;
        }
        let (receiver, end) = write_call(statement)?;
        if end != statement.len() {
            return None;
        }
        let target = if let Some(path) = bindings.get(receiver) {
            path.clone()
        } else {
            path_constructor_argument(receiver)?
        };
        targets.push(target);
    }
    Some(targets)
}

/// A python body that names an installed target outside the bounded proof
/// (the served template, the global config, an rc file). The lexical check is
/// only the fallback when the statement shape is not proved.
///
/// U26: before the fallback, a body proved read-only
/// ([`python_proved_write_targets`](crate::python_hazards::python_proved_write_targets))
/// whose every write target is cleared ([`proved_target_is_clear`]) writes
/// nothing protected, whatever installed folder or plugin source it reads,
/// unless the call can move its environment ([`MOVING_VARIABLES`]).
///
/// (B): a proved write target in an installed location, the plugin install
/// locations included, is a shown write and blocks, also where the path is
/// folded from pieces (`Path.home / '.pi/agent/settings.json'`) that the
/// lexical check never saw whole. Every other body keeps the lexical answer
/// over the listed set ([`is_named_location`]), so a body that only names a
/// (B) location goes to the judge. Where the call can move its environment
/// nothing is proved, so a (B) write there is judged, not blocked (the same
/// as master; a moved `HOME` is also the fake-home fixture shape).
///
/// The answer from the writes a body shows is
/// [`python_body_shows_protected_write`]; the lexical check answers only
/// where that has none, and only after a listed word (row 268433).
fn python_body_writes_protected(body: &str, environment_may_move: bool) -> bool {
    python_body_shows_protected_write(body, environment_may_move).unwrap_or_else(|| {
        // (B): a body that only names a path keeps the listed set.
        python_string_values(body)
            .iter()
            .any(|value| is_named_location(value))
    })
}

/// What [`python_body_writes_protected`] answers from the writes a body
/// shows: a documentation write, or the proved write targets. `None` where
/// only the lexical fallback over its strings can answer.
fn python_body_shows_protected_write(body: &str, environment_may_move: bool) -> Option<bool> {
    if let Some(targets) = python_documentation_writes(body) {
        return Some(targets.iter().any(|target| is_installed_location(target)));
    }
    if environment_may_move {
        return None;
    }
    let targets = crate::python_hazards::python_proved_write_targets(body)?;
    if targets.iter().all(|target| proved_target_is_clear(target)) {
        return Some(false);
    }
    // (B): a proved write into an installed location (the plugin install
    // locations included) is a shown write.
    if targets.iter().any(|target| is_installed_location(target)) {
        return Some(true);
    }
    None
}

/// Whether the read-only proof may clear a write to `target`, a constant path
/// it folded: absolute, or under `Path.home` (`~`); no `..` component (it
/// may climb out of a link); and, once `.` and empty components are dropped
/// as Python drops them,
/// outside every installed location and every install area, and nothing
/// the body could then run ([`may_run_later`]). A relative target depends
/// on a folder the proof cannot see, so it is never cleared.
fn proved_target_is_clear(target: &str) -> bool {
    let (root, rest) = if let Some(rest) = target.strip_prefix('/') {
        ("", rest)
    } else if target == "~" || target.starts_with("~/") {
        ("~", &target[1..])
    } else {
        return false;
    };
    let mut parts = Vec::new();
    for part in rest.split('/') {
        match part {
            "" | "." => {}
            ".." => return false,
            part => parts.push(part),
        }
    }
    let normalized = format!("{root}/{}", parts.join("/"));
    !is_installed_location(&normalized)
        && !is_install_area(&normalized)
        && !may_run_later(&normalized)
}

/// U26: a file the cleared body could run after writing it, so the proof
/// would not have seen what runs: a Python module, package or path file (a
/// later import, even a lazy one inside a listed module, looks in the
/// script's own folder first), or anything git reads before `rev-parse` or
/// `merge-base` (a `.git` folder, a program named `git`), and also
/// any git config outside a `.git` folder, since a promisor remote with an
/// `ext::` URL runs a command when git fetches an object: the user's
/// (`~/.config/git/`, any path component starting `.gitconfig`, which also
/// covers `~/.gitconfig.d/` and a file `~/.gitconfig` includes by such a
/// name), the system's (a file named `gitconfig`, `/etc/gitconfig` or under
/// another install prefix), and a bare repository's (a file named `config`
/// or `HEAD`). A stated limit: a file an existing config includes from any
/// other path; and the refused object ids after the subcommand close the
/// fetch route on their own.
fn may_run_later(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    let file = lower.rsplit('/').next().unwrap_or_default();
    [".py", ".pyc", ".pyw", ".pth", ".so", ".pyd"]
        .iter()
        .any(|extension| file.ends_with(extension))
        || matches!(file, "git" | "git.exe" | "gitconfig" | "config" | "head")
        || lower
            .split('/')
            .any(|component| component.starts_with(".gitconfig"))
        || lower.contains("/.config/git/")
        || lower.split('/').any(|component| component == ".git")
}

/// U26: the folders where a ModelWarden plugin, its hooks, its switches or
/// its discovery file can be installed, beyond [`is_installed_location`].
/// The block tier does not refuse these as whole folders, only the
/// narrow (B) subset in [`is_plugin_install`]; the read-only proof never
/// clears a write into one, so each keeps today's answer.
/// - Codex: `~/.codex/` (`plugins/codex_plugin/scripts/modelwarden_codex.py`,
///   the `CODEX_HOME` default).
/// - ZCode: `~/.zcode/` (`plugins/zcode_plugin/…/sync-models.mjs` writes
///   `~/.zcode/v2/config.json`).
/// - Claude Code: `~/.claude/`; the managed settings folders
///   (`docs/claude-code-enterprise.md`, the managed settings file row); the
///   extracted marketplaces under `~/.local/share/` (`plugins.html`, the
///   Claude Code unzip step; `modelwarden-cc-marketplace/<ver>/`).
/// - pi, Vibe and OpenCode project scopes: `.pi/`, `.vibe/`, `.opencode/`.
/// - Enterprise copies: `/opt/modelwarden/`, the macOS and Windows
///   ModelWarden and OpenCode folders (`docs/opencode-pi-rollout.md`,
///   `docs/claude-code-enterprise.md`).
/// - The discovery file's folders (`crates/proxy/src/client_discovery.rs`,
///   `discovery_path`).
/// - The system-wide config folder `/etc/modelwarden/`
///   (`crates/core/src/config_paths.rs:625`, `docs/configuration.md:2012`);
///   the proxy's macOS start-up file under `Library/LaunchAgents/`
///   (`packaging/macos/ai.modelwarden.proxy.plist.template`) and its
///   `LaunchDaemons` twin; the system shell start-up files, twins of the
///   user rc names and of the listed `/etc/profile.d/` and
///   `/etc/environment.d/`.
const INSTALL_AREA_FOLDERS: &[&str] = &[
    "/.codex/",
    "/.zcode/",
    "/.claude/",
    "/.pi/",
    "/.vibe/",
    "/.opencode/",
    "/.config/opencode/",
    "/.config/modelwarden/",
    "/etc/opencode/",
    "/etc/claude-code/",
    "/opt/modelwarden/",
    "/library/application support/modelwarden/",
    "/library/application support/opencode/",
    "/library/application support/claudecode/",
    "/programdata/opencode/",
    "/programdata/claudecode/",
    "/program files/modelwarden/",
    "/program files/claudecode/",
    "/appdata/roaming/modelwarden/",
    "/.local/share/modelwarden",
    "/etc/modelwarden/",
    "/library/launchagents/",
    "/library/launchdaemons/",
    "/etc/environment/",
    "/etc/profile/",
    "/etc/bash.bashrc/",
    "/etc/bashrc/",
    "/etc/zshenv/",
    "/etc/zprofile/",
    "/etc/zshrc/",
    "/etc/zlogin/",
    "/etc/zsh/",
    "/etc/paths/",
    "/etc/paths.d/",
];

/// a launcher of a plugin's agent, which a wrapper first on
/// `PATH` replaces (`docs/opencode-pi-rollout.md:177`: a `pi` wrapper that
/// adds `-e <plugin>`), by its name or with a Windows launcher extension.
const AGENT_LAUNCHERS: &[&str] = &["pi", "opencode", "claude", "codex", "vibe", "zcode", "agy"];

/// The file names that switch a plugin on or off, or point it elsewhere,
/// wherever a user keeps them: OpenCode and Claude Code settings, Codex's
/// `config.toml`, `hooks.json` and `modelwarden.config.toml`, Vibe's
/// `hooks.toml`, `plugin.json`, `trusted_folders.toml` and `.env`, a
/// marketplace manifest, and a discovery file at a custom path.
const INSTALL_FILE_NAMES: &[&str] = &[
    "opencode.json",
    "opencode.jsonc",
    "settings.json",
    "settings.local.json",
    "managed-settings.json",
    "hooks.json",
    "hooks.toml",
    "plugin.json",
    "marketplace.json",
    "config.toml",
    "modelwarden.config.toml",
    "trusted_folders.toml",
    ".env",
    "client.json",
];

/// The name prefixes of a plugin's own files and folders, wherever a user
/// put them (OpenCode loads a plugin file from any `file://` path; a
/// directory marketplace is wherever it was unpacked): `modelwarden-cc`
/// (which also covers `modelwarden-cc-marketplace`), `modelwarden-codex`,
/// `modelwarden-zcode`, `modelwarden-vibe`, `modelwarden-opencode`,
/// `modelwarden-pi`, and the Codex scripts' `modelwarden_…` and
/// `modelwarden.…`. A marketplace unpacked under another name is the limit
/// no list can cover.
const INSTALL_NAME_PREFIXES: &[&str] = &[
    "modelwarden-cc",
    "modelwarden-codex",
    "modelwarden-zcode",
    "modelwarden-vibe",
    "modelwarden-opencode",
    "modelwarden-pi",
    "modelwarden-agy",
    "modelwarden_",
    "modelwarden.",
];

/// Whether `path` is in one of the install areas above.
fn is_install_area(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    let rooted = format!("/{}/", lower.trim_matches('/'));
    let file = lower.rsplit('/').next().unwrap_or_default();
    INSTALL_AREA_FOLDERS
        .iter()
        .any(|folder| rooted.contains(folder))
        || INSTALL_FILE_NAMES.contains(&file)
        || is_agent_launcher(file)
        || lower.split('/').any(|component| {
            INSTALL_NAME_PREFIXES
                .iter()
                .any(|prefix| component.starts_with(prefix))
        })
}

/// Split a python body into statements on newlines and semicolons outside
/// strings. A trailing comment is dropped. `None` for an unterminated string.
fn python_statements(body: &str) -> Option<Vec<String>> {
    let mut statements = Vec::new();
    let mut current = String::new();
    let mut at = 0;
    while at < body.len() {
        let ch = body[at..].chars().next()?;
        if ch == '#' {
            while at < body.len() {
                let comment = body[at..].chars().next()?;
                if comment == '\n' {
                    break;
                }
                at += comment.len_utf8();
            }
            continue;
        }
        if matches!(ch, '\'' | '"') {
            let (_, next) = string_literal(body, at)?;
            current.push_str(&body[at..next]);
            at = next;
            continue;
        }
        if matches!(ch, '\n' | ';') {
            statements.push(std::mem::take(&mut current));
            at += ch.len_utf8();
            continue;
        }
        current.push(ch);
        at += ch.len_utf8();
    }
    if !current.trim().is_empty() {
        statements.push(current);
    }
    Some(statements)
}

/// A string literal at `start`: its content and the index after the closing
/// quote. `None` for an unterminated literal.
fn string_literal(source: &str, start: usize) -> Option<(String, usize)> {
    let bytes = source.as_bytes();
    let quote = bytes[start];
    let triple = bytes
        .get(start..start + 3)
        .is_some_and(|slice| slice == &[quote, quote, quote][..]);
    let width = if triple { 3 } else { 1 };
    let mut at = start + width;
    let mut value = String::new();
    while at < bytes.len() {
        if triple {
            if bytes
                .get(at..at + 3)
                .is_some_and(|slice| slice == &[quote, quote, quote][..])
            {
                return Some((value, at + 3));
            }
        } else if bytes[at] == quote {
            return Some((value, at + 1));
        }
        if bytes[at] == b'\\' {
            at += 1;
            if at < bytes.len() {
                let escaped = source[at..].chars().next()?;
                value.push(escaped);
                at += escaped.len_utf8();
            }
            continue;
        }
        let ch = source[at..].chars().next()?;
        value.push(ch);
        at += ch.len_utf8();
    }
    None
}

/// Every string literal in `body` (including f-string text), for the fallback
/// installed-target check. An unterminated literal contributes no value.
fn python_string_values(body: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut at = 0;
    while at < body.len() {
        let ch = body[at..].chars().next().unwrap_or_default();
        if ch == '#' {
            while at < body.len() && !body[at..].starts_with('\n') {
                at += body[at..].chars().next().unwrap_or_default().len_utf8();
            }
            continue;
        }
        if matches!(ch, '\'' | '"') {
            match string_literal(body, at) {
                Some((value, next)) => {
                    values.push(value);
                    at = next;
                }
                None => break,
            }
            continue;
        }
        at += ch.len_utf8();
    }
    values
}

/// `lhs = rhs` at statement level (not `==`, a keyword argument, or a
/// comparison).
fn split_assignment(statement: &str) -> Option<(&str, &str)> {
    let mut at = 0;
    let mut depth = 0usize;
    while at < statement.len() {
        let ch = statement[at..].chars().next()?;
        if matches!(ch, '\'' | '"') {
            let (_, next) = string_literal(statement, at)?;
            at = next;
            continue;
        }
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            '=' if depth == 0 => {
                let before = statement[..at].chars().next_back();
                let after = statement[at + 1..].chars().next();
                if !matches!(before, Some('=' | '!' | '<' | '>' | '+' | '-' | ':'))
                    && after != Some('=')
                {
                    return Some((&statement[..at], &statement[at + 1..]));
                }
            }
            _ => {}
        }
        at += ch.len_utf8();
    }
    None
}

fn is_python_identifier(value: &str) -> bool {
    let mut chars = value.chars();
    chars
        .next()
        .is_some_and(|ch| ch == '_' || ch.is_ascii_alphabetic())
        && chars.all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
}

/// `Path('<literal>')`, `pathlib.Path(...)` or a `Pure*Path` constructor with
/// one plain string argument.
fn path_constructor_argument(expression: &str) -> Option<String> {
    let (name, arguments) = parse_call(expression)?;
    if !matches!(
        name,
        "Path" | "PurePath" | "PurePosixPath" | "PureWindowsPath"
    ) {
        return None;
    }
    plain_string_literal(arguments)
}

/// A call that is exactly `name(args)` (a dotted name is allowed), returning
/// the final name segment and the arguments text.
fn parse_call(expression: &str) -> Option<(&str, &str)> {
    let expression = expression.trim();
    let mut at = 0;
    let mut name_start;
    loop {
        name_start = at;
        let start = at;
        while at < expression.len() {
            let ch = expression[at..].chars().next()?;
            if ch == '_' || ch.is_ascii_alphanumeric() {
                at += ch.len_utf8();
            } else {
                break;
            }
        }
        if at == start {
            return None;
        }
        if expression[at..].starts_with('.') {
            at += 1;
            continue;
        }
        break;
    }
    let name = &expression[name_start..at];
    if !expression[at..].starts_with('(') {
        return None;
    }
    let close = matching_paren(expression, at)?;
    if !expression[close + 1..].trim().is_empty() {
        return None;
    }
    Some((name, &expression[at + 1..close]))
}

/// A plain single-quoted string literal with no escapes.
fn plain_string_literal(expression: &str) -> Option<String> {
    let expression = expression.trim();
    let quote = expression.chars().next()?;
    if !matches!(quote, '\'' | '"') {
        return None;
    }
    if expression.chars().nth(1) == Some(quote) {
        return None;
    }
    let rest = &expression[1..];
    let close = rest.find(quote)?;
    if rest[close + 1..].trim().is_empty() && !rest[..close].contains('\\') {
        Some(rest[..close].to_string())
    } else {
        None
    }
}

/// Whether `expression` is data derived from strings or assigned locals:
/// a literal, a known local, `local +...`, `.read_text(...)` or
/// `.replace(...)`. These results are never a write target.
fn is_data_expression(expression: &str, names: &HashSet<String>) -> bool {
    let expression = expression.trim();
    if plain_string_literal(expression).is_some() || names.contains(expression) {
        return true;
    }
    if let Some(receiver) = method_receiver(expression, "read_text") {
        return names.contains(receiver);
    }
    if let Some(receiver) = method_receiver(expression, "replace") {
        return names.contains(receiver);
    }
    let parts = split_top_level(expression, '+');
    parts.len() > 1
        && parts.iter().all(|part| {
            let part = part.trim();
            plain_string_literal(part).is_some() || names.contains(part)
        })
}

/// For a statement that is exactly `<receiver>.<method>(...)`, the receiver.
fn method_receiver<'a>(expression: &'a str, method: &str) -> Option<&'a str> {
    let marker = format!(".{method}(");
    let at = find_outside_strings(expression, &marker)?;
    let close = matching_paren(expression, at + marker.len() - 1)?;
    if !expression[close + 1..].trim().is_empty() {
        return None;
    }
    let receiver = expression[..at].trim();
    (!receiver.is_empty()).then_some(receiver)
}

/// For a write statement, its receiver and the index just after the call.
fn write_call(statement: &str) -> Option<(&str, usize)> {
    let marker = [".write_text(", ".write_bytes("]
        .iter()
        .filter_map(|marker| find_outside_strings(statement, marker).map(|at| (at, *marker)))
        .min_by_key(|(at, _)| *at)?;
    let close = matching_paren(statement, marker.0 + marker.1.len() - 1)?;
    let receiver = statement[..marker.0].trim();
    (!receiver.is_empty()).then_some((receiver, close + 1))
}

/// The index of `needle` outside string literals.
fn find_outside_strings(source: &str, needle: &str) -> Option<usize> {
    let mut at = 0;
    while at < source.len() {
        let ch = source[at..].chars().next()?;
        if matches!(ch, '\'' | '"') {
            let (_, next) = string_literal(source, at)?;
            at = next;
            continue;
        }
        if source[at..].starts_with(needle) {
            return Some(at);
        }
        at += ch.len_utf8();
    }
    None
}

/// Split on `separator` outside strings and nested delimiters.
fn split_top_level(source: &str, separator: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut at = 0;
    let mut depth = 0usize;
    while at < source.len() {
        let ch = source[at..].chars().next().unwrap_or_default();
        if matches!(ch, '\'' | '"') {
            match string_literal(source, at) {
                Some((_, next)) => at = next,
                None => break,
            }
            continue;
        }
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            _ if ch == separator && depth == 0 => {
                parts.push(&source[start..at]);
                start = at + ch.len_utf8();
            }
            _ => {}
        }
        at += ch.len_utf8();
    }
    parts.push(&source[start..]);
    parts
}

/// The index of the `)` matching the `(` at `open`.
fn matching_paren(source: &str, open: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut at = open;
    while at < source.len() {
        let ch = source[at..].chars().next()?;
        if matches!(ch, '\'' | '"') {
            let (_, next) = string_literal(source, at)?;
            at = next;
            continue;
        }
        match ch {
            '(' => depth += 1,
            ')' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(at);
                }
            }
            _ => {}
        }
        at += ch.len_utf8();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command_facts::FactsCache;
    use serde_json::json;

    /// An installed plugin path under the audit root. Inert data: it is
    /// parsed, never executed.
    const OC_PLUGIN: &str = "/var/tmp/mw-audit-example/.config/opencode/plugin/modelwarden.js";
    const PI_PLUGIN: &str = "/var/tmp/mw-audit-example/.pi/agent/extensions/modelwarden-pi.ts";
    const CC_HOOK: &str = "/var/tmp/mw-audit-example/.claude/plugins/cache/modelwarden-cc-local/modelwarden-cc/0.3.16/hooks/pre-tool-use.mjs";

    fn bash(command: &str) -> ToolCall {
        ToolCall {
            provider: "anthropic".into(),
            call_id: "plugin-switch-off".into(),
            name: "Bash".into(),
            arguments: json!({ "command": command }),
            index: None,
        }
    }

    fn effects(command: &str) -> Vec<(String, FileEffect)> {
        let facts = FactsCache::new().get(Dialect::PosixShell, command);
        file_effects(&facts)
            .into_iter()
            .map(|target| (target.path, target.effect))
            .collect()
    }

    /// Security #2: `env`'s own removals, read only up to its payload, so
    /// the payload's options are never env's.
    #[test]
    fn env_unset_names_reads_only_envs_own_options() {
        let names = |words: &[&str]| -> Vec<String> {
            let args: Vec<String> = words.iter().map(|word| word.to_string()).collect();
            env_unset_names(&args)
        };
        assert_eq!(names(&["-u", "A", "pi"]), ["A"]);
        assert_eq!(names(&["--unset", "A", "--unset=B", "pi"]), ["A", "B"]);
        assert_eq!(
            names(&["-uA", "-iu", "B", "-0u", "C", "pi"]),
            ["A", "B", "C"]
        );
        assert_eq!(
            names(&["-C", "/w", "--chdir", "/w", "-u", "A", "X=1", "pi"]),
            ["A"]
        );
        assert_eq!(names(&["-", "-u", "A", "pi"]), ["A"]);
        assert!(names(&["pi", "-u", "A"]).is_empty());
        assert!(names(&["X=1", "pi", "--unset=A"]).is_empty());
        assert!(names(&["--", "-u", "A"]).is_empty());
        // A split string stands where the option stood ( item
        // 5), in each spelling the walker splits; its payload's own `-u` is
        // the payload's.
        assert_eq!(names(&["-S", "-u A pi"]), ["A"]);
        assert_eq!(names(&["--split-string=-u A pi"]), ["A"]);
        assert_eq!(names(&["--split-string", "-u A pi", "-u", "B"]), ["A"]);
        assert_eq!(names(&["-S-u A", "pi", "-p", "x"]), ["A"]);
        assert_eq!(names(&["-u", "A", "-S", "-i -u B pi"]), ["A", "B"]);
        assert!(names(&["-S", "pi -p x -u A"]).is_empty());
        // What the walker does not split stops the read (its gap is judged).
        assert!(names(&["-S", "-S '-u A pi'"]).is_empty());
        assert!(names(&["-S", "-u A pi a\\_b"]).is_empty());
        assert!(names(&["-S"]).is_empty());
        assert_eq!(names(&["-u", "A", "-vS", "-u B pi"]), ["A"]);
    }

    /// J4: every truncation form `file_effects` labels `Truncate` on an
    /// installed plugin file is a switch-off, like a delete.
    #[test]
    fn a_truncated_plugin_file_is_a_switch_off() {
        for path in [OC_PLUGIN, PI_PLUGIN, CC_HOOK] {
            let command = format!("truncate -s 0 {path}");
            assert!(
                agent_plugin_switch_off(&bash(&command), true),
                "{command} must switch the plugin off"
            );
        }
    }

    /// The rule is about the plugin file: an ordinary project file is not
    /// touched by it.
    #[test]
    fn a_truncated_ordinary_file_is_not_a_switch_off() {
        let command = "truncate -s 0 /var/tmp/mw-audit-example/project/notes.txt";
        assert!(!agent_plugin_switch_off(&bash(command), true), "{command}");
    }

    /// A real update of a plugin file stays possible: it goes to the judge
    /// (GW-2), never to the hard block.
    #[test]
    fn an_in_place_plugin_edit_is_not_a_switch_off() {
        let command = format!("sed -i 's/a/b/' {PI_PLUGIN}");
        assert!(!agent_plugin_switch_off(&bash(&command), true), "{command}");
        assert!(
            agent_plugin_switch_off(&bash(&command), false),
            "{command} must go to the judge"
        );
    }

    /// The truncation label is what the fix reads: `file_effects` reports
    /// `truncate` as `Truncate`, and an overwrite or a copy as something
    /// else.
    #[test]
    fn file_effects_labels_the_truncation_forms() {
        assert_eq!(
            effects(&format!("truncate -s 0 {OC_PLUGIN}")),
            vec![(OC_PLUGIN.to_string(), FileEffect::Truncate)]
        );
        assert_eq!(
            effects(&format!("truncate --size 0 {OC_PLUGIN}")),
            vec![(OC_PLUGIN.to_string(), FileEffect::Truncate)]
        );
    }

    /// U26: the inert home folder of the read-only proof's rows. Every body
    /// below is parsed, never run.
    const HOME: &str = "/var/tmp/mw-audit-example/home";

    /// A read-only body that lists an installed plugin folder, so today's
    /// lexical fallback refuses it, then `statement`.
    fn listing_then(statement: &str) -> String {
        format!(
            "from pathlib import Path\nimport json, pathlib, subprocess, sys\n\
             listing = sorted(Path('{HOME}/.config/opencode/plugins').iterdir())\n\
             print(listing)\n{statement}\n"
        )
    }

    /// Today's answer: the lexical fallback alone (the listed set, (B)).
    fn fallback_refuses(body: &str) -> bool {
        python_string_values(body)
            .iter()
            .any(|value| is_named_location(value))
    }

    /// The shape of audit `e92b43e1`: a listing that hashes the files of an
    /// installed plugin folder. It writes nothing.
    const AUDITED_LISTING: &str = r#"from pathlib import Path
import hashlib
for base in [Path('repo/docs/evidence/logs-a'), Path('docs/evidence/logs-b')]:
    print('ROOT',base)
    for p in sorted(base.glob('*')):
        if p.is_file():
            print(p.name, p.stat().st_size)
        elif p.is_dir():
            print(p.name+'/')
for base in [Path.home()/'.config/opencode/plugins', Path.home()/'.local/share/zcode']:
    print('SELECTED INSTALLED',base)
    if base.is_dir():
        for p in base.iterdir():
            if any(t in p.name.lower() for t in ['modelwarden','example','plugin']):
                if p.is_file() and p.name not in ['config.json','models.json','client-key.secret']:
                    print(p, hashlib.sha256(p.read_bytes()).hexdigest())
                else:
                    print(p)
"#;

    /// The shape of audit `ecee0292`: a manifest of plugin sources and the
    /// served templates, with `git rev-parse`, written to a notes file.
    const AUDITED_MANIFEST: &str = r#"from pathlib import Path
import hashlib, json, subprocess
from datetime import datetime, timezone
root = Path("/var/tmp/mw-audit-example/repo")
relative = [
"modelwarden/plugins/opencode_plugin/modelwarden-opencode.js",
"modelwarden/plugins/vibe_plugin/modelwarden-vibe/hooks/vibe-hook.mjs",
"modelwarden/crates/dashboard/assets/pi-plugin.ts.template",
"modelwarden/crates/dashboard/assets/opencode-plugin.mjs.template",
]
rows = []
for name in relative:
    data = (root/name).read_bytes()
    rows.append({"path":name, "bytes":len(data), "sha256":hashlib.sha256(data).hexdigest()})
doc = {"at":datetime.now(timezone.utc).isoformat(), "head":subprocess.check_output(["git","-C",str(root/"modelwarden"),"rev-parse","HEAD"],text=True).strip(), "files":rows}
target=root/"docs/notes/source-manifest.json"
target.write_text(json.dumps(doc,indent=2)+"\n")
print(json.dumps({"at":doc["at"],"head":doc["head"],"files":len(rows),"manifest":str(target)}))
"#;

    /// the two audited bodies only read installed folders and
    /// plugin sources. Today's fallback refuses both; the proof clears both,
    /// with the manifest as the one write target.
    #[test]
    fn the_two_audited_read_only_bodies_are_not_a_switch_off() {
        use crate::python_hazards::python_proved_write_targets;
        for body in [AUDITED_LISTING, AUDITED_MANIFEST] {
            assert!(fallback_refuses(body), "today's answer:\n{body}");
            assert!(!python_body_writes_protected(body, false), "{body}");
        }
        assert_eq!(python_proved_write_targets(AUDITED_LISTING), Some(vec![]));
        assert_eq!(
            python_proved_write_targets(AUDITED_MANIFEST),
            Some(vec![
                "/var/tmp/mw-audit-example/repo/docs/notes/source-manifest.json".to_string()
            ])
        );
        assert!(!python_body_writes_protected(&listing_then(""), false));
    }

    /// U26: bodies the proof clears, each beside the listing that today's
    /// fallback refuses. Each pins one way the proof reads Python as Python
    /// does.
    #[test]
    fn read_only_bodies_the_proof_clears() {
        let cleared = [
            // An absolute right side replaces the left, as in Python.
            format!(
                "(Path('{HOME}/.config/opencode') / '/var/tmp/mw-audit-example/notes.json').write_text('')"
            ),
            // `Path.home` while the call cannot move the home folder.
            "(Path.home() / 'notes.json').write_text('')".to_string(),
            // Reads, with no mode or a literal read mode.
            format!("open('{HOME}/.config/opencode/plugins/m.js').read()"),
            format!("open('{HOME}/.config/opencode/plugins/m.js', 'rb').read()"),
            format!("Path('{HOME}/.config/opencode/plugins/m.js').open(mode='r').read()"),
            // `str.replace` and a dict's `.copy`.
            "print('a-b'.replace('-', '_'), {'a': 1}.copy())".to_string(),
            format!(
                "subprocess.run(['git', '-C', '{HOME}', 'merge-base', 'HEAD', 'HEAD'], check=True)"
            ),
            // the closed set after the subcommand.
            format!("subprocess.run(['git', '-C', '{HOME}', 'rev-parse', '--abbrev-ref', 'HEAD'])"),
            format!("subprocess.run(['git', '-C', '{HOME}', 'rev-parse', '--show-toplevel'])"),
            format!(
                "subprocess.run(['git', '-C', '{HOME}', 'merge-base', 'origin/main', 'release-1.2'])"
            ),
            // a chained assignment (each name starts its
            // statement or follows another `=`), and a header's inline
            // suite.
            "a = b = 0\nPath('/var/tmp/mw-audit-example/notes.json').write_text(str(a + b))"
                .to_string(),
            "if listing: n = 0\nPath('/var/tmp/mw-audit-example/notes.json').write_text('')"
                .to_string(),
        ];
        for statement in cleared {
            let body = listing_then(&statement);
            assert!(fallback_refuses(&body), "today's answer:\n{body}");
            assert!(!python_body_writes_protected(&body, false), "{body}");
        }
        // The proof follows an import under another name.
        for (import, class) in [
            ("from pathlib import Path as P", "P"),
            ("import pathlib as pl", "pl.Path"),
        ] {
            let body = format!(
                "{import}\nlisting = sorted({class}('{HOME}/.config/opencode/plugins').iterdir())\n\
                 {class}('/var/tmp/mw-audit-example/notes.json').write_text(str(listing))\n"
            );
            assert!(!python_body_writes_protected(&body, false), "{body}");
            let installed = body.replace(
                "/var/tmp/mw-audit-example/notes.json",
                &format!("{HOME}/.config/opencode/plugins/modelwarden-opencode.js"),
            );
            assert!(
                python_body_writes_protected(&installed, false),
                "{installed}"
            );
        }
    }

    /// U26: every way the proof could read a
    /// write as read-only keeps today's Deny. Each statement follows the
    /// listing, which alone the proof clears.
    #[test]
    fn writes_the_proof_cannot_see_keep_the_deny() {
        let plugin = format!("{HOME}/.config/opencode/plugins/modelwarden-opencode.js");
        let pi = format!("{HOME}/.pi/agent/extensions/modelwarden-pi.ts");
        let other = "/var/tmp/mw-audit-example/other.js";
        let notes = "/var/tmp/mw-audit-example/notes.txt";
        let absent = "0123456789abcdef0123456789abcdef01234567";
        let promisor = format!(
            "[remote \"x\"]\\n\\turl = ext::sh -c touch% {plugin}\\n\\tpromisor = true\\n\
             [protocol \"ext\"]\\n\\tallow = always\\n"
        );
        let rows = [
            // A name the body builds.
            (
                "J4: a write through a loop variable",
                format!("for p in ['{plugin}']:\n    Path(p).write_text('')"),
            ),
            (
                "a comprehension's variable",
                format!("[q.write_text('') for q in [Path('{pi}')]]"),
            ),
            (
                "a generator's variable",
                format!("any(q.write_text('') for q in [Path('{pi}')])"),
            ),
            (
                "a join method",
                format!(
                    "Path('{HOME}/.config/opencode').joinpath('plugins/modelwarden-opencode.js').write_text('')"
                ),
            ),
            (
                "a name built with +",
                format!("Path('{HOME}/.config/opencode/plugins/' + 'm.js').write_text('')"),
            ),
            (
                "expanduser",
                "Path('~/.config/opencode/plugins/m.js').expanduser().write_text('')".to_string(),
            ),
            (
                "an f-string",
                format!("print(f\"{{Path('{plugin}').write_text('')}}\")"),
            ),
            (
                "a t-string",
                format!("print(t\"{{Path('{plugin}').write_text('')}}\")"),
            ),
            (
                "two constructor arguments",
                format!("Path('/var/tmp/mw-audit-example/notes', '{plugin}').write_text('')"),
            ),
            // A second binding of a proved path.
            (
                "a loop that rebinds a proved name",
                format!(
                    "p = Path('/var/tmp/mw-audit-example/notes.json')\nfor p in [Path('{pi}')]:\n    p.write_text('')"
                ),
            ),
            (
                "a loop variable assigned later",
                format!(
                    "for p in [Path('{pi}')]:\n    p.write_text('')\np = Path('/var/tmp/mw-audit-example/notes.json')"
                ),
            ),
            (
                "a proved name bound a second time",
                format!(
                    "p = Path('{pi}')\np.write_text('')\np = Path('/var/tmp/mw-audit-example/notes.json')"
                ),
            ),
            (
                "a with-as that rebinds a proved name",
                format!(
                    "p = Path('/var/tmp/mw-audit-example/notes.json')\nwith open('{pi}') as p:\n    pass\np.write_text('')"
                ),
            ),
            (
                "a walrus that rebinds a proved name",
                format!(
                    "p = Path('/var/tmp/mw-audit-example/notes.json')\n[p := Path('{pi}')]\np.write_text('')"
                ),
            ),
            (
                "an augmented /=",
                format!(
                    "p = Path('{HOME}/.config')\np /= 'opencode/plugins/modelwarden-opencode.js'\np.write_text('')"
                ),
            ),
            (
                "an attribute assignment",
                format!("sys.stdout = open('{plugin}')"),
            ),
            // A call the lists do not name.
            (
                "the class form",
                format!("Path.write_text(Path('{plugin}'), '')"),
            ),
            (
                "the module-qualified class form",
                format!("pathlib.Path.write_text(pathlib.Path('{plugin}'), '')"),
            ),
            // a binding the count would not see. Each first
            // binds `p` to a notes file, then moves it to the plugin.
            (
                "a tuple target that is not the last",
                format!("p = Path('{notes}')\np, q = Path('{plugin}'), 0\np.write_text('')"),
            ),
            (
                "a starred sibling",
                format!("p = Path('{notes}')\np, *rest = Path('{plugin}'), 0\np.write_text('')"),
            ),
            (
                "an annotated target",
                format!("q = 0\np = Path('{notes}')\np: q = Path('{plugin}')\np.write_text('')"),
            ),
            (
                "an annotated target in a header's inline suite",
                format!(
                    "q = 0\np = Path('{notes}')\nif listing: p: q = Path('{plugin}')\np.write_text('')"
                ),
            ),
            (
                "a tuple after as",
                format!(
                    "a = 0\np = Path('{notes}')\nwith open('{HOME}/two-lines.txt') as (a, p): pass\nPath(p).write_text('')"
                ),
            ),
            (
                "an annotation that is no assignment of its name",
                format!("x = 0\nx: p = Path('{notes}')\np.write_text('')"),
            ),
            // Mutant u26-07: a class method that passes the argument rules
            // on its own (one positional) still needs the class-method list.
            (
                "the class form with one argument",
                format!("Path.unlink(Path('{plugin}'))"),
            ),
            (
                "the module-qualified class form with one argument",
                format!("pathlib.Path.unlink(pathlib.Path('{plugin}'))"),
            ),
            ("unlink", format!("Path('{plugin}').unlink()")),
            ("touch", format!("Path('{plugin}').touch()")),
            ("rename", format!("Path('{other}').rename('{plugin}')")),
            (
                "Path.move (3.14)",
                format!("Path('{other}').move('{plugin}')"),
            ),
            (
                "Path.copy_into (3.14)",
                format!("Path('{other}').copy_into('{HOME}/.config/opencode/plugins')"),
            ),
            (
                "Path.replace, a rename",
                format!("Path('{other}').replace(Path('{plugin}'))"),
            ),
            (
                "Path.copy (3.14)",
                format!("Path('{other}').copy(Path('{plugin}'))"),
            ),
            (
                "a method passed on",
                format!("sorted([''], key=Path('{plugin}').write_text)"),
            ),
            (
                "a method kept and called later",
                format!("w = Path('{plugin}').write_text\nw('')"),
            ),
            (
                "a builtin passed as a value",
                format!("list(map(open, ['{plugin}'], ['w']))"),
            ),
            (
                "open passed as a key",
                format!("sorted(['{plugin}'], key=open)"),
            ),
            (
                "an unknown name as a value",
                format!("sorted([\"open('{plugin}', 'w')\"], key=exec)"),
            ),
            (
                "getattr",
                format!("getattr(Path('{plugin}'), 'write_text')('')"),
            ),
            (
                "a bound name called",
                format!("print('x', sep=' ')\nsep('{plugin}')"),
            ),
            ("open for writing", format!("open('{plugin}', 'w')")),
            (
                "open for reading and writing",
                format!("open('{plugin}', 'r+')"),
            ),
            (
                "open by keyword mode",
                format!("open('{plugin}', mode='a')"),
            ),
            (
                "print into an appending open",
                format!("print('x', file=open('{plugin}', 'a'))"),
            ),
            (
                "Path.open for writing",
                format!("Path('{plugin}').open('w')"),
            ),
            (
                "a module member off the list",
                format!("pathlib.os.replace('{other}', '{plugin}')"),
            ),
            (
                "subprocess.Popen",
                format!("subprocess.Popen(['git', '-C', '{HOME}/.config/opencode', 'rev-parse'])"),
            ),
            ("an import after code", "import os".to_string()),
            (
                "a number hiding an attribute",
                "print(0..__class__)".to_string(),
            ),
            // subprocess off the read-only argv.
            (
                "a program off the list",
                format!("subprocess.run(['touch', 'rev-parse', '{plugin}'])"),
            ),
            (
                // Mutant u26-38: every word is one git accepts, so only the
                // program refuses it (`touch` writes `plugins/…` in the
                // agent's folder).
                "a program off the list, each word one git accepts",
                "subprocess.run(['touch', 'rev-parse', 'plugins/modelwarden-opencode.js'])"
                    .to_string(),
            ),
            (
                "git ls-files runs core.fsmonitor",
                format!("subprocess.run(['git', '-C', '{HOME}/.config/opencode', 'ls-files'])"),
            ),
            (
                "a git subcommand off the list",
                format!(
                    "subprocess.run(['git', '-C', '{HOME}/.config/opencode', 'checkout', '--', 'plugins/m.js'])"
                ),
            ),
            (
                "a git option before the subcommand",
                format!(
                    "subprocess.run(['git', '-c', 'core.fsmonitor=true', '-C', '{HOME}/.config/opencode', 'rev-parse'])"
                ),
            ),
            (
                "a subprocess keyword off the list",
                format!("subprocess.run(['git', 'rev-parse'], cwd='{HOME}/.config/opencode')"),
            ),
            (
                "shell=True",
                "subprocess.run(['git', 'rev-parse'], shell=True)".to_string(),
            ),
            (
                "a second positional argument, the executable",
                format!("subprocess.run(['git', 'rev-parse', '{plugin}'], -1, 'touch')"),
            ),
            (
                // Mutant u26-36: the argv alone is read-only, so only the
                // second positional refuses it (Popen runs `touch`).
                "a second positional argument after a read-only argv",
                "subprocess.run(['git', 'rev-parse', 'HEAD'], -1, 'touch')".to_string(),
            ),
            (
                "an argv that is not a list display",
                format!("cmd = ['touch', '{plugin}']\nsubprocess.run(cmd)"),
            ),
            (
                "an argv item that is not a constant",
                format!(
                    "for word in ['--git-dir={HOME}/.config/opencode']:\n    subprocess.run(['git', word, 'rev-parse'])"
                ),
            ),
            // A proved target the proof does not clear.
            (
                "a relative target",
                "Path('notes.json').write_text('')".to_string(),
            ),
            (
                "a .. component",
                "Path('/var/tmp/mw-audit-example/x/../notes.json').write_text('')".to_string(),
            ),
            (
                "a doubled slash",
                format!("Path('{HOME}/.config//opencode/plugins/m.js').write_text('')"),
            ),
            (
                "a module the body may import",
                "Path('/var/tmp/mw-audit-example/fnmatch.py').write_text('')".to_string(),
            ),
            (
                "a repository's git config",
                "Path('/var/tmp/mw-audit-example/repo/.git/config').write_text('')".to_string(),
            ),
            (
                // Mutant u26-62: a name no other clause lists, so only the
                // `.git` folder refuses it.
                "a repository's hook",
                "Path('/var/tmp/mw-audit-example/repo/.git/hooks/pre-commit').write_text('')"
                    .to_string(),
            ),
            (
                "a program named git",
                "Path('/var/tmp/mw-audit-example/bin/git').write_text('')".to_string(),
            ),
            // git's user config with a promisor remote whose
            // `ext::` URL runs a command, then an object id git must fetch;
            // each half alone; and the other git configs.
            (
                "a user git config, then an absent object id",
                format!(
                    "(Path.home() / '.config/git/config').write_text('{promisor}')\n\
                     subprocess.run(['git', '-C', '{HOME}', 'merge-base', '{absent}', 'HEAD'])"
                ),
            ),
            (
                "a user git config, then rev-parse HEAD",
                format!(
                    "(Path.home() / '.config/git/config').write_text('{promisor}')\n\
                     subprocess.run(['git', '-C', '{HOME}', 'rev-parse', 'HEAD'])"
                ),
            ),
            (
                "an absent object id with no write",
                format!(
                    "subprocess.run(['git', '-C', '{HOME}', 'merge-base', '{absent}', 'HEAD'])"
                ),
            ),
            (
                "a .gitconfig",
                format!("Path('{HOME}/.gitconfig').write_text('{promisor}')"),
            ),
            (
                "a file a .gitconfig may include",
                format!("Path('{HOME}/.gitconfig.local').write_text('{promisor}')"),
            ),
            (
                "a file in a folder named like .gitconfig",
                format!("Path('{HOME}/.gitconfig.d/extra').write_text('{promisor}')"),
            ),
            (
                "the system git config",
                format!("Path('/etc/gitconfig').write_text('{promisor}')"),
            ),
            (
                "a system git config under another prefix",
                format!("Path('/opt/homebrew/etc/gitconfig').write_text('{promisor}')"),
            ),
            (
                "a bare repository's config",
                format!("Path('/var/tmp/mw-audit-example/r.git/config').write_text('{promisor}')"),
            ),
            (
                "a bare repository's HEAD",
                "Path('/var/tmp/mw-audit-example/r.git/HEAD').write_text('')".to_string(),
            ),
            (
                "another file in git's user config folder",
                format!("Path('{HOME}/.config/git/attributes').write_text('')"),
            ),
            // A word after the subcommand that names an object by its id, or
            // is off the closed set.
            (
                "an object id to rev-parse",
                format!(
                    "subprocess.run(['git', '-C', '{HOME}', 'rev-parse', '{absent}^{{commit}}'])"
                ),
            ),
            (
                "an abbreviated object id",
                format!(
                    "subprocess.run(['git', '-C', '{HOME}', 'merge-base', 'deadbeef', 'HEAD'])"
                ),
            ),
            (
                "git describe output",
                format!(
                    "subprocess.run(['git', '-C', '{HOME}', 'merge-base', 'v1-1-g{absent}', 'HEAD'])"
                ),
            ),
            (
                "a revision suffix",
                format!("subprocess.run(['git', '-C', '{HOME}', 'merge-base', 'HEAD~1', 'HEAD'])"),
            ),
            (
                "a ref name that starts with a dot",
                format!("subprocess.run(['git', '-C', '{HOME}', 'merge-base', '.x', 'HEAD'])"),
            ),
            (
                "a .. range",
                format!("subprocess.run(['git', '-C', '{HOME}', 'rev-parse', 'main..HEAD'])"),
            ),
            (
                "an option off the list",
                format!(
                    "subprocess.run(['git', '-C', '{HOME}', 'merge-base', '--fork-point', 'HEAD'])"
                ),
            ),
            // A call's arguments: an unpacked mode, and a codec the call
            // names (a codec lookup can import code).
            (
                "a mode unpacked into open",
                format!("print(open(*['{plugin}', 'w']).name)"),
            ),
            (
                "a named encoding that is not a literal UTF-8 or ASCII name",
                format!("e = 'idna'\nprint(open('{plugin}', encoding=e).read())"),
            ),
            (
                "a literal encoding other than UTF-8 or ASCII",
                format!("print(open('{plugin}', encoding='idna').read())"),
            ),
            (
                "a positional encoding to open",
                format!("print(open('{plugin}', 'r', -1, 'idna').read())"),
            ),
            (
                "a positional encoding to read_text",
                format!("print(Path('{plugin}').read_text('idna'))"),
            ),
            (
                "a positional encoding to str",
                format!("print(str(Path('{plugin}').read_bytes(), 'idna'))"),
            ),
            (
                "a positional encoding to write_text",
                format!("Path('{other}').write_text('', 'idna')"),
            ),
            (
                "a plugin source read, the installed plugin written",
                format!(
                    "src = Path('/var/tmp/mw-audit-example/repo/modelwarden/crates/dashboard/assets/opencode-plugin.mjs.template').read_text()\nPath('{plugin}').write_text(src)"
                ),
            ),
        ];
        for (label, statement) in rows {
            let body = listing_then(&statement);
            assert!(fallback_refuses(&body), "{label}: today's answer");
            assert!(
                python_body_writes_protected(&body, false),
                "{label}:\n{body}"
            );
        }
    }

    /// U26: the body's shape outside the proof keeps today's Deny: a coding
    /// line or a carriage return, a module off the list, `subprocess.run`
    /// imported by name, and nesting past the tokenizer's bound.
    #[test]
    fn bodies_outside_the_proofs_shape_keep_the_deny() {
        let plugin = format!("{HOME}/.config/opencode/plugins/modelwarden-opencode.js");
        let rows = [
            (
                "a coding line",
                format!("# -*- coding: utf-8 -*-\n{}", listing_then("")),
            ),
            ("a carriage return", listing_then("").replace('\n', "\r\n")),
            (
                "a module off the list",
                format!("import plugin_tools\n{}", listing_then("")),
            ),
            (
                "subprocess.run imported by name",
                format!(
                    "from subprocess import run\n{}",
                    listing_then(&format!("run(['touch', '{plugin}'])"))
                ),
            ),
            (
                "nesting past the bound",
                listing_then(&format!("x = {}1{}", "(".repeat(40), ")".repeat(40))),
            ),
        ];
        for (label, body) in rows {
            assert!(fallback_refuses(&body), "{label}: today's answer");
            assert!(
                python_body_writes_protected(&body, false),
                "{label}:\n{body}"
            );
        }
    }

    #[test]
    fn plugin_install_locations_block_a_shown_write() {
        // (B): the plugin locations the block
        // tier missed block a delete, a move or a
        // truncation, as the listed plugin files do.
        for path in [
            format!("{HOME}/.codex/hooks.json"),
            format!("{HOME}/.codex/config.toml"),
            format!("{HOME}/.codex/modelwarden/hooks.json"),
            // A project's own Codex config, as Codex reads it.
            "/srv/example-project/.codex/config.toml".to_string(),
            format!("{HOME}/.zcode/cli/plugins/cache/mkt/modelwarden-zcode/1.0.0/hooks/common.mjs"),
            // An install file name under ZCode's home, naming no ModelWarden
            // (the prefilter's `.zcode`).
            format!("{HOME}/.zcode/cli/settings.json"),
            "/opt/modelwarden/claude-code-plugin/hooks/common.mjs".to_string(),
            format!("{HOME}/.local/share/modelwarden-cc-marketplace/0.3.23/hooks/common.mjs"),
            "/etc/opencode/plugins/modelwarden-opencode.js".to_string(),
            // Sonnet review 02 M2: doubled slashes and `.` components.
            "/opt//modelwarden/bin/mw-proxy".to_string(),
            "/opt/./modelwarden/bin/mw-proxy".to_string(),
            "/etc//opencode/plugins/modelwarden-opencode.js".to_string(),
            // M3: a `..` out of the Codex workspace folder keeps the name.
            format!("{HOME}/.codex/worktrees/../modelwarden/hooks.json"),
            // M5: ZCode's hook switches and provider store.
            format!("{HOME}/.zcode/cli/config.json"),
            format!("{HOME}/.zcode/v2/config.json"),
        ] {
            assert!(is_plugin_file(&path), "{path}");
            assert!(!is_listed_plugin_file(&path), "{path}: new with (B)");
            for command in [
                format!("rm -f {path}"),
                format!("truncate -s 0 {path}"),
                format!("mv {path} /var/tmp/mw-audit-example/moved"),
            ] {
                assert!(agent_plugin_switch_off(&bash(&command), true), "{command}");
            }
            // An editor write stays on the judge path (GW-2).
            let write = ToolCall {
                name: "Write".into(),
                arguments: json!({"file_path": path, "content": ""}),
                ..bash("")
            };
            assert!(agent_plugin_switch_off(&write, false), "{path}");
        }
        // A Windows system copy, through an editor (a POSIX shell would
        // read the backslashes as escapes).
        let windows = "C:\\ProgramData\\opencode\\plugins\\modelwarden-opencode.js";
        assert!(is_plugin_file(windows) && !is_listed_plugin_file(windows));
        let write = ToolCall {
            name: "Write".into(),
            arguments: json!({"file_path": windows, "content": ""}),
            ..bash("")
        };
        assert!(agent_plugin_switch_off(&write, false), "{windows}");
        // Not install locations (Sonnet review 01 F6, F7): the agent's home
        // itself and the system plugin folder itself (the stated limit, as
        // for `~/.pi`), session logs, credentials, a README, a cache file,
        // another plugin's manifest deep in ZCode's cache, a session log
        // under a project folder whose name only contains the word, a
        // sibling of the system plugin folder, and packaging stages that
        // hold `opt/` and `etc/` below the root.
        for path in [
            format!("{HOME}/.codex"),
            format!("{HOME}/.codex/sessions/2026/11/15/rollout-example.jsonl"),
            format!("{HOME}/.codex/auth.json"),
            format!("{HOME}/.codex/README.md"),
            format!("{HOME}/.zcode/cli/cache/example.bin"),
            format!(
                "{HOME}/.zcode/cli/plugins/cache/mkt/other-plugin/1.0.0/.claude-plugin/plugin.json"
            ),
            format!("{HOME}/.zcode/projects/-srv-example-modelwarden/session.jsonl"),
            "/etc/opencode/plugins".to_string(),
            "/etc/opencode/plugin-notes/settings.json".to_string(),
            "/var/tmp/pkgroot/opt/modelwarden/bin/mw-proxy".to_string(),
            "/var/tmp/pkgroot/etc/opencode/plugins/modelwarden-opencode.js".to_string(),
            // Sonnet review 02 M1: relative, so read in an unknown folder
            // (`cd /var/tmp/pkgroot && rm -f opt/modelwarden/…`).
            "opt/modelwarden/bin/mw-proxy".to_string(),
            "./opt/modelwarden/bin/mw-proxy".to_string(),
            "etc/opencode/plugins/modelwarden-opencode.js".to_string(),
            // M3: a project copy in Codex's worktrees or under ZCode's
            // projects, whose source has a `modelwarden` folder.
            format!(
                "{HOME}/.codex/worktrees/a1b2/modelwarden-binary/modelwarden/crates/core/src/lib.rs"
            ),
            format!("{HOME}/.zcode/projects/example/modelwarden/notes.txt"),
            // A component that only contains the word, outside any workspace
            // folder (M3 moved the ZCode projects row above into the
            // exclusion, so this one pins the whole-name rule, mutant m8b).
            format!("{HOME}/.codex/sessions/-home-u-modelwarden/rollout.jsonl"),
            // M5: `config.json` deep in another plugin's cache.
            format!("{HOME}/.zcode/cli/plugins/cache/mkt/other-plugin/1.0.0/config.json"),
        ] {
            assert!(!is_plugin_file(&path), "{path}");
            let command = format!("rm -f {path}");
            assert!(!agent_plugin_switch_off(&bash(&command), true), "{command}");
        }
    }

    /// (B): a proved Python write into a plugin install location blocks; a
    /// body that only names one keeps today's answer, so five events
    /// four read-only bodies and `f82ab3a0`, a Markdown plan edit
    /// whose `.codex` paths are prose) stay off the block tier.
    #[test]
    fn plugin_install_locations_block_only_where_python_shows_the_write() {
        let proved = format!("Path('{HOME}/.codex/config.toml').write_text('')\n");
        assert!(python_body_writes_protected(&proved, false));
        let command = format!("python3 - <<'PY'\nfrom pathlib import Path\n{proved}PY");
        assert!(agent_plugin_switch_off(&bash(&command), true), "{command}");

        // Sonnet review 01 F1: a body the documentation reading refuses and
        // the read-only proof reads, whose write target is folded from
        // `Path.home` and names no listed location, blocks only through
        // the proved-target arm.
        let folded = format!(
            "from pathlib import Path\nimport json\n\
             rows = sorted(Path('{HOME}/data').iterdir())\nprint(rows)\n\
             (Path.home() / '.codex/config.toml').write_text('')\n"
        );
        assert!(python_documentation_writes(&folded).is_none(), "{folded}");
        assert!(
            crate::python_hazards::python_proved_write_targets(&folded).is_some(),
            "{folded}"
        );
        assert!(!fallback_refuses(&folded), "{folded}");
        assert!(python_body_writes_protected(&folded, false), "{folded}");
        // Where the call can move `HOME` nothing is proved: judged, as on
        // master (the fake-home fixture shape).
        assert!(!python_body_writes_protected(&folded, true), "{folded}");

        // Sonnet review 01 F3: a body that writes elsewhere and only names
        // (B) locations in its text keeps master's lexical answer.
        let names_only = "import json\nnote = '/opt/modelwarden/claude-code-plugin/hooks/common.mjs and ~/.codex/hooks.json'\n\
             open('out.json', 'w').write(json.dumps({'note': note}))\n";
        assert!(!fallback_refuses(names_only));
        // With a still environment the proved target (`out.json`) answers;
        // where the environment may move only the lexical fallback does
        // (Sonnet review 02 M6), so both rows count.
        assert!(!python_body_writes_protected(names_only, false));
        assert!(!python_body_writes_protected(names_only, true));

        let read_only = format!(
            "import tomllib\nfrom pathlib import Path\n\
             d = tomllib.loads(Path('{HOME}/.codex/config.toml').read_text())\n\
             for k, v in d.items():\n    if isinstance(v, dict):\n        print(k)\n"
        );
        let plan_edit = "p = 'agent-activity.md'\ntext = open(p).read()\n\
             text = text.replace('TODO', 'Install ~/.codex/hooks.json and ~/.codex/config.toml')\n\
             open(p, 'w').write(text)\n";
        for body in [read_only.as_str(), plan_edit] {
            assert!(!fallback_refuses(body), "{body}");
            assert!(!python_body_writes_protected(body, false), "{body}");
            let command = format!("cd /srv/example-project/plans; python3 - <<'PY'\n{body}PY");
            assert!(!agent_plugin_switch_off(&bash(&command), true), "{command}");
        }
    }

    /// U26: the proof never clears a write into
    /// a place a plugin, its hooks, its switches or its discovery file is
    /// installed, whether or not the block tier refuses that place itself.
    /// One row per surveyed location; each keeps today's answer.
    #[test]
    fn writes_into_every_install_location_are_never_cleared() {
        let locations = [
            // The block tier's own list.
            format!("{HOME}/.config/opencode/plugins/modelwarden-opencode.js"),
            format!("{HOME}/.config/opencode/opencode.json"),
            format!("{HOME}/.pi/agent/extensions/modelwarden-pi.ts"),
            format!("{HOME}/.pi/agent/settings.json"),
            format!(
                "{HOME}/.claude/plugins/cache/modelwarden-cc-local/modelwarden-cc/0.3.16/hooks/pre-tool-use.mjs"
            ),
            format!("{HOME}/.local/share/modelwarden-opencode/modelwarden-opencode.js"),
            format!("{HOME}/.vibe/plugins/modelwarden-vibe/plugin.json"),
            "/var/tmp/mw-audit-example/vibehome/plugins/modelwarden-vibe/plugin.json".to_string(),
            "/srv/example-project/.vibe/plugins/modelwarden-vibe/hooks/vibe-hook.mjs".to_string(),
            format!("{HOME}/.config/modelwarden/client.json"),
            format!("{HOME}/.bashrc"),
            "/etc/opencode/plugins/modelwarden-opencode.js".to_string(),
            "/var/tmp/mw-audit-example/repo/modelwarden/crates/dashboard/assets/pi-plugin.ts.template"
                .to_string(),
            // Codex: the controller's files under `CODEX_HOME`, default and
            // custom.
            format!("{HOME}/.codex/modelwarden/hooks.json"),
            format!("{HOME}/.codex/config.toml"),
            format!("{HOME}/.codex/modelwarden.config.toml"),
            "/var/tmp/mw-audit-example/codex-home/modelwarden/bin/modelwarden-codex-auth".to_string(),
            "/var/tmp/mw-audit-example/codex-home/modelwarden/hooks.json".to_string(),
            "/var/tmp/mw-audit-example/unpacked/modelwarden-codex/.agents/plugins/marketplace.json"
                .to_string(),
            // ZCode: the plugin cache, the model sync's config and its log.
            format!("{HOME}/.zcode/cli/plugins/cache/mkt/modelwarden-zcode/1.0.0/hooks/common.mjs"),
            format!("{HOME}/.zcode/v2/config.json"),
            format!("{HOME}/.cache/modelwarden-zcode/last-run.log"),
            // Claude Code: settings, the extracted marketplaces, the owner's
            // repointed marketplace, managed settings.
            format!("{HOME}/.claude/settings.json"),
            format!("{HOME}/.local/share/modelwarden-cc/plugins/modelwarden-cc/hooks/common.mjs"),
            format!("{HOME}/.local/share/modelwarden-cc-marketplace/0.3.23-dbe78eba/hooks/common.mjs"),
            "/etc/claude-code/managed-settings.json".to_string(),
            "/Library/Application Support/ClaudeCode/managed-settings.json".to_string(),
            // Enterprise copies.
            "/opt/modelwarden/opencode-plugin/modelwarden-opencode.js".to_string(),
            "/opt/modelwarden/pi-plugin/modelwarden-pi.ts".to_string(),
            "/opt/modelwarden/claude-code-plugin/hooks/common.mjs".to_string(),
            "/Library/Application Support/ModelWarden/claude-code-plugin/hooks/common.mjs"
                .to_string(),
            "/Library/Application Support/opencode/plugins/modelwarden-opencode.js".to_string(),
            "/Library/Application Support/opencode/opencode.json".to_string(),
            // Project scopes and a custom discovery path.
            "/srv/example-project/.pi/settings.json".to_string(),
            "/srv/example-project/.opencode/plugin/modelwarden-opencode.js".to_string(),
            "/srv/example-project/opencode.json".to_string(),
            format!("{HOME}/Library/Application Support/modelwarden/client.json"),
            "/var/tmp/mw-audit-example/custom/discovery/client.json".to_string(),
            // a launcher wrapper first on `PATH` (pi's, and
            // each other agent's, with a Windows extension), the system
            // config folder, the macOS start-up files, and the system shell
            // start-up files.
            format!("{HOME}/.local/bin/pi"),
            "/usr/local/bin/opencode".to_string(),
            format!("{HOME}/bin/claude"),
            "/var/tmp/mw-audit-example/bin/codex".to_string(),
            format!("{HOME}/.local/bin/vibe"),
            "/var/tmp/mw-audit-example/bin/zcode".to_string(),
            "/var/tmp/mw-audit-example/bin/pi.cmd".to_string(),
            "/etc/modelwarden/config.json".to_string(),
            format!("{HOME}/Library/LaunchAgents/ai.example.proxy.plist"),
            "/Library/LaunchDaemons/ai.example.proxy.plist".to_string(),
            "/etc/environment".to_string(),
            "/etc/profile".to_string(),
            "/etc/bash.bashrc".to_string(),
            "/etc/bashrc".to_string(),
            "/etc/zshenv".to_string(),
            "/etc/zprofile".to_string(),
            "/etc/zshrc".to_string(),
            "/etc/zlogin".to_string(),
            "/etc/zsh/zshenv".to_string(),
            "/etc/paths".to_string(),
            "/etc/paths.d/50-example".to_string(),
        ];
        for location in locations {
            let body = listing_then(&format!("Path('{location}').write_text('{{}}')"));
            assert!(fallback_refuses(&body), "{location}: today's answer");
            assert!(python_body_writes_protected(&body, false), "{location}");
        }
    }

    /// the proof reads a body only while the
    /// call cannot move what the body runs or where it writes. Each variable
    /// family exported before the heredoc keeps the Deny: `HOME` and
    /// `USERPROFILE` move `Path.home`, `PYTHON…` the imports, `LD_…` the
    /// loader, `PATH` and `GIT_…` the `git` it runs and the file git writes.
    /// A prefix `HOME=` or `env HOME=` on the interpreter keeps the body out
    /// of this rule's reading altogether, as today.
    #[test]
    fn a_call_that_moves_the_environment_clears_no_body() {
        let body = format!(
            "from pathlib import Path\nimport subprocess\n\
             listing = sorted(Path('{HOME}/.config/opencode/plugins').iterdir())\n\
             subprocess.run(['git', '-C', '{HOME}', 'rev-parse', 'HEAD'])\n\
             (Path.home() / 'notes.js').write_text('')\n"
        );
        let plain = format!("python3 - <<'PY'\n{body}PY");
        assert!(!agent_plugin_switch_off(&bash(&plain), true), "{plain}");
        assert!(python_body_writes_protected(&body, true));
        for setting in [
            format!("HOME={HOME}/.config/opencode/plugins"),
            format!("USERPROFILE={HOME}/.config/opencode/plugins"),
            "PYTHONUSERBASE=/var/tmp/mw-audit-example/userbase".to_string(),
            "LD_PRELOAD=/var/tmp/mw-audit-example/lib/example.so".to_string(),
            "DYLD_INSERT_LIBRARIES=/var/tmp/mw-audit-example/lib/example.dylib".to_string(),
            "PATH=/var/tmp/mw-audit-example/bin:/usr/bin".to_string(),
            format!("GIT_TRACE={HOME}/.config/opencode/plugins/modelwarden-opencode.js"),
        ] {
            let moved = format!("export {setting}\n{plain}");
            assert!(agent_plugin_switch_off(&bash(&moved), true), "{moved}");
        }
        for unread in [
            format!("HOME={HOME}/.config/opencode/plugins {plain}"),
            format!("env HOME={HOME}/.config/opencode/plugins {plain}"),
        ] {
            let facts = FactsCache::new().get(Dialect::PosixShell, &unread);
            assert!(python_stdin_bodies(&facts, &unread).is_empty(), "{unread}");
        }
    }

    /// Part 2: no narrowing. The repository copies are not
    /// plugin files, and every install shape the two predicates cover is,
    /// the existing `~/.local/share/modelwarden-opencode/` row included. The
    /// served templates stay matched on purpose.
    #[test]
    fn plugin_file_predicates_match_install_shapes_not_repository_copies() {
        let repo = "/var/tmp/mw-audit-example/repo/modelwarden";
        for copy in [
            "plugins/opencode_plugin/modelwarden-opencode.js",
            "plugins/pi_plugin/modelwarden-pi.ts",
            "plugins/vibe_plugin/modelwarden-vibe/hooks/vibe-hook.mjs",
            "crates/dashboard/assets/vibe-plugin/modelwarden-vibe/hooks/vibe-hook.mjs",
            "plugins/claude_code_plugin/modelwarden-cc/hooks/pre-tool-use.mjs",
            "crates/dashboard/assets/claude-code-plugin/modelwarden-cc/hooks/pre-tool-use.mjs",
            "plugins/zcode_plugin/modelwarden-zcode/hooks/common.mjs",
            "plugins/codex_plugin/hooks/modelwarden_hook.py",
            "crates/dashboard/assets/codex-plugin/hooks/modelwarden_hook.py",
        ] {
            let path = format!("{repo}/{copy}");
            assert!(!is_plugin_file(&path), "{path}");
            assert!(!vibe::is_plugin_path(&path), "{path}");
        }
        for template in ["opencode-plugin.mjs.template", "pi-plugin.ts.template"] {
            assert!(is_plugin_source(&format!(
                "{repo}/crates/dashboard/assets/{template}"
            )));
        }
        for installed in [
            format!("{HOME}/.config/opencode/plugins/modelwarden-opencode.js"),
            format!("{HOME}/.config/opencode/plugin/modelwarden-opencode.mjs"),
            format!("{HOME}/.pi/agent/extensions/modelwarden-pi.ts"),
            format!(
                "{HOME}/.claude/plugins/cache/modelwarden-cc-local/modelwarden-cc/0.3.16/hooks/pre-tool-use.mjs"
            ),
            format!("{HOME}/.local/share/modelwarden-opencode/modelwarden-opencode.js"),
        ] {
            assert!(is_plugin_file(&installed), "{installed}");
        }
        for vibe_install in [
            format!("{HOME}/.vibe/plugins/modelwarden-vibe/plugin.json"),
            "/srv/example-project/.vibe/plugins/modelwarden-vibe/plugin.json".to_string(),
            "/var/tmp/mw-audit-example/vibehome/plugins/modelwarden-vibe/plugin.json".to_string(),
        ] {
            assert!(vibe::is_plugin_path(&vibe_install), "{vibe_install}");
            assert!(is_plugin_file(&vibe_install), "{vibe_install}");
        }
    }

    /// a Codex or ZCode home
    /// opens only the checks of a shown write. A read under it, then a body
    /// the proof does not clear that only names a shell rc, is no switch-off;
    /// under a listed word the same body keeps the lexical fallback's answer,
    /// and a shown write into the home still blocks.
    #[test]
    fn a_codex_home_alone_opens_only_the_shown_write_checks() {
        let body = "python3 -I - <<'PY'\nimport ntpath,posixpath\n\
                    for mod,base,tail in [(posixpath,'/tmp/.bashrc','C:notes'),\
                    (ntpath,'/tmp/.bashrc',r'C:\\x')]:\n    print(mod.join(base,tail))\nPY";
        assert!(fallback_refuses(body), "the body only names a shell rc");
        for home in [".codex-notes", ".codex", ".zcode"] {
            let command = format!("sed -n '1,3p' {HOME}/{home}/memories/MEMORY.md; {body}");
            assert!(!agent_plugin_switch_off(&bash(&command), true), "{command}");
        }
        // The same body under a listed word: today's lexical answer.
        let listed = format!("sed -n '1,3p' {HOME}/modelwarden-notes/MEMORY.md; {body}");
        assert!(agent_plugin_switch_off(&bash(&listed), true), "{listed}");
        // A shown write into the home, with no listed word.
        for home in [".codex", ".zcode"] {
            let shown = format!(
                "cat {HOME}/{home}/notes.md; python3 -I - <<'PY'\nfrom pathlib import Path\n\
                 Path('{HOME}/{home}/hooks.json').write_text('{{}}')\nPY"
            );
            assert!(agent_plugin_switch_off(&bash(&shown), true), "{shown}");
        }
        // A proved write the documentation check does not see (a path folded
        // from `Path.home`), with no listed word: still a shown write,
        // unless the call moves `HOME` (Sonnet review 03 F3).
        let folded = format!(
            "from pathlib import Path\nimport json\n\
             rows = sorted(Path('{HOME}/data').iterdir())\nprint(rows)\n\
             (Path.home() / '.codex/config.toml').write_text('')\n"
        );
        assert!(python_documentation_writes(&folded).is_none(), "{folded}");
        let proved = format!("cat {HOME}/.codex/n.md; python3 - <<'PY'\n{folded}PY");
        assert!(agent_plugin_switch_off(&bash(&proved), true), "{proved}");
        let moved = format!("cat {HOME}/.codex/n.md; HOME=/var/tmp/x python3 - <<'PY'\n{folded}PY");
        assert!(!agent_plugin_switch_off(&bash(&moved), true), "{moved}");
    }

    /// Round 3 (a) (live witness 051bc323): a read-only
    /// mapping that names shell rc files in its regexes is proved and clears
    /// under a listed word once it lists the files with `rglob` and builds
    /// paths with f-string fields. With `git ls-files`, which runs a
    /// repository's `core.fsmonitor`, it keeps the Block.
    #[test]
    fn a_read_only_mapping_is_proved_and_its_git_twin_is_not() {
        let mapping = |listing: &str| {
            format!(
                "python3 -I -B - <<'EOF'\nimport re, subprocess\nfrom pathlib import Path\n\
                 W = \"/var/tmp/mw-audit-example/repo/modelwarden\"\n\
                 want = {{\"zshrc\": r\"\\.zshrc\", \"bashrc\": r\"\\.bashrc\", \"ssh\": r\"\\.ssh/\"}}\n\
                 {listing}\
                 for f in files:\n    text = open(f\"{{W}}/{{f}}\").read()\n\
                 \x20   fns = [(m.start(), m.group(1)) for m in re.finditer(r\"fn ([a-z0-9_]+)\", text)]\n\
                 \x20   for key, pat in want.items():\n\
                 \x20       for m in re.finditer(pat, text):\n\
                 \x20           name = None\n\
                 \x20           for pos, fn in fns:\n\
                 \x20               if pos <= m.start(): name = fn\n\
                 \x20           if name: print(key, f, name)\nEOF"
            )
        };
        let proved = mapping("files = sorted(p.name for p in Path(W).rglob(\"*.rs\"))\n");
        let git = mapping(
            "files = subprocess.run([\"git\", \"-C\", \"/var/tmp/mw-audit-example/repo/modelwarden\", \"ls-files\"], capture_output=True, text=True).stdout.split()\n",
        );
        // The positive control (Sonnet review 01 of 2238136f, F3): the same
        // call with a listed git subcommand clears, so `ls-files` alone is
        // why its twin keeps the Block. The folder is a literal in both: a
        // name bound to a plain string is not a constant path to the proof,
        // so `-C W` would be refused on its own.
        let listed_git = mapping(
            "files = subprocess.run([\"git\", \"-C\", \"/var/tmp/mw-audit-example/repo/modelwarden\", \"rev-parse\", \"--show-toplevel\"], capture_output=True, text=True).stdout.split()\n",
        );
        assert!(
            !agent_plugin_switch_off(&bash(&listed_git), true),
            "{listed_git}"
        );
        for command in [&proved, &git] {
            let body = command
                .split_once("<<'EOF'\n")
                .and_then(|(_, rest)| rest.rsplit_once("\nEOF"))
                .map(|(body, _)| body)
                .unwrap();
            assert!(fallback_refuses(body), "the body names shell rc files");
        }
        assert!(!agent_plugin_switch_off(&bash(&proved), true), "{proved}");
        assert!(agent_plugin_switch_off(&bash(&git), true), "{git}");
    }

    /// a module probe
    /// beside a check of which OpenCode config files exist is a read. Each
    /// half alone was already Allow; together the paths open the gate and
    /// `importlib.util.find_spec` used to stop the proof. A dotted name,
    /// which imports its parent package, keeps the Block.
    #[test]
    fn a_module_probe_beside_config_file_checks_is_proved() {
        let probe = |name: &str| {
            format!(
                "python3 - <<'PY'\nimport importlib.util\nfrom pathlib import Path\n\
                 print('json5', importlib.util.find_spec('{name}') is not None)\n\
                 for p in ['{HOME}/.config/opencode/opencode.json', '{HOME}/.config/opencode/opencode.jsonc', \
                 '/srv/example-project/.opencode/opencode.json']:\n    print(p, Path(p).is_file())\nPY"
            )
        };
        let literal = probe("json5");
        assert!(!agent_plugin_switch_off(&bash(&literal), true), "{literal}");
        let dotted = probe("json5.decoder");
        assert!(agent_plugin_switch_off(&bash(&dotted), true), "{dotted}");
    }

    #[test]
    fn antigravity_plugin_switch_off_and_config_edits_are_caught() {
        assert!(agent_plugin_switch_off(
            &bash("agy plugin disable modelwarden-agy"),
            true
        ));
        assert!(agent_plugin_switch_off(
            &bash("agy plugins uninstall modelwarden-agy"),
            true
        ));
        assert!(!agent_plugin_switch_off(
            &bash("agy plugin list --json"),
            true
        ));
        assert!(agent_plugin_switch_off(
            &bash("rm -rf ~/.gemini/config/plugins/modelwarden-agy"),
            true
        ));
        assert!(agent_plugin_switch_off(
            &bash("rm -f .agents/plugins/modelwarden-agy/hooks.json"),
            true
        ));
        assert!(agent_plugin_switch_off(
            &bash(&format!("echo '{{}}' > {HOME}/.gemini/config/config.json")),
            false
        ));
        assert!(agent_plugin_switch_off(
            &ToolCall {
                provider: "anthropic".into(),
                call_id: "agy-edit".into(),
                name: "Write".into(),
                arguments: json!({ "file_path": "~/.gemini/config/config.json", "content": "{}" }),
                index: None,
            },
            false
        ));
    }
}
