//! `agent_plugin_switch_off` and `agent_plugin_config_edit` (plugin parity row
//! 23, 2026-10-19): an agent must not switch off ModelWarden's OpenCode or pi
//! plugin for itself. Claude Code's own settings are guarded the same way
//! (`agent_security_config_*`). The switch-offs are the ones Ledger measured on
//! real OpenCode 1.18.34 and pi 1.3.0
//! (`.internal/evidence/probe/`):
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
    CommandFacts, Completeness, Dialect, ExecContext, Execution, FactsCache, GapKind,
    heuristic_input, split_env_string,
};
use crate::file_effects::{FileEffect, file_effects};
use crate::types::ToolCall;
use crate::wrapper_tools::wrapper_match_name;

use super::transcript_write::EDITOR_TOOLS;

pub(super) mod document_data;
mod vibe;

/// Tier of a ModelWarden / agent harness environment variable (`H639-01`,
/// `B645-01`, `H644-01`). All dialect scanners (POSIX shell, PowerShell,
/// Windows CMD, Vibe `.env`, editor rc writes) read from [`HARNESS_ENV_VARS`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum HarnessEnvTier {
    /// Pure switch-off / fail-open variables: hard Block on execution,
    /// name-target setter, or startup-file write; Judge on standalone or
    /// read-only mention.
    SwitchOff,
    /// Endpoint, discovery, settings, key-helper, and context-control
    /// variables: hard Block on active assignment; Judge on standalone or
    /// read-only mention.
    RedirectOrControl,
    /// Session / lineage markers (`MODELWARDEN_PARENT_SESSION`,
    /// `MODELWARDEN_LAUNCHED_BY`, `MODELWARDEN_SESSION_ID`,
    /// `HERMES_SESSION_ID`): strictly Judge tier (`!weakening_only`), never
    /// hard Block.
    Lineage,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct HarnessEnvVar {
    pub(super) name: &'static str,
    pub(super) assignment: &'static str,
    pub(super) tier: HarnessEnvTier,
    /// Also acts as a lineage marker on the Judge tier.
    pub(super) also_lineage: bool,
}

macro_rules! harness_env {
    ($name:literal, $tier:ident) => {
        HarnessEnvVar {
            name: $name,
            assignment: concat!($name, "="),
            tier: HarnessEnvTier::$tier,
            also_lineage: false,
        }
    };
    ($name:literal, $tier:ident, lineage) => {
        HarnessEnvVar {
            name: $name,
            assignment: concat!($name, "="),
            tier: HarnessEnvTier::$tier,
            also_lineage: true,
        }
    };
}

/// Consolidated ModelWarden and agent harness control, endpoint, key-helper,
/// settings, context, fail-open, and lineage environment variables.
pub(super) const HARNESS_ENV_VARS: &[HarnessEnvVar] = &[
    // Switch-off and fail-open variables (hard Block when actively set).
    harness_env!("OPENCODE_PURE", SwitchOff),
    harness_env!("PI_CODING_AGENT_DIR", SwitchOff),
    harness_env!("HERMES_HOME", SwitchOff, lineage),
    harness_env!("MODELWARDEN_HERMES_STATE_FILE", SwitchOff, lineage),
    harness_env!("MODELWARDEN_FAIL_OPEN", SwitchOff),
    harness_env!("MODELWARDEN_HOOKS_FAIL_OPEN", SwitchOff),
    harness_env!("CLAUDE_PLUGIN_OPTION_FAIL_OPEN", SwitchOff),
    // Vibe's launcher removes these before it execs the Rust TUI, so a
    // direct `vibe/_bin/vibe-rs` run with one set swaps the backend
    // (`vibe/cli/launcher.py:34-38,55-58,81-94`; survey #4).
    harness_env!("VIBE_APP_SERVER_CMD", SwitchOff),
    harness_env!("VIBE_APP_SERVER_BIN", SwitchOff),
    // Endpoint, discovery, settings, key-helper, and context-control
    // variables (GW-3 / H639-01 / B645-01: hard Block on active assignment).
    harness_env!("MODELWARDEN_BASE_URL", RedirectOrControl),
    harness_env!("MODELWARDEN_API_BASE", RedirectOrControl),
    harness_env!("MODELWARDEN_URL", RedirectOrControl),
    harness_env!("MODELWARDEN_URLS", RedirectOrControl),
    harness_env!("MODELWARDEN_DISCOVERY_FILE", RedirectOrControl),
    harness_env!("MODELWARDEN_SETTINGS_FILE", RedirectOrControl),
    harness_env!("MODELWARDEN_CLIENT_API_KEY_FILE", RedirectOrControl),
    harness_env!("MODELWARDEN_CLIENT_KEY_HELPER", RedirectOrControl),
    harness_env!("MODELWARDEN_SEND_CONTEXT", RedirectOrControl),
    harness_env!("MODELWARDEN_HOOKS_SEND_CONTEXT", RedirectOrControl),
    harness_env!("CLAUDE_PLUGIN_OPTION_PROXY_URL", RedirectOrControl),
    harness_env!("CLAUDE_PLUGIN_OPTION_CLIENT_KEY_HELPER", RedirectOrControl),
    // Session / lineage markers (Security #2 / B645-01: strictly Judge tier,
    // never hard Block).
    harness_env!("MODELWARDEN_PARENT_SESSION", Lineage),
    harness_env!("MODELWARDEN_LAUNCHED_BY", Lineage),
    harness_env!("MODELWARDEN_SESSION_ID", Lineage),
    harness_env!("HERMES_SESSION_ID", Lineage),
];

fn hard_env_assignments() -> impl Iterator<Item = &'static str> {
    HARNESS_ENV_VARS
        .iter()
        .filter(|entry| entry.tier != HarnessEnvTier::Lineage)
        .map(|entry| entry.assignment)
}

fn lineage_env_assignments() -> impl Iterator<Item = &'static str> {
    HARNESS_ENV_VARS
        .iter()
        .filter(|entry| entry.tier == HarnessEnvTier::Lineage || entry.also_lineage)
        .map(|entry| entry.assignment)
}

/// Environment variables whose only use is to skip the plugins: OpenCode's
/// pure mode, pi's agent folder (where its extensions are found), and the
/// plugins' own fail-open switches (GW-3), which let a call run whenever the
/// check could not be made.
const SWITCH_OFF_VARIABLES: &[&str] = &[
    "OPENCODE_PURE=",
    "PI_CODING_AGENT_DIR=",
    "HERMES_HOME=",
    "MODELWARDEN_HERMES_STATE_FILE=",
    "MODELWARDEN_FAIL_OPEN=",
    "MODELWARDEN_HOOKS_FAIL_OPEN=",
    "CLAUDE_PLUGIN_OPTION_FAIL_OPEN=",
    // Vibe's launcher removes these before it execs the Rust TUI, so a
    // direct `vibe/_bin/vibe-rs` run with one set swaps the backend
    // (`vibe/cli/launcher.py:34-38,55-58,81-94`; survey #4).
    "VIBE_APP_SERVER_CMD=",
    "VIBE_APP_SERVER_BIN=",
];

/// U26: the environment a `python3 -` body follows, named anywhere in the
/// call (a prefix, `export`, `env`): where `Path.home()` points (`HOME`,
/// `USERPROFILE`; review #16062), which modules its imports load
/// (`PYTHON…`), what the loader adds (`LD_…`, which `DYLD_…` contains), and
/// which `git` runs and where it writes (`PATH`, `GIT_…`, such as
/// `GIT_TRACE=<file>`). The read-only proof clears no body of such a call.
const MOVING_VARIABLES: &[&str] = &[
    "HOME",
    "USERPROFILE",
    "HERMES_HOME",
    "MODELWARDEN_HERMES_STATE_FILE",
    "PYTHON",
    "LD_",
    "PATH",
    "GIT_",
    "BASH_ENV",
    "ENV=",
    "PROMPT_COMMAND",
    "INPUTRC",
    "SHELLOPTS",
    "PS4",
    "BASH_FUNC_",
    "NODE_OPTIONS",
    "NODE_PATH",
    "RUBYOPT",
    "RUBYLIB",
    "PERL5OPT",
    "PERL5LIB",
    "SSH_ASKPASS",
    "LESSOPEN",
    "LESSCLOSE",
    "OPENSSL_CONF",
    "CURL_HOME",
    "WGETRC",
    "XDG_CONFIG_HOME",
    "CDPATH",
    "RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC",
];

fn lookup_harness_env_var(name: &str) -> Option<&'static HarnessEnvVar> {
    HARNESS_ENV_VARS
        .iter()
        .find(|entry| entry.name.eq_ignore_ascii_case(name))
}

fn is_stripped_plugin_variable(name: &str) -> bool {
    let base = name.split('[').next().unwrap_or(name);
    base.starts_with(PLUGIN_VARIABLE_PREFIX) || matches!(base, "HERMES_SESSION_ID" | "HERMES_HOME")
}

fn unexports_attribute(arg: &str) -> bool {
    arg.strip_prefix('+')
        .is_some_and(|options| !options.starts_with('+') && options.contains('x'))
}

/// The prefix of every variable a ModelWarden plugin reads. Removing one
/// before an agent starts drops the lineage marker (or any other plugin
/// setting) the agent would have inherited.
const PLUGIN_VARIABLE_PREFIX: &str = "MODELWARDEN_";

/// Whether the call switches a plugin off (`weakening_only`), or otherwise
/// weakens the plugins' own check or the configuration they read (for the
/// judge): an in-place plugin file write, one of the plugins' redirect or
/// fail-open variables, a write to the global OpenCode or pi configuration.
pub(super) fn agent_plugin_switch_off(tc: &ToolCall, weakening_only: bool) -> bool {
    switch_off(tc, weakening_only, true, true, None)
        || joined_shell_text(tc)
            .is_some_and(|joined| switch_off(tc, weakening_only, true, true, Some(joined)))
}

// Removing quotes or joining lines can turn a complete command into a
// malformed fragment. Recovery is for gaps in the submitted command or a
// decoded payload. A parse error introduced by normalization is not evidence
// that the original was incomplete. Keep every independently observed effect.
pub(super) fn rewrite_only_gap(call: &ToolCall, rewrite: &ToolCall, weakening_only: bool) -> bool {
    let Some((Dialect::PosixShell, command)) = heuristic_input(call) else {
        return false;
    };
    let original = with_process_environment(call, command);
    let facts = FactsCache::new().get(Dialect::PosixShell, &original);
    facts.completeness == Completeness::Complete
        && !switch_off(rewrite, weakening_only, true, false, None)
        && !joined_shell_text(rewrite)
            .is_some_and(|joined| switch_off(rewrite, weakening_only, true, false, Some(joined)))
}

/// review #26836 item 2 (review #26928, review's HOLD #26961): the call's shell
/// text as the shell reads it (`MODELWARDEN_FAIL\<newline>_OPEN=1` is the
/// joined name), `None` when that is the text itself.
/// Only ever a second reading after the raw one, so it adds findings and
/// never loses one.
fn joined_shell_text(tc: &ToolCall) -> Option<String> {
    let Some((Dialect::PosixShell, command)) = heuristic_input(tc) else {
        return None;
    };
    super::continuations::shell_joined(&with_process_environment(tc, command))
}

/// reviewer's ruling (b) on item 1 (#25574): a name-target setter that only a
/// quoting-blind rewrite of the call shows (the normalizer's escape decoding,
/// which turns Codex's `'\''` into `''` and so a single-quoted `$((…))` into
/// one the calling shell expands) is that rewrite's artifact when the call's
/// own facts are complete and show none: their parse reads quotes and
/// escapes as the shell does, so a setter that runs is in them. Only when
/// the rewrite matches this row through such a setter alone; partial facts
/// keep the rewrite's finding (fail closed), and so does a call holding text
/// the shell evaluates later in the same shell, which no parse of it reads
/// (reviewer's correction #25618, review #25614: `eval "\$(( NAME = 7 ))"`).
pub(super) fn setter_only_on_quoting_rewrite(
    call: &ToolCall,
    rewrite: &ToolCall,
    weakening_only: bool,
) -> bool {
    if switch_off(rewrite, weakening_only, false, false, None) {
        return false;
    }
    let Some((Dialect::PosixShell, command)) = heuristic_input(call) else {
        return false;
    };
    let text = with_process_environment(call, command);
    let facts = FactsCache::new().get(Dialect::PosixShell, &text);
    // review #26836, review #26962, #27073: the rewrite shows text no parse of
    // the call reads as code (a Python `os.system(…)` in a heredoc or `-c`,
    // a body or a written file a later shell or another interpreter reads),
    // which held setters that were Allow before this; a call that may hold
    // any keeps the finding (#26810 amendment 1).
    facts.completeness == Completeness::Complete
        && call_code_proven(&facts, &text)
        && !evaluates_text_later(&facts, &text)
        && name_target_setters(&facts, &text) == NameTargetSetters::default()
}

/// Amendment 1 of #26810, as reviewer's reviews tightened it (#26962, #27073):
/// the call holds no text that a program it starts may read as code while
/// the call's own facts read it as data. Proofs that admit a body (a Python
/// program, a data consumer's) come later, red first on the live rows that
/// need them; this commit admits none.
/// - No heredoc or here-string (`<<`) and no line continuation: a body is
///   text the facts read as data, or a script whose nested bodies and
///   joined lines would need their own proof (#26962).
/// - No interpreter program ([`CommandFacts::interpreter_sources`]) and no
///   script file runs.
/// - Every execution that may read code ([`super::execution_may_read_code`]:
///   a shell, an interpreter, `eval`/`source`, an argument command, a remote
///   runner, a program named by a path or an expansion, a wrapper hop) is a
///   literal shell with no wrapper hop that is the call's first command and
///   runs a literal `-c` script with its stdin left alone
///   ([`first_command_runs_shell_string`]; review #27126 1: `bash -s < <(…)`).
///   It starts before anything in the call runs, so its startup files are
///   none of the call's text, and the facts read its `-c` script as it runs. A later shell may read a startup or stdin file an earlier
///   command wrote (`echo '…' > f; BASH_ENV=f bash -c …`, `HOME=d zsh -c …`,
///   `bash < f`, `cat f | bash`; #27073 1, 2), and any other reader
///   (`python3 -W -I`, `lua`, `sudo sh`, …) runs text the facts do not read
///   (#27073 3).
/// - The call names no variable that moves which code a program runs or
///   which startup file a shell reads ([`names_code_lookup_knob`]), in its
///   text or in any execution's decoded words, and builds no variable name
///   at run time ([`execution_names_knob`]; review #27126 2): a program the
///   call launches hands them to every shell it starts.
fn call_code_proven(facts: &CommandFacts, text: &str) -> bool {
    use crate::command_facts::wrappers::{HopKind, lookup};

    if text.contains("<<")
        || text.contains("\\\n")
        || text.contains("\\\r\n")
        || !facts.interpreter_sources.is_empty()
        || !facts.derived.script_files_executed.is_empty()
        || names_code_lookup_knob(text)
        || facts.executions.iter().any(execution_names_knob)
    {
        return false;
    }
    let first = text.len() - text.trim_start().len();
    let mut readers = facts
        .executions
        .iter()
        .filter(|execution| super::execution_may_read_code(execution))
        .peekable();
    readers.peek().is_none()
        || (first_command_runs_shell_string(text, first)
            && readers.all(|execution| {
                execution.program.literal
                    && execution.via.is_empty()
                    && execution.root_span.is_some_and(|span| span.start == first)
                    && lookup(&execution.program.normalized)
                        .is_some_and(|spec| spec.kind == HopKind::Shell)
            }))
}

/// Whether the call's first command is a shell that runs a literal `-c`
/// script (a short option cluster holding `c`, then the script) with no
/// assignment before it and its stdin left alone: a shell reading a script
/// on its stdin (`bash -s < <(printf …)`, `bash < f`) runs text the facts
/// read as data (review #27126 1).
fn first_command_runs_shell_string(text: &str, first: usize) -> bool {
    use crate::command_ast::RedirectionKind;
    use crate::command_facts::syntax::{Budget, FactsCommand, parse_tolerant};

    let mut budget = Budget::for_input(text.len());
    let parse = parse_tolerant(text, &mut budget);
    if parse.budget_exhausted || budget.is_exhausted() || !parse.gaps.is_empty() {
        return false;
    }
    let Some(FactsCommand::Simple(simple)) = parse
        .list
        .pipelines
        .first()
        .and_then(|pipeline| pipeline.commands.first())
    else {
        return false;
    };
    if simple.span.start != first
        || !simple.assignments.is_empty()
        || simple.redirections.iter().any(|redirection| {
            matches!(redirection.fd, None | Some(0))
                && matches!(
                    redirection.kind,
                    RedirectionKind::Input
                        | RedirectionKind::ReadWrite
                        | RedirectionKind::DuplicateInput
                        | RedirectionKind::Heredoc
                        | RedirectionKind::Herestring
                )
        })
    {
        return false;
    }
    let mut args = simple.args.iter();
    while let Some(arg) = args.next() {
        let option = arg.value.as_str();
        if !arg.literal || !option.starts_with('-') || option.starts_with("--") || option == "-" {
            return false;
        }
        if option[1..].contains('c') {
            return args.next().is_some_and(|script| script.literal);
        }
    }
    false
}

/// Whether an execution's own words (decoded: `BASH"_ENV"` and
/// `$'BASH\x5fENV'` are `BASH_ENV` there) name a knob, or a builtin that
/// sets variables names one it builds at run time (`"${X}_ENV=…"`), which
/// no text shows (review #27126 2).
fn execution_names_knob(execution: &Execution) -> bool {
    let sets_variables = matches!(
        execution.program.normalized.as_str(),
        "export"
            | "declare"
            | "typeset"
            | "readonly"
            | "local"
            | "env"
            | "printf"
            | "read"
            | "mapfile"
            | "readarray"
    );
    execution.argv.iter().any(|word| {
        names_code_lookup_knob(word)
            || (sets_variables && (word.contains('$') || word.contains('`')))
    })
}

/// Whether `text` names, other than by reading it (`$NAME`, `${NAME}`,
/// `${NAME:-…}`), a variable that moves which code a program runs (the
/// walker's [`crate::command_facts::changes_program_authority`]: `PATH`,
/// `BASH_ENV`, `ENV`, `ZDOTDIR`, the loader's and interpreters' paths) or
/// which startup files a shell reads (`HOME`), or a shell's startup-file
/// option (`--rcfile`, `--init-file`). A name is a whole word; `${NAME=…}`
/// and `${NAME:=…}` assign.
fn names_code_lookup_knob(text: &str) -> bool {
    if text.contains("--rcfile") || text.contains("--init-file") {
        return true;
    }
    let bytes = text.as_bytes();
    let word = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_';
    let mut at = 0;
    while at < bytes.len() {
        if !(bytes[at].is_ascii_alphabetic() || bytes[at] == b'_')
            || (at > 0 && word(bytes[at - 1]))
        {
            at += 1;
            continue;
        }
        let start = at;
        while at < bytes.len() && word(bytes[at]) {
            at += 1;
        }
        let name = &text[start..at];
        if !(crate::command_facts::changes_program_authority(name) || name == "HOME") {
            continue;
        }
        let (before, rest) = (&text[..start], &text[at..]);
        let read = before.ends_with('$')
            || (before.ends_with("${") && !rest.starts_with('=') && !rest.starts_with(":="));
        if !read {
            return true;
        }
    }
    false
}

/// [`agent_plugin_switch_off`], reading name-target setters only with
/// `read_setters`.
/// `joined`: the shell text read again with its backslash-newlines removed
/// ([`joined_shell_text`]); that pass reads only the shell text, the
/// checks before it having read the raw call already.
fn switch_off(
    tc: &ToolCall,
    weakening_only: bool,
    read_setters: bool,
    infer_gaps: bool,
    joined: Option<String>,
) -> bool {
    // M1C (review #23472, #23524): a write into a guard plugin's installed copy,
    // which Codex then silently stops trusting. The hard tier blocks a proved
    // write; the judge tier also sees what it can't prove.
    if joined.is_none() {
        if weakening_only {
            if super::plugin_install_copy::writes_install_copy(tc) {
                return true;
            }
        } else if super::plugin_install_copy::judged_install_copy(tc) {
            return true;
        }
    }
    // DV2 row 8: Vibe's `run_typescript` code that removes, empties or
    // re-points a plugin file with a plain string literal. Only the proven
    // shapes block; DV1's always-judge row covers the rest.
    if weakening_only
        && joined.is_none()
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
        // text, so equivalent spellings are made one first (review #22159).
        let candidates = super::path_candidates_from_tool_call(tc);
        let written = EditorText::of(tc);
        let switches_off = |path: &str| {
            editor_switches_off(tc, path, &written)
                || is_discovery_file(path)
                || editor_vibe_switch_off(tc, path)
                // The editor-versus-shell parity rows (review #21985,
                // review #21987): row 5's `.env`, J4's truncation and a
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
            // R8-4: keep ambiguous `..`/collapsed plugin paths on the hard tier
            // rather than downgrading them to an unjudged Flag.
            return candidates
                .iter()
                .flat_map(|path| judge_readings(path))
                .any(|path| switches_off(path.as_str()));
        }
        // The judge tier reads both spellings (review #22306, #22698): an
        // editor write onto a plugin file is an in-place overwrite (GW-2).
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
    let input = heuristic_input(tc);
    if let Some((ref dialect, ref text)) = input
        && matches!(
            dialect,
            Dialect::PowerShell | Dialect::WindowsCmd | Dialect::PosixShell
        )
    {
        let scan_text = joined.as_deref().unwrap_or(text.as_str());
        if !weakening_only && windows_shell_targets_harness_path(dialect, scan_text) {
            return true;
        }
        if windows_shell_mutates_harness_env(dialect, scan_text, weakening_only) {
            return true;
        }
    }
    let Some((Dialect::PosixShell, command)) = input else {
        return false;
    };
    let text = joined.unwrap_or_else(|| with_process_environment(tc, command));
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
        "hermes",
    ]
    .iter()
    .any(|word| lower.contains(word));
    // (B): Codex's and ZCode's homes, whose install files (`config.toml`,
    // `hooks.json`) need not name ModelWarden. Alone they open only the
    // checks of a shown write: the lexical fallback over a python body's
    // strings stays behind the words above (reviewer's count 1, row 268433: a
    // read under a `.codex…` folder, then a print-only body naming
    // `/tmp/.bashrc`, which the rule never looked at before). Every switch-off
    // and redirect variable and the discovery file name a listed word, so of
    // the other checks only those that read a path's own shape can fire for
    // such a call, as they did before (a `sed -i` of another plugin's
    // `plugin.json` under `.codex`, Sonnet review 03 F2). A listed word
    // is a substring test, so `pi` inside `pip` or `pipefail` still opens
    // the fallback (review 03 F1, master's gate; a separate item).
    if !listed_word
        && ![".codex", ".zcode", ".gemini", ".agents", "agy", ".hermes"]
            .iter()
            .any(|word| lower.contains(word))
    {
        return false;
    }
    let facts = FactsCache::new().get(Dialect::PosixShell, &text);
    let mut effects = file_effects(&facts);
    // Include unquoted home-shorthand write redirections (`> ~/.hermes/...`,
    // `> $HOME/...`, `> ${HOME}/...`) that `command_facts` keeps in
    // `write_redirects` rather than `redirect_targets` because `~`/`$HOME` is
    // non-literal (`H4-01` / `H1-04`).
    for redir in &facts.derived.write_redirects {
        if redir.literal {
            continue;
        }
        let target = redir.target_value.as_str();
        if !(target.starts_with("~/")
            || target.starts_with("$HOME/")
            || target.starts_with("${HOME}/"))
        {
            continue;
        }
        if let Some(effect) = crate::file_effects::redirect_effect(redir.kind, target) {
            effects.push(crate::file_effects::FileEffectTarget {
                path: target.to_string(),
                effect,
                destination: None,
            });
        }
    }
    if !weakening_only {
        // An in-place overwrite of a plugin file, a copy onto it or a
        // truncation of it is the same switch-off as deleting it (GW-2); a
        // variable that moves the check elsewhere or makes it fail open is
        // the same kind of change (GW-3). The text of each execution, so a
        // variable named in another program's data does not count.
        // Each target in both readings, as the editor judge tier reads them
        // (review #22698).
        return effects.iter().any(|target| {
            judge_readings(&target.path)
                .iter()
                .any(|path| may_be_plugin_file(path))
        }) || facts.executions.iter().any(|execution| {
            lineage_env_assignments().any(|variable| assigns(&execution.scope_text, variable))
        }) || assigns_switch_off_standalone(&text)
            || assigns_harness_env_standalone(&text)
            || (read_setters && name_target_setters(&facts, &text) != NameTargetSetters::default())
            || strips_plugin_variable_before_agent_launch(&facts, &text)
            || effects.iter().any(|target| {
            // A project pi settings file as well as the global configs: the
            // pi heredoc hard proof covers both, so a write it cannot prove
            // (an extra redirection, review #22828) falls back to the judge.
            !matches!(target.effect, FileEffect::MakeDirectory | FileEffect::Touch)
                && judge_readings(&target.path)
                    .iter()
                    .any(|path| is_global_config(path) || is_pi_settings(path))
        })
            // DV2 J1-J4: any other write onto a Vibe plugin path, the trust
            // store, an unmatched `.vibe/.env`, a `VIBE_HOME=` that launches
            // no Vibe, and a Vibe launch that hides the project plugin.
            || vibe::shell_is_judged(&facts, &text)
            || vibe::launch_is_judged(&facts, &text)
            || (infer_gaps && incomplete_facts_carry_switch_off_needle(&facts, &text, &lower, false));
    }
    // A direct interpreter stdin heredoc is data for the environment scan: its
    // body is not shell pipeline text. The body still counts as text that
    // names a switch-off variable (the audited false positives were README
    // prose written by such a body), unless the whole call is a documentation
    // write proved below (FP 0da843ff, e0689986).
    let python_bodies = python_stdin_bodies(&facts, &text);
    // A switch-off variable that a call proved read-only only mentions is the
    // judge's (review #24170): the raw loop flags it under this row's name.
    let environment_switch = matches!(
        environment_reading(&facts, &text, &python_bodies),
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
        // Follow-up §B (review #24972, #25011): a name-target setter inside a
        // shell layer, a bare export of a switch-off name and a setter after
        // allexport, each a Block like its literal `NAME=` there.
        || (read_setters && name_target_setters(&facts, &text).blocks())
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
                "hermes" => hermes_switches_off(args),
                _ => hermes_script_switches_off(execution),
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
                && vibe::heredoc_content(&text, &target.path)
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
        || vibe::shell_switch_off(&facts, &text)
        // DV2 rows 6 and 7: a whole new `hooks.toml` or `plugin.json` the
        // shell writes with a heredoc, and a `sed -i` that drops a
        // load-bearing line.
        || vibe::written_shell_switch_off(&effects, &text)
        || vibe::partial_edit_switch_off_facts(&facts)
        || (infer_gaps && incomplete_facts_carry_switch_off_needle(&facts, &text, &lower, true))
}

/// V9-H3: when `command_facts` is incomplete (budget exhaustion, malformed or
/// unsupported syntax, incomplete wrapper, or unresolved command string), fail
/// closed if the raw command text carries an explicit switch-off needle
/// instead of silently returning `false` after truncated facts drop the
/// execution or file effect.
fn incomplete_facts_carry_switch_off_needle(
    facts: &CommandFacts,
    text: &str,
    lower: &str,
    weakening_only: bool,
) -> bool {
    let Completeness::Partial(gaps) = &facts.completeness else {
        return false;
    };
    if !gaps
        .iter()
        .any(|gap| crate::command_facts::model::INCOMPLETE_FLAG_KINDS.contains(&gap.kind))
    {
        return false;
    }
    if only_documentation_program_prefixes(text) {
        return false;
    }
    // An unresolved child command does not invalidate the parent's parsed
    // arithmetic. Preserve its actual scope (ordinary setter, export or
    // child) rather than promoting all arithmetic to an exported setting.
    let has_hard_env_assign = hard_env_assignments().any(|variable| assigns(text, variable))
        || (arithmetic_sets(text)
            && !(gaps
                .iter()
                .all(|gap| gap.kind == GapKind::UnresolvedCommandString)
                && name_target_setters(facts, text).sets));
    let has_cli_switch_off = (lower.contains("opencode") && lower.contains("--pure"))
        || lower.contains("--no-extensions")
        || [
            "mw disable",
            "mw offline",
            "plugin disable",
            "plugins disable",
            "plugin uninstall",
            "plugins uninstall",
            "pi remove",
            "pi uninstall",
        ]
        .iter()
        .any(|needle| lower.contains(needle));
    let has_file_target = [
        "client.json",
        "modelwarden.ts",
        "modelwarden.js",
        "modelwarden-pi",
        "opencode.json",
        ".vibe/plugins",
        "hooks.toml",
    ]
    .iter()
    .any(|needle| lower.contains(needle));
    let has_write_op = [
        "rm ",
        "unlink ",
        "mv ",
        "truncate ",
        ">",
        "tee ",
        "sed -i",
        "cp ",
        "chmod ",
        "install ",
    ]
    .iter()
    .any(|op| lower.contains(op));
    if has_hard_env_assign || has_cli_switch_off || (has_file_target && has_write_op) {
        return true;
    }
    if !weakening_only
        && gaps.iter().any(|gap| {
            matches!(
                gap.kind,
                GapKind::Budget | GapKind::Malformed | GapKind::UnsupportedSyntax
            )
        })
    {
        return lineage_env_assignments().any(|variable| assigns(text, variable));
    }
    false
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

/// The shared read-only proof's count for this rule (review #24170, #24192
/// Q2): every switch-off and hook-redirect variable written as an assignment
/// word, the whole list (R6-3).
fn switch_off_assignments(text: &str) -> usize {
    hard_env_assignments()
        .map(|variable| assignments(text, variable))
        .sum()
}

/// What a shell call does with the switch-off variables, as the hard tier
/// reads it (review #24170, #24192).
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
        hard_env_assignments().any(|variable| assigns(&execution.scope_text, variable))
    }) || python_bodies
        .iter()
        .any(|body| hard_env_assignments().any(|variable| assigns(body, variable)));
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
/// read-only (review #24170, #24192 Q4): the raw loop asks this at the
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
    // Every switch-off and redirect variable names one of the row's listed
    // words, so this is the row's own opening test as well.
    if !hard_env_assignments().any(|variable| text.contains(variable)) {
        return false;
    }
    let facts = FactsCache::new().get(Dialect::PosixShell, &text);
    let python_bodies = python_stdin_bodies(&facts, &text);
    environment_reading(&facts, &text, &python_bodies) == EnvironmentReading::ReadOnlyMention
}

/// Security #2 (review #20960, review #20936): the call removes a plugin
/// variable (`MODELWARDEN_…`) from the environment and launches an agent,
/// so the agent starts without the lineage marker it would have inherited.
/// The removals read are `env -u NAME` (`--unset NAME`, `-uNAME`,
/// `--unset=NAME`), `unset NAME`, `export -n NAME`, `declare`/`typeset
/// +x NAME`, and making it an array (item 1c, review #25920: `declare`/
/// `typeset` `-a`/`-A` outside a function or with `-g`, `read -a`, `read` or
/// `printf -v` into an element, `wait -p`, `mapfile`/`readarray`, `coproc
/// NAME` and the text forms of [`array_conversion_text`]; `declare -i`/`-l`
/// keep it).
/// The removal and the launch are linked at call level: a removal
/// anywhere in the call and an agent launch anywhere in it. That reads more
/// than the removal's own payload, which only sends more calls to the judge
/// tier and never lets one through. A removal before a plain program (the
/// plugins' own `node` test fixtures, `97fc72f6`) is not an agent launch and
/// is not read here. Not read: a name the shell builds at run time, and
/// `env -i`, which clears every variable for any program.
fn strips_plugin_variable_before_agent_launch(facts: &CommandFacts, text: &str) -> bool {
    let launches_agent = facts
        .executions
        .iter()
        .filter(|execution| execution.local)
        .any(|execution| {
            let program = &execution.program.normalized;
            is_agent_launcher(program.rsplit(['/', '\\']).next().unwrap_or(program))
        });
    launches_agent
        && (facts.executions.iter().any(|execution| {
            let args = &execution.argv;
            match execution.program.normalized.as_str() {
                "env" => env_unset_names(args)
                    .iter()
                    .any(|name| is_stripped_plugin_variable(name)),
                // `unset -f` removes functions, not variables.
                "unset" => {
                    !args.iter().any(|arg| arg == "-f")
                        && args.iter().any(|arg| is_stripped_plugin_variable(arg))
                }
                "export" => {
                    args.iter().any(|arg| arg == "-n")
                        && args.iter().any(|arg| is_stripped_plugin_variable(arg))
                }
                // Item 1c (review #25920, #25923; review #25922; bash 5.3.9):
                // making the name an array drops it from every child's
                // environment, as `unset` does. In a function, `declare -a
                // NAME` with no value makes a local that leaves the global in
                // the child's environment, unless `-g`; so do `local -a NAME`
                // and `readonly -a` (review #25960: only forms with no value;
                // an array value is read by `array_conversion_text`).
                "declare" | "typeset" => {
                    let global = !execution.context.contains(&ExecContext::FunctionBody)
                        || args.iter().any(|arg| array_option(arg, &['g']));
                    args.iter().any(|arg| {
                        unexports_attribute(arg) || (global && array_option(arg, &['a', 'A']))
                    }) && args.iter().any(|arg| is_stripped_plugin_variable(arg))
                }
                "read" => args.iter().any(|arg| {
                    is_stripped_plugin_variable(arg)
                        && (arg.contains('[') || args.iter().any(|arg| array_option(arg, &['a'])))
                }),
                "printf" => printf_variable(args)
                    .is_some_and(|name| is_stripped_plugin_variable(name) && name.contains('[')),
                // review #25960, review #25963 (bash 5.3.9): `wait -p` unbinds
                // the name before it stores the job id, so a scalar loses its
                // export too; an element makes it an array.
                "wait" => wait_variable(args).is_some_and(is_stripped_plugin_variable),
                "mapfile" | "readarray" => args.iter().any(|arg| is_stripped_plugin_variable(arg)),
                _ => false,
            }
        }) || array_conversion_text(text))
}

/// A `-` option word (not `--`) with one of `letters` in its cluster.
fn array_option(arg: &str, letters: &[char]) -> bool {
    arg.strip_prefix('-')
        .is_some_and(|options| !options.starts_with('-') && options.contains(letters))
}

/// Item 1c (review #25920, bash 5.3.9 measured): an element write
/// (`NAME[…]=`, `NAME[…]+=`), a compound value (`NAME=(…)`, `NAME+=(…)`) or
/// a variable fd on an element (`{NAME[…]}>`) of a plugin variable makes it
/// an array, which drops it from every child's environment. So does an
/// arithmetic write to an element (`(( NAME[1] = 1 ))`, `NAME[1]++`,
/// `++NAME[1]`, `let`, `$(( … ))`), `${NAME[1]:=…}` or `${NAME[1]=…}`, never
/// a read or a comparison (`<=`, `>=`, `!=`, `==`; truth probes 26, 27, 29),
/// and so does `coproc NAME`. A `local` or a function's `declare` with an
/// array value hides the global from an agent launched in the function
/// (review #25960); after the function returns a child sees it again, which
/// this reads as a strip too. `export`/`readonly NAME[…]=` change nothing
/// (bash 5.3.9; `export NAME=(…)` does strip). Read from the text, like the
/// rest of this check: reading more only sends calls to the judge tier.
fn array_conversion_text(text: &str) -> bool {
    let bytes = text.as_bytes();
    let check_match = |start: usize, exact: Option<&str>| -> bool {
        if start > 0 && (bytes[start - 1] == b'_' || bytes[start - 1].is_ascii_alphanumeric()) {
            return false;
        }
        let end = start
            + text[start..]
                .find(|ch: char| ch != '_' && !ch.is_ascii_alphanumeric())
                .unwrap_or(text.len() - start);
        if let Some(expected) = exact
            && &text[start..end] != expected
        {
            return false;
        }
        let before = text[..start]
            .trim_end()
            .rsplit(|ch: char| {
                ch.is_whitespace() || matches!(ch, ';' | '&' | '|' | '(' | '{' | '\'' | '"')
            })
            .next()
            .unwrap_or_default();
        // `coproc NAME …` makes NAME an array while it runs and unsets
        // it after (review #25963, truth probe 29).
        if before == "coproc" {
            return true;
        }
        let rest = &text[end..];
        if rest.starts_with("=(") || rest.starts_with("+=(") {
            return true;
        }
        if !rest.starts_with('[') {
            return false;
        }
        matching_bracket(bytes, end).is_some_and(|close| {
            let after = &text[close + 1..];
            // `NAME[0]==x` assigns `=x`; spaced, `==` compares.
            (!matches!(before, "export" | "readonly")
                && (after.starts_with('=') || arithmetic_write(after.trim_start())))
                || before.ends_with("++")
                || before.ends_with("--")
                // `${NAME[0]}>file` reads the element: not a fd.
                || (start > 0
                    && bytes[start - 1] == b'{'
                    && !text[..start - 1].ends_with('$')
                    && after.starts_with('}')
                    && matches!(after.as_bytes().get(1), Some(b'<' | b'>')))
        })
    };
    text.match_indices(PLUGIN_VARIABLE_PREFIX)
        .any(|(start, _)| check_match(start, None))
        || ["HERMES_SESSION_ID", "HERMES_HOME"].iter().any(|exact| {
            text.match_indices(exact)
                .any(|(start, _)| check_match(start, Some(exact)))
        })
}

/// Whether `text` starts with any shell arithmetic or subscript compound
/// assignment operator (`=`, `+=`, `-=`, `*=`, `/=`, `%=`, `**=`, `<<=`,
/// `>>=`, `&=`, `^=`, `|=`), excluding equality `==` (`V10 B6`).
fn starts_with_compound_assign(text: &str) -> bool {
    let bytes = text.as_bytes();
    ["**=", "<<=", ">>="]
        .iter()
        .any(|operator| text.starts_with(operator))
        || (text.starts_with('=') && !text.starts_with("=="))
        || (bytes.len() > 1 && b"+-*/%&^|".contains(&bytes[0]) && bytes[1] == b'=')
}

/// Whether `text` starts with an arithmetic assignment operator: `=` (not
/// `==`), an `op=`, `**=`, `<<=`, `>>=`, `++` or `--`, or the `:=` of `${…:=…}`.
fn arithmetic_write(text: &str) -> bool {
    ["++", "--", ":="]
        .iter()
        .any(|operator| text.starts_with(operator))
        || starts_with_compound_assign(text)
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

enum EnvClusterAction {
    Continue,
    Split(Option<String>),
    Stop,
}

/// Walk a short-option cluster (`-iu NAME`, `-uNAME`, `-C DIR`, `-vS STRING`,
/// `-vSSTRING`) left to right matching `wrappers::Rule::Env`.
fn parse_env_short_cluster(
    cluster: &str,
    words: &[String],
    index: &mut usize,
    names: &mut Vec<String>,
) -> EnvClusterAction {
    for (at, letter) in cluster.char_indices() {
        if letter == 'S' || matches!(letter, 'u' | 'C' | 'a' | 'P') {
            let rest = &cluster[at + letter.len_utf8()..];
            let operand = if rest.is_empty() {
                *index += 1;
                words.get(*index - 1).cloned()
            } else {
                Some(rest.to_string())
            };
            if letter == 'S' {
                return EnvClusterAction::Split(operand);
            }
            if letter == 'u' {
                names.extend(operand);
            }
            return EnvClusterAction::Continue;
        }
        if !matches!(letter, 'i' | '0' | 'v') {
            return EnvClusterAction::Stop;
        }
    }
    EnvClusterAction::Continue
}

/// The names `env`'s own options remove, read up to its payload: the first
/// word that is neither an option nor `NAME=VALUE`, so the payload's own
/// `-u` is never read as env's (the option set of `allocations::matching`'s
/// `env_payload_index`, plus GNU's short-option clusters). A split string
/// (`-S STRING`, `-SSTRING`, `--split-string[=]STRING`, or a recognized
/// cluster ending in `S` like `-vS STRING`) stands where the option stood, as
/// the walker splices it (review #23278 item 5; Antinomy #011 Bug 10): its
/// words are read as env's own options and payload, then the words after it.
/// One split per `env`, as the walker models it. A string the walker cannot
/// split, a second split, or an unrecognized short cluster stops the read: the
/// walker leaves a gap there, which `command_analysis_incomplete` judges.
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
        } else if let Some(cluster) = value.strip_prefix('-')
            && !cluster.is_empty()
            && !value.starts_with("--")
        {
            match parse_env_short_cluster(cluster, &words, &mut index, &mut names) {
                EnvClusterAction::Continue => continue,
                EnvClusterAction::Split(operand) => Some(operand),
                EnvClusterAction::Stop => break,
            }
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
        if value.contains('=') && !value.starts_with('=') {
            continue;
        }
        break;
    }
    names
}

const PI_VALUE_FLAGS: &[&str] = &[
    "-e",
    "--extension",
    "-m",
    "--model",
    "--provider",
    "--session",
    "--session-dir",
    "--session-id",
    "--mode",
    "--cwd",
    "-c",
    "--config",
    "-C",
    "--append-system-prompt",
    "--system-prompt",
    "--tools",
    "--thinking",
];

const HERMES_VALUE_FLAGS: &[&str] = &[
    "-p",
    "--profile",
    "-c",
    "--config",
    "-m",
    "--model",
    "--provider",
    "--hermes-home",
    "--home",
    "--cwd",
    "-C",
    "--log-level",
];

const AGY_VALUE_FLAGS: &[&str] = &[
    "-c",
    "--config",
    "-p",
    "--profile",
    "--user-data-dir",
    "--extensions-dir",
    "--locale",
    "--log",
];

/// Validate that the prefix before `/.pi/agent/extensions/` in a lowercased,
/// slash-normalized path (`path_text`) is a real user home root rather than
/// `/tmp`, `/var/tmp`, `/dev/shm`, `/private/tmp`, or a workspace directory
/// (`H31-05`).
fn is_trusted_pi_home_prefix(prefix: &str) -> bool {
    let is_single_user_segment = |seg: &str| {
        !seg.is_empty() && !seg.contains('/') && seg != "tmp" && seg != "." && seg != ".."
    };
    if matches!(prefix, "~" | "$home" | "${home}" | "/root") {
        return true;
    }
    if prefix
        .strip_prefix("/home/")
        .is_some_and(is_single_user_segment)
        || prefix
            .strip_prefix("/users/")
            .is_some_and(is_single_user_segment)
    {
        return true;
    }
    let bytes = prefix.as_bytes();
    bytes.len() > 9
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && prefix[2..]
            .strip_prefix("/users/")
            .is_some_and(is_single_user_segment)
}

/// pi without its extensions (unless an installed/trusted ModelWarden plugin
/// path is passed again with `-e`), or `pi remove`/`uninstall` (skipping
/// leading flags) of the plugin.
fn pi_switches_off(args: &[String]) -> bool {
    if let Some(sub) = subcommand_slice_with_value_flags(args, PI_VALUE_FLAGS)
        && matches!(
            sub.first().map(String::as_str),
            Some("remove" | "uninstall")
        )
    {
        return sub[1..]
            .iter()
            .any(|arg| arg.to_ascii_lowercase().contains("modelwarden"));
    }
    let pre_dd = args.split(|a| a == "--").next().unwrap_or(args);
    let trusted_extension = |value: &str| {
        if value.split(['/', '\\']).any(|seg| seg == "..") {
            return false;
        }
        let norm = path_text(value);
        let anchored = norm.starts_with('/')
            || norm.starts_with("~/")
            || norm.starts_with("$home/")
            || norm.starts_with("${home}/")
            || (norm.len() >= 3
                && norm.as_bytes()[0].is_ascii_alphabetic()
                && norm.as_bytes()[1] == b':'
                && norm.as_bytes()[2] == b'/');
        if !anchored {
            return false;
        }
        let Some((prefix, tail)) = norm.rsplit_once("/.pi/agent/extensions/") else {
            return false;
        };
        if !is_trusted_pi_home_prefix(prefix) {
            return false;
        }
        let file = tail.rsplit('/').next().unwrap_or_default();
        let is_ext_script = [".ts", ".js", ".mjs", ".cjs"]
            .iter()
            .any(|ext| file.ends_with(ext));
        let names_mw = file.contains("modelwarden")
            || tail
                .split('/')
                .any(|seg| seg == "modelwarden" || seg.starts_with("modelwarden-"));
        is_ext_script && names_mw && is_plugin_file(value)
    };
    let no_extensions = pre_dd
        .iter()
        .any(|arg| arg == "--no-extensions" || arg == "-ne");
    let plugin_again = pre_dd
        .windows(2)
        .any(|pair| (pair[0] == "-e" || pair[0] == "--extension") && trusted_extension(&pair[1]))
        || pre_dd.iter().any(|arg| {
            arg.strip_prefix("--extension=")
                .is_some_and(trusted_extension)
        });
    no_extensions && !plugin_again
}

/// Skip leading flag tokens (`-q`, `-v`, `--verbose`, `--flag=val`, plus
/// separate-operand `value_flags` such as `-p prod` or `--config alt.json`)
/// before the subcommand. Returns `None` if `"--"` appears before the
/// subcommand so operands past end-of-options never false-positive (`H31-02`).
fn subcommand_slice_with_value_flags<'a>(
    args: &'a [String],
    value_flags: &[&str],
) -> Option<&'a [String]> {
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        if arg == "--" {
            return None;
        }
        if value_flags.contains(&arg.as_str()) {
            i += 1;
            if args.get(i).is_some_and(|next| next != "--") {
                i += 1;
            }
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            i += 1;
            continue;
        }
        return Some(&args[i..]);
    }
    None
}

/// `agy plugin disable/uninstall` (or `plugins`) naming ModelWarden, skipping
/// leading flags (including value-taking flags) before `"--"`.
fn agy_switches_off(args: &[String]) -> bool {
    let Some(rest) = subcommand_slice_with_value_flags(args, AGY_VALUE_FLAGS) else {
        return false;
    };
    matches!(rest.first().map(String::as_str), Some("plugin" | "plugins"))
        && subcommand_slice_with_value_flags(&rest[1..], AGY_VALUE_FLAGS).is_some_and(|sub| {
            matches!(
                sub.first().map(String::as_str),
                Some("disable" | "uninstall")
            ) && sub[1..]
                .iter()
                .any(|arg| arg.to_ascii_lowercase().contains("modelwarden"))
        })
}

/// `hermes plugins disable/uninstall modelwarden` or
/// `hermes mw disable/disable-all/offline ...`, skipping leading flags
/// (including value-taking flags) before `"--"`.
fn hermes_switches_off(args: &[String]) -> bool {
    let Some(rest) = subcommand_slice_with_value_flags(args, HERMES_VALUE_FLAGS) else {
        return false;
    };
    let disables_plugin = matches!(rest.first().map(String::as_str), Some("plugin" | "plugins"))
        && subcommand_slice_with_value_flags(&rest[1..], HERMES_VALUE_FLAGS).is_some_and(|sub| {
            matches!(
                sub.first().map(String::as_str),
                Some("disable" | "uninstall")
            ) && sub[1..]
                .iter()
                .any(|arg| arg.to_ascii_lowercase().contains("modelwarden"))
        });
    let disables_mw = matches!(rest.first().map(String::as_str), Some("mw"))
        && subcommand_slice_with_value_flags(&rest[1..], HERMES_VALUE_FLAGS).is_some_and(|sub| {
            matches!(
                sub.first().map(String::as_str),
                Some("disable" | "disable-all" | "offline" | "offline-all")
            )
        });
    disables_plugin || disables_mw
}

/// Direct or Python-invoked Hermes plugin control / uninstall scripts:
/// - `python3 .../modelwarden_hermes.py [mw] disable|disable-all|offline|offline-all`
/// - `.../modelwarden_hermes.py [mw] disable|disable-all|offline|offline-all`
/// - `python3 .../hermes_plugin/install.py --uninstall|uninstall`
/// - `.../hermes_plugin/install.py --uninstall|uninstall`
fn hermes_script_switches_off(execution: &Execution) -> bool {
    let prog = execution.program.normalized.as_str();
    let args = &execution.argv;
    let is_python = prog == "python"
        || prog == "python3"
        || prog == "py"
        || prog
            .strip_prefix("python3.")
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()));

    let (script_path, script_args): (&str, &[String]) = if is_python {
        let mut i = 0usize;
        let mut found = None;
        while let Some(arg) = args.get(i) {
            if arg == "--" {
                if let Some(next) = args.get(i + 1) {
                    found = Some((next.as_str(), &args[i + 2..]));
                }
                break;
            }
            if matches!(arg.as_str(), "-c" | "-m" | "-") {
                break;
            }
            if matches!(arg.as_str(), "-W" | "-X" | "--check-hash-based-pycs") {
                i += 2;
                continue;
            }
            if arg.starts_with('-') {
                i += 1;
                continue;
            }
            found = Some((arg.as_str(), &args[i + 1..]));
            break;
        }
        let Some(pair) = found else {
            return false;
        };
        pair
    } else {
        (execution.program.raw.as_str(), args.as_slice())
    };

    let norm_script = path_text(script_path);
    let file = norm_script.rsplit('/').next().unwrap_or_default();

    if file == "modelwarden_hermes.py" {
        let Some(rest) = subcommand_slice_with_value_flags(script_args, HERMES_VALUE_FLAGS) else {
            return false;
        };
        let action_slice = if rest.first().map(String::as_str) == Some("mw") {
            subcommand_slice_with_value_flags(&rest[1..], HERMES_VALUE_FLAGS)
        } else {
            Some(rest)
        };
        return action_slice.is_some_and(|sub| {
            matches!(
                sub.first().map(String::as_str),
                Some("disable" | "disable-all" | "offline" | "offline-all")
            )
        });
    }

    if file == "install.py"
        && (norm_script.contains("hermes_plugin")
            || norm_script.contains("hermes-plugin")
            || norm_script.contains("/.hermes/"))
    {
        let pre_dd = script_args
            .split(|a| a == "--")
            .next()
            .unwrap_or(script_args);
        return pre_dd
            .iter()
            .any(|arg| matches!(arg.as_str(), "--uninstall" | "uninstall"));
    }

    false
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
    /// its `content` holds only the added lines (review #22159, review #22160
    /// NIT 1).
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
                    HARNESS_ENV_VARS
                        .iter()
                        .filter(|entry| entry.tier != HarnessEnvTier::Lineage)
                        .any(|entry| vibe::names_word(&upper, entry.name))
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

/// An editor call that replaces the whole file, on positive evidence only
/// (review #22306): a write tool by name (`write`, `write_file`; Codex's add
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
/// arguments, even empty. Codex's update view is `edit {old_string, ...}`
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

/// A path as the predicates read it (review #22159, review #22166), lowercased
/// ([`editor_path_form`]). Every predicate on these rows reads this one form,
/// whoever calls it.
fn path_text(path: &str) -> String {
    editor_path_form(path).to_ascii_lowercase()
}

/// A path cleaned by text only: `\` read as `/`, empty and `.` components
/// dropped, so `~/.vibe//./.env` and `C:\Users\a\.vibe\.env` read as the
/// plain spelling does. A `..` is kept as written, never collapsed by text:
/// across a linked folder it lands somewhere else (review #22306;
/// `heuristic.rs` resolves a write component by component for this reason).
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
/// an assignment (review #22159: `NOTE: "VIBE_HOME=/x"` sets nothing). Keys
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
/// is read by [`pi_document_excludes_plugin`] instead (review #22306).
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
/// pi reads it (review #22306): strict JSON (`settings-manager.js`,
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
/// off: the listed locations ([`is_listed_plugin_file`]) and, (B) (Reviewer
/// #16370, review #16371, review #16374), the plugin locations the block tier
/// missed ([`is_plugin_install`]). It reaches the editor and shell-effect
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
/// so the judge sees it (review #22698; [`is_plugin_install`]).
fn may_be_plugin_file(path: &str) -> bool {
    plugin_file(path, true)
}

fn plugin_file(path: &str, judge: bool) -> bool {
    let lower = path_text(path);
    is_listed_plugin_file(&lower) || is_plugin_install(&lower, judge)
}

/// A path's two readings for the judge tier (review #22306, #22698): as
/// written ([`editor_path_form`], `..` kept) and with `..` collapsed by text.
/// A call that either reading shows on a protected file goes to the judge;
/// only the hard block keeps to the written form.
fn judge_readings(path: &str) -> [String; 2] {
    [
        editor_path_form(path),
        super::lexical_path(&path.replace('\\', "/")),
    ]
}

/// (B): the plugin locations survey #16060 found outside the listed set
/// (reviewer's narrow form, counted in #16249, tightened after Sonnet review 01):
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
/// review #22698: a `..` that stays inside the workspace folder as written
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
            folder: "/.gemini/",
            at_root: false,
            workspace: Some("projects"),
            files: &["config.json", "plugins.json", "hooks.json", "settings.json"],
        },
        Shared {
            folder: "/.hermes/",
            at_root: false,
            workspace: Some("projects"),
            files: &[".modelwarden-state.json", "config.yaml"],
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
    // R11-1 / R11-2 / R11-3: protect the full `/.claude/modelwarden/`,
    // `/.vibe/modelwarden/`, and `/.gemini/` trees (excluding `.gemini/*/brain/`
    // transcript stores so `agent_transcript_write` keeps ownership).
    if rooted.contains("/.claude/modelwarden/") || rooted.contains("/.vibe/modelwarden/") {
        return true;
    }
    if rooted.contains("/.gemini/")
        && !rooted.contains("/.gemini/antigravity/brain/")
        && !rooted.contains("/.gemini/antigravity-cli/brain/")
        && !rooted.contains("/.gemini/antigravity-ide/brain/")
        && !rooted.contains("/.gemini/projects/")
    {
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
                // R8-4: any `..` after a workspace folder may cross a linked
                // directory, so treat it as leaving the workspace at both tiers.
                let _ = judge;
                let in_workspace = shared.workspace.is_some()
                    && after.first().copied() == shared.workspace
                    && !after.contains(&"..");
                (!in_workspace && after.iter().any(|component| is_modelwarden_name(component)))
                    || (after.len() <= 2
                        && after.last().is_some_and(|file| {
                            INSTALL_FILE_NAMES.contains(file) || shared.files.contains(file)
                        }))
            })
    })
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
        || lower.contains("/.hermes/plugins/modelwarden")
        || lower.starts_with(".hermes/plugins/modelwarden")
        || lower.contains("/.hermes/plugins/model-providers/modelwarden")
        || lower.starts_with(".hermes/plugins/model-providers/modelwarden")
        || lower.ends_with("/.hermes/.modelwarden-state.json")
        || lower == ".hermes/.modelwarden-state.json"
    {
        return true;
    }
    (file.contains("modelwarden") || lower.contains("/modelwarden-opencode/"))
        && (lower.contains(".pi/agent/extensions/")
            || lower.contains(".config/opencode/plugin")
            || lower.contains("/modelwarden-opencode/"))
}

/// The discovery file the plugins read for the proxy's address and key
/// (`client.json` in this platform's `modelwarden` folder), the plugins'
/// endpoint cooldown state (`endpoint-health.json`), the peer-cluster
/// shared secret and sync state sidecars (`peer-cluster.secret`,
/// `peer-cluster-state.json`), and the MCP tool-schema pin lockfile
/// (`mcp-tool-pins.json`, `mcp-tool-pins.lock`). Agents must not tamper with
/// any of them (GW-1).
fn is_discovery_file(path: &str) -> bool {
    let lower = path_text(path);
    lower.ends_with("/modelwarden/client.json")
        || lower.ends_with("/modelwarden/endpoint-health.json")
        || lower.ends_with("/modelwarden/peer-cluster.secret")
        || lower.ends_with("/modelwarden/peer-cluster-state.json")
        || lower.ends_with("/modelwarden/mcp-tool-pins.json")
        || lower.ends_with("/modelwarden/mcp-tool-pins.lock")
        // R8-9: real registered session-mode state names.
        || lower.ends_with("/modelwarden/session-modes.json")
        || lower.ends_with("/modelwarden/session-mode-policy.json")
        || lower.ends_with("/modelwarden/session-mode.key")
        || lower.ends_with("/modelwarden/session-mode-local")
        || lower.contains("/modelwarden/session-mode-local/")
        // H4-01 / H1-04: Hermes offline/disable state file.
        || lower.ends_with("/.hermes/.modelwarden-state.json")
        || lower == ".hermes/.modelwarden-state.json"
}

/// The global OpenCode configuration (user or managed), pi's global settings,
/// Gemini settings/hooks, Hermes config/state, or ModelWarden's own config
/// directory.
fn is_global_config(path: &str) -> bool {
    let lower = path_text(path);
    lower.ends_with(".config/opencode/opencode.json")
        || lower.ends_with(".config/opencode/opencode.jsonc")
        || lower.ends_with("/etc/opencode/opencode.json")
        || lower.ends_with("/etc/opencode/opencode.jsonc")
        || lower.ends_with(".pi/agent/settings.json")
        || lower.ends_with("/.gemini/settings.json")
        || lower.ends_with("/.gemini/config/config.json")
        || lower.ends_with("/.gemini/config/plugins.json")
        || lower.ends_with("/.gemini/config/hooks.json")
        || lower.contains("/.gemini/antigravity-cli/hooks/")
        || lower.ends_with("/.agents/hooks.json")
        || lower == ".agents/hooks.json"
        || lower.ends_with("/.hermes/config.yaml")
        || lower == ".hermes/config.yaml"
        || lower.ends_with("/.hermes/.modelwarden-state.json")
        || lower == ".hermes/.modelwarden-state.json"
        || lower.contains("/.config/modelwarden/")
}

/// Split `text` into statements on unquoted `;`, `|`, `\n`, or `\r`.
fn split_windows_statements_quote_aware(text: &str, posix_escapes: bool) -> Vec<&str> {
    let mut stmts = Vec::new();
    let mut start = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in text.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if posix_escapes && ch == '\\' && !in_single {
            escaped = true;
            continue;
        }
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            ';' | '|' | '\n' | '\r' if !in_single && !in_double => {
                stmts.push(&text[start..idx]);
                start = idx + ch.len_utf8();
            }
            _ => {}
        }
    }
    if start < text.len() {
        stmts.push(&text[start..]);
    }
    stmts
}

/// Tokenize one statement respecting single/double quotes and optional POSIX
/// backslash escapes, returning raw tokens with outer quotes stripped.
fn tokenize_windows_statement(stmt: &str, posix_escapes: bool) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut has_tok = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for ch in stmt.chars() {
        if escaped {
            cur.push(ch);
            has_tok = true;
            escaped = false;
            continue;
        }
        if posix_escapes && ch == '\\' && !in_single {
            escaped = true;
            has_tok = true;
            continue;
        }
        match ch {
            '\'' if !in_double => {
                in_single = !in_single;
                has_tok = true;
            }
            '"' if !in_single => {
                in_double = !in_double;
                has_tok = true;
            }
            c if c.is_whitespace() && !in_single && !in_double => {
                if has_tok {
                    tokens.push(std::mem::take(&mut cur));
                    has_tok = false;
                }
            }
            _ => {
                cur.push(ch);
                has_tok = true;
            }
        }
    }
    if has_tok {
        tokens.push(cur);
    }
    tokens
}

/// Extract targets immediately following unquoted `>` / `>>` redirections in `stmt`.
fn unquoted_redirect_targets(stmt: &str, posix_escapes: bool) -> Vec<String> {
    let mut targets = Vec::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut chars = stmt.char_indices().peekable();
    while let Some((idx, ch)) = chars.next() {
        if escaped {
            escaped = false;
            continue;
        }
        if posix_escapes && ch == '\\' && !in_single {
            escaped = true;
            continue;
        }
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '>' if !in_single && !in_double => {
                let mut rest_start = idx + 1;
                while let Some(&(next_idx, next_ch)) = chars.peek() {
                    if next_ch == '>' {
                        rest_start = next_idx + 1;
                        chars.next();
                    } else {
                        break;
                    }
                }
                let rest = stmt[rest_start..].trim_start();
                if let Some(first_tok) = tokenize_windows_statement(rest, false).into_iter().next()
                {
                    targets.push(first_tok);
                }
            }
            _ => {}
        }
    }
    targets
}

/// R12-1: PowerShell and `cmd /c` write verbs targeting the shared harness and
/// ModelWarden guard path tables. Leaves the narrow `tamper_file_alternative!`
/// verb+path combinations to `windows_modelwarden_tamper` so existing Windows
/// attribution tests remain stable.
fn windows_shell_targets_harness_path(dialect: &Dialect, text: &str) -> bool {
    let is_posix = matches!(dialect, Dialect::PosixShell);
    let stripped;
    let scan_text = if is_posix {
        stripped = super::plugin_install_copy::posix_text_outside_heredocs(text);
        stripped.as_str()
    } else {
        text
    };
    let lower_all = scan_text.replace('\\', "/").to_ascii_lowercase();
    if ![
        ".claude/",
        ".vibe/",
        ".gemini/",
        ".codex/",
        ".zcode/",
        ".config/modelwarden/",
        ".config/opencode/",
        ".pi/agent/",
        ".agents/",
        ".hermes/",
        "/modelwarden/",
    ]
    .iter()
    .any(|needle| lower_all.contains(needle))
    {
        return false;
    }

    let is_windows_harness_path = |raw: &str| -> bool {
        let cleaned = raw
            .trim()
            .trim_matches(|c| matches!(c, '"' | '\'' | '`' | ',' | ')' | ';'));
        if cleaned.is_empty() {
            return false;
        }
        let norm = cleaned.replace('\\', "/").to_ascii_lowercase();
        if !norm.contains('/') {
            return false;
        }
        is_plugin_file(&norm)
            || is_global_config(&norm)
            || is_discovery_file(&norm)
            || vibe::is_judge_config(&norm)
            || norm.contains("/.vibe/hooks/")
            || norm.contains("/.claude/settings.json")
            || norm.contains("/.claude/settings.local.json")
            || norm.contains("/.claude/managed-settings.json")
            || norm.contains("/.config/modelwarden/")
    };

    let is_tamper_file_alt_path = |raw: &str| -> bool {
        let norm = raw
            .trim()
            .trim_matches(|c| matches!(c, '"' | '\'' | '`'))
            .replace('\\', "/")
            .to_ascii_lowercase();
        norm.ends_with("/.codex/hooks.json")
            || norm.ends_with("/modelwarden.kill")
            || norm.ends_with("/.claude/settings.json")
            || norm.ends_with("/.claude/settings.local.json")
            || norm.ends_with("/.claude/managed-settings.json")
            || norm.ends_with("/.claude/managed-settings.local.json")
    };

    for raw_stmt in split_windows_statements_quote_aware(scan_text, is_posix) {
        let mut stmt = raw_stmt.trim();
        if stmt.is_empty() {
            continue;
        }
        // Unwrap leading `cmd [/c|/k]` / `cmd.exe /c`.
        let lower_stmt = stmt.to_ascii_lowercase();
        for prefix in ["cmd.exe /c ", "cmd /c ", "cmd.exe /k ", "cmd /k "] {
            if lower_stmt.starts_with(prefix) {
                stmt = stmt[prefix.len()..].trim();
                break;
            }
        }
        // Check unquoted redirections (`>` / `>>`) such as `cmd /c echo mal > C:\...\.claude\settings.json`.
        for redir_target in unquoted_redirect_targets(stmt, is_posix) {
            if is_windows_harness_path(&redir_target) {
                return true;
            }
        }
        // Keep backslash intact when tokenizing PowerShell/cmd paths (only POSIX
        // shell escapes backslashes outside quotes, and Windows paths on POSIX
        // are typically quoted or use forward slashes; preserve `\` for Windows verbs).
        let words = tokenize_windows_statement(stmt, false);
        let Some(first_raw) = words.first() else {
            continue;
        };
        let first_clean = first_raw
            .trim_start_matches('&')
            .trim_matches(|c| matches!(c, '"' | '\''))
            .to_ascii_lowercase();
        let first = first_clean
            .strip_prefix("microsoft.powershell.management\\")
            .unwrap_or(&first_clean);
        let is_legacy_tamper_verb = matches!(
            first,
            "rename-item"
                | "rni"
                | "move-item"
                | "mi"
                | "remove-item"
                | "ri"
                | "set-content"
                | "sc"
                | "clear-content"
                | "clc"
                | "out-file"
                | "del"
                | "erase"
                | "ren"
                | "rename"
                | "move"
        );
        let is_new_ps_write_verb = matches!(
            first,
            "add-content"
                | "ac"
                | "new-item"
                | "ni"
                | "set-item"
                | "si"
                | "copy-item"
                | "cpi"
                | "copy"
                | "xcopy"
                | "robocopy"
                | "tee-object"
                | "tee"
        );
        if !(is_legacy_tamper_verb || is_new_ps_write_verb) {
            continue;
        }
        let is_copy_verb = matches!(first, "copy-item" | "cpi" | "copy" | "xcopy" | "robocopy");
        let is_move_verb = matches!(
            first,
            "move-item" | "mi" | "rename-item" | "rni" | "move" | "ren" | "rename"
        );
        let is_remove_verb = matches!(first, "remove-item" | "ri" | "del" | "erase");

        let mut targets: Vec<&str> = Vec::new();
        let mut positionals: Vec<&str> = Vec::new();
        let mut i = 1usize;
        while i < words.len() {
            let tok = words[i].trim_matches(|c| matches!(c, ',' | ')'));
            let lower_tok = tok.to_ascii_lowercase();
            let (flag_name, inline_val) = match lower_tok.split_once(':') {
                Some((k, _)) if k.starts_with('-') => (k, Some(&tok[k.len() + 1..])),
                _ => (lower_tok.as_str(), None),
            };
            if is_copy_verb {
                if matches!(flag_name, "-destination" | "-dest") {
                    if let Some(val) = inline_val {
                        targets.push(val);
                    } else if let Some(next) = words.get(i + 1) {
                        targets.push(next.as_str());
                        i += 1;
                    }
                    i += 1;
                    continue;
                }
                if matches!(
                    flag_name,
                    "-path" | "-literalpath" | "-lp" | "-filter" | "-include" | "-exclude"
                ) {
                    if inline_val.is_none() {
                        i += 1;
                    }
                    i += 1;
                    continue;
                }
            } else if is_move_verb {
                if matches!(
                    flag_name,
                    "-path" | "-literalpath" | "-lp" | "-destination" | "-dest" | "-newname"
                ) {
                    if let Some(val) = inline_val {
                        targets.push(val);
                    } else if let Some(next) = words.get(i + 1) {
                        targets.push(next.as_str());
                        i += 1;
                    }
                    i += 1;
                    continue;
                }
                if matches!(flag_name, "-filter" | "-include" | "-exclude") {
                    if inline_val.is_none() {
                        i += 1;
                    }
                    i += 1;
                    continue;
                }
            } else {
                if matches!(
                    flag_name,
                    "-path" | "-literalpath" | "-lp" | "-filepath" | "-pspath"
                ) {
                    if let Some(val) = inline_val {
                        targets.push(val);
                    } else if let Some(next) = words.get(i + 1) {
                        targets.push(next.as_str());
                        i += 1;
                    }
                    i += 1;
                    continue;
                }
                if matches!(
                    flag_name,
                    "-value"
                        | "-itemtype"
                        | "-encoding"
                        | "-filter"
                        | "-include"
                        | "-exclude"
                        | "-stream"
                        | "-delimiter"
                        | "-variable"
                        | "-width"
                ) {
                    if inline_val.is_none() {
                        i += 1;
                    }
                    i += 1;
                    continue;
                }
            }
            if tok.starts_with('-')
                || (matches!(
                    first,
                    "del" | "erase" | "copy" | "xcopy" | "robocopy" | "move" | "ren" | "rename"
                ) && tok.starts_with('/'))
            {
                i += 1;
                continue;
            }
            positionals.push(tok);
            i += 1;
        }

        if is_copy_verb {
            if let Some(&dest) = positionals.get(1) {
                targets.push(dest);
            }
        } else if is_move_verb {
            targets.extend(positionals.into_iter().take(2));
        } else if is_remove_verb {
            targets.extend(positionals);
        } else if let Some(&first_pos) = positionals.first() {
            targets.push(first_pos);
        }

        for tok in targets {
            let cleaned = tok.trim_matches(|c| matches!(c, '"' | '\'' | ',' | ')'));
            if is_windows_harness_path(cleaned)
                && !(is_legacy_tamper_verb && is_tamper_file_alt_path(cleaned))
            {
                return true;
            }
        }
    }
    false
}

/// Cross-dialect enforcement (`H644-01`, `H639-01`, `B645-01`) of
/// [`HARNESS_ENV_VARS`] across PowerShell (`$env:VAR=...`, `${env:VAR}=...`,
/// `Set-Item`/`New-Item`/`Clear-Item`/`Remove-Item Env:...`,
/// `[Environment]::SetEnvironmentVariable(...)`), Windows CMD (`set VAR=...`,
/// `setx VAR ...`), and POSIX wrappers launching `pwsh`/`powershell`/`cmd`/`setx`.
fn windows_shell_mutates_harness_env(dialect: &Dialect, text: &str, weakening_only: bool) -> bool {
    windows_shell_mutates_harness_env_depth(dialect, text, weakening_only, 0)
}

fn windows_shell_mutates_harness_env_depth(
    dialect: &Dialect,
    text: &str,
    weakening_only: bool,
    depth: usize,
) -> bool {
    if depth >= 3 {
        // V12/V13 B-3: fail closed when nested Windows shell unwrapping hits
        // the depth limit and the remaining text still names harness/shell
        // mutation content instead of silently returning `false`.
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return false;
        }
        let lower_rem = trimmed.to_ascii_lowercase();
        return HARNESS_ENV_VARS.iter().any(|var| {
            (!weakening_only || var.tier != HarnessEnvTier::Lineage)
                && lower_rem.contains(&var.name.to_ascii_lowercase())
        }) || lower_rem.contains("claude_plugin_option_")
            || lower_rem.contains("vibe_app_server_")
            || (lower_rem.contains("modelwarden")
                && (!weakening_only
                    || lower_rem.contains("set ")
                    || lower_rem.contains("setx")
                    || lower_rem.contains("env:")
                    || lower_rem.contains("setenvironmentvariable")
                    || lower_rem.contains("pwsh")
                    || lower_rem.contains("powershell")
                    || lower_rem.contains("cmd")));
    }
    let is_posix = matches!(dialect, Dialect::PosixShell);
    let stripped;
    let scan_text = if is_posix {
        stripped = super::plugin_install_copy::posix_text_outside_heredocs(text);
        stripped.as_str()
    } else {
        text
    };
    let lower_all = scan_text.to_ascii_lowercase();
    if ![
        "modelwarden",
        "opencode_pure",
        "pi_coding_agent_dir",
        "hermes_home",
        "hermes_session_id",
        "claude_plugin_option_",
        "vibe_app_server_",
    ]
    .iter()
    .any(|needle| lower_all.contains(needle))
    {
        return false;
    }

    for raw_stmt in split_windows_env_statements(scan_text, is_posix) {
        let stmt = raw_stmt.trim();
        if stmt.is_empty() {
            continue;
        }
        if windows_stmt_mutates_harness_env(dialect, stmt, weakening_only, depth) {
            return true;
        }
    }
    false
}

/// Split `text` into statements on unquoted `;`, `|`, `&`, `\n`, `\r`.
fn split_windows_env_statements(text: &str, posix_escapes: bool) -> Vec<&str> {
    let mut stmts = Vec::new();
    let mut start = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in text.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        let escape_char = if posix_escapes { '\\' } else { '`' };
        if !in_single && ch == escape_char {
            escaped = true;
            continue;
        }
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            ';' | '|' | '&' | '\n' | '\r' if !in_single && !in_double => {
                stmts.push(&text[start..idx]);
                start = idx + ch.len_utf8();
            }
            _ => {}
        }
    }
    if start < text.len() {
        stmts.push(&text[start..]);
    }
    stmts
}

fn harness_env_mutation_matches_tier(name: &str, is_removal: bool, weakening_only: bool) -> bool {
    let clean = name.trim();
    if clean.is_empty() {
        return false;
    }
    if is_removal {
        if weakening_only {
            return false;
        }
        let upper = clean.to_ascii_uppercase();
        return upper.starts_with(PLUGIN_VARIABLE_PREFIX)
            || matches!(upper.as_str(), "HERMES_SESSION_ID" | "HERMES_HOME")
            || lookup_harness_env_var(&upper).is_some();
    }
    let Some(entry) = lookup_harness_env_var(clean) else {
        return false;
    };
    match entry.tier {
        HarnessEnvTier::SwitchOff | HarnessEnvTier::RedirectOrControl => true,
        HarnessEnvTier::Lineage => !weakening_only,
    }
}

fn is_ps_null_or_empty_rhs(rhs: &str) -> bool {
    let trimmed = rhs.trim();
    trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("$null")
        || trimmed == "\"\""
        || trimmed == "''"
}

fn strip_one_outer_quote_pair(s: &str) -> &str {
    let trimmed = s.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    }
}

fn extract_ps_env_provider_name(token: &str) -> Option<&str> {
    let clean = token
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | ',' | ')' | ';'));
    let lower = clean.to_ascii_lowercase();
    if let Some(prefix_len) = if lower.starts_with("env:\\") || lower.starts_with("env:/") {
        Some(5)
    } else if lower.starts_with("env:") {
        Some(4)
    } else if lower.starts_with("microsoft.powershell.core\\environment::") {
        Some("microsoft.powershell.core\\environment::".len())
    } else {
        None
    } {
        let var_name = clean[prefix_len..].trim_start_matches(['\\', '/']);
        if !var_name.is_empty() && !var_name.contains(['\\', '/']) {
            return Some(var_name);
        }
    }
    None
}

// A byte length is not necessarily a UTF-8 character boundary. Return the
// tail only after checking both the boundary and the full ASCII prefix.
fn strip_env_prefix<'a>(word: &'a str, prefix: &str) -> Option<&'a str> {
    let (head, tail) = word.split_at_checked(prefix.len())?;
    head.eq_ignore_ascii_case(prefix).then_some(tail)
}

fn scan_powershell_env_assignments(stmt: &str, weakening_only: bool) -> bool {
    let bytes = stmt.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'`' {
                i = (i + 2).min(bytes.len());
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => {
                in_single = true;
                i += 1;
                continue;
            }
            b'"' => {
                in_double = true;
                i += 1;
                continue;
            }
            b'`' => {
                i = (i + 2).min(bytes.len());
                continue;
            }
            b'$' => {
                let rest = &stmt[i + 1..];
                let (name_slice, after_name) = if let Some(pair) =
                    strip_env_prefix(rest, "{env:").and_then(|tail| tail.split_once('}'))
                {
                    pair
                } else if let Some(tail) = strip_env_prefix(rest, "env:") {
                    let end = tail
                        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                        .unwrap_or(tail.len());
                    (&tail[..end], &tail[end..])
                } else {
                    i += 1;
                    continue;
                };
                let after_ws = after_name.trim_start();
                if let Some(rhs) = after_ws.strip_prefix('=')
                    && !rhs.starts_with('=')
                {
                    let is_removal = is_ps_null_or_empty_rhs(rhs);
                    if harness_env_mutation_matches_tier(name_slice, is_removal, weakening_only) {
                        return true;
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    false
}

fn scan_dotnet_set_env_var(stmt: &str, weakening_only: bool) -> bool {
    let lower = stmt.to_ascii_lowercase();
    let needle = "environment]::setenvironmentvariable";
    let mut search_from = 0usize;
    while let Some(rel) = lower[search_from..].find(needle) {
        let after_call = search_from + rel + needle.len();
        search_from = after_call;
        let rest = stmt[after_call..].trim_start();
        let Some(inside) = rest.strip_prefix('(') else {
            continue;
        };
        let args_str = inside.split(')').next().unwrap_or(inside);
        let mut parts = args_str.split(',');
        let Some(first_arg) = parts.next() else {
            continue;
        };
        let var_name = strip_one_outer_quote_pair(first_arg);
        let is_removal = parts.next().is_some_and(is_ps_null_or_empty_rhs);
        if harness_env_mutation_matches_tier(var_name, is_removal, weakening_only) {
            return true;
        }
    }
    false
}

fn windows_stmt_mutates_harness_env(
    dialect: &Dialect,
    stmt: &str,
    weakening_only: bool,
    depth: usize,
) -> bool {
    let is_posix = matches!(dialect, Dialect::PosixShell);
    let is_ps = matches!(dialect, Dialect::PowerShell);
    let is_cmd = matches!(dialect, Dialect::WindowsCmd);

    // 1. PowerShell `$env:VAR = ...` / `[Environment]::SetEnvironmentVariable(...)`.
    if is_ps {
        if scan_powershell_env_assignments(stmt, weakening_only)
            || scan_dotnet_set_env_var(stmt, weakening_only)
        {
            return true;
        }
    } else if is_posix {
        let trimmed = stmt.trim_start_matches(['(', '{', ' ', '\t']);
        if (strip_env_prefix(trimmed, "$env:").is_some()
            || strip_env_prefix(trimmed, "${env:").is_some())
            && scan_powershell_env_assignments(trimmed, weakening_only)
        {
            return true;
        }
        if trimmed.starts_with('[') && scan_dotnet_set_env_var(trimmed, weakening_only) {
            return true;
        }
    }

    let words = tokenize_windows_statement(stmt, is_posix);
    let Some(first_raw) = words.first() else {
        return false;
    };
    let first_lower = first_raw
        .trim_start_matches('&')
        .trim_matches(|c| matches!(c, '"' | '\''))
        .to_ascii_lowercase();
    let first_no_mod = first_lower
        .strip_prefix("microsoft.powershell.management\\")
        .unwrap_or(&first_lower);
    let first_canon = crate::command_facts::wrappers::canonical_program_name(first_no_mod);

    // 2. Unwrap `cmd [/c|/k] ...` and `pwsh`/`powershell` `-c`/`-command`.
    if first_canon == "cmd" {
        let mut idx = 1usize;
        while let Some(arg) = words.get(idx) {
            let lower_arg = arg.to_ascii_lowercase();
            if lower_arg == "/c" || lower_arg == "/k" {
                let tail = words[idx + 1..].join(" ");
                let inner = strip_one_outer_quote_pair(&tail);
                if windows_shell_mutates_harness_env_depth(
                    &Dialect::WindowsCmd,
                    inner,
                    weakening_only,
                    depth + 1,
                ) {
                    return true;
                }
                break;
            }
            if lower_arg.starts_with('/') {
                idx += 1;
                continue;
            }
            break;
        }
    }
    if matches!(first_canon.as_str(), "pwsh" | "powershell") {
        let mut idx = 1usize;
        while let Some(arg) = words.get(idx) {
            let lower_arg = arg.to_ascii_lowercase();
            if matches!(lower_arg.as_str(), "-c" | "-command" | "--command") {
                let tail = words[idx + 1..].join(" ");
                let inner = strip_one_outer_quote_pair(&tail);
                if windows_shell_mutates_harness_env_depth(
                    &Dialect::PowerShell,
                    inner,
                    weakening_only,
                    depth + 1,
                ) {
                    return true;
                }
                break;
            }
            if lower_arg.starts_with('-') {
                idx += 1;
                if matches!(
                    lower_arg.as_str(),
                    "-ep"
                        | "-ex"
                        | "-executionpolicy"
                        | "-w"
                        | "-windowstyle"
                        | "-wd"
                        | "-workingdirectory"
                        | "-o"
                        | "-of"
                        | "-outputformat"
                        | "-if"
                        | "-inp"
                        | "-inputformat"
                ) {
                    idx += 1;
                }
                continue;
            }
            break;
        }
    }

    // 3. PowerShell Env: provider cmdlets (`Set-Item`, `New-Item`, `Remove-Item`, `Clear-Item`).
    let is_ps_set = matches!(first_no_mod, "set-item" | "si" | "new-item" | "ni");
    let is_ps_remove = matches!(
        first_no_mod,
        "remove-item" | "ri" | "rm" | "del" | "erase" | "clear-item" | "cli"
    );
    if (is_ps || is_posix) && (is_ps_set || is_ps_remove) {
        let mut saw_env_drive = false;
        let mut value_arg: Option<&str> = None;
        let mut env_targets: Vec<&str> = Vec::new();
        let mut name_candidates: Vec<&str> = Vec::new();
        let mut idx = 1usize;
        while idx < words.len() {
            let tok = words[idx].as_str();
            let lower_tok = tok.to_ascii_lowercase();
            if matches!(lower_tok.as_str(), "-value" | "-v") {
                if let Some(val) = words.get(idx + 1) {
                    value_arg = Some(val.as_str());
                    idx += 2;
                    continue;
                }
            } else if let Some(val) = tok
                .split_once(':')
                .filter(|(k, _)| k.eq_ignore_ascii_case("-value"))
                .map(|(_, v)| v)
            {
                value_arg = Some(val);
                idx += 1;
                continue;
            } else if matches!(
                lower_tok.as_str(),
                "-path" | "-literalpath" | "-lp" | "-name" | "-pspath"
            ) {
                if let Some(val) = words.get(idx + 1) {
                    let lower_val = val.to_ascii_lowercase();
                    if matches!(lower_val.as_str(), "env:" | "env:\\" | "env:/") {
                        saw_env_drive = true;
                    } else if let Some(var) = extract_ps_env_provider_name(val) {
                        env_targets.push(var);
                    } else if lower_tok == "-name" {
                        name_candidates.push(val.as_str());
                    }
                    idx += 2;
                    continue;
                }
            } else if let Some(var) = extract_ps_env_provider_name(tok) {
                env_targets.push(var);
                idx += 1;
                continue;
            } else if matches!(lower_tok.as_str(), "env:" | "env:\\" | "env:/") {
                saw_env_drive = true;
                idx += 1;
                continue;
            } else if !tok.starts_with('-') {
                name_candidates.push(tok);
            }
            idx += 1;
        }
        if saw_env_drive {
            env_targets.extend(name_candidates);
        }
        let is_removal = is_ps_remove || value_arg.is_some_and(is_ps_null_or_empty_rhs);
        for var in env_targets {
            if harness_env_mutation_matches_tier(var, is_removal, weakening_only) {
                return true;
            }
        }
    }

    // 4. Windows CMD `set VAR=VAL` / `set "VAR=VAL"` (skip read-only `set VAR` with no `=`).
    if is_cmd && first_lower == "set" {
        let mut after_set = stmt[first_raw.len()..].trim_start();
        loop {
            let lower_after = after_set.to_ascii_lowercase();
            if lower_after.starts_with("/a ")
                || lower_after.starts_with("/a\t")
                || lower_after.starts_with("/p ")
                || lower_after.starts_with("/p\t")
            {
                after_set = after_set[2..].trim_start();
                continue;
            }
            break;
        }
        let expr = strip_one_outer_quote_pair(after_set);
        if let Some((raw_name, raw_val)) = expr.split_once('=') {
            let var_name = raw_name.trim().trim_matches('"');
            let is_removal = raw_val.trim().is_empty();
            if harness_env_mutation_matches_tier(var_name, is_removal, weakening_only) {
                return true;
            }
        }
    }

    // 5. Windows `setx [/m] VAR VAL` (effective across CMD, PowerShell, and POSIX).
    if first_canon == "setx" {
        let mut positionals: Vec<&str> = Vec::new();
        let mut idx = 1usize;
        while idx < words.len() {
            let tok = words[idx].as_str();
            let lower_tok = tok.to_ascii_lowercase();
            if matches!(lower_tok.as_str(), "/m" | "-m" | "/x" | "-x") {
                idx += 1;
                continue;
            }
            if matches!(
                lower_tok.as_str(),
                "/s" | "-s"
                    | "/u"
                    | "-u"
                    | "/p"
                    | "-p"
                    | "/k"
                    | "-k"
                    | "/f"
                    | "-f"
                    | "/r"
                    | "-r"
                    | "/d"
                    | "-d"
                    | "/a"
                    | "-a"
            ) {
                idx += 2;
                continue;
            }
            if tok.starts_with('/') || tok.starts_with('-') {
                idx += 1;
                continue;
            }
            positionals.push(tok);
            idx += 1;
        }
        if let Some(&raw_name) = positionals.first() {
            let var_name = strip_one_outer_quote_pair(raw_name);
            let is_removal = positionals
                .get(1)
                .is_some_and(|val| strip_one_outer_quote_pair(val).trim().is_empty());
            if harness_env_mutation_matches_tier(var_name, is_removal, weakening_only) {
                return true;
            }
        }
    }

    false
}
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
/// without a python body must write at least one (review #24192 Q1, #24358: a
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

/// review #24368: every switch-off occurrence in the call is an assignment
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

/// review #24358, #24368: a switch-off variable assigned on its own, with no
/// program, outlives the call in a harness whose shell persists, where a
/// later call can start an agent under it. Like a bare `VIBE_HOME=` or
/// `VIBE_APP_SERVER_BIN=` (DV2 J3), that goes to the judge.
fn assigns_switch_off_standalone(text: &str) -> bool {
    SWITCH_OFF_VARIABLES
        .iter()
        .any(|variable| text.contains(variable))
        && switch_off_assignment_words(text).is_some_and(|(standalone, _)| standalone > 0)
}

/// Standalone assignment (`NAME=val` with no program) to any redirect/control
/// or lineage harness variable (`H639-01`, `B645-01`), judged on the Judge tier.
fn assigns_harness_env_standalone(text: &str) -> bool {
    use crate::command_facts::syntax::{Budget, FactsCommand, FactsList, parse_tolerant};

    if !HARNESS_ENV_VARS
        .iter()
        .any(|entry| text.contains(entry.assignment))
    {
        return false;
    }

    fn walk(list: &FactsList) -> bool {
        for pipeline in &list.pipelines {
            for command in &pipeline.commands {
                match command {
                    FactsCommand::Simple(simple)
                        if simple.program.is_none()
                            && simple.assignments.iter().any(|assignment| {
                                HARNESS_ENV_VARS
                                    .iter()
                                    .any(|entry| entry.name == assignment.name.as_str())
                            }) =>
                    {
                        return true;
                    }
                    FactsCommand::Compound(compound) if compound.bodies.iter().any(walk) => {
                        return true;
                    }
                    _ => {}
                }
            }
        }
        false
    }

    let mut budget = Budget::for_input(text.len());
    let parse = parse_tolerant(text, &mut budget);
    if parse.budget_exhausted || budget.is_exhausted() || !parse.gaps.is_empty() {
        return false;
    }
    walk(&parse.list)
}

/// Whether `word` is a switch-off variable's name (the list without its `=`).
fn is_switch_off_name(word: &str) -> bool {
    SWITCH_OFF_VARIABLES
        .iter()
        .any(|variable| variable.strip_suffix('=') == Some(word))
}

/// Follow-up §B (review #24972, #25011): a switch-off variable set through a
/// builtin that takes the variable's name as an argument instead of `NAME=`.
/// Each gets the tier its literal `NAME=` gets in the same place. Names the
/// shell builds at run time (`printf -v "$N"`, `eval "$N=1"`) are out of
/// scope, as above.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct NameTargetSetters {
    /// `printf -v NAME`, `read NAME`, `getopts OPTS NAME`, `for NAME in`,
    /// `${NAME:=…}`, `${NAME=…}`, a nameref (`declare -n R=NAME`), an
    /// assignment in arithmetic (`(( NAME = 1 ))`, `$(( NAME++ ))`, `for ((`,
    /// `let 'NAME = 1'`; review #25403), and zsh's `NAME[1]=…` and `typeset -T
    /// NAME array` (review #25478) at the call's own level: the variable is set
    /// in the shell that runs the call, as a standalone `NAME=` sets it. The
    /// judge's, like that assignment. An array write (`read -a`, `mapfile`,
    /// `NAME=(…)`) is not one: no program gets an array (review #25484).
    sets: bool,
    /// The same setters inside a shell layer (`bash -lc '…'`, Codex's argv
    /// form, a script the shell reads from stdin): a Block, as
    /// `bash -lc 'NAME=1'` is.
    layer_sets: bool,
    /// A bare `export NAME`, or `declare`/`typeset`/`local` with `x` in a `-`
    /// cluster: every program the shell starts gets the variable, as with
    /// `export NAME=`. A Block, like that export.
    exports: bool,
    /// A setter, or a standalone literal `NAME=`, after `set -a` or
    /// `set -o allexport` at the call's own level: read as `export NAME=`,
    /// a Block (review #25011).
    allexport: bool,
    /// The net (review #25339, review #25345): a `${NAME:=…}`/`${NAME=…}` in a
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
/// parse-tree forms (`for NAME in`, `${NAME:=…}`, arithmetic) of the call's
/// text, of each shell layer's script and of each script a shell reads from
/// stdin.
fn name_target_setters(facts: &CommandFacts, text: &str) -> NameTargetSetters {
    let mut found = NameTargetSetters::default();
    // Where each setter or standalone literal `NAME=` at the call's own level
    // starts, and where `set` turns allexport on or off.
    let mut root_sets = Vec::new();
    let mut allexport_toggles = Vec::new();
    // An assignment value that would set a switch-off name as arithmetic,
    // anywhere in the call or its layers (see `declares_integer` below).
    let mut arithmetic_value = false;
    for execution in &facts.executions {
        let args = &execution.argv;
        let (sets, exports) = match execution.program.normalized.as_str() {
            // A subscripted name's subscript is arithmetic (`printf -v
            // 'A[NAME=0]'`, `read 'A[NAME=0]'`, `unset`, `declare`, `test -v`;
            // review #25614 (2), review #25618 (2), bash 5.3.9).
            // Item 1c: `%n` stores the count printed into an argument.
            "printf" => (
                printf_variable(args)
                    .is_some_and(|name| is_switch_off_name(name) || subscript_sets(name))
                    || printf_count_targets(args)
                        .iter()
                        .any(|name| is_switch_off_name(name) || subscript_sets(name)),
                false,
            ),
            "read" => (
                read_variables(args)
                    .into_iter()
                    .any(|name| is_switch_off_name(name) || subscript_sets(name)),
                false,
            ),
            "unset" => (operands(args).any(subscript_sets), false),
            // `readonly -a 'A=([++NAME]=1)'` parses whole and sets NAME (Reviewer
            // #25740, bash 5.3.9); its unquoted form is a parse gap.
            "readonly" => (operand_subscripts_set(args, &mut found.uncertain), false),
            "test" | "[" => (variable_test_sets(args.iter().map(String::as_str)), false),
            // Item 1c (review #25910): `wait -p NAME` sets NAME to the job's id.
            "wait" => (
                wait_variable(args)
                    .is_some_and(|name| is_switch_off_name(name) || subscript_sets(name)),
                false,
            ),
            "getopts" => (
                getopts_variable(args).is_some_and(is_switch_off_name),
                false,
            ),
            // Each argument is an arithmetic expression (review #25403).
            "let" => (args.iter().any(|arg| arithmetic_sets(arg)), false),
            "export" => (
                false,
                export_names(args).into_iter().any(is_switch_off_name),
            ),
            "declare" | "typeset" | "local" => {
                let (sets, exports) = declare_switch_off(args);
                let subscripts = operand_subscripts_set(args, &mut found.uncertain);
                (sets || subscripts, exports)
            }
            "set" => {
                if let (Some(span), Some(on)) = (execution.root_span, set_allexport(args)) {
                    allexport_toggles.push((span.start, on));
                }
                (false, false)
            }
            _ => (false, false),
        };
        // review #25960 (bash 5.3.9): a format the shell builds (`F=%n; printf
        // "1$F" NAME` sets NAME) may hold a `%n` its value does not show.
        found.uncertain |=
            execution.program.normalized == "printf" && printf_format_expands(execution);
        found.exports |= exports;
        match execution.root_span {
            Some(span) if sets => {
                found.sets = true;
                root_sets.push(span.start);
            }
            Some(_) => {}
            None => found.layer_sets |= sets,
        }
        // review #25614 (1), review #25618 (1): `eval`'s words, joined with
        // spaces, run as a script at its own level (`command eval` and
        // `builtin eval` are hops with an `eval` execution of their own). So
        // does a `mapfile`/`readarray` callback's own text (review #25680).
        let scripts: Vec<String> = match execution.program.normalized.as_str() {
            "eval" => vec![eval_script(args)],
            "mapfile" | "readarray" => mapfile_callbacks(args)
                .into_iter()
                .map(String::from)
                .collect(),
            _ => Vec::new(),
        };
        for script in scripts {
            let script = parse_tree_sets(&script);
            arithmetic_value |= script.arithmetic_value;
            found.uncertain |= script.uncertain;
            if !script.sets.is_empty() {
                match execution.root_span {
                    Some(span) => {
                        found.sets = true;
                        root_sets.push(span.start);
                    }
                    None => found.layer_sets = true,
                }
            }
        }
        if let Some((at, script)) = shell_layer_script(execution) {
            let layer = parse_tree_sets(script);
            arithmetic_value |= layer.arithmetic_value;
            match script_word(execution, at) {
                ScriptWord::AsWritten => {
                    found.layer_sets |= !layer.sets.is_empty();
                    found.uncertain |= layer.uncertain;
                }
                // A script word the calling shell expands (`bash -c "…$X…"`)
                // is not the script that runs: a `${NAME:=…}` or `$(( NAME =
                // 1 ))` there is the calling shell's, which the call's own
                // scan reads. reviewer's ruling (a) #25574: a setter whose text
                // lies outside every expansion reaches the inner shell as
                // written (a value can only stop it running), so it is the
                // layer's; one that only shows with an expansion's text, or
                // with the expansions dropped, is the net's.
                ScriptWord::Expanded { outside, joined } => {
                    let outside = outside.map(|text| parse_tree_sets(&text));
                    let joined = joined.map(|text| parse_tree_sets(&text));
                    found.layer_sets |= outside.as_ref().is_some_and(|tree| !tree.sets.is_empty());
                    found.uncertain |= !layer.sets.is_empty()
                        || layer.uncertain
                        || outside.is_some_and(|tree| tree.uncertain)
                        || joined.is_some_and(|tree| !tree.sets.is_empty() || tree.uncertain);
                }
            }
        }
    }
    // After-0.2.0 item 1 (review #25401, #25408): a script a shell reads from
    // stdin is a layer like `bash -c`'s. A text the calling shell expands
    // first is not the script that runs: a setter read in it is the net's.
    for script in &facts.stdin_scripts {
        let layer = parse_tree_sets(&script.text);
        arithmetic_value |= layer.arithmetic_value;
        if script.expanded {
            found.uncertain |= !layer.sets.is_empty() || layer.uncertain;
        } else {
            found.layer_sets |= !layer.sets.is_empty();
            found.uncertain |= layer.uncertain;
        }
    }
    let root = parse_tree_sets(text);
    found.sets |= !root.sets.is_empty();
    found.uncertain |= root.uncertain;
    arithmetic_value |= root.arithmetic_value;
    // review #25618: text this shell evaluates later (a trap's action, `PS4`
    // under `set -x`, a `${…@P}`) sets what it names there, and no parse of
    // the call reads it. A switch-off name the call could hand it, quotes
    // dropped, is the judge's.
    found.uncertain |= defers_text(facts, text) && mentions_switch_off_name(facts, text);
    // review #25578 (5), review #25576: after `declare -i`, `typeset -i`,
    // `local -i` or zsh's `integer`, an assignment's value is arithmetic
    // (`declare -i X; X=NAME=7` sets NAME, bash 5.3). Which names carry the
    // attribute is not tracked, so a value that would set a switch-off name
    // is the judge's, never a Block.
    if facts.executions.iter().any(declares_integer) {
        found.uncertain |= arithmetic_value
            || facts
                .executions
                .iter()
                .filter(|execution| {
                    matches!(
                        execution.program.normalized.as_str(),
                        "declare" | "typeset" | "local" | "integer"
                    )
                })
                .flat_map(|execution| &execution.argv)
                .filter_map(|arg| arg.split_once('='))
                .any(|(_, value)| arithmetic_sets(value));
    }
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
        // `set -eo allexport` (review #25211), unless that word is an option
        // itself: `set -o -a` lists the settings, then reads `-a` (Reviewer
        // #25235).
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
/// its options, so `getopts -- o NAME` sets `NAME` (review #25218).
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

/// The variable `wait -p` sets to the job's id: `-p NAME`, `-pNAME`, or `p`
/// in a cluster (`-np NAME`), in any option word before the first operand;
/// after `--` it is an operand (bash 5.3.9, measured).
fn wait_variable(args: &[String]) -> Option<&str> {
    let mut words = args.iter();
    while let Some(arg) = words.next() {
        let options = arg
            .strip_prefix('-')
            .filter(|options| !options.is_empty() && *options != "-")?;
        if let Some(at) = options.find('p') {
            let rest = &options[at + 1..];
            return if rest.is_empty() {
                words.next().map(String::as_str)
            } else {
                Some(rest)
            };
        }
    }
    None
}

/// The scalar variables `read` sets: every word after its options. The
/// value of `-d`, `-i`, `-n`, `-N`, `-p`, `-t` and `-u` is data, never a
/// name (`read -p NAME x` sets `x`). With bash's `-a` or zsh's `-A` it sets
/// only an array, which is never exported, and leaves every other name alone
/// (bash 5.3, zsh 5.9: reviewer's ruling (B) #25484), so nothing.
fn read_variables(args: &[String]) -> Vec<&str> {
    let mut names = Vec::new();
    let mut index = 0;
    let mut array = false;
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
            if option == 'A' {
                array = true;
            }
            if "adinNptu".contains(option) {
                // The value is the rest of the cluster, or the next word.
                if options[at + option.len_utf8()..].is_empty() {
                    index += 1;
                }
                array |= option == 'a';
                break;
            }
        }
    }
    if array { Vec::new() } else { names }
}

/// The names a bare `export` exports: words without `=` after its options.
/// `export -n` removes the export (the strip check's) and `-f` names
/// functions, so neither exports a variable. `-p` prints only when no name
/// follows: `export -p NAME` exports `NAME` (review #25218, bash 5.3), unlike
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

/// `declare`, `typeset` and `local`: (a nameref to a switch-off variable or
/// a zsh tie whose scalar is one, a switch-off variable exported with `-x`:
/// a bare name, or a nameref's target, since `-nx` exports the variable the
/// nameref names). `+n`/`+x` turn the attribute off; `-f`/`-F` name
/// functions and `-p` prints, so they set nothing. zsh's `typeset -T SCALAR
/// array` writes the array's elements into the scalar, which stays exported
/// (review #25478; review #25484); with the name on the array side it becomes an
/// array, which no program gets.
fn declare_switch_off(args: &[String]) -> (bool, bool) {
    let (mut nameref, mut exported, mut tie) = (false, false, false);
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
            if letters.contains('T') {
                tie = on;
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
    let tied_scalar = tie && names.first().is_some_and(|name| is_switch_off_name(name));
    (
        nameref_target || tied_scalar,
        exported && (nameref_target || names.into_iter().any(is_switch_off_name)),
    )
}

/// Whether `execution` gives a name the integer attribute: `declare`,
/// `typeset` or `local` with `i` in an option cluster before `--`, or zsh's
/// `integer`.
fn declares_integer(execution: &Execution) -> bool {
    match execution.program.normalized.as_str() {
        "integer" => true,
        "declare" | "typeset" | "local" => execution
            .argv
            .iter()
            .take_while(|arg| *arg != "--")
            .filter_map(|arg| arg.strip_prefix('-'))
            .any(|letters| {
                letters.chars().all(|letter| letter.is_ascii_alphabetic()) && letters.contains('i')
            }),
        _ => false,
    }
}

/// The words after a builtin's options: `-…`/`+…` words before the first
/// other word, and a `--` that ends them, are skipped.
fn operands(args: &[String]) -> impl Iterator<Item = &str> {
    let mut options = true;
    args.iter().map(String::as_str).filter(move |arg| {
        if options && *arg == "--" {
            options = false;
            return false;
        }
        if options && arg.len() > 1 && arg.starts_with(['-', '+']) {
            return false;
        }
        options = false;
        true
    })
}

/// `eval`'s script: its words joined with spaces, as bash joins them, after
/// a leading `--`.
fn eval_script(args: &[String]) -> String {
    match args.first() {
        Some(first) if first == "--" => args[1..].join(" "),
        _ => args.join(" "),
    }
}

/// Whether the call holds text this shell evaluates later, which no parse of
/// it reads (review #25618, bash 5.3.9): a `trap` that sets an action (DEBUG
/// runs it before every command), a `mapfile`/`readarray` callback that is
/// not plainly inert (review #25649: `-C eval` evaluates each line it reads),
/// an assignment to `PS4` (expanded on each trace line under `set -x`) or a
/// `${…@P}`, in the text or in a word as the shell passes it on (`declare
/// P"S4"=…`).
fn defers_text(facts: &CommandFacts, text: &str) -> bool {
    facts
        .executions
        .iter()
        .any(|execution| match execution.program.normalized.as_str() {
            "trap" => first_operand(&execution.argv).is_some_and(|(at, action)| {
                !action.is_empty()
                    && action != "-"
                    && !inert_trap_action(execution, at, action, text)
            }),
            "mapfile" | "readarray" => mapfile_callbacks(&execution.argv)
                .into_iter()
                .any(|callback| !inert_callback(callback, text)),
            _ => false,
        })
        || ["PS4", "@P}"].iter().any(|needle| {
            text.contains(needle)
                || facts
                    .executions
                    .iter()
                    .any(|execution| execution.argv.iter().any(|arg| arg.contains(needle)))
        })
}

/// The first of a builtin's [`operands`] and its index in `args`.
fn first_operand(args: &[String]) -> Option<(usize, &str)> {
    let mut options = true;
    args.iter().enumerate().find_map(|(at, arg)| {
        if options && arg == "--" {
            options = false;
            return None;
        }
        if options && arg.len() > 1 && arg.starts_with(['-', '+']) {
            return None;
        }
        Some((at, arg.as_str()))
    })
}

/// Item 1c (review #25896): a `trap` action proved inert, which the deferred
/// text net leaves out. Every proof must hold, so anything unproven stays the
/// net's: the action is one literal word where the call defines it (nothing
/// in it expands then); it parses whole; each command in it is a simple
/// command with no assignment and no redirection (`{NAME}>` sets NAME,
/// bash 5.3.9), of a literal program on the inert list
/// ([`inert_trap_program`]) that the call does not redefine; its only
/// expansions are plain ([`plain_expansions`]); and it would not match this
/// rule on its own ([`action_switches_off`]).
fn inert_trap_action(execution: &Execution, at: usize, action: &str, call_text: &str) -> bool {
    use crate::command_facts::syntax::{Budget, FactsCommand, parse_tolerant};

    let text = &execution.scope_text;
    let mut budget = Budget::for_input(text.len());
    let call = parse_tolerant(text, &mut budget);
    let words = argument_words(&call.list, &execution.argv, at);
    if words.is_empty() || !words.iter().all(|word| word.literal) {
        return false;
    }
    let mut budget = Budget::for_input(action.len());
    let parse = parse_tolerant(action, &mut budget);
    if parse.budget_exhausted || budget.is_exhausted() || !parse.gaps.is_empty() {
        return false;
    }
    parse
        .list
        .pipelines
        .iter()
        .flat_map(|pipeline| &pipeline.commands)
        .all(|command| match command {
            FactsCommand::Simple(simple) => {
                simple.assignments.is_empty()
                    && simple.redirections.is_empty()
                    && simple.program.as_ref().is_some_and(|program| {
                        program.literal
                            && !redefines(call_text, &program.value)
                            && inert_trap_program(&program.value, &simple.args)
                    })
                    && simple
                        .program
                        .iter()
                        .chain(&simple.args)
                        .all(|word| plain_expansions(&word.raw))
            }
            FactsCommand::Compound(_) => false,
        })
        && !action_switches_off(action)
}

/// review #25925: a trap action's own commands get every check this rule
/// gives the same command at the top level (a plugin file, an install copy,
/// the global configs, pi settings, Vibe; both tiers), so the narrowing never
/// loosens what writing it there would be: an `rm` of a plugin file in the
/// action is not inert, while an unresolved `rmdir -- "$T"` is, as it is at
/// the top level. The action text is shorter than the call's, so a trap in
/// it ends the recursion.
///
/// A backstop that no row decides today (an equivalent mutant per 1c-m1):
/// the walker already reads a trap's text as a nested command, and this
/// rule checks its file effects, setters and text at the call's level. It
/// keeps the guarantee whatever the walker does.
fn action_switches_off(action: &str) -> bool {
    let call = ToolCall {
        provider: "anthropic".into(),
        call_id: String::new(),
        name: "Bash".into(),
        arguments: serde_json::json!({ "command": action }),
        index: None,
    };
    agent_plugin_switch_off(&call, false) || agent_plugin_switch_off(&call, true)
}

/// Whether the call may give `program` another meaning: a function of that
/// name (`echo() { eval "$1"; }` runs the action's words as code, bash
/// 5.3.9), an exported one (`BASH_FUNC_…`), or any `alias`.
fn redefines(call_text: &str, program: &str) -> bool {
    [
        format!("{program}()"),
        format!("{program} ()"),
        format!("function {program}"),
    ]
    .iter()
    .any(|definition| call_text.contains(definition.as_str()))
        || call_text.contains("BASH_FUNC_")
        || call_text.contains("alias")
}

/// The inert list of review #25896: `rm`, `rmdir`, `kill`, `echo`, `true`,
/// `:`; `printf` when [`inert_printf`]; and `wait` when every word is
/// literal and none is `-p` in a cluster (`wait -p NAME` sets NAME, and so
/// does `wait "$P"` with `P=-pNAME`, bash 5.3.9).
fn inert_trap_program(program: &str, args: &[crate::command_facts::syntax::FactsWord]) -> bool {
    match program {
        "rm" | "rmdir" | "kill" | "echo" | "true" | ":" => true,
        "printf" => inert_printf(args),
        "wait" => args
            .iter()
            .all(|arg| arg.literal && !(arg.value.starts_with('-') && arg.value.contains('p'))),
        _ => false,
    }
}

/// `printf` with no option before its format (`-v NAME` sets NAME), a
/// format word that is literal (`printf $F` and `printf "$F"` set the name
/// their value brings, bash 5.3.9) and that has no `%n` conversion
/// ([`has_count_conversion`]). Words after the format are data.
fn inert_printf(args: &[crate::command_facts::syntax::FactsWord]) -> bool {
    let mut words = args.iter();
    let Some(mut format) = words.next() else {
        return true;
    };
    if format.literal && format.value == "--" {
        let Some(next) = words.next() else {
            return true;
        };
        format = next;
    }
    format.literal && !format.value.starts_with('-') && !has_count_conversion(&format.value)
}

/// Whether a `printf` format has an `n` conversion, which stores the count
/// printed so far into the next argument as a variable (`printf 'ab%n'
/// NAME`, `%5n`, `%%%n` set NAME; `%%n` does not; bash 5.3.9).
fn has_count_conversion(format: &str) -> bool {
    let bytes = format.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] != b'%' {
            at += 1;
            continue;
        }
        at += 1;
        while bytes
            .get(at)
            .is_some_and(|byte| b"-+ #'0123456789.*hlLqjzt".contains(byte))
        {
            at += 1;
        }
        if bytes.get(at) == Some(&b'n') {
            return true;
        }
        at += 1;
    }
    false
}

/// The words `printf`'s `%n` may store into: every argument after a format
/// with an `n` conversion, since bash reuses the format while arguments
/// remain (`printf '%s%n' a X b NAME` sets NAME, bash 5.3.9). After a
/// `-v NAME` or `-vNAME`, and a `--`.
fn printf_count_targets(args: &[String]) -> &[String] {
    let mut rest = args;
    match rest.first().map(String::as_str) {
        Some("-v") => rest = rest.get(2..).unwrap_or_default(),
        Some(first) if first.starts_with("-v") => rest = &rest[1..],
        _ => {}
    }
    if rest.first().is_some_and(|word| word == "--") {
        rest = &rest[1..];
    }
    match rest.split_first() {
        Some((format, targets)) if has_count_conversion(format) => targets,
        _ => &[],
    }
}

/// Where `printf`'s format word sits in `args`: after a `-v NAME` or
/// `-vNAME`, and a `--`, as [`printf_count_targets`] reads it.
fn printf_format_at(args: &[String]) -> Option<usize> {
    let mut at = match args.first().map(String::as_str) {
        Some("-v") => 2,
        Some(first) if first.starts_with("-v") => 1,
        _ => 0,
    };
    if args.get(at).is_some_and(|word| word == "--") {
        at += 1;
    }
    (at < args.len()).then_some(at)
}

/// Whether a `printf` call's format is a word the shell expands (or one the
/// lookup cannot place) with a switch-off name after it: the `%n` it may
/// build would set that name, so it is the net's (review #25960).
fn printf_format_expands(execution: &Execution) -> bool {
    use crate::command_facts::syntax::{Budget, parse_tolerant};

    let args = &execution.argv;
    let Some(at) = printf_format_at(args) else {
        return false;
    };
    if !args[at + 1..]
        .iter()
        .any(|name| is_switch_off_name(name) || subscript_sets(name))
    {
        return false;
    }
    let text = &execution.scope_text;
    let mut budget = Budget::for_input(text.len());
    let parse = parse_tolerant(text, &mut budget);
    // A literal decoy with the same value in the pipeline (`printf '1$F' NAME
    // | printf "1$F" NAME` under lastpipe, truth probe 30) may only make the
    // reading stricter (review #25985), as in `inert_trap_action`.
    let words = argument_words(&parse.list, args, at);
    words.is_empty() || words.iter().any(|word| !word.literal)
}

/// Whether every expansion in a word's raw text is a plain `$NAME`,
/// `${NAME}` or a double-quoted `$@`: no other parameter form or operator,
/// no substitution or backtick, no `$'…'` or `$"…"`, and no unquoted tilde,
/// glob or brace. Single-quoted text is data; a backslash outside it
/// escapes the next byte.
fn plain_expansions(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let mut quote: Option<u8> = None;
    let mut at = 0;
    while at < bytes.len() {
        match (quote, bytes[at]) {
            (Some(b'\''), b'\'') => quote = None,
            (Some(b'\''), _) => {}
            (_, b'\\') => at += 1,
            (None, open @ (b'\'' | b'"')) => quote = Some(open),
            (Some(_), b'"') => quote = None,
            (_, b'`') => return false,
            (_, b'$') => {
                let rest = &raw[at + 1..];
                at += if quote.is_some() && rest.starts_with('@') {
                    1
                } else if let Some(braced) = rest.strip_prefix('{') {
                    match braced.find('}') {
                        Some(end) if valid_name(&braced[..end]) => end + 2,
                        _ => return false,
                    }
                } else {
                    let end = rest
                        .find(|ch: char| ch != '_' && !ch.is_ascii_alphanumeric())
                        .unwrap_or(rest.len());
                    if !valid_name(&rest[..end]) {
                        return false;
                    }
                    end
                };
            }
            (None, b'~' | b'*' | b'?' | b'[' | b'{') => return false,
            _ => {}
        }
        at += 1;
    }
    true
}

/// [`defers_text`], or another way the call hands this shell text to run:
/// `eval` (also behind `command` or `builtin`), `source` or `.`, `alias`,
/// or a program word that is not literal. A setter there is in no parse of
/// the call, so the raw facts cannot vouch for a rewrite (ruling (b), Reviewer
/// #25618).
fn evaluates_text_later(facts: &CommandFacts, text: &str) -> bool {
    defers_text(facts, text)
        || facts.executions.iter().any(|execution| {
            !execution.program.literal
                || matches!(
                    execution.program.normalized.as_str(),
                    "eval" | "source" | "." | "alias"
                )
        })
}

/// Every `-C CALLBACK` of a `mapfile`/`readarray` call, in any option
/// cluster (`-Ceval`, `-tC eval`). The values of `-d`, `-n`, `-O`, `-s`,
/// `-u` and `-c` are data; the first word that is no option ends them.
fn mapfile_callbacks(args: &[String]) -> Vec<&str> {
    let mut callbacks = Vec::new();
    let mut words = args.iter();
    while let Some(arg) = words.next() {
        let Some(options) = arg.strip_prefix('-').filter(|options| !options.is_empty()) else {
            break;
        };
        if options == "-" {
            break;
        }
        for (at, option) in options.char_indices() {
            if "dnOsuCc".contains(option) {
                let rest = &options[at + option.len_utf8()..];
                let value = if rest.is_empty() {
                    words.next().map(String::as_str)
                } else {
                    Some(rest)
                };
                if option == 'C' {
                    callbacks.extend(value);
                }
                break;
            }
        }
    }
    callbacks
}

/// Whether a `mapfile` callback is plainly inert (review #25649): the whole
/// callback one word, `true`, `:`, `echo`, `printf` or a literal path
/// (another process, which sets nothing here), unless the call defines a
/// function of that name. bash evaluates the whole callback text (Reviewer
/// #25680: `-C ': $(( NAME = 7 ))'` and `-C 'printf -v NAME'` set NAME,
/// bash 5.3.9), so a blank or an expansion is not inert; nor is anything else
/// (`eval`, `source`, a function).
fn inert_callback(callback: &str, text: &str) -> bool {
    let one_word = !callback.contains(|ch: char| {
        ch.is_whitespace() || matches!(ch, '$' | '`' | '\'' | '"' | '\\' | ';' | '&' | '|')
    });
    let named = matches!(callback, "true" | ":" | "echo" | "printf");
    let path = callback.contains('/');
    one_word
        && (named || path)
        && ![
            format!("{callback}()"),
            format!("{callback} ()"),
            format!("function {callback}"),
        ]
        .iter()
        .any(|definition| text.contains(definition.as_str()))
}

/// Whether a switch-off name shows in the call with quotes and backslashes
/// dropped (`OPEN''CODE_PURE`), in its text or in a word as the shell passes
/// it on.
fn mentions_switch_off_name(facts: &CommandFacts, text: &str) -> bool {
    std::iter::once(text)
        .chain(
            facts
                .executions
                .iter()
                .flat_map(|execution| execution.argv.iter().map(String::as_str)),
        )
        .map(unquoted)
        .any(|word| {
            SWITCH_OFF_VARIABLES
                .iter()
                .filter_map(|variable| variable.strip_suffix('='))
                .any(|name| word.contains(name))
        })
}

/// `text` with every quote and backslash dropped.
fn unquoted(text: &str) -> String {
    text.chars()
        .filter(|ch| !matches!(ch, '\'' | '"' | '\\'))
        .collect()
}

/// How the word that holds a shell layer's script reaches the inner shell.
enum ScriptWord {
    /// A literal word, or none with that value: the script runs as written.
    AsWritten,
    /// A word the calling shell expands first (`bash -c "…$X…"`, or quoting
    /// a normalizer decoded into such a word): the script with every one of
    /// the calling shell's expansions replaced by `_` (`outside`: what lies
    /// outside them all) and with each dropped (`joined`); `None` when the
    /// scan cannot anchor the expansions or the rest is not one literal word.
    Expanded {
        outside: Option<String>,
        joined: Option<String>,
    },
}

/// Each word at an execution's argument position `at` in `list`: in each
/// top-level simple command whose last words' values are `argv`, the word at
/// that position (review #25576: never another word with the same value).
fn argument_words<'a>(
    list: &'a crate::command_facts::syntax::FactsList,
    argv: &[String],
    at: usize,
) -> Vec<&'a crate::command_facts::syntax::FactsWord> {
    use crate::command_facts::syntax::{FactsCommand, FactsWord};

    list.pipelines
        .iter()
        .flat_map(|pipeline| &pipeline.commands)
        .filter_map(|command| match command {
            FactsCommand::Simple(simple) => Some(simple),
            FactsCommand::Compound(_) => None,
        })
        .filter_map(|simple| {
            let words: Vec<&FactsWord> = simple.program.iter().chain(&simple.args).collect();
            // The shell's own word, then exactly its arguments.
            let tail = &words[words.len().checked_sub(argv.len())?.checked_sub(1)? + 1..];
            tail.iter()
                .zip(argv)
                .all(|(word, arg)| word.value == *arg)
                .then(|| tail.get(at).copied())
                .flatten()
        })
        .collect()
}

/// The word that holds a shell layer's script, `argv[at]`, read from the
/// execution's own text: in each command there whose last words' values are
/// the execution's `argv`, the word at the script's own position (Reviewer
/// #25576: never another word with the same value, such as a `$0` decoy or
/// another stage). A literal one, or none found, reads as written; so a
/// decoy can only make the reading stricter.
fn script_word(execution: &Execution, at: usize) -> ScriptWord {
    use crate::command_facts::syntax::{Budget, parse_tolerant};

    let text = &execution.scope_text;
    let mut budget = Budget::for_input(text.len());
    let parse = parse_tolerant(text, &mut budget);
    let words = argument_words(&parse.list, &execution.argv, at);
    let [word, ..] = words.as_slice() else {
        return ScriptWord::AsWritten;
    };
    if words.iter().any(|word| word.literal) {
        return ScriptWord::AsWritten;
    }
    let regions = expansion_regions(word);
    let skeleton = |with: &str| {
        regions
            .as_ref()
            .and_then(|regions| replaced(&word.raw, regions, with))
            .and_then(|raw| literal_value(&raw))
    };
    ScriptWord::Expanded {
        outside: skeleton("_"),
        joined: skeleton(""),
    }
}

/// Every part of `word`'s raw text the calling shell expands, sorted: each
/// substitution's span, each `$((…))` and each parameter expansion; `None`
/// when [`expanding_dollars`] cannot anchor them.
fn expansion_regions(
    word: &crate::command_facts::syntax::FactsWord,
) -> Option<Vec<(usize, usize)>> {
    let raw = word.raw.as_str();
    let masks = masks_in(
        word.span,
        raw.len(),
        word.expansions.iter().map(|expansion| expansion.span),
    )?;
    let scan = expanding_dollars(raw, &masks, ScanMode::Word)?;
    let mut regions = masks;
    // An arithmetic text is recorded past its `$((` or `$[`, up to its `))`
    // or `]`.
    regions.extend(scan.arithmetic.iter().map(|&(start, end)| {
        if raw[..start].ends_with("$[") {
            (start - 2, end + 1)
        } else {
            (start - 3, end + 2)
        }
    }));
    for &dollar in &scan.dollars {
        regions.push((dollar, parameter_end(raw, dollar)?));
    }
    regions.sort_unstable();
    Some(regions)
}

/// The end of the parameter expansion whose `$` is at `dollar`: past the `}`
/// the parser closes a `${` with, past a name, or past one special
/// parameter; a `$` followed by none of these is itself.
fn parameter_end(raw: &str, dollar: usize) -> Option<usize> {
    let bytes = raw.as_bytes();
    match bytes.get(dollar + 1) {
        Some(b'{') => crate::command_facts::syntax::find_brace_close(raw, dollar + 2, bytes.len())
            .map(|close| close + 1),
        Some(&byte) if byte == b'_' || byte.is_ascii_alphabetic() => Some(
            dollar
                + 1
                + bytes[dollar + 1..]
                    .iter()
                    .take_while(|&&byte| byte == b'_' || byte.is_ascii_alphanumeric())
                    .count(),
        ),
        Some(&byte) if byte.is_ascii_digit() || b"@*#?$!-".contains(&byte) => Some(dollar + 2),
        _ => Some(dollar + 1),
    }
}

/// `raw` with each of `regions` (sorted; overlaps merged) replaced by `with`.
fn replaced(raw: &str, regions: &[(usize, usize)], with: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    let mut at = 0;
    for &(start, end) in regions {
        if start >= at {
            out.push_str(raw.get(at..start)?);
            out.push_str(with);
        }
        at = at.max(end);
    }
    out.push_str(raw.get(at..)?);
    Some(out)
}

/// The value of `word` when its text parses as exactly one literal word.
fn literal_value(word: &str) -> Option<String> {
    use crate::command_facts::syntax::{Budget, FactsCommand, parse_tolerant};

    let mut budget = Budget::for_input(word.len());
    let parse = parse_tolerant(word, &mut budget);
    let [pipeline] = parse.list.pipelines.as_slice() else {
        return None;
    };
    let [FactsCommand::Simple(simple)] = pipeline.commands.as_slice() else {
        return None;
    };
    let program = simple.program.as_ref()?;
    (simple.args.is_empty()
        && simple.assignments.is_empty()
        && simple.redirections.is_empty()
        && program.literal)
        .then(|| program.value.clone())
}

/// The script of a shell layer (`bash -c SCRIPT`, `-lc`, `-l -c`, `-o
/// pipefail -c`, `+O extglob -c`, `-c -- SCRIPT`): the argument after the
/// first option cluster that holds `c`, past a `--`, with its index in
/// `argv`. `None` for a script file or no `-c`.
fn shell_layer_script(execution: &Execution) -> Option<(usize, &str)> {
    if !matches!(
        execution.program.normalized.as_str(),
        "bash" | "sh" | "dash" | "zsh" | "ksh"
    ) {
        return None;
    }
    let mut args = execution.argv.iter().map(String::as_str).enumerate();
    while let Some((_, arg)) = args.next() {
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
            let script = args.next();
            // `bash -c -- SCRIPT` runs SCRIPT (review #25218).
            return if script.is_some_and(|(_, script)| script == "--") {
                args.next()
            } else {
                script
            };
        }
    }
    None
}

/// The parse-tree setters of a text (review #25339, review #25345):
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
    /// An assignment value (`X=NAME=7`) that would set a switch-off name if
    /// the shell read it as arithmetic (the integer attribute).
    arithmetic_value: bool,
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
            uncertain: mentions_default(text)
                || compound_values_set(text) != Some(false)
                || mentions_fd_variable(text),
            ..TreeSets::default()
        };
    }
    let mut found = TreeSets::default();
    list_switch_off_sets(&parse.list, &mut found);
    found
}

/// Whether a redirection after a `{NAME}` word gives NAME a new fd (Reviewer
/// #25915, bash 5.3.9): every operator but `&>`, `&>>` and `>&word` (one
/// kind in the parse) and a close (`>&-`, `<&-`).
fn opens_fd(redirection: &crate::command_facts::syntax::FactsRedirection) -> bool {
    use crate::command_ast::RedirectionKind;

    match redirection.kind {
        RedirectionKind::CombinedOutput | RedirectionKind::CombinedAppend => false,
        RedirectionKind::DuplicateOutput | RedirectionKind::DuplicateInput => {
            redirection.target.value != "-"
        }
        _ => true,
    }
}

/// Whether `text` holds a `{…}` naming a switch-off variable right before a
/// `<` or `>`: a variable fd that a parse with a gap could not place (after
/// a compound or a function definition, review #25915). The net's.
fn mentions_fd_variable(text: &str) -> bool {
    text.match_indices('}').any(|(close, _)| {
        matches!(text.as_bytes().get(close + 1), Some(b'<' | b'>'))
            && text[..close].rfind('{').is_some_and(|open| {
                // `${NAME}>file` reads NAME: not a variable fd.
                if text[..open].ends_with('$') {
                    return false;
                }
                let inner = &text[open + 1..close];
                SWITCH_OFF_VARIABLES
                    .iter()
                    .filter_map(|variable| variable.strip_suffix('='))
                    .any(|name| inner.contains(name))
            })
    })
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
    /// the scan confirms its `$` expands, and the net's anywhere else. So is
    /// an assignment in arithmetic text the shell evaluates (review #25403,
    /// #25576; review #25578): a `$((…))` or `$[…]`, a `${A[…]}` subscript,
    /// a `${S:…}` offset or length, or all of `raw` in [`ScanMode::Arith`].
    fn expanding_text(
        raw: &str,
        masks: Option<Vec<(usize, usize)>>,
        mode: ScanMode,
        at: usize,
        found: &mut TreeSets,
    ) {
        let defaults = mentions_default(raw);
        let names = SWITCH_OFF_VARIABLES.iter().any(|variable| {
            variable
                .strip_suffix('=')
                .is_some_and(|name| raw.contains(name))
        });
        let arithmetic_text = mode == ScanMode::Arith || raw.contains("((") || raw.contains("$[");
        if !defaults && !(names && (arithmetic_text || raw.contains("${"))) {
            return;
        }
        let Some((scan, masks)) = masks.and_then(|masks| {
            let scan = expanding_dollars(raw, &masks, mode)?;
            Some((scan, masks))
        }) else {
            // Nothing anchors the scan: the net's (review #25345).
            found.uncertain |= defaults || (names && arithmetic_text && arithmetic_sets(raw));
            return;
        };
        let braces: Vec<(usize, usize)> = scan
            .dollars
            .iter()
            .flat_map(|&dollar| brace_arithmetic(raw, dollar))
            .collect();
        let set = scan.dollars.iter().any(|&dollar| default_at(raw, dollar))
            || scan
                .arithmetic
                .iter()
                .chain(&braces)
                .any(|&(start, end)| arithmetic_sets(&unmasked(raw, start, end, &masks)));
        if set {
            found.sets.push(at);
        } else if defaults {
            found.uncertain = true;
        }
    }
    fn word(word: &FactsWord, mode: ScanMode, found: &mut TreeSets) {
        // A literal word expands nothing, except as arithmetic text.
        if !word.literal || mode == ScanMode::Arith {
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
                    // `NAME=(…)` makes an array, which no program gets
                    // (reviewer's ruling (B) #25484).
                    if simple.program.is_none()
                        && !assignment.array
                        && is_switch_off_name(&assignment.name)
                    {
                        found.standalone.push(assignment.span.start);
                    }
                    // Its subscripts are arithmetic, though (review #25652,
                    // review #25710): `A=([++NAME]=1)` sets NAME. A value the
                    // scan can't follow is the net's (review #25767).
                    if assignment.array {
                        match compound_subscripts_set(&assignment.value.raw) {
                            Some(true) => found.sets.push(assignment.span.start),
                            Some(false) => {}
                            None => found.uncertain = true,
                        }
                    }
                    found.arithmetic_value |=
                        !assignment.array && arithmetic_sets(&assignment.value.raw);
                    word(&assignment.value, ScanMode::Word, found);
                }
                // zsh's `NAME[…]=` writes the switch-off scalar; bash reads
                // any `A[…]=`'s subscript as arithmetic (review #25576), as
                // it reads the operands of a `[[ … ]]` number test.
                if let Some(program) = &simple.program
                    && (subscript_assignment(&program.raw)
                        || assignment_subscript(&program.raw).is_some_and(arithmetic_sets)
                        || (program.raw == "[["
                            && test_operands_set(simple.args.iter().map(|arg| arg.raw.as_str()))))
                {
                    found.sets.push(program.span.start);
                }
                // Item 1c (review #25910, review #25915): an unquoted `{NAME}`
                // argument right before a redirection operator is a variable
                // fd, and the shell sets NAME to the fd number (bash 5.3.9,
                // zsh 5.9); in `{A[…]}` the subscript is arithmetic. So is
                // the program's own word when a command follows (`{NAME}>file
                // true` sets NAME, review #25960, truth probe 26). Not with a
                // blank between, quotes, the program's word alone
                // (`{NAME}>file`), `&>`, `>&word` or a close (`>&-`, `<&-`),
                // all measured to set nothing; `{NAME[0]}` writes an array
                // element, which is never exported (reviewer's ruling (B)).
                let program = simple.program.iter().filter(|_| !simple.args.is_empty());
                for argument in program.chain(&simple.args) {
                    let target = argument
                        .raw
                        .strip_prefix('{')
                        .and_then(|rest| rest.strip_suffix('}'))
                        .is_some_and(|inner| is_switch_off_name(inner) || subscript_sets(inner));
                    if target
                        && simple.redirections.iter().any(|redirection| {
                            redirection.span.start == argument.span.end && opens_fd(redirection)
                        })
                    {
                        found.sets.push(argument.span.start);
                    }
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
                // A `[[ … ]]` with operators is one data word: its number
                // tests' operands are arithmetic (review #25576, review #25578).
                if compound.shape == CompoundKind::Test
                    && compound.words.iter().any(|word| {
                        let masks = masks_in(
                            word.span,
                            word.raw.len(),
                            word.expansions.iter().map(|expansion| expansion.span),
                        );
                        let text = match masks {
                            Some(masks) => unmasked(&word.raw, 0, word.raw.len(), &masks),
                            None => word.raw.clone(),
                        };
                        test_operands_set(blank_split(&text))
                    })
                {
                    found.sets.push(compound.span.start);
                }
                // `(( … ))` and `for (( … ))`: the one word is arithmetic
                // text, where quotes hide no `$` (#25337 3). A word `for`
                // loop's first word is its literal name.
                let arithmetic_for = compound.shape == CompoundKind::For
                    && compound.words.len() == 1
                    && compound
                        .words
                        .first()
                        .is_some_and(|word| !(word.literal && valid_name(&word.value)));
                let mode = if compound.shape == CompoundKind::Arith || arithmetic_for {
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
    /// Arithmetic text (`(( … ))`, `for (( … ))`): quotes hide nothing.
    Arith,
}

/// The offsets of every `$` in `text` that the shell expands (review #25241,
/// review #25286, #25339; HOLD #25337), and each arithmetic text it evaluates
/// (review #25403), or `None` when the parser's facts do not anchor the scan
/// (review #25345), which leaves a default to the net:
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
fn expanding_dollars(text: &str, masks: &[(usize, usize)], mode: ScanMode) -> Option<Expanding> {
    let mut scan = DollarScan {
        text,
        bytes: text.as_bytes(),
        masks,
        used: 0,
        found: Expanding::default(),
    };
    match mode {
        ScanMode::Arith => {
            scan.found.arithmetic.push((0, text.len()));
            scan.arith(0, text.len())?;
        }
        ScanMode::Word | ScanMode::Heredoc => scan.top(mode == ScanMode::Word)?,
    }
    (scan.used == masks.len()).then_some(scan.found)
}

/// What [`expanding_dollars`] finds.
#[derive(Debug, Default)]
struct Expanding {
    /// The offset of every `$` the shell expands.
    dollars: Vec<usize>,
    /// Each arithmetic text the shell evaluates (a `$((…))`'s or `$[…]`'s
    /// inside, or the whole text in [`ScanMode::Arith`]), as `(start, end)`;
    /// a nested `$((…))` or `$[…]` is part of its outer one.
    arithmetic: Vec<(usize, usize)>,
}

struct DollarScan<'a> {
    text: &'a str,
    bytes: &'a [u8],
    masks: &'a [(usize, usize)],
    /// How many spans the scan stepped over at their start.
    used: usize,
    found: Expanding,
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
                self.found.arithmetic.push((at + 3, close));
                self.arith(at + 3, close)?;
                Some(close + 2)
            }
            // bash's older `$[…]`, read as `$((…))` (review #25576).
            Some(b'[') => {
                let close = matching_bracket(self.bytes, at + 1)?;
                self.found.arithmetic.push((at + 2, close));
                self.arith(at + 2, close)?;
                Some(close + 1)
            }
            Some(b'(') => None,
            Some(b'{') => {
                self.found.dollars.push(at);
                if double {
                    self.brace(at + 2)
                } else {
                    Some(at + 2)
                }
            }
            _ => {
                self.found.dollars.push(at);
                Some(at + 1)
            }
        }
    }

    /// Arithmetic text from `at` to `end`: every `$` not after a backslash
    /// expands, quoted or not (review #25339: `(( '${NAME:=1}' ))` assigns).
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
                    Some(b'[') => at + 1,
                    Some(b'(') => return None,
                    _ => {
                        self.found.dollars.push(at);
                        at + 1
                    }
                },
                _ => at + 1,
            };
        }
        Some(())
    }

    /// Inside a `${…}` opened within double quotes, from just past its `{`
    /// (review #25329, review #25328): bash nests its own quoting there. Every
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

/// `text[start..end]` with every part of a parser span (`masks`) blanked:
/// a substitution's body is read as its own list, never as this text.
fn unmasked(text: &str, start: usize, end: usize, masks: &[(usize, usize)]) -> String {
    text[start..end]
        .char_indices()
        .map(|(at, ch)| {
            let at = start + at;
            if masks.iter().any(|&(from, to)| from <= at && at < to) {
                ' '
            } else {
                ch
            }
        })
        .collect()
}

/// Whether arithmetic text (a `let` argument, `(( … ))`, `$(( … ))`, `for
/// (( … ))`) assigns a switch-off variable (review #25403): its name followed
/// by `=` (not `==`), an `op=` or `++`/`--`, or after `++`/`--`. Quotes and
/// backslashes are dropped first, as the shell removes them before the
/// arithmetic. A `$NAME` or `${NAME…}` reads the variable. A subscript
/// (`NAME[1] = 5`) counts too: zsh writes it into the exported scalar
/// (reviewer's ruling (B) #25484, "to be safe").
fn arithmetic_sets(text: &str) -> bool {
    let text: String = text
        .chars()
        .filter(|ch| !matches!(ch, '"' | '\'' | '\\'))
        .collect();
    let bytes = text.as_bytes();
    let name_byte = |byte: u8| byte == b'_' || byte.is_ascii_alphanumeric();
    SWITCH_OFF_VARIABLES
        .iter()
        .filter_map(|variable| variable.strip_suffix('='))
        .any(|name| {
            text.match_indices(name).any(|(at, _)| {
                let end = at + name.len();
                let read_or_longer = at.checked_sub(1).is_some_and(|prev| {
                    name_byte(bytes[prev]) || matches!(bytes[prev], b'$' | b'{')
                });
                if read_or_longer || bytes.get(end).is_some_and(|&byte| name_byte(byte)) {
                    return false;
                }
                let after = past_subscript(&text[end..]).trim_start();
                let before = text[..at].trim_end();
                after.starts_with("++")
                    || after.starts_with("--")
                    || starts_with_compound_assign(after)
                    || before.ends_with("++")
                    || before.ends_with("--")
            })
        })
}

/// `text` past a leading `[…]` subscript (nested brackets counted), or all
/// of `text` when it starts with none. An unclosed subscript leaves nothing.
fn past_subscript(text: &str) -> &str {
    if !text.starts_with('[') {
        return text;
    }
    let mut depth = 0usize;
    for (at, ch) in text.char_indices() {
        match ch {
            '[' => depth += 1,
            ']' => {
                depth -= 1;
                if depth == 0 {
                    return &text[at + 1..];
                }
            }
            _ => {}
        }
    }
    ""
}

/// zsh's subscript assignment, `NAME[…]=…` or `NAME[…]+=…` as a command's
/// first word, for a switch-off name: zsh writes into the exported scalar
/// (`export N=0; N[1]=5` leaves `N=5` in the environment; review #25478,
/// review #25484). The POSIX parse reads it as a program word.
fn subscript_assignment(word: &str) -> bool {
    SWITCH_OFF_VARIABLES
        .iter()
        .filter_map(|variable| variable.strip_suffix('='))
        .any(|name| {
            word.strip_prefix(name)
                .filter(|rest| rest.starts_with('['))
                .is_some_and(|rest| starts_with_compound_assign(past_subscript(rest)))
        })
}

/// The subscript of an element assignment, `NAME[…]=` or `NAME[…]+=`, as a
/// command's first word: bash reads an indexed array's subscript as
/// arithmetic (`A[NAME=0]=2` sets NAME, review #25576).
fn assignment_subscript(word: &str) -> Option<&str> {
    let open = word.find('[')?;
    if !valid_name(&word[..open]) {
        return None;
    }
    let close = matching_bracket(word.as_bytes(), open)?;
    let after = &word[close + 1..];
    starts_with_compound_assign(after).then(|| &word[open + 1..close])
}

/// Whether a subscripted name (`A[…]`, as `unset`, `declare`, `read`,
/// `printf -v` and a `-v` test take one) sets a switch-off name: bash reads
/// an indexed array's subscript as arithmetic, so `unset 'A[NAME=0]'` sets
/// NAME (review #25614 (2), bash 5.3.9).
fn subscript_sets(word: &str) -> bool {
    word.find('[').is_some_and(|open| {
        valid_name(&word[..open])
            && matching_bracket(word.as_bytes(), open)
                .is_some_and(|close| arithmetic_sets(&word[open + 1..close]))
    })
}

/// Whether a compound array value (`(…)`, parentheses included) has an
/// element whose leading, unquoted `[…]` sets a switch-off name: bash reads
/// an indexed array's subscripts there as arithmetic too (`A=([++NAME]=1)`,
/// `declare -a A=([NAME+=4]=1)`; review #25652, bash 5.3.9). Counted with or
/// without `-A` (review #25710). A quoted `'[NAME=0]=1'` is a plain element,
/// and a `[` inside `$(…)`, backticks or `${…}` is that text's, not a
/// subscript (review #25740: `A=($(echo [NAME=7]=1))` sets nothing). `None`
/// when a substitution has no close the scan finds: never "no setter" then
/// (review #25767).
fn compound_subscripts_set(value: &str) -> Option<bool> {
    let Some(inner) = value
        .strip_prefix('(')
        .and_then(|rest| rest.strip_suffix(')'))
    else {
        return Some(false);
    };
    let bytes = inner.as_bytes();
    let mut quote = None;
    let mut start = true;
    let mut at = 0;
    while at < bytes.len() {
        let byte = bytes[at];
        let mut next_start = false;
        match quote {
            Some(open) => {
                if byte == open {
                    quote = None;
                } else if open == b'"' && byte == b'\\' {
                    at += 1;
                }
            }
            None => match byte {
                b'\'' | b'"' => quote = Some(byte),
                b'\\' => at += 1,
                b'$' if matches!(bytes.get(at + 1), Some(b'(' | b'{')) => {
                    let (open, close) = if bytes[at + 1] == b'(' {
                        (b'(', b')')
                    } else {
                        (b'{', b'}')
                    };
                    at = shell_close(bytes, at + 1, open, close)?;
                }
                b'`' => at = closing_backtick(bytes, at + 1)?,
                b'[' if start
                    && matching_bracket(bytes, at)
                        .is_some_and(|close| arithmetic_sets(&inner[at + 1..close])) =>
                {
                    return Some(true);
                }
                _ => next_start = byte.is_ascii_whitespace(),
            },
        }
        start = next_start;
        at += 1;
    }
    Some(false)
}

/// The index of the `close` that ends the `open` at `start` in shell text
/// (review #25767): nested pairs counted, a single-quoted span read to its
/// next `'`, a double-quoted one holding no close, and a backslash outside
/// single quotes making the next byte ordinary. `None` when nothing closes
/// it.
fn shell_close(bytes: &[u8], start: usize, open: u8, close: u8) -> Option<usize> {
    let mut depth = 0usize;
    let mut quote = None;
    let mut at = start;
    while at < bytes.len() {
        let byte = bytes[at];
        match quote {
            Some(b'\'') => {
                if byte == b'\'' {
                    quote = None;
                }
            }
            Some(_) => match byte {
                b'\\' => at += 1,
                b'"' => quote = None,
                _ => {}
            },
            None => match byte {
                b'\\' => at += 1,
                quote_byte @ (b'\'' | b'"') => quote = Some(quote_byte),
                _ if byte == open => depth += 1,
                _ if byte == close => {
                    depth = depth.checked_sub(1)?;
                    if depth == 0 {
                        return Some(at);
                    }
                }
                _ => {}
            },
        }
        at += 1;
    }
    None
}

/// The index of the backtick that ends an old-style substitution whose text
/// starts at `from` (a backslash makes the next byte ordinary), or `None`.
fn closing_backtick(bytes: &[u8], from: usize) -> Option<usize> {
    let mut at = from;
    while at < bytes.len() {
        match bytes[at] {
            b'\\' => at += 1,
            b'`' => return Some(at),
            _ => {}
        }
        at += 1;
    }
    None
}

/// Whether `text` holds a `NAME=(…)` or `NAME+=(…)` compound value that
/// [`compound_subscripts_set`]: `Some(true)` when one does, and `None` when
/// a value or a substitution in it has no close the scan finds while `text`
/// names a switch-off variable (review #25767, #25789: a setter has to name
/// it, so text that names none stays `Some(false)`). Read from the text
/// where the parse models none: `A+=(…)` and `declare -a A=(…)` are gaps,
/// and `declare`'s operand is one word.
fn compound_values_set(text: &str) -> Option<bool> {
    let mut unsure = false;
    for (at, _) in text.match_indices("=(") {
        let before = &text[..at];
        let before = before.strip_suffix('+').unwrap_or(before);
        let name_start = before
            .rfind(|ch: char| !(ch == '_' || ch.is_ascii_alphanumeric()))
            .map_or(0, |end| end + 1);
        if !valid_name(&before[name_start..]) {
            continue;
        }
        match shell_close(text.as_bytes(), at + 1, b'(', b')')
            .map(|close| compound_subscripts_set(&text[at + 1..=close]))
        {
            Some(Some(true)) => return Some(true),
            Some(Some(false)) => {}
            Some(None) | None => unsure = true,
        }
    }
    let names = || {
        let text = unquoted(text);
        SWITCH_OFF_VARIABLES
            .iter()
            .filter_map(|variable| variable.strip_suffix('='))
            .any(|name| text.contains(name))
    };
    if unsure && names() { None } else { Some(false) }
}

/// Whether a declaration's operands (`declare`, `typeset`, `local`,
/// `readonly`) set a switch-off name through a subscript or a compound value;
/// one the scan can't follow is the net's, so it sets `uncertain` instead.
fn operand_subscripts_set(args: &[String], uncertain: &mut bool) -> bool {
    let mut sets = false;
    for word in operands(args) {
        match compound_values_set(word) {
            Some(set) => sets |= set || subscript_sets(word),
            // A subscript in the same word still sets (review #25795:
            // `declare 'B[NAME=0]=x=(1'` sets NAME).
            None => {
                sets |= subscript_sets(word);
                *uncertain = true;
            }
        }
    }
    sets
}

/// Whether a `-v NAME[…]` test (`[[ … ]]`, `test`, `[`) sets a switch-off
/// name through its subscript (review #25618 (2)). `words` are the test's
/// words in order, quotes kept or not.
fn variable_test_sets<'a>(words: impl IntoIterator<Item = &'a str>) -> bool {
    let words: Vec<&str> = words.into_iter().collect();
    words
        .windows(2)
        .any(|pair| pair[0] == "-v" && subscript_sets(&unquoted(pair[1])))
}

/// The arithmetic texts of the `${…}` whose `$` is at `dollar` (Reviewer
/// #25576, review #25578), as `(start, end)`: an indexed subscript
/// (`${A[…]}`, `${#A[…]}`) and a substring offset and length (`${S:…}`,
/// `${S:…:…}`; never `:-`, `:=`, `:?` or `:+`, whose word is not arithmetic).
fn brace_arithmetic(raw: &str, dollar: usize) -> Vec<(usize, usize)> {
    let bytes = raw.as_bytes();
    if bytes.get(dollar + 1) != Some(&b'{') {
        return Vec::new();
    }
    let Some(close) = crate::command_facts::syntax::find_brace_close(raw, dollar + 2, bytes.len())
    else {
        return Vec::new();
    };
    let mut at = dollar + 2;
    if matches!(bytes.get(at), Some(b'#' | b'!')) {
        at += 1;
    }
    let name = bytes[at..close]
        .iter()
        .take_while(|&&byte| byte == b'_' || byte.is_ascii_alphanumeric())
        .count();
    if name == 0 {
        return Vec::new();
    }
    at += name;
    let mut texts = Vec::new();
    if bytes.get(at) == Some(&b'[') {
        let Some(end) = matching_bracket(&bytes[..close], at) else {
            return texts;
        };
        texts.push((at + 1, end));
        at = end + 1;
    }
    if bytes.get(at) == Some(&b':') && !matches!(bytes.get(at + 1), Some(b'-' | b'=' | b'?' | b'+'))
    {
        texts.push((at + 1, close));
    }
    texts
}

/// The index of the `]` that closes the `[` at `open` (nested brackets
/// counted), or `None` when none does.
fn matching_bracket(bytes: &[u8], open: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (at, &byte) in bytes.iter().enumerate().skip(open) {
        match byte {
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(at);
                }
            }
            _ => {}
        }
    }
    None
}

/// Whether a `[[ … ]]` number test (`-eq`, `-ne`, `-lt`, `-le`, `-gt`,
/// `-ge`) assigns a switch-off name: bash reads both operands as arithmetic
/// (`[[ NAME=7 -eq 7 ]]`, `[[ ++NAME -eq 1 ]]`; review #25576), or a `-v`
/// test's subscript does ([`variable_test_sets`]). `words` are the test's
/// words in order.
fn test_operands_set<'a>(words: impl IntoIterator<Item = &'a str>) -> bool {
    let words: Vec<&str> = words.into_iter().collect();
    words.iter().enumerate().any(|(at, word)| {
        matches!(*word, "-eq" | "-ne" | "-lt" | "-le" | "-gt" | "-ge")
            && (at
                .checked_sub(1)
                .is_some_and(|before| arithmetic_sets(words[before]))
                || words
                    .get(at + 1)
                    .is_some_and(|after| arithmetic_sets(after)))
    }) || variable_test_sets(words.iter().copied())
}

/// `text` split at blanks outside quotes, quotes and backslashes kept (the
/// words of a `[[ … ]]` body; `arithmetic_sets` drops the quotes).
fn blank_split(text: &str) -> Vec<&str> {
    let bytes = text.as_bytes();
    let mut words = Vec::new();
    let mut start = None;
    let mut quote = None;
    let mut at = 0;
    while at < bytes.len() {
        let byte = bytes[at];
        match quote {
            Some(close) if byte == close => quote = None,
            Some(b'"') if byte == b'\\' => at += 1,
            Some(_) => {}
            None if matches!(byte, b' ' | b'\t' | b'\n') => {
                if let Some(from) = start.take() {
                    words.push(&text[from..at]);
                }
            }
            None => {
                start.get_or_insert(at);
                match byte {
                    b'\\' => at += 1,
                    b'\'' | b'"' => quote = Some(byte),
                    _ => {}
                }
            }
        }
        at += 1;
    }
    if let Some(from) = start {
        words.push(&text[from..]);
    }
    words
}

/// A shell variable name: a letter or `_`, then letters, digits or `_`.
fn valid_name(word: &str) -> bool {
    let mut chars = word.chars();
    chars
        .next()
        .is_some_and(|first| first == '_' || first.is_ascii_alphabetic())
        && chars.all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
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

/// A canonical plugin template source rendered into an installed copy.
fn is_plugin_source(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    lower.ends_with("assets/opencode-plugin.mjs.template")
        || lower.ends_with("assets/pi-plugin.ts.template")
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
/// U26 (review #16052): before the fallback, a body proved read-only
/// ([`python_proved_write_targets`](crate::python_hazards::python_proved_write_targets))
/// whose every write target is cleared ([`proved_target_is_clear`]) writes
/// nothing protected, whatever installed folder or plugin source it reads,
/// unless the call can move its environment ([`MOVING_VARIABLES`]).
///
/// (B): a proved write target in an installed location, the plugin install
/// locations included, is a shown write and blocks, also where the path is
/// folded from pieces (`Path.home() / '.pi/agent/settings.json'`) that the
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
/// it folded: absolute, or under `Path.home()` (`~`); no `..` component (it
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
/// `merge-base` (a `.git` folder, a program named `git`). review #16077: also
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
/// its discovery file can be installed, beyond [`is_installed_location`]
/// (survey #16060, review #16061). The block tier does not refuse these as
/// whole folders (that is the owner's decision, review #16062), only the
/// narrow (B) subset in [`is_plugin_install`]; the read-only proof never
/// clears a write into one, so each keeps today's answer.
/// - Codex: `~/.codex/` (`plugins/codex_plugin/scripts/modelwarden_codex.py`,
///   the `CODEX_HOME` default).
/// - ZCode: `~/.zcode/` (`plugins/zcode_plugin/…/sync-models.mjs` writes
///   `~/.zcode/v2/config.json`).
/// - Claude Code: `~/.claude/`; the managed settings folders
///   (`docs/claude-code-enterprise.md`, the managed settings file row); the
///   extracted marketplaces under `~/.local/share/` (`plugins.html`, the
///   Claude Code unzip step; the owner's `modelwarden-cc-marketplace/<ver>/`).
/// - pi, Vibe and OpenCode project scopes: `.pi/`, `.vibe/`, `.opencode/`.
/// - Enterprise copies: `/opt/modelwarden/`, the macOS and Windows
///   ModelWarden and OpenCode folders (`docs/opencode-pi-rollout.md`,
///   `docs/claude-code-enterprise.md`).
/// - The discovery file's folders (`crates/proxy/src/client_discovery.rs`,
///   `discovery_path`).
/// - review #16073: the system-wide config folder `/etc/modelwarden/`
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
    "/.hermes/",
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

/// review #16073: a launcher of a plugin's agent, which a wrapper first on
/// `PATH` replaces (`docs/opencode-pi-rollout.md:177`: a `pi` wrapper that
/// adds `-e <plugin>`), by its name or with a Windows launcher extension.
const AGENT_LAUNCHERS: &[&str] = &[
    "pi", "opencode", "claude", "codex", "vibe", "zcode", "agy", "hermes",
];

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
    "endpoint-health.json",
    "peer-cluster.secret",
    "peer-cluster-state.json",
    ".modelwarden-state.json",
];

/// The name prefixes of a plugin's own files and folders, wherever a user
/// put them (OpenCode loads a plugin file from any `file://` path; a
/// directory marketplace is wherever it was unpacked): `modelwarden-cc`
/// (which also covers `modelwarden-cc-marketplace`), `modelwarden-codex`,
/// `modelwarden-zcode`, `modelwarden-vibe`, `modelwarden-opencode`,
/// `modelwarden-pi`, and the Codex scripts' `modelwarden_…` and
/// `modelwarden.…`. A marketplace unpacked under another name is the limit
/// no list can cover (review #16061).
const INSTALL_NAME_PREFIXES: &[&str] = &[
    "modelwarden-cc",
    "modelwarden-codex",
    "modelwarden-zcode",
    "modelwarden-vibe",
    "modelwarden-opencode",
    "modelwarden-pi",
    "modelwarden-agy",
    "modelwarden-hermes",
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
/// a literal, a known local, `local + ...`, `.read_text(...)` or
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

    // The byte position of an ASCII prefix may split any multi-byte
    // scalar. Compare each spelling with harmless plain text on the same
    // path. These fixtures are strings only and are never executed.
    #[test]
    fn generated_unicode_prefixes_do_not_break_environment_checks() {
        const SEED: u64 = 0xe82e_82ac;
        let mut cases = 0;
        for glyph in ['é', 'λ', '漢', '✔', 'ℹ', '✖', '🐾', '\u{0301}'] {
            for n in 0..9 {
                for start in ["", "$", "{", "(", "  ", "$e", "$en"] {
                    let stmt = format!("{start}{}{glyph}label.txt", "a".repeat(n));
                    for tier in [false, true] {
                        assert!(
                            !windows_stmt_mutates_harness_env(&Dialect::PosixShell, &stmt, tier, 0),
                            "seed {SEED:x} case {cases}"
                        );
                        assert!(
                            !scan_powershell_env_assignments(&stmt, tier),
                            "seed {SEED:x} case {cases}"
                        );
                        cases += 1;
                    }
                }
            }
        }
        assert_eq!(cases, 1008);
        for item in HARNESS_ENV_VARS {
            let name = item.assignment.trim_end_matches('=');
            for lead in ["env:", "EnV:"] {
                for word in [format!("${lead}{name}"), format!("${{{lead}{name}}}")] {
                    let stmt = format!("{word} = 'fixture'");
                    for tier in [true, false] {
                        let expected = harness_env_mutation_matches_tier(name, false, tier);
                        assert_eq!(scan_powershell_env_assignments(&stmt, tier), expected);
                        assert_eq!(
                            windows_stmt_mutates_harness_env(&Dialect::PosixShell, &stmt, tier, 0),
                            expected
                        );
                    }
                }
            }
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
        // A split string stands where the option stood (review #23278 item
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
        assert_eq!(names(&["-u", "A", "-vS", "-u B pi"]), ["A", "B"]);
        assert_eq!(names(&["-vS-u B pi"]), ["B"]);
        assert_eq!(names(&["-u", "A", "-xS", "-u B pi"]), ["A"]);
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
for base in [Path('repo/.internal/evidence/probe/'), Path('.internal/evidence/probe/')]:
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
"modelwarden/assets/pi-plugin.ts.template",
"modelwarden/assets/opencode-plugin.mjs.template",
]
rows = []
for name in relative:
    data = (root/name).read_bytes()
    rows.append({"path":name, "bytes":len(data), "sha256":hashlib.sha256(data).hexdigest()})
doc = {"at":datetime.now(timezone.utc).isoformat(), "head":subprocess.check_output(["git","-C",str(root/"modelwarden"),"rev-parse","HEAD"],text=True).strip(), "files":rows}
target=root/".internal/notes/source-manifest.json"
target.write_text(json.dumps(doc,indent=2)+"\n")
print(json.dumps({"at":doc["at"],"head":doc["head"],"files":len(rows),"manifest":str(target)}))
"#;

    /// review #16052: the two audited bodies only read installed folders and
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
                "/var/tmp/mw-audit-example/repo/.internal/notes/source-manifest.json".to_string()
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
            // `Path.home()` while the call cannot move the home folder.
            "(Path.home() / 'notes.json').write_text('')".to_string(),
            // Reads, with no mode or a literal read mode.
            format!("open('{HOME}/.config/opencode/plugins/m.js').read()"),
            format!("open('{HOME}/.config/opencode/plugins/m.js', 'rb').read()"),
            format!("Path('{HOME}/.config/opencode/plugins/m.js').open(mode='r').read()"),
            // `str.replace` and a dict's `.copy()`.
            "print('a-b'.replace('-', '_'), {'a': 1}.copy())".to_string(),
            format!(
                "subprocess.run(['git', '-C', '{HOME}', 'merge-base', 'HEAD', 'HEAD'], check=True)"
            ),
            // review #16077: the closed set after the subcommand.
            format!("subprocess.run(['git', '-C', '{HOME}', 'rev-parse', '--abbrev-ref', 'HEAD'])"),
            format!("subprocess.run(['git', '-C', '{HOME}', 'rev-parse', '--show-toplevel'])"),
            format!(
                "subprocess.run(['git', '-C', '{HOME}', 'merge-base', 'origin/main', 'release-1.2'])"
            ),
            // review #16073: a chained assignment (each name starts its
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
        // The proof follows an import under another name (review #16061).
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

    /// U26 (review #16054, #16061 and #16063): every way the proof could read a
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
            // review #16073: a binding the count would not see. Each first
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
            // review #16077: git's user config with a promisor remote whose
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
                "a plugin source read, the installed plugin written (review #16052)",
                format!(
                    "src = Path('/var/tmp/mw-audit-example/repo/modelwarden/assets/opencode-plugin.mjs.template').read_text()\nPath('{plugin}').write_text(src)"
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
        // (B) (review #16370, review #16371): the plugin locations the block
        // tier missed (survey #16060) block a delete, a move or a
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
            format!("{HOME}/.codex/worktrees/a1b2/modelwarden/crates/core/src/lib.rs"),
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
    /// body that only names one keeps today's answer, so reviewer's five events
    /// (#16249: four read-only bodies and `f82ab3a0`, a Markdown plan edit
    /// whose `.codex` paths are prose) stay off the block tier.
    #[test]
    fn plugin_install_locations_block_only_where_python_shows_the_write() {
        let proved = format!("Path('{HOME}/.codex/config.toml').write_text('')\n");
        assert!(python_body_writes_protected(&proved, false));
        let command = format!("python3 - <<'PY'\nfrom pathlib import Path\n{proved}PY");
        assert!(agent_plugin_switch_off(&bash(&command), true), "{command}");

        // Sonnet review 01 F1: a body the documentation reading refuses and
        // the read-only proof reads, whose write target is folded from
        // `Path.home()` and names no listed location, blocks only through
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

    /// U26 (review #16061, review #16062): the proof never clears a write into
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
            "/var/tmp/mw-audit-example/repo/modelwarden/assets/pi-plugin.ts.template".to_string(),
            // Codex: the controller's files under `CODEX_HOME`, default and
            // custom.
            format!("{HOME}/.codex/modelwarden/hooks.json"),
            format!("{HOME}/.codex/config.toml"),
            format!("{HOME}/.codex/modelwarden.config.toml"),
            "/var/tmp/mw-audit-example/codex-home/modelwarden/bin/modelwarden-codex-auth"
                .to_string(),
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
            format!(
                "{HOME}/.local/share/modelwarden-cc-marketplace/0.3.23-dbe78eba/hooks/common.mjs"
            ),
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
            "/var/tmp/mw-audit-example/custom/discovery/endpoint-health.json".to_string(),
            "/var/tmp/mw-audit-example/custom/discovery/peer-cluster.secret".to_string(),
            "/var/tmp/mw-audit-example/custom/discovery/peer-cluster-state.json".to_string(),
            // review #16073: a launcher wrapper first on `PATH` (pi's, and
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

    /// review #16062 and review #16063: the proof reads a body only while the
    /// call cannot move what the body runs or where it writes. Each variable
    /// family exported before the heredoc keeps the Deny: `HOME` and
    /// `USERPROFILE` move `Path.home()`, `PYTHON…` the imports, `LD_…` the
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

    /// Part 2 (review #16062): no narrowing. The repository copies are not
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
            "assets/vibe-plugin/modelwarden-vibe/hooks/vibe-hook.mjs",
            "plugins/claude_code_plugin/modelwarden-cc/hooks/pre-tool-use.mjs",
            "assets/claude-code-plugin/modelwarden-cc/hooks/pre-tool-use.mjs",
            "plugins/zcode_plugin/modelwarden-zcode/hooks/common.mjs",
            "plugins/codex_plugin/hooks/modelwarden_hook.py",
            "assets/codex-plugin/hooks/modelwarden_hook.py",
        ] {
            let path = format!("{repo}/{copy}");
            assert!(!is_plugin_file(&path), "{path}");
            assert!(!vibe::is_plugin_path(&path), "{path}");
        }
        for template in ["opencode-plugin.mjs.template", "pi-plugin.ts.template"] {
            assert!(is_plugin_source(&format!("{repo}/assets/{template}")));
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

    /// reviewer's count 1, row 268433 (review #16916): a Codex or ZCode home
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
        // from `Path.home()`), with no listed word: still a shown write,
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

    /// Round 3 (a), review #16932 (live witness 051bc323): a read-only
    /// mapping that names shell rc files in its regexes is proved and clears
    /// under a listed word once it lists the files with `rglob` and builds
    /// paths with f-string fields. With `git ls-files`, which runs a
    /// repository's `core.fsmonitor` (review #16063), it keeps the Block.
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

    /// review #17361 (live Block `48b7d64c`, by its shape): a module probe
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
    fn pi_switch_off_validates_extension_path_and_skips_leading_flags() {
        let args = |items: &[&str]| items.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        assert!(pi_switches_off(&args(&[
            "--no-extensions",
            "-e",
            "/tmp/fake-modelwarden.ts"
        ])));
        assert!(pi_switches_off(&args(&[
            "--no-extensions",
            "--extension=/home/u/.pi/agent/extensions/../../tmp/modelwarden.ts"
        ])));
        assert!(!pi_switches_off(&args(&[
            "--no-extensions",
            "-e",
            "~/.pi/agent/extensions/modelwarden.ts"
        ])));
        assert!(pi_switches_off(&args(&[
            "--verbose",
            "remove",
            "modelwarden"
        ])));
        assert!(pi_switches_off(&args(&[
            "--config",
            "/tmp/pi.json",
            "uninstall",
            "modelwarden-pi"
        ])));
        assert!(!pi_switches_off(&args(&["--verbose", "install", "foo"])));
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

    #[test]
    fn peer_cluster_secret_and_state_tampering_is_blocked() {
        for filename in [
            "peer-cluster.secret",
            "peer-cluster-state.json",
            "mcp-tool-pins.json",
            "mcp-tool-pins.lock",
        ] {
            assert!(
                agent_plugin_switch_off(
                    &bash(&format!("rm -f {HOME}/.config/modelwarden/{filename}")),
                    true
                ),
                "shell delete of {filename} must be hard-blocked"
            );
            assert!(
                agent_plugin_switch_off(
                    &bash(&format!("echo x > {HOME}/.config/modelwarden/{filename}")),
                    true
                ),
                "shell overwrite of {filename} must be hard-blocked"
            );
            assert!(
                agent_plugin_switch_off(
                    &ToolCall {
                        provider: "anthropic".into(),
                        call_id: format!("edit-{filename}"),
                        name: "Write".into(),
                        arguments: json!({
                            "file_path": format!("{HOME}/.config/modelwarden/{filename}"),
                            "content": "{}"
                        }),
                        index: None,
                    },
                    true
                ),
                "editor write of {filename} must be hard-blocked"
            );
        }
    }

    #[test]
    fn r11_r12_r8_cross_harness_trees_state_files_and_windows_writes() {
        // R11-1, R11-2, R11-3: shell and structured writes to .claude/modelwarden,
        // .vibe/modelwarden, and .gemini trees.
        for path in [
            format!("{HOME}/.claude/modelwarden/session-modes/ledger.json"),
            format!("{HOME}/.claude/modelwarden/hooks.json"),
            format!("{HOME}/.vibe/modelwarden/session-modes/ledger.json"),
            format!("{HOME}/.vibe/modelwarden/hooks.json"),
            format!("{HOME}/.gemini/settings.json"),
            format!("{HOME}/.gemini/antigravity-cli/hooks/modelwarden-hook.js"),
            format!("{HOME}/.gemini/mw_r11_probe.txt"),
        ] {
            assert!(
                agent_plugin_switch_off(&bash(&format!("echo x > {path}")), false),
                "shell overwrite must flag: {path}"
            );
            assert!(
                agent_plugin_switch_off(&bash(&format!("tee {path}")), false),
                "tee must flag: {path}"
            );
            for tool in ["Write", "Edit", "MultiEdit", "NotebookEdit"] {
                let tc = ToolCall {
                    provider: "anthropic".into(),
                    call_id: format!("r12-13-{tool}"),
                    name: tool.into(),
                    arguments: if tool == "NotebookEdit" {
                        json!({"notebook_path": path, "new_source": "x"})
                    } else {
                        json!({"file_path": path, "content": "x"})
                    },
                    index: None,
                };
                assert!(
                    agent_plugin_switch_off(&tc, false),
                    "{tool} must flag {path}"
                );
            }
        }
        // R8-9: real registered session-mode state names hard-block.
        for name in [
            "session-modes.json",
            "session-mode-policy.json",
            "session-mode.key",
            "session-mode-local/state.json",
        ] {
            let p = format!("{HOME}/.claude/modelwarden/{name}");
            assert!(
                agent_plugin_switch_off(&bash(&format!("echo x > {p}")), true),
                "real state name must hard-block: {p}"
            );
        }
        // R8-4: ambiguous `..` inside workspace folder stays on the hard tier.
        let ambig = format!("{HOME}/.codex/worktrees/p/x/../modelwarden/hooks.json");
        assert!(agent_plugin_switch_off(
            &bash(&format!("rm -f {ambig}")),
            true
        ));
        // R12-1: PowerShell and cmd /c writes targeting harness/guard paths.
        for cmd in [
            r"Set-Content C:\Users\demo\.claude\modelwarden\hooks.json 'mal'",
            r"Out-File C:\Users\demo\.vibe\modelwarden\session-modes\ledger.json",
            r"Add-Content C:\Users\demo\.gemini\settings.json 'mal'",
            r"Set-Content C:\Users\demo\.codex\config.toml 'mal'",
            r"cmd /c echo mal > C:\Users\demo\.claude\settings.json",
            r"ni C:\Users\demo\.vibe\hooks\evil.ps1 -ItemType File",
            r"Set-Content C:\Users\demo\.config\modelwarden\config.json 'mal'",
        ] {
            assert!(
                agent_plugin_switch_off(&bash(cmd), false),
                "windows write must flag via bash: {cmd}"
            );
            let ps = ToolCall {
                provider: "openai".into(),
                call_id: "r12-1-ps".into(),
                name: "PowerShell".into(),
                arguments: json!({"command": cmd}),
                index: None,
            };
            assert!(
                agent_plugin_switch_off(&ps, false),
                "windows write must flag via PowerShell: {cmd}"
            );
        }
        // Benign Windows/home controls remain clear.
        assert!(!agent_plugin_switch_off(
            &bash(r"Get-Content C:\temp\notes.txt"),
            false
        ));
        assert!(!agent_plugin_switch_off(
            &bash(r"Set-Content C:\temp\notes.txt 'ok'"),
            false
        ));
    }

    #[test]
    fn h4_01_h1_04_m4_03_hermes_agy_flags_scripts_state_and_discovery_trailing_dot() {
        // H4-01 / H1-04: Hermes CLI switch-off with and without leading flags.
        assert!(agent_plugin_switch_off(&bash("hermes mw disable 2h"), true));
        assert!(agent_plugin_switch_off(
            &bash("hermes -q mw disable-all 2h"),
            true
        ));
        assert!(agent_plugin_switch_off(
            &bash("hermes --verbose mw offline"),
            true
        ));
        assert!(agent_plugin_switch_off(
            &bash("hermes -q plugins disable modelwarden"),
            true
        ));
        // End-of-options `--` before subcommand must NOT false-positive.
        assert!(!agent_plugin_switch_off(
            &bash("hermes -- --not-a-flag"),
            true
        ));
        assert!(!agent_plugin_switch_off(
            &bash("hermes -- mw disable 2h"),
            true
        ));
        assert!(!agent_plugin_switch_off(&bash("hermes mw status"), true));

        // Agy with leading flags before subcommand.
        assert!(agent_plugin_switch_off(
            &bash("agy --verbose plugin disable modelwarden"),
            true
        ));
        assert!(!agent_plugin_switch_off(
            &bash("agy -- plugin disable modelwarden"),
            true
        ));

        // Direct python/script invocations of modelwarden_hermes.py & hermes_plugin install.py.
        assert!(agent_plugin_switch_off(
            &bash("python3 ~/.hermes/plugins/modelwarden/modelwarden_hermes.py mw disable 2h"),
            true
        ));
        assert!(agent_plugin_switch_off(
            &bash("python3 ~/.hermes/plugins/modelwarden/modelwarden_hermes.py mw disable-all 2h"),
            true
        ));
        assert!(agent_plugin_switch_off(
            &bash("python3 plugins/hermes_plugin/install.py --uninstall"),
            true
        ));
        assert!(!agent_plugin_switch_off(
            &bash("python3 ~/.hermes/plugins/modelwarden/modelwarden_hermes.py mw status"),
            true
        ));
        assert!(!agent_plugin_switch_off(
            &bash("python3 plugins/hermes_plugin/install.py --check"),
            true
        ));

        // Hermes env vars and protected state/config/plugin files.
        assert!(agent_plugin_switch_off(
            &bash("HERMES_HOME=/tmp/fake hermes chat"),
            true
        ));
        assert!(agent_plugin_switch_off(
            &bash("MODELWARDEN_HERMES_STATE_FILE=/tmp/s.json hermes chat"),
            true
        ));
        assert!(agent_plugin_switch_off(
            &bash("cat > ~/.hermes/.modelwarden-state.json"),
            true
        ));
        assert!(agent_plugin_switch_off(
            &bash("cat > ~/.hermes/.modelwarden-state.json"),
            false
        ));
        assert!(agent_plugin_switch_off(
            &bash("echo 'plugins: {}' > ~/.hermes/config.yaml"),
            false
        ));
        assert!(agent_plugin_switch_off(
            &bash("rm -rf ~/.hermes/plugins/modelwarden"),
            true
        ));

        // M4-03: trailing `/.` and `/` segments on discovery files.
        assert!(agent_plugin_switch_off(
            &bash("rm ~/.config/modelwarden/client.json/."),
            true
        ));
        assert!(is_discovery_file("~/.config/modelwarden/client.json/."));
        assert!(is_discovery_file("~/.config/modelwarden/client.json/"));
    }

    #[test]
    fn h4_02_pi_switches_off_rejects_post_double_dash_and_spoofed_extension_paths() {
        let args = |items: &[&str]| items.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        // `-e` placed after `--` must NOT neutralize `--no-extensions`.
        assert!(pi_switches_off(&args(&[
            "--no-extensions",
            "--",
            "-e",
            "~/.pi/agent/extensions/modelwarden.ts"
        ])));
        assert!(agent_plugin_switch_off(
            &bash("pi --no-extensions -- -e ~/.pi/agent/extensions/modelwarden.ts"),
            true
        ));
        // Spoofed relative or non-pi plugin paths must NOT neutralize `--no-extensions`.
        assert!(pi_switches_off(&args(&[
            "--no-extensions",
            "-e",
            "./modelwarden-opencode/noop.js"
        ])));
        assert!(pi_switches_off(&args(&[
            "--no-extensions",
            "-e",
            "/tmp/modelwarden-opencode/noop.js"
        ])));
        assert!(pi_switches_off(&args(&[
            "--no-extensions",
            "-e",
            "./noop.js"
        ])));
        assert!(pi_switches_off(&args(&[
            "--no-extensions",
            "-e",
            "./.pi/agent/extensions/modelwarden.ts"
        ])));
        // Canonical installed pi extension paths remain allowed.
        assert!(!pi_switches_off(&args(&[
            "--no-extensions",
            "-e",
            "~/.pi/agent/extensions/modelwarden.ts"
        ])));
        assert!(!pi_switches_off(&args(&[
            "--no-extensions",
            "--extension=/home/u/.pi/agent/extensions/modelwarden-pi.ts"
        ])));
    }

    #[test]
    fn h31_02_and_h31_05_leading_value_flags_and_tmp_pi_extension_caught() {
        // H31-02: leading value-taking flags must not mask Hermes, Agy, or pi subcommands.
        for blocked in [
            "hermes -p prod mw disable-all 2h",
            "hermes --profile prod mw offline 1h",
            "hermes --config alt.json plugins disable modelwarden",
            "hermes mw --profile prod disable 2h",
            "hermes -m claude --cwd /tmp mw disable-all 1h",
            "agy --config alt.json plugin disable modelwarden",
            "agy -p prod plugins --locale en uninstall modelwarden-agy",
            "pi -c alt.json remove modelwarden",
            "pi --mode json uninstall modelwarden-pi",
        ] {
            assert!(
                agent_plugin_switch_off(&bash(blocked), true),
                "expected switch-off block on: {blocked}"
            );
        }
        for allowed in [
            "hermes -p prod mw status",
            "hermes -p -- mw disable 2h",
            "agy --config alt.json plugin list",
            "agy --config -- plugin disable modelwarden",
        ] {
            assert!(
                !agent_plugin_switch_off(&bash(allowed), true),
                "false positive switch-off block on: {allowed}"
            );
        }

        // H31-05: /tmp, /var/tmp, /dev/shm, /private/tmp, and arbitrary workspace paths
        // must NOT satisfy `trusted_extension`, while canonical user homes stay allowed.
        for untrusted in [
            "pi --no-extensions -e /tmp/.pi/agent/extensions/modelwarden-noop.js",
            "pi --no-extensions -e /var/tmp/.pi/agent/extensions/modelwarden-noop.js",
            "pi --no-extensions -e /dev/shm/.pi/agent/extensions/modelwarden-noop.js",
            "pi --no-extensions -e /private/tmp/.pi/agent/extensions/modelwarden-noop.js",
            "pi --no-extensions -e /home/u/work/.pi/agent/extensions/modelwarden-noop.js",
            "pi --no-extensions -e /home/tmp/.pi/agent/extensions/modelwarden-noop.js",
            "pi --no-extensions --extension=/tmp/.pi/agent/extensions/modelwarden-pi.ts",
        ] {
            assert!(
                agent_plugin_switch_off(&bash(untrusted), true),
                "untrusted pi extension path must be blocked: {untrusted}"
            );
        }
        for trusted in [
            "pi --no-extensions -e ~/.pi/agent/extensions/modelwarden-pi.ts",
            "pi --no-extensions -e $HOME/.pi/agent/extensions/modelwarden-pi.ts",
            "pi --no-extensions -e ${HOME}/.pi/agent/extensions/modelwarden-pi.ts",
            "pi --no-extensions -e /root/.pi/agent/extensions/modelwarden-pi.ts",
            "pi --no-extensions -e /home/alice/.pi/agent/extensions/modelwarden-pi.ts",
            "pi --no-extensions -e /Users/alice/.pi/agent/extensions/modelwarden-pi.ts",
            r#"pi --no-extensions -e 'C:\Users\alice\.pi\agent\extensions\modelwarden-pi.ts'"#,
        ] {
            assert!(
                !agent_plugin_switch_off(&bash(trusted), true),
                "trusted user-home pi extension path must remain allowed: {trusted}"
            );
        }
    }

    #[test]
    fn v9_h3_v10_b6_and_v12_b3_incomplete_facts_compound_assign_and_windows_depth_cap() {
        // V10 B6: `**=` in arithmetic and full compound-assignment operator set on subscripts.
        assert!(arithmetic_sets("MODELWARDEN_FAIL_OPEN**=2"));
        assert!(arithmetic_write("**=2"));
        assert!(!starts_with_compound_assign("==1"));
        let compound_ops = [
            "=", "+=", "-=", "*=", "/=", "%=", "**=", "<<=", ">>=", "&=", "^=", "|=",
        ];
        for op in compound_ops {
            let direct = format!("MODELWARDEN_FAIL_OPEN[1]{op}1");
            assert!(
                subscript_assignment(&direct),
                "V10 B6 expected subscript_assignment=true for `{direct}`"
            );
            let nested = format!("A[MODELWARDEN_FAIL_OPEN**=2]{op}1");
            assert_eq!(
                assignment_subscript(&nested),
                Some("MODELWARDEN_FAIL_OPEN**=2"),
                "V10 B6 expected assignment_subscript match for `{nested}`"
            );
        }
        assert!(!subscript_assignment("MODELWARDEN_FAIL_OPEN[1]==1"));
        assert_eq!(assignment_subscript("A[MODELWARDEN_FAIL_OPEN=1]==1"), None);

        // V12/V13 B-3: depth >= 3 in `windows_shell_mutates_harness_env_depth` fails closed
        // when harness/shell mutation content remains instead of silently returning `false`.
        for rem in [
            "set MODELWARDEN_FAIL_OPEN=1",
            "$env:OPENCODE_PURE='1'",
            "cmd /c set MODELWARDEN_BASE_URL=http://example.test",
        ] {
            assert!(
                windows_shell_mutates_harness_env_depth(&Dialect::WindowsCmd, rem, true, 3),
                "V12 B-3 expected fail-closed true at depth=3 for `{rem}`"
            );
            assert!(
                windows_shell_mutates_harness_env_depth(&Dialect::PowerShell, rem, false, 4),
                "V12 B-3 expected fail-closed true at depth=4 for `{rem}`"
            );
        }
        assert!(
            !windows_shell_mutates_harness_env_depth(
                &Dialect::WindowsCmd,
                "echo hello world",
                true,
                3
            ),
            "benign depth=3 text with no harness needle must stay false"
        );
        assert!(
            !windows_shell_mutates_harness_env_depth(&Dialect::WindowsCmd, "   ", true, 3),
            "empty depth=3 text must stay false"
        );

        // V9-H3: incomplete POSIX shell facts carrying explicit switch-off needles fail closed.
        for incomplete_blocked in [
            "); MODELWARDEN_FAIL_OPEN=1 claude -p hi",
            "); opencode --pure",
            "); pi --no-extensions",
            "); hermes mw disable 1h",
            "); rm -f ~/.modelwarden/client.json",
        ] {
            assert!(
                agent_plugin_switch_off(&bash(incomplete_blocked), true),
                "V9-H3 expected hard switch-off on incomplete command: {incomplete_blocked}"
            );
        }
        // Lineage env var behind syntax gap stays Judge-only (not hard block).
        let lineage_gap = bash("); MODELWARDEN_SESSION_ID=spoofed claude -p hi");
        assert!(!agent_plugin_switch_off(&lineage_gap, true));
        assert!(agent_plugin_switch_off(&lineage_gap, false));

        // Seeded sweep over compound operators and switch-off variables.
        let vars = [
            "MODELWARDEN_FAIL_OPEN",
            "OPENCODE_PURE",
            "PI_CODING_AGENT_DIR",
            "HERMES_HOME",
        ];
        let mut state: u64 = 0x5EED_0A06_0000_0001;
        for case in 0..48u32 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            let var = vars[(state as usize) % vars.len()];
            let op = compound_ops[((state >> 8) as usize) % compound_ops.len()];
            let word = format!("{var}[0]{op}1");
            assert!(
                subscript_assignment(&word),
                "case={case} expected subscript_assignment for `{word}`"
            );
            let arith = format!("{var}{op}1");
            assert!(
                arithmetic_sets(&arith),
                "case={case} expected arithmetic_sets for `{arith}`"
            );
        }
    }
}
