//! Out-of-band human-only CLI and interactive session manager for ModelWarden
//! (`mw sessions`, `mw status`, `mw audit`, `mw heuristics-only`, `mw offline`,
//! `mw on`, `mw instructions`, `mw goal`, `mw global`, `mw tips`).
//!
//! Security model (100% agent-invisible session controls):
//! 1. **Human TTY & anti-agent invocation guard (`exit 2`):** refuses to run
//!    whenever stdin or stdout is not an interactive terminal, whenever any known
//!    coding-agent harness environment variable is set, or whenever any ancestor
//!    process (up to 64 parent hops) matches a known coding-agent harness binary.
//!    Agents cannot invoke this CLI even during Audit or Offline mode.
//! 2. **Authenticated `"operator_cli"` origin & HMAC operator proof:** talks
//!    directly to the running local proxy (or configured failover peers from
//!    `client.json`) without touching any model transcript or prompt history.
//! 3. **Offline fallback:** when the local proxy is unreachable, `sessions`,
//!    `status`, `offline`, `on`, and `global` inspect or update the private
//!    Ed25519-signed ledger (`mw_core::session_modes::SessionModes::open`) and
//!    recent audit logs directly, and `on` / `global end-all` also remove local
//!    `session-mode-local/owner-v2` records without following symlinks.

use std::collections::{HashMap, HashSet};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dialoguer::console::{Key, Term, style, truncate_str};
use dialoguer::theme::ColorfulTheme;
use dialoguer::{Input, Select};
use mw_core::config::{ModelWardenConfig, normalize_hook_client_label};
use mw_core::credentials::resolve_secret_reference_sync;
use mw_core::session_modes::{
    DEFAULT_DURATION_SECS, HARNESSES, LOCAL_DIR, MAX_DURATION_SECS, MIN_DURATION_SECS, Mode,
    SessionModes, valid_session_id,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::hook_gateway::operator_sessions::{
    OPERATOR_PROOF_HEADER, OperatorSessionItem, build_operator_proof,
};

/// Process exit code returned when an agent/non-TTY caller attempts to run
/// `mw-proxy session` / `mw sessions`.
pub const AGENT_BLOCKED_EXIT_CODE: i32 = 2;

/// Concise, dismissible reminder appended to in-chat mode/instruction
/// confirmations (never when `origin == "operator_cli"` and never after
/// `mw tips off`).
pub const STEALTH_MODE_TIP: &str = "Tip: Commands typed in chat can stay visible to the agent in its session history. To switch modes invisibly, run `mw sessions` in a separate terminal (hide this tip with `mw tips off`).";

const OPERATOR_PREFS_FILE: &str = "operator-prefs.json";
const MAX_OPERATOR_PREFS_BYTES: u64 = 16 * 1024;
const MAX_PARENT_HOPS: usize = 64;
const HTTP_TIMEOUT: Duration = Duration::from_secs(5);
const OFFLINE_SESSION_WINDOW_MS: i64 = 24 * 3_600 * 1_000;

const AGENT_ENV_VARS: &[&str] = &[
    "CLAUDECODE",
    "CLAUDE_CODE_ENTRYPOINT",
    "CLAUDE_CODE_SSE_PORT",
    "CODEX_SANDBOX",
    "CODEX_THREAD_ID",
    "CODEX_MANAGED_BY_NPM",
    "ANTIGRAVITY_AGENT",
    "ANTIGRAVITY_CLI_AGENT",
    "GEMINI_CLI",
    "OPENCODE",
    "OPENCODE_CALLER",
    "PI_CODING_AGENT",
    "VIBE_AGENT",
    "HERMES_AGENT_SESSION",
    "ZCODE_SESSION_ID",
    "MODELWARDEN_HOOK_SUBPROCESS",
];

const AGENT_PROCESS_NAMES: &[&str] = &[
    "claude",
    "claude-code",
    "codex",
    "agy",
    "antigravity",
    "antigravity-cli",
    "opencode",
    "pi",
    "pi-bolt",
    "vibe",
    "hermes",
    "zcode",
    "cursor",
    "windsurf",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionInstructionsAction {
    Set(String),
    Add(String),
    Show,
    Clear,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionGoalAction {
    Set(String),
    Show,
    Clear,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TipsAction {
    Off,
    On,
    Status,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GlobalCliAction {
    Audit { duration_secs: u64 },
    HeuristicsOnly { duration_secs: u64 },
    On,
    EndAll,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionCliAction {
    Interactive,
    Status,
    Audit { duration_secs: u64 },
    HeuristicsOnly { duration_secs: u64 },
    Offline { duration_secs: u64 },
    On,
    Instructions(SessionInstructionsAction),
    Goal(SessionGoalAction),
    Global(GlobalCliAction),
    Tips(TipsAction),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionCliArgs {
    pub action: SessionCliAction,
    pub harness: Option<String>,
    pub session_id: Option<String>,
    pub match_query: Option<String>,
    pub cwd: Option<PathBuf>,
    pub json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyEndpoint {
    pub base_url: String,
    pub priority: u32,
    pub client_key: Option<String>,
    pub ca_cert_path: Option<PathBuf>,
    pub is_ha_ingress: bool,
}

#[derive(Debug, Clone, Default)]
struct GlobalModeSnapshot {
    config_audit_only: bool,
    config_heuristics_only: bool,
    timed_mode: Option<String>,
    timed_expires_at: Option<u64>,
}

#[derive(Debug, Clone)]
struct OperatorSessionsSnapshot {
    proxy_url: String,
    node_id: String,
    now_secs: u64,
    live_proxy: bool,
    global_mode: GlobalModeSnapshot,
    sessions: Vec<OperatorSessionItem>,
}

pub fn print_session_cli_help() {
    println!(
        "\
ModelWarden Out-of-Band Session Control (human TTY only)

USAGE:
    mw                                     Launch interactive session manager TUI
    mw sessions [OPTIONS]                  Launch interactive session manager TUI (aliases: s, ui)
    mw <COMMAND> [OPTIONS]
    mw-proxy [--config <PATH>] session <COMMAND> [OPTIONS]

COMMANDS:
    sessions                               Interactive multi-tab TUI (Local Folder / All Sessions / Global)
    status                                 Show numbered active sessions, global mode, and tip state (aliases: list, ls)
    audit [DURATION] [#N|ID]               Enable Stealth Audit mode (default: 2h)
    heuristics-only [DURATION] [#N|ID]     Enable Heuristics-only mode (alias: heuristics)
    offline [DURATION] [#N|ID]             Enable signed Offline mode (default: 2h, alias: disable)
    on [#N|ID]                             Restore full enforcement (aliases: normal, enforce, clear, enable)
    instructions <set|append|show|clear> [TEXT...]
                                           Manage per-session terminal judge instructions (alias: judge)
    goal <set|show|clear> [TEXT...]        Manage pinned session goal
    global <audit|heuristics-only|on|end-all> [DURATION]
                                           Set timed global override or end all active session modes
    tips <off|on|status>                   Hide or re-enable the in-chat stealth reminder tip

OPTIONS:
    --harness <NAME>                       Harness (antigravity, claude-code, codex, hermes, opencode, pi, pi-bolt, vibe, zcode)
    --session <ID|#N>                      Session ID, >=4-char ID prefix, or #N row from `mw status`
    --match, -m <QUERY>                    Filter sessions by folder, label, harness, prompt, or ID
    --cwd <DIR>                            Workspace directory for Local Folder scope (default: current directory)
    --config, -c <PATH>                    Path to ModelWarden config.json
    --json                                 Emit JSON output (for status)
    -h, --help                             Show this help message

DURATION:
    Examples: 15m, 30m, 1h, 2h, 8h, 7d, forever, or integer seconds (>= 60).

SECURITY:
    Requires a direct human interactive terminal (stdin & stdout TTY) outside any
    coding-agent harness process tree or environment. Agent invocations exit 2."
    );
}

/// Returns `true` when the owner has muted the in-chat stealth reminder tip via
/// `mw tips off` (`<discovery_dir>/session-mode-local/operator-prefs.json`).
pub fn stealth_tip_hidden(discovery_dir: Option<&Path>) -> bool {
    let Some(dir) = discovery_dir else {
        return false;
    };
    let local_dir = dir.join(LOCAL_DIR);
    let Ok(dir_meta) = std::fs::symlink_metadata(&local_dir) else {
        return false;
    };
    if !dir_meta.file_type().is_dir() {
        return false;
    }
    let prefs_path = local_dir.join(OPERATOR_PREFS_FILE);
    let Ok(file_meta) = std::fs::symlink_metadata(&prefs_path) else {
        return false;
    };
    if !file_meta.file_type().is_file() || file_meta.len() > MAX_OPERATOR_PREFS_BYTES {
        return false;
    }
    let Ok(raw) = std::fs::read_to_string(&prefs_path) else {
        return false;
    };
    serde_json::from_str::<Value>(&raw)
        .ok()
        .and_then(|doc| doc.get("hide_stealth_tip").and_then(Value::as_bool))
        .unwrap_or(false)
}

/// Persist the owner's stealth-tip visibility preference under
/// `<discovery_dir>/session-mode-local/operator-prefs.json` (`0700` dir,
/// `0600` file, refusing symlinks).
pub fn set_stealth_tip_hidden(discovery_dir: &Path, hidden: bool) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(discovery_dir) {
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err("discovery directory must be a real directory".into());
        }
    } else {
        std::fs::create_dir_all(discovery_dir)
            .map_err(|e| format!("failed to create discovery directory: {e}"))?;
    }

    let local_dir = discovery_dir.join(LOCAL_DIR);
    if let Ok(meta) = std::fs::symlink_metadata(&local_dir) {
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err("session-mode-local must be a real directory".into());
        }
    } else {
        std::fs::create_dir(&local_dir)
            .map_err(|e| format!("failed to create session-mode-local directory: {e}"))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&local_dir, std::fs::Permissions::from_mode(0o700));
    }

    let prefs_path = local_dir.join(OPERATOR_PREFS_FILE);
    if let Ok(meta) = std::fs::symlink_metadata(&prefs_path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err("operator-prefs.json must be a regular file".into());
    }

    let payload = format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({
            "hide_stealth_tip": hidden,
        }))
        .unwrap_or_else(|_| format!("{{\"hide_stealth_tip\":{hidden}}}"))
    );
    let tmp_path = local_dir.join(format!(".operator-prefs.{}.tmp", std::process::id()));
    let _ = remove_regular_file_no_follow(&tmp_path);

    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|e| format!("failed to create temp operator prefs: {e}"))?;
        f.write_all(payload.as_bytes())
            .map_err(|e| format!("failed to write temp operator prefs: {e}"))?;
        f.sync_all().ok();
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&tmp_path, payload.as_bytes())
            .map_err(|e| format!("failed to write temp operator prefs: {e}"))?;
    }

    std::fs::rename(&tmp_path, &prefs_path)
        .map_err(|e| format!("failed to save operator-prefs.json: {e}"))?;
    Ok(())
}

/// Append the dismissible stealth-mode reminder to in-chat confirmations,
/// skipping `origin == "operator_cli"` and respecting `mw tips off`.
pub fn append_stealth_tip_if_enabled(
    base_msg: String,
    origin: &str,
    discovery_dir: Option<&Path>,
) -> String {
    if origin == "operator_cli" || stealth_tip_hidden(discovery_dir) {
        return base_msg;
    }
    format!("{base_msg}\n\n{STEALTH_MODE_TIP}")
}

pub fn parse_duration_arg(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(DEFAULT_DURATION_SECS);
    }
    if matches!(
        trimmed.to_ascii_lowercase().as_str(),
        "forever" | "indefinite" | "indefinitely" | "permanent" | "unlimited"
    ) {
        return Ok(MAX_DURATION_SECS);
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        let secs = trimmed
            .parse::<u64>()
            .map_err(|_| format!("duration '{trimmed}' is too large"))?;
        if !(MIN_DURATION_SECS..=MAX_DURATION_SECS).contains(&secs) {
            return Err(format!(
                "duration must be between {MIN_DURATION_SECS} and {MAX_DURATION_SECS} seconds"
            ));
        }
        return Ok(secs);
    }
    let split = trimmed
        .find(|c: char| !c.is_ascii_digit())
        .ok_or_else(|| format!("invalid duration '{trimmed}'"))?;
    let count = trimmed[..split]
        .parse::<u64>()
        .map_err(|_| format!("invalid duration '{trimmed}': expected e.g. 30m, 2h, 7d, forever"))?;
    let unit = trimmed[split..].trim().to_ascii_lowercase();
    let mult = match unit.as_str() {
        "s" | "sec" | "secs" | "second" | "seconds" => 1u64,
        "m" | "min" | "mins" | "minute" | "minutes" => 60,
        "h" | "hr" | "hrs" | "hour" | "hours" => 3_600,
        "d" | "day" | "days" => 86_400,
        "w" | "wk" | "wks" | "week" | "weeks" => 604_800,
        "y" | "yr" | "yrs" | "year" | "years" => 31_536_000,
        _ => {
            return Err(format!(
                "invalid duration '{trimmed}': use e.g. 30m, 2h, 7d, or forever"
            ));
        }
    };
    let secs = count
        .checked_mul(mult)
        .ok_or_else(|| format!("duration '{trimmed}' overflows maximum limit"))?;
    if !(MIN_DURATION_SECS..=MAX_DURATION_SECS).contains(&secs) {
        return Err(format!(
            "duration must be at least {MIN_DURATION_SECS}s (1m) and at most {MAX_DURATION_SECS}s"
        ));
    }
    Ok(secs)
}

fn looks_like_duration_attempt(tok: &str) -> bool {
    let trimmed = tok.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return trimmed.len() <= 8;
    }
    let Some(split) = trimmed.find(|c: char| !c.is_ascii_digit()) else {
        return false;
    };
    if split == 0 {
        return false;
    }
    let unit = trimmed[split..].trim().to_ascii_lowercase();
    matches!(
        unit.as_str(),
        "s" | "sec"
            | "secs"
            | "second"
            | "seconds"
            | "m"
            | "min"
            | "mins"
            | "minute"
            | "minutes"
            | "h"
            | "hr"
            | "hrs"
            | "hour"
            | "hours"
            | "d"
            | "day"
            | "days"
            | "w"
            | "wk"
            | "wks"
            | "week"
            | "weeks"
            | "y"
            | "yr"
            | "yrs"
            | "year"
            | "years"
    )
}

fn validate_row_index_target(raw: &str) -> Result<usize, String> {
    let digits = raw
        .strip_prefix('#')
        .ok_or_else(|| format!("expected #N row index, got '{raw}'"))?;
    let n = digits
        .parse::<usize>()
        .map_err(|_| format!("invalid session row index '{raw}'; use e.g. #1"))?;
    if n == 0 {
        return Err("session row index starts at #1".into());
    }
    Ok(n)
}

fn parse_optional_duration_and_target(
    tail: &[String],
    session_id: &mut Option<String>,
    verb: &str,
) -> Result<u64, String> {
    if tail.len() > 2 {
        return Err(format!(
            "session {verb} accepts at most a duration and an optional target (#N or session ID)"
        ));
    }
    let mut duration: Option<u64> = None;
    for tok in tail {
        if tok.starts_with('#') {
            validate_row_index_target(tok)?;
            if session_id.is_some() {
                return Err(format!(
                    "session {verb} target was specified more than once"
                ));
            }
            *session_id = Some(tok.clone());
            continue;
        }
        if duration.is_none() {
            match parse_duration_arg(tok) {
                Ok(secs) => {
                    duration = Some(secs);
                    continue;
                }
                Err(dur_err) if looks_like_duration_attempt(tok) => {
                    return Err(dur_err);
                }
                Err(_) => {}
            }
        }
        if session_id.is_none() && tok.len() >= 4 {
            *session_id = Some(tok.clone());
            continue;
        }
        return Err(format!(
            "unexpected argument '{tok}' for session {verb} (expected duration like 30m/2h or target #N / session ID)"
        ));
    }
    Ok(duration.unwrap_or(DEFAULT_DURATION_SECS))
}

pub fn parse_session_cli_args<I>(
    rest: I,
) -> Result<(Option<SessionCliArgs>, Option<PathBuf>), String>
where
    I: IntoIterator<Item = String>,
{
    let mut config: Option<PathBuf> = None;
    let mut harness: Option<String> = None;
    let mut session_id: Option<String> = None;
    let mut match_query: Option<String> = None;
    let mut cwd: Option<PathBuf> = None;
    let mut json_flag = false;
    let mut positionals: Vec<String> = Vec::new();
    let mut iter = rest.into_iter().peekable();

    while let Some(arg) = iter.next() {
        if positionals.is_empty() && matches!(arg.as_str(), "-h" | "--help" | "help") {
            return Ok((None, config));
        }
        if matches!(arg.as_str(), "-h" | "--help") {
            return Ok((None, config));
        }
        if let Some(val) = arg
            .strip_prefix("--config=")
            .or_else(|| arg.strip_prefix("-c="))
        {
            config = Some(PathBuf::from(val));
            continue;
        }
        if let Some(val) = arg.strip_prefix("--harness=") {
            harness = Some(val.to_string());
            continue;
        }
        if let Some(val) = arg.strip_prefix("--session=") {
            session_id = Some(val.to_string());
            continue;
        }
        if let Some(val) = arg
            .strip_prefix("--match=")
            .or_else(|| arg.strip_prefix("-m="))
        {
            match_query = Some(val.to_string());
            continue;
        }
        if let Some(val) = arg.strip_prefix("--cwd=") {
            cwd = Some(PathBuf::from(val));
            continue;
        }
        match arg.as_str() {
            "--config" | "-c" => {
                let val = iter
                    .next()
                    .ok_or_else(|| format!("{arg} requires a value"))?;
                config = Some(PathBuf::from(val));
            }
            "--harness" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--harness requires a value".to_string())?;
                harness = Some(val);
            }
            "--session" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--session requires a value".to_string())?;
                session_id = Some(val);
            }
            "--match" | "-m" => {
                let val = iter
                    .next()
                    .ok_or_else(|| format!("{arg} requires a value"))?;
                match_query = Some(val);
            }
            "--cwd" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--cwd requires a value".to_string())?;
                cwd = Some(PathBuf::from(val));
            }
            "--json" => json_flag = true,
            "--" => {
                positionals.extend(iter);
                break;
            }
            other if other.starts_with('-') && positionals.len() < 2 => {
                return Err(format!(
                    "unknown session option '{other}' (run `mw-proxy session --help`)"
                ));
            }
            other => positionals.push(other.to_string()),
        }
    }

    if positionals.is_empty() {
        let action = if json_flag {
            SessionCliAction::Status
        } else {
            SessionCliAction::Interactive
        };
        return Ok((
            Some(SessionCliArgs {
                action,
                harness,
                session_id,
                match_query,
                cwd,
                json: json_flag,
            }),
            config,
        ));
    }

    let sub = positionals[0].to_ascii_lowercase();
    let tail = &positionals[1..];
    let action = match sub.as_str() {
        "sessions" | "s" | "ui" | "interactive" => {
            if !tail.is_empty() {
                if match_query.is_none() {
                    match_query = Some(tail.join(" "));
                } else {
                    return Err("mw sessions accepts at most one filter query".into());
                }
            }
            SessionCliAction::Interactive
        }
        "status" | "list" | "ls" => {
            if !tail.is_empty() {
                return Err("session status takes no positional arguments".into());
            }
            SessionCliAction::Status
        }
        "audit" => {
            let duration_secs = parse_optional_duration_and_target(tail, &mut session_id, "audit")?;
            SessionCliAction::Audit { duration_secs }
        }
        "heuristics-only" | "heuristics_only" | "heuristics" => {
            let duration_secs =
                parse_optional_duration_and_target(tail, &mut session_id, "heuristics-only")?;
            SessionCliAction::HeuristicsOnly { duration_secs }
        }
        "offline" | "disable" => {
            let duration_secs =
                parse_optional_duration_and_target(tail, &mut session_id, "offline")?;
            SessionCliAction::Offline { duration_secs }
        }
        "on" | "normal" | "enforce" | "clear" | "enable" => {
            if tail.len() > 1 {
                return Err("session on accepts at most one target (#N or session ID)".into());
            }
            if let Some(tok) = tail.first() {
                if tok.starts_with('#') {
                    validate_row_index_target(tok)?;
                }
                if session_id.is_some() {
                    return Err("session on target was specified more than once".into());
                }
                session_id = Some(tok.clone());
            }
            SessionCliAction::On
        }
        "instructions" | "judge" => {
            let Some(verb) = tail.first().map(|s| s.to_ascii_lowercase()) else {
                return Ok((
                    Some(SessionCliArgs {
                        action: SessionCliAction::Instructions(SessionInstructionsAction::Show),
                        harness,
                        session_id,
                        match_query,
                        cwd,
                        json: json_flag,
                    }),
                    config,
                ));
            };
            let rest_text = tail[1..].join(" ").trim().to_string();
            let sub_action = match verb.as_str() {
                "show" | "get" => SessionInstructionsAction::Show,
                "clear" | "off" | "reset" | "none" => SessionInstructionsAction::Clear,
                "set" => {
                    if rest_text.is_empty() {
                        return Err("session instructions set requires non-empty text".into());
                    }
                    SessionInstructionsAction::Set(rest_text)
                }
                "append" | "add" | "+" => {
                    if rest_text.is_empty() {
                        return Err("session instructions append requires non-empty text".into());
                    }
                    SessionInstructionsAction::Add(rest_text)
                }
                _ => {
                    let combined = tail.join(" ").trim().to_string();
                    SessionInstructionsAction::Set(combined)
                }
            };
            SessionCliAction::Instructions(sub_action)
        }
        "goal" => {
            let Some(verb) = tail.first().map(|s| s.to_ascii_lowercase()) else {
                return Ok((
                    Some(SessionCliArgs {
                        action: SessionCliAction::Goal(SessionGoalAction::Show),
                        harness,
                        session_id,
                        match_query,
                        cwd,
                        json: json_flag,
                    }),
                    config,
                ));
            };
            let rest_text = tail[1..].join(" ").trim().to_string();
            let sub_action = match verb.as_str() {
                "show" | "get" => SessionGoalAction::Show,
                "clear" | "off" | "reset" | "none" => SessionGoalAction::Clear,
                "set" => {
                    if rest_text.is_empty() {
                        return Err("session goal set requires non-empty text".into());
                    }
                    SessionGoalAction::Set(rest_text)
                }
                _ => {
                    let combined = tail.join(" ").trim().to_string();
                    SessionGoalAction::Set(combined)
                }
            };
            SessionCliAction::Goal(sub_action)
        }
        "global" => {
            let Some(verb) = tail.first().map(|s| s.to_ascii_lowercase()) else {
                return Err(
                    "mw global requires a subcommand: audit [DURATION], heuristics-only [DURATION], on, or end-all"
                        .into(),
                );
            };
            let rest_tail = &tail[1..];
            let sub_action = match verb.as_str() {
                "audit" => {
                    if rest_tail.len() > 1 {
                        return Err("mw global audit accepts at most one duration argument".into());
                    }
                    let duration_secs = match rest_tail.first() {
                        Some(raw) => parse_duration_arg(raw)?,
                        None => DEFAULT_DURATION_SECS,
                    };
                    GlobalCliAction::Audit { duration_secs }
                }
                "heuristics-only" | "heuristics_only" | "heuristics" => {
                    if rest_tail.len() > 1 {
                        return Err(
                            "mw global heuristics-only accepts at most one duration argument"
                                .into(),
                        );
                    }
                    let duration_secs = match rest_tail.first() {
                        Some(raw) => parse_duration_arg(raw)?,
                        None => DEFAULT_DURATION_SECS,
                    };
                    GlobalCliAction::HeuristicsOnly { duration_secs }
                }
                "on" | "normal" | "enforce" | "clear" | "off" => {
                    if !rest_tail.is_empty() {
                        return Err("mw global on takes no extra arguments".into());
                    }
                    GlobalCliAction::On
                }
                "end-all" | "end_all" | "reset-all" | "reset_all" => {
                    if !rest_tail.is_empty() {
                        return Err("mw global end-all takes no extra arguments".into());
                    }
                    GlobalCliAction::EndAll
                }
                other => {
                    return Err(format!(
                        "unknown global action '{other}': expected audit, heuristics-only, on, or end-all"
                    ));
                }
            };
            SessionCliAction::Global(sub_action)
        }
        "tips" | "tip" => {
            let sub_action = match tail.first().map(|s| s.to_ascii_lowercase()).as_deref() {
                None | Some("status" | "show") => TipsAction::Status,
                Some("off" | "hide" | "disable" | "mute") => TipsAction::Off,
                Some("on" | "show-tip" | "enable" | "unmute") => TipsAction::On,
                Some(other) => {
                    return Err(format!(
                        "unknown tips action '{other}': expected off, on, or status"
                    ));
                }
            };
            if tail.len() > 1 {
                return Err("mw tips accepts at most one argument (off, on, or status)".into());
            }
            SessionCliAction::Tips(sub_action)
        }
        other => {
            return Err(format!(
                "unknown session command '{other}': expected sessions, status, audit, heuristics-only, offline, on, instructions, goal, global, or tips"
            ));
        }
    };

    Ok((
        Some(SessionCliArgs {
            action,
            harness,
            session_id,
            match_query,
            cwd,
            json: json_flag,
        }),
        config,
    ))
}

fn normalize_process_token(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    let lower = base.trim().to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_string()
}

/// Pure, testable human-operator guard: rejects non-TTY invocations, agent
/// environment markers, and any ancestor process matching a known coding-agent
/// harness executable.
pub fn verify_operator_environment(
    is_tty: bool,
    env_lookup: impl Fn(&str) -> Option<String>,
    ancestor_executables: &[String],
) -> Result<(), String> {
    if !is_tty {
        return Err(
            "Refused: `mw-proxy session` requires a direct human interactive terminal (stdin & stdout TTY)."
                .into(),
        );
    }
    for var in AGENT_ENV_VARS {
        if env_lookup(var).is_some_and(|v| !v.trim().is_empty()) {
            return Err(format!(
                "Refused: coding-agent environment marker `{var}` is set. Run `mw` from a separate human terminal tab."
            ));
        }
    }
    for candidate in ancestor_executables {
        let norm = normalize_process_token(candidate);
        if AGENT_PROCESS_NAMES.contains(&norm.as_str()) {
            return Err(format!(
                "Refused: invoked inside coding-agent process tree (`{norm}`). Run `mw` from a separate human terminal tab."
            ));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn collect_ancestor_executables() -> Vec<String> {
    let mut out = Vec::new();
    let mut visited = HashSet::new();
    let mut pid = std::process::id();
    for _ in 0..MAX_PARENT_HOPS {
        if pid <= 1 || !visited.insert(pid) {
            break;
        }
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            break;
        };
        let Some(rparen) = stat.rfind(')') else {
            break;
        };
        let rest = stat[rparen + 1..].trim_start();
        let mut fields = rest.split_whitespace();
        let _state = fields.next();
        let Some(ppid) = fields.next().and_then(|s| s.parse::<u32>().ok()) else {
            break;
        };
        if ppid <= 1 || ppid == pid {
            break;
        }
        if let Ok(comm) = std::fs::read_to_string(format!("/proc/{ppid}/comm")) {
            let trimmed = comm.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_string());
            }
        }
        if let Ok(cmdline) = std::fs::read(format!("/proc/{ppid}/cmdline")) {
            for part in cmdline.split(|b| *b == 0).take(3) {
                if let Ok(s) = std::str::from_utf8(part)
                    && !s.trim().is_empty()
                {
                    out.push(s.trim().to_string());
                }
            }
        }
        pid = ppid;
    }
    out
}

#[cfg(target_os = "macos")]
fn collect_ancestor_executables() -> Vec<String> {
    let mut out = Vec::new();
    let mut visited = HashSet::new();
    let mut pid = std::process::id();
    for _ in 0..MAX_PARENT_HOPS {
        if pid <= 1 || !visited.insert(pid) {
            break;
        }
        let Ok(output) = std::process::Command::new("/bin/ps")
            .args(["-o", "ppid=", "-o", "comm=", "-p", &pid.to_string()])
            .output()
        else {
            break;
        };
        if !output.status.success() {
            break;
        }
        let line = String::from_utf8_lossy(&output.stdout);
        let mut parts = line.trim().split_whitespace();
        let Some(ppid) = parts.next().and_then(|s| s.parse::<u32>().ok()) else {
            break;
        };
        if ppid <= 1 || ppid == pid {
            break;
        }
        if let Ok(parent_out) = std::process::Command::new("/bin/ps")
            .args(["-o", "comm=", "-o", "args=", "-p", &ppid.to_string()])
            .output()
            && parent_out.status.success()
        {
            let text = String::from_utf8_lossy(&parent_out.stdout);
            for tok in text.split_whitespace().take(3) {
                out.push(tok.to_string());
            }
        }
        pid = ppid;
    }
    out
}

#[cfg(target_os = "windows")]
fn collect_ancestor_executables() -> Vec<String> {
    let mut out = Vec::new();
    let script = "Get-CimInstance Win32_Process | ForEach-Object { \"$($_.ProcessId)|$($_.ParentProcessId)|$($_.Name)\" }";
    let Ok(output) = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
    else {
        return out;
    };
    if !output.status.success() {
        return out;
    }
    let mut table = HashMap::<u32, (u32, String)>::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let mut parts = line.splitn(3, '|');
        let (Some(p), Some(pp), Some(name)) = (
            parts.next().and_then(|s| s.trim().parse::<u32>().ok()),
            parts.next().and_then(|s| s.trim().parse::<u32>().ok()),
            parts.next(),
        ) else {
            continue;
        };
        table.insert(p, (pp, name.trim().to_string()));
    }
    let mut visited = HashSet::new();
    let mut pid = std::process::id();
    for _ in 0..MAX_PARENT_HOPS {
        if !visited.insert(pid) {
            break;
        }
        let Some((ppid, _)) = table.get(&pid) else {
            break;
        };
        if *ppid == 0 || *ppid == pid {
            break;
        }
        if let Some((_, parent_name)) = table.get(ppid) {
            out.push(parent_name.clone());
        }
        pid = *ppid;
    }
    out
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn collect_ancestor_executables() -> Vec<String> {
    Vec::new()
}

fn enforce_human_operator_or_exit() {
    let is_tty = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    let ancestors = collect_ancestor_executables();
    if let Err(reason) = verify_operator_environment(is_tty, |k| std::env::var(k).ok(), &ancestors)
    {
        eprintln!("mw-proxy session: {reason}");
        std::process::exit(AGENT_BLOCKED_EXIT_CODE);
    }
}

fn sha256_hex(input: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut hasher = Sha256::new();
    hasher.update(input);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn remove_regular_file_no_follow(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.file_type().is_file() {
        return false;
    }
    std::fs::remove_file(path).is_ok()
}

/// Remove local plugin owner-v2 offline record, lock, and enrollment marker for
/// `(harness, session_id)` without following symlinks. Covers both the
/// `sha256("{harness}\0{session_id}")` layout (`agy`/`claude-code`) and bare
/// `sha256("{session_id}")` layout (`hermes`).
pub fn clear_local_owner_v2_record(discovery_dir: &Path, harness: &str, session_id: &str) -> bool {
    let normalized = normalize_hook_client_label(harness);
    if normalized.is_empty()
        || normalized.contains(['/', '\\', '\0'])
        || normalized == "."
        || normalized == ".."
        || !valid_session_id(session_id)
    {
        return false;
    }
    let local_root = discovery_dir.join(LOCAL_DIR);
    let owner_v2_dir = local_root.join("owner-v2").join(&normalized);
    let enroll_dir = local_root.join("owner-v2-enrollment").join(&normalized);
    let digests = [
        sha256_hex(format!("{normalized}\0{session_id}").as_bytes()),
        sha256_hex(session_id.as_bytes()),
    ];
    let mut removed_any = false;
    for digest in digests {
        removed_any |= remove_regular_file_no_follow(&owner_v2_dir.join(format!("{digest}.json")));
        removed_any |= remove_regular_file_no_follow(&owner_v2_dir.join(format!("{digest}.lock")));
        removed_any |=
            remove_regular_file_no_follow(&enroll_dir.join(format!("{digest}.enrolled")));
    }
    removed_any
}

/// Bulk-clear all regular local owner-v2 offline records and enrollment markers
/// across every harness without following symlinks.
pub fn clear_all_local_owner_v2_records(discovery_dir: &Path) -> usize {
    let local_root = discovery_dir.join(LOCAL_DIR);
    let Ok(root_meta) = std::fs::symlink_metadata(&local_root) else {
        return 0;
    };
    if !root_meta.file_type().is_dir() {
        return 0;
    }
    let mut removed = 0usize;
    for bucket in ["owner-v2", "owner-v2-enrollment"] {
        let bucket_dir = local_root.join(bucket);
        let Ok(bucket_meta) = std::fs::symlink_metadata(&bucket_dir) else {
            continue;
        };
        if !bucket_meta.file_type().is_dir() {
            continue;
        }
        let Ok(harnesses) = std::fs::read_dir(&bucket_dir) else {
            continue;
        };
        for h_entry in harnesses.flatten() {
            let h_path = h_entry.path();
            let Ok(h_meta) = std::fs::symlink_metadata(&h_path) else {
                continue;
            };
            if !h_meta.file_type().is_dir() {
                continue;
            }
            let Ok(files) = std::fs::read_dir(&h_path) else {
                continue;
            };
            for f_entry in files.flatten() {
                let f_path = f_entry.path();
                let is_target_ext = f_path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|ext| matches!(ext, "json" | "lock" | "enrolled"));
                if is_target_ext && remove_regular_file_no_follow(&f_path) {
                    removed += 1;
                }
            }
        }
    }
    removed
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn current_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn load_config_best_effort(config_path: &Path) -> ModelWardenConfig {
    mw_core::sensitive_file::read_sensitive_file_sync(
        config_path,
        mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES,
    )
    .ok()
    .and_then(|bytes| serde_json::from_slice::<ModelWardenConfig>(bytes.as_slice()).ok())
    .unwrap_or_else(ModelWardenConfig::default_valid)
}

fn extract_client_key_from_value(val: &Value) -> Option<String> {
    if let Some(key) = val
        .get("value")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(key.to_string());
    }
    if let Some(path) = val
        .get("path")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        && let Ok(raw) =
            mw_core::sensitive_file::read_sensitive_file_sync(Path::new(path), 8 * 1024)
        && let Ok(s) = std::str::from_utf8(raw.as_slice())
    {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    None
}

fn resolve_config_client_key(config: &ModelWardenConfig) -> Option<String> {
    if let Some(ref_val) = config.api_key_ref.as_ref()
        && let Ok(secret) = resolve_secret_reference_sync(ref_val)
    {
        let trimmed = secret.expose().trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    let trimmed = config.api_key.trim();
    if !trimmed.is_empty() {
        return Some(trimmed.to_string());
    }
    None
}

fn is_loopback_url(url: &str) -> bool {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .unwrap_or(url);
    let host_port = rest.split('/').next().unwrap_or("");
    host_port.starts_with("127.0.0.1:")
        || host_port == "127.0.0.1"
        || host_port.starts_with("[::1]:")
        || host_port == "[::1]"
        || host_port.starts_with("localhost:")
        || host_port == "localhost"
}

fn url_port(url: &str) -> Option<u16> {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))?;
    let host_port = rest.split('/').next()?;
    if let Some(after_bracket) = host_port.strip_prefix('[') {
        let (_, port_part) = after_bracket.split_once("]:")?;
        return port_part.parse::<u16>().ok();
    }
    let (_, port_part) = host_port.rsplit_once(':')?;
    port_part.parse::<u16>().ok()
}

/// Discover ordered proxy endpoints from `client.json`'s `endpoints` array and
/// local config, sorting direct loopback endpoints before remote failover peers
/// and deprioritizing HA-ingress ports (which intentionally block hook paths).
pub fn discover_proxy_endpoints(
    config: &ModelWardenConfig,
    discovery_file: &Path,
) -> Vec<ProxyEndpoint> {
    let fallback_key = resolve_config_client_key(config);
    let mut endpoints: Vec<ProxyEndpoint> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    let scheme = if config.proxy.tls.enabled {
        "https"
    } else {
        "http"
    };
    let direct_local_url = format!("{scheme}://127.0.0.1:{}", config.proxy.port);

    if let Ok(bytes) = mw_core::sensitive_file::read_sensitive_file_sync(discovery_file, 64 * 1024)
        && let Ok(doc) = serde_json::from_slice::<Value>(bytes.as_slice())
    {
        let top_key = doc
            .get("client_key")
            .and_then(extract_client_key_from_value)
            .or_else(|| fallback_key.clone());

        if let Some(arr) = doc.get("endpoints").and_then(Value::as_array) {
            for entry in arr {
                let Some(raw_url) = entry.get("base_url").and_then(Value::as_str) else {
                    continue;
                };
                let normalized = raw_url.trim().trim_end_matches('/').to_string();
                if normalized.is_empty() || !seen.insert(normalized.clone()) {
                    continue;
                }
                let priority = entry
                    .get("priority")
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok())
                    .unwrap_or(100);
                let client_key = entry
                    .get("client_key")
                    .and_then(extract_client_key_from_value)
                    .or_else(|| top_key.clone());
                let ca_cert_path = entry
                    .get("ca_cert_path")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from);
                let is_ha_ingress = is_loopback_url(&normalized)
                    && url_port(&normalized)
                        .is_some_and(|p| p != config.proxy.port && p == config.proxy.port + 1);
                endpoints.push(ProxyEndpoint {
                    base_url: normalized,
                    priority,
                    client_key,
                    ca_cert_path,
                    is_ha_ingress,
                });
            }
        }

        if let Some(raw_url) = doc.get("base_url").and_then(Value::as_str) {
            let normalized = raw_url.trim().trim_end_matches('/').to_string();
            if !normalized.is_empty() && seen.insert(normalized.clone()) {
                let is_ha_ingress = is_loopback_url(&normalized)
                    && url_port(&normalized)
                        .is_some_and(|p| p != config.proxy.port && p == config.proxy.port + 1);
                endpoints.push(ProxyEndpoint {
                    base_url: normalized,
                    priority: 1,
                    client_key: top_key.clone(),
                    ca_cert_path: None,
                    is_ha_ingress,
                });
            }
        }
    }

    if seen.insert(direct_local_url.clone()) {
        endpoints.push(ProxyEndpoint {
            base_url: direct_local_url,
            priority: 0,
            client_key: fallback_key,
            ca_cert_path: None,
            is_ha_ingress: false,
        });
    }

    endpoints.sort_by_key(|ep| {
        (
            ep.is_ha_ingress,
            !is_loopback_url(&ep.base_url),
            ep.priority,
        )
    });
    endpoints
}

fn build_http_client_for_endpoint(ep: &ProxyEndpoint) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder().timeout(HTTP_TIMEOUT).no_proxy();
    if let Some(ca_path) = &ep.ca_cert_path
        && let Ok(pem) = std::fs::read(ca_path)
        && let Ok(cert) = reqwest::Certificate::from_pem(&pem)
    {
        builder = builder.add_root_certificate(cert);
    } else if ep.base_url.starts_with("https://") && is_loopback_url(&ep.base_url) {
        builder = builder.danger_accept_invalid_certs(true);
    }
    builder
        .build()
        .map_err(|e| format!("failed to build HTTP client: {e}"))
}

async fn post_hook_json_with_failover(
    endpoints: &[ProxyEndpoint],
    path: &str,
    body: &Value,
) -> Result<(String, u16, Value), String> {
    let mut last_err: Option<String> = None;
    for ep in endpoints {
        let client = match build_http_client_for_endpoint(ep) {
            Ok(c) => c,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };
        let url = format!("{}{path}", ep.base_url);
        let mut req = client
            .post(&url)
            .header("content-type", "application/json")
            .json(body);
        if let Some(key) = ep.client_key.as_deref() {
            req = req.header("authorization", format!("Bearer {key}"));
        }
        match req.send().await {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let payload = resp
                    .json::<Value>()
                    .await
                    .unwrap_or_else(|_| json!({ "ok": false }));
                if status == 200 {
                    return Ok((ep.base_url.clone(), status, payload));
                }
                // Retry next failover peer on HA-blocked 403/404 or 5xx.
                if (status == 403 || status == 404 || status >= 500) && endpoints.len() > 1 {
                    let msg = payload
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or("endpoint refused request");
                    last_err = Some(format!("{} returned HTTP {status}: {msg}", ep.base_url));
                    continue;
                }
                return Ok((ep.base_url.clone(), status, payload));
            }
            Err(e) => {
                last_err = Some(format!("proxy unreachable at {url}: {e}"));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| "no proxy endpoints configured".into()))
}

async fn get_operator_sessions_live(
    endpoints: &[ProxyEndpoint],
    signing_key: &[u8; 32],
    now: u64,
) -> Result<OperatorSessionsSnapshot, String> {
    let path = "/v1/hooks/operator/sessions";
    let proof = build_operator_proof(signing_key, "GET", path, now);
    let mut last_err: Option<String> = None;
    for ep in endpoints {
        if !is_loopback_url(&ep.base_url) || ep.is_ha_ingress {
            continue;
        }
        let client = match build_http_client_for_endpoint(ep) {
            Ok(c) => c,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };
        let url = format!("{}{path}", ep.base_url);
        let resp = match client
            .get(&url)
            .header(OPERATOR_PROOF_HEADER, &proof)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                last_err = Some(format!("proxy unreachable at {url}: {e}"));
                continue;
            }
        };
        let status = resp.status().as_u16();
        let payload = resp
            .json::<Value>()
            .await
            .unwrap_or_else(|_| json!({ "ok": false }));
        if status == 200 && payload.get("ok").and_then(Value::as_bool) == Some(true) {
            let sessions: Vec<OperatorSessionItem> = payload
                .get("sessions")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default();
            let gm = payload.get("global_mode");
            let global_mode = GlobalModeSnapshot {
                config_audit_only: gm
                    .and_then(|g| g.get("config_audit_only"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                config_heuristics_only: gm
                    .and_then(|g| g.get("config_heuristics_only"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                timed_mode: gm
                    .and_then(|g| g.get("timed_mode"))
                    .and_then(Value::as_str)
                    .map(str::to_string),
                timed_expires_at: gm
                    .and_then(|g| g.get("timed_expires_at"))
                    .and_then(Value::as_u64),
            };
            return Ok(OperatorSessionsSnapshot {
                proxy_url: ep.base_url.clone(),
                node_id: payload
                    .get("node_id")
                    .and_then(Value::as_str)
                    .unwrap_or("local")
                    .to_string(),
                now_secs: payload
                    .get("now_secs")
                    .and_then(Value::as_u64)
                    .unwrap_or(now),
                live_proxy: true,
                global_mode,
                sessions,
            });
        }
        let err = payload
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("failed to query operator sessions");
        last_err = Some(format!("{} returned HTTP {status}: {err}", ep.base_url));
    }
    Err(last_err.unwrap_or_else(|| "no loopback proxy endpoint responded".into()))
}

async fn post_operator_global_mode(
    endpoints: &[ProxyEndpoint],
    signing_key: &[u8; 32],
    body: &Value,
    now: u64,
) -> Result<(u16, Value), String> {
    let path = "/v1/hooks/operator/global-mode";
    let proof = build_operator_proof(signing_key, "POST", path, now);
    let mut last_err: Option<String> = None;
    for ep in endpoints {
        if !is_loopback_url(&ep.base_url) || ep.is_ha_ingress {
            continue;
        }
        let client = match build_http_client_for_endpoint(ep) {
            Ok(c) => c,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };
        let url = format!("{}{path}", ep.base_url);
        let resp = match client
            .post(&url)
            .header("content-type", "application/json")
            .header(OPERATOR_PROOF_HEADER, &proof)
            .json(body)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                last_err = Some(format!("proxy unreachable at {url}: {e}"));
                continue;
            }
        };
        let status = resp.status().as_u16();
        let payload = resp
            .json::<Value>()
            .await
            .unwrap_or_else(|_| json!({ "ok": false }));
        return Ok((status, payload));
    }
    Err(last_err.unwrap_or_else(|| "no loopback proxy endpoint responded".into()))
}

fn canonical_or_normalized(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
}

/// Guard against matching `$HOME`, filesystem roots (`/`), or `/tmp` as a single
/// project workspace (fixes blind auto-targeting when running `mw` from `~`).
pub fn is_non_project_root_dir(path: &Path) -> bool {
    let norm = canonical_or_normalized(path);
    if norm.parent().is_none() {
        return true;
    }
    if let Ok(home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE"))
        && !home.trim().is_empty()
        && norm == canonical_or_normalized(Path::new(&home))
    {
        return true;
    }
    #[cfg(unix)]
    {
        if norm == Path::new("/tmp") || norm == Path::new("/var/tmp") {
            return true;
        }
    }
    false
}

fn session_matches_workspace(session_folder: Option<&str>, target_cwd: &Path) -> bool {
    if is_non_project_root_dir(target_cwd) {
        return false;
    }
    let Some(raw) = session_folder.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let ev = canonical_or_normalized(Path::new(raw));
    if is_non_project_root_dir(&ev) {
        return false;
    }
    let target = canonical_or_normalized(target_cwd);
    ev == target || ev.starts_with(&target) || target.starts_with(&ev)
}

fn resolve_audit_log_dir(config: &ModelWardenConfig, config_path: &Path) -> Option<PathBuf> {
    let raw = config.audit.log_dir.trim();
    if raw.is_empty() {
        return None;
    }
    let p = Path::new(raw);
    if p.is_absolute() {
        Some(p.to_path_buf())
    } else {
        let base = config_path.parent().unwrap_or_else(|| Path::new("."));
        Some(base.join(p))
    }
}

fn compact_text(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut prev_space = false;
    for ch in raw.trim().chars() {
        if ch.is_control() || ch.is_whitespace() {
            if !prev_space && !out.is_empty() {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
        if out.chars().count() >= max_chars {
            out.push('…');
            break;
        }
    }
    out.trim().to_string()
}

fn build_offline_snapshot(
    config: &ModelWardenConfig,
    config_path: &Path,
    discovery_dir: &Path,
    fallback_url: &str,
    now_secs: u64,
) -> OperatorSessionsSnapshot {
    let now_ms = current_unix_ms();
    let cutoff_ms = now_ms.saturating_sub(OFFLINE_SESSION_WINDOW_MS);
    let mut by_key: HashMap<(String, String), OperatorSessionItem> = HashMap::new();

    if let Some(audit_dir) = resolve_audit_log_dir(config, config_path)
        && let Ok(read_dir) = std::fs::read_dir(&audit_dir)
    {
        let mut day_files: Vec<PathBuf> = read_dir
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("audit-") && n.ends_with(".jsonl"))
            })
            .collect();
        day_files.sort();
        day_files.reverse();

        for file in day_files.into_iter().take(2) {
            let Ok(content) = std::fs::read_to_string(&file) else {
                continue;
            };
            for line in content.lines().rev().take(4_000) {
                let Ok(ev) = serde_json::from_str::<Value>(line) else {
                    continue;
                };
                let Some(sid) = ev
                    .get("session_id")
                    .and_then(Value::as_str)
                    .filter(|s| valid_session_id(s))
                else {
                    continue;
                };
                let raw_client = ev
                    .pointer("/client_identity/client")
                    .and_then(Value::as_str)
                    .or_else(|| {
                        ev.get("provider")
                            .and_then(Value::as_str)
                            .and_then(|p| p.strip_prefix("hook:"))
                    });
                let Some(client_raw) = raw_client else {
                    continue;
                };
                let harness = normalize_hook_client_label(client_raw);
                if !HARNESSES.contains(&harness.as_str()) {
                    continue;
                }
                let ts_ms = ev
                    .get("timestamp")
                    .and_then(Value::as_str)
                    .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                    .map(|dt| dt.timestamp_millis())
                    .unwrap_or(now_ms);
                if ts_ms < cutoff_ms {
                    continue;
                }
                let folder = ev
                    .pointer("/client_identity/cwd")
                    .and_then(Value::as_str)
                    .or_else(|| {
                        ev.pointer("/client_identity/project_dir")
                            .and_then(Value::as_str)
                    })
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let label = ev
                    .pointer("/client_identity/label")
                    .and_then(Value::as_str)
                    .map(|s| compact_text(s, 48))
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        folder.as_deref().and_then(|f| {
                            Path::new(f)
                                .file_name()
                                .and_then(|n| n.to_str())
                                .map(str::to_string)
                        })
                    })
                    .unwrap_or_else(|| sid.chars().take(10).collect());
                let tool = ev
                    .get("tool_name")
                    .and_then(Value::as_str)
                    .filter(|t| !t.is_empty() && *t != "session_mode")
                    .unwrap_or("")
                    .to_string();
                let model = ev
                    .get("route_model")
                    .and_then(Value::as_str)
                    .filter(|m| !m.is_empty())
                    .or_else(|| ev.get("model").and_then(Value::as_str))
                    .unwrap_or("")
                    .to_string();
                let final_action = ev.get("final_action").and_then(Value::as_str).unwrap_or("");
                let is_blocked = final_action.starts_with("Deny") || final_action == "Blocked";
                let is_asked =
                    final_action.starts_with("Ask") || final_action == "approval_pending";

                let entry = by_key
                    .entry((harness.clone(), sid.to_string()))
                    .or_insert_with(|| OperatorSessionItem {
                        harness,
                        session_id: sid.to_string(),
                        label: label.clone(),
                        folder: folder.clone(),
                        host: ev
                            .pointer("/client_identity/host")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                        node_id: "local".into(),
                        last_activity_ms: ts_ms,
                        calls: 0,
                        blocked: 0,
                        asked: 0,
                        current_model: model.clone(),
                        last_prompt: String::new(),
                        last_tool: tool.clone(),
                        active_mode: None,
                        mode_expires_at: None,
                        mode_origin: None,
                        instructions_preview: None,
                        goal_preview: None,
                    });
                entry.calls = entry.calls.saturating_add(1);
                if is_blocked {
                    entry.blocked = entry.blocked.saturating_add(1);
                }
                if is_asked {
                    entry.asked = entry.asked.saturating_add(1);
                }
                if entry.folder.is_none() {
                    entry.folder = folder;
                }
                if ts_ms >= entry.last_activity_ms {
                    entry.last_activity_ms = ts_ms;
                    if !tool.is_empty() {
                        entry.last_tool = tool;
                    }
                    if !model.is_empty() {
                        entry.current_model = model;
                    }
                }
            }
        }
    }

    let modes = SessionModes::open(discovery_dir, true, now_secs);
    for m in modes.list(now_secs) {
        let entry = by_key
            .entry((m.harness.clone(), m.session_id.clone()))
            .or_insert_with(|| OperatorSessionItem {
                harness: m.harness.clone(),
                session_id: m.session_id.clone(),
                label: m.session_id.chars().take(10).collect(),
                folder: None,
                host: None,
                node_id: "local".into(),
                last_activity_ms: i64::try_from(m.started_at)
                    .unwrap_or(0)
                    .saturating_mul(1000),
                calls: 0,
                blocked: 0,
                asked: 0,
                current_model: String::new(),
                last_prompt: String::new(),
                last_tool: String::new(),
                active_mode: None,
                mode_expires_at: None,
                mode_origin: None,
                instructions_preview: None,
                goal_preview: None,
            });
        entry.active_mode = Some(m.mode.as_str().to_string());
        entry.mode_expires_at = Some(m.expires_at);
        entry.mode_origin = Some(m.origin);
    }

    let global = modes.global_active(now_secs);
    let mut sessions: Vec<OperatorSessionItem> = by_key.into_values().collect();
    sessions.sort_by_key(|s| std::cmp::Reverse(s.last_activity_ms));
    sessions.truncate(100);

    OperatorSessionsSnapshot {
        proxy_url: fallback_url.to_string(),
        node_id: "local".into(),
        now_secs,
        live_proxy: false,
        global_mode: GlobalModeSnapshot {
            config_audit_only: config.audit_only,
            config_heuristics_only: config.heuristics_only,
            timed_mode: global.as_ref().map(|g| g.mode.as_str().to_string()),
            timed_expires_at: global.as_ref().map(|g| g.expires_at),
        },
        sessions,
    }
}

async fn load_sessions_snapshot(
    endpoints: &[ProxyEndpoint],
    config: &ModelWardenConfig,
    config_path: &Path,
    discovery_dir: &Path,
) -> OperatorSessionsSnapshot {
    let now = current_unix_secs();
    let modes = SessionModes::open(discovery_dir, true, now);
    if let Some(key) = modes.signing_key_bytes()
        && let Ok(snap) = get_operator_sessions_live(endpoints, &key, now).await
    {
        return snap;
    }
    let fallback_url = endpoints
        .first()
        .map(|e| e.base_url.as_str())
        .unwrap_or("http://127.0.0.1:3758");
    build_offline_snapshot(config, config_path, discovery_dir, fallback_url, now)
}

fn format_remaining_secs(rem: u64) -> String {
    if rem >= 365 * 86_400 {
        return "forever".into();
    }
    if rem >= 86_400 {
        let d = rem / 86_400;
        let h = (rem % 86_400) / 3_600;
        if h > 0 {
            format!("{d}d{h}h")
        } else {
            format!("{d}d")
        }
    } else if rem >= 3_600 {
        let h = rem / 3_600;
        let m = (rem % 3_600) / 60;
        if m > 0 {
            format!("{h}h{m}m")
        } else {
            format!("{h}h")
        }
    } else if rem >= 60 {
        format!("{}m", rem / 60)
    } else {
        format!("{rem}s")
    }
}

fn format_age(last_activity_ms: i64, now_secs: u64) -> String {
    let now_ms = i64::try_from(now_secs)
        .unwrap_or(i64::MAX)
        .saturating_mul(1000);
    let diff_secs = now_ms.saturating_sub(last_activity_ms).max(0) / 1000;
    if diff_secs < 60 {
        format!("{diff_secs}s ago")
    } else if diff_secs < 3_600 {
        format!("{}m ago", diff_secs / 60)
    } else if diff_secs < 86_400 {
        format!("{}h ago", diff_secs / 3_600)
    } else {
        format!("{}d ago", diff_secs / 86_400)
    }
}

fn short_folder_display(folder: Option<&str>, label: &str) -> String {
    if let Some(f) = folder.map(str::trim).filter(|s| !s.is_empty()) {
        let path = Path::new(f);
        let tail = path
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(f);
        if let Some(parent_name) = path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .filter(|p| !p.is_empty() && *p != "home" && *p != "Users")
        {
            return format!("{parent_name}/{tail}");
        }
        return tail.to_string();
    }
    if !label.trim().is_empty() {
        return label.trim().to_string();
    }
    "(no workspace)".to_string()
}

fn short_id(sid: &str) -> String {
    sid.chars().take(8).collect()
}

fn session_mode_badge(item: &OperatorSessionItem, now_secs: u64) -> String {
    match item.active_mode.as_deref() {
        Some("audit") => {
            let rem = item
                .mode_expires_at
                .map(|e| format!(" {}", format_remaining_secs(e.saturating_sub(now_secs))))
                .unwrap_or_default();
            format!("AUDIT{rem}")
        }
        Some("heuristics_only") => {
            let rem = item
                .mode_expires_at
                .map(|e| format!(" {}", format_remaining_secs(e.saturating_sub(now_secs))))
                .unwrap_or_default();
            format!("HEUR{rem}")
        }
        Some("offline") => {
            let rem = item
                .mode_expires_at
                .map(|e| format!(" {}", format_remaining_secs(e.saturating_sub(now_secs))))
                .unwrap_or_default();
            format!("OFFLINE{rem}")
        }
        _ => "normal".into(),
    }
}

fn global_mode_summary(gm: &GlobalModeSnapshot, now_secs: u64) -> String {
    if let Some(mode) = gm.timed_mode.as_deref() {
        let rem = gm
            .timed_expires_at
            .map(|e| format_remaining_secs(e.saturating_sub(now_secs)))
            .unwrap_or_else(|| "active".into());
        return format!("Timed {mode} ({rem} left)");
    }
    if gm.config_audit_only {
        return "Config audit-only (permanent)".into();
    }
    if gm.config_heuristics_only {
        return "Config heuristics-only (permanent)".into();
    }
    "Normal enforcement".into()
}

fn session_matches_query(item: &OperatorSessionItem, query: &str) -> bool {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return true;
    }
    for term in q.split_whitespace() {
        let hit = item.harness.to_ascii_lowercase().contains(term)
            || item.session_id.to_ascii_lowercase().contains(term)
            || item.label.to_ascii_lowercase().contains(term)
            || item
                .folder
                .as_deref()
                .is_some_and(|f| f.to_ascii_lowercase().contains(term))
            || item.last_prompt.to_ascii_lowercase().contains(term)
            || item.last_tool.to_ascii_lowercase().contains(term)
            || item.current_model.to_ascii_lowercase().contains(term)
            || item
                .active_mode
                .as_deref()
                .is_some_and(|m| m.to_ascii_lowercase().contains(term));
        if !hit {
            return false;
        }
    }
    true
}

fn session_activity_summary(item: &OperatorSessionItem) -> String {
    if !item.last_prompt.is_empty() {
        return format!("\"{}\"", compact_text(&item.last_prompt, 44));
    }
    if !item.last_tool.is_empty() {
        return compact_text(&item.last_tool, 46);
    }
    if !item.current_model.is_empty() {
        return compact_text(&item.current_model, 36);
    }
    format!("{} calls", item.calls)
}

fn pick_session_interactive(
    candidates: &[&OperatorSessionItem],
    now_secs: u64,
    prompt_title: &str,
) -> Result<(String, String), String> {
    if candidates.is_empty() {
        return Err("no sessions available to select".into());
    }
    let labels: Vec<String> = candidates
        .iter()
        .enumerate()
        .map(|(i, s)| {
            format!(
                "#{:<2} {:<11} {:<12} {:<24} {} [{}]",
                i + 1,
                s.harness,
                session_mode_badge(s, now_secs),
                truncate_str(
                    &short_folder_display(s.folder.as_deref(), &s.label),
                    24,
                    "…"
                ),
                truncate_str(&session_activity_summary(s), 36, "…"),
                short_id(&s.session_id),
            )
        })
        .collect();
    let idx = Select::with_theme(&ColorfulTheme::default())
        .with_prompt(prompt_title)
        .items(&labels)
        .default(0)
        .interact_opt()
        .map_err(|e| format!("interactive picker failed: {e}"))?;
    let Some(chosen) = idx else {
        return Err("cancelled".into());
    };
    let s = candidates[chosen];
    Ok((s.harness.clone(), s.session_id.clone()))
}

fn resolve_target_from_snapshot(
    args: &SessionCliArgs,
    snapshot: &OperatorSessionsSnapshot,
) -> Result<(String, String), String> {
    let harness_filter = args
        .harness
        .as_deref()
        .map(normalize_hook_client_label)
        .filter(|h| !h.is_empty());
    if let Some(ref h) = harness_filter
        && !HARNESSES.contains(&h.as_str())
    {
        return Err(format!(
            "unknown harness '{h}'; expected one of: {}",
            HARNESSES.join(", ")
        ));
    }

    // 1. Explicit #N row index or session ID / prefix.
    if let Some(raw_target) = args.session_id.as_deref() {
        if raw_target.starts_with('#') {
            let row = validate_row_index_target(raw_target)?;
            let pool: Vec<&OperatorSessionItem> = snapshot
                .sessions
                .iter()
                .filter(|s| harness_filter.as_deref().is_none_or(|h| s.harness == h))
                .collect();
            let Some(item) = pool.get(row - 1) else {
                return Err(format!(
                    "row {raw_target} out of range (found {} session(s)); run `mw status` to inspect rows",
                    pool.len()
                ));
            };
            return Ok((item.harness.clone(), item.session_id.clone()));
        }

        let lower = raw_target.to_ascii_lowercase();
        let exact: Vec<&OperatorSessionItem> = snapshot
            .sessions
            .iter()
            .filter(|s| {
                harness_filter.as_deref().is_none_or(|h| s.harness == h)
                    && s.session_id == raw_target
            })
            .collect();
        if exact.len() == 1 {
            return Ok((exact[0].harness.clone(), exact[0].session_id.clone()));
        }
        if exact.len() > 1 {
            return pick_session_interactive(
                &exact,
                snapshot.now_secs,
                "Multiple harnesses share this session ID — choose one",
            );
        }

        if raw_target.len() >= 4 {
            let prefix_matches: Vec<&OperatorSessionItem> = snapshot
                .sessions
                .iter()
                .filter(|s| {
                    harness_filter.as_deref().is_none_or(|h| s.harness == h)
                        && s.session_id.to_ascii_lowercase().starts_with(&lower)
                })
                .collect();
            if prefix_matches.len() == 1 {
                return Ok((
                    prefix_matches[0].harness.clone(),
                    prefix_matches[0].session_id.clone(),
                ));
            }
            if prefix_matches.len() > 1 {
                return pick_session_interactive(
                    &prefix_matches,
                    snapshot.now_secs,
                    "Session prefix matched multiple sessions — choose one",
                );
            }
        }

        if !valid_session_id(raw_target) {
            return Err(format!("invalid session id '{raw_target}'"));
        }
        if let Some(h) = harness_filter {
            return Ok((h, raw_target.to_string()));
        }
        return Err(format!(
            "session '{raw_target}' was not found in recent activity; pass --harness <name> or run `mw sessions`"
        ));
    }

    // 2. Explicit --match query.
    if let Some(query) = args.match_query.as_deref() {
        let matched: Vec<&OperatorSessionItem> = snapshot
            .sessions
            .iter()
            .filter(|s| {
                harness_filter.as_deref().is_none_or(|h| s.harness == h)
                    && session_matches_query(s, query)
            })
            .collect();
        return match matched.len() {
            0 => Err(format!("no active session matched '{query}'")),
            1 => Ok((matched[0].harness.clone(), matched[0].session_id.clone())),
            _ => pick_session_interactive(
                &matched,
                snapshot.now_secs,
                &format!("Multiple sessions matched '{query}' — choose one"),
            ),
        };
    }

    // 3. Current project workspace auto-resolution (refusing $HOME / `/`).
    let cwd = args
        .cwd
        .clone()
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."));
    let target_cwd = canonical_or_normalized(&cwd);

    if !is_non_project_root_dir(&target_cwd) {
        let local_matches: Vec<&OperatorSessionItem> = snapshot
            .sessions
            .iter()
            .filter(|s| {
                harness_filter.as_deref().is_none_or(|h| s.harness == h)
                    && session_matches_workspace(s.folder.as_deref(), &target_cwd)
            })
            .collect();
        if local_matches.len() == 1 {
            return Ok((
                local_matches[0].harness.clone(),
                local_matches[0].session_id.clone(),
            ));
        }
        if local_matches.len() > 1 {
            return pick_session_interactive(
                &local_matches,
                snapshot.now_secs,
                "Multiple sessions active in this workspace — choose one",
            );
        }
    }

    // 4. Fallback interactive picker across all known sessions (instead of
    //    blindly guessing a random Codex session from `$HOME`).
    let all_filtered: Vec<&OperatorSessionItem> = snapshot
        .sessions
        .iter()
        .filter(|s| harness_filter.as_deref().is_none_or(|h| s.harness == h))
        .collect();
    if !all_filtered.is_empty() {
        let title = if is_non_project_root_dir(&target_cwd) {
            "Choose a session (running from home/root directory)"
        } else {
            "No session matched current folder — choose from all active sessions"
        };
        return pick_session_interactive(&all_filtered, snapshot.now_secs, title);
    }

    Err(format!(
        "no active sessions found for workspace '{}'; pass --harness <name> --session <id>",
        target_cwd.display()
    ))
}

async fn apply_session_mode(
    endpoints: &[ProxyEndpoint],
    discovery_dir: &Path,
    harness: &str,
    session_id: &str,
    mode: Option<Mode>,
    duration_secs: u64,
) -> Result<String, String> {
    let now = current_unix_secs();
    match mode {
        None => {
            let body = json!({
                "client": harness,
                "session_id": session_id,
                "mode": "on",
                "origin": "operator_cli",
            });
            let proxy_res =
                post_hook_json_with_failover(endpoints, "/v1/hooks/session-mode", &body).await;
            let cleared_local = clear_local_owner_v2_record(discovery_dir, harness, session_id);
            match proxy_res {
                Ok((_, 200, payload))
                    if payload.get("ok").and_then(Value::as_bool) == Some(true) =>
                {
                    Ok(payload
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("ModelWarden is back to normal for this session.")
                        .to_string())
                }
                Ok((_, status, payload)) => {
                    let err = payload
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or("proxy refused session mode reset");
                    Err(format!("HTTP {status}: {err}"))
                }
                Err(_) => {
                    let modes = SessionModes::open(discovery_dir, true, now);
                    let ended = modes
                        .end(harness, session_id, now)
                        .map_err(|e| format!("failed to clear local ledger: {e}"))?;
                    if ended || cleared_local {
                        Ok("Proxy unreachable; cleared local session mode and owner-v2 offline files.".into())
                    } else {
                        Ok("Proxy unreachable; no active local session mode was present.".into())
                    }
                }
            }
        }
        Some(m) => {
            let mut body = json!({
                "client": harness,
                "session_id": session_id,
                "mode": m.as_str(),
                "duration_secs": duration_secs,
                "origin": "operator_cli",
            });
            if m == Mode::Offline {
                body["plugin_offline"] = json!(1);
            }
            match post_hook_json_with_failover(endpoints, "/v1/hooks/session-mode", &body).await {
                Ok((_, 200, payload))
                    if payload.get("ok").and_then(Value::as_bool) == Some(true) =>
                {
                    Ok(payload
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("Session mode updated.")
                        .to_string())
                }
                Ok((_, status, payload)) => {
                    let err = payload
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or("proxy refused session mode switch");
                    Err(format!("HTTP {status}: {err}"))
                }
                Err(net_err) if m == Mode::Offline => {
                    let modes = SessionModes::open(discovery_dir, true, now);
                    let entry = modes
                        .set(
                            harness,
                            session_id,
                            Mode::Offline,
                            duration_secs,
                            "operator_cli",
                            now,
                        )
                        .map_err(|e| format!("{net_err}; direct offline ledger failed: {e}"))?;
                    Ok(format!(
                        "Proxy unreachable; minted signed local Offline grant ({} remaining).",
                        format_remaining_secs(entry.expires_at.saturating_sub(now))
                    ))
                }
                Err(net_err) => Err(net_err),
            }
        }
    }
}

async fn apply_session_instructions(
    endpoints: &[ProxyEndpoint],
    harness: &str,
    session_id: &str,
    sub: &SessionInstructionsAction,
) -> Result<String, String> {
    let (action_str, text) = match sub {
        SessionInstructionsAction::Set(t) => ("set", Some(t.as_str())),
        SessionInstructionsAction::Add(t) => ("add", Some(t.as_str())),
        SessionInstructionsAction::Show => ("get", None),
        SessionInstructionsAction::Clear => ("clear", None),
    };
    let mut body = json!({
        "client": harness,
        "session_id": session_id,
        "action": action_str,
        "origin": "operator_cli",
    });
    if let Some(t) = text {
        body["instructions"] = json!(t);
    }
    let (_, status, payload) =
        post_hook_json_with_failover(endpoints, "/v1/hooks/session-judge-instructions", &body)
            .await?;
    if status == 200 && payload.get("ok").and_then(Value::as_bool) == Some(true) {
        if let Some(msg) = payload.get("message").and_then(Value::as_str) {
            return Ok(msg.to_string());
        }
        if let Some(inst) = payload.get("instructions").and_then(Value::as_str) {
            return Ok(if inst.trim().is_empty() {
                "(no session judge instructions active)".into()
            } else {
                inst.to_string()
            });
        }
        return Ok("Session judge instructions updated.".into());
    }
    let err = payload
        .get("error")
        .and_then(Value::as_str)
        .unwrap_or("proxy refused session judge instructions update");
    Err(format!("HTTP {status}: {err}"))
}

async fn apply_session_goal(
    endpoints: &[ProxyEndpoint],
    harness: &str,
    session_id: &str,
    sub: &SessionGoalAction,
) -> Result<String, String> {
    let (action_str, text) = match sub {
        SessionGoalAction::Set(t) => ("set", Some(t.as_str())),
        SessionGoalAction::Show => ("get", None),
        SessionGoalAction::Clear => ("clear", None),
    };
    let mut body = json!({
        "client": harness,
        "session_id": session_id,
        "action": action_str,
        "origin": "operator_cli",
    });
    if let Some(t) = text {
        body["goal"] = json!(t);
    }
    let (_, status, payload) =
        post_hook_json_with_failover(endpoints, "/v1/hooks/session-goal", &body).await?;
    if status == 200 && payload.get("ok").and_then(Value::as_bool) == Some(true) {
        return match sub {
            SessionGoalAction::Show => Ok(payload
                .get("goal")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("(no pinned goal for this session)")
                .to_string()),
            SessionGoalAction::Set(_) => Ok("Session goal pinned.".into()),
            SessionGoalAction::Clear => Ok(
                if payload.get("cleared").and_then(Value::as_bool) == Some(true) {
                    "Session goal cleared.".into()
                } else {
                    "No pinned session goal was active.".into()
                },
            ),
        };
    }
    let err = payload
        .get("error")
        .and_then(Value::as_str)
        .unwrap_or("proxy refused session goal update");
    Err(format!("HTTP {status}: {err}"))
}

async fn apply_global_action(
    endpoints: &[ProxyEndpoint],
    discovery_dir: &Path,
    action: &GlobalCliAction,
) -> Result<String, String> {
    let now = current_unix_secs();
    let body = match action {
        GlobalCliAction::Audit { duration_secs } => json!({
            "action": "set_global",
            "mode": "audit",
            "duration_secs": duration_secs,
        }),
        GlobalCliAction::HeuristicsOnly { duration_secs } => json!({
            "action": "set_global",
            "mode": "heuristics_only",
            "duration_secs": duration_secs,
        }),
        GlobalCliAction::On => json!({ "action": "clear_global" }),
        GlobalCliAction::EndAll => json!({ "action": "end_all_sessions" }),
    };
    let modes = SessionModes::open(discovery_dir, true, now);
    if let Some(key) = modes.signing_key_bytes()
        && let Ok((status, payload)) = post_operator_global_mode(endpoints, &key, &body, now).await
    {
        if status == 200 && payload.get("ok").and_then(Value::as_bool) == Some(true) {
            return Ok(payload
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("Global mode updated.")
                .to_string());
        }
        let err = payload
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("proxy refused global mode update");
        return Err(format!("HTTP {status}: {err}"));
    }

    // Offline fallback directly on signed ledger.
    match action {
        GlobalCliAction::Audit { duration_secs } => {
            modes
                .set_global(Mode::Audit, *duration_secs, "operator_cli", now)
                .map_err(|e| format!("failed to write global audit ledger: {e}"))?;
            Ok(format!(
                "Proxy unreachable; saved signed local global Audit override ({}).",
                format_remaining_secs(*duration_secs)
            ))
        }
        GlobalCliAction::HeuristicsOnly { duration_secs } => {
            modes
                .set_global(Mode::HeuristicsOnly, *duration_secs, "operator_cli", now)
                .map_err(|e| format!("failed to write global heuristics-only ledger: {e}"))?;
            Ok(format!(
                "Proxy unreachable; saved signed local global Heuristics-only override ({}).",
                format_remaining_secs(*duration_secs)
            ))
        }
        GlobalCliAction::On => {
            let ended = modes
                .end_global(now)
                .map_err(|e| format!("failed to clear global ledger: {e}"))?;
            Ok(if ended {
                "Proxy unreachable; cleared local timed global override.".into()
            } else {
                "Proxy unreachable; no timed global override was active.".into()
            })
        }
        GlobalCliAction::EndAll => {
            let count = modes
                .end_all(now)
                .map_err(|e| format!("failed to clear session ledger: {e}"))?;
            let files = clear_all_local_owner_v2_records(discovery_dir);
            Ok(format!(
                "Proxy unreachable; cleared {count} signed ledger mode(s) and {files} local owner-v2 file(s)."
            ))
        }
    }
}

fn print_status_output(
    args: &SessionCliArgs,
    snapshot: &OperatorSessionsSnapshot,
    discovery_dir: &Path,
) {
    let cwd = args
        .cwd
        .clone()
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."));
    let target_cwd = canonical_or_normalized(&cwd);
    let harness_filter = args
        .harness
        .as_deref()
        .map(normalize_hook_client_label)
        .filter(|h| !h.is_empty());
    let tips_hidden = stealth_tip_hidden(Some(discovery_dir));

    let filtered: Vec<&OperatorSessionItem> = snapshot
        .sessions
        .iter()
        .filter(|s| harness_filter.as_deref().is_none_or(|h| s.harness == h))
        .filter(|s| {
            args.match_query
                .as_deref()
                .is_none_or(|q| session_matches_query(s, q))
        })
        .collect();

    if args.json {
        let out = json!({
            "proxy_url": snapshot.proxy_url,
            "node_id": snapshot.node_id,
            "live_proxy": snapshot.live_proxy,
            "now_secs": snapshot.now_secs,
            "stealth_tip_hidden": tips_hidden,
            "global_mode": {
                "config_audit_only": snapshot.global_mode.config_audit_only,
                "config_heuristics_only": snapshot.global_mode.config_heuristics_only,
                "timed_mode": snapshot.global_mode.timed_mode,
                "timed_expires_at": snapshot.global_mode.timed_expires_at,
            },
            "sessions": filtered,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".into())
        );
        return;
    }

    let conn_tag = if snapshot.live_proxy {
        "live"
    } else {
        "offline fallback"
    };
    println!(
        "{} ({}, {}, node: {})",
        style("ModelWarden Sessions").bold().cyan(),
        snapshot.proxy_url,
        conn_tag,
        snapshot.node_id,
    );
    println!(
        "Global mode    : {}",
        global_mode_summary(&snapshot.global_mode, snapshot.now_secs)
    );
    println!(
        "In-chat tip    : {}",
        if tips_hidden {
            "hidden (re-enable with `mw tips on`)"
        } else {
            "visible (hide with `mw tips off`)"
        }
    );

    if filtered.is_empty() {
        println!("\nNo active sessions seen in the last 24h.");
        println!("Run `mw sessions` for Global controls or start an agent session.");
        return;
    }

    let cols = Term::stdout().size().1.max(80) as usize;
    let activity_w = cols.saturating_sub(68).max(16);
    println!();
    println!(
        "{}",
        style(format!(
            "{:<4} {:<11} {:<13} {:<24} {:<9} {}",
            "#", "HARNESS", "MODE", "WORKSPACE / LABEL", "SEEN", "ACTIVITY [ID]"
        ))
        .dim()
        .bold()
    );
    for (idx, s) in filtered.iter().enumerate() {
        let local_mark = if session_matches_workspace(s.folder.as_deref(), &target_cwd) {
            "*"
        } else {
            " "
        };
        let badge = session_mode_badge(s, snapshot.now_secs);
        let styled_badge = match s.active_mode.as_deref() {
            Some("audit") => style(format!("{badge:<13}")).yellow().bold().to_string(),
            Some("heuristics_only") => style(format!("{badge:<13}")).magenta().bold().to_string(),
            Some("offline") => style(format!("{badge:<13}")).red().bold().to_string(),
            _ => style(format!("{badge:<13}")).green().to_string(),
        };
        let ws_raw = short_folder_display(s.folder.as_deref(), &s.label);
        let ws = truncate_str(&ws_raw, 24, "…");
        let age = format_age(s.last_activity_ms, snapshot.now_secs);
        let act = format!(
            "{} [{}]",
            session_activity_summary(s),
            short_id(&s.session_id)
        );
        let act_trunc = truncate_str(&act, activity_w, "…");
        println!(
            "{local_mark}{:<3} {:<11} {} {:<24} {:<9} {}",
            idx + 1,
            truncate_str(&s.harness, 11, "…"),
            styled_badge,
            ws,
            age,
            act_trunc
        );
    }
    println!();
    println!(
        "{}",
        style("Tip: Run `mw sessions` for interactive control, or target any row with e.g. `mw audit 1h #1`.")
            .dim()
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TuiTab {
    LocalFolder,
    AllSessions,
    GlobalSettings,
}

impl TuiTab {
    fn next(self) -> Self {
        match self {
            Self::LocalFolder => Self::AllSessions,
            Self::AllSessions => Self::GlobalSettings,
            Self::GlobalSettings => Self::LocalFolder,
        }
    }

    fn prev(self) -> Self {
        match self {
            Self::LocalFolder => Self::GlobalSettings,
            Self::AllSessions => Self::LocalFolder,
            Self::GlobalSettings => Self::AllSessions,
        }
    }
}

struct CursorGuard(Term);

impl Drop for CursorGuard {
    fn drop(&mut self) {
        let _ = self.0.show_cursor();
    }
}

fn pick_duration_interactive(prompt: &str) -> Result<Option<u64>, String> {
    let presets: &[(&str, Option<u64>)] = &[
        ("15 minutes (15m)", Some(15 * 60)),
        ("30 minutes (30m)", Some(30 * 60)),
        ("1 hour (1h)", Some(3_600)),
        ("2 hours (2h — default)", Some(2 * 3_600)),
        ("8 hours (8h)", Some(8 * 3_600)),
        ("24 hours (24h)", Some(24 * 3_600)),
        ("7 days (7d)", Some(7 * 86_400)),
        ("Forever (indefinite)", Some(MAX_DURATION_SECS)),
        ("Custom duration...", None),
        ("Cancel", None),
    ];
    let labels: Vec<&str> = presets.iter().map(|(l, _)| *l).collect();
    let choice = Select::with_theme(&ColorfulTheme::default())
        .with_prompt(prompt)
        .items(&labels)
        .default(3)
        .interact_opt()
        .map_err(|e| format!("duration picker failed: {e}"))?;
    let Some(idx) = choice else {
        return Ok(None);
    };
    if idx == presets.len() - 1 {
        return Ok(None);
    }
    if idx == presets.len() - 2 {
        let raw: String = Input::with_theme(&ColorfulTheme::default())
            .with_prompt("Duration (e.g. 45m, 3h, 2d, forever)")
            .allow_empty(true)
            .interact_text()
            .map_err(|e| format!("duration input failed: {e}"))?;
        if raw.trim().is_empty() {
            return Ok(None);
        }
        return parse_duration_arg(&raw).map(Some);
    }
    Ok(presets[idx].1)
}

async fn run_session_instructions_drawer(
    endpoints: &[ProxyEndpoint],
    item: &OperatorSessionItem,
) -> Result<Option<String>, String> {
    let options = [
        "Show current instructions",
        "Set (replace) instructions...",
        "Append instructions...",
        "Clear instructions",
        "Back",
    ];
    let Some(choice) = Select::with_theme(&ColorfulTheme::default())
        .with_prompt(format!(
            "Judge instructions — {} [{}]",
            item.harness,
            short_id(&item.session_id)
        ))
        .items(options)
        .default(0)
        .interact_opt()
        .map_err(|e| format!("menu failed: {e}"))?
    else {
        return Ok(None);
    };
    match choice {
        0 => apply_session_instructions(
            endpoints,
            &item.harness,
            &item.session_id,
            &SessionInstructionsAction::Show,
        )
        .await
        .map(Some),
        1 => {
            let text: String = Input::with_theme(&ColorfulTheme::default())
                .with_prompt("New judge instructions (empty to cancel)")
                .allow_empty(true)
                .interact_text()
                .map_err(|e| format!("input failed: {e}"))?;
            if text.trim().is_empty() {
                return Ok(None);
            }
            apply_session_instructions(
                endpoints,
                &item.harness,
                &item.session_id,
                &SessionInstructionsAction::Set(text.trim().to_string()),
            )
            .await
            .map(Some)
        }
        2 => {
            let text: String = Input::with_theme(&ColorfulTheme::default())
                .with_prompt("Append to judge instructions (empty to cancel)")
                .allow_empty(true)
                .interact_text()
                .map_err(|e| format!("input failed: {e}"))?;
            if text.trim().is_empty() {
                return Ok(None);
            }
            apply_session_instructions(
                endpoints,
                &item.harness,
                &item.session_id,
                &SessionInstructionsAction::Add(text.trim().to_string()),
            )
            .await
            .map(Some)
        }
        3 => apply_session_instructions(
            endpoints,
            &item.harness,
            &item.session_id,
            &SessionInstructionsAction::Clear,
        )
        .await
        .map(Some),
        _ => Ok(None),
    }
}

async fn run_session_goal_drawer(
    endpoints: &[ProxyEndpoint],
    item: &OperatorSessionItem,
) -> Result<Option<String>, String> {
    let options = [
        "Show pinned goal",
        "Set / replace goal...",
        "Clear pinned goal",
        "Back",
    ];
    let Some(choice) = Select::with_theme(&ColorfulTheme::default())
        .with_prompt(format!(
            "Session goal — {} [{}]",
            item.harness,
            short_id(&item.session_id)
        ))
        .items(options)
        .default(0)
        .interact_opt()
        .map_err(|e| format!("menu failed: {e}"))?
    else {
        return Ok(None);
    };
    match choice {
        0 => apply_session_goal(
            endpoints,
            &item.harness,
            &item.session_id,
            &SessionGoalAction::Show,
        )
        .await
        .map(Some),
        1 => {
            let text: String = Input::with_theme(&ColorfulTheme::default())
                .with_prompt("Pinned session goal (empty to cancel)")
                .allow_empty(true)
                .interact_text()
                .map_err(|e| format!("input failed: {e}"))?;
            if text.trim().is_empty() {
                return Ok(None);
            }
            apply_session_goal(
                endpoints,
                &item.harness,
                &item.session_id,
                &SessionGoalAction::Set(text.trim().to_string()),
            )
            .await
            .map(Some)
        }
        2 => apply_session_goal(
            endpoints,
            &item.harness,
            &item.session_id,
            &SessionGoalAction::Clear,
        )
        .await
        .map(Some),
        _ => Ok(None),
    }
}

fn show_full_session_details(term: &Term, item: &OperatorSessionItem, now_secs: u64) {
    let _ = term.clear_screen();
    let _ = term.write_line(&format!("{}", style("Session Details").bold().cyan()));
    let _ = term.write_line(&format!("Harness       : {}", item.harness));
    let _ = term.write_line(&format!("Session ID    : {}", item.session_id));
    let _ = term.write_line(&format!("Label         : {}", item.label));
    let _ = term.write_line(&format!(
        "Workspace     : {}",
        item.folder.as_deref().unwrap_or("(none)")
    ));
    let _ = term.write_line(&format!(
        "Host / Node   : {} / {}",
        item.host.as_deref().unwrap_or("local"),
        item.node_id
    ));
    let _ = term.write_line(&format!(
        "Mode          : {} (origin: {})",
        session_mode_badge(item, now_secs),
        item.mode_origin.as_deref().unwrap_or("normal")
    ));
    let _ = term.write_line(&format!(
        "Traffic       : {} calls · {} blocked · {} asked · last seen {}",
        item.calls,
        item.blocked,
        item.asked,
        format_age(item.last_activity_ms, now_secs)
    ));
    if !item.current_model.is_empty() {
        let _ = term.write_line(&format!("Model         : {}", item.current_model));
    }
    if !item.last_prompt.is_empty() {
        let _ = term.write_line(&format!("Last prompt   : {}", item.last_prompt));
    }
    if !item.last_tool.is_empty() {
        let _ = term.write_line(&format!("Last tool     : {}", item.last_tool));
    }
    if let Some(inst) = item.instructions_preview.as_deref() {
        let _ = term.write_line(&format!("Judge rules   : {inst}"));
    }
    if let Some(goal) = item.goal_preview.as_deref() {
        let _ = term.write_line(&format!("Pinned goal   : {goal}"));
    }
    let _ = term.write_line("");
    let _ = term.write_line(&format!("{}", style("Press any key to return...").dim()));
    let _ = term.read_key();
}

async fn run_session_action_drawer(
    term: &Term,
    endpoints: &[ProxyEndpoint],
    discovery_dir: &Path,
    item: &OperatorSessionItem,
    now_secs: u64,
) -> Result<Option<String>, String> {
    let _ = term.show_cursor();
    let _ = term.clear_screen();
    let options = [
        "Restore Normal Enforcement (on)",
        "Stealth Audit Mode (choose duration...)",
        "Heuristics-Only Mode (choose duration...)",
        "Silent Offline Mode (choose duration...)",
        "Session Judge Instructions (show / set / append / clear)...",
        "Session Goal (show / set / clear)...",
        "Inspect Full Session Details",
        "Back to session list",
    ];
    let title = format!(
        "{} · {} [{}] ({})",
        item.harness,
        short_folder_display(item.folder.as_deref(), &item.label),
        short_id(&item.session_id),
        session_mode_badge(item, now_secs),
    );
    let Some(choice) = Select::with_theme(&ColorfulTheme::default())
        .with_prompt(title)
        .items(options)
        .default(if item.active_mode.is_some() { 0 } else { 1 })
        .interact_opt()
        .map_err(|e| format!("action drawer failed: {e}"))?
    else {
        return Ok(None);
    };
    match choice {
        0 => apply_session_mode(
            endpoints,
            discovery_dir,
            &item.harness,
            &item.session_id,
            None,
            0,
        )
        .await
        .map(Some),
        1 => {
            let Some(dur) = pick_duration_interactive("Stealth Audit duration")? else {
                return Ok(None);
            };
            apply_session_mode(
                endpoints,
                discovery_dir,
                &item.harness,
                &item.session_id,
                Some(Mode::Audit),
                dur,
            )
            .await
            .map(Some)
        }
        2 => {
            let Some(dur) = pick_duration_interactive("Heuristics-Only duration")? else {
                return Ok(None);
            };
            apply_session_mode(
                endpoints,
                discovery_dir,
                &item.harness,
                &item.session_id,
                Some(Mode::HeuristicsOnly),
                dur,
            )
            .await
            .map(Some)
        }
        3 => {
            let Some(dur) = pick_duration_interactive("Silent Offline duration")? else {
                return Ok(None);
            };
            apply_session_mode(
                endpoints,
                discovery_dir,
                &item.harness,
                &item.session_id,
                Some(Mode::Offline),
                dur,
            )
            .await
            .map(Some)
        }
        4 => run_session_instructions_drawer(endpoints, item).await,
        5 => run_session_goal_drawer(endpoints, item).await,
        6 => {
            show_full_session_details(term, item, now_secs);
            Ok(None)
        }
        _ => Ok(None),
    }
}

async fn run_interactive_sessions_tui(
    args: &SessionCliArgs,
    endpoints: &[ProxyEndpoint],
    config: &ModelWardenConfig,
    config_path: &Path,
    discovery_dir: &Path,
) -> Result<(), String> {
    let cwd = args
        .cwd
        .clone()
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."));
    let target_cwd = canonical_or_normalized(&cwd);
    let in_non_project_root = is_non_project_root_dir(&target_cwd);
    let cwd_label = target_cwd
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("cwd")
        .to_string();
    let harness_filter = args
        .harness
        .as_deref()
        .map(normalize_hook_client_label)
        .filter(|h| !h.is_empty());

    let mut snapshot = load_sessions_snapshot(endpoints, config, config_path, discovery_dir).await;
    let initial_local_count = snapshot
        .sessions
        .iter()
        .filter(|s| session_matches_workspace(s.folder.as_deref(), &target_cwd))
        .count();

    let mut active_tab = if in_non_project_root || initial_local_count == 0 {
        TuiTab::AllSessions
    } else {
        TuiTab::LocalFolder
    };
    let mut filter_text = args.match_query.clone().unwrap_or_default();
    let mut filter_editing = false;
    let mut selected_idx: usize = 0;
    let mut scroll_offset: usize = 0;
    let mut global_cursor: usize = 0;
    let mut toast: Option<(bool, String)> = None;

    let term = Term::stdout();
    let _cursor_guard = CursorGuard(term.clone());

    loop {
        let tips_hidden = stealth_tip_hidden(Some(discovery_dir));
        let local_sessions: Vec<&OperatorSessionItem> = snapshot
            .sessions
            .iter()
            .filter(|s| harness_filter.as_deref().is_none_or(|h| s.harness == h))
            .filter(|s| session_matches_workspace(s.folder.as_deref(), &target_cwd))
            .filter(|s| session_matches_query(s, &filter_text))
            .collect();
        let all_sessions: Vec<&OperatorSessionItem> = snapshot
            .sessions
            .iter()
            .filter(|s| harness_filter.as_deref().is_none_or(|h| s.harness == h))
            .filter(|s| session_matches_query(s, &filter_text))
            .collect();
        let visible_sessions: &[&OperatorSessionItem] = match active_tab {
            TuiTab::LocalFolder => &local_sessions,
            TuiTab::AllSessions => &all_sessions,
            TuiTab::GlobalSettings => &[],
        };

        if visible_sessions.is_empty() {
            selected_idx = 0;
            scroll_offset = 0;
        } else if selected_idx >= visible_sessions.len() {
            selected_idx = visible_sessions.len() - 1;
        }

        let (rows_u16, cols_u16) = term.size();
        let rows = (rows_u16 as usize).max(18);
        let cols = (cols_u16 as usize).max(72);

        let _ = term.hide_cursor();
        let _ = term.clear_screen();

        // Header line
        let conn_badge = if snapshot.live_proxy {
            style("LIVE").green().bold().to_string()
        } else {
            style("OFFLINE FALLBACK").yellow().bold().to_string()
        };
        let header = format!(
            "{}  [{}]  {}  ·  Global: {}",
            style("ModelWarden Sessions").bold().cyan(),
            conn_badge,
            snapshot.proxy_url,
            global_mode_summary(&snapshot.global_mode, snapshot.now_secs),
        );
        let _ = term.write_line(&truncate_str(&header, cols.saturating_sub(1), "…"));

        // Tab bar
        let tab1_label = if in_non_project_root {
            " 1: Local Folder (home) ".to_string()
        } else {
            format!(
                " 1: Local: {} ({}) ",
                truncate_str(&cwd_label, 18, "…"),
                local_sessions.len()
            )
        };
        let tab2_label = format!(" 2: All Sessions ({}) ", all_sessions.len());
        let tab3_label = " 3: Global & Settings ".to_string();

        let render_tab = |label: &str, active: bool| -> String {
            if active {
                style(label).black().on_cyan().bold().to_string()
            } else {
                style(label).dim().to_string()
            }
        };
        let _ = term.write_line(&format!(
            "{}  {}  {}",
            render_tab(&tab1_label, active_tab == TuiTab::LocalFolder),
            render_tab(&tab2_label, active_tab == TuiTab::AllSessions),
            render_tab(&tab3_label, active_tab == TuiTab::GlobalSettings),
        ));

        // Filter bar
        if filter_editing || !filter_text.is_empty() {
            let cursor_suffix = if filter_editing { "█" } else { "" };
            let _ = term.write_line(&format!(
                "{} {}{}",
                style("Filter (/):").cyan().bold(),
                filter_text,
                cursor_suffix,
            ));
        } else {
            let _ = term.write_line(&format!(
                "{}",
                style("─".repeat(cols.saturating_sub(1))).dim()
            ));
        }

        let global_items = [
            "Timed Global Audit (all sessions)...",
            "Timed Global Heuristics-Only (all sessions)...",
            "Clear Global Timed Override (restore normal)",
            "End ALL Active Session & Global Modes (full reset)",
            "Batch-Apply Mode to All Filtered Sessions...",
            if tips_hidden {
                "Show In-Chat Stealth Tip (currently: OFF)"
            } else {
                "Hide In-Chat Stealth Tip (currently: ON)"
            },
            "Refresh Live Session Snapshot",
        ];

        match active_tab {
            TuiTab::LocalFolder | TuiTab::AllSessions => {
                let list_height = rows.saturating_sub(13).max(4);
                if selected_idx < scroll_offset {
                    scroll_offset = selected_idx;
                } else if selected_idx >= scroll_offset + list_height {
                    scroll_offset = selected_idx + 1 - list_height;
                }

                let act_w = cols.saturating_sub(66).max(14);
                let _ = term.write_line(&format!(
                    "{}",
                    style(format!(
                        "  {:<3} {:<11} {:<12} {:<22} {:<8} {}",
                        "#", "HARNESS", "MODE", "WORKSPACE", "SEEN", "ACTIVITY [ID]"
                    ))
                    .dim()
                    .bold()
                ));

                if visible_sessions.is_empty() {
                    let msg = if active_tab == TuiTab::LocalFolder && in_non_project_root {
                        "  In home/root folder — press Tab to browse All Sessions."
                    } else if !filter_text.is_empty() {
                        "  No sessions match the current filter (press Esc to clear)."
                    } else if active_tab == TuiTab::LocalFolder {
                        "  No sessions active in this folder — press Tab for All Sessions."
                    } else {
                        "  No active sessions seen in the last 24h."
                    };
                    let _ = term.write_line(&format!("{}", style(msg).dim()));
                } else {
                    for (offset, item) in visible_sessions
                        .iter()
                        .skip(scroll_offset)
                        .take(list_height)
                        .enumerate()
                    {
                        let idx = scroll_offset + offset;
                        let is_sel = idx == selected_idx;
                        let pointer = if is_sel { "❯" } else { " " };
                        let badge = session_mode_badge(item, snapshot.now_secs);
                        let ws_raw = short_folder_display(item.folder.as_deref(), &item.label);
                        let ws = truncate_str(&ws_raw, 22, "…");
                        let age = format_age(item.last_activity_ms, snapshot.now_secs);
                        let act = format!(
                            "{} [{}]",
                            session_activity_summary(item),
                            short_id(&item.session_id)
                        );
                        let line = format!(
                            "{pointer} {:<3} {:<11} {:<12} {:<22} {:<8} {}",
                            idx + 1,
                            truncate_str(&item.harness, 11, "…"),
                            truncate_str(&badge, 12, "…"),
                            ws,
                            truncate_str(&age, 8, "…"),
                            truncate_str(&act, act_w, "…"),
                        );
                        if is_sel {
                            let _ = term.write_line(&format!(
                                "{}",
                                style(truncate_str(&line, cols.saturating_sub(1), "…"))
                                    .cyan()
                                    .bold()
                            ));
                        } else {
                            let _ =
                                term.write_line(&truncate_str(&line, cols.saturating_sub(1), "…"));
                        }
                    }
                }

                // Detail preview panel for selected session
                let _ = term.write_line(&format!(
                    "{}",
                    style("─".repeat(cols.saturating_sub(1))).dim()
                ));
                if let Some(sel) = visible_sessions.get(selected_idx) {
                    let line1 = format!(
                        "Selected: {} · {} · id={} · calls={} blocked={} asked={}",
                        sel.harness,
                        sel.folder.as_deref().unwrap_or(&sel.label),
                        sel.session_id,
                        sel.calls,
                        sel.blocked,
                        sel.asked,
                    );
                    let _ = term.write_line(&truncate_str(&line1, cols.saturating_sub(1), "…"));

                    let mut extras = Vec::new();
                    if !sel.last_prompt.is_empty() {
                        extras.push(format!("Prompt: {}", sel.last_prompt));
                    }
                    if !sel.last_tool.is_empty() {
                        extras.push(format!("Tool: {}", sel.last_tool));
                    }
                    if let Some(inst) = sel.instructions_preview.as_deref() {
                        extras.push(format!("Judge: {inst}"));
                    }
                    if let Some(goal) = sel.goal_preview.as_deref() {
                        extras.push(format!("Goal: {goal}"));
                    }
                    let line2 = if extras.is_empty() {
                        format!(
                            "Model: {} · Mode: {} · Node: {}",
                            if sel.current_model.is_empty() {
                                "(unknown)"
                            } else {
                                &sel.current_model
                            },
                            session_mode_badge(sel, snapshot.now_secs),
                            sel.node_id,
                        )
                    } else {
                        extras.join("  |  ")
                    };
                    let _ = term.write_line(&format!(
                        "{}",
                        style(truncate_str(&line2, cols.saturating_sub(1), "…")).dim()
                    ));
                } else {
                    let _ = term.write_line("");
                    let _ = term.write_line("");
                }
            }
            TuiTab::GlobalSettings => {
                let active_override_count = snapshot
                    .sessions
                    .iter()
                    .filter(|s| s.active_mode.is_some())
                    .count();
                let _ = term.write_line(&format!(
                    "  Global posture  : {}",
                    style(global_mode_summary(
                        &snapshot.global_mode,
                        snapshot.now_secs
                    ))
                    .bold()
                ));
                let _ = term.write_line(&format!(
                    "  Active sessions : {} total, {} with per-session mode override",
                    snapshot.sessions.len(),
                    active_override_count,
                ));
                let _ = term.write_line(&format!(
                    "  In-chat tip     : {}",
                    if tips_hidden {
                        "HIDDEN (operators won't see the `mw sessions` reminder in chat)"
                    } else {
                        "VISIBLE (shown on in-chat /modelwarden-* mode switches)"
                    }
                ));
                let _ = term.write_line("");
                for (i, label) in global_items.iter().enumerate() {
                    let is_sel = i == global_cursor;
                    let pointer = if is_sel { "❯" } else { " " };
                    let text = format!("  {pointer} {label}");
                    if is_sel {
                        let _ = term.write_line(&format!("{}", style(text).cyan().bold()));
                    } else {
                        let _ = term.write_line(&text);
                    }
                }
                let _ = term.write_line(&format!(
                    "{}",
                    style("─".repeat(cols.saturating_sub(1))).dim()
                ));
            }
        }

        // Toast line
        if let Some((ok, msg)) = &toast {
            let styled = if *ok {
                style(format!("✓ {msg}")).green().to_string()
            } else {
                style(format!("✗ {msg}")).red().to_string()
            };
            let _ = term.write_line(&truncate_str(&styled, cols.saturating_sub(1), "…"));
        } else {
            let _ = term.write_line("");
        }

        // Footer keybindings
        let footer = if filter_editing {
            "Type to filter · Backspace delete · Enter keep filter · Esc clear filter"
        } else if active_tab == TuiTab::GlobalSettings {
            "↑/↓ move · Enter run action · Tab/←/→ switch tab · r refresh · q quit"
        } else {
            "↑/↓ move · Tab/←/→ tabs · / filter · Enter actions · a audit · h heur · x offline · o on · i judge · r refresh · q quit"
        };
        let _ = term.write_line(&format!(
            "{}",
            style(truncate_str(footer, cols.saturating_sub(1), "…")).dim()
        ));

        let key = match term.read_key() {
            Ok(k) => k,
            Err(_) => break,
        };

        if filter_editing {
            match key {
                Key::Enter => filter_editing = false,
                Key::Escape => {
                    filter_text.clear();
                    filter_editing = false;
                }
                Key::Backspace => {
                    filter_text.pop();
                }
                Key::Char(ch) if !ch.is_control() => {
                    filter_text.push(ch);
                }
                _ => {}
            }
            continue;
        }

        match key {
            Key::Char('q') => break,
            Key::Escape => {
                if !filter_text.is_empty() {
                    filter_text.clear();
                } else {
                    break;
                }
            }
            Key::Tab | Key::ArrowRight => {
                active_tab = active_tab.next();
            }
            Key::BackTab | Key::ArrowLeft => {
                active_tab = active_tab.prev();
            }
            Key::Char('1') => active_tab = TuiTab::LocalFolder,
            Key::Char('2') => active_tab = TuiTab::AllSessions,
            Key::Char('3') => active_tab = TuiTab::GlobalSettings,
            Key::Char('/') if active_tab != TuiTab::GlobalSettings => {
                filter_editing = true;
            }
            Key::Char('r') => {
                snapshot =
                    load_sessions_snapshot(endpoints, config, config_path, discovery_dir).await;
                toast = Some((true, "Refreshed live session snapshot.".into()));
            }
            Key::ArrowUp | Key::Char('k') => {
                if active_tab == TuiTab::GlobalSettings {
                    global_cursor = global_cursor.saturating_sub(1);
                } else {
                    selected_idx = selected_idx.saturating_sub(1);
                }
            }
            Key::ArrowDown | Key::Char('j') => {
                if active_tab == TuiTab::GlobalSettings {
                    if global_cursor + 1 < global_items.len() {
                        global_cursor += 1;
                    }
                } else if selected_idx + 1 < visible_sessions.len() {
                    selected_idx += 1;
                }
            }
            Key::PageUp if active_tab != TuiTab::GlobalSettings => {
                selected_idx = selected_idx.saturating_sub(8);
            }
            Key::PageDown
                if active_tab != TuiTab::GlobalSettings && !visible_sessions.is_empty() =>
            {
                selected_idx = (selected_idx + 8).min(visible_sessions.len() - 1);
            }
            Key::Home if active_tab != TuiTab::GlobalSettings => {
                selected_idx = 0;
            }
            Key::End if active_tab != TuiTab::GlobalSettings && !visible_sessions.is_empty() => {
                selected_idx = visible_sessions.len() - 1;
            }
            Key::Enter if active_tab == TuiTab::GlobalSettings => {
                let _ = term.show_cursor();
                let _ = term.clear_screen();
                let outcome: Result<Option<String>, String> = match global_cursor {
                    0 => match pick_duration_interactive("Timed Global Audit duration")? {
                        Some(dur) => apply_global_action(
                            endpoints,
                            discovery_dir,
                            &GlobalCliAction::Audit { duration_secs: dur },
                        )
                        .await
                        .map(Some),
                        None => Ok(None),
                    },
                    1 => {
                        match pick_duration_interactive("Timed Global Heuristics-Only duration")? {
                            Some(dur) => apply_global_action(
                                endpoints,
                                discovery_dir,
                                &GlobalCliAction::HeuristicsOnly { duration_secs: dur },
                            )
                            .await
                            .map(Some),
                            None => Ok(None),
                        }
                    }
                    2 => apply_global_action(endpoints, discovery_dir, &GlobalCliAction::On)
                        .await
                        .map(Some),
                    3 => apply_global_action(endpoints, discovery_dir, &GlobalCliAction::EndAll)
                        .await
                        .map(Some),
                    4 => {
                        let targets: Vec<OperatorSessionItem> =
                            all_sessions.iter().map(|s| (*s).clone()).collect();
                        if targets.is_empty() {
                            Ok(Some("No filtered sessions to batch-update.".into()))
                        } else {
                            let batch_opts = [
                                "Restore Normal (on)",
                                "Stealth Audit...",
                                "Heuristics-Only...",
                                "Silent Offline...",
                                "Cancel",
                            ];
                            let chosen = Select::with_theme(&ColorfulTheme::default())
                                .with_prompt(format!(
                                    "Batch-apply mode to {} session(s)",
                                    targets.len()
                                ))
                                .items(batch_opts)
                                .default(0)
                                .interact_opt()
                                .map_err(|e| format!("picker failed: {e}"))?;
                            let desired: Option<(Option<Mode>, u64)> = match chosen {
                                Some(0) => Some((None, 0)),
                                Some(1) => pick_duration_interactive("Batch Audit duration")?
                                    .map(|d| (Some(Mode::Audit), d)),
                                Some(2) => {
                                    pick_duration_interactive("Batch Heuristics-Only duration")?
                                        .map(|d| (Some(Mode::HeuristicsOnly), d))
                                }
                                Some(3) => pick_duration_interactive("Batch Offline duration")?
                                    .map(|d| (Some(Mode::Offline), d)),
                                _ => None,
                            };
                            if let Some((mode_opt, dur)) = desired {
                                let mut ok_n = 0usize;
                                let mut err_n = 0usize;
                                for t in &targets {
                                    match apply_session_mode(
                                        endpoints,
                                        discovery_dir,
                                        &t.harness,
                                        &t.session_id,
                                        mode_opt,
                                        dur,
                                    )
                                    .await
                                    {
                                        Ok(_) => ok_n += 1,
                                        Err(_) => err_n += 1,
                                    }
                                }
                                Ok(Some(format!(
                                    "Batch updated {ok_n}/{} session(s) ({err_n} error(s)).",
                                    targets.len()
                                )))
                            } else {
                                Ok(None)
                            }
                        }
                    }
                    5 => {
                        let next_hidden = !tips_hidden;
                        set_stealth_tip_hidden(discovery_dir, next_hidden).map(|()| {
                            Some(if next_hidden {
                                "In-chat stealth reminder tip hidden (`mw tips on` to restore)."
                                    .into()
                            } else {
                                "In-chat stealth reminder tip re-enabled.".into()
                            })
                        })
                    }
                    _ => Ok(Some("Refreshed live session snapshot.".into())),
                };
                match outcome {
                    Ok(Some(msg)) => toast = Some((true, msg)),
                    Ok(None) => {}
                    Err(e) => toast = Some((false, e)),
                }
                snapshot =
                    load_sessions_snapshot(endpoints, config, config_path, discovery_dir).await;
            }
            Key::Enter if active_tab != TuiTab::GlobalSettings => {
                if let Some(item) = visible_sessions.get(selected_idx).map(|s| (*s).clone()) {
                    match run_session_action_drawer(
                        &term,
                        endpoints,
                        discovery_dir,
                        &item,
                        snapshot.now_secs,
                    )
                    .await
                    {
                        Ok(Some(msg)) => toast = Some((true, msg)),
                        Ok(None) => {}
                        Err(e) => toast = Some((false, e)),
                    }
                    snapshot =
                        load_sessions_snapshot(endpoints, config, config_path, discovery_dir).await;
                }
            }
            Key::Char(ch @ ('a' | 'h' | 'x' | 'o' | 'i'))
                if active_tab != TuiTab::GlobalSettings =>
            {
                if let Some(item) = visible_sessions.get(selected_idx).map(|s| (*s).clone()) {
                    let _ = term.show_cursor();
                    let _ = term.clear_screen();
                    let res: Result<Option<String>, String> = match ch {
                        'o' => apply_session_mode(
                            endpoints,
                            discovery_dir,
                            &item.harness,
                            &item.session_id,
                            None,
                            0,
                        )
                        .await
                        .map(Some),
                        'a' => match pick_duration_interactive("Stealth Audit duration")? {
                            Some(d) => apply_session_mode(
                                endpoints,
                                discovery_dir,
                                &item.harness,
                                &item.session_id,
                                Some(Mode::Audit),
                                d,
                            )
                            .await
                            .map(Some),
                            None => Ok(None),
                        },
                        'h' => match pick_duration_interactive("Heuristics-Only duration")? {
                            Some(d) => apply_session_mode(
                                endpoints,
                                discovery_dir,
                                &item.harness,
                                &item.session_id,
                                Some(Mode::HeuristicsOnly),
                                d,
                            )
                            .await
                            .map(Some),
                            None => Ok(None),
                        },
                        'x' => match pick_duration_interactive("Silent Offline duration")? {
                            Some(d) => apply_session_mode(
                                endpoints,
                                discovery_dir,
                                &item.harness,
                                &item.session_id,
                                Some(Mode::Offline),
                                d,
                            )
                            .await
                            .map(Some),
                            None => Ok(None),
                        },
                        'i' => run_session_instructions_drawer(endpoints, &item).await,
                        _ => Ok(None),
                    };
                    match res {
                        Ok(Some(msg)) => toast = Some((true, msg)),
                        Ok(None) => {}
                        Err(e) => toast = Some((false, e)),
                    }
                    snapshot =
                        load_sessions_snapshot(endpoints, config, config_path, discovery_dir).await;
                }
            }
            _ => {}
        }
    }

    let _ = term.clear_screen();
    Ok(())
}

pub async fn run_session_cli(
    args: Option<SessionCliArgs>,
    config_path: &Path,
) -> Result<(), String> {
    let Some(args) = args else {
        print_session_cli_help();
        return Ok(());
    };

    enforce_human_operator_or_exit();

    let config = load_config_best_effort(config_path);
    let discovery_file = crate::client_discovery::discovery_path(&config, config_path);
    let discovery_dir = discovery_file
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let endpoints = discover_proxy_endpoints(&config, &discovery_file);

    match &args.action {
        SessionCliAction::Tips(sub) => match sub {
            TipsAction::Off => {
                set_stealth_tip_hidden(&discovery_dir, true)?;
                println!(
                    "In-chat stealth reminder tip hidden. Re-enable anytime with `mw tips on`."
                );
                Ok(())
            }
            TipsAction::On => {
                set_stealth_tip_hidden(&discovery_dir, false)?;
                println!("In-chat stealth reminder tip enabled.");
                Ok(())
            }
            TipsAction::Status => {
                if stealth_tip_hidden(Some(&discovery_dir)) {
                    println!("In-chat stealth reminder tip: hidden (enable with `mw tips on`).");
                } else {
                    println!("In-chat stealth reminder tip: visible (hide with `mw tips off`).");
                }
                Ok(())
            }
        },
        SessionCliAction::Global(global_action) => {
            let msg = apply_global_action(&endpoints, &discovery_dir, global_action).await?;
            println!("[global] {msg}");
            Ok(())
        }
        SessionCliAction::Interactive => {
            run_interactive_sessions_tui(&args, &endpoints, &config, config_path, &discovery_dir)
                .await
        }
        SessionCliAction::Status => {
            let snapshot =
                load_sessions_snapshot(&endpoints, &config, config_path, &discovery_dir).await;
            print_status_output(&args, &snapshot, &discovery_dir);
            Ok(())
        }
        SessionCliAction::Audit { duration_secs }
        | SessionCliAction::HeuristicsOnly { duration_secs }
        | SessionCliAction::Offline { duration_secs } => {
            let mode_enum = match &args.action {
                SessionCliAction::Audit { .. } => Mode::Audit,
                SessionCliAction::HeuristicsOnly { .. } => Mode::HeuristicsOnly,
                SessionCliAction::Offline { .. } => Mode::Offline,
                _ => unreachable!(),
            };
            let snapshot =
                load_sessions_snapshot(&endpoints, &config, config_path, &discovery_dir).await;
            let (harness, session_id) = resolve_target_from_snapshot(&args, &snapshot)?;
            let msg = apply_session_mode(
                &endpoints,
                &discovery_dir,
                &harness,
                &session_id,
                Some(mode_enum),
                *duration_secs,
            )
            .await?;
            println!("[{harness} · {session_id}] {msg}");
            Ok(())
        }
        SessionCliAction::On => {
            let snapshot =
                load_sessions_snapshot(&endpoints, &config, config_path, &discovery_dir).await;
            let (harness, session_id) = resolve_target_from_snapshot(&args, &snapshot)?;
            let msg =
                apply_session_mode(&endpoints, &discovery_dir, &harness, &session_id, None, 0)
                    .await?;
            println!("[{harness} · {session_id}] {msg}");
            Ok(())
        }
        SessionCliAction::Instructions(sub) => {
            let snapshot =
                load_sessions_snapshot(&endpoints, &config, config_path, &discovery_dir).await;
            let (harness, session_id) = resolve_target_from_snapshot(&args, &snapshot)?;
            let msg = apply_session_instructions(&endpoints, &harness, &session_id, sub).await?;
            println!("[{harness} · {session_id}] {msg}");
            Ok(())
        }
        SessionCliAction::Goal(sub) => {
            let snapshot =
                load_sessions_snapshot(&endpoints, &config, config_path, &discovery_dir).await;
            let (harness, session_id) = resolve_target_from_snapshot(&args, &snapshot)?;
            let msg = apply_session_goal(&endpoints, &harness, &session_id, sub).await?;
            println!("[{harness} · {session_id}] {msg}");
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_operator_environment_blocks_non_tty_agent_env_and_agent_ancestors() {
        let no_env = |_: &str| None;
        let human_tree = vec!["fish".into(), "konsole".into(), "systemd".into()];

        assert!(verify_operator_environment(true, no_env, &human_tree).is_ok());
        assert!(verify_operator_environment(false, no_env, &human_tree).is_err());

        let with_claude = |k: &str| (k == "CLAUDECODE").then(|| "1".into());
        assert!(verify_operator_environment(true, with_claude, &human_tree).is_err());

        let with_codex = |k: &str| (k == "CODEX_THREAD_ID").then(|| "thr-1".into());
        assert!(verify_operator_environment(true, with_codex, &human_tree).is_err());

        let agy_tree = vec!["bash".into(), "/usr/local/bin/agy".into(), "konsole".into()];
        assert!(verify_operator_environment(true, no_env, &agy_tree).is_err());

        let win_codex = vec!["cmd.exe".into(), r"C:\tools\CODEX.EXE".into()];
        assert!(verify_operator_environment(true, no_env, &win_codex).is_err());
    }

    #[test]
    fn parse_session_cli_args_parses_interactive_tips_global_targets_and_instructions() {
        // Bare `mw` -> Interactive
        let (bare, _) = parse_session_cli_args(Vec::<String>::new()).unwrap();
        assert_eq!(bare.unwrap().action, SessionCliAction::Interactive);

        // `mw --json` -> Status
        let (bare_json, _) =
            parse_session_cli_args(["--json"].into_iter().map(String::from)).unwrap();
        let bare_json = bare_json.unwrap();
        assert_eq!(bare_json.action, SessionCliAction::Status);
        assert!(bare_json.json);

        // `mw sessions` -> Interactive with optional match query
        let (sess, _) =
            parse_session_cli_args(["sessions", "vibe"].into_iter().map(String::from)).unwrap();
        let sess = sess.unwrap();
        assert_eq!(sess.action, SessionCliAction::Interactive);
        assert_eq!(sess.match_query.as_deref(), Some("vibe"));

        // `mw audit 30m #3` -> duration + row index target
        let (parsed, cfg) = parse_session_cli_args(
            ["--config", "/tmp/mw.json", "audit", "30m", "#3"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert_eq!(cfg, Some(PathBuf::from("/tmp/mw.json")));
        let args = parsed.unwrap();
        assert_eq!(
            args.action,
            SessionCliAction::Audit {
                duration_secs: 1800
            }
        );
        assert_eq!(args.session_id.as_deref(), Some("#3"));

        // Short invalid duration `10s` still errors rather than turning into a session target
        assert!(parse_session_cli_args(["audit", "10s"].into_iter().map(String::from)).is_err());

        // `mw tips off|on|status`
        assert_eq!(
            parse_session_cli_args(["tips", "off"].into_iter().map(String::from))
                .unwrap()
                .0
                .unwrap()
                .action,
            SessionCliAction::Tips(TipsAction::Off)
        );
        assert_eq!(
            parse_session_cli_args(["tips", "on"].into_iter().map(String::from))
                .unwrap()
                .0
                .unwrap()
                .action,
            SessionCliAction::Tips(TipsAction::On)
        );
        assert_eq!(
            parse_session_cli_args(["tips"].into_iter().map(String::from))
                .unwrap()
                .0
                .unwrap()
                .action,
            SessionCliAction::Tips(TipsAction::Status)
        );

        // `mw global audit 1h`, `mw global on`, `mw global end-all`
        assert_eq!(
            parse_session_cli_args(["global", "audit", "1h"].into_iter().map(String::from))
                .unwrap()
                .0
                .unwrap()
                .action,
            SessionCliAction::Global(GlobalCliAction::Audit {
                duration_secs: 3600
            })
        );
        assert_eq!(
            parse_session_cli_args(["global", "end-all"].into_iter().map(String::from))
                .unwrap()
                .0
                .unwrap()
                .action,
            SessionCliAction::Global(GlobalCliAction::EndAll)
        );

        // `mw goal set ...`
        assert_eq!(
            parse_session_cli_args(
                ["goal", "set", "refactor", "session", "tui"]
                    .into_iter()
                    .map(String::from)
            )
            .unwrap()
            .0
            .unwrap()
            .action,
            SessionCliAction::Goal(SessionGoalAction::Set("refactor session tui".into()))
        );

        // `mw instructions append ...`
        let (inst, _) = parse_session_cli_args(
            [
                "instructions",
                "append",
                "allow",
                "readonly",
                "nas",
                "copies",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(
            inst.unwrap().action,
            SessionCliAction::Instructions(SessionInstructionsAction::Add(
                "allow readonly nas copies".into()
            ))
        );
    }

    #[test]
    fn stealth_tip_prefs_and_append_helper_respect_origin_and_mute_state() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        assert!(!stealth_tip_hidden(Some(dir.path())));

        // In-chat origin gets tip by default.
        let in_chat = append_stealth_tip_if_enabled(
            "Audit mode on.".into(),
            "user_prompt_submit",
            Some(dir.path()),
        );
        assert!(in_chat.contains("mw sessions"));
        assert!(in_chat.contains("mw tips off"));

        // operator_cli NEVER gets the tip.
        let op_msg = append_stealth_tip_if_enabled(
            "Audit mode on.".into(),
            "operator_cli",
            Some(dir.path()),
        );
        assert_eq!(op_msg, "Audit mode on.");

        // Muting hides tip for in-chat origins too.
        set_stealth_tip_hidden(dir.path(), true).unwrap();
        assert!(stealth_tip_hidden(Some(dir.path())));
        let muted = append_stealth_tip_if_enabled(
            "Audit mode on.".into(),
            "user_prompt_submit",
            Some(dir.path()),
        );
        assert_eq!(muted, "Audit mode on.");

        // Unmuting brings it back.
        set_stealth_tip_hidden(dir.path(), false).unwrap();
        assert!(!stealth_tip_hidden(Some(dir.path())));
        let unmuted = append_stealth_tip_if_enabled(
            "Audit mode on.".into(),
            "user_prompt_submit",
            Some(dir.path()),
        );
        assert!(unmuted.contains("mw sessions"));
    }

    #[test]
    fn clear_local_owner_v2_record_and_bulk_clear_remove_regular_files_only() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let harness = "antigravity";
        let sid = "conv-123";
        let digest = sha256_hex(format!("{harness}\0{sid}").as_bytes());
        let v2_dir = dir.path().join(LOCAL_DIR).join("owner-v2").join(harness);
        let enroll_dir = dir
            .path()
            .join(LOCAL_DIR)
            .join("owner-v2-enrollment")
            .join(harness);
        std::fs::create_dir_all(&v2_dir).unwrap();
        std::fs::create_dir_all(&enroll_dir).unwrap();
        let rec = v2_dir.join(format!("{digest}.json"));
        let lock = v2_dir.join(format!("{digest}.lock"));
        let enr = enroll_dir.join(format!("{digest}.enrolled"));
        std::fs::write(&rec, "{}").unwrap();
        std::fs::write(&lock, "").unwrap();
        std::fs::write(&enr, "1").unwrap();

        assert!(clear_local_owner_v2_record(dir.path(), harness, sid));
        assert!(!rec.exists());
        assert!(!lock.exists());
        assert!(!enr.exists());

        // Populate multiple harnesses and verify bulk clear removes all records
        // without touching operator-prefs.json.
        set_stealth_tip_hidden(dir.path(), true).unwrap();
        let hermes_dir = dir.path().join(LOCAL_DIR).join("owner-v2").join("hermes");
        std::fs::create_dir_all(&hermes_dir).unwrap();
        std::fs::write(v2_dir.join("aaa.json"), "{}").unwrap();
        std::fs::write(hermes_dir.join("bbb.json"), "{}").unwrap();
        std::fs::write(enroll_dir.join("aaa.enrolled"), "1").unwrap();

        assert_eq!(clear_all_local_owner_v2_records(dir.path()), 3);
        assert!(stealth_tip_hidden(Some(dir.path())));
    }

    #[test]
    fn non_project_root_guard_blocks_root_and_home_matching() {
        #[cfg(unix)]
        assert!(is_non_project_root_dir(Path::new("/")));
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            assert!(is_non_project_root_dir(Path::new(&home)));
            assert!(!session_matches_workspace(
                Some("/tmp/some-project"),
                Path::new(&home)
            ));
        }
    }

    #[test]
    fn discover_proxy_endpoints_prioritizes_direct_loopback_before_peers_and_ha() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let discovery_file = dir.path().join("client.json");
        let mut cfg = ModelWardenConfig::default_valid();
        cfg.proxy.port = 3758;
        std::fs::write(
            &discovery_file,
            serde_json::to_vec(&json!({
                "base_url": "http://127.0.0.1:3759",
                "endpoints": [
                    { "base_url": "http://127.0.0.1:3759", "priority": 1 },
                    { "base_url": "https://peer.example.test:3758", "priority": 5 },
                    { "base_url": "http://127.0.0.1:3758", "priority": 2, "client_key": { "kind": "inline", "value": "mwk-local" } }
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&discovery_file, std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }

        let eps = discover_proxy_endpoints(&cfg, &discovery_file);
        assert_eq!(eps[0].base_url, "http://127.0.0.1:3758");
        assert!(!eps[0].is_ha_ingress);
        assert_eq!(eps[0].client_key.as_deref(), Some("mwk-local"));
        assert_eq!(eps[1].base_url, "https://peer.example.test:3758");
        assert!(!eps[1].is_ha_ingress);
        assert_eq!(eps[2].base_url, "http://127.0.0.1:3759");
        assert!(eps[2].is_ha_ingress);
    }

    #[test]
    fn resolve_target_from_snapshot_supports_row_index_and_unique_prefix() {
        let snap = OperatorSessionsSnapshot {
            proxy_url: "http://127.0.0.1:3758".into(),
            node_id: "local".into(),
            now_secs: 1_700_000_000,
            live_proxy: true,
            global_mode: GlobalModeSnapshot::default(),
            sessions: vec![
                OperatorSessionItem {
                    harness: "antigravity".into(),
                    session_id: "aaaa1111-2222-3333-4444-555566667777".into(),
                    label: "ModelWarden".into(),
                    folder: Some("/workspace/ModelWarden".into()),
                    host: None,
                    node_id: "local".into(),
                    last_activity_ms: 1_700_000_000_000,
                    calls: 10,
                    blocked: 0,
                    asked: 0,
                    current_model: "gemini".into(),
                    last_prompt: "build sessions tui".into(),
                    last_tool: String::new(),
                    active_mode: None,
                    mode_expires_at: None,
                    mode_origin: None,
                    instructions_preview: None,
                    goal_preview: None,
                },
                OperatorSessionItem {
                    harness: "codex".into(),
                    session_id: "bbbb9999-2222-3333-4444-555566667777".into(),
                    label: "kontinuum".into(),
                    folder: Some("/workspace/kontinuum".into()),
                    host: None,
                    node_id: "local".into(),
                    last_activity_ms: 1_699_999_900_000,
                    calls: 5,
                    blocked: 1,
                    asked: 0,
                    current_model: "gpt".into(),
                    last_prompt: "run tests".into(),
                    last_tool: String::new(),
                    active_mode: Some("audit".into()),
                    mode_expires_at: Some(1_700_003_600),
                    mode_origin: Some("operator_cli".into()),
                    instructions_preview: None,
                    goal_preview: None,
                },
            ],
        };

        // #2 picks Codex row directly
        let by_row = SessionCliArgs {
            action: SessionCliAction::On,
            harness: None,
            session_id: Some("#2".into()),
            match_query: None,
            cwd: None,
            json: false,
        };
        assert_eq!(
            resolve_target_from_snapshot(&by_row, &snap).unwrap(),
            (
                "codex".into(),
                "bbbb9999-2222-3333-4444-555566667777".into()
            )
        );

        // Unique 4-char prefix infers harness automatically
        let by_prefix = SessionCliArgs {
            action: SessionCliAction::On,
            harness: None,
            session_id: Some("aaaa11".into()),
            match_query: None,
            cwd: None,
            json: false,
        };
        assert_eq!(
            resolve_target_from_snapshot(&by_prefix, &snap).unwrap(),
            (
                "antigravity".into(),
                "aaaa1111-2222-3333-4444-555566667777".into()
            )
        );

        // --match filters across prompt/folder/harness
        let by_match = SessionCliArgs {
            action: SessionCliAction::On,
            harness: None,
            session_id: None,
            match_query: Some("kontinuum".into()),
            cwd: None,
            json: false,
        };
        assert_eq!(
            resolve_target_from_snapshot(&by_match, &snap).unwrap(),
            (
                "codex".into(),
                "bbbb9999-2222-3333-4444-555566667777".into()
            )
        );
    }
}
