//! Out-of-band human-only CLI for ModelWarden per-session modes and judge
//! instructions (`mw-proxy session <status|audit|heuristics-only|offline|on|instructions>`).
//!
//! Security model (100% agent-invisible session controls):
//! 1. **Human TTY & anti-agent invocation guard (`exit 2`):** refuses to run
//!    whenever stdin or stdout is not an interactive terminal, whenever any known
//!    coding-agent harness environment variable is set, or whenever any ancestor
//!    process (up to 64 parent hops) matches a known coding-agent harness binary.
//!    Agents cannot invoke this CLI even during Audit or Offline mode.
//! 2. **Authenticated `"operator_cli"` origin:** sends requests directly to the
//!    running local proxy over loopback (`/v1/hooks/session-mode` and
//!    `/v1/hooks/session-judge-instructions`) without passing through any model
//!    transcript or prompt history.
//! 3. **Offline fallback:** when the local proxy is unreachable, `offline`, `on`,
//!    and `status` can inspect or update the private Ed25519-signed ledger
//!    (`mw_core::session_modes::SessionModes::open`) directly, and `on` cleans
//!    up both `session-mode-local/owner-v2/<harness>/<digest>.json` (+ `.lock`)
//!    and `session-mode-local/owner-v2-enrollment/<harness>/<digest>.enrolled`.

use std::collections::HashSet;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mw_core::config::{ModelWardenConfig, normalize_hook_client_label};
use mw_core::credentials::resolve_secret_reference_sync;
use mw_core::session_modes::{
    DEFAULT_DURATION_SECS, HARNESSES, LOCAL_DIR, MAX_DURATION_SECS, MIN_DURATION_SECS, Mode,
    SessionModes, valid_session_id,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Process exit code returned when an agent/non-TTY caller attempts to run
/// `mw-proxy session`.
pub const AGENT_BLOCKED_EXIT_CODE: i32 = 2;

const MAX_PARENT_HOPS: usize = 64;
const HTTP_TIMEOUT: Duration = Duration::from_secs(5);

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
pub enum SessionCliAction {
    Status,
    Audit { duration_secs: u64 },
    HeuristicsOnly { duration_secs: u64 },
    Offline { duration_secs: u64 },
    On,
    Instructions(SessionInstructionsAction),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionCliArgs {
    pub action: SessionCliAction,
    pub harness: Option<String>,
    pub session_id: Option<String>,
    pub cwd: Option<PathBuf>,
    pub json: bool,
}

pub fn print_session_cli_help() {
    println!(
        "\
ModelWarden Out-of-Band Session Control (human TTY only)

USAGE:
    mw-proxy [--config <PATH>] session <COMMAND> [OPTIONS]
    mw <COMMAND> [OPTIONS]

COMMANDS:
    status                                 Show active session modes and resolved session target
    audit [DURATION]                       Enable Stealth Audit mode (default: 2h)
    heuristics-only [DURATION]             Enable Heuristics-only mode (alias: heuristics)
    offline [DURATION]                     Enable signed Offline mode (default: 2h)
    on                                     Restore full enforcement (aliases: normal, enforce, clear)
    instructions <set|append|show|clear> [TEXT...]
                                           Manage per-session terminal judge instructions (alias: judge)

OPTIONS:
    --harness <NAME>                       Harness (antigravity, claude-code, codex, hermes, opencode, pi, pi-bolt, vibe, zcode)
    --session <ID>                         Explicit session ID (auto-detected from --cwd when omitted)
    --cwd <DIR>                            Workspace directory for session auto-resolution (default: current directory)
    --config, -c <PATH>                    Path to ModelWarden config.json
    --json                                 Emit JSON output (for status)
    -h, --help                             Show this help message

DURATION:
    Examples: 30m, 2h, 8h, 7d, forever, or integer seconds (>= 60).

SECURITY:
    Requires a direct human interactive terminal (stdin & stdout TTY) outside any
    coding-agent harness process tree or environment. Agent invocations exit 2."
    );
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

pub fn parse_session_cli_args<I>(
    rest: I,
) -> Result<(Option<SessionCliArgs>, Option<PathBuf>), String>
where
    I: IntoIterator<Item = String>,
{
    let mut config: Option<PathBuf> = None;
    let mut harness: Option<String> = None;
    let mut session_id: Option<String> = None;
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
        return Ok((
            Some(SessionCliArgs {
                action: SessionCliAction::Status,
                harness,
                session_id,
                cwd,
                json: json_flag,
            }),
            config,
        ));
    }

    let sub = positionals[0].to_ascii_lowercase();
    let tail = &positionals[1..];
    let action = match sub.as_str() {
        "status" => {
            if !tail.is_empty() {
                return Err("session status takes no positional arguments".into());
            }
            SessionCliAction::Status
        }
        "audit" => {
            if tail.len() > 1 {
                return Err("session audit accepts at most one optional duration argument".into());
            }
            let duration_secs = match tail.first() {
                Some(raw) => parse_duration_arg(raw)?,
                None => DEFAULT_DURATION_SECS,
            };
            SessionCliAction::Audit { duration_secs }
        }
        "heuristics-only" | "heuristics_only" | "heuristics" => {
            if tail.len() > 1 {
                return Err(
                    "session heuristics-only accepts at most one optional duration argument".into(),
                );
            }
            let duration_secs = match tail.first() {
                Some(raw) => parse_duration_arg(raw)?,
                None => DEFAULT_DURATION_SECS,
            };
            SessionCliAction::HeuristicsOnly { duration_secs }
        }
        "offline" | "disable" => {
            if tail.len() > 1 {
                return Err(
                    "session offline accepts at most one optional duration argument".into(),
                );
            }
            let duration_secs = match tail.first() {
                Some(raw) => parse_duration_arg(raw)?,
                None => DEFAULT_DURATION_SECS,
            };
            SessionCliAction::Offline { duration_secs }
        }
        "on" | "normal" | "enforce" | "clear" | "enable" => {
            if !tail.is_empty() {
                return Err("session on takes no positional arguments".into());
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
        other => {
            return Err(format!(
                "unknown session command '{other}': expected status, audit, heuristics-only, offline, on, or instructions"
            ));
        }
    };

    Ok((
        Some(SessionCliArgs {
            action,
            harness,
            session_id,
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
        // Format: `pid (comm) state ppid ...`; locate the LAST `)` because `comm` may contain spaces/parens.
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
    let mut table = std::collections::HashMap::<u32, (u32, String)>::new();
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

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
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

fn resolve_client_key(config: &ModelWardenConfig, discovery_file: &Path) -> Option<String> {
    if let Some(ref_val) = config.api_key_ref.as_ref()
        && let Ok(secret) = resolve_secret_reference_sync(ref_val)
    {
        let trimmed = secret.expose().trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    if let Ok(bytes) = mw_core::sensitive_file::read_sensitive_file_sync(discovery_file, 64 * 1024)
        && let Ok(doc) = serde_json::from_slice::<Value>(bytes.as_slice())
    {
        if let Some(key) = doc
            .pointer("/client_key/value")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(key.to_string());
        }
        if let Some(path) = doc
            .pointer("/client_key/path")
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
    }
    None
}

fn proxy_loopback_base_url(config: &ModelWardenConfig, discovery_file: &Path) -> String {
    if let Ok(bytes) = mw_core::sensitive_file::read_sensitive_file_sync(discovery_file, 64 * 1024)
        && let Ok(doc) = serde_json::from_slice::<Value>(bytes.as_slice())
        && let Some(url) = doc
            .get("base_url")
            .and_then(Value::as_str)
            .filter(|u| u.starts_with("http://127.0.0.1:") || u.starts_with("https://127.0.0.1:"))
    {
        return url.trim_end_matches('/').to_string();
    }
    let scheme = if config.proxy.tls.enabled {
        "https"
    } else {
        "http"
    };
    format!("{scheme}://127.0.0.1:{}", config.proxy.port)
}

fn canonical_or_normalized(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
}

fn paths_match_workspace(event_cwd: &str, target_cwd: &Path) -> bool {
    let trimmed = event_cwd.trim();
    if trimmed.is_empty() {
        return false;
    }
    let ev = canonical_or_normalized(Path::new(trimmed));
    ev == target_cwd || ev.starts_with(target_cwd) || target_cwd.starts_with(&ev)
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

fn discover_session_from_audit(
    audit_dir: &Path,
    target_cwd: &Path,
    harness_filter: Option<&str>,
) -> Option<(String, String)> {
    let Ok(read_dir) = std::fs::read_dir(audit_dir) else {
        return None;
    };
    let mut day_files: Vec<PathBuf> = read_dir
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| name.starts_with("audit-") && name.ends_with(".jsonl"))
        })
        .collect();
    day_files.sort();
    day_files.reverse();

    let mut best_cwd_match: Option<(String, String)> = None;
    let mut best_any: Option<(String, String)> = None;

    for file in day_files.into_iter().take(2) {
        let Ok(content) = std::fs::read_to_string(&file) else {
            continue;
        };
        for line in content.lines().rev().take(2_500) {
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
            let client = normalize_hook_client_label(client_raw);
            if !HARNESSES.contains(&client.as_str()) {
                continue;
            }
            if let Some(filter) = harness_filter
                && client != filter
            {
                continue;
            }
            let cwd_field = ev
                .pointer("/client_identity/cwd")
                .and_then(Value::as_str)
                .or_else(|| {
                    ev.pointer("/client_identity/project_dir")
                        .and_then(Value::as_str)
                });
            if let Some(ev_cwd) = cwd_field
                && paths_match_workspace(ev_cwd, target_cwd)
            {
                best_cwd_match = Some((client, sid.to_string()));
                break;
            }
            if best_any.is_none() {
                best_any = Some((client, sid.to_string()));
            }
        }
        if best_cwd_match.is_some() {
            break;
        }
    }
    best_cwd_match.or(best_any)
}

fn discover_session_from_active_modes(
    discovery_dir: &Path,
    harness_filter: Option<&str>,
    now: u64,
) -> Option<(String, String)> {
    let modes = SessionModes::open(discovery_dir, true, now);
    modes
        .list(now)
        .into_iter()
        .rev()
        .find(|entry| harness_filter.is_none_or(|f| entry.harness == f))
        .map(|entry| (entry.harness, entry.session_id))
}

fn resolve_target_session(
    args: &SessionCliArgs,
    config: &ModelWardenConfig,
    config_path: &Path,
    discovery_dir: &Path,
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

    if let Some(sid) = args.session_id.as_deref() {
        if !valid_session_id(sid) {
            return Err(format!("invalid session id '{sid}'"));
        }
        if let Some(h) = harness_filter {
            return Ok((h, sid.to_string()));
        }
        // Infer harness from active modes or recent audit events for this session_id.
        let now = current_unix_secs();
        if let Some((h, _)) = discover_session_from_active_modes(discovery_dir, None, now)
            .filter(|(_, active_sid)| active_sid == sid)
        {
            return Ok((h, sid.to_string()));
        }
        return Err("when specifying --session, also pass --harness <name>".into());
    }

    let cwd = args
        .cwd
        .clone()
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."));
    let target_cwd = canonical_or_normalized(&cwd);

    if let Some(audit_dir) = resolve_audit_log_dir(config, config_path)
        && let Some(found) =
            discover_session_from_audit(&audit_dir, &target_cwd, harness_filter.as_deref())
    {
        return Ok(found);
    }

    if let Some(found) = discover_session_from_active_modes(
        discovery_dir,
        harness_filter.as_deref(),
        current_unix_secs(),
    ) {
        return Ok(found);
    }

    Err(format!(
        "could not auto-detect an active session for workspace '{}'; pass --harness <name> --session <id>",
        target_cwd.display()
    ))
}

fn build_http_client(base_url: &str) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder().timeout(HTTP_TIMEOUT).no_proxy();
    if base_url.starts_with("https://127.0.0.1:") {
        builder = builder.danger_accept_invalid_certs(true);
    }
    builder
        .build()
        .map_err(|e| format!("failed to build HTTP client: {e}"))
}

async fn post_hook_json(
    base_url: &str,
    path: &str,
    client_key: Option<&str>,
    body: &Value,
) -> Result<(u16, Value), String> {
    let client = build_http_client(base_url)?;
    let url = format!("{base_url}{path}");
    let mut req = client
        .post(&url)
        .header("content-type", "application/json")
        .json(body);
    if let Some(key) = client_key {
        req = req.header("authorization", format!("Bearer {key}"));
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("proxy unreachable at {url}: {e}"))?;
    let status = resp.status().as_u16();
    let payload = resp
        .json::<Value>()
        .await
        .unwrap_or_else(|_| json!({ "ok": false }));
    Ok((status, payload))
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
    let base_url = proxy_loopback_base_url(&config, &discovery_file);
    let client_key = resolve_client_key(&config, &discovery_file);
    let now = current_unix_secs();

    match &args.action {
        SessionCliAction::Status => {
            let modes = SessionModes::open(&discovery_dir, true, now);
            let active = modes.list(now);
            let resolved = resolve_target_session(&args, &config, config_path, &discovery_dir).ok();
            if args.json {
                let out = json!({
                    "proxy_url": base_url,
                    "resolved_target": resolved.as_ref().map(|(h, s)| json!({ "harness": h, "session_id": s })),
                    "active_modes": active.iter().map(|e| json!({
                        "harness": e.harness,
                        "session_id": e.session_id,
                        "mode": e.mode.as_str(),
                        "started_at": e.started_at,
                        "expires_at": e.expires_at,
                        "origin": e.origin,
                    })).collect::<Vec<_>>(),
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".into())
                );
                return Ok(());
            }
            println!("ModelWarden Session Status ({base_url})");
            match resolved {
                Some((h, s)) => println!("Target session : {h} · {s}"),
                None => println!("Target session : (none auto-detected for current directory)"),
            }
            if active.is_empty() {
                println!("Active modes   : none (full enforcement active)");
            } else {
                println!("Active modes   :");
                for entry in active {
                    let rem = entry.expires_at.saturating_sub(now);
                    println!(
                        "  - {} · {} => {} ({}s remaining, origin: {})",
                        entry.harness,
                        entry.session_id,
                        entry.mode.as_str(),
                        rem,
                        entry.origin
                    );
                }
            }
            Ok(())
        }
        SessionCliAction::Audit { duration_secs }
        | SessionCliAction::HeuristicsOnly { duration_secs }
        | SessionCliAction::Offline { duration_secs } => {
            let (mode_str, mode_enum) = match &args.action {
                SessionCliAction::Audit { .. } => ("audit", Mode::Audit),
                SessionCliAction::HeuristicsOnly { .. } => {
                    ("heuristics_only", Mode::HeuristicsOnly)
                }
                SessionCliAction::Offline { .. } => ("offline", Mode::Offline),
                _ => unreachable!(),
            };
            let (harness, session_id) =
                resolve_target_session(&args, &config, config_path, &discovery_dir)?;
            let mut body = json!({
                "client": harness,
                "session_id": session_id,
                "mode": mode_str,
                "duration_secs": duration_secs,
                "origin": "operator_cli",
            });
            if mode_enum == Mode::Offline {
                body["plugin_offline"] = json!(1);
            }
            match post_hook_json(
                &base_url,
                "/v1/hooks/session-mode",
                client_key.as_deref(),
                &body,
            )
            .await
            {
                Ok((200, payload)) if payload.get("ok").and_then(Value::as_bool) == Some(true) => {
                    let msg = payload
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("Session mode updated.");
                    println!("[{harness} · {session_id}] {msg}");
                    Ok(())
                }
                Ok((status, payload)) => {
                    let err = payload
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or("proxy refused session mode switch");
                    Err(format!("HTTP {status}: {err}"))
                }
                Err(net_err) if mode_enum == Mode::Offline => {
                    // Proxy unreachable fallback: mint a signed Ed25519 Offline grant directly.
                    let modes = SessionModes::open(&discovery_dir, true, now);
                    let entry = modes
                        .set(
                            &harness,
                            &session_id,
                            Mode::Offline,
                            *duration_secs,
                            "operator_cli",
                            now,
                        )
                        .map_err(|e| format!("{net_err}; direct offline ledger failed: {e}"))?;
                    println!(
                        "[{harness} · {session_id}] Proxy unreachable; minted signed local Offline grant (expires_at={}).",
                        entry.expires_at
                    );
                    Ok(())
                }
                Err(net_err) => Err(net_err),
            }
        }
        SessionCliAction::On => {
            let (harness, session_id) =
                resolve_target_session(&args, &config, config_path, &discovery_dir)?;
            let body = json!({
                "client": harness,
                "session_id": session_id,
                "mode": "on",
                "origin": "operator_cli",
            });
            let proxy_res = post_hook_json(
                &base_url,
                "/v1/hooks/session-mode",
                client_key.as_deref(),
                &body,
            )
            .await;
            let cleared_local = clear_local_owner_v2_record(&discovery_dir, &harness, &session_id);
            match proxy_res {
                Ok((200, payload)) if payload.get("ok").and_then(Value::as_bool) == Some(true) => {
                    let msg = payload
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("ModelWarden is back to normal for this session.");
                    println!("[{harness} · {session_id}] {msg}");
                    Ok(())
                }
                Ok((status, payload)) => {
                    let err = payload
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or("proxy refused session mode reset");
                    Err(format!("HTTP {status}: {err}"))
                }
                Err(_) => {
                    let modes = SessionModes::open(&discovery_dir, true, now);
                    let ended = modes
                        .end(&harness, &session_id, now)
                        .map_err(|e| format!("failed to clear local ledger: {e}"))?;
                    if ended || cleared_local {
                        println!(
                            "[{harness} · {session_id}] Proxy unreachable; cleared local session mode and owner-v2 offline files."
                        );
                    } else {
                        println!(
                            "[{harness} · {session_id}] Proxy unreachable; no active local session mode was present."
                        );
                    }
                    Ok(())
                }
            }
        }
        SessionCliAction::Instructions(sub) => {
            let (harness, session_id) =
                resolve_target_session(&args, &config, config_path, &discovery_dir)?;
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
            let (status, payload) = post_hook_json(
                &base_url,
                "/v1/hooks/session-judge-instructions",
                client_key.as_deref(),
                &body,
            )
            .await?;
            if status == 200 && payload.get("ok").and_then(Value::as_bool) == Some(true) {
                if let Some(msg) = payload.get("message").and_then(Value::as_str) {
                    println!("[{harness} · {session_id}] {msg}");
                } else if let Some(inst) = payload.get("instructions").and_then(Value::as_str) {
                    println!("[{harness} · {session_id}] {inst}");
                } else {
                    println!("[{harness} · {session_id}] Session judge instructions updated.");
                }
                Ok(())
            } else {
                let err = payload
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("proxy refused session judge instructions update");
                Err(format!("HTTP {status}: {err}"))
            }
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
    fn parse_session_cli_args_parses_all_modes_durations_and_instructions() {
        let (parsed, cfg) = parse_session_cli_args(
            [
                "--config",
                "/tmp/mw.json",
                "audit",
                "30m",
                "--harness",
                "codex",
                "--session",
                "sess-1",
            ]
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
        assert_eq!(args.harness.as_deref(), Some("codex"));
        assert_eq!(args.session_id.as_deref(), Some("sess-1"));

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
    fn clear_local_owner_v2_record_removes_both_record_and_enrollment() {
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
    }
}
