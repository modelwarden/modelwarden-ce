//! Interactive and non-interactive `mw-proxy init` wizard backed by
//! `mw_core::config::presets`.
//!
//! Safety invariants:
//! - Never overwrites an existing config file unless `--force` is passed.
//! - When overwriting with `--force`, writes a timestamped `.pre-init-<ts>.bak`
//!   backup (mode `0600`) before replacing atomically (mode `0600`).
//! - Defaults interactive Enter choices to `recommended` (and `Group 1 -> n`
//!   cleanly disables all file-content and tool-output reading).
//! - Non-interactive mode (`--non-interactive` or stdin EOF) applies `--preset`
//!   (defaulting to `recommended`).

use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

use mw_core::config::heuristics::{PatternTier, UnjudgedFlagAction};
use mw_core::config::{
    HookOutputRedactionFailPolicy, HookOutputRedactionMode, MAX_SESSION_INSTRUCTIONS_IDLE_TTL_SECS,
    MIN_SESSION_INSTRUCTIONS_IDLE_TTL_SECS, ModelWardenConfig, PresetId, PresetValues,
    apply_group_patch, apply_preset, snapshot_preset_values, validate_config,
};
use mw_core::file_leases::FileLeaseMode;

/// Parsed options for `mw-proxy init`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitOptions {
    pub config_path: PathBuf,
    pub preset: Option<PresetId>,
    pub non_interactive: bool,
    pub force: bool,
}

/// Group-level interactive selection for `Group N (<title>) -> [A]ll / [n]one / [e]xpand`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupChoice {
    All,
    None,
    Expand,
}

/// Parse a group prompt response. Empty input defaults to `GroupChoice::None`.
pub fn parse_group_choice(input: &str) -> Result<GroupChoice, String> {
    match input.trim().to_ascii_lowercase().as_str() {
        "" | "n" | "none" => Ok(GroupChoice::None),
        "a" | "all" => Ok(GroupChoice::All),
        "e" | "expand" => Ok(GroupChoice::Expand),
        other => Err(format!(
            "invalid choice '{other}': enter A (all), n (none, default), or e (expand)"
        )),
    }
}

/// Apply group-level `All` or `None` values onto `values`.
fn apply_group_bulk(group_id: &str, choice: GroupChoice, values: &mut PresetValues) {
    match (group_id, choice) {
        ("judge_data", GroupChoice::None) => {
            values.share_file_contents = false;
            values.log_prompts = false;
            values.always_ask_credential_egress = true;
            values.output_redaction = HookOutputRedactionMode::Off;
            values.output_redaction_fail_policy = HookOutputRedactionFailPolicy::FailOpen;
            values.codex_block_on_secret_leak = false;
        }
        ("judge_data", GroupChoice::All) => {
            values.share_file_contents = true;
            values.log_prompts = true;
            values.always_ask_credential_egress = true;
            values.output_redaction = HookOutputRedactionMode::Redact;
            values.output_redaction_fail_policy = HookOutputRedactionFailPolicy::FailOpen;
            values.codex_block_on_secret_leak = true;
        }
        ("guards", GroupChoice::None) => {
            values.file_read_credential = PatternTier::Block;
            values.unjudged_flag_action = UnjudgedFlagAction::Ask;
            values.completion_guard_enabled = false;
            values.file_leases_mode = FileLeaseMode::Warn;
            values.session_instructions_idle_ttl_secs = 86_400;
            values.session_instructions_require_api_key = true;
        }
        ("guards", GroupChoice::All) => {
            values.file_read_credential = PatternTier::Block;
            values.unjudged_flag_action = UnjudgedFlagAction::Deny;
            values.completion_guard_enabled = true;
            values.file_leases_mode = FileLeaseMode::Deny;
            values.session_instructions_idle_ttl_secs = 28_800;
            values.session_instructions_require_api_key = true;
        }
        ("remote", GroupChoice::None) => {
            values.insecure_allow_remote_http = false;
        }
        ("remote", GroupChoice::All) => {
            values.insecure_allow_remote_http = true;
        }
        _ => {}
    }
}

fn read_line_trimmed<R: BufRead>(reader: &mut R) -> io::Result<Option<String>> {
    let mut line = String::new();
    let bytes = reader.read_line(&mut line)?;
    if bytes == 0 {
        return Ok(None);
    }
    Ok(Some(line.trim().to_string()))
}

fn prompt_bool<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    label: &str,
    default: bool,
) -> Result<bool, String> {
    let hint = if default { "Y/n" } else { "y/N" };
    loop {
        write!(writer, "    {label} [{hint}]: ").map_err(|e| e.to_string())?;
        writer.flush().map_err(|e| e.to_string())?;
        let Some(answer) = read_line_trimmed(reader).map_err(|e| e.to_string())? else {
            return Ok(default);
        };
        match answer.to_ascii_lowercase().as_str() {
            "" => return Ok(default),
            "y" | "yes" | "true" | "1" => return Ok(true),
            "n" | "no" | "false" | "0" => return Ok(false),
            other => {
                writeln!(writer, "    Invalid answer '{other}'. Enter y or n.")
                    .map_err(|e| e.to_string())?;
            }
        }
    }
}

fn prompt_pattern_tier<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    default: PatternTier,
) -> Result<PatternTier, String> {
    let default_str = match default {
        PatternTier::Off => "off",
        PatternTier::Judge => "judge",
        PatternTier::Block => "block",
    };
    loop {
        write!(
            writer,
            "    Credential file read tier [off/judge/block] (default {default_str}): "
        )
        .map_err(|e| e.to_string())?;
        writer.flush().map_err(|e| e.to_string())?;
        let Some(answer) = read_line_trimmed(reader).map_err(|e| e.to_string())? else {
            return Ok(default);
        };
        match answer.to_ascii_lowercase().as_str() {
            "" => return Ok(default),
            "off" => return Ok(PatternTier::Off),
            "judge" => return Ok(PatternTier::Judge),
            "block" => return Ok(PatternTier::Block),
            other => {
                writeln!(
                    writer,
                    "    Invalid tier '{other}'. Enter off, judge, or block."
                )
                .map_err(|e| e.to_string())?;
            }
        }
    }
}

fn prompt_lease_mode<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    default: FileLeaseMode,
) -> Result<FileLeaseMode, String> {
    let default_str = default.as_str();
    loop {
        write!(
            writer,
            "    Concurrent file-edit lease mode [off/warn/ask/deny] (default {default_str}): "
        )
        .map_err(|e| e.to_string())?;
        writer.flush().map_err(|e| e.to_string())?;
        let Some(answer) = read_line_trimmed(reader).map_err(|e| e.to_string())? else {
            return Ok(default);
        };
        match answer.to_ascii_lowercase().as_str() {
            "" => return Ok(default),
            "off" => return Ok(FileLeaseMode::Off),
            "warn" => return Ok(FileLeaseMode::Warn),
            "ask" => return Ok(FileLeaseMode::Ask),
            "deny" => return Ok(FileLeaseMode::Deny),
            other => {
                writeln!(
                    writer,
                    "    Invalid mode '{other}'. Enter off, warn, ask, or deny."
                )
                .map_err(|e| e.to_string())?;
            }
        }
    }
}

fn prompt_ttl<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    default: u64,
) -> Result<u64, String> {
    loop {
        write!(
            writer,
            "    Session judge instructions idle TTL secs [{MIN_SESSION_INSTRUCTIONS_IDLE_TTL_SECS}..={MAX_SESSION_INSTRUCTIONS_IDLE_TTL_SECS}] (default {default}): "
        )
        .map_err(|e| e.to_string())?;
        writer.flush().map_err(|e| e.to_string())?;
        let Some(answer) = read_line_trimmed(reader).map_err(|e| e.to_string())? else {
            return Ok(default);
        };
        if answer.is_empty() {
            return Ok(default);
        }
        match answer.parse::<u64>() {
            Ok(v)
                if (MIN_SESSION_INSTRUCTIONS_IDLE_TTL_SECS
                    ..=MAX_SESSION_INSTRUCTIONS_IDLE_TTL_SECS)
                    .contains(&v) =>
            {
                return Ok(v);
            }
            _ => {
                writeln!(
                    writer,
                    "    Enter an integer between {MIN_SESSION_INSTRUCTIONS_IDLE_TTL_SECS} and {MAX_SESSION_INSTRUCTIONS_IDLE_TTL_SECS}."
                )
                .map_err(|e| e.to_string())?;
            }
        }
    }
}

fn prompt_output_redaction<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    default: HookOutputRedactionMode,
) -> Result<HookOutputRedactionMode, String> {
    let default_str = default.as_str();
    loop {
        write!(
            writer,
            "    Post-tool secret output redaction [off/redact/block] (default {default_str}): "
        )
        .map_err(|e| e.to_string())?;
        writer.flush().map_err(|e| e.to_string())?;
        let Some(answer) = read_line_trimmed(reader).map_err(|e| e.to_string())? else {
            return Ok(default);
        };
        if answer.is_empty() {
            return Ok(default);
        }
        if let Some(mode) = HookOutputRedactionMode::parse(&answer) {
            return Ok(mode);
        }
        writeln!(
            writer,
            "    Invalid mode '{answer}'. Enter off, redact, or block."
        )
        .map_err(|e| e.to_string())?;
    }
}

fn prompt_redaction_fail_policy<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    default: HookOutputRedactionFailPolicy,
) -> Result<HookOutputRedactionFailPolicy, String> {
    let default_str = default.as_str();
    loop {
        write!(
            writer,
            "    Output redaction fail policy [fail_open/fail_closed] (default {default_str}): "
        )
        .map_err(|e| e.to_string())?;
        writer.flush().map_err(|e| e.to_string())?;
        let Some(answer) = read_line_trimmed(reader).map_err(|e| e.to_string())? else {
            return Ok(default);
        };
        if answer.is_empty() {
            return Ok(default);
        }
        if let Some(policy) = HookOutputRedactionFailPolicy::parse(&answer) {
            return Ok(policy);
        }
        writeln!(
            writer,
            "    Invalid policy '{answer}'. Enter fail_open or fail_closed."
        )
        .map_err(|e| e.to_string())?;
    }
}

fn prompt_unjudged_flag_action<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    default: UnjudgedFlagAction,
) -> Result<UnjudgedFlagAction, String> {
    let default_str = format_unjudged_flag_action(default);
    loop {
        write!(
            writer,
            "    Flagged command action when no Judge runs [allow/ask/deny] (default {default_str}): "
        )
        .map_err(|e| e.to_string())?;
        writer.flush().map_err(|e| e.to_string())?;
        let Some(answer) = read_line_trimmed(reader).map_err(|e| e.to_string())? else {
            return Ok(default);
        };
        match answer.to_ascii_lowercase().as_str() {
            "" => return Ok(default),
            "allow" => return Ok(UnjudgedFlagAction::Allow),
            "ask" => return Ok(UnjudgedFlagAction::Ask),
            "deny" => return Ok(UnjudgedFlagAction::Deny),
            other => {
                writeln!(
                    writer,
                    "    Invalid action '{other}'. Enter allow, ask, or deny."
                )
                .map_err(|e| e.to_string())?;
            }
        }
    }
}

fn format_tier(tier: PatternTier) -> &'static str {
    match tier {
        PatternTier::Off => "off",
        PatternTier::Judge => "judge",
        PatternTier::Block => "block",
    }
}

fn format_unjudged_flag_action(action: UnjudgedFlagAction) -> &'static str {
    match action {
        UnjudgedFlagAction::Allow => "allow",
        UnjudgedFlagAction::Ask => "ask",
        UnjudgedFlagAction::Deny => "deny",
    }
}

/// Format a human-readable diff between `before` and `after` preset snapshots.
pub fn format_summary_diff(before: &PresetValues, after: &PresetValues) -> String {
    let rows: Vec<(&str, String, String)> = vec![
        (
            "judge.share_file_contents",
            before.share_file_contents.to_string(),
            after.share_file_contents.to_string(),
        ),
        (
            "judge.log_prompts",
            before.log_prompts.to_string(),
            after.log_prompts.to_string(),
        ),
        (
            "judge.always_ask_credential_egress",
            before.always_ask_credential_egress.to_string(),
            after.always_ask_credential_egress.to_string(),
        ),
        (
            "hooks.output_redaction",
            before.output_redaction.as_str().to_string(),
            after.output_redaction.as_str().to_string(),
        ),
        (
            "hooks.output_redaction_fail_policy",
            before.output_redaction_fail_policy.as_str().to_string(),
            after.output_redaction_fail_policy.as_str().to_string(),
        ),
        (
            "hooks.codex_block_on_secret_leak",
            before.codex_block_on_secret_leak.to_string(),
            after.codex_block_on_secret_leak.to_string(),
        ),
        (
            "heuristics.pattern_tiers.file_read_credential",
            format_tier(before.file_read_credential).to_string(),
            format_tier(after.file_read_credential).to_string(),
        ),
        (
            "heuristics.unjudged_flag_action",
            format_unjudged_flag_action(before.unjudged_flag_action).to_string(),
            format_unjudged_flag_action(after.unjudged_flag_action).to_string(),
        ),
        (
            "completion_guard.enabled",
            before.completion_guard_enabled.to_string(),
            after.completion_guard_enabled.to_string(),
        ),
        (
            "file_leases.mode",
            before.file_leases_mode.as_str().to_string(),
            after.file_leases_mode.as_str().to_string(),
        ),
        (
            "judge.session_instructions_idle_ttl_secs",
            before.session_instructions_idle_ttl_secs.to_string(),
            after.session_instructions_idle_ttl_secs.to_string(),
        ),
        (
            "judge.session_instructions_require_api_key",
            before.session_instructions_require_api_key.to_string(),
            after.session_instructions_require_api_key.to_string(),
        ),
        (
            "proxy.insecure_allow_remote_http",
            before.insecure_allow_remote_http.to_string(),
            after.insecure_allow_remote_http.to_string(),
        ),
    ];
    let mut out = String::new();
    for (key, old, new) in rows {
        if old == new {
            out.push_str(&format!("  {key}: {new} (unchanged)\n"));
        } else {
            out.push_str(&format!("  {key}: {old} -> {new}\n"));
        }
    }
    out
}

/// Collect `PresetValues` interactively using preset selection or group `[A]ll / [n]one / [e]xpand`.
/// On stdin EOF before any choice, cleanly falls back to `PresetId::Recommended`.
pub fn collect_interactive_values<R: BufRead, W: Write>(
    preset_override: Option<PresetId>,
    base_values: &PresetValues,
    reader: &mut R,
    writer: &mut W,
) -> Result<(PresetValues, Option<PresetId>), String> {
    if let Some(preset) = preset_override {
        return Ok((PresetValues::for_preset(preset), Some(preset)));
    }

    writeln!(writer, "ModelWarden first-run setup").map_err(|e| e.to_string())?;
    writeln!(writer, "Choose a preset or customize groups:").map_err(|e| e.to_string())?;
    writeln!(
        writer,
        "  [1] recommended (default) - redacted file contents + post-tool secret redaction (fail-open) + unjudged flags ask"
    )
    .map_err(|e| e.to_string())?;
    writeln!(
        writer,
        "  [2] relaxed               - redacted file contents + post-tool redaction off + unjudged flags allow + lower friction"
    )
    .map_err(|e| e.to_string())?;
    writeln!(
        writer,
        "  [3] paranoid              - no file contents shared + fail-closed redaction + unjudged flags deny + completion guard + deny leases"
    )
    .map_err(|e| e.to_string())?;
    writeln!(
        writer,
        "  [4] battle-tested         - low-friction daily driver: fail-open redaction (no Codex hard-blocks) + session instructions unlocked (7d TTL) + Judge learning/self-consistency"
    )
    .map_err(|e| e.to_string())?;
    writeln!(
        writer,
        "  [c] custom                - walk each group ([A]ll / [n]one / [e]xpand)"
    )
    .map_err(|e| e.to_string())?;

    let selection = loop {
        write!(writer, "Selection [1]: ").map_err(|e| e.to_string())?;
        writer.flush().map_err(|e| e.to_string())?;
        let Some(answer) = read_line_trimmed(reader).map_err(|e| e.to_string())? else {
            return Ok((
                PresetValues::for_preset(PresetId::Recommended),
                Some(PresetId::Recommended),
            ));
        };
        match answer.to_ascii_lowercase().as_str() {
            "" | "1" | "recommended" => break Some(PresetId::Recommended),
            "2" | "relaxed" => break Some(PresetId::Relaxed),
            "3" | "paranoid" => break Some(PresetId::Paranoid),
            "4" | "battle_tested" | "battle-tested" => break Some(PresetId::BattleTested),
            "c" | "custom" => break None,
            other => {
                writeln!(writer, "Invalid selection '{other}'. Enter 1-4 or c.")
                    .map_err(|e| e.to_string())?;
            }
        }
    };

    if let Some(preset) = selection {
        return Ok((PresetValues::for_preset(preset), Some(preset)));
    }

    let mut values = PresetValues::for_preset(PresetId::Recommended);
    let groups = [
        (1, "judge_data", "Judge & Output Inspection"),
        (2, "guards", "Active Guards"),
        (3, "remote", "Remote & Exposure"),
    ];
    for (num, id, title) in groups {
        let choice = loop {
            write!(
                writer,
                "Group {num} ({title}) -> [A]ll / [n]one / [e]xpand [n]: "
            )
            .map_err(|e| e.to_string())?;
            writer.flush().map_err(|e| e.to_string())?;
            let Some(answer) = read_line_trimmed(reader).map_err(|e| e.to_string())? else {
                return Ok((values, None));
            };
            match parse_group_choice(&answer) {
                Ok(parsed) => break parsed,
                Err(msg) => writeln!(writer, "  {msg}").map_err(|e| e.to_string())?,
            }
        };
        match choice {
            GroupChoice::All | GroupChoice::None => apply_group_bulk(id, choice, &mut values),
            GroupChoice::Expand => match id {
                "judge_data" => {
                    values.share_file_contents = prompt_bool(
                        reader,
                        writer,
                        "Share redacted file contents with Judge (judge.share_file_contents)?",
                        true,
                    )?;
                    values.log_prompts = prompt_bool(
                        reader,
                        writer,
                        "Attach Judge prompt digests to audit events (judge.log_prompts)?",
                        false,
                    )?;
                    values.always_ask_credential_egress = prompt_bool(
                        reader,
                        writer,
                        "Always ask before credentials leave the machine (judge.always_ask_credential_egress)?",
                        false,
                    )?;
                    values.output_redaction =
                        prompt_output_redaction(reader, writer, HookOutputRedactionMode::Redact)?;
                    values.output_redaction_fail_policy = prompt_redaction_fail_policy(
                        reader,
                        writer,
                        HookOutputRedactionFailPolicy::FailOpen,
                    )?;
                    values.codex_block_on_secret_leak = prompt_bool(
                        reader,
                        writer,
                        "Codex: block tool output on secret leak (hooks.codex_block_on_secret_leak)?",
                        true,
                    )?;
                }
                "guards" => {
                    values.file_read_credential =
                        prompt_pattern_tier(reader, writer, base_values.file_read_credential)?;
                    values.unjudged_flag_action = prompt_unjudged_flag_action(
                        reader,
                        writer,
                        base_values.unjudged_flag_action,
                    )?;
                    values.completion_guard_enabled = prompt_bool(
                        reader,
                        writer,
                        "Enable evidence-backed completion guard (completion_guard.enabled)?",
                        false,
                    )?;
                    values.file_leases_mode =
                        prompt_lease_mode(reader, writer, FileLeaseMode::Warn)?;
                    values.session_instructions_idle_ttl_secs = prompt_ttl(reader, writer, 86_400)?;
                    values.session_instructions_require_api_key = prompt_bool(
                        reader,
                        writer,
                        "Require API key for session judge instructions (judge.session_instructions_require_api_key)?",
                        base_values.session_instructions_require_api_key,
                    )?;
                }
                "remote" => {
                    values.insecure_allow_remote_http = prompt_bool(
                        reader,
                        writer,
                        "Allow plaintext remote HTTP listener (INSECURE; explicit opt-in)?",
                        false,
                    )?;
                }
                _ => {}
            },
        }
    }
    Ok((values, None))
}

fn backup_path(config_path: &Path, now: chrono::DateTime<chrono::Utc>) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static BACKUP_SEQ: AtomicU64 = AtomicU64::new(0);
    let name = config_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config.json");
    let ts_secs = now.timestamp();
    let nanos = now.timestamp_subsec_nanos();
    let seq = BACKUP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let backup_name = format!("{name}.pre-init-{ts_secs}-{nanos:09}-{pid}-{seq}.bak");
    match config_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(backup_name),
        _ => PathBuf::from(backup_name),
    }
}

/// Core testable implementation of `mw-proxy init`.
pub fn run_init_with_io<R: BufRead, W: Write>(
    options: &InitOptions,
    stdin_is_tty: bool,
    reader: &mut R,
    writer: &mut W,
) -> Result<PathBuf, String> {
    let existed = options.config_path.exists();
    if existed && !options.force {
        return Err(format!(
            "refusing to overwrite existing config at {} without --force",
            options.config_path.display()
        ));
    }

    let (mut config, existing_bytes) = if existed {
        let bytes = mw_core::sensitive_file::read_sensitive_file_sync(
            &options.config_path,
            mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES,
        )
        .map_err(|e| format!("failed to read existing config: {e}"))?;
        let parsed: ModelWardenConfig = serde_json::from_slice(bytes.as_slice())
            .map_err(|e| format!("failed to parse existing config: {e}"))?;
        (parsed, Some(bytes))
    } else {
        let mut cfg = ModelWardenConfig::default_valid();
        cfg.dashboard.onboarding.enabled = true;
        cfg.audit_chain.enabled = true;
        cfg.dlp.enabled = true;
        cfg.dlp.actions.secrets = mw_core::config::DlpAction::Flag;
        cfg.dlp.actions.prompt_injection = mw_core::config::DlpAction::Flag;
        cfg.dlp.actions.pii = mw_core::config::DlpAction::Off;
        (cfg, None)
    };

    let before = snapshot_preset_values(&config);
    let (chosen_values, chosen_preset) = if options.non_interactive || !stdin_is_tty {
        let preset = options.preset.unwrap_or(PresetId::Recommended);
        (PresetValues::for_preset(preset), Some(preset))
    } else {
        collect_interactive_values(options.preset, &before, reader, writer)?
    };

    match chosen_preset {
        Some(preset) => apply_preset(&mut config, preset),
        None => apply_group_patch(&mut config, &chosen_values),
    }

    validate_config(&config).map_err(|e| format!("invalid configuration: {e}"))?;

    let after = snapshot_preset_values(&config);
    writeln!(
        writer,
        "Configuration summary ({}):\n{}",
        chosen_preset.map_or("custom", PresetId::slug),
        format_summary_diff(&before, &after)
    )
    .map_err(|e| e.to_string())?;

    if let Some(parent) = options.config_path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        mw_core::sensitive_file::create_private_directory_tree(parent).map_err(|e| {
            format!(
                "failed to create private config directory {}: {e}",
                parent.display()
            )
        })?;
    }

    if let Some(bytes) = existing_bytes {
        let bak = backup_path(&options.config_path, chrono::Utc::now());
        mw_core::sensitive_file::write_sensitive_file_sync(&bak, bytes.as_slice())
            .map_err(|e| format!("failed to write backup {}: {e}", bak.display()))?;
        writeln!(writer, "Saved backup to {}", bak.display()).map_err(|e| e.to_string())?;
    }

    let encoded = serde_json::to_vec_pretty(&config)
        .map_err(|e| format!("failed to encode configuration: {e}"))?;
    mw_core::sensitive_file::write_sensitive_file_sync(&options.config_path, &encoded).map_err(
        |e| {
            format!(
                "failed to write config {}: {e}",
                options.config_path.display()
            )
        },
    )?;
    writeln!(
        writer,
        "Wrote validated config to {}",
        options.config_path.display()
    )
    .map_err(|e| e.to_string())?;
    Ok(options.config_path.clone())
}

/// CLI entrypoint for `mw-proxy init`.
pub fn run_init(options: &InitOptions) -> Result<(), String> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let is_tty = stdin.is_terminal();
    let mut reader = io::BufReader::new(stdin.lock());
    let mut writer = stdout.lock();
    run_init_with_io(options, is_tty, &mut reader, &mut writer).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn group_choice_parser_defaults_empty_to_none() {
        assert_eq!(parse_group_choice(""), Ok(GroupChoice::None));
        assert_eq!(parse_group_choice("   "), Ok(GroupChoice::None));
        assert_eq!(parse_group_choice("n"), Ok(GroupChoice::None));
        assert_eq!(parse_group_choice("none"), Ok(GroupChoice::None));
        assert_eq!(parse_group_choice("A"), Ok(GroupChoice::All));
        assert_eq!(parse_group_choice("all"), Ok(GroupChoice::All));
        assert_eq!(parse_group_choice("e"), Ok(GroupChoice::Expand));
        assert_eq!(parse_group_choice("Expand"), Ok(GroupChoice::Expand));
        assert!(parse_group_choice("x").is_err());
    }

    #[test]
    fn interactive_custom_defaults_to_none_on_enter_and_supports_expand() {
        let base = PresetValues::for_preset(PresetId::Recommended);
        // Custom -> enter (n) for all 3 groups disables all file-content & tool-output inspection
        let mut input = Cursor::new("c\n\n\n\n");
        let mut output = Vec::new();
        let (values, preset) =
            collect_interactive_values(None, &base, &mut input, &mut output).unwrap();
        assert_eq!(preset, None);
        assert!(!values.share_file_contents);
        assert!(!values.log_prompts);
        assert!(values.always_ask_credential_egress);
        assert_eq!(values.output_redaction, HookOutputRedactionMode::Off);
        assert_eq!(
            values.output_redaction_fail_policy,
            HookOutputRedactionFailPolicy::FailOpen
        );
        assert!(!values.codex_block_on_secret_leak);
        assert_eq!(values.unjudged_flag_action, UnjudgedFlagAction::Ask);
        assert!(!values.insecure_allow_remote_http);
        let printed = String::from_utf8(output).unwrap();
        assert!(
            printed.contains("Group 1 (Judge & Output Inspection) -> [A]ll / [n]one / [e]xpand")
        );
        assert!(printed.contains("Group 2 (Active Guards) -> [A]ll / [n]one / [e]xpand"));
        assert!(printed.contains("Group 3 (Remote & Exposure) -> [A]ll / [n]one / [e]xpand"));

        // Custom -> expand group 1 (y, n, y, block, fail_closed, y), expand group 2, n
        let mut input = Cursor::new(
            "c\ne\ny\nn\ny\nblock\nfail_closed\ny\ne\njudge\nask\ny\ndeny\n3600\ny\nn\n",
        );
        let mut output = Vec::new();
        let (values, _) = collect_interactive_values(None, &base, &mut input, &mut output).unwrap();
        assert!(values.share_file_contents);
        assert!(!values.log_prompts);
        assert!(values.always_ask_credential_egress);
        assert_eq!(values.output_redaction, HookOutputRedactionMode::Block);
        assert_eq!(
            values.output_redaction_fail_policy,
            HookOutputRedactionFailPolicy::FailClosed
        );
        assert!(values.codex_block_on_secret_leak);
        assert_eq!(values.file_read_credential, PatternTier::Judge);
        assert_eq!(values.unjudged_flag_action, UnjudgedFlagAction::Ask);
        assert!(values.completion_guard_enabled);
        assert_eq!(values.file_leases_mode, FileLeaseMode::Deny);
        assert_eq!(values.session_instructions_idle_ttl_secs, 3600);
        assert!(values.session_instructions_require_api_key);
        assert!(!values.insecure_allow_remote_http);

        // Battle-Tested preset applies low-friction daily-driver tuning
        let mut input = Cursor::new("4\n");
        let mut output = Vec::new();
        let (bt_values, bt_preset) =
            collect_interactive_values(None, &base, &mut input, &mut output).unwrap();
        assert_eq!(bt_preset, Some(PresetId::BattleTested));
        assert!(!bt_values.codex_block_on_secret_leak);
        assert!(!bt_values.session_instructions_require_api_key);
        assert_eq!(bt_values.session_instructions_idle_ttl_secs, 604_800);
    }

    #[test]
    fn non_interactive_and_eof_apply_preset_and_refuse_overwrite_without_force() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let cfg_path = dir.path().join("config.json");

        // Non-interactive with default recommended
        let opts = InitOptions {
            config_path: cfg_path.clone(),
            preset: None,
            non_interactive: true,
            force: false,
        };
        let mut input = Cursor::new("");
        let mut output = Vec::new();
        run_init_with_io(&opts, false, &mut input, &mut output).unwrap();
        let loaded: ModelWardenConfig =
            serde_json::from_slice(&std::fs::read(&cfg_path).unwrap()).unwrap();
        validate_config(&loaded).unwrap();
        assert_eq!(
            mw_core::config::detect_matching_preset(&loaded),
            Some(PresetId::Recommended)
        );
        assert_eq!(
            loaded.heuristics.unjudged_flag_action,
            UnjudgedFlagAction::Ask
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Refuses overwrite without --force
        let err = run_init_with_io(&opts, false, &mut input, &mut output).unwrap_err();
        assert!(err.contains("--force"), "{err}");

        // Overwrite with --force + --preset paranoid creates timestamped backup
        let force_opts = InitOptions {
            config_path: cfg_path.clone(),
            preset: Some(PresetId::Paranoid),
            non_interactive: true,
            force: true,
        };
        run_init_with_io(&force_opts, false, &mut input, &mut output).unwrap();
        let loaded: ModelWardenConfig =
            serde_json::from_slice(&std::fs::read(&cfg_path).unwrap()).unwrap();
        validate_config(&loaded).unwrap();
        assert_eq!(
            mw_core::config::detect_matching_preset(&loaded),
            Some(PresetId::Paranoid)
        );
        assert_eq!(
            loaded.heuristics.unjudged_flag_action,
            UnjudgedFlagAction::Deny
        );
        let has_backup = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("config.json.pre-init-")
            });
        assert!(has_backup, "expected timestamped .bak backup");
    }

    #[test]
    fn eof_on_tty_falls_back_to_recommended() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let cfg_path = dir.path().join("eof.json");
        let opts = InitOptions {
            config_path: cfg_path.clone(),
            preset: None,
            non_interactive: false,
            force: false,
        };
        let mut input = Cursor::new("");
        let mut output = Vec::new();
        run_init_with_io(&opts, true, &mut input, &mut output).unwrap();
        let loaded: ModelWardenConfig =
            serde_json::from_slice(&std::fs::read(&cfg_path).unwrap()).unwrap();
        assert_eq!(
            mw_core::config::detect_matching_preset(&loaded),
            Some(PresetId::Recommended)
        );
    }

    #[test]
    fn backup_path_is_unique_within_same_second() {
        let cfg = Path::new("/tmp/mw/config.json");
        let fixed = chrono::DateTime::from_timestamp(1_700_000_000, 123_456_789).unwrap();
        let first = backup_path(cfg, fixed);
        let second = backup_path(cfg, fixed);
        assert_ne!(first, second);
        let first_name = first.file_name().unwrap().to_str().unwrap();
        assert!(first_name.contains("1700000000-123456789-"), "{first_name}");
    }
}
