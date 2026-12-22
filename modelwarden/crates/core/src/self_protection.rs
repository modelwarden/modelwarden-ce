//! Graduated self-protection auto-hardening (Antinomy #009 with Day-0 setup
//! grace preserved per owner policy).
//!
//! By default (`mode: "auto"`), `modelwarden_protected_file` and
//! `modelwarden_config_writer_launch` ramp monotonically from the install's
//! authenticated `first_started_at` anchor (`self-protection-state.json`
//! beside `config.json`):
//!
//! - **Day 0 (`0..24h`):** `Off` (setup grace) for `modelwarden_protected_file`
//!   and `modelwarden_config_writer_launch` so initial Day-0 agent-assisted
//!   config setup works without friction. Meanwhile `owner_mode_state_tamper`
//!   (`ProtectedFiles::for_owner_modes`) STILL hard-blocks reading signing keys,
//!   credential files, auth stores, license keys, and self-protection state
//!   tampering from **Minute 0**.
//! - **Days 1–7 (`24h..192h`):** `Judge` review with zero protected bytes
//!   hydrated into judge prompts (`JudgeFileGuard::is_private` withholds
//!   install config and credential files). When no Judge is configured
//!   (`heuristics_only` / empty chain / Judge error), self-protection flags
//!   escalate to interactive `Ask` (or `Deny` on non-interactive surfaces) —
//!   NEVER silent `Allow`.
//! - **Day 8+ (`>=192h`):** `Block` (`HardSelfProtection`, latched
//!   monotonically) with an explicit deny message explaining auto-hardening
//!   and pointing to Dashboard → Config → Safety (or CLI/config instructions
//!   when the dashboard is read-only).
//!
//! An explicit operator pin (`off`, `judge`, `block`) — or an explicit
//! `heuristic_patterns` / `heuristics.pattern_tiers` row — halts automatic
//! escalation until returned to `auto`.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Persisted first-start state filename stored strictly beside `config.json`
/// and protected in both `ProtectedFiles::for_install` and
/// `ProtectedFiles::for_owner_modes`.
pub const SELF_PROTECTION_STATE_FILE: &str = "self-protection-state.json";

/// Keyed MAC companion file (32 random bytes, mode `0600`) stored beside
/// `self-protection-state.json` and protected as a secret from Minute 0.
pub const SELF_PROTECTION_KEY_FILE: &str = ".self-protection-state.key";

/// Advisory OS lockfile serializing concurrent cold-start key creation, v1->v2
/// migration, and monotonic high-water updates across `mw-proxy` / `mw-proxy mcp`.
pub const SELF_PROTECTION_LOCK_FILE: &str = ".self-protection-state.lock";

/// Authenticated crash-recovery staging file holding a MACed v2 record while
/// its companion key is being linked into place.
const SELF_PROTECTION_PENDING_FILE: &str = ".self-protection-state.pending";

/// Maximum accepted byte size for `self-protection-state.json` (and pending file).
const MAX_STATE_BYTES: usize = 4096;

/// Elapsed seconds before `Auto` transitions from Day-0 setup grace (`Off`) to
/// `Judge` review (24 hours).
pub const AUTO_JUDGE_AFTER_SECS: u64 = 24 * 3600;

/// Elapsed seconds before `Auto` transitions from `Judge` to `Block` (8 days = 192h).
pub const AUTO_BLOCK_AFTER_SECS: u64 = 8 * 24 * 3600;

/// Built-in pattern names governed by graduated self-protection.
pub const SELF_PROTECTION_RULES: [&str; 2] = [
    "modelwarden_protected_file",
    "modelwarden_config_writer_launch",
];

const STATE_VERSION_V1: u32 = 1;
const STATE_VERSION_V2: u32 = 2;
const KEY_BYTES: usize = 32;
const HIGH_WATER_PERSIST_STEP_SECS: u64 = 3600;

/// Whether a heuristic verdict reason names one of [`SELF_PROTECTION_RULES`],
/// including decorated suffixes (`: ...`, ` [obfuscated: ...]`, ` [tier:config]`)
/// and `;`-joined composite reasons produced by `strengthen` or `chain_to_judge`.
pub fn is_self_protection_rule_reason(reason: &str) -> bool {
    reason.split(';').any(|segment| {
        let seg = segment.trim();
        SELF_PROTECTION_RULES.iter().any(|base| {
            seg == *base
                || seg.strip_prefix(base).is_some_and(|rest| {
                    rest.starts_with(' ') || rest.starts_with(':') || rest.starts_with('[')
                })
        })
    })
}

/// Whether a [`crate::types::HeuristicVerdict`] is a `Flag` from one of
/// [`SELF_PROTECTION_RULES`].
pub fn is_self_protection_flag(verdict: &crate::types::HeuristicVerdict) -> bool {
    matches!(
        verdict,
        crate::types::HeuristicVerdict::Flag(reason) if is_self_protection_rule_reason(reason)
    )
}

/// Operator-configured self-protection mode (`config.self_protection.mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SelfProtectionMode {
    /// Automatic ramp: 0..24h => Off (setup grace), 24h..192h => Judge (Ask/Deny without Judge), >=192h => Block.
    #[default]
    Auto,
    /// Pinned disabled (no auto-escalation; useful on active dev machines).
    Off,
    /// Pinned Judge review (no auto-escalation; zero protected bytes hydrated).
    Judge,
    /// Pinned hard Block (deterministic deny).
    Block,
}

impl SelfProtectionMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Off => "off",
            Self::Judge => "judge",
            Self::Block => "block",
        }
    }
}

/// Configuration block under `self_protection` in `ModelWardenConfig`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SelfProtectionConfig {
    #[serde(default)]
    pub mode: SelfProtectionMode,
}

/// Effective runtime enforcement stage for graduated self-protection rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectiveStage {
    Off,
    Judge,
    Block,
}

impl EffectiveStage {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Judge => "judge",
            Self::Block => "block",
        }
    }

    pub const fn pattern_enabled(self) -> &'static str {
        match self {
            Self::Off => "false",
            Self::Judge => "judge",
            Self::Block => "true",
        }
    }
}

/// Integrity status of `self-protection-state.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AnchorStatus {
    /// Valid authenticated anchor loaded or created.
    Valid,
    /// No persisted config directory (ephemeral/in-memory run).
    #[default]
    Ephemeral,
    /// Anchor or key file was symlinked or non-regular — fail closed to `Block`.
    SymlinkedOrNonRegular,
    /// Anchor JSON was corrupt, unsupported version, or failed MAC verification — fail closed to `Block`.
    CorruptOrTampered,
    /// Anchor could not be created/persisted (read-only FS or invalid system clock) — fail closed to `Judge` (or `Block` if latched).
    Unwritable,
}

impl AnchorStatus {
    pub const fn is_error(self) -> bool {
        matches!(
            self,
            Self::SymlinkedOrNonRegular | Self::CorruptOrTampered | Self::Unwritable
        )
    }

    pub const fn default_error_message(self) -> Option<&'static str> {
        match self {
            Self::Valid | Self::Ephemeral => None,
            Self::SymlinkedOrNonRegular => Some(
                "self-protection-state.json or its MAC key is a symlink or non-regular file; self-protection has failed closed to hard Block.",
            ),
            Self::CorruptOrTampered => Some(
                "self-protection-state.json failed integrity verification (corrupt JSON or MAC mismatch); self-protection has failed closed to hard Block.",
            ),
            Self::Unwritable => Some(
                "self-protection-state.json could not be persisted (unwritable directory or invalid clock); self-protection is running fail-closed.",
            ),
        }
    }
}

/// Loaded or in-memory anchor state with monotonic high-water timestamp and
/// permanent Day-8 hardening latch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorRecord {
    pub first_started_at: u64,
    pub max_seen_unix: u64,
    pub hardened_block: bool,
    pub status: AnchorStatus,
}

impl AnchorRecord {
    pub fn valid(first_started_at: u64, now_secs: u64) -> Self {
        let max_seen = now_secs.max(first_started_at);
        let hardened = max_seen.saturating_sub(first_started_at) >= AUTO_BLOCK_AFTER_SECS;
        Self {
            first_started_at,
            max_seen_unix: max_seen,
            hardened_block: hardened,
            status: AnchorStatus::Valid,
        }
    }

    pub fn advance(&mut self, now_secs: u64) {
        if now_secs > self.max_seen_unix {
            self.max_seen_unix = now_secs;
        }
        if self.first_started_at > 0
            && self.max_seen_unix.saturating_sub(self.first_started_at) >= AUTO_BLOCK_AFTER_SECS
        {
            self.hardened_block = true;
        }
    }
}

/// Full result of loading/creating `self-protection-state.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorLoadOutcome {
    pub record: AnchorRecord,
    pub detail: Option<String>,
}

impl AnchorLoadOutcome {
    pub fn is_error(&self) -> bool {
        self.record.status.is_error()
    }

    pub fn error_message(&self) -> Option<String> {
        if !self.is_error() {
            return None;
        }
        self.detail.clone().or_else(|| {
            self.record
                .status
                .default_error_message()
                .map(str::to_string)
        })
    }
}

/// Resolved self-protection stage, countdown, auto-hardening state, and anchor health.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageResolution {
    pub mode: SelfProtectionMode,
    pub stage: EffectiveStage,
    pub first_started_at: Option<u64>,
    pub elapsed_secs: Option<u64>,
    pub next_stage: Option<EffectiveStage>,
    pub next_transition_in_secs: Option<u64>,
    pub auto_hardened: bool,
    pub anchor_status: AnchorStatus,
    pub anchor_error: Option<String>,
}

/// Pure clock-driven stage resolution without a persisted monotonic record.
///
/// Under `SelfProtectionMode::Auto`:
/// - `0..24h` (Day 0): `EffectiveStage::Off` (setup grace for config edits;
///   `owner_mode_state_tamper` still hard-blocks secret/key reads from Minute 0)
/// - `24h..192h` (Days 1–7): `EffectiveStage::Judge` (Ask/Deny without Judge)
/// - `>= 192h` (Day 8+): `EffectiveStage::Block` (`HardSelfProtection`)
///
/// Use [`resolve_stage_with_anchor`] when an [`AnchorRecord`] is available so
/// monotonic `max_seen_unix` and persisted stage latches guarantee backward
/// clock jumps can never extend Day 0 or regress `Judge`/`Block`.
pub fn resolve_stage(
    mode: SelfProtectionMode,
    first_started_at: Option<u64>,
    now_secs: u64,
) -> StageResolution {
    let ephemeral = first_started_at.map(|started| AnchorRecord {
        first_started_at: started,
        max_seen_unix: now_secs.max(started),
        hardened_block: now_secs.saturating_sub(started) >= AUTO_BLOCK_AFTER_SECS,
        status: AnchorStatus::Valid,
    });
    match (mode, first_started_at) {
        (SelfProtectionMode::Auto, Some(started)) => {
            let elapsed = now_secs.saturating_sub(started);
            if elapsed < AUTO_JUDGE_AFTER_SECS {
                StageResolution {
                    mode,
                    stage: EffectiveStage::Off,
                    first_started_at: Some(started),
                    elapsed_secs: Some(elapsed),
                    next_stage: Some(EffectiveStage::Judge),
                    next_transition_in_secs: Some(AUTO_JUDGE_AFTER_SECS - elapsed),
                    auto_hardened: false,
                    anchor_status: AnchorStatus::Valid,
                    anchor_error: None,
                }
            } else if elapsed < AUTO_BLOCK_AFTER_SECS {
                StageResolution {
                    mode,
                    stage: EffectiveStage::Judge,
                    first_started_at: Some(started),
                    elapsed_secs: Some(elapsed),
                    next_stage: Some(EffectiveStage::Block),
                    next_transition_in_secs: Some(AUTO_BLOCK_AFTER_SECS - elapsed),
                    auto_hardened: false,
                    anchor_status: AnchorStatus::Valid,
                    anchor_error: None,
                }
            } else {
                StageResolution {
                    mode,
                    stage: EffectiveStage::Block,
                    first_started_at: Some(started),
                    elapsed_secs: Some(elapsed),
                    next_stage: None,
                    next_transition_in_secs: None,
                    auto_hardened: true,
                    anchor_status: AnchorStatus::Valid,
                    anchor_error: None,
                }
            }
        }
        _ => resolve_stage_with_anchor(mode, ephemeral.as_ref(), None, now_secs),
    }
}

/// Stage resolution backed by an [`AnchorRecord`] with monotonic high-water
/// timestamp, Day-8 latch, and fail-closed anchor integrity handling.
pub fn resolve_stage_with_anchor(
    mode: SelfProtectionMode,
    anchor: Option<&AnchorRecord>,
    anchor_detail: Option<&str>,
    now_secs: u64,
) -> StageResolution {
    let anchor_status = anchor.map_or(AnchorStatus::Ephemeral, |rec| rec.status);
    let anchor_error = if anchor_status.is_error() {
        anchor_detail
            .map(str::to_string)
            .or_else(|| anchor_status.default_error_message().map(str::to_string))
    } else {
        None
    };
    let first_started_at = anchor.map(|rec| rec.first_started_at).filter(|&ts| ts > 0);
    let external_floor = EXTERNAL_HIGH_WATER_UNIX.load(Ordering::Acquire);
    let effective_now = anchor
        .map_or(now_secs, |rec| now_secs.max(rec.max_seen_unix))
        .max(external_floor);
    let elapsed_secs = first_started_at.map(|ts| effective_now.saturating_sub(ts));

    // Anchor integrity faults (symlink/non-regular/corrupt/tampered) must fail
    // closed to hard Block regardless of unauthenticated config pins (S-4).
    if matches!(
        anchor_status,
        AnchorStatus::SymlinkedOrNonRegular | AnchorStatus::CorruptOrTampered
    ) {
        return StageResolution {
            mode,
            stage: EffectiveStage::Block,
            first_started_at,
            elapsed_secs,
            next_stage: None,
            next_transition_in_secs: None,
            auto_hardened: true,
            anchor_status,
            anchor_error,
        };
    }

    // Unwritable anchor must never silently drop to Off via config pin (S-4).
    if anchor_status == AnchorStatus::Unwritable && mode == SelfProtectionMode::Off {
        let latched = anchor.is_some_and(|rec| rec.hardened_block)
            || elapsed_secs.is_some_and(|e| e >= AUTO_BLOCK_AFTER_SECS);
        return StageResolution {
            mode,
            stage: if latched {
                EffectiveStage::Block
            } else {
                EffectiveStage::Judge
            },
            first_started_at,
            elapsed_secs,
            next_stage: (!latched).then_some(EffectiveStage::Block),
            next_transition_in_secs: (!latched)
                .then(|| AUTO_BLOCK_AFTER_SECS.saturating_sub(elapsed_secs.unwrap_or(0))),
            auto_hardened: latched,
            anchor_status,
            anchor_error,
        };
    }

    match mode {
        SelfProtectionMode::Off => StageResolution {
            mode,
            stage: EffectiveStage::Off,
            first_started_at,
            elapsed_secs,
            next_stage: None,
            next_transition_in_secs: None,
            auto_hardened: false,
            anchor_status,
            anchor_error,
        },
        SelfProtectionMode::Judge => StageResolution {
            mode,
            stage: EffectiveStage::Judge,
            first_started_at,
            elapsed_secs,
            next_stage: None,
            next_transition_in_secs: None,
            auto_hardened: false,
            anchor_status,
            anchor_error,
        },
        SelfProtectionMode::Block => StageResolution {
            mode,
            stage: EffectiveStage::Block,
            first_started_at,
            elapsed_secs,
            next_stage: None,
            next_transition_in_secs: None,
            auto_hardened: false,
            anchor_status,
            anchor_error,
        },
        SelfProtectionMode::Auto => {
            let Some(rec) = anchor else {
                // Ephemeral/in-memory run (no persisted install dir): Day-0 setup grace.
                return StageResolution {
                    mode,
                    stage: EffectiveStage::Off,
                    first_started_at: None,
                    elapsed_secs: None,
                    next_stage: Some(EffectiveStage::Judge),
                    next_transition_in_secs: Some(AUTO_JUDGE_AFTER_SECS),
                    auto_hardened: false,
                    anchor_status: AnchorStatus::Ephemeral,
                    anchor_error: None,
                };
            };

            match rec.status {
                // Tampered, corrupt, or symlinked anchor: fail closed to hard Block!
                AnchorStatus::SymlinkedOrNonRegular | AnchorStatus::CorruptOrTampered => {
                    StageResolution {
                        mode,
                        stage: EffectiveStage::Block,
                        first_started_at,
                        elapsed_secs,
                        next_stage: None,
                        next_transition_in_secs: None,
                        auto_hardened: true,
                        anchor_status: rec.status,
                        anchor_error,
                    }
                }
                // Unwritable anchor: fail closed to Block if aged/latched, else Judge (never Off).
                AnchorStatus::Unwritable => {
                    if rec.hardened_block
                        || elapsed_secs.is_some_and(|e| e >= AUTO_BLOCK_AFTER_SECS)
                    {
                        StageResolution {
                            mode,
                            stage: EffectiveStage::Block,
                            first_started_at,
                            elapsed_secs,
                            next_stage: None,
                            next_transition_in_secs: None,
                            auto_hardened: true,
                            anchor_status: AnchorStatus::Unwritable,
                            anchor_error,
                        }
                    } else {
                        StageResolution {
                            mode,
                            stage: EffectiveStage::Judge,
                            first_started_at,
                            elapsed_secs,
                            next_stage: Some(EffectiveStage::Block),
                            next_transition_in_secs: Some(
                                AUTO_BLOCK_AFTER_SECS.saturating_sub(elapsed_secs.unwrap_or(0)),
                            ),
                            auto_hardened: false,
                            anchor_status: AnchorStatus::Unwritable,
                            anchor_error,
                        }
                    }
                }
                AnchorStatus::Valid | AnchorStatus::Ephemeral => {
                    let elapsed = elapsed_secs.unwrap_or(0);
                    if rec.hardened_block || elapsed >= AUTO_BLOCK_AFTER_SECS {
                        StageResolution {
                            mode,
                            stage: EffectiveStage::Block,
                            first_started_at,
                            elapsed_secs: Some(elapsed),
                            next_stage: None,
                            next_transition_in_secs: None,
                            auto_hardened: true,
                            anchor_status: rec.status,
                            anchor_error: None,
                        }
                    } else if elapsed >= AUTO_JUDGE_AFTER_SECS {
                        StageResolution {
                            mode,
                            stage: EffectiveStage::Judge,
                            first_started_at,
                            elapsed_secs: Some(elapsed),
                            next_stage: Some(EffectiveStage::Block),
                            next_transition_in_secs: Some(AUTO_BLOCK_AFTER_SECS - elapsed),
                            auto_hardened: false,
                            anchor_status: rec.status,
                            anchor_error: None,
                        }
                    } else {
                        StageResolution {
                            mode,
                            stage: EffectiveStage::Off,
                            first_started_at,
                            elapsed_secs: Some(elapsed),
                            next_stage: Some(EffectiveStage::Judge),
                            next_transition_in_secs: Some(AUTO_JUDGE_AFTER_SECS - elapsed),
                            auto_hardened: false,
                            anchor_status: rec.status,
                            anchor_error: None,
                        }
                    }
                }
            }
        }
    }
}

static DASHBOARD_READ_ONLY: AtomicBool = AtomicBool::new(false);

/// Record whether the local Dashboard is currently read-only (no password set),
/// so `auto_hardened_reason` gives accurate recovery guidance.
pub fn set_dashboard_read_only(read_only: bool) {
    DASHBOARD_READ_ONLY.store(read_only, Ordering::Release);
}

/// Whether the local Dashboard is currently marked read-only.
pub fn is_dashboard_read_only() -> bool {
    DASHBOARD_READ_ONLY.load(Ordering::Acquire)
}

/// Clear operator- and agent-facing deny explanation when Day 8+ auto-hardening
/// blocks a tool call. Keeps the rule name at the front for audit attribution
/// and adapts recovery guidance when the Dashboard is read-only.
pub fn auto_hardened_reason(rule_name: &str) -> String {
    auto_hardened_reason_for_mode(rule_name, is_dashboard_read_only())
}

/// Deterministic variant of [`auto_hardened_reason`] taking an explicit
/// `dashboard_read_only` flag.
pub fn auto_hardened_reason_for_mode(rule_name: &str, dashboard_read_only: bool) -> String {
    if dashboard_read_only {
        format!(
            "{rule_name}: Blocked by ModelWarden self-protection (auto-hardened 8 days after first start). Configuration is currently read-only — initialize credentials via `mw-proxy --init` or edit your local config.json directly on the host under `self_protection.mode`."
        )
    } else {
        format!(
            "{rule_name}: Blocked by ModelWarden self-protection (auto-hardened 8 days after first start). Make config changes directly in local config.json under `self_protection.mode`, or pin self-protection mode there."
        )
    }
}

/// Format a compact remaining duration such as `14h`, `5d 3h`, or `30m`.
pub fn format_countdown(secs: u64) -> String {
    let total_hours = secs / 3600;
    let days = total_hours / 24;
    let hours = total_hours % 24;
    if days > 0 {
        if hours > 0 {
            format!("{days}d {hours}h")
        } else {
            format!("{days}d")
        }
    } else if total_hours > 0 {
        format!("{total_hours}h")
    } else {
        let mins = (secs / 60).max(1);
        format!("{mins}m")
    }
}

/// Human-readable status badge text for Dashboard → Overview and Config → Safety.
pub fn status_badge_text(res: &StageResolution) -> String {
    match res.mode {
        SelfProtectionMode::Off => "Pinned · Off (dev mode)".to_string(),
        SelfProtectionMode::Judge => "Pinned · Judge".to_string(),
        SelfProtectionMode::Block => "Pinned · Hard block".to_string(),
        SelfProtectionMode::Auto => match res.anchor_status {
            AnchorStatus::SymlinkedOrNonRegular | AnchorStatus::CorruptOrTampered => {
                "Auto · Hard-locked (anchor integrity fault)".to_string()
            }
            AnchorStatus::Unwritable if res.stage == EffectiveStage::Block => {
                "Auto · Hard-locked (anchor unwritable)".to_string()
            }
            AnchorStatus::Unwritable => {
                "Auto · Judge review (anchor unwritable — fail-closed)".to_string()
            }
            AnchorStatus::Valid | AnchorStatus::Ephemeral => {
                match (res.stage, res.next_transition_in_secs) {
                    (EffectiveStage::Off, Some(rem)) => {
                        format!(
                            "Auto · Setup grace (Off → Judge in {})",
                            format_countdown(rem)
                        )
                    }
                    (EffectiveStage::Off, None) => "Auto · Setup grace (Off)".to_string(),
                    (EffectiveStage::Judge, Some(rem)) => {
                        format!(
                            "Auto · Judge review (Judge → Hard block in {})",
                            format_countdown(rem)
                        )
                    }
                    (EffectiveStage::Judge, None) => "Auto · Judge review".to_string(),
                    (EffectiveStage::Block, _) => "Auto · Hard-locked (Block)".to_string(),
                }
            }
        },
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedStateV1 {
    version: u32,
    first_started_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedStateV2 {
    version: u32,
    first_started_at: u64,
    max_seen_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hardened_stage: Option<EffectiveStage>,
    mac: String,
}

/// RFC 2104 HMAC-SHA256 using `sha2::Sha256`.
pub(crate) fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut padded_key = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let digest = Sha256::digest(key);
        padded_key[..32].copy_from_slice(&digest);
    } else {
        padded_key[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= padded_key[i];
        opad[i] ^= padded_key[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let outer_hash = outer.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&outer_hash);
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn state_mac_hex(
    key: &[u8; KEY_BYTES],
    version: u32,
    first_started_at: u64,
    max_seen_unix: u64,
    hardened_stage: Option<EffectiveStage>,
) -> String {
    let stage_str = hardened_stage.map_or("none", EffectiveStage::as_str);
    let payload = format!("mw-sp-v2:{version}:{first_started_at}:{max_seen_unix}:{stage_str}");
    hex_encode(&hmac_sha256(key, payload.as_bytes()))
}

fn write_atomic_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(SELF_PROTECTION_STATE_FILE);
    static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{name}.tmp.{}.{seq}", std::process::id()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp)?;
    use std::io::Write;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    drop(file);
    if let Err(err) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

enum KeyRead {
    Missing,
    Loaded([u8; KEY_BYTES]),
    SymlinkOrNonRegular,
    Corrupt,
}

fn read_key_file(path: &Path) -> KeyRead {
    use std::io::Read;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(target_os = "macos")]
        const NOFOLLOW: i32 = libc::O_NOFOLLOW_ANY;
        #[cfg(not(target_os = "macos"))]
        const NOFOLLOW: i32 = libc::O_NOFOLLOW;
        opts.custom_flags(NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let file = match opts.open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return KeyRead::Missing,
        #[cfg(unix)]
        Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
            return KeyRead::SymlinkOrNonRegular;
        }
        Err(_) => return KeyRead::Corrupt,
    };
    let Ok(meta) = file.metadata() else {
        return KeyRead::Corrupt;
    };
    if !meta.file_type().is_file() {
        return KeyRead::SymlinkOrNonRegular;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // Reject files owned by another user or readable/writable by group/other.
        // SAFETY: `geteuid` is always safe to call and takes no pointers.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid || (meta.mode() & 0o077) != 0 {
            return KeyRead::Corrupt;
        }
    }
    if meta.len() != KEY_BYTES as u64 {
        return KeyRead::Corrupt;
    }
    let mut bytes = Vec::with_capacity(KEY_BYTES + 1);
    match file.take(KEY_BYTES as u64 + 1).read_to_end(&mut bytes) {
        Ok(_) if bytes.len() == KEY_BYTES => {
            let mut key = [0u8; KEY_BYTES];
            key.copy_from_slice(&bytes);
            KeyRead::Loaded(key)
        }
        _ => KeyRead::Corrupt,
    }
}

fn read_state_file_bounded(path: &Path) -> Result<Option<String>, AnchorStatus> {
    match crate::sensitive_file::read_regular_non_symlink_bounded_sync(path, MAX_STATE_BYTES) {
        Ok(bytes) => String::from_utf8(bytes)
            .map(Some)
            .map_err(|_| AnchorStatus::CorruptOrTampered),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) if err.kind() == std::io::ErrorKind::InvalidInput => {
            Err(AnchorStatus::SymlinkedOrNonRegular)
        }
        Err(_) => Err(AnchorStatus::CorruptOrTampered),
    }
}

fn parse_verified_v2_state(raw: &str, key: &[u8; KEY_BYTES]) -> Option<PersistedStateV2> {
    let parsed = serde_json::from_str::<PersistedStateV2>(raw).ok()?;
    if parsed.version != STATE_VERSION_V2 || parsed.first_started_at == 0 {
        return None;
    }
    let expected = state_mac_hex(
        key,
        parsed.version,
        parsed.first_started_at,
        parsed.max_seen_unix,
        parsed.hardened_stage,
    );
    constant_time_eq(expected.as_bytes(), parsed.mac.as_bytes()).then_some(parsed)
}

fn encode_v2_state(key: &[u8; KEY_BYTES], record: &AnchorRecord) -> std::io::Result<Vec<u8>> {
    let hardened_stage = if record.hardened_block {
        Some(EffectiveStage::Block)
    } else if record.first_started_at > 0
        && record.max_seen_unix.saturating_sub(record.first_started_at) >= AUTO_JUDGE_AFTER_SECS
    {
        Some(EffectiveStage::Judge)
    } else {
        None
    };
    let mac = state_mac_hex(
        key,
        STATE_VERSION_V2,
        record.first_started_at,
        record.max_seen_unix,
        hardened_stage,
    );
    serde_json::to_vec_pretty(&PersistedStateV2 {
        version: STATE_VERSION_V2,
        first_started_at: record.first_started_at,
        max_seen_unix: record.max_seen_unix,
        hardened_stage,
        mac,
    })
    .map_err(std::io::Error::other)
}

fn cleanup_stale_key_tmps(config_dir: &Path) {
    let prefix = format!(".{SELF_PROTECTION_KEY_FILE}.tmp.");
    let Ok(entries) = std::fs::read_dir(config_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name.to_string_lossy().starts_with(&prefix) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

enum AnchorLock {
    Acquired(std::fs::File),
    SymlinkOrNonRegular,
    Unavailable,
}

impl Drop for AnchorLock {
    fn drop(&mut self) {
        if let Self::Acquired(file) = self {
            let _ = file.unlock();
        }
    }
}

fn acquire_anchor_lock(config_dir: &Path) -> AnchorLock {
    let lock_path = config_dir.join(SELF_PROTECTION_LOCK_FILE);
    if let Ok(meta) = std::fs::symlink_metadata(&lock_path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return AnchorLock::SymlinkOrNonRegular;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let Ok(file) = opts.open(&lock_path) else {
        return AnchorLock::Unavailable;
    };
    if let Ok(meta) = std::fs::symlink_metadata(&lock_path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return AnchorLock::SymlinkOrNonRegular;
    }
    for attempt in 0..3 {
        match file.lock() {
            Ok(()) => return AnchorLock::Acquired(file),
            Err(_) if attempt < 2 => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(_) => return AnchorLock::Unavailable,
        }
    }
    AnchorLock::Unavailable
}

enum KeyCreateResult {
    Created,
    AlreadyExists,
}

fn generate_key_bytes() -> Result<[u8; KEY_BYTES], std::io::Error> {
    let mut key = [0u8; KEY_BYTES];
    getrandom::fill(&mut key).map_err(|_| std::io::Error::other("randomness unavailable"))?;
    Ok(key)
}

/// Atomically publish a caller-generated 32-byte private MAC key file ONLY if
/// `path` does not already exist. Propagates cleanup failure if a temporary
/// sidecar carrying the active key cannot be removed (S-7).
fn link_key_file_if_absent(
    path: &Path,
    key: &[u8; KEY_BYTES],
) -> Result<KeyCreateResult, std::io::Error> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(SELF_PROTECTION_KEY_FILE);
    static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{name}.tmp.{}.{seq}", std::process::id()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp)?;
    use std::io::Write;
    if let Err(err) = file.write_all(key).and_then(|()| file.sync_all()) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    drop(file);

    match std::fs::hard_link(&tmp, path) {
        Ok(()) => {
            std::fs::remove_file(&tmp)?;
            Ok(KeyCreateResult::Created)
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = std::fs::remove_file(&tmp);
            Ok(KeyCreateResult::AlreadyExists)
        }
        Err(err) if err.kind() == std::io::ErrorKind::Unsupported => {
            let _ = std::fs::remove_file(&tmp);
            let mut direct = std::fs::OpenOptions::new();
            direct.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                direct.mode(0o600);
            }
            match direct.open(path) {
                Ok(mut f) => {
                    f.write_all(key).and_then(|()| f.sync_all())?;
                    Ok(KeyCreateResult::Created)
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    Ok(KeyCreateResult::AlreadyExists)
                }
                Err(e) => Err(e),
            }
        }
        Err(err) => {
            let _ = std::fs::remove_file(&tmp);
            Err(err)
        }
    }
}

fn persist_v2_state(
    state_path: &Path,
    key: &[u8; KEY_BYTES],
    record: &AnchorRecord,
) -> std::io::Result<()> {
    let payload = encode_v2_state(key, record)?;
    write_atomic_private(state_path, &payload)
}

fn config_file_is_aged(config_path: Option<&Path>, now_secs: u64) -> bool {
    let Some(path) = config_path else {
        return false;
    };
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    let Ok(modified) = meta.modified() else {
        return false;
    };
    let Ok(secs) = modified.duration_since(UNIX_EPOCH).map(|d| d.as_secs()) else {
        return false;
    };
    // Future mtime relative to `now_secs` must not downgrade fail-closed escalation (S-8).
    secs > now_secs || now_secs.saturating_sub(secs) >= AUTO_BLOCK_AFTER_SECS
}

/// Current Unix wall-clock seconds (`0` only if system clock precedes 1970).
pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone)]
struct RegisteredAnchorState {
    outcome: AnchorLoadOutcome,
    config_dir: Option<PathBuf>,
    last_persisted_max_seen: u64,
    last_persisted_hardened: bool,
}

static FIRST_STARTED_AT: AtomicU64 = AtomicU64::new(0);
static EXTERNAL_HIGH_WATER_UNIX: AtomicU64 = AtomicU64::new(0);
static REGISTERED_ANCHOR: RwLock<Option<RegisteredAnchorState>> = RwLock::new(None);

/// Record an externally authenticated monotonic Unix timestamp (for example,
/// a verified portal-signed receipt `activated_at`) outside the anchor file's
/// MAC envelope (S-3) so restoring an older `(state, key)` pair cannot roll
/// back past it in-process.
pub fn observe_external_monotonic_unix(unix_secs: u64) {
    if unix_secs == 0 {
        return;
    }
    EXTERNAL_HIGH_WATER_UNIX.fetch_max(unix_secs, Ordering::AcqRel);
    let mut slot = REGISTERED_ANCHOR
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(state) = slot.as_mut()
        && state.outcome.record.status == AnchorStatus::Valid
    {
        state.outcome.record.advance(unix_secs);
    }
}

/// Register a loaded [`AnchorLoadOutcome`] (and optional config directory for
/// monotonic high-water & Day-8 latch persistence) for the active process.
pub fn register_anchor(outcome: AnchorLoadOutcome, config_dir: Option<PathBuf>) {
    FIRST_STARTED_AT.store(outcome.record.first_started_at, Ordering::Release);
    let persisted_max = outcome.record.max_seen_unix;
    let persisted_hardened = outcome.record.hardened_block;
    let mut slot = REGISTERED_ANCHOR
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *slot = Some(RegisteredAnchorState {
        outcome,
        config_dir,
        last_persisted_max_seen: persisted_max,
        last_persisted_hardened: persisted_hardened,
    });
}

/// Register the active install's persisted `first_started_at` timestamp.
pub fn register_first_started_at(ts: u64) {
    FIRST_STARTED_AT.store(ts, Ordering::Release);
    let mut slot = REGISTERED_ANCHOR
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if ts == 0 {
        *slot = None;
    } else {
        let now = current_unix_secs()
            .max(ts)
            .max(EXTERNAL_HIGH_WATER_UNIX.load(Ordering::Acquire));
        let record = AnchorRecord::valid(ts, now);
        *slot = Some(RegisteredAnchorState {
            last_persisted_max_seen: record.max_seen_unix,
            last_persisted_hardened: record.hardened_block,
            outcome: AnchorLoadOutcome {
                record,
                detail: None,
            },
            config_dir: None,
        });
    }
}

/// Clear the process-wide anchor registration (tests).
#[cfg(any(test, feature = "test-helpers"))]
pub fn clear_registered_first_started_at() {
    FIRST_STARTED_AT.store(0, Ordering::Release);
    EXTERNAL_HIGH_WATER_UNIX.store(0, Ordering::Release);
    let mut slot = REGISTERED_ANCHOR
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *slot = None;
}

/// Currently registered install `first_started_at`, if any.
pub fn registered_first_started_at() -> Option<u64> {
    let raw = FIRST_STARTED_AT.load(Ordering::Acquire);
    (raw > 0).then_some(raw)
}

/// Currently registered anchor load outcome, if any.
pub fn registered_anchor() -> Option<AnchorLoadOutcome> {
    REGISTERED_ANCHOR
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_ref()
        .map(|s| s.outcome.clone())
}

/// Resolve the effective self-protection stage against the active process's
/// registered anchor, updating the in-memory monotonic high-water mark and
/// Day-8 hardening latch as `now_secs` advances (and persisting stage
/// transitions immediately so standalone `mw-proxy mcp` retains them — S-11).
pub fn resolve_registered_stage(mode: SelfProtectionMode, now_secs: u64) -> StageResolution {
    let external = EXTERNAL_HIGH_WATER_UNIX.load(Ordering::Acquire);
    let effective = now_secs.max(external);
    let (resolution, crossed_stage) = {
        let mut slot = REGISTERED_ANCHOR
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(state) = slot.as_mut() {
            let mut crossed = false;
            if state.outcome.record.status == AnchorStatus::Valid {
                state.outcome.record.advance(effective);
                let prev_elapsed = state
                    .last_persisted_max_seen
                    .saturating_sub(state.outcome.record.first_started_at);
                let cur_elapsed = state
                    .outcome
                    .record
                    .max_seen_unix
                    .saturating_sub(state.outcome.record.first_started_at);
                crossed = state.config_dir.is_some()
                    && ((state.outcome.record.first_started_at > 0
                        && prev_elapsed < AUTO_JUDGE_AFTER_SECS
                        && cur_elapsed >= AUTO_JUDGE_AFTER_SECS)
                        || (state.outcome.record.hardened_block && !state.last_persisted_hardened));
            }
            let res = resolve_stage_with_anchor(
                mode,
                Some(&state.outcome.record),
                state.outcome.detail.as_deref(),
                effective,
            );
            (res, crossed)
        } else {
            return resolve_stage(mode, registered_first_started_at(), effective);
        }
    };
    if crossed_stage {
        let _ = advance_registered_anchor(effective);
    }
    resolution
}

/// Advance the registered anchor's monotonic high-water timestamp & Day-8
/// hardening latch and persist the updated authenticated state file when the
/// latch trips or the high-water mark moves forward significantly.
pub fn advance_registered_anchor(now_secs: u64) -> Option<AnchorRecord> {
    let effective = now_secs.max(EXTERNAL_HIGH_WATER_UNIX.load(Ordering::Acquire));
    let (record, config_dir, should_persist) = {
        let mut slot = REGISTERED_ANCHOR
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let state = slot.as_mut()?;
        if state.outcome.record.status != AnchorStatus::Valid {
            return Some(state.outcome.record.clone());
        }
        state.outcome.record.advance(effective);
        let prev_elapsed = state
            .last_persisted_max_seen
            .saturating_sub(state.outcome.record.first_started_at);
        let cur_elapsed = state
            .outcome
            .record
            .max_seen_unix
            .saturating_sub(state.outcome.record.first_started_at);
        let crossed_judge = state.outcome.record.first_started_at > 0
            && prev_elapsed < AUTO_JUDGE_AFTER_SECS
            && cur_elapsed >= AUTO_JUDGE_AFTER_SECS;
        let newly_hardened = state.outcome.record.hardened_block && !state.last_persisted_hardened;
        let stepped = state
            .outcome
            .record
            .max_seen_unix
            .saturating_sub(state.last_persisted_max_seen)
            >= HIGH_WATER_PERSIST_STEP_SECS;
        let should_persist =
            (newly_hardened || crossed_judge || stepped) && state.config_dir.is_some();
        (
            state.outcome.record.clone(),
            state.config_dir.clone(),
            should_persist,
        )
    };

    if should_persist && let Some(dir) = config_dir {
        let lock = acquire_anchor_lock(&dir);
        // S-5: never write anchor state without holding the exclusive OS lock.
        if matches!(lock, AnchorLock::Acquired(_)) {
            cleanup_stale_key_tmps(&dir);
            let key_path = dir.join(SELF_PROTECTION_KEY_FILE);
            let state_path = dir.join(SELF_PROTECTION_STATE_FILE);
            if let KeyRead::Loaded(key) = read_key_file(&key_path)
                && persist_v2_state(&state_path, &key, &record).is_ok()
            {
                let mut slot = REGISTERED_ANCHOR
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(state) = slot.as_mut() {
                    state.last_persisted_max_seen = record.max_seen_unix;
                    state.last_persisted_hardened = record.hardened_block;
                }
            }
        }
        drop(lock);
    }

    Some(record)
}

/// Read `<config_dir>/self-protection-state.json`, verify its HMAC-SHA256 tag
/// against `<config_dir>/.self-protection-state.key` and its monotonic
/// high-water/latch fields, or create both atomically with `0600` permissions.
///
/// Security invariants (Bug #9):
/// - Refuses symlinks and non-regular files for both the state file and MAC key
///   (fails closed to `Block`).
/// - Refuses corrupt JSON, unknown versions, downgrade-to-v1 when a key exists,
///   or MAC mismatch (fails closed to `Block`).
/// - Never silently resets to Day 0 on unwritable directories or invalid clock
///   (fails closed to `Judge`, or `Block` if `config_path` is aged >= 8 days).
pub fn load_or_create_anchor_in_dir(
    config_dir: &Path,
    config_path: Option<&Path>,
    now_secs: u64,
) -> AnchorLoadOutcome {
    if now_secs == 0 {
        return AnchorLoadOutcome {
            record: AnchorRecord {
                first_started_at: 0,
                max_seen_unix: 0,
                hardened_block: false,
                status: AnchorStatus::Unwritable,
            },
            detail: Some(
                "System clock returned epoch 0; self-protection anchor could not be established (fail-closed)."
                    .into(),
            ),
        };
    }

    let state_path = config_dir.join(SELF_PROTECTION_STATE_FILE);
    let key_path = config_dir.join(SELF_PROTECTION_KEY_FILE);
    let pending_path = config_dir.join(SELF_PROTECTION_PENDING_FILE);
    let external_floor = EXTERNAL_HIGH_WATER_UNIX.load(Ordering::Acquire);
    let now_with_external = now_secs.max(external_floor);

    // Ensure `config_dir` exists when possible before taking the exclusive
    // lockfile so simultaneous cold starts (`mw-proxy` + `mw-proxy mcp`)
    // serialize cleanly on `.self-protection-state.lock`.
    if !config_dir.exists() {
        let _ = std::fs::create_dir_all(config_dir);
    }
    let anchor_lock = acquire_anchor_lock(config_dir);
    match anchor_lock {
        AnchorLock::SymlinkOrNonRegular => {
            return AnchorLoadOutcome {
                record: AnchorRecord {
                    first_started_at: 0,
                    max_seen_unix: now_with_external,
                    hardened_block: true,
                    status: AnchorStatus::SymlinkedOrNonRegular,
                },
                detail: Some(
                    "Self-protection lock file is a symlink or non-regular file; failing closed to hard Block."
                        .into(),
                ),
            };
        }
        AnchorLock::Unavailable => {
            // S-5: lock acquisition failure fails closed instead of running unlocked.
            let hardened = config_file_is_aged(config_path, now_with_external);
            return AnchorLoadOutcome {
                record: AnchorRecord {
                    first_started_at: 0,
                    max_seen_unix: now_with_external,
                    hardened_block: hardened,
                    status: AnchorStatus::Unwritable,
                },
                detail: Some(
                    "Self-protection lock file could not be acquired; running fail-closed.".into(),
                ),
            };
        }
        AnchorLock::Acquired(_) => {}
    }
    cleanup_stale_key_tmps(config_dir);

    for attempt in 0..3 {
        let key_read = read_key_file(&key_path);
        if matches!(key_read, KeyRead::SymlinkOrNonRegular) {
            return AnchorLoadOutcome {
                record: AnchorRecord {
                    first_started_at: 0,
                    max_seen_unix: now_with_external,
                    hardened_block: true,
                    status: AnchorStatus::SymlinkedOrNonRegular,
                },
                detail: Some(
                    "Self-protection MAC key is a symlink or non-regular file; failing closed to hard Block."
                        .into(),
                ),
            };
        }
        if matches!(key_read, KeyRead::Corrupt) {
            return AnchorLoadOutcome {
                record: AnchorRecord {
                    first_started_at: 0,
                    max_seen_unix: now_with_external,
                    hardened_block: true,
                    status: AnchorStatus::CorruptOrTampered,
                },
                detail: Some(
                    "Self-protection MAC key is corrupt or unreadable; failing closed to hard Block."
                        .into(),
                ),
            };
        }

        match read_state_file_bounded(&state_path) {
            Ok(Some(raw)) => {
                // Try authenticated v2 first.
                if let Ok(parsed) = serde_json::from_str::<PersistedStateV2>(&raw)
                    && parsed.version == STATE_VERSION_V2
                    && parsed.first_started_at > 0
                {
                    let KeyRead::Loaded(key) = key_read else {
                        return AnchorLoadOutcome {
                            record: AnchorRecord {
                                first_started_at: 0,
                                max_seen_unix: now_with_external,
                                hardened_block: true,
                                status: AnchorStatus::CorruptOrTampered,
                            },
                            detail: Some(
                                "Authenticated self-protection-state.json is missing its MAC key; failing closed to hard Block."
                                    .into(),
                            ),
                        };
                    };
                    let expected = state_mac_hex(
                        &key,
                        parsed.version,
                        parsed.first_started_at,
                        parsed.max_seen_unix,
                        parsed.hardened_stage,
                    );
                    if !constant_time_eq(expected.as_bytes(), parsed.mac.as_bytes()) {
                        return AnchorLoadOutcome {
                            record: AnchorRecord {
                                first_started_at: 0,
                                max_seen_unix: now_with_external,
                                hardened_block: true,
                                status: AnchorStatus::CorruptOrTampered,
                            },
                            detail: Some(
                                "self-protection-state.json MAC verification failed (possible tampering); failing closed to hard Block."
                                    .into(),
                            ),
                        };
                    }
                    let mut max_seen = parsed
                        .max_seen_unix
                        .max(now_with_external)
                        .max(parsed.first_started_at);
                    if parsed.hardened_stage == Some(EffectiveStage::Judge) {
                        max_seen = max_seen.max(
                            parsed
                                .first_started_at
                                .saturating_add(AUTO_JUDGE_AFTER_SECS),
                        );
                    }
                    let hardened = parsed.hardened_stage == Some(EffectiveStage::Block)
                        || max_seen.saturating_sub(parsed.first_started_at)
                            >= AUTO_BLOCK_AFTER_SECS;
                    let record = AnchorRecord {
                        first_started_at: parsed.first_started_at,
                        max_seen_unix: max_seen,
                        hardened_block: hardened,
                        status: AnchorStatus::Valid,
                    };
                    let expected_stage = if hardened {
                        Some(EffectiveStage::Block)
                    } else if max_seen.saturating_sub(parsed.first_started_at)
                        >= AUTO_JUDGE_AFTER_SECS
                    {
                        Some(EffectiveStage::Judge)
                    } else {
                        None
                    };
                    if max_seen > parsed.max_seen_unix || expected_stage != parsed.hardened_stage {
                        let _ = persist_v2_state(&state_path, &key, &record);
                    }
                    let _ = std::fs::remove_file(&pending_path);
                    return AnchorLoadOutcome {
                        record,
                        detail: None,
                    };
                }

                // One-time migration from legacy unsigned v1.
                if let Ok(legacy) = serde_json::from_str::<PersistedStateV1>(&raw)
                    && legacy.version == STATE_VERSION_V1
                    && legacy.first_started_at > 0
                {
                    // S-6: crash recovery after key creation during v1 migration
                    // succeeds only when a matching MACed pending state exists.
                    if let KeyRead::Loaded(key) = key_read {
                        if let Ok(Some(pending_raw)) = read_state_file_bounded(&pending_path)
                            && let Some(parsed) = parse_verified_v2_state(&pending_raw, &key)
                            && parsed.first_started_at == legacy.first_started_at
                            && std::fs::rename(&pending_path, &state_path).is_ok()
                        {
                            let record = AnchorRecord::valid(
                                parsed.first_started_at,
                                now_with_external.max(parsed.max_seen_unix),
                            );
                            return AnchorLoadOutcome {
                                record,
                                detail: None,
                            };
                        }
                        return AnchorLoadOutcome {
                            record: AnchorRecord {
                                first_started_at: 0,
                                max_seen_unix: now_with_external,
                                hardened_block: true,
                                status: AnchorStatus::CorruptOrTampered,
                            },
                            detail: Some(
                                "self-protection-state.json is corrupt or tampered; failing closed to hard Block."
                                    .into(),
                            ),
                        };
                    }

                    // S-1: reject attacker-chosen future v1 timestamps or fresh
                    // v1 claims beside an already-aged config.json.
                    if legacy.first_started_at > now_secs
                        || (now_secs.saturating_sub(legacy.first_started_at)
                            < AUTO_BLOCK_AFTER_SECS
                            && config_file_is_aged(config_path, now_secs))
                    {
                        return AnchorLoadOutcome {
                            record: AnchorRecord {
                                first_started_at: 0,
                                max_seen_unix: now_with_external,
                                hardened_block: true,
                                status: AnchorStatus::CorruptOrTampered,
                            },
                            detail: Some(
                                "Legacy self-protection v1 anchor timestamp is invalid; failing closed to hard Block."
                                    .into(),
                            ),
                        };
                    }

                    let record = AnchorRecord::valid(legacy.first_started_at, now_with_external);
                    let Ok(key) = generate_key_bytes() else {
                        let hardened = config_file_is_aged(config_path, now_with_external);
                        return AnchorLoadOutcome {
                            record: AnchorRecord {
                                first_started_at: 0,
                                max_seen_unix: now_with_external,
                                hardened_block: hardened,
                                status: AnchorStatus::Unwritable,
                            },
                            detail: Some(
                                "Could not generate MAC key for self-protection v1 migration; running fail-closed."
                                    .into(),
                            ),
                        };
                    };
                    let Ok(pending_bytes) = encode_v2_state(&key, &record) else {
                        let hardened = config_file_is_aged(config_path, now_with_external);
                        return AnchorLoadOutcome {
                            record: AnchorRecord {
                                first_started_at: 0,
                                max_seen_unix: now_with_external,
                                hardened_block: hardened,
                                status: AnchorStatus::Unwritable,
                            },
                            detail: Some(
                                "Could not encode self-protection v2 state; running fail-closed."
                                    .into(),
                            ),
                        };
                    };
                    if write_atomic_private(&pending_path, &pending_bytes).is_err() {
                        let hardened = config_file_is_aged(config_path, now_with_external);
                        return AnchorLoadOutcome {
                            record: AnchorRecord {
                                first_started_at: 0,
                                max_seen_unix: now_with_external,
                                hardened_block: hardened,
                                status: AnchorStatus::Unwritable,
                            },
                            detail: Some(
                                "Could not stage self-protection v2 state; running fail-closed."
                                    .into(),
                            ),
                        };
                    }
                    match link_key_file_if_absent(&key_path, &key) {
                        Ok(KeyCreateResult::Created) => {
                            if std::fs::rename(&pending_path, &state_path).is_err() {
                                let _ = std::fs::remove_file(&pending_path);
                                let _ = std::fs::remove_file(&key_path);
                                let hardened = config_file_is_aged(config_path, now_with_external);
                                return AnchorLoadOutcome {
                                    record: AnchorRecord {
                                        first_started_at: 0,
                                        max_seen_unix: now_with_external,
                                        hardened_block: hardened,
                                        status: AnchorStatus::Unwritable,
                                    },
                                    detail: Some(
                                        "Could not commit migrated self-protection-state.json; running fail-closed."
                                            .into(),
                                    ),
                                };
                            }
                            return AnchorLoadOutcome {
                                record,
                                detail: None,
                            };
                        }
                        Ok(KeyCreateResult::AlreadyExists) if attempt < 2 => {
                            let _ = std::fs::remove_file(&pending_path);
                            continue;
                        }
                        Ok(KeyCreateResult::AlreadyExists) => {
                            // S-2: key exists while guard expected missing -> fail closed!
                            let _ = std::fs::remove_file(&pending_path);
                            return AnchorLoadOutcome {
                                record: AnchorRecord {
                                    first_started_at: 0,
                                    max_seen_unix: now_with_external,
                                    hardened_block: true,
                                    status: AnchorStatus::CorruptOrTampered,
                                },
                                detail: Some(
                                    "Self-protection MAC key appeared during v1 migration; failing closed to hard Block."
                                        .into(),
                                ),
                            };
                        }
                        Err(_) => {
                            // S-2: key-creation error fails closed to Unwritable (never Valid)!
                            let _ = std::fs::remove_file(&pending_path);
                            let hardened = config_file_is_aged(config_path, now_with_external);
                            return AnchorLoadOutcome {
                                record: AnchorRecord {
                                    first_started_at: 0,
                                    max_seen_unix: now_with_external,
                                    hardened_block: hardened,
                                    status: AnchorStatus::Unwritable,
                                },
                                detail: Some(
                                    "Could not persist MAC key during self-protection v1 migration; running fail-closed."
                                        .into(),
                                ),
                            };
                        }
                    }
                }

                // Corrupt JSON, unknown version, or v2->v1 downgrade attempt: fail closed!
                return AnchorLoadOutcome {
                    record: AnchorRecord {
                        first_started_at: 0,
                        max_seen_unix: now_with_external,
                        hardened_block: true,
                        status: AnchorStatus::CorruptOrTampered,
                    },
                    detail: Some(
                        "self-protection-state.json is corrupt or tampered; failing closed to hard Block."
                            .into(),
                    ),
                };
            }
            Ok(None) => {
                // If the MAC key ALREADY exists while the state file vanished,
                // recover ONLY if a cryptographically valid pending crash-staging
                // record matches the key (S-6); otherwise fail closed!
                if let KeyRead::Loaded(key) = key_read {
                    if let Ok(Some(pending_raw)) = read_state_file_bounded(&pending_path)
                        && let Some(parsed) = parse_verified_v2_state(&pending_raw, &key)
                        && std::fs::rename(&pending_path, &state_path).is_ok()
                    {
                        let mut record = AnchorRecord::valid(
                            parsed.first_started_at,
                            now_with_external.max(parsed.max_seen_unix),
                        );
                        if parsed.hardened_stage == Some(EffectiveStage::Block) {
                            record.hardened_block = true;
                        }
                        return AnchorLoadOutcome {
                            record,
                            detail: None,
                        };
                    }
                    return AnchorLoadOutcome {
                        record: AnchorRecord {
                            first_started_at: 0,
                            max_seen_unix: now_with_external,
                            hardened_block: true,
                            status: AnchorStatus::CorruptOrTampered,
                        },
                        detail: Some(
                            "self-protection-state.json was removed while its MAC key still exists; failing closed to hard Block."
                                .into(),
                        ),
                    };
                }

                if std::fs::create_dir_all(config_dir).is_err() {
                    let hardened = config_file_is_aged(config_path, now_with_external);
                    return AnchorLoadOutcome {
                        record: AnchorRecord {
                            first_started_at: 0,
                            max_seen_unix: now_with_external,
                            hardened_block: hardened,
                            status: AnchorStatus::Unwritable,
                        },
                        detail: Some(
                            "Could not create directory for self-protection-state.json; running fail-closed."
                                .into(),
                        ),
                    };
                }

                let record = AnchorRecord::valid(now_secs, now_with_external);
                let Ok(key) = generate_key_bytes() else {
                    let hardened = config_file_is_aged(config_path, now_with_external);
                    return AnchorLoadOutcome {
                        record: AnchorRecord {
                            first_started_at: 0,
                            max_seen_unix: now_with_external,
                            hardened_block: hardened,
                            status: AnchorStatus::Unwritable,
                        },
                        detail: Some(
                            "Could not generate MAC key for self-protection-state.json; running fail-closed."
                                .into(),
                        ),
                    };
                };
                let Ok(pending_bytes) = encode_v2_state(&key, &record) else {
                    let hardened = config_file_is_aged(config_path, now_with_external);
                    return AnchorLoadOutcome {
                        record: AnchorRecord {
                            first_started_at: 0,
                            max_seen_unix: now_with_external,
                            hardened_block: hardened,
                            status: AnchorStatus::Unwritable,
                        },
                        detail: Some(
                            "Could not encode self-protection-state.json; running fail-closed."
                                .into(),
                        ),
                    };
                };
                if write_atomic_private(&pending_path, &pending_bytes).is_err() {
                    let hardened = config_file_is_aged(config_path, now_with_external);
                    return AnchorLoadOutcome {
                        record: AnchorRecord {
                            first_started_at: 0,
                            max_seen_unix: now_with_external,
                            hardened_block: hardened,
                            status: AnchorStatus::Unwritable,
                        },
                        detail: Some(
                            "Could not stage self-protection-state.json; running fail-closed."
                                .into(),
                        ),
                    };
                }
                match link_key_file_if_absent(&key_path, &key) {
                    Ok(KeyCreateResult::Created) => {
                        match std::fs::rename(&pending_path, &state_path) {
                            Ok(()) => {
                                return AnchorLoadOutcome {
                                    record,
                                    detail: None,
                                };
                            }
                            Err(_) => {
                                let _ = std::fs::remove_file(&pending_path);
                                if !state_path.exists() {
                                    let _ = std::fs::remove_file(&key_path);
                                }
                                let hardened = config_file_is_aged(config_path, now_with_external);
                                return AnchorLoadOutcome {
                                record: AnchorRecord {
                                    first_started_at: 0,
                                    max_seen_unix: now_with_external,
                                    hardened_block: hardened,
                                    status: AnchorStatus::Unwritable,
                                },
                                detail: Some(
                                    "Could not write self-protection-state.json; running fail-closed."
                                        .into(),
                                ),
                            };
                            }
                        }
                    }
                    Ok(KeyCreateResult::AlreadyExists) if attempt < 2 => {
                        let _ = std::fs::remove_file(&pending_path);
                        continue;
                    }
                    _ => {
                        let _ = std::fs::remove_file(&pending_path);
                        let hardened = config_file_is_aged(config_path, now_with_external);
                        return AnchorLoadOutcome {
                            record: AnchorRecord {
                                first_started_at: 0,
                                max_seen_unix: now_with_external,
                                hardened_block: hardened,
                                status: AnchorStatus::Unwritable,
                            },
                            detail: Some(
                                "Could not write self-protection-state.json; running fail-closed."
                                    .into(),
                            ),
                        };
                    }
                }
            }
            Err(AnchorStatus::SymlinkedOrNonRegular) => {
                return AnchorLoadOutcome {
                    record: AnchorRecord {
                        first_started_at: 0,
                        max_seen_unix: now_with_external,
                        hardened_block: true,
                        status: AnchorStatus::SymlinkedOrNonRegular,
                    },
                    detail: Some(
                        "self-protection-state.json is a symlink or non-regular file; failing closed to hard Block."
                            .into(),
                    ),
                };
            }
            Err(_) => {
                return AnchorLoadOutcome {
                    record: AnchorRecord {
                        first_started_at: 0,
                        max_seen_unix: now_with_external,
                        hardened_block: true,
                        status: AnchorStatus::CorruptOrTampered,
                    },
                    detail: Some(
                        "self-protection-state.json could not be read; failing closed to hard Block."
                            .into(),
                    ),
                };
            }
        }
    }

    drop(anchor_lock);
    let hardened = config_file_is_aged(config_path, now_secs);
    AnchorLoadOutcome {
        record: AnchorRecord {
            first_started_at: 0,
            max_seen_unix: now_secs,
            hardened_block: hardened,
            status: AnchorStatus::Unwritable,
        },
        detail: Some("Could not converge self-protection anchor; running fail-closed.".into()),
    }
}

/// Compatibility helper returning `Some(first_started_at)` when a valid anchor
/// was loaded or created in `install_dir`, or `None` when anchor loading failed
/// closed (symlink, corrupt/tampered, or unwritable).
pub fn load_or_create_anchor(install_dir: &Path, now_secs: u64) -> Option<u64> {
    let outcome = load_or_create_anchor_in_dir(install_dir, None, now_secs);
    (outcome.record.status == AnchorStatus::Valid && outcome.record.first_started_at > 0)
        .then_some(outcome.record.first_started_at)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_stage_progression_day0_off_day1_judge_day8_block() {
        let t0 = 1_800_000_000u64;

        // Day 0 (Minute 0) -> Off (setup grace), next Judge in 24h (1d)
        let r0 = resolve_stage(SelfProtectionMode::Auto, Some(t0), t0);
        assert_eq!(r0.stage, EffectiveStage::Off);
        assert_eq!(r0.next_stage, Some(EffectiveStage::Judge));
        assert_eq!(r0.next_transition_in_secs, Some(AUTO_JUDGE_AFTER_SECS));
        assert!(!r0.auto_hardened);

        // Day 0 (+23h) -> still Off, next Judge in 1h
        let r_before_day1 = resolve_stage(
            SelfProtectionMode::Auto,
            Some(t0),
            t0 + AUTO_JUDGE_AFTER_SECS - 3600,
        );
        assert_eq!(r_before_day1.stage, EffectiveStage::Off);
        assert_eq!(r_before_day1.next_stage, Some(EffectiveStage::Judge));
        assert_eq!(r_before_day1.next_transition_in_secs, Some(3600));
        assert!(!r_before_day1.auto_hardened);

        // No anchor (ephemeral/in-memory) -> Day-0 setup grace Off, next Judge in 24h
        let r_ephemeral = resolve_stage(SelfProtectionMode::Auto, None, t0);
        assert_eq!(r_ephemeral.stage, EffectiveStage::Off);
        assert_eq!(r_ephemeral.next_stage, Some(EffectiveStage::Judge));
        assert_eq!(
            r_ephemeral.next_transition_in_secs,
            Some(AUTO_JUDGE_AFTER_SECS)
        );
        assert!(!r_ephemeral.auto_hardened);

        // Day 1 (+24h) -> Judge, next Block in 7d
        let r_day1 = resolve_stage(
            SelfProtectionMode::Auto,
            Some(t0),
            t0 + AUTO_JUDGE_AFTER_SECS,
        );
        assert_eq!(r_day1.stage, EffectiveStage::Judge);
        assert_eq!(r_day1.next_stage, Some(EffectiveStage::Block));
        assert_eq!(r_day1.next_transition_in_secs, Some(7 * 24 * 3600));
        assert!(!r_day1.auto_hardened);

        // 7d 23h -> still Judge
        let r_before_day8 = resolve_stage(
            SelfProtectionMode::Auto,
            Some(t0),
            t0 + AUTO_BLOCK_AFTER_SECS - 3600,
        );
        assert_eq!(r_before_day8.stage, EffectiveStage::Judge);
        assert_eq!(r_before_day8.next_stage, Some(EffectiveStage::Block));
        assert_eq!(r_before_day8.next_transition_in_secs, Some(3600));

        // 8d (192h) -> Block, auto_hardened = true
        let r_day8 = resolve_stage(
            SelfProtectionMode::Auto,
            Some(t0),
            t0 + AUTO_BLOCK_AFTER_SECS,
        );
        assert_eq!(r_day8.stage, EffectiveStage::Block);
        assert_eq!(r_day8.next_stage, None);
        assert_eq!(r_day8.next_transition_in_secs, None);
        assert!(r_day8.auto_hardened);
        assert_eq!(status_badge_text(&r_day8), "Auto · Hard-locked (Block)");
    }

    #[test]
    fn clock_backward_never_extends_grace_or_regresses_latched_stages() {
        let t0 = 1_800_000_000u64;
        // Pure resolve_stage backward jump clamps to 0 elapsed -> Day-0 Off.
        let r = resolve_stage(SelfProtectionMode::Auto, Some(t0), t0 - 5000);
        assert_eq!(r.elapsed_secs, Some(0));
        assert_eq!(r.stage, EffectiveStage::Off);
        assert!(!r.auto_hardened);

        // Monotonic AnchorRecord at Day 0 (+12h) never extends grace on backward clock jump.
        let mut day0_rec = AnchorRecord::valid(t0, t0 + 12 * 3600);
        day0_rec.advance(t0 - 5000);
        let day0_after =
            resolve_stage_with_anchor(SelfProtectionMode::Auto, Some(&day0_rec), None, t0 - 5000);
        assert_eq!(day0_after.stage, EffectiveStage::Off);
        assert_eq!(day0_after.elapsed_secs, Some(12 * 3600));
        assert_eq!(day0_after.next_transition_in_secs, Some(12 * 3600));

        // Monotonic AnchorRecord past Day 1 (Judge) never regresses to Off on backward NTP jump.
        let mut day1_rec = AnchorRecord::valid(t0, t0 + AUTO_JUDGE_AFTER_SECS + 60);
        day1_rec.advance(t0 - 50_000);
        let day1_after =
            resolve_stage_with_anchor(SelfProtectionMode::Auto, Some(&day1_rec), None, t0 - 50_000);
        assert_eq!(day1_after.stage, EffectiveStage::Judge);
        assert!(!day1_after.auto_hardened);

        // Monotonic AnchorRecord latched at Day 8 never regresses even on large NTP jump back.
        let mut rec = AnchorRecord::valid(t0, t0 + AUTO_BLOCK_AFTER_SECS);
        assert!(rec.hardened_block);
        rec.advance(t0 - 100_000);
        let after_jump =
            resolve_stage_with_anchor(SelfProtectionMode::Auto, Some(&rec), None, t0 - 100_000);
        assert_eq!(after_jump.stage, EffectiveStage::Block);
        assert!(after_jump.auto_hardened);
    }

    #[test]
    fn explicit_pins_never_auto_escalate() {
        let t0 = 1_800_000_000u64;
        let far_future = t0 + 365 * 24 * 3600;
        for (mode, expected, badge) in [
            (
                SelfProtectionMode::Off,
                EffectiveStage::Off,
                "Pinned · Off (dev mode)",
            ),
            (
                SelfProtectionMode::Judge,
                EffectiveStage::Judge,
                "Pinned · Judge",
            ),
            (
                SelfProtectionMode::Block,
                EffectiveStage::Block,
                "Pinned · Hard block",
            ),
        ] {
            let r = resolve_stage(mode, Some(t0), far_future);
            assert_eq!(r.stage, expected);
            assert_eq!(r.next_stage, None);
            assert!(!r.auto_hardened);
            assert_eq!(status_badge_text(&r), badge);
        }
    }

    static GLOBAL_ANCHOR_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn anchor_is_hmac_authenticated_monotonic_and_fails_closed() {
        let _guard = GLOBAL_ANCHOR_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let t0 = 1_800_000_123u64;
        let first = load_or_create_anchor_in_dir(dir.path(), None, t0);
        assert_eq!(first.record.status, AnchorStatus::Valid);
        assert_eq!(first.record.first_started_at, t0);
        assert!(!first.record.hardened_block);
        assert_eq!(
            resolve_stage_with_anchor(
                SelfProtectionMode::Auto,
                Some(&first.record),
                first.detail.as_deref(),
                t0,
            )
            .stage,
            EffectiveStage::Off
        );

        // Advance past Day 1 -> latches Judge on disk so backward NTP jump cannot regress to Off.
        let day1 = load_or_create_anchor_in_dir(dir.path(), None, t0 + AUTO_JUDGE_AFTER_SECS + 10);
        assert_eq!(day1.record.status, AnchorStatus::Valid);
        assert!(!day1.record.hardened_block);
        let jumped_back_day1 = load_or_create_anchor_in_dir(dir.path(), None, t0 + 60);
        assert_eq!(jumped_back_day1.record.status, AnchorStatus::Valid);
        assert_eq!(
            resolve_stage_with_anchor(
                SelfProtectionMode::Auto,
                Some(&jumped_back_day1.record),
                jumped_back_day1.detail.as_deref(),
                t0 + 60,
            )
            .stage,
            EffectiveStage::Judge
        );

        // Advance past Day 8 -> latches hardened_block on disk.
        let day8 = load_or_create_anchor_in_dir(dir.path(), None, t0 + AUTO_BLOCK_AFTER_SECS + 10);
        assert_eq!(day8.record.status, AnchorStatus::Valid);
        assert_eq!(day8.record.first_started_at, t0);
        assert!(day8.record.hardened_block);

        // Subsequent restart with backward NTP clock still resolves to Block!
        let jumped_back = load_or_create_anchor_in_dir(dir.path(), None, t0 + 60);
        assert_eq!(jumped_back.record.status, AnchorStatus::Valid);
        assert!(jumped_back.record.hardened_block);
        let res = resolve_stage_with_anchor(
            SelfProtectionMode::Auto,
            Some(&jumped_back.record),
            jumped_back.detail.as_deref(),
            t0 + 60,
        );
        assert_eq!(res.stage, EffectiveStage::Block);

        // Tampering with JSON breaks HMAC -> fail closed to Block!
        let state_path = dir.path().join(SELF_PROTECTION_STATE_FILE);
        let raw = std::fs::read_to_string(&state_path).unwrap();
        let tampered = raw.replace(&t0.to_string(), &(t0 + 999_999).to_string());
        std::fs::write(&state_path, tampered).unwrap();
        let after_tamper = load_or_create_anchor_in_dir(dir.path(), None, t0 + 999_999);
        assert_eq!(after_tamper.record.status, AnchorStatus::CorruptOrTampered);
        assert_eq!(
            resolve_stage_with_anchor(
                SelfProtectionMode::Auto,
                Some(&after_tamper.record),
                after_tamper.detail.as_deref(),
                t0 + 999_999,
            )
            .stage,
            EffectiveStage::Block
        );

        // Deleting state file while MAC key exists -> fail closed to Block!
        std::fs::remove_file(&state_path).unwrap();
        let after_delete = load_or_create_anchor_in_dir(dir.path(), None, t0 + 10);
        assert_eq!(after_delete.record.status, AnchorStatus::CorruptOrTampered);
        assert_eq!(
            resolve_stage_with_anchor(
                SelfProtectionMode::Auto,
                Some(&after_delete.record),
                after_delete.detail.as_deref(),
                t0 + 10,
            )
            .stage,
            EffectiveStage::Block
        );

        #[cfg(unix)]
        {
            let sym_dir = crate::sensitive_file::private_test_tempdir().unwrap();
            let decoy = sym_dir.path().join("decoy.json");
            std::fs::write(&decoy, r#"{"version":1,"first_started_at":1}"#).unwrap();
            std::os::unix::fs::symlink(&decoy, sym_dir.path().join(SELF_PROTECTION_STATE_FILE))
                .unwrap();
            let sym_out = load_or_create_anchor_in_dir(sym_dir.path(), None, 1_800_000_500);
            assert_eq!(sym_out.record.status, AnchorStatus::SymlinkedOrNonRegular);
            assert_eq!(
                resolve_stage_with_anchor(
                    SelfProtectionMode::Auto,
                    Some(&sym_out.record),
                    sym_out.detail.as_deref(),
                    1_800_000_500,
                )
                .stage,
                EffectiveStage::Block
            );
            assert_eq!(load_or_create_anchor(sym_dir.path(), 1_800_000_500), None);
        }
    }

    #[test]
    fn legacy_v1_migrates_once_without_key_but_rejects_downgrade_with_key() {
        let _guard = GLOBAL_ANCHOR_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let t0 = 1_800_000_000u64;
        let state_path = dir.path().join(SELF_PROTECTION_STATE_FILE);
        std::fs::write(
            &state_path,
            format!(r#"{{"version":1,"first_started_at":{t0}}}"#),
        )
        .unwrap();
        let migrated = load_or_create_anchor_in_dir(dir.path(), None, t0 + 3600);
        assert_eq!(migrated.record.status, AnchorStatus::Valid);
        assert_eq!(migrated.record.first_started_at, t0);
        assert!(dir.path().join(SELF_PROTECTION_KEY_FILE).is_file());

        // Overwriting back to unsigned v1 once the key exists is rejected!
        std::fs::write(
            &state_path,
            format!(r#"{{"version":1,"first_started_at":{}}}"#, t0 + 100_000),
        )
        .unwrap();
        let downgrade = load_or_create_anchor_in_dir(dir.path(), None, t0 + 100_000);
        assert_eq!(downgrade.record.status, AnchorStatus::CorruptOrTampered);
    }

    #[test]
    fn countdown_badge_and_readonly_reason_formatting() {
        let t0 = 1_800_000_000u64;
        let r_day0 = resolve_stage(SelfProtectionMode::Auto, Some(t0), t0 + 10 * 3600);
        assert_eq!(
            status_badge_text(&r_day0),
            "Auto · Setup grace (Off → Judge in 14h)"
        );

        let r_judge = resolve_stage(
            SelfProtectionMode::Auto,
            Some(t0),
            t0 + 24 * 3600 + 45 * 3600,
        );
        assert_eq!(
            status_badge_text(&r_judge),
            "Auto · Judge review (Judge → Hard block in 5d 3h)"
        );

        let writable_reason = auto_hardened_reason_for_mode("modelwarden_protected_file", false);
        assert!(writable_reason.starts_with("modelwarden_protected_file:"));
        assert!(writable_reason.contains("self_protection.mode"));
        assert!(!writable_reason.contains("read-only"));

        let ro_reason = auto_hardened_reason_for_mode("modelwarden_protected_file", true);
        assert!(ro_reason.starts_with("modelwarden_protected_file:"));
        assert!(ro_reason.contains("read-only"));
        assert!(ro_reason.contains("mw-proxy --init"));
    }

    #[test]
    fn s1_v1_migration_rejects_future_timestamp() {
        let _guard = GLOBAL_ANCHOR_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let t0 = 1_800_000_000u64;
        std::fs::write(
            dir.path().join(SELF_PROTECTION_STATE_FILE),
            format!(r#"{{"version":1,"first_started_at":{}}}"#, t0 + 86_400),
        )
        .unwrap();
        let outcome = load_or_create_anchor_in_dir(dir.path(), None, t0);
        assert_eq!(outcome.record.status, AnchorStatus::CorruptOrTampered);
        assert!(!dir.path().join(SELF_PROTECTION_KEY_FILE).exists());
    }

    #[test]
    fn s4_corrupt_or_symlinked_anchor_overrides_off_and_judge_pins() {
        let _guard = GLOBAL_ANCHOR_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let bad = AnchorRecord {
            first_started_at: 0,
            max_seen_unix: 1_800_000_000,
            hardened_block: false,
            status: AnchorStatus::CorruptOrTampered,
        };
        for mode in [
            SelfProtectionMode::Auto,
            SelfProtectionMode::Off,
            SelfProtectionMode::Judge,
            SelfProtectionMode::Block,
        ] {
            let res = resolve_stage_with_anchor(mode, Some(&bad), None, 1_800_000_000);
            assert_eq!(res.stage, EffectiveStage::Block);
            assert!(res.auto_hardened);
        }
        let unwritable = AnchorRecord {
            first_started_at: 0,
            max_seen_unix: 1_800_000_000,
            hardened_block: false,
            status: AnchorStatus::Unwritable,
        };
        let off_unwritable = resolve_stage_with_anchor(
            SelfProtectionMode::Off,
            Some(&unwritable),
            None,
            1_800_000_000,
        );
        assert_eq!(off_unwritable.stage, EffectiveStage::Judge);
    }

    #[test]
    fn s6_pending_authenticated_state_recovers_after_crash_without_bricking() {
        let _guard = GLOBAL_ANCHOR_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let t0 = 1_800_000_000u64;
        let key = generate_key_bytes().unwrap();
        let rec = AnchorRecord::valid(t0, t0);
        let pending = encode_v2_state(&key, &rec).unwrap();
        write_atomic_private(&dir.path().join(SELF_PROTECTION_PENDING_FILE), &pending).unwrap();
        assert!(matches!(
            link_key_file_if_absent(&dir.path().join(SELF_PROTECTION_KEY_FILE), &key).unwrap(),
            KeyCreateResult::Created
        ));

        let recovered = load_or_create_anchor_in_dir(dir.path(), None, t0 + 60);
        assert_eq!(recovered.record.status, AnchorStatus::Valid);
        assert_eq!(recovered.record.first_started_at, t0);
        assert!(dir.path().join(SELF_PROTECTION_STATE_FILE).is_file());
        assert!(!dir.path().join(SELF_PROTECTION_PENDING_FILE).exists());
    }

    #[cfg(unix)]
    #[test]
    fn s9_key_file_rejects_oversized_or_group_readable_key() {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let key_path = dir.path().join(SELF_PROTECTION_KEY_FILE);
        std::fs::write(&key_path, vec![0x42u8; KEY_BYTES]).unwrap();
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(read_key_file(&key_path), KeyRead::Corrupt));

        std::fs::write(&key_path, vec![0x42u8; KEY_BYTES + 1]).unwrap();
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(read_key_file(&key_path), KeyRead::Corrupt));
    }

    #[test]
    fn s3_external_monotonic_hint_prevents_in_process_pair_rollback() {
        let _guard = GLOBAL_ANCHOR_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let t0 = 1_800_000_000u64;
        clear_registered_first_started_at();
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let loaded = load_or_create_anchor_in_dir(dir.path(), None, t0);
        assert_eq!(loaded.record.status, AnchorStatus::Valid);
        register_anchor(loaded, Some(dir.path().to_path_buf()));

        observe_external_monotonic_unix(t0 + AUTO_BLOCK_AFTER_SECS + 10);
        let res = resolve_registered_stage(SelfProtectionMode::Auto, t0 + 10);
        assert_eq!(res.stage, EffectiveStage::Block);
        assert!(res.auto_hardened);
        clear_registered_first_started_at();
    }
}
