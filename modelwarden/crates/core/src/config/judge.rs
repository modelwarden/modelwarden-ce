use serde::{Deserialize, Serialize};

use super::ProviderAuthStyle;
use super::defaults::*;
use super::read_lists::{ClientOs, ReadLists, SelectedReadLists};
use crate::types::ProviderFormat;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JudgeReviewPolicy {
    FlaggedOnly,
    AllTools,
}

/// Maximum characters allowed in per-route `extra_instructions`.
pub const MAX_ROUTE_JUDGE_INSTRUCTIONS_CHARS: usize = 4_000;

/// Per-route Judge review mode override (`route_judge_policies[route].mode`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteJudgeMode {
    /// Inherit global `heuristics_only` and `judge.review_policy`.
    #[default]
    Inherit,
    /// Send only heuristic-flagged tool calls on this route to the Judge.
    FlaggedOnly,
    /// Send every tool call on this route to the Judge.
    AllTools,
    /// Skip the LLM Judge on this route (heuristics only; Core Hard Self-Protection
    /// remains enforced).
    SkipJudge,
}

/// Per-route override for heuristic-flagged calls when no Judge runs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteUnjudgedAction {
    #[default]
    Inherit,
    Allow,
    Ask,
    Deny,
}

/// Per-route override for `on_error` when an attempted Judge fails or times out.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteJudgeErrorAction {
    #[default]
    Inherit,
    Deny,
    Ask,
    Allow,
}

/// Basic per-route Judge policy overrides (`route_judge_policies[route_key]`).
/// Omitted / `Inherit` fields fall back to global Judge & Heuristics config.
/// Core Hard Self-Protection and owner-mode protection remain immune.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteJudgePolicy {
    #[serde(default)]
    pub mode: RouteJudgeMode,
    #[serde(default)]
    pub unjudged_flag_action: RouteUnjudgedAction,
    #[serde(default)]
    pub on_error: RouteJudgeErrorAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra_instructions: Option<String>,
}

impl RouteJudgePolicy {
    /// Return a copy with `extra_instructions` trimmed (empty -> `None`).
    pub fn normalized(&self) -> Self {
        let extra_instructions = self
            .extra_instructions
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        Self {
            mode: self.mode,
            unjudged_flag_action: self.unjudged_flag_action,
            on_error: self.on_error,
            extra_instructions,
        }
    }

    /// True when every field inherits the global Judge configuration.
    pub fn is_default(&self) -> bool {
        let normalized = self.normalized();
        normalized.mode == RouteJudgeMode::Inherit
            && normalized.unjudged_flag_action == RouteUnjudgedAction::Inherit
            && normalized.on_error == RouteJudgeErrorAction::Inherit
            && normalized.extra_instructions.is_none()
    }

    /// Validate bounds and reject disallowed control characters.
    pub fn validate(&self, field_prefix: &str) -> Result<(), String> {
        if let Some(ref text) = self.extra_instructions {
            if text.chars().count() > MAX_ROUTE_JUDGE_INSTRUCTIONS_CHARS {
                return Err(format!(
                    "{field_prefix}.extra_instructions must be at most {MAX_ROUTE_JUDGE_INSTRUCTIONS_CHARS} characters"
                ));
            }
            if text
                .chars()
                .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'))
            {
                return Err(format!(
                    "{field_prefix}.extra_instructions must not contain control characters"
                ));
            }
        }
        Ok(())
    }
}

fn default_review_policy() -> JudgeReviewPolicy {
    JudgeReviewPolicy::FlaggedOnly
}

/// What happens when a file the judge was shown has changed by the time its
/// Allow would be used (another writer edited, replaced or deleted it).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangedFileAction {
    /// Judge the call again on the new bytes, at most
    /// `judge.changed_file_rejudges` times, then ask.
    #[default]
    Rejudge,
    /// Ask at once.
    Ask,
}

/// The default and the bounds of `judge.changed_file_rejudges`.
pub const DEFAULT_CHANGED_FILE_REJUDGES: u32 = 2;
pub const MAX_CHANGED_FILE_REJUDGES: u32 = 5;

fn default_changed_file_rejudges() -> u32 {
    DEFAULT_CHANGED_FILE_REJUDGES
}

/// The default and the bounds of `judge.session_instructions_idle_ttl_secs`
/// (sliding idle expiry before untouched session judge instructions clear).
pub const DEFAULT_SESSION_INSTRUCTIONS_IDLE_TTL_SECS: u64 = 86_400;
pub const MIN_SESSION_INSTRUCTIONS_IDLE_TTL_SECS: u64 = 60;
pub const MAX_SESSION_INSTRUCTIONS_IDLE_TTL_SECS: u64 = 31_536_000;

/// Maximum length in Unicode scalar values for a custom `judge.system_prompt`.
pub const MAX_JUDGE_SYSTEM_PROMPT_CHARS: usize = 65_536;

/// Maximum byte length of a hook client label key in
/// `judge.session_instructions_require_api_key_by_client`.
const MAX_HOOK_CLIENT_LABEL_BYTES: usize = 64;

fn default_session_instructions_idle_ttl_secs() -> u64 {
    DEFAULT_SESSION_INSTRUCTIONS_IDLE_TTL_SECS
}

/// Normalize a hook client label for per-harness policy lookup: trim and
/// lowercase, folding common aliases (`cc`, `claude_code` -> `claude-code`;
/// `agy` -> `antigravity`; `pi_bolt` -> `pi-bolt`). Supports all 8 built-in
/// harnesses plus `pi-bolt` (`claude-code`, `codex`, `pi`, `pi-bolt`,
/// `opencode`, `zcode`, `antigravity`, `vibe`, `hermes`) and any custom
/// `[a-z0-9_-]` label up to 64 bytes.
pub fn normalize_hook_client_label(client: &str) -> String {
    let normalized = client.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "cc" | "claude_code" => "claude-code".to_string(),
        "agy" => "antigravity".to_string(),
        "pi_bolt" => "pi-bolt".to_string(),
        _ => normalized,
    }
}

fn is_valid_hook_client_label_key(key: &str) -> bool {
    let trimmed = key.trim();
    if trimmed.is_empty() || trimmed != key {
        return false;
    }
    let normalized = normalize_hook_client_label(trimmed);
    !normalized.is_empty()
        && normalized.len() <= MAX_HOOK_CLIENT_LABEL_BYTES
        && normalized
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// Validate a custom `judge.system_prompt`: bounded length and no NUL or
/// disallowed control characters (newlines, carriage returns, and tabs are
/// permitted).
pub fn validate_judge_system_prompt(value: &str, path: &str) -> Vec<String> {
    let mut errors = Vec::new();
    if value.chars().count() > MAX_JUDGE_SYSTEM_PROMPT_CHARS {
        errors.push(format!(
            "{path} must be at most {MAX_JUDGE_SYSTEM_PROMPT_CHARS} characters"
        ));
    }
    if value
        .chars()
        .any(|c| c == '\0' || (c.is_control() && !matches!(c, '\n' | '\r' | '\t')))
    {
        errors.push(format!(
            "{path} must not contain NUL or disallowed control characters"
        ));
    }
    errors
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagedJudgeConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_managed_judge_model")]
    pub model: String,
}

fn default_managed_judge_model() -> String {
    "modelwarden-managed-judge".to_string()
}

/// Which of the judge's context limits the saved config holds (worker-1
/// #19500). A limit left out reads as 0 here (no limit), but the old binary
/// read its own default for it; the judge context never shows less than the
/// old binary did under the same saved file, so it needs to know which.
///
/// A write never adds a limit the file left out (review #21235): a config
/// read from a file writes back only the limits that file held, or that were
/// changed since, so a licence persist or an unrelated save keeps the floor,
/// and the old binary, after a rollback, reads its own defaults for them. A
/// config built in code (a new install's first file) writes every limit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SavedLimits {
    pub context_messages: bool,
    pub script_inspection_lines: bool,
    pub tool_part_truncation: bool,
    /// `context_token_budget`: no floor reads it, but its default changed
    /// too (4,000 before 0.2.0, 32,000 now), so a write keeps it left out.
    pub context_token_budget: bool,
    /// This record was read from a saved document, so what it leaves out is
    /// left out when written.
    pub from_file: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(remote = "Self")]
pub struct JudgeConfig {
    #[serde(default)]
    pub provider_chain: Vec<JudgeProvider>,

    /// Enable adaptive real-judge learning when the signed license also grants
    /// the Pro+ smart-judge feature. The proxy strips this from effective
    /// configuration when the entitlement is unavailable.
    #[serde(default)]
    pub smart_mode: bool,

    #[serde(default = "default_review_policy")]
    pub review_policy: JudgeReviewPolicy,

    #[serde(default = "default_true")]
    pub fallback_on_error: bool,

    #[serde(default = "default_timeout")]
    pub timeout_ms: u64,

    #[serde(default = "default_retries")]
    pub max_retries: u32,

    #[serde(default)]
    pub retry_on_rate_limit: bool,

    /// How many recent conversation messages the judge is given. On top of
    /// them it gets, from before them, the user's latest requests (the proxy's
    /// `EARLIER_USER_REQUESTS`, 3, plus the newest user words when the window
    /// holds none), the latest compaction summary, and through a hook up to 5
    /// user messages the gateway restored: so 4 can send 7 or more (worker-1
    /// #21574). 0 (a value below 0 is stored as 0) means no count limit: as
    /// many as fit `context_token_budget`, the oldest assistant and tool
    /// messages shed first.
    #[serde(
        default = "context_messages_left_out",
        deserialize_with = "non_positive_is_unlimited",
        skip_serializing_if = "context_messages_stays_out"
    )]
    pub context_messages: u32,

    /// The total size of what the judge is given, in estimated tokens
    /// (characters / 4): the judged call, the conversation, files and
    /// scripts. Sections are shed or cut to fit it; a judged call larger than
    /// the whole budget is cut with an explicit marker.
    #[serde(
        default = "token_budget_left_out",
        skip_serializing_if = "token_budget_stays_out"
    )]
    pub context_token_budget: u32,

    /// Lines shown of each file or script the judge is given. 0 (or below)
    /// means no line limit: as much as fits `context_token_budget`.
    #[serde(
        default = "script_lines_left_out",
        deserialize_with = "non_positive_is_unlimited",
        skip_serializing_if = "script_lines_stay_out"
    )]
    pub script_inspection_lines: u32,

    #[serde(default = "default_true")]
    pub include_tool_args: bool,

    /// Characters shown of a judged call's bulky argument payloads (not its
    /// command, written text or source, which are always shown whole). 0 (or
    /// below) means no limit: as much as fits `context_token_budget`.
    #[serde(
        default = "truncation_left_out",
        deserialize_with = "non_positive_is_unlimited",
        skip_serializing_if = "truncation_stays_out"
    )]
    pub tool_part_truncation: u32,

    /// Which context limits the saved config holds; not a setting itself.
    #[serde(skip)]
    pub saved_limits: SavedLimits,

    /// When true (default), attach a digest (sections present, SHA-256, byte
    /// size) of the assembled judge prompt to audit events, so an audit shows
    /// which context the judge actually received. Digests never contain prompt
    /// text except under mw-proxy's dev-only `debug-unredacted` feature.
    #[serde(default = "default_true")]
    pub log_prompts: bool,

    /// Maximum completion tokens the judge LLM may emit per request. Defaults
    /// to 2048 (reasoning models need headroom); explicit user values — even
    /// below 2048 — are respected.
    #[serde(default = "default_max_tokens")]
    pub max_tokens: u32,

    #[serde(default)]
    pub self_consistency: bool,

    #[serde(default = "default_retries")]
    pub self_consistency_retries: u32,

    #[serde(default = "default_confidence_rethreshold")]
    pub confidence_rethreshold: f64,

    /// Optional custom Judge system prompt replacing the built-in default
    /// constitution and few-shot examples when non-empty. `### OUTPUT CONTRACT`
    /// is always attached automatically if absent. Empty means use the built-in
    /// default constitution. Available on all tiers including Community Edition.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub system_prompt: String,

    #[serde(default)]
    pub custom_instructions: String,

    /// The legacy single block list `judge.blocked_prefixes`, the one a
    /// version before 0.2.0 reads. Empty after loading; use
    /// [`JudgeConfig::read_lists_for`] or `read_lists`.
    ///
    /// Loading: in a file without `read_lists` (written before 0.2.0) it
    /// moves into the proxy host OS's section (owner #20126). Next to
    /// `read_lists` it is this binary's copy, so only a block no section
    /// holds joins the host's section (a block from anything that knows only
    /// this field still counts).
    ///
    /// Writing (review #21235, review #21244): every section's blocks, from the
    /// current lists, so an older version run after this one still blocks
    /// what the owner blocked. Removing a block by hand from `read_lists`
    /// means removing it here too, or the next load adds it back.
    #[serde(
        default,
        rename = "blocked_prefixes",
        serialize_with = "write_block_copy"
    )]
    #[doc(hidden)]
    pub legacy_blocked_prefixes: Vec<String>,

    /// The legacy single allow list `judge.allowed_prefixes`. Loading: in a
    /// file without `read_lists` it moves into the host OS's section; next
    /// to `read_lists` it is ignored. Always written empty (review #21237,
    /// #21244): an older version applies its one list to calls from every
    /// OS, which would widen an allow kept for one.
    #[serde(
        default,
        rename = "allowed_prefixes",
        serialize_with = "write_no_allows"
    )]
    #[doc(hidden)]
    pub legacy_allowed_prefixes: Vec<String>,

    /// The judge's file-read lists, one section per OS; the client's OS picks
    /// which apply (see `crate::config::read_lists`). An administrator's
    /// `judge-paths.json` decides whether the allows apply at all.
    /// Always written in full, every OS and both lists, so a settings row can
    /// set a list by its pointer (the old lists were also always written).
    #[serde(default = "read_lists_left_out")]
    pub read_lists: ReadLists,

    /// Share file contents (referenced files, invoked scripts and the judge's
    /// own `read_file`) with the judge. Sensitive files are never shared and
    /// shared text is redacted either way. Omitted means on.
    #[serde(default = "default_true")]
    pub share_file_contents: bool,

    /// A file the judge was shown changed before its Allow was used: judge
    /// again ([`ChangedFileAction::Rejudge`], the default) or ask at once.
    #[serde(default)]
    pub changed_file_action: ChangedFileAction,

    /// How many times a call is judged again after such a change before it
    /// becomes an Ask, 1 to [`MAX_CHANGED_FILE_REJUDGES`]. Omitted means
    /// [`DEFAULT_CHANGED_FILE_REJUDGES`].
    #[serde(default = "default_changed_file_rejudges")]
    pub changed_file_rejudges: u32,

    /// Always ask before a credential leaves the machine, even after the user
    /// approved it in the conversation (owner 2026-10-27, Reviewer/Judge #3385).
    /// Adds that rule to the judge's instructions. Omitted means off.
    #[serde(default)]
    pub always_ask_credential_egress: bool,

    /// Sliding idle TTL in seconds before untouched per-session judge
    /// instructions expire (`60..=31_536_000`, default `86_400` / 24h).
    #[serde(default = "default_session_instructions_idle_ttl_secs")]
    pub session_instructions_idle_ttl_secs: u64,

    /// Whether local loopback callers to `/v1/hooks/session-judge-instructions`
    /// and `/v1/hooks/session-goal` must authenticate with a configured API key
    /// (default `true`, secure by default). Non-loopback callers always require
    /// a valid API key regardless of this setting.
    #[serde(default = "default_true")]
    pub session_instructions_require_api_key: bool,

    /// Per-harness override map for `session_instructions_require_api_key`,
    /// keyed by client label (normalized via [`normalize_hook_client_label`]:
    /// `claude-code`, `codex`, `pi`, `opencode`, `zcode`, `antigravity`,
    /// `vibe`, or custom `[a-z0-9_-]` labels up to 64 bytes).
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub session_instructions_require_api_key_by_client: std::collections::BTreeMap<String, bool>,

    /// Programs the owner pinned by path and SHA-256 ([`TrustedProgram`]).
    /// Empty by default: the product trusts no program by name.
    #[serde(default)]
    pub trusted_programs: Vec<TrustedProgram>,

    #[serde(default)]
    pub managed: Option<ManagedJudgeConfig>,
}

/// A program the owner pinned by its absolute path and SHA-256 (Reviewer P1 L3,
/// 2026-11-29). When the judge is shown the facts of an executed program at
/// that path, it also reads "the owner pinned this program" with the note if
/// the file's SHA-256 matches, or "it changed since the owner pinned it" if
/// not. A pin adds a fact only: it never allows a call by itself, and every
/// rule still applies to the command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedProgram {
    /// Absolute path of the program file, as it is opened (no `~`).
    pub path: String,
    /// The file's SHA-256, 64 hex characters (either case).
    pub sha256: String,
    /// The owner's short note, shown to the judge with the fact.
    #[serde(default)]
    pub note: String,
}

/// Most entries in `judge.trusted_programs`.
pub const MAX_TRUSTED_PROGRAMS: usize = 64;
/// Longest `judge.trusted_programs` note, in characters.
pub const MAX_TRUSTED_PROGRAM_NOTE_CHARS: usize = 160;

/// Whether `path` is absolute on Unix (`/…`) or Windows (`C:\…`, `C:/…`).
fn trusted_path_is_absolute(path: &str) -> bool {
    let bytes = path.as_bytes();
    path.starts_with('/')
        || (bytes.len() > 2
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'\\' | b'/'))
}

impl JudgeConfig {
    /// Whether loopback session-instruction / session-goal hook requests for
    /// `client` require a configured API key. Checks per-client overrides
    /// (after [`normalize_hook_client_label`]) before falling back to
    /// `session_instructions_require_api_key`. If an unvalidated map contains
    /// conflicting aliases for the same normalized client, fails closed (`true`).
    pub fn session_instructions_requires_api_key_for(&self, client: &str) -> bool {
        let normalized = normalize_hook_client_label(client);
        if normalized.is_empty() {
            return self.session_instructions_require_api_key;
        }
        let mut matched: Option<bool> = None;
        for (key, &requires) in &self.session_instructions_require_api_key_by_client {
            if normalize_hook_client_label(key) == normalized {
                matched = Some(match matched {
                    Some(prev) => prev || requires,
                    None => requires,
                });
            }
        }
        matched.unwrap_or(self.session_instructions_require_api_key)
    }

    /// Validate `judge.session_instructions_require_api_key_by_client` keys:
    /// each key must be a valid `[a-z0-9_-]` client label (1..=64 bytes after
    /// normalization, with no surrounding whitespace) and must not collide with
    /// another key after alias normalization.
    pub fn session_instructions_api_key_errors(&self) -> Vec<String> {
        let mut errors = Vec::new();
        let mut seen = std::collections::BTreeMap::new();
        for key in self.session_instructions_require_api_key_by_client.keys() {
            if !is_valid_hook_client_label_key(key) {
                errors.push(format!(
                    "judge.session_instructions_require_api_key_by_client key '{}' must be 1..={MAX_HOOK_CLIENT_LABEL_BYTES} ASCII [a-z0-9_-] characters",
                    key.escape_default()
                ));
                continue;
            }
            let normalized = normalize_hook_client_label(key);
            if let Some(prev) = seen.insert(normalized.clone(), key.as_str()) {
                errors.push(format!(
                    "judge.session_instructions_require_api_key_by_client keys '{}' and '{}' both normalize to '{}'",
                    prev.escape_default(),
                    key.escape_default(),
                    normalized
                ));
            }
        }
        errors
    }

    /// Validation of `judge.trusted_programs`: at most
    /// [`MAX_TRUSTED_PROGRAMS`] entries; each path absolute, without control
    /// characters and listed once; each SHA-256 exactly 64 hex characters;
    /// each note at most [`MAX_TRUSTED_PROGRAM_NOTE_CHARS`] characters without
    /// control characters.
    pub fn trusted_program_errors(&self) -> Vec<String> {
        let mut errors = Vec::new();
        if self.trusted_programs.len() > MAX_TRUSTED_PROGRAMS {
            errors.push(format!(
                "judge.trusted_programs has {} entries; at most {MAX_TRUSTED_PROGRAMS}",
                self.trusted_programs.len()
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        for program in &self.trusted_programs {
            let path = program.path.as_str();
            if !trusted_path_is_absolute(path)
                || path.len() > 4096
                || path.chars().any(char::is_control)
            {
                errors.push(format!(
                    "judge.trusted_programs path '{}' must be an absolute file path without control characters",
                    path.escape_default()
                ));
            } else if !seen.insert(path) {
                errors.push(format!(
                    "judge.trusted_programs lists '{path}' more than once"
                ));
            }
            if program.sha256.len() != 64 || !program.sha256.chars().all(|c| c.is_ascii_hexdigit())
            {
                errors.push(format!(
                    "judge.trusted_programs sha256 for '{}' must be 64 hex characters",
                    path.escape_default()
                ));
            }
            if program.note.chars().count() > MAX_TRUSTED_PROGRAM_NOTE_CHARS
                || program.note.chars().any(char::is_control)
            {
                errors.push(format!(
                    "judge.trusted_programs note for '{}' must be at most {MAX_TRUSTED_PROGRAM_NOTE_CHARS} characters on one line",
                    path.escape_default()
                ));
            }
        }
        errors
    }
}

impl JudgeConfig {
    /// Configured slots, including the opt-in managed slot. This does not
    /// authorize managed access or resolve credentials: runtime callers must
    /// apply license policy and use the credential-aware chain resolver.
    pub fn configured_provider_count(&self) -> usize {
        self.provider_chain.len()
            + usize::from(self.managed.as_ref().is_some_and(|managed| managed.enabled))
    }

    pub fn has_configured_providers(&self) -> bool {
        self.configured_provider_count() != 0
    }

    /// Runtime-runnable slots exist: at least one enabled chain slot or an
    /// enabled managed slot (license entitlement checked by the runtime).
    pub fn has_enabled_providers(&self) -> bool {
        self.enabled_chain_slot_count() > 0 || self.managed.as_ref().is_some_and(|m| m.enabled)
    }

    /// Chain slots the operator has left enabled (the managed slot excluded).
    pub fn enabled_chain_slot_count(&self) -> usize {
        self.provider_chain
            .iter()
            .filter(|provider| provider.enabled)
            .count()
    }

    /// Slots are configured but none can run: every chain slot is disabled
    /// and the managed slot is off. Flagged calls then take the
    /// judge-unavailable path (`on_error`).
    pub fn every_slot_disabled(&self) -> bool {
        !self.provider_chain.is_empty()
            && self.enabled_chain_slot_count() == 0
            && !self.managed.as_ref().is_some_and(|managed| managed.enabled)
    }

    /// Drop the results of disabled slots from a per-slot list aligned with
    /// `provider_chain` (the document resolver's one-result-per-row view),
    /// keeping chain order. Runtime and replay chains use this; dashboard
    /// slot views keep the aligned list.
    pub fn retain_enabled_slots<T>(&self, aligned: Vec<T>) -> Vec<T> {
        debug_assert_eq!(aligned.len(), self.provider_chain.len());
        aligned
            .into_iter()
            .zip(&self.provider_chain)
            .filter_map(|(slot, provider)| provider.enabled.then_some(slot))
            .collect()
    }

    /// `context_messages` as a count: 0 means no count limit (the budget
    /// decides), so it reads as `u32::MAX`.
    pub fn context_message_limit(&self) -> u32 {
        unlimited_if_zero(self.context_messages)
    }

    /// `script_inspection_lines` as a line count: 0 means no line limit.
    pub fn script_line_limit(&self) -> usize {
        unlimited_if_zero(self.script_inspection_lines) as usize
    }

    /// `tool_part_truncation` as a character limit: `None` when it is 0 (no
    /// limit of its own).
    pub fn tool_part_limit(&self) -> Option<usize> {
        (self.tool_part_truncation != 0).then_some(self.tool_part_truncation as usize)
    }
}

fn unlimited_if_zero(value: u32) -> u32 {
    if value == 0 { u32::MAX } else { value }
}

/// Owner 2026-11-17: "0 and below should mean infinite" for the judge's
/// context knobs. Any integer is accepted; 0 and below are stored as 0 (no
/// limit), so a config with -1 loads instead of being rejected.
fn non_positive_is_unlimited<'de, D>(deserializer: D) -> Result<u32, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = i64::deserialize(deserializer)?;
    if value <= 0 {
        return Ok(0);
    }
    u32::try_from(value)
        .map_err(|_| serde::de::Error::custom(format!("{value} is larger than {}", u32::MAX)))
}

impl JudgeConfig {
    /// Whether a limit of 0 was left out of the saved config, so the old
    /// binary read its own default for it rather than 0.
    pub fn limit_left_out(&self, key: &str) -> bool {
        let (value, saved) = match key {
            "context_messages" => (self.context_messages, self.saved_limits.context_messages),
            "script_inspection_lines" => (
                self.script_inspection_lines,
                self.saved_limits.script_inspection_lines,
            ),
            "tool_part_truncation" => (
                self.tool_part_truncation,
                self.saved_limits.tool_part_truncation,
            ),
            _ => return false,
        };
        value == 0 && !saved
    }
}

/// The limits [`SavedLimits`] records, in this order, for [`LEFT_OUT`] and
/// [`STAYS_OUT`]: the three with a floor, then the token budget.
const LIMITS: usize = 4;

/// [`LEFT_OUT`]'s flag for `read_lists`, after the limits.
const READ_LISTS_FLAG: usize = LIMITS;

thread_local! {
    /// The limits (and whether `read_lists`) the `JudgeConfig` being
    /// deserialized left out: serde calls a field's `default` only for a key
    /// the input does not hold.
    static LEFT_OUT: std::cell::Cell<[bool; LIMITS + 1]> =
        const { std::cell::Cell::new([false; LIMITS + 1]) };
    /// The limits the `JudgeConfig` being serialized leaves out (worker-1
    /// #21235): a field's `skip_serializing_if` sees only the field.
    static STAYS_OUT: std::cell::Cell<[bool; LIMITS]> =
        const { std::cell::Cell::new([false; LIMITS]) };
    /// What the `JudgeConfig` being serialized writes as
    /// `judge.blocked_prefixes` ([`JudgeConfig::block_copy`]).
    static BLOCK_COPY: std::cell::RefCell<Option<Vec<String>>> =
        const { std::cell::RefCell::new(None) };
}

fn write_block_copy<S>(own: &[String], serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    match BLOCK_COPY.with(|cell| cell.borrow().clone()) {
        Some(copy) => copy.serialize(serializer),
        None => own.serialize(serializer),
    }
}

fn write_no_allows<S>(_: &[String], serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    Vec::<String>::new().serialize(serializer)
}

fn read_lists_left_out() -> ReadLists {
    mark_left_out(READ_LISTS_FLAG);
    ReadLists::default()
}

fn stays_out(index: usize) -> bool {
    STAYS_OUT.with(|cell| cell.get()[index])
}

fn context_messages_stays_out(_: &u32) -> bool {
    stays_out(0)
}

fn script_lines_stay_out(_: &u32) -> bool {
    stays_out(1)
}

fn truncation_stays_out(_: &u32) -> bool {
    stays_out(2)
}

fn token_budget_stays_out(_: &u32) -> bool {
    stays_out(3)
}

fn token_budget_left_out() -> u32 {
    left_out(3, default_token_budget())
}

fn mark_left_out(index: usize) {
    LEFT_OUT.with(|cell| {
        let mut flags = cell.get();
        flags[index] = true;
        cell.set(flags);
    });
}

fn left_out(index: usize, value: u32) -> u32 {
    mark_left_out(index);
    value
}

fn context_messages_left_out() -> u32 {
    left_out(0, default_context_messages())
}

fn script_lines_left_out() -> u32 {
    left_out(1, default_script_lines())
}

fn truncation_left_out() -> u32 {
    left_out(2, default_truncation())
}

impl<'de> Deserialize<'de> for JudgeConfig {
    /// The derived deserializer, streaming as before (duplicate keys and
    /// error positions unchanged), with the left-out limits recorded.
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let outer = LEFT_OUT.with(|cell| cell.replace([false; LIMITS + 1]));
        let result = JudgeConfig::deserialize(deserializer);
        let left = LEFT_OUT.with(|cell| cell.replace(outer));
        let mut config = result?;
        config.saved_limits = SavedLimits {
            context_messages: !left[0],
            script_inspection_lines: !left[1],
            tool_part_truncation: !left[2],
            context_token_budget: !left[3],
            from_file: true,
        };
        if left[READ_LISTS_FLAG] {
            config.absorb_legacy_read_lists();
        } else {
            config.absorb_block_copy();
        }
        Ok(config)
    }
}

impl JudgeConfig {
    /// The limits a write leaves out ([`SavedLimits`]): those a config read
    /// from a file left out and still holds at their default.
    fn limits_staying_out(&self) -> [bool; LIMITS] {
        if !self.saved_limits.from_file {
            return [false; LIMITS];
        }
        [
            self.limit_left_out("context_messages"),
            self.limit_left_out("script_inspection_lines"),
            self.limit_left_out("tool_part_truncation"),
            !self.saved_limits.context_token_budget
                && self.context_token_budget == default_token_budget(),
        ]
    }
}

impl JudgeConfig {
    /// Moves the legacy single lists into the host OS's `read_lists`
    /// section and empties them. Loading does this; code that sets the
    /// legacy fields directly gets the same through [`Self::read_lists_for`].
    pub fn absorb_legacy_read_lists(&mut self) {
        let blocked = std::mem::take(&mut self.legacy_blocked_prefixes);
        let allowed = std::mem::take(&mut self.legacy_allowed_prefixes);
        self.read_lists.absorb_legacy(&blocked, &allowed);
    }

    /// Next to `read_lists`, the old fields are this binary's copy for an
    /// older version (review #21235): a block no section holds joins the
    /// host's section, so one written by anything that knows only the old
    /// field still counts; the allows are dropped (review #21237).
    fn absorb_block_copy(&mut self) {
        let blocked = std::mem::take(&mut self.legacy_blocked_prefixes);
        self.legacy_allowed_prefixes.clear();
        let missing: Vec<String> = blocked
            .into_iter()
            .filter(|entry| {
                !ClientOs::ALL
                    .iter()
                    .any(|os| self.read_lists.get(*os).blocked_prefixes.contains(entry))
            })
            .collect();
        self.read_lists.absorb_legacy(&missing, &[]);
    }

    /// What `judge.blocked_prefixes` is written as (review #21244): every
    /// section's blocks, the host's first, each once, from the current lists.
    /// An older version applies its one list to calls from every OS, so more
    /// blocking there is the safe direction.
    fn block_copy(&self) -> Vec<String> {
        let lists = self.all_read_lists();
        let host = ClientOs::host();
        let others = ClientOs::ALL.into_iter().filter(|os| *os != host);
        let mut copy: Vec<String> = Vec::new();
        for os in std::iter::once(host).chain(others) {
            for entry in &lists.get(os).blocked_prefixes {
                if !copy.contains(entry) {
                    copy.push(entry.clone());
                }
            }
        }
        copy
    }

    /// Every section, with any legacy entries still set in code folded into
    /// the host's (for validation and the dashboard).
    pub fn all_read_lists(&self) -> ReadLists {
        let mut lists = self.read_lists.clone();
        lists.absorb_legacy(&self.legacy_blocked_prefixes, &self.legacy_allowed_prefixes);
        lists
    }

    /// The user's read lists for a call from `client` on this proxy host
    /// (review #20196): the host section's blocks always apply.
    pub fn read_lists_for(&self, client: ClientOs) -> SelectedReadLists {
        if self.legacy_blocked_prefixes.is_empty() && self.legacy_allowed_prefixes.is_empty() {
            return self.read_lists.select(client);
        }
        let mut lists = self.read_lists.clone();
        lists.absorb_legacy(&self.legacy_blocked_prefixes, &self.legacy_allowed_prefixes);
        lists.select(client)
    }
}

impl Serialize for JudgeConfig {
    /// The derived serializer, leaving out the limits a config read from a
    /// file left out and writing the old block list's copy (review #21235).
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let outer_limits = STAYS_OUT.with(|cell| cell.replace(self.limits_staying_out()));
        let outer_copy = BLOCK_COPY.with(|cell| cell.replace(Some(self.block_copy())));
        let result = JudgeConfig::serialize(self, serializer);
        BLOCK_COPY.with(|cell| cell.replace(outer_copy));
        STAYS_OUT.with(|cell| cell.set(outer_limits));
        result
    }
}

impl Default for JudgeConfig {
    fn default() -> Self {
        Self {
            provider_chain: Vec::new(),
            smart_mode: false,
            review_policy: default_review_policy(),
            fallback_on_error: true,
            timeout_ms: default_timeout(),
            max_retries: default_retries(),
            retry_on_rate_limit: false,
            context_messages: default_context_messages(),
            context_token_budget: default_token_budget(),
            script_inspection_lines: default_script_lines(),
            include_tool_args: true,
            tool_part_truncation: default_truncation(),
            saved_limits: SavedLimits::default(),
            log_prompts: true,
            max_tokens: default_max_tokens(),
            self_consistency: false,
            self_consistency_retries: default_retries(),
            confidence_rethreshold: default_confidence_rethreshold(),
            system_prompt: String::new(),
            custom_instructions: String::new(),
            legacy_blocked_prefixes: Vec::new(),
            legacy_allowed_prefixes: Vec::new(),
            read_lists: ReadLists::default(),
            share_file_contents: true,
            changed_file_action: ChangedFileAction::default(),
            changed_file_rejudges: default_changed_file_rejudges(),
            always_ask_credential_egress: false,
            session_instructions_idle_ttl_secs: DEFAULT_SESSION_INSTRUCTIONS_IDLE_TTL_SECS,
            session_instructions_require_api_key: true,
            session_instructions_require_api_key_by_client: std::collections::BTreeMap::new(),
            trusted_programs: Vec::new(),
            managed: None,
        }
    }
}

#[cfg(test)]
mod smart_mode_tests {
    use super::*;

    #[test]
    fn smart_mode_is_explicit_and_defaults_off() {
        assert!(!JudgeConfig::default().smart_mode);
        let omitted: JudgeConfig = serde_json::from_value(serde_json::json!({})).unwrap();
        assert!(!omitted.smart_mode);
        let enabled: JudgeConfig =
            serde_json::from_value(serde_json::json!({"smart_mode": true})).unwrap();
        assert!(enabled.smart_mode);
    }
}

/// Owner 2026-11-17: `context_token_budget` is the total; the other context
/// knobs default to no limit, and 0 or below means no limit.
#[cfg(test)]
mod context_budget_tests {
    use super::*;
    use serde_json::json;

    /// review #19500: the judge's floor reads a limit the way the old binary
    /// read the same file, so the config records which limits the file holds.
    #[test]
    fn a_limit_left_out_of_the_file_is_told_apart_from_a_saved_zero() {
        let left_out: JudgeConfig = serde_json::from_value(serde_json::json!({})).unwrap();
        for key in [
            "context_messages",
            "script_inspection_lines",
            "tool_part_truncation",
        ] {
            assert!(left_out.limit_left_out(key), "{key}");
        }
        assert!(JudgeConfig::default().limit_left_out("context_messages"));
        let saved: JudgeConfig = serde_json::from_value(serde_json::json!({
            "context_messages": 0,
            "script_inspection_lines": -1,
            "tool_part_truncation": 300
        }))
        .unwrap();
        assert!(!saved.limit_left_out("context_messages"));
        assert!(!saved.limit_left_out("script_inspection_lines"));
        assert!(!saved.limit_left_out("tool_part_truncation"));
        assert_eq!(saved.script_inspection_lines, 0);
        assert!(!left_out.limit_left_out("context_token_budget"));
        // A write keeps what the file left out (review #21235; it reversed
        // #19500's "a save writes every limit"), so the floor survives it.
        let reloaded: JudgeConfig =
            serde_json::from_value(serde_json::to_value(&left_out).unwrap()).unwrap();
        assert!(reloaded.limit_left_out("context_messages"));
        assert_eq!(reloaded.context_messages, 0);
        // Streaming as the derived struct: a repeated key is still refused.
        let repeated =
            serde_json::from_str::<JudgeConfig>(r#"{"max_retries": 1, "max_retries": 9}"#);
        assert!(
            repeated
                .unwrap_err()
                .to_string()
                .contains("duplicate field")
        );
        // A failed parse leaves no flags behind for the next one.
        let _ = serde_json::from_str::<JudgeConfig>(r#"{"context_messages": "x"}"#);
        let next: JudgeConfig = serde_json::from_str(r#"{"context_messages": 0}"#).unwrap();
        assert!(!next.limit_left_out("context_messages"));
        assert!(next.limit_left_out("script_inspection_lines"));
    }

    const LIMIT_KEYS: [&str; 4] = [
        "context_messages",
        "script_inspection_lines",
        "tool_part_truncation",
        "context_token_budget",
    ];

    fn written_keys(judge: &JudgeConfig) -> Vec<&'static str> {
        let written = serde_json::to_value(judge).unwrap();
        LIMIT_KEYS
            .into_iter()
            .filter(|key| written.get(*key).is_some())
            .collect()
    }

    /// review #21235, review #21237 (3): a write never adds a limit the file
    /// left out; the floor and the old binary's own defaults survive it.
    #[test]
    fn a_rewrite_keeps_the_limits_the_file_left_out() {
        let left_out: JudgeConfig = serde_json::from_value(json!({"timeout_ms": 9000})).unwrap();
        assert!(left_out.saved_limits.from_file);
        assert!(written_keys(&left_out).is_empty());
        let mut reloaded: JudgeConfig =
            serde_json::from_value(serde_json::to_value(&left_out).unwrap()).unwrap();
        for key in &LIMIT_KEYS[..3] {
            assert!(reloaded.limit_left_out(key), "{key}");
        }
        assert!(!reloaded.saved_limits.context_token_budget);
        assert_eq!(reloaded.context_token_budget, 32_000);
        assert_eq!(reloaded.timeout_ms, 9000);

        // What the file holds stays; a limit changed in code is written.
        let held: JudgeConfig =
            serde_json::from_value(json!({"context_messages": 0, "context_token_budget": 4000}))
                .unwrap();
        assert_eq!(
            written_keys(&held),
            ["context_messages", "context_token_budget"]
        );
        reloaded.script_inspection_lines = 50;
        reloaded.context_token_budget = 8000;
        assert_eq!(
            written_keys(&reloaded),
            ["script_inspection_lines", "context_token_budget"]
        );

        // A config built in code, as a new install's first file is, writes
        // every limit, as before.
        assert_eq!(written_keys(&JudgeConfig::default()), LIMIT_KEYS);
    }

    #[test]
    fn the_knobs_default_to_no_limit_inside_a_32k_total() {
        for judge in [
            JudgeConfig::default(),
            serde_json::from_value(json!({})).unwrap(),
        ] {
            assert_eq!(judge.context_token_budget, 32_000);
            assert_eq!(
                (
                    judge.context_messages,
                    judge.script_inspection_lines,
                    judge.tool_part_truncation
                ),
                (0, 0, 0)
            );
            assert_eq!(judge.context_message_limit(), u32::MAX);
            assert_eq!(judge.script_line_limit(), u32::MAX as usize);
            assert_eq!(judge.tool_part_limit(), None);
        }
    }

    #[test]
    fn zero_and_below_mean_no_limit_and_load() {
        for value in [json!(0), json!(-1), json!(-2_147_483_648_i64)] {
            let judge: JudgeConfig = serde_json::from_value(json!({
                "context_messages": value,
                "script_inspection_lines": value,
                "tool_part_truncation": value,
            }))
            .expect("0 and below load");
            assert_eq!(judge.context_message_limit(), u32::MAX, "{value}");
            assert_eq!(judge.script_line_limit(), u32::MAX as usize, "{value}");
            assert_eq!(judge.tool_part_limit(), None, "{value}");
            // Stored as 0, so a saved config reads back the same way.
            assert_eq!(
                serde_json::to_value(&judge).unwrap()["context_messages"],
                json!(0)
            );
        }
        let limited: JudgeConfig = serde_json::from_value(json!({
            "context_messages": 8,
            "script_inspection_lines": 600,
            "tool_part_truncation": 300,
        }))
        .unwrap();
        assert_eq!(limited.context_message_limit(), 8);
        assert_eq!(limited.script_line_limit(), 600);
        assert_eq!(limited.tool_part_limit(), Some(300));
        assert!(
            serde_json::from_value::<JudgeConfig>(json!({"context_messages": 4_294_967_296_u64}))
                .is_err()
        );
        assert!(serde_json::from_value::<JudgeConfig>(json!({"context_messages": "8"})).is_err());
    }
}

/// How a per-slot `custom_instructions` string combines with global
/// `judge.custom_instructions`. Per-slot instructions never replace
/// `judge.system_prompt` or the output contract — only the operator
/// custom-instructions section.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JudgeInstructionMode {
    /// Combine global `judge.custom_instructions` (when present) with this
    /// slot's `custom_instructions`.
    #[default]
    Append,
    /// Use this slot's `custom_instructions` in place of global
    /// `judge.custom_instructions` for this slot.
    ReplaceGlobal,
}

impl JudgeInstructionMode {
    pub fn is_default(&self) -> bool {
        matches!(self, Self::Append)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Append => "append",
            Self::ReplaceGlobal => "replace_global",
        }
    }
}

/// Maximum length in Unicode scalar values for per-slot custom judge
/// instructions.
pub const MAX_JUDGE_CUSTOM_INSTRUCTIONS_CHARS: usize = 16_384;

/// Validate per-slot custom judge instructions: bounded length and no NUL or
/// unexpected control characters (newlines and tabs are permitted).
pub fn validate_judge_custom_instructions(value: &str, path: &str) -> Vec<String> {
    let mut errors = Vec::new();
    if value.chars().count() > MAX_JUDGE_CUSTOM_INSTRUCTIONS_CHARS {
        errors.push(format!(
            "{path} must be at most {MAX_JUDGE_CUSTOM_INSTRUCTIONS_CHARS} characters"
        ));
    }
    if value
        .chars()
        .any(|c| c == '\0' || (c.is_control() && !matches!(c, '\n' | '\r' | '\t')))
    {
        errors.push(format!(
            "{path} must not contain NUL or disallowed control characters"
        ));
    }
    errors
}

/// One judge chain slot. Catalog, manual, or licensed reference shapes:
/// **referenced** — `provider_ref` points at a `provider_models` id and
/// endpoint/credential/auth are resolved from the catalog at read time
/// (none of the snapshot fields persist); **manual** — the operator-typed
/// snapshot `{model, endpoint, api_key}`, unchanged from v1. `serde`
/// defaults keep every pre-v2 config byte-compatible; `skip_serializing_if`
/// keeps ref-only entries free of snapshot fields (and blank manual keys
/// absent, so the blank-vs-placeholder ambiguity class cannot resurface).
/// `license_provider` is a third, non-secret shape resolved by verified policy.
/// `enabled` (absent = `true`, written only when `false`) keeps a slot in the
/// configuration while the runtime chain and failover skip it.
#[derive(Clone, Serialize, Deserialize)]
pub struct JudgeProvider {
    /// Operator switch for this slot. A disabled slot still counts as a
    /// configured provider: when every slot is disabled, flagged calls take
    /// the judge-unavailable path (`on_error`), never the no-judge path
    /// (`heuristics.unjudged_flag_action`).
    #[serde(
        default = "default_slot_enabled",
        skip_serializing_if = "is_slot_enabled"
    )]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_ref: Option<String>,
    /// Optional per-slot reasoning preference. `None` preserves the
    /// provider's default effort; the value is resolved against the
    /// provider's supported wire profile at request time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<crate::thinking::ThinkingLevel>,
    /// Optional per-slot generation/sampling parameter overrides (layered
    /// over the referenced catalog model's `default_parameters`). Available
    /// on all tiers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameters: Option<super::ModelParameters>,
    /// Optional per-slot custom Judge instructions (commercial Pro/Enterprise;
    /// stripped in Community Edition, while global `judge.system_prompt` and
    /// `judge.custom_instructions` remain active).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_instructions: Option<String>,
    /// How per-slot `custom_instructions` combines with global
    /// `judge.custom_instructions` (`append` by default, or `replace_global`).
    #[serde(default, skip_serializing_if = "JudgeInstructionMode::is_default")]
    pub instruction_mode: JudgeInstructionMode,
    /// Exact signed provider identity; credentials are resolved only at runtime.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_provider: Option<JudgeLicenseProviderRef>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub model: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub endpoint: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub api_key: String,
    /// External credential for a manual slot, admitted with its configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_ref: Option<crate::credentials::SecretReference>,
}

fn default_slot_enabled() -> bool {
    true
}

fn is_slot_enabled(enabled: &bool) -> bool {
    *enabled
}

/// Written by hand: a derived `Default` would make every new slot disabled.
impl Default for JudgeProvider {
    fn default() -> Self {
        Self {
            enabled: true,
            provider_ref: None,
            reasoning_effort: None,
            parameters: None,
            custom_instructions: None,
            instruction_mode: JudgeInstructionMode::Append,
            license_provider: None,
            model: String::new(),
            endpoint: String::new(),
            api_key: String::new(),
            api_key_ref: None,
        }
    }
}

impl JudgeProvider {
    /// Effective slot-level reasoning effort, giving `parameters.reasoning_effort`
    /// precedence over the legacy top-level `reasoning_effort` field.
    pub fn effective_reasoning_effort(&self) -> Option<crate::thinking::ThinkingLevel> {
        self.parameters
            .as_ref()
            .and_then(|params| params.reasoning_effort)
            .or(self.reasoning_effort)
    }

    /// Resolve effective generation parameters for this Judge slot:
    /// `catalog_defaults` overlaid by `self.parameters`, preserving full
    /// backward compatibility with `self.reasoning_effort` (applied whenever
    /// `parameters.reasoning_effort` is `None`).
    pub fn effective_parameters(
        &self,
        catalog_defaults: Option<&super::ModelParameters>,
    ) -> Option<super::ModelParameters> {
        let mut slot = self.parameters.clone().unwrap_or_default();
        if slot.reasoning_effort.is_none() {
            slot.reasoning_effort = self.reasoning_effort;
        }
        let merged = match catalog_defaults {
            Some(base) => slot.merge_over(base),
            None => slot,
        };
        (!merged.is_empty()).then_some(merged)
    }

    pub fn validate_key_reference(&self) -> Result<(), crate::credentials::CredentialError> {
        if let Some(reference) = &self.api_key_ref {
            if !self.api_key.is_empty()
                || self.provider_ref.is_some()
                || self.license_provider.is_some()
            {
                return Err(crate::credentials::CredentialError::InvalidReference);
            }
            crate::credentials::validate_secret_reference(reference)?;
        }
        Ok(())
    }

    /// Manual transport semantics are unchanged; credentials remain unresolved.
    pub fn manual_provider(&self) -> Result<super::ProviderConfig, &'static str> {
        if self.provider_ref.is_some()
            || self.license_provider.is_some()
            || self.validate_key_reference().is_err()
        {
            return Err("Manual Judge credential settings are invalid");
        }
        Ok(super::ProviderConfig {
            endpoint: self.endpoint.clone(),
            api_key: self.api_key.clone(),
            api_key_ref: self.api_key_ref.clone(),
            api_keys: if self.api_key.trim().is_empty() {
                Vec::new()
            } else {
                vec![self.api_key.clone()]
            },
            model: self.model.clone(),
            name: self.model.clone(),
            ..super::ProviderConfig::default()
        })
    }
}

impl std::fmt::Debug for JudgeProvider {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("JudgeProvider")
            .field("enabled", &self.enabled)
            .field("provider_ref", &self.provider_ref)
            .field("reasoning_effort", &self.reasoning_effort)
            .field("model", &self.model)
            .field("credentials", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

/// Non-secret local transport settings for a provider carried by the license.
/// This is deliberately distinct from a reference into the local catalog.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JudgeLicenseProviderRef {
    pub credential_ref: String,
    pub model: String,
    #[serde(default = "default_format")]
    pub format: ProviderFormat,
    #[serde(default = "default_license_auth_style")]
    pub auth_style: ProviderAuthStyle,
}

fn default_license_auth_style() -> ProviderAuthStyle {
    ProviderAuthStyle::Bearer
}

impl JudgeLicenseProviderRef {
    /// Validate only the local reference. Availability belongs to the verified
    /// policy and must not invalidate a saved config during an offline period.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.credential_ref.trim().is_empty()
            || self.credential_ref.trim() != self.credential_ref
            || self.credential_ref.chars().any(char::is_control)
        {
            return Err(
                "license_provider.credential_ref must be a nonblank exact provider identity",
            );
        }
        if self.credential_ref.eq_ignore_ascii_case("managed_judge") {
            return Err(
                "license_provider cannot reference the reserved managed_judge provider; use judge.managed",
            );
        }
        if self.model.trim().is_empty() {
            return Err("license_provider.model must be set");
        }
        if !matches!(
            self.format,
            ProviderFormat::OpenAI | ProviderFormat::OpenAIResponses
        ) {
            return Err("license_provider.format must be openai or openai_responses");
        }
        if self.auth_style == ProviderAuthStyle::None {
            return Err("license_provider.auth_style must enable authentication");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextSinksConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub workspace_listing: bool,
    #[serde(default)]
    pub git_status: bool,
    #[serde(default)]
    pub env_vars: bool,
    #[serde(default = "default_env_var_redact_keys")]
    pub env_var_redact_keys: Vec<String>,
}

impl Default for ContextSinksConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            workspace_listing: false,
            git_status: false,
            env_vars: false,
            env_var_redact_keys: default_env_var_redact_keys(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WrapperMode {
    #[default]
    Loopback,
    Remote,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemoteWrapperPeer {
    pub wrapper_id: String,
    pub endpoint: String,
    #[serde(default)]
    pub auth_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_token_ref: Option<crate::credentials::SecretReference>,
    #[serde(default)]
    pub workspace_root: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tls_ca_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_os: Option<ClientOs>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub match_hosts: Vec<String>,
}

impl RemoteWrapperPeer {
    /// Materialize a single-peer `WrapperRuntimeConfig` representing this peer
    /// in `WrapperMode::Remote`.
    pub fn to_remote_runtime(&self) -> WrapperRuntimeConfig {
        WrapperRuntimeConfig {
            mode: WrapperMode::Remote,
            endpoint: self.endpoint.clone(),
            wrapper_id: self.wrapper_id.clone(),
            auth_token: self.auth_token.clone(),
            auth_token_ref: self.auth_token_ref.clone(),
            workspace_root: self.workspace_root.clone(),
            tls_ca_path: self.tls_ca_path.clone(),
            peers: Vec::new(),
        }
    }

    /// True if `candidate` matches one of `match_hosts` case-insensitively.
    pub fn matches_host(&self, candidate: &str) -> bool {
        let trimmed = candidate.trim();
        !trimmed.is_empty()
            && self
                .match_hosts
                .iter()
                .any(|entry| entry.trim().eq_ignore_ascii_case(trimmed))
    }

    /// True if canonicalized `ip` matches any IP address entry in `match_hosts`.
    pub fn matches_ip(&self, ip: std::net::IpAddr) -> bool {
        let canonical = ip.to_canonical();
        self.match_hosts.iter().any(|entry| {
            entry
                .trim()
                .parse::<std::net::IpAddr>()
                .is_ok_and(|configured| configured.to_canonical() == canonical)
        })
    }
}

impl std::fmt::Debug for RemoteWrapperPeer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteWrapperPeer")
            .field("wrapper_id", &self.wrapper_id)
            .field("endpoint", &self.endpoint)
            .field("auth_token", &"[REDACTED]")
            .field("auth_token_ref", &self.auth_token_ref.is_some())
            .field("workspace_root", &self.workspace_root)
            .field("tls_ca_path", &self.tls_ca_path)
            .field("client_os", &self.client_os)
            .field("match_hosts", &self.match_hosts)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct WrapperRuntimeConfig {
    #[serde(default)]
    pub mode: WrapperMode,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default)]
    pub wrapper_id: String,
    #[serde(default)]
    pub auth_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_token_ref: Option<crate::credentials::SecretReference>,
    #[serde(default)]
    pub workspace_root: String,
    /// PEM CA bundle that a `wss://` remote wrapper's certificate may also
    /// chain to, besides the public roots. Empty: public roots only. Used by
    /// the wrapper connection only, never by provider or judge clients.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tls_ca_path: String,
    /// Multi-peer remote wrapper registry (Wave H2): allows a single proxy to
    /// serve multiple remote machines (Linux/Windows/macOS) simultaneously over
    /// authenticated `wss://` peers while keeping non-loopback requests isolated
    /// from the proxy's local disk.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<RemoteWrapperPeer>,
}

impl WrapperRuntimeConfig {
    pub fn peer_by_id(&self, wrapper_id: &str) -> Option<&RemoteWrapperPeer> {
        let trimmed = wrapper_id.trim();
        if trimmed.is_empty() {
            return None;
        }
        self.peers.iter().find(|peer| peer.wrapper_id == trimmed)
    }

    /// Return the unique peer whose configured IP entries in `match_hosts`
    /// match canonicalized `ip`. Returns `None` on zero or ambiguous matches.
    pub fn peer_by_ip(&self, ip: std::net::IpAddr) -> Option<&RemoteWrapperPeer> {
        let canonical = ip.to_canonical();
        let mut matched: Option<&RemoteWrapperPeer> = None;
        for peer in &self.peers {
            if peer.matches_ip(canonical) {
                if matched.is_some() {
                    return None;
                }
                matched = Some(peer);
            }
        }
        matched
    }

    /// Resolve a configured remote peer for an incoming request (review #24510).
    ///
    /// One universal rule for every caller (local and remote):
    /// - A peer is selected ONLY when the verified canonical TCP `remote_ip` is
    ///   `Some` and uniquely matches an IP entry in that peer's `match_hosts`.
    /// - Client-supplied host headers (`client_host`) are NEVER used for peer
    ///   selection or authorization.
    /// - If `requested_peer` (`X-ModelWarden-Wrapper-Peer`) is present, it must
    ///   agree with the IP-matched peer (otherwise `None`).
    pub fn match_peer(
        &self,
        requested_peer: Option<&str>,
        _client_host: Option<&str>,
        remote_ip: Option<std::net::IpAddr>,
        _is_remote_ip: bool,
    ) -> Option<&RemoteWrapperPeer> {
        let ip = remote_ip?.to_canonical();
        let peer = self.peer_by_ip(ip)?;
        if let Some(requested) = requested_peer.map(str::trim).filter(|s| !s.is_empty())
            && peer.wrapper_id != requested
        {
            return None;
        }
        Some(peer)
    }
}

impl Default for WrapperRuntimeConfig {
    fn default() -> Self {
        Self {
            mode: WrapperMode::Loopback,
            endpoint: String::new(),
            wrapper_id: String::new(),
            auth_token: String::new(),
            auth_token_ref: None,
            workspace_root: ".".into(),
            tls_ca_path: String::new(),
            peers: Vec::new(),
        }
    }
}

impl std::fmt::Debug for WrapperRuntimeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WrapperRuntimeConfig")
            .field("mode", &self.mode)
            .field("endpoint", &self.endpoint)
            .field("wrapper_id", &self.wrapper_id)
            .field("auth_token", &"[REDACTED]")
            .field("auth_token_ref", &self.auth_token_ref.is_some())
            .field("workspace_root", &self.workspace_root)
            .field("tls_ca_path", &self.tls_ca_path)
            .field("peers", &self.peers)
            .finish()
    }
}

#[cfg(test)]
mod serde_tests {
    use super::*;

    #[test]
    fn ref_only_entry_round_trips_without_snapshot_fields() {
        let provider: JudgeProvider =
            serde_json::from_str(r#"{"provider_ref": "crof_glm_5_3_flash"}"#).unwrap();
        assert_eq!(provider.provider_ref.as_deref(), Some("crof_glm_5_3_flash"));
        assert!(provider.model.is_empty());
        assert!(provider.endpoint.is_empty());
        assert!(provider.api_key.is_empty());

        let serialized = serde_json::to_value(&provider).unwrap();
        let object = serialized.as_object().unwrap();
        assert_eq!(
            object.get("provider_ref").and_then(|v| v.as_str()),
            Some("crof_glm_5_3_flash")
        );
        assert!(
            !object.contains_key("model")
                && !object.contains_key("endpoint")
                && !object.contains_key("api_key"),
            "ref-only entries must persist NONE of the snapshot fields, got: {object:?}"
        );
    }

    #[test]
    fn legacy_snapshot_entry_still_round_trips() {
        let provider: JudgeProvider = serde_json::from_str(
            r#"{"model": "judge-model", "endpoint": "https://judge.example/v1", "api_key": "sk-judge"}"#,
        )
        .unwrap();
        assert!(provider.provider_ref.is_none());
        assert_eq!(provider.model, "judge-model");
        assert_eq!(provider.endpoint, "https://judge.example/v1");
        assert_eq!(provider.api_key, "sk-judge");

        let serialized = serde_json::to_value(&provider).unwrap();
        assert_eq!(serialized["model"], "judge-model");
        assert_eq!(serialized["endpoint"], "https://judge.example/v1");
        assert_eq!(serialized["api_key"], "sk-judge");
        assert!(serialized.get("provider_ref").is_none());
    }

    #[test]
    fn blank_manual_key_serializes_omitted() {
        // Keyless manual entries (localhost judges) persist without an
        // api_key field at all — the blank-vs-placeholder ambiguity class
        // cannot resurface.
        let provider = JudgeProvider {
            enabled: true,
            license_provider: None,
            provider_ref: None,
            reasoning_effort: None,
            model: "local-judge".into(),
            endpoint: "http://localhost:11434/v1".into(),
            api_key_ref: None,
            api_key: String::new(),
            ..JudgeProvider::default()
        };
        let serialized = serde_json::to_value(&provider).unwrap();
        assert!(serialized.get("api_key").is_none());
    }

    #[test]
    fn reasoning_effort_is_optional_and_canonical() {
        use crate::thinking::ThinkingLevel;

        let selected: JudgeProvider = serde_json::from_value(serde_json::json!({
            "model": "judge",
            "endpoint": "https://judge.example/v1",
            "reasoning_effort": "xhigh"
        }))
        .expect("canonical effort parses");
        assert_eq!(selected.reasoning_effort, Some(ThinkingLevel::XHigh));
        assert_eq!(
            serde_json::to_value(&selected).unwrap()["reasoning_effort"],
            "xhigh"
        );

        let provider_default: JudgeProvider = serde_json::from_value(serde_json::json!({
            "model": "judge",
            "endpoint": "https://judge.example/v1",
            "reasoning_effort": null
        }))
        .expect("null means provider default");
        assert_eq!(provider_default.reasoning_effort, None);
        assert!(
            serde_json::to_value(&provider_default)
                .unwrap()
                .get("reasoning_effort")
                .is_none()
        );
    }
}

#[cfg(test)]
mod slot_enabled_tests {
    use super::*;

    fn manual(model: &str, enabled: Option<bool>) -> serde_json::Value {
        let mut slot = serde_json::json!({
            "model": model,
            "endpoint": "https://judge.example.test/v1",
            "api_key": "judge-key"
        });
        if let Some(enabled) = enabled {
            slot["enabled"] = enabled.into();
        }
        slot
    }

    #[test]
    fn absent_means_enabled_and_only_false_is_written() {
        let absent: JudgeProvider = serde_json::from_value(manual("a", None)).unwrap();
        assert!(absent.enabled, "existing configs stay enabled");
        assert!(
            serde_json::to_value(&absent)
                .unwrap()
                .get("enabled")
                .is_none()
        );
        assert_eq!(serde_json::to_value(&absent).unwrap(), manual("a", None));

        let off: JudgeProvider = serde_json::from_value(manual("b", Some(false))).unwrap();
        assert!(!off.enabled);
        assert_eq!(serde_json::to_value(&off).unwrap()["enabled"], false);
        let round_trip: JudgeProvider =
            serde_json::from_value(serde_json::to_value(&off).unwrap()).unwrap();
        assert!(!round_trip.enabled);

        let on: JudgeProvider = serde_json::from_value(manual("c", Some(true))).unwrap();
        assert!(on.enabled);
        assert!(serde_json::to_value(&on).unwrap().get("enabled").is_none());
    }

    #[test]
    fn default_slot_is_enabled() {
        assert!(JudgeProvider::default().enabled);
        let spread = JudgeProvider {
            provider_ref: Some("catalog-model".into()),
            ..Default::default()
        };
        assert!(spread.enabled);
    }

    #[test]
    fn retain_enabled_slots_keeps_order_and_drops_disabled() {
        let judge: JudgeConfig = serde_json::from_value(serde_json::json!({
            "provider_chain": [manual("a", None), manual("b", Some(false)), manual("c", Some(true))]
        }))
        .unwrap();
        assert_eq!(judge.retain_enabled_slots(vec![0, 1, 2]), vec![0, 2]);
        assert_eq!(judge.enabled_chain_slot_count(), 2);
        assert_eq!(
            judge.configured_provider_count(),
            3,
            "disabled slots stay configured"
        );
        assert!(!judge.every_slot_disabled());
    }

    #[test]
    fn every_slot_disabled_needs_a_non_empty_chain_and_no_managed_slot() {
        let mut judge: JudgeConfig = serde_json::from_value(serde_json::json!({
            "provider_chain": [manual("a", Some(false)), manual("b", Some(false))]
        }))
        .unwrap();
        assert!(judge.every_slot_disabled());
        assert!(
            judge.has_configured_providers(),
            "judge-unavailable, not no-judge"
        );
        assert!(judge.retain_enabled_slots(vec![0, 1]).is_empty());

        judge.managed = Some(ManagedJudgeConfig {
            enabled: true,
            model: default_managed_judge_model(),
        });
        assert!(
            !judge.every_slot_disabled(),
            "the managed slot can still run"
        );

        let empty = JudgeConfig::default();
        assert!(
            !empty.every_slot_disabled(),
            "an empty chain keeps its meaning"
        );
    }
}

/// review #21235, review #21237/#21244: the old single lists as the copy an
/// older version reads, and how a load treats that copy.
#[cfg(test)]
mod read_list_copy_tests {
    use super::*;
    use serde_json::json;

    /// How 11-21 (`60e072adf`) reads these fields: its `JudgeConfig` has no
    /// `deny_unknown_fields`, so this subset reads them as it does. The field
    /// lines are 11-21's `config/judge.rs:56–69` and `:96–107`; the defaults
    /// are its `config/defaults.rs` (3, 4,000, 200, 300).
    #[derive(Deserialize)]
    struct OldJudge {
        #[serde(default = "old_default_context_messages")]
        context_messages: u32,
        #[serde(default = "old_default_token_budget")]
        context_token_budget: u32,
        #[serde(default = "old_default_script_lines")]
        script_inspection_lines: u32,
        #[serde(default = "old_default_truncation")]
        tool_part_truncation: u32,
        #[serde(default)]
        blocked_prefixes: Vec<String>,
        #[serde(default)]
        allowed_prefixes: Vec<String>,
    }

    fn old_default_context_messages() -> u32 {
        3
    }
    fn old_default_token_budget() -> u32 {
        4000
    }
    fn old_default_script_lines() -> u32 {
        200
    }
    fn old_default_truncation() -> u32 {
        300
    }

    fn other_os() -> ClientOs {
        ClientOs::ALL
            .into_iter()
            .find(|os| *os != ClientOs::host())
            .unwrap()
    }

    /// A 0.2.0 file: host and one other section with blocks, host allows.
    fn sectioned() -> serde_json::Value {
        let mut lists = ReadLists::default();
        lists.host_mut().blocked_prefixes = vec!["/h1".into(), "/shared".into()];
        lists.host_mut().allowed_prefixes = vec!["/h1/open".into()];
        lists.get_mut(other_os()).blocked_prefixes = vec!["/o1".into(), "/shared".into()];
        json!({"read_lists": lists})
    }

    #[test]
    fn an_older_file_moves_into_the_host_section_and_stays_put_across_rewrites() {
        let older =
            json!({"blocked_prefixes": ["/a", "/b", "/a"], "allowed_prefixes": ["/a/open"]});
        let loaded: JudgeConfig = serde_json::from_value(older).unwrap();
        assert_eq!(loaded.read_lists.host().blocked_prefixes, ["/a", "/b"]);
        assert_eq!(loaded.read_lists.host().allowed_prefixes, ["/a/open"]);
        assert!(loaded.legacy_blocked_prefixes.is_empty());
        let first = serde_json::to_value(&loaded).unwrap();
        assert_eq!(first["blocked_prefixes"], json!(["/a", "/b"]));
        assert_eq!(first["allowed_prefixes"], json!([]));
        // Written and reloaded twice: the same lists, order and copy.
        let again: JudgeConfig = serde_json::from_value(first.clone()).unwrap();
        let second = serde_json::to_value(&again).unwrap();
        let third: JudgeConfig = serde_json::from_value(second.clone()).unwrap();
        assert_eq!(second, first);
        assert_eq!(serde_json::to_value(&third).unwrap(), first);
        assert_eq!(third.read_lists, loaded.read_lists);
    }

    #[test]
    fn the_copy_holds_every_sections_blocks_once_and_never_an_allow() {
        let judge: JudgeConfig = serde_json::from_value(sectioned()).unwrap();
        let written = serde_json::to_value(&judge).unwrap();
        let copy: Vec<String> =
            serde_json::from_value(written["blocked_prefixes"].clone()).unwrap();
        assert_eq!(copy, ["/h1", "/shared", "/o1"], "host first, each once");
        assert_eq!(written["allowed_prefixes"], json!([]));
        // Reloaded, nothing moves: every copied block is in a section already.
        let reloaded: JudgeConfig = serde_json::from_value(written).unwrap();
        assert_eq!(reloaded.read_lists, judge.read_lists);
    }

    #[test]
    fn next_to_read_lists_only_a_block_no_section_holds_joins_the_host() {
        let mut file = sectioned();
        file["blocked_prefixes"] = json!(["/o1", "/h1", "/added"]);
        file["allowed_prefixes"] = json!(["/wide/open"]);
        let judge: JudgeConfig = serde_json::from_value(file).unwrap();
        assert_eq!(
            judge.read_lists.host().blocked_prefixes,
            ["/h1", "/shared", "/added"]
        );
        assert_eq!(
            judge.read_lists.get(other_os()).blocked_prefixes,
            ["/o1", "/shared"]
        );
        // The old allow is ignored next to `read_lists` (fails closed).
        assert_eq!(judge.read_lists.host().allowed_prefixes, ["/h1/open"]);
        assert!(judge.legacy_allowed_prefixes.is_empty());
    }

    /// An older version run on a file this one wrote: the owner's blocks from
    /// every section, no allows, and its own defaults for the left-out limits.
    #[test]
    fn the_older_shape_reads_every_block_no_allow_and_its_own_limit_defaults() {
        let judge: JudgeConfig = serde_json::from_value(sectioned()).unwrap();
        let old: OldJudge = serde_json::from_value(serde_json::to_value(&judge).unwrap()).unwrap();
        assert_eq!(old.blocked_prefixes, ["/h1", "/shared", "/o1"]);
        assert!(old.allowed_prefixes.is_empty());
        assert_eq!(
            (
                old.context_messages,
                old.context_token_budget,
                old.script_inspection_lines,
                old.tool_part_truncation
            ),
            (3, 4000, 200, 300)
        );
    }
}

#[cfg(test)]
mod trusted_program_tests {
    use super::{JudgeConfig, MAX_TRUSTED_PROGRAMS, TrustedProgram};

    fn pin(path: &str, sha256: &str, note: &str) -> TrustedProgram {
        TrustedProgram {
            path: path.into(),
            sha256: sha256.into(),
            note: note.into(),
        }
    }

    /// L3 (Reviewer P1): empty by default, and each entry validated.
    #[test]
    fn trusted_programs_are_empty_by_default_and_validated() {
        let config = JudgeConfig::default();
        assert!(config.trusted_programs.is_empty());
        assert!(config.trusted_program_errors().is_empty());

        let good = "a".repeat(64);
        let config = JudgeConfig {
            trusted_programs: vec![
                pin("/usr/local/bin/tool", &good, "lock runner"),
                pin("C:\\Tools\\tool.exe", &good.to_uppercase(), ""),
            ],
            ..JudgeConfig::default()
        };
        assert!(
            config.trusted_program_errors().is_empty(),
            "{:?}",
            config.trusted_program_errors()
        );

        for bad in [
            pin("tool", &good, ""),
            pin("~/bin/tool", &good, ""),
            pin("/bin/tool\n", &good, ""),
            pin("/bin/tool", "abc", ""),
            pin("/bin/tool", &"g".repeat(64), ""),
            pin("/bin/tool", &good, &"n".repeat(161)),
            pin("/bin/tool", &good, "two\nlines"),
        ] {
            let config = JudgeConfig {
                trusted_programs: vec![bad.clone()],
                ..JudgeConfig::default()
            };
            assert_eq!(config.trusted_program_errors().len(), 1, "{bad:?}");
        }

        let config = JudgeConfig {
            trusted_programs: vec![pin("/bin/tool", &good, ""), pin("/bin/tool", &good, "")],
            ..JudgeConfig::default()
        };
        assert_eq!(config.trusted_program_errors().len(), 1);

        let config = JudgeConfig {
            trusted_programs: (0..=MAX_TRUSTED_PROGRAMS)
                .map(|index| pin(&format!("/bin/tool{index}"), &good, ""))
                .collect(),
            ..JudgeConfig::default()
        };
        assert_eq!(config.trusted_program_errors().len(), 1);

        // Old files without the key still load.
        let mut value = serde_json::to_value(JudgeConfig::default()).unwrap();
        value.as_object_mut().unwrap().remove("trusted_programs");
        let loaded: JudgeConfig = serde_json::from_value(value).unwrap();
        assert!(loaded.trusted_programs.is_empty());
    }
}

#[cfg(test)]
mod system_prompt_and_hook_auth_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn normalize_hook_client_label_handles_aliases_and_all_seven_harnesses() {
        assert_eq!(normalize_hook_client_label("cc"), "claude-code");
        assert_eq!(normalize_hook_client_label(" CC "), "claude-code");
        assert_eq!(normalize_hook_client_label("claude_code"), "claude-code");
        assert_eq!(normalize_hook_client_label("Claude-Code"), "claude-code");
        assert_eq!(normalize_hook_client_label("agy"), "antigravity");
        assert_eq!(normalize_hook_client_label("AGY"), "antigravity");
        for harness in [
            "claude-code",
            "codex",
            "pi",
            "opencode",
            "zcode",
            "antigravity",
            "vibe",
        ] {
            assert_eq!(normalize_hook_client_label(harness), harness);
        }
    }

    #[test]
    fn session_instructions_api_key_defaults_true_and_honors_per_client_overrides() {
        let default_cfg = JudgeConfig::default();
        assert!(default_cfg.session_instructions_require_api_key);
        assert!(
            default_cfg
                .session_instructions_require_api_key_by_client
                .is_empty()
        );
        assert!(default_cfg.session_instructions_requires_api_key_for("claude-code"));

        let deserialized: JudgeConfig = serde_json::from_value(json!({})).unwrap();
        assert!(deserialized.session_instructions_require_api_key);
        let serialized = serde_json::to_value(&deserialized).unwrap();
        assert_eq!(serialized["session_instructions_require_api_key"], true);
        assert!(
            serialized
                .get("session_instructions_require_api_key_by_client")
                .is_none()
        );
        assert!(serialized.get("system_prompt").is_none());

        let mut cfg = JudgeConfig {
            session_instructions_require_api_key: true,
            ..JudgeConfig::default()
        };
        cfg.session_instructions_require_api_key_by_client
            .insert("claude-code".into(), false);
        cfg.session_instructions_require_api_key_by_client
            .insert("antigravity".into(), false);
        assert!(!cfg.session_instructions_requires_api_key_for("claude-code"));
        assert!(!cfg.session_instructions_requires_api_key_for("claude_code"));
        assert!(!cfg.session_instructions_requires_api_key_for("cc"));
        assert!(!cfg.session_instructions_requires_api_key_for("agy"));
        assert!(!cfg.session_instructions_requires_api_key_for("antigravity"));
        assert!(cfg.session_instructions_requires_api_key_for("codex"));
        assert!(cfg.session_instructions_api_key_errors().is_empty());

        cfg.session_instructions_require_api_key = false;
        cfg.session_instructions_require_api_key_by_client.clear();
        cfg.session_instructions_require_api_key_by_client
            .insert("claude-code".into(), true);
        assert!(cfg.session_instructions_requires_api_key_for("cc"));
        assert!(!cfg.session_instructions_requires_api_key_for("codex"));
    }

    #[test]
    fn session_instructions_api_key_map_validation_rejects_bad_and_colliding_keys() {
        for bad in ["", " ", " claude-code", "../bad", "bad client", "bad.dot"] {
            let mut cfg = JudgeConfig::default();
            cfg.session_instructions_require_api_key_by_client
                .insert(bad.into(), false);
            assert!(
                !cfg.session_instructions_api_key_errors().is_empty(),
                "expected error for key {bad:?}"
            );
        }

        let mut too_long = JudgeConfig::default();
        too_long
            .session_instructions_require_api_key_by_client
            .insert("a".repeat(65), false);
        assert_eq!(too_long.session_instructions_api_key_errors().len(), 1);

        let mut colliding = JudgeConfig::default();
        colliding
            .session_instructions_require_api_key_by_client
            .insert("cc".into(), false);
        colliding
            .session_instructions_require_api_key_by_client
            .insert("claude-code".into(), true);
        assert_eq!(colliding.session_instructions_api_key_errors().len(), 1);
        // Unvalidated conflicting aliases fail closed (true).
        assert!(colliding.session_instructions_requires_api_key_for("claude-code"));
    }

    #[test]
    fn validate_judge_system_prompt_enforces_length_and_control_chars() {
        assert!(validate_judge_system_prompt("", "judge.system_prompt").is_empty());
        assert!(
            validate_judge_system_prompt("Line 1\n\tLine 2\r\n", "judge.system_prompt").is_empty()
        );
        assert!(
            validate_judge_system_prompt(
                &"x".repeat(MAX_JUDGE_SYSTEM_PROMPT_CHARS),
                "judge.system_prompt"
            )
            .is_empty()
        );
        assert_eq!(
            validate_judge_system_prompt(
                &"x".repeat(MAX_JUDGE_SYSTEM_PROMPT_CHARS + 1),
                "judge.system_prompt"
            )
            .len(),
            1
        );
        for bad in ["abc\0def", "abc\x07def", "abc\x1bdef"] {
            assert_eq!(
                validate_judge_system_prompt(bad, "judge.system_prompt").len(),
                1,
                "expected error for {bad:?}"
            );
        }
    }

    #[test]
    fn route_judge_policy_normalizes_validates_and_overlays_config() {
        use crate::config::{
            JudgeReviewPolicy, MAX_ROUTE_JUDGE_INSTRUCTIONS_CHARS, ModelWardenConfig,
            RouteJudgeErrorAction, RouteJudgeMode, RouteJudgePolicy, RouteUnjudgedAction,
        };

        let mut policy = RouteJudgePolicy {
            mode: RouteJudgeMode::AllTools,
            unjudged_flag_action: RouteUnjudgedAction::Ask,
            on_error: RouteJudgeErrorAction::Deny,
            extra_instructions: Some("  Review migration SQL carefully.\n".into()),
        };
        assert!(!policy.is_default());
        policy = policy.normalized();
        assert_eq!(
            policy.extra_instructions.as_deref(),
            Some("Review migration SQL carefully.")
        );
        assert!(policy.validate("route_judge_policies.deep").is_ok());

        let too_long = RouteJudgePolicy {
            extra_instructions: Some("a".repeat(MAX_ROUTE_JUDGE_INSTRUCTIONS_CHARS + 1)),
            ..RouteJudgePolicy::default()
        };
        assert!(too_long.validate("route_judge_policies.deep").is_err());

        let mut cfg = ModelWardenConfig::default_valid();
        cfg.route_judge_policies
            .insert("deep".into(), policy.clone());
        cfg.route_judge_policies.insert(
            "fast".into(),
            RouteJudgePolicy {
                mode: RouteJudgeMode::SkipJudge,
                unjudged_flag_action: RouteUnjudgedAction::Allow,
                on_error: RouteJudgeErrorAction::Allow,
                extra_instructions: None,
            },
        );

        let mut deep_cfg = cfg.clone();
        let deep_extra = deep_cfg.apply_route_judge_policy("deep");
        assert_eq!(
            deep_extra.as_deref(),
            Some("Review migration SQL carefully.")
        );
        assert!(!deep_cfg.heuristics_only);
        assert_eq!(deep_cfg.judge.review_policy, JudgeReviewPolicy::AllTools);
        assert_eq!(
            deep_cfg.heuristics.unjudged_flag_action,
            crate::config::heuristics::UnjudgedFlagAction::Ask
        );
        assert_eq!(deep_cfg.on_error, "deny");

        let mut fast_cfg = cfg.clone();
        assert_eq!(fast_cfg.apply_route_judge_policy("fast"), None);
        assert!(fast_cfg.heuristics_only);
        assert_eq!(
            fast_cfg.heuristics.unjudged_flag_action,
            crate::config::heuristics::UnjudgedFlagAction::Allow
        );
        assert_eq!(fast_cfg.on_error, "allow");
    }
}
