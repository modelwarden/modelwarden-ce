//! Terminal (agent session) identity for Audit and Logs (user04).
//!
//! [`ClientIdentity`] is a display copy of what a client reported about the
//! session a call came from. It never decides a verdict, a session gate, or a
//! denial limit, and never changes the judge's file root. Its `host` field may
//! only *narrow* a loopback-verified local standing-grant lookup (never select
//! or widen a machine). It is never sent to the portal, telemetry or
//! contribution. Local desktop
//! approval cards use its sanitized client and terminal display labels. A log
//! drain receives it only when that drain opts in
//! (`logging.drains[].include_terminal_identity`).
//!
//! Every identity string passes through the one sanitizer here, [`sanitize`]:
//! control, bidi and zero-width characters are removed, the value is trimmed,
//! and an over-cap value is truncated with a marker. Paths are cut in the
//! middle so their folder name survives. Each change is recorded in
//! [`ClientIdentity::adjusted`], so the dashboard can say so.

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

/// The top-level audit row key that carries the identity.
pub const AUDIT_FIELD: &str = "client_identity";
/// Byte cap for paths, marker included.
pub const PATH_CAP_BYTES: usize = 512;
/// Byte cap for every other identity string, marker included.
pub const TEXT_CAP_BYTES: usize = 128;
/// Byte cap for a terminal name, marker included: room for the 120
/// characters the client adapters keep, in any script.
pub const TERMINAL_NAME_CAP_BYTES: usize = 384;
/// Marks where a value was shortened.
pub const TRUNCATION_MARKER: &str = "…";
/// Filter key shared by every row that has no terminal identity and is not a
/// hook row. Session keys always start with `s:`, so a session named
/// `unknown` cannot collide with it.
pub const UNKNOWN_TERMINAL_KEY: &str = "unknown";
/// Label of rows that have no terminal identity and are not hook rows.
pub const UNKNOWN_TERMINAL_LABEL: &str = "unknown";
/// Shown when no host was reported.
pub const UNKNOWN_MACHINE: &str = "unknown machine";
/// Option text suffix when one session's rows report different hosts.
pub const SEVERAL_HOSTS: &str = "several hosts";

const LABEL_SEPARATOR: &str = " · ";
const OPTION_HOST_SEPARATOR: &str = " — ";
const UNKNOWN_DIR: &str = "unknown dir";
const NOT_RECORDED: &str = "not recorded";
/// Terminal cell lines: named gaps, never a guess (user04, owner design
/// 2026-10-14).
const MACHINE_NOT_REPORTED: &str = "machine not reported";
const FOLDER_NOT_REPORTED: &str = "folder not reported";
const IDENTITY_NOT_RECORDED: &str = "identity not recorded";
/// Line 3 until a client reports a terminal name: the session ID's end, said
/// to be a session ID rather than a name.
const SESSION_LINE_PREFIX: &str = "session …";
const SHORT_SESSION_CHARS: usize = 8;
const PATH_SEPARATORS: [char; 2] = ['/', '\\'];

/// The terminal (agent session) a call came from, as the client reported it.
///
/// No `deny_unknown_fields`, `#[serde(other)]` on every enum and defaults on
/// `client` and `source`: a row written by a newer version (or read after a
/// rollback) always parses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientIdentity {
    /// Hook `client` label or the routed `x-modelwarden-client` label.
    #[serde(default = "unknown_client")]
    pub client: String,
    /// The plugin version the client reported (the
    /// `x-modelwarden-client-version` header or a hook `plugin_version`
    /// field). Display only; never a verdict or matching input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_version: Option<String>,
    /// The working directory the client reported (display copy; never the
    /// judge's file root).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd_source: Option<CwdSource>,
    /// Display copy of a subagent id; never a matching input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_type: Option<String>,
    /// The client machine's host name, as reported. Never filled in from the
    /// proxy: a loopback peer does not prove the same machine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// The project root the client reported (Claude Code's
    /// `CLAUDE_PROJECT_DIR`; display copy, never the judge's file root). The
    /// Terminal label prefers its folder over the working directory's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_dir: Option<String>,
    /// The terminal's name as the client's harness reported it (a Claude Code
    /// session name, a Codex thread name, …). Display only; never the
    /// judge's input and never filled in by ModelWarden.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_name: Option<String>,
    /// Where the harness took the terminal name from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_name_source: Option<TerminalNameSource>,
    #[serde(default)]
    pub source: IdentitySource,
    /// Fields the sanitizer changed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub adjusted: Vec<FieldAdjustment>,
    /// The OS of the machine the agent runs on as its plugin reported it
    /// (`linux`, `windows`, `macos`), or the proxy host's when it reported
    /// nothing usable: the OS whose judge read lists applied (owner #20126).
    /// A display copy; the selection never reads it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_os: Option<String>,
    /// `reported`, or `default` when the proxy host's OS was used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_os_source: Option<String>,
}

fn unknown_client() -> String {
    "unknown".into()
}

/// Where the display working directory came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CwdSource {
    /// The client sent it.
    Reported,
    /// The directory stated in the request's instructions.
    Instructions,
    /// A directory stated in the instructions in the other side's form (WSL
    /// or Windows) and mapped for this proxy host (item 3). Shown as written.
    InstructionsMapped,
    #[serde(other)]
    Unknown,
}

/// Where a client's harness took the terminal name from. The wire labels are
/// the hook field `terminal_name_source` and the routed header
/// `x-modelwarden-terminal-name-source`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalNameSource {
    /// Claude Code's session name, set with `/rename`.
    ClaudeCodeCustomTitle,
    /// Claude Code's generated session title.
    ClaudeCodeAiTitle,
    /// The Codex thread name.
    CodexThreadName,
    /// OpenCode's session title.
    OpencodeSessionTitle,
    /// pi's session name.
    PiSessionName,
    /// ZCode's session title (reserved; no adapter sends it yet).
    ZcodeSessionTitle,
    /// A label this version does not know, or none.
    #[serde(other)]
    Unknown,
}

impl TerminalNameSource {
    /// The source for a wire label; an unknown label is [`Self::Unknown`].
    pub fn from_label(label: &str) -> Self {
        match label.trim() {
            "claude_code_custom_title" => Self::ClaudeCodeCustomTitle,
            "claude_code_ai_title" => Self::ClaudeCodeAiTitle,
            "codex_thread_name" => Self::CodexThreadName,
            "opencode_session_title" => Self::OpencodeSessionTitle,
            "pi_session_name" => Self::PiSessionName,
            "zcode_session_title" => Self::ZcodeSessionTitle,
            _ => Self::Unknown,
        }
    }

    /// How the detail panel names the source.
    pub fn describe(self) -> &'static str {
        match self {
            Self::ClaudeCodeCustomTitle => "Claude Code session name (/rename)",
            Self::ClaudeCodeAiTitle => "Claude Code generated title",
            Self::CodexThreadName => "Codex thread name",
            Self::OpencodeSessionTitle => "OpenCode session title",
            Self::PiSessionName => "pi session name",
            Self::ZcodeSessionTitle => "ZCode session title",
            Self::Unknown => "name from the client",
        }
    }
}

/// Which part of the request the identity was built from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentitySource {
    Hook,
    SessionHeader,
    ClientMetadata,
    /// Mistral Vibe's `x-affinity` header (its session family's root id),
    /// read only when no session header is present.
    AffinityHeader,
    /// Display-only client attribution from `x-modelwarden-client` or
    /// `User-Agent` when no explicit session was present. Carries only
    /// `client` (never `cwd`, `project_dir`, `host`, or terminal bucket).
    UserAgent,
    #[default]
    #[serde(other)]
    Unknown,
}

/// One sanitizer change to one field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldAdjustment {
    /// The identity field's wire name, for example `cwd`.
    #[serde(default)]
    pub field: String,
    #[serde(default)]
    pub kind: AdjustmentKind,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdjustmentKind {
    /// Control, bidi or zero-width characters were removed.
    Cleaned,
    /// The value was over its cap and was shortened with a marker.
    Truncated,
    #[default]
    #[serde(other)]
    Unknown,
}

/// The identity fields the sanitizer knows, with their caps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityField {
    Client,
    ClientVersion,
    Cwd,
    AgentId,
    AgentType,
    Host,
    ProjectDir,
    TerminalName,
}

impl IdentityField {
    /// The field's wire name, as recorded in [`FieldAdjustment::field`].
    pub fn name(self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::ClientVersion => "client_version",
            Self::Cwd => "cwd",
            Self::AgentId => "agent_id",
            Self::AgentType => "agent_type",
            Self::Host => "host",
            Self::ProjectDir => "project_dir",
            Self::TerminalName => "terminal_name",
        }
    }

    /// Paths are cut in the middle; every other field at the end.
    pub fn is_path(self) -> bool {
        matches!(self, Self::Cwd | Self::ProjectDir)
    }

    /// The byte cap, marker included.
    pub fn cap(self) -> usize {
        match self {
            Self::Cwd | Self::ProjectDir => PATH_CAP_BYTES,
            Self::TerminalName => TERMINAL_NAME_CAP_BYTES,
            Self::Client | Self::ClientVersion | Self::AgentId | Self::AgentType | Self::Host => {
                TEXT_CAP_BYTES
            }
        }
    }
}

impl ClientIdentity {
    /// An identity naming only its client. An empty client label becomes
    /// `unknown`.
    pub fn new(client: &str, source: IdentitySource) -> Self {
        let mut identity = Self {
            client: unknown_client(),
            client_version: None,
            cwd: None,
            cwd_source: None,
            agent_id: None,
            agent_type: None,
            host: None,
            project_dir: None,
            terminal_name: None,
            terminal_name_source: None,
            source,
            adjusted: Vec::new(),
            client_os: None,
            client_os_source: None,
        };
        if let Some(client) = identity.sanitized(IdentityField::Client, client) {
            identity.client = client;
        }
        identity
    }

    /// Sets the display working directory. A value that is empty after
    /// cleanup leaves it, and its source, absent.
    pub fn set_cwd(&mut self, raw: &str, source: CwdSource) {
        self.cwd = self.sanitized(IdentityField::Cwd, raw);
        self.cwd_source = self.cwd.as_ref().map(|_| source);
    }

    pub fn set_agent_id(&mut self, raw: &str) {
        self.agent_id = self.sanitized(IdentityField::AgentId, raw);
    }

    pub fn set_agent_type(&mut self, raw: &str) {
        self.agent_type = self.sanitized(IdentityField::AgentType, raw);
    }

    /// Sets the plugin version the client reported, for display only. An
    /// empty value after cleanup leaves it absent.
    pub fn set_client_version(&mut self, raw: &str) {
        self.client_version = self.sanitized(IdentityField::ClientVersion, raw);
    }

    /// Names the call's client OS and where it came from (owner #20126).
    /// Closed values only, so nothing the client sent is copied.
    pub fn set_client_os(&mut self, report: crate::config::ClientOsReport) {
        self.client_os = Some(report.os.as_str().to_owned());
        self.client_os_source = Some(report.source.as_str().to_owned());
    }

    /// The client label with its reported plugin version (`opencode/1.0.0`),
    /// for display only.
    pub fn client_display(&self) -> String {
        match self.client_version.as_deref() {
            Some(version) => format!("{}/{}", self.client, version),
            None => self.client.clone(),
        }
    }

    /// Sets the host the client reported. Nothing else ever fills it in.
    pub fn set_host(&mut self, raw: &str) {
        self.host = self.sanitized(IdentityField::Host, raw);
    }

    /// Sets the project root the client reported. A value that is empty
    /// after cleanup leaves it absent.
    pub fn set_project_dir(&mut self, raw: &str) {
        self.project_dir = self.sanitized(IdentityField::ProjectDir, raw);
    }

    /// Sets the terminal name the client's harness reported, with the wire
    /// label of its source. A name that is empty after cleanup leaves both
    /// absent; a missing or unknown label is [`TerminalNameSource::Unknown`].
    pub fn set_terminal_name(&mut self, raw: &str, source: Option<&str>) {
        self.terminal_name = self.sanitized(IdentityField::TerminalName, raw);
        self.terminal_name_source = self
            .terminal_name
            .as_ref()
            .map(|_| source.map_or(TerminalNameSource::Unknown, TerminalNameSource::from_label));
    }

    /// The reported host, or `unknown machine`.
    pub fn host_display(&self) -> &str {
        self.host.as_deref().unwrap_or(UNKNOWN_MACHINE)
    }

    /// Whether the sanitizer changed `field` in the given way.
    pub fn was_adjusted(&self, field: IdentityField, kind: AdjustmentKind) -> bool {
        self.adjusted
            .iter()
            .any(|adjustment| adjustment.field == field.name() && adjustment.kind == kind)
    }

    /// Sanitize a new value for `field`, replacing that field's earlier
    /// adjustment records.
    fn sanitized(&mut self, field: IdentityField, raw: &str) -> Option<String> {
        self.adjusted
            .retain(|adjustment| adjustment.field != field.name());
        sanitize(field, raw, &mut self.adjusted)
    }
}

/// Control (Cc), bidi and zero-width characters: removed from every identity
/// string so a value cannot hide text or visually impersonate another.
fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{200B}'..='\u{200D}'
                | '\u{2060}'
                | '\u{FEFF}'
        )
}

fn without_hidden(raw: &str) -> String {
    raw.chars().filter(|c| !is_hidden(*c)).collect()
}

fn record(adjusted: &mut Vec<FieldAdjustment>, field: IdentityField, kind: AdjustmentKind) {
    adjusted.push(FieldAdjustment {
        field: field.name().into(),
        kind,
    });
}

/// The largest char boundary at or below `index`.
fn floor_boundary(value: &str, index: usize) -> usize {
    let mut index = index.min(value.len());
    while !value.is_char_boundary(index) {
        index -= 1;
    }
    index
}

/// The smallest char boundary at or above `index`.
fn ceil_boundary(value: &str, index: usize) -> usize {
    let mut index = index.min(value.len());
    while !value.is_char_boundary(index) {
        index += 1;
    }
    index
}

/// Cut at the end: the longest prefix that fits with the marker.
fn truncate_end(value: &str, cap: usize) -> String {
    let keep = floor_boundary(value, cap - TRUNCATION_MARKER.len());
    format!("{}{TRUNCATION_MARKER}", &value[..keep])
}

/// Cut in the middle: `<head>…<tail>`. The tail is the separator before the
/// last component and everything after it, whenever that leaves room for a
/// head; otherwise both ends get half of the budget.
fn truncate_path(path: &str, cap: usize) -> String {
    let budget = cap - TRUNCATION_MARKER.len();
    let tail_start = path
        .trim_end_matches(PATH_SEPARATORS)
        .rfind(PATH_SEPARATORS)
        .filter(|start| path.len() - start < budget);
    let (head_end, tail_start) = match tail_start {
        Some(start) => (floor_boundary(path, budget - (path.len() - start)), start),
        None => {
            let head_end = floor_boundary(path, budget / 2);
            let tail_start = ceil_boundary(path, path.len() - (budget - head_end));
            (head_end, tail_start)
        }
    };
    format!(
        "{}{TRUNCATION_MARKER}{}",
        &path[..head_end],
        &path[tail_start..]
    )
}

/// The one sanitizer for every identity string.
///
/// 1. Remove control (Unicode Cc), bidi and zero-width characters; record
///    `cleaned`.
/// 2. Trim; a value that is then empty is absent (`None`, nothing recorded).
/// 3. Cap at [`IdentityField::cap`] bytes, marker included. Paths are cut in
///    the middle, keeping the separator and last component whole when they
///    fit; other fields are cut at the end. Record `truncated`.
///
/// Secret-pattern redaction happens later, with the rest of the audit row.
pub fn sanitize(
    field: IdentityField,
    raw: &str,
    adjusted: &mut Vec<FieldAdjustment>,
) -> Option<String> {
    let cleaned = without_hidden(raw);
    let value = cleaned.trim();
    if value.is_empty() {
        return None;
    }
    if cleaned.len() != raw.len() {
        record(adjusted, field, AdjustmentKind::Cleaned);
    }
    let cap = field.cap();
    if value.len() <= cap {
        return Some(value.to_owned());
    }
    record(adjusted, field, AdjustmentKind::Truncated);
    Some(if field.is_path() {
        truncate_path(value, cap)
    } else {
        truncate_end(value, cap)
    })
}

/// The string inside a lenient identity value. Any other JSON type yields
/// `None`, so a malformed display-only field drops only itself and never fails
/// the request.
pub fn lenient_text(value: Option<&Value>) -> Option<&str> {
    value.and_then(Value::as_str)
}

/// A percent-encoded UTF-8 header value (the routed
/// `x-modelwarden-terminal-name`), decoded. Header values are ASCII, so a
/// non-ASCII name travels as `%CE%94…`. A malformed escape or invalid UTF-8
/// yields `None`: the field is dropped, never guessed.
pub fn percent_decoded(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let hex = bytes.get(index + 1..index + 3)?;
            if !hex.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            decoded.push(u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(decoded).ok()
}

/// `deserialize_with` form of [`lenient_text`]: keep a string, drop any other
/// JSON type instead of failing the surrounding request. Use together with
/// `#[serde(default)]`.
pub fn deserialize_lenient_text<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(match Value::deserialize(deserializer)? {
        Value::String(text) => Some(text),
        _ => None,
    })
}

/// The last component of a reported path. It splits on `/` and `\`, ignores
/// trailing separators, keeps a bare root (`/`) and turns `C:\` into `C:`.
/// `None` for an empty path.
pub fn last_component(path: &str) -> Option<&str> {
    if path.is_empty() {
        return None;
    }
    let trimmed = path.trim_end_matches(PATH_SEPARATORS);
    if trimmed.is_empty() {
        // Only separators: a root, shown as its first separator.
        return Some(&path[..1]);
    }
    trimmed.rsplit(PATH_SEPARATORS).next()
}

/// The last eight characters of a session id (the whole id when shorter),
/// with hidden characters removed. The end is used because OpenCode ids
/// start with `ses_` and time-ordered ids share their leading characters.
pub fn short_session(session_id: &str) -> String {
    let visible = without_hidden(session_id);
    let skip = visible.chars().count().saturating_sub(SHORT_SESSION_CHARS);
    visible.chars().skip(skip).collect()
}

/// A hook row, recognised without an identity: its provider is `hook:<client>`
/// or its wire format is `hook`.
pub fn is_hook_row(provider: &str, wire_format: &str) -> bool {
    provider.starts_with("hook:") || wire_format == "hook"
}

/// The Terminal filter key of one session.
pub fn session_key(session_id: &str) -> String {
    format!("s:{session_id}")
}

/// What Audit and Logs show for one row. Computed per row, never stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalView {
    /// `folder · shortid`, `not recorded · shortid` or `unknown`.
    pub label: String,
    /// `agent: <type>` on a subagent's row, which stays under its parent
    /// terminal.
    pub badge: Option<String>,
    /// `s:<session_id>`, or [`UNKNOWN_TERMINAL_KEY`].
    pub key: String,
    /// Line 1 of the Terminal cell: the machine name the client reported, or
    /// a named gap. Never filled in by ModelWarden.
    pub machine: String,
    /// Line 2: the project folder (project root, else working folder), or a
    /// named gap. Empty for an unknown row.
    pub folder: String,
    /// Line 3: the terminal's name once a client reports one; until then the
    /// session ID's end, labelled as such. Empty for an unknown row.
    pub session_line: String,
}

/// The Terminal label, subagent badge and filter key of one audit row.
///
/// - With an identity: `<last component of the project dir, else of the cwd>
///   · <last 8 of session>`, or `unknown dir · …` with neither; key
///   `s:<session>`. The project dir (Claude Code's project root) keeps the
///   label stable when the agent changes directory.
/// - A hook row without one (recorded before user04): `not recorded · …`;
///   key `s:<session>`.
/// - Any other row, or a row with no session id: `unknown`, in the shared
///   `unknown` bucket.
pub fn terminal_view(
    identity: Option<&ClientIdentity>,
    session_id: &str,
    provider: &str,
    wire_format: &str,
) -> TerminalView {
    let unknown = || TerminalView {
        label: UNKNOWN_TERMINAL_LABEL.into(),
        badge: None,
        key: UNKNOWN_TERMINAL_KEY.into(),
        machine: UNKNOWN_TERMINAL_LABEL.into(),
        folder: String::new(),
        session_line: String::new(),
    };
    if session_id.trim().is_empty() {
        return unknown();
    }
    let short = short_session(session_id);
    match identity {
        // Display-only attribution without an explicit session names the
        // client in traces/audit detail without fabricating a synthetic
        // terminal session bucket (e.g. `s:model:...`).
        Some(identity) if identity.source == IdentitySource::UserAgent => unknown(),
        Some(identity) => {
            // Stored values passed the sanitizer; rows from elsewhere may not
            // have, so the displayed folder is cleaned again.
            let folder_of = |path: Option<&str>| {
                path.and_then(last_component)
                    .map(without_hidden)
                    .filter(|folder| !folder.trim().is_empty())
            };
            let folder = folder_of(identity.project_dir.as_deref())
                .or_else(|| folder_of(identity.cwd.as_deref()));
            let machine = identity
                .host
                .as_deref()
                .map(without_hidden)
                .filter(|host| !host.trim().is_empty())
                .unwrap_or_else(|| MACHINE_NOT_REPORTED.into());
            // Line 3: the harness's name for the terminal when the client
            // reported one, else the session ID's end, labelled as such.
            let session_line = identity
                .terminal_name
                .as_deref()
                .map(without_hidden)
                .filter(|name| !name.trim().is_empty())
                .unwrap_or_else(|| format!("{SESSION_LINE_PREFIX}{short}"));
            TerminalView {
                label: format!(
                    "{}{LABEL_SEPARATOR}{short}",
                    folder.as_deref().unwrap_or(UNKNOWN_DIR)
                ),
                badge: subagent_badge(identity),
                key: session_key(session_id),
                machine,
                folder: folder.unwrap_or_else(|| FOLDER_NOT_REPORTED.into()),
                session_line,
            }
        }
        None if is_hook_row(provider, wire_format) => TerminalView {
            label: format!("{NOT_RECORDED}{LABEL_SEPARATOR}{short}"),
            badge: None,
            key: session_key(session_id),
            machine: IDENTITY_NOT_RECORDED.into(),
            folder: String::new(),
            session_line: format!("{SESSION_LINE_PREFIX}{short}"),
        },
        None => unknown(),
    }
}

/// The subagent badge: `agent: <agent_type>`, or `agent: subagent` when only
/// an agent id was reported. `None` for the main agent.
pub fn subagent_badge(identity: &ClientIdentity) -> Option<String> {
    let agent_type = identity
        .agent_type
        .as_deref()
        .map(without_hidden)
        .filter(|agent_type| !agent_type.trim().is_empty());
    if agent_type.is_none() && identity.agent_id.is_none() {
        return None;
    }
    Some(format!(
        "agent: {}",
        agent_type.as_deref().unwrap_or("subagent")
    ))
}

/// The hosts one session's rows reported, for the Terminal filter option.
/// Rows without a host report nothing; host names compare case-insensitively.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum SessionHosts {
    #[default]
    None,
    One(String),
    Several,
}

impl SessionHosts {
    pub fn observe(&mut self, host: Option<&str>) {
        let Some(host) = host.map(str::trim).filter(|host| !host.is_empty()) else {
            return;
        };
        *self = match std::mem::take(self) {
            Self::None => Self::One(host.to_owned()),
            Self::One(seen) if seen.eq_ignore_ascii_case(host) => Self::One(seen),
            Self::One(_) | Self::Several => Self::Several,
        };
    }

    /// The host, `several hosts`, or `None` when no row reported one.
    pub fn display(&self) -> Option<&str> {
        match self {
            Self::None => None,
            Self::One(host) => Some(host),
            Self::Several => Some(SEVERAL_HOSTS),
        }
    }
}

/// Terminal filter option text: the newest row's label, plus the host (or
/// `several hosts`) when any row of the session reported one, for example
/// `alpha · aaaaaaaa — laptop-b`.
/// A terminal label's folder and the rest (`alpha · aaaaaaaa` gives `alpha`
/// and `aaaaaaaa`). The folder is the text before the last separator, or the
/// whole label when it has none (`unknown`), so every label has one.
pub fn terminal_label_parts(label: &str) -> (&str, Option<&str>) {
    match label.rsplit_once(LABEL_SEPARATOR) {
        Some((folder, rest)) => (folder, Some(rest)),
        None => (label, None),
    }
}

pub fn terminal_option_text(label: &str, hosts: &SessionHosts) -> String {
    match hosts.display() {
        Some(host) => format!("{label}{OPTION_HOST_SEPARATOR}{host}"),
        None => label.to_owned(),
    }
}

/// Removes the identity from a serialized audit row, for a log drain that did
/// not opt in. Only the top-level key is removed, and the other keys keep
/// their order. Returns whether one was removed.
pub fn strip_from_row(row: &mut Value) -> bool {
    row.as_object_mut()
        .and_then(|row| row.shift_remove(AUDIT_FIELD))
        .is_some()
}

#[cfg(test)]
mod tests {

    /// The plugin version is a display-only identity field: the label becomes
    /// `client/version`, and control characters are cleaned like any other
    /// identity value.
    #[test]
    fn a_reported_client_version_is_sanitized_and_displayed_with_the_client() {
        use super::{AdjustmentKind, ClientIdentity, IdentityField, IdentitySource};

        let mut identity = ClientIdentity::new("opencode", IdentitySource::Hook);
        assert_eq!(identity.client_display(), "opencode");
        identity.set_client_version("  1.0.0\u{0007}  ");
        assert_eq!(identity.client_version.as_deref(), Some("1.0.0"));
        assert_eq!(identity.client_display(), "opencode/1.0.0");
        assert!(identity.was_adjusted(IdentityField::ClientVersion, AdjustmentKind::Cleaned));
    }

    #[test]
    fn a_terminal_label_splits_at_its_last_separator() {
        use super::terminal_label_parts;
        assert_eq!(
            terminal_label_parts("alpha · aaaaaaaa"),
            ("alpha", Some("aaaaaaaa"))
        );
        assert_eq!(
            terminal_label_parts("not recorded · cccccccc"),
            ("not recorded", Some("cccccccc"))
        );
        assert_eq!(
            terminal_label_parts("a · b · cccccccc"),
            ("a · b", Some("cccccccc"))
        );
        assert_eq!(terminal_label_parts("unknown"), ("unknown", None));
    }

    /// The three Terminal cell lines: reported machine, folder, session; a
    /// missing value is named, never guessed (owner design 2026-10-14).
    #[test]
    fn the_terminal_lines_name_machine_folder_and_session() {
        let session = "ses_01JABCDEFGHJKMNPQRSTVWXYZ";
        let mut identity = ClientIdentity::new("claude-code", IdentitySource::SessionHeader);
        identity.set_cwd("/home/u/projects/ModelWarden/sub", CwdSource::Reported);
        identity.set_project_dir("/home/u/projects/ModelWarden");
        identity.set_host("workstation");
        let view = terminal_view(Some(&identity), session, "hook:claude-code", "hook");
        assert_eq!(view.machine, "workstation");
        assert_eq!(view.folder, "ModelWarden");
        assert_eq!(view.session_line, "session …RSTVWXYZ");
        assert_eq!(
            view.label, "ModelWarden · RSTVWXYZ",
            "the label is unchanged"
        );

        let bare = ClientIdentity::new("codex", IdentitySource::SessionHeader);
        let view = terminal_view(Some(&bare), session, "hook:codex", "hook");
        assert_eq!(view.machine, "machine not reported");
        assert_eq!(view.folder, "folder not reported");
        assert_eq!(view.session_line, "session …RSTVWXYZ");

        let old = terminal_view(None, session, "hook:codex", "hook");
        assert_eq!(old.machine, "identity not recorded");
        assert_eq!(old.session_line, "session …RSTVWXYZ");

        let unknown = terminal_view(None, session, "anthropic", "anthropic");
        assert_eq!(unknown.machine, "unknown");
        assert!(unknown.folder.is_empty() && unknown.session_line.is_empty());
    }
    use super::*;
    use serde_json::json;

    fn cleaned(field: IdentityField) -> FieldAdjustment {
        FieldAdjustment {
            field: field.name().into(),
            kind: AdjustmentKind::Cleaned,
        }
    }

    fn truncated(field: IdentityField) -> FieldAdjustment {
        FieldAdjustment {
            field: field.name().into(),
            kind: AdjustmentKind::Truncated,
        }
    }

    fn hook_identity(cwd: &str) -> ClientIdentity {
        let mut identity = ClientIdentity::new("claude-code", IdentitySource::Hook);
        identity.set_cwd(cwd, CwdSource::Reported);
        identity
    }

    #[test]
    fn sanitizer_removes_control_bidi_and_zero_width_and_marks_cleaned() {
        // Cc controls, every listed bidi control and every listed zero-width
        // character, around and inside an otherwise ordinary path.
        let hidden = [
            '\u{0000}', '\u{0007}', '\t', '\n', '\r', '\u{001B}', '\u{007F}', '\u{0085}',
            '\u{009F}', '\u{061C}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}', '\u{202C}',
            '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}', '\u{200B}',
            '\u{200C}', '\u{200D}', '\u{2060}', '\u{FEFF}',
        ];
        for hidden in hidden {
            let raw = format!("/var/tmp/al{hidden}pha");
            let mut adjusted = Vec::new();
            assert_eq!(
                sanitize(IdentityField::Cwd, &raw, &mut adjusted).as_deref(),
                Some("/var/tmp/alpha"),
                "U+{:04X} must be removed",
                hidden as u32
            );
            assert_eq!(adjusted, vec![cleaned(IdentityField::Cwd)]);
        }

        // A right-to-left override cannot make one folder look like another.
        let mut identity = hook_identity("/srv/\u{202E}ahpla\u{202C}");
        identity.set_host("build\u{200B}-box");
        identity.set_agent_type("plugin:Ex\u{2066}plore\u{2069}");
        assert_eq!(identity.cwd.as_deref(), Some("/srv/ahpla"));
        assert_eq!(identity.host.as_deref(), Some("build-box"));
        assert_eq!(identity.agent_type.as_deref(), Some("plugin:Explore"));
        assert!(identity.was_adjusted(IdentityField::Cwd, AdjustmentKind::Cleaned));
        assert!(identity.was_adjusted(IdentityField::Host, AdjustmentKind::Cleaned));
        assert!(identity.was_adjusted(IdentityField::AgentType, AdjustmentKind::Cleaned));
        assert!(!identity.was_adjusted(IdentityField::Cwd, AdjustmentKind::Truncated));

        // Clean input is stored as reported, with nothing recorded. Visible
        // non-ASCII text and inner spaces are not "hidden".
        let mut adjusted = Vec::new();
        assert_eq!(
            sanitize(
                IdentityField::Cwd,
                "/home/ünï cödé/日本語 dir",
                &mut adjusted
            )
            .as_deref(),
            Some("/home/ünï cödé/日本語 dir")
        );
        assert!(adjusted.is_empty());
        let plain = hook_identity("/var/tmp/alpha");
        assert!(plain.adjusted.is_empty());
        assert_eq!(plain.cwd_source, Some(CwdSource::Reported));
    }

    #[test]
    fn over_cap_values_are_truncated_with_a_marker_and_paths_keep_their_last_component() {
        // A path over 512 bytes keeps its start, the marker, and its last
        // component whole, so the label's folder survives.
        let long_middle = "segment/".repeat(80);
        let path = format!("/home/user/{long_middle}ModelWarden");
        assert!(path.len() > PATH_CAP_BYTES);
        let mut adjusted = Vec::new();
        let stored = sanitize(IdentityField::Cwd, &path, &mut adjusted).unwrap();
        assert!(stored.len() <= PATH_CAP_BYTES, "{} bytes", stored.len());
        assert!(stored.starts_with("/home/user/segment/"), "{stored}");
        assert!(
            stored.ends_with(&format!("{TRUNCATION_MARKER}/ModelWarden")),
            "{stored}"
        );
        assert_eq!(stored.matches(TRUNCATION_MARKER).count(), 1);
        assert_eq!(last_component(&stored), Some("ModelWarden"));
        assert_eq!(adjusted, vec![truncated(IdentityField::Cwd)]);

        // A trailing separator stays with the kept tail.
        let mut adjusted = Vec::new();
        let stored = sanitize(IdentityField::Cwd, &format!("{path}/"), &mut adjusted).unwrap();
        assert!(stored.len() <= PATH_CAP_BYTES);
        assert!(stored.ends_with("/ModelWarden/"), "{stored}");
        assert_eq!(last_component(&stored), Some("ModelWarden"));

        // Windows separators, multibyte text: cuts land on char boundaries.
        let windows = format!("C:\\Users\\ü\\{}Projekt-日本", "é\\".repeat(300));
        let mut adjusted = Vec::new();
        let stored = sanitize(IdentityField::Cwd, &windows, &mut adjusted).unwrap();
        assert!(stored.len() <= PATH_CAP_BYTES);
        assert!(stored.starts_with("C:\\Users\\ü\\"), "{stored}");
        assert!(
            stored.ends_with(&format!("{TRUNCATION_MARKER}\\Projekt-日本")),
            "{stored}"
        );
        assert_eq!(last_component(&stored), Some("Projekt-日本"));

        // A last component too long to keep whole falls back to a plain
        // middle cut that keeps both ends.
        let huge_folder = format!("/srv/{}{}", "a".repeat(400), "z".repeat(400));
        let mut adjusted = Vec::new();
        let stored = sanitize(IdentityField::Cwd, &huge_folder, &mut adjusted).unwrap();
        assert!(stored.len() <= PATH_CAP_BYTES);
        assert!(stored.starts_with("/srv/aaa"), "{stored}");
        assert!(stored.ends_with("zzz"), "{stored}");
        assert_eq!(stored.matches(TRUNCATION_MARKER).count(), 1);
        assert_eq!(adjusted, vec![truncated(IdentityField::Cwd)]);

        // The same for a separator-free value made of multibyte characters.
        let mut adjusted = Vec::new();
        let stored = sanitize(IdentityField::Cwd, &"日".repeat(400), &mut adjusted).unwrap();
        assert!(stored.len() <= PATH_CAP_BYTES);
        assert!(
            stored.starts_with('日') && stored.ends_with('日'),
            "{stored}"
        );

        // Other fields are capped at 128 bytes and cut at the end.
        for field in [
            IdentityField::Host,
            IdentityField::AgentType,
            IdentityField::AgentId,
            IdentityField::Client,
        ] {
            let raw = format!("{}tail", "h".repeat(200));
            let mut adjusted = Vec::new();
            let stored = sanitize(field, &raw, &mut adjusted).unwrap();
            assert!(
                stored.len() <= TEXT_CAP_BYTES,
                "{field:?}: {} bytes",
                stored.len()
            );
            assert!(stored.starts_with("hhhh"), "{field:?}");
            assert!(stored.ends_with(TRUNCATION_MARKER), "{field:?}: {stored}");
            assert_eq!(adjusted, vec![truncated(field)]);
        }
        let mut adjusted = Vec::new();
        let stored = sanitize(IdentityField::Host, &"ü".repeat(100), &mut adjusted).unwrap();
        assert!(stored.len() <= TEXT_CAP_BYTES);
        assert!(stored.ends_with(TRUNCATION_MARKER));

        // A value exactly at its cap is kept as is.
        let exact = "x".repeat(TEXT_CAP_BYTES);
        let mut adjusted = Vec::new();
        assert_eq!(
            sanitize(IdentityField::Host, &exact, &mut adjusted).as_deref(),
            Some(exact.as_str())
        );
        assert!(adjusted.is_empty());
        let exact_path = format!("/{}", "p".repeat(PATH_CAP_BYTES - 1));
        assert_eq!(
            sanitize(IdentityField::Cwd, &exact_path, &mut adjusted).as_deref(),
            Some(exact_path.as_str())
        );
        assert!(adjusted.is_empty());

        // Cleaned and truncated are both recorded, in that order.
        let mut identity = ClientIdentity::new("codex", IdentitySource::Hook);
        identity.set_host(&format!("\u{202E}{}", "h".repeat(300)));
        assert_eq!(
            identity.adjusted,
            vec![cleaned(IdentityField::Host), truncated(IdentityField::Host)]
        );
    }

    #[test]
    fn empty_after_cleanup_is_absent() {
        for raw in ["", "   ", "\u{200B}\u{202E}\u{FEFF}", " \t\n\u{2066} "] {
            let mut adjusted = Vec::new();
            assert_eq!(
                sanitize(IdentityField::Cwd, raw, &mut adjusted),
                None,
                "{raw:?}"
            );
            assert_eq!(
                sanitize(IdentityField::Host, raw, &mut adjusted),
                None,
                "{raw:?}"
            );
            assert!(adjusted.is_empty(), "{raw:?}: {adjusted:?}");
        }
        let mut identity = ClientIdentity::new("\u{200B} ", IdentitySource::Hook);
        assert_eq!(identity.client, "unknown");
        identity.set_cwd("\u{202E} ", CwdSource::Reported);
        identity.set_host(" ");
        identity.set_agent_id("\u{FEFF}");
        identity.set_agent_type("\n");
        assert_eq!(identity.cwd, None);
        assert_eq!(identity.cwd_source, None, "no source without a cwd");
        assert_eq!(identity.host, None);
        assert_eq!(identity.agent_id, None);
        assert_eq!(identity.agent_type, None);
        assert_eq!(identity.host_display(), UNKNOWN_MACHINE);
        let wire = serde_json::to_value(&identity).unwrap();
        assert_eq!(wire, json!({"client": "unknown", "source": "hook"}));

        // Surrounding whitespace is trimmed from a kept value.
        let mut adjusted = Vec::new();
        assert_eq!(
            sanitize(IdentityField::Host, "  laptop-b  ", &mut adjusted).as_deref(),
            Some("laptop-b")
        );
        assert!(adjusted.is_empty());
    }

    #[test]
    fn lenient_text_keeps_strings_and_drops_only_wrong_types() {
        assert_eq!(
            lenient_text(Some(&json!("plugin:Explore"))),
            Some("plugin:Explore")
        );
        for wrong in [
            json!(7),
            json!(1.5),
            json!(true),
            json!(null),
            json!({"a": 1}),
            json!([1]),
        ] {
            assert_eq!(lenient_text(Some(&wrong)), None, "{wrong}");
        }
        assert_eq!(lenient_text(None), None);

        // In a request struct, a wrong-typed display field drops only itself.
        #[derive(Deserialize)]
        struct Request {
            session_id: String,
            #[serde(default, deserialize_with = "deserialize_lenient_text")]
            host: Option<String>,
            #[serde(default, deserialize_with = "deserialize_lenient_text")]
            agent_type: Option<String>,
        }
        for wrong in [
            json!(7),
            json!(true),
            json!({"x": 1}),
            json!(["a"]),
            json!(null),
        ] {
            let request: Request = serde_json::from_value(
                json!({"session_id": "s-1", "host": wrong.clone(), "agent_type": "plugin:Explore"}),
            )
            .unwrap_or_else(|error| panic!("{wrong}: {error}"));
            assert_eq!(request.session_id, "s-1");
            assert_eq!(request.host, None, "{wrong}");
            assert_eq!(request.agent_type.as_deref(), Some("plugin:Explore"));
        }
        let request: Request = serde_json::from_value(json!({"session_id": "s-2"})).unwrap();
        assert_eq!((request.host, request.agent_type), (None, None));
        let request: Request =
            serde_json::from_value(json!({"session_id": "s-3", "host": "laptop-b"})).unwrap();
        assert_eq!(request.host.as_deref(), Some("laptop-b"));
    }

    #[test]
    fn label_uses_last_component_and_last_eight() {
        let session = "0f4e9a7c-1d2b-4c3a-9e8f-7a6b3f9c2a1b";
        let cases = [
            ("/home/alice/projects/ModelWarden", "ModelWarden"),
            ("/home/alice/projects/ModelWarden/", "ModelWarden"),
            ("/home/alice/projects/ModelWarden//", "ModelWarden"),
            ("C:\\Users\\alice\\ModelWarden", "ModelWarden"),
            ("C:\\Users\\alice\\ModelWarden\\", "ModelWarden"),
            ("C:/Users/alice/mixed\\ModelWarden", "ModelWarden"),
            ("\\\\server\\share\\", "share"),
            ("C:\\", "C:"),
            ("C:", "C:"),
            ("/", "/"),
            ("\\", "\\"),
            ("relative-dir", "relative-dir"),
            ("/var/tmp/日本語プロジェクト", "日本語プロジェクト"),
        ];
        for (cwd, folder) in cases {
            assert_eq!(last_component(cwd), Some(folder), "{cwd}");
            let view = terminal_view(
                Some(&hook_identity(cwd)),
                session,
                "hook:claude-code",
                "hook",
            );
            assert_eq!(view.label, format!("{folder} · 3f9c2a1b"), "{cwd}");
            assert_eq!(view.key, format!("s:{session}"));
            assert_eq!(view.badge, None);
        }
        assert_eq!(last_component(""), None);

        // No cwd: the folder is "unknown dir".
        let identity = ClientIdentity::new("codex", IdentitySource::Hook);
        let view = terminal_view(Some(&identity), session, "hook:codex", "hook");
        assert_eq!(view.label, "unknown dir · 3f9c2a1b");

        // The last eight characters, so `ses_` prefixes and time-ordered ids
        // still differ; shorter ids are used whole; multibyte ids count chars.
        assert_eq!(short_session("ses_01JABCDEFGHJKMNPQRSTVWXYZ"), "RSTVWXYZ");
        assert_eq!(short_session("abc"), "abc");
        assert_eq!(short_session("12345678"), "12345678");
        assert_eq!(
            short_session("x-日本語のセッションです"),
            "のセッションです"
        );
        assert_eq!(short_session("aaaa\u{202E}bbbbbbbb"), "bbbbbbbb");
        let label = terminal_view(
            Some(&hook_identity("/var/tmp/beta")),
            "ses_01JABCDEFGHJKMNPQRSTVWXYZ",
            "hook:opencode",
            "hook",
        )
        .label;
        assert_eq!(label, "beta · RSTVWXYZ");
    }

    #[test]
    fn label_without_identity_is_not_recorded_for_hook_rows_and_unknown_otherwise() {
        let session = "11111111-2222-3333-4444-5555aaaaaaaa";
        // Older hook rows, by provider or by wire format (older Codex approval
        // rows can differ in one of them).
        for (provider, wire_format) in [
            ("hook:claude-code", "hook"),
            ("hook:codex", "openai_responses"),
            ("codex", "hook"),
        ] {
            let view = terminal_view(None, session, provider, wire_format);
            assert!(is_hook_row(provider, wire_format));
            assert_eq!(
                view.label, "not recorded · aaaaaaaa",
                "{provider}/{wire_format}"
            );
            assert_eq!(view.key, format!("s:{session}"));
            assert_eq!(view.badge, None);
        }
        // Routed, MCP and ZCode rows without an identity.
        for (provider, wire_format) in [
            ("anthropic", "anthropic"),
            ("openai", "openai_responses"),
            ("zcode", "openai"),
            ("hookish", "mcp"),
        ] {
            assert!(!is_hook_row(provider, wire_format));
            let view = terminal_view(None, session, provider, wire_format);
            assert_eq!(view.label, UNKNOWN_TERMINAL_LABEL);
            assert_eq!(view.key, UNKNOWN_TERMINAL_KEY);
            assert_eq!(view.badge, None);
        }
        // A row with no session id has no terminal, whatever else it carries.
        for session in ["", "   "] {
            let view = terminal_view(
                Some(&hook_identity("/x/alpha")),
                session,
                "hook:codex",
                "hook",
            );
            assert_eq!(view.label, UNKNOWN_TERMINAL_LABEL);
            assert_eq!(view.key, UNKNOWN_TERMINAL_KEY);
            let view = terminal_view(None, session, "hook:codex", "hook");
            assert_eq!(view.key, UNKNOWN_TERMINAL_KEY);
        }
    }

    #[test]
    fn subagent_label_keeps_parent_terminal_and_adds_badge() {
        let session = "0f4e9a7c-1d2b-4c3a-9e8f-7a6b3f9c2a1b";
        let parent = hook_identity("/var/tmp/mw-u04/alpha");
        let mut subagent = parent.clone();
        subagent.set_agent_id("a1b2c3");
        subagent.set_agent_type("plugin:Explore");
        let parent_view = terminal_view(Some(&parent), session, "hook:claude-code", "hook");
        let sub_view = terminal_view(Some(&subagent), session, "hook:claude-code", "hook");
        assert_eq!(sub_view.label, parent_view.label);
        assert_eq!(sub_view.label, "alpha · 3f9c2a1b");
        assert_eq!(
            sub_view.key, parent_view.key,
            "filtering by the terminal includes it"
        );
        assert_eq!(parent_view.badge, None);
        assert_eq!(sub_view.badge.as_deref(), Some("agent: plugin:Explore"));
        assert_eq!(
            subagent_badge(&subagent).as_deref(),
            Some("agent: plugin:Explore")
        );

        // Only an agent id: a generic badge.
        let mut id_only = parent.clone();
        id_only.set_agent_id("a1b2c3");
        assert_eq!(subagent_badge(&id_only).as_deref(), Some("agent: subagent"));
        // Only an agent type still marks a subagent.
        let mut type_only = parent.clone();
        type_only.set_agent_type("general-purpose");
        assert_eq!(
            subagent_badge(&type_only).as_deref(),
            Some("agent: general-purpose")
        );
        assert_eq!(subagent_badge(&parent), None);
    }

    #[test]
    fn filter_key_unknown_cannot_collide_with_a_session_named_unknown() {
        assert_eq!(session_key("unknown"), "s:unknown");
        assert_ne!(session_key("unknown"), UNKNOWN_TERMINAL_KEY);
        let named_unknown = terminal_view(
            Some(&hook_identity("/x/alpha")),
            "unknown",
            "hook:codex",
            "hook",
        );
        let unidentified = terminal_view(None, "unknown", "anthropic", "anthropic");
        assert_eq!(named_unknown.key, "s:unknown");
        assert_eq!(unidentified.key, UNKNOWN_TERMINAL_KEY);
        assert_ne!(named_unknown.key, unidentified.key);
        // An older hook row of that session shares the session's key.
        let old_hook = terminal_view(None, "unknown", "hook:codex", "hook");
        assert_eq!(old_hook.key, named_unknown.key);
        // A session id that itself starts with `s:` stays distinct too.
        assert_eq!(session_key("s:x"), "s:s:x");
    }

    #[test]
    fn client_identity_tolerates_unknown_fields_and_variants() {
        let row = json!({
            "client": "claude-code",
            "cwd": "/var/tmp/alpha",
            "cwd_source": "from_the_future",
            "agent_type": "plugin:Explore",
            "host": "laptop-b",
            "source": "carrier_pigeon",
            "adjusted": [
                {"field": "cwd", "kind": "transliterated", "extra": 1},
                {"field": "host", "kind": "cleaned"},
                {"kind": "truncated"}
            ],
            "project_dir": "/var/tmp/alpha",
            "terminal_hint": {"tmux_pane": "%3"}
        });
        let identity: ClientIdentity = serde_json::from_value(row).unwrap();
        assert_eq!(identity.client, "claude-code");
        assert_eq!(identity.cwd.as_deref(), Some("/var/tmp/alpha"));
        assert_eq!(identity.cwd_source, Some(CwdSource::Unknown));
        assert_eq!(identity.source, IdentitySource::Unknown);
        assert_eq!(identity.adjusted[0].kind, AdjustmentKind::Unknown);
        assert_eq!(identity.adjusted[1].kind, AdjustmentKind::Cleaned);
        assert_eq!(identity.adjusted[2].field, "");
        // `project_dir` is a known field since S8b; `terminal_hint` stays
        // unknown and is ignored.
        assert_eq!(identity.project_dir.as_deref(), Some("/var/tmp/alpha"));

        // Missing `client` and `source` take their defaults.
        let minimal: ClientIdentity = serde_json::from_value(json!({})).unwrap();
        assert_eq!(minimal.client, "unknown");
        assert_eq!(minimal.source, IdentitySource::Unknown);
        assert_eq!(minimal.cwd, None);
        assert!(minimal.adjusted.is_empty());

        // Known variants keep their snake_case wire names, and absent
        // optionals are omitted.
        let mut known = ClientIdentity::new("codex", IdentitySource::SessionHeader);
        known.set_cwd("/srv/gamma", CwdSource::Instructions);
        let wire = serde_json::to_value(&known).unwrap();
        assert_eq!(
            wire,
            json!({"client": "codex", "cwd": "/srv/gamma", "cwd_source": "instructions", "source": "session_header"})
        );
        let back: ClientIdentity = serde_json::from_value(wire).unwrap();
        assert_eq!(back, known);
        for (source, name) in [
            (IdentitySource::Hook, "hook"),
            (IdentitySource::SessionHeader, "session_header"),
            (IdentitySource::ClientMetadata, "client_metadata"),
            (IdentitySource::AffinityHeader, "affinity_header"),
            (IdentitySource::UserAgent, "user_agent"),
        ] {
            assert_eq!(serde_json::to_value(source).unwrap(), json!(name));
        }
        assert_eq!(
            serde_json::to_value(CwdSource::Reported).unwrap(),
            json!("reported")
        );
        // Item 3: a stated folder mapped from the other side's form.
        assert_eq!(
            serde_json::to_value(CwdSource::InstructionsMapped).unwrap(),
            json!("instructions_mapped")
        );
        assert_eq!(
            serde_json::from_value::<CwdSource>(json!("instructions_mapped")).unwrap(),
            CwdSource::InstructionsMapped
        );
    }

    #[test]
    fn host_is_only_what_the_client_reported_and_several_hosts_are_named() {
        // Nothing fills a host in: an identity built without one has none.
        let identity = ClientIdentity::new("claude-code", IdentitySource::Hook);
        assert_eq!(identity.host, None);
        assert_eq!(identity.host_display(), UNKNOWN_MACHINE);
        let mut reported = identity.clone();
        reported.set_host("laptop-b");
        assert_eq!(reported.host_display(), "laptop-b");

        let label = "alpha · aaaaaaaa";
        let mut hosts = SessionHosts::default();
        assert_eq!(terminal_option_text(label, &hosts), label);
        hosts.observe(None);
        hosts.observe(Some("  "));
        assert_eq!(
            hosts,
            SessionHosts::None,
            "rows without a host report nothing"
        );
        hosts.observe(Some("laptop-b"));
        hosts.observe(None);
        hosts.observe(Some("LAPTOP-B"));
        assert_eq!(hosts.display(), Some("laptop-b"));
        assert_eq!(
            terminal_option_text(label, &hosts),
            "alpha · aaaaaaaa — laptop-b"
        );
        hosts.observe(Some("build-box-a"));
        assert_eq!(hosts, SessionHosts::Several);
        assert_eq!(
            terminal_option_text(label, &hosts),
            "alpha · aaaaaaaa — several hosts"
        );
        hosts.observe(Some("laptop-b"));
        assert_eq!(
            hosts.display(),
            Some(SEVERAL_HOSTS),
            "several stays several"
        );
    }

    #[test]
    fn strip_from_row_removes_only_the_top_level_identity() {
        let mut row = json!({
            "session_id": "s-1",
            "client_identity": {"client": "codex", "cwd": "/srv/gamma"},
            "tool_args_redacted": {"client_identity": "kept: not the audit field"},
            "call_id": "c-1"
        });
        assert!(strip_from_row(&mut row));
        assert_eq!(
            row,
            json!({
                "session_id": "s-1",
                "tool_args_redacted": {"client_identity": "kept: not the audit field"},
                "call_id": "c-1"
            })
        );
        let keys: Vec<_> = row.as_object().unwrap().keys().cloned().collect();
        assert_eq!(
            keys,
            ["session_id", "tool_args_redacted", "call_id"],
            "order kept"
        );
        assert!(!strip_from_row(&mut row), "nothing left to strip");
        let mut not_an_object = json!(["client_identity"]);
        assert!(!strip_from_row(&mut not_an_object));
        assert_eq!(not_an_object, json!(["client_identity"]));
    }

    /// S8b: Claude Code's project root passes the one sanitizer as a path:
    /// cleaned, cut in the middle with its folder kept, absent when empty.
    #[test]
    fn project_dir_is_sanitized_like_a_path_and_absent_when_empty() {
        let mut identity = hook_identity("/var/tmp/mw-u04/alpha/sub");
        identity.set_project_dir(" /var/tmp/mw-u04/alpha ");
        assert_eq!(
            identity.project_dir.as_deref(),
            Some("/var/tmp/mw-u04/alpha")
        );
        assert!(identity.adjusted.is_empty(), "{:?}", identity.adjusted);
        assert_eq!(IdentityField::ProjectDir.name(), "project_dir");
        assert!(IdentityField::ProjectDir.is_path());
        assert_eq!(IdentityField::ProjectDir.cap(), PATH_CAP_BYTES);

        identity.set_project_dir(&format!(
            "/var/tmp/{}/al\u{202E}pha\u{200B}",
            "p".repeat(700)
        ));
        let project = identity.project_dir.clone().unwrap();
        assert!(project.len() <= PATH_CAP_BYTES, "{} bytes", project.len());
        assert!(project.starts_with("/var/tmp/p"), "{project}");
        assert!(project.contains(TRUNCATION_MARKER), "{project}");
        assert!(project.ends_with("/alpha"), "{project}");
        assert_eq!(
            identity.adjusted,
            vec![
                cleaned(IdentityField::ProjectDir),
                truncated(IdentityField::ProjectDir)
            ]
        );
        // The working directory keeps its own value and records.
        assert_eq!(identity.cwd.as_deref(), Some("/var/tmp/mw-u04/alpha/sub"));

        for empty in ["", "   ", "\u{200B}\u{FEFF}", "\n\t"] {
            identity.set_project_dir(empty);
            assert_eq!(identity.project_dir, None, "{empty:?}");
            assert!(
                !identity
                    .adjusted
                    .iter()
                    .any(|adjustment| adjustment.field == "project_dir"),
                "a new value replaces the old records: {:?}",
                identity.adjusted
            );
        }

        // Rows without it serialize without the key; with it, it round-trips.
        let without = hook_identity("/srv/gamma");
        assert!(
            serde_json::to_value(&without)
                .unwrap()
                .get("project_dir")
                .is_none()
        );
        let mut with = hook_identity("/srv/gamma/sub");
        with.set_project_dir("/srv/gamma");
        let wire = serde_json::to_value(&with).unwrap();
        assert_eq!(wire["project_dir"], "/srv/gamma");
        assert_eq!(
            serde_json::from_value::<ClientIdentity>(wire).unwrap(),
            with
        );
    }

    /// S8b (plan E1/E2): the label prefers the project root's folder, so a
    /// Claude Code terminal keeps its label when its working directory
    /// changes; without a usable project root it is the cwd label as before.
    #[test]
    fn label_prefers_project_dir_over_cwd() {
        let session = "0f4e9a7c-1d2b-4c3a-9e8f-7a6baaaaaaaa";
        let view = |identity: &ClientIdentity| {
            terminal_view(Some(identity), session, "hook:claude-code", "hook")
        };
        let mut identity = hook_identity("/var/tmp/mw-u04/alpha/crates/core");
        assert_eq!(view(&identity).label, "core · aaaaaaaa");
        identity.set_project_dir("/var/tmp/mw-u04/alpha");
        let preferred = view(&identity);
        assert_eq!(preferred.label, "alpha · aaaaaaaa");
        assert_eq!(
            preferred.key,
            format!("s:{session}"),
            "the key is the session"
        );
        assert_eq!(preferred.badge, None);

        // A cd elsewhere keeps the label.
        identity.set_cwd("/var/tmp/elsewhere/deeper", CwdSource::Reported);
        assert_eq!(view(&identity).label, "alpha · aaaaaaaa");

        // Windows paths, a trailing separator and a root.
        for (project, folder) in [
            ("C:\\Users\\dev\\Project", "Project"),
            ("/var/tmp/mw-u04/alpha/", "alpha"),
            ("/", "/"),
        ] {
            identity.set_project_dir(project);
            assert_eq!(
                view(&identity).label,
                format!("{folder} · aaaaaaaa"),
                "{project}"
            );
        }

        // Without a project root, or with one that has no visible folder
        // (rows from elsewhere may skip the sanitizer), the cwd decides.
        identity.project_dir = None;
        assert_eq!(view(&identity).label, "deeper · aaaaaaaa");
        identity.project_dir = Some("/var/tmp/\u{200B}".into());
        assert_eq!(view(&identity).label, "deeper · aaaaaaaa");
        // Neither: `unknown dir`.
        let mut bare = ClientIdentity::new("claude-code", IdentitySource::Hook);
        assert_eq!(view(&bare).label, "unknown dir · aaaaaaaa");
        bare.set_project_dir("/var/tmp/mw-u04/beta");
        assert_eq!(view(&bare).label, "beta · aaaaaaaa");

        // A subagent keeps its parent's label and gets its badge.
        bare.set_agent_type("plugin:Explore");
        let sub = view(&bare);
        assert_eq!(sub.label, "beta · aaaaaaaa");
        assert_eq!(sub.badge.as_deref(), Some("agent: plugin:Explore"));
    }

    #[test]
    fn a_reported_terminal_name_is_line_three_and_the_session_id_is_the_fallback() {
        let session = "0e7e5bd2-aaaa-bbbb-cccc-0123456789ab";
        let view =
            |identity: &ClientIdentity| terminal_view(Some(identity), session, "hook", "hook");
        let mut identity = hook_identity("/var/tmp/mw-u04/alpha");
        assert_eq!(view(&identity).session_line, "session …456789ab");
        identity.set_terminal_name("Δοκιμή login fix", Some("codex_thread_name"));
        let named = view(&identity);
        assert_eq!(named.session_line, "Δοκιμή login fix");
        // The label and the filter key stay on the session, so renaming a
        // terminal never splits its rows.
        assert_eq!(named.label, "alpha · 456789ab");
        assert_eq!(named.key, format!("s:{session}"));
        assert_eq!(
            identity.terminal_name_source,
            Some(TerminalNameSource::CodexThreadName)
        );
        // A row from elsewhere with only hidden characters falls back.
        identity.terminal_name = Some("\u{200B}".into());
        assert_eq!(view(&identity).session_line, "session …456789ab");
    }

    #[test]
    fn a_terminal_name_passes_the_sanitizer_and_its_source_is_mapped() {
        let mut identity = ClientIdentity::new("codex", IdentitySource::Hook);
        identity.set_terminal_name("re\u{202E}view\nbranch", Some("codex_thread_name"));
        assert_eq!(identity.terminal_name.as_deref(), Some("reviewbranch"));
        assert!(
            identity
                .adjusted
                .contains(&cleaned(IdentityField::TerminalName))
        );
        // 120 Greek characters (240 bytes) fit; a longer name is cut at the
        // end within its cap, marker included.
        let greek = "λ".repeat(120);
        identity.set_terminal_name(&greek, Some("pi_session_name"));
        assert_eq!(identity.terminal_name.as_deref(), Some(greek.as_str()));
        assert_eq!(
            identity.terminal_name_source,
            Some(TerminalNameSource::PiSessionName)
        );
        let long = "λ".repeat(400);
        identity.set_terminal_name(&long, None);
        let cut = identity.terminal_name.clone().unwrap();
        assert!(cut.len() <= TERMINAL_NAME_CAP_BYTES && cut.ends_with(TRUNCATION_MARKER));
        assert!(
            identity
                .adjusted
                .contains(&truncated(IdentityField::TerminalName))
        );
        assert_eq!(
            identity.terminal_name_source,
            Some(TerminalNameSource::Unknown)
        );
        // Unknown and missing labels; an empty name leaves both absent.
        identity.set_terminal_name("x", Some("Some Other Harness"));
        assert_eq!(
            identity.terminal_name_source,
            Some(TerminalNameSource::Unknown)
        );
        identity.set_terminal_name(" \u{FEFF} ", Some("codex_thread_name"));
        assert_eq!(
            (
                identity.terminal_name.as_ref(),
                identity.terminal_name_source
            ),
            (None, None)
        );
        for (label, source) in [
            (
                "claude_code_custom_title",
                TerminalNameSource::ClaudeCodeCustomTitle,
            ),
            (
                "claude_code_ai_title",
                TerminalNameSource::ClaudeCodeAiTitle,
            ),
            (
                "opencode_session_title",
                TerminalNameSource::OpencodeSessionTitle,
            ),
            ("zcode_session_title", TerminalNameSource::ZcodeSessionTitle),
        ] {
            assert_eq!(TerminalNameSource::from_label(label), source);
        }
    }

    #[test]
    fn a_percent_encoded_header_value_decodes_strictly() {
        assert_eq!(
            percent_decoded("%CE%94%CE%BF%CE%BA%CE%B9%CE%BC%CE%AE%20fix").as_deref(),
            Some("Δοκιμή fix")
        );
        assert_eq!(
            percent_decoded("plain-name+1").as_deref(),
            Some("plain-name+1")
        );
        assert_eq!(percent_decoded("100%25").as_deref(), Some("100%"));
        for bad in ["%", "%E", "%G1", "%+1", "a%2", "%C3%28", "%FF"] {
            assert_eq!(percent_decoded(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_terminal_name_round_trips_and_an_unknown_stored_source_reads_as_unknown() {
        let mut identity = ClientIdentity::new("claude-code", IdentitySource::Hook);
        identity.set_terminal_name("Worker", Some("claude_code_custom_title"));
        let value = serde_json::to_value(&identity).unwrap();
        assert_eq!(value["terminal_name"], "Worker");
        assert_eq!(value["terminal_name_source"], "claude_code_custom_title");
        assert_eq!(
            serde_json::from_value::<ClientIdentity>(value).unwrap(),
            identity
        );
        let future: ClientIdentity = serde_json::from_value(serde_json::json!({
            "client": "x", "terminal_name": "n", "terminal_name_source": "a_future_harness"
        }))
        .unwrap();
        assert_eq!(
            future.terminal_name_source,
            Some(TerminalNameSource::Unknown)
        );
        // Rows written before this field read as before.
        let old: ClientIdentity =
            serde_json::from_value(serde_json::json!({"client": "x"})).unwrap();
        assert_eq!((old.terminal_name, old.terminal_name_source), (None, None));
    }
}
