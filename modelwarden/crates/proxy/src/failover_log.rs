//! Failover-reason observability: per-attempt records of why a request
//! hopped between provider bindings.
//!
//! A bounded in-memory ring (fast query surface) is backed by append-only
//! daily JSONL files (`failovers-YYYY-MM-DD.jsonl` next to the audit logs)
//! so history survives restarts. Appends happen only on failover decisions —
//! rare by construction, never on the streaming/text path.

use chrono::Local;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Maximum records kept in memory AND hydrated from disk.
pub const FAILOVER_LOG_CAPACITY: usize = 512;

/// Daily JSONL files older than this many days are pruned on record.
const RETENTION_DAYS: i64 = 14;

/// Maximum tail window scanned per day file during startup hydration
/// (512 records * 16 KiB max line length).
const MAX_HYDRATE_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// Same-day file byte cap before atomically compacting to the newest
/// [`FAILOVER_LOG_CAPACITY`] records from the in-memory ring.
const MAX_SAME_DAY_LOG_BYTES: u64 = 4 * 1024 * 1024;

/// The day files hydration reads, newest first: today's and the previous calendar day's. Calendar
/// days, not "now minus 24 hours": on the day a clock goes back (25 hours long), 24 hours before its
/// last hour is still the same day, which read today's file twice and showed every record twice.
fn hydration_day_files(today: chrono::NaiveDate) -> [String; 2] {
    let yesterday = today.pred_opt().unwrap_or(today);
    [today, yesterday].map(|day| format!("failovers-{}.jsonl", day.format("%Y-%m-%d")))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailoverOutcome {
    /// Upstream answered with a non-2xx status.
    Upstream { status: u16 },
    /// Transport-level failure (timeout, connection error).
    Transport,
    /// Binding skipped because an upstream 400 blamed a thinking field and
    /// was stripped+retried inside the bridge.
    ThinkingStripRetry,
    /// Binding was not attempted at this routing decision: excluded before
    /// dispatch or skipped on a later retry pass after an earlier failure.
    Skipped { reason: SkipReason },
}

/// Why a route-chain binding was not attempted at a routing decision.
/// Deferred until a request fails or terminates with all candidates excluded,
/// so successful requests do not acquire diagnostic skip noise.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    /// Excluded by a `provider_schedules` time-window rule for the whole
    /// request.
    TimeWindow,
    /// Health cooldown was active when the route was resolved (recent
    /// failure).
    HealthCooldown {
        /// Seconds that still remained when the route was resolved — the
        /// value that caused the skip, frozen at skip-decision time.
        remaining_secs: u64,
    },
    /// The cooldown originated from a quota-429 strike (two-strike
    /// escalation or an authoritative upstream `Retry-After`).
    QuotaCooldown {
        /// Seconds that still remained when the route was resolved.
        remaining_secs: u64,
    },
    /// Context-aware failover gate: the binding's effective context window
    /// provably cannot satisfy the request's output reserve. Approximate
    /// input accounting is retained only as explicitly uncertain diagnostic
    /// metadata.
    ContextTooSmall {
        /// The binding's effective context window (tokens).
        limit: u64,
        /// Authority that supplied the effective context window.
        #[serde(default)]
        limit_source: mw_core::types::ContextWindowSource,
        /// Approximate input tokens. Historical records used raw bytes ÷ 3;
        /// current records use compact parsed JSON ÷ 4 and never hard-gate
        /// from this field alone.
        estimated: u64,
        /// Explicit or deterministic bridged output-token reserve.
        #[serde(default)]
        output_reserve: u64,
        /// How `estimated` was produced.
        #[serde(default)]
        method: crate::context_gate::ContextEstimateMethod,
        /// Truthful uncertainty classification for `estimated`.
        #[serde(default)]
        confidence: crate::context_gate::ContextEstimateConfidence,
        /// The authoritative evidence that allowed the hard skip.
        #[serde(default)]
        basis: crate::context_gate::ContextGateBasis,
        /// Wire family whose target-shaped diagnostic estimate is persisted.
        #[serde(default)]
        effective_transport: crate::context_gate::ContextTransport,
    },
    /// The request needs a capability this binding explicitly reports it
    /// cannot serve. Only used when another binding could serve the request;
    /// when every binding lacks it, the request falls back to trying them all.
    CapabilityMissing {
        /// The capability the request needed.
        capability: RequestCapability,
    },
    /// The request demanded a strict structured-output guarantee
    /// (`text.format.strict` / `response_format.json_schema.strict` == true)
    /// and this binding does not prove it honours it. Fail-closed: unlike
    /// [`Self::CapabilityMissing`], the request is never retried on this
    /// binding, and a route with no eligible binding is refused before any
    /// upstream call. Names the binding and the client-wire field only — never
    /// schema content.
    StrictResponseFormatUnproven {
        /// The client-wire field that carried the requirement.
        field: StrictField,
    },
    /// Typed metadata from the earlier attempt, never upstream body text.
    RequestDead {
        status: u16,
        cause: RequestDeadCause,
    },
}

/// A capability a client request needs from every binding that serves it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestCapability {
    /// Tool definitions (`tools`, or Chat Completions' legacy `functions`).
    Tools,
    /// Document/file input parts (PDF and other files).
    Documents,
}

impl RequestCapability {
    fn label(self) -> &'static str {
        match self {
            Self::Tools => "tool calls",
            Self::Documents => "document (PDF/file) input",
        }
    }
}

/// The client-wire field that carries a strict structured-output guarantee.
/// Typed so skip rows and the refusal name the field the client actually sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StrictField {
    /// Responses: `text.format.strict`.
    ResponsesTextFormat,
    /// Chat Completions: `response_format.json_schema.strict`.
    ChatResponseFormat,
}

impl StrictField {
    /// The dotted field path as the client wrote it.
    pub fn path(self) -> &'static str {
        match self {
            Self::ResponsesTextFormat => "text.format.strict",
            Self::ChatResponseFormat => "response_format.json_schema.strict",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestDeadCause {
    DeterministicStatus,
    QuotaExhausted,
    RetryAfterBeyondBudget,
    ContextOverflow,
    /// A 429 on the client's own Claude.ai login (U7): that account's usage
    /// limit, so the same login is not tried again in this request.
    AccountRateLimited,
}

impl SkipReason {
    pub(crate) fn detail(self) -> String {
        match self {
            SkipReason::TimeWindow => {
                "skipped: excluded by provider time-window schedule".to_string()
            }
            SkipReason::HealthCooldown { remaining_secs } => format!(
                "skipped: health cooldown active (~{remaining_secs}s remaining) after a recent failure"
            ),
            SkipReason::QuotaCooldown { remaining_secs } => format!(
                "skipped: quota cooldown active (~{remaining_secs}s remaining) after a quota-429 strike"
            ),
            SkipReason::ContextTooSmall {
                limit,
                limit_source,
                estimated,
                output_reserve,
                method,
                confidence,
                basis,
                effective_transport,
            } => {
                if basis == crate::context_gate::ContextGateBasis::LegacyEstimatedInput {
                    format!(
                        "skipped: legacy context gate — binding context window {limit} tokens ({}) < estimated input {estimated} ({})",
                        limit_source.label(),
                        method.label()
                    )
                } else {
                    format!(
                        "skipped: context gate — binding context window {limit} tokens ({}) < output reserve {output_reserve} ({}); advisory input estimate {estimated} for {} via {} ({})",
                        limit_source.label(),
                        basis.label(),
                        effective_transport.label(),
                        method.label(),
                        confidence.label()
                    )
                }
            }
            SkipReason::CapabilityMissing { capability } => format!(
                "skipped: binding explicitly reports no {} support",
                capability.label()
            ),
            SkipReason::StrictResponseFormatUnproven { field } => format!(
                "skipped: binding does not prove a strict JSON schema for {}",
                field.path()
            ),
            SkipReason::RequestDead { status, cause } => {
                let cause = match cause {
                    RequestDeadCause::DeterministicStatus => "non-retryable upstream status",
                    RequestDeadCause::QuotaExhausted => {
                        "quota exhausted without an honored retry wait"
                    }
                    RequestDeadCause::RetryAfterBeyondBudget => {
                        "upstream retry wait exceeds the request budget"
                    }
                    RequestDeadCause::ContextOverflow => {
                        "request exceeds the upstream context limit"
                    }
                    RequestDeadCause::AccountRateLimited => {
                        "the client's own Claude.ai login is rate-limited"
                    }
                };
                format!(
                    "skipped: earlier upstream {status} ruled out this binding for this request ({cause})"
                )
            }
        }
    }
}

/// Diagnostic identity only: never retain a provider's credential fields.
#[derive(Debug)]
pub(crate) struct DeferredSkip {
    pub binding_name: String,
    pub binding_priority: u32,
    pub binding_model: String,
    pub account_ref: Option<String>,
    pub reason: SkipReason,
    pub pass: u32,
}

/// Route-chain bindings that were excluded from a request BEFORE any
/// attempt (time-window rules, health cooldown). Built once per request,
/// immediately after route resolution: cooldown reasons are classified
/// and their remaining seconds frozen at that instant, so emission is a
/// pure write with no store reads. Carried to the terminal failure path
/// of the forwarding loops so a terminal failure can record one skip
/// record per never-attempted binding. `Default` is the empty set.
#[derive(Debug, Clone, Default)]
pub struct ExcludedBindings {
    /// Dropped by `provider_schedules` evaluation (whole request).
    pub time_window: Vec<mw_core::types::ProviderEntry>,
    /// Dropped by the health-cooldown filter, with the resolution-time
    /// reason attached. The last-resort entry never lands here (the
    /// filter always retains it).
    pub cooldown: Vec<(mw_core::types::ProviderEntry, SkipReason)>,
    /// Dropped by the context-aware pre-flight gate (megaplan W5.1): the
    /// binding's effective context window cannot hold the request.
    /// Classified handler-side after route resolution because admission uses
    /// the parsed, post-preprocessing request, which resolution never sees.
    pub context: Vec<(mw_core::types::ProviderEntry, SkipReason)>,
    /// Dropped because the request needs a capability (tools, documents)
    /// that this binding explicitly reports it cannot serve, or because a
    /// strict structured-output request needs a guarantee this binding does not
    /// prove ([`SkipReason::StrictResponseFormatUnproven`]). Capability
    /// exclusions are skipped only while another binding could serve the
    /// request; strict exclusions hold unconditionally (fail-closed).
    pub capability: Vec<(mw_core::types::ProviderEntry, SkipReason)>,
}

impl ExcludedBindings {
    pub fn is_empty(&self) -> bool {
        self.time_window.is_empty()
            && self.cooldown.is_empty()
            && self.context.is_empty()
            && self.capability.is_empty()
    }

    /// D3 cooldown-bypass correction: when the image plan gate engages the
    /// bypass, the executed plan restores health-cooled bindings only. Their
    /// skip rows would contradict the attempt rows written for those bindings,
    /// while quota-cooled bindings remain excluded and retain truthful skips.
    /// Time-window exclusions still hold (time evaluation runs on the bypass
    /// path too).
    pub fn suppress_cooldown_skips_for_bypass(&mut self) {
        self.cooldown
            .retain(|(_, reason)| matches!(reason, SkipReason::QuotaCooldown { .. }));
    }
}

impl FailoverOutcome {
    /// Classify an upstream error message. HTTP-status failures arrive as
    /// `"upstream returned {status}: ..."`; anything else is treated as a
    /// transport-level failure.
    pub fn classify_upstream_error(message: &str) -> Self {
        const PREFIX: &str = "upstream returned ";
        if let Some(rest) = message.strip_prefix(PREFIX)
            && let Some(status_end) = rest.find(|c: char| !c.is_ascii_digit())
            && let Ok(status) = rest[..status_end].parse::<u16>()
            && status >= 100
        {
            return Self::Upstream { status };
        }
        Self::Transport
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FailoverRecord {
    pub id: u64,
    #[serde(rename = "timestamp")]
    pub timestamp_rfc3339: String,
    pub route_model: String,
    pub binding_name: String,
    pub binding_priority: u32,
    /// Model attempted on this binding (may be empty for alias routes).
    pub binding_model: String,
    pub outcome: FailoverOutcome,
    /// Human-readable bounded error context (never includes secrets).
    pub detail: String,
    pub duration_ms: u64,
    pub followed_by: FollowedBy,
    /// 1-based retry-pass index within the client request (1 = the original
    /// sequential failover sweep). `#[serde(default)]` keeps historical
    /// JSONL lines (written before the field existed) hydrating.
    #[serde(default)]
    pub pass_index: u32,
    /// 0-based index into the binding's `api_keys` pool for THIS attempt
    /// (megaplan W4). `None` = pre-rotation record or a single-key binding —
    /// `#[serde(default)]` keeps historical JSONL hydrating unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_index: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FollowedBy {
    /// Every usable candidate was excluded before any upstream attempt.
    NoAttempt,
    /// Failed attempt: the next binding was tried.
    Retried,
    /// This binding returned a successful response to the client.
    Served,
    /// Last binding failed; nothing else to try.
    Exhausted,
    /// The request was re-sent within THIS binding (thinking-field strip
    /// retry) and the final passthrough was a non-2xx response — no further
    /// binding hop followed. Distinguishes "same-binding reattempt" from
    /// `Retried`'s real cross-provider hop.
    Rethought,
    /// Terminal attempt of a route BELOW the failover-eligible threshold
    /// (single-provider routes), logged so the ride-through/early-abort
    /// scenario stays observable even though no provider hop exists. Fires
    /// when no further attempt follows (all survivors dead for the request,
    /// or pass/deadline budget consumed); `pass_index` is the pass in which
    /// the terminal attempt ran, not the termination reason. Multi-provider
    /// routes keep `Exhausted` for their final attempt.
    TerminalEarlyAbort,
}

struct LogState {
    ring: VecDeque<FailoverRecord>,
    next_id: u64,
    last_pruned_date: Option<String>,
}

pub struct FailoverLog {
    state: Mutex<LogState>,
    log_dir: PathBuf,
}

impl FailoverLog {
    /// Build with hydration: reads today's and yesterday's files, keeping
    /// the last `FAILOVER_LOG_CAPACITY` valid lines.
    pub fn new(log_dir: PathBuf) -> Self {
        let hydrated = match mw_core::sensitive_file::create_private_directory_tree(&log_dir) {
            Ok(()) => Self::hydrate(&log_dir),
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    "failover log directory is unavailable or unsafe; starting with in-memory history"
                );
                Vec::new()
            }
        };
        let mut ring: VecDeque<FailoverRecord> = VecDeque::with_capacity(FAILOVER_LOG_CAPACITY);
        for record in hydrated {
            if ring.len() == FAILOVER_LOG_CAPACITY {
                ring.pop_front();
            }
            ring.push_back(record);
        }
        let next_id = ring.back().map(|r| r.id).unwrap_or(0) + 1;
        Self {
            state: Mutex::new(LogState {
                ring,
                next_id,
                last_pruned_date: None,
            }),
            log_dir,
        }
    }

    fn hydrate(log_dir: &Path) -> Vec<FailoverRecord> {
        // Newest date file first, newest line first; stop as soon as the
        // capacity is filled so today's records can never be crowded out by
        // a line-heavy yesterday.
        let mut collected: Vec<FailoverRecord> = Vec::new();
        for name in hydration_day_files(Local::now().date_naive()) {
            if collected.len() >= FAILOVER_LOG_CAPACITY {
                break;
            }
            let path = log_dir.join(name);
            let Ok(file) = mw_core::sensitive_file::open_protected_file(
                &path,
                mw_core::sensitive_file::ProtectedFileAccess::ReadOnly,
            ) else {
                continue;
            };
            let mut newest = VecDeque::with_capacity(FAILOVER_LOG_CAPACITY);
            let mut raw_file = file.into_file();
            let file_len = raw_file.metadata().map(|m| m.len()).unwrap_or(0);
            let skip_partial_first = file_len > MAX_HYDRATE_FILE_BYTES;
            if skip_partial_first {
                let _ = raw_file.seek(SeekFrom::Start(file_len - MAX_HYDRATE_FILE_BYTES));
            }
            let mut reader = BufReader::new(raw_file);
            if skip_partial_first {
                let mut discard = Vec::new();
                let _ = reader.read_until(b'\n', &mut discard);
            }
            let mut line_buf = Vec::new();
            const MAX_FAILOVER_LINE_BYTES: usize = 16 * 1024;
            loop {
                line_buf.clear();
                let mut oversized = false;
                let mut eof = false;
                loop {
                    let read = match reader.fill_buf() {
                        Ok([]) => {
                            eof = true;
                            break;
                        }
                        Ok(buf) => buf,
                        Err(_) => {
                            eof = true;
                            break;
                        }
                    };
                    if let Some(pos) = read.iter().position(|&b| b == b'\n') {
                        let take_len = pos + 1;
                        if !oversized
                            && line_buf.len().saturating_add(take_len) <= MAX_FAILOVER_LINE_BYTES
                        {
                            line_buf.extend_from_slice(&read[..take_len]);
                        } else {
                            oversized = true;
                        }
                        reader.consume(take_len);
                        break;
                    }
                    let chunk_len = read.len();
                    if !oversized
                        && line_buf.len().saturating_add(chunk_len) <= MAX_FAILOVER_LINE_BYTES
                    {
                        line_buf.extend_from_slice(read);
                    } else {
                        oversized = true;
                    }
                    reader.consume(chunk_len);
                }
                if eof && line_buf.is_empty() && !oversized {
                    break;
                }
                if oversized || line_buf.is_empty() {
                    if eof {
                        break;
                    }
                    continue;
                }
                match serde_json::from_slice::<FailoverRecord>(&line_buf) {
                    Ok(record) => {
                        if newest.len() == FAILOVER_LOG_CAPACITY {
                            newest.pop_front();
                        }
                        newest.push_back(record);
                    }
                    Err(_) => continue, // corrupt/truncated line: skip
                }
                if eof {
                    break;
                }
            }
            collected.extend(newest);
        }
        // `collected` holds newest-first records (possibly interleaved across
        // the two days); restore chronological order and keep the newest cap.
        collected.sort_by_key(|record| std::cmp::Reverse(record.id));
        collected
            .into_iter()
            .take(FAILOVER_LOG_CAPACITY)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect()
    }

    fn day_file(&self, now: chrono::DateTime<Local>) -> PathBuf {
        self.log_dir
            .join(format!("failovers-{}.jsonl", now.format("%Y-%m-%d")))
    }

    /// Best-effort retention: delete daily failover files older than
    /// `RETENTION_DAYS`. Runs once per record() call (cheap directory scan,
    /// failovers are rare); failures are logged and ignored.
    fn prune_old_files(&self) {
        let cutoff = Local::now().date_naive() - chrono::Duration::days(RETENTION_DAYS);
        let entries = match std::fs::read_dir(&self.log_dir) {
            Ok(entries) => entries,
            Err(_) => return,
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let Some(date_str) = name
                .strip_prefix("failovers-")
                .and_then(|rest| rest.strip_suffix(".jsonl"))
            else {
                continue;
            };
            // Only prune strictly formatted calendar dates (`YYYY-MM-DD`);
            // odd-named rotated files must never be deleted by lexicographic sort.
            let Some(file_date) = (date_str.len() == 10
                && date_str.as_bytes()[4] == b'-'
                && date_str.as_bytes()[7] == b'-'
                && date_str
                    .bytes()
                    .enumerate()
                    .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit()))
            .then(|| chrono::NaiveDate::parse_from_str(date_str, "%Y-%m-%d").ok())
            .flatten() else {
                continue;
            };
            if file_date < cutoff
                && let Err(error) = mw_core::sensitive_file::remove_protected_file(&entry.path())
            {
                tracing::warn!(
                    file = %entry.path().display(),
                    error = %error,
                    "failed to prune old failover log"
                );
            }
        }
    }

    /// Record one attempt. Persists synchronously (rare event) and appends to
    /// the ring. Crash-safe: flush per line, corrupt tail tolerated at load.
    #[allow(
        clippy::too_many_arguments,
        reason = "record fields are flat primitives; a params struct would obscure call sites"
    )]
    pub fn record(
        &self,
        route_model: &str,
        binding_name: &str,
        binding_priority: u32,
        binding_model: &str,
        outcome: FailoverOutcome,
        detail: &str,
        duration_ms: u64,
        followed_by: FollowedBy,
        key_index: Option<u32>,
        pass_index: u32,
    ) {
        // Build + persist + ring-update all under one lock: single
        // `write_all(line + "\n")` on an O_APPEND fd is atomic, and holding
        // the mutex across it serializes concurrent failovers so two records
        // can never interleave into one unparseable line.
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let id = state.next_id;
        state.next_id += 1;
        let record = FailoverRecord {
            id,
            timestamp_rfc3339: Local::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            route_model: route_model.to_string(),
            binding_name: binding_name.to_string(),
            binding_priority,
            binding_model: binding_model.to_string(),
            outcome,
            detail: detail.chars().take(256).collect(),
            duration_ms,
            followed_by,
            key_index,
            pass_index,
        };
        let line = match serde_json::to_string(&record) {
            Ok(l) => l,
            Err(_) => return,
        };
        if state.ring.len() == FAILOVER_LOG_CAPACITY {
            state.ring.pop_front();
        }
        state.ring.push_back(record);
        if let Err(error) = self.persist_line(&format!("{line}\n"), &state.ring) {
            tracing::warn!(
                path = %self.day_file(Local::now()).display(),
                error = %error,
                "failed to persist failover record to disk; keeping in memory only"
            );
        }
        // Retention sweep at most once per day.
        let today = Local::now().format("%Y-%m-%d").to_string();
        if state.last_pruned_date.as_deref() != Some(today.as_str()) {
            self.prune_old_files();
            state.last_pruned_date = Some(today);
        }
    }

    /// Append one already-newline-terminated line atomically (O_APPEND),
    /// compacting today's file from the bounded ring once it reaches
    /// [`MAX_SAME_DAY_LOG_BYTES`].
    fn persist_line(&self, line: &str, ring: &VecDeque<FailoverRecord>) -> std::io::Result<()> {
        let path = self.day_file(Local::now());
        mw_core::sensitive_file::create_private_directory_tree(&self.log_dir)?;
        let existing_len = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        if existing_len.saturating_add(line.len() as u64) > MAX_SAME_DAY_LOG_BYTES {
            let mut compacted = Vec::new();
            for entry in ring {
                if let Ok(encoded) = serde_json::to_vec(entry) {
                    compacted.extend_from_slice(&encoded);
                    compacted.push(b'\n');
                }
            }
            return mw_core::sensitive_file::write_protected_file_sync(&path, &compacted)
                .map_err(|err| std::io::Error::other(err.to_string()));
        }
        let mut file = mw_core::sensitive_file::open_protected_file_for_append(&path)?.into_file();
        file.write_all(line.as_bytes())?;
        file.flush()?;
        file.sync_data()
    }

    /// Record an in-bridge thinking-field strip-retry outcome for a binding
    /// (spec S4 outcome category; wired from handler Ok paths). When the
    /// request ultimately SUCCEEDED after the strip+retry (success true),
    /// the disposition is Served — no second attempt followed.
    #[allow(
        clippy::too_many_arguments,
        reason = "record fields are flat primitives; a params struct would obscure call sites"
    )]
    pub fn record_thinking_strip_retry(
        &self,
        route_model: &str,
        binding_name: &str,
        binding_priority: u32,
        binding_model: &str,
        removed_fields: &[String],
        duration_ms: u64,
        succeeded_after_retry: bool,
        key_index: Option<u32>,
        pass_index: u32,
    ) {
        let detail = format!("stripped+retried: {}", removed_fields.join(", "));
        self.record(
            route_model,
            binding_name,
            binding_priority,
            binding_model,
            FailoverOutcome::ThinkingStripRetry,
            &detail,
            duration_ms,
            if succeeded_after_retry {
                FollowedBy::Served
            } else {
                FollowedBy::Rethought
            },
            key_index,
            pass_index,
        );
    }

    /// Record a learned-transport flip (megaplan W6.1): the upstream's
    /// error body proved the resolved wire family wrong and the bridge
    /// re-sent the request once with the flipped family. The detail names
    /// families and statuses only — never body content (no key material,
    /// no prompt text). The row is the audit surface for the flip; a NEW
    /// learned entry is called out in the detail per megaplan W6.1's
    /// audit-event requirement.
    #[allow(
        clippy::too_many_arguments,
        reason = "record fields are flat primitives; a params struct would obscure call sites"
    )]
    pub fn record_transport_flip(
        &self,
        route_model: &str,
        binding_name: &str,
        binding_priority: u32,
        binding_model: &str,
        flipped_to: &str,
        original_status: u16,
        new_entry: bool,
        duration_ms: u64,
        succeeded_after_retry: bool,
        key_index: Option<u32>,
        pass_index: u32,
    ) {
        let learned_note = if new_entry {
            "; learned new transport"
        } else {
            ""
        };
        let detail = format!(
            "transport flip: upstream answered {original_status} in the other wire family; retried with {flipped_to}{learned_note}"
        );
        self.record(
            route_model,
            binding_name,
            binding_priority,
            binding_model,
            FailoverOutcome::Upstream {
                status: original_status,
            },
            &detail,
            duration_ms,
            if succeeded_after_retry {
                FollowedBy::Served
            } else {
                FollowedBy::Retried
            },
            key_index,
            pass_index,
        );
    }

    /// Record a skipped binding at request termination. A later-pass skip
    /// keeps its actual decision pass; a zero-attempt exclusion uses
    /// `NoAttempt` so it cannot be mistaken for an upstream attempt.
    pub fn record_skip(
        &self,
        route_model: &str,
        entry: &mw_core::types::ProviderEntry,
        reason: SkipReason,
        followed_by: FollowedBy,
        pass_index: u32,
    ) {
        let detail = reason.detail();
        self.record(
            route_model,
            &entry.name,
            entry.priority,
            &entry.model,
            FailoverOutcome::Skipped { reason },
            &detail,
            0,
            followed_by,
            None,
            pass_index,
        );
    }

    pub(crate) fn record_deferred_skip(
        &self,
        route_model: &str,
        skip: &DeferredSkip,
        followed_by: FollowedBy,
    ) {
        self.record(
            route_model,
            &skip.binding_name,
            skip.binding_priority,
            &skip.binding_model,
            FailoverOutcome::Skipped {
                reason: skip.reason,
            },
            &skip.reason.detail(),
            0,
            followed_by,
            None,
            skip.pass,
        );
    }

    /// Record which binding ultimately served a multi-binding request with
    /// a successful (2xx) upstream response. Non-2xx statuses that ride the
    /// Ok path as pass-through errors are deliberately NOT recorded here —
    /// they are not serves, and mislabeling them would corrupt Served.
    #[allow(
        clippy::too_many_arguments,
        reason = "record fields are flat primitives; a params struct would obscure call sites"
    )]
    pub fn record_served(
        &self,
        route_model: &str,
        binding_name: &str,
        binding_priority: u32,
        binding_model: &str,
        status: u16,
        duration_ms: u64,
        key_index: Option<u32>,
        pass_index: u32,
    ) {
        if !(200..300).contains(&status) {
            return;
        }
        let detail = format!("served with upstream status {status}");
        self.record(
            route_model,
            binding_name,
            binding_priority,
            binding_model,
            FailoverOutcome::Upstream { status },
            &detail,
            duration_ms,
            FollowedBy::Served,
            key_index,
            pass_index,
        );
    }

    /// Newest-first snapshot of up to `limit` records.
    pub fn recent(&self, limit: usize) -> Vec<FailoverRecord> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state
            .ring
            .iter()
            .rev()
            .take(limit.min(FAILOVER_LOG_CAPACITY))
            .cloned()
            .collect()
    }
}

#[cfg(test)]
#[path = "failover_log/private_tree_tests.rs"]
mod private_tree_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hydration_reads_today_and_the_previous_calendar_day_across_a_clock_change() {
        // 2026-10-25 is 25 hours long in Europe (clocks go back): 24 hours before its last hour is
        // still the 25th, which made hydration read today's file twice.
        let day = |d| chrono::NaiveDate::from_ymd_opt(2026, 10, d).unwrap();
        assert_eq!(
            hydration_day_files(day(25)),
            ["failovers-2026-10-25.jsonl", "failovers-2026-10-24.jsonl"]
        );
        assert_eq!(
            hydration_day_files(chrono::NaiveDate::from_ymd_opt(2026, 3, 1).unwrap()),
            ["failovers-2026-03-01.jsonl", "failovers-2026-02-28.jsonl"]
        );
    }

    #[test]
    fn classify_upstream_error_parses_status_prefix() {
        assert_eq!(
            FailoverOutcome::classify_upstream_error("upstream returned 403: HTML challenge page"),
            FailoverOutcome::Upstream { status: 403 }
        );
        assert_eq!(
            FailoverOutcome::classify_upstream_error(
                "upstream returned 429; rate limited upstream"
            ),
            FailoverOutcome::Upstream { status: 429 }
        );
        // Transport failures have no status prefix.
        assert_eq!(
            FailoverOutcome::classify_upstream_error("error sending request: connection reset"),
            FailoverOutcome::Transport
        );
        assert_eq!(
            FailoverOutcome::classify_upstream_error("upstream returned nonsense"),
            FailoverOutcome::Transport
        );
    }

    #[test]
    fn skipped_outcome_round_trips_and_renders_detail() {
        // Serde: both enums are externally tagged — the outcome wraps the
        // reason, and data-carrying reasons wrap their fields, e.g.
        // {"skipped":{"reason":{"health_cooldown":{"remaining_secs":42}}}}.
        // Legacy lines without the variant keep deserializing.
        for (reason, json) in [
            (SkipReason::TimeWindow, r#""time_window""#),
            (
                SkipReason::HealthCooldown { remaining_secs: 42 },
                r#"{"health_cooldown":{"remaining_secs":42}}"#,
            ),
            (
                SkipReason::QuotaCooldown {
                    remaining_secs: 540,
                },
                r#"{"quota_cooldown":{"remaining_secs":540}}"#,
            ),
        ] {
            let serialized = serde_json::to_string(&FailoverOutcome::Skipped { reason }).unwrap();
            let expected = format!(r#""skipped":{{"reason":{json}}}"#);
            assert!(
                serialized.contains(&expected),
                "{serialized} must embed {expected}"
            );
            let back: FailoverOutcome = serde_json::from_str(&serialized).unwrap();
            assert_eq!(back, FailoverOutcome::Skipped { reason });
        }
        // Unit variants serialize as bare strings (matches live JSONL:
        // "outcome": "transport").
        let legacy: FailoverOutcome =
            serde_json::from_str(r#""transport""#).expect("legacy transport outcome");
        assert_eq!(legacy, FailoverOutcome::Transport);

        let current_reason = SkipReason::ContextTooSmall {
            limit: 256,
            limit_source: mw_core::types::ContextWindowSource::Configured,
            estimated: 42,
            output_reserve: 300,
            method: crate::context_gate::ContextEstimateMethod::ParsedCompactJsonBytesDiv4,
            confidence: crate::context_gate::ContextEstimateConfidence::TokenizerUncertain,
            basis: crate::context_gate::ContextGateBasis::ExplicitOutputReserve,
            effective_transport: crate::context_gate::ContextTransport::Responses,
        };
        let serialized = serde_json::to_value(FailoverOutcome::Skipped {
            reason: current_reason,
        })
        .unwrap();
        let fields = &serialized["skipped"]["reason"]["context_too_small"];
        assert_eq!(fields["limit"], 256);
        assert_eq!(fields["limit_source"], "configured");
        assert_eq!(fields["estimated"], 42);
        assert_eq!(fields["output_reserve"], 300);
        assert_eq!(fields["method"], "parsed_compact_json_bytes_div4");
        assert_eq!(fields["confidence"], "tokenizer_uncertain");
        assert_eq!(fields["basis"], "explicit_output_reserve");
        assert_eq!(fields["effective_transport"], "responses");
        assert!(
            current_reason
                .detail()
                .contains("advisory input estimate 42")
        );

        // Historical context rows remain readable and are clearly labelled
        // as the retired bytes/3 behavior rather than current evidence.
        let historical: FailoverOutcome = serde_json::from_str(
            r#"{"skipped":{"reason":{"context_too_small":{"limit":256,"estimated":300}}}}"#,
        )
        .unwrap();
        let FailoverOutcome::Skipped { reason } = historical else {
            panic!("historical context row must remain a skip");
        };
        assert!(reason.detail().contains("legacy context gate"));
        assert!(reason.detail().contains("unknown/legacy source"));

        // record_skip writes a browsable row with the reason in the detail.
        let dir = temp_dir("skip");
        let log = FailoverLog::new(dir.clone());
        let entry = mw_core::types::ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: "chatgpt_gpt_sol".into(),
            endpoint: "https://x".into(),
            api_key: String::new(),
            auth: None,
            format: mw_core::types::ProviderFormat::OpenAI,
            priority: 7,
            model: "gpt-5.6-sol".into(),
            chatgpt_subscription: false,
            claude_subscription_endpoint: false,
            account_ref: Some("chatgpt".into()),
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
        };
        log.record_skip(
            "orchestrator",
            &entry,
            SkipReason::TimeWindow,
            FollowedBy::Exhausted,
            1,
        );
        log.record_skip(
            "orchestrator",
            &entry,
            SkipReason::QuotaCooldown {
                remaining_secs: 540,
            },
            FollowedBy::Exhausted,
            1,
        );
        let recent = log.recent(10);
        assert_eq!(recent.len(), 2);
        assert_eq!(
            recent[0].outcome,
            FailoverOutcome::Skipped {
                reason: SkipReason::QuotaCooldown {
                    remaining_secs: 540
                }
            }
        );
        assert!(
            recent[0].detail.contains("quota cooldown"),
            "{}",
            recent[0].detail
        );
        assert_eq!(recent[0].duration_ms, 0);
        assert!(
            recent[1].detail.contains("time-window"),
            "{}",
            recent[1].detail
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn bypass_suppression_clears_only_health_cooldown_skips() {
        let entry = mw_core::types::ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: "b".into(),
            endpoint: "https://x".into(),
            api_key: String::new(),
            auth: None,
            format: mw_core::types::ProviderFormat::OpenAI,
            priority: 2,
            model: "m".into(),
            chatgpt_subscription: false,
            claude_subscription_endpoint: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
        };
        let mut excluded = ExcludedBindings {
            context: Vec::new(),
            capability: Vec::new(),
            time_window: vec![entry.clone()],
            cooldown: vec![
                (
                    entry.clone(),
                    SkipReason::HealthCooldown { remaining_secs: 17 },
                ),
                (
                    entry,
                    SkipReason::QuotaCooldown {
                        remaining_secs: 540,
                    },
                ),
            ],
        };
        excluded.suppress_cooldown_skips_for_bypass();
        assert_eq!(excluded.cooldown.len(), 1, "only quota cooldown survives");
        assert!(matches!(
            excluded.cooldown[0].1,
            SkipReason::QuotaCooldown {
                remaining_secs: 540
            }
        ));
        assert_eq!(excluded.time_window.len(), 1, "time-window skips survive");
        assert!(!excluded.is_empty());
        assert_eq!(
            excluded.context.len(),
            0,
            "context skips untouched by bypass"
        );
    }

    #[test]
    fn historical_context_skip_hydrates_from_daily_jsonl() {
        let dir = temp_dir("historical-context-hydration");
        let path = dir.join(format!(
            "failovers-{}.jsonl",
            Local::now().format("%Y-%m-%d")
        ));
        let line = serde_json::json!({
            "id": 41,
            "timestamp": "2026-09-01T00:00:00.000Z",
            "route_model": "legacy-route",
            "binding_name": "legacy-binding",
            "binding_priority": 1,
            "binding_model": "legacy-model",
            "outcome": {
                "skipped": {
                    "reason": {
                        "context_too_small": {
                            "limit": 256,
                            "estimated": 300
                        }
                    }
                }
            },
            "detail": "legacy detail",
            "duration_ms": 0,
            "followed_by": "no_attempt"
        });
        mw_core::sensitive_file::write_sensitive_file_sync(&path, format!("{line}\n").as_bytes())
            .expect("write historical JSONL");

        let log = FailoverLog::new(dir.clone());
        let recent = log.recent(10);
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].pass_index, 0);
        let FailoverOutcome::Skipped {
            reason:
                SkipReason::ContextTooSmall {
                    limit,
                    limit_source,
                    estimated,
                    output_reserve,
                    method,
                    confidence,
                    basis,
                    effective_transport,
                },
        } = recent[0].outcome
        else {
            panic!("historical daily row must hydrate as a context skip");
        };
        assert_eq!(limit, 256);
        assert_eq!(limit_source, mw_core::types::ContextWindowSource::Unknown);
        assert_eq!(estimated, 300);
        assert_eq!(output_reserve, 0);
        assert_eq!(
            method,
            crate::context_gate::ContextEstimateMethod::LegacyRawBodyBytesDiv3
        );
        assert_eq!(
            confidence,
            crate::context_gate::ContextEstimateConfidence::LegacyUnspecified
        );
        assert_eq!(
            basis,
            crate::context_gate::ContextGateBasis::LegacyEstimatedInput
        );
        assert_eq!(
            effective_transport,
            crate::context_gate::ContextTransport::Unknown
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn current_context_skip_tags_hydrate_from_daily_jsonl() {
        let dir = temp_dir("current-context-hydration");
        let path = dir.join(format!(
            "failovers-{}.jsonl",
            Local::now().format("%Y-%m-%d")
        ));
        let rows = [
            (
                42,
                "explicit_output_reserve",
                "tokenizer_uncertain",
                "configured",
            ),
            (
                43,
                "bridge_output_default",
                "tokenizer_and_media_uncertain",
                "authenticated_binding",
            ),
        ]
        .map(|(id, basis, confidence, limit_source)| {
            serde_json::json!({
                "id": id,
                "timestamp": "2026-09-21T00:00:00.000Z",
                "route_model": "current-route",
                "binding_name": format!("current-binding-{id}"),
                "binding_priority": 1,
                "binding_model": "current-model",
                "outcome": {
                    "skipped": {
                        "reason": {
                            "context_too_small": {
                                "limit": 256,
                                "limit_source": limit_source,
                                "estimated": 42,
                                "output_reserve": 300,
                                "method": "parsed_compact_json_bytes_div4",
                                "confidence": confidence,
                                "basis": basis,
                                "future_reader_field": "ignored"
                            }
                        }
                    }
                },
                "detail": "current detail",
                "duration_ms": 0,
                "followed_by": "no_attempt",
                "pass_index": 1,
                "future_record_field": {"ignored": true}
            })
        });
        mw_core::sensitive_file::write_sensitive_file_sync(
            &path,
            (rows
                .iter()
                .map(serde_json::Value::to_string)
                .collect::<Vec<_>>()
                .join("\n")
                + "\n")
                .as_bytes(),
        )
        .expect("write current JSONL");

        let log = FailoverLog::new(dir.clone());
        let recent = log.recent(10);
        assert_eq!(recent.len(), 2);
        for (record, expected_basis, expected_confidence, expected_source) in [
            (
                &recent[0],
                crate::context_gate::ContextGateBasis::BridgeOutputDefault,
                crate::context_gate::ContextEstimateConfidence::TokenizerAndMediaUncertain,
                mw_core::types::ContextWindowSource::AuthenticatedBinding,
            ),
            (
                &recent[1],
                crate::context_gate::ContextGateBasis::ExplicitOutputReserve,
                crate::context_gate::ContextEstimateConfidence::TokenizerUncertain,
                mw_core::types::ContextWindowSource::Configured,
            ),
        ] {
            let FailoverOutcome::Skipped {
                reason:
                    SkipReason::ContextTooSmall {
                        limit_source,
                        method,
                        confidence,
                        basis,
                        ..
                    },
            } = record.outcome
            else {
                panic!("current daily row must hydrate as a context skip");
            };
            assert_eq!(
                method,
                crate::context_gate::ContextEstimateMethod::ParsedCompactJsonBytesDiv4
            );
            assert_eq!(basis, expected_basis);
            assert_eq!(confidence, expected_confidence);
            assert_eq!(limit_source, expected_source);
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn conversion_uncertain_context_skip_round_trips_through_daily_jsonl() {
        let dir = temp_dir("conversion-uncertain-round-trip");
        let log = FailoverLog::new(dir.clone());
        let entry = mw_core::types::ProviderEntry {
            name: "conversion-binding".into(),
            priority: 3,
            model: "conversion-model".into(),
            ..Default::default()
        };
        log.record_skip(
            "conversion-route",
            &entry,
            SkipReason::ContextTooSmall {
                limit: 256,
                limit_source: mw_core::types::ContextWindowSource::Configured,
                estimated: 42,
                output_reserve: 300,
                method: crate::context_gate::ContextEstimateMethod::ParsedCompactJsonBytesDiv4,
                confidence: crate::context_gate::ContextEstimateConfidence::ConversionUncertain,
                basis: crate::context_gate::ContextGateBasis::ExplicitOutputReserve,
                effective_transport: crate::context_gate::ContextTransport::Responses,
            },
            FollowedBy::NoAttempt,
            1,
        );
        let path = dir.join(format!(
            "failovers-{}.jsonl",
            Local::now().format("%Y-%m-%d")
        ));
        let persisted = std::fs::read_to_string(path).expect("read current JSONL");
        assert!(persisted.contains("\"confidence\":\"conversion_uncertain\""));
        drop(log);

        let hydrated = FailoverLog::new(dir.clone()).recent(10);
        assert_eq!(hydrated.len(), 1);
        let FailoverOutcome::Skipped {
            reason:
                SkipReason::ContextTooSmall {
                    confidence,
                    method,
                    basis,
                    ..
                },
        } = hydrated[0].outcome
        else {
            panic!("round-tripped row must hydrate as a context skip");
        };
        assert_eq!(
            confidence,
            crate::context_gate::ContextEstimateConfidence::ConversionUncertain
        );
        assert_eq!(
            method,
            crate::context_gate::ContextEstimateMethod::ParsedCompactJsonBytesDiv4
        );
        assert_eq!(
            basis,
            crate::context_gate::ContextGateBasis::ExplicitOutputReserve
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A private test directory under the system temp dir that is removed
    /// when it is dropped, also when the test panics, so test runs leave
    /// nothing behind in /tmp.
    struct TestDir(PathBuf);

    impl std::ops::Deref for TestDir {
        type Target = PathBuf;

        fn deref(&self) -> &PathBuf {
            &self.0
        }
    }

    impl AsRef<Path> for TestDir {
        fn as_ref(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn temp_dir(tag: &str) -> TestDir {
        let dir = std::env::temp_dir().join(format!("mw-failover-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        mw_core::sensitive_file::create_private_directory(&dir).expect("private mkdir");
        TestDir(dir)
    }

    #[test]
    fn thinking_strip_retry_dispositions() {
        let dir = temp_dir("rethought");
        let log = FailoverLog::new(dir.clone());
        // Successful re-send: the client was served by this binding.
        log.record_thinking_strip_retry(
            "r",
            "b1",
            1,
            "m",
            &["reasoning_effort".into()],
            5,
            true,
            None,
            1,
        );
        // Failed re-send: request ended here without another binding hop.
        log.record_thinking_strip_retry(
            "r",
            "b2",
            2,
            "m",
            &["reasoning_effort".into()],
            7,
            false,
            None,
            1,
        );
        let recent = log.recent(10);
        assert_eq!(recent.len(), 2);
        assert_eq!(
            recent[0].followed_by,
            FollowedBy::Rethought,
            "no-hop same-binding retry must NOT read as a cross-provider Retried"
        );
        assert_eq!(
            recent[1].followed_by,
            FollowedBy::Served,
            "succeeded_after_retry=true"
        );
        // Serde: the new disposition round-trips as "rethought"; historical
        // lines serialized with "retried" keep deserializing.
        let json = serde_json::to_string(&FollowedBy::Rethought).expect("serialize");
        assert_eq!(json, "\"rethought\"");
        let back: FollowedBy = serde_json::from_str("\"retried\"").expect("legacy");
        assert_eq!(back, FollowedBy::Retried);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn record_and_query_newest_first() {
        let dir = temp_dir("query");
        let log = FailoverLog::new(dir.clone());
        for i in 1..=5u64 {
            log.record(
                "planner",
                &format!("b{i}"),
                i as u32,
                "",
                FailoverOutcome::Upstream { status: 503 },
                "d",
                11,
                FollowedBy::Retried,
                None,
                1,
            );
        }
        let recent = log.recent(10);
        assert_eq!(recent.len(), 5);
        assert_eq!(recent[0].binding_name, "b5", "newest first");
        assert_eq!(recent[4].binding_name, "b1");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn persistence_survives_restart_and_ids_continue() {
        let dir = temp_dir("persist");
        {
            let log = FailoverLog::new(dir.clone());
            log.record(
                "route",
                "first",
                1,
                "",
                FailoverOutcome::Transport,
                "e",
                5,
                FollowedBy::Retried,
                None,
                1,
            );
        }
        {
            let log = FailoverLog::new(dir.clone());
            assert_eq!(log.recent(10)[0].binding_name, "first");
            log.record(
                "route",
                "second",
                2,
                "",
                FailoverOutcome::Upstream { status: 500 },
                "e",
                6,
                FollowedBy::Served,
                None,
                1,
            );
            let recent = log.recent(10);
            assert_eq!(recent[0].binding_name, "second");
            assert!(recent[0].id > recent[1].id, "ids continue after reload");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn corrupt_tail_line_is_skipped() {
        let dir = temp_dir("corrupt");
        let path = dir.join("failovers-local.jsonl.tmp"); // unused name guard
        drop(path);
        {
            let log = FailoverLog::new(dir.clone());
            log.record(
                "r",
                "good-one",
                1,
                "",
                FailoverOutcome::Transport,
                "d",
                1,
                FollowedBy::Retried,
                None,
                1,
            );
        }
        // Append garbage (crash simulation).
        use std::io::Write;
        let today = dir.join(format!(
            "failovers-{}.jsonl",
            Local::now().format("%Y-%m-%d")
        ));
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&today)
                .unwrap();
            f.write_all(b"{ half-written\n").unwrap();
        }
        let log = FailoverLog::new(dir.clone());
        let recent = log.recent(10);
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].binding_name, "good-one");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn unsafe_daily_file_and_symlink_are_ignored_and_preserved() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        for linked in [false, true] {
            let dir = temp_dir(if linked { "unsafe-link" } else { "unsafe-mode" });
            let today = dir.join(format!(
                "failovers-{}.jsonl",
                Local::now().format("%Y-%m-%d")
            ));
            let target = dir.join("canary.jsonl");
            if linked {
                mw_core::sensitive_file::write_sensitive_file_sync(&target, b"canary\n").unwrap();
                symlink(&target, &today).unwrap();
            } else {
                std::fs::write(&today, b"unsafe\n").unwrap();
                std::fs::set_permissions(&today, std::fs::Permissions::from_mode(0o644)).unwrap();
            }

            let log = FailoverLog::new(dir.clone());
            assert!(log.recent(10).is_empty());
            log.record(
                "route",
                "binding",
                1,
                "model",
                FailoverOutcome::Transport,
                "in-memory fallback",
                1,
                FollowedBy::Exhausted,
                None,
                1,
            );
            assert_eq!(log.recent(10).len(), 1);
            if linked {
                assert!(today.is_symlink());
                assert_eq!(std::fs::read(&target).unwrap(), b"canary\n");
            } else {
                assert_eq!(std::fs::read(&today).unwrap(), b"unsafe\n");
            }
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn capacity_evicts_oldest() {
        let dir = temp_dir("cap");
        let log = FailoverLog::new(dir.clone());
        for i in 0..(FAILOVER_LOG_CAPACITY + 20) {
            log.record(
                "r",
                &format!("b{i}"),
                1,
                "",
                FailoverOutcome::Transport,
                "",
                0,
                FollowedBy::Retried,
                None,
                1,
            );
        }
        let recent = log.recent(FAILOVER_LOG_CAPACITY);
        assert_eq!(recent.len(), FAILOVER_LOG_CAPACITY);
        // Oldest evicted: capacity=512 after 532 records (ids 1..=532,
        // next_id starts at 1). recent() is newest-first: head=532, tail=21.
        assert_eq!(
            recent.first().map(|r| r.id),
            Some(FAILOVER_LOG_CAPACITY as u64 + 20)
        );
        assert_eq!(recent.last().map(|r| r.id), Some(21)); // 532 - 512 + 1
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn prune_old_files_ignores_odd_named_rotated_files() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let odd = dir.path().join("failovers-000-custom.jsonl");
        let old = dir.path().join("failovers-2020-01-01.jsonl");
        mw_core::sensitive_file::write_protected_file_sync(&odd, b"{}\n").unwrap();
        mw_core::sensitive_file::write_protected_file_sync(&old, b"{}\n").unwrap();
        let log = FailoverLog::new(dir.path().to_path_buf());
        log.prune_old_files();
        assert!(odd.exists(), "odd-named file must not be pruned");
        assert!(!old.exists(), "expired YYYY-MM-DD file must be pruned");
    }

    #[test]
    fn hydrate_skips_oversized_line_and_reads_following_record() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let day_file = dir.path().join(format!(
            "failovers-{}.jsonl",
            Local::now().format("%Y-%m-%d")
        ));
        let valid = FailoverRecord {
            id: 7,
            timestamp_rfc3339: Local::now().to_rfc3339(),
            route_model: "r".into(),
            binding_name: "a".into(),
            binding_priority: 1,
            binding_model: "m".into(),
            outcome: FailoverOutcome::Transport,
            detail: "timeout".into(),
            duration_ms: 100,
            followed_by: FollowedBy::Retried,
            pass_index: 1,
            key_index: None,
        };
        let mut payload = vec![b'x'; 20 * 1024];
        payload.push(b'\n');
        payload.extend_from_slice(&serde_json::to_vec(&valid).unwrap());
        payload.push(b'\n');
        mw_core::sensitive_file::write_protected_file_sync(&day_file, &payload).unwrap();
        let log = FailoverLog::new(dir.path().to_path_buf());
        let recent = log.recent(10);
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].id, 7);
    }

    #[test]
    fn hydrate_seeks_tail_for_oversized_same_day_file_and_caps_at_capacity() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let day_file = dir.path().join(format!(
            "failovers-{}.jsonl",
            Local::now().format("%Y-%m-%d")
        ));
        let mut payload = Vec::new();
        let count = FAILOVER_LOG_CAPACITY + 200;
        for id in 1..=count {
            let rec = FailoverRecord {
                id: id as u64,
                timestamp_rfc3339: Local::now().to_rfc3339(),
                route_model: "r".into(),
                binding_name: "a".into(),
                binding_priority: 1,
                binding_model: "m".into(),
                outcome: FailoverOutcome::Transport,
                detail: "timeout".into(),
                duration_ms: 10,
                followed_by: FollowedBy::Retried,
                pass_index: 1,
                key_index: None,
            };
            payload.extend_from_slice(&serde_json::to_vec(&rec).unwrap());
            payload.push(b'\n');
        }
        mw_core::sensitive_file::write_protected_file_sync(&day_file, &payload).unwrap();
        let log = FailoverLog::new(dir.path().to_path_buf());
        let recent = log.recent(FAILOVER_LOG_CAPACITY + 50);
        assert_eq!(recent.len(), FAILOVER_LOG_CAPACITY);
        assert_eq!(recent[0].id, count as u64);
        assert_eq!(
            recent[FAILOVER_LOG_CAPACITY - 1].id,
            (count - FAILOVER_LOG_CAPACITY + 1) as u64
        );
    }
}
