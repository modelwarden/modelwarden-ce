//! Exactly-once checking when the proxy path and a client hook are both on
//! (Codex and OpenCode).
//!
//! A tool call can be evaluated twice: by the proxy while it streams the
//! model's response (a ModelWarden-route turn), and by the hook the client runs
//! just before executing the call. The proxy evaluates first and only then
//! releases the call to the client, so by the time the hook fires, the streaming
//! evaluation has already been noted here. `POST /v1/hooks/tool-call` answers
//! `none` for such a call without evaluating or auditing it again. A call the
//! proxy never saw (a native-model turn) is not in the ledger and is evaluated
//! by the hook.
//!
//! The key is `(session_id, call_id)`: Codex sends its thread id as the
//! Responses `session_id` header and the hook's `session_id`; OpenCode sends its
//! session ID as `x-modelwarden-session` and the hook's `session_id`. Both send
//! the model's call id as the hook's `tool_use_id`. The ledger is bounded and
//! entries expire, so it never grows with traffic and a stale entry cannot
//! suppress a later call.
//!
//! OpenCode runs plugins' `tool.execute.before` hooks in order, and an earlier
//! plugin can rewrite a call's arguments after the proxy evaluated them. So a
//! hook is skipped only when the digest of the tool name and arguments it
//! reports equals the digest the proxy path noted, and each noted call answers
//! one hook at most. A mismatch is evaluated again (a second audit row, never
//! an unchecked call).
//!
//! Codex matches the same way (GW-6, 2026-10-20): a call id alone can be
//! repeated by a later call with other arguments, and the note used to stay in
//! the ledger, so one evaluated call could answer every later hook of its
//! session that reused the id. Its hook reports the shape
//! `hook_gateway::map_codex_tool` produced (`Bash {command}` → `exec_command
//! {cmd, workdir?}`, `apply_patch` text, MCP tools unchanged), which is the
//! shape the proxy path evaluates, so the digests agree for the same call. A
//! call whose shape differs is evaluated again, as everywhere here.
//!
//! The digest is SHA-256, not the 64-bit FNV hash that matches asks: here an
//! equal digest skips an evaluation, and FNV collisions can be built on purpose
//! by whoever controls part of the arguments (reviewer's S1 review).

use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::Value;
use sha2::{Digest, Sha256};

/// How long an evaluated call stays known. A hook fires within moments of the
/// stream releasing its call, but a long approval hold or a slow tool start
/// can delay it.
pub(crate) const EVALUATED_TTL: Duration = Duration::from_secs(30 * 60);
/// Most calls remembered; the oldest is dropped first.
pub(crate) const MAX_EVALUATED: usize = 4096;

/// Terminal verdict stored with a noted call (R3-H1).
///
/// Only [`NotedVerdict::Allow`] may replay as HTTP 200 `Verdict::None`.
/// [`NotedVerdict::Pending`] and [`NotedVerdict::Ask`] fail closed to full
/// hook evaluation; [`NotedVerdict::Deny`] replays fail-closed as deny.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NotedVerdict {
    Pending,
    Allow,
    Deny(String),
    Ask,
}

/// Outcome of consulting the dedupe ledger for a hook call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DedupeLookup {
    SkipAllow,
    ReplayDeny(String),
    Miss,
}

/// Composite dedupe key (R3-H2): `(principal, session_id, call_id, policy_gen)`.
type DedupeKey = (String, String, String, u64);

/// Bounded ledger of `(principal, session_id, call_id, policy_gen)` tuples the
/// proxy path evaluated, each with the digest of the evaluated tool name and
/// arguments plus its terminal verdict.
///
/// Each note carries a sequence number: a queue entry only removes its key
/// when it is that key's newest note, so re-noting a key (even at the same
/// instant) never drops it early.
#[derive(Debug, Default)]
pub(crate) struct EvaluatedCalls {
    seen: HashMap<DedupeKey, Noted>,
    order: VecDeque<(DedupeKey, Instant, u64)>,
    next_seq: u64,
}

/// SHA-256 of a call's canonical name and arguments ([`call_digest`]).
pub(crate) type CallDigest = [u8; 32];

#[derive(Debug, Clone)]
struct Noted {
    seq: u64,
    digest: CallDigest,
    /// The tool name the proxy path evaluated: the disarmed form is only
    /// accepted under the same tool (review #12682).
    tool_name: String,
    /// Terminal verdict recorded after evaluation completes (R3-H1).
    verdict: NotedVerdict,
}

/// The exact disarmed shell command (`block::format_disarmed_command`).
const DISARMED_PREFIX: &str = "printf '%s\\n' '[Tool call BLOCKED by ModelWarden] ";
const DISARMED_SUFFIX: &str = "' >&2; exit 1";

/// True only for the exact anchored disarmed form: the fixed prefix, a
/// non-empty literal of the builder's allow-list characters (or the `?`
/// replacement), and the fixed suffix. Anything appended is a different
/// command.
pub(crate) fn is_disarmed_command(command: &str) -> bool {
    let Some(rest) = command.strip_prefix(DISARMED_PREFIX) else {
        return false;
    };
    let Some(literal) = rest.strip_suffix(DISARMED_SUFFIX) else {
        return false;
    };
    !literal.is_empty()
        && literal.chars().all(|ch| {
            ch.is_ascii_alphanumeric()
                || ch == ' '
                || ch == '?'
                || crate::block::DISARM_LITERAL_PUNCTUATION.contains(ch)
        })
}

impl EvaluatedCalls {
    fn pop_oldest(&mut self) {
        if let Some((key, _noted, seq)) = self.order.pop_front()
            && self.seen.get(&key).map(|noted| noted.seq) == Some(seq)
        {
            self.seen.remove(&key);
        }
    }

    fn purge(&mut self, now: Instant) {
        while let Some((_, noted, _)) = self.order.front() {
            if now.saturating_duration_since(*noted) <= EVALUATED_TTL {
                break;
            }
            self.pop_oldest();
        }
    }

    #[cfg(test)]
    pub(crate) fn note(
        &mut self,
        session_id: &str,
        call_id: &str,
        tool_name: &str,
        digest: CallDigest,
        now: Instant,
    ) {
        self.note_scoped(
            "",
            0,
            session_id,
            call_id,
            tool_name,
            digest,
            NotedVerdict::Allow,
            now,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn note_scoped(
        &mut self,
        principal: &str,
        policy_gen: u64,
        session_id: &str,
        call_id: &str,
        tool_name: &str,
        digest: CallDigest,
        verdict: NotedVerdict,
        now: Instant,
    ) {
        self.purge(now);
        let key: DedupeKey = (
            principal.to_string(),
            session_id.to_string(),
            call_id.to_string(),
            policy_gen,
        );
        while !self.seen.contains_key(&key)
            && self.seen.len() >= MAX_EVALUATED
            && !self.order.is_empty()
        {
            self.pop_oldest();
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.seen.insert(
            key.clone(),
            Noted {
                seq,
                digest,
                tool_name: tool_name.to_string(),
                verdict,
            },
        );
        self.order.push_back((key, now, seq));
        // Re-noted keys leave stale queue entries behind: bound the queue as well.
        while self.order.len() > MAX_EVALUATED * 2 {
            self.pop_oldest();
        }
    }

    /// The pair's note, without consuming it (tests only).
    #[cfg(test)]
    pub(crate) fn contains(&mut self, session_id: &str, call_id: &str, now: Instant) -> bool {
        self.purge(now);
        self.seen
            .keys()
            .any(|(_, s, c, _)| s == session_id && c == call_id)
    }

    /// Consume the key's note only when its digest matches (R3-H12).
    /// A mismatched digest NEVER deletes the stored note.
    #[cfg(test)]
    pub(crate) fn take_same(
        &mut self,
        session_id: &str,
        call_id: &str,
        digest: CallDigest,
        now: Instant,
    ) -> bool {
        matches!(
            self.take_same_scoped("", 0, session_id, call_id, digest, now),
            DedupeLookup::SkipAllow
        )
    }

    /// Consume the `(principal, session_id, call_id, policy_gen)` note only
    /// when the digest matches (R3-H12). Returns the stored verdict action
    /// (R3-H1): only `Allow` skips, `Deny` replays fail-closed, `Pending`/`Ask`
    /// force full evaluation.
    pub(crate) fn take_same_scoped(
        &mut self,
        principal: &str,
        policy_gen: u64,
        session_id: &str,
        call_id: &str,
        digest: CallDigest,
        now: Instant,
    ) -> DedupeLookup {
        self.purge(now);
        let key: DedupeKey = (
            principal.to_string(),
            session_id.to_string(),
            call_id.to_string(),
            policy_gen,
        );
        // R3-H12: compare digest BEFORE removing the note.
        let matches_digest = self
            .seen
            .get(&key)
            .is_some_and(|noted| noted.digest == digest);
        if !matches_digest {
            return DedupeLookup::Miss;
        }
        let Some(noted) = self.seen.remove(&key) else {
            return DedupeLookup::Miss;
        };
        match noted.verdict {
            NotedVerdict::Allow => DedupeLookup::SkipAllow,
            NotedVerdict::Deny(reason) => DedupeLookup::ReplayDeny(reason),
            NotedVerdict::Pending | NotedVerdict::Ask => DedupeLookup::Miss,
        }
    }

    /// Consume the note for a delivered disarmed call: true only when it was
    /// noted, unexpired, and the noted tool name equals `tool_name`.
    /// R3-H12: compare tool name BEFORE removing the note.
    #[cfg(test)]
    pub(crate) fn take_disarmed(
        &mut self,
        session_id: &str,
        call_id: &str,
        tool_name: &str,
        now: Instant,
    ) -> bool {
        self.take_disarmed_scoped("", 0, session_id, call_id, tool_name, now)
    }

    pub(crate) fn take_disarmed_scoped(
        &mut self,
        principal: &str,
        policy_gen: u64,
        session_id: &str,
        call_id: &str,
        tool_name: &str,
        now: Instant,
    ) -> bool {
        self.purge(now);
        let key: DedupeKey = (
            principal.to_string(),
            session_id.to_string(),
            call_id.to_string(),
            policy_gen,
        );
        let matches_tool = self
            .seen
            .get(&key)
            .is_some_and(|noted| noted.tool_name == tool_name);
        if !matches_tool {
            return false;
        }
        self.seen.remove(&key).is_some()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.seen.len()
    }
}

static EVALUATED: OnceLock<Mutex<EvaluatedCalls>> = OnceLock::new();
/// Hook calls answered `none` because the proxy path had evaluated them. They
/// leave no audit row, so this list is how a test tells a skip from a check.
#[cfg(test)]
static SKIPPED: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());

fn evaluated() -> std::sync::MutexGuard<'static, EvaluatedCalls> {
    EVALUATED
        .get_or_init(|| Mutex::new(EvaluatedCalls::default()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The digest of a call as evaluated: SHA-256 over its tool name and its
/// arguments with every object's keys sorted, so key order never matters.
pub(crate) fn call_digest(tool_name: &str, arguments: &Value) -> CallDigest {
    let canonical = Value::Array(vec![
        Value::String(tool_name.to_string()),
        mw_core::approvals::canonical_args(arguments),
    ]);
    Sha256::digest(canonical.to_string().as_bytes()).into()
}

/// Deterministically normalize a `call_id` to satisfy `hook_gateway::is_label`
/// (`[A-Za-z0-9._-]`, 1..=256 bytes), matching the plugin contract so provider
/// call IDs containing characters outside `is_label` (e.g. `:` or `/`) still
/// match between routed proxy evaluation and hook dedupe.
pub(crate) fn normalize_call_id(call_id: &str) -> String {
    if super::is_label(call_id, super::MAX_TOOL_USE_ID_BYTES) {
        call_id.to_string()
    } else {
        format!("mw_{:x}", Sha256::digest(call_id.as_bytes()))
    }
}

/// Canonicalize proxy built-in views before hashing for dedupe so
/// `local_shell_call` (`exec_command` + `_builtin_item`/`env`/`timeout_ms`/`user`)
/// matches `map_codex_tool`'s `{cmd, workdir?}` shape (`env` is already encoded
/// into `cmd` by `local_shell_views`).
fn canonical_dedupe_arguments<'a>(
    tool_name: &str,
    arguments: &'a Value,
) -> std::borrow::Cow<'a, Value> {
    if tool_name == "exec_command"
        && arguments.get("_builtin_item").and_then(Value::as_str) == Some("local_shell_call")
        && let Some(obj) = arguments.as_object()
        && let Some(cmd) = obj.get("cmd").and_then(Value::as_str)
    {
        let mut mapped = serde_json::Map::new();
        mapped.insert("cmd".to_string(), Value::String(cmd.to_string()));
        if let Some(workdir) = obj.get("workdir").and_then(Value::as_str) {
            mapped.insert("workdir".to_string(), Value::String(workdir.to_string()));
        }
        return std::borrow::Cow::Owned(Value::Object(mapped));
    }
    std::borrow::Cow::Borrowed(arguments)
}

/// Compute a deterministic policy generation hash for dedupe keying (R3-H2)
/// so a policy/config change invalidates prior dedupe entries immediately.
pub(crate) fn policy_generation(config: &mw_core::config::ModelWardenConfig) -> u64 {
    let mut hasher = Sha256::new();
    hasher.update([u8::from(config.enabled)]);
    hasher.update([u8::from(config.audit_only)]);
    hasher.update([u8::from(config.heuristics_only)]);
    if let Ok(bytes) = serde_json::to_vec(&config.approvals.mode) {
        hasher.update(bytes);
    }
    if let Ok(bytes) = serde_json::to_vec(&config.denylist) {
        hasher.update(bytes);
    }
    if let Ok(bytes) = serde_json::to_vec(&config.allowlist) {
        hasher.update(bytes);
    }
    if let Ok(bytes) = serde_json::to_vec(&config.tool_access) {
        hasher.update(bytes);
    }
    if let Ok(bytes) = serde_json::to_vec(&config.danger_tiers) {
        hasher.update(bytes);
    }
    if let Ok(bytes) = serde_json::to_vec(&config.stage_exclusions) {
        hasher.update(bytes);
    }
    if let Ok(bytes) = serde_json::to_vec(&config.heuristic_patterns) {
        hasher.update(bytes);
    }
    let digest = hasher.finalize();
    u64::from_le_bytes(digest[..8].try_into().expect("sha256 >= 8 bytes"))
}

/// Verdict-less compatibility entry point: records [`NotedVerdict::Pending`]
/// (NEVER replays as `Verdict::None`, R3-H1). Production callers must use
/// [`note_proxy_evaluation_with_verdict`] after the terminal verdict is known.
#[allow(dead_code)]
pub(crate) fn note_proxy_evaluation(
    session_id: &str,
    call_id: &str,
    tool_name: &str,
    arguments: &Value,
) {
    note_proxy_evaluation_with_verdict(
        "",
        0,
        session_id,
        call_id,
        tool_name,
        arguments,
        NotedVerdict::Pending,
    );
}

/// Record a proxy evaluation together with its principal, policy generation,
/// and terminal verdict (R3-H1, R3-H2).
pub(crate) fn note_proxy_evaluation_with_verdict(
    principal: &str,
    policy_gen: u64,
    session_id: &str,
    call_id: &str,
    tool_name: &str,
    arguments: &Value,
    verdict: NotedVerdict,
) {
    if session_id.is_empty() || call_id.is_empty() {
        return;
    }
    // Multi-hunk Codex `apply_patch` evaluates the raw `apply_patch` call first
    // (`views.calls[0]`) and then synthetic file sub-views (`write_file`,
    // `edit`) tagged with `_builtin_item: "apply_patch"`. Do not overwrite the
    // canonical `apply_patch` entry with a sub-view, or multi-hunk patches miss
    // dedupe and `take_disarmed`.
    if tool_name != crate::builtin_items::CODEX_PATCH_TOOL
        && arguments.get("_builtin_item").and_then(Value::as_str)
            == Some(crate::builtin_items::CODEX_PATCH_TOOL)
    {
        return;
    }
    let normalized_id = normalize_call_id(call_id);
    let canonical_args = canonical_dedupe_arguments(tool_name, arguments);
    let digest = call_digest(tool_name, canonical_args.as_ref());
    evaluated().note_scoped(
        principal,
        policy_gen,
        session_id,
        &normalized_id,
        tool_name,
        digest,
        verdict,
        Instant::now(),
    );
}

/// True when the proxy path already evaluated this pair, whatever the call.
/// A test probe only: the hook path matches the digest too, with
/// [`proxy_evaluated_same_call_scoped`].
#[cfg(test)]
pub(crate) fn proxy_already_evaluated(session_id: &str, call_id: &str) -> bool {
    let normalized_id = normalize_call_id(call_id);
    evaluated().contains(session_id, &normalized_id, Instant::now())
}

/// Look up the proxy path's verdict for `(principal, policy_gen, session_id, call_id, digest)`.
/// R3-H1: only `Allow` skips; `Deny` replays fail-closed; `Pending`/`Ask` force evaluation.
/// R3-H12: a mismatched digest never deletes the stored note.
pub(crate) fn proxy_evaluated_same_call_scoped(
    principal: &str,
    policy_gen: u64,
    session_id: &str,
    call_id: &str,
    tool_name: &str,
    arguments: &Value,
) -> DedupeLookup {
    let normalized_id = normalize_call_id(call_id);
    let digest = call_digest(tool_name, arguments);
    evaluated().take_same_scoped(
        principal,
        policy_gen,
        session_id,
        &normalized_id,
        digest,
        Instant::now(),
    )
}

/// True when the proxy path evaluated exactly this call with `Allow` under
/// default scope (tests only).
#[cfg(test)]
pub(crate) fn proxy_evaluated_same_call(
    session_id: &str,
    call_id: &str,
    tool_name: &str,
    arguments: &Value,
) -> bool {
    matches!(
        proxy_evaluated_same_call_scoped("", 0, session_id, call_id, tool_name, arguments),
        DedupeLookup::SkipAllow
    )
}

/// True when the proxy path noted exactly this `(principal, policy_gen, session, call id, tool)`
/// and the hook reports the delivered disarmed command under it.
/// R3-H12: tool mismatch never deletes the stored note.
pub(crate) fn take_disarmed_scoped(
    principal: &str,
    policy_gen: u64,
    session_id: &str,
    call_id: &str,
    tool_name: &str,
) -> bool {
    let normalized_id = normalize_call_id(call_id);
    evaluated().take_disarmed_scoped(
        principal,
        policy_gen,
        session_id,
        &normalized_id,
        tool_name,
        Instant::now(),
    )
}

#[cfg(test)]
pub(crate) fn take_disarmed(session_id: &str, call_id: &str, tool_name: &str) -> bool {
    take_disarmed_scoped("", 0, session_id, call_id, tool_name)
}

/// Log one skipped hook call (tests also see it in [`skipped_calls`]).
pub(crate) fn record_skip(client: &str, session_id: &str, call_id: &str) {
    #[cfg(test)]
    SKIPPED
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push((session_id.to_string(), call_id.to_string()));
    tracing::debug!(
        client,
        session_id,
        call_id,
        "hook call already evaluated on the proxy path; answered none without a second evaluation"
    );
}

/// The call ids skipped so far in one session.
#[cfg(test)]
pub(crate) fn skipped_calls(session_id: &str) -> Vec<String> {
    SKIPPED
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .iter()
        .filter(|(session, _)| session == session_id)
        .map(|(_, call)| call.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    const FORBIDDEN: [char; 10] = ['\'', '"', '\\', '&', '|', '<', '>', '^', '%', '!'];

    fn literal_of(command: &str) -> &str {
        command
            .strip_prefix(DISARMED_PREFIX)
            .and_then(|rest| rest.strip_suffix(DISARMED_SUFFIX))
            .expect("the disarmed shape")
    }

    #[test]
    fn every_reason_round_trips_through_the_inert_builder() {
        let reasons = [
            "plain reason",
            "it's a 'quoted' reason",
            "back\\slash",
            "smart ’quotes’ and ‘ones’",
            "pipe & background | calc",
            "line\nbreak\tand control \u{7}",
            "unicode ü 空",
            "",
        ];
        for reason in reasons {
            let command = crate::block::format_disarmed_command(reason);
            assert!(
                is_disarmed_command(&command),
                "{reason:?} did not round-trip: {command:?}"
            );
            let literal = literal_of(&command);
            assert!(!literal.is_empty(), "{reason:?}");
            for forbidden in FORBIDDEN {
                assert!(
                    !literal.contains(forbidden),
                    "{reason:?} left {forbidden:?} in {literal:?}"
                );
            }
            assert!(
                literal.is_ascii(),
                "{reason:?} left non-ASCII in {literal:?}"
            );
        }
        let command = crate::block::format_disarmed_command("");
        assert!(literal_of(&command).contains("Blocked by ModelWarden safety policy."));
    }

    #[test]
    fn common_punctuation_maps_to_readable_inert_equivalents() {
        let cases = [
            (
                "Blocked by hard policy; never queued for approval",
                "Blocked by hard policy, never queued for approval",
            ),
            ("don't", "dont"),
            ("it’s", "its"),
            ("a — b", "a - b"),
            ("x & y | z", "x + y / z"),
            ("$HOME", "HOME"),
            ("wait…", "wait..."),
        ];
        for (input, expected) in cases {
            let actual = crate::block::sanitize_disarm_reason(input);
            assert_eq!(actual, expected, "{input:?}");
            let command = crate::block::format_disarmed_command(input);
            assert!(is_disarmed_command(&command), "{command:?}");
            let literal = literal_of(&command);
            for forbidden in [
                '\'', '"', '\\', '&', '|', '<', '>', '^', '%', '!', '$', ';', '`',
            ] {
                assert!(
                    !literal.contains(forbidden),
                    "{input:?} left {forbidden:?} in {literal:?}"
                );
            }
        }

        let command = crate::block::format_disarmed_command(&"…".repeat(600));
        assert!(
            literal_of(&command).chars().count() <= 512,
            "the final literal stays bounded: {}",
            literal_of(&command).chars().count()
        );
    }

    fn sanitize(reason: &str) -> String {
        crate::block::sanitize_disarm_reason(reason)
    }

    fn readable_probe_cases() -> [&'static str; 7] {
        [
            "Blocked by hard policy; never queued for approval",
            "don't",
            "it’s",
            "a — b",
            "x & y | z",
            "$HOME",
            "wait…",
        ]
    }

    fn hostile_probe_reasons() -> [&'static str; 8] {
        [
            "plain reason",
            "it's a 'quoted' reason",
            "back\\slash",
            "smart ’quotes’ and ‘ones’",
            "pipe & background | calc",
            "line\nbreak\tand control \u{7}",
            "unicode ü 空",
            "",
        ]
    }

    /// One reason holding every mapped character once, with a letter between.
    fn every_mapped_character_reason() -> String {
        const MAPPED: [char; 21] = [
            ';', '\'', '"', '`', '\\', '\u{2014}', '\u{2013}', '\u{2212}', '\u{2026}', '&', '|',
            '<', '>', '!', '$', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}', '\u{2032}',
            '\u{2033}',
        ];
        let mut reason = String::from("a");
        for ch in MAPPED {
            reason.push(ch);
            reason.push('b');
        }
        reason
    }

    fn probe_reasons() -> Vec<String> {
        readable_probe_cases()
            .into_iter()
            .chain(hostile_probe_reasons())
            .map(str::to_string)
            .chain(std::iter::once(every_mapped_character_reason()))
            .collect()
    }

    #[test]
    fn the_sanitizer_is_idempotent() {
        for reason in probe_reasons() {
            let once = sanitize(&reason);
            assert_eq!(sanitize(&once), once, "sanitizing twice changed {reason:?}");
        }
    }

    #[test]
    fn no_marker_can_be_forged_into_the_notice() {
        let forged = sanitize("<redacted> C:\\Users\\x\\.env $HOME `id`");
        assert_eq!(forged, "(redacted) C:/Users/x/.env HOME id");

        for reason in probe_reasons() {
            let output = sanitize(&reason);
            for forbidden in ['<', '>', '$', '`', '\\'] {
                assert!(
                    !output.contains(forbidden),
                    "{reason:?} left {forbidden:?} in {output:?}"
                );
            }
        }
    }

    #[test]
    fn every_mapped_character_maps_without_a_question_mark() {
        let base = every_mapped_character_reason();
        let output = sanitize(&base);
        assert!(!output.contains('?'), "{output:?}");
        assert!(output.chars().count() <= 512, "{}", output.chars().count());

        let mut long = base.clone();
        while long.chars().count() <= 600 {
            long.push_str(&base);
        }
        let output = sanitize(&long);
        assert!(
            !output.contains('?'),
            "a repeated reason never falls back to ?: {output:?}"
        );
        assert!(output.chars().count() <= 512, "{}", output.chars().count());
    }

    #[test]
    fn only_the_exact_anchored_shape_is_a_delivered_disarm() {
        let good = crate::block::format_disarmed_command("reason");
        assert!(is_disarmed_command(&good));
        // U9: an expired stub with its audit link (`?`, `=`, `:` and `/`)
        // beside a full-length call id is still a delivered disarm.
        let event = "0f6c8a3e-5b1d-4c2e-9a7f-3d2e1b0c9a8f";
        let expired = crate::block::format_disarmed_command_for(
            Some(&"c".repeat(128)),
            &format!(
                "approval expired (audit event {event}: http://127.0.0.1:65535/admin/audit?event_id={event})"
            ),
        );
        assert!(is_disarmed_command(&expired), "{expired}");

        for bad in [
            // the old POSIX-escaped form
            "printf '%s\\n' '[Tool call BLOCKED by ModelWarden] it'\\''s fine' >&2; exit 1"
                .to_string(),
            format!("{good}; rm x"),
            good.replace("; exit 1", ""),
            good.replace("[Tool call BLOCKED by ModelWarden]", "[blocked]"),
            format!(" {good}"),
            format!("{good} "),
            "printf '%s\\n' '' >&2; exit 1".to_string(),
        ] {
            assert!(!is_disarmed_command(&bad), "{bad:?}");
        }
    }

    #[test]
    fn take_disarmed_requires_the_noted_tool_and_preserves_on_mismatch() {
        let now = Instant::now();
        let mut ledger = EvaluatedCalls::default();
        ledger.note("s", "c", "bash", [1; 32], now);
        assert!(
            !ledger.take_disarmed("s", "c", "shell", now),
            "a different shell tool is not the noted call"
        );
        assert!(
            ledger.take_disarmed("s", "c", "bash", now),
            "R3-H12: a mismatch must NOT delete the stored note"
        );
        assert!(
            !ledger.take_disarmed("s", "c", "bash", now),
            "one matching note answers one hook"
        );
    }

    #[test]
    fn r3_h1_h2_h12_dedupe_verdict_scope_and_compare_before_delete() {
        let now = Instant::now();
        let mut ledger = EvaluatedCalls::default();
        // R3-H1: Pending and Ask never replay as SkipAllow; Deny replays fail-closed.
        ledger.note_scoped(
            "codex",
            1,
            "s",
            "p1",
            "bash",
            [1; 32],
            NotedVerdict::Pending,
            now,
        );
        assert_eq!(
            ledger.take_same_scoped("codex", 1, "s", "p1", [1; 32], now),
            DedupeLookup::Miss
        );
        ledger.note_scoped(
            "codex",
            1,
            "s",
            "a1",
            "bash",
            [2; 32],
            NotedVerdict::Ask,
            now,
        );
        assert_eq!(
            ledger.take_same_scoped("codex", 1, "s", "a1", [2; 32], now),
            DedupeLookup::Miss
        );
        ledger.note_scoped(
            "codex",
            1,
            "s",
            "d1",
            "bash",
            [3; 32],
            NotedVerdict::Deny("blocked".into()),
            now,
        );
        // R3-H12: wrong digest must NOT delete the Deny note.
        assert_eq!(
            ledger.take_same_scoped("codex", 1, "s", "d1", [9; 32], now),
            DedupeLookup::Miss
        );
        assert_eq!(
            ledger.take_same_scoped("codex", 1, "s", "d1", [3; 32], now),
            DedupeLookup::ReplayDeny("blocked".into())
        );
        // R3-H2: principal and policy generation isolate entries.
        ledger.note_scoped(
            "codex",
            10,
            "s",
            "ok1",
            "bash",
            [4; 32],
            NotedVerdict::Allow,
            now,
        );
        assert_eq!(
            ledger.take_same_scoped("opencode", 10, "s", "ok1", [4; 32], now),
            DedupeLookup::Miss
        );
        assert_eq!(
            ledger.take_same_scoped("codex", 11, "s", "ok1", [4; 32], now),
            DedupeLookup::Miss
        );
        assert_eq!(
            ledger.take_same_scoped("codex", 10, "s", "ok1", [4; 32], now),
            DedupeLookup::SkipAllow
        );
    }

    #[test]
    fn multi_hunk_apply_patch_views_preserve_canonical_apply_patch_dedupe() {
        let session = format!("dedupe-patch-{}", uuid::Uuid::new_v4());
        let call_id = "call_multi_hunk_1";
        let patch = "*** Begin Patch\n*** Add File: a.txt\n+one\n*** Update File: b.txt\n@@\n-old\n+new\n*** Delete File: c.txt\n*** End Patch\n";
        let views = crate::builtin_items::codex_patch_views(0, call_id, patch);
        assert!(
            views.calls.len() >= 4,
            "multi-hunk patch expands to sub-views"
        );
        for call in &views.calls {
            note_proxy_evaluation_with_verdict(
                "",
                0,
                &session,
                &call.call_id,
                &call.name,
                &call.arguments,
                NotedVerdict::Allow,
            );
        }
        assert!(
            proxy_evaluated_same_call(
                &session,
                call_id,
                "apply_patch",
                &Value::String(patch.to_string()),
            ),
            "sub-views must not overwrite the canonical apply_patch digest"
        );
        // Also preserves `take_disarmed` tool_name == "apply_patch".
        for call in &views.calls {
            note_proxy_evaluation_with_verdict(
                "",
                0,
                &session,
                &call.call_id,
                &call.name,
                &call.arguments,
                NotedVerdict::Deny("blocked".into()),
            );
        }
        assert!(
            take_disarmed(&session, call_id, "apply_patch"),
            "disarmed multi-hunk patch must still match apply_patch"
        );
    }

    #[test]
    fn local_shell_call_dedupe_aligns_with_map_codex_tool() {
        let session = format!("dedupe-lsh-{}", uuid::Uuid::new_v4());
        let call_id = "call_lsh_1";
        let item = serde_json::json!({
            "type": "local_shell_call",
            "id": "lsh_1",
            "call_id": call_id,
            "action": {
                "type": "exec",
                "command": ["ls", "-la"],
                "working_directory": "/work/proj",
                "timeout_ms": 5000,
                "user": "alice"
            }
        });
        let views = crate::builtin_items::item_views(
            crate::builtin_items::ItemKind::LocalShell,
            0,
            call_id,
            &item,
        );
        assert_eq!(views.calls.len(), 1);
        let call = &views.calls[0];
        note_proxy_evaluation_with_verdict(
            "",
            0,
            &session,
            &call.call_id,
            &call.name,
            &call.arguments,
            NotedVerdict::Allow,
        );
        assert!(
            proxy_evaluated_same_call(
                &session,
                call_id,
                "exec_command",
                &serde_json::json!({"cmd": "ls -la", "workdir": "/work/proj"}),
            ),
            "local_shell_call dedupe digest must align with map_codex_tool"
        );
    }

    #[test]
    fn normalize_call_id_seeded_property_always_satisfies_is_label() {
        // Deterministic xorshift64 seeded sweep: prints failing seed + counterexample.
        let seed: u64 = 0xA004_CA11_1D5E_ED01;
        let mut state = seed;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let alphabet: &[char] = &[
            'a', 'Z', '0', '_', '-', '.', ':', '/', '+', ' ', '@', '!', '\n', '\t', 'ü', '空',
        ];
        for case in 0..512 {
            let len = (next() as usize % 300) + 1;
            let raw: String = (0..len)
                .map(|_| alphabet[next() as usize % alphabet.len()])
                .collect();
            let norm = normalize_call_id(&raw);
            assert!(
                super::super::is_label(&norm, super::super::MAX_TOOL_USE_ID_BYTES),
                "seed={seed:#x} case={case} raw={raw:?} produced non-label {norm:?}"
            );
            assert_eq!(
                normalize_call_id(&norm),
                norm,
                "seed={seed:#x} case={case} normalize_call_id must be idempotent for {raw:?}"
            );
            if super::super::is_label(&raw, super::super::MAX_TOOL_USE_ID_BYTES) {
                assert_eq!(norm, raw, "seed={seed:#x} valid label changed: {raw:?}");
            } else {
                assert!(
                    norm.starts_with("mw_") && norm.len() == 67,
                    "seed={seed:#x} non-label hashed unexpectedly: {raw:?} -> {norm:?}"
                );
            }
        }
    }
}
