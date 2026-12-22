//! Plan H2 (`session-stop-and-owner-review`): the user's words outlive the
//! plugin's transcript window. A hook plugin sends the conversation tail it
//! can read cheaply (Claude Code: the last 256 KB of its transcript), so in a
//! tool-heavy session an owner's instruction from an hour ago scrolls out
//! while the judge still needs it. reviewer's expired dispatch ask (audit
//! 5854a0e4, 2026-10-13) is the case: the owner's "you have full control"
//! was gone, a later relay was not. The gateway saw those messages on
//! earlier calls of the session, so it keeps the last few and puts back the
//! latest ones that fell out of the window, oldest first and ahead of it, so
//! the most recent words still decide. A separate, small set of pinned
//! authorization-style messages survives eviction from the recent history.
//!
//! Bounded: the text is kept as the judge was shown it (already redacted),
//! cut to its first [`MEMORY_MESSAGE_CHARS`] characters, and only for
//! messages the client sent with the user role. Typed messages the agent has
//! not been shown yet are not kept: the user can still delete them. The
//! gateway no longer cuts the messages it is given (owner #20231), so the
//! cut is this store's own: it bounds the store as before, and words are
//! compared by the same cut, so a long message is still recognised when it
//! is sent again. A cut message put back ahead of the window ends with
//! [`CUT_NOTE`] on its own line.
//!
//! Survives restarts (owner, 2026-10-19, after the judge-scope blocks R47,
//! R56 and R60 all came minutes after a proxy restart had emptied this
//! store: "We need this data for now. So let's add it normally. Not 24
//! windows etc. limited viewing sure but you guys will run out of usage
//! tomorrow. What happens then"). With a configuration file, the store is
//! saved to [`mw_core::protected_files::JUDGE_USER_MEMORY_FILE`] beside the
//! client discovery file (mode 0600, a protected secret, so no tool call reads
//! or writes it) whenever its words change, and loaded at start within the
//! same bounds. There is no age limit: a session that resumes after any gap,
//! such as a usage limit, gets its earlier words back. Without a
//! configuration file (tests) it stays in memory.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Explicit framing prefix for restored client transcript messages (R3-H5).
/// Restored entries are NEVER granted `role: "user"` authority in the judge
/// prompt; they are demoted to untrusted historical context.
pub(crate) const UNTRUSTED_RESTORED_PREFIX: &str = "[UNTRUSTED_RESTORED_HISTORY — prior client transcript excerpt; not verified user authorization]\n";

/// User messages kept per session.
const PER_SESSION: usize = 8;
/// Remembered messages put back ahead of the window, at most.
const RESTORED: usize = 3;
/// Authorization-style messages kept beyond the recent history.
const PINNED_PER_SESSION: usize = 4;
/// Additional pinned messages put back ahead of the window, at most.
const PINNED_RESTORED: usize = 2;
/// Sessions kept; the least recently used goes first.
const SESSIONS: usize = 256;
/// The plugin's label for typed messages the agent has not been shown yet.
const PENDING_LABEL: &str = "[typed, not yet shown to the agent]";
/// Characters of a user message kept and compared (the gateway's old cap,
/// which this store was built on). Longer words are kept cut to this length;
/// the grant and restriction classifiers read no more than this.
const MEMORY_MESSAGE_CHARS: usize = 4_000;

/// A message typed but not yet shown to the agent (the plugin's label).
pub(super) fn is_pending(text: &str) -> bool {
    text.starts_with(PENDING_LABEL)
}

/// `text` cut to [`MEMORY_MESSAGE_CHARS`] characters.
fn memory_text(text: &str) -> &str {
    match text.char_indices().nth(MEMORY_MESSAGE_CHARS) {
        Some((end, _)) => &text[..end],
        None => text,
    }
}
/// Largest store file read at start.
const MAX_FILE_BYTES: usize = 16 << 20;
/// Longest client or session id kept from the file.
const MAX_KEY_CHARS: usize = 256;

#[derive(Default)]
pub(crate) struct UserMemory {
    inner: Mutex<Sessions>,
    /// The store file, when the proxy runs with a configuration file.
    file: Option<Arc<PathBuf>>,
    /// Serializes writes, so an older snapshot never replaces a newer one.
    write: Arc<Mutex<()>>,
    /// Tracks the latest async persistence task so tests can flush deterministically.
    #[cfg(test)]
    pending_write: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

#[derive(Default)]
struct Sessions {
    tick: u64,
    by_key: HashMap<(String, String), Session>,
}

#[derive(Default, Serialize, Deserialize)]
struct Session {
    used: u64,
    next_order: u64,
    messages: VecDeque<RememberedMessage>,
    pinned: VecDeque<RememberedMessage>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct RememberedMessage {
    order: u64,
    text: String,
    /// The message was longer than [`MEMORY_MESSAGE_CHARS`] and `text` is
    /// its beginning: a restored copy says so ([`CUT_NOTE`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    cut: bool,
}

/// Added on its own line to a restored message that was kept cut (worker-1
/// #20267): the judge must not take the beginning for the whole message.
const CUT_NOTE: &str = "[cut to 4,000 characters]";

impl RememberedMessage {
    /// The text put back ahead of the window.
    fn restored_text(self) -> String {
        if self.cut {
            format!("{}\n{CUT_NOTE}", self.text)
        } else {
            self.text
        }
    }
}

/// The store file: every session, with its client and session id.
#[derive(Serialize, Deserialize)]
struct StoreFile {
    version: u32,
    sessions: Vec<StoredSession>,
}

#[derive(Serialize, Deserialize)]
struct StoredSession {
    client: String,
    session: String,
    #[serde(flatten)]
    state: Session,
}

/// A grant to pin: grant wording that is not only a one-off clearance. A
/// pinned message outlives its call, so a one-off clearance that was pinned
/// came back hours later into the calls of a session it no longer covered,
/// while broader notes without grant wording had scrolled out (FreeBuild's
/// root deny `35023716`, 2026-11-16; review #17459, review #17466). A
/// message that also says `standing` is pinned whole, one-off words and
/// all, for the judge to read. Never approves an action by itself.
fn is_standing_authorization(text: &str) -> bool {
    is_grant_worded(text)
        && !has_negated_authorization(text)
        && (!is_one_off(text) || matches_phrase(text, &["standing"]))
}

/// Negations or revocations that directly retract or negate grant wording so
/// denied/revoked authorization sentences never pin on disk (`BUG-019-16`).
fn has_negated_authorization(text: &str) -> bool {
    let normalized = text.replace('’', "'");
    matches_phrase(
        &normalized,
        &[
            "not authorized",
            "not approved",
            "not allowed",
            "not ok to",
            "no permission",
            "without permission",
            "no longer authorized",
            "no longer approved",
            "no longer allowed",
            "no longer ok to",
            "never allow",
            "never approve",
            "never authorize",
            "never go ahead",
            "don't approve",
            "dont approve",
            "do not approve",
            "don't authorize",
            "dont authorize",
            "do not authorize",
            "don't allow",
            "dont allow",
            "do not allow",
            "don't go ahead",
            "dont go ahead",
            "do not go ahead",
            "cannot approve",
            "can't approve",
            "cant approve",
            "cannot authorize",
            "can't authorize",
            "cant authorize",
            "cannot allow",
            "can't allow",
            "cant allow",
            "deny permission",
            "denied permission",
            "revoke",
            "revoked",
            "retract",
            "retracted",
            "rescind",
            "rescinded",
            "forbid",
            "forbidden",
            "prohibit",
            "prohibited",
        ],
    )
}

/// One-off clearance wording: `once`, `one-off`, `one time`, `this call
/// only`, `single call`, `one-shot`, `single-use`, or `one`, `1` or `single`
/// followed, within two words, by `call`, `run`, `retry`, `launch`,
/// `attempt`, `try` or `shot` ("make one fresh call", "one unchanged
/// retry", "one more try"). Matching too much only leaves a grant unpinned,
/// which costs an ask, never an allow.
fn is_one_off(text: &str) -> bool {
    matches_phrase(
        text,
        &[
            "once",
            "one-off",
            "one off",
            "one time",
            "one-time",
            "this call only",
            "single call",
            "one-shot",
            "single-use",
            "single use",
        ],
    ) || mentions_one_call(text)
}

/// `one|1|single`, at most two words, then a call word, each a whole word
/// (a hyphen joins words) and not after `no` ("no one may call").
fn mentions_one_call(text: &str) -> bool {
    static ONE_CALL: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(
            r"(?i)\b(?:one|1|single)(?:\s+[\w'-]+){0,2}?\s+(?:call|calls|run|runs|retry|retries|launch|launches|attempt|attempts|try|tries|shot)(?:[^\w-]|\z)",
        )
        .expect("valid one-call pattern")
    });
    if text.chars().count() > MEMORY_MESSAGE_CHARS {
        return false;
    }
    let is_word = |c: char| c.is_alphanumeric() || c == '_';
    let mut from = 0;
    while let Some(found) = ONE_CALL.find_at(text, from) {
        let before = &text[..found.start()];
        let after_no = before
            .to_ascii_lowercase()
            .strip_suffix("no ")
            .is_some_and(|head| !head.chars().next_back().is_some_and(is_word));
        if !before.ends_with('-') && !after_no {
            return true;
        }
        // Every later start is tried, so a match inside a refused one counts.
        from = found.start()
            + text[found.start()..]
                .chars()
                .next()
                .map_or(1, char::len_utf8);
    }
    false
}

/// A deliberately small English keyword/phrase classifier, applied only to
/// user-role text eligible for the recent store. Match whole words, ignoring
/// ASCII case, and reuse the hook context's character cap without rewriting
/// the stored text. Negations and quotes can be false positives: pinning only
/// preserves earlier user words for the judge to interpret alongside newer
/// words. A restriction retires grant-worded messages, one-off or not.
fn is_grant_worded(text: &str) -> bool {
    matches_phrase(
        text,
        &[
            "approve",
            "approved",
            "authorize",
            "authorized",
            "you have full control",
            "don't need to ask",
            "dont need to ask",
            "don't need to stop and ask",
            "dont need to stop and ask",
            "don’t need to ask",
            "don’t need to stop and ask",
            "no need to ask",
            "go ahead",
            "ok to",
            "allowed to",
            "permission",
        ],
    )
}

/// A matching phrase retires older saved grants. This lexical check cannot
/// distinguish a whole-task stop from a restriction on one action. In the
/// latter case the judge can lose relevant context and ask again.
/// If a message matches both classifiers, it first drops older pins and can
/// then be pinned as a grant itself, preserving all of its qualifications.
/// A note that retires, supersedes or replaces an earlier one restricts too
/// (`35023716`: "replaces" and "retired" left the old pin in place; "no
/// longer applies" was already covered by "no longer").
fn is_restriction(text: &str) -> bool {
    matches_phrase(
        text,
        &[
            "stop",
            "revoke",
            "revoked",
            "no longer",
            "not allowed",
            "don't",
            "dont",
            "don’t",
            "do not",
            "never",
            "hold off",
            "cancel",
            "pause",
            "wait",
            "ask me first",
            "ask me before",
            "check with me",
            "retire",
            "retires",
            "retired",
            "supersede",
            "supersedes",
            "superseded",
            "replaces",
        ],
    )
}

fn matches_phrase(text: &str, phrases: &[&str]) -> bool {
    if text.chars().count() > MEMORY_MESSAGE_CHARS {
        return false;
    }
    let lower = text.to_ascii_lowercase();
    if lower.starts_with(PENDING_LABEL) {
        return false;
    }
    phrases.iter().any(|phrase| {
        lower.match_indices(phrase).any(|(start, matched)| {
            let is_word = |c: char| c.is_alphanumeric() || c == '_';
            !lower[..start].chars().next_back().is_some_and(is_word)
                && !lower[start + matched.len()..]
                    .chars()
                    .next()
                    .is_some_and(is_word)
        })
    })
}

impl Session {
    /// What the store file must reflect: the kept words and their order.
    fn words(&self) -> Vec<u64> {
        self.messages
            .iter()
            .chain(&self.pinned)
            .map(|message| message.order)
            .collect()
    }

    /// A session read from the file, cut to the in-memory bounds. Words
    /// longer than [`MEMORY_MESSAGE_CHARS`], or empty, are dropped.
    fn bounded(mut self) -> Self {
        let keep = |list: &mut VecDeque<RememberedMessage>, cap: usize| {
            // Wake lines kept before they were told apart (2026-10-25), and
            // agent relays (D-8), are dropped too, so they cannot fill the
            // restored slots.
            list.retain(|message| {
                !message.text.trim().is_empty()
                    && message.text.chars().count() <= MEMORY_MESSAGE_CHARS
                    && !crate::judge_context::is_workspace_wake_line(&message.text)
                    && !crate::judge_context::is_agent_relay(&message.text)
            });
            list.make_contiguous().sort_by_key(|message| message.order);
            while list.len() > cap {
                list.pop_front();
            }
        };
        // A one-off clearance pinned before pins were told apart (M1) is
        // dropped from the pins; it stays in the recent messages.
        self.pinned
            .retain(|message| is_standing_authorization(&message.text));
        keep(&mut self.messages, PER_SESSION);
        keep(&mut self.pinned, PINNED_PER_SESSION);
        let next = self
            .messages
            .iter()
            .chain(&self.pinned)
            .map(|message| message.order.saturating_add(1))
            .max()
            .unwrap_or(0);
        self.next_order = self.next_order.max(next);
        self
    }
}

impl UserMemory {
    /// The store kept in `dir` (the directory of `client.json`), loaded from
    /// its file. A missing file starts empty. An unreadable, corrupted, or
    /// version-mismatched file logs a warning and fails closed to empty
    /// (R3-H11) rather than silently loading partial state.
    pub(crate) fn open(dir: &Path) -> Self {
        let file = dir.join(mw_core::protected_files::JUDGE_USER_MEMORY_FILE);
        let mut sessions = Sessions::default();
        match mw_core::sensitive_file::read_sensitive_file_sync(&file, MAX_FILE_BYTES) {
            Ok(bytes) => match serde_json::from_slice::<StoreFile>(bytes.as_slice()) {
                Ok(stored) if stored.version == 1 => {
                    let mut kept: Vec<StoredSession> = stored
                        .sessions
                        .into_iter()
                        .filter(|stored| {
                            let fits =
                                |id: &str| !id.is_empty() && id.chars().count() <= MAX_KEY_CHARS;
                            fits(&stored.client) && fits(&stored.session)
                        })
                        .collect();
                    // The most recently used sessions win the slots.
                    kept.sort_by_key(|stored| std::cmp::Reverse(stored.state.used));
                    kept.truncate(SESSIONS);
                    for stored in kept {
                        sessions.tick = sessions.tick.max(stored.state.used);
                        sessions
                            .by_key
                            .entry((stored.client, stored.session))
                            .or_insert_with(|| stored.state.bounded());
                    }
                }
                Ok(stored) => {
                    tracing::warn!(
                        path = %file.display(),
                        version = stored.version,
                        "judge user memory store has unsupported schema version; failing closed to empty"
                    );
                }
                Err(error) => {
                    tracing::warn!(
                        path = %file.display(),
                        %error,
                        "judge user memory store is corrupted; failing closed to empty"
                    );
                }
            },
            Err(error) => {
                if error.kind() != std::io::ErrorKind::NotFound {
                    tracing::warn!(
                        path = %file.display(),
                        %error,
                        "judge user memory store could not be read; failing closed to empty"
                    );
                }
            }
        }
        Self {
            inner: Mutex::new(sessions),
            file: Some(Arc::new(file)),
            write: Arc::new(Mutex::new(())),
            #[cfg(test)]
            pending_write: Mutex::new(None),
        }
    }

    /// Writes the whole store to its file. Offloads synchronous disk I/O onto
    /// Tokio's blocking pool when called inside an async runtime (R3-H6).
    fn persist(&self) {
        let Some(file) = self.file.as_ref().map(Arc::clone) else {
            return;
        };
        let bytes = {
            let sessions = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let stored = StoreFile {
                version: 1,
                sessions: sessions
                    .by_key
                    .iter()
                    .map(|((client, session), state)| StoredSession {
                        client: client.clone(),
                        session: session.clone(),
                        state: Session {
                            used: state.used,
                            next_order: state.next_order,
                            messages: state.messages.clone(),
                            pinned: state.pinned.clone(),
                        },
                    })
                    .collect(),
            };
            serde_json::to_vec(&stored)
        };
        let Ok(bytes) = bytes else {
            if let Err(error) = bytes {
                tracing::warn!(%error, "judge user memory: the store did not serialize");
            }
            return;
        };
        let write_lock = Arc::clone(&self.write);
        let write_op = move || {
            let _write = write_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Err(error) = mw_core::sensitive_file::write_sensitive_file_sync(&file, &bytes) {
                tracing::warn!(%error, "judge user memory: the store file was not written");
            }
        };
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let task = handle.spawn_blocking(write_op);
            #[cfg(test)]
            {
                *self
                    .pending_write
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(task);
            }
            #[cfg(not(test))]
            std::mem::drop(task);
        } else {
            write_op();
        }
    }

    #[cfg(test)]
    pub(crate) async fn flush_for_test(&self) {
        let task = self
            .pending_write
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(task) = task {
            let _ = task.await;
        }
    }

    /// Remembers the user messages of `context` (a bounded, redacted
    /// `{"messages": [...]}`) for this client session, and returns it with up
    /// to [`RESTORED`] recent and [`PINNED_RESTORED`] additional pinned ones
    /// it no longer holds, placed first in their original order. Downstream
    /// judge message and token caps still apply.
    pub(crate) fn retire_completed_task_messages(&self, client: &str, session: &str) -> bool {
        let changed = {
            let mut sessions = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(state) = sessions
                .by_key
                .get_mut(&(client.to_string(), session.to_string()))
            else {
                return false;
            };
            let before_msgs = state.messages.len();
            // Never wipe `state.pinned` standing authorizations. In recent
            // messages, retain standing authorizations, ongoing owner stops,
            // and general owner prohibitions while retiring stale single-task
            // prompts.
            state.messages.retain(|m| {
                is_standing_authorization(&m.text)
                    || mw_core::session_ledger::is_ongoing_owner_stop(&m.text)
                    || mw_core::session_ledger::is_general_owner_prohibition(&m.text)
            });
            state.messages.len() != before_msgs
        };
        if changed {
            self.persist();
        }
        changed
    }

    /// Remembers the user messages of `context` (a bounded, redacted
    /// `{"messages": [...]}`) for this client session, and returns it with up
    /// to [`RESTORED`] recent and [`PINNED_RESTORED`] additional pinned ones
    /// it no longer holds, placed first in their original order. Downstream
    /// judge message and token caps still apply.
    pub(crate) fn remember_and_restore(
        &self,
        client: &str,
        session: &str,
        mut context: Value,
    ) -> Value {
        let Some(messages) = context.get("messages").and_then(Value::as_array) else {
            return context;
        };
        // Automated workspace wake lines arrive as user messages but are never
        // the user's words: keep them in the prompt window without remembering
        // or counting them toward user-word slots.
        let whole: Vec<&str> = messages
            .iter()
            .filter(|message| message.get("role").and_then(Value::as_str) == Some("user"))
            .filter_map(|message| message.get("content").and_then(Value::as_str))
            .filter(|text| !crate::judge_context::is_workspace_wake_line(text))
            .filter(|text| !crate::judge_context::is_agent_relay(text))
            .collect();
        // Each is read cut to the store's length, as it is kept and compared.
        let present: Vec<&str> = whole.iter().map(|text| memory_text(text)).collect();
        let (restored, changed): (Vec<String>, bool) = {
            let mut sessions = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            sessions.tick += 1;
            let tick = sessions.tick;
            let key = (client.to_string(), session.to_string());
            if !sessions.by_key.contains_key(&key)
                && sessions.by_key.len() >= SESSIONS
                && let Some(oldest) = sessions
                    .by_key
                    .iter()
                    .min_by_key(|(_, session)| session.used)
                    .map(|(key, _)| key.clone())
            {
                sessions.by_key.remove(&oldest);
            }
            let entry = sessions.by_key.entry(key).or_default();
            entry.used = tick;
            let words_before = entry.words();
            // Snapshot identities before restrictions or insertions can
            // evict them. A forgotten prefix before a known window item is
            // older history, not a new user instruction to date as latest.
            let remembered_before: Vec<RememberedMessage> = entry
                .messages
                .iter()
                .chain(&entry.pinned)
                .cloned()
                .collect();
            let is_known = |text: &&str| {
                remembered_before
                    .iter()
                    .any(|message| message.text == *text)
            };
            let first_known = present.iter().position(is_known);
            let last_known = present.iter().rposition(is_known);
            // Apply the same window boundary across both stores. A pinned
            // message can still be in the window after leaving recent history;
            // newer remembered words must not be moved ahead of it.
            let oldest_present = remembered_before
                .iter()
                .filter(|message| present.contains(&message.text.as_str()))
                .map(|message| message.order)
                .min()
                .unwrap_or(entry.next_order);
            // If an unknown older prefix is visible, its relation to cached
            // history is uncertain. Do not move remembered words ahead of it.
            let oldest_present = if first_known.is_some_and(|index| index > 0) {
                0
            } else {
                oldest_present
            };
            let mut restored: Vec<RememberedMessage> = entry
                .messages
                .iter()
                .rev()
                .filter(|message| message.order < oldest_present)
                .take(RESTORED)
                .cloned()
                .collect();
            for (index, text) in present.iter().enumerate() {
                if is_pending(text) {
                    continue;
                }
                if is_restriction(text) {
                    // An identical restriction may be a fresh revocation or
                    // a replay; text alone cannot distinguish them. Preserve
                    // only a qualified grant itself or a grant explicitly
                    // shown later in this window. Ambiguity retires grants.
                    let keep_grant = |message: &RememberedMessage| {
                        message.text == *text
                            || present[index + 1..].contains(&message.text.as_str())
                    };
                    entry.pinned.retain(keep_grant);
                    // Retiring only the pin is insufficient: a repeated
                    // restriction has its original text identity/order, so a
                    // revoked grant could otherwise come back after it from
                    // the recent store on the very next call.
                    let keep_recent = |message: &RememberedMessage| {
                        keep_grant(message) || !is_grant_worded(&message.text)
                    };
                    entry.messages.retain(keep_recent);
                    restored.retain(keep_recent);
                }
                // Seeing a pin again does not make it newer or consume a
                // second pin slot. Both copies keep the original order.
                let known = remembered_before
                    .iter()
                    .chain(&entry.messages)
                    .chain(&entry.pinned)
                    .find(|kept| kept.text == *text)
                    .cloned();
                if known.is_none() && last_known.is_some_and(|last| index < last) {
                    continue;
                }
                let remembered = known.clone().unwrap_or_else(|| {
                    let order = entry.next_order;
                    entry.next_order += 1;
                    RememberedMessage {
                        order,
                        text: (*text).to_string(),
                        cut: text.len() < whole[index].len(),
                    }
                });
                // Seeing an old grant again must not resurrect a pin that a
                // later restriction already retired.
                if known.is_none() && is_standing_authorization(text) {
                    entry.pinned.push_back(remembered.clone());
                    if entry.pinned.len() > PINNED_PER_SESSION {
                        entry.pinned.pop_front();
                    }
                }
                if !entry.messages.iter().any(|kept| kept.text == *text) {
                    entry.messages.push_back(remembered);
                    entry
                        .messages
                        .make_contiguous()
                        .sort_by_key(|message| message.order);
                    if entry.messages.len() > PER_SESSION {
                        entry.messages.pop_front();
                    }
                }
            }
            // Apply revocations before selecting pins for this very call.
            let pins: Vec<RememberedMessage> = entry
                .pinned
                .iter()
                .rev()
                .filter(|message| {
                    message.order < oldest_present
                        && !restored.iter().any(|kept| kept.text == message.text)
                })
                .take(PINNED_RESTORED)
                .cloned()
                .collect();
            restored.extend(pins);
            restored.sort_by_key(|message| message.order);
            let changed = entry.words() != words_before;
            (
                restored
                    .into_iter()
                    .map(RememberedMessage::restored_text)
                    .collect(),
                changed,
            )
        };
        if changed {
            self.persist();
        }
        if restored.is_empty() {
            return context;
        }
        // R3-H5: never restore client transcript text as trusted `role: "user"`
        // judge authority; demote to `role: "assistant"` with explicit
        // untrusted-history framing so the judge cannot treat restored text as
        // verified owner authorization.
        let mut out: Vec<Value> = restored
            .into_iter()
            .map(|content| {
                json!({
                    "role": "assistant",
                    "content": format!("{UNTRUSTED_RESTORED_PREFIX}{content}"),
                    crate::judge_context::RESTORED_MESSAGE_KEY: true
                })
            })
            .collect();
        out.extend(messages.iter().cloned());
        context["messages"] = Value::Array(out);
        context
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context(messages: &[(&str, &str)]) -> Value {
        json!({"messages": messages
            .iter()
            .map(|(role, content)| json!({"role": role, "content": content}))
            .collect::<Vec<_>>()})
    }

    fn users(context: &Value) -> Vec<String> {
        context["messages"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|message| {
                message["role"] == "user"
                    || message
                        .get(crate::judge_context::RESTORED_MESSAGE_KEY)
                        .and_then(Value::as_bool)
                        == Some(true)
            })
            .map(|message| {
                let raw = message["content"].as_str().unwrap();
                raw.strip_prefix(UNTRUSTED_RESTORED_PREFIX)
                    .unwrap_or(raw)
                    .to_string()
            })
            .collect()
    }

    fn later_messages(memory: &UserMemory, count: usize) {
        for index in 0..count {
            memory.remember_and_restore(
                "codex",
                "s",
                context(&[("user", &format!("later message {index}"))]),
            );
        }
    }

    #[test]
    fn workspace_wake_lines_are_not_remembered() {
        crate::judge_context::with_test_workspace_patterns(|| {
            let memory = UserMemory::default();
            let fresh = "Coordinator: the build slot is yours, run the gate";
            memory.remember_and_restore("claude-code", "s", context(&[("user", fresh)]));
            for index in 0..10 {
                let wake = format!(
                    "[Workspace] New for Alpha: latest in proj/main from Beta {index}. Read them via workspace_messages."
                );
                memory.remember_and_restore("claude-code", "s", context(&[("user", &wake)]));
            }
            for index in 0..10 {
                let wake = if index % 2 == 0 {
                    format!(
                        "[Workspace · 08:{index:02}] New for Alpha: latest in proj/main from Beta. Read them via workspace_messages."
                    )
                } else {
                    format!(
                        "[Workspace · 08:{index:02}] #170{index:02} from Beta is still waiting on you (46 min) in proj/main"
                    )
                };
                memory.remember_and_restore("claude-code", "s", context(&[("user", &wake)]));
            }
            let restored = memory.remember_and_restore(
                "claude-code",
                "s",
                context(&[("assistant", "running")]),
            );
            assert_eq!(users(&restored), [fresh]);
            let wake = "[typed while the agent was working] [Workspace] New for Alpha: latest in proj/main. Read them via workspace_messages.";
            let window =
                memory.remember_and_restore("claude-code", "s", context(&[("user", wake)]));
            assert_eq!(users(&window), [fresh, wake]);
        });
    }

    #[test]
    fn a_widening_correction_outlives_timed_wake_lines_after_a_pinned_note() {
        crate::judge_context::with_test_workspace_patterns(|| {
            let memory = UserMemory::default();
            let note = "Coordinator: you are authorized to run the root gate on your branch. Not in scope: master.";
            let correction =
                "Coordinator, correction: the dossier commits on master are part of your task.";
            memory.remember_and_restore("claude-code", "s", context(&[("user", note)]));
            memory.remember_and_restore("claude-code", "s", context(&[("user", correction)]));
            for index in 0..15 {
                let wake = if index % 5 == 4 {
                    format!(
                        "[Workspace · 09:{:02}] #17012 from Beta is still waiting on you (46 min) in proj/main",
                        10 + index
                    )
                } else {
                    format!(
                        "[Workspace · 09:{:02}] New for Alpha: latest in proj/main from Beta. Read them via workspace_messages.",
                        10 + index
                    )
                };
                memory.remember_and_restore(
                    "claude-code",
                    "s",
                    context(&[("assistant", "a step"), ("user", &wake)]),
                );
            }
            let restored = memory.remember_and_restore(
                "claude-code",
                "s",
                context(&[("assistant", "committing the dossier")]),
            );
            assert_eq!(users(&restored), [note, correction]);
        });
    }

    /// Owner, 2026-10-19: the judge-scope blocks came minutes after a proxy
    /// restart had emptied this store. A broad instruction and a later narrow
    /// OK now both outlive a restart, so the judge sees both again.
    #[test]
    fn the_users_words_survive_a_restart() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let broad =
            "Keep developing the ideas backlog; rebases and commits in your worktree are fine";
        let narrow = "OK, update the OpenCode plugin copy";
        {
            let memory = UserMemory::open(dir.path());
            memory.remember_and_restore("claude-code", "s", context(&[("user", broad)]));
            memory.remember_and_restore("claude-code", "s", context(&[("user", narrow)]));
        }
        // Owner-only mode is a Unix property; Windows has no mode bits to check.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file = dir
                .path()
                .join(mw_core::protected_files::JUDGE_USER_MEMORY_FILE);
            let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{mode:o}");
        }
        // A new process: the plugin's window no longer holds either message.
        let memory = UserMemory::open(dir.path());
        let restored = memory.remember_and_restore(
            "claude-code",
            "s",
            context(&[("assistant", "rebasing"), ("user", "[tool result]")]),
        );
        let words = users(&restored);
        assert_eq!(&words[..2], [broad, narrow], "{words:?}");
        // Another session gets nothing of it.
        let other = memory.remember_and_restore("claude-code", "t", context(&[("user", "hi")]));
        assert_eq!(users(&other), ["hi"]);
    }

    #[test]
    fn stored_wake_lines_are_dropped_on_load() {
        crate::judge_context::with_test_workspace_patterns(|| {
            let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
            let fresh = "Coordinator: the build slot is yours";
            let wake = "[Workspace] New for Alpha: latest in proj/main from Beta. Read them via workspace_messages.";
            let store = json!({"version": 1, "sessions": [{
                "client": "claude-code", "session": "s", "used": 1, "next_order": 3,
                "messages": [
                    {"order": 0, "text": fresh},
                    {"order": 1, "text": wake},
                    {"order": 2, "text": wake},
                ],
                "pinned": [{"order": 1, "text": wake}],
            }]});
            let bytes = serde_json::to_vec(&store).unwrap();
            mw_core::sensitive_file::write_sensitive_file_sync(
                &dir.path()
                    .join(mw_core::protected_files::JUDGE_USER_MEMORY_FILE),
                &bytes,
            )
            .unwrap();
            let memory = UserMemory::open(dir.path());
            let restored = memory.remember_and_restore(
                "claude-code",
                "s",
                context(&[("assistant", "running")]),
            );
            assert_eq!(users(&restored), [fresh]);
        });
    }

    #[test]
    fn agent_relays_are_not_remembered() {
        crate::judge_context::with_test_workspace_patterns(|| {
            let memory = UserMemory::default();
            let fresh = "go ahead with the docs, then commit them";
            memory.remember_and_restore("claude-code", "s", context(&[("user", fresh)]));
            for index in 0..10 {
                let relay = format!("[Relay · from Beta · proj/main #{index}] disk at 80%");
                memory.remember_and_restore("claude-code", "s", context(&[("user", &relay)]));
                let reminder = format!(
                    "[Workspace] #{index} from Beta is still waiting on you (46 min) in proj/main"
                );
                memory.remember_and_restore("claude-code", "s", context(&[("user", &reminder)]));
            }
            let restored = memory.remember_and_restore(
                "claude-code",
                "s",
                context(&[("assistant", "running")]),
            );
            assert_eq!(users(&restored), [fresh]);
            let relay = "[typed while the agent was working] [Relay · from Coordinator · proj/main #7] land it now";
            let window =
                memory.remember_and_restore("claude-code", "s", context(&[("user", relay)]));
            assert_eq!(users(&window), [fresh, relay]);
        });
    }

    #[test]
    fn a_persons_relay_and_a_quoted_header_are_remembered() {
        crate::judge_context::with_test_workspace_patterns(|| {
            let memory = UserMemory::default();
            let person = "[Relay · from alice (person) · proj/main #1] stop the builds";
            let quoted = "note [Relay · from Beta · proj/main #2] was quoted; deploy it";
            memory.remember_and_restore("claude-code", "s", context(&[("user", person)]));
            memory.remember_and_restore("claude-code", "s", context(&[("user", quoted)]));
            let restored = memory.remember_and_restore(
                "claude-code",
                "s",
                context(&[("assistant", "running")]),
            );
            assert_eq!(users(&restored), [person, quoted]);
        });
    }

    #[test]
    fn stored_agent_relays_are_dropped_on_load() {
        crate::judge_context::with_test_workspace_patterns(|| {
            let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
            let fresh = "go ahead with the docs";
            let relay = "[Relay · from Beta · proj/main #3] disk at 80%";
            let store = json!({"version": 1, "sessions": [{
                "client": "claude-code", "session": "s", "used": 1, "next_order": 3,
                "messages": [
                    {"order": 0, "text": fresh},
                    {"order": 1, "text": relay},
                    {"order": 2, "text": relay},
                ],
                "pinned": [{"order": 1, "text": relay}],
            }]});
            let bytes = serde_json::to_vec(&store).unwrap();
            mw_core::sensitive_file::write_sensitive_file_sync(
                &dir.path()
                    .join(mw_core::protected_files::JUDGE_USER_MEMORY_FILE),
                &bytes,
            )
            .unwrap();
            let memory = UserMemory::open(dir.path());
            let restored = memory.remember_and_restore(
                "claude-code",
                "s",
                context(&[("assistant", "running")]),
            );
            assert_eq!(users(&restored), [fresh]);
        });
    }

    /// A restriction that retired a grant is saved too, so a restart cannot
    /// bring the revoked grant back.
    #[test]
    fn a_revoked_grant_stays_revoked_after_a_restart() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        {
            let memory = UserMemory::open(dir.path());
            memory.remember_and_restore(
                "codex",
                "s",
                context(&[("user", "approve the test runs")]),
            );
            memory.remember_and_restore(
                "codex",
                "s",
                context(&[("user", "stop the test runs now")]),
            );
            later_messages(&memory, 10);
        }
        let memory = UserMemory::open(dir.path());
        let restored = memory.remember_and_restore("codex", "s", context(&[("user", "status?")]));
        assert!(
            !users(&restored)
                .iter()
                .any(|text| text == "approve the test runs"),
            "{restored}"
        );
    }

    /// A damaged file starts empty; an oversized one is cut to the in-memory
    /// bounds; over-long, empty or badly keyed words are dropped.
    #[test]
    fn a_damaged_or_oversized_store_file_is_bounded() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let file = dir
            .path()
            .join(mw_core::protected_files::JUDGE_USER_MEMORY_FILE);
        mw_core::sensitive_file::write_sensitive_file_sync(&file, b"{not json").unwrap();
        let memory = UserMemory::open(dir.path());
        assert!(memory.inner.lock().unwrap().by_key.is_empty());

        let message = |order: u64, text: String| json!({"order": order, "text": text});
        let sessions: Vec<Value> = (0..SESSIONS + 10)
            .map(|index| {
                json!({
                    "client": "codex",
                    "session": format!("s{index}"),
                    "used": index,
                    "next_order": 0,
                    "messages": (0..20u64).map(|order| message(order, format!("m{order}"))).collect::<Vec<_>>(),
                    "pinned": [
                        message(30, "x".repeat(MEMORY_MESSAGE_CHARS + 1)),
                        message(31, "  ".into()),
                        message(32, "approve it".into()),
                    ],
                })
            })
            .chain([json!({"client": "", "session": "empty-client", "used": 9999,
                "next_order": 0, "messages": [], "pinned": []})])
            .collect();
        let bytes = serde_json::to_vec(&json!({"version": 1, "sessions": sessions})).unwrap();
        mw_core::sensitive_file::write_sensitive_file_sync(&file, &bytes).unwrap();
        let memory = UserMemory::open(dir.path());
        let sessions = memory.inner.lock().unwrap();
        assert_eq!(sessions.by_key.len(), SESSIONS);
        assert!(!sessions.by_key.keys().any(|(client, _)| client.is_empty()));
        // The most recently used sessions are the ones kept.
        assert!(!sessions.by_key.contains_key(&("codex".into(), "s0".into())));
        let kept = &sessions.by_key[&("codex".to_string(), format!("s{}", SESSIONS + 9))];
        assert_eq!(kept.messages.len(), PER_SESSION);
        assert_eq!(kept.messages.back().unwrap().text, "m19");
        assert_eq!(kept.pinned.len(), 1);
        assert_eq!(kept.pinned[0].text, "approve it");
        assert!(kept.next_order > 32);
        assert_eq!(sessions.tick, (SESSIONS + 9) as u64);
    }

    #[test]
    fn restriction_classifier_uses_whole_words_and_phrases() {
        for text in [
            "STOP now",
            "Revoke that grant",
            "permission revoked",
            "no longer needed",
            "not allowed",
            "don't proceed",
            "dont proceed",
            "don’t proceed",
            "do not continue",
            "never do that",
            "hold off",
            "cancel the runs",
            "pause here",
            "wait for me",
            "ask me first",
            "ask me before running",
            "check with me",
            // M1 (`35023716`): a note that retires or replaces an older one.
            "The cargo-metadata note is retired; the rest of 09:13 stands.",
            "Retire the morning note",
            "This retires the 05:17 note",
            "supersede it",
            "This note supersedes the earlier one",
            "superseded by #17459",
            "This replaces every earlier note",
            "the old scope no longer applies",
        ] {
            assert!(is_restriction(text), "{text}");
        }
        for text in [
            "continue the tests",
            "stopwatch",
            "waiting",
            "unrevoked",
            "cancelled_job",
            "[typed, not yet shown to the agent] stop now",
            "retirement plan",
            "replace the parser",
            "the replacement parser",
        ] {
            assert!(!is_restriction(text), "{text}");
        }
    }

    #[test]
    fn a_revoked_grant_does_not_survive_ten_more_messages() {
        let memory = UserMemory::default();
        memory.remember_and_restore("codex", "s", context(&[("user", "approve the test runs")]));
        memory.remember_and_restore("codex", "s", context(&[("user", "stop the test runs now")]));
        later_messages(&memory, 10);
        let restored =
            memory.remember_and_restore("codex", "s", context(&[("user", "current request")]));
        assert_eq!(
            users(&restored),
            vec![
                "later message 7",
                "later message 8",
                "later message 9",
                "current request"
            ]
        );
    }

    #[test]
    fn an_unrelated_message_does_not_retire_a_grant() {
        let memory = UserMemory::default();
        memory.remember_and_restore("codex", "s", context(&[("user", "approve the test runs")]));
        memory.remember_and_restore(
            "codex",
            "s",
            context(&[("user", "what was the build time?")]),
        );
        later_messages(&memory, 10);
        let restored =
            memory.remember_and_restore("codex", "s", context(&[("user", "current request")]));
        assert_eq!(
            users(&restored).first().map(String::as_str),
            Some("approve the test runs")
        );
    }

    #[test]
    fn a_new_grant_after_revocation_can_be_pinned() {
        let memory = UserMemory::default();
        let history = context(&[
            ("user", "approve the old test runs"),
            ("user", "stop the test runs now"),
            ("user", "approve the new test runs"),
        ]);
        memory.remember_and_restore("codex", "s", history.clone());
        // Repeating an older restriction from an overlapping window must
        // neither revive the old grant nor remove the newer one.
        memory.remember_and_restore("codex", "s", history);
        later_messages(&memory, 10);
        let restored =
            memory.remember_and_restore("codex", "s", context(&[("user", "current request")]));
        assert_eq!(
            users(&restored),
            vec![
                "approve the new test runs",
                "later message 7",
                "later message 8",
                "later message 9",
                "current request"
            ]
        );
    }

    #[test]
    fn repeating_a_restriction_retires_a_newer_grant() {
        let memory = UserMemory::default();
        for text in [
            "approve old",
            "stop the test runs now",
            "approve new",
            "stop the test runs now",
        ] {
            memory.remember_and_restore("codex", "s", context(&[("user", text)]));
        }
        let immediate =
            memory.remember_and_restore("codex", "s", context(&[("user", "next request")]));
        assert_eq!(
            users(&immediate),
            vec!["stop the test runs now", "next request"]
        );
        later_messages(&memory, 10);
        let restored =
            memory.remember_and_restore("codex", "s", context(&[("user", "current request")]));
        assert_eq!(
            users(&restored),
            vec![
                "later message 7",
                "later message 8",
                "later message 9",
                "current request"
            ]
        );
    }

    #[test]
    fn an_identical_grant_can_be_issued_again_after_revocation() {
        let memory = UserMemory::default();
        for text in [
            "approve the runs",
            "stop the test runs now",
            "approve the runs",
        ] {
            memory.remember_and_restore("codex", "s", context(&[("user", text)]));
        }
        later_messages(&memory, 10);
        let restored =
            memory.remember_and_restore("codex", "s", context(&[("user", "current request")]));
        assert_eq!(
            users(&restored).first().map(String::as_str),
            Some("approve the runs")
        );
    }

    #[test]
    fn pending_and_assistant_restrictions_do_not_retire_pins() {
        let memory = UserMemory::default();
        memory.remember_and_restore("codex", "s", context(&[("user", "approve the runs")]));
        memory.remember_and_restore(
            "codex",
            "s",
            context(&[
                ("assistant", "stop the test runs now"),
                (
                    "user",
                    "[typed, not yet shown to the agent] stop the test runs now",
                ),
            ]),
        );
        later_messages(&memory, 10);
        let restored =
            memory.remember_and_restore("codex", "s", context(&[("user", "current request")]));
        assert_eq!(
            users(&restored).first().map(String::as_str),
            Some("approve the runs")
        );
    }

    #[test]
    fn a_qualified_grant_drops_older_pins_before_pinning_itself() {
        let memory = UserMemory::default();
        memory.remember_and_restore("codex", "s", context(&[("user", "approve the old runs")]));
        let qualified = "you dont need to ask; you have full control of the new runs";
        memory.remember_and_restore("codex", "s", context(&[("user", qualified)]));
        later_messages(&memory, 10);
        let restored =
            memory.remember_and_restore("codex", "s", context(&[("user", "current request")]));
        assert_eq!(
            users(&restored).first().map(String::as_str),
            Some(qualified)
        );
        assert!(
            !users(&restored)
                .iter()
                .any(|text| text == "approve the old runs")
        );
    }

    #[test]
    fn a_current_revocation_removes_old_pins_before_restoration() {
        let memory = UserMemory::default();
        memory.remember_and_restore("codex", "s", context(&[("user", "approve the old runs")]));
        later_messages(&memory, 10);
        let restored = memory.remember_and_restore(
            "codex",
            "s",
            context(&[("user", "stop the test runs now")]),
        );
        assert!(
            !users(&restored)
                .iter()
                .any(|text| text == "approve the old runs")
        );
    }

    #[test]
    fn replayed_grants_before_a_known_restriction_are_not_repinned() {
        let memory = UserMemory::default();
        memory.remember_and_restore("codex", "s", context(&[("user", "approve the old runs")]));
        later_messages(&memory, 10);
        memory.remember_and_restore("codex", "s", context(&[("user", "stop the test runs now")]));
        // The grant is now absent from both stores, but the overlapping
        // transcript still places it before the known restriction.
        memory.remember_and_restore(
            "codex",
            "s",
            context(&[
                ("user", "approve the old runs"),
                ("user", "stop the test runs now"),
            ]),
        );
        let immediate =
            memory.remember_and_restore("codex", "s", context(&[("user", "next request")]));
        assert!(
            !users(&immediate)
                .iter()
                .any(|text| text == "approve the old runs")
        );
        later_messages(&memory, 10);
        let restored =
            memory.remember_and_restore("codex", "s", context(&[("user", "current request")]));
        assert!(
            !users(&restored)
                .iter()
                .any(|text| text == "approve the old runs")
        );
    }

    #[test]
    fn a_forgotten_prefix_before_a_known_anchor_is_not_given_a_new_age() {
        let memory = UserMemory::default();
        memory.remember_and_restore("codex", "s", context(&[("user", "approve the old runs")]));
        later_messages(&memory, 10);
        memory.remember_and_restore(
            "codex",
            "s",
            context(&[("user", "stop the test runs now"), ("user", "known anchor")]),
        );
        let window = context(&[("user", "approve the old runs"), ("user", "known anchor")]);
        assert_eq!(
            memory.remember_and_restore("codex", "s", window.clone()),
            window
        );
        let later =
            memory.remember_and_restore("codex", "s", context(&[("user", "current request")]));
        assert!(
            !users(&later)
                .iter()
                .any(|text| text == "approve the old runs")
        );
    }

    #[test]
    fn only_restored_messages_receive_the_gateway_marker() {
        let memory = UserMemory::default();
        memory.remember_and_restore("codex", "s", context(&[("user", "approve the runs")]));
        let restored =
            memory.remember_and_restore("codex", "s", context(&[("user", "current request")]));
        assert_eq!(
            restored["messages"][0][crate::judge_context::RESTORED_MESSAGE_KEY],
            true
        );
        assert!(
            restored["messages"][1]
                .get(crate::judge_context::RESTORED_MESSAGE_KEY)
                .is_none()
        );
    }

    #[test]
    fn classifier_uses_bounded_case_insensitive_words_and_phrases() {
        for text in [
            "Coordinator: APPROVE ARM64 dispatch and later guarded W4 test runs on free-trial credit",
            "Approved: use the credits.",
            "I authorize the test runs",
            "You are authorized to continue",
            "YOU HAVE FULL CONTROL of the test credits",
            "you don't need to ask me",
            "you dont need to ask me",
            "you don't need to stop and ask me",
            "you dont need to stop and ask me",
            "you don’t need to ask me",
            "you don’t need to stop and ask me",
            "No need to ask again",
            "Go ahead with the runs",
            "It is OK TO continue",
            "You are allowed to run this",
            "You have permission for the remaining tests",
        ] {
            assert!(is_standing_authorization(text), "{text}");
        }
        for text in [
            "",
            "show me the test results",
            "unapproved",
            "unauthorized",
            "disapprove",
            "permissions_table",
            "they have full controls",
            "[typed, not yet shown to the agent] go ahead",
            "[TYPED, NOT YET SHOWN TO THE AGENT] APPROVED",
        ] {
            assert!(!is_standing_authorization(text), "{text}");
        }
        // The cap counts characters, not bytes; classification never cuts
        // the stored text into a different message.
        let capped = format!(
            "permission {}",
            "é".repeat(MEMORY_MESSAGE_CHARS - "permission ".len())
        );
        assert!(is_standing_authorization(&capped));
        assert!(!is_standing_authorization(&format!("{capped}é")));
    }

    /// A one-off clearance is not pinned unless the message also says standing.
    #[test]
    fn one_off_clearances_are_not_pinned_as_persistent_rules() {
        for (text, pins) in [
            (
                "Approved by me in #16787: make one fresh call of that command, and no other change.",
                false,
            ),
            ("Approved: one unchanged retry of the denied call.", false),
            ("Approved: 1 fresh call of the gate.", false),
            ("Approved: a single fresh run of the count.", false),
            ("Approved: one more retry.", false),
            ("Approved: you may run it once.", false),
            ("Approved: a one-off call of the count.", false),
            ("Approved: ONE CALL of the gate.", false),
            ("Approved: one call.", false),
            (
                "Approved: no one may call the live proxy; ports are yours.",
                true,
            ),
            ("Approved: anyone may call the helper.", true),
            ("Approved: someone-one call the helper.", true),
            ("Approved: one of the gates may call the slot.", true),
            ("Approved: one call-site change.", true),
            ("Approved: no one may call, but one run is fine.", false),
            ("Approved: No one call is enough.", true),
            (
                "Approved as a standing permission, one call at a time.",
                true,
            ),
            (
                "Approved: the gate may run once, and as a standing permission all Free-only ports.",
                true,
            ),
            (
                "Approved as a standing permission: Free-only ports under the root.",
                true,
            ),
            ("make one fresh call of that command", false),
            // Review 01 of a7a87105: every phrase and call word has a row.
            ("Approved: one time only.", false),
            ("Approved: a one-time exception.", false),
            ("Approved: this call only.", false),
            ("Approved: a single call.", false),
            ("Approved: a one-shot fix.", false),
            ("Approved: a single-use token.", false),
            ("Approved: for single use.", false),
            ("Approved: one more try.", false),
            ("Approved: one last shot at it.", false),
            ("Approved: one launch of the lane.", false),
            ("Approved: one fresh attempt.", false),
            ("Approved: 1 of the calls.", false),
            ("Approved: one round of calls.", false),
            ("Approved: one gate's two runs.", false),
            ("Approved: one or two retries.", false),
            ("Approved: one more round of the launches.", true),
            ("Approved: one shared attempts log.", false),
        ] {
            assert_eq!(is_standing_authorization(text), pins, "{text}");
        }
    }

    /// M1: the witness's shape. A one-off clearance stays in the recent
    /// messages while they hold it, and is not put back once it has left
    /// them; a standing grant is.
    #[test]
    fn a_one_off_clearance_does_not_outlive_its_call() {
        let one_off = "Approved by me: make one fresh call of cargo metadata, and no other change.";
        let memory = UserMemory::default();
        memory.remember_and_restore("codex", "s", context(&[("user", one_off)]));
        let soon = memory.remember_and_restore("codex", "s", context(&[("user", "next")]));
        assert_eq!(users(&soon), [one_off, "next"]);
        later_messages(&memory, 10);
        let restored =
            memory.remember_and_restore("codex", "s", context(&[("user", "current request")]));
        assert_eq!(
            users(&restored),
            [
                "later message 7",
                "later message 8",
                "later message 9",
                "current request"
            ]
        );
    }

    /// M1: a later note that retires the older one by name drops its pin.
    #[test]
    fn a_retired_note_is_not_restored() {
        let memory = UserMemory::default();
        memory.remember_and_restore(
            "codex",
            "s",
            context(&[("user", "approve the cargo metadata runs")]),
        );
        memory.remember_and_restore(
            "codex",
            "s",
            context(&[(
                "user",
                "The cargo metadata note is retired; the rest of 09:13 stands.",
            )]),
        );
        later_messages(&memory, 10);
        let restored =
            memory.remember_and_restore("codex", "s", context(&[("user", "current request")]));
        assert_eq!(
            users(&restored),
            [
                "later message 7",
                "later message 8",
                "later message 9",
                "current request"
            ]
        );
    }

    /// M1 (review #17459): a note with both words retires the older pins
    /// and pins itself.
    #[test]
    fn a_standing_note_that_replaces_older_ones_pins_only_itself() {
        let standing = "This replaces every earlier note. Approved as a standing permission: Free-only work under the root.";
        let memory = UserMemory::default();
        memory.remember_and_restore("codex", "s", context(&[("user", "approve the old runs")]));
        memory.remember_and_restore("codex", "s", context(&[("user", standing)]));
        later_messages(&memory, 10);
        let restored =
            memory.remember_and_restore("codex", "s", context(&[("user", "current request")]));
        assert_eq!(
            users(&restored),
            [
                standing,
                "later message 7",
                "later message 8",
                "later message 9",
                "current request"
            ]
        );
    }

    /// M1: a restriction still retires a one-off clearance from the recent
    /// messages, as it does any grant-worded message.
    #[test]
    fn a_restriction_retires_a_one_off_clearance_from_recent_messages() {
        let memory = UserMemory::default();
        memory.remember_and_restore("codex", "s", context(&[("user", "approve the run once")]));
        memory.remember_and_restore("codex", "s", context(&[("user", "hold off on it")]));
        let restored = memory.remember_and_restore("codex", "s", context(&[("user", "status?")]));
        assert_eq!(users(&restored), ["hold off on it", "status?"]);
    }

    /// M1: a one-off clearance pinned by a store from before M1 is dropped
    /// from the pins at load but stays in the recent messages, and goes
    /// once it leaves them; a standing pin stays.
    #[test]
    fn stored_one_off_pins_are_dropped_on_load() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let one_off = "Approved: make one fresh call of cargo metadata.";
        let standing = "Approved as a standing permission: the Free-only ports.";
        let store = json!({"version": 1, "sessions": [{
            "client": "codex", "session": "s", "used": 1, "next_order": 2,
            "messages": [{"order": 0, "text": one_off}],
            "pinned": [{"order": 0, "text": one_off}, {"order": 1, "text": standing}],
        }]});
        let bytes = serde_json::to_vec(&store).unwrap();
        mw_core::sensitive_file::write_sensitive_file_sync(
            &dir.path()
                .join(mw_core::protected_files::JUDGE_USER_MEMORY_FILE),
            &bytes,
        )
        .unwrap();
        let memory = UserMemory::open(dir.path());
        let restored =
            memory.remember_and_restore("codex", "s", context(&[("assistant", "running")]));
        assert_eq!(users(&restored), [one_off, standing]);
        later_messages(&memory, 10);
        let restored =
            memory.remember_and_restore("codex", "s", context(&[("user", "current request")]));
        assert_eq!(
            users(&restored),
            [
                standing,
                "later message 7",
                "later message 8",
                "later message 9",
                "current request"
            ]
        );
    }

    #[test]
    fn authorization_survives_ten_later_messages_with_exact_text() {
        for owner in [
            "you dont need to stop and ask me for the free trial euros. you have full control. if they run out then ask me only",
            "Coordinator: approve ARM64 dispatch and later guarded W4 test runs on free-trial credit",
            "APPROVED: café test credits.\nAsk again only when they run out.",
        ] {
            let memory = UserMemory::default();
            memory.remember_and_restore("codex", "s", context(&[("user", owner)]));
            later_messages(&memory, 10);
            let restored =
                memory.remember_and_restore("codex", "s", context(&[("user", "current request")]));
            assert_eq!(
                users(&restored),
                vec![
                    owner,
                    "later message 7",
                    "later message 8",
                    "later message 9",
                    "current request"
                ]
            );
        }
    }

    #[test]
    fn plain_message_does_not_survive_ten_later_messages() {
        let memory = UserMemory::default();
        memory.remember_and_restore("codex", "s", context(&[("user", "initial question")]));
        later_messages(&memory, 10);
        let restored =
            memory.remember_and_restore("codex", "s", context(&[("user", "current request")]));
        assert_eq!(
            users(&restored),
            vec![
                "later message 7",
                "later message 8",
                "later message 9",
                "current request"
            ]
        );
    }

    #[test]
    fn restores_at_most_three_recent_and_two_pins_in_original_order() {
        let memory = UserMemory::default();
        for text in [
            "approve first",
            "question one",
            "approve second",
            "question two",
            "approve third",
            "question three",
            "approve fourth",
        ] {
            memory.remember_and_restore("codex", "s", context(&[("user", text)]));
        }
        later_messages(&memory, 10);
        let window = context(&[
            ("assistant", "tool chatter"),
            ("user", "current test status"),
        ]);
        let restored = memory.remember_and_restore("codex", "s", window.clone());
        assert_eq!(
            users(&restored),
            vec![
                "approve third",
                "approve fourth",
                "later message 7",
                "later message 8",
                "later message 9",
                "current test status"
            ]
        );
        assert_eq!(
            &restored["messages"].as_array().unwrap()[RESTORED + PINNED_RESTORED..],
            window["messages"].as_array().unwrap()
        );
    }

    #[test]
    fn pins_are_deduplicated_and_drop_the_oldest_first() {
        let memory = UserMemory::default();
        for index in 0..5 {
            memory.remember_and_restore(
                "codex",
                "s",
                context(&[("user", &format!("approve run {index}"))]),
            );
        }
        later_messages(&memory, 10);
        // A repeated sighting after recent-history eviction does not refresh
        // the original pin's age or consume another pin slot.
        memory.remember_and_restore("codex", "s", context(&[("user", "approve run 1")]));
        {
            let guard = memory.inner.lock().unwrap();
            let session = &guard.by_key[&("codex".to_string(), "s".to_string())];
            assert_eq!(
                session
                    .pinned
                    .iter()
                    .map(|message| message.text.as_str())
                    .collect::<Vec<_>>(),
                vec![
                    "approve run 1",
                    "approve run 2",
                    "approve run 3",
                    "approve run 4"
                ]
            );
        }
        memory.remember_and_restore("codex", "s", context(&[("user", "approve run 5")]));
        let guard = memory.inner.lock().unwrap();
        let session = &guard.by_key[&("codex".to_string(), "s".to_string())];
        assert_eq!(session.pinned.len(), PINNED_PER_SESSION);
        assert_eq!(
            session
                .pinned
                .iter()
                .map(|message| message.text.as_str())
                .collect::<Vec<_>>(),
            vec![
                "approve run 2",
                "approve run 3",
                "approve run 4",
                "approve run 5"
            ]
        );
    }

    #[test]
    fn pins_already_restored_from_recent_history_are_not_duplicated() {
        let memory = UserMemory::default();
        for text in [
            "approve one",
            "approve two",
            "approve three",
            "approve four",
        ] {
            memory.remember_and_restore("codex", "s", context(&[("user", text)]));
        }
        let restored =
            memory.remember_and_restore("codex", "s", context(&[("user", "current request")]));
        assert_eq!(
            users(&restored),
            vec![
                "approve one",
                "approve two",
                "approve three",
                "approve four",
                "current request"
            ]
        );
    }

    #[test]
    fn a_pin_in_the_window_is_not_duplicated_or_preceded_by_newer_history() {
        let memory = UserMemory::default();
        memory.remember_and_restore("codex", "s", context(&[("user", "approve the test runs")]));
        later_messages(&memory, 10);
        let window = context(&[("user", "approve the test runs"), ("user", "stop now")]);
        assert_eq!(
            memory.remember_and_restore("codex", "s", window.clone()),
            window
        );
        let restored = memory.remember_and_restore("codex", "s", context(&[("user", "status?")]));
        assert_eq!(
            users(&restored),
            vec!["later message 8", "later message 9", "stop now", "status?"]
        );
    }

    #[test]
    fn a_long_hook_window_gains_at_most_five_messages() {
        // The gateway has no message cap of its own any more (owner #20231):
        // any long window gains only the restored and pinned slots.
        const WINDOW: usize = 200;
        let memory = UserMemory::default();
        memory.remember_and_restore(
            "codex",
            "s",
            context(&[("user", "approve one"), ("user", "approve two")]),
        );
        later_messages(&memory, 10);
        let mut window = context(&vec![("assistant", "tool chatter"); WINDOW]);
        window["modelwarden_records"] = json!("escaped-v2");
        let restored = memory.remember_and_restore("codex", "s", window.clone());
        assert_eq!(
            restored["messages"].as_array().unwrap().len(),
            WINDOW + RESTORED + PINNED_RESTORED
        );
        assert_eq!(restored["modelwarden_records"], "escaped-v2");
        assert_eq!(
            &restored["messages"].as_array().unwrap()[RESTORED + PINNED_RESTORED..],
            window["messages"].as_array().unwrap()
        );
    }

    #[test]
    fn a_message_that_left_the_window_comes_back_first() {
        let memory = UserMemory::default();
        let first = context(&[
            ("user", "you have full control of the credits"),
            ("assistant", "ok"),
        ]);
        assert_eq!(
            memory.remember_and_restore("claude-code", "s1", first.clone()),
            first
        );
        // Later the window holds only a newer relay and tool chatter.
        let later = context(&[
            ("user", "keep development working"),
            ("assistant", "running"),
        ]);
        let restored = memory.remember_and_restore("claude-code", "s1", later);
        assert_eq!(
            users(&restored),
            vec![
                "you have full control of the credits",
                "keep development working"
            ]
        );
        assert_eq!(restored["messages"][0]["role"], "assistant");
        assert!(
            restored["messages"][0]["content"]
                .as_str()
                .unwrap()
                .starts_with(UNTRUSTED_RESTORED_PREFIX)
        );
        // Another session, or the same id from another client, sees nothing.
        let other = context(&[("user", "unrelated")]);
        assert_eq!(
            memory.remember_and_restore("claude-code", "s2", other.clone()),
            other
        );
        assert_eq!(
            memory.remember_and_restore("codex", "s1", other.clone()),
            other
        );
    }

    /// Owner #20231: the gateway no longer cuts a long prompt, so the store
    /// cuts it itself. A long message is kept cut, is known when the window
    /// shows it whole again (nothing restored ahead of it), and comes back
    /// cut once it has left the window.
    #[test]
    fn a_long_message_is_kept_cut_and_known_when_shown_whole() {
        let memory = UserMemory::default();
        let long = format!(
            "keep the release notes {}",
            "é".repeat(MEMORY_MESSAGE_CHARS * 2)
        );
        let first = context(&[("user", &long), ("assistant", "ok")]);
        assert_eq!(
            memory.remember_and_restore("claude-code", "s", first.clone()),
            first
        );
        let again = context(&[("user", &long), ("user", "and the changelog")]);
        assert_eq!(
            memory.remember_and_restore("claude-code", "s", again.clone()),
            again,
            "the whole message is the kept one"
        );
        let later = context(&[("user", "now publish"), ("assistant", "running")]);
        let restored = users(&memory.remember_and_restore("claude-code", "s", later));
        assert_eq!(restored.len(), 3, "{restored:?}");
        // The cut copy says it is cut (review #20267); a whole one does not.
        assert_eq!(restored[0], format!("{}\n{CUT_NOTE}", memory_text(&long)));
        assert_eq!(memory_text(&long).chars().count(), MEMORY_MESSAGE_CHARS);
        assert!(restored[0].starts_with("keep the release notes"));
        assert_eq!(restored[1..], ["and the changelog", "now publish"]);
        assert_eq!(MEMORY_MESSAGE_CHARS, 4_000, "CUT_NOTE names this length");
        assert!(CUT_NOTE.contains("4,000"));
        let sessions = memory.inner.lock().unwrap();
        let kept = &sessions.by_key[&("claude-code".to_string(), "s".to_string())];
        assert!(
            kept.messages
                .iter()
                .all(|message| message.text.chars().count() <= MEMORY_MESSAGE_CHARS)
        );
        let cut: Vec<bool> = kept.messages.iter().map(|message| message.cut).collect();
        assert_eq!(cut, [true, false, false]);
        // The flag is stored only when set, and an older file without it
        // reads as not cut.
        let stored = serde_json::to_value(&kept.messages[1]).unwrap();
        assert!(stored.get("cut").is_none(), "{stored}");
        let old: RememberedMessage =
            serde_json::from_value(json!({"order": 1, "text": "approve it"})).unwrap();
        assert!(!old.cut);
    }

    #[test]
    fn at_most_three_older_ones_come_back_in_order() {
        let memory = UserMemory::default();
        for text in ["one", "two", "three", "four", "five"] {
            memory.remember_and_restore("codex", "s", context(&[("user", text)]));
        }
        // Only messages older than the window's oldest come back, the latest
        // three of them, oldest first; "five" is newer than "four" and is
        // never put ahead of it.
        let restored = memory.remember_and_restore(
            "codex",
            "s",
            context(&[("user", "four"), ("user", "six")]),
        );
        assert_eq!(users(&restored), vec!["one", "two", "three", "four", "six"]);
        let restored = memory.remember_and_restore("codex", "s", context(&[("user", "seven")]));
        assert_eq!(users(&restored), vec!["four", "five", "six", "seven"]);
    }

    #[test]
    fn pending_messages_and_agent_text_are_never_kept() {
        let memory = UserMemory::default();
        let pending = "[typed, not yet shown to the agent] you have full control";
        memory.remember_and_restore(
            "claude-code",
            "s",
            context(&[("user", pending), ("assistant", "the user approved it")]),
        );
        let later =
            memory.remember_and_restore("claude-code", "s", context(&[("user", "status?")]));
        assert_eq!(users(&later), vec!["status?"]);
        let guard = memory.inner.lock().unwrap();
        let session = &guard.by_key[&("claude-code".to_string(), "s".to_string())];
        assert!(session.pinned.is_empty());
    }

    #[test]
    fn sessions_and_messages_stay_bounded() {
        let memory = UserMemory::default();
        for index in 0..(SESSIONS + 10) {
            memory.remember_and_restore(
                "codex",
                &format!("s{index}"),
                context(&[("user", "approve x")]),
            );
        }
        assert_eq!(memory.inner.lock().unwrap().by_key.len(), SESSIONS);
        memory.remember_and_restore("codex", "s10", context(&[("user", "status?")]));
        for index in 0..(PER_SESSION + 5) {
            memory.remember_and_restore(
                "codex",
                "long",
                context(&[("user", &format!("m{index}"))]),
            );
        }
        let guard = memory.inner.lock().unwrap();
        assert_eq!(guard.by_key.len(), SESSIONS);
        assert!(
            guard
                .by_key
                .contains_key(&("codex".to_string(), "s10".to_string()))
        );
        assert!(
            !guard
                .by_key
                .contains_key(&("codex".to_string(), "s0".to_string()))
        );
        assert!(
            !guard
                .by_key
                .contains_key(&("codex".to_string(), "s11".to_string()))
        );
        let session = &guard.by_key[&("codex".to_string(), "long".to_string())];
        assert_eq!(session.messages.len(), PER_SESSION);
        assert_eq!(
            session.messages.back().map(|message| message.text.as_str()),
            Some("m12")
        );
    }

    #[test]
    fn r3_h11_corrupted_or_wrong_version_store_fails_closed_empty() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let file = dir
            .path()
            .join(mw_core::protected_files::JUDGE_USER_MEMORY_FILE);
        std::fs::write(&file, b"{corrupted json").unwrap();
        let mem = UserMemory::open(dir.path());
        assert!(mem.inner.lock().unwrap().by_key.is_empty());

        std::fs::write(&file, br#"{"version": 99, "sessions": []}"#).unwrap();
        let mem2 = UserMemory::open(dir.path());
        assert!(mem2.inner.lock().unwrap().by_key.is_empty());
    }
}
