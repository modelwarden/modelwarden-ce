//! P1: what a session's earlier
//! allowed calls wrote, for the judge. `rm_rf_system` is the largest judge-ask
//! class, and in 21 of 51 such asks (October live audit) every deleted path
//! had been written earlier by the same session, for example the `.before`
//! backups the owner's own rule says to make and then delete. The judge asked
//! because it saw "no record that this path was newly created".
//!
//! The pipeline records, on ModelWarden's own Allow, the exact paths a call
//! writes (from [`mw_core::file_effects`] and editor-tool paths). When a later
//! call deletes or moves one away, the judge is told what ModelWarden knows,
//! never more: how the path was written, when, by which call, and whether it
//! existed before that call. Existence is checked only on this machine's
//! filesystem, with a root that exists here; otherwise it is "unknown". Facts
//! only; no verdict changes here.
//!
//! In memory only and bounded: sessions LRU, entries per session, a TTL.

use mw_core::command_facts::{Dialect, FactsCache, heuristic_input};
use mw_core::file_effects::{FileEffect, file_effects};
use mw_core::types::ToolCall;
use mw_core::wrapper_tools::wrapper_match_name;
use std::collections::{HashMap, VecDeque};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

/// Sessions kept; the least recently used goes first.
const SESSIONS: usize = 256;
/// Written paths kept per session; the oldest goes first.
const PER_SESSION: usize = 256;
/// Entries older than this are forgotten.
const TTL_SECS: u64 = 12 * 60 * 60;
/// Notes shown for one call, at most.
pub(crate) const MAX_NOTES: usize = 8;
/// Characters of the recorded call kept in a note.
const RECORD_CHARS: usize = 160;

/// Editor tools whose path argument names the file they write.
const EDITOR_WRITES: &[&str] = &["write", "write_file", "create_file"];
const EDITOR_EDITS: &[&str] = &[
    "edit",
    "edit_file",
    "multiedit",
    "notebookedit",
    "str_replace_editor",
    "replace",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Existed {
    Yes,
    No,
    Unknown,
}

#[derive(Debug, Clone)]
struct Entry {
    path: PathBuf,
    effect: FileEffect,
    existed: Existed,
    at_unix: u64,
    record: String,
}

#[derive(Default)]
struct Session {
    used: u64,
    entries: VecDeque<Entry>,
}

#[derive(Default)]
struct Sessions {
    tick: u64,
    by_session: HashMap<String, Session>,
}

/// The paths each session's allowed calls wrote.
#[derive(Default)]
pub(crate) struct SessionFiles {
    inner: Mutex<Sessions>,
}

/// How a call's words become exact paths.
#[derive(Clone, Copy)]
pub(crate) struct Resolution<'a> {
    /// The agent's working directory, when it exists on this machine.
    pub(crate) root: Option<&'a Path>,
    /// Relative words are not exact (Codex hooks without `workdir`, H0).
    pub(crate) absolute_only: bool,
}

impl SessionFiles {
    /// Records the paths `call`, which ModelWarden allowed, writes.
    pub(crate) fn record_allowed(
        &self,
        session: &str,
        call: &ToolCall,
        resolution: Resolution<'_>,
        now_unix: u64,
    ) {
        let written = effects_of(call, resolution)
            .into_iter()
            .filter(|(_, effect)| writes(effect))
            .collect::<Vec<_>>();
        if written.is_empty() {
            return;
        }
        let record = record_text(call);
        let entries: Vec<Entry> = written
            .into_iter()
            .map(|(path, effect)| Entry {
                existed: match resolution.root {
                    Some(_) => match std::fs::symlink_metadata(&path) {
                        Ok(_) => Existed::Yes,
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Existed::No,
                        Err(_) => Existed::Unknown,
                    },
                    None => Existed::Unknown,
                },
                path,
                effect,
                at_unix: now_unix,
                record: record.clone(),
            })
            .collect();
        let mut sessions = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        sessions.tick += 1;
        let tick = sessions.tick;
        if !sessions.by_session.contains_key(session)
            && sessions.by_session.len() >= SESSIONS
            && let Some(oldest) = sessions
                .by_session
                .iter()
                .min_by_key(|(_, session)| session.used)
                .map(|(key, _)| key.clone())
        {
            sessions.by_session.remove(&oldest);
        }
        let entry = sessions.by_session.entry(session.to_string()).or_default();
        entry.used = tick;
        for written in entries {
            entry.entries.push_back(written);
            if entry.entries.len() > PER_SESSION {
                entry.entries.pop_front();
            }
        }
    }

    /// Notes for the judge about paths `call` deletes or moves away that this
    /// session's allowed calls wrote: the latest record for an exact path,
    /// and, for a directory, what the session wrote inside it.
    pub(crate) fn notes_for(
        &self,
        session: &str,
        call: &ToolCall,
        resolution: Resolution<'_>,
        now_unix: u64,
    ) -> Vec<String> {
        let removed: Vec<PathBuf> = effects_of(call, resolution)
            .into_iter()
            .filter(|(_, effect)| matches!(effect, FileEffect::Delete | FileEffect::MovedAway))
            .map(|(path, _)| path)
            .collect();
        if removed.is_empty() {
            return Vec::new();
        }
        let mut sessions = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(entry) = sessions.by_session.get_mut(session) else {
            return Vec::new();
        };
        entry
            .entries
            .retain(|written| now_unix.saturating_sub(written.at_unix) <= TTL_SECS);
        let mut notes = Vec::new();
        for path in removed {
            if notes.len() >= MAX_NOTES {
                break;
            }
            if let Some(written) = entry
                .entries
                .iter()
                .rev()
                .find(|written| written.path == path)
            {
                notes.push(describe(&path, written));
                continue;
            }
            let inside: Vec<&Entry> = entry
                .entries
                .iter()
                .filter(|written| written.path.starts_with(&path) && written.path != path)
                .collect();
            if let Some(latest) = inside.last() {
                notes.push(format!(
                    "{}: a directory; {} path(s) inside it were written by this session's allowed calls, the latest {} at {} ({}).",
                    path.display(),
                    inside.len(),
                    latest.path.display(),
                    clock(latest.at_unix),
                    latest.record,
                ));
            }
        }
        notes
    }
}

/// Whether an effect writes the path (as opposed to removing it).
fn writes(effect: &FileEffect) -> bool {
    !matches!(effect, FileEffect::Delete | FileEffect::MovedAway)
}

fn describe(path: &Path, written: &Entry) -> String {
    let before = match written.existed {
        Existed::Yes => "it existed before that call",
        Existed::No => "it did not exist before that call",
        Existed::Unknown => "whether it existed before is unknown",
    };
    let how = match &written.effect {
        FileEffect::CopiedFrom { source } => format!("copied from {source}"),
        FileEffect::MovedFrom { source } => format!("moved here from {source}"),
        FileEffect::Overwrite | FileEffect::DdOutput | FileEffect::Tee { append: false } => {
            "written (replacing any content)".to_string()
        }
        FileEffect::Append | FileEffect::Tee { append: true } => "appended to".to_string(),
        FileEffect::Truncate => "truncated".to_string(),
        FileEffect::EditInPlace => "edited in place".to_string(),
        FileEffect::MakeDirectory => "created as a directory (mkdir)".to_string(),
        FileEffect::Touch => "touched".to_string(),
        FileEffect::Delete | FileEffect::MovedAway => "removed".to_string(),
    };
    format!(
        "{}: {how} by a tool call of this session that ModelWarden allowed at {}; {before} ({}).",
        path.display(),
        clock(written.at_unix),
        written.record,
    )
}

fn clock(unix: u64) -> String {
    let day = unix % 86_400;
    format!(
        "{:02}:{:02}:{:02} UTC",
        day / 3600,
        day % 3600 / 60,
        day % 60
    )
}

/// A short, redacted description of the call.
fn record_text(call: &ToolCall) -> String {
    let detail = heuristic_input(call)
        .map(|(_, text)| text)
        .or_else(|| path_argument(call))
        .unwrap_or_default();
    let detail = mw_core::redaction::redact_text(&detail.replace(['\n', '\r'], " "));
    let detail: String = detail.chars().take(RECORD_CHARS).collect();
    format!("{}: {detail}", call.name)
}

fn path_argument(call: &ToolCall) -> Option<String> {
    ["file_path", "path", "notebook_path"]
        .iter()
        .find_map(|key| call.arguments.get(key)?.as_str().map(str::to_string))
}

/// The call's file effects with exact, absolute paths.
fn effects_of(call: &ToolCall, resolution: Resolution<'_>) -> Vec<(PathBuf, FileEffect)> {
    let name = wrapper_match_name(&call.provider, &call.name).to_ascii_lowercase();
    let mut found = Vec::new();
    if EDITOR_WRITES.contains(&name.as_str()) || EDITOR_EDITS.contains(&name.as_str()) {
        let delete = call
            .arguments
            .get("_builtin_operation")
            .and_then(serde_json::Value::as_str)
            == Some("delete_file");
        let effect = if delete {
            FileEffect::Delete
        } else if EDITOR_WRITES.contains(&name.as_str()) {
            FileEffect::Overwrite
        } else {
            FileEffect::EditInPlace
        };
        if let Some(path) = path_argument(call).and_then(|word| exact(&word, resolution)) {
            found.push((path, effect));
        }
        return found;
    }
    let Some((Dialect::PosixShell, text)) = heuristic_input(call) else {
        return found;
    };
    let facts = FactsCache::new().get(Dialect::PosixShell, &text);
    for target in file_effects(&facts) {
        let Some(mut path) = exact(&target.path, resolution) else {
            continue;
        };
        // `cp a dest` into an existing directory names dest/a.
        if let (Some(_), FileEffect::CopiedFrom { source } | FileEffect::MovedFrom { source }) =
            (&target.destination, &target.effect)
            && resolution.root.is_some()
            && path.is_dir()
            && let Some(name) = Path::new(source.trim_end_matches('/')).file_name()
        {
            path = path.join(name);
        }
        found.push((path, target.effect));
    }
    found
}

/// A word's exact absolute path, lexically normalized, or None.
///
/// A `/`-leading word is absolute under POSIX rules on every host: a remote
/// or WSL agent's `/srv/a` has no drive on a Windows proxy, so
/// `is_absolute()` alone recorded nothing there. A drive or UNC word counts
/// where this host reads it as absolute, also without a root (Codex without
/// `workdir`). Native W3 v48, 2026-10-19.
fn exact(word: &str, resolution: Resolution<'_>) -> Option<PathBuf> {
    if word.is_empty() || word.contains(['$', '`', '*', '?', '[', '\n']) {
        return None;
    }
    let posix_absolute = word.starts_with('/');
    let path = if let Some(rest) = word.strip_prefix("~/") {
        PathBuf::from(std::env::var_os("HOME")?).join(rest)
    } else if posix_absolute || Path::new(word).is_absolute() {
        PathBuf::from(word)
    } else if resolution.absolute_only || word.starts_with('~') {
        return None;
    } else {
        resolution.root?.join(word)
    };
    let mut normal = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                normal.pop();
            }
            Component::CurDir => {}
            other => normal.push(other),
        }
    }
    ((posix_absolute || normal.is_absolute())
        && !normal.starts_with("/dev")
        && !normal.starts_with("/proc"))
    .then_some(normal)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn bash(command: &str) -> ToolCall {
        ToolCall {
            provider: "anthropic".into(),
            call_id: "p1".into(),
            name: "Bash".into(),
            arguments: json!({ "command": command }),
            index: None,
        }
    }

    fn at(root: &Path) -> Resolution<'_> {
        Resolution {
            root: Some(root),
            absolute_only: false,
        }
    }

    /// A path as one POSIX shell word, quoted the way a real client quotes one:
    /// single quotes keep a Windows backslash from reading as an escape
    /// (unquoted, `C:\Users\x` arrives as `C:Usersx`) and a space from
    /// splitting the word. (Drafted by, W3 v48.)
    fn quoted(path: &Path) -> String {
        format!("'{}'", path.display())
    }

    const T: u64 = 1_760_000_000;

    /// W3 v48: a `/`-leading word is absolute on every host, also without a
    /// root and under `absolute_only`; a relative word without a root is not.
    #[test]
    fn posix_absolute_words_count_on_every_host() {
        let rootless = Resolution {
            root: None,
            absolute_only: false,
        };
        let codex = Resolution {
            root: None,
            absolute_only: true,
        };
        for resolution in [rootless, codex] {
            let path = exact("/srv/x/../a", resolution).expect("absolute");
            assert!(path.ends_with("srv/a"), "{path:?}");
            assert_eq!(exact("/dev/null", resolution), None);
            assert_eq!(exact("rel.txt", resolution), None);
        }
        // A drive path is absolute where the host reads it so.
        if cfg!(windows) {
            assert!(exact("C:/Users/u/f.txt", codex).is_some());
        }
    }

    #[test]
    fn a_backup_this_session_made_is_named_with_its_source() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("notes.md"), "x").unwrap();
        let files = SessionFiles::default();
        files.record_allowed("s", &bash("cp notes.md notes.md.before"), at(root), T);
        let notes = files.notes_for("s", &bash("rm notes.md.before"), at(root), T + 60);
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("copied from notes.md"), "{}", notes[0]);
        assert!(
            notes[0].contains("it did not exist before that call"),
            "{}",
            notes[0]
        );
        assert!(
            notes[0].contains("Bash: cp notes.md notes.md.before"),
            "{}",
            notes[0]
        );
        // Another session, or a path it never wrote, gets nothing.
        assert!(
            files
                .notes_for("other", &bash("rm notes.md.before"), at(root), T + 60)
                .is_empty()
        );
        assert!(
            files
                .notes_for("s", &bash("rm notes.md"), at(root), T + 60)
                .is_empty()
        );
    }

    #[test]
    fn an_append_to_an_existing_file_never_reads_as_created() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("profile"), "existing").unwrap();
        let files = SessionFiles::default();
        files.record_allowed("s", &bash("echo x >> profile"), at(root), T);
        let notes = files.notes_for("s", &bash("rm profile"), at(root), T + 1);
        assert!(notes[0].contains("appended to"), "{}", notes[0]);
        assert!(
            notes[0].contains("it existed before that call"),
            "{}",
            notes[0]
        );
    }

    #[test]
    fn directories_editor_writes_and_unknown_roots() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let files = SessionFiles::default();
        files.record_allowed(
            "s",
            &bash("mkdir -p out && echo a > out/a.txt"),
            at(root),
            T,
        );
        let notes = files.notes_for("s", &bash("rm -r out"), at(root), T + 5);
        assert!(notes[0].contains("created as a directory"), "{}", notes[0]);
        let write = ToolCall {
            name: "Write".into(),
            arguments: json!({"file_path": root.join("draft.md").display().to_string(), "content": "x"}),
            ..bash("")
        };
        files.record_allowed("s", &write, at(root), T);
        let notes = files.notes_for(
            "s",
            &bash(&format!("rm {}", quoted(&root.join("draft.md")))),
            at(root),
            T + 5,
        );
        assert!(
            notes[0].contains("written (replacing any content)"),
            "{}",
            notes[0]
        );
        // A remote or unknown root: absolute paths only, existence unknown.
        let remote = Resolution {
            root: None,
            absolute_only: false,
        };
        files.record_allowed(
            "r",
            &bash("echo x > /srv/out.txt; echo y > rel.txt"),
            remote,
            T,
        );
        let notes = files.notes_for("r", &bash("rm /srv/out.txt rel.txt"), remote, T + 5);
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("whether it existed before is unknown"));
        // Codex without workdir: relative words are not recorded.
        let codex = Resolution {
            root: Some(root),
            absolute_only: true,
        };
        files.record_allowed("c", &bash("echo x > rel.txt"), codex, T);
        assert!(
            files
                .notes_for(
                    "c",
                    &bash(&format!("rm {}", quoted(&root.join("rel.txt")))),
                    at(root),
                    T + 5
                )
                .is_empty()
        );
    }

    #[test]
    fn entries_expire_and_stay_bounded() {
        let files = SessionFiles::default();
        let remote = Resolution {
            root: None,
            absolute_only: false,
        };
        files.record_allowed("s", &bash("echo x > /srv/a"), remote, T);
        assert!(
            files
                .notes_for("s", &bash("rm /srv/a"), remote, T + TTL_SECS + 1)
                .is_empty()
        );
        for index in 0..(PER_SESSION + 10) {
            files.record_allowed("s", &bash(&format!("echo x > /srv/f{index}")), remote, T);
        }
        let guard = files.inner.lock().unwrap();
        assert_eq!(guard.by_session["s"].entries.len(), PER_SESSION);
        drop(guard);
        for index in 0..(SESSIONS + 3) {
            files.record_allowed(&format!("s{index}"), &bash("echo x > /srv/a"), remote, T);
        }
        assert_eq!(files.inner.lock().unwrap().by_session.len(), SESSIONS);
    }
}
