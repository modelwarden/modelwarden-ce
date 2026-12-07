//! review #21030 (follow-ups, Judge quality, event `6205397b`): what the
//! judge's own read is told when it asks for a folder, or for a path that is
//! not there.
//!
//! The paths an answer names are words of the call's arguments as the
//! judge's prompt masks them ([`super::executed::CommandScope::hint_text`]:
//! secret-named fields and DLP spans masked with their keys in view, then the
//! values the call surely assigns written in; review #21118), and only when
//! the prompt shows the arguments at all (`judge.include_tool_args`, Reviewer
//! #21166); never anything looked up on disk: an answer says what the call
//! names, never that a path exists or may be read. A name the call spells
//! through a variable it does not assign is named as written. Only the
//! judge's own read gets these answers; the counts and the refusal keys stay
//! as they were. The work and the answer are bounded (review #21166): the
//! text is made from at most half of [`MAX_SCAN_BYTES`] of the arguments and
//! at most [`MAX_SCAN_BYTES`] of it are read, a word cut there dropped;
//! [`MAX_ASSIGNMENTS`] assignments are kept, words over [`MAX_WORD_BYTES`]
//! skipped, and at most [`LISTED_CAP`] paths in [`MAX_LISTED_BYTES`] named,
//! counted after redaction.

use std::path::{Path, PathBuf};

use mw_core::command_facts::CdBase;

use super::JudgeFileGuard;
use crate::wrapper_client::WrapperAccessError;

/// At most this many paths in one answer, counted as they match.
const LISTED_CAP: usize = 8;
/// At most this many bytes of the call's text are scanned for path words.
const MAX_SCAN_BYTES: usize = 64 * 1024;
/// At most this many distinct assigned names are kept; a later one is
/// named as written.
const MAX_ASSIGNMENTS: usize = 64;
/// A longer word is never a path an answer names.
const MAX_WORD_BYTES: usize = 1024;
/// The list in one answer stays within this many bytes.
pub(super) const MAX_LISTED_BYTES: usize = 2048;

impl JudgeFileGuard<'_> {
    /// The answer to the judge's read of a folder: it is one, and the paths
    /// the call names in a folder of that name (`folders`: the spelling and
    /// the real folder).
    pub(super) fn folder_answer(&self, requested: &str, folders: &[&Path]) -> String {
        let named = in_folder(self.hint_text(), folders);
        if named.is_empty() {
            format!(
                "path {requested:?} is a folder, not a regular file; the call names no path in a folder of this name"
            )
        } else {
            match listed(&named, |item| self.redact_base(item)) {
                Some(list) => format!(
                    "path {requested:?} is a folder, not a regular file; the call names these paths in a folder of this name: {list}"
                ),
                None => format!(
                    "path {requested:?} is a folder, not a regular file; the call names paths in a folder of this name, too long to list once redacted"
                ),
            }
        }
    }

    /// [`Self::folder_answer`] in place of a read error's message: the judge's
    /// read of a folder in the project (review #21118), whose read failed at
    /// the open. The error's kind, and so its count, stays.
    pub(super) fn with_folder_answer(
        &self,
        requested: &str,
        folder: &Path,
        error: WrapperAccessError,
    ) -> WrapperAccessError {
        let answer = self.folder_answer(requested, &[folder]);
        match error {
            WrapperAccessError::Transport(_) => WrapperAccessError::Transport(answer),
            WrapperAccessError::Io { kind, .. } => WrapperAccessError::Io {
                kind,
                message: answer,
            },
            other => other,
        }
    }

    /// What a not-found answer to the judge's read of `candidate` ends with:
    /// the paths the call names with the same file name, or nothing. A word
    /// that provably names `candidate` itself is left out (review #21118).
    pub(super) fn missing_note(&self, candidate: &Path) -> String {
        let text = self.hint_text();
        let named = same_name(text, candidate, &|word| self.word_folder(text, word));
        listed(&named, |item| self.redact_base(item))
            .map(|list| format!("; the call names the same file name as {list}"))
            .unwrap_or_default()
    }

    /// The folder a relative `word` of the call is read from, when it can be
    /// told (review #21166): the folder of the one proved `cd X &&` the call's
    /// executions naming it run after (the guard's own per-name base), the
    /// root when they run in the starting folder, or, for a word no
    /// execution names, the root when nothing in the call moves the folder.
    /// `None` for an unproved `cd`, folders that disagree, or a word run
    /// elsewhere: its spelling is then named as written.
    fn word_folder(&self, text: &str, word: &str) -> Option<PathBuf> {
        let root = self.root.as_ref().ok()?;
        let named = self
            .command_scope
            .as_ref()
            .and_then(|scope| scope.cd.as_ref())
            .and_then(|cd| cd.of_name(word));
        match named {
            Some((CdBase::Proved(dir), _)) => Some(root.join(dir)),
            Some((CdBase::Start, false)) => Some(root.clone()),
            Some(_) => None,
            None => (!changes_folder(text)).then(|| root.clone()),
        }
    }

    /// [`Self::missing_note`] added to a read error of the judge's own read.
    pub(super) fn with_missing_note(
        &self,
        candidate: &Path,
        error: WrapperAccessError,
    ) -> WrapperAccessError {
        let note = self.missing_note(candidate);
        if note.is_empty() {
            return error;
        }
        match error {
            WrapperAccessError::Transport(message) => {
                WrapperAccessError::Transport(format!("{message}{note}"))
            }
            WrapperAccessError::Io { kind, message } => WrapperAccessError::Io {
                kind,
                message: format!("{message}{note}"),
            },
            other => other,
        }
    }

    fn hint_text(&self) -> &str {
        scanned(self.command_scope.as_ref().map_or("", |scope| {
            scope.hint_text(
                |arguments| {
                    mw_core::judge_mask::mask_judged_arguments(
                        arguments,
                        &self.redact_keys,
                        self.dlp.as_ref(),
                    )
                },
                MAX_SCAN_BYTES / 2,
            )
        }))
    }
}

/// `text` cut to its first [`MAX_SCAN_BYTES`]; a word the cut falls inside
/// is dropped whole (review #21166).
fn scanned(text: &str) -> &str {
    super::own_temp::within_words(text, MAX_SCAN_BYTES)
}

/// Whether `text` may move the shell to another folder (`cd`, `pushd`):
/// then a relative word's folder is not provable.
fn changes_folder(text: &str) -> bool {
    text.split(|ch: char| ch.is_whitespace() || matches!(ch, ';' | '&' | '|' | '(' | '`'))
        .any(|word| matches!(word, "cd" | "pushd" | "popd"))
}

/// The paths `text` names in a folder named like `folders`: an absolute word
/// below one of them first, then a word spelled through a variable, `~` or
/// relative to the call's folder whose parent folder has their name, once
/// the variables the call assigns once are written out (`D=$SP/x; … $D/f`
/// is in a folder `x`). Each is named as the call spells it.
fn in_folder(text: &str, folders: &[&Path]) -> Vec<String> {
    let name = folders.first().and_then(|folder| folder.file_name());
    let below = |path: &Path| {
        folders
            .iter()
            .any(|folder| path.starts_with(folder) && path != *folder)
    };
    let assigned = assignments(text);
    matching_words(text, |word| {
        if let Some(path) = absolute(word) {
            return below(&path);
        }
        let written = written_out(word, &assigned);
        match absolute(&written) {
            Some(path) => below(&path),
            None => {
                name.is_some() && Path::new(&written).parent().and_then(Path::file_name) == name
            }
        }
    })
}

/// The variables `text` assigns a path word exactly once (`NAME=value`, the
/// name at the start of a shell word), with that value.
fn assignments(text: &str) -> Vec<(String, String)> {
    let mut found: Vec<(String, Option<String>)> = Vec::new();
    for (at, _) in text.match_indices('=') {
        let head = &text[..at];
        let name_start = head
            .rfind(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_'))
            .map_or(0, |index| index + 1);
        let name = &head[name_start..];
        let starts_word = head[..name_start]
            .chars()
            .next_back()
            .is_none_or(|previous| {
                previous.is_whitespace() || matches!(previous, ';' | '&' | '|' | '(')
            });
        if name.is_empty() || name.starts_with(|ch: char| ch.is_ascii_digit()) || !starts_word {
            continue;
        }
        let after = &text[at + 1..];
        let end = after.find(|ch: char| !word_char(ch)).unwrap_or(after.len());
        let value: String = after[..end]
            .chars()
            .filter(|ch| !matches!(ch, '"' | '\''))
            .collect();
        let value = (value.contains('/') && value.len() <= MAX_WORD_BYTES).then_some(value);
        if let Some((_, known_value)) = found.iter_mut().find(|(known, _)| known == name) {
            // Only another value unsets it: the text holds the call once as
            // written and once with its values written in, so the same
            // assignment can be met twice.
            if *known_value != value {
                *known_value = None;
            }
        } else if found.len() < MAX_ASSIGNMENTS {
            // Past the bound a name is not kept: its uses are named as
            // written (review #21118).
            found.push((name.to_string(), value));
        }
    }
    found
        .into_iter()
        .filter_map(|(name, value)| Some((name, value?)))
        .collect()
}

/// `word` with a leading `$NAME` or `${NAME}` that `assigned` holds written
/// out, a few times over.
fn written_out(word: &str, assigned: &[(String, String)]) -> String {
    let mut word = word.to_string();
    for _ in 0..4 {
        let Some(rest) = word.strip_prefix('$') else {
            break;
        };
        let (name, tail) = match rest.strip_prefix('{') {
            Some(braced) => match braced.split_once('}') {
                Some(split) => split,
                None => break,
            },
            None => rest.split_at(
                rest.find(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_'))
                    .unwrap_or(rest.len()),
            ),
        };
        let Some((_, value)) = assigned.iter().find(|(known, _)| known == name) else {
            break;
        };
        word = format!("{value}{tail}");
    }
    word
}

/// The paths `text` names with `candidate`'s file name, other than it.
fn same_name(
    text: &str,
    candidate: &Path,
    folder_of: &dyn Fn(&str) -> Option<PathBuf>,
) -> Vec<String> {
    let Some(name) = candidate.file_name() else {
        return Vec::new();
    };
    let candidate = super::written::normal(candidate);
    let assigned = assignments(text);
    matching_words(text, |word| {
        Path::new(word).file_name() == Some(name)
            && identity(word, &assigned, folder_of).is_none_or(|path| path != candidate)
    })
}

/// The file `word` provably names, lexically (review #21118): absolute as
/// written or once an assigned variable is written out, or a plain relative
/// word joined to the folder `folder_of` gives for it (review #21166). `None`
/// when it cannot be told, never from the disk.
fn identity(
    word: &str,
    assigned: &[(String, String)],
    folder_of: &dyn Fn(&str) -> Option<PathBuf>,
) -> Option<PathBuf> {
    if let Some(path) = absolute(word) {
        return Some(path);
    }
    let written = written_out(word, assigned);
    if let Some(path) = absolute(&written) {
        return Some(path);
    }
    if written.contains(['$', '~', '{', '}']) {
        return None;
    }
    folder_of(word).map(|folder| super::written::normal(&folder.join(&written)))
}

/// The path words `keep` accepts, absolute ones first, without repeats, at
/// most [`LISTED_CAP`] of each kind.
fn matching_words(text: &str, keep: impl Fn(&str) -> bool) -> Vec<String> {
    let mut absolute_words = Vec::new();
    let mut spelled_words = Vec::new();
    for word in path_words(text) {
        let found = if absolute(&word).is_some() {
            &mut absolute_words
        } else {
            &mut spelled_words
        };
        if found.len() < LISTED_CAP && !found.contains(&word) && keep(&word) {
            found.push(word);
        }
        if absolute_words.len() >= LISTED_CAP && spelled_words.len() >= LISTED_CAP {
            break;
        }
    }
    absolute_words.extend(spelled_words);
    absolute_words.truncate(LISTED_CAP);
    absolute_words
}

/// The words of `text` that name a path: a run of path characters (quotes
/// included, then dropped: `"$D"/x` is the shell word `$D/x`) that holds a
/// `/`, has a file name and no `.` or `..` component, and starts a shell
/// word (never the tail of a `$(…)` or a backquote: `$(pwd)/x` is not `/x`).
fn path_words(text: &str) -> impl Iterator<Item = String> + '_ {
    let mut start: Option<usize> = None;
    let ends = text.char_indices().map(Some).chain(std::iter::once(None));
    ends.filter_map(move |next| {
        let (index, ch) = next.unwrap_or((text.len(), ' '));
        if next.is_some() && word_char(ch) {
            start.get_or_insert(index);
            return None;
        }
        let from = start.take()?;
        if index - from > MAX_WORD_BYTES {
            return None;
        }
        let after_substitution = text[..from]
            .chars()
            .next_back()
            .is_some_and(|previous| matches!(previous, ')' | '`'));
        if after_substitution {
            return None;
        }
        let word: String = text[from..index]
            .chars()
            .filter(|ch| !matches!(ch, '"' | '\''))
            .collect();
        let path = Path::new(&word);
        let plain = word.contains('/')
            && !word.ends_with('/')
            && path.file_name().is_some()
            && !word.split('/').any(|part| part == "." || part == "..");
        plain.then_some(word)
    })
}

/// A character of a path word as the call spells it (quotes included).
fn word_char(ch: char) -> bool {
    ch.is_alphanumeric()
        || matches!(
            ch,
            '_' | '-' | '.' | '/' | '$' | '{' | '}' | '~' | '+' | '@' | '%' | '"' | '\''
        )
}

/// The lexically normal path of an absolute word with nothing left to expand.
fn absolute(word: &str) -> Option<std::path::PathBuf> {
    (word.starts_with('/') && !word.contains(['$', '~', '{', '}']))
        .then(|| super::written::normal(Path::new(word)))
}

/// `named` as one list, each path quoted, redacted whole by `redact` (a
/// configured rule may span two items, review #21227), then, past
/// [`MAX_LISTED_BYTES`], cut after the last whole item that fits (Reviewer
/// #21240): any prefix of the redacted list shows no byte the whole list
/// masks. `named` is bounded (eight words of at most 1,024 bytes), so this is
/// one redaction of a few KiB. None when nothing (or no item) is named
/// within the bound.
fn listed(named: &[String], redact: impl Fn(&str) -> String) -> Option<String> {
    if named.is_empty() {
        return None;
    }
    let whole = named
        .iter()
        .map(|path| format!("{path:?}"))
        .collect::<Vec<_>>()
        .join(", ");
    let redacted = redact(&whole);
    if redacted.len() <= MAX_LISTED_BYTES {
        return Some(redacted);
    }
    let mut end = MAX_LISTED_BYTES;
    while !redacted.is_char_boundary(end) {
        end -= 1;
    }
    redacted[..end]
        .rfind("\", \"")
        .map(|at| redacted[..=at].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_word_starts_a_shell_word() {
        let words: Vec<String> =
            path_words("cat \"$D\"/x.service $(pwd)/y `pwd`/z ${SP}/a/b ./c ../d e/f/").collect();
        assert_eq!(words, ["$D/x.service", "${SP}/a/b"]);
    }

    #[test]
    fn absolute_words_come_first_and_the_cap_counts_matches() {
        let mut text = String::new();
        for index in 0..40 {
            text.push_str(&format!("/tmp/other/n{index} "));
        }
        text.push_str("$SP/x/x.service /tmp/s/x/x.service");
        let named = same_name(&text, Path::new("/tmp/s/x.service"), &unknown);
        assert_eq!(named, ["/tmp/s/x/x.service", "$SP/x/x.service"]);
    }

    #[test]
    fn only_a_name_assigned_once_at_a_word_start_is_written_out() {
        assert_eq!(
            assignments("D=/a/x; cat $D/f"),
            [("D".to_string(), "/a/x".to_string())]
        );
        // Not at a word start: an option's value or a word's tail.
        assert!(assignments("run --D=/a/x a/E=/b/y; cat $D/f $E/g").is_empty());
        // Assigned twice: no value is sure.
        assert!(assignments("D=/a/x; D=/b/y; cat $D/f").is_empty());
        assert!(assignments("D=/a/x; D=/b/y; D=/a/x; cat $D/f").is_empty());
        // The same assignment met again (the call as written and expanded).
        assert_eq!(
            assignments("D=/a/x; cat $D/f\nD=/a/x; cat /a/x/f"),
            [("D".to_string(), "/a/x".to_string())]
        );
        // Past the bound, a new name is not kept.
        let many: String = (0..80)
            .map(|index| format!("V{index}=/a/{index}; "))
            .collect();
        assert_eq!(assignments(&many).len(), MAX_ASSIGNMENTS);
        // A value without a `/` is no folder.
        assert!(assignments("D=x; cat $D/f").is_empty());
    }

    /// No folder can be told for a relative word.
    fn unknown(_: &str) -> Option<PathBuf> {
        None
    }

    #[test]
    fn a_missing_path_is_never_named_after_itself() {
        let text = "cat /s/x.service /t/x.service";
        assert_eq!(
            same_name(text, Path::new("/s/x.service"), &unknown),
            ["/t/x.service"]
        );
        assert_eq!(
            same_name(text, Path::new("/s/./x.service"), &unknown),
            ["/t/x.service"]
        );
    }

    #[test]
    fn a_relative_word_or_a_written_out_variable_naming_the_asked_path_is_left_out() {
        let text = "D=/s; cat $D/x.service sub/x.service /t/x.service";
        let base = |_: &str| Some(PathBuf::from("/s"));
        assert_eq!(
            same_name(text, Path::new("/s/x.service"), &base),
            ["/t/x.service", "sub/x.service"]
        );
        assert_eq!(
            same_name(text, Path::new("/s/sub/x.service"), &base),
            ["/t/x.service", "$D/x.service"]
        );
        // Without a provable folder a relative word is named.
        assert_eq!(
            same_name(text, Path::new("/s/sub/x.service"), &unknown),
            ["/t/x.service", "$D/x.service", "sub/x.service"]
        );
        assert!(changes_folder("cd /a && cat x"));
        assert!(changes_folder("ls; pushd /a"));
        assert!(!changes_folder("echo cdrom /cd/x"));
    }

    #[test]
    fn the_scan_the_words_and_the_list_are_bounded() {
        let long = format!("/a/{}", "x".repeat(MAX_WORD_BYTES));
        assert_eq!(
            path_words(&format!("cat {long} /a/b")).collect::<Vec<_>>(),
            ["/a/b"]
        );
        let names: Vec<String> = (0..8)
            .map(|index| format!("/a/{index}/{}", "y".repeat(900)))
            .collect();
        let list = listed(&names, str::to_string).unwrap();
        assert!(list.len() <= MAX_LISTED_BYTES, "{}", list.len());
        assert!(list.starts_with(&format!("{:?}", names[0])));
        assert!(
            list.ends_with(&format!("{:?}", names[1])),
            "cut after a whole item"
        );
        // review #21166, #21240: the bound holds for the list as redacted. The
        // whole list is redacted first, then cut after the last whole item
        // that fits: these two fit as written (918 bytes), not as redacted.
        let mixed = ["/a/s".to_string(), names[0].clone()];
        let grown = listed(&mixed, |text| format!("{}{text}", "z".repeat(1500))).unwrap();
        assert_eq!(grown, format!("{}{:?}", "z".repeat(1500), "/a/s"));
        // No item fits as redacted: no list.
        assert_eq!(
            listed(&mixed[..1], |text| format!("{}{text}", "z".repeat(3000))),
            None
        );
        assert_eq!(listed(&[], str::to_string), None);
        let text = format!("{} /a/far/x.service", " ".repeat(MAX_SCAN_BYTES));
        assert!(same_name(scanned(&text), Path::new("/b/x.service"), &unknown).is_empty());
        assert_eq!(
            same_name(&text, Path::new("/b/x.service"), &unknown),
            ["/a/far/x.service"]
        );
        // review #21166: a word the scan's bound cuts is dropped whole.
        let cut = format!("{}/a/far/x.service", " ".repeat(MAX_SCAN_BYTES - 6));
        assert_eq!(scanned(&cut).trim(), "");
        let whole = format!("{}/a/x /b", " ".repeat(MAX_SCAN_BYTES - 6));
        assert_eq!(scanned(&whole).trim(), "/a/x");
    }

    /// review #21166: the text is made within its bound: a long value the
    /// call uses many times is written out until the bound, never once for
    /// every use.
    #[test]
    fn the_answers_text_is_made_within_its_bound() {
        let value = format!("/a/{}", "v".repeat(1000));
        let command = format!("D={value}; {}", "cat $D/x ".repeat(2000));
        let text = super::super::own_temp::named_text_within(
            &serde_json::json!({ "command": command }),
            4096,
        );
        assert!(text.len() <= 2 * 4096 + 1, "{}", text.len());
        // The writing-out itself stops past the bound, one value over at most.
        let written = super::super::own_temp::expand_known_values(&command, 4096);
        assert!(written.len() <= 4096 + 2048, "{}", written.len());
        assert!(
            text.contains(&format!("{value}/x")),
            "positive control: written out"
        );
    }

    #[test]
    fn a_folder_holds_only_what_is_below_it() {
        let text = "cat /tmp/s/x/a /tmp/s/xy/b /tmp/s/x $SP/x/c $SP/y/d";
        let named = in_folder(text, &[Path::new("/tmp/s/x")]);
        assert_eq!(named, ["/tmp/s/x/a", "$SP/x/c"]);
    }
}
