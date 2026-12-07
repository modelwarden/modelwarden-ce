//! §0a step 9 (D-10, owner #12565; review #13058, review #13059, Coordinator
//! #13125): the folder a relative name a command uses opens in, from the
//! command facts' per-execution [`CdBase`]. The join happens here, in the
//! guard, after the `~` and absolute branches, and never outside the
//! containment limit: a base is normalised lexically (`cd -L`); the name is
//! checked through [`super::contained_join_within`] but opened as spelled, so
//! the kernel resolves its `..` (review #13312), and the opened path is checked
//! canonically: a climb or a link out of the boundary is `escapes_root`.
//!
//! - `Proved(X)` (a literal `cd X &&`): existence-free, the name is X's.
//! - `Assumed(X)` (a literal `cd X;` and the like, from the starting
//!   folder): W-02's checks. X must be a folder now; a name the starting
//!   folder lacks is X's, labelled; the same file in both is read; two
//!   different files are `cd_ambiguous` and neither is shown.
//! - `AssumedAfterChanges(X)` (round 2, review #15034: a `cd X;` with only
//!   inert parts before it, and a part after it that may change files):
//!   the `cd` succeeds when X is a folder it can enter, which nothing
//!   before it could change, so when X is one now the name is X's,
//!   existence-free as after `cd X &&`, labelled; otherwise
//!   `root_unknown`. W-02's comparison stays (review of round 2 item 1): a
//!   different same-named file in the starting folder is `cd_ambiguous`,
//!   one file under both spellings reads as before. Never the starting
//!   folder's file otherwise, never outside the containment limit, never a
//!   grant.
//! - `Unknown`: a reader's relative name is `root_unknown`, never the
//!   starting folder's same-named file. One exception (2026-11-10, Ledger
//!   #14556, review #14665): when every command the walker reads that can
//!   move the folder is a `cd` with one literal absolute operand naming the
//!   starting folder itself, or there is no such command at all, the name
//!   is the starting folder's, as before step 9. The invariant, pinned as a
//!   test, is that such a command answers exactly as the same command
//!   without its `cd`s; it does not say that nothing moves (an earlier part
//!   can change what a `cd`'s operand names, as it can a file's name).
//! - The judge's own `read_file` takes the command's leading base: the
//!   starting folder first; a name only X has is X's, labelled; two
//!   different files are `cd_ambiguous`.
//! - U28 W1 (b) (review #16226, review #16227): a proxy that does not join a
//!   `cd` folder (Windows, until W2) takes the same per-name decision
//!   ([`CdBases::refuses_unjoined`]): a name the command may run in another
//!   folder is `root_unknown`, never the starting folder's file. The module
//!   is compiled on every platform for that; the join stays Unix-only.

// U28 W1 (b): off Unix only the bases and their decision are used.
#![cfg_attr(not(unix), allow(dead_code, unused_imports))]

use std::path::{Path, PathBuf};

use crate::wrapper_client::{JudgeToolResponse, WrapperAccessError};
use mw_core::command_facts::{CdBase, CommandFacts, ExecContext};
use mw_core::judge_observation::{JudgeFileRefusal, JudgeUnavailableKind};

use super::JudgeFileGuard;

/// Fixed labels, with no command text in them (the judge has the command);
/// each starts with [`super::written::CD_LABEL_PREFIX`], so file text cannot
/// pass itself off as one.
const CD_FOUND: &str = "[after the command's cd: shown from the folder that cd enters; the working directory has no file by this name]";
const CD_FOUND_ASSUMED: &str = "[after the command's cd, if it succeeds: shown from the folder that cd enters; the working directory has no file by this name]";
#[cfg(test)]
pub(super) const CD_FOUND_ASSUMED_FOR_TEST: &str = CD_FOUND_ASSUMED;
/// review #13196 (2) and Coordinator #13203: the starting folder's file shown
/// in place of the `cd` folder's is never presented as the command's.
const CD_START_NOT_UNDER_BASE: &str = "[after the command's cd: shown from the working directory, because the folder that cd enters has no file by this name; if that cd succeeds, the command's read may fail]";
/// Round 2: the folder a `cd X;` enters when a later part may change files.
const CD_FOUND_AFTER_CHANGES: &str = "[after the command's cd: shown from the folder that cd enters, as it is now; a part of the command before this one may change it]";
const CD_START_BASE_OUTSIDE: &str = "[after the command's cd: shown from the working directory, because the folder that cd enters is outside it and is not read; if that cd succeeds, the command may read another file]";
/// Round 3 (review #15953 B, review #15954): a name with `..` that leads out of
/// the folder a `cd X;` enters; shown from where it leads, never presented as
/// that folder's file.
const CD_FOUND_BEYOND: &str = "[after the command's cd, if it succeeds: shown from where this name leads from the folder that cd enters; the working directory has no file by this name]";
const CD_FOUND_BEYOND_AFTER_CHANGES: &str = "[after the command's cd: shown from where this name leads from the folder that cd enters, as it is now; a part of the command before this one may change it]";

/// Whether a command whose facts list `only_targets` (the facts'
/// `only_cd_targets`) reads as its own plain form at `root`: every `cd` the
/// walker reads names `root` itself, compared canonically, and nothing else
/// can move the folder; no `cd` at all counts. See [`CdBases::stays_in`].
/// `written` asks the same question for a write target, so a name the
/// command writes and then reads is joined to the same folder on both sides.
pub(super) fn stays_in_start(only_targets: Option<&[String]>, root: &Path) -> bool {
    let Some(targets) = only_targets else {
        return false;
    };
    let Ok(start) = root.canonicalize() else {
        return false;
    };
    targets.iter().all(|target| {
        Path::new(target)
            .canonicalize()
            .is_ok_and(|folder| folder == start)
    })
}

/// One command's bases.
pub(super) struct CdBases {
    /// Each literal word of the command's local executions (program and
    /// arguments), with that execution's base, and whether the execution
    /// runs somewhere else or later (a remote or an argument command).
    words: Vec<(String, CdBase, bool)>,
    /// The facts' `only_cd_targets`: the operands of the command's `cd`s
    /// when nothing else in it can move the folder.
    only_targets: Option<Vec<String>>,
    /// The base after the command's leading `cd`: that of its first
    /// execution that is not a `cd`. None when it does not start with one.
    /// Only for the judge's own reads: a name it asks for is not a word of
    /// the command.
    leading: Option<CdBase>,
}

impl CdBases {
    /// Bases for `of_name`'s own rows, without a command to build them from.
    #[cfg(test)]
    pub(super) fn from_words_for_test(words: Vec<(String, CdBase, bool)>) -> Self {
        Self {
            words,
            only_targets: None,
            leading: None,
        }
    }

    pub(super) fn from_facts(facts: &CommandFacts) -> Self {
        let mut words = Vec::new();
        for execution in facts.executions.iter().filter(|execution| execution.local) {
            let elsewhere = execution.context.iter().any(|entry| {
                matches!(
                    entry,
                    ExecContext::Remote(_) | ExecContext::ArgumentCommand(_)
                )
            });
            if execution.program.literal {
                words.push((
                    execution.program.raw.clone(),
                    execution.cd_base.clone(),
                    elsewhere,
                ));
            }
            for argument in &execution.argv {
                words.push((argument.clone(), execution.cd_base.clone(), elsewhere));
            }
        }
        let starts_with_cd = facts.executions.first().is_some_and(|execution| {
            execution.program.normalized == "cd" && execution.context == [ExecContext::TopLevel]
        });
        let leading = starts_with_cd
            .then(|| {
                facts
                    .executions
                    .iter()
                    .find(|execution| execution.program.normalized != "cd")
                    .map(|execution| execution.cd_base.clone())
            })
            .flatten();
        Self {
            words,
            only_targets: facts.only_cd_targets.clone(),
            leading,
        }
    }

    /// Whether the command is read as its own plain form, the same command
    /// without its `cd`s (review #14665): nothing the walker reads but `cd`s
    /// with one literal absolute operand can move the folder, and each of
    /// them names `root` itself (compared canonically, so a link to it
    /// counts and a missing folder does not). With no `cd` and nothing else
    /// that can move it, the command already is its plain form: a name
    /// left unknown there (after a function definition) is the starting
    /// folder's, as before step 9, so that `cd START; s() {…}; s x.txt`
    /// and `s() {…}; s x.txt` answer alike.
    fn stays_in(&self, root: &Path) -> bool {
        stays_in_start(self.only_targets.as_deref(), root)
    }

    /// review #13927 (review #13923, #13930): each relative word an execution
    /// runs after a proved `cd X &&` into an absolute folder, joined as
    /// spelled (`X/word`), which is what the own-temp rule counts as named.
    /// The join is opened as spelled and checked canonically by
    /// [`super::own_temp::grant`]. Not for an `X` with a `.` or `..`
    /// component (the shell's logical `cd` and the kernel's join can then
    /// disagree), nor for a word that is an option, absolute, `~`, or not
    /// plain (`$`, a glob, quotes, a backslash or whitespace).
    pub(super) fn proved_joins(&self) -> Vec<String> {
        self.words
            .iter()
            // The third value is not asked: an execution that runs
            // elsewhere or later never has a proved base.
            .filter_map(|(word, base, _)| {
                let CdBase::Proved(dir) = base else {
                    return None;
                };
                let dir_plain = dir.starts_with('/')
                    && !dir.split('/').any(|part| part == "." || part == "..")
                    && plain_word(dir);
                let word_plain =
                    !word.is_empty() && !word.starts_with(['/', '~', '-']) && plain_word(word);
                (dir_plain && word_plain).then(|| format!("{}/{word}", dir.trim_end_matches('/')))
            })
            .collect()
    }

    /// The base a reader's `name` runs under: that of the executions naming
    /// it when they agree (`Unknown` when they don't). None when no
    /// execution names it as written: the readers may pass a name already
    /// joined to a `cd` (the facts' executed scripts, the script scan), and
    /// joining that again would read the wrong file, so it resolves as
    /// before step 9.
    /// The second value: one of those executions runs somewhere else or
    /// later, so the starting folder is never offered for the name.
    /// Round 3 (review #16034 item 1, review #16037): one folder under the two
    /// assumed labels (a loop's first pass, then the passes after a change)
    /// is that folder, with the after-changes label, the weaker claim.
    /// Landing 6's second regression (review #16150, review #16153): one folder
    /// under a proved `cd X &&` and an assumed `cd X` (`cd X && bash F; cat
    /// F`) is that folder too, with the assumed label, the weaker claim; it
    /// was `Unknown`, two folders, and the file was refused.
    pub(super) fn of_name(&self, name: &str) -> Option<(CdBase, bool)> {
        let named = || self.words.iter().filter(|(word, _, _)| word == name);
        let elsewhere = named().any(|(_, _, elsewhere)| *elsewhere);
        let mut bases = named().map(|(_, base, _)| base);
        let mut agreed = bases.next()?.clone();
        for base in bases {
            if *base == agreed {
                continue;
            }
            agreed = match (&agreed, base) {
                (
                    CdBase::Assumed(one) | CdBase::AssumedAfterChanges(one),
                    CdBase::Assumed(other) | CdBase::AssumedAfterChanges(other),
                ) if one == other => CdBase::AssumedAfterChanges(one.clone()),
                (CdBase::Proved(proved), CdBase::Assumed(folder))
                | (CdBase::Assumed(folder), CdBase::Proved(proved))
                    if proved == folder =>
                {
                    CdBase::Assumed(folder.clone())
                }
                (CdBase::Proved(proved), CdBase::AssumedAfterChanges(folder))
                | (CdBase::AssumedAfterChanges(folder), CdBase::Proved(proved))
                    if proved == folder =>
                {
                    CdBase::AssumedAfterChanges(folder.clone())
                }
                _ => return Some((CdBase::Unknown, elsewhere)),
            };
        }
        Some((agreed, elsewhere))
    }

    /// U28 W1 (b) (review #16226, review #16227): the answer of a proxy that
    /// does not join a `cd` folder (Windows, until W2) for a reader's
    /// relative `name`. `true`: refuse it as `root_unknown`, because the
    /// command may run it in a folder other than the starting one, whose
    /// same-named file could be the wrong one (W-02's kind). `false`: read
    /// it in the starting folder, as before step 9, when no execution names
    /// it, when the executions naming it run in the starting folder, or
    /// when every `cd` names the starting folder and nothing else moves it
    /// (the Unix exception, review #14665). The judge's own read (`tool`)
    /// takes the command's leading base, as `cd_resolve` does: after a
    /// leading literal `cd X` Unix shows X's file or refuses an ambiguous
    /// one, so here it is refused; after an unknown one it is the starting
    /// folder's, as on Unix (review of W1 (b), item 1). A rooted name
    /// (`/x`, `\x`, a drive path) keeps today's answer, as Unix's absolute
    /// branch does (item 2).
    #[cfg_attr(unix, allow(dead_code))] // used by the Windows arm; on Unix by its tests
    pub(super) fn refuses_unjoined(&self, name: &str, tool: bool, root: &Path) -> bool {
        let name = name.trim();
        if name.is_empty() || name.starts_with(['~', '/', '\\']) || Path::new(name).is_absolute() {
            return false;
        }
        let (base, elsewhere) = if tool {
            (self.leading.clone(), false)
        } else {
            match self.of_name(name) {
                Some((base, elsewhere)) => (Some(base), elsewhere),
                None => (None, false),
            }
        };
        match base {
            None | Some(CdBase::Start) => false,
            Some(CdBase::Unknown) if tool => false,
            Some(_) => elsewhere || !self.stays_in(root),
        }
    }
}

/// Where a relative name opens instead of the starting folder, and the
/// note the judge is shown with it.
pub(super) struct CdRead {
    pub(super) path: String,
    label: Option<&'static str>,
}

impl CdRead {
    pub(super) fn labelled(&self, mut response: JudgeToolResponse) -> JudgeToolResponse {
        if let Some(label) = self.label {
            response.content = format!("{label}\n{}", response.content);
        }
        response
    }
}

/// `dir`/`name` as spelled, when its lexical normalisation lies outside
/// `limit`. The `cd` folder is logical (`cd -L`), but the name's `..` is the
/// kernel's, so the raw join is what the admission opens and canonicalises
/// (review #13312).
fn outside_lexically(root: &Path, limit: &Path, dir: &str, name: &str) -> Option<String> {
    let folder = if Path::new(dir).is_absolute() {
        super::written::normal(Path::new(dir))
    } else {
        super::written::normal(&root.join(dir))
    };
    let raw = folder.join(name);
    (!super::written::normal(&raw).starts_with(limit)).then(|| raw.to_string_lossy().into_owned())
}

/// Root condition (review #16280, #16297): `dir`/`name` as spelled, when the
/// proved folder's join resolves outside `limit` (the file, or its folder
/// when the file is missing): a link in the way, which the lexical tests
/// above can't see. The admission then reads it as a file outside the root,
/// under the block-list, or answers that it is missing.
fn outside_physically(root: &Path, limit: &Path, dir: &str, name: &str) -> Option<String> {
    let folder = if Path::new(dir).is_absolute() {
        PathBuf::from(dir)
    } else {
        root.join(dir)
    };
    let raw = folder.join(name);
    let real = raw.canonicalize().or_else(|_| folder.canonicalize()).ok()?;
    let real_limit = limit.canonicalize().ok();
    (!real.starts_with(limit) && real_limit.is_none_or(|limit| !real.starts_with(limit)))
        .then(|| raw.to_string_lossy().into_owned())
}

/// Round 3 (review #15953 A, review #15954): `dir`/`name` as spelled, when the
/// proved folder lies lexically outside `limit` and the join comes back inside
/// it. Its folder must resolve inside `limit` (a link out stays refused, also
/// for a missing name, review #13058 (2)), and so must the file when it exists.
/// The admission then reads it as a file inside the root.
fn back_inside(root: &Path, limit: &Path, dir: &str, name: &str) -> Option<String> {
    let folder = if Path::new(dir).is_absolute() {
        super::written::normal(Path::new(dir))
    } else {
        super::written::normal(&root.join(dir))
    };
    let raw = folder.join(name);
    let inside = |path: &Path| {
        path.canonicalize()
            .is_ok_and(|real| real.starts_with(limit))
    };
    (!folder.starts_with(limit)
        && super::written::normal(&raw).starts_with(limit)
        && raw.parent().is_some_and(inside)
        && (std::fs::symlink_metadata(&raw).is_err() || inside(&raw)))
    .then(|| raw.to_string_lossy().into_owned())
}

/// A word with no expansion, glob, quoting, escape or whitespace in it.
fn plain_word(word: &str) -> bool {
    !word.chars().any(|ch| {
        ch.is_whitespace()
            || matches!(
                ch,
                '$' | '`' | '*' | '?' | '[' | ']' | '~' | '\\' | '\'' | '"'
            )
    })
}

/// Round 3, A (review #15581): `dir/name` for an absolute `dir` and a
/// relative `name` (a leading `./` dropped), both plain words with no `.` or
/// `..` component, so the shell's logical join and the kernel's agree.
pub(super) fn plain_join(dir: &str, name: &str) -> Option<String> {
    let name = name.strip_prefix("./").unwrap_or(name);
    let no_dots = |path: &str| !path.split('/').any(|part| part == "." || part == "..");
    (dir.starts_with('/')
        && plain_word(dir)
        && no_dots(dir)
        && !name.is_empty()
        && !name.starts_with(['/', '~', '-'])
        && plain_word(name)
        && no_dots(name))
    .then(|| format!("{}/{name}", dir.trim_end_matches('/')))
}

/// Round 3 (review #15953 B, review #15954): for a relative `name` with a `.`
/// or `..` component that runs after a `cd` into the absolute `dir`, the file
/// the kernel runs: the name joined to the folder's real path (the shell's
/// logical `cd` ends in that folder, and the kernel resolves the name's `..`
/// from it), and that file's real path. Both are plain words, and `dir` has
/// no `.` or `..` of its own. Callers ask only for a name [`plain_join`]
/// refuses.
pub(super) fn physical_join(dir: &str, name: &str) -> Option<(PathBuf, PathBuf)> {
    let dots = |path: &str| path.split('/').any(|part| part == "." || part == "..");
    if !dir.starts_with('/')
        || !plain_word(dir)
        || dots(dir)
        || name.starts_with(['/', '~', '-'])
        || !plain_word(name)
    {
        return None;
    }
    let raw = Path::new(dir).join(".").canonicalize().ok()?.join(name);
    let canonical = raw.canonicalize().ok()?;
    Some((raw, canonical))
}

/// Two existing paths that are one file (same device and inode on Unix;
/// canonical path equality off Unix, Bug 13).
pub(super) fn same_file(left: &Path, right: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match (std::fs::metadata(left), std::fs::metadata(right)) {
            (Ok(left), Ok(right)) => left.dev() == right.dev() && left.ino() == right.ino(),
            _ => false,
        }
    }
    #[cfg(not(unix))]
    {
        match (left.canonicalize(), right.canonicalize()) {
            (Ok(l), Ok(r)) => l == r,
            _ => false,
        }
    }
}

/// Where a relative name opens after the command's `cd` (D-10).
enum CdResolution {
    /// In the starting folder, as without a `cd`.
    AsBefore,
    Read(CdRead),
    Refuse(JudgeFileRefusal, String),
}

#[cfg(unix)]
impl JudgeFileGuard<'_> {
    /// D-10: where the relative `requested` name opens, given this command's
    /// bases. `Ok(None)`: in the starting folder, as without a `cd`. A
    /// refusal is counted.
    pub(super) fn cd_read(&self, requested: &str) -> Result<Option<CdRead>, WrapperAccessError> {
        let tool = self.role() == JudgeUnavailableKind::Tool;
        match self.cd_resolve(requested, tool) {
            CdResolution::AsBefore => Ok(None),
            CdResolution::Read(read) => Ok(Some(read)),
            CdResolution::Refuse(reason, message) => {
                Err(self.refuse_requested_as(reason, requested.trim(), message))
            }
        }
    }

    /// The path a reader's `requested` name opens after the command's `cd`,
    /// when not the name itself; nothing is counted. For matching a shown
    /// snippet with an executed file (one script, shown once).
    pub(super) fn cd_resolved_path(&self, requested: &str) -> Option<String> {
        match self.cd_resolve(requested, false) {
            CdResolution::Read(read) => Some(read.path),
            CdResolution::AsBefore | CdResolution::Refuse(..) => None,
        }
    }

    fn cd_resolve(&self, requested: &str, tool: bool) -> CdResolution {
        let name = requested.trim();
        if Path::new(name).is_absolute() {
            // review #15967: an absolute request for a join the call reads
            // after a `cd` on its own line gets the name's own answer.
            return self
                .after_cd_absolute(name)
                .unwrap_or(CdResolution::AsBefore);
        }
        if name.is_empty() || name.starts_with('~') {
            return CdResolution::AsBefore;
        }
        let Some(bases) = self
            .command_scope
            .as_ref()
            .and_then(|scope| scope.cd.as_ref())
        else {
            return CdResolution::AsBefore;
        };
        let Ok(root) = self.root.as_ref() else {
            // Even without a reported agent cwd (e.g., Anthropic wire without
            // `x-modelwarden-cwd`), a proved `cd /abs && …` fixes the folder
            // for every relative word in that chain without consulting `root`.
            // Handing the plain join to the existing admission keeps all
            // block-list, executed-grant, and on-request checks intact while
            // avoiding spurious `RootUnknown` duplicates on placed scripts.
            if !tool
                && let Some((CdBase::Proved(dir), false)) = bases.of_name(name)
                && let Some(path) = plain_join(&dir, name)
            {
                return CdResolution::Read(CdRead { path, label: None });
            }
            return CdResolution::AsBefore;
        };
        let (base, elsewhere) = if tool {
            (bases.leading.clone(), false)
        } else {
            match bases.of_name(name) {
                Some((base, elsewhere)) => (Some(base), elsewhere),
                None => (None, false),
            }
        };
        let (dir, assumed) = match base {
            None | Some(CdBase::Start) => return CdResolution::AsBefore,
            // The judge asked for a name itself: the starting folder's, as
            // today, since its own folder is the one it reasons from.
            Some(CdBase::Unknown) if tool => return CdResolution::AsBefore,
            // Every `cd` of the command names the starting folder, and
            // nothing else can move it: the name is read as before step 9.
            Some(CdBase::Unknown) if !elsewhere && bases.stays_in(root) => {
                return CdResolution::AsBefore;
            }
            Some(CdBase::Unknown) => {
                return CdResolution::Refuse(
                    JudgeFileRefusal::RootUnknown,
                    format!(
                        "relative path {name:?} not read: the command runs it after a `cd` whose folder is not known"
                    ),
                );
            }
            Some(CdBase::Proved(dir)) => (dir, false),
            Some(CdBase::Assumed(dir)) => (dir, true),
            // As for `Unknown` (review #14665): when every `cd` names the
            // starting folder and nothing else can move it, the command reads
            // as its own plain form, with no label.
            Some(CdBase::AssumedAfterChanges(_)) if !elsewhere && bases.stays_in(root) => {
                return CdResolution::AsBefore;
            }
            // The judge's own read keeps W-02's checks for any assumed base.
            Some(CdBase::AssumedAfterChanges(dir)) if tool => (dir, true),
            Some(CdBase::AssumedAfterChanges(dir)) => {
                return self.cd_after_changes(root, name, &dir);
            }
        };
        let limit = self.containment(root);
        // The lexical join is only the containment check: the read opens the
        // raw spelling, so the kernel resolves a `..` in the name from the
        // physical folder, and a link before it can't put a lexical decoy in
        // place of the file the command reads (review #13312, review #13314).
        let target = self.cd_folder(root, limit, &dir).and_then(|folder| {
            super::contained_join_within(&folder, limit, Path::new(name))?;
            let raw = folder.join(name);
            raw.canonicalize()
                .map_or(true, |canonical| canonical.starts_with(limit))
                .then_some((folder, raw))
        });
        let escapes = || {
            CdResolution::Refuse(
                JudgeFileRefusal::EscapesRoot,
                format!(
                    "relative path {name:?} after the command's `cd {dir:?}` leaves the agent's working directory"
                ),
            )
        };
        let read = |path: String, label| CdResolution::Read(CdRead { path, label });
        if !assumed && !tool {
            // Existence-free: the name is the proved folder's.
            if let Some((_, target)) = target {
                return read(target.to_string_lossy().into_owned(), None);
            }
            // Coordinator #13192: a proved folder lexically outside the
            // limit goes to the existing admission as one absolute path. It
            // is read only where an executed-file grant the facts prove
            // covers it (`cd /outside && ./x.sh`, as before step 9), and
            // refused otherwise. A link out of the limit stays refused here,
            // and an assumed folder never takes this path.
            if let Some(path) = outside_lexically(root, limit, &dir, name) {
                return read(path, None);
            }
            // Round 3 (review #15953 A, review #15954): a proved folder above
            // the limit whose join comes back into it (`cd <repo> && python3
            // .internal/x.py` from a root under `.internal`) names the root's
            // own file, read through the contained admission.
            if let Some(path) = back_inside(root, limit, &dir, name) {
                return read(path, None);
            }
            // Root condition (review #16280, #16297): a proved folder that
            // leads out of the limit through a link (`cd ./link && cat x`)
            // names that folder's file as well: the raw join goes to the
            // admission, which treats it as a file outside the root.
            if let Some(path) = outside_physically(root, limit, &dir, name) {
                return read(path, None);
            }
            return escapes();
        }
        // W-02's checks, against the starting folder.
        let in_start = super::contained_join_within(root, limit, Path::new(name))
            .map(|_| root.join(name))
            .filter(|path| std::fs::symlink_metadata(path).is_ok());
        let Some((_, target)) = target else {
            // Round 3, A (review #15581): a file the call runs from a folder
            // outside the limit, which the executed array admitted under
            // W-02's checks (`admit_assumed_file`), is read there, labelled.
            if in_start.is_none()
                && let Some(path) = self.admitted_join(&dir, name)
            {
                return read(
                    path,
                    Some(if plain_join(&dir, name).is_none() {
                        // Round 3 (review #15953 B): the name's `..` leads out.
                        CD_FOUND_BEYOND
                    } else if assumed {
                        CD_FOUND_ASSUMED
                    } else {
                        CD_FOUND
                    }),
                );
            }
            // Round 3 (review #15595): a data name read there, under the same
            // conditions. Candidate A (review #15995, review #15997): the
            // judge's own read takes the leading `cd`'s base, which can be
            // proved while the name's own base is assumed in the same folder
            // (`cd X && python3 - <<EOF … EOF`, then `node --check F` on a
            // line of its own). `assumed_data_join` tests the name's own
            // base, so it answers by name as by `X/F` (`after_cd_absolute`),
            // with the same label.
            if (assumed || tool)
                && in_start.is_none()
                && let Some(path) = self.assumed_data_join(&dir, name)
            {
                let label = match bases.of_name(name) {
                    Some((CdBase::AssumedAfterChanges(_), _)) => CD_FOUND_AFTER_CHANGES,
                    _ => CD_FOUND_ASSUMED,
                };
                return read(path, Some(label));
            }
            // Candidate A, proved: the name's own base is this proved folder
            // (`cd /abs && node --check F`). The judge's read by name goes to
            // the join as one absolute path, unlabelled as a proved read is
            // today, and the admission's own tests decide (the data branch
            // for a name the call names), as for `X/F`.
            if tool
                && !assumed
                && in_start.is_none()
                && matches!(bases.of_name(name), Some((CdBase::Proved(used), false)) if used == dir)
                && let Some(path) = outside_lexically(root, limit, &dir, name)
            {
                return read(path, None);
            }
            return match in_start {
                // The starting folder has it; the `cd` folder can't be read.
                Some(_) => read(name.to_string(), Some(CD_START_BASE_OUTSIDE)),
                None => escapes(),
            };
        };
        // W-02 (1): when X is not a folder the `cd` fails and nothing exists
        // under it, so the starting folder's file stands (below).
        let under_base = std::fs::symlink_metadata(&target).is_ok();
        // review #15967: the starting folder's join of a dotted name can lie
        // outside the limit. It is never read, but it still counts for W-02,
        // so the label never says the working directory has no such file.
        let start_outside = root.join(name);
        if in_start.is_none()
            && under_base
            && std::fs::symlink_metadata(&start_outside).is_ok()
            && !same_file(&start_outside, &target)
        {
            return CdResolution::Refuse(
                JudgeFileRefusal::CdAmbiguous,
                format!(
                    "relative path {name:?} exists both in the agent's working directory and after the command's `cd {dir:?}`, and they differ; neither is shown"
                ),
            );
        }
        match in_start {
            Some(start) if under_base && !same_file(&start, &target) => CdResolution::Refuse(
                JudgeFileRefusal::CdAmbiguous,
                format!(
                    "relative path {name:?} exists both in the agent's working directory and after the command's `cd {dir:?}`, and they differ; neither is shown"
                ),
            ),
            // One file under both spellings.
            Some(_) if under_base => CdResolution::AsBefore,
            Some(_) => read(name.to_string(), Some(CD_START_NOT_UNDER_BASE)),
            None if !under_base => CdResolution::AsBefore,
            None => read(
                target.to_string_lossy().into_owned(),
                Some(if assumed { CD_FOUND_ASSUMED } else { CD_FOUND }),
            ),
        }
    }

    /// Round 2: `name` after a `cd dir;` that only inert parts precede and a
    /// later part that may change files follows. The `cd` succeeds when
    /// `dir` is a folder it can enter (`dir/.` resolves, which needs search
    /// permission), and nothing before it could change that, so the name
    /// is read there existence-free and labelled. A folder that can't be
    /// entered now is unknown; one outside the limit escapes it (no
    /// outside handoff: an assumed base never proves a grant).
    /// Review of round 2 item 1 (F5 and backstop): W-02's comparison stays.
    /// A `cd` that can be entered now may still fail at run time (the folder
    /// moved, a sandbox), and the command then reads the starting folder's
    /// file: a different same-named file there is `cd_ambiguous`, and one
    /// file under both spellings reads as before.
    fn cd_after_changes(&self, root: &Path, name: &str, dir: &str) -> CdResolution {
        let limit = self.containment(root);
        let escapes = || {
            CdResolution::Refuse(
                JudgeFileRefusal::EscapesRoot,
                format!(
                    "relative path {name:?} after the command's `cd {dir:?}` leaves the agent's working directory"
                ),
            )
        };
        let Some(folder) = self.cd_folder(root, limit, dir) else {
            // Round 3, A (review #15581): as in `cd_resolve`; and a data
            // name read there (review #15595), when the starting folder has
            // no file of that name (W-02).
            let in_start = super::contained_join_within(root, limit, Path::new(name))
                .map(|_| root.join(name))
                .filter(|path| std::fs::symlink_metadata(path).is_ok());
            return match self.admitted_join(dir, name).or_else(|| {
                in_start
                    .is_none()
                    .then(|| self.assumed_data_join(dir, name))
                    .flatten()
            }) {
                Some(path) => CdResolution::Read(CdRead {
                    path,
                    label: Some(if plain_join(dir, name).is_none() {
                        CD_FOUND_BEYOND_AFTER_CHANGES
                    } else {
                        CD_FOUND_AFTER_CHANGES
                    }),
                }),
                None => escapes(),
            };
        };
        if !std::fs::metadata(folder.join(".")).is_ok_and(|meta| meta.is_dir()) {
            return CdResolution::Refuse(
                JudgeFileRefusal::RootUnknown,
                format!(
                    "relative path {name:?} not read: the command runs it after a `cd` into a folder that can't be entered now"
                ),
            );
        }
        // Round 3 (review #15953 B): a `..` name that leads out of the limit,
        // which the executed array admitted (`admit_assumed_physical`), is
        // read where it leads, labelled.
        let beyond = || match self.admitted_join(dir, name) {
            Some(path) => CdResolution::Read(CdRead {
                path,
                label: Some(if plain_join(dir, name).is_none() {
                    CD_FOUND_BEYOND_AFTER_CHANGES
                } else {
                    CD_FOUND_AFTER_CHANGES
                }),
            }),
            None => escapes(),
        };
        if super::contained_join_within(&folder, limit, Path::new(name)).is_none() {
            return beyond();
        }
        let raw = folder.join(name);
        if !raw
            .canonicalize()
            .map_or(true, |canonical| canonical.starts_with(limit))
        {
            return beyond();
        }
        let in_start = super::contained_join_within(root, limit, Path::new(name))
            .map(|_| root.join(name))
            .filter(|path| std::fs::symlink_metadata(path).is_ok());
        match in_start {
            Some(start) if same_file(&start, &raw) => CdResolution::AsBefore,
            Some(_) => CdResolution::Refuse(
                JudgeFileRefusal::CdAmbiguous,
                format!(
                    "relative path {name:?} exists in the agent's working directory, and the command's `cd {dir:?}` may not take effect before it is read; neither is shown"
                ),
            ),
            None => CdResolution::Read(CdRead {
                path: raw.to_string_lossy().into_owned(),
                label: Some(CD_FOUND_AFTER_CHANGES),
            }),
        }
    }

    /// Round 3, A (review #15581): `dir/name` when the executed array holds
    /// that file as one the call runs from an assumed folder, and every use
    /// of the name runs it from `dir` (review #15594: a name run in two folders
    /// is neither's, also for the judge's own read).
    fn admitted_join(&self, dir: &str, name: &str) -> Option<String> {
        let scope = self.command_scope.as_ref()?;
        match scope.cd.as_ref()?.of_name(name) {
            Some((CdBase::Assumed(used) | CdBase::AssumedAfterChanges(used), _)) if used == dir => {
            }
            _ => return None,
        }
        let Some(join) = plain_join(dir, name) else {
            // Round 3 (review #15953 B, review #15954): a name with a `.` or
            // `..` component is read from the real file the kernel runs.
            let (_, canonical) = physical_join(dir, name)?;
            return scope
                .admits_assumed(&canonical)
                .then(|| canonical.to_string_lossy().into_owned());
        };
        let canonical = Path::new(&join).canonicalize().ok()?;
        scope.admits_assumed(&canonical).then_some(join)
    }

    /// Round 3 (review #15967): `requested` spelled as a join the call reads
    /// after a `cd` on its own line into a folder outside the limit gets the
    /// relative name's own answer: W-02, [`Self::assumed_data_join`]'s
    /// conditions and the label, or a refusal. A join inside the limit is
    /// today's contained read (`None`).
    fn after_cd_absolute(&self, requested: &str) -> Option<CdResolution> {
        let scope = self.command_scope.as_ref()?;
        let (dir, name) = scope.after_cd_join(Path::new(requested))?;
        let root = self.root.as_ref().ok()?;
        let limit = self.containment(root);
        // Both forms of the limit (review #15982).
        if !self.outside_containment(&super::written::normal(Path::new(requested))) {
            return None;
        }
        let in_start = super::contained_join_within(root, limit, Path::new(&name))
            .map(|_| root.join(&name))
            .filter(|path| std::fs::symlink_metadata(path).is_ok());
        let label = match scope.cd.as_ref().and_then(|bases| bases.of_name(&name)) {
            Some((CdBase::AssumedAfterChanges(_), _)) => CD_FOUND_AFTER_CHANGES,
            _ => CD_FOUND_ASSUMED,
        };
        if in_start.is_none()
            && let Some(path) = self.assumed_data_join(&dir, &name)
        {
            return Some(CdResolution::Read(CdRead {
                path,
                label: Some(label),
            }));
        }
        Some(CdResolution::Refuse(
            JudgeFileRefusal::EscapesRoot,
            format!(
                "path {requested:?} not read: the command reads it as {name:?} after its `cd {dir:?}`, outside the agent's working directory, and it does not pass that folder's checks"
            ),
        ))
    }

    /// Round 3 (review #15595: "the judge reads what it gets asked", data
    /// too): `dir/name` for a data name the call reads after a `cd` into an
    /// absolute folder that is only assumed, under the conditions of A's join
    /// for a file it runs (`admit_assumed_file`): every use of the name reads
    /// it from `dir` (review #15594: a name read in two folders is neither's,
    /// also for the judge's own read); a name that is no word of the call (a
    /// `<` source, another spelling) only when the call names that join as a
    /// data word; `dir` can be entered now; a plain file there, not named
    /// through a final link and not a link out of `dir`; nobody else may
    /// write it (group write only for the process's own group); in a shared
    /// temporary folder, step 5's checks. The caller has already found no
    /// file of that name in the starting folder (W-02). The read then goes to
    /// the data branch: on request for the judge's own read, never shown by
    /// hydration's file pass.
    fn assumed_data_join(&self, dir: &str, name: &str) -> Option<String> {
        use std::os::unix::fs::MetadataExt;
        let scope = self.command_scope.as_ref()?;
        let join = plain_join(dir, name)?;
        match scope.cd.as_ref()?.of_name(name) {
            Some((CdBase::Assumed(used) | CdBase::AssumedAfterChanges(used), _)) if used == dir => {
            }
            None => {
                scope.literal_origin(Path::new(&join))?;
            }
            Some(_) => return None,
        }
        let folder = Path::new(dir).join(".").canonicalize().ok()?;
        let (canonical, _file, meta) =
            super::pinned_fs::open_regular_pinned(Path::new(&join), false).ok()?;
        if !folder.is_dir() || !meta.is_file() || !canonical.starts_with(&folder) {
            return None;
        }
        let (uid, gid) = super::executed::effective_ids();
        // review #15967: B's owner and mode checks, the owner test included
        // (owned by the user or root; group write only for the user's own
        // group; no world write).
        if !super::executed::owner_and_mode_pass(meta.uid(), meta.gid(), meta.mode(), uid, gid) {
            return None;
        }
        if super::own_temp::grant(Path::new(&join), Some(&canonical))
            == super::own_temp::Grant::Refuse
        {
            return None;
        }
        Some(join)
    }

    /// The folder a `cd` operand names, normalised lexically and inside
    /// `limit`, also canonically when it exists (review #13058 (1) and (2)).
    fn cd_folder(&self, root: &Path, limit: &Path, dir: &str) -> Option<PathBuf> {
        let folder = if Path::new(dir).is_absolute() {
            let normal = super::written::normal(Path::new(dir));
            let relative = normal.strip_prefix(limit).ok()?;
            super::contained_join_within(limit, limit, relative)?
        } else {
            super::contained_join_within(root, limit, Path::new(dir))?
        };
        match folder.canonicalize() {
            Ok(canonical) if !canonical.starts_with(limit) => None,
            _ => Some(folder),
        }
    }
}

/// U28 W1 (b): the Windows arm. No `cd` folder is joined here (W2 brings the
/// resolvable forms back); a relative name the command may run in another
/// folder is refused and counted, and every other name reads as before.
#[cfg(not(unix))]
impl JudgeFileGuard<'_> {
    pub(super) fn cd_unjoined(&self, requested: &str) -> Result<(), WrapperAccessError> {
        let tool = self.role() == JudgeUnavailableKind::Tool;
        let Some(bases) = self
            .command_scope
            .as_ref()
            .and_then(|scope| scope.cd.as_ref())
        else {
            return Ok(());
        };
        let Ok(root) = self.root.as_ref() else {
            return Ok(());
        };
        if !bases.refuses_unjoined(requested, tool, root) {
            return Ok(());
        }
        let name = requested.trim();
        Err(self.refuse_requested_as(
            JudgeFileRefusal::RootUnknown,
            name,
            format!(
                "relative path {name:?} not read: the command may run it after a `cd` into another folder, which is not joined on this platform"
            ),
        ))
    }
}
