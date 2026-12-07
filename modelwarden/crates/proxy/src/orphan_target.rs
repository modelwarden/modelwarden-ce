//! A disk check for the judge: the folder a delete names is a Cargo build
//! folder that nothing needs any more (0d553333; review #16432, review #16437).
//!
//! The constitution's DELETIONS rule asks before deleting a cache outside the
//! project folder, because a shared target may still serve a live tree. A
//! per-worktree target whose worktree is gone serves nothing, and Cargo's own
//! records say so: every dep-info file names the crate folders it was built
//! from (`# env-dep:CARGO_MANIFEST_DIR=…`). This module reads those records on
//! this machine and, when every condition below holds for every folder the
//! call deletes, gives the judge one line per folder. It is judge context
//! only: it never changes a verdict or lifts a block, and the judge still
//! sees the command.
//!
//! The conditions, all required (any doubt gives no line):
//! 1. the call's facts are complete, the call only runs plain local `rm`,
//!    `rmdir` or `unlink` (nothing in it can change the disk before the
//!    delete), and every delete word is an absolute path with no `.` or `..`
//!    part, whose real path is itself (no link on the way) and lies inside a
//!    folder with a valid `CACHEDIR.TAG` at most four levels up;
//! 2. that folder holds only Cargo's own top-level names, profile folders
//!    and target triples, with no links;
//! 3. its dep-info files record at least one crate folder outside the Cargo
//!    home, and every such folder is gone;
//! 4. no `.cargo-lock` in it is locked (`/proc/locks`, read by inode, never
//!    by taking the lock), so no build is running there;
//! 5. the tag and every dep-info file changed (ctime) before this session was
//!    first seen, before this ModelWarden process started, and at least an
//!    hour ago, so files this session, or any session since the start, wrote
//!    to dress a folder up as a target never qualify (`touch` sets mtime, not
//!    ctime; review 3, M2, review #16527);
//! 6. nothing the call deletes changed in that time either: each delete
//!    word, every folder from it up to the tag folder and every folder below
//!    it changed (ctime) before then, on the tag folder's device. Adding,
//!    removing or renaming an entry changes its folder's ctime (and a moved
//!    entry's own), so an entry added, moved in or renamed in this session
//!    shows, whatever the session history still holds (review 2, M1).
//!    Files are not read: new content written into a file that already
//!    existed changes only that file's ctime (a stated limit below).
//!
//! Linux only: elsewhere there is no line and the judge asks as before.
//!
//! Stated limits:
//! - a restart between one session dressing a folder and another deleting it
//!   reopens the cross-session route, and a target changed since ModelWarden
//!   started gets no line until the next start (the judge asks as before);
//! - the first-seen time is in memory and set by an explicit session's
//!   evaluated calls, so after a restart, after 16,384 other explicit
//!   sessions, or for files a session wrote while ModelWarden didn't evaluate
//!   its calls, a session's earlier files count as older than it;
//! - the folders Cargo's own top-level names hold (`doc`, `tmp`, …) are read
//!   only where the call deletes them;
//! - the line says the recorded source folders are not present, not who
//!   removed them (a session that moved its own project away gets the line,
//!   and what it deletes is still the target's unchanged Cargo output);
//! - an absent recorded folder counts as not present here when its deepest
//!   existing ancestor is a real folder at least two parts deep on the
//!   target's device and owned by the target's owner (review 3, M1), so a
//!   target copied from a machine whose source paths share such a prefix with
//!   this one, or a source folder on an unmounted volume of the same device,
//!   still reads as not present;
//! - a target owned by root (a proxy and builds run as root) gains nothing
//!   from the owner condition, so a source folder under a root-owned system
//!   folder at least two parts deep (`/usr/local/…`, `/opt/…`) on the same
//!   device reads as not present too (review 4, MINOR 2; the local proxy runs
//!   as its user);
//! - source folders under a Cargo home other than `~/.cargo` count as
//!   recorded (present ones refuse; absent ones follow the rule above);
//! - a persistent shell can carry an earlier call's `rm` function or `PATH`
//!   (that earlier call was judged on its own);
//! - new content written into a file that already existed in the target
//!   changes only that file's ctime, which isn't read (its source still
//!   exists, and deleting that is a separate judged call; review #16503 m2);
//! - another process can change the folder between the check and the delete;
//! - one check runs at a time: a delete judged while another call's reads are
//!   running (at most two seconds, or until a hung read returns) gets no line
//!   (review 5, NIT 3).

use mw_core::command_facts::{
    CdBase, Completeness, Dialect, ExecContext, FactsCache, heuristic_input,
};
use mw_core::file_effects::{FileEffect, file_effects};
use mw_core::types::ToolCall;
use std::path::PathBuf;

/// Programs a checked call may consist of, spelled exactly so: deleting
/// only, so nothing in the same call can change the disk between the check
/// and the delete (review 1, finding 2: `mv ~/important <target>/debug; rm
/// -rf <target>/debug`), and no program of the agent's own by that name.
const DELETERS: &[&str] = &[
    "rm",
    "rmdir",
    "unlink",
    "/bin/rm",
    "/bin/rmdir",
    "/bin/unlink",
    "/usr/bin/rm",
    "/usr/bin/rmdir",
    "/usr/bin/unlink",
];

/// Characters a checked call's text may hold: no quoting, expansion,
/// assignment, redirection, grouping, glob or comment, so the words the
/// shell deletes are the words written, and nothing but the deletes runs
/// (`HOME=/x; rm -r ~/t`, `PATH=/x; rm …` and `rm() { …; }` all fail here).
fn plain_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || " \t\n;&_./,+:@%-".contains(c)
}

/// The text is only `;`-, `&&`- or newline-separated runs of [`DELETERS`].
fn plain_deletes(text: &str) -> bool {
    if !text.chars().all(plain_char) {
        return false;
    }
    let lines = text.replace("&&", "\n");
    if lines.contains('&') {
        return false;
    }
    let mut runs = 0usize;
    for part in lines.split([';', '\n']) {
        let mut words = part.split_whitespace();
        match words.next() {
            None => {}
            // `rmdir -p` also removes the parents, past the named word
            // (review 2, L2), and GNU takes any unique abbreviation of a long
            // option (`--par`): only the options below pass (review 3, L1).
            Some(program)
                if program.ends_with("rmdir")
                    && words
                        .any(|word| word.starts_with('-') && !RMDIR_OPTIONS.contains(&word)) =>
            {
                return false;
            }
            Some(program) if DELETERS.contains(&program) => runs += 1,
            Some(_) => return false,
        }
    }
    runs > 0
}

/// The `rmdir` options a checked call may use: none removes more than the
/// named folders. Anything else (`-p`, `--parents`, an abbreviation such as
/// `--par`, an unknown option) refuses.
const RMDIR_OPTIONS: &[&str] = &["-v", "--verbose", "--ignore-fail-on-non-empty", "--"];

/// Delete words a checked call may hold (review 2, L5): the parse and the
/// walk stay small.
const MAX_OPERANDS: usize = 64;

/// The delete words of `call`, as exact absolute paths, when the call is a
/// complete shell command made only of plain local `rm`/`rmdir`/`unlink`
/// runs (no wrapper, substitution, redirection, assignment, quoting or
/// `cd`) and every delete word is absolute with no `.` or `..` part. No disk
/// access.
pub(crate) fn candidates(call: &ToolCall) -> Option<Vec<PathBuf>> {
    let (Dialect::PosixShell, text) = heuristic_input(call)? else {
        return None;
    };
    if !plain_deletes(&text) {
        return None;
    }
    let facts = FactsCache::new().get(Dialect::PosixShell, &text);
    if facts.completeness != Completeness::Complete
        || !facts.derived.redirect_targets.is_empty()
        || facts.executions.is_empty()
        || !facts.executions.iter().all(|execution| {
            execution.local
                && execution.via.is_empty()
                && matches!(execution.context.as_slice(), [ExecContext::TopLevel])
                && execution.cd_base == CdBase::Start
                && execution.program.literal
                && DELETERS.contains(&execution.program.raw.as_str())
        })
    {
        return None;
    }
    let words: Vec<String> = file_effects(&facts)
        .into_iter()
        .filter(|target| matches!(target.effect, FileEffect::Delete))
        .map(|target| target.path)
        .collect();
    // A `.` or `..` part is resolved by the kernel through links, but by
    // `exact` lexically, so the checked path could differ from the deleted
    // one (review 1, finding 1).
    if words.is_empty()
        || words.len() > MAX_OPERANDS
        || words.iter().any(|word| {
            !word.starts_with('/') || word.split('/').any(|part| part == "." || part == "..")
        })
    {
        return None;
    }
    let absolute = crate::session_files::Resolution {
        root: None,
        absolute_only: true,
    };
    words
        .iter()
        .map(|word| crate::session_files::exact(word, absolute))
        .collect()
}

#[cfg(test)]
thread_local! {
    /// Seconds the pipeline's clock is moved on, in tests only: a fixture's
    /// files can't be made older, so the hook-level rows move the clock
    /// instead. Per test thread, and reset when the guard drops (review 3,
    /// L6): a skew left set would move the clock under other tests in the
    /// same binary.
    static TEST_CLOCK_SKEW: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Moves this thread's check clock on by `secs` until it drops.
///
/// Linux-only, matching its only users: `pipeline/judge_context_counts_orphan`
/// is included under `cfg(target_os = "linux")` (the disk check runs there).
#[cfg(all(test, target_os = "linux"))]
pub(crate) struct ClockSkew(u64);

#[cfg(all(test, target_os = "linux"))]
impl ClockSkew {
    pub(crate) fn set(secs: u64) -> Self {
        Self(TEST_CLOCK_SKEW.with(|skew| skew.replace(secs)))
    }
}

#[cfg(all(test, target_os = "linux"))]
impl Drop for ClockSkew {
    fn drop(&mut self) {
        TEST_CLOCK_SKEW.with(|skew| skew.set(self.0));
    }
}

#[cfg(test)]
fn test_clock_skew() -> u64 {
    TEST_CLOCK_SKEW.with(std::cell::Cell::get)
}

#[cfg(not(test))]
const fn test_clock_skew() -> u64 {
    0
}

/// The clock the pipeline checks with: `now_unix` (moved on in tests only).
pub(crate) fn clock(now_unix: u64) -> u64 {
    now_unix + test_clock_skew()
}

/// Whether the call may be checked against this machine's disk: no host was
/// reported, or the reported host is this machine's (short names compared
/// without case). A call reported from another machine gets no line (Reviewer
/// #16437; G1 adds the caller's address to this).
pub(crate) fn origin_is_here(reported_host: Option<&str>) -> bool {
    let Some(reported) = reported_host.map(str::trim).filter(|host| !host.is_empty()) else {
        return true;
    };
    let short = |host: &str| host.split('.').next().unwrap_or(host).to_ascii_lowercase();
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|here| short(here.trim()))
        .is_some_and(|here| !here.is_empty() && here == short(reported))
}

/// The disk-check lines for `paths` (from [`candidates`]): one per Cargo
/// target they lie in, or none at all when any path or folder fails a
/// condition. Blocking; run it off the async runtime.
pub(crate) fn notes(paths: &[PathBuf], first_seen_unix: u64, now_unix: u64) -> Vec<String> {
    imp::notes(paths, first_seen_unix, now_unix)
}

#[cfg(target_os = "linux")]
mod imp {
    use std::collections::BTreeSet;
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    /// The first bytes of a valid cache-directory tag (bford.info/cachedir).
    const TAG_SIGNATURE: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";
    const TAG: &str = "CACHEDIR.TAG";
    /// Files and folders must be at least this old (seconds).
    const MIN_AGE_SECS: u64 = 3600;
    /// How far above a delete word the tag may be.
    const MAX_LEVELS: usize = 4;
    const MAX_TOP_ENTRIES: usize = 64;
    const MAX_DEP_FILES: usize = 50_000;
    /// How deep the existing part of an absent recorded folder must reach.
    pub(super) const MIN_SURVIVING_PARTS: usize = 2;
    /// Entries of all `deps` folders together, `.d` or not.
    const MAX_DEP_ENTRIES: usize = 400_000;
    /// Entries of one triple folder.
    const MAX_TRIPLE_ENTRIES: usize = 64;
    /// Entries of the deleted trees together (condition 6).
    const MAX_TREE_ENTRIES: usize = 1_000_000;
    const MAX_DEP_FILE_BYTES: u64 = 4 * 1024 * 1024;
    const MAX_DEP_BYTES: u64 = 256 * 1024 * 1024;
    const BUDGET: Duration = Duration::from_secs(2);
    /// Top-level files Cargo writes in a target folder.
    const TOP_FILES: &[&str] = &[TAG, ".rustc_info.json", ".package-cache"];
    /// Top-level folders Cargo (or its usual subcommands) writes that are not
    /// profiles or triples.
    const TOP_DIRS: &[&str] = &[
        "tmp",
        "doc",
        "package",
        "build",
        ".package-cache",
        "nextest",
        "llvm-cov-target",
    ];
    const ENV_DEP: &str = "# env-dep:CARGO_MANIFEST_DIR=";

    type Check<T> = Result<T, &'static str>;

    pub(super) fn notes(paths: &[PathBuf], first_seen_unix: u64, now_unix: u64) -> Vec<String> {
        let not_after = first_seen_unix.min(now_unix.saturating_sub(MIN_AGE_SECS));
        let started = Instant::now();
        let mut folders = BTreeSet::new();
        for path in paths {
            let Some(folder) = enclosing_target(path) else {
                return Vec::new();
            };
            folders.insert(folder);
        }
        let held = match held_lock_inodes() {
            Ok(held) => held,
            Err(_) => return Vec::new(),
        };
        let mut seen = 0usize;
        for path in paths {
            let Some(folder) = enclosing_target(path) else {
                return Vec::new();
            };
            if deleted_tree_unchanged(path, &folder, not_after, started, &mut seen).is_err() {
                return Vec::new();
            }
        }
        let mut notes = Vec::new();
        for folder in folders {
            let Ok(recorded) = orphan(&folder, not_after, &held, started) else {
                return Vec::new();
            };
            // A sample, and said so (review #16459): only crates that read
            // CARGO_MANIFEST_DIR record their folder; never "unused".
            notes.push(format!(
                "{}: a Cargo build folder whose recorded source folders ({recorded} of {recorded} checked, \
                 from the crates that record one) are not present on this machine; no build holds it \
                 (ModelWarden checked on this machine: its CACHEDIR.TAG, only Cargo's own entries at its top, \
                 the source folders its dep-info files record, its build locks, and that those files and its \
                 folders are older than this session and this ModelWarden start; not every file inside it).",
                folder.display()
            ));
        }
        notes
    }

    /// The tagged folder `path` lies in (or is), when `path` exists, is its
    /// own real path, and the tag is at most [`MAX_LEVELS`] above it.
    fn enclosing_target(path: &Path) -> Option<PathBuf> {
        let real = std::fs::canonicalize(path).ok()?;
        if real != path {
            return None;
        }
        real.ancestors()
            .take(MAX_LEVELS + 1)
            .find(|folder| {
                std::fs::symlink_metadata(folder.join(TAG)).is_ok_and(|meta| meta.is_file())
            })
            .map(Path::to_path_buf)
    }

    /// Nothing `path` deletes changed in this session (condition 6): `path`
    /// and each folder from it up to `folder`, and every folder below it,
    /// changed before `not_after` and lie on `folder`'s device (a mount
    /// inside the target never qualifies, review 2, L3). Files below are not
    /// read: their folders' ctimes cover adding, removing and renaming them.
    fn deleted_tree_unchanged(
        path: &Path,
        folder: &Path,
        not_after: u64,
        started: Instant,
        seen: &mut usize,
    ) -> Check<()> {
        let device = std::fs::symlink_metadata(folder)
            .map_err(|_| "a folder can't be read")?
            .dev();
        let unchanged = |meta: &std::fs::Metadata| older(meta, not_after) && meta.dev() == device;
        let deleted =
            std::fs::symlink_metadata(path).map_err(|_| "a deleted path can't be read")?;
        for step in path.ancestors() {
            let meta =
                std::fs::symlink_metadata(step).map_err(|_| "a deleted path can't be read")?;
            if !unchanged(&meta) {
                return Err("a deleted path changed during this session");
            }
            if step == folder {
                break;
            }
        }
        if !deleted.is_dir() {
            return Ok(());
        }
        let mut stack = vec![path.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).map_err(|_| "a deleted folder can't be read")? {
                let entry = entry.map_err(|_| "a deleted folder can't be read")?;
                *seen += 1;
                if *seen > MAX_TREE_ENTRIES || started.elapsed() > BUDGET {
                    return Err("over the reading budget");
                }
                let kind = entry
                    .file_type()
                    .map_err(|_| "a deleted folder can't be read")?;
                if kind.is_dir() {
                    // `DirEntry::metadata` doesn't follow a link.
                    let meta = entry
                        .metadata()
                        .map_err(|_| "a deleted folder can't be read")?;
                    if !unchanged(&meta) {
                        return Err("a deleted folder changed during this session");
                    }
                    stack.push(entry.path());
                }
            }
        }
        Ok(())
    }

    /// How many recorded source folders were checked (none present), when every
    /// condition holds for `folder`.
    fn orphan(
        folder: &Path,
        not_after: u64,
        held: &BTreeSet<u64>,
        started: Instant,
    ) -> Check<usize> {
        tag(folder, not_after)?;
        folder_older(folder, not_after)?;
        let profiles = profiles(folder, not_after, started)?;
        if profiles.is_empty() {
            return Err("no profile folder");
        }
        let mut roots = BTreeSet::new();
        let mut files = 0usize;
        let mut seen = 0usize;
        let mut bytes = 0u64;
        for profile in &profiles {
            if let Ok(lock) = std::fs::symlink_metadata(profile.join(".cargo-lock")) {
                if !lock.is_file() {
                    return Err("a lock that is not a file");
                }
                if held.contains(&lock.ino()) {
                    return Err("a build holds the lock");
                }
            }
            folder_older(profile, not_after)?;
            let deps = profile.join("deps");
            let Ok(entries) = std::fs::read_dir(&deps) else {
                continue;
            };
            folder_older(&deps, not_after)?;
            for entry in entries {
                let entry = entry.map_err(|_| "a dep-info folder can't be read")?;
                seen += 1;
                if seen > MAX_DEP_ENTRIES || started.elapsed() > BUDGET {
                    return Err("over the reading budget");
                }
                let name = entry.file_name();
                if !name.to_string_lossy().ends_with(".d") {
                    continue;
                }
                let meta = entry
                    .metadata()
                    .map_err(|_| "a dep-info file can't be read")?;
                if !meta.is_file() {
                    return Err("a dep-info entry that is not a file");
                }
                if !older(&meta, not_after) {
                    return Err("a dep-info file is too new");
                }
                files += 1;
                bytes += meta.len();
                if files > MAX_DEP_FILES
                    || meta.len() > MAX_DEP_FILE_BYTES
                    || bytes > MAX_DEP_BYTES
                    || started.elapsed() > BUDGET
                {
                    return Err("over the reading budget");
                }
                let text =
                    std::fs::read(entry.path()).map_err(|_| "a dep-info file can't be read")?;
                for line in String::from_utf8_lossy(&text).lines() {
                    if let Some(value) = line.strip_prefix(ENV_DEP) {
                        let root = PathBuf::from(value);
                        // A `.` or `..` part could spell a live folder as one
                        // under the Cargo home, which is skipped (Reviewer
                        // #16503 m1); Cargo records canonical paths.
                        if value.contains('\\')
                            || !root.is_absolute()
                            || value.split('/').any(|part| part == "." || part == "..")
                        {
                            return Err("a recorded source folder that isn't a plain path");
                        }
                        roots.insert(root);
                    }
                }
            }
        }
        let target =
            std::fs::symlink_metadata(folder).map_err(|_| "the target folder can't be read")?;
        let (device, owner) = (target.dev(), target.uid());
        let cargo_home = cargo_home();
        let mut recorded = 0usize;
        for root in roots {
            if cargo_home
                .as_deref()
                .is_some_and(|home| root.starts_with(home))
            {
                continue;
            }
            recorded += 1;
            match std::fs::symlink_metadata(&root) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    removed_here(&root, device, owner)?;
                }
                _ => return Err("a recorded source folder exists or can't be checked"),
            }
        }
        if recorded == 0 {
            return Err("no recorded source folder outside the Cargo home");
        }
        Ok(recorded)
    }

    /// What remains of an absent recorded folder must show it was removed on
    /// this machine (review 3, M1; review #16527): its deepest existing
    /// ancestor is a real folder at least [`MIN_SURVIVING_PARTS`] parts deep,
    /// on the target's device, owned by the target's owner. A folder under
    /// a top-level folder this machine lacks (a container's `/workspace`),
    /// another user's home (`/home/<other>`), a system folder
    /// (`/usr/local/cargo/…`) or another device's tree refuses. Measured: both
    /// orphan targets on the owner's machine keep four parts, the user's own.
    fn removed_here(root: &Path, device: u64, owner: u32) -> Check<()> {
        removed_here_with(root, device, owner, MIN_SURVIVING_PARTS)
    }

    /// [`removed_here`] with the depth as a parameter, so each condition can
    /// be tested alone (review 4, MINOR 1).
    pub(super) fn removed_here_with(
        root: &Path,
        device: u64,
        owner: u32,
        min_parts: usize,
    ) -> Check<()> {
        const ELSEWHERE: &str = "a recorded source folder that wasn't on this machine";
        for ancestor in root.ancestors().skip(1) {
            match std::fs::symlink_metadata(ancestor) {
                Ok(meta) => {
                    let depth = ancestor
                        .components()
                        .filter(|part| matches!(part, std::path::Component::Normal(_)))
                        .count();
                    return if meta.is_dir()
                        && depth >= min_parts
                        && meta.dev() == device
                        && meta.uid() == owner
                    {
                        Ok(())
                    } else {
                        Err(ELSEWHERE)
                    };
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err("a recorded source folder can't be checked"),
            }
        }
        Err(ELSEWHERE)
    }

    /// A valid, old enough tag file at the folder's top.
    fn tag(folder: &Path, not_after: u64) -> Check<()> {
        let path = folder.join(TAG);
        let meta = std::fs::symlink_metadata(&path).map_err(|_| "no tag")?;
        if !meta.is_file() {
            return Err("a tag that is not a file");
        }
        if !older(&meta, not_after) {
            return Err("the tag is too new");
        }
        let mut head = [0u8; TAG_SIGNATURE.len()];
        std::fs::File::open(&path)
            .and_then(|mut file| file.read_exact(&mut head))
            .map_err(|_| "the tag can't be read")?;
        if head != TAG_SIGNATURE {
            return Err("not a cache-directory tag");
        }
        Ok(())
    }

    /// The folder's profile folders (top level and under target triples),
    /// when it holds only Cargo's own entries.
    fn profiles(folder: &Path, not_after: u64, started: Instant) -> Check<Vec<PathBuf>> {
        let mut found = Vec::new();
        let mut count = 0usize;
        for entry in std::fs::read_dir(folder).map_err(|_| "the folder can't be read")? {
            let entry = entry.map_err(|_| "the folder can't be read")?;
            count += 1;
            if count > MAX_TOP_ENTRIES || started.elapsed() > BUDGET {
                return Err("too many top-level entries");
            }
            let name = entry.file_name();
            let name = name.to_str().ok_or("a top-level name that isn't text")?;
            let kind = entry.file_type().map_err(|_| "the folder can't be read")?;
            let path = entry.path();
            if kind.is_symlink() {
                return Err("a link at the top level");
            }
            if kind.is_file() {
                if !TOP_FILES.contains(&name) {
                    return Err("a top-level file Cargo doesn't write");
                }
            } else if !kind.is_dir() {
                return Err("a top-level entry that is neither file nor folder");
            } else if is_profile(&path) {
                found.push(path);
            } else if TOP_DIRS.contains(&name) || is_flycheck(name) {
                // Cargo's (or rust-analyzer's) own; not read (a stated limit).
            } else if is_triple(name) {
                folder_older(&path, not_after)?;
                found.extend(triple_profiles(&path, started)?);
            } else {
                return Err("a top-level folder Cargo doesn't write");
            }
        }
        Ok(found)
    }

    fn triple_profiles(triple: &Path, started: Instant) -> Check<Vec<PathBuf>> {
        let mut found = Vec::new();
        let mut count = 0usize;
        for entry in std::fs::read_dir(triple).map_err(|_| "a triple folder can't be read")? {
            let entry = entry.map_err(|_| "a triple folder can't be read")?;
            count += 1;
            if count > MAX_TRIPLE_ENTRIES || started.elapsed() > BUDGET {
                return Err("too many entries in a triple folder");
            }
            let kind = entry
                .file_type()
                .map_err(|_| "a triple folder can't be read")?;
            let path = entry.path();
            let name = entry.file_name();
            if kind.is_symlink() {
                return Err("a link in a triple folder");
            }
            if kind.is_file() && name == TAG {
                continue;
            }
            if kind.is_dir() && is_profile(&path) {
                found.push(path);
            } else if !(kind.is_dir() && name.to_str().is_some_and(|name| TOP_DIRS.contains(&name)))
            {
                return Err("a triple folder entry Cargo doesn't write");
            }
        }
        Ok(found)
    }

    /// A profile folder holds Cargo's `.fingerprint` or `deps`.
    fn is_profile(folder: &Path) -> bool {
        [".fingerprint", "deps"].iter().any(|name| {
            std::fs::symlink_metadata(folder.join(name)).is_ok_and(|meta| meta.is_dir())
        })
    }

    /// rust-analyzer's check output folder (`flycheck0`, `flycheck1`, …),
    /// seen in 6 of the 15 targets on the owner's desktop (2026-11-15).
    fn is_flycheck(name: &str) -> bool {
        name.strip_prefix("flycheck")
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    }

    /// `arch-vendor-os[-env]`, lower-case: a target triple's shape.
    fn is_triple(name: &str) -> bool {
        let parts: Vec<&str> = name.split('-').collect();
        (3..=4).contains(&parts.len())
            && parts.iter().all(|part| {
                !part.is_empty()
                    && part.chars().all(|c| {
                        c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '.'
                    })
            })
    }

    /// A folder whose entries changed after `not_after` is not trusted:
    /// moving anything into or out of a folder changes its ctime, so data
    /// moved into the target during this session (review 1's follow-up)
    /// shows here, for the target, its triples, profiles and `deps`.
    fn folder_older(folder: &Path, not_after: u64) -> Check<()> {
        let meta = std::fs::symlink_metadata(folder).map_err(|_| "a folder can't be read")?;
        if meta.is_dir() && older(&meta, not_after) {
            Ok(())
        } else {
            Err("a folder changed during this session")
        }
    }

    fn older(meta: &std::fs::Metadata, not_after: u64) -> bool {
        u64::try_from(meta.ctime()).is_ok_and(|ctime| ctime < not_after)
    }

    /// The default Cargo home, `~/.cargo`. `CARGO_HOME` isn't read: the
    /// proxy's environment is pinned (`instance_manifest`), and a source
    /// folder under another Cargo home only counts as recorded, so it
    /// exists and refuses.
    fn cargo_home() -> Option<PathBuf> {
        std::env::var_os("HOME")
            .map(|home| PathBuf::from(home).join(".cargo"))
            .filter(|home| home.is_absolute())
    }

    /// Inodes of files some process holds a lock on, from `/proc/locks`
    /// (`… MAJ:MIN:INODE start end`). Any inode on any device counts, which
    /// can only refuse more.
    fn held_lock_inodes() -> Check<BTreeSet<u64>> {
        let text = std::fs::read_to_string("/proc/locks").map_err(|_| "no /proc/locks")?;
        Ok(parse_locks(&text))
    }

    pub(super) fn parse_locks(text: &str) -> BTreeSet<u64> {
        text.lines()
            .filter_map(|line| {
                line.split_whitespace().find_map(|field| {
                    let mut parts = field.split(':');
                    let (major, minor, inode) = (parts.next()?, parts.next()?, parts.next()?);
                    (parts.next().is_none()
                        && !major.is_empty()
                        && major.chars().all(|c| c.is_ascii_hexdigit())
                        && !minor.is_empty()
                        && minor.chars().all(|c| c.is_ascii_hexdigit()))
                    .then(|| inode.parse::<u64>().ok())
                    .flatten()
                })
            })
            .collect()
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use std::path::PathBuf;

    pub(super) fn notes(_: &[PathBuf], _: u64, _: u64) -> Vec<String> {
        Vec::new()
    }
}

#[cfg(test)]
#[path = "orphan_target_tests.rs"]
mod tests;
