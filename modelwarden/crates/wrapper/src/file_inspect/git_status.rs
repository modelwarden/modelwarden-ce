//! Read-only Git inspection without executable lookup or repository helpers.
//!
//! Ordinary repositories use a bundled library with no executable helpers.
//! SHA-256/reftable use fixed trusted Git over a private metadata copy with
//! only safe configuration values and a cleared environment. Neither path
//! uses PATH to select an executable or copies repository helper commands.

use super::{JudgeToolResponse, WrapperAccessError, cap_file_content, enforce_not_blocked_path};
use git2::{ErrorCode, IndexTime, Repository, RepositoryOpenFlags, Status, StatusOptions};
use std::collections::BTreeMap;
use std::fmt::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

mod compatibility;

const INSPECTION_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_GIT_STATUS_LINES: usize = 200;
const MAX_GIT_STATUS_BYTES: usize = 8 * 1024;

/// The error text of a git inspection that ran past its timeout. Its
/// blocking worker keeps its slot until it ends, so repeated timeouts can
/// mean a stuck worker (round 3, A, review #15409): the proxy counts them.
pub const GIT_INSPECTION_TIMED_OUT: &str = "git inspection timed out";
static INSPECTION_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

pub(super) async fn inspect(
    root: PathBuf,
    blocked_prefixes: Vec<String>,
) -> Result<JudgeToolResponse, WrapperAccessError> {
    tokio::time::timeout(INSPECTION_TIMEOUT, async move {
        if let Some(response) = compatibility::try_inspect(&root, &blocked_prefixes).await? {
            return Ok(response);
        }
        let permit = INSPECTION_SLOTS
            .acquire()
            .await
            .map_err(|_| unavailable())?;
        tokio::task::spawn_blocking(move || {
            // The permit stays with the worker even if its caller times out.
            // Native filesystem work cannot be cancelled mid-call, so cap the
            // outstanding workers instead of filling the blocking thread pool.
            let _permit = permit;
            inspect_repository(&root, &blocked_prefixes)
        })
        .await
        .map_err(|_| unavailable())?
    })
    .await
    .map_err(|_| WrapperAccessError::Transport(GIT_INSPECTION_TIMED_OUT.into()))?
}

fn unavailable() -> WrapperAccessError {
    // libgit2 diagnostics may include paths or malformed repository-config
    // values. Keep the error safe before it reaches a caller.
    WrapperAccessError::Transport("git inspection unavailable for this repository".into())
}

fn inspect_repository(
    root: &Path,
    blocked_prefixes: &[String],
) -> Result<JudgeToolResponse, WrapperAccessError> {
    enforce_not_blocked_path(root, blocked_prefixes)?;
    let root = std::fs::canonicalize(root).map_err(|_| unavailable())?;
    enforce_not_blocked_path(&root, blocked_prefixes)?;
    let anchor = root
        .ancestors()
        .find(|candidate| candidate.join(".git").exists())
        .ok_or_else(unavailable)?;
    enforce_not_blocked_path(anchor, blocked_prefixes)?;
    let repository = Repository::open_ext(
        anchor,
        RepositoryOpenFlags::NO_SEARCH,
        std::iter::empty::<&Path>(),
    )
    .map_err(|_| unavailable())?;
    let workdir = repository.workdir().ok_or_else(unavailable)?;
    let workdir = std::fs::canonicalize(workdir).map_err(|_| unavailable())?;
    enforce_not_blocked_path(&workdir, blocked_prefixes)?;
    if workdir != anchor {
        // A repository-controlled core.worktree must not redirect inspection
        // into an unrelated directory outside the configured workspace.
        return Err(unavailable());
    }

    // Status normally trusts an index entry when its cached stat fields still
    // match the worktree. A same-sized rewrite inside the filesystem timestamp
    // resolution can therefore look clean. Invalidate only the in-memory stat
    // cache so libgit2 hashes tracked worktree files for this inspection; the
    // on-disk index and its helper-bearing repository configuration stay
    // untouched.
    let mut index = repository.index().map_err(|_| unavailable())?;
    let entries = index.iter().collect::<Vec<_>>();
    for mut entry in entries {
        entry.ctime = IndexTime::new(0, 0);
        entry.mtime = IndexTime::new(0, 0);
        entry.dev = 0;
        entry.ino = 0;
        entry.uid = 0;
        entry.gid = 0;
        entry.file_size = 0;
        index.add(&entry).map_err(|_| unavailable())?;
    }
    drop(index);

    let mut options = StatusOptions::new();
    options
        .include_untracked(true)
        .include_ignored(false)
        .recurse_untracked_dirs(false)
        .renames_head_to_index(true)
        .renames_index_to_workdir(false)
        .exclude_submodules(false)
        // Preserve the invalidated in-memory stat cache above. The explicit
        // `update_index(false)` keeps this read-only and prevents persisting
        // refreshed stat data to the repository index.
        .no_refresh(true)
        .update_index(false);
    let relative = root.strip_prefix(anchor).map_err(|_| unavailable())?;
    if !relative.as_os_str().is_empty() {
        options
            .disable_pathspec_match(true)
            .pathspec(relative)
            .map_err(|_| unavailable())?;
    }
    let statuses = repository
        .statuses(Some(&mut options))
        .map_err(|_| unavailable())?;
    let conflicts = conflict_codes(&repository)?;
    let mut output = branch_header(&repository)?;
    let mut lines = 1;
    let mut truncated = false;
    const TRUNCATED: &str = "\n[git status truncated]";
    for entry in statuses.iter() {
        let status = entry.status();
        if status.is_empty() {
            continue;
        }
        let code = if status.contains(Status::CONFLICTED) {
            conflicts
                .get(entry.path_bytes())
                .copied()
                .unwrap_or("UU")
                .to_owned()
        } else {
            status_code(status)
        };
        let mut line = format!("\n{code} ");
        if status.contains(Status::INDEX_RENAMED)
            && let Some(delta) = entry.head_to_index()
        {
            line.push_str(&quoted_path(
                delta.old_file().path_bytes().unwrap_or_default(),
            ));
            line.push_str(" -> ");
            line.push_str(&quoted_path(
                delta.new_file().path_bytes().unwrap_or_default(),
            ));
        } else {
            line.push_str(&quoted_path(entry.path_bytes()));
        }
        if lines >= MAX_GIT_STATUS_LINES - 1
            || output.len() + line.len() + TRUNCATED.len() > MAX_GIT_STATUS_BYTES
        {
            truncated = true;
            break;
        }
        output.push_str(&line);
        lines += 1;
    }
    if truncated {
        output.push_str(TRUNCATED);
    }
    Ok(JudgeToolResponse::text(cap_file_content(&output)))
}

fn branch_header(repository: &Repository) -> Result<String, WrapperAccessError> {
    match repository.head() {
        Ok(head) if head.is_branch() => {
            let mut header = format!("## {}", quoted_path(head.shorthand_bytes()));
            if let Ok(name) = head.name()
                && let Ok(upstream_name) = repository.branch_upstream_name(name)
            {
                let upstream_bytes = &*upstream_name;
                let short = upstream_bytes
                    .strip_prefix(b"refs/remotes/")
                    .or_else(|| upstream_bytes.strip_prefix(b"refs/heads/"))
                    .unwrap_or(upstream_bytes);
                header.push_str("...");
                header.push_str(&quoted_path(short));
                if let Some(upstream) = upstream_name.as_str().ok().and_then(|name| {
                    repository
                        .find_reference(name)
                        .ok()
                        .and_then(|reference| reference.target())
                }) {
                    let head = head.target().ok_or_else(unavailable)?;
                    let (ahead, behind) = repository
                        .graph_ahead_behind(head, upstream)
                        .map_err(|_| unavailable())?;
                    match (ahead, behind) {
                        (0, 0) => {}
                        (ahead, 0) => write!(header, " [ahead {ahead}]").unwrap(),
                        (0, behind) => write!(header, " [behind {behind}]").unwrap(),
                        (ahead, behind) => {
                            write!(header, " [ahead {ahead}, behind {behind}]").unwrap()
                        }
                    }
                } else {
                    header.push_str(" [gone]");
                }
            }
            Ok(header)
        }
        Ok(_) => Ok("## HEAD (no branch)".into()),
        Err(error) if error.code() == ErrorCode::UnbornBranch => {
            let head = repository
                .find_reference("HEAD")
                .map_err(|_| unavailable())?;
            let name = head.symbolic_target_bytes().ok_or_else(unavailable)?;
            let name = name.strip_prefix(b"refs/heads/").unwrap_or(name);
            Ok(format!("## No commits yet on {}", quoted_path(name)))
        }
        Err(_) => Err(unavailable()),
    }
}

fn quoted_path(bytes: &[u8]) -> String {
    // Escape newlines and control characters in repository-owned names so one
    // file or branch cannot manufacture additional context records.
    if bytes
        .iter()
        .all(|byte| (b'!'..=b'~').contains(byte) && !matches!(byte, b'"' | b'\\'))
    {
        return String::from_utf8(bytes.to_vec()).expect("printable ASCII");
    }
    let mut quoted = String::from("\"");
    for byte in bytes {
        match byte {
            b'"' => quoted.push_str("\\\""),
            b'\\' => quoted.push_str("\\\\"),
            b'\n' => quoted.push_str("\\n"),
            b'\r' => quoted.push_str("\\r"),
            b'\t' => quoted.push_str("\\t"),
            b' '..=b'~' => quoted.push(char::from(*byte)),
            byte => write!(quoted, "\\{byte:03o}").unwrap(),
        }
    }
    quoted.push('"');
    quoted
}

fn conflict_codes(
    repository: &Repository,
) -> Result<BTreeMap<Vec<u8>, &'static str>, WrapperAccessError> {
    let index = repository.index().map_err(|_| unavailable())?;
    let mut codes = BTreeMap::new();
    for conflict in index.conflicts().map_err(|_| unavailable())? {
        let conflict = conflict.map_err(|_| unavailable())?;
        let stages = (
            conflict.ancestor.is_some(),
            conflict.our.is_some(),
            conflict.their.is_some(),
        );
        let code = match stages {
            (true, false, false) => "DD",
            (false, true, false) => "AU",
            (true, true, false) => "UD",
            (false, false, true) => "UA",
            (true, false, true) => "DU",
            (false, true, true) => "AA",
            _ => "UU",
        };
        if let Some(entry) = conflict.our.or(conflict.their).or(conflict.ancestor) {
            codes.insert(entry.path, code);
        }
    }
    Ok(codes)
}

fn status_code(status: Status) -> String {
    if status.contains(Status::CONFLICTED) {
        return "UU".into();
    }
    if status.contains(Status::WT_NEW) {
        return "??".into();
    }
    let index = [
        (Status::INDEX_NEW, 'A'),
        (Status::INDEX_DELETED, 'D'),
        (Status::INDEX_RENAMED, 'R'),
        (Status::INDEX_TYPECHANGE, 'T'),
        (Status::INDEX_MODIFIED, 'M'),
    ]
    .into_iter()
    .find_map(|(flag, label)| status.contains(flag).then_some(label))
    .unwrap_or(' ');
    let worktree = [
        (Status::WT_DELETED, 'D'),
        (Status::WT_RENAMED, 'R'),
        (Status::WT_TYPECHANGE, 'T'),
        (Status::WT_MODIFIED, 'M'),
        (Status::WT_UNREADABLE, '!'),
    ]
    .into_iter()
    .find_map(|(flag, label)| status.contains(flag).then_some(label))
    .unwrap_or(' ');
    format!("{index}{worktree}")
}
