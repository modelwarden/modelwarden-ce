//! Stable Git compatibility for SHA-256 and reftable repositories. Only an
//! owned, bounded metadata snapshot is exposed to the executable; repository
//! helper configuration and the process environment are never inherited.

use super::{
    JudgeToolResponse, MAX_GIT_STATUS_BYTES, MAX_GIT_STATUS_LINES, WrapperAccessError, quoted_path,
    unavailable,
};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::Semaphore;

mod snapshot;
use snapshot::Prepared;

#[cfg(windows)]
mod windows;

static INSPECTION_SLOTS: Semaphore = Semaphore::const_new(2);
const MAX_PLUMBING_BYTES: usize = 1024 * 1024;
const MAX_INDEX_INFO_BYTES: usize = 32 * 1024 * 1024;
const MAX_SUBMODULES: usize = 32;
const MAX_DEPTH: usize = 4;
const TRUNCATED: &str = "[git status truncated]";

pub(super) async fn try_inspect(
    root: &Path,
    blocked: &[String],
) -> Result<Option<JudgeToolResponse>, WrapperAccessError> {
    let _permit = INSPECTION_SLOTS
        .acquire()
        .await
        .map_err(|_| unavailable())?;
    let Some(prepared) = snapshot::prepare(root, blocked, false).await? else {
        return Ok(None);
    };
    let content = Box::pin(inspect(prepared, blocked, 0)).await?;
    Ok(Some(JudgeToolResponse::text(content)))
}

async fn inspect(
    prepared: Prepared,
    blocked: &[String],
    depth: usize,
) -> Result<String, WrapperAccessError> {
    invalidate_index_stat_cache(&prepared).await?;
    let mut args = vec![
        "status",
        "--porcelain=v1",
        "--branch",
        "--untracked-files=normal",
        "--ignore-submodules=all",
        "--",
    ];
    // The literal pathspec is passed separately to preserve non-UTF8 paths.
    let status = run(&prepared, &args, true, MAX_GIT_STATUS_BYTES).await?;
    let mut text = String::from_utf8(status.bytes).map_err(|_| unavailable())?;
    if status.truncated {
        text.push('\n');
        text.push_str(TRUNCATED);
        return Ok(cap_output(&text));
    }
    args = vec!["ls-files", "--stage", "-z", "--"];
    let entries = run(&prepared, &args, true, MAX_PLUMBING_BYTES).await?;
    let mut submodules = 0;
    for entry in entries
        .bytes
        .split(|b| *b == 0)
        .filter(|entry| entry.starts_with(b"160000 "))
    {
        let Some(tab) = entry.iter().position(|b| *b == b'\t') else {
            return Err(unavailable());
        };
        let fields = std::str::from_utf8(&entry[..tab]).map_err(|_| unavailable())?;
        let mut fields = fields.split_whitespace();
        fields.next();
        let expected_head = fields.next().ok_or_else(unavailable)?;
        if fields.next() != Some("0") {
            continue;
        }
        let name = &entry[tab + 1..];
        let relative = path_from_bytes(name)?;
        if relative.is_absolute()
            || relative
                .components()
                .any(|c| !matches!(c, std::path::Component::Normal(_)))
        {
            return Err(unavailable());
        }
        submodules += 1;
        if depth >= MAX_DEPTH || submodules > MAX_SUBMODULES {
            text.push_str("\n[git submodule inspection truncated]");
            break;
        }
        let child_root = prepared.anchor.join(relative);
        let canonical = std::fs::canonicalize(&child_root);
        if !matches!(&canonical, Ok(path) if path.starts_with(&prepared.anchor))
            || !child_root.join(".git").exists()
        {
            text.push_str(&format!(
                "\n[git submodule checkout unavailable: {}]",
                quoted_path(name)
            ));
            continue;
        }
        let child = snapshot::prepare(
            canonical.as_ref().map_err(|_| unavailable())?,
            blocked,
            true,
        )
        .await;
        let detail = match child {
            Ok(Some(child)) => {
                let head = run(&child, &["rev-parse", "--verify", "HEAD"], false, 256).await;
                let result = Box::pin(inspect(child, blocked, depth + 1)).await;
                match (head, result) {
                    (Ok(head), Ok(status)) => {
                        let moved = std::str::from_utf8(&head.bytes).map(str::trim).ok()
                            != Some(expected_head);
                        let dirty = status.lines().skip(1).any(|line| !line.is_empty());
                        if !moved && !dirty {
                            continue;
                        }
                        if moved {
                            "submodule commit changed"
                        } else {
                            "submodule working tree changed"
                        }
                    }
                    _ => "submodule status unavailable",
                }
            }
            _ => "submodule status unavailable",
        };
        text.push_str(&format!("\n M {} [{detail}]", quoted_path(name)));
    }
    if entries.truncated {
        text.push_str("\n[git submodule inspection truncated]");
    }
    Ok(cap_output(&text))
}

struct Output {
    bytes: Vec<u8>,
    truncated: bool,
}

/// Rebuild the owned snapshot index from its own staged entries. `--index-info`
/// retains modes, object IDs, conflict stages, and path bytes while clearing
/// cached worktree stat data, so a rapid same-sized edit is hashed instead of
/// being accepted through a timestamp/size match. Only the private snapshot is
/// written; the repository index and repository configuration stay untouched.
async fn invalidate_index_stat_cache(prepared: &Prepared) -> Result<(), WrapperAccessError> {
    let entries = run(
        prepared,
        &["ls-files", "--stage", "-z", "--"],
        false,
        MAX_INDEX_INFO_BYTES,
    )
    .await?;
    if entries.truncated {
        return Err(unavailable());
    }

    let mut command = trusted_command(prepared)?;
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .args(["update-index", "-z", "--index-info"]);
    #[cfg(windows)]
    let (mut child, _job) =
        windows::spawn_trusted(command, &prepared.trusted_git).map_err(|_| unavailable())?;
    #[cfg(not(windows))]
    let mut child = command.spawn().map_err(|_| unavailable())?;
    let mut stdin = child.stdin.take().ok_or_else(unavailable)?;
    stdin
        .write_all(&entries.bytes)
        .await
        .map_err(|_| unavailable())?;
    drop(stdin);
    let status = child.wait().await.map_err(|_| unavailable())?;
    if !status.success() {
        return Err(unavailable());
    }
    Ok(())
}

async fn run(
    prepared: &Prepared,
    arguments: &[&str],
    scoped: bool,
    cap: usize,
) -> Result<Output, WrapperAccessError> {
    let mut command = trusted_command(prepared)?;
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .args(arguments);
    if scoped && let Some(pathspec) = &prepared.pathspec {
        command.arg(pathspec);
    }
    #[cfg(windows)]
    let (mut child, _job) =
        windows::spawn_trusted(command, &prepared.trusted_git).map_err(|_| unavailable())?;
    #[cfg(not(windows))]
    let mut child = command.spawn().map_err(|_| unavailable())?;
    let mut output = Vec::new();
    child
        .stdout
        .take()
        .ok_or_else(unavailable)?
        .take(cap as u64 + 1)
        .read_to_end(&mut output)
        .await
        .map_err(|_| unavailable())?;
    let truncated = output.len() > cap;
    if truncated {
        child.kill().await.map_err(|_| unavailable())?;
    }
    let status = child.wait().await.map_err(|_| unavailable())?;
    if !status.success() && !truncated {
        return Err(unavailable());
    }
    if truncated {
        // Never present a partial filename or Git record as a complete one.
        let delimiter = if arguments.contains(&"-z") { 0 } else { b'\n' };
        let end = output[..cap]
            .iter()
            .rposition(|b| *b == delimiter)
            .map_or(0, |n| n + 1);
        output.truncate(end);
    }
    Ok(Output {
        bytes: output,
        truncated,
    })
}

fn trusted_command(prepared: &Prepared) -> Result<Command, WrapperAccessError> {
    #[cfg(windows)]
    let git_path = &prepared.trusted_git.path;
    #[cfg(not(windows))]
    let git_path = trusted_git().ok_or_else(unavailable)?;
    let mut command = Command::new(git_path);
    command
        .env_clear()
        .env("HOME", prepared.temporary.path())
        .env("GIT_CONFIG_GLOBAL", &prepared.empty_config)
        .env("GIT_CONFIG_SYSTEM", &prepared.empty_config)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OBJECT_DIRECTORY", &prepared.objects)
        .env("GIT_LITERAL_PATHSPECS", "1")
        .env("LC_ALL", "C")
        .current_dir(&prepared.anchor)
        .kill_on_drop(true)
        .args([
            "--no-optional-locks",
            "--no-pager",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.quotePath=true",
            "-c",
            "color.ui=false",
            "-c",
            "status.submoduleSummary=false",
            "--git-dir",
        ])
        .arg(&prepared.git_dir)
        .arg("--work-tree")
        .arg(&prepared.anchor);
    #[cfg(windows)]
    {
        // Git for Windows needs the system root to resolve its bundled DLLs.
        // Keep the child environment otherwise empty; executable discovery
        // never consults this or any other environment value.
        let system_root = std::env::var_os("SystemRoot").ok_or_else(unavailable)?;
        let system_root =
            windows::checked_system_root(Path::new(&system_root)).map_err(|_| unavailable())?;
        command.env("SystemRoot", system_root);
    }
    Ok(command)
}

fn cap_output(text: &str) -> String {
    let mut output = String::new();
    for (index, line) in text.lines().enumerate() {
        if index >= MAX_GIT_STATUS_LINES - 1
            || output.len() + line.len() + TRUNCATED.len() + 2 > MAX_GIT_STATUS_BYTES
        {
            output.push_str(TRUNCATED);
            return output;
        }
        output.push_str(line);
        output.push('\n');
    }
    output.trim_end_matches('\n').to_owned()
}

#[cfg(not(windows))]
fn trusted_git() -> Option<PathBuf> {
    #[cfg(unix)]
    let paths = ["/usr/bin/git", "/bin/git"];
    #[cfg(not(unix))]
    let paths: [&str; 0] = [];
    paths.into_iter().find_map(|path| {
        let path = std::fs::canonicalize(path).ok()?;
        let metadata = std::fs::metadata(&path).ok()?;
        if !metadata.is_file() {
            return None;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
                return None;
            }
        }
        Some(path)
    })
}

fn path_from_bytes(bytes: &[u8]) -> Result<PathBuf, WrapperAccessError> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Ok(PathBuf::from(std::ffi::OsStr::from_bytes(bytes)))
    }
    #[cfg(not(unix))]
    {
        Ok(PathBuf::from(
            std::str::from_utf8(bytes).map_err(|_| unavailable())?,
        ))
    }
}
