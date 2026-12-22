use super::super::super::enforce_not_blocked_path;
use super::{WrapperAccessError, unavailable};
use mw_core::sensitive_file::{create_private_directory, write_protected_file_sync};
use std::fs;
#[cfg(not(windows))]
use std::fs::File;
#[cfg(not(windows))]
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::sync::Semaphore;

static PREPARATION_SLOTS: Semaphore = Semaphore::const_new(2);
const MAX_FILE: usize = 8 * 1024 * 1024;
const MAX_TOTAL: usize = 32 * 1024 * 1024;
const MAX_ENTRIES: usize = 8192;

pub(super) struct Prepared {
    pub(super) temporary: TempDir,
    pub(super) git_dir: PathBuf,
    pub(super) anchor: PathBuf,
    pub(super) objects: PathBuf,
    pub(super) pathspec: Option<PathBuf>,
    pub(super) empty_config: PathBuf,
    #[cfg(windows)]
    pub(super) trusted_git: super::windows::VerifiedGit,
}

pub(super) async fn prepare(
    root: &Path,
    blocked: &[String],
    force: bool,
) -> Result<Option<Prepared>, WrapperAccessError> {
    let root = root.to_owned();
    let blocked = blocked.to_vec();
    let permit = PREPARATION_SLOTS
        .acquire()
        .await
        .map_err(|_| unavailable())?;
    tokio::task::spawn_blocking(move || {
        // Blocking reads can outlive the caller deadline; keep their admission
        // permit in the worker until every such read has returned.
        let _permit = permit;
        prepare_sync(&root, &blocked, force)
    })
    .await
    .map_err(|_| unavailable())?
}

fn prepare_sync(
    root: &Path,
    blocked: &[String],
    force: bool,
) -> Result<Option<Prepared>, WrapperAccessError> {
    enforce_not_blocked_path(root, blocked)?;
    let root = checked_directory(root, blocked)?;
    let anchor = root
        .ancestors()
        .find(|p| p.join(".git").exists())
        .ok_or_else(unavailable)?
        .to_owned();
    enforce_not_blocked_path(&anchor, blocked)?;
    #[cfg(windows)]
    super::windows::validate_directory(&anchor).map_err(|_| unavailable())?;
    let marker = anchor.join(".git");
    let git_dir = if marker.is_dir() {
        checked_directory(&marker, blocked)?
    } else {
        let bytes = read_file(&marker, 4096)?;
        let value = std::str::from_utf8(&bytes)
            .map_err(|_| unavailable())?
            .trim();
        let raw_path = value.strip_prefix("gitdir: ").ok_or_else(unavailable)?;
        let candidate = Path::new(raw_path);
        if candidate.is_absolute() {
            return Err(unavailable());
        }
        let resolved = checked_directory(&anchor.join(candidate), blocked)?;
        if !resolved.starts_with(&anchor) {
            return Err(unavailable());
        }
        resolved
    };
    let common = match optional_file(&git_dir.join("commondir"), 4096)? {
        Some(bytes) => {
            let raw_common = std::str::from_utf8(&bytes)
                .map_err(|_| unavailable())?
                .trim();
            let candidate = Path::new(raw_common);
            if candidate.is_absolute() {
                return Err(unavailable());
            }
            let resolved = checked_directory(&git_dir.join(candidate), blocked)?;
            if !resolved.starts_with(&anchor) {
                return Err(unavailable());
            }
            resolved
        }
        None => git_dir.clone(),
    };
    // Config parsing executes no helpers. Only explicitly typed safe keys are
    // transferred to the owned config; includes/filter commands are not copied.
    let _config_preflight = read_file(&common.join("config"), 512 * 1024)?;
    let mut config = git2::Config::open(&common.join("config")).map_err(|_| unavailable())?;
    if config
        .get_bool("extensions.worktreeConfig")
        .unwrap_or(false)
        && git_dir.join("config.worktree").is_file()
    {
        let _worktree_config_preflight = read_file(&git_dir.join("config.worktree"), 512 * 1024)?;
        config
            .add_file(
                &git_dir.join("config.worktree"),
                git2::ConfigLevel::Worktree,
                true,
            )
            .map_err(|_| unavailable())?;
    }
    if let Ok(worktree) = config.get_path("core.worktree") {
        let worktree = checked_directory(&git_dir.join(worktree), blocked)?;
        if worktree != anchor {
            return Err(unavailable());
        }
    }
    if config.get_bool("core.bare").unwrap_or(false) {
        return Err(unavailable());
    }
    let format = config
        .get_string("extensions.objectFormat")
        .unwrap_or_else(|_| "sha1".into());
    let storage = config
        .get_string("extensions.refStorage")
        .unwrap_or_else(|_| "files".into());
    if !matches!(format.as_str(), "sha1" | "sha256")
        || !matches!(storage.as_str(), "files" | "reftable")
    {
        return Err(unavailable());
    }
    if !force && format == "sha1" && storage == "files" {
        return Ok(None);
    }
    let objects = checked_directory(&common.join("objects"), blocked)?;
    #[cfg(windows)]
    let trusted_git = super::windows::discover().map_err(|_| unavailable())?;
    let temporary = tempfile::Builder::new()
        .prefix("modelwarden-git-")
        .tempdir()
        .map_err(|_| unavailable())?;
    // `tempfile` creates this outer directory with platform defaults. Recreate
    // the same unique path through the protected-directory backend before any
    // snapshot data is written so the snapshot has a private ancestor on Unix
    // and an owner-only DACL on Windows.
    fs::remove_dir(temporary.path()).map_err(|_| unavailable())?;
    create_private_directory(temporary.path()).map_err(|_| unavailable())?;
    let destination = temporary.path().join("snapshot");
    create_private_directory(&destination).map_err(|_| unavailable())?;
    let mut budget = Budget {
        entries: 0,
        bytes: 0,
        deadline: Instant::now() + Duration::from_secs(5),
    };
    for name in ["HEAD", "index"] {
        copy_file(&git_dir.join(name), &destination.join(name), &mut budget)?;
    }
    for name in ["packed-refs", "shallow", "info/exclude"] {
        copy_file(&common.join(name), &destination.join(name), &mut budget)?;
    }
    copy_tree(
        &common.join("refs"),
        &destination.join("refs"),
        &mut budget,
        0,
    )?;
    for source in [&common, &git_dir] {
        #[cfg(windows)]
        let _directory_guard = super::windows::open_directory(source).map_err(|_| unavailable())?;
        for entry in fs::read_dir(source).map_err(|_| unavailable())? {
            budget.visit()?;
            let entry = entry.map_err(|_| unavailable())?;
            if entry
                .file_name()
                .to_string_lossy()
                .starts_with("sharedindex.")
                && !destination.join(entry.file_name()).exists()
            {
                copy_file(
                    &entry.path(),
                    &destination.join(entry.file_name()),
                    &mut budget,
                )?;
            }
        }
    }
    if storage == "reftable" {
        let tables = common.join("reftable/tables.list");
        let before = read_file(&tables, MAX_FILE)?;
        let table_names = std::str::from_utf8(&before).map_err(|_| unavailable())?;
        for name in table_names.lines().filter(|name| !name.is_empty()) {
            let path = Path::new(name);
            if path.components().count() != 1
                || !matches!(
                    path.components().next(),
                    Some(std::path::Component::Normal(_))
                )
            {
                return Err(unavailable());
            }
            copy_file(
                &common.join("reftable").join(name),
                &destination.join("reftable").join(name),
                &mut budget,
            )?;
        }
        if read_file(&tables, MAX_FILE)? != before {
            return Err(unavailable());
        }
        write_file(&destination.join("reftable/tables.list"), &before)?;
    }
    let config_path = destination.join("config");
    write_file(
        &config_path,
        b"[core]\nrepositoryformatversion = 1\nbare = false\n",
    )?;
    let mut safe = git2::Config::open(&config_path).map_err(|_| unavailable())?;
    if format == "sha256" {
        safe.set_str("extensions.objectFormat", &format)
            .map_err(|_| unavailable())?;
    }
    if storage == "reftable" {
        safe.set_str("extensions.refStorage", &storage)
            .map_err(|_| unavailable())?;
    }
    for key in [
        "core.filemode",
        "core.ignorecase",
        "core.symlinks",
        "core.precomposeUnicode",
        "core.trustctime",
        "core.sparseCheckout",
        "core.sparseCheckoutCone",
        "index.sparse",
    ] {
        if let Ok(value) = config.get_bool(key) {
            safe.set_bool(key, value).map_err(|_| unavailable())?;
        }
    }
    for (key, allowed) in [
        ("core.autocrlf", &["true", "false", "input"][..]),
        ("core.eol", &["lf", "crlf", "native"][..]),
    ] {
        if let Ok(value) = config.get_string(key)
            && allowed.contains(&value.as_str())
        {
            safe.set_str(key, &value).map_err(|_| unavailable())?;
        }
    }
    if config.get_bool("core.sparseCheckout").unwrap_or(false) {
        copy_file(
            &git_dir.join("info/sparse-checkout"),
            &destination.join("info/sparse-checkout"),
            &mut budget,
        )?;
    }
    // Branch tracking reads refspecs only; URLs, credential settings, and
    // executable helper values are deliberately absent.
    let mut entries = config.entries(None).map_err(|_| unavailable())?;
    while let Some(entry) = entries.next() {
        let entry = entry.map_err(|_| unavailable())?;
        if let (Ok(name), Ok(value)) = (entry.name(), entry.value())
            && ((name.starts_with("branch.")
                && (name.ends_with(".remote") || name.ends_with(".merge")))
                || (name.starts_with("remote.") && name.ends_with(".fetch")))
        {
            safe.set_str(name, value).map_err(|_| unavailable())?;
        }
    }
    drop(safe);
    let config_bytes = read_file(&config_path, 512 * 1024)?;
    write_file(&config_path, &config_bytes)?;
    let empty_config = destination.join("empty-config");
    write_file(&empty_config, b"")?;
    let relative = root.strip_prefix(&anchor).map_err(|_| unavailable())?;
    let pathspec = (!relative.as_os_str().is_empty()).then(|| relative.to_owned());
    Ok(Some(Prepared {
        temporary,
        git_dir: destination,
        anchor,
        objects,
        pathspec,
        empty_config,
        #[cfg(windows)]
        trusted_git,
    }))
}

struct Budget {
    entries: usize,
    bytes: usize,
    deadline: Instant,
}
impl Budget {
    fn visit(&mut self) -> Result<(), WrapperAccessError> {
        self.entries += 1;
        if self.entries > MAX_ENTRIES || Instant::now() > self.deadline {
            return Err(unavailable());
        }
        Ok(())
    }
    fn charge(&mut self, bytes: usize) -> Result<(), WrapperAccessError> {
        self.visit()?;
        self.bytes = self.bytes.checked_add(bytes).ok_or_else(unavailable)?;
        if self.bytes > MAX_TOTAL {
            return Err(unavailable());
        }
        Ok(())
    }
}

fn copy_tree(
    source: &Path,
    destination: &Path,
    budget: &mut Budget,
    depth: usize,
) -> Result<(), WrapperAccessError> {
    budget.visit()?;
    if depth > 32 {
        return Err(unavailable());
    }
    let meta = match fs::symlink_metadata(source) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            create_private_directory(destination).map_err(|_| unavailable())?;
            return Ok(());
        }
        Err(_) => return Err(unavailable()),
    };
    if meta.is_file() {
        return copy_file(source, destination, budget);
    }
    if !meta.is_dir() {
        return Err(unavailable());
    }
    #[cfg(windows)]
    let _directory_guard = super::windows::open_directory(source).map_err(|_| unavailable())?;
    create_private_directory(destination).map_err(|_| unavailable())?;
    for entry in fs::read_dir(source).map_err(|_| unavailable())? {
        let entry = entry.map_err(|_| unavailable())?;
        copy_tree(
            &entry.path(),
            &destination.join(entry.file_name()),
            budget,
            depth + 1,
        )?;
    }
    Ok(())
}

fn copy_file(
    source: &Path,
    destination: &Path,
    budget: &mut Budget,
) -> Result<(), WrapperAccessError> {
    if let Some(bytes) = optional_file(source, MAX_FILE)? {
        budget.charge(bytes.len())?;
        write_file(destination, &bytes)?;
    }
    Ok(())
}

fn optional_file(path: &Path, cap: usize) -> Result<Option<Vec<u8>>, WrapperAccessError> {
    match fs::symlink_metadata(path) {
        Ok(_) => read_file(path, cap).map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(unavailable()),
    }
}

fn read_file(path: &Path, cap: usize) -> Result<Vec<u8>, WrapperAccessError> {
    #[cfg(windows)]
    {
        super::windows::read_regular_file(path, cap).map_err(|_| unavailable())
    }
    #[cfg(not(windows))]
    {
        let before = fs::symlink_metadata(path).map_err(|_| unavailable())?;
        if !before.is_file() || before.len() > cap as u64 {
            return Err(unavailable());
        }
        #[cfg(unix)]
        let file = File::from(
            rustix::fs::open(
                path,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::NONBLOCK
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .map_err(|_| unavailable())?,
        );
        #[cfg(not(unix))]
        let file = File::open(path).map_err(|_| unavailable())?;
        let opened = file.metadata().map_err(|_| unavailable())?;
        if !opened.is_file() || opened.len() > cap as u64 {
            return Err(unavailable());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if before.dev() != opened.dev() || before.ino() != opened.ino() {
                return Err(unavailable());
            }
        }
        let mut bytes = Vec::new();
        file.take(cap as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| unavailable())?;
        let after = fs::symlink_metadata(path).map_err(|_| unavailable())?;
        if bytes.len() > cap
            || bytes.len() as u64 != before.len()
            || after.len() != before.len()
            || after.modified().ok() != before.modified().ok()
            || !after.is_file()
        {
            return Err(unavailable());
        }
        Ok(bytes)
    }
}

fn checked_directory(path: &Path, blocked: &[String]) -> Result<PathBuf, WrapperAccessError> {
    enforce_not_blocked_path(path, blocked)?;
    let path = fs::canonicalize(path).map_err(|_| unavailable())?;
    enforce_not_blocked_path(&path, blocked)?;
    #[cfg(windows)]
    super::windows::validate_directory(&path).map_err(|_| unavailable())?;
    if !path.is_dir() {
        return Err(unavailable());
    }
    Ok(path)
}

fn write_file(path: &Path, bytes: &[u8]) -> Result<(), WrapperAccessError> {
    let parent = path.parent().ok_or_else(unavailable)?;
    create_private_directory(parent).map_err(|_| unavailable())?;
    write_protected_file_sync(path, bytes)
        .map_err(|error| error.into_parts().1)
        .map_err(|_| unavailable())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepare_sync_rejects_absolute_or_escaping_gitdir_and_commondir() {
        let outer = tempfile::tempdir().unwrap();
        let outside = outer.path().join("outside-git");
        let work = outer.path().join("repo");
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(&work).unwrap();

        fs::write(
            work.join(".git"),
            format!("gitdir: {}\n", outside.display()),
        )
        .unwrap();
        assert!(prepare_sync(&work, &[], true).is_err());

        fs::write(work.join(".git"), "gitdir: ../outside-git\n").unwrap();
        assert!(prepare_sync(&work, &[], true).is_err());

        fs::remove_file(work.join(".git")).unwrap();
        fs::create_dir_all(work.join(".git")).unwrap();
        fs::write(
            work.join(".git/commondir"),
            format!("{}\n", outside.display()),
        )
        .unwrap();
        assert!(prepare_sync(&work, &[], true).is_err());

        fs::write(work.join(".git/commondir"), "../../outside-git\n").unwrap();
        assert!(prepare_sync(&work, &[], true).is_err());
    }
}
