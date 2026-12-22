//! Explicit, stopped-service repair of historical group-readable/writable
//! ModelWarden log storage. This path never reads or writes log payload bytes.

use mw_core::config::ModelWardenConfig;
use mw_core::sensitive_file::{
    LegacyStorageHandle, LegacyStorageKind, LegacyStorageStatus, apply_legacy_storage_repair,
    is_recognized_legacy_storage_ancestor, legacy_storage_directory_entries,
    open_legacy_storage_child, open_legacy_storage_path,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::io;
use std::net::{SocketAddr, TcpListener};
use std::path::{Component, Path, PathBuf};

const MAX_INVENTORY_ITEMS: usize = 1_024;
const MAX_CONFIGURED_PATH_BYTES: usize = 32_768;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageMigrationAction {
    Plan,
    Apply,
}

#[derive(Clone, Debug, Default)]
pub struct StorageMigrationOptions {
    pub skip_unexpected: bool,
    pub host_override: Option<String>,
    pub port_override: Option<u16>,
    pub active_instance_error: Option<String>,
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
enum EntryState {
    AlreadyProtected,
    NeedsRepair,
    Repaired,
}

#[derive(Clone, Debug, Serialize)]
struct EntryReport {
    path: String,
    kind: String,
    state: EntryState,
    current_mode: Option<String>,
    target_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    old_descriptor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    acl_durability_note: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
struct StorageMigrationReport {
    schema_version: u32,
    action: StorageMigrationAction,
    endpoint: String,
    listener_acquired: Option<bool>,
    applied: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    partial_applied: bool,
    refused: bool,
    roots: Vec<String>,
    entries: Vec<EntryReport>,
    unexpected_entries: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    skipped_unexpected_entries: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    rolled_back_entries: Vec<String>,
    errors: Vec<String>,
}

struct PlannedEntry {
    handle: LegacyStorageHandle,
    report: EntryReport,
}

struct Plan {
    report: StorageMigrationReport,
    entries: BTreeMap<String, PlannedEntry>,
    inventory_seen: usize,
}

/// Run a read-only plan or apply the full, preflighted migration. Apply holds
/// the configured endpoint socket from before preflight until after all
/// permission operations have completed.
pub fn migrate(config: &ModelWardenConfig, action: StorageMigrationAction) -> String {
    migrate_with_options(config, action, &StorageMigrationOptions::default())
}

pub fn migrate_with_options(
    config: &ModelWardenConfig,
    action: StorageMigrationAction,
    options: &StorageMigrationOptions,
) -> String {
    let mut effective_config = config.clone();
    if let Some(host) = &options.host_override {
        effective_config.proxy.host = host.clone();
    }
    if let Some(port) = options.port_override {
        effective_config.proxy.port = port;
    }
    let endpoint = configured_endpoint(&effective_config);
    if matches!(action, StorageMigrationAction::Apply)
        && let Some(active_error) = &options.active_instance_error
    {
        let mut plan = build_plan(&effective_config, action, endpoint, options);
        plan.report.listener_acquired = Some(false);
        plan.report.errors.push(active_error.clone());
        plan.report.errors.sort();
        plan.report.errors.dedup();
        plan.report.refused = true;
        return encode_report(&plan.report);
    }
    let listener = if matches!(action, StorageMigrationAction::Apply) {
        match bind_endpoint(&effective_config) {
            Ok(listener) => Some(listener),
            Err(error) => {
                let mut plan = build_plan(&effective_config, action, endpoint.clone(), options);
                plan.report.listener_acquired = Some(false);
                plan.report
                    .errors
                    .push(format!("proxy endpoint {endpoint}: {error}"));
                plan.report.errors.sort();
                plan.report.refused = true;
                return encode_report(&plan.report);
            }
        }
    } else {
        None
    };

    let mut plan = build_plan(&effective_config, action, endpoint, options);
    if matches!(action, StorageMigrationAction::Apply) {
        plan.report.listener_acquired = Some(listener.is_some());
    }
    plan.report.refused =
        !plan.report.errors.is_empty() || !plan.report.unexpected_entries.is_empty();
    if matches!(action, StorageMigrationAction::Apply) && !plan.report.refused {
        plan.report.applied = true;
        #[cfg(unix)]
        let mut repaired_snapshots: Vec<(PathBuf, u64, u64, u32)> = Vec::new();
        #[cfg(not(unix))]
        let mut repaired_any = false;
        let mut failed = false;
        for planned in plan.entries.values_mut() {
            #[cfg(unix)]
            let pre_repair = capture_unix_rollback_snapshot(planned.handle.path());
            match apply_legacy_storage_repair(&planned.handle) {
                Ok(status) => {
                    let mutation_occurred = status.mutation_occurred;
                    if mutation_occurred {
                        #[cfg(unix)]
                        if let Some(snap) = pre_repair {
                            repaired_snapshots.push(snap);
                        }
                        #[cfg(not(unix))]
                        {
                            repaired_any = true;
                        }
                    }
                    planned.report = entry_report(status, mutation_occurred);
                }
                Err(error) => {
                    failed = true;
                    plan.report.applied = false;
                    plan.report.errors.push(format!(
                        "{}: {error}",
                        planned.handle.path().to_string_lossy()
                    ));
                    break;
                }
            }
        }
        if failed {
            #[cfg(unix)]
            {
                let mut rollback_incomplete = false;
                for (path, dev, ino, mode) in repaired_snapshots.into_iter().rev() {
                    match restore_unix_rollback_snapshot(&path, dev, ino, mode) {
                        Ok(()) => plan
                            .report
                            .rolled_back_entries
                            .push(path.to_string_lossy().into_owned()),
                        Err(err) => {
                            rollback_incomplete = true;
                            plan.report.errors.push(format!(
                                "{}: rollback failed: {err}",
                                path.to_string_lossy()
                            ));
                        }
                    }
                }
                plan.report.partial_applied = rollback_incomplete;
            }
            #[cfg(not(unix))]
            {
                plan.report.partial_applied = repaired_any;
            }
        }
        plan.report.errors.sort();
        plan.report.errors.dedup();
        plan.report.refused = !plan.report.errors.is_empty();
    }
    plan.report.entries = plan
        .entries
        .into_values()
        .map(|entry| entry.report)
        .collect();
    encode_report(&plan.report)
}

fn encode_report(report: &StorageMigrationReport) -> String {
    // Serialization cannot fail for these plain, bounded report types. Keep a
    // deterministic fallback so command errors still honor the JSON contract.
    serde_json::to_string_pretty(report).unwrap_or_else(|_| {
        r#"{"schema_version":1,"refused":true,"errors":["report serialization failed"]}"#
            .to_string()
    })
}

fn build_plan(
    config: &ModelWardenConfig,
    action: StorageMigrationAction,
    endpoint: String,
    options: &StorageMigrationOptions,
) -> Plan {
    let mut plan = Plan {
        report: StorageMigrationReport {
            schema_version: 1,
            action,
            endpoint,
            listener_acquired: None,
            applied: false,
            partial_applied: false,
            refused: false,
            roots: Vec::new(),
            entries: Vec::new(),
            unexpected_entries: Vec::new(),
            skipped_unexpected_entries: Vec::new(),
            rolled_back_entries: Vec::new(),
            errors: Vec::new(),
        },
        entries: BTreeMap::new(),
        inventory_seen: 0,
    };
    let cwd = match std::env::current_dir() {
        Ok(cwd) => cwd,
        Err(error) => {
            plan.report
                .errors
                .push(format!("current directory: {error}"));
            return plan;
        }
    };
    let configured = [&config.audit.log_dir, &config.logging.folder];
    let mut roots = BTreeSet::new();
    for raw in configured {
        if raw.len() > MAX_CONFIGURED_PATH_BYTES {
            plan.report.errors.push(format!(
                "invalid log directory: configured path exceeds the bounded migration limit ({} > {MAX_CONFIGURED_PATH_BYTES} bytes)",
                raw.len()
            ));
            continue;
        }
        match absolute_log_path(Path::new(raw), &cwd) {
            Ok(path) => {
                roots.insert(path);
            }
            Err(error) => plan
                .report
                .errors
                .push(format!("invalid log directory {raw:?}: {error}")),
        }
    }
    for root in roots {
        plan.report.roots.push(root.to_string_lossy().into_owned());
        plan_directory_ancestors(&root, &mut plan);
        match open_legacy_storage_path(&root, LegacyStorageKind::Directory) {
            Ok(handle) => {
                scan_log_directory(&handle, &mut plan, options.skip_unexpected);
                add_handle(handle, &mut plan);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => plan
                .report
                .errors
                .push(format!("{}: {error}", root.display())),
        }
    }
    plan.report.roots.sort();
    plan.report.errors.sort();
    plan.report.errors.dedup();
    plan.report.unexpected_entries.sort();
    plan.report.skipped_unexpected_entries.sort();
    plan.report.entries = plan
        .entries
        .values()
        .map(|entry| entry.report.clone())
        .collect();
    plan
}

fn plan_directory_ancestors(root: &Path, plan: &mut Plan) {
    let mut current = PathBuf::new();
    for component in root.components() {
        match component {
            Component::Prefix(prefix) => current.push(prefix.as_os_str()),
            Component::RootDir => current.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => return,
            Component::Normal(name) => {
                current.push(name);
                if is_recognized_legacy_storage_ancestor(&current) {
                    match open_legacy_storage_path(&current, LegacyStorageKind::Directory) {
                        Ok(handle) => add_handle(handle, plan),
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        Err(error) => plan
                            .report
                            .errors
                            .push(format!("{}: {error}", current.display())),
                    }
                }
            }
        }
    }
}

fn scan_log_directory(directory: &LegacyStorageHandle, plan: &mut Plan, skip_unexpected: bool) {
    let names = match bounded_directory_entries(directory, plan) {
        Ok(names) => names,
        Err(()) => return,
    };
    for name in names {
        if recognized_log_file(&name) {
            inspect_child(directory, &name, LegacyStorageKind::RegularFile, plan);
        } else if recognized_child_directory(&name) {
            let child_path = directory.path().join(&name);
            match open_legacy_storage_child(directory, &name, LegacyStorageKind::Directory) {
                Ok(child) => {
                    scan_recognized_subdirectory(&child, &name, plan, skip_unexpected);
                    add_handle(child, plan);
                }
                Err(error) => plan
                    .report
                    .errors
                    .push(format!("{}: {error}", child_path.display())),
            }
        } else {
            record_unexpected_entry(directory.path(), &name, plan, skip_unexpected);
        }
    }
}

fn scan_recognized_subdirectory(
    directory: &LegacyStorageHandle,
    name: &OsStr,
    plan: &mut Plan,
    skip_unexpected: bool,
) {
    let allowed: fn(&OsStr) -> bool = match name.to_str() {
        Some("diagnostics") => diagnostics_file,
        Some("session-replay") => session_replay_file,
        Some("replay") => replay_file,
        _ => return,
    };
    let names = match bounded_directory_entries(directory, plan) {
        Ok(names) => names,
        Err(()) => return,
    };
    for child in names {
        if allowed(&child) {
            inspect_child(directory, &child, LegacyStorageKind::RegularFile, plan);
        } else {
            record_unexpected_entry(directory.path(), &child, plan, skip_unexpected);
        }
    }
}

fn is_benign_unexpected_entry(name: &OsStr) -> bool {
    let Some(text) = name.to_str() else {
        return false;
    };
    matches!(
        text,
        ".DS_Store" | "Thumbs.db" | "desktop.ini" | "Desktop.ini" | ".localized"
    ) || text.starts_with("._")
}

fn record_unexpected_entry(parent: &Path, name: &OsStr, plan: &mut Plan, skip_unexpected: bool) {
    let rendered = parent.join(name).to_string_lossy().into_owned();
    if skip_unexpected && is_benign_unexpected_entry(name) {
        plan.report.skipped_unexpected_entries.push(rendered);
    } else {
        plan.report.unexpected_entries.push(rendered);
    }
}

fn bounded_directory_entries(
    directory: &LegacyStorageHandle,
    plan: &mut Plan,
) -> Result<Vec<std::ffi::OsString>, ()> {
    let remaining = MAX_INVENTORY_ITEMS.saturating_sub(plan.inventory_seen);
    match legacy_storage_directory_entries(directory, remaining) {
        Ok(names) => {
            plan.inventory_seen += names.len();
            Ok(names)
        }
        Err(error) => {
            plan.report.errors.push(format!(
                "{}: cannot enumerate pinned log directory: {error}",
                directory.path().display()
            ));
            Err(())
        }
    }
}

fn inspect_child(
    directory: &LegacyStorageHandle,
    name: &OsStr,
    kind: LegacyStorageKind,
    plan: &mut Plan,
) {
    let path = directory.path().join(name);
    match open_legacy_storage_child(directory, name, kind) {
        Ok(handle) => add_handle(handle, plan),
        Err(error) => plan
            .report
            .errors
            .push(format!("{}: {error}", path.display())),
    }
}

fn add_handle(handle: LegacyStorageHandle, plan: &mut Plan) {
    let path = handle.path().to_string_lossy().into_owned();
    if plan.entries.contains_key(&path) {
        return;
    }
    match handle.status() {
        Ok(status) => {
            let report = entry_report(status, false);
            plan.entries.insert(path, PlannedEntry { handle, report });
        }
        Err(error) => plan.report.errors.push(format!("{path}: {error}")),
    }
}

fn entry_report(status: LegacyStorageStatus, mutation_occurred: bool) -> EntryReport {
    let old_descriptor = status
        .pre_repair_descriptor
        .clone()
        .or_else(|| status.security_descriptor.clone());
    EntryReport {
        path: status.path.to_string_lossy().into_owned(),
        kind: match status.kind {
            LegacyStorageKind::Directory => "directory",
            LegacyStorageKind::RegularFile => "file",
        }
        .into(),
        state: if mutation_occurred {
            EntryState::Repaired
        } else if status.needs_repair {
            EntryState::NeedsRepair
        } else {
            EntryState::AlreadyProtected
        },
        current_mode: status.mode.map(|mode| format!("{mode:04o}")),
        target_mode: status.target_mode.map(|mode| format!("{mode:04o}")),
        old_descriptor,
        acl_durability_note: status.acl_durability_note,
    }
}

fn recognized_log_file(name: &OsStr) -> bool {
    matches!(
        name.to_str(),
        Some("audit_chain.jsonl" | "audit_chain_evidence.jsonl" | ".audit-chain-signing-key")
    ) || audit_file(name)
        || audit_index_file(name)
        || mw_file(name)
        || failover_file(name)
        || usage_journal_file(name)
}

fn audit_index_file(name: &OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return false;
    };
    if matches!(
        name,
        "audit-index.sqlite3"
            | "audit-index.sqlite3-wal"
            | "audit-index.sqlite3-shm"
            | "audit-index.sqlite3-journal"
    ) {
        return true;
    }
    let Some(rest) = name.strip_prefix(".audit-index-") else {
        return false;
    };
    let Some(uuid_part) = rest
        .strip_suffix(".sqlite3")
        .or_else(|| rest.strip_suffix(".sqlite3-wal"))
        .or_else(|| rest.strip_suffix(".sqlite3-shm"))
        .or_else(|| rest.strip_suffix(".sqlite3-journal"))
    else {
        return false;
    };
    uuid::Uuid::parse_str(uuid_part).is_ok()
}

fn recognized_child_directory(name: &OsStr) -> bool {
    matches!(
        name.to_str(),
        Some("diagnostics" | "session-replay" | "replay")
    )
}

fn audit_file(name: &OsStr) -> bool {
    numbered_jsonl(name, "audit-") || compressed_audit_file(name)
}

/// A compressed audit day (`audit-YYYY-MM-DD.jsonl.gz`) or a temporary the
/// daily compression or a day restore left behind. Both are written owner-only.
fn compressed_audit_file(name: &OsStr) -> bool {
    name.to_str().is_some_and(|name| {
        mw_core::audit_day_file::compressed_logical_name(name).is_some()
            || mw_core::audit_day_file::temporary_day(name).is_some()
    })
}

fn mw_file(name: &OsStr) -> bool {
    numbered_jsonl(name, "mw-")
}

fn failover_file(name: &OsStr) -> bool {
    numbered_jsonl(name, "failovers-")
}

fn usage_journal_file(name: &OsStr) -> bool {
    numbered_jsonl(name, "usage-")
}

fn numbered_jsonl(name: &OsStr, prefix: &str) -> bool {
    name.to_str().is_some_and(|name| {
        name.strip_prefix(prefix)
            .is_some_and(|tail| tail.len() > ".jsonl".len() && tail.ends_with(".jsonl"))
    })
}

fn diagnostics_file(name: &OsStr) -> bool {
    matches!(name.to_str(), Some("errors.jsonl" | "traces.jsonl"))
}

fn session_replay_file(name: &OsStr) -> bool {
    numbered_jsonl(name, "session-replay-")
}

fn replay_file(name: &OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return false;
    };
    if let Some(job_id) = name
        .strip_prefix("replay-")
        .and_then(|tail| tail.strip_suffix(".checkpoint.json"))
    {
        return uuid::Uuid::parse_str(job_id)
            .is_ok_and(|parsed| parsed.hyphenated().to_string() == job_id);
    }
    numbered_jsonl(OsStr::new(name), "replay-")
}

#[cfg(unix)]
fn capture_unix_rollback_snapshot(path: &Path) -> Option<(PathBuf, u64, u64, u32)> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    Some((
        path.to_path_buf(),
        meta.dev(),
        meta.ino(),
        meta.mode() & 0o7777,
    ))
}

#[cfg(unix)]
fn restore_unix_rollback_snapshot(path: &Path, dev: u64, ino: u64, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if meta.dev() != dev || meta.ino() != ino {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "entry identity changed before rollback",
        ));
    }
    file.set_permissions(std::fs::Permissions::from_mode(mode))
}

fn absolute_log_path(path: &Path, cwd: &Path) -> io::Result<PathBuf> {
    let raw_len = path.as_os_str().len();
    if raw_len > MAX_CONFIGURED_PATH_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "configured path exceeds the bounded migration limit",
        ));
    }
    let cwd_prefix_len = if path.is_absolute() {
        0
    } else {
        let joined = cwd
            .as_os_str()
            .len()
            .checked_add(1)
            .and_then(|n| n.checked_add(raw_len));
        if joined.is_none_or(|n| n > MAX_CONFIGURED_PATH_BYTES) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "normalized path exceeds the bounded migration limit",
            ));
        }
        cwd.as_os_str().len()
    };
    let _ = cwd_prefix_len;
    let mut result = PathBuf::new();
    let mut cumulative_bytes = 0usize;
    let source_iter = if path.is_absolute() {
        vec![path.components()]
    } else {
        vec![cwd.components(), path.components()]
    };
    for components in source_iter {
        for component in components {
            match component {
                Component::Prefix(prefix) => {
                    let add = prefix.as_os_str().len();
                    cumulative_bytes = cumulative_bytes.checked_add(add).ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "normalized path exceeds the bounded migration limit",
                        )
                    })?;
                    if cumulative_bytes > MAX_CONFIGURED_PATH_BYTES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "normalized path exceeds the bounded migration limit",
                        ));
                    }
                    result.push(prefix.as_os_str());
                }
                Component::RootDir => {
                    cumulative_bytes = cumulative_bytes.checked_add(1).ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "normalized path exceeds the bounded migration limit",
                        )
                    })?;
                    if cumulative_bytes > MAX_CONFIGURED_PATH_BYTES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "normalized path exceeds the bounded migration limit",
                        ));
                    }
                    result.push(component.as_os_str());
                }
                Component::CurDir => {}
                Component::Normal(value) => {
                    let sep = usize::from(!result.as_os_str().is_empty());
                    cumulative_bytes = cumulative_bytes
                        .checked_add(sep)
                        .and_then(|n| n.checked_add(value.len()))
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "normalized path exceeds the bounded migration limit",
                            )
                        })?;
                    if cumulative_bytes > MAX_CONFIGURED_PATH_BYTES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "normalized path exceeds the bounded migration limit",
                        ));
                    }
                    result.push(value);
                }
                Component::ParentDir => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "parent traversal is not accepted by the explicit storage migration",
                    ));
                }
            }
        }
    }
    Ok(result)
}

fn configured_endpoint(config: &ModelWardenConfig) -> String {
    match config.proxy.host.parse::<std::net::IpAddr>() {
        Ok(host) => SocketAddr::new(host, config.proxy.port).to_string(),
        Err(_) => format!("{}:{}", config.proxy.host, config.proxy.port),
    }
}

fn bind_endpoint(config: &ModelWardenConfig) -> io::Result<TcpListener> {
    if config.proxy.port == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "configured proxy port 0 cannot prove exclusive ownership of the runtime endpoint",
        ));
    }
    let host = config
        .proxy
        .host
        .parse::<std::net::IpAddr>()
        .map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("configured proxy host is not an IP address: {error}"),
            )
        })?;
    let listener = TcpListener::bind(SocketAddr::new(host, config.proxy.port))?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    fn migration_config(root: &Path) -> ModelWardenConfig {
        let mut config = ModelWardenConfig::default_valid();
        let path = root.to_string_lossy().into_owned();
        config.audit.log_dir = path.clone();
        config.logging.folder = path;
        config.proxy.host = "127.0.0.1".into();
        config.proxy.port = unused_loopback_port();
        config
    }

    fn unused_loopback_port() -> u16 {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.local_addr().unwrap().port()
    }

    #[cfg(unix)]
    fn set_mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn filename_allowlist_is_narrow_and_deterministic() {
        for name in [
            "audit-2026-09-24.jsonl",
            "mw-events.jsonl",
            "failovers-2026-09-24.jsonl",
            "audit_chain.jsonl",
            "audit_chain_evidence.jsonl",
            ".audit-chain-signing-key",
        ] {
            assert!(recognized_log_file(OsStr::new(name)), "{name}");
        }
        for name in [
            "audit-.jsonl",
            "audit-not-json",
            "other.jsonl",
            "diagnostics.jsonl",
        ] {
            assert!(!recognized_log_file(OsStr::new(name)), "{name}");
        }
        assert!(diagnostics_file(OsStr::new("errors.jsonl")));
        assert!(!diagnostics_file(OsStr::new("extra.jsonl")));
        assert!(session_replay_file(OsStr::new("session-replay-001.jsonl")));
        assert!(replay_file(OsStr::new("replay-001.jsonl")));
        assert!(replay_file(OsStr::new(
            "replay-00000000-0000-0000-0000-000000000001.checkpoint.json"
        )));
        assert!(!replay_file(OsStr::new(
            "replay-not-a-uuid.checkpoint.json"
        )));
        assert!(!replay_file(OsStr::new(
            "replay-00000000-0000-0000-0000-000000000001.checkpoint.json.tmp"
        )));
    }

    #[test]
    fn compressed_audit_days_and_their_temporaries_are_recognized() {
        for name in [
            "audit-2026-09-24.jsonl.gz",
            ".audit-2026-09-24.jsonl.gz.0123456789abcdef0123456789abcdef.tmp",
            ".audit-2026-09-24.jsonl.0123456789abcdef0123456789abcdef.tmp",
        ] {
            assert!(recognized_log_file(OsStr::new(name)), "{name}");
        }
        for name in [
            "audit-2026-13-01.jsonl.gz",
            "audit-events.jsonl.gz",
            "audit-2026-09-24.jsonl.gz.bak",
            ".audit-2026-09-24.jsonl.gz.short.tmp",
            ".audit-2026-09-24.jsonl.gz.0123456789ABCDEF0123456789ABCDEF.tmp",
            ".other.jsonl.0123456789abcdef0123456789abcdef.tmp",
            "mw-2026-09-24.jsonl.gz",
        ] {
            assert!(!recognized_log_file(OsStr::new(name)), "{name}");
        }
    }

    #[test]
    fn report_json_is_stable_for_identical_plan_data() {
        let report = StorageMigrationReport {
            schema_version: 1,
            action: StorageMigrationAction::Plan,
            endpoint: "127.0.0.1:3758".into(),
            listener_acquired: None,
            applied: false,
            partial_applied: false,
            refused: false,
            roots: vec!["/tmp/logs".into()],
            entries: vec![EntryReport {
                path: "/tmp/logs/audit-2026-09-24.jsonl".into(),
                kind: "file".into(),
                state: EntryState::NeedsRepair,
                current_mode: Some("0664".into()),
                target_mode: Some("0600".into()),
                old_descriptor: Some("O:BAG:BAD:(A;;FA;;;BA)".into()),
                acl_durability_note: None,
            }],
            unexpected_entries: Vec::new(),
            skipped_unexpected_entries: Vec::new(),
            rolled_back_entries: Vec::new(),
            errors: Vec::new(),
        };
        assert_eq!(encode_report(&report), encode_report(&report));
        assert!(encode_report(&report).contains("\"current_mode\": \"0664\""));
        assert!(encode_report(&report).contains("\"old_descriptor\": \"O:BAG:BAD:(A;;FA;;;BA)\""));
    }

    #[test]
    fn apply_refuses_port_zero_before_any_storage_change() {
        let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let logs = temp.path().join("logs");
        mw_core::sensitive_file::create_private_directory(&logs).unwrap();
        let mut config = migration_config(&logs);
        config.proxy.port = 0;

        let report: serde_json::Value =
            serde_json::from_str(&migrate(&config, StorageMigrationAction::Apply)).unwrap();
        assert_eq!(report["refused"], true);
        assert_eq!(report["listener_acquired"], false);
        assert_eq!(report["applied"], false);
        assert!(report["errors"].as_array().unwrap().iter().any(|error| {
            error
                .as_str()
                .is_some_and(|error| error.contains("port 0 cannot prove exclusive ownership"))
        }));
    }

    #[cfg(unix)]
    #[test]
    fn common_modelwarden_tree_plan_and_apply_cover_recognized_paths_without_changing_bytes() {
        let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let modelwarden = temp.path().join(".modelwarden");
        let logs = modelwarden.join("logs");
        let diagnostics = logs.join("diagnostics");
        let session_replay = logs.join("session-replay");
        let replay = logs.join("replay");
        for directory in [&modelwarden, &logs, &diagnostics, &session_replay, &replay] {
            std::fs::create_dir(directory).unwrap();
            set_mode(directory, 0o775);
        }
        let files = [
            logs.join("audit-2026-09-24.jsonl"),
            logs.join("mw-events.jsonl"),
            logs.join("failovers-2026-09-24.jsonl"),
            logs.join("audit_chain.jsonl"),
            logs.join("audit_chain_evidence.jsonl"),
            logs.join(".audit-chain-signing-key"),
            diagnostics.join("errors.jsonl"),
            diagnostics.join("traces.jsonl"),
            session_replay.join("session-replay-001.jsonl"),
            replay.join("replay-001.jsonl"),
            replay.join("replay-00000000-0000-0000-0000-000000000001.checkpoint.json"),
        ];
        let payload = b"opaque existing log bytes\n";
        for file in &files {
            std::fs::write(file, payload).unwrap();
            set_mode(file, 0o664);
        }
        let config = migration_config(&logs);

        let plan: serde_json::Value =
            serde_json::from_str(&migrate(&config, StorageMigrationAction::Plan)).unwrap();
        assert_eq!(plan["refused"], false);
        assert_eq!(plan["roots"].as_array().unwrap().len(), 1);
        let planned_paths = plan["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["path"].as_str().unwrap().to_string())
            .collect::<BTreeSet<_>>();
        for path in [
            &modelwarden,
            &logs,
            &diagnostics,
            &session_replay,
            &replay,
            &files[0],
            &files[6],
            &files[8],
            &files[9],
            &files[10],
        ] {
            assert!(planned_paths.contains(&path.to_string_lossy().into_owned()));
        }
        assert_eq!(
            std::fs::metadata(&modelwarden).unwrap().mode() & 0o777,
            0o775
        );
        assert_eq!(std::fs::metadata(&logs).unwrap().mode() & 0o777, 0o775);
        assert_eq!(std::fs::read(&files[0]).unwrap(), payload);

        let applied: serde_json::Value =
            serde_json::from_str(&migrate(&config, StorageMigrationAction::Apply)).unwrap();
        assert_eq!(applied["refused"], false);
        assert_eq!(applied["applied"], true);
        assert_eq!(applied["listener_acquired"], true);
        for directory in [&modelwarden, &logs, &diagnostics, &session_replay, &replay] {
            assert_eq!(std::fs::metadata(directory).unwrap().mode() & 0o777, 0o700);
        }
        for file in &files {
            assert_eq!(std::fs::metadata(file).unwrap().mode() & 0o777, 0o600);
            assert_eq!(std::fs::read(file).unwrap(), payload);
        }

        let repeated: serde_json::Value =
            serde_json::from_str(&migrate(&config, StorageMigrationAction::Apply)).unwrap();
        assert_eq!(repeated["refused"], false);
        assert_eq!(repeated["applied"], true);
        assert!(repeated["entries"].as_array().unwrap().iter().all(|entry| {
            entry["state"] == "already_protected" && entry["current_mode"] == entry["target_mode"]
        }));
        for file in &files {
            assert_eq!(std::fs::read(file).unwrap(), payload);
        }
    }

    #[cfg(unix)]
    #[test]
    fn deep_recognized_root_plans_and_repairs_every_repairable_ancestor() {
        let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let modelwarden = temp.path().join(".modelwarden");
        let logs = modelwarden.join("logs");
        let diagnostics = logs.join("diagnostics");
        for directory in [&modelwarden, &logs, &diagnostics] {
            std::fs::create_dir(directory).unwrap();
            set_mode(directory, 0o775);
        }
        let config = migration_config(&diagnostics);

        let plan: serde_json::Value =
            serde_json::from_str(&migrate(&config, StorageMigrationAction::Plan)).unwrap();
        assert_eq!(plan["refused"], false);
        let planned_paths = plan["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["path"].as_str().unwrap().to_string())
            .collect::<BTreeSet<_>>();
        for directory in [&modelwarden, &logs, &diagnostics] {
            assert!(planned_paths.contains(&directory.to_string_lossy().into_owned()));
            assert_eq!(std::fs::metadata(directory).unwrap().mode() & 0o777, 0o775);
        }

        let applied: serde_json::Value =
            serde_json::from_str(&migrate(&config, StorageMigrationAction::Apply)).unwrap();
        assert_eq!(applied["refused"], false);
        assert_eq!(applied["applied"], true);
        for directory in [&modelwarden, &logs, &diagnostics] {
            assert_eq!(std::fs::metadata(directory).unwrap().mode() & 0o777, 0o700);
        }
    }

    #[cfg(unix)]
    #[test]
    fn unexpected_entry_refuses_apply_before_any_permission_change() {
        let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let modelwarden = temp.path().join(".modelwarden");
        let logs = modelwarden.join("logs");
        std::fs::create_dir(&modelwarden).unwrap();
        std::fs::create_dir(&logs).unwrap();
        set_mode(&modelwarden, 0o775);
        set_mode(&logs, 0o775);
        let recognized = logs.join("audit-2026-09-24.jsonl");
        let unexpected = logs.join("operator-notes.txt");
        std::fs::write(&recognized, b"keep me\n").unwrap();
        std::fs::write(&unexpected, b"also keep me\n").unwrap();
        set_mode(&recognized, 0o664);
        let config = migration_config(&logs);

        let report: serde_json::Value =
            serde_json::from_str(&migrate(&config, StorageMigrationAction::Apply)).unwrap();
        assert_eq!(report["refused"], true);
        assert_eq!(report["applied"], false);
        assert_eq!(report["unexpected_entries"].as_array().unwrap().len(), 1);
        assert_eq!(
            std::fs::metadata(&modelwarden).unwrap().mode() & 0o777,
            0o775
        );
        assert_eq!(std::fs::metadata(&logs).unwrap().mode() & 0o777, 0o775);
        assert_eq!(
            std::fs::metadata(&recognized).unwrap().mode() & 0o777,
            0o664
        );
        assert_eq!(std::fs::read(&recognized).unwrap(), b"keep me\n");
        assert_eq!(std::fs::read(&unexpected).unwrap(), b"also keep me\n");
    }

    #[cfg(unix)]
    #[test]
    fn unsafe_recognized_objects_refuse_apply_before_any_permission_change() {
        use std::os::unix::fs::symlink;

        #[derive(Clone, Copy)]
        enum UnsafeLeaf {
            Symlink,
            HardLink,
            Directory,
        }

        for unsafe_leaf in [
            UnsafeLeaf::Symlink,
            UnsafeLeaf::HardLink,
            UnsafeLeaf::Directory,
        ] {
            let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
            let modelwarden = temp.path().join(".modelwarden");
            let logs = modelwarden.join("logs");
            std::fs::create_dir(&modelwarden).unwrap();
            std::fs::create_dir(&logs).unwrap();
            set_mode(&modelwarden, 0o775);
            set_mode(&logs, 0o775);
            let recognized = logs.join("audit-2026-09-24.jsonl");
            let payload = b"unsafe leaf payload must remain unchanged\n";
            let outside = temp.path().join("outside-log");
            match unsafe_leaf {
                UnsafeLeaf::Symlink => {
                    std::fs::write(&outside, payload).unwrap();
                    set_mode(&outside, 0o600);
                    symlink(&outside, &recognized).unwrap();
                }
                UnsafeLeaf::HardLink => {
                    std::fs::write(&recognized, payload).unwrap();
                    set_mode(&recognized, 0o664);
                    std::fs::hard_link(&recognized, &outside).unwrap();
                }
                UnsafeLeaf::Directory => {
                    std::fs::create_dir(&recognized).unwrap();
                    set_mode(&recognized, 0o775);
                }
            }
            let config = migration_config(&logs);

            let report: serde_json::Value =
                serde_json::from_str(&migrate(&config, StorageMigrationAction::Apply)).unwrap();
            assert_eq!(report["refused"], true);
            assert_eq!(report["applied"], false);
            assert!(!report["errors"].as_array().unwrap().is_empty());
            assert_eq!(
                std::fs::metadata(&modelwarden).unwrap().mode() & 0o777,
                0o775
            );
            assert_eq!(std::fs::metadata(&logs).unwrap().mode() & 0o777, 0o775);
            match unsafe_leaf {
                UnsafeLeaf::Symlink => assert_eq!(std::fs::read(&outside).unwrap(), payload),
                UnsafeLeaf::HardLink => {
                    assert_eq!(
                        std::fs::metadata(&recognized).unwrap().mode() & 0o777,
                        0o664
                    );
                    assert_eq!(std::fs::read(&recognized).unwrap(), payload);
                    assert_eq!(std::fs::read(&outside).unwrap(), payload);
                }
                UnsafeLeaf::Directory => {
                    assert!(recognized.is_dir());
                    assert_eq!(
                        std::fs::metadata(&recognized).unwrap().mode() & 0o777,
                        0o775
                    );
                }
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_usage_journal_file_is_repaired_not_refused() {
        let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let logs = temp.path().join("logs");
        std::fs::create_dir(&logs).unwrap();
        set_mode(&logs, 0o775);
        let audit = logs.join("audit-2026-11-01.jsonl");
        let usage = logs.join("usage-2026-11-01.jsonl");
        for file in [&audit, &usage] {
            std::fs::write(file, b"opaque existing log bytes\n").unwrap();
            set_mode(file, 0o664);
        }
        let config = migration_config(&logs);

        let plan: serde_json::Value =
            serde_json::from_str(&migrate(&config, StorageMigrationAction::Plan)).unwrap();
        assert_eq!(plan["refused"], false, "{plan}");
        assert!(plan["unexpected_entries"].as_array().unwrap().is_empty());
        let entries = plan["entries"].as_array().unwrap();
        let find = |path: &Path| {
            entries
                .iter()
                .find(|entry| entry["path"].as_str() == Some(&path.to_string_lossy()))
                .unwrap_or_else(|| panic!("no planned entry for {}", path.display()))
        };
        let audit_entry = find(&audit);
        let usage_entry = find(&usage);
        assert_eq!(audit_entry["target_mode"], "0600", "{plan}");
        assert_eq!(usage_entry["target_mode"], "0600", "{plan}");
        assert_eq!(audit_entry["target_mode"], usage_entry["target_mode"]);

        let applied: serde_json::Value =
            serde_json::from_str(&migrate(&config, StorageMigrationAction::Apply)).unwrap();
        assert_eq!(applied["refused"], false, "{applied}");
        assert_eq!(applied["applied"], true, "{applied}");
        for file in [&audit, &usage] {
            assert_eq!(std::fs::metadata(file).unwrap().mode() & 0o777, 0o600);
            assert_eq!(std::fs::read(file).unwrap(), b"opaque existing log bytes\n");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_non_journal_usage_name_is_still_unexpected() {
        let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let logs = temp.path().join("logs");
        std::fs::create_dir(&logs).unwrap();
        set_mode(&logs, 0o775);
        let audit = logs.join("audit-2026-11-01.jsonl");
        let unexpected = logs.join("usage-notes.txt");
        std::fs::write(&audit, b"keep me\n").unwrap();
        std::fs::write(&unexpected, b"also keep me\n").unwrap();
        set_mode(&audit, 0o664);
        let config = migration_config(&logs);

        assert!(!recognized_log_file(OsStr::new("usage-notes.txt")));
        let report: serde_json::Value =
            serde_json::from_str(&migrate(&config, StorageMigrationAction::Plan)).unwrap();
        assert_eq!(report["refused"], true, "{report}");
        assert_eq!(
            report["unexpected_entries"],
            serde_json::json!([unexpected.to_string_lossy().into_owned()])
        );
        assert!(
            !report["entries"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| { entry["path"].as_str() == Some(&unexpected.to_string_lossy()) })
        );
    }

    #[cfg(unix)]
    #[test]
    fn audit_index_sqlite_files_are_recognized_and_repaired() {
        let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let logs = temp.path().join("logs");
        std::fs::create_dir(&logs).unwrap();
        set_mode(&logs, 0o775);
        let uuid = "12345678-1234-1234-1234-123456789abc";
        let files = [
            logs.join("audit-2026-11-01.jsonl"),
            logs.join("audit-index.sqlite3"),
            logs.join("audit-index.sqlite3-wal"),
            logs.join("audit-index.sqlite3-shm"),
            logs.join("audit-index.sqlite3-journal"),
            logs.join(format!(".audit-index-{uuid}.sqlite3")),
            logs.join(format!(".audit-index-{uuid}.sqlite3-wal")),
            logs.join(format!(".audit-index-{uuid}.sqlite3-shm")),
        ];
        for file in &files {
            std::fs::write(file, b"sqlite bytes\n").unwrap();
            set_mode(file, 0o664);
        }
        let config = migration_config(&logs);

        let plan: serde_json::Value =
            serde_json::from_str(&migrate(&config, StorageMigrationAction::Plan)).unwrap();
        assert_eq!(plan["refused"], false, "{plan}");
        assert!(plan["unexpected_entries"].as_array().unwrap().is_empty());

        let applied: serde_json::Value =
            serde_json::from_str(&migrate(&config, StorageMigrationAction::Apply)).unwrap();
        assert_eq!(applied["refused"], false, "{applied}");
        assert_eq!(applied["applied"], true, "{applied}");
        for file in &files {
            assert_eq!(std::fs::metadata(file).unwrap().mode() & 0o777, 0o600);
        }
    }

    #[cfg(unix)]
    #[test]
    fn skip_unexpected_leaves_ds_store_untouched_while_repairing_recognized_entries() {
        let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let logs = temp.path().join("logs");
        std::fs::create_dir(&logs).unwrap();
        set_mode(&logs, 0o775);
        let audit = logs.join("audit-2026-11-01.jsonl");
        let ds_store = logs.join(".DS_Store");
        std::fs::write(&audit, b"keep me\n").unwrap();
        std::fs::write(&ds_store, b"finder\n").unwrap();
        set_mode(&audit, 0o664);
        set_mode(&ds_store, 0o644);
        let config = migration_config(&logs);

        let opts = StorageMigrationOptions {
            skip_unexpected: true,
            ..Default::default()
        };
        let applied: serde_json::Value = serde_json::from_str(&migrate_with_options(
            &config,
            StorageMigrationAction::Apply,
            &opts,
        ))
        .unwrap();
        assert_eq!(applied["refused"], false, "{applied}");
        assert_eq!(applied["applied"], true, "{applied}");
        assert!(applied["unexpected_entries"].as_array().unwrap().is_empty());
        assert_eq!(
            applied["skipped_unexpected_entries"],
            serde_json::json!([ds_store.to_string_lossy().into_owned()])
        );
        assert_eq!(std::fs::metadata(&audit).unwrap().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(&ds_store).unwrap().mode() & 0o777, 0o644);
        assert_eq!(std::fs::read(&ds_store).unwrap(), b"finder\n");

        // Non-benign unexpected files must still refuse even with --skip-unexpected.
        let non_benign = logs.join("unexpected-custom.bin");
        std::fs::write(&non_benign, b"keep\n").unwrap();
        let refused_non_benign: serde_json::Value = serde_json::from_str(&migrate_with_options(
            &config,
            StorageMigrationAction::Plan,
            &opts,
        ))
        .unwrap();
        assert_eq!(refused_non_benign["refused"], true, "{refused_non_benign}");
        assert_eq!(
            refused_non_benign["unexpected_entries"],
            serde_json::json!([non_benign.to_string_lossy().into_owned()])
        );
    }

    #[test]
    fn host_port_override_and_active_instance_refusal_take_effect_before_apply() {
        let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let logs = temp.path().join("logs");
        mw_core::sensitive_file::create_private_directory(&logs).unwrap();
        let mut config = migration_config(&logs);
        config.proxy.port = 0;

        let overridden = StorageMigrationOptions {
            host_override: Some("127.0.0.1".into()),
            port_override: Some(unused_loopback_port()),
            ..Default::default()
        };
        let plan: serde_json::Value = serde_json::from_str(&migrate_with_options(
            &config,
            StorageMigrationAction::Plan,
            &overridden,
        ))
        .unwrap();
        assert_eq!(plan["refused"], false, "{plan}");

        let blocked = StorageMigrationOptions {
            active_instance_error: Some("instance still running".into()),
            ..overridden
        };
        let refused: serde_json::Value = serde_json::from_str(&migrate_with_options(
            &config,
            StorageMigrationAction::Apply,
            &blocked,
        ))
        .unwrap();
        assert_eq!(refused["refused"], true, "{refused}");
        assert_eq!(refused["applied"], false, "{refused}");
    }

    #[test]
    fn oversized_configured_path_rejected_before_normalization() {
        let oversized = format!("/{}", "a".repeat(MAX_CONFIGURED_PATH_BYTES));
        let err = absolute_log_path(Path::new(&oversized), Path::new("/tmp")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[cfg(unix)]
    #[test]
    fn unix_rollback_snapshot_restores_mode_and_refuses_identity_mismatch() {
        let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let file_path = temp.path().join("audit-2026-01-01.jsonl");
        std::fs::write(&file_path, b"{}\n").unwrap();
        std::fs::set_permissions(&file_path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let (path, dev, ino, mode) = capture_unix_rollback_snapshot(&file_path).unwrap();
        assert_eq!(mode, 0o644);
        std::fs::set_permissions(&file_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        restore_unix_rollback_snapshot(&path, dev, ino, mode).unwrap();
        assert_eq!(
            std::fs::metadata(&file_path).unwrap().mode() & 0o7777,
            0o644
        );
        let mismatch = restore_unix_rollback_snapshot(&path, dev, ino.wrapping_add(1), 0o640);
        assert!(mismatch.is_err());
    }
}
