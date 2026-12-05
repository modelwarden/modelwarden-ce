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

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageMigrationAction {
    Plan,
    Apply,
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
    refused: bool,
    roots: Vec<String>,
    entries: Vec<EntryReport>,
    unexpected_entries: Vec<String>,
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
    let endpoint = configured_endpoint(config);
    let listener = if matches!(action, StorageMigrationAction::Apply) {
        match bind_endpoint(config) {
            Ok(listener) => Some(listener),
            Err(error) => {
                let mut plan = build_plan(config, action, endpoint.clone());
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

    let mut plan = build_plan(config, action, endpoint);
    if matches!(action, StorageMigrationAction::Apply) {
        plan.report.listener_acquired = Some(listener.is_some());
    }
    plan.report.refused =
        !plan.report.errors.is_empty() || !plan.report.unexpected_entries.is_empty();
    if matches!(action, StorageMigrationAction::Apply) && !plan.report.refused {
        plan.report.applied = true;
        for planned in plan.entries.values_mut() {
            match apply_legacy_storage_repair(&planned.handle) {
                Ok(status) => {
                    let mutation_occurred = status.mutation_occurred;
                    planned.report = entry_report(status, mutation_occurred);
                }
                Err(error) => {
                    plan.report.applied = false;
                    plan.report.errors.push(format!(
                        "{}: {error}",
                        planned.handle.path().to_string_lossy()
                    ));
                }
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
) -> Plan {
    let mut plan = Plan {
        report: StorageMigrationReport {
            schema_version: 1,
            action,
            endpoint,
            listener_acquired: None,
            applied: false,
            refused: false,
            roots: Vec::new(),
            entries: Vec::new(),
            unexpected_entries: Vec::new(),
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
        match absolute_log_path(Path::new(raw), &cwd) {
            Ok(path) => {
                if path.as_os_str().len() > MAX_CONFIGURED_PATH_BYTES {
                    plan.report.errors.push(format!(
                        "invalid log directory {raw:?}: normalized path exceeds the bounded migration limit"
                    ));
                    continue;
                }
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
                scan_log_directory(&handle, &mut plan);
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

fn scan_log_directory(directory: &LegacyStorageHandle, plan: &mut Plan) {
    let names = match bounded_directory_entries(directory, plan) {
        Ok(names) => names,
        Err(()) => return,
    };
    for name in names {
        if recognized_log_file(&name) {
            inspect_child(directory, &name, LegacyStorageKind::RegularFile, plan);
        } else {
            plan.report
                .unexpected_entries
                .push(directory.path().join(name).to_string_lossy().into_owned());
        }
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
        Some("audit_chain_evidence.jsonl" | ".audit-chain-signing-key")
    ) || mw_file(name)
        || failover_file(name)
}

fn mw_file(name: &OsStr) -> bool {
    numbered_jsonl(name, "mw-")
}

fn failover_file(name: &OsStr) -> bool {
    numbered_jsonl(name, "failovers-")
}

fn numbered_jsonl(name: &OsStr, prefix: &str) -> bool {
    name.to_str().is_some_and(|name| {
        name.strip_prefix(prefix)
            .is_some_and(|tail| tail.len() > ".jsonl".len() && tail.ends_with(".jsonl"))
    })
}

fn absolute_log_path(path: &Path, cwd: &Path) -> io::Result<PathBuf> {
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    };
    let mut result = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => result.push(prefix.as_os_str()),
            Component::RootDir => result.push(component.as_os_str()),
            Component::CurDir => {}
            Component::Normal(value) => result.push(value),
            Component::ParentDir => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "parent traversal is not accepted by the explicit storage migration",
                ));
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
            "mw-events.jsonl",
            "failovers-2026-09-24.jsonl",
            "audit_chain_evidence.jsonl",
            ".audit-chain-signing-key",
        ] {
            assert!(recognized_log_file(OsStr::new(name)), "{name}");
        }
        for name in [
            "audit-2026-09-24.jsonl",
            "audit_chain.jsonl",
            "usage-2026-09-24.jsonl",
            "audit-.jsonl",
            "other.jsonl",
            "errors.jsonl",
            "traces.jsonl",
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
        for directory in [&modelwarden, &logs] {
            std::fs::create_dir(directory).unwrap();
            set_mode(directory, 0o775);
        }
        let files = [
            logs.join("mw-events.jsonl"),
            logs.join("failovers-2026-09-24.jsonl"),
            logs.join("audit_chain_evidence.jsonl"),
            logs.join(".audit-chain-signing-key"),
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
        for path in [&modelwarden, &logs].into_iter().chain(files.iter()) {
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
        for directory in [&modelwarden, &logs] {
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
        let recognized = logs.join("audit_chain_evidence.jsonl");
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
            let recognized = logs.join("audit_chain_evidence.jsonl");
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
    fn a_non_journal_usage_name_is_still_unexpected() {
        let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let logs = temp.path().join("logs");
        std::fs::create_dir(&logs).unwrap();
        set_mode(&logs, 0o775);
        let audit = logs.join("audit_chain_evidence.jsonl");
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
}
