//! Real process-boundary acceptance for the allocation sidecar.
//!
//! The parent launches this exact test executable twice. The children use only
//! an owned temporary config and the production allocation runtime; no proxy
//! listener, provider, browser, shell command, or live configuration is used.

use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use chrono::Utc;
use mw_core::{
    allocations::{
        AllocationDocument, AllocationDraft, AllocationKind, AllocationMutation,
        AllocationProvenance, AllocationSource, AllocationStatus, AllocationVerdict,
    },
    config::ModelWardenConfig,
    observability::ErrorStore,
    sensitive_file::write_sensitive_file_sync,
};
use mw_proxy::allocations_runtime::{AllocationsRuntime, sidecar_path};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const CHILD_PHASE_ENV: &str = "MW_ALLOCATION_PROCESS_CHILD_PHASE";
const CHILD_ROOT_ENV: &str = "MW_ALLOCATION_PROCESS_CHILD_ROOT";
const CHILD_NONCE_ENV: &str = "MW_ALLOCATION_PROCESS_CHILD_NONCE";
const MARKER_NAME: &str = "allocation-process-owned.json";
const WRITE_RECEIPT: &str = "allocation-process-write.receipt.json";
const RELOAD_RECEIPT: &str = "allocation-process-reload.receipt.json";
const FIRST_PATTERN: &str = "echo process-persisted-first";
const FINAL_PATTERN: &str = "printf process-persisted-final";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct Marker {
    schema_version: u32,
    nonce: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct FileReceipt {
    bytes: u64,
    sha256: String,
    mode: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct ExecutableReceipt {
    bytes: u64,
    sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct PhaseReceipt {
    schema_version: u32,
    phase: String,
    nonce: String,
    pid: u32,
    executable: ExecutableReceipt,
    config: FileReceipt,
    sidecar: FileReceipt,
    ready: bool,
    enabled: bool,
    persistence_configured: bool,
    version: u64,
    persisted_version: Option<u64>,
    document: AllocationDocument,
    error_count: usize,
}

fn sha256_file(path: &Path) -> (u64, String) {
    let mut file = File::open(path).unwrap();
    let mut hasher = Sha256::new();
    let mut total = 0_u64;
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer).unwrap();
        if read == 0 {
            break;
        }
        total = total.checked_add(read as u64).unwrap();
        hasher.update(&buffer[..read]);
    }
    (total, format!("{:x}", hasher.finalize()))
}

#[cfg(unix)]
fn file_mode(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    Some(fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777)
}

#[cfg(not(unix))]
fn file_mode(_path: &Path) -> Option<u32> {
    None
}

fn file_receipt(path: &Path) -> FileReceipt {
    let metadata = fs::symlink_metadata(path).unwrap();
    assert!(metadata.is_file());
    assert!(!metadata.file_type().is_symlink());
    let (bytes, sha256) = sha256_file(path);
    assert_eq!(bytes, metadata.len());
    FileReceipt {
        bytes,
        sha256,
        mode: file_mode(path),
    }
}

fn executable_receipt() -> ExecutableReceipt {
    let executable = std::env::current_exe().unwrap();
    let (bytes, sha256) = sha256_file(&executable);
    ExecutableReceipt { bytes, sha256 }
}

fn write_owner_file(path: &Path, bytes: &[u8]) {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn write_json_new(path: &Path, value: &impl Serialize) {
    let mut bytes = serde_json::to_vec(value).unwrap();
    bytes.push(b'\n');
    write_owner_file(path, &bytes);
}

fn validate_owned_root(root: &Path, nonce: &str) {
    let metadata = fs::symlink_metadata(root).unwrap();
    assert!(metadata.is_dir());
    assert!(!metadata.file_type().is_symlink());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
    }
    let marker_path = root.join(MARKER_NAME);
    let marker_metadata = fs::symlink_metadata(&marker_path).unwrap();
    assert!(marker_metadata.is_file());
    assert!(!marker_metadata.file_type().is_symlink());
    #[cfg(unix)]
    assert_eq!(file_mode(&marker_path), Some(0o600));
    let marker: Marker = serde_json::from_slice(&fs::read(marker_path).unwrap()).unwrap();
    assert_eq!(
        marker,
        Marker {
            schema_version: 1,
            nonce: nonce.to_owned(),
        }
    );
}

fn allocation(pattern: &str, verdict: AllocationVerdict, confidence: u8) -> AllocationMutation {
    AllocationMutation::AddManual(AllocationDraft {
        tool_name: "shell".into(),
        kind: AllocationKind::Exact,
        pattern: pattern.into(),
        verdict,
        confidence,
        risk_tier: 1,
        pinned: true,
        route_scope: None,
    })
}

async fn initialize(runtime: &AllocationsRuntime, config: &ModelWardenConfig) -> u64 {
    let prepared = runtime
        .prepare_config(config.allocations.clone(), Utc::now())
        .await
        .unwrap();
    runtime.commit_config(prepared).unwrap()
}

fn assert_exact_document(document: &AllocationDocument) {
    assert_eq!(document.entries.len(), 2);
    let first = document
        .entries
        .iter()
        .find(|entry| entry.pattern == FIRST_PATTERN)
        .unwrap();
    let final_entry = document
        .entries
        .iter()
        .find(|entry| entry.pattern == FINAL_PATTERN)
        .unwrap();
    assert_eq!(first.pattern, FIRST_PATTERN);
    assert_eq!(first.tool_name, "shell");
    assert_eq!(first.kind, AllocationKind::Exact);
    assert_eq!(first.verdict, AllocationVerdict::Ask);
    assert_eq!(first.status, AllocationStatus::Approved);
    assert_eq!(first.source, AllocationSource::Manual);
    assert_eq!(first.provenance, AllocationProvenance::User);
    assert_eq!(first.confidence, 91);
    assert_eq!(first.risk_tier, 1);
    assert!(first.pinned);
    assert_eq!(final_entry.pattern, FINAL_PATTERN);
    assert_eq!(final_entry.tool_name, "shell");
    assert_eq!(final_entry.kind, AllocationKind::Exact);
    assert_eq!(final_entry.verdict, AllocationVerdict::Deny);
    assert_eq!(final_entry.status, AllocationStatus::Approved);
    assert_eq!(final_entry.source, AllocationSource::Manual);
    assert_eq!(final_entry.provenance, AllocationProvenance::User);
    assert_eq!(final_entry.confidence, 92);
    assert_eq!(final_entry.risk_tier, 1);
    assert!(final_entry.pinned);
}

async fn write_phase(root: &Path, nonce: &str) -> PhaseReceipt {
    let config_path = root.join("config.json");
    let sidecar = sidecar_path(&config_path);
    assert!(!config_path.exists());
    assert!(!sidecar.exists());

    let mut config = ModelWardenConfig::default_valid();
    config.allocations.enabled = true;
    write_sensitive_file_sync(&config_path, &serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    let errors = Arc::new(Mutex::new(ErrorStore::new()));
    let runtime = AllocationsRuntime::new(Some(config_path.clone()), errors.clone());
    let version = initialize(&runtime, &config).await;
    let first = runtime
        .mutate(
            version,
            allocation(FIRST_PATTERN, AllocationVerdict::Ask, 91),
            Utc::now(),
        )
        .await
        .unwrap();
    let final_mutation = runtime
        .mutate(
            first.version,
            allocation(FINAL_PATTERN, AllocationVerdict::Deny, 92),
            Utc::now(),
        )
        .await
        .unwrap();
    assert!(first.changed);
    assert!(final_mutation.changed);
    let before_shutdown = runtime.snapshot().await;
    assert_eq!(before_shutdown.snapshot.version, final_mutation.version);
    assert_ne!(
        before_shutdown.persisted_version,
        Some(final_mutation.version),
        "the final mutation must still require the shutdown flush"
    );
    assert!(!sidecar.exists());

    let writer = runtime.start_persistence_writer();
    runtime.stop_and_flush().await.unwrap();
    writer.await.unwrap();
    let snapshot = runtime.snapshot().await;
    assert!(snapshot.ready);
    assert!(snapshot.snapshot.enabled);
    assert!(snapshot.persistence_configured);
    assert_eq!(snapshot.persisted_version, Some(snapshot.snapshot.version));
    assert_eq!(snapshot.snapshot.version, final_mutation.version);
    assert_exact_document(&snapshot.snapshot.document);
    assert!(sidecar.is_file());
    assert!(errors.lock().unwrap().is_empty());
    let error_count = errors.lock().unwrap().len();

    PhaseReceipt {
        schema_version: 1,
        phase: "write".into(),
        nonce: nonce.into(),
        pid: std::process::id(),
        executable: executable_receipt(),
        config: file_receipt(&config_path),
        sidecar: file_receipt(&sidecar),
        ready: snapshot.ready,
        enabled: snapshot.snapshot.enabled,
        persistence_configured: snapshot.persistence_configured,
        version: snapshot.snapshot.version,
        persisted_version: snapshot.persisted_version,
        document: snapshot.snapshot.document,
        error_count,
    }
}

async fn reload_phase(root: &Path, nonce: &str) -> PhaseReceipt {
    let config_path = root.join("config.json");
    let sidecar = sidecar_path(&config_path);
    let config_before = fs::read(&config_path).unwrap();
    let sidecar_before = fs::read(&sidecar).unwrap();
    let config: ModelWardenConfig = serde_json::from_slice(&config_before).unwrap();
    assert!(config.allocations.enabled);

    let errors = Arc::new(Mutex::new(ErrorStore::new()));
    let runtime = AllocationsRuntime::new(Some(config_path.clone()), errors.clone());
    initialize(&runtime, &config).await;
    let loaded = runtime.snapshot().await;
    assert!(loaded.ready);
    assert!(loaded.snapshot.enabled);
    assert!(loaded.persistence_configured);
    assert_eq!(loaded.persisted_version, Some(loaded.snapshot.version));
    assert_exact_document(&loaded.snapshot.document);
    assert!(errors.lock().unwrap().is_empty());

    let writer = runtime.start_persistence_writer();
    runtime.stop_and_flush().await.unwrap();
    writer.await.unwrap();
    let stopped = runtime.snapshot().await;
    assert_eq!(stopped, loaded);
    assert_eq!(fs::read(&config_path).unwrap(), config_before);
    assert_eq!(fs::read(&sidecar).unwrap(), sidecar_before);
    assert!(errors.lock().unwrap().is_empty());
    let error_count = errors.lock().unwrap().len();

    PhaseReceipt {
        schema_version: 1,
        phase: "reload".into(),
        nonce: nonce.into(),
        pid: std::process::id(),
        executable: executable_receipt(),
        config: file_receipt(&config_path),
        sidecar: file_receipt(&sidecar),
        ready: stopped.ready,
        enabled: stopped.snapshot.enabled,
        persistence_configured: stopped.persistence_configured,
        version: stopped.snapshot.version,
        persisted_version: stopped.persisted_version,
        document: stopped.snapshot.document,
        error_count,
    }
}

#[tokio::test]
#[ignore = "internal child phase for real allocation process-reload acceptance"]
async fn allocations_process_child() {
    let Some(phase) = std::env::var_os(CHILD_PHASE_ENV) else {
        return;
    };
    let root = PathBuf::from(std::env::var_os(CHILD_ROOT_ENV).unwrap());
    let nonce = std::env::var(CHILD_NONCE_ENV).unwrap();
    validate_owned_root(&root, &nonce);
    let phase = phase.to_str().unwrap();
    let (receipt, name) = match phase {
        "write" => (write_phase(&root, &nonce).await, WRITE_RECEIPT),
        "reload" => (reload_phase(&root, &nonce).await, RELOAD_RECEIPT),
        _ => panic!("unsupported child phase"),
    };
    write_json_new(&root.join(name), &receipt);
}

fn bounded_child(executable: &Path, root: &Path, nonce: &str, phase: &str) {
    let mut child = Command::new(executable)
        .args([
            "--ignored",
            "--exact",
            "allocations_process_child",
            "--test-threads=1",
        ])
        .env_clear()
        .env(CHILD_PHASE_ENV, phase)
        .env(CHILD_ROOT_ENV, root)
        .env(CHILD_NONCE_ENV, nonce)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            let _ = child.wait();
            panic!("owned allocation child exceeded its deadline");
        }
        thread::sleep(Duration::from_millis(10));
    };
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_end(&mut stdout)
        .unwrap();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_end(&mut stderr)
        .unwrap();
    assert!(
        status.success(),
        "allocation child {phase} failed; stdout={} stderr={}",
        String::from_utf8_lossy(&stdout),
        String::from_utf8_lossy(&stderr)
    );
}

fn read_receipt(path: &Path) -> PhaseReceipt {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

#[test]
fn allocation_sidecar_survives_orderly_exit_and_reloads_in_a_new_process() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    let nonce = format!(
        "allocation-process-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    write_json_new(
        &directory.path().join(MARKER_NAME),
        &Marker {
            schema_version: 1,
            nonce: nonce.clone(),
        },
    );
    let executable = std::env::current_exe().unwrap();
    let expected_executable = executable_receipt();

    bounded_child(&executable, directory.path(), &nonce, "write");
    let written = read_receipt(&directory.path().join(WRITE_RECEIPT));
    bounded_child(&executable, directory.path(), &nonce, "reload");
    let reloaded = read_receipt(&directory.path().join(RELOAD_RECEIPT));

    assert_eq!(written.schema_version, 1);
    assert_eq!(reloaded.schema_version, 1);
    assert_eq!(written.phase, "write");
    assert_eq!(reloaded.phase, "reload");
    assert_eq!(written.nonce, nonce);
    assert_eq!(reloaded.nonce, nonce);
    assert_ne!(written.pid, reloaded.pid);
    assert_eq!(written.executable, expected_executable);
    assert_eq!(reloaded.executable, expected_executable);
    assert_eq!(written.config, reloaded.config);
    assert_eq!(written.sidecar, reloaded.sidecar);
    // The sidecar stores the document, while the CAS revision is local to each
    // fresh runtime. The write process performs enable + two mutations; the
    // reload process performs one atomic load/config publication.
    assert_eq!(written.version, 3);
    assert_eq!(reloaded.version, 1);
    assert_eq!(written.persisted_version, Some(written.version));
    assert_eq!(reloaded.persisted_version, Some(reloaded.version));
    assert_eq!(written.document, reloaded.document);
    assert_exact_document(&reloaded.document);
    assert!(written.ready && reloaded.ready);
    assert!(written.enabled && reloaded.enabled);
    assert!(written.persistence_configured && reloaded.persistence_configured);
    assert_eq!(written.error_count, 0);
    assert_eq!(reloaded.error_count, 0);
    #[cfg(unix)]
    {
        assert_eq!(written.config.mode, Some(0o600));
        assert_eq!(written.sidecar.mode, Some(0o600));
    }
    println!(
        "{}",
        serde_json::json!({
            "process_reload_verified": true,
            "write_pid": written.pid,
            "reload_pid": reloaded.pid,
            "executable_sha256": expected_executable.sha256,
            "sidecar_sha256": written.sidecar.sha256,
            "config_sha256": written.config.sha256,
            "entries": reloaded.document.entries.len(),
            "write_version": written.version,
            "reload_version": reloaded.version,
            "operational_errors": reloaded.error_count,
        })
    );
}
