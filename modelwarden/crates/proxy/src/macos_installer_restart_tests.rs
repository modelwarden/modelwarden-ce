//! Source-only draft: Reviewer runs these on macOS. The fake backend ensures
//! refusal/timeout cases never signal or spawn a real process.
use super::*;
use crate::instance_manifest::{MANIFEST_VERSION, RestartBlocker, UnixIdentity};
use std::sync::atomic::{AtomicUsize, Ordering};

fn manifest() -> InstanceManifest {
    InstanceManifest {
        manifest_version: MANIFEST_VERSION,
        pid: 4242,
        process_creation_filetime: 0,
        unix_identity: Some(UnixIdentity {
            start_time_us: 100,
            device: 7,
            inode: 8,
        }),
        executable: PACKAGE_EXE.into(),
        config_path: "/Users/tester/config.json".into(),
        config_digest: "a".repeat(64),
        listen_addr: "127.0.0.1:3758".into(),
        working_directory: "/Users/tester/project's directory".into(),
        launch_mode: LaunchMode::Serve,
        host: Some("127.0.0.1".into()),
        port: Some(3758),
        tui: false,
        init: false,
        env_names_set: vec![],
        restart_blockers: vec![],
        tls_enabled: None,
        tls_cert_path: None,
    }
}
fn live() -> ProcessIdentity {
    ProcessIdentity {
        start_time_us: 100,
        device: 7,
        inode: 8,
        uid: 501,
    }
}
fn outgoing() -> Outgoing {
    Outgoing {
        device: 7,
        inode: 8,
    }
}
struct Fake {
    identity: Option<ProcessIdentity>,
    identity_failure: Option<native::IdentityReadFailure>,
    preflight_ok: bool,
    preflight_code: Option<&'static str>,
    stop_ok: bool,
    spawn_ok: bool,
    health_ok: bool,
    health_identity_failure: Option<native::IdentityReadFailure>,
    stops: AtomicUsize,
    starts: AtomicUsize,
    health: AtomicUsize,
}
impl Fake {
    fn new(identity: Option<ProcessIdentity>) -> Self {
        Self {
            identity,
            identity_failure: None,
            preflight_ok: true,
            preflight_code: None,
            stop_ok: true,
            spawn_ok: true,
            health_ok: true,
            health_identity_failure: None,
            stops: AtomicUsize::new(0),
            starts: AtomicUsize::new(0),
            health: AtomicUsize::new(0),
        }
    }
    fn counts(&self) -> (usize, usize, usize) {
        (
            self.stops.load(Ordering::SeqCst),
            self.starts.load(Ordering::SeqCst),
            self.health.load(Ordering::SeqCst),
        )
    }
}
#[async_trait]
impl Backend for Fake {
    fn preflight(&self, _: &InstanceManifest) -> Result<(), LaunchRefusal> {
        if let Some(code) = self.preflight_code {
            return Err(LaunchRefusal {
                code,
                reason: "fake launch preflight refusal",
            });
        }
        if self.preflight_ok {
            Ok(())
        } else {
            Err(LaunchRefusal {
                code: "tmpdir_unavailable",
                reason: "OS TMPDIR baseline unavailable",
            })
        }
    }
    fn lifetime(&self, _: u32) -> io::Result<Option<(u64, u32)>> {
        Ok(self.identity.map(|p| (p.start_time_us, p.uid)))
    }
    fn live(&self, _: u32, _: Outgoing) -> io::Result<Option<ProcessIdentity>> {
        match self.identity_failure {
            Some(failure) => Err(io::Error::new(io::ErrorKind::InvalidData, failure)),
            None => Ok(self.identity),
        }
    }
    async fn stop(&self, _: u32, _: ProcessIdentity) -> io::Result<bool> {
        self.stops.fetch_add(1, Ordering::SeqCst);
        Ok(self.stop_ok)
    }
    fn start(&self, m: &InstanceManifest) -> io::Result<u32> {
        self.starts.fetch_add(1, Ordering::SeqCst);
        assert!(
            !typed_arguments(m)
                .iter()
                .any(|s| s == "--tui" || s == "--init")
        );
        if self.spawn_ok {
            Ok(5000)
        } else {
            Err(io::Error::other("fake spawn refused"))
        }
    }
    async fn healthy(&self, pid: u32, _: SocketAddr, _: &InstanceManifest) -> io::Result<bool> {
        assert_eq!(pid, 5000);
        self.health.fetch_add(1, Ordering::SeqCst);
        match self.health_identity_failure {
            Some(failure) => Err(io::Error::new(io::ErrorKind::InvalidData, failure)),
            None => Ok(self.health_ok),
        }
    }
}

#[tokio::test]
async fn stale_pids_are_removed_without_stop_or_start() {
    for identity in [
        None,
        Some(ProcessIdentity {
            start_time_us: 101,
            ..live()
        }),
    ] {
        let fake = Fake::new(identity);
        let (result, stale) = handle(&manifest(), outgoing(), 501, &fake).await;
        assert!(stale);
        assert_eq!(result.outcome, "stale_removed");
        assert_eq!(result.reason_code, Some("stale_removed"));
        assert_eq!(fake.counts(), (0, 0, 0));
    }
}

#[tokio::test]
async fn forged_sleep_manifest_is_refused_on_live_text_inode() {
    let fake_sleep = Fake::new(Some(ProcessIdentity {
        inode: 99,
        ..live()
    }));
    // Everything in the manifest claims the package path and inode, but the
    // live process is a sleep with another TEXT vnode.
    let (result, stale) = handle(&manifest(), outgoing(), 501, &fake_sleep).await;
    assert!(!stale);
    assert_eq!(result.outcome, "blocked");
    assert_eq!(fake_sleep.counts(), (0, 0, 0));
    let mut forged = manifest();
    forged.unix_identity.as_mut().unwrap().inode = 99;
    assert!(!identity_matches(
        &forged,
        ProcessIdentity {
            inode: 99,
            ..live()
        },
        outgoing(),
        501
    ));
    forged = manifest();
    forged.executable = "/bin/sleep".into();
    assert!(!identity_matches(&forged, live(), outgoing(), 501));
    assert!(!identity_matches(&manifest(), live(), outgoing(), 502));
}

#[tokio::test]
async fn actual_sleep_vnode_cannot_be_authorized_by_forging_the_manifest() {
    let mut child = std::process::Command::new("/bin/sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let sleep_metadata = std::fs::metadata("/bin/sleep").unwrap();
    let observed =
        native::process_identity_for_vnode(child.id(), sleep_metadata.dev(), sleep_metadata.ino());
    // Clean up with SIGTERM only, including when native introspection failed.
    assert_eq!(
        unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) },
        0
    );
    child.wait().unwrap();
    let sleep = observed.unwrap().unwrap();
    let mut forged = manifest();
    forged.pid = child.id();
    forged.unix_identity.as_mut().unwrap().start_time_us = sleep.start_time_us;
    let package = std::fs::metadata(std::env::current_exe().unwrap()).unwrap();
    let receipt = Outgoing {
        device: package.dev(),
        inode: package.ino(),
    };
    forged.unix_identity.as_mut().unwrap().device = receipt.device;
    forged.unix_identity.as_mut().unwrap().inode = receipt.inode;
    assert_ne!((sleep.device, sleep.inode), (receipt.device, receipt.inode));
    let (result, stale) = handle(&forged, receipt, sleep.uid, &Fake::new(Some(sleep))).await;
    assert!(!stale);
    assert_eq!(result.outcome, "blocked");
}

#[tokio::test]
async fn background_instances_belong_to_phase_one() {
    let mut m = manifest();
    m.launch_mode = LaunchMode::BackgroundRun;
    m.restart_blockers = vec![RestartBlocker::BackgroundRun];
    let fake = Fake::new(Some(live()));
    let (result, _) = handle(&m, outgoing(), 501, &fake).await;
    assert_eq!(result.outcome, "background_skipped");
    assert_eq!(result.reason_code, Some("background_skipped"));
    assert_eq!(fake.counts(), (0, 0, 0));
    let incoming = Fake::new(Some(ProcessIdentity {
        inode: 123,
        ..live()
    }));
    assert_eq!(
        handle(&m, outgoing(), 501, &incoming).await.0.outcome,
        "background_skipped"
    );
    assert_eq!(incoming.counts(), (0, 0, 0));
}

#[tokio::test]
async fn every_blocker_is_left_running_without_sigterm_and_names_the_exact_manual_command() {
    for blocker in [
        RestartBlocker::Tui,
        RestartBlocker::Init,
        RestartBlocker::EnvDependent,
    ] {
        let mut m = manifest();
        m.tui = blocker == RestartBlocker::Tui;
        m.init = blocker == RestartBlocker::Init;
        if blocker == RestartBlocker::EnvDependent {
            m.env_names_set = vec!["EXAMPLE_SECRET".into()];
        }
        m.restart_blockers = vec![blocker];
        m.validate().unwrap();
        let fake = Fake::new(Some(live()));
        let (result, _) = handle(&m, outgoing(), 501, &fake).await;
        assert_eq!(result.outcome, "blocked");
        assert_eq!(
            result.reason_code,
            Some(match blocker {
                RestartBlocker::Tui => "blocker_tui",
                RestartBlocker::Init => "blocker_init",
                RestartBlocker::EnvDependent => "blocker_env_dependent",
                RestartBlocker::BackgroundRun => unreachable!(),
            })
        );
        assert_eq!(fake.counts(), (0, 0, 0));
        assert_eq!(result.command, Some(start_command(&m)));
        if m.tui {
            assert!(result.command.as_deref().unwrap().ends_with("'--tui'"));
        }
        if m.init {
            assert!(result.command.as_deref().unwrap().ends_with("'--init'"));
        }
    }
}

#[tokio::test]
async fn timeout_never_starts_a_second_instance_and_restart_requires_health() {
    let mut fake = Fake::new(Some(live()));
    fake.stop_ok = false;
    assert_eq!(
        handle(&manifest(), outgoing(), 501, &fake).await.0.outcome,
        "not_stopped"
    );
    assert_eq!(fake.counts(), (1, 0, 0));
    for (spawn_ok, health_ok, expected, counts) in [
        (false, true, "restart_failed", (1, 1, 0)),
        (true, false, "restart_failed", (1, 1, 1)),
        (true, true, "restarted", (1, 1, 1)),
    ] {
        let mut fake = Fake::new(Some(live()));
        fake.spawn_ok = spawn_ok;
        fake.health_ok = health_ok;
        assert_eq!(
            handle(&manifest(), outgoing(), 501, &fake).await.0.outcome,
            expected
        );
        assert_eq!(fake.counts(), counts);
    }
    assert_eq!(STOP_TIMEOUT, Duration::from_secs(45));
    assert_eq!(HEALTH_TIMEOUT, Duration::from_secs(60));
}

#[test]
fn typed_spawn_and_environment_never_use_manifest_values_as_environment() {
    let mut m = manifest();
    m.env_names_set = vec!["EXAMPLE_SECRET".into()];
    m.restart_blockers = vec![RestartBlocker::EnvDependent];
    m.config_path = "/Users/tester/not-an-env-value.json".into();
    let vars = explicit_environment(&m, None, |name| match name {
        "HOME" => Some("/Users/helper".into()),
        "EXAMPLE_SECRET" => Some("from-helper-only".into()),
        _ => None,
    });
    assert_eq!(
        vars,
        vec![
            (
                OsString::from("EXAMPLE_SECRET"),
                OsString::from("from-helper-only")
            ),
            (OsString::from("HOME"), OsString::from("/Users/helper"))
        ]
    );
    let mut value = serde_json::to_value(&m).unwrap();
    value["environment"] = serde_json::json!({"EXAMPLE_SECRET":"from-manifest-never-use"});
    assert!(InstanceManifest::decode(&serde_json::to_vec(&value).unwrap()).is_err());
    value.as_object_mut().unwrap().remove("environment");
    value["env_names_set"] = serde_json::json!(["EXAMPLE_SECRET=from-manifest-never-use"]);
    assert!(InstanceManifest::decode(&serde_json::to_vec(&value).unwrap()).is_err());
    assert_eq!(
        typed_arguments(&m),
        [
            "--config",
            "/Users/tester/not-an-env-value.json",
            "--host",
            "127.0.0.1",
            "--port",
            "3758"
        ]
    );
    assert_eq!(quote("a'b"), "'a'\\''b'");
}

#[test]
fn report_matches_dashboard_schema_and_is_a_protected_atomic_file() {
    let root = sensitive_file::private_test_tempdir().unwrap();
    let dir = root.path().join("InstallerTransactions");
    sensitive_file::create_private_directory_tree(&dir).unwrap();
    let path = dir.join("restart-result.json");
    let report = Report {
        schema_version: 1,
        operation: "Commit",
        utc: "2026-10-31T10:00:00Z".into(),
        notes: vec![],
        instances: vec![Outcome::blocked(
            "unsupported_version",
            "unsupported manifest_version; drift",
        )],
    };
    let bytes = serde_json::to_vec(&report).unwrap();
    sensitive_file::write_protected_file_sync(&path, &bytes).unwrap();
    let snapshot =
        sensitive_file::read_sensitive_file_snapshot_sync(&path, MAX_RESULT_BYTES).unwrap();
    let parsed: serde_json::Value = serde_json::from_slice(&snapshot.bytes).unwrap();
    assert_eq!(parsed["schema_version"], 1);
    assert_eq!(parsed["operation"], "Commit");
    assert_eq!(parsed["instances"][0]["outcome"], "blocked");
    assert_eq!(parsed["instances"][0]["reason_code"], "unsupported_version");
    let mut legacy = Outcome::blocked("invalid_manifest", "old-format fixture");
    legacy.reason_code = None;
    assert!(
        serde_json::to_value(legacy)
            .unwrap()
            .get("reason_code")
            .is_none()
    );
    assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
    assert_eq!(std::fs::metadata(&dir).unwrap().mode() & 0o777, 0o700);
}

#[tokio::test]
async fn unknown_manifest_version_is_blocked_and_stale_removal_binds_the_protected_file() {
    let root = sensitive_file::private_test_tempdir().unwrap();
    let m = manifest();
    let path = root
        .path()
        .join(format!("{}-{}.json", m.config_digest, m.pid));
    let fake = Fake::new(None);
    let mut value = serde_json::to_value(&m).unwrap();
    value["manifest_version"] = serde_json::json!(99);
    sensitive_file::write_protected_file_sync(&path, &serde_json::to_vec(&value).unwrap()).unwrap();
    let result = process_record(&path, outgoing(), 501, &fake).await.unwrap();
    assert_eq!(result.outcome, "blocked");
    assert_eq!(result.reason_code, Some("unsupported_version"));
    assert!(result.reason.unwrap().contains("manifest_version"));
    assert!(path.exists());
    assert_eq!(fake.counts(), (0, 0, 0));
    sensitive_file::write_protected_file_sync(&path, &m.encode().unwrap()).unwrap();
    assert_eq!(
        process_record(&path, outgoing(), 501, &fake)
            .await
            .unwrap()
            .outcome,
        "stale_removed"
    );
    assert!(!path.exists());
}

#[tokio::test]
async fn injected_values_and_wrong_filenames_cannot_reach_the_process_backend() {
    let root = sensitive_file::private_test_tempdir().unwrap();
    let m = manifest();
    let fake = Fake::new(Some(live()));
    let path = root
        .path()
        .join(format!("{}-{}.json", m.config_digest, m.pid));
    let mut value = serde_json::to_value(&m).unwrap();
    value["EXAMPLE_SECRET"] = serde_json::json!("manifest-value-never-used");
    sensitive_file::write_protected_file_sync(&path, &serde_json::to_vec(&value).unwrap()).unwrap();
    let invalid = process_record(&path, outgoing(), 501, &fake).await.unwrap();
    assert_eq!(invalid.outcome, "blocked");
    assert_eq!(invalid.reason_code, Some("invalid_manifest"));
    let wrong = root.path().join("wrong.json");
    sensitive_file::write_protected_file_sync(&wrong, &m.encode().unwrap()).unwrap();
    let mismatch = process_record(&wrong, outgoing(), 501, &fake)
        .await
        .unwrap();
    assert_eq!(mismatch.outcome, "blocked");
    assert_eq!(mismatch.reason_code, Some("filename_mismatch"));
    assert_eq!(fake.counts(), (0, 0, 0));
}

#[tokio::test]
async fn missing_worker_baseline_does_not_stop_an_otherwise_restartable_proxy() {
    let mut fake = Fake::new(Some(live()));
    fake.preflight_ok = false;
    let result = handle(&manifest(), outgoing(), 501, &fake).await.0;
    assert_eq!(result.outcome, "blocked");
    assert_eq!(result.reason_code, Some("tmpdir_unavailable"));
    assert_eq!(fake.counts(), (0, 0, 0));
    let mut m = manifest();
    m.env_names_set = vec!["TMPDIR".into()];
    let env = explicit_environment(&m, None, |name| {
        (name == "TMPDIR").then(|| OsString::from("/attacker"))
    });
    assert!(
        env.is_empty(),
        "inherited TMPDIR must never substitute for a missing OS value"
    );
}

fn injected_confstr(bytes: &[u8]) -> io::Result<PathBuf> {
    tmpdir_from_confstr(|buffer| {
        if let Some(buffer) = buffer {
            buffer.copy_from_slice(bytes);
        }
        bytes.len()
    })
}

fn safe_inspection() -> TmpdirInspection {
    TmpdirInspection {
        canonical: PathBuf::from("/private/var/folders/zz/example/T"),
        directory: true,
        symlink: false,
        uid: 501,
        mode: 0o700,
    }
}

#[test]
fn confstr_tmpdir_is_worker_local_and_overrides_inherited_child_values() {
    let inherited = vec![
        (OsString::from("HOME"), OsString::from("/Users/tester")),
        (OsString::from("TMPDIR"), OsString::from("/attacker")),
    ];
    let worker_env = worker_environment(inherited);
    assert!(!worker_env.iter().any(|(name, _)| name == "TMPDIR"));
    let observed = safe_inspection();
    let mut bytes = observed.canonical.to_str().unwrap().as_bytes().to_vec();
    bytes.push(0);
    let path = worker_tmpdir(
        501,
        501,
        || injected_confstr(&bytes),
        |_| Ok(observed.clone()),
    )
    .unwrap();
    let mut m = manifest();
    m.env_names_set = vec!["TMPDIR".into()];
    let child = explicit_environment(&m, Some(&path), |name| match name {
        "HOME" => Some("/Users/tester".into()),
        "TMPDIR" => Some("/attacker".into()),
        _ => None,
    });
    assert_eq!(
        child,
        vec![
            (OsString::from("HOME"), OsString::from("/Users/tester")),
            (
                OsString::from("TMPDIR"),
                observed.canonical.into_os_string()
            )
        ]
    );
}

#[test]
fn worker_credentials_are_checked_before_confstr() {
    for (real, effective) in [(0, 0), (501, 0), (501, 502)] {
        assert!(
            worker_tmpdir(
                real,
                effective,
                || panic!("confstr must not run"),
                |_| panic!("filesystem inspection must not run")
            )
            .is_err()
        );
    }
}

#[test]
fn confstr_two_call_seam_refuses_failures_truncation_and_invalid_paths() {
    let mut sizes = Vec::new();
    let path = tmpdir_from_confstr(|buffer| {
        sizes.push(buffer.as_ref().map_or(0, |buffer| buffer.len()));
        if let Some(buffer) = buffer {
            buffer.copy_from_slice(b"/safe\0");
        }
        6
    })
    .unwrap();
    assert_eq!(path, PathBuf::from("/safe"));
    assert_eq!(sizes, [0, 6]);
    for bytes in [
        b"".as_slice(),
        b"\0",
        b"relative\0",
        b"/has\0nul\0",
        b"/no-terminator",
    ] {
        assert!(injected_confstr(bytes).is_err());
    }
    assert!(tmpdir_from_confstr(|_| 0).is_err());
    assert!(tmpdir_from_confstr(|_| 4097).is_err());
    assert!(tmpdir_from_confstr(|buffer| if buffer.is_some() { 9 } else { 8 }).is_err());
    assert!(tmpdir_from_confstr(|buffer| if buffer.is_some() { 0 } else { 8 }).is_err());
}

#[tokio::test]
async fn unsafe_os_tmpdirs_are_blocked_without_stopping_or_environment_fallback() {
    let safe = safe_inspection();
    let mut cases = vec![];
    let mut bad = safe.clone();
    bad.symlink = true;
    cases.push(bad);
    let mut bad = safe.clone();
    bad.uid = 502;
    cases.push(bad);
    for mode in [0o710, 0o704, 0o770, 0o707] {
        let mut bad = safe.clone();
        bad.mode = mode;
        cases.push(bad);
    }
    let mut bad = safe.clone();
    bad.directory = false;
    cases.push(bad);
    for path in [
        "/tmp/example",
        "/Users/tester/temp",
        "/private/var/folders-other/T",
        "/private/var/folders",
    ] {
        let mut bad = safe.clone();
        bad.canonical = path.into();
        cases.push(bad);
    }
    for observed in cases {
        let baseline = worker_tmpdir(501, 501, || Ok(safe.canonical.clone()), |_| Ok(observed));
        assert!(baseline.is_err());
        let mut fake = Fake::new(Some(live()));
        fake.preflight_ok = baseline.is_ok();
        let (result, stale) = handle(&manifest(), outgoing(), 501, &fake).await;
        assert!(!stale);
        assert_eq!(result.outcome, "blocked");
        assert_eq!(result.reason_code, Some("tmpdir_unavailable"));
        assert_eq!(fake.counts(), (0, 0, 0));
    }
    assert!(
        worker_tmpdir(
            501,
            501,
            || Ok("relative".into()),
            |_| panic!("must reject before lstat")
        )
        .is_err()
    );
    assert!(
        worker_tmpdir(
            501,
            501,
            || Err(io::Error::other("confstr failed")),
            |_| panic!("no path to inspect")
        )
        .is_err()
    );
}

#[test]
fn final_component_symlink_is_refused_even_with_a_trailing_separator() {
    let root = sensitive_file::private_test_tempdir().unwrap();
    let link = root.path().join("alias");
    std::os::unix::fs::symlink(root.path(), &link).unwrap();
    assert!(inspect_user_tmpdir(&link.join("")).is_err());
}

#[tokio::test]
async fn blocked_identity_failure_codes_are_preserved_in_result_reasons() {
    for failure in [
        native::IdentityReadFailure::InodeMismatch,
        native::IdentityReadFailure::TextRegionUnmatched { errno: None },
        native::IdentityReadFailure::BsdBeforeUnreadable {
            errno: Some(libc::EACCES),
        },
        native::IdentityReadFailure::BsdAfterUnreadable {
            errno: Some(libc::EACCES),
        },
        native::IdentityReadFailure::IdentityChanged,
    ] {
        let mut fake = Fake::new(Some(live()));
        fake.identity_failure = Some(failure);
        let (result, stale) = handle(&manifest(), outgoing(), 501, &fake).await;
        assert!(!stale);
        assert_eq!(result.outcome, "blocked");
        let value = serde_json::to_value(&result).unwrap();
        assert!(value["reason"].as_str().unwrap().contains(failure.code()));
        assert_eq!(
            result.reason_code,
            Some(if failure == native::IdentityReadFailure::InodeMismatch {
                "inode_mismatch"
            } else {
                "identity_unreadable"
            })
        );
        assert_eq!(fake.counts(), (0, 0, 0));
    }
    assert_eq!(
        identity_diagnostic("refused", &io::Error::other("untrusted arbitrary text")),
        "refused"
    );
}

#[tokio::test]
async fn per_instance_reason_codes_cover_identity_inputs_receipt_and_restart_results() {
    for (kind, code) in [
        ("uid", "uid_mismatch"),
        ("inode", "inode_mismatch"),
        ("inputs", "unsafe_launch_inputs"),
        ("health", "invalid_health_addr"),
        ("receipt", "receipt_unavailable"),
        ("tmpdir", "tmpdir_unavailable"),
        ("workdir", "workdir_unavailable"),
        ("stop", "not_stopped"),
        ("spawn", "spawn_failed"),
        ("health_timeout", "health_timeout"),
        ("ok", "restarted"),
    ] {
        let mut m = manifest();
        let mut receipt = outgoing();
        let mut fake = Fake::new(Some(live()));
        match kind {
            "uid" => fake.identity.as_mut().unwrap().uid = 502,
            "inode" => fake.identity.as_mut().unwrap().inode = 99,
            "inputs" => m.config_path = "relative.json".into(),
            "health" => m.listen_addr = "example.test:3758".into(),
            "receipt" => receipt.inode = 0,
            "tmpdir" => fake.preflight_ok = false,
            "workdir" => fake.preflight_code = Some("workdir_unavailable"),
            "stop" => fake.stop_ok = false,
            "spawn" => fake.spawn_ok = false,
            "health_timeout" => fake.health_ok = false,
            _ => (),
        }
        let result = handle(&m, receipt, 501, &fake).await.0;
        assert_eq!(result.reason_code, Some(code), "{kind}");
        assert_eq!(serde_json::to_value(&result).unwrap()["reason_code"], code);
        if matches!(
            kind,
            "uid" | "inode" | "inputs" | "health" | "receipt" | "tmpdir" | "workdir"
        ) {
            assert_eq!(
                fake.counts(),
                (0, 0, 0),
                "{kind} must leave the process alone"
            );
        }
    }
}

#[tokio::test]
async fn health_identity_failures_retain_the_step_instead_of_claiming_a_timeout() {
    for failure in [
        native::IdentityReadFailure::InodeMismatch,
        native::IdentityReadFailure::TextRegionUnmatched {
            errno: Some(libc::EACCES),
        },
    ] {
        let mut fake = Fake::new(Some(live()));
        fake.health_identity_failure = Some(failure);
        let result = handle(&manifest(), outgoing(), 501, &fake).await.0;
        assert_eq!(result.outcome, "restart_failed");
        assert_eq!(
            result.reason_code,
            Some(if failure == native::IdentityReadFailure::InodeMismatch {
                "inode_mismatch"
            } else {
                "identity_unreadable"
            })
        );
        let reason = result.reason.as_deref().unwrap();
        assert!(reason.contains(failure.code()));
        assert!(!reason.contains("60 seconds"));
    }
}
