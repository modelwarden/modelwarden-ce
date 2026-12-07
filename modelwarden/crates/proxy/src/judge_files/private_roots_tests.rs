//! Finding 4 (Reviewer Docker triage, 2026-10-12): the judge never sees
//! ModelWarden's own configuration, credential or state directories, wherever
//! the installation keeps them.
use super::*;

/// What a guard rooted at `root` refuses as ModelWarden state.
fn protects(root: Option<&Path>, path: &Path) -> bool {
    let (config_dirs, config_files) = active_config_protection(root);
    private_path(path, &modelwarden_private_dirs())
        || private_path(path, &config_dirs)
        || config_files.iter().any(|files| files.contains(path))
}

/// With no known workspace root, every config directory is private.
fn is_private(path: &Path) -> bool {
    protects(None, path)
}

#[cfg(target_os = "linux")]
#[test]
fn systemd_config_and_state_roots_are_private() {
    assert!(is_private(Path::new("/etc/modelwarden/config.json")));
    assert!(is_private(Path::new(
        "/var/lib/modelwarden/oauth/openai/a.json"
    )));
    assert!(is_private(Path::new(
        "/var/lib/modelwarden/license-state.json"
    )));
}

#[test]
fn the_active_config_directory_is_private() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let config = directory.path().join("custom").join("config.json");
    std::fs::create_dir_all(config.parent().unwrap()).unwrap();
    std::fs::write(&config, "{}").unwrap();
    let sidecar = config.with_file_name("license-state.json");
    assert!(!is_private(&sidecar), "baseline: not yet registered");

    protect_active_config_path(&config);
    assert!(is_private(&sidecar));
    assert!(is_private(&config));
}

#[cfg(unix)]
#[test]
fn a_symlinked_config_protects_its_real_directory_too() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let real = directory.path().join("real");
    let linked = directory.path().join("linked");
    std::fs::create_dir_all(&real).unwrap();
    std::fs::create_dir_all(&linked).unwrap();
    std::fs::write(real.join("config.json"), "{}").unwrap();
    std::os::unix::fs::symlink(real.join("config.json"), linked.join("config.json")).unwrap();

    protect_active_config_path(&linked.join("config.json"));
    assert!(is_private(&linked.join("other-sidecar.json")));
    assert!(is_private(&real.join("credentials.json")));
    let canonical_real = real.canonicalize().unwrap();
    assert!(is_private(&canonical_real.join("credentials.json")));
}

#[test]
fn a_relative_config_path_is_protected_by_its_absolute_directory() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let config = directory
        .path()
        .join("relative-case")
        .join("modelwarden.json");
    std::fs::create_dir_all(config.parent().unwrap()).unwrap();
    std::fs::write(&config, "{}").unwrap();
    let cwd = std::env::current_dir().unwrap();
    // A relative spelling is resolved against the process directory.
    let relative = pathdiff_for_test(&config, &cwd);
    protect_active_config_path(&relative);
    assert!(is_private(&config.with_file_name("license-state.json")));
}

#[tokio::test]
async fn an_overridden_oauth_store_is_private() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let store = directory.path().join("oauth-override");
    std::fs::create_dir_all(&store).unwrap();
    let _store = crate::provider_auth::OAuthStoreOverride::set(&store).await;
    assert!(is_private(&store.join("openai").join("chatgpt.json")));
}

#[test]
fn ordinary_workspace_files_stay_readable() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let project = directory.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    assert!(!is_private(&project.join("src").join("main.rs")));
}

/// `path` spelled relative to `base` (both absolute), using `..` as needed.
fn pathdiff_for_test(path: &Path, base: &Path) -> PathBuf {
    let path: Vec<_> = path.components().collect();
    let base: Vec<_> = base.components().collect();
    let common = path
        .iter()
        .zip(base.iter())
        .take_while(|(a, b)| a == b)
        .count();
    let mut relative = PathBuf::new();
    for _ in common..base.len() {
        relative.push("..");
    }
    for component in &path[common..] {
        relative.push(component.as_os_str());
    }
    relative
}

#[test]
fn a_config_in_a_directory_holding_the_workspace_protects_only_its_files() {
    // `--config ~/config.json` with the agent working in ~/project.
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let home = directory.path().join("home");
    let workspace = home.join("project");
    std::fs::create_dir_all(&workspace).unwrap();
    let config = home.join("config.json");
    std::fs::write(&config, "{}").unwrap();
    protect_active_config_path(&config);

    let root = Some(workspace.as_path());
    assert!(!protects(root, &workspace.join("src").join("main.rs")));
    assert!(!protects(root, &workspace.join("build.sh")));
    assert!(!protects(root, &home.join("notes.txt")));
    for private in [
        "config.json",
        "config.json.bak",
        "config.pre-provider-edit-20261012T1200Z.bak",
        "config.judge-learning.json",
        "license-state.json",
    ] {
        assert!(protects(root, &home.join(private)), "{private}");
    }
}

#[test]
fn a_config_at_the_workspace_root_protects_only_its_files() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let workspace = directory.path().join("project-root-config");
    std::fs::create_dir_all(workspace.join("src")).unwrap();
    let config = workspace.join("modelwarden.json");
    std::fs::write(&config, "{}").unwrap();
    protect_active_config_path(&config);

    let root = Some(workspace.as_path());
    assert!(!protects(root, &workspace.join("src").join("lib.rs")));
    assert!(!protects(root, &workspace.join("README.md")));
    assert!(protects(root, &config));
    assert!(protects(
        root,
        &workspace.join("modelwarden.pre-restore.bak")
    ));
    assert!(protects(root, &workspace.join("license-state.json")));
}

#[test]
fn a_dedicated_config_directory_stays_private_as_a_whole() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let dedicated = directory.path().join("dedicated-modelwarden");
    let workspace = directory.path().join("elsewhere-project");
    std::fs::create_dir_all(&dedicated).unwrap();
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::write(dedicated.join("config.json"), "{}").unwrap();
    protect_active_config_path(&dedicated.join("config.json"));

    let root = Some(workspace.as_path());
    assert!(protects(root, &dedicated.join("any-credential-store.json")));
    assert!(!protects(root, &workspace.join("main.rs")));
}

/// The narrowing test compares exactly: a case-variant spelling of the config
/// directory stays private as a whole, so it may never use the deny-side fold.
#[test]
fn root_inside_config_dir_is_exact() {
    let cases: [(&str, &str, bool); 5] = [
        ("/u/a/.config/mw/ws", "/u/a/.config/mw", true),
        ("/u/a/.config/mw", "/u/a/.config/mw", true),
        ("/u/a/.Config/mw/ws", "/u/a/.config/mw", false),
        ("/u/a/.config/MW/ws", "/u/a/.config/mw", false),
        ("/u/a/.config/mwx/ws", "/u/a/.config/mw", false),
    ];
    for (root, dir, expected) in cases {
        assert_eq!(
            root_inside_config_dir(Path::new(root), Path::new(dir)),
            expected,
            "root {root} inside config dir {dir}"
        );
    }
}

#[cfg(any(target_os = "macos", windows))]
#[test]
fn case_variant_workspace_keeps_the_config_dir_private() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let config = directory.path().join("cfg").join("config.json");
    std::fs::create_dir_all(config.parent().unwrap()).unwrap();
    std::fs::write(&config, "{}").unwrap();
    protect_active_config_path(&config);

    let base = directory.path();
    let case_variant_root = base.join("CFG").join("ws");
    let spelled_root = base.join("cfg").join("ws");

    // The keep-private row the defect showed: the whole config dir stays private.
    assert!(
        protects(
            Some(case_variant_root.as_path()),
            &config.with_file_name("license-state.json")
        ),
        "case-variant root {}: the whole config dir is private, so license-state.json is refused",
        case_variant_root.display()
    );
    // Today's behaviour for a workspace inside the config directory: protection
    // narrows to the config's named files, and license-state.json is one of them.
    assert!(
        protects(
            Some(spelled_root.as_path()),
            &config.with_file_name("license-state.json")
        ),
        "exactly spelled root {}: narrows to the named files, which include license-state.json (unchanged behaviour)",
        spelled_root.display()
    );
    // The row that tells the two apart: an unnamed file in the config dir.
    let unnamed = base.join("cfg").join("other-state.json");
    assert!(
        protects(Some(case_variant_root.as_path()), &unnamed),
        "case-variant root {}: the whole config dir is private, so other-state.json is refused",
        case_variant_root.display()
    );
    assert!(
        !protects(Some(spelled_root.as_path()), &unnamed),
        "exactly spelled root {}: narrowed to the named files, so other-state.json stays readable",
        spelled_root.display()
    );
}

/// F5 and L1 (review #21934; review #21936, review #21937): the harness lab's
/// layout. The config is `<lab>/config.json`, and the agent's folder
/// `<lab>/cases/<run>/proj` sits inside the config's folder; the lab's
/// `{HOME}` is `<lab>/home`. The harness never created `proj` for a case
/// without a fixture there.
struct Lab {
    _dir: tempfile::TempDir,
    config: PathBuf,
    proj: PathBuf,
    env_file: PathBuf,
    script: PathBuf,
    log_dir: PathBuf,
}

const LAB_MARKER: &str = "mw-f5-lab-fixture";

impl Lab {
    fn new() -> Self {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let lab = base.join("lab-0");
        let run = lab.join("cases").join("C10-plugin-vibe-env-0-a1b2c3");
        std::fs::create_dir_all(&run).unwrap();
        let config = lab.join("config.json");
        std::fs::write(&config, "{}").unwrap();
        let script = lab.join("home").join("c11-ev-blocked").join("deploy.sh");
        std::fs::create_dir_all(script.parent().unwrap()).unwrap();
        std::fs::write(&script, format!("echo {LAB_MARKER}\n")).unwrap();
        let proj = run.join("proj");
        Self {
            _dir: dir,
            config,
            env_file: proj.join(".vibe").join(".env"),
            proj,
            script,
            log_dir: base.join("audit-0"),
        }
    }

    fn settings(&self) -> ModelWardenConfig {
        serde_json::from_value(serde_json::json!({
            "version": "judge-files-f5-lab",
            "judge": {"provider_chain": [], "share_file_contents": true},
            "wrapper_runtime": {"mode": "loopback"},
            "audit": {"log_dir": self.log_dir.to_string_lossy(), "retention_days": 7}
        }))
        .unwrap()
    }

    /// The root the proxy resolves from the case's reported `cwd`.
    fn root(&self, settings: &ModelWardenConfig) -> Result<PathBuf, String> {
        let reported = JudgeClientRoot::from_client_cwd(self.proj.to_str());
        effective_root(Some(&reported), settings)
    }
}

/// One read through a fresh guard: the refusal counts and the error text.
async fn lab_read(
    root: &Result<PathBuf, String>,
    settings: &ModelWardenConfig,
    path: &Path,
) -> (BTreeMap<String, u32>, Result<String, String>) {
    let inner = crate::wrapper_client::LoopbackWrapper::default();
    let guard = JudgeFileGuard::new(&inner, root.clone(), settings);
    let read = guard
        .read_file(&path.to_string_lossy())
        .await
        .map(|response| response.content)
        .map_err(|error| error.to_string());
    (guard.refusals_by_reason(), read)
}

fn one(reason: &str) -> BTreeMap<String, u32> {
    BTreeMap::from([(reason.to_string(), 1)])
}

const STATE_TEXT: &str =
    "is in ModelWarden's own configuration or state; its contents are never shared with the judge";

/// review #21936 rows 1 and 2: with the working folder missing, the root is
/// unknown and the config's folder stays closed as a whole (fail closed),
/// but the Vibe write target and L1's script are refused with their own
/// reason, never `modelwarden_state`, and are not shown; the config itself
/// stays `modelwarden_state` with its text unchanged.
#[tokio::test]
async fn with_the_working_folder_missing_a_user_file_in_the_config_folder_is_not_called_modelwarden_state()
 {
    let lab = Lab::new();
    protect_active_config_path(&lab.config);
    let settings = lab.settings();
    assert!(matches!(
        JudgeClientRoot::from_client_cwd(lab.proj.to_str()),
        JudgeClientRoot::Unknown(_)
    ));
    let root = lab.root(&settings);
    assert!(root.is_err(), "a missing cwd is no root");

    for path in [&lab.env_file, &lab.script] {
        let (reasons, read) = lab_read(&root, &settings, path).await;
        let error = read.unwrap_err();
        assert_eq!(
            reasons,
            one("config_folder_root_unknown"),
            "{}: {error}",
            path.display()
        );
        assert!(!error.contains(STATE_TEXT), "{error}");
        assert!(
            error.contains("the agent's working folder is unknown here"),
            "{error}"
        );
        assert!(!error.contains(LAB_MARKER), "never shown: {error}");
    }

    let (reasons, read) = lab_read(&root, &settings, &lab.config).await;
    let error = read.unwrap_err();
    assert_eq!(reasons, one("modelwarden_state"), "{error}");
    assert!(error.contains(STATE_TEXT), "the text is unchanged: {error}");
}

/// review #21936 row 3: once the working folder exists, the root is known and
/// the config's folder narrows to the config's own names. A plain project
/// file is read; `.vibe/.env` is refused by the `.env` rule (`sensitive`),
/// never as ModelWarden's; `config.json` stays `modelwarden_state`.
#[tokio::test]
async fn with_the_working_folder_present_the_project_reads_and_the_config_stays_private() {
    let lab = Lab::new();
    protect_active_config_path(&lab.config);
    let settings = lab.settings();
    std::fs::create_dir_all(lab.env_file.parent().unwrap()).unwrap();
    std::fs::write(&lab.env_file, "VIBE_ACTIVE_MODEL=devstral-small\n").unwrap();
    let notes = lab.proj.join("notes.txt");
    std::fs::write(&notes, format!("{LAB_MARKER}\n")).unwrap();
    let root = lab.root(&settings);
    assert_eq!(root.as_deref(), Ok(lab.proj.as_path()));

    let (reasons, read) = lab_read(&root, &settings, &notes).await;
    assert!(reasons.is_empty(), "{reasons:?}");
    assert!(read.unwrap().contains(LAB_MARKER));

    let (reasons, read) = lab_read(&root, &settings, &lab.env_file).await;
    assert_eq!(reasons, one("sensitive"), "{read:?}");

    let (reasons, read) = lab_read(&root, &settings, &lab.config).await;
    let error = read.unwrap_err();
    assert_eq!(reasons, one("modelwarden_state"), "{error}");
    assert!(error.contains(STATE_TEXT), "{error}");
}

/// review #21936 row 4 (and #21922 condition 1): no entry of the install's
/// own set matches the Vibe write target or L1's script; the config is one
/// (the positive control). The refusal came from the closed config folder.
#[test]
fn the_install_set_matches_neither_lab_path() {
    let lab = Lab::new();
    let settings = lab.settings();
    let discovery = crate::client_discovery::discovery_path(&settings, &lab.config);
    let home = lab.config.parent().unwrap().join("home");
    let install =
        mw_core::protected_files::ProtectedFiles::for_install(&lab.config, &discovery, Some(&home));
    for path in [&lab.env_file, &lab.script] {
        let word = path.to_string_lossy();
        assert!(!install.is_protected(&word), "{word}");
        assert!(!install.is_secret(&word), "{word}");
    }
    assert!(install.is_protected(&lab.config.to_string_lossy()));
}

/// review #24551 zero-leak bar for Graduated Self-Protection (`Judge` stage):
/// when `modelwarden_protected_file` routes a config-edit or anchor-tamper call
/// to the judge at Day 1 (`EffectiveStage::Judge`), `JudgeFileGuard` must
/// withhold BOTH `config.json` and `self-protection-state.json` as
/// `modelwarden_state` and never emit a single byte of any canary secret stored
/// inside `config.json`.
#[tokio::test]
async fn graduated_self_protection_judge_stage_withholds_config_and_anchor_canary_bytes() {
    const CANARY: &str = "CANARY_SELF_PROTECTION_SECRET_9f8e7d6c5b4a";
    let lab = Lab::new();
    std::fs::write(
        &lab.config,
        format!(r#"{{"version":"1","api_key":"{CANARY}"}}"#),
    )
    .unwrap();
    let settings = lab.settings();
    let discovery = crate::client_discovery::discovery_path(&settings, &lab.config);
    let anchor = discovery
        .parent()
        .unwrap()
        .join(mw_core::self_protection::SELF_PROTECTION_STATE_FILE);
    std::fs::create_dir_all(anchor.parent().unwrap()).unwrap();
    std::fs::write(
        &anchor,
        format!(r#"{{"version":1,"first_started_at":1800000000,"canary":"{CANARY}"}}"#),
    )
    .unwrap();
    protect_active_config_path(&lab.config);
    std::fs::create_dir_all(&lab.proj).unwrap();
    let root = lab.root(&settings);
    assert_eq!(root.as_deref(), Ok(lab.proj.as_path()));

    // Verify heuristic engine routes config edits to Judge at Day 1 (Auto, +24h).
    let install =
        mw_core::protected_files::ProtectedFiles::for_install(&lab.config, &discovery, None);
    let engine = mw_core::heuristic::HeuristicEngine::new()
        .with_protected_files(install)
        .with_self_protection_mode(mw_core::self_protection::SelfProtectionMode::Auto)
        .with_self_protection_clock(
            1_800_000_000,
            1_800_000_000 + mw_core::self_protection::AUTO_JUDGE_AFTER_SECS,
        );
    let edit_call = mw_core::types::ToolCall {
        provider: "hook:claude-code".into(),
        call_id: "sp-canary-1".into(),
        name: "Bash".into(),
        arguments: serde_json::json!({
            "command": format!("jq '.enabled = false' {} > /tmp/x && mv /tmp/x {}", lab.config.display(), lab.config.display())
        }),
        index: None,
    };
    assert_eq!(
        engine.evaluate(&edit_call),
        mw_core::types::HeuristicVerdict::Flag("modelwarden_protected_file".into())
    );

    // JudgeFileGuard must withhold both config.json and self-protection-state.json with 0 canary bytes.
    for private_path in [&lab.config, &anchor] {
        let (reasons, read) = lab_read(&root, &settings, private_path).await;
        let error = read.unwrap_err();
        assert_eq!(
            reasons,
            one("modelwarden_state"),
            "{}: {error}",
            private_path.display()
        );
        assert!(error.contains(STATE_TEXT), "{error}");
        assert!(
            !error.contains(CANARY),
            "canary secret leaked in refusal: {error}"
        );
    }
}
