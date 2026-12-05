//! Finding 4: the judge never sees ModelWarden's own configuration, credential
//! or state directories, wherever the installation keeps them.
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

#[cfg(target_os = "macos")]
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
