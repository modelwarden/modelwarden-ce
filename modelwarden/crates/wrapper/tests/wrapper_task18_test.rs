use clap::Parser;
use mw_wrapper::{
    Cli, Command, EnvVarsResponse, JudgeToolResponse, LoopbackWrapper, WrapperAccessError,
    WrapperClient, WrapperConfig, WrapperStatus, blocked_prefix_match, default_blocked_prefixes,
};
use std::collections::BTreeMap;
use std::marker::PhantomData;
use std::path::PathBuf;

/// A test-owned fixture root under the system temp dir that is removed when
/// it is dropped, also when the test panics, so test runs leave nothing
/// behind in /tmp.
struct FixtureRoot(PathBuf);

impl std::ops::Deref for FixtureRoot {
    type Target = PathBuf;

    fn deref(&self) -> &PathBuf {
        &self.0
    }
}

impl AsRef<std::path::Path> for FixtureRoot {
    fn as_ref(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for FixtureRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn unique_temp_dir(name: &str) -> FixtureRoot {
    let root = std::env::temp_dir().join(format!(
        "modelwarden-wrapper-{name}-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&root).expect("create a new test-owned fixture root");
    // Use one native spelling, including Windows 8.3/final-path aliases.
    FixtureRoot(std::fs::canonicalize(&root).expect("canonicalize the existing fixture root"))
}

#[test]
fn cli_subcommands_parse_start_status_and_config() {
    let start = Cli::parse_from([
        "mw-wrapper",
        "start",
        "--endpoint",
        "ws://127.0.0.1:9000/register",
        "--wrapper-id",
        "wrapper-a",
        "--token",
        "test-token",
    ]);
    assert!(matches!(start.command, Command::Start { .. }));

    let status = Cli::parse_from(["mw-wrapper", "status"]);
    assert!(matches!(status.command, Command::Status));

    let config = Cli::parse_from(["mw-wrapper", "config"]);
    assert!(matches!(config.command, Command::Config));
}

#[test]
fn default_blocked_prefixes_include_secret_locations() {
    let prefixes = default_blocked_prefixes();

    #[cfg(not(windows))]
    {
        assert!(prefixes.contains(&"~/.ssh".to_string()));
        assert!(prefixes.contains(&"~/.aws".to_string()));
        assert!(prefixes.contains(&"~/.gnupg".to_string()));
        assert!(prefixes.contains(&"/etc/shadow".to_string()));
        assert!(prefixes.contains(&"/proc/".to_string()));
        assert_eq!(
            blocked_prefix_match("/etc/../etc/shadow", &prefixes),
            Some("/etc/shadow".to_string())
        );
    }
    #[cfg(windows)]
    {
        for expected in [
            r"%USERPROFILE%\.ssh",
            r"%USERPROFILE%\.aws",
            r"%USERPROFILE%\.gnupg",
            r"%USERPROFILE%\.config\gcloud",
            r"%APPDATA%\Microsoft\Credentials",
            r"%APPDATA%\Microsoft\Protect",
            r"%LOCALAPPDATA%\Microsoft\Credentials",
            r"%LOCALAPPDATA%\Microsoft\Protect",
            r"%APPDATA%\GitHub CLI",
            r"%APPDATA%\gcloud",
            r"%APPDATA%\Mozilla\Firefox\Profiles",
            r"%LOCALAPPDATA%\Google\Chrome\User Data",
            r"%LOCALAPPDATA%\Microsoft\Edge\User Data",
        ] {
            assert!(prefixes.iter().any(|prefix| prefix == expected));
        }
        assert!(
            !prefixes
                .iter()
                .any(|prefix| matches!(prefix.as_str(), "/etc/shadow" | "/proc/"))
        );
        let profile = PathBuf::from(std::env::var_os("USERPROFILE").expect("native user profile"));
        let request = profile
            .join(".ssh")
            .join("..")
            .join(".ssh")
            .join("fixture-key");
        assert_eq!(
            blocked_prefix_match(request.to_str().expect("UTF-8 fixture profile"), &prefixes),
            Some(r"%USERPROFILE%\.ssh".to_string())
        );
    }
}

#[tokio::test]
async fn status_and_config_functions_return_safe_public_state() {
    let wrapper =
        LoopbackWrapper::with_config(WrapperConfig::default()).with_env_vars(BTreeMap::from([
            ("SAFE_FLAG".to_string(), "1".to_string()),
            ("API_TOKEN".to_string(), "not-logged-by-status".to_string()),
        ]));

    let status = wrapper.status().await.unwrap();
    let config = wrapper.config().await.unwrap();

    assert_eq!(status, WrapperStatus::Ready);
    #[cfg(not(windows))]
    let ssh_prefix = "~/.ssh";
    #[cfg(windows)]
    let ssh_prefix = r"%USERPROFILE%\.ssh";
    assert!(config.blocked_prefixes.contains(&ssh_prefix.to_string()));
    assert!(!format!("{status:?} {config:?}").contains("not-logged-by-status"));
}

#[tokio::test]
async fn loopback_round_trip_reads_lists_and_collects_context() {
    let root = unique_temp_dir("loopback");
    let src = root.join("src");
    tokio::fs::create_dir_all(&src).await.unwrap();
    tokio::fs::write(src.join("lib.rs"), "pub fn safe() {}\n")
        .await
        .unwrap();

    let wrapper = LoopbackWrapper::with_config(WrapperConfig::for_workspace(root.clone()))
        .with_git_status("## main\n M src/lib.rs")
        .with_env_vars(BTreeMap::from([("CI".to_string(), "1".to_string())]));

    let file = wrapper
        .read_file(&root.join("src/../src/lib.rs").to_string_lossy())
        .await
        .unwrap();
    let listing = wrapper
        .list_directory(&src.to_string_lossy())
        .await
        .unwrap();
    let workspace = wrapper.get_workspace_listing().await.unwrap();
    let git = wrapper.get_git_status().await.unwrap();
    let env = wrapper.get_env_vars().await.unwrap();

    assert_eq!(file.content, "pub fn safe() {}");
    assert_eq!(listing.content, "lib.rs");
    assert!(workspace.content.contains("src"));
    assert!(git.content.contains("## main"));
    assert_eq!(env.as_pairs(), &[("CI".to_string(), "1".to_string())]);

    let _ = tokio::fs::remove_dir_all(&root).await;
}

#[tokio::test]
async fn loopback_relative_paths_resolve_under_workspace_root() {
    let root = unique_temp_dir("relative-workspace");
    let src = root.join("src");
    tokio::fs::create_dir_all(&src).await.unwrap();
    tokio::fs::write(src.join("lib.rs"), "pub fn workspace_only() {}\n")
        .await
        .unwrap();

    let wrapper = LoopbackWrapper::with_config(WrapperConfig::for_workspace(root.clone()));

    let file = wrapper.read_file("src/lib.rs").await.unwrap();
    let listing = wrapper.list_directory("src").await.unwrap();

    assert_eq!(file.content, "pub fn workspace_only() {}");
    assert_eq!(listing.content, "lib.rs");

    let _ = tokio::fs::remove_dir_all(&root).await;
}

#[tokio::test]
async fn loopback_enforces_caps_and_blocked_prefixes_before_reads() {
    let root = unique_temp_dir("blocked");
    tokio::fs::create_dir_all(&root).await.unwrap();
    let file_path = root.join("big.txt");
    tokio::fs::write(&file_path, "é".repeat(20_000))
        .await
        .unwrap();

    let blocked = root.join("blocked").to_str().unwrap().to_string();
    let wrapper = LoopbackWrapper::with_config(
        WrapperConfig::for_workspace(root.clone()).with_blocked_prefixes(vec![blocked.clone()]),
    );

    let capped = wrapper
        .read_file(&file_path.to_string_lossy())
        .await
        .unwrap();
    assert!(capped.content.len() <= mw_wrapper::file_inspect::FileReadBounds::DEFAULT.max_bytes);
    assert!(capped.content.is_char_boundary(capped.content.len()));

    let error = wrapper
        .read_file(
            root.join("blocked/../blocked/self/environ")
                .to_str()
                .unwrap(),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        WrapperAccessError::BlockedPrefix { prefix, .. } if prefix == blocked
    ));

    let _ = tokio::fs::remove_dir_all(&root).await;
}

#[allow(dead_code)]
fn assert_trait_surface<T: WrapperClient>() -> Option<(JudgeToolResponse, EnvVarsResponse)> {
    let _ = PhantomData::<T>;
    None
}
