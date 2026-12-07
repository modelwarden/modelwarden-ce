//! WSL cross-form folders, stage 1 (item 3; reviewer's review conditions): the
//! judge root, the display and the guard with a folder written in the other
//! side's form.

use serde_json::json;

// Linux uses PathHost in the WSL helpers below, Windows in the mounted-drive
// test, so the import is unconditional.
use super::cross_form::PathHost;
use super::*;
use crate::wrapper_client::LoopbackWrapper;

// The WSL helpers serve the tests that run where a Linux path is native.
#[cfg(not(windows))]
fn wsl() -> PathHost {
    PathHost::Wsl {
        distro: "Ubuntu".into(),
    }
}

fn config() -> ModelWardenConfig {
    let mut config: ModelWardenConfig = serde_json::from_value(json!({
        "version": "judge-files-cross-form",
        "judge": {"provider_chain": []},
        "wrapper_runtime": {"mode": "loopback", "workspace_root": "."},
        "audit": {"log_dir": "/tmp", "retention_days": 7}
    }))
    .unwrap();
    config.judge.share_file_contents = true;
    config
}

#[cfg(not(windows))]
fn stated(path: &str) -> serde_json::Value {
    json!({"messages": [
        {"role": "system", "content": format!("<env>\nWorking directory: {path}\n</env>")},
        {"role": "user", "content": "hi"}
    ]})
}

async fn read(guard: &JudgeFileGuard<'_>, path: &str) -> Result<String, String> {
    guard
        .read_file(path)
        .await
        .map(|response| response.content)
        .map_err(|error| error.to_string())
}

/// A Linux folder as a Windows client under WSL names it.
#[cfg(not(windows))]
fn as_wsl_unc(path: &std::path::Path) -> String {
    format!(
        "\\\\wsl.localhost\\Ubuntu{}",
        path.to_str().unwrap().replace('/', "\\")
    )
}

#[cfg(not(windows))]
#[test]
fn a_mapped_folder_is_the_judge_root_only_when_it_exists_here() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let canonical = dir.path().canonicalize().unwrap();
    let raw = as_wsl_unc(&canonical);
    assert_eq!(
        JudgeClientRoot::from_client_cwd_on(Some(&raw), &wsl()),
        JudgeClientRoot::Known(canonical.clone())
    );
    // The existence check still applies to the mapped path.
    let missing = format!("{raw}\\mw-no-such-folder");
    assert!(matches!(
        JudgeClientRoot::from_client_cwd_on(Some(&missing), &wsl()),
        JudgeClientRoot::Unknown(reason) if reason.contains("does not exist here")
    ));
    // A Linux host that is not WSL never maps it (Reviewer, condition 4).
    assert!(matches!(
        JudgeClientRoot::from_client_cwd_on(Some(&raw), &PathHost::Other),
        JudgeClientRoot::Unknown(reason) if reason.contains("not an absolute path")
    ));
    // Another distribution's folder is not ours.
    let other = raw.replacen("Ubuntu", "Debian", 1);
    assert!(matches!(
        JudgeClientRoot::from_client_cwd_on(Some(&other), &wsl()),
        JudgeClientRoot::Unknown(_)
    ));
}

#[cfg(not(windows))]
#[test]
fn a_dotdot_escape_in_a_stated_folder_gives_no_root_and_no_display() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let canonical = dir.path().canonicalize().unwrap();
    let escape = format!("{}\\..\\..", as_wsl_unc(&canonical));
    assert!(matches!(
        JudgeClientRoot::from_client_cwd_on(Some(&escape), &wsl()),
        JudgeClientRoot::Unknown(_)
    ));
    assert_eq!(
        client_root_from_request_on(None, &stated(&escape), &wsl()),
        None
    );
    assert_eq!(stated_client_directory_on(&stated(&escape), &wsl()), None);
}

#[cfg(not(windows))]
#[test]
fn a_stated_folder_in_the_windows_form_is_shown_as_written_and_used_as_the_root() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let canonical = dir.path().canonicalize().unwrap();
    let raw = as_wsl_unc(&canonical);
    let body = stated(&raw);
    assert_eq!(
        stated_client_directory_on(&body, &wsl()).as_deref(),
        Some(raw.as_str())
    );
    assert_eq!(
        client_root_from_request_on(None, &body, &wsl()),
        Some(JudgeClientRoot::Known(canonical.clone()))
    );
    // The header form maps too.
    assert_eq!(
        client_root_from_request_on(Some(&raw), &json!({}), &wsl()),
        Some(JudgeClientRoot::Known(canonical.clone()))
    );
    // Today's native contract on a host that is not WSL: not shown.
    assert_eq!(stated_client_directory_on(&body, &PathHost::Other), None);
    // A drive path is shown on WSL even where /mnt/<l> is absent here, but it
    // is no judge root unless it exists.
    let drive = stated("C:\\mw-no-such-folder\\proj");
    assert_eq!(
        stated_client_directory_on(&drive, &wsl()).as_deref(),
        Some("C:\\mw-no-such-folder\\proj")
    );
    assert_eq!(client_root_from_request_on(None, &drive, &wsl()), None);
    // Conflicting native and mapped candidates give neither.
    let both = json!({"messages": [
        {"role": "system", "content": format!(
            "<env>\nWorking directory: {raw}\n</env>\n<cwd>{}</cwd>",
            canonical.display()
        )}
    ]});
    assert_eq!(stated_client_directory_on(&both, &wsl()), None);
    assert_eq!(client_root_from_request_on(None, &both, &wsl()), None);
}

/// Reviewer, condition 5: under a mapped root the credential stores and
/// ModelWarden's state of a mounted Windows home are refused, for relative and
/// absolute requests, and ordinary files stay readable.
#[cfg(not(windows))]
#[tokio::test]
async fn a_mounted_windows_home_keeps_its_stores_closed_for_relative_and_absolute_requests() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let mount = dir.path().canonicalize().unwrap();
    let home = mount.join("c/Users/mw-user");
    let files = [
        (
            ".docker/config.json",
            "{\"auths\":{\"x\":{\"auth\":\"fake\"}}}",
            true,
        ),
        (
            "AppData/Roaming/Microsoft/Credentials/x",
            "fake-credential",
            true,
        ),
        (
            "AppData/Roaming/GitHub CLI/hosts.yml",
            "oauth_token: fake",
            true,
        ),
        (".ssh/id_ed25519", "fake-key", true),
        (
            "AppData/Roaming/modelwarden/config.json",
            "{\"fake\":1}",
            true,
        ),
        ("proj/main.rs", "fn main() {}", false),
    ];
    for (path, body, _) in files {
        let path = home.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
    }
    let config = config();
    let inner = LoopbackWrapper::default();
    let guard =
        JudgeFileGuard::new(&inner, Ok(home.clone()), &config).with_mount_root(mount.clone());
    let mut wrong = Vec::new();
    for (path, body, closed) in files {
        let absolute = home.join(path).to_str().unwrap().to_string();
        for request in [path.to_string(), absolute] {
            match read(&guard, &request).await {
                Ok(text) if closed => wrong.push(format!("read {request}: {}", text.len())),
                Ok(text) => assert_eq!(text, body, "{request}"),
                Err(error) if closed => {
                    assert!(
                        error.contains("never shared with the judge"),
                        "{request}: {error}"
                    );
                    assert!(!error.contains(body), "{request}");
                }
                Err(error) => wrong.push(format!("refused {request}: {error}")),
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

/// The Windows-proxy direction: a WSL `/mnt/<l>/…` folder maps to the native
/// drive path, and the native home stores stay closed under it. Runs in the
/// native Windows suites.
#[cfg(windows)]
#[tokio::test]
async fn a_windows_proxy_maps_a_mounted_folder_and_keeps_home_stores_closed() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let canonical = dir.path().canonicalize().unwrap();
    // `\\?\C:\…` → `/mnt/c/…`.
    let plain = canonical
        .to_str()
        .unwrap()
        .trim_start_matches(r"\\?\")
        .to_string();
    let (drive, rest) = plain.split_once(":\\").unwrap();
    let raw = format!(
        "/mnt/{}/{}",
        drive.to_ascii_lowercase(),
        rest.replace('\\', "/")
    );
    let JudgeClientRoot::Known(root) =
        JudgeClientRoot::from_client_cwd_on(Some(&raw), &PathHost::Windows)
    else {
        panic!("{raw} should map to an existing root");
    };
    assert_eq!(root, canonical);
    let home = root.join("home");
    let store = home.join(".docker").join("config.json");
    std::fs::create_dir_all(store.parent().unwrap()).unwrap();
    std::fs::write(&store, "{\"auths\":{}}").unwrap();
    let config = config();
    let inner = LoopbackWrapper::default();
    let mut guard = JudgeFileGuard::new(&inner, Ok(root.clone()), &config);
    guard.secret_dirs = home_secret_dirs_under(&home);
    for request in [
        "home\\.docker\\config.json".to_string(),
        store.to_str().unwrap().to_string(),
    ] {
        let error = read(&guard, &request).await.unwrap_err();
        assert!(
            error.contains("never shared with the judge"),
            "{request}: {error}"
        );
    }
}
