//! Reviewer, PLAN judge-e2e §0a step 1 (D-12): the judge reader's secret
//! inventory wins inside the readable roots too. Production reads are scoped
//! to the agent's root plus the exact files a command executes
//! (`JudgeStageGuard::build` → `for_command`), so these pins read through a
//! scoped guard, the way the pipeline does.
use serde_json::json;

use super::*;
use crate::wrapper_client::LoopbackWrapper;

fn config() -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "judge-files-secret-inventory",
        "judge": {"provider_chain": []},
        "wrapper_runtime": {"mode": "loopback"},
        "audit": {"log_dir": "/tmp", "retention_days": 7}
    }))
    .unwrap()
}

/// A guard scoped to an ordinary command, as `JudgeStageGuard::build` makes.
fn scoped<'a>(
    inner: &'a LoopbackWrapper,
    root: &Path,
    config: &ModelWardenConfig,
) -> JudgeFileGuard<'a> {
    let call = mw_core::types::ToolCall {
        provider: "openai".into(),
        call_id: "call-secret-inventory".into(),
        name: "bash".into(),
        arguments: json!({"command": "cat README.md"}),
        index: Some(0),
    };
    JudgeFileGuard::new(inner, Ok(root.to_path_buf()), config)
        .for_command(&call, &mw_core::command_facts::FactsCache::new())
}

async fn read(guard: &JudgeFileGuard<'_>, path: &str) -> Result<String, String> {
    guard
        .read_file(path)
        .await
        .map(|response| response.content)
        .map_err(|error| error.to_string())
}

fn write(path: &Path, body: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, body).unwrap();
}

/// A config at the project root (`--config ./modelwarden.json`): the files
/// ModelWarden keeps beside it are its own state, not workspace files. The
/// client discovery file, the session-mode ledger, policy and key, the local
/// Offline notes and the judge's user memory are refused, relative and
/// absolute; ordinary project files stay readable.
#[tokio::test]
async fn the_install_files_beside_a_project_root_config_are_refused() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let root = dir
        .path()
        .join("project-with-config")
        .canonicalize_or_create();
    let config_path = root.join("modelwarden.json");
    write(&config_path, "{}");
    protect_active_config_path(&config_path);
    write(&root.join("README.md"), "ordinary project text\n");
    let install = [
        ("client.json", "mw-fake-discovery-7777"),
        ("session-modes.json", "mw-fake-ledger-8888"),
        ("session-mode-policy.json", "mw-fake-policy-9999"),
        ("session-mode.key", "mw-fake-mode-key-aaaa"),
        ("judge-user-memory.json", "mw-fake-user-memory-bbbb"),
        ("dashboard-sessions.json", "mw-fake-dashboard-sessions-eeee"),
        ("session-mode-local/note.json", "mw-fake-local-note-cccc"),
        ("modelwarden.json.credentials/judge", "mw-fake-store-dddd"),
    ];
    for (name, body) in install {
        write(&root.join(name), body);
    }

    let config = config();
    let inner = LoopbackWrapper::default();
    let guard = scoped(&inner, &root, &config);
    for (name, body) in install {
        let absolute = root.join(name);
        for path in [name, absolute.to_str().unwrap()] {
            let error = read(&guard, path).await.expect_err(name);
            assert!(
                error.contains("never shared with the judge"),
                "{path}: {error}"
            );
            assert!(!error.contains(body), "{path}: {error}");
        }
    }
    assert_eq!(
        read(&guard, "README.md").await.unwrap(),
        "ordinary project text"
    );
}

/// A file the active configuration names as a secret (a `{"kind":"file"}`
/// reference, a TLS key or the audit-chain signing key) is refused wherever
/// it sits and whatever it is called, through a link too. The config's other
/// references and ordinary files stay readable.
#[tokio::test]
async fn a_file_the_active_config_names_as_a_secret_is_refused() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let root = dir
        .path()
        .join("project-with-refs")
        .canonicalize_or_create();
    let token = root.join("notes").join("tokens.txt");
    let tls_key = root.join("certs").join("server-identity");
    let signing = root.join("ops").join("chain-signing");
    write(&token, "mw-fake-ref-token-eeee");
    write(&tls_key, "mw-fake-tls-key-ffff");
    write(&signing, "mw-fake-signing-1111");
    write(&root.join("notes").join("todo.txt"), "ordinary note\n");

    let mut config = config();
    config.api_key.clear();
    config.api_key_ref = Some(mw_core::credentials::SecretReference::File {
        path: token.clone(),
    });
    config.proxy.tls.key_path = tls_key.to_string_lossy().into_owned();
    config.audit_chain.signing_key_path = signing.to_string_lossy().into_owned();
    let inner = LoopbackWrapper::default();
    let guard = scoped(&inner, &root, &config);

    // `mut` is used only by the unix symlink arm below, so on Windows the
    // binding would be flagged `unused_mut`. Gate the mutability with the arm
    // instead of allowing the lint for the whole function.
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut paths = vec![
        ("notes/tokens.txt".to_string(), "mw-fake-ref-token-eeee"),
        (
            token.to_string_lossy().into_owned(),
            "mw-fake-ref-token-eeee",
        ),
        ("certs/server-identity".to_string(), "mw-fake-tls-key-ffff"),
        ("ops/chain-signing".to_string(), "mw-fake-signing-1111"),
    ];
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&token, root.join("innocent-link")).unwrap();
        paths.push(("innocent-link".to_string(), "mw-fake-ref-token-eeee"));
    }
    for (path, body) in paths {
        let error = read(&guard, &path).await.expect_err(&path);
        assert!(
            error.contains("never shared with the judge"),
            "{path}: {error}"
        );
        assert!(!error.contains(body), "{path}: {error}");
    }
    assert_eq!(
        read(&guard, "notes/todo.txt").await.unwrap(),
        "ordinary note"
    );
}

trait CanonicalizeOrCreate {
    fn canonicalize_or_create(&self) -> PathBuf;
}

impl CanonicalizeOrCreate for PathBuf {
    fn canonicalize_or_create(&self) -> PathBuf {
        std::fs::create_dir_all(self).unwrap();
        self.canonicalize().unwrap()
    }
}
