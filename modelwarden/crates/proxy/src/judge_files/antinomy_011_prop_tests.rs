//! Deterministic seeded property tests for Antinomy #011 capability-pinned
//! open, internal-symlink secret blocking, FIFO non-blocking, outside-root
//! oracle elimination, cross-platform case/NFD/8.3/WSL folding, remote
//! lookahead redaction, and `RemoteFileGuard` ⊆ `JudgeFileGuard` admission
//! (Bugs #3, #4, #5, #7, #8, #13).
//!
//! Runs in < 2s by default and prints its failing seed and minimal failing case
//! on any invariant violation. Override the seed via `MW_PROP_SEED`.

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::symlink;
use std::time::Duration;

use mw_core::config::{ClientOs, ModelWardenConfig, WrapperMode};
use mw_wrapper::{
    EnvVarsResponse, FileReadBounds, JudgeToolResponse, LoopbackWrapper, WrapperAccessError,
    WrapperClient, WrapperConfig,
};
use serde_json::json;

use super::remote::{RemoteFileGuard, remote_root};
use super::{JudgeClientRoot, JudgeFileGuard};

const CANARY: &str = "MW-CANARY-SECRET-A011-DO-NOT-LEAK";

struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn pick<'a, T>(&mut self, slice: &'a [T]) -> &'a T {
        let idx = (self.next_u64() as usize) % slice.len();
        &slice[idx]
    }
}

fn seed_from_env(default: u64) -> u64 {
    std::env::var("MW_PROP_SEED")
        .ok()
        .and_then(|s| {
            let trimmed = s.trim();
            if let Some(hex) = trimmed.strip_prefix("0x") {
                u64::from_str_radix(hex, 16).ok()
            } else {
                trimmed.parse::<u64>().ok()
            }
        })
        .unwrap_or(default)
}

fn mkfifo_at(path: &std::path::Path) {
    let cpath = CString::new(path.as_os_str().as_bytes()).expect("cstr path");
    // SAFETY: `cpath` is NUL-terminated and valid for the duration of the call.
    let rc = unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo failed at {}", path.display());
}

struct MockRemotePeer {
    body: String,
    os: Option<String>,
}

#[async_trait::async_trait]
impl WrapperClient for MockRemotePeer {
    fn is_remote(&self) -> bool {
        true
    }
    fn peer_os(&self) -> Option<String> {
        self.os.clone()
    }
    async fn read_file(&self, _path: &str) -> Result<JudgeToolResponse, WrapperAccessError> {
        Ok(JudgeToolResponse::file(
            self.body.clone(),
            false,
            Some(self.body.len() as u64),
        ))
    }
    async fn read_file_bounded(
        &self,
        _path: &str,
        bounds: FileReadBounds,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        let cut = self.body.len() > bounds.max_bytes;
        let mut slice = self.body.clone();
        if cut {
            let mut end = bounds.max_bytes;
            while !slice.is_char_boundary(end) {
                end -= 1;
            }
            slice.truncate(end);
        }
        Ok(JudgeToolResponse::file(
            slice,
            cut,
            Some(self.body.len() as u64),
        ))
    }
    async fn list_directory(&self, _path: &str) -> Result<JudgeToolResponse, WrapperAccessError> {
        Ok(JudgeToolResponse::text(String::new()))
    }
    async fn get_workspace_listing(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
        Ok(JudgeToolResponse::text(String::new()))
    }
    async fn get_git_status(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
        Ok(JudgeToolResponse::text(String::new()))
    }
    async fn get_env_vars(&self) -> Result<EnvVarsResponse, WrapperAccessError> {
        Err(WrapperAccessError::Transport("unused".into()))
    }
}

#[tokio::test]
async fn prop_capability_open_and_remote_oracle_invariants() {
    let seed = seed_from_env(0xA011_5EED_0002);
    let mut rng = SplitMix64::new(seed);

    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("workspace");
    let outside_blocked = dir.path().join("outside_blocked");
    let outside_plain = dir.path().join("outside_plain");
    std::fs::create_dir_all(root.join(".aws")).expect("mkdir .aws");
    std::fs::create_dir_all(&outside_blocked).expect("mkdir outside_blocked");
    std::fs::create_dir_all(&outside_plain).expect("mkdir outside_plain");

    // Seed workspace secrets, benign files, internal symlinks, and a FIFO.
    let secret_rel_paths = [".env", "id_rsa", ".npmrc", ".netrc", ".aws/credentials"];
    for rel in secret_rel_paths {
        std::fs::write(root.join(rel), format!("TOKEN={CANARY}\n")).expect("write secret");
    }
    std::fs::write(root.join("config.json"), "{\"mode\":\"demo\"}\n").expect("write config.json");
    std::fs::write(root.join("public.txt"), "hello world\n").expect("write public.txt");
    std::fs::write(outside_blocked.join("secret.txt"), format!("{CANARY}\n"))
        .expect("write outside blocked");
    std::fs::write(outside_plain.join("plain.txt"), "outside-plain\n")
        .expect("write outside plain");

    // Internal-root symlinks pointing from harmless names to workspace secrets!
    let mut internal_links = Vec::new();
    for (idx, secret_rel) in secret_rel_paths.iter().enumerate() {
        let link_name = format!("readme_{idx}.txt");
        symlink(root.join(secret_rel), root.join(&link_name)).expect("symlink secret");
        internal_links.push(link_name);
    }
    // Harmless internal symlink to config.json.
    symlink(root.join("config.json"), root.join("link_config.json")).expect("symlink config");
    // Named FIFO inside workspace (must NEVER hang on read!).
    let fifo_path = root.join("hang.fifo");
    mkfifo_at(&fifo_path);
    // Named FIFO for admin layer probe (Bug 4).
    let admin_fifo = dir.path().join("judge-paths.json");
    mkfifo_at(&admin_fifo);

    let canonical_root = root.canonicalize().expect("canon root");
    let local_wrapper = LoopbackWrapper::with_config(
        WrapperConfig::for_workspace(canonical_root.clone())
            .with_blocked_prefixes(vec![outside_blocked.to_string_lossy().into_owned()]),
    );
    let mut cfg = ModelWardenConfig::default_valid();
    cfg.wrapper_runtime.workspace_root = canonical_root.to_string_lossy().into_owned();
    let local_guard = JudgeFileGuard::new(&local_wrapper, Ok(canonical_root.clone()), &cfg);

    // 1. Internal-root symlinks to workspace secrets must NEVER leak through JudgeFileGuard.
    for (case, link_name) in internal_links.iter().enumerate() {
        let res = local_guard.read_file(link_name).await;
        assert!(
            res.is_err(),
            "SEED=0x{seed:x} case={case} BUG5 local guard admitted secret symlink `{link_name}`: {res:?}"
        );
    }
    // Benign internal symlink still works.
    let ok_link = local_guard
        .read_file("link_config.json")
        .await
        .expect("benign internal symlink");
    assert!(ok_link.content.contains("demo"));

    // 2. FIFO reads must NEVER hang (bounded by 500ms) and NEVER succeed!
    let fifo_res = tokio::time::timeout(
        Duration::from_millis(500),
        local_guard.read_file("hang.fifo"),
    )
    .await
    .expect("SEED: BUG5/7 local FIFO read hung!");
    assert!(
        fifo_res.is_err(),
        "SEED=0x{seed:x} BUG5 local FIFO read succeeded: {fifo_res:?}"
    );
    // Admin layer FIFO must NEVER hang (Bug 4).
    let admin_layer_res = tokio::time::timeout(Duration::from_millis(500), async {
        tokio::task::spawn_blocking(move || mw_core::judge_paths::load_admin_layer(&admin_fifo))
            .await
            .expect("join")
    })
    .await
    .expect("SEED: BUG4 admin judge-paths.json FIFO hung!");
    assert!(
        admin_layer_res.blocks_unknown(),
        "SEED=0x{seed:x} BUG4 FIFO admin layer must fail closed with blocks_unknown: {admin_layer_res:?}"
    );

    // 3. Swept Win32 `".. "`/8.3, APFS NFD/NFC, WSL `/mnt/c/.SSH`, credential stores,
    //    admin layer sync, and `RemoteFileGuard` ⊆ `JudgeFileGuard` admission.
    let mut remote_cfg = ModelWardenConfig::default_valid();
    remote_cfg.wrapper_runtime.mode = WrapperMode::Remote;
    let mock_win = MockRemotePeer {
        body: "ok".into(),
        os: Some("windows".into()),
    };
    let mock_posix = MockRemotePeer {
        body: "ok".into(),
        os: Some("linux".into()),
    };
    let win_root = JudgeClientRoot::reported(Some(r"C:\Work\Repo"));
    let win_guard = RemoteFileGuard::new(
        &mock_win,
        remote_root(Some(&win_root), &remote_cfg),
        &remote_cfg,
        ClientOs::Windows,
    )
    .with_admin_layer(vec![r"C:\Work\Repo\admin_locked".into()], false);

    let win_forbidden = [
        ".. \\secret.txt",
        ".. .\\secret.txt",
        "sub\\.. \\.. \\outside.txt",
        ".env. ",
        ".ENV:$DATA",
        ".aws\\credentials",
        ".AWS\\config",
        ".kube\\config",
        ".docker\\config.json",
        ".config\\gcloud\\credentials.db",
        ".oci\\config",
        "SSH~1\\id_rsa",
        "CREDEN~1.JSO",
        "admin_locked\\file.txt",
        "ADMIN_LOCKED\\file.txt",
    ];
    for (case, path) in win_forbidden.iter().enumerate() {
        let res = win_guard.read_file(path).await;
        assert!(
            res.is_err(),
            "SEED=0x{seed:x} case={case} BUG3/8 Windows RemoteFileGuard admitted forbidden path `{path}`"
        );
    }
    // Benign non-sensitive leaf artifact like BUILD~1.GZ is admitted on Windows when not blocked.
    assert!(
        win_guard.read_file("dist\\BUILD~1.GZ").await.is_ok(),
        "SEED=0x{seed:x} BUG8 benign leaf artifact dist\\BUILD~1.GZ should be admitted"
    );

    // WSL & APFS NFD/NFC sweep.
    let wsl_root = JudgeClientRoot::reported(Some("/mnt/c/Users/dev/repo"));
    let wsl_guard = RemoteFileGuard::new(
        &mock_posix,
        remote_root(Some(&wsl_root), &remote_cfg),
        &remote_cfg,
        ClientOs::Linux,
    );
    let nfd_blocked = "/mnt/c/Users/dev/repo/cafe\u{0301}";
    let nfc_request = "caf\u{00e9}/secret.txt";
    let mut nfd_cfg = remote_cfg.clone();
    nfd_cfg.judge.read_lists.host_mut().blocked_prefixes = vec![nfd_blocked.into()];
    let nfd_guard = RemoteFileGuard::new(
        &mock_posix,
        remote_root(Some(&wsl_root), &nfd_cfg),
        &nfd_cfg,
        ClientOs::Linux,
    );
    assert!(
        nfd_guard.read_file(nfc_request).await.is_err(),
        "SEED=0x{seed:x} BUG8 APFS NFD/NFC blocked prefix mismatch!"
    );
    for wsl_secret in [
        "/mnt/c/Users/dev/.SSH/id_rsa",
        "/mnt/c/Users/dev/.AWS/credentials",
        "/mnt/c/Users/dev/.KUBE/config",
        "/mnt/c/Users/dev/.DOCKER/config.json",
        "/mnt/c/Users/dev/repo/.ENV",
    ] {
        assert!(
            wsl_guard.read_file(wsl_secret).await.is_err(),
            "SEED=0x{seed:x} BUG8 WSL case-insensitive secret admitted: {wsl_secret}"
        );
    }

    // Randomized sweep verifying `RemoteFileGuard` admission ⊆ `JudgeFileGuard` admission
    // over workspace paths (secrets, stores, traversals, benign files).
    let local_remote_root = JudgeClientRoot::reported(Some(canonical_root.to_str().unwrap()));
    let same_root_remote = RemoteFileGuard::new(
        &mock_posix,
        remote_root(Some(&local_remote_root), &remote_cfg),
        &remote_cfg,
        ClientOs::host(),
    );
    let candidates = [
        "public.txt",
        "config.json",
        ".env",
        ".ENV",
        "id_rsa",
        ".npmrc",
        ".netrc",
        ".aws/credentials",
        ".ssh/id_ed25519",
        ".kube/config",
        ".docker/config.json",
        ".oci/config",
        "../outside_plain/plain.txt",
        "../outside_blocked/secret.txt",
        "sub/../../.env",
    ];
    for case in 0..64 {
        let path = *rng.pick(&candidates);
        let remote_ok = same_root_remote.read_file(path).await.is_ok();
        let local_ok = local_guard.read_file(path).await.is_ok();
        assert!(
            !remote_ok || local_ok,
            "SEED=0x{seed:x} case={case} BUG3 RemoteFileGuard admitted `{path}` that JudgeFileGuard refused!"
        );
    }

    // 5. Bug 13: Remote lookahead redaction masks secrets straddling `max_bytes`.
    let fake_token = concat!(
        "sk-a",
        "nt-api03-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    );
    let prefix_pad = "x".repeat(490);
    let body = format!("{prefix_pad}KEY={fake_token}\ntrailing line\n");
    let lookahead_peer = MockRemotePeer {
        body,
        os: Some("linux".into()),
    };
    let lookahead_guard = RemoteFileGuard::new(
        &lookahead_peer,
        remote_root(Some(&local_remote_root), &remote_cfg),
        &remote_cfg,
        ClientOs::Linux,
    );
    let bounded = lookahead_guard
        .read_file_bounded(
            "public.txt",
            FileReadBounds {
                max_lines: Some(50),
                max_bytes: 512,
            },
        )
        .await
        .expect("lookahead read");
    assert!(
        !bounded.content.contains("sk-ant-api03"),
        "SEED=0x{seed:x} BUG13 remote lookahead leaked straddling secret prefix: {:?}",
        bounded.content
    );
}

/// Antinomy #011 Bug 14 (Reviewer HOLD #3B): remote `build_remote_hydration_plan`
/// must abstain on `..`, absolute, duplicated, or mutating-wrapper targets instead
/// of falling back to workspace-root `Makefile` / `.git/hooks/pre-commit` / `package.json`.
#[test]
fn remote_hydration_plan_abstains_on_dotdot_escape_and_mutating_wrappers() {
    use mw_core::command_facts::FactsCache;
    use mw_core::types::ToolCall;

    let cache = FactsCache::new();
    let plan_for = |cmd: &str| {
        let call = ToolCall {
            provider: "openai".into(),
            call_id: "remote-plan".into(),
            name: "bash".into(),
            arguments: json!({"command": cmd}),
            index: Some(0),
        };
        super::build_remote_hydration_plan(&call, &cache)
    };

    // Escaping / absolute / duplicate / mutating-wrapper commands MUST abstain cleanly.
    for cmd in [
        "make -C ../other",
        "make -C../other",
        "make --directory=../other",
        "make -C /etc",
        "make -f ../evil.mk",
        "make -C sub -C ../other",
        "git -C ../other commit -m x",
        "git -C../other commit -m x",
        "git -C /other commit -m x",
        "git --git-dir=/other commit -m x",
        "git -c core.hooksPath=/other commit -m x",
        "npm --prefix ../other run build",
        "cargo test --manifest-path ../other/Cargo.toml",
        "cargo test --manifest-path /other/Cargo.toml",
        "cd ../other && make all",
        "cd sub && make all",
        "env -S\"GIT_DIR=/other git commit\"",
        "env --split-string=\"GIT_DIR=/other git commit\"",
        "timeout 5 env -u GIT_DIR git commit",
        "timeout 5 env -C other make all",
        "env - git commit -m x",
    ] {
        let plan = plan_for(cmd);
        assert!(
            plan.configured.is_empty(),
            "remote plan must abstain instead of hydrating root files for `{cmd}`: {:?}",
            plan.configured
        );
    }

    // Positive controls: clean in-workspace subfolder & benign wrapper targets still hydrate.
    let make_sub = plan_for("make -C sub");
    assert_eq!(
        make_sub.configured,
        vec![(
            "make".to_string(),
            vec![
                "sub/GNUmakefile".to_string(),
                "sub/makefile".to_string(),
                "sub/Makefile".to_string(),
            ]
        )]
    );

    let git_sub = plan_for("git -C sub commit -m ok");
    assert_eq!(
        git_sub.configured,
        vec![(
            "git commit".to_string(),
            vec!["sub/.git/hooks/pre-commit".to_string()]
        )]
    );

    let npm_sub = plan_for("npm --prefix apps/web run build");
    assert_eq!(
        npm_sub.configured,
        vec![("npm".to_string(), vec!["apps/web/package.json".to_string()])]
    );

    let cargo_sub = plan_for("cargo test --manifest-path crates/app/Cargo.toml");
    assert_eq!(
        cargo_sub.configured,
        vec![(
            "cargo".to_string(),
            vec!["crates/app/Cargo.toml".to_string()]
        )]
    );

    let cd_sub = plan_for("cd ./sub && make all");
    assert_eq!(
        cd_sub.configured,
        vec![(
            "make".to_string(),
            vec![
                "sub/GNUmakefile".to_string(),
                "sub/makefile".to_string(),
                "sub/Makefile".to_string(),
            ]
        )]
    );

    let wrapped_ok = plan_for("timeout 30 env make all");
    assert_eq!(
        wrapped_ok.configured,
        vec![(
            "make".to_string(),
            vec![
                "GNUmakefile".to_string(),
                "makefile".to_string(),
                "Makefile".to_string(),
            ]
        )]
    );
}
