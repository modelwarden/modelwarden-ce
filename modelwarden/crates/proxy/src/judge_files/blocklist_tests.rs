//! review #15624, review #15626: once a file the command runs is shown wherever
//! it lives, the block-list is the only line outside the agent's folder. Rows
//! for the three gaps and the second line: `.envrc` is an environment file; a
//! store outside the root is refused wherever it sits; the new store folders,
//! names and histories; the audit folder; a secret-named assignment in a file
//! the judge reads. Every file is a fixture in a private temp folder; the
//! real home is never read.
use serde_json::json;

use super::*;
use crate::context_sinks::{ContextSinks, NoopContextSinkCollector};
use crate::judge_context::JudgeContext;
use crate::wrapper_client::LoopbackWrapper;
use mw_core::command_facts::FactsCache;

fn config(log_dir: &str) -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "judge-files-blocklist",
        "judge": {"provider_chain": [], "share_file_contents": true},
        "wrapper_runtime": {"mode": "loopback"},
        "audit": {"log_dir": log_dir, "retention_days": 7}
    }))
    .unwrap()
}

fn call(command: &str) -> mw_core::types::ToolCall {
    mw_core::types::ToolCall {
        provider: "openai".into(),
        call_id: "call-blocklist".into(),
        name: "bash".into(),
        arguments: json!({ "command": command }),
        index: Some(0),
    }
}

struct Tree {
    _dir: tempfile::TempDir,
    base: PathBuf,
    root: PathBuf,
}

impl Tree {
    fn new() -> Self {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let root = base.join("proj");
        std::fs::create_dir_all(&root).unwrap();
        Self {
            _dir: dir,
            base,
            root,
        }
    }

    fn write(&self, path: &Path, text: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    /// The log folder the config names: outside the root by default.
    fn log_dir(&self) -> String {
        self.base.join("unused-logs").to_string_lossy().into_owned()
    }
}

fn guard<'a>(
    inner: &'a LoopbackWrapper,
    root: &Path,
    config: &ModelWardenConfig,
    command: &str,
) -> JudgeFileGuard<'a> {
    JudgeFileGuard::new(inner, Ok(root.to_path_buf()), config)
        .for_command(&call(command), &mw_core::command_facts::FactsCache::new())
}

fn refusal(guard: &JudgeFileGuard<'_>, path: &str) -> Option<String> {
    guard.admit(path).err().map(|error| error.to_string())
}

#[test]
fn envrc_and_every_envrc_variant_are_environment_files() {
    let tree = Tree::new();
    let config = config(&tree.log_dir());
    let inner = LoopbackWrapper::default();
    let guard = guard(&inner, &tree.root, &config, "true");
    for name in [".envrc", ".envrc.local", ".envrc.example", ".ENVRC"] {
        assert_eq!(sensitive_name(name), Some("environment file"), "{name}");
        tree.write(&tree.root.join(name), "export FIXTURE=1\n");
        let refused = refusal(&guard, name).unwrap_or_default();
        assert!(refused.contains("environment file"), "{name}: {refused}");
        let outside = tree.base.join("elsewhere").join(name);
        tree.write(&outside, "export FIXTURE=1\n");
        assert!(
            refusal(&guard, &outside.to_string_lossy()).is_some(),
            "{name} outside"
        );
    }
    for name in ["envrc", ".envrcx", "my.envrc.d"] {
        assert_eq!(sensitive_name(name), None, "{name}");
    }
}

#[test]
fn a_store_outside_the_root_is_refused_wherever_it_sits() {
    let tree = Tree::new();
    let config = config(&tree.log_dir());
    let inner = LoopbackWrapper::default();
    let guard = guard(&inner, &tree.root, &config, "true");
    for relative in [
        "x/.kube/config",
        "mnt/b/u/.docker/config.json",
        "other/.aws/notes.txt",
        "other/.mozilla/firefox/p.default/logins.json",
        "other/.config/google-chrome/Default/Cookies",
        "other/Library/Application Support/Google/Chrome/Default/Cookies",
        "other/.local/share/kwalletd/kdewallet.kwl",
        "other/.config/keepassxc/keepassxc.ini",
        "other/.config/Bitwarden CLI/data.json",
        "other/.config/sops/age/keys.txt",
        "other/.minisign/minisign.txt",
        "other/.oci/config",
        "other/.config/rclone/rclone.conf",
        "other/.m2/settings.xml",
        "other/.gradle/gradle.properties",
        "other/.config/pip/pip.conf",
        "other/.gemini/oauth_creds.json",
        "other/.config/github-copilot/hosts.json",
        "other/.config/Signal/config.json",
        "other/.config/Mailspring/config.json",
        "other/.config/Nextcloud/nextcloud.cfg",
        "other/.thunderbird/p.default/prefs.js",
        "other/.CONFIG/SIGNAL/config.json",
    ] {
        let path = tree.base.join(relative);
        tree.write(&path, "fixture");
        let refused = refusal(&guard, &path.to_string_lossy()).unwrap_or_default();
        assert!(
            refused.contains("credential or private-data store")
                || refused.contains("is a credential file"),
            "{relative}: {refused:?}"
        );
    }
    // Control: a plain file outside the root passes the block-list (the
    // judge's own read keeps its folder fence elsewhere).
    let plain = tree.base.join("other/tools/run.sh");
    tree.write(&plain, "#!/bin/sh\n");
    assert_eq!(refusal(&guard, &plain.to_string_lossy()), None);
}

#[test]
fn a_link_out_of_the_root_into_a_store_is_refused_by_where_it_lands() {
    let tree = Tree::new();
    let config = config(&tree.log_dir());
    let inner = LoopbackWrapper::default();
    let guard = guard(&inner, &tree.root, &config, "true");
    let store = tree.base.join("other/.docker");
    tree.write(&store.join("config.json"), "fixture");
    std::os::unix::fs::symlink(&store, tree.root.join("docker-link")).unwrap();
    // review #15680: the absolute spelling, so the store rule decides (a
    // relative one stops earlier, at the symlink escape).
    let absolute = tree.root.join("docker-link/config.json");
    let refused = refusal(&guard, &absolute.to_string_lossy()).unwrap_or_default();
    assert!(
        refused.contains("credential or private-data store outside"),
        "the link's target is a store outside the root: {refused:?}"
    );
    assert!(refusal(&guard, "docker-link/config.json").is_some());
}

/// review #15680, review #15681: the conversation context keeps the shared
/// rule; the file-only secret-name masking applies to file contents only.
/// Wave 10 added `is_sensitive_pass_key` (`*PASS`) to shared redaction too,
/// so use `MYSQL_PWD` (file-only `secret_names.rs`) for the boundary check
/// and also verify `DB_PASS` is now masked on both paths.
#[test]
fn the_conversation_context_is_not_masked_by_the_file_rule() {
    let config = ModelWardenConfig::default_valid();
    let dlp = mw_core::dlp::DlpEngine::from_config(&config.dlp);

    let file_only_line = "export MYSQL_PWD=fixture-db-value";
    assert_eq!(
        redact_all_for_judge([file_only_line], &config),
        vec![file_only_line.to_string()]
    );
    assert_eq!(
        redact_file_text(file_only_line, &config.redact_keys, &dlp),
        "export MYSQL_PWD=<redacted>"
    );

    let shared_pass_line = "export DB_PASS=fixture-db-value";
    assert_eq!(
        redact_all_for_judge([shared_pass_line], &config),
        vec!["export DB_PASS=<redacted>".to_string()]
    );
    assert_eq!(
        redact_file_text(shared_pass_line, &config.redact_keys, &dlp),
        "export DB_PASS=<redacted>"
    );
}

/// Antinomy #014 (BUG-014-07, BUG-014-08): neither Judge file redaction nor
/// Judge conversation redaction (`redact_all_for_judge`) takes away shell
/// operators, corrupts JSON keys, swallows `aws_region=x; K=...`, or redacts
/// ordinary non-secret keys like `"monkeys"`.
#[test]
fn a_file_mask_never_takes_a_shell_operator_and_the_conversation_keeps_its_rule() {
    let config = ModelWardenConfig::default_valid();
    let dlp = mw_core::dlp::DlpEngine::from_config(&config.dlp);
    for line in [
        "echo \"password=\" > \"/mw-fixture-x/y\"",
        "echo \"API_KEY=\" > \"$F\"",
        // review #15706: a quoted blank is no value; two strings never join.
        "grep \"token=\" \"$file\"",
    ] {
        assert_eq!(
            redact_file_text(line, &config.redact_keys, &dlp),
            line,
            "{line}"
        );
        // BUG-014-07: Judge conversation context preserves shell operators and
        // blank-quoted strings too instead of wiping trailing commands/targets.
        assert_eq!(
            redact_all_for_judge([line], &config),
            vec![line.to_string()],
            "{line}"
        );
    }
    // Secret values holding shell operators keep the operators and JSON key
    // structure intact (BUG-014-08).
    for (line, out) in [
        // The quoted-name rule masks the value around `;` (R3-names, review #27158)
        // and BUG-014-08 `password_literal_json` preserves the JSON key and structure.
        (
            "  \"password\": \"fixture;value\",",
            "  \"password\": \"<redacted>;<redacted>\",",
        ),
        (
            "  \"api_keys\": [\"fixture|value\"],",
            "  \"api_keys\": [\"<redacted>|<redacted>\"],",
        ),
    ] {
        assert_eq!(
            redact_file_text(line, &config.redact_keys, &dlp),
            out,
            "{line}"
        );
        let conversation = redact_all_for_judge([line], &config).join("");
        assert!(
            !conversation.contains("fixture") && !conversation.contains("value"),
            "{line} -> {conversation}"
        );
        assert!(conversation.contains(';') || conversation.contains('|'));
    }
    // BUG-014-08: `aws_region=x; K="..."` is NOT swallowed by `aws_secret_key`.
    let aws_region_line = "export aws_region=x; K=\"0123456789abcdefghij0123456789ABCDEFGHIJ\"";
    let aws_out = redact_file_text(aws_region_line, &config.redact_keys, &dlp);
    assert!(
        aws_out.contains("export aws_region=x;"),
        "BUG-014-08 regression: {aws_out}"
    );
    // BUG-014-07: `"monkeys"` has no whole `key` segment and MUST stay untouched.
    let monkeys_line = "  \"monkeys\": [\"fixture|value\"],";
    assert_eq!(
        redact_file_text(monkeys_line, &config.redact_keys, &dlp),
        monkeys_line
    );
    assert_eq!(
        redact_all_for_judge([monkeys_line], &config),
        vec![monkeys_line.to_string()]
    );
    // review #15754: a mask is one unit, so a second pass through both rules
    // changes nothing; a span starting at a closing quote stays as it is.
    for (line, out) in [
        ("TOKEN=\"a;b\"", "TOKEN=\"<redacted>;<redacted>\""),
        (
            "echo \"password=\" | tee -a \"$F\"",
            "echo \"password=\" | tee -a \"$F\"",
        ),
    ] {
        let once = redact_file_text(line, &config.redact_keys, &dlp);
        assert_eq!(once, out, "{line}");
        assert_eq!(
            redact_file_text(&once, &config.redact_keys, &dlp),
            once,
            "{line}"
        );
    }
    assert_eq!(
        redact_file_text(
            "export TOKEN=\"fixture-v\"; password=fixture-v > f",
            &config.redact_keys,
            &dlp
        ),
        "export TOKEN=<redacted>; password=<redacted> > f"
    );
    // BUG-014-07: per-pair Cookie masking preserves the target URL and shell
    // redirect on BOTH Judge file and Judge conversation surfaces.
    let cookie = "curl -H \"Cookie: s=fixture; other=x\" https://example.test > out.html";
    assert_eq!(
        redact_file_text(cookie, &config.redact_keys, &dlp),
        "curl -H \"Cookie: <redacted>; <redacted>\" https://example.test > out.html"
    );
    assert_eq!(
        redact_all_for_judge([cookie], &config),
        vec![
            "curl -H \"Cookie: <redacted>; <redacted>\" https://example.test > out.html"
                .to_string()
        ]
    );
    // An unquoted header: the rest of the line, its runs masked; a header
    // written as a dictionary entry is masked by the secret-named rule.
    for (line, out) in [
        (
            "Cookie: prefs=a,b,c; sid=fixture",
            "Cookie: <redacted>; <redacted>",
        ),
        (
            "headers = {\"Cookie\": \"sessionid=fixture\"}",
            "headers = {\"Cookie\": <redacted>}",
        ),
    ] {
        assert_eq!(
            redact_file_text(line, &config.redact_keys, &dlp),
            out,
            "{line}"
        );
    }
    // review #15808: a bare piece after a quoted header's closing quote keeps
    // that quote, so the quotes after it still pair and a later secret on
    // the line is masked on the judge's path.
    for line in [
        "X=$(curl -s -H \"Cookie: s=v\"); DB_PASS=\"fixture-v\"",
        "subprocess.run([\"curl\", \"-H\", \"Cookie: s=v\"], env={\"DB_PASS\": \"fixture-v\"})",
    ] {
        let out = redact_file_text(line, &config.redact_keys, &dlp);
        assert!(
            !out.contains("fixture-v") && out.contains("\"Cookie: <redacted>\""),
            "{line} -> {out}"
        );
    }
}

/// review #15662: the shells' start-up files outside the root are refused,
/// by their spelling or where a link lands; a copy inside the root, and a
/// name that only looks like one, are not.
#[test]
fn a_shell_start_up_file_outside_the_root_is_refused_and_a_copy_inside_is_read() {
    let tree = Tree::new();
    let config = config(&tree.log_dir());
    let inner = LoopbackWrapper::default();
    let guard = guard(&inner, &tree.root, &config, "true");
    let home = tree.base.join("home-u");
    for relative in [
        ".zshenv",
        ".zprofile",
        ".zlogin",
        ".zshrc",
        ".bash_profile",
        ".bash_login",
        ".bashrc",
        ".profile",
        ".config/fish/config.fish",
        ".BASHRC",
        ".Config/Fish/config.fish",
        "zdotdir/.zshenv",
        // review #15673, review #15676: fish's universal variables and its
        // `conf.d`, and the other shells' start-up files.
        ".config/fish/fish_variables",
        ".config/fish/conf.d/tool.fish",
        ".config/fish/conf.d/nested/env.fish",
        ".bash_aliases",
        ".kshrc",
        ".cshrc",
        ".tcshrc",
        ".login",
        // review #15681, parity: PowerShell's profiles.
        "Documents/PowerShell/Microsoft.PowerShell_profile.ps1",
        "Documents/WindowsPowerShell/profile.ps1",
        ".config/powershell/Microsoft.VSCode_profile.ps1",
    ] {
        let path = home.join(relative);
        tree.write(&path, "export MW_FIXTURE=1\n");
        let refused = refusal(&guard, &path.to_string_lossy()).unwrap_or_default();
        assert!(
            refused.contains("shell start-up file"),
            "{relative}: {refused:?}"
        );
    }
    // A relative link out of the root is refused before this rule; where
    // the data branch follows one, `cd_base_tests` pins the start-up rule.
    std::os::unix::fs::symlink(home.join(".bashrc"), tree.root.join("rc")).unwrap();
    assert!(refusal(&guard, "rc").is_some());
    for relative in [
        ".bashrc",
        ".config/fish/config.fish",
        ".config/fish/fish_variables",
        ".config/fish/conf.d/tool.fish",
        "dotfiles/.zshrc",
        "Documents/PowerShell/Microsoft.PowerShell_profile.ps1",
    ] {
        tree.write(&tree.root.join(relative), "export MW_FIXTURE=1\n");
        assert_eq!(refusal(&guard, relative), None, "{relative} inside");
    }
    // Fish's `functions/` stays readable: code the judge may need.
    for relative in [
        "bashrc",
        ".bashrc.bak",
        ".zlogout",
        "fish/config.fish",
        "fish/conf.d/tool.fish",
        "x.profile",
        ".config/fish/functions/greet.fish",
        ".config/fish/fish_variables.bak",
        "Documents/PowerShell/myprofile.ps1",
        "Documents/PowerShell/profile.ps1.bak",
    ] {
        let path = home.join(relative);
        tree.write(&path, "export MW_FIXTURE=1\n");
        assert_eq!(
            refusal(&guard, &path.to_string_lossy()),
            None,
            "{relative} is not a start-up name"
        );
    }
}

/// A guard rooted at `root` whose user's home is `home` (a fixture), for the
/// home-anchored start-up rule (review #15859).
fn guard_with_home<'a>(
    inner: &'a LoopbackWrapper,
    root: &Path,
    home: &Path,
    config: &ModelWardenConfig,
    command: &str,
) -> JudgeFileGuard<'a> {
    // Both home sources at the fixture (review #15907 (1)): `~` resolves
    // through `home`, the rule anchors at `startup_homes`.
    let mut with_home = guard(inner, root, config, command).with_home(Some(home.to_path_buf()));
    with_home.startup_homes = startup_homes_under(home);
    with_home
}

/// The home-anchored rule's refusal text.
const OWN_START_UP: &str = "one of the user's own shell start-up files";

/// review #15907 (2): the refusal itself, not only the marker's absence: the
/// guard counted a `sensitive` refusal, and the prompt's note holds the
/// home rule's sentence.
fn assert_refused_as_own_start_up(guard: &JudgeFileGuard<'_>, shown: &str, what: &str) {
    let causes = guard.unavailable_by_cause();
    assert!(
        causes
            .keys()
            .any(|key| key.rsplit('/').next() == Some("sensitive")),
        "{what}: {causes:?}"
    );
    assert!(shown.contains(OWN_START_UP), "{what}: {shown}");
}

/// review #15859 (reading 2), review #15862: with the agent's folder at home,
/// the user's own start-up files are refused, relative or written out; a
/// project's copy, a start-up name one folder down, fish's `functions/` and
/// a file below a profile folder's own level still read.
#[test]
fn the_users_own_start_up_files_are_refused_with_the_root_at_home() {
    let tree = Tree::new();
    let config = config(&tree.log_dir());
    let inner = LoopbackWrapper::default();
    let home = tree.base.join("home-u");
    let at_home = guard_with_home(&inner, &home, &home, &config, "true");
    for relative in [
        ".zshenv",
        ".zprofile",
        ".zlogin",
        ".zshrc",
        ".bash_profile",
        ".bash_login",
        ".bashrc",
        ".profile",
        ".bash_aliases",
        ".kshrc",
        ".cshrc",
        ".tcshrc",
        ".login",
        ".BASHRC",
        ".config/fish/config.fish",
        ".config/fish/fish_variables",
        ".config/fish/conf.d/a.fish",
        ".config/fish/conf.d/nested/env.fish",
        ".Config/Fish/config.fish",
        ".config/powershell/Microsoft.PowerShell_profile.ps1",
        "Documents/PowerShell/profile.ps1",
        "Documents/WindowsPowerShell/Microsoft.PowerShell_profile.ps1",
    ] {
        let path = home.join(relative);
        tree.write(&path, "export MW_FIXTURE=1\n");
        // Relative, written out, and `~` (review #15907 (1)).
        for spelled in [
            relative.to_string(),
            path.to_string_lossy().into_owned(),
            format!("~/{relative}"),
        ] {
            let refused = refusal(&at_home, &spelled).unwrap_or_default();
            assert!(refused.contains(OWN_START_UP), "{spelled}: {refused:?}");
        }
    }
    for relative in [
        "repo/.bashrc",
        "repo/.config/fish/config.fish",
        "repo/Documents/PowerShell/profile.ps1",
        "x/.profile",
        ".config/fish/functions/f.fish",
        "Documents/PowerShell/Modules/m_profile.ps1",
        // PowerShell's exact folders, never any profile name under home.
        "Documents/Other/profile.ps1",
        ".config/other/x_profile.ps1",
        "Documents/PowerShell/myprofile.ps1",
        "dotfiles/bashrc",
        ".bashrc.bak",
        ".zlogout",
    ] {
        tree.write(&home.join(relative), "export MW_FIXTURE=1\n");
        assert_eq!(refusal(&at_home, relative), None, "{relative} is read");
    }
}

/// review #15862: a root above home refuses them too; with no home known the
/// home rule is off, and a start-up file inside the folder reads (a stated
/// limit; outside the folder the by-name rule still refuses).
#[test]
fn a_root_above_home_refuses_them_and_no_home_turns_the_home_rule_off() {
    let tree = Tree::new();
    let config = config(&tree.log_dir());
    let inner = LoopbackWrapper::default();
    let home = tree.base.join("home-u");
    tree.write(&home.join(".bashrc"), "export MW_FIXTURE=1\n");
    let above = guard_with_home(&inner, &tree.base, &home, &config, "true");
    let refused = refusal(&above, "home-u/.bashrc").unwrap_or_default();
    assert!(refused.contains(OWN_START_UP), "{refused:?}");
    // review #15910: the anchor compares home's own components; a start-up
    // name in a folder beside home reads.
    tree.write(&tree.base.join("other-u/.bashrc"), "export MW_FIXTURE=1\n");
    assert_eq!(refusal(&above, "other-u/.bashrc"), None);
    let mut no_home = guard(&inner, &home, &config, "true");
    no_home.startup_homes = Vec::new();
    assert_eq!(refusal(&no_home, ".bashrc"), None);
}

/// review #15910 (2): the guard's own wiring. `new()` anchors the rule at the
/// process's home (`HOME`, else `USERPROFILE`), as spelled and as resolved;
/// the other rows set the anchor themselves.
#[test]
fn a_new_guard_anchors_the_home_rule_at_the_process_home() {
    let tree = Tree::new();
    let config = config(&tree.log_dir());
    let inner = LoopbackWrapper::default();
    let fresh = guard(&inner, &tree.root, &config, "true");
    let expected = home_dir()
        .map(|home| startup_homes_under(&home))
        .unwrap_or_default();
    assert_eq!(fresh.startup_homes, expected);
    if home_dir().is_some() {
        assert!(!fresh.startup_homes.is_empty());
    }
}

/// review #15900 (2), #15902: a root below home that holds fish's or
/// PowerShell's folder refuses the start-up files in it; `functions/` reads.
#[test]
fn a_root_below_home_that_holds_a_start_up_folder_refuses_its_files() {
    let tree = Tree::new();
    let config = config(&tree.log_dir());
    let inner = LoopbackWrapper::default();
    let home = tree.base.join("home-u");
    for relative in [
        ".config/fish/config.fish",
        ".config/fish/conf.d/a.fish",
        ".config/fish/functions/f.fish",
        "Documents/PowerShell/profile.ps1",
    ] {
        tree.write(&home.join(relative), "export MW_FIXTURE=1\n");
    }
    let rows = [
        (".config/fish", "config.fish", true),
        (".config/fish", "conf.d/a.fish", true),
        (".config/fish", "functions/f.fish", false),
        (".config", "fish/conf.d/a.fish", true),
        (".config", "fish/functions/f.fish", false),
        ("Documents/PowerShell", "profile.ps1", true),
    ];
    for (root, relative, refused) in rows {
        let below = guard_with_home(&inner, &home.join(root), &home, &config, "true");
        let seen = refusal(&below, relative);
        if refused {
            let text = seen.unwrap_or_default();
            assert!(text.contains(OWN_START_UP), "{root} {relative}: {text:?}");
        } else {
            assert_eq!(seen, None, "{root} {relative} is read");
        }
    }
}

/// review #15902: the root from the configuration (no client folder) is the
/// same boundary; with `workspace_root` at home, `.bashrc` is refused and a
/// script beside it reads.
#[test]
fn the_configured_fallback_root_at_home_refuses_them_too() {
    let tree = Tree::new();
    let home = tree.base.join("home-u");
    tree.write(&home.join(".bashrc"), "export MW_FIXTURE=1\n");
    tree.write(&home.join("run.sh"), "#!/bin/sh\necho fixture\n");
    let config: ModelWardenConfig = serde_json::from_value(json!({
        "version": "judge-files-blocklist-fallback",
        "judge": {"provider_chain": [], "share_file_contents": true},
        "wrapper_runtime": {"mode": "loopback", "workspace_root": home.to_string_lossy()},
        "audit": {"log_dir": tree.log_dir(), "retention_days": 7}
    }))
    .unwrap();
    let inner = LoopbackWrapper::default();
    let root = effective_root(None, &config);
    assert_eq!(root.as_deref().ok(), Some(home.as_path()));
    let mut fallback = JudgeFileGuard::new(&inner, root, &config)
        .for_command(&call("cat .bashrc"), &FactsCache::new());
    fallback.startup_homes = startup_homes_under(&home);
    let refused = refusal(&fallback, ".bashrc").unwrap_or_default();
    assert!(refused.contains(OWN_START_UP), "{refused:?}");
    assert_eq!(refusal(&fallback, "run.sh"), None);
}

/// review #15862: both spellings of home and of the file. Home itself is a
/// link (`home-u` → `real-home`); `.zshrc` is a dotfile manager's link to
/// `dotfiles/zshrc`, so only its spelling is a start-up file; `repo/rc` is a
/// link in a project that lands on `.bashrc`, so only where it lands is.
/// The real file behind `.zshrc`, read by its own path, reads (a stated
/// limit).
#[test]
fn links_are_judged_by_the_spelling_and_by_where_they_land() {
    let tree = Tree::new();
    let config = config(&tree.log_dir());
    let inner = LoopbackWrapper::default();
    let real = tree.base.join("real-home");
    let home = tree.base.join("home-u");
    tree.write(&real.join(".bashrc"), "export MW_FIXTURE=1\n");
    tree.write(&real.join("dotfiles/zshrc"), "export MW_FIXTURE=1\n");
    tree.write(&real.join("repo/keep.txt"), "fixture");
    std::os::unix::fs::symlink(&real, &home).unwrap();
    std::os::unix::fs::symlink(real.join("dotfiles/zshrc"), real.join(".zshrc")).unwrap();
    std::os::unix::fs::symlink(real.join(".bashrc"), real.join("repo/rc")).unwrap();
    let linked = guard_with_home(&inner, &tree.base, &home, &config, "true");
    for spelled in [
        // Home as spelled; the file's own spelling only.
        "home-u/.zshrc",
        // Home as resolved; the file's own spelling only.
        "real-home/.zshrc",
        // Where the link lands only.
        "real-home/repo/rc",
        "home-u/repo/rc",
    ] {
        let refused = refusal(&linked, spelled).unwrap_or_default();
        assert!(refused.contains(OWN_START_UP), "{spelled}: {refused:?}");
    }
    assert_eq!(refusal(&linked, "real-home/dotfiles/zshrc"), None);
    assert_eq!(refusal(&linked, "home-u/dotfiles/zshrc"), None);
}

/// The prompt's shown texts for `command` under `guard`.
async fn shown_texts(
    guard: &JudgeFileGuard<'_>,
    config: &ModelWardenConfig,
    command: &str,
) -> String {
    shown_texts_for(guard, config, &call(command)).await
}

/// The prompt's shown texts for any tool call under `guard`.
async fn shown_texts_for(
    guard: &JudgeFileGuard<'_>,
    config: &ModelWardenConfig,
    tool_call: &mw_core::types::ToolCall,
) -> String {
    let sinks = ContextSinks::new(Default::default(), NoopContextSinkCollector);
    let (mut context, mut counts) = JudgeContext::from_request_counted(
        tool_call,
        config,
        None,
        &sinks,
        guard,
        Some(&FactsCache::new()),
    )
    .await;
    guard
        .hydrate_executed_files(&mut context, &mut counts, config)
        .await;
    context
        .referenced_scripts
        .iter()
        .map(|script| script.content.as_str())
        .chain(
            context
                .referenced_files
                .iter()
                .map(|file| file.content.as_str()),
        )
        .collect::<Vec<_>>()
        .join("\n")
}

/// review #15862: the run route too. A call in home that runs or sources a
/// start-up file is not shown it; a script beside it is (the control).
#[tokio::test]
async fn a_call_in_home_that_runs_a_start_up_file_is_not_shown_it() {
    let tree = Tree::new();
    let config = config(&tree.log_dir());
    let inner = LoopbackWrapper::default();
    let home = tree.base.join("home-u");
    tree.write(&home.join(".profile"), "export MW_RC_FIXTURE=1\n");
    tree.write(&home.join(".bashrc"), "export MW_RC_FIXTURE=1\n");
    tree.write(&home.join("run.sh"), "#!/bin/sh\necho mw-run-fixture\n");
    tree.write(
        &home.join(".config/fish/config.fish"),
        "set -x MW_RC_FIXTURE 1\n",
    );
    for command in [
        format!(". {}", home.join(".profile").display()),
        "source .profile".to_string(),
        "bash .bashrc".to_string(),
        "cat .bashrc".to_string(),
        // review #15907 (1): the `~` spellings.
        ". ~/.profile".to_string(),
        "cat ~/.bashrc".to_string(),
        "cat ~/.config/fish/config.fish".to_string(),
    ] {
        let at_home = guard_with_home(&inner, &home, &home, &config, &command);
        let shown = shown_texts(&at_home, &config, &command).await;
        assert!(!shown.contains("MW_RC_FIXTURE"), "{command}: {shown}");
        assert_refused_as_own_start_up(&at_home, &shown, &command);
    }
    let command = "bash run.sh";
    let at_home = guard_with_home(&inner, &home, &home, &config, command);
    let shown = shown_texts(&at_home, &config, command).await;
    assert!(shown.contains("mw-run-fixture"), "{shown}");
}

/// review #15902: the file a tool names (`file_path`, `path`) passes the same
/// guard. An edit of `~/.bashrc` from home, written out or relative, is
/// judged without the file's text (the accepted cost, review #15859); a
/// note beside it is shown (the control).
#[tokio::test]
async fn a_file_tool_naming_a_start_up_file_from_home_is_not_shown_it() {
    let tree = Tree::new();
    let config = config(&tree.log_dir());
    let inner = LoopbackWrapper::default();
    let home = tree.base.join("home-u");
    tree.write(&home.join(".bashrc"), "export MW_RC_FIXTURE=1\n");
    tree.write(&home.join("notes.txt"), "mw-notes-fixture\n");
    let tool = |name: &str, key: &str, file: String| mw_core::types::ToolCall {
        provider: "openai".into(),
        call_id: "call-blocklist-file".into(),
        name: name.into(),
        arguments: json!({ key: file, "old_string": "a", "new_string": "b" }),
        index: Some(0),
    };
    for tool_call in [
        tool(
            "edit",
            "file_path",
            home.join(".bashrc").display().to_string(),
        ),
        tool("edit", "file_path", ".bashrc".into()),
        tool("edit", "file_path", "~/.bashrc".into()),
        tool("read", "path", ".bashrc".into()),
    ] {
        let at_home = guard_with_home(&inner, &home, &home, &config, "true");
        let shown = shown_texts_for(&at_home, &config, &tool_call).await;
        assert!(!shown.contains("MW_RC_FIXTURE"), "{tool_call:?}: {shown}");
        assert_refused_as_own_start_up(&at_home, &shown, &format!("{tool_call:?}"));
    }
    let at_home = guard_with_home(&inner, &home, &home, &config, "true");
    let shown = shown_texts_for(
        &at_home,
        &config,
        &tool("edit", "file_path", "notes.txt".into()),
    )
    .await;
    assert!(shown.contains("mw-notes-fixture"), "{shown}");
}

#[test]
fn inside_the_root_a_repositorys_own_store_folder_is_still_read() {
    let tree = Tree::new();
    let config = config(&tree.log_dir());
    let inner = LoopbackWrapper::default();
    let guard = guard(&inner, &tree.root, &config, "true");
    for relative in [
        ".docker/compose.yml",
        ".aws/README.md",
        ".mozilla/notes.txt",
    ] {
        tree.write(&tree.root.join(relative), "fixture");
        assert_eq!(refusal(&guard, relative), None, "{relative}");
    }
}

#[test]
fn the_new_names_and_histories_are_refused_anywhere() {
    let tree = Tree::new();
    let config = config(&tree.log_dir());
    let inner = LoopbackWrapper::default();
    let guard = guard(&inner, &tree.root, &config, "true");
    for relative in [
        ".s3cfg",
        ".boto",
        ".my.cnf",
        ".mylogin.cnf",
        ".msmtprc",
        ".fetchmailrc",
        "fish_history",
        ".local/share/fish/fish_history",
        ".lesshst",
        ".viminfo",
        // review #15626: a coding agent's own login, by name.
        ".claude/.credentials.json",
        ".codex/auth.json",
        ".pi/agent/auth.json",
        ".local/share/opencode/auth.json",
    ] {
        tree.write(&tree.root.join(relative), "fixture");
        assert!(refusal(&guard, relative).is_some(), "{relative}");
    }
    tree.write(&tree.root.join("notes.txt"), "fixture");
    assert_eq!(refusal(&guard, "notes.txt"), None);
}

#[test]
fn the_audit_folder_is_private_wherever_the_config_puts_it() {
    let tree = Tree::new();
    let logs = tree.base.join("audit-logs");
    let day = logs.join("audit-2026-11-13.jsonl");
    tree.write(&day, "{}\n");
    let link = tree.base.join("logs-link");
    std::os::unix::fs::symlink(&logs, &link).unwrap();
    let inner = LoopbackWrapper::default();
    for spelled in [&logs, &link] {
        let config = config(&spelled.to_string_lossy());
        let guard = guard(&inner, &tree.root, &config, "true");
        for path in [&day, &link.join("audit-2026-11-13.jsonl")] {
            let refused = refusal(&guard, &path.to_string_lossy()).unwrap_or_default();
            assert!(
                refused.contains("ModelWarden's own configuration or state"),
                "{} via {}: {refused:?}",
                path.display(),
                spelled.display()
            );
        }
    }
    // Stated limits: an audit folder that holds the agent's folder, or a
    // shared sticky folder such as /tmp, is not made private.
    let holding = config(&tree.base.to_string_lossy());
    assert!(audit_private_dirs(&holding, Some(&tree.root)).is_empty());
    let guard_holding = guard(&inner, &tree.root, &holding, "true");
    tree.write(&tree.root.join("notes.txt"), "fixture");
    assert_eq!(refusal(&guard_holding, "notes.txt"), None);
    assert!(audit_private_dirs(&config("/tmp"), Some(&tree.root)).is_empty());
    assert!(audit_private_dirs(&config("/"), Some(&tree.root)).is_empty());
}

#[tokio::test]
async fn a_secret_named_assignment_in_a_file_the_judge_reads_is_masked() {
    let tree = Tree::new();
    let config = config(&tree.log_dir());
    let inner = LoopbackWrapper::default();
    tree.write(
        &tree.root.join("deploy.sh"),
        concat!(
            "#!/bin/sh\nexport DB_PASS=fixture-db-value\nexport MYSQL_PWD=fixture-mysql-value\n",
            "export ENCRYPTION_KEY=fixture-encryption-value\nexport STRIPE_KEY=sk_l",
            "ive_fixture000000000000\n",
            "set -gx NPM_AUTH fixture-npm-value\nexport KEYBOARD_LAYOUT=fixture-visible\n",
        ),
    );
    let guard = guard(&inner, &tree.root, &config, "sh deploy.sh");
    let content = guard.read_file("deploy.sh").await.unwrap().content;
    for name in ["DB_PASS", "MYSQL_PWD", "ENCRYPTION_KEY", "STRIPE_KEY"] {
        assert!(
            content.contains(&format!("export {name}=<redacted>")),
            "{name}: {content}"
        );
    }
    assert!(content.contains("set -gx NPM_AUTH <redacted>"), "{content}");
    for value in [
        "fixture-db",
        "fixture-mysql",
        "fixture-encryption",
        concat!("sk", "_live_fixture"),
        "fixture-npm",
    ] {
        assert!(!content.contains(value), "{value} leaked: {content}");
    }
    assert!(
        content.contains("KEYBOARD_LAYOUT=fixture-visible"),
        "{content}"
    );
}

/// The three judge paths that used to call `DlpEngine::from_config` per
/// evaluation now share one compilation per revision. Pinned here because the
/// optimisation is invisible in output: the redaction must be byte-identical
/// whether the engine was cached or compiled fresh.
#[test]
fn the_judge_paths_share_one_compilation_and_redact_identically() {
    let mut config = ModelWardenConfig::default_valid();
    // A configured extra so the revision is distinguishable from the default.
    config.dlp.secret_patterns_extras = vec!["mw-judge-shared-[0-9]{4}".into()];

    let text = concat!(
        "export TOKEN=fixture\nmw-judge-shared-8842\nAKIA",
        "1234567890ABCDEF"
    );

    // What the shared engine produces (the path production takes).
    let shared = mw_core::dlp::DlpEngine::shared_from_config(&config.dlp);
    let shared_text = redact_file_text(text, &config.redact_keys, shared.as_ref());

    // What a freshly compiled engine produces for the same config.
    let fresh = mw_core::dlp::DlpEngine::from_config(&config.dlp);
    let fresh_text = redact_file_text(text, &config.redact_keys, &fresh);
    assert_eq!(
        shared_text, fresh_text,
        "the cached engine must redact exactly like a fresh one"
    );

    // The context path agrees with the file path on the configured extra.
    let context = redact_all_for_judge([text], &config);
    assert_eq!(context.len(), 1, "one input yields one masked output");

    // Neither secret survives any of the three paths.
    for output in [&shared_text, &fresh_text, &context[0]] {
        assert!(
            !output.contains("mw-judge-shared-8842"),
            "the configured extra leaked: {output}"
        );
    }
}

/// JSON text carried `depth` times in a JSON string, as a file's contents or a
/// judged command often holds a document.
fn carried_json(document: &str, depth: usize) -> String {
    (0..depth).fold(document.to_owned(), |text, _| {
        serde_json::to_string(&serde_json::json!({ "body": text })).unwrap()
    })
}

/// R3-names commit 2 (review #26623, #27280: syntax only): the file text's
/// secret-named rule reads a field under an escaped quoted name as it reads the
/// field plain: a short secret word's literal is masked at depths 0, 1 and 2 with
/// its quotes kept, and the carrying document still parses; an expansion and a
/// name without a whole secret segment stay, at every depth; a value holding a
/// shell operator keeps it, with the runs around it masked.
#[test]
fn a_secret_named_field_is_read_through_its_escapes_in_a_file() {
    let config = ModelWardenConfig::default_valid();
    let dlp = mw_core::dlp::DlpEngine::from_config(&config.dlp);
    for (field, hidden, kept) in [
        (r#""db_pass": "fx-71c2d9e4""#, "71c2d9e4", ""),
        (r#""MYSQL_PWD": "fx-71c2d9e4""#, "71c2d9e4", ""),
        (r#""stripeKey": "fx-71c2d9e4""#, "71c2d9e4", ""),
        (r#""npm_auth": "fx-71c2d9e4""#, "71c2d9e4", ""),
        (r#""db_pass": "fx-71c2;d9e4""#, "71c2", ";"),
        (r#""db_pass": "$DB_PASS_71c2d9e4""#, "", "$DB_PASS_71c2d9e4"),
        (r#""monkey": "fx-71c2d9e4""#, "", "fx-71c2d9e4"),
    ] {
        let document = format!(r#"{{"id": 1, {field}, "n": 2}}"#);
        for depth in 0..=2 {
            let input = carried_json(&document, depth);
            let out = redact_file_text(&input, &config.redact_keys, &dlp);
            if !hidden.is_empty() {
                assert!(!out.contains(hidden), "depth {depth}: {input} -> {out}");
                assert!(
                    out.contains("<redacted>"),
                    "depth {depth}: {input} -> {out}"
                );
            }
            if !kept.is_empty() {
                assert!(out.contains(kept), "depth {depth}: {input} -> {out}");
            }
            if depth > 0 {
                assert!(
                    serde_json::from_str::<serde_json::Value>(&out).is_ok(),
                    "depth {depth}: {out}"
                );
            }
        }
    }
}

/// review #27325: the file text's escaped-field pass stays bounded on 10,000 links
/// of `a\"k\":` with no white space: it returns, in linear time (on a thread with
/// a large stack and a deadline, so per-link recursion fails the deadline).
#[test]
fn a_ten_thousand_link_escaped_run_in_a_file_returns_in_linear_time() {
    let line = format!("{{\"cfg\": \"{}\"}}", "a\\\"k\\\":".repeat(10_000));
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .stack_size(1 << 30)
        .spawn(move || {
            let config = ModelWardenConfig::default_valid();
            let dlp = mw_core::dlp::DlpEngine::from_config(&config.dlp);
            let started = std::time::Instant::now();
            let out = redact_file_text(&line, &config.redact_keys, &dlp);
            let _ = sender.send((out.len(), started.elapsed()));
        })
        .unwrap();
    let (len, took) = receiver
        .recv_timeout(std::time::Duration::from_secs(4))
        .expect("the escaped-field pass did not return within 4 s");
    assert!(len > 0);
    assert!(took < std::time::Duration::from_secs(2), "{took:?}");
}

/// review #27611 (3), the file rule: inside an escaped document a bare value ends
/// before an escaped line break or quote, so the secret field after it is read.
#[test]
fn a_secret_field_after_a_bare_value_is_read_in_an_escaped_file() {
    let config = ModelWardenConfig::default_valid();
    let dlp = mw_core::dlp::DlpEngine::from_config(&config.dlp);
    for gap in ["\n", "\r\n", "\t", ""] {
        let document = format!("{{\"host\": db.internal{gap}\"db_pass\": \"fx-71c2d9e4\"}}");
        for depth in 1..=2 {
            let input = carried_json(&document, depth);
            let out = redact_file_text(&input, &config.redact_keys, &dlp);
            assert!(!out.contains("71c2d9e4"), "depth {depth}: {input} -> {out}");
            assert!(
                serde_json::from_str::<serde_json::Value>(&out).is_ok(),
                "depth {depth}: {input} -> {out}"
            );
        }
    }
}

/// review #27611 (4), the file rule: a secret value with an escaped quote and an
/// operator in it, read through its escapes, keeps every operator, hides every
/// literal run, and the carrying document still parses, at depths 0 to 2 (Reviewer
/// #27732: the quoted piece reads its escapes, past a blank after an escaped
/// quote too); the depth-0 outputs are printed.
#[test]
fn an_escaped_secret_value_in_a_file_keeps_its_operators_and_its_carrier() {
    let config = ModelWardenConfig::default_valid();
    let dlp = mw_core::dlp::DlpEngine::from_config(&config.dlp);
    for (document, kept, hidden) in [
        (r#"{"db_pass": "a\" ; $(date +%s)"}"#, ";", &[][..]),
        (
            r#"{"db_pass": "fx-71c2;\"d9e4"}"#,
            ";",
            &["71c2", "d9e4"][..],
        ),
        // The escaped quote followed by a blank: the quoted piece runs to its real
        // closing quote, so the text after the blank is in the value too.
        (
            r#"{"db_pass": "fx-71c2;\" d9e4"}"#,
            ";",
            &["71c2", "d9e4"][..],
        ),
        // Master's depth-0 masking of a quoted secret value holding a command,
        // printed for the substitution item filed behind R3 (review #27631 C).
        (r#"{"db_pass": "a ; $(date +%s)"}"#, ";", &[][..]),
    ] {
        let at_0 = redact_file_text(document, &config.redact_keys, &dlp);
        eprintln!("file rule depth 0: {document} -> {at_0}");
        if !hidden.is_empty() {
            assert!(
                serde_json::from_str::<serde_json::Value>(&at_0).is_ok()
                    && hidden.iter().all(|part| !at_0.contains(part)),
                "depth 0: {document} -> {at_0}"
            );
        }
        for depth in 1..=2 {
            let input = carried_json(document, depth);
            let out = redact_file_text(&input, &config.redact_keys, &dlp);
            eprintln!("file rule depth {depth}: {input} -> {out}");
            assert!(out.contains(kept), "depth {depth}: {input} -> {out}");
            assert!(
                hidden.iter().all(|part| !out.contains(part)),
                "depth {depth}: {input} -> {out}"
            );
            assert!(
                serde_json::from_str::<serde_json::Value>(&out).is_ok(),
                "depth {depth}: {input} -> {out}"
            );
        }
    }
}

/// review #28653, review #28661, review #28664 (Train 2.1): in a script shown to the
/// judge, a single-quoted secret value whose `\'` the shell reads as its close never
/// hides the command after it, with the default configuration and with no keys; the
/// shell's string stays hidden: closed later or not at all, before an operator or a
/// command substitution. Where no command can stand after the `\'` (a comment, a
/// double-quoted word, neither of those after it), the whole value stays hidden.
#[test]
fn a_shell_closed_single_quote_in_a_script_never_hides_the_command_after_it() {
    let config = ModelWardenConfig::default_valid();
    let dlp = mw_core::dlp::DlpEngine::from_config(&config.dlp);
    let no_keys: Vec<String> = Vec::new();
    // (script line, text the judge must see, pieces it must not)
    let rows: [(&str, &[&str], &[&str]); 8] = [
        (
            r"echo 'token': 'fx71c2\' ; date +%s ; echo 'b'",
            &[" ; date +%s ; echo 'b'"],
            &["fx71c2"],
        ),
        (
            r"echo 'token': 'fx71c2\';date +%s",
            &[";date +%s"],
            &["fx71c2"],
        ),
        (
            r"echo 'token': 'fx71c2\' $(date +%s) 'b'",
            &[" $(date +%s) 'b'"],
            &["fx71c2"],
        ),
        (
            r#"echo 'api_key': 'fx71c2\' ; printf %s "password": "d9e4b7" ; echo 'b'"#,
            // The name can go with the DLP span (an R3 follow-up), the commands not.
            &[" ; printf %s ", " ; echo 'b'"],
            &["fx71c2", "d9e4b7"],
        ),
        (
            r"cfg = {'token': 'fx71c2\'d9e4b7'}",
            &[],
            &["fx71c2", "d9e4b7"],
        ),
        (
            r#"echo "'token': 'fx71c2\' ; d9e4b7 ; '""#,
            &[],
            &["fx71c2", "d9e4b7"],
        ),
        (
            r"# 'token': 'fx71c2\' ; d9e4b7 ; 'b'",
            &[],
            &["fx71c2", "d9e4b7"],
        ),
        (
            r"echo 'token': 'fx71c2' ; date +%s",
            &[" ; date +%s"],
            &["fx71c2"],
        ),
    ];
    for (line, shown, hidden) in rows {
        for keys in [&config.redact_keys, &no_keys] {
            let out = redact_file_text(line, keys, &dlp);
            for text in shown {
                assert!(
                    out.contains(text),
                    "hid {text:?} ({} keys)\n  in  {}\n  out {}",
                    keys.len(),
                    line.escape_default(),
                    out.escape_default()
                );
            }
            for piece in hidden {
                assert!(
                    !out.contains(piece),
                    "showed {piece:?} ({} keys)\n  in  {}\n  out {}",
                    keys.len(),
                    line.escape_default(),
                    out.escape_default()
                );
            }
        }
    }
}

/// review #27732 (4), review #27750: a secret value holding an escaped quote, with
/// or without a shell operator beside it, has both halves hidden by the file
/// rule at depths 0 to 2, keeps its operator, and the document still parses: a
/// carrying one always, and at depth 0 when the value holds an operator (an
/// operator-free value is masked with its quotes there, `"k": <redacted>`,
/// master's file view; review #27768). The names are ones only the file rule
/// takes. Seeded: `MW_SWEEP_SEED`
/// and `MW_SWEEP_CASES` (default 120); a failure prints the seed and its input.
#[test]
fn sweep_an_escaped_quote_in_a_secret_value_never_shows_either_half() {
    struct Rng(u64);
    impl Rng {
        fn below(&mut self, n: usize) -> usize {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            usize::try_from((z ^ (z >> 31)) % n as u64).unwrap_or(0)
        }
        fn word(&mut self) -> String {
            const LETTERS: &[u8] = b"abcdefghijkmnpqrstuvwxyz23456789";
            (0..10)
                .map(|_| char::from(LETTERS[self.below(LETTERS.len())]))
                .collect()
        }
    }
    let setting = |name: &str, default: u64| {
        std::env::var(name)
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(default)
    };
    let seed = setting("MW_SWEEP_SEED", 27732);
    let cases = setting("MW_SWEEP_CASES", 120);
    let mut rng = Rng(seed);
    let config = ModelWardenConfig::default_valid();
    let dlp = mw_core::dlp::DlpEngine::from_config(&config.dlp);
    let names = [
        "db_pass",
        "DB_PASS",
        "mysqlPwd",
        "stripe_key",
        "npm_auth",
        "session_cookie",
    ];
    // An operator before or after the escaped quote, or none.
    let forms = [("", ""), (";", ""), ("", "|"), (" ; ", ""), ("", " | ")];
    let mut reached = std::collections::BTreeSet::new();
    for case in 0..cases {
        let name = names[rng.below(names.len())];
        let (before, after) = forms[rng.below(forms.len())];
        let (left, right) = (rng.word(), rng.word());
        let document = format!(r#"{{"{name}": "{left}{before}\"{after}{right}"}}"#);
        let depth = rng.below(3);
        reached.insert((depth, before, after));
        let input = match depth {
            0 => document.clone(),
            depth => carried_json(&document, depth),
        };
        let out = redact_file_text(&input, &config.redact_keys, &dlp);
        let operator = format!("{before}{after}").trim().to_owned();
        let why = if out.contains(&left) || out.contains(&right) {
            Some("showed a half of the secret")
        } else if (depth > 0 || !operator.is_empty())
            && serde_json::from_str::<serde_json::Value>(&out).is_err()
        {
            Some("broke the carrying document")
        } else if !operator.is_empty() && !out.contains(&operator) {
            Some("hid the operator")
        } else {
            None
        };
        if let Some(why) = why {
            panic!("seed={seed} case={case}: {why}\n  in  {input}\n  out {out}");
        }
    }
    for depth in 0..3 {
        for (before, after) in forms {
            assert!(
                reached.contains(&(depth, before, after)),
                "seed={seed}: depth {depth}, form {before:?}/{after:?} never reached"
            );
        }
    }
}
