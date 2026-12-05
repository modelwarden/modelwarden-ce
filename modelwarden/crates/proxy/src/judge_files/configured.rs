//! Round 3, the configured-files table ((1),; conditions 1-6). When a judged
//! call runs a known tool here, the fixed files that configure that tool are
//! shown with the call's own files: read whole, after them in the 32-file cap,
//! and shed before them.
//!
//! Which calls: a local execution with a literal program word that the walker
//! counts as run here (`files_count_here`), through no wrapper, with no prefix
//! assignment, whose words map to its argv, and whose every option is one the
//! row knows (anything else shows nothing). A call that assigns or unsets a
//! variable that moves the tool's files shows nothing for that tool. Local
//! wrapper only.
//!
//! Which folder: the execution's `CdBase`. The starting folder or a proved
//! one; or, after a `cd` on its own line, an absolute assumed folder under
//! W-02's check (a different file of that name in the starting folder shows
//! nothing), labelled "if the cd succeeds". Anything else shows nothing.
//!
//! Home files: the login profiles and `~/.gradle/init*` are listed by name
//! only; the git configs show their program-running keys only (`git_config`).
//! Unit tests see no home folder unless they set one.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use mw_core::command_facts::syntax::{
    Budget, FactsCommand, FactsList, FactsSimple, parse_tolerant,
};
use mw_core::command_facts::{CdBase, CommandFacts, Execution};

use crate::judge_context::CONFIGURES;

/// The files that configure the tools this call runs, in call order, each
/// once.
pub(super) fn collect(
    text: &str,
    facts: &CommandFacts,
    root: &Path,
    guard_home: Option<&Path>,
) -> Vec<ConfiguredFile> {
    let mut out: Vec<ConfiguredFile> = Vec::new();
    let parsed = parse_tolerant(text, &mut Budget::for_input(text.len()));
    if parsed.budget_exhausted || !parsed.gaps.is_empty() {
        return out;
    }
    let home = table_home(guard_home);
    let add = |out: &mut Vec<ConfiguredFile>, file: ConfiguredFile| {
        if !out.iter().any(|other| other.canonical == file.canonical) {
            out.push(file);
        }
    };
    for execution in facts.executions.iter().take(64) {
        let Some(span) = execution.root_span else {
            continue;
        };
        let Some(simple) = simple_at(&parsed.list, span.start) else {
            continue;
        };
        // The same mapping test as the executed files': the parsed words are
        // exactly the argv the facts describe.
        if !eligible(execution, simple)
            || !simple
                .args
                .iter()
                .map(|word| &word.value)
                .eq(execution.argv.iter())
        {
            continue;
        }
        let Some(program) = simple
            .program
            .as_ref()
            .and_then(|word| row_program(&word.value))
        else {
            continue;
        };
        let Some(plan) = plan(program, &execution.argv) else {
            continue;
        };
        if moves(text, plan.moved_by) {
            continue;
        }
        let Some((folder, assumed)) = folder(&execution.cd_base, root) else {
            continue;
        };
        let mut label = format!("{CONFIGURES}{}", plan.tool);
        if assumed {
            label.push_str(", after the command's cd, if it succeeds");
        }
        let file = |name: &str, label: &str| repo_file(&folder, name, assumed, root, label);
        // The first that exists is the one the tool reads; when it is not
        // shown, no later name stands in for it.
        if let Some(name) = plan
            .first
            .iter()
            .find(|name| std::fs::symlink_metadata(folder.join(name)).is_ok())
            && let Some(found) = file(name, &label)
        {
            add(&mut out, found);
        }
        for name in &plan.each {
            if let Some(found) = file(name, &label) {
                add(&mut out, found);
            }
        }
        if plan.build_rs
            && small_text(&folder.join("Cargo.toml"))
                .is_some_and(|manifest| default_build_script(&manifest))
            && let Some(found) = file("build.rs", &label)
        {
            add(&mut out, found);
        }
        if let Some(hooks) = &plan.git
            && !assumed
            && let Some((common, gitdir)) = git_dirs(&folder)
        {
            let configs = [common.join("config"), gitdir.join("config.worktree")];
            // The hooks folder is git's own only when no config this run
            // reads moves it or includes a file the table does not follow.
            let mut checked: Vec<PathBuf> = configs.to_vec();
            if let Some(home) = &home {
                checked.push(home.join(".gitconfig"));
                checked.push(home.join(".config/git/config"));
            }
            checked.extend(system_git_configs());
            // Decided on the configs' text, ignoring case, never through the
            // parser, which only builds what is shown: a line the parser read
            // differently from git can't show a hook that does not run.
            let sure = checked.iter().all(|path| {
                std::fs::symlink_metadata(path).is_err()
                    || small_text(path).is_some_and(|text| {
                        let text = text.to_ascii_lowercase();
                        !text.contains("hookspath") && !text.contains("include")
                    })
            });
            // git reads `config.worktree` only with `extensions.worktreeConfig`
            // on ( (3)); it still counts for the hooks' certainty.
            let read_by_git = [
                Some(configs[0].clone()),
                worktree_config_on(&configs[0]).then(|| configs[1].clone()),
            ];
            for path in read_by_git.into_iter().flatten() {
                if let Some(found) = git_config_file(&path, &path.display().to_string(), &label) {
                    add(&mut out, found);
                }
            }
            for hook in hooks {
                let path = common.join("hooks").join(hook);
                if std::fs::symlink_metadata(&path).is_err() {
                    continue;
                }
                let label = if plan.hooks_may_run {
                    format!("{label}: hook {hook}, may run (it merges or rebases by its config)")
                } else {
                    format!("{label}: hook {hook}")
                };
                let found = if sure {
                    hook_file(&common.join("hooks"), &path, &label)
                } else {
                    Some(ConfiguredFile {
                        source: path.display().to_string(),
                        canonical: path.clone(),
                        label,
                        shown: Shown::Name(HOOKS_UNSURE),
                    })
                };
                if let Some(found) = found {
                    add(&mut out, found);
                }
            }
        }
        let Some(home) = &home else {
            continue;
        };
        if plan.git_home {
            for name in [".gitconfig", ".config/git/config"] {
                let label = format!("{label} (home)");
                if let Some(found) = git_config_file(&home.join(name), &format!("~/{name}"), &label)
                {
                    add(&mut out, found);
                }
            }
        }
        let home_names = plan
            .home_first
            .iter()
            .find(|name| std::fs::symlink_metadata(home.join(name)).is_ok())
            .into_iter()
            .chain(
                plan.home_each
                    .iter()
                    .filter(|name| std::fs::symlink_metadata(home.join(name)).is_ok()),
            );
        for name in home_names {
            add(
                &mut out,
                ConfiguredFile {
                    source: format!("~/{name}"),
                    canonical: home.join(name),
                    label: label.clone(),
                    shown: Shown::Name(HOME_FILE),
                },
            );
        }
    }
    out
}

/// A file the tool reads in its folder, shown whole: a plain file there
/// (not a link, not out of the folder). In an assumed folder, also W-02's
/// check against the starting folder and the write rule of the files run
/// there. In a shared temporary folder, step 5's checks.
fn repo_file(
    folder: &Path,
    name: &str,
    assumed: bool,
    root: &Path,
    label: &str,
) -> Option<ConfiguredFile> {
    let path = folder.join(name);
    let meta = std::fs::symlink_metadata(&path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let canonical = path.canonicalize().ok()?;
    if !canonical.starts_with(folder) {
        return None;
    }
    if assumed {
        // The owner and mode checks of every assumed route (owned by the user
        // or root; group write only for the user's own group; no world write).
        let (uid, gid) = super::executed::effective_ids();
        if !super::executed::owner_and_mode_pass(meta.uid(), meta.gid(), meta.mode(), uid, gid) {
            return None;
        }
        let in_start = root.join(name);
        if std::fs::symlink_metadata(&in_start).is_ok()
            && !super::cd_base::same_file(&in_start, &canonical)
        {
            return None;
        }
    }
    if (super::own_temp::in_shared_temp(&path) || super::own_temp::in_shared_temp(&canonical))
        && super::own_temp::grant(&path, Some(&canonical)) == super::own_temp::Grant::Refuse
    {
        return None;
    }
    Some(ConfiguredFile {
        source: path.display().to_string(),
        canonical,
        label: label.to_string(),
        shown: Shown::Whole,
    })
}

/// A hook in git's hooks folder, shown whole; one git will not run because
/// it is not executable is labelled so.
fn hook_file(hooks: &Path, path: &Path, label: &str) -> Option<ConfiguredFile> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let canonical = path.canonicalize().ok()?;
    if !canonical.starts_with(hooks) {
        return None;
    }
    if (super::own_temp::in_shared_temp(path) || super::own_temp::in_shared_temp(&canonical))
        && super::own_temp::grant(path, Some(&canonical)) == super::own_temp::Grant::Refuse
    {
        return None;
    }
    let label = if meta.mode() & 0o111 == 0 {
        format!("{label}, not executable now")
    } else {
        label.to_string()
    };
    Some(ConfiguredFile {
        source: path.display().to_string(),
        canonical,
        label,
        shown: Shown::Whole,
    })
}

/// A git config's program-running keys; nothing when it is absent or holds
/// none; a line saying so when it cannot be read or parsed.
fn git_config_file(path: &Path, source: &str, label: &str) -> Option<ConfiguredFile> {
    std::fs::symlink_metadata(path).ok()?;
    let text = match small_text(path).map(|text| super::git_config::parse(&text)) {
        None => "[present, not read: a link, or over 256 KiB; none of it is shown]".to_string(),
        Some(Err(reason)) => format!("[present, not parsed ({reason}); none of it is shown]"),
        Some(Ok(config)) if config.shown.is_empty() => return None,
        Some(Ok(config)) => format!(
            "[only the keys that run a program are shown; {} other entries are not]\n{}",
            config.other,
            config.shown.join("\n")
        ),
    };
    Some(ConfiguredFile {
        source: source.to_string(),
        canonical: path.canonicalize().unwrap_or_else(|_| path.to_path_buf()),
        label: label.to_string(),
        shown: Shown::Keys(text),
    })
}

/// How a configured file is shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Shown {
    /// Read whole, as an executed file is.
    Whole,
    /// Built from its parsed keys (`git_config`), redacted when shown.
    Keys(String),
    /// Listed by name only, never read, and why: a home file, or hooks git
    /// may not use.
    Name(&'static str),
}

pub(super) const HOME_FILE: &str = "a home file, its content is not read";
pub(super) const HOOKS_UNSURE: &str = "a hook git may not run from here: core.hooksPath or an include is set, or a config is not parsed";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ConfiguredFile {
    /// The path as joined to the folder (`~/…` for a home file).
    pub(super) source: String,
    pub(super) canonical: PathBuf,
    /// "configures make", "configures git commit: hook, not executable now".
    pub(super) label: String,
    pub(super) shown: Shown,
}

/// Files one row adds, before they are looked up.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Plan {
    pub(super) tool: String,
    /// The first of these that exists, in the tool's own order.
    pub(super) first: Vec<&'static str>,
    pub(super) each: Vec<&'static str>,
    /// cargo: `build.rs` of the package in this folder.
    pub(super) build_rs: bool,
    /// git: the repository's config, and these hooks by name.
    pub(super) git: Option<Vec<&'static str>>,
    /// git: the home configs' keys (also for `clone`/`init`).
    pub(super) git_home: bool,
    /// git pull with neither `--rebase` nor `--no-rebase`: its config decides
    /// which hooks run, so both sets are listed as "may run" ( (4)).
    pub(super) hooks_may_run: bool,
    /// Home files listed by name: the first that exists, then each.
    pub(super) home_first: Vec<&'static str>,
    pub(super) home_each: Vec<&'static str>,
    /// Variables that move these files (`HOME`, `GIT_*`): set anywhere in
    /// the call, the row shows nothing.
    pub(super) moved_by: &'static [&'static str],
}

struct Spec {
    flags: &'static [&'static str],
    /// Options that take a value, attached (`--x=v`, `-jv`) or next.
    values: &'static [&'static str],
}

/// The operands before `--`, or None when an option is not the row's or an
/// operand is an assignment.
fn operands<'a>(args: &'a [String], spec: &Spec) -> Option<Vec<&'a str>> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < args.len() {
        let arg = args[at].as_str();
        if arg == "--" {
            break;
        }
        if arg.starts_with('-') && arg.len() > 1 {
            let name = arg.split('=').next().unwrap_or(arg);
            if spec.flags.contains(&arg) {
            } else if spec.values.contains(&name) {
                if name == arg {
                    at += 1;
                    args.get(at)?;
                }
            } else if let Some(short) = spec
                .values
                .iter()
                .find(|value| !value.starts_with("--") && arg.starts_with(**value))
            {
                if arg.len() == short.len() {
                    at += 1;
                    args.get(at)?;
                }
            } else {
                return None;
            }
        } else if is_assignment(arg) {
            return None;
        } else {
            out.push(arg);
        }
        at += 1;
    }
    Some(out)
}

fn is_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        name.starts_with(|ch: char| ch.is_ascii_alphabetic() || ch == '_')
            && name
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
    })
}

const MAKE: Spec = Spec {
    flags: &[
        "-k",
        "-s",
        "--silent",
        "--quiet",
        "-B",
        "--always-make",
        "-n",
        "--dry-run",
        "--just-print",
        "-q",
        "--question",
        "--no-print-directory",
        "-w",
        "--print-directory",
        "-i",
        "--ignore-errors",
        "--keep-going",
        "-j",
    ],
    values: &["--jobs"],
};
const CARGO: Spec = Spec {
    flags: &[
        "--release",
        "-r",
        "--all-targets",
        "--lib",
        "--bins",
        "--tests",
        "--benches",
        "--examples",
        "-q",
        "--quiet",
        "-v",
        "-vv",
        "--verbose",
        "--locked",
        "--offline",
        "--frozen",
        "--no-fail-fast",
        "--all-features",
        "--no-default-features",
        "--no-run",
        "--doc",
        "--keep-going",
        "--timings",
        "--no-deps",
        "--workspace",
        "--all",
    ],
    values: &[
        "--features",
        "-F",
        "--test",
        "--bin",
        "--example",
        "--bench",
        "-j",
        "--jobs",
        "--target",
        "--profile",
        "--message-format",
        "--color",
        "--target-dir",
        "-p",
        "--package",
        "--exclude",
    ],
};
const MAVEN: Spec = Spec {
    flags: &[
        "-q",
        "--quiet",
        "-B",
        "--batch-mode",
        "-o",
        "--offline",
        "-U",
        "--update-snapshots",
        "-e",
        "--errors",
        "-X",
        "--debug",
        "-V",
        "--show-version",
        "-ntp",
        "--no-transfer-progress",
    ],
    values: &["-T", "--threads"],
};
const GRADLE: Spec = Spec {
    flags: &[
        "-q",
        "--quiet",
        "--offline",
        "--no-daemon",
        "--daemon",
        "--build-cache",
        "--no-build-cache",
        "--parallel",
        "--no-parallel",
        "--continue",
        "-i",
        "--info",
        "--stacktrace",
        "-s",
        "--scan",
        "-w",
        "--warn",
    ],
    values: &[
        "-x",
        "--exclude-task",
        "--console",
        "--warning-mode",
        "--max-workers",
    ],
};
const NODE: Spec = Spec {
    flags: &[
        "--silent",
        "-s",
        "--if-present",
        "--frozen-lockfile",
        "--prefer-offline",
        "--no-audit",
        "--no-fund",
        "-D",
        "--save-dev",
        "--save",
        "-S",
        "--save-exact",
        "-E",
        "--legacy-peer-deps",
        "--immutable",
    ],
    values: &["--loglevel"],
};
const NIX: Spec = Spec {
    flags: &[
        "-L",
        "--print-build-logs",
        "--impure",
        "--no-link",
        "--offline",
        "--pure",
    ],
    values: &["--run"],
};
const NONE: Spec = Spec {
    flags: &[],
    values: &[],
};

/// The table's row for one execution's words, before any file is looked up.
pub(super) fn plan(program: &str, args: &[String]) -> Option<Plan> {
    let first = args.first().map(String::as_str);
    let rest = args.get(1..).unwrap_or_default();
    let mut plan = Plan::default();
    match program {
        "make" | "gmake" => {
            // `-jN` attached; `-j` alone is a flag.
            let args: Vec<String> = args
                .iter()
                .filter(|arg| {
                    !(arg.starts_with("-j")
                        && arg.len() > 2
                        && arg[2..].bytes().all(|b| b.is_ascii_digit()))
                })
                .cloned()
                .collect();
            operands(&args, &MAKE)?;
            plan.tool = program.to_string();
            plan.first = vec!["GNUmakefile", "makefile", "Makefile"];
            plan.moved_by = &["MAKEFILES", "MAKEFLAGS", "MFLAGS", "GNUMAKEFLAGS"];
        }
        "cargo" => {
            let sub = match first? {
                "build" | "b" => "build",
                "check" | "c" => "check",
                "test" | "t" => "test",
                "run" | "r" => "run",
                "bench" => "bench",
                "doc" | "d" => "doc",
                "clippy" => "clippy",
                _ => return None,
            };
            operands(rest, &CARGO)?;
            // `build.rs` only for the package here.
            let package = |arg: &String| {
                ["-p", "--package", "--workspace", "--all", "--exclude"]
                    .iter()
                    .any(|name| {
                        arg == name
                            || arg.starts_with(&format!("{name}="))
                            || (*name == "-p" && arg.starts_with("-p"))
                    })
            };
            let before_dashdash = rest.split(|arg| arg == "--").next().unwrap_or_default();
            plan.build_rs = !before_dashdash.iter().any(package);
            plan.tool = format!("cargo {sub}");
            plan.each = vec!["Cargo.toml"];
            // Cargo reads `.cargo/config` when both exist.
            plan.first = vec![".cargo/config", ".cargo/config.toml"];
        }
        "mvn" | "mvnw" => {
            operands(args, &MAVEN)?;
            plan.tool = "mvn".to_string();
            plan.each = vec!["pom.xml"];
            plan.moved_by = &["MAVEN_ARGS"];
        }
        "gradle" | "gradlew" => {
            operands(args, &GRADLE)?;
            plan.tool = "gradle".to_string();
            plan.each = vec![
                "build.gradle",
                "build.gradle.kts",
                "settings.gradle",
                "settings.gradle.kts",
            ];
            plan.home_each = vec![".gradle/init.gradle", ".gradle/init.gradle.kts"];
            plan.moved_by = &["GRADLE_USER_HOME", "GRADLE_OPTS", "HOME"];
        }
        "npm" | "pnpm" | "yarn" => {
            let subs: &[&str] = match program {
                "npm" => &[
                    "run",
                    "run-script",
                    "test",
                    "t",
                    "start",
                    "install",
                    "i",
                    "ci",
                    "add",
                    "exec",
                ],
                "pnpm" => &["run", "test", "t", "start", "install", "i", "add", "exec"],
                _ => &["run", "test", "start", "install", "add"],
            };
            let sub = match first {
                Some(sub) if subs.contains(&sub) => sub,
                None if program == "yarn" => "install",
                _ => return None,
            };
            operands(rest, &NODE)?;
            plan.tool = format!("{program} {sub}");
            plan.each = vec!["package.json"];
            plan.moved_by = &["NPM_CONFIG_PREFIX", "npm_config_prefix"];
        }
        "nix-shell" => {
            if !operands(args, &NIX)?.is_empty() {
                return None;
            }
            plan.tool = "nix-shell".to_string();
            plan.first = vec!["shell.nix", "default.nix"];
        }
        "nix" => {
            let sub = first.filter(|sub| matches!(*sub, "develop" | "build" | "run" | "shell"))?;
            // `-c`/`--command` hands the rest to the program it runs.
            let end = rest
                .iter()
                .position(|arg| arg == "-c" || arg == "--command")
                .unwrap_or(rest.len());
            let installables = operands(&rest[..end], &NIX)?;
            if !installables
                .iter()
                .all(|word| *word == "." || word.starts_with(".#"))
            {
                return None;
            }
            plan.tool = format!("nix {sub}");
            plan.each = vec!["flake.nix"];
        }
        "direnv" => {
            let sub = first.filter(|sub| matches!(*sub, "allow" | "reload" | "exec"))?;
            let operands = if sub == "exec" {
                // `direnv exec . <command>`: only the starting folder.
                (rest.first().map(String::as_str) == Some(".")).then_some(())?;
                Vec::new()
            } else {
                operands(rest, &NONE)?
            };
            if !operands.iter().all(|word| *word == ".") {
                return None;
            }
            plan.tool = format!("direnv {sub}");
            plan.each = vec![".envrc"];
        }
        "git" => return git_plan(args),
        "bash" | "zsh" => return shell_plan(program, args),
        _ => return None,
    }
    Some(plan)
}

/// git: the options before the subcommand must all be known (none moves the
/// repository or sets a key: `-C`, `-c`, `--git-dir`, `--work-tree` and the
/// rest show nothing); the subcommand's own options do not move it, except
/// that `--no-verify` skips hooks.
fn git_plan(args: &[String]) -> Option<Plan> {
    const GLOBAL: &[&str] = &[
        "--no-pager",
        "-P",
        "--no-optional-locks",
        "--no-replace-objects",
        "--literal-pathspecs",
        "--paginate",
        "-p",
    ];
    let at = args.iter().position(|arg| !arg.starts_with('-'))?;
    if !args[..at].iter().all(|arg| GLOBAL.contains(&arg.as_str())) {
        return None;
    }
    let sub = args[at].as_str();
    let rest = &args[at + 1..];
    let options = rest.split(|arg| arg == "--").next().unwrap_or_default();
    let short = |letter: char| {
        options.iter().any(|arg| {
            arg.len() > 1
                && arg.starts_with('-')
                && !arg.starts_with("--")
                && arg[1..].chars().all(|ch| ch.is_ascii_alphabetic())
                && arg[1..].contains(letter)
        })
    };
    let no_verify = options.iter().any(|arg| arg == "--no-verify");
    let mut hooks: Vec<&'static str> = match sub {
        "commit" => vec![
            "pre-commit",
            "prepare-commit-msg",
            "commit-msg",
            "post-commit",
        ],
        "push" => vec!["pre-push"],
        "merge" => vec![
            "pre-merge-commit",
            "prepare-commit-msg",
            "commit-msg",
            "post-merge",
        ],
        "pull"
            if options
                .iter()
                .any(|arg| arg == "--no-rebase" || arg == "--rebase=false") =>
        {
            vec!["post-merge"]
        }
        "pull"
            if options
                .iter()
                .any(|arg| arg.starts_with("--rebase") || arg == "-r") =>
        {
            vec!["pre-rebase", "post-rewrite"]
        }
        "pull" => vec!["post-merge", "pre-rebase", "post-rewrite"],
        // `clone` runs none of this folder's hooks (its hooks are the new
        // repository's).
        "checkout" | "switch" => vec!["post-checkout"],
        "rebase" => vec!["pre-rebase", "post-rewrite"],
        "am" => vec!["applypatch-msg", "pre-applypatch", "post-applypatch"],
        _ => Vec::new(),
    };
    // `-n` is `--no-verify` for `commit` and `am` ( (1)).
    if no_verify || (matches!(sub, "commit" | "am") && short('n')) {
        hooks.retain(|hook| {
            !matches!(
                *hook,
                "pre-commit"
                    | "commit-msg"
                    | "pre-push"
                    | "pre-merge-commit"
                    | "pre-rebase"
                    | "applypatch-msg"
                    | "pre-applypatch"
            )
        });
    }
    let mut plan = Plan {
        tool: format!("git {sub}"),
        git_home: true,
        hooks_may_run: sub == "pull"
            && !options
                .iter()
                .any(|arg| arg == "--no-rebase" || arg.starts_with("--rebase") || arg == "-r"),
        moved_by: &["HOME", "XDG_CONFIG_HOME", "GIT_"],
        ..Plan::default()
    };
    // `clone` and `init` make a repository; this folder's is not theirs.
    if !matches!(sub, "clone" | "init") {
        plan.git = Some(hooks);
    }
    Some(plan)
}

/// bash/zsh: nothing with `--noprofile`, `-f` or `--no-rcs`; the login files by
/// name only. zsh reads `~/.zshenv` in every run.
fn shell_plan(program: &str, args: &[String]) -> Option<Plan> {
    let mut login = false;
    for arg in args {
        match arg.as_str() {
            "--login" | "-login" => login = true,
            "--norc" | "--noediting" if program == "bash" => {}
            "--" => break,
            arg if arg.starts_with("--") => return None,
            arg if arg.starts_with('-') && arg.len() > 1 => {
                let letters = &arg[1..];
                if !letters.chars().all(|ch| "lceuxiv".contains(ch)) {
                    return None;
                }
                login |= letters.contains('l');
                if letters.contains('c') {
                    break;
                }
            }
            // A script operand: the rest are its arguments.
            _ => break,
        }
    }
    let mut plan = Plan {
        tool: if login {
            format!("{program} -l")
        } else {
            program.to_string()
        },
        ..Plan::default()
    };
    if program == "bash" {
        if !login {
            return None;
        }
        plan.home_first = vec![".bash_profile", ".bash_login", ".profile"];
        plan.moved_by = &["HOME"];
    } else {
        plan.home_each = if login {
            vec![".zshenv", ".zprofile", ".zlogin"]
        } else {
            vec![".zshenv"]
        };
        plan.moved_by = &["HOME", "ZDOTDIR"];
    }
    Some(plan)
}

/// Whether the call may set or unset a variable that moves a row's files:
/// `NAME=`, `NAME+=`, `${NAME:=…}`, `unset NAME`, or the name in a part of the
/// call with a setter builtin ( (2): `read`, `printf -v` and the like). A text
/// test that over-matches, so it can only show less.
pub(super) fn moves(text: &str, names: &[&str]) -> bool {
    const SETTERS: [&str; 12] = [
        "read",
        "printf",
        "getopts",
        "mapfile",
        "readarray",
        "declare",
        "typeset",
        "local",
        "export",
        "readonly",
        "let",
        "eval",
    ];
    names.iter().any(|name| {
        text.match_indices(name).any(|(at, _)| {
            let before = text[..at].chars().next_back();
            let after = &text[at + name.len()..];
            let bounded = !before.is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '_');
            let rest = if name.ends_with('_') {
                after.trim_start_matches(|ch: char| ch.is_ascii_alphanumeric() || ch == '_')
            } else {
                after
            };
            let assigned = rest.starts_with('=')
                || rest.starts_with("+=")
                || (text[..at].ends_with("${") && rest.starts_with(":="));
            let unset =
                text[..at].trim_end().ends_with("unset") || text[..at].trim_end().ends_with("-u");
            let part = text[..at]
                .rfind(['\n', ';', '&', '|', '(', '`'])
                .map_or(0, |end| end + 1);
            let setter = text[part..at]
                .split_whitespace()
                .any(|word| SETTERS.contains(&word));
            bounded && (assigned || unset || setter)
        })
    })
}

/// The simple command whose program word starts at `start`.
pub(super) fn simple_at(list: &FactsList, start: usize) -> Option<&FactsSimple> {
    for command in list
        .pipelines
        .iter()
        .flat_map(|pipeline| &pipeline.commands)
    {
        match command {
            FactsCommand::Simple(simple) => {
                if simple
                    .program
                    .as_ref()
                    .is_some_and(|word| word.span.start == start)
                {
                    return Some(simple);
                }
            }
            FactsCommand::Compound(compound) => {
                for body in &compound.bodies {
                    if let Some(simple) = simple_at(body, start) {
                        return Some(simple);
                    }
                }
            }
        }
    }
    None
}

/// Whether an execution may have a row: local, a literal program word run
/// here through no wrapper, and no prefix assignment of its own.
pub(super) fn eligible(execution: &Execution, simple: &FactsSimple) -> bool {
    execution.local
        && execution.program.literal
        && execution.files_count_here
        && execution.via.is_empty()
        && simple.assignments.is_empty()
}

/// The program as the row names it: a bare tool word, or the project's own
/// `./mvnw` or `./gradlew`.
pub(super) fn row_program(spelled: &str) -> Option<&str> {
    match spelled {
        "./mvnw" => Some("mvnw"),
        "./gradlew" => Some("gradlew"),
        "mvnw" | "gradlew" => None,
        word if !word.contains('/') => Some(word),
        _ => None,
    }
}

/// The folder an execution runs in, and whether it is only assumed.
pub(super) fn folder(base: &CdBase, root: &Path) -> Option<(PathBuf, bool)> {
    let (path, assumed) = match base {
        CdBase::Start => (root.to_path_buf(), false),
        CdBase::Proved(dir) => (root.join(dir), false),
        CdBase::Assumed(dir) | CdBase::AssumedAfterChanges(dir) if dir.starts_with('/') => {
            (PathBuf::from(dir), true)
        }
        _ => return None,
    };
    let folder = path.canonicalize().ok()?;
    folder.is_dir().then_some((folder, assumed))
}

/// The git folders for a folder: walking up, the first `.git` of any kind
/// decides. A `.git` folder is the repository; a `.git` file names its folder
/// (`gitdir: …`), followed to its common folder. A pointer to something that is
/// not a git folder, a link or any other kind shows nothing. Returns `(common,
/// gitdir)`.
pub(super) fn git_dirs(folder: &Path) -> Option<(PathBuf, PathBuf)> {
    for dir in folder.ancestors() {
        let dot = dir.join(".git");
        let Ok(meta) = std::fs::symlink_metadata(&dot) else {
            continue;
        };
        if meta.is_dir() {
            return looks_like_git(&dot).then(|| (dot.clone(), dot));
        }
        if !meta.is_file() || meta.len() > 4096 {
            return None;
        }
        let text = std::fs::read_to_string(&dot).ok()?;
        let target = text.strip_prefix("gitdir:")?.trim();
        if target.is_empty() || target.contains('\n') {
            return None;
        }
        let gitdir = dir.join(target).canonicalize().ok()?;
        if !gitdir.join("HEAD").is_file() {
            return None;
        }
        let common = match std::fs::read_to_string(gitdir.join("commondir")) {
            Ok(common) => gitdir.join(common.trim()).canonicalize().ok()?,
            Err(_) => gitdir.clone(),
        };
        return looks_like_git(&common).then_some((common, gitdir));
    }
    None
}

/// Whether a repository's config turns `extensions.worktreeConfig` on, by its
/// text: under `[extensions]`, the key alone or set to true/yes/on/1.
pub(super) fn worktree_config_on(config: &Path) -> bool {
    small_text(config).is_some_and(|text| {
        let mut section = String::new();
        text.lines().any(|line| {
            let line = line.trim();
            if let Some(header) = line.strip_prefix('[') {
                section = header.trim_end_matches(']').trim().to_ascii_lowercase();
                return false;
            }
            let (key, value) = line.split_once('=').unwrap_or((line, "true"));
            section == "extensions"
                && key.trim().eq_ignore_ascii_case("worktreeconfig")
                && matches!(
                    value.trim().to_ascii_lowercase().as_str(),
                    "true" | "yes" | "on" | "1"
                )
        })
    })
}

fn looks_like_git(dir: &Path) -> bool {
    dir.join("HEAD").is_file() && dir.join("config").is_file() && dir.join("objects").is_dir()
}

/// A config file's text, read locally, bounded; None when it is not a plain
/// file (a link included) or too long.
pub(super) fn small_text(path: &Path) -> Option<String> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > 256 * 1024 {
        return None;
    }
    std::fs::read_to_string(path).ok()
}

/// cargo: `build.rs` runs for the package in this folder unless its manifest
/// names another build script (or turns it off), which is then not shown.
pub(super) fn default_build_script(manifest: &str) -> bool {
    let mut package = false;
    for line in manifest.lines() {
        let line = line.trim_start();
        if line.starts_with("[package]") {
            package = true;
        }
        let key = line.split(['=', ' ', '\t']).next().unwrap_or_default();
        if key == "build" || key == "package.build" {
            return false;
        }
    }
    package
}

/// The system git configs a hook decision must also read (never shown).
pub(super) fn system_git_configs() -> Vec<PathBuf> {
    #[cfg(test)]
    {
        SYSTEM_FOR_TEST.with(|system| system.borrow().iter().cloned().collect())
    }
    #[cfg(not(test))]
    {
        [
            "/etc/gitconfig",
            "/usr/local/etc/gitconfig",
            "/opt/homebrew/etc/gitconfig",
            "/Library/Developer/CommandLineTools/usr/share/git-core/gitconfig",
            "/Applications/Xcode.app/Contents/Developer/usr/share/git-core/gitconfig",
        ]
        .iter()
        .map(PathBuf::from)
        .collect()
    }
}

/// The home folder the table reads, off in unit tests unless set.
pub(super) fn table_home(guard_home: Option<&Path>) -> Option<PathBuf> {
    #[cfg(test)]
    {
        let _ = guard_home;
        HOME_FOR_TEST.with(|home| home.borrow().clone())
    }
    #[cfg(not(test))]
    {
        guard_home.map(Path::to_path_buf)
    }
}

#[cfg(test)]
thread_local! {
    static HOME_FOR_TEST: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
    static SYSTEM_FOR_TEST: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

/// Sets the home folder and the system git config for this test thread.
#[cfg(test)]
pub(super) fn set_for_test(home: Option<PathBuf>, system: Option<PathBuf>) {
    HOME_FOR_TEST.with(|cell| *cell.borrow_mut() = home);
    SYSTEM_FOR_TEST.with(|cell| *cell.borrow_mut() = system);
}
