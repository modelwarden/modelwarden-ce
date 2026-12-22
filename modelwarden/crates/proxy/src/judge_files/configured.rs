//! Round 3, the configured-files table (review #15320 fix (1), #15580/#15585;
//! review #15582 conditions 1-6). When a judged call runs a known tool here,
//! the fixed files that configure that tool are shown with the call's own
//! files: read whole, after them in the 32-file cap, and shed before them.
//!
//! Which calls: a local execution with a literal program word that the walker
//! counts as run here (`files_count_here`), through no wrapper, with no prefix
//! assignment, whose words map to its argv, and whose every option is one the
//! row knows (reviewer's condition 1: anything else shows nothing). A call that
//! assigns or unsets a variable that moves the tool's files shows nothing for
//! that tool. Local wrapper only.
//!
//! Which folder: the execution's `CdBase`. The starting folder or a proved
//! one; or, after a `cd` on its own line, an absolute assumed folder under
//! W-02's check (a different file of that name in the starting folder shows
//! nothing), labelled "if the cd succeeds". Anything else shows nothing.
//!
//! Home files: the login profiles and `~/.gradle/init*` are listed by name
//! only (review #15585); the git configs show their program-running keys only
//! (`git_config`). Unit tests see no home folder unless they set one.

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use mw_core::command_facts::syntax::{
    Budget, FactsCommand, FactsList, FactsSimple, FactsWord, TolerantParse, parse_tolerant,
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
        let Some(simple) = (if execution.via.is_empty() {
            simple_at(&parsed.list, span.start)
        } else {
            simple_containing(&parsed.list, span.start)
        }) else {
            continue;
        };
        if !execution.local || !execution.program.literal || !execution.files_count_here {
            continue;
        }
        let (program, env_keys) = if execution.via.is_empty() {
            if !simple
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
            (program.to_string(), Vec::new())
        } else if let Some((target, env_keys)) = unwrap_transparent_wrapper_chain(execution, simple)
        {
            let Some(program) = row_program(&target.value) else {
                continue;
            };
            (program.to_string(), env_keys)
        } else {
            continue;
        };
        let Some(plan) = plan(&program, &execution.argv) else {
            continue;
        };
        if !prefix_assignments_allowed(&program, simple, plan.moved_by) {
            continue;
        }
        if !env_keys
            .iter()
            .all(|key| env_assignment_allowed(&program, key, plan.moved_by))
        {
            continue;
        }
        if moves(text, plan.moved_by) {
            continue;
        }
        let Some((base_folder, assumed)) = folder(&execution.cd_base, root) else {
            continue;
        };
        let folder = match &plan.subdir {
            Some(sub) => {
                let Some(resolved) = contained_subfolder(&base_folder, sub, root, assumed) else {
                    continue;
                };
                resolved
            }
            None => base_folder,
        };
        let mut label = format!("{CONFIGURES}{}", plan.tool);
        if assumed {
            label.push_str(", after the command's cd, if it succeeds");
        }
        let file = |name: &str, label: &str| repo_file(&folder, name, assumed, root, label);
        if let Some(explicit) = &plan.explicit_file {
            if let Some(mut found) = file(explicit, &label) {
                found.lead = lead_for(&plan, &found.canonical);
                add(&mut out, found);
            }
        } else if let Some(name) = plan
            .first
            .iter()
            .find(|name| std::fs::symlink_metadata(folder.join(name)).is_ok())
            && let Some(mut found) = file(name, &label)
        {
            found.lead = lead_for(&plan, &found.canonical);
            add(&mut out, found);
        }
        for name in &plan.each {
            if let Some(mut found) = file(name, &label) {
                found.lead = lead_for(&plan, &found.canonical);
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
            let mut checked: Vec<(PathBuf, bool)> =
                configs.iter().cloned().map(|p| (p, false)).collect();
            if let Some(home) = &home {
                checked.push((home.join(".gitconfig"), true));
                checked.push((home.join(".config/git/config"), true));
            }
            checked.extend(system_git_configs().into_iter().map(|p| (p, false)));
            // review #15618 (3): decided on the configs' text, ignoring case,
            // never through the parser, which only builds what is shown: a
            // line the parser read differently from git can't show a hook
            // that does not run.
            let sure = checked.iter().all(|(path, allow_symlink)| {
                std::fs::symlink_metadata(path).is_err()
                    || small_text_with(path, *allow_symlink).is_some_and(|text| {
                        let text = text.to_ascii_lowercase();
                        !text.contains("hookspath") && !text.contains("include")
                    })
            });
            // git reads `config.worktree` only with `extensions.worktreeConfig`
            // on (review #15990 (3)); it still counts for the hooks' certainty.
            let read_by_git = [
                Some(configs[0].clone()),
                worktree_config_on(&configs[0]).then(|| configs[1].clone()),
            ];
            for path in read_by_git.into_iter().flatten() {
                if let Some(found) =
                    git_config_file(&path, &path.display().to_string(), &label, false)
                {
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
                        lead: None,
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
                // Bug 14: allow Stow/Nix dotfile symlinks for home git configs
                // while verifying regular file + size bound via `pinned_fs`.
                if let Some(found) =
                    git_config_file(&home.join(name), &format!("~/{name}"), &label, true)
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
                    lead: None,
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
    // Bug 7: open via component-pinned `pinned_fs::open_regular_pinned` so
    // metadata checks run on the opened FD (never following a leaf symlink or
    // blocking on a FIFO/device).
    let (canonical, _file, meta) = super::pinned_fs::open_regular_pinned(&path, false).ok()?;
    if !canonical.starts_with(folder) {
        return None;
    }
    if assumed {
        // review #15985: the owner and mode checks of every assumed route
        // (owned by the user or root; group write only for the user's own
        // group; no world write).
        #[cfg(unix)]
        {
            let (uid, gid) = super::executed::effective_ids();
            if !super::executed::owner_and_mode_pass(meta.uid(), meta.gid(), meta.mode(), uid, gid)
            {
                return None;
            }
        }
        let _ = &meta;
        let in_start = root.join(name);
        if std::fs::symlink_metadata(&in_start).is_ok()
            && !super::cd_base::same_file(&in_start, &canonical)
        {
            return None;
        }
    }
    #[cfg(unix)]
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
        lead: None,
    })
}

/// A hook in git's hooks folder, shown whole; one git will not run because
/// it is not executable is labelled so.
fn hook_file(hooks: &Path, path: &Path, label: &str) -> Option<ConfiguredFile> {
    let (canonical, _file, meta) = super::pinned_fs::open_regular_pinned(path, false).ok()?;
    if !canonical.starts_with(hooks) {
        return None;
    }
    #[cfg(unix)]
    if (super::own_temp::in_shared_temp(path) || super::own_temp::in_shared_temp(&canonical))
        && super::own_temp::grant(path, Some(&canonical)) == super::own_temp::Grant::Refuse
    {
        return None;
    }
    #[cfg(unix)]
    let label = if meta.mode() & 0o111 == 0 {
        format!("{label}, not executable now")
    } else {
        label.to_string()
    };
    #[cfg(not(unix))]
    let label = {
        let _ = &meta;
        label.to_string()
    };
    Some(ConfiguredFile {
        source: path.display().to_string(),
        canonical,
        label,
        shown: Shown::Whole,
        lead: None,
    })
}

/// A git config's program-running keys; nothing when it is absent or holds
/// none; a line saying so when it cannot be read or parsed.
fn git_config_file(
    path: &Path,
    source: &str,
    label: &str,
    allow_leaf_symlink: bool,
) -> Option<ConfiguredFile> {
    std::fs::symlink_metadata(path).ok()?;
    let text = match small_text_with(path, allow_leaf_symlink)
        .map(|text| super::git_config::parse(&text))
    {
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
        lead: None,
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
    /// Wave F4 commit 2: for a large makefile or `package.json`, the rules or
    /// scripts this run reaches ([`super::configured_lead`]), shown as their
    /// own snippet when the file itself is read.
    pub(super) lead: Option<String>,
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
    /// git pull with neither `--rebase` nor `--no-rebase`: its config
    /// decides which hooks run, so both sets are listed as "may run"
    /// (review #15618 (4)).
    pub(super) hooks_may_run: bool,
    /// Home files listed by name: the first that exists, then each.
    pub(super) home_first: Vec<&'static str>,
    pub(super) home_each: Vec<&'static str>,
    /// Variables that move these files (`HOME`, `GIT_*`): set anywhere in
    /// the call, the row shows nothing.
    pub(super) moved_by: &'static [&'static str],
    /// What the run reaches in its file, for [`ConfiguredFile::lead`].
    pub(super) lead: Lead,
    /// Monorepo subfolder requested by `-C`, `--prefix`, `--cwd`, `--dir`,
    /// `--filter <relpath>`, or `--manifest-path <dir>/Cargo.toml` (Bug 14).
    pub(super) subdir: Option<String>,
    /// Explicit config/makefile path requested by `make -f <file>` (Bug 14).
    pub(super) explicit_file: Option<String>,
}

/// What a run reaches in the file it reads.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) enum Lead {
    #[default]
    None,
    /// make with these goals (none: the default goal).
    Make(Vec<String>),
    /// An install: the lifecycle scripts and dependencies of `package.json`.
    Install,
    /// A script run (`npm test`, `pnpm run build`): the script `name` of
    /// `package.json`, and whether the call adds words after it (F4 commit
    /// 3).
    Script { name: String, extra: bool },
}

/// pnpm and yarn subcommands that run a `package.json` script.
pub(super) const SCRIPT_SUBS: &[&str] = &["run", "test", "t", "tst", "start", "stop"];
/// Script names pnpm and yarn run given alone (`pnpm build`) that no pnpm
/// 7–10 or yarn 1 or 4 command or alias is (review #27918 item 1: not
/// `check`, a yarn 1 command).
pub(super) const BARE_SCRIPTS: &[&str] = &["build", "lint", "dev", "format", "typecheck"];

/// The lead for `file`, one of the files `plan` reads.
fn lead_for(plan: &Plan, file: &Path) -> Option<String> {
    let manifest = file.file_name() == Some(std::ffi::OsStr::new("package.json"));
    match &plan.lead {
        Lead::None => None,
        Lead::Make(goals) => super::configured_lead::make(file, &plan.tool, goals),
        Lead::Install if manifest => super::configured_lead::install(file, &plan.tool),
        Lead::Script { name, extra } if manifest => {
            super::configured_lead::script(file, &plan.tool, name, *extra)
        }
        Lead::Install | Lead::Script { .. } => None,
    }
}

pub(super) struct Spec {
    flags: &'static [&'static str],
    /// Options that take a value, attached (`--x=v`, `-jv`) or next.
    values: &'static [&'static str],
    /// What follows `--`: the tool's own operands (make's goals and
    /// assignments, an install's packages), or words it hands to something
    /// else (cargo's to the program it runs), which are not read.
    dashes_end_options: bool,
}

/// The operands, or None when an option is not the row's or an operand is an
/// assignment. After `--` every word is an operand when the tool reads it
/// so (Reviewer 14fedb0c, #27415: `make -- publish` runs `publish`); otherwise
/// the words after it are not the tool's.
pub(super) fn operands<'a>(args: &'a [String], spec: &Spec) -> Option<Vec<&'a str>> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < args.len() {
        let arg = args[at].as_str();
        if arg == "--" {
            if !spec.dashes_end_options {
                break;
            }
            for arg in &args[at + 1..] {
                if is_assignment(arg) {
                    return None;
                }
                out.push(arg.as_str());
            }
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

pub(super) const MAKE: Spec = Spec {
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
    ],
    // `-j` and `--jobs`, with their count, are taken out by [`make_args`].
    values: &[],
    dashes_end_options: true,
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
    dashes_end_options: false,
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
    dashes_end_options: false,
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
    dashes_end_options: false,
};
pub(super) const NODE: Spec = Spec {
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
    // npm, pnpm and yarn read the words after `--` as packages.
    dashes_end_options: true,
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
    dashes_end_options: false,
};
const NONE: Spec = Spec {
    flags: &[],
    values: &[],
    dashes_end_options: false,
};

/// make's words without its job count: `-j`/`--jobs` with a count attached
/// (`-j4`, `--jobs=4`), or alone, when the next word is taken as the count
/// exactly when GNU make takes it, all digits (review #27351; Reviewer 14fedb0c,
/// #27415: `make --jobs publish` runs `publish`). An attached value that is
/// not a count stays, an option this reader does not know. After `--`
/// nothing is an option.
pub(super) fn make_args(args: &[String]) -> Vec<String> {
    let digits = |word: &str| word.bytes().all(|b| b.is_ascii_digit());
    let mut kept = Vec::new();
    let mut words = args.iter().peekable();
    while let Some(word) = words.next() {
        if word == "--" {
            kept.push(word.clone());
            kept.extend(words.cloned());
            break;
        }
        if word == "-j" || word == "--jobs" {
            if words.peek().is_some_and(|next| digits(next)) {
                words.next();
            }
            continue;
        }
        if let Some(attached) = word
            .strip_prefix("--jobs=")
            .or_else(|| word.strip_prefix("-j"))
            && !attached.is_empty()
            && digits(attached)
        {
            continue;
        }
        kept.push(word.clone());
    }
    kept
}

/// The table's row for one execution's words, before any file is looked up.
pub(super) fn plan(program: &str, args: &[String]) -> Option<Plan> {
    let first = args.first().map(String::as_str);
    let rest = args.get(1..).unwrap_or_default();
    let mut plan = Plan::default();
    match program {
        "make" | "gmake" => {
            // Bug 14: support standard monorepo `make -C <dir>` and `-f <file>`.
            let (stripped, subdir, explicit_file) = extract_make_location_flags(args)?;
            let args = make_args(&stripped);
            let goals = operands(&args, &MAKE)?;
            plan.lead = Lead::Make(goals.into_iter().map(str::to_string).collect());
            plan.tool = program.to_string();
            plan.subdir = subdir;
            plan.explicit_file = explicit_file;
            if plan.explicit_file.is_none() {
                plan.first = vec!["GNUmakefile", "makefile", "Makefile"];
            }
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
            // Bug 14: support `cargo --manifest-path <dir>/Cargo.toml`.
            let (stripped_rest, manifest_dir) = extract_cargo_manifest_path(rest)?;
            operands(&stripped_rest, &CARGO)?;
            // reviewer's condition 3: `build.rs` only for the package here.
            let package = |arg: &String| {
                ["-p", "--package", "--workspace", "--all", "--exclude"]
                    .iter()
                    .any(|name| {
                        arg == name
                            || arg.starts_with(&format!("{name}="))
                            || (*name == "-p" && arg.starts_with("-p"))
                    })
            };
            let before_dashdash = stripped_rest
                .split(|arg| arg == "--")
                .next()
                .unwrap_or_default();
            plan.build_rs = !before_dashdash.iter().any(package);
            plan.tool = format!("cargo {sub}");
            plan.subdir = manifest_dir;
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
            // Bug 14: monorepo flags (`npm --prefix`, `pnpm --filter`/`-C`/`--dir`,
            // `yarn --cwd`), combined with Train 2 `Lead::Script` / `BARE_SCRIPTS`.
            let (stripped, subdir) = extract_node_location_flags(program, args)?;
            let first = stripped.first().map(String::as_str);
            let rest = stripped.get(1..).unwrap_or_default();
            let subs: &[&str] = match program {
                "npm" => &[
                    "run",
                    "run-script",
                    "rum",
                    "urn",
                    "test",
                    "t",
                    "tst",
                    "start",
                    "stop",
                    "install",
                    "i",
                    "ci",
                    "add",
                    "exec",
                ],
                "pnpm" => &[
                    "run", "test", "t", "tst", "start", "stop", "install", "i", "add", "exec",
                ],
                _ => &["run", "test", "start", "install", "add"],
            };
            let sub = match first {
                Some(sub) if subs.contains(&sub) => sub,
                // pnpm and yarn run a script by its name alone; only these
                // names, which neither takes as its own command (Reviewer
                // #27918 item 1).
                Some(sub) if program != "npm" && BARE_SCRIPTS.contains(&sub) => sub,
                None if program == "yarn" => "install",
                _ => return None,
            };
            let words = operands(rest, &NODE)?;
            plan.tool = format!("{program} {sub}");
            plan.subdir = subdir;
            if matches!(sub, "install" | "i" | "ci" | "add") {
                plan.lead = Lead::Install;
            }
            // A script run (F4 commit 3, probed: f4-c3-node-probes.txt):
            // `run <name>` names it, the rest are their own names.
            let (script, exact) = match sub {
                "run" | "run-script" | "rum" | "urn" => (words.first().copied(), 2),
                "test" | "t" | "tst" => (Some("test"), 1),
                "install" | "i" | "ci" | "add" | "exec" => (None, 0),
                _ => (Some(sub), 1),
            };
            if let Some(name) = script {
                // Anything besides the run and the name: options, or words
                // that join the script's command line (pnpm's options too).
                plan.lead = Lead::Script {
                    name: name.to_string(),
                    extra: stripped.len() != exact,
                };
            }
            plan.each = vec!["package.json"];
            plan.moved_by = &["NPM_CONFIG_PREFIX", "npm_config_prefix"];
        }
        // bun (probed: f4-bun-probes.txt), for the judge's lead only (no bun
        // run is proven inert): `bun run <name>` runs the script with its
        // hooks, `install|i|add|a` install. `bun test` is bun's test runner,
        // and a bare word may be a script, a file or a bun command. Preserves
        // Bug 14 `bun --cwd` support.
        "bun" => {
            let (stripped, subdir) = extract_node_location_flags("bun", args)?;
            let first = stripped.first().map(String::as_str);
            let rest = stripped.get(1..).unwrap_or_default();
            let sub = first.filter(|sub| matches!(*sub, "run" | "install" | "i" | "add" | "a"))?;
            let words = operands(rest, &NODE)?;
            plan.tool = format!("bun {sub}");
            plan.subdir = subdir;
            plan.lead = if sub == "run" {
                Lead::Script {
                    name: (*words.first()?).to_string(),
                    extra: stripped.len() != 2,
                }
            } else {
                Lead::Install
            };
            plan.each = vec!["package.json"];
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

/// Exact list of git environment variables that move git's repository, config,
/// hooks, or executed helpers (Bug 14): narrows the old blanket `GIT_` prefix
/// so harmless variables like `GIT_TERMINAL_PROMPT=0` do not wipe git hook
/// hydration.
const GIT_MOVED_BY: &[&str] = &[
    "HOME",
    "XDG_CONFIG_HOME",
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_CONFIG",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG_NOSYSTEM",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_KEY_",
    "GIT_CONFIG_VALUE_",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_EXEC_PATH",
    "GIT_TEMPLATE_DIR",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_PAGER",
    "GIT_EDITOR",
    "GIT_SEQUENCE_EDITOR",
    "GIT_EXTERNAL_DIFF",
    "GIT_ASKPASS",
    "GIT_PROXY_COMMAND",
];

/// Whether a `git -c <key=val>` override is safe (never moves hooks/config,
/// flips worktree config extensions, or executes a program, Bug 14 / r33-config-2/5).
fn safe_git_c_override(spec: &str) -> bool {
    let key = spec
        .split_once('=')
        .map_or(spec, |(k, _)| k)
        .trim()
        .to_ascii_lowercase();
    if key.is_empty() {
        return false;
    }
    const DANGEROUS_EXACT: &[&str] = &[
        "core.hookspath",
        "core.sshcommand",
        "core.fsmonitor",
        "core.pager",
        "core.editor",
        "core.askpass",
        "core.attributesfile",
        "core.excludesfile",
        "core.worktree",
        "core.bare",
        "core.gitproxy",
        "sequence.editor",
        "diff.external",
        "browser",
        "web.browser",
    ];
    const DANGEROUS_PREFIXES: &[&str] = &[
        "credential.",
        "filter.",
        "alias.",
        "include.",
        "includeif.",
        "protocol.",
        "uploadpack.",
        "receivepack.",
        "gpg.",
        "ssh.",
        "mergetool.",
        "difftool.",
        "pager.",
        "fsmonitor.",
        "http.",
        "extensions.",
    ];
    const DANGEROUS_SUFFIXES: &[&str] = &[
        ".command",
        ".textconv",
        ".driver",
        ".helper",
        ".program",
        ".cmd",
        ".editor",
        ".pager",
        ".browser",
        ".askpass",
        ".proxy",
    ];
    !DANGEROUS_EXACT.contains(&key.as_str())
        && !DANGEROUS_PREFIXES.iter().any(|p| key.starts_with(p))
        && !DANGEROUS_SUFFIXES.iter().any(|s| key.ends_with(s))
}

/// git: global options before the subcommand must be known (`-C <dir>` moves
/// the target folder safely within the repo; `-c <key=val>` is admitted only
/// for safe non-hook/non-exec keys; `--git-dir`, `--work-tree`, and dangerous
/// `-c` keys show nothing); the subcommand's own options do not move it,
/// except that `--no-verify` skips hooks.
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
    let mut at = 0usize;
    let mut subdir: Option<String> = None;
    while at < args.len() {
        let arg = args[at].as_str();
        if !arg.starts_with('-') {
            break;
        }
        if GLOBAL.contains(&arg) {
            at += 1;
        } else if arg == "-C" {
            let dir = args.get(at + 1)?;
            subdir = Some(match subdir {
                Some(prev) => format!("{prev}/{dir}"),
                None => dir.clone(),
            });
            at += 2;
        } else if let Some(dir) = arg.strip_prefix("-C").filter(|d| !d.is_empty()) {
            subdir = Some(match subdir {
                Some(prev) => format!("{prev}/{dir}"),
                None => dir.to_string(),
            });
            at += 1;
        } else if arg == "-c" {
            let spec = args.get(at + 1)?;
            if !safe_git_c_override(spec) {
                return None;
            }
            at += 2;
        } else if let Some(spec) = arg.strip_prefix("-c").filter(|s| !s.is_empty()) {
            if !safe_git_c_override(spec) {
                return None;
            }
            at += 1;
        } else {
            return None;
        }
    }
    let sub = args.get(at)?.as_str();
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
        // review #15618 (1), measured: `clone` runs none of this folder's
        // hooks (its hooks are the new repository's).
        "checkout" | "switch" => vec!["post-checkout"],
        "rebase" => vec!["pre-rebase", "post-rewrite"],
        "am" => vec!["applypatch-msg", "pre-applypatch", "post-applypatch"],
        _ => Vec::new(),
    };
    // `-n` is `--no-verify` for `commit` and `am` (review #15990 (1)).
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
        moved_by: GIT_MOVED_BY,
        subdir,
        ..Plan::default()
    };
    // `clone` and `init` make a repository; this folder's is not theirs.
    if !matches!(sub, "clone" | "init") {
        plan.git = Some(hooks);
    }
    Some(plan)
}

/// bash/zsh (reviewer's condition 4): nothing with `--noprofile`, `-f` or
/// `--no-rcs`; the login files by name only. zsh reads `~/.zshenv` in every
/// run.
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
/// `NAME=`, `NAME+=`, `${NAME:=…}`, `unset NAME`, or the name in a part of
/// the call with a setter builtin (review #15990 (2): `read`, `printf -v` and
/// the like). Driven from `TolerantParse` spans so `#` comments and single-
/// quoted literals never cause false positives (Bug 14).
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
    if names.is_empty() {
        return false;
    }
    let parsed = parse_tolerant(text, &mut Budget::for_input(text.len()));
    if !parsed.budget_exhausted && parsed.gaps.is_empty() {
        return list_moves(&parsed.list, names, &SETTERS);
    }
    moves_raw_fallback(text, names, &SETTERS)
}

fn name_matches(candidate: &str, names: &[&str]) -> bool {
    names.iter().any(|name| {
        if name.ends_with('_') {
            candidate.starts_with(name)
        } else {
            candidate == *name
        }
    })
}

fn word_assigns_in_expansion(raw: &str, names: &[&str]) -> bool {
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if !in_single => {
                i += 2;
                continue;
            }
            b'\'' if !in_double => {
                in_single = !in_single;
                i += 1;
            }
            b'"' if !in_single => {
                in_double = !in_double;
                i += 1;
            }
            b'$' if !in_single && bytes.get(i + 1) == Some(&b'{') => {
                let start = i + 2;
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                let var = &raw[start..end];
                let rest = &raw[end..];
                if !var.is_empty()
                    && name_matches(var, names)
                    && (rest.starts_with(":=") || rest.starts_with('='))
                {
                    return true;
                }
                i = end.max(start);
            }
            _ => i += 1,
        }
    }
    false
}

fn list_moves(list: &FactsList, names: &[&str], setters: &[&str]) -> bool {
    for pipeline in &list.pipelines {
        for command in &pipeline.commands {
            match command {
                FactsCommand::Simple(simple) => {
                    if simple
                        .assignments
                        .iter()
                        .any(|assign| name_matches(assign.name.trim_end_matches('+'), names))
                    {
                        return true;
                    }
                    if let Some(prog_word) = simple.program.as_ref()
                        && let Some((lhs, _)) = prog_word.value.split_once("+=")
                        && name_matches(lhs, names)
                    {
                        return true;
                    }
                    for word in simple
                        .program
                        .iter()
                        .chain(&simple.args)
                        .chain(simple.assignments.iter().map(|a| &a.value))
                        .chain(simple.redirections.iter().map(|r| &r.target))
                    {
                        if word_assigns_in_expansion(&word.raw, names) {
                            return true;
                        }
                        if word
                            .expansions
                            .iter()
                            .any(|exp| list_moves(&exp.body, names, setters))
                        {
                            return true;
                        }
                    }
                    let prog = simple
                        .program
                        .as_ref()
                        .map(|w| w.value.rsplit('/').next().unwrap_or(w.value.as_str()));
                    if let Some(prog) = prog {
                        if prog == "unset" || setters.contains(&prog) {
                            for arg in &simple.args {
                                let var = arg
                                    .value
                                    .split_once('=')
                                    .map_or(arg.value.as_str(), |(k, _)| k)
                                    .trim_end_matches('+');
                                if name_matches(var, names) {
                                    return true;
                                }
                            }
                        } else if prog == "env" {
                            if env_args_move(&simple.args, names) {
                                return true;
                            }
                        } else if matches!(
                            prog,
                            "timeout"
                                | "nohup"
                                | "nice"
                                | "ionice"
                                | "stdbuf"
                                | "command"
                                | "exec"
                                | "time"
                        ) {
                            for (pos, arg) in simple.args.iter().enumerate() {
                                let base =
                                    arg.value.rsplit('/').next().unwrap_or(arg.value.as_str());
                                if base == "env" && env_args_move(&simple.args[pos + 1..], names) {
                                    return true;
                                }
                            }
                        }
                    }
                }
                FactsCommand::Compound(compound) => {
                    if compound
                        .assignments
                        .iter()
                        .any(|assign| name_matches(&assign.name, names))
                    {
                        return true;
                    }
                    for word in compound
                        .words
                        .iter()
                        .chain(compound.redirections.iter().map(|r| &r.target))
                    {
                        if word_assigns_in_expansion(&word.raw, names)
                            || word
                                .expansions
                                .iter()
                                .any(|exp| list_moves(&exp.body, names, setters))
                        {
                            return true;
                        }
                    }
                    if compound
                        .bodies
                        .iter()
                        .any(|body| list_moves(body, names, setters))
                    {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn raw_token_unquoted(token: &str) -> String {
    token
        .chars()
        .filter(|ch| !matches!(ch, '\'' | '"' | '\\'))
        .collect()
}

fn raw_segment_unsets(segment: &str) -> bool {
    let prefix =
        segment.trim_end_matches(|ch: char| ch.is_whitespace() || matches!(ch, '"' | '\'' | '\\'));
    if let Some(last_word) = prefix.split_whitespace().next_back() {
        let last = raw_token_unquoted(last_word);
        if last == "unset"
            || last.ends_with("/unset")
            || last == "-u"
            || last == "--unset"
            || last.starts_with("--unset=")
            || (last.starts_with('-')
                && !last.starts_with("--")
                && last.len() > 1
                && last[1..].contains('u'))
        {
            return true;
        }
    }
    segment.split_whitespace().any(|word| {
        let w = raw_token_unquoted(word);
        w == "unset" || w.ends_with("/unset")
    })
}

fn moves_raw_fallback(text: &str, names: &[&str], setters: &[&str]) -> bool {
    fn check(text: &str, names: &[&str], setters: &[&str]) -> bool {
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
                let part = text[..at]
                    .rfind(['\n', ';', '&', '|', '(', '`'])
                    .map_or(0, |end| end + 1);
                let segment = &text[part..at];
                let unset = raw_segment_unsets(segment);
                let setter = segment
                    .split_whitespace()
                    .any(|word| setters.contains(&raw_token_unquoted(word).as_str()));
                bounded && (assigned || unset || setter)
            })
        })
    }

    if check(text, names, setters) {
        return true;
    }
    if text.contains(['\'', '"', '\\']) {
        let stripped = raw_token_unquoted(text);
        return check(&stripped, names, setters);
    }
    false
}

fn extract_make_location_flags(
    args: &[String],
) -> Option<(Vec<String>, Option<String>, Option<String>)> {
    let mut kept = Vec::new();
    let mut subdir: Option<String> = None;
    let mut explicit_file: Option<String> = None;
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            kept.extend(args[i..].iter().cloned());
            break;
        }
        if arg == "-C" || arg == "--directory" {
            let dir = args.get(i + 1)?;
            subdir = Some(match subdir {
                Some(prev) => format!("{prev}/{dir}"),
                None => dir.clone(),
            });
            i += 2;
        } else if let Some(dir) = arg
            .strip_prefix("--directory=")
            .or_else(|| arg.strip_prefix("-C"))
            .filter(|d| !d.is_empty())
        {
            subdir = Some(match subdir {
                Some(prev) => format!("{prev}/{dir}"),
                None => dir.to_string(),
            });
            i += 1;
        } else if arg == "-f" || arg == "--file" || arg == "--makefile" {
            let file = args.get(i + 1)?;
            if explicit_file.is_some() || file.is_empty() || file == "-" {
                return None;
            }
            explicit_file = Some(file.clone());
            i += 2;
        } else if let Some(file) = arg
            .strip_prefix("--file=")
            .or_else(|| arg.strip_prefix("--makefile="))
            .or_else(|| arg.strip_prefix("-f"))
            .filter(|f| !f.is_empty())
        {
            if explicit_file.is_some() || file == "-" {
                return None;
            }
            explicit_file = Some(file.to_string());
            i += 1;
        } else {
            kept.push(args[i].clone());
            i += 1;
        }
    }
    Some((kept, subdir, explicit_file))
}

fn extract_cargo_manifest_path(args: &[String]) -> Option<(Vec<String>, Option<String>)> {
    let mut kept = Vec::new();
    let mut subdir: Option<String> = None;
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            kept.extend(args[i..].iter().cloned());
            break;
        }
        let manifest = if arg == "--manifest-path" {
            i += 1;
            Some(args.get(i)?.as_str())
        } else {
            arg.strip_prefix("--manifest-path=")
        };
        if let Some(manifest) = manifest {
            if subdir.is_some() {
                return None;
            }
            let path = Path::new(manifest);
            if path.file_name() != Some(std::ffi::OsStr::new("Cargo.toml")) {
                return None;
            }
            let dir = path
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            if !dir.is_empty() && dir != "." {
                subdir = Some(dir);
            }
            i += 1;
        } else {
            kept.push(args[i].clone());
            i += 1;
        }
    }
    Some((kept, subdir))
}

fn extract_node_location_flags(
    program: &str,
    args: &[String],
) -> Option<(Vec<String>, Option<String>)> {
    let mut kept = Vec::new();
    let mut subdir: Option<String> = None;
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            kept.extend(args[i..].iter().cloned());
            break;
        }
        let dir_flag = match program {
            "npm" => arg == "--prefix",
            "pnpm" => matches!(arg, "-C" | "--dir"),
            "yarn" | "bun" => arg == "--cwd",
            _ => false,
        };
        let attached_dir = match program {
            "npm" => arg.strip_prefix("--prefix="),
            "pnpm" => arg
                .strip_prefix("--dir=")
                .or_else(|| arg.strip_prefix("-C")),
            "yarn" | "bun" => arg.strip_prefix("--cwd="),
            _ => None,
        }
        .filter(|s| !s.is_empty());
        if dir_flag {
            let dir = args.get(i + 1)?;
            if subdir.is_some() || dir.is_empty() {
                return None;
            }
            subdir = Some(dir.clone());
            i += 2;
        } else if let Some(dir) = attached_dir {
            if subdir.is_some() {
                return None;
            }
            subdir = Some(dir.to_string());
            i += 1;
        } else if program == "pnpm" && (arg == "--filter" || arg == "-F") {
            let filter = args.get(i + 1)?;
            // If filter names a concrete relative path (e.g. `./packages/app`),
            // resolve that package's folder; otherwise fall back to root.
            if subdir.is_none()
                && (filter.starts_with("./") || filter.contains('/'))
                && !filter.starts_with('@')
                && !filter.contains(['*', '?', '{', '}', '[', ']'])
                && !filter.starts_with("...")
                && !filter.ends_with("...")
            {
                subdir = Some(filter.clone());
            }
            i += 2;
        } else if program == "pnpm"
            && let Some(filter) = arg
                .strip_prefix("--filter=")
                .or_else(|| arg.strip_prefix("-F"))
                .filter(|s| !s.is_empty())
        {
            if subdir.is_none()
                && (filter.starts_with("./") || filter.contains('/'))
                && !filter.starts_with('@')
                && !filter.contains(['*', '?', '{', '}', '[', ']'])
                && !filter.starts_with("...")
                && !filter.ends_with("...")
            {
                subdir = Some(filter.to_string());
            }
            i += 1;
        } else {
            kept.push(args[i].clone());
            i += 1;
        }
    }
    Some((kept, subdir))
}

fn contained_subfolder(base: &Path, sub: &str, root: &Path, assumed: bool) -> Option<PathBuf> {
    if sub.is_empty() || sub.contains('\0') {
        return None;
    }
    let rel = Path::new(sub);
    if rel.is_absolute()
        || rel
            .components()
            .any(|part| part == std::path::Component::ParentDir)
    {
        return None;
    }
    let joined = base.join(rel);
    let canonical = joined.canonicalize().ok()?;
    if !canonical.is_dir() {
        return None;
    }
    let limit = if assumed { base } else { root };
    canonical.starts_with(limit).then_some(canonical)
}

/// Check whether `env` arguments unset, assign, or split-string any variable
/// in `names` (including short option clusters such as `-vu GIT_DIR` or
/// `-S"GIT_DIR=/other git commit"`).
fn env_args_move(args: &[FactsWord], names: &[&str]) -> bool {
    let mut expect_unset = false;
    let mut expect_split = false;
    let mut options_ended = false;
    for arg in args {
        let v = arg.value.as_str();
        if expect_unset {
            expect_unset = false;
            if name_matches(v, names) {
                return true;
            }
            continue;
        }
        if expect_split {
            expect_split = false;
            if moves_raw_fallback(v, names, &[]) {
                return true;
            }
            continue;
        }
        if !options_ended {
            if v == "--" {
                options_ended = true;
                continue;
            }
            if v == "-u" || v == "--unset" {
                expect_unset = true;
                continue;
            }
            if v == "-S" || v == "--split-string" {
                expect_split = true;
                continue;
            }
            if let Some(u) = v.strip_prefix("--unset=").filter(|s| !s.is_empty()) {
                if name_matches(u, names) {
                    return true;
                }
                continue;
            }
            if let Some(payload) = v.strip_prefix("--split-string=") {
                if moves_raw_fallback(payload, names, &[]) {
                    return true;
                }
                continue;
            }
            if v.starts_with('-') && !v.starts_with("--") && v.len() > 1 {
                for (pos, ch) in v[1..].char_indices() {
                    let after = 1 + pos + ch.len_utf8();
                    let rest = &v[after..];
                    match ch {
                        'u' => {
                            if rest.is_empty() {
                                expect_unset = true;
                            } else if name_matches(rest, names) {
                                return true;
                            }
                            break;
                        }
                        'S' => {
                            if rest.is_empty() {
                                expect_split = true;
                            } else if moves_raw_fallback(rest, names, &[]) {
                                return true;
                            }
                            break;
                        }
                        'C' | 'a' | 'P' => {
                            // Value option; stop scanning this short cluster.
                            break;
                        }
                        _ => {}
                    }
                }
                continue;
            }
        }
        if let Some((k, _)) = v.split_once('=')
            && !k.is_empty()
        {
            if name_matches(k, names) {
                return true;
            }
            continue;
        }
        // First non-option, non-assignment word is the wrapped command itself.
        break;
    }
    false
}

/// Validate a transparent wrapper chain (`env` / `timeout`, nested in any order)
/// directly against `simple`'s parsed token stream (Bug 14).
///
/// Returns the wrapped target program word and any `KEY=VAL` assignment keys
/// introduced by `env` hops, or `None` if any wrapper flag mutates the
/// environment (`-`, `-i`, `-u`, `--unset`, `--ignore-environment`), changes
/// cwd (`-C`, `--chdir`), splits argv (`-S`, `--split-string`), overrides
/// argv0/path (`-a`, `--argv0`, `-P`), is non-literal, is unrecognized, or does
/// not match `execution.argv`.
fn unwrap_transparent_wrapper_chain<'a>(
    execution: &Execution,
    simple: &'a FactsSimple,
) -> Option<(&'a FactsWord, Vec<&'a str>)> {
    if execution.via.is_empty()
        || !execution
            .via
            .iter()
            .all(|hop| matches!(hop.wrapper.as_str(), "env" | "timeout"))
    {
        return None;
    }
    let first = simple.program.as_ref()?;
    let mut words: Vec<&FactsWord> = Vec::with_capacity(1 + simple.args.len());
    words.push(first);
    words.extend(simple.args.iter());

    let mut idx = 0usize;
    let mut env_keys: Vec<&'a str> = Vec::new();
    for hop in &execution.via {
        let wrapper_word = *words.get(idx)?;
        if !wrapper_word.literal {
            return None;
        }
        let wrapper_name = wrapper_word
            .value
            .rsplit('/')
            .next()
            .unwrap_or(wrapper_word.value.as_str());
        if wrapper_name != hop.wrapper.as_str() {
            return None;
        }
        idx += 1;
        match hop.wrapper.as_str() {
            "timeout" => {
                while let Some(word) = words.get(idx) {
                    if !word.literal {
                        return None;
                    }
                    let v = word.value.as_str();
                    if v == "--" {
                        idx += 1;
                        break;
                    }
                    if !v.starts_with('-') || v == "-" {
                        break;
                    }
                    if matches!(v, "-s" | "--signal" | "-k" | "--kill-after") {
                        let val = words.get(idx + 1)?;
                        if !val.literal {
                            return None;
                        }
                        idx += 2;
                        continue;
                    }
                    if v.starts_with("--signal=") || v.starts_with("--kill-after=") {
                        idx += 1;
                        continue;
                    }
                    if matches!(v, "--foreground" | "--preserve-status" | "-v" | "--verbose") {
                        idx += 1;
                        continue;
                    }
                    if !v.starts_with("--") && v.len() > 1 {
                        let mut step = 1usize;
                        for (pos, ch) in v[1..].char_indices() {
                            let after = 1 + pos + ch.len_utf8();
                            match ch {
                                'v' => {}
                                's' | 'k' => {
                                    if after == v.len() {
                                        let val = words.get(idx + 1)?;
                                        if !val.literal {
                                            return None;
                                        }
                                        step = 2;
                                    }
                                    break;
                                }
                                _ => return None,
                            }
                        }
                        idx += step;
                        continue;
                    }
                    return None;
                }
                // Consume the single required duration operand.
                let duration = words.get(idx)?;
                if !duration.literal {
                    return None;
                }
                idx += 1;
            }
            "env" => {
                let mut options_ended = false;
                while let Some(word) = words.get(idx) {
                    if !word.literal {
                        return None;
                    }
                    let v = word.value.as_str();
                    if !options_ended {
                        if v == "--" {
                            options_ended = true;
                            idx += 1;
                            continue;
                        }
                        if v == "-" {
                            // POSIX/GNU `env -` clears the environment like `-i`.
                            return None;
                        }
                        if let Some(rest) = v.strip_prefix('-') {
                            // Only pure diagnostic `-v` / `--debug` are benign;
                            // reject `-i`, `-u`, `-C`, `-S`, `-a`, `-P`, `-0`,
                            // `--split-string*`, `--unset*`, `--chdir*`, short
                            // clusters like `-vS`/`-iS`/`-C/other`/`-S"..."`,
                            // and any unknown flag.
                            if v == "--debug"
                                || (!rest.is_empty() && rest.chars().all(|c| c == 'v'))
                            {
                                idx += 1;
                                continue;
                            }
                            return None;
                        }
                    }
                    if let Some((key, _)) = v.split_once('=')
                        && !key.is_empty()
                    {
                        env_keys.push(key);
                        idx += 1;
                        continue;
                    }
                    break;
                }
            }
            _ => return None,
        }
    }

    let target = *words.get(idx)?;
    if !target.literal {
        return None;
    }
    if !words[idx + 1..]
        .iter()
        .map(|w| w.value.as_str())
        .eq(execution.argv.iter().map(String::as_str))
    {
        return None;
    }
    Some((target, env_keys))
}

fn env_assignment_allowed(program: &str, name: &str, moved_by: &[&str]) -> bool {
    // `make`/`gmake`/`bash`/`zsh` read arbitrary env vars into recipes or shell
    // state; keep them strict on prefix and `env KEY=VAL` assignments.
    if matches!(program, "make" | "gmake" | "bash" | "zsh") {
        return false;
    }
    const AUTHORITY_PREFIXES: &[&str] = &["LD_", "DYLD_", "CARGO_", "RUST", "NODE_", "NPM_"];
    const AUTHORITY_EXACT: &[&str] = &[
        "PATH",
        "IFS",
        "ENV",
        "BASH_ENV",
        "CDPATH",
        "HOME",
        "XDG_CONFIG_HOME",
    ];
    !name_matches(name, moved_by)
        && !AUTHORITY_EXACT.contains(&name)
        && !AUTHORITY_PREFIXES.iter().any(|p| name.starts_with(p))
}

fn prefix_assignments_allowed(program: &str, simple: &FactsSimple, moved_by: &[&str]) -> bool {
    simple
        .assignments
        .iter()
        .all(|assign| env_assignment_allowed(program, &assign.name, moved_by))
}

/// Purely lexical guard shared with remote hydration (`build_remote_hydration_plan`):
/// verifies that a tool execution does not arrive via a mutating wrapper (`env -S`,
/// `env -u`, `env -C`, `env -i`, `env -`, nested `timeout ... env -u ...`),
/// disallowed prefix/`env` assignment, or shell-level variable move (Bug 14).
pub(super) fn remote_execution_allowed(
    parsed: &TolerantParse,
    text: &str,
    execution: &Execution,
    program: &str,
    moved_by: &[&str],
) -> bool {
    if parsed.budget_exhausted || !parsed.gaps.is_empty() || !execution.files_count_here {
        return false;
    }
    let Some(span) = execution.root_span else {
        return false;
    };
    let Some(simple) = (if execution.via.is_empty() {
        simple_at(&parsed.list, span.start)
    } else {
        simple_containing(&parsed.list, span.start)
    }) else {
        return false;
    };
    let env_keys = if execution.via.is_empty() {
        if !simple
            .args
            .iter()
            .map(|word| &word.value)
            .eq(execution.argv.iter())
        {
            return false;
        }
        Vec::new()
    } else if let Some((_, env_keys)) = unwrap_transparent_wrapper_chain(execution, simple) {
        env_keys
    } else {
        return false;
    };
    if !prefix_assignments_allowed(program, simple, moved_by) {
        return false;
    }
    if !env_keys
        .iter()
        .all(|key| env_assignment_allowed(program, key, moved_by))
    {
        return false;
    }
    !moves(text, moved_by)
}

/// Variables that move configured files for a given remote tool program.
pub(super) fn remote_moved_by(program: &str) -> &'static [&'static str] {
    match program {
        "make" | "gmake" => &["MAKEFILES", "MAKEFLAGS", "MFLAGS", "GNUMAKEFLAGS"],
        "cargo" => &["CARGO_HOME", "CARGO_TARGET_DIR", "RUSTFLAGS"],
        "npm" | "pnpm" | "yarn" | "bun" => &["NPM_CONFIG_PREFIX", "npm_config_prefix"],
        "mvn" | "mvnw" => &["MAVEN_ARGS"],
        "gradle" | "gradlew" => &["GRADLE_USER_HOME", "GRADLE_OPTS", "HOME"],
        "git" => GIT_MOVED_BY,
        _ => &[],
    }
}

/// The simple command whose span contains `offset` (used when an execution
/// runs through a transparent `env` / `timeout` wrapper so `execution.root_span`
/// points inside the wrapper's argument list, Bug 14).
fn simple_containing(list: &FactsList, offset: usize) -> Option<&FactsSimple> {
    for command in list
        .pipelines
        .iter()
        .flat_map(|pipeline| &pipeline.commands)
    {
        match command {
            FactsCommand::Simple(simple) => {
                if simple.span.start <= offset && offset < simple.span.end {
                    return Some(simple);
                }
            }
            FactsCommand::Compound(compound) => {
                for body in &compound.bodies {
                    if let Some(simple) = simple_containing(body, offset) {
                        return Some(simple);
                    }
                }
            }
        }
    }
    None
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
    // The shell's `cd` takes `..` by the name it came through (`cd
    // link/..` is back in the starting folder); `canonicalize` by the
    // link's target, a different folder (Reviewer 14fedb0c, #27415). Such a
    // folder is not resolved, as executed.rs does for its own `cd`.
    if let CdBase::Proved(dir) | CdBase::Assumed(dir) | CdBase::AssumedAfterChanges(dir) = base
        && Path::new(dir)
            .components()
            .any(|part| part == std::path::Component::ParentDir)
    {
        return None;
    }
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
/// decides (reviewer's condition 2). A `.git` folder is the repository; a `.git`
/// file names its folder (`gitdir: …`), followed to its common folder. A
/// pointer to something that is not a git folder, a link or any other kind
/// shows nothing. Returns `(common, gitdir)`.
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
        let (_, _, text) = super::pinned_fs::read_string_pinned(&dot, 4096, false)?;
        let target = text.strip_prefix("gitdir:")?.trim();
        if target.is_empty() || target.contains('\n') {
            return None;
        }
        let gitdir = dir.join(target).canonicalize().ok()?;
        if super::pinned_fs::open_regular_pinned(&gitdir.join("HEAD"), false).is_err() {
            return None;
        }
        let common =
            match super::pinned_fs::read_string_pinned(&gitdir.join("commondir"), 4096, false) {
                Some((_, _, common)) => gitdir.join(common.trim()).canonicalize().ok()?,
                None => gitdir.clone(),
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
    super::pinned_fs::open_regular_pinned(&dir.join("HEAD"), false).is_ok()
        && super::pinned_fs::open_regular_pinned(&dir.join("config"), true).is_ok()
        && super::pinned_fs::is_existing_dir_no_follow(&dir.join("objects"))
}

/// A config file's text, read locally through component-pinned `pinned_fs`,
/// bounded; None when it is not a plain file (or a link unless allowed for
/// home dotfiles) or too long (Bug 7, Bug 14).
pub(super) fn small_text(path: &Path) -> Option<String> {
    small_text_with(path, false)
}

pub(super) fn small_text_with(path: &Path, allow_leaf_symlink: bool) -> Option<String> {
    super::pinned_fs::read_string_pinned(path, 256 * 1024, allow_leaf_symlink).map(|(_, _, s)| s)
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
#[cfg_attr(not(unix), allow(dead_code))]
pub(super) fn set_for_test(home: Option<PathBuf>, system: Option<PathBuf>) {
    HOME_FOR_TEST.with(|cell| *cell.borrow_mut() = home);
    SYSTEM_FOR_TEST.with(|cell| *cell.borrow_mut() = system);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn r33_config_2_and_5_safe_git_c_override_blocks_exec_and_extensions() {
        for blocked in [
            "diff.custom.command=/bin/sh",
            "DIFF.CUSTOM.TEXTCONV=/usr/bin/env",
            "merge.custom.driver=sh",
            "credential.https://example.test.helper=!sh",
            "custom.program=/bin/sh",
            "man.custom.cmd=sh",
            "custom.editor=vim",
            "custom.pager=less",
            "custom.browser=lynx",
            "custom.askpass=/bin/false",
            "custom.proxy=http://example.test",
            "extensions.worktreeConfig=true",
            "extensions.objectFormat=sha256",
        ] {
            assert!(
                !safe_git_c_override(blocked),
                "expected git -c override to be rejected: {blocked}"
            );
        }
        assert!(safe_git_c_override("color.ui=false"));
        assert!(safe_git_c_override("diff.algorithm=histogram"));
    }

    #[test]
    fn r33_config_1b_moves_raw_fallback_handles_unset_options_and_quoting() {
        let names = &["GIT_DIR"];
        for cmd in [
            "unset -v GIT_DIR",
            "unset -v -- 'GIT_DIR'",
            "unset \"GIT_DIR\"",
            "unset -v \"GI\"\"T_DIR\"",
            "u'n'set -v GIT_DIR",
            "unset FOO GIT_DIR",
            "env -vu 'GIT_DIR' git commit",
            "env --unset=\"GIT_DIR\" git commit",
        ] {
            assert!(
                moves_raw_fallback(cmd, names, &[]),
                "expected fallback to catch unset: {cmd}"
            );
        }
        assert!(!moves_raw_fallback("echo $GIT_DIR", names, &[]));
        assert!(!moves_raw_fallback("MYGIT_DIR=/other", names, &[]));
        assert!(!moves_raw_fallback(
            "unset -v FOO && echo $GIT_DIR",
            names,
            &[]
        ));
    }
}
