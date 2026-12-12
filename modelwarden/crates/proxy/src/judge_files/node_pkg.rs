//! Safe installed `node_modules/` runner recognition (Bug 5).
//!
//! When a shell command directly invokes `node <path>/node_modules/<pkg>/...`
//! (such as Playwright, Vitest, Jest, TypeScript `tsc`, or ESLint), attaches
//! trusted package metadata (`[installed npm package <name>@<version> inside node_modules]`)
//! ONLY when every fail-closed condition holds:
//! - Command facts are `Complete` with no unparsed zsh qualifier or parse gaps.
//! - Nothing in the command writes to `node_modules/` or has a `PriorWriter`
//!   affecting the script (nor any unnamed write).
//! - No preload environment variable (`NODE_OPTIONS`, `LD_PRELOAD`,
//!   `DYLD_INSERT_LIBRARIES`) or `node` preload/eval flag (`-r`, `--require`,
//!   `--import`, `--loader`, `--experimental-loader`, `-e`, `--eval`, `-p`,
//!   `--print`) is present.
//! - `<prefix>/node_modules/<pkg>/package.json` exists, has no symlink escape
//!   outside `<prefix>/node_modules/<pkg>`, its `"name"` exactly matches `<pkg>`,
//!   and the executed script canonicalizes inside that exact package directory.

use std::io::Read;
use std::path::{Component, Path, PathBuf};

use mw_core::command_ast::RedirectionKind;
use mw_core::command_facts::syntax::{
    Budget, FactsCommand, FactsList, FactsRedirection, parse_tolerant,
};
use mw_core::command_facts::{CdBase, CommandFacts, Completeness, Execution, UnplacedRunCause};

use crate::judge_context::JudgeContext;

const MAX_PACKAGE_JSON_BYTES: u64 = 256 * 1024;
const FORBIDDEN_ENV_VARS: [&str; 3] = ["NODE_OPTIONS", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES"];
const ENV_SETTER_PROGRAMS: [&str; 7] = [
    "env", "export", "declare", "typeset", "local", "readonly", "setenv",
];

/// Verified installed npm package metadata for a directly invoked `node` script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct VerifiedNodePackage {
    /// Script operand as spelled in the command.
    pub(super) word: String,
    /// Trusted metadata label attached to the script's prompt header.
    pub(super) note: String,
    /// True when the script path resolved relative to the command's starting
    /// folder (no absolute path and no absolute `cd`), so it must not be
    /// annotated when `RelativePathCaveat` is active.
    pub(super) relative_to_start: bool,
}

/// Whether `path` contains a `node_modules` directory component.
pub(super) fn path_touches_node_modules(path: &Path) -> bool {
    path.components()
        .any(|component| matches!(component, Component::Normal(seg) if seg == "node_modules"))
}

/// Collect verified installed `node_modules/` runner packages for `node` calls
/// in `facts`. Fails closed (empty vec) on any ambiguity, prior writer,
/// preload option, or symlink escape.
pub(super) fn collect(
    text: &str,
    facts: &CommandFacts,
    root: Option<&Path>,
    relative_caveat: bool,
    writes_node_modules: bool,
) -> Vec<VerifiedNodePackage> {
    if facts.completeness != Completeness::Complete
        || facts.derived.unparsed_zsh_qualifier
        || writes_node_modules
    {
        return Vec::new();
    }
    let parsed = parse_tolerant(text, &mut Budget::for_input(text.len()));
    if parsed.budget_exhausted
        || !parsed.gaps.is_empty()
        || has_forbidden_env(&parsed.list, facts, text)
        || has_node_modules_write_redirection(&parsed.list)
        || has_prior_writer_touching_node_modules(facts)
    {
        return Vec::new();
    }

    let mut found: Vec<VerifiedNodePackage> = Vec::new();
    for execution in &facts.executions {
        if !execution.local || execution.starts_elsewhere || !execution.program.literal {
            continue;
        }
        let program_base = execution
            .program
            .normalized
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(execution.program.normalized.as_str());
        if !program_base.eq_ignore_ascii_case("node")
            && !program_base.eq_ignore_ascii_case("node.exe")
        {
            continue;
        }
        let Some(script_word) = extract_safe_node_script(&execution.argv) else {
            continue;
        };
        if has_prior_writer_for_script(facts, script_word) {
            continue;
        }
        let Some((lexical_script, relative_to_start)) =
            resolve_lexical_script(script_word, &execution.cd_base, root, relative_caveat)
        else {
            continue;
        };
        if let Some(pkg) =
            verify_installed_node_package(script_word, &lexical_script, relative_to_start)
            && !found.iter().any(|existing| existing.word == pkg.word)
        {
            found.push(pkg);
        }
    }
    found
}

/// Attach verified installed npm package metadata to level-0 readable script
/// snippets that do not already carry another origin label.
pub(super) fn annotate_context(
    packages: &[VerifiedNodePackage],
    relative_caveat: bool,
    context: &mut JudgeContext,
) {
    if packages.is_empty() {
        return;
    }
    for script in context.referenced_scripts.iter_mut() {
        if script.level != 0
            || script.origin.is_some()
            || super::written::is_unavailable(&script.content)
            || script.content.starts_with(super::written::NOT_FOUND_PREFIX)
        {
            continue;
        }
        if let Some(pkg) = script.path.as_deref().and_then(|path| {
            packages
                .iter()
                .find(|pkg| pkg.word == path && !(relative_caveat && pkg.relative_to_start))
        }) {
            script.origin = Some(pkg.note.clone());
        }
    }
}

fn is_forbidden_env_name(name: &str) -> bool {
    FORBIDDEN_ENV_VARS
        .iter()
        .any(|forbidden| name.eq_ignore_ascii_case(forbidden))
}

fn has_forbidden_env(list: &FactsList, facts: &CommandFacts, text: &str) -> bool {
    if list_assigns_forbidden_env(list) {
        return true;
    }
    for execution in &facts.executions {
        let prog = execution
            .program
            .normalized
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(execution.program.normalized.as_str());
        if ENV_SETTER_PROGRAMS
            .iter()
            .any(|setter| prog.eq_ignore_ascii_case(setter))
        {
            for arg in &execution.argv {
                let candidate = arg.split_once('=').map_or(arg.as_str(), |(k, _)| k);
                if is_forbidden_env_name(candidate) {
                    return true;
                }
            }
        }
        // Check `env` wrapper hops too (e.g. `env NODE_OPTIONS=... node ...`
        // where the walker unwrapped `env` into `execution.via`).
        for hop in &execution.via {
            let hop_text = format!("{hop:?}");
            if FORBIDDEN_ENV_VARS.iter().any(|v| hop_text.contains(v)) {
                return true;
            }
        }
    }
    // Catch parameter-expansion side-effect assignments like `${NODE_OPTIONS:=--require=./x.js}`
    // or inline `NODE_OPTIONS=` anywhere in the shell text outside single-quoted literals.
    text_assigns_or_expands_forbidden_env(text)
}

fn list_assigns_forbidden_env(list: &FactsList) -> bool {
    list.pipelines
        .iter()
        .flat_map(|pipeline| &pipeline.commands)
        .any(|command| match command {
            FactsCommand::Simple(simple) => simple
                .assignments
                .iter()
                .any(|assignment| is_forbidden_env_name(&assignment.name)),
            FactsCommand::Compound(compound) => {
                compound
                    .assignments
                    .iter()
                    .any(|assignment| is_forbidden_env_name(&assignment.name))
                    || compound.bodies.iter().any(list_assigns_forbidden_env)
            }
        })
}

fn text_assigns_or_expands_forbidden_env(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_ansi_single = false;
    let mut in_double = false;
    while i < bytes.len() {
        match bytes[i] {
            b'$' if !in_single && !in_double && bytes.get(i + 1) == Some(&b'\'') => {
                in_single = true;
                in_ansi_single = true;
                i += 2;
            }
            b'\'' if !in_double => {
                in_single = !in_single;
                in_ansi_single = false;
                i += 1;
            }
            b'"' if !in_single => {
                in_double = !in_double;
                i += 1;
            }
            b'\\' if (!in_single || in_ansi_single) && i + 1 < bytes.len() => {
                i += 2;
            }
            _ if !in_single => {
                let tail = &bytes[i..];
                for var in FORBIDDEN_ENV_VARS {
                    let var_bytes = var.as_bytes();
                    if let Some(after) = tail.strip_prefix(var_bytes) {
                        let preceded_by_ident =
                            i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
                        if !preceded_by_ident
                            && (after.starts_with(b"=")
                                || after.starts_with(b":=")
                                || after.starts_with(b"+=")
                                || (i >= 2 && &bytes[i - 2..i] == b"${"))
                        {
                            return true;
                        }
                    }
                }
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }
    false
}

fn has_node_modules_write_redirection(list: &FactsList) -> bool {
    list.pipelines
        .iter()
        .flat_map(|pipeline| &pipeline.commands)
        .any(|command| match command {
            FactsCommand::Simple(simple) => simple.redirections.iter().any(is_nm_write_redir),
            FactsCommand::Compound(compound) => {
                compound.redirections.iter().any(is_nm_write_redir)
                    || compound
                        .bodies
                        .iter()
                        .any(has_node_modules_write_redirection)
            }
        })
}

fn is_nm_write_redir(redirection: &FactsRedirection) -> bool {
    let is_write = !matches!(
        redirection.kind,
        RedirectionKind::Input
            | RedirectionKind::DuplicateInput
            | RedirectionKind::Heredoc
            | RedirectionKind::Herestring
            | RedirectionKind::DuplicateOutput
    );
    is_write && redirection.target.value.contains("node_modules")
}

fn has_prior_writer_touching_node_modules(facts: &CommandFacts) -> bool {
    facts.derived.unplaced_runs.iter().any(|run| {
        run.cause == UnplacedRunCause::PriorWriter
            && (run.path.contains("node_modules")
                || run
                    .joined
                    .as_deref()
                    .is_some_and(|j| j.contains("node_modules")))
    })
}

fn has_prior_writer_for_script(facts: &CommandFacts, script_word: &str) -> bool {
    if facts.derived.unplaced_runs.iter().any(|run| {
        run.cause == UnplacedRunCause::PriorWriter
            && (run.path == script_word || run.joined.as_deref() == Some(script_word))
    }) {
        return true;
    }
    facts
        .derived
        .local_executed_starts
        .iter()
        .chain(facts.derived.local_assumed_starts.iter())
        .chain(facts.derived.local_may_run_starts.iter())
        .any(|start| start.path == script_word && start.prior_writer.is_some())
}

/// Extract the positional script argument of `node`, refusing any preload or
/// inline-eval flag (`-r`, `--require`, `--import`, `--loader`,
/// `--experimental-loader`, `-e`, `--eval`, `-p`, `--print`) or unknown
/// flag-with-value before the script.
fn extract_safe_node_script(argv: &[String]) -> Option<&str> {
    const SAFE_ZERO_ARG_FLAGS: [&str; 12] = [
        "--no-warnings",
        "--no-deprecation",
        "--trace-warnings",
        "--trace-deprecation",
        "--enable-source-maps",
        "--expose-gc",
        "--preserve-symlinks",
        "--preserve-symlinks-main",
        "--experimental-vm-modules",
        "--experimental-strip-types",
        "--experimental-transform-types",
        "--no-experimental-strip-types",
    ];
    for raw in argv {
        let arg = raw.as_str();
        if !arg.starts_with('-') {
            return Some(arg);
        }
        if arg == "--" {
            // `--` before a script is unusual; fail closed rather than guessing.
            return None;
        }
        if is_forbidden_node_flag(arg) {
            return None;
        }
        if SAFE_ZERO_ARG_FLAGS.contains(&arg) {
            continue;
        }
        // Accept self-contained `--flag=value` options that are not forbidden
        // preload/eval flags (e.g. `--max-old-space-size=4096`).
        if let Some((flag_name, _)) = arg.split_once('=')
            && flag_name.starts_with("--")
            && !is_forbidden_node_flag(flag_name)
        {
            continue;
        }
        // Any other option before the script (e.g. unknown `-x` that might
        // consume the next token or load code) fails closed.
        return None;
    }
    None
}

fn is_forbidden_node_flag(arg: &str) -> bool {
    arg == "-r"
        || arg.starts_with("-r")
        || arg == "--require"
        || arg.starts_with("--require=")
        || arg == "--import"
        || arg.starts_with("--import=")
        || arg == "--loader"
        || arg.starts_with("--loader=")
        || arg == "--experimental-loader"
        || arg.starts_with("--experimental-loader=")
        || arg == "-e"
        || arg == "--eval"
        || arg.starts_with("--eval=")
        || arg == "-p"
        || arg == "--print"
        || arg.starts_with("--print=")
}

fn resolve_lexical_script(
    script_word: &str,
    cd_base: &CdBase,
    root: Option<&Path>,
    relative_caveat: bool,
) -> Option<(PathBuf, bool)> {
    let path = Path::new(script_word);
    if path.is_absolute() {
        return Some((path.to_path_buf(), false));
    }
    match cd_base {
        CdBase::Start => {
            if relative_caveat {
                // Under `CodexWorkdirUnreported`, a relative `node_modules/...`
                // path without an explicit `cd` might run in another workdir.
                return None;
            }
            Some((root?.join(path), true))
        }
        CdBase::Proved(dir) | CdBase::Assumed(dir) | CdBase::AssumedAfterChanges(dir) => {
            let dir_path = Path::new(dir);
            if dir_path.is_absolute() {
                Some((dir_path.join(path), false))
            } else {
                if relative_caveat {
                    return None;
                }
                Some((root?.join(dir_path).join(path), true))
            }
        }
        _ => None,
    }
}

struct NodePackageParts {
    nm_dir: PathBuf,
    scope_dir: Option<PathBuf>,
    pkg_dir: PathBuf,
    pkg_name: String,
}

fn extract_node_modules_parts(lexical_script: &Path) -> Option<NodePackageParts> {
    let components: Vec<Component<'_>> = lexical_script.components().collect();
    let nm_idx = components
        .iter()
        .rposition(|c| matches!(c, Component::Normal(seg) if *seg == "node_modules"))?;
    let after = &components[nm_idx + 1..];
    // Refuse any parent traversal (`..`) after `node_modules`.
    if after.iter().any(|c| matches!(c, Component::ParentDir)) {
        return None;
    }
    let normal_after: Vec<&str> = after
        .iter()
        .filter_map(|c| match c {
            Component::Normal(seg) => seg.to_str(),
            _ => None,
        })
        .collect();
    if normal_after.is_empty() {
        return None;
    }

    let mut nm_dir = PathBuf::new();
    for component in &components[..=nm_idx] {
        nm_dir.push(component.as_os_str());
    }

    let (scope_dir, pkg_dir, pkg_name) = if normal_after[0].starts_with('@') {
        // Scoped package: `@scope/<pkg>/<script...>` requires >= 3 segments.
        if normal_after.len() < 3 {
            return None;
        }
        let scope = normal_after[0];
        let pkg = normal_after[1];
        if scope.len() < 2 || pkg.is_empty() || pkg.starts_with('.') {
            return None;
        }
        let scope_path = nm_dir.join(scope);
        let pkg_path = scope_path.join(pkg);
        (Some(scope_path), pkg_path, format!("{scope}/{pkg}"))
    } else {
        // Unscoped package: `<pkg>/<script...>` requires >= 2 segments and
        // rejects dot-directories such as `.bin` or `.pnpm`.
        if normal_after.len() < 2 || normal_after[0].starts_with('.') {
            return None;
        }
        let pkg = normal_after[0];
        (None, nm_dir.join(pkg), pkg.to_string())
    };

    if !is_valid_npm_package_name(&pkg_name) {
        return None;
    }

    Some(NodePackageParts {
        nm_dir,
        scope_dir,
        pkg_dir,
        pkg_name,
    })
}

fn is_valid_npm_package_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 214
        && !name.contains("..")
        && !name.starts_with('/')
        && !name.ends_with('/')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b'@'))
}

fn is_valid_npm_version(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= 128
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
}

fn verify_installed_node_package(
    script_word: &str,
    lexical_script: &Path,
    relative_to_start: bool,
) -> Option<VerifiedNodePackage> {
    let parts = extract_node_modules_parts(lexical_script)?;
    let parent_dir = parts.nm_dir.parent()?;
    let canon_parent = std::fs::canonicalize(parent_dir).ok()?;
    let canon_nm = std::fs::canonicalize(&parts.nm_dir).ok()?;
    if !canon_nm.is_dir() || !canon_nm.starts_with(&canon_parent) || canon_nm == canon_parent {
        return None;
    }
    if let Some(scope_dir) = &parts.scope_dir {
        let canon_scope = std::fs::canonicalize(scope_dir).ok()?;
        if !canon_scope.is_dir() || !canon_scope.starts_with(&canon_nm) || canon_scope == canon_nm {
            return None;
        }
    }
    let canon_pkg = std::fs::canonicalize(&parts.pkg_dir).ok()?;
    if !canon_pkg.is_dir() || !canon_pkg.starts_with(&canon_nm) || canon_pkg == canon_nm {
        return None;
    }
    let canon_script = std::fs::canonicalize(lexical_script).ok()?;
    if !canon_script.is_file() || !canon_script.starts_with(&canon_pkg) {
        return None;
    }

    let pkg_json_path = parts.pkg_dir.join("package.json");
    let canon_pkg_json = std::fs::canonicalize(&pkg_json_path).ok()?;
    if !canon_pkg_json.is_file() || canon_pkg_json.parent() != Some(canon_pkg.as_path()) {
        return None;
    }

    let file = std::fs::File::open(&canon_pkg_json).ok()?;
    let mut raw = Vec::new();
    let read = file
        .take(MAX_PACKAGE_JSON_BYTES + 1)
        .read_to_end(&mut raw)
        .ok()?;
    if (read as u64) > MAX_PACKAGE_JSON_BYTES {
        return None;
    }
    let parsed: serde_json::Value = serde_json::from_slice(&raw).ok()?;
    let obj = parsed.as_object()?;
    let declared_name = obj.get("name")?.as_str()?;
    let version = obj.get("version")?.as_str()?;
    if declared_name != parts.pkg_name || !is_valid_npm_version(version) {
        return None;
    }

    Some(VerifiedNodePackage {
        word: script_word.to_string(),
        note: format!(
            "[installed npm package {}@{} inside node_modules]",
            parts.pkg_name, version
        ),
        relative_to_start,
    })
}

/// Suppress unused-import warning when `Execution` is referenced via `&facts.executions`.
#[allow(dead_code)]
fn _assert_execution_type(_: &Execution) {}
