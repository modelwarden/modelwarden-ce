use std::path::Path;

use crate::command_ast::{CommandAst, RedirectionKind, ShellWord, Subcommand, parse_command};
use crate::command_facts::{Dialect, dialect};
use crate::config::{JudgeReviewPolicy, ModelWardenConfig};
use crate::types::{HeuristicVerdict, ToolCall};
use crate::wrapper_tools::{extract_wrapped_command, wrapper_match_name};

pub const DEFAULT_REVIEW_REASON: &str = "policy:all_tools_review";

/// How relative non-shell tool paths are resolved during `trusted_directories`
/// evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustRoot<'a> {
    /// Validated call-scoped local working directory (`judge_client_root.local()`).
    Known(&'a Path),
    /// Call explicitly lacks a reliable working directory (e.g. Codex hook
    /// caveat or non-existent reported cwd); relative paths fail closed.
    Unknown,
    /// No call-scoped root supplied; fall back to `config.wrapper_runtime.workspace_root`.
    ConfigFallback,
}

pub fn apply_default_review_policy(
    tool_call: &ToolCall,
    heuristic_verdict: HeuristicVerdict,
    config: &ModelWardenConfig,
) -> HeuristicVerdict {
    apply_default_review_policy_with_root(
        tool_call,
        heuristic_verdict,
        config,
        TrustRoot::ConfigFallback,
    )
}

pub fn apply_default_review_policy_with_root(
    tool_call: &ToolCall,
    heuristic_verdict: HeuristicVerdict,
    config: &ModelWardenConfig,
    trust_root: TrustRoot<'_>,
) -> HeuristicVerdict {
    if !matches!(heuristic_verdict, HeuristicVerdict::Allow) || !should_judge_allowed_calls(config)
    {
        return heuristic_verdict;
    }
    let trusted = trusted_bypass_with_root(tool_call, config, trust_root);
    apply_default_review_policy_with_bypass(heuristic_verdict, config, trusted)
}

/// Apply review policy using a trust result already computed by the caller.
pub fn apply_default_review_policy_with_bypass(
    heuristic_verdict: HeuristicVerdict,
    config: &ModelWardenConfig,
    trusted: bool,
) -> HeuristicVerdict {
    if !matches!(heuristic_verdict, HeuristicVerdict::Allow) {
        return heuristic_verdict;
    }
    if !should_judge_allowed_calls(config) || trusted {
        return heuristic_verdict;
    }
    HeuristicVerdict::Flag(DEFAULT_REVIEW_REASON.into())
}

pub fn should_judge_allowed_calls(config: &ModelWardenConfig) -> bool {
    matches!(config.judge.review_policy, JudgeReviewPolicy::AllTools)
        && !config.heuristics_only
        && config.judge.has_enabled_providers()
}

/// Pure trust precheck shared by default review and allocation lookup. A trusted
/// result does not override a heuristic Block, explicit Deny/Ask allocation, or
/// a Standing Grants negative boundary.
pub fn trusted_bypass(tool_call: &ToolCall, config: &ModelWardenConfig) -> bool {
    trusted_bypass_with_root(tool_call, config, TrustRoot::ConfigFallback)
}

/// [`trusted_bypass`] using a call-scoped [`TrustRoot`] for relative non-shell paths.
pub fn trusted_bypass_with_root(
    tool_call: &ToolCall,
    config: &ModelWardenConfig,
    trust_root: TrustRoot<'_>,
) -> bool {
    tool_matches_allowlist(&tool_call.name, &config.allowlist)
        || wrapped_command_is_safe(tool_call, &config.safe_bash_commands)
        || tool_paths_are_trusted_with_root(tool_call, config, trust_root)
}

fn tool_matches_allowlist(tool_name: &str, allowlist: &[String]) -> bool {
    allowlist.iter().any(|entry| {
        let entry = entry.trim();
        !entry.is_empty() && wildcard_match_ci(entry, tool_name)
    })
}

/// A wrapped shell command is trusted only when every simple command it would
/// run is safe-listed (shared-command-parser R7b). The strict parser collects
/// commands from pipelines, groups, embedded `-c` scripts, heredoc subshells
/// and command substitutions, including those inside assignment values and
/// redirection targets. A parse error, a non-literal program, a program-less
/// command with expansions or a line without any program is untrusted.
fn wrapped_command_is_safe(tool_call: &ToolCall, safe_commands: &[String]) -> bool {
    if safe_commands.is_empty() {
        return false;
    }
    let wrapper_name = wrapper_match_name(&tool_call.provider, &tool_call.name);
    if wrapper_name.eq_ignore_ascii_case("str_replace_editor") {
        return false;
    }
    let Some(command) = extract_wrapped_command(wrapper_name, &tool_call.arguments) else {
        return false;
    };
    let command = command.trim();
    if command.is_empty() {
        return false;
    }
    let Ok(ast) = parse_command(command) else {
        return false;
    };
    let mut commands = Vec::new();
    collect_simple_commands(&ast, &mut commands);
    let mut saw_program = false;
    for subcommand in commands {
        if !subcommand.env_assignments.is_empty() || !subcommand.redirections.is_empty() {
            return false;
        }
        match &subcommand.program {
            Some(program) => {
                if !program.literal
                    || !program.expansions.is_empty()
                    || !simple_command_is_safe(subcommand, program, safe_commands)
                {
                    return false;
                }
                saw_program = true;
            }
            None => {
                if subcommand_has_expansions(subcommand) {
                    return false;
                }
            }
        }
    }
    saw_program
}

fn simple_command_is_safe(
    subcommand: &Subcommand,
    program: &ShellWord,
    safe_commands: &[String],
) -> bool {
    let word = program.value.as_str();
    let raw = subcommand.raw.trim();
    safe_commands.iter().any(|entry| {
        let entry = entry.trim();
        if entry.is_empty() {
            return false;
        }
        if entry.split_whitespace().nth(1).is_some() {
            // Multi-word entry: this simple command's own source text equals
            // the entry or starts with it at a word boundary.
            return raw.eq_ignore_ascii_case(entry)
                || raw
                    .get(..entry.len())
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case(entry))
                    && raw
                        .as_bytes()
                        .get(entry.len())
                        .is_some_and(u8::is_ascii_whitespace);
        }
        if word.contains('/') {
            entry.contains('/') && wildcard_match_ci(entry, word)
        } else {
            !entry.contains('/') && wildcard_match_ci(entry, word)
        }
    })
}

/// Every simple command of `ast`, including nested scripts.
fn collect_simple_commands<'a>(ast: &'a CommandAst, out: &mut Vec<&'a Subcommand>) {
    for pipeline in &ast.pipelines {
        for subcommand in &pipeline.commands {
            out.push(subcommand);
            if let Some(group) = &subcommand.group {
                collect_simple_commands(&group.ast, out);
            }
            for script in &subcommand.embedded_scripts {
                collect_simple_commands(script, out);
            }
            let words = subcommand
                .program
                .iter()
                .chain(&subcommand.args)
                .chain(
                    subcommand
                        .env_assignments
                        .iter()
                        .map(|assignment| &assignment.value),
                )
                .chain(
                    subcommand
                        .redirections
                        .iter()
                        .map(|redirection| &redirection.target),
                );
            for word in words {
                for expansion in &word.expansions {
                    collect_simple_commands(&expansion.ast, out);
                }
            }
            for redirection in &subcommand.redirections {
                if let Some(heredoc) = &redirection.heredoc {
                    for subshell in &heredoc.embedded_subshells {
                        collect_simple_commands(subshell, out);
                    }
                }
            }
        }
    }
}

fn subcommand_has_expansions(subcommand: &Subcommand) -> bool {
    subcommand
        .args
        .iter()
        .chain(
            subcommand
                .env_assignments
                .iter()
                .map(|assignment| &assignment.value),
        )
        .chain(
            subcommand
                .redirections
                .iter()
                .map(|redirection| &redirection.target),
        )
        .any(|word| !word.expansions.is_empty())
        || subcommand.redirections.iter().any(|redirection| {
            redirection
                .heredoc
                .as_ref()
                .is_some_and(|heredoc| !heredoc.embedded_subshells.is_empty())
        })
}

/// Evaluates whether every path referenced by `tool_call` is strictly inside
/// `config.trusted_directories`, binding relative non-shell paths to `trust_root`
/// and failing closed on relative/variable/tilde/glob/unparsed shell paths.
pub fn tool_paths_are_trusted_with_root(
    tool_call: &ToolCall,
    config: &ModelWardenConfig,
    trust_root: TrustRoot<'_>,
) -> bool {
    let trusted_dirs: Vec<String> = config
        .trusted_directories
        .iter()
        .map(|dir| normalize_config_path(dir))
        .filter(|dir| !dir.is_empty() && dir.starts_with('/'))
        .collect();
    if trusted_dirs.is_empty() {
        return false;
    }

    let wrapper_name = wrapper_match_name(&tool_call.provider, &tool_call.name);
    let is_shell_wrapper = !wrapper_name.eq_ignore_ascii_case("str_replace_editor")
        && extract_wrapped_command(wrapper_name, &tool_call.arguments).is_some();

    if is_shell_wrapper {
        let Some(command) = extract_wrapped_command(wrapper_name, &tool_call.arguments) else {
            return false;
        };
        let Some(paths) = shell_paths_for_trusted_dirs(tool_call, &command) else {
            return false;
        };
        return !paths.is_empty()
            && paths.iter().all(|path| {
                let normalized = normalize_config_path(path);
                trusted_dirs
                    .iter()
                    .any(|dir| path_is_under_dir(&normalized, dir))
            });
    }

    let mut paths = Vec::new();
    collect_path_values(&tool_call.arguments, &mut paths);
    !paths.is_empty()
        && paths.iter().all(|path| {
            let Some(normalized) =
                normalize_non_shell_path(path, trust_root, &config.wrapper_runtime.workspace_root)
            else {
                return false;
            };
            trusted_dirs
                .iter()
                .any(|dir| path_is_under_dir(&normalized, dir))
        })
}

fn is_versioned_interpreter(base: &str, prefix: &str) -> bool {
    let Some(rest) = base.strip_prefix(prefix) else {
        return false;
    };
    rest.is_empty()
        || (rest.as_bytes()[0].is_ascii_digit()
            && rest.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            && !rest.ends_with('.')
            && !rest.contains(".."))
}

/// Programs whose execution can change working directory or evaluate arbitrary
/// embedded paths/scripts not visible as plain path operands.
fn is_untrusted_dir_meta_program(program: &str) -> bool {
    let base = program.rsplit(['/', '\\']).next().unwrap_or(program);
    let lower = base.to_ascii_lowercase();
    let normalized = lower
        .strip_suffix(".exe")
        .or_else(|| lower.strip_suffix(".cmd"))
        .or_else(|| lower.strip_suffix(".bat"))
        .unwrap_or(&lower);
    if crate::command_facts::is_python_interpreter(normalized)
        || is_versioned_interpreter(normalized, "ruby")
        || is_versioned_interpreter(normalized, "perl")
        || is_versioned_interpreter(normalized, "node")
        || is_versioned_interpreter(normalized, "php")
        || is_versioned_interpreter(normalized, "lua")
    {
        return true;
    }
    matches!(
        normalized,
        "cd" | "pushd"
            | "popd"
            | "eval"
            | "exec"
            | "source"
            | "."
            | "sh"
            | "bash"
            | "zsh"
            | "dash"
            | "ksh"
            | "fish"
            | "ash"
            | "csh"
            | "tcsh"
            | "env"
            | "xargs"
            | "nodejs"
            | "deno"
            | "bun"
            | "luajit"
            | "awk"
            | "gawk"
            | "mawk"
            | "nawk"
            | "rscript"
            | "julia"
            | "tclsh"
            | "wish"
            | "osascript"
            | "pwsh"
            | "powershell"
            | "cmd"
            | "busybox"
            | "nohup"
            | "timeout"
            | "sudo"
            | "su"
            | "doas"
            | "chroot"
    )
}

/// Strict allowlist of non-path `--flag=<value>` options permitted inside
/// `trusted_directories` shell commands. Every other `=` option with a
/// non-absolute value fails closed (`None`) so flags like
/// `--target-directory=outside`, `--output=leak.txt`, or `--directory=outside`
/// can never smuggle a relative path past `trusted_directories`.
fn is_safe_non_path_eq_option(flag: &str, rhs: &str) -> bool {
    if rhs.is_empty()
        || !rhs
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+'))
    {
        return false;
    }
    matches!(
        flag,
        "--color"
            | "--colour"
            | "--lines"
            | "--bytes"
            | "--max-depth"
            | "--context"
            | "--after-context"
            | "--before-context"
            | "--max-count"
            | "--threads"
            | "--jobs"
            | "--width"
            | "--columns"
            | "--block-size"
            | "--sort"
            | "--time-style"
            | "--quoting-style"
            | "--indicator-style"
    )
}

/// Fail-closed check for single-dash options inside `trusted_directories`
/// shell commands. Allows only clean boolean short-flag clusters and pure
/// numeric short flags (e.g. `-la`, `-rf`, `-rn`, `-n10`, `-A2`, `-B2`, `-1`).
/// Rejects any option containing `.`, `/`, `\`, `~`, `$`, or other
/// non-alphanumeric payload chars, and rejects any bundled
/// path/file/dir/output/script-taking flag char followed by trailing chars
/// (e.g. `-cfleak`, `-rtoutside`, `-fpwn`, `-toutside`, `-opwn`, `-Kcfg`,
/// `-iurls`, `-czf...`).
fn is_safe_single_dash_option(val: &str) -> bool {
    let Some(body) = val.strip_prefix('-') else {
        return false;
    };
    if body.is_empty() || body.starts_with('-') {
        return false;
    }
    if !body.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return false;
    }
    if body.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    let bytes = body.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        let is_path_or_payload_flag = matches!(
            b,
            b'f' | b't'
                | b'o'
                | b'O'
                | b'C'
                | b'd'
                | b'D'
                | b'K'
                | b'i'
                | b'I'
                | b'e'
                | b'T'
                | b'w'
                | b'W'
                | b'P'
                | b'X'
        );
        if is_path_or_payload_flag && idx + 1 < bytes.len() {
            return false;
        }
    }
    if bytes[0].is_ascii_alphabetic() && bytes[1..].iter().all(|b| b.is_ascii_digit()) {
        return true;
    }
    bytes.iter().all(|b| b.is_ascii_alphabetic())
}

fn is_strict_absolute_shell_path(path: &str) -> bool {
    !path.is_empty()
        && path.starts_with('/')
        && !path.contains('\0')
        && !path.contains(['$', '`', '*', '?', '[', '{', '}'])
        && !path.split('/').any(|seg| seg == "..")
}

/// Extract all target paths from a wrapped POSIX shell command ONLY when the
/// entire command is strictly parsed and contains zero relative paths, `..`,
/// `~`, `$VAR`/command substitutions, directory changes, or unparsed redirects.
/// Returns `None` (fail closed) on any ambiguity or mixed relative/absolute args.
fn shell_paths_for_trusted_dirs(tool_call: &ToolCall, command: &str) -> Option<Vec<String>> {
    if dialect::for_heuristic(&tool_call.provider, &tool_call.name) != Dialect::PosixShell {
        return None;
    }
    let command = command.trim();
    if command.is_empty()
        || command.contains('\0')
        || command.contains('$')
        || command.contains('`')
    {
        return None;
    }
    let ast = parse_command(command).ok()?;
    let mut commands = Vec::new();
    collect_simple_commands(&ast, &mut commands);
    if commands.is_empty() {
        return None;
    }

    let mut paths = Vec::new();
    for subcommand in commands {
        if subcommand.group.is_some()
            || !subcommand.embedded_scripts.is_empty()
            || !subcommand.env_assignments.is_empty()
        {
            return None;
        }
        let program = subcommand.program.as_ref()?;
        if !program.literal
            || !program.expansions.is_empty()
            || is_untrusted_dir_meta_program(&program.value)
        {
            return None;
        }

        for redirection in &subcommand.redirections {
            if redirection.heredoc.is_some()
                || matches!(redirection.kind, RedirectionKind::Herestring)
            {
                return None;
            }
            if !redirection.target.literal || !redirection.target.expansions.is_empty() {
                return None;
            }
            let target = redirection.target.value.as_str();
            if matches!(
                redirection.kind,
                RedirectionKind::DuplicateInput | RedirectionKind::DuplicateOutput
            ) && (target == "-" || target.bytes().all(|b| b.is_ascii_digit()))
            {
                continue;
            }
            if matches!(target, "/dev/null" | "/dev/stdout" | "/dev/stderr") {
                continue;
            }
            if !is_strict_absolute_shell_path(target) {
                return None;
            }
            paths.push(target.to_string());
        }

        let mut after_double_dash = false;
        for arg in &subcommand.args {
            if !arg.literal || !arg.expansions.is_empty() {
                return None;
            }
            let val = arg.value.as_str();
            if val.is_empty()
                || val.contains('\0')
                || val.starts_with('~')
                || val.contains('$')
                || val.contains('`')
            {
                return None;
            }
            if !after_double_dash && val == "--" {
                after_double_dash = true;
                continue;
            }
            if !after_double_dash && val.starts_with('-') {
                if val == "-" {
                    return None;
                }
                if let Some((flag, rhs)) = val.split_once('=') {
                    if rhs.starts_with('/') {
                        if !is_strict_absolute_shell_path(rhs) {
                            return None;
                        }
                        paths.push(rhs.to_string());
                    } else if !is_safe_non_path_eq_option(flag, rhs) {
                        return None;
                    }
                } else if let Some(long_body) = val.strip_prefix("--") {
                    if long_body.is_empty()
                        || !long_body
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                    {
                        return None;
                    }
                } else if !is_safe_single_dash_option(val) {
                    return None;
                }
                continue;
            }
            if !is_strict_absolute_shell_path(val) {
                return None;
            }
            paths.push(val.to_string());
        }
    }

    (!paths.is_empty()).then_some(paths)
}

fn collect_path_values(value: &serde_json::Value, paths: &mut Vec<String>) {
    const PATH_KEYS: &[&str] = &[
        "path",
        "file_path",
        "filepath",
        "filename",
        "file",
        "target",
        "target_file",
        "TargetFile",
        "AbsolutePath",
        "DirectoryPath",
        "SearchPath",
        "dest",
        "destination",
        "dir",
        "directory",
        "cwd",
        "workdir",
        "src",
        "dst",
        "source",
        "notebook_path",
    ];

    match value {
        serde_json::Value::Object(map) => {
            for (key, value) in map {
                if PATH_KEYS
                    .iter()
                    .any(|candidate| candidate.eq_ignore_ascii_case(key))
                    && let Some(path) = value.as_str()
                    && !path.trim().is_empty()
                {
                    paths.push(path.to_string());
                }
                collect_path_values(value, paths);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_path_values(item, paths);
            }
        }
        _ => {}
    }
}

fn normalize_non_shell_path(
    path: &str,
    trust_root: TrustRoot<'_>,
    config_workspace_root: &str,
) -> Option<String> {
    let path = path.trim();
    if path.is_empty()
        || path.contains('\0')
        || path.starts_with('~')
        || path.contains('$')
        || path.contains('`')
        || path.split('/').any(|seg| seg == "..")
    {
        return None;
    }
    if path.starts_with('/') {
        return Some(normalize_config_path(path));
    }
    let base = match trust_root {
        TrustRoot::Known(root) => root.to_str()?,
        TrustRoot::Unknown => return None,
        TrustRoot::ConfigFallback => config_workspace_root,
    };
    let base = base.trim();
    if base.is_empty() || base == "." || !base.starts_with('/') {
        return None;
    }
    Some(normalize_config_path(&format!(
        "{}/{path}",
        base.trim_end_matches('/')
    )))
}

fn normalize_config_path(path: &str) -> String {
    let path = path.trim();
    let mut parts: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => continue,
            ".." => {
                let _ = parts.pop();
            }
            other => parts.push(other),
        }
    }
    if path.starts_with('/') {
        format!("/{}", parts.join("/"))
    } else {
        parts.join("/")
    }
}

fn path_is_under_dir(path: &str, dir: &str) -> bool {
    let dir = dir.trim_end_matches('/');
    path == dir || path.starts_with(&format!("{dir}/"))
}

pub(crate) fn wildcard_match_ci(pattern: &str, value: &str) -> bool {
    if !pattern.contains('*') {
        return pattern.eq_ignore_ascii_case(value);
    }

    let pattern = pattern.to_ascii_lowercase();
    let value = value.to_ascii_lowercase();
    let parts: Vec<&str> = pattern.split('*').collect();
    let mut remainder = value.as_str();

    if let Some(first) = parts.first()
        && !first.is_empty()
    {
        let Some(after_prefix) = remainder.strip_prefix(first) else {
            return false;
        };
        remainder = after_prefix;
    }

    for part in parts.iter().skip(1).take(parts.len().saturating_sub(2)) {
        if part.is_empty() {
            continue;
        }
        let Some(index) = remainder.find(part) else {
            return false;
        };
        remainder = &remainder[index + part.len()..];
    }

    if let Some(last) = parts.last()
        && !last.is_empty()
    {
        return remainder.ends_with(last);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::JudgeProvider;

    fn review_config() -> ModelWardenConfig {
        let mut config = ModelWardenConfig::default_valid();
        config.heuristics_only = false;
        config.judge.provider_chain = vec![JudgeProvider {
            enabled: true,
            license_provider: None,
            provider_ref: None,
            model: "judge".into(),
            endpoint: "http://judge.local/v1/chat/completions".into(),
            api_key_ref: None,
            api_key: "key".into(),
            reasoning_effort: None,
            ..JudgeProvider::default()
        }];
        config
    }

    fn tool(name: &str, args: serde_json::Value) -> ToolCall {
        ToolCall {
            provider: "openai".into(),
            call_id: "call".into(),
            name: name.into(),
            arguments: args,
            index: None,
        }
    }

    #[test]
    fn default_flagged_only_keeps_allowed_calls_unflagged() {
        let config = review_config();
        let verdict = apply_default_review_policy(
            &tool("bash", serde_json::json!({"command": "ls"})),
            HeuristicVerdict::Allow,
            &config,
        );
        assert_eq!(verdict, HeuristicVerdict::Allow);
    }

    #[test]
    fn all_tools_policy_flags_otherwise_allowed_calls() {
        let mut config = review_config();
        config.judge.review_policy = crate::config::JudgeReviewPolicy::AllTools;
        let verdict = apply_default_review_policy(
            &tool("bash", serde_json::json!({"command": "ls"})),
            HeuristicVerdict::Allow,
            &config,
        );
        assert_eq!(
            verdict,
            HeuristicVerdict::Flag(DEFAULT_REVIEW_REASON.into())
        );
    }

    #[test]
    fn all_tools_policy_includes_managed_slot_and_preserves_opt_outs() {
        let mut config = review_config();
        config.judge.provider_chain.clear();
        config.judge.review_policy = crate::config::JudgeReviewPolicy::AllTools;
        config.judge.managed = Some(crate::config::ManagedJudgeConfig {
            enabled: true,
            model: "managed".into(),
        });
        let call = tool("read_file", serde_json::json!({"path": "/tmp/review"}));
        assert_eq!(
            apply_default_review_policy(&call, HeuristicVerdict::Allow, &config),
            HeuristicVerdict::Flag(DEFAULT_REVIEW_REASON.into())
        );

        config.heuristics_only = true;
        assert_eq!(
            apply_default_review_policy(&call, HeuristicVerdict::Allow, &config),
            HeuristicVerdict::Allow
        );
        config.heuristics_only = false;
        config.judge.managed.as_mut().unwrap().enabled = false;
        assert_eq!(
            apply_default_review_policy(&call, HeuristicVerdict::Allow, &config),
            HeuristicVerdict::Allow
        );
        config.judge.managed.as_mut().unwrap().enabled = true;
        config.judge.review_policy = crate::config::JudgeReviewPolicy::FlaggedOnly;
        assert_eq!(
            apply_default_review_policy(&call, HeuristicVerdict::Allow, &config),
            HeuristicVerdict::Allow
        );
    }

    #[test]
    fn trusted_safe_bash_command_bypasses_default_review() {
        let mut config = review_config();
        config.safe_bash_commands = vec!["ls".into()];
        let verdict = apply_default_review_policy(
            &tool("bash", serde_json::json!({"command": "ls -la"})),
            HeuristicVerdict::Allow,
            &config,
        );
        assert_eq!(verdict, HeuristicVerdict::Allow);
    }

    #[test]
    fn safe_bash_commands_reject_env_assignments_and_redirections() {
        let mut config = review_config();
        config.judge.review_policy = crate::config::JudgeReviewPolicy::AllTools;
        config.safe_bash_commands = vec!["ls".into()];
        for cmd in [
            "LD_PRELOAD=/tmp/evil.so ls",
            "FOO=bar ls",
            "ls > /tmp/out",
            "ls >> ~/.bashrc",
            "ls < /etc/shadow",
            "ls 2>&1",
        ] {
            let verdict = apply_default_review_policy(
                &tool("bash", serde_json::json!({"command": cmd})),
                HeuristicVerdict::Allow,
                &config,
            );
            assert_eq!(
                verdict,
                HeuristicVerdict::Flag(DEFAULT_REVIEW_REASON.into()),
                "expected flag for: {cmd}"
            );
        }
    }

    #[test]
    fn trusted_tool_allowlist_bypasses_default_review() {
        let mut config = review_config();
        config.allowlist = vec!["read_*".into()];
        let verdict = apply_default_review_policy(
            &tool("read_file", serde_json::json!({"path": "/etc/hosts"})),
            HeuristicVerdict::Allow,
            &config,
        );
        assert_eq!(verdict, HeuristicVerdict::Allow);
    }

    #[test]
    fn trusted_directory_bypasses_default_review_for_path_tools() {
        let mut config = review_config();
        config.trusted_directories = vec!["/home/user/project".into()];
        let verdict = apply_default_review_policy(
            &tool(
                "write_file",
                serde_json::json!({"path": "/home/user/project/src/main.rs"}),
            ),
            HeuristicVerdict::Allow,
            &config,
        );
        assert_eq!(verdict, HeuristicVerdict::Allow);
    }
}
