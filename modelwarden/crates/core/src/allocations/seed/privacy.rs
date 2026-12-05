use crate::command_ast::{
    AstError, CommandAst, Redirection, RedirectionKind, ShellWord, Subcommand, parse_command,
};

use super::super::{AllocationError, AllocationKind, MAX_ALLOCATION_PATTERN_BYTES};

/// Return whether a harvested tool name is suitable for a distributable seed.
///
/// This is deliberately a positive vocabulary. Manual allocations remain free
/// to use arbitrary tool names; seed generation does not turn an unknown name
/// into public data merely because its command happens to be common.
pub fn distributable_seed_tool(tool_name: &str) -> bool {
    matches!(
        tool_name,
        "Bash"
            | "bash"
            | "Shell"
            | "shell"
            | "Terminal"
            | "terminal"
            | "execute_command"
            | "exec_command"
            | "run_command"
            | "Read"
            | "read"
            | "read_file"
            | "view_file"
            | "list_directory"
            | "Write"
            | "write"
            | "write_file"
            | "Edit"
            | "edit"
            | "Glob"
            | "glob"
            | "find_by_name"
            | "Grep"
            | "grep"
            | "grep_search"
    )
}

/// Decide whether a valid allocation pattern contains only explicitly public
/// command vocabulary.
///
/// This function never rewrites a pattern. A syntactically valid pattern with
/// private or unknown text returns `Ok(false)`; malformed and resource-limited
/// shell input returns the corresponding allocation error.
pub fn distributable_seed_pattern(
    pattern: &str,
    kind: AllocationKind,
) -> Result<bool, AllocationError> {
    validate_input(pattern, kind)?;
    let ast = parse_command(pattern).map_err(|error| map_ast_error(error, kind))?;
    if !ast_has_commands(&ast) {
        return Err(invalid_error(kind));
    }
    // The parser deliberately discards comments. Reject their introducer and
    // dynamic shell metacharacters globally. Quoting and backslash removal are
    // accepted only where the resulting complete word is a public literal.
    if !source_spelling_is_public(pattern) {
        return Ok(false);
    }
    if kind == AllocationKind::Template {
        validate_template_shape(&ast)?;
    }

    ast_is_public(&ast, kind, pattern)
}

fn validate_input(pattern: &str, kind: AllocationKind) -> Result<(), AllocationError> {
    if pattern.trim().is_empty() || pattern.as_bytes().contains(&0) {
        return Err(invalid_error(kind));
    }
    if pattern.len() > MAX_ALLOCATION_PATTERN_BYTES {
        return Err(AllocationError::BoundExceeded);
    }
    Ok(())
}

fn invalid_error(kind: AllocationKind) -> AllocationError {
    match kind {
        AllocationKind::Exact => AllocationError::InvalidPattern,
        AllocationKind::Template => AllocationError::InvalidTemplate,
    }
}

fn map_ast_error(error: AstError, kind: AllocationKind) -> AllocationError {
    match error {
        AstError::InputBytesLimitExceeded
        | AstError::RecursionLimitExceeded
        | AstError::TokenCountExceeded => AllocationError::BoundExceeded,
        _ => invalid_error(kind),
    }
}

fn source_spelling_is_public(pattern: &str) -> bool {
    pattern.is_ascii()
        && pattern
            .bytes()
            .all(|byte| !byte.is_ascii_control() || matches!(byte, b'\t' | b'\n'))
        && !pattern
            .bytes()
            .any(|byte| matches!(byte, b'#' | b'`' | b'$' | b'*' | b'?' | b'[' | b']' | b'~'))
        && !pattern.contains("<(")
        && !pattern.contains(">(")
}

fn ast_has_commands(ast: &CommandAst) -> bool {
    ast.pipelines
        .iter()
        .any(|pipeline| !pipeline.commands.is_empty())
}

fn validate_template_shape(ast: &CommandAst) -> Result<(), AllocationError> {
    for pipeline in &ast.pipelines {
        for command in &pipeline.commands {
            if command
                .program
                .as_ref()
                .is_some_and(|word| word.raw.contains(['{', '}']))
            {
                return Err(AllocationError::InvalidTemplate);
            }
            for argument in &command.args {
                if argument.raw.contains(['{', '}'])
                    && (!plain_placeholder_word(argument) || !placeholder(&argument.raw))
                {
                    return Err(AllocationError::InvalidTemplate);
                }
            }
            if command
                .env_assignments
                .iter()
                .any(|assignment| assignment.value.raw.contains(['{', '}']))
                || command
                    .redirections
                    .iter()
                    .any(|redirection| redirection.target.raw.contains(['{', '}']))
            {
                return Err(AllocationError::InvalidTemplate);
            }
            if let Some(group) = &command.group {
                validate_template_shape(&group.ast)?;
            }
            for script in &command.embedded_scripts {
                validate_template_shape(script)?;
            }
        }
    }
    Ok(())
}

fn ast_is_public(
    ast: &CommandAst,
    kind: AllocationKind,
    source: &str,
) -> Result<bool, AllocationError> {
    for pipeline in &ast.pipelines {
        for command in &pipeline.commands {
            if !command_is_public(command, kind, source)? {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

fn command_is_public(
    command: &Subcommand,
    kind: AllocationKind,
    source: &str,
) -> Result<bool, AllocationError> {
    if !command.env_assignments.is_empty() {
        return Ok(false);
    }

    if let Some(group) = &command.group {
        if command.program.is_some() || !command.args.is_empty() {
            return Ok(false);
        }
        if !ast_is_public(&group.ast, kind, source)? {
            return Ok(false);
        }
    } else {
        let Some(program) = command.program.as_ref() else {
            return Ok(false);
        };
        if !literal_word_is_fully_covered(program, source) || !public_program(&program.value) {
            return Ok(false);
        }
        for argument in &command.args {
            if !argument_is_public(argument, kind, source) {
                return Ok(false);
            }
        }
    }

    for redirection in &command.redirections {
        if !redirection_is_public(redirection, source) {
            return Ok(false);
        }
    }

    // Literal shell -c views are parsed under the root budget. Traverse them as
    // well; this does not confer safety authority on an execution engine.
    for script in &command.embedded_scripts {
        if !ast_is_public(script, kind, source)? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn plain_placeholder_word(word: &ShellWord) -> bool {
    word.literal && word.expansions.is_empty() && word.raw == word.value
}

fn literal_word_is_fully_covered(word: &ShellWord, source: &str) -> bool {
    word.literal
        && word.expansions.is_empty()
        && !word.raw.is_empty()
        && source.get(word.span.start..word.span.end) == Some(word.raw.as_str())
        && word.raw.is_ascii()
        && word.raw.bytes().all(|byte| {
            (!byte.is_ascii_control() || matches!(byte, b'\t' | b'\n'))
                && !matches!(byte, b'#' | b'`' | b'$' | b'*' | b'?' | b'[' | b']' | b'~')
        })
}

fn argument_is_public(word: &ShellWord, kind: AllocationKind, source: &str) -> bool {
    if !literal_word_is_fully_covered(word, source) {
        return false;
    }
    if placeholder(&word.value) {
        return kind == AllocationKind::Template;
    }
    if word.value.contains(['{', '}']) {
        return false;
    }
    public_program(&word.value)
        || public_subcommand(&word.value)
        || public_flag(&word.value)
        || public_constant(&word.value)
}

fn placeholder(value: &str) -> bool {
    matches!(value, "{int}" | "{ident}" | "{workspace_path}")
}

fn public_program(value: &str) -> bool {
    let name = if let Some(name) = value.strip_prefix("/usr/bin/") {
        name
    } else if let Some(name) = value.strip_prefix("/bin/") {
        name
    } else {
        if value.contains('/') {
            return false;
        }
        value
    };

    matches!(
        name,
        "git"
            | "cargo"
            | "rustc"
            | "rustfmt"
            | "clippy-driver"
            | "make"
            | "cmake"
            | "ninja"
            | "just"
            | "ls"
            | "pwd"
            | "cat"
            | "head"
            | "tail"
            | "sort"
            | "uniq"
            | "wc"
            | "grep"
            | "rg"
            | "find"
            | "sed"
            | "awk"
            | "cut"
            | "tr"
            | "printf"
            | "echo"
            | "test"
            | "true"
            | "false"
            | "which"
            | "whereis"
            | "stat"
            | "file"
            | "du"
            | "df"
            | "mkdir"
            | "rmdir"
            | "cp"
            | "mv"
            | "rm"
            | "touch"
            | "ln"
            | "readlink"
            | "realpath"
            | "basename"
            | "dirname"
            | "tar"
            | "gzip"
            | "gunzip"
            | "xz"
            | "unxz"
            | "zip"
            | "unzip"
            | "date"
            | "env"
            | "nohup"
            | "timeout"
            | "stdbuf"
            | "busybox"
            | "xargs"
            | "sudo"
            | "exec"
            | "bash"
            | "sh"
            | "dash"
            | "zsh"
            | "python"
            | "node"
            | "npm"
            | "npx"
            | "yarn"
            | "pnpm"
            | "perl"
            | "ruby"
            | "php"
            | "pytest"
            | "diff"
            | "patch"
            | "read"
            | "read_file"
            | "view_file"
            | "list_directory"
            | "write"
            | "write_file"
            | "edit"
            | "glob"
            | "grep_search"
            | "find_by_name"
    ) || versioned_program(name, "python")
        || versioned_program(name, "node")
}

fn versioned_program(name: &str, prefix: &str) -> bool {
    let Some(version) = name.strip_prefix(prefix) else {
        return false;
    };
    !version.is_empty()
        && version.split('.').all(|component| {
            !component.is_empty() && component.bytes().all(|byte| byte.is_ascii_digit())
        })
}

fn public_subcommand(value: &str) -> bool {
    matches!(
        value,
        "status"
            | "diff"
            | "log"
            | "show"
            | "branch"
            | "tag"
            | "remote"
            | "fetch"
            | "pull"
            | "push"
            | "add"
            | "restore"
            | "checkout"
            | "switch"
            | "commit"
            | "merge"
            | "rebase"
            | "reset"
            | "rev-parse"
            | "ls-files"
            | "config"
            | "worktree"
            | "stash"
            | "describe"
            | "build"
            | "check"
            | "test"
            | "clippy"
            | "fmt"
            | "run"
            | "doc"
            | "metadata"
            | "clean"
            | "update"
            | "tree"
            | "bench"
            | "install"
            | "uninstall"
            | "list"
            | "help"
            | "version"
            | "init"
            | "new"
    )
}

fn public_flag(value: &str) -> bool {
    matches!(
        value,
        "--" | "--help"
            | "--version"
            | "--verbose"
            | "--quiet"
            | "--all"
            | "--all-targets"
            | "--workspace"
            | "--release"
            | "--locked"
            | "--offline"
            | "--frozen"
            | "--check"
            | "--no-deps"
            | "--no-run"
            | "--no-fail-fast"
            | "--lib"
            | "--bins"
            | "--tests"
            | "--examples"
            | "--benches"
            | "--doc"
            | "--short"
            | "--porcelain"
            | "--porcelain=v1"
            | "--porcelain=v2"
            | "--stat"
            | "--name-only"
            | "--name-status"
            | "--oneline"
            | "--decorate"
            | "--graph"
            | "--cached"
            | "--staged"
            | "--no-pager"
            | "--no-color"
            | "--color=never"
            | "--ff-only"
            | "--prune"
            | "--tags"
            | "--force-with-lease"
            | "--dry-run"
            | "--verify"
            | "--no-verify"
            | "--amend"
            | "--no-edit"
            | "--root"
            | "--show-toplevel"
            | "--is-inside-work-tree"
            | "--tracked"
            | "--untracked"
            | "--ignored"
            | "--others"
            | "--exclude-standard"
            | "--type"
            | "-type"
            | "--files"
            | "--hidden"
            | "--follow"
            | "--fixed-strings"
            | "--line-number"
            | "--count"
            | "--recursive"
            | "--parents"
            | "--force"
            | "--interactive"
            | "--preserve-root"
            | "--numeric-owner"
            | "--strip-components"
            | "--foreground"
            | "--preserve-status"
            | "-a"
            | "-A"
            | "-b"
            | "-c"
            | "-C"
            | "-d"
            | "-e"
            | "-f"
            | "-F"
            | "-h"
            | "-i"
            | "-I"
            | "-l"
            | "-L"
            | "-m"
            | "-n"
            | "-N"
            | "-p"
            | "-P"
            | "-q"
            | "-r"
            | "-rf"
            | "-fr"
            | "-R"
            | "-s"
            | "-S"
            | "-t"
            | "-u"
            | "-v"
            | "-w"
            | "-x"
            | "-z"
            | "-0"
    )
}

fn public_constant(value: &str) -> bool {
    matches!(
        value,
        "." | "/"
            | "/dev/null"
            | "Cargo.toml"
            | "Cargo.lock"
            | "README"
            | "README.md"
            | "LICENSE"
            | "LICENSE.md"
            | "rust-toolchain.toml"
            | "HEAD"
            | "origin"
            | "main"
            | "master"
            | "f"
            | "d"
            | "json"
            | "text"
            | "0"
            | "1"
            | "2"
            | "10"
            | "100"
    )
}

fn redirection_is_public(redirection: &Redirection, source: &str) -> bool {
    if redirection.fd.is_some_and(|fd| fd > 2)
        || !literal_word_is_fully_covered(&redirection.target, source)
        || redirection.heredoc.is_some()
    {
        return false;
    }
    match redirection.kind {
        RedirectionKind::Input
        | RedirectionKind::Output
        | RedirectionKind::Append
        | RedirectionKind::ReadWrite
        | RedirectionKind::Clobber
        | RedirectionKind::CombinedOutput
        | RedirectionKind::CombinedAppend => redirection.target.value == "/dev/null",
        RedirectionKind::DuplicateInput | RedirectionKind::DuplicateOutput => {
            matches!(redirection.target.value.as_str(), "0" | "1" | "2" | "-")
        }
        RedirectionKind::Heredoc | RedirectionKind::Herestring => false,
    }
}
