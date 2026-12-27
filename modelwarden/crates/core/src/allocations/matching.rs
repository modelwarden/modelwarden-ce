use std::fmt::Write as _;
use std::path::{Component, Path, PathBuf};

use crate::command_ast::{
    AstError, CommandAst, ExpansionKind, GroupKind, ListOperator, PipeOperator, RedirectionKind,
    ShellWord, Subcommand, parse_command,
};

use super::{AllocationError, AllocationKind, MAX_ALLOCATION_PATTERN_BYTES};

const CANONICAL_PREFIX: &str = "allocation-v1:";

/// Canonicalize an exact command without interpreting argument contents as shell syntax.
///
/// Parsed commands use a length-delimited structural encoding. Syntax outside the bounded AST
/// grammar keeps an opaque trimmed identity; this deliberately creates no equivalence with a
/// supported command. Resource-limit and malformed-input failures remain errors.
pub fn canonicalize_command(command: &str) -> Result<String, AllocationError> {
    validate_input(command)?;
    match parse_command(command) {
        Ok(ast) if ast_has_commands(&ast) => Ok(encode_ast(&ast)),
        Ok(_) => Err(AllocationError::InvalidPattern),
        Err(AstError::UnsupportedSyntax { .. }) => {
            let trimmed = command.trim();
            let mut encoded = String::from(CANONICAL_PREFIX);
            encoded.push_str("opaque;");
            field(&mut encoded, trimmed);
            Ok(encoded)
        }
        Err(error) => Err(map_ast_error(error, AllocationError::InvalidPattern)),
    }
}

/// Validate and canonicalize an allocation pattern.
///
/// Exact patterns share command canonicalization. Template patterns intentionally retain their
/// authored bytes for identity while validation ensures placeholders occupy complete argument
/// words and cannot parameterize an execution engine.
pub fn canonicalize_pattern(
    pattern: &str,
    kind: AllocationKind,
) -> Result<String, AllocationError> {
    validate_input(pattern)?;
    match kind {
        AllocationKind::Exact => canonicalize_command(pattern),
        AllocationKind::Template => {
            let ast = parse_template(pattern)?;
            validate_template(&ast, true)?;
            Ok(pattern.to_owned())
        }
    }
}

/// Test the fixed, non-configurable safety floor used when admitting Allow allocations.
///
/// Template placeholders are treated as whole-word wildcards for structural analysis. The floor
/// is evaluated before the separate non-parameterizable-engine lint so a caller can report the
/// stronger floor result for `python -c {ident}` and similar inputs.
pub fn hard_safety_floor(pattern: &str, kind: AllocationKind) -> Result<bool, AllocationError> {
    validate_input(pattern)?;
    let ast = match parse_command(pattern) {
        Ok(ast) => ast,
        Err(error) => return Err(map_ast_error(error, AllocationError::InvalidPattern)),
    };
    if !ast_has_commands(&ast) {
        return Err(AllocationError::InvalidPattern);
    }
    if kind == AllocationKind::Template {
        validate_template(&ast, false)?;
    }
    Ok(ast_has_floor(&ast))
}

/// Classify whether any executable position uses a non-parameterizable engine.
///
/// This is descriptive metadata only. Template grammar is validated, but the
/// engine lint is deliberately not enforced here so callers can compare a
/// claimed flag with the engine fact before normal admission rejects an unsafe
/// parameterized template.
pub fn is_execution_engine(pattern: &str, kind: AllocationKind) -> Result<bool, AllocationError> {
    validate_input(pattern)?;
    let ast = match kind {
        AllocationKind::Exact => {
            let ast = parse_command(pattern)
                .map_err(|error| map_ast_error(error, AllocationError::InvalidPattern))?;
            if !ast_has_commands(&ast) {
                return Err(AllocationError::InvalidPattern);
            }
            ast
        }
        AllocationKind::Template => {
            let ast = parse_template(pattern)?;
            validate_template(&ast, false)?;
            ast
        }
    };
    let mut found = false;
    walk_template_commands(&ast, &mut |command| {
        found |= nonparameterizable(command);
        Ok(())
    })?;
    Ok(found)
}

/// Match a command against an exact or positional template allocation.
///
/// `{workspace_path}` is a lexical containment check only. It performs no filesystem access and
/// makes no TOCTOU or symlink-resolution claim.
pub fn matches_pattern(
    pattern: &str,
    kind: AllocationKind,
    command: &str,
    workspace_root: &Path,
) -> Result<bool, AllocationError> {
    validate_input(pattern)?;
    validate_input(command)?;
    match kind {
        AllocationKind::Exact => {
            Ok(canonicalize_command(pattern)? == canonicalize_command(command)?)
        }
        AllocationKind::Template => {
            let pattern_ast = parse_template(pattern)?;
            validate_template(&pattern_ast, true)?;
            let command_ast = parse_command(command)
                .map_err(|error| map_ast_error(error, AllocationError::InvalidPattern))?;
            Ok(ast_matches(&pattern_ast, &command_ast, workspace_root))
        }
    }
}

fn validate_input(input: &str) -> Result<(), AllocationError> {
    if input.trim().is_empty() || input.as_bytes().contains(&0) {
        return Err(AllocationError::InvalidPattern);
    }
    if input.len() > MAX_ALLOCATION_PATTERN_BYTES {
        return Err(AllocationError::BoundExceeded);
    }
    Ok(())
}

fn parse_template(pattern: &str) -> Result<CommandAst, AllocationError> {
    let ast = parse_command(pattern)
        .map_err(|error| map_ast_error(error, AllocationError::InvalidTemplate))?;
    ast_has_commands(&ast)
        .then_some(ast)
        .ok_or(AllocationError::InvalidTemplate)
}

fn map_ast_error(error: AstError, otherwise: AllocationError) -> AllocationError {
    match error {
        AstError::InputBytesLimitExceeded
        | AstError::RecursionLimitExceeded
        | AstError::TokenCountExceeded => AllocationError::BoundExceeded,
        _ => otherwise,
    }
}

fn ast_has_commands(ast: &CommandAst) -> bool {
    ast.pipelines
        .iter()
        .any(|pipeline| !pipeline.commands.is_empty())
}

fn encode_ast(ast: &CommandAst) -> String {
    let mut encoded = String::from(CANONICAL_PREFIX);
    encode_ast_into(ast, &mut encoded);
    encoded
}

fn field(output: &mut String, value: &str) {
    let _ = write!(output, "{}:", value.len());
    output.push_str(value);
    output.push(';');
}

fn encode_ast_into(ast: &CommandAst, output: &mut String) {
    output.push_str("A[");
    for (index, pipeline) in ast.pipelines.iter().enumerate() {
        if index > 0 {
            encode_list_operator(ast.operators[index - 1], output);
        }
        output.push_str("P[");
        if pipeline.negated {
            output.push('!');
        }
        for (command_index, command) in pipeline.commands.iter().enumerate() {
            if command_index > 0 {
                match pipeline.operators[command_index - 1] {
                    PipeOperator::Stdout => output.push('|'),
                    PipeOperator::StdoutAndStderr => output.push_str("|&"),
                }
            }
            encode_command(command, output);
        }
        output.push(']');
    }
    if let Some(operator) = ast.trailing_operator {
        output.push('T');
        encode_list_operator(operator, output);
    }
    output.push(']');
}

fn encode_list_operator(operator: ListOperator, output: &mut String) {
    output.push_str(match operator {
        ListOperator::And => "&&",
        ListOperator::Or => "||",
        ListOperator::Sequence => ";",
        ListOperator::Background => "&",
    });
}

fn encode_command(command: &Subcommand, output: &mut String) {
    output.push_str("C[");
    if let Some(group) = &command.group {
        output.push_str(match group.kind {
            GroupKind::Subshell => "G(",
            GroupKind::Brace => "G{",
        });
        encode_ast_into(&group.ast, output);
        output.push(']');
    } else {
        // C-5 & R10-B-1: preserve `sudo`, its flags, and all leading
        // `env_assignments` in canonical identity so an Allow grant for
        // `make test` never matches `sudo make test` or `LD_PRELOAD=... make test`.
        for assignment in &command.env_assignments {
            output.push('E');
            field(output, &assignment.name);
            encode_word(&assignment.value, output);
        }
        let words = raw_words(command);
        for word in words {
            encode_word(word, output);
        }
    }
    for redirection in &command.redirections {
        output.push('R');
        if let Some(fd) = redirection.fd {
            let _ = write!(output, "{fd}");
        }
        output.push(':');
        output.push_str(redirection_tag(redirection.kind));
        encode_word(&redirection.target, output);
        if let Some(heredoc) = &redirection.heredoc {
            output.push_str(if heredoc.is_quoted { "HQ" } else { "HU" });
            output.push(if heredoc.strip_tabs { 'T' } else { 'N' });
            field(output, &heredoc.delimiter);
            field(output, &heredoc.body);
        }
    }
    output.push(']');
}

fn encode_word(word: &ShellWord, output: &mut String) {
    output.push(if word.literal { 'L' } else { 'D' });
    field(output, &word.raw);
    for expansion in &word.expansions {
        output.push_str(match expansion.kind {
            ExpansionKind::CommandSubstitution => "$(",
            ExpansionKind::Backtick => "BT",
            ExpansionKind::ProcessInput => "PI",
            ExpansionKind::ProcessOutput => "PO",
        });
        encode_ast_into(&expansion.ast, output);
    }
}

fn redirection_tag(kind: RedirectionKind) -> &'static str {
    match kind {
        RedirectionKind::Input => "<",
        RedirectionKind::Output => ">",
        RedirectionKind::Append => ">>",
        RedirectionKind::ReadWrite => "<>",
        RedirectionKind::Clobber => ">|",
        RedirectionKind::DuplicateInput => "<&",
        RedirectionKind::DuplicateOutput => ">&",
        RedirectionKind::CombinedOutput => "&>",
        RedirectionKind::CombinedAppend => "&>>",
        RedirectionKind::Heredoc => "<<",
        RedirectionKind::Herestring => "<<<",
    }
}

/// Preserve the literal command word list including wrappers such as `sudo`
/// and its flags so allocation canonicalization and matching never silently
/// cross a privilege boundary (`C-5`).
fn raw_words(command: &Subcommand) -> Vec<&ShellWord> {
    match command.program.as_ref() {
        Some(program) => std::iter::once(program)
            .chain(command.args.iter())
            .collect(),
        None => Vec::new(),
    }
}

fn effective_words(command: &Subcommand) -> Vec<&ShellWord> {
    let Some(program) = command.program.as_ref() else {
        return Vec::new();
    };
    if !program.literal || !basename(&program.value).eq_ignore_ascii_case("sudo") {
        return std::iter::once(program)
            .chain(command.args.iter())
            .collect();
    }
    let Ok(Some(index)) = sudo_payload_index(&command.args) else {
        return std::iter::once(program)
            .chain(command.args.iter())
            .collect();
    };
    command.args[index..].iter().collect()
}

fn sudo_payload_index(args: &[ShellWord]) -> Result<Option<usize>, AmbiguousExecutable> {
    let args: Vec<_> = args.iter().collect();
    sudo_payload_index_refs(&args)
}

fn sudo_payload_index_refs(args: &[&ShellWord]) -> Result<Option<usize>, AmbiguousExecutable> {
    let mut index = 0;
    while index < args.len() {
        let word = args[index];
        if !word.literal {
            return Err(AmbiguousExecutable);
        }
        if word.value == "--" {
            return Ok((index + 1 < args.len()).then_some(index + 1));
        }
        if !word.value.starts_with('-') || word.value == "-" {
            return Ok(Some(index));
        }
        let consumes_value = matches!(
            word.value.as_str(),
            "-u" | "--user"
                | "-g"
                | "--group"
                | "-h"
                | "--host"
                | "-p"
                | "--prompt"
                | "-C"
                | "--chdir"
                | "-R"
                | "--chroot"
                | "-T"
                | "--command-timeout"
        );
        let attached_value = [
            "--user=",
            "--group=",
            "--host=",
            "--prompt=",
            "--chdir=",
            "--chroot=",
            "--command-timeout=",
            "--preserve-env=",
        ]
        .iter()
        .any(|prefix| word.value.starts_with(prefix));
        let no_value = matches!(
            word.value.as_str(),
            "-A" | "--askpass"
                | "-b"
                | "--background"
                | "-B"
                | "--bell"
                | "-E"
                | "--preserve-env"
                | "-H"
                | "--set-home"
                | "-K"
                | "--remove-timestamp"
                | "-k"
                | "--reset-timestamp"
                | "-n"
                | "--non-interactive"
                | "-P"
                | "--preserve-groups"
                | "-S"
                | "--stdin"
        );
        if !consumes_value && !attached_value && !no_value {
            return Err(AmbiguousExecutable);
        }
        index += 1;
        if consumes_value {
            if index >= args.len() || !args[index].literal {
                return Err(AmbiguousExecutable);
            }
            index += 1;
        }
    }
    Ok(None)
}

fn validate_template(ast: &CommandAst, enforce_engine_lint: bool) -> Result<(), AllocationError> {
    let mut has_any_placeholder = false;
    let mut has_nonparameterizable_engine = false;
    walk_template_commands(ast, &mut |command| {
        let effective = effective_words(command);
        if command.group.is_none() && effective.is_empty() {
            return Err(AllocationError::InvalidTemplate);
        }
        for (index, word) in effective.iter().enumerate() {
            match placeholder(word) {
                Some(_) if index == 0 => return Err(AllocationError::InvalidTemplate),
                Some(_) => {
                    has_any_placeholder = true;
                }
                None => {
                    if index == 0 && (!word.literal || contains_placeholder_syntax(&word.raw)) {
                        return Err(AllocationError::InvalidTemplate);
                    }
                    if index > 0
                        && ((!word.literal && !expansion_only_word(word))
                            || (word.literal && contains_placeholder_syntax(&word.raw)))
                    {
                        return Err(AllocationError::InvalidTemplate);
                    }
                }
            }
        }
        for assignment in &command.env_assignments {
            if !assignment.value.literal || contains_placeholder_syntax(&assignment.value.raw) {
                return Err(AllocationError::InvalidTemplate);
            }
        }
        for redirection in &command.redirections {
            if !redirection.target.literal || contains_placeholder_syntax(&redirection.target.raw) {
                return Err(AllocationError::InvalidTemplate);
            }
        }
        if enforce_engine_lint && nonparameterizable(command) {
            has_nonparameterizable_engine = true;
        }
        Ok(())
    })?;
    if enforce_engine_lint && has_any_placeholder && has_nonparameterizable_engine {
        return Err(AllocationError::NonParameterizableEngine);
    }
    Ok(())
}

fn contains_placeholder_syntax(raw: &str) -> bool {
    raw.contains('{') || raw.contains('}')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Placeholder {
    Int,
    Ident,
    WorkspacePath,
}

fn placeholder(word: &ShellWord) -> Option<Placeholder> {
    if !word.literal {
        return None;
    }
    match word.raw.as_str() {
        "{int}" => Some(Placeholder::Int),
        "{ident}" => Some(Placeholder::Ident),
        "{workspace_path}" => Some(Placeholder::WorkspacePath),
        _ => None,
    }
}

fn ast_matches(pattern: &CommandAst, command: &CommandAst, workspace_root: &Path) -> bool {
    pattern.operators == command.operators
        && pattern.trailing_operator == command.trailing_operator
        && pattern.pipelines.len() == command.pipelines.len()
        && pattern
            .pipelines
            .iter()
            .zip(&command.pipelines)
            .all(|(pattern, command)| {
                pattern.negated == command.negated
                    && pattern.operators == command.operators
                    && pattern.commands.len() == command.commands.len()
                    && pattern
                        .commands
                        .iter()
                        .zip(&command.commands)
                        .all(|(pattern, command)| command_matches(pattern, command, workspace_root))
            })
}

fn command_matches(pattern: &Subcommand, command: &Subcommand, workspace_root: &Path) -> bool {
    match (&pattern.group, &command.group) {
        (Some(pattern), Some(command)) => {
            if pattern.kind != command.kind
                || !ast_matches(&pattern.ast, &command.ast, workspace_root)
            {
                return false;
            }
        }
        (None, None) => {
            if pattern.env_assignments.len() != command.env_assignments.len()
                || !pattern
                    .env_assignments
                    .iter()
                    .zip(&command.env_assignments)
                    .all(|(pattern, command)| {
                        pattern.name == command.name && words_equal(&pattern.value, &command.value)
                    })
            {
                return false;
            }
            let pattern_words = raw_words(pattern);
            let command_words = raw_words(command);
            if pattern_words.len() != command_words.len()
                || !pattern_words.iter().zip(command_words).enumerate().all(
                    |(index, (pattern, command))| {
                        index == 0 && words_equal(pattern, command)
                            || index > 0 && word_matches(pattern, command, workspace_root)
                    },
                )
            {
                return false;
            }
        }
        _ => return false,
    }
    pattern.redirections.len() == command.redirections.len()
        && pattern
            .redirections
            .iter()
            .zip(&command.redirections)
            .all(|(pattern, command)| {
                pattern.fd == command.fd
                    && pattern.kind == command.kind
                    && words_equal(&pattern.target, &command.target)
                    && match (&pattern.heredoc, &command.heredoc) {
                        (None, None) => true,
                        (Some(pattern), Some(command)) => {
                            pattern.delimiter == command.delimiter
                                && pattern.is_quoted == command.is_quoted
                                && pattern.strip_tabs == command.strip_tabs
                                && pattern.body == command.body
                        }
                        _ => false,
                    }
            })
}

fn words_equal(left: &ShellWord, right: &ShellWord) -> bool {
    left.literal == right.literal && left.raw == right.raw
}

fn word_matches(pattern: &ShellWord, command: &ShellWord, workspace_root: &Path) -> bool {
    match placeholder(pattern) {
        None if pattern.literal => words_equal(pattern, command),
        None => expansion_word_matches(pattern, command, workspace_root),
        Some(_) if !command.literal => false,
        Some(Placeholder::Int) => {
            !command.value.is_empty() && command.value.bytes().all(|byte| byte.is_ascii_digit())
        }
        Some(Placeholder::Ident) => is_ident(&command.value),
        Some(Placeholder::WorkspacePath) => is_workspace_path(&command.value, workspace_root),
    }
}

fn expansion_only_word(word: &ShellWord) -> bool {
    if word.expansions.is_empty() {
        return false;
    }
    static_fragments(word).is_some_and(|fragments| {
        fragments.iter().all(|fragment| {
            !fragment
                .chars()
                .any(|ch| matches!(ch, '$' | '*' | '?' | '[' | ']' | '{' | '}' | '~'))
        })
    })
}

fn expansion_word_matches(pattern: &ShellWord, command: &ShellWord, workspace_root: &Path) -> bool {
    if pattern.literal || command.literal || pattern.expansions.len() != command.expansions.len() {
        return false;
    }
    let Some(pattern_fragments) = static_fragments(pattern) else {
        return false;
    };
    let Some(command_fragments) = static_fragments(command) else {
        return false;
    };
    pattern_fragments == command_fragments
        && pattern
            .expansions
            .iter()
            .zip(&command.expansions)
            .all(|(pattern, command)| {
                pattern.kind == command.kind
                    && ast_matches(&pattern.ast, &command.ast, workspace_root)
            })
}

fn static_fragments(word: &ShellWord) -> Option<Vec<&str>> {
    let mut fragments = Vec::with_capacity(word.expansions.len() + 1);
    let mut cursor = 0usize;
    for expansion in &word.expansions {
        let start = expansion.span.start.checked_sub(word.span.start)?;
        let end = expansion.span.end.checked_sub(word.span.start)?;
        if start < cursor || end < start || end > word.raw.len() {
            return None;
        }
        fragments.push(word.raw.get(cursor..start)?);
        cursor = end;
    }
    fragments.push(word.raw.get(cursor..)?);
    Some(fragments)
}

fn is_ident(value: &str) -> bool {
    let mut bytes = value.bytes();
    bytes
        .next()
        .is_some_and(|byte| byte == b'_' || byte.is_ascii_alphanumeric())
        && bytes.all(|byte| byte == b'_' || byte == b'-' || byte.is_ascii_alphanumeric())
}

fn is_workspace_path(value: &str, workspace_root: &Path) -> bool {
    let bytes = value.as_bytes();
    let looks_like_call = bytes
        .windows(2)
        .any(|w| (w[0].is_ascii_alphanumeric() || matches!(w[0], b'_' | b'.')) && w[1] == b'(');
    if value.is_empty()
        || value.starts_with('~')
        || value.starts_with('-')
        || value.contains('\0')
        || value.contains("://")
        || looks_like_call
        || value.chars().any(|c| {
            c.is_control() || matches!(c, '"' | '\'' | '`' | ';' | '|' | '&' | '$' | '<' | '>')
        })
    {
        return false;
    }
    let root = lexical_path(workspace_root);
    if !root.is_absolute() {
        return false;
    }
    let value = Path::new(value);
    let candidate = if value.is_absolute() {
        lexical_path(value)
    } else {
        lexical_path(&root.join(value))
    };
    candidate.starts_with(&root)
}

fn lexical_path(path: &Path) -> PathBuf {
    let mut result = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                result.pop();
            }
            other => result.push(other.as_os_str()),
        }
    }
    result
}

fn nonparameterizable(command: &Subcommand) -> bool {
    let words = effective_words(command);
    if wrapper_chain_contains_xargs(&words) {
        return true;
    }
    let program_index = match executable_index(&words) {
        Ok(Some(index)) => index,
        Ok(None) => return false,
        Err(AmbiguousExecutable) => return true,
    };
    let program = words[program_index];
    let head = basename(&program.value).to_ascii_lowercase();
    let args = &words[program_index + 1..];
    if is_python(&head)
        || is_node(&head)
        || is_shell(&head)
        || is_ruby(&head)
        || is_perl(&head)
        || is_php(&head)
        || matches!(
            head.as_str(),
            "pytest"
                | "make"
                | "npm"
                | "npx"
                | "yarn"
                | "pnpm"
                | "xargs"
                | "awk"
                | "gawk"
                | "mawk"
                | "nawk"
                | "eval"
                | "exec"
        )
    {
        return true;
    }
    match head.as_str() {
        "cargo" => args
            .first()
            .is_some_and(|arg| arg.literal && arg.value == "test"),
        "find" => args.iter().any(|arg| {
            arg.literal && matches!(arg.value.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir")
        }),
        "sed" => args.iter().any(|arg| {
            arg.literal
                && (arg.value == "-e"
                    || arg
                        .value
                        .strip_prefix('-')
                        .is_some_and(|flags| flags.contains('e')))
        }),
        _ => false,
    }
}

fn wrapper_chain_contains_xargs(words: &[&ShellWord]) -> bool {
    let mut index = 0;
    loop {
        let Some(program) = words.get(index) else {
            return false;
        };
        if !program.literal {
            return false;
        }
        let wrapper = basename(&program.value).to_ascii_lowercase();
        if wrapper == "xargs" {
            return true;
        }
        let relative = match wrapper.as_str() {
            "env" => env_payload_index(&words[index + 1..]),
            "nohup" => simple_payload_index(&words[index + 1..]),
            "busybox" => busybox_payload_index(&words[index + 1..]),
            "timeout" => timeout_payload_index(&words[index + 1..]),
            "stdbuf" => stdbuf_payload_index(&words[index + 1..]),
            "exec" => exec_payload_index(&words[index + 1..]),
            "sudo" => sudo_payload_index_refs(&words[index + 1..]),
            _ => return false,
        };
        let Ok(Some(relative)) = relative else {
            return false;
        };
        index += relative + 1;
    }
}

fn ast_has_floor(ast: &CommandAst) -> bool {
    let mut found = false;
    let _ = walk_commands(ast, &mut |command| {
        if inline_execution(command) {
            found = true;
        }
        Ok(())
    });
    if found {
        return true;
    }
    ast.pipelines.iter().any(|pipeline| {
        pipeline
            .commands
            .iter()
            .enumerate()
            .skip(1)
            .any(|(_, command)| stdin_execution_sink(command))
            || pipeline.commands.iter().any(command_nested_floor)
    })
}

fn command_nested_floor(command: &Subcommand) -> bool {
    command
        .group
        .as_ref()
        .is_some_and(|group| ast_has_floor(&group.ast))
        || command.embedded_scripts.iter().any(ast_has_floor)
        || command
            .program
            .iter()
            .chain(&command.args)
            .chain(
                command
                    .env_assignments
                    .iter()
                    .map(|assignment| &assignment.value),
            )
            .chain(
                command
                    .redirections
                    .iter()
                    .map(|redirection| &redirection.target),
            )
            .flat_map(|word| &word.expansions)
            .any(|expansion| ast_has_floor(&expansion.ast))
        || command.redirections.iter().any(|redirection| {
            redirection
                .heredoc
                .as_ref()
                .is_some_and(|heredoc| heredoc.embedded_subshells.iter().any(ast_has_floor))
        })
}

fn inline_execution(command: &Subcommand) -> bool {
    let words = effective_words(command);
    let program_index = match executable_index(&words) {
        Ok(Some(index)) => index,
        Ok(None) => return false,
        Err(AmbiguousExecutable) => return true,
    };
    let Some(program) = words.get(program_index) else {
        return false;
    };
    let head = basename(&program.value).to_ascii_lowercase();
    let args = &words[program_index + 1..];
    if head == "eval" {
        return true;
    }
    let inline_engine = is_python(&head)
        || is_node(&head)
        || is_shell(&head)
        || is_ruby(&head)
        || is_perl(&head)
        || is_php(&head);
    if !inline_engine {
        return false;
    }
    let is_ps = family_with_numeric_suffix(&head, "pwsh")
        || family_with_numeric_suffix(&head, "powershell");
    let mut index = 0;
    while let Some(word) = args.get(index) {
        if !word.literal {
            return true;
        }
        let value = word.value.as_str();
        let is_shell_plus_opt = is_shell(&head)
            && value.starts_with('+')
            && value.len() > 1
            && !value.starts_with("++");
        if value == "--" || (!(value.starts_with('-') || is_shell_plus_opt) || value == "-") {
            return false;
        }
        if (is_python(&head) && short_option_contains(value, 'c'))
            || (is_node(&head)
                && (short_option_contains(value, 'e')
                    || short_option_contains(value, 'p')
                    || value == "--eval"
                    || value.starts_with("--eval=")
                    || value == "--print"
                    || value.starts_with("--print=")))
            || ((is_ruby(&head) || is_perl(&head))
                && (short_option_contains(value, 'e')
                    || (is_perl(&head) && short_option_contains(value, 'E'))))
            || (is_php(&head)
                && (short_option_contains(value, 'r')
                    || value == "--run"
                    || value.starts_with("--run=")
                    || short_option_contains(value, 'B')
                    || short_option_contains(value, 'E')
                    || short_option_contains(value, 'F')
                    || short_option_contains(value, 'R')))
            || (is_ps
                && (value.eq_ignore_ascii_case("-command")
                    || value.eq_ignore_ascii_case("-c")
                    || value.eq_ignore_ascii_case("-encodedcommand")
                    || value.eq_ignore_ascii_case("-enc")))
            || (is_shell(&head)
                && (value == "-c"
                    || value == "+o"
                    || value.starts_with("+o")
                    || value
                        .strip_prefix('-')
                        .is_some_and(|flags| !flags.is_empty() && flags.contains('c'))))
        {
            return true;
        }
        let consumes_value = (is_python(&head)
            && matches!(value, "-W" | "-X" | "--check-hash-based-pycs"))
            || (is_node(&head)
                && matches!(
                    value,
                    "-r" | "--require"
                        | "--loader"
                        | "--import"
                        | "--conditions"
                        | "--inspect-port"
                ))
            || (is_ruby(&head)
                && matches!(
                    value,
                    "-I" | "-r"
                        | "-C"
                        | "-E"
                        | "--encoding"
                        | "--external-encoding"
                        | "--internal-encoding"
                        | "-F"
                        | "-K"
                        | "--enable"
                        | "--disable"
                ))
            || (is_perl(&head) && matches!(value, "-I" | "-x" | "-M" | "-m" | "-C" | "-D" | "-F"))
            || (is_php(&head)
                && matches!(
                    value,
                    "-c" | "-d" | "-z" | "--define" | "--ini" | "--php-ini"
                ))
            || (is_shell(&head) && matches!(value, "-o" | "-O" | "+O"))
            || (is_ps
                && (value.eq_ignore_ascii_case("-executionpolicy")
                    || value.eq_ignore_ascii_case("-ep")
                    || value.eq_ignore_ascii_case("-ex")
                    || value.eq_ignore_ascii_case("-workingdirectory")
                    || value.eq_ignore_ascii_case("-wd")
                    || value.eq_ignore_ascii_case("-wo")
                    || value.eq_ignore_ascii_case("-inputformat")
                    || value.eq_ignore_ascii_case("-inp")
                    || value.eq_ignore_ascii_case("-if")
                    || value.eq_ignore_ascii_case("-outputformat")
                    || value.eq_ignore_ascii_case("-of")
                    || value.eq_ignore_ascii_case("-o")
                    || value.eq_ignore_ascii_case("-windowstyle")
                    || value.eq_ignore_ascii_case("-w")
                    || value.eq_ignore_ascii_case("-version")
                    || value.eq_ignore_ascii_case("-settingsfile")
                    || value.eq_ignore_ascii_case("-settings")
                    || value.eq_ignore_ascii_case("-configurationname")));
        index += if consumes_value { 2 } else { 1 };
    }
    false
}

/// Visit authored template structure. Literal `shell -c` scripts are an AST view of the same
/// outer argument and must not be validated a second time: a complete `{ident}` argument becomes
/// a program in that derived view. Explicit command/process substitutions are still traversed.
fn walk_template_commands(
    ast: &CommandAst,
    visitor: &mut impl FnMut(&Subcommand) -> Result<(), AllocationError>,
) -> Result<(), AllocationError> {
    for pipeline in &ast.pipelines {
        for command in &pipeline.commands {
            visitor(command)?;
            if let Some(group) = &command.group {
                walk_template_commands(&group.ast, visitor)?;
            }
            for expansion in command
                .program
                .iter()
                .chain(&command.args)
                .chain(
                    command
                        .env_assignments
                        .iter()
                        .map(|assignment| &assignment.value),
                )
                .chain(
                    command
                        .redirections
                        .iter()
                        .map(|redirection| &redirection.target),
                )
                .flat_map(|word| &word.expansions)
            {
                walk_template_commands(&expansion.ast, visitor)?;
            }
            for heredoc in command
                .redirections
                .iter()
                .filter_map(|redirection| redirection.heredoc.as_ref())
            {
                for embedded in &heredoc.embedded_subshells {
                    walk_template_commands(embedded, visitor)?;
                }
            }
        }
    }
    Ok(())
}

fn stdin_execution_sink(command: &Subcommand) -> bool {
    let words = effective_words(command);
    let program_index = match executable_index(&words) {
        Ok(Some(index)) => index,
        Ok(None) => return false,
        Err(AmbiguousExecutable) => return true,
    };
    let Some(program) = words.get(program_index) else {
        return false;
    };
    let head = basename(&program.value).to_ascii_lowercase();
    is_python(&head)
        || is_node(&head)
        || is_shell(&head)
        || is_perl(&head)
        || is_ruby(&head)
        || is_php(&head)
}

/// Resolve wrappers to the executable word. `Err` means wrapper syntax is dynamic or ambiguous;
/// the floor treats that as unsafe instead of inventing a non-engine head.
#[derive(Debug, Clone, Copy)]
struct AmbiguousExecutable;

fn executable_index(words: &[&ShellWord]) -> Result<Option<usize>, AmbiguousExecutable> {
    let mut index = 0;
    loop {
        let Some(program) = words.get(index) else {
            return Ok(None);
        };
        if !program.literal {
            return Err(AmbiguousExecutable);
        }
        let wrapper = basename(&program.value).to_ascii_lowercase();
        let relative = match wrapper.as_str() {
            "env" => env_payload_index(&words[index + 1..])?,
            "nohup" => simple_payload_index(&words[index + 1..])?,
            "busybox" => busybox_payload_index(&words[index + 1..])?,
            "timeout" => timeout_payload_index(&words[index + 1..])?,
            "stdbuf" => stdbuf_payload_index(&words[index + 1..])?,
            "xargs" => xargs_payload_index(&words[index + 1..])?,
            "exec" => exec_payload_index(&words[index + 1..])?,
            "sudo" => sudo_payload_index_refs(&words[index + 1..])?,
            _ => return Ok(Some(index)),
        };
        let Some(relative) = relative else {
            return Ok(None);
        };
        index += relative + 1;
    }
}

fn env_payload_index(args: &[&ShellWord]) -> Result<Option<usize>, AmbiguousExecutable> {
    let mut index = 0;
    while let Some(word) = args.get(index) {
        if !word.literal {
            return Err(AmbiguousExecutable);
        }
        let value = word.value.as_str();
        if value == "--" {
            return Ok((index + 1 < args.len()).then_some(index + 1));
        }
        if matches!(value, "-S" | "--split-string") || value.starts_with("--split-string=") {
            return Err(AmbiguousExecutable);
        }
        if is_plain_assignment(value) {
            index += 1;
            continue;
        }
        if !value.starts_with('-') || value == "-" {
            return Ok(Some(index));
        }
        let consumes_value = matches!(value, "-u" | "--unset" | "-C" | "--chdir");
        if !matches!(value, "-i" | "--ignore-environment" | "-0" | "--null")
            && !consumes_value
            && !value.starts_with("--unset=")
            && !value.starts_with("--chdir=")
        {
            return Err(AmbiguousExecutable);
        }
        if consumes_value && index + 1 >= args.len() {
            return Err(AmbiguousExecutable);
        }
        index += if consumes_value { 2 } else { 1 };
    }
    Ok(None)
}

fn simple_payload_index(args: &[&ShellWord]) -> Result<Option<usize>, AmbiguousExecutable> {
    let Some(word) = args.first() else {
        return Ok(None);
    };
    if !word.literal {
        return Err(AmbiguousExecutable);
    }
    if word.value == "--" {
        return Ok((args.len() > 1).then_some(1));
    }
    if !word.value.starts_with('-') || word.value == "-" {
        return Ok(Some(0));
    }
    if matches!(word.value.as_str(), "--help" | "--version") {
        return Ok(None);
    }
    Err(AmbiguousExecutable)
}

fn busybox_payload_index(args: &[&ShellWord]) -> Result<Option<usize>, AmbiguousExecutable> {
    let mut saw_separator = false;
    for (index, word) in args.iter().enumerate() {
        if !word.literal {
            return Err(AmbiguousExecutable);
        }
        if word.value == "--" && !saw_separator {
            saw_separator = true;
            continue;
        }
        if !word.value.starts_with('-') || saw_separator {
            return Ok(Some(index));
        }
        if matches!(word.value.as_str(), "--help" | "--list" | "--list-full") {
            return Ok(None);
        }
        return Err(AmbiguousExecutable);
    }
    Ok(None)
}

fn timeout_payload_index(args: &[&ShellWord]) -> Result<Option<usize>, AmbiguousExecutable> {
    let mut index = 0;
    while let Some(word) = args.get(index) {
        if !word.literal {
            return Err(AmbiguousExecutable);
        }
        let value = word.value.as_str();
        if value == "--" {
            index += 1;
            break;
        }
        if !value.starts_with('-') || value == "-" {
            break;
        }
        let consumes_value = matches!(value, "-s" | "--signal" | "-k" | "--kill-after");
        if !consumes_value
            && !matches!(
                value,
                "--foreground" | "--preserve-status" | "-v" | "--verbose"
            )
            && !value.starts_with("--signal=")
            && !value.starts_with("--kill-after=")
        {
            return Err(AmbiguousExecutable);
        }
        if consumes_value && index + 1 >= args.len() {
            return Err(AmbiguousExecutable);
        }
        index += if consumes_value { 2 } else { 1 };
    }
    if index >= args.len() {
        return Ok(None);
    }
    // First non-option is the duration; the following word is the command.
    Ok((index + 1 < args.len()).then_some(index + 1))
}

fn stdbuf_payload_index(args: &[&ShellWord]) -> Result<Option<usize>, AmbiguousExecutable> {
    let mut index = 0;
    while let Some(word) = args.get(index) {
        if !word.literal {
            return Err(AmbiguousExecutable);
        }
        let value = word.value.as_str();
        if value == "--" {
            return Ok((index + 1 < args.len()).then_some(index + 1));
        }
        if !value.starts_with('-') || value == "-" {
            return Ok(Some(index));
        }
        if matches!(
            value,
            "-i" | "--input" | "-o" | "--output" | "-e" | "--error"
        ) {
            if index + 1 >= args.len() {
                return Err(AmbiguousExecutable);
            }
            index += 2;
        } else if value.starts_with("--input=")
            || value.starts_with("--output=")
            || value.starts_with("--error=")
            || (value.len() > 2 && matches!(value.as_bytes()[1], b'i' | b'o' | b'e'))
        {
            index += 1;
        } else {
            return Err(AmbiguousExecutable);
        }
    }
    Ok(None)
}

fn xargs_payload_index(args: &[&ShellWord]) -> Result<Option<usize>, AmbiguousExecutable> {
    let mut index = 0;
    while let Some(word) = args.get(index) {
        if !word.literal {
            return Err(AmbiguousExecutable);
        }
        let value = word.value.as_str();
        if value == "--" {
            return Ok((index + 1 < args.len()).then_some(index + 1));
        }
        if !value.starts_with('-') || value == "-" {
            return Ok(Some(index));
        }
        let consumes_value = matches!(
            value,
            "-E" | "-I"
                | "-L"
                | "-n"
                | "-P"
                | "-s"
                | "--eof"
                | "--replace"
                | "--max-lines"
                | "--max-args"
                | "--max-procs"
                | "--max-chars"
                | "--arg-file"
                | "--delimiter"
        );
        if consumes_value {
            if index + 1 >= args.len() {
                return Err(AmbiguousExecutable);
            }
            index += 2;
        } else if matches!(
            value,
            "-0" | "-r"
                | "-t"
                | "-p"
                | "-x"
                | "--null"
                | "--no-run-if-empty"
                | "--verbose"
                | "--interactive"
                | "--exit"
        ) || [
            "--eof=",
            "--replace=",
            "--max-lines=",
            "--max-args=",
            "--max-procs=",
            "--max-chars=",
            "--arg-file=",
            "--delimiter=",
        ]
        .iter()
        .any(|prefix| value.starts_with(prefix))
            || value
                .strip_prefix('-')
                .filter(|flags| !flags.starts_with('-'))
                .is_some_and(|flags| {
                    (flags.len() > 1
                        && matches!(flags.as_bytes()[0], b'E' | b'I' | b'L' | b'n' | b'P' | b's'))
                        || flags
                            .chars()
                            .all(|flag| matches!(flag, '0' | 'r' | 't' | 'p' | 'x'))
                })
        {
            index += 1;
        } else {
            return Err(AmbiguousExecutable);
        }
    }
    Ok(None)
}

fn exec_payload_index(args: &[&ShellWord]) -> Result<Option<usize>, AmbiguousExecutable> {
    let mut index = 0;
    while let Some(word) = args.get(index) {
        if !word.literal {
            return Err(AmbiguousExecutable);
        }
        let value = word.value.as_str();
        if value == "--" {
            return Ok((index + 1 < args.len()).then_some(index + 1));
        }
        if !value.starts_with('-') || value == "-" {
            return Ok(Some(index));
        }
        if value == "-a" {
            if index + 1 >= args.len() {
                return Err(AmbiguousExecutable);
            }
            index += 2;
        } else if matches!(value, "-c" | "-l" | "-cl" | "-lc") {
            index += 1;
        } else {
            return Err(AmbiguousExecutable);
        }
    }
    Ok(None)
}

fn short_option_contains(value: &str, flag: char) -> bool {
    value
        .strip_prefix('-')
        .filter(|value| !value.starts_with('-'))
        .is_some_and(|value| value.contains(flag))
}

fn is_plain_assignment(value: &str) -> bool {
    let Some((name, _)) = value.split_once('=') else {
        return false;
    };
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|byte| byte == b'_' || byte.is_ascii_alphabetic())
        && bytes.all(|byte| byte == b'_' || byte.is_ascii_alphanumeric())
}

fn is_python(head: &str) -> bool {
    crate::command_facts::is_python_interpreter(head)
}

fn is_ruby(head: &str) -> bool {
    family_with_numeric_suffix(head, "ruby")
}

fn is_perl(head: &str) -> bool {
    family_with_numeric_suffix(head, "perl")
}

fn is_php(head: &str) -> bool {
    family_with_numeric_suffix(head, "php")
}

fn is_node(head: &str) -> bool {
    family_with_numeric_suffix(head, "node") || family_with_numeric_suffix(head, "nodejs")
}

fn is_shell(head: &str) -> bool {
    [
        "sh",
        "bash",
        "dash",
        "zsh",
        "ksh",
        "mksh",
        "csh",
        "fish",
        "tcsh",
        "pwsh",
        "powershell",
    ]
    .iter()
    .any(|family| family_with_numeric_suffix(head, family))
}

fn family_with_numeric_suffix(value: &str, family: &str) -> bool {
    value == family
        || value.strip_prefix(family).is_some_and(|suffix| {
            suffix
                .split('.')
                .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
        })
}

fn basename(value: &str) -> &str {
    // Delegate to the shared canonical program identity helper: strips Zsh
    // leading `=`, POSIX/Windows separators, NTFS trailing dots/spaces/`:ads`,
    // and `.exe`/`.cmd`/`.bat`/`.com` (`H825-01` / `H844`).
    crate::command_facts::wrappers::canonical_program_name_slice(value)
}

fn walk_commands(
    ast: &CommandAst,
    visitor: &mut impl FnMut(&Subcommand) -> Result<(), AllocationError>,
) -> Result<(), AllocationError> {
    for pipeline in &ast.pipelines {
        for command in &pipeline.commands {
            visitor(command)?;
            if let Some(group) = &command.group {
                walk_commands(&group.ast, visitor)?;
            }
            for script in &command.embedded_scripts {
                walk_commands(script, visitor)?;
            }
            for expansion in command
                .program
                .iter()
                .chain(&command.args)
                .chain(
                    command
                        .env_assignments
                        .iter()
                        .map(|assignment| &assignment.value),
                )
                .chain(
                    command
                        .redirections
                        .iter()
                        .map(|redirection| &redirection.target),
                )
                .flat_map(|word| &word.expansions)
            {
                walk_commands(&expansion.ast, visitor)?;
            }
            for heredoc in command
                .redirections
                .iter()
                .filter_map(|redirection| redirection.heredoc.as_ref())
            {
                for embedded in &heredoc.embedded_subshells {
                    walk_commands(embedded, visitor)?;
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod sudo_identity_tests {
    use super::*;

    #[test]
    fn sudo_wrapper_is_not_stripped_from_canonical_identity_or_matching() {
        let plain = canonicalize_command("make test").unwrap();
        let sudo = canonicalize_command("sudo make test").unwrap();
        let sudo_root = canonicalize_command("sudo -u root make test").unwrap();
        assert_ne!(plain, sudo);
        assert_ne!(plain, sudo_root);
        assert_ne!(sudo, sudo_root);

        let root = Path::new("/workspace");
        assert!(matches_pattern("make test", AllocationKind::Exact, "make test", root).unwrap());
        assert!(
            !matches_pattern("make test", AllocationKind::Exact, "sudo make test", root).unwrap()
        );
        assert!(
            !matches_pattern(
                "make test",
                AllocationKind::Exact,
                "sudo -u root make test",
                root
            )
            .unwrap()
        );
        assert!(
            matches_pattern(
                "git status {ident}",
                AllocationKind::Template,
                "git status foo",
                root
            )
            .unwrap()
        );
        assert!(
            !matches_pattern(
                "git status {ident}",
                AllocationKind::Template,
                "sudo git status foo",
                root
            )
            .unwrap()
        );
    }

    #[test]
    fn env_assignments_are_preserved_in_canonical_identity_and_matching() {
        let plain = canonicalize_command("make test").unwrap();
        let with_env = canonicalize_command("LD_PRELOAD=/tmp/evil.so make test").unwrap();
        let other_env = canonicalize_command("FOO=bar make test").unwrap();
        assert_ne!(plain, with_env);
        assert_ne!(plain, other_env);
        assert_ne!(with_env, other_env);

        let root = Path::new("/workspace");
        assert!(
            !matches_pattern(
                "make test",
                AllocationKind::Exact,
                "LD_PRELOAD=/tmp/evil.so make test",
                root
            )
            .unwrap()
        );
        assert!(
            !matches_pattern(
                "git status {ident}",
                AllocationKind::Template,
                "FOO=bar git status foo",
                root
            )
            .unwrap()
        );
        assert!(
            matches_pattern(
                "FOO=bar git status {ident}",
                AllocationKind::Template,
                "FOO=bar git status foo",
                root
            )
            .unwrap()
        );
        assert!(
            !matches_pattern(
                "FOO=bar git status {ident}",
                AllocationKind::Template,
                "FOO=baz git status foo",
                root
            )
            .unwrap()
        );
    }

    #[test]
    fn wave5_r14_c3_c4_c5_windows_exe_workspace_path_and_inline_floors() {
        let root = Path::new("/work/repo");
        assert!(!is_workspace_path("file:///etc/passwd", root));
        assert!(!is_workspace_path("print(123)", root));
        assert!(is_workspace_path("src/main.rs", root));
        for cmd in [
            r"'C:\Python312\python.exe' -c 'print(1)'",
            r"C:\\Python312\\python.exe -c 'print(1)'",
            "C:/Python312/python.exe -c 'print(1)'",
            r"node.exe -e '1'",
            "node -p '1'",
            "ruby -e 'puts 1'",
            "perl -e 'print 1'",
            "php -r 'echo 1;'",
            "pwsh -Command 'Write-Host 1'",
            "bash +o posix -c 'echo hi'",
        ] {
            assert!(
                hard_safety_floor(cmd, AllocationKind::Exact).unwrap(),
                "expected hard_safety_floor hit for: {cmd}"
            );
        }
    }

    #[test]
    fn f1b_interpreter_families_and_zsh_ntfs_command_identity_hit_floor() {
        for cmd in [
            "=python3 -c 'print(1)'",
            "python3.exe. -c 'print(1)'",
            "pypy -c 'print(1)'",
            "pypy3 -c 'print(1)'",
            "pythonw -c 'print(1)'",
            "python3.13t -c 'print(1)'",
            "ruby3.2 -I /tmp -e 'puts 1'",
            "perl5.38 -I /tmp -e 'print 1'",
            "php8.2 -d memory_limit=128M -r 'echo 1;'",
            "php -R 'echo $argn;'",
            "bash +e -c 'id'",
            "bash +O extglob -c 'id'",
            "echo 'print(1)' | pypy3",
            "echo 'print 1' | perl5.38",
            "echo 'puts 1' | ruby3.2",
            "echo '<?php echo 1;' | php8.2",
        ] {
            assert!(
                hard_safety_floor(cmd, AllocationKind::Exact).unwrap(),
                "F1-B expected hard_safety_floor hit for: {cmd}"
            );
        }
    }
}
