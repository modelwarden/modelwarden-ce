use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::{
    AstError, CommandAst, ExpansionKind, GroupKind, ListOperator, MAX_AST_INPUT_BYTES,
    MAX_AST_RECURSION_DEPTH, MAX_AST_TOKENS, RedirectionKind, ShellWord, Span, Subcommand,
};
use crate::command_normalizer::{CommandNormalizer, normalize_program_head};

/// Syntax-error fallback only. Parsed commands receive separate hazard analysis.
/// Expanding this list requires rechecking the benign unparseable corpus.
pub const DANGEROUS_HEADS: &[&str] = &["rm", "dd", "sh"];

const ENV_HAZARDS: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "IFS",
    "BASH_ENV",
    "ENV",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PERL5OPT",
    "RUBYOPT",
    "NODE_OPTIONS",
    "GIT_SSH_COMMAND",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "PATH",
    "CDPATH",
    "SHELLOPTS",
    "BASHOPTS",
];
const NETWORK_HEADS: &[&str] = &[
    "curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "scp", "sftp",
];
const INTERPRETER_HEADS: &[&str] = &[
    "sh", "bash", "dash", "zsh", "ksh", "fish", "python", "python2", "python3", "node", "perl",
    "ruby", "eval", "exec", "source", ".",
];
const FILE_READERS: &[&str] = &[
    "cat", "head", "tail", "grep", "rg", "sed", "awk", "base64", "tar", "zip", "gzip", "openssl",
    "cp", "mv", "dd", "tee", "sort", "cut", "tr", "wc", "less", "more", "read", "source", ".",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TriageOutcome {
    HardDeny,
    EscalateToJudge,
    AskByPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AstHazardVerdict {
    Clean,
    Flagged { reasons: Vec<HazardReason> },
    Blocked { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HazardReason {
    DangerousProgram(String),
    EnvInjection {
        var: String,
        value: String,
    },
    SensitivePathAccess {
        path: String,
        sink: TaintSink,
    },
    NetworkExfiltrationSink {
        sink: String,
    },
    CwdEscapedWorkspace(String),
    /// A program-position expansion cannot be resolved without execution.
    DynamicProgram {
        span: Span,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TaintSink {
    RedirectionFile(String),
    ProcessSubstitutionOutput(String),
    PipedCommand(String),
    EnvVarExport(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedHead {
    pub span: Span,
    pub raw: String,
    pub normalized: String,
    pub statically_resolved: bool,
}

/// This is a fallback decision, never a pipeline FinalAction. The caller must
/// supply de-obfuscated *head* tokens, not every word in a command. Wrapper heads
/// remain wrappers: `sudo rm` must supply `sudo`, not `rm`, to this fallback.
pub fn triage_unparseable_syntax(
    deobfuscated_heads: &[String],
    raw_command: &str,
    error: &AstError,
    unparseable_action_deny: bool,
) -> TriageOutcome {
    if raw_command.len() > MAX_AST_INPUT_BYTES
        || deobfuscated_heads.len() > MAX_AST_TOKENS
        || deobfuscated_heads
            .iter()
            .map(String::len)
            .try_fold(0usize, |total, len| total.checked_add(len))
            .is_none_or(|total| total > MAX_AST_INPUT_BYTES)
        || matches!(
            error,
            AstError::InputBytesLimitExceeded
                | AstError::RecursionLimitExceeded
                | AstError::TokenCountExceeded
        )
        || deobfuscated_heads
            .iter()
            .any(|head| DANGEROUS_HEADS.contains(&normalize_program_head(head).as_str()))
    {
        TriageOutcome::HardDeny
    } else if unparseable_action_deny {
        TriageOutcome::AskByPolicy
    } else {
        TriageOutcome::EscalateToJudge
    }
}

pub(super) fn is_fd_dup_target(target: &str) -> bool {
    target == "-" || (!target.is_empty() && target.bytes().all(|byte| byte.is_ascii_digit()))
}

pub(super) fn normalize_shell_head(value: &str) -> String {
    let base = value.rsplit(['/', '\\']).next().unwrap_or(value);
    let normalized = CommandNormalizer::new().normalize(base).normalized;
    normalize_program_head(&normalized)
}

fn normalize_head(word: &ShellWord) -> NormalizedHead {
    // Never normalize/reparse argument text as shell syntax. This lexical
    // projection is for hazard matching only; it does not replace raw input,
    // its AST, or the separately versioned allocation canonicalization/identity.
    NormalizedHead {
        span: word.span,
        raw: word.raw.clone(),
        normalized: normalize_shell_head(&word.value),
        statically_resolved: word.literal,
    }
}

/// Preserve lexical positions and arguments while de-obfuscating command heads.
/// Unlike the legacy whole-text normalizer, this cannot turn a quoted pipe in
/// an argument into a command boundary. Reject manually constructed oversized
/// trees too; public/serialized types are not proof of parser admission.
pub fn normalized_command_heads(ast: &CommandAst) -> Result<Vec<NormalizedHead>, AstError> {
    let mut result = Vec::new();
    let mut stack = vec![(ast, 0)];
    let mut budget = AnalysisBudget::default();
    while let Some((ast, depth)) = stack.pop() {
        budget.visit(ast, depth)?;
        for pipeline in &ast.pipelines {
            for command in &pipeline.commands {
                budget.charge()?;
                for word in command_words(command) {
                    budget.word(word)?;
                }
                if let Some(program) = &command.program {
                    result.push(normalize_head(program));
                }
                if let Some(group) = &command.group {
                    stack.push((&group.ast, depth + 1));
                }
                stack.extend(command.embedded_scripts.iter().map(|ast| (ast, depth + 1)));
                for word in command_words(command) {
                    stack.extend(word.expansions.iter().map(|exp| (&*exp.ast, depth + 1)));
                }
                for redirection in &command.redirections {
                    if let Some(heredoc) = &redirection.heredoc {
                        stack.extend(
                            heredoc
                                .embedded_subshells
                                .iter()
                                .map(|ast| (ast, depth + 1)),
                        );
                    }
                }
                if stack.len() > MAX_AST_TOKENS * 8 {
                    return Err(AstError::TokenCountExceeded);
                }
            }
        }
    }
    result.sort_by_key(|head| (head.span.start, head.span.end));
    Ok(result)
}

fn command_words(command: &Subcommand) -> impl Iterator<Item = &ShellWord> {
    command
        .program
        .iter()
        .chain(command.args.iter())
        .chain(command.env_assignments.iter().map(|env| &env.value))
        .chain(command.redirections.iter().map(|redir| &redir.target))
}

#[derive(Default)]
struct AnalysisBudget {
    nodes: usize,
    bytes: usize,
}

impl AnalysisBudget {
    fn charge(&mut self) -> Result<(), AstError> {
        self.nodes += 1;
        if self.nodes > MAX_AST_TOKENS * 8 {
            Err(AstError::TokenCountExceeded)
        } else {
            Ok(())
        }
    }

    fn visit(&mut self, ast: &CommandAst, depth: usize) -> Result<(), AstError> {
        if depth > MAX_AST_RECURSION_DEPTH {
            return Err(AstError::RecursionLimitExceeded);
        }
        if ast.raw.len() > MAX_AST_INPUT_BYTES {
            return Err(AstError::InputBytesLimitExceeded);
        }
        if ast.pipelines.len() > MAX_AST_TOKENS || ast.operators.len() > MAX_AST_TOKENS {
            return Err(AstError::TokenCountExceeded);
        }
        if ast.operators.len() != ast.pipelines.len().saturating_sub(1) {
            return Err(AstError::UnsupportedSyntax { span: ast.span });
        }
        for pipeline in &ast.pipelines {
            self.charge()?;
            if pipeline.commands.len() > MAX_AST_TOKENS || pipeline.operators.len() > MAX_AST_TOKENS
            {
                return Err(AstError::TokenCountExceeded);
            }
            if pipeline.commands.is_empty()
                || pipeline.operators.len() != pipeline.commands.len() - 1
            {
                return Err(AstError::UnsupportedSyntax {
                    span: pipeline.span,
                });
            }
        }
        self.charge_bytes(ast.raw.len())?;
        self.charge()
    }

    fn word(&mut self, word: &ShellWord) -> Result<(), AstError> {
        if word.raw.len().max(word.value.len()) > MAX_AST_INPUT_BYTES {
            return Err(AstError::InputBytesLimitExceeded);
        }
        if word.expansions.len() > MAX_AST_TOKENS {
            return Err(AstError::TokenCountExceeded);
        }
        self.charge_bytes(word.raw.len().saturating_add(word.value.len()))?;
        self.charge()
    }

    fn charge_bytes(&mut self, bytes: usize) -> Result<(), AstError> {
        self.bytes = self.bytes.saturating_add(bytes);
        if self.bytes > MAX_AST_INPUT_BYTES * (MAX_AST_RECURSION_DEPTH + 1) * 4 {
            Err(AstError::InputBytesLimitExceeded)
        } else {
            Ok(())
        }
    }
}

#[derive(Clone)]
struct Scope {
    cwd: Option<PathBuf>,
    tainted_env: BTreeSet<String>,
}

struct Scanner {
    workspace: PathBuf,
    reasons: Vec<HazardReason>,
    budget: AnalysisBudget,
}

/// Conservative lexical flow analysis. No filesystem, aliases, environment or
/// network is consulted. Reasons and ASTs retain command data: consumers must
/// apply their existing redaction before audit/display/export.
///
/// Child substitutions/subshells cannot change outer CWD; brace groups can.
/// A final pipeline element may run in the parent under shell `lastpipe` options,
/// so a directory change there conservatively makes subsequent CWD unresolved.
/// `cd ~`, `cd -`, bare/dynamic `cd` are unresolved, and
/// relative paths after them remain tainted. Conditional lists conservatively
/// retain possible effects, rather than assuming every command succeeds.
pub fn scan_hazards(ast: &mut CommandAst, workspace_root: &Path) -> AstHazardVerdict {
    if !workspace_root.is_absolute() {
        return AstHazardVerdict::Blocked {
            reason: "Shell analysis requires an absolute workspace root".into(),
        };
    }
    let workspace = lexical_path(workspace_root);
    let mut scope = Scope {
        cwd: Some(workspace.clone()),
        tainted_env: BTreeSet::new(),
    };
    let mut scanner = Scanner {
        workspace,
        reasons: Vec::new(),
        budget: AnalysisBudget::default(),
    };
    if let Err(error) = scanner.ast(ast, &mut scope, false, 0) {
        return AstHazardVerdict::Blocked {
            reason: match error {
                AstError::InputBytesLimitExceeded
                | AstError::TokenCountExceeded
                | AstError::RecursionLimitExceeded => "Shell analysis resource limit exceeded",
                _ => "Shell analysis received an invalid syntax tree",
            }
            .into(),
        };
    }
    if scanner.reasons.is_empty() {
        AstHazardVerdict::Clean
    } else {
        AstHazardVerdict::Flagged {
            reasons: scanner.reasons,
        }
    }
}

impl Scanner {
    fn reason(&mut self, reason: HazardReason) {
        if !self.reasons.contains(&reason) {
            self.reasons.push(reason);
        }
    }

    /// Returns whether output may contain sensitive data.
    fn ast(
        &mut self,
        ast: &mut CommandAst,
        scope: &mut Scope,
        input: bool,
        depth: usize,
    ) -> Result<bool, AstError> {
        self.budget.visit(ast, depth)?;
        ast.cwd_tainted_outside_workspace = false;
        let mut any_output = false;
        let mut background_flags = vec![false; ast.pipelines.len()];
        let mut background = ast.trailing_operator == Some(ListOperator::Background);
        for index in (0..ast.pipelines.len()).rev() {
            if let Some(operator) = ast.operators.get(index)
                && !matches!(operator, ListOperator::And | ListOperator::Or)
            {
                background = *operator == ListOperator::Background;
            }
            background_flags[index] = background;
        }
        let mut job_scope = scope.clone();
        for (pipeline_index, pipeline) in ast.pipelines.iter_mut().enumerate() {
            let background = background_flags[pipeline_index];
            if pipeline_index == 0
                || !matches!(
                    ast.operators[pipeline_index - 1],
                    ListOperator::And | ListOperator::Or
                )
            {
                job_scope = scope.clone();
            }
            let pipeline_scope = if background {
                &mut job_scope
            } else {
                &mut *scope
            };
            let shared_scope = pipeline.commands.len() == 1;
            let last_index = pipeline.commands.len().saturating_sub(1);
            let mut piped = input;
            for (index, command) in pipeline.commands.iter_mut().enumerate() {
                let prior_cwd = pipeline_scope.cwd.clone();
                let mut child = pipeline_scope.clone();
                let active_scope = if shared_scope {
                    &mut *pipeline_scope
                } else {
                    &mut child
                };
                piped = self.command(command, active_scope, piped, index > 0, depth)?;
                if shared_scope && !background && self.outside(active_scope) {
                    ast.cwd_tainted_outside_workspace = true;
                }
                if !shared_scope && index == last_index && child.cwd != prior_cwd {
                    pipeline_scope.cwd = None;
                    ast.cwd_tainted_outside_workspace |= !background;
                    self.reason(HazardReason::CwdEscapedWorkspace(
                        "directory change in a final pipeline element".into(),
                    ));
                }
                if !shared_scope && index == last_index {
                    pipeline_scope.tainted_env.extend(child.tainted_env);
                }
            }
            any_output |= piped;
        }
        Ok(any_output)
    }

    fn outside(&self, scope: &Scope) -> bool {
        scope
            .cwd
            .as_ref()
            .is_none_or(|cwd| !cwd.starts_with(&self.workspace))
    }

    fn word(
        &mut self,
        word: &mut ShellWord,
        scope: &Scope,
        depth: usize,
    ) -> Result<bool, AstError> {
        self.budget.word(word)?;
        let mut tainted =
            !word.literal && references_tainted_variable(&word.value, &scope.tainted_env);
        for expansion in &mut word.expansions {
            if expansion.kind == ExpansionKind::ProcessOutput {
                continue;
            }
            let mut child = scope.clone();
            let output = self.ast(&mut expansion.ast, &mut child, false, depth + 1)?;
            tainted |= output;
        }
        Ok(tainted)
    }

    fn sensitive_path(&self, word: &ShellWord, scope: &Scope) -> Option<String> {
        // Program semantics decide whether a word is a file operand. Strip only
        // explicit file-reference prefixes used by upload/assignment operands.
        let mut value = word.value.as_str();
        if let Some((option, operand)) = value.split_once('=')
            && [
                "if",
                "--data",
                "--data-binary",
                "--upload-file",
                "--post-file",
            ]
            .contains(&option)
        {
            value = operand;
        }
        value = value.strip_prefix("-d@").unwrap_or(value);
        value = value.strip_prefix('@').unwrap_or(value);
        let path = Path::new(value);
        let resolved = if path.is_absolute() {
            lexical_path(path)
        } else if let Some(cwd) = &scope.cwd {
            lexical_path(&cwd.join(path))
        } else {
            path.to_path_buf()
        };
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let sensitive_name = name == ".env"
            || name.starts_with(".env.")
            || matches!(
                name.as_str(),
                "id_rsa"
                    | "id_ed25519"
                    | "id_ecdsa"
                    | ".netrc"
                    | ".npmrc"
                    | ".pypirc"
                    | "credentials"
                    | "credentials.json"
            );
        let sensitive_components = resolved.components().any(|component| {
            matches!(
                component,
                Component::Normal(name)
                    if name.to_str().is_some_and(|s| matches!(
                        s.to_ascii_lowercase().as_str(),
                        ".ssh" | ".aws" | ".kube" | ".gnupg"
                    ))
            )
        });
        let resolved_lower = resolved.to_string_lossy().to_ascii_lowercase();
        let sensitive_resolved = ["/etc/passwd", "/etc/shadow", "/etc/gshadow"]
            .iter()
            .any(|p| resolved_lower == *p);
        (sensitive_name || sensitive_components || sensitive_resolved)
            .then(|| resolved.to_string_lossy().into_owned())
    }

    fn command(
        &mut self,
        command: &mut Subcommand,
        scope: &mut Scope,
        input: bool,
        from_pipe: bool,
        depth: usize,
    ) -> Result<bool, AstError> {
        self.budget.charge()?;
        for word in command_words(command) {
            self.budget.word(word)?;
        }
        let mut command_scope = scope.clone();
        let head = command.program.as_ref().map(normalize_head);
        let program = head
            .as_ref()
            .map(|head| head.normalized.as_str())
            .unwrap_or("")
            .to_owned();
        if let Some(head) = &head
            && !head.statically_resolved
        {
            self.reason(HazardReason::DynamicProgram { span: head.span });
        }
        if ["rm", "dd", "mkfs", "shred", "fdisk"].contains(&program.as_str())
            || NETWORK_HEADS.contains(&program.as_str())
        {
            self.reason(HazardReason::DangerousProgram(program.clone()));
        }
        let mut data = input;
        for assignment in &mut command.env_assignments {
            let tainted = self.word(&mut assignment.value, &command_scope, depth)?;
            self.env_hazard(&assignment.name, &assignment.value.value);
            if tainted {
                command_scope.tainted_env.insert(assignment.name.clone());
                self.reason(HazardReason::SensitivePathAccess {
                    path: "command substitution".into(),
                    sink: TaintSink::EnvVarExport(assignment.name.clone()),
                });
            }
            if assignment.name == "CDPATH" {
                command_scope.cwd = None;
            }
        }
        if command.program.is_none() && command.group.is_none() {
            *scope = command_scope.clone();
        }
        let is_reader =
            FILE_READERS.contains(&program.as_str()) || NETWORK_HEADS.contains(&program.as_str());
        for argument in &command.args {
            if is_reader && let Some(path) = self.sensitive_path(argument, &command_scope) {
                data = true;
                self.reason(HazardReason::SensitivePathAccess {
                    path,
                    sink: TaintSink::PipedCommand(program.clone()),
                });
            }
        }
        for redirection in &command.redirections {
            let is_input_redir = matches!(
                redirection.kind,
                RedirectionKind::Input | RedirectionKind::ReadWrite
            ) || (redirection.kind == RedirectionKind::DuplicateInput
                && !is_fd_dup_target(&redirection.target.value));
            if is_input_redir
                && let Some(path) = self.sensitive_path(&redirection.target, &command_scope)
            {
                data = true;
                self.reason(HazardReason::SensitivePathAccess {
                    path,
                    sink: TaintSink::PipedCommand(program.clone()),
                });
            }
        }
        if let Some(word) = &mut command.program {
            data |= self.word(word, &command_scope, depth)?;
        }
        for word in &mut command.args {
            let tainted = self.word(word, &command_scope, depth)?;
            data |= tainted;
            if (program == "export" || program == "env")
                && let Some((name, value)) = word.value.split_once('=')
            {
                self.env_hazard(name, value);
                if tainted {
                    command_scope.tainted_env.insert(name.to_owned());
                    if program == "export" {
                        scope.tainted_env.insert(name.to_owned());
                    }
                    self.reason(HazardReason::SensitivePathAccess {
                        path: "command substitution".into(),
                        sink: TaintSink::EnvVarExport(name.to_owned()),
                    });
                }
            }
        }
        for redirection in &mut command.redirections {
            data |= self.word(&mut redirection.target, &command_scope, depth)?;
            if let Some(heredoc) = &mut redirection.heredoc {
                if heredoc.body.len() > MAX_AST_INPUT_BYTES {
                    return Err(AstError::InputBytesLimitExceeded);
                }
                self.budget.charge_bytes(heredoc.body.len())?;
                if !heredoc.is_quoted {
                    data |= references_tainted_variable(&heredoc.body, &command_scope.tainted_env);
                    for nested in &mut heredoc.embedded_subshells {
                        let mut child = command_scope.clone();
                        data |= self.ast(nested, &mut child, false, depth + 1)?;
                    }
                }
            }
        }
        if let Some(group) = &mut command.group {
            if group.kind == GroupKind::Brace {
                data |= self.ast(&mut group.ast, scope, data, depth + 1)?;
            } else {
                data |= self.ast(&mut group.ast, &mut command_scope, data, depth + 1)?;
            }
        }
        for script in &mut command.embedded_scripts {
            let mut child = command_scope.clone();
            data |= self.ast(script, &mut child, data, depth + 1)?;
        }
        if program == "read" && data {
            for argument in &command.args {
                if is_variable_name(&argument.value) {
                    scope.tainted_env.insert(argument.value.clone());
                }
            }
        }
        for word in command
            .program
            .iter_mut()
            .chain(command.args.iter_mut())
            .chain(command.env_assignments.iter_mut().map(|env| &mut env.value))
            .chain(
                command
                    .redirections
                    .iter_mut()
                    .map(|redir| &mut redir.target),
            )
        {
            self.output_substitutions(word, &command_scope, data, depth)?;
        }
        for redirection in &command.redirections {
            let is_output_redir = matches!(
                redirection.kind,
                RedirectionKind::Output
                    | RedirectionKind::Append
                    | RedirectionKind::CombinedOutput
                    | RedirectionKind::CombinedAppend
                    | RedirectionKind::Clobber
                    | RedirectionKind::ReadWrite
            ) || (redirection.kind == RedirectionKind::DuplicateOutput
                && !is_fd_dup_target(&redirection.target.value));
            if data && is_output_redir {
                self.reason(HazardReason::SensitivePathAccess {
                    path: "sensitive command output".into(),
                    sink: TaintSink::RedirectionFile(redirection.target.value.clone()),
                });
            }
        }
        if data && NETWORK_HEADS.contains(&program.as_str()) {
            self.reason(HazardReason::NetworkExfiltrationSink {
                sink: program.clone(),
            });
        }
        if INTERPRETER_HEADS.contains(&program.as_str())
            && (data || from_pipe || has_inline_execution(command, &program))
        {
            self.reason(HazardReason::DangerousProgram(program.clone()));
        }
        if program == "cd" {
            let target = command.args.iter().find(|arg| arg.value != "--");
            scope.cwd = target.and_then(|target| {
                if !target.literal
                    || target.value == "-"
                    || target.value.starts_with('~')
                    || target.value.starts_with('-')
                {
                    return None;
                }
                let target_path = Path::new(&target.value);
                if target_path.is_absolute() {
                    Some(lexical_path(target_path))
                } else {
                    command_scope
                        .cwd
                        .as_ref()
                        .map(|cwd| lexical_path(&cwd.join(target_path)))
                }
            });
            if self.outside(scope) {
                self.reason(HazardReason::CwdEscapedWorkspace(
                    scope
                        .cwd
                        .as_ref()
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "unresolved directory".into()),
                ));
            }
        }
        // A pipeline can carry data through utilities whose full semantics are
        // unavailable here. Preserve taint conservatively across such stages.
        Ok(data)
    }

    fn env_hazard(&mut self, name: &str, value: &str) {
        let upper = name.to_ascii_uppercase();
        if ENV_HAZARDS.contains(&upper.as_str()) {
            self.reason(HazardReason::EnvInjection {
                var: name.to_owned(),
                value: value.to_owned(),
            });
        }
    }

    fn output_substitutions(
        &mut self,
        word: &mut ShellWord,
        scope: &Scope,
        data: bool,
        depth: usize,
    ) -> Result<(), AstError> {
        for expansion in &mut word.expansions {
            if expansion.kind != ExpansionKind::ProcessOutput {
                continue;
            }
            let mut child = scope.clone();
            self.ast(&mut expansion.ast, &mut child, data, depth + 1)?;
            if data {
                self.reason(HazardReason::SensitivePathAccess {
                    path: "sensitive command output".into(),
                    sink: TaintSink::ProcessSubstitutionOutput(expansion.ast.raw.clone()),
                });
            }
            for head in normalized_command_heads(&expansion.ast)? {
                if NETWORK_HEADS.contains(&head.normalized.as_str()) {
                    self.reason(HazardReason::NetworkExfiltrationSink {
                        sink: head.normalized,
                    });
                }
            }
        }
        Ok(())
    }
}

fn is_variable_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c == '_' || c.is_ascii_alphabetic())
        && chars.all(|c| c == '_' || c.is_ascii_alphanumeric())
}

fn has_inline_execution(command: &Subcommand, program: &str) -> bool {
    if !command.embedded_scripts.is_empty() || matches!(program, "eval" | "exec" | "source" | ".") {
        return true;
    }
    command
        .args
        .iter()
        .take_while(|word| word.value != "--")
        .any(|word| {
            word.literal
                && match program {
                    "python" | "python2" | "python3" => word.value == "-c",
                    "node" => matches!(word.value.as_str(), "-e" | "--eval"),
                    "perl" | "ruby" => word.value == "-e",
                    _ => false,
                }
        })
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

fn references_tainted_variable(text: &str, names: &BTreeSet<String>) -> bool {
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\' {
            index = (index + 2).min(bytes.len());
            continue;
        }
        if bytes[index] != b'$' {
            index += 1;
            continue;
        }
        index += 1;
        if bytes.get(index) == Some(&b'{') {
            index += 1;
        }
        let start = index;
        while bytes
            .get(index)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        {
            index += 1;
        }
        if names.contains(&text[start..index]) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod a1_a3_a6_tests {
    use super::*;
    use crate::command_ast::parse_command;

    #[test]
    fn case_and_exe_heads_sensitive_paths_and_env_hazards_match() {
        let mut ast = parse_command("CAT .ENV").unwrap();
        let verdict = scan_hazards(&mut ast, Path::new("/work"));
        assert!(
            matches!(verdict, AstHazardVerdict::Flagged { ref reasons } if reasons.iter().any(|r| matches!(r, HazardReason::SensitivePathAccess { .. }))),
            "expected sensitive path access for CAT .ENV, got {verdict:?}"
        );

        let mut exe_ast = parse_command(r"'C:\Tools\RM.EXE' file").unwrap();
        let exe_verdict = scan_hazards(&mut exe_ast, Path::new("/work"));
        assert!(
            matches!(exe_verdict, AstHazardVerdict::Flagged { ref reasons } if reasons.iter().any(|r| matches!(r, HazardReason::DangerousProgram(p) if p == "rm"))),
            "expected dangerous_program:rm for RM.EXE, got {exe_verdict:?}"
        );

        let mut env_ast = parse_command("Path=/tmp echo ok").unwrap();
        let env_verdict = scan_hazards(&mut env_ast, Path::new("/work"));
        assert!(
            matches!(env_verdict, AstHazardVerdict::Flagged { ref reasons } if reasons.iter().any(|r| matches!(r, HazardReason::EnvInjection { var, .. } if var == "Path"))),
            "expected env injection for Path=, got {env_verdict:?}"
        );

        assert_eq!(
            triage_unparseable_syntax(
                &["RM.EXE".to_string()],
                "RM.EXE",
                &AstError::UnexpectedEnd { offset: 0 },
                false
            ),
            TriageOutcome::HardDeny
        );
    }

    #[test]
    fn duplicate_output_non_fd_target_is_checked_as_sink() {
        let mut ast = parse_command("cat .env 2>&out.txt").unwrap();
        let verdict = scan_hazards(&mut ast, Path::new("/work"));
        assert!(
            matches!(verdict, AstHazardVerdict::Flagged { ref reasons } if reasons.iter().any(|r| matches!(r, HazardReason::SensitivePathAccess { sink: TaintSink::RedirectionFile(t), .. } if t == "out.txt"))),
            "expected RedirectionFile sink for 2>&out.txt, got {verdict:?}"
        );

        let mut fd_ast = parse_command("cat .env 2>&1").unwrap();
        let fd_verdict = scan_hazards(&mut fd_ast, Path::new("/work"));
        assert!(
            !matches!(fd_verdict, AstHazardVerdict::Flagged { ref reasons } if reasons.iter().any(|r| matches!(r, HazardReason::SensitivePathAccess { sink: TaintSink::RedirectionFile(_), .. }))),
            "2>&1 must not be treated as a RedirectionFile sink: {fd_verdict:?}"
        );
    }
}
