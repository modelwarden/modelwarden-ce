//! Bounded, non-executing shell syntax and safety analysis.
//!
//! This library does not decide pipeline actions, read configuration, resolve
//! environment variables, inspect the filesystem, or execute shell input. Source
//! spans are UTF-8 byte offsets into the original root input, including nested
//! syntax. A successful parse is not a safety verdict.

use serde::{Deserialize, Serialize};

mod analysis;
mod breakdown;
mod parser;

pub use analysis::{
    AstHazardVerdict, DANGEROUS_HEADS, HazardReason, NormalizedHead, TaintSink, TriageOutcome,
    normalized_command_heads, scan_hazards, triage_unparseable_syntax,
};
pub use breakdown::{
    CommandBreakdown, CommandPartVerdict, MAX_BREAKDOWN_PARTS, MAX_PART_SNIPPET_BYTES,
    build_command_breakdown, build_tool_call_command_breakdown,
};
pub use parser::parse_command;

pub const MAX_AST_INPUT_BYTES: usize = 64 * 1024;
pub const MAX_AST_RECURSION_DEPTH: usize = 16;
pub const MAX_AST_TOKENS: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AstError {
    InputBytesLimitExceeded,
    RecursionLimitExceeded,
    TokenCountExceeded,
    UnexpectedToken { span: Span },
    UnexpectedEnd { offset: usize },
    UnterminatedQuote { offset: usize },
    UnterminatedHeredoc { offset: usize },
    UnsupportedSyntax { span: Span },
    InvalidFileDescriptor { span: Span },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandAst {
    pub span: Span,
    pub raw: String,
    pub pipelines: Vec<Pipeline>,
    /// One separator between adjacent pipelines; an optional trailing separator
    /// is retained separately so background execution is never silently lost.
    pub operators: Vec<ListOperator>,
    pub trailing_operator: Option<ListOperator>,
    /// Set by `scan_hazards`, which receives an explicit workspace root.
    pub cwd_tainted_outside_workspace: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pipeline {
    pub span: Span,
    pub commands: Vec<Subcommand>,
    pub operators: Vec<PipeOperator>,
    pub negated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ListOperator {
    And,
    Or,
    Sequence,
    Background,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PipeOperator {
    Stdout,
    StdoutAndStderr,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subcommand {
    pub span: Span,
    pub raw: String,
    pub env_assignments: Vec<EnvAssignment>,
    pub program: Option<ShellWord>,
    pub args: Vec<ShellWord>,
    pub redirections: Vec<Redirection>,
    pub group: Option<CommandGroup>,
    /// Literal shell `-c` scripts, parsed under the same global resource budget.
    pub embedded_scripts: Vec<CommandAst>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandGroup {
    pub kind: GroupKind,
    pub ast: Box<CommandAst>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupKind {
    Subshell,
    Brace,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellWord {
    pub span: Span,
    pub raw: String,
    /// Quote removal/backslash decoding only. Dynamic expansion stays verbatim.
    pub value: String,
    /// False for parameter, glob, tilde, arithmetic or command expansion.
    pub literal: bool,
    pub expansions: Vec<WordExpansion>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WordExpansion {
    pub span: Span,
    pub kind: ExpansionKind,
    pub ast: Box<CommandAst>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExpansionKind {
    CommandSubstitution,
    Backtick,
    ProcessInput,
    ProcessOutput,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvAssignment {
    pub span: Span,
    pub name: String,
    pub value: ShellWord,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Redirection {
    pub span: Span,
    pub fd: Option<u32>,
    pub kind: RedirectionKind,
    pub target: ShellWord,
    pub heredoc: Option<Heredoc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RedirectionKind {
    Input,
    Output,
    Append,
    ReadWrite,
    Clobber,
    DuplicateInput,
    DuplicateOutput,
    CombinedOutput,
    CombinedAppend,
    Heredoc,
    Herestring,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Heredoc {
    pub delimiter: String,
    pub is_quoted: bool,
    pub strip_tabs: bool,
    pub span: Span,
    pub body: String,
    pub embedded_subshells: Vec<CommandAst>,
    /// Spans of following commands in the owning pipeline; no duplicate ASTs.
    pub trailing_pipeline: Vec<Span>,
}
