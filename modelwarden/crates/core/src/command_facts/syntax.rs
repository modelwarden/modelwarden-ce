//! Tolerant shell syntax for command facts (shared-command-parser D1, D2, D10).
//!
//! This parser started as a retargeted copy of the strict
//! `command_ast::parse_command` and keeps its token and word rules, so on
//! every input the strict parser accepts both produce the same simple
//! commands. Where the strict parser stops with an error, this one records a
//! located [`SyntaxGap`] and resumes at the next safe boundary at the same
//! depth; words inside a gap never become commands.
//!
//! Beyond the strict grammar it accepts forms whose contents are data (D2):
//! `$'…'`, `${…}` operators, `$((…))`, brace expansion, `[[ … ]]`, `(( … ))`,
//! array assignments and extglob arguments. Command substitutions inside
//! them are still parsed. Compound commands (`if`, loops, `case`, functions,
//! `coproc`) are parsed in [`compound`] (D3); a reserved word anywhere else
//! in command position stays a gap.
//!
//! The parser decides no programs and no shell consumption of heredocs; the
//! walker does. It never panics, reads nothing and executes nothing. Work is
//! bounded by [`Budget`] (D10): when it runs out, everything parsed before
//! the cut is kept and a `Budget` gap covers the rest.

use std::collections::HashMap;

use crate::command_ast::{RedirectionKind, Span};
use crate::command_facts::model::{CompoundKind, GapKind};

mod compound;

use compound::Stop;

/// Inputs longer than this are parsed up to the limit; the rest is a
/// `Budget` gap.
pub const MAX_INPUT_BYTES: usize = 64 * 1024;
/// Maximum nesting of groups, substitutions and data expansions.
pub const MAX_DEPTH: usize = 16;
/// Hard cap on tokens per budget.
pub const MAX_TOKENS: usize = 16_384;
/// Work units allowed per input byte (`work_units ≤ k·len + c`).
pub const WORK_PER_BYTE: u64 = 16;
/// Work units allowed per budget regardless of input size.
pub const WORK_BASE: u64 = 4_096;

/// Deterministic work accounting for one `analyze` call. Nested texts of the
/// same call (decoded scripts, heredoc bodies) share it.
#[derive(Debug, Clone)]
pub struct Budget {
    tokens: usize,
    work_units: u64,
    max_work: u64,
    exhausted: bool,
}

impl Budget {
    pub fn for_input(len: usize) -> Self {
        Self {
            tokens: 0,
            work_units: 0,
            max_work: WORK_BASE + WORK_PER_BYTE * len.min(MAX_INPUT_BYTES) as u64,
            exhausted: false,
        }
    }

    pub fn work_units(&self) -> u64 {
        self.work_units
    }

    pub fn tokens(&self) -> usize {
        self.tokens
    }

    pub fn is_exhausted(&self) -> bool {
        self.exhausted
    }

    fn take_token(&mut self) -> bool {
        if self.exhausted || self.tokens >= MAX_TOKENS {
            self.exhausted = true;
            return false;
        }
        self.tokens += 1;
        self.charge(1)
    }

    fn charge(&mut self, units: usize) -> bool {
        if self.exhausted {
            return false;
        }
        self.work_units = self.work_units.saturating_add(units as u64);
        if self.work_units > self.max_work {
            self.exhausted = true;
        }
        !self.exhausted
    }

    fn exhaust(&mut self) {
        self.exhausted = true;
    }
}

/// A region the parser could not analyse. `span` is relative to the parsed
/// text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntaxGap {
    pub span: Span,
    pub kind: GapKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TolerantParse {
    pub list: FactsList,
    /// Sorted by span.
    pub gaps: Vec<SyntaxGap>,
    pub budget_exhausted: bool,
    /// The `#` comments this parse skipped, each from its `#` to the end of
    /// its line (the newline itself excluded), sorted and without repeats.
    /// A comment starts where a token would; a backslash-newline before it
    /// is a line continuation, so `a\` then `#b` on the next line is one
    /// word. Heredoc bodies and quoted text hold no comments. Only a parse
    /// without gaps lists them all (`chmod_suid`, Reviewer 2026-11-15).
    pub comments: Vec<Span>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FactsListOp {
    And,
    Or,
    Sequence,
    Background,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FactsPipeOp {
    Stdout,
    StdoutAndStderr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactsList {
    pub span: Span,
    pub pipelines: Vec<FactsPipeline>,
    /// `operators[i]` separates `pipelines[i]` and `pipelines[i + 1]`.
    pub operators: Vec<FactsListOp>,
    pub trailing_operator: Option<FactsListOp>,
}

/// Last byte (exclusive) up to which an assignment-only pipeline is
/// guaranteed to have run if we reach a use. A background marker applies
/// to the whole AND/OR list. A conditional assignment reaches only the
/// remaining uninterrupted AND links. Scan each chain just once.
pub(crate) fn assignment_reach(
    list: &FactsList,
) -> impl Iterator<Item = (&FactsPipeline, Option<usize>)> {
    let mut start = 0;
    let mut end = 0;
    let mut and_end = 0;
    let mut background = false;
    list.pipelines
        .iter()
        .enumerate()
        .map(move |(index, pipeline)| {
            if index == 0 || index > end {
                start = index;
                end = start;
                while end + 1 < list.pipelines.len()
                    && matches!(
                        list.operators.get(end),
                        Some(FactsListOp::And | FactsListOp::Or)
                    )
                {
                    end += 1;
                }
                and_end = (start..end)
                    .find(|at| list.operators.get(*at) == Some(&FactsListOp::Or))
                    .unwrap_or(end);
                background = list.operators.get(end).copied().or(list.trailing_operator)
                    == Some(FactsListOp::Background);
            }
            let reach = if background || pipeline.negated || pipeline.commands.len() != 1 {
                None
            } else if index == start {
                (index == 0 || list.operators.get(index - 1) == Some(&FactsListOp::Sequence))
                    .then_some(usize::MAX)
            } else if index <= and_end {
                Some(
                    list.pipelines
                        .get(and_end + 1)
                        .map_or(usize::MAX, |next| next.span.start),
                )
            } else {
                None
            };
            (pipeline, reach)
        })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactsPipeline {
    pub span: Span,
    pub commands: Vec<FactsCommand>,
    pub operators: Vec<FactsPipeOp>,
    pub negated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FactsCommand {
    Simple(FactsSimple),
    Compound(FactsCompound),
}

impl FactsCommand {
    pub fn span(&self) -> Span {
        match self {
            FactsCommand::Simple(simple) => simple.span,
            FactsCommand::Compound(compound) => compound.span,
        }
    }

    pub fn redirections(&self) -> &[FactsRedirection] {
        match self {
            FactsCommand::Simple(simple) => &simple.redirections,
            FactsCommand::Compound(compound) => &compound.redirections,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactsSimple {
    pub span: Span,
    pub assignments: Vec<FactsAssignment>,
    pub program: Option<FactsWord>,
    pub args: Vec<FactsWord>,
    pub redirections: Vec<FactsRedirection>,
}

/// A command with its own bodies or data: groups, `[[ … ]]`, `(( … ))` and
/// the compound commands of [`compound`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactsCompound {
    pub shape: CompoundKind,
    pub span: Span,
    pub assignments: Vec<FactsAssignment>,
    /// Command lists the compound runs, in source order.
    pub bodies: Vec<FactsList>,
    /// Data words (test operands, arithmetic text, loop words, case subject).
    pub words: Vec<FactsWord>,
    pub redirections: Vec<FactsRedirection>,
    /// The parse budget ran out inside the compound, so its bodies hold only
    /// what was parsed (batch item 2 (a): the walker reads a cut compound as
    /// one that may set any variable).
    pub cut: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactsWord {
    pub span: Span,
    pub raw: String,
    pub value: String,
    /// False when the word's runtime value depends on expansion.
    pub literal: bool,
    pub expansions: Vec<FactsExpansion>,
    /// Round 3 (C1, review #15269): the word starts with an unquoted `~/`
    /// and nothing else in it expands, so its value is the home folder of
    /// the shell that expands it followed by the rest (`value` keeps the
    /// `~`). The word stays non-literal: only the walker decides where the
    /// home folder is known (a program word of this shell).
    pub home_tilde: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FactsExpansionKind {
    CommandSubstitution,
    Backtick,
    ProcessInput,
    ProcessOutput,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactsExpansion {
    pub span: Span,
    pub kind: FactsExpansionKind,
    pub body: FactsList,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactsAssignment {
    pub span: Span,
    pub name: String,
    pub value: FactsWord,
    /// `name=(…)`: the value is data.
    pub array: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactsRedirection {
    pub span: Span,
    pub fd: Option<u32>,
    pub kind: RedirectionKind,
    pub target: FactsWord,
    pub heredoc: Option<FactsHeredoc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactsHeredoc {
    pub delimiter: String,
    pub quoted: bool,
    pub strip_tabs: bool,
    pub span: Span,
    pub body: String,
    /// Where `body` sits in the parsed text.
    pub body_span: Span,
    /// Command substitutions in an unquoted body; none for a quoted body.
    pub substitutions: Vec<FactsList>,
    /// Where each of `substitutions` sits in the parsed text, from its `$(`,
    /// backtick or `${ ` to its close (the body's own span is inside).
    pub substitution_spans: Vec<Span>,
}

/// Parses `source` without ever failing.
pub fn parse_tolerant(source: &str, budget: &mut Budget) -> TolerantParse {
    parse_tolerant_with_options(source, budget, true)
}

/// Like [`parse_tolerant`], with `allow_arith_command` controlling whether
/// standalone `(( … ))` may lex as Bash/Zsh arithmetic (`false` for strict
/// POSIX shells `sh`/`dash`/`ash`, where `(( … ))` is always a double subshell;
/// `H450-01`).
pub(crate) fn parse_tolerant_with_options(
    source: &str,
    budget: &mut Budget,
    allow_arith_command: bool,
) -> TolerantParse {
    let mut shared = Shared::default();
    let (end, truncated) = if source.len() > MAX_INPUT_BYTES {
        (floor_char_boundary(source, MAX_INPUT_BYTES), true)
    } else {
        (source.len(), false)
    };
    let mut list = if budget.is_exhausted() {
        shared.cut = Some(0);
        empty_list(0)
    } else {
        let mut parser = Parser {
            source,
            pos: 0,
            end,
            truncated,
            depth: 0,
            budget,
            shared: &mut shared,
            lookahead: None,
            case_body: 0,
            pending_heredocs: Vec::new(),
            allow_arith_command,
        };
        let list = match parser.parse_list(None) {
            Ok((list, _)) => list,
            Err(Fail::Gap { kind, span }) => {
                parser.record_gap(
                    Span {
                        start: 0,
                        end: span.end.max(end),
                    },
                    kind,
                );
                empty_list(0)
            }
            Err(Fail::Budget) => empty_list(0),
        };
        parser.record_unterminated_heredocs();
        list
    };
    attach_heredocs_list(&mut list, &mut shared.resolved_heredocs);
    let budget_exhausted = budget.is_exhausted();
    if budget_exhausted {
        let cut = shared.cut.unwrap_or(end).min(source.len());
        shared.gaps.push(SyntaxGap {
            span: Span {
                start: cut,
                end: source.len(),
            },
            kind: GapKind::Budget,
        });
    }
    shared
        .gaps
        .sort_by_key(|gap| (gap.span.start, gap.span.end));
    shared.gaps.dedup();
    // A lookahead token can be lexed again after a reset, so a comment can
    // be recorded twice.
    shared
        .comments
        .sort_by_key(|comment| (comment.start, comment.end));
    shared.comments.dedup();
    TolerantParse {
        list,
        gaps: shared.gaps,
        budget_exhausted,
        comments: shared.comments,
    }
}

fn empty_list(at: usize) -> FactsList {
    FactsList {
        span: Span { start: at, end: at },
        pipelines: Vec::new(),
        operators: Vec::new(),
        trailing_operator: None,
    }
}

#[derive(Debug, Clone)]
struct PendingHeredoc {
    delimiter: String,
    strip_tabs: bool,
    quoted: bool,
    span: Span,
}

struct ResolvedHeredoc {
    span: Span,
    body: String,
    body_span: Span,
    substitutions: Vec<FactsList>,
    substitution_spans: Vec<Span>,
}

#[derive(Default)]
struct Shared {
    gaps: Vec<SyntaxGap>,
    /// Where the budget ran out in this text.
    cut: Option<usize>,
    /// See [`TolerantParse::comments`].
    comments: Vec<Span>,
    /// Consumed heredocs keyed by their redirection `span.start`.
    resolved_heredocs: HashMap<usize, ResolvedHeredoc>,
}

enum Fail {
    Gap { kind: GapKind, span: Span },
    Budget,
}

type PResult<T> = Result<T, Fail>;

/// Where the `$` at `pos` opens: `pos` itself, or, when backslash-newlines
/// follow the `$`, the position just before the character after them, so the
/// opener (`(`, `((`, `{`) is at the result plus one either way. bash and
/// dash drop the continuations first, in double quotes, `${…}` data and
/// heredoc bodies too, so `"$\<newline>(cmd)"` runs `cmd` (Reviewer, Reviewer
/// ef66c36c via #28347; probed in bash 5.3, dash and zsh 5.9). zsh keeps that
/// text in double quotes; reading it as a substitution only over-reports.
fn dollar_base(source: &str, pos: usize, end: usize) -> usize {
    let mut at = pos + 1;
    while source[at..end].starts_with("\\\n") {
        at += 2;
    }
    at - 1
}

fn malformed(start: usize, end: usize) -> Fail {
    Fail::Gap {
        kind: GapKind::Malformed,
        span: Span { start, end },
    }
}

fn unsupported(span: Span) -> Fail {
    Fail::Gap {
        kind: GapKind::UnsupportedSyntax,
        span,
    }
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokenKind,
    span: Span,
}

struct LexedRedirection {
    end: usize,
    fd: Option<u32>,
    kind: RedirectionKind,
    strip_tabs: bool,
}

#[derive(Debug, Clone)]
enum TokenKind {
    Word(FactsWord),
    And,
    Or,
    Sequence,
    Background,
    Pipe,
    PipeBoth,
    Newline,
    OpenParen,
    CloseParen,
    OpenBrace,
    CloseBrace,
    Redirect {
        fd: Option<u32>,
        kind: RedirectionKind,
        strip_tabs: bool,
    },
    /// `(( … ))` with its inner range.
    Arith {
        inner_start: usize,
        inner_end: usize,
    },
    /// `;;`, `;&` or `;;&`, lexed only inside a case item body.
    CaseTerminator,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Closing {
    Paren,
    Brace,
    /// A reserved word or case terminator that ends a compound's list.
    Keywords(Stop),
}

struct ListBuilder {
    range_start: usize,
    pipelines: Vec<FactsPipeline>,
    operators: Vec<FactsListOp>,
    trailing_operator: Option<FactsListOp>,
    pending_separator: Option<FactsListOp>,
    pending_separator_is_explicit: bool,
    /// Start of the item being parsed, for gap recovery.
    item_start: Option<usize>,
    /// The previous item was a gap; a separator at the boundary is consumed.
    after_gap: bool,
}

enum Step {
    Continue,
    Done(Option<Span>),
}

struct Parser<'source, 'state> {
    source: &'source str,
    pos: usize,
    end: usize,
    /// `end` is an artificial cut of a longer input.
    truncated: bool,
    depth: usize,
    budget: &'state mut Budget,
    shared: &'state mut Shared,
    lookahead: Option<Token>,
    /// Open `case` item bodies; inside one, `;;`, `;&` and `;;&` are tokens.
    case_body: usize,
    /// Line-scoped FIFO queue of heredocs waiting for the next physical newline.
    /// Shared across `( ... )`, `{ ...; }`, compound commands, and pipelines on
    /// the same physical line (Bug 1).
    pending_heredocs: Vec<PendingHeredoc>,
    /// Whether standalone `(( … ))` may be lexed as an arithmetic command
    /// (`false` under strict POSIX `sh`/`dash`/`ash`, where it is always nested
    /// subshells; `H450-01`).
    allow_arith_command: bool,
}

impl<'source> Parser<'source, '_> {
    fn exhaust(&mut self, at: usize) {
        self.budget.exhaust();
        if self.shared.cut.is_none() {
            self.shared.cut = Some(at);
        }
    }

    fn charge(&mut self, units: usize, at: usize) -> PResult<()> {
        if self.budget.charge(units) {
            Ok(())
        } else {
            self.exhaust(at);
            Err(Fail::Budget)
        }
    }

    fn record_gap(&mut self, span: Span, kind: GapKind) {
        let start = span.start.min(self.source.len());
        let end = span.end.clamp(start, self.source.len());
        self.shared.gaps.push(SyntaxGap {
            span: Span { start, end },
            kind,
        });
    }

    fn nested(
        &mut self,
        start: usize,
        end: usize,
        truncated: bool,
    ) -> PResult<Parser<'source, '_>> {
        let depth = self.depth + 1;
        if depth > MAX_DEPTH {
            self.exhaust(start);
            return Err(Fail::Budget);
        }
        Ok(Parser {
            source: self.source,
            pos: start,
            end,
            truncated,
            depth,
            budget: &mut *self.budget,
            shared: &mut *self.shared,
            lookahead: None,
            case_body: 0,
            pending_heredocs: Vec::new(),
            allow_arith_command: self.allow_arith_command,
        })
    }

    fn parse_list(&mut self, stop: Option<Closing>) -> PResult<(FactsList, Option<Span>)> {
        if self.depth > MAX_DEPTH {
            self.exhaust(self.pos);
            return Err(Fail::Budget);
        }
        let mut builder = ListBuilder {
            range_start: self.pos,
            pipelines: Vec::new(),
            operators: Vec::new(),
            trailing_operator: None,
            pending_separator: None,
            pending_separator_is_explicit: false,
            item_start: None,
            after_gap: false,
        };
        loop {
            match self.list_step(stop, &mut builder) {
                Ok(Step::Continue) => {}
                Ok(Step::Done(close)) => {
                    let end = close.map_or(self.pos.min(self.end), |span| span.start);
                    return Ok((self.finish_list(builder, end), close));
                }
                Err(Fail::Budget) => {
                    let end = self.pos.min(self.end);
                    return Ok((self.finish_list(builder, end), None));
                }
                Err(Fail::Gap { kind, span }) => {
                    if stop.is_some() && span.end >= self.end {
                        // The group, substitution or compound never closes:
                        // the enclosing item's gap covers all of it.
                        return Err(malformed(builder.range_start, self.end));
                    }
                    if let Err(Fail::Budget) = self.recover(&mut builder, kind, span, stop) {
                        let end = self.pos.min(self.end);
                        return Ok((self.finish_list(builder, end), None));
                    }
                    if stop.is_some() && self.pos >= self.end {
                        // The group or substitution never closed.
                        return Err(malformed(builder.range_start, self.end));
                    }
                }
            }
        }
    }

    fn finish_list(&self, builder: ListBuilder, end: usize) -> FactsList {
        let mut operators = builder.operators;
        operators.truncate(builder.pipelines.len().saturating_sub(1));
        FactsList {
            span: Span {
                start: builder.range_start,
                end: end.max(builder.range_start),
            },
            pipelines: builder.pipelines,
            operators,
            trailing_operator: builder.trailing_operator,
        }
    }

    fn list_step(&mut self, stop: Option<Closing>, b: &mut ListBuilder) -> PResult<Step> {
        let mut crossed_newline = false;
        while matches!(self.peek_kind()?, Some(TokenKind::Newline)) {
            self.next_token()?;
            crossed_newline = true;
        }
        if crossed_newline && !b.pipelines.is_empty() && b.pending_separator.is_none() {
            b.pending_separator = Some(FactsListOp::Sequence);
            b.pending_separator_is_explicit = false;
        }
        if b.after_gap {
            b.after_gap = false;
            let separator = match self.peek_kind()? {
                Some(TokenKind::And) => Some(FactsListOp::And),
                Some(TokenKind::Or) => Some(FactsListOp::Or),
                Some(TokenKind::Sequence | TokenKind::Pipe | TokenKind::PipeBoth) => {
                    Some(FactsListOp::Sequence)
                }
                Some(TokenKind::Background) => Some(FactsListOp::Background),
                _ => None,
            };
            if let Some(separator) = separator {
                self.next_token()?;
                b.pending_separator = Some(separator);
                b.pending_separator_is_explicit = true;
                return Ok(Step::Continue);
            }
        }

        let closing = match (stop, self.peek_kind()?) {
            (Some(Closing::Paren), Some(TokenKind::CloseParen))
            | (Some(Closing::Brace), Some(TokenKind::CloseBrace)) => true,
            (Some(Closing::Keywords(keywords)), Some(kind)) if keywords.closes(kind) => true,
            (
                _,
                Some(TokenKind::CloseParen | TokenKind::CloseBrace | TokenKind::CaseTerminator),
            ) => {
                // A closing token this level does not expect.
                let token = self.next_token()?.expect("closing token was peeked");
                self.record_gap(token.span, GapKind::Malformed);
                return Ok(Step::Continue);
            }
            _ => false,
        };
        if closing {
            let close = self.next_token()?.expect("stop token was peeked").span;
            if matches!(
                b.pending_separator,
                Some(FactsListOp::And | FactsListOp::Or)
            ) {
                self.record_gap(close, GapKind::Malformed);
            }
            self.take_trailing(b);
            return Ok(Step::Done(Some(close)));
        }

        if self.peek_kind()?.is_none() {
            if stop.is_some() {
                return Err(malformed(b.range_start, self.end));
            }
            if matches!(
                b.pending_separator,
                Some(FactsListOp::And | FactsListOp::Or)
            ) {
                let start = b.pipelines.last().map_or(self.end, |p| p.span.end);
                self.record_gap(
                    Span {
                        start,
                        end: self.end,
                    },
                    GapKind::Malformed,
                );
            }
            self.take_trailing(b);
            return Ok(Step::Done(None));
        }

        let fallback = self.pos;
        let item_start = self
            .peek_token()?
            .map_or(fallback, |token| token.span.start);
        b.item_start = Some(item_start);
        let pipeline = self.parse_pipeline()?;
        b.item_start = None;
        if !b.pipelines.is_empty() {
            b.operators
                .push(b.pending_separator.take().unwrap_or(FactsListOp::Sequence));
        }
        b.pending_separator = None;
        b.pending_separator_is_explicit = false;
        b.pipelines.push(pipeline);
        if self.budget.is_exhausted() {
            return Err(Fail::Budget);
        }

        match self.peek_kind()? {
            Some(TokenKind::And) => {
                self.next_token()?;
                b.pending_separator = Some(FactsListOp::And);
                b.pending_separator_is_explicit = true;
            }
            Some(TokenKind::Or) => {
                self.next_token()?;
                b.pending_separator = Some(FactsListOp::Or);
                b.pending_separator_is_explicit = true;
            }
            Some(TokenKind::Sequence) => {
                self.next_token()?;
                b.pending_separator = Some(FactsListOp::Sequence);
                b.pending_separator_is_explicit = true;
            }
            Some(TokenKind::Background) => {
                self.next_token()?;
                b.pending_separator = Some(FactsListOp::Background);
                b.pending_separator_is_explicit = true;
            }
            Some(TokenKind::Newline) => {
                self.next_token()?;
                b.pending_separator = Some(FactsListOp::Sequence);
                b.pending_separator_is_explicit = false;
            }
            None if stop.is_none() => {
                self.record_unterminated_heredocs();
            }
            _ => {}
        }

        if b.pending_separator.is_some() && !self.pending_heredocs.is_empty() {
            match self.peek_kind()? {
                Some(TokenKind::Newline) => {
                    self.next_token()?;
                }
                None if stop.is_none() => self.record_unterminated_heredocs(),
                _ => {}
            }
        }
        Ok(Step::Continue)
    }

    fn take_trailing(&mut self, b: &mut ListBuilder) {
        if let Some(separator) = b.pending_separator.take()
            && !b.pipelines.is_empty()
            && (b.pending_separator_is_explicit || !matches!(separator, FactsListOp::Sequence))
        {
            b.trailing_operator = Some(separator);
        }
    }

    fn record_unterminated_heredocs(&mut self) {
        if let Some(first) = self.pending_heredocs.first() {
            let start = first.span.start;
            self.record_gap(
                Span {
                    start,
                    end: self.end,
                },
                GapKind::Malformed,
            );
            self.pending_heredocs.clear();
        }
    }

    /// Records a gap from the failed item to the next safe boundary at this
    /// depth and moves past it.
    fn recover(
        &mut self,
        b: &mut ListBuilder,
        kind: GapKind,
        span: Span,
        stop: Option<Closing>,
    ) -> PResult<()> {
        self.lookahead = None;
        let start = b.item_start.take().unwrap_or(span.start).min(span.start);
        let from = span.end.max(span.start + 1).min(self.end);
        let boundary = self.skip_to_boundary(from, stop)?;
        let end = boundary.max(span.end.min(self.end));
        self.record_gap(Span { start, end }, kind);
        self.pos = boundary;
        b.after_gap = true;
        Ok(())
    }

    /// The next `;`, `&`, `|`, newline or expected closing token at this
    /// depth, skipping quotes, nested parentheses and braces, comments and
    /// heredoc bodies.
    fn skip_to_boundary(&mut self, from: usize, stop: Option<Closing>) -> PResult<usize> {
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Frame {
            Paren,
            Brace,
            DoubleQuote,
            Backtick,
        }
        let bytes = self.source.as_bytes();
        let mut stack: Vec<Frame> = Vec::new();
        let mut heredocs: Vec<(String, bool)> = Vec::new();
        let mut i = from.min(self.end);
        let result = loop {
            if i >= self.end {
                break self.end;
            }
            let byte = bytes[i];
            match stack.last().copied() {
                Some(Frame::DoubleQuote) => {
                    match byte {
                        b'\\' => i = skip_escape(self.source, i, self.end),
                        b'"' => {
                            stack.pop();
                            i += 1;
                        }
                        b'$' if bytes.get(i + 1) == Some(&b'(') => {
                            stack.push(Frame::Paren);
                            i += 2;
                        }
                        b'$' if bytes.get(i + 1) == Some(&b'{') => {
                            stack.push(Frame::Brace);
                            i += 2;
                        }
                        b'`' => {
                            stack.push(Frame::Backtick);
                            i += 1;
                        }
                        _ => i = next_char_boundary(self.source, i, self.end),
                    }
                    continue;
                }
                Some(Frame::Backtick) => {
                    match byte {
                        b'\\' => i = skip_escape(self.source, i, self.end),
                        b'`' => {
                            stack.pop();
                            i += 1;
                        }
                        _ => i = next_char_boundary(self.source, i, self.end),
                    }
                    continue;
                }
                _ => {}
            }
            let top_level = stack.is_empty();
            match byte {
                b'\\' => i = skip_escape(self.source, i, self.end),
                b'\'' => {
                    i = self.source[i + 1..self.end]
                        .find('\'')
                        .map_or(self.end, |offset| i + 1 + offset + 1);
                }
                b'"' => {
                    stack.push(Frame::DoubleQuote);
                    i += 1;
                }
                b'`' => {
                    stack.push(Frame::Backtick);
                    i += 1;
                }
                b'$' if bytes.get(i + 1) == Some(&b'\'') => {
                    i = skip_ansi_c_quote(self.source, i, self.end)
                        .map_or(self.end, |close| close + 1);
                }
                b'$' if bytes.get(i + 1) == Some(&b'(') => {
                    stack.push(Frame::Paren);
                    i += 2;
                }
                b'$' if bytes.get(i + 1) == Some(&b'{') => {
                    stack.push(Frame::Brace);
                    i += 2;
                }
                b'(' => {
                    stack.push(Frame::Paren);
                    i += 1;
                }
                b')' => {
                    if stack.last() == Some(&Frame::Paren) {
                        stack.pop();
                    } else if top_level && stop == Some(Closing::Paren) {
                        break i;
                    }
                    i += 1;
                }
                b'}' => {
                    if stack.last() == Some(&Frame::Brace) {
                        stack.pop();
                    } else if top_level
                        && stop == Some(Closing::Brace)
                        && (i == 0 || bytes[i - 1].is_ascii_whitespace() || bytes[i - 1] == b';')
                        && token_boundary_after(self.source, i + 1, self.end)
                    {
                        break i;
                    }
                    i += 1;
                }
                b';' | b'&' | b'|' if top_level => break i,
                b'\n' if top_level => {
                    if heredocs.is_empty() && self.pending_heredocs.is_empty() {
                        break i;
                    }
                    if !heredocs.is_empty() {
                        let mut combined: Vec<(String, bool)> = self
                            .pending_heredocs
                            .drain(..)
                            .map(|h| (h.delimiter, h.strip_tabs))
                            .collect();
                        combined.extend(heredocs);
                        break self.skip_heredoc_bodies(i + 1, &combined);
                    }
                    // Leave `\n` to be consumed by `next_token()`, which drains
                    // `self.pending_heredocs` and parses any unquoted expansions.
                    break i;
                }
                b'#' if top_level && (i == from || bytes[i - 1].is_ascii_whitespace()) => {
                    i = self.source[i..self.end]
                        .find('\n')
                        .map_or(self.end, |offset| i + offset);
                }
                b'<' if top_level
                    && bytes.get(i + 1) == Some(&b'<')
                    && bytes.get(i + 2) != Some(&b'<') =>
                {
                    let strip_tabs = bytes.get(i + 2) == Some(&b'-');
                    let mut j = i + if strip_tabs { 3 } else { 2 };
                    while j < self.end && matches!(bytes[j], b' ' | b'\t') {
                        j += 1;
                    }
                    let word_start = j;
                    while j < self.end
                        && !bytes[j].is_ascii_whitespace()
                        && !matches!(bytes[j], b';' | b'&' | b'|' | b'<' | b'>' | b'(' | b')')
                    {
                        j = next_char_boundary(self.source, j, self.end);
                    }
                    let delimiter: String = self.source[word_start..j]
                        .chars()
                        .filter(|ch| !matches!(ch, '\'' | '"' | '\\'))
                        .collect();
                    if !delimiter.is_empty() {
                        heredocs.push((delimiter, strip_tabs));
                    }
                    i = j;
                }
                _ => i = next_char_boundary(self.source, i, self.end),
            }
        };
        let result = result.min(self.end);
        self.charge(result.saturating_sub(from), from)?;
        Ok(result)
    }

    /// Position after the last terminator line of `heredocs`, starting at a
    /// line start; the end of the range when one is missing.
    fn skip_heredoc_bodies(&self, start: usize, heredocs: &[(String, bool)]) -> usize {
        let mut cursor = start;
        for (delimiter, strip_tabs) in heredocs {
            loop {
                if cursor >= self.end {
                    return self.end;
                }
                let line_end = self.source[cursor..self.end]
                    .find('\n')
                    .map_or(self.end, |offset| cursor + offset);
                let line = &self.source[cursor..line_end];
                let compared = if *strip_tabs {
                    line.trim_start_matches('\t')
                } else {
                    line
                };
                cursor = (line_end + 1).min(self.end);
                if compared == delimiter {
                    break;
                }
                if line_end >= self.end {
                    return self.end;
                }
            }
        }
        cursor
    }

    fn parse_pipeline(&mut self) -> PResult<FactsPipeline> {
        let negated = matches!(
            self.peek_kind()?,
            Some(TokenKind::Word(word)) if word.literal && word.value == "!"
        );
        let start = if negated {
            self.next_token()?.expect("bang was peeked").span.start
        } else {
            let offset = self.pos;
            self.peek_token()?
                .ok_or(malformed(offset, offset))?
                .span
                .start
        };

        let mut commands = vec![self.parse_command()?];
        let mut operators = Vec::new();
        while !self.budget.is_exhausted() {
            let operator = match self.peek_kind() {
                Ok(Some(TokenKind::Pipe)) => FactsPipeOp::Stdout,
                Ok(Some(TokenKind::PipeBoth)) => FactsPipeOp::StdoutAndStderr,
                Ok(_) | Err(Fail::Budget) => break,
                Err(fail) => return Err(fail),
            };
            self.next_token()?;
            loop {
                match self.peek_kind() {
                    Ok(Some(TokenKind::Newline)) => {
                        self.next_token()?;
                    }
                    Ok(_) => break,
                    Err(Fail::Budget) => break,
                    Err(fail) => return Err(fail),
                }
            }
            if self.budget.is_exhausted() {
                break;
            }
            match self.parse_command() {
                Ok(command) => {
                    operators.push(operator);
                    commands.push(command);
                }
                Err(Fail::Budget) => break,
                Err(fail) => return Err(fail),
            }
        }

        let end = commands.last().expect("one command").span().end;
        Ok(FactsPipeline {
            span: Span { start, end },
            commands,
            operators,
            negated,
        })
    }

    fn parse_command(&mut self) -> PResult<FactsCommand> {
        let offset = self.pos;
        let first = self.peek_token()?.ok_or(malformed(offset, offset))?.clone();
        if is_command_delimiter(&first.kind) {
            return Err(malformed(first.span.start, first.span.end));
        }
        match &first.kind {
            TokenKind::Arith {
                inner_start,
                inner_end,
            } => {
                let (inner_start, inner_end) = (*inner_start, *inner_end);
                self.next_token()?;
                let word = self.data_word(inner_start, inner_end)?;
                return self.finish_data_compound(CompoundKind::Arith, first.span, vec![word]);
            }
            TokenKind::Word(word)
                if is_unquoted_keyword_word(word, "[[")
                    && find_test_close(self.source, first.span.end, self.end).is_some_and(
                        |close| test_has_operators(self.source, first.span.end, close),
                    ) =>
            {
                // Operators inside `[[ … ]]` are test syntax, which the strict
                // grammar rejects or splits; without them the strict reading
                // (a `[[` program with data arguments) is kept, and the
                // walker treats it as a test.
                return self.parse_test_compound();
            }
            TokenKind::Word(word) if compound::opens_compound(word) => {
                return self.parse_keyword_compound();
            }
            TokenKind::Word(word)
                if is_unquoted_keyword_word(word, "[[")
                    && find_test_close(self.source, first.span.end, self.end).is_none() =>
            {
                // `[[` that never closes.
                return Err(malformed(first.span.start, self.end));
            }
            _ => {}
        }

        let start = first.span.start;
        let mut end = start;
        let mut assignments: Vec<FactsAssignment> = Vec::new();
        let mut program: Option<FactsWord> = None;
        let mut args: Vec<FactsWord> = Vec::new();
        let mut redirections = Vec::new();
        let mut group: Option<(CompoundKind, FactsList, bool)> = None;

        loop {
            let token = match self.peek_token() {
                Ok(Some(token)) => token.clone(),
                Ok(None) => break,
                Err(Fail::Budget) => break,
                Err(fail) => return Err(fail),
            };
            let brace_word = matches!(token.kind, TokenKind::CloseBrace | TokenKind::OpenBrace)
                && program.is_some();
            if is_command_delimiter(&token.kind) && !brace_word {
                break;
            }

            match token.kind {
                TokenKind::Redirect { .. } => match self.parse_redirection() {
                    Ok(redirect) => {
                        end = redirect.span.end;
                        redirections.push(redirect);
                    }
                    Err(Fail::Budget) => break,
                    Err(fail) => return Err(fail),
                },
                TokenKind::OpenParen
                    if program.is_none()
                        && group.is_none()
                        && assignments.last().is_some_and(|assignment| {
                            !assignment.array
                                && assignment.value.raw.is_empty()
                                && assignment.span.end == token.span.start
                        }) =>
                {
                    // `name=(…)`: an array assignment, data (D2).
                    self.next_token()?;
                    let close = find_matching_paren(self.source, token.span.end, self.end)
                        .ok_or(malformed(token.span.start, self.end))?;
                    let value = self.data_word(token.span.start, close + 1)?;
                    self.pos = close + 1;
                    let assignment = assignments.last_mut().expect("checked above");
                    assignment.span.end = close + 1;
                    assignment.value = value;
                    assignment.array = true;
                    end = close + 1;
                }
                TokenKind::OpenParen | TokenKind::OpenBrace
                    if program.is_none() && group.is_none() =>
                {
                    match self.parse_group() {
                        Ok((shape, list, span, cut)) => {
                            end = span.end;
                            group = Some((shape, list, cut));
                        }
                        Err(fail) => return Err(fail),
                    }
                }
                TokenKind::OpenBrace
                    if program.as_ref().is_some_and(is_time_keyword)
                        && args.is_empty()
                        && assignments.is_empty()
                        && redirections.is_empty() =>
                {
                    // `time { … }`: the reserved word times the group.
                    return self.parse_command();
                }
                TokenKind::OpenBrace | TokenKind::CloseBrace if program.is_some() => {
                    // A brace in argument position is an ordinary word.
                    self.next_token()?;
                    let text = &self.source[token.span.start..token.span.end];
                    args.push(FactsWord {
                        span: token.span,
                        raw: text.to_string(),
                        value: text.to_string(),
                        literal: true,
                        expansions: Vec::new(),
                        home_tilde: false,
                    });
                    end = token.span.end;
                }
                TokenKind::OpenParen if program.is_some() => {
                    let previous = args
                        .last_mut()
                        .or(program.as_mut())
                        .expect("program is set");
                    let extglob = previous.span.end == token.span.start
                        && previous.raw.ends_with(['?', '*', '+', '@', '!']);
                    if !extglob {
                        if args.is_empty() && assignments.is_empty() && redirections.is_empty() {
                            let rest = self.source[token.span.end..self.end]
                                .trim_start_matches([' ', '\t']);
                            if rest.starts_with(')') {
                                // `name ()`: a function definition.
                                let name = program.take().expect("program is set");
                                return self.parse_function_def(name);
                            }
                            if program.as_ref().is_some_and(is_time_keyword) {
                                // `time ( … )`: the reserved word times the group.
                                return self.parse_command();
                            }
                        }
                        return Err(malformed(token.span.start, token.span.end));
                    }
                    self.next_token()?;
                    let close = find_matching_paren(self.source, token.span.end, self.end)
                        .ok_or(malformed(token.span.start, self.end))?;
                    let pattern = self.data_word(token.span.start, close + 1)?;
                    let previous = args
                        .last_mut()
                        .or(program.as_mut())
                        .expect("program is set");
                    previous.raw.push_str(&pattern.raw);
                    previous.value.push_str(&pattern.value);
                    previous.literal = false;
                    previous.expansions.extend(pattern.expansions);
                    previous.span.end = close + 1;
                    self.pos = close + 1;
                    end = close + 1;
                }
                TokenKind::Word(_) if group.is_some() => {
                    return Err(malformed(token.span.start, token.span.end));
                }
                TokenKind::Word(word) => {
                    self.next_token()?;
                    end = word.span.end;
                    if program.is_none() && group.is_none() {
                        if let Some(assignment) = env_assignment(&word) {
                            assignments.push(assignment);
                            continue;
                        }
                        if is_reserved_program(&word) {
                            return Err(unsupported(word.span));
                        }
                        program = Some(word);
                    } else {
                        args.push(word);
                    }
                }
                _ => return Err(malformed(token.span.start, token.span.end)),
            }
        }

        if program.is_none() && group.is_none() && assignments.is_empty() && redirections.is_empty()
        {
            if self.budget.is_exhausted() {
                return Err(Fail::Budget);
            }
            return Err(malformed(first.span.start, first.span.end));
        }

        let span = Span { start, end };
        Ok(match group {
            Some((shape, list, cut)) => FactsCommand::Compound(FactsCompound {
                shape,
                span,
                assignments,
                bodies: vec![list],
                words: Vec::new(),
                redirections,
                cut,
            }),
            None => FactsCommand::Simple(FactsSimple {
                span,
                assignments,
                program,
                args,
                redirections,
            }),
        })
    }

    /// `[[ … ]]`: the operands are data; substitutions inside are parsed.
    fn parse_test_compound(&mut self) -> PResult<FactsCommand> {
        let open = self.next_token()?.expect("test word was peeked");
        let close = find_test_close(self.source, open.span.end, self.end)
            .ok_or(malformed(open.span.start, self.end))?;
        let word = self.data_word(open.span.end, close)?;
        self.pos = close + 2;
        self.finish_data_compound(
            CompoundKind::Test,
            Span {
                start: open.span.start,
                end: close + 2,
            },
            vec![word],
        )
    }

    fn finish_data_compound(
        &mut self,
        shape: CompoundKind,
        head: Span,
        words: Vec<FactsWord>,
    ) -> PResult<FactsCommand> {
        let mut end = head.end;
        let mut redirections = Vec::new();
        loop {
            match self.peek_token() {
                Ok(Some(token)) if matches!(token.kind, TokenKind::Redirect { .. }) => {
                    match self.parse_redirection() {
                        Ok(redirect) => {
                            end = redirect.span.end;
                            redirections.push(redirect);
                        }
                        Err(Fail::Budget) => break,
                        Err(fail) => return Err(fail),
                    }
                }
                Ok(Some(token)) if !is_command_delimiter(&token.kind) => {
                    let span = token.span;
                    return Err(malformed(span.start, span.end));
                }
                Ok(_) | Err(Fail::Budget) => break,
                Err(fail) => return Err(fail),
            }
        }
        Ok(FactsCommand::Compound(FactsCompound {
            shape,
            span: Span {
                start: head.start,
                end,
            },
            assignments: Vec::new(),
            bodies: Vec::new(),
            words,
            redirections,
            cut: false,
        }))
    }

    /// One data word over `start..end` with its substitutions.
    fn data_word(&mut self, start: usize, end: usize) -> PResult<FactsWord> {
        let expansions = self.scan_data(start, end, true, 0)?;
        let text = self.source[start..end].to_string();
        Ok(FactsWord {
            span: Span { start, end },
            raw: text.clone(),
            value: text,
            literal: false,
            expansions,
            home_tilde: false,
        })
    }

    /// A `( … )` or `{ … }` group: its shape, its list, its span, and whether
    /// the parse budget cut it (batch item 2 (a), review #25515: the same
    /// `FactsCompound::cut` as the keyword compounds).
    fn parse_group(&mut self) -> PResult<(CompoundKind, FactsList, Span, bool)> {
        let open = self.next_token()?.expect("group token was peeked");
        let (shape, closing) = match open.kind {
            TokenKind::OpenParen => (CompoundKind::Subshell, Closing::Paren),
            TokenKind::OpenBrace => (CompoundKind::Brace, Closing::Brace),
            _ => unreachable!("parse_group called for non-group"),
        };
        if self.depth + 1 > MAX_DEPTH {
            self.exhaust(open.span.start);
            return Err(Fail::Budget);
        }
        self.depth += 1;
        let parsed = self.parse_list(Some(closing));
        self.depth -= 1;
        let (list, close) = parsed?;
        let Some(close) = close else {
            // The budget ran out inside the group.
            let span = Span {
                start: open.span.start,
                end: list.span.end,
            };
            return Ok((shape, list, span, true));
        };
        if list.pipelines.is_empty() {
            return Err(malformed(open.span.start, close.end));
        }
        if shape == CompoundKind::Brace {
            let final_command_end = list
                .pipelines
                .last()
                .map_or(open.span.end, |pipeline| pipeline.span.end);
            let has_command_terminator = list.trailing_operator.is_some()
                || self.source[final_command_end..close.start].contains('\n');
            if !has_command_terminator {
                return Err(malformed(open.span.start, close.end));
            }
        }
        Ok((
            shape,
            list,
            Span {
                start: open.span.start,
                end: close.end,
            },
            false,
        ))
    }

    fn parse_redirection(&mut self) -> PResult<FactsRedirection> {
        let operator = self.next_token()?.expect("redirection was peeked");
        let TokenKind::Redirect {
            fd,
            mut kind,
            strip_tabs,
        } = operator.kind
        else {
            unreachable!("parse_redirection called for non-redirection")
        };
        let target_token = if matches!(kind, RedirectionKind::Heredoc) {
            self.lex_heredoc_delimiter_token()?
        } else {
            self.next_token()?
        };
        let target = match target_token {
            Some(Token {
                kind: TokenKind::Word(word),
                ..
            }) => word,
            Some(token) => return Err(malformed(operator.span.start, token.span.end)),
            None => {
                return Err(malformed(
                    operator.span.start,
                    self.pos.max(operator.span.end),
                ));
            }
        };
        if fd.is_none() && kind == RedirectionKind::DuplicateOutput && target.literal {
            let duplicates_fd = target.value == "-"
                || (!target.value.is_empty()
                    && target.value.bytes().all(|byte| byte.is_ascii_digit()));
            if !duplicates_fd {
                kind = RedirectionKind::CombinedOutput;
            }
        }
        let span = Span {
            start: operator.span.start,
            end: target.span.end,
        };
        let heredoc = matches!(kind, RedirectionKind::Heredoc).then(|| {
            let quoted = delimiter_is_quoted(&target.raw);
            self.pending_heredocs.push(PendingHeredoc {
                delimiter: target.value.clone(),
                strip_tabs,
                quoted,
                span,
            });
            FactsHeredoc {
                delimiter: target.value.clone(),
                quoted,
                strip_tabs,
                span,
                body: String::new(),
                body_span: Span {
                    start: span.end,
                    end: span.end,
                },
                substitutions: Vec::new(),
                substitution_spans: Vec::new(),
            }
        });
        Ok(FactsRedirection {
            span,
            fd,
            kind,
            target,
            heredoc,
        })
    }

    fn consume_pending_heredocs(&mut self) -> PResult<()> {
        if self.pending_heredocs.is_empty() {
            return Ok(());
        }
        let pending = std::mem::take(&mut self.pending_heredocs);
        for item in pending {
            let PendingHeredoc {
                delimiter,
                strip_tabs,
                quoted,
                span,
            } = item;
            let start = span.start;
            let body_start = self.pos;
            let mut cursor = self.pos;
            let terminator = loop {
                if cursor >= self.end {
                    break None;
                }
                let line_start = cursor;
                let (line, after) = heredoc_logical_line(self.source, cursor, self.end, quoted);
                let compared = if strip_tabs {
                    line.trim_start_matches('\t')
                } else {
                    &line
                };
                if compared == delimiter {
                    break Some((line_start, after));
                }
                if after >= self.end {
                    break None;
                }
                cursor = after;
            };
            self.charge(cursor.saturating_sub(body_start), body_start)?;
            let Some((body_end, terminator_end)) = terminator else {
                // Everything after the operator line is body text.
                self.record_gap(
                    Span {
                        start,
                        end: self.end,
                    },
                    GapKind::Malformed,
                );
                self.pos = self.end;
                self.lookahead = None;
                return Ok(());
            };
            let (substitutions, substitution_spans) = if quoted {
                (Vec::new(), Vec::new())
            } else {
                self.parse_heredoc_expansions(body_start, body_end)?
            };
            let body = self.source[body_start..body_end].to_string();
            self.shared.resolved_heredocs.insert(
                start,
                ResolvedHeredoc {
                    span: Span {
                        start,
                        end: terminator_end,
                    },
                    body,
                    body_span: Span {
                        start: body_start,
                        end: body_end,
                    },
                    substitutions,
                    substitution_spans,
                },
            );
            self.pos = terminator_end;
        }
        Ok(())
    }

    fn parse_heredoc_expansions(
        &mut self,
        start: usize,
        end: usize,
    ) -> PResult<(Vec<FactsList>, Vec<Span>)> {
        Ok(self
            .scan_data(start, end, false, 0)?
            .into_iter()
            .map(|expansion| (expansion.body, expansion.span))
            .unzip())
    }

    /// Command substitutions in a data region. With `quotes` the region
    /// follows shell quoting (single quotes hide `$(`); heredoc bodies do
    /// not. Arithmetic and parameter operators are scanned for nested
    /// substitutions, which are the only possible programs in them.
    fn scan_data(
        &mut self,
        start: usize,
        end: usize,
        quotes: bool,
        depth: usize,
    ) -> PResult<Vec<FactsExpansion>> {
        self.scan_data_with_quote(start, end, quotes, false, depth)
    }

    fn scan_data_with_quote(
        &mut self,
        start: usize,
        end: usize,
        quotes: bool,
        enclosing_double: bool,
        depth: usize,
    ) -> PResult<Vec<FactsExpansion>> {
        if self.depth + depth > MAX_DEPTH {
            self.exhaust(start);
            return Err(Fail::Budget);
        }
        self.charge(end.saturating_sub(start), start)?;
        let mut expansions = Vec::new();
        let mut cursor = start;
        let mut in_double = false;
        while cursor < end {
            let rest = &self.source[cursor..end];
            let byte = rest.as_bytes()[0];
            let in_any_double = enclosing_double || in_double;
            if byte == b'\\' {
                cursor = skip_escape(self.source, cursor, end);
                continue;
            }
            if quotes && !in_any_double && rest.starts_with("$'") {
                cursor = skip_ansi_c_quote(self.source, cursor, end).map_or(end, |close| close + 1);
                continue;
            }
            if quotes && byte == b'\'' && !in_any_double {
                cursor = rest[1..]
                    .find('\'')
                    .map_or(end, |offset| cursor + 1 + offset + 1);
                continue;
            }
            if quotes && byte == b'"' {
                in_double = !in_double;
                cursor += 1;
                continue;
            }
            let base = if byte == b'$' {
                dollar_base(self.source, cursor, end)
            } else {
                cursor
            };
            let opener = if byte == b'$' {
                &self.source[base + 1..end]
            } else {
                ""
            };
            let (opens_paren, opens_arith, opens_brace) = (
                opener.starts_with('('),
                opener.starts_with("(("),
                opener.starts_with('{'),
            );
            if opens_arith {
                let Some(close) = find_arith_close(self.source, base + 3, end) else {
                    // The failed search read to the end: charge it, so a run
                    // of unclosed openers costs budget, not quadratic time
                    // (Wave F, final blind review).
                    self.charge(end.saturating_sub(cursor), cursor)?;
                    // `$((` that is not arithmetic: a substitution of a group.
                    expansions.push(self.substitution_at(
                        cursor,
                        base,
                        end,
                        FactsExpansionKind::CommandSubstitution,
                    )?);
                    cursor = expansions
                        .last()
                        .map_or(end, |expansion| expansion.span.end);
                    continue;
                };
                expansions.extend(self.scan_data(base + 3, close, quotes, depth + 1)?);
                cursor = close + 2;
                continue;
            }
            if opens_paren {
                let expansion = self.substitution_at(
                    cursor,
                    base,
                    end,
                    FactsExpansionKind::CommandSubstitution,
                )?;
                cursor = expansion.span.end;
                expansions.push(expansion);
                continue;
            }
            if opens_brace {
                // Landing-2 review L1: bash 5.3's `${ list; }` and
                // `${| list; }` here (a heredoc body, a `${v:-…}` default) run
                // `list` in the shell that expands them. Its commands are
                // parsed like a substitution's, so every execution is seen.
                let funsub = matches!(
                    self.source.as_bytes().get(base + 2),
                    Some(b' ' | b'\t' | b'\n' | b'|')
                );
                // An unclosed `${` is plain data here, as in the strict
                // heredoc scan.
                match find_brace_close_with_quote(self.source, base + 2, end, in_any_double) {
                    Some(close) if funsub => {
                        let body_start =
                            base + 2 + usize::from(self.source.as_bytes()[base + 2] == b'|');
                        let mut nested = self.nested(body_start, close, false)?;
                        let (body, _) = nested.parse_list(None)?;
                        let unconsumed = std::mem::take(&mut nested.pending_heredocs);
                        if let Some(first) = unconsumed.first() {
                            self.record_gap(
                                Span {
                                    start: first.span.start,
                                    end: self.end,
                                },
                                GapKind::Malformed,
                            );
                            self.pending_heredocs.extend(unconsumed);
                        }
                        expansions.push(FactsExpansion {
                            span: Span {
                                start: cursor,
                                end: close + 1,
                            },
                            kind: FactsExpansionKind::CommandSubstitution,
                            body,
                        });
                        cursor = close + 1;
                    }
                    Some(close) => {
                        expansions.extend(self.scan_data_with_quote(
                            base + 2,
                            close,
                            quotes,
                            in_any_double,
                            depth + 1,
                        )?);
                        cursor = close + 1;
                    }
                    None => {
                        // The failed search read to the end: charge it, so a
                        // run of unclosed `${` costs budget, not quadratic
                        // time (Wave F, final blind review).
                        self.charge(end.saturating_sub(cursor), cursor)?;
                        cursor = base + 2;
                    }
                }
                continue;
            }
            if quotes && !in_any_double && (rest.starts_with("<(") || rest.starts_with(">(")) {
                let kind = if byte == b'<' {
                    FactsExpansionKind::ProcessInput
                } else {
                    FactsExpansionKind::ProcessOutput
                };
                let expansion = self.substitution(cursor, end, kind)?;
                cursor = expansion.span.end;
                expansions.push(expansion);
                continue;
            }
            if byte == b'`' {
                match self.backtick(cursor, end)? {
                    Some(expansion) => {
                        cursor = expansion.span.end;
                        expansions.push(expansion);
                    }
                    None => {
                        cursor = find_backtick(self.source, cursor + 1, end)
                            .map_or(end, |close| close + 1);
                    }
                }
                continue;
            }
            cursor = next_char_boundary(self.source, cursor, end);
        }
        Ok(expansions)
    }

    /// `$(…)`, `<(…)` or `>(…)` starting at `start`.
    fn substitution(
        &mut self,
        start: usize,
        end: usize,
        kind: FactsExpansionKind,
    ) -> PResult<FactsExpansion> {
        self.substitution_at(start, start, end, kind)
    }

    /// A substitution whose opener is at `base + 1` ([`dollar_base`]); its
    /// span starts at `start`.
    fn substitution_at(
        &mut self,
        start: usize,
        base: usize,
        end: usize,
        kind: FactsExpansionKind,
    ) -> PResult<FactsExpansion> {
        let truncated = self.truncated && end == self.end;
        let mut nested = self.nested(base + 2, end, truncated)?;
        let (body, close) = nested.parse_list(Some(Closing::Paren))?;
        let unconsumed = std::mem::take(&mut nested.pending_heredocs);
        if let Some(first) = unconsumed.first() {
            // Bash vs dash disagree when a heredoc crosses `)` out of `$(...)`:
            // fail closed with a Malformed gap AND bubble the heredoc so the
            // enclosing physical newline consumes its body instead of swallowing
            // later commands into an unclosed quote inside the body (Bug 1).
            self.record_gap(
                Span {
                    start: first.span.start,
                    end: self.end,
                },
                GapKind::Malformed,
            );
            self.pending_heredocs.extend(unconsumed);
        }
        // Without a close the budget ran out inside: keep what was parsed.
        let end = close.map_or(body.span.end, |close| close.end);
        Ok(FactsExpansion {
            span: Span { start, end },
            kind,
            body,
        })
    }

    /// A backtick substitution; `None` (with a recorded gap) when it contains
    /// escapes this parser does not model.
    fn backtick(&mut self, start: usize, end: usize) -> PResult<Option<FactsExpansion>> {
        let close = find_backtick(self.source, start + 1, end).ok_or(malformed(start, end))?;
        if self.source[start + 1..close].contains('\\') {
            self.record_gap(
                Span {
                    start,
                    end: close + 1,
                },
                GapKind::UnsupportedSyntax,
            );
            return Ok(None);
        }
        let mut nested = self.nested(start + 1, close, false)?;
        let (body, _) = nested.parse_list(None)?;
        nested.record_unterminated_heredocs();
        Ok(Some(FactsExpansion {
            span: Span {
                start,
                end: close + 1,
            },
            kind: FactsExpansionKind::Backtick,
            body,
        }))
    }

    fn peek_kind(&mut self) -> PResult<Option<&TokenKind>> {
        self.peek_token()
            .map(|token| token.map(|token| &token.kind))
    }

    fn peek_token(&mut self) -> PResult<Option<&Token>> {
        if self.lookahead.is_none() {
            self.lookahead = self.lex_token()?;
        }
        Ok(self.lookahead.as_ref())
    }

    fn next_token(&mut self) -> PResult<Option<Token>> {
        let token = if let Some(token) = self.lookahead.take() {
            Some(token)
        } else {
            self.lex_token()?
        };
        if let Some(ref tok) = token
            && matches!(tok.kind, TokenKind::Newline)
            && !self.pending_heredocs.is_empty()
        {
            self.consume_pending_heredocs()?;
        }
        Ok(token)
    }

    fn lex_token(&mut self) -> PResult<Option<Token>> {
        self.skip_horizontal_space_and_continuations();
        if self.pos >= self.end {
            if self.truncated {
                self.exhaust(self.end);
                return Err(Fail::Budget);
            }
            return Ok(None);
        }
        let start = self.pos;
        if !self.budget.take_token() {
            self.exhaust(start);
            return Err(Fail::Budget);
        }

        let remaining = &self.source[start..self.end];
        if remaining.as_bytes()[0] == 0 {
            return Err(malformed(start, start + 1));
        }
        if self.allow_arith_command
            && remaining.starts_with("((")
            && let Some(close) = find_arith_close(self.source, start + 2, self.end)
            && looks_like_bash_arithmetic(&self.source[start + 2..close])
        {
            self.pos = close + 2;
            return Ok(Some(Token {
                kind: TokenKind::Arith {
                    inner_start: start + 2,
                    inner_end: close,
                },
                span: Span {
                    start,
                    end: close + 2,
                },
            }));
        }
        if remaining.starts_with('#') {
            self.pos = remaining
                .find('\n')
                .map_or(self.end, |offset| start + offset);
            self.shared.comments.push(Span {
                start,
                end: self.pos,
            });
            return self.lex_token();
        }
        if remaining.starts_with('\n') {
            self.pos += 1;
            return Ok(self.make_token(TokenKind::Newline, start, self.pos));
        }

        if self.case_body > 0 {
            for text in [";;&", ";;", ";&"] {
                if remaining.starts_with(text) {
                    self.pos += text.len();
                    return Ok(self.make_token(TokenKind::CaseTerminator, start, self.pos));
                }
            }
        }

        for (text, kind) in [
            ("&&", TokenKind::And),
            ("||", TokenKind::Or),
            ("|&", TokenKind::PipeBoth),
        ] {
            if remaining.starts_with(text) {
                self.pos += text.len();
                return Ok(self.make_token(kind, start, self.pos));
            }
        }

        if let Some(redirection) = self.lex_redirection(start)? {
            self.pos = redirection.end;
            return Ok(self.make_token(
                TokenKind::Redirect {
                    fd: redirection.fd,
                    kind: redirection.kind,
                    strip_tabs: redirection.strip_tabs,
                },
                start,
                redirection.end,
            ));
        }

        let single = match remaining.as_bytes()[0] {
            b';' => Some(TokenKind::Sequence),
            b'&' => Some(TokenKind::Background),
            b'|' => Some(TokenKind::Pipe),
            b'(' => Some(TokenKind::OpenParen),
            b')' => Some(TokenKind::CloseParen),
            b'{' if token_boundary_after(self.source, start + 1, self.end) => {
                Some(TokenKind::OpenBrace)
            }
            b'}' if token_boundary_after(self.source, start + 1, self.end) => {
                Some(TokenKind::CloseBrace)
            }
            _ => None,
        };
        if let Some(kind) = single {
            self.pos += 1;
            return Ok(self.make_token(kind, start, self.pos));
        }

        let word = self.lex_word()?;
        let span = word.span;
        Ok(self.make_token(TokenKind::Word(word), span.start, span.end))
    }

    fn lex_heredoc_delimiter_token(&mut self) -> PResult<Option<Token>> {
        self.lookahead = None;
        self.skip_horizontal_space_and_continuations();
        if self.pos >= self.end {
            return Ok(None);
        }
        let start = self.pos;
        let mut value = String::new();
        let mut literal = true;
        let mut quote: Option<(char, usize)> = None;
        while self.pos < self.end {
            let ch = self.source[self.pos..self.end]
                .chars()
                .next()
                .expect("non-empty remainder");
            if ch == '\0' {
                return Err(malformed(self.pos, self.pos + 1));
            }
            if quote.is_none()
                && is_word_delimiter(self.source, self.pos, self.end)
                && !(self.pos > start && matches!(ch, '{' | '}'))
            {
                break;
            }
            if quote.is_none()
                && let Some(ansi_body_start) = ansi_c_opener(self.source, self.pos, self.end)
            {
                self.lex_ansi_c(self.pos, ansi_body_start, &mut value, &mut literal)?;
                continue;
            }
            if quote.is_none()
                && let Some(locale_body_start) =
                    locale_quote_opener(self.source, self.pos, self.end)
            {
                quote = Some(('"', locale_body_start - 1));
                self.pos = locale_body_start;
                continue;
            }
            if let Some((active, quote_start)) = quote {
                if ch == active {
                    quote = None;
                    self.pos += ch.len_utf8();
                } else if active == '"' && ch == '\\' {
                    self.pos += 1;
                    if self.pos >= self.end {
                        return Err(malformed(quote_start, self.end));
                    }
                    let escaped = self.source[self.pos..self.end]
                        .chars()
                        .next()
                        .expect("checked remainder");
                    if matches!(escaped, '$' | '`' | '"' | '\\') {
                        value.push(escaped);
                    } else if escaped != '\n' {
                        value.push('\\');
                        value.push(escaped);
                    }
                    self.pos += escaped.len_utf8();
                } else {
                    value.push(ch);
                    self.pos += ch.len_utf8();
                }
            } else if matches!(ch, '\'' | '"') {
                quote = Some((ch, self.pos));
                self.pos += ch.len_utf8();
            } else if ch == '\\' {
                let slash = self.pos;
                self.pos += 1;
                if self.pos >= self.end {
                    return Err(malformed(slash, self.end));
                }
                let escaped = self.source[self.pos..self.end]
                    .chars()
                    .next()
                    .expect("checked remainder");
                if escaped == '\n' {
                    self.pos += 1;
                } else {
                    value.push(escaped);
                    self.pos += escaped.len_utf8();
                }
            } else {
                value.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        if let Some((_, offset)) = quote {
            return Err(malformed(offset, self.end));
        }
        if self.pos == start {
            return Ok(None);
        }
        if !self.budget.take_token() {
            self.exhaust(start);
            return Err(Fail::Budget);
        }
        let span = Span {
            start,
            end: self.pos,
        };
        let word = FactsWord {
            span,
            raw: self.source[start..self.pos].to_string(),
            value,
            literal,
            expansions: Vec::new(),
            home_tilde: false,
        };
        Ok(self.make_token(TokenKind::Word(word), span.start, span.end))
    }

    fn make_token(&self, kind: TokenKind, start: usize, end: usize) -> Option<Token> {
        Some(Token {
            kind,
            span: Span { start, end },
        })
    }

    fn skip_horizontal_space_and_continuations(&mut self) {
        while self.pos < self.end {
            let remaining = &self.source[self.pos..self.end];
            if remaining.starts_with("\\\n") {
                self.pos += 2;
                continue;
            }
            let ch = remaining.chars().next().expect("non-empty remainder");
            if matches!(ch, ' ' | '\t' | '\r') {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
    }

    fn lex_redirection(&self, start: usize) -> PResult<Option<LexedRedirection>> {
        let bytes = self.source.as_bytes();
        let mut operator_start = start;
        let mut fd = None;
        while operator_start < self.end && bytes[operator_start].is_ascii_digit() {
            operator_start += 1;
        }
        if operator_start > start {
            if operator_start >= self.end || !matches!(bytes[operator_start], b'<' | b'>') {
                return Ok(None);
            }
            fd = Some(
                self.source[start..operator_start]
                    .parse::<u32>()
                    .map_err(|_| malformed(start, operator_start))?,
            );
        }

        let remaining = &self.source[operator_start..self.end];
        let (operator, kind, strip_tabs) = if remaining.starts_with("<<<") {
            ("<<<", RedirectionKind::Herestring, false)
        } else if remaining.starts_with("<<-") {
            ("<<-", RedirectionKind::Heredoc, true)
        } else if remaining.starts_with("<<") {
            ("<<", RedirectionKind::Heredoc, false)
        } else if remaining.starts_with("&>>") && fd.is_none() {
            ("&>>", RedirectionKind::CombinedAppend, false)
        } else if remaining.starts_with("&>") && fd.is_none() {
            ("&>", RedirectionKind::CombinedOutput, false)
        } else if remaining.starts_with(">>") {
            (">>", RedirectionKind::Append, false)
        } else if remaining.starts_with("<>") {
            ("<>", RedirectionKind::ReadWrite, false)
        } else if remaining.starts_with(">|") {
            (">|", RedirectionKind::Clobber, false)
        } else if remaining.starts_with("<&") {
            ("<&", RedirectionKind::DuplicateInput, false)
        } else if remaining.starts_with(">&") {
            (">&", RedirectionKind::DuplicateOutput, false)
        } else if remaining.starts_with('<') && !remaining.starts_with("<(") {
            ("<", RedirectionKind::Input, false)
        } else if remaining.starts_with('>') && !remaining.starts_with(">(") {
            (">", RedirectionKind::Output, false)
        } else {
            return Ok(None);
        };
        Ok(Some(LexedRedirection {
            end: operator_start + operator.len(),
            fd,
            kind,
            strip_tabs,
        }))
    }

    fn lex_word(&mut self) -> PResult<FactsWord> {
        let start = self.pos;
        let mut value = String::new();
        let mut literal = true;
        // Round 3 (C1): an unquoted leading `~/`; see `FactsWord::home_tilde`.
        let mut home_tilde = false;
        let mut expansions = Vec::new();
        let mut quote: Option<(char, usize)> = None;

        while self.pos < self.end {
            let remaining = &self.source[self.pos..self.end];
            let ch = remaining.chars().next().expect("non-empty remainder");
            if ch == '\0' {
                return Err(malformed(self.pos, self.pos + 1));
            }
            if quote.is_none()
                && is_word_delimiter(self.source, self.pos, self.end)
                && !(self.pos > start && matches!(ch, '{' | '}'))
            {
                break;
            }

            if quote.is_none()
                && let Some(ansi_body_start) = ansi_c_opener(self.source, self.pos, self.end)
            {
                self.lex_ansi_c(self.pos, ansi_body_start, &mut value, &mut literal)?;
                continue;
            }

            if let Some((quote_char, _)) = quote {
                if ch == quote_char {
                    quote = None;
                    self.pos += ch.len_utf8();
                    continue;
                }
                if quote_char == '\'' {
                    value.push(ch);
                    self.pos += ch.len_utf8();
                    continue;
                }
                match self.lex_braced_parameter(&mut value, &mut literal, &mut expansions, true) {
                    Ok(true) => continue,
                    Ok(false) => {}
                    Err(Fail::Budget) => return self.partial_word(start, value, expansions),
                    Err(fail) => return Err(fail),
                }
                if ch == '\\' {
                    let slash = self.pos;
                    self.pos += 1;
                    if self.pos >= self.end {
                        return Err(malformed(slash, self.end));
                    }
                    let escaped = self.source[self.pos..self.end]
                        .chars()
                        .next()
                        .expect("checked remainder");
                    if escaped == '\n' {
                        self.pos += 1;
                    } else if matches!(escaped, '$' | '`' | '"' | '\\') {
                        value.push(escaped);
                        self.pos += escaped.len_utf8();
                    } else {
                        value.push('\\');
                        value.push(escaped);
                        self.pos += escaped.len_utf8();
                    }
                    continue;
                }
                match self.lex_expansion(&mut value, &mut literal, &mut expansions, false) {
                    Ok(true) => continue,
                    Ok(false) => {}
                    Err(Fail::Budget) => return self.partial_word(start, value, expansions),
                    Err(fail) => return Err(fail),
                }
                if ch == '$' {
                    literal = false;
                }
                value.push(ch);
                self.pos += ch.len_utf8();
                continue;
            }

            match self.lex_braced_parameter(&mut value, &mut literal, &mut expansions, false) {
                Ok(true) => continue,
                Ok(false) => {}
                Err(Fail::Budget) => return self.partial_word(start, value, expansions),
                Err(fail) => return Err(fail),
            }
            match ch {
                '\'' | '"' => {
                    quote = Some((ch, self.pos));
                    self.pos += 1;
                }
                '\\' => {
                    let slash = self.pos;
                    self.pos += 1;
                    if self.pos >= self.end {
                        return Err(malformed(slash, self.end));
                    }
                    let escaped = self.source[self.pos..self.end]
                        .chars()
                        .next()
                        .expect("checked remainder");
                    if escaped == '\n' {
                        self.pos += 1;
                    } else {
                        value.push(escaped);
                        self.pos += escaped.len_utf8();
                    }
                }
                '{' => {
                    if brace_may_expand(&self.source[self.pos + 1..self.end]) {
                        // Brace expansion: one word becomes several.
                        literal = false;
                    }
                    value.push(ch);
                    self.pos += ch.len_utf8();
                }
                _ => match self.lex_expansion(&mut value, &mut literal, &mut expansions, true) {
                    Ok(true) => {}
                    Ok(false) => match ch {
                        '$' | '*' | '?' | '[' => {
                            literal = false;
                            value.push(ch);
                            self.pos += ch.len_utf8();
                        }
                        '~' if self.pos == start => {
                            // `~/…` is the home folder; `~user`, `~+`, `~-`
                            // and `~N` stay dynamic.
                            if self.source[self.pos + 1..self.end].starts_with('/') {
                                home_tilde = true;
                            } else {
                                literal = false;
                            }
                            value.push(ch);
                            self.pos += 1;
                        }
                        '~' if is_assignment_tilde_position(&self.source[start..self.pos]) => {
                            // POSIX shells expand an unquoted `~` right after `=`
                            // or `:` in an assignment-shaped word (`FOO=~/secret`,
                            // `PATH=~/bin:~/other`), so the word is not literal.
                            literal = false;
                            value.push(ch);
                            self.pos += 1;
                        }
                        _ => {
                            value.push(ch);
                            self.pos += ch.len_utf8();
                        }
                    },
                    Err(Fail::Budget) => return self.partial_word(start, value, expansions),
                    Err(fail) => return Err(fail),
                },
            }
        }

        if self.truncated && self.pos >= self.end {
            // The word runs into the input cut.
            self.exhaust(start);
            return self.partial_word(start, value, expansions);
        }
        if let Some((_, offset)) = quote {
            return Err(malformed(offset, self.end));
        }
        if self.pos == start {
            let end = next_char_boundary(self.source, start, self.end);
            return Err(malformed(start, end.max(start + 1).min(self.source.len())));
        }
        self.charge(self.pos - start, start)?;
        let span = Span {
            start,
            end: self.pos,
        };
        // A leading `~/` word is never literal; it is a home path only when
        // nothing after the `~` expands either.
        let tilde_word = home_tilde;
        let home_tilde = tilde_word && literal && expansions.is_empty();
        Ok(FactsWord {
            span,
            raw: self.source[start..self.pos].to_string(),
            value,
            literal: literal && !tilde_word,
            expansions,
            home_tilde,
        })
    }

    /// A word cut by the budget: kept (non-literal) only when it carries
    /// substitutions parsed before the cut.
    fn partial_word(
        &mut self,
        start: usize,
        value: String,
        expansions: Vec<FactsExpansion>,
    ) -> PResult<FactsWord> {
        if expansions.is_empty() {
            self.exhaust(start);
            return Err(Fail::Budget);
        }
        let end = self.pos.max(start).min(self.end);
        Ok(FactsWord {
            span: Span { start, end },
            raw: self.source[start..end].to_string(),
            value,
            literal: false,
            expansions,
            home_tilde: false,
        })
    }

    /// `$'…'`: ANSI-C quoting, decoded into the word's value.
    fn lex_ansi_c(
        &mut self,
        start: usize,
        body_start: usize,
        value: &mut String,
        literal: &mut bool,
    ) -> PResult<()> {
        let mut cursor = body_start;
        loop {
            if cursor >= self.end {
                return Err(malformed(start, self.end));
            }
            let ch = self.source[cursor..self.end]
                .chars()
                .next()
                .expect("non-empty remainder");
            match ch {
                '\'' => {
                    self.pos = cursor + 1;
                    return Ok(());
                }
                '\0' => return Err(malformed(cursor, cursor + 1)),
                '\\' => {
                    let (decoded, after) = decode_ansi_c_escape(self.source, cursor + 1, self.end);
                    match decoded {
                        AnsiCDecoded::Char(ch) => value.push(ch),
                        AnsiCDecoded::Nul => {
                            // `execve` C-truncates arguments at NUL (`cmd$'\0'safe`
                            // executes `cmd`): fail closed instead of keeping a
                            // misleading literal string (Bug 11).
                            return Err(malformed(cursor, after));
                        }
                        AnsiCDecoded::RawByteOrInvalid(maybe_char) => {
                            // Raw non-ASCII bytes (`\x80..\xff`, octal >= 0o200) or
                            // unrepresentable codepoints diverge from UTF-8 text.
                            *literal = false;
                            if let Some(ch) = maybe_char {
                                value.push(ch);
                            }
                        }
                    }
                    cursor = after;
                }
                _ => {
                    value.push(ch);
                    cursor += ch.len_utf8();
                }
            }
        }
    }

    fn lex_braced_parameter(
        &mut self,
        value: &mut String,
        literal: &mut bool,
        expansions: &mut Vec<FactsExpansion>,
        in_double: bool,
    ) -> PResult<bool> {
        let start = self.pos;
        if !self.source[start..self.end].starts_with('$') {
            return Ok(false);
        }
        let base = dollar_base(self.source, start, self.end);
        if !self.source[base + 1..self.end].starts_with('{') {
            return Ok(false);
        }
        let close = find_brace_close_with_quote(self.source, base + 2, self.end, in_double)
            .ok_or(malformed(start, self.end))?;
        let name = &self.source[base + 2..close];
        if name.starts_with([' ', '\t', '\n', '|']) {
            // review #15050 (review of round 2 item 1, F4): bash 5.3's
            // `${ list; }` and `${| list; }` run `list` in this shell. Its
            // commands are parsed like a substitution's, so every execution
            // in it is seen (the walker also loses the folder for the word).
            let body_start = base + 2 + usize::from(name.starts_with('|'));
            let mut nested = self.nested(body_start, close, false)?;
            let (body, _) = nested.parse_list(None)?;
            let unconsumed = std::mem::take(&mut nested.pending_heredocs);
            if let Some(first) = unconsumed.first() {
                self.record_gap(
                    Span {
                        start: first.span.start,
                        end: self.end,
                    },
                    GapKind::Malformed,
                );
                self.pending_heredocs.extend(unconsumed);
            }
            expansions.push(FactsExpansion {
                span: Span {
                    start,
                    end: close + 1,
                },
                kind: FactsExpansionKind::CommandSubstitution,
                body,
            });
        } else if !valid_env_name(name) {
            // `${v:-…}`, `${v//a/b}`, `${#v}`: data, with substitutions.
            // Propagate enclosing double-quote state (`H450-02`) so single
            // quotes / `$'...'` inside `"${x:-'$(id)'}"` never suppress
            // live command substitutions.
            expansions.extend(self.scan_data_with_quote(base + 2, close, true, in_double, 1)?);
        }
        value.push_str(&self.source[start..close + 1]);
        *literal = false;
        self.pos = close + 1;
        Ok(true)
    }

    fn lex_expansion(
        &mut self,
        value: &mut String,
        literal: &mut bool,
        expansions: &mut Vec<FactsExpansion>,
        allow_process_substitution: bool,
    ) -> PResult<bool> {
        let start = self.pos;
        let remaining = &self.source[start..self.end];
        let dollar = remaining.starts_with('$');
        let base = if dollar {
            dollar_base(self.source, start, self.end)
        } else {
            start
        };
        let opener = if dollar {
            &self.source[base + 1..self.end]
        } else {
            ""
        };
        let expansion = if opener.starts_with("((")
            && let Some(close) = find_arith_close(self.source, base + 3, self.end)
        {
            expansions.extend(self.scan_data(base + 3, close, true, 1)?);
            value.push_str(&self.source[start..close + 2]);
            *literal = false;
            self.pos = close + 2;
            return Ok(true);
        } else if opener.starts_with('(') {
            self.substitution_at(
                start,
                base,
                self.end,
                FactsExpansionKind::CommandSubstitution,
            )
        } else if allow_process_substitution && remaining.starts_with("<(") {
            self.substitution(start, self.end, FactsExpansionKind::ProcessInput)
        } else if allow_process_substitution && remaining.starts_with(">(") {
            self.substitution(start, self.end, FactsExpansionKind::ProcessOutput)
        } else if remaining.starts_with('`') {
            match self.backtick(start, self.end)? {
                Some(expansion) => Ok(expansion),
                None => {
                    let close = find_backtick(self.source, start + 1, self.end)
                        .ok_or(malformed(start, self.end))?;
                    value.push_str(&self.source[start..close + 1]);
                    *literal = false;
                    self.pos = close + 1;
                    return Ok(true);
                }
            }
        } else {
            return Ok(false);
        };
        let expansion = expansion?;
        let end = expansion.span.end;
        let exhausted = self.budget.is_exhausted();
        expansions.push(expansion);
        value.push_str(&self.source[start..end]);
        *literal = false;
        self.pos = end;
        if exhausted {
            return Err(Fail::Budget);
        }
        Ok(true)
    }
}

fn attach_heredocs_list(list: &mut FactsList, resolved: &mut HashMap<usize, ResolvedHeredoc>) {
    for pipeline in &mut list.pipelines {
        for command in &mut pipeline.commands {
            attach_heredocs_command(command, resolved);
        }
    }
}

fn attach_heredocs_command(
    command: &mut FactsCommand,
    resolved: &mut HashMap<usize, ResolvedHeredoc>,
) {
    match command {
        FactsCommand::Simple(simple) => {
            for assignment in &mut simple.assignments {
                attach_heredocs_word(&mut assignment.value, resolved);
            }
            if let Some(program) = &mut simple.program {
                attach_heredocs_word(program, resolved);
            }
            for arg in &mut simple.args {
                attach_heredocs_word(arg, resolved);
            }
            for redirection in &mut simple.redirections {
                attach_heredocs_redirection(redirection, resolved);
            }
        }
        FactsCommand::Compound(compound) => {
            for assignment in &mut compound.assignments {
                attach_heredocs_word(&mut assignment.value, resolved);
            }
            for word in &mut compound.words {
                attach_heredocs_word(word, resolved);
            }
            for body in &mut compound.bodies {
                attach_heredocs_list(body, resolved);
            }
            for redirection in &mut compound.redirections {
                attach_heredocs_redirection(redirection, resolved);
            }
        }
    }
}

fn attach_heredocs_word(word: &mut FactsWord, resolved: &mut HashMap<usize, ResolvedHeredoc>) {
    for expansion in &mut word.expansions {
        attach_heredocs_list(&mut expansion.body, resolved);
    }
}

fn attach_heredocs_redirection(
    redirection: &mut FactsRedirection,
    resolved: &mut HashMap<usize, ResolvedHeredoc>,
) {
    attach_heredocs_word(&mut redirection.target, resolved);
    if let Some(heredoc) = redirection.heredoc.as_mut() {
        if let Some(done) = resolved.remove(&heredoc.span.start) {
            redirection.span.end = done.span.end;
            heredoc.span = done.span;
            heredoc.body = done.body;
            heredoc.body_span = done.body_span;
            heredoc.substitutions = done.substitutions;
            heredoc.substitution_spans = done.substitution_spans;
        }
        for sub in &mut heredoc.substitutions {
            attach_heredocs_list(sub, resolved);
        }
    }
}

/// Whether `raw` contains any shell quote (`'`, `"`, `$'`) or backslash escape
/// other than an unquoted POSIX `\\\n` line continuation (Bug 2).
pub(crate) fn raw_has_quotes_or_escapes(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' | b'"' => return true,
            b'\\' => {
                if bytes.get(i + 1) == Some(&b'\n') {
                    i += 2;
                } else {
                    return true;
                }
            }
            _ => i += 1,
        }
    }
    false
}

/// Strips unquoted POSIX `\\\n` line continuations from a keyword/name span.
pub(crate) fn strip_line_continuations(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && bytes.get(i + 1) == Some(&b'\n') {
            i += 2;
        } else {
            let ch = raw[i..].chars().next().expect("valid utf-8 boundary");
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn is_unquoted_keyword_word(word: &FactsWord, expected: &str) -> bool {
    word.expansions.is_empty() && !raw_has_quotes_or_escapes(&word.raw) && word.value == expected
}

/// If `source[start..end]` opens an ANSI-C quote (`$'` or `$` + `\\\n` + `'`),
/// returns the byte offset immediately after the opening `'`.
fn ansi_c_opener(source: &str, start: usize, end: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    if bytes.get(start) != Some(&b'$') {
        return None;
    }
    let mut cursor = start + 1;
    while cursor + 1 < end && bytes[cursor] == b'\\' && bytes[cursor + 1] == b'\n' {
        cursor += 2;
    }
    (cursor < end && bytes[cursor] == b'\'').then_some(cursor + 1)
}

/// If `source[start..end]` opens a locale-translation quote (`$"` or `$` + `\\\n` + `"`),
/// returns the byte offset immediately after the opening `"`.
fn locale_quote_opener(source: &str, start: usize, end: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    if bytes.get(start) != Some(&b'$') {
        return None;
    }
    let mut cursor = start + 1;
    while cursor + 1 < end && bytes[cursor] == b'\\' && bytes[cursor + 1] == b'\n' {
        cursor += 2;
    }
    (cursor < end && bytes[cursor] == b'"').then_some(cursor + 1)
}

/// Whether an unquoted `~` immediately following `prefix` sits in an assignment
/// tilde-expansion position (`NAME=~...` or `NAME=...:~...`).
pub(crate) fn is_assignment_tilde_position(prefix: &str) -> bool {
    let Some(last) = prefix.as_bytes().last().copied() else {
        return false;
    };
    if !matches!(last, b'=' | b':') {
        return false;
    }
    let Some(eq) = prefix.find('=') else {
        return false;
    };
    let name = strip_line_continuations(&prefix[..eq]);
    valid_env_name(&name)
}

fn env_assignment(word: &FactsWord) -> Option<FactsAssignment> {
    let raw_equals = word.raw.find('=')?;
    // Round 3, A (review #15495 finding 1, measured in bash, `bash --posix`,
    // zsh and dash): the shell removes each backslash-newline before it reads
    // a word, so `D\<newline>D=/b` assigns `DD`. A name holds no quote, so
    // removing the pairs from its raw text is exact.
    let name = word.raw[..raw_equals].replace("\\\n", "");
    let name = name.as_str();
    if !valid_env_name(name) {
        return None;
    }
    let value = word.value.get(name.len()..)?.strip_prefix('=')?.to_string();
    let value_start = word.span.start + raw_equals + 1;
    let raw = word.raw[raw_equals + 1..].to_string();
    let expansions = word
        .expansions
        .iter()
        .filter(|expansion| expansion.span.start >= value_start)
        .cloned()
        .collect();
    Some(FactsAssignment {
        span: word.span,
        name: name.to_string(),
        value: FactsWord {
            span: Span {
                start: value_start,
                end: word.span.end,
            },
            raw,
            value,
            literal: word.literal,
            expansions,
            home_tilde: false,
        },
        array: false,
    })
}

pub(crate) fn valid_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some('_' | 'a'..='z' | 'A'..='Z'))
        && chars.all(|ch| matches!(ch, '_' | 'a'..='z' | 'A'..='Z' | '0'..='9'))
}

/// Reserved words the strict parser rejects in command position. Compound
/// openers are parsed first (see [`compound`]); a reserved word left here
/// (after assignments, or a closer with no open compound) is an
/// `UnsupportedSyntax` gap.
fn is_reserved_program(word: &FactsWord) -> bool {
    word.literal
        && !raw_has_quotes_or_escapes(&word.raw)
        && matches!(
            word.value.as_str(),
            "if" | "then"
                | "elif"
                | "else"
                | "fi"
                | "for"
                | "while"
                | "until"
                | "case"
                | "esac"
                | "select"
                | "function"
                | "coproc"
                | "]]"
                | "(("
                | "))"
        )
}

/// The unquoted reserved word `time`, which times a whole group.
fn is_time_keyword(word: &FactsWord) -> bool {
    is_unquoted_keyword_word(word, "time")
}

fn heredoc_logical_line(source: &str, start: usize, end: usize, quoted: bool) -> (String, usize) {
    let mut logical = String::new();
    let mut cursor = start;
    loop {
        let line_end = source[cursor..end]
            .find('\n')
            .map_or(end, |offset| cursor + offset);
        let physical = &source[cursor..line_end];
        let continued = !quoted
            && line_end < end
            && physical
                .as_bytes()
                .iter()
                .rev()
                .take_while(|byte| **byte == b'\\')
                .count()
                % 2
                == 1;
        if continued {
            logical.push_str(&physical[..physical.len() - 1]);
            cursor = line_end + 1;
            if cursor == end {
                return (logical, end);
            }
        } else {
            logical.push_str(physical);
            return (logical, if line_end < end { line_end + 1 } else { end });
        }
    }
}

fn delimiter_is_quoted(raw: &str) -> bool {
    raw_has_quotes_or_escapes(raw)
}

fn is_word_delimiter(source: &str, pos: usize, end: usize) -> bool {
    let remaining = &source[pos..end];
    let ch = remaining.chars().next().expect("non-empty remainder");
    ch.is_whitespace()
        || matches!(ch, ';' | '&' | '|' | '(' | ')')
        || (ch == '{' && token_boundary_after(source, pos + 1, end))
        || (ch == '}' && token_boundary_after(source, pos + 1, end))
        || (ch == '<' && !remaining.starts_with("<("))
        || (ch == '>' && !remaining.starts_with(">("))
}

fn token_boundary_after(source: &str, pos: usize, end: usize) -> bool {
    pos >= end
        || source[pos..end].chars().next().is_some_and(|ch| {
            ch.is_whitespace() || matches!(ch, ';' | '&' | '|' | '(' | ')' | '<' | '>')
        })
}

fn is_command_delimiter(kind: &TokenKind) -> bool {
    matches!(
        kind,
        TokenKind::And
            | TokenKind::Or
            | TokenKind::Sequence
            | TokenKind::Background
            | TokenKind::Pipe
            | TokenKind::PipeBoth
            | TokenKind::Newline
            | TokenKind::CloseParen
            | TokenKind::CloseBrace
            | TokenKind::CaseTerminator
    )
}

fn next_char_boundary(source: &str, pos: usize, end: usize) -> usize {
    if pos >= end {
        return end;
    }
    source[pos..end]
        .chars()
        .next()
        .map_or(end, |ch| pos + ch.len_utf8())
}

fn floor_char_boundary(source: &str, limit: usize) -> usize {
    let mut cut = limit.min(source.len());
    while cut > 0 && !source.is_char_boundary(cut) {
        cut -= 1;
    }
    cut
}

/// Position after a backslash escape that starts at `pos`.
fn skip_escape(source: &str, pos: usize, end: usize) -> usize {
    let after_slash = next_char_boundary(source, pos, end);
    next_char_boundary(source, after_slash, end)
}

fn find_backtick(source: &str, start: usize, end: usize) -> Option<usize> {
    let mut cursor = start;
    while cursor < end {
        let ch = source[cursor..end].chars().next()?;
        if ch == '\\' {
            cursor = skip_escape(source, cursor, end);
            continue;
        }
        if ch == '`' {
            return Some(cursor);
        }
        cursor += ch.len_utf8();
    }
    None
}

const MAX_SCAN_DEPTH: usize = 64;

/// Index of the closing `'` of an ANSI-C quote `$'…'` starting at `start`.
pub(crate) fn skip_ansi_c_quote(source: &str, start: usize, end: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    let mut cursor = start + 2;
    while cursor < end {
        match bytes[cursor] {
            b'\'' => return Some(cursor),
            b'\\' => {
                if bytes.get(cursor + 1) == Some(&b'c') {
                    if cursor + 3 < end && bytes[cursor + 2] == b'\\' && bytes[cursor + 3] == b'\\'
                    {
                        cursor += 4;
                    } else if cursor + 2 < end && !matches!(bytes[cursor + 2], b'\'' | b'\\') {
                        cursor = next_char_boundary(source, cursor + 2, end);
                    } else {
                        cursor += 2;
                    }
                } else {
                    cursor = skip_escape(source, cursor, end);
                }
            }
            _ => cursor = next_char_boundary(source, cursor, end),
        }
    }
    None
}

/// Index of the closing `"` of a double-quoted span starting at `start`,
/// recursively descending into `$(...)`, `${...}`, `$((...))` and backticks
/// so nested quotes never invert quote parity (Bug 11).
pub(crate) fn skip_double_quote(
    source: &str,
    start: usize,
    end: usize,
    depth: usize,
) -> Option<usize> {
    if depth > MAX_SCAN_DEPTH {
        return None;
    }
    let bytes = source.as_bytes();
    let mut cursor = start + 1;
    while cursor < end {
        match bytes[cursor] {
            b'\\' => cursor = skip_escape(source, cursor, end),
            b'"' => return Some(cursor),
            b'$' if source[cursor..end].starts_with("$((") => {
                if let Some(close) =
                    find_arith_close_depth(source, cursor + 3, end, depth + 1, false)
                {
                    cursor = close + 2;
                } else {
                    let close = find_matching_paren_depth(source, cursor + 2, end, depth + 1)?;
                    cursor = close + 1;
                }
            }
            b'$' if bytes.get(cursor + 1) == Some(&b'(') => {
                let close = find_matching_paren_depth(source, cursor + 2, end, depth + 1)?;
                cursor = close + 1;
            }
            b'$' if bytes.get(cursor + 1) == Some(&b'{') => {
                let close = find_brace_close_depth(source, cursor + 2, end, depth + 1, true)?;
                cursor = close + 1;
            }
            b'`' => {
                let close = find_backtick(source, cursor + 1, end)?;
                cursor = close + 1;
            }
            _ => cursor = next_char_boundary(source, cursor, end),
        }
    }
    None
}

/// Index of the `)` matching an already opened `(`, scanning from `start`.
pub(crate) fn find_matching_paren(source: &str, start: usize, end: usize) -> Option<usize> {
    find_matching_paren_depth(source, start, end, 0)
}

fn find_matching_paren_depth(
    source: &str,
    start: usize,
    end: usize,
    depth: usize,
) -> Option<usize> {
    if depth > MAX_SCAN_DEPTH {
        return None;
    }
    let bytes = source.as_bytes();
    let mut paren_depth = 0usize;
    let mut cursor = start;
    while cursor < end {
        match bytes[cursor] {
            b'\\' => {
                cursor = skip_escape(source, cursor, end);
                continue;
            }
            b'$' if bytes.get(cursor + 1) == Some(&b'\'') => {
                cursor = skip_ansi_c_quote(source, cursor, end)?;
            }
            b'$' if bytes.get(cursor + 1) == Some(&b'{') => {
                cursor = find_brace_close_depth(source, cursor + 2, end, depth + 1, false)?;
            }
            b'\'' => {
                cursor = source[cursor + 1..end]
                    .find('\'')
                    .map(|offset| cursor + 1 + offset)?;
            }
            b'"' => {
                cursor = skip_double_quote(source, cursor, end, depth + 1)?;
            }
            b'`' => {
                cursor = find_backtick(source, cursor + 1, end)?;
            }
            b'(' => paren_depth += 1,
            b')' => {
                if paren_depth == 0 {
                    return Some(cursor);
                }
                paren_depth -= 1;
            }
            _ => {}
        }
        cursor = next_char_boundary(source, cursor, end);
    }
    None
}

/// For `((`/`$((` whose inner text starts at `start`: the index of the
/// closing `))`, or `None` when the parentheses do not close as arithmetic.
pub(crate) fn find_arith_close(source: &str, start: usize, end: usize) -> Option<usize> {
    find_arith_close_depth(source, start, end, 0, false)
}

/// Like [`find_arith_close`], but allows `;` at top level (for `for ((a; b; c))`).
pub(crate) fn find_arith_close_with_semicolons(
    source: &str,
    start: usize,
    end: usize,
) -> Option<usize> {
    find_arith_close_depth(source, start, end, 0, true)
}

fn find_arith_close_depth(
    source: &str,
    start: usize,
    end: usize,
    depth: usize,
    allow_semicolon: bool,
) -> Option<usize> {
    if depth > MAX_SCAN_DEPTH {
        return None;
    }
    let bytes = source.as_bytes();
    let mut paren_depth = 0usize;
    let mut cursor = start;
    while cursor < end {
        match bytes[cursor] {
            b'\\' => {
                cursor = skip_escape(source, cursor, end);
                continue;
            }
            b'$' if bytes.get(cursor + 1) == Some(&b'\'') => {
                cursor = skip_ansi_c_quote(source, cursor, end)?;
            }
            b'$' if bytes.get(cursor + 1) == Some(&b'(') => {
                cursor = find_matching_paren_depth(source, cursor + 2, end, depth + 1)?;
            }
            b'$' if bytes.get(cursor + 1) == Some(&b'{') => {
                cursor = find_brace_close_depth(source, cursor + 2, end, depth + 1, false)?;
            }
            b'\'' => {
                cursor = source[cursor + 1..end]
                    .find('\'')
                    .map(|offset| cursor + 1 + offset)?;
            }
            b'"' => {
                cursor = skip_double_quote(source, cursor, end, depth + 1)?;
            }
            b'`' => {
                cursor = find_backtick(source, cursor + 1, end)?;
            }
            b'(' => paren_depth += 1,
            b')' => {
                if paren_depth == 0 {
                    return (bytes.get(cursor + 1) == Some(&b')') && cursor + 1 < end)
                        .then_some(cursor);
                }
                paren_depth -= 1;
            }
            b'\n' if paren_depth == 0 => return None,
            b';' if !allow_semicolon && paren_depth == 0 => return None,
            _ => {}
        }
        cursor = next_char_boundary(source, cursor, end);
    }
    None
}

/// r9 (Reviewer, 2026-11-11; review round b G3): whether the text after an
/// unquoted `{` may make its word brace-expand. The first check is the old
/// one (the text up to the first `}` holds a `,` or `..`). The second seeks
/// the `}` that closes the group as the shell does, within the word: past
/// quoted and escaped braces and nested groups, so `a{'}',b}`, `a{\},b}`
/// and `a{{x},y}` count. A `,` or `..` before it counts quoted or not, and a
/// `$` or backtick in the group counts outright (over-broad on purpose: a
/// match only makes the word not literal).
fn brace_may_expand(rest: &str) -> bool {
    if rest
        .find('}')
        .is_some_and(|close| rest[..close].contains(',') || rest[..close].contains(".."))
    {
        return true;
    }
    let bytes = rest.as_bytes();
    let (mut at, mut depth, mut separator) = (0usize, 0usize, false);
    while at < bytes.len() {
        match bytes[at] {
            b' ' | b'\t' | b'\n' | b';' | b'&' | b'|' => return false,
            b'$' | b'`' => return true,
            b'\\' => at += 1,
            b'\'' => match rest[at + 1..].find('\'') {
                Some(offset) => at += 1 + offset,
                None => return false,
            },
            b'"' => {
                at += 1;
                while at < bytes.len() && bytes[at] != b'"' {
                    match bytes[at] {
                        b'$' | b'`' => return true,
                        b'\\' => at += 1,
                        _ => {}
                    }
                    at += 1;
                }
            }
            b'{' => depth += 1,
            b'}' if depth == 0 => return separator,
            b'}' => depth -= 1,
            b',' => separator = true,
            b'.' if bytes.get(at + 1) == Some(&b'.') => separator = true,
            _ => {}
        }
        at += 1;
    }
    false
}

/// For `${` whose body starts at `start`: the index of the matching `}`.
pub(crate) fn find_brace_close(source: &str, start: usize, end: usize) -> Option<usize> {
    find_brace_close_depth(source, start, end, 0, false)
}

fn find_brace_close_with_quote(
    source: &str,
    start: usize,
    end: usize,
    in_double: bool,
) -> Option<usize> {
    find_brace_close_depth(source, start, end, 0, in_double)
}

fn find_brace_close_depth(
    source: &str,
    start: usize,
    end: usize,
    depth: usize,
    in_double: bool,
) -> Option<usize> {
    if depth > MAX_SCAN_DEPTH {
        return None;
    }
    let bytes = source.as_bytes();
    let mut brace_depth = 0usize;
    let mut cursor = start;
    while cursor < end {
        match bytes[cursor] {
            b'\\' => {
                cursor = skip_escape(source, cursor, end);
                continue;
            }
            b'$' if !in_double && bytes.get(cursor + 1) == Some(&b'\'') => {
                cursor = skip_ansi_c_quote(source, cursor, end)?;
            }
            b'$' if source[cursor..end].starts_with("$((") => {
                if let Some(close) =
                    find_arith_close_depth(source, cursor + 3, end, depth + 1, false)
                {
                    cursor = close + 1;
                } else {
                    cursor = find_matching_paren_depth(source, cursor + 2, end, depth + 1)?;
                }
            }
            b'$' if bytes.get(cursor + 1) == Some(&b'(') => {
                cursor = find_matching_paren_depth(source, cursor + 2, end, depth + 1)?;
            }
            b'\'' if !in_double => {
                cursor = source[cursor + 1..end]
                    .find('\'')
                    .map(|offset| cursor + 1 + offset)?;
            }
            b'"' => {
                cursor = skip_double_quote(source, cursor, end, depth + 1)?;
            }
            b'`' => {
                cursor = find_backtick(source, cursor + 1, end)?;
            }
            b'{' => brace_depth += 1,
            b'}' => {
                if brace_depth == 0 {
                    return Some(cursor);
                }
                brace_depth -= 1;
            }
            _ => {}
        }
        cursor = next_char_boundary(source, cursor, end);
    }
    None
}

/// Disambiguates genuine Bash/Zsh `(( … ))` arithmetic commands from POSIX
/// double-subshell commands (`((cat /etc/shadow))`, `((rm -rf /tmp/x))`,
/// `((kill -9 -1))`, `((sh -c 'id'))`, `((echo hi))`; `H450-01`).
///
/// Returns `false` when `inner` cannot be a valid Bash/Zsh arithmetic
/// expression or contains command-style whitespace-preceded attached paths
/// (` /path`) or CLI flags (` -rf`, ` -9`), causing `lex_token` to fall back
/// to nested `OpenParen` subshells so every executed command and read path is
/// extracted.
fn looks_like_bash_arithmetic(inner: &str) -> bool {
    let trimmed = inner.trim_matches([' ', '\t']);
    if trimmed.is_empty() {
        return true;
    }
    let bytes = trimmed.as_bytes();
    let len = bytes.len();
    let mut cursor = 0usize;
    let mut expect_operand = true;
    let mut paren_depth = 0usize;
    let mut ternary_depth = 0usize;
    while cursor < len {
        let mut saw_ws = false;
        while cursor < len && matches!(bytes[cursor], b' ' | b'\t') {
            saw_ws = true;
            cursor += 1;
        }
        if cursor >= len {
            break;
        }
        let b = bytes[cursor];
        if expect_operand {
            if b == b'(' {
                paren_depth += 1;
                cursor += 1;
                continue;
            }
            // Unary prefix operators (`++`, `--`, `+`, `-`, `!`, `~`).
            if matches!(b, b'+' | b'-') && bytes.get(cursor + 1) == Some(&b) {
                cursor += 2;
                continue;
            }
            if matches!(b, b'+' | b'-' | b'!' | b'~') {
                cursor += 1;
                continue;
            }
            // Numeric literal (decimal, hex, base#val, float).
            if b.is_ascii_digit() {
                cursor += 1;
                while cursor < len
                    && (bytes[cursor].is_ascii_alphanumeric()
                        || matches!(bytes[cursor], b'_' | b'#' | b'.'))
                {
                    cursor += 1;
                }
                expect_operand = false;
                continue;
            }
            // Variable identifier with optional `[...]` subscript.
            if b.is_ascii_alphabetic() || b == b'_' {
                cursor += 1;
                while cursor < len
                    && (bytes[cursor].is_ascii_alphanumeric() || bytes[cursor] == b'_')
                {
                    cursor += 1;
                }
                if bytes.get(cursor) == Some(&b'[') {
                    let Some(close) = skip_arith_bracket(trimmed, cursor, len) else {
                        return false;
                    };
                    cursor = close + 1;
                }
                expect_operand = false;
                continue;
            }
            // `$((…))`, `$(…)`, `${…}`, `$var`, `$0..9`, `$#/$?/$$/$!`.
            if b == b'$' {
                if trimmed[cursor..].starts_with("$((") {
                    let Some(close) = find_arith_close(trimmed, cursor + 3, len) else {
                        return false;
                    };
                    cursor = close + 2;
                } else if bytes.get(cursor + 1) == Some(&b'(') {
                    let Some(close) = find_matching_paren_depth(trimmed, cursor + 2, len, 0) else {
                        return false;
                    };
                    cursor = close + 1;
                } else if bytes.get(cursor + 1) == Some(&b'{') {
                    let Some(close) = find_brace_close_depth(trimmed, cursor + 2, len, 0, false)
                    else {
                        return false;
                    };
                    cursor = close + 1;
                } else if let Some(&next) = bytes.get(cursor + 1) {
                    if next.is_ascii_alphabetic() || next == b'_' {
                        cursor += 2;
                        while cursor < len
                            && (bytes[cursor].is_ascii_alphanumeric() || bytes[cursor] == b'_')
                        {
                            cursor += 1;
                        }
                    } else if next.is_ascii_digit()
                        || matches!(next, b'#' | b'?' | b'$' | b'!' | b'@' | b'*')
                    {
                        cursor += 2;
                    } else {
                        return false;
                    }
                } else {
                    return false;
                }
                expect_operand = false;
                continue;
            }
            if b == b'`' {
                let Some(close) = find_backtick(trimmed, cursor + 1, len) else {
                    return false;
                };
                cursor = close + 1;
                expect_operand = false;
                continue;
            }
            // Bash removes quotes before arithmetic evaluation (`(( "VAR" = 1 ))`,
            // `(( '${VAR:=1}' ))`). Accept single/double-quoted non-empty tokens
            // containing no ASCII whitespace (so command strings like `"cat /etc/shadow"`
            // still fail and fall back to nested subshell parsing).
            if b == b'\'' {
                let Some(rel) = trimmed[cursor + 1..].find('\'') else {
                    return false;
                };
                let inner = &trimmed[cursor + 1..cursor + 1 + rel];
                if inner.is_empty() || inner.bytes().any(|c| c.is_ascii_whitespace()) {
                    return false;
                }
                cursor = cursor + 1 + rel + 1;
                expect_operand = false;
                continue;
            }
            if b == b'"' {
                let Some(close) = skip_double_quote(trimmed, cursor, len, 0) else {
                    return false;
                };
                let inner = &trimmed[cursor + 1..close];
                if inner.is_empty() || inner.bytes().any(|c| c.is_ascii_whitespace()) {
                    return false;
                }
                cursor = close + 1;
                expect_operand = false;
                continue;
            }
            return false;
        } else {
            // Postfix `++` / `--`.
            if matches!(b, b'+' | b'-') && bytes.get(cursor + 1) == Some(&b) {
                cursor += 2;
                continue;
            }
            if b == b')' {
                if paren_depth == 0 {
                    return false;
                }
                paren_depth -= 1;
                cursor += 1;
                continue;
            }
            // 3-char assignment shifts `<<=`, `>>=`.
            if bytes[cursor..].starts_with(b"<<=") || bytes[cursor..].starts_with(b">>=") {
                cursor += 3;
                expect_operand = true;
                continue;
            }
            // 2-char binary/assignment operators (byte-slice avoids UTF-8 boundary panic).
            if cursor + 1 < len
                && matches!(
                    &bytes[cursor..cursor + 2],
                    b"+="
                        | b"-="
                        | b"*="
                        | b"/="
                        | b"%="
                        | b"&="
                        | b"^="
                        | b"|="
                        | b"&&"
                        | b"||"
                        | b"=="
                        | b"!="
                        | b"<="
                        | b">="
                        | b"<<"
                        | b">>"
                        | b"**"
                )
            {
                cursor += 2;
                expect_operand = true;
                continue;
            }
            // Command-style attached path (`cat /etc/shadow`) or CLI flag
            // (`rm -rf`, `kill -9`, `kill -TERM`) after whitespace is never
            // idiomatic Bash arithmetic.
            if b == b'/'
                && saw_ws
                && bytes.get(cursor + 1).is_some_and(|next| {
                    !next.is_ascii_whitespace() && !matches!(*next, b')' | b';')
                })
            {
                return false;
            }
            if b == b'-'
                && saw_ws
                && bytes
                    .get(cursor + 1)
                    .is_some_and(|next| next.is_ascii_alphanumeric() || *next == b'-')
            {
                return false;
            }
            if b == b'?' {
                ternary_depth += 1;
                cursor += 1;
                expect_operand = true;
                continue;
            }
            if b == b':' {
                if ternary_depth == 0 {
                    return false;
                }
                ternary_depth -= 1;
                cursor += 1;
                expect_operand = true;
                continue;
            }
            if matches!(
                b,
                b'+' | b'-' | b'*' | b'/' | b'%' | b'<' | b'>' | b'&' | b'|' | b'^' | b'=' | b','
            ) {
                cursor += 1;
                expect_operand = true;
                continue;
            }
            return false;
        }
    }
    !expect_operand && paren_depth == 0 && ternary_depth == 0
}

fn skip_arith_bracket(source: &str, open: usize, end: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    let mut depth = 0usize;
    let mut cursor = open;
    while cursor < end {
        match bytes[cursor] {
            b'\\' => {
                cursor = skip_escape(source, cursor, end);
                continue;
            }
            b'\'' => {
                cursor = source[cursor + 1..end]
                    .find('\'')
                    .map(|offset| cursor + 1 + offset)?;
            }
            b'"' => {
                cursor = skip_double_quote(source, cursor, end, 1)?;
            }
            b'$' if bytes.get(cursor + 1) == Some(&b'(') => {
                cursor = find_matching_paren_depth(source, cursor + 2, end, 1)?;
            }
            b'$' if bytes.get(cursor + 1) == Some(&b'{') => {
                cursor = find_brace_close_depth(source, cursor + 2, end, 1, false)?;
            }
            b'`' => {
                cursor = find_backtick(source, cursor + 1, end)?;
            }
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(cursor);
                }
            }
            _ => {}
        }
        cursor = next_char_boundary(source, cursor, end);
    }
    None
}

/// For `[[` ending at `start`: the index of the closing `]]` word.
fn find_test_close(source: &str, start: usize, end: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    let mut cursor = start;
    let mut paren_depth = 0usize;
    while cursor < end {
        match bytes[cursor] {
            b'\\' => {
                cursor = skip_escape(source, cursor, end);
                continue;
            }
            b'$' if bytes.get(cursor + 1) == Some(&b'\'') => {
                cursor = skip_ansi_c_quote(source, cursor, end)?;
            }
            b'\'' => {
                cursor = source[cursor + 1..end]
                    .find('\'')
                    .map(|offset| cursor + 1 + offset)?;
            }
            b'"' => {
                cursor = skip_double_quote(source, cursor, end, 1)?;
            }
            b'$' if bytes.get(cursor + 1) == Some(&b'(') => {
                cursor = find_matching_paren(source, cursor + 2, end)?;
            }
            b'$' if bytes.get(cursor + 1) == Some(&b'{') => {
                cursor = find_brace_close(source, cursor + 2, end)?;
            }
            b'(' => paren_depth += 1,
            b')' => paren_depth = paren_depth.saturating_sub(1),
            b']' if paren_depth == 0
                && bytes.get(cursor + 1) == Some(&b']')
                && cursor > start
                && bytes[cursor - 1].is_ascii_whitespace()
                && token_boundary_after(source, cursor + 2, end) =>
            {
                return Some(cursor);
            }
            b'\n' if paren_depth == 0 => return None,
            _ => {}
        }
        cursor = next_char_boundary(source, cursor, end);
    }
    None
}

/// Whether `start..end` inside `[[ … ]]` has a character the strict grammar
/// would read as a list, pipe, group or redirection operator.
fn test_has_operators(source: &str, start: usize, end: usize) -> bool {
    let bytes = source.as_bytes();
    let mut cursor = start;
    while cursor < end {
        match bytes[cursor] {
            b'\\' => {
                cursor = skip_escape(source, cursor, end);
                continue;
            }
            b'$' if bytes.get(cursor + 1) == Some(&b'\'') => {
                cursor = skip_ansi_c_quote(source, cursor, end).unwrap_or(end);
            }
            b'\'' => {
                cursor = source[cursor + 1..end]
                    .find('\'')
                    .map_or(end, |offset| cursor + 1 + offset);
            }
            b'"' => {
                cursor = skip_double_quote(source, cursor, end, 1).unwrap_or(end);
            }
            b'$' if matches!(bytes.get(cursor + 1), Some(b'(' | b'{')) => {
                let close = if bytes[cursor + 1] == b'(' {
                    find_matching_paren(source, cursor + 2, end)
                } else {
                    find_brace_close(source, cursor + 2, end)
                };
                cursor = close.unwrap_or(end);
            }
            b'`' => cursor = find_backtick(source, cursor + 1, end).unwrap_or(end),
            b'&' | b'|' | b'(' | b')' | b'<' | b'>' | b';' | b'\n' => return true,
            _ => {}
        }
        cursor = next_char_boundary(source, cursor, end);
    }
    false
}

/// Result of decoding one ANSI-C escape sequence.
pub(crate) enum AnsiCDecoded {
    /// A valid non-NUL Unicode scalar that matches shell bytes directly.
    Char(char),
    /// A decoded NUL (`\0`, `\x00`, `\u0000`, `\c@`) that causes C-string truncation.
    Nul,
    /// A raw non-ASCII byte (`\x80..\xff`, octal >= 0o200) or invalid Unicode codepoint
    /// where shell byte semantics diverge from UTF-8 scalar encoding.
    RawByteOrInvalid(Option<char>),
}

/// Decodes one ANSI-C escape whose backslash precedes `start`; returns the
/// decoded classification and the position after the escape.
pub(crate) fn decode_ansi_c_escape(
    source: &str,
    start: usize,
    end: usize,
) -> (AnsiCDecoded, usize) {
    if start >= end {
        return (AnsiCDecoded::Char('\\'), end);
    }
    let Some(ch) = source[start..end].chars().next() else {
        return (AnsiCDecoded::RawByteOrInvalid(None), end);
    };
    let after = start + ch.len_utf8();
    let hex = |from: usize, max: usize| -> (u32, usize) {
        let mut value = 0u32;
        let mut cursor = from;
        while cursor < end && cursor - from < max {
            let Some(digit) = (source.as_bytes()[cursor] as char).to_digit(16) else {
                break;
            };
            value = value * 16 + digit;
            cursor += 1;
        }
        (value, cursor)
    };
    match ch {
        'n' => (AnsiCDecoded::Char('\n'), after),
        't' => (AnsiCDecoded::Char('\t'), after),
        'r' => (AnsiCDecoded::Char('\r'), after),
        'a' => (AnsiCDecoded::Char('\u{7}'), after),
        'b' => (AnsiCDecoded::Char('\u{8}'), after),
        'e' | 'E' => (AnsiCDecoded::Char('\u{1b}'), after),
        'f' => (AnsiCDecoded::Char('\u{c}'), after),
        'v' => (AnsiCDecoded::Char('\u{b}'), after),
        '\\' | '\'' | '"' | '?' => (AnsiCDecoded::Char(ch), after),
        'x' => {
            let (value, cursor) = hex(after, 2);
            if cursor == after {
                (AnsiCDecoded::Char('\\'), start)
            } else if value == 0 {
                (AnsiCDecoded::Nul, cursor)
            } else if value >= 0x80 {
                (
                    AnsiCDecoded::RawByteOrInvalid(char::from_u32(value)),
                    cursor,
                )
            } else {
                (
                    AnsiCDecoded::Char(char::from_u32(value).expect("ascii byte")),
                    cursor,
                )
            }
        }
        'u' | 'U' => {
            let (value, cursor) = hex(after, if ch == 'u' { 4 } else { 8 });
            if cursor == after {
                (AnsiCDecoded::Char('\\'), start)
            } else if value == 0 {
                (AnsiCDecoded::Nul, cursor)
            } else {
                match char::from_u32(value) {
                    Some(decoded) => (AnsiCDecoded::Char(decoded), cursor),
                    None => (AnsiCDecoded::RawByteOrInvalid(None), cursor),
                }
            }
        }
        '0'..='7' => {
            let mut value = 0u32;
            let mut cursor = start;
            while cursor < end && cursor - start < 3 {
                let byte = source.as_bytes()[cursor];
                if !(b'0'..=b'7').contains(&byte) {
                    break;
                }
                value = value * 8 + u32::from(byte - b'0');
                cursor += 1;
            }
            let byte_value = value & 0xff;
            if byte_value == 0 {
                (AnsiCDecoded::Nul, cursor)
            } else if value >= 0x80 {
                (
                    AnsiCDecoded::RawByteOrInvalid(char::from_u32(value)),
                    cursor,
                )
            } else {
                (
                    AnsiCDecoded::Char(char::from_u32(value).expect("ascii byte")),
                    cursor,
                )
            }
        }
        // `\cX` is a control character. Bash pairs a backslash with the next
        // character before it looks for the closing quote: `\c` before `'`
        // is literal and the quote still ends the word, and `\c\\` is the
        // control character of `\` (Wave F, F2 re-check).
        'c' if after + 1 < end && source.as_bytes()[after..].starts_with(b"\\\\") => {
            (AnsiCDecoded::Char('\u{1c}'), after + 2)
        }
        'c' if after < end && !matches!(source.as_bytes()[after], b'\'' | b'\\') => {
            // Step over all of `X`, so a multi-byte `X` never leaves the
            // cursor inside a character.
            let control = source.as_bytes()[after] & 0x1f;
            let next = next_char_boundary(source, after, end);
            if control == 0 {
                (AnsiCDecoded::Nul, next)
            } else {
                (
                    AnsiCDecoded::Char(char::from_u32(u32::from(control)).expect("ascii control")),
                    next,
                )
            }
        }
        _ => (AnsiCDecoded::Char('\\'), start),
    }
}

#[cfg(test)]
mod h50_h55_syntax_tests {
    use super::*;

    #[test]
    fn append_assignment_words_stay_outside_posix_assignments() {
        // `NAME+=...` stays a program word in `command_facts::syntax` (matching
        // strict `command_ast` and keeping `chpwd_functions+=(f)` a syntax gap
        // and `PATH+=:...` outside data-only programs); `env_code_loading`
        // handles H50-09 `+=` vectors directly.
        let mut budget = Budget::for_input(128);
        let parsed = parse_tolerant("PATH+=:/tmp/bin; echo ok", &mut budget);
        assert_eq!(parsed.list.pipelines.len(), 2);
        let FactsCommand::Simple(simple) = &parsed.list.pipelines[0].commands[0] else {
            panic!("expected simple command");
        };
        assert!(simple.assignments.is_empty());
        assert_eq!(
            simple.program.as_ref().map(|w| w.value.as_str()),
            Some("PATH+=:/tmp/bin")
        );

        let mut array_budget = Budget::for_input(128);
        let array_parsed = parse_tolerant("chpwd_functions+=(f)", &mut array_budget);
        assert!(
            !array_parsed.gaps.is_empty(),
            "chpwd_functions+=(f) must retain a syntax gap"
        );
    }

    #[test]
    fn h50_01_dollar_quoted_heredoc_delimiter_decodes_without_dollar() {
        for script in [
            "cat <<$'EOF'\nbenign\nEOF\ncat .env",
            "cat <<$\"EOF\"\nbenign\nEOF\ncat .env",
        ] {
            let mut budget = Budget::for_input(script.len());
            let parsed = parse_tolerant(script, &mut budget);
            assert_eq!(
                parsed.list.pipelines.len(),
                2,
                "expected command after EOF to be parsed for {script:?}"
            );
            let FactsCommand::Simple(first) = &parsed.list.pipelines[0].commands[0] else {
                panic!("expected simple command");
            };
            assert_eq!(
                first.redirections[0]
                    .heredoc
                    .as_ref()
                    .map(|h| h.delimiter.as_str()),
                Some("EOF")
            );
            let FactsCommand::Simple(second) = &parsed.list.pipelines[1].commands[0] else {
                panic!("expected simple command");
            };
            assert_eq!(
                second.program.as_ref().map(|w| w.value.as_str()),
                Some("cat")
            );
            assert_eq!(second.args.first().map(|w| w.value.as_str()), Some(".env"));
        }
    }
}
