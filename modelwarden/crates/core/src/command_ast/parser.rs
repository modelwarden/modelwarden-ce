use std::collections::HashMap;

use super::{
    AstError, CommandAst, CommandGroup, EnvAssignment, ExpansionKind, GroupKind, Heredoc,
    ListOperator, MAX_AST_INPUT_BYTES, MAX_AST_RECURSION_DEPTH, MAX_AST_TOKENS, PipeOperator,
    Pipeline, Redirection, RedirectionKind, ShellWord, Span, Subcommand, WordExpansion,
};
use crate::command_facts::syntax::{
    AnsiCDecoded, decode_ansi_c_escape, find_brace_close, is_assignment_tilde_position,
    raw_has_quotes_or_escapes, strip_line_continuations,
};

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
    embedded_subshells: Vec<CommandAst>,
}

#[derive(Default)]
struct Budget {
    tokens: usize,
    resolved_heredocs: HashMap<usize, ResolvedHeredoc>,
}

impl Budget {
    fn token(&mut self) -> Result<(), AstError> {
        self.tokens += 1;
        if self.tokens > MAX_AST_TOKENS {
            Err(AstError::TokenCountExceeded)
        } else {
            Ok(())
        }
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
    Word(ShellWord),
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Closing {
    Paren,
    Brace,
}

struct Parser<'source, 'budget> {
    source: &'source str,
    pos: usize,
    end: usize,
    depth: usize,
    budget: &'budget mut Budget,
    lookahead: Option<Token>,
    /// Line-scoped FIFO queue of heredocs waiting for the next physical newline,
    /// shared across `( ... )`, `{ ...; }`, and pipelines on the same line (Bug 1).
    pending_heredocs: Vec<PendingHeredoc>,
}

pub fn parse_command(source: &str) -> Result<CommandAst, AstError> {
    if source.len() > MAX_AST_INPUT_BYTES {
        return Err(AstError::InputBytesLimitExceeded);
    }
    if let Some(offset) = source.as_bytes().iter().position(|byte| *byte == 0) {
        return Err(AstError::UnsupportedSyntax {
            span: Span {
                start: offset,
                end: offset + 1,
            },
        });
    }
    let mut budget = Budget::default();
    let mut parser = Parser {
        source,
        pos: 0,
        end: source.len(),
        depth: 0,
        budget: &mut budget,
        lookahead: None,
        pending_heredocs: Vec::new(),
    };
    let (mut ast, closing) = parser.parse_ast(None)?;
    debug_assert!(closing.is_none());
    if let Some(first) = parser.pending_heredocs.first() {
        return Err(AstError::UnterminatedHeredoc {
            offset: first.span.end,
        });
    }
    attach_heredocs(&mut ast, &mut budget.resolved_heredocs);
    Ok(ast)
}

impl<'source, 'budget> Parser<'source, 'budget> {
    fn parse_ast(&mut self, stop: Option<Closing>) -> Result<(CommandAst, Option<Span>), AstError> {
        if self.depth > MAX_AST_RECURSION_DEPTH {
            return Err(AstError::RecursionLimitExceeded);
        }

        let range_start = self.pos;
        let mut pipelines = Vec::new();
        let mut operators = Vec::new();
        let mut trailing_operator = None;
        let mut pending_separator: Option<ListOperator> = None;
        let mut pending_separator_is_explicit = false;

        loop {
            let mut crossed_newline = false;
            while matches!(self.peek_kind()?, Some(TokenKind::Newline)) {
                self.next_token()?;
                crossed_newline = true;
            }
            if crossed_newline && !pipelines.is_empty() && pending_separator.is_none() {
                pending_separator = Some(ListOperator::Sequence);
                pending_separator_is_explicit = false;
            }

            if self.at_stop(stop)? {
                let close = if stop.is_some() {
                    Some(self.next_token()?.expect("stop token was peeked").span)
                } else {
                    None
                };
                if matches!(
                    pending_separator,
                    Some(ListOperator::And | ListOperator::Or)
                ) {
                    return Err(AstError::UnexpectedEnd {
                        offset: close.map_or(self.pos, |span| span.start),
                    });
                }
                if let Some(separator) = pending_separator.take()
                    && (pending_separator_is_explicit
                        || !matches!(separator, ListOperator::Sequence))
                {
                    trailing_operator = Some(separator);
                }
                let range_end = close.map_or(self.pos, |span| span.start);
                return Ok((
                    self.finish_ast(
                        range_start,
                        range_end,
                        pipelines,
                        operators,
                        trailing_operator,
                    ),
                    close,
                ));
            }

            if self.peek_kind()?.is_none() {
                if stop.is_some() {
                    return Err(AstError::UnexpectedEnd { offset: self.end });
                }
                if matches!(
                    pending_separator,
                    Some(ListOperator::And | ListOperator::Or)
                ) {
                    return Err(AstError::UnexpectedEnd { offset: self.end });
                }
                if let Some(separator) = pending_separator.take()
                    && (pending_separator_is_explicit
                        || !matches!(separator, ListOperator::Sequence))
                {
                    trailing_operator = Some(separator);
                }
                return Ok((
                    self.finish_ast(
                        range_start,
                        self.end,
                        pipelines,
                        operators,
                        trailing_operator,
                    ),
                    None,
                ));
            }

            if let Some(separator) = pending_separator.take() {
                operators.push(separator);
                pending_separator_is_explicit = false;
            }

            let pipeline = self.parse_pipeline()?;
            pipelines.push(pipeline);

            match self.peek_kind()? {
                Some(TokenKind::And) => {
                    self.next_token()?;
                    pending_separator = Some(ListOperator::And);
                    pending_separator_is_explicit = true;
                }
                Some(TokenKind::Or) => {
                    self.next_token()?;
                    pending_separator = Some(ListOperator::Or);
                    pending_separator_is_explicit = true;
                }
                Some(TokenKind::Sequence) => {
                    self.next_token()?;
                    pending_separator = Some(ListOperator::Sequence);
                    pending_separator_is_explicit = true;
                }
                Some(TokenKind::Background) => {
                    self.next_token()?;
                    pending_separator = Some(ListOperator::Background);
                    pending_separator_is_explicit = true;
                }
                Some(TokenKind::Newline) => {
                    self.next_token()?;
                    pending_separator = Some(ListOperator::Sequence);
                    pending_separator_is_explicit = false;
                }
                None => {
                    if stop.is_none() && !self.pending_heredocs.is_empty() {
                        let offset = pipelines
                            .last()
                            .map_or(self.end, |pipeline| pipeline.span.end);
                        return Err(AstError::UnterminatedHeredoc { offset });
                    }
                }
                Some(kind) if is_closing(kind, stop) => {}
                Some(_) => {
                    let span = self.peek_token()?.expect("token was peeked").span;
                    return Err(AstError::UnexpectedToken { span });
                }
            }

            if pending_separator.is_some()
                && stop.is_none()
                && !self.pending_heredocs.is_empty()
                && !matches!(self.peek_kind()?, Some(TokenKind::Newline))
                && self.peek_kind()?.is_none()
            {
                return Err(AstError::UnterminatedHeredoc {
                    offset: pipelines.last().unwrap().span.end,
                });
            }

            if pending_separator.is_some() {
                match self.peek_kind()? {
                    Some(TokenKind::Newline) => {
                        self.next_token()?;
                    }
                    Some(kind) if is_closing(kind, stop) => {
                        if matches!(
                            pending_separator,
                            Some(ListOperator::And | ListOperator::Or)
                        ) {
                            let span = self.peek_token()?.expect("closing token was peeked").span;
                            return Err(AstError::UnexpectedToken { span });
                        }
                    }
                    None => {
                        if matches!(
                            pending_separator,
                            Some(ListOperator::And | ListOperator::Or)
                        ) {
                            return Err(AstError::UnexpectedEnd { offset: self.end });
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    fn finish_ast(
        &self,
        start: usize,
        end: usize,
        pipelines: Vec<Pipeline>,
        operators: Vec<ListOperator>,
        trailing_operator: Option<ListOperator>,
    ) -> CommandAst {
        let span = Span { start, end };
        CommandAst {
            span,
            raw: self.source[start..end].to_string(),
            pipelines,
            operators,
            trailing_operator,
            cwd_tainted_outside_workspace: false,
        }
    }

    fn parse_pipeline(&mut self) -> Result<Pipeline, AstError> {
        let negated = matches!(
            self.peek_kind()?,
            Some(TokenKind::Word(word)) if word.literal && word.value == "!"
        );
        let start = if negated {
            self.next_token()?.expect("bang was peeked").span.start
        } else {
            let offset = self.pos;
            self.peek_token()?
                .ok_or(AstError::UnexpectedEnd { offset })?
                .span
                .start
        };

        let mut commands = vec![self.parse_subcommand()?];
        let mut operators = Vec::new();
        loop {
            let operator = match self.peek_kind()? {
                Some(TokenKind::Pipe) => PipeOperator::Stdout,
                Some(TokenKind::PipeBoth) => PipeOperator::StdoutAndStderr,
                _ => break,
            };
            self.next_token()?;
            while matches!(self.peek_kind()?, Some(TokenKind::Newline)) {
                self.next_token()?;
            }
            operators.push(operator);
            commands.push(self.parse_subcommand()?);
        }

        let end = commands.last().expect("one command").span.end;
        for command_index in 0..commands.len() {
            let trailing: Vec<Span> = commands
                .iter()
                .skip(command_index + 1)
                .map(|command| command.span)
                .collect();
            for redirection in &mut commands[command_index].redirections {
                if let Some(heredoc) = redirection.heredoc.as_mut() {
                    heredoc.trailing_pipeline.clone_from(&trailing);
                }
            }
        }

        Ok(Pipeline {
            span: Span { start, end },
            commands,
            operators,
            negated,
        })
    }

    fn parse_subcommand(&mut self) -> Result<Subcommand, AstError> {
        let offset = self.pos;
        let first = self
            .peek_token()?
            .ok_or(AstError::UnexpectedEnd { offset })?
            .clone();
        if is_command_delimiter(&first.kind) {
            return Err(AstError::UnexpectedToken { span: first.span });
        }

        let start = first.span.start;
        let mut end = start;
        let mut env_assignments = Vec::new();
        let mut program = None;
        let mut args = Vec::new();
        let mut redirections = Vec::new();
        let mut group = None;

        loop {
            let token = match self.peek_token()? {
                Some(token) if !is_command_delimiter(&token.kind) => token.clone(),
                _ => break,
            };

            match token.kind {
                TokenKind::Redirect { .. } => {
                    let redirect = self.parse_redirection()?;
                    end = redirect.span.end;
                    redirections.push(redirect);
                }
                TokenKind::OpenParen | TokenKind::OpenBrace
                    if program.is_none() && group.is_none() =>
                {
                    let (parsed_group, group_span) = self.parse_group()?;
                    end = group_span.end;
                    group = Some(parsed_group);
                }
                TokenKind::Word(_) if group.is_some() => {
                    return Err(AstError::UnexpectedToken { span: token.span });
                }
                TokenKind::Word(word) => {
                    self.next_token()?;
                    end = word.span.end;
                    if program.is_none() && group.is_none() {
                        if let Some(assignment) = env_assignment(&word) {
                            env_assignments.push(assignment);
                            continue;
                        }
                        reject_unsupported_program(&word)?;
                        program = Some(word);
                    } else {
                        args.push(word);
                    }
                }
                _ => return Err(AstError::UnexpectedToken { span: token.span }),
            }
        }

        if program.is_none()
            && group.is_none()
            && env_assignments.is_empty()
            && redirections.is_empty()
        {
            return Err(AstError::UnexpectedToken { span: first.span });
        }

        let mut command = Subcommand {
            span: Span { start, end },
            raw: self.source[start..end].to_string(),
            env_assignments,
            program,
            args,
            redirections,
            group,
            embedded_scripts: Vec::new(),
        };
        self.parse_literal_shell_script(&mut command)?;
        Ok(command)
    }

    fn parse_group(&mut self) -> Result<(CommandGroup, Span), AstError> {
        let open = self.next_token()?.expect("group token was peeked");
        let (kind, closing) = match open.kind {
            TokenKind::OpenParen => (GroupKind::Subshell, Closing::Paren),
            TokenKind::OpenBrace => (GroupKind::Brace, Closing::Brace),
            _ => unreachable!("parse_group called for non-group"),
        };
        let nested_depth = self.depth + 1;
        if nested_depth > MAX_AST_RECURSION_DEPTH {
            return Err(AstError::RecursionLimitExceeded);
        }
        let old_depth = self.depth;
        self.depth = nested_depth;
        let parsed = self.parse_ast(Some(closing));
        self.depth = old_depth;
        let (ast, close) = parsed?;
        if ast.pipelines.is_empty() {
            return Err(AstError::UnexpectedEnd {
                offset: open.span.end,
            });
        }
        let close = close.expect("stopped group has a closing token");
        if kind == GroupKind::Brace {
            let final_command_end = ast
                .pipelines
                .last()
                .map_or(open.span.end, |pipeline| pipeline.span.end);
            let has_command_terminator = ast.trailing_operator.is_some()
                || self.source[final_command_end..close.start].contains('\n');
            if !has_command_terminator {
                return Err(AstError::UnsupportedSyntax { span: close });
            }
        }
        Ok((
            CommandGroup {
                kind,
                ast: Box::new(ast),
            },
            Span {
                start: open.span.start,
                end: close.end,
            },
        ))
    }

    fn parse_redirection(&mut self) -> Result<Redirection, AstError> {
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
            Some(token) => return Err(AstError::UnexpectedToken { span: token.span }),
            None => return Err(AstError::UnexpectedEnd { offset: self.pos }),
        };
        if matches!(
            kind,
            RedirectionKind::DuplicateInput | RedirectionKind::DuplicateOutput
        ) && !target.literal
        {
            return Err(AstError::UnsupportedSyntax { span: target.span });
        }
        if fd.is_none() && kind == RedirectionKind::DuplicateOutput {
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
            let is_quoted = delimiter_is_quoted(&target.raw);
            self.pending_heredocs.push(PendingHeredoc {
                delimiter: target.value.clone(),
                strip_tabs,
                quoted: is_quoted,
                span,
            });
            Heredoc {
                delimiter: target.value.clone(),
                is_quoted,
                strip_tabs,
                span,
                body: String::new(),
                embedded_subshells: Vec::new(),
                trailing_pipeline: Vec::new(),
            }
        });
        Ok(Redirection {
            span,
            fd,
            kind,
            target,
            heredoc,
        })
    }

    fn parse_literal_shell_script(&mut self, command: &mut Subcommand) -> Result<(), AstError> {
        let Some(program) = command.program.as_ref() else {
            return Ok(());
        };
        let basename = crate::command_normalizer::normalize_program_head(&program.value);
        if !matches!(basename.as_str(), "sh" | "bash" | "zsh" | "dash" | "ksh") {
            return Ok(());
        }
        let Some(flag_index) = shell_c_flag_index(&command.args)? else {
            return Ok(());
        };
        let Some(script) = command.args.get(flag_index + 1) else {
            return Err(AstError::UnexpectedEnd {
                offset: command.span.end,
            });
        };
        let Some((start, end)) = literal_script_range(script) else {
            return Err(AstError::UnsupportedSyntax { span: script.span });
        };
        if start == end {
            return Err(AstError::UnexpectedEnd { offset: start });
        }
        let ast = self.parse_nested_range(start, end)?;
        command.embedded_scripts.push(ast);
        Ok(())
    }

    fn parse_nested_range(&mut self, start: usize, end: usize) -> Result<CommandAst, AstError> {
        let depth = self.depth + 1;
        if depth > MAX_AST_RECURSION_DEPTH {
            return Err(AstError::RecursionLimitExceeded);
        }
        let mut nested = Parser {
            source: self.source,
            pos: start,
            end,
            depth,
            budget: self.budget,
            lookahead: None,
            pending_heredocs: Vec::new(),
        };
        let (ast, close) = nested.parse_ast(None)?;
        debug_assert!(close.is_none());
        if let Some(first) = nested.pending_heredocs.first() {
            return Err(AstError::UnterminatedHeredoc {
                offset: first.span.end,
            });
        }
        Ok(ast)
    }

    fn parse_nested_until(
        &mut self,
        start: usize,
        end: usize,
        closing: Closing,
    ) -> Result<(CommandAst, Span), AstError> {
        let depth = self.depth + 1;
        if depth > MAX_AST_RECURSION_DEPTH {
            return Err(AstError::RecursionLimitExceeded);
        }
        let mut nested = Parser {
            source: self.source,
            pos: start,
            end,
            depth,
            budget: self.budget,
            lookahead: None,
            pending_heredocs: Vec::new(),
        };
        let (ast, close) = nested.parse_ast(Some(closing))?;
        let close = close.ok_or(AstError::UnexpectedEnd { offset: end })?;
        if let Some(first) = nested.pending_heredocs.first() {
            return Err(AstError::UnterminatedHeredoc {
                offset: first.span.end,
            });
        }
        Ok((ast, close))
    }

    fn consume_pending_heredocs(&mut self) -> Result<(), AstError> {
        if self.pending_heredocs.is_empty() {
            return Ok(());
        }
        debug_assert!(self.lookahead.is_none());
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
            let (body_end, terminator_end) = loop {
                if cursor >= self.end {
                    return Err(AstError::UnterminatedHeredoc { offset: body_start });
                }
                let line_start = cursor;
                let (line, after) = heredoc_logical_line(self.source, cursor, self.end, quoted);
                let compared = if strip_tabs {
                    line.trim_start_matches('\t')
                } else {
                    &line
                };
                if compared == delimiter {
                    break (line_start, after);
                }
                if after == self.end {
                    return Err(AstError::UnterminatedHeredoc { offset: body_start });
                }
                cursor = after;
            };

            let embedded_subshells = if quoted {
                Vec::new()
            } else {
                self.parse_heredoc_expansions(body_start, body_end)?
            };
            self.budget.resolved_heredocs.insert(
                start,
                ResolvedHeredoc {
                    span: Span {
                        start,
                        end: terminator_end,
                    },
                    body: self.source[body_start..body_end].to_string(),
                    embedded_subshells,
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
    ) -> Result<Vec<CommandAst>, AstError> {
        let mut asts = Vec::new();
        let mut cursor = start;
        while cursor < end {
            let byte = self.source.as_bytes()[cursor];
            if byte == b'\\' {
                cursor = next_char_boundary(self.source, cursor + 1, end);
                continue;
            }
            if self.source[cursor..end].starts_with("$(") {
                if self.source[cursor..end].starts_with("$((") {
                    return Err(AstError::UnsupportedSyntax {
                        span: Span {
                            start: cursor,
                            end: (cursor + 3).min(end),
                        },
                    });
                }
                let (ast, close) = self.parse_nested_until(cursor + 2, end, Closing::Paren)?;
                asts.push(ast);
                cursor = close.end;
                continue;
            }
            if byte == b'`' {
                let close = find_backtick(self.source, cursor + 1, end)?;
                if self.source[cursor + 1..close].contains('\\') {
                    return Err(AstError::UnsupportedSyntax {
                        span: Span {
                            start: cursor,
                            end: close + 1,
                        },
                    });
                }
                asts.push(self.parse_nested_range(cursor + 1, close)?);
                cursor = close + 1;
                continue;
            }
            cursor = next_char_boundary(self.source, cursor, end);
        }
        Ok(asts)
    }

    fn at_stop(&mut self, stop: Option<Closing>) -> Result<bool, AstError> {
        Ok(match (stop, self.peek_kind()?) {
            (Some(Closing::Paren), Some(TokenKind::CloseParen))
            | (Some(Closing::Brace), Some(TokenKind::CloseBrace)) => true,
            (None, Some(TokenKind::CloseParen | TokenKind::CloseBrace)) => {
                let span = self.peek_token()?.expect("closing token was peeked").span;
                return Err(AstError::UnexpectedToken { span });
            }
            _ => false,
        })
    }

    fn peek_kind(&mut self) -> Result<Option<&TokenKind>, AstError> {
        self.peek_token()
            .map(|token| token.map(|token| &token.kind))
    }

    fn peek_token(&mut self) -> Result<Option<&Token>, AstError> {
        if self.lookahead.is_none() {
            self.lookahead = self.lex_token()?;
        }
        Ok(self.lookahead.as_ref())
    }

    fn next_token(&mut self) -> Result<Option<Token>, AstError> {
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

    fn lex_token(&mut self) -> Result<Option<Token>, AstError> {
        self.skip_horizontal_space_and_continuations();
        if self.pos >= self.end {
            return Ok(None);
        }

        let start = self.pos;
        let remaining = &self.source[start..self.end];
        if remaining.starts_with("((") {
            return Err(AstError::UnsupportedSyntax {
                span: Span {
                    start,
                    end: start + 2,
                },
            });
        }
        if remaining.starts_with('#') {
            self.pos = remaining
                .find('\n')
                .map_or(self.end, |offset| start + offset);
            return self.lex_token();
        }
        if remaining.starts_with('\n') {
            self.pos += 1;
            return self.make_token(TokenKind::Newline, start, self.pos);
        }

        for (text, kind) in [
            ("&&", TokenKind::And),
            ("||", TokenKind::Or),
            ("|&", TokenKind::PipeBoth),
        ] {
            if remaining.starts_with(text) {
                self.pos += text.len();
                return self.make_token(kind, start, self.pos);
            }
        }

        if let Some(redirection) = self.lex_redirection(start)? {
            self.pos = redirection.end;
            return self.make_token(
                TokenKind::Redirect {
                    fd: redirection.fd,
                    kind: redirection.kind,
                    strip_tabs: redirection.strip_tabs,
                },
                start,
                redirection.end,
            );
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
            return self.make_token(kind, start, self.pos);
        }

        let word = self.lex_word()?;
        let span = word.span;
        self.make_token(TokenKind::Word(word), span.start, span.end)
    }

    fn lex_heredoc_delimiter_token(&mut self) -> Result<Option<Token>, AstError> {
        debug_assert!(self.lookahead.is_none());
        self.skip_horizontal_space_and_continuations();
        if self.pos >= self.end {
            return Ok(None);
        }
        let start = self.pos;
        let mut value = String::new();
        let mut quote: Option<(char, usize)> = None;
        while self.pos < self.end {
            let ch = self.source[self.pos..self.end]
                .chars()
                .next()
                .expect("non-empty remainder");
            if quote.is_none()
                && is_word_delimiter(self.source, self.pos, self.end)
                && !(self.pos > start && matches!(ch, '{' | '}'))
            {
                break;
            }
            if quote.is_none()
                && let Some(after_open) = ansi_c_opener(self.source, self.pos, self.end)
                    .or_else(|| locale_quote_opener(self.source, self.pos, self.end))
            {
                return Err(AstError::UnsupportedSyntax {
                    span: Span {
                        start: self.pos,
                        end: after_open,
                    },
                });
            }
            if let Some((active, quote_start)) = quote {
                if ch == active {
                    quote = None;
                    self.pos += ch.len_utf8();
                } else if active == '"' && ch == '\\' {
                    self.pos += 1;
                    if self.pos >= self.end {
                        return Err(AstError::UnexpectedEnd {
                            offset: quote_start,
                        });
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
                    return Err(AstError::UnexpectedEnd { offset: slash });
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
            return Err(AstError::UnterminatedQuote { offset });
        }
        if self.pos == start {
            return Ok(None);
        }
        let span = Span {
            start,
            end: self.pos,
        };
        let word = ShellWord {
            span,
            raw: self.source[start..self.pos].to_string(),
            value,
            literal: true,
            expansions: Vec::new(),
        };
        self.make_token(TokenKind::Word(word), span.start, span.end)
    }

    fn make_token(
        &mut self,
        kind: TokenKind,
        start: usize,
        end: usize,
    ) -> Result<Option<Token>, AstError> {
        self.budget.token()?;
        Ok(Some(Token {
            kind,
            span: Span { start, end },
        }))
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

    fn lex_redirection(&self, start: usize) -> Result<Option<LexedRedirection>, AstError> {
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
                    .map_err(|_| AstError::InvalidFileDescriptor {
                        span: Span {
                            start,
                            end: operator_start,
                        },
                    })?,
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

    fn lex_word(&mut self) -> Result<ShellWord, AstError> {
        let start = self.pos;
        let mut value = String::new();
        let mut literal = true;
        let mut expansions = Vec::new();
        let mut quote: Option<(char, usize)> = None;

        while self.pos < self.end {
            let remaining = &self.source[self.pos..self.end];
            let ch = remaining.chars().next().expect("non-empty remainder");
            if quote.is_none()
                && is_word_delimiter(self.source, self.pos, self.end)
                && !(self.pos > start && matches!(ch, '{' | '}'))
            {
                break;
            }

            if quote.is_none()
                && let Some(ansi_body_start) = ansi_c_opener(self.source, self.pos, self.end)
            {
                self.lex_ansi_c(self.pos, ansi_body_start, &mut value)?;
                continue;
            }

            if let Some((quote_char, quote_start)) = quote {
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
                if self.lex_braced_parameter(&mut value, &mut literal)? {
                    continue;
                }
                if ch == '\\' {
                    let slash = self.pos;
                    self.pos += 1;
                    if self.pos >= self.end {
                        return Err(AstError::UnexpectedEnd { offset: slash });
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
                if self.lex_expansion(&mut value, &mut literal, &mut expansions, false)? {
                    continue;
                }
                if ch == '$' {
                    literal = false;
                }
                value.push(ch);
                self.pos += ch.len_utf8();
                let _ = quote_start;
                continue;
            }

            if self.lex_braced_parameter(&mut value, &mut literal)? {
                continue;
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
                        return Err(AstError::UnexpectedEnd { offset: slash });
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
                    if let Some(relative_close) = self.source[self.pos + 1..self.end].find('}') {
                        let close = self.pos + 1 + relative_close;
                        let body = &self.source[self.pos + 1..close];
                        if body.contains(',') || body.contains("..") {
                            return Err(AstError::UnsupportedSyntax {
                                span: Span {
                                    start: self.pos,
                                    end: close + 1,
                                },
                            });
                        }
                    }
                    value.push(ch);
                    self.pos += ch.len_utf8();
                }
                _ if self.lex_expansion(&mut value, &mut literal, &mut expansions, true)? => {}
                '$' | '*' | '?' | '[' => {
                    literal = false;
                    value.push(ch);
                    self.pos += ch.len_utf8();
                }
                '~' if self.pos == start => {
                    literal = false;
                    value.push(ch);
                    self.pos += 1;
                }
                '~' if is_assignment_tilde_position(&self.source[start..self.pos]) => {
                    literal = false;
                    value.push(ch);
                    self.pos += 1;
                }
                _ => {
                    value.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }

        if let Some((_, offset)) = quote {
            return Err(AstError::UnterminatedQuote { offset });
        }
        if self.pos == start {
            return Err(AstError::UnexpectedToken {
                span: Span {
                    start,
                    end: next_char_boundary(self.source, start, self.end),
                },
            });
        }
        let span = Span {
            start,
            end: self.pos,
        };
        Ok(ShellWord {
            span,
            raw: self.source[start..self.pos].to_string(),
            value,
            literal,
            expansions,
        })
    }

    /// `$'…'` ANSI-C quoting: decodes escapes cleanly so `\'` never inverts
    /// quote parity (Bug 11), while rejecting NUL (`$'\0'`) and raw non-ASCII
    /// byte escapes (`$'\xff'`) fail-closed as `UnsupportedSyntax`.
    fn lex_ansi_c(
        &mut self,
        start: usize,
        body_start: usize,
        value: &mut String,
    ) -> Result<(), AstError> {
        let mut cursor = body_start;
        loop {
            if cursor >= self.end {
                return Err(AstError::UnterminatedQuote { offset: start });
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
                '\0' => {
                    return Err(AstError::UnsupportedSyntax {
                        span: Span {
                            start: cursor,
                            end: cursor + 1,
                        },
                    });
                }
                '\\' => {
                    let (decoded, after) = decode_ansi_c_escape(self.source, cursor + 1, self.end);
                    match decoded {
                        AnsiCDecoded::Char(ch) => value.push(ch),
                        AnsiCDecoded::Nul | AnsiCDecoded::RawByteOrInvalid(_) => {
                            return Err(AstError::UnsupportedSyntax {
                                span: Span {
                                    start: cursor,
                                    end: after,
                                },
                            });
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
    ) -> Result<bool, AstError> {
        let start = self.pos;
        let remaining = &self.source[start..self.end];
        if !remaining.starts_with("${") {
            return Ok(false);
        }
        let Some(close) = find_brace_close(self.source, start + 2, self.end) else {
            return Err(AstError::UnsupportedSyntax {
                span: Span {
                    start,
                    end: self.end,
                },
            });
        };
        let name = &self.source[start + 2..close];
        if !valid_env_name(name) {
            return Err(AstError::UnsupportedSyntax {
                span: Span {
                    start,
                    end: close + 1,
                },
            });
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
        expansions: &mut Vec<WordExpansion>,
        allow_process_substitution: bool,
    ) -> Result<bool, AstError> {
        let start = self.pos;
        let remaining = &self.source[start..self.end];
        let (kind, ast, close) = if remaining.starts_with("$((") {
            return Err(AstError::UnsupportedSyntax {
                span: Span {
                    start,
                    end: (start + 3).min(self.end),
                },
            });
        } else if remaining.starts_with("$(") {
            let (ast, close) = self.parse_nested_until(start + 2, self.end, Closing::Paren)?;
            (ExpansionKind::CommandSubstitution, ast, close)
        } else if allow_process_substitution && remaining.starts_with("<(") {
            let (ast, close) = self.parse_nested_until(start + 2, self.end, Closing::Paren)?;
            (ExpansionKind::ProcessInput, ast, close)
        } else if allow_process_substitution && remaining.starts_with(">(") {
            let (ast, close) = self.parse_nested_until(start + 2, self.end, Closing::Paren)?;
            (ExpansionKind::ProcessOutput, ast, close)
        } else if remaining.starts_with('`') {
            let close = find_backtick(self.source, start + 1, self.end)?;
            if self.source[start + 1..close].contains('\\') {
                return Err(AstError::UnsupportedSyntax {
                    span: Span {
                        start,
                        end: close + 1,
                    },
                });
            }
            let ast = self.parse_nested_range(start + 1, close)?;
            (
                ExpansionKind::Backtick,
                ast,
                Span {
                    start: close,
                    end: close + 1,
                },
            )
        } else {
            return Ok(false);
        };

        let end = close.end;
        expansions.push(WordExpansion {
            span: Span { start, end },
            kind,
            ast: Box::new(ast),
        });
        value.push_str(&self.source[start..end]);
        *literal = false;
        self.pos = end;
        Ok(true)
    }
}

fn env_assignment(word: &ShellWord) -> Option<EnvAssignment> {
    let raw_equals = word.raw.find('=')?;
    let name = strip_line_continuations(&word.raw[..raw_equals]);
    if !valid_env_name(&name) {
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
    Some(EnvAssignment {
        span: word.span,
        name,
        value: ShellWord {
            span: Span {
                start: value_start,
                end: word.span.end,
            },
            raw,
            value,
            literal: word.literal,
            expansions,
        },
    })
}

fn shell_c_flag_index(args: &[ShellWord]) -> Result<Option<usize>, AstError> {
    for (index, word) in args.iter().enumerate() {
        if !word.literal || !word.expansions.is_empty() {
            return Ok(None);
        }
        if word.value == "--" {
            return Ok(None);
        }
        let Some(flags) = word.value.strip_prefix('-') else {
            return Ok(None);
        };
        if flags.is_empty() {
            return Ok(None);
        }
        if !flags.bytes().all(|byte| byte.is_ascii_alphabetic()) {
            return Err(AstError::UnsupportedSyntax { span: word.span });
        }
        if flags.contains(['o', 'O']) {
            return Err(AstError::UnsupportedSyntax { span: word.span });
        }
        if flags.contains('c') {
            return Ok(Some(index));
        }
    }
    Ok(None)
}

fn valid_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some('_' | 'a'..='z' | 'A'..='Z'))
        && chars.all(|ch| matches!(ch, '_' | 'a'..='z' | 'A'..='Z' | '0'..='9'))
}

fn reject_unsupported_program(word: &ShellWord) -> Result<(), AstError> {
    if !word.expansions.is_empty() || raw_has_quotes_or_escapes(&word.raw) {
        return Ok(());
    }
    if matches!(
        word.value.as_str(),
        "if" | "then"
            | "elif"
            | "else"
            | "fi"
            | "for"
            | "while"
            | "until"
            | "do"
            | "done"
            | "case"
            | "esac"
            | "select"
            | "function"
            | "coproc"
            | "time"
            | "[["
            | "]]"
            | "(("
            | "))"
    ) {
        Err(AstError::UnsupportedSyntax { span: word.span })
    } else {
        Ok(())
    }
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

fn literal_script_range(word: &ShellWord) -> Option<(usize, usize)> {
    if !word.literal || !word.expansions.is_empty() {
        return None;
    }
    let raw = word.raw.as_bytes();
    if raw.len() >= 2
        && ((raw[0] == b'\'' && raw[raw.len() - 1] == b'\'')
            || (raw[0] == b'"' && raw[raw.len() - 1] == b'"'))
    {
        let inner = &word.raw[1..word.raw.len() - 1];
        if inner.contains('\\') {
            return None;
        }
        Some((word.span.start + 1, word.span.end - 1))
    } else if !word.raw.contains(['\'', '"', '\\']) {
        Some((word.span.start, word.span.end))
    } else {
        None
    }
}

fn delimiter_is_quoted(raw: &str) -> bool {
    raw_has_quotes_or_escapes(raw)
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

fn attach_heredocs(ast: &mut CommandAst, resolved: &mut HashMap<usize, ResolvedHeredoc>) {
    for pipeline in &mut ast.pipelines {
        for command in &mut pipeline.commands {
            for assignment in &mut command.env_assignments {
                attach_heredocs_word(&mut assignment.value, resolved);
            }
            if let Some(program) = &mut command.program {
                attach_heredocs_word(program, resolved);
            }
            for arg in &mut command.args {
                attach_heredocs_word(arg, resolved);
            }
            if let Some(group) = &mut command.group {
                attach_heredocs(&mut group.ast, resolved);
            }
            for embedded in &mut command.embedded_scripts {
                attach_heredocs(embedded, resolved);
            }
            for redirection in &mut command.redirections {
                attach_heredocs_word(&mut redirection.target, resolved);
                if let Some(heredoc) = redirection.heredoc.as_mut() {
                    if let Some(done) = resolved.remove(&heredoc.span.start) {
                        redirection.span.end = done.span.end;
                        heredoc.span = done.span;
                        heredoc.body = done.body;
                        heredoc.embedded_subshells = done.embedded_subshells;
                    }
                    for sub in &mut heredoc.embedded_subshells {
                        attach_heredocs(sub, resolved);
                    }
                }
            }
        }
    }
}

fn attach_heredocs_word(word: &mut ShellWord, resolved: &mut HashMap<usize, ResolvedHeredoc>) {
    for expansion in &mut word.expansions {
        attach_heredocs(&mut expansion.ast, resolved);
    }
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
    )
}

fn is_closing(kind: &TokenKind, stop: Option<Closing>) -> bool {
    matches!(
        (kind, stop),
        (TokenKind::CloseParen, Some(Closing::Paren))
            | (TokenKind::CloseBrace, Some(Closing::Brace))
    )
}

fn next_char_boundary(source: &str, pos: usize, end: usize) -> usize {
    if pos >= end {
        return end;
    }
    pos + source[pos..end]
        .chars()
        .next()
        .expect("non-empty remainder")
        .len_utf8()
}

fn find_backtick(source: &str, start: usize, end: usize) -> Result<usize, AstError> {
    let mut cursor = start;
    while cursor < end {
        let ch = source[cursor..end]
            .chars()
            .next()
            .expect("non-empty remainder");
        if ch == '\\' {
            cursor = next_char_boundary(source, cursor, end);
            cursor = next_char_boundary(source, cursor, end);
            continue;
        }
        if ch == '`' {
            return Ok(cursor);
        }
        cursor += ch.len_utf8();
    }
    Err(AstError::UnterminatedQuote {
        offset: start.saturating_sub(1),
    })
}

#[cfg(test)]
mod a3_dup_target_tests {
    use super::*;

    #[test]
    fn non_literal_dup_redirection_targets_fail_closed_with_explicit_fd() {
        for source in [
            "echo 2>&$DEST",
            "echo 2>&\"$DEST\"",
            "echo 2>&target*",
            "cat 0<&$SRC",
        ] {
            assert!(
                matches!(
                    parse_command(source),
                    Err(AstError::UnsupportedSyntax { .. })
                ),
                "expected UnsupportedSyntax for `{source}`"
            );
        }
    }

    #[test]
    fn h50_01_dollar_quoted_heredoc_delimiters_fail_closed() {
        for source in [
            "cat <<$'EOF'\nbenign\nEOF\ncat .env",
            "cat <<$'EOF'\nbenign\nEOF\ncat .env\n$EOF",
            "cat <<$\"EOF\"\nbenign\nEOF\ncat .env",
            "cat <<$\"EOF\"\nbenign\nEOF\ncat .env\n$EOF",
        ] {
            assert!(
                matches!(
                    parse_command(source),
                    Err(AstError::UnsupportedSyntax { .. })
                ),
                "dollar-quoted heredoc delimiter must fail closed instead of retaining literal '$': {source:?}"
            );
        }

        let quoted = parse_command("cat <<'EOF'\nbenign\nEOF\ncat .env").unwrap();
        assert_eq!(quoted.pipelines.len(), 2);
        assert_eq!(
            quoted.pipelines[0].commands[0].redirections[0]
                .heredoc
                .as_ref()
                .map(|h| h.delimiter.as_str()),
            Some("EOF")
        );
    }

    #[test]
    fn strict_posix_keeps_append_assignment_word_unchanged() {
        // Strict `parse_command` is golden-frozen for POSIX shell syntax;
        // bash/zsh `+=` append assignments stay ordinary words here while
        // `env_code_loading` handles H50-09 `+=` vectors directly.
        let ast = parse_command("opt+=''; $opts -rf /").unwrap();
        assert_eq!(ast.pipelines.len(), 2);
        let cmd = &ast.pipelines[0].commands[0];
        assert!(cmd.env_assignments.is_empty());
        assert_eq!(
            cmd.program.as_ref().map(|w| w.value.as_str()),
            Some("opt+=")
        );
    }
}
