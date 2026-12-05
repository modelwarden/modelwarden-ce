//! Compound commands for the tolerant parser (shared-command-parser D3, T3.1).
//!
//! `if/elif/else`, `while/until`, `for/select` (with the arithmetic `for`
//! form), `case` with the `;;`, `;&` and `;;&` terminators, both function
//! forms and `coproc`. Reserved words are recognised only where a command
//! starts and only when unquoted. Loop words, case subjects and patterns are
//! data whose substitutions are still parsed. A missing `fi`, `done` or
//! `esac` is a `Malformed` gap covering the whole compound, so nothing inside
//! an unterminated compound becomes a program.

use super::{
    Closing, FactsCommand, FactsCompound, FactsList, FactsPipeline, FactsWord, Fail, PResult,
    Parser, Token, TokenKind, malformed, valid_env_name,
};
use crate::command_ast::Span;
use crate::command_facts::model::CompoundKind;

/// The reserved words or terminators that end a compound's inner list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Stop {
    /// `then`, after an `if`/`elif` condition.
    Then,
    /// `elif`, `else` or `fi`, after a `then` body.
    IfBody,
    /// `fi`, after an `else` body.
    Fi,
    /// `do`, after a `while`/`until` condition.
    Do,
    /// `done`, after a loop body.
    Done,
    /// `;;`, `;&`, `;;&` or `esac`, after a case item.
    CaseItem,
}

impl Stop {
    /// Whether `kind`, at the start of a list item, ends the list.
    pub(super) fn closes(self, kind: &TokenKind) -> bool {
        match kind {
            TokenKind::CaseTerminator => self == Stop::CaseItem,
            TokenKind::Word(word) if is_keyword(word) => match self {
                Stop::Then => word.value == "then",
                Stop::IfBody => matches!(word.value.as_str(), "elif" | "else" | "fi"),
                Stop::Fi => word.value == "fi",
                Stop::Do => word.value == "do",
                Stop::Done => word.value == "done",
                Stop::CaseItem => word.value == "esac",
            },
            _ => false,
        }
    }
}

/// An unquoted literal word, the only form a reserved word takes.
pub(super) fn is_keyword(word: &FactsWord) -> bool {
    word.literal && word.raw == word.value
}

/// Whether a word in command position opens a compound command.
pub(super) fn opens_compound(word: &FactsWord) -> bool {
    is_keyword(word)
        && matches!(
            word.value.as_str(),
            "if" | "while" | "until" | "for" | "select" | "case" | "function" | "coproc"
        )
}

impl<'source> Parser<'source, '_> {
    /// Parses the compound command that starts with the reserved word at
    /// the current position.
    pub(super) fn parse_keyword_compound(&mut self) -> PResult<FactsCommand> {
        let open = self.next_token()?.expect("compound keyword was peeked");
        let TokenKind::Word(word) = &open.kind else {
            unreachable!("compound keyword is a word")
        };
        match word.value.as_str() {
            "if" => self.parse_if(open.span),
            "while" => self.parse_while(open.span, CompoundKind::While),
            "until" => self.parse_while(open.span, CompoundKind::Until),
            "for" => self.parse_for(open.span, CompoundKind::For),
            "select" => self.parse_for(open.span, CompoundKind::Select),
            "case" => self.parse_case(open.span),
            "function" => self.parse_function_keyword(open.span),
            "coproc" => self.parse_coproc(open.span),
            _ => unreachable!("opens_compound checked the keyword"),
        }
    }

    /// One inner list ending at `stop`, one level deeper. `None` as the
    /// close means the budget ran out inside the list.
    fn stop_list(&mut self, stop: Stop) -> PResult<(FactsList, Option<Span>)> {
        if self.depth + 1 > super::MAX_DEPTH {
            self.exhaust(self.pos);
            return Err(Fail::Budget);
        }
        self.depth += 1;
        let parsed = self.parse_list(Some(Closing::Keywords(stop)));
        self.depth -= 1;
        parsed
    }

    /// Like [`Self::stop_list`] for a list that must not be empty.
    fn required_list(&mut self, stop: Stop, open: Span) -> PResult<(FactsList, Option<Span>)> {
        let (list, close) = self.stop_list(stop)?;
        if let Some(close) = close
            && list.pipelines.is_empty()
        {
            return Err(malformed(open.start, close.end));
        }
        Ok((list, close))
    }

    fn keyword_text(&self, span: Span) -> &'source str {
        &self.source[span.start..span.end]
    }

    fn skip_newlines(&mut self) -> PResult<()> {
        while matches!(self.peek_kind()?, Some(TokenKind::Newline)) {
            self.next_token()?;
        }
        Ok(())
    }

    /// Consumes the reserved word `expected` (after optional newlines), or
    /// fails with a `Malformed` gap from `open`.
    fn expect_keyword(&mut self, expected: &str, open: Span) -> PResult<Span> {
        self.skip_newlines()?;
        match self.peek_token()? {
            Some(Token {
                kind: TokenKind::Word(word),
                span,
            }) if is_keyword(word) && word.value == expected => {
                let span = *span;
                self.next_token()?;
                Ok(span)
            }
            Some(token) => Err(malformed(open.start, token.span.end)),
            None => Err(malformed(open.start, self.end)),
        }
    }

    /// `if LIST; then LIST; [elif LIST; then LIST;]… [else LIST;] fi`.
    fn parse_if(&mut self, open: Span) -> PResult<FactsCommand> {
        let mut bodies = Vec::new();
        loop {
            let (condition, close) = self.required_list(Stop::Then, open)?;
            bodies.push(condition);
            if close.is_none() {
                return self.cut_compound(CompoundKind::If, open, Vec::new(), bodies);
            }
            let (body, close) = self.required_list(Stop::IfBody, open)?;
            bodies.push(body);
            let Some(close) = close else {
                return self.cut_compound(CompoundKind::If, open, Vec::new(), bodies);
            };
            match self.keyword_text(close) {
                "elif" => continue,
                "else" => {
                    let (body, close) = self.required_list(Stop::Fi, open)?;
                    bodies.push(body);
                    let Some(close) = close else {
                        return self.cut_compound(CompoundKind::If, open, Vec::new(), bodies);
                    };
                    return self.finish_compound(CompoundKind::If, open, close, Vec::new(), bodies);
                }
                _ => {
                    return self.finish_compound(CompoundKind::If, open, close, Vec::new(), bodies);
                }
            }
        }
    }

    /// `while LIST; do LIST; done` and `until …`.
    fn parse_while(&mut self, open: Span, shape: CompoundKind) -> PResult<FactsCommand> {
        let (condition, close) = self.required_list(Stop::Do, open)?;
        if close.is_none() {
            return self.cut_compound(shape, open, Vec::new(), vec![condition]);
        }
        let (body, close) = self.required_list(Stop::Done, open)?;
        let bodies = vec![condition, body];
        match close {
            Some(close) => self.finish_compound(shape, open, close, Vec::new(), bodies),
            None => self.cut_compound(shape, open, Vec::new(), bodies),
        }
    }

    /// `for NAME [in WORDS…]; do LIST; done`, `for ((…)); do …` and
    /// `select NAME …`.
    fn parse_for(&mut self, open: Span, shape: CompoundKind) -> PResult<FactsCommand> {
        let mut words = Vec::new();
        let arithmetic = shape == CompoundKind::For
            && self.source[self.pos..self.end]
                .trim_start_matches([' ', '\t'])
                .starts_with("((");
        if arithmetic {
            self.lookahead = None;
            self.skip_horizontal_space_and_continuations();
            let inner_start = self.pos + 2;
            let close = find_loop_arith_close(self.source, inner_start, self.end)
                .ok_or(malformed(open.start, self.end))?;
            words.push(self.data_word(inner_start, close)?);
            self.pos = close + 2;
        } else {
            match self.next_token()? {
                Some(Token {
                    kind: TokenKind::Word(name),
                    ..
                }) if name.literal && valid_env_name(&name.value) => words.push(name),
                Some(token) => return Err(malformed(open.start, token.span.end)),
                None => return Err(malformed(open.start, self.end)),
            }
            self.skip_newlines()?;
            let has_in = matches!(
                self.peek_kind()?,
                Some(TokenKind::Word(word)) if is_keyword(word) && word.value == "in"
            );
            if has_in {
                self.next_token()?;
                loop {
                    match self.next_token()? {
                        Some(Token {
                            kind: TokenKind::Word(word),
                            ..
                        }) => words.push(word),
                        Some(Token {
                            kind: TokenKind::Sequence | TokenKind::Newline,
                            ..
                        }) => break,
                        Some(token) => return Err(malformed(open.start, token.span.end)),
                        None => return Err(malformed(open.start, self.end)),
                    }
                }
            }
        }
        if matches!(self.peek_kind()?, Some(TokenKind::Sequence)) {
            self.next_token()?;
        }
        self.expect_keyword("do", open)?;
        let (body, close) = self.required_list(Stop::Done, open)?;
        match close {
            Some(close) => self.finish_compound(shape, open, close, words, vec![body]),
            None => self.cut_compound(shape, open, words, vec![body]),
        }
    }

    /// `case WORD in [(]PATTERN[|PATTERN]…) LIST ;;|;&|;;& … esac`.
    fn parse_case(&mut self, open: Span) -> PResult<FactsCommand> {
        let mut words = Vec::new();
        match self.next_token()? {
            Some(Token {
                kind: TokenKind::Word(subject),
                ..
            }) => words.push(subject),
            Some(token) => return Err(malformed(open.start, token.span.end)),
            None => return Err(malformed(open.start, self.end)),
        }
        self.expect_keyword("in", open)?;
        let mut bodies = Vec::new();
        loop {
            self.skip_newlines()?;
            match self.peek_token()? {
                Some(Token {
                    kind: TokenKind::Word(word),
                    span,
                }) if is_keyword(word) && word.value == "esac" => {
                    let close = *span;
                    self.next_token()?;
                    return self.finish_compound(CompoundKind::Case, open, close, words, bodies);
                }
                None => return Err(malformed(open.start, self.end)),
                _ => {}
            }
            if matches!(self.peek_kind()?, Some(TokenKind::OpenParen)) {
                self.next_token()?;
            }
            loop {
                match self.next_token()? {
                    Some(Token {
                        kind: TokenKind::Word(pattern),
                        ..
                    }) => words.push(pattern),
                    Some(token) => return Err(malformed(open.start, token.span.end)),
                    None => return Err(malformed(open.start, self.end)),
                }
                match self.next_token()? {
                    Some(Token {
                        kind: TokenKind::Pipe,
                        ..
                    }) => continue,
                    Some(Token {
                        kind: TokenKind::CloseParen,
                        ..
                    }) => break,
                    Some(token) => return Err(malformed(open.start, token.span.end)),
                    None => return Err(malformed(open.start, self.end)),
                }
            }
            self.case_body += 1;
            let parsed = self.stop_list(Stop::CaseItem);
            self.case_body -= 1;
            let (body, close) = parsed?;
            bodies.push(body);
            let Some(close) = close else {
                return self.cut_compound(CompoundKind::Case, open, words, bodies);
            };
            if self.keyword_text(close) == "esac" {
                return self.finish_compound(CompoundKind::Case, open, close, words, bodies);
            }
        }
    }

    /// `function NAME [()] BODY`.
    fn parse_function_keyword(&mut self, open: Span) -> PResult<FactsCommand> {
        let name = match self.next_token()? {
            Some(Token {
                kind: TokenKind::Word(name),
                ..
            }) if name.literal => name,
            Some(token) => return Err(malformed(open.start, token.span.end)),
            None => return Err(malformed(open.start, self.end)),
        };
        if matches!(self.peek_kind()?, Some(TokenKind::OpenParen)) {
            self.next_token()?;
            match self.next_token()? {
                Some(Token {
                    kind: TokenKind::CloseParen,
                    ..
                }) => {}
                Some(token) => return Err(malformed(open.start, token.span.end)),
                None => return Err(malformed(open.start, self.end)),
            }
        }
        self.function_body(open, name)
    }

    /// `NAME () BODY`, entered with `NAME` consumed and `(` peeked.
    pub(super) fn parse_function_def(&mut self, name: FactsWord) -> PResult<FactsCommand> {
        let open = name.span;
        self.next_token()?;
        match self.next_token()? {
            Some(Token {
                kind: TokenKind::CloseParen,
                ..
            }) => {}
            Some(token) => return Err(malformed(open.start, token.span.end)),
            None => return Err(malformed(open.start, self.end)),
        }
        self.function_body(open, name)
    }

    /// The compound body of a function definition. A brace or subshell
    /// body contributes its inner list directly.
    fn function_body(&mut self, open: Span, name: FactsWord) -> PResult<FactsCommand> {
        self.skip_newlines()?;
        let body = match self.peek_token()? {
            Some(Token {
                kind: TokenKind::OpenBrace | TokenKind::OpenParen,
                ..
            }) => self.parse_command()?,
            Some(Token {
                kind: TokenKind::Word(word),
                ..
            }) if opens_compound(word) => self.parse_command()?,
            Some(token) => return Err(malformed(open.start, token.span.end)),
            None => return Err(malformed(open.start, self.end)),
        };
        let FactsCommand::Compound(compound) = body else {
            return Err(malformed(open.start, body.span().end));
        };
        let span = Span {
            start: open.start,
            end: compound.span.end,
        };
        let (bodies, redirections) = match compound.shape {
            CompoundKind::Brace | CompoundKind::Subshell if compound.bodies.len() == 1 => {
                (compound.bodies, compound.redirections)
            }
            _ => (
                vec![single_command_list(FactsCommand::Compound(compound))],
                Vec::new(),
            ),
        };
        Ok(FactsCommand::Compound(FactsCompound {
            shape: CompoundKind::FunctionDef,
            span,
            assignments: Vec::new(),
            bodies,
            words: vec![name],
            redirections,
            cut: false,
        }))
    }

    /// `coproc [NAME] COMMAND`: a name is read only before a group.
    fn parse_coproc(&mut self, open: Span) -> PResult<FactsCommand> {
        let saved = (self.pos, self.lookahead.clone());
        let named = match self.next_token()? {
            Some(Token {
                kind: TokenKind::Word(name),
                ..
            }) if name.literal && valid_env_name(&name.value) => matches!(
                self.peek_kind()?,
                Some(TokenKind::OpenBrace | TokenKind::OpenParen)
            ),
            _ => false,
        };
        if !named {
            (self.pos, self.lookahead) = saved;
        }
        if self.depth + 1 > super::MAX_DEPTH {
            self.exhaust(open.start);
            return Err(Fail::Budget);
        }
        self.depth += 1;
        let body = self.parse_command();
        self.depth -= 1;
        let body = body?;
        let span = Span {
            start: open.start,
            end: body.span().end,
        };
        Ok(FactsCommand::Compound(FactsCompound {
            shape: CompoundKind::Coproc,
            span,
            assignments: Vec::new(),
            bodies: vec![single_command_list(body)],
            words: Vec::new(),
            redirections: Vec::new(),
            cut: false,
        }))
    }

    /// The compound ended at `close`; trailing redirections may follow.
    fn finish_compound(
        &mut self,
        shape: CompoundKind,
        open: Span,
        close: Span,
        words: Vec<FactsWord>,
        bodies: Vec<FactsList>,
    ) -> PResult<FactsCommand> {
        let mut end = close.end;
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
                Ok(Some(token)) if !super::is_command_delimiter(&token.kind) => {
                    return Err(malformed(open.start, token.span.end));
                }
                Ok(_) | Err(Fail::Budget) => break,
                Err(fail) => return Err(fail),
            }
        }
        Ok(FactsCommand::Compound(FactsCompound {
            shape,
            span: Span {
                start: open.start,
                end,
            },
            assignments: Vec::new(),
            bodies,
            words,
            redirections,
            cut: false,
        }))
    }

    /// The budget ran out inside the compound: keep what was parsed.
    fn cut_compound(
        &mut self,
        shape: CompoundKind,
        open: Span,
        words: Vec<FactsWord>,
        bodies: Vec<FactsList>,
    ) -> PResult<FactsCommand> {
        let end = bodies
            .last()
            .map_or(open.end, |body| body.span.end)
            .max(open.end);
        Ok(FactsCommand::Compound(FactsCompound {
            shape,
            span: Span {
                start: open.start,
                end,
            },
            assignments: Vec::new(),
            bodies,
            words,
            redirections: Vec::new(),
            cut: true,
        }))
    }
}

fn single_command_list(command: FactsCommand) -> FactsList {
    let span = command.span();
    FactsList {
        span,
        pipelines: vec![FactsPipeline {
            span,
            commands: vec![command],
            operators: Vec::new(),
            negated: false,
        }],
        operators: Vec::new(),
        trailing_operator: None,
    }
}

/// For the arithmetic `for ((…;…;…))` whose inner text starts at `start`:
/// the index of the closing `))`. Unlike `(( … ))` commands, `;` separates
/// the three clauses here.
fn find_loop_arith_close(source: &str, start: usize, end: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    let mut depth = 0usize;
    let mut cursor = start;
    while cursor < end {
        match bytes[cursor] {
            b'\\' => {
                cursor = super::skip_escape(source, cursor, end);
                continue;
            }
            b'\'' | b'"' => {
                let quote = bytes[cursor];
                cursor = source[cursor + 1..end]
                    .find(quote as char)
                    .map(|offset| cursor + 1 + offset)?;
            }
            b'(' => depth += 1,
            b')' => {
                if depth == 0 {
                    return (bytes.get(cursor + 1) == Some(&b')') && cursor + 1 < end)
                        .then_some(cursor);
                }
                depth -= 1;
            }
            b'\n' => return None,
            _ => {}
        }
        cursor = super::next_char_boundary(source, cursor, end);
    }
    None
}
