//! review #26836 item 2 (review #26928, review #26931, reviewer's HOLD #26961):
//! bash, zsh and dash delete a backslash-newline before they read a word,
//! so `MODELWARDEN_FAIL_OPEN\<newline>=1 opencode run hi`,
//! `export MODELWARDEN_FAIL\<newline>_OPEN=1` or
//! `: ${OPENCODE_PURE\<newline>:=1}` set the switch-off variable exactly as
//! the plain spellings do. The switch-off rows read names in the call's
//! text, where the pair split the name, so these were Allow while the plain
//! twin was a Block.
//!
//! [`shell_joined`] gives the rows a second reading: the text with every
//! backslash-newline removed, as the shell reads it. It is only ever an
//! extra reading, never in place of the raw one (a row matches when either
//! does), so it can add a finding and never lose one. Measured in bash, dash
//! and zsh, the pairs that stay are:
//! - in a comment: the comment still ends at the newline, and the next line
//!   runs (`# note\` then `MODELWARDEN_FAIL_OPEN=1 …`);
//! - in a quoted here-document body (`<<'EOF'`), which is read verbatim and
//!   whose delimiter is found on the raw lines: a body line `hello\` before
//!   `EOF` must not swallow the delimiter. The body's other pairs are
//!   joined, for a shell that reads the body as its script;
//! - after an escaped backslash (`\\` then a newline), which is a real
//!   newline.
//!
//! An unquoted here-document body is joined before its delimiter is looked
//! for (`hello\` then `EOF` is the body line `helloEOF`), as the shells do.
//! A pair inside single quotes is joined too: the calling shell keeps it,
//! but a nested `bash -c '…'` reads it as a continuation.

/// A here-document whose body starts after the current line.
struct HereDocument {
    delimiter: String,
    quoted: bool,
    strip_tabs: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum Quote {
    Single,
    Double,
    AnsiC,
}

/// The text as the shell reads it, every backslash-newline outside a
/// comment and a quoted here-document's delimiter line removed; `None` when
/// that is the text itself.
pub(super) fn shell_joined(text: &str) -> Option<String> {
    if !text.contains("\\\n") {
        return None;
    }
    let joined = Joiner::new(text).run();
    (joined != text).then_some(joined)
}

struct Joiner<'a> {
    text: &'a str,
    at: usize,
    out: String,
    quote: Option<Quote>,
    word_start: bool,
    arithmetic: usize,
    pending: Vec<HereDocument>,
}

impl<'a> Joiner<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            text,
            at: 0,
            out: String::with_capacity(text.len()),
            quote: None,
            word_start: true,
            arithmetic: 0,
            pending: Vec::new(),
        }
    }

    fn rest(&self) -> &'a str {
        &self.text[self.at..]
    }

    fn take(&mut self, count: usize) {
        let end = self.at + count;
        self.out.push_str(&self.text[self.at..end]);
        self.at = end;
    }

    fn run(mut self) -> String {
        while self.at < self.text.len() {
            let rest = self.rest();
            if rest.starts_with("\\\n") {
                self.at += 2;
                continue;
            }
            let c = rest.chars().next().expect("in bounds");
            match self.quote {
                Some(Quote::Single) => {
                    // A nested shell reads `\\` as one escaped backslash; a
                    // `\'` is a literal backslash, then the closing quote.
                    if rest.starts_with("\\\\") {
                        self.take(2);
                        continue;
                    }
                    if c == '\'' {
                        self.quote = None;
                    }
                    self.take(c.len_utf8());
                    continue;
                }
                Some(quote) => {
                    if c == '\\' {
                        self.escape_pair();
                        continue;
                    }
                    let closes = if quote == Quote::Double { '"' } else { '\'' };
                    if c == closes {
                        self.quote = None;
                    }
                    self.take(c.len_utf8());
                    continue;
                }
                None => {}
            }
            match c {
                '\\' => {
                    self.escape_pair();
                    self.word_start = false;
                }
                '\'' => {
                    self.quote = Some(Quote::Single);
                    self.word_start = false;
                    self.take(1);
                }
                '"' => {
                    self.quote = Some(Quote::Double);
                    self.word_start = false;
                    self.take(1);
                }
                '$' if rest.starts_with("$'") => {
                    self.quote = Some(Quote::AnsiC);
                    self.word_start = false;
                    self.take(2);
                }
                '#' if self.word_start => {
                    // A comment runs to the newline, its pairs kept.
                    let end = rest.find('\n').unwrap_or(rest.len());
                    self.take(end);
                }
                '\n' => {
                    self.take(1);
                    self.word_start = true;
                    self.here_document_bodies();
                }
                '(' if rest.starts_with("((") => {
                    self.arithmetic += 1;
                    self.word_start = true;
                    self.take(2);
                }
                ')' if self.arithmetic > 0 && rest.starts_with("))") => {
                    self.arithmetic -= 1;
                    self.word_start = true;
                    self.take(2);
                }
                '<' if rest.starts_with("<<<") => {
                    self.word_start = true;
                    self.take(3);
                }
                '<' if rest.starts_with("<<") && self.arithmetic == 0 => {
                    self.word_start = true;
                    self.here_document_operator();
                }
                _ => {
                    self.word_start = matches!(c, ' ' | '\t' | ';' | '&' | '|' | '(' | ')');
                    self.take(c.len_utf8());
                }
            }
        }
        self.out
    }

    /// A backslash and the character it escapes (the text's last backslash
    /// alone).
    fn escape_pair(&mut self) {
        let escaped = self.rest()[1..].chars().next().map_or(0, char::len_utf8);
        self.take(1 + escaped);
    }

    /// `<<`, an optional `-`, blanks, then the delimiter word: quoted when
    /// any part of it is, its value the word without its quotes.
    fn here_document_operator(&mut self) {
        self.take(2);
        let strip_tabs = self.rest().starts_with('-');
        if strip_tabs {
            self.take(1);
        }
        let blanks = self.rest().len() - self.rest().trim_start_matches([' ', '\t']).len();
        self.take(blanks);
        let mut delimiter = String::new();
        let mut quoted = false;
        while let Some(c) = self.rest().chars().next() {
            match c {
                ' ' | '\t' | '\n' | ';' | '&' | '|' | '(' | ')' | '<' | '>' => break,
                '\'' | '"' => {
                    quoted = true;
                    let inner = &self.rest()[1..];
                    let close = inner.find(c).unwrap_or(inner.len());
                    delimiter.push_str(&inner[..close]);
                    let closing = usize::from(close < inner.len());
                    self.take(1 + close + closing);
                }
                '\\' => {
                    quoted = true;
                    match self.rest()[1..].chars().next() {
                        Some('\n') | None => break,
                        Some(escaped) => {
                            delimiter.push(escaped);
                            self.take(1 + escaped.len_utf8());
                        }
                    }
                }
                _ => {
                    delimiter.push(c);
                    self.take(c.len_utf8());
                }
            }
        }
        if !delimiter.is_empty() {
            self.pending.push(HereDocument {
                delimiter,
                quoted,
                strip_tabs,
            });
        }
    }

    /// The bodies of the here-documents opened on the line just ended, in
    /// order.
    fn here_document_bodies(&mut self) {
        for document in std::mem::take(&mut self.pending) {
            if document.quoted {
                self.quoted_body(&document);
            } else {
                self.unquoted_body(&document);
            }
        }
    }

    fn is_delimiter(document: &HereDocument, line: &str) -> bool {
        let line = if document.strip_tabs {
            line.trim_start_matches('\t')
        } else {
            line
        };
        line == document.delimiter
    }

    /// Raw lines up to the delimiter line; the body's own pairs joined, the
    /// one before the delimiter line (or the text's end) kept.
    fn quoted_body(&mut self, document: &HereDocument) {
        let rest = self.rest();
        let mut offset = 0;
        let mut body_end = rest.len();
        let mut after = rest.len();
        while offset < rest.len() {
            let line_end = rest[offset..]
                .find('\n')
                .map_or(rest.len(), |at| offset + at);
            if Self::is_delimiter(document, &rest[offset..line_end]) {
                body_end = offset;
                after = (line_end + 1).min(rest.len());
                break;
            }
            offset = line_end + 1;
        }
        let body = &rest[..body_end];
        let mut at = 0;
        while at < body.len() {
            let tail = &body[at..];
            if tail.starts_with("\\\\") {
                self.out.push_str("\\\\");
                at += 2;
            } else if tail.starts_with("\\\n") && at + 2 < body.len() {
                at += 2;
            } else {
                let c = tail.chars().next().expect("in bounds");
                self.out.push(c);
                at += c.len_utf8();
            }
        }
        self.out.push_str(&rest[body_end..after]);
        self.at += after;
    }

    /// Lines joined first, then compared with the delimiter, as the shells
    /// read an unquoted body.
    fn unquoted_body(&mut self, document: &HereDocument) {
        while self.at < self.text.len() {
            let mut logical = String::new();
            let ended = loop {
                let rest = self.rest();
                let (line, terminated) = match rest.find('\n') {
                    Some(at) => (&rest[..at], true),
                    None => (rest, false),
                };
                let trailing = line.len() - line.trim_end_matches('\\').len();
                self.at += line.len() + usize::from(terminated);
                if terminated && trailing % 2 == 1 && self.at < self.text.len() {
                    logical.push_str(&line[..line.len() - 1]);
                    continue;
                }
                logical.push_str(line);
                break terminated;
            };
            self.out.push_str(&logical);
            if ended {
                self.out.push('\n');
            }
            if Self::is_delimiter(document, &logical) {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::shell_joined;

    fn joined(text: &str) -> String {
        shell_joined(text).unwrap_or_else(|| text.to_string())
    }

    #[test]
    fn every_pair_the_shell_removes_is_joined() {
        for (text, expected) in [
            ("MODELWARDEN_FAIL_OPEN\\\n=1 x", "MODELWARDEN_FAIL_OPEN=1 x"),
            ("MODELWARDEN_FAIL\\\n_OPEN=1 x", "MODELWARDEN_FAIL_OPEN=1 x"),
            ("A\\\n\\\nB=1", "AB=1"),
            ("PATH\\\n+=:/x", "PATH+=:/x"),
            (": ${OPENCODE_PURE\\\n:=1}", ": ${OPENCODE_PURE:=1}"),
            ("exec {X\\\n}>/dev/null", "exec {X}>/dev/null"),
            ("X\\\n[1]=5; Y[1]\\\n=5; Z=\\\n(x)", "X[1]=5; Y[1]=5; Z=(x)"),
            ("cargo test \\\n  --lib", "cargo test   --lib"),
            // Double quotes, and single quotes for a nested shell.
            ("export \"A\\\nB=1\"", "export \"AB=1\""),
            ("bash -c 'A\\\nB=1'", "bash -c 'AB=1'"),
            // Measured: an unquoted body joins before the delimiter test.
            (
                "cat <<EOF\nhello\\\nEOF\nx\nEOF\nA\\\nB=1",
                "cat <<EOF\nhelloEOF\nx\nEOF\nAB=1",
            ),
            (
                "cat <<-EOF\n\thello\\\n\tEOF\n\tEOF\nA\\\nB=1",
                "cat <<-EOF\n\thello\tEOF\n\tEOF\nAB=1",
            ),
            // A quoted body's own pairs, not the one before its delimiter.
            (
                "bash <<'EOF'\nA\\\nB=1\nc\\\nEOF\nC\\\nD=1",
                "bash <<'EOF'\nAB=1\nc\\\nEOF\nCD=1",
            ),
            // An arithmetic shift is no here-document.
            ("x=$((1<<2))\nA\\\nB=1", "x=$((1<<2))\nAB=1"),
            ("cat <<< \"A\"\nB\\\nC=1", "cat <<< \"A\"\nBC=1"),
        ] {
            assert_eq!(joined(text), expected, "{text:?}");
        }
    }

    #[test]
    fn pairs_the_shell_keeps_stay() {
        for text in [
            // review #26961: a comment still ends at its newline.
            "# note\\\nMODELWARDEN_FAIL_OPEN=1 opencode run hi",
            "echo ok; # note\\\nMODELWARDEN_FAIL_OPEN=1 opencode run hi",
            // review #26961: a quoted body's last line keeps its delimiter.
            "cat <<'EOF'\nhello\\\nEOF\nMODELWARDEN_FAIL_OPEN=1 opencode run hi",
            "cat <<\\EOF\nhello\\\nEOF\nx",
            "cat <<-\"EOF\"\n\thello\\\n\tEOF\nx",
            // An escaped backslash, then a real newline.
            "A\\\\\nB=1",
            "echo 'a\\\\\nb'",
            // A shift is no here-document, so the comment after it stays one.
            "x=$((1<<2))\n# c\\\nA=1",
            "no continuation here",
        ] {
            assert_eq!(shell_joined(text), None, "{text:?}");
        }
        // A word-inner `#` is no comment, so the pair after it joins.
        assert_eq!(joined("echo a#b\\\nc"), "echo a#bc");
        assert_eq!(joined("echo ${#A}\\\nB"), "echo ${#A}B");
        // The comment keeps its pair; the next line's own pair joins.
        assert_eq!(
            joined("# note\\\nMODELWARDEN_FAIL\\\n_OPEN=1 x"),
            "# note\\\nMODELWARDEN_FAIL_OPEN=1 x"
        );
        assert_eq!(
            joined("cat <<'EOF'\nhello\\\nEOF\nA\\\nB=1"),
            "cat <<'EOF'\nhello\\\nEOF\nAB=1"
        );
    }
}
