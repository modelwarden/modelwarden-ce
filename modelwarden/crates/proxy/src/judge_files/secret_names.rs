//! The judge's second line for a file the block-list lets through (Reviewer
//! #15624 (4) and #15627, review #15626 and #15629): in a file read for the
//! judge, the literal value of an assignment whose name holds a secret word
//! as a whole segment is masked. File contents only: the shared
//! `mw_core::redaction` rules (audit, dashboard) and the conversation context
//! keep their own rule.
//!
//! `mw_core::redaction` already masks every value of a name that *contains*
//! `token`, `password`, `passwd`, `secret`, `api_key`, `access_key` or
//! `credential`. This adds the shorter words a shell or config file uses
//! (`DB_PASS`, `MYSQL_PWD`, `ENCRYPTION_KEY`, `STRIPE_KEY`, `NPM_AUTH`):
//! `pass`, `pwd`, `key`, `secret`, `token`, `auth`, `cred`, `private`,
//! `session` and `cookie`, compared with each segment of the name. A name
//! splits at `_`, `-`, `.` and a lower-to-upper case change (`dbPass`). A
//! segment matches when it is the word, the word plus `s`, or one of the long
//! forms below, so `MONKEY` and `KEYBOARD` stay readable.
//!
//! Only a literal is masked, so the code the judge is shown stays readable
//! (Reviewer counted the wider rule hiding a value in four of ten Python
//! scripts):
//! - a quoted literal, after any name;
//! - a bare word after an upper-case name (`DB_PASS=…`).
//!
//! A value is the run of adjacent quoted and bare pieces a shell reads as one
//! word, masked as one (review #15680, review #15681): `KEY="abc"'def'` and
//! `DB_PASS=abc"def"` are one value each, and a backslash pair (`abc\ def`)
//! stays inside its piece. A bare piece after a quoted one ends at a comma or
//! a bracket (`"v",` in JSON, `"v".encode()` in Python). A quoted piece after
//! the first holds no whitespace: in `echo "token=$X" > "out"` the quote after
//! `$X` closes the echo's string, and ` > "` must not join the value (it would
//! carry a later `API_KEY="…"` into an expression that stays readable).
//!
//! An expression stays: a `$` or a backtick anywhere outside single quotes;
//! after an upper-case name, also `(`, `[` or `{` in a bare piece (`KEY=$1`,
//! `KEY = os.environ[…]`); after any other name, any of
//! `()[]{}$`,*!?<>^\` in a bare piece (`key=len)`, `session = make()`); and
//! a Python f-string (`f"{x}"`). So do a number, `true`/`false`/`none`, and a
//! bare word after a name that is not upper-case. Stated limits: a shell
//! file's `pass=…` in lower case is not masked (reviewer's shell-only extension
//! needs the file's kind at every read; a follow-up), nor `NAME := value` or
//! `NAME += value` (review #15680, review #15681).
//!
//! Forms: `NAME=value`, `NAME: value` (YAML, a quoted JSON key too), each
//! after `export`, `local` and the like; fish's `set [-flags] NAME value`.
//! Not a parameter expansion (`${KEY:-}`, `$KEY`) and not a comparison
//! (`KEY == x`).

use std::sync::LazyLock;

use mw_core::redaction::QuoteScan;
use regex::Regex;

const MASK: &str = "<redacted>";

const WORDS: &[&str] = &[
    "pass", "pwd", "pw", "key", "secret", "token", "auth", "cred", "private", "session", "cookie",
];

const LONG_FORMS: &[&str] = &[
    "passwd",
    "password",
    "passwords",
    "passphrase",
    "passcode",
    "credential",
    "credentials",
    "creds",
    "apikey",
    "privkey",
    "authtoken",
    "sessionid",
    // review #15680, review #15681: one-word names the segments can't split.
    "privatekey",
    "pgpw",
];

/// A quoted piece, closed on its line. A double-quoted one runs past backslash
/// escapes to its real closing quote, as a shell and JSON read it (review #27611).
const QUOTED: &str = r#""(?:[^"\\\r\n]|\\.)*"|'[^'\r\n]*'"#;
/// The bare piece a value starts with: never `=` first (a comparison).
const FIRST_BARE: &str = r#"(?:\\[^\r\n]|[^\s;&|<>"'=\\])(?:\\[^\r\n]|[^\s;&|<>"'\\])*"#;
/// Fish's first bare piece.
const FISH_FIRST_BARE: &str = r#"(?:\\[^\r\n]|[^\s;&|<>"'\\])+"#;
/// A bare piece after a quoted one: it ends at a comma or a bracket.
const NEXT_BARE: &str = r#"(?:\\[^\r\n]|[^\s;&|<>"'\\,()\[\]{}])+"#;
/// A quoted piece after the first: no whitespace, so the quote that closes an
/// enclosing string never opens a piece of the value.
const NEXT_QUOTED: &str = r#""[^"\s]*"|'[^'\s]*'"#;

/// `pre` keeps the name from starting inside a word or a parameter
/// expansion; supports `=`, `:`, `:=`, and `+=` (BUG-014-07); the value is a
/// run of adjacent pieces; `after` holds a quote the line never closes.
static ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"(?m)(?P<pre>^|[^A-Za-z0-9_.$\{{])(?P<name>[A-Za-z_][A-Za-z0-9_.-]*)(?P<sep>"?[ \t]*(?::=|\+=|[=:])[ \t]*)(?P<value>(?:{QUOTED}|{FIRST_BARE})(?:{NEXT_QUOTED}|{NEXT_BARE}){{0,8}})(?P<after>["']?)"#
    ))
    .expect("static assignment expression")
});

/// Python triple-quoted secret-named assignment (`API_KEY = """secret"""`,
/// `db_pass = '''secret'''`) handled before single-line matching (BUG-014-07).
static TRIPLE_QUOTED_ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?m)(?P<pre>^|[^A-Za-z0-9_.$\{])(?P<name>[A-Za-z_][A-Za-z0-9_.-]*)(?P<sep>[ \t]*(?::=|\+=|=)[ \t]*)(?P<prefix>[rRbBuUfF]{0,3})(?P<quote>"""|''')"#,
    )
    .expect("static triple-quoted assignment expression")
});

/// A value alone, at the start of the text: the value after the `=` of a
/// typed assignment.
static VALUE_AT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"\A(?P<value>(?:{QUOTED}|{FIRST_BARE})(?:{NEXT_QUOTED}|{NEXT_BARE}){{0,8}})(?P<after>["']?)"#
    ))
    .expect("static value expression")
});

static FISH_SET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"(?m)(?P<pre>\bset[ \t]+(?:-[A-Za-z]+[ \t]+)*)(?P<name>[A-Za-z_][A-Za-z0-9_]*)(?P<sep>[ \t]+)(?P<value>(?:{QUOTED}|{FISH_FIRST_BARE})(?:{NEXT_QUOTED}|{NEXT_BARE}){{0,8}})(?P<after>["']?)"#
    ))
    .expect("static fish set expression")
});

/// Whether `name` holds a secret word as a whole segment and is NOT an
/// excluded Judge metadata/path/URL/token-count name (`password_file`,
/// `secret_url`, `max_tokens` — BUG-014-07).
pub(super) fn secret_named(name: &str) -> bool {
    if mw_core::secret_corpus::is_excluded_judge_name(name) {
        return false;
    }
    segments(name).iter().any(|segment| {
        LONG_FORMS.contains(&segment.as_str())
            || WORDS.iter().any(|word| {
                segment == word || segment.strip_suffix('s').is_some_and(|stem| stem == *word)
            })
    })
}

fn segments(name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut previous_lower = false;
    for ch in name.chars() {
        if matches!(ch, '_' | '-' | '.') {
            if !current.is_empty() {
                out.push(std::mem::take(&mut current));
            }
            previous_lower = false;
            continue;
        }
        if ch.is_ascii_uppercase() && previous_lower && !current.is_empty() {
            out.push(std::mem::take(&mut current));
        }
        previous_lower = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        current.push(ch.to_ascii_lowercase());
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

/// What a value is, by its form (review #15627's kinds).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Quoted,
    Expression,
    Constant,
    BareAfterUpper,
    BareAfterOther,
}

/// One piece of a value: double-quoted, single-quoted or bare.
#[derive(Clone, Copy)]
enum Piece<'t> {
    Double(&'t str),
    Single(&'t str),
    Bare(&'t str),
}

/// The pieces of a value the expressions above matched: a quote opens a
/// quoted piece up to its closing quote, a double-quoted one past its backslash
/// escapes as [`QUOTED`] reads it (review #27732); a bare piece runs to the next
/// quote not escaped by a backslash.
fn pieces(value: &str) -> Vec<Piece<'_>> {
    let mut out = Vec::new();
    let mut rest = value;
    while let Some(first) = rest.chars().next() {
        let end = if first == '"' {
            let mut escaped = false;
            rest[1..]
                .char_indices()
                .find(|&(_, ch)| {
                    let close = !escaped && ch == '"';
                    escaped = !escaped && ch == '\\';
                    close
                })
                .map_or(rest.len(), |(at, _)| at + 2)
        } else if first == '\'' {
            rest[1..].find(first).map_or(rest.len(), |at| at + 2)
        } else {
            let mut escaped = false;
            rest.char_indices()
                .find(|&(_, ch)| {
                    let quote = !escaped && (ch == '"' || ch == '\'');
                    escaped = !escaped && ch == '\\';
                    quote
                })
                .map_or(rest.len(), |(at, _)| at)
        };
        let (piece, tail) = rest.split_at(end);
        out.push(match first {
            '"' => Piece::Double(piece),
            '\'' => Piece::Single(piece),
            _ => Piece::Bare(piece),
        });
        rest = tail;
    }
    out
}

/// Whether a lowercase bare assignment sits in `.env` / shell assignment syntax
/// (at line start or after `export`/`local`/`readonly`/`declare`, with compact
/// `=` / `:=` / `+=` separator and no spaces around it — BUG-014-07), so
/// `db_pass=hunter2` and `pass=fixture-v` are masked while Python code like
/// `sorted(xs, key=len)` and `key = item` stays readable.
fn is_lowercase_env_assignment(text: &str, name_start: usize, sep: &str) -> bool {
    if !matches!(sep, "=" | ":=" | "+=") {
        return false;
    }
    let line_start = text[..name_start].rfind('\n').map_or(0, |idx| idx + 1);
    let prefix = text[line_start..name_start].trim();
    prefix.is_empty()
        || matches!(
            prefix,
            "export" | "local" | "readonly" | "declare" | "declare -x" | "typeset"
        )
        || prefix.ends_with(';')
}

fn kind_with_trailing(
    name: &str,
    value: &str,
    after: &str,
    env_style: bool,
    trailing: &str,
) -> Kind {
    let upper = !name.chars().any(|ch| ch.is_ascii_lowercase());
    let pieces = pieces(value);
    // Python's f-string (`f"{prefix}-x"`, `rf'{x}'`) is an expression.
    if let [
        Piece::Bare(prefix),
        Piece::Double(text) | Piece::Single(text),
        ..,
    ] = pieces.as_slice()
        && prefix.len() <= 3
        && prefix.chars().all(|ch| "rRbBuUfF".contains(ch))
        && prefix.contains(['f', 'F'])
        && text.contains('{')
    {
        return Kind::Expression;
    }
    // Python raw/regex strings (`r'...'` / `r"..."` containing regex
    // metacharacters and no canonical secret token) are regex expressions, not
    // literal secrets (Bug 2 / event `80cae7f0`).
    if let [
        Piece::Bare(prefix),
        Piece::Double(text) | Piece::Single(text),
    ] = pieces.as_slice()
        && prefix.len() <= 2
        && prefix.chars().all(|ch| "rRbBuU".contains(ch))
        && prefix.contains(['r', 'R'])
        && text.len() >= 2
        && mw_core::secret_corpus::is_regex_pattern_literal(&text[1..text.len() - 1])
    {
        return Kind::Expression;
    }
    // After an upper-case name or `.env` lowercase assignment only these make a
    // bare piece an expression (review #15681, BUG-014-07); passwords frequently
    // hold commas/exclamation marks (`db_pass=fixture,value`).
    let marks = if upper || env_style {
        "$`([{"
    } else {
        "()[]{}$`,*!?<>^\\"
    };
    let mut quoted = false;
    for piece in &pieces {
        match piece {
            // A double-quoted shell value that expands (`"$(…)"`, `"${X}"`)
            // is an expression, not a literal.
            Piece::Double(text) if text.contains(['$', '`']) => return Kind::Expression,
            Piece::Double(_) | Piece::Single(_) => quoted = true,
            Piece::Bare(text) if text.chars().any(|ch| marks.contains(ch)) => {
                return Kind::Expression;
            }
            Piece::Bare(_) => {}
        }
    }
    if quoted {
        return Kind::Quoted;
    }
    if !after.is_empty() {
        return Kind::Expression;
    }
    let digits = value.trim_start_matches(['+', '-']);
    if digits.starts_with(|ch: char| ch.is_ascii_digit())
        && digits
            .chars()
            .all(|ch| ch.is_ascii_digit() || ch == '.' || ch == '_')
        || ["true", "false", "none", "null", "yes", "no", "on", "off"]
            .iter()
            .any(|word| value.eq_ignore_ascii_case(word))
    {
        return Kind::Constant;
    }
    // Qualified attribute/code expressions (`TOKEN = cfg.api_token`,
    // `API_KEY = obj.attr`) and spaced code arithmetic (`TOKEN = a + b`,
    // `TOKEN = n * 2`) stay readable while keeping compact `.env` / base64
    // literals (`export DB_PASS=fixture*value`, `ENCRYPTION_KEY=a/b+c==`) masked.
    if mw_core::judge_mask::is_code_expression_rhs(value, trailing)
        && !mw_core::judge_mask::is_plain_numeric_literal(value)
    {
        return Kind::Expression;
    }
    if !env_style && has_trailing_arithmetic_operator(trailing) {
        return Kind::Expression;
    }
    if name.chars().any(|ch| ch.is_ascii_lowercase()) && !env_style {
        Kind::BareAfterOther
    } else {
        Kind::BareAfterUpper
    }
}

/// Whether `trailing` starts with horizontal whitespace followed by a Python/JS
/// binary arithmetic operator (`+`, `-`, `*`, `/`, `%`, `//`, `**`) and space
/// (e.g. `TOKEN = a + b`, `TOKEN = n * 2`), distinguishing code expressions from
/// compact `.env` secrets (`export DB_PASS=fixture*value`).
fn has_trailing_arithmetic_operator(trailing: &str) -> bool {
    let trimmed = trailing.trim_start_matches([' ', '\t']);
    if trimmed.len() == trailing.len() {
        return false;
    }
    ["//", "**", "+", "-", "*", "/", "%"].iter().any(|op| {
        trimmed
            .strip_prefix(op)
            .is_some_and(|rest| rest.starts_with([' ', '\t']))
    })
}

#[cfg(test)]
fn kind(name: &str, value: &str, after: &str) -> Kind {
    kind_with_trailing(name, value, after, false, "")
}

/// Unquote a simple single-piece quoted value for path/URL checks.
fn unquoted_inner(value: &str) -> &str {
    for q in ['"', '\''] {
        if value.len() >= 2 && value.starts_with(q) && value.ends_with(q) {
            return &value[1..value.len() - 1];
        }
    }
    value
}

/// Whether the rule masks the value: a quoted literal, a bare word after an
/// upper-case name, or a `.env`-style lowercase assignment (excluding paths and
/// URLs so Judge target visibility stays intact).
fn literal_with_context(
    name: &str,
    value: &str,
    after: &str,
    env_style: bool,
    trailing: &str,
) -> bool {
    let inner = unquoted_inner(value);
    if mw_core::secret_corpus::looks_like_path_or_url(inner) {
        return false;
    }
    matches!(
        kind_with_trailing(name, value, after, env_style, trailing),
        Kind::Quoted | Kind::BareAfterUpper
    )
}

/// How much of a matched value the rule masks: the whole run when it is a
/// literal; else its first piece alone when that is one (the run was an
/// expression only because of a later piece: `"v"\n'` at the end of an
/// enclosing string, `'lit'"$X"`), as before runs were read; else nothing.
fn masked_len_with_context(
    name: &str,
    value: &str,
    after: &str,
    env_style: bool,
    trailing: &str,
) -> Option<usize> {
    if value.contains(MASK) || !secret_named(name) {
        return None;
    }
    if literal_with_context(name, value, after, env_style, trailing) {
        return Some(value.len());
    }
    let first = first_piece_len(value);
    let rest = &value[first..];
    if rest.is_empty() {
        return None;
    }
    let after_first = if rest.starts_with(['"', '\'']) {
        &rest[..1]
    } else {
        ""
    };
    literal_with_context(name, &value[..first], after_first, env_style, rest).then_some(first)
}

/// What goes in a masked value's place. review #15700, review #15701: a mask
/// never takes a shell operator (`<`, `>`, `|`, `;`, `&`), since that could
/// hide a redirect, a pipe or a second command. review #15752: a quoted
/// piece that holds one keeps it, and the runs around it are masked
/// ([`mw_core::redaction::mask_segments`]: its quotes and blank runs stay, so
/// `" > "` is left as it is). A bare piece never holds one.
fn value_mask(value: &str) -> String {
    if operator_free(value) {
        return MASK.to_owned();
    }
    pieces(value)
        .iter()
        .map(|piece| match piece {
            Piece::Double(text) | Piece::Single(text) => mw_core::redaction::mask_segments(text),
            Piece::Bare(text) if text.trim().is_empty() => (*text).to_owned(),
            Piece::Bare(_) => MASK.to_owned(),
        })
        .collect()
}

/// Whether no quoted piece of `value` holds a shell operator.
fn operator_free(value: &str) -> bool {
    !pieces(value).iter().any(|piece| {
        matches!(piece, Piece::Double(text) | Piece::Single(text)
            if text.contains(['<', '>', '|', ';', '&']))
    })
}

/// Where the first closing bracket in a bare piece of `value` is (`fixture)`
/// in `$(echo KEY=fixture)`): the value ends there (review #15700 (3)). A
/// backslash pair is skipped. An opener before it needn't be tracked: it
/// makes the value an expression after any name, cut or not.
fn first_closer(value: &str) -> Option<usize> {
    let mut at = 0;
    for piece in pieces(value) {
        match piece {
            Piece::Bare(text) => {
                let mut escaped = false;
                for (offset, ch) in text.char_indices() {
                    if escaped {
                        escaped = false;
                    } else if ch == '\\' {
                        escaped = true;
                    } else if matches!(ch, ')' | ']' | '}') {
                        return Some(at + offset);
                    }
                }
                at += text.len();
            }
            Piece::Double(text) | Piece::Single(text) => at += text.len(),
        }
    }
    None
}

/// The value a match stands for, as `(start, end, after)` in `text`: after a
/// `:` with a value after an `=` following (a typed assignment, `DB_PASS: str
/// = "v"`), that value (review #15700 (2)); a bare piece ends before its first
/// closing bracket. None when nothing is left.
fn value_span<'t>(
    text: &'t str,
    sep: &str,
    (mut start, mut end): (usize, usize),
    mut after: &'t str,
) -> Option<(usize, usize, &'t str)> {
    if sep.contains(':') && !sep.contains('=') {
        let rest = &text[end..];
        let rest_value = rest.trim_start_matches([' ', '\t']);
        if let Some(assigned) = rest_value.strip_prefix('=') {
            // `==` finds no value: the first piece never starts with `=`.
            let tail = assigned.trim_start_matches([' ', '\t']);
            let at = text.len() - tail.len();
            if let Some(found) = VALUE_AT.captures(tail)
                && let Some(value) = found.name("value")
            {
                (start, end) = (at + value.start(), at + value.end());
                after = found.name("after").map_or("", |found| found.as_str());
            }
        }
    }
    if let Some(cut) = first_closer(&text[start..end]) {
        if cut == 0 {
            return None;
        }
        end = start + cut;
        after = "";
    }
    Some((start, end, after))
}

/// The length of a value's first piece.
fn first_piece_len(value: &str) -> usize {
    match pieces(value).first() {
        Some(Piece::Double(text) | Piece::Single(text) | Piece::Bare(text)) => text.len(),
        None => value.len(),
    }
}

/// One pass of `regex` over `text`: each match's value is masked as far as
/// [`masked_len`] says. A value left readable is searched again after its
/// first piece, so an assignment in a later piece (`headers={"x-api-key":
/// "v"}`, whose first piece is `{`) is still found; a masked one is not. The
/// search moves past a first piece every time and a run holds at most nine
/// pieces, so the pass stays linear in the text (no long line rescanned
/// again and again). `visit` sees each secret-named match.
fn mask_pass(regex: &Regex, text: &str, mut visit: impl FnMut(&str, &str, &str, bool)) -> String {
    let mut out = String::with_capacity(text.len());
    let (mut copied, mut from) = (0, 0);
    let mut quotes = QuoteScan::default();
    while let Some(captures) = regex.captures_at(text, from) {
        let (Some(name), Some(sep), Some(found)) = (
            captures.name("name"),
            captures.name("sep"),
            captures.name("value"),
        ) else {
            break;
        };
        let after = captures.name("after").map_or("", |after| after.as_str());
        let Some((start, end, after)) =
            value_span(text, sep.as_str(), (found.start(), found.end()), after)
        else {
            from = found.end();
            continue;
        };
        let (name_str, value) = (name.as_str(), &text[start..end]);
        let env_style = is_lowercase_env_assignment(text, name.start(), sep.as_str());
        let closes = value
            .chars()
            .next()
            .filter(|quote| matches!(quote, '"' | '\''))
            .is_some_and(|quote| quotes.closes(text, start, quote));
        let masked = if closes {
            None
        } else {
            masked_len_with_context(name_str, value, after, env_style, &text[end..])
        };
        if secret_named(name_str) && !value.contains(MASK) {
            visit(name_str, value, after, masked.is_some());
        }
        match masked {
            Some(len) if len == value.len() => {
                out.push_str(&text[copied..start]);
                out.push_str(&value_mask(value));
                out.push_str(after);
                copied = end + after.len();
                from = copied;
            }
            Some(len) => {
                out.push_str(&text[copied..start]);
                out.push_str(&value_mask(&value[..len]));
                copied = start + len;
                from = copied;
            }
            // Past the first piece (never empty), so the search moves on.
            None => from = start + first_piece_len(value).max(1),
        }
    }
    out.push_str(&text[copied..]);
    out
}

/// Each secret-named assignment in `text`: its kind and whether the rule
/// masks it. For the counts on the scripts the judge is shown (worker-1
/// #15629); test and measurement only.
#[cfg(test)]
pub(super) fn assignment_kinds(text: &str) -> Vec<(&'static str, bool)> {
    let mut out = Vec::new();
    let mut visit = |name: &str, value: &str, after: &str, masked: bool| {
        let label = match kind(name, value, after) {
            Kind::Quoted => "a quoted literal",
            Kind::Expression => "an expression",
            Kind::Constant => "a number or constant word",
            Kind::BareAfterUpper => "a bare word after an upper-case name",
            Kind::BareAfterOther => "a bare word after another name",
        };
        out.push((label, masked));
    };
    let text = mask_pass(&FISH_SET, text, &mut visit);
    mask_pass(&ASSIGNMENT, &text, &mut visit);
    out
}

/// The names whose masked value holds a quoted piece, through the pass itself
/// (its fallback and rescan included): review #15681's `key` share; test and
/// measurement only.
#[cfg(test)]
pub(super) fn masked_quoted_names(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut visit = |name: &str, value: &str, _: &str, masked: bool| {
        let quoted = pieces(value)
            .iter()
            .any(|piece| matches!(piece, Piece::Double(_) | Piece::Single(_)));
        if masked && quoted {
            out.push(name.to_string());
        }
    };
    let text = mask_pass(&FISH_SET, text, &mut visit);
    mask_pass(&ASSIGNMENT, &text, &mut visit);
    out
}

/// Mask Python triple-quoted secret-named assignments (`API_KEY = """secret"""`,
/// `db_pass = '''secret'''`) while preserving f-strings, paths/URLs, shell
/// operators, and bounding unclosed triple quotes to the opening line so Judge
/// code below is never swallowed (BUG-014-07).
fn mask_triple_quoted_assignments(text: &str) -> String {
    if !text.contains("\"\"\"") && !text.contains("'''") {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    let mut search = 0usize;
    while let Some(caps) = TRIPLE_QUOTED_ASSIGNMENT.captures_at(text, search) {
        let (Some(name), Some(prefix), Some(quote_m)) =
            (caps.name("name"), caps.name("prefix"), caps.name("quote"))
        else {
            break;
        };
        let quote = quote_m.as_str();
        let body_start = quote_m.end();
        if !secret_named(name.as_str()) || prefix.as_str().contains(['f', 'F']) {
            search = body_start;
            continue;
        }
        // Scan forward for matching closing triple quote (respecting `\` escapes
        // unless raw prefix `r`/`R` is set).
        let is_raw = prefix.as_str().contains(['r', 'R']);
        let bytes = text.as_bytes();
        let qbyte = quote.as_bytes()[0];
        let mut pos = body_start;
        let mut close_start: Option<usize> = None;
        let scan_limit = (body_start + 32 * 1024).min(bytes.len());
        while pos + 3 <= scan_limit {
            if !is_raw && bytes[pos] == b'\\' {
                let next_len = text[pos + 1..].chars().next().map_or(0, char::len_utf8);
                pos += 1 + next_len;
                continue;
            }
            if bytes[pos] == qbyte && bytes[pos + 1] == qbyte && bytes[pos + 2] == qbyte {
                close_start = Some(pos);
                break;
            }
            pos += text[pos..].chars().next().map_or(1, char::len_utf8);
        }
        let Some(body_end) = close_start else {
            // Unclosed triple quote: bound strictly to end of the opening line.
            let line_end = text[body_start..]
                .find(['\n', '\r'])
                .map_or(text.len(), |rel| body_start + rel);
            let inner = &text[body_start..line_end];
            if !inner.trim().is_empty()
                && !inner.contains(MASK)
                && !mw_core::secret_corpus::looks_like_path_or_url(inner)
                && !mw_core::judge_mask::contains_shell_expression(inner, quote == "'''")
            {
                out.push_str(&text[cursor..body_start]);
                out.push_str(&value_mask(inner));
                cursor = line_end;
                search = line_end;
            } else {
                search = body_start;
            }
            continue;
        };
        let inner = &text[body_start..body_end];
        let full_end = body_end + 3;
        if inner.trim().is_empty()
            || inner.contains(MASK)
            || mw_core::secret_corpus::looks_like_path_or_url(inner)
            || mw_core::judge_mask::contains_shell_expression(inner, quote == "'''")
        {
            search = full_end;
            continue;
        }
        out.push_str(&text[cursor..body_start]);
        if mw_core::redaction::removes_operator(inner, MASK) {
            out.push_str(&mw_core::redaction::mask_segments(inner));
        } else {
            out.push_str(MASK);
        }
        out.push_str(quote);
        cursor = full_end;
        search = full_end;
    }
    out.push_str(&text[cursor..]);
    out
}

/// Mask the literal value of every secret-named assignment in `text`. A field
/// under a quoted name escaped one level or more (`\"db_pass\": \"v\"`, JSON
/// carried in a string) is masked as this rule masks its plain form (R3-names,
/// review #26623; syntax only, #27280). Python triple-quoted secret-named
/// assignments are masked via `mask_triple_quoted_assignments` (BUG-014-07).
pub(super) fn redact_secret_named_assignments(text: &str) -> String {
    redact_secret_named_assignments_at(text, 0)
}

/// [`redact_secret_named_assignments`] for a field's plain form read `depth`
/// string-carried levels down ([`mw_core::judge_mask::mask_escaped_fields_by`]).
fn redact_secret_named_assignments_at(text: &str, depth: usize) -> String {
    let text = mw_core::judge_mask::mask_escaped_fields_by(
        text,
        depth,
        redact_secret_named_assignments_at,
    );
    let text = mask_triple_quoted_assignments(&text);
    let text = mask_pass(&FISH_SET, &text, |_, _, _, _| {});
    mask_pass(&ASSIGNMENT, &text, |_, _, _, _| {})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn four_fixture_rows_come_out_masked() {
        for (row, name) in [
            ("export DB_PASS=fixture-db-value", "DB_PASS"),
            ("export MYSQL_PWD=fixture-mysql-value", "MYSQL_PWD"),
            (
                "export ENCRYPTION_KEY=fixture-encryption-value",
                "ENCRYPTION_KEY",
            ),
            (
                concat!("export STRIPE_KEY=sk_l", "ive_fixture000000000000"),
                "STRIPE_KEY",
            ),
        ] {
            let out = redact_secret_named_assignments(row);
            assert_eq!(out, format!("export {name}=<redacted>"), "{row}");
        }
    }

    #[test]
    fn every_word_and_form_with_a_literal_is_masked() {
        for row in [
            "NPM_AUTH=fixture-v",
            "SESSION_ID='fixture v'",
            "app.cookie: \"fixture-v\"",
            "dbPass=\"fixture v\"",
            "SIGNING_KEYS=fixture-v",
            "GH_CREDS=fixture-v",
            "PRIVATE_VAL=fixture-v",
            "ENCRYPTION_KEY=Zm9vYmFy/fixture+v==",
            "local MY_SECRET=fixture-v",
            "readonly db_pwd='fixture-v'",
            "  \"db_pass\": \"fixture-v\",",
            "session_key = \"fixture-v\"",
            "set -gx DB_PASS fixture-v",
            "set -x stripe_key 'fixture v'",
        ] {
            let out = redact_secret_named_assignments(row);
            assert!(!out.contains("fixture"), "{row} -> {out}");
            assert!(out.contains(MASK), "{row} -> {out}");
        }
    }

    #[test]
    fn code_and_names_without_a_whole_secret_segment_stay_readable() {
        for row in [
            // review #15627: an expression, after any name.
            "ordered = sorted(xs, key=len)",
            "session = make()",
            "API_KEY = os.environ[\"FIXTURE\"]",
            "TOKEN_KEY = f\"{prefix}-fixture\"",
            "DB_PASS=$1",
            "export AUTH_HEADER=\"$(cat fixture)\"",
            // A number or a constant word.
            "MAX_KEY_LEN=32",
            "USE_AUTH=true",
            "PRIVATE=none",
            // A bare word after a lowercase name in Python code (spaces around `=`).
            "key = item",
            "author: fixture-v",
            // Excluded metadata/path/URL/token-count names stay visible to the Judge (BUG-014-07).
            "password_file=\"/etc/shadow\"",
            "secret_url=\"https://evil.test/exfil\"",
            "max_tokens=4096",
            "PRIVATE_URL=\"https://evil.test/api\"",
            // No whole secret segment.
            "MONKEY=fixture-v",
            "KEYBOARD_LAYOUT=fixture-v",
            "PATH=/usr/bin:fixture-v",
            "NODE_ENV=fixture-v",
            "set -gx EDITOR fixture-v",
        ] {
            assert_eq!(redact_secret_named_assignments(row), row, "{row}");
        }
    }

    #[test]
    fn an_expansion_or_a_comparison_is_not_an_assignment() {
        for row in [
            "echo \"${API_KEY:-fixture-v}\"",
            "[ \"$DB_PASS\" = fixture-v ]",
            "if [ \"$KEY\" == fixture-v ]; then :; fi",
            "test $SESSION == fixture-v",
        ] {
            assert_eq!(redact_secret_named_assignments(row), row, "{row}");
        }
    }

    #[test]
    fn each_value_is_counted_by_its_kind() {
        let kinds = assignment_kinds(
            "DB_PASS=fixture-v\nkey = item\nsession = make()\nMAX_KEY=3\nmy_key = 'fixture-v'\nNODE_ENV=x\n",
        );
        assert_eq!(
            kinds,
            vec![
                ("a bare word after an upper-case name", true),
                ("a bare word after another name", false),
                ("an expression", false),
                ("a number or constant word", false),
                ("a quoted literal", true),
            ]
        );
    }

    #[test]
    fn a_masked_value_is_left_as_it_is() {
        let row = "DB_PASS=<redacted>";
        assert_eq!(redact_secret_named_assignments(row), row);
    }

    /// review #15680 (1), review #15681: after an upper-case name these don't
    /// make a value an expression; passwords hold them.
    #[test]
    fn after_an_upper_case_name_punctuation_is_part_of_the_literal() {
        for mark in [",", "*", "!", "?", "^", "\\"] {
            let row = format!("export DB_PASS=fixture{mark}value");
            assert_eq!(
                redact_secret_named_assignments(&row),
                "export DB_PASS=<redacted>",
                "{row}"
            );
        }
        // These still do.
        for mark in ["$", "`", "(", "[", "{"] {
            let row = format!("export DB_PASS=fixture{mark}value");
            assert_eq!(redact_secret_named_assignments(&row), row, "{row}");
        }
        // BUG-014-07: lowercase `.env` bare assignments mask secrets with
        // punctuation too (unlike spaced Python code `key = item`), while
        // preserving expressions (`$`, `` ` ``, `(`, `[`, `{`).
        for mark in [",", "*", "!", "?", "^", "\\"] {
            let row = format!("db_pass=fixture{mark}value");
            assert_eq!(
                redact_secret_named_assignments(&row),
                "db_pass=<redacted>",
                "{row}"
            );
        }
        // Spaced lowercase code assignments still keep punctuation readable.
        for mark in [",", "*", "!", "?", "^", "\\"] {
            let row = format!("db_pass = fixture{mark}value");
            assert_eq!(redact_secret_named_assignments(&row), row, "{row}");
        }
    }

    /// review #15680 (2), review #15681: adjacent quoted and bare pieces are
    /// one value, masked as one.
    #[test]
    fn adjacent_pieces_are_one_value_masked_as_one() {
        for (row, out) in [
            ("KEY=\"fixture\"'value'", "KEY=<redacted>"),
            ("DB_PASS=fixture\"value\"", "DB_PASS=<redacted>"),
            ("DB_PASS='fixture'value\"more\"", "DB_PASS=<redacted>"),
            (
                "export DB_PASS=fixture\\ value",
                "export DB_PASS=<redacted>",
            ),
            ("db_pass=fixture\"value\"", "db_pass=<redacted>"),
            (
                "set -gx DB_PASS 'fixture'\"value\"",
                "set -gx DB_PASS <redacted>",
            ),
            // A bare piece after a quoted one ends at a comma or a bracket.
            (
                "  \"db_pass\": \"fixture-v\",",
                "  \"db_pass\": <redacted>,",
            ),
            (
                "SECRET_KEY = \"fixture\".encode()",
                "SECRET_KEY = <redacted>()",
            ),
            ("SECRET_KEY = b\"fixture\"", "SECRET_KEY = <redacted>"),
        ] {
            assert_eq!(redact_secret_named_assignments(row), out, "{row}");
        }
        // A run that expands stays readable.
        for row in [
            "DB_PASS=fixture\"$(cat x)\"",
            "TOKEN_KEY = rf'{prefix}-fixture'",
        ] {
            assert_eq!(redact_secret_named_assignments(row), row, "{row}");
        }
        // The quote that closes an enclosing string never opens a piece: the
        // later assignment is still found and masked.
        for (row, out) in [
            (
                "echo \"token=$X\" > \"out\"; export API_KEY=\"fixture-real\"",
                "echo \"token=$X\" > \"out\"; export API_KEY=<redacted>",
            ),
            // Masked alone: the redirect between stays readable.
            (
                "echo \"token=abc\" > \"out\"; export API_KEY=\"fixture-real\"",
                "echo \"token=abc\" > \"out\"; export API_KEY=<redacted>",
            ),
            // A backslash pair stays in the first bare piece, past a comma.
            (
                "export DB_PASS=fixture\\ value,more",
                "export DB_PASS=<redacted>",
            ),
            // An empty value in an enclosing string: `" > "` is no value
            // (review #15700), and the later assignment is still masked.
            (
                "echo \"API_KEY=\" > \"$F\"; DB_PASS=\"fixture-real\"",
                "echo \"API_KEY=\" > \"$F\"; DB_PASS=<redacted>",
            ),
        ] {
            assert_eq!(redact_secret_named_assignments(row), out, "{row}");
        }
    }

    /// review #15700 (1), review #15701: a mask never takes a shell operator.
    /// A quote that closes an enclosing string opens no value, and a quoted
    /// piece holding `<`, `>`, `|`, `;` or `&` is no value.
    #[test]
    fn a_mask_never_takes_a_shell_operator() {
        for row in [
            "echo \"API_KEY=\" > \"$F\"",
            "echo \"DB_PASS=\" >> \"$out\"",
            "grep \"SESSION_KEY=\" \"$file\"",
            "curl -H \"X-Auth: \" \"$url\"",
            // Stated limit: the shell reads `abc` bare, after the closing
            // quote; it is shown.
            "echo \"API_KEY=\"abc\"\"",
            // review #15752: a value of operators alone is left as it is.
            "API_KEY=';&|'",
        ] {
            assert_eq!(redact_secret_named_assignments(row), row, "{row}");
        }
        // review #15752: a quoted value holding an operator keeps it, and
        // each run around it is masked; the quotes and blank runs stay, so
        // `" > "` is left as it is and the bare `x` after it is masked.
        for (row, out) in [
            ("DB_PASS=\" > \"x", "DB_PASS=\" > \"<redacted>"),
            ("DB_PASS='a|b'", "DB_PASS='<redacted>|<redacted>'"),
            (
                "DB_PASS='fixture&v;w'",
                "DB_PASS='<redacted>&<redacted>;<redacted>'",
            ),
            (
                "API_KEY=\"x<y>z\"",
                "API_KEY=\"<redacted><<redacted>><redacted>\"",
            ),
            ("TOKEN=\"a & b\"", "TOKEN=\"<redacted> & <redacted>\""),
            ("TOKEN=\"a&&b\" > f", "TOKEN=\"<redacted>&&<redacted>\" > f"),
            // review #15754: a run is never judged again as a number or a
            // word, a run keeps its inner spaces under one mask, and each
            // quoted piece keeps its own quotes.
            ("API_KEY=\"12;34\"", "API_KEY=\"<redacted>;<redacted>\""),
            ("password=\"ab;cd\"", "password=\"<redacted>;<redacted>\""),
            (
                "PASSPHRASE=\"one two; three four\"",
                "PASSPHRASE=\"<redacted>; <redacted>\"",
            ),
            (
                "KEY=\"a;b\"'c'",
                "KEY=\"<redacted>;<redacted>\"'<redacted>'",
            ),
        ] {
            assert_eq!(redact_secret_named_assignments(row), out, "{row}");
        }
        for (row, out) in [
            ("    'key = \"fixture\"\\n'", "    'key = <redacted>\\n'"),
            (
                "post(url, json={\"x-api-key\": \"fixture-v\"}, timeout=5)",
                "post(url, json={\"x-api-key\": <redacted>}, timeout=5)",
            ),
            // The operator after a masked value stays.
            ("export TOKEN=\"fixture-v\";", "export TOKEN=<redacted>;"),
            (
                "export TOKEN=\"fixture-v\" > f",
                "export TOKEN=<redacted> > f",
            ),
            // Quotes of the other kind, a word's apostrophe and a comment's
            // quote leave no string open.
            (
                "run(\"export API_KEY='fixture-v'\")",
                "run(\"export API_KEY=<redacted>\")",
            ),
            (
                "echo don't; API_KEY=\"fixture-v\"",
                "echo don't; API_KEY=<redacted>",
            ),
            // A word's apostrophe opens no string (prose in a README or a
            // comment), so a value quoted with `'` after it is still one
            // (mutant mg5 survived the row above: its value is `"`-quoted).
            (
                "- don't share API_KEY='fixture-v'",
                "- don't share API_KEY=<redacted>",
            ),
            (
                "# users' API_KEY='fixture-v'",
                "# users' API_KEY=<redacted>",
            ),
            // A new line closes what the last one left open.
            (
                "echo \"a\nAPI_KEY=\"fixture-v\"",
                "echo \"a\nAPI_KEY=<redacted>",
            ),
        ] {
            assert_eq!(redact_secret_named_assignments(row), out, "{row}");
        }
    }

    /// review #15700 (2): after a `:` with `=` following, the value is what
    /// follows the `=`.
    #[test]
    fn a_typed_assignment_masks_its_value() {
        for (row, out) in [
            ("DB_PASS: str = \"fixture\"", "DB_PASS: str = <redacted>"),
            (
                "    api_key: Optional[str] = 'fixture'",
                "    api_key: Optional[str] = <redacted>",
            ),
            (
                "dbPass: string = \"fixture\";",
                "dbPass: string = <redacted>;",
            ),
            // No `=`: as before.
            ("DB_PASS: \"fixture\"", "DB_PASS: <redacted>"),
        ] {
            assert_eq!(redact_secret_named_assignments(row), out, "{row}");
        }
        for row in [
            "    api_key: str = os.environ[\"API_KEY\"]",
            "    if api_key: x == \"fixture\"",
        ] {
            assert_eq!(redact_secret_named_assignments(row), row, "{row}");
        }
    }

    /// review #15700 (3): a bare value ends before a closing bracket it never
    /// opened.
    #[test]
    fn a_bare_value_leaves_its_closing_bracket() {
        for (row, out) in [
            ("$(echo KEY=fixture)", "$(echo KEY=<redacted>)"),
            ("connect(API_KEY=key)", "connect(API_KEY=<redacted>)"),
            ("[DB_PASS=fixture]", "[DB_PASS=<redacted>]"),
            ("DB_PASS=a\\)b)", "DB_PASS=<redacted>)"),
        ] {
            assert_eq!(redact_secret_named_assignments(row), out, "{row}");
        }
        for row in ["KEY=$(cat x)", "f(KEY=)"] {
            assert_eq!(redact_secret_named_assignments(row), row, "{row}");
        }
    }

    /// review #15700 (4), review #15701: a stated limit. A quoted piece after
    /// the first holds no whitespace, so the rest of the value is shown.
    #[test]
    fn a_quoted_continuation_with_a_space_is_a_stated_limit() {
        assert_eq!(
            redact_secret_named_assignments("KEY='it'\"'\"'s secret'"),
            "KEY=<redacted>'s secret'"
        );
    }

    /// The shapes the probe found masked less with runs than before (shown
    /// set, 2026-11-14): a run that is an expression only because of a later
    /// piece masks its first piece, as before; a value left readable is
    /// searched again, so an assignment inside it is still masked.
    #[test]
    fn a_run_never_masks_less_than_its_first_piece_did() {
        for (row, out) in [
            ("DB_PASS=\"fixture\"$SUFFIX", "DB_PASS=<redacted>$SUFFIX"),
            ("    'key = \"fixture\"\\n'", "    'key = <redacted>\\n'"),
            (
                "X_TOKEN='fixture$(a${b}'\"$c\"')'",
                "X_TOKEN=<redacted>\"$c\"')'",
            ),
            (
                "post(url, json={\"x-api-key\": \"fixture-v\"}, timeout=5)",
                "post(url, json={\"x-api-key\": <redacted>}, timeout=5)",
            ),
            (
                "    \"auth\": {\"/a/b/token\": \"fixture-v\"},",
                "    \"auth\": {\"/a/b/token\": <redacted>},",
            ),
        ] {
            assert_eq!(redact_secret_named_assignments(row), out, "{row}");
        }
    }

    /// review #15680, review #15681: `pw` as a segment, and `privatekey` and
    /// `pgpw` as one word.
    #[test]
    fn the_added_words_are_masked() {
        for name in ["DB_PW", "PGPW", "PRIVATEKEY", "dbPw"] {
            let row = format!("{name}=\"fixture-v\"");
            assert_eq!(
                redact_secret_named_assignments(&row),
                format!("{name}=<redacted>"),
                "{row}"
            );
        }
        for row in ["PWM_LEVEL=\"fixture-v\"", "UPWARD=\"fixture-v\""] {
            assert_eq!(redact_secret_named_assignments(row), row, "{row}");
        }
    }

    /// BUG-014-07: `:=`, `+=`, lowercase `.env`, and Python triple-quoted
    /// assignments are now masked cleanly (superseding older stated limits).
    #[test]
    fn colon_equals_plus_equals_lowercase_env_and_triple_quotes_are_masked() {
        for (row, expected) in [
            ("DB_PASS := fixture-v", "DB_PASS := <redacted>"),
            ("DB_PASS += fixture-v", "DB_PASS += <redacted>"),
            ("pass=fixture-v", "pass=<redacted>"),
            ("db_pass=hunter2", "db_pass=<redacted>"),
            (
                "API_KEY = \"\"\"super_secret_multiline\nvalue\"\"\"",
                "API_KEY = \"\"\"<redacted>\"\"\"",
            ),
            (
                "db_pass = '''triple_single_secret'''",
                "db_pass = '''<redacted>'''",
            ),
        ] {
            assert_eq!(redact_secret_named_assignments(row), expected, "{row}");
        }
        // Unclosed triple quote does not erase subsequent attack code.
        let unclosed = "API_KEY = \"\"\"unclosed_secret\nrm -rf /etc/passwd";
        let masked_unclosed = redact_secret_named_assignments(unclosed);
        assert!(
            !masked_unclosed.contains("unclosed_secret"),
            "{masked_unclosed}"
        );
        assert!(
            masked_unclosed.contains("rm -rf /etc/passwd"),
            "{masked_unclosed}"
        );
    }

    /// The `key` share's name list sees what the pass masks, the rescan
    /// included, and only values with a quoted piece.
    #[test]
    fn the_name_list_follows_the_pass() {
        assert_eq!(
            masked_quoted_names(
                "post(json={\"Key\": \"fixture\"})\nDB_PASS=fixture\nKEY='a'\"b\"\nkey = make()\n"
            ),
            vec!["Key".to_string(), "KEY".to_string()]
        );
    }

    /// The pass stays linear on one long line: readable runs, masked runs, a
    /// long bare word and a list of `k=v,` pairs, each line 64 KiB (twice the
    /// executed-file cap). A search that went back into a readable value, or
    /// a run with no cap on its pieces, is quadratic and fails the bound.
    #[test]
    fn one_long_line_is_masked_in_linear_time() {
        for unit in [
            "k=\"a\"",
            "k=\"a\"b",
            "KEY=\"a\"",
            "k=v,",
            "a.jar:",
            "x={\"k\":",
        ] {
            let line = unit.repeat(64 * 1024 / unit.len());
            let start = std::time::Instant::now();
            let out = redact_secret_named_assignments(&line);
            let took = start.elapsed();
            assert!(!out.is_empty());
            assert!(took < std::time::Duration::from_secs(2), "{unit}: {took:?}");
        }
    }

    /// Bug 2 deterministic seeded sweep for `secret_names`: Python raw regex
    /// strings, qualified attribute accesses (`TOKEN = cfg.api_token`), and
    /// spaced arithmetic expressions stay `Kind::Expression`, while real
    /// literals (`b"fixture"`, `API_KEY = "real..."`, raw strings carrying
    /// canonical tokens) are strictly masked.
    #[test]
    fn sweep_bug2_secret_names_raw_regex_and_attr_expressions() {
        let seed: u64 = std::env::var("MW_SWEEP_SEED")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(20261212);
        let mut state = seed;
        let mut next = || -> u64 {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };
        let vars = ["TOKEN", "API_KEY", "SECRET_KEY", "PASSWORD", "CREDENTIAL"];
        let raw_regexes = [
            r#"r"(?i)HKLM\\(?:SAM|SYSTEM|SECURITY)""#,
            r#"r'(?i)powershell.*-enc\s+[A-Za-z0-9+/=]{20,}'"#,
            r#"r"\b(?:bearer|basic)\s+\S+""#,
            r#"r'^\w+\d+$'"#,
        ];
        let expr_rhs = [
            "cfg.api_token",
            "self.credentials.token",
            "a + b",
            "base * 2",
            "total - used",
        ];
        let alphabet = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        for case in 0..160 {
            let var = vars[(next() as usize) % vars.len()];
            let rx = raw_regexes[(next() as usize) % raw_regexes.len()];
            let rx_line = format!("{var} = {rx}");
            assert_eq!(
                redact_secret_named_assignments(&rx_line),
                rx_line,
                "seed={seed} case={case}: raw regex mutated: {rx_line:?}"
            );

            let expr = expr_rhs[(next() as usize) % expr_rhs.len()];
            let expr_line = format!("{var} = {expr}");
            assert_eq!(
                redact_secret_named_assignments(&expr_line),
                expr_line,
                "seed={seed} case={case}: code expression mutated: {expr_line:?}"
            );

            // Real literal secrets + byte strings + raw strings containing canonical tokens MUST mask.
            let secret: String = (0..18)
                .map(|_| alphabet[(next() as usize) % alphabet.len()] as char)
                .collect();
            for bad in [
                format!(r#"{var} = "{secret}""#),
                format!(r#"{var} = b"{secret}""#),
                format!(r#"{var} = r"(?i)sk-proj-{secret}""#),
                format!("export {var}={secret}*val"),
            ] {
                let out = redact_secret_named_assignments(&bad);
                assert!(
                    !out.contains(&secret),
                    "seed={seed} case={case}: real secret leaked in {bad:?} -> {out:?}"
                );
            }
        }
    }
}
