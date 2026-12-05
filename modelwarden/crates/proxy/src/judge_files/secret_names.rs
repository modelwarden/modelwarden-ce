//! The judge's second line for a file the block-list lets through (Maintainer
//! In a file read for the judge, the literal value of an assignment whose name
//! holds a secret word as a whole segment is masked. File contents only: the
//! shared `mw_core::redaction` rules (audit, dashboard) and the conversation
//! context keep their own rule.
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
//! Only a literal is masked, so the code the judge is shown stays readable:
//! - a quoted literal, after any name;
//! - a bare word after an upper-case name (`DB_PASS=…`).
//!
//! A value is the run of adjacent quoted and bare pieces a shell reads as one
//! word, masked as one: `KEY="abc"'def'` and `DB_PASS=abc"def"` are one value
//! each, and a backslash pair (`abc\ def`) stays inside its piece. A bare piece
//! after a quoted one ends at a comma or a bracket (`"v",` in JSON,
//! `"v".encode()` in Python). A quoted piece after the first holds no
//! whitespace: in `echo "token=$X" > "out"` the quote after `$X` closes the
//! echo's string, and ` > "` must not join the value (it would carry a later
//! `API_KEY="…"` into an expression that stays readable).
//!
//! An expression stays: a `$` or a backtick anywhere outside single quotes;
//! after an upper-case name, also `(`, `[` or `{` in a bare piece (`KEY=$1`,
//! `KEY = os.environ[…]`); after any other name, any of `()[]{}$`,*!?<>^\` in a
//! bare piece (`key=len)`, `session = make`); and a Python f-string (`f"{x}"`).
//! So do a number, `true`/`false`/`none`, and a bare word after a name that is
//! not upper-case. Stated limits: a shell file's `pass=…` in lower case is not
//! masked (a follow-up), nor `NAME:= value` or `NAME += value` .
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
    // One-word names the segments can't split.
    "privatekey",
    "pgpw",
];

/// A quoted piece, closed on its line.
const QUOTED: &str = r#""[^"\r\n]*"|'[^'\r\n]*'"#;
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
/// expansion; the value is a run of adjacent pieces; `after` holds a quote
/// the line never closes.
static ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"(?m)(?P<pre>^|[^A-Za-z0-9_.$\{{])(?P<name>[A-Za-z_][A-Za-z0-9_.-]*)(?P<sep>"?[ \t]*[=:][ \t]*)(?P<value>(?:{QUOTED}|{FIRST_BARE})(?:{NEXT_QUOTED}|{NEXT_BARE}){{0,8}})(?P<after>["']?)"#
    ))
    .expect("static assignment expression")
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

/// Whether `name` holds a secret word as a whole segment.
pub(super) fn secret_named(name: &str) -> bool {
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

/// What a value is, by its form.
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
/// quoted piece up to its closing quote; a bare piece runs to the next quote
/// not escaped by a backslash.
fn pieces(value: &str) -> Vec<Piece<'_>> {
    let mut out = Vec::new();
    let mut rest = value;
    while let Some(first) = rest.chars().next() {
        let end = if first == '"' || first == '\'' {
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

fn kind(name: &str, value: &str, after: &str) -> Kind {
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
    // After an upper-case name only these make a bare piece an expression;
    // after any other name the wider set stays.
    let marks = if upper { "$`([{" } else { "()[]{}$`,*!?<>^\\" };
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
    if name.chars().any(|ch| ch.is_ascii_lowercase()) {
        Kind::BareAfterOther
    } else {
        Kind::BareAfterUpper
    }
}

/// Whether the rule masks the value: a quoted literal, or a bare word after
/// an upper-case name.
fn literal(name: &str, value: &str, after: &str) -> bool {
    matches!(
        kind(name, value, after),
        Kind::Quoted | Kind::BareAfterUpper
    )
}

/// How much of a matched value the rule masks: the whole run when it is a
/// literal; else its first piece alone when that is one (the run was an
/// expression only because of a later piece: `"v"\n'` at the end of an
/// enclosing string, `'lit'"$X"`), as before runs were read; else nothing.
fn masked_len(name: &str, value: &str, after: &str) -> Option<usize> {
    if value.contains(MASK) || !secret_named(name) {
        return None;
    }
    if literal(name, value, after) {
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
    literal(name, &value[..first], after_first).then_some(first)
}

/// What goes in a masked value's place.,: a mask never takes a shell operator
/// (`<`, `>`, `|`, `;`, `&`), since that could hide a redirect, a pipe or a
/// second command.: a quoted piece that holds one keeps it, and the runs around
/// it are masked ([`mw_core::redaction::mask_segments`]: its quotes and blank
/// runs stay, so `" > "` is left as it is). A bare piece never holds one.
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

/// Where the first closing bracket in a bare piece of `value` is (`fixture)` in
/// `$(echo KEY=fixture)`): the value ends there ( (3)). A backslash pair is
/// skipped. An opener before it needn't be tracked: it makes the value an
/// expression after any name, cut or not.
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
/// `:` with a value after an `=` following (a typed assignment, `DB_PASS: str =
/// "v"`), that value ( (2)); a bare piece ends before its first closing
/// bracket. None when nothing is left.
fn value_span<'t>(
    text: &'t str,
    sep: &str,
    (mut start, mut end): (usize, usize),
    mut after: &'t str,
) -> Option<(usize, usize, &'t str)> {
    if sep.contains(':') {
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
        let (name, value) = (name.as_str(), &text[start..end]);
        let closes = value
            .chars()
            .next()
            .filter(|quote| matches!(quote, '"' | '\''))
            .is_some_and(|quote| quotes.closes(text, start, quote));
        let masked = if closes {
            None
        } else {
            masked_len(name, value, after)
        };
        if secret_named(name) && !value.contains(MASK) {
            visit(name, value, after, masked.is_some());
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
/// masks it. For the counts on the scripts the judge is shown (Reviewer
/// ); test and measurement only.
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
/// (its fallback and rescan included): 's `key` share; test and measurement
/// only.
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

/// Mask the literal value of every secret-named assignment in `text`.
pub(super) fn redact_secret_named_assignments(text: &str) -> String {
    let text = mask_pass(&FISH_SET, text, |_, _, _, _| {});
    mask_pass(&ASSIGNMENT, &text, |_, _, _, _| {})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn four_logged_rows_come_out_masked() {
        for (row, name) in [
            ("export DB_PASS=fixture-db-value", "DB_PASS"),
            ("export MYSQL_PWD=fixture-mysql-value", "MYSQL_PWD"),
            (
                "export ENCRYPTION_KEY=fixture-encryption-value",
                "ENCRYPTION_KEY",
            ),
            (
                "export STRIPE_KEY=sk_live_fixture000000000000",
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
            "PRIVATE_URL=fixture-v",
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
            // An expression, after any name.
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
            // A bare word after a name that is not upper-case. Stated limit: a
            // lower-case shell `pass=…` too.
            "key = item",
            "pass=fixture-v",
            "author: fixture-v",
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

    /// After an upper-case name these don't make a value an expression;
    /// passwords hold them.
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
        // After another name the wider set stays.
        for mark in [",", "*", "!", "?", "^", "\\"] {
            let row = format!("db_pass=fixture{mark}value");
            assert_eq!(redact_secret_named_assignments(&row), row, "{row}");
        }
    }

    /// Adjacent quoted and bare pieces are one value, masked as one.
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
            // An empty value in an enclosing string: `" > "` is no value, and
            // the later assignment is still masked.
            (
                "echo \"API_KEY=\" > \"$F\"; DB_PASS=\"fixture-real\"",
                "echo \"API_KEY=\" > \"$F\"; DB_PASS=<redacted>",
            ),
        ] {
            assert_eq!(redact_secret_named_assignments(row), out, "{row}");
        }
    }

    /// A mask never takes a shell operator. A quote that closes an enclosing
    /// string opens no value, and a quoted piece holding `<`, `>`, `|`, `;` or
    /// `&` is no value.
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
            // A value of operators alone is left as it is.
            "API_KEY=';&|'",
        ] {
            assert_eq!(redact_secret_named_assignments(row), row, "{row}");
        }
        // A quoted value holding an operator keeps it, and each run around it
        // is masked; the quotes and blank runs stay, so `" > "` is left as it
        // is and the bare `x` after it is masked.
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
            // A run is never judged again as a number or a word, a run keeps
            // its inner spaces under one mask, and each quoted piece keeps its
            // own quotes.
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

    /// After a `:` with `=` following, the value is what follows the `=`.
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

    /// A bare value ends before a closing bracket it never opened.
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

    /// A stated limit. A quoted piece after the first holds no whitespace, so
    /// the rest of the value is shown.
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

    /// `pw` as a segment, and `privatekey` and `pgpw` as one word.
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

    /// Stated limits.
    #[test]
    fn colon_equals_and_plus_equals_are_stated_limits() {
        for row in ["DB_PASS := fixture-v", "DB_PASS += fixture-v"] {
            assert_eq!(redact_secret_named_assignments(row), row, "{row}");
        }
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
}
