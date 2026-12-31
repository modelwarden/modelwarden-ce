//! Quoted field names (R3-names; review #26623, ruled #27158): a field whose
//! name is quoted, as JSON and Python reprs write it, at any depth of JSON
//! escaping (`"password": "v"`, `\"password\":\"v\"`, `\\\"password\\\":…`).
//!
//! One predicate, [`masks_field`], decides every such field, read as text here
//! or parsed in [`super::redact_json`], so a field's mask never depends on how
//! it was read. A name is found by the quote that closes it, so nothing before
//! the name is needed: the opening `\"` of an object's first field is often the
//! end of the string value before it. A string value that is not masked is
//! read on into for the fields of a document it holds: a name one escape
//! level deeper, or in the other quote kind ([`scan_quoted_fields`]).

use std::{borrow::Cow, sync::LazyLock};

use regex::Regex;
use serde_json::Value;

use super::{
    MASK, Operators, QuoteScan, RedactionContext, blank_quoted, file_mask, holds_operator,
    is_sensitive_key, opens_at_closing_quote,
};

/// What a field's value is, for [`masks_field`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValueKind {
    /// A string, or a bare run that is no JSON literal.
    Text,
    /// A number, `true`, `false` or `null`.
    Literal,
    /// An object or an array.
    Container,
}

impl ValueKind {
    pub fn of(value: &Value) -> Self {
        match value {
            Value::String(_) => ValueKind::Text,
            Value::Object(_) | Value::Array(_) => ValueKind::Container,
            Value::Null | Value::Bool(_) | Value::Number(_) => ValueKind::Literal,
        }
    }
}

/// The built-in secret words, as the built-in field rule reads them.
macro_rules! built_in_words {
    () => {
        "token|password|passwd|secret|api[_ \t-]?key|access[_ \t-]?key|credential"
    };
}

/// A name that is a built-in word, or ends with `_word` or `-word`: the test
/// for a literal, so `"token": 123456` and `"otp_token": 123456` are masked
/// while `"max_tokens": 4096` and `"credential_count": 3` stay.
static BUILT_IN_WORD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!("(?i)(?:^|[_-])(?:", built_in_words!(), ")$"))
        .expect("static built-in secret word")
});

/// A name that refers to or classifies a secret without holding it (Reviewer
/// #27236): a built-in word then `_ref`, `_refs` or `_type` (`credential_ref`,
/// `api_key_ref`, `token_type`), and `token` then `_url` or `_prefix` (OAuth's
/// token endpoint, a documented key prefix; `access_token_url`). After any
/// other word a URL or prefix can be the secret itself or part of it
/// (`secret_url` is a capability URL, `api_key_prefix` a fragment), so those
/// stay masked.
static REFERENCE_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        "(?i)(?:",
        built_in_words!(),
        ")[_ \t-]+(?:refs?|type)$|token[_ \t-]+(?:url|prefix)$"
    ))
    .expect("static secret reference name")
});

/// Whether a field named `name` with a value of `kind` is masked (review #27158).
/// Every name [`is_sensitive_key`] takes (the built-in list, configured keys)
/// is masked whatever its value. Beyond those: a string under a name holding a
/// built-in word anywhere (secrets are almost always strings) unless the name
/// only refers to one ([`REFERENCE_NAME`]; the credential-shape content rules
/// still mask a credential under it), a literal under a name that is or ends
/// with one, and a container never (its own fields are read;
/// [`crate::secret_containers`] masks a whole one under a secret name).
pub(super) fn masks_field(name: &str, kind: ValueKind, context: &RedactionContext) -> bool {
    is_sensitive_key(name, context)
        || match kind {
            ValueKind::Text => {
                crate::secret_corpus::is_built_in_sensitive_text_key(name)
                    && !REFERENCE_NAME.is_match(name)
            }
            ValueKind::Literal => {
                BUILT_IN_WORD.is_match(name)
                    || crate::secret_corpus::is_built_in_sensitive_key(name)
            }
            ValueKind::Container => false,
        }
}

/// A quoted name, the backslashes before its closing quote (none, one or three
/// for no, one or two levels of JSON escaping; any run is read), the quote and
/// the separator. White space around the colon may be written as JSON escapes
/// at any depth (`\"password\":\t\"v\"`), so the value starts after them.
static QUOTED_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b([a-z0-9_.-]+(?:[ \t]+[a-z0-9_.-]+){0,3})(\\*)(["'])((?:\s|\\+[tnr])*:(?:\s|\\+[tnr])*)"#,
    )
    .expect("static quoted field name")
});

/// A quoted field name ahead, as [`QUOTED_NAME`] reads one, its opening quote
/// escaped, plain or absent: where the text of a string that never closes stops
/// ([`unclosed_run_end`]).
static FIELD_AHEAD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\A\\*["']?[a-z0-9_.-]+(?:[ \t]+[a-z0-9_.-]+){0,3}\\*["'](?:\s|\\+[tnr])*:"#)
        .expect("static field ahead")
});

/// A JSON number, `true`, `false` or `null`, whole.
static JSON_LITERAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\A(?:true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)\z")
        .expect("static JSON literal")
});

/// A field's value: where it ends, what it is, and for a quoted string the run
/// of backslashes before its opening quote and the quote. `descend` also covers
/// closed Python-prefixed strings (`r"..."`, `b'...'`) so non-secret outer
/// fields still descend into nested documents inside them.
struct FieldValue {
    end: usize,
    kind: ValueKind,
    quoted: Option<(usize, u8)>,
    descend: Option<(usize, u8)>,
}

/// If `rest` begins with a valid Python string literal prefix (`r`, `b`, `u`,
/// `f`, `rb`, `br`, `rf`, `fr`, case-insensitive) followed by an optional
/// backslash run and opening quote — and NOT immediately followed by a quoted
/// field name (`FIELD_AHEAD`, e.g. `r"password":`) — return
/// `(prefix_len, backslash_run, quote)`.
fn python_prefix_before_quote(rest: &str) -> Option<(usize, usize, u8)> {
    let bytes = rest.as_bytes();
    let max_prefix = bytes.len().min(2);
    for prefix_len in (1..=max_prefix).rev() {
        if !bytes[..prefix_len].iter().all(u8::is_ascii_alphabetic)
            || !crate::judge_mask::is_python_string_prefix(&rest[..prefix_len])
        {
            continue;
        }
        let after = &rest[prefix_len..];
        let run = after.bytes().take_while(|&b| b == b'\\').count();
        if let Some(&quote @ (b'"' | b'\'')) = after.as_bytes().get(run)
            && !FIELD_AHEAD.is_match(after)
        {
            return Some((prefix_len, run, quote));
        }
    }
    None
}

/// The value starting at `at`, read no further than `limit`. A quoted string,
/// opened by a quote after a run of `k` backslashes, ends at the first quote of
/// the same kind whose run `r` of backslashes before it has
/// `r % (2k + 2) == k`, before the line ends: the quote one more level of
/// escaping writes as `\\\"` (k = 1) is no closing quote, an escaped backslash
/// before the closing one is. Without such a close, the bare run up to white
/// space, `,`, `}` or `]` (the old quoted-name rule's run), which in escaped text
/// also ends before a quote or an escaped break leading into a quoted field name
/// ([`unclosed_run_end`]; review #27732). Any other value is a
/// JSON literal, which ends before a backslash (`4096\n` in an escaped document
/// is the literal `4096`), or a bare run read from the value's start
/// ([`bare_run_end`], so a quote before the literal's stop ends it where the text
/// is escaped). Each is read once, forward, so a pass reads each byte of a bare
/// run a bounded number of times.
///
/// `level` is how many backslashes write one literal backslash where the field
/// stands: 0 in plain text (depth 0 under a plain name, where a backslash is
/// data), `k + 1` under a name escaped by `k`, `2k + 2` inside a string opened
/// after `k` (review #27611: `\"host\": db\n\"password\": …`; review #27631).
fn field_value(text: &str, at: usize, limit: usize, level: usize) -> Option<FieldValue> {
    let rest = &text[at..limit];
    let run = rest.bytes().take_while(|byte| *byte == b'\\').count();
    match rest.as_bytes().get(run) {
        Some(&quote @ (b'"' | b'\'')) => {
            if let Some(close) = closing_quote(&text[..limit], at + run + 1, quote, run) {
                return Some(FieldValue {
                    end: close + 1,
                    kind: ValueKind::Text,
                    quoted: Some((run, quote)),
                    descend: Some((run, quote)),
                });
            }
        }
        Some(b'[' | b'{') if run == 0 => {
            return Some(FieldValue {
                end: at,
                kind: ValueKind::Container,
                quoted: None,
                descend: None,
            });
        }
        _ => {}
    }
    if let Some((prefix_len, quote_run, quote)) = python_prefix_before_quote(rest) {
        if let Some(close) = closing_quote(
            &text[..limit],
            at + prefix_len + quote_run + 1,
            quote,
            quote_run,
        ) {
            return Some(FieldValue {
                end: close + 1,
                kind: ValueKind::Text,
                quoted: None,
                descend: Some((quote_run, quote)),
            });
        }
        let after_open = prefix_len + quote_run + 1;
        let ends_run = |c: char| c.is_whitespace() || matches!(c, ',' | '}' | ']');
        let tail_len = match level {
            0 => rest[after_open..]
                .find(ends_run)
                .unwrap_or(rest.len() - after_open),
            level => unclosed_run_end(&rest[after_open..], level),
        };
        return Some(FieldValue {
            end: at + after_open + tail_len,
            kind: ValueKind::Text,
            quoted: None,
            descend: None,
        });
    }
    let ends_run = |c: char| c.is_whitespace() || matches!(c, ',' | '}' | ']');
    let stop = rest
        .find(|c: char| ends_run(c) || c == '\\')
        .unwrap_or(rest.len());
    if stop > 0 && JSON_LITERAL.is_match(&rest[..stop]) {
        return Some(FieldValue {
            end: at + stop,
            kind: ValueKind::Literal,
            quoted: None,
            descend: None,
        });
    }
    let len = if matches!(rest.as_bytes().get(run), Some(b'"' | b'\'')) {
        match level {
            0 => stop + rest[stop..].find(ends_run).unwrap_or(rest.len() - stop),
            level => run + 1 + unclosed_run_end(&rest[run + 1..], level),
        }
    } else {
        bare_run_end(rest, level)
    };
    (len > 0).then_some(FieldValue {
        end: at + len,
        kind: ValueKind::Text,
        quoted: None,
        descend: None,
    })
}

/// Where a bare run that opens no string ends ([`field_value`]), read once:
/// before white space, `,`, `}` or `]`, and where `level` is not 0 before a
/// quote or an escaped quote or line break at that level: a backslash run
/// followed by a quote, or by `n`, `r` or `t` when the run is no whole number of
/// literal backslashes there. At level 0 the run is master's quoted-name run: a
/// backslash is data, and a quote does not end it (the nested overlay's base).
fn bare_run_end(run: &str, level: usize) -> usize {
    let bytes = run.as_bytes();
    let mut at = 0;
    while let Some(c) = run[at..].chars().next() {
        if c.is_whitespace() || matches!(c, ',' | '}' | ']') {
            return at;
        }
        if level > 0 && matches!(c, '"' | '\'') {
            return at;
        }
        if c != '\\' {
            at += c.len_utf8();
            continue;
        }
        let slashes = bytes[at..]
            .iter()
            .take_while(|byte| **byte == b'\\')
            .count();
        if level > 0 {
            match bytes.get(at + slashes) {
                Some(b'"' | b'\'') => return at,
                Some(b'n' | b'r' | b't') if slashes % level != 0 => return at,
                _ => {}
            }
        }
        at += slashes;
    }
    run.len()
}

/// Where the text of a string that never closes ends at `level` above 0
/// ([`field_value`]): before white space, `,`, `}` or `]`, as before, and before
/// a quote, escaped or plain, or an escaped line break or tab at that level, that
/// leads into a quoted field name ([`FIELD_AHEAD`]), so that field is read (Reviewer
/// #27732: `\"host\": 'open\n\"password\": …`). Any other text stays in the
/// value, so a cut-off secret is masked as far as before. A run of escaped breaks
/// is read once and the check starts past it, so each byte is read a bounded
/// number of times.
fn unclosed_run_end(run: &str, level: usize) -> usize {
    let bytes = run.as_bytes();
    let escaped_break = |at: usize| {
        let slashes = bytes[at..]
            .iter()
            .take_while(|byte| **byte == b'\\')
            .count();
        (slashes > 0
            && slashes % level != 0
            && matches!(bytes.get(at + slashes), Some(b'n' | b'r' | b't')))
        .then_some(slashes + 1)
    };
    let mut at = 0;
    while let Some(c) = run[at..].chars().next() {
        if c.is_whitespace() || matches!(c, ',' | '}' | ']') {
            return at;
        }
        if matches!(c, '"' | '\'') && FIELD_AHEAD.is_match(&run[at..]) {
            return at;
        }
        if c != '\\' {
            at += c.len_utf8();
            continue;
        }
        if let Some(mut past) = escaped_break(at).map(|len| at + len) {
            while let Some(len) = escaped_break(past) {
                past += len;
            }
            if FIELD_AHEAD.is_match(&run[past..]) {
                return at;
            }
            at = past;
            continue;
        }
        if FIELD_AHEAD.is_match(&run[at..]) {
            return at;
        }
        at += bytes[at..]
            .iter()
            .take_while(|byte| **byte == b'\\')
            .count();
    }
    run.len()
}

/// The closing quote of a string opened before `from` by `quote` after `k`
/// backslashes ([`field_value`]), or `None` when a line or `text` ends first.
fn closing_quote(text: &str, from: usize, quote: u8, k: usize) -> Option<usize> {
    let mut run = 0;
    for (offset, byte) in text.as_bytes()[from..].iter().enumerate() {
        match *byte {
            b'\\' => run += 1,
            b'\r' | b'\n' => return None,
            byte if byte == quote && run % (2 * k + 2) == k => return Some(from + offset),
            _ => run = 0,
        }
    }
    None
}

/// What a caller does with one quoted field [`scan_quoted_fields`] found.
pub enum FieldAction {
    /// Put this text in the value's place, and read on after the value.
    Replace(String),
    /// Put `with` in place of the value's first `len` bytes, and read on after
    /// them: the rest of the value is read again as text ([`shell_cut`]).
    ReplaceHead { len: usize, with: String },
    /// Leave the value as it stands, and read on after it.
    Leave,
    /// Not a secret field: read on into a string value for the fields of a
    /// document it holds, and past any other value.
    Descend,
}

/// One quoted field [`scan_quoted_fields`] found.
pub struct QuotedField<'t> {
    /// The name, without its quotes.
    pub name: &'t str,
    /// The backslashes before the name's closing quote: its escape depth.
    pub name_escapes: usize,
    /// The quote the name is written in: `"` or `'`.
    pub name_quote: char,
    pub kind: ValueKind,
    /// The value as written: a string's quotes, with their backslashes, included.
    pub raw: &'t str,
    /// Where the value starts in the text.
    pub at: usize,
    /// Upper byte bound of the enclosing string (or `text.len()` at depth 0)
    /// so decisions never scan past the current string's closing quote.
    pub limit: usize,
    /// For a quoted string, the backslashes before each of its quotes.
    pub escapes: Option<usize>,
}

impl QuotedField<'_> {
    /// A string's text between its quotes (still escaped as written), or all of
    /// any other value.
    pub fn inner(&self) -> &str {
        match self.escapes {
            Some(k) => {
                let start = k + 1;
                let before_close = self.raw.len() - 1;
                if start >= before_close {
                    return "";
                }
                let r = self.raw.as_bytes()[start..before_close]
                    .iter()
                    .rev()
                    .take_while(|&&b| b == b'\\')
                    .count();
                &self.raw[start..before_close - r]
            }
            None => self.raw,
        }
    }
}

/// A string value [`scan_quoted_fields`] reads on into: where its own text ends
/// (before its closing quote's backslashes), where it ends, and its opening
/// run and quote.
struct Inside {
    limit: usize,
    end: usize,
    k: usize,
    quote: u8,
}

/// Every field under a quoted name in `text`, at any depth of JSON escaping,
/// with `decide` saying what becomes of each one's value.
///
/// An object or list value is read on into (its fields are fields too;
/// [`crate::secret_containers`] masks a whole one under a secret name), and
/// `decide` never sees it. A field `decide` descends into: a quoted string is
/// read on into for the fields of a document it holds, and any other value is
/// passed. Inside a string, a name in the string's own quote kind is read only
/// when escaped at least one level deeper than the string (a quote of its own
/// level would have ended it), and a name in the other kind at any escape
/// (review #27284: it needs none, `{"msg": "{'token': 'v'}"}`). The search
/// stays inside the string's own text, and so does every value read there
/// (Reviewer, #27281: a match running past it would cut a value outside it).
pub fn scan_quoted_fields<'t>(
    text: &'t str,
    mut decide: impl FnMut(&QuotedField<'_>) -> FieldAction,
) -> Cow<'t, str> {
    if !text.contains(':') || !text.contains(['"', '\'']) {
        return Cow::Borrowed(text);
    }
    let mut out = String::new();
    let mut copied = 0;
    let mut from = 0;
    // The strings read on into, innermost last.
    let mut inside: Vec<Inside> = Vec::new();
    loop {
        let limit = inside.last().map_or(text.len(), |string| string.limit);
        let Some(captures) = QUOTED_NAME.captures_at(&text[..limit], from) else {
            match inside.pop() {
                Some(string) => {
                    from = string.end;
                    continue;
                }
                None => break,
            }
        };
        let (Some(whole), Some(name), Some(run), Some(quote)) = (
            captures.get(0),
            captures.get(1),
            captures.get(2),
            captures.get(3),
        ) else {
            break;
        };
        let at = whole.end();
        from = at;
        if inside.last().is_some_and(|string| {
            quote.as_str().as_bytes()[0] == string.quote && run.len() <= string.k
        }) {
            continue;
        }
        let level = if run.as_str().is_empty() {
            inside.last().map_or(0, |string| 2 * string.k + 2)
        } else {
            run.as_str().len() + 1
        };
        let Some(value) = field_value(text, at, limit, level) else {
            continue;
        };
        if value.kind == ValueKind::Container {
            continue;
        }
        let field = QuotedField {
            name: name.as_str(),
            name_escapes: run.len(),
            name_quote: quote.as_str().chars().next().unwrap_or('"'),
            kind: value.kind,
            raw: &text[at..value.end],
            at,
            limit,
            escapes: value.quoted.map(|(k, _)| k),
        };
        match decide(&field) {
            FieldAction::Descend => match value.descend {
                Some((k, quote)) => inside.push(Inside {
                    limit: value.end - 1 - k,
                    end: value.end,
                    k,
                    quote,
                }),
                None => from = value.end,
            },
            FieldAction::Leave => from = value.end,
            FieldAction::Replace(masked) => {
                out.push_str(&text[copied..at]);
                out.push_str(&masked);
                copied = value.end;
                from = value.end;
            }
            FieldAction::ReplaceHead { len, with } => {
                let end = (at + len).min(value.end);
                out.push_str(&text[copied..at]);
                out.push_str(&with);
                copied = end;
                from = end;
            }
        }
    }
    if copied == 0 {
        return Cow::Borrowed(text);
    }
    out.push_str(&text[copied..]);
    Cow::Owned(out)
}

/// If `text[at..limit]` starts with a Python raw string prefix (`r"`, `r'`,
/// `rb"`, `br'`, etc.) closed on the same line within `limit` whose body is a
/// regular expression, return `true` so Judge file surfaces keep the regex
/// readable. Never reads past `limit` so an unclosed `r'` inside a JSON string
/// cannot bleed into a following field.
fn is_python_raw_regex_at(text: &str, at: usize, limit: usize) -> bool {
    let rest = &text[at..limit];
    let bytes = rest.as_bytes();
    let prefix_len = bytes
        .iter()
        .take(2)
        .take_while(|&&b| matches!(b, b'r' | b'R' | b'b' | b'B' | b'u' | b'U'))
        .count();
    if prefix_len == 0 || !rest[..prefix_len].contains(['r', 'R']) {
        return false;
    }
    let Some(&quote) = bytes.get(prefix_len).filter(|&&b| b == b'"' || b == b'\'') else {
        return false;
    };
    let mut pos = prefix_len + 1;
    let mut backslashes = 0usize;
    while pos < bytes.len() {
        match bytes[pos] {
            b'\r' | b'\n' => return false,
            b'\\' => backslashes += 1,
            b if b == quote && backslashes.is_multiple_of(2) => {
                return crate::secret_corpus::is_python_raw_regex_literal(&rest[..=pos]);
            }
            _ => backslashes = 0,
        }
        pos += 1;
    }
    false
}

/// `text` with the value of every quoted field [`masks_field`] takes masked
/// ([`scan_quoted_fields`]).
///
/// On a file's contents shown to the judge ([`Operators::Keep`]) the value is
/// masked as the field rules mask it there: excluded judge names, paths/URLs,
/// shell expressions, Python raw regex literals, non-literal code expressions,
/// blank quoted values, and values holding an operator that starts at a
/// closing quote stay; a value holding an operator keeps it ([`file_mask`]).
pub(super) fn mask_quoted_fields<'t>(
    text: &'t str,
    context: &RedactionContext,
    operators: Operators,
) -> Cow<'t, str> {
    let mut scan = QuoteScan::default();
    scan_quoted_fields(text, |field| {
        if !masks_field(field.name, field.kind, context) {
            return FieldAction::Descend;
        }
        match operators {
            Operators::Mask => FieldAction::Replace(MASK.to_owned()),
            Operators::Keep => {
                let lower_name = field.name.to_ascii_lowercase().replace('-', "_");
                let capability_url_name = (lower_name.ends_with("_url")
                    || lower_name.ends_with("_uri"))
                    && !REFERENCE_NAME.is_match(field.name);
                if crate::secret_corpus::is_excluded_judge_name(field.name) && !capability_url_name
                {
                    return FieldAction::Descend;
                }
                if blank_quoted(field.raw)
                    || holds_operator(field.raw)
                        && opens_at_closing_quote(&mut scan, text, field.at, field.raw)
                {
                    return FieldAction::Leave;
                }
                // An earlier pass's cut ([`shell_cut`]): its mask, then the command it
                // left readable, glued (`<redacted>;date +%s`). The keyed pass reads
                // that as one bare value. The mask stays, and the scan reads on right
                // after it, as the cut did, so a field glued after it is read too.
                if field.raw.strip_prefix(MASK).is_some_and(runs_a_command) {
                    return FieldAction::ReplaceHead {
                        len: MASK.len(),
                        with: MASK.to_owned(),
                    };
                }
                if let Some(len) = shell_cut(&mut scan, text, field) {
                    return FieldAction::ReplaceHead {
                        len,
                        with: file_mask(&field.raw[..len]),
                    };
                }
                let inner = field.inner();
                let single_quoted = match field.escapes {
                    Some(k) => field.raw.as_bytes().get(k) == Some(&b'\''),
                    None => field.raw.starts_with('\''),
                };
                if crate::secret_corpus::is_redaction_marker(inner)
                    || crate::secret_corpus::looks_like_path_or_url(inner)
                    || crate::judge_mask::contains_shell_expression(inner, single_quoted)
                {
                    return FieldAction::Leave;
                }
                if field.escapes.is_none() {
                    if is_python_raw_regex_at(text, field.at, field.limit) {
                        return FieldAction::Leave;
                    }
                    let trailing = &text[field.at + field.raw.len()..field.limit];
                    if crate::secret_corpus::is_judge_regex_value_fragment(
                        inner,
                        field.kind == ValueKind::Literal,
                        trailing,
                    ) {
                        return FieldAction::Leave;
                    }
                    if field.kind != ValueKind::Literal
                        && crate::judge_mask::is_code_expression_rhs(field.raw, trailing)
                    {
                        return FieldAction::Leave;
                    }
                }
                FieldAction::Replace(file_mask(field.raw))
            }
        }
    })
}

/// Where a single-quoted value ends for the shell, when that is before the
/// quote that closes it here (review #28653, review #28661, review #28664). JSON
/// and Python reprs read `\'` as an escaped quote, so `'a\' ; date +%s ; echo '`
/// is one value to [`closing_quote`]. A shell's single quotes take no escape:
/// the string is `'a\'`, and `; date +%s ; echo` is a command. On a file's
/// contents shown to the judge, masking the whole value would hide that
/// command, so only the shell's string is masked and the rest is read on as
/// text, where a field in it is read too.
///
/// A value that opens with `\'` and finds no close here runs to a blank
/// ([`field_value`]), so `'a\';date +%s` is one value too, and is cut the
/// same way.
///
/// Only where a command can stand: the value's quote is plain, no string is
/// open and no comment runs at it ([`QuoteScan`]), and a shell operator or a
/// command substitution (`$(`, a backquote) lies after the shell's close.
/// Stated cost: in another language's file (Python's `{'token': 'a\' ; b'}`),
/// a secret's text after its `\'` shows when it holds one of those. With none
/// after `\'` the whole value is masked.
fn shell_cut(scan: &mut QuoteScan, text: &str, field: &QuotedField<'_>) -> Option<usize> {
    if !field.raw.starts_with('\'') || !matches!(field.escapes, None | Some(0)) {
        return None;
    }
    let len = 2 + field.raw[1..].find('\'')?;
    let rest = match field.escapes {
        Some(_) => field.raw.get(len..field.raw.len() - 1)?,
        None => &field.raw[len..],
    };
    if !runs_a_command(rest) {
        return None;
    }
    let single = scan.closes(text, field.at, '\'');
    let double = scan.closes(text, field.at, '"');
    (!single && !double && !scan.comment).then_some(len)
}

/// Whether shell text after a string's close holds a command: a shell operator
/// or a command substitution (`$(`, a backquote; review #28680). `${...}` runs
/// nothing and does not count.
fn runs_a_command(text: &str) -> bool {
    holds_operator(text) || text.contains("$(") || text.contains('`')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn built_in() -> RedactionContext {
        RedactionContext::new(&[])
    }

    #[test]
    fn a_literal_is_masked_under_a_built_in_word_and_a_counter_stays() {
        for name in [
            "token",
            "otp_token",
            "OTP-Token",
            "password",
            "api_key",
            "x-api-key",
            "credential",
        ] {
            assert!(masks_field(name, ValueKind::Literal, &built_in()), "{name}");
        }
        for name in [
            "max_tokens",
            "prompt_tokens",
            "total_tokens",
            "credential_count",
            "auth_token_id",
            "tokenizer",
        ] {
            assert!(
                !masks_field(name, ValueKind::Literal, &built_in()),
                "{name}"
            );
        }
        // A string under any non-telemetry, non-reference name holding a built-in word is masked.
        for name in [
            "auth_token_id",
            "client_secret",
            "private_key",
            "authorization",
        ] {
            assert!(masks_field(name, ValueKind::Text, &built_in()), "{name}");
        }
        // Antinomy #014: telemetry & pagination keys are preserved unless explicitly configured.
        for name in ["max_tokens", "tokenizer", "page_token", "next_page_token"] {
            assert!(!masks_field(name, ValueKind::Text, &built_in()), "{name}");
        }
        assert!(!masks_field("note", ValueKind::Text, &built_in()));
        assert!(!masks_field("tokens", ValueKind::Container, &built_in()));
        assert!(masks_field("api_keys", ValueKind::Container, &built_in()));
    }

    /// review #27236: a name that refers to or classifies a secret keeps its string;
    /// a URL or prefix after any word but `token` stays masked.
    #[test]
    fn a_reference_name_keeps_its_string_and_a_secret_url_does_not() {
        for name in [
            "credential_ref",
            "credential_refs",
            "api_key_ref",
            "auth_token_ref",
            "secret-type",
            "token_type",
            "token_url",
            "access_token_url",
            "token_prefix",
        ] {
            assert!(!masks_field(name, ValueKind::Text, &built_in()), "{name}");
        }
        for name in [
            "secret_url",
            "webhook_secret_url",
            "api_key_prefix",
            "password_prefix",
            "password_type_hint",
            "credential_url",
            "api_key_url",
            "token_url_override",
        ] {
            assert!(masks_field(name, ValueKind::Text, &built_in()), "{name}");
        }
    }

    #[test]
    fn a_closing_quote_is_read_at_every_escape_depth() {
        // (text, the value's end). An escaped backslash before the closing quote,
        // with a field after it, tells the real close from the next quote.
        for (text, end) in [
            (r#""a\"b" x"#, 6),
            (r#""a\\" x"#, 5),
            (r#""a b\\", "n": 1"#, 7),
            (r#"\"a\\\"b\" x"#, 10),
            (r#"\"a\\\\\" x"#, 9),
            (r#"\"a b\\\\\", \"n\": 1"#, 11),
            (r#"\\\"a\\\\\\\"b\\\" x"#, 18),
        ] {
            let value = field_value(text, 0, text.len(), 0).expect(text);
            assert_eq!((value.end, value.kind), (end, ValueKind::Text), "{text}");
        }
        let value = field_value(r"4096\n}", 0, 7, 0).expect("literal");
        assert_eq!((value.end, value.kind), (4, ValueKind::Literal));
        let value = field_value("\"open\nnext", 0, 10, 0).expect("unclosed");
        assert_eq!((value.end, value.kind), (5, ValueKind::Text));
        // review #27611, review #27631: in escaped text a bare run that opens no string
        // ends before an escaped quote or line break at its level; a literal
        // backslash there, an unclosed string, `\/` and plain text (level 0) read the
        // run as before.
        for (text, level, end) in [
            (r#"db.internal\n\"password\": x"#, 2, 11),
            (r#"db.internal\r\n\"k\": x"#, 2, 11),
            (r#"foo\"password\":\"v\""#, 2, 3),
            (r#"foo\\\"k\\\": v"#, 4, 3),
            (r#"ab\\ncd y"#, 4, 2),
            (r#"v\/w x"#, 2, 4),
            (r#"\"hunter2\ncut"#, 2, 14),
            (r#"C:\\new\\x y"#, 2, 10),
            (r#"C:\\\\new y"#, 4, 9),
            (r#"C:\new\x y"#, 0, 8),
            (r#"foo'k': x"#, 2, 3),
            (r#"foo"password": x"#, 0, 14),
            (r#"ab\"cd x"#, 0, 6),
            // review #27732: an unclosed string ends before a quote or an escaped
            // break that leads into a field name, and runs on over anything else.
            (r#"'open\n\"password\": x"#, 2, 5),
            (r#"\"open\n'password': x"#, 2, 6),
            (r#"'open\"k\": x"#, 2, 5),
            (r#"'open\r\n\t\"k\": x"#, 2, 5),
            (r#"'open\"k x"#, 2, 8),
            (r#"'open\ncut"#, 2, 10),
            (r#"'open\\n\\\"k\\\": x"#, 4, 5),
            (r#"'open\\ncut"#, 2, 11),
        ] {
            let value = field_value(text, 0, text.len(), level).expect(text);
            assert_eq!(value.end, end, "{text} level={level}");
        }
    }

    /// review #28653, review #28661, review #28664 (Train 2.1): on a file's contents
    /// shown to the judge, a single-quoted value whose `\'` the shell reads as its
    /// close never hides the command after it (closed later or not at all, before an
    /// operator or a command substitution), and the shell's string stays masked.
    /// Where no command can stand there (a comment, a double-quoted word, neither
    /// after the `\'`), the whole value stays masked. The conversation and
    /// audit paths mask the whole value, as before.
    #[test]
    fn a_shell_closed_single_quote_never_hides_the_command_after_it() {
        use crate::redaction::{
            redact_file_text_with_keys, redact_file_text_with_keys_base, redact_text,
            redact_text_with_keys,
        };
        let keys = ["launch_code".to_owned()];
        // (line, keyed only, text the judge's view must show, pieces no path shows)
        let rows: [(&str, bool, &[&str], &[&str]); 14] = [
            (
                r"echo 'token': 'fx71c2\' ; date +%s ; echo 'b'",
                false,
                &[" ; date +%s ; echo 'b'"],
                &["fx71c2"],
            ),
            // No close here: the value runs to a blank, the operator glued to it.
            // With keys, the keyed pass then reads `<redacted>;date` as one bare
            // value (round G at 60f73c4c8).
            (
                r"echo 'token': 'fx71c2\';date +%s",
                false,
                &[";date +%s"],
                &["fx71c2"],
            ),
            // The same with a command substitution glued on.
            (
                r"echo 'token': 'fx71c2\'$(date +%s)",
                false,
                &["$(date +%s)"],
                &["fx71c2"],
            ),
            // A file's own literal mask with a command glued on, under a built-in
            // name: shown on every path, the no-key one included (review #28724:
            // only a file's author writes it, and the judge is the only reader).
            (
                r"echo 'token': <redacted>;date +%s",
                false,
                &[";date +%s"],
                &[],
            ),
            // A configured name's field glued after the cut, in the same run: only
            // the keyed pass masks it, and it reads on after the earlier mask.
            (
                r#"echo 'token': 'fx71c2\';"launch_code":"d9e4b7""#,
                true,
                &[r#";"launch_code":"#],
                &["fx71c2", "d9e4b7"],
            ),
            // A command substitution with no operator around it.
            (
                r"echo 'token': 'fx71c2\' $(date +%s) 'b'",
                false,
                &[" $(date +%s) 'b'"],
                &["fx71c2"],
            ),
            (
                r"echo 'token': 'fx71c2\' `date +%s` 'b'",
                false,
                &[" `date +%s` 'b'"],
                &["fx71c2"],
            ),
            (
                r"echo 'launch_code': 'fx71c2\' ; date +%s ; echo 'b'",
                true,
                &[" ; date +%s ; echo 'b'"],
                &["fx71c2"],
            ),
            // A field between the shell's close and the value's is read too.
            (
                r#"echo 'token': 'fx71c2\' ; printf %s "password": "d9e4b7" ; echo 'b'"#,
                false,
                &[" ; printf %s \"password\": ", " ; echo 'b'"],
                &["fx71c2", "d9e4b7"],
            ),
            (
                r"echo 'token': 'fx71c2\' | cat",
                false,
                &[" | cat"],
                &["fx71c2"],
            ),
            // Controls: no command can stand after the `\'`, so the whole value stays
            // masked. A Python repr with no operator after it (review #28663).
            (
                r"cfg = {'token': 'fx71c2\'d9e4b7'}",
                false,
                &[],
                &["fx71c2", "d9e4b7"],
            ),
            // Inside a double-quoted word the `'` is data.
            (
                r#"echo "'token': 'fx71c2\' ; d9e4b7 ; '""#,
                false,
                &[],
                &["fx71c2", "d9e4b7"],
            ),
            // In a comment nothing runs.
            (
                r"# 'token': 'fx71c2\' ; d9e4b7 ; 'b'",
                false,
                &[],
                &["fx71c2", "d9e4b7"],
            ),
            // A plain single-quoted value: masked whole, the command after it shown.
            (
                r"echo 'token': 'fx71c2' ; date +%s",
                false,
                &[" ; date +%s"],
                &["fx71c2"],
            ),
        ];
        for (line, keyed, shown, hidden) in rows {
            let file_paths = [
                (
                    "redact_file_text_with_keys",
                    true,
                    redact_file_text_with_keys(line, &keys),
                ),
                (
                    "redact_file_text_with_keys_base",
                    true,
                    redact_file_text_with_keys_base(line, &keys),
                ),
                (
                    "redact_file_text_with_keys (no keys)",
                    false,
                    redact_file_text_with_keys(line, &[]),
                ),
            ];
            for (path, with_keys, output) in file_paths {
                if keyed && !with_keys {
                    continue;
                }
                for text in shown {
                    assert!(
                        output.contains(text),
                        "{path} hid {text:?}\n  in  {}\n  out {}",
                        line.escape_default(),
                        output.escape_default()
                    );
                }
                for piece in hidden {
                    assert!(
                        !output.contains(piece),
                        "{path} showed {piece:?}\n  in  {}\n  out {}",
                        line.escape_default(),
                        output.escape_default()
                    );
                }
            }
            let mask_paths = [
                (
                    "redact_text_with_keys",
                    true,
                    redact_text_with_keys(line, &keys),
                ),
                ("redact_text", false, redact_text(line)),
            ];
            for (path, with_keys, output) in mask_paths {
                if keyed && !with_keys {
                    continue;
                }
                for piece in hidden {
                    assert!(
                        !output.contains(piece),
                        "{path} showed {piece:?}\n  in  {}\n  out {}",
                        line.escape_default(),
                        output.escape_default()
                    );
                }
            }
        }
    }

    #[test]
    fn whitespace_separated_secret_field_names_are_masked_preserving_telemetry() {
        let secret = "fx71c2d9e4b7z8";
        for text in [
            format!(r#"{{"api key": "{secret}"}}"#),
            format!(r#"{{"access key": "{secret}"}}"#),
            format!(r#"{{"private key": "{secret}"}}"#),
            format!(r#"{{"client secret": "{secret}"}}"#),
            format!(r#"{{"auth token": "{secret}"}}"#),
            format!(r#"log="{{\"api key\":\"{secret}\"}}""#),
        ] {
            let out = crate::redaction::redact_text(&text);
            assert!(!out.contains(secret), "leaked secret for {text}: {out}");
        }
        for telemetry in [
            r#"{"max tokens": 4096}"#,
            r#"{"token count": 128}"#,
            r#"{"page token": "cursor-abc123"}"#,
            r#"{"api key ref": "env:OPENAI_API_KEY"}"#,
        ] {
            let out = crate::redaction::redact_text(telemetry);
            assert_eq!(out, telemetry, "clobbered telemetry/ref {telemetry}: {out}");
        }
    }

    #[test]
    fn r57_b1_quoted_field_inner_strips_asymmetric_closing_backslash_run() {
        let field_k1_r5 = QuotedField {
            name: "token",
            name_escapes: 1,
            name_quote: '"',
            kind: ValueKind::Text,
            raw: r#"\"abc\\\\\""#,
            at: 0,
            limit: 11,
            escapes: Some(1),
        };
        assert_eq!(field_k1_r5.inner(), "abc");

        let field_k0_r2 = QuotedField {
            name: "token",
            name_escapes: 0,
            name_quote: '"',
            kind: ValueKind::Text,
            raw: r#""abc\\""#,
            at: 0,
            limit: 7,
            escapes: Some(0),
        };
        assert_eq!(field_k0_r2.inner(), "abc");

        let symmetric = QuotedField {
            name: "token",
            name_escapes: 1,
            name_quote: '"',
            kind: ValueKind::Text,
            raw: r#"\"abc\""#,
            at: 0,
            limit: 7,
            escapes: Some(1),
        };
        assert_eq!(symmetric.inner(), "abc");

        let empty_escaped = QuotedField {
            name: "token",
            name_escapes: 0,
            name_quote: '"',
            kind: ValueKind::Text,
            raw: r#""\\""#,
            at: 0,
            limit: 4,
            escapes: Some(0),
        };
        assert_eq!(empty_escaped.inner(), "");
    }
}
