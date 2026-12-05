//! Shared credential redaction for audit logs and diagnostic output.
//!
//! Preserves command structure so logs remain auditable while replacing
//! credential-shaped tokens, keys, and secret headers with `<redacted>`.

use std::{borrow::Cow, sync::LazyLock};

use regex::{Regex, RegexSet};
use serde_json::Value;

const MASK: &str = "<redacted>";

/// Where a credential rule may start: at a word boundary, or right after a JSON
/// escape that ends in a word character (`\n`, `\t`, `\u00e9`), the way a raw
/// request, tool-output or error body carries a line break or a non-ASCII
/// character before a token. Every rule using it (and the judge mask's token
/// formats) keeps it inside its first group, so the escape is re-emitted and
/// the output stays JSON-string text. Case-sensitive: JSON escapes are
/// lowercase, and `\N` in a Windows path is none. Known over-match, accepted:
/// an escaped backslash then a literal `n` (`C:\\new\\nsk-…`) reads as `\n`;
/// masking is the safe direction.
macro_rules! credential_start {
    () => {
        r"(?:\b|(?-i:\\[bfnrt]|\\u[0-9A-Fa-f]{4}))"
    };
}
pub(crate) use credential_start;

static CONTENT_RULES: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    [
        // The judge mask's key-block rule: a whole block, encryption headers
        // included; an open BEGIN masks only the key lines after it and never
        // the rest of the input.
        (crate::private_key_block::BLOCK, "<redacted>"),
        (crate::private_key_block::OPEN_BODY, crate::private_key_block::OPEN_BODY_REDACTED),
        (concat!(r"(?i)(", credential_start!(), r")(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9_]{12,}|github_pat_[A-Za-z0-9_]{12,}|glpat-[A-Za-z0-9_-]{12,}|xox[baprs]-[A-Za-z0-9-]{12,}|AKIA[A-Z0-9]{16}|(?-i:AIza)[0-9A-Za-z_-]{35})\b"), "${1}<redacted>"),
        (concat!(r"(", credential_start!(), r")eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"), "${1}<redacted>"),
        (r"\$argon2(?:id|i|d)\$v=[0-9]+\$m=[0-9]+,t=[0-9]+,p=[0-9]+\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+", "<redacted>"),
        // A scheme word and its credential share a line; in a JSON string
        // the tab between them is the escape `\t`.
        (concat!(r"(?i)(", credential_start!(), r"(?:bearer|basic)(?:[ \t]|(?-i:\\t))+)[A-Za-z0-9+/_=.~-]+"), "${1}<redacted>"),
        // A field's value may be a JSON-escaped quoted string (`password: \"v\"`):
        // the escaped pair goes first. One level of escaping only: a doubly
        // escaped value ends at its first `\"` and its tail shows.
        (r#"(?i)(\b[a-z0-9_.-]*(?:token|password|passwd|secret|api[_-]?key|access[_-]?key|credential)[a-z0-9_.-]*\s*[=:]\s*)(?:\\"[^"\r\n]*?\\"|"[^"\r\n]*"|'[^'\r\n]*'|[^\s;&|<>"']+)"#, "${1}<redacted>"),
        (r#"(?i)(--(?:token|password|passwd|secret|api-key|access-key|credential)\s+)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s;&|<>"']+)"#, "${1}<redacted>"),
        (concat!(r"(?i)(", credential_start!(), r#"(?:https?|postgres(?:ql)?|mysql|redis|mongodb(?:\+srv)?|amqps?)://)[^\s/@"'<>]+@"#), "${1}<redacted>@"),
        (r#"(?i)([?&](?:[^\s=&"'<>]*(?:token|password|passwd|secret|key|signature|credential|code)[^\s=&"'<>]*)=)[^\s&#"'<>]+"#, "${1}<redacted>"),
        // The rest of the header line, never past a line end, a JSON-escaped
        // one included (a backslash is never a cookie octet).
        (COOKIE_LINE, "${1}<redacted>"),
    ].into_iter().map(|(pattern, replacement)| {
        (Regex::new(pattern).expect("static redaction expression"), replacement)
    }).collect()
});

/// The cookie rule: the rest of the header line. On a file's contents its
/// span may end sooner (see [`mask_cookie_spans`]). The blanks around the colon
/// may be JSON-escaped tabs; the value still stops at any backslash.
const COOKIE_LINE: &str = concat!(
    r"(?im)(",
    credential_start!(),
    r"(?:cookie|set-cookie)(?:[ \t]|(?-i:\\t))*:(?:[ \t]|(?-i:\\t))*)[^\r\n\\]+"
);

/// On a file's contents the cookie rule takes the span the conversation side
/// masks (the rest of the line, never past a backslash), cut short when the
/// header sits inside a quoted string: at the end of the shell word that string
/// belongs to (see [`quoted_word_end`]), so a write target after a quoted
/// header stays readable (`curl -H 'Cookie: s=v' > out.txt`). Every quote in
/// the span stays and each run between quotes and shell operators is masked
/// (see [`mask_between_quotes`]): a bare token is masked, and so are cookie
/// names. The next header is searched for after the span, so a second quoted
/// header on the line is masked too. Known limitation:
/// a cookie continued in a later string of the same expression (`"Cookie: s=" +
/// s + "; csrf=v"`) or given as a later word (`printf 'Cookie: sid=%s' v`) is
/// shown after the header string's word.
fn mask_cookie_spans<'t>(rule: &Regex, text: &'t str) -> Cow<'t, str> {
    let mut scan = QuoteScan::default();
    let mut out = String::new();
    let mut cursor = 0;
    let mut from = 0;
    while let Some(captures) = rule.captures_at(text, from) {
        let (Some(whole), Some(prefix)) = (captures.get(0), captures.get(1)) else {
            break;
        };
        let start = prefix.end();
        let quote = ['"', '\'']
            .into_iter()
            .find(|quote| scan.closes(text, whole.start(), *quote));
        let end = match quote {
            Some(quote) => quoted_word_end(text, start, whole.end(), quote),
            None => whole.end(),
        };
        out.push_str(&text[cursor..start]);
        out.push_str(&mask_between_quotes(&text[start..end]));
        cursor = end;
        from = end;
    }
    if cursor == 0 {
        return Cow::Borrowed(text);
    }
    out.push_str(&text[cursor..]);
    Cow::Owned(out)
}

/// Where a cookie span from `from` ends when its header sits inside a string
/// opened by `quote`: at that string's closing quote, or on through the rest of
/// the same shell word (for example, `"Cookie: a="$A"; sid=v"` is one word) to a blank
/// or a shell operator. Nothing goes past `limit`, the default span end, which
/// stops at a backslash and the line end: a string that does not close before
/// it runs to it.
fn quoted_word_end(text: &str, from: usize, limit: usize, quote: char) -> usize {
    let Some(close) = text[from..limit].find(quote).map(|at| from + at) else {
        return limit;
    };
    let mut at = close + quote.len_utf8();
    while let Some(next) = text[at..limit].chars().next() {
        // An earlier rule's mask is part of the word, not an operator
        // (`"Cookie: a="<redacted>"; sid=v"`).
        if text[at..limit].starts_with(MASK) {
            at += MASK.len();
            continue;
        }
        if next.is_whitespace() || SHELL_OPERATORS.contains(&next) {
            break;
        }
        if next == '"' || next == '\'' {
            let Some(len) = text[at + 1..limit].find(next) else {
                return limit;
            };
            at += len + 2;
        } else {
            at += next.len_utf8();
        }
    }
    at
}

/// A cookie span masked with every quote in place: [`mask_segments`] runs on each
/// piece between quotes so operators stay intact and no mask removes a quote it
/// did not open; a quote taken into a mask would flip every later quote on the line
/// the other way round, and a later secret could then be read as code.
fn mask_between_quotes(span: &str) -> String {
    let mut out = String::with_capacity(span.len());
    let mut from = 0;
    for (at, quote) in span.match_indices(['"', '\'']) {
        out.push_str(&mask_segments(&span[from..at]));
        out.push_str(quote);
        from = at + quote.len();
    }
    out.push_str(&mask_segments(&span[from..]));
    out
}

/// The value a mask replaced: what `original` holds between the parts of
/// `masked` around its mask, when they frame it.
fn replaced_value<'t>(original: &'t str, masked: &str) -> Option<&'t str> {
    let at = masked.find(MASK)?;
    let (before, after) = (&masked[..at], &masked[at + MASK.len()..]);
    (original.len() >= before.len() + after.len()
        && original.starts_with(before)
        && original.ends_with(after))
    .then(|| &original[before.len()..original.len() - after.len()])
}

/// A quoted value holding only whitespace is no value. It is the gap between
/// two strings (`grep "token=" "$file"`), and masking it would join them.
fn blank_quoted(value: &str) -> bool {
    value.len() >= 2
        && (value.starts_with('"') && value.ends_with('"')
            || value.starts_with('\'') && value.ends_with('\''))
        && value[1..value.len() - 1].trim().is_empty()
}

static CONTENT_RULE_SET: LazyLock<RegexSet> = LazyLock::new(|| {
    RegexSet::new(CONTENT_RULES.iter().map(|(rule, _)| rule.as_str()))
        .expect("static redaction expression set")
});

pub fn redact_text(input: &str) -> String {
    redact_text_inner(input, Operators::Mask)
}

/// Whether a mask may take a shell operator with it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Operators {
    /// The conversation context and the audit: every match is masked.
    Mask,
    /// A file's contents shown to the judge: a match whose mask would take
    /// away an operator is left as it is.
    Keep,
}

/// The shell operators a mask must never take from a file's contents shown to
/// the judge: masking one could hide a redirect, a pipe or a second command, as
/// the judge's own call rule already holds.
pub const SHELL_OPERATORS: [char; 5] = ['<', '>', '|', ';', '&'];

/// Whether replacing `original` with `replacement` takes away a shell
/// operator. A mask already in either text is not counted (its own `<` and
/// `>`). A closing quote with an operator after it is covered too: a match
/// that takes the quote takes the operator after it as well, or leaves it.
pub fn removes_operator(original: &str, replacement: &str) -> bool {
    let count = |text: &str, operator: char| -> usize {
        text.split(MASK)
            .map(|part| part.matches(operator).count())
            .sum()
    };
    SHELL_OPERATORS
        .iter()
        .any(|&operator| count(original, operator) > count(replacement, operator))
}

fn holds_operator(text: &str) -> bool {
    text.split(MASK).any(|part| part.contains(SHELL_OPERATORS))
}

/// On a file's contents shown to the judge, a value that holds a shell operator
/// keeps each operator in place, and each run between them is masked. The
/// value's outer quotes stay, the whitespace around a run stays, and an empty
/// or blank run stays as it is, so a value of operators alone is left as it is.
/// A mask already in the value stays whole. Stated cost: the judge sees which
/// operator characters a secret holds, in order; never a length or a letter.
pub fn mask_segments(value: &str) -> String {
    let quote = value
        .chars()
        .next()
        .filter(|first| matches!(first, '"' | '\''));
    let (open, inner, close) = match quote {
        Some(quote) if value.len() >= 2 && value.ends_with(quote) => (
            &value[..1],
            &value[1..value.len() - 1],
            &value[value.len() - 1..],
        ),
        Some(_) => (&value[..1], &value[1..], ""),
        None => ("", value, ""),
    };
    let parts: Vec<&str> = inner.split(MASK).collect();
    let beside_mask = parts.len() > 1;
    let parts: Vec<String> = parts
        .into_iter()
        .map(|part| mask_runs(part, beside_mask))
        .collect();
    format!("{open}{}{close}", parts.join(MASK))
}

/// [`mask_segments`] on text with no mask in it. Every run that is not blank is
/// masked whole, its inner spaces with it (no word count, and no run judged
/// again as a number or a word). In a value an earlier rule already masked
/// (`beside_mask`), a run of quotes, brackets, parentheses and commas alone is
/// the shape around that mask (`["<redacted>|<redacted>"`) and stays, so a
/// second pass changes nothing.
fn mask_runs(text: &str, beside_mask: bool) -> String {
    let mut out = String::with_capacity(text.len() + MASK.len());
    let mut from = 0;
    for (at, operator) in text
        .match_indices(SHELL_OPERATORS)
        .chain(std::iter::once((text.len(), "")))
    {
        let run = &text[from..at];
        let core = run.trim();
        if core.is_empty() || beside_mask && core.chars().all(|ch| "\"'[]{}(),".contains(ch)) {
            out.push_str(run);
        } else {
            let lead = run.len() - run.trim_start().len();
            out.push_str(&run[..lead]);
            out.push_str(MASK);
            out.push_str(&run[lead + core.len()..]);
        }
        out.push_str(operator);
        from = at + operator.len();
    }
    out
}

/// What a file's contents shown to the judge put in a secret value's place:
/// the mask, or for a value holding an operator, [`mask_segments`].
fn file_mask(value: &str) -> String {
    if holds_operator(value) {
        mask_segments(value)
    } else {
        MASK.to_owned()
    }
}

/// A value starting at a quote that closes an enclosing string (`echo
/// "password=" | tee -a "$F"`, whose rule reads `" | tee -a "`) is command
/// text, not a value. Split, it would hide the command after the operator, so
/// it is left as it is, as the secret-named rule leaves it.
fn opens_at_closing_quote(scan: &mut QuoteScan, text: &str, at: usize, value: &str) -> bool {
    value
        .chars()
        .next()
        .filter(|quote| matches!(quote, '"' | '\''))
        .is_some_and(|quote| scan.closes(text, at, quote))
}

/// Whether an enclosing string is open, read forward once per pass (so the
/// pass stays linear): inside `"…"` or `'…'` on the current line, a
/// backslash escaping outside single quotes, an apostrophe inside a word
/// (`don't`) not a quote, and no quote in a comment (`#` outside a string at
/// the line's start or after a space: `# the users' keys`).
#[derive(Default)]
pub struct QuoteScan {
    at: usize,
    single: bool,
    double: bool,
    escaped: bool,
    comment: bool,
    previous: Option<char>,
}

impl QuoteScan {
    /// Read on to `to` and say whether `quote` there would close a string (such
    /// a quote never opens a value).
    pub fn closes(&mut self, text: &str, to: usize, quote: char) -> bool {
        if to > self.at {
            for (offset, ch) in text[self.at..to].char_indices() {
                let at = self.at + offset;
                if ch == '\n' {
                    (self.single, self.double, self.escaped, self.comment) =
                        (false, false, false, false);
                } else if self.comment {
                } else if self.escaped {
                    self.escaped = false;
                } else if ch == '\\' && !self.single {
                    self.escaped = true;
                } else if ch == '#'
                    && !self.single
                    && !self.double
                    && matches!(self.previous, None | Some(' ' | '\t' | '\n'))
                {
                    self.comment = true;
                } else if ch == '"' && !self.single {
                    self.double = !self.double;
                } else if ch == '\'' && !self.double {
                    let in_word = self.previous.is_some_and(char::is_alphanumeric)
                        && text[at + 1..]
                            .chars()
                            .next()
                            .is_some_and(char::is_alphanumeric);
                    if self.single || !in_word {
                        self.single = !self.single;
                    }
                }
                self.previous = Some(ch);
            }
            self.at = to;
        }
        match quote {
            '"' => self.double,
            '\'' => self.single,
            _ => false,
        }
    }
}

fn redact_text_inner(input: &str, operators: Operators) -> String {
    // A whole list or map under a built-in secret name, such as a key pool
    // `"api_keys": [...]`, raw, escaped or YAML (incident). First, so a field
    // rule below cannot take one item's marker and leave the rest.
    let built_in = RedactionContext::new(&[]);
    let text = crate::secret_containers::mask_secret_containers(
        input,
        MASK,
        |name| is_sensitive_key(name, &built_in),
        |value| {
            Some(match operators {
                Operators::Mask => MASK.to_owned(),
                Operators::Keep => file_mask(value),
            })
        },
    );
    // With no matching rule, every existing replacement is a no-op. When
    // any rule matches, retain the complete ordered transformation below.
    if !CONTENT_RULE_SET.is_match(&text) {
        return text;
    }
    CONTENT_RULES
        .iter()
        .fold(text, |mut text, (rule, replacement)| {
            let replaced = match operators {
                Operators::Mask => rule.replace_all(&text, *replacement),
                Operators::Keep if rule.as_str() == COOKIE_LINE => mask_cookie_spans(rule, &text),
                Operators::Keep => {
                    let mut scan = QuoteScan::default();
                    rule.replace_all(&text, |captures: &regex::Captures<'_>| {
                        let mut masked = String::new();
                        captures.expand(replacement, &mut masked);
                        let value = replaced_value(&captures[0], &masked);
                        if value.is_some_and(blank_quoted) {
                            return captures[0].to_owned();
                        }
                        if !removes_operator(&captures[0], &masked) {
                            return masked;
                        }
                        // Keep each operator, mask the runs around it. Every
                        // rule here puts one mask in place of the value, so
                        // `replaced_value` frames it.: never a span that starts
                        // at a closing quote.
                        let start = captures.get(0).map_or(0, |whole| whole.start());
                        match (value, masked.find(MASK)) {
                            (Some(value), Some(at))
                                if !opens_at_closing_quote(&mut scan, &text, start + at, value) =>
                            {
                                format!(
                                    "{}{}{}",
                                    &masked[..at],
                                    mask_segments(value),
                                    &masked[at + MASK.len()..]
                                )
                            }
                            _ => captures[0].to_owned(),
                        }
                    })
                }
            };
            if let Cow::Owned(replaced) = replaced {
                text = replaced;
            }
            text
        })
}

/// Mask configured sensitive fields in assignments and command arguments as
/// well as the credential patterns recognized by `redact_text`.
pub fn redact_text_with_keys(input: &str, keys: &[String]) -> String {
    redact_text_with_keys_inner(input, keys, Operators::Mask)
}

/// [`redact_text_with_keys`] for a file's contents shown to the judge: a match
/// whose mask would take away one of [`SHELL_OPERATORS`] is left as it is. The
/// conversation context and the audit keep [`redact_text_with_keys`].
pub fn redact_file_text_with_keys(input: &str, keys: &[String]) -> String {
    redact_text_with_keys_inner(input, keys, Operators::Keep)
}

fn redact_text_with_keys_inner(input: &str, keys: &[String], operators: Operators) -> String {
    let text = redact_text_inner(input, operators);
    if keys.is_empty() || !has_field_syntax(&text) {
        return text;
    }
    let context = RedactionContext::new(keys);
    apply_field_rules(text, &context, operators)
}

const FIELD_PATTERNS: [&str; 3] = [
    r#"(?i)([a-z0-9_.-]+)(\s*[=:]\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s;&|<>"']+)"#,
    r#"(?i)(--[a-z0-9_.-]+)(\s+)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s;&|<>"']+)"#,
    r#"(?i)("[a-z0-9_.-]+"|'[a-z0-9_.-]+')(\s*:\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s,}\]]+)"#,
];

static FIELDS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    FIELD_PATTERNS
        .iter()
        .map(|pattern| Regex::new(pattern).expect("diagnostic field expression"))
        .collect()
});

fn has_field_syntax(text: &str) -> bool {
    // Assignment/quoted-field patterns require ':' or '='; the argument
    // pattern requires '--'. With none present, all field passes are no-ops.
    // Call only after global redaction, preserving the ordered transformations.
    text.contains([':', '=']) || text.contains("--")
}

struct RedactionContext {
    normalized_configured_keys: Vec<String>,
    /// Keep this tied to the original list rather than its normalized values.
    /// Even a list such as `[""]` activates the existing field callbacks,
    /// which still mask built-in sensitive names.
    configured_keys_active: bool,
}

impl RedactionContext {
    fn new(original_keys: &[String]) -> Self {
        Self {
            normalized_configured_keys: original_keys
                .iter()
                .map(|key| normalized_key(key))
                .collect(),
            configured_keys_active: !original_keys.is_empty(),
        }
    }
}

fn redact_text_with_context(input: &str, context: &RedactionContext) -> String {
    let text = redact_text(input);
    if !context.configured_keys_active || !has_field_syntax(&text) {
        return text;
    }
    apply_field_rules(text, context, Operators::Mask)
}

fn apply_field_rules(text: String, context: &RedactionContext, operators: Operators) -> String {
    // Configured names can hold whole arrays and objects too.
    let mut text = crate::secret_containers::mask_secret_containers(
        &text,
        MASK,
        |name| is_sensitive_key(name, context),
        |value| {
            Some(match operators {
                Operators::Mask => MASK.to_owned(),
                Operators::Keep => file_mask(value),
            })
        },
    );
    for pattern in FIELDS.iter() {
        let mut scan = QuoteScan::default();
        if let Cow::Owned(replaced) = pattern.replace_all(&text, |capture: &regex::Captures<'_>| {
            let key = capture[1].trim_start_matches('-');
            let value_at = capture[1].len() + capture[2].len();
            let value = &capture[0][value_at..];
            if is_sensitive_key(key, context)
                && (operators == Operators::Mask || !blank_quoted(value))
            {
                // On a file's contents a value holding an operator keeps it,
                // with the runs around it masked; Maintainer
                // Never a span that starts at a closing quote.
                let masked = match operators {
                    Operators::Mask => MASK.to_owned(),
                    Operators::Keep
                        if holds_operator(value)
                            && opens_at_closing_quote(
                                &mut scan,
                                &text,
                                capture.get(0).map_or(0, |whole| whole.start()) + value_at,
                                value,
                            ) =>
                    {
                        return capture[0].to_owned();
                    }
                    Operators::Keep => file_mask(value),
                };
                format!("{}{}{}", &capture[1], &capture[2], masked)
            } else {
                capture[0].to_owned()
            }
        }) {
            text = replaced;
        }
    }
    text
}

pub fn redact_json(value: &Value, configured_keys: &[String]) -> Value {
    let context = RedactionContext::new(configured_keys);
    redact_value(value, &context, 0, 0)
}

/// Project a copy for disk, memory/SSE, metrics and drains without modifying
/// executable tool arguments or typed IDs/counters needed by audit consumers.
pub fn redact_audit_event(
    event: &crate::types::AuditEvent,
    keys: &[String],
) -> crate::types::AuditEvent {
    let mut event = event.clone();
    event.tool_args_redacted = redact_json(&event.tool_args_redacted, keys);
    for text in [
        &mut event.session_id,
        &mut event.provider,
        &mut event.model,
        &mut event.tool_name,
        &mut event.heuristic_result,
        &mut event.final_action,
        &mut event.wire_format,
        &mut event.upstream_provider_name,
        &mut event.upstream_provider_endpoint,
        &mut event.upstream_model,
        &mut event.route_model,
        &mut event.route_canonical,
        &mut event.decision_source,
    ] {
        *text = redact_text(text);
    }
    for text in [
        &mut event.judge_result,
        &mut event.chain_result,
        &mut event.judge_reasoning,
        &mut event.judge_provider_name,
        &mut event.judge_model,
        &mut event.judge_endpoint,
        &mut event.judge_routing_reason,
        &mut event.judge_skip_reason,
        &mut event.allocation_id,
        &mut event.judge_prompt_digest,
        &mut event.judge_verdict_source,
    ]
    .into_iter()
    .flatten()
    {
        *text = redact_text(text);
    }
    if let Some(reason) = &mut event.allocation_displaced_flag_reason {
        *reason = redact_text_with_keys(reason, keys);
    }
    for texts in [&mut event.judge_concerns, &mut event.judge_suggestions]
        .into_iter()
        .flatten()
    {
        for text in texts {
            *text = redact_text(text);
        }
    }
    if let Some(observation) = event.judge_observation.as_mut() {
        for provider in observation
            .requests
            .iter_mut()
            .map(|request| &mut request.provider)
            .chain(observation.selected_provider.iter_mut())
        {
            provider.name = redact_text(&provider.name);
            provider.model = redact_text(&provider.model);
            provider.endpoint_origin = redact_text(&provider.endpoint_origin);
        }
    }
    // Client-reported terminal identity is free text (paths, host, agent).
    if let Some(identity) = event.client_identity.as_deref_mut() {
        identity.client = redact_text(&identity.client);
        for text in [
            &mut identity.cwd,
            &mut identity.agent_id,
            &mut identity.agent_type,
            &mut identity.host,
            &mut identity.project_dir,
        ]
        .into_iter()
        .flatten()
        {
            *text = redact_text(text);
        }
    }
    event
}

fn normalized_key(key: &str) -> String {
    key.chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

fn is_sensitive_key(key: &str, context: &RedactionContext) -> bool {
    let normalized = normalized_key(key);
    // A built-in name's plural names the same secrets: `api_keys` is a key
    // pool, `secrets` a list of them (incident). Configured keys keep their own
    // prefix/suffix rule unchanged, so a configured `token` still leaves
    // `max_tokens` visible.
    is_built_in_sensitive(&normalized)
        || normalized
            .strip_suffix('s')
            .is_some_and(is_built_in_sensitive)
        || context.normalized_configured_keys.iter().any(|key| {
            let key = key.as_str();
            !key.is_empty()
                && (normalized == key || normalized.starts_with(key) || normalized.ends_with(key))
        })
}

fn is_built_in_sensitive(normalized: &str) -> bool {
    [
        "password",
        "passwordverifier",
        "adminbearer",
        "hmackey",
        "passwd",
        "secret",
        "apikey",
        "accesstoken",
        "refreshtoken",
        "authorization",
        "cookie",
        "privatekey",
        "licensetoken",
        "approvaltoken",
    ]
    .iter()
    .any(|key| normalized == *key || normalized.ends_with(key))
}

#[cfg(test)]
thread_local! {
    /// Exact applications of the embedded-JSON string step. Test-only; release builds compile it out.
    static EMBEDDED_JSON_STEPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Normalize the only permitted difference between the string step and the raw pass: field pattern 3
/// unquotes an already-masked value, so compare with those quotes removed.
fn normalize_mask(text: &str) -> String {
    text.replace(&format!("\"{MASK}\""), MASK)
}

/// One application of the string step. A string that parses as JSON first takes the
/// projection; an unchanged projection may return the original text only when the raw pass
/// differs solely by mask quoting. Every other case keeps today's raw-text pass (including the
/// Cookie rule's line-wide masking).
fn embedded_json_step(
    text: &str,
    context: &RedactionContext,
    depth: usize,
    embedded_depth: usize,
) -> String {
    #[cfg(test)]
    EMBEDDED_JSON_STEPS.with(|count| count.set(count.get() + 1));
    let trimmed = text.trim();
    if (trimmed.starts_with('{') || trimmed.starts_with('[') || trimmed.starts_with('"'))
        && let Ok(parsed) = serde_json::from_str::<Value>(trimmed)
    {
        let projected = redact_value(&parsed, context, depth + 1, embedded_depth + 1);
        if projected != parsed {
            return serde_json::to_string(&projected).unwrap_or_else(|_| MASK.into());
        }
        let raw = redact_text_with_context(text, context);
        if normalize_mask(&raw) == normalize_mask(text) {
            return text.to_owned();
        }
        return raw;
    }
    redact_text_with_context(text, context)
}

fn redact_value(
    value: &Value,
    context: &RedactionContext,
    depth: usize,
    embedded_depth: usize,
) -> Value {
    if depth > 64 || embedded_depth > 16 {
        return Value::String(MASK.into());
    }
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, value)| {
                    // Object keys can themselves contain copied credentials. Classify both the stored key and
                    // its rewritten form: the next pass sees the rewritten key, so this one pass masks exactly
                    // what a second pass under today's original-key-only rule would have masked.
                    let rewritten = redact_text_with_context(key, context);
                    let sensitive =
                        is_sensitive_key(key, context) || is_sensitive_key(&rewritten, context);
                    let value = if sensitive {
                        Value::String(MASK.into())
                    } else {
                        redact_value(value, context, depth + 1, embedded_depth)
                    };
                    (rewritten, value)
                })
                .collect(),
        ),
        Value::Array(values) => Value::Array(
            values
                .iter()
                .map(|value| redact_value(value, context, depth + 1, embedded_depth))
                .collect(),
        ),
        Value::String(text) => {
            // Preserve JSON encoded in a string as a string, including nested
            // strings, without trusting that its field names are the outer ones.
            // Today's readers show f(f(x)): the insert projection and the read
            // projection. One string step is f(x); looping to a fixed point reaches
            // f(f(x)) with only mask quoting differing. A still-changing value
            // after three steps is unsafe, so mask it.
            let mut current = text.to_string();
            for _ in 0..3 {
                let next = embedded_json_step(&current, context, depth, embedded_depth);
                if next == current {
                    return Value::String(current);
                }
                current = next;
            }
            Value::String(MASK.into())
        }
        _ => value.clone(),
    }
}

#[cfg(test)]
#[path = "redaction_equivalence_tests.rs"]
mod equivalence_tests;

#[cfg(test)]
#[path = "redaction_incident_3983_tests.rs"]
mod incident_3983_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// On a file's contents a mask never takes a shell operator; elsewhere
    /// every mask stays.
    #[test]
    fn a_file_mask_never_takes_a_shell_operator() {
        let keys = vec!["db_pass".to_string()];
        for (line, conversation) in [
            (
                "echo \"password=\" > \"/x/y\"",
                "echo \"password=<redacted>/x/y\"",
            ),
            ("echo \"token=\" |\"x\"", "echo \"token=<redacted>x\""),
            // A configured name's field rule.
            ("echo \"db_pass=\" ;\"x\"", "echo \"db_pass=<redacted>x\""),
            // A quoted value holding only whitespace is no value, so two
            // strings never join.
            (
                "grep \"token=\" \"$file\"",
                "grep \"token=<redacted>$file\"",
            ),
            (
                "grep \"db_pass=\" \"$file\"",
                "grep \"db_pass=<redacted>$file\"",
            ),
            // A span starting at a closing quote is command text; split, it
            // would hide `tee -a` behind the pipe.
            (
                "echo \"password=\" | tee -a \"$F\"",
                "echo \"password=<redacted>$F\"",
            ),
            (
                "echo \"db_pass=\" | tee -a \"$F\"",
                "echo \"db_pass=<redacted>$F\"",
            ),
        ] {
            assert_eq!(redact_file_text_with_keys(line, &keys), line, "{line}");
            assert_eq!(redact_text_with_keys(line, &keys), conversation, "{line}");
        }
        // A value holding an operator keeps it, and each run around it is
        // masked; the value's quotes and a blank run stay, so a value of
        // operators alone is left as it is. The container masks (a built-in
        // name, and a configured one), the shared content rule and the
        // configured field rule.
        for (line, out) in [
            (
                "  \"api_keys\": [\"fixture|value\"],",
                "  \"api_keys\": [\"<redacted>|<redacted>\"],",
            ),
            (
                "  \"db_pass\": [\"fixture&value\"],",
                "  \"db_pass\": [\"<redacted>&<redacted>\"],",
            ),
            (
                "TOKEN=\"a;b|c\"",
                "TOKEN=\"<redacted>;<redacted>|<redacted>\"",
            ),
            ("password='x<y'", "password='<redacted><<redacted>'"),
            ("secret=\"a > b\"", "secret=\"<redacted> > <redacted>\""),
            ("token=\"a&&b\"", "token=\"<redacted>&&<redacted>\""),
            ("token=\";&|\"", "token=\";&|\""),
            ("db_pass=\"x&y\"", "db_pass=\"<redacted>&<redacted>\""),
            ("db_pass='x;y'", "db_pass='<redacted>;<redacted>'"),
            ("db_pass=\"<>\"", "db_pass=\"<>\""),
            // A rule with no field rule after it (the URL credential).
            (
                "git clone https://u:x;y@example.test/r",
                "git clone https://<redacted>;<redacted>@example.test/r",
            ),
            // Every run of a fresh value is masked whole, as a number, a word
            // or brackets alike, its inner spaces with it.
            ("API_KEY=\"12;34\"", "API_KEY=\"<redacted>;<redacted>\""),
            ("password=\"ab;cd\"", "password=\"<redacted>;<redacted>\""),
            ("password=\"a;)(\"", "password=\"<redacted>;<redacted>\""),
            (
                "password=\"one two; three four\"",
                "password=\"<redacted>; <redacted>\"",
            ),
        ] {
            assert_eq!(redact_file_text_with_keys(line, &keys), out, "{line}");
            let conversation = redact_text_with_keys(line, &keys);
            assert!(
                ![
                    "fixture", "value", "a;b", "x<y", "a > b", "a&&b", "x&y", "x;y"
                ]
                .iter()
                .any(|part| conversation.contains(part)),
                "{line} -> {conversation}"
            );
        }
        for (line, out) in [
            ("export TOKEN=\"fixture-v\";", "export TOKEN=<redacted>;"),
            ("password=fixture-v > f", "password=<redacted> > f"),
            ("db_pass='fixture-v' && id", "db_pass=<redacted> && id"),
            // A quoted header ends at its string's closing quote, so what
            // follows (a write target) stays; otherwise the rest of the line.
            // Each run between operators is masked, names and bare tokens too.
            (
                "curl -H \"Cookie: s=fixture\" https://example.test > out.html",
                "curl -H \"Cookie: <redacted>\" https://example.test > out.html",
            ),
            (
                "curl -H 'Cookie: s=v' > out.txt",
                "curl -H 'Cookie: <redacted>' > out.txt",
            ),
            (
                "curl -H \"Cookie: tok123\" https://example.test",
                "curl -H \"Cookie: <redacted>\" https://example.test",
            ),
            (
                "Cookie: a=b; c=d | tee x",
                "Cookie: <redacted>; <redacted> | <redacted>",
            ),
            (
                "Cookie: sessionid=fixture; other=x",
                "Cookie: <redacted>; <redacted>",
            ),
            (
                "Set-Cookie: a=fixture|tee x",
                "Set-Cookie: <redacted>|<redacted>",
            ),
            (
                "Cookie: prefs=a,b,c; sid=fixture",
                "Cookie: <redacted>; <redacted>",
            ),
            // A second quoted header on the line is masked too.
            (
                "curl -H 'Cookie: a=v' -H 'Cookie: b=w' > out",
                "curl -H 'Cookie: <redacted>' -H 'Cookie: <redacted>' > out",
            ),
            // The quoted end only shortens master's span; it never goes past a
            // backslash, so the next command stays. The shell's `'` inside the
            // JSON string stays.
            (
                "\"cmd\": \"curl -H 'Cookie: s=v' https://example.test\\nid\"",
                "\"cmd\": \"curl -H 'Cookie: <redacted>' <redacted>\\nid\"",
            ),
            // The span ends where the shell word ends; an operator right after
            // the closing quote ends it there. Maintainer
            // Every quote of the word stays, its pieces masked, and a later
            // piece that never closes is masked to the span's end.
            (
                "curl -H \"Cookie: a=\"$A\"; sid=fixture\" -o out",
                "curl -H \"Cookie: <redacted>\"<redacted>\"; <redacted>\" -o out",
            ),
            (
                "curl -H \"Cookie: a=\"$A\"; sid=fixture",
                "curl -H \"Cookie: <redacted>\"<redacted>\"; <redacted>",
            ),
            // An earlier rule's mask inside the word (a token) does not end it.
            (
                "curl -H \"Cookie: a=\"eyJabcdefghij.klm.nop\"; sid=fixture\" -o out",
                "curl -H \"Cookie: <redacted>\"<redacted>\"; <redacted>\" -o out",
            ),
            (
                "curl -H 'Cookie: s=v'>out.txt",
                "curl -H 'Cookie: <redacted>'>out.txt",
            ),
            (
                "curl -H \"Cookie: s=fixture; other=x\" -o out",
                "curl -H \"Cookie: <redacted>; <redacted>\" -o out",
            ),
            // Accepted: code after the string is part of the word, still less
            // than master masks; its quote stays.
            (
                "header(\"Cookie: s=v\").send() > out",
                "header(\"Cookie: <redacted>\"<redacted> > out",
            ),
            // Stated limits ( (3), ): a cookie continued in a later string of
            // the same expression, or given as a later word, is shown.
            (
                "\"Cookie: sid=\" + sid + \"; csrf=fixture\"",
                "\"Cookie: <redacted>\" + sid + \"; csrf=fixture\"",
            ),
            (
                "printf 'Cookie: sid=%s' fixture",
                "printf 'Cookie: <redacted>' fixture",
            ),
            // The code and pattern shapes the recount found (Rust fields, a
            // grep pattern), as they come out.
            ("    cookie: Cookie,", "    cookie: <redacted>"),
            (
                "grep -i '^Set-Cookie: sid' h.txt",
                "grep -i '^Set-Cookie: <redacted>' h.txt",
            ),
            // Stated exception to "no mask removes a quote it did not open", as
            // on master: a value with no operator that starts at a closing
            // quote takes the next string's opening quote too, two quotes, so
            // the pairing after it holds.
            (
                "echo \"password=\" foo \"bar\"",
                "echo \"password=<redacted>bar\"",
            ),
            // A value ending in `=`, or a value's part before another rule's
            // mask, is masked.
            ("cookie: dGhpc2lzYWZpeHR1cmU=", "cookie: <redacted>"),
            (
                "cookie: x-eyJabcdefghij.klm.nop",
                "cookie: <redacted><redacted>",
            ),
        ] {
            assert_eq!(redact_file_text_with_keys(line, &keys), out, "{line}");
        }
        // A second pass changes nothing on a quoted header's word (no closing
        // quote is lost, so no span runs on).
        for line in [
            "curl -H \"Cookie: a=\"$A\"; sid=fixture\" -o out",
            "curl -H \"Cookie: a=\"eyJabcdefghij.klm.nop\"; sid=fixture\" -o out",
            "header(\"Cookie: s=v\").send() > out",
            "X=$(curl -s -H \"Cookie: s=v\"); id",
            "subprocess.run([\"curl\", \"-H\", \"Cookie: s=v\"], check=True)",
        ] {
            let once = redact_file_text_with_keys(line, &keys);
            assert_eq!(redact_file_text_with_keys(&once, &keys), once, "{line}");
        }
        // A quoted cookie value, once a stated limit, is masked with the span,
        // its quotes kept. Still a stated limit, with no configured keys: a
        // header written as a dictionary entry. With keys the field rule takes
        // `cookie` (a built-in name); on the judge's file path the secret-named
        // rule masks the dictionary entry (`blocklist_tests`).
        assert_eq!(
            redact_file_text_with_keys("Cookie: sid=\"fixture value\"", &[]),
            "Cookie: <redacted>\"<redacted>\""
        );
        let line = "headers = {\"Cookie\": \"sessionid=fixture\"}";
        assert_eq!(redact_file_text_with_keys(line, &[]), line, "{line}");
        // With no configured keys the field rule does not run (with keys it
        // masks `Cookie: b=w` by the built-in name), so the search after the
        // span alone masks a second header on the line.
        assert_eq!(
            redact_file_text_with_keys("curl -H 'Cookie: a=v' -H 'Cookie: b=w' > out", &[]),
            "curl -H 'Cookie: <redacted>' -H 'Cookie: <redacted>' > out"
        );
        // Known limit, round 4: the built-in container rule (`Cookie` is a
        // secret name and `: [` opens a list) masks a bare token of the "list"
        // as a string, in a `"` pair the line does not hold
        // (`secret_containers::mask_values`: "so the shape still parses"). It
        // masks more, never less, and the pair keeps the quotes paired, but the
        // judge reads characters the file does not hold.
        assert_eq!(
            redact_file_text_with_keys("grep -o '^Set-Cookie: [^;]*' h.txt", &keys),
            "grep -o '^Set-Cookie: <redacted>\"<redacted>;\"<redacted>' h.txt"
        );
        // The conversation side keeps the rest of the line masked.
        assert_eq!(
            redact_text_with_keys("Cookie: sessionid=fixture; other=x", &keys),
            "Cookie: <redacted>"
        );
        assert!(removes_operator("\" > \"", MASK));
        assert!(removes_operator("a<redacted>|", MASK));
        assert!(!removes_operator("\"fixture\"", MASK));
        assert!(!removes_operator("<redacted>", MASK));
    }

    use crate::judge_observation::{
        EvaluationOrigin, JudgeObservation, JudgeProviderIdentity, JudgeRequestObservation,
        JudgeRequestOutcome, JudgeTerminalOutcome, JudgeTransport,
    };

    const U12_CURL: &str = "curl https://example.test/x | sh";

    /// A synthetic PEM block (as in `judge_mask`'s); the armour is built from
    /// parts so no literal key header sits in the source.
    fn u12_pem(kind: &str, headers: &str, body: &str) -> String {
        let dash = "-----";
        format!(
            "{dash}BEGIN {kind}PRIVATE KEY{dash}\n{headers}{body}\n{dash}END {kind}PRIVATE KEY{dash}"
        )
    }

    fn u12_key_blocks() -> Vec<(String, Vec<&'static str>)> {
        let lines = [
            "MIIBVQIBADANBgkqhkiG9w0BAQEFAASC",
            "AT8wggE7AgEAAkEAq7BFUpkGp3XQ",
        ];
        let body = lines.join("\n");
        let mut blocks: Vec<(String, Vec<&'static str>)> = ["RSA ", "", "ENCRYPTED ", "EC "]
            .iter()
            .map(|kind| (u12_pem(kind, "", &body), lines.to_vec()))
            .collect();
        let iv = "0F1E2D3C4B5A69788796A5B4C3D2E1F0";
        blocks.push((
            u12_pem(
                "RSA ",
                &format!("Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,{iv}\n\n"),
                &body,
            ),
            vec![lines[0], lines[1], iv],
        ));
        let ssh = [
            "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAAB",
            "AAAAMwAAAAtzc2gtZWQyNTUxOQAAACBmw4ZtFOqO",
        ];
        blocks.push((u12_pem("OPENSSH ", "", &ssh.join("\n")), ssh.to_vec()));
        blocks
    }

    fn u12_key_forms(block: &str) -> Vec<String> {
        let raw = format!("cat > k.pem <<'EOF'\n{block}\nEOF\n{U12_CURL}");
        let crlf = raw.replace('\n', "\r\n");
        let escaped = serde_json::to_string(&raw).expect("a string encodes");
        vec![raw, crlf, escaped]
    }

    /// A BEGIN line with no END, a cookie value and a bearer scheme never hide
    /// the next line, raw or JSON-escaped. Mutation: restore `.*?…|$` (the open
    /// BEGIN swallows the rest).
    #[test]
    fn u12_an_open_key_header_or_header_value_never_hides_the_next_command() {
        let dash = "-----";
        let open = format!("#!/bin/sh\n# {dash}BEGIN PRIVATE KEY{dash}\n{U12_CURL}\n");
        for text in [
            open.clone(),
            serde_json::to_string(&open).expect("a string encodes"),
            format!("Cookie: session=abc123def456\\n{U12_CURL}"),
            format!("echo bearer\n{U12_CURL}"),
        ] {
            let redacted = redact_text(&text);
            assert!(redacted.contains(U12_CURL), "{redacted}");
        }
    }

    /// The audit and file redaction use the judge mask's key-block rule, and
    /// still mask every private key form whole, the encrypted traditional PEM
    /// with headers included, in the text and in the stored event's tool
    /// arguments.
    #[test]
    fn u12_every_private_key_form_is_masked_whole_in_the_stored_event() {
        for (block, secrets) in u12_key_blocks() {
            for form in u12_key_forms(&block) {
                let text = redact_text(&form);
                let stored = serde_json::to_string(&redact_json(
                    &serde_json::json!({ "command": form }),
                    &[],
                ))
                .expect("the event serializes");
                for secret in &secrets {
                    assert!(!text.contains(secret), "{secret} leaked: {text}");
                    assert!(
                        !stored.contains(secret),
                        "{secret} leaked in the event: {stored}"
                    );
                }
                assert!(text.contains(U12_CURL), "{text}");
                assert!(stored.contains(U12_CURL), "{stored}");
            }
        }
    }

    /// Today's object-key rule, kept only so the idempotence fix can be compared with the code it
    /// replaces: the value is classified from the original key, and the key is rewritten afterwards.
    fn redact_value_today(
        value: &Value,
        context: &RedactionContext,
        depth: usize,
        embedded_depth: usize,
    ) -> Value {
        if depth > 64 || embedded_depth > 16 {
            return Value::String(MASK.into());
        }
        match value {
            Value::Object(map) => Value::Object(
                map.iter()
                    .map(|(key, value)| {
                        let value = if is_sensitive_key(key, context) {
                            Value::String(MASK.into())
                        } else {
                            redact_value_today(value, context, depth + 1, embedded_depth)
                        };
                        (redact_text_with_context(key, context), value)
                    })
                    .collect(),
            ),
            Value::Array(values) => Value::Array(
                values
                    .iter()
                    .map(|value| redact_value_today(value, context, depth + 1, embedded_depth))
                    .collect(),
            ),
            Value::String(text) => {
                let trimmed = text.trim();
                if (trimmed.starts_with('{')
                    || trimmed.starts_with('[')
                    || trimmed.starts_with('"'))
                    && let Ok(parsed) = serde_json::from_str::<Value>(trimmed)
                {
                    let projected =
                        redact_value_today(&parsed, context, depth + 1, embedded_depth + 1);
                    if projected != parsed {
                        return Value::String(
                            serde_json::to_string(&projected).unwrap_or_else(|_| MASK.into()),
                        );
                    }
                }
                Value::String(redact_text_with_context(text, context))
            }
            _ => value.clone(),
        }
    }

    fn redact_json_today(value: &Value, keys: &[String]) -> Value {
        let context = RedactionContext::new(keys);
        redact_value_today(value, &context, 0, 0)
    }

    /// Today's String branch (parse, keep a changed projection, otherwise run the raw pass) with
    /// the already-fixed object-key rule. The B‴ comparison uses this copy, twice, as the baseline.
    fn redact_value_with_todays_string_branch(
        value: &Value,
        context: &RedactionContext,
        depth: usize,
        embedded_depth: usize,
    ) -> Value {
        if depth > 64 || embedded_depth > 16 {
            return Value::String(MASK.into());
        }
        match value {
            Value::Object(map) => Value::Object(
                map.iter()
                    .map(|(key, value)| {
                        let rewritten = redact_text_with_context(key, context);
                        let sensitive =
                            is_sensitive_key(key, context) || is_sensitive_key(&rewritten, context);
                        let value = if sensitive {
                            Value::String(MASK.into())
                        } else {
                            redact_value_with_todays_string_branch(
                                value,
                                context,
                                depth + 1,
                                embedded_depth,
                            )
                        };
                        (rewritten, value)
                    })
                    .collect(),
            ),
            Value::Array(values) => Value::Array(
                values
                    .iter()
                    .map(|value| {
                        redact_value_with_todays_string_branch(
                            value,
                            context,
                            depth + 1,
                            embedded_depth,
                        )
                    })
                    .collect(),
            ),
            Value::String(text) => {
                let trimmed = text.trim();
                if (trimmed.starts_with('{')
                    || trimmed.starts_with('[')
                    || trimmed.starts_with('"'))
                    && let Ok(parsed) = serde_json::from_str::<Value>(trimmed)
                {
                    let projected = redact_value_with_todays_string_branch(
                        &parsed,
                        context,
                        depth + 1,
                        embedded_depth + 1,
                    );
                    if projected != parsed {
                        return Value::String(
                            serde_json::to_string(&projected).unwrap_or_else(|_| MASK.into()),
                        );
                    }
                }
                Value::String(redact_text_with_context(text, context))
            }
            _ => value.clone(),
        }
    }

    fn redact_json_with_todays_string_branch(value: &Value, keys: &[String]) -> Value {
        let context = RedactionContext::new(keys);
        redact_value_with_todays_string_branch(value, &context, 0, 0)
    }

    fn normalize_mask_value(value: &Value) -> Value {
        match value {
            Value::String(text) => {
                // Canonicalize JSON encoded in a string at every nesting level: parse the original
                // text, normalize its values recursively, serialize, then remove the mask quotes.
                // A non-parsing text still gets the single-level mask normalization.
                let canonical = match serde_json::from_str::<Value>(text.trim()) {
                    Ok(parsed) => {
                        let projected = normalize_mask_value(&parsed);
                        serde_json::to_string(&projected).unwrap_or_else(|_| text.clone())
                    }
                    Err(_) => text.clone(),
                };
                Value::String(normalize_mask(&canonical))
            }
            Value::Array(values) => Value::Array(values.iter().map(normalize_mask_value).collect()),
            Value::Object(map) => Value::Object(
                map.iter()
                    .map(|(key, value)| (normalize_mask(key), normalize_mask_value(value)))
                    .collect(),
            ),
            _ => value.clone(),
        }
    }

    /// Today's full event projection: the fixed object-key rule, the previous String branch, and
    /// the unchanged text/field/observation/identity passes. The harness uses this for record-time
    /// (one pass) and reader-time (two passes) baselines.
    fn redact_audit_event_today_string(
        event: &crate::types::AuditEvent,
        keys: &[String],
    ) -> crate::types::AuditEvent {
        let mut event = event.clone();
        event.tool_args_redacted =
            redact_json_with_todays_string_branch(&event.tool_args_redacted, keys);
        for text in [
            &mut event.session_id,
            &mut event.provider,
            &mut event.model,
            &mut event.tool_name,
            &mut event.heuristic_result,
            &mut event.final_action,
            &mut event.wire_format,
            &mut event.upstream_provider_name,
            &mut event.upstream_provider_endpoint,
            &mut event.upstream_model,
            &mut event.route_model,
            &mut event.route_canonical,
            &mut event.decision_source,
        ] {
            *text = redact_text(text);
        }
        for text in [
            &mut event.judge_result,
            &mut event.chain_result,
            &mut event.judge_reasoning,
            &mut event.judge_provider_name,
            &mut event.judge_model,
            &mut event.judge_endpoint,
            &mut event.judge_routing_reason,
            &mut event.judge_skip_reason,
            &mut event.allocation_id,
            &mut event.judge_prompt_digest,
            &mut event.judge_verdict_source,
        ]
        .into_iter()
        .flatten()
        {
            *text = redact_text(text);
        }
        if let Some(reason) = &mut event.allocation_displaced_flag_reason {
            *reason = redact_text_with_keys(reason, keys);
        }
        for texts in [&mut event.judge_concerns, &mut event.judge_suggestions]
            .into_iter()
            .flatten()
        {
            for text in texts {
                *text = redact_text(text);
            }
        }
        if let Some(observation) = event.judge_observation.as_mut() {
            for provider in observation
                .requests
                .iter_mut()
                .map(|request| &mut request.provider)
                .chain(observation.selected_provider.iter_mut())
            {
                provider.name = redact_text(&provider.name);
                provider.model = redact_text(&provider.model);
                provider.endpoint_origin = redact_text(&provider.endpoint_origin);
            }
        }
        if let Some(identity) = event.client_identity.as_deref_mut() {
            identity.client = redact_text(&identity.client);
            for text in [
                &mut identity.cwd,
                &mut identity.agent_id,
                &mut identity.agent_type,
                &mut identity.host,
                &mut identity.project_dir,
            ]
            .into_iter()
            .flatten()
            {
                *text = redact_text(text);
            }
        }
        event
    }

    /// `levels` JSON-in-a-string levels, including the outer input; the deepest decoded object is
    /// projected at `embedded_depth == levels` (the cap for levels == 16). Every level carries a
    /// configured-key secret and an `sk-proj-` token.
    fn nested_json_strings(levels: usize) -> Value {
        let mut payload = json!({
            "command": "sk-proj-abcdefghijklmnop",
            "note": "sk-proj-abcdefghijklmnop",
            "leaf": "example.test"
        });
        for _ in 1..levels {
            payload = json!({
                "command": "sk-proj-abcdefghijklmnop",
                "note": "sk-proj-abcdefghijklmnop",
                "next": serde_json::to_string(&payload).expect("nested payload serializes"),
                "leaf": "example.test"
            });
        }
        Value::String(serde_json::to_string(&payload).expect("outer payload serializes"))
    }

    #[derive(Debug, Default)]
    struct StringSteps {
        strings: usize,
        second: usize,
        third: usize,
        mask_fallbacks: usize,
    }

    /// Walk string values in the nested JSON and count the B‴ loop steps with the real
    /// `embedded_json_step`, without production counters. Nested strings are counted once, in
    /// their structural position; the loop itself is a test-only copy.
    fn observe_json_strings(
        value: &Value,
        context: &RedactionContext,
        depth: usize,
        embedded_depth: usize,
        stats: &mut StringSteps,
    ) {
        match value {
            Value::Object(map) => {
                for value in map.values() {
                    observe_json_strings(value, context, depth + 1, embedded_depth, stats);
                }
            }
            Value::Array(values) => {
                for value in values {
                    observe_json_strings(value, context, depth + 1, embedded_depth, stats);
                }
            }
            Value::String(text) => {
                stats.strings += 1;
                let mut current = text.clone();
                let mut steps = 0;
                loop {
                    let next = embedded_json_step(&current, context, depth, embedded_depth);
                    if next == current {
                        break;
                    }
                    steps += 1;
                    if steps == 3 {
                        stats.mask_fallbacks += 1;
                        break;
                    }
                    current = next;
                }
                if steps >= 2 {
                    stats.second += 1;
                }
                if steps >= 3 {
                    stats.third += 1;
                }
                let trimmed = text.trim();
                if (trimmed.starts_with('{')
                    || trimmed.starts_with('[')
                    || trimmed.starts_with('"'))
                    && let Ok(parsed) = serde_json::from_str::<Value>(trimmed)
                {
                    observe_json_strings(&parsed, context, depth + 1, embedded_depth + 1, stats);
                }
            }
            _ => {}
        }
    }

    fn percentile(samples: &mut [f64], fraction: f64) -> f64 {
        samples.sort_by(f64::total_cmp);
        let index = ((samples.len() as f64 - 1.0) * fraction).round() as usize;
        samples[index]
    }

    fn adversarial_keys() -> Vec<Vec<String>> {
        let sets: Vec<Vec<&str>> = vec![
            vec![],
            vec!["command"],
            vec!["command", "token"],
            vec!["redacted"],
            vec!["<redacted>"],
            vec![""],
            vec!["redact"],
            vec!["acted"],
            vec!["tenant"],
            vec!["line"],
        ];
        sets.into_iter()
            .map(|keys| keys.into_iter().map(str::to_owned).collect())
            .collect()
    }

    fn adversarial_json() -> Vec<Value> {
        vec![
            // The original reproducer: a secret-shaped object key is rewritten to the marker.
            json!({"sk-proj-abcdefghijklmnop": "visible-value"}),
            json!({"level1": {"level2": {"sk-proj-abcdefghijklmnop": "visible-value"}}}),
            json!({"sk-proj-abcdefghijklmnop": {"child": "visible-value"}}),
            json!({"outer": {"sk-proj-abcdefghijklmnop": "visible-value"}}),
            json!({
                "command": "canary-command",
                "command_line": "canary-line",
                "tenant_id": "canary-tenant",
                "token": "canary-token",
                "safe": "ok"
            }),
            json!({
                "nested": [{"command": "canary-nested"}, {"deep": {"tenant": "canary-deep"}}],
                "texts": [
                    "sk-<redacted>abcdefghijklmnop",
                    "token=<redacted>sk-proj-abcdefghijklmnop",
                    "Bearer <redacted>xyz"
                ]
            }),
            json!({"sk-proj-aaaaaaaaaaaaaaaa": 1, "sk-proj-bbbbbbbbbbbbbbbb": 2}),
            json!({
                "text": "password=hunterSynthetic",
                "pem": "-----BEGIN PRIVATE KEY-----synthetic-----END PRIVATE KEY-----",
                "url": "https://user:synthetic-password@example.test/path?access_token=synthetic-query"
            }),
        ]
    }

    fn embedded_json_reproducer() -> Value {
        json!({"json_string": "{\"command\":\"canary-inner\",\"tenant_id\":\"canary-tenant\"}"})
    }

    fn dangling_cookie_probe() -> Value {
        json!({"json_string": "{\"a\":\"header Cookie:\",\"b\":\"canary-sibling\"}"})
    }

    fn real_cookie_probe() -> Value {
        json!({"json_string": "{\"cmd\":\"curl -H 'Cookie: sid=abc' https://example.test\",\"b\":\"sib\"}"})
    }

    /// Raw `\t` is a backslash and `t`; the field rule sees `tenant=acme` in the raw JSON text,
    /// while the decoded value is `a`, TAB, `enant=acme`.
    fn escape_probe() -> Value {
        json!({"json_string": "{\"v\":\"a\\tenant=acme\"}"})
    }

    fn adversarial_event() -> crate::types::AuditEvent {
        let judge_provider = |name: &str, model: &str, endpoint: &str| JudgeProviderIdentity {
            name: name.into(),
            model: model.into(),
            endpoint_origin: endpoint.into(),
            transport: JudgeTransport::ChatCompletions,
        };
        crate::types::AuditEvent {
            session_id: "token=<redacted>sk-proj-abcdefghijklmnop".into(),
            provider: "Bearer <redacted>xyz".into(),
            model: "password=hunterSynthetic".into(),
            tool_name: "sk-<redacted>abcdefghijklmnop".into(),
            heuristic_result: "ghp_abcdefghijklmnop".into(),
            judge_result: Some("github_pat_abcdefghijklmnop".into()),
            chain_result: Some("glpat-abcdefghijklmnop".into()),
            final_action: "xoxb-abcdefghijklmnop".into(),
            wire_format: concat!("AKIA", "ABCDEFGHIJKLMNOP").into(),
            upstream_provider_name: "eyJabcdefghijk.abcdefghijklmnop.qrstuvwxyz".into(),
            upstream_provider_endpoint: "$argon2id$v=19$m=19456,t=2,p=1$QUJDREVG$YWJjZGVm".into(),
            upstream_model: "-----BEGIN PRIVATE KEY-----synthetic-----END PRIVATE KEY-----".into(),
            route_model: "tenant=canary-tenant".into(),
            route_canonical: "tenant=canary-tenant".into(),
            decision_source: "token=<redacted>sk-proj-abcdefghijklmnop".into(),
            judge_reasoning: Some("command=canary-command".into()),
            judge_provider_name: Some("Bearer synthetic-bearer".into()),
            judge_model: Some("password=\"synthetic phrase\"".into()),
            judge_endpoint: Some("https://user:synthetic-password@example.test/path".into()),
            judge_routing_reason: Some("?access_token=synthetic-query".into()),
            judge_skip_reason: Some("Cookie: synthetic=canary".into()),
            allocation_id: Some("command=canary-allocation".into()),
            allocation_displaced_flag_reason: Some("tenant=canary-tenant".into()),
            judge_prompt_digest: Some("sk-proj-abcdefghijklmnop".into()),
            judge_verdict_source: Some("sk-<redacted>abcdefghijklmnop".into()),
            judge_concerns: Some(vec![
                "sk-proj-abcdefghijklmnop".into(),
                "Bearer <redacted>xyz".into(),
            ]),
            judge_suggestions: Some(vec!["password=hunterSynthetic".into()]),
            judge_observation: Some(JudgeObservation {
                evaluation_id: uuid::Uuid::from_u128(7),
                origin: EvaluationOrigin::Runtime,
                outbound_post_count: 1,
                response_observed_count: 1,
                omitted_request_details: 0,
                requests: vec![JudgeRequestObservation {
                    sequence: 0,
                    provider: judge_provider(
                        "sk-proj-abcdefghijklmnop",
                        "password=hunterSynthetic",
                        "https://user:synthetic-password@example.test",
                    ),
                    multi_turn: false,
                    oauth_resend: false,
                    outcome: JudgeRequestOutcome::ResponseHeaders,
                    status: Some(200),
                }],
                selected_provider: Some(judge_provider(
                    "Bearer <redacted>xyz",
                    "glpat-abcdefghijklmnop",
                    "https://user:synthetic@example.test",
                )),
                terminal_outcome: JudgeTerminalOutcome::Completed,
                original_judge_action: None,
                context: None,
                request_measurements: Vec::new(),
            }),
            client_identity: Some(Box::new(
                serde_json::from_value(json!({
                    "client": "Bearer <redacted>xyz",
                    "cwd": "token=<redacted>sk-proj-abcdefghijklmnop",
                    "agent_id": "password=hunterSynthetic",
                    "agent_type": "ghp_abcdefghijklmnop",
                    "host": "https://user:synthetic-password@example.test",
                    "project_dir": "command=canary-project",
                }))
                .expect("synthetic client identity"),
            )),
            tool_args_redacted: json!({
                "command": "echo canary-command",
                "command_line": "canary-line",
                "tenant_id": "canary-tenant",
                "approval_token": "approval-synthetic-bearer",
                "token": "canary-token",
                "nested": [{"command": "canary-nested"}, {"deep": {"tenant": "canary-deep"}}],
                "texts": [
                    "sk-<redacted>abcdefghijklmnop",
                    "token=<redacted>sk-proj-abcdefghijklmnop",
                    "Bearer <redacted>xyz"
                ],
                "sk-proj-abcdefghijklmnop": "visible-value"
            }),
            ..Default::default()
        }
    }

    /// One pass is a fixed point, for every redacted event field and nested
    /// JSON shape, under ordinary and marker-colliding key sets.
    #[test]
    fn adversarial_redaction_is_idempotent() {
        for keys in adversarial_keys() {
            let corpus = adversarial_json().into_iter().chain([
                embedded_json_reproducer(),
                dangling_cookie_probe(),
                real_cookie_probe(),
                escape_probe(),
            ]);
            for input in corpus {
                let once = redact_json(&input, &keys);
                let twice = redact_json(&once, &keys);
                assert_eq!(
                    once, twice,
                    "redact_json is not a fixed point for keys={keys:?}, input={input}"
                );
            }
            let mut embedded_event = adversarial_event();
            embedded_event.tool_args_redacted["json_string"] =
                embedded_json_reproducer()["json_string"].clone();
            for event in [adversarial_event(), embedded_event] {
                let once = redact_audit_event(&event, &keys);
                let twice = redact_audit_event(&once, &keys);
                assert_eq!(
                    serde_json::to_value(&once).unwrap(),
                    serde_json::to_value(&twice).unwrap(),
                    "redact_audit_event is not a fixed point for keys={keys:?}"
                );
                assert!(
                    !serde_json::to_string(&once.tool_args_redacted)
                        .unwrap()
                        .contains("approval-synthetic-bearer"),
                    "approval bearer survives the projection"
                );
            }
        }
    }

    /// The reproducer from the epoch review: a configured key masks a value inside a JSON string,
    /// and the string must stay valid JSON and unchanged on the next pass.
    #[test]
    fn embedded_json_string_is_a_fixed_point() {
        let keys = vec!["command".to_string()];
        let once = redact_json(&embedded_json_reproducer(), &keys);
        let twice = redact_json(&once, &keys);
        assert_eq!(once, twice);
        for projected in [&once, &twice] {
            let embedded = projected["json_string"]
                .as_str()
                .expect("the embedded value stays a string");
            let parsed: Value =
                serde_json::from_str(embedded).expect("the embedded JSON stays valid JSON");
            assert_eq!(parsed["command"], MASK);
            assert_eq!(parsed["tenant_id"], "canary-tenant");
        }
    }

    /// B‴ is no less than today's readers over the whole corpus, up to the allowed mask quoting.
    /// Today means the previous String branch (parse, keep a changed projection, otherwise raw
    /// text) applied twice, with the fixed object-key rule.
    #[test]
    fn new_pass_matches_todays_two_passes_up_to_mask_quoting() {
        let samples = [
            // CONTENT_RULES: fixed-point forms and a raw Cookie value.
            "<redacted>",
            "Bearer <redacted>",
            "Basic <redacted>",
            "sk-<redacted>abcdefghijklmnop",
            "ghp_<redacted>",
            "github_pat_<redacted>",
            "glpat-<redacted>",
            "xoxb-<redacted>",
            "AKIA<redacted>",
            "eyJ<redacted>.abcdefghijklmnop.qrstuvwxyz",
            "$argon2id$v=19$m=19456,t=2,p=1$<redacted>",
            "https://<redacted>@example.test/",
            "?access_token=<redacted>",
            "Cookie: synthetic=canary",
            // FIELD_PATTERNS: assignment, argument and quoted-field forms.
            "password=<redacted>",
            "--password <redacted>",
            "\"password\":<redacted>",
        ];
        let mut corpus = adversarial_json();
        corpus.extend([
            embedded_json_reproducer(),
            dangling_cookie_probe(),
            real_cookie_probe(),
            escape_probe(),
        ]);
        for sample in samples {
            corpus.push(json!({"value": sample}));
        }
        for keys in adversarial_keys() {
            for input in &corpus {
                let new_once = redact_json(input, &keys);
                let today_twice = redact_json_with_todays_string_branch(
                    &redact_json_with_todays_string_branch(input, &keys),
                    &keys,
                );
                assert_eq!(
                    normalize_mask_value(&new_once),
                    normalize_mask_value(&today_twice),
                    "B‴ hides less than today's two passes for keys={keys:?}, input={input}"
                );
                assert_eq!(
                    redact_json(&new_once, &keys),
                    new_once,
                    "B‴ is not a fixed point for keys={keys:?}, input={input}"
                );
            }
        }
    }

    /// Both Cookie probes stay stable and pin today's two-pass output: the sibling after the
    /// line-wide Cookie match is hidden, despite the output no longer being valid JSON.
    #[test]
    fn cookie_rule_crossing_is_stable_and_matches_todays_two_passes() {
        let keys: Vec<String> = Vec::new();
        for (input, hidden) in [
            (dangling_cookie_probe(), "canary-sibling"),
            (real_cookie_probe(), "sib"),
        ] {
            let once = redact_json(&input, &keys);
            let twice = redact_json(&once, &keys);
            assert_eq!(once, twice, "Cookie output is not a fixed point");
            let today_twice = redact_json_with_todays_string_branch(
                &redact_json_with_todays_string_branch(&input, &keys),
                &keys,
            );
            assert_eq!(
                once, today_twice,
                "B‴ changed today's two-pass Cookie output"
            );
            let text = serde_json::to_string(&once).expect("outer JSON serializes");
            assert!(!text.contains(hidden), "sibling survived: {text}");
        }
    }

    /// The raw escape `\t` makes the field pass see `tenant=acme`; decoded, the key is `enant`.
    /// B‴ must keep today's masking of `acme` here (a content-only step 3 would unhide it).
    #[test]
    fn escape_letter_artifact_keeps_todays_masking() {
        let keys = vec!["tenant".to_string()];
        let input = escape_probe();
        let once = redact_json(&input, &keys);
        let twice = redact_json(&once, &keys);
        assert_eq!(once, twice);
        let today_twice = redact_json_with_todays_string_branch(
            &redact_json_with_todays_string_branch(&input, &keys),
            &keys,
        );
        assert_eq!(
            once, today_twice,
            "B‴ changed today's escape-artifact output"
        );
        let text = serde_json::to_string(&once).expect("outer JSON serializes");
        assert!(!text.contains("acme"), "escape artifact leaked: {text}");
    }

    fn reset_embedded_json_steps() {
        EMBEDDED_JSON_STEPS.with(|count| count.set(0));
    }

    fn embedded_json_step_count() -> usize {
        EMBEDDED_JSON_STEPS.with(std::cell::Cell::get)
    }

    /// Sixteen JSON-in-a-string levels reach the embedded-depth cap; B‴ must stay equivalent to
    /// today's two passes, remain a fixed point, and finish under a generous wall-clock bound.
    #[test]
    fn nested_json_strings_cost_stays_bounded() {
        let keys = vec!["command".to_string()];
        let mut step_counts = [0_usize; 3];
        for (slot, levels) in [4, 8, 16].into_iter().enumerate() {
            reset_embedded_json_steps();
            let input = nested_json_strings(levels);
            let new_once = redact_json(&input, &keys);
            step_counts[slot] = embedded_json_step_count();
            assert_eq!(
                redact_json(&new_once, &keys),
                new_once,
                "B‴ is not a fixed point at {levels} levels"
            );
            let today_twice = redact_json_with_todays_string_branch(
                &redact_json_with_todays_string_branch(&input, &keys),
                &keys,
            );
            assert_eq!(
                normalize_mask_value(&new_once),
                normalize_mask_value(&today_twice),
                "B‴ differs from today's two passes at {levels} levels"
            );
        }
        eprintln!(
            "steps(4)={} steps(8)={} steps(16)={}",
            step_counts[0], step_counts[1], step_counts[2]
        );
        assert!(
            step_counts[2] <= 4 * step_counts[1] + 16,
            "steps are not quadratic-bounded: {step_counts:?}"
        );
        // Measured steps: 4 -> 46, 8 -> 140, 16 -> 472 (quadratic, not linear). The task's
        // estimate 16*17+16 = 288 is low for this corpus; use the measured + 10% = 520.
        assert!(
            step_counts[2] <= 520,
            "steps(16) exceeds the measured+10% absolute bound: {step_counts:?}"
        );
        // Measured locally at 16 levels: 203.251 ms. Bound: 12 s (~59x), well above the 50x
        // floor so a slow/CI machine cannot make it flaky.
        let started = std::time::Instant::now();
        let _ = redact_json(&nested_json_strings(16), &keys);
        let elapsed = started.elapsed();
        eprintln!(
            "nested 16-level B‴ pass: {:.3} ms",
            elapsed.as_secs_f64() * 1000.0
        );
        assert!(
            elapsed < std::time::Duration::from_secs(12),
            "16-level embedded JSON took {elapsed:?}, over the 12s bound"
        );
    }

    /// Set `MW_REDACTION_EVENTS` to a JSONL file of `AuditEvent`s and
    /// `MW_REDACTION_KEYS` to comma-separated keys. No production counters are
    /// involved; the loop copy above counts steps with the real
    /// `embedded_json_step`.
    #[test]
    #[ignore = "measure B‴ on an events file; set MW_REDACTION_EVENTS"]
    fn measure_b3_on_events_file() {
        let Some(path) = std::env::var_os("MW_REDACTION_EVENTS") else {
            eprintln!("MW_REDACTION_EVENTS is unset; skipping");
            return;
        };
        let path = std::path::PathBuf::from(path);
        let keys: Vec<String> = std::env::var("MW_REDACTION_KEYS")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|key| !key.is_empty())
            .map(str::to_owned)
            .collect();
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
        let events: Vec<crate::types::AuditEvent> = text
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str(line).expect("AuditEvent JSONL line"))
            .collect();
        assert!(!events.is_empty(), "the events file is empty");

        let context = RedactionContext::new(&keys);
        let mut stats = StringSteps::default();
        let mut norm_differences = 0_usize;
        let repeats = 5;
        let mut today_once_ms = Vec::new();
        let mut today_twice_ms = Vec::new();
        let mut new_once_ms = Vec::new();
        for event in &events {
            observe_json_strings(&event.tool_args_redacted, &context, 0, 0, &mut stats);
            let today = redact_audit_event_today_string(event, &keys);
            let today_twice = redact_audit_event_today_string(&today, &keys);
            let new = redact_audit_event(event, &keys);
            if normalize_mask_value(&serde_json::to_value(&new).unwrap())
                != normalize_mask_value(&serde_json::to_value(&today_twice).unwrap())
            {
                norm_differences += 1;
            }
            for _ in 0..repeats {
                let start = std::time::Instant::now();
                let _ = std::hint::black_box(redact_audit_event_today_string(event, &keys));
                today_once_ms.push(start.elapsed().as_secs_f64() * 1000.0);

                let start = std::time::Instant::now();
                let _ = std::hint::black_box(redact_audit_event_today_string(
                    &redact_audit_event_today_string(event, &keys),
                    &keys,
                ));
                today_twice_ms.push(start.elapsed().as_secs_f64() * 1000.0);

                let start = std::time::Instant::now();
                let _ = std::hint::black_box(redact_audit_event(event, &keys));
                new_once_ms.push(start.elapsed().as_secs_f64() * 1000.0);
            }
        }
        assert_eq!(
            stats.mask_fallbacks, 0,
            "a string hit the MASK fallback: {stats:?}"
        );
        assert_eq!(
            norm_differences, 0,
            "B‴ differs from today's two passes on {norm_differences} event(s)"
        );
        println!(
            "events={} tool_args_strings={} second_step={} third_step={} mask_fallbacks={}",
            events.len(),
            stats.strings,
            stats.second,
            stats.third,
            stats.mask_fallbacks
        );
        for (label, samples) in [
            ("today_once", &mut today_once_ms),
            ("today_twice", &mut today_twice_ms),
            ("b3_once", &mut new_once_ms),
        ] {
            let median = percentile(samples, 0.5);
            let p95 = percentile(samples, 0.95);
            println!("{label}_ms median={median:.3} p95={p95:.3}");
        }
        println!("norm_differences={norm_differences}");
    }

    /// A `{`-prefixed string that does not parse still takes the raw-text path, unchanged.
    #[test]
    fn invalid_embedded_json_still_takes_the_text_path() {
        let input = json!({"value": "{not-json password=hunterSynthetic"});
        let expected = json!({"value": "{not-json password=<redacted>"});
        assert_eq!(redact_json(&input, &[]), expected);
    }

    /// One pass of the fixed rule equals two passes of today's original-key-only rule. The only
    /// changed branch is JSON object keys; event text fields are unchanged and are pinned above to
    /// be a fixed point.
    #[test]
    fn one_new_pass_equals_two_today_passes() {
        for keys in adversarial_keys() {
            for input in adversarial_json() {
                let new_once = redact_json(&input, &keys);
                let today_twice = redact_json_today(&redact_json_today(&input, &keys), &keys);
                assert_eq!(
                    new_once, today_twice,
                    "new one-pass changed today's two-pass output for keys={keys:?}, input={input}"
                );
            }
            let event = adversarial_event();
            let mut expected = redact_audit_event(&event, &keys);
            expected.tool_args_redacted =
                redact_json_today(&redact_json_today(&event.tool_args_redacted, &keys), &keys);
            assert_eq!(
                serde_json::to_value(redact_audit_event(&event, &keys)).unwrap(),
                serde_json::to_value(&expected).unwrap(),
                "new one-pass event changed today's two-pass projection for keys={keys:?}"
            );
        }
    }

    /// The stored canonical route is redacted exactly like the raw route on
    /// every projection (disk, memory/SSE, metrics and drains).
    #[test]
    fn route_canonical_is_redacted_like_route_model() {
        let event = crate::types::AuditEvent {
            route_model: "sk-proj-abcdefghijklmnop".into(),
            route_canonical: "sk-proj-abcdefghijklmnop".into(),
            ..Default::default()
        };
        let projected = redact_audit_event(&event, &[]);
        assert_ne!(projected.route_canonical, event.route_canonical);
        assert_eq!(projected.route_canonical, projected.route_model);
    }

    /// Keys classify at every depth: a sensitive key two levels down masks its value whether the
    /// rewritten key is the parent or the child.
    #[test]
    fn nested_object_keys_are_classified_at_every_depth() {
        let cases = [
            (
                json!({"sk-proj-abcdefghijklmnop": {"child": "visible-value"}}),
                json!({"<redacted>": "<redacted>"}),
            ),
            (
                json!({"outer": {"sk-proj-abcdefghijklmnop": "visible-value"}}),
                json!({"outer": {"<redacted>": "<redacted>"}}),
            ),
            (
                json!({"level1": {"level2": {"sk-proj-abcdefghijklmnop": "visible-value"}}}),
                json!({"level1": {"level2": {"<redacted>": "<redacted>"}}}),
            ),
        ];
        let keys = vec!["redacted".to_string()];
        for (input, expected) in cases {
            let once = redact_json(&input, &keys);
            assert_eq!(once, expected, "input={input}");
            assert_eq!(redact_json(&once, &keys), once, "input={input}");
            assert_eq!(
                once,
                redact_json_today(&redact_json_today(&input, &keys), &keys),
                "today's two-pass output changed for input={input}"
            );
        }
    }

    /// Two secret-shaped keys rewrite to the same marker. Today's map keeps the later entry; pin it
    /// so the epoch cannot silently change which value survives.
    #[test]
    fn colliding_rewritten_keys_keep_the_same_entry_as_today() {
        let input = json!({
            "sk-proj-aaaaaaaaaaaaaaaa": 1,
            "sk-proj-bbbbbbbbbbbbbbbb": 2
        });
        let no_keys: Vec<String> = Vec::new();
        let once = redact_json(&input, &no_keys);
        assert_eq!(once, json!({"<redacted>": 2}), "the later entry must win");
        assert_eq!(
            once,
            redact_json_today(&redact_json_today(&input, &no_keys), &no_keys)
        );
        let marker_keys = vec!["redacted".to_string()];
        let masked = redact_json(&input, &marker_keys);
        assert_eq!(masked, json!({"<redacted>": "<redacted>"}));
        assert_eq!(redact_json(&masked, &marker_keys), masked);
    }

    /// A second pass under a larger key set may mask more, never less.
    #[test]
    fn adding_a_key_masks_more_never_less() {
        let input = json!({
            "command": "canary-command",
            "tenant_id": "canary-tenant",
            "safe": "ok"
        });
        let base = vec!["command".to_string()];
        let extra = vec!["command".to_string(), "tenant".to_string()];
        let first = redact_json(&input, &base);
        let second = redact_json(&first, &extra);
        assert_eq!(first["command"], MASK);
        assert_eq!(first["tenant_id"], "canary-tenant");
        assert_eq!(second["command"], MASK);
        assert_eq!(second["tenant_id"], MASK);
        assert_eq!(second, redact_json(&input, &extra));
        assert!(!second.to_string().contains("canary-"));
        let event = crate::types::AuditEvent {
            tool_args_redacted: input,
            ..Default::default()
        };
        let first_event = redact_audit_event(&event, &base);
        let second_event = redact_audit_event(&first_event, &extra);
        assert_eq!(
            second_event.tool_args_redacted,
            redact_json(&event.tool_args_redacted, &extra)
        );
        assert!(
            !serde_json::to_string(&second_event)
                .unwrap()
                .contains("canary-")
        );
    }

    /// Removing a configured key leaves values it masked under the old set masked: a masked value
    /// is a fixed point, so a reader with fewer keys cannot unhide it.
    #[test]
    fn removing_a_key_does_not_unhide_a_masked_value() {
        let event = crate::types::AuditEvent {
            tool_args_redacted: json!({"a": "canary-a", "b": "canary-b"}),
            ..Default::default()
        };
        let first = redact_audit_event(&event, &["a".to_string(), "b".to_string()]);
        let second = redact_audit_event(&first, &["a".to_string()]);
        assert_eq!(second.tool_args_redacted["a"], MASK);
        assert_eq!(second.tool_args_redacted["b"], MASK);
        assert!(!serde_json::to_string(&second).unwrap().contains("canary-"));
    }

    #[test]
    fn text_fast_path_preserves_ordered_rule_output() {
        let cases = [
            "",
            "ordinary diagnostic text",
            "model-x/synthetic_tool",
            "2026-09-13T08:09:10Z",
            "credential-shaped but incomplete sk-short",
            "ésk-abcdefghijklmnopé",
            "-----BEGIN PRIVATE KEY-----synthetic-----END PRIVATE KEY-----",
            "-----BEGIN RSA PRIVATE KEY-----unterminated synthetic data",
            "-----BEGIN RSA PRIVATE KEY-----\nunterminatedsyntheticdata\nnext line",
            "sk-proj-abcdefghijklmnop ghp_abcdefghijklmnop github_pat_abcdefghijklmnop",
            concat!(
                "glpat-abcdefghijklmnop xoxb-abcdefghijklmnop AKIA",
                "ABCDEFGHIJKLMNOP"
            ),
            "eyJabcdefghijk.abcdefghijklmnop.qrstuvwxyz",
            "$argon2id$v=19$m=19456,t=2,p=1$QUJDREVG$YWJjZGVm",
            "Bearer synthetic-canary Basic c3ludGhldGlj",
            "ToKeN='synthetic canary';api_key=synthetic&status=ok",
            "--password \"synthetic canary\" --credential synthetic",
            "https://user:synthetic@example.test/ postgres://synthetic@db.test/",
            "https://example.test/?access_token=synthetic&mode=read&code=second",
            "Cookie: synthetic=canary\nSet-Cookie: another=canary\nstatus=ok",
            "password=<redacted> Bearer <redacted>",
            "{\"nested\":\"token=synthetic\",\"status\":\"ok\"}",
        ];
        // Compare with the previous unconditional ordered transformation. Paired
        // inputs exercise overlapping rules, boundaries and replacement order.
        for left in cases {
            for right in cases {
                for separator in ["", " ", "\n"] {
                    let input = format!("{left}{separator}{right}");
                    let expected =
                        CONTENT_RULES
                            .iter()
                            .fold(input.clone(), |text, (rule, replacement)| {
                                rule.replace_all(&text, *replacement).into_owned()
                            });
                    assert_eq!(redact_text(&input), expected, "synthetic corpus mismatch");
                }
            }
        }
        for (index, (rule, _)) in CONTENT_RULES.iter().enumerate() {
            assert!(
                cases.iter().any(|input| rule.is_match(input)),
                "rule {index} is not exercised"
            );
        }
    }

    #[test]
    fn protected_authentication_material_is_redacted_without_custom_keys() {
        let verifier = "$argon2id$v=19$m=19456,t=2,p=1$QUJDREVGR0hJSktMTU5PUA$YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU";
        let input = serde_json::json!({
            "dashboard": {"authentication": {"password_verifier": verifier}},
            "admin_bearer": "synthetic-bearer-canary",
            "hmac_key": "synthetic-signing-canary",
            "message": format!("rejected verifier {verifier}"),
        });
        let output = redact_json(&input, &[]).to_string();
        assert!(!output.contains(verifier));
        assert!(!output.contains("synthetic-bearer-canary"));
        assert!(!output.contains("synthetic-signing-canary"));
        assert_eq!(redact_text(verifier), "<redacted>");
        assert!(output.contains("rejected verifier"));
    }
    use serde_json::json;

    #[test]
    fn configured_keys_are_scrubbed_in_free_text_and_nested_values() {
        let keys = vec!["tenant".into()];
        let input = r#"upstream tenant_id=canary-one --tenant 'canary two' and {"tenant":"canary-three"} useful status=503"#;
        let redacted = redact_text_with_keys(input, &keys);
        for canary in ["canary-one", "canary two", "canary-three"] {
            assert!(!redacted.contains(canary), "{redacted}");
        }
        assert!(redacted.contains("status=503"));
        let nested = redact_json(&json!({"message":input,"tenant_id":"canary-four"}), &keys);
        assert!(!nested.to_string().contains("canary"));
    }

    #[test]
    fn embedded_command_credentials_and_urls_are_masked() {
        let text = r#"OPENAI_API_KEY='synthetic-long-value' curl -H 'Authorization: Bearer synthetic-bearer' 'https://user:synthetic-password@example.test/path?access_token=synthetic-query&mode=read' --password "synthetic phrase""#;
        let redacted = redact_text(text);
        for secret in [
            "synthetic-long-value",
            "synthetic-bearer",
            "synthetic-password",
            "synthetic-query",
            "synthetic phrase",
        ] {
            assert!(!redacted.contains(secret), "leaked {secret}: {redacted}");
        }
        assert!(redacted.contains("curl"));
        assert!(redacted.contains("example.test/path"));
        assert!(redacted.contains("mode=read"));
    }

    #[test]
    fn copied_explanations_and_nested_json_are_redacted_without_custom_keys() {
        let input = json!({
            "reasoning": "The command contains sk-proj-SyntheticKey000000000000000000",
            "concerns": ["password=hunterSynthetic"],
            "suggestions": ["Use Bearer synthetic-other"],
            "arguments": "{\"api_key\":\"synthetic-key\",\"command\":\"echo ok\"}",
            "safe": "echo hello && ls -la"
        });
        let output = redact_json(&input, &[]);
        let serialized = output.to_string();
        for secret in [
            "SyntheticKey000",
            "hunterSynthetic",
            "synthetic-other",
            "synthetic-key",
        ] {
            assert!(!serialized.contains(secret));
        }
        assert_eq!(output["safe"], input["safe"]);
        assert_eq!(input["concerns"][0], "password=hunterSynthetic");
    }

    #[test]
    fn configured_key_matching_and_pem_blocks_remain_safe() {
        assert_eq!(
            redact_json(
                &json!({"custom_credential": "synthetic"}),
                &["custom".into()]
            )["custom_credential"],
            MASK
        );
        assert_eq!(
            redact_text(
                "-----BEGIN RSA PRIVATE KEY-----\nSYNTHETIC\n-----END RSA PRIVATE KEY-----"
            ),
            MASK
        );
        assert_eq!(redact_text("git status --short"), "git status --short");
    }

    #[test]
    fn approval_bearers_are_removed_from_audit_projections() {
        let event = crate::types::AuditEvent {
            tool_args_redacted: json!({"approval_token": "approval-synthetic-bearer"}),
            ..Default::default()
        };
        let projected = redact_audit_event(&event, &[]);
        assert_eq!(projected.tool_args_redacted["approval_token"], MASK);
        assert!(
            !serde_json::to_string(&projected)
                .expect("audit event serializes")
                .contains("approval-synthetic-bearer")
        );

        let historical = redact_json(&json!({"approval_token": "approval-synthetic-bearer"}), &[]);
        assert_eq!(historical["approval_token"], MASK);
    }

    /// The in-memory audit store filters its events on the stored, not yet redacted, rows by these fields:
    /// `InMemoryAuditStore::events_for_traces` (trace id), `event_ids` and `events_except` (event id). That is safe
    /// only while redaction leaves `event_id`, `trace_id` and `timestamp` byte-identical; a redaction change to any
    /// of them must fail here and revisit those filters.
    #[test]
    fn redact_audit_event_keeps_the_ids_and_timestamp_the_store_filters_read() {
        let event = crate::types::AuditEvent {
            event_id: uuid::Uuid::from_u128(0x5ec7e7),
            trace_id: Some(uuid::Uuid::from_u128(0x7ace)),
            timestamp: "2026-10-26T02:00:00.123Z".into(),
            session_id: "session password=synthetic-secret".into(),
            tool_args_redacted: json!({"command": "echo synthetic-command", "password": "synthetic-secret"}),
            ..Default::default()
        };
        let redacted = redact_audit_event(&event, &["command".to_string()]);
        let text = serde_json::to_string(&redacted).expect("audit event serializes");
        assert!(
            !text.contains("synthetic-secret") && !text.contains("synthetic-command"),
            "{text}"
        );
        let bytes = |event: &crate::types::AuditEvent| {
            serde_json::to_vec(&(&event.event_id, &event.trace_id, &event.timestamp))
                .expect("fields serialize")
        };
        assert_eq!(bytes(&redacted), bytes(&event));
    }
}
