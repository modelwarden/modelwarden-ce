//! Whole lists and maps under a secret-named field, in free text (incident
//! #3983, 2026-10-31).
//!
//! Field rules mask one value after `key:`/`key=`. A value that is a whole
//! list, such as a key pool `"api_keys": ["…", "…"]`, spread over several
//! lines or written into an argument as escaped JSON, is more than one
//! token: the field rule stopped at `[`, and every element went on. Three
//! shapes are covered here:
//!
//! - **A bracketed container** (`[...]`/`{...}`, JSON or a Python repr):
//!   followed to its balanced close, masking every string and number value
//!   inside it. Object keys and the container's shape are kept. Raw text and
//!   JSON escaped once inside a string (`\"x\"`) are both followed; the key's
//!   own quoting says which.
//! - **A YAML block** under the key (`api_keys:` then `- …` items, or nested
//!   `name: value` lines): each item's or line's value, including YAML blocks
//!   encoded with JSON `\n`/`\r\n` escapes.
//! - **A comma-joined assignment** (`API_KEYS=a,b`): the whole run.
//!
//! The caller decides what a secret name is (the audit's and the judge's
//! name tests differ), which values go (the judge keeps expressions such
//! as `$(…)` and multi-word commands, so they stay visible to it), and how
//! unclosed containers behave ([`UnclosedPolicy`]: to EOF on zero-leak audit
//! sinks vs. bounded to the opening line on Judge surfaces so an unclosed `[`
//! or quote cannot erase trailing commands).
//! Every pass reads each byte a bounded number of times and advances strictly
//! on UTF-8 character boundaries.

use std::sync::LazyLock;

use regex::Regex;

/// How an unclosed bracketed container (`[` / `{`) or unclosed string inside
/// one is bounded when no matching closer exists before EOF.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnclosedPolicy {
    /// Zero-leak sinks (Audit, Replay, Extension IPC): mask to EOF so no part
    /// of a truncated secret list survives.
    ToEndOfText,
    /// Safety Judge surfaces: bound unclosed containers/quotes to their
    /// opening line so an attacker cannot hide subsequent commands behind an
    /// unclosed `[` or `"`.
    SingleLine,
}

/// A key (bare, quoted or escaped-quoted at arbitrary JSON escape depth), an
/// assignment operator (`:=`, `=>`, `+=`, `||=`, `??=`, `=`, `:`), then `[` or
/// `{`. Supports bounded whitespace-separated key names.
static CONTAINER_FIELD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?:(\\*)(["']))?([A-Za-z0-9_.-]+(?:[ \t]+[A-Za-z0-9_.-]+){0,3})(?:\\*["'])?\s*(?::=|=>|\+=|\|\|=|\?\?=|[=:])\s*([\[{])"#,
    )
    .expect("static secret container field")
});

/// A bracket-indexed key chain (`headers["x-api-key"] = { ... }`,
/// `env["DB_PASS"] := [...]`, `cfg['auth']['token'] += { ... }`) followed by
/// an assignment operator and `[` or `{`.
static BRACKETED_CONTAINER_FIELD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"([A-Za-z0-9_.-]+)((?:\[(?:\\*["'][^"'\r\n\[\]]+\\*["']|[^\]\r\n\[\]=]+)\])+)\s*(?::=|=>|\+=|\|\|=|\?\?=|[=:])\s*([\[{])"#,
    )
    .expect("static bracketed secret container field")
});

/// A YAML key that opens a block: `key:` (optionally a list item's key)
/// with nothing after it on the line, or a YAML block-scalar indicator
/// (`|`, `>`, `|-`, `>+`, `|2`, `>2-`, etc.) with optional `# comment`.
/// Supports raw and JSON-escaped quotes.
static YAML_BLOCK_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^([ \t]*)(?:-[ \t]+)?(?:\\*["'])?([A-Za-z0-9_.-]+(?:[ \t]+[A-Za-z0-9_.-]+){0,3})(?:\\*["'])?[ \t]*:[ \t]*([|>](?:[+-]?[0-9]*|[0-9]*[+-]?))?[ \t]*(?:#.*)?$"#,
    )
    .expect("static yaml block key")
});

/// A YAML line inside a block: `- item` or `name: value`.
static YAML_ITEM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^([ \t]*)(-[ \t]+|(?:\\*["'])?[A-Za-z0-9_.-]+(?:[ \t]+[A-Za-z0-9_.-]+){0,3}(?:\\*["'])?[ \t]*:[ \t]+)(.*?)[ \t]*$"#,
    )
    .expect("static yaml item")
});

/// `NAME=a,b,…`: an assignment whose bare value is a comma-joined run, anchored
/// at `credential_start!()` so `\n`/`\uXXXX` JSON escapes before the key are
/// preserved rather than glued onto the key name. Requires at least one
/// non-delimiter character after each comma so a trailing call/list separator
/// (`fn(token=val, y=1)`) is never eaten.
static COMMA_RUN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        "(",
        crate::redaction::credential_start!(),
        r#")([A-Za-z0-9_.-]+)(\s*(?::=|=>|\+=|\|\|=|\?\?=|=)\s*)([^\s;&|<>"'\[\]{},]+(?:,[^\s;&|<>"'\[\]{},]+)+)"#,
    ))
    .expect("static comma run")
});

/// Mask every value of every list or map under a name `is_secret_name`
/// accepts, with [`UnclosedPolicy::ToEndOfText`] (Zero-Leak sinks).
pub fn mask_secret_containers(
    text: &str,
    mask: &str,
    is_secret_name: impl Fn(&str) -> bool,
    mask_value: impl Fn(&str) -> Option<String>,
) -> String {
    mask_secret_containers_with_policy(
        text,
        mask,
        UnclosedPolicy::ToEndOfText,
        is_secret_name,
        mask_value,
    )
}

/// Mask every value of every list or map under a name `is_secret_name`
/// accepts, bounding unclosed containers/quotes to a single line
/// ([`UnclosedPolicy::SingleLine`]) for Safety Judge surfaces.
pub fn mask_secret_containers_bounded(
    text: &str,
    mask: &str,
    is_secret_name: impl Fn(&str) -> bool,
    mask_value: impl Fn(&str) -> Option<String>,
) -> String {
    mask_secret_containers_with_policy(
        text,
        mask,
        UnclosedPolicy::SingleLine,
        is_secret_name,
        mask_value,
    )
}

/// Mask every value of every list or map under a name `is_secret_name`
/// accepts under an explicit [`UnclosedPolicy`].
fn fold_confusables_for_containers(text: &str) -> Option<(String, Vec<usize>, Vec<usize>)> {
    if text.is_ascii() {
        return None;
    }
    let mut folded = String::with_capacity(text.len());
    let mut starts = Vec::with_capacity(text.len());
    let mut ends = Vec::with_capacity(text.len());
    let mut changed = false;
    for (orig_start, ch) in text.char_indices() {
        let orig_end = orig_start + ch.len_utf8();
        let mapped = crate::redaction::fold_confusable_char(ch);
        if mapped != ch {
            changed = true;
        }
        let mut buf = [0u8; 4];
        let encoded = mapped.encode_utf8(&mut buf);
        folded.push_str(encoded);
        for _ in 0..encoded.len() {
            starts.push(orig_start);
            ends.push(orig_end);
        }
    }
    changed.then_some((folded, starts, ends))
}

/// Effective JSON-escaping backslash count before a `"` delimiter:
/// depth 0 -> `0`, depth 1 (`\"`) -> `1`, depth 2 (`\\\"`) -> `3`,
/// depth 3 (`\\\\\\\"`) -> `7`, etc. Even runs decode to depth 0.
fn effective_quote_escapes(raw_bs: usize, quote: Option<&str>) -> usize {
    if quote != Some("\"") {
        return 0;
    }
    let mut k = 0usize;
    let mut r = raw_bs;
    while r % 2 == 1 {
        k = k.saturating_mul(2).saturating_add(1);
        if k >= 127 {
            break;
        }
        r = (r - 1) / 2;
    }
    k
}

fn mask_homoglyph_bracketed(
    text: &str,
    mask: &str,
    policy: UnclosedPolicy,
    is_secret_name: &impl Fn(&str) -> bool,
) -> String {
    let Some((folded, starts, ends)) = fold_confusables_for_containers(text) else {
        return text.to_owned();
    };
    if !folded.contains(['[', '{']) {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    let mut search = 0usize;
    while search < folded.len()
        && let Some(found) = CONTAINER_FIELD.captures_at(&folded, search)
    {
        let key_m = found.get(3).expect("container key");
        let open_folded = found.get(4).expect("container bracket").start();
        let orig_k_s = starts[key_m.start()];
        let orig_k_e = ends[key_m.end() - 1];
        if &text[orig_k_s..orig_k_e] == key_m.as_str() || !is_secret_name(key_m.as_str()) {
            search = open_folded + 1;
            continue;
        }
        let quote_k = effective_quote_escapes(
            found.get(1).map_or(0, |m| m.as_str().len()),
            found.get(2).map(|m| m.as_str()),
        );
        let end_folded = container_end(folded.as_bytes(), open_folded, quote_k, policy);
        if folded[open_folded..end_folded].eq_ignore_ascii_case("[REDACTED]") {
            search = end_folded;
            continue;
        }
        if end_folded <= open_folded {
            search = open_folded + 1;
            continue;
        }
        let orig_open = starts[open_folded];
        let orig_end = ends[end_folded - 1];
        if orig_open >= cursor && orig_end <= text.len() {
            out.push_str(&text[cursor..orig_open]);
            out.push_str(mask);
            cursor = orig_end;
        }
        search = end_folded.max(open_folded + 1);
    }
    out.push_str(&text[cursor..]);
    out
}

pub fn mask_secret_containers_with_policy(
    text: &str,
    mask: &str,
    policy: UnclosedPolicy,
    is_secret_name: impl Fn(&str) -> bool,
    mask_value: impl Fn(&str) -> Option<String>,
) -> String {
    let text = mask_bracketed(text, mask, policy, &is_secret_name, &mask_value);
    let text = mask_bracketed_key_containers(&text, mask, policy, &is_secret_name, &mask_value);
    let text = mask_homoglyph_bracketed(&text, mask, policy, &is_secret_name);
    let text = mask_yaml_blocks(&text, mask, &is_secret_name, &mask_value);
    mask_comma_runs(&text, &is_secret_name, &mask_value)
}

fn bracket_chain_has_secret_name(
    outer: &str,
    brackets: &str,
    is_secret_name: &impl Fn(&str) -> bool,
) -> bool {
    if is_secret_name(outer) {
        return true;
    }
    let bytes = brackets.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'[' {
            let start = i + 1;
            if let Some(rel_end) = brackets[start..].find(']') {
                let mut seg = brackets[start..start + rel_end].trim_matches([' ', '\t']);
                if seg.len() >= 4
                    && ((seg.starts_with("\\\"") && seg.ends_with("\\\""))
                        || (seg.starts_with("\\'") && seg.ends_with("\\'")))
                {
                    seg = &seg[2..seg.len() - 2];
                } else if seg.len() >= 2
                    && ((seg.starts_with('"') && seg.ends_with('"'))
                        || (seg.starts_with('\'') && seg.ends_with('\'')))
                {
                    seg = &seg[1..seg.len() - 1];
                }
                let seg = seg.trim_matches([' ', '\t']);
                if !seg.is_empty() && is_secret_name(seg) {
                    return true;
                }
                i = start + rel_end + 1;
                continue;
            }
            break;
        }
        i += 1;
    }
    false
}

fn mask_bracketed_key_containers(
    text: &str,
    mask: &str,
    policy: UnclosedPolicy,
    is_secret_name: &impl Fn(&str) -> bool,
    mask_value: &impl Fn(&str) -> Option<String>,
) -> String {
    if !text.contains('[') || !text.contains(']') {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    let mut search = 0usize;
    while search < text.len()
        && let Some(found) = BRACKETED_CONTAINER_FIELD.captures_at(text, search)
    {
        let open = found.get(3).expect("bracketed container open").start();
        if !bracket_chain_has_secret_name(&found[1], &found[2], is_secret_name) {
            search = open + 1;
            continue;
        }
        let end = container_end(text.as_bytes(), open, 0, policy);
        if text[open..end].eq_ignore_ascii_case("[REDACTED]") {
            search = end;
            continue;
        }
        if policy == UnclosedPolicy::SingleLine
            && text.as_bytes().get(open) == Some(&b'[')
            && text[end..].starts_with(['+', '*', '?', '{'])
            && crate::secret_corpus::is_judge_regex_value_fragment(
                &text[open..end],
                false,
                &text[end..],
            )
        {
            search = end;
            continue;
        }
        out.push_str(&text[cursor..open]);
        out.push_str(&mask_values(&text[open..end], 0, mask, policy, mask_value));
        cursor = end;
        search = end.max(open + 1);
    }
    if cursor == 0 {
        return text.to_owned();
    }
    out.push_str(&text[cursor..]);
    out
}

fn mask_bracketed(
    text: &str,
    mask: &str,
    policy: UnclosedPolicy,
    is_secret_name: &impl Fn(&str) -> bool,
    mask_value: &impl Fn(&str) -> Option<String>,
) -> String {
    if !text.contains(['[', '{']) {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    let mut search = 0;
    while search < text.len()
        && let Some(found) = CONTAINER_FIELD.captures_at(text, search)
    {
        let open = found.get(4).expect("container bracket").start();
        if !is_secret_name(&found[3]) {
            // Look inside: a secret field may be nested in this one.
            search = open + 1;
            continue;
        }
        let quote_k = effective_quote_escapes(
            found.get(1).map_or(0, |m| m.as_str().len()),
            found.get(2).map(|m| m.as_str()),
        );
        let end = container_end(text.as_bytes(), open, quote_k, policy);
        if text[open..end].eq_ignore_ascii_case("[REDACTED]") {
            // An earlier redactor's marker, not a list.
            search = end;
            continue;
        }
        if policy == UnclosedPolicy::SingleLine
            && text.as_bytes().get(open) == Some(&b'[')
            && text[end..].starts_with(['+', '*', '?', '{'])
            && crate::secret_corpus::is_judge_regex_value_fragment(
                &text[open..end],
                false,
                &text[end..],
            )
        {
            search = end;
            continue;
        }
        out.push_str(&text[cursor..open]);
        out.push_str(&mask_values(
            &text[open..end],
            quote_k,
            mask,
            policy,
            mask_value,
        ));
        cursor = end;
        search = end.max(open + 1);
    }
    out.push_str(&text[cursor..]);
    out
}

/// Whether `index` starts a raw line break (`\n`, `\r`) or a JSON-escaped line
/// break at escape depth `quote_k` (`\n` at k=1, `\\n` at k=3, `\\\\n` at k=7).
fn is_line_break_with_backslashes(
    bytes: &[u8],
    index: usize,
    backslashes: usize,
    quote_k: usize,
) -> bool {
    if matches!(bytes[index], b'\n' | b'\r') {
        return true;
    }
    if quote_k == 0 || bytes[index] != b'\\' {
        return false;
    }
    let unit = quote_k.div_ceil(2);
    let period = quote_k + 1;
    let mut run = backslashes + 1;
    let mut look = index + 1;
    while look < bytes.len() && bytes[look] == b'\\' && run < unit {
        run += 1;
        look += 1;
    }
    matches!(bytes.get(look), Some(b'n' | b'r')) && run % period == unit
}

/// Whether a quote byte directly preceded by `backslashes` backslashes delimits
/// a string at escape depth `quote_k` (`k=0` raw, `k=1` once-escaped `\"`,
/// `k=3` twice-escaped `\\\"`, `k=7` thrice-escaped `\\\\\\\"`).
fn is_delimiter_with_backslashes(quote: u8, backslashes: usize, quote_k: usize) -> bool {
    if quote_k > 0 && quote == b'"' {
        backslashes % (2 * quote_k + 2) == quote_k
    } else {
        backslashes.is_multiple_of(2)
    }
}

/// Result of scanning for a string's end: `(end_offset, closed, trailing_backslashes)`
/// where `end_offset` is the byte offset after the closing delimiter (or line
/// break / EOF if unclosed) and `trailing_backslashes` is the count of `\`
/// directly preceding `end_offset`.
fn string_end(
    bytes: &[u8],
    open: usize,
    quote_k: usize,
    policy: UnclosedPolicy,
) -> (usize, bool, usize) {
    let quote = bytes[open];
    let mut index = open + 1;
    let mut backslashes = 0usize;
    let mut first_line_break: Option<(usize, usize)> = None;
    while index < bytes.len() {
        let b = bytes[index];
        if b == quote && is_delimiter_with_backslashes(b, backslashes, quote_k) {
            return (index + 1, true, 0);
        }
        if first_line_break.is_none()
            && is_line_break_with_backslashes(bytes, index, backslashes, quote_k)
        {
            first_line_break = Some((index, backslashes));
        }
        if b == b'\\' {
            backslashes += 1;
        } else {
            backslashes = 0;
        }
        index += 1;
    }
    match policy {
        UnclosedPolicy::ToEndOfText => (bytes.len(), false, backslashes),
        UnclosedPolicy::SingleLine => {
            let (end, end_bs) = first_line_break.unwrap_or((bytes.len(), backslashes));
            (end, false, end_bs)
        }
    }
}

/// Whether `bytes[..index]` ends with a JSON-escaped whitespace/newline
/// sequence (`\n`, `\r`, `\t`) at escape depth `quote_k > 0`.
fn preceded_by_escaped_ws(bytes: &[u8], index: usize, quote_k: usize) -> bool {
    if quote_k == 0 || index < 2 || !matches!(bytes[index - 1], b'n' | b'r' | b't') {
        return false;
    }
    let unit = quote_k.div_ceil(2);
    let period = quote_k + 1;
    let mut bs = 0usize;
    let mut pos = index - 1;
    while pos > 0 && bytes[pos - 1] == b'\\' {
        bs += 1;
        pos -= 1;
    }
    bs > 0 && bs % period == unit
}

/// If `bytes[index]` starts a `# ...` comment inside a flow container (`[...]`
/// or `{...}`), return the byte offset of the next line break (or `bytes.len()`
/// for a trailing comment at EOF with no closing bracket). Quotes and brackets
/// inside the comment are skipped cleanly without breaking container parsing
/// (`H29-05`).
fn flow_comment_end(bytes: &[u8], index: usize, quote_k: usize) -> Option<usize> {
    if bytes.get(index) != Some(&b'#') {
        return None;
    }
    let preceded_by_ws = index == 0
        || matches!(bytes[index - 1], b' ' | b'\t' | b'\r' | b'\n')
        || preceded_by_escaped_ws(bytes, index, quote_k);
    let preceded_by_delim = index > 0 && matches!(bytes[index - 1], b'[' | b'{' | b',' | b':');
    if !preceded_by_ws && !preceded_by_delim {
        return None;
    }
    let mut j = index + 1;
    let mut bs = 0usize;
    let mut found_line_break = false;
    while j < bytes.len() {
        if is_line_break_with_backslashes(bytes, j, bs, quote_k) {
            found_line_break = true;
            break;
        }
        if bytes[j] == b'\\' {
            bs += 1;
        } else {
            bs = 0;
        }
        j += 1;
    }
    if found_line_break {
        if preceded_by_delim && !preceded_by_ws {
            // Directly after `[`, `{`, `,`, or `:` without whitespace: require
            // whitespace/`#`/line-break right after `#` (or no closing bracket
            // on the same line) so single-line bare tokens like `[#secret]` are
            // still masked rather than skipped as comments.
            let next_is_comment_char = j == index + 1
                || matches!(bytes[index + 1], b' ' | b'\t' | b'#')
                || !bytes[index + 1..j]
                    .iter()
                    .any(|&b| matches!(b, b']' | b'}'));
            if !next_is_comment_char {
                return None;
            }
        }
        return Some(j);
    }
    // No line break before EOF: treat as comment only when no closing bracket
    // remains on this line (trailing comment inside an unclosed container).
    if preceded_by_ws && !bytes[index + 1..].iter().any(|&b| matches!(b, b']' | b'}')) {
        return Some(bytes.len());
    }
    None
}

/// Whether an unquoted line inside an unclosed Judge container still looks like
/// JSON / Python / YAML container element syntax rather than a trailing shell
/// command or SQL statement (BUG-014-01 vs Incident #3983 truncated configs).
fn is_container_continuation_line(line: &str, quote_k: usize) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return true;
    }
    let starts_escaped_quote = quote_k > 0
        && trimmed.len() > quote_k
        && trimmed.as_bytes()[..quote_k].iter().all(|&b| b == b'\\')
        && trimmed.as_bytes()[quote_k] == b'"';
    let starts_container_item = trimmed.starts_with('"')
        || trimmed.starts_with('\'')
        || starts_escaped_quote
        || trimmed.starts_with('{')
        || trimmed.starts_with('[')
        || trimmed.starts_with('}')
        || trimmed.starts_with(']')
        || trimmed.starts_with(',')
        || trimmed.starts_with(|c: char| c.is_ascii_digit())
        || trimmed.starts_with("- ")
        || trimmed.starts_with("true")
        || trimmed.starts_with("false")
        || trimmed.starts_with("null");
    if !starts_container_item {
        return false;
    }
    // Reject lines containing unquoted shell command separators (`;`, `|`, `&&`,
    // `$(`, `` ` ``) outside string literals.
    let bytes = trimmed.as_bytes();
    let mut i = 0;
    let mut in_quote: Option<u8> = None;
    let mut backslashes = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == q && is_delimiter_with_backslashes(b, backslashes, quote_k) {
                in_quote = None;
            }
            if b == b'\\' {
                backslashes += 1;
            } else {
                backslashes = 0;
            }
            i += 1;
            continue;
        }
        if matches!(b, b'"' | b'\'') && is_delimiter_with_backslashes(b, backslashes, quote_k) {
            in_quote = Some(b);
            backslashes = 0;
            i += 1;
            continue;
        }
        if matches!(b, b';' | b'|' | b'`')
            || (b == b'&' && bytes.get(i + 1) == Some(&b'&'))
            || (b == b'$' && bytes.get(i + 1) == Some(&b'('))
        {
            return false;
        }
        if b == b'\\' {
            backslashes += 1;
        } else {
            backslashes = 0;
        }
        i += 1;
    }
    true
}

/// Find the safe end offset for an unclosed container under `UnclosedPolicy::SingleLine`
/// (Judge surface): continues across lines that look like JSON/YAML container
/// items (preserving Incident #3983 masking on truncated multi-line configs),
/// while stopping immediately before any unquoted shell command separator or
/// non-container attack line (BUG-014-01).
fn bounded_unclosed_end(bytes: &[u8], open: usize, quote_k: usize) -> usize {
    let text = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => return open + 1,
    };
    let mut index = open;
    let mut first_line = true;
    while index < bytes.len() {
        // Find end of current logical line (raw `\n`/`\r` or JSON-escaped `\n`/`\r`).
        let line_start = index;
        let mut line_end = index;
        let mut line_bs = 0usize;
        while line_end < bytes.len()
            && !is_line_break_with_backslashes(bytes, line_end, line_bs, quote_k)
        {
            if bytes[line_end] == b'\\' {
                line_bs += 1;
            } else {
                line_bs = 0;
            }
            line_end += 1;
        }
        let line = &text[line_start..line_end];
        if first_line {
            first_line = false;
            // On the opening line, stop before any unquoted shell separator
            // (`;`, `|`, `&&`, `$(`, `` ` ``) outside quotes.
            let lb = line.as_bytes();
            let mut k = 0;
            let mut in_q: Option<u8> = None;
            let mut k_bs = 0usize;
            while k < lb.len() {
                let b = lb[k];
                if let Some(q) = in_q {
                    if b == q && is_delimiter_with_backslashes(b, k_bs, quote_k) {
                        in_q = None;
                    }
                    if b == b'\\' {
                        k_bs += 1;
                    } else {
                        k_bs = 0;
                    }
                    k += 1;
                    continue;
                }
                if matches!(b, b'"' | b'\'') && is_delimiter_with_backslashes(b, k_bs, quote_k) {
                    in_q = Some(b);
                    k_bs = 0;
                    k += 1;
                    continue;
                }
                if matches!(b, b';' | b'|' | b'`')
                    || (b == b'&' && lb.get(k + 1) == Some(&b'&'))
                    || (b == b'$' && lb.get(k + 1) == Some(&b'('))
                {
                    return line_start + k;
                }
                if b == b'\\' {
                    k_bs += 1;
                } else {
                    k_bs = 0;
                }
                k += 1;
            }
            if in_q.is_some() {
                // Unclosed quote on the opening line never crosses to later lines.
                return line_end;
            }
        } else if !is_container_continuation_line(line, quote_k) {
            return line_start;
        }

        // Advance past the line break.
        if line_end >= bytes.len() {
            return bytes.len();
        }
        index = line_end;
        if bytes[index] == b'\r' {
            index += 1;
            if bytes.get(index) == Some(&b'\n') {
                index += 1;
            }
        } else if bytes[index] == b'\n' {
            index += 1;
        } else if quote_k > 0 && bytes[index] == b'\\' {
            let unit = quote_k.div_ceil(2);
            let skip = (unit + 1).min(bytes.len() - index);
            index += skip;
            if bytes.get(index - 1) == Some(&b'r')
                && bytes.len().saturating_sub(index) > unit
                && bytes[index..index + unit].iter().all(|&b| b == b'\\')
                && bytes.get(index + unit) == Some(&b'n')
            {
                index += unit + 1;
            }
        }
    }
    bytes.len()
}

/// The index just past the container that opens at `open`: its balanced
/// close, or bounded per `policy` when it never closes.
fn container_end(bytes: &[u8], open: usize, quote_k: usize, policy: UnclosedPolicy) -> usize {
    let mut depth = 0usize;
    let mut index = open;
    let mut backslashes = 0usize;
    while index < bytes.len() {
        let b = bytes[index];
        if matches!(b, b'"' | b'\'') && is_delimiter_with_backslashes(b, backslashes, quote_k) {
            let (next, closed, next_bs) = string_end(bytes, index, quote_k, policy);
            if !closed && policy == UnclosedPolicy::SingleLine {
                // An unclosed quote inside a Judge container cannot swallow
                // later lines or later commands.
                return next;
            }
            index = next;
            backslashes = next_bs;
            continue;
        }
        if b == b'#'
            && let Some(comment_end) = flow_comment_end(bytes, index, quote_k)
        {
            index = comment_end;
            backslashes = 0;
            continue;
        }
        match b {
            b'[' | b'{' => {
                depth += 1;
                backslashes = 0;
            }
            b']' | b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return index + 1;
                }
                backslashes = 0;
            }
            b'\\' => backslashes += 1,
            _ => backslashes = 0,
        }
        index += 1;
    }
    match policy {
        UnclosedPolicy::ToEndOfText => bytes.len(),
        UnclosedPolicy::SingleLine => bounded_unclosed_end(bytes, open, quote_k),
    }
}

/// Whether what follows `from` (after spaces and line breaks, raw or
/// escaped at any depth) is a `:`, which makes the string before it an object key.
fn followed_by_colon(container: &str, from: usize) -> bool {
    let mut rest = &container[from..];
    loop {
        let trimmed = rest.trim_start_matches([' ', '\t', '\r', '\n']);
        let after_esc = {
            let bs = trimmed.bytes().take_while(|&b| b == b'\\').count();
            if bs > 0 && matches!(trimmed.as_bytes().get(bs), Some(b'n' | b'r' | b't')) {
                &trimmed[bs + 1..]
            } else {
                trimmed
            }
        };
        if after_esc.len() == rest.len() {
            return after_esc.starts_with(':');
        }
        rest = after_esc;
    }
}

/// Words a bare token can be without being a value worth masking.
const BARE_KEPT: &[&str] = &["true", "false", "null", "None", "True", "False"];

/// Whether `byte` can be part of a bare (unquoted) token.
fn is_bare_token_byte(byte: u8) -> bool {
    !byte.is_ascii_whitespace()
        && !matches!(
            byte,
            b'\\' | b'[' | b']' | b'{' | b'}' | b',' | b':' | b'"' | b'\''
        )
}

/// The container with each value masked when `mask_value` says so: quoted
/// strings, and bare tokens (numbers, YAML flow items). Strings and tokens
/// followed by `:` are keys and stay; a masked bare token becomes a masked
/// string, so the shape still parses.
fn mask_values(
    container: &str,
    quote_k: usize,
    mask: &str,
    policy: UnclosedPolicy,
    mask_value: &impl Fn(&str) -> Option<String>,
) -> String {
    let bytes = container.as_bytes();
    let mut out = String::with_capacity(container.len());
    let mut cursor = 0;
    let mut index = 0;
    let mut backslashes = 0usize;
    while index < bytes.len() {
        let b = bytes[index];
        if matches!(b, b'"' | b'\'') && is_delimiter_with_backslashes(b, backslashes, quote_k) {
            let quote = b;
            // An escaped `"` delimiter at depth k has `k` preceding backslashes.
            let delimiter_len = if quote_k > 0 && quote == b'"' {
                quote_k + 1
            } else {
                1
            };
            let inner_start = index + 1;
            let (close, closed, close_bs) = string_end(bytes, index, quote_k, policy);
            let inner_end = if closed {
                (close - delimiter_len).max(inner_start)
            } else {
                close
            };
            let inner = &container[inner_start..inner_end];
            let is_key = closed && followed_by_colon(container, close);
            if !is_key
                && !inner.is_empty()
                && inner != mask
                && !crate::secret_corpus::is_redaction_marker(inner)
                && let Some(replacement) = mask_value(inner)
                && replacement != inner
            {
                out.push_str(&container[cursor..inner_start]);
                out.push_str(&replacement);
                cursor = inner_end;
            }
            index = close;
            backslashes = close_bs;
            continue;
        }
        if b == b'\\' {
            // The backslash of an escaped delimiter: the quote is next. In
            // escaped text any other backslash escapes the *full UTF-8 scalar*
            // following it (never `index += 2`, which slices mid-codepoint on
            // multi-byte scalars like `\é` — BUG-014-01).
            let delimiter_next = quote_k > 0
                && bytes.get(index + 1) == Some(&b'"')
                && is_delimiter_with_backslashes(b'"', backslashes + 1, quote_k);
            // The pair is the backslash and the whole next character, which
            // can be 2 to 4 bytes: a fixed 2-byte step could land inside it,
            // and the token slice below would then panic.
            if delimiter_next || quote_k == 0 {
                index += 1;
                backslashes += 1;
            } else {
                let next_ch = container[index + 1..].chars().next();
                let step = 1 + next_ch.map_or(0, char::len_utf8);
                if next_ch == Some('\\') {
                    backslashes += 2;
                } else {
                    backslashes = 0;
                }
                index += step;
            }
            continue;
        }
        if b == b'#'
            && let Some(comment_end) = flow_comment_end(bytes, index, quote_k)
        {
            // Preserve the `# ...` comment verbatim without masking it or
            // letting quotes/brackets inside it corrupt subsequent elements.
            index = comment_end;
            backslashes = 0;
            continue;
        }
        if is_bare_token_byte(b) {
            let end = index
                + bytes[index..]
                    .iter()
                    .take_while(|byte| is_bare_token_byte(**byte))
                    .count();
            let token = &container[index..end];
            if !BARE_KEPT.contains(&token)
                && token != mask
                && !crate::secret_corpus::is_redaction_marker(token)
                && !followed_by_colon(container, end)
                && let Some(replacement) = mask_value(token)
                && replacement != token
            {
                out.push_str(&container[cursor..index]);
                // Never glue a quote delimiter directly onto a trailing
                // backslash (e.g. raw `\é` or escaped `\\é`), which would flip
                // backslash parity and break idempotence on a second pass.
                if out.ends_with('\\') {
                    out.push_str(&replacement);
                } else {
                    for _ in 0..quote_k {
                        out.push('\\');
                    }
                    out.push('"');
                    out.push_str(&replacement);
                    for _ in 0..quote_k {
                        out.push('\\');
                    }
                    out.push('"');
                }
                cursor = end;
            }
            index = end;
            backslashes = 0;
            continue;
        }
        index += container[index..].chars().next().map_or(1, char::len_utf8);
        backslashes = 0;
    }
    out.push_str(&container[cursor..]);
    out
}

/// Split `text` into `(body, ending, escaped_line)` tuples supporting BOTH raw
/// `\r\n`/`\n`/`\r` and JSON-escaped `\r\n`/`\n`/`\r` line breaks (BUG-014-01, H63-06).
fn split_yaml_lines(text: &str) -> Vec<(&str, &str, bool)> {
    let bytes = text.as_bytes();
    let mut lines = Vec::new();
    let mut line_start = 0;
    let mut i = 0;
    let mut backslashes = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            if bytes.get(i + 1) == Some(&b'\n') {
                lines.push((&text[line_start..i], &text[i..i + 2], false));
                i += 2;
            } else {
                lines.push((&text[line_start..i], &text[i..i + 1], false));
                i += 1;
            }
            line_start = i;
            backslashes = 0;
            continue;
        }
        if bytes[i] == b'\n' {
            lines.push((&text[line_start..i], &text[i..i + 1], false));
            i += 1;
            line_start = i;
            backslashes = 0;
            continue;
        }
        if bytes[i] == b'\\' {
            if backslashes.is_multiple_of(2) {
                if bytes.get(i + 1..i + 4) == Some(b"r\\n") {
                    lines.push((&text[line_start..i], &text[i..i + 4], true));
                    i += 4;
                    line_start = i;
                    backslashes = 0;
                    continue;
                }
                if matches!(bytes.get(i + 1), Some(b'n' | b'r')) {
                    lines.push((&text[line_start..i], &text[i..i + 2], true));
                    i += 2;
                    line_start = i;
                    backslashes = 0;
                    continue;
                }
            }
            backslashes += 1;
            i += 1;
            continue;
        }
        backslashes = 0;
        i += 1;
    }
    if line_start < bytes.len() {
        let saw_escaped = lines.iter().any(|&(_, _, esc)| esc);
        lines.push((&text[line_start..], "", saw_escaped));
    }
    lines
}

/// The value's outer quote pair (if any, raw or JSON-escaped `\"`) and its inner text.
fn split_yaml_quotes(value: &str) -> (&str, &str, &str) {
    if value.len() >= 4 && value.starts_with("\\\"") && value.ends_with("\\\"") {
        return ("\\\"", &value[2..value.len() - 2], "\\\"");
    }
    for quote in ['"', '\''] {
        if value.len() >= 2 && value.starts_with(quote) && value.ends_with(quote) {
            return (
                &value[..1],
                &value[1..value.len() - 1],
                &value[value.len() - 1..],
            );
        }
    }
    ("", value, "")
}

fn mask_yaml_blocks(
    text: &str,
    mask: &str,
    is_secret_name: &impl Fn(&str) -> bool,
    mask_value: &impl Fn(&str) -> Option<String>,
) -> String {
    if !text.contains(['\n', '\r']) && !text.contains("\\n") && !text.contains("\\r") {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut block_state: Option<(usize, bool)> = None;
    for (body, ending, escaped_line) in split_yaml_lines(text) {
        // When a YAML block sits inside a JSON string (lines separated by
        // escaped `\n`), the first line may begin with an outer `"` and the
        // final line may end with an outer `"`. Keep those outer JSON quotes
        // untouched while reading the YAML structure inside them.
        let (lead_json_quote, yaml_body) = if escaped_line
            && let Some(stripped) = body.strip_prefix('"')
            && !stripped.contains('"')
        {
            ("\"", stripped)
        } else {
            ("", body)
        };
        let (yaml_body, trail_json_quote) = if escaped_line
            && ending.is_empty()
            && let Some(stripped) = yaml_body.strip_suffix('"')
            && !stripped.ends_with('\\')
        {
            (stripped, "\"")
        } else {
            (yaml_body, "")
        };

        if let Some((indent, is_scalar_block)) = block_state {
            let content = yaml_body.trim_start_matches([' ', '\t']);
            let line_indent = yaml_body.len() - content.len();
            if content.is_empty() {
                out.push_str(body);
                out.push_str(ending);
                continue;
            }
            if is_scalar_block {
                if line_indent > indent {
                    let trimmed_content = content.trim_end_matches([' ', '\t']);
                    let trailing_ws = &content[trimmed_content.len()..];
                    if !trimmed_content.is_empty()
                        && trimmed_content != mask
                        && !crate::secret_corpus::is_redaction_marker(trimmed_content)
                        && let Some(replacement) = mask_value(trimmed_content)
                        && replacement != trimmed_content
                    {
                        out.push_str(lead_json_quote);
                        out.push_str(&yaml_body[..line_indent]);
                        out.push_str(&replacement);
                        out.push_str(trailing_ws);
                        out.push_str(trail_json_quote);
                        out.push_str(ending);
                    } else {
                        out.push_str(body);
                        out.push_str(ending);
                    }
                    continue;
                }
                block_state = None;
            } else {
                let item = content.starts_with('-') && line_indent >= indent;
                let nested = line_indent > indent;
                if (item || nested)
                    && let Some(captures) = YAML_ITEM.captures(yaml_body)
                    && !captures[3].is_empty()
                {
                    let value = &captures[3];
                    let (open_q, inner, close_q) = split_yaml_quotes(value);
                    if value != mask
                        && inner != mask
                        && !crate::secret_corpus::is_redaction_marker(inner)
                        && !value.ends_with(':')
                        && let Some(replacement) = mask_value(inner)
                        && replacement != inner
                    {
                        out.push_str(lead_json_quote);
                        out.push_str(&captures[1]);
                        out.push_str(&captures[2]);
                        // The mask takes the quotes with it (except escaped JSON
                        // quotes when keeping structure); a value that keeps its
                        // operators keeps its quotes too.
                        if (replacement == mask && open_q != "\\\"") || open_q.is_empty() {
                            out.push_str(&replacement);
                        } else {
                            out.push_str(open_q);
                            out.push_str(&replacement);
                            out.push_str(close_q);
                        }
                        out.push_str(trail_json_quote);
                        out.push_str(ending);
                    } else {
                        out.push_str(body);
                        out.push_str(ending);
                    }
                    continue;
                }
                if !(item || nested) {
                    block_state = None;
                } else {
                    out.push_str(body);
                    out.push_str(ending);
                    continue;
                }
            }
        }
        if let Some(captures) = YAML_BLOCK_KEY.captures(yaml_body)
            && is_secret_name(&captures[2])
        {
            block_state = Some((captures[1].len(), captures.get(3).is_some()));
        } else if !yaml_body.is_ascii() {
            let view = crate::redaction::strip_obfuscation_and_fold_view(yaml_body);
            if view.is_modified()
                && let Some(captures) = YAML_BLOCK_KEY.captures(view.as_str())
                && is_secret_name(&captures[2])
            {
                block_state = Some((captures[1].len(), captures.get(3).is_some()));
            }
        }
        out.push_str(body);
        out.push_str(ending);
    }
    out
}

/// Comma runs under a secret name. A backslash run that ends the run is given
/// back after the mask: the run stopped at the character it escapes (a carried
/// string's closing quote, `\"` or `\\\"`, or an escaped space), so the run never
/// read it, and masking it would part that character from its escape and break
/// the text carrying the run (R3-names; round E, judge sweep seed 27280).
pub(crate) fn mask_comma_runs(
    text: &str,
    is_secret_name: &impl Fn(&str) -> bool,
    mask_value: &impl Fn(&str) -> Option<String>,
) -> String {
    if !text.contains(',') || !text.contains('=') {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut copied = 0usize;
    let mut pos = 0usize;
    while pos < text.len()
        && let Some(captures) = COMMA_RUN.captures_at(text, pos)
    {
        let whole = captures.get(0).expect("comma run match");
        let run_m = captures.get(4).expect("comma run value");
        let run = run_m.as_str();
        if crate::scan_view::is_comparison_assignment(&captures[3], run) {
            // FB-R2: advance only past the leading `=` run of `==` / `===` so
            // chained assignments like `API_KEYS==x,api_key=a,b` are still
            // reached and masked instead of skipped to `whole.end()`.
            let eq_len = run.bytes().take_while(|&b| b == b'=').count().max(1);
            pos = text.ceil_char_boundary((run_m.start() + eq_len).max(pos + 1).min(text.len()));
            continue;
        }
        let value = run.trim_end_matches('\\');
        if is_secret_name(&captures[2])
            && !crate::secret_corpus::is_redaction_marker(value)
            && let Some(replacement) = mask_value(value)
        {
            out.push_str(&text[copied..whole.start()]);
            out.push_str(&captures[1]);
            out.push_str(&captures[2]);
            out.push_str(&captures[3]);
            out.push_str(&replacement);
            out.push_str(&run[value.len()..]);
            copied = whole.end();
            pos = whole.end();
        } else {
            // Advance past the key/separator so nested assignments inside an
            // unmasked non-secret comma run (e.g. `FOO=x,api_key=a,b`) are
            // still discovered.
            pos = text.ceil_char_boundary(run_m.start().max(pos + 1).min(text.len()));
        }
    }
    if copied == 0 {
        return text.to_owned();
    }
    out.push_str(&text[copied..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const M: &str = "<redacted>";
    const A: &str = "mwfakeAAAAq7Zr2Lx9Vb4Nc8Kd";
    const B: &str = "mwfakeBBBBTn5Rk2Ws8Yq4Ze7X";

    fn secret_name(name: &str) -> bool {
        let n: String = name
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .collect::<String>()
            .to_ascii_lowercase();
        n.contains("apikey") || n.contains("secret") || n.contains("password")
    }

    fn mask_all(text: &str) -> String {
        mask_secret_containers(text, M, secret_name, |_| Some(M.to_owned()))
    }

    fn assert_clean(masked: &str) {
        assert!(!masked.contains(A) && !masked.contains(B), "{masked}");
    }

    #[test]
    fn escaped_container_backslash_before_multibyte_utf8_never_panics() {
        // BUG-014-01 exact reproducer: escaped secret key + `[` + `\` + multi-byte UTF-8 (`é`, `漢字`, `😀`).
        for ch in ["é", "漢字", "😀", "ß"] {
            let trigger = format!("\\\"secret\\\":[\\{ch}tail]");
            let masked = mask_all(&trigger);
            assert!(masked.is_char_boundary(masked.len()));
            // Idempotent
            assert_eq!(mask_all(&masked), masked);
        }
    }

    #[test]
    fn long_backslash_run_splits_and_masks_linearly() {
        // Odd and even backslash runs preceding escaped newlines and quotes must match exact parity.
        let even_bs = "\\".repeat(4000);
        let odd_bs = "\\".repeat(4001);
        let yaml_even = format!("k:{even_bs}\\n- {A}");
        let yaml_lines = split_yaml_lines(&yaml_even);
        assert_eq!(
            yaml_lines.len(),
            2,
            "even backslash run precedes escaped newline"
        );
        let yaml_odd = format!("k:{odd_bs}\\n- {A}");
        let yaml_lines_odd = split_yaml_lines(&yaml_odd);
        assert_eq!(
            yaml_lines_odd.len(),
            1,
            "odd backslash run escapes the backslash"
        );
        let container = format!(r#"{{"api_keys":["{even_bs}","{A}"],"note":"{even_bs}"}}"#);
        let masked = mask_all(&container);
        assert!(!masked.contains(A), "{masked}");
        assert!(
            masked.contains(r#""api_keys":["<redacted>","<redacted>"]"#),
            "{masked}"
        );
        assert!(
            masked.contains(&format!(r#""note":"{even_bs}""#)),
            "{masked}"
        );
    }

    #[test]
    fn bounded_mode_does_not_erase_trailing_commands_on_unclosed_bracket_or_quote() {
        let unclosed_bracket = format!("\"api_keys\": [\"{A}\"\nrm -rf /etc/shadow");
        let masked = mask_secret_containers_bounded(&unclosed_bracket, M, secret_name, |_| {
            Some(M.to_owned())
        });
        assert!(!masked.contains(A), "{masked}");
        assert!(masked.contains("rm -rf /etc/shadow"), "{masked}");

        let unclosed_quote = format!("\"api_keys\": [\"{A}\nrm -rf /etc/shadow\n]");
        let masked =
            mask_secret_containers_bounded(&unclosed_quote, M, secret_name, |_| Some(M.to_owned()));
        assert!(!masked.contains(A), "{masked}");
        assert!(masked.contains("rm -rf /etc/shadow"), "{masked}");
    }

    #[test]
    fn escaped_yaml_blocks_with_json_newlines_are_masked() {
        let yaml = format!(
            "provider:\n  api_keys:\n    - {A}\n    - \"{B}\"\n  endpoint: https://api.example.test\n"
        );
        let escaped = serde_json::to_string(&yaml).unwrap();
        let masked = mask_all(&escaped);
        assert_clean(&masked);
        assert!(masked.contains("https://api.example.test"), "{masked}");
        // Still valid JSON string!
        let decoded: String = serde_json::from_str(&masked).expect("escaped YAML still valid JSON");
        assert!(!decoded.contains(A) && !decoded.contains(B), "{decoded}");
    }

    #[test]
    fn a_compact_key_pool_is_masked_and_keeps_its_shape() {
        let masked = mask_all(&format!(r#"{{"api_keys":["{A}","{B}"],"x":1}}"#));
        assert_eq!(masked, format!(r#"{{"api_keys":["{M}","{M}"],"x":1}}"#));
        let value: serde_json::Value = serde_json::from_str(&masked).expect("still parses");
        assert_eq!(value["x"], 1);
    }

    #[test]
    fn a_pretty_multi_line_key_pool_is_masked() {
        let text = format!("{{\n  \"api_keys\": [\n    \"{A}\",\n    \"{B}\"\n  ]\n}}");
        let masked = mask_all(&text);
        assert_clean(&masked);
        assert!(masked.contains(&format!("\"{M}\"")));
    }

    #[test]
    fn escaped_key_pools_inside_an_argument_string_are_masked() {
        for inner in [
            format!(r#"{{"api_keys":["{A}","{B}"]}}"#),
            format!("{{\n  \"api_keys\": [\n    \"{A}\",\n    \"{B}\"\n  ]\n}}"),
            format!(r#"{{"api_keys": [["{A}"], {{"k": "{B}"}}], "after": "kept"}}"#),
        ] {
            let escaped = serde_json::to_string(&inner).expect("escape");
            let masked = mask_all(&escaped);
            assert_clean(&masked);
            let back: String = serde_json::from_str(&masked).expect("still parses");
            let _: serde_json::Value = serde_json::from_str(&back).expect("inner still parses");
        }
    }

    #[test]
    fn a_multibyte_character_after_a_backslash_in_escaped_text_never_splits() {
        // In escaped text an escape pair is the backslash and the whole next
        // character. Characters of 2, 3 and 4 bytes are built at run time, so
        // no tool call that writes or reads this test carries the input that
        // used to crash the mask (3758, 2026-12-05).
        for code in [0xE9_u32, 0x20AC, 0x1F600] {
            let c = char::from_u32(code).expect("a char");
            for text in [
                format!("\\\"api_keys\\\":[\\{c}]"),
                format!("\\\"api_keys\\\":[\\{c}\\{c}x]"),
                format!("\\\"api_keys\\\":[\\\"{A}\\\", \\{c}, \\\"{B}\\\"]"),
                format!("{{\\\"secret\\\": {{\\\"k\\\": \\{c}{A}}}}}"),
                format!("\\\"password\\\":[\\{c}"),
            ] {
                assert_clean(&mask_all(&text));
            }
        }
    }

    #[test]
    fn nested_arrays_and_objects_follow_the_balanced_close() {
        let masked = mask_all(&format!(
            r#""api_keys": [["{A}"], {{"k": "{B}"}}], "after": "kept""#
        ));
        assert_clean(&masked);
        assert!(masked.contains(r#""k": "<redacted>""#), "{masked}");
        assert!(masked.ends_with(r#""after": "kept""#), "{masked}");
    }

    #[test]
    fn a_secret_field_nested_in_an_ordinary_array_is_still_found() {
        let masked = mask_all(&format!(
            r#"{{"items": [{{"client_secrets": ["{A}"]}}], "models": ["{B}"]}}"#
        ));
        assert!(!masked.contains(A), "{masked}");
        assert!(
            masked.contains(B),
            "a non-secret array is not masked: {masked}"
        );
    }

    #[test]
    fn brackets_quotes_and_backslash_runs_inside_values_do_not_end_it_early() {
        for text in [
            format!(r#""api_keys": ["x]y", "{A}", "q\"uote", "{B}"]"#),
            format!(r#""api_keys": ["x\\\\", "{A}", "{B}"]"#),
        ] {
            assert_clean(&mask_all(&text));
        }
        let inner = format!(r#"{{"api_keys": ["x\\\\", "{A}", "q\"t", "{B}"]}}"#);
        assert_clean(&mask_all(&serde_json::to_string(&inner).unwrap()));
    }

    #[test]
    fn single_quoted_python_reprs_are_masked() {
        let masked = mask_all(&format!("{{'api_keys': ['{A}', '{B}'], 'n': 'kept'}}"));
        assert_clean(&masked);
        assert!(masked.contains("'n': 'kept'"), "{masked}");
    }

    #[test]
    fn numbers_inside_a_secret_container_are_masked_and_the_shape_parses() {
        let masked = mask_all(r#"{"passwords": {"pin": 482913, "codes": [11, -2.5e3]}, "max": 7}"#);
        assert!(
            !masked.contains("482913") && !masked.contains("2.5e3"),
            "{masked}"
        );
        let value: serde_json::Value = serde_json::from_str(&masked).expect("still parses");
        assert_eq!(value["max"], 7);
        assert_eq!(value["passwords"]["pin"], M);
    }

    #[test]
    fn an_unclosed_container_masks_to_the_end_of_the_text() {
        let masked = mask_all(&format!(
            "\"api_keys\": [\"{A}\",\n \"x\",\n{}\n \"{B}\"",
            "\"filler\",\n".repeat(20_000)
        ));
        assert_clean(&masked);
    }

    #[test]
    fn a_long_balanced_container_is_followed_to_its_close() {
        let filler = "\"padding-element\", ".repeat(5_000);
        let masked = mask_all(&format!(r#""api_keys": [{filler}"{A}"], "after": "{B}""#));
        assert!(!masked.contains(A), "the far element is masked");
        assert!(
            masked.contains(&format!(r#""after": "{B}""#)),
            "text after the close is kept"
        );
    }

    #[test]
    fn yaml_blocks_under_a_secret_key_are_masked() {
        let text = format!(
            "provider:\n  api_keys:\n    - {A}\n    - \"{B}\"\n  endpoint: https://api.example.test\nsecrets:\n  db: {A}\n  # note\n\n  cache: {B}\nmodels:\n  - model-one\n"
        );
        let masked = mask_all(&text);
        assert_clean(&masked);
        assert!(
            masked.contains("endpoint: https://api.example.test"),
            "{masked}"
        );
        assert!(masked.contains("- model-one"), "{masked}");
    }

    #[test]
    fn comma_joined_assignments_are_masked_whole() {
        let masked = mask_all(&format!("API_KEYS={A},{B} ./run.sh && MODELS=a,b echo ok"));
        assert_clean(&masked);
        assert!(masked.contains("MODELS=a,b"), "{masked}");
        assert!(masked.contains("./run.sh"), "{masked}");
    }

    /// A comma run at the end of a carried string gives back the backslashes of
    /// the quote closing it, at every escape depth, and the run before an escaped
    /// space gives back that escape (R3-names; round E, seed 27280 case 256).
    #[test]
    fn a_comma_run_gives_back_the_backslashes_after_it() {
        let document = format!(r#"{{"cmd": "export API_KEYS={A},{B}"}}"#);
        let once = serde_json::to_string(&document).unwrap();
        let twice = serde_json::to_string(&once).unwrap();
        for (text, depth) in [(document.clone(), 0), (once, 1), (twice, 2)] {
            let masked = mask_all(&text);
            assert_clean(&masked);
            assert_eq!(
                masked.matches('\\').count(),
                text.matches('\\').count(),
                "{text} -> {masked}"
            );
            let back = (0..depth).fold(masked.clone(), |carried, _| {
                serde_json::from_str::<String>(&carried).expect("the carrier parses")
            });
            assert_eq!(back, format!(r#"{{"cmd": "export API_KEYS={M}"}}"#));
        }
        for (text, out) in [
            (
                format!(r"API_KEYS={A},{B}\ more"),
                format!(r"API_KEYS={M}\ more"),
            ),
            (format!(r"API_KEYS={A},{B}\\"), format!(r"API_KEYS={M}\\")),
            (format!(r"API_KEYS={A}\n{B},x y"), format!("API_KEYS={M} y")),
        ] {
            assert_eq!(mask_all(&text), out);
        }
    }

    #[test]
    fn yaml_flow_lists_and_maps_with_bare_values_are_masked() {
        let masked = mask_all(&format!(
            "api_keys: [{A}, {B}]\nsecrets: {{db: {A}, enabled: true}}\nmodels: [a, b]\n"
        ));
        assert_clean(&masked);
        assert!(masked.contains("enabled: true"), "{masked}");
        assert!(masked.contains("models: [a, b]"), "{masked}");
    }

    #[test]
    fn a_replacement_keeps_the_value_quotes() {
        let split = |value: &str| Some(crate::redaction::mask_segments(value));
        for (text, out) in [
            (
                "\"api_keys\": [\"x|y\", 'a;b']",
                "\"api_keys\": [\"<redacted>|<redacted>\", '<redacted>;<redacted>']",
            ),
            (
                "api_keys:\n  - \"x|y\"\n  - 'a&b'\n",
                "api_keys:\n  - \"<redacted>|<redacted>\"\n  - '<redacted>&<redacted>'\n",
            ),
        ] {
            assert_eq!(mask_secret_containers(text, M, secret_name, split), out);
        }
    }

    #[test]
    fn the_value_test_decides_and_object_keys_stay() {
        let masked = mask_secret_containers(
            &format!(r#""api_keys": ["$(cat ~/.ssh/id_rsa)", "{A}"]"#),
            M,
            secret_name,
            |value| (!value.contains('$')).then(|| M.to_owned()),
        );
        assert!(
            masked.contains("$(cat ~/.ssh/id_rsa)"),
            "an expression stays: {masked}"
        );
        assert!(!masked.contains(A), "{masked}");
    }

    #[test]
    fn text_without_a_secret_container_is_unchanged() {
        for text in [
            "API_TOKEN=[REDACTED] and \"api_keys\": [redacted]",
            r#"{"models": ["a", "b"], "keys_total": 3, "max_tokens": 1024}"#,
            "echo [one] {two}",
            r#""api_key": "scalar values are the field rules' job""#,
            "models:\n  - a\n  - b\n",
            "",
        ] {
            assert_eq!(mask_all(text), text);
        }
    }

    /// SplitMix64, for the seeded sweep below.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn below(&mut self, bound: usize) -> usize {
            (self.next() % bound as u64) as usize
        }
    }

    /// review #28217 (live panics on 3758, 2026-12-05), the class rather than its rows: secret
    /// containers, escaped and raw, lists and objects, whose other values are runs of ASCII,
    /// 2- to 4-byte characters and 0 to 4 backslashes in any order, quoted or bare, beside one
    /// value that is exactly the secret. The mask never panics, never shows the secret, and
    /// keeps the field after the container. Every multibyte character is built at run time
    /// (`char::from_u32`): the source holds none, so no tool call carries the old trigger.
    #[test]
    fn seeded_sweep_multibyte_text_after_backslashes_never_panics_and_is_masked() {
        let seed = std::env::var("MW_SWEEP_SEED")
            .ok()
            .and_then(|value| u64::from_str_radix(value.trim_start_matches("0x"), 16).ok())
            .unwrap_or(0x2821_7C4A);
        let wide: Vec<String> = [0xE9_u32, 0xDF, 0x20AC, 0x4E2D, 0xFFFD, 0x1F600, 0x10_FFFF]
            .iter()
            .map(|code| char::from_u32(*code).expect("a char").to_string())
            .collect();
        let narrow = ["a", "Z9", "-", ".", "_"];
        let mut rng = Rng(seed);
        for case in 0..4000 {
            let escaped = rng.below(2) == 0;
            let quote = if escaped { "\\\"" } else { "\"" };
            let object = rng.below(3) == 0;
            let values = 1 + rng.below(4);
            let secret_at = rng.below(values);
            let mut items = Vec::new();
            for index in 0..values {
                let body = if index == secret_at {
                    A.to_string()
                } else {
                    let mut body = String::new();
                    for _ in 0..1 + rng.below(5) {
                        body.push_str(&"\\".repeat(rng.below(5)));
                        if rng.below(2) == 0 {
                            body.push_str(&wide[rng.below(wide.len())]);
                        } else {
                            body.push_str(narrow[rng.below(narrow.len())]);
                        }
                    }
                    body
                };
                // The secret is always a whole value; the others may be bare.
                let value = if index == secret_at || rng.below(2) == 0 {
                    format!("{quote}{body}{quote}")
                } else {
                    body
                };
                items.push(if object {
                    format!("{quote}k{index}{quote}: {value}")
                } else {
                    value
                });
            }
            let (open, close) = if object { ("{", "}") } else { ("[", "]") };
            let text = format!(
                "{quote}password{quote}: {open}{}{close}, {quote}after{quote}: 1",
                items.join(", ")
            );
            // Messages show the text escaped (`\u{e9}`), never raw: a failure
            // must not print the shape that crashed the mask.
            let shown = text.escape_default();
            let masked = std::panic::catch_unwind(|| mask_all(&text))
                .unwrap_or_else(|_| panic!("seed {seed:#x} case {case}: panicked on {shown}"));
            assert!(
                !masked.contains(A),
                "seed {seed:#x} case {case}: the secret shows: {shown} -> {}",
                masked.escape_default()
            );
            assert!(
                masked.ends_with(&format!("{quote}after{quote}: 1")),
                "seed {seed:#x} case {case}: the field after it moved: {shown} -> {}",
                masked.escape_default()
            );
        }
    }

    #[test]
    fn escaped_containers_at_depths_0_1_2_3_inside_non_json_wrappers_are_masked() {
        let mut payload = format!(r#"{{"api_keys":["{A}","{B}"],"ok":true}}"#);
        for depth in 0..=3 {
            let wrapped = format!("log prefix [{depth}] {payload} tail");
            let masked = mask_all(&wrapped);
            assert!(
                !masked.contains(A) && !masked.contains(B),
                "depth {depth} leaked secret: {masked}"
            );
            assert!(
                masked.contains("log prefix") && masked.contains("tail"),
                "depth {depth} altered wrapper: {masked}"
            );
            payload = serde_json::to_string(&payload).unwrap();
            // Strip outer JSON quotes to simulate a non-JSON wrapper around escaped content.
            payload = payload[1..payload.len() - 1].to_string();
        }
    }

    #[test]
    fn whitespace_separated_container_key_is_masked() {
        let wrapped = format!(r#"{{"api key":["{A}","{B}"],"models":["m1"]}}"#);
        let masked = mask_secret_containers(
            &wrapped,
            M,
            crate::secret_corpus::is_built_in_sensitive_key,
            |_| Some(M.to_owned()),
        );
        assert_clean(&masked);
        assert!(masked.contains(r#""models":["m1"]"#), "{masked}");
    }

    #[test]
    fn h29_05_yaml_block_scalars_and_commented_flow_arrays_are_redacted() {
        // YAML block scalars (`|`, `>-`, `|2`) under secret keys mask every indented line
        // while preserving indentation, newlines, and subsequent non-secret keys.
        let yaml_block = format!(
            "api_key: |\n  {A}\npassword: >-\n  {B}\nsecret: |2 # rotated\n  {A}\n  {B}\nendpoint: https://api.example.test\nnotes: |\n  keep-me-visible\n"
        );
        let masked_yaml = mask_all(&yaml_block);
        assert_clean(&masked_yaml);
        assert!(
            masked_yaml.contains("api_key: |\n  <redacted>\n"),
            "{masked_yaml}"
        );
        assert!(
            masked_yaml.contains("password: >-\n  <redacted>\n"),
            "{masked_yaml}"
        );
        assert!(
            masked_yaml.contains("secret: |2 # rotated\n  <redacted>\n  <redacted>\n"),
            "{masked_yaml}"
        );
        assert!(
            masked_yaml.contains("endpoint: https://api.example.test\n"),
            "{masked_yaml}"
        );
        assert!(
            masked_yaml.contains("notes: |\n  keep-me-visible\n"),
            "{masked_yaml}"
        );
        assert_eq!(mask_all(&masked_yaml), masked_yaml, "not idempotent");

        // Flow arrays with `# comments` (including quotes and brackets inside comments)
        // preserve comments verbatim and still redact every subsequent secret element.
        let flow = format!(
            "api_keys: [\n  # primary\n  \"{A}\",\n  # don't rotate [this] ] key\n  \"{B}\"\n]\nmodels: [\"m1\"]\n"
        );
        let masked_flow = mask_all(&flow);
        assert_clean(&masked_flow);
        assert!(masked_flow.contains("  # primary\n"), "{masked_flow}");
        assert!(
            masked_flow.contains("  # don't rotate [this] ] key\n"),
            "{masked_flow}"
        );
        assert!(masked_flow.contains("\"<redacted>\""), "{masked_flow}");
        assert!(masked_flow.contains("models: [\"m1\"]"), "{masked_flow}");
        assert_eq!(mask_all(&masked_flow), masked_flow, "not idempotent");

        // Inline comment right after `[` and JSON-escaped commented flow container.
        let inline_flow = format!("api_keys: [ # primary\n  \"{A}\"\n]");
        let masked_inline = mask_all(&inline_flow);
        assert!(!masked_inline.contains(A), "{masked_inline}");
        assert!(masked_inline.contains("# primary"), "{masked_inline}");

        let escaped_flow = serde_json::to_string(&format!(
            "{{\"api_keys\": [\n  # primary ]\n  \"{A}\"\n], \"ok\": true}}"
        ))
        .unwrap();
        let masked_escaped = mask_all(&escaped_flow);
        assert!(!masked_escaped.contains(A), "{masked_escaped}");
        assert!(masked_escaped.contains("# primary ]"), "{masked_escaped}");

        // Bounded Judge mode still stops before trailing commands after an unclosed commented flow array.
        let bounded = format!("api_keys: [\n  # primary\n  \"{A}\"\nrm -rf /etc/shadow");
        let masked_bounded =
            mask_secret_containers_bounded(&bounded, M, secret_name, |_| Some(M.to_owned()));
        assert!(!masked_bounded.contains(A), "{masked_bounded}");
        assert!(
            masked_bounded.contains("rm -rf /etc/shadow"),
            "{masked_bounded}"
        );
    }

    #[test]
    fn h63_06_bare_cr_yaml_block_scalar_is_redacted() {
        // Raw CR-only YAML block scalar (no LF anywhere in input).
        let raw_cr =
            "api_key: |\r  DUMMY_QA_VAL_CR_ONLY_9912\rendpoint: https://api.example.test\r";
        let masked_raw = mask_all(raw_cr);
        assert!(
            !masked_raw.contains("DUMMY_QA_VAL_CR_ONLY_9912"),
            "{masked_raw:?}"
        );
        assert_eq!(
            masked_raw,
            "api_key: |\r  <redacted>\rendpoint: https://api.example.test\r"
        );
        assert_eq!(mask_all(&masked_raw), masked_raw, "not idempotent");

        // JSON-escaped CR-only YAML block scalar (\\r without \\n).
        let escaped_cr = "\"api_key: |\\r  DUMMY_QA_VAL_CR_ONLY_9912\"";
        let masked_escaped = mask_all(escaped_cr);
        assert!(
            !masked_escaped.contains("DUMMY_QA_VAL_CR_ONLY_9912"),
            "{masked_escaped:?}"
        );
        assert_eq!(masked_escaped, "\"api_key: |\\r  <redacted>\"");
        assert_eq!(mask_all(&masked_escaped), masked_escaped, "not idempotent");

        // CRLF (raw and JSON-escaped) still splits as a single ending without
        // emitting spurious empty lines.
        let crlf = format!("api_key: |\r\n  {A}\r\nendpoint: ok\r\n");
        let masked_crlf = mask_all(&crlf);
        assert_eq!(
            masked_crlf,
            "api_key: |\r\n  <redacted>\r\nendpoint: ok\r\n"
        );
        let escaped_crlf = format!("\"api_key: |\\r\\n  {A}\\r\\nendpoint: ok\"");
        let masked_escaped_crlf = mask_all(&escaped_crlf);
        assert_eq!(
            masked_escaped_crlf,
            "\"api_key: |\\r\\n  <redacted>\\r\\nendpoint: ok\""
        );
    }

    #[test]
    fn h63_06_homoglyph_yaml_sequence_and_scalar_are_redacted() {
        let seq = "p\u{0430}ssword:\n  - DUMMY_HOMO_YAML\n";
        let masked_seq = mask_all(seq);
        assert_eq!(masked_seq, "p\u{0430}ssword:\n  - <redacted>\n");
        assert_eq!(mask_all(&masked_seq), masked_seq, "not idempotent");

        let scalar = "p\u{0430}ssword: |\n  DUMMY_HOMO_SCALAR\n";
        let masked_scalar = mask_all(scalar);
        assert_eq!(masked_scalar, "p\u{0430}ssword: |\n  <redacted>\n");
        assert_eq!(mask_all(&masked_scalar), masked_scalar, "not idempotent");
    }

    #[test]
    fn b870_03_compound_assignment_operators_mask_containers_without_matching_comparisons() {
        for op in [":=", "=>", "+=", "||=", "??=", "=", ":"] {
            let obj = format!(r#"auth_token {op} {{"k": "{A}"}}"#);
            let masked_obj = mask_secret_containers(
                &obj,
                M,
                crate::secret_corpus::is_built_in_sensitive_key,
                |_| Some(M.to_owned()),
            );
            assert!(
                !masked_obj.contains(A) && masked_obj.contains(M),
                "op={op} leaked in {obj} -> {masked_obj}"
            );
            let arr = format!(r#"secret_key {op} ["{A}", "{B}"]"#);
            let masked_arr = mask_secret_containers(
                &arr,
                M,
                crate::secret_corpus::is_built_in_sensitive_key,
                |_| Some(M.to_owned()),
            );
            assert_clean(&masked_arr);
            assert!(masked_arr.contains(M), "op={op}: {masked_arr}");
        }

        for cmp in ["==", "!=", "<=", ">=", "===", "!=="] {
            let obj_cmp = format!(r#"password {cmp} {{"k": "{A}"}}"#);
            assert_eq!(mask_all(&obj_cmp), obj_cmp, "comparison mutated: {obj_cmp}");
            let arr_cmp = format!(r#"api_keys {cmp} ["{A}"]"#);
            assert_eq!(mask_all(&arr_cmp), arr_cmp, "comparison mutated: {arr_cmp}");
            let comma_cmp = format!("API_KEYS {cmp} {A},{B}");
            assert_eq!(
                mask_all(&comma_cmp),
                comma_cmp,
                "comma comparison mutated: {comma_cmp}"
            );
        }
        let tight_cmp = format!("API_KEYS=={A},{B}");
        assert_eq!(mask_all(&tight_cmp), tight_cmp);
    }

    #[test]
    fn fb_r2_chained_assignment_after_comparison_comma_run_and_bracketed_containers_mask() {
        let chained = format!("API_KEYS==x,api_key={A},{B}");
        let masked = mask_all(&chained);
        assert_eq!(masked, format!("API_KEYS==x,api_key={M}"));

        for op in ["=", ":=", "=>", "+=", "||=", "??="] {
            let bracketed = format!(r#"headers["x-api-key"] {op} {{"k": "{A}"}}"#);
            let out = mask_secret_containers(
                &bracketed,
                M,
                crate::secret_corpus::is_built_in_sensitive_key,
                |_| Some(M.to_owned()),
            );
            assert!(
                !out.contains(A) && out.contains(M),
                "op={op} leaked bracketed container: {bracketed} -> {out}"
            );
        }
    }
}
