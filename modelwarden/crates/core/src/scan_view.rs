//! Shared, policy-parameterized scan views for secret and key classification.
//!
//! A view borrows clean input whenever possible. When normalization changes
//! the input, every output byte retains its original UTF-8 byte span. NFKC is
//! intentionally handled as a string transformation: one compatibility
//! character can expand to several ASCII bytes.

use std::borrow::Cow;

use serde::de::DeserializeSeed;
use unicode_normalization::UnicodeNormalization;

use crate::secret_corpus::{
    ansi_csi_or_osc_len, c1_escape_len, fold_confusable_ascii, is_zero_width,
};

/// Shared structural limits for JSON scan walkers. A walker that trips one of
/// these limits must fail closed; it must not silently return a partial scan.
pub const MAX_JSON_SCAN_DEPTH: usize = 64;
pub const MAX_JSON_SCAN_NODES: usize = 4096;
/// Maximum recursion depth for embedded JSON strings decoded inside
/// `redaction::redact_node`, matching `serde_json`'s recursion bound so
/// F1-A depth-bound subtree masking (`depth > 64`) can preserve valid outer
/// JSON while still rejecting duplicate keys, wide node bombs, and >128-deep
/// nesting.
pub const MAX_EMBEDDED_JSON_PARSE_DEPTH: usize = 128;

/// Non-capturing assignment-operator fragment shared by redaction regexes.
/// Longest operators come first. Capture closures reject a single `=` when
/// the following byte is also `=`; hand-written parsers use
/// [`assignment_operator_len`], which rejects `==` directly.
#[macro_export]
macro_rules! mw_assignment_operator_regex {
    () => {
        r"(?::=|=>|\+=|\|\|=|\?\?=|=|:)"
    };
}

/// Length of an assignment operator at the end of `prefix`, or `None` for a
/// comparison/other suffix. This is the hand-written-parser counterpart of
/// [`mw_assignment_operator_regex!`].
pub fn assignment_operator_len(prefix: &str) -> Option<usize> {
    for operator in [":=", "=>", "+=", "||=", "??="] {
        if prefix.ends_with(operator) {
            return Some(operator.len());
        }
    }
    if prefix.ends_with("==") {
        return None;
    }
    if prefix.ends_with('=') || prefix.ends_with(':') {
        return Some(1);
    }
    None
}

/// Whether a regex capture represents comparison `==` rather than an
/// assignment. `prefix` includes the key/operator and `raw_value` starts just
/// after that prefix. Only literal adjacent `==` (with no whitespace between
/// the `=` characters) is a comparison; multi-character assignment operators
/// (`:=`, `=>`, `+=`, `||=`, `??=`) are exempt.
pub fn is_comparison_assignment(prefix: &str, raw_value: &str) -> bool {
    let multi_operator = [":=", "=>", "+=", "||=", "??="]
        .iter()
        .any(|candidate| prefix.ends_with(candidate));
    !multi_operator && prefix.ends_with('=') && raw_value.starts_with('=')
}

/// Shannon entropy in bits per byte over `bytes`.
fn shannon_entropy_bits(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &count in &counts {
        if count > 0 {
            let p = f64::from(count) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Whether the RHS value of a `==` / `===` comparison looks like a real secret
/// token or high-entropy credential rather than a benign sentinel/identifier
/// (`benign_v4`, `expected`, `hunter2`, `fixture-v`, `mw-fake-a`).
pub fn is_comparison_secret_value(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || crate::secret_corpus::is_redaction_marker(trimmed)
        || crate::secret_corpus::looks_like_path_or_url(trimmed)
        || trimmed.chars().any(char::is_whitespace)
    {
        return false;
    }
    // Never swallow a chained assignment (`token=synSecret`) as a single
    // comparison literal; callers advance past `==` so the chained assignment
    // is matched and masked cleanly on its own.
    if let Some(eq_idx) = trimmed.find('=') {
        let rest = &trimmed[eq_idx..];
        if !rest.bytes().all(|b| b == b'=') {
            return false;
        }
    }
    if crate::secret_corpus::contains_canonical_secret(trimmed)
        || crate::secret_corpus::PASSWORD_HASH_RE.is_match(trimmed)
    {
        return true;
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() < 12 {
        return false;
    }
    let mut has_upper = false;
    let mut has_lower = false;
    let mut has_digit = false;
    let mut has_strong_symbol = false;
    let mut digit_count = 0usize;
    let mut hex_only = true;
    for &b in bytes {
        if b.is_ascii_uppercase() {
            has_upper = true;
            if !matches!(b, b'A'..=b'F') {
                hex_only = false;
            }
        } else if b.is_ascii_lowercase() {
            has_lower = true;
            if !matches!(b, b'a'..=b'f') {
                hex_only = false;
            }
        } else if b.is_ascii_digit() {
            has_digit = true;
            digit_count += 1;
        } else {
            hex_only = false;
            if !matches!(b, b'_' | b'-') {
                has_strong_symbol = true;
            }
        }
    }
    let entropy = shannon_entropy_bits(bytes);
    if hex_only && bytes.len() >= 24 && has_digit && (has_lower || has_upper) && entropy >= 3.0 {
        return true;
    }
    let alnum_classes = usize::from(has_upper) + usize::from(has_lower) + usize::from(has_digit);
    let total_classes = alnum_classes + usize::from(has_strong_symbol);
    if has_strong_symbol && total_classes >= 3 && entropy >= 3.1 {
        return true;
    }
    // Require >= 24 chars for pure-alphanumeric high-entropy tokens so shorter
    // synthetic comparison sentinels (e.g. 19-char `synP000A...`) stay intact
    // while 24+ char random API keys / bearer tokens are still masked.
    if bytes.len() >= 24 && alnum_classes == 3 && entropy >= 3.5 {
        return true;
    }
    if bytes.len() >= 28
        && has_digit
        && digit_count >= 6
        && (has_lower || has_upper)
        && entropy >= 3.5
    {
        return true;
    }
    false
}

/// Locate the single comparison RHS value span starting at or after `after_eq`
/// (immediately following `==` / `===` in `text`), skipping horizontal
/// whitespace. Returns `(value_start, value_end)` covering a quoted literal
/// (`"..."`, `'...'`, `\"...\"`) or a single bare token on the same line.
pub fn comparison_rhs_value_span(text: &str, after_eq: usize) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut start = after_eq;
    while start < bytes.len() && matches!(bytes[start], b' ' | b'\t') {
        start += 1;
    }
    if start >= bytes.len() || matches!(bytes[start], b'\r' | b'\n') {
        return None;
    }
    if bytes[start] == b'\\' && bytes.get(start + 1) == Some(&b'"') {
        let mut i = start + 2;
        while i < bytes.len() {
            if matches!(bytes[i], b'\r' | b'\n') {
                return None;
            }
            if bytes[i] == b'\\' && bytes.get(i + 1) == Some(&b'"') {
                return Some((start, i + 2));
            }
            i += 1;
        }
        return None;
    }
    if bytes[start] == b'"' {
        let mut i = start + 1;
        let mut escaped = false;
        while i < bytes.len() {
            let b = bytes[i];
            if matches!(b, b'\r' | b'\n') {
                return None;
            }
            if b == b'"' && !escaped {
                return Some((start, i + 1));
            }
            escaped = !escaped && b == b'\\';
            i += 1;
        }
        return None;
    }
    if bytes[start] == b'\'' {
        let mut i = start + 1;
        while i < bytes.len() {
            let b = bytes[i];
            if matches!(b, b'\r' | b'\n') {
                return None;
            }
            if b == b'\'' {
                return Some((start, i + 1));
            }
            i += 1;
        }
        return None;
    }
    let mut end = start;
    while end < bytes.len() {
        let b = bytes[end];
        if b.is_ascii_whitespace()
            || matches!(
                b,
                b';' | b'&'
                    | b'|'
                    | b'<'
                    | b'>'
                    | b'"'
                    | b'\''
                    | b','
                    | b'['
                    | b']'
                    | b'{'
                    | b'}'
                    | b')'
            )
        {
            break;
        }
        end += 1;
    }
    (end > start).then_some((start, end))
}

/// Compatibility behavior for an invalid span. The three legacy view types
/// differed here; keeping it in the policy avoids changing their contracts
/// while they share the transformation pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidSpanBehavior {
    /// Return the supplied span, including for a mapped view.
    Identity,
    /// Return `(0, 0)` only when a mapped view receives an invalid span.
    ZeroIfMapped,
    /// Always return `(0, 0)` for an invalid span.
    ZeroAlways,
}

/// Transformations applied by [`ScanView`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanViewPolicy {
    pub strip_nul: bool,
    pub strip_vt_ff: bool,
    pub strip_backspace: bool,
    pub apply_backspace: bool,
    pub strip_ansi: bool,
    pub strip_c1_sequences: bool,
    pub strip_invisibles: bool,
    pub strip_combining: bool,
    pub strip_nbsp: bool,
    pub strip_del_bel: bool,
    pub strip_bare_cr: bool,
    pub fold_fullwidth: bool,
    pub fold_confusables: bool,
    pub fold_nfkc: bool,
    pub fold_unicode_spaces: bool,
    pub invalid_span: InvalidSpanBehavior,
}

impl ScanViewPolicy {
    /// Canonical secret-corpus view: strip controls/invisibles and fold all
    /// shared compatibility classes.
    pub const CLEAN: Self = Self {
        strip_nul: true,
        strip_vt_ff: true,
        strip_backspace: true,
        apply_backspace: false,
        strip_ansi: true,
        strip_c1_sequences: true,
        strip_invisibles: true,
        strip_combining: false,
        strip_nbsp: true,
        strip_del_bel: true,
        strip_bare_cr: false,
        fold_fullwidth: true,
        fold_confusables: true,
        fold_nfkc: true,
        fold_unicode_spaces: true,
        invalid_span: InvalidSpanBehavior::ZeroIfMapped,
    };

    /// Redaction's obfuscation view. Combining marks are stripped, confusables
    /// are folded, and invalid spans retain their identity behavior.
    pub const OBFUSCATION: Self = Self {
        strip_combining: true,
        fold_confusables: true,
        invalid_span: InvalidSpanBehavior::Identity,
        ..Self::CLEAN
    };

    /// Hook-outcome view. Vertical tab/form feed were historically retained;
    /// newline handling is supplied by the outcome adapter itself.
    pub const OUTCOME: Self = Self {
        strip_vt_ff: false,
        strip_combining: true,
        fold_confusables: false,
        invalid_span: InvalidSpanBehavior::ZeroAlways,
        ..Self::OBFUSCATION
    };
}

/// A normalized view with exact original-offset mapping.
pub struct ScanView<'a> {
    pub text: Cow<'a, str>,
    byte_starts: Option<Vec<usize>>,
    byte_ends: Option<Vec<usize>>,
    invalid_span: InvalidSpanBehavior,
}

impl<'a> ScanView<'a> {
    /// Build the canonical clean view.
    pub fn new(input: &'a str) -> Self {
        Self::with_policy(input, ScanViewPolicy::CLEAN)
    }

    /// Build a view using an explicit policy.
    pub fn with_policy(input: &'a str, policy: ScanViewPolicy) -> Self {
        let bytes = input.as_bytes();
        let has_ctrl = bytes.iter().any(|&b| {
            (b == 0 && policy.strip_nul)
                || (matches!(b, 0x0b | 0x0c) && policy.strip_vt_ff)
                || (b == 0x08 && policy.strip_backspace)
                || (matches!(b, 0x07 | 0x7f) && policy.strip_del_bel)
                || (b == 0x1b && policy.strip_ansi)
                || (b == b'\r' && policy.strip_bare_cr)
        });
        // NFKC needs to inspect every non-ASCII scalar. The slow path still
        // returns a borrowed Cow when no scalar actually changes.
        let has_non_ascii = !input.is_ascii()
            && (policy.strip_c1_sequences
                || policy.strip_invisibles
                || policy.strip_combining
                || policy.strip_nbsp
                || policy.fold_fullwidth
                || policy.fold_confusables
                || policy.fold_nfkc
                || policy.fold_unicode_spaces);
        if !has_ctrl && !has_non_ascii {
            return Self::borrowed(input, policy.invalid_span);
        }

        let mut cleaned = String::with_capacity(input.len());
        let mut byte_starts = Vec::with_capacity(input.len());
        let mut byte_ends = Vec::with_capacity(input.len());
        let mut modified = false;
        let mut idx = 0usize;
        while idx < bytes.len() {
            let b = bytes[idx];
            if b == 0 && policy.strip_nul {
                modified = true;
                idx += 1;
                continue;
            }
            if matches!(b, 0x0b | 0x0c) && policy.strip_vt_ff {
                modified = true;
                idx += 1;
                continue;
            }
            if matches!(b, 0x07 | 0x7f) && policy.strip_del_bel {
                modified = true;
                idx += 1;
                continue;
            }
            if b == 0x08 && policy.strip_backspace {
                modified = true;
                if policy.apply_backspace
                    && let Some(removed) = cleaned.pop()
                {
                    let drop_len = removed.len_utf8();
                    byte_starts.truncate(byte_starts.len().saturating_sub(drop_len));
                    byte_ends.truncate(byte_ends.len().saturating_sub(drop_len));
                }
                idx += 1;
                continue;
            }
            if b == b'\r' && policy.strip_bare_cr && bytes.get(idx + 1) != Some(&b'\n') {
                modified = true;
                idx += 1;
                continue;
            }
            if b == 0x1b
                && policy.strip_ansi
                && let Some(esc_len) = ansi_csi_or_osc_len(bytes, idx)
            {
                modified = true;
                idx += esc_len;
                continue;
            }
            if policy.strip_c1_sequences
                && let Some(c1_len) = c1_escape_len(input, idx)
            {
                modified = true;
                idx += c1_len;
                continue;
            }

            let ch = input[idx..].chars().next().expect("idx < input.len()");
            let len = ch.len_utf8();
            if policy.strip_invisibles && is_zero_width(ch) {
                modified = true;
                idx += len;
                continue;
            }
            if policy.strip_combining && is_combining_mark(ch) {
                modified = true;
                idx += len;
                continue;
            }
            if policy.strip_nbsp && ch == '\u{00A0}' {
                modified = true;
                idx += len;
                continue;
            }

            let end = idx + len;
            if let Some(folded) = folded_char(ch, &policy) {
                modified = true;
                cleaned.push_str(&folded);
                for _ in 0..folded.len() {
                    byte_starts.push(idx);
                    byte_ends.push(end);
                }
            } else {
                cleaned.push(ch);
                for _ in 0..len {
                    byte_starts.push(idx);
                    byte_ends.push(end);
                }
            }
            idx = end;
        }

        if !modified {
            return Self::borrowed(input, policy.invalid_span);
        }
        Self {
            text: Cow::Owned(cleaned),
            byte_starts: Some(byte_starts),
            byte_ends: Some(byte_ends),
            invalid_span: policy.invalid_span,
        }
    }

    fn borrowed(input: &'a str, invalid_span: InvalidSpanBehavior) -> Self {
        Self {
            text: Cow::Borrowed(input),
            byte_starts: None,
            byte_ends: None,
            invalid_span,
        }
    }

    #[inline]
    pub fn as_str(&self) -> &str {
        self.text.as_ref()
    }

    #[inline]
    pub fn is_modified(&self) -> bool {
        self.byte_starts.is_some()
    }

    /// Map a byte span in the normalized text back to the original input.
    #[inline]
    pub fn orig_span(&self, start: usize, end: usize) -> (usize, usize) {
        let valid = start < end
            && self.byte_starts.as_ref().is_none_or(|v| end <= v.len())
            && self.byte_ends.as_ref().is_none_or(|v| end <= v.len());
        if !valid {
            return match self.invalid_span {
                InvalidSpanBehavior::Identity => (start, end),
                InvalidSpanBehavior::ZeroIfMapped if self.byte_starts.is_none() => (start, end),
                InvalidSpanBehavior::ZeroIfMapped | InvalidSpanBehavior::ZeroAlways => (0, 0),
            };
        }
        match (&self.byte_starts, &self.byte_ends) {
            (Some(starts), Some(ends)) => (starts[start], ends[end - 1]),
            _ => (start, end),
        }
    }

    /// Consume a modified view into owned text and per-byte original spans.
    /// Unmapped views receive identity maps, which makes adapter composition
    /// straightforward without exposing the mapping representation.
    pub fn into_owned_parts(self) -> (String, Vec<usize>, Vec<usize>) {
        let len = self.text.len();
        let starts = self
            .byte_starts
            .unwrap_or_else(|| (0..len).collect::<Vec<_>>());
        let ends = self
            .byte_ends
            .unwrap_or_else(|| (1..=len).collect::<Vec<_>>());
        (self.text.into_owned(), starts, ends)
    }
}

/// Total original-byte budget for reversed RLO views built from one input.
pub const MAX_RLO_TOTAL_BYTES: usize = 262_144;

/// Reversed scan view built from cleaned lines/segments containing bidi RLO
/// (`U+202E`), mapping matched byte spans back to original UTF-8 boundaries.
pub struct ReversedRloView {
    pub text: String,
    byte_starts: Vec<usize>,
    byte_ends: Vec<usize>,
}

impl ReversedRloView {
    #[inline]
    pub fn orig_span(&self, start: usize, end: usize) -> (usize, usize) {
        if start >= end || end > self.byte_ends.len() {
            return (0, 0);
        }
        let a = self.byte_starts[end - 1];
        let b = self.byte_ends[start];
        (a.min(b), a.max(b))
    }
}

/// RLO views plus an explicit exhaustion flag. Callers must mask or block when
/// `bounds_exceeded` is set; iterating only `views` would silently skip the
/// unprocessed tail.
pub struct ReversedRloViews {
    pub views: Vec<ReversedRloView>,
    pub bounds_exceeded: bool,
}

fn reverse_cleaned_slice(input: &str, base_offset: usize) -> Option<ReversedRloView> {
    let view = ScanView::with_policy(input, ScanViewPolicy::OBFUSCATION);
    let clean = view.as_str();
    if clean.is_empty() {
        return None;
    }
    let mut text = String::with_capacity(clean.len());
    let mut byte_starts = Vec::with_capacity(clean.len());
    let mut byte_ends = Vec::with_capacity(clean.len());
    for (cs, ch) in clean.char_indices().rev() {
        let ce = cs + ch.len_utf8();
        let (os, oe) = view.orig_span(cs, ce);
        let os = os + base_offset;
        let oe = oe + base_offset;
        text.push(ch);
        for _ in 0..ch.len_utf8() {
            byte_starts.push(os);
            byte_ends.push(oe);
        }
    }
    Some(ReversedRloView {
        text,
        byte_starts,
        byte_ends,
    })
}

/// Bidi RTL override/embedding/isolate controls handled by reversed scan views.
pub const RTL_BIDI_CONTROLS: [char; 3] = ['\u{202E}', '\u{202B}', '\u{2067}'];

/// Build reversed cleaned views for lines containing `U+202E` (RLO),
/// `U+202B` (RLE), or `U+2067` (RLI), plus disjoint sub-segments bounded by
/// `U+202C` (PDF), `U+2069` (PDI), another RTL control, or EOL. Every budget
/// rejection is reported.
pub fn build_reversed_rlo_views(input: &str) -> ReversedRloViews {
    if !input.contains(RTL_BIDI_CONTROLS) {
        return ReversedRloViews {
            views: Vec::new(),
            bounds_exceeded: false,
        };
    }
    let mut views = Vec::new();
    let mut budget = MAX_RLO_TOTAL_BYTES;
    let mut bounds_exceeded = false;
    let mut line_start = 0usize;
    let bytes = input.as_bytes();
    while line_start < bytes.len() {
        let mut line_end = line_start;
        while line_end < bytes.len() && !matches!(bytes[line_end], b'\r' | b'\n') {
            line_end += 1;
        }
        let line = &input[line_start..line_end];
        if line.contains(RTL_BIDI_CONTROLS) {
            if line.len() <= budget {
                if let Some(full) = reverse_cleaned_slice(line, line_start) {
                    budget = budget.saturating_sub(line.len());
                    views.push(full);
                }
            } else {
                bounds_exceeded = true;
            }
            let mut seg_cursor = 0usize;
            while let Some(rel) = line[seg_cursor..].find(RTL_BIDI_CONTROLS) {
                let ctrl_ch = line[seg_cursor + rel..]
                    .chars()
                    .next()
                    .expect("matched rtl bidi control");
                let rlo_end = seg_cursor + rel + ctrl_ch.len_utf8();
                let tail = &line[rlo_end..];
                let seg_len = tail
                    .find(['\u{202C}', '\u{2069}', '\u{202E}', '\u{202B}', '\u{2067}'])
                    .unwrap_or(tail.len());
                let seg_end = rlo_end + seg_len;
                let seg = &line[rlo_end..seg_end];
                let duplicate_full = seg_cursor == 0 && rel == 0 && seg_end == line.len();
                if !seg.is_empty() && !duplicate_full {
                    if seg.len() <= budget {
                        if let Some(rev_seg) = reverse_cleaned_slice(seg, line_start + rlo_end) {
                            budget = budget.saturating_sub(seg.len());
                            views.push(rev_seg);
                        }
                    } else {
                        bounds_exceeded = true;
                    }
                }
                seg_cursor = seg_end;
            }
        }
        let mut next = line_end;
        while next < bytes.len() && matches!(bytes[next], b'\r' | b'\n') {
            next += 1;
        }
        line_start = next;
    }
    ReversedRloViews {
        views,
        bounds_exceeded,
    }
}

/// Unicode combining marks stripped by the redaction/outcome policies.
#[inline]
pub fn is_combining_mark(c: char) -> bool {
    matches!(
        c,
        '\u{0300}'..='\u{036F}'
            | '\u{1AB0}'..='\u{1AFF}'
            | '\u{1DC0}'..='\u{1DFF}'
            | '\u{20D0}'..='\u{20FF}'
            | '\u{FE20}'..='\u{FE2F}'
    )
}

/// Spaces which must become ASCII space, never disappear.
#[inline]
pub fn is_folded_unicode_space(c: char) -> bool {
    matches!(
        c,
        '\u{1680}' | '\u{2000}'..='\u{200A}' | '\u{202F}' | '\u{205F}'
    )
}

/// Fullwidth ASCII and ideographic-space folding shared with legacy callers.
#[inline]
pub fn fold_fullwidth(c: char) -> Option<char> {
    match c {
        '\u{FF01}'..='\u{FF5E}' => char::from_u32(c as u32 - 0xFEE0),
        '\u{3000}' => Some(' '),
        _ if is_folded_unicode_space(c) => Some(' '),
        _ => None,
    }
}

/// Whether NFKC changes this scalar. This is used by fast prechecks; the view
/// itself uses the complete string returned by `folded_char`.
pub fn needs_nfkc_fold(c: char) -> bool {
    if c.is_ascii() {
        return false;
    }
    let original = c.to_string();
    let folded: String = original.nfkc().collect();
    folded != original
}

/// Simple character folding for legacy character-at-a-time callers. Use
/// [`fold_scan_char`] when NFKC expansion must be preserved.
#[inline]
pub fn fold_simple_char(c: char) -> char {
    fold_fullwidth(c).unwrap_or_else(|| fold_confusable_ascii(c))
}

/// Fold one scalar, including multi-scalar NFKC expansions.
pub fn fold_scan_char(c: char) -> String {
    folded_char(c, &ScanViewPolicy::CLEAN).unwrap_or_else(|| c.to_string())
}

/// Fold an entire string through [`ScanViewPolicy::CLEAN`]'s scalar fold
/// rules, borrowing `input` with zero allocations whenever it is pure ASCII or
/// no scalar changes.
#[inline]
pub fn fold_scan_str(input: &str) -> Cow<'_, str> {
    if input.is_ascii() {
        return Cow::Borrowed(input);
    }
    let mut out = String::with_capacity(input.len());
    let mut modified = false;
    for ch in input.chars() {
        if let Some(folded) = folded_char(ch, &ScanViewPolicy::CLEAN) {
            modified = true;
            out.push_str(&folded);
        } else {
            out.push(ch);
        }
    }
    if modified {
        Cow::Owned(out)
    } else {
        Cow::Borrowed(input)
    }
}

fn folded_char(c: char, policy: &ScanViewPolicy) -> Option<String> {
    if policy.fold_fullwidth
        && let Some(folded) = fold_fullwidth(c)
    {
        return Some(folded.to_string());
    }
    if policy.fold_unicode_spaces && is_folded_unicode_space(c) {
        return Some(" ".to_owned());
    }
    if policy.fold_confusables {
        let folded = fold_confusable_ascii(c);
        if folded != c {
            return Some(folded.to_string());
        }
    }
    if policy.fold_nfkc && !c.is_ascii() {
        let original = c.to_string();
        let folded: String = original.nfkc().collect();
        if folded != original {
            return Some(folded);
        }
    }
    None
}

/// Sort, validate, and union original-byte spans before replacement. Invalid
/// UTF-8 boundaries are discarded rather than allowed to panic a redactor.
/// Strict overlaps coalesce; adjacent spans remain distinct, preserving the
/// existing core/outcome golden behavior.
pub fn union_byte_spans(text: &str, spans: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    union_byte_spans_with_policy(text, spans, false)
}

/// DLP-compatible variant which also coalesces adjacent spans.
pub fn union_byte_spans_inclusive(text: &str, spans: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    union_byte_spans_with_policy(text, spans, true)
}

fn union_byte_spans_with_policy(
    text: &str,
    mut spans: Vec<(usize, usize)>,
    merge_adjacent: bool,
) -> Vec<(usize, usize)> {
    spans.retain(|&(start, end)| {
        start < end
            && end <= text.len()
            && text.is_char_boundary(start)
            && text.is_char_boundary(end)
    });
    spans.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(spans.len());
    for (start, end) in spans {
        match merged.last_mut() {
            Some((_, last_end)) if start < *last_end || (merge_adjacent && start == *last_end) => {
                *last_end = (*last_end).max(end);
            }
            _ => merged.push((start, end)),
        }
    }
    merged
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonParseError {
    Invalid,
    DuplicateKey,
    BoundsExceeded,
}

/// Parse JSON while rejecting duplicate object keys at every depth and
/// enforcing [`MAX_JSON_SCAN_DEPTH`] and [`MAX_JSON_SCAN_NODES`]. The standard
/// `Value` deserializer silently keeps the last duplicate and walks unbounded
/// node counts, which is unsafe when the original raw span is subsequently
/// emitted or scanned.
pub fn parse_json_no_duplicates(input: &str) -> Result<serde_json::Value, JsonParseError> {
    parse_json_no_duplicates_with_depth(input, MAX_JSON_SCAN_DEPTH)
}

/// Variant of [`parse_json_no_duplicates`] with an explicit recursion-depth
/// ceiling while retaining duplicate-key rejection and [`MAX_JSON_SCAN_NODES`].
pub fn parse_json_no_duplicates_with_depth(
    input: &str,
    max_depth: usize,
) -> Result<serde_json::Value, JsonParseError> {
    use serde::de::DeserializeSeed;

    let mut deserializer = serde_json::Deserializer::from_str(input);
    let mut nodes = 0usize;
    let parsed = BoundedNoDuplicateSeed {
        depth: 0,
        max_depth,
        nodes: &mut nodes,
    }
    .deserialize(&mut deserializer)
    .map_err(|error| {
        let message = error.to_string();
        if message.contains("duplicate JSON object key") {
            JsonParseError::DuplicateKey
        } else if message.contains("JSON scan bounds exceeded") {
            JsonParseError::BoundsExceeded
        } else {
            JsonParseError::Invalid
        }
    })?;
    deserializer.end().map_err(|_| JsonParseError::Invalid)?;
    Ok(parsed)
}

struct BoundedNoDuplicateSeed<'a> {
    depth: usize,
    max_depth: usize,
    nodes: &'a mut usize,
}

impl<'de> serde::de::DeserializeSeed<'de> for BoundedNoDuplicateSeed<'_> {
    type Value = serde_json::Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        *self.nodes = self.nodes.saturating_add(1);
        if self.depth > self.max_depth || *self.nodes > MAX_JSON_SCAN_NODES {
            return Err(serde::de::Error::custom("JSON scan bounds exceeded"));
        }

        struct Visitor<'a> {
            depth: usize,
            max_depth: usize,
            nodes: &'a mut usize,
        }

        impl<'de> serde::de::Visitor<'de> for Visitor<'_> {
            type Value = serde_json::Value;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("bounded JSON with no duplicate object keys")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(serde_json::Value::Null)
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(serde_json::Value::Null)
            }

            fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                BoundedNoDuplicateSeed {
                    depth: self.depth,
                    max_depth: self.max_depth,
                    nodes: self.nodes,
                }
                .deserialize(deserializer)
            }

            fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
                Ok(serde_json::Value::Bool(value))
            }

            fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
                Ok(serde_json::Value::Number(value.into()))
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
                Ok(serde_json::Value::Number(value.into()))
            }

            fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                serde_json::Number::from_f64(value)
                    .map(serde_json::Value::Number)
                    .ok_or_else(|| E::custom("non-finite JSON number"))
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
                Ok(serde_json::Value::String(value.to_owned()))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
                Ok(serde_json::Value::String(value))
            }

            fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                if self.depth >= self.max_depth {
                    return Err(serde::de::Error::custom("JSON scan bounds exceeded"));
                }
                let mut values = Vec::new();
                while let Some(value) = sequence.next_element_seed(BoundedNoDuplicateSeed {
                    depth: self.depth + 1,
                    max_depth: self.max_depth,
                    nodes: &mut *self.nodes,
                })? {
                    values.push(value);
                }
                Ok(serde_json::Value::Array(values))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                if self.depth >= self.max_depth {
                    return Err(serde::de::Error::custom("JSON scan bounds exceeded"));
                }
                let mut object = serde_json::Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    if object.contains_key(&key) {
                        return Err(serde::de::Error::custom("duplicate JSON object key"));
                    }
                    let value = map.next_value_seed(BoundedNoDuplicateSeed {
                        depth: self.depth + 1,
                        max_depth: self.max_depth,
                        nodes: &mut *self.nodes,
                    })?;
                    object.insert(key, value);
                }
                Ok(serde_json::Value::Object(object))
            }
        }

        deserializer.deserialize_any(Visitor {
            depth: self.depth,
            max_depth: self.max_depth,
            nodes: self.nodes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fb_r1_comparison_assignment_requires_adjacent_equals() {
        assert!(is_comparison_assignment("password=", "=benign"));
        assert!(is_comparison_assignment("password =", "="));
        assert!(is_comparison_assignment("token=", "==benign"));
        // Whitespace between `=` and `=synSecret` is an assignment to a value
        // starting with `=`, NOT a `==` comparison.
        assert!(!is_comparison_assignment("password = ", "=synSecret"));
        assert!(!is_comparison_assignment("token:\t", "=synSecret"));
        // Compound operators are exempt.
        for op in [":=", "=>", "+=", "||=", "??="] {
            assert!(!is_comparison_assignment(
                &format!("password{op}"),
                "=synSecret"
            ));
        }
    }

    #[test]
    fn v4_h7_comparison_secret_value_distinguishes_secrets_from_benign() {
        for benign in [
            "benign",
            "benign_v4",
            "benign_val",
            "expected",
            "hunter2",
            "mw-fake-a",
            "fixture-v",
            "expected_token_value",
            "EXPECTED_TOKEN_VALUE",
            "expectedTokenValue",
            "synP000A1a2b3c4dQ7m",
            "<redacted>",
            "token=synSecret",
        ] {
            assert!(
                !is_comparison_secret_value(benign),
                "benign comparison sentinel falsely flagged: {benign:?}"
            );
        }
        let sk = concat!("sk-", "proj-", "AbCdEf1234567890");
        let ghp = concat!("ghp_", "1234567890abcdefghij1234567890ab");
        let akia = concat!("AKIA", "IOSFODNN7EXAMPLE");
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456";
        for secret in [
            sk,
            ghp,
            akia,
            jwt,
            "synV4Secret9xK2mP7qL4zR8wN",
            "9f86d081884c7d659a2feaa0c55ad015",
            "P@ssw0rd!2026",
            "dG9rZW4tc2VjcmV0MTIzNA==",
        ] {
            assert!(
                is_comparison_secret_value(secret),
                "real/high-entropy secret missed in comparison: {secret:?}"
            );
        }
    }

    #[test]
    fn pc_l6_obfuscation_folds_confusables_and_reversed_views_cover_rle_and_rli() {
        let folded = ScanView::with_policy("p\u{0430}ssword", ScanViewPolicy::OBFUSCATION);
        assert_eq!(folded.as_str(), "password");

        // RLE (`U+202B`) and RLI (`U+2067`) with PDF (`U+202C`) / PDI (`U+2069`)
        // plus Cyrillic confusable inside the reversed secret.
        for (open, close) in [
            ('\u{202E}', '\u{202C}'),
            ('\u{202B}', '\u{202C}'),
            ('\u{2067}', '\u{2069}'),
        ] {
            let input = format!("note {open}terces=drowss\u{0430}p{close} end");
            let rlo = build_reversed_rlo_views(&input);
            assert!(!rlo.bounds_exceeded);
            assert!(
                rlo.views
                    .iter()
                    .any(|view| view.text.contains("password=secret")),
                "expected reversed confusable-folded view for U+{:04X}, got {:?}",
                open as u32,
                rlo.views
                    .iter()
                    .map(|v| v.text.as_str())
                    .collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn pc_l8_parse_json_no_duplicates_enforces_depth_and_node_bounds() {
        assert_eq!(
            parse_json_no_duplicates(r#"{"a":1,"a":2}"#),
            Err(JsonParseError::DuplicateKey)
        );
        // Depth 64 succeeds; depth 65 trips BoundsExceeded.
        let ok_depth = format!(
            "{}{}",
            "[".repeat(MAX_JSON_SCAN_DEPTH),
            "]".repeat(MAX_JSON_SCAN_DEPTH)
        );
        assert!(parse_json_no_duplicates(&ok_depth).is_ok());
        let too_deep = format!(
            "{}{}",
            "[".repeat(MAX_JSON_SCAN_DEPTH + 1),
            "]".repeat(MAX_JSON_SCAN_DEPTH + 1)
        );
        assert_eq!(
            parse_json_no_duplicates(&too_deep),
            Err(JsonParseError::BoundsExceeded)
        );
        // Root array + MAX_JSON_SCAN_NODES elements = MAX_JSON_SCAN_NODES + 1 nodes -> BoundsExceeded.
        let too_wide = format!("[{}]", vec!["0"; MAX_JSON_SCAN_NODES].join(","));
        assert_eq!(
            parse_json_no_duplicates(&too_wide),
            Err(JsonParseError::BoundsExceeded)
        );
    }
}
