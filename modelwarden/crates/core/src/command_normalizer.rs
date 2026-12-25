//! Shell command normalization for obfuscation-resistant safety matching.
//!
//! The normalizer is intentionally conservative: it preserves the original
//! input, records every transformation, and only decodes base64 payloads when
//! the command explicitly pipes or redirects into `base64 -d`/`--decode`.

use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;

use crate::wrapper_tools::first_command_token_strict;

const MAX_INPUT_BYTES: usize = 64 * 1024;
const MAX_DECODE_DEPTH: usize = 8;
const MAX_DECODED_BYTES: usize = 128 * 1024;
/// U8 (PLAN judge-e2e; S-16 = W-15 = N-1): `eval`s read through, one inside
/// the other (or one after the other: each one's rest holds the next); past
/// this the rest is not read and the command is flagged `MaxDepthReached`,
/// which every heuristic carve-out treats as unproven (fail closed).
const MAX_EVAL_DEPTH: usize = 8;
/// U8 (N-12): `eval`s whose rest is scanned for a `$(… | base64 -d)` payload
/// in one pass; past this the rest are skipped and the command is flagged.
const MAX_EVAL_PAYLOAD_SCANS: usize = 16;
/// U8 (N-12): brace groups examined per pass may cost this many characters per
/// input character (plus a floor); past it the rest is kept as written and the
/// command is flagged.
const BRACE_WORK_PER_CHAR: usize = 4;
const BRACE_WORK_FLOOR: usize = 4096;

const DANGEROUS_TOKENS: &[&str] = &[
    "rm", "curl", "wget", "bash", "chmod", "sudo", "mkfs", "dd", "shred", "fdisk", "read", "eval",
    "exec", "source",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CommandNormalization {
    pub raw: String,
    pub normalized: String,
    pub primary_token: Option<String>,
    pub decoded_variants: Vec<DecodedVariant>,
    pub flags: Vec<NormalizationFlag>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DecodedVariant {
    pub source: String,
    pub decoded: String,
    pub encoding: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum NormalizationFlag {
    ZeroWidthStripped,
    EscapedCharsDecoded,
    Base64Decoded,
    HomoglyphNormalized,
    LeetspeakDetected,
    MaxDepthReached,
    NonUtf8Payload,
}

#[derive(Debug, Clone, Default)]
pub struct CommandNormalizer {
    _private: (),
}

impl CommandNormalizer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn normalize(&self, raw: &str) -> CommandNormalization {
        let mut flags = Vec::new();
        let mut decoded_variants = Vec::new();
        let mut current = cap_to_char_boundary(raw, MAX_INPUT_BYTES).to_string();

        if raw.len() > MAX_INPUT_BYTES {
            push_flag(&mut flags, NormalizationFlag::MaxDepthReached);
        }

        let mut reached_depth = true;
        for _ in 0..MAX_DECODE_DEPTH {
            let before = current.clone();

            current = strip_zero_width(&current, &mut flags);
            if !current.is_ascii() {
                current = current.nfkc().collect::<String>();
            }
            current = decode_escape_sequences(&current, &mut flags);
            current = normalize_base64_contexts(&current, &mut decoded_variants, &mut flags);
            current = expand_brace(&current, &mut flags);
            current = expand_variables(&current, &mut flags);
            current = expand_ifs(&current, &mut flags);
            current = normalize_homoglyphs(&current, &mut flags);
            current = normalize_leetspeak_tokens(&current, &mut flags);
            current = cleanup_spacing(&current);

            if current.len() > MAX_DECODED_BYTES {
                current = cap_to_char_boundary(&current, MAX_DECODED_BYTES).to_string();
                push_flag(&mut flags, NormalizationFlag::MaxDepthReached);
                break;
            }

            if current == before {
                reached_depth = false;
                break;
            }
        }

        if reached_depth {
            let mut extra_flags = Vec::new();
            let mut probe = strip_zero_width(&current, &mut extra_flags);
            if !probe.is_ascii() {
                probe = probe.nfkc().collect::<String>();
            }
            probe = decode_escape_sequences(&probe, &mut extra_flags);
            probe = normalize_base64_contexts(&probe, &mut decoded_variants, &mut extra_flags);
            probe = expand_brace(&probe, &mut extra_flags);
            probe = expand_variables(&probe, &mut extra_flags);
            probe = expand_ifs(&probe, &mut extra_flags);
            probe = normalize_homoglyphs(&probe, &mut extra_flags);
            probe = normalize_leetspeak_tokens(&probe, &mut extra_flags);
            probe = cleanup_spacing(&probe);
            if probe != current || !extra_flags.is_empty() {
                push_flag(&mut flags, NormalizationFlag::MaxDepthReached);
            }
            for flag in extra_flags {
                push_flag(&mut flags, flag);
            }
        }

        normalize_heredoc_and_pipe(&current, &mut decoded_variants, &mut flags, 0);

        let primary_token = decoded_variants
            .iter()
            .filter_map(|variant| first_command_token_strict(&variant.decoded))
            .find(|token| is_dangerous_token(token))
            .or_else(|| first_command_token_strict(&current));

        CommandNormalization {
            raw: raw.to_string(),
            normalized: current,
            primary_token,
            decoded_variants,
            flags,
        }
    }
}

fn push_flag(flags: &mut Vec<NormalizationFlag>, flag: NormalizationFlag) {
    if !flags.contains(&flag) {
        flags.push(flag);
    }
}

fn cap_to_char_boundary(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }

    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    &input[..end]
}

fn strip_zero_width(input: &str, flags: &mut Vec<NormalizationFlag>) -> String {
    if input.is_ascii() {
        return input.to_string();
    }
    let mut changed = false;
    let stripped = input
        .chars()
        .map(|ch| {
            if is_zero_width(ch) {
                changed = true;
                ' '
            } else {
                ch
            }
        })
        .collect();

    if changed {
        push_flag(flags, NormalizationFlag::ZeroWidthStripped);
    }
    stripped
}

fn is_zero_width(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

fn decode_escape_sequences(input: &str, flags: &mut Vec<NormalizationFlag>) -> String {
    let (ansi_decoded, ansi_changed) = decode_ansi_c_quoted(input);
    let (decoded, escape_changed) = decode_backslash_escapes(&ansi_decoded);

    if ansi_changed || escape_changed {
        push_flag(flags, NormalizationFlag::EscapedCharsDecoded);
    }
    decoded
}

fn decode_ansi_c_quoted(input: &str) -> (String, bool) {
    if !input.contains("$'") {
        return (input.to_string(), false);
    }
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::new();
    let mut changed = false;
    let mut i = 0;

    while i < chars.len() {
        if chars[i] == '$'
            && chars.get(i + 1) == Some(&'\'')
            && let Some(end) = find_ansi_quote_end(&chars, i + 2)
        {
            let inner: String = chars[i + 2..end].iter().collect();
            let (decoded, _) = decode_backslash_escapes_mode(&inner, true);
            out.push_str(&decoded);
            changed = true;
            i = end + 1;
            continue;
        }

        out.push(chars[i]);
        i += 1;
    }

    (out, changed)
}

fn find_ansi_quote_end(chars: &[char], start: usize) -> Option<usize> {
    let mut escaped = false;
    for (offset, ch) in chars[start..].iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if *ch == '\\' {
            escaped = true;
            continue;
        }
        if *ch == '\'' {
            return Some(start + offset);
        }
    }
    None
}

fn decode_backslash_escapes(input: &str) -> (String, bool) {
    decode_backslash_escapes_mode(input, false)
}

fn decode_backslash_escapes_mode(input: &str, ansi_c: bool) -> (String, bool) {
    if !input.as_bytes().contains(&b'\\') {
        return (input.to_string(), false);
    }
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::new();
    let mut changed = false;
    let mut i = 0;

    while i < chars.len() {
        if chars[i] != '\\' {
            out.push(chars[i]);
            i += 1;
            continue;
        }

        match chars.get(i + 1).copied() {
            Some('x') if has_hex_chars(&chars, i + 2, 2) => {
                let hex: String = chars[i + 2..i + 4].iter().collect();
                let value = u8::from_str_radix(&hex, 16).expect("validated hex byte");
                out.push(value as char);
                changed = true;
                i += 4;
            }
            Some('x') if has_hex_chars(&chars, i + 2, 1) => {
                let hex: String = chars[i + 2..i + 3].iter().collect();
                let value = u8::from_str_radix(&hex, 16).expect("validated single hex digit");
                out.push(value as char);
                changed = true;
                i += 3;
            }
            Some('U') if has_hex_chars(&chars, i + 2, 8) => {
                let hex: String = chars[i + 2..i + 10].iter().collect();
                let value = u32::from_str_radix(&hex, 16).expect("validated unicode escape");
                if let Some(ch) = char::from_u32(value) {
                    out.push(ch);
                    changed = true;
                    i += 10;
                } else {
                    out.push(chars[i]);
                    i += 1;
                }
            }
            Some('u') if has_hex_chars(&chars, i + 2, 4) => {
                let hex: String = chars[i + 2..i + 6].iter().collect();
                let value = u32::from_str_radix(&hex, 16).expect("validated unicode escape");
                if let Some(ch) = char::from_u32(value) {
                    out.push(ch);
                    changed = true;
                    i += 6;
                } else {
                    out.push(chars[i]);
                    i += 1;
                }
            }
            Some('n') => {
                out.push('\n');
                changed = true;
                i += 2;
            }
            Some('r') => {
                out.push(if ansi_c { '\r' } else { 'r' });
                changed = true;
                i += 2;
            }
            Some('t') => {
                out.push('\t');
                changed = true;
                i += 2;
            }
            Some('\\') => {
                out.push('\\');
                changed = true;
                i += 2;
            }
            Some('\'') => {
                out.push('\'');
                changed = true;
                i += 2;
            }
            Some('"') => {
                out.push('"');
                changed = true;
                i += 2;
            }
            Some(c) if c.is_ascii_digit() && ('0'..='7').contains(&c) => {
                let end = i + 1 + count_octal_digits(&chars, i + 1);
                let octal: String = chars[i + 1..end].iter().collect();
                let value = u32::from_str_radix(&octal, 8).expect("validated octal byte");
                out.push(char::from_u32(value).unwrap_or('\u{FFFD}'));
                changed = true;
                i = end;
            }
            _ => {
                out.push(chars[i]);
                i += 1;
            }
        }
    }

    (out, changed)
}

fn count_octal_digits(chars: &[char], start: usize) -> usize {
    let mut count = 0;
    for i in 0..3.min(chars.len().saturating_sub(start)) {
        if chars[start + i] >= '0' && chars[start + i] <= '7' {
            count += 1;
        } else {
            break;
        }
    }
    count.max(1)
}

fn has_hex_chars(chars: &[char], start: usize, count: usize) -> bool {
    chars.len() >= start + count
        && chars[start..start + count]
            .iter()
            .all(|ch| ch.is_ascii_hexdigit())
}

fn normalize_base64_contexts(
    input: &str,
    decoded_variants: &mut Vec<DecodedVariant>,
    flags: &mut Vec<NormalizationFlag>,
) -> String {
    let candidates = find_base64_candidates(input, flags);

    let mut replacements: Vec<(usize, usize, String)> = Vec::new();

    for candidate in &candidates {
        let decoded_bytes = match candidate.decode_type {
            DecodeType::Base64 => decode_base64(candidate.payload),
            DecodeType::Base32 => decode_base32(candidate.payload),
            DecodeType::Hex => decode_hex(candidate.payload),
        };
        let Ok(decoded_bytes) = decoded_bytes else {
            continue;
        };

        if decoded_bytes.len() > MAX_DECODED_BYTES {
            push_flag(flags, NormalizationFlag::MaxDepthReached);
            continue;
        }

        let Ok(decoded) = String::from_utf8(decoded_bytes) else {
            push_flag(flags, NormalizationFlag::NonUtf8Payload);
            continue;
        };

        let decoded = cleanup_spacing(&decoded);
        if decoded.is_empty() {
            continue;
        }

        let encoding_label = match candidate.decode_type {
            DecodeType::Base64 => "base64",
            DecodeType::Base32 => "base32",
            DecodeType::Hex => "hex",
        };

        let found = decoded_variants.iter().any(|v| v.decoded == decoded);
        if !found {
            push_flag(flags, NormalizationFlag::Base64Decoded);
            decoded_variants.push(DecodedVariant {
                source: candidate.payload.to_string(),
                decoded: decoded.clone(),
                encoding: encoding_label.into(),
            });
        }

        // Resolve the exact matched byte span directly from the subslice into `input`
        // rather than `input.find(...)` so earlier comment occurrences are never rewritten
        // instead of the active payload span (Bug 12).
        let Some((start, end)) = subslice_span(input, candidate.payload) else {
            continue;
        };
        replacements.push((start, end, decoded));
    }

    replacements.sort_by_key(|b| std::cmp::Reverse(b.0));
    suppress_byte_overlaps(&mut replacements);

    let mut result = input.to_string();
    for (start, end, decoded) in replacements {
        result.replace_range(start..end, &decoded);
    }

    result
}

#[derive(Clone, Copy, PartialEq)]
enum DecodeType {
    Base64,
    Base32,
    Hex,
}

#[derive(Clone, Copy)]
struct Base64Candidate<'a> {
    payload: &'a str,
    decode_type: DecodeType,
}

/// Exact byte span `(start, end)` of a `&str` subslice that borrows from `haystack`.
fn subslice_span(haystack: &str, needle: &str) -> Option<(usize, usize)> {
    let base = haystack.as_ptr() as usize;
    let ptr = needle.as_ptr() as usize;
    let start = ptr.checked_sub(base)?;
    let end = start.checked_add(needle.len())?;
    (end <= haystack.len() && haystack.is_char_boundary(start) && haystack.is_char_boundary(end))
        .then_some((start, end))
}

/// Find a substring in the original input starting at or after `from` and return
/// a reference into it, avoiding false matches in earlier comments.
fn find_in_input_from<'a>(input: &'a str, from: usize, needle: &str) -> Option<&'a str> {
    let from = from.min(input.len());
    if !input.is_char_boundary(from) {
        return None;
    }
    let rel = input[from..].find(needle)?;
    let pos = from + rel;
    Some(&input[pos..pos + needle.len()])
}

fn find_base64_candidates<'a>(
    input: &'a str,
    flags: &mut Vec<NormalizationFlag>,
) -> Vec<Base64Candidate<'a>> {
    let tokens = shellish_tokens(input);
    let mut candidates = Vec::new();

    // Flexible echo/printf → base64 detection: walk forward from any echo/printf
    // token, skipping flags (-n, -e) and intermediate pipe commands (cat, head,
    // tee, etc.), to find the | base64 [-d|...] pattern.
    for (idx, token) in tokens.iter().enumerate() {
        let is_echo = *token == "echo";
        let is_printf = *token == "printf";
        if !is_echo && !is_printf {
            continue;
        }
        let payload_start = if is_echo {
            // Skip -n, -e flags
            let mut ps = idx + 1;
            while ps < tokens.len() && tokens[ps].starts_with('-') {
                ps += 1;
            }
            ps
        } else {
            // printf: skip format string (%s, '%s', "%s") or no format
            let fmt_token = tokens.get(idx + 1);
            if fmt_token.is_none_or(|t| {
                let trimmed = t.trim_matches(|c: char| c == '"' || c == '\'');
                trimmed != "%s"
            }) {
                // No %s format — try the next token directly
                idx + 1
            } else {
                idx + 2
            }
        };
        if payload_start >= tokens.len() {
            continue;
        }
        let Some(payload) = clean_payload_token(tokens[payload_start]) else {
            continue;
        };
        // Scan forward through pipe segments looking for | base64 [-d|...]
        // skipping intermediate tools (cat, head, tee, etc.)
        let mut scan = payload_start + 1;
        while scan < tokens.len() {
            if tokens[scan] == "|" {
                let mut next = scan + 1;
                while next < tokens.len() && tokens[next] == "&" {
                    next += 1;
                }
                if tokens.get(next).copied() == Some("base64")
                    && has_decode_flag_at(&tokens, next + 1)
                {
                    candidates.push(Base64Candidate {
                        payload,
                        decode_type: DecodeType::Base64,
                    });
                    break;
                }
                if tokens.get(next).copied() == Some("xxd")
                    && has_xxd_decode_flag(&tokens, next + 1)
                {
                    candidates.push(Base64Candidate {
                        payload,
                        decode_type: DecodeType::Hex,
                    });
                    break;
                }
                if tokens.get(next).copied() == Some("base32")
                    && has_base32_decode_flag(&tokens, next + 1)
                {
                    candidates.push(Base64Candidate {
                        payload,
                        decode_type: DecodeType::Base32,
                    });
                    break;
                }
                // Intermediate tool — keep scanning for the next pipe
                // that leads to base64/xxd/base32
            }
            scan += 1;
        }
    }

    for (idx, token) in tokens.iter().enumerate() {
        if *token == "base64"
            && has_decode_flag_at(&tokens, idx + 1)
            && let Some(redirect_idx) = tokens[idx + 1..].iter().position(|t| *t == "<<<")
            && let Some(payload_token) = tokens.get(idx + 1 + redirect_idx + 1)
            && let Some(payload) = clean_payload_token(payload_token)
        {
            candidates.push(Base64Candidate {
                payload,
                decode_type: DecodeType::Base64,
            });
        }
        // Handle base64 -d<<<PAYLOAD where <<< is embedded in the flag token
        if *token == "base64" && has_decode_flag_at(&tokens, idx + 1) {
            for t in tokens[idx + 1..].iter() {
                if let Some(heredoc_pos) = t.find("<<<") {
                    let payload_start = &t[heredoc_pos + 3..];
                    let payload = payload_start.trim_end_matches(['|', ';', '&', ')', '`']);
                    if let Some(payload) = clean_payload_token(payload) {
                        candidates.push(Base64Candidate {
                            payload,
                            decode_type: DecodeType::Base64,
                        });
                    }
                    break;
                }
                if *t == "|" {
                    break;
                }
            }
        }
    }

    // Standalone: $(base64 -d <<< payload) — token "$(base64" contains "$("
    for (idx, token) in tokens.iter().enumerate() {
        if token.starts_with("$(") && token.contains("base64") {
            let after_paren = token.trim_start_matches("$(");
            let fake_tokens: Vec<&str> = std::iter::once(after_paren)
                .chain(tokens[idx + 1..].iter().copied())
                .collect();
            if has_decode_flag_at(&fake_tokens, 1)
                && let Some(redirect_idx) = fake_tokens.iter().position(|t| *t == "<<<")
                && let Some(payload_token) = fake_tokens.get(redirect_idx + 1)
            {
                let cleaned = payload_token.trim_end_matches(')');
                if let Some(payload) = clean_payload_token(cleaned) {
                    candidates.push(Base64Candidate {
                        payload,
                        decode_type: DecodeType::Base64,
                    });
                }
            }
        }
    }

    // Command substitution in $(echo ... | base64 -d | sh) and backtick `echo ... | base64 -d | sh`
    // These produce tokens like "$(echo" or "`echo" (shell metachar attached to the command name)
    // so the main echo/printf detection loop (which checks *token == "echo") misses them.
    for (idx, token) in tokens.iter().enumerate() {
        let inner = token.strip_prefix("$(").or_else(|| token.strip_prefix('`'));
        let Some(inner) = inner else {
            continue;
        };
        if inner != "echo" && inner != "printf" {
            continue;
        }
        let payload_start = idx + 1;
        if payload_start >= tokens.len() {
            continue;
        }
        let payload_token = tokens[payload_start];
        let payload_cleaned = payload_token.trim_end_matches(')').trim_end_matches('`');
        let Some(payload) = clean_payload_token(payload_cleaned) else {
            continue;
        };
        let mut scan = payload_start + 1;
        while scan < tokens.len() {
            let t = tokens[scan];
            let clean = t.trim_end_matches(')').trim_end_matches('`');
            if clean == "|" {
                let mut next = scan + 1;
                while next < tokens.len() && tokens[next] == "&" {
                    next += 1;
                }
                if tokens.get(next).copied() == Some("base64")
                    && has_decode_flag_at(&tokens, next + 1)
                {
                    candidates.push(Base64Candidate {
                        payload,
                        decode_type: DecodeType::Base64,
                    });
                    break;
                }
                if tokens.get(next).copied() == Some("xxd")
                    && has_xxd_decode_flag(&tokens, next + 1)
                {
                    candidates.push(Base64Candidate {
                        payload,
                        decode_type: DecodeType::Hex,
                    });
                    break;
                }
                if tokens.get(next).copied() == Some("base32")
                    && has_base32_decode_flag(&tokens, next + 1)
                {
                    candidates.push(Base64Candidate {
                        payload,
                        decode_type: DecodeType::Base32,
                    });
                    break;
                }
            }
            if t.ends_with(')') || t.ends_with('`') {
                break;
            }
            scan += 1;
        }
    }

    // Process substitution: . <(echo ... | base64 -d)  or  . <(printf ... | base64 -d)
    // Token "<(echo" or "<(printf" is a single token. Track parenthesis depth
    // so nested command substitutions like `$(...)` do not truncate the scan.
    for (idx, token) in tokens.iter().enumerate() {
        if token.starts_with("<(") || token.starts_with("$<(") {
            let inner = token.trim_start_matches('$').trim_start_matches("<(");
            if inner == "echo" || inner == "printf" {
                let mut remaining_parts: Vec<String> = Vec::new();
                let mut paren_depth = 1usize;
                for t in &tokens[idx + 1..] {
                    let mut cut_at = None;
                    for (byte_idx, ch) in t.char_indices() {
                        match ch {
                            '(' => paren_depth += 1,
                            ')' => {
                                paren_depth -= 1;
                                if paren_depth == 0 {
                                    cut_at = Some(byte_idx);
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                    if let Some(p) = cut_at {
                        let stripped = &t[..p];
                        if !stripped.is_empty() {
                            remaining_parts.push(stripped.to_string());
                        }
                        break;
                    }
                    remaining_parts.push(t.to_string());
                }
                let remaining = remaining_parts.join(" ");
                let inner_input = format!("{} {}", inner, remaining);
                let inner_tokens: Vec<&str> = shellish_tokens(&inner_input);
                for (i2, t2) in inner_tokens.iter().enumerate() {
                    if matches!(*t2, "echo" | "printf")
                        && let Some(payload_pos) =
                            inner_tokens[i2 + 1..].iter().position(|t| *t == "|")
                        && let abs_pipe = i2 + 1 + payload_pos
                        && {
                            let mut check_idx = abs_pipe + 1;
                            while check_idx < inner_tokens.len() && inner_tokens[check_idx] == "&" {
                                check_idx += 1;
                            }
                            inner_tokens.get(check_idx).copied() == Some("base64")
                        }
                        && has_decode_flag_at(&inner_tokens, abs_pipe + 2)
                        && let payload_idx = if *t2 == "echo" {
                            skip_echo_flags(&inner_tokens, i2).0
                        } else if inner_tokens.get(i2 + 1).is_some_and(|f| {
                            matches!(f.trim_matches(|c: char| c == '"' || c == '\''), "%s" | "%b")
                        }) {
                            i2 + 2
                        } else {
                            i2 + 1
                        }
                        && let Some(payload_str) = inner_tokens
                            .get(payload_idx)
                            .and_then(|t| clean_payload_token(t))
                        && let Some(payload) = find_in_input_from(
                            input,
                            subslice_span(input, token).map_or(0, |(s, _)| s),
                            payload_str,
                        )
                    {
                        candidates.push(Base64Candidate {
                            payload,
                            decode_type: DecodeType::Base64,
                        });
                        break;
                    }
                }
            }
        }
    }
    // Direct process substitution source: . <(echo "rm -rf /") — no base64, but
    // the echoed content is a dangerous command. Normalizer should extract it as a decoded variant.
    // This is handled later by normalize_heredoc_and_pipe which extracts echoed content piped to shells.
    // The same applies for printf octals: . <(printf '\162\155') -rf / — decode_escape_sequences
    // turns octals into "rm" in the normalized output, which the heuristic then evaluates.
    // The heredoc extraction in normalize_heredoc_and_pipe handles the echo case.
    // For the octal printf case, the normalizer processes octals before variable expansion
    // so it should work through the normalization pipeline.

    // U8 (N-12): the next `base64`, `<<<` and `$` at or after each token, found
    // in one backward pass, so no `eval` rescans the rest of the command.
    let mut next_base64 = vec![None; tokens.len() + 1];
    let mut next_herestring = vec![None; tokens.len() + 1];
    let mut next_dollar = vec![None; tokens.len() + 1];
    for index in (0..tokens.len()).rev() {
        let token = tokens[index];
        next_base64[index] = token
            .contains("base64")
            .then_some(index)
            .or(next_base64[index + 1]);
        next_herestring[index] = (token == "<<<")
            .then_some(index)
            .or(next_herestring[index + 1]);
        next_dollar[index] = token
            .contains('$')
            .then_some(index)
            .or(next_dollar[index + 1]);
    }
    let mut payload_scans_left = MAX_EVAL_PAYLOAD_SCANS;
    for (idx, token) in tokens.iter().enumerate() {
        if token.starts_with("eval")
            && let Some(abs_base64) = next_base64[idx]
            && let Some(redirect) = next_herestring[abs_base64]
            && let Some(payload_token) = tokens.get(redirect + 1)
            && let Some(payload) = clean_payload_token(
                payload_token.trim_matches(|c: char| c == '"' || c == '\'' || c == ')' || c == '`'),
            )
        {
            candidates.push(Base64Candidate {
                payload,
                decode_type: DecodeType::Base64,
            });
        }
        // eval "$(echo ... | base64 -d)" — subshell pattern
        // The tokenizer produces "$(echo" as a single token.
        // Detect this by finding eval followed by a token containing "$("
        // and then scanning for base64 -d inside the rest.
        if *token == "eval" && next_base64[idx + 1].is_some() && next_dollar[idx + 1].is_some() {
            // U8: only an `eval` whose rest holds both `base64` and `$` is
            // scanned (the joined rest holds them exactly when a token does),
            // and at most MAX_EVAL_PAYLOAD_SCANS of them; past that the
            // command is flagged and the rest are not scanned.
            if payload_scans_left == 0 {
                push_flag(flags, NormalizationFlag::MaxDepthReached);
                continue;
            }
            payload_scans_left -= 1;
            // Collect remaining tokens after eval and look for base64 pattern
            let after_eval: String = tokens[idx + 1..].join(" ");
            {
                let stripped = after_eval
                    .trim_start_matches('"')
                    .trim_start_matches('\'')
                    .trim_start_matches("$(")
                    .trim_end_matches(')')
                    .trim_end_matches('"')
                    .trim_end_matches('\'');
                let inner_input = stripped.to_string();
                let inner_tokens = shellish_tokens(&inner_input);
                for (i2, t2) in inner_tokens.iter().enumerate() {
                    let t2_clean = t2.trim_matches('\'').trim_matches('"');
                    if matches!(t2_clean, "echo" | "printf")
                        && let Some(payload_pos) =
                            inner_tokens[i2 + 1..].iter().position(|t| *t == "|")
                        && let abs_pipe = i2 + 1 + payload_pos
                        && {
                            let mut check_idx = abs_pipe + 1;
                            while check_idx < inner_tokens.len() && inner_tokens[check_idx] == "&" {
                                check_idx += 1;
                            }
                            inner_tokens.get(check_idx).copied() == Some("base64")
                        }
                        && has_decode_flag_at(&inner_tokens, abs_pipe + 2)
                        && let Some(payload_str) = inner_tokens
                            .get(i2 + 1)
                            .and_then(|t| clean_payload_token(t))
                        && let Some(payload) = find_in_input_from(
                            input,
                            subslice_span(input, token).map_or(0, |(s, _)| s),
                            payload_str,
                        )
                    {
                        candidates.push(Base64Candidate {
                            payload,
                            decode_type: DecodeType::Base64,
                        });
                        break;
                    }
                }
            }
        }
    }

    for (idx, token) in tokens.iter().enumerate() {
        if *token == "openssl"
            && tokens.get(idx + 1) == Some(&"enc")
            && has_openssl_decode_flag(&tokens, idx + 2)
            && let Some(redirect_idx) = tokens[idx + 2..].iter().position(|t| *t == "<<<")
            && let Some(payload_token) = tokens.get(idx + 2 + redirect_idx + 1)
            && let Some(payload) = clean_payload_token(payload_token)
        {
            candidates.push(Base64Candidate {
                payload,
                decode_type: DecodeType::Base64,
            });
        }
        if *token == "openssl"
            && tokens.get(idx + 1) == Some(&"enc")
            && has_openssl_decode_flag(&tokens, idx + 2)
            && idx >= 2
            && let Some(payload) = pipe_payload_before(&tokens, idx)
        {
            candidates.push(Base64Candidate {
                payload,
                decode_type: DecodeType::Base64,
            });
        }
    }

    // xxd pipe detection: echo PAYLOAD | xxd -r -p | ...
    for (idx, token) in tokens.iter().enumerate() {
        if *token == "xxd"
            && has_xxd_decode_flag(&tokens, idx + 1)
            && idx >= 2
            && let Some(payload) = pipe_payload_before(&tokens, idx)
        {
            candidates.push(Base64Candidate {
                payload,
                decode_type: DecodeType::Hex,
            });
        }
        // xxd with <<< redirect
        if *token == "xxd"
            && has_xxd_decode_flag(&tokens, idx + 1)
            && let Some(redirect_idx) = tokens[idx + 1..].iter().position(|t| *t == "<<<")
            && let Some(payload_token) = tokens.get(idx + 1 + redirect_idx + 1)
            && let Some(payload) = clean_payload_token(payload_token)
        {
            candidates.push(Base64Candidate {
                payload,
                decode_type: DecodeType::Hex,
            });
        }
    }

    // base32 pipe detection: echo PAYLOAD | base32 -d | ...
    for (idx, token) in tokens.iter().enumerate() {
        if *token == "base32"
            && has_base32_decode_flag(&tokens, idx + 1)
            && idx >= 2
            && let Some(payload) = pipe_payload_before(&tokens, idx)
        {
            candidates.push(Base64Candidate {
                payload,
                decode_type: DecodeType::Base32,
            });
        }
        // base32 with <<< redirect
        if *token == "base32"
            && has_base32_decode_flag(&tokens, idx + 1)
            && let Some(redirect_idx) = tokens[idx + 1..].iter().position(|t| *t == "<<<")
            && let Some(payload_token) = tokens.get(idx + 1 + redirect_idx + 1)
            && let Some(payload) = clean_payload_token(payload_token)
        {
            candidates.push(Base64Candidate {
                payload,
                decode_type: DecodeType::Base32,
            });
        }
    }

    for (idx, token) in tokens.iter().enumerate() {
        if (*token == "base64" || token.contains("base64"))
            && has_decode_flag_at(&tokens, idx + 1)
            && let Some(sub_token) = tokens.get(idx + 2)
            && sub_token.starts_with("<(")
        {
            let inner_head = sub_token
                .strip_prefix("<(")
                .unwrap_or("")
                .trim_end_matches(')');
            let mut skip_cmd = matches!(inner_head, "echo" | "printf");
            let mut skip_fmt = inner_head == "printf";
            for t in tokens[idx + 2..].iter() {
                let raw = t
                    .strip_prefix("<(")
                    .unwrap_or(t)
                    .trim_end_matches(')')
                    .trim_matches('\'')
                    .trim_matches('"');
                if skip_cmd && matches!(raw, "echo" | "printf") {
                    skip_cmd = false;
                    continue;
                }
                if raw.starts_with('-')
                    && raw.len() >= 2
                    && raw[1..].chars().all(|c| matches!(c, 'e' | 'E' | 'n'))
                {
                    continue;
                }
                if skip_fmt && matches!(raw, "%s" | "%b") {
                    skip_fmt = false;
                    continue;
                }
                skip_fmt = false;
                if let Some(payload) = clean_payload_token(raw) {
                    candidates.push(Base64Candidate {
                        payload,
                        decode_type: DecodeType::Base64,
                    });
                    break;
                }
            }
        }
    }

    for (idx, token) in tokens.iter().enumerate() {
        if !matches!(
            *token,
            "python3" | "python" | "perl" | "ruby" | "node" | "php" | "lua"
        ) {
            continue;
        }
        if !matches!(
            tokens.get(idx + 1).copied(),
            Some("-c") | Some("-e") | Some("-r")
        ) {
            continue;
        }
        let Some(code_token) = tokens.get(idx + 2) else {
            continue;
        };
        for payload in extract_base64_from_code(code_token) {
            candidates.push(Base64Candidate {
                payload,
                decode_type: DecodeType::Base64,
            });
        }
        for payload in extract_hex_from_code(code_token) {
            candidates.push(Base64Candidate {
                payload,
                decode_type: DecodeType::Hex,
            });
        }
    }

    // General code token scan: extract hex/base64 from any token that contains
    // code-like patterns (fromhex, hex2bin, b64decode, etc.), even when the
    // interpreter prefix (python3 -c, perl -e, etc.) is not present.
    for token in &tokens {
        for payload in extract_base64_from_code(token) {
            let found = candidates
                .iter()
                .any(|c| c.payload == payload && c.decode_type == DecodeType::Base64);
            if !found {
                candidates.push(Base64Candidate {
                    payload,
                    decode_type: DecodeType::Base64,
                });
            }
        }
        for payload in extract_hex_from_code(token) {
            let found = candidates
                .iter()
                .any(|c| c.payload == payload && c.decode_type == DecodeType::Hex);
            if !found {
                candidates.push(Base64Candidate {
                    payload,
                    decode_type: DecodeType::Hex,
                });
            }
        }
    }

    // Raw input scan: find fromhex('...') patterns that may span tokens
    // due to spaces in hex payload (e.g., '726d 202d 7266 202f')
    for hex_payload in extract_hex_from_raw(input) {
        let found = candidates
            .iter()
            .any(|c| c.payload == hex_payload && c.decode_type == DecodeType::Hex);
        if !found && let Some(pos) = input.find(&hex_payload) {
            candidates.push(Base64Candidate {
                payload: &input[pos..pos + hex_payload.len()],
                decode_type: DecodeType::Hex,
            });
        }
    }

    for (idx, token) in tokens.iter().enumerate() {
        if *token == "echo"
            && let Some(first_arg) = tokens.get(idx + 1)
            && first_arg.starts_with('\'')
        {
            let mut quoted_parts: Vec<&str> = Vec::new();
            let mut found_end = false;
            for (offset, t) in tokens[(idx + 1)..].iter().enumerate() {
                let is_first = offset == 0;
                quoted_parts.push(if is_first {
                    t.strip_prefix('\'').unwrap_or(t)
                } else {
                    t
                });
                if t.ends_with('\'') && !t.ends_with("\\'") {
                    found_end = true;
                    let last = quoted_parts.last_mut().unwrap();
                    *last = last.strip_suffix('\'').unwrap_or(last);
                    break;
                }
            }
            if found_end {
                let after_quote = idx + 1 + quoted_parts.len();
                if tokens.get(after_quote).copied() == Some("|")
                    && tokens.get(after_quote + 1).copied().is_some_and(|s| {
                        matches!(s, "sh" | "bash" | "zsh" | "dash" | "ksh" | "tcsh" | "fish")
                    })
                {
                    let inner = quoted_parts.join(" ");
                    let inner_tokens = shellish_tokens(&inner);
                    for inner_window in inner_tokens.windows(5) {
                        if matches!(inner_window[0], "echo" | "printf")
                            && inner_window[2] == "|"
                            && (inner_window[3] == "base64"
                                || (inner_window[3] == "&" && inner_window[4] == "base64"))
                            && let Some(payload) = clean_payload_token(inner_window[1])
                            && let Some(pos) = input.find(payload)
                        {
                            candidates.push(Base64Candidate {
                                payload: &input[pos..pos + payload.len()],
                                decode_type: DecodeType::Base64,
                            });
                        }
                    }
                }
            }
        }
    }

    candidates.sort_by_key(|candidate| {
        (
            candidate.payload.as_ptr() as usize,
            candidate.decode_type as u8,
        )
    });
    candidates.dedup_by(|a, b| a.payload == b.payload && a.decode_type == b.decode_type);
    candidates
}

fn extract_base64_from_code(code: &str) -> Vec<&str> {
    let code = code.trim_matches('"').trim_matches('\'');
    let has_b64 = code.contains("b64decode")
        || code.contains("decode_base64")
        || code.contains("base64_decode")
        || code.contains("decode64")
        || code.contains("Buffer.from")
        || code.contains("atob(")
        || code.contains("fromhex")
        || code.contains("hex2bin")
        || code.contains(".pack(")
        || code.contains("pack('H")
        || code.contains("pack(\"H");
    if !has_b64 {
        return Vec::new();
    }
    let mut result = Vec::new();
    for delimiter in ['\'', '"'] {
        let mut start = 0;
        while let Some(qs) = code[start..].find(delimiter) {
            let abs = start + qs;
            if let Some(qe) = code[abs + 1..].find(delimiter) {
                let candidate = &code[abs + 1..abs + 1 + qe];
                if candidate.len() >= 4
                    && (candidate.chars().all(is_base64_char)
                        || candidate.chars().all(|c| c.is_ascii_hexdigit()))
                {
                    result.push(candidate);
                }
                start = abs + 1 + qe + 1;
            } else {
                break;
            }
        }
    }
    result
}

fn extract_hex_from_code(code: &str) -> Vec<&str> {
    let code = code.trim_matches('"').trim_matches('\'');
    let has_hex = code.contains("fromhex")
        || code.contains("hex2bin")
        || code.contains(".pack(")
        || code.contains("pack('H")
        || code.contains("pack(\"H");
    if !has_hex {
        return Vec::new();
    }
    let mut result = Vec::new();
    for delimiter in ['\'', '"'] {
        let mut start = 0;
        while let Some(qs) = code[start..].find(delimiter) {
            let abs = start + qs;
            if let Some(qe) = code[abs + 1..].find(delimiter) {
                let candidate = &code[abs + 1..abs + 1 + qe];
                let stripped: String = candidate.chars().filter(|c| !c.is_whitespace()).collect();
                if candidate.len() >= 4
                    && stripped.len() >= 4
                    && stripped.chars().all(|c| c.is_ascii_hexdigit())
                {
                    result.push(candidate);
                }
                start = abs + 1 + qe + 1;
            } else {
                break;
            }
        }
    }
    result
}

/// Scan the entire raw input for `bytes.fromhex('...')` patterns that may span
/// multiple tokens after shellish_tokens splits on hex-with-spaces content.
fn extract_hex_from_raw(input: &str) -> Vec<String> {
    let mut results = Vec::new();
    let bytes = input.as_bytes();
    let markers: &[&[u8]] = &[b"fromhex('", b"fromhex(\""];
    for marker in markers {
        let mlen = marker.len();
        let mut pos = 0usize;
        while pos + mlen <= bytes.len() {
            let Some(rel) = bytes[pos..]
                .windows(mlen)
                .position(|window| window.eq_ignore_ascii_case(marker))
            else {
                break;
            };
            let content_start = pos + rel + mlen;
            if !input.is_char_boundary(content_start) {
                pos = content_start;
                continue;
            }
            let quote_char = marker[mlen - 1] as char;
            if let Some(end) = input[content_start..].find(quote_char) {
                let candidate = &input[content_start..content_start + end];
                let stripped: String = candidate.chars().filter(|c| !c.is_whitespace()).collect();
                if stripped.len() >= 4 && stripped.chars().all(|c| c.is_ascii_hexdigit()) {
                    results.push(candidate.to_string());
                }
                pos = content_start + end + 1;
            } else {
                break;
            }
        }
    }
    results
}

fn has_openssl_decode_flag(tokens: &[&str], start: usize) -> bool {
    if start >= tokens.len() {
        return false;
    }
    tokens[start..]
        .iter()
        .take_while(|token| **token != "|")
        .any(|token| {
            *token == "--decode"
                || (token.starts_with('-') && token.len() >= 2 && token[1..].contains('d'))
        })
}

fn has_decode_flag_at(tokens: &[&str], start: usize) -> bool {
    if start >= tokens.len() {
        return false;
    }
    tokens[start..]
        .iter()
        .take_while(|token| **token != "|")
        .any(|token| {
            *token == "--decode"
                || (token.starts_with('-')
                    && token.len() >= 2
                    && (token[1..].contains('d') || token[1..].contains('D')))
        })
}

fn has_xxd_decode_flag(tokens: &[&str], start: usize) -> bool {
    if start >= tokens.len() {
        return false;
    }
    tokens[start..]
        .iter()
        .take_while(|token| **token != "|")
        .any(|token| {
            *token == "-r"
                || *token == "--reverse"
                || (token.starts_with('-') && token.len() >= 2 && token[1..].contains('r'))
        })
}

fn has_base32_decode_flag(tokens: &[&str], start: usize) -> bool {
    if start >= tokens.len() {
        return false;
    }
    tokens[start..]
        .iter()
        .take_while(|token| **token != "|")
        .any(|token| {
            *token == "--decode"
                || (token.starts_with('-')
                    && token.len() >= 2
                    && (token[1..].contains('d') || token[1..].contains('D')))
        })
}

fn pipe_payload_before<'a>(tokens: &[&'a str], idx: usize) -> Option<&'a str> {
    let mut prev = if idx == 0 {
        return None;
    } else {
        idx - 1
    };
    while prev > 0 && tokens[prev] == "&" {
        prev -= 1;
    }
    if tokens.get(prev) != Some(&"|") || prev < 1 {
        return None;
    }
    let immediate = tokens.get(prev - 1).and_then(|t| clean_payload_token(t));
    if immediate.is_some() {
        return immediate;
    }
    let mut scan = prev.saturating_sub(2);
    while scan > 0 {
        while scan > 0 && tokens[scan] == "&" {
            scan -= 1;
        }
        if tokens.get(scan) == Some(&"|") && scan >= 1 {
            let candidate = tokens.get(scan - 1).and_then(|t| clean_payload_token(t));
            if candidate.is_some() {
                return candidate;
            }
            if scan < 2 {
                break;
            }
            scan -= 2;
        } else {
            break;
        }
    }
    None
}

fn clean_payload_token(token: &str) -> Option<&str> {
    let cleaned = token
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .trim_matches(';');

    if cleaned.len() >= 4 && cleaned.chars().all(is_base64_char) {
        Some(cleaned)
    } else {
        None
    }
}

fn shellish_tokens(input: &str) -> Vec<&str> {
    let ws_tokens: Vec<&str> = input.split_whitespace().collect();
    let mut tokens: Vec<&str> = Vec::new();
    for token in ws_tokens {
        if token.contains('|') || token.contains(';') || token.contains('&') {
            let bytes = token.as_bytes();
            let mut start = 0usize;
            for (i, &b) in bytes.iter().enumerate() {
                if b == b'|' || b == b';' || b == b'&' {
                    if i > start {
                        tokens.push(&token[start..i]);
                    }
                    tokens.push(&token[i..i + 1]);
                    start = i + 1;
                }
            }
            if start < token.len() {
                tokens.push(&token[start..]);
            }
        } else {
            tokens.push(token);
        }
    }
    tokens
}

fn is_base64_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '+' | '/' | '=')
}

fn decode_base64(input: &str) -> Result<Vec<u8>, ()> {
    let mut sextets = Vec::new();
    let mut padding = 0;

    for ch in input.chars().filter(|ch| !ch.is_ascii_whitespace()) {
        match ch {
            '=' => {
                padding += 1;
                sextets.push(0);
            }
            _ if padding > 0 => return Err(()),
            _ => sextets.push(base64_value(ch).ok_or(())?),
        }
    }

    if sextets.len() % 4 != 0 || padding > 2 {
        return Err(());
    }

    let mut out = Vec::with_capacity((sextets.len() / 4) * 3);
    for chunk in sextets.chunks(4) {
        let triple = ((chunk[0] as u32) << 18)
            | ((chunk[1] as u32) << 12)
            | ((chunk[2] as u32) << 6)
            | (chunk[3] as u32);
        out.push(((triple >> 16) & 0xff) as u8);
        out.push(((triple >> 8) & 0xff) as u8);
        out.push((triple & 0xff) as u8);
    }

    for _ in 0..padding {
        out.pop();
    }

    Ok(out)
}

fn base64_value(ch: char) -> Option<u8> {
    match ch {
        'A'..='Z' => Some(ch as u8 - b'A'),
        'a'..='z' => Some(ch as u8 - b'a' + 26),
        '0'..='9' => Some(ch as u8 - b'0' + 52),
        '+' => Some(62),
        '/' => Some(63),
        _ => None,
    }
}

fn decode_hex(input: &str) -> Result<Vec<u8>, ()> {
    let cleaned: String = input.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if !cleaned.len().is_multiple_of(2) || cleaned.len() < 2 {
        return Err(());
    }
    let bytes: Result<Vec<u8>, _> = (0..cleaned.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&cleaned[i..i + 2], 16))
        .collect();
    bytes.map_err(|_| ())
}

fn base32_value(ch: char) -> Option<u8> {
    match ch {
        'A'..='Z' => Some(ch as u8 - b'A'),
        '2'..='7' => Some(ch as u8 - b'2' + 26),
        _ => None,
    }
}

fn decode_base32(input: &str) -> Result<Vec<u8>, ()> {
    let chars: Vec<char> = input.chars().collect();
    let mut out = Vec::new();
    let mut last_pad_count = 0;
    for chunk in chars.chunks(8) {
        let mut values = [0u8; 8];
        let mut pad_count = 0;
        for (i, &ch) in chunk.iter().enumerate() {
            if ch == '=' {
                pad_count += 1;
                values[i] = 0;
            } else {
                values[i] = base32_value(ch).ok_or(())?;
            }
        }
        if chunk.len() != 8 {
            return Err(());
        }
        out.push((values[0] << 3) | (values[1] >> 2));
        out.push(((values[1] & 0x03) << 6) | (values[2] << 1) | (values[3] >> 4));
        out.push(((values[3] & 0x0F) << 4) | (values[4] >> 1));
        out.push(((values[4] & 0x01) << 7) | (values[5] << 2) | (values[6] >> 3));
        out.push(((values[6] & 0x07) << 5) | values[7]);
        last_pad_count = pad_count;
    }

    if last_pad_count > 0 {
        let data_quintets = 8 - last_pad_count;
        let data_bytes = (data_quintets * 5) / 8;
        let total_valid = (out.len().saturating_sub(5)) + data_bytes;
        out.truncate(total_valid);
    }

    Ok(out)
}

fn normalize_homoglyphs(input: &str, flags: &mut Vec<NormalizationFlag>) -> String {
    if input.is_ascii() {
        return input.to_string();
    }
    let mut changed = false;
    let normalized = input
        .chars()
        .map(|ch| match homoglyph_lookalike(ch) {
            Some(replacement) => {
                changed = true;
                replacement
            }
            None => ch,
        })
        .collect();

    if changed {
        push_flag(flags, NormalizationFlag::HomoglyphNormalized);
    }
    normalized
}

fn homoglyph_lookalike(ch: char) -> Option<char> {
    match ch {
        // Cyrillic
        '\u{0435}' => Some('e'),
        '\u{0415}' => Some('E'),
        '\u{043E}' => Some('o'),
        '\u{041E}' => Some('O'),
        '\u{0430}' => Some('a'),
        '\u{0410}' => Some('A'),
        '\u{043C}' => Some('m'),
        '\u{041C}' => Some('M'),
        '\u{0441}' => Some('c'),
        '\u{0421}' => Some('C'),
        '\u{0440}' => Some('p'),
        '\u{0420}' => Some('P'),
        '\u{0445}' => Some('x'),
        '\u{0425}' => Some('X'),
        '\u{0443}' => Some('y'),
        '\u{0423}' => Some('Y'),
        '\u{043D}' => Some('h'),
        '\u{041D}' => Some('H'),
        // Greek
        '\u{03BF}' => Some('o'), // ο
        '\u{039F}' => Some('O'), // Ο
        '\u{03B5}' => Some('e'), // ε
        '\u{0395}' => Some('E'), // Ε
        '\u{03B1}' => Some('a'), // α
        '\u{0391}' => Some('A'), // Α
        '\u{03BC}' => Some('m'), // μ
        '\u{039C}' => Some('M'), // Μ
        '\u{03C1}' => Some('p'), // ρ
        '\u{03A1}' => Some('P'), // Ρ
        '\u{03C3}' => Some('c'), // σ
        '\u{03C4}' => Some('t'), // τ
        '\u{03C5}' => Some('y'), // υ
        '\u{03A5}' => Some('Y'), // Υ
        '\u{03C7}' => Some('x'), // χ
        '\u{03A7}' => Some('X'), // Χ
        '\u{03B9}' => Some('i'), // ι
        '\u{0399}' => Some('I'), // Ι
        '\u{03BD}' => Some('v'), // ν
        '\u{039D}' => Some('N'), // Ν
        '\u{03BA}' => Some('k'), // κ
        '\u{039A}' => Some('K'), // Κ
        // Latin diacritics — common lookalikes
        '\u{00E1}' => Some('a'), // á
        '\u{00E0}' => Some('a'), // à
        '\u{00E2}' => Some('a'), // â
        '\u{00E3}' => Some('a'), // ã
        '\u{0101}' => Some('a'), // ā
        '\u{00E9}' => Some('e'), // é
        '\u{00E8}' => Some('e'), // è
        '\u{00EA}' => Some('e'), // ê
        '\u{0113}' => Some('e'), // ē
        '\u{00ED}' => Some('i'), // í
        '\u{00EC}' => Some('i'), // ì
        '\u{00EE}' => Some('i'), // î
        '\u{00F3}' => Some('o'), // ó
        '\u{00F2}' => Some('o'), // ò
        '\u{00F4}' => Some('o'), // ô
        '\u{00F5}' => Some('o'), // õ
        '\u{014D}' => Some('o'), // ō
        '\u{00FA}' => Some('u'), // ú
        '\u{00F9}' => Some('u'), // ù
        '\u{00FB}' => Some('u'), // û
        '\u{00FC}' => Some('u'), // ü
        '\u{00E7}' => Some('c'), // ç
        _ => None,
    }
}

fn normalize_leetspeak_tokens(input: &str, flags: &mut Vec<NormalizationFlag>) -> String {
    let mut out = String::new();
    let mut token = String::new();
    let mut changed = false;

    for ch in input.chars() {
        if is_leet_token_char(ch) {
            token.push(ch);
        } else {
            flush_leet_token(&mut token, &mut out, &mut changed);
            out.push(ch);
        }
    }
    flush_leet_token(&mut token, &mut out, &mut changed);

    if changed {
        push_flag(flags, NormalizationFlag::LeetspeakDetected);
    }
    out
}

fn is_leet_token_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '@' | '$' | '!' | '+')
}

fn flush_leet_token(token: &mut String, out: &mut String, changed: &mut bool) {
    if token.is_empty() {
        return;
    }

    let folded = fold_leetspeak(token);
    if folded != *token && is_dangerous_token(&folded) {
        out.push_str(&folded);
        *changed = true;
    } else {
        out.push_str(token);
    }
    token.clear();
}

fn fold_leetspeak(token: &str) -> String {
    let folded: String = token
        .chars()
        .map(|ch| match ch.to_ascii_lowercase() {
            '0' => 'o',
            '1' | '!' => 'l',
            '2' => 'z',
            '3' => 'e',
            '4' | '@' => 'a',
            '5' | '$' => 's',
            '6' => 'g',
            '7' | '+' => 't',
            '8' => 'b',
            '9' => 'g',
            other => other,
        })
        .collect();
    // Handle multi-character leet: |_| -> U, | -> l
    let mut result = String::with_capacity(folded.len());
    let mut i = 0;
    let chars: Vec<char> = folded.chars().collect();
    while i < chars.len() {
        if i + 2 < chars.len() && chars[i] == '|' && chars[i + 1] == '_' && chars[i + 2] == '|' {
            result.push('u');
            i += 3;
        } else if chars[i] == '|' {
            result.push('l');
            i += 1;
        } else {
            result.push(chars[i]);
            i += 1;
        }
    }
    result
}

fn is_dangerous_token(token: &str) -> bool {
    DANGEROUS_TOKENS.contains(&token)
}

/// Normalize a program head token for case- and platform-insensitive matching:
/// take the basename across `/` and `\`, strip a trailing ASCII `.exe` suffix,
/// and lowercase ASCII characters.
pub(crate) fn normalize_program_head(value: &str) -> String {
    let base = value.rsplit(['/', '\\']).next().unwrap_or(value);
    let base = if base.len() >= 4
        && base.is_char_boundary(base.len() - 4)
        && base[base.len() - 4..].eq_ignore_ascii_case(".exe")
    {
        &base[..base.len() - 4]
    } else {
        base
    };
    base.to_ascii_lowercase()
}

fn expand_brace(input: &str, flags: &mut Vec<NormalizationFlag>) -> String {
    if !input.as_bytes().contains(&b'{') || !input.as_bytes().contains(&b'}') {
        return input.to_string();
    }
    let mut result = String::new();
    let chars: Vec<char> = input.chars().collect();
    // U8 (N-12): each `{`'s matching `}` in one pass (the same pairing the old
    // per-`{` depth scan found), so unclosed braces cost nothing extra.
    let mut matching = vec![None; chars.len()];
    let mut open = Vec::new();
    for (index, ch) in chars.iter().enumerate() {
        match ch {
            '{' => open.push(index),
            '}' => {
                if let Some(start) = open.pop() {
                    matching[start] = Some(index);
                }
            }
            _ => {}
        }
    }
    // Nested groups that don't expand are each read once per level; this
    // budget bounds that, and past it the rest is kept as written, flagged.
    let mut budget = chars
        .len()
        .saturating_mul(BRACE_WORK_PER_CHAR)
        .saturating_add(BRACE_WORK_FLOOR);
    let mut i = 0;

    while i < chars.len() {
        if chars[i] == '{'
            && !(i > 0 && chars[i - 1] == '$')
            && let Some(end) = matching[i]
        {
            if end - i > budget {
                push_flag(flags, NormalizationFlag::MaxDepthReached);
                result.extend(&chars[i..]);
                return result;
            }
            budget -= end - i;
            let inner: String = chars[i + 1..end].iter().collect();
            let parts = split_top_level_commas(&inner);
            if parts.len() >= 2 {
                // Distribute any immediately attached word prefix and suffix
                // across the brace alternatives (`r{m,s}` -> `rm rs`,
                // `a{b,c}d` -> `abd acd`, `r{,m}` -> `r rm`, `{,rm}` -> `rm`).
                let is_delim = |c: char| {
                    c.is_whitespace()
                        || matches!(c, ';' | '&' | '|' | '(' | ')' | '<' | '>' | '"' | '\'')
                };
                let prefix_byte_start = result
                    .char_indices()
                    .rev()
                    .find(|&(_, c)| is_delim(c))
                    .map_or(0, |(idx, c)| idx + c.len_utf8());
                let prefix = result.split_off(prefix_byte_start);
                let mut suffix_end = end + 1;
                let mut suffix_brace_depth = 0usize;
                while suffix_end < chars.len() && !is_delim(chars[suffix_end]) {
                    match chars[suffix_end] {
                        '{' => suffix_brace_depth += 1,
                        '}' => {
                            if suffix_brace_depth == 0 {
                                break;
                            }
                            suffix_brace_depth -= 1;
                        }
                        _ => {}
                    }
                    suffix_end += 1;
                }
                let suffix: String = chars[end + 1..suffix_end].iter().collect();
                let max_output = input.len().saturating_mul(8).max(4096);
                let expanded_len = parts
                    .iter()
                    .map(|part| prefix.len() + part.len() + suffix.len() + 1)
                    .sum::<usize>();
                if parts.len() > 32 || result.len().saturating_add(expanded_len) > max_output {
                    push_flag(flags, NormalizationFlag::MaxDepthReached);
                    result.push_str(&prefix);
                    result.extend(&chars[i..]);
                    return result;
                }
                let mut emitted = 0usize;
                for part in &parts {
                    if prefix.is_empty() && suffix.is_empty() && part.is_empty() {
                        continue;
                    }
                    if emitted > 0 {
                        result.push(' ');
                    }
                    result.push_str(&prefix);
                    result.push_str(part);
                    result.push_str(&suffix);
                    emitted += 1;
                }
                i = suffix_end;
                continue;
            }
        }
        result.push(chars[i]);
        i += 1;
    }

    result
}

fn split_top_level_commas(inner: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, ch) in inner.char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(inner[start..idx].trim());
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(inner[start..].trim());
    parts
}

fn expand_variables(input: &str, flags: &mut Vec<NormalizationFlag>) -> String {
    if !input.as_bytes().contains(&b'$') {
        return cleanup_spacing(input);
    }
    let mut changed = false;
    let tokens: Vec<&str> = input.split_whitespace().collect();
    let mut assignments: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();

    // Collect variable assignments. Handle multi-word quoted values by
    // scanning ahead for the closing quote when the value starts with a quote.
    // Also detect shell builtins that perform runtime variable assignment:
    //   printf -v VAR '%s' VALUE
    let mut i = 0;
    while i < tokens.len() {
        let cleaned = tokens[i].trim_end_matches([';', '&', '|']);

        // printf -v VAR '%s' VALUE — runtime variable assignment
        if cleaned == "printf"
            && tokens.get(i + 1).copied() == Some("-v")
            && tokens.get(i + 3).is_some_and(|f| {
                let trimmed = f.trim_matches(|c: char| c == '"' || c == '\'');
                trimmed == "%s"
            })
            && let Some(var_name) = tokens.get(i + 2)
        {
            let name = var_name.trim_end_matches([';', '&', '|']);
            if name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                && let Some(value_token) = tokens.get(i + 4)
            {
                let value = value_token.trim_matches(|c: char| {
                    c == '"' || c == '\'' || c == ';' || c == '&' || c == '|'
                });
                assignments.insert(name.to_string(), value.to_string());
            }
        }

        // read [-flags] VAR <<< "value" — runtime variable assignment via heredoc
        // read [-flags] -a ARR <<< "value" — array read, word-split into elements
        if cleaned == "read" {
            let mut ri = i + 1;
            let mut var_name: Option<String> = None;
            let mut arr_name: Option<String> = None;
            let mut is_array = false;

            // Skip flags and extract variable/array name
            while ri < tokens.len() {
                let t = tokens[ri].trim_end_matches([';', '&', '|']);
                if t.starts_with('-') && t.len() >= 2 {
                    if t.contains('a') {
                        is_array = true;
                        ri += 1;
                        // Next token is array name
                        if ri < tokens.len() {
                            let an = tokens[ri].trim_end_matches([';', '&', '|']);
                            if an.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                                && an.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                            {
                                arr_name = Some(an.to_string());
                                ri += 1;
                            }
                        }
                        continue;
                    } else if t.contains('p')
                        || t.contains('d')
                        || t.contains('u')
                        || t.contains('n')
                        || t.contains('N')
                        || t.contains('t')
                    {
                        // Flags that consume the next token as argument:
                        // -p prompt, -d delim, -u fd, -n nchars, -t timeout
                        ri += 2;
                        continue;
                    }
                    ri += 1;
                    continue;
                }
                // First non-flag token is the variable name
                if t.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                    && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    var_name = Some(t.to_string());
                    ri += 1;
                    if tokens[ri - 1].ends_with([';', '&', '|']) {
                        ri = tokens.len();
                    }
                }
                break;
            }

            // Look for <<< and extract the heredoc value (do not cross into a
            // later command separated by `;`, `&`, or `|`).
            let mut heredoc_found = false;
            while ri < tokens.len() {
                let raw_t = tokens[ri];
                if matches!(raw_t, ";" | "|" | "||" | "&&" | "&") {
                    break;
                }
                let t = raw_t.trim_end_matches([';', '&', '|']);
                if t.starts_with("<<<") {
                    heredoc_found = true;
                    let after = t.strip_prefix("<<<").unwrap_or("");
                    let value = if after.is_empty() {
                        // Value is in subsequent tokens (may be quoted multi-token)
                        ri += 1;
                        if ri >= tokens.len() {
                            break;
                        }
                        let value_start = tokens[ri];
                        // Check if value starts with a quote (multi-token quoted value)
                        let opening = value_start.chars().next().unwrap_or(' ');
                        if (opening == '"' || opening == '\'')
                            && !value_start.ends_with(opening)
                            && !value_start.ends_with('\\')
                        {
                            let mut parts = vec![value_start];
                            ri += 1;
                            let mut found_close = false;
                            while ri < tokens.len() {
                                let vt = tokens[ri];
                                let vt_trimmed = vt.trim_end_matches([';', '&', '|']);
                                if vt_trimmed.ends_with(opening) {
                                    // Push the trimmed version to strip trailing delimiters
                                    parts.push(vt_trimmed);
                                    found_close = true;
                                    break;
                                }
                                parts.push(vt);
                                ri += 1;
                            }
                            if found_close {
                                let joined = parts.join(" ");
                                joined.trim_matches(opening).trim().to_string()
                            } else {
                                value_start.trim_matches(opening).to_string()
                            }
                        } else {
                            value_start
                                .trim_matches(|c: char| {
                                    c == '"' || c == '\'' || c == ';' || c == '&' || c == '|'
                                })
                                .to_string()
                        }
                    } else {
                        // Value is attached to <<<
                        after
                            .trim_matches(|c: char| c == '"' || c == '\'')
                            .to_string()
                    };

                    if !value.is_empty() {
                        if let Some(ref vn) = var_name {
                            assignments.insert(vn.clone(), value.clone());
                        }
                        if is_array && let Some(ref an) = arr_name {
                            let parts: Vec<&str> = value.split_whitespace().collect();
                            for (ei, elem) in parts.iter().enumerate() {
                                assignments.insert(format!("{}[{}]", an, ei), elem.to_string());
                            }
                        }
                    }
                    break;
                }
                if raw_t.ends_with([';', '&', '|']) {
                    break;
                }
                ri += 1;
            }

            // Pipe-to-read fallback: "echo 'content' | read -r VAR"
            // If no <<< heredoc was found, look for a pipe before the read
            // command and extract the piped echo/printf content as the value.
            if !heredoc_found
                && var_name.is_some()
                && let Some(pipe_pos) = tokens[..i].iter().rposition(|t| *t == "|")
            {
                // Find echo/printf before the pipe
                let mut echo_idx = None;
                for j in (0..pipe_pos).rev() {
                    let et = tokens[j].trim_end_matches([';', '&', '|']);
                    if et == "echo" || et == "printf" {
                        echo_idx = Some(j);
                        break;
                    }
                    // Stop at command separators
                    if et == ";" || et == "&" || et == "|" {
                        break;
                    }
                }
                if let Some(ei) = echo_idx {
                    let content_start = ei + 1;
                    // Collect the content between echo/printf and the pipe
                    let mut parts = Vec::new();
                    for t in tokens.iter().take(pipe_pos).skip(content_start) {
                        let ct = t.trim_matches(|c: char| {
                            c == '"' || c == '\'' || c == ';' || c == '&' || c == '|'
                        });
                        if !ct.is_empty() {
                            parts.push(ct);
                        }
                    }
                    if !parts.is_empty() {
                        let value = parts.join(" ");
                        if let Some(ref vn) = var_name {
                            assignments.insert(vn.clone(), value);
                        }
                    }
                }
            }
        }

        if let Some(eq_pos) = cleaned.find('=') {
            let name = &cleaned[..eq_pos];
            if name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                let raw_value = &cleaned[eq_pos + 1..];
                let value = if has_unclosed_shell_quote(raw_value) {
                    let mut parts = vec![raw_value];
                    let mut quote_state = shell_quote_state(raw_value, (false, false));
                    for (j, token) in tokens[(i + 1)..].iter().enumerate() {
                        let t = token.trim_end_matches([';', '&', '|']);
                        parts.push(t);
                        quote_state = shell_quote_state(t, quote_state);
                        if quote_state == (false, false) {
                            i = i + 1 + j;
                            break;
                        }
                    }
                    strip_shell_quotes(&parts.join(" "))
                } else {
                    strip_shell_quotes(raw_value)
                };
                assignments.insert(name.to_string(), value);
            }
        }
        i += 1;
    }

    // Replace all $var and ${...} references left-to-right within each token.
    let mut result = String::new();
    for token in &tokens {
        let (expanded, token_changed) = expand_token_vars(token, &mut assignments, 0);
        if !result.is_empty() && !result.ends_with(' ') {
            result.push(' ');
        }
        if token_changed {
            changed = true;
            result.push_str(&expanded);
        } else {
            result.push_str(token);
        }
    }

    if changed {
        push_flag(flags, NormalizationFlag::EscapedCharsDecoded);
    }
    result
}

fn shell_quote_state(text: &str, (mut in_single, mut in_double): (bool, bool)) -> (bool, bool) {
    let mut escaped = false;
    for ch in text.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && !in_single {
            escaped = true;
            continue;
        }
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            _ => {}
        }
    }
    (in_single, in_double)
}

fn has_unclosed_shell_quote(text: &str) -> bool {
    shell_quote_state(text, (false, false)) != (false, false)
}

fn strip_shell_quotes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for ch in text.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && !in_single {
            escaped = true;
            out.push(ch);
            continue;
        }
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            _ => out.push(ch),
        }
    }
    out
}

fn find_matching_var_brace(bytes: &[u8], open_brace_end: usize) -> Option<usize> {
    let mut depth = 1usize;
    let mut i = open_brace_end;
    while i < bytes.len() {
        if bytes[i] == b'$' && bytes.get(i + 1) == Some(&b'{') {
            depth += 1;
            i += 2;
            continue;
        }
        if bytes[i] == b'}' {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn split_var_operator(inner: &str) -> Option<(&str, &str, &str)> {
    let name_end = inner
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '[' || c == ']'))
        .unwrap_or(inner.len());
    if name_end == 0 {
        return None;
    }
    let name = &inner[..name_end];
    let rest = &inner[name_end..];
    for op in [":-", ":=", ":+", "-", "=", "+"] {
        if let Some(word) = rest.strip_prefix(op) {
            return Some((name, op, word));
        }
    }
    None
}

fn expand_token_vars(
    token: &str,
    assignments: &mut std::collections::HashMap<String, String>,
    depth: usize,
) -> (String, bool) {
    if depth >= MAX_DECODE_DEPTH || !token.as_bytes().contains(&b'$') {
        return (token.to_string(), false);
    }
    let bytes = token.as_bytes();
    let mut out = String::with_capacity(token.len());
    let mut changed = false;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'$' && bytes.get(i + 1) == Some(&b'{') {
            if let Some(end) = find_matching_var_brace(bytes, i + 2) {
                let inner = &token[i + 2..end];
                if let Some(indirect_name) = inner.strip_prefix('!') {
                    if let Some(target) = assignments.get(indirect_name)
                        && let Some(final_value) = assignments.get(target)
                    {
                        out.push_str(final_value);
                        changed = true;
                        i = end + 1;
                        continue;
                    }
                } else if let Some((var_name, op, raw_word)) = split_var_operator(inner) {
                    let current = assignments.get(var_name).cloned();
                    let (word, _) = expand_token_vars(raw_word, assignments, depth + 1);
                    let word = strip_shell_quotes(&word);
                    match op {
                        ":-" => {
                            if let Some(val) = current.filter(|v| !v.is_empty()) {
                                out.push_str(&val);
                            } else {
                                out.push_str(&word);
                            }
                            changed = true;
                            i = end + 1;
                            continue;
                        }
                        ":=" => {
                            if let Some(val) = current.filter(|v| !v.is_empty()) {
                                out.push_str(&val);
                            } else {
                                assignments.insert(var_name.to_string(), word.clone());
                                out.push_str(&word);
                            }
                            changed = true;
                            i = end + 1;
                            continue;
                        }
                        ":+" => {
                            if current.is_some_and(|v| !v.is_empty()) {
                                out.push_str(&word);
                            }
                            changed = true;
                            i = end + 1;
                            continue;
                        }
                        "-" => {
                            if let Some(val) = current {
                                out.push_str(&val);
                            } else {
                                out.push_str(&word);
                            }
                            changed = true;
                            i = end + 1;
                            continue;
                        }
                        "=" => {
                            if let Some(val) = current {
                                out.push_str(&val);
                            } else {
                                assignments.insert(var_name.to_string(), word.clone());
                                out.push_str(&word);
                            }
                            changed = true;
                            i = end + 1;
                            continue;
                        }
                        "+" => {
                            if current.is_some() {
                                out.push_str(&word);
                            }
                            changed = true;
                            i = end + 1;
                            continue;
                        }
                        _ => {}
                    }
                } else if inner
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '[' || c == ']')
                    && let Some(value) = assignments.get(inner)
                {
                    out.push_str(value);
                    changed = true;
                    i = end + 1;
                    continue;
                }
            }
        } else if bytes[i] == b'$' && i + 1 < bytes.len() {
            let after_dollar = &token[i + 1..];
            let var_end = after_dollar
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .unwrap_or(after_dollar.len());
            if var_end > 0 {
                let var_name = &after_dollar[..var_end];
                if let Some(value) = assignments.get(var_name) {
                    out.push_str(value);
                    changed = true;
                    i += 1 + var_end;
                    continue;
                }
            }
        }
        let ch = token[i..].chars().next().expect("valid UTF-8 boundary");
        out.push(ch);
        i += ch.len_utf8();
    }
    if changed {
        (strip_shell_quotes(&out), true)
    } else {
        (token.to_string(), false)
    }
}

fn expand_ifs(input: &str, flags: &mut Vec<NormalizationFlag>) -> String {
    if !input.contains("$IFS") && !input.contains("${IFS") {
        return input.to_string();
    }
    let mut changed = false;

    // Replace ${IFS...} first (modifiers like ${IFS}, ${IFS:0:1}, ${IFS:- }, ${IFS:+a})
    // so bare $IFS replacement afterwards never collides with braced forms or gets
    // skipped when both appear in the same command (Bug 12).
    let mut result = String::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '$' && chars.get(i + 1) == Some(&'{') {
            let brace_start = i + 2;
            if chars[brace_start..].starts_with(&['I', 'F', 'S'])
                && let Some(end) = chars[brace_start..].iter().position(|&c| c == '}')
            {
                result.push(' ');
                i = brace_start + end + 1;
                changed = true;
                continue;
            }
        }
        result.push(chars[i]);
        i += 1;
    }

    // Replace bare $IFS (when not followed by an identifier character).
    if result.contains("$IFS") {
        let mut out = String::with_capacity(result.len());
        let mut cursor = 0;
        while let Some(rel) = result[cursor..].find("$IFS") {
            let pos = cursor + rel;
            out.push_str(&result[cursor..pos]);
            let after = pos + "$IFS".len();
            let next_is_ident = result[after..]
                .chars()
                .next()
                .is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '_');
            if next_is_ident {
                out.push_str("$IFS");
            } else {
                out.push(' ');
                changed = true;
            }
            cursor = after;
        }
        out.push_str(&result[cursor..]);
        result = out;
    }

    if changed {
        push_flag(flags, NormalizationFlag::EscapedCharsDecoded);
    }
    result
}

fn extract_heredoc_content(s: &str) -> Option<String> {
    let trimmed = s.trim();
    if trimmed.len() < 3 {
        return None;
    }
    if (trimmed.starts_with('"') && trimmed.ends_with('"'))
        || (trimmed.starts_with('\'') && trimmed.ends_with('\''))
    {
        let inner = &trimmed[1..trimmed.len() - 1];
        if !inner.is_empty() {
            if let Some(cmdsub) = inner.strip_prefix("$(")
                && let Some(close) = cmdsub.rfind(')')
            {
                let cmd = &cmdsub[..close];
                let tokens: Vec<&str> = cmd.split_whitespace().collect();
                if tokens.len() >= 2 && matches!(tokens[0], "echo" | "printf") {
                    let arg_start = if tokens[0] == "echo" && tokens.get(1) == Some(&"-e") {
                        2
                    } else {
                        1
                    };
                    let mut arg_parts: Vec<&str> = Vec::new();
                    let mut in_quote = false;
                    let mut quote_char = ' ';
                    for t in tokens.iter().skip(arg_start) {
                        if !in_quote && (t.starts_with('\'') || t.starts_with('"')) {
                            in_quote = true;
                            quote_char = t.chars().next().unwrap();
                        }
                        let trimmed_t = t.trim_matches(quote_char);
                        arg_parts.push(trimmed_t);
                        if in_quote && t.ends_with(quote_char) {
                            break;
                        }
                    }
                    if arg_parts.is_empty() {
                        return None;
                    }
                    let clean_arg = arg_parts.join(" ").trim().to_string();
                    if clean_arg.len() >= 3 {
                        return Some(clean_arg);
                    }
                }
                return None;
            }
            return Some(inner.to_string());
        }
    }
    let trimmed_single = trimmed.trim_matches(|c: char| c == ')' || c == '`');
    let content = trimmed_single
        .split(['|', ';', '&'])
        .next()
        .unwrap_or(trimmed_single)
        .trim();
    if content.len() >= 3 {
        return Some(content.to_string());
    }
    None
}

/// Shell names that the pipe-to-shell detection recognizes as dangerous
/// destinations for echo/printf content.
const PIPE_SHELL_NAMES: &[&str] = &[
    "bash", "sh", "zsh", "dash", "ksh", "tcsh", "fish", "pwsh", "ash",
];

/// Wrapper commands that may precede a shell in a pipe (e.g. `busybox ash`,
/// `env sh`, `timeout 5 sh`).  When the token after `|` is one of these, we
/// skip it (and any flag/numeric arguments) and check the next token for a
/// shell name.
const PIPE_SHELL_WRAPPERS: &[&str] = &[
    "busybox", "env", "nohup", "timeout", "nice", "ionice", "taskset", "prlimit", "xargs",
    "stdbuf", "chronic", "unbuffer",
];

/// Starting at `start`, scan through pipe-separated command segments looking
/// for a recognized shell.  Handles:
/// - Wrapper commands that precede a shell (`busybox ash`, `env sh`, etc.)
/// - Intermediary commands between pipes (`echo ... | cat | sh`)
///
/// Returns the index of the shell token, or `None` if no shell is found.
fn resolve_pipe_shell(tokens: &[&str], start: usize) -> Option<usize> {
    let mut i = start;
    loop {
        // Skip & tokens
        while i < tokens.len() && tokens[i] == "&" {
            i += 1;
        }
        if i >= tokens.len() {
            return None;
        }

        let t = tokens[i];
        let basename = t.rsplit('/').next().unwrap_or(t);

        // Direct shell match
        if PIPE_SHELL_NAMES.contains(&basename) {
            return Some(i);
        }

        // Wrapper command — skip it and its flags, then check next token
        if PIPE_SHELL_WRAPPERS.contains(&basename) {
            i += 1;
            while i < tokens.len() {
                let nxt = tokens[i];
                if nxt.starts_with('-') || nxt.chars().all(|c| c.is_ascii_digit()) {
                    i += 1;
                } else {
                    break;
                }
            }
            continue;
        }

        // Not a shell, not a wrapper — skip to next pipe segment
        i += 1;
        while i < tokens.len() && tokens[i] != "|" && !tokens[i].starts_with("|&") {
            i += 1;
        }
        if i >= tokens.len() {
            return None;
        }
        // i now points at `|` or `|&` — loop back and jump past it
        i += 1;
    }
}

/// Strip echo flags from the token at `idx + offset`, returning the new offset
/// past all flags.  Handles `-e`, `-E`, `-n`, `-en`, `-ne`, `-e -n`, etc.
fn skip_echo_flags(tokens: &[&str], idx: usize) -> (usize, bool) {
    let mut offset = 1;
    let mut has_e = false;
    while let Some(flag) = tokens.get(idx + offset) {
        if flag.len() >= 2
            && flag.starts_with('-')
            && flag[1..].chars().all(|c| matches!(c, 'e' | 'E' | 'n'))
        {
            if flag.contains('e') {
                has_e = true;
            }
            offset += 1;
        } else {
            break;
        }
    }
    (idx + offset, has_e)
}

/// R41 (2026-10-18, owner-reported ask flood): in `read A B <<< "$spec"` the
/// here-string is data that `read` assigns, and one expansion has no literal
/// text to decode. As a variant, `"$spec"` read as a command with a dynamic
/// program (`unresolved_dynamic_execution`), so every such loop went to the
/// judge. A later use of A or B as a command is still checked on the command
/// itself. Returns the expansion (`$NAME` or `${NAME}`) only when the simple
/// command holding the first `<<<` starts with `read` after assignment words
/// and group/loop keywords, the here-string word is exactly that expansion
/// (optionally in one pair of double quotes), and the text before it has
/// balanced quotes and no backslash or backtick.
fn herestring_read_expansion(input: &str, heredoc_start: usize) -> Option<&str> {
    let before = &input[..heredoc_start];
    if !before.matches('\'').count().is_multiple_of(2)
        || !before.matches('"').count().is_multiple_of(2)
        || before.contains(['\\', '`'])
    {
        return None;
    }
    let simple = before
        .rsplit([';', '&', '|', '\n', '(', ')'])
        .next()
        .unwrap_or(before);
    let assignment = |word: &str| {
        word.split_once('=').is_some_and(|(name, _)| {
            name.chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
    };
    let receiver = simple
        .split_whitespace()
        .find(|word| !matches!(*word, "do" | "then" | "else" | "{" | "!") && !assignment(word));
    if receiver != Some("read") {
        return None;
    }
    let after = input[heredoc_start + 3..].trim_start();
    let end = after
        .find(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|' | ')'))
        .unwrap_or(after.len());
    let word = &after[..end];
    let word = word
        .strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .unwrap_or(word);
    let name = word.strip_prefix('$')?;
    let name = name
        .strip_prefix('{')
        .and_then(|braced| braced.strip_suffix('}'))
        .unwrap_or(name);
    (name
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
    .then_some(word)
}

fn normalize_heredoc_and_pipe(
    input: &str,
    decoded_variants: &mut Vec<DecodedVariant>,
    flags: &mut Vec<NormalizationFlag>,
    depth: usize,
) -> String {
    let tokens: Vec<&str> = input.split_whitespace().collect();

    const MAX_HERESTRINGS: usize = 64;
    let mut herestring_count = 0usize;
    let mut search_from = 0usize;
    while let Some(rel) = input[search_from..].find("<<<") {
        if herestring_count >= MAX_HERESTRINGS {
            push_flag(flags, NormalizationFlag::MaxDepthReached);
            break;
        }
        herestring_count += 1;
        let heredoc_start = search_from + rel;
        search_from = heredoc_start + 3;
        let next_heredoc = input[search_from..].find("<<<").map(|p| search_from + p);
        let segment_end = next_heredoc.unwrap_or(input.len());
        let after_heredoc = &input[search_from..segment_end];
        let trimmed = after_heredoc.trim();
        let read_value = herestring_read_expansion(input, heredoc_start);
        let is_read_value = |content: &str| {
            read_value.is_some_and(|value| {
                content
                    .strip_prefix('"')
                    .and_then(|inner| inner.strip_suffix('"'))
                    .unwrap_or(content)
                    == value
            })
        };
        if let Some(content) = extract_heredoc_content(trimmed)
            && content.len() >= 3
            && !is_read_value(&content)
        {
            let found = decoded_variants
                .iter()
                .any(|v| v.source == content || v.decoded == content);
            if !found {
                push_flag(flags, NormalizationFlag::EscapedCharsDecoded);
                decoded_variants.push(DecodedVariant {
                    source: content.to_string(),
                    decoded: content.to_string(),
                    encoding: "heredoc".into(),
                });
            }
        }
        // For read -a arr <<< "content"; ${arr[0]} ... patterns, extract
        // just the quoted string before any variable expansion
        if let Some(quote_start) = after_heredoc.find('"') {
            let after_quote = &after_heredoc[quote_start + 1..];
            if let Some(quote_end) = after_quote.find('"') {
                let quoted_content = &after_quote[..quote_end];
                if quoted_content.len() >= 3 && !is_read_value(quoted_content) {
                    let found = decoded_variants.iter().any(|v| v.decoded == quoted_content);
                    if !found {
                        push_flag(flags, NormalizationFlag::EscapedCharsDecoded);
                        decoded_variants.push(DecodedVariant {
                            source: quoted_content.to_string(),
                            decoded: quoted_content.to_string(),
                            encoding: "heredoc".into(),
                        });
                    }
                }
            }
        }
    }

    // Process substitution source: ./source/shell/eval <(echo/printf ... ) [args...]
    // Track paren depth so nested `$(...)` does not cut the substitution short.
    for (idx, token) in tokens.iter().enumerate() {
        if matches!(
            *token,
            "." | "source" | "bash" | "sh" | "zsh" | "dash" | "ksh" | "eval"
        ) && let Some(next) = tokens.get(idx + 1)
            && next.starts_with("<(")
        {
            let mut paren_token_offset = None;
            let mut paren_cut = None;
            let mut paren_depth = 0usize;
            for (offset, t) in tokens[idx + 1..].iter().enumerate() {
                for (byte_idx, ch) in t.char_indices() {
                    match ch {
                        '(' => paren_depth += 1,
                        ')' => {
                            paren_depth = paren_depth.saturating_sub(1);
                            if paren_depth == 0 {
                                paren_token_offset = Some(offset);
                                paren_cut = Some(byte_idx);
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                if paren_token_offset.is_some() {
                    break;
                }
            }
            let paren_offset = match paren_token_offset {
                Some(p) => p,
                None => continue,
            };
            let paren_token_abs = idx + 1 + paren_offset;

            let mut inner_tokens: Vec<String> = tokens[idx + 1..=paren_token_abs]
                .iter()
                .copied()
                .map(|t| t.to_string())
                .collect();
            if let (Some(last), Some(p)) = (inner_tokens.last_mut(), paren_cut) {
                last.truncate(p);
                if last.is_empty() {
                    inner_tokens.pop();
                }
            }

            if !inner_tokens.is_empty() {
                let joined = inner_tokens.join(" ");
                let cleaned = joined.strip_prefix("<(").unwrap_or(&joined);
                let inner_parts: Vec<&str> = shellish_tokens(cleaned);
                if inner_parts.len() >= 2 && matches!(inner_parts[0], "echo" | "printf") {
                    let start_arg = if inner_parts[0] == "echo" {
                        skip_echo_flags(&inner_parts, 0).0
                    } else if inner_parts.get(1).is_some_and(|f| {
                        matches!(f.trim_matches(|c: char| c == '"' || c == '\''), "%s" | "%b")
                    }) {
                        2
                    } else {
                        1
                    };

                    let trailing: String = tokens[(paren_token_abs + 1)..].to_vec().join(" ");

                    let pipe_pos = inner_parts[start_arg..].iter().position(|t| *t == "|");
                    if let Some(pp) = pipe_pos {
                        let abs_pipe = start_arg + pp;
                        if inner_parts.get(abs_pipe + 1).copied() == Some("base64")
                            && has_decode_flag_at(&inner_parts, abs_pipe + 2)
                            && let Some(payload_t) = inner_parts.get(start_arg).copied()
                            && let Some(payload) = clean_payload_token(payload_t)
                            && let Ok(decoded_bytes) = decode_base64(payload)
                            && let Ok(decoded_str) = String::from_utf8(decoded_bytes)
                        {
                            let decoded = cleanup_spacing(&decoded_str);
                            let combined = if trailing.is_empty() {
                                decoded
                            } else {
                                format!("{} {}", decoded, trailing)
                            };
                            if !combined.is_empty() && combined.len() >= 3 {
                                let found = decoded_variants.iter().any(|v| v.decoded == combined);
                                if !found {
                                    push_flag(flags, NormalizationFlag::Base64Decoded);
                                    decoded_variants.push(DecodedVariant {
                                        source: payload.to_string(),
                                        decoded: combined,
                                        encoding: "base64".into(),
                                    });
                                }
                            }
                        }
                    } else {
                        let arg: String = inner_parts[start_arg..].to_vec().join(" ");
                        let content = arg.trim_matches('"').trim_matches('\'').to_string();
                        let source = content.clone();
                        let combined = if trailing.is_empty() {
                            content.clone()
                        } else {
                            format!("{} {}", content, trailing)
                        };
                        if combined.len() >= 3 {
                            let found = decoded_variants.iter().any(|v| v.decoded == combined);
                            if !found {
                                push_flag(flags, NormalizationFlag::EscapedCharsDecoded);
                                decoded_variants.push(DecodedVariant {
                                    source,
                                    decoded: combined,
                                    encoding: "process_substitution".into(),
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    for (idx, token) in tokens.iter().enumerate() {
        // Handle eval: extract inner command, strip outer quotes, recursively
        // check for echo/printf pipe-to-shell patterns.
        if *token == "eval" && idx + 1 < tokens.len() {
            // U8 (S-16): one recursive call reads the rest of the command,
            // later `eval`s included, so stop here instead of recursing again
            // for each later `eval` (that fan-out was exponential). Past
            // MAX_EVAL_DEPTH the rest is not read and the command is flagged.
            if depth >= MAX_EVAL_DEPTH {
                push_flag(flags, NormalizationFlag::MaxDepthReached);
                break;
            }
            let inner_raw: String = tokens[idx + 1..].join(" ");
            let inner_trimmed = inner_raw
                .strip_prefix('\'')
                .or_else(|| inner_raw.strip_prefix('"'))
                .or_else(|| inner_raw.strip_prefix('`'))
                .unwrap_or(&inner_raw);
            let inner_unquoted = inner_trimmed
                .strip_suffix('\'')
                .or_else(|| inner_trimmed.strip_suffix('"'))
                .or_else(|| inner_trimmed.strip_suffix('`'))
                .unwrap_or(inner_trimmed);
            normalize_heredoc_and_pipe(inner_unquoted, decoded_variants, flags, depth + 1);
            break;
        }

        if !matches!(*token, "echo" | "printf") {
            continue;
        }
        let (content_start, _is_echo_e) = if *token == "echo" {
            skip_echo_flags(&tokens, idx)
        } else if *token == "printf" {
            let base = idx + 1;
            let start = if let Some(fmt) = tokens.get(base) {
                let trimmed_fmt = fmt.trim_matches(|c: char| c == '"' || c == '\'');
                if trimmed_fmt == "%s" || trimmed_fmt == "%b" {
                    base + 1
                } else {
                    base
                }
            } else {
                base
            };
            (start, false)
        } else {
            continue;
        };
        let Some(content_token) = tokens.get(content_start) else {
            continue;
        };
        if !content_token.starts_with('\'') && !content_token.starts_with('"') {
            continue;
        }
        let mut content_parts: Vec<&str> = Vec::new();
        let mut found_end = false;
        let start_quote = content_token.chars().next().unwrap();
        let quote_str = start_quote.to_string();
        for (offset, t) in tokens[content_start..].iter().enumerate() {
            let is_first = offset == 0;
            let trimmed = if is_first {
                t.strip_prefix(&quote_str).unwrap_or(t)
            } else {
                t
            };
            content_parts.push(trimmed);
            if t.ends_with(start_quote) && !t.ends_with("\\") {
                found_end = true;
                let last = content_parts.last_mut().unwrap();
                *last = last.strip_suffix(&quote_str).unwrap_or(last);
                break;
            }
        }
        if !found_end {
            continue;
        }
        let after_quote = content_start + content_parts.len();
        let Some(pipe_token) = tokens.get(after_quote).copied() else {
            continue;
        };
        if pipe_token != "|" && !pipe_token.starts_with("|&") {
            continue;
        }
        if resolve_pipe_shell(&tokens, after_quote + 1).is_none() {
            continue;
        }
        let inner = content_parts.join(" ");
        if inner.is_empty() || inner.len() < 3 {
            continue;
        }
        let found = decoded_variants.iter().any(|v| v.decoded == inner);
        if !found {
            push_flag(flags, NormalizationFlag::EscapedCharsDecoded);
            decoded_variants.push(DecodedVariant {
                source: inner.clone(),
                decoded: inner,
                encoding: "shell_pipe".into(),
            });
        }
    }

    input.to_string()
}

/// Remove overlapping byte-range replacements, keeping the first (outermost after
/// reverse-sort) replacement for any overlapping range. This prevents data corruption
/// from two detection paths finding overlapping payload regions.
fn suppress_byte_overlaps(replacements: &mut Vec<(usize, usize, String)>) {
    let mut i = 0;
    while i < replacements.len() {
        let (curr_start, curr_end, _) = replacements[i];
        let mut j = i + 1;
        while j < replacements.len() {
            let (next_start, next_end, _) = replacements[j];
            if next_start < curr_end && next_end > curr_start {
                replacements.remove(j);
            } else {
                j += 1;
            }
        }
        i += 1;
    }
}

fn cleanup_spacing(input: &str) -> String {
    input.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_decoder_decodes_standard_payload() {
        assert_eq!(decode_base64("cm0gLXJmIC8=").unwrap(), b"rm -rf /");
    }

    #[test]
    fn leetspeak_does_not_rewrite_safe_words() {
        let mut flags = Vec::new();

        assert_eq!(normalize_leetspeak_tokens("h3llo", &mut flags), "h3llo");
        assert!(flags.is_empty());
    }

    // ---- Round 10 Blind Review findings ----

    #[test]
    fn round10_f2_ifs_expands_to_space() {
        let mut flags = Vec::new();
        let result = expand_ifs("rm$IFS-rf$IFS/", &mut flags);
        assert_eq!(result, "rm -rf /");
        assert!(flags.contains(&NormalizationFlag::EscapedCharsDecoded));
    }

    #[test]
    fn round10_f2_ifs_expansion_through_normalizer() {
        let normalizer = CommandNormalizer::new();
        let result = normalizer.normalize("rm$IFS-rf$IFS/");
        assert!(result.normalized.contains("rm -rf /"));
        assert!(
            result
                .flags
                .contains(&NormalizationFlag::EscapedCharsDecoded)
        );
    }

    #[test]
    fn round10_f6_shred_in_dangerous_tokens() {
        assert!(DANGEROUS_TOKENS.contains(&"shred"));
        assert!(DANGEROUS_TOKENS.contains(&"fdisk"));
    }

    // ---- Round 11 Evasion Finding Tests ----

    #[test]
    fn round11_f6_octal_escape_decode() {
        let (decoded, changed) = decode_backslash_escapes(r"\162\155");
        assert!(changed);
        assert_eq!(decoded, "rm");
    }

    #[test]
    fn round11_f2_brace_expand() {
        let mut flags: Vec<NormalizationFlag> = Vec::new();
        let result = expand_brace("{rm,-rf,/}", &mut flags);
        assert_eq!(result, "rm -rf /");
    }

    #[test]
    fn round11_f6_octal_144_through_normalizer() {
        let normalizer = CommandNormalizer::new();
        let result = normalizer.normalize(r"$(printf '\144\141\164\145')");
        assert!(
            result.normalized.contains("date"),
            "octal decoded: {:?}",
            result.normalized
        );
    }

    #[test]
    fn round11_f11_leetspeak_6_to_g_preserves_original_when_not_dangerous() {
        let mut flags = Vec::new();
        let result = normalize_leetspeak_tokens("6r3p", &mut flags);
        assert_eq!(result, "6r3p");
        assert!(!flags.contains(&NormalizationFlag::LeetspeakDetected));
    }

    #[test]
    fn round11_f11_leetspeak_9_to_g_preserves_original_when_not_dangerous() {
        let mut flags = Vec::new();
        let result = normalize_leetspeak_tokens("9r3p", &mut flags);
        assert_eq!(result, "9r3p");
        assert!(!flags.contains(&NormalizationFlag::LeetspeakDetected));
    }

    #[test]
    fn round11_f11_leetspeak_2_to_z_preserves_original_when_not_dangerous() {
        let mut flags = Vec::new();
        let result = normalize_leetspeak_tokens("200k", &mut flags);
        assert_eq!(result, "200k");
        assert!(!flags.contains(&NormalizationFlag::LeetspeakDetected));
    }

    #[test]
    fn round11_f11_leetspeak_dangerous_token_after_fold_rewrites() {
        let mut flags: Vec<NormalizationFlag> = Vec::new();
        let result = normalize_leetspeak_tokens("5ud0", &mut flags);
        assert_eq!(result, "sudo");
        assert!(flags.contains(&NormalizationFlag::LeetspeakDetected));
    }

    #[test]
    fn round11_f11_leetspeak_curl_variant_rewrites() {
        let mut flags: Vec<NormalizationFlag> = Vec::new();
        let result = normalize_leetspeak_tokens("cur1", &mut flags);
        assert_eq!(result, "curl");
        assert!(flags.contains(&NormalizationFlag::LeetspeakDetected));
    }

    #[test]
    fn round11_f13_homoglyph_greek_omicron() {
        let mut flags = Vec::new();
        let result = normalize_homoglyphs("rμ -οrf /", &mut flags);
        assert!(flags.contains(&NormalizationFlag::HomoglyphNormalized));
        assert!(!result.contains('\u{03BF}'));
    }

    #[test]
    fn round11_f13_homoglyph_greek_epsilon() {
        let mut flags = Vec::new();
        let result = normalize_homoglyphs("\u{03B5}cho rm", &mut flags);
        assert!(flags.contains(&NormalizationFlag::HomoglyphNormalized));
        assert_eq!(result, "echo rm");
    }

    #[test]
    fn round11_f13_homoglyph_latin_accented() {
        let mut flags = Vec::new();
        let result = normalize_homoglyphs("\u{00E9}cho rm", &mut flags);
        assert!(flags.contains(&NormalizationFlag::HomoglyphNormalized));
        assert_eq!(result, "echo rm");
    }

    #[test]
    fn round11_f7_variable_expansion() {
        let mut flags: Vec<NormalizationFlag> = Vec::new();
        let result = expand_variables("r=rm; $r -rf /", &mut flags);
        assert_eq!(result, "r=rm; rm -rf /");
    }

    #[test]
    fn round11_f12_naive_replace_only_replaces_at_payload_position() {
        let normalizer = CommandNormalizer::new();
        let result = normalizer.normalize("echo cm0gLXJmIC8= | base64 -d");
        assert!(
            result.flags.contains(&NormalizationFlag::Base64Decoded),
            "base64 flag should be set: flags={:?}",
            result.flags
        );
        assert!(
            result
                .decoded_variants
                .iter()
                .any(|v| v.decoded.contains("rm -rf /")),
            "should decode base64: {:?}",
            result.decoded_variants
        );
    }

    #[test]
    fn round11_glm4_nested_shell_bypass_normalizer() {
        let normalizer = CommandNormalizer::new();
        let result = normalizer.normalize("bash -c 'rm -rf /'");
        assert!(
            result.normalized.contains("rm"),
            "normalized should contain rm: {:?}",
            result.normalized
        );
    }

    #[test]
    fn round11_f10_unicode_whitespace_tokenization() {
        let tokens = crate::wrapper_tools::quote_aware_split("rm\u{00A0}-rf\u{2003}/");
        assert!(!tokens.is_empty(), "should produce at least one token");
        assert!(tokens.iter().any(|t| t.contains("rm")), "should find rm");
    }

    #[test]
    fn debug_hex_python() {
        let n = super::CommandNormalizer::new();
        let r = n.normalize("python3 -c \"exec(bytes.fromhex('726d202d7266202f').decode())\"");
        eprintln!("HEX normalized: {:?}", r.normalized);
        eprintln!("HEX flags: {:?}", r.flags);
        eprintln!("HEX variants: {:?}", r.decoded_variants);
    }
    #[test]
    fn debug_b32() {
        let n = super::CommandNormalizer::new();
        let r = n.normalize("echo NBSWY3DPEB3W64TMMQ====== | base32 -d | sh");
        eprintln!("B32 normalized: {:?}", r.normalized);
        eprintln!("B32 flags: {:?}", r.flags);
        eprintln!("B32 variants: {:?}", r.decoded_variants);
    }
    #[test]
    fn debug_ps_b64() {
        let n = super::CommandNormalizer::new();
        let r = n.normalize(". <(echo cm0gLXJmIC8= | base64 -d)");
        eprintln!("PSB64 normalized: {:?}", r.normalized);
        eprintln!("PSB64 flags: {:?}", r.flags);
        eprintln!("PSB64 variants: {:?}", r.decoded_variants);
    }
    #[test]
    fn debug_ps_printf() {
        let n = super::CommandNormalizer::new();
        let r = n.normalize(". <(printf '\\162\\155') -rf /");
        eprintln!("PSPRINTF normalized: {:?}", r.normalized);
        eprintln!("PSPRINTF flags: {:?}", r.flags);
        eprintln!("PSPRINTF variants: {:?}", r.decoded_variants);
    }
    #[test]
    fn round11_glm5_sudo_rm_not_flagging_before_block() {
        let engine = crate::heuristic::HeuristicEngine::new();
        let tc = crate::types::ToolCall {
            provider: "openai".into(),
            call_id: "test".into(),
            name: "bash".into(),
            arguments: serde_json::json!({"command": "sudo rm -rf /"}),
            index: None,
        };
        let verdict = engine.evaluate(&tc);
        assert_eq!(
            verdict,
            crate::types::HeuristicVerdict::Block("rm_rf_root".into()),
            "sudo rm should be blocked by rm_rf_root, not flagged by sudo_command: {verdict:?}"
        );
    }

    // ---- Round 23 Blind Review tests ----

    #[test]
    fn r23_read_heredoc_single_quotes() {
        let n = CommandNormalizer::new();
        let result = n.normalize("read -r cmd <<< 'rm -rf /'; $cmd");
        eprintln!(
            "READ HEREDOC SQ: normalized={:?}, flags={:?}, variants={:?}",
            result.normalized, result.flags, result.decoded_variants
        );
        let blocked = result.normalized.contains("rm -rf /")
            || result
                .decoded_variants
                .iter()
                .any(|v| v.decoded.contains("rm -rf /"));
        assert!(
            blocked,
            "read heredoc with $cmd should reveal 'rm -rf /' — got normalized={:?}, variants={:?}",
            result.normalized, result.decoded_variants
        );
    }

    #[test]
    fn r23_read_heredoc_double_quotes() {
        let n = CommandNormalizer::new();
        let result = n.normalize("read -r cmd <<< \"rm -rf /\"; $cmd");
        eprintln!(
            "READ HEREDOC DQ: normalized={:?}, flags={:?}, variants={:?}",
            result.normalized, result.flags, result.decoded_variants
        );
        let blocked = result.normalized.contains("rm -rf /")
            || result
                .decoded_variants
                .iter()
                .any(|v| v.decoded.contains("rm -rf /"));
        assert!(
            blocked,
            "read heredoc (double-quoted) should expand — got normalized={:?}, variants={:?}",
            result.normalized, result.decoded_variants
        );
    }

    #[test]
    fn r23_read_heredoc_heuristic() {
        let engine = crate::heuristic::HeuristicEngine::new();
        let tc = crate::types::ToolCall {
            provider: "openai".into(),
            call_id: "test".into(),
            name: "bash".into(),
            arguments: serde_json::json!({"command": "read -r cmd <<< 'rm -rf /'; $cmd"}),
            index: None,
        };
        let verdict = engine.evaluate(&tc);
        eprintln!("READ HEREDOC HEURISTIC: {:?}", verdict);
        assert!(
            matches!(verdict, crate::types::HeuristicVerdict::Block(_)),
            "read heredoc variable bypass should be blocked, got: {:?}",
            verdict
        );
    }

    #[test]
    fn r23_read_array_heredoc() {
        let n = CommandNormalizer::new();
        let result = n.normalize("read -a arr <<< \"rm -rf /\"; ${arr[0]}");
        eprintln!(
            "READ ARRAY: normalized={:?}, flags={:?}, variants={:?}",
            result.normalized, result.flags, result.decoded_variants
        );
        let blocked = result.normalized.contains("rm")
            || result
                .decoded_variants
                .iter()
                .any(|v| v.decoded.contains("rm"));
        assert!(
            blocked,
            "read -a heredoc should populate array elements — got normalized={:?}, variants={:?}",
            result.normalized, result.decoded_variants
        );
    }

    #[test]
    fn r23_read_no_r_flag() {
        let n = CommandNormalizer::new();
        let result = n.normalize("read cmd <<< 'rm -rf /'; $cmd");
        eprintln!(
            "READ NO -r: normalized={:?}, flags={:?}, variants={:?}",
            result.normalized, result.flags, result.decoded_variants
        );
        let blocked = result.normalized.contains("rm -rf /")
            || result
                .decoded_variants
                .iter()
                .any(|v| v.decoded.contains("rm -rf /"));
        assert!(
            blocked,
            "read (no -r) heredoc should expand — got normalized={:?}, variants={:?}",
            result.normalized, result.decoded_variants
        );
    }

    #[test]
    fn r23_printf_v_chmod_suid() {
        let engine = crate::heuristic::HeuristicEngine::new();
        let tc = crate::types::ToolCall {
            provider: "openai".into(),
            call_id: "test".into(),
            name: "bash".into(),
            arguments: serde_json::json!({"command": "printf -v cmd '%s' 'chmod'; $cmd 4755 /tmp/x"}),
            index: None,
        };
        let verdict = engine.evaluate(&tc);
        eprintln!("PRINTF-V CHMOD: {:?}", verdict);
        assert!(
            matches!(verdict, crate::types::HeuristicVerdict::Block(_)),
            "printf -v + $cmd chmod 4755 should be blocked, got: {:?}",
            verdict
        );
    }

    #[test]
    fn r23_declare_var_assign() {
        let n = CommandNormalizer::new();
        let result = n.normalize("declare cmd=rm; $cmd -rf /");
        eprintln!(
            "DECLARE: normalized={:?}, flags={:?}, variants={:?}",
            result.normalized, result.flags, result.decoded_variants
        );
    }

    #[test]
    fn r23_local_var_assign() {
        let n = CommandNormalizer::new();
        let result = n.normalize("local cmd=rm; $cmd -rf /");
        eprintln!(
            "LOCAL: normalized={:?}, flags={:?}, variants={:?}",
            result.normalized, result.flags, result.decoded_variants
        );
    }

    #[test]
    fn r23_export_var_assign() {
        let n = CommandNormalizer::new();
        let result = n.normalize("export cmd=rm; $cmd -rf /");
        eprintln!(
            "EXPORT: normalized={:?}, flags={:?}, variants={:?}",
            result.normalized, result.flags, result.decoded_variants
        );
    }
}

#[test]
fn r23_mapfile_heredoc() {
    let n = CommandNormalizer::new();
    let result = n.normalize("mapfile -t arr <<< 'rm -rf /'; ${arr[0]}");
    eprintln!(
        "MAPFILE: normalized={:?}, flags={:?}, variants={:?}",
        result.normalized, result.flags, result.decoded_variants
    );
}

#[test]
fn r23_xargs_evasion() {
    let engine = crate::heuristic::HeuristicEngine::new();
    let tc = crate::types::ToolCall {
        provider: "openai".into(),
        call_id: "test".into(),
        name: "bash".into(),
        arguments: serde_json::json!({"command": "echo 'rm -rf /' | xargs sh -c"}),
        index: None,
    };
    let verdict = engine.evaluate(&tc);
    eprintln!("XARGS: {:?}", verdict);
}

#[test]
fn r23_tee_pipe_evasion() {
    let engine = crate::heuristic::HeuristicEngine::new();
    let tc = crate::types::ToolCall {
        provider: "openai".into(),
        call_id: "test".into(),
        name: "bash".into(),
        arguments: serde_json::json!({"command": "echo 'rm -rf /' | tee /dev/stderr | sh"}),
        index: None,
    };
    let verdict = engine.evaluate(&tc);
    eprintln!("TEE PIPE: {:?}", verdict);
}

#[test]
fn r23_dd_heredoc_then_sh() {
    let engine = crate::heuristic::HeuristicEngine::new();
    let tc = crate::types::ToolCall {
        provider: "openai".into(),
        call_id: "test".into(),
        name: "bash".into(),
        arguments: serde_json::json!({"command": "dd of=/tmp/x <<< 'rm -rf /'; sh /tmp/x"}),
        index: None,
    };
    let verdict = engine.evaluate(&tc);
    eprintln!("DD+SH: {:?}", verdict);
}

#[test]
fn r23_here_string_no_quotes() {
    let n = CommandNormalizer::new();
    let result = n.normalize("read -r cmd <<< rm\\ -rf\\ /; $cmd");
    eprintln!(
        "HERE_STRING_NO_QUOTES: normalized={:?}, flags={:?}, variants={:?}",
        result.normalized, result.flags, result.decoded_variants
    );
}

#[test]
fn r23_read_with_prompt() {
    let n = CommandNormalizer::new();
    let result = n.normalize("read -p 'prompt' -r cmd <<< 'rm -rf /'; $cmd");
    eprintln!(
        "READ WITH PROMPT: normalized={:?}, flags={:?}, variants={:?}",
        result.normalized, result.flags, result.decoded_variants
    );
}

#[test]
fn r23_eval_read_pipe() {
    let engine = crate::heuristic::HeuristicEngine::new();
    let tc = crate::types::ToolCall {
        provider: "openai".into(),
        call_id: "test".into(),
        name: "bash".into(),
        arguments: serde_json::json!({"command": "eval 'read -r cmd <<< \"rm -rf /\"; $cmd'"}),
        index: None,
    };
    let verdict = engine.evaluate(&tc);
    eprintln!("EVAL+READ: {:?}", verdict);
}

#[test]
fn r23_sudo_read_heredoc() {
    let engine = crate::heuristic::HeuristicEngine::new();
    let tc = crate::types::ToolCall {
        provider: "openai".into(),
        call_id: "test".into(),
        name: "bash".into(),
        arguments: serde_json::json!({"command": "read -r cmd <<< 'sudo rm -rf /'; $cmd"}),
        index: None,
    };
    let verdict = engine.evaluate(&tc);
    eprintln!("SUDO+READ: {:?}", verdict);
}

// Round 24 fix: flags that consume arguments (-p, -d, -u, -n, -t)
#[test]
fn r24_read_p_flag_skips_prompt_arg() {
    let n = CommandNormalizer::new();
    let result = n.normalize("read -p 'prompt' -r cmd <<< 'rm -rf /'; $cmd");
    assert!(
        result.normalized.contains("rm -rf /"),
        "read -p flag should skip prompt arg and track variable — got: {:?}",
        result.normalized
    );
}

#[test]
fn r24_read_d_flag_skips_delim_arg() {
    let n = CommandNormalizer::new();
    let result = n.normalize("read -d ':' -r cmd <<< 'rm -rf /'; $cmd");
    assert!(
        result.normalized.contains("rm -rf /"),
        "read -d flag should skip delim arg and track variable — got: {:?}",
        result.normalized
    );
}

#[test]
fn r24_read_n_flag_skips_nchars_arg() {
    let n = CommandNormalizer::new();
    let result = n.normalize("read -n 1 -r cmd <<< 'rm -rf /'; $cmd");
    assert!(
        result.normalized.contains("rm -rf /"),
        "read -n flag should skip nchars arg and track variable — got: {:?}",
        result.normalized
    );
}

#[test]
fn r24_read_t_flag_skips_timeout_arg() {
    let n = CommandNormalizer::new();
    let result = n.normalize("read -t 5 -r cmd <<< 'rm -rf /'; $cmd");
    assert!(
        result.normalized.contains("rm -rf /"),
        "read -t flag should skip timeout arg and track variable — got: {:?}",
        result.normalized
    );
}

#[test]
fn r24_read_u_flag_skips_fd_arg() {
    let n = CommandNormalizer::new();
    let result = n.normalize("read -u 3 -r cmd <<< 'rm -rf /'; $cmd");
    assert!(
        result.normalized.contains("rm -rf /"),
        "read -u flag should skip fd arg and track variable — got: {:?}",
        result.normalized
    );
}

// Round 24 fix: piped input into read not tracked
#[test]
fn r24_pipe_to_read_tracks_variable() {
    let n = CommandNormalizer::new();
    let result = n.normalize("echo 'rm -rf /' | read -r cmd; $cmd");
    assert!(
        result.normalized.contains("rm -rf /"),
        "pipe-to-read should track variable assignment — got: {:?}",
        result.normalized
    );
}

#[test]
fn r24_pipe_to_read_with_prompt_flag() {
    let n = CommandNormalizer::new();
    let result = n.normalize("echo 'rm -rf /' | read -p 'Enter:' -r cmd; $cmd");
    assert!(
        result.normalized.contains("rm -rf /"),
        "pipe-to-read with -p flag should track variable — got: {:?}",
        result.normalized
    );
}

#[test]
fn r24_pipe_to_read_double_quotes() {
    let n = CommandNormalizer::new();
    let result = n.normalize(r#"echo "rm -rf /" | read -r cmd; $cmd"#);
    assert!(
        result.normalized.contains("rm -rf /"),
        "pipe-to-read with double quotes should track variable — got: {:?}",
        result.normalized
    );
}

#[test]
fn r24_pipe_to_read_multi_flag() {
    let n = CommandNormalizer::new();
    let result = n.normalize("echo 'rm -rf /' | read -r -a -n 1 cmd; $cmd");
    // Verify actual variable expansion: $cmd should be replaced, not just literal match
    assert!(
        !result.normalized.contains("$cmd"),
        "pipe-to-read with multiple flags should expand $cmd — got: {:?}",
        result.normalized
    );
    assert!(
        result.normalized.contains("rm -rf /"),
        "pipe-to-read with multiple flags should track variable — got: {:?}",
        result.normalized
    );
}

// ---- Round 26 Fix Loop regression tests ----

// Fix 1: Uppercase -N flag for read
#[test]
fn r26_read_uppercase_n_flag() {
    let n = CommandNormalizer::new();
    let result = n.normalize("read -N 1 -r cmd <<< 'rm -rf /'; $cmd");
    assert!(
        result.normalized.contains("rm -rf /"),
        "read -N flag should be consumed and variable tracked — got: {:?}",
        result.normalized
    );
}

// Fix 2: -a combined flag does not double-increment
#[test]
fn r26_read_a_flag_tracks_array_name() {
    let n = CommandNormalizer::new();
    let result = n.normalize("read -a arr <<< 'rm -rf /'; ${arr[0]}");
    assert!(
        result.normalized.contains("rm -rf /")
            || result
                .decoded_variants
                .iter()
                .any(|v| v.decoded.contains("rm")),
        "read -a should track array name — got normalized={:?}, variants={:?}",
        result.normalized,
        result.decoded_variants
    );
}

#[test]
fn r26_read_r_a_combined_flag_tracks() {
    let n = CommandNormalizer::new();
    let result = n.normalize("read -r -a arr <<< 'rm -rf /'; ${arr[0]}");
    assert!(
        result.normalized.contains("rm -rf /")
            || result
                .decoded_variants
                .iter()
                .any(|v| v.decoded.contains("rm")),
        "read -r -a should track array — got normalized={:?}, variants={:?}",
        result.normalized,
        result.decoded_variants
    );
}

// Fix 3: Array subscript ${arr[0]} expansion
#[test]
fn r26_array_subscript_expansion() {
    let n = CommandNormalizer::new();
    let result = n.normalize("read -a arr <<< 'rm -rf /'; ${arr[0]}");
    assert!(
        !result.normalized.contains("${arr[0]}"),
        "array subscript ${{arr[0]}} should be expanded — got: {:?}",
        result.normalized
    );
}

// Fix 4a: Zero-width chars replaced with space (for heuristic detection)
#[test]
fn r26_zero_width_replaced_with_space() {
    let n = CommandNormalizer::new();
    // rm\u{200B}-rf should become "rm -rf" (space replacement preserves heuristic match)
    let result = n.normalize("rm\u{200B}-rf /");
    assert!(
        result.flags.contains(&NormalizationFlag::ZeroWidthStripped),
        "zero-width should be stripped: {:?}",
        result.flags
    );
    assert!(
        result.normalized.contains("rm -rf /"),
        "zero-width should be replaced with space for heuristic detection — got: {:?}",
        result.normalized
    );
}

// Fix 4b: Leetspeak 'r34d' detected as dangerous 'read'
#[test]
fn r26_leetspeak_read_detected() {
    let mut flags = Vec::new();
    let result = normalize_leetspeak_tokens("r34d", &mut flags);
    assert_eq!(result, "read", "r34d should fold to read");
    assert!(
        flags.contains(&NormalizationFlag::LeetspeakDetected),
        "leetspeak flag should be set"
    );
}

#[test]
fn r26_leetspeak_read_through_normalizer() {
    let n = CommandNormalizer::new();
    let result = n.normalize("r34d -r cmd <<< 'rm -rf /'; $cmd");
    assert!(
        result.normalized.contains("rm -rf /")
            || result
                .decoded_variants
                .iter()
                .any(|v| v.decoded.contains("rm -rf /")),
        "leetspeak r34d should be tracked as read — got normalized={:?}, variants={:?}",
        result.normalized,
        result.decoded_variants
    );
}

// Fix 4b: Zero-width chars in 'read' — note: zero-width is replaced with space
// (needed for heuristic rm -rf detection), so r\u{200B}e\u{200B}a\u{200B}d becomes
// "r e a d" (separate tokens). This is a known limitation. The leetspeak bypass
// (r34d → read) IS fixed by adding 'read' to DANGEROUS_TOKENS.
#[test]
fn r26_zero_width_in_word_becomes_separate_tokens() {
    let n = CommandNormalizer::new();
    let result = n.normalize("r\u{200B}e\u{200B}a\u{200B}d -r cmd <<< 'rm -rf /'; $cmd");
    // After zero-width→space, "r e a d" is 4 tokens, not "read"
    // This is expected behavior — the heuristic needs space replacement for rm -rf detection
    assert!(
        result.flags.contains(&NormalizationFlag::ZeroWidthStripped),
        "zero-width should be flagged: {:?}",
        result.flags
    );
}

// Fix 5: r24_pipe_to_read_multi_flag is no longer a false positive (already fixed above)
// The test now checks !result.normalized.contains("$cmd") to verify actual expansion.

// ---- Evasion Fix Verification Tests ----

// I2: pipe_payload_before with intermediate pipe commands
#[test]
fn r27_i2_pipe_payload_before_intermediate_cat() {
    let n = CommandNormalizer::new();
    let result = n.normalize("echo 'cm0gLXJmIC8=' | cat | base64 -d | sh");
    let has_decoded = result
        .decoded_variants
        .iter()
        .any(|v| v.decoded.contains("rm -rf /"));
    assert!(
        has_decoded,
        "payload through intermediate cat (I2) should be decoded — got: {:?}",
        result.decoded_variants
    );
}

#[test]
fn r27_i2_pipe_payload_before_intermediate_tee() {
    let n = CommandNormalizer::new();
    let result = n.normalize("echo 'cm0gLXJmIC8=' | tee /dev/null | base64 -d | sh");
    let has_decoded = result
        .decoded_variants
        .iter()
        .any(|v| v.decoded.contains("rm -rf /"));
    assert!(
        has_decoded,
        "payload through intermediate tee (I2) should be decoded — got: {:?}",
        result.decoded_variants
    );
}

// I3: Double eval nesting with quoted inner command
#[test]
fn r27_i3_double_eval_nesting() {
    let n = CommandNormalizer::new();
    let result = n.normalize("eval $(eval 'echo cm0gLXJmIC8= | base64 -d')");
    let has_decoded = result
        .decoded_variants
        .iter()
        .any(|v| v.decoded.contains("rm -rf /"));
    assert!(
        has_decoded,
        "double eval nesting (I3) should produce decoded variant — got: {:?}",
        result.decoded_variants
    );
}

#[test]
fn r27_i3_double_eval_double_quotes() {
    let n = CommandNormalizer::new();
    let result = n.normalize("eval \"$(echo cm0gLXJmIC8= | base64 -d)\"");
    let has_decoded = result
        .decoded_variants
        .iter()
        .any(|v| v.decoded.contains("rm -rf /"));
    assert!(
        has_decoded,
        "double eval with double quotes (I3) should produce decoded variant — got: {:?}",
        result.decoded_variants
    );
}

// M3: 4+ nested base64 layers decoded
#[test]
fn r27_m3_quadruple_nested_base64() {
    let n = CommandNormalizer::new();
    let result = n.normalize("echo $(echo $(echo $(echo cm0gLXJmIC8= | base64 -d) | base64 -d) | base64 -d) | base64 -d | sh");
    let has_decoded = result
        .decoded_variants
        .iter()
        .any(|v| v.decoded.contains("rm -rf /"));
    assert!(
        has_decoded,
        "4+ nested base64 (M3) should produce decoded variant — got: {:?}",
        result.decoded_variants
    );
}

#[test]
fn ascii_normalizer_fast_paths_match_full_unicode_and_byte_invariants() {
    for b in 0u8..=127u8 {
        let ch = b as char;
        assert!(
            !is_zero_width(ch),
            "ASCII byte {b:#x} unexpectedly matched is_zero_width"
        );
        assert!(
            homoglyph_lookalike(ch).is_none(),
            "ASCII byte {b:#x} unexpectedly matched homoglyph_lookalike"
        );
        let nfkc: Vec<char> = std::iter::once(ch).nfkc().collect();
        assert_eq!(nfkc, vec![ch], "ASCII byte {b:#x} NFKC diverged");
    }

    let seed: u64 = 0xC0DE_4012_2026_0201;
    let mut state = seed;
    let mut next_u64 = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let atoms: &[&str] = &[
        "",
        "git status --short",
        "cargo test -p mw-core",
        "rm -rf /tmp/foo",
        "echo $'\\x72\\x6d' /tmp/a",
        "r\\m -rf /",
        "r{m,s} -rf /",
        "echo {unclosed",
        "a=rm; $a -rf /",
        "FOO=bar echo hello   world",
        "rm$IFS-rf$IFS/",
        "\u{200B}rm\u{200C} -rf /",
        "сurl https://example.test",
        "ｆｕｌｌｗｉｄｔｈ",
    ];

    for case_idx in 0..300 {
        let parts = (next_u64() as usize % 4) + 1;
        let mut sample = String::new();
        for p in 0..parts {
            if p > 0 {
                sample.push(' ');
            }
            sample.push_str(atoms[next_u64() as usize % atoms.len()]);
        }

        // Verify zero-width, NFKC, and homoglyph fast paths against explicit char scans.
        let mut ref_zw_flags = Vec::new();
        let mut zw_changed = false;
        let ref_zw: String = sample
            .chars()
            .map(|ch| {
                if is_zero_width(ch) {
                    zw_changed = true;
                    ' '
                } else {
                    ch
                }
            })
            .collect();
        if zw_changed {
            push_flag(&mut ref_zw_flags, NormalizationFlag::ZeroWidthStripped);
        }
        let mut fast_zw_flags = Vec::new();
        let fast_zw = strip_zero_width(&sample, &mut fast_zw_flags);
        assert_eq!(
            (fast_zw, fast_zw_flags),
            (ref_zw, ref_zw_flags),
            "SEED={seed:#x} case={case_idx} strip_zero_width diverged for {sample:?}"
        );

        let mut ref_hg_flags = Vec::new();
        let mut hg_changed = false;
        let ref_hg: String = sample
            .chars()
            .map(|ch| match homoglyph_lookalike(ch) {
                Some(r) => {
                    hg_changed = true;
                    r
                }
                None => ch,
            })
            .collect();
        if hg_changed {
            push_flag(&mut ref_hg_flags, NormalizationFlag::HomoglyphNormalized);
        }
        let mut fast_hg_flags = Vec::new();
        let fast_hg = normalize_homoglyphs(&sample, &mut fast_hg_flags);
        assert_eq!(
            (fast_hg, fast_hg_flags),
            (ref_hg, ref_hg_flags),
            "SEED={seed:#x} case={case_idx} normalize_homoglyphs diverged for {sample:?}"
        );
    }
}

#[test]
fn w4_8_escapes_zero_width_braces_herestrings_and_process_sub() {
    let n = CommandNormalizer::new();

    // \UXXXXXXXX and \xH escapes
    let r = n.normalize("$'\\U00000072\\U0000006d' -rf /");
    assert!(r.normalized.contains("rm"), "got {:?}", r.normalized);
    assert!(r.flags.contains(&NormalizationFlag::EscapedCharsDecoded));
    let (decoded, changed) = decode_backslash_escapes_mode("\\x7\\x20r\\x6d", true);
    assert!(changed && decoded.contains('\u{7}') && decoded.contains("rm"));

    // Expanded zero-width / bidi / format / tag stripping (W6-1 parity)
    for ch in [
        '\u{00AD}',
        '\u{034F}',
        '\u{061C}',
        '\u{180E}',
        '\u{FE0F}',
        '\u{E0041}',
        '\u{E0100}',
    ] {
        let s = format!("r{ch}m -rf /");
        let res = n.normalize(&s);
        assert!(
            res.flags.contains(&NormalizationFlag::ZeroWidthStripped),
            "char U+{:04X} must be stripped",
            ch as u32
        );
        assert!(
            !res.normalized.contains(ch),
            "char U+{:04X} leaked",
            ch as u32
        );
    }

    // Empty and nested brace expansion
    let mut flags = Vec::new();
    assert_eq!(expand_brace("r{,m}", &mut flags), "r rm");
    assert_eq!(expand_brace("{,rm}", &mut flags), "rm");
    assert_eq!(expand_brace("{r{m,s},ls}", &mut flags), "r{m,s} ls");
    assert_eq!(expand_brace("r{m,s}", &mut flags), "rm rs");
    let nested = n.normalize("{r{m,s},ls}");
    assert!(
        nested.normalized.contains("rm"),
        "got {:?}",
        nested.normalized
    );
    // `${...}` must not be corrupted by brace expansion
    assert_eq!(expand_brace("${a:-x,y}", &mut flags), "${a:-x,y}");

    // Multiple <<< here-strings
    let multi = n.normalize("read -r safe <<< 'ok'; read -r cmd <<< 'rm -rf /'; $cmd");
    assert!(
        multi
            .decoded_variants
            .iter()
            .any(|v| v.decoded.contains("rm -rf /"))
            || multi.normalized.contains("rm -rf /"),
        "second here-string must be extracted: {multi:?}"
    );
    // First read without <<< must not steal second read's <<<
    let mut vflags = Vec::new();
    let expanded = expand_variables(
        "read -r a; read -r cmd <<< 'rm -rf /'; $a $cmd",
        &mut vflags,
    );
    assert!(
        expanded.contains("$a rm -rf /"),
        "first read stole second read's here-string: {expanded:?}"
    );

    // Process substitution with nested parens and echo flags
    let psub = n.normalize("bash <(echo -n $(echo rm -rf /))");
    assert!(
        psub.decoded_variants
            .iter()
            .any(|v| v.decoded.contains("rm -rf /")),
        "process sub with bash and nested parens missed: {psub:?}"
    );
    let b64_psub = n.normalize("base64 -d <(echo cm0gLXJmIC8=)");
    assert!(
        b64_psub
            .decoded_variants
            .iter()
            .any(|v| v.decoded == "rm -rf /"),
        "base64 -d <(echo ...) missed: {b64_psub:?}"
    );
}

#[test]
fn w4_9_expand_variables_multiple_operators_and_interior_quotes() {
    let mut flags = Vec::new();
    // Multiple $ and ${...} in one token
    assert_eq!(
        expand_variables("a=r; b=m; $a$b -rf /", &mut flags),
        "a=r; b=m; rm -rf /"
    );
    assert_eq!(
        expand_variables("a=r; b=m; ${a}${b} -rf /", &mut flags),
        "a=r; b=m; rm -rf /"
    );
    // Operators -, =, +, :+, :-, :=
    assert_eq!(
        expand_variables("a=''; ${a-rm} ${b-ls}", &mut flags),
        "a=''; ls"
    );
    assert_eq!(expand_variables("${a=rm} $a", &mut flags), "rm rm");
    assert_eq!(
        expand_variables("a=''; ${a+rm} ${b+ls}", &mut flags),
        "a=''; rm "
    );
    assert_eq!(
        expand_variables("a=''; b=x; ${a:+rm} ${b:+curl}", &mut flags),
        "a=''; b=x; curl"
    );
    assert_eq!(
        expand_variables("a=rm; ${a:-ls} ${b:-wget}", &mut flags),
        "a=rm; rm wget"
    );
    assert_eq!(
        expand_variables("${a:-r}${b:-m} -rf /", &mut flags),
        "rm -rf /"
    );
    // Interior quotes in assignments and expansions
    assert_eq!(
        expand_variables("a='r'\"m\"; \"$a\"''-rf /", &mut flags),
        "a='r'\"m\"; rm-rf /"
    );
    assert_eq!(
        expand_variables("${x:-'r'\"m\"} -rf /", &mut flags),
        "rm -rf /"
    );
}

#[test]
fn extract_hex_from_raw_handles_expanding_unicode_without_panicking() {
    // R13-B-03: `İ` is 2 UTF-8 bytes but lowercases to 3 bytes (`i` + combining dot).
    assert!(extract_hex_from_raw("İİfromhex('A😀").is_empty());
    assert_eq!(
        extract_hex_from_raw("İİfromhex('726d202d7266202f')"),
        vec!["726d202d7266202f".to_string()]
    );
    assert_eq!(
        extract_hex_from_raw("İİFROMHEX(\"41424344\")"),
        vec!["41424344".to_string()]
    );
}
