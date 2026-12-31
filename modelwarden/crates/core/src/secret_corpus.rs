//! Single canonical secret, token, key-name, and normalization catalog shared
//! across Zone 1 (DLP), Zone 2 (Safety Judge masking), and Zone 3 (Zero-Leak
//! Audit, Session Replay, Dashboard, and Extension IPC).

use std::borrow::Cow;
use std::sync::LazyLock;

use regex::Regex;

/// Default placeholder written by Zone 2/3 text redactors.
pub const MASK: &str = "<redacted>";

/// Zero-width, soft-hyphen, bidi, format, variation-selector, filler, and
/// Unicode tag invisibles stripped from scan views so obfuscated tokens like
/// `sk\u{200B}-proj-...`, `sk\u{3164}-proj-...`, or `sk\u{FE0F}-proj-...`
/// cannot bypass secret or DLP matching.
#[inline]
pub fn is_zero_width(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{17B4}'
            | '\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

/// If `bytes[start..]` begins with an ANSI CSI SGR escape sequence
/// (`\x1b\[[0-9;]*m`), return its byte length.
#[inline]
pub fn ansi_csi_sgr_len(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&0x1b) || bytes.get(start + 1) != Some(&b'[') {
        return None;
    }
    let mut i = start + 2;
    while let Some(&b) = bytes.get(i) {
        if b.is_ascii_digit() || b == b';' {
            i += 1;
            continue;
        }
        if b == b'm' {
            return Some(i + 1 - start);
        }
        return None;
    }
    None
}

/// If `bytes[start..]` begins with an ANSI CSI escape sequence
/// (`\x1b\[[0-?]*[ -/]*[@-~]`), OSC escape sequence
/// (`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`), or 7-bit DCS/SOS/PM/APC control
/// string (`\x1b[PX^_].*?\x1b\\`), return its byte length (bounded so unclosed
/// sequences stay O(1)).
pub fn ansi_csi_or_osc_len(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&0x1b) {
        return None;
    }
    match bytes.get(start + 1).copied() {
        Some(b'[') => {
            let limit = (start + 256).min(bytes.len());
            let mut i = start + 2;
            while i < limit && (0x30..=0x3f).contains(&bytes[i]) {
                i += 1;
            }
            while i < limit && (0x20..=0x2f).contains(&bytes[i]) {
                i += 1;
            }
            if i < limit && (0x40..=0x7e).contains(&bytes[i]) {
                Some(i + 1 - start)
            } else {
                None
            }
        }
        Some(b']') => {
            let limit = (start + 1024).min(bytes.len());
            let mut i = start + 2;
            while i < limit {
                if bytes[i] == 0x07 {
                    return Some(i + 1 - start);
                }
                if bytes[i] == 0x1b && bytes.get(i + 1) == Some(&b'\\') {
                    return Some(i + 2 - start);
                }
                i += 1;
            }
            None
        }
        // 7-bit ECMA-48 control strings: DCS (`ESC P`), SOS (`ESC X`),
        // PM (`ESC ^`), APC (`ESC _`), terminated by 7-bit ST (`ESC \`).
        Some(b'P' | b'X' | b'^' | b'_') => {
            let limit = (start + 1024).min(bytes.len());
            let mut i = start + 2;
            while i < limit {
                if bytes[i] == 0x1b && bytes.get(i + 1) == Some(&b'\\') {
                    return Some(i + 2 - start);
                }
                i += 1;
            }
            None
        }
        _ => None,
    }
}

/// If `input[start..]` begins with a C1 8-bit control character
/// (`U+0080..=U+009F`), return the UTF-8 byte length of the C1 escape sequence
/// (CSI `\u{009B}`, DCS `\u{0090}`, SOS `\u{0098}`, OSC `\u{009D}`,
/// PM `\u{009E}`, APC `\u{009F}`) or of the standalone C1 control character
/// (bounded so unterminated sequences stay O(1)).
pub fn c1_escape_len(input: &str, start: usize) -> Option<usize> {
    let ch = input.get(start..)?.chars().next()?;
    if !matches!(ch, '\u{0080}'..='\u{009F}') {
        return None;
    }
    let ch_len = ch.len_utf8();
    let bytes = input.as_bytes();
    let body_start = start + ch_len;
    match ch {
        // 8-bit CSI (`U+009B`): parameter bytes 0x30..=0x3F, intermediate 0x20..=0x2F, final 0x40..=0x7E.
        '\u{009B}' => {
            let limit = (body_start + 256).min(bytes.len());
            let mut i = body_start;
            while i < limit && (0x30..=0x3f).contains(&bytes[i]) {
                i += 1;
            }
            while i < limit && (0x20..=0x2f).contains(&bytes[i]) {
                i += 1;
            }
            if i < limit && (0x40..=0x7e).contains(&bytes[i]) {
                Some(i + 1 - start)
            } else {
                Some(ch_len)
            }
        }
        // 8-bit control strings (DCS, SOS, OSC, PM, APC): terminated by 8-bit ST (`U+009C` = 0xC2 0x9C),
        // 7-bit ST (`ESC \`), or BEL (`0x07`) for OSC.
        '\u{0090}' | '\u{0098}' | '\u{009D}' | '\u{009E}' | '\u{009F}' => {
            let limit = (body_start + 1024).min(bytes.len());
            let mut i = body_start;
            while i < limit {
                if ch == '\u{009D}' && bytes[i] == 0x07 {
                    return Some(i + 1 - start);
                }
                if bytes[i] == 0x1b && bytes.get(i + 1) == Some(&b'\\') {
                    return Some(i + 2 - start);
                }
                if bytes[i] == 0xC2 && bytes.get(i + 1) == Some(&0x9C) {
                    return Some(i + 2 - start);
                }
                i += 1;
            }
            Some(ch_len)
        }
        _ => Some(ch_len),
    }
}

/// Canonical clean view. The implementation lives in [`crate::scan_view`] so
/// secret scanning, redaction, DLP, and hook outcomes share one policy pipeline.
pub type CleanScanView<'a> = crate::scan_view::ScanView<'a>;

/// Regex matching `<redacted>` or typed placeholders like
/// `<redacted:pem-block lines=2>` / `<redacted:openai-key>`.
static TYPED_REDACTION_MARKER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"<redacted(?::[A-Za-z0-9_=-]+(?:[ \t]+[A-Za-z0-9_=-]+)*)?>")
        .expect("static redaction marker regex")
});

/// Whether `value` is already a ModelWarden redaction marker (plain or typed).
pub fn is_redaction_marker(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed.eq_ignore_ascii_case("[REDACTED]")
        || trimmed.eq_ignore_ascii_case("[REDACTED")
        || trimmed == MASK
        || (trimmed.starts_with("<redacted:")
            && trimmed.ends_with('>')
            && TYPED_REDACTION_MARKER
                .find(trimmed)
                .is_some_and(|m| m.start() == 0 && m.end() == trimmed.len()))
}

/// Replace `<redacted>` and typed `<redacted:...>` markers with `MASK` so `<`
/// and `>` inside placeholders are never miscounted as shell redirect operators.
pub fn strip_redaction_markers(text: &str) -> Cow<'_, str> {
    if !text.contains("<redacted") {
        return Cow::Borrowed(text);
    }
    TYPED_REDACTION_MARKER.replace_all(text, "MASK")
}

/// Canonical ModelWarden license token regex (`mwf_`, `mwlp_`, `mwsp_`, `mwse_`,
/// `mwle_`). Legacy prefixes (`mw_`, `mwl_`, `mws_`) are deliberately excluded.
pub const MW_LICENSE_TOKEN_PATTERN: &str = r"(?:mwf|mwlp|mwsp|mwse|mwle)_[A-Za-z0-9._\-+/=]{8,}";

pub static MW_LICENSE_TOKEN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(MW_LICENSE_TOKEN_PATTERN).expect("static mw license token regex"));

/// Canonical password hash regex covering Argon2 (`$argon2id$`, `$argon2i$`,
/// `$argon2d$`) and bcrypt (`$2a$`, `$2b$`, `$2y$`).
pub const PASSWORD_HASH_PATTERN: &str = concat!(
    r"\$argon2(?:id|i|d)\$v=[0-9]+\$m=[0-9]+,t=[0-9]+,p=[0-9]+\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+",
    r"|\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}",
);

pub static PASSWORD_HASH_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(PASSWORD_HASH_PATTERN).expect("static password hash regex"));

/// Generic URL credential pattern matching any RFC 3986 scheme
/// (`https://`, `postgres://`, `postgresql+psycopg2://`, `rediss://`,
/// `ldaps://`, `sftp://`, `ftp://`, `smtps://`, `mssql://`, `wss://`,
/// `kafka://`, etc.) and greedily consuming userinfo up to the **last** `@`
/// before the host boundary (`/`, `?`, `#`, whitespace, quotes, `<`, `>`).
///
/// Groups:
/// - 1: scheme + `://` (including optional JSON escape prefix when anchored)
/// - 2: userinfo before the last `@`
/// - 3: `@`
pub const GENERIC_URL_CREDENTIALS_CORE: &str = r#"([A-Za-z][A-Za-z0-9+.-]*://)([^\s/"'<>?#]+)(@)"#;

/// Special-scheme URL credential pattern catching backslash / mixed-slash
/// delimiter smuggling (`https:\ab:cd@example.com`, `https:\\ab:cd@example.com`,
/// `https:\/ab:cd@example.com`, `https:/\ab:cd@example.com`).
///
/// Groups: 1 = scheme + delimiter, 2 = userinfo (`user:pass`), 3 = `@`.
pub const BACKSLASH_URL_CREDENTIALS_CORE: &str =
    r#"((?i:https?|wss?|ftp|ftps|smtps?):(?:\\\\|/\\|\\/|\\))([^\s/"'<>?#\\]*:[^\s/"'<>?#\\]+)(@)"#;

/// Protocol-relative URL credential pattern (`//ab:cd@example.com`,
/// `//:secret@example.com`). Requires a delimiter before `//` (never `:` or
/// `/`), requires `:` inside userinfo, and requires a host character after `@`
/// so comments and plain emails are never masked.
///
/// Groups: 1 = leading delimiter/BOL, 2 = `//`, 3 = userinfo, 4 = `@` + host char.
pub const PROTOCOL_RELATIVE_URL_CREDENTIALS_CORE: &str =
    r#"(^|[\s"'(=,;\[{])(//)([^\s/"'<>?#\\:]*:[^\s/"'<>?#\\]+)(@[A-Za-z0-9.\[\]-])"#;

/// Known high-signal token regexes (without leading word-boundary anchor so
/// each zone can apply its own `credential_start!()` or `\b` anchor).
///
/// Order matters only when two patterns could overlap; more specific prefixes
/// (`sk_live_`, `sk-proj-`, `github_pat_`) precede generic `sk-`.
pub const CANONICAL_TOKEN_RULES: &[(&str, &str)] = &[
    ("mw_license_token", MW_LICENSE_TOKEN_PATTERN),
    ("aws_access_key", r"(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("stripe_live_key", r"(?:sk|rk)_live_[A-Za-z0-9]{16,}"),
    (
        "openai_api_key",
        r"(?i:sk)-(?:(?i:proj|ant|svcacct|live|test)-)?[A-Za-z0-9_-]{12,}",
    ),
    ("github_pat", r"github_pat_[A-Za-z0-9_]{12,}"),
    ("github_token", r"gh[pousr]_[A-Za-z0-9_]{12,}"),
    ("gitlab_pat", r"glpat-[A-Za-z0-9_-]{12,}"),
    ("google_api_key", r"AIza[0-9A-Za-z_-]{35}\b"),
    (
        "slack_token",
        r"(?:xox[abprse]-|xoxe\.xox[bp]-|xapp-\d-)[A-Za-z0-9_-]{10,}",
    ),
    ("docker_pat", r"dckr_pat_[A-Za-z0-9_-]{20,}"),
    (
        "age_secret_key",
        r"AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{50,}",
    ),
    ("huggingface_token", r"hf_[A-Za-z0-9]{20,}"),
    ("npm_token", r"npm_[A-Za-z0-9]{20,}"),
    ("pypi_token", r"pypi-[A-Za-z0-9_-]{20,}"),
    (
        "paddle_api_key",
        r"pdl_(?:live|sdbx)_apikey_[A-Za-z0-9_]{20,}",
    ),
    ("paddle_webhook_secret", r"pdl_ntfset_[A-Za-z0-9_]{20,}"),
    (
        "jsonwebtoken",
        r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+",
    ),
];

/// Guard against false-positive `sk-` matches on scikit-learn identifiers
/// (`sk-learn-*`), lowercase URL slugs (`sk-deployment-scripts`), and
/// all-uppercase hyphenated environment labels (`SK-PRODUCTION-CLUSTER`).
///
/// Structured prefixes (`sk-proj-`, `sk-ant-`, `sk-svcacct-`, `sk-live-`,
/// `sk-test-`) and `sk_` Stripe keys are always accepted.
pub fn is_plausible_sk_token(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    if lower.starts_with("sk-learn") {
        return false;
    }
    if lower.starts_with("sk-proj-")
        || lower.starts_with("sk-ant-")
        || lower.starts_with("sk-svcacct-")
        || lower.starts_with("sk-live-")
        || lower.starts_with("sk-test-")
    {
        return true;
    }
    let Some(body) = token
        .strip_prefix("sk-")
        .or_else(|| token.strip_prefix("SK-"))
        .or_else(|| token.strip_prefix("Sk-"))
        .or_else(|| token.strip_prefix("sK-"))
    else {
        return true;
    };
    if body.len() < 12 {
        return false;
    }
    // Single-case hyphenated word slugs without digits (`sk-deployment-scripts`,
    // `SK-PRODUCTION-CLUSTER`) are prose/identifiers, not API keys.
    if body.contains('-') && !body.bytes().any(|b| b.is_ascii_digit()) {
        let all_lower_hyphen = body.bytes().all(|b| b.is_ascii_lowercase() || b == b'-');
        let all_upper_hyphen = body.bytes().all(|b| b.is_ascii_uppercase() || b == b'-');
        if all_lower_hyphen || all_upper_hyphen {
            return false;
        }
    }
    true
}

/// Whether `value` after bare `Bearer` or `Basic` looks like a real credential
/// rather than English prose (`basic concepts`, `basic functionality`,
/// `bearer bond`) or a filesystem path (`basic /etc/config/settings.json`).
pub fn is_credential_like_scheme_value(value: &str) -> bool {
    is_credential_like_scheme_value_for("basic", value)
}

/// Scheme-aware variant of [`is_credential_like_scheme_value`]: `Bearer`
/// accepts shorter token-shaped values containing digits/punctuation/mixed case
/// (e.g. `Bearer ab12c`), while `Basic` requires length >= 8 so English prose
/// (`basic concepts`, `basic auth`) is never masked. Both reject Unix paths.
pub fn is_credential_like_scheme_value_for(scheme: &str, value: &str) -> bool {
    let trimmed = value.trim();
    if looks_like_path_or_url(trimmed) || is_redaction_marker(trimmed) {
        return false;
    }
    let has_digit_or_token_punct = trimmed
        .chars()
        .any(|c| c.is_ascii_digit() || matches!(c, '=' | '+' | '/' | '_' | '.' | '~' | '-'));
    let has_lower = trimmed.chars().any(|c| c.is_ascii_lowercase());
    let has_later_upper = trimmed.chars().skip(1).any(|c| c.is_ascii_uppercase());
    let is_mixed_case = has_lower && has_later_upper;
    if scheme.eq_ignore_ascii_case("bearer") {
        if trimmed.len() < 3 {
            return false;
        }
        if has_digit_or_token_punct || is_mixed_case || trimmed.chars().count() >= 12 {
            return true;
        }
        return false;
    }
    if trimmed.len() < 8 {
        return is_short_basic_userpass(trimmed);
    }
    has_digit_or_token_punct || trimmed.chars().count() >= 24 || is_mixed_case
}

/// True when a short (4..8 char) standalone `Basic` value validly
/// base64-decodes to UTF-8 `user:pass` with non-empty sides and no control
/// chars (e.g. `dTpw` -> `u:p`), avoiding false positives on short English words.
fn is_short_basic_userpass(value: &str) -> bool {
    if value.len() < 4
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    {
        return false;
    }
    let val_of = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let trimmed = value.trim_end_matches('=');
    if trimmed.contains('=') || trimmed.len() < 4 || trimmed.len() % 4 == 1 {
        return false;
    }
    let mut decoded = Vec::with_capacity((trimmed.len() * 3) / 4);
    let mut acc = 0u32;
    let mut bits = 0u8;
    for b in trimmed.bytes() {
        let Some(v) = val_of(b) else {
            return false;
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            decoded.push((acc >> bits) as u8);
        }
    }
    let Ok(text) = std::str::from_utf8(&decoded) else {
        return false;
    };
    if text.chars().any(char::is_control) {
        return false;
    }
    text.split_once(':')
        .is_some_and(|(user, pass)| !user.is_empty() && !pass.is_empty())
}

/// Whether `value` after `Bearer` / `Basic` on Judge surfaces is a regex
/// character-class pattern (`[A-Za-z0-9+/=]{20,}`, `\S+`, `\w+`), template
/// placeholder (`<token>`, `{token}`), or plain lowercase code identifier
/// (`access_token`, `bearer_token`) rather than an actual credential.
///
/// Real tokens (`Bearer eyJ...`, `Bearer sk-...`, `Bearer ghp_...`,
/// `Bearer abc123def456`, `Bearer dXNlcjpwYXNzd29yZA==`, `Bearer synthetic-bearer`,
/// mixed-case / digit-bearing / base64 secrets) always return `false`.
pub fn is_scheme_regex_or_placeholder(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return false;
    }
    if contains_canonical_secret(trimmed) {
        return false;
    }
    // RFC 6750 bearer tokens never start with regex metacharacters or brackets.
    if trimmed.starts_with('[')
        || trimmed.starts_with(r"\S")
        || trimmed.starts_with(r"\w")
        || trimmed.starts_with(r"\d")
        || trimmed.starts_with(r"\s")
        || trimmed.starts_with("(?:")
        || trimmed.starts_with("(?")
        || trimmed.starts_with("(.+")
        || trimmed.starts_with("(.*")
        || trimmed.starts_with("([^")
        || trimmed.starts_with(".+")
        || trimmed.starts_with(".*")
    {
        return true;
    }
    // Template placeholders `<token>`, `<your-token>`, `{token}`, `{{token}}`.
    if let Some(inner) = trimmed.strip_prefix('<').and_then(|s| s.strip_suffix('>'))
        && !inner.is_empty()
        && inner.len() <= 48
        && inner
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ' ' | '.'))
    {
        return true;
    }
    if let Some(inner) = trimmed.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        let inner = inner
            .strip_prefix('{')
            .and_then(|s| s.strip_suffix('}'))
            .unwrap_or(inner)
            .trim();
        if !inner.is_empty()
            && inner.len() <= 64
            && inner.chars().all(|c| {
                c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '[' | ']' | '"' | '\'')
            })
        {
            return true;
        }
    }
    // Plain lowercase snake_case code identifier (e.g. `access_token`,
    // `auth_token`, `my_token`): strictly `[a-z]` + single `_` separators, no
    // digits, no uppercase, no base64/JWT/hyphen punctuation.
    if trimmed.len() <= 32
        && trimmed.contains('_')
        && !trimmed.contains("__")
        && trimmed
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_lowercase)
        && trimmed
            .as_bytes()
            .last()
            .is_some_and(u8::is_ascii_lowercase)
        && trimmed.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
    {
        return true;
    }
    false
}

static CANONICAL_CHECKERS: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    CANONICAL_TOKEN_RULES
        .iter()
        .map(|&(name, pat)| (name, Regex::new(pat).expect("static canonical token regex")))
        .collect()
});

/// Collect password-hash and `CANONICAL_TOKEN_RULES` spans through one shared
/// matcher. Callers supply their zone's boundary and plausibility policies;
/// the token registry and matching order are never duplicated.
pub fn canonical_spans(
    haystack: &str,
    boundary_ok: &dyn Fn(usize) -> bool,
    token_ok: &dyn Fn(&str, &str) -> bool,
) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    for m in PASSWORD_HASH_RE.find_iter(haystack) {
        if boundary_ok(m.start()) {
            spans.push((m.start(), m.end()));
        }
    }
    for &(name, ref re) in CANONICAL_CHECKERS.iter() {
        for m in re.find_iter(haystack) {
            if boundary_ok(m.start()) && token_ok(name, m.as_str()) {
                spans.push((m.start(), m.end()));
            }
        }
    }
    spans
}

/// Fast canonical secret token / hash / PEM check used to ensure regex/code
/// heuristics NEVER spare strings containing an actual canonical credential.
pub fn contains_canonical_secret(text: &str) -> bool {
    let cleaned = CleanScanView::new(text);
    let text = cleaned.as_str();
    if text.contains("PRIVATE KEY-----")
        || text.contains("PRIVATE KEY BLOCK-----")
        || text.contains("SSH2 ENCRYPTED ")
        || text.contains("SSH2 PRIVATE KEY")
    {
        return true;
    }
    !canonical_spans(text, &|_| true, &|name, token| {
        name != "openai_api_key" || is_plausible_sk_token(token)
    })
    .is_empty()
}

/// Whether `inner` (the body of a Python raw string `r"..."` / `r'...'`)
/// contains unambiguous regular-expression syntax and no canonical secret token.
pub fn is_regex_pattern_literal(inner: &str) -> bool {
    if inner.is_empty() || contains_canonical_secret(inner) {
        return false;
    }
    let has_group_syntax = [
        "(?:", "(?i)", "(?m)", "(?s)", "(?x)", "(?i:", "(?m:", "(?s:", "(?x:", "(?=", "(?!",
        "(?<=", "(?<!", "(?P<",
    ]
    .iter()
    .any(|tok| inner.contains(tok));
    if has_group_syntax {
        return true;
    }
    let has_shorthand = [r"\b", r"\B", r"\s", r"\S", r"\d", r"\D", r"\w", r"\W"]
        .iter()
        .any(|tok| inner.contains(tok));
    if has_shorthand {
        return true;
    }
    let has_char_class = inner.contains(']')
        && ["[^", "[A-Z", "[a-z", "[0-9", r"[\"]
            .iter()
            .any(|tok| inner.contains(tok));
    if has_char_class {
        return true;
    }
    let has_quantifier = inner.contains(".*") || inner.contains(".+");
    let has_anchor = inner.starts_with('^') || inner.ends_with('$');
    has_quantifier || (has_anchor && inner.contains(['\\', '[', '(', '|', '*', '+', '?']))
}

/// Whether `raw` is a complete Python raw string literal (`r"..."`, `r'...'`,
/// `rb"..."`, `br'...'`, etc.) whose body is a regex pattern.
pub fn is_python_raw_regex_literal(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let prefix_len = bytes
        .iter()
        .take(2)
        .take_while(|&&b| matches!(b, b'r' | b'R' | b'b' | b'B' | b'u' | b'U'))
        .count();
    if prefix_len == 0 {
        return false;
    }
    let prefix = &raw[..prefix_len];
    if !prefix.contains(['r', 'R']) {
        return false;
    }
    let rest = &raw[prefix_len..];
    let Some(&quote) = rest
        .as_bytes()
        .first()
        .filter(|&&b| b == b'"' || b == b'\'')
    else {
        return false;
    };
    if rest.len() < 2 || rest.as_bytes().last() != Some(&quote) {
        return false;
    }
    is_regex_pattern_literal(&rest[1..rest.len() - 1])
}

fn has_credential_alnum_run(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut run = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            run = 0;
            i += 1;
            if i < bytes.len() {
                let ch_len = s[i..].chars().next().map_or(1, char::len_utf8);
                i += ch_len;
            }
            continue;
        }
        if bytes[i] == b'{'
            && let Some(rel_end) = bytes[i + 1..].iter().position(|&b| b == b'}')
            && (1..=8).contains(&rel_end)
            && bytes[i + 1..i + 1 + rel_end]
                .iter()
                .all(|&b| b.is_ascii_digit() || b == b',')
        {
            run = 0;
            i += rel_end + 2;
            continue;
        }
        if bytes[i].is_ascii_alphanumeric() {
            run += 1;
            if run >= 3 {
                return true;
            }
        } else {
            run = 0;
        }
        i += 1;
    }
    false
}

/// Whether a matched value right after a secret-named key/flag/query-param on
/// Judge surfaces (`judge_mask.rs` and `redaction.rs` `Operators::Keep`) is a
/// regular-expression pattern fragment rather than a real credential — e.g.,
/// `sed -E "s/(Bearer |key=|token=|api-key=)[^ \"]+/\\1REDACTED/gi"` where
/// `api-key=` is followed by `)[^`, or `rg 'token=\S+'`, `--api-key=[^ ]+`,
/// `?api_key=[^&]+`, and `sed -E 's/api-key="[^"]+"/api-key="[REDACTED]"/g'`.
///
/// Never spares canonical secrets (`contains_canonical_secret`), ordinary
/// quoted literals, or credentials like `api_key=)Hunter2Secret99`,
/// `api_key=[^Hunter2Secret99]`, `api_key=\Secret123`, `My$ecret(1)&2`, or
/// `p4ssw0rd()`.
pub fn is_judge_regex_value_fragment(inner: &str, quoted: bool, trailing: &str) -> bool {
    let trimmed = inner.trim();
    if trimmed.is_empty() || contains_canonical_secret(trimmed) {
        return false;
    }
    let trailing_line = &trailing[..trailing.find(['\n', '\r']).unwrap_or(trailing.len())];

    if quoted {
        // Split negated character class interrupted by the outer quote delimiter
        // inside a sed/grep/regex substitution: `api-key="[^"]+"` parses the
        // first `"[^"` as a quoted literal immediately followed by `]+` / `]*`.
        let is_split_negated_class = inner == "[^"
            || inner == r"[^\"
            || (inner.starts_with("[^") && !inner[2..].chars().any(|c| c.is_ascii_alphanumeric()));
        return is_split_negated_class
            && trailing_line
                .strip_prefix(']')
                .is_some_and(|rest| rest.starts_with(['+', '*', '?', '{', '/']));
    }

    let (lhs, rhs_opt) = match trimmed.split_once('/') {
        Some((l, r)) => (l, Some(r)),
        None => (trimmed, None),
    };
    if let Some(rhs) = rhs_opt {
        let sed_marker = lhs.trim_matches(['"', '\'']);
        let rhs_flags = rhs.trim_end_matches(['\'', '"']);
        if is_redaction_marker(sed_marker)
            && rhs_flags.len() <= 2
            && rhs_flags.bytes().all(|b| matches!(b, b'g' | b'i' | b'p'))
        {
            return true;
        }
    }
    if lhs.is_empty() || has_credential_alnum_run(lhs) {
        return false;
    }
    if let Some(rhs) = rhs_opt {
        let cleaned_rhs = rhs
            .to_ascii_uppercase()
            .replace("REDACTED", "_")
            .replace("MASKED", "_")
            .replace("XXX", "_");
        if has_credential_alnum_run(&cleaned_rhs) {
            return false;
        }
    }
    let trimmed = lhs;

    const GROUP_PREFIXES: &[&str] = &[
        "(?:", "(?", "([^", "(.+", "(.*", r"(\S", r"(\s", r"(\w", r"(\d", "([A-Z", "([a-z", "([0-9",
    ];
    const SHORTHAND_PREFIXES: &[&str] = &[r"\S", r"\s", r"\w", r"\W", r"\d", r"\D"];
    const SHORTHAND_WITH_BOUNDARY: &[&str] =
        &[r"\S", r"\s", r"\w", r"\W", r"\d", r"\D", r"\b", r"\B"];
    const CLASS_RANGE_PREFIXES: &[&str] = &[
        "[A-Z", "[a-z", "[0-9", r"[\s", r"[\S", r"[\w", r"[\d", "[[:",
    ];

    let after_close = trimmed.trim_start_matches(')');
    if after_close.len() < trimmed.len() {
        let rest = after_close
            .strip_prefix(['?', '*', '+'])
            .unwrap_or(after_close);
        if rest.is_empty() {
            let next_tok = trailing_line
                .split(|c: char| c.is_whitespace() || matches!(c, '\'' | '"' | '/'))
                .next()
                .unwrap_or("");
            return !next_tok.is_empty()
                && !has_credential_alnum_run(next_tok)
                && trailing_line.starts_with(['[', '\\', '(', '.']);
        }
        return rest.starts_with('[')
            || rest.starts_with(".+")
            || rest.starts_with(".*")
            || GROUP_PREFIXES.iter().any(|p| rest.starts_with(p))
            || (SHORTHAND_WITH_BOUNDARY.iter().any(|p| rest.starts_with(p))
                && (rest.len() == 2
                    || matches!(
                        rest.as_bytes()[2],
                        b'+' | b'*' | b'?' | b'{' | b'[' | b'(' | b')' | b'|' | b'$'
                    )));
    }

    if trimmed == "(" {
        let next_tok = trailing_line
            .split(|c: char| c.is_whitespace() || matches!(c, '\'' | '"' | '/'))
            .next()
            .unwrap_or("");
        if !next_tok.is_empty()
            && !has_credential_alnum_run(next_tok)
            && (next_tok.starts_with("[^")
                || (CLASS_RANGE_PREFIXES.iter().any(|p| next_tok.starts_with(p))
                    && trailing_line.contains(']')))
        {
            return true;
        }
    }
    if trimmed.starts_with("[^")
        || (CLASS_RANGE_PREFIXES.iter().any(|p| trimmed.starts_with(p))
            && (trimmed.contains(']') || trailing_line.contains(']')))
    {
        return true;
    }
    if GROUP_PREFIXES.iter().any(|p| trimmed.starts_with(p)) {
        return true;
    }
    if trimmed.len() == 2
        && SHORTHAND_PREFIXES.contains(&trimmed)
        && let Some(after_brace) = trailing_line.strip_prefix('{')
        && let Some(close_idx) = after_brace.find('}')
        && (1..=8).contains(&close_idx)
        && after_brace.as_bytes()[..close_idx]
            .iter()
            .all(|b| b.is_ascii_digit() || *b == b',')
    {
        return true;
    }
    if trimmed.len() >= 3
        && SHORTHAND_PREFIXES.iter().any(|p| trimmed.starts_with(p))
        && matches!(
            trimmed.as_bytes()[2],
            b'+' | b'*' | b'?' | b'{' | b'[' | b'(' | b')' | b'|' | b'$'
        )
    {
        return true;
    }
    trimmed.starts_with(".+") || trimmed.starts_with(".*")
}

/// Known Unix top-level filesystem directories used to distinguish genuine
/// absolute paths (`/etc/shadow`, `/var/tmp/x`, `/home/u/.ssh/id_rsa`) from
/// leading-`/` base64 tokens (`/9j/4AAQ...`) or slash-prefixed secrets
/// (`"/s3cr3t"`).
const UNIX_ROOT_DIRS: &[&str] = &[
    "etc",
    "home",
    "var",
    "tmp",
    "usr",
    "bin",
    "sbin",
    "dev",
    "proc",
    "sys",
    "root",
    "opt",
    "lib",
    "lib64",
    "mnt",
    "media",
    "run",
    "srv",
    "boot",
    "users",
    "applications",
    "library",
    "system",
    "volumes",
    "private",
    "workspace",
    "workspaces",
    "app",
    "data",
    "src",
];

/// Whether `value` looks like an actual Unix absolute filesystem path rather
/// than a base64 token starting with `/` (`/9j/4AAQ...`) or a single-segment
/// slash-prefixed secret (`"/s3cr3t"`).
pub fn looks_like_unix_path(value: &str) -> bool {
    let value = value.trim();
    let Some(rest) = value.strip_prefix('/') else {
        return false;
    };
    if rest.is_empty() {
        return true;
    }
    // Base64 padding or `+` in a leading-`/` string strongly indicates base64
    // rather than a Unix path (unless under an explicit system root dir).
    let first_seg = rest.split('/').next().unwrap_or("");
    let first_lower = first_seg.to_ascii_lowercase();
    if UNIX_ROOT_DIRS.contains(&first_lower.as_str()) {
        // Confirm no interior whitespace; paths like `/etc/shadow` or `/var/tmp/x` match.
        return !value.chars().any(char::is_whitespace);
    }
    // Reject single-segment `/s3cr3t` or base64-shaped `/9j/4AAQ...`
    if !rest.contains('/') || value.contains('+') || value.ends_with('=') {
        return false;
    }
    if value.chars().any(char::is_whitespace) {
        return false;
    }
    // Require multi-segment path with reasonable path-like segments (not
    // high-entropy base64 mixed-case+digit chunks like `4AAQSkZJRg`).
    let segments: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
    if segments.len() < 2 {
        return false;
    }
    segments.iter().all(|seg| {
        let has_upper = seg.bytes().any(|b| b.is_ascii_uppercase());
        let has_lower = seg.bytes().any(|b| b.is_ascii_lowercase());
        let has_digit = seg.bytes().any(|b| b.is_ascii_digit());
        // A segment with all three (upper+lower+digit) and no `.`/`-`/`_` is
        // base64-shaped (e.g. `4AAQSkZJRg`), not a path component.
        !(seg.starts_with(|c: char| c.is_ascii_digit())
            || (has_upper && has_lower && has_digit && !seg.contains(['.', '-', '_'])))
    })
}

/// Whether `value` looks like a Windows drive path (`C:\Users\name\file.txt`,
/// `D:/app/config.json`) without illegal Windows filename/shell characters or
/// random mixed-punctuation secret garbage (`A:\\\\eUiTViv-]>7 37J}Ylg7nrtEs<`).
fn looks_like_windows_path(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() < 3
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || !matches!(bytes[2], b'\\' | b'/')
    {
        return false;
    }
    let rest = &value[3..];
    !rest.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '<' | '>' | '"' | '|' | '?' | '*' | ';' | '{' | '}' | '[' | ']'
            )
    })
}

/// Whether `value` looks like a valid URI (`scheme://...`) rather than random
/// secret noise containing `://`.
fn looks_like_url(value: &str) -> bool {
    let Some(idx) = value.find("://") else {
        return false;
    };
    let scheme = &value[..idx];
    !scheme.is_empty()
        && scheme.as_bytes()[0].is_ascii_alphabetic()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        && !value.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Whether `value` names a filesystem path or URL (and therefore says what is
/// accessed rather than being an opaque literal secret).
pub fn looks_like_path_or_url(value: &str) -> bool {
    let value = value.trim();
    looks_like_unix_path(value)
        || value == "~"
        || value.starts_with("~/")
        || value.starts_with("./")
        || value.starts_with("../")
        || looks_like_url(value)
        || looks_like_windows_path(value)
}

/// Fold common Cyrillic and Greek homoglyphs (used in field-name smuggling
/// like `pаssword=` or `tоken=`) to their ASCII skeleton character.
pub fn fold_confusable_ascii(ch: char) -> char {
    match ch {
        '\u{0430}' | '\u{03B1}' => 'a',
        '\u{0410}' | '\u{0391}' => 'A',
        '\u{0412}' | '\u{0392}' => 'B',
        '\u{0441}' | '\u{03F2}' => 'c',
        '\u{0421}' | '\u{03F9}' => 'C',
        '\u{0501}' => 'd',
        '\u{0435}' | '\u{03B5}' => 'e',
        '\u{0415}' | '\u{0395}' => 'E',
        '\u{0455}' => 's',
        '\u{0405}' => 'S',
        '\u{0456}' | '\u{04CF}' | '\u{03B9}' => 'i',
        '\u{0406}' | '\u{0399}' => 'I',
        '\u{0458}' => 'j',
        '\u{0408}' => 'J',
        '\u{043A}' | '\u{03BA}' => 'k',
        '\u{041A}' | '\u{039A}' => 'K',
        '\u{041C}' | '\u{039C}' => 'M',
        '\u{041D}' | '\u{0397}' => 'H',
        '\u{043E}' | '\u{03BF}' => 'o',
        '\u{041E}' | '\u{039F}' => 'O',
        '\u{0440}' | '\u{03C1}' => 'p',
        '\u{0420}' | '\u{03A1}' => 'P',
        '\u{0442}' | '\u{03C4}' => 't',
        '\u{0422}' | '\u{03A4}' => 'T',
        '\u{0443}' | '\u{03C5}' => 'y',
        '\u{0423}' | '\u{03A5}' => 'Y',
        '\u{0445}' | '\u{03C7}' => 'x',
        '\u{0425}' | '\u{03A7}' => 'X',
        '\u{03BD}' => 'v',
        '\u{039D}' => 'N',
        '\u{0396}' => 'Z',
        '\u{043D}' => 'h',
        '\u{043C}' => 'm',
        '\u{0432}' => 'b',
        '\u{0475}' => 'v',
        '\u{0261}' => 'g',
        // Extended confusables shared by redaction, DLP, and key matching.
        '\u{051D}' => 'w',
        '\u{051B}' => 'q',
        '\u{04AE}' => 'Y',
        '\u{04AF}' => 'y',
        '\u{04BA}' => 'H',
        '\u{04BB}' => 'h',
        '\u{04C0}' => 'I',
        '\u{04E8}' => 'O',
        '\u{04E9}' => 'o',
        '\u{037F}' => 'J',
        '\u{03F3}' => 'j',
        '\u{040D}' => 'N',
        '\u{045D}' => 'n',
        _ => ch,
    }
}

/// Normalize a key name through the shared compatibility fold, then keep only
/// ASCII alphanumerics in lowercase. NFKC expansions are flattened before the
/// filter so Fraktur/superscript key smuggling cannot diverge by zone.
pub fn normalized_key(key: &str) -> String {
    let folded = crate::scan_view::fold_scan_str(key);
    let mut normalized = String::with_capacity(folded.len());
    for &b in folded.as_bytes() {
        if b.is_ascii_alphanumeric() {
            normalized.push(b.to_ascii_lowercase() as char);
        }
    }
    normalized
}

/// Split a key name into lowercase alphanumeric segments on `_`, `-`, `.`,
/// whitespace, and camelCase / acronym boundaries (`dbPass` -> `["db", "pass"]`,
/// `APIKey` -> `["api", "key"]`).
pub fn key_segments(name: &str) -> Vec<String> {
    let folded = crate::scan_view::fold_scan_str(name);
    if folded.is_ascii() {
        let bytes = folded.as_bytes();
        let mut out = Vec::new();
        let mut current = String::new();
        for (idx, &b) in bytes.iter().enumerate() {
            if !b.is_ascii_alphanumeric() {
                if !current.is_empty() {
                    out.push(std::mem::take(&mut current));
                }
                continue;
            }
            if idx > 0 && b.is_ascii_uppercase() && !current.is_empty() {
                let prev = bytes[idx - 1];
                let next_is_lower = bytes.get(idx + 1).is_some_and(u8::is_ascii_lowercase);
                if prev.is_ascii_lowercase()
                    || prev.is_ascii_digit()
                    || (prev.is_ascii_uppercase() && next_is_lower)
                {
                    out.push(std::mem::take(&mut current));
                }
            }
            current.push(b.to_ascii_lowercase() as char);
        }
        if !current.is_empty() {
            out.push(current);
        }
        return out;
    }
    let chars: Vec<char> = folded.chars().collect();
    let mut out = Vec::new();
    let mut current = String::new();
    for (idx, &ch) in chars.iter().enumerate() {
        if !ch.is_ascii_alphanumeric() {
            if !current.is_empty() {
                out.push(std::mem::take(&mut current));
            }
            continue;
        }
        if idx > 0 && ch.is_ascii_uppercase() && !current.is_empty() {
            let prev = chars[idx - 1];
            let next_is_lower = chars.get(idx + 1).is_some_and(char::is_ascii_lowercase);
            if prev.is_ascii_lowercase()
                || prev.is_ascii_digit()
                || (prev.is_ascii_uppercase() && next_is_lower)
            {
                out.push(std::mem::take(&mut current));
            }
        }
        current.push(ch.to_ascii_lowercase());
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

fn is_exact_telemetry_normalized(normalized: &str) -> bool {
    matches!(
        normalized,
        "tokencount"
            | "tokenlimit"
            | "tokenusage"
            | "tokenizer"
            | "maxtokens"
            | "pagetoken"
            | "nextpagetoken"
            | "prevpagetoken"
            | "continuationtoken"
            | "numtokens"
            | "prompttokens"
            | "completiontokens"
            | "inputtokens"
            | "outputtokens"
            | "totaltokens"
            | "cachedtokens"
            | "reasoningtokens"
            | "tokenbudget"
            | "contexttokenbudget"
            | "tokensused"
            | "usedtokens"
            | "cachereadinputtokens"
            | "cachecreationinputtokens"
            | "maxcompletiontokens"
            | "maxoutputtokens"
            | "tokens"
    )
}

fn is_telemetry_from_parts(normalized: &str, segs: &[String]) -> bool {
    if is_exact_telemetry_normalized(normalized) {
        return true;
    }
    if segs.len() >= 2 {
        let last = segs.last().map(String::as_str).unwrap_or("");
        let last_stem = last.strip_suffix('s').unwrap_or(last);
        let ends_with_secret_noun = matches!(
            last_stem,
            "token"
                | "password"
                | "passwd"
                | "passphrase"
                | "secret"
                | "key"
                | "authorization"
                | "cookie"
                | "credential"
                | "bearer"
                | "verifier"
        );
        let has_token = segs.iter().any(|s| s == "token" || s == "tokens");
        let is_metric = |s: &str| {
            matches!(
                s,
                "budget"
                    | "budgets"
                    | "limit"
                    | "limits"
                    | "count"
                    | "counts"
                    | "usage"
                    | "max"
                    | "min"
                    | "num"
                    | "total"
                    | "used"
            )
        };
        let is_telemetry_token_adj = |s: &str| {
            matches!(
                s,
                "prompt"
                    | "completion"
                    | "input"
                    | "output"
                    | "cached"
                    | "cache"
                    | "read"
                    | "creation"
                    | "reasoning"
                    | "context"
                    | "eval"
                    | "judge"
                    | "model"
                    | "message"
                    | "messages"
                    | "response"
                    | "request"
                    | "history"
                    | "system"
                    | "tool"
                    | "tools"
                    | "chunk"
                    | "window"
                    | "thought"
                    | "thoughts"
                    | "thinking"
                    | "text"
                    | "audio"
                    | "image"
                    | "billable"
                    | "billed"
                    | "remaining"
                    | "available"
                    | "target"
                    | "soft"
                    | "hard"
                    | "default"
                    | "effective"
                    | "estimated"
                    | "actual"
                    | "current"
                    | "peak"
                    | "avg"
                    | "average"
                    | "per"
            )
        };
        let has_metric = segs.iter().any(|s| is_metric(s));
        if has_token && has_metric && !ends_with_secret_noun {
            return true;
        }
        // Positive allowlist for plural `*_tokens` keys: only known LLM /
        // metering token adjectives and metrics are treated as telemetry so
        // security multi-token keys (`used_reset_tokens`, `max_csrf_tokens`,
        // `total_admin_tokens`, `max_jwt_tokens`, `total_github_tokens`,
        // `min_signing_tokens`, etc.) always stay masked under Zero-Leak.
        if last == "tokens"
            && segs
                .iter()
                .all(|s| s == "tokens" || is_metric(s) || is_telemetry_token_adj(s))
        {
            return true;
        }
    }
    false
}

/// Non-secret telemetry & pagination keys that MUST NOT be clobbered by broad
/// `"token"` rules in Logs, Session Replay, or Audit redaction unless the exact
/// key itself is explicitly configured by the operator.
pub fn is_telemetry_key(key: &str) -> bool {
    let normalized = normalized_key(key);
    if is_exact_telemetry_normalized(&normalized) {
        return true;
    }
    let segs = key_segments(key);
    is_telemetry_from_parts(&normalized, &segs)
}

/// Names that only look secret on Judge surfaces: file/path/dir/url/uri/env/name/
/// regex/pattern holders, non-session `_id` holders, and token-count/telemetry fields.
pub fn is_excluded_judge_name(name: &str) -> bool {
    let lower = name
        .trim_matches(['"', '\''])
        .to_ascii_lowercase()
        .replace('-', "_");
    if is_telemetry_key(&lower) {
        return true;
    }
    const SUFFIXES: [&str; 13] = [
        "_file",
        "_path",
        "_dir",
        "_url",
        "_uri",
        "_env",
        "_name",
        "_re",
        "_regex",
        "_regexes",
        "_pattern",
        "_patterns",
        "_pat",
    ];
    if SUFFIXES.iter().any(|suffix| lower.ends_with(suffix)) {
        return true;
    }
    if key_segments(name.trim_matches(['"', '\'']))
        .last()
        .is_some_and(|seg| matches!(seg.as_str(), "regex" | "regexes" | "pattern" | "patterns"))
    {
        return true;
    }
    if lower.ends_with("_id") && !matches!(lower.as_str(), "session_id" | "sessionid") {
        return true;
    }
    lower.ends_with("_page_token") || lower.ends_with("pagetoken")
}

/// Whether `key` has terminal segment `pass` (`DB_PASS`, `dbPass`, `smtp-pass`,
/// `pass`) while rejecting non-secret words and telemetry/control names
/// (`passport`, `passage`, `pass_count`, `bypass`, `compass`, `surpass`,
/// `trespass`, `pass_rate`, `passed`, `passing`, `pass_through`, `passthrough`,
/// `by_pass`, `render_pass`, etc.).
pub fn is_sensitive_pass_key(key: &str) -> bool {
    let normalized = normalized_key(key);
    if !normalized.ends_with("pass") {
        return false;
    }
    let segs = key_segments(key);
    if is_telemetry_from_parts(&normalized, &segs) {
        return false;
    }
    is_sensitive_pass_key_precomputed(key, &segs)
}

fn is_sensitive_pass_key_precomputed(key: &str, segs: &[String]) -> bool {
    let folded = crate::scan_view::fold_scan_str(key);
    if folded.trim().is_empty() {
        return false;
    }
    let is_benign_prev = |prev: &str| {
        matches!(
            prev,
            "by" | "boarding"
                | "bus"
                | "hall"
                | "day"
                | "park"
                | "render"
                | "shadow"
                | "shader"
                | "depth"
                | "color"
                | "light"
                | "layout"
                | "compile"
                | "parse"
                | "forward"
                | "backward"
                | "first"
                | "second"
                | "third"
                | "single"
                | "multi"
                | "two"
                | "one"
                | "three"
                | "did"
                | "is"
                | "can"
                | "has"
                | "should"
                | "will"
                | "tests"
                | "lint"
                | "ci"
                | "gate"
                | "fast"
                | "full"
                | "dry"
                | "quick"
                | "next"
                | "prev"
                | "last"
                | "no"
                | "all"
        )
    };
    let matches_tail = |segs: &[String]| -> bool {
        let Some(last) = segs.last() else {
            return false;
        };
        if last != "pass" {
            return false;
        }
        if segs.len() >= 2 && is_benign_prev(segs[segs.len() - 2].as_str()) {
            return false;
        }
        true
    };
    let sep_tokens: Vec<String> = folded
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect();
    if matches_tail(&sep_tokens) {
        return true;
    }
    matches_tail(segs)
}

/// Canonical built-in sensitive key classifier (Zone 3 Zero-Leak Audit/Replay/IPC).
///
/// Uses whole-segment matching + telemetry allowlist so `access_key`, `api_token`,
/// `secret_key`, `credential`, `credentials`, `token`, `password`, etc. are always
/// redacted while `token_count`, `token_limit`, `token_usage`, `tokenizer`,
/// `max_tokens`, and `page_token` are preserved.
pub fn is_built_in_sensitive_key(key: &str) -> bool {
    let normalized = normalized_key(key);
    if normalized.is_empty() {
        return false;
    }
    let segs = key_segments(key);
    let telemetry = is_telemetry_from_parts(&normalized, &segs);
    is_built_in_from_parts(key, &normalized, &segs, telemetry)
}

fn is_built_in_from_parts(
    key: &str,
    normalized: &str,
    segs: &[String],
    is_telemetry: bool,
) -> bool {
    if is_telemetry || normalized.is_empty() {
        return false;
    }
    if matches!(
        normalized,
        "cookie2" | "setcookie2" | "wwwauthenticate" | "proxyauthenticate"
    ) {
        return true;
    }
    let signature_header = segs.first().is_some_and(|first| {
        (first == "x" || matches!(first.as_str(), "stripe" | "webhook"))
            && segs.len() >= 2
            && segs
                .iter()
                .skip(1)
                .any(|segment| segment.starts_with("signature"))
    });
    if signature_header {
        return true;
    }
    const EXACT_OR_SUFFIX_COMPOUNDS: &[&str] = &[
        "password",
        "passwordverifier",
        "adminbearer",
        "hmackey",
        "passwd",
        "secret",
        "secretkey",
        "apikey",
        "apitoken",
        "accesskey",
        "accesstoken",
        "refreshtoken",
        "authorization",
        "cookie",
        "privatekey",
        "licensetoken",
        "approvaltoken",
        "credential",
        "clientsecret",
        "authtoken",
    ];
    let matches_compound = |norm: &str| {
        EXACT_OR_SUFFIX_COMPOUNDS
            .iter()
            .any(|built_in| norm == *built_in || norm.ends_with(built_in))
    };
    if matches_compound(normalized) || normalized.strip_suffix('s').is_some_and(matches_compound) {
        return true;
    }

    // Ending-segment check catches `token`, `api_token`, `access_key`, `secret_key`,
    // `credential`, `credentials`, `auth_token`, `user_password`, etc., while
    // never matching `tokenizer`, `monkey`, or metadata/reference fields like
    // `api_key_refs`, `credential_ref`, `password_file`, `secret_url`, or
    // `fixture-secret-suffix`.
    let Some(last) = segs.last() else {
        return false;
    };
    let last_stem = last.strip_suffix('s').unwrap_or(last.as_str());
    const SINGLE_END_SEGMENTS: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "secret",
        "token",
        "authorization",
        "cookie",
        "credential",
    ];
    if SINGLE_END_SEGMENTS
        .iter()
        .any(|word| last == word || last_stem == *word)
    {
        return true;
    }

    if normalized.ends_with("pass") && is_sensitive_pass_key_precomputed(key, segs) {
        return true;
    }

    if segs.len() >= 2 {
        let prev = segs[segs.len() - 2].as_str();
        const PAIR_END_SEGMENTS: &[(&str, &str)] = &[
            ("api", "key"),
            ("api", "token"),
            ("access", "key"),
            ("access", "token"),
            ("secret", "key"),
            ("private", "key"),
            ("refresh", "token"),
            ("license", "token"),
            ("approval", "token"),
            ("hmac", "key"),
            ("admin", "bearer"),
            ("password", "verifier"),
            ("client", "secret"),
            ("auth", "token"),
        ];
        if PAIR_END_SEGMENTS
            .iter()
            .any(|&(first, second)| prev == first && (last == second || last_stem == second))
        {
            return true;
        }
    }

    // FB-R4: Match `hmac_key1`, `hmac.key_value`, `hmackey1`, `app_hmac_key_v2`,
    // etc. without over-matching bare `key` or non-secret metadata suffixes.
    const NON_SECRET_HMAC_SUFFIXES: &[&str] = &[
        "id",
        "ids",
        "ref",
        "refs",
        "len",
        "length",
        "size",
        "count",
        "path",
        "file",
        "url",
        "uri",
        "env",
        "name",
        "type",
        "format",
        "alg",
        "algorithm",
        "mode",
        "enabled",
        "disabled",
        "hash",
    ];
    let has_hmac_key_pair = segs.windows(2).enumerate().any(|(idx, pair)| {
        pair[0] == "hmac"
            && (pair[1] == "key"
                || pair[1] == "keys"
                || pair[1].strip_prefix("key").is_some_and(|rest| {
                    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
                }))
            && segs[idx + 2..]
                .last()
                .is_none_or(|tail| !NON_SECRET_HMAC_SUFFIXES.contains(&tail.as_str()))
    });
    if has_hmac_key_pair {
        return true;
    }
    if let Some(pos) = normalized.find("hmackey") {
        let after = &normalized[pos + "hmackey".len()..];
        if after.is_empty()
            || after == "s"
            || after.bytes().all(|b| b.is_ascii_digit())
            || matches!(after, "value" | "val" | "data" | "bytes" | "material")
        {
            return true;
        }
    }

    false
}

/// Text-value compatibility policy shared by quoted-field redaction. It keeps
/// the legacy broad substring behavior (for example `mytoken`) while using the
/// same normalized key fold and strict classifier as every other zone.
pub fn is_built_in_sensitive_text_key(key: &str) -> bool {
    let normalized = normalized_key(key);
    if normalized.is_empty() {
        return false;
    }
    let segs = key_segments(key);
    let telemetry = is_telemetry_from_parts(&normalized, &segs);
    if telemetry {
        return false;
    }
    if is_built_in_from_parts(key, &normalized, &segs, false) {
        return true;
    }
    [
        "token",
        "password",
        "passwd",
        "secret",
        "apikey",
        "accesskey",
        "credential",
    ]
    .iter()
    .any(|word| normalized.contains(word))
}

/// Pre-parsed operator-configured `redact_keys` entry so batch and per-row JSON
/// redaction never re-normalizes or re-segments configured keys on every field.
#[derive(Debug, Clone)]
pub struct ParsedConfiguredKey {
    norm: String,
    segs: Vec<String>,
    plural_last: Option<String>,
}

impl ParsedConfiguredKey {
    pub fn parse(configured_key: &str) -> Option<Self> {
        let norm = normalized_key(configured_key);
        if norm.is_empty() {
            return None;
        }
        let segs = key_segments(configured_key);
        let plural_last = segs.last().map(|last| format!("{last}s"));
        Some(Self {
            norm,
            segs,
            plural_last,
        })
    }

    #[inline]
    pub fn matches_precomputed(
        &self,
        key_norm: &str,
        key_segs: &[String],
        key_is_telemetry: bool,
    ) -> bool {
        if key_norm == self.norm {
            return true;
        }
        if key_is_telemetry {
            return false;
        }
        let conf_len = self.segs.len();
        if conf_len == 0 || key_segs.len() < conf_len {
            return false;
        }
        let head = &key_segs[..conf_len];
        let tail = &key_segs[key_segs.len() - conf_len..];
        if head == self.segs.as_slice() || tail == self.segs.as_slice() {
            return true;
        }
        if let (Some((_, prefix)), Some(plural)) =
            (self.segs.split_last(), self.plural_last.as_deref())
        {
            let check_slice = |slice: &[String]| {
                slice.len() == conf_len
                    && slice[..prefix.len()] == prefix[..]
                    && slice[prefix.len()] == plural
            };
            if check_slice(head) || check_slice(tail) {
                return true;
            }
        }
        false
    }
}

/// Combined built-in + configured-key classifier computing `(normalized_key,
/// key_segments, is_telemetry)` at most once per candidate key.
pub fn is_built_in_or_configured_sensitive_key(
    key: &str,
    configured: &[ParsedConfiguredKey],
) -> bool {
    let normalized = normalized_key(key);
    if normalized.is_empty() {
        return false;
    }
    let segs = key_segments(key);
    let telemetry = is_telemetry_from_parts(&normalized, &segs);
    if is_built_in_from_parts(key, &normalized, &segs, telemetry) {
        return true;
    }
    configured
        .iter()
        .any(|conf| conf.matches_precomputed(&normalized, &segs, telemetry))
}

/// Whole-segment matcher for operator-configured `redact_keys`.
///
/// An exact normalized match always succeeds (even for telemetry names if the
/// operator explicitly listed that exact key). Prefix/suffix matches operate on
/// whole segments and never clobber telemetry keys (`token_count`, `tokenizer`,
/// `page_token`, etc.).
pub fn matches_configured_key(key: &str, configured_key: &str) -> bool {
    let Some(parsed) = ParsedConfiguredKey::parse(configured_key) else {
        return false;
    };
    let key_norm = normalized_key(key);
    if key_norm == parsed.norm {
        return true;
    }
    let key_segs = key_segments(key);
    let telemetry = is_telemetry_from_parts(&key_norm, &key_segs);
    parsed.matches_precomputed(&key_norm, &key_segs, telemetry)
}

/// Scrub canonical ModelWarden license tokens (`mwf_`, `mwlp_`, `mwsp_`, `mwse_`,
/// `mwle_`) from free text, including zero-width-obfuscated forms.
pub fn scrub_mw_tokens_with(text: &str, placeholder: &str) -> String {
    let view = CleanScanView::new(text);
    let clean = view.as_str();
    let mut spans: Vec<(usize, usize)> = MW_LICENSE_TOKEN_RE
        .find_iter(clean)
        .map(|m| view.orig_span(m.start(), m.end()))
        .filter(|(s, e)| s < e)
        .collect();
    if spans.is_empty() {
        return text.to_owned();
    }
    spans.sort_unstable();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    for (start, end) in spans {
        if start < cursor {
            cursor = cursor.max(end);
            continue;
        }
        out.push_str(&text[cursor..start]);
        out.push_str(placeholder);
        cursor = end;
    }
    out.push_str(&text[cursor..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_scan_view_maps_zero_width_spans_exactly() {
        let raw = "prefix sk\u{200B}-proj-ABCDEFGHIJKLMNOPQRST\u{200B} suffix";
        let view = CleanScanView::new(raw);
        let start = view.as_str().find("sk-proj-").unwrap();
        let end = start + "sk-proj-ABCDEFGHIJKLMNOPQRST".len();
        let (orig_start, orig_end) = view.orig_span(start, end);
        assert_eq!(
            &raw[orig_start..orig_end],
            "sk\u{200B}-proj-ABCDEFGHIJKLMNOPQRST"
        );
    }

    #[test]
    fn clean_scan_view_strips_nul_and_ansi_sgr_with_exact_span_mapping() {
        let ansi = "pre \x1b[31msk-proj-\x1b[1;33mABCDEFGHIJKLMNOPQRST\x1b[0m post";
        let view = CleanScanView::new(ansi);
        assert!(view.is_modified());
        assert_eq!(view.as_str(), "pre sk-proj-ABCDEFGHIJKLMNOPQRST post");
        let start = view.as_str().find("sk-proj-").unwrap();
        let end = start + "sk-proj-ABCDEFGHIJKLMNOPQRST".len();
        assert_eq!(
            &ansi[view.orig_span(start, end).0..view.orig_span(start, end).1],
            "sk-proj-\x1b[1;33mABCDEFGHIJKLMNOPQRST"
        );

        let nul = "pre sk-proj-ABCD\0EFGHIJKLMNOPQRST post";
        let nul_view = CleanScanView::new(nul);
        assert!(nul_view.is_modified());
        assert_eq!(nul_view.as_str(), "pre sk-proj-ABCDEFGHIJKLMNOPQRST post");
        let ns = nul_view.as_str().find("sk-proj-").unwrap();
        let ne = ns + "sk-proj-ABCDEFGHIJKLMNOPQRST".len();
        let (os, oe) = nul_view.orig_span(ns, ne);
        assert_eq!(&nul[os..oe], "sk-proj-ABCD\0EFGHIJKLMNOPQRST");

        // Non-SGR CSI and OSC are stripped, while lone ESC stays untouched (zero-FP).
        let non_sgr = "clear \x1b[2J screen \x1b]0;title\x07 end";
        let non_sgr_view = CleanScanView::new(non_sgr);
        assert!(non_sgr_view.is_modified());
        assert_eq!(non_sgr_view.as_str(), "clear  screen  end");
        let lone_esc = "keep \x1bZ end";
        let lone_esc_view = CleanScanView::new(lone_esc);
        assert!(!lone_esc_view.is_modified());
        assert_eq!(lone_esc_view.as_str(), lone_esc);
        assert!(CleanScanView::new("plain ascii text").text == "plain ascii text");
        assert!(!CleanScanView::new("plain ascii text").is_modified());

        // Empty SGR reset `\x1b[m` is stripped and UTF-8 boundaries stay exact.
        let mixed = "hé \x1b[msk-\0proj-\x1b[mABCDEFGHIJKLMNOPQRST 漢";
        let mixed_view = CleanScanView::new(mixed);
        assert!(mixed_view.is_modified());
        assert_eq!(mixed_view.as_str(), "hé sk-proj-ABCDEFGHIJKLMNOPQRST 漢");
        let ms = mixed_view.as_str().find("sk-proj-").unwrap();
        let me = ms + "sk-proj-ABCDEFGHIJKLMNOPQRST".len();
        let (mos, moe) = mixed_view.orig_span(ms, me);
        assert_eq!(&mixed[mos..moe], "sk-\0proj-\x1b[mABCDEFGHIJKLMNOPQRST");
    }

    #[test]
    fn zero_width_strips_bidi_format_and_tag_invisibles_without_touching_printable_text() {
        for invisible in [
            '\u{00AD}',
            '\u{034F}',
            '\u{061C}',
            '\u{180E}',
            '\u{200B}',
            '\u{200E}',
            '\u{200F}',
            '\u{202A}',
            '\u{202E}',
            '\u{2060}',
            '\u{2066}',
            '\u{2069}',
            '\u{206F}',
            '\u{FEFF}',
            '\u{E0001}',
            '\u{E007F}',
        ] {
            assert!(
                is_zero_width(invisible),
                "missing invisible U+{:04X}",
                invisible as u32
            );
        }
        for printable in ['a', 'Z', '0', '-', '_', ' ', 'é', '漢', '😀'] {
            assert!(
                !is_zero_width(printable),
                "must keep printable {printable:?}"
            );
        }
        let obfuscated = "sk\u{202E}-proj\u{2066}-\u{E0020}ABCDEFGHIJKLMNOPQRST";
        let view = CleanScanView::new(obfuscated);
        assert_eq!(view.as_str(), "sk-proj-ABCDEFGHIJKLMNOPQRST");
        assert!(contains_canonical_secret(view.as_str()));
    }

    #[test]
    fn paddle_and_pgp_headers_are_canonical_secrets() {
        assert!(contains_canonical_secret(
            "pdl_live_apikey_0123456789abcdefghijkl"
        ));
        assert!(contains_canonical_secret(
            "pdl_sdbx_apikey_0123456789abcdefghijkl"
        ));
        assert!(contains_canonical_secret(
            "pdl_ntfset_0123456789abcdefghijkl"
        ));
        assert!(contains_canonical_secret(
            "-----BEGIN PGP PRIVATE KEY BLOCK-----"
        ));
        assert!(contains_canonical_secret(
            "---- BEGIN SSH2 ENCRYPTED KEY ----"
        ));
        assert!(contains_canonical_secret(
            "---- BEGIN SSH2 PRIVATE KEY ----"
        ));
        assert!(!contains_canonical_secret("paddle_live_docs_example"));
    }

    #[test]
    fn sk_token_guard_rejects_fps_and_keeps_real_keys() {
        assert!(!is_plausible_sk_token("sk-learn-classifier"));
        assert!(!is_plausible_sk_token("sk-deployment-scripts"));
        assert!(!is_plausible_sk_token("SK-PRODUCTION-CLUSTER"));
        assert!(is_plausible_sk_token("sk-abcdefghijklmnopqrst"));
        assert!(is_plausible_sk_token("sk-proj-ABCDEFGHIJKLMNOPQRST"));
        assert!(is_plausible_sk_token("sk-ant-api03-ABCDEFGHIJKLMNOPQRST"));
        assert!(is_plausible_sk_token("SK-aB3k9zQ1mN2pR4sT"));
    }

    #[test]
    fn unix_path_guard_distinguishes_paths_from_base64() {
        assert!(looks_like_path_or_url("/etc/shadow"));
        assert!(looks_like_path_or_url("/home/u/.ssh/id_rsa"));
        assert!(looks_like_path_or_url("/var/tmp/evil.sh"));
        assert!(looks_like_path_or_url("/workspace/src/main.rs"));
        assert!(looks_like_path_or_url("~/.ssh/id_rsa"));
        assert!(!looks_like_path_or_url("/9j/4AAQSkZJRgABAQ=="));
        assert!(!looks_like_path_or_url("/9j/4AAQSkZJRg"));
        assert!(!looks_like_path_or_url("/s3cr3t"));
    }

    #[test]
    fn telemetry_allowlist_and_built_in_sensitive_keys() {
        for telemetry in [
            "token_count",
            "token_limit",
            "token_usage",
            "tokenizer",
            "max_tokens",
            "page_token",
        ] {
            assert!(!is_built_in_sensitive_key(telemetry), "{telemetry}");
            assert!(!matches_configured_key(telemetry, "token"), "{telemetry}");
        }
        for sensitive in [
            "token",
            "api_token",
            "access_key",
            "secret_key",
            "credential",
            "credentials",
            "password",
            "api_key",
            "authorization",
        ] {
            assert!(is_built_in_sensitive_key(sensitive), "{sensitive}");
        }
    }

    #[test]
    fn scheme_credential_guard_rejects_prose_and_paths() {
        assert!(!is_credential_like_scheme_value("concepts"));
        assert!(!is_credential_like_scheme_value("functionality"));
        assert!(!is_credential_like_scheme_value("bond"));
        assert!(!is_credential_like_scheme_value(
            "/etc/config/settings.json"
        ));
        assert!(is_credential_like_scheme_value("abc123def456ghi"));
        assert!(is_credential_like_scheme_value("dXNlcjpwYXNzd29yZA=="));
        assert!(is_credential_like_scheme_value("aBcDeFgHiJkLmN"));
        assert!(is_credential_like_scheme_value_for("Basic", "dTpw"));
        assert!(!is_credential_like_scheme_value_for("Basic", "auth"));
        assert!(!is_credential_like_scheme_value_for("Basic", "test"));
    }

    #[test]
    fn confusable_key_normalization_and_ansi_csi_osc_len() {
        assert_eq!(normalized_key("p\u{0430}ssword"), "password");
        assert_eq!(normalized_key("t\u{043E}ken"), "token");
        assert_eq!(normalized_key("s\u{0435}\u{0441}ret"), "secret");
        assert_eq!(ansi_csi_or_osc_len(b"\x1b[2Kabc", 0), Some(4));
        assert_eq!(ansi_csi_or_osc_len(b"\x1b[1Cabc", 0), Some(4));
        assert_eq!(ansi_csi_or_osc_len(b"\x1b]0;title\x07abc", 0), Some(10));
        assert_eq!(ansi_csi_or_osc_len(b"\x1b]0;title\x1b\\abc", 0), Some(11));
        assert_eq!(ansi_csi_or_osc_len(b"\x1bZabc", 0), None);
    }

    #[test]
    fn terminal_pass_key_classifier_with_benign_guards() {
        for sensitive in [
            "pass",
            "PASS",
            "DB_PASS",
            "db_pass",
            "dbPass",
            "DBPass",
            "dB_pAsS",
            "smtp-pass",
            "redis.pass",
            "userPass",
            "p\u{0430}ss",
        ] {
            assert!(is_sensitive_pass_key(sensitive), "{sensitive}");
            assert!(is_built_in_sensitive_key(sensitive), "{sensitive}");
        }
        for benign in [
            "passport",
            "passage",
            "pass_count",
            "bypass",
            "byPass",
            "by_pass",
            "compass",
            "surpass",
            "trespass",
            "pass_rate",
            "passed",
            "passing",
            "pass_through",
            "passthrough",
            "render_pass",
            "firstPass",
            "tests_pass",
        ] {
            assert!(!is_sensitive_pass_key(benign), "{benign}");
            assert!(!is_built_in_sensitive_key(benign), "{benign}");
        }
    }

    #[test]
    fn clean_scan_view_strips_c1_controls_fillers_vs_and_folds_confusables() {
        let hangul = "pre sk\u{3164}-proj-\u{115F}\u{1160}\u{FFA0}ABCDEFGHIJKLMNOPQRST post";
        let hv = CleanScanView::new(hangul);
        assert_eq!(hv.as_str(), "pre sk-proj-ABCDEFGHIJKLMNOPQRST post");
        assert!(contains_canonical_secret(hangul));

        let braille_khmer = "pre sk\u{2800}-proj\u{17B4}\u{17B5}-ABCDEFGHIJKLMNOPQRST post";
        assert_eq!(
            CleanScanView::new(braille_khmer).as_str(),
            "pre sk-proj-ABCDEFGHIJKLMNOPQRST post"
        );
        assert!(contains_canonical_secret(braille_khmer));

        let c1_csi = "pre sk-\u{009B}0Kproj-\u{0090}dcs\u{009C}\u{009F}apc\x1b\\\u{009E}pm\u{009C}\u{008F}\u{008D}\u{0084}ABCDEFGHIJKLMNOPQRST post";
        let cv = CleanScanView::new(c1_csi);
        assert_eq!(cv.as_str(), "pre sk-proj-ABCDEFGHIJKLMNOPQRST post");
        let cs = cv.as_str().find("sk-proj-").unwrap();
        let ce = cs + "sk-proj-ABCDEFGHIJKLMNOPQRST".len();
        let (os, oe) = cv.orig_span(cs, ce);
        assert_eq!(
            &c1_csi[os..oe],
            "sk-\u{009B}0Kproj-\u{0090}dcs\u{009C}\u{009F}apc\x1b\\\u{009E}pm\u{009C}\u{008F}\u{008D}\u{0084}ABCDEFGHIJKLMNOPQRST"
        );
        assert!(contains_canonical_secret(c1_csi));

        let ctrl_vs_nbsp =
            "pre sk\x08-\x0bpr\x0coj\u{00A0}-\u{FE0F}\u{E0100}ABCDEFGHIJKLMNOPQRST post";
        assert_eq!(
            CleanScanView::new(ctrl_vs_nbsp).as_str(),
            "pre sk-proj-ABCDEFGHIJKLMNOPQRST post"
        );
        assert!(contains_canonical_secret(ctrl_vs_nbsp));

        let cyrillic =
            "pre \u{0455}k-\u{0440}r\u{043E}j-\u{0410}\u{0412}\u{0421}DEFGHIJKLMNOPQRST post";
        let kv = CleanScanView::new(cyrillic);
        assert_eq!(kv.as_str(), "pre sk-proj-ABCDEFGHIJKLMNOPQRST post");
        let ks = kv.as_str().find("sk-proj-").unwrap();
        let ke = ks + "sk-proj-ABCDEFGHIJKLMNOPQRST".len();
        let (kos, koe) = kv.orig_span(ks, ke);
        assert_eq!(
            &cyrillic[kos..koe],
            "\u{0455}k-\u{0440}r\u{043E}j-\u{0410}\u{0412}\u{0421}DEFGHIJKLMNOPQRST"
        );
        assert!(contains_canonical_secret(cyrillic));
        assert_eq!(
            crate::redaction::redact_text(cyrillic),
            "pre <redacted> post"
        );
    }

    #[test]
    fn f1a_shared_view_folds_nfkc_extended_homoglyphs_and_unicode_spaces() {
        let nfkc = CleanScanView::new("\u{1D504}\u{1D51E}\u{00B2}\u{207F}");
        assert_eq!(nfkc.as_str(), "Aa2n");

        let spaces = CleanScanView::new("a\u{1680}b\u{2000}c\u{200A}d\u{202F}e\u{205F}f");
        assert_eq!(spaces.as_str(), "a b c d e f");
        let (start, end) = spaces.orig_span(1, 2);
        assert_eq!(
            &"a\u{1680}b\u{2000}c\u{200A}d\u{202F}e\u{205F}f"[start..end],
            "\u{1680}"
        );

        assert_eq!(normalized_key("pass\u{051D}ord"), "password");
        assert_eq!(normalized_key("ap\u{04C0}key"), "apikey");
        assert!(contains_canonical_secret(
            "sk-proj-\u{1D504}BCDEFGHIJKLMNOPQRST"
        ));
    }

    #[test]
    fn f1a_shared_view_strips_del_and_bel_without_deleting_unicode_spaces() {
        let raw = "pre sk\x07-\x7Fproj-ABCDEFGHIJKLMNOPQRST post";
        let view = CleanScanView::new(raw);
        assert_eq!(view.as_str(), "pre sk-proj-ABCDEFGHIJKLMNOPQRST post");
        assert!(contains_canonical_secret(raw));
        assert_eq!(crate::redaction::redact_text(raw), "pre <redacted> post");
    }

    #[test]
    fn f1a_key_classifier_covers_compound_separators_and_sensitive_headers() {
        for key in ["api.key", "api__key", "api \t key", "api-key"] {
            assert!(is_built_in_sensitive_key(key), "{key:?}");
        }
        for key in [
            "x-api-signature",
            "stripe-signature",
            "webhook-signature",
            "cookie2",
            "set-cookie2",
            "www-authenticate",
            "proxy-authenticate",
        ] {
            assert!(is_built_in_sensitive_key(key), "{key:?}");
        }
        for key in ["signature", "cookie_count", "authentication_method"] {
            assert!(!is_built_in_sensitive_key(key), "benign {key:?}");
        }
    }

    #[test]
    fn fb_r4_hmac_key_variants_match_without_overmatching_bare_key() {
        for key in [
            "hmac_key",
            "hmac_key1",
            "hmac.key_value",
            "hmac_key_v2",
            "app_hmac_key1",
            "hmackey1",
            "hmacKeyValue",
        ] {
            assert!(
                is_built_in_sensitive_key(key),
                "expected sensitive: {key:?}"
            );
        }
        for benign in [
            "key",
            "key1",
            "key_value",
            "primary_key",
            "hmac_key_id",
            "hmac_key_len",
            "hmac_key_path",
            "hmac_key_ref",
        ] {
            assert!(
                !is_built_in_sensitive_key(benign),
                "unexpectedly matched benign key: {benign:?}"
            );
        }
    }

    #[test]
    fn pc_l5_ansi_csi_or_osc_len_strips_7bit_dcs_sos_pm_apc_terminated_by_st() {
        for introducer in [b'P', b'X', b'^', b'_'] {
            let seq = format!("\x1b{}payload\x1b\\", introducer as char);
            assert_eq!(
                ansi_csi_or_osc_len(seq.as_bytes(), 0),
                Some(seq.len()),
                "introducer {:?}",
                introducer as char
            );
            let obfuscated = format!("sk{seq}-proj-ABCDEFGHIJKLMNOPQRST");
            let view = CleanScanView::new(&obfuscated);
            assert_eq!(view.as_str(), "sk-proj-ABCDEFGHIJKLMNOPQRST");
            assert!(contains_canonical_secret(&obfuscated));
        }
        // Unterminated 7-bit control string returns None without panicking.
        assert_eq!(ansi_csi_or_osc_len(b"\x1bPunterminated", 0), None);
    }
}
