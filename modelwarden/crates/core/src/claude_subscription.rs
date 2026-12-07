//! Claude.ai subscription credentials.
//!
//! Owner decision 2026-11-22 (features reference §3.17): ModelWarden no longer
//! refuses Claude.ai subscription credentials, whether a client's own login in
//! proxy mode, a provider account or pool key, or a Judge slot. Following
//! Anthropic's terms is the developer's responsibility, and the proxy states
//! them where these credentials are used ([`NOTICE`]).
//!
//! What does not change: such a credential goes **only to Anthropic**, as
//! `Authorization: Bearer`, on an Anthropic-format binding whose endpoint is a
//! trusted Anthropic origin
//! ([`crate::config::ProviderSecurityConfig::is_trusted_anthropic_endpoint`]).
//! Every sender decides with [`static_key_send`] and checks the built request
//! with [`backstop`] before it goes out. ModelWarden never mints, refreshes or
//! signs in to obtain one.

use crate::types::ProviderFormat;
use std::collections::HashSet;
use std::sync::{Mutex, OnceLock};

/// Claude.ai OAuth access tokens (Claude Code login, `claude setup-token`).
pub const ACCESS_PREFIX: &str = "sk-ant-oat";
/// Claude.ai OAuth refresh tokens. Never sent: ModelWarden does not refresh.
pub const REFRESH_PREFIX: &str = "sk-ant-ort";

/// The `anthropic-beta` value an OAuth Bearer request carries.
///
/// UNVERIFIED (design note `claude-subscriptions-p1.md` §9): Anthropic's
/// public gateway docs say an OAuth capability travels in `anthropic-beta`
/// without naming it. This is the value Claude Code is reported to send; the
/// live check measures it. Used only for a *configured* access token; a
/// client's own login brings its own betas, which are forwarded verbatim.
pub const OAUTH_BETA: &str = "oauth-2025-04-20";

/// Where Anthropic states its terms for subscription credentials.
pub const TERMS_URL: &str = "https://code.claude.com/docs/en/legal-and-compliance";

/// The notice shown wherever a Claude.ai subscription credential is used: the
/// provider page, the proxy-mode setup snippet, the docs and the one-time log
/// line. It never contains a credential.
pub const NOTICE: &str = "This provider uses a Claude.ai subscription credential. \
     Anthropic's terms decide how subscription credentials may be used; \
     following them is your responsibility. \
     See https://code.claude.com/docs/en/legal-and-compliance";

/// Refusal: a refresh token is never sent.
pub const REFUSED_REFRESH: &str = "Claude.ai refresh token refused: ModelWarden never refreshes \
     Claude.ai tokens and never sends a refresh token; configure an access token \
     (for example one made with `claude setup-token`)";

/// Refusal: an access token outside an Anthropic-format binding at a trusted
/// Anthropic origin.
pub const REFUSED_UNTRUSTED: &str = "Claude.ai subscription credential refused: it is sent only to \
     Anthropic (https://api.anthropic.com or a listed \
     provider_security.claude_trusted_proxy_origins entry) on an Anthropic-format provider";

/// Refusal from the [`backstop`]: a Claude.ai credential in a header other
/// than `Authorization`, or a refresh token anywhere.
pub const REFUSED_CHANNEL: &str = "Claude.ai subscription credential refused: it may travel only \
     as an `Authorization: Bearer` access token";

/// Which kind of Claude.ai credential a value is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaudeCredential {
    Access,
    Refresh,
}

fn strip_bearer(value: &str) -> &str {
    match value.get(..7) {
        Some(prefix) if prefix.eq_ignore_ascii_case("bearer ") => value[7..].trim_start(),
        _ => value,
    }
}

/// Classify a key or an `Authorization` value. Leading and trailing white
/// space and one optional `Bearer ` are ignored; API keys (`sk-ant-api…`) and
/// everything else are `None`.
pub fn classify(value: &str) -> Option<ClaudeCredential> {
    let token = strip_bearer(value.trim());
    if token.starts_with(ACCESS_PREFIX) {
        Some(ClaudeCredential::Access)
    } else if token.starts_with(REFRESH_PREFIX) {
        Some(ClaudeCredential::Refresh)
    } else {
        None
    }
}

/// The one access token in an `Authorization` value, parsed exactly (Reviewer
/// #20477 finding 12): one `Bearer ` (any case, then any spaces), then one
/// access token running to the end of the value, made only of token68
/// characters (RFC 9110 §11.2: letters, digits and `-._~+/`, then any `=`
/// padding) and carrying no second Claude.ai credential. Trailing text, a
/// second token, a refresh token or anything else is `None`. Material
/// resolution and the [`backstop`] both use it.
pub fn bearer_access_token(value: &str) -> Option<&str> {
    let value = value.trim();
    if !value.get(..7)?.eq_ignore_ascii_case("bearer ") {
        return None;
    }
    let token = value[7..].trim_start();
    let rest = token.strip_prefix(ACCESS_PREFIX)?;
    let body = rest.trim_end_matches('=');
    let token68 = |character: char| {
        character.is_ascii_alphanumeric() || matches!(character, '-' | '.' | '_' | '~' | '+' | '/')
    };
    (!body.is_empty() && body.chars().all(token68) && !contains_credential(rest.as_bytes()))
        .then_some(token)
}

/// Whether the value contains a Claude.ai credential anywhere (the backstop's
/// detection, deliberately wider than [`classify`]).
pub fn contains_credential(value: &[u8]) -> bool {
    contains(value, ACCESS_PREFIX.as_bytes()) || contains(value, REFRESH_PREFIX.as_bytes())
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// How a sender may send one configured static key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StaticKeySend {
    /// Not a Claude.ai credential: the sender's existing rules apply.
    Plain,
    /// A Claude.ai access token on an Anthropic-format binding at a trusted
    /// Anthropic origin: send `Authorization: Bearer` plus [`OAUTH_BETA`].
    SubscriptionBearer,
    /// Never sent; the reason names no credential.
    Refused(&'static str),
}

/// The one decision every sender makes for a configured key: forwarding,
/// count_tokens, the Judge, Judge debug, discovery and the dashboard probe.
pub fn static_key_send(
    format: &ProviderFormat,
    trusted_anthropic_endpoint: bool,
    key: &str,
) -> StaticKeySend {
    match classify(key) {
        None => StaticKeySend::Plain,
        Some(ClaudeCredential::Refresh) => StaticKeySend::Refused(REFUSED_REFRESH),
        Some(ClaudeCredential::Access)
            if *format == ProviderFormat::Anthropic && trusted_anthropic_endpoint =>
        {
            StaticKeySend::SubscriptionBearer
        }
        Some(ClaudeCredential::Access) => StaticKeySend::Refused(REFUSED_UNTRUSTED),
    }
}

/// The `Authorization` value for a configured access token: the token itself
/// (trimmed, without a pasted `Bearer `) behind one `Bearer `.
pub fn bearer_value(key: &str) -> String {
    format!("Bearer {}", strip_bearer(key.trim()))
}

/// The `anthropic-beta` value to send with a configured access token: the
/// client's betas unchanged, with [`OAUTH_BETA`] appended unless present.
pub fn merged_beta(existing: Option<&str>) -> String {
    match existing.map(str::trim).filter(|value| !value.is_empty()) {
        Some(value)
            if value
                .split(',')
                .any(|beta| beta.trim().eq_ignore_ascii_case(OAUTH_BETA)) =>
        {
            value.to_string()
        }
        Some(value) => format!("{value},{OAUTH_BETA}"),
        None => OAUTH_BETA.to_string(),
    }
}

/// Fail-closed check on a built request, just before it is sent.
///
/// Refuses when any header value contains a Claude.ai credential and either
/// the URL is not a trusted Anthropic endpoint, the header is not
/// `Authorization`, or the value is not exactly a `Bearer` access token (a
/// refresh token is never sent). Requests without such a value pass.
pub fn backstop<'a, I>(url_trusted: bool, headers: I) -> Result<(), &'static str>
where
    I: IntoIterator<Item = (&'a str, &'a [u8])>,
{
    for (name, value) in headers {
        if !contains_credential(value) {
            continue;
        }
        if !url_trusted {
            return Err(REFUSED_UNTRUSTED);
        }
        let as_bearer_access = std::str::from_utf8(value)
            .ok()
            .and_then(bearer_access_token)
            .is_some();
        if !name.eq_ignore_ascii_case("authorization") || !as_bearer_access {
            return Err(REFUSED_CHANNEL);
        }
    }
    Ok(())
}

/// [`backstop`] for a `reqwest` request.
pub fn backstop_request(url_trusted: bool, request: &reqwest::Request) -> Result<(), &'static str> {
    backstop(
        url_trusted,
        request
            .headers()
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_bytes())),
    )
}

const NOTICE_MEMORY: usize = 1024;

/// Log [`NOTICE`] once per provider name per process, at the first send of a
/// Claude.ai credential for it. Names the provider, never the credential.
pub fn log_notice_once(provider: &str) {
    static SEEN: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    let mut seen = SEEN
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if seen.len() >= NOTICE_MEMORY || seen.contains(provider) {
        return;
    }
    seen.insert(provider.to_string());
    tracing::warn!(
        provider = %provider,
        terms = TERMS_URL,
        "Provider '{provider}' is sending a Claude.ai subscription credential to Anthropic. \
         Anthropic's terms decide how subscription credentials may be used; \
         following them is your responsibility."
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_matches_both_prefixes_and_nothing_else() {
        for (value, expected) in [
            (
                concat!("sk", "-ant-oat01-abc"),
                Some(ClaudeCredential::Access),
            ),
            (
                concat!("  sk", "-ant-oat01-abc  "),
                Some(ClaudeCredential::Access),
            ),
            (
                concat!("Bearer sk", "-ant-oat01-abc"),
                Some(ClaudeCredential::Access),
            ),
            (
                concat!("bearer   sk", "-ant-oat01-abc"),
                Some(ClaudeCredential::Access),
            ),
            (
                concat!("sk", "-ant-ort01-abc"),
                Some(ClaudeCredential::Refresh),
            ),
            (
                concat!("Bearer sk", "-ant-ort01-abc"),
                Some(ClaudeCredential::Refresh),
            ),
            (concat!("sk", "-ant-api03-abc"), None),
            ("sk-proj-abc", None),
            ("", None),
            ("Bearer ", None),
            ("x-sk-ant-oat01", None),
        ] {
            assert_eq!(classify(value), expected, "{value:?}");
        }
    }

    /// review #20083 point 4: each combination flips from refused to allowed
    /// only for an access token, on Anthropic format, at a trusted origin.
    #[test]
    fn static_key_send_allows_only_access_tokens_to_trusted_anthropic() {
        use ProviderFormat::*;
        let access = concat!("sk", "-ant-oat01-canary");
        let refresh = concat!("sk", "-ant-ort01-canary");
        assert_eq!(
            static_key_send(&Anthropic, true, access),
            StaticKeySend::SubscriptionBearer
        );
        for format in [OpenAI, OpenAIResponses, Gemini, Ollama, Bedrock, Mcp] {
            assert_eq!(
                static_key_send(&format, true, access),
                StaticKeySend::Refused(REFUSED_UNTRUSTED),
                "{format:?}"
            );
        }
        assert_eq!(
            static_key_send(&Anthropic, false, access),
            StaticKeySend::Refused(REFUSED_UNTRUSTED)
        );
        for trusted in [true, false] {
            assert_eq!(
                static_key_send(&Anthropic, trusted, refresh),
                StaticKeySend::Refused(REFUSED_REFRESH)
            );
        }
        for plain in [concat!("sk", "-ant-api03-key"), "sk-proj-key", ""] {
            assert_eq!(
                static_key_send(&Anthropic, false, plain),
                StaticKeySend::Plain
            );
        }
        for reason in [REFUSED_REFRESH, REFUSED_UNTRUSTED, REFUSED_CHANNEL, NOTICE] {
            assert!(!reason.contains("canary"));
        }
    }

    #[test]
    fn bearer_and_beta_values() {
        assert_eq!(
            bearer_value(concat!(" sk", "-ant-oat01-x ")),
            concat!("Bearer sk", "-ant-oat01-x")
        );
        assert_eq!(
            bearer_value(concat!("Bearer sk", "-ant-oat01-x")),
            concat!("Bearer sk", "-ant-oat01-x")
        );
        assert_eq!(merged_beta(None), OAUTH_BETA);
        assert_eq!(merged_beta(Some("  ")), OAUTH_BETA);
        assert_eq!(
            merged_beta(Some("prompt-caching-2024-07-31")),
            format!("prompt-caching-2024-07-31,{OAUTH_BETA}")
        );
        let already = format!("a-1, {OAUTH_BETA} ,b-2");
        assert_eq!(merged_beta(Some(&already)), already.trim());
    }

    #[test]
    fn backstop_refuses_every_channel_but_a_bearer_to_a_trusted_url() {
        let access = concat!("Bearer sk", "-ant-oat01-canary").as_bytes();
        assert_eq!(backstop(true, [("authorization", access)]), Ok(()));
        assert_eq!(backstop(true, [("Authorization", access)]), Ok(()));
        assert_eq!(
            backstop(false, [("authorization", access)]),
            Err(REFUSED_UNTRUSTED)
        );
        for (name, value) in [
            ("x-api-key", concat!("sk", "-ant-oat01-canary").as_bytes()),
            (
                "x-goog-api-key",
                concat!("sk", "-ant-oat01-canary").as_bytes(),
            ),
            (
                "authorization",
                concat!("sk", "-ant-oat01-canary").as_bytes(),
            ),
            (
                "authorization",
                concat!("Bearer sk", "-ant-ort01-canary").as_bytes(),
            ),
            (
                "authorization",
                concat!("Basic sk", "-ant-oat01-canary").as_bytes(),
            ),
            (
                "x-custom",
                concat!("token=sk", "-ant-oat01-canary").as_bytes(),
            ),
        ] {
            assert_eq!(
                backstop(true, [(name, value)]),
                Err(REFUSED_CHANNEL),
                "{name}"
            );
            assert_eq!(
                backstop(false, [(name, value)]),
                Err(REFUSED_UNTRUSTED),
                "{name}"
            );
        }
        let plain = [
            ("x-api-key", concat!("sk", "-ant-api03-key").as_bytes()),
            ("authorization", b"Bearer sk-proj-key".as_slice()),
        ];
        assert_eq!(backstop(false, plain), Ok(()));
        // review #20477 finding 12: a Bearer that only begins with an access
        // token is refused, whatever follows it.
        for value in [
            concat!("Bearer sk", "-ant-oat01-canary trailing").as_bytes(),
            concat!("Bearer sk", "-ant-oat01-canary,sk", "-ant-oat01-second").as_bytes(),
            concat!(
                "Bearer sk-a",
                concat!("nt-oat01-canarysk", "-ant-ort01-refresh")
            )
            .as_bytes(),
        ] {
            assert_eq!(
                backstop(true, [("authorization", value)]),
                Err(REFUSED_CHANNEL),
                "{}",
                String::from_utf8_lossy(value)
            );
        }
    }

    /// review #20477 finding 12: exactly one access token, to the end.
    #[test]
    fn bearer_access_token_parses_exactly_one_access_token() {
        for (value, token) in [
            (
                concat!("Bearer sk", "-ant-oat01-abc"),
                concat!("sk", "-ant-oat01-abc"),
            ),
            (
                concat!("bearer   sk", "-ant-oat01-AbC_-.~+/9=="),
                concat!("sk", "-ant-oat01-AbC_-.~+/9=="),
            ),
            (
                concat!(" BEARER sk", "-ant-oat01-x "),
                concat!("sk", "-ant-oat01-x"),
            ),
        ] {
            assert_eq!(bearer_access_token(value), Some(token), "{value:?}");
        }
        for value in [
            concat!("Bearer sk", "-ant-oat01-abc def"),
            concat!("Bearer sk", "-ant-oat01-abc,sk", "-ant-oat01-def"),
            concat!("Bearer sk", "-ant-oat01-abc;x"),
            concat!("Bearer sk", "-ant-oat01-abc\tdef"),
            concat!("Bearer sk-a", concat!("nt-oat01-abcsk", "-ant-ort01-def")),
            concat!("Bearer sk-a", concat!("nt-oat01-abcsk", "-ant-oat01-def")),
            concat!("Bearer sk", "-ant-oat01-a=b"),
            "Bearer sk-ant-oat",
            concat!("Bearer sk", "-ant-ort01-abc"),
            concat!("Bearer sk", "-ant-api03-abc"),
            concat!("Basic sk", "-ant-oat01-abc"),
            concat!("sk", "-ant-oat01-abc"),
            concat!("Bearersk", "-ant-oat01-abc"),
            "Bearer ",
            "",
        ] {
            assert_eq!(bearer_access_token(value), None, "{value:?}");
        }
    }
}
