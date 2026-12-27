//! Request authentication and the headless operator session protocol.

use std::{
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::{Instant, SystemTime},
};

use crate::{
    operator_auth::{AuthVia, OperatorAuthGrant, PasswordCheck},
    response::PeerConnectAddr,
    server::AppState,
};
use axum::{
    Form, Json,
    extract::{ConnectInfo, FromRequest, OriginalUri, Request, State},
    http::{
        Extensions, HeaderMap, HeaderValue, Method, StatusCode, Uri, Version, header,
        uri::Authority,
    },
    middleware::Next,
    response::{IntoResponse, Response},
};
use mw_core::config::{ModelWardenConfig, dashboard_allowed_host_error};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::RwLock;

use super::sessions::verify_csrf_token;

/// The validated session identifier in authenticated request extensions.
#[derive(Clone)]
#[allow(dead_code)]
pub struct SessionId(pub String);

/// Per-session synchronizer CSRF request/response header (`X-MW-CSRF`).
pub const CSRF_HEADER: &str = "x-mw-csrf";

/// Machine-readable error code when an agent-readable Bearer attempts a
/// control-plane mutation outside [`BEARER_WRITE_ALLOWLIST`].
pub const OPERATOR_SESSION_REQUIRED_CODE: &str = "operator_session_required";

/// Explicit, audited compile-time allowlist of non-safe (`POST`/`PUT`/`PATCH`/`DELETE`)
/// operator paths (normalized below `/admin`) that an agent-readable administrator
/// bearer token (`AuthVia::Bearer`) may invoke.
///
/// SECURITY INVARIANT: Every entry MUST be side-effect-free with respect to
/// safety posture, heuristics, judge chain, settings, allocations, approvals,
/// session modes, session stops, kill-switch, credentials, and providers.
/// All other mutating `/admin/*` endpoints fail closed (`403 Forbidden`,
/// `code = "operator_session_required"`) for `AuthVia::Bearer`.
pub const BEARER_WRITE_ALLOWLIST: &[(&str, &str)] = &[
    ("DELETE", "/api/v1/learned-transports"),
    ("DELETE", "/api/v1/model-facts"),
];

tokio::task_local! {
    /// Scope the original grant to the admitted handler future. A detached
    /// mutation must finish admission under the writer before it transfers
    /// ownership, or explicitly carry that grant into the new task.
    static ADMITTED_AUTH: OperatorAuthGrant;
}

/// Strictly percent-decode and normalize an admin URL path (rejecting invalid
/// percent encodings, double-encoding, backslashes, control bytes, and
/// traversal above root) before stripping the `/admin` segment prefix.
fn normalize_admin_path_str(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let byte = if bytes[i] == b'%' {
            let hi = *bytes.get(i + 1)?;
            let lo = *bytes.get(i + 2)?;
            let hi = (hi as char).to_digit(16)? as u8;
            let lo = (lo as char).to_digit(16)? as u8;
            i += 3;
            let value = (hi << 4) | lo;
            if value == b'%' {
                return None;
            }
            value
        } else {
            i += 1;
            bytes[i - 1]
        };
        if byte == 0 || byte < 0x20 || byte == 0x7f || byte == b'\\' {
            return None;
        }
        decoded.push(byte);
    }
    let decoded = String::from_utf8(decoded).ok()?;
    let mut segments = Vec::new();
    for segment in decoded.split('/') {
        match segment {
            "" | "." => continue,
            ".." => {
                segments.pop()?;
            }
            other => segments.push(other),
        }
    }
    let canonical = if segments.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", segments.join("/"))
    };
    let stripped = if canonical == "/admin" {
        "/"
    } else if canonical.starts_with("/admin/") {
        &canonical[6..]
    } else {
        canonical.as_str()
    };
    Some(stripped.to_owned())
}

fn normalized_admin_path(request: &Request) -> Option<String> {
    let raw = request
        .extensions()
        .get::<OriginalUri>()
        .map(|original| original.0.path())
        .unwrap_or_else(|| request.uri().path());
    normalize_admin_path_str(raw)
}

/// Whether `(method, path)` is explicitly permitted for an agent-readable
/// `AuthVia::Bearer` token.
pub fn bearer_write_allowed(method: &Method, path: &str) -> bool {
    let Some(normalized) = normalize_admin_path_str(path) else {
        return false;
    };
    BEARER_WRITE_ALLOWLIST
        .iter()
        .any(|(allowed_method, allowed_path)| {
            method.as_str().eq_ignore_ascii_case(allowed_method) && normalized == *allowed_path
        })
}

/// Fail-closed 403 refusal when an agent-readable Bearer attempts a
/// control-plane mutation outside [`BEARER_WRITE_ALLOWLIST`].
pub(crate) fn bearer_mutation_refused() -> Response {
    no_store(
        (
            StatusCode::FORBIDDEN,
            Json(json!({
                "status": OPERATOR_SESSION_REQUIRED_CODE,
                "code": OPERATOR_SESSION_REQUIRED_CODE,
                "error": OPERATOR_SESSION_REQUIRED_CODE,
                "message": "Control-plane mutations require a signed-in operator session. The read-only admin bearer token cannot modify safety policy, allocations, kill-switch, session controls, or provider health.",
            })),
        )
            .into_response(),
    )
}

fn invalid_path_response() -> Response {
    no_store(
        (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "code": "invalid_path",
                "error": "invalid_path",
                "message": "Request path contains invalid encoding or traversal segments.",
            })),
        )
            .into_response(),
    )
}

fn unsupported_media_type(message: &'static str) -> Response {
    no_store(
        (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Json(json!({
                "code": "unsupported_media_type",
                "error": "unsupported_media_type",
                "message": message,
            })),
        )
            .into_response(),
    )
}

fn media_type(headers: &HeaderMap) -> Option<String> {
    let mut values = headers.get_all(header::CONTENT_TYPE).iter();
    let first = values.next()?;
    if values.next().is_some() {
        return Some(String::new());
    }
    first
        .to_str()
        .ok()
        .and_then(|value| value.split(';').next())
        .map(|value| value.trim().to_ascii_lowercase())
}

fn peer_ip_from_extensions(extensions: &Extensions) -> Option<IpAddr> {
    if let Some(ConnectInfo(PeerConnectAddr(addr))) =
        extensions.get::<ConnectInfo<PeerConnectAddr>>()
    {
        return Some(addr.ip().to_canonical());
    }
    if let Some(PeerConnectAddr(addr)) = extensions.get::<PeerConnectAddr>() {
        return Some(addr.ip().to_canonical());
    }
    if let Some(ConnectInfo(addr)) = extensions.get::<ConnectInfo<SocketAddr>>() {
        return Some(addr.ip().to_canonical());
    }
    None
}

fn peer_loopback_from_extensions(extensions: &Extensions) -> Option<bool> {
    peer_ip_from_extensions(extensions).map(|ip| ip.is_loopback())
}

async fn should_require_https_origin(state: &AppState, extensions: &Extensions) -> bool {
    extensions
        .get::<crate::peer_cluster::InboundTlsTransport>()
        .is_some_and(|tls| tls.0)
        || state.config.read().await.dashboard.secure_cookies
}

fn has_valid_csrf_header(headers: &HeaderMap, expected: &str) -> bool {
    let mut values = headers.get_all(CSRF_HEADER).iter();
    let Some(first) = values.next() else {
        return false;
    };
    if values.next().is_some() {
        return false;
    }
    first
        .to_str()
        .ok()
        .is_some_and(|presented| verify_csrf_token(expected, presented.trim()))
}

/// Apply the existing operator authentication, Origin/CSRF, `Content-Type`,
/// `BEARER_WRITE_ALLOWLIST`, and server-side session registry checks to each
/// protected route. The login endpoint runs outside this layer.
pub async fn require_session(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    let mutating = !matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS
    );
    let require_https = should_require_https_origin(&state, request.extensions()).await;
    if mutating
        && let Err(error) = verify_loopback_origin_with_https(request.headers(), require_https)
    {
        return csrf_refusal(error);
    }
    let Some(grant) = state.authentication.authenticate(request.headers()) else {
        return unauthenticated_response();
    };
    // Uninitialized read-only access is strictly loopback-only so a remote
    // peer can never read config/audit routes on first run.
    let peer_loopback = peer_loopback_from_extensions(request.extensions());
    if grant.via() == AuthVia::Uninitialized && peer_loopback == Some(false) {
        return AuthenticationRequired::ClientKeyFallback.into_response();
    }
    let Some(normalized_path) = normalized_admin_path(&request) else {
        return invalid_path_response();
    };
    let validated_session = if grant.via() == AuthVia::Session {
        let Some(session) = state.operator_sessions.validate_cookie_at(
            request.headers(),
            &grant,
            SystemTime::now(),
        ) else {
            return unauthenticated_response();
        };
        Some(session)
    } else {
        None
    };
    // The client-key fallback reads only; so does an API with no credential
    // configured at all (finding 3), whatever the caller presents. Allow
    // read-only fallback sessions to sign out cleanly via POST /admin/logout.
    if mutating && grant.is_read_only() && normalized_path != "/logout" {
        return AuthenticationRequired::ClientKeyFallback.into_response();
    }
    // Agent-readable Bearer tokens are refused on all mutating routes except
    // the audited BEARER_WRITE_ALLOWLIST.
    if mutating
        && grant.via() == AuthVia::Bearer
        && !bearer_write_allowed(request.method(), &normalized_path)
    {
        return bearer_mutation_refused();
    }
    // Cookie-authenticated mutations require JSON Content-Type (unless the
    // request carries no body at all, e.g. POST /admin/logout) and a valid
    // per-session synchronizer X-MW-CSRF header.
    if mutating && grant.via() == AuthVia::Session {
        let headers = request.headers();
        match media_type(headers).as_deref() {
            Some("application/json") => {}
            Some(_) => {
                return unsupported_media_type(
                    "Operator API mutations require Content-Type: application/json.",
                );
            }
            None => {
                let has_chunked_or_transfer = headers.contains_key(header::TRANSFER_ENCODING);
                let non_empty_length = headers
                    .get(header::CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.parse::<u64>().ok())
                    .is_some_and(|len| len > 0);
                if has_chunked_or_transfer || non_empty_length {
                    return unsupported_media_type(
                        "Operator API mutations with a request body require Content-Type: application/json.",
                    );
                }
            }
        }
        let expected_csrf = validated_session
            .as_ref()
            .map(|session| session.csrf_token.as_str())
            .unwrap_or("");
        if expected_csrf.is_empty() || !has_valid_csrf_header(headers, expected_csrf) {
            return csrf_refusal((StatusCode::FORBIDDEN, "missing or invalid CSRF token"));
        }
    }
    if let Some(session_id) = grant.session_id() {
        request
            .extensions_mut()
            .insert(SessionId(session_id.to_owned()));
    }
    request.extensions_mut().insert(grant.clone());
    ADMITTED_AUTH.scope(grant, next.run(request)).await
}

pub const SESSION_EXPIRED_CODE: &str = "session_expired";

fn unauthenticated_response() -> Response {
    let mut response = no_store(
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "error": SESSION_EXPIRED_CODE,
                "message": "Your dashboard session expired. Sign in again.",
            })),
        )
            .into_response(),
    );
    response.headers_mut().insert(
        "x-mw-session-expired",
        header::HeaderValue::from_static("1"),
    );
    response
}

fn csrf_refusal((status, message): (StatusCode, &'static str)) -> Response {
    no_store(
        (
            status,
            Json(json!({"error": "csrf_rejected", "message": message})),
        )
            .into_response(),
    )
}

/// Correlate with the validated cookie at admission even when the same
/// request rotates credentials. An invalid cookie adds no session ID to a
/// bearer admission.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn authenticated_session_id(headers: &HeaderMap, state: &AppState) -> Option<String> {
    match ADMITTED_AUTH.try_with(|grant| {
        if grant.belongs_to(&state.authentication) {
            grant.session_id().map(str::to_owned)
        } else {
            None
        }
    }) {
        Ok(session) => session,
        Err(_) => state.authentication.session_id(headers),
    }
}

#[derive(Clone, Copy)]
pub(crate) enum AuthenticationRequired {
    StaleOrMissing,
    ClientKeyFallback,
}

impl AuthenticationRequired {
    pub const CODE: &'static str = "authentication_required";
    pub const MESSAGE: &'static str =
        "Your authentication is no longer valid. Sign in again before saving.";
    pub const CLIENT_KEY_FALLBACK_CODE: &'static str = "operator_password_required";
}

impl IntoResponse for AuthenticationRequired {
    fn into_response(self) -> Response {
        let (status, code, message) = match self {
            Self::StaleOrMissing => (StatusCode::UNAUTHORIZED, Self::CODE, Self::MESSAGE),
            Self::ClientKeyFallback => (
                StatusCode::FORBIDDEN,
                Self::CLIENT_KEY_FALLBACK_CODE,
                "Set an operator password before changing settings.",
            ),
        };
        no_store((status, Json(json!({"error": code, "message": message}))).into_response())
    }
}

/// Mutation callers recheck after taking the shared writer guard and retain
/// that guard for admission. A credential rotation away and back never
/// reauthorizes the old request.
pub(crate) fn require_current_authentication(
    headers: &HeaderMap,
    state: &AppState,
) -> Result<OperatorAuthGrant, AuthenticationRequired> {
    let grant = ADMITTED_AUTH
        .try_with(Clone::clone)
        .ok()
        .or_else(|| state.authentication.authenticate(headers));
    require_mutation_grant(state, grant)
}

/// Real routed mutations use the middleware's grant, even when the same
/// request also carries credentials that would authenticate in a new state.
pub(crate) fn require_current_admitted_authentication(
    state: &AppState,
) -> Result<OperatorAuthGrant, AuthenticationRequired> {
    require_mutation_grant(state, ADMITTED_AUTH.try_with(Clone::clone).ok())
}

/// Retained bearer-only tools keep their original authority. Once routed
/// admission selected a grant, never replace it with freshly read credentials.
#[allow(clippy::result_large_err)]
pub(crate) fn require_retained_bearer(
    headers: &HeaderMap,
    state: &AppState,
) -> Result<OperatorAuthGrant, Response> {
    let grant = match ADMITTED_AUTH.try_with(Clone::clone) {
        Ok(admitted) => Some(admitted),
        Err(_) => state.authentication.authenticate_bearer(headers),
    };
    grant
        .filter(|grant| {
            // `Uninitialized` reads like `Disabled` here; its mutations are
            // refused by `require_mutation_grant` (finding 3).
            matches!(
                grant.via(),
                AuthVia::Bearer | AuthVia::Disabled | AuthVia::Uninitialized
            ) && state.authentication.is_current_grant(grant)
        })
        .ok_or_else(|| {
            no_store(
                (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"error": "unauthorized"})),
                )
                    .into_response(),
            )
        })
}

#[allow(clippy::result_large_err)]
pub(crate) fn require_retained_bearer_mutation(
    headers: &HeaderMap,
    state: &AppState,
) -> Result<OperatorAuthGrant, Response> {
    let grant = require_retained_bearer(headers, state)?;
    require_mutation_grant(state, Some(grant)).map_err(IntoResponse::into_response)
}

fn require_mutation_grant(
    state: &AppState,
    grant: Option<OperatorAuthGrant>,
) -> Result<OperatorAuthGrant, AuthenticationRequired> {
    let grant = grant
        .filter(|grant| state.authentication.is_current_grant(grant))
        .ok_or(AuthenticationRequired::StaleOrMissing)?;
    if grant.via() == AuthVia::Session {
        let active = grant.session_id().is_some_and(|session_id| {
            state.operator_sessions.is_session_active_at(
                session_id,
                grant.generation(),
                SystemTime::now(),
            )
        });
        if !active {
            return Err(AuthenticationRequired::StaleOrMissing);
        }
    }
    // Every mutation handler admits here, so a direct handler call with a
    // read-only grant (the fallback, or no credential at all: finding 3) is
    // refused too, the configuration write that would set a first password
    // included.
    if grant.is_read_only() {
        return Err(AuthenticationRequired::ClientKeyFallback);
    }
    Ok(grant)
}

/// The listener's effective host is fixed at assembly; `dashboard.allowed_hosts`
/// comes from live configuration. Request metadata cannot extend this allowlist.
#[derive(Clone)]
pub(crate) struct OperatorHostPolicy {
    listener: Option<OperatorHost>,
    allowed: Vec<OperatorHost>,
    config: Option<Arc<RwLock<ModelWardenConfig>>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum OperatorHost {
    Address(IpAddr),
    Name(String),
}

impl OperatorHost {
    fn parse(value: &str) -> Option<Self> {
        let normalized = value.strip_suffix('.').unwrap_or(value);
        if let Some(bracketed) = normalized.strip_prefix('[') {
            let address = bracketed.strip_suffix(']')?.parse::<Ipv6Addr>().ok()?;
            return Some(Self::Address(IpAddr::V6(address)));
        }
        if let Ok(address) = normalized.parse::<IpAddr>() {
            return Some(Self::Address(address));
        }
        let name = normalized;
        if name.is_empty()
            || name.len() > 253
            || !name.split('.').all(|label| {
                let label = label.as_bytes();
                label.len() <= 63
                    && label.first().is_some_and(u8::is_ascii_alphanumeric)
                    && label.last().is_some_and(u8::is_ascii_alphanumeric)
                    && label
                        .iter()
                        .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
            })
        {
            return None;
        }
        Some(Self::Name(name.to_ascii_lowercase()))
    }

    fn is_loopback(&self) -> bool {
        match self {
            Self::Address(address) => address.is_loopback(),
            Self::Name(name) => name == "localhost",
        }
    }
}

fn allowed_hosts(entries: &[String]) -> Vec<OperatorHost> {
    entries
        .iter()
        .filter(|entry| dashboard_allowed_host_error(entry).is_none())
        .filter_map(|entry| OperatorHost::parse(entry))
        .collect()
}

impl OperatorHostPolicy {
    pub(crate) fn new(effective_listener_host: &str) -> Self {
        // An unspecified bind (`0.0.0.0`, `::`) names no host and must never
        // join the allow-list.
        Self {
            listener: OperatorHost::parse(effective_listener_host.trim()).filter(
                |host| !matches!(host, OperatorHost::Address(address) if address.is_unspecified()),
            ),
            allowed: Vec::new(),
            config: None,
        }
    }

    pub(crate) fn with_config(mut self, config: Arc<RwLock<ModelWardenConfig>>) -> Self {
        self.config = Some(config);
        self
    }

    #[cfg(test)]
    fn allows(&self, version: Version, uri: &Uri, headers: &HeaderMap) -> bool {
        self.allows_with_peer(version, uri, headers, &[], None)
    }

    /// When both `Host` and a URI authority (absolute form, HTTP/2) are
    /// present, both must be allowed. A confirmed non-loopback TCP peer
    /// (`Some(false)`) can never claim a loopback host authority.
    fn allows_with_peer(
        &self,
        version: Version,
        uri: &Uri,
        headers: &HeaderMap,
        live: &[OperatorHost],
        peer_loopback: Option<bool>,
    ) -> bool {
        let mut hosts = headers.get_all(header::HOST).iter();
        let host = hosts.next();
        if hosts.next().is_some() {
            return false;
        }
        match (host, uri.authority()) {
            (Some(host), authority) => {
                host.to_str()
                    .is_ok_and(|host| self.allows_authority_text(host, live, peer_loopback))
                    && authority.is_none_or(|authority| {
                        self.allows_authority(authority, live, peer_loopback)
                    })
            }
            // HTTP/1.x must carry Host; only HTTP/2 and later name the target
            // in `:authority` alone.
            (None, Some(authority)) if version >= Version::HTTP_2 => {
                self.allows_authority(authority, live, peer_loopback)
            }
            (None, _) => false,
        }
    }

    fn allows_authority_text(
        &self,
        value: &str,
        live: &[OperatorHost],
        peer_loopback: Option<bool>,
    ) -> bool {
        if value.contains('@') {
            return false;
        }
        value
            .parse::<Authority>()
            .is_ok_and(|authority| self.allows_authority(&authority, live, peer_loopback))
    }

    fn allows_authority(
        &self,
        authority: &Authority,
        live: &[OperatorHost],
        peer_loopback: Option<bool>,
    ) -> bool {
        if authority.as_str().contains('@') {
            return false;
        }
        let host = authority.host();
        if (host.contains(':') && !host.starts_with('['))
            || (authority.as_str().len() != host.len() && authority.port_u16().is_none())
        {
            return false;
        }
        OperatorHost::parse(host).is_some_and(|host| {
            // A real non-loopback peer claiming a loopback Host is always spoofed.
            if host.is_loopback() {
                return peer_loopback != Some(false);
            }
            self.listener.as_ref() == Some(&host)
                || self.allowed.contains(&host)
                || live.contains(&host)
        })
    }

    async fn live_hosts(&self) -> Vec<OperatorHost> {
        match &self.config {
            Some(config) => allowed_hosts(&config.read().await.dashboard.allowed_hosts),
            None => Vec::new(),
        }
    }
}

pub(crate) async fn require_operator_host(
    State(policy): State<OperatorHostPolicy>,
    request: Request,
    next: Next,
) -> Response {
    let live = policy.live_hosts().await;
    let peer_loopback = peer_loopback_from_extensions(request.extensions());
    if !policy.allows_with_peer(
        request.version(),
        request.uri(),
        request.headers(),
        &live,
        peer_loopback,
    ) {
        return no_store(
            (
                StatusCode::FORBIDDEN,
                Json(json!({"error": "operator_host_rejected"})),
            )
                .into_response(),
        );
    }
    next.run(request).await
}

pub(crate) async fn unmounted_operator_path() -> Response {
    no_store((StatusCode::NOT_FOUND, Json(json!({"error": "not_found"}))).into_response())
}

pub(crate) fn cross_origin(headers: &HeaderMap) -> bool {
    verify_loopback_origin(headers).is_err()
}

pub fn verify_loopback_origin(headers: &HeaderMap) -> Result<(), (StatusCode, &'static str)> {
    verify_loopback_origin_with_https(headers, false)
}

pub fn verify_loopback_origin_with_https(
    headers: &HeaderMap,
    require_https_origin: bool,
) -> Result<(), (StatusCode, &'static str)> {
    let rejected = (StatusCode::FORBIDDEN, "cross-origin action rejected");
    // Fetch Metadata is browser-controlled and distinguishes scheme/port as
    // well as hostname. Same-site is insufficient for a cookie-authenticated
    // admin action (another localhost port is still another origin).
    let mut fetch_sites = headers.get_all("sec-fetch-site").iter();
    if let Some(first) = fetch_sites.next()
        && (fetch_sites.next().is_some() || (first != "same-origin" && first != "none"))
    {
        return Err(rejected);
    }
    let mut origins = headers.get_all(header::ORIGIN).iter();
    if let Some(origin) = origins.next() {
        if origins.next().is_some() {
            return Err(rejected);
        }
        let origin = origin
            .to_str()
            .ok()
            .and_then(|value| reqwest::Url::parse(value).ok())
            .ok_or(rejected)?;
        if !matches!(origin.scheme(), "http" | "https")
            || (require_https_origin && origin.scheme() != "https")
            || !origin.username().is_empty()
            || origin.password().is_some()
            || origin.path() != "/"
            || origin.query().is_some()
            || origin.fragment().is_some()
        {
            return Err(rejected);
        }
        let mut hosts = headers.get_all(header::HOST).iter();
        let host = hosts.next().ok_or(rejected)?;
        if hosts.next().is_some() {
            return Err(rejected);
        }
        let authority = host
            .to_str()
            .ok()
            .filter(|value| !value.contains('@'))
            .and_then(|value| value.parse::<Authority>().ok())
            .ok_or(rejected)?;
        // No X-Forwarded-* header is trusted here. HTTPS is enforced whenever
        // `dashboard.secure_cookies` or the direct TLS listener extension is
        // active; non-browser clients may omit Origin.
        let target = reqwest::Url::parse(&format!("{}://{authority}", origin.scheme()))
            .map_err(|_| rejected)?;
        if target.username() != ""
            || target.password().is_some()
            || origin.host_str() != target.host_str()
            || origin.port_or_known_default() != target.port_or_known_default()
        {
            return Err(rejected);
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct LoginRequest {
    password: String,
}

fn rate_limited_response(retry_after_secs: u64) -> Response {
    let mut response = no_store(
        (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({
                "error": "rate_limited",
                "message": "Too many failed sign-in attempts. Wait before trying again.",
            })),
        )
            .into_response(),
    );
    if let Ok(value) = HeaderValue::from_str(&retry_after_secs.max(1).to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

fn login_busy_response() -> Response {
    let mut response = no_store(
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "error": "busy",
                "message": "The server is checking other passwords right now. Try again in a moment.",
            })),
        )
            .into_response(),
    );
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    response
}

/// Issue an expiring, server-tracked session cookie + per-session `X-MW-CSRF`
/// header for JSON and form clients. Rate-limited per peer IP and globally.
pub async fn post_login(State(state): State<AppState>, request: Request) -> Response {
    let require_https = should_require_https_origin(&state, request.extensions()).await;
    if let Err(error) = verify_loopback_origin_with_https(request.headers(), require_https) {
        return no_store(csrf_refusal(error));
    }
    let peer_ip = peer_ip_from_extensions(request.extensions());
    if let Some(wait_secs) = state
        .operator_login_limiter
        .check_retry_after_for_ip(peer_ip, Instant::now())
    {
        tracing::warn!(
            event = "operator_login_rate_limited",
            retry_after_secs = wait_secs,
            "operator sign-in rate-limited"
        );
        return rate_limited_response(wait_secs);
    }
    let is_form = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|content_type| content_type.to_str().ok())
        .and_then(|content_type| content_type.split(';').next())
        .is_some_and(|content_type| {
            content_type
                .trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        });
    let login = if is_form {
        Form::<LoginRequest>::from_request(request, &state)
            .await
            .map(|Form(login)| login)
            .map_err(|rejection| rejection.status())
    } else {
        Json::<LoginRequest>::from_request(request, &state)
            .await
            .map(|Json(login)| login)
            .map_err(|rejection| rejection.status())
    };
    let login = match login {
        Ok(login) => login,
        Err(status) => {
            return no_store(
                (status, Json(json!({"error": "invalid_login_request"}))).into_response(),
            );
        }
    };

    match state
        .authentication
        .check_current_password(login.password.clone())
        .await
    {
        PasswordCheck::Verified => {}
        PasswordCheck::Busy => {
            tracing::warn!(
                event = "operator_login_busy",
                "operator sign-in verification slots saturated"
            );
            return login_busy_response();
        }
        PasswordCheck::Wrong => {
            state
                .operator_login_limiter
                .record_failure_for_ip(peer_ip, Instant::now());
            tracing::warn!(event = "operator_login_failed", "operator sign-in rejected");
            return no_store(
                (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"error": "invalid_password"})),
                )
                    .into_response(),
            );
        }
    }

    let Some(mut cookie) = state.authentication.login(login.password).await else {
        return login_busy_response();
    };
    let generation = state.authentication.generation();
    let Some(csrf_token) =
        state
            .operator_sessions
            .register_at(&cookie, generation, SystemTime::now())
    else {
        return login_busy_response();
    };
    state.operator_login_limiter.record_success_for_ip(peer_ip);
    if state.config.read().await.dashboard.secure_cookies
        && !cookie
            .split(';')
            .skip(1)
            .any(|part| part.trim().eq_ignore_ascii_case("secure"))
    {
        cookie.push_str("; Secure");
    }

    let mut response = session_success();
    let mut cookie_value = header::HeaderValue::from_str(&cookie)
        .expect("the authentication backend issues a valid cookie");
    cookie_value.set_sensitive(true);
    response
        .headers_mut()
        .insert(header::SET_COOKIE, cookie_value);
    if let Ok(mut csrf_value) = header::HeaderValue::from_str(&csrf_token) {
        csrf_value.set_sensitive(true);
        response.headers_mut().insert(CSRF_HEADER, csrf_value);
    }
    response
}

/// Revoke the active server-side session and expire the client cookie via
/// `POST /admin/logout` (protected by Origin + `X-MW-CSRF`).
pub async fn post_logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    grant: Option<axum::Extension<OperatorAuthGrant>>,
) -> Response {
    let session_id = grant
        .as_ref()
        .and_then(|axum::Extension(grant)| grant.session_id())
        .map(str::to_owned)
        .or_else(|| state.authentication.session_id(&headers));
    state
        .operator_sessions
        .revoke(&headers, session_id.as_deref());
    let mut cookie = "mw_session=; Max-Age=0; HttpOnly; SameSite=Strict; Path=/admin".to_owned();
    if state.config.read().await.dashboard.secure_cookies {
        cookie.push_str("; Secure");
    }
    let mut response = session_success();
    let mut header_value =
        header::HeaderValue::from_str(&cookie).expect("logout cookie header is ASCII");
    header_value.set_sensitive(true);
    response
        .headers_mut()
        .insert(header::SET_COOKIE, header_value);
    response
}

fn session_success() -> Response {
    no_store(Json(json!({"ok": true})).into_response())
}

fn no_store(mut response: Response) -> Response {
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}

#[cfg(test)]
pub(crate) async fn test_login_session(
    state: &AppState,
    password: &str,
) -> Option<(String, String)> {
    let cookie = state.authentication.login(password.to_owned()).await?;
    let generation = state.authentication.generation();
    let csrf = state
        .operator_sessions
        .register_at(&cookie, generation, SystemTime::now())?;
    Some((cookie, csrf))
}

#[cfg(test)]
#[path = "auth_tests.rs"]
mod tests;
