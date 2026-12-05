//! Request authentication and the headless operator session protocol.

use std::net::{IpAddr, Ipv6Addr};

use crate::{
    operator_auth::{AuthVia, OperatorAuthGrant},
    server::AppState,
};
use axum::{
    Form, Json,
    extract::{FromRequest, Request, State},
    http::{HeaderMap, Method, StatusCode, header, uri::Authority},
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::json;

/// The validated session identifier in authenticated request extensions.
#[derive(Clone)]
#[allow(dead_code)]
pub struct SessionId(pub String);

tokio::task_local! {
    /// Scope the original grant to the admitted handler future. A detached
    /// mutation must finish admission under the writer before it transfers
    /// ownership, or explicitly carry that grant into the new task.
    static ADMITTED_AUTH: OperatorAuthGrant;
}

/// Apply the existing operator authentication and Origin guard to each
/// protected route. The login endpoint runs outside this layer.
pub async fn require_session(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    let headers = request.headers();
    let mutating = !matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS
    );
    if mutating && let Err(error) = verify_loopback_origin(headers) {
        return csrf_refusal(error);
    }
    let Some(grant) = state.authentication.authenticate(headers) else {
        return unauthenticated_response();
    };
    // The client-key fallback reads only; so does an API with no credential
    // configured at all (finding 3), whatever the caller presents.
    if mutating && grant.is_read_only() {
        return AuthenticationRequired::ClientKeyFallback.into_response();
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
    (
        status,
        Json(json!({"error": "csrf_rejected", "message": message})),
    )
        .into_response()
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
    // Every mutation handler admits here, so a direct handler call with a
    // read-only grant (the fallback, or no credential at all: finding 3) is
    // refused too, the configuration write that would set a first password
    // included.
    if grant.is_read_only() {
        return Err(AuthenticationRequired::ClientKeyFallback);
    }
    Ok(grant)
}

/// The listener's effective host is fixed at assembly. Request metadata
/// cannot extend this allowlist.
#[derive(Clone)]
pub(crate) struct OperatorHostPolicy {
    listener: Option<OperatorHost>,
}

#[derive(Clone, PartialEq, Eq)]
enum OperatorHost {
    Address(IpAddr),
    Name(String),
}

impl OperatorHost {
    fn parse(value: &str) -> Option<Self> {
        if let Some(bracketed) = value.strip_prefix('[') {
            let address = bracketed.strip_suffix(']')?.parse::<Ipv6Addr>().ok()?;
            return Some(Self::Address(IpAddr::V6(address)));
        }
        if let Ok(address) = value.parse::<IpAddr>() {
            return Some(Self::Address(address));
        }
        let name = value.strip_suffix('.').unwrap_or(value);
        if name.len() > 253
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

impl OperatorHostPolicy {
    pub(crate) fn new(effective_listener_host: &str) -> Self {
        Self {
            listener: OperatorHost::parse(effective_listener_host),
        }
    }

    fn allows(&self, headers: &HeaderMap) -> bool {
        let values = headers.get_all(header::HOST);
        let mut values = values.iter();
        let Some(value) = values.next().and_then(|value| value.to_str().ok()) else {
            return false;
        };
        if values.next().is_some() || value.contains('@') {
            return false;
        }
        let Ok(authority) = value.parse::<Authority>() else {
            return false;
        };
        let host = authority.host();
        if (host.contains(':') && !host.starts_with('['))
            || (authority.as_str().len() != host.len() && authority.port_u16().is_none())
        {
            return false;
        }
        OperatorHost::parse(host)
            .is_some_and(|host| host.is_loopback() || self.listener.as_ref() == Some(&host))
    }
}

pub(crate) async fn require_operator_host(
    State(policy): State<OperatorHostPolicy>,
    request: Request,
    next: Next,
) -> Response {
    if !policy.allows(request.headers()) {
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
    let rejected = (StatusCode::FORBIDDEN, "cross-origin action rejected");
    // Fetch Metadata is browser-controlled and distinguishes scheme/port as
    // well as hostname. Same-site is insufficient for a cookie-authenticated
    // admin action (another localhost port is still another origin).
    if headers
        .get("sec-fetch-site")
        .is_some_and(|value| value != "same-origin" && value != "none")
    {
        return Err(rejected);
    }
    if let Some(origin) = headers.get(axum::http::header::ORIGIN) {
        let origin = origin
            .to_str()
            .ok()
            .and_then(|value| reqwest::Url::parse(value).ok())
            .ok_or(rejected)?;
        if !matches!(origin.scheme(), "http" | "https")
            || !origin.username().is_empty()
            || origin.password().is_some()
            || origin.path() != "/"
            || origin.query().is_some()
            || origin.fragment().is_some()
        {
            return Err(rejected);
        }
        let authority = headers
            .get(axum::http::header::HOST)
            .and_then(|v| v.to_str().ok())
            .and_then(|value| value.parse::<axum::http::uri::Authority>().ok())
            .ok_or(rejected)?;
        // No X-Forwarded-* header is trusted here. HTTPS is supported for
        // TLS-terminated dashboards; browser Fetch Metadata above enforces
        // its scheme boundary. Non-browser clients may omit Origin.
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

/// Issue the same session cookie for JSON clients and existing form clients.
/// Login always returns data and ignores any legacy page destination.
pub async fn post_login(State(state): State<AppState>, request: Request) -> Response {
    if let Err(error) = verify_loopback_origin(request.headers()) {
        return no_store(csrf_refusal(error));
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
    let Some(cookie) = state.authentication.login(login.password).await else {
        return no_store(
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "invalid_password"})),
            )
                .into_response(),
        );
    };

    let mut response = session_success();
    let mut cookie = header::HeaderValue::from_str(&cookie)
        .expect("the authentication backend issues a valid cookie");
    cookie.set_sensitive(true);
    response.headers_mut().insert(header::SET_COOKIE, cookie);
    response
}

/// Expire the client cookie through the protected legacy GET route.
pub async fn get_logout() -> Response {
    let mut response = session_success();
    response.headers_mut().insert(
        header::SET_COOKIE,
        header::HeaderValue::from_static("mw_session=; Max-Age=0; Path=/admin"),
    );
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
#[path = "auth_tests.rs"]
mod tests;
