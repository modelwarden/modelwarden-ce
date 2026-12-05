//! Shared catalog response classification and bounded header negotiation.
//! Callers supply their admitted headers and a client that refuses redirects.
use reqwest::{
    Client, Response,
    header::{AUTHORIZATION, HeaderMap, WWW_AUTHENTICATE},
};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatalogAccess {
    Available,
    AuthenticationRequired,
    Blocked,
    Failed,
}

pub fn classify_response(response: &Response) -> CatalogAccess {
    // Cloudflare's documented marker applies even to a 2xx challenge page.
    if response
        .headers()
        .get_all("cf-mitigated")
        .iter()
        .any(|value| {
            value
                .to_str()
                .is_ok_and(|value| value.trim().eq_ignore_ascii_case("challenge"))
        })
    {
        CatalogAccess::Blocked
    } else if matches!(response.status().as_u16(), 401 | 403) {
        CatalogAccess::AuthenticationRequired
    } else if response.status().is_success() {
        CatalogAccess::Available
    } else {
        CatalogAccess::Failed
    }
}

/// A caller may opt in only for format-default static authentication. The
/// initial request must actually use x-api-key alone, and the original endpoint
/// must explicitly ask for Bearer with HTTP401. No challenge solving or OAuth
/// refresh occurs here. Both attempts share the original timeout budget.
pub async fn get_catalog(
    client: &Client,
    url: &str,
    headers: HeaderMap,
    allow_bearer_negotiation: bool,
    timeout: Duration,
) -> Result<Response, reqwest::Error> {
    match get_catalog_checked(
        client,
        url,
        headers,
        allow_bearer_negotiation,
        timeout,
        &|| Ok::<(), std::convert::Infallible>(()),
    )
    .await
    {
        Ok(response) => Ok(response),
        Err(CatalogRequestError::Http(error)) => Err(error),
        Err(CatalogRequestError::Refused(never)) => match never {},
    }
}

/// Caller policy refusal is distinct from an upstream HTTP failure.
#[derive(Debug)]
pub enum CatalogRequestError<E> {
    Refused(E),
    Http(reqwest::Error),
}

/// Check caller admission immediately before each send, including the optional
/// Bearer retry. Body consumption and cancellation remain owned by the caller.
pub async fn get_catalog_checked<E>(
    client: &Client,
    url: &str,
    mut headers: HeaderMap,
    allow_bearer_negotiation: bool,
    timeout: Duration,
    check: &(impl Fn() -> Result<(), E> + Sync + ?Sized),
) -> Result<Response, CatalogRequestError<E>> {
    let started = Instant::now();
    let request = client.get(url).headers(headers.clone()).timeout(timeout);
    check().map_err(CatalogRequestError::Refused)?;
    let response = request.send().await.map_err(CatalogRequestError::Http)?;
    let bearer_challenge = response
        .headers()
        .get_all(WWW_AUTHENTICATE)
        .iter()
        .any(|value| {
            value.to_str().is_ok_and(|value| {
                value
                    .split_ascii_whitespace()
                    .next()
                    .is_some_and(|scheme| scheme.eq_ignore_ascii_case("Bearer"))
            })
        });
    if !allow_bearer_negotiation
        || response.status() != reqwest::StatusCode::UNAUTHORIZED
        || classify_response(&response) != CatalogAccess::AuthenticationRequired
        || !bearer_challenge
        || headers.contains_key(AUTHORIZATION)
    {
        return Ok(response);
    }
    let Some(token) = headers
        .get("x-api-key")
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
    else {
        return Ok(response);
    };
    let remaining = timeout.saturating_sub(started.elapsed());
    if remaining.is_zero() {
        return Ok(response);
    }
    headers.remove("x-api-key");
    let request = client
        .get(url)
        .headers(headers)
        .bearer_auth(token)
        .timeout(remaining);
    check().map_err(CatalogRequestError::Refused)?;
    request.send().await.map_err(CatalogRequestError::Http)
}
