//! Headless operator routes over the proxy's existing runtime state.

use axum::{
    Router,
    http::{HeaderName, HeaderValue, header},
    middleware,
    response::Response,
    routing::{any, get, post},
};

use crate::server::AppState;

mod allocations;
mod audit;
pub(crate) mod auth;
mod errors;
mod kill_switch;
mod providers;
pub(crate) mod session_modes;
pub(crate) mod session_stops;
pub(crate) mod sessions;
mod step_up_issue;

const OPERATOR_CSP: &str =
    "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

async fn security_headers_middleware(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers
        .entry(header::X_CONTENT_TYPE_OPTIONS)
        .or_insert(HeaderValue::from_static("nosniff"));
    headers
        .entry(header::X_FRAME_OPTIONS)
        .or_insert(HeaderValue::from_static("DENY"));
    headers
        .entry(header::REFERRER_POLICY)
        .or_insert(HeaderValue::from_static("no-referrer"));
    headers
        .entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    headers
        .entry(HeaderName::from_static("content-security-policy"))
        .or_insert(HeaderValue::from_static(OPERATOR_CSP));
    response
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn router(state: AppState, effective_listener_host: &str) -> Router {
    router_with_retained_routes(state, effective_listener_host, Router::new())
}

pub(crate) fn router_with_retained_routes(
    state: AppState,
    effective_listener_host: &str,
    retained_routes: Router<AppState>,
) -> Router {
    let protected = Router::new()
        .merge(retained_routes)
        .nest("/admin", audit::routes().merge(allocations::routes()))
        .merge(session_modes::routes(&state))
        .merge(session_stops::routes(&state))
        .route("/admin/json_api/killswitch", post(kill_switch::post_toggle))
        .route(
            "/admin/json_api/killswitch/status",
            get(kill_switch::get_status),
        )
        .route("/admin/logout", post(auth::post_logout))
        .route("/admin/json_api/step-up", post(step_up_issue::post_step_up))
        .route("/admin/api/v1/errors", get(errors::list_errors))
        .route(
            "/admin/api/v1/errors/{group_id}",
            get(errors::get_error_group),
        )
        .route("/admin/api/v1/providers", get(providers::get_status))
        .route("/admin/api/v1/providers/health", get(providers::get_health))
        .route(
            "/admin/api/v1/providers/health/refresh",
            post(providers::post_refresh),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_session,
        ));

    // Login validates Origin before parsing the body.
    let login = Router::<AppState>::new().route("/admin/login", post(auth::post_login));

    protected
        .merge(login)
        .route("/admin", any(auth::unmounted_operator_path))
        .route("/admin/", any(auth::unmounted_operator_path))
        .route("/admin/{*unmounted}", any(auth::unmounted_operator_path))
        .route_layer(middleware::from_fn_with_state(
            auth::OperatorHostPolicy::new(effective_listener_host)
                .with_config(state.config.clone()),
            auth::require_operator_host,
        ))
        .route_layer(middleware::map_response(security_headers_middleware))
        .with_state(state)
}
