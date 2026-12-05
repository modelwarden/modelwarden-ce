//! Headless operator routes over the proxy's existing runtime state.

use axum::{
    Router, middleware,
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
mod step_up_issue;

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
        .route("/admin/logout", get(auth::get_logout))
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
            auth::OperatorHostPolicy::new(effective_listener_host),
            auth::require_operator_host,
        ))
        .with_state(state)
}
