use super::*;
use axum::{
    body::{Body, BodyDataStream, to_bytes},
    http::{Method, Request, header},
    middleware,
    routing::post,
};
use futures::StreamExt;
use mw_core::{
    credentials::{DashboardAuthenticationConfig, SecretReference, hash_password},
    sensitive_file::{private_test_tempdir, write_sensitive_file_sync},
    types::EnforcedOutcome,
};
use tower::ServiceExt;

const LEGACY_LIST: &str = "/admin/json_api/audit";
const LIST: &str = "/admin/api/v1/audit";
const STREAM: &str = "/admin/api/v1/audit/stream";
const LINK: &str = "/admin/audit";
const PASSWORD: &str = "fixture-audit-operator-password";
const ADMIN: &str = "fixture-audit-admin-bearer";
const CLIENT: &str = "fixture-audit-client-key";
const HANG_GUARD: Duration = Duration::from_secs(3);

fn fixture(directory: &std::path::Path, mut config: ModelWardenConfig) -> AppState {
    config.audit.log_dir = directory.join("audit").display().to_string();
    config.logging.folder = directory.join("logs").display().to_string();
    crate::server::config_write_state(Arc::new(RwLock::new(config)), directory.join("config.json"))
}

fn app(state: AppState) -> Router {
    let protected = routes().route_layer(middleware::from_fn_with_state(
        state.clone(),
        crate::operator_api::auth::require_session,
    ));
    Router::new()
        .nest(
            "/admin",
            protected.route("/login", post(crate::operator_api::auth::post_login)),
        )
        .with_state(state)
}

fn row(id: u128, timestamp: &str) -> AuditEvent {
    AuditEvent {
        event_id: Uuid::from_u128(id),
        timestamp: timestamp.into(),
        session_id: "fixture-session-alpha".into(),
        tool_name: "Read".into(),
        final_action: "Allow".into(),
        heuristic_result: "Allow".into(),
        ..AuditEvent::default()
    }
}

async fn call(
    app: &Router,
    method: Method,
    uri: &str,
    headers: &[(&str, &str)],
    body: Body,
) -> Response {
    let mut request = Request::builder().method(method).uri(uri);
    for &(name, value) in headers {
        request = request.header(name, value);
    }
    app.clone()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap()
}

async fn get(app: &Router, uri: &str, headers: &[(&str, &str)]) -> Response {
    call(app, Method::GET, uri, headers, Body::empty()).await
}

async fn read_json(response: Response, status: StatusCode) -> Value {
    assert_eq!(response.status(), status);
    assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
    assert!(response.headers().get(header::LOCATION).is_none());
    let body = to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    serde_json::from_slice(&body).unwrap()
}

fn ids(page: &Value) -> Vec<Uuid> {
    page["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| Uuid::parse_str(event["event_id"].as_str().unwrap()).unwrap())
        .collect()
}

#[tokio::test]
async fn list_keeps_insertion_order_limits_and_route_envelopes() {
    let directory = private_test_tempdir().unwrap();
    let state = fixture(directory.path(), ModelWardenConfig::default_valid());
    for id in 1..=1_002 {
        // Older than all the other timestamps but inserted last.
        let stamp = if id == 1_002 {
            "2026-10-31T23:59:59Z"
        } else {
            "2026-11-01T00:00:00Z"
        };
        state.audit_store.record_event(row(id, stamp));
    }
    let app = app(state);
    for uri in [LEGACY_LIST, LIST] {
        let page = read_json(get(&app, uri, &[]).await, StatusCode::OK).await;
        assert_eq!(page["limit"], DEFAULT_LIST_LIMIT);
        assert_eq!(page["count"], DEFAULT_LIST_LIMIT);
        assert_eq!(ids(&page)[0], Uuid::from_u128(1_002));
        assert_eq!(ids(&page)[99], Uuid::from_u128(903));
        if uri == LIST {
            assert_eq!(page["complete"], true);
        } else {
            assert!(page.get("complete").is_none());
        }
        assert!(page.get("incomplete_reason").is_none());

        let large = read_json(
            get(&app, &format!("{uri}?limit=1001"), &[]).await,
            StatusCode::OK,
        )
        .await;
        assert_eq!(large["limit"], MAX_LIST_LIMIT);
        assert_eq!(large["count"], MAX_LIST_LIMIT);
        assert_eq!(ids(&large).last(), Some(&Uuid::from_u128(3)));
    }

    let zero = read_json(
        get(&app, &format!("{LIST}?limit=0"), &[]).await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        zero,
        json!({"events": [], "count": 0, "limit": 0, "complete": true})
    );
}

#[tokio::test]
async fn since_compares_inclusive_instants_and_utc_dates_on_both_lists() {
    let directory = private_test_tempdir().unwrap();
    let state = fixture(directory.path(), ModelWardenConfig::default_valid());
    for (id, timestamp) in [
        (1, "2026-10-31T23:59:59.999Z"),
        (2, "2026-11-01T00:00:00Z"),
        (3, "2026-11-01T07:00:00.499+00:00"),
        (4, "2026-11-01T07:00:00.5+00:00"),
        (5, "2026-11-01T07:00:00.500Z"),
        (6, "invalid-stored-stamp"),
    ] {
        state.audit_store.record_event(row(id, timestamp));
    }
    let app = app(state);
    for uri in [LEGACY_LIST, LIST] {
        for (bound, expected) in [
            ("2026-11-01T09:00:00.500%2B02:00", &[5_u128, 4][..]),
            ("2026-11-01T07:00:00.5Z", &[5, 4][..]),
            ("2026-11-01", &[5, 4, 3, 2][..]),
        ] {
            let page = read_json(
                get(&app, &format!("{uri}?since={bound}"), &[]).await,
                StatusCode::OK,
            )
            .await;
            let expected: Vec<_> = expected.iter().copied().map(Uuid::from_u128).collect();
            assert_eq!(ids(&page), expected, "{uri}?since={bound}");
        }
        for rejected in ["", "audit-since-rejected-marker", "2026-13-01T00:00:00Z"] {
            let error = read_json(
                get(&app, &format!("{uri}?since={rejected}"), &[]).await,
                StatusCode::BAD_REQUEST,
            )
            .await;
            assert_eq!(
                error,
                json!({"error": "invalid_since", "message": INVALID_SINCE_MESSAGE})
            );
        }
    }
}

#[tokio::test]
async fn protected_routes_use_operator_auth_and_share_redacted_event_details() {
    let directory = private_test_tempdir().unwrap();
    let bearer_path = directory.path().join("operator-bearer");
    write_sensitive_file_sync(&bearer_path, ADMIN.as_bytes()).unwrap();
    let mut config = ModelWardenConfig::default_valid();
    config.api_key = CLIENT.into();
    config.dashboard.authentication = Some(DashboardAuthenticationConfig {
        version: 1,
        password_verifier: hash_password(PASSWORD).unwrap(),
        admin_bearer_ref: SecretReference::File { path: bearer_path },
        legacy_admin_bearer: false,
    });
    let state = fixture(directory.path(), config);
    assert!(state.authentication.is_protected());

    let mut event = row(42, "2026-11-01T07:00:00Z");
    event.tool_name = "Bash".into();
    event.final_action = "Deny (judge)".into();
    event.heuristic_result = "no rule matched".into();
    event.judge_result = Some("deny".into());
    event.judge_model = Some("fixture-judge".into());
    event.judge_latency_ms = Some(900);
    event.judge_reasoning = Some("Writes outside the task scope.".into());
    event.upstream_provider_name = "fixture-upstream secret=provider-marker".into();
    event.upstream_model = "fixture-upstream-model".into();
    event.route_model = "general".into();
    event.tool_args_redacted = json!({"opaque_hint": "newly-hidden-marker", "readable": 17});
    let event_id = event.event_id;
    state.audit_store.record_event(event);

    state.config.write().await.redact_keys = vec!["opaque_hint".into()];
    let path = format!("{LIST}/{event_id}");
    let link = format!("{LINK}?event_id={event_id}");
    let app = app(state);
    let client = format!("Bearer {CLIENT}");
    let admin = format!("Bearer {ADMIN}");
    for uri in [LEGACY_LIST, LIST, STREAM, &path, &link] {
        for headers in [&[][..], &[("authorization", client.as_str())][..]] {
            let denied = read_json(get(&app, uri, headers).await, StatusCode::UNAUTHORIZED).await;
            assert_eq!(
                denied["error"],
                crate::operator_api::auth::SESSION_EXPIRED_CODE
            );
            assert!(!denied.to_string().contains(&event_id.to_string()));
            assert!(!denied.to_string().contains("newly-hidden-marker"));
        }
    }

    let bearer_headers = [("authorization", admin.as_str())];
    let detail = read_json(get(&app, &path, &bearer_headers).await, StatusCode::OK).await;
    let linked = read_json(get(&app, &link, &bearer_headers).await, StatusCode::OK).await;
    assert_eq!(linked, detail);
    let listed = read_json(get(&app, LIST, &bearer_headers).await, StatusCode::OK).await;
    assert_eq!(listed["events"][0], detail);
    assert_eq!(detail["event_id"], event_id.to_string());
    assert_eq!(detail["session_id"], "fixture-session-alpha");
    assert_eq!(detail["route_model"], "general");
    assert_eq!(detail["upstream_model"], "fixture-upstream-model");
    assert_eq!(detail["heuristic_result"], "no rule matched");
    assert_eq!(detail["final_action"], "Deny (judge)");
    assert_eq!(detail["judge_result"], "deny");
    assert_eq!(detail["judge_model"], "fixture-judge");
    assert_eq!(detail["judge_latency_ms"], 900);
    assert_eq!(detail["judge_reasoning"], "Writes outside the task scope.");
    assert_eq!(detail["tool_args_redacted"]["opaque_hint"], "<redacted>");
    assert_eq!(detail["tool_args_redacted"]["readable"], 17);
    assert!(!detail.to_string().contains("provider-marker"));
    assert!(!detail.to_string().contains("newly-hidden-marker"));
    let live = get(&app, STREAM, &bearer_headers).await;
    assert_eq!(live.status(), StatusCode::OK);
    assert_eq!(live.headers()[header::CONTENT_TYPE], "text/event-stream");
    drop(live);

    let login = call(
        &app,
        Method::POST,
        "/admin/login",
        &[("content-type", "application/json")],
        Body::from(json!({"password": PASSWORD}).to_string()),
    )
    .await;
    assert_eq!(login.status(), StatusCode::OK);
    let session = login.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    assert_eq!(
        read_json(
            get(&app, &link, &[("cookie", session)]).await,
            StatusCode::OK,
        )
        .await,
        detail
    );
}

#[tokio::test]
async fn plugin_link_rejects_missing_bad_and_unknown_ids_without_echo() {
    let directory = private_test_tempdir().unwrap();
    let state = fixture(directory.path(), ModelWardenConfig::default_valid());
    let app = app(state);
    for uri in [
        LINK.to_owned(),
        format!("{LINK}?event_id="),
        format!("{LINK}?event_id=invalid-id-marker"),
        format!("{LIST}/invalid-id-marker"),
        format!(
            "{LINK}?event_id={id}&event_id={id}",
            id = Uuid::from_u128(1)
        ),
    ] {
        let error = read_json(get(&app, &uri, &[]).await, StatusCode::BAD_REQUEST).await;
        assert_eq!(
            error,
            json!({"error": "invalid_event_id", "message": "The audit event ID must be a UUID."})
        );
    }
    let unsaved = Uuid::from_u128(9);
    for uri in [
        format!("{LINK}?event_id={unsaved}"),
        format!("{LIST}/{unsaved}"),
    ] {
        let missing = get(&app, &uri, &[]).await;
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        assert!(to_bytes(missing.into_body(), 512).await.unwrap().is_empty());
    }
}

async fn sse_frame(body: &mut BodyDataStream) -> Option<String> {
    tokio::time::timeout(HANG_GUARD, body.next())
        .await
        .expect("audit stream made no progress")
        .map(|bytes| String::from_utf8(bytes.unwrap().to_vec()).unwrap())
}

async fn next_audit(body: &mut BodyDataStream) -> Value {
    let frame = sse_frame(body).await.expect("audit event");
    assert!(
        frame.lines().any(|line| {
            line.strip_prefix("event:")
                .is_some_and(|value| value.trim() == "audit")
        }),
        "{frame}"
    );
    let payload = frame
        .lines()
        .find_map(|line| line.strip_prefix("data:"))
        .expect("JSON audit data");
    serde_json::from_str(payload.trim_start()).unwrap()
}

#[tokio::test]
async fn sse_replays_newest_fifty_oldest_first_and_drains_live_in_arrival_order() {
    let directory = private_test_tempdir().unwrap();
    let state = fixture(directory.path(), ModelWardenConfig::default_valid());
    let store = Arc::clone(&state.audit_store);
    for second in (1..=55).rev() {
        let mut event = row(second, &format!("2026-11-01T07:00:{second:02}Z"));
        if second == 1 {
            event.provider = "outside-replay-window".into();
        }
        store.record_event(event);
    }
    let lifetime = Arc::downgrade(&store);
    let router = app(state);
    let response = get(&router, STREAM, &[]).await;
    let empty_replay = get(
        &router,
        &format!("{STREAM}?provider=outside-replay-window"),
        &[],
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(empty_replay.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "text/event-stream"
    );
    store.record_event(row(56, "2026-11-01T08:00:00Z"));
    store.record_event(row(57, "2026-11-01T06:00:00Z"));

    drop(router);
    drop(store);
    assert!(
        lifetime.upgrade().is_none(),
        "the response retained a producer"
    );
    let mut stream = response.into_body().into_data_stream();
    for id in 6..=57 {
        assert_eq!(
            next_audit(&mut stream).await["event_id"],
            Uuid::from_u128(id).to_string()
        );
    }
    assert_eq!(sse_frame(&mut stream).await, None);
    let mut empty = empty_replay.into_body().into_data_stream();
    assert_eq!(sse_frame(&mut empty).await, None);
}

#[tokio::test]
async fn sse_projects_current_keys_on_queued_history_and_live_rows() {
    let directory = private_test_tempdir().unwrap();
    let state = fixture(directory.path(), ModelWardenConfig::default_valid());
    let store = Arc::clone(&state.audit_store);
    let config = Arc::clone(&state.config);
    let mut old = row(1, "2026-11-01T00:00:00Z");
    old.tool_args_redacted = json!({"opaque_hint": "late-replay-marker", "other": 31});
    let mut pending = row(2, "2026-11-01T00:00:01Z");
    pending.tool_args_redacted = json!({"opaque_hint": "late-live-marker", "other": 32});

    store.record_event(old);
    assert_eq!(
        store.events()[0].tool_args_redacted["opaque_hint"],
        "late-replay-marker"
    );
    let router = app(state);
    let response = get(&router, STREAM, &[]).await;
    assert_eq!(response.status(), StatusCode::OK);
    store.record_event(pending);
    assert_eq!(
        store.events().last().unwrap().tool_args_redacted["opaque_hint"],
        "late-live-marker"
    );
    config.write().await.redact_keys = vec!["opaque_hint".into()];
    drop(router);
    drop(store);

    let mut stream = response.into_body().into_data_stream();
    for other in [31, 32] {
        let value = next_audit(&mut stream).await;
        assert_eq!(
            value["tool_args_redacted"],
            json!({"opaque_hint": "<redacted>", "other": other})
        );
        assert!(!value.to_string().contains("late-replay-marker"));
        assert!(!value.to_string().contains("late-live-marker"));
    }
    assert_eq!(sse_frame(&mut stream).await, None);
}

fn filtered_row(id: u128) -> AuditEvent {
    let mut event = row(id, "2026-11-01T07:03:00Z");
    event.provider = "hook:claude-code".into();
    event.wire_format = "hook".into();
    event.upstream_provider_name = "fixture-provider".into();
    event.model = "fixture-model".into();
    event.route_model = "general".into();
    event.judge_result = Some("ask".into());
    event.final_action = "Ask".into();
    event.enforced_outcome = Some(EnforcedOutcome::BlockedApprovalsOff);
    event
}

#[tokio::test]
async fn sse_applies_existing_intersection_and_ignores_page_options() {
    let directory = private_test_tempdir().unwrap();
    let state = fixture(directory.path(), ModelWardenConfig::default_valid());
    let store = Arc::clone(&state.audit_store);
    for index in 1..=8 {
        let mut event = filtered_row(index);
        match index {
            1 => event.upstream_provider_name = "other-provider".into(),
            2 => event.model = "fixture-model-suffix".into(),
            3 => event.route_model = "other-route".into(),
            4 => event.session_id = "other-session".into(),
            5 => event.timestamp = "2026-11-02T07:03:00Z".into(),
            6 => event.decision_source = "session_offline".into(),
            7 => event.enforced_outcome = None,
            _ => {}
        }
        store.record_event(event);
    }
    let router = app(state);
    let stream_uri = format!(
        "{STREAM}?provider=fixture-provider&source=judge&model=fixture-model&route=general\
        &terminal=s%3Afixture-session-alpha&date=2026-11-01&action=blocked&view=attention\
        &event_id=ignored&group=terminal&limit=0"
    );
    let response = get(&router, &stream_uri, &[]).await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut filtered_live = filtered_row(9);
    filtered_live.enforcement_mode = Some("session:offline".into());
    store.record_event(filtered_live);
    store.record_event(filtered_row(10));
    drop(router);
    drop(store);

    let mut stream = response.into_body().into_data_stream();
    for id in [8, 10] {
        let event = next_audit(&mut stream).await;
        assert_eq!(event["event_id"], Uuid::from_u128(id).to_string());
        assert_eq!(event["final_action"], "Ask");
        assert_eq!(event["enforced_outcome"], "blocked_approvals_off");
    }
    assert_eq!(sse_frame(&mut stream).await, None);
}

#[test]
fn filter_buckets_and_fallbacks_keep_the_legacy_meanings() {
    let mut event = row(1, "2026-11-01T00:00:00Z");
    let base = StreamQuery {
        provider: Some("unknown".into()),
        model: Some("unknown".into()),
        route: Some("unrouted".into()),
        terminal: Some("unknown".into()),
        source: Some("unrecognized".into()),
        date: Some("unparseable-date".into()),
        ..StreamQuery::default()
    };
    assert!(matches_filters(&event, &base));
    let mut query = StreamQuery {
        view: Some("attention".into()),
        ..StreamQuery::default()
    };
    assert!(!matches_filters(&event, &query));
    query.action_type = Some("allowed".into());
    assert!(matches_filters(&event, &query));

    for (heuristic, decision, wanted) in [
        ("aLLoW", None, "all"),
        ("Flag", None, "heuristics"),
        ("Block", None, "heuristics"),
        ("Flag", Some("allow"), "judge"),
        ("Allow", Some("deny"), "judge"),
    ] {
        event.heuristic_result = heuristic.into();
        event.judge_result = decision.map(str::to_owned);
        assert_eq!(source_bucket(&event), wanted);
    }
}

#[tokio::test]
async fn sse_skips_lagged_slots_and_terminates_when_sent_rows_are_drained() {
    let (sender, receiver) = broadcast::channel(2);
    let config = Arc::new(RwLock::new(ModelWardenConfig::default_valid()));
    let response = Sse::new(audit_events(
        Vec::new(),
        receiver,
        config,
        StreamQuery::default(),
    ))
    .into_response();
    for id in 1..=3 {
        sender.send(row(id, "2026-11-01T00:00:00Z")).unwrap();
    }
    drop(sender);

    let mut stream = response.into_body().into_data_stream();
    for id in [2, 3] {
        assert_eq!(
            next_audit(&mut stream).await["event_id"],
            Uuid::from_u128(id).to_string()
        );
    }
    assert_eq!(sse_frame(&mut stream).await, None);
}

#[tokio::test]
async fn sse_keepalive_is_a_comment_and_body_drop_releases_the_receiver() {
    let (sender, receiver) = broadcast::channel(2);
    let config = Arc::new(RwLock::new(ModelWardenConfig::default_valid()));
    let response = Sse::new(audit_events(
        Vec::new(),
        receiver,
        config,
        StreamQuery::default(),
    ))
    .keep_alive(audit_keepalive(Duration::from_millis(5)))
    .into_response();
    let mut stream = response.into_body().into_data_stream();
    assert_eq!(sender.receiver_count(), 1);
    let frame = sse_frame(&mut stream).await.expect("keepalive comment");
    assert!(
        frame.lines().any(|line| {
            line.strip_prefix(':')
                .is_some_and(|comment| comment.trim() == "keepalive")
        }),
        "{frame}"
    );
    assert!(!frame.contains("event:"));
    assert!(!frame.contains("data:"));
    drop(stream);
    assert_eq!(sender.receiver_count(), 0);
    assert!(sender.send(row(1, "2026-11-01T00:00:00Z")).is_err());
}
