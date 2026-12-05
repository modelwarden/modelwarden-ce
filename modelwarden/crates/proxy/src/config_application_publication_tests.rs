use super::{
    prepare,
    tests::{raw_preferences, runtime},
};
use crate::{pipeline::SafetyPipeline, server::AppState};
use mw_core::{
    config::ModelWardenConfig,
    heuristic::{Pattern, PatternType},
    types::{FinalAction, ToolCall},
};
use std::time::Duration;

const MARKER: &str = "allocation-publication-marker";

fn block_marker(config: &mut ModelWardenConfig) {
    config.heuristic_patterns.push(
        serde_json::to_value(Pattern {
            name: MARKER.into(),
            pattern_type: PatternType::ArgRegex {
                cmd: "echo".into(),
                regex: MARKER.into(),
            },
            risk_level: "low".into(),
            description: "Inert command marker for config publication tests".into(),
            enabled: "true".into(),
            allowed_dirs: None,
        })
        .unwrap(),
    );
}

/// The pipeline a request admitted now evaluates with (built from the
/// current template with the shared behavioral detector; there is no global
/// pipeline).
fn admitted_pipeline(state: &AppState) -> SafetyPipeline {
    state
        .pipeline_templates
        .current()
        .request_pipeline(
            state.behavioral.snapshot(),
            crate::pipeline::capacity::CapacityPolicy::fail_fast(),
        )
        .with_judge_concurrency(state.judge_concurrency.clone())
}

async fn evaluate(pipeline: &mut SafetyPipeline, config: &ModelWardenConfig) -> FinalAction {
    pipeline
        .evaluate(
            "00000000-0000-0000-0000-000000000019",
            "allocation-publication",
            &ToolCall {
                provider: "fixture".into(),
                call_id: "publication-call".into(),
                name: "bash".into(),
                arguments: serde_json::json!({"command": format!("echo {MARKER}")}),
                index: None,
            },
            config,
        )
        .await
        .final_action
}

async fn initialize(state: &AppState, raw: &ModelWardenConfig) {
    let prepared = state
        .allocations_runtime
        .prepare_config(raw.allocations.clone(), chrono::Utc::now())
        .await
        .unwrap();
    state.allocations_runtime.commit_config(prepared).unwrap();
}

/// A settings publication pairs config and engine atomically: a request
/// admitted before it keeps evaluating with its admitted pair, the publication
/// never waits for that evaluation, and a request admitted after it sees
/// the new config with the new engine.
#[tokio::test]
async fn settings_publication_pairs_config_and_engine_for_every_admission() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let path = directory.path().join("config.json");
    let mut raw = raw_preferences();
    raw.allocations.enabled = true;
    raw.heuristics_only = true;
    raw.audit.log_dir = directory.path().join("audit").display().to_string();
    raw.logging.folder = directory.path().join("logs").display().to_string();
    let state = runtime(&path, &raw);
    initialize(&state, &raw).await;
    // An evaluation admitted before the publication, still in flight.
    let old_config = state.config.read().await.clone();
    let mut old_pipeline = admitted_pipeline(&state);

    let mut next = raw.clone();
    block_marker(&mut next);
    let writer = state.config_write_lock.clone().lock_owned().await;
    let plan = prepare(&state, &raw, next, Default::default())
        .await
        .unwrap();
    let effective = tokio::time::timeout(Duration::from_secs(5), async move {
        let _writer = writer;
        plan.commit().await.unwrap()
    })
    .await
    .expect("a publication never waits for an evaluation in flight");
    assert!(
        effective
            .heuristic_patterns
            .iter()
            .any(|pattern| pattern["name"] == MARKER)
    );
    // The earlier admission keeps its original config and engine together.
    assert!(
        !old_config
            .heuristic_patterns
            .iter()
            .any(|pattern| pattern["name"] == MARKER)
    );
    assert_eq!(
        evaluate(&mut old_pipeline, &old_config).await,
        FinalAction::Allow
    );
    let _permit = state.allocations_runtime.begin_evaluation().await.unwrap();
    let current = state.config.read().await.clone();
    assert!(matches!(
        evaluate(&mut admitted_pipeline(&state), &current).await,
        FinalAction::Deny(_)
    ));
}

#[tokio::test]
async fn free_route_projection_remains_atomic_with_an_admitted_allocation_evaluation() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let path = directory.path().join("config.json");
    let mut raw = raw_preferences();
    raw.allocations.enabled = true;
    raw.heuristics_only = true;
    raw.audit.log_dir = directory.path().join("audit").display().to_string();
    raw.logging.folder = directory.path().join("logs").display().to_string();
    let state = runtime(&path, &raw);
    initialize(&state, &raw).await;
    let old_config = state.config.read().await.clone();
    let mut old_pipeline = admitted_pipeline(&state);
    let old_permit = state.allocations_runtime.begin_evaluation().await.unwrap();
    let mut next = raw.clone();
    assert_eq!(next.route["route"].len(), 2);
    block_marker(&mut next);
    let writer = state.config_write_lock.clone().lock_owned().await;
    let effective = tokio::time::timeout(Duration::from_secs(5), async {
        let _writer = writer;
        prepare(&state, &raw, next, Default::default())
            .await
            .unwrap()
            .commit()
            .await
            .unwrap()
    })
    .await
    .expect("an unrelated allocation configuration does not wait for admitted evaluations");
    drop(old_permit);
    assert_eq!(effective.route["route"].len(), 1);
    assert_eq!(
        evaluate(&mut old_pipeline, &old_config).await,
        FinalAction::Allow
    );
    let _permit = state.allocations_runtime.begin_evaluation().await.unwrap();
    let current = state.config.read().await.clone();
    assert_eq!(current.route["route"].len(), 1);
    assert!(
        current
            .heuristic_patterns
            .iter()
            .any(|pattern| pattern["name"] == MARKER)
    );
    assert!(matches!(
        evaluate(&mut admitted_pipeline(&state), &current).await,
        FinalAction::Deny(_)
    ));
}

#[tokio::test]
async fn metadata_publication_does_not_wait_for_an_unchanged_pipeline_engine() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let path = directory.path().join("config.json");
    let mut raw = raw_preferences();
    raw.audit.log_dir = directory.path().join("audit").display().to_string();
    raw.logging.folder = directory.path().join("logs").display().to_string();
    let state = runtime(&path, &raw);

    let template = state.pipeline_templates.current();
    let held_pipeline = admitted_pipeline(&state);
    let mut next = raw.clone();
    next.version = "metadata-only-publication".into();
    let _writer = state.config_write_lock.clone().lock_owned().await;
    let plan = prepare(&state, &raw, next, Default::default())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_millis(250), plan.commit())
        .await
        .expect("metadata publication must not wait behind an in-flight Judge engine")
        .unwrap();
    drop(held_pipeline);
    assert_eq!(
        state.config.read().await.version,
        "metadata-only-publication"
    );
    // An unchanged engine keeps its template (breaker, chain and budget).
    assert!(std::sync::Arc::ptr_eq(
        &template,
        &state.pipeline_templates.current()
    ));
}

#[tokio::test]
async fn route_metadata_is_current_before_late_observers_finish() {
    use crate::route::{SingleRouteResolution, resolve_single_route};
    use mw_core::{config::ModelLimitConfig, types::ContextWindowSource};
    use std::sync::{Arc, atomic::Ordering};
    use tokio::sync::Barrier;

    const ALIAS: &str = "publication-alias";
    const MODEL: &str = "publication-fixture-model";
    const NEXT_ENDPOINT: &str = "http://127.0.0.1:1/next/v1";

    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let path = directory.path().join("config.json");
    let mut raw = raw_preferences();
    raw.route.get_mut("route").unwrap().truncate(1);
    let model = raw.provider_models.get_mut("primary").unwrap();
    model.model = MODEL.into();
    model.context_window = None;
    raw.model_aliases.insert(ALIAS.into(), "route".into());
    raw.timezone = Some("UTC".into());
    raw.cache.route_ttl_sec = 60;
    raw.cache.provider_ttl_sec = 60;
    raw.proxy.persist_discovered_facts = false;
    raw.proxy.models_dev_context_gate = false;
    raw.audit.log_dir = directory.path().join("audit").display().to_string();
    raw.logging.folder = directory.path().join("logs").display().to_string();

    let state = runtime(&path, &raw);
    state.model_discovered_limits.write().unwrap().insert(
        MODEL.into(),
        ModelLimitConfig {
            context: 4096,
            ..Default::default()
        },
    );
    let SingleRouteResolution::Admitted(old) = resolve_single_route(&state, ALIAS).await else {
        panic!("the old alias must resolve");
    };
    assert_eq!(old.entry().context_window, Some(4096));
    assert_eq!(
        old.entry().context_window_source,
        Some(ContextWindowSource::ModelDiscovery)
    );
    assert!(!state.route_cache.read().await.is_empty());
    assert!(!state.provider_cache.read().await.is_empty());
    assert_eq!(
        state.compiled_schedules.read().unwrap().timezone.name(),
        "UTC"
    );
    // Seed stale derived rows without changing the admitted alias or schedules.
    state
        .effective_model_aliases
        .write()
        .unwrap()
        .insert("stale-alias".into(), "route".into());
    let mut selected_config = state.config.read().await.clone();
    selected_config
        .provider_models
        .get_mut("primary")
        .unwrap()
        .context_window = old.entry().context_window;
    let mut declaration_seeds =
        crate::model_discovery::seed_limits_from_declarations(&selected_config);
    let stale_limit = declaration_seeds
        .remove("route")
        .expect("the selected binding seeds a real discovery limit");
    state
        .discovery
        .limits
        .write()
        .unwrap()
        .insert("stale-route".into(), stale_limit);

    let mut next = raw.clone();
    next.timezone = Some("Asia/Tokyo".into());
    next.provider_accounts
        .get_mut("account")
        .unwrap()
        .transports
        .get_mut("chat")
        .unwrap()
        .endpoint = NEXT_ENDPOINT.into();
    let revision = state.config_version.load(Ordering::Relaxed);
    let writer = state.config_write_lock.clone().lock_owned().await;
    let plan = prepare(&state, &raw, next, Default::default())
        .await
        .unwrap();
    let barrier = Arc::new(Barrier::new(2));
    let publish = super::BEFORE_CONFIG_OBSERVERS.scope(Arc::clone(&barrier), async move {
        let _writer = writer;
        plan.commit().await.unwrap();
    });
    let read = async {
        barrier.wait().await;
        {
            let config = state.config.read().await;
            assert_eq!(
                config.provider_accounts["account"].transports["chat"].endpoint,
                NEXT_ENDPOINT
            );
            assert_eq!(state.config_version.load(Ordering::Relaxed), revision);
            assert_eq!(
                state.compiled_schedules.read().unwrap().timezone.name(),
                "Asia/Tokyo"
            );
            assert_eq!(
                *state.effective_model_aliases.read().unwrap(),
                config.effective_model_aliases()
            );
            assert!(state.route_cache.read().await.is_empty());
            assert!(state.provider_cache.read().await.is_empty());
            assert!(state.model_discovered_limits.read().unwrap().is_empty());
            let discovery = state
                .discovery
                .current(&config, &state.provider_credentials);
            assert!(!discovery.limits.contains_key("stale-route"));
        }

        let SingleRouteResolution::Admitted(new) = resolve_single_route(&state, ALIAS).await else {
            panic!("the admitted alias must still resolve before observers finish");
        };
        assert_eq!(new.entry().endpoint, NEXT_ENDPOINT);
        assert_eq!(new.entry().context_window, None);
        assert_eq!(new.entry().context_window_source, None);
        barrier.wait().await;
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(publish, read)
    })
    .await
    .expect("config and route state must be readable while late observers are paused");
    assert_eq!(state.config_version.load(Ordering::Relaxed), revision + 1);
}

#[tokio::test]
async fn webhook_credential_reload_does_not_wait_for_an_unchanged_pipeline_engine() {
    use crate::config_publication::ConfigPrepareOptions;
    use mw_core::{credentials::SecretReference, sensitive_file::write_sensitive_file_async};
    use std::sync::Arc;

    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let path = directory.path().join("config.json");
    let source = directory.path().join("webhook-header");
    write_sensitive_file_async(&source, b"Bearer webhook-A")
        .await
        .unwrap();
    let reference = SecretReference::File {
        path: source.clone(),
    };
    let mut raw = raw_preferences();
    raw.allocations.enabled = false;
    raw.logging.folder = directory.path().join("logs").display().to_string();
    raw.audit.log_dir = directory.path().join("audit").display().to_string();
    raw.alerting.notification_channels = vec![
        serde_json::from_value(serde_json::json!({
            "name": "fixture",
            "kind": "Webhook",
            "endpoint": "http://127.0.0.1:9/no-receiver",
            "credential_refs": {
                "headers": {"Authorization": reference.clone()}
            }
        }))
        .unwrap(),
    ];
    let state = runtime(&path, &raw);
    let credentials = state.notification_credentials.snapshot();
    credentials.ensure_ready().unwrap();
    let loaded =
        |snapshot: &Arc<mw_core::notification_credentials::PreparedNotificationCredentials>| {
            snapshot
                .source_for_channel(&raw.alerting.notification_channels[0], &reference)
                .unwrap()
                .expose()
                .to_owned()
        };
    assert_eq!(loaded(&credentials), "Bearer webhook-A");

    let previous = state.config.read().await.clone();
    assert!(!super::pipeline_engine_changed(
        &previous,
        &crate::free_config::effective_config(&raw)
    ));
    write_sensitive_file_async(&source, b"Bearer webhook-B")
        .await
        .unwrap();

    let old_pipeline = admitted_pipeline(&state);
    let template = state.pipeline_templates.current();
    let engine = old_pipeline.shared_heuristic_engine().clone();
    // The caller retains the shared writer guard across preparation and commit.
    let writer = state.config_write_lock.clone().lock_owned().await;
    let prepared = tokio::time::timeout(
        Duration::from_secs(5),
        prepare(
            &state,
            &raw,
            raw.clone(),
            ConfigPrepareOptions {
                reload_notification_channel: Some("fixture".into()),
                notification_reload_reference: Some(reference.clone()),
                ..Default::default()
            },
        ),
    )
    .await
    .expect("notification source preparation finishes while the unchanged pipeline is held")
    .unwrap();
    assert!(Arc::ptr_eq(
        &credentials,
        &state.notification_credentials.snapshot()
    ));
    let effective = tokio::time::timeout(Duration::from_secs(5), prepared.commit())
        .await
        .expect("notification reload publishes while the unchanged pipeline is still held")
        .unwrap();
    let current = state.notification_credentials.snapshot();
    assert_eq!(loaded(&current), "Bearer webhook-B");
    assert_eq!(loaded(&credentials), "Bearer webhook-A");
    assert!(!Arc::ptr_eq(&credentials, &current));
    assert_eq!(
        serde_json::to_value(&effective).unwrap(),
        serde_json::to_value(&previous).unwrap()
    );
    assert_eq!(
        serde_json::to_value(&*state.config.read().await).unwrap(),
        serde_json::to_value(&previous).unwrap()
    );
    drop(old_pipeline);
    assert!(Arc::ptr_eq(&template, &state.pipeline_templates.current()));
    assert!(Arc::ptr_eq(
        &engine,
        admitted_pipeline(&state).shared_heuristic_engine()
    ));
    drop(writer);
}

#[tokio::test]
async fn publication_rebinds_behavioral_history_after_parent_enable_switches() {
    use std::sync::Arc;

    for disable_proxy in [true, false] {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let mut raw = ModelWardenConfig::default_valid();
        raw.heuristics_only = true;
        raw.audit.log_dir = directory.path().join("audit").display().to_string();
        raw.logging.folder = directory.path().join("logs").display().to_string();
        raw.loop_prevention.behavioral.enabled = true;
        let state = runtime(&directory.path().join("config.json"), &raw);
        let original = state.behavioral.snapshot().unwrap();
        let mut disabled = raw.clone();
        if disable_proxy {
            disabled.enabled = false;
        } else {
            disabled.loop_prevention.enabled = false;
        }
        let _writer = state.config_write_lock.clone().lock_owned().await;
        let effective = prepare(&state, &raw, disabled.clone(), Default::default())
            .await
            .unwrap()
            .commit()
            .await
            .unwrap();
        assert!(state.behavioral.snapshot().is_none());
        assert!(
            admitted_pipeline(&state)
                .behavioral_handle_for(&effective)
                .is_none()
        );
        let effective = prepare(&state, &disabled, raw, Default::default())
            .await
            .unwrap()
            .commit()
            .await
            .unwrap();
        let current = state.behavioral.snapshot().unwrap();
        let attached = admitted_pipeline(&state)
            .behavioral_handle_for(&effective)
            .unwrap();
        assert!(!Arc::ptr_eq(&original, &current));
        assert!(Arc::ptr_eq(&current, &attached));
    }
}
