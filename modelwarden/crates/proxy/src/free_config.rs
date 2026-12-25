//! Stateless Free projection and static startup/reload checks.
//!
//! This module contains no licensing runtime or credential-source reads.
//! Startup receives the listener
//! host actually selected by the caller. Reload restrictions compare the
//! already-validated current and candidate configurations.

use mw_core::config::ModelWardenConfig;
use std::collections::BTreeMap;
use std::net::IpAddr;

/// Return the Free runtime projection without resolving credential references.
///
/// Cloning preserves configuration fields and reference metadata; this
/// projection does not read or resolve credential sources. Free keeps its
/// default decision thresholds and the first upstream binding for every route;
/// distinct route keys remain intact.
pub fn effective_config(source: &ModelWardenConfig) -> ModelWardenConfig {
    let mut config = source.clone();
    config.policy_profile = "default".to_owned();
    config.thresholds = ModelWardenConfig::default_valid().thresholds;
    for bindings in config.route.values_mut() {
        if bindings.len() > 1 {
            let keep_index = bindings
                .iter()
                .enumerate()
                .filter(|(_, provider)| provider.enabled)
                .min_by_key(|(index, provider)| (provider.priority, *index))
                .map(|(index, _)| index)
                .unwrap_or(0);
            let kept = bindings.swap_remove(keep_index);
            bindings.clear();
            bindings.push(kept);
        }
    }
    if !config.heuristics_only && config.judge.provider_chain.is_empty() {
        config.heuristics_only = true;
    }
    // CE single-slot BYO judge supports customizable global `judge.system_prompt`
    // and `judge.custom_instructions`; per-slot overrides, self-consistency,
    // smart mode, and managed judge credentials remain commercial Pro/Enterprise.
    config.judge.smart_mode = false;
    for slot in &mut config.judge.provider_chain {
        slot.custom_instructions = None;
        slot.instruction_mode = mw_core::config::JudgeInstructionMode::Append;
    }
    config.judge.self_consistency = false;
    config.judge.self_consistency_retries = 0;
    config.judge.managed = None;
    // Commercial Pro/Enterprise policy & fleet controls stay inert in CE.
    config.allowlist.clear();
    config.denylist.clear();
    config.safe_bash_commands.clear();
    config.trusted_directories.clear();
    config.stage_exclusions = Default::default();
    config.logging.drains.clear();
    config.audit.persist_enabled = false;
    config.wrapper_runtime.mode = mw_core::config::WrapperMode::Loopback;
    config.wrapper_runtime.endpoint.clear();
    config.wrapper_runtime.wrapper_id.clear();
    config.wrapper_runtime.auth_token.clear();
    config.wrapper_runtime.auth_token_ref = None;
    config.wrapper_runtime.tls_ca_path.clear();
    config.wrapper_runtime.peers.clear();
    config.session_replay.persist_enabled = false;
    config.anomaly_detection.enabled = false;
    config.uptime_monitoring.enabled = false;
    config.cron_monitoring.enabled = false;
    // Pro-only DLP egress controls (redaction, PII scanning, tool-result
    // scanning) stay inert in CE; fail-closed Block/Flag stays intact.
    if config.dlp.actions.secrets == mw_core::config::DlpAction::Redact {
        config.dlp.actions.secrets = mw_core::config::DlpAction::Block;
    }
    if config.dlp.actions.prompt_injection == mw_core::config::DlpAction::Redact {
        config.dlp.actions.prompt_injection = mw_core::config::DlpAction::Flag;
    }
    if matches!(
        config.dlp.actions.pii,
        mw_core::config::DlpAction::Redact | mw_core::config::DlpAction::Flag
    ) {
        config.dlp.actions.pii = mw_core::config::DlpAction::Off;
    }
    config.dlp.pii_patterns_extras.clear();
    config.dlp.scan_tool_results = false;
    config.dlp.block_outbound_responses = false;
    // Community Edition supports Email and Webhook notification channels only;
    // Pro-only channel kinds (Slack, Discord, PagerDuty) stay inert.
    config.alerting.notification_channels.retain(|channel| {
        matches!(
            channel.kind,
            mw_core::observability::AlertChannel::Webhook
                | mw_core::observability::AlertChannel::Email
        )
    });
    // Desktop approval cards and remote approval push/Slack bridges require
    // commercial Pro/Enterprise; CE uses local CLI approvals
    // (`mw-proxy approvals list|approve|deny`) plus opt-in buffered holds.
    config.approvals.desktop_notifications = false;
    config.approvals.push_channels.clear();
    config.approvals.slack_signing_secret_ref = None;
    config.approvals.slack_allowed_user_ids.clear();
    // Out-of-process extensions (`pre_tool_evaluate`, `post_tool_result`,
    // `stop_evaluate`, `audit_sink`) run in CE; out-of-band remote approval bridges
    // (`approval_notifier` + signed remote decision callbacks) are Pro/Enterprise-only.
    config
        .extensions
        .hooks
        .retain(|hook| hook.point != mw_core::config::ExtensionPoint::ApprovalNotifier);
    for hook in &mut config.extensions.hooks {
        hook.callback_secret_ref = None;
    }
    // Multi-proxy HA failover, load balancing, and peer sync require a unique
    // paid Professional or Enterprise license on each proxy node (`N` proxies =
    // `N` unique paid licenses). Keep portable `proxy.peer_cluster` blocks
    // schema-valid while stripping runtime peer clustering in Community Edition.
    config.proxy.peer_cluster.enabled = false;
    config.proxy.peer_cluster.peers.clear();
    config.proxy.peer_cluster.sync_topology = mw_core::config::PeerSyncTopology::Off;
    config.proxy.peer_cluster.auto_publish_client_discovery = false;
    config
        .proxy
        .peer_cluster
        .share_approvals_inbound_peers
        .clear();
    config
}

/// Validate the full Core schema and the actual listener selected for startup.
///
/// The saved proxy host can differ from a CLI override, so only
/// actual_listen_host controls the Free loopback check.
pub fn validate_startup(
    config: &ModelWardenConfig,
    actual_listen_host: &str,
) -> Result<(), Vec<String>> {
    let mut errors = match mw_core::config::validate_config(config) {
        Ok(()) => Vec::new(),
        Err(mw_core::config::ConfigError::Validation(errors)) => errors,
        Err(_) => vec!["Configuration cannot be validated".to_owned()],
    };
    if !is_loopback_host(actual_listen_host) {
        errors.push("Free edition accepts only loopback listeners".to_owned());
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Return only the Free-specific live-reload restrictions.
///
/// The caller must run Core validation before preparation/publication and must
/// recheck the same admitted config revision under its shared writer lock.
pub fn reload_errors(current: &ModelWardenConfig, candidate: &ModelWardenConfig) -> Vec<String> {
    let (Ok(before), Ok(after)) = (
        serde_json::to_value(current),
        serde_json::to_value(candidate),
    ) else {
        return vec!["Configuration cannot be validated".to_owned()];
    };

    let mut errors = Vec::new();
    if !is_loopback_host(&candidate.proxy.host) {
        errors.push("Free edition accepts only loopback listeners".to_owned());
    }
    if before.pointer("/thresholds") != after.pointer("/thresholds") {
        errors.push("/thresholds is unavailable in Free edition".to_owned());
    }
    if multi_provider_routes_differ(current, candidate) {
        errors.push("Multi-provider priority routing is unavailable in Free edition".to_owned());
    }
    if current.model_aliases != candidate.model_aliases
        || current.provider_schedules != candidate.provider_schedules
        || binding_time_schedules_differ(current, candidate)
    {
        errors.push(
            "Route aliases and schedules run from config; live authoring is unavailable in Free edition"
                .to_owned(),
        );
    }
    if candidate.alerting.rules != current.alerting.rules
        && !only_builtin_alert_delivery_toggled(current, candidate)
    {
        errors.push("Only builtin alert Email/Webhook delivery may be changed".to_owned());
    }
    errors
}

fn multi_provider_routes_differ(
    current: &ModelWardenConfig,
    candidate: &ModelWardenConfig,
) -> bool {
    fn projection(config: &ModelWardenConfig) -> serde_json::Value {
        let routes = config
            .route
            .iter()
            .filter(|(_, bindings)| bindings.len() > 1)
            .map(|(name, bindings)| {
                (
                    name.clone(),
                    serde_json::to_value(bindings).unwrap_or(serde_json::Value::Null),
                )
            })
            .collect::<serde_json::Map<_, _>>();
        serde_json::Value::Object(routes)
    }
    projection(current) != projection(candidate)
}

fn only_builtin_alert_delivery_toggled(
    current: &ModelWardenConfig,
    candidate: &ModelWardenConfig,
) -> bool {
    use mw_core::observability::{AlertChannel, AlertRule};

    let defaults = mw_core::observability::alerting::default_alert_rules();
    let effective = |config: &ModelWardenConfig| {
        let mut rules: BTreeMap<String, AlertRule> = defaults
            .iter()
            .map(|rule| (rule.id.clone(), rule.clone()))
            .collect();
        for rule in &config.alerting.rules {
            rules.insert(rule.id.clone(), rule.clone());
        }
        rules
    };
    let without_delivery = |rule: &AlertRule| {
        let mut rule = rule.clone();
        rule.channels
            .retain(|channel| !matches!(channel, AlertChannel::Email | AlertChannel::Webhook));
        rule.channels.sort_by_key(|channel| format!("{channel:?}"));
        rule.channels.dedup();
        rule
    };
    let (before, after) = (effective(current), effective(candidate));
    before
        .keys()
        .chain(after.keys())
        .all(|id| match (before.get(id), after.get(id)) {
            (Some(old), Some(new)) if old == new => true,
            (Some(old), Some(new)) => {
                defaults.iter().any(|rule| &rule.id == id)
                    && without_delivery(old) == without_delivery(new)
            }
            _ => false,
        })
}

fn binding_time_schedules_differ(
    current: &ModelWardenConfig,
    candidate: &ModelWardenConfig,
) -> bool {
    let mut route_keys: Vec<&String> = current.route.keys().chain(candidate.route.keys()).collect();
    route_keys.sort();
    route_keys.dedup();
    for key in route_keys {
        let current_bindings = current.route.get(key);
        let candidate_bindings = candidate.route.get(key);
        let binding_count = current_bindings
            .map(Vec::len)
            .unwrap_or(0)
            .max(candidate_bindings.map(Vec::len).unwrap_or(0));
        for index in 0..binding_count {
            let current_schedule = current_bindings
                .and_then(|bindings| bindings.get(index))
                .and_then(|binding| binding.time_schedule.as_ref());
            let candidate_schedule = candidate_bindings
                .and_then(|bindings| bindings.get(index))
                .and_then(|binding| binding.time_schedule.as_ref());
            if current_schedule != candidate_schedule {
                return true;
            }
        }
    }
    false
}

/// Accept only literal loopback IPs and localhost; this does no DNS lookup.
pub fn is_loopback_host(host: &str) -> bool {
    let host = host.trim();
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mw_core::config::heuristics::{PatternTier, UnjudgedFlagAction};
    use mw_core::credentials::SecretReference;
    use mw_core::observability::{AlertChannel, AlertRule};

    fn route_binding(name: &str) -> serde_json::Value {
        serde_json::json!({
            "name": name,
            "endpoint": "https://example.test/v1",
            "api_key": "fixture-not-read",
            "format": "openai",
            "priority": 1
        })
    }

    fn config_with_two_upstreams() -> ModelWardenConfig {
        let mut config = ModelWardenConfig::default_valid();
        config.route = serde_json::from_value(serde_json::json!({
            "route-one": [route_binding("route-one-first"), route_binding("route-one-second")],
            "route-two": [route_binding("route-two-first"), route_binding("route-two-second")]
        }))
        .unwrap();
        config
    }

    fn has_error(errors: &[String], expected: &str) -> bool {
        errors.iter().any(|error| error == expected)
    }

    #[test]
    fn effective_projection_keeps_free_settings_and_reference_metadata() {
        let mut source = config_with_two_upstreams();
        source.heuristics_only = true;
        source
            .heuristics
            .pattern_tiers
            .insert("fixture-pattern".to_owned(), PatternTier::Block);
        source.heuristics.unjudged_flag_action = UnjudgedFlagAction::Ask;
        source.heuristics.incomplete_block_overrides_flag = false;
        source.thresholds.deny_above = 0.99;
        source.blocklist_patterns = vec![serde_json::json!({"pattern": "fixture-block"})];
        source.heuristic_patterns = vec![serde_json::json!({"pattern": "fixture-heuristic"})];
        source.dlp.enabled = true;
        // This checks config-value preservation only; it does not prepare or resolve the reference.
        source.api_key_ref = Some(SecretReference::Environment {
            name: "MW_TEST_PROXY_KEY".to_owned(),
        });
        let heuristics = serde_json::to_value(&source.heuristics).unwrap();
        let dlp = serde_json::to_value(&source.dlp).unwrap();
        let projected = effective_config(&source);
        let defaults = serde_json::to_value(ModelWardenConfig::default_valid().thresholds).unwrap();
        let projected_thresholds = serde_json::to_value(&projected.thresholds).unwrap();
        let routes = serde_json::to_value(&projected.route).unwrap();

        assert_eq!(projected_thresholds, defaults);
        assert_eq!(
            serde_json::to_value(&source.thresholds).unwrap()["deny_above"],
            0.99
        );
        assert_eq!(projected.heuristics_only, source.heuristics_only);
        assert_eq!(
            serde_json::to_value(&projected.heuristics).unwrap(),
            heuristics
        );
        assert_eq!(serde_json::to_value(&projected.dlp).unwrap(), dlp);
        assert_eq!(projected.blocklist_patterns, source.blocklist_patterns);
        assert_eq!(projected.heuristic_patterns, source.heuristic_patterns);
        assert_eq!(projected.api_key_ref, source.api_key_ref);
        assert_eq!(routes.as_object().unwrap().len(), 2);
        assert_eq!(routes["route-one"].as_array().unwrap().len(), 1);
        assert_eq!(routes["route-two"].as_array().unwrap().len(), 1);
        assert_eq!(routes["route-one"][0]["name"], "route-one-first");
        assert_eq!(routes["route-two"][0]["name"], "route-two-first");
    }

    #[test]
    fn empty_judge_chain_falls_back_to_heuristics_and_configured_chain_is_preserved() {
        let mut no_judge = ModelWardenConfig::default_valid();
        no_judge.heuristics_only = false;
        no_judge.judge.provider_chain.clear();
        let projected = effective_config(&no_judge);
        assert!(projected.heuristics_only);
        assert!(projected.judge.provider_chain.is_empty());

        let mut with_judge = no_judge;
        with_judge.judge.provider_chain = serde_json::from_value(serde_json::json!([{
            "model": "fixture-judge",
            "endpoint": "https://example.test/v1",
            "api_key": "fixture-not-read"
        }]))
        .unwrap();
        let projected = effective_config(&with_judge);
        assert!(!projected.heuristics_only);
        assert_eq!(
            projected.judge.provider_chain.len(),
            with_judge.judge.provider_chain.len()
        );
    }

    #[test]
    fn effective_config_preserves_global_system_prompt_and_custom_instructions_while_stripping_per_slot()
     {
        let mut cfg = ModelWardenConfig::default_valid();
        cfg.judge.system_prompt = "Custom CE judge constitution.".into();
        cfg.judge.custom_instructions = "Ask before production deploys.".into();
        cfg.judge.provider_chain = vec![mw_core::config::JudgeProvider {
            model: "fixture-judge".into(),
            endpoint: "https://example.test/v1".into(),
            api_key: "fixture-not-read".into(),
            custom_instructions: Some("Per-slot Pro override".into()),
            instruction_mode: mw_core::config::JudgeInstructionMode::ReplaceGlobal,
            ..Default::default()
        }];

        let projected = effective_config(&cfg);
        assert_eq!(
            projected.judge.system_prompt,
            "Custom CE judge constitution."
        );
        assert_eq!(
            projected.judge.custom_instructions,
            "Ask before production deploys."
        );
        assert!(
            projected.judge.provider_chain[0]
                .custom_instructions
                .is_none()
        );
        assert_eq!(
            projected.judge.provider_chain[0].instruction_mode,
            mw_core::config::JudgeInstructionMode::Append
        );
    }

    #[test]
    fn startup_checks_actual_listener_not_saved_host_and_preserves_core_validation() {
        let mut config = ModelWardenConfig::default_valid();
        config.proxy.host = "0.0.0.0".to_owned();
        assert!(validate_startup(&config, "127.0.0.1").is_ok());

        config.proxy.host = "127.0.0.1".to_owned();
        let listener_errors = validate_startup(&config, "example.test").unwrap_err();
        assert_eq!(
            listener_errors,
            vec!["Free edition accepts only loopback listeners".to_owned()]
        );

        config.thresholds.deny_above = config.thresholds.allow_below;
        let validation_errors = validate_startup(&config, "localhost").unwrap_err();
        assert!(
            validation_errors
                .iter()
                .any(|error| error.contains("deny_above")),
            "{validation_errors:?}"
        );
        assert!(!is_loopback_host("example.test"));
    }

    #[test]
    fn loopback_check_accepts_localhost_and_loopback_addresses_only() {
        assert!(is_loopback_host("localhost"));
        assert!(is_loopback_host("LOCALHOST"));
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("::1"));
        assert!(!is_loopback_host("0.0.0.0"));
        assert!(!is_loopback_host("example.test"));
    }

    #[test]
    fn reload_refuses_nonloopback_saved_host_even_when_core_accepts_it() {
        let current = ModelWardenConfig::default_valid();
        assert!(is_loopback_host(&current.proxy.host));
        assert!(reload_errors(&current, &current).is_empty());

        let mut candidate = current.clone();
        candidate.proxy.host = "0.0.0.0".to_owned();
        // Core accepts proxy.host; the old Free config gate separately rejected it.
        assert!(mw_core::config::validate_config(&candidate).is_ok());

        let expected = vec!["Free edition accepts only loopback listeners".to_owned()];
        assert_eq!(reload_errors(&current, &candidate), expected);
        assert!(!expected.iter().any(|error| error.contains("0.0.0.0")));

        // Old behavior checks the candidate host even when it is unchanged.
        assert_eq!(reload_errors(&candidate, &candidate), expected);
    }

    #[test]
    fn reload_refuses_threshold_alias_and_multi_upstream_edits_but_allows_unchanged_state() {
        let mut saved = ModelWardenConfig::default_valid();
        saved
            .model_aliases
            .insert("stable-alias".to_owned(), "route-one".to_owned());
        assert!(reload_errors(&saved, &saved.clone()).is_empty());

        let mut alias_edit = saved.clone();
        alias_edit
            .model_aliases
            .insert("stable-alias".to_owned(), "route-two".to_owned());
        assert!(has_error(
            &reload_errors(&saved, &alias_edit),
            "Route aliases and schedules run from config; live authoring is unavailable in Free edition"
        ));

        let mut threshold_edit = saved.clone();
        threshold_edit.thresholds.deny_above = 0.91;
        assert!(has_error(
            &reload_errors(&saved, &threshold_edit),
            "/thresholds is unavailable in Free edition"
        ));

        let multi = config_with_two_upstreams();
        assert!(reload_errors(&multi, &multi.clone()).is_empty());
        let mut route_edit = multi.clone();
        let mut routes = serde_json::to_value(&route_edit.route).unwrap();
        routes["route-one"][1]["name"] = serde_json::json!("route-one-changed");
        route_edit.route = serde_json::from_value(routes).unwrap();
        assert!(has_error(
            &reload_errors(&multi, &route_edit),
            "Multi-provider priority routing is unavailable in Free edition"
        ));
    }

    fn toggle_delivery_channel(rule: &mut AlertRule, target: &AlertChannel) {
        if rule.channels.contains(target) {
            rule.channels.retain(|channel| channel != target);
        } else {
            rule.channels.push(*target);
        }
    }

    #[test]
    fn reload_allows_only_builtin_email_webhook_toggles_and_preserves_history_log() {
        let current = ModelWardenConfig::default_valid();
        let defaults = mw_core::observability::alerting::default_alert_rules();
        let base_rule = defaults
            .iter()
            .find(|rule| {
                rule.channels.contains(&AlertChannel::History)
                    && rule.channels.contains(&AlertChannel::Log)
            })
            .expect("a built-in rule has the required History and Log channels")
            .clone();

        for channel in [AlertChannel::Email, AlertChannel::Webhook] {
            let mut rule = base_rule.clone();
            toggle_delivery_channel(&mut rule, &channel);
            assert!(rule.channels.contains(&AlertChannel::History));
            assert!(rule.channels.contains(&AlertChannel::Log));

            let mut candidate = current.clone();
            candidate.alerting.rules = vec![rule];
            assert!(!has_error(
                &reload_errors(&current, &candidate),
                "Only builtin alert Email/Webhook delivery may be changed"
            ));
        }

        for required_channel in [AlertChannel::History, AlertChannel::Log] {
            let mut changed_required_channel = current.clone();
            let mut rule = base_rule.clone();
            toggle_delivery_channel(&mut rule, &AlertChannel::Email);
            rule.channels.retain(|channel| channel != &required_channel);
            changed_required_channel.alerting.rules = vec![rule];
            assert!(has_error(
                &reload_errors(&current, &changed_required_channel),
                "Only builtin alert Email/Webhook delivery may be changed"
            ));
        }

        let mut custom = defaults[0].clone();
        custom.id.push_str("-custom");
        let mut added_custom = current.clone();
        added_custom.alerting.rules = vec![custom];
        assert!(has_error(
            &reload_errors(&current, &added_custom),
            "Only builtin alert Email/Webhook delivery may be changed"
        ));
    }

    #[test]
    fn effective_config_keeps_ce_extensions_and_strips_approval_notifier() {
        use mw_core::config::{
            ExtensionHookConfig, ExtensionOnError, ExtensionPoint, ExtensionTransport,
            StdioWorkerMode,
        };
        use std::collections::BTreeMap;

        let mut cfg = ModelWardenConfig::default_valid();
        cfg.extensions.enabled = true;
        let mk = |name: &str, point: ExtensionPoint, with_cb: bool| ExtensionHookConfig {
            name: name.into(),
            enabled: true,
            point,
            transport: ExtensionTransport::Stdio {
                command: "true".into(),
                args: vec![],
                env_allowlist: vec![],
                env_refs: BTreeMap::new(),
                worker_mode: StdioWorkerMode::PerCall,
                max_concurrency: None,
                max_requests: None,
            },
            timeout_ms: 1500,
            on_error: ExtensionOnError::Deny,
            tool_filter: vec![],
            callback_secret_ref: with_cb.then(|| SecretReference::Environment {
                name: "EXT_CB_SECRET".into(),
            }),
            require_distinct_actor_session: false,
            expires_at: None,
            max_decisions_per_hour: None,
            deny_floored: None,
            allowed_workdirs: vec![],
            denied_paths: vec![],
            denied_target_sessions: vec![],
        };
        cfg.extensions.hooks = vec![
            mk("pre-hook", ExtensionPoint::PreToolEvaluate, true),
            mk("post-hook", ExtensionPoint::PostToolResult, false),
            mk("stop-hook", ExtensionPoint::StopEvaluate, false),
            mk("remote-approvals", ExtensionPoint::ApprovalNotifier, true),
            mk("siem-sink", ExtensionPoint::AuditSink, false),
        ];

        let effective = effective_config(&cfg);
        assert!(effective.extensions.enabled);
        let names: Vec<&str> = effective
            .extensions
            .hooks
            .iter()
            .map(|h| h.name.as_str())
            .collect();
        assert_eq!(
            names,
            vec!["pre-hook", "post-hook", "stop-hook", "siem-sink"]
        );
        assert!(
            effective
                .extensions
                .hooks
                .iter()
                .all(|h| h.callback_secret_ref.is_none()),
            "CE projection strips remote approval callback secrets"
        );
    }

    #[test]
    fn effective_config_keeps_highest_priority_enabled_binding_and_strips_commercial_v030_fields() {
        use mw_core::config::ProviderConfig;

        let mut cfg = ModelWardenConfig::default_valid();
        cfg.route.insert(
            "mixed".to_string(),
            vec![
                ProviderConfig {
                    name: "disabled-primary".to_string(),
                    priority: 1,
                    enabled: false,
                    ..Default::default()
                },
                ProviderConfig {
                    name: "enabled-lower".to_string(),
                    priority: 3,
                    enabled: true,
                    ..Default::default()
                },
                ProviderConfig {
                    name: "enabled-best".to_string(),
                    priority: 2,
                    enabled: true,
                    ..Default::default()
                },
            ],
        );
        cfg.route.insert(
            "tied".to_string(),
            vec![
                ProviderConfig {
                    name: "disabled-zero".to_string(),
                    priority: 1,
                    enabled: false,
                    ..Default::default()
                },
                ProviderConfig {
                    name: "enabled-first-tie".to_string(),
                    priority: 2,
                    enabled: true,
                    ..Default::default()
                },
                ProviderConfig {
                    name: "enabled-second-tie".to_string(),
                    priority: 2,
                    enabled: true,
                    ..Default::default()
                },
            ],
        );
        cfg.route.insert(
            "all-off".to_string(),
            vec![
                ProviderConfig {
                    name: "off-a".to_string(),
                    priority: 1,
                    enabled: false,
                    ..Default::default()
                },
                ProviderConfig {
                    name: "off-b".to_string(),
                    priority: 2,
                    enabled: false,
                    ..Default::default()
                },
            ],
        );
        cfg.dlp.block_outbound_responses = true;
        cfg.dlp.escalate_flag_to_judge = true;
        cfg.approvals.buffered_hold_enabled = true;
        cfg.approvals.buffered_hold_max_secs = 45;
        cfg.approvals.push_channels = vec!["ops-slack".to_string()];
        cfg.approvals.slack_signing_secret_ref = Some(SecretReference::Environment {
            name: "SLACK_SIGNING_SECRET".to_string(),
        });
        cfg.approvals.slack_allowed_user_ids = vec!["U12345".to_string()];

        let effective = effective_config(&cfg);

        let mixed = effective.route.get("mixed").expect("mixed route");
        assert_eq!(mixed.len(), 1);
        assert_eq!(mixed[0].name, "enabled-best");
        assert!(mixed[0].enabled);

        let tied = effective.route.get("tied").expect("tied route");
        assert_eq!(tied.len(), 1);
        assert_eq!(tied[0].name, "enabled-first-tie");
        assert!(tied[0].enabled);

        let all_off = effective.route.get("all-off").expect("all-off route");
        assert_eq!(all_off.len(), 1);
        assert!(!all_off[0].enabled);
        assert!(mw_core::config::all_route_bindings_disabled(all_off));

        assert!(!effective.dlp.block_outbound_responses);
        assert!(effective.dlp.escalate_flag_to_judge);
        assert!(effective.approvals.buffered_hold_enabled);
        assert_eq!(effective.approvals.buffered_hold_max_secs, 45);
        assert!(effective.approvals.push_channels.is_empty());
        assert!(effective.approvals.slack_signing_secret_ref.is_none());
        assert!(effective.approvals.slack_allowed_user_ids.is_empty());
    }

    #[test]
    fn effective_config_strips_peer_cluster_while_validate_config_accepts_portable_blocks() {
        use mw_core::config::{PeerNodeConfig, PeerSyncTopology};

        const SEED: u64 = 0x5045_4552_4345_0401;
        let mut state = SEED;
        let mut next_u64 = || {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };

        let topologies = [
            PeerSyncTopology::Off,
            PeerSyncTopology::Primary,
            PeerSyncTopology::Replica,
            PeerSyncTopology::Bidirectional,
        ];

        for case in 0..64 {
            let mut cfg = ModelWardenConfig::default_valid();
            let peer_count = ((next_u64() % 4) + 1) as usize;
            let topology = topologies[(next_u64() as usize) % topologies.len()];
            let enabled = (next_u64() & 1) == 1 || case == 0;
            let auto_publish = (next_u64() & 1) == 1 || case == 0;
            let creds_scope = (next_u64() & 1) == 1;

            cfg.proxy.peer_cluster.enabled = enabled;
            cfg.proxy.peer_cluster.node_id = Some(format!("ce-portable-node-{case}"));
            cfg.proxy.peer_cluster.sync_topology = topology;
            cfg.proxy.peer_cluster.auto_publish_client_discovery = auto_publish;
            cfg.proxy.peer_cluster.scopes.provider_credentials = creds_scope;
            cfg.proxy.peer_cluster.peers = (0..peer_count)
                .map(|idx| PeerNodeConfig {
                    id: format!("peer-{case}-{idx}"),
                    base_url: format!("https://peer-{idx}.example.test:3758"),
                    priority: ((next_u64() % 3) as u32) + 1,
                    enabled: (next_u64() & 1) == 1 || idx == 0,
                    ca_cert_path: None,
                    client_api_key_file: None,
                    pinned_cert_sha256: Some("a".repeat(64)),
                    share_approvals: false,
                })
                .collect();

            // Portable configs carrying peer_cluster blocks must remain 100% schema-valid.
            assert!(
                mw_core::config::validate_config(&cfg).is_ok(),
                "seed={SEED:#x} case={case}: portable peer_cluster config must pass validate_config"
            );
            assert!(
                validate_startup(&cfg, "127.0.0.1").is_ok(),
                "seed={SEED:#x} case={case}: portable peer_cluster config must pass startup check on loopback"
            );

            // Runtime CE projection must strip every peer_cluster runtime toggle & peer entry.
            let projected = effective_config(&cfg);
            assert!(
                !projected.proxy.peer_cluster.enabled,
                "seed={SEED:#x} case={case}: effective_config must force peer_cluster.enabled = false"
            );
            assert!(
                projected.proxy.peer_cluster.peers.is_empty(),
                "seed={SEED:#x} case={case}: effective_config must clear peer_cluster.peers"
            );
            assert_eq!(
                projected.proxy.peer_cluster.sync_topology,
                PeerSyncTopology::Off,
                "seed={SEED:#x} case={case}: effective_config must force sync_topology = Off"
            );
            assert!(
                !projected.proxy.peer_cluster.auto_publish_client_discovery,
                "seed={SEED:#x} case={case}: effective_config must disable auto_publish_client_discovery"
            );

            // Source portable config remains unmutated.
            assert_eq!(cfg.proxy.peer_cluster.enabled, enabled);
            assert_eq!(cfg.proxy.peer_cluster.peers.len(), peer_count);
            assert_eq!(cfg.proxy.peer_cluster.sync_topology, topology);
            assert_eq!(
                cfg.proxy.peer_cluster.auto_publish_client_discovery,
                auto_publish
            );
        }
    }
}
