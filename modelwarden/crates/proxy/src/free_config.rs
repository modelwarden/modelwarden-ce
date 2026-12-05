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
    config.thresholds = ModelWardenConfig::default_valid().thresholds;
    for bindings in config.route.values_mut() {
        bindings.truncate(1);
    }
    if !config.heuristics_only && config.judge.provider_chain.is_empty() {
        config.heuristics_only = true;
    }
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
}
