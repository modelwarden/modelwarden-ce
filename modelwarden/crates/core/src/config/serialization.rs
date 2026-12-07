use std::collections::{BTreeMap, HashMap};

use serde::{Serialize, Serializer};

/// Serialize a [`HashMap`] with deterministic, ascending key order.
///
/// Config values remain hash maps in memory, but their persisted JSON must not
/// change layout merely because a config was reloaded into a newly seeded map.
pub(super) fn serialize_hashmap_sorted<S, K, V>(
    value: &HashMap<K, V>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
    K: Ord + Serialize,
    V: Serialize,
{
    value
        .iter()
        .collect::<BTreeMap<_, _>>()
        .serialize(serializer)
}

#[cfg(test)]
mod tests {
    use super::super::{
        BuiltinOverride, EnforcementLevel, LogDrainConfig, LogDrainKind, ModelLimitConfig,
        ModelWardenConfig, NotificationChannelConfig, PathPolicyOverride, ProviderConfig,
    };
    use crate::observability::AlertChannel;
    use std::collections::HashMap;

    const ASCENDING_SUFFIXES: [&str; 4] = ["a", "b", "m", "z"];
    const REVERSE_SUFFIXES: [&str; 4] = ["z", "m", "b", "a"];

    fn populated_config(suffixes: &[&str]) -> ModelWardenConfig {
        let mut config = ModelWardenConfig::default_valid();
        let mut drain_headers = HashMap::new();
        let mut alert_headers = HashMap::new();

        for suffix in suffixes {
            config
                .route
                .insert(format!("route_key_{suffix}"), Vec::new());
            config.model_limits.insert(
                format!("limit_key_{suffix}"),
                ModelLimitConfig {
                    context: 1,
                    output: 1,
                    ..ModelLimitConfig::default()
                },
            );
            config.builtin_overrides.insert(
                format!("builtin_key_{suffix}"),
                BuiltinOverride {
                    enabled: "true".into(),
                    allowed_dirs: Vec::new(),
                },
            );
            config
                .tool_categories
                .insert(format!("category_key_{suffix}"), "test".into());
            config.path_policy.overrides.insert(
                format!("path_key_{suffix}"),
                PathPolicyOverride {
                    enforcement: EnforcementLevel::Deny,
                    min_tool_tier: None,
                    require_judge: None,
                },
            );
            config
                .policy_exemptions
                .exemptions
                .insert(format!("exemption_key_{suffix}"), vec!["test".into()]);
            config
                .danger_tiers
                .tool_tiers
                .insert(format!("tool_tier_key_{suffix}"), 1);
            config
                .danger_tiers
                .endpoint_minimum_tier
                .insert(format!("endpoint_tier_key_{suffix}"), 1);
            drain_headers.insert(format!("drain_header_key_{suffix}"), "value".into());
            alert_headers.insert(format!("alert_header_key_{suffix}"), "value".into());
        }

        config.route.insert(
            "route_key_a".into(),
            vec![
                ProviderConfig {
                    name: "priority-20".into(),
                    priority: 20,
                    ..ProviderConfig::default()
                },
                ProviderConfig {
                    name: "priority-10".into(),
                    priority: 10,
                    ..ProviderConfig::default()
                },
            ],
        );
        config.logging.drains.push(LogDrainConfig {
            credential_refs: Default::default(),
            enabled: true,
            name: "deterministic-test-drain".into(),
            kind: LogDrainKind::Http,
            path: String::new(),
            endpoint: "https://example.invalid/drain".into(),
            headers: drain_headers,
            timeout_ms: 2_000,
            max_payload_bytes: 262_144,
            include_terminal_identity: false,
        });
        config
            .alerting
            .notification_channels
            .push(NotificationChannelConfig {
                name: "deterministic-test-alert".into(),
                kind: AlertChannel::Webhook,
                enabled: true,
                endpoint: "https://example.invalid/alert".into(),
                headers: alert_headers,
                timeout_ms: 5_000,
                smtp_port: None,
                smtp_tls_mode: None,
                smtp_username: None,
                smtp_password: None,
                smtp_from: None,
                smtp_to: None,
                routing_key: None,
                credential_refs: Default::default(),
            });

        config
    }

    fn assert_keys_are_sorted(serialized: &str, prefix: &str) {
        let positions: Vec<_> = ASCENDING_SUFFIXES
            .iter()
            .map(|suffix| {
                let key = format!("\"{prefix}_{suffix}\"");
                serialized
                    .find(&key)
                    .unwrap_or_else(|| panic!("missing serialized key {key}"))
            })
            .collect();
        assert!(
            positions.windows(2).all(|pair| pair[0] < pair[1]),
            "keys with prefix {prefix} were not serialized in ascending order: {positions:?}"
        );
    }

    #[test]
    fn persisted_hashmaps_serialize_deterministically_without_reordering_vectors() {
        let ascending = populated_config(&ASCENDING_SUFFIXES);
        let reverse = populated_config(&REVERSE_SUFFIXES);

        let ascending_json = serde_json::to_string_pretty(&ascending).unwrap();
        let reverse_json = serde_json::to_string_pretty(&reverse).unwrap();
        assert_eq!(ascending_json, reverse_json);

        for prefix in [
            "route_key",
            "limit_key",
            "builtin_key",
            "category_key",
            "path_key",
            "exemption_key",
            "tool_tier_key",
            "endpoint_tier_key",
            "drain_header_key",
            "alert_header_key",
        ] {
            assert_keys_are_sorted(&reverse_json, prefix);
        }

        let round_trip: ModelWardenConfig = serde_json::from_str(&reverse_json).unwrap();
        let provider_order: Vec<_> = round_trip.route["route_key_a"]
            .iter()
            .map(|provider| provider.name.as_str())
            .collect();
        assert_eq!(provider_order, ["priority-20", "priority-10"]);

        // Some unrelated defaulted/flattened config sections normalize on the
        // first deserialize. Once normalized, equivalent saves remain stable.
        let normalized_json = serde_json::to_string_pretty(&round_trip).unwrap();
        let normalized_round_trip: ModelWardenConfig =
            serde_json::from_str(&normalized_json).unwrap();
        assert_eq!(
            serde_json::to_string_pretty(&normalized_round_trip).unwrap(),
            normalized_json
        );
    }
}
