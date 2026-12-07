//! Model route aliases: alias → existing route key mapping.
//!
//! Structural violations are hard-failed by [`validate_model_aliases`] during
//! config load/validation. Dangling targets (route removed after the alias was
//! written) are handled tolerantly at runtime by
//! [`ModelWardenConfig::effective_model_aliases`], which warns and drops them.

use std::collections::{BTreeMap, HashSet};
use std::fmt;

use serde::Deserializer;
use serde::de::{self, MapAccess, Visitor};

use super::ModelWardenConfig;

/// Maximum accepted alias name length in characters.
pub const MAX_ALIAS_LENGTH: usize = 128;

/// The alias-name rule violated by a candidate alias name.
///
/// Shared by [`validate_model_aliases`] and downstream callers (e.g. the
/// dashboard API) so every surface enforces identical name rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AliasNameError {
    /// Name is empty or whitespace-only.
    Empty,
    /// Name starts with `_`, which is reserved for hidden routes.
    LeadingUnderscore,
    /// Name contains `*`, `?`, `/`, `\`, or whitespace.
    ForbiddenCharacters,
    /// Name exceeds [`MAX_ALIAS_LENGTH`] characters.
    TooLong,
}

/// Checks a single alias NAME against the shared name-format rules.
///
/// Returns the first violated rule in canonical order (empty → leading
/// underscore → forbidden characters → length), or `None` when acceptable.
/// Target-route rules are NOT checked here — see [`check_alias`].
pub fn check_alias_name(name: &str) -> Option<AliasNameError> {
    if name.trim().is_empty() {
        Some(AliasNameError::Empty)
    } else if name.starts_with('_') {
        Some(AliasNameError::LeadingUnderscore)
    } else if name
        .chars()
        .any(|c| matches!(c, '*' | '?' | '/' | '\\') || c.is_whitespace())
    {
        Some(AliasNameError::ForbiddenCharacters)
    } else if name.chars().count() > MAX_ALIAS_LENGTH {
        Some(AliasNameError::TooLong)
    } else {
        None
    }
}

/// Validates a single alias (`name` → `target`) against the full rule set:
/// name-format rules first, then route-key collision, target existence, and
/// hidden-target rules. Returns at most one violation message per call, using
/// the exact wording produced by [`validate_model_aliases`].
pub fn check_alias(name: &str, target: &str, route_keys: &HashSet<String>) -> Vec<String> {
    if let Some(violation) = check_alias_name(name) {
        return vec![match violation {
            AliasNameError::Empty => {
                "model_aliases: alias name must not be empty or whitespace-only".to_string()
            }
            AliasNameError::LeadingUnderscore => {
                format!("model_aliases.{name}: alias names must not start with '_'")
            }
            AliasNameError::ForbiddenCharacters => format!(
                "model_aliases.{name}: alias names must not contain '*', '?', '/', '\\', or whitespace"
            ),
            AliasNameError::TooLong => format!(
                "model_aliases.{name}: alias names must be at most {MAX_ALIAS_LENGTH} characters"
            ),
        }];
    }
    if route_keys.contains(name) {
        return vec![format!(
            "model_aliases.{name}: alias must not equal an existing route key"
        )];
    }
    if !route_keys.contains(target) {
        return vec![format!(
            "model_aliases.{name}: target route '{target}' does not exist"
        )];
    }
    if target.starts_with('_') {
        return vec![format!(
            "model_aliases.{name}: target route '{target}' is hidden and cannot be aliased"
        )];
    }
    Vec::new()
}

/// Custom map deserializer for `config.model_aliases` that rejects duplicate
/// JSON keys instead of letting serde silently collapse them (last value wins).
///
/// On a repeated key this fails deserialization with the contractual message
/// `duplicate key "<key>" in model_aliases`, so startup load, hot-reload, and
/// dashboard config writes all hard-fail uniformly at the serde layer.
pub fn deny_duplicate_keys<'de, D>(deserializer: D) -> Result<BTreeMap<String, String>, D::Error>
where
    D: Deserializer<'de>,
{
    struct DenyDuplicates;

    impl<'de> Visitor<'de> for DenyDuplicates {
        type Value = BTreeMap<String, String>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a map of alias names to existing route keys")
        }

        fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            let mut map = BTreeMap::new();
            while let Some(key) = access.next_key::<String>()? {
                if map.contains_key(&key) {
                    return Err(de::Error::custom(format!(
                        "duplicate key \"{key}\" in model_aliases"
                    )));
                }
                let target = access.next_value::<String>()?;
                map.insert(key, target);
            }
            Ok(map)
        }
    }

    deserializer.deserialize_map(DenyDuplicates)
}

/// Structural validation for `config.model_aliases`.
///
/// Returns one error string per violation. Note: duplicate alias keys cannot be
/// detected here — they are rejected during deserialization itself by
/// [`deny_duplicate_keys`], which is attached to the field in
/// [`ModelWardenConfig`].
pub fn validate_model_aliases(config: &ModelWardenConfig) -> Vec<String> {
    let route_keys: HashSet<String> = config.route.keys().cloned().collect();
    let mut errors = Vec::new();
    for (alias, target) in &config.model_aliases {
        errors.extend(check_alias(alias, target, &route_keys));
    }
    errors
}

impl ModelWardenConfig {
    /// Tolerant runtime view of the alias map: keeps only aliases whose target
    /// exists and is not a hidden (`_`-prefixed) route. Emits one warning per
    /// dropped alias. Structural errors are NOT checked here — validation owns
    /// those; this function never fails.
    pub fn effective_model_aliases(&self) -> BTreeMap<String, String> {
        let mut effective = BTreeMap::new();
        for (alias, target) in &self.model_aliases {
            if !self.route.contains_key(target.as_str()) {
                tracing::warn!("dropping model alias {alias}: target route {target} not found");
                continue;
            }
            if target.starts_with('_') {
                tracing::warn!(
                    "dropping model alias {alias}: target route {target} targets hidden route"
                );
                continue;
            }
            effective.insert(alias.clone(), target.clone());
        }
        effective
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route_keys(routes: &[&str]) -> HashSet<String> {
        routes.iter().map(|r| (*r).to_string()).collect()
    }

    #[test]
    fn check_alias_accepts_valid_pair_with_no_errors() {
        let keys = route_keys(&["surveyor", "_hidden"]);
        assert!(check_alias("explore", "surveyor", &keys).is_empty());
    }

    #[test]
    fn check_alias_rejects_empty_name_with_exact_message() {
        let keys = route_keys(&["surveyor"]);
        assert_eq!(
            check_alias("   ", "surveyor", &keys),
            vec!["model_aliases: alias name must not be empty or whitespace-only"]
        );
        assert_eq!(
            check_alias("", "surveyor", &keys),
            vec!["model_aliases: alias name must not be empty or whitespace-only"]
        );
    }

    #[test]
    fn check_alias_rejects_leading_underscore_with_exact_message() {
        let keys = route_keys(&["surveyor"]);
        assert_eq!(
            check_alias("_lead", "surveyor", &keys),
            vec!["model_aliases._lead: alias names must not start with '_'"]
        );
    }

    #[test]
    fn check_alias_rejects_forbidden_characters_with_exact_message() {
        let keys = route_keys(&["surveyor"]);
        for bad in ["a*b", "a?b", "a/b", "a\\b", "a b"] {
            assert_eq!(
                check_alias(bad, "surveyor", &keys),
                vec![format!(
                    "model_aliases.{bad}: alias names must not contain '*', '?', '/', '\\', or whitespace"
                )]
            );
        }
    }

    #[test]
    fn check_alias_rejects_overlong_name_with_exact_message() {
        let keys = route_keys(&["surveyor"]);
        let too_long = "x".repeat(MAX_ALIAS_LENGTH + 1);
        assert_eq!(
            check_alias(&too_long, "surveyor", &keys),
            vec![format!(
                "model_aliases.{too_long}: alias names must be at most {MAX_ALIAS_LENGTH} characters"
            )]
        );
    }

    #[test]
    fn check_alias_rejects_route_key_collision_with_exact_message() {
        let keys = route_keys(&["surveyor"]);
        assert_eq!(
            check_alias("surveyor", "surveyor", &keys),
            vec!["model_aliases.surveyor: alias must not equal an existing route key"]
        );
    }

    #[test]
    fn check_alias_rejects_missing_target_with_exact_message() {
        let keys = route_keys(&["surveyor"]);
        assert_eq!(
            check_alias("explore", "missing", &keys),
            vec!["model_aliases.explore: target route 'missing' does not exist"]
        );
    }

    #[test]
    fn check_alias_rejects_hidden_target_with_exact_message() {
        let keys = route_keys(&["surveyor", "_internal"]);
        assert_eq!(
            check_alias("explore", "_internal", &keys),
            vec!["model_aliases.explore: target route '_internal' is hidden and cannot be aliased"]
        );
    }

    #[test]
    fn check_alias_reports_only_first_violation_per_call() {
        let keys = route_keys(&[]);
        let errors = check_alias("", "", &keys);
        assert_eq!(errors.len(), 1);
    }

    #[test]
    fn check_alias_name_returns_canonical_rule_order() {
        assert_eq!(check_alias_name("  \t "), Some(AliasNameError::Empty));
        assert_eq!(
            check_alias_name("_x"),
            Some(AliasNameError::LeadingUnderscore)
        );
        assert_eq!(
            check_alias_name("a*b"),
            Some(AliasNameError::ForbiddenCharacters)
        );
        assert_eq!(
            check_alias_name(&"x".repeat(MAX_ALIAS_LENGTH + 1)),
            Some(AliasNameError::TooLong)
        );
        // A name at exactly the limit is fine; leading whitespace is a
        // forbidden character, not an empty name.
        assert_eq!(check_alias_name(&"x".repeat(MAX_ALIAS_LENGTH)), None);
        assert_eq!(
            check_alias_name(" _bad"),
            Some(AliasNameError::ForbiddenCharacters)
        );
    }

    #[test]
    fn validate_model_aliases_aggregates_one_error_per_violating_alias_in_map_order() {
        let config: ModelWardenConfig = serde_json::from_value(serde_json::json!({
            "version": "model-aliases",
            "route": {
                "surveyor": [{"name": "anthropic-direct", "endpoint": "https://api.anthropic.com/v1", "api_key": "sk-test", "format": "anthropic", "priority": 1}]
            },
            "model_aliases": {
                "ok": "surveyor",
                "_bad": "surveyor",
                "dangling": "missing"
            },
            "judge": {},
            "audit": {"log_dir": "/tmp/qa", "retention_days": 7}
        }))
        .unwrap();
        let errors = validate_model_aliases(&config);
        assert_eq!(
            errors,
            vec![
                "model_aliases._bad: alias names must not start with '_'".to_string(),
                "model_aliases.dangling: target route 'missing' does not exist".to_string(),
            ]
        );
    }

    #[test]
    fn deserializer_rejects_duplicate_key_with_exact_message() {
        #[derive(serde::Deserialize)]
        struct AliasMap(
            #[serde(deserialize_with = "deny_duplicate_keys")]
            #[allow(dead_code)] // fixture asserts deserialize errors only
            BTreeMap<String, String>,
        );

        let err = match serde_json::from_str::<AliasMap>(
            r#"{"explore": "surveyor", "explore": "surveyor2"}"#,
        ) {
            Ok(_) => panic!("duplicate key must be rejected"),
            Err(err) => err,
        };
        assert!(
            err.to_string()
                .contains("duplicate key \"explore\" in model_aliases"),
            "unexpected message: {err}"
        );
    }

    #[test]
    fn deserializer_parses_valid_multi_entry_map() {
        #[derive(serde::Deserialize)]
        struct AliasMap(
            #[serde(deserialize_with = "deny_duplicate_keys")] BTreeMap<String, String>,
        );

        let AliasMap(map) = serde_json::from_str(
            r#"{"explore": "surveyor", "review": "reviewer", "ship": "builder"}"#,
        )
        .unwrap();
        assert_eq!(map.len(), 3);
        assert_eq!(map["explore"], "surveyor");
        assert_eq!(map["review"], "reviewer");
        assert_eq!(map["ship"], "builder");
    }

    #[test]
    fn deserializer_parses_empty_object_to_empty_map() {
        #[derive(serde::Deserialize)]
        struct AliasMap(
            #[serde(deserialize_with = "deny_duplicate_keys")] BTreeMap<String, String>,
        );

        let AliasMap(map) = serde_json::from_str::<AliasMap>("{}").unwrap();
        assert!(map.is_empty());
    }

    #[test]
    fn legacy_config_without_field_still_parses_with_empty_aliases() {
        let config: ModelWardenConfig = serde_json::from_value(serde_json::json!({
            "version": "legacy-no-aliases",
            "route": {
                "surveyor": [{"name": "anthropic-direct", "endpoint": "https://api.anthropic.com/v1", "api_key": "sk-test", "format": "anthropic", "priority": 1}]
            },
            "judge": {},
            "audit": {"log_dir": "/tmp/qa", "retention_days": 7}
        }))
        .unwrap();
        assert!(config.model_aliases.is_empty());
    }

    #[test]
    fn duplicate_key_fails_full_config_parse_with_exact_message() {
        let raw = r#"{
            "version": "dup-aliases",
            "route": {
                "surveyor": [{"name": "anthropic-direct", "endpoint": "https://api.anthropic.com/v1", "api_key": "sk-test", "format": "anthropic", "priority": 1}]
            },
            "model_aliases": {
                "explore": "surveyor",
                "explore": "surveyor"
            },
            "judge": {},
            "audit": {"log_dir": "/tmp/qa", "retention_days": 7}
        }"#;
        let err = serde_json::from_str::<ModelWardenConfig>(raw)
            .expect_err("duplicate alias key must fail full config parse");
        assert!(
            err.to_string()
                .contains("duplicate key \"explore\" in model_aliases"),
            "unexpected message: {err}"
        );
    }
}
