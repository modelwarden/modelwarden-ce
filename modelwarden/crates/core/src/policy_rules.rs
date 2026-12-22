use std::collections::{BTreeMap, HashMap};

use crate::config::{EnforcementLevel, PathPolicyOverride, StageExclusionsConfig};

/// Lexically normalize a path without touching the filesystem:
/// collapses repeated `/` and `.`, and resolves `..` (clamping at `/` for
/// absolute paths; keeping leading `..` for relative paths).
fn normalize_lexical_path(path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    let is_abs = path.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                if let Some(&last) = parts.last() {
                    if last != ".." {
                        let _ = parts.pop();
                    } else if !is_abs {
                        parts.push(seg);
                    }
                } else if !is_abs {
                    parts.push(seg);
                }
            }
            other => parts.push(other),
        }
    }
    if is_abs {
        if parts.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", parts.join("/"))
        }
    } else {
        parts.join("/")
    }
}

/// Segment-boundary match between already lexically normalized paths.
/// Empty prefixes never match.
fn normalized_path_matches_prefix(norm_path: &str, norm_prefix: &str) -> bool {
    if norm_prefix.is_empty() {
        return false;
    }
    if norm_prefix == "/" {
        return norm_path.starts_with('/');
    }
    norm_path == norm_prefix
        || (norm_path.starts_with(norm_prefix)
            && norm_path.as_bytes().get(norm_prefix.len()) == Some(&b'/'))
}

/// Longest-prefix segment-boundary path matching (14.1).
/// O(entries) scan; matches only at `/` boundaries after lexical normalization.
pub fn resolve_longest_prefix<'a, V>(
    path: &str,
    entries: &'a BTreeMap<String, V>,
) -> Option<(&'a String, &'a V)> {
    let normalized_path = normalize_lexical_path(path);
    let mut best: Option<(&String, &V)> = None;
    let mut best_len: usize = 0;

    for (prefix, value) in entries.iter() {
        if prefix.is_empty() {
            continue;
        }
        let normalized_prefix = normalize_lexical_path(prefix);
        if normalized_path_matches_prefix(&normalized_path, &normalized_prefix) {
            let prefix_len = normalized_prefix.len();
            if prefix_len > best_len {
                best_len = prefix_len;
                best = Some((prefix, value));
            }
        }
    }

    best
}

/// Check if a path is excluded from a specific pipeline stage (14.2).
pub fn check_stage_exclusion(path: &str, stage: &str, exclusions: &StageExclusionsConfig) -> bool {
    let list = match stage {
        "tool_access" => &exclusions.tool_access,
        "heuristic" => &exclusions.heuristic,
        "judge" => &exclusions.judge,
        "audit" => &exclusions.audit,
        _ => return false,
    };
    let normalized_path = normalize_lexical_path(path);
    list.iter().any(|excluded| {
        if excluded.is_empty() {
            return false;
        }
        let normalized_excluded = normalize_lexical_path(excluded);
        normalized_path_matches_prefix(&normalized_path, &normalized_excluded)
    })
}

/// Resolve effective enforcement level for a path (14.4).
/// Uses longest-prefix matching against path overrides.
pub fn get_effective_enforcement(
    path: &str,
    overrides: &HashMap<String, PathPolicyOverride>,
    global_default: EnforcementLevel,
) -> EnforcementLevel {
    let sorted: BTreeMap<String, &PathPolicyOverride> =
        overrides.iter().map(|(k, v)| (k.clone(), v)).collect();

    resolve_longest_prefix(path, &sorted)
        .map(|(_, override_val)| override_val.enforcement)
        .unwrap_or(global_default)
}

/// Classify a tool call into a danger tier 0-3 (14.8).
/// Returns 2 (default "unknown" tier) when tool not found.
pub fn classify_danger_tier(tool_name: &str, tiers: &HashMap<String, u8>) -> u8 {
    tiers.get(tool_name).copied().unwrap_or(2).min(3)
}

/// Check if a tool's danger tier exceeds the endpoint's minimum (14.8).
pub fn tool_exceeds_minimum_tier(tool_tier: u8, endpoint_minimum: u8) -> bool {
    tool_tier.min(3) > endpoint_minimum.min(3)
}

/// An endpoint the proxy serves that evaluates tool calls (14.8). Its key is
/// what `danger_tiers.endpoint_minimum_tier` names, and the router registers
/// its routes from the same keys, so the two cannot drift.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServedEndpoint {
    ChatCompletions,
    Messages,
    Responses,
    HookToolCall,
    /// The MCP gateway, which has no HTTP path.
    McpGateway,
}

impl ServedEndpoint {
    pub const ALL: [Self; 5] = [
        Self::ChatCompletions,
        Self::Messages,
        Self::Responses,
        Self::HookToolCall,
        Self::McpGateway,
    ];

    /// The served path, or `mcp` for the MCP gateway.
    pub const fn key(self) -> &'static str {
        match self {
            Self::ChatCompletions => "/v1/chat/completions",
            Self::Messages => "/v1/messages",
            Self::Responses => "/v1/responses",
            Self::HookToolCall => "/v1/hooks/tool-call",
            Self::McpGateway => "mcp",
        }
    }
}

/// How specifically an `endpoint_minimum_tier` key matches `served`: an exact
/// key beats every prefix, and a longer `/…/*` prefix beats a shorter one. A
/// plain `/*` matches every call, MCP gateway calls included. `None` when the
/// key does not match or is malformed.
fn endpoint_key_specificity(key: &str, served: ServedEndpoint) -> Option<usize> {
    if key == ServedEndpoint::McpGateway.key() {
        return (served == ServedEndpoint::McpGateway).then_some(usize::MAX);
    }
    if !key.starts_with('/')
        || key
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '?' | '#'))
    {
        return None;
    }
    match key.strip_suffix("/*") {
        Some(prefix) => {
            if prefix.contains('*') || prefix.contains("//") {
                return None;
            }
            let path = served.key();
            (prefix.is_empty()
                || (path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/')))
            .then_some(prefix.len())
        }
        None => (key == served.key()).then_some(usize::MAX),
    }
}

/// The endpoint ceiling for one served call (14.8): the most specific key
/// that matches, with its value, the highest tool tier allowed there. A call
/// that no key matches has no ceiling.
pub fn endpoint_tier_ceiling(
    ceilings: &HashMap<String, u8>,
    served: ServedEndpoint,
) -> Option<(&str, u8)> {
    ceilings
        .iter()
        .filter_map(|(key, tier)| {
            endpoint_key_specificity(key, served).map(|rank| (rank, key.as_str(), (*tier).min(3)))
        })
        .max_by_key(|(rank, _, _)| *rank)
        .map(|(_, key, tier)| (key, tier))
}

/// Whether a key matches at least one served endpoint.
pub fn endpoint_tier_key_is_served(key: &str) -> bool {
    ServedEndpoint::ALL
        .iter()
        .any(|served| endpoint_key_specificity(key, *served).is_some())
}

/// Save-time check of `endpoint_minimum_tier` (14.8): every key that is added
/// or changed must match a served endpoint and have a tier in `0..=3`. Keys
/// the saved config already holds unchanged are left alone, so an old config's
/// stale key never blocks an unrelated save; at runtime such a key matches
/// nothing and out-of-range tiers are clamped to `0..=3`.
pub fn endpoint_tier_key_errors(
    saved: &HashMap<String, u8>,
    candidate: &HashMap<String, u8>,
) -> Vec<String> {
    let mut errors = Vec::new();
    for (key, tier) in candidate {
        if saved.get(key) == Some(tier) {
            continue;
        }
        let shown: String = key.chars().take(80).collect();
        if !endpoint_tier_key_is_served(key) {
            errors.push(format!(
                "danger_tiers.endpoint_minimum_tier: {shown:?} names no endpoint this proxy serves. Use {}, a prefix ending in /* such as /v1/*, or /* for every call.",
                ServedEndpoint::ALL.map(ServedEndpoint::key).join(", ")
            ));
        }
        if *tier > 3 {
            errors.push(format!(
                "danger_tiers.endpoint_minimum_tier: {shown:?} has invalid tier {tier}; expected 0..=3."
            ));
        }
    }
    errors.sort();
    errors
}

/// Check if a path is exempted from a pipeline stage (14.5).
/// Uses longest-prefix matching via resolve_longest_prefix.
pub fn is_exempted(path: &str, stage: &str, exemptions: &HashMap<String, Vec<String>>) -> bool {
    let sorted: BTreeMap<String, &Vec<String>> =
        exemptions.iter().map(|(k, v)| (k.clone(), v)).collect();

    let Some((_, stages)) = resolve_longest_prefix(path, &sorted) else {
        return false;
    };
    stages.iter().any(|s| s == stage)
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---------------------------------------------------------------
    // resolve_longest_prefix tests
    // ---------------------------------------------------------------

    #[test]
    fn exact_path_match() {
        let mut m: BTreeMap<String, String> = BTreeMap::new();
        m.insert("/etc/passwd".into(), "block".into());
        m.insert("/etc".into(), "warn".into());
        let result = resolve_longest_prefix("/etc/passwd", &m);
        assert_eq!(result, Some((&"/etc/passwd".into(), &"block".into())));
    }

    #[test]
    fn prefix_match_longest_wins() {
        let mut m: BTreeMap<String, String> = BTreeMap::new();
        m.insert("/".into(), "default".into());
        m.insert("/home".into(), "normal".into());
        m.insert("/home/user/projects".into(), "strict".into());
        let result = resolve_longest_prefix("/home/user/projects/src/main.rs", &m);
        assert_eq!(
            result,
            Some((&"/home/user/projects".into(), &"strict".into()))
        );
    }

    #[test]
    fn root_match_fallback() {
        let mut m: BTreeMap<String, String> = BTreeMap::new();
        m.insert("/".into(), "default".into());
        let result = resolve_longest_prefix("/unknown/path", &m);
        assert_eq!(result, Some((&"/".into(), &"default".into())));
    }

    #[test]
    fn no_match_returns_none() {
        let m: BTreeMap<String, String> = BTreeMap::new();
        let result = resolve_longest_prefix("/some/path", &m);
        assert_eq!(result, None);
    }

    #[test]
    fn segment_boundary_enforcement() {
        let mut m: BTreeMap<String, String> = BTreeMap::new();
        m.insert("/api".into(), "api".into());
        let result = resolve_longest_prefix("/api2/test", &m);
        assert_eq!(result, None);
    }

    #[test]
    fn overlapping_paths_most_specific_wins() {
        let mut m: BTreeMap<String, String> = BTreeMap::new();
        m.insert("/".into(), "root".into());
        m.insert("/a".into(), "a".into());
        m.insert("/a/b".into(), "b".into());
        let result = resolve_longest_prefix("/a/b/c", &m);
        assert_eq!(result, Some((&"/a/b".into(), &"b".into())));
    }

    #[test]
    fn trailing_slash_handling() {
        let mut m: BTreeMap<String, String> = BTreeMap::new();
        m.insert("/home/".into(), "home".into());
        let result = resolve_longest_prefix("/home/user", &m);
        assert_eq!(result, Some((&"/home/".into(), &"home".into())));

        // R21-06: Trailing slashes must not inflate prefix rank over a deeper path.
        let mut ranked: BTreeMap<String, String> = BTreeMap::new();
        ranked.insert("/a///////".into(), "shallow".into());
        ranked.insert("/a/b".into(), "deeper".into());
        assert_eq!(
            resolve_longest_prefix("/a/b/c", &ranked),
            Some((&"/a/b".into(), &"deeper".into()))
        );
    }

    // ---------------------------------------------------------------
    // check_stage_exclusion tests
    // ---------------------------------------------------------------

    #[test]
    fn stage_exclusion_matches_prefix() {
        let exclusions = StageExclusionsConfig {
            tool_access: vec![],
            heuristic: vec!["/tmp".into(), "/vendor".into()],
            judge: vec!["/vendor".into()],
            audit: vec![],
        };
        assert!(check_stage_exclusion(
            "/tmp/test.sh",
            "heuristic",
            &exclusions
        ));
        assert!(!check_stage_exclusion("/tmp/test.sh", "judge", &exclusions));
        assert!(check_stage_exclusion(
            "/vendor/pkg/main.rs",
            "heuristic",
            &exclusions
        ));
        assert!(check_stage_exclusion(
            "/vendor/pkg/main.rs",
            "judge",
            &exclusions
        ));
        assert!(!check_stage_exclusion("/tmp/test.sh", "audit", &exclusions));
    }

    #[test]
    fn stage_exclusion_no_match() {
        let exclusions = StageExclusionsConfig::default();
        assert!(!check_stage_exclusion(
            "/etc/passwd",
            "heuristic",
            &exclusions
        ));
        assert!(!check_stage_exclusion("/etc/passwd", "judge", &exclusions));
    }

    #[test]
    fn stage_exclusion_unknown_stage() {
        let exclusions = StageExclusionsConfig::default();
        assert!(!check_stage_exclusion("/tmp", "unknown", &exclusions));
    }

    // ---------------------------------------------------------------
    // get_effective_enforcement tests
    // ---------------------------------------------------------------

    #[test]
    fn enforcement_default_deny() {
        let overrides = HashMap::new();
        assert_eq!(
            get_effective_enforcement("/some/path", &overrides, EnforcementLevel::Deny),
            EnforcementLevel::Deny
        );
    }

    #[test]
    fn enforcement_path_override() {
        let mut overrides = HashMap::new();
        overrides.insert(
            "/etc".into(),
            PathPolicyOverride {
                enforcement: EnforcementLevel::Warn,
                min_tool_tier: None,
                require_judge: None,
            },
        );
        assert_eq!(
            get_effective_enforcement("/etc/passwd", &overrides, EnforcementLevel::Deny),
            EnforcementLevel::Warn
        );
    }

    #[test]
    fn enforcement_longest_prefix_wins() {
        let mut overrides = HashMap::new();
        overrides.insert(
            "/".into(),
            PathPolicyOverride {
                enforcement: EnforcementLevel::Deny,
                min_tool_tier: None,
                require_judge: None,
            },
        );
        overrides.insert(
            "/home".into(),
            PathPolicyOverride {
                enforcement: EnforcementLevel::Warn,
                min_tool_tier: None,
                require_judge: None,
            },
        );
        assert_eq!(
            get_effective_enforcement("/home/user/file.txt", &overrides, EnforcementLevel::Deny),
            EnforcementLevel::Warn
        );
        assert_eq!(
            get_effective_enforcement("/etc/config", &overrides, EnforcementLevel::Deny),
            EnforcementLevel::Deny
        );
    }

    // ---------------------------------------------------------------
    // classify_danger_tier tests
    // ---------------------------------------------------------------

    #[test]
    fn classify_known_tool() {
        let mut tiers = HashMap::new();
        tiers.insert("rm".into(), 3u8);
        tiers.insert("bash".into(), 2u8);
        assert_eq!(classify_danger_tier("rm", &tiers), 3);
        assert_eq!(classify_danger_tier("bash", &tiers), 2);
    }

    #[test]
    fn classify_unknown_tool_defaults_to_tier_2() {
        let tiers = HashMap::new();
        assert_eq!(classify_danger_tier("unknown_tool", &tiers), 2);
    }

    #[test]
    fn classify_empty_tiers() {
        let tiers = HashMap::new();
        assert_eq!(classify_danger_tier("any", &tiers), 2);
    }

    // ---------------------------------------------------------------
    // tool_exceeds_minimum_tier tests
    // ---------------------------------------------------------------

    #[test]
    fn tool_exceeds_minimum() {
        assert!(tool_exceeds_minimum_tier(3, 2));
        assert!(!tool_exceeds_minimum_tier(1, 2));
        assert!(!tool_exceeds_minimum_tier(2, 2));
    }

    // ---------------------------------------------------------------
    // is_exempted tests
    // ---------------------------------------------------------------

    #[test]
    fn exempted_path_stage() {
        let mut exemptions = HashMap::new();
        exemptions.insert("/tests".into(), vec!["heuristic".into(), "judge".into()]);
        assert!(is_exempted("/tests/unit/test.sh", "heuristic", &exemptions));
        assert!(is_exempted("/tests/unit/test.sh", "judge", &exemptions));
        assert!(!is_exempted("/tests/unit/test.sh", "audit", &exemptions));
    }

    #[test]
    fn exempted_no_match() {
        let exemptions = HashMap::new();
        assert!(!is_exempted("/etc/passwd", "heuristic", &exemptions));
        assert!(!is_exempted("/etc/passwd", "judge", &exemptions));
    }

    #[test]
    fn exempted_longest_prefix() {
        let mut exemptions = HashMap::new();
        exemptions.insert("/".into(), vec!["heuristic".into()]);
        exemptions.insert("/tests".into(), vec!["judge".into()]);
        assert!(is_exempted("/tests/foo", "judge", &exemptions));
        assert!(!is_exempted("/tests/foo", "heuristic", &exemptions));
        assert!(is_exempted("/other", "heuristic", &exemptions));
    }

    // ---------------------------------------------------------------
    // endpoint ceiling tests (14.8)
    // ---------------------------------------------------------------

    fn ceilings(entries: &[(&str, u8)]) -> HashMap<String, u8> {
        entries.iter().map(|(k, v)| ((*k).into(), *v)).collect()
    }

    #[test]
    fn an_endpoint_ceiling_applies_only_where_its_key_matches() {
        let map = ceilings(&[("/v1/messages", 1)]);
        assert_eq!(
            endpoint_tier_ceiling(&map, ServedEndpoint::Messages),
            Some(("/v1/messages", 1))
        );
        for served in [
            ServedEndpoint::ChatCompletions,
            ServedEndpoint::Responses,
            ServedEndpoint::HookToolCall,
            ServedEndpoint::McpGateway,
        ] {
            assert_eq!(endpoint_tier_ceiling(&map, served), None, "{served:?}");
        }
    }

    #[test]
    fn the_most_specific_endpoint_key_wins() {
        let map = ceilings(&[
            ("/*", 0),
            ("/v1/*", 1),
            ("/v1/hooks/*", 2),
            ("/v1/hooks/tool-call", 3),
            ("mcp", 2),
        ]);
        let ceiling = |served| endpoint_tier_ceiling(&map, served);
        assert_eq!(
            ceiling(ServedEndpoint::HookToolCall),
            Some(("/v1/hooks/tool-call", 3))
        );
        assert_eq!(ceiling(ServedEndpoint::Messages), Some(("/v1/*", 1)));
        assert_eq!(ceiling(ServedEndpoint::McpGateway), Some(("mcp", 2)));
        let map = ceilings(&[("/*", 0), ("/v1/hooks/*", 2)]);
        assert_eq!(
            endpoint_tier_ceiling(&map, ServedEndpoint::HookToolCall),
            Some(("/v1/hooks/*", 2))
        );
        assert_eq!(
            endpoint_tier_ceiling(&map, ServedEndpoint::Responses),
            Some(("/*", 0))
        );
        assert_eq!(
            endpoint_tier_ceiling(&map, ServedEndpoint::McpGateway),
            Some(("/*", 0)),
            "a plain /* is a ceiling for every call"
        );
    }

    #[test]
    fn malformed_or_unserved_endpoint_keys_never_match() {
        for key in [
            "fixture",
            "",
            "/",
            "/v1",
            "/v1/",
            "/v1/messages/",
            "/v1*",
            "/v1/mess*",
            "/v1/*/*",
            "//*",
            "/v1//*",
            "/v1/messages?x=1",
            "/v1/messages#a",
            " /v1/messages",
            "/v1/me ssages",
            "/v1beta/*",
            "/backend-api/codex/responses",
            "/v1/hooks/claude-code",
            "MCP",
            "mcp/*",
            "/mcp",
            "*",
        ] {
            assert!(!endpoint_tier_key_is_served(key), "{key:?}");
            for served in ServedEndpoint::ALL {
                assert_eq!(
                    endpoint_tier_ceiling(&ceilings(&[(key, 0)]), served),
                    None,
                    "{key:?} on {served:?}"
                );
            }
        }
        for key in ["/*", "/v1/*", "/v1/hooks/*", "/v1/chat/*", "mcp"] {
            assert!(endpoint_tier_key_is_served(key), "{key:?}");
        }
        for served in ServedEndpoint::ALL {
            assert!(endpoint_tier_key_is_served(served.key()), "{served:?}");
        }
    }

    #[test]
    fn a_save_refuses_only_added_or_changed_unserved_keys() {
        let saved = ceilings(&[("fixture", 1), ("/v1/messages", 1)]);
        assert!(endpoint_tier_key_errors(&saved, &saved).is_empty());
        let unrelated = ceilings(&[("fixture", 1), ("/v1/messages", 1), ("/v1/*", 2)]);
        assert!(endpoint_tier_key_errors(&saved, &unrelated).is_empty());
        let changed = ceilings(&[("fixture", 0), ("/v1beta/*", 1)]);
        let errors = endpoint_tier_key_errors(&saved, &changed);
        assert_eq!(errors.len(), 2, "{errors:?}");
        assert!(errors[0].contains("\"/v1beta/*\""), "{errors:?}");
        assert!(errors[1].contains("\"fixture\""), "{errors:?}");
        assert!(errors[0].contains("/v1/hooks/tool-call, mcp"), "{errors:?}");
        let long = ceilings(&[(&"x".repeat(500), 1)]);
        let errors = endpoint_tier_key_errors(&HashMap::new(), &long);
        assert!(errors[0].len() < 400, "{errors:?}");
    }

    #[test]
    fn path_normalization_segment_boundaries_empty_prefixes_and_precedence() {
        let exclusions = StageExclusionsConfig {
            tool_access: vec!["".into(), "/vendor".into()],
            heuristic: vec!["".into(), "/vendor".into()],
            judge: vec![],
            audit: vec![],
        };
        assert!(!check_stage_exclusion(
            "/etc/cron.d/evil",
            "heuristic",
            &exclusions
        ));
        assert!(!check_stage_exclusion(
            "/vendor/../../etc/cron.d/evil",
            "heuristic",
            &exclusions
        ));
        assert!(!check_stage_exclusion(
            "/vendor_evil/run.sh",
            "heuristic",
            &exclusions
        ));
        assert!(check_stage_exclusion(
            "/vendor/./sub//file.rs",
            "heuristic",
            &exclusions
        ));

        let mut map: BTreeMap<String, String> = BTreeMap::new();
        map.insert("".into(), "empty".into());
        map.insert("/a////".into(), "a".into());
        map.insert("/a/b".into(), "ab".into());
        assert_eq!(
            resolve_longest_prefix("/a/b/c", &map),
            Some((&"/a/b".to_string(), &"ab".to_string()))
        );
        assert_eq!(
            resolve_longest_prefix("/vendor/../../etc/passwd", &map),
            None
        );

        let mut exemptions = HashMap::new();
        exemptions.insert("".into(), vec!["heuristic".into()]);
        exemptions.insert("/vendor".into(), vec!["heuristic".into()]);
        assert!(!is_exempted("/etc/passwd", "heuristic", &exemptions));
        assert!(!is_exempted(
            "/vendor/../../etc/passwd",
            "heuristic",
            &exemptions
        ));
        assert!(!is_exempted("/vendor_evil/a", "heuristic", &exemptions));
        assert!(is_exempted("/vendor/a", "heuristic", &exemptions));

        // R8-8: stage exclusions must match at segment boundaries, not raw prefixes.
        let stage = StageExclusionsConfig {
            heuristic: vec!["/x/settings.json".into(), "/tmp/foo".into()],
            ..Default::default()
        };
        assert!(check_stage_exclusion(
            "/x/settings.json",
            "heuristic",
            &stage
        ));
        assert!(!check_stage_exclusion(
            "/x/settings.json.evil",
            "heuristic",
            &stage
        ));
        assert!(check_stage_exclusion("/tmp/foo/bar", "heuristic", &stage));
        assert!(!check_stage_exclusion("/tmp/foobar", "heuristic", &stage));
    }

    #[test]
    fn endpoint_tiers_clamp_and_reject_values_above_three() {
        let map = ceilings(&[("/v1/messages", 99)]);
        assert_eq!(
            endpoint_tier_ceiling(&map, ServedEndpoint::Messages),
            Some(("/v1/messages", 3))
        );
        let mut tool_tiers = HashMap::new();
        tool_tiers.insert("bash".into(), 9u8);
        assert_eq!(classify_danger_tier("bash", &tool_tiers), 3);
        assert!(!tool_exceeds_minimum_tier(4, 3));
        let errors = endpoint_tier_key_errors(&HashMap::new(), &map);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains("0..=3"), "{errors:?}");
    }
}
