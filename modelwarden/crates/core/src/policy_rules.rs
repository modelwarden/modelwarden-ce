use std::collections::{BTreeMap, HashMap};

/// Longest-prefix segment-boundary path matching (14.1).
/// O(entries) scan; matches only at `/` boundaries.
pub fn resolve_longest_prefix<'a, V>(
    path: &str,
    entries: &'a BTreeMap<String, V>,
) -> Option<(&'a String, &'a V)> {
    let mut best: Option<(&String, &V)> = None;
    let mut best_len: usize = 0;

    for (prefix, value) in entries.iter() {
        let normalized_prefix = prefix.trim_end_matches('/');
        let normalized_path = path.trim_end_matches('/');
        let matches = normalized_prefix.is_empty()
            || normalized_path == normalized_prefix
            || (normalized_path.starts_with(normalized_prefix)
                && normalized_path.as_bytes().get(normalized_prefix.len()) == Some(&b'/'));

        if matches {
            let prefix_len = prefix.len();
            if prefix_len > best_len {
                best_len = prefix_len;
                best = Some((prefix, value));
            }
        }
    }

    best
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
    }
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
}
