//! Canonical thinking-level vocabulary and per-model resolution.
//!
//! ModelWarden exposes exactly six canonical API levels — `off`, `low`,
//! `medium`, `high`, `xhigh`, `max` — regardless of what wire names individual
//! providers use. Requests are resolved against a model's
//! [`ThinkingProfile`]: by default the supported level **nearest** to the
//! requested one wins on the canonical rank, and an exact tie goes to the
//! higher level ([`RoundingTie::Up`]). Every source follows the same rule,
//! including a profile built from the models.dev catalog: the owner's single
//! rounding rule (2026-10-20) supersedes I042.4's "a catalog profile never
//! raises an effort". [`RoundingMode::Ceiling`] restores the pre-2026-10-20
//! behaviour (smallest level at-or-above, else the highest below) as a
//! one-word rollback. Models with no profile are passed through untouched by
//! callers.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Canonical thinking levels, ordered weakest to strongest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThinkingLevel {
    Off,
    Low,
    Medium,
    High,
    XHigh,
    Max,
}

impl ThinkingLevel {
    /// All canonical levels in rank order.
    pub const ALL: [ThinkingLevel; 6] = [
        ThinkingLevel::Off,
        ThinkingLevel::Low,
        ThinkingLevel::Medium,
        ThinkingLevel::High,
        ThinkingLevel::XHigh,
        ThinkingLevel::Max,
    ];

    /// Position on the canonical scale, weakest (`0`, `off`) to strongest
    /// (`5`, `max`). Distances between ranks drive nearest rounding.
    pub fn rank(self) -> u8 {
        match self {
            ThinkingLevel::Off => 0,
            ThinkingLevel::Low => 1,
            ThinkingLevel::Medium => 2,
            ThinkingLevel::High => 3,
            ThinkingLevel::XHigh => 4,
            ThinkingLevel::Max => 5,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ThinkingLevel::Off => "off",
            ThinkingLevel::Low => "low",
            ThinkingLevel::Medium => "medium",
            ThinkingLevel::High => "high",
            ThinkingLevel::XHigh => "xhigh",
            ThinkingLevel::Max => "max",
        }
    }

    /// Parse a level name, folding provider synonyms onto canonical slots.
    ///
    /// Synonyms: `none` → Off, `minimal` → Low, `ultra` → Max. `xhigh`
    /// and `max` are distinct API efforts. `ultra` is accepted only as a
    /// provider-discovery alias for the strongest API slot; Codex's Ultra
    /// orchestration mode remains catalog metadata and is not an API effort.
    /// Unknown names return `None` (callers must pass unknown values
    /// through unchanged rather than guessing).
    pub fn parse(value: &str) -> Option<ThinkingLevel> {
        match value.trim().to_ascii_lowercase().as_str() {
            "off" | "none" => Some(ThinkingLevel::Off),
            "minimal" | "low" => Some(ThinkingLevel::Low),
            "medium" => Some(ThinkingLevel::Medium),
            "high" => Some(ThinkingLevel::High),
            "xhigh" => Some(ThinkingLevel::XHigh),
            "max" | "ultra" => Some(ThinkingLevel::Max),
            _ => None,
        }
    }

    /// Whether `value` is this level's canonical spelling rather than a
    /// compatibility alias. Used when discovery reports both forms so exact
    /// API names win independently of insertion order.
    pub fn is_canonical_name(self, value: &str) -> bool {
        value.trim().eq_ignore_ascii_case(self.as_str())
    }
}

/// How a provider accepts "how hard to think" (owner decision 2026-10-21).
///
/// `Levels` sends a level name on the provider's own field (`reasoning_effort`,
/// Anthropic `output_config.effort`, Gemini `thinking_level`). `BudgetTable`
/// sends a token budget from numbers the provider published. `BudgetRatio`
/// sends a share of the reply's allowance (OpenRouter's published rule) for a
/// provider that takes a budget but published no table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThinkingKind {
    Levels,
    BudgetTable,
    BudgetRatio,
}

impl ThinkingKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            ThinkingKind::Levels => "levels",
            ThinkingKind::BudgetTable => "budget_table",
            ThinkingKind::BudgetRatio => "budget_ratio",
        }
    }

    /// Parse the operator's `thinking.kind` value.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "levels" | "level" => Some(ThinkingKind::Levels),
            "budget_table" | "table" => Some(ThinkingKind::BudgetTable),
            "budget_ratio" | "budget" | "ratio" => Some(ThinkingKind::BudgetRatio),
            _ => None,
        }
    }
}

/// What the canonical `off` level becomes on a wire that has no `off` level.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThinkingOff {
    /// `thinking: {"type": "disabled"}` (Messages), `thinkingBudget: 0` (Gemini).
    #[default]
    Disabled,
    /// Sonnet 5.5's `thinking: {"type": "between_tools"}`.
    BetweenTools,
    /// The model cannot turn thinking off: send its weakest level instead.
    LowestLevel,
    /// OpenAI-style `reasoning_effort: "none"` (Gemini 2.5 Flash on the
    /// compatibility endpoint).
    EffortNone,
}

impl ThinkingOff {
    pub const fn as_str(self) -> &'static str {
        match self {
            ThinkingOff::Disabled => "disabled",
            ThinkingOff::BetweenTools => "between_tools",
            ThinkingOff::LowestLevel => "lowest",
            ThinkingOff::EffortNone => "effort_none",
        }
    }

    /// Parse the operator's `thinking.off_form` value.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "disabled" | "disable" => Some(ThinkingOff::Disabled),
            "between_tools" => Some(ThinkingOff::BetweenTools),
            "lowest" | "lowest_level" => Some(ThinkingOff::LowestLevel),
            "effort_none" | "none" => Some(ThinkingOff::EffortNone),
            _ => None,
        }
    }
}

/// How one model's wire expresses a thinking level.
///
/// Built from the operator's `thinking.kind`/`off_form` keys, a provider
/// report, the models.dev catalog, or [the built-in table], in that order
/// (owner decision 2026-10-21).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThinkingWire {
    pub kind: ThinkingKind,
    #[serde(default)]
    pub off: ThinkingOff,
    /// `BudgetTable`: the low/medium/high thinking-token budgets the provider
    /// published. `xhigh` and `max` use the highest number here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_table: Option<[u64; 3]>,
}

impl ThinkingWire {
    pub const fn levels(off: ThinkingOff) -> Self {
        Self {
            kind: ThinkingKind::Levels,
            off,
            budget_table: None,
        }
    }

    pub const fn budget_table(table: [u64; 3], off: ThinkingOff) -> Self {
        Self {
            kind: ThinkingKind::BudgetTable,
            off,
            budget_table: Some(table),
        }
    }

    pub const fn budget_ratio(off: ThinkingOff) -> Self {
        Self {
            kind: ThinkingKind::BudgetRatio,
            off,
            budget_table: None,
        }
    }

    /// The thinking-token budget this level asks for, before the reply's
    /// allowance is taken into account. `None` for `Levels` and `off`.
    ///
    /// `BudgetTable`: the provider's published numbers; `xhigh`/`max` take the
    /// highest number known.
    /// `BudgetRatio`: OpenRouter's published share of `max_tokens` — 20 %,
    /// 50 %, 80 %, and 95 % for `xhigh`/`max`.
    pub fn level_budget(self, level: ThinkingLevel, max_tokens: u64) -> Option<u64> {
        if level == ThinkingLevel::Off {
            return None;
        }
        match self.kind {
            ThinkingKind::Levels => None,
            ThinkingKind::BudgetTable => {
                let table = self.budget_table?;
                Some(match level {
                    ThinkingLevel::Off => return None,
                    ThinkingLevel::Low => table[0],
                    ThinkingLevel::Medium => table[1],
                    ThinkingLevel::High => table[2],
                    ThinkingLevel::XHigh | ThinkingLevel::Max => table[2],
                })
            }
            ThinkingKind::BudgetRatio => Some(match level {
                ThinkingLevel::Off => return None,
                ThinkingLevel::Low => max_tokens.saturating_mul(2) / 10,
                ThinkingLevel::Medium => max_tokens / 2,
                ThinkingLevel::High => max_tokens.saturating_mul(8) / 10,
                ThinkingLevel::XHigh | ThinkingLevel::Max => max_tokens.saturating_mul(95) / 100,
            }),
        }
    }
}

/// The smallest thinking budget Anthropic accepts (published minimum).
pub const MIN_THINKING_BUDGET: u64 = 1_024;
/// The largest thinking budget the ratio rule produces (OpenRouter's ceiling).
pub const MAX_RATIO_THINKING_BUDGET: u64 = 128_000;

/// Clamp a budget to what a `max_tokens` reply allows.
///
/// Anthropic requires the thinking budget to stay strictly below `max_tokens`
/// and to be at least [`MIN_THINKING_BUDGET`]. Returns `None` when the reply
/// allowance cannot hold a valid pair at all (for example `max_tokens` of 1024
/// and below), so the caller drops the thinking field instead of sending an
/// invalid one.
pub fn clamp_budget(budget: u64, max_tokens: u64) -> Option<u64> {
    let ceiling = max_tokens.checked_sub(1)?;
    if ceiling < MIN_THINKING_BUDGET {
        return None;
    }
    Some(
        budget
            .clamp(MIN_THINKING_BUDGET, MAX_RATIO_THINKING_BUDGET)
            .min(ceiling),
    )
}

/// What a route or model advertises to clients when its parts disagree.
///
/// `user_vocabulary` (the owner's rule, 2026-10-20 S8) presents the six
/// canonical levels to the user and lets every binding round the chosen level
/// to its own levels at forward time. `intersection` is the pre-2026-10-20
/// behaviour: advertise only the levels every binding supports, so a client can
/// never pick a level a later binding would have to adjust.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThinkingVocabulary {
    #[default]
    UserVocabulary,
    Intersection,
}

impl ThinkingVocabulary {
    pub const fn as_str(self) -> &'static str {
        match self {
            ThinkingVocabulary::UserVocabulary => "user_vocabulary",
            ThinkingVocabulary::Intersection => "intersection",
        }
    }

    /// Whether a route presents the fixed six-level vocabulary.
    pub const fn presents_user_vocabulary(self) -> bool {
        matches!(self, ThinkingVocabulary::UserVocabulary)
    }
}

/// The variant key that means "the model's own default": a reasoning-capable
/// model that reports no levels at all. It is deliberately *not* a
/// [`ThinkingLevel`]: it never becomes a wire value and never resolves against
/// a profile. Its variant carries an empty settings object, so a client that
/// selects it sends no effort field and the upstream default applies.
pub const DEFAULT_LEVEL_KEY: &str = "default";

/// The one advertised choice for a reasoning-capable model with no levels from
/// any source (owner decision 2026-10-20, point 4): `{"default": {}}`.
pub fn default_only_variants() -> serde_json::Value {
    let mut variants = serde_json::Map::new();
    variants.insert(
        DEFAULT_LEVEL_KEY.to_string(),
        serde_json::Value::Object(serde_json::Map::new()),
    );
    serde_json::Value::Object(variants)
}

/// The wire representation a resolved level maps to for a given model.
///
/// Some providers express "off" as a string (`"none"`), others require the
/// field to be absent entirely. `RemoveField` distinguishes those cases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum WireLevel {
    Str(String),
    RemoveField,
}

/// The set of thinking levels a model supports, each mapped to its wire value.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ThinkingProfile {
    pub supported: BTreeMap<ThinkingLevel, WireLevel>,
    /// Set only on a profile built from the models.dev catalog (I042.4). This is
    /// provenance for Trace and Replay: rounding itself no longer treats a
    /// catalog profile differently (owner decision 2026-10-20), so the catalog
    /// resolves through the same [`resolve`] rule as every other source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog: Option<CatalogMapping>,
}

/// Where a catalog-built profile came from: the catalog's provider id and the
/// import it was read from (`Catalog::fetched_at`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogMapping {
    pub provider: String,
    pub fetched_at: String,
}

impl ThinkingProfile {
    pub fn new(supported: BTreeMap<ThinkingLevel, WireLevel>) -> Self {
        Self {
            supported,
            catalog: None,
        }
    }

    /// Build a profile from (level-name, wire-value) pairs after synonym folding.
    /// Entries whose key fails to parse are rejected: use [`ThinkingLevel::parse`]
    /// upstream if pass-through semantics are needed instead.
    pub fn from_pairs<N>(pairs: impl IntoIterator<Item = (N, WireLevel)>) -> Self
    where
        N: AsRef<str>,
    {
        let mut selected: BTreeMap<ThinkingLevel, (bool, WireLevel)> = BTreeMap::new();
        for (name, wire) in pairs {
            let name = name.as_ref();
            if let Some(level) = ThinkingLevel::parse(name) {
                let exact = level.is_canonical_name(name);
                match selected.entry(level) {
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        entry.insert((exact, wire));
                    }
                    std::collections::btree_map::Entry::Occupied(mut entry)
                        if exact && !entry.get().0 =>
                    {
                        entry.insert((true, wire));
                    }
                    std::collections::btree_map::Entry::Occupied(_) => {}
                }
            }
        }
        let supported = selected
            .into_iter()
            .map(|(level, (_, wire))| (level, wire))
            .collect();
        Self::new(supported)
    }

    pub fn is_empty(&self) -> bool {
        self.supported.is_empty()
    }

    pub fn supports(&self, level: ThinkingLevel) -> bool {
        self.supported.contains_key(&level)
    }
}

/// How a requested level is mapped onto a profile's supported levels.
///
/// `Nearest` is the owner's rule (2026-10-20): the supported level closest on
/// the canonical rank wins, so `medium` on `{off, low, max}` sends `low`, not
/// `max`. `Ceiling` is the pre-2026-10-20 rule and exists only as a rollback
/// (`proxy.thinking_rounding`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoundingMode {
    #[default]
    Nearest,
    Ceiling,
}

impl RoundingMode {
    pub fn as_str(self) -> &'static str {
        match self {
            RoundingMode::Nearest => "nearest",
            RoundingMode::Ceiling => "ceiling",
        }
    }
}

/// Which supported level wins when two are equally near the requested one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoundingTie {
    /// The stronger of the two (owner decision, Q1: `low`+`high`, asked for
    /// `medium`, sends `high`).
    #[default]
    Up,
    /// The weaker of the two.
    Down,
}

impl RoundingTie {
    pub fn as_str(self) -> &'static str {
        match self {
            RoundingTie::Up => "up",
            RoundingTie::Down => "down",
        }
    }
}

/// The operator's rounding policy (`proxy.thinking_rounding` and
/// `proxy.thinking_rounding_tie`), carried to the forward path on the resolved
/// [`crate::types::ProviderEntry`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoundingPolicy {
    #[serde(default)]
    pub mode: RoundingMode,
    #[serde(default)]
    pub tie: RoundingTie,
}

impl RoundingPolicy {
    pub const NEAREST: Self = Self {
        mode: RoundingMode::Nearest,
        tie: RoundingTie::Up,
    };

    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Resolve a desired canonical level against a profile with the default policy
/// ([`RoundingPolicy::NEAREST`]).
///
/// Returns `None` when the profile is empty (unknown model); the caller then
/// passes the client's value through.
pub fn resolve(
    desired: ThinkingLevel,
    profile: &ThinkingProfile,
) -> Option<(ThinkingLevel, WireLevel)> {
    resolve_with(desired, profile, RoundingPolicy::default())
}

/// Resolve a desired canonical level against a profile under an explicit
/// rounding policy.
///
/// `Nearest`: every supported level is scored by `|rank(candidate) - rank
/// (desired)|`; the lowest score wins and an exact tie follows the policy's
/// tie-break, so `off` on a model without `off` lands on the weakest level it
/// has, `medium` on `{off, low, max}` lands on `low`, and `xhigh` on a model
/// whose strongest level is `max` lands on `max`.
///
/// `Ceiling`: the smallest supported rank ≥ desired wins; when nothing
/// at-or-above exists, the highest supported rank below wins.
///
/// Every profile source rounds identically, including a models.dev catalog
/// profile: the owner's rule supersedes I042.4's "never raise from the
/// catalog".
pub fn resolve_with(
    desired: ThinkingLevel,
    profile: &ThinkingProfile,
    policy: RoundingPolicy,
) -> Option<(ThinkingLevel, WireLevel)> {
    if let Some(wire) = profile.supported.get(&desired) {
        return Some((desired, wire.clone()));
    }
    if profile.supported.is_empty() {
        return None;
    }
    match policy.mode {
        RoundingMode::Nearest => {
            let wanted = desired.rank();
            let mut best: Option<(ThinkingLevel, WireLevel, u8)> = None;
            for (&level, wire) in &profile.supported {
                let distance = level.rank().abs_diff(wanted);
                let replace = match &best {
                    None => true,
                    Some((current, _, current_distance)) => {
                        // The map iterates weakest-first, so an equal distance
                        // keeps the weaker level unless the policy breaks the
                        // tie upward (the default).
                        let tie_upgrade = policy.tie == RoundingTie::Up
                            && distance == *current_distance
                            && level > *current;
                        distance < *current_distance || tie_upgrade
                    }
                };
                if replace {
                    best = Some((level, wire.clone(), distance));
                }
            }
            best.map(|(level, wire, _)| (level, wire))
        }
        RoundingMode::Ceiling => {
            // Round up: nearest supported rank strictly above the desired one.
            if let Some((&level, wire)) = profile
                .supported
                .range((
                    std::ops::Bound::Excluded(desired),
                    std::ops::Bound::Unbounded,
                ))
                .next()
            {
                return Some((level, wire.clone()));
            }
            // Clamp down: highest supported rank strictly below the desired one.
            profile
                .supported
                .range(..desired)
                .next_back()
                .map(|(&level, wire)| (level, wire.clone()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ThinkingLevel::{High, Low, Max, Medium, Off, XHigh};

    fn profile(levels: &[(ThinkingLevel, &str)]) -> ThinkingProfile {
        ThinkingProfile::new(
            levels
                .iter()
                .map(|(l, w)| (*l, WireLevel::Str((*w).to_string())))
                .collect(),
        )
    }

    #[test]
    fn parse_canonical_names() {
        assert_eq!(ThinkingLevel::parse("off"), Some(Off));
        assert_eq!(ThinkingLevel::parse("low"), Some(Low));
        assert_eq!(ThinkingLevel::parse("medium"), Some(Medium));
        assert_eq!(ThinkingLevel::parse("high"), Some(High));
        assert_eq!(ThinkingLevel::parse("xhigh"), Some(XHigh));
        assert_eq!(ThinkingLevel::parse("max"), Some(Max));
    }

    #[test]
    fn parse_folds_synonyms() {
        assert_eq!(ThinkingLevel::parse("none"), Some(Off));
        assert_eq!(ThinkingLevel::parse("minimal"), Some(Low));
        assert_eq!(ThinkingLevel::parse("ultra"), Some(Max));
    }

    #[test]
    fn parse_is_case_and_whitespace_tolerant() {
        assert_eq!(ThinkingLevel::parse("  XHIGH "), Some(XHigh));
        assert_eq!(ThinkingLevel::parse("Max"), Some(Max));
    }

    #[test]
    fn from_pairs_keeps_xhigh_and_max_distinct_and_prefers_exact_max() {
        for pairs in [
            vec![
                ("xhigh", WireLevel::Str("xhigh".into())),
                ("ultra", WireLevel::Str("ultra".into())),
                ("max", WireLevel::Str("max".into())),
            ],
            vec![
                ("max", WireLevel::Str("max".into())),
                ("ultra", WireLevel::Str("ultra".into())),
                ("xhigh", WireLevel::Str("xhigh".into())),
            ],
        ] {
            let profile = ThinkingProfile::from_pairs(pairs);
            assert_eq!(
                profile.supported.get(&XHigh),
                Some(&WireLevel::Str("xhigh".into()))
            );
            assert_eq!(
                profile.supported.get(&Max),
                Some(&WireLevel::Str("max".into()))
            );
        }
    }

    #[test]
    fn parse_rejects_unknown_level() {
        assert_eq!(ThinkingLevel::parse("gigahigh"), None);
        assert_eq!(ThinkingLevel::parse(""), None);
        assert_eq!(ThinkingLevel::parse("turbo"), None);
    }

    #[test]
    fn resolve_exact_match_wins() {
        let p = profile(&[(Off, "none"), (Low, "low"), (High, "high")]);
        assert_eq!(
            resolve(High, &p),
            Some((High, WireLevel::Str("high".into())))
        );
    }

    /// `medium` on `{off, low, high}` is an exact distance tie (one rank
    /// either side), so the default tie-break sends the stronger level.
    #[test]
    fn resolve_breaks_an_exact_tie_upward() {
        let p = profile(&[(Off, "none"), (Low, "low"), (High, "high")]);
        assert_eq!(
            resolve(Medium, &p),
            Some((High, WireLevel::Str("high".into())))
        );
    }

    #[test]
    fn resolve_rounds_up_from_off_when_off_unsupported() {
        // Always-thinking model with no off slot: off rounds up to low.
        let p = profile(&[(Low, "low"), (Medium, "medium")]);
        assert_eq!(resolve(Off, &p), Some((Low, WireLevel::Str("low".into()))));
    }

    #[test]
    fn resolve_clamps_when_nothing_above() {
        // No level above: the nearest (and only) candidate below wins.
        let p = profile(&[(Off, "none"), (Low, "low")]);
        assert_eq!(resolve(High, &p), Some((Low, WireLevel::Str("low".into()))));
        assert_eq!(
            resolve(XHigh, &p),
            Some((Low, WireLevel::Str("low".into())))
        );
    }

    #[test]
    fn resolve_picks_the_highest_below_not_the_lowest() {
        let p = profile(&[(Low, "low"), (High, "high")]);
        assert_eq!(
            resolve(XHigh, &p),
            Some((High, WireLevel::Str("high".into())))
        );
    }

    #[test]
    fn resolve_single_level_profile_always_lands_there() {
        let p = profile(&[(Medium, "medium")]);
        assert_eq!(
            resolve(Off, &p),
            Some((Medium, WireLevel::Str("medium".into())))
        );
        assert_eq!(
            resolve(XHigh, &p),
            Some((Medium, WireLevel::Str("medium".into())))
        );
    }

    #[test]
    fn resolve_empty_profile_is_none() {
        assert_eq!(resolve(Medium, &ThinkingProfile::default()), None);
    }

    #[test]
    fn remove_field_survives_resolve() {
        let mut supported = BTreeMap::new();
        supported.insert(Off, WireLevel::RemoveField);
        supported.insert(Low, WireLevel::Str("low".into()));
        let p = ThinkingProfile::new(supported);
        assert_eq!(resolve(Off, &p), Some((Off, WireLevel::RemoveField)));
    }

    #[test]
    fn from_pairs_folds_and_skips_unknown_keys() {
        let p = ThinkingProfile::from_pairs([
            ("none", WireLevel::Str("none".into())),
            ("max", WireLevel::Str("max".into())),
            ("bogus", WireLevel::Str("x".into())),
        ]);
        assert!(p.supports(Off));
        assert!(p.supports(Max));
        assert!(!p.supports(XHigh));
        assert!(!p.supports(Medium));
    }

    #[test]
    fn serde_level_serializes_lowercase() {
        let json = serde_json::to_string(&XHigh).expect("serialize");
        assert_eq!(json, "\"xhigh\"");
        let back: ThinkingLevel = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, XHigh);
    }

    #[test]
    fn serde_wire_level_round_trips_both_variants() {
        let s = serde_json::to_string(&WireLevel::Str("max".into())).expect("str");
        assert_eq!(
            serde_json::from_str::<WireLevel>(&s).expect("back"),
            WireLevel::Str("max".into())
        );
        let r = serde_json::to_string(&WireLevel::RemoveField).expect("remove");
        assert_eq!(
            serde_json::from_str::<WireLevel>(&r).expect("back"),
            WireLevel::RemoveField
        );
    }

    #[test]
    fn rank_ordering_matches_scale() {
        assert!(Off < Low && Low < Medium && Medium < High && High < XHigh && XHigh < Max);
        assert_eq!(
            ThinkingLevel::ALL.map(ThinkingLevel::rank),
            [0, 1, 2, 3, 4, 5],
            "ranks drive nearest rounding"
        );
    }

    /// Owner decision 2026-10-20 (S9): every source, the catalog included,
    /// rounds by the same nearest rule. I042.4's "a catalog profile never
    /// rounds up" no longer holds.
    #[test]
    fn catalog_profiles_follow_the_same_rounding_rule() {
        // Owner decision 2026-10-20 (S9): one rule for every source. The
        // catalog may now raise an effort, superseding I042.4's
        // "catalog profiles never round up".
        let mut catalog = profile(&[(Medium, "medium"), (High, "high")]);
        catalog.catalog = Some(CatalogMapping {
            provider: "example".into(),
            fetched_at: "2026-10-19T00:00:00Z".into(),
        });
        assert_eq!(
            resolve(Low, &catalog),
            Some((Medium, WireLevel::Str("medium".into())))
        );
        assert_eq!(
            resolve(Off, &catalog),
            Some((Medium, WireLevel::Str("medium".into())))
        );
        assert_eq!(
            resolve(Medium, &catalog),
            Some((Medium, WireLevel::Str("medium".into())))
        );
        assert_eq!(
            resolve(Max, &catalog),
            Some((High, WireLevel::Str("high".into())))
        );
        // Provenance does not change resolution either way.
        let plain = profile(&[(Medium, "medium"), (High, "high")]);
        for desired in ThinkingLevel::ALL {
            assert_eq!(resolve(desired, &catalog), resolve(desired, &plain));
        }
    }

    /// Owner decision 2026-10-21: a budget model takes a share of the reply's
    /// allowance, with Anthropic's minimum and the 128k ceiling.
    #[test]
    fn budget_ratio_matches_the_published_rule() {
        let wire = ThinkingWire::budget_ratio(ThinkingOff::Disabled);
        for (level, expected) in [
            (Low, 200_000),
            (Medium, 500_000),
            (High, 800_000),
            (XHigh, 950_000),
            (Max, 950_000),
        ] {
            assert_eq!(
                wire.level_budget(level, 1_000_000),
                Some(expected),
                "{level:?}"
            );
        }
        assert_eq!(wire.level_budget(Off, 1_000_000), None);
        // Clamped up to the published minimum, never above 128k, and always
        // strictly below max_tokens.
        assert_eq!(clamp_budget(1, 4096), Some(MIN_THINKING_BUDGET));
        assert_eq!(clamp_budget(500_000, 1_000_000), Some(128_000));
        assert_eq!(clamp_budget(4_000, 4_000), Some(3_999));
        assert_eq!(clamp_budget(4_000, 4_096), Some(4_000));
        // No valid pair exists: the caller must drop the field.
        assert_eq!(clamp_budget(4_000, 1_024), None);
        assert_eq!(clamp_budget(4_000, 1_025), Some(MIN_THINKING_BUDGET));
        assert_eq!(clamp_budget(4_000, 0), None);
    }

    /// The provider's published table wins over any share, and xhigh/max take
    /// the highest number the table knows.
    #[test]
    fn budget_table_uses_the_providers_numbers() {
        let wire = ThinkingWire::budget_table([1_024, 8_192, 24_576], ThinkingOff::LowestLevel);
        for (level, expected) in [
            (Low, 1_024),
            (Medium, 8_192),
            (High, 24_576),
            (XHigh, 24_576),
            (Max, 24_576),
        ] {
            assert_eq!(
                wire.level_budget(level, 1_000_000),
                Some(expected),
                "{level:?}"
            );
        }
        assert_eq!(wire.level_budget(Off, 1_000_000), None);
        assert_eq!(
            ThinkingWire::levels(ThinkingOff::Disabled).level_budget(High, 4096),
            None,
            "a levels model has no token budget"
        );
    }

    #[test]
    fn thinking_kind_and_off_forms_parse_and_round_trip() {
        assert_eq!(ThinkingKind::parse("levels"), Some(ThinkingKind::Levels));
        assert_eq!(
            ThinkingKind::parse("budget_table"),
            Some(ThinkingKind::BudgetTable)
        );
        assert_eq!(
            ThinkingKind::parse("budget_ratio"),
            Some(ThinkingKind::BudgetRatio)
        );
        assert_eq!(ThinkingKind::parse("tokens"), None);
        assert_eq!(
            ThinkingOff::parse("between_tools"),
            Some(ThinkingOff::BetweenTools)
        );
        assert_eq!(ThinkingOff::parse("lowest"), Some(ThinkingOff::LowestLevel));
        assert_eq!(
            ThinkingOff::parse("effort_none"),
            Some(ThinkingOff::EffortNone)
        );
        assert_eq!(ThinkingOff::parse("sometimes"), None);

        let wire = ThinkingWire::budget_table([1_024, 8_192, 24_576], ThinkingOff::BetweenTools);
        let json = serde_json::to_string(&wire).expect("serialize");
        assert_eq!(
            serde_json::from_str::<ThinkingWire>(&json).expect("deserialize"),
            wire
        );
        assert!(json.contains("\"kind\":\"budget_table\""));
        assert!(json.contains("\"off\":\"between_tools\""));
    }

    /// The owner's three literal examples (2026-10-20), with inert model ids.
    #[test]
    fn owner_rule_rounds_to_the_nearest_level() {
        // off with no off -> the next minimum (low).
        let no_off = profile(&[(Low, "low"), (High, "high")]);
        assert_eq!(resolve(Off, &no_off).map(|(level, _)| level), Some(Low));
        // medium on a model with only off/low/max -> low (nearest), not max.
        let off_low_max = profile(&[(Off, "none"), (Low, "low"), (Max, "max")]);
        assert_eq!(
            resolve(Medium, &off_low_max).map(|(level, _)| level),
            Some(Low)
        );
        // xhigh on a model whose top is max -> max.
        let top_is_max = profile(&[(Low, "low"), (High, "high"), (Max, "max")]);
        assert_eq!(
            resolve(XHigh, &top_is_max).map(|(level, _)| level),
            Some(Max)
        );
    }

    #[test]
    fn nearest_picks_the_nearer_below_when_the_gap_above_is_wider() {
        let two_level = profile(&[(Low, "low"), (Max, "max")]);
        assert_eq!(
            resolve(Medium, &two_level).map(|(level, _)| level),
            Some(Low)
        );
        let off_low_max = profile(&[(Off, "none"), (Low, "low"), (Max, "max")]);
        for (desired, expected) in [
            (Medium, Low),
            // high is two ranks from low and two from max: a tie, broken up.
            (High, Max),
            (XHigh, Max),
            (Max, Max),
            (Off, Off),
            (Low, Low),
        ] {
            assert_eq!(
                resolve(desired, &off_low_max).map(|(level, _)| level),
                Some(expected),
                "{desired:?} on off/low/max"
            );
        }
    }

    #[test]
    fn tie_breaks_up_by_default_and_down_on_request() {
        // low+high, asked for medium: an exact tie either way.
        let low_high = profile(&[(Low, "low"), (High, "high")]);
        let up = RoundingPolicy::default();
        let down = RoundingPolicy {
            mode: RoundingMode::Nearest,
            tie: RoundingTie::Down,
        };
        assert_eq!(
            resolve_with(Medium, &low_high, up).map(|(level, _)| level),
            Some(High)
        );
        assert_eq!(
            resolve_with(Medium, &low_high, down).map(|(level, _)| level),
            Some(Low)
        );
        assert_eq!(up, RoundingPolicy::NEAREST);
        assert!(up.is_default());
    }

    /// `ceiling` is the pre-2026-10-20 rule, kept as the one-word rollback.
    #[test]
    fn ceiling_mode_matches_the_old_resolution() {
        let ceiling = RoundingPolicy {
            mode: RoundingMode::Ceiling,
            tie: RoundingTie::Up,
        };
        assert!(!ceiling.is_default());
        let off_low_max = profile(&[(Off, "none"), (Low, "low"), (Max, "max")]);
        assert_eq!(
            resolve_with(Medium, &off_low_max, ceiling).map(|(level, _)| level),
            Some(Max),
            "ceiling rounds medium up to max on off/low/max"
        );
        assert_eq!(
            resolve_with(Medium, &off_low_max, RoundingPolicy::default()).map(|(level, _)| level),
            Some(Low)
        );
        // Both modes agree on the cases the owner's examples cover.
        let low_high = profile(&[(Low, "low"), (High, "high")]);
        for desired in ThinkingLevel::ALL {
            assert_eq!(
                resolve_with(desired, &low_high, ceiling),
                resolve_with(desired, &low_high, RoundingPolicy::default()),
                "{desired:?}"
            );
        }
        // And ceiling still clamps down when nothing is above.
        let off_low = profile(&[(Off, "none"), (Low, "low")]);
        assert_eq!(
            resolve_with(XHigh, &off_low, ceiling).map(|(level, _)| level),
            Some(Low)
        );
    }

    #[test]
    fn rounding_policy_round_trips_through_config_json() {
        assert_eq!(
            serde_json::from_str::<RoundingPolicy>("{\"mode\":\"ceiling\"}").expect("parse"),
            RoundingPolicy {
                mode: RoundingMode::Ceiling,
                tie: RoundingTie::Up
            }
        );
        assert_eq!(
            serde_json::from_str::<RoundingPolicy>("{\"tie\":\"down\"}").expect("parse"),
            RoundingPolicy {
                mode: RoundingMode::Nearest,
                tie: RoundingTie::Down
            }
        );
        assert!(RoundingMode::Nearest.as_str() == "nearest");
        assert!(RoundingTie::Down.as_str() == "down");
    }
}
