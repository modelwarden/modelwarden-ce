//! Long-prompt price tiers: which tier one request falls in, and whether that
//! is certain. Pure functions over counts and thresholds; which price list
//! applies (the operator's, the catalog's, the record's own model) is decided
//! by the caller in `pricing.rs`.
//!
//! A tier applies to a request whose prompt is strictly longer than its
//! threshold: a prompt of exactly 100000 tokens is still at the base rate on a
//! 100000-token tier. Each request is priced on its own.

use super::pricing::{CacheTokens, MAX_CACHE_TOKENS_PER_REQUEST};

/// The most tiers one price may carry; a longer list is not used.
pub const MAX_PRICE_TIERS: usize = 4;

/// The prompt length a provider measures its long-prompt threshold against,
/// as a range: `low` and `high` differ only when the record does not say how
/// its cache tokens were counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PromptLength {
    pub low: u64,
    pub high: u64,
}

/// The prompt length of one request.
///
/// - Cache tokens beside the prompt (Anthropic): the prompt plus every cache
///   write and read, as Anthropic counts it ("a request's prompt length
///   counts all of its input tokens, including cache reads and cache
///   writes").
/// - Cache tokens inside the prompt (OpenAI, Gemini): the prompt alone; the
///   cached part is already in it and is never added twice.
/// - Unknown counting (a record from before cache pricing): from the prompt
///   alone up to the prompt plus its cache tokens.
///
/// A cache count above [`MAX_CACHE_TOKENS_PER_REQUEST`] is not trusted for
/// the length either: the upper end becomes unbounded, so any threshold above
/// the prompt makes the tier uncertain.
pub fn prompt_length(prompt_tokens: u64, cache: &CacheTokens) -> PromptLength {
    if cache.in_prompt == Some(true) {
        let absurd = cache.write > MAX_CACHE_TOKENS_PER_REQUEST;
        let high = if absurd {
            u64::MAX
        } else {
            prompt_tokens.saturating_add(cache.write)
        };
        let low = if absurd { prompt_tokens } else { high };
        return PromptLength { low, high };
    }
    let absurd =
        cache.write > MAX_CACHE_TOKENS_PER_REQUEST || cache.read > MAX_CACHE_TOKENS_PER_REQUEST;
    let with_cache = if absurd {
        u64::MAX
    } else {
        prompt_tokens
            .saturating_add(cache.write)
            .saturating_add(cache.read)
    };
    match cache.in_prompt {
        Some(false) if !absurd => PromptLength {
            low: with_cache,
            high: with_cache,
        },
        _ => PromptLength {
            low: prompt_tokens,
            high: with_cache,
        },
    }
}

/// The tier a request falls in: `index` is the highest tier whose threshold
/// the prompt is longer than (`None`: the base rate). `ambiguous` is set when
/// the two ends of the length fall in different tiers, so the choice is an
/// estimate; every threshold between them counts, not only the first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TierSelection {
    pub index: Option<usize>,
    pub ambiguous: bool,
}

/// Select a tier by its thresholds, which must be strictly ascending (see
/// [`usable_thresholds`]).
pub fn select_tier(thresholds: &[u64], length: PromptLength) -> TierSelection {
    let tier = |tokens: u64| thresholds.iter().rposition(|above| tokens > *above);
    let index = tier(length.low);
    TierSelection {
        index,
        ambiguous: index != tier(length.high),
    }
}

/// Whether a list of thresholds can be used: at most [`MAX_PRICE_TIERS`],
/// each above 0, strictly ascending.
pub fn usable_thresholds(thresholds: &[u64]) -> bool {
    thresholds.len() <= MAX_PRICE_TIERS
        && thresholds.first().is_none_or(|first| *first > 0)
        && thresholds.windows(2).all(|pair| pair[0] < pair[1])
}

/// Whether a request may be over a long-prompt threshold that has no price:
/// a flat price on a model whose provider bills longer prompts at another
/// rate. The request keeps the flat rate and is marked as an estimate.
pub fn may_cross(threshold: Option<u64>, length: PromptLength) -> bool {
    threshold.is_some_and(|threshold| length.high > threshold)
}

/// The long-prompt threshold a provider documents for a model, when it bills
/// longer prompts at another rate. It tells a flat price that a request is
/// over it; it never supplies a price.
///
/// Source: Anthropic's pricing page
/// (https://platform.claude.com/docs/en/about-claude/pricing, read
/// 2026-10-31): Claude Haiku 5.5 bills prompts over 100K tokens at the
/// long-prompt rates; the other current models list one rate. A dated
/// snapshot id counts as its model.
pub fn documented_threshold(model: &str) -> Option<u64> {
    let model = model.trim();
    let base = match model.rsplit_once('-') {
        Some((base, date)) if date.len() == 8 && date.bytes().all(|byte| byte.is_ascii_digit()) => {
            base
        }
        _ => model,
    };
    match base {
        "claude-haiku-5-5" => Some(100_000),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn beside(write: u64, read: u64) -> CacheTokens {
        CacheTokens {
            in_prompt: Some(false),
            write,
            write_1h: 0,
            read,
        }
    }

    /// Anthropic counts cache writes and reads toward the threshold; the
    /// threshold is strict (`>`), so exactly 100000 is still the base rate.
    #[test]
    fn beside_the_prompt_cache_tokens_count_toward_a_strict_threshold() {
        let haiku = [100_000];
        let at =
            |cache_reads: u64| select_tier(&haiku, prompt_length(60_000, &beside(0, cache_reads)));
        assert_eq!(
            at(40_000),
            TierSelection {
                index: None,
                ambiguous: false
            }
        );
        assert_eq!(
            at(40_001),
            TierSelection {
                index: Some(0),
                ambiguous: false
            }
        );
        // Writes count too.
        let length = prompt_length(60_000, &beside(40_001, 0));
        assert_eq!(select_tier(&haiku, length).index, Some(0));
    }

    /// Inside the prompt the cached part is already counted: a 120000-token
    /// prompt with 50000 cached is tiered once, at 120000, not 170000.
    #[test]
    fn inside_the_prompt_cache_tokens_are_not_counted_twice() {
        let inside = CacheTokens {
            in_prompt: Some(true),
            write: 0,
            write_1h: 0,
            read: 50_000,
        };
        assert_eq!(
            prompt_length(120_000, &inside),
            PromptLength {
                low: 120_000,
                high: 120_000
            }
        );
        assert_eq!(
            select_tier(&[100_000, 150_000], prompt_length(120_000, &inside)),
            TierSelection {
                index: Some(0),
                ambiguous: false
            }
        );
    }

    /// Unknown counting is checked against every threshold: crossing any
    /// extra one because of possible beside-cache tokens is ambiguous.
    #[test]
    fn unknown_counting_is_ambiguous_when_any_threshold_lies_between() {
        let legacy = |write: u64, read: u64| CacheTokens {
            in_prompt: None,
            write,
            write_1h: 0,
            read,
        };
        let thresholds = [100_000, 200_000];
        // 150000 alone, 250000 with cache: base tier 0 vs tier 1.
        let length = prompt_length(150_000, &legacy(100_000, 0));
        assert_eq!(
            select_tier(&thresholds, length),
            TierSelection {
                index: Some(0),
                ambiguous: true
            }
        );
        // Both ends above the last threshold: certain.
        let length = prompt_length(250_000, &legacy(50_000, 0));
        assert_eq!(
            select_tier(&thresholds, length),
            TierSelection {
                index: Some(1),
                ambiguous: false
            }
        );
        // No cache tokens: certain at the base.
        let length = prompt_length(90_000, &legacy(0, 0));
        assert_eq!(
            select_tier(&thresholds, length),
            TierSelection {
                index: None,
                ambiguous: false
            }
        );
        // Only the second threshold lies between the ends: still ambiguous.
        let length = prompt_length(150_000, &legacy(0, 60_000));
        assert!(select_tier(&thresholds, length).ambiguous);
    }

    /// Sums never overflow, and an absurd cache count makes any threshold
    /// above the prompt uncertain instead of trusting it.
    #[test]
    fn absurd_or_huge_counts_never_overflow_and_are_not_trusted() {
        let near_max = prompt_length(u64::MAX - 5, &beside(10, 10));
        assert_eq!(
            near_max,
            PromptLength {
                low: u64::MAX,
                high: u64::MAX
            }
        );
        let absurd = beside(MAX_CACHE_TOKENS_PER_REQUEST + 1, 0);
        let length = prompt_length(10, &absurd);
        assert_eq!(
            length,
            PromptLength {
                low: 10,
                high: u64::MAX
            }
        );
        assert!(select_tier(&[100_000], length).ambiguous);
        assert!(may_cross(Some(100_000), length));
    }

    #[test]
    fn thresholds_must_be_few_positive_and_strictly_ascending() {
        assert!(usable_thresholds(&[]));
        assert!(usable_thresholds(&[100_000, 200_000]));
        assert!(!usable_thresholds(&[0]));
        assert!(!usable_thresholds(&[200_000, 100_000]));
        assert!(!usable_thresholds(&[100_000, 100_000]));
        assert!(!usable_thresholds(&[1, 2, 3, 4, 5]));
    }

    #[test]
    fn only_documented_models_have_a_threshold() {
        assert_eq!(documented_threshold("claude-haiku-5-5"), Some(100_000));
        assert_eq!(
            documented_threshold("claude-haiku-5-5-20261001"),
            Some(100_000)
        );
        assert_eq!(documented_threshold("claude-sonnet-5-5"), None);
        assert_eq!(documented_threshold("claude-haiku-5-5-preview"), None);
        assert_eq!(documented_threshold("haiku"), None);
        assert!(!may_cross(
            None,
            PromptLength {
                low: 1,
                high: u64::MAX
            }
        ));
        assert!(!may_cross(
            Some(100_000),
            PromptLength {
                low: 1,
                high: 100_000
            }
        ));
        assert!(may_cross(
            Some(100_000),
            PromptLength {
                low: 1,
                high: 100_001
            }
        ));
        // An unusable catalog list that named no threshold (0): every
        // request with a prompt is over it, by design the conservative signal.
        assert!(may_cross(Some(0), PromptLength { low: 1, high: 1 }));
    }
}
