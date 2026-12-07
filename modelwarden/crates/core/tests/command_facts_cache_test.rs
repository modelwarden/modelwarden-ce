//! `FactsCache` (shared-command-parser D9, T3.3). Inputs are harmless
//! placeholders.

use mw_core::command_facts::cache::{MAX_ENTRIES, MAX_TOTAL_WORK};
use mw_core::command_facts::{CommandFacts, Completeness, Dialect, FactsCache, GapKind, analyze};
use mw_core::command_normalizer::CommandNormalizer;

fn programs(facts: &CommandFacts) -> Vec<&str> {
    facts
        .executions
        .iter()
        .map(|execution| execution.program.normalized.as_str())
        .collect()
}

fn is_budget_only(facts: &CommandFacts) -> bool {
    matches!(
        &facts.completeness,
        Completeness::Partial(gaps) if gaps.len() == 1 && gaps[0].kind == GapKind::Budget
    ) && facts.executions.is_empty()
}

#[test]
fn cache_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<FactsCache>();
}

#[test]
fn a_second_get_adds_no_work_and_returns_the_same_facts() {
    let cache = FactsCache::new();
    let text = "if true; then mwmarkercmd --go; fi | mwmarkertwo";
    let first = cache.get(Dialect::PosixShell, text);
    let spent = cache.work_units();
    assert!(spent > 0);
    assert_eq!(spent, first.work_units);
    let second = cache.get(Dialect::PosixShell, text);
    assert_eq!(cache.work_units(), spent, "a cached key adds no work");
    assert!(std::sync::Arc::ptr_eq(&first, &second));
    assert_eq!(*first, analyze(Dialect::PosixShell, text));
}

#[test]
fn keys_are_independent() {
    let cache = FactsCache::new();
    let shell = cache.get(Dialect::PosixShell, "mwmarkercmd --go");
    let prose = cache.get(Dialect::Prose, "mwmarkercmd --go");
    let other = cache.get(Dialect::PosixShell, "mwmarkertwo --go");
    assert_eq!(programs(&shell), ["mwmarkercmd"]);
    assert!(prose.executions.is_empty());
    assert_eq!(prose.completeness, Completeness::Complete);
    assert_eq!(programs(&other), ["mwmarkertwo"]);
    // Asking again in another order changes nothing.
    assert_eq!(cache.get(Dialect::PosixShell, "mwmarkercmd --go"), shell);
}

#[test]
fn the_entry_cap_yields_budget_facts_without_analysis() {
    let cache = FactsCache::new();
    for index in 0..MAX_ENTRIES {
        let facts = cache.get(Dialect::PosixShell, &format!("mwmarkercmd {index}"));
        assert_eq!(programs(&facts), ["mwmarkercmd"]);
    }
    let spent = cache.work_units();
    let over = cache.get(Dialect::PosixShell, "mwmarkertwo --go");
    assert!(is_budget_only(&over), "{over:?}");
    assert_eq!(cache.work_units(), spent, "nothing analysed past the cap");
    // Keys analysed before the cap are still served.
    assert_eq!(
        programs(&cache.get(Dialect::PosixShell, "mwmarkercmd 0")),
        ["mwmarkercmd"]
    );
}

#[test]
fn the_work_cap_yields_budget_facts_and_bounds_total_work() {
    let cache = FactsCache::new();
    // Long harmless lines: each analysis spends a large share of the cap.
    let line = |index: usize| format!("mwmarkercmd {index}{}", " mw-arg".repeat(9_000));
    let raw = cache.get(Dialect::PosixShell, &line(0));
    let raw_before = (*raw).clone();
    let mut capped = 0;
    for index in 1..MAX_ENTRIES {
        let facts = cache.get(Dialect::PosixShell, &line(index));
        if is_budget_only(&facts) {
            capped += 1;
        }
        assert!(cache.work_units() <= MAX_TOTAL_WORK);
    }
    assert!(capped > 0, "the work cap was never reached");
    assert_eq!(*cache.get(Dialect::PosixShell, &line(0)), raw_before);
}

#[test]
fn a_normalizer_variant_has_its_own_facts_and_leaves_the_raw_facts_alone() {
    let normalizer = CommandNormalizer::new();
    let raw = r"\x6dwmarkercmd --go";
    let variant = normalizer.normalize(raw).normalized;
    assert_ne!(variant, raw, "the escaped spelling has a decoded variant");

    let cache = FactsCache::new();
    let raw_facts = cache.get(Dialect::PosixShell, raw);
    let raw_before = (*raw_facts).clone();
    assert!(!programs(&raw_facts).contains(&"mwmarkercmd"));
    let variant_facts = cache.get(Dialect::PosixShell, &variant);
    assert_eq!(programs(&variant_facts), ["mwmarkercmd"]);
    assert_eq!(*cache.get(Dialect::PosixShell, raw), raw_before);
}

#[test]
fn a_large_input_with_many_variants_stays_within_the_cap() {
    let normalizer = CommandNormalizer::new();
    let raw = format!("mwmarkercmd --go; {}", r"echo \x6dw-a; ".repeat(4_600));
    assert!(raw.len() <= 64 * 1024 + 64);
    let cache = FactsCache::new();
    let raw_facts = cache.get(Dialect::PosixShell, &raw);
    let raw_before = (*raw_facts).clone();
    let normalized = normalizer.normalize(&raw).normalized;
    for round in 0..MAX_ENTRIES {
        let variant = format!("{normalized} # {round}");
        cache.get(Dialect::PosixShell, &variant);
        assert!(cache.work_units() <= MAX_TOTAL_WORK);
    }
    assert_eq!(*cache.get(Dialect::PosixShell, &raw), raw_before);
    assert_eq!(raw_before.executions[0].program.normalized, "mwmarkercmd");
}
