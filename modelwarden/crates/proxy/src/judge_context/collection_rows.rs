//! Rows for review #19588 (1), through guarded collection: the floor is the
//! old binary's selection over the old binary's own files and scripts,
//! which the judge stage collects again at the old line cap from the same
//! admitted reads. The base-against-tip comparison is `collection_grid`.

use std::collections::BTreeSet;

use super::collection_grid::{Fixture, LIMITS, budgets, cases, collect, config};
use super::*;
use crate::wrapper_client::LoopbackWrapper;

fn token_set(prompt: &str) -> BTreeSet<String> {
    let bytes = prompt.as_bytes();
    let mut found = BTreeSet::new();
    let mut at = 0;
    while at + 11 <= bytes.len() {
        let window = &bytes[at..at + 11];
        if window[0] == b'k'
            && window[1..5].iter().all(u8::is_ascii_digit)
            && window[5] == b'x'
            && window[6..11].iter().all(u8::is_ascii_digit)
        {
            found.insert(String::from_utf8_lossy(window).into_owned());
            at += 11;
        } else {
            at += 1;
        }
    }
    found
}

fn limits(name: &str) -> &'static super::collection_grid::Limits {
    LIMITS.iter().find(|limits| limits.name == name).unwrap()
}

/// reviewer's first shape: at a saved 0 the old binary still read an executed
/// script whole, so its last line is in the floor beside a large user row.
#[tokio::test]
async fn an_executed_script_read_whole_keeps_its_tail_at_a_saved_zero() {
    let fixture = Fixture::new();
    let wrapper = LoopbackWrapper::default();
    let case = cases(&fixture)
        .into_iter()
        .find(|case| case.name == "executed-whole")
        .unwrap();
    let limits = limits("m0-l0-p300");
    let (call, context) = collect(&fixture, &wrapper, limits, &case).await;
    let legacy = context.legacy_items.as_ref().expect("the old cap differs");
    assert!(
        legacy
            .referenced_scripts
            .iter()
            .any(|script| script.content.contains("k0101x00179")),
        "the old binary's collection read the script whole"
    );
    let config = config(limits, 4_000);
    let prompt = render_judge_prompt(&call, &HeuristicVerdict::Allow, &context, &config).0;
    assert!(prompt.contains("k0101x00179"), "the script's tail is shed");
}

/// reviewer's second shape: the old binary cut a passed script at 200 lines,
/// so it never found the child the script runs after that line, and that
/// child is not in the floor's inputs.
#[tokio::test]
async fn a_child_only_this_binary_finds_is_not_in_the_floors_inputs() {
    let fixture = Fixture::new();
    let wrapper = LoopbackWrapper::default();
    let case = cases(&fixture)
        .into_iter()
        .find(|case| case.name == "passed-child")
        .unwrap();
    let (_, context) = collect(&fixture, &wrapper, limits("momit-lomit-pomit"), &case).await;
    let child = |scripts: &[ReferencedScriptSnippet]| {
        scripts.iter().any(|script| {
            script
                .path
                .as_deref()
                .is_some_and(|path| path.ends_with("child.sh"))
        })
    };
    assert!(child(&context.referenced_scripts), "this binary finds it");
    let legacy = context.legacy_items.as_ref().expect("the old cap differs");
    assert!(!child(&legacy.referenced_scripts), "the old binary did not");
}

/// Over every collected case, limit set and a sweep of budgets, the prompt
/// holds every token its floor holds.
#[tokio::test]
async fn the_prompt_holds_the_floor_through_collection() {
    let fixture = Fixture::new();
    let wrapper = LoopbackWrapper::default();
    let budgets: Vec<u32> = budgets().into_iter().step_by(13).collect();
    let mut failures = Vec::new();
    let mut checked = 0usize;
    for limits in &LIMITS {
        for case in cases(&fixture) {
            let (call, context) = collect(&fixture, &wrapper, limits, &case).await;
            for &budget in &budgets {
                let config = config(limits, budget);
                FLOOR_ONLY.with(|flag| flag.set(true));
                let floor =
                    render_judge_prompt(&call, &HeuristicVerdict::Allow, &context, &config).0;
                FLOOR_ONLY.with(|flag| flag.set(false));
                let full =
                    render_judge_prompt(&call, &HeuristicVerdict::Allow, &context, &config).0;
                let lost: Vec<_> = token_set(&floor)
                    .difference(&token_set(&full))
                    .take(3)
                    .cloned()
                    .collect();
                if !lost.is_empty() {
                    failures.push(format!("{} {} {budget}: {lost:?}", limits.name, case.name));
                }
                checked += 1;
            }
        }
    }
    assert!(checked > 1_000);
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
