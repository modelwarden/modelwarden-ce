//! The port gate and the in-tree containment check for the floor (worker-1
//! #19500). `floor_grid_floor_only_dump` renders the floor alone (base's own
//! selection, ported), for comparison with base's real prompts. The two tests
//! below check, on every grid case and over a sweep of budgets, that the full
//! prompt holds every token the floor holds: the renderer only adds to it.
//! The last checks that the old binary's rows, found among the context's or
//! put back where the read dropped them, keep the conversation's order and
//! never show a row twice.

use std::collections::BTreeSet;

use super::floor_grid::{SETTINGS, Settings, case_context, cases, dump};
use super::*;

fn tokens(prompt: &str) -> BTreeSet<String> {
    let bytes = prompt.as_bytes();
    let mut found = BTreeSet::new();
    let mut at = 0;
    while at + 12 <= bytes.len() {
        let candidate = &bytes[at..at + 12];
        if candidate[0] == b'q'
            && candidate[1..5].iter().all(u8::is_ascii_digit)
            && candidate[5] == b'x'
            && candidate[6..11].iter().all(u8::is_ascii_digit)
        {
            found.insert(String::from_utf8_lossy(&candidate[..11]).into_owned());
            at += 11;
        } else {
            at += 1;
        }
    }
    found
}

fn render(case: &super::floor_grid::Case, settings: &Settings, floor_only: bool) -> String {
    FLOOR_ONLY.with(|flag| flag.set(floor_only));
    let (context, config) = case_context(case, settings);
    let (prompt, _) = render_judge_prompt(&case.call, &HeuristicVerdict::Allow, &context, &config);
    FLOOR_ONLY.with(|flag| flag.set(false));
    prompt
}

fn missing_from_full(case: &super::floor_grid::Case, settings: &Settings) -> Vec<String> {
    let floor = tokens(&render(case, settings, true));
    let full = tokens(&render(case, settings, false));
    floor.difference(&full).take(5).cloned().collect()
}

#[test]
#[ignore = "differential grid: run on demand with MW_FLOOR_GRID_OUT"]
fn floor_grid_floor_only_dump() {
    dump(|case, settings| render(case, settings, true));
}

#[test]
fn the_prompt_holds_the_floor_on_every_grid_case() {
    let mut failures = Vec::new();
    let mut checked = 0usize;
    for settings in &SETTINGS {
        for case in cases() {
            let missing = missing_from_full(&case, settings);
            if !missing.is_empty() {
                failures.push(format!("{} {}: {missing:?}", settings.name, case.name));
            }
            checked += 1;
        }
    }
    assert!(checked > 100, "positive control: {checked} cases checked");
    assert!(
        failures.is_empty(),
        "the prompt drops floor evidence: {failures:#?}"
    );
}

#[test]
fn the_prompt_holds_the_floor_over_a_budget_sweep() {
    let mut failures = Vec::new();
    for budget in [
        500, 800, 1_200, 1_700, 2_500, 3_500, 5_000, 7_000, 10_000, 14_000, 20_000,
    ] {
        for (messages, lines, parts) in [
            (Some(0), Some(0), Some(0)),
            (Some(3), Some(200), Some(300)),
            (Some(8), Some(0), Some(0)),
            (Some(0), Some(50), Some(100)),
            (None, None, None),
            (None, Some(0), None),
        ] {
            let settings = Settings {
                name: "sweep",
                budget: Some(budget),
                messages,
                lines,
                parts,
            };
            for case in cases() {
                let missing = missing_from_full(&case, &settings);
                if !missing.is_empty() {
                    failures.push(format!(
                        "{budget}/{messages:?}/{lines:?}/{parts:?} {}: {missing:?}",
                        case.name
                    ));
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "the prompt drops floor evidence: {failures:#?}"
    );
}

/// The first grid token of each conversation row, in prompt order.
fn row_tokens(prompt: &str) -> Vec<String> {
    let Some(start) = prompt.find("## Recent Conversation") else {
        return Vec::new();
    };
    let section = &prompt[start..];
    let end = section[1..]
        .find("\n## ")
        .map_or(section.len(), |at| at + 1);
    section[..end]
        .lines()
        .filter(|line| line.starts_with("- "))
        .filter_map(|line| tokens(line).into_iter().next())
        .collect()
}

#[test]
fn the_conversation_keeps_its_order_and_no_row_twice() {
    let mut failures = Vec::new();
    let mut rows_seen = 0usize;
    let mut sweep = Vec::new();
    for budget in [800, 2_000, 4_000, 16_000] {
        sweep.push(Settings {
            name: "rows",
            budget: Some(budget),
            messages: None,
            lines: None,
            parts: None,
        });
    }
    PUT_BACK.with(|count| count.set(0));
    for settings in SETTINGS.iter().chain(&sweep) {
        for case in cases() {
            let rows = row_tokens(&render(&case, settings, false));
            rows_seen += rows.len();
            // Each row's place in the request: rows go in that order, once.
            let body = case
                .body
                .as_ref()
                .map(serde_json::Value::to_string)
                .unwrap_or_default();
            let places: Vec<Option<usize>> = rows.iter().map(|token| body.find(token)).collect();
            let in_order = places.windows(2).all(|pair| match (pair[0], pair[1]) {
                (Some(older), Some(newer)) => older < newer,
                _ => true,
            });
            if !in_order {
                failures.push(format!("{} {}: {rows:?}", settings.name, case.name));
            }
        }
    }
    assert!(rows_seen > 100, "positive control: {rows_seen} rows seen");
    assert_eq!(
        PUT_BACK.with(std::cell::Cell::get),
        0,
        "an old-binary row was not found among the context's rows"
    );
    assert!(
        failures.is_empty(),
        "rows out of order or shown twice: {failures:#?}"
    );
}
