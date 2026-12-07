//! review #19817, review #19818: every cut of a read, at any length, keeps
//! the read note the old binary showed for it (its total, `of unknown`, or
//! that its completeness is unknown) and at least as many of its bytes.
//! Each row renders one synthetic context across a sweep of budgets, both as
//! this binary shows it and as the old binary did (the floor alone, the port
//! the floor grid checks), and compares them section by section; every
//! render also runs the renderer's own check of the same rule.

use serde_json::json;

use super::*;

const PATH: &str = "/example.test/repo/deploy.sh";
const INNER: &str = "/example.test/repo/inner.sh";

fn config(budget: u32) -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "test",
        "heuristics_only": true,
        "judge": {
            "provider_chain": [],
            "share_file_contents": true,
            "blocked_prefixes": [],
            "include_tool_args": false,
            "context_token_budget": budget,
            "context_messages": 0,
            "script_inspection_lines": 0,
            "tool_part_truncation": 300
        },
        "audit": {"log_dir": "/tmp", "retention_days": 7}
    }))
    .expect("row config parses")
}

fn token(item: u32, n: usize) -> String {
    format!("k07{item:02}x{n:05}")
}

/// `count` script lines, each ending in its token, so a cut inside a line
/// loses that line's token.
fn lines(item: u32, count: usize) -> String {
    (0..count)
        .map(|n| format!("echo padding padding {}", token(item, n)))
        .collect::<Vec<_>>()
        .join("\n")
}

/// A read of `total` bytes showing `text`: its text and the shape hydration
/// records with it (the note typed, never read back: review #19845).
fn read(text: &str, total: &str) -> (String, ReadShape) {
    ReadShape::read(text, Some(ReadNote::Total(total.into())))
}

/// A read showing `text` whose completeness the reader did not report.
fn unsure(text: &str) -> (String, ReadShape) {
    ReadShape::read(text, Some(ReadNote::CompletenessUnknown))
}

/// Text that is all the read's own, nothing written after it.
fn plain(text: &str) -> (String, ReadShape) {
    (text.to_owned(), ReadShape::own(text))
}

fn script(path: &str, (content, shape): (String, ReadShape), level: u8) -> ReferencedScriptSnippet {
    ReferencedScriptSnippet {
        path: Some(path.into()),
        truncated: true,
        origin: (level > 0).then(|| "run by deploy.sh".to_string()),
        level,
        content,
        shape,
        budget_role: Default::default(),
    }
}

struct Render {
    budget: u32,
    /// This binary's prompt.
    tip: String,
    /// The old binary's: the floor alone.
    floor: String,
}

/// A context with this binary's `scripts`, the old binary's `legacy` and one
/// 4 KB user row, rendered at every budget in `budgets`.
fn renders(
    scripts: Vec<ReferencedScriptSnippet>,
    legacy: Vec<ReferencedScriptSnippet>,
    budgets: impl Iterator<Item = u32>,
) -> Vec<Render> {
    let call = ToolCall {
        provider: "openai".into(),
        call_id: "call-fit-note".into(),
        name: "bash".into(),
        arguments: json!({"command": format!("bash {PATH}")}),
        index: Some(0),
    };
    let body = json!({"messages": [{
        "role": "user",
        "content": format!("please deploy {}", "w".repeat(4_000)),
    }]});
    let saved = config(4_000);
    let mut context = JudgeContext::from_request(&call, &saved, Some(&body));
    context.referenced_files = Vec::new();
    context.referenced_scripts = scripts;
    super::grid_shim::set_legacy(&mut context, &saved, Vec::new(), legacy);
    assert!(context.legacy_items.is_some(), "positive control: a floor");
    let render = |config: &ModelWardenConfig, floor_only: bool| {
        FLOOR_ONLY.with(|flag| flag.set(floor_only));
        let prompt = render_judge_prompt(&call, &HeuristicVerdict::Allow, &context, config).0;
        FLOOR_ONLY.with(|flag| flag.set(false));
        prompt
    };
    budgets
        .map(|budget| {
            let config = config(budget);
            Render {
                budget,
                tip: render(&config, false),
                floor: render(&config, true),
            }
        })
        .collect()
}

/// The section of `prompt` showing the script at `path`, if shown.
fn section<'a>(prompt: &'a str, path: &str) -> Option<&'a str> {
    let head = format!("### Script: {path}");
    let at = prompt.find(&head)?;
    let rest = &prompt[at + head.len()..];
    Some(&rest[..rest.find("\n### ").unwrap_or(rest.len())])
}

/// Every row token in `text`.
fn tokens(text: &str) -> Vec<&str> {
    text.match_indices("k07")
        .filter_map(|(at, _)| text.get(at..at + 11))
        .collect()
}

/// What a section says of the read's total, if anything: `of M]` from its
/// note, or the completeness note. A size note (`[file size: M bytes]`)
/// carries a known `of M]` ([`assert_floor_kept`]).
fn total(text: &str) -> Option<String> {
    if text.contains(COMPLETENESS_UNKNOWN_NOTE) {
        return Some(COMPLETENESS_UNKNOWN_NOTE.to_string());
    }
    let at = text.rfind("\n[truncated: ")?;
    let note = &text[at..];
    let end = note.find(']')?;
    let of = note[..end].find(" of ")?;
    Some(note[of..=end].to_string())
}

/// The bar, at each budget: this binary's section of the script at `path`
/// holds every token and the total the old binary's did. Returns how many
/// budgets showed the old binary's total beside a cut this binary fitted
/// (its first token, not its last `last`): the case review #19817 found.
fn assert_floor_kept(renders: &[Render], path: &str, first: &str, last: &str) -> usize {
    let mut fitted_beside_total = 0;
    for Render { budget, tip, floor } in renders {
        let Some(old) = section(floor, path) else {
            continue;
        };
        let new = section(tip, path)
            .unwrap_or_else(|| panic!("budget {budget}: the old binary showed {path}"));
        for token in tokens(old) {
            assert!(
                new.contains(token),
                "budget {budget}: {token} is gone: {new:?} under {old:?}"
            );
        }
        if let Some(total) = total(old) {
            // A known total M is carried by `K of M` or, on a version this
            // binary did not cut, by `[file size: M bytes]` (round 10).
            let size = total
                .strip_prefix(" of ")
                .and_then(|rest| rest.strip_suffix(']'))
                .filter(|m| m.bytes().all(|byte| byte.is_ascii_digit()))
                .map(|m| format!("\n[file size: {m} bytes]"));
            assert!(
                new.contains(&total) || size.is_some_and(|size| new.contains(&size)),
                "budget {budget}: the total {total:?} is gone: {new:?} under {old:?}"
            );
            if new.contains(first) && !new.contains(last) && new.contains(SCRIPT_CUT_MARK) {
                fitted_beside_total += 1;
            }
        }
    }
    fitted_beside_total
}

/// reviewer's case: a preliminary script read (a remote wrapper's cut, with its
/// own total) that the old binary read at 0 lines (`0 of 9000`), the same
/// saved 0/0/300 and a user row. Wherever the fit keeps the script's
/// beginning, its section still says the total.
#[test]
fn a_fitted_script_keeps_the_total_the_old_binary_showed() {
    let renders = renders(
        vec![script(PATH, read(&lines(1, 150), "9000"), 0)],
        vec![script(PATH, read("", "9000"), 0)],
        (300..8_000).step_by(13),
    );
    let fitted = assert_floor_kept(&renders, PATH, &token(1, 0), &token(1, 149));
    assert!(
        fitted > 0,
        "positive control: a fitted cut where base showed the total"
    );
}

/// A fitted cut never keeps fewer of the read's bytes than the old binary
/// showed (review #19817: the length check counted the cut mark as text):
/// the old read is the first 50 lines with its note.
#[test]
fn a_fitted_script_never_keeps_fewer_bytes_than_its_floor() {
    let renders = renders(
        vec![script(PATH, read(&lines(2, 150), "9000"), 0)],
        vec![script(PATH, read(&lines(2, 50), "9000"), 0)],
        (300..8_000).step_by(3),
    );
    let fitted = assert_floor_kept(&renders, PATH, &token(2, 0), &token(2, 149));
    assert!(fitted > 0, "positive control: a fitted cut past the floor");
}

/// `of unknown` and the completeness note are kept like a total.
#[test]
fn a_fitted_script_keeps_an_unknown_total_and_unknown_completeness() {
    let unknown = renders(
        vec![script(PATH, read(&lines(3, 150), "unknown"), 0)],
        vec![script(PATH, read("", "unknown"), 0)],
        (300..8_000).step_by(13),
    );
    assert!(
        assert_floor_kept(&unknown, PATH, &token(3, 0), &token(3, 149)) > 0,
        "positive control: a fitted cut of a read of unknown size"
    );
    let completeness = renders(
        vec![script(PATH, unsure(&lines(4, 150)), 0)],
        vec![script(PATH, unsure(&lines(4, 20)), 0)],
        (300..8_000).step_by(13),
    );
    assert!(
        assert_floor_kept(&completeness, PATH, &token(4, 0), &token(4, 149)) > 0,
        "positive control: a fitted cut of a read of unknown completeness"
    );
}

/// A script another one runs is shed to its floor first (level 1): that
/// floor keeps the old read's tokens and its total.
#[test]
fn a_nested_script_shed_to_its_floor_keeps_its_total() {
    let parent = lines(6, 30);
    let renders = renders(
        vec![
            script(PATH, plain(&parent), 0),
            script(INNER, read(&lines(5, 120), "9000"), 1),
        ],
        vec![
            script(PATH, plain(&parent), 0),
            script(INNER, read(&lines(5, 20), "9000"), 1),
        ],
        (300..8_000).step_by(13),
    );
    assert_floor_kept(&renders, INNER, &token(5, 0), &token(5, 119));
    assert!(
        renders.iter().any(|render| {
            section(&render.tip, INNER)
                .is_some_and(|text| text.contains(&token(5, 19)) && !text.contains(&token(5, 21)))
        }),
        "positive control: the nested script was lowered to its floor"
    );
}

/// An old read whose text is not where this binary's begins keeps its own
/// slot beside this binary's read: whatever of it the old binary showed,
/// its note included, stays.
#[test]
fn an_old_read_that_is_not_a_prefix_keeps_its_note() {
    let legacy = read(&lines(8, 10), "9000");
    let renders = renders(
        vec![script(PATH, read(&lines(7, 150), "9000"), 0)],
        vec![script(PATH, legacy.clone(), 0)],
        (300..8_000).step_by(13),
    );
    let mut whole = 0;
    for Render { budget, tip, floor } in &renders {
        for token in tokens(floor) {
            assert!(tip.contains(token), "budget {budget}: {token} is gone");
        }
        if floor.contains(&legacy.0) {
            whole += 1;
            assert!(
                tip.contains(&legacy.0),
                "budget {budget}: the old read's note is gone"
            );
        }
    }
    assert!(
        whole > 0,
        "positive control: the old binary showed the read whole"
    );
}

/// review #19832: a peer's read that gave the size but not completeness. The
/// old binary showed the size; this binary's first selection, before any
/// fit, shows the size too, wherever the whole read fits the budget.
#[test]
fn a_read_of_known_size_and_unknown_completeness_keeps_the_old_size_at_first() {
    for (item, legacy) in [(9, read("", "9000")), (10, read(&lines(10, 50), "9000"))] {
        let renders = renders(
            vec![script(PATH, unsure(&lines(item, 150)), 0)],
            vec![script(PATH, legacy, 0)],
            (300..20_000).step_by(37),
        );
        assert_floor_kept(&renders, PATH, &token(item, 0), &token(item, 149));
        assert!(
            renders.iter().any(|render| {
                section(&render.tip, PATH).is_some_and(|text| text.contains(&token(item, 149)))
                    && section(&render.floor, PATH).is_some_and(|text| text.contains("of 9000]"))
            }),
            "positive control: the whole read fits where the old binary showed the size ({item})"
        );
    }
}

/// The same text with a different note: the floor is the old read and its
/// size, not this binary's equal-length text (review #19832: `floor_within`
/// took the equal-length case first).
#[test]
fn equal_text_with_a_different_note_floors_at_the_old_read() {
    let renders = renders(
        vec![script(PATH, unsure(&lines(11, 20)), 0)],
        vec![script(PATH, read(&lines(11, 20), "9000"), 0)],
        (300..20_000).step_by(37),
    );
    assert_floor_kept(&renders, PATH, &token(11, 0), &token(11, 19));
    assert!(
        renders.iter().any(
            |render| section(&render.floor, PATH).is_some_and(|text| text.contains("of 9000]"))
        ),
        "positive control: the old binary showed the size"
    );
}

/// A read whose text is empty after line normalization (a file of one empty
/// line) says it is whole; the old binary, reading 0 lines, showed its size
/// (`0 of 1`), and the prompt still does.
#[test]
fn an_empty_whole_read_keeps_the_old_size() {
    let mut empty = script(PATH, plain(""), 0);
    empty.truncated = false;
    let renders = renders(
        vec![empty],
        vec![script(PATH, read("", "1"), 0)],
        (300..20_000).step_by(37),
    );
    assert_floor_kept(&renders, PATH, "k0799x00000", "k0799x00001");
    assert!(
        renders
            .iter()
            .any(|render| section(&render.floor, PATH).is_some_and(|text| text.contains("of 1]"))),
        "positive control: the old binary showed the size"
    );
}
