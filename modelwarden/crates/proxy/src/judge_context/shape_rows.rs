//! Rows for the shapes in which `e1abddbf` and `9f376af2` showed less than
//! the old binary's selection (review #19845, #19865; review #19866, #19869),
//! through real guarded collection of the grid's fixtures at every grid
//! budget. Each render is compared with the old binary's selection (the
//! floor alone, `FLOOR_ONLY`) by the text of the file's own section.
//!
//! - Size rows: a read whose old section ends with its size note (`[truncated:
//!   K of M]`, M the file's size) is shown with a note carrying M after its own
//!   text: `[truncated: K of M]` with K the bytes before it, or `[file size: M
//!   bytes]`. Never only the text, however whole: an end-of-file scalar the
//!   reader dropped, a masked value, a lossy decode, or a last line that is
//!   itself a footer with the real size.
//! - Literal rows: a passed script's 200th line shaped like a numeric note,
//!   the completeness note or the cut mark is file text: wherever the old
//!   section shows it, this binary's does, after the same bytes.

use super::collection_grid::{
    Fixture, LIMITS, LITERAL_LINES, budgets, case_config, cases, collect, last_files_at, sections,
};
use super::*;
use crate::wrapper_client::LoopbackWrapper;

/// A rendered prompt and where its referenced files begin (the renderer's
/// recorded start).
type Rendered<'a> = (&'a str, usize);

/// `prompt`'s section bodies for the file named `name`, in order.
fn bodies((prompt, files_at): Rendered, name: &str) -> Vec<String> {
    sections(prompt, files_at)
        .into_iter()
        .filter(|(_, path, ..)| path.rsplit('/').next() == Some(name))
        .map(|(.., body)| body)
        .collect()
}

/// Whether `body` ends with a note this binary wrote carrying `size`: a
/// `[truncated: K of size]` line with K the read's bytes before it (a cut
/// mark between them is not the read's), or a `[file size: size bytes]` line.
fn carries_size(body: &str, size: u64) -> bool {
    let Some((before, line)) = body.rsplit_once('\n') else {
        return false;
    };
    let own = before
        .strip_suffix(SCRIPT_CUT_MARK)
        .or_else(|| before.strip_suffix(FILE_CUT_MARK))
        .unwrap_or(before);
    line == format!("[file size: {size} bytes]")
        || line == format!("[truncated: {} of {size}]", own.len())
}

/// Renders `case` under `limits` at every grid budget as this binary does
/// and as the old binary's selection does, calling `check(budget, tip,
/// floor)` with both prompts.
async fn sweep(case_name: &str, limits_name: &str, mut check: impl FnMut(u32, Rendered, Rendered)) {
    let fixture = Fixture::new();
    let all = cases(&fixture);
    let case = all
        .iter()
        .find(|case| case.name == case_name)
        .expect("the case exists");
    let limits = LIMITS
        .iter()
        .find(|limits| limits.name == limits_name)
        .expect("the limit set exists");
    let wrapper = LoopbackWrapper::default();
    let (call, context) = collect(&fixture, &wrapper, limits, case).await;
    for budget in budgets() {
        let config = case_config(limits, budget, case);
        let render = |floor_only: bool| {
            FLOOR_ONLY.with(|flag| flag.set(floor_only));
            let prompt = render_judge_prompt(&call, &HeuristicVerdict::Allow, &context, &config).0;
            FLOOR_ONLY.with(|flag| flag.set(false));
            (prompt, last_files_at())
        };
        let (tip, floor) = (render(false), render(true));
        check(budget, (&tip.0, tip.1), (&floor.0, floor.1));
    }
}

/// The size row for `file` of `case` at a saved 0 lines: wherever the old
/// section ends with the file's size, this binary's carries it.
async fn size_row(case_name: &str, file: &str) {
    let fixture = Fixture::new();
    cases(&fixture);
    let size = ["repo", "tools"]
        .iter()
        .find_map(|dir| std::fs::metadata(fixture.tools().with_file_name(dir).join(file)).ok())
        .expect("the fixture file exists")
        .len();
    let mut old_size = 0;
    sweep(case_name, "m0-l0-p300", |budget, tip, floor| {
        let (new, old) = (bodies(tip, file), bodies(floor, file));
        for (at, before) in old.iter().enumerate() {
            if !before.ends_with(&format!(" of {size}]")) {
                continue;
            }
            old_size += 1;
            let after = new
                .get(at)
                .unwrap_or_else(|| panic!("{case_name} budget {budget}: {file} #{at} is gone"));
            assert!(
                carries_size(after, size),
                "{case_name} budget {budget}: {file} #{at} lost its size {size}: {:?}",
                &after[after.len().saturating_sub(120)..]
            );
        }
    })
    .await;
    assert!(
        old_size > 0,
        "positive control: the old selection showed {file}'s size"
    );
}

/// review #19865 (1): an end-of-file scalar the bounded reader drops.
#[tokio::test]
async fn an_end_of_file_scalar_read_keeps_the_old_size() {
    size_row("eof-cap", "eof-cap.txt").await;
}

/// review #19865 (2): a read the guard masks.
#[tokio::test]
async fn a_masked_read_keeps_the_old_size() {
    size_row("masked-read", "masked.txt").await;
}

/// review #19871: a read whose last line is a footer with the file's size.
#[tokio::test]
async fn a_footer_with_the_real_size_is_never_the_note() {
    size_row("footer-m", "footer-m.txt").await;
}

/// Round 9 (review #19845): a read decoded lossily, locally and through a
/// remote peer as an executed script.
#[tokio::test]
async fn a_lossy_read_keeps_the_old_size() {
    size_row("lossy-read", "lossy.txt").await;
    size_row("remote-lossy", "lossy-run.sh").await;
}

/// Each literal line, with the line count left out, in both limit sets
/// that leave it out: wherever the old section shows the whole line, this
/// binary's shows it after the same bytes, fitted or not.
#[tokio::test]
async fn a_passed_scripts_line_shaped_like_a_note_or_mark_is_kept() {
    for (case_name, literal) in LITERAL_LINES {
        let file = format!("{case_name}.sh");
        let line = format!("\n{literal}\n");
        let mut beside_fit = 0;
        for limits in ["m0-lomit-p300", "momit-lomit-pomit"] {
            sweep(case_name, limits, |budget, tip, floor| {
                let (new, old) = (bodies(tip, &file), bodies(floor, &file));
                for (at, before) in old.iter().enumerate() {
                    let Some(found) = before.find(&line) else {
                        continue;
                    };
                    let end = found + line.len();
                    let after = new.get(at).unwrap_or_else(|| {
                        panic!("{case_name}/{limits} budget {budget}: {file} #{at} is gone")
                    });
                    assert!(
                        after.starts_with(&before[..end]),
                        "{case_name}/{limits} budget {budget}: {file} #{at} lost the bytes \
                         through its literal line"
                    );
                    if tip.0.contains(SCRIPTS_CUT_NOTE) {
                        beside_fit += 1;
                    }
                }
            })
            .await;
        }
        assert!(
            beside_fit > 0,
            "positive control ({case_name}): the old selection showed the whole line where \
             this binary fitted the scripts"
        );
    }
}
