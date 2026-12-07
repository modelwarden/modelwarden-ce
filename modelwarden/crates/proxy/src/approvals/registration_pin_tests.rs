//! The source pin (judge-repeat-floor.md F2, r7): production code registers
//! a card only through [`super::register_or_refuse_repeat`], and consumes a
//! Queue grant only with the retry's floor keys (`take_*_pre_approval_ending`),
//! so no site can skip the repeat floor's terms. Test code is skipped: test
//! files, and `#[cfg(test)]` modules inside production files.

use std::path::{Path, PathBuf};

/// Calls only the helper may make.
const REGISTRATIONS: &[&str] = &[
    "registry.register(",
    ".register_with_class(",
    ".register_with_audit_context(",
    ".register_with_floor(",
];
/// Grant consumptions that would end the card's keys, not the retry's.
const CONSUMPTIONS: &[&str] = &[".take_pre_approval(", ".take_claude_code_pre_approval("];

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("source folder") {
        let path = entry.expect("entry").path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if path.is_dir() {
            if name != "tests" && !name.ends_with("_tests") {
                sources(&path, out);
            }
        } else if name.ends_with(".rs") && !name.ends_with("tests.rs") {
            out.push(path);
        }
    }
}

/// `text` without its `#[cfg(test)]` modules, with all whitespace removed so a
/// call split over lines still matches.
fn production_text(text: &str) -> String {
    let mut kept = String::with_capacity(text.len());
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        if line.trim() == "#[cfg(test)]" {
            // The item it gates: an inline module is skipped to its end.
            let mut item = String::new();
            for next in lines.by_ref() {
                item.push_str(next);
                item.push('\n');
                if !next.trim_start().starts_with("#[") {
                    break;
                }
            }
            if item.contains("mod ") && item.trim_end().ends_with('{') {
                let mut depth = 1i64;
                for inner in lines.by_ref() {
                    depth += inner.matches('{').count() as i64;
                    depth -= inner.matches('}').count() as i64;
                    if depth <= 0 {
                        break;
                    }
                }
            }
            continue;
        }
        kept.push_str(line);
        kept.push('\n');
    }
    kept.split_whitespace().collect()
}

#[test]
fn production_registers_cards_only_through_the_floor_helper() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    sources(&root, &mut files);
    assert!(files.len() > 50, "the scan found the sources");
    let mut found = Vec::new();
    let mut helper_calls = 0;
    for file in &files {
        let text = production_text(&std::fs::read_to_string(file).unwrap());
        let relative = file.strip_prefix(&root).unwrap().display().to_string();
        helper_calls += text.matches("register_or_refuse_repeat(").count()
            - text.matches("fnregister_or_refuse_repeat(").count();
        for needle in REGISTRATIONS.iter().chain(CONSUMPTIONS) {
            let mut count = text.matches(needle).count();
            if relative == "approvals/mod.rs" && *needle == ".register_with_floor(" {
                // The helper itself: exactly once (Sonnet review 01, F8).
                assert_eq!(count, 1, "the helper registers through it once");
                count = 0;
            }
            if count > 0 {
                found.push(format!("{relative}: {needle} x{count}"));
            }
        }
    }
    assert!(found.is_empty(), "outside the floor helper: {found:#?}");
    assert!(helper_calls > 0, "production registers through the helper");
}

#[test]
fn the_scan_sees_through_line_breaks_and_skips_test_modules() {
    let production = "let r = approvals\n    .registry\n    .register(request);\n";
    assert!(production_text(production).contains("registry.register("));
    let gated = "fn live() {}\n#[cfg(test)]\nmod tests {\n    fn t() { registry.register(x); }\n}\nfn after() {}\n";
    let kept = production_text(gated);
    assert!(!kept.contains("registry.register("), "{kept}");
    assert!(
        kept.contains("fnafter()"),
        "code after the module is still scanned"
    );
}
