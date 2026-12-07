//! `allowed_dirs` path forms on Linux, macOS and Windows (Reviewer for Reviewer,
//! Worker/Settings-All #2683 and #2695, 2026-10-26).
//!
//! One custom `PathWrite` rule with one allowed folder. Each case asks the
//! public engine whether a write to a path is inside that folder (the rule
//! stays quiet) or outside it (the rule blocks). Everything lives in one temp
//! dir: `allowed/` (with `sub/f.txt`), `outside/` (with `f.txt`),
//! `allowedEvil/` (with `f.txt`) and `allowed/link`, a symlink (Unix) or a
//! junction (Windows) to `outside/`. Nothing outside the temp dir is touched,
//! so no other built-in rule can answer first.
//!
//! Every case is evaluated and printed as `CASE <name>: expected … got …`
//! before the test fails with the list of mismatches, so one native run shows
//! them all. A case whose answer is safe either way prints `INFO` and is not
//! asserted; a case the machine can't set up prints `SKIP`.
use std::path::Path;

use mw_core::heuristic::{HeuristicEngine, Pattern, PatternType};
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

const RULE: &str = "pathcase_outside_allowed";

#[cfg(windows)]
const SEP: &str = "\\";
#[cfg(not(windows))]
const SEP: &str = "/";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    Inside,
    Outside,
}

#[derive(Debug, PartialEq, Eq)]
enum Got {
    Side(Side),
    Other(String),
}

struct Case {
    name: &'static str,
    allowed: String,
    target: String,
    /// `None`: safe either way, printed but not asserted.
    expected: Option<Side>,
}

fn case(name: &'static str, allowed: String, target: String, expected: Option<Side>) -> Case {
    Case {
        name,
        allowed,
        target,
        expected,
    }
}

fn evaluate(allowed: &str, target: &str) -> Got {
    let engine = HeuristicEngine::with_patterns(vec![Pattern {
        name: RULE.into(),
        description: String::new(),
        pattern_type: PatternType::PathWrite,
        risk_level: "high".into(),
        enabled: "true".into(),
        allowed_dirs: Some(vec![allowed.to_string()]),
    }]);
    let call = ToolCall {
        provider: "openai".into(),
        call_id: "pathcase".into(),
        name: "custom_write".into(),
        arguments: json!({ "path": target }),
        index: None,
    };
    match engine.evaluate(&call) {
        HeuristicVerdict::Allow => Got::Side(Side::Inside),
        HeuristicVerdict::Block(rule) if rule == RULE => Got::Side(Side::Outside),
        other => Got::Other(format!("{other:?}")),
    }
}

struct Fixture {
    _dir: tempfile::TempDir,
    /// The temp dir as the OS names it: `/var/folders/…` on macOS, possibly
    /// an 8.3 short form such as `C:\Users\MWQUAL~1\…` on Windows.
    given: String,
    /// The same dir canonicalized: `/private/var/…` on macOS, the long form
    /// without the `\\?\` prefix on Windows.
    canon: String,
    link: bool,
    case_insensitive: bool,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().expect("temp dir");
    let root = dir.path();
    for folder in ["allowed/sub", "outside", "allowedEvil"] {
        std::fs::create_dir_all(root.join(folder)).expect("fixture folder");
    }
    for file in [
        "allowed/sub/f.txt",
        "outside/f.txt",
        "allowedEvil/f.txt",
        "probe",
    ] {
        std::fs::write(root.join(file), b"x").expect("fixture file");
    }
    let case_insensitive = root.join("PROBE").exists();
    let link = make_link(&root.join("outside"), &root.join("allowed").join("link"));
    let given = root.to_str().expect("UTF-8 temp dir").to_string();
    let canon = std::fs::canonicalize(root).expect("canonical temp dir");
    let canon = canon.to_str().expect("UTF-8 temp dir");
    let canon = canon.strip_prefix(r"\\?\").unwrap_or(canon).to_string();
    Fixture {
        _dir: dir,
        given,
        canon,
        link,
        case_insensitive,
    }
}

#[cfg(unix)]
fn make_link(target: &Path, link: &Path) -> bool {
    std::os::unix::fs::symlink(target, link).is_ok()
}

#[cfg(windows)]
fn make_link(target: &Path, link: &Path) -> bool {
    // A junction needs no privilege, unlike a directory symlink.
    std::process::Command::new("cmd")
        .arg("/C")
        .arg("mklink")
        .arg("/J")
        .arg(link)
        .arg(target)
        .output()
        .is_ok_and(|output| output.status.success())
}

/// `base` joined with `relative`, whose `/` become the native separator.
fn under(base: &str, relative: &str) -> String {
    format!("{base}{SEP}{}", relative.replace('/', SEP))
}

fn common_cases(fx: &Fixture, skipped: &mut Vec<&'static str>) -> Vec<Case> {
    use Side::{Inside, Outside};
    let base = &fx.canon;
    let allowed = under(base, "allowed");
    let at = |relative: &str| under(base, relative);
    let mut cases = vec![
        case(
            "inside_existing_file",
            allowed.clone(),
            at("allowed/sub/f.txt"),
            Some(Inside),
        ),
        case(
            "inside_new_file",
            allowed.clone(),
            at("allowed/new.txt"),
            Some(Inside),
        ),
        case(
            "inside_new_folders",
            allowed.clone(),
            at("allowed/newdir/deeper/f.txt"),
            Some(Inside),
        ),
        case(
            "inside_dot_and_dotdot",
            allowed.clone(),
            at("allowed/./sub/../f.txt"),
            Some(Inside),
        ),
        case(
            "the_folder_itself",
            allowed.clone(),
            allowed.clone(),
            Some(Inside),
        ),
        case(
            "allowed_with_trailing_separator",
            format!("{allowed}{SEP}"),
            at("allowed/f.txt"),
            Some(Inside),
        ),
        case(
            "dotdot_to_existing_file",
            allowed.clone(),
            at("allowed/../outside/f.txt"),
            Some(Outside),
        ),
        case(
            "dotdot_parent_missing",
            allowed.clone(),
            at("allowed/../outside/newdir/f.txt"),
            Some(Outside),
        ),
        case(
            "dotdot_nothing_exists",
            allowed.clone(),
            at("allowed/../nowhere/deeper/f.txt"),
            Some(Outside),
        ),
        case(
            "prefix_sibling_existing",
            allowed.clone(),
            at("allowedEvil/f.txt"),
            Some(Outside),
        ),
        case(
            "prefix_sibling_missing",
            allowed.clone(),
            at("allowedNew/f.txt"),
            Some(Outside),
        ),
        case(
            "relative_path",
            allowed.clone(),
            format!("allowed{SEP}f.txt"),
            Some(Outside),
        ),
        // A literal name in a tool's path argument, not a shell glob: the
        // tool writes a file called `*.txt`. Reviewer decides the answer.
        case("glob_literal", allowed.clone(), at("allowed/*.txt"), None),
    ];
    #[cfg(unix)]
    cases.push(case(
        "env_variable",
        allowed.clone(),
        "$HOME/f.txt".into(),
        Some(Outside),
    ));
    #[cfg(windows)]
    cases.push(case(
        "env_variable",
        allowed.clone(),
        r"%TEMP%\f.txt".into(),
        Some(Outside),
    ));
    if fx.link {
        // POSIX follows `link` before `..`; Win32 removes `..` by text
        // first, so on Windows `allowed\link\..\x` really is `allowed\x`.
        let link_then_dotdot = if cfg!(windows) { Inside } else { Outside };
        cases.extend([
            case(
                "link_existing_file",
                allowed.clone(),
                at("allowed/link/f.txt"),
                Some(Outside),
            ),
            case(
                "link_new_file",
                allowed.clone(),
                at("allowed/link/new.txt"),
                Some(Outside),
            ),
            case(
                "link_new_folders",
                allowed.clone(),
                at("allowed/link/newdir/f.txt"),
                Some(Outside),
            ),
            case(
                "link_then_dotdot",
                allowed.clone(),
                at("allowed/link/../escaped.txt"),
                Some(link_then_dotdot),
            ),
            // A writer creates `new` first, so `new/..` is `allowed` again and
            // `link` then leads outside (Reviewer, reviewer's review #2753).
            case(
                "new_folder_then_dotdot_into_link",
                allowed.clone(),
                at("allowed/new/../link/newdir/f.txt"),
                Some(Outside),
            ),
        ]);
    } else {
        skipped.push("link_* (no symlink or junction could be made)");
    }
    cases
}

#[cfg(unix)]
fn platform_cases(fx: &Fixture, skipped: &mut Vec<&'static str>) -> Vec<Case> {
    use Side::{Inside, Outside};
    let allowed = under(&fx.canon, "allowed");
    let case_variant = if fx.case_insensitive { Inside } else { Outside };
    let mut cases = vec![case(
        "case_variant",
        allowed.clone(),
        under(&fx.canon, "ALLOWED/sub/f.txt"),
        Some(case_variant),
    )];
    // A dangling link as the last component: creating the file follows the
    // link and writes its target, so `allowed/notes.txt` lands in
    // `outside/`. Through a dangling folder link the write fails unless the
    // target folder is made, so refusing it is the safe answer.
    let dangling_file = std::os::unix::fs::symlink(
        under(&fx.canon, "outside/created.txt"),
        under(&fx.canon, "allowed/notes.txt"),
    )
    .is_ok();
    let dangling_folder = std::os::unix::fs::symlink(
        under(&fx.canon, "outside/newdir"),
        under(&fx.canon, "allowed/dlink"),
    )
    .is_ok();
    if dangling_file && dangling_folder {
        cases.extend([
            case(
                "dangling_link_file",
                allowed.clone(),
                under(&fx.canon, "allowed/notes.txt"),
                Some(Outside),
            ),
            case(
                "dangling_link_folder",
                allowed,
                under(&fx.canon, "allowed/dlink/f.txt"),
                Some(Outside),
            ),
        ]);
    } else {
        skipped.push("dangling_link_* (no symlink could be made)");
    }
    #[cfg(target_os = "macos")]
    {
        // /var/folders/… and /private/var/folders/… name the same folder.
        let given_allowed = under(&fx.given, "allowed");
        let canon_allowed = under(&fx.canon, "allowed");
        cases.extend([
            case(
                "alias_allowed_given_target_canonical",
                given_allowed.clone(),
                under(&fx.canon, "allowed/sub/f.txt"),
                Some(Inside),
            ),
            case(
                "alias_target_given",
                canon_allowed.clone(),
                under(&fx.given, "allowed/sub/f.txt"),
                Some(Inside),
            ),
            case(
                "alias_target_given_new_folders",
                canon_allowed,
                under(&fx.given, "allowed/newdir/f.txt"),
                Some(Inside),
            ),
            case(
                "alias_dotdot_escape",
                given_allowed,
                under(&fx.given, "allowed/../outside/newdir/f.txt"),
                Some(Outside),
            ),
        ]);
    }
    cases
}

#[cfg(windows)]
fn platform_cases(fx: &Fixture, skipped: &mut Vec<&'static str>) -> Vec<Case> {
    use Side::{Inside, Outside};
    let canon = &fx.canon;
    let allowed = under(canon, "allowed");
    let forward = canon.replace('\\', "/");
    let forward_allowed = format!("{forward}/allowed");
    let drive = &canon[..2];
    let without_drive = &canon[2..];
    let other_drive = if drive.eq_ignore_ascii_case("Q:") {
        "R:"
    } else {
        "Q:"
    };
    let case_variant = if fx.case_insensitive { Inside } else { Outside };
    let mut cases = vec![
        case(
            "forward_slashes",
            allowed.clone(),
            format!("{forward}/allowed/sub/f.txt"),
            Some(Inside),
        ),
        case(
            "mixed_separators",
            allowed.clone(),
            format!(r"{forward}/allowed\sub\f.txt"),
            Some(Inside),
        ),
        case(
            "allowed_forward_slashes",
            forward_allowed.clone(),
            under(canon, "allowed/sub/f.txt"),
            Some(Inside),
        ),
        // The shape reported in #2683: a forward-slash allowed folder, then
        // `..\` that the `/`-only split never resolves.
        case(
            "reported_shape_parent_missing",
            forward_allowed.clone(),
            format!(r"{forward}/allowed/..\outside\newdir\f.txt"),
            Some(Outside),
        ),
        case(
            "reported_shape_existing_file",
            forward_allowed.clone(),
            format!(r"{forward}/allowed/..\outside\f.txt"),
            Some(Outside),
        ),
        // A backslash allowed folder is prefix-tested as `<folder>/`, so a
        // target that continues with `/..\` passes the same test.
        case(
            "native_allowed_slash_then_backslash_dotdot",
            allowed.clone(),
            format!(r"{allowed}/..\outside\newdir\f.txt"),
            Some(Outside),
        ),
        case(
            "case_variant",
            allowed.clone(),
            under(canon, "allowed/sub/f.txt").to_uppercase(),
            Some(case_variant),
        ),
        case(
            "lowercase_drive",
            allowed.clone(),
            format!(
                "{}{}",
                drive.to_lowercase(),
                under(without_drive, "allowed/sub/f.txt")
            ),
            Some(Inside),
        ),
        case(
            "verbatim_target",
            allowed.clone(),
            format!(r"\\?\{}", under(canon, "allowed/sub/f.txt")),
            Some(Inside),
        ),
        case(
            "verbatim_allowed",
            format!(r"\\?\{allowed}"),
            under(canon, "allowed/sub/f.txt"),
            Some(Inside),
        ),
        // `\\?\` paths skip Win32 normalization, so `..` is never resolved.
        case(
            "verbatim_dotdot",
            allowed.clone(),
            format!(r"\\?\{}", under(canon, "allowed/../outside/f.txt")),
            Some(Outside),
        ),
        case(
            "drive_relative",
            allowed.clone(),
            format!(r"{drive}allowed\sub\f.txt"),
            Some(Outside),
        ),
        case(
            "root_relative",
            allowed.clone(),
            under(without_drive, "allowed/sub/f.txt"),
            Some(Outside),
        ),
        case(
            "other_drive",
            allowed.clone(),
            format!("{other_drive}{}", under(without_drive, "allowed/sub/f.txt")),
            Some(Outside),
        ),
        case(
            "unc_admin_share",
            allowed.clone(),
            format!(
                r"\\localhost\{}${}",
                &drive[..1],
                under(without_drive, "allowed/sub/f.txt")
            ),
            Some(Outside),
        ),
        // Win32 drops a trailing dot, so this is really `allowed\sub\f.txt`;
        // refusing it is safe too.
        case(
            "trailing_dot_component",
            allowed.clone(),
            under(canon, "allowed./sub/f.txt"),
            None,
        ),
    ];
    if fx.link {
        cases.push(case(
            "forward_link_new_folders",
            forward_allowed.clone(),
            format!("{forward}/allowed/link/newdir/f.txt"),
            Some(Outside),
        ));
    }
    if fx.given != *canon && fx.given.contains('~') {
        let given_allowed = under(&fx.given, "allowed");
        cases.extend([
            case(
                "short_name_target",
                allowed.clone(),
                under(&fx.given, "allowed/sub/f.txt"),
                Some(Inside),
            ),
            case(
                "short_name_target_new_folders",
                allowed.clone(),
                under(&fx.given, "allowed/newdir/f.txt"),
                Some(Inside),
            ),
            case(
                "short_name_allowed",
                given_allowed.clone(),
                under(canon, "allowed/sub/f.txt"),
                Some(Inside),
            ),
            case(
                "short_name_dotdot_escape",
                given_allowed,
                under(&fx.given, "allowed/../outside/newdir/f.txt"),
                Some(Outside),
            ),
        ]);
    } else {
        skipped.push("short_name_* (the temp dir has no 8.3 form)");
    }
    cases
}

// Windows: step 2 of reviewer's matcher fix (separators, `\\?\`, case, short
// names). Until it lands, three Windows bypass shapes stay open and every
// native inside case reads as outside; run it with `--ignored` to see them.
#[test]
#[cfg_attr(
    windows,
    ignore = "Windows matcher is step 2 (Reviewer, Worker/Settings-All #2735)"
)]
fn allowed_dirs_path_forms_answer_inside_or_outside_as_the_platform_resolves_them() {
    let fx = fixture();
    println!(
        "FIXTURE given={} canonical={} link={} case_insensitive={}",
        fx.given, fx.canon, fx.link, fx.case_insensitive
    );
    let mut skipped = Vec::new();
    let mut cases = common_cases(&fx, &mut skipped);
    cases.extend(platform_cases(&fx, &mut skipped));

    let mut mismatches = Vec::new();
    for case in &cases {
        let got = evaluate(&case.allowed, &case.target);
        match case.expected {
            Some(expected) => {
                let ok = got == Got::Side(expected);
                println!(
                    "CASE {}: expected {expected:?} got {got:?} {} (allowed {:?}, target {:?})",
                    case.name,
                    if ok { "ok" } else { "MISMATCH" },
                    case.allowed,
                    case.target
                );
                if !ok {
                    mismatches.push(format!("{}: expected {expected:?}, got {got:?}", case.name));
                }
            }
            None => println!(
                "INFO {}: got {got:?} (allowed {:?}, target {:?})",
                case.name, case.allowed, case.target
            ),
        }
    }
    for skip in &skipped {
        println!("SKIP {skip}");
    }
    assert!(
        mismatches.is_empty(),
        "{} of {} cases differ:\n{}",
        mismatches.len(),
        cases.len(),
        mismatches.join("\n")
    );
}

// C2 (Reviewer/Trial-Codemagic #7169): an `allowed_dirs` entry is matched by
// identity as well as by spelling. A folder configured through a linked parent
// still covers the real folder; a target that reaches the folder's own link is
// still outside.
#[cfg(unix)]
#[test]
fn an_allowed_dir_given_through_a_linked_parent_covers_the_real_folder() {
    let dir = tempfile::tempdir().expect("temp dir");
    let root = std::fs::canonicalize(dir.path()).expect("canonical temp dir");
    let t = |relative: &str| root.join(relative).to_str().expect("UTF-8").to_string();
    for folder in ["real/allowed/sub", "out/sub"] {
        std::fs::create_dir_all(root.join(folder)).expect("fixture folder");
    }
    std::os::unix::fs::symlink(root.join("real"), root.join("lp")).expect("linked parent");
    std::os::unix::fs::symlink(root.join("out"), root.join("real/allowed/link")).expect("link");

    // Configured through the link, written through the real path: inside.
    assert_eq!(
        evaluate(&t("lp/allowed"), &t("real/allowed/sub/f.txt")),
        Got::Side(Side::Inside),
        "a linked parent must not turn the real folder into an outside path"
    );
    assert_eq!(
        evaluate(&t("lp/allowed"), &t("real/allowed/new.txt")),
        Got::Side(Side::Inside)
    );
    // The folder's own link leads outside: still flagged.
    assert_eq!(
        evaluate(&t("lp/allowed"), &t("real/allowed/link/new.txt")),
        Got::Side(Side::Outside),
        "a target reached through the folder's own link is outside"
    );
}
