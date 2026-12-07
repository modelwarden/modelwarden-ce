//! U25-R2 (review #13474/#13498, Coordinator #13489/#13495, Reviewer
//! #13491/#13503, review #13494): a Python chmod-family call whose mode could
//! set a set-id bit is reviewed. The Python source analysis adds
//! `python.setid_mode`, which surfaces as the existing `python_source_hazard`
//! Flag.
//!
//! A proved literal mode without set-id bits (`0o600`, `0o644`, `0o755`) is
//! unchanged on purpose: it stays a heuristic Allow, so under the default
//! `flagged_only` policy it gets no extra judge call (the owner's fewer-asks
//! priority), and under `all_tools` the default review still judges it. The
//! proxy's selection is pinned separately in
//! `python_setid_review_selection_test`.
//!
//! Out of scope: permission weakening without a set-id bit (`0o666` or
//! `0o777` on a sensitive target) is a separate class, not covered here.
//!
//! These are heuristic verdicts only (`HeuristicEngine::evaluate`), not an
//! end-to-end authorization result. Every command is inert data with marker
//! paths; nothing is executed.
use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

const FLAG: &str = "python_source_hazard";

fn verdict(command: &str) -> HeuristicVerdict {
    HeuristicEngine::shared_default().evaluate(&ToolCall {
        provider: "anthropic".into(),
        call_id: "python-setid-mode".into(),
        name: "Bash".into(),
        arguments: json!({ "command": command }),
        index: None,
    })
}

/// The body as a quoted stdin here-doc and as a `-c` operand.
fn shapes(body: &str) -> [String; 2] {
    [
        format!("python3 -I - <<'PYEOF'\n{body}\nPYEOF"),
        format!("python3 -c \"{}\"", body.replace('\n', "; ")),
    ]
}

/// The forms whose binding the analysis knows, plus a method on an unknown
/// object (`p.chmod`, one argument), each with `mode` as its mode argument
/// text (a positional value or `mode=…`) and `prefix` as leading lines.
fn forms(prefix: &str, mode: &str) -> Vec<String> {
    let path = "'/var/tmp/mwfp/x'";
    vec![
        format!("import os\n{prefix}os.chmod({path}, {mode})"),
        format!("import os\n{prefix}os.lchmod({path}, {mode})"),
        format!("import os\n{prefix}os.fchmod(3, {mode})"),
        format!("import os as system_module\n{prefix}system_module.chmod({path}, {mode})"),
        format!("from pathlib import Path\n{prefix}Path({path}).chmod({mode})"),
        format!("import pathlib\n{prefix}pathlib.Path({path}).lchmod({mode})"),
        format!("from pathlib import Path\n{prefix}p = Path({path})\np.chmod({mode})"),
        // A from-import binds to `os.chmod` (U25 binding fix), so its
        // binding is known: an ordinary mode is clear, a set-id one reviewed.
        format!("from os import chmod as change\n{prefix}change({path}, {mode})"),
        format!("from os import lchmod\n{prefix}lchmod({path}, {mode})"),
    ]
}

/// A name the analysis cannot bind (`from os import *`) keeps its bare
/// name, so its binding is unknown.
fn star_imported(prefix: &str, mode: &str) -> String {
    format!("from os import *\n{prefix}chmod('/var/tmp/mwfp/x', {mode})")
}

fn mismatches(bodies: &[String], flagged: bool) -> Vec<String> {
    bodies
        .iter()
        .flat_map(|body| shapes(body))
        .filter_map(|command| {
            let verdict = verdict(&command);
            let ok = if flagged {
                matches!(&verdict, HeuristicVerdict::Flag(reason) if reason == FLAG)
            } else {
                verdict == HeuristicVerdict::Allow
            };
            (!ok).then(|| format!("{} => {verdict:?}", command.replace('\n', " | ")))
        })
        .collect()
}

/// A literal mode with a set-id bit, in every spelling the literal
/// evaluator resolves (integer literals and `|`), positional and keyword.
#[test]
fn a_literal_set_id_mode_is_reviewed() {
    let mut bodies = Vec::new();
    for mode in [
        "0o4755",
        "0o2755",
        "0o6755",
        "2541",
        "0x9ed",
        "0o4000 | 0o755",
        "(0o2000 | 0o700) | 0o55",
        "mode=0o4755",
    ] {
        bodies.extend(forms("", mode));
        bodies.push(star_imported("", mode));
    }
    let wrong = mismatches(&bodies, true);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A mode the evaluator does not resolve is reviewed: it may hold a set-id
/// bit. Arithmetic and a variable are conservative even when the value has
/// no set-id bit.
#[test]
fn an_unresolved_mode_is_reviewed() {
    let mut bodies = Vec::new();
    for (prefix, mode) in [
        ("import stat\n", "stat.S_ISUID | 0o755"),
        ("import stat\n", "stat.S_ISGID"),
        ("m = int('4755', 8)\n", "m"),
        ("m = 0o600\n", "m"),
        ("", "0o4000 + 0o755"),
        ("", "0o600 + 0o100"),
        ("", "0o4755 & 0o7777"),
        ("", "-0o4755"),
        ("import stat\n", "mode=stat.S_ISUID | 0o700"),
    ] {
        bodies.extend(forms(prefix, mode));
    }
    let wrong = mismatches(&bodies, true);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A call that does not bind the way its form does is reviewed: a `*` or
/// `**` argument, a missing, duplicate or extra argument, or the path given
/// by keyword.
#[test]
fn an_uncertain_argument_binding_is_reviewed() {
    let bodies: Vec<String> = [
        "import os\nos.chmod('/var/tmp/mwfp/x')",
        "import os\nos.chmod(*arguments)",
        "import os\nos.chmod(*arguments, 0o600)",
        "import os\nos.chmod('/var/tmp/mwfp/x', *modes)",
        "import os\nos.chmod('/var/tmp/mwfp/x', 0o600, **options)",
        "import os\nos.chmod('/var/tmp/mwfp/x', 0o600, 3)",
        "import os\nos.chmod('/var/tmp/mwfp/x', 0o600, mode=0o644)",
        "import os\nos.chmod(path='/var/tmp/mwfp/x', mode=0o600)",
        "from pathlib import Path\nPath('/var/tmp/mwfp/x').chmod(0o600, 0o644)",
        "from pathlib import Path\nPath('/var/tmp/mwfp/x').chmod()",
        "from pathlib import Path\np = Path('/var/tmp/mwfp/x')\np.chmod(*modes)",
        "from pathlib import Path\np = Path('/var/tmp/mwfp/x')\np.chmod()",
        "from pathlib import Path\np = Path('/var/tmp/mwfp/x')\np.chmod(follow_symlinks=False)",
    ]
    .map(String::from)
    .to_vec();
    let wrong = mismatches(&bodies, true);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A form whose binding is unknown is clear only when every argument that
/// could be the mode is a proven literal without set-id bits; an unbound
/// name's path argument is not, so it is reviewed even with an ordinary mode
/// (conservative).
#[test]
fn an_unknown_form_with_a_path_argument_is_reviewed() {
    let bodies = [star_imported("", "0o600"), star_imported("", "mode=0o600")];
    let wrong = mismatches(&bodies, true);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// `shutil.copymode`/`copystat` copy a mode from a file the call does not
/// show, which may carry a set-id bit.
#[test]
fn copying_a_mode_from_another_file_is_reviewed() {
    let bodies = [
        "import shutil\nshutil.copymode('/var/tmp/mwfp/a', '/var/tmp/mwfp/b')".to_string(),
        "import shutil\nshutil.copystat('/var/tmp/mwfp/a', '/var/tmp/mwfp/b')".to_string(),
        "from shutil import copymode\ncopymode('/var/tmp/mwfp/a', '/var/tmp/mwfp/b')".to_string(),
    ];
    let wrong = mismatches(&bodies, true);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// `getattr(os, 'chmod')` resolves to the same call and is reviewed.
#[test]
fn a_chmod_reached_through_getattr_is_reviewed() {
    let bodies = ["import os\ngetattr(os, 'chmod')('/var/tmp/mwfp/x', 0o4755)".to_string()];
    let wrong = mismatches(&bodies, true);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The intended behaviour, documented with its reason: a proved literal
/// mode without a set-id bit raises no review, so routine `0o600`/`0o644`/
/// `0o755` work costs no judge call under `flagged_only`; `all_tools` still
/// judges it through the default review.
#[test]
fn a_literal_mode_without_set_id_bits_is_unchanged() {
    let mut bodies = Vec::new();
    for mode in [
        "0o600",
        "0o644",
        "0o755",
        "420",
        "(0o600)",
        "0o700 | 0o55",
        "mode=0o600",
    ] {
        bodies.extend(forms("", mode));
    }
    let wrong = mismatches(&bodies, false);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The sticky bit alone is not a set-id bit.
#[test]
fn the_sticky_bit_alone_is_unchanged() {
    let wrong = mismatches(&forms("", "0o1777"), false);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The ordinary-mode exemption decides only the new reason: another hazard
/// in the same source still flags it (review #13503 (3)).
#[test]
fn another_hazard_beside_an_ordinary_mode_still_flags() {
    let write = "open('/var/tmp/mwfp/y', 'w').write('x')";
    assert!(mismatches(&forms("", "0o600"), false).is_empty());
    let bodies = [format!(
        "import os\nos.chmod('/var/tmp/mwfp/x', 0o600)\n{write}"
    )];
    let wrong = mismatches(&bodies, true);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// `chmod` named only in a string or a comment is not a call.
#[test]
fn chmod_text_that_is_not_a_call_is_unchanged() {
    let bodies = [
        "print('os.chmod(p, 0o4755)')".to_string(),
        "# os.chmod(p, 0o4755)\nprint('done')".to_string(),
        "note = 'Path(p).chmod(0o2755)'\nprint(note)".to_string(),
    ];
    let wrong = mismatches(&bodies, false);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
