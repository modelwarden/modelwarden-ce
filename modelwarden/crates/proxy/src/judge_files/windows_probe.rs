//! A diagnostic probe for reviewer's native Windows runs (W3 w3-v42 triage,
//! 2026-10-18): which path forms judge file inspection compares. It asserts
//! nothing and only prints `PROBE <item>: <value>` lines; it is ignored by
//! default and run with `--exact --ignored --nocapture`.

use super::JudgeClientRoot;
use std::path::Path;

#[test]
#[ignore = "diagnostic probe for native Windows runs; prints path forms only"]
fn windows_path_forms_probe() {
    let dir = tempfile::tempdir().expect("temporary directory");
    let plain = dir.path().to_path_buf();
    std::fs::write(plain.join("x.txt"), "probe").expect("probe file");
    println!("PROBE os: {}", std::env::consts::OS);
    println!("PROBE tempdir as given: {}", plain.display());

    let root = JudgeClientRoot::from_client_cwd(plain.to_str());
    println!("PROBE from_client_cwd(tempdir): {root:?}");
    let root_path = match &root {
        JudgeClientRoot::Known(path) => path.clone(),
        JudgeClientRoot::Unknown(_) | JudgeClientRoot::Reported { .. } => plain.clone(),
    };
    println!(
        "PROBE root starts with verbatim prefix: {}",
        root_path.to_string_lossy().starts_with(r"\\?\")
    );

    let backslash = plain.join("x.txt");
    let forward = backslash.to_string_lossy().replace('\\', "/");
    for (label, text) in [
        ("backslash", backslash.to_string_lossy().into_owned()),
        ("forward-slash", forward),
    ] {
        let candidate = Path::new(&text);
        let canonical = candidate.canonicalize();
        println!("PROBE canonicalize({label}): {canonical:?}");
        println!(
            "PROBE {label} candidate strip_prefix(root): {}",
            if candidate.strip_prefix(&root_path).is_ok() {
                "Ok"
            } else {
                "Err"
            }
        );
        if let Ok(canonical) = &canonical {
            println!(
                "PROBE {label} canonical starts_with(root): {}",
                canonical.starts_with(&root_path)
            );
            println!(
                "PROBE {label} canonical starts_with(tempdir as given): {}",
                canonical.starts_with(&plain)
            );
        }
    }
    let lower = plain.to_string_lossy().to_lowercase();
    println!(
        "PROBE lower-case tempdir strip_prefix(root): {}",
        if Path::new(&lower)
            .join("x.txt")
            .strip_prefix(&root_path)
            .is_ok()
        {
            "Ok"
        } else {
            "Err"
        }
    );
}
