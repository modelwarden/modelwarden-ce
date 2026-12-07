//! Path containment across Windows spellings (native W3 probe, 2026-10-18):
//! a client root is canonical, which on Windows is verbatim (`\\?\C:\…`),
//! while a command names a plain path (`C:\…` or `C:/…`). A plain spelling
//! inside the root counts as inside; outside paths, `..` escapes and device
//! paths stay outside.

use super::{lexically_contained, plain_windows_root};
use std::path::Path;

#[test]
fn a_path_without_a_verbatim_prefix_has_no_plain_form() {
    assert_eq!(plain_windows_root(Path::new("/tmp/mw-root")), None);
    assert_eq!(plain_windows_root(Path::new("relative/dir")), None);
}

#[test]
fn containment_keeps_its_unix_meaning() {
    let root = Path::new("/tmp/mw-root");
    assert!(lexically_contained(root, Path::new("/tmp/mw-root/run.sh")));
    assert!(lexically_contained(
        root,
        Path::new("/tmp/mw-root/a/../run.sh")
    ));
    assert!(!lexically_contained(
        root,
        Path::new("/tmp/mw-other/run.sh")
    ));
    assert!(!lexically_contained(
        root,
        Path::new("/tmp/mw-root/../mw-other/run.sh")
    ));
    assert!(!lexically_contained(
        root,
        Path::new("/tmp/mw-rootless/run.sh")
    ));
}

#[cfg(windows)]
#[test]
fn a_verbatim_disk_or_unc_root_has_a_plain_form_and_others_do_not() {
    use std::path::PathBuf;
    assert_eq!(
        plain_windows_root(Path::new(r"\\?\C:\Users\mw\repo")),
        Some(PathBuf::from(r"C:\Users\mw\repo"))
    );
    assert_eq!(
        plain_windows_root(Path::new(r"\\?\c:\Users\mw")),
        Some(PathBuf::from(r"C:\Users\mw"))
    );
    assert_eq!(
        plain_windows_root(Path::new(r"\\?\UNC\server\share\repo")),
        Some(PathBuf::from(r"\\server\share\repo"))
    );
    for other in [
        r"C:\Users\mw\repo",
        r"\\server\share\repo",
        r"\\.\C:\Users\mw\repo",
        r"\\.\pipe\mw",
        r"\\?\GLOBALROOT\Device\HarddiskVolume1\repo",
        r"\\?\Volume{00000000-0000-0000-0000-000000000000}\repo",
    ] {
        assert_eq!(plain_windows_root(Path::new(other)), None, "{other}");
    }
}

#[cfg(windows)]
#[test]
fn a_plain_spelling_inside_a_verbatim_root_is_inside() {
    let root = Path::new(r"\\?\C:\Users\mw\repo");
    for inside in [
        r"\\?\C:\Users\mw\repo\run.sh",
        r"C:\Users\mw\repo\run.sh",
        "C:/Users/mw/repo/run.sh",
        r"C:\Users\mw\repo\tools\..\run.sh",
    ] {
        assert!(lexically_contained(root, Path::new(inside)), "{inside}");
    }
    for outside in [
        r"C:\Users\mw\other\run.sh",
        "C:/Users/mw/repo/../other/run.sh",
        r"C:\Users\mw\repository\run.sh",
        r"D:\Users\mw\repo\run.sh",
        r"\\.\C:\Users\mw\repo\run.sh",
        r"\\?\GLOBALROOT\Device\HarddiskVolume1\Users\mw\repo\run.sh",
    ] {
        assert!(!lexically_contained(root, Path::new(outside)), "{outside}");
    }
}

#[cfg(windows)]
#[test]
fn a_real_canonical_tempdir_contains_its_plain_spelling() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("run.sh"), "echo inside\n").unwrap();
    let root = dir.path().canonicalize().unwrap();
    let plain = plain_windows_root(&root).expect("a canonical local root is verbatim");
    let backslash = plain.join("run.sh");
    let forward = backslash.to_str().unwrap().replace('\\', "/");
    assert!(lexically_contained(&root, &backslash));
    assert!(lexically_contained(&root, Path::new(&forward)));
    assert!(!lexically_contained(
        &root,
        &plain.parent().unwrap().join("run.sh")
    ));
}
