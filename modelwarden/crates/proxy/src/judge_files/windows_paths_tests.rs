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
