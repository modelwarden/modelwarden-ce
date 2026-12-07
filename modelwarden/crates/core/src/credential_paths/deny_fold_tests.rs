use super::*;

const ALL_FOLDS: [DenyFold; 3] = [
    DenyFold::Exact,
    DenyFold::NtfsUpcase,
    DenyFold::UnicodeCaseless,
];

/// The name pairs this file asserts on. The symmetry test walks the same list,
/// so a row added here is checked from both sides under every fold.
const FOLD_ROWS: &[(&str, &str)] = &[
    (".\u{17f}sh", ".ssh"),
    (".\u{17f}SH", ".ssh"),
    ("\u{212a}eychains", "keychains"),
    ("Stra\u{df}e", "STRASSE"),
    ("\u{1e9e}", "ss"),
    (".\u{17f}sh", ".SSH"),
    ("J\u{00fc}rgen", "Ju\u{0308}rgen"),
    ("JÜRGEN", "jürgen"),
    (".SSH", ".ssh"),
    ("conf\u{131}g", "CONFIG"),
    ("Ü", "ü"),
    ("\u{212a}", "k"),
    ("\u{212a}", "K"),
    ("\u{df}", "ss"),
];

#[test]
fn unicode_caseless_folds_long_s_kelvin_and_sharp_s() {
    let fold = DenyFold::UnicodeCaseless;
    for (left, right) in [
        (".\u{17f}sh", ".ssh"),
        (".\u{17f}SH", ".ssh"),
        ("\u{212a}eychains", "keychains"),
        ("Stra\u{df}e", "STRASSE"),
        ("\u{1e9e}", "ss"),
    ] {
        assert!(
            deny_component_eq_with(OsStr::new(left), OsStr::new(right), fold),
            "row {left:?} vs {right:?} under {fold:?}"
        );
    }
}

#[test]
fn unicode_caseless_folds_ascii_and_unicode_names() {
    let fold = DenyFold::UnicodeCaseless;
    for (left, right) in [(".SSH", ".ssh"), ("JÜRGEN", "jürgen")] {
        assert_eq!(
            deny_fold_name_with(left, fold),
            deny_fold_name_with(right, fold),
            "row {left:?} vs {right:?} under {fold:?}"
        );
        assert!(
            deny_component_eq_with(OsStr::new(left), OsStr::new(right), fold),
            "row {left:?} vs {right:?} under {fold:?}"
        );
    }
}

#[test]
fn unicode_caseless_equates_composed_and_decomposed_components() {
    let fold = DenyFold::UnicodeCaseless;
    let (left, right) = ("J\u{00fc}rgen", "Ju\u{0308}rgen");
    assert!(
        deny_component_eq_with(OsStr::new(left), OsStr::new(right), fold),
        "row {left:?} vs {right:?} under {fold:?}"
    );
    let (path, prefix) = ("/Users/A/.\u{17f}sh/id", "/users/a/.ssh");
    assert!(
        deny_starts_with_with(Path::new(path), Path::new(prefix), fold),
        "row {path:?} / {prefix:?} under {fold:?}"
    );
}

#[test]
fn unicode_caseless_prefixes_are_component_bounded() {
    let fold = DenyFold::UnicodeCaseless;
    for (path, prefix) in [
        ("/Users/A/.SSH/id", "/users/a/.ssh"),
        ("/Users/Ju\u{0308}rgen/.SSH/id", "/users/J\u{00fc}rgen/.ssh"),
    ] {
        assert!(
            deny_starts_with_with(Path::new(path), Path::new(prefix), fold),
            "row {path:?} / {prefix:?} under {fold:?}"
        );
    }
    for (path, prefix) in [("/a/bc", "/a/b"), ("/a", "/a/b")] {
        assert!(
            !deny_starts_with_with(Path::new(path), Path::new(prefix), fold),
            "row {path:?} / {prefix:?} under {fold:?}"
        );
    }
}

#[test]
fn ntfs_upcase_folds_long_s_and_dotless_i() {
    let fold = DenyFold::NtfsUpcase;
    for (left, right) in [
        (".\u{17f}sh", ".SSH"),
        (".ssh", ".SSH"),
        ("conf\u{131}g", "CONFIG"),
        ("Ü", "ü"),
    ] {
        assert!(
            deny_component_eq_with(OsStr::new(left), OsStr::new(right), fold),
            "row {left:?} vs {right:?} under {fold:?}"
        );
    }
}

#[test]
fn ntfs_upcase_keeps_kelvin_distinct() {
    let fold = DenyFold::NtfsUpcase;
    for (left, right) in [("\u{212a}", "k"), ("\u{212a}", "K")] {
        assert!(
            !deny_component_eq_with(OsStr::new(left), OsStr::new(right), fold),
            "row {left:?} vs {right:?} under {fold:?}"
        );
    }
}

#[test]
fn exact_keeps_case_long_s_and_kelvin_distinct() {
    let fold = DenyFold::Exact;
    for (left, right) in [
        (".SSH", ".ssh"),
        (".\u{17f}sh", ".ssh"),
        ("\u{212a}eychains", "keychains"),
    ] {
        assert!(
            !deny_component_eq_with(OsStr::new(left), OsStr::new(right), fold),
            "row {left:?} vs {right:?} under {fold:?}"
        );
    }
}

#[test]
fn sharp_s_folds_on_macos_but_not_on_windows() {
    for (left, right) in [("Stra\u{df}e", "STRASSE"), ("\u{df}", "ss")] {
        assert!(
            deny_component_eq_with(
                OsStr::new(left),
                OsStr::new(right),
                DenyFold::UnicodeCaseless
            ),
            "row {left:?} vs {right:?} under {:?}",
            DenyFold::UnicodeCaseless
        );
        assert!(
            !deny_component_eq_with(OsStr::new(left), OsStr::new(right), DenyFold::NtfsUpcase),
            "row {left:?} vs {right:?} under {:?}",
            DenyFold::NtfsUpcase
        );
    }
    assert_eq!(
        deny_fold_name_with("\u{df}", DenyFold::NtfsUpcase),
        "\u{df}",
        "row {:?} under {:?}",
        "\u{df}",
        DenyFold::NtfsUpcase
    );
}

#[test]
fn ntfs_fold_matches_ascii_lowercase_for_ascii_names() {
    let fold = DenyFold::NtfsUpcase;
    for name in [
        ".ssh",
        ".SSH",
        ".aws/config",
        "Library",
        "id_ed25519",
        "~!@#$%^&*()_+",
    ] {
        assert_eq!(
            deny_fold_name_with(name, fold),
            name.to_ascii_lowercase(),
            "row {name:?} under {fold:?}"
        );
    }
}

#[test]
fn ntfs_fold_values() {
    let fold = DenyFold::NtfsUpcase;
    for (name, expected) in [
        (".\u{17f}sh", ".ssh"),
        ("conf\u{131}g", "config"),
        ("\u{212a}", "\u{212a}"),
        ("\u{df}", "\u{df}"),
        ("\u{00dc}", "\u{00dc}"),
        ("\u{00fc}", "\u{00dc}"),
    ] {
        assert_eq!(
            deny_fold_name_with(name, fold),
            expected,
            "row {name:?} under {fold:?}"
        );
    }
}

#[test]
fn folded_names_compare_with_lowercase_literals() {
    for fold in [DenyFold::NtfsUpcase, DenyFold::UnicodeCaseless] {
        for name in ["LICENSE-STATE.json", "licen\u{17f}e-state"] {
            assert!(
                deny_fold_name_with(name, fold).starts_with("license-state"),
                "row {name:?} under {fold:?}"
            );
        }
    }
}

#[test]
fn sensitive_name_folds_long_s_on_macos_and_windows() {
    for fold in [DenyFold::UnicodeCaseless, DenyFold::NtfsUpcase] {
        assert_eq!(
            sensitive_name_with("id_r\u{17f}a", fold),
            Some("private key"),
            "row {:?} under {fold:?}",
            "id_r\u{17f}a"
        );
    }
    assert_eq!(
        sensitive_name_with("id_r\u{17f}a", DenyFold::Exact),
        None,
        "row {:?} under {:?}",
        "id_r\u{17f}a",
        DenyFold::Exact
    );
    for fold in ALL_FOLDS {
        assert_eq!(
            sensitive_name_with(".ENV", fold),
            Some("environment file"),
            "row {:?} under {fold:?}",
            ".ENV"
        );
    }
}

#[test]
fn fold_applies_to_both_the_deny_name_and_the_target() {
    for fold in ALL_FOLDS {
        for (left, right) in FOLD_ROWS {
            assert_eq!(
                deny_component_eq_with(OsStr::new(left), OsStr::new(right), fold),
                deny_component_eq_with(OsStr::new(right), OsStr::new(left), fold),
                "row {left:?} vs {right:?} under {fold:?}"
            );
        }
        let (path, prefix) = ("/users/a/.ssh/id", "/Users/A/.SSH");
        assert_eq!(
            deny_starts_with_with(Path::new(path), Path::new(prefix), fold),
            matches!(fold, DenyFold::NtfsUpcase | DenyFold::UnicodeCaseless),
            "row {path:?} / {prefix:?} under {fold:?}"
        );
    }
}

#[test]
fn exact_component_comparison_preserves_case() {
    let fold = DenyFold::Exact;
    assert!(
        !deny_component_eq_with(OsStr::new(".SSH"), OsStr::new(".ssh"), fold),
        "row {:?} vs {:?} under {fold:?}",
        ".SSH",
        ".ssh"
    );
    assert!(
        deny_component_eq_with(OsStr::new(".ssh"), OsStr::new(".ssh"), fold),
        "row {:?} vs {:?} under {fold:?}",
        ".ssh",
        ".ssh"
    );
    assert_eq!(
        deny_fold_name_with("JÜRGEN", fold),
        "JÜRGEN",
        "row {:?} under {fold:?}",
        "JÜRGEN"
    );
}

#[test]
fn exact_prefix_matching_is_path_starts_with() {
    let fold = DenyFold::Exact;
    for (path, prefix) in [
        ("/a/bc", "/a/b"),
        ("/a/b", "/a/b"),
        ("/a", "/a/b"),
        ("/a/b/c", "/a/b"),
        ("a/./b", "a"),
        ("a/b", ""),
        ("", "a"),
        ("", ""),
    ] {
        assert_eq!(
            deny_starts_with_with(Path::new(path), Path::new(prefix), fold),
            Path::new(path).starts_with(Path::new(prefix)),
            "row {path:?} / {prefix:?} under {fold:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn non_utf8_components_fall_back_to_exact_equality() {
    use std::os::unix::ffi::OsStrExt;

    let upper = OsStr::from_bytes(b".SSH\xff");
    let lower = OsStr::from_bytes(b".ssh\xff");
    for fold in ALL_FOLDS {
        assert!(
            deny_component_eq_with(upper, upper, fold),
            "row {upper:?} vs itself under {fold:?}"
        );
        assert!(
            !deny_component_eq_with(upper, lower, fold),
            "row {upper:?} vs {lower:?} under {fold:?}"
        );
        assert!(
            !deny_component_eq_with(upper, OsStr::new(".SSH\u{fffd}"), fold),
            "row {upper:?} vs {:?} under {fold:?}",
            ".SSH\u{fffd}"
        );
    }
}

#[cfg(windows)]
#[test]
fn non_unicode_components_fall_back_to_exact_equality() {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    let upper = OsString::from_wide(&[0x2e, 0x53, 0x53, 0x48, 0xd800]);
    let lower = OsString::from_wide(&[0x2e, 0x73, 0x73, 0x68, 0xd800]);
    for fold in ALL_FOLDS {
        assert!(
            deny_component_eq_with(&upper, &upper, fold),
            "row {upper:?} vs itself under {fold:?}"
        );
        assert!(
            !deny_component_eq_with(&upper, &lower, fold),
            "row {upper:?} vs {lower:?} under {fold:?}"
        );
        assert!(
            !deny_component_eq_with(&upper, OsStr::new(".SSH\u{fffd}"), fold),
            "row {upper:?} vs {:?} under {fold:?}",
            ".SSH\u{fffd}"
        );
    }
}

#[cfg(windows)]
#[test]
fn host_deny_fold_is_ntfs_upcase_on_windows() {
    assert_eq!(HOST_DENY_FOLD, DenyFold::NtfsUpcase);
}

#[cfg(target_os = "macos")]
#[test]
fn host_deny_fold_is_unicode_caseless_on_macos() {
    assert_eq!(HOST_DENY_FOLD, DenyFold::UnicodeCaseless);
}

#[cfg(not(any(windows, target_os = "macos")))]
#[test]
fn host_deny_fold_is_exact_elsewhere() {
    assert_eq!(HOST_DENY_FOLD, DenyFold::Exact);
}

// --- item 15: the credential-read path folds the deny side ---

#[test]
fn exact_fold_keeps_the_linux_verdicts() {
    let fold = DenyFold::Exact;
    for path in [
        ".ssh/id_rsa",
        ".config/gh/hosts.yml",
        ".docker/config.json",
        ".kube/config",
        ".aws/credentials",
        ".env",
        "terraform.tfstate",
        "credentials.json",
        "~/.aws/credentials",
    ] {
        assert!(
            is_credential_read_path_with(path, fold),
            "{path} under {fold:?}"
        );
    }
    for path in [
        ".ssh/id_rsa.pub",
        ".ssh/known_hosts",
        ".ssh/config",
        ".ssh",
        "id_test.txt",
        ".env.example",
    ] {
        assert!(
            !is_credential_read_path_with(path, fold),
            "{path} under {fold:?}"
        );
    }
    // ASCII lowercase already matches the case variant; the long s does not.
    assert!(is_credential_read_path_with(".SSH/id_rsa", fold));
    assert!(!is_credential_read_path_with(".\u{17f}sh/id_rsa", fold));
}

#[test]
fn unicode_caseless_folds_the_credential_spellings() {
    let fold = DenyFold::UnicodeCaseless;
    for path in [
        ".\u{17f}sh/id_rsa",
        ".SSH/ID_R\u{17f}A",
        ".config/GH/hosts.yml",
        ".Docker/config.json",
        // The exclusion list is spelled in ASCII and is compared literally, so
        // a caseless spelling of an excluded name stays a credential read.
        ".\u{17f}sh/known_ho\u{17f}ts",
        // Not literally `.pub` after ASCII lowercase, so not excluded.
        ".\u{17f}sh/id_r\u{17f}a.pu\u{0180}",
    ] {
        assert!(
            is_credential_read_path_with(path, fold),
            "{path} under {fold:?}"
        );
    }
    for path in [".ssh/known_hosts", ".ssh/id_rsa.pub", ".ssh/config"] {
        assert!(
            !is_credential_read_path_with(path, fold),
            "{path} under {fold:?}"
        );
    }
}

#[test]
fn ntfs_upcase_folds_the_ascii_case_variants() {
    let fold = DenyFold::NtfsUpcase;
    for path in [
        ".SSH/id_rsa",
        ".Ssh/ID_RSA",
        ".CONFIG/GH/HOSTS.YML",
        ".DOCKER/CONFIG.JSON",
        ".AWS/CREDENTIALS",
    ] {
        assert!(
            is_credential_read_path_with(path, fold),
            "{path} under {fold:?}"
        );
    }
    for path in [".ssh/known_hosts", ".ssh/id_rsa.pub", ".ssh/config"] {
        assert!(
            !is_credential_read_path_with(path, fold),
            "{path} under {fold:?}"
        );
    }
}

#[test]
fn folding_leaves_the_ascii_lists_unchanged() {
    for fold in ALL_FOLDS {
        for entry in HOME_STORE_DIRS {
            for part in entry.split('/') {
                // The comparison uses the ASCII-lowercase form on both sides.
                let lower = part.to_ascii_lowercase();
                assert_eq!(
                    deny_fold_name_with(&lower, fold),
                    lower,
                    "store part {part:?} under {fold:?}"
                );
            }
        }
        for entry in WELL_KNOWN_CREDENTIAL_NAMES {
            let lower = entry.to_ascii_lowercase();
            assert_eq!(
                deny_fold_name_with(&lower, fold),
                lower,
                "known name {entry:?} under {fold:?}"
            );
        }
    }
}

#[test]
fn every_fold_keeps_the_env_file_rule() {
    for fold in ALL_FOLDS {
        for path in [".env.sample", ".env.example", ".env.template"] {
            assert!(
                !is_credential_read_path_with(path, fold),
                "{path} under {fold:?}"
            );
        }
        for path in [".env", ".env.local", ".env.production"] {
            assert!(
                is_credential_read_path_with(path, fold),
                "{path} under {fold:?}"
            );
        }
    }
}

#[test]
fn the_env_exclusion_is_not_folded() {
    // The template exclusions are spelled in ASCII: a caseless spelling of
    // the suffix is not the template, so it stays a credential read.
    for fold in [DenyFold::UnicodeCaseless, DenyFold::NtfsUpcase] {
        for path in [".env.\u{17f}ample", ".ENV.\u{17f}ample"] {
            assert!(
                is_credential_read_path_with(path, fold),
                "{path} under {fold:?}"
            );
        }
    }
    assert!(is_credential_read_path_with(
        ".env.\u{17f}ample",
        DenyFold::Exact
    ));
}

#[test]
fn the_default_uses_the_host_deny_fold() {
    for path in [
        ".ssh/id_rsa",
        ".SSH/id_rsa",
        ".ssh/id_rsa.pub",
        ".\u{17f}sh/id_rsa",
        ".config/gh/hosts.yml",
    ] {
        assert_eq!(
            is_credential_read_path(path),
            is_credential_read_path_with(path, HOST_DENY_FOLD),
            "{path}"
        );
    }
}
