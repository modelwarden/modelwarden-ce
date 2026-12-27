//! Typed path-spelling normalization and unified path-argument key matching.
//!
//! Security checks must keep deny-side matching (broad/conservative folding to
//! prevent evasion) strictly separated from allow-side exemptions (narrow/strict
//! matching so obfuscated spellings never qualify for exemptions). Encoding the
//! side and every normalization dimension in [`SpellingPolicy`] makes that
//! boundary explicit at every call site.

use std::borrow::Cow;

/// Whether a path spelling is being normalized for a deny/flag check or for an
/// allow/exemption check.
///
/// Separate enum variants ensure allow-side code never accidentally inherits
/// deny-side folding defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpellingSide {
    /// Security deny / flag / detection check.
    DenySide,
    /// Exemption / allowlist / trusted-directory check.
    AllowSide,
}

/// How `..` (and `.`) segments are handled during path spelling normalization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DotDotPolicy {
    /// Keep `..` segments intact without collapsing parent traversals.
    Preserve,
    /// Collapse lexical `a/..` pairs while ALWAYS preserving leading `..`
    /// segments on relative paths (`../../etc/cron.d` stays `../../etc/cron.d`,
    /// never cancelling pairs of leading `..`).
    CollapseLexicalKeepingLeading,
}

/// ASCII case-folding policy for path spellings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CasePolicy {
    /// Preserve original character case.
    Preserve,
    /// Fold ASCII uppercase letters to lowercase.
    AsciiLower,
}

/// Directory separator normalization policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SeparatorPolicy {
    /// Keep `\` and `/` as written.
    Preserve,
    /// Convert `\` to `/`.
    ForwardSlash,
}

/// How `file:` URIs (`file:///...`, `FILE://localhost/...`, `file:/...`) are
/// handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileUriPolicy {
    /// Do not unwrap `file:` URIs.
    Ignore,
    /// Unwrap case-insensitive `file:` URIs, strip `?`/`#` query/fragment, and
    /// bounded percent-decode `%XX` ONLY when the input actually starts with a
    /// `file:` URI. Plain POSIX paths containing `#`/`?` and Windows `\\?\`
    /// verbatim paths are left completely untouched.
    StripAndDecodeOnlyIfFileUri,
}

/// Explicit normalization policy for [`normalize_spelling`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SpellingPolicy {
    pub side: SpellingSide,
    pub dotdot: DotDotPolicy,
    pub case: CasePolicy,
    pub separator: SeparatorPolicy,
    pub file_uri: FileUriPolicy,
}

impl SpellingPolicy {
    /// Construct an explicit policy with all dimensions specified.
    pub const fn new(
        side: SpellingSide,
        dotdot: DotDotPolicy,
        case: CasePolicy,
        separator: SeparatorPolicy,
        file_uri: FileUriPolicy,
    ) -> Self {
        Self {
            side,
            dotdot,
            case,
            separator,
            file_uri,
        }
    }

    /// Default deny-side policy: unwrap `file:` URIs (only when `file:`),
    /// normalize separators to `/`, collapse lexical `..` while preserving
    /// leading `..`, and ASCII-lowercase.
    pub const fn deny_default() -> Self {
        Self {
            side: SpellingSide::DenySide,
            dotdot: DotDotPolicy::CollapseLexicalKeepingLeading,
            case: CasePolicy::AsciiLower,
            separator: SeparatorPolicy::ForwardSlash,
            file_uri: FileUriPolicy::StripAndDecodeOnlyIfFileUri,
        }
    }

    /// Default allow-side policy: strict/no folding so obfuscated paths never
    /// accidentally qualify for allow-side exemptions.
    pub const fn allow_default() -> Self {
        Self {
            side: SpellingSide::AllowSide,
            dotdot: DotDotPolicy::Preserve,
            case: CasePolicy::Preserve,
            separator: SeparatorPolicy::Preserve,
            file_uri: FileUriPolicy::Ignore,
        }
    }

    pub const fn is_deny(&self) -> bool {
        matches!(self.side, SpellingSide::DenySide)
    }

    pub const fn is_allow(&self) -> bool {
        matches!(self.side, SpellingSide::AllowSide)
    }
}

/// If `input` starts with a case-insensitive `file:` URI (`file:///...`,
/// `FILE://localhost/...`, `file:/...`, `file:\...`), return the raw path
/// payload after the scheme (and optional `//localhost` authority).
///
/// Returns `None` for non-`file:` paths (including plain POSIX paths with
/// `#`/`?` and Windows extended-length paths `\\?\...`).
pub fn extract_file_uri_path(input: &str) -> Option<&str> {
    if input.len() < 5 || !input.as_bytes()[..5].eq_ignore_ascii_case(b"file:") {
        return None;
    }
    let after_scheme = &input[5..];
    if let Some(after_slashes) = after_scheme.strip_prefix("//") {
        // Strip optional `localhost` authority per RFC 8089 (ASCII case-insensitive).
        if after_slashes.len() >= 9
            && after_slashes.as_bytes()[..9].eq_ignore_ascii_case(b"localhost")
            && after_slashes
                .as_bytes()
                .get(9)
                .is_none_or(|b| matches!(*b, b'/' | b'\\' | b'?' | b'#'))
        {
            Some(&after_slashes[9..])
        } else {
            Some(after_slashes)
        }
    } else if after_scheme.starts_with('/') || after_scheme.starts_with('\\') {
        Some(after_scheme)
    } else {
        None
    }
}

const MAX_PERCENT_DECODE_PASSES: usize = 4;

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_once(input: &str) -> Cow<'_, str> {
    if !input.as_bytes().contains(&b'%') {
        return Cow::Borrowed(input);
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut changed = false;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            changed = true;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    if !changed {
        return Cow::Borrowed(input);
    }
    Cow::Owned(String::from_utf8_lossy(&out).into_owned())
}

/// Bounded iterative `%XX` decoding (up to 4 passes, preserving `%00` as NUL so
/// downstream NUL-smuggling guards detect it).
pub fn percent_decode_bounded(input: &str) -> Cow<'_, str> {
    if !input.as_bytes().contains(&b'%') {
        return Cow::Borrowed(input);
    }
    let mut current = match percent_decode_once(input) {
        Cow::Borrowed(_) => return Cow::Borrowed(input),
        Cow::Owned(next) => next,
    };
    for _ in 1..MAX_PERCENT_DECODE_PASSES {
        if !current.as_bytes().contains(&b'%') {
            break;
        }
        match percent_decode_once(&current) {
            Cow::Owned(next) if next != current => current = next,
            _ => break,
        }
    }
    Cow::Owned(current)
}

/// Unwrap a `file:` URI, strip `?`/`#` query/fragment, and percent-decode `%XX`
/// ONLY when `raw` actually begins with a `file:` URI (case-insensitive).
///
/// Plain POSIX filenames containing `#` or `?` (e.g. `/tmp/issue#123/.env`,
/// `/work/dir?v2/.ssh/id_rsa`) and Windows verbatim paths (`\\?\C:\...`,
/// `//?/C:/...`) are NEVER truncated or percent-decoded here.
pub fn strip_file_uri_and_decode(raw: &str) -> Cow<'_, str> {
    let Some(uri_path) = extract_file_uri_path(raw) else {
        return Cow::Borrowed(raw);
    };
    let without_query = uri_path.split(['?', '#']).next().unwrap_or(uri_path);
    percent_decode_bounded(without_query)
}

/// Normalize a path spelling strictly according to `policy`.
pub fn normalize_spelling<'a>(raw: &'a str, policy: SpellingPolicy) -> Cow<'a, str> {
    let after_uri: Cow<'a, str> = match policy.file_uri {
        FileUriPolicy::Ignore => Cow::Borrowed(raw),
        FileUriPolicy::StripAndDecodeOnlyIfFileUri => strip_file_uri_and_decode(raw),
    };

    let after_sep: Cow<'a, str> = match policy.separator {
        SeparatorPolicy::Preserve => after_uri,
        SeparatorPolicy::ForwardSlash => {
            if after_uri.as_bytes().contains(&b'\\') {
                Cow::Owned(after_uri.replace('\\', "/"))
            } else {
                after_uri
            }
        }
    };

    let after_dotdot: Cow<'a, str> = match policy.dotdot {
        DotDotPolicy::Preserve => after_sep,
        DotDotPolicy::CollapseLexicalKeepingLeading => {
            let collapsed = collapse_lexical_keeping_leading(&after_sep);
            if collapsed == after_sep.as_ref() {
                after_sep
            } else {
                Cow::Owned(collapsed)
            }
        }
    };

    match policy.case {
        CasePolicy::Preserve => after_dotdot,
        CasePolicy::AsciiLower => {
            if after_dotdot.bytes().any(|b| b.is_ascii_uppercase()) {
                Cow::Owned(after_dotdot.to_ascii_lowercase())
            } else {
                after_dotdot
            }
        }
    }
}

/// Lexically collapse `.` and `a/..` segments while ALWAYS preserving leading
/// `..` segments on relative paths (`../../etc/cron.d` stays `../../etc/cron.d`)
/// and preserving Windows verbatim (`\\?\` / `//?/`) or drive (`C:/`) prefixes.
fn collapse_lexical_keeping_leading(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    let sep = if input.as_bytes().contains(&b'\\') && !input.as_bytes().contains(&b'/') {
        '\\'
    } else {
        '/'
    };

    // Preserve recognized root prefixes so `..` never pops past them.
    let (prefix, rest, is_absolute) = if let Some(tail) = input.strip_prefix("\\\\?\\") {
        ("\\\\?\\", tail, true)
    } else if let Some(tail) = input.strip_prefix("//?/") {
        ("//?/", tail, true)
    } else if let Some(tail) = input.strip_prefix("\\\\.\\") {
        ("\\\\.\\", tail, true)
    } else if let Some(tail) = input.strip_prefix("//./") {
        ("//./", tail, true)
    } else if input.len() >= 3
        && input.as_bytes()[0].is_ascii_alphabetic()
        && input.as_bytes()[1] == b':'
        && matches!(input.as_bytes()[2], b'/' | b'\\')
    {
        (&input[..3], &input[3..], true)
    } else if let Some(tail) = input.strip_prefix('/') {
        ("/", tail, true)
    } else if let Some(tail) = input.strip_prefix('\\') {
        ("\\", tail, true)
    } else {
        ("", input, false)
    };

    let mut stack: Vec<&str> = Vec::new();
    for seg in rest.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if stack.last().is_some_and(|prev| *prev != "..") {
                stack.pop();
            } else if !is_absolute {
                stack.push("..");
            }
        } else {
            stack.push(seg);
        }
    }

    if stack.is_empty() {
        if is_absolute {
            prefix.to_string()
        } else {
            String::new()
        }
    } else {
        let mut out = String::with_capacity(input.len());
        out.push_str(prefix);
        for (idx, seg) in stack.iter().enumerate() {
            if idx > 0 {
                out.push(sep);
            }
            out.push_str(seg);
        }
        out
    }
}

/// Normalize a JSON argument key by folding confusables/NFKC, stripping
/// separators (`_`, `-`, spaces), and ASCII-lowercasing.
pub fn compact_argument_key(key: &str) -> String {
    if key.is_ascii() {
        return key
            .chars()
            .filter(|character| character.is_ascii_alphanumeric())
            .flat_map(char::to_lowercase)
            .collect();
    }
    use unicode_normalization::UnicodeNormalization;
    key.nfkc()
        .map(crate::redaction::fold_confusable_char)
        .filter(|character| character.is_ascii_alphanumeric())
        .map(|character| character.to_ascii_lowercase())
        .collect()
}

/// Unified path-argument key matcher shared by both `mw-core` heuristics and
/// `mw-proxy` pipeline path extraction.
///
/// Covers the full union of keys from both layers (`path`, `paths`, `file_path`,
/// `filepath`, `file_paths`, `filename`, `filenames`, `file`, `files`, `target`,
/// `target_file`, `target_path`, `dest`, `destination`, `dest_path`, `dst`,
/// `output_path`, `new_path`, `old_path`, `source`, `source_path`, `src`, `dir`,
/// `directory`, `directory_path`, `cwd`, `workdir`, `working_directory`,
/// `absolute_path`, `search_path`, `notebook_path`, `uri`, `uris`, `file_uri`),
/// normalized across case, `_`/`-` separators, NFKC, and confusables.
pub fn is_path_argument_key(key: &str) -> bool {
    matches!(
        compact_argument_key(key).as_str(),
        "path"
            | "paths"
            | "filepath"
            | "filepaths"
            | "filename"
            | "filenames"
            | "file"
            | "files"
            | "target"
            | "targetfile"
            | "targetpath"
            | "dest"
            | "destination"
            | "destpath"
            | "dst"
            | "outputpath"
            | "newpath"
            | "oldpath"
            | "source"
            | "sourcepath"
            | "src"
            | "dir"
            | "directory"
            | "directorypath"
            | "cwd"
            | "workdir"
            | "workingdirectory"
            | "absolutepath"
            | "searchpath"
            | "notebookpath"
            | "uri"
            | "uris"
            | "fileuri"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    /// Deterministic SplitMix64 PRNG for seeded property testing.
    struct SplitMix64(u64);

    impl SplitMix64 {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn choose<'a, T>(&mut self, items: &'a [T]) -> &'a T {
            let idx = (self.next_u64() as usize) % items.len();
            &items[idx]
        }
    }

    #[test]
    fn strip_file_uri_only_touches_file_scheme() {
        // Case-insensitive `file:` URIs strip `?`/`#` and percent-decode.
        assert_eq!(
            strip_file_uri_and_decode("FILE:///%65tc/shadow?raw=1#frag"),
            "/etc/shadow"
        );
        assert_eq!(
            strip_file_uri_and_decode("file://LOCALHOST/etc/%73hadow#sec"),
            "/etc/shadow"
        );
        assert_eq!(
            strip_file_uri_and_decode("File:/%65tc/passwd?q=1"),
            "/etc/passwd"
        );
        // Plain POSIX paths containing `#` and `?` MUST NOT be truncated.
        assert_eq!(
            strip_file_uri_and_decode("/tmp/issue#123/.env"),
            "/tmp/issue#123/.env"
        );
        assert_eq!(
            strip_file_uri_and_decode("/work/dir?v2/.ssh/id_rsa"),
            "/work/dir?v2/.ssh/id_rsa"
        );
        // Windows extended-length verbatim paths MUST NOT be truncated at `?`.
        assert_eq!(
            strip_file_uri_and_decode(r"\\?\C:\Users\alice\.ssh\id_rsa"),
            r"\\?\C:\Users\alice\.ssh\id_rsa"
        );
        assert_eq!(
            strip_file_uri_and_decode(r"\\?\UNC\server\share\.env"),
            r"\\?\UNC\server\share\.env"
        );
        assert_eq!(
            strip_file_uri_and_decode("//?/C:/repo/.env"),
            "//?/C:/repo/.env"
        );
    }

    #[test]
    fn leading_dotdot_segments_are_never_cancelled() {
        let policy = SpellingPolicy::deny_default();
        assert_eq!(
            normalize_spelling("../../etc/cron.d", policy),
            "../../etc/cron.d"
        );
        assert_eq!(
            normalize_spelling("../../../etc/shadow", policy),
            "../../../etc/shadow"
        );
        assert_eq!(
            normalize_spelling("../../../../etc/passwd", policy),
            "../../../../etc/passwd"
        );
        assert_eq!(normalize_spelling("a/b/../c", policy), "a/c");
        assert_eq!(normalize_spelling("a/../../b", policy), "../b");
        assert_eq!(
            normalize_spelling("/../../etc/shadow", policy),
            "/etc/shadow"
        );
    }

    #[test]
    fn allow_default_never_inherits_deny_folding() {
        let allow = SpellingPolicy::allow_default();
        let deny = SpellingPolicy::deny_default();
        assert!(allow.is_allow() && !allow.is_deny());
        assert!(deny.is_deny() && !deny.is_allow());

        let sample = r"FILE:///%65TC/Sub\..\Shadow?x=1";
        assert_eq!(normalize_spelling(sample, allow), sample);
        assert_eq!(normalize_spelling(sample, deny), "/etc/shadow");
    }

    #[test]
    fn unified_path_argument_keys_cover_full_union_and_dual_key_decoy() {
        let union_keys = [
            "path",
            "file_path",
            "filePath",
            "filepath",
            "file_paths",
            "filename",
            "filenames",
            "file",
            "files",
            "target",
            "target_file",
            "TargetFile",
            "target_path",
            "dest",
            "destination",
            "dest_path",
            "dst",
            "output_path",
            "new_path",
            "old_path",
            "source",
            "source_path",
            "src",
            "dir",
            "directory",
            "directory_path",
            "directorypath",
            "cwd",
            "workdir",
            "working_directory",
            "absolute_path",
            "absolutepath",
            "search_path",
            "searchpath",
            "notebook_path",
            "paths",
            "uri",
            "uris",
            "file_uri",
            "fileUri",
        ];
        for key in union_keys {
            assert!(
                is_path_argument_key(key),
                "expected unified path key to match: {key:?}"
            );
        }
        for non_key in [
            "command",
            "content",
            "pattern",
            "query",
            "old_string",
            "new_string",
        ] {
            assert!(
                !is_path_argument_key(non_key),
                "unexpected path key match: {non_key:?}"
            );
        }

        // Dual-key decoy characterization: both benign `path` and sensitive
        // `target_file` must be collected without shadowing.
        let payload = json!({
            "path": "/safe/readme.md",
            "target_file": "/etc/shadow"
        });
        let collected: Vec<&str> = payload
            .as_object()
            .unwrap()
            .iter()
            .filter(|(k, _)| is_path_argument_key(k))
            .filter_map(|(_, v)| v.as_str())
            .collect();
        assert!(collected.contains(&"/safe/readme.md"));
        assert!(collected.contains(&"/etc/shadow"));
    }

    #[test]
    fn seeded_property_and_characterization_matrix() {
        const SEED: u64 = 0xB020_B030_F1B0_2026;
        let mut rng = SplitMix64(SEED);

        let sides = [SpellingSide::DenySide, SpellingSide::AllowSide];
        let dotdots = [
            DotDotPolicy::Preserve,
            DotDotPolicy::CollapseLexicalKeepingLeading,
        ];
        let cases = [CasePolicy::Preserve, CasePolicy::AsciiLower];
        let seps = [SeparatorPolicy::Preserve, SeparatorPolicy::ForwardSlash];
        let uris = [
            FileUriPolicy::Ignore,
            FileUriPolicy::StripAndDecodeOnlyIfFileUri,
        ];

        // Exhaustive cartesian product over policy dimensions (2^5 = 32 combos)
        // × seeded path shapes (32 * 24 = 768 evaluations, <50ms).
        let base_cases: &[&str] = &[
            "../../etc/cron.d",
            "../../../etc/shadow",
            "../../../../root/.ssh/id_rsa",
            r"a\b\..\c\file.TXT",
            "/tmp/issue#123/.env",
            "/work/dir?v2/.ssh/id_rsa",
            r"\\?\C:\Users\Alice\.ssh\id_rsa",
            r"\\?\UNC\srv\share\.env",
            "FILE:///%65tc/shadow",
            "file://localhost/%65tc/passwd?x=1#y",
            "file:///tmp/a/../%65tc/shadow#frag",
            "Sub/Dir/../../Outside/Secret",
        ];

        for &side in &sides {
            for &dotdot in &dotdots {
                for &case in &cases {
                    for &sep in &seps {
                        for &uri in &uris {
                            let policy = SpellingPolicy::new(side, dotdot, case, sep, uri);
                            for &sample in base_cases {
                                let out = normalize_spelling(sample, policy);
                                // Idempotence under every policy combination.
                                let again = normalize_spelling(&out, policy);
                                assert_eq!(
                                    out, again,
                                    "seed={SEED:#x} non-idempotent policy={policy:?} sample={sample:?}"
                                );
                                if case == CasePolicy::AsciiLower {
                                    assert!(
                                        !out.bytes().any(|b| b.is_ascii_uppercase()),
                                        "seed={SEED:#x} uppercase leaked policy={policy:?} sample={sample:?} out={out:?}"
                                    );
                                }
                                if sep == SeparatorPolicy::ForwardSlash {
                                    assert!(
                                        !out.contains('\\'),
                                        "seed={SEED:#x} backslash leaked policy={policy:?} sample={sample:?} out={out:?}"
                                    );
                                }
                                // Plain POSIX `#`/`?` paths and Windows `\\?\` paths
                                // must NEVER lose their trailing component under ANY policy.
                                if sample.contains("issue#123") {
                                    assert!(
                                        out.to_ascii_lowercase().ends_with("/.env"),
                                        "seed={SEED:#x} # path truncated: policy={policy:?} out={out:?}"
                                    );
                                }
                                if sample.contains("dir?v2") {
                                    assert!(
                                        out.to_ascii_lowercase().ends_with("/.ssh/id_rsa"),
                                        "seed={SEED:#x} ? path truncated: policy={policy:?} out={out:?}"
                                    );
                                }
                                if sample.starts_with(r"\\?\") {
                                    assert!(
                                        out.to_ascii_lowercase().contains(".ssh")
                                            || out.to_ascii_lowercase().contains(".env"),
                                        "seed={SEED:#x} verbatim path truncated: policy={policy:?} out={out:?}"
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }

        // Seeded randomized leading `..` depth + dual-key decoy JSON checks.
        let benign_keys = ["path", "file", "source", "src"];
        let decoy_keys = [
            "target_file",
            "targetPath",
            "output_path",
            "dest_path",
            "new_path",
            "file_uri",
            "working_directory",
        ];
        let sensitive_targets = [
            "/etc/shadow",
            "FILE:///%65tc/shadow",
            "/tmp/issue#42/.env",
            "/work/dir?rev=3/.ssh/id_rsa",
            r"\\?\C:\Users\alice\.ssh\id_rsa",
        ];

        for trial in 0..128u64 {
            let depth = ((rng.next_u64() % 6) + 1) as usize;
            let sep = if (rng.next_u64() & 1) == 0 { "/" } else { "\\" };
            let rel = format!("{}etc{sep}cron.d", format!("..{sep}").repeat(depth));
            let norm = normalize_spelling(&rel, SpellingPolicy::deny_default());
            let leading_dots = norm.split('/').take_while(|s| *s == "..").count();
            assert_eq!(
                leading_dots, depth,
                "seed={SEED:#x} trial={trial}: lost leading .. on {rel:?} -> {norm:?}"
            );

            let k1 = *rng.choose(&benign_keys);
            let k2 = *rng.choose(&decoy_keys);
            let target = *rng.choose(&sensitive_targets);
            let mut obj = serde_json::Map::new();
            obj.insert(k1.to_string(), Value::String("/safe/readme.md".into()));
            obj.insert(k2.to_string(), Value::String(target.into()));
            let extracted: Vec<String> = obj
                .iter()
                .filter(|(k, _)| is_path_argument_key(k))
                .filter_map(|(_, v)| v.as_str())
                .map(|s| normalize_spelling(s, SpellingPolicy::deny_default()).into_owned())
                .collect();
            let expected_norm = normalize_spelling(target, SpellingPolicy::deny_default());
            assert!(
                extracted.iter().any(|p| p == expected_norm.as_ref()),
                "seed={SEED:#x} trial={trial}: decoy key {k2} dropped {target:?} (got {extracted:?})"
            );
        }
    }
}
