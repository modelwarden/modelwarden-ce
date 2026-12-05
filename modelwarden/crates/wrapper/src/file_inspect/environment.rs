//! Boundary policy for environment context returned by the wrapper.
//!
//! The wrapper deliberately exposes a small, exact-key projection.  The
//! projection is independent of the process environment and of persisted
//! proxy configuration: callers pass the source pairs in, and the wrapper
//! returns only routine shell/locale/build context.  The proxy's configured
//! context-sink redaction remains an additional caller-side policy.

const ALLOWED_KEYS: [&str; 16] = [
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "PWD",
    "OLDPWD",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "COLORTERM",
    "TZ",
    "CI",
    "COLUMNS",
    "LINES",
];

/// Bound the projected context list returned at the wrapper boundary.
const MAX_ENTRIES: usize = ALLOWED_KEYS.len();

/// Environment values are diagnostic context, not arbitrary file content.
/// Four KiB keeps a large PATH or terminal value useful while bounding prompt
/// and allocation growth before the caller applies its own redaction policy.
const MAX_VALUE_BYTES: usize = 4 * 1024;

/// Project wrapper-provided environment pairs into the supported boundary
/// contract.
///
/// Matching is exact and case-sensitive.  In particular, names such as
/// `PATH_EXTRA`, `LC_ALL_SECRET`, and `AWS_SECRET_ACCESS_KEY` are not admitted
/// by a prefix or substring match.  Values for admitted names pass through
/// the shared mw-core credential-pattern redactor, then are capped at a UTF-8
/// boundary.  Duplicate admitted keys keep their first value, matching the
/// first-observation semantics of a malformed remote response while retaining
/// the entry bound.
/// Whether `key` is on the wrapper's environment allow-list (exact match).
pub(super) fn allowed_key(key: &str) -> bool {
    ALLOWED_KEYS.contains(&key)
}

pub(super) fn project(vars: impl IntoIterator<Item = (String, String)>) -> Vec<(String, String)> {
    let mut projected = Vec::with_capacity(MAX_ENTRIES);

    for (key, value) in vars {
        if !allowed_key(&key) || projected.iter().any(|(seen, _)| seen == &key) {
            continue;
        }

        let value = truncate_utf8(&mw_core::redaction::redact_text(&value), MAX_VALUE_BYTES);
        projected.push((key, value));
        if projected.len() == MAX_ENTRIES {
            break;
        }
    }

    projected
}

fn truncate_utf8(value: &str, max_bytes: usize) -> String {
    if value.len() <= max_bytes {
        return value.to_owned();
    }

    let mut end = max_bytes;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_owned()
}

#[cfg(test)]
mod tests {
    use super::{MAX_ENTRIES, MAX_VALUE_BYTES, project};

    #[test]
    fn admits_exact_routine_keys_and_redacts_allowed_values() {
        let projected = project([
            (
                "PATH".into(),
                "OPENAI_API_KEY=sk-proj-abcdefghijklmnop".into(),
            ),
            ("HOME".into(), "/home/modelwarden".into()),
            ("PATH_EXTRA".into(), "should-not-pass".into()),
            ("LC_ALL_SECRET".into(), "should-not-pass".into()),
            ("AWS_SECRET_ACCESS_KEY".into(), "should-not-pass".into()),
            ("TERM".into(), "xterm-256color".into()),
        ]);

        assert_eq!(
            projected,
            vec![
                ("PATH".into(), "OPENAI_API_KEY=<redacted>".into()),
                ("HOME".into(), "/home/modelwarden".into()),
                ("TERM".into(), "xterm-256color".into()),
            ]
        );
        let rendered = format!("{projected:?}");
        assert!(!rendered.contains("sk-proj-abcdefghijklmnop"));
        assert!(!rendered.contains("should-not-pass"));
    }

    #[test]
    fn exact_matching_does_not_admit_case_or_prefix_variants() {
        let projected = project([
            ("path".into(), "/tmp/unsafe-case-variant".into()),
            ("LANGUAGE".into(), "unsafe-prefix-variant".into()),
            ("LC_ALL".into(), "C.UTF-8".into()),
        ]);

        assert_eq!(projected, vec![("LC_ALL".into(), "C.UTF-8".into())]);
    }

    #[test]
    fn bounds_entries_values_and_duplicate_keys() {
        let long = "é".repeat(MAX_VALUE_BYTES + 100);
        let mut vars = vec![("PATH".into(), long)];
        vars.extend(
            (0..(MAX_ENTRIES * 3)).map(|index| ("LANG".into(), format!("duplicate-{index}"))),
        );
        vars.extend((0..MAX_ENTRIES).map(|index| ("TERM".into(), format!("term-{index}"))));

        let projected = project(vars);

        assert!(projected.len() <= MAX_ENTRIES);
        assert_eq!(projected.iter().filter(|(key, _)| key == "LANG").count(), 1);
        assert_eq!(projected.iter().filter(|(key, _)| key == "TERM").count(), 1);
        assert!(
            projected
                .iter()
                .all(|(_, value)| value.len() <= MAX_VALUE_BYTES)
        );
        assert!(
            projected
                .iter()
                .all(|(_, value)| value.is_char_boundary(value.len()))
        );
    }

    #[test]
    fn projection_is_idempotent() {
        let once = project([
            ("PATH".into(), "safe-path".into()),
            (
                "CI".into(),
                "OPENAI_API_KEY=sk-proj-abcdefghijklmnop".into(),
            ),
            ("UNKNOWN".into(), "discarded".into()),
        ]);

        assert_eq!(project(once.clone()), once);
    }
}
