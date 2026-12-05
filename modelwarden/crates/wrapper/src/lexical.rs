//! NTFS short-name alias recognition for local credential-store protection.
//!
//! The mounted-Windows home guard uses this pure shape predicate to fail
//! closed when an 8.3 alias can reach a credential store under another name.

/// An NTFS 8.3 alias: one to six characters, `~`, digits, and an optional
/// extension of one to three characters (`MICROS~1`, `CREDEN~2.DAT`).
pub fn is_short_name_alias(component: &str) -> bool {
    let (stem, extension) = match component.rsplit_once('.') {
        Some((stem, extension)) if !stem.is_empty() => (stem, Some(extension)),
        _ => (component, None),
    };
    let Some((head, number)) = stem.split_once('~') else {
        return false;
    };
    (1..=6).contains(&head.chars().count())
        && !number.is_empty()
        && number.chars().all(|c| c.is_ascii_digit())
        && extension.is_none_or(|extension| (1..=3).contains(&extension.chars().count()))
}

#[cfg(test)]
mod tests {
    use super::is_short_name_alias;

    #[test]
    fn the_short_name_alias_shape_is_exact() {
        for alias in [
            "MICROS~1",
            "credEN~2",
            "A~1",
            "GITHUB~12",
            "REPORT~2.TXT",
            "x~3.db",
        ] {
            assert!(is_short_name_alias(alias), "{alias}");
        }
        for name in [
            "notes~draft.md",
            "backup~",
            "~1",
            "toolong~1",
            "a~",
            "a~1.jpeg",
            ".ssh",
            "plain.txt",
            "a~b1",
        ] {
            assert!(!is_short_name_alias(name), "{name}");
        }
    }
}
