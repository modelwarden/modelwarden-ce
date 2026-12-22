//! Text-only path handling for a remote wrapper.
//!
//! A remote wrapper's paths name files on **another machine**, so nothing here
//! may consult the proxy's own file system: no canonicalisation, no existence
//! check, no link resolution, no environment. Every function works on the text
//! alone. The peer re-checks every path canonically inside its own root; these
//! checks only narrow what is sent to it.
//!
//! The peer's operating system is not known to the proxy, so both spellings are
//! understood: POSIX (`/srv/repo`) and Windows drive paths (`C:\repo` or
//! `C:/repo`). Comparisons fold case in both forms (a macOS or Windows peer is
//! case-insensitive) and, in the Windows form, ignore the trailing dots and
//! spaces and the `:stream` suffix Windows drops when it opens a file.

/// Which spelling an absolute path uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathForm {
    /// `/a/b`.
    Posix,
    /// `C:\a\b` or `C:/a/b`.
    Windows,
}

/// An absolute path in one of the two forms, lexically normalised: separators
/// unified, `.` and empty components dropped, `..` applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LexicalPath {
    form: PathForm,
    /// Upper-case drive letter, Windows drive-letter form only.
    drive: Option<char>,
    /// `(server, share)` for a legitimate UNC root (`\\server\share\...`),
    /// admitted only when explicitly anchored to the workspace root (Bug 8).
    unc: Option<(String, String)>,
    parts: Vec<String>,
}

impl LexicalPath {
    /// Parse an absolute path. `None` for an empty or relative text, a NUL, a
    /// `..` that would rise above the root, a drive-relative `C:x`, or a
    /// network or device spelling (`//…`, `\\…`), which a remote wrapper never
    /// reads off-root.
    pub fn parse_absolute(text: &str) -> Option<Self> {
        if text.is_empty() || text.contains('\0') {
            return None;
        }
        let bytes = text.as_bytes();
        if bytes.len() >= 2 && is_separator(bytes[0]) && is_separator(bytes[1]) {
            return None;
        }
        if bytes[0] == b'/' {
            let parts = normalise(Vec::new(), text[1..].split('/'), PathForm::Posix)?;
            return Some(Self {
                form: PathForm::Posix,
                drive: None,
                unc: None,
                parts,
            });
        }
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && is_separator(bytes[2])
        {
            let parts = normalise(Vec::new(), text[3..].split(['\\', '/']), PathForm::Windows)?;
            return Some(Self {
                form: PathForm::Windows,
                drive: Some(char::from(bytes[0].to_ascii_uppercase())),
                unc: None,
                parts,
            });
        }
        None
    }

    /// Parse a legitimate UNC workspace root (`\\server\share[\subpath]`),
    /// rejecting device/object-manager spellings (`\\.\`, `\\?\`), empty
    /// server/share, or step segments (Bug 8).
    pub fn parse_unc_root(text: &str) -> Option<Self> {
        if text.is_empty() || text.contains('\0') {
            return None;
        }
        let bytes = text.as_bytes();
        if bytes.len() < 5 || !is_separator(bytes[0]) || !is_separator(bytes[1]) {
            return None;
        }
        // Reject device/verbatim namespaces (`\\.\`, `\\?\`, `///`).
        if matches!(bytes[2], b'.' | b'?' | b'/' | b'\\') {
            return None;
        }
        let mut iter = text[2..].split(['\\', '/']);
        let server = iter.next()?.trim();
        let share = iter.next()?.trim();
        if server.is_empty()
            || share.is_empty()
            || server.bytes().all(|b| matches!(b, b'.' | b' '))
            || share.bytes().all(|b| matches!(b, b'.' | b' '))
        {
            return None;
        }
        let parts = normalise(Vec::new(), iter, PathForm::Windows)?;
        Some(Self {
            form: PathForm::Windows,
            drive: None,
            unc: Some((server.to_string(), share.to_string())),
            parts,
        })
    }

    /// Parse an absolute path, additionally admitting UNC paths on the exact
    /// same `(server, share)` as `root` when `root` itself is a UNC root.
    pub fn parse_absolute_for_root(text: &str, root: Option<&LexicalPath>) -> Option<Self> {
        if let Some(parsed) = Self::parse_absolute(text) {
            return Some(parsed);
        }
        let root_unc = root.and_then(|r| r.unc.as_ref())?;
        let candidate = Self::parse_unc_root(text)?;
        let cand_unc = candidate.unc.as_ref()?;
        (cand_unc.0.eq_ignore_ascii_case(&root_unc.0)
            && cand_unc.1.eq_ignore_ascii_case(&root_unc.1))
        .then_some(candidate)
    }

    /// `relative` joined below `self`, normalised. `None` when `relative` is
    /// empty, absolute in either form, drive-qualified, holds a NUL, uses
    /// Win32 dot-space traversal (`".. "`, `".. ."`), or climbs above `self`.
    pub fn join_relative(&self, relative: &str) -> Option<Self> {
        if relative.is_empty() || relative.contains('\0') || is_absolute_text(relative) {
            return None;
        }
        let bytes = relative.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return None;
        }
        let pieces: Vec<&str> = match self.form {
            PathForm::Posix => relative.split('/').collect(),
            PathForm::Windows => relative.split(['\\', '/']).collect(),
        };
        let floor = self.parts.len();
        let mut parts = self.parts.clone();
        for piece in pieces {
            match piece {
                "" | "." => {}
                ".." => {
                    if parts.len() <= floor {
                        return None;
                    }
                    parts.pop();
                }
                part => {
                    if self.form == PathForm::Windows && is_win32_dot_space_component(part) {
                        return None;
                    }
                    parts.push(part.to_string());
                }
            }
        }
        Some(Self {
            form: self.form,
            drive: self.drive,
            unc: self.unc.clone(),
            parts,
        })
    }

    /// The spelling.
    pub fn form(&self) -> PathForm {
        self.form
    }

    /// The normalised components below the root.
    pub fn parts(&self) -> &[String] {
        &self.parts
    }

    /// The last component, if any.
    pub fn file_name(&self) -> Option<&str> {
        self.parts.last().map(String::as_str)
    }

    /// Each component as it is compared: case folded and, in the Windows
    /// form, without the trailing dots/spaces and `:stream` suffix Windows
    /// ignores when it opens the file.
    pub fn comparison_parts(&self) -> Vec<String> {
        self.parts
            .iter()
            .map(|part| comparison_key(part, self.form))
            .collect()
    }

    fn same_root(&self, other: &LexicalPath) -> bool {
        if self.form != other.form || self.drive != other.drive {
            return false;
        }
        match (&self.unc, &other.unc) {
            (None, None) => true,
            (Some((s1, h1)), Some((s2, h2))) => {
                s1.eq_ignore_ascii_case(s2) && h1.eq_ignore_ascii_case(h2)
            }
            _ => false,
        }
    }

    /// Whether `prefix` is this path or one of its ancestors, in the same form.
    pub fn starts_with(&self, prefix: &LexicalPath) -> bool {
        if !self.same_root(prefix) {
            return false;
        }
        if prefix.parts.len() > self.parts.len() {
            return false;
        }
        self.comparison_parts()
            .iter()
            .zip(prefix.comparison_parts())
            .all(|(mine, theirs)| *mine == theirs)
    }

    /// Like [`Self::starts_with`], except that a component which could be an
    /// NTFS 8.3 short name matches any prefix component: text alone cannot
    /// tell which long name `SSH~1` stands for, so a prefix check fails closed.
    pub fn may_start_with(&self, prefix: &LexicalPath) -> bool {
        if !self.same_root(prefix) {
            return false;
        }
        if prefix.parts.len() > self.parts.len() {
            return false;
        }
        self.comparison_parts()
            .iter()
            .zip(prefix.comparison_parts())
            .zip(self.alias_flags())
            .all(|((mine, theirs), alias)| alias || *mine == theirs)
    }

    /// Whether any component could be an NTFS 8.3 short name (`SSH~1`,
    /// `MICROS~1`), which Windows opens as another spelling of a long name the
    /// text checks would refuse. It applies to the Windows form and to POSIX
    /// paths on a WSL-mounted drive (`/mnt/c/...`); elsewhere `~1` is a plain
    /// character in a POSIX name.
    pub fn has_short_name_alias(&self) -> bool {
        self.alias_flags().into_iter().any(|alias| alias)
    }

    /// Like [`Self::has_short_name_alias`], except that a **leaf** filename
    /// with a benign build/source/archive extension (such as `BUILD~1.GZ`) and
    /// non-sensitive stem is not rejected as a credential-file alias, while
    /// every directory alias (`SSH~1/...`, `MICROS~1/...`) and every
    /// credential-shaped alias (`CREDEN~1.JSO`, `ENV~1`, `SECRET~1.GZ`) stays
    /// fail-closed (Bug 8).
    pub fn has_sensitive_short_name_alias(&self) -> bool {
        let flags = self.alias_flags();
        let last_index = self.parts.len().saturating_sub(1);
        flags.into_iter().enumerate().any(|(index, alias)| {
            if !alias {
                return false;
            }
            if index < last_index {
                // Any directory-level 8.3 alias could hide `.ssh`, `.aws`, etc.
                return true;
            }
            let key = comparison_key(&self.parts[index], PathForm::Windows);
            !is_benign_leaf_tilde_artifact(&key)
        })
    }

    fn alias_flags(&self) -> Vec<bool> {
        let first = match self.form {
            PathForm::Windows => 0,
            PathForm::Posix => match self.parts.as_slice() {
                [mnt, drive, ..] if mnt.eq_ignore_ascii_case("mnt") && is_drive_letter(drive) => 2,
                _ => return vec![false; self.parts.len()],
            },
        };
        self.parts
            .iter()
            .enumerate()
            .map(|(index, part)| {
                index >= first && is_short_name_alias(&comparison_key(part, PathForm::Windows))
            })
            .collect()
    }

    /// The path as text in its own form: `/a/b`, `C:\a\b`, or `\\server\share\a\b`.
    pub fn render(&self) -> String {
        match self.form {
            PathForm::Posix => format!("/{}", self.parts.join("/")),
            PathForm::Windows => {
                if let Some((server, share)) = &self.unc {
                    if self.parts.is_empty() {
                        format!("\\\\{server}\\{share}")
                    } else {
                        format!("\\\\{server}\\{share}\\{}", self.parts.join("\\"))
                    }
                } else {
                    format!("{}:\\{}", self.drive.unwrap_or('C'), self.parts.join("\\"))
                }
            }
        }
    }
}

/// Whether `text` is absolute in either form (`/…`, `X:\…`, `X:/…`), or a
/// network or device spelling (`//…`, `\\…`).
pub fn is_absolute_text(text: &str) -> bool {
    let bytes = text.as_bytes();
    match bytes {
        [] => false,
        [first, ..] if is_separator(*first) => true,
        [drive, b':', separator, ..] => drive.is_ascii_alphabetic() && is_separator(*separator),
        _ => false,
    }
}

/// The first of `blocked_prefixes` that `path` lies under, compared as text
/// only. Only absolute entries count: a `~` entry names the proxy user's home,
/// which means nothing on the peer, and a relative entry has no anchor. A
/// component that could be an 8.3 short name counts as matching (see
/// [`LexicalPath::may_start_with`]). The peer enforces its own prefixes
/// canonically.
fn strip_verbatim_windows_prefix(text: &str) -> (&str, bool, bool) {
    let bytes = text.as_bytes();
    if bytes.len() >= 4
        && is_separator(bytes[0])
        && is_separator(bytes[1])
        && matches!(bytes[2], b'?' | b'.')
        && is_separator(bytes[3])
    {
        if bytes[2] == b'?'
            && bytes.len() >= 8
            && bytes[4..7].eq_ignore_ascii_case(b"unc")
            && is_separator(bytes[7])
        {
            return (&text[8..], true, true);
        }
        return (&text[4..], true, false);
    }
    (text, false, false)
}

pub fn blocked_prefix_match(path: &str, blocked_prefixes: &[String]) -> Option<String> {
    if blocked_prefixes.is_empty() {
        return None;
    }
    let parse = |text: &str| -> (Option<LexicalPath>, bool) {
        let trimmed = text.trim();
        let (stripped, had_verbatim, is_unc) = strip_verbatim_windows_prefix(trimmed);
        let unc_text;
        let normalized = if is_unc {
            unc_text = format!(r"\\{stripped}");
            unc_text.as_str()
        } else {
            stripped
        };
        let parsed = LexicalPath::parse_absolute(normalized)
            .or_else(|| LexicalPath::parse_unc_root(normalized));
        (parsed, had_verbatim)
    };
    let (path, path_had_verbatim) = parse(path);
    let Some(path) = path else {
        // Fail closed for unparseable Windows verbatim/device spellings (`\\?\`, `\\.\`).
        return path_had_verbatim
            .then(|| blocked_prefixes.first().cloned())
            .flatten();
    };
    blocked_prefixes.iter().find_map(|entry| {
        let (prefix, _) = parse(entry);
        let prefix = prefix?;
        path.may_start_with(&prefix).then(|| entry.clone())
    })
}

/// An NTFS 8.3 alias: one to six characters (no dots), `~`, positive digits,
/// and an optional extension of one to three characters (`MICROS~1`,
/// `GITHUB~12`, `CREDEN~2.DAT`).
pub fn is_short_name_alias(component: &str) -> bool {
    let (stem, extension) = match component.rsplit_once('.') {
        Some((stem, extension)) if !stem.is_empty() => (stem, Some(extension)),
        _ => (component, None),
    };
    if stem.contains('.') {
        return false;
    }
    let Some((head, number)) = stem.split_once('~') else {
        return false;
    };
    (1..=6).contains(&head.chars().count())
        && !number.is_empty()
        && !number.starts_with('0')
        && number.chars().all(|c| c.is_ascii_digit())
        && extension.is_none_or(|extension| (1..=3).contains(&extension.chars().count()))
}

fn is_benign_leaf_tilde_artifact(folded_component: &str) -> bool {
    const BENIGN_EXTS: &[&str] = &[
        "gz", "bz2", "xz", "zst", "zip", "tar", "rs", "go", "py", "js", "ts", "md", "txt", "png",
        "jpg", "svg", "pdf", "css", "htm", "map",
    ];
    const SENSITIVE_STEM_PREFIXES: &[&str] = &[
        "env", "sec", "cred", "key", "ssh", "gpg", "gnup", "kube", "auth", "hist", "netr", "npmr",
        "pypi", "pgpa", "dock", "vaul", "toke", "pass", "id_", "priv", "cert", "aws", "azur",
        "gclo", "tfst", "s3cf", "boto", "my", "msmt", "fetc", "audi", "conf", "sett", "grad",
    ];
    let Some((stem, ext)) = folded_component.rsplit_once('.') else {
        return false;
    };
    if !BENIGN_EXTS.contains(&ext) {
        return false;
    }
    let head = stem.split_once('~').map_or(stem, |(h, _)| h);
    let clean_head = head.trim_start_matches(['.', '_']);
    !clean_head.is_empty()
        && !SENSITIVE_STEM_PREFIXES
            .iter()
            .any(|prefix| clean_head.starts_with(prefix))
}

fn is_win32_dot_space_component(piece: &str) -> bool {
    !piece.is_empty()
        && piece != "."
        && piece != ".."
        && piece.trim_end_matches(['.', ' ']).is_empty()
}

fn is_drive_letter(part: &str) -> bool {
    part.len() == 1 && part.as_bytes()[0].is_ascii_alphabetic()
}

fn is_separator(byte: u8) -> bool {
    byte == b'/' || byte == b'\\'
}

fn normalise<'t>(
    mut parts: Vec<String>,
    pieces: impl Iterator<Item = &'t str>,
    form: PathForm,
) -> Option<Vec<String>> {
    for piece in pieces {
        match piece {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            part => {
                if form == PathForm::Windows && is_win32_dot_space_component(part) {
                    return None;
                }
                parts.push(part.to_string());
            }
        }
    }
    Some(parts)
}

fn comparison_key(part: &str, form: PathForm) -> String {
    match form {
        PathForm::Posix => mw_core::credential_paths::deny_fold_name_with(
            part,
            mw_core::credential_paths::DenyFold::UnicodeCaseless,
        ),
        PathForm::Windows => {
            let without_stream = part.split(':').next().unwrap_or(part);
            let trimmed = without_stream.trim_end_matches(['.', ' ']);
            mw_core::credential_paths::deny_fold_name_with(
                trimmed,
                mw_core::credential_paths::DenyFold::NtfsUpcase,
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(text: &str) -> LexicalPath {
        LexicalPath::parse_absolute(text).unwrap_or_else(|| panic!("{text} parses"))
    }

    #[test]
    fn both_absolute_forms_parse_and_normalise() {
        assert_eq!(path("/srv//repo/./a/../b").render(), "/srv/repo/b");
        assert_eq!(path("c:/Users\\X/./a/..").render(), "C:\\Users\\X");
        assert_eq!(path("/").render(), "/");
        assert_eq!(path("/srv").form(), PathForm::Posix);
        assert_eq!(path("D:\\x").form(), PathForm::Windows);
    }

    #[test]
    fn relative_network_device_and_malformed_texts_are_not_absolute() {
        for text in [
            "",
            "repo",
            "./x",
            "C:x",
            "C:",
            "//server/share",
            "\\\\server\\share",
            "\\\\?\\C:\\x",
            "//./pipe/x",
            "/a/\0b",
            "/..",
            "/a/../..",
            "C:\\..",
        ] {
            assert!(LexicalPath::parse_absolute(text).is_none(), "{text:?}");
        }
    }

    #[test]
    fn relative_joins_stay_below_the_root() {
        let root = path("/srv/repo");
        assert_eq!(
            root.join_relative("a/./b").unwrap().render(),
            "/srv/repo/a/b"
        );
        assert_eq!(
            root.join_relative("a/../b").unwrap().render(),
            "/srv/repo/b"
        );
        for escape in [
            "..",
            "a/../../x",
            "../repo/x",
            "/etc/passwd",
            "C:\\x",
            "C:x",
            "",
            "a\0",
        ] {
            assert!(root.join_relative(escape).is_none(), "{escape:?}");
        }
        let windows = path("C:\\work\\repo");
        assert_eq!(
            windows.join_relative("src/lib.rs").unwrap().render(),
            "C:\\work\\repo\\src\\lib.rs"
        );
        assert!(windows.join_relative("src\\..\\..\\x").is_none());
        // A backslash is an ordinary character in a POSIX name.
        assert_eq!(
            root.join_relative("a\\..\\b").unwrap().render(),
            "/srv/repo/a\\..\\b"
        );
    }

    #[test]
    fn windows_prefixes_fold_case_separators_and_ignored_suffixes() {
        let prefixes = vec!["c:/users/x/.ssh".to_string()];
        for spelled in [
            "C:\\Users\\X\\.SSH\\id_ed25519",
            "c:/USERS/x/.ssh/",
            "C:\\Users\\X\\.ssh.\\id",
            "C:\\Users\\X\\.ssh \\id",
            "C:\\Users\\X\\.ssh::$INDEX_ALLOCATION\\id",
        ] {
            assert_eq!(
                blocked_prefix_match(spelled, &prefixes).as_deref(),
                Some("c:/users/x/.ssh"),
                "{spelled}"
            );
        }
        assert!(blocked_prefix_match("C:\\Users\\X\\.sshkeys\\a", &prefixes).is_none());
        assert!(blocked_prefix_match("D:\\Users\\X\\.ssh\\a", &prefixes).is_none());
    }

    #[test]
    fn posix_prefixes_match_by_component_and_fold_case() {
        let prefixes = vec!["/srv/repo/private".to_string()];
        assert!(blocked_prefix_match("/srv/repo/private/key", &prefixes).is_some());
        assert!(blocked_prefix_match("/srv/repo/PRIVATE/key", &prefixes).is_some());
        assert!(blocked_prefix_match("/srv/repo/public/../private/key", &prefixes).is_some());
        assert!(blocked_prefix_match("/srv/repo/private-notes", &prefixes).is_none());
        // A POSIX prefix never matches a Windows path and the other way round.
        assert!(blocked_prefix_match("C:\\srv\\repo\\private\\key", &prefixes).is_none());
    }

    #[test]
    fn short_name_aliases_fail_closed_in_the_windows_and_wsl_mount_forms() {
        for (text, aliased) in [
            ("C:\\Users\\x\\SSH~1\\id_ed25519", true),
            ("C:\\Users\\x\\ssh~1.\\id", true),
            ("C:\\Users\\x\\SSH~1::$DATA", true),
            ("C:\\Users\\x\\AppData\\Roaming\\MICROS~1\\CREDEN~1", true),
            ("/mnt/c/Users/x/SSH~1/id", true),
            ("C:\\Users\\x\\notes~draft.md", false),
            ("C:\\Users\\x\\toolong~1", false),
            ("/home/x/SSH~1/id", false),
            ("/mnt/cd/SSH~1/id", false),
            ("/mnt/SSH~1/id", false),
        ] {
            assert_eq!(path(text).has_short_name_alias(), aliased, "{text}");
        }
        let windows = ["C:\\Users\\x\\.ssh".to_string()];
        for (text, blocked) in [
            ("C:\\Users\\x\\SSH~1\\id", true),
            ("c:/users/WILLIA~1/.ssh/id", true),
            ("C:\\Users\\x\\.ssh\\id", true),
            // Literal components before the alias still have to match.
            ("C:\\Other\\x\\SSH~1\\id", false),
            ("D:\\Users\\x\\SSH~1\\id", false),
            ("C:\\Users\\x\\docs\\id", false),
            // Shorter than the prefix: not under it.
            ("C:\\Users\\SSH~1", false),
        ] {
            assert_eq!(
                blocked_prefix_match(text, &windows).is_some(),
                blocked,
                "{text}"
            );
        }
        let mounted = ["/mnt/c/Users/x/.ssh".to_string()];
        assert!(blocked_prefix_match("/mnt/c/Users/x/SSH~1/id", &mounted).is_some());
        let posix = ["/home/x/.ssh".to_string()];
        assert!(blocked_prefix_match("/home/x/SSH~1/id", &posix).is_none());
    }

    #[test]
    fn home_relative_and_relative_entries_never_match() {
        let prefixes = vec!["~/.ssh".to_string(), ".ssh".to_string(), String::new()];
        assert!(blocked_prefix_match("/home/x/.ssh/id_rsa", &prefixes).is_none());
        assert!(blocked_prefix_match("relative/.ssh", &prefixes).is_none());
    }

    #[test]
    fn verbatim_windows_prefixes_strip_or_fail_closed() {
        let prefixes = vec![
            r"C:\Users\x\.ssh".to_string(),
            r"\\srv\share\.ssh".to_string(),
        ];
        assert_eq!(
            blocked_prefix_match(r"\\?\C:\Users\x\.ssh\id_rsa", &prefixes).as_deref(),
            Some(r"C:\Users\x\.ssh")
        );
        assert_eq!(
            blocked_prefix_match(r"\\?\UNC\srv\share\.ssh\id_rsa", &prefixes).as_deref(),
            Some(r"\\srv\share\.ssh")
        );
        assert!(blocked_prefix_match(r"\\?\C:\work\readme.txt", &prefixes).is_none());
        // Unparseable verbatim/device path fails closed.
        assert!(blocked_prefix_match(r"\\?\Volume{1234}\.ssh\id_rsa", &prefixes).is_some());
        assert!(blocked_prefix_match(r"\\.\GLOBALROOT\.ssh\id_rsa", &prefixes).is_some());
    }
}
