//! The files of this ModelWarden install that a tool call must not change (plan
//! `session-modes.md` rev 4).
//!
//! The proxy registers the actual paths once at start: the active config file
//! (as given and with symlinks resolved), its credentials store, the client
//! discovery file, the session-mode ledger, policy and signing key, and the
//! judge's user memory. The
//! built-in `modelwarden_protected_file` row reads the registration at
//! evaluation time, so every engine of the process (pipeline, debug, replay)
//! gives the same verdict.
//!
//! Matching is by exact path only. A word is compared after lexical
//! normalization and after `~/`, `$HOME/` and `${HOME}/` are expanded with the
//! home the proxy registered; the environment is never read while matching.
//! A relative path cannot be resolved (a tool call carries no working
//! directory) and does not match.

use std::path::{Component, Path};
use std::sync::{Arc, RwLock};

/// The judge's memory of each session's recent user messages, kept
/// beside the client discovery file so it survives a proxy restart (owner,
/// 2026-10-19). The proxy's hook gateway reads and writes it.
pub const JUDGE_USER_MEMORY_FILE: &str = "judge-user-memory.json";

/// The registered paths, normalized for comparison.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProtectedFiles {
    /// Files a tool call must not write, move, delete or re-permission.
    files: Vec<String>,
    /// Directories whose files are protected the same way.
    dirs: Vec<String>,
    /// Files a tool call must not read either.
    secrets: Vec<String>,
    /// What `~/` and `$HOME/` expand to.
    home: Option<String>,
    /// Compare case-insensitively (Windows, and macOS's default volumes).
    case_insensitive: bool,
    /// Read `\` as a path separator (Windows).
    backslash_separators: bool,
}

impl ProtectedFiles {
    /// An empty set for this platform. `home` expands `~/` and `$HOME/`.
    pub fn new(home: Option<&Path>) -> Self {
        Self::with_platform(home, cfg!(any(windows, target_os = "macos")), cfg!(windows))
    }

    /// An empty set with explicit comparison rules (tests, other platforms).
    pub fn with_platform(
        home: Option<&Path>,
        case_insensitive: bool,
        backslash_separators: bool,
    ) -> Self {
        let mut set = Self {
            case_insensitive,
            backslash_separators,
            ..Self::default()
        };
        set.home = home.and_then(|home| set.normalize_absolute(&home.to_string_lossy()));
        set
    }

    /// The files of one install: the active config file, its credentials
    /// store, the client discovery file, and the session-mode and judge
    /// user-memory files that sit beside the discovery file.
    pub fn for_install(config_path: &Path, discovery_file: &Path, home: Option<&Path>) -> Self {
        let mut set = Self::new(home);
        set.add_file(config_path);
        if let Some(store) = crate::credentials::credential_store_directory(config_path) {
            set.add_dir(&store);
        }
        set.add_file(discovery_file);
        let ledger_dir = discovery_file
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        for file in crate::session_modes::protected_files(ledger_dir) {
            set.add_file(&file);
        }
        // The local Offline notes' folder: a tool call must not plant or
        // rewrite a note. The proxy's own in-process creation does not go
        // through the heuristic.
        set.add_dir(&ledger_dir.join(crate::session_modes::LOCAL_DIR));
        set.add_secret(&ledger_dir.join(crate::session_modes::KEY_FILE));
        // The user's own words the judge sees after a restart: an agent that
        // could write it could plant owner lines, and it holds other
        // sessions' messages, so it is read and written only by ModelWarden.
        set.add_secret(&ledger_dir.join(JUDGE_USER_MEMORY_FILE));
        set
    }

    /// Protect `path` (as given and with symlinks resolved).
    pub fn add_file(&mut self, path: &Path) {
        for form in self.forms(path) {
            push_unique(&mut self.files, form);
        }
    }

    /// Protect every file below `path`, and `path` itself.
    pub fn add_dir(&mut self, path: &Path) {
        for form in self.forms(path) {
            push_unique(&mut self.dirs, form);
        }
    }

    /// Protect `path` from reads as well as changes.
    pub fn add_secret(&mut self, path: &Path) {
        self.add_file(path);
        for form in self.forms(path) {
            push_unique(&mut self.secrets, form);
        }
    }

    /// The registered paths, for display: files, then directories with a
    /// trailing `/`.
    pub fn paths(&self) -> Vec<String> {
        self.files
            .iter()
            .cloned()
            .chain(self.dirs.iter().map(|dir| format!("{dir}/")))
            .collect()
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty() && self.dirs.is_empty()
    }

    /// Whether `word` names a protected file, a protected directory or a file
    /// below one. A word with glob characters counts when its pattern can
    /// match one of them.
    pub fn is_protected(&self, word: &str) -> bool {
        self.normalize_word(word)
            .is_some_and(|path| self.protected_by_pattern(&path))
    }

    /// Whether a shell glob pattern whose quoting is already settled (a quoted
    /// glob character is a one-character class) can name a protected file or a
    /// file below a protected directory. Resolved like
    /// [`Self::is_protected_literal`].
    pub fn is_protected_pattern(&self, pattern: &str) -> bool {
        self.normalize_literal(pattern)
            .is_some_and(|path| self.protected_by_pattern(&path))
    }

    fn protected_by_pattern(&self, path: &str) -> bool {
        let pattern = components(path);
        self.files
            .iter()
            .any(|file| glob_matches(&pattern, &components(file)))
            || self.dirs.iter().any(|dir| {
                let dir = components(dir);
                pattern.len() >= dir.len() && glob_matches(&pattern[..dir.len()], &dir)
            })
    }

    /// Whether `word`, read as a plain name (a quoted redirect target: `*`,
    /// `?` and `[` are ordinary characters), names a protected file or a file
    /// below a protected directory. A protected folder whose own name holds
    /// `[` is matched here and missed by the pattern reading of
    /// [`Self::is_protected`].
    pub fn is_protected_literal(&self, word: &str) -> bool {
        let Some(path) = self.normalize_literal(word) else {
            return false;
        };
        let parts = components(&path);
        self.files.iter().any(|file| components(file) == parts)
            || self.dirs.iter().any(|dir| {
                let dir = components(dir);
                parts.len() >= dir.len() && parts[..dir.len()] == dir[..]
            })
    }

    /// Whether `word` names a protected path or a directory above one, so a
    /// delete, move, link or recursive change of it takes protected files
    /// with it. `~` and `$HOME` alone are the home directory.
    pub fn is_protected_or_ancestor(&self, word: &str) -> bool {
        if self.is_protected(word) {
            return true;
        }
        let Some(path) = self.normalize_word(word) else {
            return false;
        };
        let pattern = components(&path);
        self.files.iter().chain(&self.dirs).any(|protected| {
            let protected = components(protected);
            pattern.len() < protected.len() && glob_matches(&pattern, &protected[..pattern.len()])
        })
    }

    /// Whether `word` names a file that must not be read (a glob counts when
    /// it can match one).
    pub fn is_secret(&self, word: &str) -> bool {
        self.normalize_word(word).is_some_and(|path| {
            let pattern = components(&path);
            self.secrets
                .iter()
                .any(|secret| glob_matches(&pattern, &components(secret)))
        })
    }

    /// Lower-case names of the protected files and directories and of the
    /// directories that hold them, for a cheap text prefilter.
    pub fn needles(&self) -> Vec<String> {
        let mut needles = Vec::new();
        for path in self.files.iter().chain(&self.dirs) {
            let parts = components(path);
            for part in parts.iter().rev().take(2) {
                push_unique(&mut needles, part.to_ascii_lowercase());
            }
        }
        needles
    }

    /// Lower-case words that can name a directory above the protected files
    /// (`~`, `$HOME`, `${HOME}` and every ancestor path), for the prefilter of
    /// deletes, moves, links and recursive changes.
    pub fn ancestor_needles(&self) -> Vec<String> {
        let mut needles = vec!["~".to_string(), "$home".to_string(), "${home}".to_string()];
        for path in self.files.iter().chain(&self.dirs) {
            let parts = components(path);
            for depth in 1..parts.len() {
                let prefix = if parts[0].ends_with(':') {
                    parts[..depth].join("/")
                } else {
                    format!("/{}", parts[..depth].join("/"))
                };
                push_unique(&mut needles, prefix.to_ascii_lowercase());
            }
        }
        needles
    }

    /// The forms of `path` to register: as given (made absolute) and with
    /// symlinks resolved, or with its parent resolved when it does not exist.
    fn forms(&self, path: &Path) -> Vec<String> {
        let mut forms = Vec::new();
        // Under Unix rules a leading `/` is already absolute. On a Windows
        // host `std::path::absolute` would put the current drive in front
        // (`C:\home\u\…`), which these rules cannot read, so nothing was
        // registered (native W3 v48, 2026-10-19).
        let unix_absolute = !self.backslash_separators && path.to_string_lossy().starts_with('/');
        let absolute = if unix_absolute {
            path.to_path_buf()
        } else {
            std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
        };
        let resolved = std::fs::canonicalize(&absolute).ok().or_else(|| {
            let parent = absolute.parent()?;
            Some(
                std::fs::canonicalize(parent)
                    .ok()?
                    .join(absolute.file_name()?),
            )
        });
        for candidate in [Some(absolute), resolved].into_iter().flatten() {
            if let Some(form) = self.normalize_absolute(&candidate.to_string_lossy()) {
                push_unique(&mut forms, form);
            }
        }
        forms
    }

    /// A word from a tool call, normalized, when it is an absolute path or
    /// starts with the home directory.
    fn normalize_word(&self, word: &str) -> Option<String> {
        let word = if self.backslash_separators {
            word.replace('\\', "/")
        } else {
            word.to_string()
        };
        let expanded = match &self.home {
            Some(home)
                if ["~", "$HOME", "${HOME}", "~/", "$HOME/", "${HOME}/"]
                    .contains(&word.as_str()) =>
            {
                home.clone()
            }
            Some(home) => ["~/", "$HOME/", "${HOME}/"]
                .iter()
                .find_map(|prefix| word.strip_prefix(prefix))
                .map(|rest| format!("{home}/{rest}"))
                .unwrap_or(word),
            None => word,
        };
        self.normalize_absolute(&expanded)
    }

    /// A name whose shell expansion is already settled, resolved only
    /// lexically: absolute as written. No `~` or `$HOME` expansion and no
    /// refusal of `$` or `~` (a quoted `'~/x'` is a folder named `~`). `None`
    /// for a relative name.
    fn normalize_literal(&self, word: &str) -> Option<String> {
        let word = if self.backslash_separators {
            word.replace('\\', "/")
        } else {
            word.to_string()
        };
        if word.is_empty() || word.contains('\0') {
            return None;
        }
        self.normalize_absolute(&word)
    }

    /// Lexical normalization of an absolute path: separators, `.` and `..`,
    /// case where the platform ignores it. `None` for a relative path.
    fn normalize_absolute(&self, path: &str) -> Option<String> {
        let path = if self.backslash_separators {
            path.replace('\\', "/")
        } else {
            path.to_string()
        };
        let (prefix, rest) = if let Some(rest) = path.strip_prefix('/') {
            (String::new(), rest)
        } else {
            let bytes = path.as_bytes();
            if self.backslash_separators
                && bytes.len() >= 3
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && bytes[2] == b'/'
            {
                (path[..2].to_ascii_uppercase(), &path[3..])
            } else {
                return None;
            }
        };
        let mut parts: Vec<&str> = Vec::new();
        for component in Path::new(rest).components() {
            match component {
                Component::Normal(part) => parts.push(part.to_str()?),
                Component::ParentDir => {
                    parts.pop();
                }
                _ => {}
            }
        }
        let joined = format!("{prefix}/{}", parts.join("/"));
        Some(if self.case_insensitive {
            joined.to_lowercase()
        } else {
            joined
        })
    }
}

/// The components of a normalized path (`/` is the empty list; a drive
/// prefix is the first component).
fn components(path: &str) -> Vec<&str> {
    path.split('/').filter(|part| !part.is_empty()).collect()
}

/// One path component as a shell glob pattern against a name, with the matcher
/// [`ProtectedFiles::is_protected`] uses.
#[cfg(test)]
pub(crate) fn glob_component_matches(pattern: &str, name: &str) -> bool {
    WIDTHS
        .iter()
        .any(|width| component_matches(pattern, name, *width))
}

/// Whether each component of `pattern` matches the component of `path` at
/// the same depth (same count required), with shell glob characters.
fn glob_matches(pattern: &[&str], path: &[&str]) -> bool {
    // One width across the whole path, as one bash locale reads it; never a
    // mix of the two within or between components.
    pattern.len() == path.len()
        && WIDTHS.iter().any(|width| {
            pattern
                .iter()
                .zip(path)
                .all(|(pattern, part)| component_matches(pattern, part, *width))
        })
}

/// How a glob reads text: bytes (bash in a C locale) or whole characters
/// (bash in a UTF-8 locale). One width holds for a whole match.
#[derive(Clone, Copy)]
enum Width {
    Bytes,
    Chars,
}

/// Both widths: a name is matched when either locale would match it.
const WIDTHS: [Width; 2] = [Width::Bytes, Width::Chars];

/// One unit a glob reads, a byte or a character.
trait GlobUnit: Copy + PartialOrd {
    const STAR: Self;
    const QUESTION: Self;
    const OPEN: Self;
    const CLOSE: Self;
    const BANG: Self;
    const CARET: Self;
    const DASH: Self;
}

impl GlobUnit for u8 {
    const STAR: Self = b'*';
    const QUESTION: Self = b'?';
    const OPEN: Self = b'[';
    const CLOSE: Self = b']';
    const BANG: Self = b'!';
    const CARET: Self = b'^';
    const DASH: Self = b'-';
}

impl GlobUnit for char {
    const STAR: Self = '*';
    const QUESTION: Self = '?';
    const OPEN: Self = '[';
    const CLOSE: Self = ']';
    const BANG: Self = '!';
    const CARET: Self = '^';
    const DASH: Self = '-';
}

/// Shell glob for one path component in one [`Width`]: `*`, `?` and `[...]`
/// (with `!` or `^` negation and ranges). An unterminated `[` is a literal
/// character. A `?` or a class reads one unit of that width.
fn component_matches(pattern: &str, text: &str, width: Width) -> bool {
    match width {
        Width::Bytes => units_match(pattern.as_bytes(), text.as_bytes()),
        // ASCII reads the same in both widths.
        Width::Chars if pattern.is_ascii() && text.is_ascii() => {
            units_match(pattern.as_bytes(), text.as_bytes())
        }
        Width::Chars => units_match(
            &pattern.chars().collect::<Vec<_>>(),
            &text.chars().collect::<Vec<_>>(),
        ),
    }
}

fn units_match<T: GlobUnit>(pattern: &[T], text: &[T]) -> bool {
    if !pattern
        .iter()
        .any(|unit| *unit == T::STAR || *unit == T::QUESTION || *unit == T::OPEN)
    {
        return pattern == text;
    }
    // Bounded state-row DP avoids exponential backtracking on repeated `*`
    // while preserving class and wildcard semantics.
    let mut states = vec![false; text.len() + 1];
    states[0] = true;
    let mut at = 0;
    let mut consuming = 0;
    while at < pattern.len() {
        if pattern[at] == T::STAR {
            while pattern.get(at) == Some(&T::STAR) {
                at += 1;
            }
            for index in 1..states.len() {
                states[index] |= states[index - 1];
            }
            continue;
        }
        consuming += 1;
        if consuming > text.len() {
            return false;
        }
        let end = (pattern[at] == T::OPEN)
            .then(|| {
                pattern[at..]
                    .iter()
                    .position(|unit| *unit == T::CLOSE)
                    .filter(|end| *end > 1)
            })
            .flatten();
        // (members, negated) for a class; one literal unit otherwise.
        let (class, literal): (Option<(&[T], bool)>, Option<T>) = if pattern[at] == T::QUESTION {
            at += 1;
            (None, None)
        } else if let Some(end) = end {
            let members = &pattern[at + 1..at + end];
            at += end + 1;
            match members.first() {
                Some(first) if *first == T::BANG || *first == T::CARET => {
                    (Some((&members[1..], true)), None)
                }
                _ => (Some((members, false)), None),
            }
        } else {
            at += 1;
            (None, Some(pattern[at - 1]))
        };
        let accepts = |unit: T| match (class, literal) {
            (Some((members, negated)), _) => {
                let mut found = false;
                let mut index = 0;
                while index < members.len() {
                    if index + 2 < members.len() && members[index + 1] == T::DASH {
                        found |= members[index] <= unit && unit <= members[index + 2];
                        index += 3;
                    } else {
                        found |= members[index] == unit;
                        index += 1;
                    }
                }
                found != negated
            }
            (None, Some(expected)) => unit == expected,
            (None, None) => true,
        };
        let mut next = vec![false; states.len()];
        for (index, unit) in text.iter().enumerate() {
            next[index + 1] = states[index] && accepts(*unit);
        }
        if !next.iter().any(|matched| *matched) {
            return false;
        }
        states = next;
    }
    states[text.len()]
}

fn push_unique(list: &mut Vec<String>, value: String) {
    if !list.contains(&value) {
        list.push(value);
    }
}

static REGISTERED: RwLock<Option<Arc<ProtectedFiles>>> = RwLock::new(None);

/// Register this process's protected files (the proxy, at start). A later
/// call replaces the set.
pub fn register(files: ProtectedFiles) {
    if let Ok(mut slot) = REGISTERED.write() {
        *slot = Some(Arc::new(files));
    }
}

/// The registered set, if the proxy registered one.
pub fn registered() -> Option<Arc<ProtectedFiles>> {
    REGISTERED.read().ok().and_then(|slot| slot.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set() -> ProtectedFiles {
        let mut set = ProtectedFiles::with_platform(Some(Path::new("/home/u")), false, false);
        set.files
            .push("/home/u/.config/modelwarden/config.json".into());
        set.dirs
            .push("/home/u/.config/modelwarden/config.json.credentials".into());
        set.secrets
            .push("/home/u/.config/modelwarden/session-mode.key".into());
        set
    }

    #[test]
    fn exact_paths_match_in_their_written_forms() {
        let set = set();
        for word in [
            "/home/u/.config/modelwarden/config.json",
            "~/.config/modelwarden/config.json",
            "$HOME/.config/modelwarden/config.json",
            "${HOME}/.config/modelwarden/config.json",
            "/home/u/.config/./modelwarden//config.json",
            "/home/u/.config/x/../modelwarden/config.json",
            "/home/u/.config/modelwarden/config.json.credentials/a.secret",
            "/home/u/.config/modelwarden/config.json.credentials",
        ] {
            assert!(set.is_protected(word), "{word}");
        }
        for word in [
            "config.json",
            "./config.json",
            "/tmp/modelwarden/config.json",
            "/home/u/.config/modelwarden/config.json.pre-x.bak",
            "/home/u/.config/modelwarden/config.json.credentialsx/a",
            "~other/.config/modelwarden/config.json",
        ] {
            assert!(!set.is_protected(word), "{word}");
        }
        assert!(set.is_secret("~/.config/modelwarden/session-mode.key"));
        assert!(!set.is_secret("session-mode.key"));
    }

    #[test]
    fn windows_paths_compare_without_case_and_with_either_separator() {
        let mut set = ProtectedFiles::with_platform(Some(Path::new("C:\\Users\\u")), true, true);
        let form = set
            .normalize_absolute("C:\\Users\\u\\AppData\\Roaming\\modelwarden\\config.json")
            .unwrap();
        set.files.push(form);
        assert!(set.is_protected("c:/users/U/AppData/Roaming/ModelWarden/CONFIG.json"));
        assert!(set.is_protected("~\\AppData\\Roaming\\modelwarden\\config.json"));
        assert!(!set.is_protected("AppData\\Roaming\\modelwarden\\config.json"));
    }

    #[test]
    fn an_install_registers_its_files_and_the_key_as_a_secret() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let config = dir.path().join("config.json");
        std::fs::write(&config, "{}").unwrap();
        let set = ProtectedFiles::for_install(&config, &dir.path().join("client.json"), None);
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let shown = set.paths();
        for name in [
            "config.json",
            "client.json",
            "session-modes.json",
            "session-mode-policy.json",
            "session-mode.key",
            "judge-user-memory.json",
        ] {
            let path = root.join(name);
            assert!(set.is_protected(&path.to_string_lossy()), "{name}");
            assert!(
                shown.iter().any(|shown| shown.ends_with(name)),
                "{name} shown"
            );
        }
        assert!(
            set.is_protected(
                &root
                    .join("config.json.credentials/x.secret")
                    .to_string_lossy()
            )
        );
        let local_dir = root.join("session-mode-local");
        assert!(set.is_protected(&local_dir.to_string_lossy()));
        assert!(set.is_protected(&local_dir.join("claude-code-aaaa.json").to_string_lossy()));
        assert!(
            shown
                .iter()
                .any(|shown| shown.ends_with("session-mode-local/"))
        );
        assert!(set.is_secret(&root.join("session-mode.key").to_string_lossy()));
        assert!(set.is_secret(&root.join("judge-user-memory.json").to_string_lossy()));
        assert!(!set.is_secret(&root.join("config.json").to_string_lossy()));
    }

    #[test]
    fn a_wildcard_or_class_matches_one_byte_or_one_whole_character() {
        for (pattern, text, expected) in [
            ("caf?", "café", true),
            ("caf??", "café", true),
            ("caf[é]", "café", true),
            ("caf[!e]", "café", true),
            ("caf[^e]", "café", true),
            ("caf[a-zé]", "café", true),
            ("caf[!é]", "café", false),
            ("caf[e]", "café", false),
            ("caf?x", "café", false),
            ("é*", "école", true),
            ("e*", "école", false),
            ("[ée]cole", "école", true),
            ("x?y", "x€y", true),
            // Never a mix of widths within a component.
            ("???", "éé", false),
            ("??", "éé", true),
            ("????", "éé", true),
        ] {
            assert_eq!(
                glob_component_matches(pattern, text),
                expected,
                "{pattern} {text}"
            );
        }
        assert!(!glob_component_matches(
            &format!("{}Z", "*".repeat(4096)),
            "modelwarden"
        ));
        assert!(!glob_component_matches(&"*?".repeat(4096), "modelwarden"));
        assert!(glob_component_matches(&"*".repeat(4096), "modelwarden"));
    }

    #[test]
    fn a_path_glob_holds_one_width_across_its_components() {
        let path = ["var", "tmp", "mw-k72-é", "é"];
        assert!(glob_matches(&["var", "tmp", "mw-k72-?", "?"], &path));
        assert!(glob_matches(&["var", "tmp", "mw-k72-??", "??"], &path));
        assert!(!glob_matches(&["var", "tmp", "mw-k72-?", "??"], &path));
        assert!(!glob_matches(&["var", "tmp", "mw-k72-??", "?"], &path));
    }
}
