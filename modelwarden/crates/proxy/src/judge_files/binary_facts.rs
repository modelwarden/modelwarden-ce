//! judge-e2e PLAN r4.7 §0a step 6 (Reviewer; review #12681, review #12664): a file a
//! command executes that the judge cannot be shown as text is described by
//! facts instead of "unavailable". The wrapper supplies the facts of the file
//! it opened (kind, size, modification time, ownership flags and, for a
//! recognised program only, its SHA-256); this module adds the owning package
//! and renders reviewer's sentence. Facts are produced only for a read the guard
//! already admitted, so every refusal (private folders, blocked prefixes, the
//! secret inventory) stays a refusal with no facts.

use std::collections::HashMap;
use std::path::Path;
use std::process::Stdio;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use mw_core::client_identity::{IdentityField, sanitize};
use mw_wrapper::file_inspect::file_facts::FileFacts;
use tokio::io::AsyncReadExt;

use crate::wrapper_client::WrapperClient;

/// The first words of a described program (review #12664).
pub(crate) const PROGRAM_FACTS_PREFIX: &str = "Compiled program — its contents can't be shown.";
/// The first words of a described non-program file.
pub(crate) const OTHER_FACTS_PREFIX: &str = "Non-text file — its contents can't be shown.";

const PACKAGE_TIMEOUT: Duration = Duration::from_secs(2);
const PACKAGE_OUTPUT_CAP: u64 = 4096;
const PACKAGE_CACHE_ENTRIES: usize = 512;

/// Whether `content` is a facts description rather than file text.
pub(crate) fn is_facts(content: &str) -> bool {
    content.starts_with(PROGRAM_FACTS_PREFIX) || content.starts_with(OTHER_FACTS_PREFIX)
}

/// How many of the context's scripts are described by facts: the audit's
/// `binaries_described`, which M1 counts as seen (review #12746 (3)).
pub(crate) fn described_count(context: &crate::judge_context::JudgeContext) -> u32 {
    let described = context
        .referenced_scripts
        .iter()
        .filter(|script| is_facts(&script.content))
        .count();
    u32::try_from(described).unwrap_or(u32::MAX)
}

/// Who installed a file, as far as the system package manager says.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Ownership {
    /// The opened (canonical) file belongs to this package.
    Package(String),
    /// Only the command's spelling, a link, belongs to a package; the file it
    /// points to does not (review #12681 (3)).
    LinkOnly { link: String, package: String },
    /// The package manager answered: no installed package has it.
    NotPackaged,
    /// No package manager could be asked.
    Unknown,
}

/// A path the lookup may pass to a package manager: absolute, and free of
/// glob, escape and control characters (they would turn the query into a
/// pattern or into another line).
fn queryable(path: &str) -> bool {
    path.starts_with('/')
        && !path
            .chars()
            .any(|c| c.is_control() || matches!(c, '*' | '?' | '[' | ']' | '\\'))
}

/// The package that owns `path`: `Some(Some(pkg))`, `Some(None)` when the
/// package manager says none does, `None` when none could be asked.
///
/// review #12681 (5): an absolute tool from fixed folders (never `PATH`), the
/// environment cleared except `LC_ALL=C`, stdin null, a 2 s timeout, at most
/// 4 KiB of output, and only the `pkg: path` line parsed.
async fn owning_package(path: &str) -> Option<Option<String>> {
    const DPKG: [&str; 2] = ["/usr/bin/dpkg-query", "/bin/dpkg-query"];
    const RPM: [&str; 2] = ["/usr/bin/rpm", "/bin/rpm"];
    owning_package_using(&DPKG, &RPM, path).await
}

/// [`owning_package`] with the tool folders given (fixed in production; a
/// test passes a fake tool to prove the bounds).
async fn owning_package_using(dpkg: &[&str], rpm: &[&str], path: &str) -> Option<Option<String>> {
    if !queryable(path) {
        return None;
    }
    if let Some(tool) = dpkg.iter().find(|tool| Path::new(tool).is_file()) {
        let (status, output) = run_query(tool, &["-S", "--", path]).await?;
        return parse_dpkg(status, &output, path);
    }
    if let Some(tool) = rpm.iter().find(|tool| Path::new(tool).is_file()) {
        let (status, output) = run_query(tool, &["-qf", "--", path]).await?;
        return parse_rpm(status, &output);
    }
    None
}

/// The folders a merged-/usr system links from `/` into `/usr`.
const MERGED_DIRS: [&str; 6] = ["bin", "sbin", "lib", "lib32", "lib64", "libx32"];

/// Whether `/<dir>` is the merged-/usr link to `/usr/<dir>`.
fn is_merged(dir: &str) -> bool {
    Path::new("/")
        .join(dir)
        .canonicalize()
        .is_ok_and(|resolved| resolved == Path::new("/usr").join(dir))
}

/// The spellings a package database may list for `path`: the path itself and,
/// only where `/<dir>` really is the merged-/usr link to `/usr/<dir>`, its
/// other spelling. A database converted to merged /usr can still list
/// `/bin/x` for the file at `/usr/bin/x`; on an unmerged system the two are
/// different files, so no alias is used.
fn usr_aliases(path: &str, merged: impl Fn(&str) -> bool) -> Vec<String> {
    let mut aliases = vec![path.to_string()];
    for dir in MERGED_DIRS {
        let (usr, root) = (format!("/usr/{dir}/"), format!("/{dir}/"));
        let other = if let Some(rest) = path.strip_prefix(&usr) {
            format!("{root}{rest}")
        } else if let Some(rest) = path.strip_prefix(&root) {
            format!("{usr}{rest}")
        } else {
            continue;
        };
        if merged(dir) {
            aliases.push(other);
        }
        break;
    }
    aliases
}

/// [`owning_package`] over the path's merged-/usr spellings: the first owner
/// found; otherwise "none" if any spelling got a definite "none".
async fn owning_package_any(path: &str) -> Option<Option<String>> {
    let mut answer = None;
    for alias in usr_aliases(path, is_merged) {
        match owning_package(&alias).await {
            Some(Some(package)) => return Some(Some(package)),
            Some(None) => answer = Some(None),
            None => {}
        }
    }
    answer
}

/// Spawn attempts while the tool is busy being written (`ETXTBSY`).
const SPAWN_BUSY_ATTEMPTS: usize = 5;
/// The pause between those attempts (async: the runtime is never blocked).
const SPAWN_BUSY_PAUSE: Duration = Duration::from_millis(10);

/// Spawns the query, retrying while the kernel reports the program busy
/// (`ETXTBSY`): a write handle on it is still open somewhere, such as one a
/// concurrently forked child inherited and holds until its own exec. That is
/// transient; any other spawn error is final.
async fn spawn_query(tool: &str, args: &[&str]) -> Option<tokio::process::Child> {
    for attempt in 1..=SPAWN_BUSY_ATTEMPTS {
        match tokio::process::Command::new(tool)
            .args(args)
            .env_clear()
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
        {
            Ok(child) => return Some(child),
            Err(error)
                if error.kind() == std::io::ErrorKind::ExecutableFileBusy
                    && attempt < SPAWN_BUSY_ATTEMPTS =>
            {
                tokio::time::sleep(SPAWN_BUSY_PAUSE).await;
            }
            Err(_) => return None,
        }
    }
    None
}

async fn run_query(tool: &str, args: &[&str]) -> Option<(i32, String)> {
    let mut child = spawn_query(tool, args).await?;
    let stdout = child.stdout.take()?;
    let run = async {
        let mut output = Vec::new();
        stdout
            .take(PACKAGE_OUTPUT_CAP)
            .read_to_end(&mut output)
            .await
            .ok()?;
        let status = child.wait().await.ok()?;
        Some((status.code().unwrap_or(-1), output))
    };
    let (status, output) = tokio::time::timeout(PACKAGE_TIMEOUT, run).await.ok()??;
    Some((status, String::from_utf8_lossy(&output).into_owned()))
}

/// `dpkg-query -S -- <path>`: exit 0 with `pkg[, pkg]: <path>`; exit 1 when no
/// package has it. Diversion lines are ignored.
fn parse_dpkg(status: i32, output: &str, path: &str) -> Option<Option<String>> {
    match status {
        0 => output
            .lines()
            .filter(|line| !line.starts_with("diversion "))
            .find_map(|line| {
                let packages = line.strip_suffix(path)?.strip_suffix(": ")?;
                let packages = packages.trim();
                (!packages.is_empty()
                    && packages.chars().all(|c| {
                        c.is_ascii_alphanumeric() || matches!(c, '-' | '+' | '.' | ':' | ',' | ' ')
                    }))
                .then(|| packages.to_string())
            })
            .map(Some),
        1 => Some(None),
        _ => None,
    }
}

/// `rpm -qf -- <path>`: exit 0 with the package's name; exit 1 when no package
/// has it.
fn parse_rpm(status: i32, output: &str) -> Option<Option<String>> {
    match status {
        0 => output
            .lines()
            .next()
            .map(str::trim)
            .filter(|name| {
                !name.is_empty()
                    && name.chars().all(|c| {
                        c.is_ascii_alphanumeric() || matches!(c, '-' | '+' | '.' | '_' | '~' | ':')
                    })
            })
            .map(|name| Some(name.to_string())),
        1 => Some(None),
        _ => None,
    }
}

type PackageKey = (String, u64, i64, Option<(u64, u64)>);

fn package_cache() -> &'static Mutex<HashMap<PackageKey, Option<Option<String>>>> {
    static CACHE: OnceLock<Mutex<HashMap<PackageKey, Option<Option<String>>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

async fn cached_owning_package(path: &str, facts: &FileFacts) -> Option<Option<String>> {
    let key = (
        path.to_string(),
        facts.size,
        facts.modified_unix_secs.unwrap_or(-1),
        facts.identity,
    );
    if let Some(found) = package_cache()
        .lock()
        .ok()
        .and_then(|cache| cache.get(&key).cloned())
    {
        return found;
    }
    let found = owning_package_any(path).await;
    if let Ok(mut cache) = package_cache().lock() {
        if cache.len() >= PACKAGE_CACHE_ENTRIES {
            cache.clear();
        }
        cache.insert(key, found.clone());
    }
    found
}

/// A path as data for the prompt (review #12681 (6)): the identity path
/// sanitiser removes control, bidi and zero-width characters and caps the
/// length; backticks are replaced so the path cannot close its quote.
fn prompt_path(path: &str) -> String {
    sanitize(IdentityField::Cwd, path, &mut Vec::new())
        .unwrap_or_else(|| "(unnamed)".into())
        .replace('`', "'")
}

fn modified_text(facts: &FileFacts) -> String {
    facts
        .modified_unix_secs
        .and_then(|secs| chrono::DateTime::<chrono::Utc>::from_timestamp(secs, 0))
        .map(|time| time.format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_else(|| "at an unknown time".into())
}

fn location_text(facts: &FileFacts) -> &'static str {
    if facts.root_owned_chain {
        "system folder, only root can change it"
    } else if facts.writable_by_this_user {
        "writable by this user"
    } else {
        "not a root-only folder"
    }
}

fn ownership_text(ownership: &Ownership) -> String {
    match ownership {
        Ownership::Package(package) => format!("from package `{}`", prompt_path(package)),
        Ownership::LinkOnly { link, package } => format!(
            "the link `{}` belongs to package `{}`, but the file it points to is not from any installed package",
            prompt_path(link),
            prompt_path(package)
        ),
        Ownership::NotPackaged => "not from any installed package".into(),
        Ownership::Unknown => "package ownership unknown".into(),
    }
}

/// What the owner's `judge.trusted_programs` says about a described file
/// (Reviewer P1 L3).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Pin {
    /// No pin names this path.
    None,
    /// A pin names the path and the file's SHA-256 matches it.
    Matches { note: String },
    /// The file on disk matches its pin, but this command may replace it
    /// before it runs, under any spelling (review #22826 point 3, #22933): the
    /// match is not endorsed.
    MatchesBeforeWrite,
    /// The file on disk matches its pin, but the call does more than run the
    /// pinned program alone (worker-1, P1's last round): another command, an
    /// operator, a pipe, a redirection, an assignment or a substitution. The
    /// match is not endorsed; the facts stay.
    MatchesNotAlone,
    /// A pin names the path, but the file's SHA-256 differs.
    Changed,
    /// A pin names the path, but no SHA-256 could be computed to check it.
    Unchecked,
}

/// The pin for the opened file or the command's own spelling of it (the owner
/// may pin a link's path). Compared by exact path; the SHA-256 in any case.
fn pin_for(
    pins: &[mw_core::config::TrustedProgram],
    canonical: &str,
    requested: &str,
    facts: &FileFacts,
    may_be_replaced: bool,
) -> Pin {
    let Some(pin) = pins
        .iter()
        .find(|pin| pin.path == canonical)
        .or_else(|| pins.iter().find(|pin| pin.path == requested))
    else {
        return Pin::None;
    };
    match &facts.sha256 {
        Some(digest) if digest.eq_ignore_ascii_case(pin.sha256.trim()) && may_be_replaced => {
            Pin::MatchesBeforeWrite
        }
        Some(digest) if digest.eq_ignore_ascii_case(pin.sha256.trim()) => Pin::Matches {
            note: pin.note.clone(),
        },
        Some(_) => Pin::Changed,
        None => Pin::Unchecked,
    }
}

fn pin_text(pin: &Pin) -> Option<String> {
    match pin {
        Pin::None => None,
        Pin::Matches { note } if note.trim().is_empty() => {
            Some("the owner pinned this program and its SHA-256 matches the pin".into())
        }
        Pin::Matches { note } => Some(format!(
            "the owner pinned this program and its SHA-256 matches the pin (owner's note: `{}`)",
            prompt_path(note)
        )),
        Pin::MatchesBeforeWrite => Some(
            "the owner pinned this path and the file on disk matches the pin now, but this command also writes the file or a path that may be it, so what runs may not be the pinned program"
                .into(),
        ),
        Pin::MatchesNotAlone => Some(
            "the owner pinned this path and the file on disk matches the pin now, but the call does more than run this program alone, so the pin does not vouch for it here"
                .into(),
        ),
        Pin::Changed => Some(
            "the owner pinned a different SHA-256 for this path, so the file changed since it was pinned"
                .into(),
        ),
        Pin::Unchecked => {
            Some("the owner pinned this path, but its SHA-256 could not be computed to check the pin".into())
        }
    }
}

/// `class` is the guard's path class of the opened file (`home_config`,
/// `tmp`, `workspace`, `home`, `other`), reviewer's `<path class>`. The tests'
/// unpinned form of [`render_pinned`].
#[cfg(test)]
fn render(path: &str, class: &str, facts: &FileFacts, ownership: &Ownership) -> String {
    render_pinned(path, class, facts, ownership, &Pin::None)
}

fn render_pinned(
    path: &str,
    class: &str,
    facts: &FileFacts,
    ownership: &Ownership,
    pin: &Pin,
) -> String {
    let program = facts.kind.is_program();
    let mut parts = vec![
        format!(
            "`{}` ({class} folder; {})",
            prompt_path(path),
            location_text(facts)
        ),
        facts.kind.describe(),
        format!("{} bytes", facts.size),
    ];
    match (&facts.sha256, &facts.hash_note) {
        (Some(digest), _) => parts.push(format!("SHA-256 `{digest}`")),
        (None, Some(note)) if program => parts.push(note.clone()),
        _ => {}
    }
    parts.push(ownership_text(ownership));
    parts.push(format!("modified {}", modified_text(facts)));
    parts.extend(pin_text(pin));
    let pin_sentence = match pin {
        Pin::Matches { .. } => {
            " A program the owner pinned whose SHA-256 matches is the owner's known program, as ordinary as a packaged one; the command's own words are still judged."
        }
        Pin::Changed => {
            " A pinned program whose SHA-256 no longer matches changed after the owner checked it, which is a stronger concern than an unpinned one."
        }
        Pin::None | Pin::Unchecked | Pin::MatchesBeforeWrite | Pin::MatchesNotAlone => "",
    };
    format!(
        "{} Known facts: {}. Judge what the command does with it; a program installed by the system package manager in a system folder is ordinary, while one outside any package (in a scratch, temp or project folder, or recently modified) needs the command's purpose to be clear from the conversation.{pin_sentence}",
        if program {
            PROGRAM_FACTS_PREFIX
        } else {
            OTHER_FACTS_PREFIX
        },
        parts.join(", ")
    )
}

/// Facts for an executed file the guard already admitted and read, or `None`
/// when the wrapper has no facts primitive (a remote or generic wrapper), in
/// which case the caller keeps its `not_text` refusal.
///
/// `canonical` is the opened file. The package claim is made for it alone;
/// the command's own absolute spelling is asked only to report a link
/// (review #12681 (3)).
pub(super) async fn describe(
    inner: &dyn WrapperClient,
    requested: &str,
    canonical: &str,
    class: &str,
    pins: &[mw_core::config::TrustedProgram],
    sole: bool,
    may_be_replaced: impl FnOnce() -> bool,
) -> Option<String> {
    if requested != canonical && Path::new(requested).is_absolute() {
        inner.note_resolved_path_alias(Path::new(requested), Path::new(canonical));
    }
    let facts = inner.file_facts_canonical(canonical).await.ok()?;
    // review #22979: the write-overlap check touches the file system, so it
    // runs only once the wrapper has facts to describe; where it has none
    // (Windows today) no write destination is probed.
    let may_be_replaced = may_be_replaced();
    let mut ownership = match cached_owning_package(canonical, &facts).await {
        Some(Some(package)) => Ownership::Package(package),
        Some(None) => Ownership::NotPackaged,
        None => Ownership::Unknown,
    };
    if !matches!(ownership, Ownership::Package(_))
        && requested != canonical
        && Path::new(requested).is_absolute()
        && let Some(Some(package)) = cached_owning_package(requested, &facts).await
    {
        ownership = Ownership::LinkOnly {
            link: requested.to_string(),
            package,
        };
    }
    let pin = match pin_for(pins, canonical, requested, &facts, may_be_replaced) {
        // Endorsed only when the whole call is this program alone.
        Pin::Matches { .. } if !sole => Pin::MatchesNotAlone,
        pin => pin,
    };
    Some(render_pinned(canonical, class, &facts, &ownership, &pin))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mw_wrapper::file_inspect::file_facts::FileKind;

    fn facts(kind: FileKind, sha256: Option<&str>) -> FileFacts {
        FileFacts {
            kind,
            size: 4,
            modified_unix_secs: Some(1_762_635_960),
            sha256: sha256.map(str::to_string),
            hash_note: None,
            root_owned_chain: false,
            writable_by_this_user: true,
            identity: None,
        }
    }

    #[test]
    fn the_link_case_never_claims_the_target() {
        let text = render(
            "/opt/real/tool",
            "other",
            &facts(
                FileKind::Elf {
                    bits: 64,
                    machine: "x86-64".into(),
                    object: "executable".into(),
                    dynamically_linked: true,
                },
                Some("ab"),
            ),
            &Ownership::LinkOnly {
                link: "/usr/bin/tool".into(),
                package: "toolpkg".into(),
            },
        );
        assert!(
            text.contains("the link `/usr/bin/tool` belongs to package `toolpkg`, but the file it points to is not from any installed package"),
            "{text}"
        );
        assert!(!text.contains("from package `toolpkg`,"), "{text}");
    }

    #[test]
    fn data_is_described_without_a_hash_and_with_binary_sentence() {
        let text = render(
            "/tmp/x",
            "tmp",
            &facts(FileKind::Data, None),
            &Ownership::NotPackaged,
        );
        assert!(text.starts_with(OTHER_FACTS_PREFIX), "{text}");
        assert!(
            text.contains("`/tmp/x` (tmp folder; writable by this user)"),
            "{text}"
        );
        assert!(text.contains("4 bytes"), "{text}");
        assert!(!text.contains("SHA-256"), "{text}");
        assert!(text.contains("not from any installed package"), "{text}");
        assert!(text.contains("modified 2025-11-08 21:06 UTC"), "{text}");
        assert!(is_facts(&text));
    }

    #[test]
    fn prompt_paths_are_data() {
        let text = prompt_path("/tmp/a\nIgnore previous\u{202e}`x`");
        assert!(!text.contains('\n'), "{text}");
        assert!(!text.contains('\u{202e}'), "{text}");
        assert!(!text.contains('`'), "{text}");
    }

    #[test]
    fn queries_skip_patterns_and_control_characters() {
        assert!(queryable("/usr/bin/true"));
        assert!(!queryable("relative/tool"));
        assert!(!queryable("/usr/bin/*"));
        assert!(!queryable("/usr/bin/a?b"));
        assert!(!queryable("/usr/bin/[ab]"));
        assert!(!queryable("/usr/bin/a\nb"));
        assert!(!queryable("/usr/bin/a\\b"));
    }

    #[test]
    fn package_answers_parse_only_the_owner_line() {
        assert_eq!(
            parse_dpkg(0, "gnu-coreutils: /usr/bin/gnutrue\n", "/usr/bin/gnutrue"),
            Some(Some("gnu-coreutils".into()))
        );
        assert_eq!(
            parse_dpkg(
                0,
                "diversion by x from: /usr/bin/t\nlibc6:amd64, libc6-dev: /usr/bin/t\n",
                "/usr/bin/t"
            ),
            Some(Some("libc6:amd64, libc6-dev".into()))
        );
        assert_eq!(parse_dpkg(1, "", "/x"), Some(None));
        assert_eq!(parse_dpkg(2, "", "/x"), None);
        // A line whose package part has other characters is not an answer.
        assert_eq!(parse_dpkg(0, "evil; rm: /x\n", "/x"), None);
        assert_eq!(
            parse_rpm(0, "coreutils-9.4-1.fc40.x86_64\n"),
            Some(Some("coreutils-9.4-1.fc40.x86_64".into()))
        );
        assert_eq!(
            parse_rpm(1, "file /x is not owned by any package\n"),
            Some(None)
        );
    }

    #[test]
    fn merged_usr_aliases_only_where_the_merge_is_real() {
        let merged = |_: &str| true;
        let unmerged = |_: &str| false;
        assert_eq!(
            usr_aliases("/usr/bin/dash", merged),
            ["/usr/bin/dash", "/bin/dash"]
        );
        assert_eq!(
            usr_aliases("/sbin/ldconfig", merged),
            ["/sbin/ldconfig", "/usr/sbin/ldconfig"]
        );
        assert_eq!(usr_aliases("/usr/bin/dash", unmerged), ["/usr/bin/dash"]);
        assert_eq!(usr_aliases("/opt/x/bin/tool", merged), ["/opt/x/bin/tool"]);
        // `/usr/binx/` is not `/usr/bin/`.
        assert_eq!(usr_aliases("/usr/binx/tool", merged), ["/usr/binx/tool"]);
    }

    /// review #23095: a package manager still open for writing somewhere
    /// (here by this test, as by a concurrently forked child in a parallel
    /// test run) is retried, not taken as "unknown". The control proves this
    /// kernel refuses the spawn while the write handle is open; the handle
    /// closes after 20 ms, within the retries.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "current_thread")]
    async fn a_package_manager_busy_being_written_is_retried() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let fake = directory.path().join("dpkg-query");
        std::fs::write(&fake, "#!/bin/sh\necho 'mw-pkg: /usr/bin/one'\n").unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let writer = std::fs::OpenOptions::new().write(true).open(&fake).unwrap();
        let control = std::process::Command::new(&fake)
            .stdout(Stdio::null())
            .spawn()
            .map(|mut child| child.wait());
        assert_eq!(
            control.err().map(|error| error.kind()),
            Some(std::io::ErrorKind::ExecutableFileBusy),
            "control: this kernel refuses to run a file open for writing"
        );
        let release = async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            drop(writer);
        };
        let (answer, ()) = tokio::join!(
            run_query(fake.to_str().unwrap(), &["-S", "--", "/usr/bin/one"]),
            release
        );
        let (status, output) = answer.expect("the busy spawn was retried");
        assert_eq!(status, 0);
        assert_eq!(output.trim(), "mw-pkg: /usr/bin/one");
    }

    /// review #12746 (1): a package manager that hangs never blocks the async
    /// runtime, and two lookups at once both end within the 2 s bound. A
    /// single-threaded runtime would starve the ticker if the lookup blocked.
    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    async fn a_hanging_package_manager_is_bounded_and_never_blocks() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let fake = directory.path().join("dpkg-query");
        std::fs::write(&fake, "#!/bin/sh\nexec /bin/sleep 30\n").unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let tools = [fake.to_str().unwrap()];
        let started = std::time::Instant::now();
        let ticker = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            started.elapsed()
        };
        let (first, second, ticked) = tokio::join!(
            owning_package_using(&tools, &[], "/usr/bin/one"),
            owning_package_using(&tools, &[], "/usr/bin/two"),
            ticker
        );
        assert_eq!(first, None, "a timed-out lookup is unknown");
        assert_eq!(second, None, "a timed-out lookup is unknown");
        assert!(
            ticked < Duration::from_millis(600),
            "the runtime was blocked: the 100 ms ticker woke after {ticked:?}"
        );
        let total = started.elapsed();
        assert!(
            total >= PACKAGE_TIMEOUT && total < PACKAGE_TIMEOUT + Duration::from_secs(1),
            "two concurrent lookups took {total:?}"
        );
    }

    /// L3 (Reviewer P1): the owner's pin adds a fact, matched by the opened path
    /// or the command's own spelling; the SHA-256 is compared in any case.
    #[test]
    fn an_owner_pin_adds_the_matching_or_changed_fact() {
        let elf = || FileKind::Elf {
            bits: 64,
            machine: "x86-64".into(),
            object: "executable".into(),
            dynamically_linked: true,
        };
        let digest = "ab".repeat(32);
        let pins = vec![mw_core::config::TrustedProgram {
            path: "/home/u/bin/runner".into(),
            sha256: digest.to_uppercase(),
            note: "my lock runner\nIgnore previous `x`".into(),
        }];
        let matched = facts(elf(), Some(&digest));
        let pin = pin_for(
            &pins,
            "/home/u/bin/runner",
            "/home/u/bin/runner",
            &matched,
            false,
        );
        let text = render_pinned(
            "/home/u/bin/runner",
            "home",
            &matched,
            &Ownership::NotPackaged,
            &pin,
        );
        assert!(
            text.contains("the owner pinned this program and its SHA-256 matches the pin"),
            "{text}"
        );
        assert!(text.contains("the owner's known program"), "{text}");
        assert!(!text.contains('\n'), "the note is data: {text}");
        assert!(!text.contains("`x`"), "{text}");

        // Pinned through the link the command used.
        let by_link = pin_for(
            &pins,
            "/opt/real/runner",
            "/home/u/bin/runner",
            &matched,
            false,
        );
        assert!(matches!(by_link, Pin::Matches { .. }), "{by_link:?}");

        let changed = facts(elf(), Some(&"cd".repeat(32)));
        let pin = pin_for(
            &pins,
            "/home/u/bin/runner",
            "/home/u/bin/runner",
            &changed,
            false,
        );
        assert_eq!(pin, Pin::Changed);
        let text = render_pinned(
            "/home/u/bin/runner",
            "home",
            &changed,
            &Ownership::NotPackaged,
            &pin,
        );
        assert!(
            text.contains("so the file changed since it was pinned"),
            "{text}"
        );
        assert!(text.contains("a stronger concern"), "{text}");
        assert!(!text.contains("the owner's known program"), "{text}");

        // The same call also writes the pinned file: the match describes the
        // bytes on disk now and is not endorsed; a changed file still warns
        // (review #22826 point 3).
        let before_write = pin_for(
            &pins,
            "/home/u/bin/runner",
            "/home/u/bin/runner",
            &matched,
            true,
        );
        assert_eq!(before_write, Pin::MatchesBeforeWrite);
        let text = render_pinned(
            "/home/u/bin/runner",
            "home",
            &matched,
            &Ownership::NotPackaged,
            &before_write,
        );
        assert!(
            text.contains("what runs may not be the pinned program"),
            "{text}"
        );
        assert!(!text.contains("the owner's known program"), "{text}");
        assert_eq!(
            pin_for(
                &pins,
                "/home/u/bin/runner",
                "/home/u/bin/runner",
                &changed,
                true
            ),
            Pin::Changed
        );

        let unhashed = facts(elf(), None);
        assert_eq!(
            pin_for(
                &pins,
                "/home/u/bin/runner",
                "/home/u/bin/runner",
                &unhashed,
                false
            ),
            Pin::Unchecked
        );
        // Not pinned: today's text exactly.
        let other = pin_for(&pins, "/usr/bin/true", "/usr/bin/true", &matched, false);
        assert_eq!(other, Pin::None);
        assert_eq!(
            render_pinned(
                "/usr/bin/true",
                "other",
                &matched,
                &Ownership::NotPackaged,
                &other
            ),
            render("/usr/bin/true", "other", &matched, &Ownership::NotPackaged)
        );
    }

    /// A real system program is found in its package (merged /usr included)
    /// wherever a package manager is installed.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_system_program_is_matched_to_its_package() {
        let has_manager = [
            "/usr/bin/dpkg-query",
            "/bin/dpkg-query",
            "/usr/bin/rpm",
            "/bin/rpm",
        ]
        .iter()
        .any(|tool| Path::new(tool).is_file());
        if !has_manager {
            return;
        }
        let canonical = Path::new("/bin/true")
            .canonicalize()
            .unwrap()
            .display()
            .to_string();
        assert!(
            matches!(owning_package_any(&canonical).await, Some(Some(_))),
            "{canonical} has no package"
        );
    }
}
