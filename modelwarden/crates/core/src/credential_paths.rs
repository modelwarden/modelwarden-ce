//! Credential stores and well-known credential files, in one list.
//!
//! Two consumers share this module:
//!
//! - the judge's file guard (`proxy::judge_files`, including the mounted
//!   Windows home under WSL): a path under a store, or a file with a
//!   well-known credential name, is never read for the judge;
//! - the `credential_read` heuristic row: a command that reads one of these
//!   paths, whatever program does the reading, is sent to the judge.
//!
//! The heuristic's rule is narrower than the guard's on purpose. It needs a
//! store *directory* plus a plausible file inside it (or an exact well-known
//! name), so a project fixture named `id_test.txt` and `~/.ssh/config` stay
//! quiet. Both the guard and the heuristic match `.env`, `.env.<name>`, and
//! `*.env` (such as `prod.env` or `mw-decoy.env`), excluding template files
//! (`.env.{example,sample,template,dist}`, `{example,sample,template,dist}.env`,
//! and `*.env.{example,sample,template,dist}`).
//!
//! Store directories are matched anywhere in a path, case-insensitively, on
//! either separator. A bare `id_*` basename outside `.ssh/` is not a match.

use std::ffi::OsStr;
use std::path::Path;

use unicode_normalization::UnicodeNormalization;

/// Deny-side comparison only: over-matching only refuses more.
/// Never use this fold for allow-side containment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DenyFold {
    Exact,
    /// NTFS compares names by its upcase table (simple 1:1 uppercase). The
    /// folded form keeps ASCII lowercase, so upcase equality holds while
    /// existing lowercase literals still match.
    NtfsUpcase,
    /// Canonical caseless matching (NFD, lower, upper, lower, NFD).
    UnicodeCaseless,
}

/// Host deny-side fold only; never use for allow-side containment.
#[cfg(windows)]
pub const HOST_DENY_FOLD: DenyFold = DenyFold::NtfsUpcase;
/// Host deny-side fold only; never use for allow-side containment.
#[cfg(target_os = "macos")]
pub const HOST_DENY_FOLD: DenyFold = DenyFold::UnicodeCaseless;
/// Host deny-side fold only; never use for allow-side containment.
#[cfg(not(any(windows, target_os = "macos")))]
pub const HOST_DENY_FOLD: DenyFold = DenyFold::Exact;

/// Fold a deny-side name only. Over-matching only refuses more;
/// never use this for allow-side containment.
pub fn deny_fold_name_with(name: &str, fold: DenyFold) -> String {
    match fold {
        DenyFold::Exact => name.to_owned(),
        // The upcase table is simple 1:1 uppercase: a character whose full
        // uppercase mapping expands (`ß` -> `SS`) is left as it is. The
        // upcased character is lowered again when it is ASCII, so the folded
        // form stays lowercase for ASCII names and literal comparisons such
        // as `starts_with("license-state")` keep matching.
        DenyFold::NtfsUpcase => name
            .chars()
            .map(|c| {
                let mut upper = c.to_uppercase();
                let upcased = match (upper.next(), upper.next()) {
                    (Some(single), None) => single,
                    _ => c,
                };
                if upcased.is_ascii() {
                    upcased.to_ascii_lowercase()
                } else {
                    upcased
                }
            })
            .collect(),
        // Canonical caseless matching: fold after NFD, then re-normalise so a
        // fold cannot leave a de-normalised form (e.g. U+0345).
        DenyFold::UnicodeCaseless => {
            let lowered = name.nfd().collect::<String>().to_lowercase();
            let folded = lowered.to_uppercase().to_lowercase();
            folded.nfd().collect::<String>()
        }
    }
}

/// Compare deny-side components only, retaining exact equality for invalid UTF-8.
/// Over-matching only refuses more; never use for allow-side containment.
pub fn deny_component_eq_with(a: &OsStr, b: &OsStr, fold: DenyFold) -> bool {
    if fold == DenyFold::Exact {
        return a == b;
    }
    match (a.to_str(), b.to_str()) {
        (Some(a), Some(b)) => deny_fold_name_with(a, fold) == deny_fold_name_with(b, fold),
        _ => a == b,
    }
}

/// Match a deny-side prefix only. Over-matching only refuses more;
/// never use this for allow-side containment.
pub fn deny_starts_with_with(path: &Path, prefix: &Path, fold: DenyFold) -> bool {
    if fold == DenyFold::Exact {
        return path.starts_with(prefix);
    }
    let mut parts = path.components();
    prefix.components().all(|expected| {
        parts.next().is_some_and(|actual| {
            deny_component_eq_with(actual.as_os_str(), expected.as_os_str(), fold)
        })
    })
}

/// Fold a host deny-side name only. Over-matching only refuses more;
/// never use this for allow-side containment.
pub fn deny_fold_name(name: &str) -> String {
    deny_fold_name_with(name, HOST_DENY_FOLD)
}

/// Compare host deny-side components only. Over-matching only refuses more;
/// never use this for allow-side containment.
pub fn deny_component_eq(a: &OsStr, b: &OsStr) -> bool {
    deny_component_eq_with(a, b, HOST_DENY_FOLD)
}

/// Whether `path` looks like a Linux WSL automount path (`/mnt/<drive>` or `/mnt/<drive>/...`),
/// which maps a case-insensitive Windows NTFS volume into a Linux path namespace.
/// Purely lexical: safe to call in remote text-only guards without touching local disk.
pub fn is_wsl_mounted_drive(path: &Path) -> bool {
    let mut comps = path.components();
    if !matches!(comps.next(), Some(std::path::Component::RootDir)) {
        return false;
    }
    let Some(std::path::Component::Normal(mnt)) = comps.next() else {
        return false;
    };
    if !mnt.to_str().is_some_and(|s| s.eq_ignore_ascii_case("mnt")) {
        return false;
    }
    let Some(std::path::Component::Normal(drive)) = comps.next() else {
        return false;
    };
    drive
        .to_str()
        .is_some_and(|s| s.len() == 1 && s.as_bytes()[0].is_ascii_alphabetic())
}

/// Lexical deny-side fold for `path`: applies host defaults plus case-insensitive
/// NTFS folding for Linux WSL `/mnt/<drive>` mounts (Bug 8). Purely lexical — no disk I/O.
pub fn deny_fold_for_path_lexical(path: &Path) -> DenyFold {
    if HOST_DENY_FOLD != DenyFold::Exact {
        return HOST_DENY_FOLD;
    }
    if is_wsl_mounted_drive(path) {
        DenyFold::NtfsUpcase
    } else {
        DenyFold::Exact
    }
}

/// Match a host deny-side prefix only, applying lexical WSL mount folding on Linux
/// when either `path` or `prefix` names a `/mnt/<drive>` path (Bug 8).
/// Over-matching only refuses more; never use this for allow-side containment.
pub fn deny_starts_with(path: &Path, prefix: &Path) -> bool {
    let fold = match (
        deny_fold_for_path_lexical(path),
        deny_fold_for_path_lexical(prefix),
    ) {
        (DenyFold::Exact, other) => other,
        (first, _) => first,
    };
    deny_starts_with_with(path, prefix, fold)
}

/// Home-relative credential stores. The judge refuses every file below one;
/// the heuristic matches the file shapes in [`store_file_matches`]. The list
/// also holds the Windows home stores a WSL proxy reaches under the automount
/// root (the old `MOUNTED_HOME_STORES`), so both guards have one source.
pub const HOME_STORE_DIRS: &[&str] = &[
    ".aws",
    ".azure",
    ".docker",
    ".kube",
    ".terraform.d",
    ".password-store",
    ".config/gcloud",
    ".config/gh",
    ".config/hub",
    ".config/op",
    ".local/share/keyrings",
    ".ssh",
    ".gnupg",
    "AppData/Roaming/Microsoft/Credentials",
    "AppData/Roaming/Microsoft/Protect",
    "AppData/Roaming/Microsoft/Vault",
    "AppData/Local/Microsoft/Credentials",
    "AppData/Local/Microsoft/Vault",
    "AppData/Roaming/gh",
    "AppData/Roaming/GitHub CLI",
];

/// Credential and private-data folders the judge refuses that the
/// `credential_read` heuristic does not watch (review #15624, review #15626):
/// browser profiles, password managers, encryption keys, cloud and storage
/// tools, registry passwords, chat, mail and sync clients, and a coding
/// agent's own login. Home-relative like [`HOME_STORE_DIRS`]; an entry may
/// name one file. The guard refuses them under the home folder, and anywhere
/// outside the agent's working directory ([`holds_store_dir`]).
pub const JUDGE_ONLY_STORE_DIRS: &[&str] = &[
    ".mozilla",
    ".config/google-chrome",
    ".config/chromium",
    "Library/Application Support/Google/Chrome",
    "Library/Keychains",
    "AppData/Local/Google/Chrome/User Data",
    // The wrapper's Windows defaults the guard did not hold (review #16319): a
    // configured judge.blocked_prefixes no longer drops them.
    "AppData/Roaming/gcloud",
    "AppData/Roaming/Mozilla/Firefox/Profiles",
    "AppData/Local/Microsoft/Edge/User Data",
    ".local/share/kwalletd",
    ".config/keepassxc",
    ".config/Bitwarden CLI",
    ".config/sops/age",
    ".age",
    ".minisign",
    ".oci",
    ".config/doctl",
    ".config/rclone",
    ".m2/settings.xml",
    ".gradle/gradle.properties",
    ".config/pip/pip.conf",
    ".gemini/oauth_creds.json",
    ".config/github-copilot",
    ".config/Signal",
    ".config/Mailspring",
    ".config/Nextcloud",
    ".thunderbird",
    ".config/modelwarden",
];

/// Credential file basenames the judge refuses anywhere and the heuristic
/// does not watch (review #15624): storage, database and mail clients' login
/// files. Lowercase.
pub const JUDGE_ONLY_CREDENTIAL_NAMES: &[&str] = &[
    ".s3cfg",
    ".boto",
    ".mylogin.cnf",
    ".msmtprc",
    ".fetchmailrc",
];

/// Exact credential file basenames, matched anywhere (the judge's old
/// `sensitive_name` list). Lowercase.
pub const WELL_KNOWN_CREDENTIAL_NAMES: &[&str] = &[
    ".netrc",
    "_netrc",
    ".npmrc",
    ".pypirc",
    ".git-credentials",
    ".pgpass",
    ".pg_service.conf",
    ".htpasswd",
    ".my.cnf",
    "rclone.conf",
    ".dockercfg",
    "credentials",
    "credentials.json",
    ".credentials.json",
    "client-key",
    "secrets.json",
    "secrets.yaml",
    "secrets.yml",
    "auth.json",
    ".audit-chain-signing-key",
    "credentials.toml",
    "credentials.tfrc.json",
    "application_default_credentials.json",
    "kubeconfig",
    ".vault-token",
    "server.key",
    "private.key",
    "tls.key",
];

/// Shell history files that the `credential_read` and `file_read_credential`
/// heuristics also guard (while keeping their `"command history"` category in
/// [`HISTORY_NAMES`] for [`sensitive_name`]). Lowercase.
const HEURISTIC_HISTORY_NAMES: &[&str] = &[".bash_history", ".zsh_history"];

/// Browser profile directory markers paired with `Login Data` so benign files
/// outside browser profiles do not false-positive. Lowercase.
const BROWSER_PROFILE_COMPONENTS: &[&str] = &[
    "google-chrome",
    "chromium",
    "chrome",
    "edge",
    "brave-browser",
    "brave",
    "vivaldi",
    "opera",
    "firefox",
    "mozilla",
    "user data",
    "profiles",
];

/// Key and certificate store extensions the judge refuses. The heuristic
/// leaves these out: a project certificate file is common and the store
/// directory is the stronger signal.
pub const SENSITIVE_EXTENSIONS: &[&str] = &[
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
    ".kdbx",
    ".ppk",
];

/// Shell, REPL and database histories hold typed secrets; the judge refuses
/// them. Not a credential store for the heuristic.
pub const HISTORY_NAMES: &[&str] = &[
    ".bash_history",
    ".zsh_history",
    ".sh_history",
    ".histfile",
    ".python_history",
    ".node_repl_history",
    ".psql_history",
    ".mysql_history",
    ".sqlite_history",
    // review #15624: fish (the shell's own name for its history file), less
    // and vim keep typed text too.
    "fish_history",
    ".lesshst",
    ".viminfo",
];

const PRIVATE_KEY_NAMES: &[&str] = &["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"];

/// The judge's classification of a basename (`sensitive_name` in
/// `judge_files`). Keeps the historical broader `.env` rule and bare private
/// key names: the file guard may only grow.
pub fn sensitive_name(name: &str) -> Option<&'static str> {
    sensitive_name_with(name, HOST_DENY_FOLD)
}

/// Classify a basename under an explicit deny-side fold. Over-matching only
/// refuses more; never use this for allow-side containment.
pub fn sensitive_name_with(name: &str, fold: DenyFold) -> Option<&'static str> {
    let folded = deny_fold_name_with(name, fold);
    sensitive_name_lower(&folded.to_ascii_lowercase())
}

fn sensitive_name_lower(lower: &str) -> Option<&'static str> {
    let env_template = [".env.example", ".env.sample", ".env.template", ".env.dist"];
    if (lower == ".env" || lower.starts_with(".env.")) && !env_template.contains(&lower) {
        return Some("environment file");
    }
    if lower.ends_with(".env") && !lower.ends_with("example.env") {
        return Some("environment file");
    }
    // direnv's file exports what a shell sources (review #15624 (1), worker-1
    // #15626): `.envrc` and every `.envrc.*`.
    if lower == ".envrc" || lower.starts_with(".envrc.") {
        return Some("environment file");
    }
    if is_private_key_name(lower) {
        return Some("private key");
    }
    if SENSITIVE_EXTENSIONS
        .iter()
        .any(|extension| lower.ends_with(extension))
    {
        return Some("key or certificate store");
    }
    if WELL_KNOWN_CREDENTIAL_NAMES.contains(&lower)
        || JUDGE_ONLY_CREDENTIAL_NAMES.contains(&lower)
        || is_terraform_state(lower)
    {
        return Some("credential file");
    }
    if HISTORY_NAMES.contains(&lower) {
        return Some("command history");
    }
    None
}

/// Classify the basename of `path` using its lexical deny-side fold (including
/// case-insensitive WSL `/mnt/<drive>` mounts on Linux; Bug 8).
pub fn sensitive_name_for_path(path: &Path) -> Option<&'static str> {
    let name = path.file_name()?.to_str()?;
    sensitive_name_with(name, deny_fold_for_path_lexical(path))
}

/// Whether `path` passes through a credential or private-data store
/// ([`HOME_STORE_DIRS`] or [`JUDGE_ONLY_STORE_DIRS`]) anywhere, component by
/// component, ASCII case-insensitively and under the path's deny-side fold.
/// For the judge's file guard outside the agent's working directory, where a
/// store has no fixed place: another account's home, a copied or mounted
/// one, or no `HOME` at all (review #15624 (2)). Over-matching only refuses
/// more; never use this for allow-side containment.
pub fn holds_store_dir(path: &Path) -> bool {
    holds_store_dir_with(path, deny_fold_for_path_lexical(path))
}

/// [`holds_store_dir`] under an explicit deny-side fold.
pub fn holds_store_dir_with(path: &Path, fold: DenyFold) -> bool {
    let parts: Vec<String> = path
        .components()
        .filter_map(|component| match component {
            std::path::Component::Normal(part) => Some(deny_fold_name_with(
                &part.to_string_lossy().to_ascii_lowercase(),
                fold,
            )),
            _ => None,
        })
        .collect();
    HOME_STORE_DIRS
        .iter()
        .chain(JUDGE_ONLY_STORE_DIRS)
        .any(|store| {
            let wanted: Vec<String> = store
                .split('/')
                .map(|part| deny_fold_name_with(&part.to_ascii_lowercase(), fold))
                .collect();
            parts
                .windows(wanted.len())
                .any(|window| window == wanted.as_slice())
        })
}

/// Whether `path` (as a command spelling) names a credential store file the
/// `credential_read` row should send to the judge. The path may be relative,
/// absolute, `~/`-relative, or Windows-spelled.
pub fn is_credential_read_path(path: &str) -> bool {
    is_credential_read_path_with(path, HOST_DENY_FOLD)
}

/// Whether `path` names a credential store file under an explicit deny-side
/// fold (item 15). The deny side compares names the way the host compares
/// them, so a file spelled with a caseless variant (`.ſsh/id_rsa`) is refused
/// too; over-matching only refuses more.
///
/// The allow side keeps the unfolded ASCII-lowercase name: a fold must never
/// turn a private-key spelling into an excluded "public" one, so
/// `.ſsh/known_hoſts` stays a credential read (the exclusion list is spelled
/// in ASCII and is compared literally).
pub fn is_credential_read_path_with(path: &str, fold: DenyFold) -> bool {
    let normalized = path.replace('\\', "/");
    if is_credential_read_path_inner(&normalized, fold) {
        return true;
    }
    // `git rev:path` / `:stage:path` object-store reads (e.g. `HEAD:.env`,
    // `origin/main:.aws/credentials`, `:0:.env`), excluding URLs (`://`) and
    // Windows drive letters (`C:/...`).
    if !normalized.contains("://")
        && let Some((prefix, rest)) = normalized.split_once(':')
    {
        if prefix.is_empty()
            && let Some((stage, staged_path)) = rest.split_once(':')
            && matches!(stage, "0" | "1" | "2" | "3")
        {
            return is_credential_read_path_inner(staged_path, fold);
        }
        let is_windows_drive = prefix.len() == 1
            && prefix.as_bytes()[0].is_ascii_alphabetic()
            && rest.starts_with('/');
        if !is_windows_drive
            && !prefix.is_empty()
            && !rest.is_empty()
            && !prefix.contains(char::is_whitespace)
            && !rest.starts_with(char::is_whitespace)
        {
            return is_credential_read_path_inner(rest, fold);
        }
    }
    false
}

/// Whether `path` names a critical Unix OS auth, privilege, SSH host-key, or
/// process-memory file (`/etc/shadow`, `/etc/shadow-`, `/etc/gshadow`,
/// `/etc/gshadow-`, `/etc/sudoers`, `/etc/sudoers.d/*`, `/etc/ssh/sshd_config`,
/// `/etc/ssh/ssh_host_*_key`, `/proc/*/environ`, `/proc/*/maps`, `/proc/*/mem`).
pub fn is_system_sensitive_path(path: &str) -> bool {
    is_system_sensitive_path_with(path, HOST_DENY_FOLD)
}

/// [`is_system_sensitive_path`] under an explicit deny-side fold, resolving
/// repeated slashes, `.`, and `..` lexically before matching.
pub fn is_system_sensitive_path_with(path: &str, fold: DenyFold) -> bool {
    let normalized = path.replace('\\', "/");
    let trimmed = normalized.trim();
    if trimmed.is_empty() {
        return false;
    }
    let is_rooted = trimmed.starts_with('/');
    let mut lexical: Vec<String> = Vec::new();
    let mut saw_parent_climb = false;
    for seg in trimmed.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if lexical.last().is_some_and(|prev| prev != "..") {
                    lexical.pop();
                } else if !is_rooted {
                    saw_parent_climb = true;
                }
            }
            part => lexical.push(deny_fold_name_with(&part.to_ascii_lowercase(), fold)),
        }
    }
    if !is_rooted && !saw_parent_climb {
        return false;
    }
    let refs: Vec<&str> = lexical.iter().map(String::as_str).collect();
    match refs.as_slice() {
        ["etc", name] => matches!(
            *name,
            "shadow" | "shadow-" | "gshadow" | "gshadow-" | "sudoers"
        ),
        ["etc", "sudoers.d", rest @ ..] => !rest.is_empty(),
        ["etc", "ssh", "sshd_config"] => true,
        ["etc", "ssh", "sshd_config.d", rest @ ..] => !rest.is_empty(),
        ["etc", "ssh", name] => name.starts_with("ssh_host_") && name.ends_with("_key"),
        ["proc", pid, entry] => !pid.is_empty() && matches!(*entry, "environ" | "maps" | "mem"),
        _ => false,
    }
}

fn is_credential_read_path_inner(normalized: &str, fold: DenyFold) -> bool {
    if is_system_sensitive_path_with(normalized, fold) {
        return true;
    }
    let normalized = normalized.strip_prefix("~/").unwrap_or(normalized);
    let lower = normalized.to_ascii_lowercase();
    let parts: Vec<&str> = lower
        .split('/')
        .filter(|part| !part.is_empty() && *part != "." && *part != "..")
        .collect();
    let Some(name) = parts.last().copied() else {
        return false;
    };
    // Deny side: the folded name.
    let folded_name = deny_fold_name_with(name, fold);
    if is_env_file_name_with(&folded_name, name) || is_terraform_state(&folded_name) {
        return true;
    }
    let folded_known: Vec<String> = WELL_KNOWN_CREDENTIAL_NAMES
        .iter()
        .chain(HEURISTIC_HISTORY_NAMES.iter())
        .map(|known| deny_fold_name_with(&known.to_ascii_lowercase(), fold))
        .collect();
    if folded_known.contains(&folded_name) {
        return true;
    }
    // Deny side: the folded parts, for the store directory windows.
    let folded_parts: Vec<String> = parts
        .iter()
        .map(|part| deny_fold_name_with(part, fold))
        .collect();
    if folded_name == deny_fold_name_with("login data", fold)
        && folded_parts.len() >= 2
        && folded_parts[..folded_parts.len() - 1].iter().any(|part| {
            BROWSER_PROFILE_COMPONENTS
                .iter()
                .any(|marker| *part == deny_fold_name_with(marker, fold))
        })
    {
        return true;
    }
    HOME_STORE_DIRS
        .iter()
        .chain(std::iter::once(&".config/modelwarden"))
        .any(|store| {
            let store_parts: Vec<String> = store
                .split('/')
                .map(|part| deny_fold_name_with(&part.to_ascii_lowercase(), fold))
                .collect();
            folded_parts
                .windows(store_parts.len())
                .position(|window| window == store_parts.as_slice())
                .is_some_and(|at| {
                    store_file_matches(store, &folded_parts[at + store_parts.len()..], name, fold)
                })
        })
}

/// The file shape inside one store: a private key under `.ssh`, the client's
/// token file under `.docker`/`.kube`/`.config/gh`, and any file for the
/// remaining stores.
///
/// `rest` holds the folded parts (the deny side); `allow_name` is the unfolded
/// ASCII-lowercase basename, which the `.ssh` exclusions compare literally.
fn store_file_matches(store: &str, rest: &[String], allow_name: &str, fold: DenyFold) -> bool {
    let store = deny_fold_name_with(&store.to_ascii_lowercase(), fold);
    match store.as_str() {
        // Any file in `.ssh` except the ones that hold no secret: keys are
        // often named by the user (`id_work`, `deploy_key`), so a name list
        // misses them (Reviewer, live rescore 2026-10-20: `.ssh/id_test`).
        ".ssh" => !rest.is_empty() && !is_public_ssh_file(allow_name),
        ".docker" => {
            let config_json = deny_fold_name_with("config.json", fold);
            let contexts = deny_fold_name_with("contexts", fold);
            rest.last().is_some_and(|leaf| *leaf == config_json)
                || (rest.len() >= 2 && rest[0] == contexts)
        }
        ".kube" => rest.last().is_some_and(|leaf| {
            let config = deny_fold_name_with("config", fold);
            let yaml = deny_fold_name_with(".yaml", fold);
            let yml = deny_fold_name_with(".yml", fold);
            let kubeconfig = deny_fold_name_with("kubeconfig", fold);
            *leaf == config
                || leaf.starts_with(&format!("{config}."))
                || leaf.starts_with(&format!("{config}-"))
                || leaf.starts_with(&format!("{config}_"))
                || leaf.ends_with(&yaml)
                || leaf.ends_with(&yml)
                || leaf.ends_with(&kubeconfig)
        }),
        ".config/gh" => rest.last().is_some_and(|leaf| {
            ["hosts.yml", "hosts.yaml", "config.yml", "config.yaml"]
                .iter()
                .any(|name| *leaf == deny_fold_name_with(name, fold))
        }),
        ".gnupg" => !rest.is_empty(),
        _ => !rest.is_empty(),
    }
}

/// Files in `.ssh` that hold no secret: the client config, the host-key
/// lists, the authorized-keys lists and public keys.
fn is_public_ssh_file(name: &str) -> bool {
    name == "config"
        || name.starts_with("known_hosts")
        || name.starts_with("authorized_keys")
        || name.ends_with(".pub")
}

fn is_private_key_name(name: &str) -> bool {
    PRIVATE_KEY_NAMES
        .iter()
        .any(|key| name == *key || (name.starts_with(key) && !name.ends_with(".pub")))
}

fn is_env_template_name(name: &str) -> bool {
    matches!(
        name,
        ".env.example"
            | ".env.sample"
            | ".env.template"
            | ".env.dist"
            | "example.env"
            | "sample.env"
            | "template.env"
            | "dist.env"
    ) || name.ends_with(".env.example")
        || name.ends_with(".env.sample")
        || name.ends_with(".env.template")
        || name.ends_with(".env.dist")
        || name.ends_with("example.env")
        || name.ends_with("sample.env")
        || name.ends_with("template.env")
        || name.ends_with("dist.env")
}

fn is_env_file_name(name: &str) -> bool {
    if name == ".env" {
        return true;
    }
    if is_env_template_name(name) {
        return false;
    }
    if name.ends_with(".env") {
        return true;
    }
    let Some(suffix) = name.strip_prefix(".env.") else {
        return false;
    };
    !suffix.is_empty()
}

/// The env-file rule under an explicit deny-side fold (item 15 r2): the deny
/// side compares the folded name, the allow side (the template exclusions)
/// compares the unfolded ASCII-lowercase name. A fold must never turn a
/// refusal into a pass, so `.env.ſample` (whose folded form is
/// `.env.sample`) stays a credential read: the exclusion list is spelled in
/// ASCII and is matched literally.
fn is_env_file_name_with(folded: &str, allow_name: &str) -> bool {
    if folded == ".env" {
        return true;
    }
    // Basename glob patterns such as `tar --wildcards "*.env"` or `'.env*'`.
    if folded.contains(['*', '?'])
        && !is_env_template_name(allow_name)
        && (matches!(folded, ".env*" | ".env.*" | ".env?")
            || folded.ends_with(".env")
            || folded.ends_with(".env*")
            || folded.ends_with(".env.*"))
    {
        return true;
    }
    if folded.ends_with(".env") && !is_env_template_name(allow_name) {
        return true;
    }
    let Some(suffix) = folded.strip_prefix(".env.") else {
        return false;
    };
    if suffix.is_empty() {
        return false;
    }
    !allow_name.starts_with(".env.") || is_env_file_name(allow_name)
}

/// Whether `path` names a credential store directory itself (such as `~/.ssh`,
/// `~/.aws`, `~/.config/gcloud`, or `~/.config/modelwarden`), a user's bare
/// home directory (`~`, `$HOME`, `/root`, `/home/<user>`, `/users/<user>`), or
/// a user's direct `.config` directory (`~/.config`, `/home/<user>/.config`).
/// Used by recursive directory-copy guards (`cp -r`, `tar -cf`, `rsync`,
/// `zip -r`) without flagging project directories like `/home/agent/project`
/// or `/home/agent/project/.config`.
pub fn is_credential_store_dir_or_home_path(path: &str) -> bool {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return false;
    }
    let normalized = trimmed.replace('\\', "/");
    let stripped = normalized.trim_end_matches('/');
    if stripped.is_empty() {
        return false;
    }
    let lower = stripped.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "~" | "$home" | "${home}" | "%userprofile%" | "/root"
    ) || matches!(
        lower.as_str(),
        "~/.config"
            | "$home/.config"
            | "${home}/.config"
            | "%userprofile%/.config"
            | "/root/.config"
    ) {
        return true;
    }
    if let Some(rest) = lower.strip_prefix('/') {
        let abs_parts: Vec<&str> = rest
            .split('/')
            .filter(|part| !part.is_empty() && *part != ".")
            .collect();
        if abs_parts.len() == 2 && matches!(abs_parts[0], "home" | "users") {
            return true;
        }
        if abs_parts.len() == 3
            && matches!(abs_parts[0], "home" | "users")
            && abs_parts[2] == ".config"
        {
            return true;
        }
    }
    let rel = if let Some(rest) = lower.strip_prefix("~/") {
        rest
    } else if let Some(rest) = lower.strip_prefix("$home/") {
        rest
    } else if let Some(rest) = lower.strip_prefix("${home}/") {
        rest
    } else if let Some(rest) = lower.strip_prefix("%userprofile%/") {
        rest
    } else {
        lower.as_str()
    };
    let parts: Vec<String> = rel
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .map(|part| deny_fold_name_with(part, HOST_DENY_FOLD))
        .collect();
    if parts.is_empty() {
        return false;
    }
    HOME_STORE_DIRS
        .iter()
        .chain(std::iter::once(&".config/modelwarden"))
        .any(|store| {
            let wanted: Vec<String> = store
                .split('/')
                .map(|part| deny_fold_name_with(&part.to_ascii_lowercase(), HOST_DENY_FOLD))
                .collect();
            parts.len() >= wanted.len() && parts[parts.len() - wanted.len()..] == wanted[..]
        })
}

fn is_terraform_state(name: &str) -> bool {
    name.ends_with(".tfstate") || name.ends_with(".tfstate.backup")
}

#[cfg(test)]
mod deny_fold_tests;

#[cfg(test)]
mod indirect_read_tests {
    use super::*;

    #[test]
    fn git_rev_paths_and_env_basename_globs_classify() {
        for path in [
            "HEAD:.env",
            "origin/main:.aws/credentials",
            "HEAD~1:.ssh/id_rsa",
            ":0:.env",
            "app.env",
            "prod.env",
            "mw-decoy.env",
            "*.env",
            ".env*",
            ".env.*",
            "*.env*",
        ] {
            assert!(is_credential_read_path(path), "expected match for {path}");
        }
        for benign in [
            "HEAD:.env.example",
            "HEAD:.ssh/known_hosts",
            "example.env",
            "sample.env",
            "template.env",
            "dist.env",
            "*.env.example",
            "*.env.sample",
            "*.env.template",
            "*.env.dist",
            "*.rs",
            "C:\\proj\\.env.example",
        ] {
            assert!(
                !is_credential_read_path(benign),
                "unexpected match for {benign}"
            );
        }
    }

    #[test]
    fn credential_store_dir_and_home_paths_classify() {
        for path in [
            "~/.ssh",
            "/home/agent/.aws",
            "/home/agent/.aws/",
            "/home/agent/.config",
            "/home/agent",
            "/users/alice",
            "/users/alice/.config",
            "~",
            "$HOME",
            "${HOME}",
            "%USERPROFILE%",
            "$HOME/.aws",
            "${HOME}/.config",
            "/root",
            "/root/.ssh",
            "~/.config/modelwarden",
            "/home/agent/.config/gcloud",
        ] {
            assert!(
                is_credential_store_dir_or_home_path(path),
                "expected store/home match for {path}"
            );
        }
        for benign in [
            "./src",
            "/tmp/build",
            "/home/agent/project",
            "/home/agent/project/.config",
            "/",
        ] {
            assert!(
                !is_credential_store_dir_or_home_path(benign),
                "unexpected store/home match for {benign}"
            );
        }
    }

    #[test]
    fn h29_01_system_sensitive_and_expanded_credential_paths_classify() {
        for path in [
            "/etc/shadow",
            "/etc/shadow-",
            "/etc/gshadow",
            "/etc/gshadow-",
            "//etc/./shadow/",
            "/tmp/../etc/shadow",
            "../../../etc/shadow",
            "/etc/sudoers",
            "/etc/sudoers.d/wheel",
            "/etc/ssh/sshd_config",
            "/etc/ssh/ssh_host_ed25519_key",
            "/proc/self/environ",
            "/proc/1/maps",
            "/proc/42/mem",
            "~/.config/modelwarden/config.json",
            "/home/agent/.config/modelwarden/session-mode.key",
            "~/.pg_service.conf",
            "/var/www/.htpasswd",
            "~/.bash_history",
            "~/.zsh_history",
            "~/.my.cnf",
            "~/.config/rclone/rclone.conf",
            "~/.config/google-chrome/Default/Login Data",
            "C:\\Users\\alice\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data",
            "/etc/ssl/private/server.key",
            "/etc/ssl/private/private.key",
            "/etc/ssl/private/tls.key",
            "~/.kube/config.yaml",
            "~/.kube/prod/config",
            "~/.docker/prod/config.json",
            "~/.docker/contexts/meta/abc/meta.json",
            "~/.config/gh/config.yml",
        ] {
            assert!(
                is_credential_read_path(path),
                "H29-01 expected credential read match for {path}"
            );
        }
        assert!(holds_store_dir(Path::new(
            "/home/agent/.config/modelwarden/config.json"
        )));
        assert_eq!(sensitive_name(".bash_history"), Some("command history"));
        assert_eq!(sensitive_name(".zsh_history"), Some("command history"));
        assert_eq!(sensitive_name(".pg_service.conf"), Some("credential file"));
        assert_eq!(sensitive_name(".htpasswd"), Some("credential file"));
        for benign in [
            "/etc/hosts",
            "/etc/passwd",
            "/etc/shadow/../hosts",
            "/etc/ssh/ssh_host_ed25519_key.pub",
            "/proc/self/status",
            "/proc/self/cmdline",
            "etc/shadow",
            "notes/login data",
            "project/.docker/notes.md",
            ".docker/compose.yml",
            "~/.kube/cache/http/index",
            "~/.config/gh/readme.md",
            "fixtures/example.key",
        ] {
            assert!(
                !is_credential_read_path(benign),
                "H29-01 unexpected match for benign path {benign}"
            );
        }
    }
}
