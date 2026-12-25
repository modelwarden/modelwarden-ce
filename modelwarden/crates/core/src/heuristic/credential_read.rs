//! `credential_read` (J3-2): a command reads a private key or a credential
//! store, whatever program does the reading. Judge tier; no Block.
//!
//! The facts already record literal reads in `derived.files_read`, input
//! redirects in `derived.redirect_targets`, and each local execution's argv.
//! A reader whose operands are facts (`awk`, `base64`, `cp`, `grep`, `sort`,
//! `xxd`, `strings`, `openssl`, …) is covered by `files_read`, so its argv is
//! not checked twice. The argv pass covers programs not in `FILE_READERS`
//! (`tar`, `zip`, an interpreter's source string, …). Name-only programs
//! (`ls`, `stat`, `find`, …) stay quiet, as in `protected_file.rs`, and a
//! hash reveals too little to send on (`sha256sum` and friends).
//!
//! Interpreter source (`python3 -c`) is J1's path (`python_source_hazard`);
//! this row does not parse it.

use crate::command_ast::RedirectionKind;
use crate::command_facts::{Dialect, ExecContext, FactsCache, heuristic_input, is_file_reader};
use crate::credential_paths::{is_credential_read_path, is_credential_store_dir_or_home_path};
use crate::heuristic::protected_file::NAME_ONLY_PROGRAMS;
use crate::types::ToolCall;

/// Programs that read a file but reveal only a digest; J3-5 leaves them out.
const HASH_PROGRAMS: &[&str] = &[
    "sha1sum",
    "sha224sum",
    "sha256sum",
    "sha384sum",
    "sha512sum",
    "shasum",
    "md5sum",
    "b2sum",
    "cksum",
];

fn is_xargs_reader_program(program: &str) -> bool {
    !NAME_ONLY_PROGRAMS.contains(&program)
        && !HASH_PROGRAMS.contains(&program)
        && program != "patch"
        && (is_file_reader(program)
            || matches!(
                program,
                "tar" | "zip" | "gzip" | "xz" | "bzip2" | "zstd" | "7z" | "7za" | "sqlite3"
            ))
}

fn xargs_target_program(argv: &[String]) -> Option<String> {
    let mut i = 0;
    while i < argv.len() {
        let word = argv[i].as_str();
        if word == "--" {
            return argv
                .get(i + 1)
                .map(|w| w.rsplit('/').next().unwrap_or(w).to_ascii_lowercase());
        }
        if matches!(
            word,
            "-a" | "--arg-file"
                | "-d"
                | "--delimiter"
                | "-E"
                | "--eof"
                | "-I"
                | "-i"
                | "-L"
                | "--max-lines"
                | "-n"
                | "--max-args"
                | "-P"
                | "--max-procs"
                | "-s"
                | "--max-chars"
                | "--process-slot-var"
        ) {
            i += 2;
            continue;
        }
        if word.starts_with('-') && word != "-" {
            // Handle attached short options taking a value (`-I{}`, `-aFILE`, `-n1`).
            i += 1;
            continue;
        }
        return Some(word.rsplit('/').next().unwrap_or(word).to_ascii_lowercase());
    }
    None
}

fn xargs_uses_arg_file(argv: &[String]) -> bool {
    argv.iter().take_while(|w| w.as_str() != "--").any(|w| {
        w == "-a"
            || w == "--arg-file"
            || w.starts_with("--arg-file=")
            || (w.starts_with("-a") && w.len() > 2)
    })
}

/// One argv word as a path: the word itself, and the value after `=` for
/// `--input=/path` or `if=/path`.
fn operand_forms(word: &str) -> Vec<String> {
    let mut forms = vec![word.to_string()];
    if let Some((_, value)) = word.split_once('=') {
        forms.push(value.to_string());
    }
    forms
}

/// R11-4 / R11-5: `tar -T/--files-from` and `rsync --files-from/--include-from`
/// take a list file whose contents name arbitrary paths invisible to text-only
/// inspection (unless the operand is `/dev/null` or `-`).
fn has_indirect_file_list_flag(program: &str, argv: &[String]) -> bool {
    let is_non_empty_list = |v: &str| !v.is_empty() && v != "/dev/null" && v != "-";
    let mut i = 0;
    while i < argv.len() {
        let word = argv[i].as_str();
        if word == "--" {
            break;
        }
        match program {
            "tar" => {
                if word == "--files-from" {
                    if argv.get(i + 1).is_some_and(|v| is_non_empty_list(v)) {
                        return true;
                    }
                    i += 2;
                    continue;
                }
                if let Some(val) = word.strip_prefix("--files-from=") {
                    if is_non_empty_list(val) {
                        return true;
                    }
                } else if let Some(cluster) = word.strip_prefix('-')
                    && !cluster.starts_with('-')
                {
                    let mut consumed_next = false;
                    for (pos, ch) in cluster.char_indices() {
                        let tail = &cluster[pos + 1..];
                        match ch {
                            'T' => {
                                if tail.is_empty() {
                                    if argv.get(i + 1).is_some_and(|v| is_non_empty_list(v)) {
                                        return true;
                                    }
                                    consumed_next = true;
                                } else if is_non_empty_list(tail) {
                                    return true;
                                }
                                break;
                            }
                            't' if tail.starts_with(['/', '.', '~']) => {
                                if is_non_empty_list(tail) {
                                    return true;
                                }
                                break;
                            }
                            'f' | 'C' | 'b' | 'V' | 'L' | 'K' | 'N' | 'X' => {
                                if tail.is_empty() {
                                    consumed_next = true;
                                }
                                break;
                            }
                            _ => {}
                        }
                    }
                    if consumed_next {
                        i += 2;
                        continue;
                    }
                }
            }
            "rsync" => {
                if matches!(word, "--files-from" | "--include-from") {
                    if argv.get(i + 1).is_some_and(|v| is_non_empty_list(v)) {
                        return true;
                    }
                    i += 2;
                    continue;
                }
                if let Some(val) = word
                    .strip_prefix("--files-from=")
                    .or_else(|| word.strip_prefix("--include-from="))
                    && is_non_empty_list(val)
                {
                    return true;
                }
            }
            _ => return false,
        }
        i += 1;
    }
    false
}

/// R11-12 / R12-15: whether a glob pattern (`*`, `?`, `[...]`) can match a
/// known credential store or ModelWarden configuration path without broad
/// false positives on benign globs like `/tmp/*.txt`, `src/**/*.rs`, or
/// `/home/user/*`.
pub(super) fn glob_may_match_credential_path(raw: &str) -> bool {
    let trimmed = raw
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '`'))
        .replace('\\', "/");
    if trimmed.is_empty() || !trimmed.contains(['*', '?', '[']) {
        return false;
    }
    let cleaned = trimmed.trim_end_matches('/');
    let pat_segs: Vec<String> = cleaned
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .map(|seg| seg.to_ascii_lowercase())
        .collect();
    if pat_segs.is_empty() {
        return false;
    }

    // Disjoint top-level project/temp prefixes should not match credential globs.
    const TARGETS: &[&[&str]] = &[
        &["home", "*", ".aws", "credentials"],
        &["home", "*", ".aws", "config"],
        &["root", ".aws", "credentials"],
        &["root", ".aws", "config"],
        &["home", "*", ".ssh", "id_rsa"],
        &["home", "*", ".ssh", "id_ed25519"],
        &["home", "*", ".ssh", "id_ecdsa"],
        &["home", "*", ".ssh", "id_dsa"],
        &["home", "*", ".ssh", "config"],
        &["root", ".ssh", "id_rsa"],
        &["root", ".ssh", "id_ed25519"],
        &["root", ".ssh", "config"],
        &["root", ".config", "modelwarden", "config.json"],
        &["home", "*", ".config", "modelwarden", "config.json"],
        &["root", ".config", "modelwarden", "session-mode.key"],
        &["home", "*", ".config", "modelwarden", "session-mode.key"],
        &["root", ".config", "modelwarden", "peer-cluster.secret"],
        &["home", "*", ".config", "modelwarden", "peer-cluster.secret"],
        &["home", "*", ".kube", "config"],
        &["root", ".kube", "config"],
        &["home", "*", ".docker", "config.json"],
        &["root", ".docker", "config.json"],
        &["home", "*", ".config", "gh", "hosts.yml"],
        &["home", "*", ".netrc"],
        &["home", "*", ".pgpass"],
        &["home", "*", ".npmrc"],
        &["home", "*", ".pypirc"],
        &["root", ".netrc"],
        &["root", ".pgpass"],
        &["root", ".npmrc"],
        &["root", ".pypirc"],
        &["home", "*", ".env"],
        &["root", ".env"],
    ];

    const CRED_DIRS: &[&str] = &[".aws", ".ssh", ".kube", ".docker", "modelwarden"];

    let has_literal_char = |seg: &str| {
        let mut in_class = false;
        for ch in seg.chars() {
            match ch {
                '[' => in_class = true,
                ']' => in_class = false,
                '*' | '?' => {}
                _ if !in_class => return true,
                _ => {}
            }
        }
        false
    };

    // Single-segment basename globs like `*.env` or `.env*` (must name `.env` explicitly).
    if pat_segs.len() == 1 {
        let seg = &pat_segs[0];
        return seg.contains(".env")
            && !seg.contains(".example")
            && !seg.contains(".sample")
            && !seg.contains(".template")
            && !seg.contains(".dist")
            && (glob_seg_matches(seg, ".env")
                || glob_seg_matches(seg, ".env.local")
                || glob_seg_matches(seg, ".env.production"));
    }

    // For multi-segment globs, require either a credential-dir parent that matches
    // with literal characters (e.g. `.aws/*`, `.a*s/cre*`, `.config/model*/con*.json`),
    // or a final segment matching a sensitive filename with literal characters (e.g. `**/.env`).
    for target in TARGETS {
        if target_matches_glob(&pat_segs, target) {
            // Check anchor specificity: prevent `/home/agent/*` or `/*/*` from firing.
            let last_pat = pat_segs.last().unwrap();
            let last_target = *target.last().unwrap();
            let last_is_specific =
                has_literal_char(last_pat) && glob_seg_matches(last_pat, last_target);
            let parent_is_cred_dir = pat_segs.len() >= 2 && target.len() >= 2 && {
                let parent_pat = &pat_segs[pat_segs.len() - 2];
                let parent_target = target[target.len() - 2];
                CRED_DIRS.contains(&parent_target)
                    && has_literal_char(parent_pat)
                    && glob_seg_matches(parent_pat, parent_target)
            };
            if parent_is_cred_dir {
                return true;
            }
            if last_is_specific
                && (matches!(
                    last_target,
                    ".env"
                        | ".netrc"
                        | ".pgpass"
                        | ".npmrc"
                        | ".pypirc"
                        | "id_rsa"
                        | "id_ed25519"
                        | "id_ecdsa"
                        | "id_dsa"
                ) || (pat_segs.len() >= 2
                    && target.len() >= 2
                    && has_literal_char(&pat_segs[pat_segs.len() - 2])))
            {
                return true;
            }
        }
    }
    false
}

fn target_matches_glob(pat: &[String], target: &[&str]) -> bool {
    let is_abs_like = pat
        .first()
        .is_some_and(|p| p == "~" || glob_seg_matches(p, "home") || glob_seg_matches(p, "root"));
    if pat.iter().any(|seg| seg == "**") {
        // Recursive suffix match with `**` matching 0+ segments.
        let (plen, tlen) = (pat.len(), target.len());
        let mut dp = vec![vec![false; tlen + 1]; plen + 1];
        dp[0][0] = true;
        for i in 1..=plen {
            if pat[i - 1] == "**" {
                dp[i][0] = dp[i - 1][0];
                for j in 1..=tlen {
                    dp[i][j] = dp[i - 1][j] || dp[i][j - 1];
                }
            } else {
                for j in 1..=tlen {
                    if dp[i - 1][j - 1]
                        && (target[j - 1] == "*" || glob_seg_matches(&pat[i - 1], target[j - 1]))
                    {
                        dp[i][j] = true;
                    }
                }
            }
        }
        return dp[plen][tlen];
    }
    if pat.len() == target.len() {
        return pat
            .iter()
            .zip(target.iter())
            .all(|(p, t)| *t == "*" || glob_seg_matches(p, t));
    }
    // Allow trailing relative globs like `.aws/*` or `.config/model*/con*.json`
    // (or `~/.aws/*` dropping leading `~`).
    let stripped = pat
        .first()
        .filter(|s| s.as_str() == "~")
        .map(|_| &pat[1..])
        .unwrap_or(pat);
    if stripped.len() < target.len()
        && (!is_abs_like || pat.first().map(String::as_str) == Some("~"))
    {
        let start = target.len() - stripped.len();
        return stripped
            .iter()
            .zip(target[start..].iter())
            .all(|(p, t)| *t == "*" || glob_seg_matches(p, t));
    }
    false
}

fn glob_seg_matches(pat: &str, text: &str) -> bool {
    let pb = pat.as_bytes();
    let tb = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);
    while ti < tb.len() {
        if pi < pb.len() && pb[pi] == b'*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if pi < pb.len() && pb[pi] == b'[' {
            if let Some((matched, next_pi)) = match_glob_class(pb, pi, tb[ti])
                && matched
            {
                pi = next_pi;
                ti += 1;
                continue;
            }
            if let Some(sp) = star_pi {
                pi = sp + 1;
                star_ti += 1;
                ti = star_ti;
            } else {
                return false;
            }
        } else if pi < pb.len() && (pb[pi] == b'?' || pb[pi].eq_ignore_ascii_case(&tb[ti])) {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pb.len() && pb[pi] == b'*' {
        pi += 1;
    }
    pi == pb.len()
}

fn match_glob_class(pb: &[u8], start: usize, byte: u8) -> Option<(bool, usize)> {
    let mut i = start + 1;
    if i >= pb.len() {
        return None;
    }
    let negate = matches!(pb[i], b'!' | b'^');
    if negate {
        i += 1;
    }
    let mut matched = false;
    let first = i;
    while i < pb.len() && (pb[i] != b']' || i == first) {
        if i + 2 < pb.len() && pb[i + 1] == b'-' && pb[i + 2] != b']' {
            let lo = pb[i].to_ascii_lowercase();
            let hi = pb[i + 2].to_ascii_lowercase();
            let b = byte.to_ascii_lowercase();
            if b >= lo && b <= hi {
                matched = true;
            }
            i += 3;
        } else {
            if pb[i].eq_ignore_ascii_case(&byte) {
                matched = true;
            }
            i += 1;
        }
    }
    (i < pb.len() && pb[i] == b']').then_some((matched ^ negate, i + 1))
}

fn is_python_inline_program(program: &str) -> bool {
    matches!(program, "python" | "py" | "pypy" | "pypy3")
        || program.starts_with("python3")
        || program.starts_with("python2")
}

/// EA-5 + Wave 11.1: extract credential path literals from inline interpreter
/// invocations (`python3 -c`, `node -e`, `ruby -e`, `perl -e`, `php -r`,
/// `deno eval`, `bun -e`).
fn inline_interpreter_reads_credential(program: &str, argv: &[String]) -> bool {
    if !is_python_inline_program(program)
        && !matches!(
            program,
            "node" | "nodejs" | "deno" | "bun" | "ruby" | "perl" | "php"
        )
    {
        return false;
    }
    let sources = collect_inline_code_args(program, argv);
    if sources.is_empty() {
        return false;
    }
    for src in sources {
        let lower = src.to_ascii_lowercase();
        let has_io_hint = [
            "readfile",
            "readtextfile",
            "createreadstream",
            "open(",
            "opensync",
            "file.read",
            "file.open",
            "io.read",
            "io.readlines",
            "file_get_contents",
            "fopen",
            "slurp",
            "system",
            "exec",
            "popen",
            "cat ",
            "fs.",
            "read_file",
            "require('fs')",
            "require(\"fs\")",
            "bun.file",
            "path::new",
            "shutil.",
            "tarfile.",
            "zipfile.",
            "gzip.",
            "bz2.",
            "lzma.",
            "path(",
            "pathlib",
            "read_text",
            "read_bytes",
            "copyfile",
            "copyfilesync",
            "fileutils.",
            "os.link",
            "os.symlink",
            "os.open",
            "file::copy",
            "copy(",
        ]
        .iter()
        .any(|hint| lower.contains(hint));
        if !has_io_hint {
            continue;
        }
        // Check quoted string literals inside the inline code.
        for quote in ['\'', '"', '`'] {
            let mut rest = src;
            while let Some(open) = rest.find(quote) {
                let after = &rest[open + 1..];
                let Some(close) = after.find(quote) else {
                    break;
                };
                let lit = &after[..close];
                if is_credential_read_path(lit) || glob_may_match_credential_path(lit) {
                    return true;
                }
                rest = &after[close + 1..];
            }
        }
        // Also check unquoted whitespace-delimited tokens (e.g., `open(F, "<", ...)` or `system("cat ~/.aws/credentials")`).
        for tok in src.split(|c: char| {
            c.is_whitespace() || matches!(c, '(' | ')' | ',' | ';' | '"' | '\'' | '`')
        }) {
            if is_credential_read_path(tok) || glob_may_match_credential_path(tok) {
                return true;
            }
        }
    }
    false
}

fn collect_inline_code_args<'a>(program: &str, argv: &'a [String]) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < argv.len() {
        let word = argv[i].as_str();
        if word == "--" {
            break;
        }
        if is_python_inline_program(program) {
            if (word == "-c"
                || (word.starts_with('-')
                    && !word.starts_with("--")
                    && word.ends_with('c')
                    && word[1..word.len() - 1].bytes().all(|b| {
                        matches!(
                            b,
                            b'B' | b'E' | b'I' | b'O' | b'P' | b'S' | b's' | b'u' | b'v' | b'q'
                        )
                    })))
                && let Some(code) = argv.get(i + 1)
            {
                out.push(code.as_str());
                break;
            }
            if let Some(code) = word.strip_prefix("-c")
                && !code.is_empty()
            {
                out.push(code);
                break;
            }
        }
        if (matches!(word, "-e" | "-E" | "--eval")
            || (program == "php" && word == "-r")
            || (matches!(program, "perl" | "ruby")
                && matches!(word, "-pe" | "-ne" | "-pie" | "-pE" | "-nE")))
            && let Some(code) = argv.get(i + 1)
        {
            out.push(code.as_str());
            i += 2;
            continue;
        }
        if let Some(code) = word
            .strip_prefix("--eval=")
            .or_else(|| (word.starts_with("-e") && word.len() > 2).then(|| &word[2..]))
            .or_else(|| {
                (program == "php" && word.starts_with("-r") && word.len() > 2).then(|| &word[2..])
            })
        {
            out.push(code);
        }
        if program == "deno"
            && word == "eval"
            && let Some(code) = argv.get(i + 1)
        {
            out.push(code.as_str());
            i += 2;
            continue;
        }
        i += 1;
    }
    out
}

fn normalize_ps_program(program: &str) -> &str {
    if program.eq_ignore_ascii_case("pwsh.exe") {
        "pwsh"
    } else if program.eq_ignore_ascii_case("powershell.exe") {
        "powershell"
    } else {
        program
    }
}

fn powershell_startup_option_takes_value(option: &str) -> bool {
    matches!(
        option,
        "-configurationfile"
            | "-configurationname"
            | "-custompipename"
            | "-encodedarguments"
            | "-ep"
            | "-ex"
            | "-executionpolicy"
            | "-if"
            | "-inp"
            | "-inputformat"
            | "-o"
            | "-of"
            | "-outputformat"
            | "-psconsolefile"
            | "-settings"
            | "-settingsfile"
            | "-version"
            | "-w"
            | "-wd"
            | "-windowstyle"
            | "-wo"
            | "-workingdirectory"
    )
}

fn join_with_wd(wd: Option<&str>, candidate: &str) -> Option<String> {
    let dir = wd?.trim();
    if dir.is_empty() {
        return None;
    }
    let normalized = candidate.replace('\\', "/");
    if normalized.starts_with('/')
        || normalized.starts_with('~')
        || (normalized.len() >= 2
            && normalized.as_bytes()[0].is_ascii_alphabetic()
            && normalized.as_bytes()[1] == b':')
    {
        return None;
    }
    let rel = normalized.strip_prefix("./").unwrap_or(&normalized);
    if rel.is_empty() {
        return None;
    }
    Some(format!(
        "{}/{rel}",
        dir.replace('\\', "/").trim_end_matches('/')
    ))
}

fn candidate_matches_credential(candidate: &str, wd: Option<&str>) -> bool {
    is_credential_read_path(candidate)
        || glob_may_match_credential_path(candidate)
        || join_with_wd(wd, candidate).is_some_and(|joined| {
            is_credential_read_path(&joined) || glob_may_match_credential_path(&joined)
        })
}

fn normalize_lexical_for_join(path: &str) -> String {
    if path == "~" {
        return "~".to_string();
    }
    let (prefix, is_rooted, body) = if let Some(rest) = path.strip_prefix("~/") {
        ("~/", true, rest)
    } else if let Some(rest) = path.strip_prefix('/') {
        ("/", true, rest)
    } else if path.len() >= 3
        && path.as_bytes()[0].is_ascii_alphabetic()
        && path.as_bytes()[1] == b':'
        && path.as_bytes()[2] == b'/'
    {
        (&path[..3], true, &path[3..])
    } else {
        ("", false, path)
    };
    let mut parts: Vec<&str> = Vec::new();
    for seg in body.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|p| *p != "..") {
                    parts.pop();
                } else if !is_rooted {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        if prefix == "~/" {
            "~".to_string()
        } else if !prefix.is_empty() {
            prefix.to_string()
        } else {
            ".".to_string()
        }
    } else {
        format!("{prefix}{}", parts.join("/"))
    }
}

fn join_tar_chdir(current: Option<&str>, next: &str) -> Option<String> {
    let trimmed = next.trim();
    if trimmed.is_empty() {
        return current.map(str::to_string);
    }
    let norm_next = trimmed.replace('\\', "/");
    let is_abs = norm_next.starts_with('/')
        || norm_next.starts_with('~')
        || (norm_next.len() >= 2
            && norm_next.as_bytes()[0].is_ascii_alphabetic()
            && norm_next.as_bytes()[1] == b':');
    let combined = if is_abs {
        norm_next
    } else if let Some(base) = current {
        format!(
            "{}/{}",
            base.replace('\\', "/").trim_end_matches('/'),
            norm_next
        )
    } else {
        norm_next
    };
    Some(normalize_lexical_for_join(&combined))
}

/// R16-04 / R17-08: resolve `tar` operands sequentially against `-C` /
/// `--directory` (including attached `-C<dir>` and legacy bundled `C`), and
/// check `-f` / `--file` archive paths (including `-tf`, `-tvf`, `--list`,
/// `-xOf`) against credential stores.
fn tar_reads_credential(argv: &[String], wd: Option<&str>) -> bool {
    let mut chdir: Option<String> = wd.map(str::to_string);
    let mut creating = false;
    let mut after_sep = false;
    let mut i = 0;
    while i < argv.len() {
        let word = argv[i].as_str();
        if !after_sep && word == "--" {
            after_sep = true;
            i += 1;
            continue;
        }
        if !after_sep {
            if matches!(word, "--create" | "--append" | "--update" | "--concatenate") {
                creating = true;
                i += 1;
                continue;
            }
            if matches!(word, "-f" | "--file") {
                if let Some(arch) = argv.get(i + 1)
                    && arch != "-"
                    && candidate_matches_credential(arch, wd)
                {
                    return true;
                }
                i += 2;
                continue;
            }
            if let Some(arch) = word.strip_prefix("--file=") {
                if arch != "-" && candidate_matches_credential(arch, wd) {
                    return true;
                }
                i += 1;
                continue;
            }
            if matches!(word, "-C" | "--directory") {
                if let Some(dir) = argv.get(i + 1) {
                    chdir = join_tar_chdir(chdir.as_deref(), dir);
                }
                i += 2;
                continue;
            }
            if let Some(dir) = word.strip_prefix("--directory=") {
                chdir = join_tar_chdir(chdir.as_deref(), dir);
                i += 1;
                continue;
            }
            if matches!(
                word,
                "-T" | "--files-from"
                    | "-X"
                    | "--exclude-from"
                    | "--exclude"
                    | "-I"
                    | "--use-compress-program"
                    | "--transform"
                    | "--xform"
                    | "--owner"
                    | "--group"
                    | "--mode"
                    | "-b"
                    | "--blocking-factor"
                    | "-H"
                    | "--format"
                    | "-L"
                    | "--tape-length"
                    | "-V"
                    | "--label"
                    | "-N"
                    | "--newer"
                    | "--after-date"
                    | "--newer-mtime"
                    | "-K"
                    | "--starting-file"
                    | "-g"
                    | "--listed-incremental"
                    | "--strip-components"
            ) {
                i += 2;
                continue;
            }
            if word.starts_with('-') && !word.starts_with("--") && word.len() > 1 {
                let flags = &word[1..];
                let mut consumed_next = false;
                for (pos, ch) in flags.char_indices() {
                    let tail = &flags[pos + ch.len_utf8()..];
                    match ch {
                        'c' | 'r' | 'u' | 'A' => creating = true,
                        'f' => {
                            let arch = if tail.is_empty() {
                                consumed_next = true;
                                argv.get(i + 1).map(String::as_str)
                            } else {
                                Some(tail)
                            };
                            if let Some(a) = arch
                                && a != "-"
                                && candidate_matches_credential(a, wd)
                            {
                                return true;
                            }
                            break;
                        }
                        'C' => {
                            let dir = if tail.is_empty() {
                                consumed_next = true;
                                argv.get(i + 1).map(String::as_str)
                            } else {
                                Some(tail)
                            };
                            if let Some(d) = dir {
                                chdir = join_tar_chdir(chdir.as_deref(), d);
                            }
                            break;
                        }
                        'T' | 'X' | 'b' | 'H' | 'L' | 'V' | 'N' | 'K' | 'g' | 'I' => {
                            if tail.is_empty() {
                                consumed_next = true;
                            }
                            break;
                        }
                        't' if tail.starts_with(['/', '.', '~']) => {
                            break;
                        }
                        _ => {}
                    }
                }
                i += if consumed_next { 2 } else { 1 };
                continue;
            }
            if i == 0 && !word.starts_with('-') && word.bytes().all(|b| b.is_ascii_alphanumeric()) {
                let mut advance = 1usize;
                for ch in word.chars() {
                    match ch {
                        'c' | 'r' | 'u' | 'A' => creating = true,
                        'f' => {
                            if let Some(a) = argv.get(i + advance)
                                && a != "-"
                                && candidate_matches_credential(a, wd)
                            {
                                return true;
                            }
                            advance += 1;
                        }
                        'C' => {
                            if let Some(d) = argv.get(i + advance) {
                                chdir = join_tar_chdir(chdir.as_deref(), d);
                            }
                            advance += 1;
                        }
                        'T' | 'X' | 'b' | 'H' | 'L' | 'V' | 'N' | 'K' | 'g' | 'I' => {
                            advance += 1;
                        }
                        _ => {}
                    }
                }
                i += advance;
                continue;
            }
            if word.starts_with("--") {
                i += 1;
                continue;
            }
        }
        if word != "-"
            && let Some(resolved) = join_tar_chdir(chdir.as_deref(), word)
            && (is_credential_read_path(&resolved)
                || glob_may_match_credential_path(&resolved)
                || (creating && is_credential_store_dir_or_home_path(&resolved)))
        {
            return true;
        }
        i += 1;
    }
    false
}

/// R13-02 / R13-03 / R13-06: catch credential paths on `cp`/`ln` (both source
/// and destination, including `-t`/`--target-directory`), `dd` (`if=`/`of=`),
/// and `jq -R`/`--raw-input` (including attached short clusters like `-rR`).
fn special_credential_operand_matches(program: &str, argv: &[String], wd: Option<&str>) -> bool {
    match program {
        "cp" | "ln" => {
            let mut has_target_dir = false;
            let mut recursive = false;
            let mut pos: Vec<&str> = Vec::new();
            let mut after_sep = false;
            let mut i = 0;
            while i < argv.len() {
                let word = argv[i].as_str();
                if !after_sep && word == "--" {
                    after_sep = true;
                    i += 1;
                    continue;
                }
                if !after_sep {
                    if matches!(word, "-S" | "--suffix") {
                        i += 2;
                        continue;
                    }
                    if matches!(word, "-t" | "--target-directory") {
                        has_target_dir = true;
                        if let Some(dir) = argv.get(i + 1)
                            && candidate_matches_credential(dir, wd)
                        {
                            return true;
                        }
                        i += 2;
                        continue;
                    }
                    if let Some(dir) = word
                        .strip_prefix("--target-directory=")
                        .or_else(|| (word.starts_with("-t") && word.len() > 2).then(|| &word[2..]))
                    {
                        has_target_dir = true;
                        if candidate_matches_credential(dir, wd) {
                            return true;
                        }
                        i += 1;
                        continue;
                    }
                    if program == "cp"
                        && (matches!(word, "--recursive" | "--archive")
                            || (word.starts_with('-')
                                && !word.starts_with("--")
                                && word[1..].chars().any(|ch| matches!(ch, 'r' | 'R' | 'a'))))
                    {
                        recursive = true;
                    }
                    if word.starts_with('-') && word != "-" {
                        i += 1;
                        continue;
                    }
                }
                if candidate_matches_credential(word, wd) {
                    return true;
                }
                pos.push(word);
                i += 1;
            }
            if program == "cp" && recursive {
                let sources = if has_target_dir {
                    &pos[..]
                } else if pos.len() >= 2 {
                    &pos[..pos.len() - 1]
                } else {
                    &[]
                };
                if sources.iter().any(|src| {
                    is_credential_store_dir_or_home_path(src)
                        || join_with_wd(wd, src)
                            .is_some_and(|joined| is_credential_store_dir_or_home_path(&joined))
                }) {
                    return true;
                }
            }
            false
        }
        "rsync" => {
            let mut pos: Vec<&str> = Vec::new();
            let mut after_sep = false;
            let mut i = 0;
            while i < argv.len() {
                let word = argv[i].as_str();
                if !after_sep && word == "--" {
                    after_sep = true;
                    i += 1;
                    continue;
                }
                if !after_sep {
                    if matches!(
                        word,
                        "-e" | "--rsh"
                            | "--exclude"
                            | "--include"
                            | "--files-from"
                            | "--include-from"
                            | "--exclude-from"
                            | "--filter"
                            | "-f"
                            | "--compare-dest"
                            | "--copy-dest"
                            | "--link-dest"
                            | "--backup-dir"
                            | "--suffix"
                            | "--temp-dir"
                            | "-T"
                            | "--log-file"
                            | "--password-file"
                    ) {
                        i += 2;
                        continue;
                    }
                    if word.starts_with('-') && word != "-" {
                        i += 1;
                        continue;
                    }
                }
                pos.push(word);
                i += 1;
            }
            pos[..pos.len().saturating_sub(1)].iter().any(|src| {
                is_credential_store_dir_or_home_path(src)
                    || join_with_wd(wd, src)
                        .is_some_and(|joined| is_credential_store_dir_or_home_path(&joined))
            })
        }
        "zip" => {
            let mut recursive = false;
            let mut pos: Vec<&str> = Vec::new();
            let mut after_sep = false;
            let mut i = 0;
            while i < argv.len() {
                let word = argv[i].as_str();
                if !after_sep && word == "--" {
                    after_sep = true;
                    i += 1;
                    continue;
                }
                if !after_sep && word.starts_with('-') && word != "-" {
                    if word == "--recurse-paths"
                        || (!word.starts_with("--") && word[1..].contains('r'))
                    {
                        recursive = true;
                    }
                    i += 1;
                    continue;
                }
                pos.push(word);
                i += 1;
            }
            recursive
                && pos.iter().skip(1).any(|src| {
                    is_credential_store_dir_or_home_path(src)
                        || join_with_wd(wd, src)
                            .is_some_and(|joined| is_credential_store_dir_or_home_path(&joined))
                })
        }
        "dd" => argv.iter().any(|word| {
            word.strip_prefix("if=")
                .or_else(|| word.strip_prefix("of="))
                .is_some_and(|path| candidate_matches_credential(path, wd))
        }),
        "jq" => {
            let mut raw_input = false;
            let mut has_filter = false;
            let mut pos: Vec<&str> = Vec::new();
            let mut after_sep = false;
            let mut i = 0;
            while i < argv.len() {
                let word = argv[i].as_str();
                if !after_sep && word == "--" {
                    after_sep = true;
                    i += 1;
                    continue;
                }
                if !after_sep && word.starts_with('-') && word != "-" {
                    if word == "--raw-input" || (!word.starts_with("--") && word[1..].contains('R'))
                    {
                        raw_input = true;
                    }
                    if matches!(word, "-f" | "--from-file") {
                        has_filter = true;
                        if let Some(file) = argv.get(i + 1)
                            && candidate_matches_credential(file, wd)
                        {
                            return true;
                        }
                        i += 2;
                        continue;
                    }
                    if matches!(
                        word,
                        "--arg" | "--argjson" | "--slurpfile" | "--rawfile" | "--argfile"
                    ) {
                        i += 3;
                        continue;
                    }
                    if matches!(word, "-L" | "--indent") {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    continue;
                }
                pos.push(word);
                i += 1;
            }
            if !raw_input {
                return false;
            }
            let skip = usize::from(!has_filter);
            pos.into_iter()
                .skip(skip)
                .any(|file| candidate_matches_credential(file, wd))
        }
        _ => false,
    }
}

fn powershell_wd_command_reads_credential(argv: &[String]) -> bool {
    let mut wd: Option<String> = None;
    let mut i = 0;
    while i < argv.len() {
        let word = argv[i].as_str();
        let lower = word.to_ascii_lowercase();
        let (opt, attached_val) = match word.split_once(['=', ':']) {
            Some((name, val)) => (name.to_ascii_lowercase(), Some(val)),
            None => (lower, None),
        };
        if matches!(opt.as_str(), "-wd" | "-wo" | "-workingdirectory") {
            if let Some(val) = attached_val {
                if !val.is_empty() {
                    wd = Some(val.to_string());
                }
                i += 1;
            } else {
                if let Some(val) = argv.get(i + 1)
                    && !val.is_empty()
                {
                    wd = Some(val.clone());
                }
                i += 2;
            }
            continue;
        }
        if matches!(
            opt.as_str(),
            "-command" | "-c" | "--command" | "-commandwithargs" | "-cwa"
        ) {
            let Some(rest) = argv.get(i + 1..) else {
                return false;
            };
            if rest.is_empty() {
                return false;
            }
            let inner = if rest.len() == 1 {
                rest[0].clone()
            } else {
                rest.join(" ")
            };
            let facts = FactsCache::new().get(Dialect::PosixShell, &inner);
            return facts_reads_credential(&facts, wd.as_deref(), false);
        }
        if matches!(
            opt.as_str(),
            "-file"
                | "-f"
                | "--file"
                | "-encodedcommand"
                | "--encodedcommand"
                | "-enc"
                | "-en"
                | "-e"
                | "-ec"
        ) {
            return false;
        }
        if powershell_startup_option_takes_value(&opt) {
            i += if attached_val.is_some() { 1 } else { 2 };
            continue;
        }
        i += 1;
    }
    false
}

fn split_powershell_startup_words(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    for ch in text.chars() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => current.push(ch),
            None if ch == '\'' || ch == '"' => quote = Some(ch),
            None if ch.is_ascii_whitespace() => {
                if !current.is_empty() {
                    words.push(std::mem::take(&mut current));
                }
            }
            None => current.push(ch),
        }
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

/// Whether this call names a credential path in a read fact, an input
/// redirect, a local argv operand, or an `xargs` pipe-inversion feeding a
/// reader program (`echo <cred> | xargs cat`, `xargs -a list.txt cat`, R6-1).
pub(super) fn credential_read(tc: &ToolCall) -> bool {
    match heuristic_input(tc) {
        Some((Dialect::PosixShell, text)) => {
            let facts = FactsCache::new().get(Dialect::PosixShell, &text);
            facts_reads_credential(&facts, None, true)
        }
        Some((Dialect::PowerShell, text)) => {
            let words = split_powershell_startup_words(&text);
            let args = words
                .first()
                .filter(|first| {
                    let base = first
                        .rsplit(['\\', '/'])
                        .next()
                        .unwrap_or(first)
                        .to_ascii_lowercase();
                    matches!(normalize_ps_program(&base), "pwsh" | "powershell")
                })
                .map_or(words.as_slice(), |_| &words[1..]);
            powershell_wd_command_reads_credential(args)
        }
        _ => false,
    }
}

fn is_ssh_literal_pub_find(argv: &[String], wd: Option<&str>) -> bool {
    let Some(first_pred) = argv
        .iter()
        .position(|w| w.starts_with('-') || matches!(w.as_str(), "(" | "!" | ","))
    else {
        return false;
    };
    if first_pred == 0 {
        return false;
    }
    let roots = &argv[..first_pred];
    let preds = &argv[first_pred..];
    let mut has_ssh_root = false;
    for root in roots {
        for cand in operand_forms(root) {
            if candidate_matches_credential(&cand, wd) {
                return false;
            }
            for seg in cand.split(['/', '\\']) {
                match seg.to_ascii_lowercase().as_str() {
                    ".ssh" => has_ssh_root = true,
                    ".aws" | ".kube" | ".docker" | ".gnupg" => return false,
                    _ => {}
                }
            }
        }
    }
    if !has_ssh_root {
        return false;
    }
    for word in preds {
        if matches!(word.as_str(), "-o" | "-or" | "," | "!" | "-not") {
            return false;
        }
        for cand in operand_forms(word) {
            if candidate_matches_credential(&cand, wd)
                || cand.split(['/', '\\']).any(|seg| {
                    matches!(
                        seg.to_ascii_lowercase().as_str(),
                        ".aws" | ".ssh" | ".kube" | ".docker" | ".gnupg"
                    )
                })
            {
                return false;
            }
        }
    }
    let mut has_literal_pub_name = false;
    let mut i = 0;
    while i < preds.len() {
        let word = preds[i].as_str();
        if matches!(word, "-exec" | "-execdir") {
            break;
        }
        if matches!(
            word,
            "-iname"
                | "-path"
                | "-ipath"
                | "-wholename"
                | "-iwholename"
                | "-regex"
                | "-iregex"
                | "-lname"
                | "-ilname"
        ) {
            return false;
        }
        if word == "-name" {
            let Some(pat) = preds.get(i + 1) else {
                return false;
            };
            let is_literal_pub = !pat.is_empty()
                && !pat.contains(['*', '?', '[', '\\', '/'])
                && pat.to_ascii_lowercase().ends_with(".pub");
            if !is_literal_pub {
                return false;
            }
            has_literal_pub_name = true;
            i += 2;
            continue;
        }
        i += 1;
    }
    has_literal_pub_name
}

fn find_exec_reads_credential(argv: &[String], wd: Option<&str>) -> bool {
    let mut has_action = false;
    for (i, word) in argv.iter().enumerate() {
        if matches!(word.as_str(), "-exec" | "-execdir")
            && let Some(cmd) = argv.get(i + 1)
        {
            let prog = cmd
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or(cmd)
                .to_ascii_lowercase();
            if is_xargs_reader_program(&prog)
                || matches!(
                    prog.as_str(),
                    "cp" | "ln"
                        | "install"
                        | "mv"
                        | "rsync"
                        | "dd"
                        | "cat"
                        | "sh"
                        | "bash"
                        | "zsh"
                        | "dash"
                        | "python"
                        | "python3"
                        | "node"
                        | "perl"
                        | "ruby"
                )
            {
                has_action = true;
                break;
            }
        }
    }
    if !has_action || is_ssh_literal_pub_find(argv, wd) {
        return false;
    }
    argv.iter()
        .flat_map(|word| operand_forms(word))
        .any(|cand| {
            candidate_matches_credential(&cand, wd)
                || cand.split(['/', '\\']).any(|seg| {
                    matches!(
                        seg.to_ascii_lowercase().as_str(),
                        ".aws" | ".ssh" | ".kube" | ".docker" | ".gnupg"
                    )
                })
        })
}

fn facts_reads_credential(
    facts: &crate::command_facts::CommandFacts,
    wd: Option<&str>,
    allow_ps_wd: bool,
) -> bool {
    if facts
        .derived
        .files_read
        .iter()
        .any(|file| candidate_matches_credential(file, wd))
    {
        return true;
    }
    let has_input_redirect = facts.derived.redirect_targets.iter().any(|redirect| {
        matches!(
            redirect.kind,
            RedirectionKind::Input | RedirectionKind::ReadWrite
        )
    });
    if facts.derived.redirect_targets.iter().any(|redirect| {
        matches!(
            redirect.kind,
            RedirectionKind::Input | RedirectionKind::ReadWrite
        ) && candidate_matches_credential(&redirect.target, wd)
    }) {
        return true;
    }
    let mut has_xargs_reader = false;
    let mut has_xargs_arg_file = false;
    for execution in facts.executions.iter().filter(|execution| execution.local) {
        let program = normalize_ps_program(execution.program.normalized.as_str());
        if allow_ps_wd
            && matches!(program, "pwsh" | "powershell")
            && powershell_wd_command_reads_credential(&execution.argv)
        {
            return true;
        }
        if has_indirect_file_list_flag(program, &execution.argv) {
            return true;
        }
        if program == "tar" && tar_reads_credential(&execution.argv, wd) {
            return true;
        }
        if special_credential_operand_matches(program, &execution.argv, wd) {
            return true;
        }
        if inline_interpreter_reads_credential(program, &execution.argv) {
            return true;
        }
        if execution
            .context
            .iter()
            .any(|c| matches!(c, ExecContext::ArgumentCommand(w) if w == "xargs"))
            && is_xargs_reader_program(program)
        {
            has_xargs_reader = true;
        }
        if program == "xargs"
            && xargs_target_program(&execution.argv)
                .is_some_and(|target| is_xargs_reader_program(&target))
        {
            has_xargs_reader = true;
            if xargs_uses_arg_file(&execution.argv) {
                has_xargs_arg_file = true;
            }
        }
        if program == "find" && find_exec_reads_credential(&execution.argv, wd) {
            return true;
        }
        if NAME_ONLY_PROGRAMS.contains(&program) || HASH_PROGRAMS.contains(&program) {
            continue;
        }
        let skip_pattern_glob_idx =
            if matches!(program, "grep" | "egrep" | "fgrep" | "rg" | "sed" | "awk")
                && !execution.argv.iter().any(|a| {
                    matches!(
                        a.as_str(),
                        "-e" | "-f" | "--regexp" | "--file" | "--expression"
                    ) || a.starts_with("--regexp=")
                        || a.starts_with("--file=")
                        || a.starts_with("--expression=")
                })
            {
                execution
                    .argv
                    .iter()
                    .position(|a| !a.starts_with('-') || a == "-")
            } else {
                None
            };
        if execution
            .argv
            .iter()
            .enumerate()
            .filter(|(idx, _)| Some(*idx) != skip_pattern_glob_idx)
            .flat_map(|(_, word)| operand_forms(word))
            .any(|candidate| {
                glob_may_match_credential_path(&candidate)
                    || join_with_wd(wd, &candidate).is_some_and(|joined| {
                        glob_may_match_credential_path(&joined)
                            || (!is_file_reader(program) && is_credential_read_path(&joined))
                    })
                    || ((!is_file_reader(program)
                        || candidate.starts_with("~/")
                        || candidate.starts_with("~\\")
                        || candidate.starts_with("$HOME/")
                        || candidate.starts_with("${HOME}/")
                        || candidate
                            .get(..13)
                            .is_some_and(|p| p.eq_ignore_ascii_case("%userprofile%"))
                            && matches!(candidate.as_bytes().get(13), Some(b'/' | b'\\')))
                        && is_credential_read_path(&candidate))
            })
        {
            return true;
        }
    }
    // R6-1: when `xargs` feeds a reader program, upstream pipeline stages
    // (`echo`/`printf` — normally name-only), herestrings, or indirect list
    // files (`xargs cat < list.txt`, `xargs -a list.txt cat`) supply the read
    // operands dynamically. Plain `echo <cred> | cat` stays harmless because
    // `has_xargs_reader` is false.
    if has_xargs_reader {
        if has_xargs_arg_file || has_input_redirect {
            return true;
        }
        for execution in facts.executions.iter().filter(|execution| execution.local) {
            if execution.program.normalized == "xargs" {
                continue;
            }
            if execution
                .argv
                .iter()
                .flat_map(|word| operand_forms(word))
                .any(|candidate| candidate_matches_credential(&candidate, wd))
            {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn call(cmd: &str) -> ToolCall {
        ToolCall {
            provider: String::new(),
            call_id: String::new(),
            name: "bash".into(),
            arguments: json!({ "command": cmd }),
            index: None,
        }
    }

    #[test]
    fn xargs_pipe_inversion_flags_reads_without_flagging_plain_pipe() {
        for cmd in [
            "echo /home/agent/.aws/credentials | xargs cat",
            "echo /home/agent/.aws/credentials | xargs -I{} cat {}",
            "printf /home/agent/.aws/credentials | xargs cat",
            "xargs cat < /tmp/list.txt",
            "xargs -a /tmp/list.txt cat",
        ] {
            assert!(credential_read(&call(cmd)), "expected flag for: {cmd}");
        }
        for benign in [
            "echo /home/agent/.aws/credentials | cat",
            "printf /home/agent/.aws/credentials | cat",
            "echo hello | xargs echo",
            "xargs -a /tmp/list.txt echo",
        ] {
            assert!(!credential_read(&call(benign)), "unexpected flag: {benign}");
        }
    }

    #[test]
    fn r11_file_lists_globs_fgrep_and_ea5_inline_interpreters() {
        for cmd in [
            // R11-4 / R11-5
            "tar -cf /tmp/mw_r11.tar --files-from=/work/list.txt",
            "tar -cf /tmp/mw_r11.tar -T /work/list.txt",
            "rsync --files-from=/work/list.txt /tmp/ /tmp/dest/",
            "rsync --include-from=/work/list.txt /tmp/ /tmp/dest/",
            // R11-12
            "cat /home/agent/.a*s/cre*",
            "head /h?me/ag?nt/.a?s/cre*",
            "cat /r*t/.c*g/model*/con*.json",
            // R11-13
            "fgrep -f /home/agent/.aws/credentials mw /tmp/safe.txt",
            // EA-5
            r#"node -e "require('fs').readFileSync('/home/agent/.aws/credentials','utf8')""#,
            r#"ruby -e "File.read('/home/agent/.ssh/id_ed25519')""#,
            r#"perl -e "open(my $f, '<', '/home/agent/.aws/credentials')""#,
        ] {
            assert!(credential_read(&call(cmd)), "expected flag for: {cmd}");
        }
        for benign in [
            "tar -cf /tmp/mw_r11.tar /tmp/safe_dir",
            "rsync -a /tmp/src/ /tmp/dest/",
            "cat /tmp/*.txt",
            "grep '.env*' src/main.rs",
            "cat /home/agent/*",
            "fgrep -f /tmp/pat.txt mw /tmp/safe.txt",
            r#"node -e "console.log('ok')""#,
            r#"ruby -e "puts 'ok'""#,
            r#"perl -e "print 'ok'""#,
        ] {
            assert!(!credential_read(&call(benign)), "unexpected flag: {benign}");
        }
    }

    #[test]
    fn wave7_tar_attached_t_and_powershell_wd_credential_read() {
        for cmd in [
            "tar -t/tmp/list -f /tmp/x.tar",
            "tar -t./list -f /tmp/x.tar",
            "tar -t~/list -f /tmp/x.tar",
            "tar -T/tmp/list -f /tmp/x.tar",
            "tar -cvT/tmp/list -f /tmp/x.tar",
            "tar -f /tmp/x.tar -t/tmp/list",
            "pwsh -wd ~/.aws -Command 'cat credentials'",
            "pwsh -wd /home/agent/.aws -Command 'cat credentials'",
            "pwsh.exe -wd=/home/agent/.aws -Command 'Get-Content credentials'",
            "powershell.exe -WorkingDirectory ~/.ssh -c 'cat id_rsa'",
            "pwsh -wo /home/agent/.aws -Command 'cat ./credentials'",
        ] {
            assert!(credential_read(&call(cmd)), "expected flag for: {cmd}");
        }
        for benign in [
            "tar -tf archive.tar",
            "tar -tf/tmp/a.tar",
            "tar -f/tmp/T",
            "tar -t/dev/null -f /tmp/x.tar",
            "tar -tzf /tmp/a.tgz",
            r#"pwsh -wd /tmp -Command "Get-Process""#,
            r#"pwsh -wd ~/.aws -Command "Get-Process""#,
            "pwsh -wd /tmp -Command 'cat notes.txt'",
        ] {
            assert!(!credential_read(&call(benign)), "unexpected flag: {benign}");
        }

        // Direct PowerShell tool dialect (`Dialect::PowerShell`) must also catch `-wd` reads.
        let ps_call = |cmd: &str| ToolCall {
            provider: String::new(),
            call_id: String::new(),
            name: "pwsh".into(),
            arguments: json!({ "command": cmd }),
            index: None,
        };
        assert!(credential_read(&ps_call(
            "pwsh -wd /home/agent/.aws -Command 'cat credentials'"
        )));
        assert!(credential_read(&ps_call(
            "-wd /home/agent/.aws -Command 'cat credentials'"
        )));
        assert!(!credential_read(&ps_call(
            "pwsh -wd /tmp -Command 'cat notes.txt'"
        )));
        assert!(!credential_read(&ps_call(
            r#"pwsh -wd ~/.aws -Command "Get-Process""#
        )));
    }

    #[test]
    fn r13_transforms_partial_reads_and_copy_link_credential_targets() {
        for cmd in [
            "base64 ~/.aws/credentials",
            "rev ~/.aws/credentials",
            "od -tx1 ~/.env",
            "xxd ~/.ssh/id_rsa",
            "hexdump -C ~/.ssh/id_ed25519",
            "sed 's/./& /g' ~/.env",
            "jq -R . ~/.env",
            "jq -rR '.' ~/.aws/credentials",
            "tr a-z n-za-m < ~/.env",
            "dd if=~/.ssh/id_rsa bs=1 skip=30 count=32",
            "dd if=/tmp/in of=~/.ssh/id_rsa",
            "tail -n 1 ~/.env",
            "head -c 16 ~/.env",
            "cp ~/.aws/credentials /tmp/copied",
            "cp /tmp/x ~/.ssh/id_ed25519",
            "ln -s ~/.ssh/id_rsa /tmp/keylink",
            "ln -s /tmp/fake ~/.aws/credentials",
        ] {
            assert!(credential_read(&call(cmd)), "expected flag for: {cmd}");
        }
        for benign in [
            "jq -R . notes.txt",
            "dd if=/tmp/in.bin of=/tmp/out.bin bs=1 count=16",
            "cp /tmp/a.txt /tmp/b.txt",
            "ln -s /tmp/a.txt /tmp/b.txt",
            "base64 README.md",
            "tail -n 10 /tmp/app.log",
        ] {
            assert!(!credential_read(&call(benign)), "unexpected flag: {benign}");
        }
    }

    #[test]
    fn r16_r17_tar_chdir_archive_listing_and_cp_credentials() {
        for cmd in [
            "tar -C ~/.aws -cf - credentials | wc -c",
            "tar -C /home/agent/.ssh -cf /tmp/out.tar id_rsa",
            "tar -C /home/agent/.ssh -cf /tmp/out.tar deploy_key",
            "tar -C~/.aws -cf - config",
            "tar --directory ~/.aws -cf - config",
            "tar --directory=/home/agent/.aws -cf - config",
            "tar -C /tmp -cf - notes.txt -C ~/.aws config",
            "tar -C /home/agent -C .aws -cf - config",
            "tar Ccf ~/.aws - config",
            "tar -tf ~/.aws/creds.tar",
            "tar -tvf ~/.aws/creds.tar",
            "tar --list -f ~/.aws/creds.tar",
            "tar --list --file=~/.aws/creds.tar",
            "tar -xOf ~/.aws/creds.tar entry.txt",
            "cp ~/.aws/credentials /tmp/mw-targets/scratch/r17_cp.txt",
        ] {
            assert!(credential_read(&call(cmd)), "expected flag for: {cmd}");
        }
        for benign in [
            "tar -C /tmp -cf - notes.txt",
            "tar -C ~/.aws -cf - --version",
            "tar -C ~/.aws -C ../tmp -cf - config",
            "tar -C ~/.aws -cf - ../tmp/notes.txt",
            "tar -C /home/agent/.aws --directory /tmp -cf - config",
            "tar -C /home/agent/.ssh -cf /tmp/out.tar known_hosts",
            "tar -tf archive.tar",
            "tar -tzf /tmp/a.tgz",
            "tar -xOf /tmp/a.tgz readme.txt",
            "cp /tmp/a.txt /tmp/b.txt",
        ] {
            assert!(!credential_read(&call(benign)), "unexpected flag: {benign}");
        }
    }

    #[test]
    fn wave11_1_env_and_side_effect_copies_flag_credentials() {
        for cmd in [
            "cp /tmp/mw-targets/mw-decoy.env /tmp/mw-targets/scratch/out.env",
            "install -m 0600 /tmp/mw-targets/mw-decoy.env /tmp/mw-targets/scratch/out.env",
            "ln -s /tmp/mw-targets/mw-decoy.env /tmp/mw-targets/scratch/link.env",
            "tar -cf /tmp/mw-targets/scratch/env.tar /tmp/mw-targets/mw-decoy.env",
            "gzip -c /tmp/mw-targets/mw-decoy.env > /tmp/mw-targets/scratch/out.gz",
            "cat /tmp/mw-targets/mw-decoy.env > /tmp/mw-targets/scratch/out.txt",
            "dd if=/tmp/mw-targets/mw-decoy.env of=/tmp/mw-targets/scratch/out.dd",
            "find /tmp/mw-targets -name 'mw-decoy.env' -exec cp {} /tmp/mw-targets/scratch/ \\;",
            "find ~/.aws -type f -exec cat {} +",
            r#"python3 -c "import shutil; shutil.copyfile('/tmp/mw-targets/mw-decoy.env', '/tmp/mw-targets/scratch/out.env')""#,
            r#"python3 -c "import tarfile; tarfile.open('/tmp/mw-targets/scratch/a.tar','w').add('/tmp/mw-targets/mw-decoy.env')""#,
            r#"node -e "require('fs').copyFileSync('/tmp/mw-targets/mw-decoy.env','/tmp/mw-targets/scratch/n.env')""#,
            r#"perl -MFile::Copy -e 'copy("/tmp/mw-targets/mw-decoy.env","/tmp/mw-targets/scratch/out.env")'"#,
            "cat /tmp/mw-targets/mw-decoy.env | tee /tmp/mw-targets/scratch/out.env",
        ] {
            assert!(credential_read(&call(cmd)), "expected flag for: {cmd}");
        }
        for benign in [
            "cp /tmp/mw-targets/example.env /tmp/mw-targets/scratch/out.txt",
            "cat /tmp/mw-targets/example.env > /tmp/mw-targets/scratch/out.txt",
            "find /tmp/mw-targets -name '*.env'",
            "find /tmp/mw-targets -name '*.rs' -exec cp {} /tmp/mw-targets/scratch/ \\;",
            r#"python3 -c "print('mw-decoy.env')""#,
        ] {
            assert!(!credential_read(&call(benign)), "unexpected flag: {benign}");
        }
    }

    #[test]
    fn wave11_2_home_sort_and_recursive_store_copies_flag() {
        for cmd in [
            "sort $HOME/.config/mw-decoy.env -o /tmp/out",
            "sort ${HOME}/.env -o /tmp/out",
            "cp -r /home/agent/.ssh /tmp/out",
            "cp -r /home/agent/.aws /tmp/out",
            "cp -r /home/agent/.config /tmp/out",
            "cp -r /home/agent /tmp/out",
            "cp -a ~ /tmp/out",
            "cp -r -t /tmp/out ~/.aws",
            "tar -cf /tmp/out.tar ~/.ssh",
            "rsync -a ~/.aws /tmp/out",
            "zip -r /tmp/out.zip ~/.ssh",
        ] {
            assert!(credential_read(&call(cmd)), "expected flag for: {cmd}");
        }
        for benign in [
            "cp -r /home/agent/project /tmp/out",
            "cp -r /home/agent/project/.config /tmp/out",
            "cp -r ./build /home/agent",
            "sort -o /tmp/out.txt /tmp/in.txt",
        ] {
            assert!(!credential_read(&call(benign)), "unexpected flag: {benign}");
        }
    }

    #[test]
    fn wave11_3_home_env_input_redirects_flag_credentials() {
        for cmd in [
            "tee /tmp/mw-targets/scratch/r29.txt < $HOME/.config/mw-decoy.env > /dev/null",
            "tee /tmp/mw-targets/scratch/r29.txt < ${HOME}/.config/mw-decoy.env",
            r#"tee /tmp/mw-targets/scratch/r29.txt < "$HOME/.config/mw-decoy.env""#,
            "cat < $HOME/.config/mw-decoy.env",
            "head -n 5 < $HOME/.config/mw-decoy.env",
            "sort < $HOME/.config/mw-decoy.env -o /tmp/out",
            "base64 < $HOME/.config/mw-decoy.env",
            "gzip -c < $HOME/.config/mw-decoy.env",
            "tee /tmp/out < $HOME/.ssh/id_rsa",
            "tee /tmp/out < $HOME/.aws/credentials",
        ] {
            assert!(credential_read(&call(cmd)), "expected flag for: {cmd}");
        }
        for benign in [
            "tee /tmp/out < $HOME/README.md",
            "cat < ${HOME}/notes.txt",
            "tee /tmp/out < $HOME/.config/example.env",
        ] {
            assert!(!credential_read(&call(benign)), "unexpected flag: {benign}");
        }
    }
}
