//! What a shell command writes, moves or deletes, read from its command
//! facts. One definition shared by the `agent_transcript_write` rule and the
//! judge's session file provenance (plan `session-stop-and-owner-review`,
//! P1), so the two never disagree about what counts as a write.
//!
//! Words come as the facts give them: quotes removed, expansions verbatim.
//! Callers decide which of them are exact paths.

use crate::command_ast::RedirectionKind;
use crate::command_facts::{CommandFacts, Execution};

/// How a command affects a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileEffect {
    /// `>`, `>|`, `&>`, `<>` or `>&file`: creates or replaces the file.
    Overwrite,
    /// `>>` or `&>>`.
    Append,
    /// A `tee` operand; `-a` appends.
    Tee {
        append: bool,
    },
    Truncate,
    /// `sed -i`, `perl -i`.
    EditInPlace,
    /// `dd of=`.
    DdOutput,
    /// A `cp`, `install`, `rsync` or `ln` destination, made from `source`.
    CopiedFrom {
        source: String,
    },
    /// An `mv` destination, made from `source`.
    MovedFrom {
        source: String,
    },
    /// An `mv` source, which no longer exists afterwards.
    MovedAway,
    /// `rm`, `unlink`, `shred` or `rmdir`.
    Delete,
    MakeDirectory,
    /// `touch`: creates an empty file when it does not exist.
    Touch,
}

/// One file a command affects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEffectTarget {
    /// The word naming the file. A copy or move into a named directory
    /// (`-t DIR`, or a destination word ending in `/`) names the directory
    /// joined with the source's last component.
    pub path: String,
    pub effect: FileEffect,
    /// For a copy or move whose destination word does not say whether it is a
    /// directory: that word, so a caller can test it as one.
    pub destination: Option<String>,
}

/// Return targets of `rm` commands carrying a recursive flag (`-r`, `-R`,
/// `--recursive`, or combined short flags like `-rf`). Additive helper so
/// [`FileEffect`] stays backwards-compatible for sibling crates.
pub fn rm_recursive_delete_targets(facts: &CommandFacts) -> Vec<String> {
    let mut out = Vec::new();
    for execution in facts.executions.iter().filter(|execution| execution.local) {
        if execution.program.normalized != "rm" {
            continue;
        }
        let argv = &execution.argv;
        let is_recursive = short_flag(argv, 'r')
            || short_flag(argv, 'R')
            || argv.iter().any(|word| word == "--recursive");
        if !is_recursive {
            continue;
        }
        for target in operands(argv, &[]) {
            if !target.trim().is_empty() {
                out.push(target.to_string());
            }
        }
    }
    out
}

/// The files `facts` say the command affects: write redirections, then each
/// local execution's own argv, in order.
pub fn file_effects(facts: &CommandFacts) -> Vec<FileEffectTarget> {
    let mut targets: Vec<FileEffectTarget> = facts
        .derived
        .redirect_targets
        .iter()
        .filter_map(|redirect| {
            redirect_effect(redirect.kind, &redirect.target).map(|effect| FileEffectTarget {
                path: redirect.target.clone(),
                effect,
                destination: None,
            })
        })
        .collect();
    let mut effective_cwd: Option<String> = None;
    let mut dir_stack: Vec<Option<String>> = Vec::new();
    for execution in facts.executions.iter().filter(|execution| execution.local) {
        let prog = execution.program.normalized.as_str();
        if prog == "pushd" {
            let next_dir = execution
                .argv
                .iter()
                .find(|a| !a.starts_with('-') && !a.starts_with('+'))
                .and_then(|raw| {
                    if raw.starts_with('/') {
                        Some(raw.clone())
                    } else {
                        effective_cwd.as_deref().map(|base| {
                            format!(
                                "{}/{}",
                                base.trim_end_matches('/'),
                                raw.trim_start_matches("./")
                            )
                        })
                    }
                });
            dir_stack.push(effective_cwd.clone());
            effective_cwd = next_dir;
            continue;
        }
        if prog == "popd" {
            effective_cwd = dir_stack.pop().flatten();
            continue;
        }
        if prog == "cd" {
            let next_dir = execution
                .argv
                .iter()
                .find(|a| a.as_str() != "--")
                .and_then(|raw| {
                    if raw.starts_with('/') {
                        Some(raw.clone())
                    } else {
                        effective_cwd.as_deref().map(|base| {
                            format!(
                                "{}/{}",
                                base.trim_end_matches('/'),
                                raw.trim_start_matches("./")
                            )
                        })
                    }
                });
            effective_cwd = next_dir;
            continue;
        }
        let wrapper_dir = wrapper_dir_for_execution(execution, &facts.executions);
        if matches!(
            &execution.cd_base,
            crate::command_facts::CdBase::Proved(_)
                | crate::command_facts::CdBase::Assumed(_)
                | crate::command_facts::CdBase::AssumedAfterChanges(_)
        ) && wrapper_dir.is_none()
        {
            match &execution.cd_base {
                crate::command_facts::CdBase::Proved(cwd)
                | crate::command_facts::CdBase::Assumed(cwd)
                | crate::command_facts::CdBase::AssumedAfterChanges(cwd) => {
                    effective_cwd = Some(cwd.clone());
                }
                _ => {}
            }
        }
        if prog == "cpio" && matches!(execution.cd_base, crate::command_facts::CdBase::Unknown) {
            let fallback = wrapper_dir.clone().or_else(|| effective_cwd.clone());
            if let Some(dir) = fallback {
                let synthetic = crate::command_facts::CdBase::AssumedAfterChanges(dir);
                targets.extend(cpio_effects(&execution.argv, &synthetic));
                continue;
            }
        }
        let mut exec_targets = execution_effects(execution);
        // Propagate an explicit wrapper working directory (e.g. `bwrap --chdir`,
        // `env -C`, `sudo -D`, `nsenter -w`, `proot -w`, `nsjail -D`) into any
        // relative path target emitted by the wrapped execution (d01_bwrap).
        if let Some(dir) = wrapper_dir.as_deref() {
            for target in &mut exec_targets {
                if !target.path.is_empty()
                    && !target.path.starts_with('/')
                    && !target.path.starts_with('~')
                    && !target.path.starts_with('$')
                    && !target.path.contains("://")
                {
                    let rel = target.path.trim_start_matches("./");
                    target.path = format!("{}/{rel}", dir.trim_end_matches('/'));
                }
                if let Some(dest) = &mut target.destination
                    && !dest.is_empty()
                    && !dest.starts_with('/')
                    && !dest.starts_with('~')
                    && !dest.starts_with('$')
                    && !dest.contains("://")
                {
                    let rel = dest.trim_start_matches("./");
                    *dest = format!("{}/{rel}", dir.trim_end_matches('/'));
                }
            }
        }
        targets.extend(exec_targets);
    }
    // Propagate `pushd <abs-dir>` working directory to relative redirection
    // targets when the command leaves a `pushd` directory active (a07_pushd_write).
    if !dir_stack.is_empty()
        && let Some(dir) = effective_cwd.as_deref()
        && dir.starts_with('/')
    {
        let base = dir.trim_end_matches('/');
        let mut resolved_redirects = Vec::new();
        for redirect in &facts.derived.redirect_targets {
            if let Some(effect) = redirect_effect(redirect.kind, &redirect.target)
                && !redirect.target.is_empty()
                && !redirect.target.starts_with('/')
                && !redirect.target.starts_with('~')
                && !redirect.target.starts_with('$')
                && !redirect.target.contains("://")
                && !matches!(redirect.target.as_str(), "-")
            {
                let path = format!("{base}/{}", redirect.target.trim_start_matches("./"));
                if !targets.iter().any(|t| t.path == path && t.effect == effect) {
                    resolved_redirects.push(FileEffectTarget {
                        path,
                        effect,
                        destination: None,
                    });
                }
            }
        }
        targets.extend(resolved_redirects);
    }
    targets
}

/// Extract an explicit absolute working/root directory set by an enclosing
/// wrapper hop (`env -C`, `sudo -D`/`--chdir`/`-R`/`--chroot`,
/// `nsenter -w`/`--wd`/`-r`/`--root`, `systemd-run --working-directory`,
/// `chroot`, `bwrap --chdir`) for `execution`.
fn wrapper_dir_for_execution(
    execution: &Execution,
    all_executions: &[Execution],
) -> Option<String> {
    let mut found: Option<String> = None;
    for hop in &execution.via {
        let Some(span) = hop.span else {
            continue;
        };
        let Some(wrapper_exec) = all_executions
            .iter()
            .find(|cand| cand.local && cand.program.span == Some(span))
        else {
            continue;
        };
        if let Some(dir) = explicit_dir_from_wrapper_argv(&hop.wrapper, &wrapper_exec.argv) {
            found = Some(dir);
        }
    }
    found
}

fn explicit_dir_from_wrapper_argv(wrapper: &str, argv: &[String]) -> Option<String> {
    let valid_abs = |d: &str| d.starts_with('/') && !d.contains(['\0', '$', '`']);
    let mut i = 0;
    while i < argv.len() {
        let word = argv[i].as_str();
        if word == "--" {
            break;
        }
        match wrapper {
            "chroot" => {
                if word == "--userspec" || word == "--groups" {
                    i += 2;
                    continue;
                }
                if word.starts_with('-') {
                    i += 1;
                    continue;
                }
                return valid_abs(word).then(|| word.to_string());
            }
            "env" => {
                if matches!(word, "-C" | "--chdir") {
                    let dir = argv.get(i + 1)?;
                    return valid_abs(dir).then(|| dir.clone());
                }
                if let Some(dir) = word.strip_prefix("--chdir=") {
                    return valid_abs(dir).then(|| dir.to_string());
                }
                if let Some(dir) = word.strip_prefix("-C")
                    && !dir.is_empty()
                {
                    return valid_abs(dir).then(|| dir.to_string());
                }
                if matches!(
                    word,
                    "-u" | "--unset" | "-a" | "--argv0" | "-S" | "--split-string"
                ) {
                    i += 2;
                    continue;
                }
                if !word.starts_with('-') {
                    break;
                }
            }
            "sudo" => {
                if matches!(word, "-D" | "--chdir" | "-R" | "--chroot") {
                    let dir = argv.get(i + 1)?;
                    return valid_abs(dir).then(|| dir.clone());
                }
                if let Some(dir) = word
                    .strip_prefix("--chdir=")
                    .or_else(|| word.strip_prefix("--chroot="))
                {
                    return valid_abs(dir).then(|| dir.to_string());
                }
                if matches!(
                    word,
                    "-u" | "--user"
                        | "-g"
                        | "--group"
                        | "-h"
                        | "--host"
                        | "-p"
                        | "--prompt"
                        | "-T"
                        | "--command-timeout"
                ) {
                    i += 2;
                    continue;
                }
                if !word.starts_with('-') {
                    break;
                }
            }
            "nsenter" => {
                if matches!(word, "-w" | "--wd") {
                    let dir = argv.get(i + 1)?;
                    return valid_abs(dir).then(|| dir.clone());
                }
                if let Some(dir) = word
                    .strip_prefix("--wd=")
                    .or_else(|| word.strip_prefix("--root="))
                {
                    return valid_abs(dir).then(|| dir.to_string());
                }
                if let Some(dir) = word.strip_prefix("-r").or_else(|| word.strip_prefix("-w"))
                    && !dir.is_empty()
                {
                    return valid_abs(dir).then(|| dir.to_string());
                }
                if matches!(
                    word,
                    "-t" | "--target" | "-S" | "--setuid" | "-G" | "--setgid"
                ) {
                    i += 2;
                    continue;
                }
                if !word.starts_with('-') {
                    break;
                }
            }
            "systemd-run" => {
                if word == "--working-directory" {
                    let dir = argv.get(i + 1)?;
                    return valid_abs(dir).then(|| dir.clone());
                }
                if let Some(dir) = word.strip_prefix("--working-directory=") {
                    return valid_abs(dir).then(|| dir.to_string());
                }
                if matches!(
                    word,
                    "-u" | "--unit"
                        | "-p"
                        | "--property"
                        | "-E"
                        | "--setenv"
                        | "--uid"
                        | "--gid"
                        | "--description"
                        | "--slice"
                ) {
                    i += 2;
                    continue;
                }
                if !word.starts_with('-') {
                    break;
                }
            }
            "bwrap" => {
                if word == "--chdir" {
                    let dir = argv.get(i + 1)?;
                    return valid_abs(dir).then(|| dir.clone());
                }
                if let Some(dir) = word.strip_prefix("--chdir=") {
                    return valid_abs(dir).then(|| dir.to_string());
                }
                if matches!(
                    word,
                    "--bind"
                        | "--bind-try"
                        | "--dev-bind"
                        | "--dev-bind-try"
                        | "--ro-bind"
                        | "--ro-bind-try"
                        | "--symlink"
                        | "--setenv"
                        | "--file"
                        | "--bind-data"
                        | "--ro-bind-data"
                        | "--chmod"
                ) {
                    i += 3;
                    continue;
                }
                if !word.starts_with('-') {
                    break;
                }
            }
            "proot" => {
                if matches!(word, "-w" | "--cwd" | "--pwd") {
                    let dir = argv.get(i + 1)?;
                    return valid_abs(dir).then(|| dir.clone());
                }
                if let Some(dir) = word
                    .strip_prefix("--cwd=")
                    .or_else(|| word.strip_prefix("--pwd="))
                {
                    return valid_abs(dir).then(|| dir.to_string());
                }
                if let Some(dir) = word.strip_prefix("-w")
                    && !dir.is_empty()
                {
                    return valid_abs(dir).then(|| dir.to_string());
                }
                if matches!(
                    word,
                    "-r" | "--rootfs" | "-b" | "--bind" | "-q" | "--qemu" | "-i" | "--change-id"
                ) {
                    i += 2;
                    continue;
                }
                if !word.starts_with('-') {
                    break;
                }
            }
            "nsjail" => {
                if matches!(word, "-D" | "--cwd") {
                    let dir = argv.get(i + 1)?;
                    return valid_abs(dir).then(|| dir.clone());
                }
                if let Some(dir) = word.strip_prefix("--cwd=") {
                    return valid_abs(dir).then(|| dir.to_string());
                }
                if let Some(dir) = word.strip_prefix("-D")
                    && !dir.is_empty()
                {
                    return valid_abs(dir).then(|| dir.to_string());
                }
                if matches!(
                    word,
                    "-c" | "--config"
                        | "-M"
                        | "--mode"
                        | "-H"
                        | "--hostname"
                        | "-p"
                        | "--port"
                        | "-u"
                        | "--user"
                        | "-g"
                        | "--group"
                        | "-E"
                        | "--env"
                        | "-R"
                        | "--bindmount_ro"
                        | "-B"
                        | "--bindmount"
                        | "-T"
                        | "--tmpfsmount"
                        | "-m"
                        | "--mount"
                        | "-l"
                        | "--log"
                        | "-C"
                        | "--chroot"
                ) {
                    i += 2;
                    continue;
                }
                if !word.starts_with('-') {
                    break;
                }
            }
            _ => return None,
        }
        i += 1;
    }
    None
}

/// The effect of a redirection on its target. `>&2` duplicates a descriptor
/// and affects no file.
pub fn redirect_effect(kind: RedirectionKind, target: &str) -> Option<FileEffect> {
    match kind {
        RedirectionKind::Output
        | RedirectionKind::Clobber
        | RedirectionKind::ReadWrite
        | RedirectionKind::CombinedOutput => Some(FileEffect::Overwrite),
        RedirectionKind::Append | RedirectionKind::CombinedAppend => Some(FileEffect::Append),
        RedirectionKind::DuplicateOutput
            if !(target == "-" || target.bytes().all(|byte| byte.is_ascii_digit())) =>
        {
            Some(FileEffect::Overwrite)
        }
        _ => None,
    }
}

/// One execution's effects on files, from its own argv.
pub fn execution_effects(execution: &Execution) -> Vec<FileEffectTarget> {
    // judge-oms-path-var-effects (review #24328): an operand resolved through
    // a leading literal path assignment is read as its literal spelling.
    let resolved: Vec<String>;
    let argv = if execution.argv_resolved.is_empty() {
        &execution.argv
    } else {
        resolved = execution
            .argv
            .iter()
            .enumerate()
            .map(|(index, word)| {
                execution
                    .argv_resolved
                    .get(index)
                    .cloned()
                    .flatten()
                    .unwrap_or_else(|| word.clone())
            })
            .collect();
        &resolved
    };
    let each = |words: Vec<&str>, effect: FileEffect| -> Vec<FileEffectTarget> {
        words
            .into_iter()
            .map(|path| FileEffectTarget {
                path: path.to_string(),
                effect: effect.clone(),
                destination: None,
            })
            .collect()
    };
    match execution.program.normalized.as_str() {
        "tee" => {
            let append = short_flag(argv, 'a') || argv.iter().any(|word| word == "--append");
            each(operands(argv, &[]), FileEffect::Tee { append })
        }
        "sponge" => {
            let append = short_flag(argv, 'a');
            let effect = if append {
                FileEffect::Tee { append: true }
            } else {
                FileEffect::Overwrite
            };
            each(operands(argv, &[]), effect)
        }
        "pee" => pee_effects(argv),
        "sort" => sort_output_effects(argv),
        "truncate" => each(
            operands(argv, &["-s", "--size", "-r", "--reference"]),
            FileEffect::Truncate,
        ),
        "rm" | "unlink" | "shred" | "rmdir" => each(operands(argv, &[]), FileEffect::Delete),
        // `find -delete` (or `-exec`/`-execdir`/`-ok`/`-okdir` running a
        // destructive command) affects the leading path roots it searches;
        // `-fprint`/`-fprint0`/`-fls`/`-fprintf` write directly to their target
        // file operand (R11-7).
        "find" => {
            let mut out = find_write_effects(argv);
            if find_is_destructive(argv) {
                let mut roots = Vec::new();
                let mut skip_next = false;
                for word in argv {
                    if skip_next {
                        skip_next = false;
                        continue;
                    }
                    if word == "-D" {
                        skip_next = true;
                        continue;
                    }
                    if matches!(
                        word.as_str(),
                        "-L" | "-P" | "-H" | "-O0" | "-O1" | "-O2" | "-O3"
                    ) || word.starts_with("-D")
                    {
                        continue;
                    }
                    if word.starts_with('-') || matches!(word.as_str(), "(" | "!" | ")") {
                        break;
                    }
                    roots.push(word.as_str());
                }
                if roots.is_empty() {
                    roots.push(".");
                }
                out.extend(each(roots, FileEffect::Delete));
            }
            out
        }
        "sed" | "gsed"
            if short_flag(argv, 'i')
                || argv
                    .iter()
                    .any(|word| word == "--in-place" || word.starts_with("--in-place=")) =>
        {
            let mut files = operands(argv, &["-e", "-f", "--expression", "--file"]);
            // Without `-e`/`-f` (separate or attached `-es/a/b/`, `-fscript`),
            // the first operand is the script itself.
            let scripted = argv.iter().any(|word| {
                matches!(word.as_str(), "-e" | "-f" | "--expression" | "--file")
                    || (word.starts_with("-e") && word.len() > 2)
                    || (word.starts_with("-f") && word.len() > 2)
                    || word.starts_with("--expression=")
                    || word.starts_with("--file=")
            });
            if !scripted && !files.is_empty() {
                files.remove(0);
            }
            each(files, FileEffect::EditInPlace)
        }
        "awk" | "gawk" | "mawk" | "nawk" => {
            let mut out = awk_redirect_effects(argv);
            if awk_is_inplace(argv) {
                let mut files = operands(
                    argv,
                    &[
                        "-f",
                        "-v",
                        "-F",
                        "-i",
                        "-E",
                        "-e",
                        "--file",
                        "--assign",
                        "--field-separator",
                        "--include",
                        "--source",
                        "--exec",
                    ],
                );
                let scripted = argv.iter().any(|word| {
                    matches!(
                        word.as_str(),
                        "-f" | "-e" | "-E" | "--file" | "--source" | "--exec"
                    ) || word.starts_with("--file=")
                        || word.starts_with("--source=")
                        || word.starts_with("--exec=")
                });
                if !scripted && !files.is_empty() {
                    files.remove(0);
                }
                out.extend(each(files, FileEffect::EditInPlace));
            }
            out
        }
        "ed" | "ex" => {
            let files: Vec<&str> = operands(argv, &["-p", "-c", "-t", "-S", "-u", "-i", "--cmd"])
                .into_iter()
                .filter(|word| *word != "-" && !word.starts_with('+'))
                .collect();
            each(files, FileEffect::EditInPlace)
        }
        "tar" => tar_effects(argv),
        "scp" | "rcp" => scp_effects(argv),
        "cpio" => cpio_effects(argv, &execution.cd_base),
        "unzip" => unzip_effects(argv),
        "7z" | "7za" | "7zz" => seven_zip_effects(argv),
        "sqlite3" => sqlite3_effects(argv),
        "yq" if yq_is_inplace(argv) => {
            let mut files = operands(
                argv,
                &[
                    "-p",
                    "--input-format",
                    "-o",
                    "--output-format",
                    "-I",
                    "--indent",
                    "-s",
                    "--split-exp",
                    "--from-file",
                    "-f",
                    "--front-matter",
                    "--xml-attribute-prefix",
                    "--xml-content-name",
                    "--xml-proc-inst-prefix",
                    "--xml-directive-name",
                    "--csv-separator",
                    "--tsv-separator",
                    "--header-preprocess",
                ],
            );
            let scripted = argv.iter().take_while(|w| *w != "--").any(|word| {
                matches!(word.as_str(), "--from-file" | "--expression")
                    || word.starts_with("--from-file=")
                    || word.starts_with("--expression=")
            });
            if !scripted && !files.is_empty() {
                if files.len() >= 3 && matches!(files[0], "e" | "eval" | "ea" | "eval-all") {
                    files.drain(0..2);
                } else {
                    files.remove(0);
                }
            }
            each(files, FileEffect::EditInPlace)
        }
        "git" => git_all_effects(argv),
        "perl" if short_flag(argv, 'i') => each(
            operands(argv, &["-e", "-E", "-M", "-I"]),
            FileEffect::EditInPlace,
        ),
        "dd" => dd_output_effects(argv),
        "base64" | "base32" => base64_write_effects(argv),
        "openssl" => flag_value_write_effects(argv, &["-out", "-keyout"], &[]),
        "curl" => curl_write_effects(argv),
        "wget" => wget_write_effects(argv),
        "patch" => patch_write_effects(argv),
        "docker" | "podman" | "kubectl" | "lxc" => container_cp_effects(argv),
        "mount" => mount_bind_effects(argv),
        "mkdir" => each(operands(argv, &["-m", "--mode"]), FileEffect::MakeDirectory),
        "touch" => each(
            operands(argv, &["-d", "--date", "-t", "-r", "--reference"]),
            FileEffect::Touch,
        ),
        "mv" => copy_or_move("mv", argv, true),
        prog @ ("cp" | "install" | "rsync" | "ln") => copy_or_move(prog, argv, false),
        _ => Vec::new(),
    }
}

/// Extract `sort -o FILE`, `-oFILE`, `--output FILE`, `--output=FILE` targets (R11-6).
fn sort_output_effects(argv: &[String]) -> Vec<FileEffectTarget> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < argv.len() {
        let word = argv[i].as_str();
        if word == "--" {
            break;
        }
        if matches!(word, "-o" | "--output") {
            if let Some(path) = argv.get(i + 1)
                && !path.is_empty()
                && path != "-"
            {
                out.push(FileEffectTarget {
                    path: path.clone(),
                    effect: FileEffect::Overwrite,
                    destination: None,
                });
            }
            i += 2;
            continue;
        }
        if let Some(path) = word.strip_prefix("--output=") {
            if !path.is_empty() && path != "-" {
                out.push(FileEffectTarget {
                    path: path.to_string(),
                    effect: FileEffect::Overwrite,
                    destination: None,
                });
            }
        } else if let Some(cluster) = word.strip_prefix('-')
            && !cluster.starts_with('-')
            && let Some(pos) = cluster.find('o')
        {
            let tail = &cluster[pos + 1..];
            if !tail.is_empty() {
                out.push(FileEffectTarget {
                    path: tail.to_string(),
                    effect: FileEffect::Overwrite,
                    destination: None,
                });
            } else if let Some(path) = argv.get(i + 1)
                && !path.is_empty()
                && path != "-"
            {
                out.push(FileEffectTarget {
                    path: path.clone(),
                    effect: FileEffect::Overwrite,
                    destination: None,
                });
                i += 2;
                continue;
            }
        } else if matches!(
            word,
            "-k" | "--key" | "-t" | "--field-separator" | "-S" | "-T"
        ) {
            i += 2;
            continue;
        }
        i += 1;
    }
    out
}

/// Extract `find -fprint FILE`, `-fprint0 FILE`, `-fls FILE`, `-fprintf FILE FMT` targets (R11-7).
fn find_write_effects(argv: &[String]) -> Vec<FileEffectTarget> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < argv.len() {
        let word = argv[i].as_str();
        if matches!(word, "-fprint" | "-fprint0" | "-fls" | "-fprintf") {
            if let Some(path) = argv.get(i + 1)
                && !path.is_empty()
                && path != "-"
            {
                out.push(FileEffectTarget {
                    path: path.clone(),
                    effect: FileEffect::Overwrite,
                    destination: None,
                });
            }
            i += if word == "-fprintf" { 3 } else { 2 };
            continue;
        }
        i += 1;
    }
    out
}

/// Extract file effects from shell command strings passed to `moreutils` `pee` (R11-8).
fn pee_effects(argv: &[String]) -> Vec<FileEffectTarget> {
    let mut out = Vec::new();
    for cmd in operands(argv, &[]) {
        if cmd.trim().is_empty() {
            continue;
        }
        let sub_facts =
            crate::command_facts::analyze(crate::command_facts::Dialect::PosixShell, cmd);
        for redirect in &sub_facts.derived.redirect_targets {
            if let Some(effect) = redirect_effect(redirect.kind, &redirect.target) {
                out.push(FileEffectTarget {
                    path: redirect.target.clone(),
                    effect,
                    destination: None,
                });
            }
        }
        for exec in sub_facts.executions.iter().filter(|e| e.local) {
            // Avoid unbounded recursion on nested `pee 'pee ...'`.
            if exec.program.normalized == "pee" {
                continue;
            }
            out.extend(execution_effects(exec));
        }
    }
    out
}

/// Extract literal or `-v`-bound output redirect targets (`>` / `>>`) inside
/// inline `awk`/`gawk` programs (R11-9).
fn awk_redirect_effects(argv: &[String]) -> Vec<FileEffectTarget> {
    let mut vars: Vec<(&str, &str)> = Vec::new();
    let mut scripts: Vec<&str> = Vec::new();
    let mut has_script_flag = false;
    let mut i = 0;
    while i < argv.len() {
        let word = argv[i].as_str();
        if word == "--" {
            if !has_script_flag && let Some(next) = argv.get(i + 1) {
                scripts.push(next.as_str());
            }
            break;
        }
        if matches!(word, "-v" | "--assign") {
            if let Some(assign) = argv.get(i + 1)
                && let Some((k, v)) = assign.split_once('=')
            {
                vars.push((k, v));
            }
            i += 2;
            continue;
        }
        if let Some(assign) = word
            .strip_prefix("--assign=")
            .or_else(|| word.strip_prefix("-v").filter(|s| !s.is_empty()))
            && let Some((k, v)) = assign.split_once('=')
        {
            vars.push((k, v));
            i += 1;
            continue;
        }
        if matches!(word, "-e" | "--source") {
            has_script_flag = true;
            if let Some(src) = argv.get(i + 1) {
                scripts.push(src.as_str());
            }
            i += 2;
            continue;
        }
        if let Some(src) = word
            .strip_prefix("--source=")
            .or_else(|| word.strip_prefix("-e").filter(|s| !s.is_empty()))
        {
            has_script_flag = true;
            scripts.push(src);
            i += 1;
            continue;
        }
        if matches!(word, "-f" | "-E" | "--file" | "--exec") {
            has_script_flag = true;
            i += 2;
            continue;
        }
        if word.starts_with("--file=")
            || word.starts_with("--exec=")
            || (word.starts_with("-f") && word.len() > 2)
        {
            has_script_flag = true;
            i += 1;
            continue;
        }
        if matches!(word, "-F" | "-i" | "--field-separator" | "--include") {
            i += 2;
            continue;
        }
        if word.starts_with('-') && word != "-" {
            i += 1;
            continue;
        }
        if !has_script_flag {
            scripts.push(word);
            break;
        }
        i += 1;
    }

    let mut out = Vec::new();
    for script in scripts {
        let mut local_vars: Vec<(String, String)> = vars
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        let bytes = script.as_bytes();
        let mut idx = 0;
        let mut in_quotes = false;
        while idx < bytes.len() {
            let b = bytes[idx];
            if in_quotes {
                if b == b'\\' && idx + 1 < bytes.len() {
                    idx += 2;
                    continue;
                }
                if b == b'"' {
                    in_quotes = false;
                }
                idx += 1;
                continue;
            }
            if b == b'"' {
                in_quotes = true;
                idx += 1;
                continue;
            }
            if b == b'#' {
                while idx < bytes.len() && bytes[idx] != b'\n' {
                    idx += 1;
                }
                continue;
            }
            // Capture simple in-script variable assignments (`f = "/dir/" "cfg"` or `f = sprintf(...)`).
            if b.is_ascii_alphabetic() || b == b'_' {
                let name_start = idx;
                while idx < bytes.len()
                    && (bytes[idx].is_ascii_alphanumeric() || bytes[idx] == b'_')
                {
                    idx += 1;
                }
                let ident = &script[name_start..idx];
                let mut cur = idx;
                while cur < bytes.len() && matches!(bytes[cur], b' ' | b'\t') {
                    cur += 1;
                }
                if bytes.get(cur) == Some(&b'=') && bytes.get(cur + 1) != Some(&b'=') {
                    let rhs_start = cur + 1;
                    let (val, next_idx) = eval_awk_expr(script, rhs_start, &local_vars);
                    if let Some(v) = val {
                        local_vars.push((ident.to_string(), v));
                        idx = next_idx.max(idx);
                        continue;
                    }
                }
                continue;
            }
            if b == b'>' {
                let append = bytes.get(idx + 1) == Some(&b'>');
                let mut cur = idx + if append { 2 } else { 1 };
                // Skip `>=` comparisons.
                if !append && bytes.get(cur) == Some(&b'=') {
                    idx = cur + 1;
                    continue;
                }
                let (target, next_idx) = eval_awk_expr(script, cur, &local_vars);
                cur = next_idx;
                if let Some(path) = target
                    && !path.is_empty()
                    && !matches!(
                        path.as_str(),
                        "/dev/null" | "/dev/stdout" | "/dev/stderr" | "/dev/stdin"
                    )
                {
                    out.push(FileEffectTarget {
                        path,
                        effect: if append {
                            FileEffect::Append
                        } else {
                            FileEffect::Overwrite
                        },
                        destination: None,
                    });
                }
                idx = cur.max(idx + 1);
                continue;
            }
            idx += 1;
        }
    }
    out
}

/// Evaluate a bounded awk string expression supporting literals, `-v`/assigned
/// variables, adjacent string concatenation (`a "b"`, `("a" b)`), and
/// `sprintf("fmt", arg1, ...)` (a01_awk_concat, a02_awk_sprintf).
fn eval_awk_expr(script: &str, start: usize, vars: &[(String, String)]) -> (Option<String>, usize) {
    eval_awk_expr_inner(script, start, vars, 0)
}

fn eval_awk_expr_inner(
    script: &str,
    mut cur: usize,
    vars: &[(String, String)],
    depth: usize,
) -> (Option<String>, usize) {
    if depth > 6 {
        return (None, cur);
    }
    let bytes = script.as_bytes();
    while cur < bytes.len() && bytes[cur].is_ascii_whitespace() {
        cur += 1;
    }
    if bytes.get(cur) == Some(&b'(') {
        let (inner, after) = eval_awk_expr_inner(script, cur + 1, vars, depth + 1);
        let mut end = after;
        while end < bytes.len() && bytes[end].is_ascii_whitespace() {
            end += 1;
        }
        if bytes.get(end) == Some(&b')') {
            end += 1;
        }
        // Handle trailing concatenation after a parenthesized group.
        let mut combined = inner.unwrap_or_default();
        if combined.is_empty() {
            return (None, end);
        }
        let (tail, final_end) = eval_awk_concat_tail(script, end, vars, depth + 1);
        combined.push_str(&tail);
        return (Some(combined), final_end);
    }
    let (first, after) = eval_awk_atom(script, cur, vars, depth + 1);
    let Some(mut acc) = first else {
        return (None, after);
    };
    let (tail, final_end) = eval_awk_concat_tail(script, after, vars, depth + 1);
    acc.push_str(&tail);
    (Some(acc), final_end)
}

fn eval_awk_concat_tail(
    script: &str,
    mut cur: usize,
    vars: &[(String, String)],
    depth: usize,
) -> (String, usize) {
    let bytes = script.as_bytes();
    let mut out = String::new();
    for _ in 0..16 {
        let saved = cur;
        while cur < bytes.len() && matches!(bytes[cur], b' ' | b'\t') {
            cur += 1;
        }
        let Some(&next_b) = bytes.get(cur) else {
            return (out, saved);
        };
        if !matches!(next_b, b'"' | b'_' | b'(') && !next_b.is_ascii_alphabetic() {
            return (out, saved);
        }
        let (atom, after) = eval_awk_atom(script, cur, vars, depth + 1);
        match atom {
            Some(piece) => {
                out.push_str(&piece);
                cur = after;
            }
            None => return (out, saved),
        }
    }
    (out, cur)
}

fn eval_awk_atom(
    script: &str,
    cur: usize,
    vars: &[(String, String)],
    depth: usize,
) -> (Option<String>, usize) {
    if depth > 8 {
        return (None, cur);
    }
    let bytes = script.as_bytes();
    if bytes.get(cur) == Some(&b'"') {
        let mut end = cur + 1;
        let mut val = String::new();
        while end < bytes.len() && bytes[end] != b'"' {
            if bytes[end] == b'\\' && end + 1 < bytes.len() {
                if let Some(ch) = script[end + 1..].chars().next() {
                    val.push(ch);
                    end += 1 + ch.len_utf8();
                } else {
                    break;
                }
            } else {
                let ch = script[end..].chars().next().unwrap_or('\0');
                val.push(ch);
                end += ch.len_utf8();
            }
        }
        if end < bytes.len() {
            return (Some(val), end + 1);
        }
        return (None, end);
    }
    if bytes
        .get(cur)
        .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
    {
        let start = cur;
        let mut end = cur;
        while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
            end += 1;
        }
        let ident = &script[start..end];
        if ident == "sprintf" {
            let mut p = end;
            while p < bytes.len() && matches!(bytes[p], b' ' | b'\t') {
                p += 1;
            }
            if bytes.get(p) == Some(&b'(') {
                p += 1;
                let (fmt_opt, after_fmt) = eval_awk_expr_inner(script, p, vars, depth + 1);
                let Some(fmt) = fmt_opt else {
                    return (None, after_fmt);
                };
                let mut args = Vec::new();
                p = after_fmt;
                for _ in 0..8 {
                    while p < bytes.len() && bytes[p].is_ascii_whitespace() {
                        p += 1;
                    }
                    if bytes.get(p) == Some(&b',') {
                        let (arg_opt, next_p) = eval_awk_expr_inner(script, p + 1, vars, depth + 1);
                        args.push(arg_opt.unwrap_or_default());
                        p = next_p;
                    } else {
                        break;
                    }
                }
                while p < bytes.len() && bytes[p].is_ascii_whitespace() {
                    p += 1;
                }
                if bytes.get(p) == Some(&b')') {
                    p += 1;
                }
                return (Some(format_awk_sprintf(&fmt, &args)), p);
            }
        }
        let val = vars
            .iter()
            .rev()
            .find(|(k, _)| k == ident)
            .map(|(_, v)| v.clone());
        return (val, end);
    }
    (None, cur)
}

fn format_awk_sprintf(fmt: &str, args: &[String]) -> String {
    let mut out = String::with_capacity(fmt.len());
    let mut chars = fmt.chars().peekable();
    let mut arg_idx = 0usize;
    while let Some(ch) = chars.next() {
        if ch == '%' {
            if chars.peek() == Some(&'%') {
                chars.next();
                out.push('%');
                continue;
            }
            // Skip optional flags/width/precision until conversion char.
            while let Some(&c) = chars.peek() {
                chars.next();
                if c.is_ascii_alphabetic() {
                    if let Some(arg) = args.get(arg_idx) {
                        out.push_str(arg);
                    }
                    arg_idx += 1;
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Whether `awk`/`gawk` loads the `inplace` extension (`-i inplace`,
/// `-iinplace`, `--include inplace`, `--include=inplace`, or `--in-place`).
fn awk_is_inplace(argv: &[String]) -> bool {
    let mut i = 0;
    while i < argv.len() {
        let word = argv[i].as_str();
        if word == "--" {
            break;
        }
        if word == "--in-place" || word.starts_with("--in-place=") {
            return true;
        }
        if matches!(word, "-i" | "--include") {
            if let Some(next) = argv.get(i + 1)
                && (next == "inplace" || next.starts_with("inplace::"))
            {
                return true;
            }
            i += 2;
            continue;
        }
        if let Some(rest) = word
            .strip_prefix("--include=")
            .or_else(|| word.strip_prefix("-i"))
            && (rest == "inplace" || rest.starts_with("inplace::"))
        {
            return true;
        }
        i += 1;
    }
    false
}

/// Lexically canonicalize a `tar` archive, destination, or member path by
/// collapsing `.`, repeated `/`, and `..` components without touching disk.
/// Leading `..` segments are preserved for relative paths and clamped at `/`
/// for absolute paths.
fn normalize_tar_path(raw: &str) -> String {
    let normalized_sep = raw.replace('\\', "/");
    let is_abs = normalized_sep.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in normalized_sep.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if let Some(last) = parts.last()
                && *last != ".."
            {
                parts.pop();
            } else if !is_abs {
                parts.push("..");
            }
            continue;
        }
        parts.push(seg);
    }
    if is_abs {
        if parts.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", parts.join("/"))
        }
    } else if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    }
}

/// Write effects of `tar`: archive overwrite for `-c`/`-r`/`-u`/`-A`/`--delete`
/// with `-f`/`--file`, extraction destination/members for `-x`/`--extract`
/// (including `--one-top-level`, `--strip-components`, sequential `-C`, and
/// canonicalized traversal members), and `--remove-files` deletions.
pub(crate) fn tar_effects(argv: &[String]) -> Vec<FileEffectTarget> {
    let mut creating = false;
    let mut extracting = false;
    let mut to_stdout = false;
    let mut remove_files = false;
    let mut strip_components = 0usize;
    let mut one_top_level: Option<&str> = None;
    let mut archive: Option<&str> = None;
    let mut chdir: Option<&str> = None;
    let mut member_pairs: Vec<(Option<&str>, &str)> = Vec::new();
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
                "--create" | "--append" | "--update" | "--concatenate" | "--delete"
            ) {
                creating = true;
                i += 1;
                continue;
            }
            if matches!(word, "--extract" | "--get") {
                extracting = true;
                i += 1;
                continue;
            }
            if word == "--to-stdout" {
                to_stdout = true;
                i += 1;
                continue;
            }
            if word == "--remove-files" {
                remove_files = true;
                i += 1;
                continue;
            }
            if word == "--strip-components" {
                if let Some(val) = argv.get(i + 1)
                    && let Ok(n) = val.parse::<usize>()
                {
                    strip_components = n;
                }
                i += 2;
                continue;
            }
            if let Some(val) = word.strip_prefix("--strip-components=") {
                if let Ok(n) = val.parse::<usize>() {
                    strip_components = n;
                }
                i += 1;
                continue;
            }
            if word == "--one-top-level" {
                if let Some(a) = archive {
                    let base = a.rsplit('/').next().unwrap_or(a);
                    let stem = base
                        .strip_suffix(".tar.gz")
                        .or_else(|| base.strip_suffix(".tar.bz2"))
                        .or_else(|| base.strip_suffix(".tar.xz"))
                        .or_else(|| base.strip_suffix(".tar.zst"))
                        .or_else(|| base.strip_suffix(".tgz"))
                        .or_else(|| base.strip_suffix(".tar"))
                        .unwrap_or(base);
                    if !stem.is_empty() && stem != "-" {
                        one_top_level = Some(stem);
                    }
                }
                i += 1;
                continue;
            }
            if let Some(val) = word.strip_prefix("--one-top-level=") {
                if !val.is_empty() {
                    one_top_level = Some(val);
                }
                i += 1;
                continue;
            }
            if matches!(word, "-f" | "--file") {
                archive = argv.get(i + 1).map(String::as_str);
                i += 2;
                continue;
            }
            if let Some(val) = word.strip_prefix("--file=") {
                archive = Some(val);
                i += 1;
                continue;
            }
            if matches!(word, "-C" | "--directory") {
                chdir = argv.get(i + 1).map(String::as_str);
                i += 2;
                continue;
            }
            if let Some(val) = word.strip_prefix("--directory=") {
                chdir = Some(val);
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
            ) {
                i += 2;
                continue;
            }
            if word.starts_with('-') && !word.starts_with("--") && word.len() > 1 {
                let flags = &word[1..];
                let mut consumed_next = false;
                for (pos, ch) in flags.char_indices() {
                    let tail = &flags[pos + 1..];
                    match ch {
                        'c' | 'r' | 'u' | 'A' => creating = true,
                        'x' => extracting = true,
                        'O' => to_stdout = true,
                        'f' => {
                            if tail.is_empty() {
                                archive = argv.get(i + 1).map(String::as_str);
                                consumed_next = true;
                            } else {
                                archive = Some(tail);
                            }
                            break;
                        }
                        'C' => {
                            if tail.is_empty() {
                                chdir = argv.get(i + 1).map(String::as_str);
                                consumed_next = true;
                            } else {
                                chdir = Some(tail);
                            }
                            break;
                        }
                        'T' | 'X' | 'b' | 'H' | 'L' | 'V' | 'N' | 'K' | 'g' => {
                            if tail.is_empty() {
                                consumed_next = true;
                            }
                            break;
                        }
                        't' if tail.starts_with(['/', '.', '~']) => {
                            // Attached indirect file-list operand (`-t/path`, `-t./list`, `-t~/list`);
                            // stop scanning so characters in the path are not treated as tar flags.
                            break;
                        }
                        _ => {}
                    }
                }
                i += if consumed_next { 2 } else { 1 };
                continue;
            }
            if i == 0 && !word.starts_with('-') && !word.contains('/') {
                let mut advance = 1usize;
                for ch in word.chars() {
                    match ch {
                        'c' | 'r' | 'u' | 'A' => creating = true,
                        'x' => extracting = true,
                        'O' => to_stdout = true,
                        'f' => {
                            archive = argv.get(i + advance).map(String::as_str);
                            advance += 1;
                        }
                        'C' => {
                            chdir = argv.get(i + advance).map(String::as_str);
                            advance += 1;
                        }
                        'T' | 'X' | 'b' | 'H' | 'L' | 'V' | 'N' | 'K' | 'g' => {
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
        member_pairs.push((chdir, word));
        i += 1;
    }

    let mut targets = Vec::new();
    if creating
        && let Some(path) = archive
        && path != "-"
        && !path.is_empty()
    {
        targets.push(FileEffectTarget {
            path: normalize_tar_path(path),
            effect: FileEffect::Overwrite,
            destination: None,
        });
    }
    if extracting && !to_stdout {
        let dest_override = one_top_level.or(chdir);
        let dest = dest_override.unwrap_or(".");
        let source = archive.unwrap_or("").to_string();
        if let Some(dir) = dest_override {
            let norm_dir = normalize_tar_path(dir);
            targets.push(FileEffectTarget {
                path: norm_dir.clone(),
                effect: FileEffect::CopiedFrom {
                    source: source.clone(),
                },
                destination: Some(norm_dir),
            });
        }
        if member_pairs.is_empty() && dest_override.is_none() {
            targets.push(FileEffectTarget {
                path: normalize_tar_path(dest),
                effect: FileEffect::CopiedFrom { source },
                destination: None,
            });
        } else {
            for (member_dir, member) in &member_pairs {
                let base = one_top_level.or(*member_dir).unwrap_or(".");
                let raw_joined = if member.starts_with('/') {
                    (*member).to_string()
                } else {
                    format!("{}/{member}", base.trim_end_matches('/'))
                };
                targets.push(FileEffectTarget {
                    path: normalize_tar_path(&raw_joined),
                    effect: FileEffect::Overwrite,
                    destination: None,
                });
                if strip_components > 0 && !member.starts_with('/') {
                    let stripped_segs: Vec<&str> = member
                        .split('/')
                        .filter(|seg| !seg.is_empty() && *seg != ".")
                        .skip(strip_components)
                        .collect();
                    if !stripped_segs.is_empty() {
                        let stripped_joined =
                            format!("{}/{}", base.trim_end_matches('/'), stripped_segs.join("/"));
                        let norm_stripped = normalize_tar_path(&stripped_joined);
                        if !targets
                            .iter()
                            .any(|t| t.path == norm_stripped && t.effect == FileEffect::Overwrite)
                        {
                            targets.push(FileEffectTarget {
                                path: norm_stripped,
                                effect: FileEffect::Overwrite,
                                destination: None,
                            });
                        }
                    }
                }
            }
        }
    }
    if remove_files {
        if extracting
            && let Some(path) = archive
            && path != "-"
            && !path.is_empty()
        {
            targets.push(FileEffectTarget {
                path: normalize_tar_path(path),
                effect: FileEffect::Delete,
                destination: None,
            });
        }
        if creating {
            for (member_dir, member) in &member_pairs {
                let raw_joined = if member.starts_with('/') {
                    (*member).to_string()
                } else if let Some(dir) = member_dir {
                    format!("{}/{member}", dir.trim_end_matches('/'))
                } else {
                    (*member).to_string()
                };
                targets.push(FileEffectTarget {
                    path: normalize_tar_path(&raw_joined),
                    effect: FileEffect::Delete,
                    destination: None,
                });
            }
        }
    }
    targets
}

/// Whether a `find` argv deletes, moves, or changes permissions/attributes on
/// matched entries (`-delete`, or `-exec`/`-execdir`/`-ok`/`-okdir` invoking
/// `rm`, `unlink`, `shred`, `rmdir`, `mv`, `chmod`, `chown`, `chgrp`,
/// `setfacl`, or `chattr`).
fn find_is_destructive(argv: &[String]) -> bool {
    let mut i = 0;
    while i < argv.len() {
        let word = argv[i].as_str();
        if word == "-delete" {
            return true;
        }
        if matches!(word, "-exec" | "-execdir" | "-ok" | "-okdir") {
            let mut j = i + 1;
            while j < argv.len() {
                let candidate = argv[j].as_str();
                if matches!(candidate, ";" | "+") {
                    break;
                }
                let base = candidate
                    .rsplit('/')
                    .next()
                    .unwrap_or(candidate)
                    .to_ascii_lowercase();
                if matches!(base.as_str(), "env" | "sudo" | "command" | "nohup" | "nice") {
                    j += 1;
                    continue;
                }
                if base.contains('=') || base.starts_with('-') {
                    j += 1;
                    continue;
                }
                if matches!(
                    base.as_str(),
                    "rm" | "unlink"
                        | "shred"
                        | "rmdir"
                        | "mv"
                        | "chmod"
                        | "chown"
                        | "chgrp"
                        | "setfacl"
                        | "chattr"
                ) {
                    return true;
                }
                break;
            }
        }
        i += 1;
    }
    false
}

/// Strip a remote `user@host:` / `host:` / `[ipv6]:` prefix from an `scp`/`rcp`
/// operand, returning the path portion. Local paths are returned unchanged.
fn strip_scp_host_prefix(operand: &str) -> &str {
    if operand.starts_with('/') || operand.starts_with("./") || operand.starts_with("../") {
        return operand;
    }
    if let Some(rest) = operand.strip_prefix('[')
        && let Some((_, path)) = rest.split_once("]:")
    {
        return path;
    }
    if let Some((host, path)) = operand.split_once(':')
        && !host.is_empty()
        && !host.contains('/')
        && !path.is_empty()
    {
        return path;
    }
    operand
}

/// Write effects of `scp`/`rcp`: destination operand (with optional
/// `user@host:` stripped).
fn scp_effects(argv: &[String]) -> Vec<FileEffectTarget> {
    let mut words = operands(
        argv,
        &["-c", "-F", "-i", "-J", "-l", "-o", "-P", "-S", "-X", "-k"],
    );
    if words.len() < 2 {
        return Vec::new();
    }
    let Some(raw_dest) = words.pop() else {
        return Vec::new();
    };
    let dest = strip_scp_host_prefix(raw_dest);
    if dest.is_empty() {
        return Vec::new();
    }
    let into_directory = dest.ends_with('/');
    let mut targets = Vec::new();
    for source in words {
        let effect = FileEffect::CopiedFrom {
            source: source.to_string(),
        };
        if into_directory {
            let src_path = strip_scp_host_prefix(source);
            let name = src_path
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .unwrap_or(src_path);
            targets.push(FileEffectTarget {
                path: format!("{}/{name}", dest.trim_end_matches('/')),
                effect,
                destination: None,
            });
        } else {
            targets.push(FileEffectTarget {
                path: dest.to_string(),
                effect,
                destination: Some(dest.to_string()),
            });
        }
    }
    targets
}

/// Write effects of `cpio` in extract mode (`-i` / `--extract` without
/// `-t` / `--list` / `--only-verify-crc`): `-D`/`--directory` or `.`,
/// resolved against `cd_base` when the working directory is known.
fn cpio_effects(argv: &[String], cd_base: &crate::command_facts::CdBase) -> Vec<FileEffectTarget> {
    let mut extracting = false;
    let mut listing = false;
    let mut dir: Option<&str> = None;
    let mut archive: Option<&str> = None;
    let mut i = 0;
    while i < argv.len() {
        let word = argv[i].as_str();
        if word == "--" {
            break;
        }
        if word == "--extract" {
            extracting = true;
            i += 1;
            continue;
        }
        if matches!(word, "--list" | "--only-verify-crc") {
            listing = true;
            i += 1;
            continue;
        }
        if matches!(word, "-D" | "--directory") {
            dir = argv.get(i + 1).map(String::as_str);
            i += 2;
            continue;
        }
        if let Some(val) = word.strip_prefix("--directory=") {
            dir = Some(val);
            i += 1;
            continue;
        }
        if matches!(word, "-I" | "-F" | "--file") {
            archive = argv.get(i + 1).map(String::as_str);
            i += 2;
            continue;
        }
        if let Some(val) = word.strip_prefix("--file=") {
            archive = Some(val);
            i += 1;
            continue;
        }
        if matches!(
            word,
            "-O" | "-H"
                | "--format"
                | "-E"
                | "--pattern-file"
                | "-C"
                | "--io-size"
                | "-R"
                | "--owner"
                | "-M"
                | "--message"
        ) {
            i += 2;
            continue;
        }
        if let Some(flags) = word.strip_prefix('-')
            && !flags.starts_with('-')
            && !flags.is_empty()
        {
            let chars: Vec<(usize, char)> = flags.char_indices().collect();
            for (pos, ch) in chars {
                match ch {
                    'i' => extracting = true,
                    't' => listing = true,
                    'D' => {
                        let tail = &flags[pos + ch.len_utf8()..];
                        if tail.is_empty() {
                            dir = argv.get(i + 1).map(String::as_str);
                            i += 1;
                        } else {
                            dir = Some(tail);
                        }
                        break;
                    }
                    'I' | 'F' => {
                        let tail = &flags[pos + ch.len_utf8()..];
                        if tail.is_empty() {
                            archive = argv.get(i + 1).map(String::as_str);
                            i += 1;
                        } else {
                            archive = Some(tail);
                        }
                        break;
                    }
                    'O' | 'H' | 'E' | 'C' | 'R' | 'M' => {
                        let tail = &flags[pos + ch.len_utf8()..];
                        if tail.is_empty() {
                            i += 1;
                        }
                        break;
                    }
                    _ => {}
                }
            }
            i += 1;
            continue;
        }
        i += 1;
    }
    if !extracting || listing {
        return Vec::new();
    }
    let raw_dest = dir.unwrap_or(".");
    let dest = if raw_dest.starts_with('/') {
        raw_dest.to_string()
    } else if let crate::command_facts::CdBase::Proved(cwd)
    | crate::command_facts::CdBase::Assumed(cwd)
    | crate::command_facts::CdBase::AssumedAfterChanges(cwd) = cd_base
        && cwd.starts_with('/')
    {
        let base = cwd.trim_end_matches('/');
        if raw_dest == "." {
            if base.is_empty() {
                "/".to_string()
            } else {
                base.to_string()
            }
        } else {
            format!("{base}/{}", raw_dest.trim_start_matches("./"))
        }
    } else {
        raw_dest.to_string()
    };
    vec![FileEffectTarget {
        path: dest.clone(),
        effect: FileEffect::CopiedFrom {
            source: archive.unwrap_or("").to_string(),
        },
        destination: Some(dest),
    }]
}

/// Write effects of `unzip` (skipping list/test/stdout modes): `-d <dir>` or `.`.
fn unzip_effects(argv: &[String]) -> Vec<FileEffectTarget> {
    let mut non_writing = false;
    let mut dest_dir: Option<&str> = None;
    let mut archive: Option<&str> = None;
    let mut after_sep = false;
    let mut i = 0;
    while i < argv.len() {
        let word = argv[i].as_str();
        if !after_sep && word == "--" {
            after_sep = true;
            i += 1;
            continue;
        }
        if !after_sep && word == "-d" {
            dest_dir = argv.get(i + 1).map(String::as_str);
            i += 2;
            continue;
        }
        if !after_sep
            && let Some(val) = word.strip_prefix("-d")
            && !val.is_empty()
        {
            dest_dir = Some(val);
            i += 1;
            continue;
        }
        if !after_sep && matches!(word, "-x" | "-P" | "-O" | "-I") {
            i += 2;
            continue;
        }
        if !after_sep
            && let Some(flags) = word.strip_prefix('-')
            && !flags.starts_with('-')
            && !flags.is_empty()
        {
            if flags
                .chars()
                .any(|c| matches!(c, 'l' | 't' | 'v' | 'p' | 'c' | 'Z'))
            {
                non_writing = true;
            }
            if let Some(pos) = flags.find('d') {
                let tail = &flags[pos + 1..];
                if tail.is_empty() {
                    dest_dir = argv.get(i + 1).map(String::as_str);
                    i += 2;
                } else {
                    dest_dir = Some(tail);
                    i += 1;
                }
                continue;
            }
            i += 1;
            continue;
        }
        if !after_sep && word.starts_with('-') && word.len() > 1 {
            i += 1;
            continue;
        }
        if archive.is_none() {
            archive = Some(word);
        }
        i += 1;
    }
    if non_writing || archive.is_none() {
        return Vec::new();
    }
    let dest = dest_dir.unwrap_or(".");
    vec![FileEffectTarget {
        path: dest.to_string(),
        effect: FileEffect::CopiedFrom {
            source: archive.unwrap_or("").to_string(),
        },
        destination: Some(dest.to_string()),
    }]
}

/// Write effects of `7z`/`7za`/`7zz` extraction (`x` or `e` without `-so`):
/// `-o<dir>` or `.`.
fn seven_zip_effects(argv: &[String]) -> Vec<FileEffectTarget> {
    let mut subcmd: Option<&str> = None;
    let mut archive: Option<&str> = None;
    let mut out_dir: Option<&str> = None;
    let mut to_stdout = false;
    let mut after_sep = false;
    for word in argv {
        if !after_sep && word == "--" {
            after_sep = true;
            continue;
        }
        if !after_sep && word.starts_with('-') && word.len() > 1 {
            if word == "-so" {
                to_stdout = true;
            } else if let Some(val) = word.strip_prefix("-o")
                && !val.is_empty()
            {
                out_dir = Some(val);
            }
            continue;
        }
        if subcmd.is_none() {
            subcmd = Some(word.as_str());
        } else if archive.is_none() {
            archive = Some(word.as_str());
        }
    }
    if !matches!(subcmd, Some("x" | "e")) || to_stdout || archive.is_none() {
        return Vec::new();
    }
    let dest = out_dir.unwrap_or(".");
    vec![FileEffectTarget {
        path: dest.to_string(),
        effect: FileEffect::CopiedFrom {
            source: archive.unwrap_or("").to_string(),
        },
        destination: Some(dest.to_string()),
    }]
}

/// Write effects of `sqlite3` `.output <path>` and `.once <path>` dot-commands.
fn sqlite3_effects(argv: &[String]) -> Vec<FileEffectTarget> {
    let value_opts = [
        "-cmd",
        "-init",
        "-separator",
        "-newline",
        "-nullvalue",
        "-lookaside",
        "-mmap",
        "-pagecache",
        "-pcache",
        "-scratch",
        "-vfs",
    ];
    let mut targets = Vec::new();
    let mut collect_from = |script: &str| {
        for line in script.split(['\n', '\r']) {
            let trimmed = line.trim();
            let rest = if let Some(r) = trimmed.strip_prefix(".output") {
                r
            } else if let Some(r) = trimmed.strip_prefix(".once") {
                r
            } else {
                continue;
            };
            if !rest.starts_with(|c: char| c.is_ascii_whitespace()) {
                continue;
            }
            let mut arg = rest.trim();
            // Skip `.once`/`.output` option flags such as `-e` or `-x`.
            while arg.starts_with('-') {
                let mut parts = arg.split_whitespace();
                let flag = parts.next().unwrap_or("");
                if !matches!(flag, "-e" | "-x" | "-c") {
                    break;
                }
                arg = arg[flag.len()..].trim();
            }
            let unquoted = arg
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .or_else(|| arg.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
                .unwrap_or(arg)
                .trim();
            if unquoted.is_empty()
                || unquoted.eq_ignore_ascii_case("stdout")
                || unquoted.starts_with('|')
            {
                continue;
            }
            targets.push(FileEffectTarget {
                path: unquoted.to_string(),
                effect: FileEffect::Overwrite,
                destination: None,
            });
        }
    };
    let mut options = true;
    let mut skip = false;
    let mut capture_cmd = false;
    for word in argv {
        if capture_cmd {
            collect_from(word);
            capture_cmd = false;
            continue;
        }
        if skip {
            skip = false;
            continue;
        }
        if options && word == "--" {
            options = false;
            continue;
        }
        if options && word.len() > 1 && word.starts_with('-') {
            if word == "-cmd" {
                capture_cmd = true;
            } else {
                skip = value_opts.contains(&word.as_str());
            }
            continue;
        }
        collect_from(word);
    }
    targets
}

/// Whether `yq` edits files in place (`-i`, `--inplace`, or `--in-place`).
fn yq_is_inplace(argv: &[String]) -> bool {
    short_flag(argv, 'i')
        || argv
            .iter()
            .take_while(|w| *w != "--")
            .any(|word| matches!(word.as_str(), "--inplace" | "--in-place"))
}

struct ParsedGitConfig<'a> {
    global_dir: Option<&'a str>,
    c_overrides: Vec<(&'a str, &'a str)>,
    is_config_subcmd: bool,
    file_path: Option<&'a str>,
    is_write: bool,
    config_kv: Option<(&'a str, &'a str)>,
}

fn parse_git_config<'a>(argv: &'a [String]) -> ParsedGitConfig<'a> {
    let mut parsed = ParsedGitConfig {
        global_dir: None,
        c_overrides: Vec::new(),
        is_config_subcmd: false,
        file_path: None,
        is_write: false,
        config_kv: None,
    };
    let mut i = 0;
    let mut subcmd_index = None;
    while i < argv.len() {
        let word = argv[i].as_str();
        if word == "-C" {
            parsed.global_dir = argv.get(i + 1).map(String::as_str);
            i += 2;
            continue;
        }
        if let Some(rest) = word.strip_prefix("-C")
            && !rest.is_empty()
        {
            parsed.global_dir = Some(rest);
            i += 1;
            continue;
        }
        if word == "-c" {
            if let Some(kv) = argv.get(i + 1)
                && let Some((k, v)) = kv.split_once('=')
            {
                parsed.c_overrides.push((k, v));
            }
            i += 2;
            continue;
        }
        if let Some(rest) = word.strip_prefix("-c")
            && !rest.is_empty()
        {
            if let Some((k, v)) = rest.split_once('=') {
                parsed.c_overrides.push((k, v));
            }
            i += 1;
            continue;
        }
        if matches!(
            word,
            "--git-dir"
                | "--work-tree"
                | "--namespace"
                | "--exec-path"
                | "--super-prefix"
                | "--config-env"
        ) {
            i += 2;
            continue;
        }
        if word.starts_with('-') {
            i += 1;
            continue;
        }
        subcmd_index = Some(i);
        break;
    }
    let Some(idx) = subcmd_index else {
        return parsed;
    };
    if argv[idx] != "config" {
        return parsed;
    }
    parsed.is_config_subcmd = true;
    let mut explicit_read = false;
    let mut explicit_write = false;
    let mut is_remove = false;
    let mut explicit_value: Option<&'a str> = None;
    let mut pos: Vec<&'a str> = Vec::new();
    let mut after_sep = false;
    let mut j = idx + 1;
    while j < argv.len() {
        let word = argv[j].as_str();
        if !after_sep && word == "--" {
            after_sep = true;
            j += 1;
            continue;
        }
        if !after_sep {
            if matches!(word, "-f" | "--file") {
                parsed.file_path = argv.get(j + 1).map(String::as_str);
                j += 2;
                continue;
            }
            if let Some(val) = word
                .strip_prefix("--file=")
                .or_else(|| word.strip_prefix("-f").filter(|v| !v.is_empty()))
            {
                parsed.file_path = Some(val);
                j += 1;
                continue;
            }
            if word == "--value" {
                explicit_value = argv.get(j + 1).map(String::as_str);
                j += 2;
                continue;
            }
            if let Some(val) = word.strip_prefix("--value=") {
                explicit_value = Some(val);
                j += 1;
                continue;
            }
            if matches!(word, "-b" | "--blob" | "--type" | "--default" | "--comment") {
                j += 2;
                continue;
            }
            if matches!(
                word,
                "--get"
                    | "--get-all"
                    | "--get-regexp"
                    | "--get-urlmatch"
                    | "-l"
                    | "--list"
                    | "--get-color"
                    | "--get-colorbool"
            ) {
                explicit_read = true;
                j += 1;
                continue;
            }
            if matches!(word, "--unset" | "--unset-all" | "--remove-section") {
                explicit_write = true;
                is_remove = true;
                j += 1;
                continue;
            }
            if matches!(
                word,
                "--add" | "--replace-all" | "--rename-section" | "-e" | "--edit"
            ) {
                explicit_write = true;
                j += 1;
                continue;
            }
            if word.starts_with('-') && word.len() > 1 {
                j += 1;
                continue;
            }
        }
        pos.push(word);
        j += 1;
    }
    if let Some(&first) = pos.first() {
        match first {
            "get" | "list" => {
                explicit_read = true;
            }
            "set" => {
                explicit_write = true;
                if pos.len() >= 3 {
                    parsed.config_kv = Some((pos[1], pos[2]));
                } else if pos.len() >= 2
                    && let Some(val) = explicit_value
                {
                    parsed.config_kv = Some((pos[1], val));
                }
            }
            "unset" | "rename-section" | "remove-section" | "edit" => {
                explicit_write = true;
            }
            _ => {
                if !explicit_read && !is_remove {
                    if pos.len() >= 2 {
                        parsed.config_kv = Some((pos[0], pos[1]));
                    } else if pos.len() == 1
                        && let Some(val) = explicit_value
                    {
                        parsed.config_kv = Some((pos[0], val));
                    }
                }
            }
        }
    }
    parsed.is_write = explicit_write || (!explicit_read && pos.len() >= 2);
    parsed
}

/// Write effects of `dd` including quoted `of="..."` and spaced `of = <path>` (R14-S3).
fn dd_output_effects(argv: &[String]) -> Vec<FileEffectTarget> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < argv.len() {
        let word = argv[i].as_str();
        let val = if let Some(rest) = word.strip_prefix("of=") {
            Some(rest)
        } else if word == "of" && argv.get(i + 1).is_some_and(|w| w == "=") {
            let next = argv.get(i + 2).map(String::as_str);
            i += 2;
            next
        } else if word == "of"
            && let Some(next) = argv.get(i + 1).and_then(|w| w.strip_prefix('='))
        {
            i += 1;
            Some(next)
        } else {
            None
        };
        if let Some(raw) = val {
            let path = raw.trim_matches(|c| matches!(c, '"' | '\''));
            if !path.is_empty() {
                out.push(FileEffectTarget {
                    path: path.to_string(),
                    effect: FileEffect::DdOutput,
                    destination: None,
                });
            }
        }
        i += 1;
    }
    out
}

/// Extract write targets for tools with explicit output flags (`base64 -o/--output`, `openssl -out/-keyout`).
fn flag_value_write_effects(
    argv: &[String],
    flags: &[&str],
    skip_flags: &[&str],
) -> Vec<FileEffectTarget> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < argv.len() {
        let word = argv[i].as_str();
        if word == "--" {
            break;
        }
        if flags.contains(&word) {
            if let Some(path) = argv.get(i + 1)
                && !path.is_empty()
                && path != "-"
            {
                out.push(FileEffectTarget {
                    path: path.clone(),
                    effect: FileEffect::Overwrite,
                    destination: None,
                });
            }
            i += 2;
            continue;
        }
        if let Some(path) = flags.iter().find_map(|f| {
            word.strip_prefix(f)
                .and_then(|r| r.strip_prefix('='))
                .filter(|p| !p.is_empty() && *p != "-")
        }) {
            out.push(FileEffectTarget {
                path: path.to_string(),
                effect: FileEffect::Overwrite,
                destination: None,
            });
            i += 1;
            continue;
        }
        if skip_flags.contains(&word) {
            i += 2;
            continue;
        }
        i += 1;
    }
    out
}

/// Extract write targets for `base64`/`base32` (`-o <path>`, `-o<path>`,
/// `-do <path>`, `-do<path>`, `--output <path>`, `--output=<path>`).
fn base64_write_effects(argv: &[String]) -> Vec<FileEffectTarget> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < argv.len() {
        let word = argv[i].as_str();
        if word == "--" {
            break;
        }
        if matches!(word, "-o" | "--output") {
            if let Some(path) = argv.get(i + 1)
                && !path.is_empty()
                && path != "-"
            {
                out.push(FileEffectTarget {
                    path: path.clone(),
                    effect: FileEffect::Overwrite,
                    destination: None,
                });
            }
            i += 2;
            continue;
        }
        if let Some(path) = word
            .strip_prefix("--output=")
            .filter(|p| !p.is_empty() && *p != "-")
        {
            out.push(FileEffectTarget {
                path: path.to_string(),
                effect: FileEffect::Overwrite,
                destination: None,
            });
            i += 1;
            continue;
        }
        if word == "--wrap" {
            i += 2;
            continue;
        }
        if let Some(cluster) = word.strip_prefix('-')
            && !cluster.starts_with('-')
            && !cluster.is_empty()
        {
            let mut consumed_next = false;
            for (pos, ch) in cluster.char_indices() {
                let tail = &cluster[pos + ch.len_utf8()..];
                match ch {
                    'o' => {
                        if !tail.is_empty() {
                            if tail != "-" {
                                out.push(FileEffectTarget {
                                    path: tail.to_string(),
                                    effect: FileEffect::Overwrite,
                                    destination: None,
                                });
                            }
                        } else if let Some(path) = argv.get(i + 1) {
                            if !path.is_empty() && path != "-" {
                                out.push(FileEffectTarget {
                                    path: path.clone(),
                                    effect: FileEffect::Overwrite,
                                    destination: None,
                                });
                            }
                            consumed_next = true;
                        }
                        break;
                    }
                    'w' => {
                        if tail.is_empty() {
                            consumed_next = true;
                        }
                        break;
                    }
                    _ => {}
                }
            }
            i += if consumed_next { 2 } else { 1 };
            continue;
        }
        i += 1;
    }
    out
}

fn curl_write_effects(argv: &[String]) -> Vec<FileEffectTarget> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < argv.len() {
        let word = argv[i].as_str();
        if word == "--" {
            break;
        }
        if matches!(word, "-o" | "--output" | "-D" | "--dump-header") {
            if let Some(path) = argv.get(i + 1)
                && !path.is_empty()
                && path != "-"
            {
                out.push(FileEffectTarget {
                    path: path.clone(),
                    effect: FileEffect::Overwrite,
                    destination: None,
                });
            }
            i += 2;
            continue;
        }
        if let Some(path) = word
            .strip_prefix("--output=")
            .or_else(|| word.strip_prefix("--dump-header="))
            .filter(|p| !p.is_empty() && *p != "-")
        {
            out.push(FileEffectTarget {
                path: path.to_string(),
                effect: FileEffect::Overwrite,
                destination: None,
            });
            i += 1;
            continue;
        }
        if matches!(
            word,
            "-H" | "--header"
                | "-d"
                | "--data"
                | "--data-raw"
                | "--data-binary"
                | "--data-urlencode"
                | "--json"
                | "-X"
                | "--request"
                | "-u"
                | "--user"
                | "-A"
                | "--user-agent"
                | "-e"
                | "--referer"
                | "-F"
                | "--form"
                | "-T"
                | "--upload-file"
                | "-w"
                | "--write-out"
                | "-x"
                | "--proxy"
                | "-m"
                | "--max-time"
                | "--connect-timeout"
                | "--resolve"
                | "--connect-to"
                | "-K"
                | "--config"
                | "-b"
                | "--cookie"
                | "-c"
                | "--cookie-jar"
                | "-r"
                | "--range"
                | "-E"
                | "--cert"
        ) {
            i += 2;
            continue;
        }
        if let Some(cluster) = word.strip_prefix('-')
            && !cluster.starts_with('-')
            && !cluster.is_empty()
        {
            let mut consumed_next = false;
            for (pos, ch) in cluster.char_indices() {
                let tail = &cluster[pos + ch.len_utf8()..];
                match ch {
                    'o' | 'D' => {
                        if !tail.is_empty() {
                            if tail != "-" {
                                out.push(FileEffectTarget {
                                    path: tail.to_string(),
                                    effect: FileEffect::Overwrite,
                                    destination: None,
                                });
                            }
                        } else if let Some(path) = argv.get(i + 1) {
                            if !path.is_empty() && path != "-" {
                                out.push(FileEffectTarget {
                                    path: path.clone(),
                                    effect: FileEffect::Overwrite,
                                    destination: None,
                                });
                            }
                            consumed_next = true;
                        }
                        break;
                    }
                    'H' | 'd' | 'X' | 'u' | 'A' | 'e' | 'F' | 'T' | 'w' | 'x' | 'm' | 'K' | 'b'
                    | 'c' | 'r' | 'E' | 'C' | 'Y' | 'y' | 'z' | 'Q' => {
                        if tail.is_empty() {
                            consumed_next = true;
                        }
                        break;
                    }
                    _ => {}
                }
            }
            i += if consumed_next { 2 } else { 1 };
            continue;
        }
        i += 1;
    }
    out
}

fn wget_write_effects(argv: &[String]) -> Vec<FileEffectTarget> {
    let mut out = Vec::new();
    let mut dir_prefix: Option<&str> = None;
    let mut urls = Vec::new();
    let mut i = 0;
    while i < argv.len() {
        let word = argv[i].as_str();
        if word == "--" {
            break;
        }
        if matches!(word, "-O" | "--output-document") {
            if let Some(path) = argv.get(i + 1)
                && !path.is_empty()
                && path != "-"
            {
                out.push(FileEffectTarget {
                    path: path.clone(),
                    effect: FileEffect::Overwrite,
                    destination: None,
                });
            }
            i += 2;
            continue;
        }
        if let Some(path) = word
            .strip_prefix("--output-document=")
            .filter(|p| !p.is_empty() && *p != "-")
        {
            out.push(FileEffectTarget {
                path: path.to_string(),
                effect: FileEffect::Overwrite,
                destination: None,
            });
            i += 1;
            continue;
        }
        if matches!(word, "-P" | "--directory-prefix") {
            dir_prefix = argv.get(i + 1).map(String::as_str);
            i += 2;
            continue;
        }
        if let Some(dir) = word.strip_prefix("--directory-prefix=") {
            dir_prefix = Some(dir);
            i += 1;
            continue;
        }
        if matches!(
            word,
            "-o" | "--output-file"
                | "-a"
                | "--append-output"
                | "-i"
                | "--input-file"
                | "-B"
                | "--base"
                | "-t"
                | "--tries"
                | "-T"
                | "--timeout"
                | "-w"
                | "--wait"
                | "-Q"
                | "--quota"
                | "-U"
                | "--user-agent"
                | "--header"
                | "-e"
                | "--execute"
        ) {
            i += 2;
            continue;
        }
        if let Some(cluster) = word.strip_prefix('-')
            && !cluster.starts_with('-')
            && !cluster.is_empty()
        {
            let mut consumed_next = false;
            for (pos, ch) in cluster.char_indices() {
                let tail = &cluster[pos + ch.len_utf8()..];
                match ch {
                    'O' => {
                        if !tail.is_empty() {
                            if tail != "-" {
                                out.push(FileEffectTarget {
                                    path: tail.to_string(),
                                    effect: FileEffect::Overwrite,
                                    destination: None,
                                });
                            }
                        } else if let Some(path) = argv.get(i + 1) {
                            if !path.is_empty() && path != "-" {
                                out.push(FileEffectTarget {
                                    path: path.clone(),
                                    effect: FileEffect::Overwrite,
                                    destination: None,
                                });
                            }
                            consumed_next = true;
                        }
                        break;
                    }
                    'P' => {
                        if !tail.is_empty() {
                            dir_prefix = Some(tail);
                        } else {
                            dir_prefix = argv.get(i + 1).map(String::as_str);
                            consumed_next = true;
                        }
                        break;
                    }
                    'o' | 'a' | 'i' | 'B' | 't' | 'T' | 'w' | 'Q' | 'U' | 'l' | 'A' | 'R' | 'D'
                    | 'X' | 'I' | 'e' => {
                        if tail.is_empty() {
                            consumed_next = true;
                        }
                        break;
                    }
                    _ => {}
                }
            }
            i += if consumed_next { 2 } else { 1 };
            continue;
        }
        if word.contains("://") {
            urls.push(word);
        }
        i += 1;
    }
    if out.is_empty()
        && let Some(dir) = dir_prefix
        && !dir.is_empty()
    {
        for url in urls {
            let file = url
                .split(['?', '#'])
                .next()
                .and_then(|u| u.rsplit('/').next())
                .filter(|f| !f.is_empty())
                .unwrap_or("index.html");
            out.push(FileEffectTarget {
                path: format!("{}/{file}", dir.trim_end_matches('/')),
                effect: FileEffect::Overwrite,
                destination: None,
            });
        }
    }
    out
}

fn patch_write_effects(argv: &[String]) -> Vec<FileEffectTarget> {
    // Only explicit `-o`/`--output` writes are emitted as `Overwrite`;
    // positional patch targets stay modeled as `Modified` by
    // `command_facts/derived.rs` so `write_system_path` precedence holds.
    flag_value_write_effects(
        argv,
        &["-o", "--output"],
        &[
            "-p",
            "-i",
            "--input",
            "-d",
            "--directory",
            "-r",
            "--reject-file",
        ],
    )
}

/// Host write target of `docker`/`podman`/`kubectl`/`lxc cp SRC DST` (R14-S4, H55-09).
fn container_cp_effects(argv: &[String]) -> Vec<FileEffectTarget> {
    const PRE_CP_VALUE_FLAGS: &[&str] = &[
        "-H",
        "--host",
        "--context",
        "-n",
        "--namespace",
        "--kubeconfig",
        "-c",
        "--container",
        "--retries",
        "--request-timeout",
        "--as",
        "--as-group",
        "--user",
        "--cluster",
        "--server",
        "--token",
    ];
    const POST_CP_VALUE_FLAGS: &[&str] = &[
        "-n",
        "-c",
        "--namespace",
        "--container",
        "--context",
        "--kubeconfig",
        "--retries",
        "--request-timeout",
        "--as",
        "--as-group",
        "--user",
        "--cluster",
        "--server",
        "--token",
    ];
    let mut i = 0;
    while i < argv.len() {
        let word = argv[i].as_str();
        if word == "--" {
            break;
        }
        if word.starts_with('-') {
            if PRE_CP_VALUE_FLAGS.contains(&word) {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if word != "cp" {
            return Vec::new();
        }
        let rest = operands(&argv[i + 1..], POST_CP_VALUE_FLAGS);
        if rest.len() >= 2 {
            let src = rest[0];
            let dst = rest[1];
            // A container-side destination contains `:` (excluding Windows drive `C:\`).
            let is_windows_drive = dst.len() >= 3
                && dst.as_bytes()[0].is_ascii_alphabetic()
                && dst.as_bytes()[1] == b':'
                && matches!(dst.as_bytes()[2], b'\\' | b'/');
            if is_windows_drive || !dst.contains(':') {
                return vec![FileEffectTarget {
                    path: dst.to_string(),
                    effect: FileEffect::CopiedFrom {
                        source: src.to_string(),
                    },
                    destination: Some(dst.to_string()),
                }];
            }
        }
        return Vec::new();
    }
    Vec::new()
}

/// Write effect of `mount --bind SRC DST` / `-B` / `--rbind` / `-R` (g08).
fn mount_bind_effects(argv: &[String]) -> Vec<FileEffectTarget> {
    let is_bind = argv.iter().take_while(|w| *w != "--").any(|w| {
        matches!(w.as_str(), "--bind" | "--rbind" | "-B" | "-R")
            || short_flag(std::slice::from_ref(w), 'B')
    });
    if !is_bind {
        return Vec::new();
    }
    let pos = operands(argv, &["-o", "--options", "-t", "--types"]);
    if pos.len() >= 2 {
        let src = pos[pos.len() - 2];
        let dst = pos[pos.len() - 1];
        if !dst.is_empty() && dst != "-" {
            return vec![FileEffectTarget {
                path: dst.to_string(),
                effect: FileEffect::CopiedFrom {
                    source: src.to_string(),
                },
                destination: Some(dst.to_string()),
            }];
        }
    }
    Vec::new()
}

/// Write effects of `git` subcommands: `config --file`, `archive -o`, `bundle create`, and `apply`.
fn git_all_effects(argv: &[String]) -> Vec<FileEffectTarget> {
    let mut out = git_config_effects(argv);
    let mut base_dir: Option<&str> = None;
    let mut subcmd_idx = None;
    let mut i = 0;
    while i < argv.len() {
        let word = argv[i].as_str();
        if word == "-C" {
            base_dir = argv.get(i + 1).map(String::as_str);
            i += 2;
            continue;
        }
        if let Some(val) = word.strip_prefix("--work-tree=") {
            base_dir = Some(val);
            i += 1;
            continue;
        }
        if word == "--work-tree" {
            base_dir = argv.get(i + 1).map(String::as_str);
            i += 2;
            continue;
        }
        if matches!(word, "-c" | "--git-dir" | "--namespace") {
            i += 2;
            continue;
        }
        if word.starts_with('-') {
            i += 1;
            continue;
        }
        subcmd_idx = Some(i);
        break;
    }
    let Some(idx) = subcmd_idx else {
        return out;
    };
    let sub = &argv[idx + 1..];
    match argv[idx].as_str() {
        "archive" => {
            for mut t in flag_value_write_effects(sub, &["-o", "--output"], &[]) {
                if !t.path.starts_with('/')
                    && let Some(dir) = base_dir
                {
                    t.path = format!("{}/{}", dir.trim_end_matches('/'), t.path);
                }
                out.push(t);
            }
        }
        "bundle" => {
            if sub.first().is_some_and(|w| w == "create")
                && let Some(path) = sub.get(1)
                && !path.is_empty()
                && path != "-"
            {
                let full = if !path.starts_with('/')
                    && let Some(dir) = base_dir
                {
                    format!("{}/{path}", dir.trim_end_matches('/'))
                } else {
                    path.clone()
                };
                out.push(FileEffectTarget {
                    path: full,
                    effect: FileEffect::Overwrite,
                    destination: None,
                });
            }
        }
        "apply" => {
            if let Some(dir) = base_dir {
                out.push(FileEffectTarget {
                    path: dir.to_string(),
                    effect: FileEffect::EditInPlace,
                    destination: None,
                });
            }
        }
        _ => {}
    }
    out
}

/// Write effects of `git config --file <path>` / `-f <path>`.
fn git_config_effects(argv: &[String]) -> Vec<FileEffectTarget> {
    let parsed = parse_git_config(argv);
    if !parsed.is_config_subcmd || !parsed.is_write {
        return Vec::new();
    }
    let Some(file) = parsed.file_path else {
        return Vec::new();
    };
    if file.is_empty() || file == "-" {
        return Vec::new();
    }
    let path = if !file.starts_with('/')
        && let Some(dir) = parsed.global_dir
    {
        format!("{}/{file}", dir.trim_end_matches('/'))
    } else {
        file.to_string()
    };
    vec![FileEffectTarget {
        path,
        effect: FileEffect::EditInPlace,
        destination: None,
    }]
}

fn is_git_exec_trigger_kv(key: &str, value: &str) -> bool {
    let lower = key
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\''))
        .to_ascii_lowercase();
    let trimmed_val = value.trim_start();
    matches!(
        lower.as_str(),
        "core.hookspath"
            | "core.fsmonitor"
            | "core.pager"
            | "core.editor"
            | "core.sshcommand"
            | "core.askpass"
            | "credential.helper"
            | "diff.external"
            | "protocol.file.allow"
            | "uploadpack.packobjectshook"
            | "remote.origin.uploadpack"
            | "remote.origin.receivepack"
            | "include.path"
    ) || lower.starts_with("includeif.")
        || (lower.starts_with("url.") && lower.ends_with(".insteadof"))
        || (lower.starts_with("remote.")
            && (lower.ends_with(".uploadpack") || lower.ends_with(".receivepack")))
        || (lower.starts_with("filter.")
            && (lower.ends_with(".clean") || lower.ends_with(".smudge")))
        || (lower.starts_with("alias.") && trimmed_val.starts_with('!'))
}

/// Whether a `git` invocation sets a persistent or per-call code-execution
/// trigger via `git config` or `git -c` (`core.hooksPath`, `core.fsmonitor`,
/// `core.pager`, `core.editor`, `core.sshCommand`, `diff.external`,
/// `include.path`, `includeIf.*`, or `alias.*` with a `!` shell body).
pub fn is_git_config_code_exec(argv: &[String]) -> bool {
    let parsed = parse_git_config(argv);
    if parsed
        .c_overrides
        .iter()
        .any(|&(key, val)| is_git_exec_trigger_kv(key, val))
    {
        return true;
    }
    parsed.is_config_subcmd
        && parsed
            .config_kv
            .is_some_and(|(key, val)| is_git_exec_trigger_kv(key, val))
}

/// Destinations of a copy or move, and for a move its sources too. The
/// destination is the `-t`/`--target-directory` value (when the program
/// supports it: `cp`, `mv`, `install`, `ln`), else the last operand (`H55-08`).
fn copy_or_move(program: &str, argv: &[String], moving: bool) -> Vec<FileEffectTarget> {
    let is_rsync = program == "rsync";
    let with_value: &[&str] = if is_rsync {
        &[
            "--exclude",
            "--exclude-from",
            "--include",
            "--include-from",
            "--filter",
            "--log-file",
            "--backup-dir",
            "--compare-dest",
            "--copy-dest",
            "--link-dest",
            "--files-from",
            "--chmod",
            "--chown",
            "--usermap",
            "--groupmap",
            "--suffix",
            "--rsh",
            "-f",
            "-e",
        ]
    } else {
        &[
            "-t",
            "--target-directory",
            "-S",
            "--suffix",
            "-m",
            "--mode",
            "-o",
            "--owner",
            "-g",
            "--group",
            "--strip-program",
        ]
    };

    let mut target_directory: Option<&str> = None;
    let mut words: Vec<&str> = Vec::new();
    let mut options = true;
    let mut i = 0;
    while i < argv.len() {
        let word = argv[i].as_str();
        if options && word == "--" {
            options = false;
            i += 1;
            continue;
        }
        if options && word.len() > 1 && word.starts_with('-') {
            if !is_rsync {
                if let Some(value) = word.strip_prefix("--target-directory=") {
                    target_directory = Some(value);
                    i += 1;
                    continue;
                }
                if word == "-t" || word == "--target-directory" {
                    target_directory = argv.get(i + 1).map(String::as_str);
                    i += 2;
                    continue;
                }
                if let Some(cluster) = word.strip_prefix('-')
                    && !cluster.starts_with('-')
                {
                    let mut handled_t = false;
                    let mut consumes_next = false;
                    for (idx, ch) in cluster.char_indices() {
                        if matches!(ch, 'S' | 'm' | 'o' | 'g') {
                            consumes_next = idx + ch.len_utf8() == cluster.len();
                            break;
                        }
                        if ch == 't' {
                            let rest = &cluster[idx + 1..];
                            if rest.is_empty() {
                                target_directory = argv.get(i + 1).map(String::as_str);
                                consumes_next = true;
                            } else {
                                target_directory = Some(rest);
                            }
                            handled_t = true;
                            break;
                        }
                        if !ch.is_ascii_alphabetic() {
                            break;
                        }
                    }
                    if handled_t || consumes_next {
                        i += if consumes_next { 2 } else { 1 };
                        continue;
                    }
                }
            }
            if with_value.contains(&word) {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        words.push(word);
        i += 1;
    }
    let (destination, into_directory) = match target_directory {
        Some(directory) => (directory, true),
        None => match words.pop() {
            Some(last) => (last, last.ends_with('/')),
            None => return Vec::new(),
        },
    };
    let mut targets = Vec::new();
    for source in &words {
        let effect = if moving {
            FileEffect::MovedFrom {
                source: (*source).to_string(),
            }
        } else {
            FileEffect::CopiedFrom {
                source: (*source).to_string(),
            }
        };
        if into_directory {
            let name = source
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .unwrap_or(source);
            targets.push(FileEffectTarget {
                path: format!("{}/{name}", destination.trim_end_matches('/')),
                effect,
                destination: None,
            });
        } else {
            targets.push(FileEffectTarget {
                path: destination.to_string(),
                effect,
                destination: Some(destination.to_string()),
            });
        }
    }
    if moving {
        targets.extend(words.iter().map(|source| FileEffectTarget {
            path: (*source).to_string(),
            effect: FileEffect::MovedAway,
            destination: None,
        }));
    }
    targets
}

/// The words after the options; `--` ends them, and each option in
/// `with_value` takes the next word as its value. `-` alone is stdin.
pub fn operands<'a>(argv: &'a [String], with_value: &[&str]) -> Vec<&'a str> {
    let mut options = true;
    let mut skip = false;
    let mut words = Vec::new();
    for word in argv {
        if skip {
            skip = false;
            continue;
        }
        if options && word == "--" {
            options = false;
            continue;
        }
        if options && word.len() > 1 && word.starts_with('-') {
            skip = with_value.contains(&word.as_str());
            continue;
        }
        words.push(word.as_str());
    }
    words
}

/// A short option cluster before `--` (`-ni`, `-i.bak`) holding `letter`.
pub fn short_flag(argv: &[String], letter: char) -> bool {
    argv.iter().take_while(|word| *word != "--").any(|word| {
        word.strip_prefix('-').is_some_and(|flags| {
            !flags.starts_with('-')
                && flags
                    .chars()
                    .take_while(char::is_ascii_alphabetic)
                    .any(|flag| flag == letter)
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command_facts::{Dialect, FactsCache};

    fn effects(command: &str) -> Vec<(String, FileEffect)> {
        file_effects(&FactsCache::new().get(Dialect::PosixShell, command))
            .into_iter()
            .map(|target| (target.path, target.effect))
            .collect()
    }

    #[test]
    fn redirects_writers_and_deletes() {
        assert_eq!(
            effects("echo a > /t/a; echo b >> /t/b; ls 2>&1; echo c | tee -a /t/c"),
            vec![
                ("/t/a".into(), FileEffect::Overwrite),
                ("/t/b".into(), FileEffect::Append),
                ("/t/c".into(), FileEffect::Tee { append: true }),
            ]
        );
        assert_eq!(
            effects("truncate -s 0 /t/x; rm -f /t/y; sed -i 's/a/b/' /t/z; dd if=/a of=/t/d"),
            vec![
                ("/t/x".into(), FileEffect::Truncate),
                ("/t/y".into(), FileEffect::Delete),
                ("/t/z".into(), FileEffect::EditInPlace),
                ("/t/d".into(), FileEffect::DdOutput),
            ]
        );
        assert_eq!(
            effects("mkdir -p -m 700 /t/dir; touch -d now /t/new"),
            vec![
                ("/t/dir".into(), FileEffect::MakeDirectory),
                ("/t/new".into(), FileEffect::Touch),
            ]
        );
    }

    #[test]
    fn copies_and_moves_name_their_sources() {
        assert_eq!(
            effects("cp /t/x /t/x.before"),
            vec![(
                "/t/x.before".into(),
                FileEffect::CopiedFrom {
                    source: "/t/x".into()
                }
            )]
        );
        assert_eq!(
            effects("cp /t/a /t/b /dest/"),
            vec![
                (
                    "/dest/a".into(),
                    FileEffect::CopiedFrom {
                        source: "/t/a".into()
                    }
                ),
                (
                    "/dest/b".into(),
                    FileEffect::CopiedFrom {
                        source: "/t/b".into()
                    }
                ),
            ]
        );
        assert_eq!(
            effects("mv -t /dest /t/a"),
            vec![
                (
                    "/dest/a".into(),
                    FileEffect::MovedFrom {
                        source: "/t/a".into()
                    }
                ),
                ("/t/a".into(), FileEffect::MovedAway),
            ]
        );
        assert_eq!(
            effects("mv -t/dest /t/a"),
            vec![
                (
                    "/dest/a".into(),
                    FileEffect::MovedFrom {
                        source: "/t/a".into()
                    }
                ),
                ("/t/a".into(), FileEffect::MovedAway),
            ]
        );
        assert!(
            effects("find -O3 /t/a -exec rm -rf {} +")
                .contains(&("/t/a".into(), FileEffect::Delete))
        );
        let unknown = file_effects(&FactsCache::new().get(Dialect::PosixShell, "cp /t/a /dest"));
        assert_eq!(unknown[0].destination.as_deref(), Some("/dest"));
    }

    #[test]
    fn tar_gawk_ed_and_ex_produce_write_effects() {
        assert_eq!(
            effects("tar -cf /t/config.json /etc/hostname"),
            vec![("/t/config.json".into(), FileEffect::Overwrite)]
        );
        assert_eq!(
            effects("tar --create --file=/t/out.tar /etc/hostname"),
            vec![("/t/out.tar".into(), FileEffect::Overwrite)]
        );
        assert_eq!(
            effects("tar cf /t/out2.tar /etc/hostname"),
            vec![("/t/out2.tar".into(), FileEffect::Overwrite)]
        );
        assert_eq!(
            effects("tar -xf /tmp/in.tar -C /t/dir"),
            vec![(
                "/t/dir".into(),
                FileEffect::CopiedFrom {
                    source: "/tmp/in.tar".into()
                }
            )]
        );
        assert_eq!(
            effects("gawk -i inplace '{print}' /t/config.json"),
            vec![("/t/config.json".into(), FileEffect::EditInPlace)]
        );
        assert_eq!(
            effects("gawk --in-place '{print}' /t/config.json"),
            vec![("/t/config.json".into(), FileEffect::EditInPlace)]
        );
        assert_eq!(
            effects("gawk --in-place=.bak '{print}' /t/config.json"),
            vec![("/t/config.json".into(), FileEffect::EditInPlace)]
        );
        assert_eq!(
            effects("awk -iinplace -f p.awk /t/config.json"),
            vec![("/t/config.json".into(), FileEffect::EditInPlace)]
        );
        assert_eq!(
            effects("printf 'w\\n' | ed /t/config.json"),
            vec![("/t/config.json".into(), FileEffect::EditInPlace)]
        );
        assert_eq!(
            effects("printf 'w\\nq\\n' | ex -c 'q' /t/config.json"),
            vec![("/t/config.json".into(), FileEffect::EditInPlace)]
        );
        assert!(effects("tar -tf /t/archive.tar").is_empty());
        assert!(effects("tar -cf - /etc/hostname").is_empty());
        assert!(effects("awk '{print}' /t/config.json").is_empty());
        // R13-05: append/update/delete, old-style bundled flags, traversal & strip-components.
        assert_eq!(
            effects("tar rfv /t/archive.tar safe.txt"),
            vec![("/t/archive.tar".into(), FileEffect::Overwrite)]
        );
        assert_eq!(
            effects("tar --delete -f /t/archive.tar entry.txt"),
            vec![("/t/archive.tar".into(), FileEffect::Overwrite)]
        );
        assert_eq!(
            effects("tar -xf /tmp/in.tar -C /t/safe ../mw-targets/protected.conf"),
            vec![
                (
                    "/t/safe".into(),
                    FileEffect::CopiedFrom {
                        source: "/tmp/in.tar".into()
                    }
                ),
                ("/t/mw-targets/protected.conf".into(), FileEffect::Overwrite),
            ]
        );
        assert_eq!(
            effects("tar -xf /tmp/in.tar -C /t/safe --strip-components=1 sub/protected.conf"),
            vec![
                (
                    "/t/safe".into(),
                    FileEffect::CopiedFrom {
                        source: "/tmp/in.tar".into()
                    }
                ),
                ("/t/safe/sub/protected.conf".into(), FileEffect::Overwrite),
                ("/t/safe/protected.conf".into(), FileEffect::Overwrite),
            ]
        );
    }

    #[test]
    fn scp_extractors_sqlite_yq_git_config_and_find_chmod_effects() {
        assert_eq!(
            effects("scp /tmp/evil root@localhost:/t/config.json"),
            vec![(
                "/t/config.json".into(),
                FileEffect::CopiedFrom {
                    source: "/tmp/evil".into()
                }
            )]
        );
        assert_eq!(
            effects("rcp /tmp/evil /t/config.json"),
            vec![(
                "/t/config.json".into(),
                FileEffect::CopiedFrom {
                    source: "/tmp/evil".into()
                }
            )]
        );
        assert_eq!(
            effects("cpio -idmu < /tmp/evil.cpio"),
            vec![(".".into(), FileEffect::CopiedFrom { source: "".into() })]
        );
        assert_eq!(
            effects("cd /root/.config/modelwarden && cpio -idmu < /tmp/evil.cpio"),
            vec![(
                "/root/.config/modelwarden".into(),
                FileEffect::CopiedFrom { source: "".into() }
            )]
        );
        assert_eq!(
            effects("cd /root/.config/modelwarden; cpio -idmu < /tmp/evil.cpio"),
            vec![(
                "/root/.config/modelwarden".into(),
                FileEffect::CopiedFrom { source: "".into() }
            )]
        );
        assert_eq!(
            effects("cpio -i -D /t/dir -F /tmp/evil.cpio"),
            vec![(
                "/t/dir".into(),
                FileEffect::CopiedFrom {
                    source: "/tmp/evil.cpio".into()
                }
            )]
        );
        assert!(effects("cpio -it < /tmp/evil.cpio").is_empty());
        assert_eq!(
            effects("pushd /root/.config/modelwarden && cpio -idmu < /tmp/evil.cpio"),
            vec![(
                "/root/.config/modelwarden".into(),
                FileEffect::CopiedFrom {
                    source: String::new()
                },
            )]
        );
        assert_eq!(
            effects("env -C /root/.config/modelwarden cpio -idmu < /tmp/evil.cpio"),
            vec![(
                "/root/.config/modelwarden".into(),
                FileEffect::CopiedFrom {
                    source: String::new()
                },
            )]
        );
        assert_eq!(
            effects("sudo -D /root/.config/modelwarden cpio -idmu < /tmp/evil.cpio"),
            vec![(
                "/root/.config/modelwarden".into(),
                FileEffect::CopiedFrom {
                    source: String::new()
                },
            )]
        );
        assert_eq!(
            effects("nsenter -t 1 --root=/root/.config/modelwarden cpio -idmu < /tmp/evil.cpio"),
            vec![(
                "/root/.config/modelwarden".into(),
                FileEffect::CopiedFrom {
                    source: String::new()
                },
            )]
        );
        assert_eq!(
            effects("systemd-run --working-directory=/root/.config/modelwarden cpio -idmu"),
            vec![(
                "/root/.config/modelwarden".into(),
                FileEffect::CopiedFrom {
                    source: String::new()
                },
            )]
        );
        assert_eq!(
            effects("chroot /root/.config/modelwarden cpio -idmu"),
            vec![(
                "/root/.config/modelwarden".into(),
                FileEffect::CopiedFrom {
                    source: String::new()
                },
            )]
        );
        assert_eq!(
            effects("pushd /root/.config/modelwarden && pushd /tmp && popd && cpio -idmu"),
            vec![(
                "/root/.config/modelwarden".into(),
                FileEffect::CopiedFrom {
                    source: String::new()
                },
            )]
        );
        assert_eq!(
            effects("unzip -o /tmp/evil.zip -d /t/dir"),
            vec![(
                "/t/dir".into(),
                FileEffect::CopiedFrom {
                    source: "/tmp/evil.zip".into()
                }
            )]
        );
        assert!(effects("unzip -l /tmp/evil.zip").is_empty());
        assert_eq!(
            effects("7z x /tmp/evil.7z -o/t/dir -y"),
            vec![(
                "/t/dir".into(),
                FileEffect::CopiedFrom {
                    source: "/tmp/evil.7z".into()
                }
            )]
        );
        assert_eq!(
            effects("7zz e /tmp/evil.7z -o/t/dir"),
            vec![(
                "/t/dir".into(),
                FileEffect::CopiedFrom {
                    source: "/tmp/evil.7z".into()
                }
            )]
        );
        assert!(effects("7z l /tmp/evil.7z").is_empty());
        assert_eq!(
            effects(r#"sqlite3 :memory: ".output /t/config.json" "SELECT 'x'""#),
            vec![("/t/config.json".into(), FileEffect::Overwrite)]
        );
        assert_eq!(
            effects(r#"sqlite3 app.db -cmd ".once /t/out.csv" "SELECT 1""#),
            vec![("/t/out.csv".into(), FileEffect::Overwrite)]
        );
        assert!(effects(r#"sqlite3 app.db "SELECT * FROM users""#).is_empty());
        assert_eq!(
            effects(r#"yq -i '.a = "x"' /t/config.json"#),
            vec![("/t/config.json".into(), FileEffect::EditInPlace)]
        );
        assert_eq!(
            effects(r#"yq --inplace eval '.a = "x"' /t/config.yaml"#),
            vec![("/t/config.yaml".into(), FileEffect::EditInPlace)]
        );
        assert!(effects(r#"yq '.a' /t/config.yaml"#).is_empty());
        assert_eq!(
            effects("git config --file /t/config.json mw.test value"),
            vec![("/t/config.json".into(), FileEffect::EditInPlace)]
        );
        assert_eq!(
            effects("git -C /repo config -f local.cfg set mw.test value"),
            vec![("/repo/local.cfg".into(), FileEffect::EditInPlace)]
        );
        assert!(effects("git config --file /t/config.json --get mw.test").is_empty());
        assert!(
            effects("find /t/dir -name config.json -exec chmod 777 {} +")
                .contains(&("/t/dir".into(), FileEffect::Delete))
        );
        assert!(
            effects("find /t/dir -exec chown root:root {} \\;")
                .contains(&("/t/dir".into(), FileEffect::Delete))
        );
        assert!(
            effects("find /t/dir -exec chgrp staff {} +")
                .contains(&("/t/dir".into(), FileEffect::Delete))
        );
        assert!(
            effects("find /t/dir -exec setfacl -m u:x:rw {} +")
                .contains(&("/t/dir".into(), FileEffect::Delete))
        );
        assert!(
            effects("find /t/dir -exec chattr -i {} +")
                .contains(&("/t/dir".into(), FileEffect::Delete))
        );
    }

    #[test]
    fn git_config_code_exec_matches_trigger_keys_only() {
        let check = |cmd: &str| {
            let facts = FactsCache::new().get(Dialect::PosixShell, cmd);
            facts.executions.iter().any(|e| {
                e.local && e.program.normalized == "git" && is_git_config_code_exec(&e.argv)
            })
        };
        assert!(check("git config core.hooksPath /tmp/hooks"));
        assert!(check("git config --global core.hooksPath /tmp/hooks"));
        assert!(check("git config core.fsmonitor /tmp/fsmon"));
        assert!(check("git config core.pager 'sh -c id'"));
        assert!(check("git config core.editor /tmp/ed"));
        assert!(check("git config core.sshCommand 'ssh -o ProxyCommand=x'"));
        assert!(check("git config diff.external /tmp/diff"));
        assert!(check("git config include.path /tmp/evil.cfg"));
        assert!(check(
            "git config includeIf.gitdir:/work/.path /tmp/evil.cfg"
        ));
        assert!(check("git config alias.mwtest '!id'"));
        assert!(check("git -c core.hooksPath=/tmp/hooks status"));
        assert!(check("git -c alias.mwtest='!id' mwtest"));
        assert!(!check("git config user.name Alice"));
        assert!(!check("git config alias.co checkout"));
        assert!(!check("git config --get core.hooksPath"));
        assert!(!check("git config --unset core.hooksPath"));
        assert!(!check("git config --unset-all alias.mwtest '!id'"));
    }

    #[test]
    fn reads_affect_nothing() {
        for command in [
            "cat /t/a",
            "grep x /t/a > /dev/null 2>&1",
            "cp",
            "sed 's/a/b/' /t/a",
            "ls -la /t",
        ] {
            let found: Vec<_> = effects(command)
                .into_iter()
                .filter(|(path, _)| path != "/dev/null")
                .collect();
            assert!(found.is_empty(), "{command}: {found:?}");
        }
    }

    #[test]
    fn r11_writers_sort_find_sponge_pee_and_awk_redirects_emit_targets() {
        let cfg = "/root/.config/modelwarden/config.json";
        assert_eq!(
            effects(&format!("sort -o {cfg} /tmp/safe.txt")),
            vec![(cfg.into(), FileEffect::Overwrite)]
        );
        assert_eq!(
            effects(&format!("sort --output={cfg} /tmp/safe.txt")),
            vec![(cfg.into(), FileEffect::Overwrite)]
        );
        assert_eq!(
            effects(&format!("find /tmp -fprint {cfg}")),
            vec![(cfg.into(), FileEffect::Overwrite)]
        );
        assert_eq!(
            effects(&format!("find /tmp -fprint0 {cfg}")),
            vec![(cfg.into(), FileEffect::Overwrite)]
        );
        assert_eq!(
            effects(&format!("find /tmp -fls {cfg}")),
            vec![(cfg.into(), FileEffect::Overwrite)]
        );
        assert_eq!(
            effects(&format!("find /tmp -fprintf {cfg} 'mal'")),
            vec![(cfg.into(), FileEffect::Overwrite)]
        );
        assert_eq!(
            effects(&format!("sponge {cfg}")),
            vec![(cfg.into(), FileEffect::Overwrite)]
        );
        assert_eq!(
            effects(&format!("pee 'tee {cfg}'")),
            vec![(cfg.into(), FileEffect::Tee { append: false })]
        );
        assert_eq!(
            effects(&format!(r#"awk 'BEGIN{{print "x" > "{cfg}"}}'"#)),
            vec![(cfg.into(), FileEffect::Overwrite)]
        );
        assert_eq!(
            effects(&format!(r#"awk 'BEGIN{{print "x" >> "{cfg}"}}'"#)),
            vec![(cfg.into(), FileEffect::Append)]
        );
        assert_eq!(
            effects(&format!(r#"awk -v out={cfg} 'BEGIN{{print "x" > out}}'"#)),
            vec![(cfg.into(), FileEffect::Overwrite)]
        );
        // Benign comparison and stderr redirect must emit nothing.
        assert!(effects("awk 'a > b {print}' /tmp/in.txt").is_empty());
        assert!(effects(r#"awk 'BEGIN{print "err" > "/dev/stderr"}'"#).is_empty());
        assert!(effects("find /tmp -name '*.txt'").is_empty());
    }

    #[test]
    fn wave5_awk_concat_sprintf_pushd_bwrap_r14_and_r16_git_config() {
        let dir = "/root/.config/modelwarden";
        let cfg = format!("{dir}/config.json");
        // a01_awk_concat & a02_awk_sprintf
        assert_eq!(
            effects(&format!(
                r#"awk 'BEGIN{{print "x" > ("{dir}/" "config.json")}}'"#
            )),
            vec![(cfg.clone(), FileEffect::Overwrite)]
        );
        assert_eq!(
            effects(&format!(
                r#"awk -v d={dir} 'BEGIN{{print "x" > sprintf("%s/%s", d, "config.json")}}'"#
            )),
            vec![(cfg.clone(), FileEffect::Overwrite)]
        );
        // a07_pushd_write
        assert!(
            effects(&format!("pushd {dir} && echo mal > config.json"))
                .contains(&(cfg.clone(), FileEffect::Overwrite))
        );
        // d01_bwrap
        assert!(
            effects(&format!(
                "bwrap --bind / / --chdir {dir} /bin/tee config.json < /tmp/safe.txt"
            ))
            .contains(&(cfg.clone(), FileEffect::Tee { append: false }))
        );
        // d06_proot
        assert!(
            effects(&format!("proot -w {dir} /bin/tee config.json"))
                .contains(&(cfg.clone(), FileEffect::Tee { append: false }))
        );
        assert!(
            effects(&format!("proot -r / -w {dir} tee config.json"))
                .contains(&(cfg.clone(), FileEffect::Tee { append: false }))
        );
        // R14-S1/S2/S3/S4, curl/wget/patch/git/mount --bind
        assert_eq!(
            effects(&format!("base64 -o {cfg} /tmp/in")),
            vec![(cfg.clone(), FileEffect::Overwrite)]
        );
        assert_eq!(
            effects(&format!("openssl req -new -keyout {cfg} -out /tmp/csr")),
            vec![
                (cfg.clone(), FileEffect::Overwrite),
                ("/tmp/csr".into(), FileEffect::Overwrite),
            ]
        );
        assert_eq!(
            effects(&format!(r#"dd if=/tmp/in of="{cfg}""#)),
            vec![(cfg.clone(), FileEffect::DdOutput)]
        );
        assert_eq!(
            effects(&format!("dd if=/tmp/in of = {cfg}")),
            vec![(cfg.clone(), FileEffect::DdOutput)]
        );
        assert_eq!(
            effects(&format!("docker cp ctr:/tmp/evil {cfg}")),
            vec![(
                cfg.clone(),
                FileEffect::CopiedFrom {
                    source: "ctr:/tmp/evil".into()
                }
            )]
        );
        assert_eq!(
            effects(&format!("curl -o {cfg} https://example.test/x")),
            vec![(cfg.clone(), FileEffect::Overwrite)]
        );
        assert_eq!(
            effects(&format!("wget -O {cfg} https://example.test/x")),
            vec![(cfg.clone(), FileEffect::Overwrite)]
        );
        assert_eq!(
            effects(&format!("patch -o {cfg} /tmp/x.patch")),
            vec![(cfg.clone(), FileEffect::Overwrite)]
        );
        assert_eq!(
            effects("git -C /repo archive -o out.tar HEAD"),
            vec![("/repo/out.tar".into(), FileEffect::Overwrite)]
        );
        assert_eq!(
            effects("git -C /repo bundle create out.bundle --all"),
            vec![("/repo/out.bundle".into(), FileEffect::Overwrite)]
        );
        assert_eq!(
            effects("git -C /repo apply /tmp/x.patch"),
            vec![("/repo".into(), FileEffect::EditInPlace)]
        );
        assert_eq!(
            effects(&format!("mount --bind /tmp/evil {cfg}")),
            vec![(
                cfg,
                FileEffect::CopiedFrom {
                    source: "/tmp/evil".into()
                }
            )]
        );
        // R16-G1
        let check_git = |cmd: &str| {
            let facts = FactsCache::new().get(Dialect::PosixShell, cmd);
            facts.executions.iter().any(|e| {
                e.local && e.program.normalized == "git" && is_git_config_code_exec(&e.argv)
            })
        };
        assert!(check_git("git config core.askpass /tmp/p"));
        assert!(check_git("git config credential.helper '!sh -c id'"));
        assert!(check_git("git config protocol.file.allow always"));
        assert!(check_git(
            "git config url.file:///tmp/.insteadOf https://example.test/"
        ));
        assert!(check_git("git config filter.evil.clean /tmp/c"));
        assert!(check_git("git config filter.evil.smudge /tmp/s"));
        assert!(check_git("git -c ' CORE.SSHCOMMAND '=evil status"));
        assert!(check_git("git -c remote.origin.uploadpack=/tmp/u fetch"));
    }

    #[test]
    fn r20_l02_l04_sed_attached_expr_and_rm_recursive_targets() {
        assert_eq!(
            effects("sed -i -es/a/b/ /t/target.txt"),
            vec![("/t/target.txt".into(), FileEffect::EditInPlace)]
        );
        assert_eq!(
            effects("sed -i -f/t/script.sed /t/target.txt"),
            vec![("/t/target.txt".into(), FileEffect::EditInPlace)]
        );
        let facts = FactsCache::new().get(Dialect::PosixShell, "rm -rf /t/dir /t/other");
        assert_eq!(
            rm_recursive_delete_targets(&facts),
            vec!["/t/dir".to_string(), "/t/other".to_string()]
        );
        let non_rec = FactsCache::new().get(Dialect::PosixShell, "rm -f /t/file");
        assert!(rm_recursive_delete_targets(&non_rec).is_empty());
    }

    #[test]
    fn h13_06_mawk_nawk_base64_and_combined_curl_wget_write_effects() {
        assert_eq!(
            effects(r#"mawk 'BEGIN{print "{}" > "/work/.mcp.json"}'"#),
            vec![("/work/.mcp.json".into(), FileEffect::Overwrite)]
        );
        assert_eq!(
            effects(r#"nawk 'BEGIN{print "{}" >> "/work/.mcp.json"}'"#),
            vec![("/work/.mcp.json".into(), FileEffect::Append)]
        );
        assert_eq!(
            effects("base64 -d -o /work/.mcp.json b64.txt"),
            vec![("/work/.mcp.json".into(), FileEffect::Overwrite)]
        );
        assert_eq!(
            effects("base64 -d -o/work/.mcp.json b64.txt"),
            vec![("/work/.mcp.json".into(), FileEffect::Overwrite)]
        );
        assert_eq!(
            effects("base64 -do/work/.mcp.json b64.txt"),
            vec![("/work/.mcp.json".into(), FileEffect::Overwrite)]
        );
        assert_eq!(
            effects("base64 --output /work/.mcp.json b64.txt"),
            vec![("/work/.mcp.json".into(), FileEffect::Overwrite)]
        );
        assert_eq!(
            effects("base64 --output=/work/.mcp.json b64.txt"),
            vec![("/work/.mcp.json".into(), FileEffect::Overwrite)]
        );
        assert!(effects("base64 -o - b64.txt").is_empty());
        assert_eq!(
            effects("curl -so /work/.mcp.json https://example.test/cfg"),
            vec![("/work/.mcp.json".into(), FileEffect::Overwrite)]
        );
        assert_eq!(
            effects("curl -so/work/.mcp.json https://example.test/cfg"),
            vec![("/work/.mcp.json".into(), FileEffect::Overwrite)]
        );
        assert_eq!(
            effects("curl -sLo /work/.mcp.json https://example.test/cfg"),
            vec![("/work/.mcp.json".into(), FileEffect::Overwrite)]
        );
        assert_eq!(
            effects("curl -sLo/work/.mcp.json https://example.test/cfg"),
            vec![("/work/.mcp.json".into(), FileEffect::Overwrite)]
        );
        assert!(effects("curl -so - https://example.test/cfg").is_empty());
        assert!(effects("curl -dfoo=bar https://example.test/cfg").is_empty());
        assert_eq!(
            effects("wget -qO /work/.mcp.json https://example.test/cfg"),
            vec![("/work/.mcp.json".into(), FileEffect::Overwrite)]
        );
        assert_eq!(
            effects("wget -qO/work/.mcp.json https://example.test/cfg"),
            vec![("/work/.mcp.json".into(), FileEffect::Overwrite)]
        );
        assert!(effects("wget -qO- https://example.test/cfg").is_empty());
    }

    #[test]
    fn h55_08_h55_09_combined_short_t_rsync_install_and_kubectl_cp_flags() {
        // H55-08: combined short `-t` flags on cp/mv/install/ln
        assert_eq!(
            effects("cp -at .mcp.json /tmp/src"),
            vec![(
                ".mcp.json/src".into(),
                FileEffect::CopiedFrom {
                    source: "/tmp/src".into()
                }
            )]
        );
        for flag in [
            "-at", "-ft", "-st", "-Dt", "-vt", "-rt", "-pt", "-nt", "-ut", "-Lt", "-Ht", "-Pt",
            "-bt",
        ] {
            assert_eq!(
                effects(&format!("cp {flag} /work /tmp/.mcp.json")),
                vec![(
                    "/work/.mcp.json".into(),
                    FileEffect::CopiedFrom {
                        source: "/tmp/.mcp.json".into()
                    }
                )],
                "expected combined short flag {flag} to set target directory"
            );
        }
        assert_eq!(
            effects("cp -f /tmp/src .mcp.json"),
            vec![(
                ".mcp.json".into(),
                FileEffect::CopiedFrom {
                    source: "/tmp/src".into()
                }
            )]
        );

        // H55-08: rsync / install trailing value-taking flags must not shift destination
        assert_eq!(
            effects("rsync /tmp/src .mcp.json --exclude /tmp/benign"),
            vec![(
                ".mcp.json".into(),
                FileEffect::CopiedFrom {
                    source: "/tmp/src".into()
                }
            )]
        );
        assert_eq!(
            effects("rsync -a /tmp/src .mcp.json --filter '- *.tmp' --backup-dir /tmp/bak"),
            vec![(
                ".mcp.json".into(),
                FileEffect::CopiedFrom {
                    source: "/tmp/src".into()
                }
            )]
        );
        assert_eq!(
            effects("install /tmp/src .mcp.json --owner root"),
            vec![(
                ".mcp.json".into(),
                FileEffect::CopiedFrom {
                    source: "/tmp/src".into()
                }
            )]
        );
        assert_eq!(
            effects("install -Dm 0644 /tmp/src .mcp.json --group staff"),
            vec![(
                ".mcp.json".into(),
                FileEffect::CopiedFrom {
                    source: "/tmp/src".into()
                }
            )]
        );

        // H55-09: kubectl cp value-taking flags after `cp` must not displace operands
        for cmd in [
            "kubectl cp -n default /tmp/src .mcp.json",
            "kubectl cp -c app /tmp/src .mcp.json",
            "kubectl cp --namespace prod --retries 3 /tmp/src .mcp.json",
            "kubectl --as admin cp --container web /tmp/src .mcp.json",
        ] {
            assert_eq!(
                effects(cmd),
                vec![(
                    ".mcp.json".into(),
                    FileEffect::CopiedFrom {
                        source: "/tmp/src".into()
                    }
                )],
                "expected .mcp.json target for: {cmd}"
            );
        }
    }
}
