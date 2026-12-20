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
    for execution in facts.executions.iter().filter(|execution| execution.local) {
        targets.extend(execution_effects(execution));
    }
    targets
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
        "truncate" => each(
            operands(argv, &["-s", "--size", "-r", "--reference"]),
            FileEffect::Truncate,
        ),
        "rm" | "unlink" | "shred" | "rmdir" => each(operands(argv, &[]), FileEffect::Delete),
        // `find -delete` (or `-exec`/`-execdir`/`-ok`/`-okdir` running a
        // destructive command) affects the leading path roots it searches. A
        // missing path means the current directory.
        "find" if find_is_destructive(argv) => {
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
            each(roots, FileEffect::Delete)
        }
        "sed" | "gsed"
            if short_flag(argv, 'i')
                || argv
                    .iter()
                    .any(|word| word == "--in-place" || word.starts_with("--in-place=")) =>
        {
            let mut files = operands(argv, &["-e", "-f", "--expression", "--file"]);
            // Without `-e`/`-f`, the first operand is the script itself.
            let scripted = argv.iter().any(|word| {
                matches!(word.as_str(), "-e" | "-f" | "--expression" | "--file")
                    || word.starts_with("--expression=")
                    || word.starts_with("--file=")
            });
            if !scripted && !files.is_empty() {
                files.remove(0);
            }
            each(files, FileEffect::EditInPlace)
        }
        "perl" if short_flag(argv, 'i') => each(
            operands(argv, &["-e", "-E", "-M", "-I"]),
            FileEffect::EditInPlace,
        ),
        "dd" => argv
            .iter()
            .filter_map(|word| word.strip_prefix("of="))
            .map(|path| FileEffectTarget {
                path: path.to_string(),
                effect: FileEffect::DdOutput,
                destination: None,
            })
            .collect(),
        "mkdir" => each(operands(argv, &["-m", "--mode"]), FileEffect::MakeDirectory),
        "touch" => each(
            operands(argv, &["-d", "--date", "-t", "-r", "--reference"]),
            FileEffect::Touch,
        ),
        "mv" => copy_or_move(argv, true),
        "cp" | "install" | "rsync" | "ln" => copy_or_move(argv, false),
        _ => Vec::new(),
    }
}

/// Whether a `find` argv deletes or moves matched entries (`-delete`, or
/// `-exec`/`-execdir`/`-ok`/`-okdir` invoking `rm`, `unlink`, `shred`, `rmdir`,
/// or `mv`).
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
                if matches!(base.as_str(), "rm" | "unlink" | "shred" | "rmdir" | "mv") {
                    return true;
                }
                break;
            }
        }
        i += 1;
    }
    false
}

/// Destinations of a copy or move, and for a move its sources too. The
/// destination is the `-t`/`--target-directory` value, else the last operand.
fn copy_or_move(argv: &[String], moving: bool) -> Vec<FileEffectTarget> {
    let mut target_directory = None;
    for (index, word) in argv.iter().enumerate() {
        if word == "--" {
            break;
        }
        if let Some(value) = word.strip_prefix("--target-directory=") {
            target_directory = Some(value);
        } else if word == "-t" || word == "--target-directory" {
            target_directory = argv.get(index + 1).map(String::as_str);
        } else if let Some(value) = word.strip_prefix("-t")
            && !value.is_empty()
        {
            target_directory = Some(value);
        }
    }
    let mut words = operands(
        argv,
        &[
            "-t",
            "--target-directory",
            "-S",
            "--suffix",
            "-m",
            "--mode",
            "-o",
            "-g",
            "-e",
        ],
    );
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
}
