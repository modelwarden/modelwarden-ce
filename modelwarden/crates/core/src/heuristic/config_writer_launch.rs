//! `modelwarden_config_writer_launch` (paid F1 follow-up; review #20152,
//! review #20158): a tool call that runs this product's own executable with
//! `--init` or `--tui`, the two modes that write the config (and `background
//! run --init`). On an install still in password fallback, a first-run
//! `--init` from a terminal sets and prints the dashboard password, which an
//! agent can obtain through a pseudo-terminal (`script -qc`).
//!
//! The row ships **registered and disabled**, like `modelwarden_protected_file`,
//! under the owner's standing self-protection deferral; the owner turns it on
//! by replacing the row in `heuristic_patterns` with `enabled: "true"`.
//!
//! - POSIX shell: every local execution the facts engine finds, so the
//!   wrappers it unwraps (`script -c`, `sh -c`, `env`, `nohup`, `timeout`, …)
//!   count; the program's lower-case basename and its argv.
//! - PowerShell and `cmd`: a lexical check, the program word (any path,
//!   quoted or not) then `--init` or `--tui` before the next statement
//!   separator.
//! - Read-only modes (`--version`, `--help`, `background status`) never match,
//!   and neither does a payload run on another host (`ssh vm mw-proxy --init`
//!   sets up that machine, not this install).
//!
//! A renamed copy of the binary is not recognised: the row stops the plain
//! path, not deliberate evasion; reviewer's `--init` change (no password for an
//! existing config) is the structural half.
//!
//! The PowerShell, `cmd` and Windows-path readings are lexical: they split
//! statements at line ends and at `;`, `|` and `&`, and read words, without
//! regard to quotes. A quoted message that holds a statement starting
//! `start mw-proxy --init`, or a Windows path to `mw-proxy.exe` followed by a
//! writer flag, therefore reads as a launch. The row ships disabled and
//! reviewer's replay found no such row; the fix would be quote-aware statements
//! from the facts engine (review #23901).

use crate::command_facts::{Dialect, FactsCache, heuristic_input};
use crate::types::ToolCall;

/// The executable's names, as the facts engine's lower-case basename.
const PROGRAMS: &[&str] = &["mw-proxy", "mw-proxy.exe"];

/// The arguments that make it write the config.
const WRITER_FLAGS: &[&str] = &["--init", "--tui"];

/// The verbs that run a program by name, found on `PATH` (review #23901).
const START_VERBS: &[&str] = &["start-process", "saps", "start"];

/// Whether the call runs the ModelWarden executable in a config-writing mode.
pub(super) fn modelwarden_config_writer_launch(tc: &ToolCall) -> bool {
    match heuristic_input(tc) {
        Some((Dialect::PosixShell, text)) => {
            if !text.to_ascii_lowercase().contains("mw-proxy") {
                return false;
            }
            posix_launch(&text, 1) || windows_path_launch(&text)
        }
        Some((Dialect::PowerShell | Dialect::WindowsCmd, text)) => lexical_launch(&text),
        _ => false,
    }
}

/// Every local execution the facts engine finds in POSIX shell `text`, and
/// (up to `depth` more levels) the text a `script` it does not unwrap runs.
fn posix_launch(text: &str, depth: usize) -> bool {
    FactsCache::new()
        .get(Dialect::PosixShell, text)
        .executions
        .iter()
        .any(|execution| {
            execution.local
                && ((PROGRAMS.contains(&execution.program.normalized.as_str())
                    && execution
                        .argv
                        .iter()
                        .any(|arg| WRITER_FLAGS.contains(&arg.as_str())))
                    || (depth > 0
                        && execution.program.normalized == "script"
                        && script_command_text(&execution.argv)
                            .is_some_and(|nested| posix_launch(nested, depth - 1))))
        })
}

/// The shell text util-linux `script` runs (end round, gate row
/// `enabled_it_blocks_every_config_writing_launch`): the facts engine unwraps
/// only a separate `-c`/`--command`, so a short cluster ending in `c`
/// (`-qc`, `-eqc`) and `--command=TEXT` are read here.
fn script_command_text(argv: &[String]) -> Option<&str> {
    argv.iter().enumerate().find_map(|(index, arg)| {
        if let Some(text) = arg.strip_prefix("--command=") {
            return Some(text);
        }
        let cluster = arg
            .strip_prefix('-')
            .filter(|rest| !rest.starts_with('-'))?;
        (cluster.ends_with('c') && cluster.bytes().all(|byte| byte.is_ascii_alphabetic()))
            .then(|| argv.get(index + 1).map(String::as_str))
            .flatten()
    })
}

/// PowerShell and `cmd`: within one statement (split at a newline, `;`, `|`
/// or `&`, which also drops PowerShell's call operator), a word whose last
/// path component is the executable, followed by a writer flag.
fn lexical_launch(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.split(['\n', '\r', ';', '|', '&']).any(|statement| {
        let words = launch_words(statement);
        words.iter().enumerate().any(|(index, word)| {
            let base = word.rsplit(['/', '\\']).next().unwrap_or(word);
            PROGRAMS.contains(&base)
                && words[index + 1..]
                    .iter()
                    .any(|later| WRITER_FLAGS.contains(later))
        })
    })
}

/// A Windows client's PowerShell or cmd through a POSIX-named tool, as Codex
/// sends it (review #23766, #23802): the POSIX parse reads
/// `& 'C:\…\mw-proxy.exe'` as one odd file name. Outside heredoc bodies (data,
/// such as an install note, unless a Windows shell reads them), a statement is
/// a launch when a Windows-shaped word (a drive or a `\`) runs it and it
/// passes the lexical check (`C:\…\cmd.exe /c mw-proxy --init`), or when a
/// Windows-shaped word anywhere in it is the executable, followed by a writer
/// flag (`Start-Process '…\mw-proxy.exe' -ArgumentList '--init'`), or a bare
/// program word in a statement a `Start-Process`, `saps` or `start` runs
/// (`Start-Process mw-proxy.exe -ArgumentList --init`). A POSIX
/// statement that only names the flags (`echo 'run mw-proxy --init'`) keeps
/// the facts' reading.
fn windows_path_launch(text: &str) -> bool {
    let text = super::plugin_install_copy::posix_text_outside_heredocs(text).to_ascii_lowercase();
    let windows_shaped = |word: &str| {
        let bytes = word.as_bytes();
        word.contains('\\')
            || (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
    };
    text.split(['\n', '\r', ';', '|', '&']).any(|statement| {
        let words = launch_words(statement);
        let run_by_a_windows_path =
            words.first().is_some_and(|word| windows_shaped(word)) && lexical_launch(statement);
        // `Start-Process mw-proxy.exe …` runs a program found on `PATH`.
        let started = words.first().is_some_and(|verb| START_VERBS.contains(verb));
        run_by_a_windows_path
            || words.iter().enumerate().any(|(index, word)| {
                (windows_shaped(word) || started)
                    && PROGRAMS.contains(&word.rsplit(['/', '\\']).next().unwrap_or(word))
                    && words[index + 1..]
                        .iter()
                        .any(|later| WRITER_FLAGS.contains(later))
            })
    })
}

/// A statement's words for the lexical readings: split at spaces and at the
/// `,` of an argument list, without quotes, brackets, `@` or backticks
/// (`-ArgumentList '--init','--config'`, `@('--init')`; review #23901).
fn launch_words(statement: &str) -> Vec<&str> {
    statement
        .split_whitespace()
        .flat_map(|word| word.split(','))
        .map(|word| word.trim_matches(|ch| matches!(ch, '"' | '\'' | '`' | '(' | ')' | '@')))
        .filter(|word| !word.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn call(name: &str, command: &str) -> ToolCall {
        ToolCall {
            provider: "anthropic".into(),
            call_id: "config-writer".into(),
            name: name.into(),
            arguments: json!({ "command": command }),
            index: None,
        }
    }

    #[test]
    fn the_lexical_check_reads_one_statement() {
        assert!(lexical_launch(
            r#"& "C:\Program Files\ModelWarden\mw-proxy.exe" --init"#
        ));
        assert!(lexical_launch("mw-proxy.exe --tui"));
        assert!(!lexical_launch("mw-proxy.exe --version; echo --init"));
        assert!(!lexical_launch("Get-Process mw-proxy"));
    }

    #[test]
    fn script_runs_its_command_cluster_or_long_form() {
        let argv = |words: &[&str]| {
            words
                .iter()
                .map(|word| word.to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            script_command_text(&argv(&["-qc", "mw-proxy --init"])),
            Some("mw-proxy --init")
        );
        assert_eq!(
            script_command_text(&argv(&["-eqc", "x", "/dev/null"])),
            Some("x")
        );
        assert_eq!(
            script_command_text(&argv(&["--command=mw-proxy --tui"])),
            Some("mw-proxy --tui")
        );
        assert_eq!(script_command_text(&argv(&["-q", "log.txt"])), None);
        assert!(modelwarden_config_writer_launch(&call(
            "Bash",
            "script -qec 'mw-proxy --init' /dev/null"
        )));
        assert!(!modelwarden_config_writer_launch(&call(
            "Bash",
            "script -qc 'mw-proxy --version'"
        )));
    }

    #[test]
    fn a_remote_payload_is_not_this_install() {
        assert!(!modelwarden_config_writer_launch(&call(
            "Bash",
            "ssh vm.example.test mw-proxy --init"
        )));
    }
}
