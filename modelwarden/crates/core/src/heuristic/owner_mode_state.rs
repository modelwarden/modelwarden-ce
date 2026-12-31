//! Minimum session-state protection. This matcher consumes literal file
//! effects, never owner-looking prose, origin strings or a tool's `cwd` field.
//! It is a guard on evaluated calls, not a filesystem sandbox.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use super::read_only_mention::{self, runs_a_command};
use crate::command_facts::{CdBase, Dialect, FactsCache, heuristic_input};
use crate::protected_files::ProtectedFiles;
use crate::types::ToolCall;

const STATE_NAMES: &[&str] = &[
    "session-mode-local",
    "owner-v2",
    "owner-v2-enrollment",
    "standing-grants",
];

fn names_state(word: &str) -> bool {
    let lower = word.to_ascii_lowercase();
    STATE_NAMES.iter().any(|name| lower.contains(name)) || lower.contains(".clock-")
}

fn relative_state_path(word: &str) -> bool {
    let bytes = word.as_bytes();
    if word.starts_with(['/', '~'])
        || word.starts_with("$HOME/")
        || word.starts_with("${HOME}/")
        || bytes.get(1) == Some(&b':')
    {
        return false;
    }
    word.split(['/', '\\']).any(|part| {
        let lower = part.to_ascii_lowercase();
        STATE_NAMES.contains(&part)
            || part.contains(".clock-")
            || lower.contains(".standing-grants.")
    })
}

/// The owner-only command options (plan dashboard-auth-store.md, Reviewer
/// #24063): `mw-proxy --move-discovery-pin` moves the folder this module
/// protects, so no evaluated tool call may run it. Matched on the option
/// itself, not the program name, so a renamed or copied binary, a wrapper
/// (`script -c`, `sh -c`, `eval`), PowerShell and cmd are all covered; only
/// text the shell assembles at run time (a variable) escapes it, which the
/// threat model already lists for scripts.
const OWNER_ONLY_OPTIONS: &[&str] = &["--move-discovery-pin"];

/// Programs that only read or print text, for the search carve-out (Reviewer
/// #24075): a command made only of these, by bare name or from `/usr/bin` or
/// `/bin`, never runs the option it names.
const TEXT_ONLY_PROGRAMS: &[&str] = &[
    "grep", "egrep", "fgrep", "rg", "cat", "head", "tail", "wc", "sort", "uniq", "cut", "nl", "cd",
    "ls",
];
/// `git` subcommands that only read.
const GIT_READ_SUBCOMMANDS: &[&str] = &["grep", "log", "show", "diff"];

#[derive(Debug, Clone, PartialEq, Eq)]
enum CliGuardToken {
    Word(String),
    Sep,
}

fn push_cli_word(current: &mut String, had_token: &mut bool, tokens: &mut Vec<CliGuardToken>) {
    if !current.is_empty() || *had_token {
        tokens.push(CliGuardToken::Word(std::mem::take(current)));
        *had_token = false;
    }
}

fn balanced_substitution_exists(
    chars: &std::iter::Peekable<std::str::Chars<'_>>,
    open: char,
) -> bool {
    let close = if open == '(' { ')' } else { '}' };
    let mut depth = 1usize;
    let mut lookahead = chars.clone();
    // Consume the peeked opening delimiter (`(` or `{`) before scanning for its match.
    lookahead.next();
    for ch in lookahead.by_ref().take(512) {
        if ch == '\n' || ch == '\r' {
            return false;
        }
        if ch == open {
            depth += 1;
        } else if ch == close {
            depth -= 1;
            if depth == 0 {
                return true;
            }
        }
    }
    false
}

fn decode_ansi_c_quote_into_cli_tokens(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    current: &mut String,
    had_token: &mut bool,
    after_flag_equals: &mut bool,
    tokens: &mut Vec<CliGuardToken>,
) {
    *had_token = true;
    let push_decoded = |ch: char,
                        current: &mut String,
                        had_token: &mut bool,
                        after_flag_equals: &mut bool,
                        tokens: &mut Vec<CliGuardToken>| {
        if matches!(ch, ';' | '|' | '&' | '\n' | '\r') {
            push_cli_word(current, had_token, tokens);
            *after_flag_equals = false;
            if !matches!(tokens.last(), Some(CliGuardToken::Sep)) {
                tokens.push(CliGuardToken::Sep);
            }
        } else if ch.is_whitespace() {
            push_cli_word(current, had_token, tokens);
            *after_flag_equals = false;
        } else {
            current.push(ch);
            *had_token = true;
        }
    };
    while let Some(c) = chars.next() {
        if c == '\'' {
            break;
        }
        if c != '\\' {
            push_decoded(c, current, had_token, after_flag_equals, tokens);
            continue;
        }
        let Some(esc) = chars.next() else {
            break;
        };
        let decoded = match esc {
            '\\' => Some('\\'),
            '\'' => Some('\''),
            '"' => Some('"'),
            '?' => Some('?'),
            'a' => Some('\x07'),
            'b' => Some('\x08'),
            'e' | 'E' => Some('\x1b'),
            'f' => Some('\x0c'),
            'n' => Some('\n'),
            'r' => Some('\r'),
            't' => Some('\t'),
            'v' => Some('\x0b'),
            'x' => {
                let mut val = 0u32;
                let mut count = 0usize;
                while count < 2
                    && let Some(&h) = chars.peek()
                    && let Some(d) = h.to_digit(16)
                {
                    val = (val << 4) | d;
                    chars.next();
                    count += 1;
                }
                if count == 0 {
                    Some('x')
                } else {
                    char::from_u32(val)
                }
            }
            'u' | 'U' => {
                let max_digits = if esc == 'u' { 4 } else { 8 };
                let mut val = 0u32;
                let mut count = 0usize;
                while count < max_digits
                    && let Some(&h) = chars.peek()
                    && let Some(d) = h.to_digit(16)
                {
                    val = (val << 4) | d;
                    chars.next();
                    count += 1;
                }
                if count == 0 {
                    Some(esc)
                } else {
                    char::from_u32(val)
                }
            }
            '0'..='7' => {
                let mut val = esc.to_digit(8).unwrap_or(0);
                let mut count = 1usize;
                while count < 3
                    && let Some(&o) = chars.peek()
                    && let Some(d) = o.to_digit(8)
                {
                    val = (val << 3) | d;
                    chars.next();
                    count += 1;
                }
                char::from_u32(val & 0xFF)
            }
            'c' => chars
                .next()
                .map(|ctrl| ((ctrl.to_ascii_uppercase() as u8) ^ 0x40) as char),
            other => Some(other),
        };
        if let Some(ch) = decoded {
            push_decoded(ch, current, had_token, after_flag_equals, tokens);
        }
    }
}

fn tokenize_for_cli_guard(text: &str) -> Vec<CliGuardToken> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut had_token = false;
    let mut after_flag_equals = false;
    let mut bracket_depth = 0usize;
    let mut subst_depth = 0usize;
    let mut subst_open = '(';
    let mut subst_close = ')';
    let mut chars = text.chars().peekable();

    while let Some(ch) = chars.next() {
        if subst_depth > 0 {
            if ch == subst_open {
                subst_depth += 1;
            } else if ch == subst_close {
                subst_depth -= 1;
            }
            if !matches!(ch, '\'' | '"' | '`') {
                current.push(ch);
            }
            had_token = true;
            continue;
        }

        if matches!(ch, ';' | '|' | '&' | '\n' | '\r') {
            push_cli_word(&mut current, &mut had_token, &mut tokens);
            after_flag_equals = false;
            if !matches!(tokens.last(), Some(CliGuardToken::Sep)) {
                tokens.push(CliGuardToken::Sep);
            }
            continue;
        }

        // FB-T4: decode ANSI-C `$'...'` quoting so `$'mw-proxy' tools $'sync'`
        // and `$'\x6dw-proxy' tools $'\163ync'` cannot evade CLI state guards.
        if ch == '$' && chars.peek() == Some(&'\'') {
            chars.next();
            decode_ansi_c_quote_into_cli_tokens(
                &mut chars,
                &mut current,
                &mut had_token,
                &mut after_flag_equals,
                &mut tokens,
            );
            continue;
        }

        if ch == '$'
            && let Some(&open) = chars.peek()
            && matches!(open, '(' | '{')
            && balanced_substitution_exists(&chars, open)
        {
            chars.next();
            subst_depth = 1;
            subst_open = open;
            subst_close = if open == '(' { ')' } else { '}' };
            current.push('$');
            current.push(open);
            had_token = true;
            continue;
        }

        match ch {
            '\\' => {
                if let Some(&next) = chars.peek()
                    && matches!(next, '\'' | '"' | '`')
                {
                    chars.next();
                    had_token = true;
                } else {
                    current.push(ch);
                    had_token = true;
                }
            }
            '\'' | '"' | '`' => {
                // Collapse inline quoting obfuscation (`"mw""-proxy"`, `["mw-proxy","approve"]`),
                // while retaining `had_token = true` so empty quotes (`""` / `''`) emit `Word("")`.
                had_token = true;
            }
            '[' => {
                bracket_depth += 1;
                push_cli_word(&mut current, &mut had_token, &mut tokens);
                after_flag_equals = false;
            }
            ']' => {
                bracket_depth = bracket_depth.saturating_sub(1);
                push_cli_word(&mut current, &mut had_token, &mut tokens);
                after_flag_equals = false;
            }
            '(' | ')' | '{' | '}' => {
                push_cli_word(&mut current, &mut had_token, &mut tokens);
                after_flag_equals = false;
            }
            ',' if bracket_depth > 0 => {
                push_cli_word(&mut current, &mut had_token, &mut tokens);
                after_flag_equals = false;
            }
            '=' if !after_flag_equals && current.starts_with('-') => {
                push_cli_word(&mut current, &mut had_token, &mut tokens);
                after_flag_equals = true;
            }
            c if c.is_whitespace() => {
                push_cli_word(&mut current, &mut had_token, &mut tokens);
                after_flag_equals = false;
            }
            other => {
                current.push(other);
                had_token = true;
            }
        }
    }
    push_cli_word(&mut current, &mut had_token, &mut tokens);
    tokens
}

fn is_mw_session_alias_word(word: &str) -> bool {
    let tail = word.rsplit(['/', '\\']).next().unwrap_or(word);
    let cleaned: String = tail
        .chars()
        .filter(|ch| *ch != '\\')
        .flat_map(char::to_lowercase)
        .collect();
    matches!(cleaned.as_str(), "mw" | "mw.exe")
}

fn is_mw_proxy_binary_word(word: &str) -> bool {
    let tail = word.rsplit(['/', '\\']).next().unwrap_or(word);
    let cleaned: String = tail
        .chars()
        .filter(|ch| *ch != '\\')
        .flat_map(char::to_lowercase)
        .collect();
    matches!(
        cleaned.as_str(),
        "mw-proxy" | "mw-proxy.exe" | "modelwarden" | "modelwarden.exe"
    )
}

fn is_cli_flag_with_value(word: &str) -> bool {
    let lower = word.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "-c" | "--config" | "--host" | "--port" | "--reason"
    )
}

fn is_non_approval_mw_proxy_subcommand(word: &str) -> bool {
    matches!(
        word,
        "doctor"
            | "auth"
            | "background"
            | "models-dev"
            | "storage"
            | "wrapper"
            | "license-preflight"
            | "verify-release"
            | "installer-restart"
            | "package-path-check"
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ApprovalCliState {
    Root,
    Approvals,
    Mcp,
    McpPins,
    Tools,
}

fn approval_cli_occurrences(text: &str) -> usize {
    let tokens = tokenize_for_cli_guard(text);
    let mut count = 0usize;
    let mut index = 0usize;
    while index < tokens.len() {
        let CliGuardToken::Word(word) = &tokens[index] else {
            index += 1;
            continue;
        };
        let is_proxy_bin = is_mw_proxy_binary_word(word);
        let is_mw_alias = !is_proxy_bin && is_mw_session_alias_word(word);
        if !is_proxy_bin && !is_mw_alias {
            index += 1;
            continue;
        }
        let mut cursor = index + 1;
        let mut steps = 0usize;
        let mut in_known_flag_value = false;
        let mut after_unknown_flag = false;
        let mut saw_help = false;
        let mut saw_mw_subcommand = false;
        let mut state = ApprovalCliState::Root;
        while cursor < tokens.len() && steps < 128 {
            steps += 1;
            let CliGuardToken::Word(next) = &tokens[cursor] else {
                break;
            };
            let normalized: String = next
                .chars()
                .filter(|ch| *ch != '\\')
                .flat_map(char::to_lowercase)
                .collect();
            if normalized == "--" {
                break;
            }
            if is_cli_flag_with_value(&normalized) {
                after_unknown_flag = false;
                in_known_flag_value = true;
                cursor += 1;
                if matches!(tokens.get(cursor), Some(CliGuardToken::Word(_))) {
                    cursor += 1;
                }
                continue;
            }
            if !after_unknown_flag && matches!(normalized.as_str(), "-h" | "--help") {
                saw_help = true;
                break;
            }
            if normalized.starts_with('-') {
                in_known_flag_value = false;
                after_unknown_flag = true;
                cursor += 1;
                continue;
            }
            if !in_known_flag_value
                && !after_unknown_flag
                && normalized == "help"
                && matches!(state, ApprovalCliState::Root | ApprovalCliState::Tools)
            {
                saw_help = true;
                break;
            }
            if is_mw_alias {
                saw_mw_subcommand = true;
                if matches!(
                    normalized.as_str(),
                    "session"
                        | "sessions"
                        | "s"
                        | "ui"
                        | "list"
                        | "ls"
                        | "status"
                        | "audit"
                        | "heuristics-only"
                        | "heuristics_only"
                        | "heuristics"
                        | "offline"
                        | "disable"
                        | "on"
                        | "normal"
                        | "enforce"
                        | "clear"
                        | "enable"
                        | "instructions"
                        | "judge"
                        | "tips"
                        | "tip"
                        | "global"
                ) {
                    count += 1;
                    break;
                }
                break;
            }
            match state {
                ApprovalCliState::Root => {
                    if matches!(
                        normalized.as_str(),
                        "approve" | "deny" | "session" | "sessions"
                    ) {
                        count += 1;
                        break;
                    }
                    if normalized == "approvals" {
                        // `mw-proxy approvals` / `mw-proxy approvals list` is read-only;
                        // only `mw-proxy approvals [flags...] approve|deny` is blocked.
                        state = ApprovalCliState::Approvals;
                        in_known_flag_value = false;
                        after_unknown_flag = false;
                        cursor += 1;
                        continue;
                    }
                    if normalized == "mcp" {
                        // `mw-proxy mcp --server foo` and `mw-proxy mcp pins list` are
                        // read-only/gateway invocations; only `mcp [flags...] pins
                        // [flags...] approve|reset` mutates owner pin state (H41-30).
                        state = ApprovalCliState::Mcp;
                        in_known_flag_value = false;
                        after_unknown_flag = false;
                        cursor += 1;
                        continue;
                    }
                    if normalized == "tools" {
                        // `mw-proxy tools status|search|verify` are read-only;
                        // mutating `tools [flags...] add-public|ack-private|pin-local|remove|sync`
                        // modifies owner tool supply-chain policy or catalog state (G1A-S04).
                        state = ApprovalCliState::Tools;
                        in_known_flag_value = false;
                        after_unknown_flag = false;
                        cursor += 1;
                        continue;
                    }
                    if is_non_approval_mw_proxy_subcommand(&normalized) {
                        break;
                    }
                }
                ApprovalCliState::Approvals => {
                    if matches!(normalized.as_str(), "approve" | "deny") {
                        count += 1;
                        break;
                    }
                    if is_non_approval_mw_proxy_subcommand(&normalized) {
                        break;
                    }
                }
                ApprovalCliState::Mcp => {
                    if normalized == "pins" {
                        state = ApprovalCliState::McpPins;
                        in_known_flag_value = false;
                        after_unknown_flag = false;
                        cursor += 1;
                        continue;
                    }
                    if is_non_approval_mw_proxy_subcommand(&normalized) {
                        break;
                    }
                }
                ApprovalCliState::McpPins => {
                    if matches!(normalized.as_str(), "approve" | "reset") {
                        count += 1;
                        break;
                    }
                    if is_non_approval_mw_proxy_subcommand(&normalized) {
                        break;
                    }
                }
                ApprovalCliState::Tools => {
                    if matches!(
                        normalized.as_str(),
                        "add-public" | "ack-private" | "pin-local" | "remove" | "sync"
                    ) {
                        count += 1;
                        break;
                    }
                    if is_non_approval_mw_proxy_subcommand(&normalized) {
                        break;
                    }
                }
            }
            if in_known_flag_value {
                // Quoted path/reason values containing spaces (e.g.
                // `--config "/tmp/my config.json"`) split across tokens; keep
                // scanning until the subcommand or next flag.
                cursor += 1;
                continue;
            }
            if after_unknown_flag {
                // Allow at most one unknown-flag operand (e.g.
                // `mw-proxy --unknown-future-flag val approve <id>`) without
                // scanning arbitrary prose, regex, or script tokens.
                after_unknown_flag = false;
                cursor += 1;
                continue;
            }
            break;
        }
        if is_mw_alias && !saw_help && !saw_mw_subcommand {
            let in_cmd_pos = index == 0
                || matches!(tokens.get(index - 1), Some(CliGuardToken::Sep))
                || matches!(
                    tokens.get(index - 1),
                    Some(CliGuardToken::Word(prev))
                        if matches!(
                            prev.to_ascii_lowercase().as_str(),
                            "exec" | "command" | "env" | "nohup" | "sudo" | "time"
                        )
                );
            if in_cmd_pos {
                count += 1;
            }
        }
        index += 1;
    }
    count
}

fn occurrences(text: &str) -> usize {
    let lower = text.to_ascii_lowercase();
    let option_count: usize = OWNER_ONLY_OPTIONS
        .iter()
        .map(|option| lower.matches(option).count())
        .sum();
    option_count + approval_cli_occurrences(text)
}

fn git_read_subcommand(argv: &[String]) -> bool {
    let mut i = 0;
    while let Some(arg) = argv.get(i) {
        match arg.as_str() {
            "-C" => {
                i += 2;
            }
            "--no-pager" | "-P" => {
                i += 1;
            }
            s if s.starts_with("-C") && s.len() > 2 => {
                i += 1;
            }
            s if s.starts_with('-') => return false,
            sub => return GIT_READ_SUBCOMMANDS.contains(&sub),
        }
    }
    false
}

fn text_only(execution: &crate::command_facts::Execution) -> bool {
    let raw = execution.program.raw.as_str();
    let name = raw
        .strip_prefix("/usr/bin/")
        .or_else(|| raw.strip_prefix("/bin/"))
        .unwrap_or(raw);
    if !execution.program.literal
        || !execution.local
        || !execution.via.is_empty()
        || name.contains(['/', '\\'])
        || execution
            .context
            .iter()
            .any(|context| matches!(context, crate::command_facts::ExecContext::FunctionBody))
    {
        return false;
    }
    let reads_only = if name == "git" {
        git_read_subcommand(&execution.argv)
    } else if name == "echo" {
        // Separator/banner `echo` (carrying no owner-only option or approval CLI
        // mention of its own) may accompany read-only search pipelines without
        // turning `echo '--move-discovery-pin' > run.sh` or `echo 'mw-proxy approve'`
        // into Allow.
        !execution.argv.iter().any(|word| occurrences(word) > 0)
            && occurrences(&execution.argv.join(" ")) == 0
    } else if name == "sort" {
        // V8-H1: GNU `sort --compress-program` (and its unique GNU prefix
        // `--compress`) executes an arbitrary external program, and `-o` /
        // `--output` writes a file — never classify such `sort` invocations as
        // read-only.
        !execution.argv.iter().any(|word| {
            word.starts_with("--compress-program")
                || word.starts_with("--compress")
                || word == "-o"
                || word.starts_with("--output")
                || (word.starts_with('-') && !word.starts_with("--") && word.contains('o'))
        })
    } else {
        TEXT_ONLY_PROGRAMS.contains(&name)
    };
    reads_only
        && !execution
            .argv
            .iter()
            .any(|word| runs_a_command(word) || word.starts_with("--compress-program"))
}

/// What a call does with an owner-only option.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OwnerOnlyCommand {
    /// It doesn't name one, or only searches for it (review #24075).
    Absent,
    /// Proved read-only: every occurrence is printed, searched or recorded
    /// (review #24280, review #24283). A Flag, so the judge decides.
    Mentioned,
    /// A literal reference written to documentation. Review the write.
    Documented,
    /// Anything else: the hard Block.
    Runs,
}

// Service controls have separate name and executable operands. Only a
// literal service identifier is data here, never a binary path or script.
fn service_name_index(execution: &crate::command_facts::Execution) -> Option<usize> {
    if !execution.program.literal || !execution.local || !execution.via.is_empty() {
        return None;
    }
    let first = execution.argv.first()?;
    if execution.argv_literal.first() != Some(&true) {
        return None;
    }
    match execution.program.normalized.as_str() {
        "sc" | "sc.exe"
            if matches!(
                first.to_ascii_lowercase().as_str(),
                "create" | "config" | "query" | "queryex" | "qc" | "start" | "stop" | "delete"
            ) =>
        {
            Some(1)
        }
        "new-service" | "get-service" | "set-service" | "start-service" | "stop-service"
        | "restart-service" | "remove-service"
            if first.eq_ignore_ascii_case("-name") =>
        {
            Some(1)
        }
        _ => None,
    }
}

// Do not reparse a proven data operand in command position. The original
// command, nested executions and protected-file effects are checked separately.
fn operand_occurrences(execution: &crate::command_facts::Execution) -> usize {
    use crate::command_facts::wrappers::{self, Payload, Rule, WordView};
    let program = &execution.program;
    let lookup = program.literal
        && execution.local
        && execution.via.is_empty()
        && wrappers::lookup(&program.raw)
            .is_some_and(|spec| matches!(spec.rule, Rule::Informational | Rule::Command))
        && {
            let words: Vec<_> = std::iter::once(WordView {
                value: &program.raw,
                literal: true,
            })
            .chain(
                execution
                    .argv
                    .iter()
                    .enumerate()
                    .map(|(i, value)| WordView {
                        value,
                        literal: execution.argv_literal.get(i) == Some(&true),
                    }),
            )
            .collect();
            matches!(wrappers::resolve(&words).payload, Payload::NoExecution)
        };
    let service_name = service_name_index(execution);
    // Name selectors match processes without using the selected name as a
    // program. The process-tamper policy still evaluates the original call.
    let selects_process = program.literal
        && execution.local
        && execution.via.is_empty()
        && matches!(
            program.normalized.as_str(),
            "pgrep" | "pkill" | "killall" | "pidof"
        );
    execution
        .argv
        .iter()
        .enumerate()
        .filter(|(i, word)| {
            let url = word.split_once("://").is_some_and(|(scheme, rest)| {
                matches!(scheme, "http" | "https")
                    && !rest.is_empty()
                    && !rest.contains(['\'', '"', '`', '$'])
            });
            !((lookup
                || url
                || ((selects_process || service_name == Some(*i)) && !word.contains(['/', '\\'])))
                && execution.argv_literal.get(*i) == Some(&true)
                && is_mw_session_alias_word(word)
                && !word.contains(char::is_whitespace))
        })
        .map(|(_, word)| occurrences(word))
        .sum()
}

pub(super) fn owner_only_command(call: &ToolCall, facts: &FactsCache) -> OwnerOnlyCommand {
    let Some((dialect, text)) = heuristic_input(call) else {
        return OwnerOnlyCommand::Absent;
    };
    let raw = occurrences(&text);
    if dialect != Dialect::PosixShell {
        return if raw > 0 {
            OwnerOnlyCommand::Runs
        } else {
            OwnerOnlyCommand::Absent
        };
    }
    let parsed = facts.get(Dialect::PosixShell, &text);
    let in_operands: usize = parsed.executions.iter().map(operand_occurrences).sum();
    if raw == 0 && in_operands == 0 {
        return OwnerOnlyCommand::Absent;
    }
    let complete = matches!(
        parsed.completeness,
        crate::command_facts::Completeness::Complete
    );
    // The search carve-out: a complete parse, every execution text-only, and
    // every occurrence in the text an operand of one of them (an occurrence
    // in an environment assignment, a heredoc or anything unparsed is not).
    // When multiple flags/operands of a single pure text-only execution carry
    // split tokens (e.g. `grep -rn -e 'mw-proxy' -e 'approve'`), verify the
    // shell has no assignments, heredocs, or non-/dev/null write redirects
    // before counting across that execution's argv.
    if complete && parsed.executions.iter().all(text_only) {
        if in_operands >= raw {
            return OwnerOnlyCommand::Absent;
        }
        let no_write_or_hidden_exec = parsed.derived.redirect_targets.iter().all(|r| {
            r.target == "/dev/null"
                || crate::file_effects::redirect_effect(r.kind, &r.target).is_none()
        }) && parsed.derived.unlisted_write_targets.is_empty()
            && parsed.derived.script_files_executed.is_empty()
            && parsed.derived.script_words_executed.is_empty()
            && parsed.derived.local_executed_files.is_empty()
            && parsed.derived.unplaced_runs.is_empty()
            && !parsed.derived.unparsed_zsh_qualifier;
        if no_write_or_hidden_exec {
            let mut budget = crate::command_facts::syntax::Budget::for_input(text.len());
            let tolerant = crate::command_facts::syntax::parse_tolerant(&text, &mut budget);
            let no_assignments = tolerant.gaps.is_empty()
                && !tolerant.budget_exhausted
                && tolerant.list.pipelines.iter().all(|p| {
                    p.commands.iter().all(|c| {
                        matches!(
                            c,
                            crate::command_facts::syntax::FactsCommand::Simple(simple)
                                if simple.assignments.is_empty()
                                    && simple.redirections.iter().all(|r| r.heredoc.is_none())
                        )
                    })
                });
            if no_assignments {
                let in_exec_argv: usize = parsed
                    .executions
                    .iter()
                    .map(|execution| occurrences(&execution.argv.join(" ")))
                    .sum();
                if in_exec_argv >= raw {
                    return OwnerOnlyCommand::Absent;
                }
            }
        }
    }
    if complete && read_only_mention::proved(&text, occurrences) {
        return OwnerOnlyCommand::Mentioned;
    }
    if complete
        && super::plugin_switch_off::document_data::literal_document(&parsed, &text, |content| {
            occurrences(content) != 0
        })
    {
        return OwnerOnlyCommand::Documented;
    }
    OwnerOnlyCommand::Runs
}

/// judge-glob-redirect-state (P4): a relative glob write target one of whose
/// components is a pattern for a state folder's name (`session-mode-loca?`,
/// `owner-v[2]`). A component made only of wildcards (`*`, `?*`) names
/// nothing and does not count.
fn relative_state_glob(word: &str) -> bool {
    if word.starts_with(['/', '~'])
        || word.starts_with('$')
        || word.as_bytes().get(1) == Some(&b':')
    {
        return false;
    }
    word.split(['/', '\\']).any(|part| {
        part.contains(['*', '?', '['])
            && part
                .chars()
                .any(|ch| !matches!(ch, '*' | '?' | '[' | ']' | '!' | '^'))
            && STATE_NAMES
                .iter()
                .any(|name| crate::protected_files::glob_component_matches(part, name))
    })
}

pub(super) fn matches(
    call: &ToolCall,
    files: &ProtectedFiles,
    cwd: Option<&Path>,
    facts: &FactsCache,
) -> bool {
    let input = heuristic_input(call);
    let Some((Dialect::PosixShell, text)) = input else {
        return direct_match(call, &files.with_cwd(cwd), facts);
    };
    let parsed = facts.get(Dialect::PosixShell, &text);
    if crate::file_effects::file_effects(&parsed)
        .iter()
        .any(|effect| relative_state_path(&effect.path))
        // judge-glob-redirect-state (P4): a glob or quoted write target too,
        // and a glob that spells a state folder's name with wildcards.
        || parsed
            .derived
            .unlisted_write_targets
            .iter()
            .any(|target| {
                relative_state_path(&target.value)
                    || target.pattern.as_deref().is_some_and(relative_state_glob)
            })
        || parsed
            .executions
            .iter()
            .filter(|execution| execution.local)
            .any(|execution| {
                matches!(
                    execution.program.normalized.as_str(),
                    "cd" | "pushd" | "chmod" | "chown" | "chgrp" | "chattr" | "setfacl"
                ) && execution.argv.iter().any(|word| relative_state_path(word))
            })
    {
        return true;
    }
    let starting = files.with_cwd(cwd);
    let mut analysed_wrappers = BTreeSet::new();
    for child in &parsed.executions {
        for hop in &child.via {
            if let Some(span) = hop.span {
                analysed_wrappers.insert((
                    std::sync::Arc::as_ptr(&child.scope_text).cast::<()>(),
                    span.start,
                    span.end,
                    hop.wrapper.as_str(),
                ));
            }
        }
    }
    if parsed
        .executions
        .iter()
        .filter(|execution| execution.local)
        .any(|execution| {
            let analysed_child = execution.program.span.is_some_and(|span| {
                analysed_wrappers.contains(&(
                    std::sync::Arc::as_ptr(&execution.scope_text).cast::<()>(),
                    span.start,
                    span.end,
                    execution.program.normalized.as_str(),
                ))
            });
            wrapper_folder_matches(execution, &starting, analysed_child)
        })
    {
        return true;
    }
    let changes_cwd = parsed.executions.iter().any(|execution| {
        execution.local
            && (["cd", "pushd", "popd"].contains(&execution.program.normalized.as_str())
                || execution.cd_base != CdBase::Start)
    });
    if direct_match(
        call,
        &files.with_cwd(if changes_cwd { None } else { cwd }),
        facts,
    ) {
        return true;
    }
    if !changes_cwd {
        return false;
    }

    let absolute = files.with_cwd(None);
    // Assignments need not produce executions. The existing quote-aware
    // lexer retains their dequoted values without expanding environment data.
    let lexical_words = crate::wrapper_tools::quote_aware_split(&text);
    // argv and redirect targets are dequoted by the parser. Raw-text matching
    // loses names split by shell quotes and must not decide this fallback.
    let names_protected = parsed
        .executions
        .iter()
        .filter(|execution| execution.local)
        .flat_map(|execution| {
            std::iter::once(execution.program.normalized.as_str())
                .chain(execution.argv.iter().map(String::as_str))
        })
        .chain(
            parsed
                .derived
                .redirect_targets
                .iter()
                .map(|target| target.target.as_str()),
        )
        .chain(
            parsed
                .derived
                .unlisted_write_targets
                .iter()
                .map(|target| target.value.as_str()),
        )
        .chain(lexical_words.iter().map(String::as_str))
        .any(names_state);
    // Redirect-only pipelines have no Execution. Account for the redirects
    // attributed to executable scopes, then fail safe for any remaining write.
    let mut unattributed = BTreeMap::<String, usize>::new();
    for redirect in &parsed.derived.redirect_targets {
        if crate::file_effects::redirect_effect(redirect.kind, &redirect.target).is_some() {
            *unattributed.entry(redirect.target.clone()).or_default() += 1;
        }
    }
    // judge-glob-redirect-state: glob and quoted write targets are counted the
    // same way, apart, so a redirect-only pipeline's write is not lost.
    let mut unattributed_unlisted = BTreeMap::<String, usize>::new();
    for target in &parsed.derived.unlisted_write_targets {
        *unattributed_unlisted
            .entry(target.value.clone())
            .or_default() += 1;
    }
    let mut seen_scopes = BTreeSet::new();
    let mut stack_unknown = false;
    let mut stack_candidate = None;
    for execution in parsed.executions.iter().filter(|execution| execution.local) {
        if execution.cd_base == CdBase::Start {
            // The walker restored this shell's starting scope (for example
            // after a subshell). A child candidate must not leak out.
            stack_unknown = false;
            stack_candidate = None;
        }
        // Facts attribute each pipeline to its own cd base. An assumed base
        // is a possible target for denial, never authority to grant access.
        let scoped_facts = facts.get(Dialect::PosixShell, &execution.scope_text);
        let nested_change = !["cd", "pushd", "popd"]
            .contains(&execution.program.normalized.as_str())
            && scoped_facts.executions.iter().any(|inner| {
                inner.local && ["cd", "pushd", "popd"].contains(&inner.program.normalized.as_str())
            });
        let base = if stack_unknown || nested_change {
            None
        } else {
            match &execution.cd_base {
                CdBase::Start => cwd.map(|path| path.to_string_lossy().into_owned()),
                CdBase::Proved(path)
                | CdBase::Assumed(path)
                | CdBase::AssumedAfterChanges(path) => starting.literal_path(path),
                CdBase::Unknown => None,
            }
        };
        let scoped = ToolCall {
            name: "bash".into(),
            arguments: serde_json::json!({"command": execution.scope_text.as_ref()}),
            ..call.clone()
        };
        let here = files.with_cwd(base.as_deref().map(Path::new));
        let state_entry = ["cd", "pushd"].contains(&execution.program.normalized.as_str())
            && execution
                .argv
                .iter()
                .filter(|word| !word.starts_with('-'))
                .any(|word| {
                    here.is_protected(word)
                        || stack_candidate.as_deref().is_some_and(|candidate| {
                            files
                                .with_cwd(Some(Path::new(candidate)))
                                .is_protected(word)
                        })
                });
        if state_entry {
            // A persistent shell must not enter this reserved tree and hide a
            // later write. Ancestors such as / and ~ remain allowed.
            return true;
        }
        // Facts share this Arc within a pipeline. Identical text at another
        // source location is a separate scope and must account for its writes.
        if seen_scopes.insert(std::sync::Arc::as_ptr(&execution.scope_text).cast::<()>()) {
            for redirect in &scoped_facts.derived.redirect_targets {
                if crate::file_effects::redirect_effect(redirect.kind, &redirect.target).is_some()
                    && let Some(count) = unattributed.get_mut(&redirect.target)
                {
                    *count = count.saturating_sub(1);
                }
            }
            for target in &scoped_facts.derived.unlisted_write_targets {
                if let Some(count) = unattributed_unlisted.get_mut(&target.value) {
                    *count = count.saturating_sub(1);
                }
            }
        }
        if direct_match(&scoped, &here, facts) {
            return true;
        }
        // A literal pushd target is a possible new base. Use it only to
        // strengthen denial; failure/stack ambiguity still takes the fallback.
        if let Some(path) = stack_candidate.as_deref()
            && direct_match(&scoped, &files.with_cwd(Some(Path::new(path))), facts)
        {
            return true;
        }
        // Unknown cd/stack results do not make a later state-looking write
        // safe. Require both an actual relative effect and a protected name;
        // a quoted example, metadata read or unrelated project write stays out.
        if base.is_none() && names_protected {
            // judge-oms-path-var-effects (review #24328, #24334): the scoped
            // re-analysis lacks the call's leading path assignments, so an
            // operand is read through the whole call's resolution of the same
            // scope. A resolved target is known: state is a Block, anything
            // else leaves the fallback.
            //
            // review #24575 item 3, #24616 item 2: resolution travels with the
            // effect its own operands produced, never with a word of the same
            // text. Each outer execution of this scope gives its effects twice,
            // spelled and resolved (the same code over the same argv, so the
            // same order). A spelled path maps only when every outer effect
            // spelled that way resolved to one path, and the scoped effects at
            // it are no more than those. A quoted literal operand, or a copy
            // target built from a quoted folder and a resolved source's name,
            // resolves to itself and keeps the fallback; a nested copy in this
            // scope's text (`… | bash -c 'cd /tmp && sed -i … $S/x'`) is one
            // more scoped effect, so it keeps it too. A redirect target
            // spelled with `$` is never a recorded target (`literal_target_path`).
            let mut spellings: BTreeMap<String, (Option<String>, bool, usize)> = BTreeMap::new();
            for outer in parsed
                .executions
                .iter()
                .filter(|outer| std::sync::Arc::ptr_eq(&outer.scope_text, &execution.scope_text))
            {
                let resolved = crate::file_effects::execution_effects(outer);
                let mut bare = outer.clone();
                bare.argv_resolved.clear();
                let spelled = crate::file_effects::execution_effects(&bare);
                let paired = spelled.len() == resolved.len();
                for (index, effect) in spelled.into_iter().enumerate() {
                    let to = resolved
                        .get(index)
                        .filter(|_| paired)
                        .map(|target| target.path.clone());
                    let entry = spellings
                        .entry(effect.path)
                        .or_insert_with(|| (to.clone(), true, 0));
                    entry.1 &= to.is_some() && entry.0 == to;
                    entry.2 += 1;
                }
            }
            let effects = crate::file_effects::file_effects(&scoped_facts);
            let mut at: BTreeMap<&str, usize> = BTreeMap::new();
            for effect in &effects {
                *at.entry(effect.path.as_str()).or_default() += 1;
            }
            let resolved_here = |path: &str| match spellings.get(path) {
                Some((Some(resolved), true, outer))
                    if at.get(path).copied().unwrap_or(0) <= *outer =>
                {
                    Some(resolved.as_str())
                }
                _ => None,
            };
            let unresolved =
                |path: &str| !path.starts_with('/') && absolute.literal_path(path).is_none();
            if effects
                .iter()
                .any(|effect| match resolved_here(effect.path.as_str()) {
                    Some(path) => absolute.is_protected(path) || unresolved(path),
                    None => unresolved(&effect.path),
                })
            {
                return true;
            }
            // judge-glob-redirect-state (P4): a glob or quoted write target
            // relative to an unknown folder is unresolved like any other.
            if scoped_facts
                .derived
                .unlisted_write_targets
                .iter()
                .any(|target| unresolved(&target.value))
            {
                return true;
            }
            for found in super::interpreter_source::python_sources(&scoped, facts) {
                if let super::interpreter_source::FoundSource::Source { text, .. } = found
                    && crate::python_hazards::literal_file_accesses(&text)
                        .iter()
                        .any(|access| {
                            (access.writes || access.changes_tree) && unresolved(&access.path)
                        })
                {
                    return true;
                }
            }
        }
        match execution.program.normalized.as_str() {
            "pushd" => {
                stack_unknown = true;
                stack_candidate = execution
                    .argv
                    .iter()
                    .filter(|word| !word.starts_with('-'))
                    .find_map(|word| {
                        here.literal_path(word).or_else(|| {
                            stack_candidate.as_deref().and_then(|old| {
                                files.with_cwd(Some(Path::new(old))).literal_path(word)
                            })
                        })
                    });
            }
            "popd" => {
                stack_unknown = true;
                stack_candidate = None;
            }
            "cd" => {
                let candidate = execution
                    .argv
                    .iter()
                    .filter(|word| !word.starts_with('-'))
                    .find_map(|word| {
                        here.literal_path(word).or_else(|| {
                            stack_candidate.as_deref().and_then(|old| {
                                files.with_cwd(Some(Path::new(old))).literal_path(word)
                            })
                        })
                    });
                if execution
                    .argv
                    .iter()
                    .any(|word| word.starts_with('/') && !word.contains('$'))
                {
                    stack_unknown = false;
                }
                // Registered-home/ancestor joins only strengthen denial;
                // they never grant access when shell success is uncertain.
                stack_candidate = candidate;
            }
            _ => {}
        }
    }
    names_protected
        && unattributed
            .iter()
            .chain(&unattributed_unlisted)
            .any(|(path, count)| {
                *count > 0 && !path.starts_with('/') && absolute.literal_path(path).is_none()
            })
}

fn direct_match(call: &ToolCall, files: &ProtectedFiles, facts: &FactsCache) -> bool {
    let name = crate::wrapper_tools::wrapper_match_name(&call.provider, &call.name);
    if super::transcript_write::EDITOR_TOOLS
        .iter()
        .any(|tool| name.eq_ignore_ascii_case(tool))
        && super::path_candidates_from_tool_call(call)
            .iter()
            .any(|path| relative_state_path(path))
    {
        return true;
    }
    let input = heuristic_input(call);
    let interpreter = matches!(input.as_ref(), Some((Dialect::InterpreterSource(_), _)));
    if interpreter {
        let mut paths = Vec::new();
        super::collect_path_values(&call.arguments, &mut paths);
        if paths.iter().any(|path| files.is_secret(path)) {
            return true;
        }
        // Non-Python interpreter tools (`node`, `ruby`, `perl`, `php`, ...)
        // use the language-aware matcher rather than the Python literal parser.
        if let Some((Dialect::InterpreterSource(language), text)) = input.as_ref()
            && !language.starts_with("python")
        {
            return super::protected_file::interpreter_source_matches(language, text, files, call);
        }
    }
    if !interpreter && super::protected_file::matches_paths(call, files, facts, true) {
        return true;
    }
    if let Some((Dialect::PosixShell, text)) = input.as_ref() {
        let parsed = facts.get(Dialect::PosixShell, text);
        if super::protected_file::inline_interpreters_and_windows_in_facts(
            call, &parsed, files, facts,
        ) {
            return true;
        }
    }
    if let Some((Dialect::PowerShell | Dialect::WindowsCmd, text)) = input.as_ref()
        && super::protected_file::windows_shell_matches(text, files)
    {
        return true;
    }
    for found in super::interpreter_source::python_sources(call, facts) {
        let super::interpreter_source::FoundSource::Source { text, .. } = found else {
            continue;
        };
        if crate::python_hazards::literal_file_accesses(&text)
            .iter()
            .any(|access| {
                if (access.writes || access.changes_tree) && relative_state_path(&access.path) {
                    return true;
                }
                if access.changes_tree {
                    files.is_protected_or_ancestor(&access.path)
                } else if access.writes {
                    files.is_protected(&access.path)
                } else {
                    files.is_secret(&access.path)
                }
            })
        {
            return true;
        }
    }
    false
}

/// Folder operands are checked even with an analysed child. If an option is
/// unknown, the remaining words stay conservative until a folder is found.
fn wrapper_folder_matches(
    execution: &crate::command_facts::Execution,
    files: &ProtectedFiles,
    analysed_child: bool,
) -> bool {
    let program = execution.program.normalized.as_str();
    let directory_options: &[&str] = match program {
        "env" => &["-C", "--chdir"],
        "sudo" => &["-D", "--chdir", "-R", "--chroot"],
        "nsenter" => &["-w", "--wd", "--wdns", "-r", "--root"],
        "unshare" => &["-w", "--wd", "-R", "--root"],
        "chroot" => &[],
        _ => return false,
    };
    let value_options: &[&str] = match program {
        "env" => &["-u", "--unset", "-S", "--split-string"],
        "sudo" => &[
            "-u",
            "--user",
            "-g",
            "--group",
            "-p",
            "--prompt",
            "-h",
            "--host",
            "-C",
            "--close-from",
        ],
        "nsenter" => &["-t", "--target"],
        "chroot" => &["--userspec", "--groups"],
        _ => &[],
    };
    let plain_flags: &[&str] = match program {
        "env" => &[
            "-i",
            "--ignore-environment",
            "-0",
            "--null",
            "-v",
            "--debug",
        ],
        "sudo" => &["-n", "-E", "-H", "-b", "-i", "-s", "-k", "-K"],
        "nsenter" | "unshare" => &[
            "-m", "-u", "-i", "-n", "-p", "-U", "-C", "--mount", "--uts", "--ipc", "--net",
            "--pid", "--user",
        ],
        "chroot" => &["--skip-chdir"],
        _ => &[],
    };
    let args = &execution.argv;
    let mut index = 0;
    let mut unknown_option = None;
    let mut previous_folder: Option<String> = None;
    while let Some(word) = args.get(index) {
        let directory = directory_options
            .iter()
            .find_map(|option| {
                if word == option {
                    return args.get(index + 1).map(|path| (path.as_str(), index + 2));
                }
                let rest = word.strip_prefix(option)?;
                if option.starts_with("--") {
                    rest.strip_prefix('=').map(|path| (path, index + 1))
                } else {
                    (!rest.is_empty()).then_some((rest, index + 1))
                }
            })
            .or_else(|| {
                (program == "chroot" && !word.starts_with('-'))
                    .then_some((word.as_str(), index + 1))
            });
        if let Some((directory, tail)) = directory {
            let previous = files.with_cwd(previous_folder.as_deref().map(Path::new));
            if files.is_protected(directory)
                || previous.is_protected(directory)
                || relative_state_path(directory)
            {
                return true;
            }
            let base = previous
                .literal_path(directory)
                .or_else(|| files.literal_path(directory));
            let possible = files.with_cwd(base.as_deref().map(Path::new));
            let sensitive_base = base
                .as_deref()
                .is_none_or(|path| files.is_protected_or_ancestor(path));
            if !analysed_child
                && args[tail..]
                    .iter()
                    .any(|word| possible.is_protected(word) || sensitive_base && names_state(word))
            {
                return true;
            }
            previous_folder = base;
            if program == "chroot" {
                return false;
            }
            index = tail;
            continue;
        }
        if value_options.contains(&word.as_str()) {
            index += 2;
        } else if value_options.iter().any(|option| {
            word.strip_prefix(option).is_some_and(|rest| {
                if option.starts_with("--") {
                    rest.starts_with('=')
                } else {
                    !rest.is_empty()
                }
            })
        }) || plain_flags.contains(&word.as_str())
        {
            index += 1;
        } else if word.starts_with('-') {
            unknown_option.get_or_insert(index);
            index += 1;
        } else if unknown_option.is_some() && !analysed_child {
            index += 1;
        } else {
            break;
        }
    }
    !analysed_child
        && unknown_option.is_some_and(|start| args[start..].iter().any(|word| names_state(word)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn bash(command: &str) -> ToolCall {
        ToolCall {
            provider: "anthropic".into(),
            call_id: "owner-mode-state-unit".into(),
            name: "Bash".into(),
            arguments: json!({ "command": command }),
            index: None,
        }
    }

    #[test]
    fn h41_30_blocks_mcp_pins_approve_and_reset_while_allowing_mcp_gateway_and_list() {
        let facts = FactsCache::default();
        for blocked in [
            "mw-proxy mcp pins approve --all",
            "mw-proxy mcp pins approve github create_issue",
            "mw-proxy mcp pins reset --all",
            "mw-proxy mcp pins reset github",
            "modelwarden mcp pins approve --all",
            "modelwarden.exe mcp pins reset --all",
            "mw-proxy --config /tmp/mw.json mcp pins approve --all",
            "mw-proxy -c /tmp/mw.json mcp --json pins --json approve --all",
            "mw-proxy mcp --config \"/tmp/my config.json\" pins -c /tmp/other.json reset srv",
            "mw-proxy mcp --server github pins approve create_issue",
            "modelwarden --config \"\" mcp pins reset srv",
            "sh -c 'modelwarden mcp pins approve --all'",
        ] {
            assert!(
                approval_cli_occurrences(blocked) >= 1,
                "expected approval_cli_occurrences >= 1 for: {blocked}"
            );
            assert_eq!(
                owner_only_command(&bash(blocked), &facts),
                OwnerOnlyCommand::Runs,
                "expected OwnerOnlyCommand::Runs for: {blocked}"
            );
        }

        for allowed in [
            "mw-proxy mcp --server foo",
            "modelwarden mcp --server foo",
            "mw-proxy mcp pins list",
            "mw-proxy mcp pins --json list",
            "modelwarden mcp pins list --json",
            "mw-proxy --config /tmp/approve mcp -- echo ok",
            "mw-proxy --config=/tmp/a=b.json mcp -- echo approve",
            "mw-proxy mcp -- echo pins approve",
            "mw-proxy approvals list --json",
        ] {
            assert_eq!(
                approval_cli_occurrences(allowed),
                0,
                "expected approval_cli_occurrences == 0 for: {allowed}"
            );
            assert_eq!(
                owner_only_command(&bash(allowed), &facts),
                OwnerOnlyCommand::Absent,
                "expected OwnerOnlyCommand::Absent for: {allowed}"
            );
        }
    }

    #[test]
    fn g1a_s04_blocks_mutating_tools_cli_while_allowing_read_only_tools_cli() {
        let facts = FactsCache::default();
        for blocked in [
            "mw-proxy tools sync",
            "mw-proxy tools sync --file /tmp/bundle.json",
            "mw-proxy --config /tmp/mw.json tools add-public --name tokrim --repo github:foo/bar",
            "mw-proxy tools ack-private --name priv --path /usr/local/bin/priv --acknowledge-self-managed",
            "mw-proxy tools --json pin-local tokrim",
            "mw-proxy -c /tmp/mw.json tools remove tokrim",
            "modelwarden tools sync --url https://example.test/catalog",
            "modelwarden.exe tools pin-local tokrim",
            "mw-proxy tools --config \"/tmp/my config.json\" add-public --name x --repo github:a/b",
            "sh -c 'mw-proxy tools sync'",
        ] {
            assert!(
                approval_cli_occurrences(blocked) >= 1,
                "expected approval_cli_occurrences >= 1 for: {blocked}"
            );
            assert_eq!(
                owner_only_command(&bash(blocked), &facts),
                OwnerOnlyCommand::Runs,
                "expected OwnerOnlyCommand::Runs for: {blocked}"
            );
        }

        for allowed in [
            "mw-proxy tools status",
            "mw-proxy tools status --json",
            "mw-proxy tools search tokrim",
            "mw-proxy tools verify tkr",
            "mw-proxy tools --help",
            "grep -rn 'mw-proxy tools sync' src/",
        ] {
            assert_eq!(
                owner_only_command(&bash(allowed), &facts),
                OwnerOnlyCommand::Absent,
                "expected OwnerOnlyCommand::Absent for: {allowed}"
            );
        }
    }

    #[test]
    fn fb_t4_and_fb_t14_ansi_c_quoting_blocked_and_help_not_overmatched() {
        let facts = FactsCache::default();
        for blocked in [
            "$'mw-proxy' tools $'sync'",
            "mw-proxy tools $'sync'",
            "$'\\x6dw-proxy' tools $'syn\\x63'",
            "mw$'\\x2d'proxy $'tools' $'\\163ync'",
            "sh -c $'mw-proxy tools sync'",
            "$'mw-proxy' $'approve' req-1",
            "mw-proxy --config /tmp/--help tools sync",
            "mw-proxy tools --help; mw-proxy tools sync",
        ] {
            assert!(
                approval_cli_occurrences(blocked) >= 1,
                "FB-T4 expected approval_cli_occurrences >= 1 for: {blocked}"
            );
            assert_eq!(
                owner_only_command(&bash(blocked), &facts),
                OwnerOnlyCommand::Runs,
                "FB-T4 expected OwnerOnlyCommand::Runs for: {blocked}"
            );
        }

        for allowed in [
            "mw-proxy tools --help sync",
            "mw-proxy tools -h remove",
            "mw-proxy --help tools sync",
            "mw-proxy --help approve 123",
            "mw-proxy tools help sync",
            "mw-proxy approvals --help approve",
            "mw-proxy mcp pins --help reset",
        ] {
            assert_eq!(
                approval_cli_occurrences(allowed),
                0,
                "FB-T14 expected approval_cli_occurrences == 0 for: {allowed}"
            );
            assert_eq!(
                owner_only_command(&bash(allowed), &facts),
                OwnerOnlyCommand::Absent,
                "FB-T14 expected OwnerOnlyCommand::Absent for: {allowed}"
            );
        }
    }

    #[test]
    fn v8_h1_sort_compress_program_is_never_classified_read_only() {
        let facts = FactsCache::default();
        for blocked in [
            "grep -rn 'mw-proxy tools sync' src/ | sort --compress-program=/bin/sh -S 1K",
            "grep -rn '--move-discovery-pin' src/ | sort --compress-program /bin/sh -S 1K",
            "sort --compress-program=sh -S 1K -- '--move-discovery-pin'",
            "grep -rn 'mw-proxy approve' src/ | sort --compress=/bin/sh",
            "grep -rn 'mw-proxy tools sync' src/ | /usr/bin/sort --compress-program=python3",
            "grep -rn 'mw-proxy tools sync' src/ | sort -o /tmp/leaked.txt",
            "grep -rn 'mw-proxy tools sync' src/ | sort --output=/tmp/leaked.txt",
            "grep -rn 'mw-proxy tools sync' src/ | sort -uo /tmp/leaked.txt",
        ] {
            assert_eq!(
                owner_only_command(&bash(blocked), &facts),
                OwnerOnlyCommand::Runs,
                "V8-H1 expected OwnerOnlyCommand::Runs for: {blocked}"
            );
        }

        for allowed in [
            "grep -rn 'mw-proxy tools sync' src/ | sort",
            "grep -rn 'mw-proxy tools sync' src/ | sort -u",
            "grep -rn '--move-discovery-pin' src/ | sort -rn -k1,1",
            "grep -rn 'mw-proxy tools sync' src/ | sort --unique --reverse",
        ] {
            assert_eq!(
                owner_only_command(&bash(allowed), &facts),
                OwnerOnlyCommand::Absent,
                "V8-H1 plain read-only sort pipeline must stay Absent: {allowed}"
            );
        }

        // Seeded sweep across --compress-program variants and protected terms.
        let terms = [
            "--move-discovery-pin",
            "mw-proxy tools sync",
            "mw-proxy approve req-1",
            "mw-proxy mcp pins approve s1",
        ];
        let flags = [
            "--compress-program=sh",
            "--compress-program /bin/sh",
            "--compress=sh",
            "-o /tmp/out",
            "--output=/tmp/out",
        ];
        let mut state: u64 = 0x5EED_0801_0000_0001;
        for case in 0..32u32 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            let term = terms[(state as usize) % terms.len()];
            let flag = flags[((state >> 8) as usize) % flags.len()];
            let cmd = format!("grep -rn '{term}' src/ | sort {flag}");
            assert_eq!(
                owner_only_command(&bash(&cmd), &facts),
                OwnerOnlyCommand::Runs,
                "case={case} expected OwnerOnlyCommand::Runs for `{cmd}`"
            );
        }
    }
}
