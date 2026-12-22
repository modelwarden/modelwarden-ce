//! Bounded per-part shell AST breakdown for approvals and non-Allow audit rows.
//!
//! Strictly additive and diagnostic:
//! - Never weakens any heuristic `Block`, `HardProtectionReason`, or `Flag`.
//! - Leaves whole-command `CallDigest` untouched (approvals remain 1:1 atomic).
//! - Redacts every snippet, head, env value, and hazard via
//!   `crate::redaction::redact_text_with_keys` *before* UTF-8-safe truncation.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{
    AstError, AstHazardVerdict, CommandAst, HazardReason, MAX_AST_RECURSION_DEPTH, MAX_AST_TOKENS,
    RedirectionKind, Subcommand, TaintSink, TriageOutcome, parse_command, scan_hazards,
    triage_unparseable_syntax,
};
use crate::command_facts::heuristic_input;
use crate::command_normalizer::{CommandNormalizer, normalize_program_head};
use crate::redaction::redact_text_with_keys;
use crate::types::ToolCall;
use crate::wrapper_tools::{first_command_token_strict, wrapper_match_name};

/// Maximum per-part entries emitted in one [`CommandBreakdown`].
pub const MAX_BREAKDOWN_PARTS: usize = 64;
/// Maximum UTF-8 byte length of any single part snippet after redaction.
pub const MAX_PART_SNIPPET_BYTES: usize = 256;
/// Maximum entries in [`CommandBreakdown::global_hazards`].
const MAX_GLOBAL_HAZARDS: usize = 64;
/// Maximum per-part hazard pills emitted on one part.
const MAX_PART_HAZARDS: usize = 16;

const BREAKDOWN_ENV_HAZARDS: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "IFS",
    "BASH_ENV",
    "ENV",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PERL5OPT",
    "RUBYOPT",
    "NODE_OPTIONS",
    "GIT_SSH_COMMAND",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "PATH",
    "CDPATH",
    "SHELLOPTS",
    "BASHOPTS",
];

const BREAKDOWN_DESTRUCTIVE_HEADS: &[&str] = &["rm", "dd", "mkfs", "shred", "fdisk"];
const BREAKDOWN_NETWORK_HEADS: &[&str] = &[
    "curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "scp", "sftp",
];
const BREAKDOWN_INTERPRETER_HEADS: &[&str] = &[
    "sh", "bash", "dash", "zsh", "ksh", "fish", "python", "python2", "python3", "node", "perl",
    "ruby", "eval", "exec", "source", ".",
];

/// One ordered subcommand inside a compound shell command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandPartVerdict {
    pub index: usize,
    pub head: String,
    pub snippet: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hazards: Vec<String>,
}

/// Bounded per-part shell AST breakdown attached to evaluations, non-Allow
/// audit events, approval cards, and debug responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandBreakdown {
    /// One of `"parsed"`, `"partial"`, `"unparseable"`, or `"budget_exceeded"`.
    pub parse_status: String,
    /// Lowercase hex SHA-256 of the exact raw command string.
    pub whole_command_sha256: String,
    /// Ordered per-part breakdown (strictly `<= 64` entries).
    pub parts: Vec<CommandPartVerdict>,
    /// Whole-command / cross-part hazard labels (all redacted).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub global_hazards: Vec<String>,
    /// Fallback triage outcome when the command could not be parsed cleanly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unparseable_triage: Option<String>,
    /// True when the command contained more than `MAX_BREAKDOWN_PARTS` parts.
    #[serde(default)]
    pub truncated_parts: bool,
}

impl CommandBreakdown {
    /// Re-apply `redact_text_with_keys` across every display string (used by
    /// `redact_audit_event` and last-surface audit redaction).
    pub fn redact_with_keys(&mut self, redact_keys: &[String]) {
        for part in &mut self.parts {
            part.head = redact_text_with_keys(&part.head, redact_keys);
            part.snippet = redact_and_truncate(&part.snippet, redact_keys, MAX_PART_SNIPPET_BYTES);
            for hazard in &mut part.hazards {
                *hazard = redact_text_with_keys(hazard, redact_keys);
            }
        }
        for hazard in &mut self.global_hazards {
            *hazard = redact_text_with_keys(hazard, redact_keys);
        }
        if let Some(triage) = self.unparseable_triage.as_mut() {
            *triage = redact_text_with_keys(triage, redact_keys);
        }
    }

    /// Mask all command-derived text (`head`, `snippet`, and `:detail` payloads
    /// inside hazards) while preserving bounded structure and generic hazard
    /// categories. Used when the operator's `redact_keys` explicitly masks the
    /// command argument key itself (e.g., `redact_keys = ["command"]`).
    pub fn mask_command_text(&mut self) {
        const MASK: &str = "<redacted>";
        for part in &mut self.parts {
            part.head = MASK.to_string();
            part.snippet = MASK.to_string();
            for hazard in &mut part.hazards {
                *hazard = strip_hazard_detail(hazard);
            }
        }
        for hazard in &mut self.global_hazards {
            *hazard = strip_hazard_detail(hazard);
        }
    }
}

fn strip_hazard_detail(hazard: &str) -> String {
    match hazard.split_once(':') {
        Some((tag, _)) if !tag.trim().is_empty() && !tag.contains(' ') => tag.to_string(),
        _ if hazard.contains(' ') => "<redacted>".to_string(),
        _ => hazard.to_string(),
    }
}

/// Build a [`CommandBreakdown`] for a tool call if it carries a shell command.
/// Non-shell tools (file editors, reads, MCP tools without shell commands)
/// return `None`.
pub fn build_tool_call_command_breakdown(
    tool_call: &ToolCall,
    workspace_root: Option<&Path>,
    redact_keys: &[String],
) -> Option<CommandBreakdown> {
    let wrapper_name = wrapper_match_name(&tool_call.provider, &tool_call.name);
    if wrapper_name.eq_ignore_ascii_case("str_replace_editor") {
        return None;
    }
    let (_, command) = heuristic_input(tool_call)?;
    if command.trim().is_empty() {
        return None;
    }
    let mut breakdown = build_command_breakdown(&command, workspace_root, redact_keys);
    if !redact_keys.is_empty() {
        let redacted_tc = ToolCall {
            provider: tool_call.provider.clone(),
            call_id: tool_call.call_id.clone(),
            name: tool_call.name.clone(),
            arguments: crate::redaction::redact_json(&tool_call.arguments, redact_keys),
            index: tool_call.index,
        };
        let command_field_redacted = match heuristic_input(&redacted_tc) {
            Some((_, redacted_cmd)) => redacted_cmd.trim() == "<redacted>",
            None => true,
        };
        if command_field_redacted {
            breakdown.mask_command_text();
        }
    }
    Some(breakdown)
}

/// Parse and analyze a raw shell command into a strictly bounded, redacted
/// [`CommandBreakdown`]. Never panics on arbitrary or adversarial input.
pub fn build_command_breakdown(
    raw_command: &str,
    workspace_root: Option<&Path>,
    redact_keys: &[String],
) -> CommandBreakdown {
    let whole_command_sha256 = sha256_hex(raw_command.as_bytes());
    let effective_workspace = workspace_root
        .filter(|path| path.is_absolute())
        .unwrap_or_else(|| Path::new("/"));

    match parse_command(raw_command) {
        Ok(mut ast) => {
            let hazard_verdict = scan_hazards(&mut ast, effective_workspace);
            let (collected, hit_budget) = collect_ordered_subcommands(&ast);
            let truncated_parts = collected.len() > MAX_BREAKDOWN_PARTS;

            let mut parts = Vec::with_capacity(collected.len().min(MAX_BREAKDOWN_PARTS));
            let mut truncated_counts: BTreeMap<String, usize> = BTreeMap::new();
            let mut truncated_hazards: Vec<String> = Vec::new();
            for (index, subcmd) in collected.into_iter().enumerate() {
                if index < MAX_BREAKDOWN_PARTS {
                    parts.push(build_part_verdict(index, subcmd, raw_command, redact_keys));
                } else {
                    let normalized_head = subcmd
                        .program
                        .as_ref()
                        .map(|word| super::analysis::normalize_shell_head(&word.value));
                    let raw_head = match &normalized_head {
                        Some(h) if !h.is_empty() => h.as_str(),
                        _ if subcmd.group.is_some() => "<group>",
                        _ if !subcmd.env_assignments.is_empty() => "<env>",
                        _ => "<subcommand>",
                    };
                    let head = redact_and_truncate(raw_head, redact_keys, 96);
                    for hazard in
                        collect_part_hazards(subcmd, normalized_head.as_deref(), &head, redact_keys)
                    {
                        let category = hazard
                            .split_once(':')
                            .map(|(tag, _)| tag)
                            .unwrap_or(hazard.as_str());
                        *truncated_counts.entry(category.to_string()).or_insert(0) += 1;
                        push_unique_bounded(&mut truncated_hazards, hazard, MAX_GLOBAL_HAZARDS);
                    }
                }
            }

            let mut global_hazards = Vec::new();
            let mut parse_status = if hit_budget {
                "budget_exceeded".to_string()
            } else {
                "parsed".to_string()
            };

            match hazard_verdict {
                AstHazardVerdict::Clean => {}
                AstHazardVerdict::Flagged { reasons } => {
                    for reason in reasons {
                        push_unique_bounded(
                            &mut global_hazards,
                            format_hazard_reason(&reason, redact_keys),
                            MAX_GLOBAL_HAZARDS,
                        );
                    }
                }
                AstHazardVerdict::Blocked { reason } => {
                    if reason.to_ascii_lowercase().contains("limit") {
                        parse_status = "budget_exceeded".to_string();
                    } else if parse_status == "parsed" {
                        parse_status = "partial".to_string();
                    }
                    push_unique_bounded(
                        &mut global_hazards,
                        redact_text_with_keys(&reason, redact_keys),
                        MAX_GLOBAL_HAZARDS,
                    );
                }
            }

            for (category, count) in truncated_counts {
                push_unique_bounded(
                    &mut global_hazards,
                    format!("truncated_part_hazard:{category}={count}"),
                    MAX_GLOBAL_HAZARDS,
                );
            }
            for hazard in truncated_hazards {
                push_unique_bounded(&mut global_hazards, hazard, MAX_GLOBAL_HAZARDS);
            }

            CommandBreakdown {
                parse_status,
                whole_command_sha256,
                parts,
                global_hazards,
                unparseable_triage: None,
                truncated_parts,
            }
        }
        Err(err) => {
            let parse_status = match err {
                AstError::InputBytesLimitExceeded
                | AstError::RecursionLimitExceeded
                | AstError::TokenCountExceeded => "budget_exceeded",
                _ => "unparseable",
            }
            .to_string();

            let heads = extract_unparseable_heads(raw_command);
            let triage = triage_unparseable_syntax(&heads, raw_command, &err, false);
            let triage_label = match triage {
                TriageOutcome::HardDeny => "hard_deny",
                TriageOutcome::EscalateToJudge => "escalate_to_judge",
                TriageOutcome::AskByPolicy => "ask_by_policy",
            };

            CommandBreakdown {
                parse_status,
                whole_command_sha256,
                parts: Vec::new(),
                global_hazards: vec![ast_error_label(&err).to_string()],
                unparseable_triage: Some(triage_label.to_string()),
                truncated_parts: false,
            }
        }
    }
}

fn build_part_verdict(
    index: usize,
    subcmd: &Subcommand,
    raw_command: &str,
    redact_keys: &[String],
) -> CommandPartVerdict {
    let normalized_head = subcmd
        .program
        .as_ref()
        .map(|word| super::analysis::normalize_shell_head(&word.value));

    let raw_head = match &normalized_head {
        Some(h) if !h.is_empty() => h.as_str(),
        _ if subcmd.group.is_some() => "<group>",
        _ if !subcmd.env_assignments.is_empty() => "<env>",
        _ => "<subcommand>",
    };
    let head = redact_and_truncate(raw_head, redact_keys, 96);

    let raw_snippet = if !subcmd.raw.trim().is_empty() {
        subcmd.raw.as_str()
    } else if subcmd.span.start <= subcmd.span.end
        && subcmd.span.end <= raw_command.len()
        && raw_command.is_char_boundary(subcmd.span.start)
        && raw_command.is_char_boundary(subcmd.span.end)
    {
        &raw_command[subcmd.span.start..subcmd.span.end]
    } else {
        ""
    };
    let snippet = redact_and_truncate(raw_snippet, redact_keys, MAX_PART_SNIPPET_BYTES);

    let hazards = collect_part_hazards(subcmd, normalized_head.as_deref(), &head, redact_keys);

    CommandPartVerdict {
        index,
        head,
        snippet,
        hazards,
    }
}

fn collect_part_hazards(
    subcmd: &Subcommand,
    normalized_head: Option<&str>,
    head: &str,
    redact_keys: &[String],
) -> Vec<String> {
    let mut hazards = Vec::new();
    if let Some(prog) = &subcmd.program
        && !prog.literal
    {
        push_unique_bounded(
            &mut hazards,
            "dynamic_program".to_string(),
            MAX_PART_HAZARDS,
        );
    }

    if let Some(norm) = normalized_head {
        if BREAKDOWN_DESTRUCTIVE_HEADS.contains(&norm) {
            push_unique_bounded(
                &mut hazards,
                format!("dangerous_program:{head}"),
                MAX_PART_HAZARDS,
            );
        }
        if BREAKDOWN_NETWORK_HEADS.contains(&norm) {
            push_unique_bounded(
                &mut hazards,
                format!("network_tool:{head}"),
                MAX_PART_HAZARDS,
            );
        }
        if BREAKDOWN_INTERPRETER_HEADS.contains(&norm) && has_inline_exec(subcmd, norm) {
            push_unique_bounded(
                &mut hazards,
                format!("interpreter_exec:{head}"),
                MAX_PART_HAZARDS,
            );
        }
    }

    for env in &subcmd.env_assignments {
        let upper = env.name.to_ascii_uppercase();
        if BREAKDOWN_ENV_HAZARDS.contains(&upper.as_str()) {
            let safe_var = redact_text_with_keys(&env.name, redact_keys);
            push_unique_bounded(
                &mut hazards,
                format!("env_injection:{safe_var}"),
                MAX_PART_HAZARDS,
            );
        }
    }

    if matches!(normalized_head, Some("export" | "env")) {
        for arg in &subcmd.args {
            if let Some((var, _val)) = arg.value.split_once('=') {
                let upper = var.to_ascii_uppercase();
                if BREAKDOWN_ENV_HAZARDS.contains(&upper.as_str()) {
                    let safe_var = redact_text_with_keys(var, redact_keys);
                    push_unique_bounded(
                        &mut hazards,
                        format!("env_injection:{safe_var}"),
                        MAX_PART_HAZARDS,
                    );
                }
            }
        }
    }

    for redir in &subcmd.redirections {
        let is_output = matches!(
            redir.kind,
            RedirectionKind::Output
                | RedirectionKind::Append
                | RedirectionKind::CombinedOutput
                | RedirectionKind::CombinedAppend
                | RedirectionKind::Clobber
                | RedirectionKind::ReadWrite
        ) || (redir.kind == RedirectionKind::DuplicateOutput
            && !super::analysis::is_fd_dup_target(&redir.target.value));
        if is_output {
            let safe_target = redact_and_truncate(&redir.target.value, redact_keys, 96);
            push_unique_bounded(
                &mut hazards,
                format!("redirect_write:{safe_target}"),
                MAX_PART_HAZARDS,
            );
        }
    }

    if !subcmd.embedded_scripts.is_empty() {
        push_unique_bounded(
            &mut hazards,
            "embedded_script".to_string(),
            MAX_PART_HAZARDS,
        );
    }

    hazards
}

fn collect_ordered_subcommands(root: &CommandAst) -> (Vec<&Subcommand>, bool) {
    let mut out: Vec<&Subcommand> = Vec::new();
    let mut stack: Vec<(&CommandAst, usize)> = vec![(root, 0)];
    let mut visited_nodes = 0usize;
    let mut hit_budget = false;
    let max_nodes = MAX_AST_TOKENS * 8;

    while let Some((ast, depth)) = stack.pop() {
        if depth > MAX_AST_RECURSION_DEPTH + 1 {
            hit_budget = true;
            continue;
        }
        visited_nodes += 1;
        if visited_nodes > max_nodes {
            hit_budget = true;
            break;
        }
        for pipeline in &ast.pipelines {
            for subcmd in &pipeline.commands {
                visited_nodes += 1;
                if visited_nodes > max_nodes {
                    hit_budget = true;
                    break;
                }
                out.push(subcmd);
                if let Some(group) = &subcmd.group {
                    stack.push((&group.ast, depth + 1));
                }
                for script in &subcmd.embedded_scripts {
                    stack.push((script, depth + 1));
                }
                for word in subcmd
                    .program
                    .iter()
                    .chain(subcmd.args.iter())
                    .chain(subcmd.env_assignments.iter().map(|e| &e.value))
                    .chain(subcmd.redirections.iter().map(|r| &r.target))
                {
                    for exp in &word.expansions {
                        stack.push((&exp.ast, depth + 1));
                    }
                }
                for redir in &subcmd.redirections {
                    if let Some(heredoc) = &redir.heredoc {
                        for nested in &heredoc.embedded_subshells {
                            stack.push((nested, depth + 1));
                        }
                    }
                }
            }
            if hit_budget {
                break;
            }
        }
    }

    out.sort_by_key(|subcmd| (subcmd.span.start, subcmd.span.end));
    (out, hit_budget)
}

fn format_hazard_reason(reason: &HazardReason, redact_keys: &[String]) -> String {
    let raw = match reason {
        HazardReason::DangerousProgram(prog) => format!("dangerous_program:{prog}"),
        HazardReason::EnvInjection { var, value } => {
            // Redact both variable name and value explicitly before formatting.
            let safe_var = redact_text_with_keys(var, redact_keys);
            let safe_val = redact_and_truncate(value, redact_keys, 64);
            format!("env_injection:{safe_var}={safe_val}")
        }
        HazardReason::SensitivePathAccess { path, sink } => {
            let safe_path = redact_and_truncate(path, redact_keys, 96);
            let sink_label = match sink {
                TaintSink::RedirectionFile(t) => {
                    format!("redirect({})", redact_and_truncate(t, redact_keys, 64))
                }
                TaintSink::ProcessSubstitutionOutput(t) => {
                    format!("procsub({})", redact_and_truncate(t, redact_keys, 64))
                }
                TaintSink::PipedCommand(c) => {
                    format!("pipe({})", redact_and_truncate(c, redact_keys, 64))
                }
                TaintSink::EnvVarExport(v) => {
                    format!("env({})", redact_and_truncate(v, redact_keys, 64))
                }
            };
            format!("sensitive_path:{safe_path}->{sink_label}")
        }
        HazardReason::NetworkExfiltrationSink { sink } => {
            format!(
                "network_exfil:{}",
                redact_and_truncate(sink, redact_keys, 64)
            )
        }
        HazardReason::CwdEscapedWorkspace(dest) => {
            format!("cwd_escape:{}", redact_and_truncate(dest, redact_keys, 96))
        }
        HazardReason::DynamicProgram { span } => {
            format!("dynamic_program@{}..{}", span.start, span.end)
        }
    };
    redact_text_with_keys(&raw, redact_keys)
}

fn ast_error_label(err: &AstError) -> &'static str {
    match err {
        AstError::InputBytesLimitExceeded => "parse_error:input_bytes_limit_exceeded",
        AstError::RecursionLimitExceeded => "parse_error:recursion_limit_exceeded",
        AstError::TokenCountExceeded => "parse_error:token_count_exceeded",
        AstError::UnexpectedToken { .. } => "parse_error:unexpected_token",
        AstError::UnexpectedEnd { .. } => "parse_error:unexpected_end",
        AstError::UnterminatedQuote { .. } => "parse_error:unterminated_quote",
        AstError::UnterminatedHeredoc { .. } => "parse_error:unterminated_heredoc",
        AstError::UnsupportedSyntax { .. } => "parse_error:unsupported_syntax",
        AstError::InvalidFileDescriptor { .. } => "parse_error:invalid_file_descriptor",
    }
}

fn extract_unparseable_heads(raw_command: &str) -> Vec<String> {
    let mut heads = Vec::new();
    let bounded = truncate_utf8(raw_command, 4096);
    for segment in bounded.split([';', '|', '&', '\n']) {
        if heads.len() >= 32 {
            break;
        }
        if let Some(tok) = first_command_token_strict(segment) {
            let unquoted = tok.trim_matches(|c| c == '\'' || c == '"');
            let candidate = if unquoted.contains('\\')
                && (unquoted.as_bytes().get(1) == Some(&b':')
                    || unquoted.starts_with("\\\\")
                    || unquoted.to_ascii_lowercase().ends_with(".exe"))
            {
                unquoted.rsplit(['/', '\\']).next().unwrap_or(unquoted)
            } else {
                tok.as_str()
            };
            let norm = CommandNormalizer::new().normalize(candidate).normalized;
            let base = normalize_program_head(&norm);
            if !base.is_empty() && !heads.contains(&base) {
                heads.push(base);
            }
        }
    }
    heads
}

fn has_inline_exec(subcmd: &Subcommand, program: &str) -> bool {
    if !subcmd.embedded_scripts.is_empty() || matches!(program, "eval" | "exec" | "source" | ".") {
        return true;
    }
    subcmd.args.iter().take_while(|w| w.value != "--").any(|w| {
        w.literal
            && match program {
                "sh" | "bash" | "dash" | "zsh" | "ksh" | "fish" => w.value == "-c",
                "python" | "python2" | "python3" => w.value == "-c",
                "node" => matches!(w.value.as_str(), "-e" | "--eval"),
                "perl" | "ruby" => w.value == "-e",
                _ => false,
            }
    })
}

fn push_unique_bounded(vec: &mut Vec<String>, item: String, max_len: usize) {
    if vec.len() < max_len && !item.is_empty() && !vec.contains(&item) {
        vec.push(item);
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// Redact FIRST on the full string (so secret tokens near the truncation edge
/// are never sliced into unmatchable fragments), normalize whitespace, and
/// truncate safely at a UTF-8 char boundary.
fn redact_and_truncate(raw: &str, redact_keys: &[String], max_bytes: usize) -> String {
    let redacted = redact_text_with_keys(raw, redact_keys);
    let collapsed = collapse_whitespace(&redacted);
    if collapsed.len() <= max_bytes {
        return collapsed;
    }
    if max_bytes <= 3 {
        return truncate_utf8(&collapsed, max_bytes).to_string();
    }
    let head = truncate_utf8(&collapsed, max_bytes - 3);
    format!("{head}...")
}

fn collapse_whitespace(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut prev_space = false;
    for ch in text.trim().chars() {
        if ch.is_whitespace() || ch.is_control() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    out
}

fn truncate_utf8(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::heuristic::HeuristicEngine;
    use crate::types::HeuristicVerdict;
    use serde_json::json;

    #[derive(Clone, Copy)]
    struct SplitMix64(u64);

    impl SplitMix64 {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn next_range(&mut self, bound: usize) -> usize {
            (self.next() as usize) % bound.max(1)
        }
    }

    fn prop_seed() -> u64 {
        std::env::var("MW_PROP_SEED")
            .ok()
            .and_then(|raw| {
                let raw = raw.trim();
                raw.strip_prefix("0x")
                    .or_else(|| raw.strip_prefix("0X"))
                    .map_or_else(
                        || raw.parse::<u64>().ok(),
                        |hex| u64::from_str_radix(hex, 16).ok(),
                    )
            })
            .unwrap_or(0xA57B_EA00_2026_1217)
    }

    fn verdict_severity(verdict: &HeuristicVerdict) -> u8 {
        match verdict {
            HeuristicVerdict::Allow => 0,
            HeuristicVerdict::Flag(_) => 1,
            HeuristicVerdict::Block(_) => 2,
        }
    }

    #[test]
    fn compound_pipeline_splits_parts_with_hazards_and_redacts_secrets() {
        let cmd = "LD_PRELOAD=/tmp/x.so curl -H 'Authorization: Bearer sk-ant-api03-AAAABBBBCCCCDDDDEEEEFFFFGGGG1234' https://example.test | sh -c 'rm -rf /tmp/out'";
        let breakdown = build_command_breakdown(cmd, Some(Path::new("/workspace")), &[]);
        assert_eq!(breakdown.parse_status, "parsed");
        assert_eq!(breakdown.whole_command_sha256.len(), 64);
        assert!(breakdown.parts.len() >= 2);
        assert!(!breakdown.truncated_parts);
        assert!(breakdown.unparseable_triage.is_none());

        let serialized = serde_json::to_string(&breakdown).unwrap();
        assert!(
            !serialized.contains("sk-ant-api03-AAAABBBB"),
            "secret leaked in breakdown: {serialized}"
        );
        assert!(serialized.contains("<redacted>"));
        assert!(
            breakdown
                .parts
                .iter()
                .any(|p| p.head == "curl" && p.hazards.iter().any(|h| h.contains("network_tool")))
        );
        assert!(
            breakdown
                .parts
                .iter()
                .any(|p| p.head == "curl" && p.hazards.iter().any(|h| h.contains("env_injection")))
        );
    }

    #[test]
    fn command_key_in_redact_keys_masks_part_heads_and_snippets() {
        let tc = ToolCall {
            provider: "openai".into(),
            call_id: "c-redact".into(),
            name: "bash".into(),
            arguments: json!({"command": "rm -rf / && echo leaked"}),
            index: None,
        };
        let bd = build_tool_call_command_breakdown(&tc, None, &["command".to_string()])
            .expect("breakdown built");
        assert_eq!(bd.parts.len(), 2);
        let serialized = serde_json::to_string(&bd).unwrap();
        assert!(!serialized.contains("rm -rf /"));
        assert!(!serialized.contains("leaked"));
        assert!(
            bd.parts
                .iter()
                .all(|p| p.head == "<redacted>" && p.snippet == "<redacted>")
        );
    }

    #[test]
    fn unparseable_and_oversized_commands_are_bounded_and_triaged() {
        let unclosed = "rm -rf '/unclosed";
        let bd = build_command_breakdown(unclosed, Some(Path::new("/workspace")), &[]);
        assert_eq!(bd.parse_status, "unparseable");
        assert_eq!(bd.unparseable_triage.as_deref(), Some("hard_deny"));
        assert!(bd.parts.is_empty());

        let huge = format!(
            "echo {}",
            "a".repeat(super::super::MAX_AST_INPUT_BYTES + 128)
        );
        let bd_huge = build_command_breakdown(&huge, Some(Path::new("/workspace")), &[]);
        assert_eq!(bd_huge.parse_status, "budget_exceeded");
        assert_eq!(bd_huge.unparseable_triage.as_deref(), Some("hard_deny"));

        // Over 64 subcommands must cap parts at 64 and mark truncated_parts = true.
        let many = (0..80)
            .map(|i| format!("echo step_{i}"))
            .collect::<Vec<_>>()
            .join(" ; ");
        let bd_many = build_command_breakdown(&many, Some(Path::new("/workspace")), &[]);
        assert_eq!(bd_many.parse_status, "parsed");
        assert_eq!(bd_many.parts.len(), MAX_BREAKDOWN_PARTS);
        assert!(bd_many.truncated_parts);
    }

    #[test]
    fn prop_command_breakdown_bounded_utf8_redacted_and_non_weakening() {
        let seed = prop_seed();
        let mut rng = SplitMix64(seed);
        let engine = HeuristicEngine::default();
        let ws = Path::new("/workspace");

        let secrets = [
            "sk-ant-api03-11223344556677889900aabbccddeeffGGHHIIJJ",
            "ghp_1234567890abcdefABCDEF1234567890abcdef",
            "AKIAIOSFODNN7EXAMPLE",
        ];
        let ops = [" | ", " && ", " || ", " ; "];
        let utf8_bits = ["café", "日本語", "🚀", "naïve", "plain"];

        for case in 0..300usize {
            let n_parts = 1 + rng.next_range(80);
            let mut fragments = Vec::with_capacity(n_parts);
            for p in 0..n_parts {
                let secret = secrets[rng.next_range(secrets.len())];
                let u = utf8_bits[rng.next_range(utf8_bits.len())];
                let frag = match rng.next_range(10) {
                    0 => format!("echo '{u} {secret}'"),
                    1 => {
                        format!("curl -H 'Authorization: Bearer {secret}' https://example.test/{p}")
                    }
                    2 => format!("LD_PRELOAD=/tmp/{u}.so MY_TOKEN={secret} cat .env"),
                    3 => format!("rm -rf /tmp/{u}_{p}"),
                    4 => format!("(echo {u}_{p} | sh -c 'echo {secret}')"),
                    5 => format!("python3 -c 'print(\"{u}\")' > /tmp/out_{p}.txt"),
                    6 => format!("export NODE_OPTIONS=--require=/tmp/{p}.js"),
                    7 => format!("echo $(cat .ssh/id_rsa) > /tmp/{p}"),
                    8 => format!("cd /etc && grep {secret} passwd"),
                    _ => format!("git status --short # {u}"),
                };
                fragments.push(frag);
            }

            let mut cmd = String::new();
            for (i, frag) in fragments.iter().enumerate() {
                if i > 0 {
                    cmd.push_str(ops[rng.next_range(ops.len())]);
                }
                cmd.push_str(frag);
            }
            // Inject occasional malformed / unparseable syntax (~15% of cases)
            if rng.next_range(7) == 0 {
                cmd.push_str(" 'unterminated_quote");
            }

            let tc = ToolCall {
                provider: "openai".into(),
                call_id: format!("prop-{case}"),
                name: "bash".into(),
                arguments: json!({"command": cmd}),
                index: None,
            };

            let verdict_without_ast = engine.evaluate(&tc);
            let breakdown = build_command_breakdown(&cmd, Some(ws), &[]);
            let verdict_with_ast = engine.evaluate(&tc);

            assert!(
                verdict_severity(&verdict_with_ast) >= verdict_severity(&verdict_without_ast),
                "seed={seed:#x} case={case}: AST breakdown must never weaken severity"
            );
            assert!(
                breakdown.parts.len() <= MAX_BREAKDOWN_PARTS,
                "seed={seed:#x} case={case}: parts exceeded cap: {}",
                breakdown.parts.len()
            );
            assert_eq!(breakdown.whole_command_sha256.len(), 64);

            for part in &breakdown.parts {
                assert!(
                    part.snippet.len() <= MAX_PART_SNIPPET_BYTES,
                    "seed={seed:#x} case={case}: snippet exceeded cap: {}",
                    part.snippet.len()
                );
                assert!(std::str::from_utf8(part.snippet.as_bytes()).is_ok());
            }

            let serialized = serde_json::to_string(&breakdown).unwrap();
            for secret in &secrets {
                assert!(
                    !serialized.contains(secret),
                    "seed={seed:#x} case={case}: unredacted secret {secret} leaked in breakdown: {serialized}"
                );
            }
            assert!(
                !serialized.contains("sk-ant-api03-112233"),
                "seed={seed:#x} case={case}: partial sk-ant secret leaked in breakdown: {serialized}"
            );
            assert!(
                !serialized.contains("ghp_1234567890"),
                "seed={seed:#x} case={case}: partial ghp_ secret leaked in breakdown: {serialized}"
            );
            assert!(
                !serialized.contains("AKIAIOSFODNN7EXAMPLE"),
                "seed={seed:#x} case={case}: AKIA secret leaked in breakdown: {serialized}"
            );
        }
    }

    #[test]
    fn a1_a2_a3_a6_breakdown_preserves_truncated_and_normalized_hazards() {
        let mut cmd = "true; ".repeat(MAX_BREAKDOWN_PARTS);
        cmd.push_str("echo hi > /etc/crontab");
        let bd = build_command_breakdown(&cmd, Some(Path::new("/work")), &[]);
        assert!(bd.truncated_parts);
        assert_eq!(bd.parts.len(), MAX_BREAKDOWN_PARTS);
        assert!(
            bd.global_hazards
                .iter()
                .any(|h| h == "truncated_part_hazard:redirect_write=1"),
            "expected truncated_part_hazard summary in {:?}",
            bd.global_hazards
        );
        assert!(
            bd.global_hazards
                .iter()
                .any(|h| h == "redirect_write:/etc/crontab"),
            "expected dropped redirect_write hazard in {:?}",
            bd.global_hazards
        );

        let exe_bd =
            build_command_breakdown(r"'C:\Tools\RM.EXE' /tmp/x", Some(Path::new("/work")), &[]);
        assert_eq!(exe_bd.parts[0].head, "rm");
        assert!(
            exe_bd.parts[0]
                .hazards
                .iter()
                .any(|h| h == "dangerous_program:rm"),
            "{:?}",
            exe_bd.parts[0].hazards
        );

        let env_bd = build_command_breakdown("Path=/tmp echo ok", Some(Path::new("/work")), &[]);
        assert!(
            env_bd.parts[0]
                .hazards
                .iter()
                .any(|h| h == "env_injection:Path"),
            "{:?}",
            env_bd.parts[0].hazards
        );

        let dup_bd = build_command_breakdown("cat .env 2>&out.txt", Some(Path::new("/work")), &[]);
        assert!(
            dup_bd.parts[0]
                .hazards
                .iter()
                .any(|h| h == "redirect_write:out.txt"),
            "{:?}",
            dup_bd.parts[0].hazards
        );
        let fd_bd = build_command_breakdown("cat .env 2>&1", Some(Path::new("/work")), &[]);
        assert!(
            !fd_bd.parts[0]
                .hazards
                .iter()
                .any(|h| h.starts_with("redirect_write:")),
            "{:?}",
            fd_bd.parts[0].hazards
        );
    }
}
