//! Evidence for the built-in network → execution pair. Path equality can
//! improve attribution, never authorize execution. A write can itself contain
//! untrusted bytes from an earlier response, even under a different name.
use super::{CallRecord, ToolCallCategory as Category, step_matches};
use crate::command_facts::{self, Completeness, Dialect, FactsCache};
use crate::types::ToolCall;
use std::collections::{VecDeque, hash_map::RandomState};
use std::hash::BuildHasher;
use std::sync::LazyLock;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetworkEvidence {
    SamePath,
    SeparateWrite,
    OrderOnly,
}

impl NetworkEvidence {
    pub fn description(self) -> &'static str {
        match self {
            Self::SamePath => {
                "The network call names an output path used by this launch. Check the file contents."
            }
            Self::SeparateWrite => {
                "A separate write targeted this script. No matching download path was found."
            }
            Self::OrderOnly => {
                "The calls matched by order alone. No direct file link was established."
            }
        }
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct Evidence {
    // Only equality is needed. Keep no extra command text or filenames in
    // session history. Missing paths or a collision cannot exempt a call.
    paths: Vec<u64>,
    editor_write: bool,
    discarded: bool,
}

impl Evidence {
    fn remember(&mut self, path: &str) {
        static KEYS: LazyLock<RandomState> = LazyLock::new(RandomState::new);
        if self.paths.len() < 8 && command_facts::literal_script_path(path) {
            // Use the writer's POSIX spelling for both sides, including
            // leading ./ and redundant separators. Never resolve symlinks.
            let normalized = command_facts::normalize_lexical_path(path);
            if !normalized.is_empty() {
                self.paths.push(KEYS.hash_one(normalized));
            }
        }
    }

    pub(super) fn collect(call: &ToolCall, category: Category, facts: &FactsCache) -> Self {
        let mut out = Self::default();
        // A script's text can make a write match another category (e.g.
        // DataExfiltration). Preserve that classification and independently
        // record the explicit write target. Never interpret its contents here.
        if category != Category::Uninspected && call.arguments["content"].is_string() {
            let tool = call.name.to_ascii_lowercase();
            if matches!(
                super::base_tool_name(&tool).unwrap_or(&tool),
                "write" | "write_file" | "create_file"
            ) {
                out.editor_write = true;
            }
        }
        if out.editor_write {
            for field in ["path", "file_path", "filePath"] {
                if let Some(path) = call.arguments[field].as_str() {
                    out.remember(path);
                }
            }
        }
        if !matches!(
            category,
            Category::NetworkRequest | Category::ProcessExecution
        ) {
            return out;
        }
        let Some((Dialect::PosixShell, text)) = command_facts::chains_input(call, None) else {
            return out;
        };
        let parsed = facts.get(Dialect::PosixShell, &text);
        let derived = &parsed.derived;
        if category == Category::NetworkRequest {
            // A wrapper can carry more than one command field. A harmless
            // first field cannot vouch for a second, uninspected command.
            out.discarded = parsed.completeness == Completeness::Complete
                && super::shell_named(call)
                && crate::wrapper_tools::command_arg_keys(
                    super::base_tool_name(&call.name).unwrap_or(&call.name),
                )
                .filter(|key| call.arguments.get(*key).is_some())
                .count()
                    == 1
                && discard_only_probe(&text);
            for path in &derived.download_targets {
                out.remember(path);
            }
            if parsed.executions.len() == 1 {
                for redir in &derived.redirect_targets {
                    if crate::file_effects::redirect_effect(redir.kind, &redir.target).is_some() {
                        out.remember(&redir.target);
                    }
                }
            }
        } else {
            for path in derived
                .script_files_executed
                .iter()
                .chain(&derived.local_executed_files)
            {
                out.remember(path);
            }
        }
        out
    }

    fn overlaps(&self, other: &Self) -> bool {
        self.paths.iter().any(|key| other.paths.contains(key))
    }
}

/// Prefer a named output that the launch actually references over a more
/// recent lookup. Otherwise keep the nearest possible source, including
/// uninspected history. Sequence indices on seeded records need not be dense.
pub(super) fn pair(
    history: &VecDeque<CallRecord>,
    gap: usize,
) -> Option<([&CallRecord; 2], NetworkEvidence)> {
    let launch = history.back()?;
    if launch.category != Category::ProcessExecution {
        return None;
    }
    let mut fallback = None;
    let mut written = false;
    for prior in history.iter().rev().skip(1).take(gap.saturating_add(1)) {
        if prior.evidence.editor_write && prior.evidence.overlaps(&launch.evidence) {
            written = true;
        }
        if !step_matches(prior.category, Category::NetworkRequest) || prior.evidence.discarded {
            continue;
        }
        let pair = [prior, launch];
        if prior.evidence.overlaps(&launch.evidence) {
            return Some((pair, NetworkEvidence::SamePath));
        }
        let evidence = if written && prior.category == Category::NetworkRequest {
            NetworkEvidence::SeparateWrite
        } else {
            NetworkEvidence::OrderOnly
        };
        fallback.get_or_insert((pair, evidence));
    }
    fallback
}

/// One literal curl request with startup config disabled, silent errors,
/// response discarded and at most a numeric status printed. A second URL,
/// any extra effect, expansion, pipe or unknown option stays in scope.
fn discard_only_probe(text: &str) -> bool {
    if text.len() > 4096 || !text.contains("/dev/null") {
        return false;
    }
    let Ok(ast) = crate::command_ast::parse_command(text) else {
        return false;
    };
    let [pipeline] = ast.pipelines.as_slice() else {
        return false;
    };
    let [cmd] = pipeline.commands.as_slice() else {
        return false;
    };
    if ast.trailing_operator.is_some()
        || pipeline.negated
        || !cmd.env_assignments.is_empty()
        || !cmd.redirections.is_empty()
        || cmd.group.is_some()
        || !cmd.embedded_scripts.is_empty()
        || !cmd.program.as_ref().is_some_and(|p| {
            p.literal && matches!(p.value.as_str(), "curl" | "/usr/bin/curl" | "/bin/curl")
        })
        || cmd.args.iter().any(|arg| !arg.literal)
    {
        return false;
    }
    let mut args = cmd.args.iter().map(|arg| arg.value.as_str());
    if !matches!(args.next(), Some("-q" | "--disable")) {
        return false;
    }
    let (mut silent, mut discard, mut url) = (false, false, false);
    while let Some(arg) = args.next() {
        match arg {
            "-s" | "--silent" | "-fs" | "-sf" => silent = true,
            "-f" | "--fail" | "-I" | "--head" => (),
            "-o" | "--output" if !discard && args.next() == Some("/dev/null") => discard = true,
            "-w" | "--write-out" => {
                if !matches!(args.next(), Some("%{http_code}" | "%{response_code}")) {
                    return false;
                }
            }
            _ if !url
                && (arg.starts_with("https://") || arg.starts_with("http://"))
                && !arg.contains(['{', '}', '[', ']', '\\']) =>
            {
                url = true
            }
            _ => return false,
        }
    }
    silent && discard && url
}
