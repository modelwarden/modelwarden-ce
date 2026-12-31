//! Proof that the only sink for a command-looking phrase is literal document
//! content. A match routes the whole request to review. It grants no file
//! permission, and the independent protected-path check still runs.
use super::{
    is_documentation_target, is_python_identifier, plain_string_literal, python_statements,
    string_literal,
};
use crate::command_ast::RedirectionKind;
use crate::command_facts::syntax::{
    Budget, FactsCommand, FactsListOp, FactsSimple, parse_tolerant,
};
use crate::command_facts::{CommandFacts, Completeness};
use std::collections::HashMap;

/// Require a single writer. A pipeline, subsequent command, expanded input,
/// unknown interpreter, script filename, or extra redirection is not proof.
pub(in crate::heuristic) fn literal_document(
    facts: &CommandFacts,
    text: &str,
    contains: impl Fn(&str) -> bool,
) -> bool {
    if !matches!(facts.completeness, Completeness::Complete) {
        return false;
    }
    let mut budget = Budget::for_input(text.len());
    let parsed = parse_tolerant(text, &mut budget);
    if parsed.budget_exhausted || !parsed.gaps.is_empty() || budget.is_exhausted() {
        return false;
    }
    let list = &parsed.list;
    if list
        .operators
        .iter()
        .chain(list.trailing_operator.iter())
        .any(|op| !matches!(op, FactsListOp::Sequence | FactsListOp::And))
    {
        return false;
    }
    let Some((last, prefix)) = list.pipelines.split_last() else {
        return false;
    };
    for part in prefix {
        let [FactsCommand::Simple(simple)] = part.commands.as_slice() else {
            return false;
        };
        if part.negated
            || !plain(simple)
            || !simple.redirections.is_empty()
            || simple.program.as_ref().is_none_or(|p| p.value != "umask")
            || !matches!(simple.args.as_slice(), [arg] if !arg.value.is_empty() && arg.value.bytes().all(|c| matches!(c,b'0'..=b'7')))
        {
            return false;
        }
    }
    let [FactsCommand::Simple(writer)] = last.commands.as_slice() else {
        return false;
    };
    if last.negated || !plain(writer) {
        return false;
    }
    let Some(program) = &writer.program else {
        return false;
    };
    let mut input = None;
    let mut output = None;
    for r in &writer.redirections {
        match r.kind {
            RedirectionKind::Heredoc if input.is_none() && matches!(r.fd, None | Some(0)) => {
                let Some(doc) = &r.heredoc else {
                    return false;
                };
                if !doc.quoted || doc.strip_tabs || !doc.substitutions.is_empty() {
                    return false;
                }
                input = Some(doc.body.as_str());
            }
            RedirectionKind::Output | RedirectionKind::Append
                if output.is_none()
                    && matches!(r.fd, None | Some(1))
                    && r.target.literal
                    && r.target.expansions.is_empty() =>
            {
                output = Some(r.target.value.as_str());
            }
            _ => return false,
        }
    }
    let Some(body) = input else {
        return false;
    };
    match program.value.as_str() {
        "cat" if writer.args.is_empty() => {
            output.is_some_and(is_documentation_target) && contains(body)
        }
        "python" | "python3"
            if output.is_none()
                && writer.args.last().is_some_and(|arg| arg.value == "-")
                && writer.args[..writer.args.len() - 1].iter().all(|arg| {
                    matches!(arg.value.as_str(), "-I" | "-u" | "-B" | "-s" | "-S" | "-E")
                }) =>
        {
            python_documents(body, contains).unwrap_or(false)
        }
        _ => false,
    }
}

fn plain(simple: &FactsSimple) -> bool {
    simple.assignments.is_empty()
        && simple
            .program
            .iter()
            .chain(&simple.args)
            .all(|word| word.literal && word.expansions.is_empty())
}

fn path(expr: &str, paths: &HashMap<String, String>) -> Option<String> {
    let expr = expr.trim();
    if let Some(inner) = expr.strip_prefix("Path(").and_then(|x| x.strip_suffix(')')) {
        return plain_string_literal(inner);
    }
    if let Some((base, suffix)) = expr.split_once('/') {
        let base = paths.get(base.trim())?;
        let name = plain_string_literal(suffix)?;
        if name.starts_with('/') || name.split('/').any(|p| p == "..") {
            return None;
        }
        return Some(format!("{base}/{name}"));
    }
    paths.get(expr).cloned()
}

fn literal_arg(args: &str) -> Option<&str> {
    let arg = args.trim();
    if !arg.starts_with(['\'', '"']) {
        return None;
    }
    let (_, end) = string_literal(arg, 0)?;
    match arg[end..].trim().strip_prefix(',').map(str::trim) {
        None if end == arg.len() => Some(&arg[..end]),
        Some("encoding='utf-8'" | "encoding=\"utf-8\"") => Some(&arg[..end]),
        _ => None,
    }
}

// Read only a closed set of statements. The strings are never evaluated,
// including when a generated document contains quotes or more Python.
fn python_documents(body: &str, contains: impl Fn(&str) -> bool) -> Option<bool> {
    if body.contains('\r')
        || body
            .lines()
            .take(2)
            .any(|s| s.trim_start().starts_with('#') && s.contains("coding"))
    {
        return None;
    }
    let mut imported = false;
    let mut paths = HashMap::new();
    let mut handle: Option<String> = None;
    let mut mentioned = false;
    for stmt in python_statements(body)? {
        let mut line = stmt.trim();
        if line.is_empty() {
            continue;
        }
        if !imported {
            if line != "from pathlib import Path" {
                return None;
            }
            imported = true;
            continue;
        }
        if let Some((name, value)) = super::split_assignment(line) {
            let name = name.trim();
            if !is_python_identifier(name)
                || matches!(name, "Path" | "print")
                || handle.as_deref() == Some(name)
            {
                return None;
            }
            paths.insert(name.to_owned(), path(value, &paths)?);
            continue;
        }
        if let Some(inner) = line
            .strip_prefix("print(")
            .and_then(|s| s.strip_suffix(')'))
        {
            if inner.split(',').all(|field| {
                let field = field.trim();
                paths.contains_key(field.strip_suffix(".stat().st_size").unwrap_or(field))
            }) {
                continue;
            }
            return None;
        }
        if let Some((receiver, args)) = line.strip_suffix(')').and_then(|s| s.split_once(".mkdir("))
        {
            if paths.contains_key(receiver)
                && args.split(',').all(|a| {
                    let a = a.trim();
                    matches!(
                        a,
                        "" | "parents=True" | "exist_ok=True" | "parents=False" | "exist_ok=False"
                    ) || a.strip_prefix("mode=0o").is_some_and(|n| {
                        !n.is_empty() && n.bytes().all(|b| matches!(b, b'0'..=b'7'))
                    })
                })
            {
                continue;
            }
            return None;
        }
        if let Some(rest) = line.strip_prefix("with ") {
            let (open, tail) = rest.split_once(" as ")?;
            let (id, rest) = tail.split_once(':')?;
            let id = id.trim();
            if !is_python_identifier(id) || matches!(id, "Path" | "print") || paths.contains_key(id)
            {
                return None;
            }
            let (receiver, args) = open.trim().strip_suffix(')')?.split_once(".open(")?;
            let target = path(receiver, &paths)?;
            let mode = plain_string_literal(literal_arg(args)?)?;
            if !matches!(mode.as_str(), "x" | "w" | "a") || !is_documentation_target(&target) {
                return None;
            }
            handle = Some(id.to_string());
            line = rest.trim();
            if line.is_empty() {
                continue;
            }
        }
        let call = line.strip_suffix(')')?;
        let arg = if let Some((receiver, args)) = call.split_once(".write_text(") {
            let target = path(receiver, &paths)?;
            if !is_documentation_target(&target) {
                return None;
            }
            literal_arg(args)?
        } else {
            let (receiver, args) = call.split_once(".write(")?;
            if handle.as_deref() != Some(receiver) {
                return None;
            }
            literal_arg(args)?
        };
        mentioned |= contains(arg);
    }
    Some(mentioned)
}
