//! Wave F4 commit 2 (review #27238, review #27389): what a `make` run or a
//! package install reaches in a large configured file, as its own short
//! snippet beside the file. The judge's budget sheds the largest snippet of
//! a level first, so it keeps this one when it sheds the file: a 200 KB
//! Makefile at a 32,000-token budget was shed whole, its `publish` rule with
//! it, and the judge saw only that a file was not shown.
//!
//! Display only: nothing here decides (`configured_inert` does). Rules are
//! found by their literal names, and a lead never reads as all make may run
//! (Reviewer f110f624, #27635): it says when the strict reader of
//! `configured_inert` would not read the file in full, and what the walk did
//! not follow (an include, `$(eval …)`, a shell command run while the file
//! is read, a changed shell or recipe prefix, a name written with a
//! variable, a reached target with no recipe here, which make may build
//! with a pattern, suffix, `.DEFAULT` or built-in rule). A file small enough
//! to be shown whole gets none.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::path::Path;

use super::configured_inert::read::{
    DEPENDENCY_MAPS, LIFECYCLE, PNPM_CODE, makefile_refusal, manifest_refusal, registry_spec,
    registry_specs,
};

/// A file this small is shown whole unless the budget is very tight; a lead
/// would only repeat it.
const SMALL: u64 = 8 * 1024;
/// The largest file read for a lead, as `configured_inert` reads makefiles.
const LARGEST: u64 = 4 * 1024 * 1024;
const LEAD_BYTES: usize = 4096;
const LEAD_LINES: usize = 64;
/// The most of one install entry shown; a longer one is cut and says so.
const ENTRY_BYTES: usize = 1024;
/// Names walked before the walk stops: a lead, not a proof.
const NAMES: usize = 256;
/// Rules kept as candidates for recipe lines inside conditionals.
const KEPT: usize = 8;
/// Names listed in one note.
const LISTED: usize = 8;
/// Special targets that change nothing a recipe runs or which rule runs.
const INERT_SPECIAL: &[&str] = &[
    ".PHONY",
    ".SUFFIXES",
    ".SILENT",
    ".NOTPARALLEL",
    ".DELETE_ON_ERROR",
    ".PRECIOUS",
    ".SECONDARY",
    ".INTERMEDIATE",
    ".NOTINTERMEDIATE",
    ".IGNORE",
];

/// The text of a file large enough to need a lead; None for a small, huge,
/// non-plain or non-UTF-8 one, or one holding a control character other
/// than a newline or tab (as the guard's own reads; Reviewer f110f624, #27635).
/// Reads through component-pinned `pinned_fs` (Bug 7) and normalizes Windows
/// CRLF (`\r\n` -> `\n`, Bug 14) while still rejecting stray `\r` and `\0`.
fn large_text(path: &Path) -> Option<String> {
    let (_, meta, raw) = super::pinned_fs::read_string_pinned(path, LARGEST, false)?;
    if meta.len() <= SMALL {
        return None;
    }
    let text = raw.replace("\r\n", "\n");
    (!text
        .chars()
        .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\t')))
    .then_some(text)
}

/// The lead for a makefile `tool` reads, run with these goals.
pub(super) fn make(path: &Path, tool: &str, goals: &[String]) -> Option<String> {
    let text = large_text(path)?;
    let (tool, goals) = (tool.to_string(), goals.to_vec());
    timed(move || Some(make_lead(&text, &tool, &goals)))
}

/// The lead for a `package.json` an install (`tool`, e.g. `npm install`)
/// reads.
pub(super) fn install(path: &Path, tool: &str) -> Option<String> {
    let text = large_text(path)?;
    let tool = tool.to_string();
    timed(move || install_lead(&text, &tool))
}

/// The longest a lead is waited for (review #28176). The guard that builds
/// it runs on the request's async worker (`judge_stage`), so a lead is built
/// on a thread of its own and a slow one costs the call at most this; the
/// thread ends with its build, every walk here being capped.
const LEAD_TIME: std::time::Duration = std::time::Duration::from_millis(500);

/// Said in place of a lead not built in [`LEAD_TIME`] (or whose build
/// failed), so the judge knows the file past its cut is not shown.
const LEAD_NOT_BUILT: &str = "[what this run reaches in the file was not found in time: the file past what is shown is not read]";

#[cfg(test)]
thread_local! {
    /// A test's own wait for a lead, in place of [`LEAD_TIME`].
    static LEAD_WAIT: std::cell::Cell<Option<std::time::Duration>> =
        const { std::cell::Cell::new(None) };
}

fn timed(build: impl FnOnce() -> Option<String> + Send + 'static) -> Option<String> {
    #[cfg(test)]
    let wait = LEAD_WAIT.with(std::cell::Cell::get).unwrap_or(LEAD_TIME);
    #[cfg(not(test))]
    let wait = LEAD_TIME;
    let (sender, receiver) = std::sync::mpsc::channel();
    let spawned = std::thread::Builder::new()
        .name("mw-configured-lead".into())
        .spawn(move || {
            let _ = sender.send(build());
        });
    if spawned.is_err() {
        return Some(LEAD_NOT_BUILT.to_string());
    }
    receiver
        .recv_timeout(wait)
        .unwrap_or_else(|_| Some(LEAD_NOT_BUILT.to_string()))
}

/// The lead for a `package.json` a script run (`tool`, e.g. `npm test`)
/// reads: the script `name`, and whether the call adds words after it.
pub(super) fn script(path: &Path, tool: &str, name: &str, extra: bool) -> Option<String> {
    script_lead(&large_text(path)?, tool, name, extra)
}

/// One rule as written: its targets, its prerequisites, and its lines with
/// their numbers (the header, continuations and recipe lines).
#[derive(Debug)]
struct Rule {
    targets: Vec<String>,
    prereqs: Vec<String>,
    lines: Vec<(usize, String)>,
    /// A recipe, inline or on its own lines.
    recipe: bool,
    /// `target: VAR = value`: sets a variable, never a rule make runs.
    assigns: bool,
    /// A pattern, `.DEFAULT` or suffix rule: what make may use for a name
    /// with no recipe.
    implicit: bool,
}

/// One setting of a variable as written: an assignment (its continuation
/// lines with it) or a whole `define … endef` block.
#[derive(Debug)]
struct VarDef {
    name: String,
    lines: Vec<(usize, String)>,
}

/// What the lead reads from a makefile.
#[derive(Debug, Default)]
struct Parsed {
    rules: Vec<Rule>,
    phony: HashSet<String>,
    /// Every global variable setting, in file order.
    vars: Vec<VarDef>,
    /// Names set for a target (`t: X = 1`): shown with the target's rule.
    target_vars: HashSet<String>,
    unfollowed: Unfollowed,
}

/// The default goal as make sets it while it reads the file: the first
/// target of the first rule read while `.DEFAULT_GOAL` is empty that is not
/// a pattern or a special target, or what `.DEFAULT_GOAL` is set to
/// (GNU make 4.4.1, checked with `make -n`: `.hidden first:` makes `first`
/// the goal, `safe: CFLAGS = -O2` makes none, `.DEFAULT_GOAL :=` empties
/// it for the next rule).
#[derive(Debug, Default)]
enum Goal {
    #[default]
    Unset,
    Known(String),
    /// Set from a variable, `?=`, `+=` or `!=`, or a rule whose target is
    /// written with a variable: its line.
    Unknown(usize),
}

/// The first line of each feature the walk does not follow.
#[derive(Debug, Default)]
struct Unfollowed {
    include: Option<usize>,
    eval: Option<usize>,
    conditional: Option<usize>,
    implicit: Option<usize>,
    /// `$(shell …)`, `!=`, `load`: make runs something while reading.
    parse_time: Option<usize>,
    /// `SHELL`, `MAKESHELL`, `.SHELLFLAGS`, `.ONESHELL`.
    shell: Option<usize>,
    /// `.RECIPEPREFIX`: its first line, and whether a later setting was
    /// not followed (a variable in it).
    recipe_prefix: Option<(usize, bool)>,
    variable_targets: Option<usize>,
    goal: Goal,
    /// The line `.DEFAULT_GOAL` is last set at.
    goal_set: Option<usize>,
}

/// The first `:` of a rule header outside `$(…)`/`${…}`; None for an
/// assignment (`=` first, or `:=`, `::=`, `:::=`) or a line with no colon.
fn rule_colon(text: &str) -> Option<usize> {
    let mut depth = 0usize;
    for (at, ch) in text.char_indices() {
        match ch {
            '(' | '{' => depth += 1,
            ')' | '}' => depth = depth.saturating_sub(1),
            '=' if depth == 0 => return None,
            ':' if depth == 0 => {
                let rest = &text[at..];
                if rest.starts_with(":=") || rest.starts_with("::=") || rest.starts_with(":::=") {
                    return None;
                }
                return Some(at);
            }
            _ => {}
        }
    }
    None
}

/// An `=` outside `$(…)`/`${…}`: `t: X = 1` sets a variable for `t`, while
/// `t: $(SRC:.c=.o) more` is a rule whose prerequisite is a substitution
/// reference (`make -n` reads it so).
fn sets_variable(text: &str) -> bool {
    let mut depth = 0usize;
    for ch in text.chars() {
        match ch {
            '(' | '{' => depth += 1,
            ')' | '}' => depth = depth.saturating_sub(1),
            '=' if depth == 0 => return true,
            _ => {}
        }
    }
    false
}

/// `text` before its first `#` not escaped by a backslash.
fn strip_comment(text: &str) -> &str {
    let mut escaped = false;
    for (at, ch) in text.char_indices() {
        match ch {
            '#' if !escaped => return &text[..at],
            '\\' => escaped = !escaped,
            _ => escaped = false,
        }
    }
    text
}

/// An odd run of backslashes at the end continues the line, as make reads
/// it (`configured_inert`'s rule); an even run is escaped backslashes.
fn continues(line: &str) -> bool {
    line.bytes().rev().take_while(|byte| *byte == b'\\').count() % 2 == 1
}

/// The line without its leading `override`, `export`, `private` or
/// `unexport` words.
fn unqualified(code: &str) -> &str {
    let mut code = code.trim_start();
    while let Some(rest) = ["override", "export", "private", "unexport"]
        .iter()
        .find_map(|word| {
            code.strip_prefix(word)
                .filter(|rest| rest.starts_with(char::is_whitespace))
        })
    {
        code = rest.trim_start();
    }
    code
}

/// An assignment line's name, operator (`=`, `:=`, `::=`, `:::=`, `?=`,
/// `+=`, `!=`) and value.
fn assignment(code: &str) -> Option<(&str, String, &str)> {
    let code = unqualified(code);
    let eq = code.find('=')?;
    let head = code[..eq].trim_end();
    let name = head.trim_end_matches([':', '?', '+', '!']);
    let op = format!("{}=", &head[name.len()..]);
    Some((name.trim(), op, code[eq + 1..].trim()))
}

/// The notes a variable setting, global or for a target, brings.
fn note_variable(unfollowed: &mut Unfollowed, name: &str, op: &str, number: usize) {
    if matches!(name, "SHELL" | "MAKESHELL" | ".SHELLFLAGS") {
        unfollowed.shell.get_or_insert(number);
    }
    if op == "!=" {
        unfollowed.parse_time.get_or_insert(number);
    }
}

/// A global setting of `.DEFAULT_GOAL` or `.RECIPEPREFIX`, as make reads it;
/// one inside a conditional (`uncertain`) may not apply, so it is not known
/// (review #27705).
fn set_special(
    unfollowed: &mut Unfollowed,
    prefix: &mut char,
    (name, op, value): (&str, &str, &str),
    number: usize,
    uncertain: bool,
) {
    let plain = matches!(op, "=" | ":=" | "::=") && !value.contains('$') && !uncertain;
    match name {
        ".DEFAULT_GOAL" => {
            unfollowed.goal_set = Some(number);
            unfollowed.goal = if !plain || value.contains(char::is_whitespace) {
                Goal::Unknown(number)
            } else if value.is_empty() {
                Goal::Unset
            } else {
                Goal::Known(value.to_string())
            };
        }
        ".RECIPEPREFIX" => {
            let unknown = unfollowed.recipe_prefix.is_some_and(|(_, unknown)| unknown) || !plain;
            let first = unfollowed.recipe_prefix.map_or(number, |(line, _)| line);
            unfollowed.recipe_prefix = Some((first, unknown));
            if plain {
                *prefix = value.chars().next().unwrap_or('\t');
            }
        }
        _ => {}
    }
}

/// A line that ends the open recipe in make: outside every conditional it
/// does, and inside one it may (review #27705). A recipe-prefixed line read as
/// a makefile line (`tabbed`) changes nothing: no rule is open, or it may be
/// a recipe line.
fn close(
    open: &mut Option<usize>,
    kept: &mut Vec<usize>,
    maybe_outside: &mut bool,
    depth: usize,
    tabbed: Option<bool>,
) {
    if tabbed.is_some() {
        return;
    }
    if depth == 0 {
        *open = None;
        kept.clear();
        *maybe_outside = false;
    } else if open.is_some() || !kept.is_empty() {
        *maybe_outside = true;
    }
}

fn parse(text: &str) -> Parsed {
    let mut parsed = Parsed::default();
    let Parsed {
        rules,
        phony,
        vars,
        target_vars,
        unfollowed,
    } = &mut parsed;
    // The rule recipe lines join, while one is open.
    let mut open: Option<usize> = None;
    // The `define` block being read: its index in `vars`, how many `define`s
    // deep the body is (make counts nested ones), and whether it opened in a
    // conditional.
    let mut in_define: Option<usize> = None;
    let mut define_depth = 0usize;
    let mut define_in_conditional = false;
    // Where a `define` in a conditional ends on a different line in a taken
    // branch than in a skipped one, the conditionals after it are not known
    // to close: `depth` stays at least this.
    let mut floor = 0usize;
    let mut prefix = '\t';
    // review #27705: how many conditionals deep this line is. In one, a branch
    // may not be taken: a line there need not end the open recipe, so the
    // rules open when it began stay candidates for later recipe lines until
    // a line outside every conditional ends them.
    let mut depth = 0usize;
    let mut kept: Vec<usize> = Vec::new();
    // Whether make may be outside every rule although one looks open here
    // (a line in a conditional may have ended it).
    let mut maybe_outside = false;
    let mut physical = text.lines().enumerate();
    while let Some((at, first)) = physical.next() {
        // One logical line: backslash continuations joined.
        let mut lines = vec![(at + 1, first.to_string())];
        let mut joined = first.to_string();
        while continues(&joined) {
            let Some((next_at, next)) = physical.next() else {
                break;
            };
            joined.pop();
            joined.push(' ');
            joined.push_str(next);
            lines.push((next_at + 1, next.to_string()));
        }
        let number = at + 1;
        if let Some(block) = in_define {
            // As make reads a body it defines (review #27705; `make -n` probes
            // in f4-c2b-make-probes.txt): a recipe-prefixed `define` or
            // `endef` is body text, and a nested bare `define` (not
            // `export define`) needs its own `endef`, with any text after it.
            let word = joined.split_whitespace().next();
            if !first.starts_with(prefix) {
                if word == Some("define") {
                    define_depth += 1;
                } else if word == Some("endef") {
                    define_depth = define_depth.saturating_sub(1);
                }
            }
            let taken_end = define_depth == 0;
            // In a branch make skips, the body ends at the first `endef` with
            // only a comment after it, nested or recipe-prefixed alike.
            let skipped_end = define_in_conditional
                && word == Some("endef")
                && strip_comment(&joined).trim() == "endef";
            vars[block].lines.extend(lines);
            // The earliest line either reading ends it; where they part,
            // what follows is read both ways.
            if taken_end || skipped_end {
                if define_in_conditional && taken_end != skipped_end {
                    floor = floor.max(depth);
                }
                define_depth = 0;
                in_define = None;
            }
            continue;
        }
        // GNU make reads a recipe-prefixed line with no rule open as a
        // makefile line: an assignment, `include`, `define` or conditional
        // counts, and anything else stops make ("recipe commences before
        // first target"). `tabbed` is Some(false) for such a line, and
        // Some(true) for one that may be either (a line in a conditional may
        // have ended the rule): shown as a recipe line and read as one too.
        let mut tabbed = None;
        if first.starts_with(prefix) {
            let in_rule = open.is_some() || !kept.is_empty();
            if in_rule {
                let has_text = !joined[prefix.len_utf8()..].trim().is_empty();
                let mut targets: Vec<usize> = open.into_iter().collect();
                targets.extend(kept.iter().copied().filter(|rule| Some(*rule) != open));
                for rule in targets {
                    rules[rule].recipe |= has_text;
                    rules[rule].lines.extend(lines.iter().cloned());
                }
                if !maybe_outside {
                    continue;
                }
            }
            tabbed = Some(in_rule);
        }
        let code = strip_comment(&joined).trim();
        if code.is_empty() {
            continue;
        }
        if code.contains("$(shell") || code.contains("${shell") {
            unfollowed.parse_time.get_or_insert(number);
        }
        if code.contains("$(eval") || code.contains("${eval") {
            unfollowed.eval.get_or_insert(number);
        }
        let words: Vec<&str> = code.split_whitespace().take(3).collect();
        let directive = |name: &str| {
            words.first() == Some(&name)
                || (matches!(words.first(), Some(&"override" | &"export" | &"private"))
                    && words.get(1) == Some(&name))
        };
        if directive("define") {
            // Perhaps a recipe line: what follows is not hidden as a body.
            if tabbed == Some(true) {
                continue;
            }
            let name = unqualified(code)
                .strip_prefix("define")
                .and_then(|rest| rest.split_whitespace().next())
                .unwrap_or_default()
                .trim_end_matches(['=', ':', '?', '+', '!']);
            vars.push(VarDef {
                name: name.to_string(),
                lines,
            });
            in_define = Some(vars.len() - 1);
            define_depth = 1;
            define_in_conditional = depth > 0;
            close(&mut open, &mut kept, &mut maybe_outside, depth, tabbed);
            continue;
        }
        if ["include", "-include", "sinclude"]
            .iter()
            .any(|name| directive(name))
        {
            unfollowed.include.get_or_insert(number);
            close(&mut open, &mut kept, &mut maybe_outside, depth, tabbed);
            continue;
        }
        if ["load", "-load"].iter().any(|name| directive(name)) {
            unfollowed.parse_time.get_or_insert(number);
            close(&mut open, &mut kept, &mut maybe_outside, depth, tabbed);
            continue;
        }
        if ["ifeq", "ifneq", "ifdef", "ifndef", "else", "endif"]
            .iter()
            .any(|name| directive(name))
        {
            unfollowed.conditional.get_or_insert(number);
            match words.first() {
                // One that may be a recipe line never ends a conditional.
                Some(&"endif") if tabbed != Some(true) => {
                    depth = depth.saturating_sub(1).max(floor);
                }
                // `else`, and `else ifdef …`: the same conditional.
                Some(&"endif" | &"else") => {}
                _ => {
                    depth += 1;
                    if let Some(rule) = open
                        && !kept.contains(&rule)
                        && kept.len() < KEPT
                    {
                        kept.push(rule);
                    }
                }
            }
            continue;
        }
        let Some(colon) = rule_colon(code) else {
            // An assignment or another line ends the open recipe.
            if let Some((name, op, value)) = assignment(code) {
                note_variable(unfollowed, name, &op, number);
                set_special(
                    unfollowed,
                    &mut prefix,
                    (name, &op, value),
                    number,
                    depth > 0 || tabbed == Some(true),
                );
                vars.push(VarDef {
                    name: name.to_string(),
                    lines,
                });
            }
            close(&mut open, &mut kept, &mut maybe_outside, depth, tabbed);
            continue;
        };
        // A recipe-prefixed rule line with no rule open stops make; one that
        // may be a recipe line is shown as one.
        if tabbed.is_some() {
            continue;
        }
        // Grouped targets (`a b &:`) are one rule.
        let head = code[..colon].trim_end();
        let head = head.strip_suffix('&').unwrap_or(head);
        let targets: Vec<String> = head
            .split_whitespace()
            .filter(|word| *word != "&")
            .map(str::to_string)
            .collect();
        let rest = &code[colon + 1..];
        let rest = rest.strip_prefix(':').unwrap_or(rest);
        let (before_recipe, inline) = match rest.split_once(';') {
            Some((prereqs, recipe)) => (prereqs, !recipe.trim().is_empty()),
            None => (rest, false),
        };
        // `target: VAR = value` sets a variable for the target: no
        // prerequisites, no recipe, never the default goal.
        let assigns = sets_variable(before_recipe);
        if assigns && let Some((name, op, _)) = assignment(before_recipe) {
            note_variable(unfollowed, name, &op, number);
            target_vars.insert(name.to_string());
        }
        let prereqs: Vec<String> = if assigns {
            Vec::new()
        } else {
            before_recipe
                .split_whitespace()
                .filter(|word| *word != "|")
                .map(str::to_string)
                .collect()
        };
        if targets.iter().any(|target| target.contains('$')) {
            unfollowed.variable_targets.get_or_insert(number);
        }
        let special = |target: &String| target.starts_with('.') && !target.contains('/');
        // A `.PHONY` in a branch that may not be taken spares no name the
        // implicit rules.
        if depth == 0 && targets.iter().any(|target| target == ".PHONY") {
            phony.extend(prereqs.iter().cloned());
        }
        if targets.iter().any(|target| target == ".ONESHELL") {
            unfollowed.shell.get_or_insert(number);
        }
        let implicit = !assigns
            && targets.iter().any(|target| {
                target.contains('%')
                    || (special(target)
                        && target != ".ONESHELL"
                        && !INERT_SPECIAL.contains(&target.as_str()))
            });
        if implicit {
            unfollowed.implicit.get_or_insert(number);
        }
        if !assigns && matches!(unfollowed.goal, Goal::Unset) {
            // Its first target that is not a pattern or a special target.
            let eligible = targets
                .iter()
                .find(|target| !target.contains('%') && !special(target));
            unfollowed.goal = match eligible {
                // In a conditional, the rule may not be read at all.
                Some(target) if target.contains('$') || depth > 0 => Goal::Unknown(number),
                Some(target) => Goal::Known(target.clone()),
                None => Goal::Unset,
            };
        }
        let had_rule = open.is_some() || !kept.is_empty();
        if depth == 0 {
            kept.clear();
            maybe_outside = false;
        } else {
            // In a branch that may not be taken, a target's variable line may
            // end the open rule, and a rule may open the first one.
            if assigns == had_rule {
                maybe_outside = true;
            }
            if let Some(rule) = open
                && !assigns
                && !kept.contains(&rule)
                && kept.len() < KEPT
            {
                // The one open before it may still be the one later recipe
                // lines belong to.
                kept.push(rule);
            }
        }
        rules.push(Rule {
            targets,
            prereqs,
            lines,
            // `t: X = a ; b` sets X to `a ; b`: no recipe.
            recipe: inline && !assigns,
            assigns,
            implicit,
        });
        if !assigns {
            open = Some(rules.len() - 1);
        } else if depth == 0 {
            open = None;
        }
    }
    parsed
}

/// The make variables `text` references (`$(NAME)`, `${NAME}`, `$X`, the
/// name of a substitution reference, the first argument of `$(call …)` and
/// `$(value …)`), nested ones included; automatic variables (`$@`, `$(@D)`
/// …), `$(MAKE)` and the shell's `$$` are left out. Sets `computed` for a
/// name built from another reference (`$($(X)_FLAGS)`), or nesting deeper
/// than [`NESTING`] (never followed, so a hostile file cannot run the stack
/// out).
fn references(text: &str, names: &mut Vec<String>, computed: &mut bool) {
    scan_references(text, names, computed, 0);
}

/// References nested deeper than this are not followed.
const NESTING: usize = 16;
/// Names collected at most; reaching it is said (a line of 100,000 distinct
/// references costs no more than this).
const REFERENCES: usize = 4 * NAMES;

fn add_reference(name: &str, names: &mut Vec<String>) {
    let automatic = name.starts_with(['@', '<', '^', '?', '*', '+', '|', '%']);
    if names.len() < REFERENCES
        && !name.is_empty()
        && !automatic
        && name != "MAKE"
        && !names.iter().any(|known| known == name)
    {
        names.push(name.to_string());
    }
}

fn scan_references(text: &str, names: &mut Vec<String>, computed: &mut bool, depth: usize) {
    if depth > NESTING {
        *computed = true;
        return;
    }
    let add = add_reference;
    let bytes = text.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] != b'$' {
            at += 1;
            continue;
        }
        let Some(&open) = bytes.get(at + 1) else {
            break;
        };
        if open != b'(' && open != b'{' {
            if open.is_ascii_alphabetic() || open == b'_' {
                add(&text[at + 1..at + 2], names);
            }
            at += 2;
            continue;
        }
        let close = if open == b'(' { b')' } else { b'}' };
        let start = at + 2;
        // Not `depth`: that bounds the recursion below (review #27772).
        let (mut balance, mut end) = (1usize, start);
        while end < bytes.len() {
            if bytes[end] == open {
                balance += 1;
            } else if bytes[end] == close {
                balance -= 1;
                if balance == 0 {
                    break;
                }
            }
            end += 1;
        }
        let inner = &text[start..end.min(bytes.len())];
        let name_end = inner
            .find(|ch: char| ch.is_whitespace() || ch == ',' || ch == ':')
            .unwrap_or(inner.len());
        let name = &inner[..name_end];
        if name.contains('$') {
            *computed = true;
            scan_references(inner, names, computed, depth + 1);
        } else {
            let args = &inner[name_end..];
            if args.starts_with(char::is_whitespace) {
                // A function: `call` and `value` name a variable first.
                if matches!(name, "call" | "value")
                    && let Some(first) = args.trim_start().split(',').next()
                    && !first.contains('$')
                {
                    add(first.trim(), names);
                }
            } else {
                add(name, names);
            }
            scan_references(args, names, computed, depth + 1);
        }
        at = end + 1;
    }
}

/// A listed name's bytes at most: past them it is cut and marked `…`.
const NAME_BYTES: usize = 64;

fn listed(names: &[String]) -> String {
    let mut text = names
        .iter()
        .take(LISTED)
        .map(|name| {
            if name.len() <= NAME_BYTES {
                format!("`{name}`")
            } else {
                let cut = (0..=NAME_BYTES)
                    .rev()
                    .find(|at| name.is_char_boundary(*at))
                    .unwrap_or(0);
                format!("`{}…`", &name[..cut])
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    if names.len() > LISTED {
        text.push_str(&format!(" and {} more", names.len() - LISTED));
    }
    text
}

/// The rules a run with `goals` (none: the default goal) reaches in
/// `text`, by literal name, in file order, numbered, capped, with what the
/// walk did not follow.
fn make_lead(text: &str, tool: &str, goals: &[String]) -> String {
    let Parsed {
        rules,
        phony,
        vars,
        target_vars,
        unfollowed,
    } = parse(text);
    let mut run = tool.to_string();
    let mut unknown_default = None;
    let starts: Vec<String> = if goals.is_empty() {
        match &unfollowed.goal {
            Goal::Known(goal) => {
                run.push_str(&format!(" (its default goal, `{goal}`)"));
                vec![goal.clone()]
            }
            Goal::Unset => Vec::new(),
            Goal::Unknown(line) => {
                run.push_str(" (its default goal)");
                unknown_default = Some(*line);
                Vec::new()
            }
        }
    } else {
        for goal in goals {
            run.push(' ');
            run.push_str(goal);
        }
        goals.to_vec()
    };
    let mut queue: VecDeque<String> = starts.into_iter().collect();
    let mut seen: HashSet<String> = HashSet::new();
    let mut reached: BTreeSet<usize> = BTreeSet::new();
    let (mut missing, mut written, mut no_recipe) = (Vec::new(), Vec::new(), Vec::new());
    let mut capped = false;
    while let Some(name) = queue.pop_front() {
        if seen.contains(&name) {
            continue;
        }
        if seen.len() >= NAMES {
            capped = true;
            break;
        }
        seen.insert(name.clone());
        if name.contains('$') || name.contains('%') {
            written.push(name);
            continue;
        }
        let (mut found, mut recipe) = (false, false);
        for (index, rule) in rules.iter().enumerate() {
            if rule.targets.contains(&name) {
                reached.insert(index);
                // A target-specific variable alone is no rule (`make -n`:
                // "No rule to make target").
                if rule.assigns {
                    continue;
                }
                found = true;
                recipe |= rule.recipe;
                queue.extend(rule.prereqs.iter().cloned());
            }
        }
        if !found {
            missing.push(name);
        } else if !recipe && !phony.contains(&name) {
            no_recipe.push(name);
        }
    }
    // A name with no recipe here may be built by a pattern, suffix or
    // `.DEFAULT` rule: those are shown too, as what may run, after the rules
    // reached by name, so the cap never cuts what runs for what may.
    let implicit_needed = !missing.is_empty() || !no_recipe.is_empty();
    let implicit: Vec<usize> = if implicit_needed {
        rules
            .iter()
            .enumerate()
            .filter(|(index, rule)| rule.implicit && !reached.contains(index))
            .map(|(index, _)| index)
            .collect()
    } else {
        Vec::new()
    };
    // review #27693 item 1: the settings of every variable a shown line
    // references, through their own values, in file order; a name this file
    // never sets is said. A target's own settings show with its rule.
    let (mut names, mut computed) = (Vec::new(), false);
    for index in reached.iter().chain(&implicit) {
        for (_, line) in &rules[*index].lines {
            references(line, &mut names, &mut computed);
        }
    }
    let mut settings: HashMap<&str, Vec<usize>> = HashMap::new();
    for (index, var) in vars.iter().enumerate() {
        settings.entry(var.name.as_str()).or_default().push(index);
    }
    let (mut var_lines, mut unset, mut followed) = (BTreeSet::new(), Vec::new(), 0usize);
    let mut var_capped = names.len() >= REFERENCES;
    while followed < names.len() {
        if followed >= NAMES {
            var_capped = true;
            break;
        }
        let name = names[followed].clone();
        followed += 1;
        let found = settings.get(name.as_str()).cloned().unwrap_or_default();
        for index in &found {
            var_lines.insert(*index);
            for (_, line) in &vars[*index].lines {
                references(line, &mut names, &mut computed);
            }
        }
        if found.is_empty() && !target_vars.contains(&name) {
            unset.push(name);
        }
    }
    var_capped |= names.len() >= REFERENCES;
    let mut out = format!(
        "[the rules `{run}` reaches in this file, found by their literal names and shown \
         first, numbered as in the file; make may run more than these]\n"
    );
    if let Some(why) = makefile_refusal(text) {
        out.push_str(&format!(
            "[not read in full: {why}; make may run lines not shown here]\n"
        ));
    }
    if reached.is_empty() && implicit.is_empty() {
        out.push_str("[no rule here for what it runs]\n");
    }
    // The rules reached by name, then the settings of the variables they
    // use, then what may build a name with no recipe here: one cap.
    let blocks = reached
        .iter()
        .map(|index| &rules[*index].lines)
        .chain(var_lines.iter().map(|index| &vars[*index].lines))
        .chain(implicit.iter().map(|index| &rules[*index].lines));
    let (mut shown, mut cut) = (0, false);
    'rules: for block in blocks {
        for (number, line) in block {
            let line = format!("{number}: {line}\n");
            if shown >= LEAD_LINES || out.len() + line.len() > LEAD_BYTES {
                cut = true;
                break 'rules;
            }
            out.push_str(&line);
            shown += 1;
        }
    }
    if cut {
        out.push_str("[more lines of these rules are not shown here]\n");
    }
    if !unset.is_empty() {
        out.push_str(&format!(
            "[not set in this file, so make's built-in value or the environment's: {}]\n",
            listed(&unset)
        ));
    }
    if computed {
        out.push_str(&format!(
            "[a variable named through another variable, or nested over {NESTING} deep, is not \
             followed]\n"
        ));
    }
    if var_capped {
        out.push_str(&format!(
            "[the variables were followed for {NAMES} names: more may be used]\n"
        ));
    }
    if let Some(line) = unknown_default {
        out.push_str(&format!(
            "[the default goal is not known here (line {line}): no rule is shown for it]\n"
        ));
    }
    if capped {
        out.push_str(&format!(
            "[the walk stopped after {NAMES} names: more rules may run]\n"
        ));
    }
    if !missing.is_empty() {
        out.push_str(&format!(
            "[no rule in this file for {}]\n",
            listed(&missing)
        ));
    }
    if !no_recipe.is_empty() {
        out.push_str(&format!(
            "[no recipe in this file for {}]\n",
            listed(&no_recipe)
        ));
    }
    if implicit_needed {
        out.push_str(&match unfollowed.implicit {
            Some(line) => format!(
                "[make may build those with the pattern, suffix or .DEFAULT rules shown \
                 (from line {line}), or with a built-in rule]\n"
            ),
            None => "[make may build those with a built-in rule, or use the files as they are]\n"
                .to_string(),
        });
    }
    if !written.is_empty() {
        out.push_str(&format!(
            "[not followed, written with a variable or a pattern: {}]\n",
            listed(&written)
        ));
    }
    if let Some(line) = unfollowed.variable_targets {
        out.push_str(&format!(
            "[rules whose targets are written with a variable (from line {line}) are not followed]\n"
        ));
    }
    if let Some(line) = unfollowed.parse_time {
        out.push_str(&format!(
            "[make runs commands while it reads this file (from line {line}): not shown here]\n"
        ));
    }
    if let Some(line) = unfollowed.shell {
        out.push_str(&format!(
            "[the shell recipes run in is changed (line {line}): lines may not run as shown]\n"
        ));
    }
    match unfollowed.recipe_prefix {
        Some((line, true)) => out.push_str(&format!(
            "[.RECIPEPREFIX is set with a variable or in a conditional (line {line}): recipe \
             lines may be missing \
             from the rules shown]\n"
        )),
        Some((line, false)) => out.push_str(&format!(
            "[.RECIPEPREFIX is set (line {line}): recipe lines start with its character]\n"
        )),
        None => {}
    }
    if let Some(line) = unfollowed.include {
        out.push_str(&format!(
            "[this file includes others (line {line}): the rules they bring are not shown here]\n"
        ));
    }
    if let Some(line) = unfollowed.eval {
        out.push_str(&format!(
            "[$(eval …) at line {line} can make rules not shown here]\n"
        ));
    }
    if let Some(line) = unfollowed.conditional {
        out.push_str(&format!(
            "[conditionals from line {line}: rules in every branch are shown, whichever applies]\n"
        ));
    }
    if let (Some(line), None, true) = (unfollowed.goal_set, unknown_default, goals.is_empty()) {
        out.push_str(&format!("[.DEFAULT_GOAL is set at line {line}]\n"));
    }
    out
}

/// One install entry, cut to [`ENTRY_BYTES`] on a character boundary.
fn bounded(line: String) -> String {
    if line.len() <= ENTRY_BYTES {
        return line;
    }
    let mut end = ENTRY_BYTES;
    while !line.is_char_boundary(end) {
        end -= 1;
    }
    format!("{} …[cut]", &line[..end])
}

/// A dependency map's entries an install does not take from the registry.
fn from_elsewhere(key: &str, value: Option<&serde_json::Value>, lines: &mut Vec<String>) {
    match value {
        None => {}
        Some(serde_json::Value::Object(map)) => {
            for (name, spec) in map {
                let registry = match spec {
                    serde_json::Value::String(spec) => registry_spec(spec),
                    serde_json::Value::Object(_) => registry_specs(spec),
                    _ => false,
                };
                if !registry {
                    lines.push(format!(
                        "{key} {}: {spec}",
                        serde_json::Value::from(name.as_str())
                    ));
                }
            }
        }
        Some(other) => lines.push(format!("{key} (not a map): {other}")),
    }
}

/// Package runners whose words may run a script of this `package.json`.
const RUNNERS: &[&str] = &["npm", "yarn", "pnpm", "bun"];
/// npm's own words for a script: `npm test` runs `test`.
const NPM_SCRIPT_WORDS: &[(&str, &str)] = &[
    ("test", "test"),
    ("t", "test"),
    ("tst", "test"),
    ("start", "start"),
    ("stop", "stop"),
    ("restart", "restart"),
];
/// Words that point a runner at another package's scripts.
const ELSEWHERE: &[&str] = &[
    "--prefix",
    "-C",
    "--workspace",
    "-w",
    "--workspaces",
    "--ws",
    "--filter",
    "-F",
    "--dir",
    "-r",
    "--recursive",
    "--cwd",
    "workspace",
    "workspaces",
];
/// A runner's own commands: `yarn add` is no script.
const RUNNER_COMMANDS: &[&str] = &[
    "install",
    "i",
    "add",
    "remove",
    "rm",
    "uninstall",
    "update",
    "upgrade",
    "up",
    "ci",
    "exec",
    "dlx",
    "x",
    "init",
    "create",
    "publish",
    "pack",
    "link",
    "unlink",
    "why",
    "info",
    "view",
    "config",
    "cache",
    "version",
    "audit",
    "outdated",
    "list",
    "ls",
    "import",
    "rebuild",
    "prune",
    "store",
    "patch",
    "node",
    "set",
    "plugin",
    "help",
];
/// Scripts followed at most from one install, and from one script.
const SCRIPT_NAMES: usize = 32;
/// Words holding `*` matched against the script names, at most, per script.
const PATTERNS: usize = 8;
/// Said when a walk of scripts stops at [`SCRIPT_NAMES`].
fn scripts_capped() -> String {
    format!("[scripts were followed for {SCRIPT_NAMES} names: more may run]")
}

/// Adds a script to follow, once; false when one script names more than
/// [`SCRIPT_NAMES`].
fn follow(name: &str, named: &mut Vec<String>) -> bool {
    if named.iter().any(|known| known == name) {
        return true;
    }
    if named.len() >= SCRIPT_NAMES {
        return false;
    }
    named.push(name.to_string());
    true
}

/// The scripts of `scripts` a script body runs by name (review #27693 item
/// 2): `npm run X`, `npm run-script X`, `npm test`/`start`/`stop`/`restart`,
/// `yarn [run] X`, `pnpm [run] X`, `bun [run] X`, in any `&&`/`;`/`|`
/// segment. What is not followed is said in `notes`; names not among the
/// scripts go to `missing`, said on one line (review #27772).
fn scripts_named(
    body: &str,
    scripts: &serde_json::Map<String, serde_json::Value>,
    named: &mut Vec<String>,
    notes: &mut BTreeSet<String>,
    missing: &mut BTreeSet<String>,
) {
    let plain = |word: &str| {
        !word.is_empty()
            && word.chars().all(|ch| {
                ch.is_ascii_alphanumeric() || matches!(ch, ':' | '.' | '_' | '-' | '@' | '/')
            })
    };
    for segment in body.split(['\n', ';', '&', '|', '(', ')', '`']) {
        let words: Vec<&str> = segment
            .split_whitespace()
            .map(|word| word.trim_matches(['"', '\'']))
            .collect();
        for (at, word) in words.iter().enumerate() {
            let tool = word.rsplit('/').next().unwrap_or(word);
            if !RUNNERS.contains(&tool) {
                continue;
            }
            let mut elsewhere = false;
            let mut rest = words[at + 1..].iter().copied();
            let mut next_word = |elsewhere: &mut bool| {
                for word in rest.by_ref() {
                    if ELSEWHERE.iter().any(|flag| {
                        word == *flag
                            || word
                                .strip_prefix(flag)
                                .is_some_and(|tail| tail.starts_with('='))
                    }) {
                        *elsewhere = true;
                    }
                    if !word.starts_with('-') {
                        return Some(word);
                    }
                }
                None
            };
            let Some(command) = next_word(&mut elsewhere) else {
                continue;
            };
            let name = match command {
                "run" | "run-script" | "rum" | "urn" => next_word(&mut elsewhere),
                _ if tool == "npm" => NPM_SCRIPT_WORDS
                    .iter()
                    .find(|(word, _)| *word == command)
                    .map(|(_, name)| *name),
                _ if ELSEWHERE.contains(&command) => {
                    elsewhere = true;
                    None
                }
                _ if RUNNER_COMMANDS.contains(&command) => None,
                // `yarn build`: a script, when this file has one by that name.
                _ if scripts.contains_key(command) || !plain(command) => Some(command),
                _ => None,
            };
            if elsewhere {
                notes.insert("[a script runs scripts of another package: not shown here]".into());
                continue;
            }
            let Some(name) = name else {
                continue;
            };
            if !plain(name) {
                notes.insert(
                    "[a script runs another named through a variable or quotes: not followed]"
                        .into(),
                );
            } else if !scripts.contains_key(name) {
                missing.insert(name.to_string());
            } else if !follow(name, named) {
                notes.insert(scripts_capped());
                return;
            }
        }
    }
}

/// The scripts a body may run that [`scripts_named`] does not read (Reviewer
/// #27771): every whole word that names one of `scripts`, quotes trimmed
/// and an `npm:`/`yarn:`/`pnpm:`/`bun:` prefix dropped (`run-s setup`,
/// `npm --loglevel silent run setup`, `concurrently "npm:setup"`), then the
/// scripts a word holding `*` matches (`run-s "build:*"`). Only ever more
/// than the parser follows.
fn scripts_mentioned(
    body: &str,
    scripts: &serde_json::Map<String, serde_json::Value>,
    named: &mut Vec<String>,
    notes: &mut BTreeSet<String>,
) {
    let mut patterns = Vec::new();
    let words = body.split(|ch: char| {
        ch.is_whitespace()
            || matches!(
                ch,
                ';' | '&' | '|' | '(' | ')' | '`' | '"' | '\'' | '=' | ','
            )
    });
    for word in words {
        let word = ["npm:", "yarn:", "pnpm:", "bun:"]
            .iter()
            .find_map(|prefix| word.strip_prefix(prefix))
            .unwrap_or(word);
        if scripts.contains_key(word) {
            if !follow(word, named) {
                notes.insert(scripts_capped());
                return;
            }
        } else if word.contains('*') && !patterns.contains(&word) {
            if word.len() > PATTERN_BYTES {
                notes.insert(format!(
                    "[a script names a script pattern over {PATTERN_BYTES} bytes: not followed]"
                ));
            } else if patterns.len() < PATTERNS {
                patterns.push(word);
            } else {
                notes.insert("[a script names more script patterns than are followed]".into());
            }
        }
    }
    // The matching runs on the request's own async worker (`judge_stage`), so
    // its work is bounded for one body whatever the manifest holds (Reviewer
    // 8d92ddda item 8, review #28141, review #28153): each name costs its
    // length and one more, and past the budget the rest is said, not matched.
    let mut budget = MATCH_WORK;
    for pattern in patterns {
        for name in scripts.keys() {
            let Some(left) = budget.checked_sub(name.len() + 1) else {
                notes.insert(format!(
                    "[script patterns were matched against the scripts for {MATCH_WORK} bytes of names: more may run]"
                ));
                return;
            };
            budget = left;
            if glob_matches(pattern, name) && !follow(name, named) {
                notes.insert(scripts_capped());
                return;
            }
        }
    }
}

/// The longest `*` word matched against the script names; a longer one is
/// said, not followed.
const PATTERN_BYTES: usize = 256;
/// The bytes of script names one body's `*` words are matched against, in
/// all (each name costs its length and one more).
const MATCH_WORK: usize = 4 * 1024 * 1024;

/// Whether `name` matches `pattern`, a `*` standing for any run of
/// characters (wider than npm-run-all's `:`-bounded `*`, so only ever more).
/// Linear in the two lengths (Reviewer 8d92ddda item 8, review #28141): the parts
/// between the stars are matched in order, the first at the start, the last
/// at the end and each other one at its leftmost place after the one before
/// (`str::find`), which is exactly where a match may put it when `*` is the
/// only wildcard. The single-backtrack walk this replaces was O(n·m).
fn glob_matches(pattern: &str, name: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    let [first, middle @ .., last] = parts.as_slice() else {
        return pattern == name;
    };
    if name.len() < first.len() + last.len() || !name.starts_with(first) || !name.ends_with(last) {
        return false;
    }
    let mut rest = &name[first.len()..name.len() - last.len()];
    for part in middle {
        match rest.find(part) {
            Some(at) => rest = &rest[at + part.len()..],
            None => return false,
        }
    }
    true
}

/// Where a walk of `package.json` scripts writes what it shows and says.
struct ScriptWalk<'a> {
    lines: &'a mut Vec<String>,
    notes: &'a mut BTreeSet<String>,
    missing: &'a mut BTreeSet<String>,
}

impl ScriptWalk<'_> {
    /// Each script from `queue`, then the scripts it runs by name with
    /// their `pre`/`post` hooks, through what those run, breadth first and
    /// capped at [`SCRIPT_NAMES`] (review #27693, #27771).
    fn run(
        &mut self,
        scripts: &serde_json::Map<String, serde_json::Value>,
        mut queue: VecDeque<String>,
    ) {
        let mut shown: Vec<String> = Vec::new();
        while let Some(name) = queue.pop_front() {
            if shown.contains(&name) {
                continue;
            }
            if shown.len() >= SCRIPT_NAMES {
                self.notes.insert(scripts_capped());
                break;
            }
            let Some(body) = scripts.get(&name) else {
                continue;
            };
            self.lines.push(format!(
                "scripts {}: {body}",
                serde_json::Value::from(name.as_str())
            ));
            shown.push(name);
            let mut named = Vec::new();
            if let Some(text) = body.as_str() {
                scripts_named(text, scripts, &mut named, self.notes, self.missing);
                scripts_mentioned(text, scripts, &mut named, self.notes);
            }
            for name in named {
                for hook in [format!("pre{name}"), name.clone(), format!("post{name}")] {
                    if scripts.contains_key(&hook) {
                        queue.push_back(hook);
                    }
                }
            }
        }
    }
}

/// Every name missing on one line, capped like make's (review #27772), then
/// the notes, after the capped entries so a cut never drops one.
fn push_notes(out: &mut String, mut notes: BTreeSet<String>, missing: BTreeSet<String>) {
    if !missing.is_empty() {
        let missing: Vec<String> = missing.into_iter().collect();
        notes.insert(format!(
            "[scripts run {}, which are not among this package.json's scripts]",
            listed(&missing)
        ));
    }
    for note in notes {
        out.push_str(&note);
        out.push('\n');
    }
}

/// Entries under the lead's cap, each entry cut to its own.
fn push_capped(out: &mut String, lines: Vec<String>) {
    for line in lines {
        let line = bounded(line);
        if out.len() + line.len() + 1 > LEAD_BYTES {
            out.push_str("[more are not shown here]\n");
            break;
        }
        out.push_str(&line);
        out.push('\n');
    }
}

/// What a script run (`tool`, e.g. `npm test`) runs from this `package.json`
/// (F4 commit 3, review #27254): the named script with its `pre`/`post`
/// scripts, then the scripts those run by name; a missing script and words
/// added to its command line are said. None when it is not a JSON object.
fn script_lead(text: &str, tool: &str, name: &str, extra: bool) -> Option<String> {
    let manifest: serde_json::Value = serde_json::from_str(text).ok()?;
    let manifest = manifest.as_object()?;
    let mut out = format!(
        "[the script `{tool}` runs from this package.json ({}), its pre and post scripts and \
         the scripts those run by name, shown first]\n",
        serde_json::Value::from(name)
    );
    let mut lines = Vec::new();
    let mut notes = BTreeSet::new();
    let mut missing = BTreeSet::new();
    match manifest.get("scripts") {
        Some(serde_json::Value::Object(scripts)) => {
            if !scripts.contains_key(name) {
                missing.insert(name.to_string());
            }
            let queue = [
                format!("pre{name}"),
                name.to_string(),
                format!("post{name}"),
            ]
            .into_iter()
            .filter(|hook| scripts.contains_key(hook))
            .collect();
            let mut walk = ScriptWalk {
                lines: &mut lines,
                notes: &mut notes,
                missing: &mut missing,
            };
            walk.run(scripts, queue);
        }
        Some(other) => lines.push(format!("scripts (not a map): {other}")),
        None => {
            missing.insert(name.to_string());
        }
    }
    if extra {
        notes.insert(
            "[the call names more than the script: its words, and pnpm's options, join the \
             script's command line]"
                .into(),
        );
    }
    push_capped(&mut out, lines);
    push_notes(&mut out, notes, missing);
    Some(out)
}

/// What an install runs or builds from this `package.json`, mirroring
/// `configured_inert`'s manifest check (Reviewer f110f624, #27635): lifecycle
/// scripts, workspaces, a native addon, pnpm's code settings, dependencies
/// from outside the registry, and maps that are not maps; each entry capped
/// and the lead capped. It says `none` only when that check passes. None
/// when it is not a JSON object.
fn install_lead(text: &str, tool: &str) -> Option<String> {
    let manifest: serde_json::Value = serde_json::from_str(text).ok()?;
    let manifest = manifest.as_object()?;
    let mut out = format!(
        "[the scripts `{tool}` runs from this package.json, the scripts those run by name, and \
         the dependencies it takes from outside the registry, shown first; registry packages' \
         own scripts are not shown]\n"
    );
    // review #27693 item 3: the guard's own refusal, whatever is listed.
    let refusal = manifest_refusal(manifest).err();
    if let Some(why) = &refusal {
        out.push_str(&format!("[not read in full: {why}]\n"));
    }
    let mut lines = Vec::new();
    let mut notes = BTreeSet::new();
    let mut missing = BTreeSet::new();
    match manifest.get("scripts") {
        None => {}
        Some(serde_json::Value::Object(scripts)) => {
            // The lifecycle scripts, then what they run by name.
            let queue = LIFECYCLE
                .iter()
                .filter(|name| scripts.contains_key(**name))
                .map(|name| name.to_string())
                .collect();
            let mut walk = ScriptWalk {
                lines: &mut lines,
                notes: &mut notes,
                missing: &mut missing,
            };
            walk.run(scripts, queue);
        }
        Some(other) => lines.push(format!("scripts (not a map): {other}")),
    }
    if let Some(value) = manifest.get("workspaces") {
        lines.push(format!("workspaces: {value}"));
    }
    if let Some(value) = manifest
        .get("gypfile")
        .filter(|value| **value != serde_json::Value::Bool(false))
    {
        lines.push(format!("gypfile: {value}"));
    }
    for key in DEPENDENCY_MAPS {
        from_elsewhere(key, manifest.get(*key), &mut lines);
    }
    match manifest.get("pnpm") {
        None => {}
        Some(serde_json::Value::Object(pnpm)) => {
            for key in PNPM_CODE {
                if let Some(value) = pnpm.get(*key) {
                    lines.push(format!("pnpm.{key}: {value}"));
                }
            }
            from_elsewhere("pnpm.overrides", pnpm.get("overrides"), &mut lines);
        }
        Some(other) => lines.push(format!("pnpm (not a map): {other}")),
    }
    if lines.is_empty() && refusal.is_none() {
        out.push_str("[none: no lifecycle script, and every dependency is from the registry]\n");
    }
    push_capped(&mut out, lines);
    push_notes(&mut out, notes, missing);
    Some(out)
}

#[cfg(test)]
#[path = "configured_lead_tests.rs"]
mod tests;
