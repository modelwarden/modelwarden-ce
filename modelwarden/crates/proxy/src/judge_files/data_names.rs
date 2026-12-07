//! Round 3, A (review #15320, #15355; review #15354): the paths a call and the
//! shell scripts shown for it name as literal words, and the file names they
//! reach through a variable.
//!
//! The literal paths feed the data branch (a file outside the root the judge
//! asks for) and step 5's "named" test (a file in a shared temporary folder,
//! whose opened-file checks never move). The variable tails feed only the
//! `refused_origin` counter. Everything here is lexical: no file-system call,
//! nothing is evaluated, and a word with any expansion is not a literal.

use std::path::{Path, PathBuf};

use mw_core::command_ast::RedirectionKind;
use mw_core::command_facts::CdBase;
use mw_core::command_facts::CommandFacts;
use mw_core::command_facts::Completeness;
use mw_core::command_facts::syntax::{
    Budget, FactsCommand, FactsList, FactsSimple, FactsWord, parse_tolerant,
};

/// At most this many literal paths per call, the call's own first, counted
/// as they are collected (before any file-system call; review #15327 (4)).
pub(super) const NAMES_CAP: usize = 32;
/// At most this many variable tails per call.
const TAILS_CAP: usize = 64;

/// What one call and its shown scripts name.
#[derive(Debug, Default)]
pub(super) struct DataNames {
    pub(super) call: Vec<PathBuf>,
    pub(super) script: Vec<PathBuf>,
    pub(super) variable_tails: Vec<String>,
    /// Round 3 (review #15595, review #15967): the call's joins under a `cd` on
    /// its own line, with that folder and the name as written, when the call
    /// does not also write the path out. They are in `call` too, so the cd
    /// reader's own read of the join is granted; an absolute request for one
    /// takes the name's own answer (`cd_base::after_cd_absolute`).
    pub(super) after_cd: Vec<(PathBuf, String, String)>,
}

impl DataNames {
    /// The names of the call itself.
    pub(super) fn for_call(text: &str, facts: &CommandFacts) -> Self {
        let mut names = Self::default();
        literal_paths(
            text,
            facts,
            &mut names.call,
            NAMES_CAP,
            Some(&mut names.after_cd),
        );
        variable_tails(text, &mut names.variable_tails);
        names
    }

    /// Round 3 (review #15967): the folder and the name of a call join under a
    /// `cd` on its own line, for `candidate` spelled as that join.
    ///
    /// Unix-only: reached through `executed`'s `after_cd_join`, whose only
    /// caller is the unix `cd_base` path.
    #[cfg(unix)]
    pub(super) fn after_cd_join(&self, candidate: &Path) -> Option<(String, String)> {
        if candidate.to_str().is_none_or(dotted) {
            return None;
        }
        let candidate = super::written::normal(candidate);
        self.after_cd
            .iter()
            .find(|(path, ..)| *path == candidate)
            .map(|(_, dir, name)| (dir.clone(), name.clone()))
    }

    /// Add the names of a shell script shown for this call. A script's words
    /// after a `cd` on its own line name nothing (only the call's do).
    pub(super) fn add_script(&mut self, text: &str, facts: &CommandFacts) {
        let room = NAMES_CAP.saturating_sub(self.call.len());
        let mut found = std::mem::take(&mut self.script);
        literal_paths(text, facts, &mut found, room, None);
        found.retain(|path| !self.call.contains(path));
        self.script = found;
        variable_tails(text, &mut self.variable_tails);
    }

    /// Round 3, A (review #15564): add the literal data names a shown Python
    /// file opens for reading. An absolute name as written; a relative one
    /// only under `base`, the proved absolute folder the interpreter starts
    /// in. The same component rule and cap as a shell script's names.
    pub(super) fn add_python(&mut self, names: &[String], base: Option<&str>) {
        let room = NAMES_CAP.saturating_sub(self.call.len());
        for value in names {
            if self.script.len() >= room {
                break;
            }
            if dotted(value) || base.is_some_and(dotted) {
                continue;
            }
            let path = if value.starts_with('/') {
                PathBuf::from(value)
            } else if let Some(base) = base {
                Path::new(base).join(value)
            } else {
                continue;
            };
            if !path.is_absolute() || super::written::through_dot_dot(&path) {
                continue;
            }
            let path = super::written::normal(&path);
            if !self.call.contains(&path) && !self.script.contains(&path) {
                self.script.push(path);
            }
        }
    }

    /// `call_literal` or `script_literal` when `candidate` is one of the
    /// literal paths. A spelling with a `.` or `..` component never matches
    /// (step 5's component rule, review #13930).
    pub(super) fn literal_origin(&self, candidate: &Path) -> Option<&'static str> {
        if candidate.to_str().is_none_or(dotted) {
            return None;
        }
        let candidate = super::written::normal(candidate);
        if self.call.contains(&candidate) {
            Some("call_literal")
        } else if self.script.contains(&candidate) {
            Some("script_literal")
        } else {
            None
        }
    }

    /// The literal origin, else `variable` when a variable word ends in the
    /// candidate's file name.
    pub(super) fn origin(&self, candidate: &Path) -> Option<&'static str> {
        self.literal_origin(candidate).or_else(|| {
            let name = candidate.file_name()?.to_str()?;
            self.variable_tails
                .iter()
                .any(|tail| tail == name)
                .then_some("variable")
        })
    }
}

/// The literal path words of `text`'s local executions, absolute or under an
/// absolute `cd` (proved, or on its own line), plus `<` sources; each
/// lexically normal, without a
/// `.` or `..` component, at most `cap` in `out` in all.
///
/// The gates are discovery's (review #15356): complete facts and a gap-free
/// parse; an execution whose words map to its argv, that runs here (not in a
/// function body, on another host or as a wrapper's argument command), and
/// that is not a wrapper leading to such a command (`xargs cat f`,
/// `ssh host cat f`), nor `cd`/`pushd`. Never the program word, a shell's or an
/// interpreter's script operand, or a file the walker records as run: a file
/// that runs is the executed side's, with its own gates.
fn literal_paths(
    text: &str,
    facts: &CommandFacts,
    out: &mut Vec<PathBuf>,
    cap: usize,
    after_cd: Option<&mut Vec<(PathBuf, String, String)>>,
) {
    if facts.completeness != Completeness::Complete {
        return;
    }
    let parsed = parse_tolerant(text, &mut Budget::for_input(text.len()));
    if parsed.budget_exhausted || !parsed.gaps.is_empty() {
        return;
    }
    // The commands that do not run here and now, and every wrapper that
    // leads to one (`xargs cat f`, `ssh host cat f`): their words name files
    // for another command, host or time. A local hop (`timeout`, `sudo`)
    // keeps its words: that file is read here.
    let mut excluded_starts = Vec::new();
    for execution in facts.executions.iter().filter(|execution| {
        !execution.local
            || execution
                .context
                .iter()
                .any(super::executed::runs_elsewhere)
    }) {
        excluded_starts.extend(execution.root_span.map(|span| span.start));
        excluded_starts.extend(
            execution
                .via
                .iter()
                .filter_map(|hop| hop.span.map(|span| span.start)),
        );
    }
    let executed = &facts.derived.local_executed_files;
    // Joins made under a `cd` on its own line, and every other path; a join
    // the call also writes out is a plain literal.
    let mut via_assumed: Vec<(PathBuf, String, String)> = Vec::new();
    let mut plain: Vec<PathBuf> = Vec::new();
    let mut add = |value: &str, base: Option<&str>, assumed: bool| {
        if out.len() >= cap {
            return;
        }
        // An option's value (`--config=/abs/x`) is a path word of its own.
        let value = match value.split_once('=') {
            Some((option, rest)) if option.starts_with('-') => rest,
            _ => value,
        };
        // Step 5's component rule (review #13930): a `.` or `..` component in
        // the word or its base may open another file than the lexical join.
        if dotted(value) || base.is_some_and(dotted) {
            return;
        }
        let path = if value.starts_with('/') {
            PathBuf::from(value)
        } else if let Some(base) = base
            && !value.starts_with('-')
            && value.contains(['/', '.'])
        {
            Path::new(base).join(value)
        } else {
            return;
        };
        if !path.is_absolute() || super::written::through_dot_dot(&path) {
            return;
        }
        let path = super::written::normal(&path);
        match base {
            Some(base) if assumed && !value.starts_with('/') => {
                via_assumed.push((path.clone(), base.to_string(), value.to_string()));
            }
            _ => plain.push(path.clone()),
        }
        if !out.contains(&path) {
            out.push(path);
        }
    };
    let assumed_bases = after_cd.is_some();
    // The call's own names (`for_call`), not a shown script's (`add_script`).
    let the_call = after_cd.is_some();
    for execution in facts
        .executions
        .iter()
        .filter(|execution| execution.local)
        .filter(|execution| {
            !execution
                .context
                .iter()
                .any(super::executed::runs_elsewhere)
        })
    {
        let Some(span) = execution.root_span else {
            continue;
        };
        // A folder to change into is not data.
        if excluded_starts.contains(&span.start)
            || matches!(execution.program.normalized.as_str(), "cd" | "pushd")
        {
            continue;
        }
        let Some(words) = super::executed::command_words(&parsed.list, span.start) else {
            continue;
        };
        // The same mapping test as the executed files: these words are the
        // execution the facts describe, not decoded text.
        if !words
            .iter()
            .skip(1)
            .map(|word| &word.value)
            .eq(execution.argv.iter())
        {
            continue;
        }
        // Round 3 (review #15595): a `cd` on its own line into an absolute
        // folder is a base too, for the call's own words. The join names the
        // file there; whether the command's relative name reads it is the cd
        // reader's question (W-02, and A's checks for that folder), and an
        // absolute request for the join gets the same answer (review #15967).
        let (base, assumed) = match &execution.cd_base {
            CdBase::Proved(folder) if folder.starts_with('/') => (Some(folder.as_str()), false),
            CdBase::Assumed(folder) | CdBase::AssumedAfterChanges(folder)
                if assumed_bases && folder.starts_with('/') =>
            {
                (Some(folder.as_str()), true)
            }
            _ => (None, false),
        };
        let operand = super::nested::script_operand(&execution.program.normalized, &execution.argv);
        // Round 3, commit 8 (review #15982 D): the call's own words only (a
        // resolved word inside a shown script is a stated limit).
        let spelled = |word: &FactsWord| {
            if super::executed::literal_path_word(word) {
                Some(word.value.clone())
            } else if the_call {
                super::executed::written_out(text, facts, word)
            } else {
                None
            }
        };
        for (index, word) in words.iter().enumerate().skip(1) {
            if Some(index - 1) == operand {
                continue;
            }
            let Some(value) = spelled(word) else {
                continue;
            };
            if executed.contains(&value) {
                continue;
            }
            add(&value, base, assumed);
        }
        // `<` sources of this same accepted command only (review #15366 (5)):
        // the walker records redirect targets in every context.
        if let Some(simple) = simple_at(&parsed.list, span.start) {
            for redirection in simple
                .redirections
                .iter()
                .filter(|redirection| redirection.kind == RedirectionKind::Input)
            {
                if let Some(value) = spelled(&redirection.target) {
                    add(&value, base, assumed);
                }
            }
        }
    }
    if let Some(after_cd) = after_cd {
        for (path, dir, name) in via_assumed {
            if !plain.contains(&path) && !after_cd.iter().any(|(known, ..)| *known == path) {
                after_cd.push((path, dir, name));
            }
        }
    }
}

/// The simple command one of whose words starts at `start`, in `list` or a
/// compound body. None for a command only a substitution holds.
fn simple_at(list: &FactsList, start: usize) -> Option<&FactsSimple> {
    for command in list
        .pipelines
        .iter()
        .flat_map(|pipeline| &pipeline.commands)
    {
        match command {
            FactsCommand::Simple(simple) => {
                if simple
                    .program
                    .iter()
                    .chain(&simple.args)
                    .any(|word| word.span.start == start)
                {
                    return Some(simple);
                }
            }
            FactsCommand::Compound(compound) => {
                if let Some(simple) = compound
                    .bodies
                    .iter()
                    .find_map(|body| simple_at(body, start))
                {
                    return Some(simple);
                }
            }
        }
    }
    None
}

/// Whether a spelling has a `.` or `..` component anywhere (Rust's
/// `Path::components` drops an inner `.`, so this reads the text).
fn dotted(spelling: &str) -> bool {
    spelling
        .split('/')
        .any(|component| component == "." || component == "..")
}

/// The file names `text` reaches through a variable: the last component of
/// a word like `$NAME/x/f.txt` or `${NAME}/f.txt`.
fn variable_tails(text: &str, out: &mut Vec<String>) {
    let bytes = text.as_bytes();
    let mut at = 0;
    while let Some(offset) = text[at..].find('$') {
        let start = at + offset;
        at = start + 1;
        let end = text[start..]
            .find(|ch: char| {
                ch.is_whitespace()
                    || matches!(
                        ch,
                        '"' | '\'' | '`' | ';' | '|' | '&' | '(' | ')' | '<' | '>'
                    )
            })
            .map_or(text.len(), |length| start + length);
        let word = &text[start..end];
        let Some((head, tail)) = word.rsplit_once('/') else {
            continue;
        };
        let named = head.len() > 1
            && bytes
                .get(start + 1)
                .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_' || *byte == b'{');
        if named
            && !tail.is_empty()
            && tail
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
            && out.len() < TAILS_CAP
            && !out.iter().any(|known| known == tail)
        {
            out.push(tail.to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mw_core::command_facts::{Dialect, FactsCache};

    fn call_names(text: &str) -> Vec<String> {
        let facts = FactsCache::new().get(Dialect::PosixShell, text);
        DataNames::for_call(text, &facts)
            .call
            .iter()
            .map(|path| path.display().to_string())
            .collect()
    }

    /// The gates of review #15356: what a call names as data, and what it
    /// does not. Each row is the call and the paths expected.
    #[test]
    fn the_call_names_data_under_discovery_s_gates() {
        let rows: [(&str, &[&str]); 21] = [
            ("cat /mw-d/a.txt", &["/mw-d/a.txt"]),
            // A local hop reads the file here.
            ("timeout 5 cat /mw-d/t.txt", &["/mw-d/t.txt"]),
            ("grep -q x --file=/mw-d/p.txt", &["/mw-d/p.txt"]),
            ("wc -l < /mw-d/in.txt", &["/mw-d/in.txt"]),
            ("cd /mw-d && cat sub/b.txt", &["/mw-d/sub/b.txt"]),
            // The script operand runs; the file passed to it is data.
            ("bash /mw-d/x.sh /mw-d/d.txt", &["/mw-d/d.txt"]),
            ("python3 /mw-d/x.py /mw-d/e.txt", &["/mw-d/e.txt"]),
            // A loop body's script operand (the walker records none there),
            // and a sourced file (the walker records it; no shell operand).
            (
                "for i in 1; do bash /mw-d/y.sh /mw-d/z.txt; done",
                &["/mw-d/z.txt"],
            ),
            (". /mw-d/env.sh", &[]),
            // A `.` or `..` component, in the word or in the `cd` base.
            ("cat /mw-d/./f.txt /mw-d/g/../h.txt", &[]),
            ("cd /mw-d/. && cat i.txt", &[]),
            // A wrapper's argument command, another host, an unknown program.
            ("echo a | xargs cat /mw-d/j.txt", &[]),
            ("ssh example.test cat /mw-d/k.txt", &[]),
            ("$CMD /mw-d/l.txt", &[]),
            // Incomplete facts name nothing, even for a plain command beside
            // the part the facts can't follow (receipt `95acc920` n1).
            ("cat /mw-d/l2.txt; $CMD", &[]),
            // A function body that may never run.
            ("f() { cat /mw-d/m.txt; }", &[]),
            // `<` sources follow the same gates (review #15366 (5)).
            ("f() { wc -l < /mw-d/m2.txt; }", &[]),
            ("ssh example.test 'wc -l < /mw-d/k2.txt'", &[]),
            ("cd /mw-d && wc -l < in2.txt", &["/mw-d/in2.txt"]),
            // review #15665: a home spelled with `~` or `$HOME` is not a
            // written-out path, so nothing is named (or read ahead).
            ("cat ~/.bashrc", &[]),
            ("cat $HOME/.bashrc", &[]),
        ];
        let mut wrong = Vec::new();
        for (text, expected) in rows {
            let got = call_names(text);
            if got != expected {
                wrong.push(format!("{text}: {got:?}"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn a_variable_word_gives_its_file_name_and_a_literal_matches_exactly() {
        let text = "D=/mw-d; cat \"$D/v.txt\" ${D}/w.txt /mw-d/n.txt";
        let facts = FactsCache::new().get(Dialect::PosixShell, text);
        let names = DataNames::for_call(text, &facts);
        assert_eq!(names.variable_tails, ["v.txt", "w.txt"]);
        assert_eq!(names.origin(Path::new("/mw-other/v.txt")), Some("variable"));
        assert_eq!(
            names.literal_origin(Path::new("/mw-d/n.txt")),
            Some("call_literal")
        );
        assert_eq!(names.literal_origin(Path::new("/mw-d/./n.txt")), None);
        assert_eq!(names.literal_origin(Path::new("/mw-d/x/../n.txt")), None);
        assert_eq!(names.origin(Path::new("/mw-d/u.txt")), None);
    }
}
