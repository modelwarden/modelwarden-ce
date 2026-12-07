//! judge-e2e §0a step 5 (D-11's narrow roots): the agent's own file in a
//! shared temporary folder, one file at a time.
//!
//! A shared temporary folder is a root-owned, sticky, world-writable folder
//! (`/tmp`, `/var/tmp`, `/dev/shm`). Inside one, only a file's owner (or root)
//! can rename or remove it, so a plain file of this user's below folders of
//! this user's cannot be swapped by anyone else. This is the proxy-side
//! filter, for the right refusal at once; the wrapper checks owner, file type
//! and link count again on the file it opens (`read_own_temp_file_canonical`).

use std::os::unix::fs::MetadataExt;
use std::path::Path;

use mw_core::command_facts::CompoundKind;
use mw_core::command_facts::syntax::{
    Budget, FactsCommand, FactsList, FactsListOp, FactsSimple, FactsWord, parse_tolerant,
};

/// What the filter decides for a path outside the root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Grant {
    /// No shared temporary folder above it: not this rule's path.
    NotTemp,
    /// In a shared temporary folder, and this user's own plain file.
    Admit,
    /// In a shared temporary folder, but not a plain file of this user's
    /// with one link below this user's own folders, or named through a link.
    Refuse,
}

/// The grant for `candidate` (the spelling asked for) whose canonical path is
/// `canonical` (None when it does not exist).
pub(super) fn grant(candidate: &Path, canonical: Option<&Path>) -> Grant {
    #[cfg(test)]
    if !ENABLED_IN_TESTS.with(std::cell::Cell::get) {
        return Grant::NotTemp;
    }
    // SAFETY: geteuid has no preconditions and cannot fail.
    grant_for(candidate, canonical, unsafe { libc::geteuid() })
}

// The guard's other unit tests use private temp folders as their "outside the
// root" fixture for the executed-file grant; under `/tmp` or `/var/tmp` this
// rule would read those files. It is therefore on in a unit test only when the
// test enables it (always on in production and in integration tests).
#[cfg(test)]
thread_local! {
    static ENABLED_IN_TESTS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Turns the rule on for the current test thread until dropped.
#[cfg(test)]
pub(super) struct EnabledForTest(());

#[cfg(test)]
pub(super) fn enable_for_test() -> EnabledForTest {
    ENABLED_IN_TESTS.with(|enabled| enabled.set(true));
    EnabledForTest(())
}

#[cfg(test)]
impl Drop for EnabledForTest {
    fn drop(&mut self) {
        ENABLED_IN_TESTS.with(|enabled| enabled.set(false));
    }
}

pub(super) fn grant_for(candidate: &Path, canonical: Option<&Path>, euid: u32) -> Grant {
    // review #12868 (1): a reader running as root would find every root-owned
    // file in /tmp "its own"; the rule is off and today's refusal stands.
    if euid == 0 {
        return Grant::NotTemp;
    }
    let Some(canonical) = canonical else {
        return Grant::NotTemp;
    };
    let mut unsafe_between = false;
    let mut shared = false;
    for folder in canonical.ancestors().skip(1) {
        let Ok(metadata) = std::fs::symlink_metadata(folder) else {
            return Grant::NotTemp;
        };
        if shared_temp_folder(&metadata) {
            shared = true;
            break;
        }
        // Between the shared folder and the file: this user's own folders,
        // which nobody else may write. (Group write is left to the wrapper's
        // owner check on the opened file: Debian/Ubuntu make 0775 folders.)
        if !metadata.is_dir() || metadata.uid() != euid || metadata.mode() & 0o002 != 0 {
            unsafe_between = true;
        }
    }
    if !shared {
        return Grant::NotTemp;
    }
    let named_through_link = std::fs::symlink_metadata(candidate)
        .map(|metadata| metadata.file_type().is_symlink())
        .unwrap_or(true);
    let own_plain_file = std::fs::symlink_metadata(canonical).is_ok_and(|metadata| {
        metadata.file_type().is_file() && metadata.uid() == euid && metadata.nlink() == 1
    });
    if unsafe_between || named_through_link || !own_plain_file {
        Grant::Refuse
    } else {
        Grant::Admit
    }
}

/// The call's argument text, with each shell variable the call surely gives
/// an absolute value expanded where `$NAME` or `${NAME}` is used after it
/// (review #12868 (2)): the rule reads only a path the call under evaluation
/// names, never one the judge picks on its own. A value may be built from an
/// earlier one (`SP=/tmp/s; R=$SP/r9`, review #13927, live Ask `c9e7083b`);
/// see [`known_values`] for when the shell surely holds it.
pub(super) fn named_text(arguments: &serde_json::Value) -> String {
    let mut parts = Vec::new();
    strings(arguments, &mut parts);
    let text = parts.join("\n");
    let expanded = parts
        .iter()
        .map(|part| expand_known_values(part, usize::MAX))
        .collect::<Vec<_>>()
        .join("\n");
    if expanded == text {
        text
    } else {
        format!("{text}\n{expanded}")
    }
}

/// Every string in `value`, in order.
fn strings<'v>(value: &'v serde_json::Value, out: &mut Vec<&'v str>) {
    match value {
        serde_json::Value::String(text) => out.push(text),
        serde_json::Value::Array(items) => items.iter().for_each(|item| strings(item, out)),
        serde_json::Value::Object(map) => map.values().for_each(|item| strings(item, out)),
        _ => {}
    }
}

/// [`named_text`] for the judge's read answers, bounded (review #21166): at
/// most `limit` bytes of the argument text are read, and the text with the
/// known values written in stops at `limit` bytes too, so a long value used
/// many times is never copied for every use. A word cut at a limit is
/// dropped whole ([`within_words`]).
pub(super) fn named_text_within(arguments: &serde_json::Value, limit: usize) -> String {
    let mut parts = Vec::new();
    strings(arguments, &mut parts);
    let mut kept: Vec<&str> = Vec::new();
    let mut left = limit;
    for part in parts {
        let piece = within_words(part, left);
        kept.push(piece);
        left = left.saturating_sub(piece.len() + 1);
        if piece.len() < part.len() || left == 0 {
            break;
        }
    }
    let text = kept.join("\n");
    // Each part is written out within what is left of the limit.
    let mut expanded = String::new();
    for (index, part) in kept.iter().enumerate() {
        if index > 0 {
            expanded.push('\n');
        }
        if expanded.len() > limit {
            break;
        }
        expanded.push_str(&expand_known_values(part, limit - expanded.len()));
    }
    let expanded = within_words(&expanded, limit);
    if expanded == text {
        text
    } else {
        format!("{text}\n{expanded}")
    }
}

/// `text` cut to at most `limit` bytes; a word the cut falls inside is
/// dropped whole, never named in part (review #21166).
pub(super) fn within_words(text: &str, limit: usize) -> &str {
    if text.len() <= limit {
        return text;
    }
    let mut end = limit;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    if !text[end..].starts_with(char::is_whitespace) {
        end = text[..end].rfind(char::is_whitespace).unwrap_or(0);
    }
    &text[..end]
}

/// `text` with each [`known_values`] value written in place of its uses
/// where the shell surely holds it. Nothing is expanded when the parse has
/// a gap, runs out of budget, or a builtin may set a name it is given at run
/// time; a quoted heredoc's body is data the shell never reads, so it is
/// blanked for every check below and nothing in it is expanded. The result
/// stops once it passes `limit` bytes (the caller cuts it to the limit).
pub(super) fn expand_known_values(text: &str, limit: usize) -> String {
    let parsed = parse_tolerant(text, &mut Budget::for_input(text.len()));
    if parsed.budget_exhausted || !parsed.gaps.is_empty() {
        return text.to_owned();
    }
    let mut walked = Walked::default();
    walk(&parsed.list, &mut walked);
    if walked.sets_names_at_run_time {
        return text.to_owned();
    }
    let view = blanked(text, &walked.quoted_bodies);
    // review #14078: a glob qualifier acts only in an unquoted word, so that
    // one check reads the text with wholly quoted words blanked as well.
    let quoted_words: Vec<(usize, usize)> = walked
        .words
        .iter()
        .filter(|word| {
            view.get(word.start..word.end)
                .is_some_and(|text| one_quoted_span(text, word.start, &word.substitutions))
        })
        .map(|word| (word.start, word.end))
        .collect();
    if runs_glob_code(&blanked(&view, &quoted_words)) {
        return text.to_owned();
    }
    let known = known_values(&view, &parsed.list);
    let mut replacements: Vec<(usize, usize, &str)> = Vec::new();
    for value in &known {
        let braced = format!("${{{}}}", value.name);
        let plain = format!("${}", value.name);
        for (start, _) in view
            .match_indices('$')
            .filter(|&(start, _)| (value.from..value.to).contains(&start))
        {
            let rest = &view[start..];
            let end = if rest.starts_with(&braced) {
                start + braced.len()
            } else if rest.starts_with(&plain)
                && !rest[plain.len()..]
                    .starts_with(|ch: char| ch.is_ascii_alphanumeric() || ch == '_')
            {
                start + plain.len()
            } else {
                continue;
            };
            replacements.push((start, end, value.value.as_str()));
        }
    }
    replacements.sort_unstable_by_key(|&(start, _, _)| start);
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for (start, end, value) in replacements {
        if start < at {
            continue;
        }
        out.push_str(&text[at..start]);
        out.push_str(value);
        at = end;
        if out.len() > limit {
            return out;
        }
    }
    out.push_str(&text[at..]);
    out
}

/// What [`walk`] found in the commands this shell runs.
#[derive(Default)]
struct Walked {
    /// Byte ranges of quoted heredoc bodies (`<<'EOF'`).
    quoted_bodies: Vec<(usize, usize)>,
    /// Every word of these commands that starts with a quote. The parser sets
    /// each word's bounds; [`one_quoted_span`] reads the text between them.
    words: Vec<QuoteLed>,
    /// A builtin may set or unset a name it is given at run time.
    sets_names_at_run_time: bool,
}

/// A parsed word that starts with a quote: its byte range in the text, and
/// the byte ranges of the command substitutions inside it.
struct QuoteLed {
    start: usize,
    end: usize,
    substitutions: Vec<(usize, usize)>,
}

impl Walked {
    fn note(&mut self, word: &FactsWord) {
        if word.raw.starts_with(['\'', '"']) {
            self.words.push(QuoteLed {
                start: word.span.start,
                end: word.span.end,
                substitutions: word
                    .expansions
                    .iter()
                    .map(|expansion| (expansion.span.start, expansion.span.end))
                    .collect(),
            });
        }
    }
}

/// Every command this shell runs, through compound bodies (a command
/// substitution runs in a subshell and sets nothing here).
fn walk(list: &FactsList, walked: &mut Walked) {
    for command in list
        .pipelines
        .iter()
        .flat_map(|pipeline| &pipeline.commands)
    {
        for redirection in command.redirections() {
            walked.note(&redirection.target);
            if let Some(heredoc) = &redirection.heredoc
                && heredoc.quoted
            {
                walked
                    .quoted_bodies
                    .push((heredoc.body_span.start, heredoc.body_span.end));
            }
        }
        match command {
            FactsCommand::Simple(simple) => {
                walked.sets_names_at_run_time |= sets_names_at_run_time(simple);
                for word in simple.program.iter().chain(&simple.args) {
                    walked.note(word);
                }
                for assignment in &simple.assignments {
                    walked.note(&assignment.value);
                }
            }
            FactsCommand::Compound(compound) => {
                // r6: a `[[ … ]]` the parser reads as a test. See
                // [`runs_hidden_setter`] on what a test can evaluate.
                walked.sets_names_at_run_time |= compound.shape == CompoundKind::Test;
                for word in &compound.words {
                    walked.note(word);
                }
                for assignment in &compound.assignments {
                    walked.note(&assignment.value);
                }
                for body in &compound.bodies {
                    walk(body, walked);
                }
            }
        }
    }
}

/// Whether `word`, the text of one parsed word that starts at byte `base`,
/// is a single quoted span from end to end: `'…'` with no `'` inside, or
/// `"…"` whose only inner `"` sit inside a command substitution the parser
/// recorded (`skip`, as byte ranges of the whole text). A word that mixes
/// quoted and bare text, `$'…'`, and anything this cannot follow is not one.
fn one_quoted_span(word: &str, base: usize, skip: &[(usize, usize)]) -> bool {
    let bytes = word.as_bytes();
    let Some(last) = bytes.len().checked_sub(1).filter(|&last| last >= 1) else {
        return false;
    };
    match (bytes[0], bytes[last]) {
        (b'\'', b'\'') => !bytes[1..last].contains(&b'\''),
        (b'"', b'"') => {
            let mut at = 1;
            while at < last {
                if let Some(&(_, end)) = skip.iter().find(|&&(start, _)| start == base + at) {
                    // A command substitution: its quotes are its own.
                    if end <= base + at || end > base + last {
                        return false;
                    }
                    at = end - base;
                    continue;
                }
                match bytes[at] {
                    b'\\' => at += 2,
                    b'"' => return false,
                    _ => at += 1,
                }
            }
            at == last
        }
        _ => false,
    }
}

/// review #13944 A1, #14078: whether `bare`, the text with wholly quoted
/// words blanked, may hold a zsh glob qualifier that runs code (`*(e:'…':)`,
/// `*(+cmd)`, also behind `(#q`). A qualifier acts only in an unquoted word,
/// when file names are generated; a quoted value is globbed later only
/// through `$~`/`${~`, `${(…)…}`, `eval` or an option change, and each of
/// those refuses everything already. The copy without quotes is read too, so
/// a spelling split by quotes after an unquoted `(` (`*("e":…)`) is seen.
/// Bash has no qualifiers: there `*(e:…:)` is only a pattern.
fn runs_glob_code(bare: &str) -> bool {
    static QUALIFIER: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"\((?:#q)?[^()\s'\x22]*(?:e[^A-Za-z0-9\s()]|\+[A-Za-z_])")
            .expect("valid qualifier pattern")
    });
    let unquoted = without_quoting(bare);
    QUALIFIER.is_match(bare) || QUALIFIER.is_match(&unquoted)
}

/// `text` with each byte range written as spaces (offsets unchanged).
fn blanked(text: &str, ranges: &[(usize, usize)]) -> String {
    let mut view = text.to_owned();
    for &(start, end) in ranges {
        if let Some(body) = text.get(start..end) {
            view.replace_range(start..end, &" ".repeat(body.len()));
        }
    }
    view
}

/// Builtins (bash 5.3, zsh 5.9 and its modules) that set or unset a variable
/// named by an operand. r7 adds `syserror`, `sysopen`, `syswrite`,
/// `zlistattr` and `ztie` (`test_eval_probe14.py`). Like most of zsh's module
/// builtins here they exist only once their module is loaded, and the walk
/// refuses `zmodload`: their rows are for a module a start-up file loaded.
const NAME_SETTERS: &[&str] = &[
    "bind",
    "compadd",
    "getln",
    "getopts",
    "let",
    "pcre_match",
    "read",
    "strftime",
    "syserror",
    "sysopen",
    "sysread",
    "syswrite",
    "unset",
    "vared",
    "zformat",
    "zgetattr",
    "zle",
    "zlistattr",
    "zparseopts",
    "zpty",
    "zregexparse",
    "zselect",
    "zsocket",
    "zstat",
    "zsystem",
    "ztcp",
    "ztie",
];

/// The text as the shell reads its words: without a backslash-newline pair
/// (r7: the shell deletes it before it reads the word, so `S\<newline>P` is
/// `SP`, also in `setopt`, `IFS` and `$((`; `test_eval_probe10.py`), and
/// without quotes and backslashes (review #13944).
fn without_quoting(text: &str) -> String {
    text.replace("\\\n", "")
        .chars()
        .filter(|ch| !matches!(ch, '"' | '\'' | '\\'))
        .collect()
}

/// r7: an escape inside `$'…'` that can spell a letter: `\x53`, `\123`,
/// `\u0053`, `\U00000053`. The parser decodes the word and keeps it
/// literal, so `read $'\x53P'` is `read SP` to the walk, while no check on
/// the text finds `SP` (`test_eval_probe10.py`: `read`, `export`, `typeset`,
/// `printf -v`, `unset`, zsh's `set -A`, and a subscript spelled `\x5b`). The
/// other escapes (`\n`, `\t`, `\\`, `\'`, and `\c`, a control character)
/// spell no character of a name.
fn spells_by_escape(text: &str) -> bool {
    static ESCAPED: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"(?s)\$'(?:[^'\\]|\\.)*?\\[0-7xuU]").expect("valid escape pattern")
    });
    ESCAPED.is_match(text)
}

/// r7: variables whose assignment defines code or switches a mode, with no
/// builtin the walk refuses (`test_eval_probe9.py`, `test_eval_probe11.py`):
/// zsh's `functions` hash makes a string a function (`functions=(f '…')`,
/// `+=`, `set -A functions`), its `options` hash switches an option with no
/// `setopt`, and the `aliases` hashes define aliases; in bash `BASH_ALIASES`
/// defines an alias and `POSIXLY_CORRECT` switches alias expansion on. A
/// mention of one names nothing, as a mention of `IFS` does. The name must
/// stand as a word: after `-`, `/` or `.`, or before `.`, `/` or `-`, it is
/// an option or a file name (`--options`, `lib/functions.sh`). A name glued
/// to an option letter (`set -Afunctions`) is [`glued_to_option`]'s.
fn names_code_or_mode(text: &str) -> bool {
    static NAMES: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(concat!(
            r"(?:^|[^A-Za-z0-9_./-])",
            r"(?:functions|dis_functions|options|aliases|galiases|saliases",
            r"|dis_aliases|dis_galiases|dis_saliases|BASH_ALIASES|POSIXLY_CORRECT)",
            r"(?:$|[^A-Za-z0-9_./-])",
        ))
        .expect("valid name pattern")
    });
    NAMES.is_match(text)
}

/// r7: an element of a compound array assignment that starts with a
/// subscript (`ARR=([$X]=x)`, `ARR+=([B]=x)`, also one element per line).
/// Both shells read the subscript as arithmetic, which assigns (`X='SP=7'`)
/// and follows a bare name to its value (`B='SP=7'`), and no builtin runs
/// (`test_eval_probe16.py`, `test_eval_probe17.py`). The other subscript
/// spellings are [`evaluates_arithmetic`]'s; this one has no name in front
/// of its `[`. Any word that starts with `[…]=` or `[…]+=` counts, on the
/// text as it is: quotes inside the brackets do not hide it (`['$X']=`,
/// `["$X"]=`), and a quoted or escaped `[` or `=` is no subscript in either
/// shell (`\[$X]=x`, `"[$X]"=x`, `[$X]\=x` set nothing; measured). The
/// subscript may hold brackets of its own and line breaks (bash:
/// `[A[X]]=x`, `[<newline>$X]=x`; `test_eval_probe18.py`), so the pattern
/// runs from the `[` to the first `]=` or `]+=`, whatever stands between.
fn subscript_in_compound(text: &str) -> bool {
    static ELEMENT: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"(?s)[(\s]\[.*?\]\+?=").expect("valid element pattern")
    });
    ELEMENT.is_match(text)
}

/// r7: an option word that carries its argument glued on. `printf -vSP`,
/// `print -vSP`, `read -aSP`, `wait -pSP` and zsh's `set -ASP` set `SP`
/// (`test_eval_probe10.py`), and in `-vSP` no word break stands before the
/// name, so the count of the name in the text misses it. Every literal word
/// of the command is looked at: an earlier option's own argument does not
/// end the options (`printf -v X -vSP b`, `read -u 0 -aSP`), and neither
/// does a `--` that is such an argument (`read -d -- -aSP`, `compgen -P --
/// -VSP`; reviewer's `r7_neighbours_probe.py`). A table of which options take
/// an argument would be exact, and one missing entry in it would be a hole.
/// The cost: an operand that looks like such an option (`printf '%s'
/// -verbose`) refuses too. For the other builtins of [`NAME_SETTERS`] any
/// option word longer than its letter refuses: `zparseopts -ASP` sets `SP`
/// in a fresh zsh, and `strftime -sSP`, `zstat -ASP`, `pcre_match -vSP`,
/// `zselect -aSP`, `sysread -cSP` and `sysopen -uSP` do once their module is
/// loaded (`test_eval_probe14.py`).
fn glued_to_option(name: &str, args: &[FactsWord]) -> bool {
    let letters: &[char] = match name {
        "printf" | "print" => &['v'],
        "read" => &['a'],
        "wait" => &['p'],
        "set" => &['A'],
        "compgen" => &['V'],
        name if NAME_SETTERS.contains(&name) => &[],
        _ => return false,
    };
    args.iter()
        .filter(|arg| arg.literal && arg.value.len() > 1 && arg.value.starts_with(['-', '+']))
        .any(|arg| {
            let rest = &arg.value[1..];
            if letters.is_empty() {
                return rest.chars().count() > 1;
            }
            rest.char_indices()
                .any(|(at, ch)| letters.contains(&ch) && at + ch.len_utf8() < rest.len())
        })
}

/// r7: a word built at run time in `wait`, `compgen` or zsh's `print`. Their
/// name-taking option (`-p`, `-V`, `-v`) may stand anywhere before the
/// operands, so the word may be the option and the name together
/// (`O=-pS; wait -n ${O}P` sets `SP` with nothing glued in the text;
/// measured by Reviewer, round 3). `printf`, `read` and `set` refuse a run-time
/// word in that place already. For these three the arms below now only
/// repeat this for a first word.
fn option_at_run_time(name: &str, args: &[FactsWord]) -> bool {
    matches!(name, "wait" | "compgen" | "print") && args.iter().any(|arg| !arg.literal)
}

/// r7: a declaration that bash does not read as one. Behind `builtin` or
/// `command`, or with its own name quoted or escaped (`\export`, `'export'`,
/// `ex""port`), its operands are ordinary words, so an unquoted value
/// splits: `X='1 SP=/b'; builtin export A=$X` declares `SP` too
/// (`test_eval_probe15.py`; zsh does not split, and neither shell does for
/// the bare word). There any operand built at run time refuses. `private`
/// is zsh's alone and is not listed.
fn declares_by_ordinary_words(name: &str, args: &[FactsWord]) -> bool {
    matches!(
        name,
        "declare" | "typeset" | "local" | "readonly" | "export"
    ) && args.iter().any(|arg| !arg.literal)
}

/// r7: whether the name part of a declaration operand (before `=` or `+=`)
/// is a bare plain name. Before r7 only `$` and a backtick were looked for
/// in it. Measured, each with no `$` in the name part:
/// - `export S{P,x}=/b` declares `SP` by brace expansion
///   (`test_eval_probe10.py`), and `export S?=/b` by a glob, when a matching
///   path exists under the folder the shell is in (`test_eval_probe15.py`);
/// - a quote or a backslash in the name part (`'A'=$X`, `\A=$X`, `A\=$X`,
///   `'A='$X`) makes the word an ordinary word in bash, whose value splits
///   (`test_eval_probe16.py`), and so does no name at all (`=$X`);
/// - the whole operand in double quotes is one too: `export "A=$@"` declares
///   one name per positional parameter in both shells, and bash reads
///   `declare -a "ARR=($Y)"` again, subscripts included
///   (`test_eval_probe16.py`, `test_eval_probe17.py`).
fn plain_declared_name(raw: &str) -> bool {
    let name = raw.split_once('=').map_or(raw, |(name, _)| name);
    let name = name.strip_suffix('+').unwrap_or(name);
    !name.is_empty()
        && name
            .chars()
            .all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
}

/// Precommand modifiers (and the `time` keyword, should the parser keep it
/// as a word): each runs the command word after its options.
const MODIFIERS: &[&str] = &[
    "builtin",
    "command",
    "exec",
    "noglob",
    "nocorrect",
    "-",
    "time",
];

/// Reviewer (review #13934 B3, #13944, #13945; review #13942): a simple command
/// that may set a variable whose name only exists at run time, or run code
/// the walk never reads, which no check on the text can see.
fn sets_names_at_run_time(simple: &FactsSimple) -> bool {
    simple
        .program
        .as_ref()
        .is_some_and(|program| runs_hidden_setter(program, &simple.args))
}

/// `program` run with `args`:
/// - a program word built at run time that is not a path (`$C ${N}P`);
/// - a precommand modifier, looked through to the command word it runs
///   (`command eval '…'`, `builtin read ${N}P`);
/// - `eval`, `source` or `.`: code the walk never reads (in the walk, so
///   quoting the word, `e''val`, does not hide it);
/// - A2: anything that defines or loads code (`alias rd=read`, then
///   `rd ${N}P` on a later line; `enable -f`; `zmodload`; `autoload`; `fc`;
///   `zstyle -e`);
/// - A3: a string kept to run later (`trap '…' DEBUG`, zsh's `sched`);
/// - a callback or command string given by option (`mapfile -C '…'`,
///   `compgen -C`/`-F`);
/// - `printf -v`/`print -v`/`wait -p`/`compgen -V` with a run-time operand,
///   a declaration whose name (or `-n` target) is built at run time, and a
///   [`NAME_SETTERS`] builtin with an operand built at run time that is not
///   a path (`read ${N}P`);
/// - r6: any test command. A test can evaluate an operand: bash reads the
///   subscript of `-v NAME[…]` as arithmetic, zsh the operand of `-t`, and
///   both the operands of the comparisons in `[[ … ]]`. Measured in bash
///   5.3.9 and zsh 5.9 (`test_eval_probe.py`, `test_eval_probe2.py`): that
///   happens with the operator in any position (`[ -n x -a -v $Z ]`,
///   `[ ! ! -v $Z ]`), with the operator held in a value (`[ $O $Z ]`) and
///   when one word splits into operator and operand, so no pattern on the
///   text sees every spelling. `test` is refused by name here, and so is
///   a quoted or escaped `[` (`'['`, `\[`: still the builtin, measured in
///   `test_eval_probe4.py`). A bare `[` or `[[` is refused by the first
///   rule: the parser marks it as not literal, because `[` is a glob
///   character, and it is no path. A `[[ … ]]` with `&&`, `||`,
///   parentheses, `<` or `>` in it is a compound to the parser; [`walk`]
///   refuses that one. (A quoted `[[` is no reserved word and runs nothing;
///   `/usr/bin/test` by its path is another process and sets nothing here.)
/// - r6: a builtin that reads an operand as arithmetic: `let`, zsh's
///   `repeat`, `integer` and `float`, and `return`, `exit`, `shift`, `break`
///   and `continue` unless every operand is a plain number or `$?`. Refused
///   on the parsed command, so the position does not matter: measured in
///   `test_eval_probe5.py` after `!`, `if`, `while`, `until`, `time`, a
///   prefix assignment, a redirection and every precommand modifier;
/// - r6: `set` with a run-time word before `--`
///   ([`sets_through_run_time_word`]), `unset` or a declaration with zsh's
///   `-m` ([`names_by_pattern`]), and the builtins the census found with no
///   decision (`bindkey`, the completion builtins, `disable`, `functions`,
///   `r`, `bye`, `logout`), and bash's `jobs -x`
///   ([`runs_a_handed_command`]).
///
/// The look-through takes `command -v NAME` for a run of `NAME`, so
/// `command -v test` refuses though it only looks the name up: the safe
/// side of a common idiom.
fn runs_hidden_setter(program: &FactsWord, args: &[FactsWord]) -> bool {
    if !program.literal {
        return !path_shaped(&program.raw);
    }
    let name = program.value.as_str();
    if MODIFIERS.contains(&name) {
        let mut rest = args;
        while let Some((first, tail)) = rest.split_first() {
            // A word built at run time is taken as the command word: refused
            // below unless it is a path (`exec "$R/run.sh"`).
            if !first.literal {
                break;
            }
            if first.value == "--" {
                rest = tail;
                break;
            }
            if !first.value.starts_with('-') || first.value == "-" {
                break;
            }
            // `exec -a NAME`: the option takes the next word.
            rest = if name == "exec" && first.value.contains('a') {
                tail.get(1..).unwrap_or_default()
            } else {
                tail
            };
        }
        // r7: behind a modifier bash reads a declaration's operands as
        // ordinary words ([`declares_by_ordinary_words`]).
        return rest.split_first().is_some_and(|(inner, tail)| {
            runs_hidden_setter(inner, tail)
                || (inner.literal && declares_by_ordinary_words(&inner.value, tail))
        });
    }
    // r7: a name glued to its option letter, or an option built at run
    // time, in the builtins whose options can take a name; and a declaration
    // whose own name is quoted or escaped, which bash reads as ordinary words.
    if glued_to_option(name, args)
        || option_at_run_time(name, args)
        || (program.raw != program.value && declares_by_ordinary_words(name, args))
    {
        return true;
    }
    match name {
        "eval" | "source" | "." => true,
        "alias" | "enable" | "zmodload" | "autoload" | "fc" | "zstyle" => true,
        "trap" | "sched" => true,
        "test" | "[" => true,
        "let" | "repeat" | "integer" | "float" => true,
        // r6: the builtins of bash 5.3.9 and zsh 5.9 that had no decision
        // (see the census test): they run or define code this text does not
        // hold, or work on names only inside a completion.
        "bindkey" | "disable" | "functions" | "r" | "bye" | "logout" => true,
        "comparguments" | "compcall" | "compctl" | "compdescribe" | "compfiles" | "compgroups"
        | "complete" | "compopt" | "compquote" | "compset" | "comptags" | "comptry"
        | "compvalues" => true,
        "set" => sets_through_run_time_word(args),
        "jobs" => runs_a_handed_command(args),
        "unset" => run_time_operand(args) || names_by_pattern(args) || may_split_by_braces(args),
        "return" | "exit" | "shift" | "break" | "continue" => {
            args.iter().any(|arg| !plain_count(arg))
        }
        "printf" | "print" => name_through_option(args, 'v') || format_built_after_dashes(args),
        "wait" => name_through_option(args, 'p'),
        "compgen" => name_through_option(args, 'V') || runs_code_through_option(args, &['C', 'F']),
        "mapfile" | "readarray" => runs_code_through_option(args, &['C']) || run_time_operand(args),
        "declare" | "typeset" | "local" | "readonly" | "export" | "private" => {
            declares_run_time_name(args) || names_by_pattern(args) || value_may_read_as_array(args)
        }
        name if NAME_SETTERS.contains(&name) => run_time_operand(args),
        _ => false,
    }
}

/// r6: the operand of `return`, `exit`, `shift`, `break` or `continue` that
/// nothing evaluates beyond its digits: a plain number, or `$?`.
fn plain_count(word: &FactsWord) -> bool {
    let raw = word.raw.as_str();
    (!raw.is_empty() && raw.bytes().all(|byte| byte.is_ascii_digit()))
        || matches!(raw, "$?" | "\"$?\"")
}

/// r6: `printf -- $F B`. After `--` the next word is the format, and zsh
/// reads the operand of a numeric conversion in it as arithmetic. (Without
/// `--`, a first word built at run time is refused by
/// [`name_through_option`] already.)
fn format_built_after_dashes(args: &[FactsWord]) -> bool {
    matches!(args, [dashes, format, ..] if dashes.literal && dashes.value == "--" && !format.literal)
}

/// r6: `set` with a word built at run time before any `--`. That word may
/// be zsh's `-A`, or the name after it (`set -A ${N}P /etc`,
/// `O=-A; set $O ${N}P /etc`), which assigns an array to a name the text
/// does not hold. After `--` every word is a positional parameter.
fn sets_through_run_time_word(args: &[FactsWord]) -> bool {
    args.iter()
        .take_while(|arg| !(arg.literal && arg.value == "--"))
        .any(|arg| !arg.literal)
}

/// r6 (review #14384): bash's `jobs -x COMMAND ARGS` runs the command in
/// this shell (`jobs -x unset X` unsets `X`; measured in
/// `runs_command_probe.py`). Refused with a literal `-x`, and with any word
/// built at run time, which may be that option.
fn runs_a_handed_command(args: &[FactsWord]) -> bool {
    args.iter()
        .any(|arg| !arg.literal || (arg.value.starts_with('-') && arg.value.contains('x')))
}

/// r6: zsh's `-m` (or `+m`) on `unset` and the declaration builtins takes
/// its operands as patterns, so it reaches names the text does not hold:
/// `unset -m 'S*'` unsets `SP`, `typeset -m -u 'S*'` upper-cases its value
/// (`test_eval_probe6.py`).
fn names_by_pattern(args: &[FactsWord]) -> bool {
    args.iter()
        .any(|arg| arg.literal && arg.value.starts_with(['-', '+']) && arg.value.contains('m'))
}

/// r8 review round b G3: the parser takes a word for a brace expansion only
/// from its text up to the first `}`, quotes and escapes ignored, so
/// `{x"}",S}P` reads as one literal word while bash makes `x}P SP` of it
/// (`unset {x"}",S}P` unsets `SP`; measured in bash 5.3.9). Until the parser
/// honours quotes there (r9), an operand with a `{` refuses.
fn may_split_by_braces(args: &[FactsWord]) -> bool {
    args.iter().any(|arg| arg.raw.contains('{'))
}

/// An operand built at run time that is not a path.
fn run_time_operand(args: &[FactsWord]) -> bool {
    args.iter()
        .any(|arg| !arg.literal && !path_shaped(&arg.raw))
}

/// A literal option word naming one of `options` (a callback or a command
/// string the builtin runs).
fn runs_code_through_option(args: &[FactsWord], options: &[char]) -> bool {
    args.iter()
        .any(|arg| arg.literal && arg.value.starts_with('-') && arg.value.contains(options))
}

/// An option word may be built at run time, or `-<option>` is given and an
/// operand is built at run time.
fn name_through_option(args: &[FactsWord], option: char) -> bool {
    let run_time = args.iter().any(|arg| !arg.literal);
    args.first().is_some_and(|arg| !arg.literal)
        || (run_time
            && args
                .iter()
                .any(|arg| arg.literal && arg.value.starts_with('-') && arg.value.contains(option)))
}

/// A declared name built at run time (`export "$N=x"`), or a nameref
/// (`typeset -n`) with any operand built at run time.
fn declares_run_time_name(args: &[FactsWord]) -> bool {
    let nameref = args
        .iter()
        .any(|arg| arg.literal && arg.value.starts_with('-') && arg.value.contains('n'));
    args.iter()
        .any(|arg| !arg.literal && (nameref || !plain_declared_name(&arg.raw)))
}

/// r8 (r7 gate review b, F2): bash reads a declaration's value again as an
/// array assignment, subscripts evaluated, when the name is or becomes an
/// array and the expanded value starts with `(` and ends with `)`:
/// `declare -a ARR="($Y)"`, `declare -a ARR=$Z`, `A=(); declare A="($Y)"`,
/// `declare DIRSTACK=$Z` (measured in bash 5.3.9; zsh reads none of them). A
/// start-up file or an earlier command can make any name an array, so a value
/// built at run time refuses unless a literal first character other than `(`
/// or a literal last character other than `)` rules that shape out
/// (`export PATH=$PATH:/x`, `export PATH="/x:$PATH"` stay known). bash reads
/// the value again after quote removal, so a literal word refuses too when its
/// value starts with `(` (`"("'[X]=x)'`, `\(\[X\]=x\)`); and a `~` after `=`
/// or `:` expands HOME, OLDPWD, PWD (`~+`) or the folder stack (`~N`), which
/// the text can set (`ARR=~`, `$Y:~`; r8 review F1 to F3, measured in bash
/// 5.3.9). A literal word with a `{` refuses as well: the parser takes a word
/// for a brace expansion only from its text up to the first `}`, quotes and
/// escapes ignored, so `ARR={"("'[X]=x '"}"')',}` reads as literal while bash
/// makes `ARR=([X]=x })` of it (review round b G1; r9 moves this to the
/// parser).
fn value_may_read_as_array(args: &[FactsWord]) -> bool {
    args.iter().any(|arg| {
        if arg.literal {
            return arg.raw.contains('{')
                || arg
                    .value
                    .split_once('=')
                    .is_some_and(|(_, value)| value.starts_with(['(', '~']));
        }
        arg.raw
            .split_once('=')
            .is_some_and(|(_, value)| !literal_head(value) && !literal_tail(value))
    })
}

/// r8: the value's first character, after any opening quotes, is literal
/// text and not `(`, so the expanded value starts with it. A `{` may open a
/// brace expansion whose first word starts with `(`, and a `~` expands HOME,
/// so neither counts.
fn literal_head(value: &str) -> bool {
    value
        .trim_start_matches(['"', '\''])
        .chars()
        .next()
        .is_some_and(|ch| !matches!(ch, '(' | '{' | '~' | '\\' | '$' | '`'))
}

/// r8: the text after the value's last expansion (`$NAME`, `${…}`, `$1`, `$@`,
/// …) is literal, not empty, and does not end with `)`, so the expanded value
/// ends with it. Quotes change no character of that text (`"$Z"x` ends with
/// `x`). The tail is taken after the last `$` or `}`, whichever is later, so
/// a `$` nested in `${…}` (`${A:-$B)}`) does not end the expansion early. A
/// `$(…)` needs no rule of its own (its text ends with `)`); a backquoted
/// one leaves no tail.
fn literal_tail(value: &str) -> bool {
    if value.contains('`') {
        return false;
    }
    let text: String = value
        .chars()
        .filter(|ch| !matches!(ch, '"' | '\''))
        .collect();
    let Some(at) = text.rfind(['$', '}']) else {
        return false;
    };
    let rest = if text[at..].starts_with('}') {
        &text[at + 1..]
    } else {
        let after = &text[at + 1..];
        if after.starts_with(|ch: char| ch.is_ascii_alphabetic() || ch == '_') {
            after.trim_start_matches(|ch: char| ch.is_ascii_alphanumeric() || ch == '_')
        } else {
            after.get(1..).unwrap_or("")
        }
    };
    !rest.is_empty() && !rest.contains(['\\', '~']) && !rest.ends_with(')')
}

/// A word that names a path, so never a name or a builtin: it starts with
/// `/`, `./`, `../` or `~/`, or with a plain `$NAME/` or `${NAME}/`.
fn path_shaped(raw: &str) -> bool {
    static PATH_WORD: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(concat!(
            r#"^(?:["']?(?:/|\./|\.\./|~/)"#,
            r#"|"?\$(?:\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z_][A-Za-z0-9_]*)/)"#,
        ))
        .expect("valid path-word pattern")
    });
    PATH_WORD.is_match(raw)
}

/// One shell assignment: its name, its value's raw text (and unquoted text
/// when literal), and the offset from which it holds.
struct Assigned {
    name: String,
    raw: String,
    literal: Option<String>,
    from: usize,
}

/// A value the shell surely holds: `name` is `value` from byte `from` up to
/// (not including) byte `to` of the call's text.
struct Known {
    name: String,
    value: String,
    from: usize,
    to: usize,
}

/// Programs that can set or unset a shell variable, or run code the analysis
/// does not read; a value is not followed past one at the top level.
const VALUE_CHANGERS: &[&str] = &[
    "eval",
    "source",
    ".",
    "read",
    "readarray",
    "mapfile",
    "getopts",
    "unset",
    "declare",
    "typeset",
    "local",
    "readonly",
    "let",
    "builtin",
    "command",
    "exec",
    "trap",
    "alias",
    "enable",
];

/// `$NAME` or `${NAME}` (optionally double-quoted) plus a literal path
/// suffix: the only reference a value may be built from.
static REFERENCE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    regex::Regex::new(concat!(
        r#"^("?)\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))"#,
        r#"(/[^"'$`\\*?\[\]~\s]*)?("?)$"#,
    ))
    .expect("valid reference pattern")
});

/// review #13927, review #13923, #13934: the absolute values the shell surely
/// holds in `view` (the call's text with quoted heredoc bodies blanked).
///
/// Only an assignment that runs at the top level and in order counts (as
/// `written.rs`'s `in_order`): a standalone `NAME=value` or `export
/// NAME=value` in the leading `;`/`&&`/newline list of simple commands,
/// before any pipe, `||`, `&`, compound command or [`VALUE_CHANGERS`]
/// program. A prefix assignment (`R=/x cmd $R`) does not: the command's
/// words expand before it. The value is a literal absolute path, or
/// `$NAME`/`${NAME}` of a value known there plus a literal suffix.
///
/// - B1: after an `&&` whose left side may fail (anything but an
///   assignment-only command that cannot fail), the value holds only to the
///   end of that `&&` chain: if the left side fails, a later use sees the
///   inherited value.
/// - B2: a name the shell sets, uses or protects itself ([`shell_named`]) is
///   never known.
/// - B3: a name assigned more than once or appearing anywhere but as a plain
///   use ([`assigned_once_and_untouched`]) is not known; nor is anything
///   when the text may change how a word expands ([`changes_expansion`]) or
///   evaluates arithmetic ([`evaluates_arithmetic`]). Code the analysis does
///   not read (`eval`, `source`, `.`) is refused by the walk
///   ([`runs_hidden_setter`]) before this runs.
fn known_values(view: &str, list: &FactsList) -> Vec<Known> {
    // review #13944: also in the text without quotes and backslashes, so a
    // quoted spelling (`s''et -f`, `$'(''(S'…`) is still seen.
    let unquoted = without_quoting(view);
    // r7: an escape that spells a name, read on the text as it is and with
    // line continuations deleted (and nothing else deleted: the copy without
    // quoting has lost the quote and the backslash this pattern looks for);
    // any mention of a variable whose assignment defines code or switches a
    // mode; and a subscript inside a compound array assignment (on the
    // text as it is: a quoted `[` is no subscript).
    let joined = view.replace("\\\n", "");
    if spells_by_escape(view)
        || spells_by_escape(&joined)
        || names_code_or_mode(view)
        || names_code_or_mode(&unquoted)
        || subscript_in_compound(view)
    {
        return Vec::new();
    }
    if [view, unquoted.as_str()]
        .into_iter()
        .any(|text| changes_expansion(text) || evaluates_arithmetic(text))
    {
        return Vec::new();
    }
    let mut known: Vec<Known> = Vec::new();
    let mut chain_may_fail = false;
    for (index, pipeline) in list.pipelines.iter().enumerate() {
        let before = index
            .checked_sub(1)
            .and_then(|previous| list.operators.get(previous))
            .copied();
        let after = if index + 1 < list.pipelines.len() {
            list.operators.get(index).copied()
        } else {
            list.trailing_operator
        };
        // An `||` or `&` after a pipeline stops the walk there, so no
        // pipeline after one is reached.
        if pipeline.negated || matches!(after, Some(FactsListOp::Or | FactsListOp::Background)) {
            break;
        }
        if before != Some(FactsListOp::And) {
            chain_may_fail = false;
        }
        let [FactsCommand::Simple(simple)] = pipeline.commands.as_slice() else {
            break;
        };
        let assigned: Vec<Assigned> = match &simple.program {
            None => simple
                .assignments
                .iter()
                .filter(|assignment| !assignment.array)
                .map(|assignment| Assigned {
                    name: assignment.name.clone(),
                    raw: assignment.value.raw.clone(),
                    literal: assignment
                        .value
                        .literal
                        .then(|| assignment.value.value.clone()),
                    from: assignment.span.end,
                })
                .collect(),
            Some(program) if !program.literal => break,
            Some(program) => match program.value.as_str() {
                "export" => simple.args.iter().filter_map(export_assignment).collect(),
                "printf"
                    if simple
                        .args
                        .first()
                        .is_some_and(|arg| arg.value.starts_with("-v")) =>
                {
                    break;
                }
                name if VALUE_CHANGERS.contains(&name) => break,
                _ => Vec::new(),
            },
        };
        let to = if chain_may_fail {
            chain_end(list, index)
        } else {
            usize::MAX
        };
        for assignment in assigned {
            if shell_named(&assignment.name) || !assigned_once_and_untouched(view, &assignment.name)
            {
                continue;
            }
            if let Some(value) = resolve(&assignment, to, &known) {
                known.push(value);
            }
        }
        chain_may_fail |= !cannot_fail(simple);
    }
    known
}

/// Where the `&&` chain holding `list.pipelines[index]` ends.
fn chain_end(list: &FactsList, index: usize) -> usize {
    let mut last = index;
    while last + 1 < list.pipelines.len() && list.operators.get(last) == Some(&FactsListOp::And) {
        last += 1;
    }
    list.pipelines[last].span.end
}

/// An assignment-only command that always succeeds: no redirection, and
/// each value literal or a plain reference (no command substitution, whose
/// status the assignment returns).
fn cannot_fail(simple: &FactsSimple) -> bool {
    simple.program.is_none()
        && simple.redirections.is_empty()
        && simple.assignments.iter().all(|assignment| {
            !assignment.array
                && !shell_named(&assignment.name)
                && (assignment.value.literal || REFERENCE.is_match(&assignment.value.raw))
        })
}

/// review #13934 B2 (review #13937, review #13939): names the shell sets, uses
/// or protects itself, so an assignment to one may fail, be changed by the
/// shell (`cd` sets `PWD`, a bare `read` sets `REPLY`) or not be a path at
/// all. Every name in the sections cited below (zsh 5.9, bash 5.3.9, read
/// from the local manual pages), and any `BASH_*`, `ZSH_*` or `zsh_*` name.
const SHELL_NAMES: &[&str] = &[
    // zshparam(1) PARAMETERS SET BY THE SHELL.
    "ARGC",
    "argv",
    "status",
    "pipestatus",
    "_",
    "CPUTYPE",
    "EGID",
    "EUID",
    "ERRNO",
    "FUNCNEST",
    "GID",
    "HISTCMD",
    "HOST",
    "LINENO",
    "LOGNAME",
    "MACHTYPE",
    "OLDPWD",
    "OPTARG",
    "OPTIND",
    "OSTYPE",
    "PPID",
    "PWD",
    "RANDOM",
    "SECONDS",
    "SHLVL",
    "signals",
    "TRY_BLOCK_ERROR",
    "TRY_BLOCK_INTERRUPT",
    "TTY",
    "TTYIDLE",
    "UID",
    "USERNAME",
    "VENDOR",
    // zshparam(1) PARAMETERS USED BY THE SHELL.
    "ARGV0",
    "BAUD",
    "cdpath",
    "CDPATH",
    "COLUMNS",
    "CORRECT_IGNORE",
    "CORRECT_IGNORE_FILE",
    "DIRSTACKSIZE",
    "ENV",
    "FCEDIT",
    "fignore",
    "FIGNORE",
    "fpath",
    "FPATH",
    "histchars",
    "HISTCHARS",
    "HISTFILE",
    "HISTORY_IGNORE",
    "HISTSIZE",
    "HOME",
    "IFS",
    "KEYBOARD_HACK",
    "KEYTIMEOUT",
    "LANG",
    "LC_ALL",
    "LC_COLLATE",
    "LC_CTYPE",
    "LC_MESSAGES",
    "LC_NUMERIC",
    "LC_TIME",
    "LINES",
    "LISTMAX",
    "MAIL",
    "MAILCHECK",
    "mailpath",
    "MAILPATH",
    "manpath",
    "match",
    "mbegin",
    "mend",
    "MATCH",
    "MBEGIN",
    "MEND",
    "module_path",
    "MODULE_PATH",
    "NULLCMD",
    "path",
    "PATH",
    "POSTEDIT",
    "PROMPT",
    "PROMPT2",
    "PROMPT3",
    "PROMPT4",
    "prompt",
    "PROMPT_EOL_MARK",
    "PS1",
    "PS2",
    "PS3",
    "PS4",
    "psvar",
    "PSVAR",
    "READNULLCMD",
    "REPORTMEMORY",
    "REPORTTIME",
    "REPLY",
    "reply",
    "RPROMPT",
    "RPS1",
    "RPROMPT2",
    "RPS2",
    "SAVEHIST",
    "SPROMPT",
    "STTY",
    "TERM",
    "TERMINFO",
    "TERMINFO_DIRS",
    "TIMEFMT",
    "TMOUT",
    "TMPPREFIX",
    "TMPSUFFIX",
    "WORDCHARS",
    "ZBEEP",
    "ZDOTDIR",
    "zle_bracketed_paste",
    "zle_highlight",
    "ZLE_LINE_ABORTED",
    "ZLE_REMOVE_SUFFIX_CHARS",
    "ZLE_SPACE_SUFFIX_CHARS",
    "ZLE_RPROMPT_INDENT",
    // bash(1) Shell Variables.
    "BASH",
    "BASHOPTS",
    "BASHPID",
    "COMP_CWORD",
    "COMP_KEY",
    "COMP_LINE",
    "COMP_POINT",
    "COMP_TYPE",
    "COMP_WORDBREAKS",
    "COMP_WORDS",
    "COPROC",
    "DIRSTACK",
    "EPOCHREALTIME",
    "EPOCHSECONDS",
    "FUNCNAME",
    "GROUPS",
    "HOSTNAME",
    "HOSTTYPE",
    "MAPFILE",
    "PIPESTATUS",
    "READLINE_ARGUMENT",
    "READLINE_LINE",
    "READLINE_MARK",
    "READLINE_POINT",
    "SHELLOPTS",
    "SRANDOM",
    "CHILD_MAX",
    "COMPREPLY",
    "EMACS",
    "EXECIGNORE",
    "GLOBIGNORE",
    "GLOBSORT",
    "HISTCONTROL",
    "HISTFILESIZE",
    "HISTIGNORE",
    "HISTTIMEFORMAT",
    "HOSTFILE",
    "IGNOREEOF",
    "INPUTRC",
    "INSIDE_EMACS",
    "OPTERR",
    "POSIXLY_CORRECT",
    "PROMPT_COMMAND",
    "PROMPT_DIRTRIM",
    "PS0",
    "SHELL",
    "TIMEFORMAT",
    "TMPDIR",
    "auto_resume",
    // zshmodules(1) THE ZSH/PARAMETER MODULE.
    "options",
    "commands",
    "functions",
    "dis_functions",
    "functions_source",
    "dis_functions_source",
    "builtins",
    "dis_builtins",
    "reswords",
    "dis_reswords",
    "patchars",
    "dis_patchars",
    "aliases",
    "dis_aliases",
    "galiases",
    "dis_galiases",
    "saliases",
    "dis_saliases",
    "parameters",
    "modules",
    "dirstack",
    "history",
    "historywords",
    "jobdirs",
    "jobtexts",
    "jobstates",
    "nameddirs",
    "userdirs",
    "usergroups",
    "funcfiletrace",
    "funcsourcetrace",
    "funcstack",
    "functrace",
];

/// Whether the shell sets, uses or protects `name` itself ([`SHELL_NAMES`]).
fn shell_named(name: &str) -> bool {
    SHELL_NAMES.contains(&name)
        || ["BASH_", "ZSH_", "zsh_"]
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

/// `export NAME=value` as an assignment.
fn export_assignment(arg: &FactsWord) -> Option<Assigned> {
    let (name, raw) = arg.raw.split_once('=')?;
    let valid = name.chars().enumerate().all(|(position, ch)| {
        ch == '_' || ch.is_ascii_alphabetic() || (position > 0 && ch.is_ascii_digit())
    });
    if name.is_empty() || !valid {
        return None;
    }
    let literal = if arg.literal {
        Some(arg.value.split_once('=')?.1.to_owned())
    } else {
        None
    };
    Some(Assigned {
        name: name.to_owned(),
        raw: raw.to_owned(),
        literal,
        from: arg.span.end,
    })
}

/// The absolute value an assignment gives, from its literal text or from a
/// value known where it is made plus a literal suffix (`"$SP/r9"`,
/// `${SP}/r9`). It holds until `to`, and no longer than the value it is
/// built from.
fn resolve(assigned: &Assigned, to: usize, known: &[Known]) -> Option<Known> {
    let (value, to) = match &assigned.literal {
        Some(literal) => (literal.clone(), to),
        None => {
            let captures = REFERENCE.captures(&assigned.raw)?;
            if captures[1] != captures[5] {
                return None;
            }
            let name = captures.get(2).or_else(|| captures.get(3))?.as_str();
            let base = known
                .iter()
                .rev()
                .find(|base| base.name == name && (base.from..base.to).contains(&assigned.from))?;
            let suffix = captures.get(4).map_or("", |suffix| suffix.as_str());
            (format!("{}{suffix}", base.value), to.min(base.to))
        }
    };
    let value = value.trim_end_matches('/');
    // review #13928: bash splits and globs an unquoted `$R/x` and zsh does not,
    // so a value is named whole only when neither can change it.
    let plain = !assigned.raw.contains('\\')
        && !value.chars().any(|ch| {
            ch.is_whitespace()
                || matches!(
                    ch,
                    '$' | '`' | '*' | '?' | '[' | ']' | '~' | '\\' | '\'' | '"'
                )
        });
    (value.starts_with('/') && plain).then(|| Known {
        name: assigned.name.clone(),
        value: value.to_owned(),
        from: assigned.from,
        to,
    })
}

/// `set` options that only stop a run on errors, trace it, or keep `>` from
/// overwriting a file (`noclobber`, live Ask `29b610b5`); they do not change
/// how a word expands.
const PLAIN_SET_OPTIONS: &[&str] = &[
    "pipefail",
    "errexit",
    "nounset",
    "xtrace",
    "verbose",
    "noclobber",
];

/// review #13928, review #13930: whether the call may change how `$R/x`
/// expands: any mention of `IFS` (r6: bash also takes it from `printf -v
/// IFS`, `read IFS` and `for IFS in …`, with no `IFS=` in the text; measured
/// in `test_eval_probe6.py`), `setopt`/`unsetopt`/`emulate`/`shopt`
/// (zsh's `GLOB_SUBST`/`SH_WORD_SPLIT`, bash's globbing), `set -f`/`+f`, or
/// `set -o`/`+o` of an option other than [`PLAIN_SET_OPTIONS`].
fn changes_expansion(text: &str) -> bool {
    static OPTIONS: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"\bIFS\b|\b(?:setopt|unsetopt|emulate|shopt)\b")
            .expect("valid option pattern")
    });
    static SET: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"\bset[ \t]+[-+]([A-Za-z]*)(?:[ \t]+([A-Za-z_]+))?")
            .expect("valid set pattern")
    });
    OPTIONS.is_match(text)
        || SET.captures_iter(text).any(|captures| {
            let flags = &captures[1];
            let option = captures.get(2).map_or("", |option| option.as_str());
            flags.contains('f') || (flags.contains('o') && !PLAIN_SET_OPTIONS.contains(&option))
        })
}

/// review #13934 B3, Reviewer: whether the call evaluates arithmetic anywhere
/// (review #13953 A5: also a subscript behind `#`, `${#a[…]}`/`$#a[…]`).
/// Arithmetic can assign any name, also through a variable whose value is
/// an assignment (`B=…; (( B ))` evaluates `B`'s value), so with it no value
/// is known: `((`/`$((`, `$[`, `[[ … -eq … ]]`, a subscript, a substring
/// offset, zsh's `${(…)…}` flags, an integer or float attribute given by
/// option, and bash 5.3's `${ …; }`, which runs in the current shell. zsh
/// 5.9 also evaluates the numeric arguments of `printf`/`print -f` as
/// arithmetic, and `printf`'s `%n` creates the parameter it names
/// (`zshbuiltins(1)`). The builtins that read an operand as arithmetic
/// (`let`, `shift B`, …) are [`runs_hidden_setter`]'s since r6: a pattern
/// on the text only saw them at the start of a command.
fn evaluates_arithmetic(text: &str) -> bool {
    static ARITHMETIC: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(concat!(
            r"\(\(|\$\[|(?:^|\s)-(?:eq|ne|lt|le|gt|ge)\b",
            r"|\bprintf?\b[^\n;&|]*%[-+ #0-9.]*[diouxXeEfFgGaAn*]|\bprint\b[^\n;&|]*\s-[A-Za-z]*f",
            r"|\$\{?#?[A-Za-z_][A-Za-z0-9_]*\[|[A-Za-z_][A-Za-z0-9_]*\[[^\]\n]*\]\+?=",
            r"|\$\{[A-Za-z_][A-Za-z0-9_]*:[^-=?+}]|\$\{\(|\$\{[\s|]",
            r"|\b(?:declare|typeset|local|readonly|export|private)\b[^\n;&|]*\s-[A-Za-z]*[iEF]",
        ))
        .expect("valid arithmetic pattern")
    });
    // review #13944 A1: other paths that evaluate a subscript (or a prompt
    // string) from a value: bash's `${!Z}` (`Z='a[SP=1]'`), and bash's
    // `${Z@P}` and the other `@` operators (zsh's `e`/`+` glob qualifiers
    // are [`runs_glob_code`]'s; a test's `-v` is [`runs_hidden_setter`]'s
    // since r6, on the parsed command and in every spelling). review #13953
    // A4: zsh's `$~Z`/`${~Z}`, which runs a qualifier held in the value.
    // review #13952, review #13954 A6: any `PS4`, which bash expands
    // (arithmetic included) in this shell before each traced command.
    // review #13956, review #13965 A7: a word that starts with `NAME[`
    // (`unset 'a[$Z]'`, `read 'a[$Z]'`): both shells evaluate an indexed
    // subscript arithmetically wherever a name is taken.
    static INDIRECT: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(concat!(
            r"\$\{!",
            r"|\$\{[A-Za-z_][A-Za-z0-9_]*@",
            r"|\$\{?~",
            r"|\bPS4\b",
            r"|(?:^|[\s;&|'\x22])[A-Za-z_][A-Za-z0-9_]*\[",
        ))
        .expect("valid indirect pattern")
    });
    ARITHMETIC.is_match(text) || INDIRECT.is_match(text)
}

/// Reviewer, review #13934 B3, review #13936, review #13937, review #13939: whether
/// `name` is assigned exactly once in `text` and appears nowhere else but
/// as a plain `$name` or `${name}` use. Any other occurrence may set or
/// protect it: `for`/`select`/`foreach name`, `read`/`vared`/`getopts …
/// name`, `unset`, `readonly`/`integer`/`typeset -n x=name`, `(( name = 1
/// ))`, `{name}>file`, `coproc name`, `wait -p name`, `print -v name`,
/// `${name:=…}`/`${name::=…}`, `$$name`, `\$name`. A name may also be
/// spelled with quotes inside it (`read "S""P"`), so the text without
/// quotes and backslashes is checked as well.
fn assigned_once_and_untouched(text: &str, name: &str) -> bool {
    let unquoted = without_quoting(text);
    [text, unquoted.as_str()]
        .into_iter()
        .all(|view| assigned_once_and_only_used(view, name))
}

fn is_regex_word_char(ch: char) -> bool {
    static UNICODE_WORD_CHAR_RE: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"^\w$").expect("static regex"));
    if ch.is_ascii() {
        ch.is_ascii_alphanumeric() || ch == '_'
    } else {
        let mut buf = [0u8; 4];
        UNICODE_WORD_CHAR_RE.is_match(ch.encode_utf8(&mut buf))
    }
}

/// One view's occurrences of `name` as a whole word: the assignment itself
/// must be the only one. This is `\bNAME\b` without compiling a regex per
/// assignment name; the word test matches the `regex` crate's Unicode `\w`
/// (`PERL_WORD`) exactly, and a boundary holds where exactly one side is a
/// word character.
fn assigned_once_and_only_used(text: &str, name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let start_is_word = name.chars().next().is_some_and(is_regex_word_char);
    let end_is_word = name.chars().next_back().is_some_and(is_regex_word_char);
    let step_char_len = name.chars().next().map_or(1, char::len_utf8);
    let mut other = 0;
    let mut from = 0;
    while let Some(found) = text[from..].find(name) {
        let start = from + found;
        let end = start + name.len();
        let before_is_word = text[..start]
            .chars()
            .next_back()
            .is_some_and(is_regex_word_char);
        let after_is_word = text[end..].chars().next().is_some_and(is_regex_word_char);
        // `\b` at each end: the two sides must disagree about being a word
        // character. On a failed boundary, advance by a single character so
        // overlapping matches (e.g. `"a=a"` in `"aa=a=a"`) are not skipped.
        if before_is_word == start_is_word || end_is_word == after_is_word {
            from = start + step_char_len;
            continue;
        }
        // Non-overlapping once a `\b...\b` match succeeds, like `Regex::find_iter`.
        from = end;
        let before = &text[..start];
        let after = &text[end..];
        if before.ends_with("$$") || before.ends_with("\\$") {
            return false;
        }
        if before.ends_with('$') {
            continue;
        }
        if before.ends_with("${") {
            if after.starts_with('}') {
                continue;
            }
            return false;
        }
        other += 1;
    }
    // The one other occurrence is the assignment itself.
    other == 1
}

/// Whether `path` appears in `text` as a whole path: not a fragment of a
/// longer name or of a deeper or outer path.
pub(super) fn names(text: &str, path: &str) -> bool {
    let path_char = |ch: char| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | '/');
    !path.is_empty()
        && text.match_indices(path).any(|(start, _)| {
            let before = text[..start].chars().next_back();
            let after = text[start + path.len()..].chars().next();
            !before.is_some_and(path_char) && !after.is_some_and(path_char)
        })
}

/// Round 3, A: whether a folder above `path` is a shared temporary folder.
/// Each folder is looked up without following it; a missing one is not
/// shared. Unlike [`grant`], this holds for any user, root included. In a
/// unit test it follows [`grant`]'s switch (the fixtures sit in `/var/tmp`),
/// unless the test names the shared folders with [`shared_temp_for_test`].
pub(super) fn in_shared_temp(path: &Path) -> bool {
    #[cfg(test)]
    if let Some(roots) = SHARED_TEMP_FOR_TEST.with(|roots| roots.borrow().clone()) {
        return roots.iter().any(|root| path.starts_with(root));
    }
    #[cfg(test)]
    if !ENABLED_IN_TESTS.with(std::cell::Cell::get) {
        return false;
    }
    path.ancestors().skip(1).any(|folder| {
        super::pinned_fs::dir_metadata_pinned(folder)
            .is_some_and(|metadata| shared_temp_folder(&metadata))
    })
}

#[cfg(test)]
thread_local! {
    static SHARED_TEMP_FOR_TEST: std::cell::RefCell<Option<Vec<std::path::PathBuf>>> =
        const { std::cell::RefCell::new(None) };
}

/// For the current test thread until dropped, the shared temporary folders
/// are exactly `roots` (fixtures live under `/var/tmp` in the gates).
#[cfg(test)]
pub(super) struct SharedTempForTest(());

#[cfg(test)]
pub(super) fn shared_temp_for_test(roots: Vec<std::path::PathBuf>) -> SharedTempForTest {
    SHARED_TEMP_FOR_TEST.with(|current| *current.borrow_mut() = Some(roots));
    SharedTempForTest(())
}

#[cfg(test)]
impl Drop for SharedTempForTest {
    fn drop(&mut self) {
        SHARED_TEMP_FOR_TEST.with(|current| *current.borrow_mut() = None);
    }
}

/// Root-owned, sticky and world-writable: a folder anyone may add to but only
/// an entry's owner may rename or remove from.
pub(super) fn shared_temp_folder(metadata: &std::fs::Metadata) -> bool {
    metadata.is_dir()
        && metadata.uid() == 0
        && metadata.mode() & 0o1000 != 0
        && metadata.mode() & 0o002 != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Another user's file in a shared folder is refused; the same file seen
    /// as this user's is admitted (the owner is the only difference).
    #[test]
    fn the_owner_decides_in_a_shared_folder() {
        // Directly in /tmp, so no folder of this user's stands between: the
        // file's owner alone decides (a nested file would also be refused by
        // the folder check, hiding a lost owner check).
        let file = tempfile::Builder::new()
            .prefix("mw-step5-unit-")
            .tempfile_in("/tmp")
            .unwrap();
        std::fs::write(file.path(), "true\n").unwrap();
        let canonical = file.path().canonicalize().unwrap();
        assert_eq!(canonical.parent(), Some(Path::new("/tmp")));
        // SAFETY: geteuid has no preconditions and cannot fail.
        let euid = unsafe { libc::geteuid() };
        assert_eq!(grant_for(&canonical, Some(&canonical), euid), Grant::Admit);
        assert_eq!(
            grant_for(&canonical, Some(&canonical), euid.wrapping_add(1)),
            Grant::Refuse
        );
        assert_eq!(grant_for(&canonical, None, euid), Grant::NotTemp);
        // review #12868 (1): never for a reader running as root.
        assert_eq!(grant_for(&canonical, Some(&canonical), 0), Grant::NotTemp);
    }

    /// review #12868 (2): a path counts as named only whole, literally or
    /// through a literal absolute assignment in the same call.
    #[test]
    fn a_path_is_named_only_whole_and_through_literal_assignments() {
        let text = named_text(&serde_json::json!({
            "command": "S=/tmp/mw-s; E='/var/tmp/mw-e'; cat /tmp/mw-lit.txt $S/a.py ${E}/b.sh /tmp/mw-dir/"
        }));
        for named in ["/tmp/mw-lit.txt", "/tmp/mw-s/a.py", "/var/tmp/mw-e/b.sh"] {
            assert!(names(&text, named), "{named}: {text}");
        }
        for not_named in [
            "/tmp/mw-lit",
            "/tmp/mw-lit.txt.bak",
            "/mw-lit.txt",
            "/tmp/mw-s/a",
            "/tmp/mw-dir",
            "/tmp/mw-other.txt",
        ] {
            assert!(!names(&text, not_named), "{not_named}: {text}");
        }
        // Every string in the arguments counts (a write tool's path).
        let write = named_text(&serde_json::json!({"file_path": "/tmp/mw-w.py", "content": "x"}));
        assert!(names(&write, "/tmp/mw-w.py"));
    }

    fn command_text(command: &str) -> String {
        named_text(&serde_json::json!({ "command": command }))
    }

    /// review #13927 (live Ask `c9e7083b`), review #13934, review #13936: a
    /// value built from an earlier literal one (`SP=/abs; R=$SP/r9`) names
    /// its paths too: in a loop body after the assignments, through `export`,
    /// inside an `&&` chain after a command that may fail, past `exec 3>…`,
    /// as a program path, and around a quoted heredoc whose body the shell
    /// never reads.
    #[test]
    fn a_chained_literal_assignment_names_its_paths() {
        let mut wrong = Vec::new();
        for (command, named) in [
            (
                "cd /home/u/p; SP=/tmp/mw-sp; R=$SP/r9; T=${R}/runner/fix\n\
                 for n in a b; do python3 -I $R/runner/x.py \"$R/run/p.rs\" $T/c.txt; done",
                &[
                    "/tmp/mw-sp/r9/runner/x.py",
                    "/tmp/mw-sp/r9/run/p.rs",
                    "/tmp/mw-sp/r9/runner/fix/c.txt",
                ][..],
            ),
            // The live Ask's shape: loops, `echo` and a quoted Python heredoc.
            (
                "cd /home/u/p; SP=/tmp/mw-sp; R=$SP/r9; T=$R/runner/classfix\n\
                 for c in a b; do echo \"row $c\"; python3 -I $R/runner/rows.py $c $T/out.txt; done\n\
                 for f in x y; do echo $f; done\n\
                 python3 - <<'PY'\nimport sys\nif len(sys.argv) > 0:\n    print(sys.argv)\nPY",
                &[
                    "/tmp/mw-sp/r9/runner/rows.py",
                    "/tmp/mw-sp/r9/runner/classfix/out.txt",
                ][..],
            ),
            (
                "export SP=/tmp/mw-sp && R=\"$SP/r9\" && cat $R/a.txt",
                &["/tmp/mw-sp/r9/a.txt"][..],
            ),
            // r8's controls: a declaration value with a literal last or first
            // character cannot be read again as an array assignment.
            (
                "SP=/tmp/mw-sp; export PATH=$PATH:/tmp/mw-bin; cat $SP/a.txt",
                &["/tmp/mw-sp/a.txt"][..],
            ),
            (
                "SP=/tmp/mw-sp; export PATH=\"/tmp/mw-bin:$PATH\"; cat $SP/a.txt",
                &["/tmp/mw-sp/a.txt"][..],
            ),
            (
                "SP=/tmp/mw-sp; D=/tmp; declare E=\"${D}/y\"; cat $SP/a.txt",
                &["/tmp/mw-sp/a.txt"][..],
            ),
            // B1's control: the use is inside the chain, so the value holds.
            (
                "cd /home/u/p && SP=/tmp/mw-sp && python3 $SP/x.py",
                &["/tmp/mw-sp/x.py"][..],
            ),
            // An assignment-only left side cannot fail, so `R` holds past `;`.
            (
                "SP=/tmp/mw-sp && R=$SP/r9; cat $R/x",
                &["/tmp/mw-sp/r9/x"][..],
            ),
            // Options that only stop or trace a run leave expansion alone.
            (
                "set -euo pipefail; SP=/tmp/mw-sp; R=$SP/r9; cat $R/x",
                &["/tmp/mw-sp/r9/x"][..],
            ),
            // review #13954 A6's control: tracing without PS4 keeps reads.
            (
                "set -euxo pipefail; SP=/tmp/mw-sp; cat $SP/x",
                &["/tmp/mw-sp/x"][..],
            ),
            // review #13956's control: an array assignment with no subscript.
            ("a=(1 2); SP=/tmp/mw-sp; cat $SP/x", &["/tmp/mw-sp/x"][..]),
            // review #14078: a `(…e=` inside a wholly quoted word is text, not
            // a glob qualifier (20 of 59 past Asks were refused only by it).
            (
                "SP=/tmp/mw-sp; R=$SP/r9; python3 -c \"print(dict(name=1))\"; cat $R/x",
                &["/tmp/mw-sp/r9/x"][..],
            ),
            (
                "SP=/tmp/mw-sp; echo \"(size=3)\"; cat $SP/x",
                &["/tmp/mw-sp/x"][..],
            ),
            (
                "SP=/tmp/mw-sp; jq '(.name|length)' $SP/a.json",
                &["/tmp/mw-sp/a.json"][..],
            ),
            // A command substitution inside the quoted word runs in a child;
            // its own quotes do not end the word.
            (
                "SP=/tmp/mw-sp; echo \"$(echo \"(name=1)\")\"; cat $SP/x",
                &["/tmp/mw-sp/x"][..],
            ),
            // A quoted value that holds a qualifier is only text until it is
            // globbed, and `ls $Z` does not glob it in zsh (`$~Z` is below).
            (
                "SP=/tmp/mw-sp; Z='*(e:x:)'; ls $Z; cat $SP/x",
                &["/tmp/mw-sp/x"][..],
            ),
            // `noclobber` only keeps `>` from overwriting (live Ask 29b610b5).
            (
                "SP=/tmp/mw-sp; set -o noclobber; cat $SP/x",
                &["/tmp/mw-sp/x"][..],
            ),
            // r6 controls: `test` run by its path is another process and
            // sets nothing here, and the words `[ -v x ]` as the data of
            // another command are no test.
            (
                "SP=/tmp/mw-sp; /usr/bin/test -d /tmp; cat $SP/x",
                &["/tmp/mw-sp/x"][..],
            ),
            (
                "SP=/tmp/mw-sp; echo [ -v x ]; cat $SP/x",
                &["/tmp/mw-sp/x"][..],
            ),
            // r6 controls: a count that is a plain number or `$?` is not
            // evaluated, and `let` in a command substitution runs in a
            // subshell and sets nothing here.
            ("SP=/tmp/mw-sp; shift 2; cat $SP/x", &["/tmp/mw-sp/x"][..]),
            (
                "SP=/tmp/mw-sp; f() { return $?; }; f; cat $SP/x",
                &["/tmp/mw-sp/x"][..],
            ),
            (
                "SP=/tmp/mw-sp; echo $(let 1); cat $SP/x",
                &["/tmp/mw-sp/x"][..],
            ),
            // r6 control: `jobs` without `-x` runs nothing.
            ("SP=/tmp/mw-sp; jobs -l; cat $SP/x", &["/tmp/mw-sp/x"][..]),
            // r6 control: after `--`, `set` only takes positional parameters.
            (
                "SP=/tmp/mw-sp; set -- $SP/x; cat $SP/x",
                &["/tmp/mw-sp/x"][..],
            ),
            // review #13936's control: a numbered descriptor sets no name.
            (
                "SP=/tmp/mw-sp; exec 3>/dev/null; cat $SP/x",
                &["/tmp/mw-sp/x"][..],
            ),
            // A program word that is a path is never a builtin.
            ("SP=/tmp/mw-sp; $SP/run.sh", &["/tmp/mw-sp/run.sh"][..]),
            // A quoted heredoc body is data: its `((`, `eval` and `R` are not
            // the shell's.
            (
                "SP=/tmp/mw-sp; R=$SP/r9\npython3 - <<'PY'\nR = ((1, 2))\neval('1')\nPY\ncat $R/x",
                &["/tmp/mw-sp/r9/x"][..],
            ),
            // review #13942: every quoted delimiter spelling is a quoted body.
            (
                "SP=/tmp/mw-sp\ncat <<\\EOF\n(( B ))\nEOF\ncat $SP/x",
                &["/tmp/mw-sp/x"][..],
            ),
            (
                "SP=/tmp/mw-sp\ncat <<E\"O\"F\n(( B ))\nEOF\ncat $SP/x",
                &["/tmp/mw-sp/x"][..],
            ),
            (
                "SP=/tmp/mw-sp\ncat <<'EOF'\n(( B ))\nEOF\ncat $SP/x",
                &["/tmp/mw-sp/x"][..],
            ),
            (
                "SP=/tmp/mw-sp\ncat <<\"EOF\"\n(( B ))\nEOF\ncat $SP/x",
                &["/tmp/mw-sp/x"][..],
            ),
            (
                "SP=/tmp/mw-sp\ncat <<E'O'F\n(( B ))\nEOF\ncat $SP/x",
                &["/tmp/mw-sp/x"][..],
            ),
            // r7 controls: what stays named beside each new refusal.
            // An escape that spells no character of a name:
            (
                "SP=/tmp/mw-sp; printf $'a\\tb\\n'; cat $SP/x",
                &["/tmp/mw-sp/x"][..],
            ),
            // a line continuation between two words:
            ("SP=/tmp/mw-sp; cat \\\n  $SP/x", &["/tmp/mw-sp/x"][..]),
            // a bare declaration with a value built at run time, also `+=`,
            // and one behind a modifier with literal operands:
            (
                "SP=/tmp/mw-sp; export OUT=$SP/o; cat $SP/x",
                &["/tmp/mw-sp/x"][..],
            ),
            (
                "SP=/tmp/mw-sp; export OUT+=$SP/o; cat $SP/x",
                &["/tmp/mw-sp/x"][..],
            ),
            (
                "SP=/tmp/mw-sp; command export OUT=1; cat $SP/x",
                &["/tmp/mw-sp/x"][..],
            ),
            // the words as an option and as part of a file name:
            (
                "SP=/tmp/mw-sp; grep --options lib/functions.sh; cat $SP/x",
                &["/tmp/mw-sp/x"][..],
            ),
            // the option and its name as two words, and flags in one word:
            (
                "SP=/tmp/mw-sp; printf -v OUT '%s' a; cat $SP/x",
                &["/tmp/mw-sp/x"][..],
            ),
            (
                "SP=/tmp/mw-sp; read -rs KEY </dev/null; cat $SP/x",
                &["/tmp/mw-sp/x"][..],
            ),
            (
                "SP=/tmp/mw-sp; read -ra PARTS </dev/null; cat $SP/x",
                &["/tmp/mw-sp/x"][..],
            ),
            (
                "SP=/tmp/mw-sp; zparseopts -D -E -A opts a; cat $SP/x",
                &["/tmp/mw-sp/x"][..],
            ),
            // and before a `.` or a `/`:
            (
                "SP=/tmp/mw-sp; wc -l functions.sh options/x; cat $SP/x",
                &["/tmp/mw-sp/x"][..],
            ),
            // a quoted element that only looks like a subscript:
            (
                "SP=/tmp/mw-sp; ARR=(\"[k]=v\"); cat $SP/x",
                &["/tmp/mw-sp/x"][..],
            ),
        ] {
            let text = command_text(command);
            for path in named {
                if !names(&text, path) {
                    wrong.push(format!("{path} not named by {command:?}: {text}"));
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// review #14078 condition 1: a word is exempt from the glob-qualifier
    /// check only when it is one quoted span from end to end. The word's
    /// bounds and its command substitutions come from the parser.
    #[test]
    fn a_word_is_quoted_only_as_one_whole_span() {
        let mut wrong = Vec::new();
        for (word, skip, quoted) in [
            ("'a (e:x:) b'", &[][..], true),
            ("''", &[][..], true),
            ("\"a (e=1) b\"", &[][..], true),
            // An escaped quote or backslash inside double quotes.
            ("\"a\\\"b\"", &[][..], true),
            ("\"a\\\\\"", &[][..], true),
            // A command substitution's own quotes (bytes 1..12 of the word).
            ("\"$(echo \"x\")\"", &[(1usize, 12usize)][..], true),
            // Two spans, or bare text between quotes.
            ("'a''b'", &[][..], false),
            ("\"a\"\\(e:x:\\)\"b\"", &[][..], false),
            ("\"a\"b\"c\"", &[][..], false),
            // The closing quote is escaped, or missing.
            ("\"a\\\"", &[][..], false),
            ("\"a", &[][..], false),
            ("'", &[][..], false),
            // Not a plain quote, or no quote at all.
            ("$'a'", &[][..], false),
            ("a'b'", &[][..], false),
            ("*(e:x:)", &[][..], false),
            ("", &[][..], false),
            // A substitution range that does not end inside the word.
            ("\"$(echo \"x\")\"", &[(1usize, 99usize)][..], false),
        ] {
            if one_quoted_span(word, 0, skip) != quoted {
                wrong.push(format!("{word:?} quoted={quoted}"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// review #13927, review #13923, #13930, #13934, #13939, review #13928,
    /// #13937, review #13936: a value is used only where the shell surely
    /// holds it and expands it the same way in bash and zsh. Each of these
    /// leaves the value unknown at the use, so the call's text is not
    /// expanded at all.
    #[test]
    fn a_variable_the_shell_may_not_hold_names_nothing() {
        let mut wrong = Vec::new();
        for command in [
            // Split or globbed in bash but not zsh, tilde, an escape, or a
            // parameter operator.
            "SP='/tmp/mw-a x'; R=$SP/r; cat $R/y",
            "SP=/tmp/mw-a/*; cat $SP",
            "R=~/mw-a; cat $R/x",
            "SP=/tmp/mw-a\\b; cat $SP/x",
            "SP=/tmp/mw-a; R=${SP:-/etc}/r; cat $R/x",
            // Options or IFS that change how `$R/x` expands.
            "IFS=/; R=/tmp/mw-a; cat $R/x",
            "setopt GLOB_SUBST; R=/tmp/mw-a; cat $R/x",
            "shopt -s nullglob; R=/tmp/mw-a; cat $R/x",
            "set -f; R=/tmp/mw-a; cat $R/x",
            "set -o globsubst; R=/tmp/mw-a; cat $R/x",
            // A value built from one the call does not give.
            "R=$HOME/x; Q=$R/y; cat $Q/z",
            // Assigned twice: which value a use sees depends on order.
            "R=/tmp/mw-a; R=/tmp/mw-b; cat $R/x",
            // A prefix assignment applies to the command's environment; the
            // command's own words expand before it.
            "R=/tmp/mw-a python3 $R/x",
            // Conditional, or inside a loop, a function, a subshell or a pipe.
            "false || R=/tmp/mw-a; cat $R/x",
            "for i in 1; do R=/tmp/mw-a; done; cat $R/x",
            "f() { R=/tmp/mw-a; }; f; cat $R/x",
            "(R=/tmp/mw-a); cat $R/x",
            "R=/tmp/mw-a | true; cat $R/x",
            "R=/tmp/mw-a & cat $R/x",
            "R=/tmp/mw-a || true; cat $R/x",
            // B1: after `&&` with a left side that may fail, the inherited
            // value stands past the chain (also for a value built from it).
            "true && R=/tmp/mw-a; cat $R/x",
            "true && SP=/tmp/mw-a; R=$SP/r; cat $R/x",
            "X=$(false) && R=/tmp/mw-a; cat $R/x",
            // B2: names the shell sets, uses or protects itself.
            "PWD=/tmp/mw-a; cd /home/u/p; cat $PWD/x",
            "REPLY=/tmp/mw-a; read -r; cat $REPLY/x",
            "UID=/tmp/mw-a; cat $UID/x",
            "TMPDIR=/tmp/mw-a; cat $TMPDIR/x",
            "modules=/tmp/mw-a; cat $modules/x",
            "BASH_MW=/tmp/mw-a; cat $BASH_MW/x",
            "zsh_mw=/tmp/mw-a; cat $zsh_mw/x",
            // B3: arithmetic, which can assign any name, also through a
            // value (`B` holds `SP=1`).
            "SP=/tmp/mw-a; (( SP = 1 )); cat $SP/x",
            "SP=/tmp/mw-a; echo $(( SP = 1 )); cat $SP/x",
            "SP=/tmp/mw-a; X=S; Y=P=1; B=$X$Y; (( B )); cat $SP/x",
            "SP=/tmp/mw-a; [[ B -eq 1 ]]; cat $SP/x",
            "SP=/tmp/mw-a; a[B]=1; cat $SP/x",
            "SP=/tmp/mw-a; echo ${a:B}; cat $SP/x",
            "SP=/tmp/mw-a; echo ${ true; }; cat $SP/x",
            // zsh evaluates these operands and printf's numbers as arithmetic.
            "SP=/tmp/mw-a; f() { return B; }; f; cat $SP/x",
            "SP=/tmp/mw-a; printf '%d' B; cat $SP/x",
            // r6: a `*` width or precision is a number too, whatever the
            // conversion (measured in zsh 5.9: test_eval_probe3.py).
            "SP=/tmp/mw-a; printf '%*s' B x; cat $SP/x",
            "SP=/tmp/mw-a; print -f '%d' B; cat $SP/x",
            // r6: a builtin that reads an operand as arithmetic is refused
            // on the parsed command, wherever it stands (measured:
            // test_eval_probe5.py). No rule on the text refuses these rows.
            // `let` and its kind:
            "SP=/tmp/mw-a; let B; cat $SP/x",
            "SP=/tmp/mw-a; repeat B :; cat $SP/x",
            "SP=/tmp/mw-a; ! let B; cat $SP/x",
            "SP=/tmp/mw-a; if let B; then :; fi; cat $SP/x",
            "SP=/tmp/mw-a; while let B; do break; done; cat $SP/x",
            "SP=/tmp/mw-a; Y=1 let B; cat $SP/x",
            "SP=/tmp/mw-a; >/dev/null let B; cat $SP/x",
            "SP=/tmp/mw-a; noglob let B; cat $SP/x",
            "SP=/tmp/mw-a; - let B; cat $SP/x",
            "SP=/tmp/mw-a; builtin let B; cat $SP/x",
            "SP=/tmp/mw-a; time let B; cat $SP/x",
            "SP=/tmp/mw-a; noglob integer B; cat $SP/x",
            "SP=/tmp/mw-a; nocorrect let B; cat $SP/x",
            "SP=/tmp/mw-a; command let B; cat $SP/x",
            "SP=/tmp/mw-a; builtin integer B; cat $SP/x",
            // where the old patterns on the text anchored, and quoted:
            "SP=/tmp/mw-a; { let B; }; cat $SP/x",
            "SP=/tmp/mw-a; if true; then let B; fi; cat $SP/x",
            "SP=/tmp/mw-a; case x in x) let B;; esac; cat $SP/x",
            "SP=/tmp/mw-a; until let B; do break; done; cat $SP/x",
            "SP=/tmp/mw-a; true | let B; cat $SP/x",
            "SP=/tmp/mw-a\nlet B\ncat $SP/x",
            "SP=/tmp/mw-a; 'let' B; cat $SP/x",
            "SP=/tmp/mw-a; \\let B; cat $SP/x",
            "SP=/tmp/mw-a; 'integer' B; cat $SP/x",
            "SP=/tmp/mw-a; 'float' B; cat $SP/x",
            // a count that is not a plain number:
            "SP=/tmp/mw-a; shift B; cat $SP/x",
            "SP=/tmp/mw-a; ! shift B; cat $SP/x",
            "SP=/tmp/mw-a; if shift B; then :; fi; cat $SP/x",
            "SP=/tmp/mw-a; Y=1 shift B; cat $SP/x",
            "SP=/tmp/mw-a; noglob shift B; cat $SP/x",
            "SP=/tmp/mw-a; builtin shift B; cat $SP/x",
            "SP=/tmp/mw-a; for i in 1; do noglob continue B; done; cat $SP/x",
            "SP=/tmp/mw-a; if false; then :; else shift B; fi; cat $SP/x",
            "SP=/tmp/mw-a; 'shift' B; cat $SP/x",
            "SP=/tmp/mw-a; \\shift B; cat $SP/x",
            // a reserved word that evaluates (the arithmetic rule on the text):
            "SP=/tmp/mw-a; for ((i = 0; i < B; i++)); do :; done; cat $SP/x",
            // r6: printf's format built at run time, after `--` and (as
            // since r3) as the first word.
            "SP=/tmp/mw-a; F=%d; printf -- $F B; cat $SP/x",
            "SP=/tmp/mw-a; F=%d; printf $F B; cat $SP/x",
            "SP=/tmp/mw-a; F=%d; printf \"$F\" B; cat $SP/x",
            "SP=/tmp/mw-a; F='%*s'; printf $F B x; cat $SP/x",
            // r6: IFS set with no `IFS=` in the text (bash then splits an
            // unquoted `$SP/x`; test_eval_probe6.py).
            "SP=/tmp/mw-a; printf -v IFS /; cat $SP/x",
            "SP=/tmp/mw-a; for IFS in /; do :; done; cat $SP/x",
            "SP=/tmp/mw-a; read IFS </etc/hostname; cat $SP/x",
            // r6: a name reached by zsh's `-m` pattern, by `set` with a word
            // built at run time, or by `unset` with one.
            "SP=/tmp/mw-a; unset -m 'S*'; cat $SP/x",
            "SP=/tmp/mw-a; typeset -m -u 'S*'; cat $SP/x",
            "SP=/tmp/mw-a; N=S; set -A ${N}P /etc; cat $SP/x",
            "SP=/tmp/mw-a; N=S; O=-A; set $O ${N}P /etc; cat $SP/x",
            "SP=/tmp/mw-a; N=S; unset ${N}P; cat $SP/x",
            // the option itself built at run time (review #14384):
            "SP=/tmp/mw-a; O=-m; unset $O 'S*'; cat $SP/x",
            "SP=/tmp/mw-a; O=-m; typeset $O 'S*'; cat $SP/x",
            // r6: bash's `jobs -x` runs the command it is handed, here.
            "SP=/tmp/mw-a; jobs -x let B; cat $SP/x",
            "SP=/tmp/mw-a; N=S; jobs -x unset ${N}P; cat $SP/x",
            "SP=/tmp/mw-a; jobs -x eval X=7; cat $SP/x",
            "SP=/tmp/mw-a; builtin jobs -x let B; cat $SP/x",
            "SP=/tmp/mw-a; N=S; O=-x; jobs $O unset ${N}P; cat $SP/x",
            // r6: builtins the census found with no decision.
            "SP=/tmp/mw-a; r; cat $SP/x",
            "SP=/tmp/mw-a; compset -P x; cat $SP/x",
            // B3: a name set, protected or bound by a builtin or syntax.
            "R=/tmp/mw-a; read R; cat $R/x",
            "R=/tmp/mw-a; unset R; cat $R/x",
            "R=/tmp/mw-a; printf -v R %s y; cat $R/x",
            "R=/tmp/mw-a; select R in a; do break; done; cat $R/x",
            "R=/tmp/mw-a; vared R; cat $R/x",
            "SP=/tmp/mw-a; getopts a SP; cat $SP/x",
            "SP=/tmp/mw-a; exec {SP}>/dev/null; cat $SP/x",
            "SP=/tmp/mw-a; echo {SP}; cat $SP/x",
            "integer SP; SP=/tmp/mw-a; cat $SP/x",
            "float SP; SP=/tmp/mw-a; cat $SP/x",
            "private SP; SP=/tmp/mw-a; cat $SP/x",
            "R=/tmp/mw-a; foreach R (a); end; cat $R/x",
            "readonly SP; SP=/tmp/mw-a; cat $SP/x",
            "SP=/tmp/mw-a; wait -p SP; cat $SP/x",
            "SP=/tmp/mw-a; print -v SP x; cat $SP/x",
            "SP=/tmp/mw-a; zparseopts -A SP a; cat $SP/x",
            "SP=/tmp/mw-a; coproc SP { true; }; cat $SP/x",
            "SP=/tmp/mw-a; let \"SP = 1\"; cat $SP/x",
            "SP=/tmp/mw-a; : ${SP:=/etc}; cat $SP/x",
            "SP=/tmp/mw-a; : ${SP::=/etc}; cat $SP/x",
            "SP=/tmp/mw-a; X=SP; read $X; cat $SP/x",
            "SP=/tmp/mw-a; read \"S\"\"P\"; cat $SP/x",
            // `$$SP` is the process ID and `SP`; `\$SP` is not a use.
            "SP=/tmp/mw-a; cat $$SP/x",
            "SP=/tmp/mw-a; cat \\$SP/x",
            // A name built at run time.
            "SP=/tmp/mw-a; N=S; read ${N}P; cat $SP/x",
            "SP=/tmp/mw-a; C=read; N=S; $C ${N}P; cat $SP/x",
            "SP=/tmp/mw-a; N=S; typeset -n X=${N}P; X=/etc; cat $SP/x",
            "SP=/tmp/mw-a; N=S; export \"${N}P=/etc\"; cat $SP/x",
            "SP=/tmp/mw-a; N=S; printf -v \"${N}P\" /etc; cat $SP/x",
            // review #13942: a setter behind an alias, a precommand modifier,
            // a string run later, a callback, or a loaded builtin.
            "SP=/tmp/mw-a; N=S\nalias rd=read\nrd ${N}P </dev/null\ncat $SP/x",
            "SP=/tmp/mw-a; N=S; builtin read ${N}P; cat $SP/x",
            "SP=/tmp/mw-a; N=S; command read ${N}P; cat $SP/x",
            "SP=/tmp/mw-a; N=S; trap 'read ${N}P' DEBUG; cat $SP/x",
            "SP=/tmp/mw-a; N=S; sched +0 'read ${N}P'; cat $SP/x",
            "SP=/tmp/mw-a; N=S; mapfile -C 'read ${N}P' -c 1 a </dev/null; cat $SP/x",
            "SP=/tmp/mw-a; enable -f ./mw.so mw; cat $SP/x",
            // review #13944 A1: a subscript evaluated from a value, a prompt
            // expansion, a code-running zsh glob qualifier.
            "SP=/tmp/mw-a; X='a[S'; Y='P=1]'; Z=$X$Y; : ${!Z}; cat $SP/x",
            "SP=/tmp/mw-a; X='a[S'; Y='P=1]'; Z=$X$Y; [[ -v $Z ]]; cat $SP/x",
            "SP=/tmp/mw-a; Z=x; : ${Z@P}; cat $SP/x",
            // The two rows above also trip A7 (`'a[S'` starts a word with
            // `a[`), and the `[[ -v` row is a test besides. This one builds
            // the same value with no `NAME[` in the text, so `${!` is the
            // only rule that refuses it.
            "SP=/tmp/mw-a; X=a; Y='[S'; V='P=1]'; Z=$X$Y$V; : ${!Z}; cat $SP/x",
            // r6: a test command refuses everything, in every spelling that
            // was measured to evaluate an operand (test_eval_probe.py,
            // test_eval_probe2.py) and in the harmless ones too. No rule on
            // the text refuses these rows. `test`, by its name:
            "SP=/tmp/mw-a; X=a; Y='[S'; V='P=1]'; Z=$X$Y$V; test -v $Z; cat $SP/x",
            "SP=/tmp/mw-a; X=a; Y='[S'; V='P=1]'; Z=$X$Y$V; test -n x -a -v $Z; cat $SP/x",
            "SP=/tmp/mw-a; X=a; Y='[S'; V='P=1]'; Z=$X$Y$V; O=-v; test $O $Z; cat $SP/x",
            "SP=/tmp/mw-a; X=S; Y=P=1; B=$X$Y; test -t B; cat $SP/x",
            "SP=/tmp/mw-a; X=S; Y=P=1; B=$X$Y; command test -t B; cat $SP/x",
            "SP=/tmp/mw-a; test -d /tmp; cat $SP/x",
            "SP=/tmp/mw-a; X=a; Y='[S'; V='P=1]'; Z=$X$Y$V; noglob test -v $Z; cat $SP/x",
            // a quoted or escaped `[`, which is a literal word to the parser:
            "SP=/tmp/mw-a; X=a; Y='[S'; V='P=1]'; Z=$X$Y$V; '[' -v $Z ]; cat $SP/x",
            "SP=/tmp/mw-a; X=a; Y='[S'; V='P=1]'; Z=$X$Y$V; \\[ -n x -a -v $Z ]; cat $SP/x",
            "SP=/tmp/mw-a; X=S; Y=P=1; B=$X$Y; \"[\" -t B ]; cat $SP/x",
            "SP=/tmp/mw-a; X=a; Y='[S'; V='P=1]'; Z=$X$Y$V; command '[' -v $Z ]; cat $SP/x",
            // `[`, and a `[[ … ]]` the parser keeps as a plain command, by
            // the rule for a command word that is not literal:
            "SP=/tmp/mw-a; X=a; Y='[S'; V='P=1]'; Z=$X$Y$V; [ -v $Z ]; cat $SP/x",
            "SP=/tmp/mw-a; X=a; Y='[S'; V='P=1]'; Z=$X$Y$V; [ -n x -a -v $Z ]; cat $SP/x",
            "SP=/tmp/mw-a; X=a; Y='[S'; V='P=1]'; Z=$X$Y$V; [ ! ! -v $Z ]; cat $SP/x",
            "SP=/tmp/mw-a; X=a; Y='[S'; V='P=1]'; Z=$X$Y$V; O=-v; [ $O $Z ]; cat $SP/x",
            "SP=/tmp/mw-a; X=a; Y='[S'; V='P=1]'; Z=$X$Y$V; W='-v '; U=$W$Z; [ $U ]; cat $SP/x",
            "SP=/tmp/mw-a; X=S; Y=P=1; B=$X$Y; [ -t B ]; cat $SP/x",
            "SP=/tmp/mw-a; X=S; Y=P=1; B=$X$Y; [[ -t B ]]; cat $SP/x",
            "SP=/tmp/mw-a; [ -f /etc/hostname ]; cat $SP/x",
            "SP=/tmp/mw-a; if [ -d $SP ]; then cat $SP/x; fi",
            "SP=/tmp/mw-a; [[ -f /etc/hostname ]]; cat $SP/x",
            // a `[[ … ]]` the parser reads as a test compound:
            "SP=/tmp/mw-a; X=a; Y='[S'; V='P=1]'; Z=$X$Y$V; [[ -n x && -v $Z ]]; cat $SP/x",
            "SP=/tmp/mw-a; X=a; Y='[S'; V='P=1]'; Z=$X$Y$V; [[ -n ']' && -v $Z ]]; cat $SP/x",
            "SP=/tmp/mw-a; X=S; Y=P=1; B=$X$Y; [[ -n x && -t B ]]; cat $SP/x",
            "SP=/tmp/mw-a; [[ -n x && -d /tmp ]]; cat $SP/x",
            "SP=/tmp/mw-a; N=S; print -l *(e:'read ${N}P':); cat $SP/x",
            // review #13945: precommand modifiers are looked through, also to
            // a literal code string; quoting a command word hides nothing.
            "SP=/tmp/mw-a; N=S; command eval 'read ${N}P'; cat $SP/x",
            "SP=/tmp/mw-a; N=S; builtin trap 'read ${N}P' DEBUG; cat $SP/x",
            "SP=/tmp/mw-a; N=S; time read ${N}P; cat $SP/x",
            "SP=/tmp/mw-a; N=S; e''val 'read ${N}P'; cat $SP/x",
            "SP=/tmp/mw-a; N=S; $'eval' 'read ${N}P'; cat $SP/x",
            "s''et -f; SP=/tmp/mw-a; cat $SP/x",
            "SP=/tmp/mw-a; N=S; zstyle -e ':mw' s 'read ${N}P'; zstyle -s ':mw' s x; cat $SP/x",
            // review #13944 L1-L3: unquoted heredoc bodies are checked, two
            // heredocs on a line keep their own quoting, and a body ends at
            // its terminator line.
            "SP=/tmp/mw-a; cat <<EOF\n$(( SP = 1 ))\nEOF\ncat $SP/x",
            "SP=/tmp/mw-a; cat << EOF\n$(( SP = 1 ))\nEOF\ncat $SP/x",
            "SP=/tmp/mw-a; cat <<-EOF\n$(( SP = 1 ))\n\tEOF\ncat $SP/x",
            "SP=/tmp/mw-a; cat <<'A' <<B\nx\nA\n$(( SP = 1 ))\nB\ncat $SP/x",
            "SP=/tmp/mw-a; cat <<'EOF'\nx\nEOF\nSP=/tmp/mw-o; cat $SP/x",
            "SP=/tmp/mw-a; cat <<-'EOF'\nx\n\tEOF\nSP=/tmp/mw-o; cat $SP/x",
            // review #13943: a quoted body fed to this shell, a phantom
            // assignment inside a body, and `<<-` stripping tabs only.
            "SP=/tmp/mw-a; . /dev/stdin <<'EOF'\nSP=/etc\nEOF\ncat $SP/x",
            "SP=/tmp/mw-a; source /dev/stdin <<'EOF'\nSP=/etc\nEOF\ncat $SP/x",
            "SP=/tmp/mw-a; eval \"$(cat <<'EOF'\nSP=/etc\nEOF\n)\"; cat $SP/x",
            "cat <<'EOF'\nSP=/tmp/mw-a\nEOF\ncat $SP/x",
            "cat <<-'EOF'\n  EOF\nSP=/tmp/mw-a\nEOF\ncat $SP/x",
            // review #13953: a condition list is walked too.
            "SP=/tmp/mw-a; N=S; if eval 'read ${N}P'; then :; fi; cat $SP/x",
            // review #13953 A4: zsh's `${~Z}`/`$~Z` runs a qualifier held in
            // the value (here `*(e:SP=1:)`, never written whole).
            "SP=/tmp/mw-a; X='*('; Y='e:S'; V='P=1'; W=':)'; Z=$X$Y$V$W; : ${~Z}; cat $SP/x",
            "SP=/tmp/mw-a; X='*('; Y='e:S'; V='P=1'; W=':)'; Z=$X$Y$V$W; : $~Z; cat $SP/x",
            // review #13953 A5: a subscript behind `#`.
            "SP=/tmp/mw-a; X=S; Y='P=1'; Z=$X$Y; a=(1); : ${#a[$Z]}; cat $SP/x",
            "SP=/tmp/mw-a; X=S; Y='P=1'; Z=$X$Y; a=(1); : $#a[$Z]; cat $SP/x",
            // review #13952, review #13954 A6: bash expands PS4 before each
            // traced command, in this shell.
            "SP=/tmp/mw-a; A=\"\\$(\"; B=\"(S\"; C=\"P=1))\"; PS4=$A$B$C; set -x; :; set +x; cat $SP/x",
            // review #13956 A7: a subscript in an assignment or a name operand.
            "SP=/tmp/mw-a; X=S; Y='P=1'; Z=$X$Y; a[$Z]=1; cat $SP/x",
            "SP=/tmp/mw-a; X=S; Y='P=1'; Z=$X$Y; declare a[$Z]=1; cat $SP/x",
            "SP=/tmp/mw-a; X=S; Y='P=1'; Z=$X$Y; unset 'a[$Z]'; cat $SP/x",
            "SP=/tmp/mw-a; X=S; Y='P=1'; Z=$X$Y; read 'a[$Z]' </dev/null; cat $SP/x",
            // review #14078: an unquoted glob qualifier still refuses
            // everything, in each place zsh generates file names. Where the
            // parser reads the form as words, `runs_glob_code` refuses it;
            // where it cannot, the gap does. A parser that learns such a
            // form must keep these rows not named.
            "SP=/tmp/mw-a; N=S; print -l *(#qe:'read ${N}P':); cat $SP/x",
            "SP=/tmp/mw-a; N=S; print -l *(.e:'read ${N}P':); cat $SP/x",
            "SP=/tmp/mw-a; N=S; for f in *(e:'read ${N}P':); do :; done; cat $SP/x",
            "SP=/tmp/mw-a; N=S; a=(*(e:'read ${N}P':)); cat $SP/x",
            // The `e` split off by quotes after an unquoted `(`. r7 refuses
            // `print` with any word not literal, so the `echo` row is the one
            // only the copy without quoting catches (Reviewer, r7 gate Q5).
            "SP=/tmp/mw-a; N=S; print -l *(\"e\":'read ${N}P':); cat $SP/x",
            "SP=/tmp/mw-a; N=S; echo *(\"e\":'read ${N}P':); cat $SP/x",
            // An escaped quote opens no quote, so the qualifier is bare; and
            // `$'…'` ends where the parser says it does.
            "SP=/tmp/mw-a; N=S; echo \\' *(e:'read ${N}P':) \\'; cat $SP/x",
            "SP=/tmp/mw-a; N=S; echo \\\" *(e:'read ${N}P':) \\\"; cat $SP/x",
            "SP=/tmp/mw-a; N=S; echo $'a\\'b' *(e:'read ${N}P':); cat $SP/x",
            // A word that only begins and ends with a quote is not quoted
            // throughout; an escaped `\(` still counts (that costs reads only).
            "SP=/tmp/mw-a; echo \"a\"\\(e:x:\\)\"b\"; cat $SP/x",
            // review #14143: a bare qualifier between two quoted words, at top
            // level and inside a body. If a word's bounds were ever off, the
            // text from one closing quote to the next opening quote would
            // look like a quoted span and be blanked with the qualifier.
            "SP=/tmp/mw-a; N=S; echo 'a' *(e:'read ${N}P':) 'b'; cat $SP/x",
            "SP=/tmp/mw-a; N=S; if true; then echo 'a' *(e:'read ${N}P':) 'b'; fi; cat $SP/x",
            // The quoted value of the shown row, globbed through `$~`.
            "SP=/tmp/mw-a; Z='*(e:x:)'; ls $~Z; cat $SP/x",
            // An unquoted heredoc body is expanded, so its arithmetic counts.
            "SP=/tmp/mw-a\ncat <<EOF\n$(( B ))\nEOF\ncat $SP/x",
            // Code the analysis does not read.
            "R=/tmp/mw-a; eval \"$X\"; cat $R/x",
            "R=/tmp/mw-a; source ./env.sh; cat $R/x",
            "SP=/tmp/mw-a; . /var/tmp/mwfp/env.sh; cat $SP/x",
            // Used before it is assigned, or only inside a quoted heredoc.
            "cat $R/x; R=/tmp/mw-a",
            "SP=/tmp/mw-a; python3 - <<'PY'\nprint(\"$SP/x\")\nPY",
            // r7, part 1: an escape inside `$'…'` spells the name, a
            // subscript or `IFS` (`test_eval_probe10.py`).
            "SP=/tmp/mw-a; read $'\\x53P' </dev/null; cat $SP/x",
            "SP=/tmp/mw-a; read $'\\123P' </dev/null; cat $SP/x",
            "SP=/tmp/mw-a; read $'\\u0053P' </dev/null; cat $SP/x",
            "SP=/tmp/mw-a; read $'\\U00000053P' </dev/null; cat $SP/x",
            "SP=/tmp/mw-a; export $'\\x53P=/tmp/mw-b'; cat $SP/x",
            "SP=/tmp/mw-a; unset $'\\x53P'; cat $SP/x",
            "SP=/tmp/mw-a; read $'a\\x5bB]' </dev/null; cat $SP/x",
            "SP=/tmp/mw-a; read $'\\x49FS' </dev/null; cat $SP/x",
            // the same behind a line continuation (review #14767), found on
            // the text with continuations deleted:
            "SP=/tmp/mw-a; read $\\\n'\\x53P' </dev/null; cat $SP/x",
            // and one that only the text as it is shows: an escaped backslash
            // and a line break in front (it sets nothing in either shell).
            "SP=/tmp/mw-a; read $'\\\\\n\\x53P' </dev/null; cat $SP/x",
            // The one row only the text with continuations deleted refuses
            // (r7 gate review b, F1): `declare -a` reads the decoded value
            // `([SP=7]=x)` again as an array assignment (bash sets SP=7), and
            // the declared name is plain.
            "SP=/tmp/mw-a; declare -a ARR=$\\\n'(\\x5b\\x53P=7]=x)'; cat $SP/x",
            // r7, part 2: a backslash-newline inside a name or a keyword.
            "SP=/tmp/mw-a; read S\\\nP </dev/null; cat $SP/x",
            "SP=/tmp/mw-a; seto\\\npt shwordsplit; cat $SP/x",
            "SP=/tmp/mw-a; IF\\\nS=/; cat $SP/x",
            "SP=/tmp/mw-a; : $(\\\n( B )); cat $SP/x",
            "SP=/tmp/mw-a; : ${S\\\nP::=/tmp/mw-b}; cat $SP/x",
            // (On r6 this one depends on which of two values wins, so it is
            // no red-first row: the second assignment is not seen as one.)
            "SP=/tmp/mw-a; S\\\nP=/tmp/mw-b; cat $SP/x",
            // r7, part 3: a declared name that is not a bare plain name. By
            // brace expansion (`test_eval_probe10.py`),
            "SP=/tmp/mw-a; export S{P,x}=/tmp/mw-b; cat $SP/x",
            "SP=/tmp/mw-a; typeset S{P,x}=/tmp/mw-b; cat $SP/x",
            "SP=/tmp/mw-a; declare {S,x}P=/tmp/mw-b; cat $SP/x",
            "SP=/tmp/mw-a; readonly S{P,x}=/tmp/mw-b; cat $SP/x",
            // by a glob (`test_eval_probe15.py`),
            "SP=/tmp/mw-a; export S?=/tmp/mw-b; cat $SP/x",
            "SP=/tmp/mw-a; typeset S*=/tmp/mw-b; cat $SP/x",
            "SP=/tmp/mw-a; readonly S?=/tmp/mw-b; cat $SP/x",
            // with the name part quoted, escaped or missing, where bash
            // splits the value (`test_eval_probe16.py`, `test_eval_probe17.py`),
            "SP=/tmp/mw-a; N=S; X=\"1 ${N}P=/tmp/mw-b\"; export 'A'=$X; cat $SP/x",
            "SP=/tmp/mw-a; N=S; X=\"1 ${N}P=/tmp/mw-b\"; export \\A=$X; cat $SP/x",
            "SP=/tmp/mw-a; N=S; X=\"1 ${N}P=/tmp/mw-b\"; export A\\=$X; cat $SP/x",
            "SP=/tmp/mw-a; N=S; X=\"1 ${N}P=/tmp/mw-b\"; export 'A='$X; cat $SP/x",
            "SP=/tmp/mw-a; N=S; X=\"1 ${N}P=/tmp/mw-b\"; declare \"A\"=$X; cat $SP/x",
            "SP=/tmp/mw-a; N=S; X=\"1 ${N}P=/tmp/mw-b\"; export =$X; cat $SP/x",
            // and with the whole operand in double quotes: one name per
            // positional parameter, or a compound value bash reads again.
            "SP=/tmp/mw-a; N=S; set -- 1 \"${N}P=/tmp/mw-b\"; export \"A=$@\"; cat $SP/x",
            "SP=/tmp/mw-a; N=S; Y=\"[${N}P=7]=x\"; declare -a \"ARR=($Y)\"; cat $SP/x",
            // (The cost of that: the harmless spelling refuses too.)
            "SP=/tmp/mw-a; export \"OUT=$SP/o\"; cat $SP/x",
            // r7, part 4: an assignment makes a string code or switches a
            // mode (`test_eval_probe9.py`, `test_eval_probe11.py`).
            "SP=/tmp/mw-a; N=S; functions=(f 'read ${N}P'); f </dev/null; cat $SP/x",
            "SP=/tmp/mw-a; N=S; set -A functions f 'read ${N}P'; f </dev/null; cat $SP/x",
            // (a quoted name is the same name to zsh: found on the copy
            // without quoting)
            "SP=/tmp/mw-a; N=S; set -A func''tions f 'read ${N}P'; f </dev/null; cat $SP/x",
            "SP=/tmp/mw-a; options=(shwordsplit on); cat $SP/x",
            "SP=/tmp/mw-a; N=S; aliases=(e 'read ${N}P')\ne </dev/null; cat $SP/x",
            "SP=/tmp/mw-a; POSIXLY_CORRECT=1; cat $SP/x",
            "SP=/tmp/mw-a; : ${POSIXLY_CORRECT:=1}; cat $SP/x",
            // r7, part 5: a name glued to its option letter,
            "SP=/tmp/mw-a; printf -vSP /tmp/mw-b; cat $SP/x",
            "SP=/tmp/mw-a; print -vSP /tmp/mw-b; cat $SP/x",
            "SP=/tmp/mw-a; read -aSP </dev/null; cat $SP/x",
            "SP=/tmp/mw-a; set -ASP /tmp/mw-b; cat $SP/x",
            "SP=/tmp/mw-a; true & wait -pSP -n; cat $SP/x",
            "SP=/tmp/mw-a; N=S; set -Afunctions f 'read ${N}P'; f </dev/null; cat $SP/x",
            // after another option's own argument (review #14767),
            "SP=/tmp/mw-a; printf -v X -vSP /tmp/mw-b; cat $SP/x",
            "SP=/tmp/mw-a; read -u 0 -aSP </dev/null; cat $SP/x",
            "SP=/tmp/mw-a; read -t 1 -aSP </dev/null; cat $SP/x",
            "SP=/tmp/mw-a; read -d x -aSP </dev/null; cat $SP/x",
            "SP=/tmp/mw-a; compgen -A function -VSP; cat $SP/x",
            // after a `--` that is such an argument (review #14798),
            "SP=/tmp/mw-a; read -d -- -aSP </dev/null; cat $SP/x",
            "SP=/tmp/mw-a; read -p -- -aSP </dev/null; cat $SP/x",
            "SP=/tmp/mw-a; compgen -P -- -VSP; cat $SP/x",
            // (The cost of looking at every word: an operand that looks like
            // the option refuses too.)
            "SP=/tmp/mw-a; printf '%s' -verbose; cat $SP/x",
            // in a builtin of the list, in a fresh zsh and once its module
            // is loaded (`test_eval_probe14.py`, `test_eval_probe17.py`),
            "SP=/tmp/mw-a; zparseopts -ASP a; cat $SP/x",
            "SP=/tmp/mw-a; zparseopts -aSP a; cat $SP/x",
            "SP=/tmp/mw-a; strftime -sSP %Y 0; cat $SP/x",
            "SP=/tmp/mw-a; zstat -ASP f; cat $SP/x",
            "SP=/tmp/mw-a; pcre_match -vSP a; cat $SP/x",
            "SP=/tmp/mw-a; zselect -t 1 -aSP -r 0; cat $SP/x",
            "SP=/tmp/mw-a; sysread -cSP X </dev/null; cat $SP/x",
            // and the option and the name in a word built at run time.
            "SP=/tmp/mw-a; O=-pS; true & wait -n ${O}P; cat $SP/x",
            "SP=/tmp/mw-a; O=-VS; compgen -A function ${O}P; cat $SP/x",
            "SP=/tmp/mw-a; O=-vS; print -r ${O}P /tmp/mw-b; cat $SP/x",
            // r7, part 6: a declaration bash reads as ordinary words, so the
            // value splits into a second operand (`test_eval_probe15.py`).
            "SP=/tmp/mw-a; N=S; X=\"1 ${N}P=/tmp/mw-b\"; builtin export A=$X; cat $SP/x",
            "SP=/tmp/mw-a; N=S; X=\"1 ${N}P=/tmp/mw-b\"; command export A=$X; cat $SP/x",
            "SP=/tmp/mw-a; N=S; X=\"1 ${N}P=/tmp/mw-b\"; \\export A=$X; cat $SP/x",
            "SP=/tmp/mw-a; N=S; X=\"1 ${N}P=/tmp/mw-b\"; 'export' A=$X; cat $SP/x",
            "SP=/tmp/mw-a; N=S; X=\"1 ${N}P=/tmp/mw-b\"; ex\"\"port A=$X; cat $SP/x",
            "SP=/tmp/mw-a; N=S; X=\"1 ${N}P=/tmp/mw-b\"; builtin declare A=$X; cat $SP/x",
            "SP=/tmp/mw-a; N=S; X=\"1 ${N}P=/tmp/mw-b\"; command declare A=$X; cat $SP/x",
            "SP=/tmp/mw-a; N=S; X=\"1 ${N}P=/tmp/mw-b\"; builtin readonly A=$X; cat $SP/x",
            "SP=/tmp/mw-a; N=S; X=\"1 ${N}P=/tmp/mw-b\"; builtin typeset A=$X; cat $SP/x",
            // r7, part 7: five module builtins the list did not have
            // (`test_eval_probe14.py`; they exist once the module is loaded).
            "SP=/tmp/mw-a; sysopen -uSP f; cat $SP/x",
            "SP=/tmp/mw-a; N=S; sysopen -u ${N}P f; cat $SP/x",
            "SP=/tmp/mw-a; syserror -eSP 2; cat $SP/x",
            "SP=/tmp/mw-a; N=S; syserror -e ${N}P 2; cat $SP/x",
            "SP=/tmp/mw-a; syswrite -cSP x; cat $SP/x",
            "SP=/tmp/mw-a; N=S; zlistattr f ${N}P; cat $SP/x",
            "SP=/tmp/mw-a; N=S; ztie -d db/gdbm -f ./t.gdbm ${N}P; cat $SP/x",
            // r7, part 8: a subscript in a compound array assignment
            // (`test_eval_probe16.py`, `test_eval_probe17.py`).
            "SP=/tmp/mw-a; N=S; X=\"${N}P=7\"; ARR=([$X]=x); cat $SP/x",
            "SP=/tmp/mw-a; N=S; X=\"${N}P=7\"; ARR+=([$X]=x); cat $SP/x",
            "SP=/tmp/mw-a; N=S; X=\"${N}P=7\"; declare -a ARR=([$X]=x); cat $SP/x",
            "SP=/tmp/mw-a; N=S; X=\"${N}P=7\"; typeset -a ARR=([$X]=x); cat $SP/x",
            "SP=/tmp/mw-a; N=S; B=\"${N}P=7\"; ARR=([B]=x); cat $SP/x",
            "SP=/tmp/mw-a; N=S; X=\"${N}P=7\"; ARR=(\n  [$X]=x\n); cat $SP/x",
            "SP=/tmp/mw-a; N=S; X=\"${N}P=7\"; ARR=([\"$X\"]=x); cat $SP/x",
            "SP=/tmp/mw-a; N=S; X=\"${N}P=7\"; ARR=(['$X']=x); cat $SP/x",
            // a subscript with a bracket of its own, or a line break in it
            // (`test_eval_probe18.py`),
            "SP=/tmp/mw-a; N=S; X=\"${N}P=7\"; A=(0 0); ARR=([A[X]]=x); cat $SP/x",
            "SP=/tmp/mw-a; N=S; X=\"${N}P=7\"; ARR=([\n$X]=x); cat $SP/x",
            "SP=/tmp/mw-a; N=S; X=\"${N}P=7\"; ARR=([$X\n]=x); cat $SP/x",
            // r8 (r7 gate review b, F2; measured in bash 5.3.9): a declaration
            // value built at run time that bash reads again as an array
            // assignment, with `-a`, on an array made earlier, or on an array
            // the shell keeps; a literal `)` after the expansion, `${…}` with a
            // `$` inside, a backquoted value, and a brace expansion in front.
            "SP=/tmp/mw-a; N=S; Y=\"[${N}P=7]=x\"; declare -a ARR=\"($Y)\"; cat $SP/x",
            "SP=/tmp/mw-a; N=S; Z=\"(\"\"[${N}P=7]=x)\"; declare -a ARR=$Z; cat $SP/x",
            "SP=/tmp/mw-a; N=S; Y=\"[${N}P=7]=x\"; A=(); declare A=\"($Y)\"; cat $SP/x",
            "SP=/tmp/mw-a; N=S; Z=\"(\"\"[${N}P=7]=x)\"; declare DIRSTACK=$Z; cat $SP/x",
            "SP=/tmp/mw-a; N=S; Y=\"(\"\"[${N}P=7]=x\"; declare -a ARR=$Y')'; cat $SP/x",
            "SP=/tmp/mw-a; N=S; B=\"[${N}P=7]=x\"; declare -a ARR=\"(${A:-$B)}\"; cat $SP/x",
            "SP=/tmp/mw-a; N=S; Z=\"(\"\"[${N}P=7]=x)\"; declare -a ARR=`echo \"$Z\"`; cat $SP/x",
            "SP=/tmp/mw-a; N=S; declare -a ARR={\"(\",}\"[${N}P=7]=x)\"; cat $SP/x",
            // and a `)` behind a line continuation, or in `$'…'`.
            "SP=/tmp/mw-a; N=S; Y=\"(\"\"[${N}P=7]=x\"; declare -a ARR=$Y')'\\\n; cat $SP/x",
            "SP=/tmp/mw-a; N=S; Y=\"(\"\"[${N}P=7]=x\"; declare -a ARR=$Y$')'; cat $SP/x",
            "SP=/tmp/mw-a; N=S; Y=\"[${N}P=7]=x\"; set -- ')'; declare -a ARR=\"($Y\"$1; cat $SP/x",
            // r8 review F1: a literal value whose `(` quote removal joins;
            // the re-read expands `${N}` or evaluates `X` in the subscript.
            "SP=/tmp/mw-a; N=S; declare -a ARR=\"(\"'[${N}P=7]=x)'; cat $SP/x",
            "SP=/tmp/mw-a; N=S; X=\"${N}P=7\"; declare -a ARR=\"(\"'[X]=x)'; cat $SP/x",
            "SP=/tmp/mw-a; N=S; X=\"${N}P=7\"; declare -a ARR=\\(\\[X\\]=x\\); cat $SP/x",
            "SP=/tmp/mw-a; N=S; X=\"${N}P=7\"; builtin declare -a ARR=\"(\"'[X]=x)'; cat $SP/x",
            // F2 and F3: a `~` after `=` or `:` expands HOME or OLDPWD.
            "SP=/tmp/mw-a; N=S; Y=\"(\"\"[${N}P=7]=x\"; HOME=\")\"; declare -a ARR=$Y:~; cat $SP/x",
            "SP=/tmp/mw-a; N=S; Y=\"(\"\"[${N}P=7]=x\"; OLDPWD=\")\"; declare -a ARR=$Y:~-; cat $SP/x",
            "SP=/tmp/mw-a; N=S; HOME=\"(\"\"[${N}P=7]=x\"; E=\")\"; declare -a ARR=~/$E; cat $SP/x",
            "SP=/tmp/mw-a; N=S; HOME=\"(\"\"[${N}P=7]=x)\"; declare -a ARR=~; cat $SP/x",
            // Pins for an escaped `(` in front and a single-quoted one.
            "SP=/tmp/mw-a; N=S; Y=\"[${N}P=7]=x\"; declare -a ARR=\\($Y\\); cat $SP/x",
            "SP=/tmp/mw-a; N=S; Y=\"[${N}P=7]=x\"; declare -a ARR='('$Y')'; cat $SP/x",
            // Review round b G1 to G3: a `}` quoted or escaped before the
            // first comma hides a brace expansion from the parser.
            "SP=/tmp/mw-a; N=S; X=\"${N}P=7\"; declare -a ARR={\"(\"'[X]=x '\"}\"')',}; cat $SP/x",
            "SP=/tmp/mw-a; N=S; X=\"${N}P=7\"; declare -a ARR={\\(\\[X\\]=x\\ \\}\\),}; cat $SP/x",
            "SP=/tmp/mw-a; N=S; X=\"${N}P=7\"; declare -a {x=y\"}\",ARR=\\(\\[X\\]=x\\)}; cat $SP/x",
            "SP=/tmp/mw-a; export S{x\"}\",P}=/tmp/mw-b; cat $SP/x",
            "SP=/tmp/mw-a; unset {x\"}\",S}P; cat $SP/x",
            // Pins: refused before r7 too (review #14767, #14798). `print -f`
            // and `set -o` by their rules on the text; `PS4` by its mention;
            // a function nothing calls because its body is read where it is
            // defined; `{SP}<` and `${O}SP` because the name stands in the
            // text outside a plain use; `wait $!` because its first word is
            // built at run time.
            "SP=/tmp/mw-a; print -f %s -vSP /tmp/mw-b; cat $SP/x",
            "SP=/tmp/mw-a; print -f -- -vSP /tmp/mw-b; cat $SP/x",
            "SP=/tmp/mw-a; set -o noglob -ASP /tmp/mw-b; cat $SP/x",
            "SP=/tmp/mw-a; N=S; PS4=\"\\$((${N}P=7))\"; set -x; :; set +x; cat $SP/x",
            "SP=/tmp/mw-a; f() { SP=/tmp/mw-b; }; READNULLCMD=f; </dev/null; cat $SP/x",
            "SP=/tmp/mw-a; N=S; f() { read ${N}P; }; READNULLCMD=f; </dev/null; cat $SP/x",
            "SP=/tmp/mw-a; exec {SP}</dev/null; cat $SP/x",
            "SP=/tmp/mw-a; O=-v; printf ${O}SP /tmp/mw-b; cat $SP/x",
            "SP=/tmp/mw-a; O=-V; compgen -A function ${O}SP; cat $SP/x",
            "SP=/tmp/mw-a; wait $!; cat $SP/x",
            "SP=/tmp/mw-a; wait $pid; cat $SP/x",
            // Two more pins (review #14867): a value run as arithmetic. r6's
            // patterns on the text refuse both, and neither had a row.
            "SP=/tmp/mw-a; N=S; X=\"${N}P=7\"; : $[X]; cat $SP/x",
            "SP=/tmp/mw-a; N=S; X=\"${N}P=7\"; printf -v 'A[X]' x; cat $SP/x",
        ] {
            // Every row is checked and printed before the one assertion, so
            // a red run shows each row's outcome.
            let text = command_text(command);
            let expanded = text != command;
            println!("OWNTEMPROW expanded={expanded} {command:?}");
            if expanded {
                wrong.push(format!("{command}: {text}"));
            }
        }
        assert!(wrong.is_empty(), "expanded:\n{}", wrong.join("\n"));
    }

    /// r6: every builtin of bash 5.3.9 (`compgen -b`) and zsh 5.9
    /// (`${(k)builtins}` with start-up files off) has a written decision,
    /// so a builtin nobody thought about fails here and is not taken for
    /// harmless. The reserved words and the modifiers that are no builtins
    /// (`repeat`, `time`, `nocorrect`, `-`, `[[`) have rows of their own in
    /// the table above. A new shell version means a new census.
    #[test]
    fn every_builtin_of_the_measured_shells_has_a_decision() {
        // Refuses whatever its operands are.
        const REFUSES: &[&str] = &[
            ".",
            "source",
            "eval",
            "alias",
            "enable",
            "zmodload",
            "autoload",
            "fc",
            "zstyle",
            "trap",
            "sched",
            "test",
            "[",
            "let",
            "integer",
            "float",
            "bindkey",
            "disable",
            "functions",
            "r",
            "bye",
            "logout",
            "comparguments",
            "compcall",
            "compctl",
            "compdescribe",
            "compfiles",
            "compgroups",
            "complete",
            "compopt",
            "compquote",
            "compset",
            "comptags",
            "comptry",
            "compvalues",
        ];
        // Refuses an operand built at run time that is not a path; with
        // literal operands the name it sets stands in the text, which
        // [`assigned_once_and_untouched`] sees.
        const GUARDED: &[&str] = &[
            "bind",
            "compadd",
            "getln",
            "getopts",
            "read",
            "unset",
            "vared",
            "zformat",
            "zle",
            "zparseopts",
            "zregexparse",
            "printf",
            "print",
            "wait",
            "compgen",
            "mapfile",
            "readarray",
            "declare",
            "typeset",
            "local",
            "readonly",
            "export",
            "private",
            "return",
            "exit",
            "shift",
            "break",
            "continue",
            "builtin",
            "command",
            "exec",
            "noglob",
            "set",
            "jobs",
        ];
        // Refused by [`changes_expansion`] on the text (as `set -f` is).
        const BY_TEXT: &[(&str, &str)] = &[
            ("setopt", "setopt x"),
            ("unsetopt", "unsetopt x"),
            ("emulate", "emulate sh"),
            ("shopt", "shopt -s x"),
        ];
        // Sets no variable a path can be built from, whatever its operands.
        const INERT: &[&str] = &[
            ":",
            "bg",
            "caller",
            "cd",
            "chdir",
            "dirs",
            "disown",
            "echo",
            "echotc",
            "echoti",
            "false",
            "fg",
            "hash",
            "help",
            "history",
            "kill",
            "limit",
            "log",
            "popd",
            "pushd",
            "pushln",
            "pwd",
            "rehash",
            "suspend",
            "times",
            "true",
            "ttyctl",
            "type",
            "ulimit",
            "umask",
            "unalias",
            "unfunction",
            "unhash",
            "unlimit",
            "whence",
            "where",
            "which",
            "zcompile",
        ];
        const CENSUS: &[&str] = &[
            ".",
            ":",
            "[",
            "alias",
            "autoload",
            "bg",
            "bind",
            "bindkey",
            "break",
            "builtin",
            "bye",
            "caller",
            "cd",
            "chdir",
            "command",
            "compadd",
            "comparguments",
            "compcall",
            "compctl",
            "compdescribe",
            "compfiles",
            "compgen",
            "compgroups",
            "complete",
            "compopt",
            "compquote",
            "compset",
            "comptags",
            "comptry",
            "compvalues",
            "continue",
            "declare",
            "dirs",
            "disable",
            "disown",
            "echo",
            "echotc",
            "echoti",
            "emulate",
            "enable",
            "eval",
            "exec",
            "exit",
            "export",
            "false",
            "fc",
            "fg",
            "float",
            "functions",
            "getln",
            "getopts",
            "hash",
            "help",
            "history",
            "integer",
            "jobs",
            "kill",
            "let",
            "limit",
            "local",
            "log",
            "logout",
            "mapfile",
            "noglob",
            "popd",
            "print",
            "printf",
            "private",
            "pushd",
            "pushln",
            "pwd",
            "r",
            "read",
            "readarray",
            "readonly",
            "rehash",
            "return",
            "sched",
            "set",
            "setopt",
            "shift",
            "shopt",
            "source",
            "suspend",
            "test",
            "times",
            "trap",
            "true",
            "ttyctl",
            "type",
            "typeset",
            "ulimit",
            "umask",
            "unalias",
            "unfunction",
            "unhash",
            "unlimit",
            "unset",
            "unsetopt",
            "vared",
            "wait",
            "whence",
            "where",
            "which",
            "zcompile",
            "zformat",
            "zle",
            "zmodload",
            "zparseopts",
            "zregexparse",
            "zstyle",
        ];
        let mut decided: Vec<&str> = REFUSES
            .iter()
            .chain(GUARDED)
            .chain(INERT)
            .copied()
            .chain(BY_TEXT.iter().map(|(name, _)| *name))
            .collect();
        decided.sort_unstable();
        let mut census = CENSUS.to_vec();
        census.sort_unstable();
        assert_eq!(
            decided, census,
            "one decision for each builtin, and for no other name"
        );

        let mut wrong = Vec::new();
        for name in REFUSES {
            let command = format!("SP=/tmp/mw-a; {name}; cat $SP/x");
            if command_text(&command) != command {
                wrong.push(format!("{name}: must refuse"));
            }
        }
        for name in GUARDED {
            let command = format!("SP=/tmp/mw-a; N=S; {name} ${{N}}P; cat $SP/x");
            if command_text(&command) != command {
                wrong.push(format!("{name}: must refuse an operand built at run time"));
            }
        }
        for (name, sample) in BY_TEXT {
            let command = format!("SP=/tmp/mw-a; {sample}; cat $SP/x");
            if command_text(&command) != command {
                wrong.push(format!("{name}: must be refused on the text"));
            }
        }
        for name in INERT {
            let command = format!("SP=/tmp/mw-a; N=S; {name} ${{N}}P; cat $SP/x");
            if !command_text(&command).contains("cat /tmp/mw-a/x") {
                wrong.push(format!("{name}: sets nothing, so the path must be named"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// `assigned_once_and_only_used` used to compile `\bNAME\b` with
    /// `Regex::new` for every assignment name it met on the judge-files path.
    /// It is now a scan over `find` plus the regex crate's Unicode `\w`
    /// boundary rule. This pins the two to the same verdict over the character
    /// classes `\b` actually distinguishes (ASCII, non-ASCII letters, digits,
    /// underscore, non-word punctuation) and the three `$`/`${`/`$$` special
    /// cases beside a match.
    #[test]
    fn seeded_property_assigned_once_matcher_matches_word_boundary_regex() {
        // The reference the scan replaced, verbatim: `\bNAME\b` via the engine.
        let reference = |text: &str, name: &str| -> bool {
            let Ok(word) = regex::Regex::new(&format!(r"\b{}\b", regex::escape(name))) else {
                return false;
            };
            let mut other = 0;
            for found in word.find_iter(text) {
                let before = &text[..found.start()];
                let after = &text[found.end()..];
                if before.ends_with("$$") || before.ends_with("\\$") {
                    return false;
                }
                if before.ends_with('$') {
                    continue;
                }
                if before.ends_with("${") {
                    if after.starts_with('}') {
                        continue;
                    }
                    return false;
                }
                other += 1;
            }
            other == 1
        };

        // Explicit corner cases first: a name matches inside a word (no
        // boundary); a `$`-led name ignores `$NAME`/`${NAME}` references, but
        // one `$$` spelling refuses the view; a non-word edge takes the
        // boundary on that side even glued to letters.
        let cases = [
            ("SP=7", "SP"),
            ("SP=7 SP", "SP"),
            ("SP=7 SP; echo $SP", "SP"),
            ("SP=7; echo ${SP}", "SP"),
            ("SP=7; echo $SPX", "SP"),
            ("SP=7; echo XSP", "SP"),
            ("SP=7; echo SPSP", "SP"),
            ("$x=7", "$x"),
            ("$x=7; echo $x", "$x"),
            ("$x=7; echo ${x}", "$x"),
            ("_=7; echo $_", "_"),
            ("é=7; echo é", "é"),
            ("é=7; echo xé", "é"),
            ("中=7; echo 中", "中"),
            ("SP", "SP"),
        ];
        for (text, name) in cases {
            assert_eq!(
                assigned_once_and_only_used(text, name),
                reference(text, name),
                "corner mismatch text={text:?} name={name:?}"
            );
        }

        // Deterministic SplitMix64, seed printed on failure.
        const SEED: u64 = 0x4153_5349_474E_4544;
        let rounds: usize = std::env::var("MW_PROP_CASES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(400);
        let mut state = SEED;
        let mut next_u64 = || -> u64 {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        const TOKENS: &[&str] = &[
            "SP", "x", "A", "_", "1", "=", ";", " ", "$", "${", "}", "$$", "\\", "é", "中", "🔒",
            "²", "½", "\u{0301}", "\u{200D}", "＿", "‿", "\n",
        ];
        for (text, name) in [
            ("SP=7; echo SP²", "SP"),
            ("SP=7; echo SP½", "SP"),
            ("SP=7; echo SP\u{0301}", "SP"),
            ("SP=7; echo SP\u{200D}", "SP"),
            ("SP=7; echo SP＿", "SP"),
            ("SP=7; echo SP‿", "SP"),
            ("aa=a=a", "a=a"),
            ("a=a; aa=a=a", "a=a"),
            ("xx$x$x", "x$x"),
            ("x$x; xx$x$x", "x$x"),
        ] {
            assert_eq!(
                assigned_once_and_only_used(text, name),
                reference(text, name),
                "pinned Unicode/overlap edge case failed: text={text:?} name={name:?}"
            );
        }
        fn gen_tokens(next_u64: &mut impl FnMut() -> u64, max_tokens: usize) -> String {
            let len = (next_u64() as usize) % (max_tokens + 1);
            let mut out = String::new();
            for _ in 0..len {
                out.push_str(TOKENS[(next_u64() as usize) % TOKENS.len()]);
            }
            out
        }
        for case in 0..rounds {
            let text = gen_tokens(&mut next_u64, 10);
            // Half the names are a slice of the text, so matches really occur;
            // a slice cut at a char boundary can also land mid-word, which is
            // exactly where `\b` and a naive `is_alphanumeric` part.
            let name = if (next_u64() & 1) == 0 && !text.is_empty() {
                let mut bounds: Vec<usize> = text.char_indices().map(|(i, _)| i).collect();
                bounds.push(text.len());
                let a = bounds[(next_u64() as usize) % bounds.len()];
                let b = bounds[(next_u64() as usize) % bounds.len()];
                text[a.min(b)..a.max(b)].to_string()
            } else {
                gen_tokens(&mut next_u64, 3)
            };
            // An empty name would build `\b\b` in the reference, a different
            // predicate; the scan answers false for it, so skip it here.
            if name.is_empty() {
                continue;
            }
            assert_eq!(
                assigned_once_and_only_used(&text, &name),
                reference(&text, &name),
                "seed={SEED:#x} case={case} text={text:?} name={name:?}"
            );
        }
    }
}
