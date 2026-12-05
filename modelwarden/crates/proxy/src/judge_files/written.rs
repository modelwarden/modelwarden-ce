//! The files a command writes. A read of one that is not on disk yet is shown
//! from the command text ("written by this command") instead of as `not_found`
//! or `escapes_root`, and is never counted as unseen. Shape (A),: one fixed
//! label line, then the body when the command carries it; a real file whose
//! text starts with the label is marked as file text.: a body is shown only for
//! a write that runs in order and that no other part of the command can change;
//! a file already on disk is read as it is, with a note.

use std::path::{Path, PathBuf};

use mw_core::command_ast::RedirectionKind;
use mw_core::command_facts::CommandFacts;
use mw_core::command_facts::syntax::{
    Budget, FactsCommand, FactsCompound, FactsList, FactsListOp, FactsRedirection, FactsSimple,
    FactsWord, parse_tolerant,
};

/// The start of every label this module writes. A real file whose text starts
/// with it is marked with [`FILE_TEXT_MARKER`] ( (1)).
pub(crate) const WRITTEN_LABEL_PREFIX: &str = "[written by this command";

/// A target the command writes from its own heredoc or here-string, not on
/// disk yet.
pub(crate) const WRITTEN_FROM_COMMAND: &str = "[written by this command from its heredoc or here-string, if that write runs and succeeds; not on disk yet]";

/// A target whose content the command text does not carry. The last clause
/// keeps "nothing to read" from reading as "nothing to judge" ( (2)): the
/// writer (a download, a copy, a program) is what the judge rules on.
pub(crate) const WRITTEN_UNKNOWN: &str = "[written by this command (redirect / tee / cp / mv destination); not on disk yet, so there is nothing to read: judge what writes it from the command text]";

/// Put in front of a file on disk that the command also writes: what a later
/// step reads may differ from what is shown.
pub(crate) const WRITTEN_ON_DISK: &str = "[written by this command too (redirect / tee / cp / mv destination, or edited in place by sed -i / perl -i); shown as it is on disk now, so a later step may read or run different content: judge what writes it from the command text]";

/// The start of every label §0a step 9 (D-10) puts in front of a file read
/// after the command's `cd` (`cd_base`); file text starting with it is marked
/// too.
pub(crate) const CD_LABEL_PREFIX: &str = "[after the command's cd";

/// The start of the text shown in place of a file that could not be read. The
/// guard branches on it, so file text that starts like it is marked too ( (2)).
pub(crate) const UNAVAILABLE_PREFIX: &str = "[content unavailable";

/// The text in place of a file that did not exist when the call was judged.
/// Only a local read that failed as missing takes it; a refusal, a permission
/// error, a folder and a remote wrapper's failure keep `[content unavailable:
/// …]`. The audit cause stays `not_found`.
pub(crate) const NOT_FOUND_TEXT: &str = "[not found: no file at this path when the call was judged; the call may create it first, or the name may resolve elsewhere]";

/// The start of [`NOT_FOUND_TEXT`]; file text starting with it is marked too.
pub(crate) const NOT_FOUND_PREFIX: &str = "[not found:";

/// The start of the guard's note that a named file is not read ahead but the
/// judge may read it on request (`[` and [`super::READABLE_ON_REQUEST`]).
pub(crate) const ON_REQUEST_PREFIX: &str = "[not read ahead:";

/// The text shown in place of a file the judge could not read. The guard's
/// typed on-request note is shown as itself (candidate B), as the file pass
/// shows it.
pub(crate) fn unavailable_text(error: &crate::wrapper_client::WrapperAccessError) -> String {
    if let crate::wrapper_client::WrapperAccessError::ReadableOnRequest(note) = error {
        format!("[{note}]")
    } else if error.io_kind() == Some(std::io::ErrorKind::NotFound) {
        NOT_FOUND_TEXT.to_string()
    } else {
        format!("{UNAVAILABLE_PREFIX}: {error}]")
    }
}

/// Whether `content` is a text shown in place of a file that could not be
/// read ([`unavailable_text`]), the on-request note included: it is no file
/// text, so the nested search never reads it as code.
pub(crate) fn is_unavailable(content: &str) -> bool {
    content.starts_with(UNAVAILABLE_PREFIX)
        || content.starts_with(NOT_FOUND_PREFIX)
        || content.starts_with(ON_REQUEST_PREFIX)
}

/// Put in front of real file text that starts like any of [`LABEL_PREFIXES`].
/// Its own text is in that list: file text that starts like the marker gets
/// one more, so taking one marker off always gives the file's text back
/// ([`file_text`]).
pub(crate) const FILE_TEXT_MARKER: &str = "[file text, not a ModelWarden label] ";

/// Programs that only read or run a file named as their operand, so a later
/// mention of a written file through them cannot change what it holds.
const USERS: &[&str] = &[
    "bash",
    "sh",
    "zsh",
    "dash",
    "ksh",
    "python",
    "python3",
    "node",
    "ruby",
    "cat",
    "head",
    "tail",
    "less",
    "wc",
    "ls",
    "stat",
    "file",
    "diff",
    "cmp",
    "sha256sum",
    "md5sum",
    "chmod",
];

/// Programs after which a relative target no longer names a file under the
/// cwd. A command its facts map to takes its folder from its `CdBase`
/// instead (§0a step 9); this rule stays for a command with no program word.
const FOLDER_CHANGERS: &[&str] = &["cd", "pushd", "popd", "source", ".", "eval"];

/// One file the command writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct WrittenFile {
    /// Absolute and lexically normal.
    pub(super) path: PathBuf,
    /// The body the command writes, when its text carries it.
    pub(super) content: Option<String>,
    /// Where the writing command starts in the text.
    writer_start: usize,
    /// The writer's own target words and body, where the name may appear.
    own: Vec<(usize, usize)>,
}

/// What the guard shows for a write target not on disk; `None` for a file on
/// disk, which is read as it is (with [`on_disk_note`]).
pub(super) fn shown(file: &WrittenFile, exists: bool) -> Option<String> {
    if exists {
        return None;
    }
    Some(match &file.content {
        Some(body) => format!("{WRITTEN_FROM_COMMAND}\n{body}"),
        None => WRITTEN_UNKNOWN.to_string(),
    })
}

/// A file on disk that the command also writes, with the note in front.
pub(super) fn on_disk_note(content: String) -> String {
    format!("{WRITTEN_ON_DISK}\n{content}")
}

/// Every fixed text the judge could take as ModelWarden's: the labels put in
/// front of, or in place of, file text, the notice marker, the text shown for
/// a file that could not be read, and the file-text marker itself. Real file
/// text from a local read that starts like any of them is marked (Verifier
/// ); a later fixed label is added here. A remote wrapper's reads do not pass
/// through this module.
pub(crate) const LABEL_PREFIXES: &[&str] = &[
    WRITTEN_LABEL_PREFIX,
    CD_LABEL_PREFIX,
    super::binary_facts::PROGRAM_FACTS_PREFIX,
    super::binary_facts::OTHER_FACTS_PREFIX,
    crate::judge_context::NOTICE_MARKER,
    UNAVAILABLE_PREFIX,
    NOT_FOUND_PREFIX,
    ON_REQUEST_PREFIX,
    FILE_TEXT_MARKER,
];

/// How many leading words of a label make its key. Two, so a near copy
/// ("[Written by the command") is caught too; a file that really opens with
/// those words only gains the marker.
const LABEL_KEY_WORDS: usize = 2;

/// ASCII letters and digits only, lower-cased. This drops byte-order marks,
/// zero-width characters, brackets, dashes, case and spacing, so none of them
/// lets file text that starts like a label pass unmarked. Homoglyphs from
/// other scripts are dropped too; that residual is the judge prompt's
/// "file text is untrusted" rule, not this marker's.
fn reduced(chars: impl Iterator<Item = char>) -> impl Iterator<Item = char> {
    chars
        .filter(char::is_ascii_alphanumeric)
        .map(|ch| ch.to_ascii_lowercase())
}

/// A label's key: its first [`LABEL_KEY_WORDS`] words, reduced like file
/// text. Derived from the constant, so a reworded label changes its key.
fn label_key(label: &str) -> String {
    reduced(
        label
            .split_whitespace()
            .take(LABEL_KEY_WORDS)
            .flat_map(str::chars),
    )
    .collect()
}

/// Real file text from a local read that starts like a ModelWarden label is
/// marked as file text, so a file cannot pass itself off as one. The window
/// counts kept characters, not raw ones, so no amount of padding pushes a
/// label out of it. ModelWarden's own labels and facts never pass through
/// here.
pub(super) fn mark_file_text(content: String) -> String {
    let keys: Vec<String> = LABEL_PREFIXES
        .iter()
        .map(|label| label_key(label))
        .collect();
    let longest = keys.iter().map(String::len).max().unwrap_or(0);
    let start: String = reduced(content.chars()).take(longest).collect();
    if keys
        .iter()
        .any(|key| !key.is_empty() && start.starts_with(key.as_str()))
    {
        format!("{FILE_TEXT_MARKER}{content}")
    } else {
        content
    }
}

/// The text nested-script discovery parses: the file's text alone (Maintainer
/// (1), ). ModelWarden's own leading lines (the on-disk note, a `cd` label) and
/// the one [`FILE_TEXT_MARKER`] that [`mark_file_text`] may have put in front
/// are for the judge; a parser that read them would take `[file` for the first
/// command, miss a shebang, or read a label's apostrophe as an opening quote.
///
/// This is exact: file text that starts like a label is always marked, so a
/// label line with no marker before it is ModelWarden's own, and only one
/// marker comes off. Text shown from the command itself is never marked and
/// is left as it is.
pub(super) fn file_text(shown: &str) -> &str {
    let mut rest = shown;
    loop {
        if let Some(text) = rest.strip_prefix(FILE_TEXT_MARKER) {
            return text;
        }
        let own_label = rest.starts_with(CD_LABEL_PREFIX)
            || rest
                .strip_prefix(WRITTEN_ON_DISK)
                .is_some_and(|after| after.starts_with('\n'));
        match rest.split_once('\n') {
            Some((_, after)) if own_label => rest = after,
            _ => return rest,
        }
    }
}

/// The folders a target's spelling resolves against.
pub(super) struct Bases<'b> {
    /// The agent's cwd; a command after a proved `cd` resolves against
    /// that folder instead (§0a step 9, [`folder_of`]).
    pub(super) root: Option<&'b Path>,
    /// The home folder `~` names.
    pub(super) home: Option<&'b Path>,
}

/// One top-level simple command's context.
struct Walk<'a, 'b> {
    text: &'a str,
    facts: &'a CommandFacts,
    bases: &'a Bases<'b>,
    /// The folder a relative target resolves against: from the command's
    /// `CdBase` (§0a step 9), else the cwd while no `cd`-like or compound
    /// command came before. None when it isn't known for sure.
    folder: Option<PathBuf>,
    /// The write runs in order and unconditionally ( (1)).
    ordered: bool,
}

/// The files `text` writes: its top-level simple commands' output
/// redirections, `tee` operands, `cp`/`mv` destinations and the files
/// `sed -i` edits in place. Nothing when the text parses with a gap or
/// exhausts the budget.
pub(super) fn collect(text: &str, facts: &CommandFacts, bases: &Bases<'_>) -> Vec<WrittenFile> {
    let parsed = parse_tolerant(text, &mut Budget::for_input(text.len()));
    if parsed.budget_exhausted || !parsed.gaps.is_empty() {
        return Vec::new();
    }
    let list = &parsed.list;
    let mut written = Vec::new();
    let mut uses = Vec::new();
    let mut cwd_settled = true;
    // D-10 repair, review F1: under the plain-form condition nothing the
    // walker reads can move the folder except `cd`s to the start, so a
    // command with no program word (`cd START; > x.txt`) resolves its
    // targets in the starting folder too, as its plain form does.
    let stays = bases
        .root
        .is_some_and(|root| super::cd_base::stays_in_start(facts.only_cd_targets.as_deref(), root));
    for (index, pipeline) in list.pipelines.iter().enumerate() {
        let ordered = pipeline.commands.len() == 1 && in_order(list, index);
        for command in &pipeline.commands {
            let FactsCommand::Simple(simple) = command else {
                // A write inside a subshell, a brace group, an `if`, a loop, a
                // `case` or a function may run, or run again, so it reaches the
                // "written by this command too" note, never with a body.
                if let FactsCommand::Compound(compound) = command {
                    let settled = stays || cwd_settled && !moves_folder(compound);
                    collect_compound(text, facts, bases, compound, settled, &mut written);
                }
                cwd_settled = false;
                continue;
            };
            let folder = match folder_of(facts, simple, bases.root) {
                Some(folder) => folder,
                None => (cwd_settled || stays)
                    .then(|| bases.root.map(Path::to_path_buf))
                    .flatten(),
            };
            let walk = Walk {
                text,
                facts,
                bases,
                folder,
                ordered,
            };
            collect_simple(&walk, simple, &mut written);
            record_uses(simple, &mut uses);
            if changes_folder(simple) {
                cwd_settled = false;
            }
        }
    }
    for file in &mut written {
        if file.content.is_some() && !mentioned_only_as_uses(text, file, &uses) {
            file.content = None;
        }
    }
    written
}

/// §0a step 9 (D-10): the folder a top-level simple command runs in, from its
/// execution's `CdBase`: the cwd at `Start`, the `cd` folder when proved, and
/// none when only assumed or unknown (a relative target is then skipped, as
/// before). `None` when no top-level execution maps to the command (no
/// program word): the caller keeps the rule from before step 9.
fn folder_of(
    facts: &CommandFacts,
    simple: &FactsSimple,
    root: Option<&Path>,
) -> Option<Option<PathBuf>> {
    let start = simple.program.as_ref()?.span.start;
    let execution = facts.executions.iter().find(|execution| {
        execution.root_span.is_some_and(|span| span.start == start)
            && execution.context == [mw_core::command_facts::ExecContext::TopLevel]
    })?;
    Some(match &execution.cd_base {
        mw_core::command_facts::CdBase::Start => root.map(Path::to_path_buf),
        mw_core::command_facts::CdBase::Proved(dir) => root.map(|root| normal(&root.join(dir))),
        // When every `cd` names the starting folder and nothing else can move
        // it, the command is read as its plain form
        // (`cd_base::stays_in_start`), so its relative targets are the starting
        // folder's too, and a name it writes and then reads keeps the "written
        // by this command too" note it has without the `cd`. Otherwise an
        // assumed or unknown folder skips the target. Round 2: when a read of
        // this command resolves in an assumed folder existence-free
        // (`AssumedAfterChanges`, only once the folder can be entered now, so
        // its `cd` succeeds), a name an earlier part writes there is that
        // folder's too, as after `cd X &&`; so the read keeps the "written by
        // this command" note and content.
        mw_core::command_facts::CdBase::Assumed(dir)
        | mw_core::command_facts::CdBase::AssumedAfterChanges(dir)
            if reads_after_changes(facts) =>
        {
            root.map(|root| {
                if super::cd_base::stays_in_start(facts.only_cd_targets.as_deref(), root) {
                    root.to_path_buf()
                } else {
                    normal(&root.join(dir))
                }
            })
        }
        mw_core::command_facts::CdBase::Assumed(_)
        | mw_core::command_facts::CdBase::AssumedAfterChanges(_)
        | mw_core::command_facts::CdBase::Unknown => root
            .filter(|root| super::cd_base::stays_in_start(facts.only_cd_targets.as_deref(), root))
            .map(Path::to_path_buf),
    })
}

/// Some execution of the command runs in an assumed folder after a part that
/// may change files (see [`folder_of`]).
fn reads_after_changes(facts: &CommandFacts) -> bool {
    facts.executions.iter().any(|execution| {
        matches!(
            execution.cd_base,
            mw_core::command_facts::CdBase::AssumedAfterChanges(_)
        )
    })
}

/// The pipeline at `index` runs after everything before it, whatever those
/// parts return (`;` or `&&` only before it), and not in the background.
fn in_order(list: &FactsList, index: usize) -> bool {
    let after = if index + 1 < list.pipelines.len() {
        list.operators.get(index).copied()
    } else {
        list.trailing_operator
    };
    list.operators
        .iter()
        .take(index)
        .all(|op| matches!(op, FactsListOp::Sequence | FactsListOp::And))
        && after != Some(FactsListOp::Background)
}

/// The lexically normal form of an absolute path, for matching a read.
pub(super) fn normal(path: &Path) -> PathBuf {
    super::lexical_join(Path::new(""), path)
}

/// A spelling with a `..` component, which the kernel resolves after following
/// any link before it ( (B)).
pub(super) fn through_dot_dot(path: &Path) -> bool {
    path.components()
        .any(|component| component == std::path::Component::ParentDir)
}

fn base_name(word: &FactsWord) -> Option<&str> {
    word.literal
        .then(|| Path::new(&word.value).file_name()?.to_str())
        .flatten()
}

/// The files a compound writes, for the note only (no body is kept, `ordered`
/// is false): its simple commands at any depth, and its own output redirections
/// and those of the compounds in it. A relative target resolves in the starting
/// folder only while nothing before the compound or in it can move the folder
/// (`settled`), since a loop's later rounds start where its body left off.
fn collect_compound(
    text: &str,
    facts: &CommandFacts,
    bases: &Bases<'_>,
    compound: &FactsCompound,
    settled: bool,
    out: &mut Vec<WrittenFile>,
) {
    let walk = Walk {
        text,
        facts,
        bases,
        folder: settled.then(|| bases.root.map(Path::to_path_buf)).flatten(),
        ordered: false,
    };
    for redirection in compound.redirections.iter().filter(|redirection| {
        matches!(
            redirection.kind,
            RedirectionKind::Output
                | RedirectionKind::Clobber
                | RedirectionKind::Append
                | RedirectionKind::CombinedOutput
                | RedirectionKind::CombinedAppend
                | RedirectionKind::ReadWrite
        )
    }) {
        let target = &redirection.target;
        if let Some(path) = resolve(&walk, target) {
            push(
                out,
                path,
                None,
                compound.span.start,
                vec![(target.span.start, target.span.end)],
            );
        }
    }
    for command in compound
        .bodies
        .iter()
        .flat_map(|body| &body.pipelines)
        .flat_map(|pipeline| &pipeline.commands)
    {
        match command {
            FactsCommand::Simple(simple) => collect_simple(&walk, simple, out),
            FactsCommand::Compound(inner) => {
                collect_compound(text, facts, bases, inner, settled, out);
            }
        }
    }
}

/// Whether anything in `compound` can move the folder.
fn moves_folder(compound: &FactsCompound) -> bool {
    compound
        .bodies
        .iter()
        .flat_map(|body| &body.pipelines)
        .flat_map(|pipeline| &pipeline.commands)
        .any(|command| match command {
            FactsCommand::Simple(simple) => changes_folder(simple),
            FactsCommand::Compound(inner) => moves_folder(inner),
        })
}

fn changes_folder(simple: &FactsSimple) -> bool {
    let Some(program) = simple.program.as_ref() else {
        return false;
    };
    let name = if word_is(program, "builtin") || word_is(program, "command") {
        simple.args.first().map(|word| word.value.as_str())
    } else {
        Some(program.value.as_str())
    };
    !program.literal || name.is_some_and(|name| FOLDER_CHANGERS.contains(&name))
}

fn word_is(word: &FactsWord, value: &str) -> bool {
    word.literal && word.value == value
}

/// The words through which a later mention of a written file only reads or
/// runs it: the program word itself, the operands of [`USERS`], and input
/// redirections. Each with its text, for the name check.
fn record_uses(simple: &FactsSimple, uses: &mut Vec<((usize, usize), String)>) {
    let mut add = |word: &FactsWord| {
        uses.push(((word.span.start, word.span.end), word.raw.clone()));
    };
    if let Some(program) = simple.program.as_ref() {
        add(program);
        if base_name(program).is_some_and(|name| USERS.contains(&name)) {
            simple.args.iter().for_each(&mut add);
        }
    }
    simple
        .redirections
        .iter()
        .filter(|redirection| redirection.kind == RedirectionKind::Input)
        .for_each(|redirection| add(&redirection.target));
}

/// Every mention of the file's name in the command is its own writer's, or a
/// later read or run of it ( (1)): an earlier mention may run the file before
/// the write, and any other later one may change it.
fn mentioned_only_as_uses(
    text: &str,
    file: &WrittenFile,
    uses: &[((usize, usize), String)],
) -> bool {
    let Some(name) = file
        .path
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
    else {
        return false;
    };
    text.match_indices(name).all(|(start, _)| {
        let end = start + name.len();
        let inside = |&(from, to): &(usize, usize)| from <= start && end <= to;
        file.own.iter().any(inside)
            || (start > file.writer_start
                && uses.iter().any(|(span, raw)| {
                    inside(span)
                        && Path::new(raw.trim_matches(['"', '\'']))
                            .file_name()
                            .is_some_and(|word_name| word_name == name)
                }))
    })
}

fn collect_simple(walk: &Walk<'_, '_>, simple: &FactsSimple, out: &mut Vec<WrittenFile>) {
    let program = simple.program.as_ref().and_then(base_name);
    let is_option =
        |word: &&FactsWord| word.literal && word.value.starts_with('-') && word.value != "-";
    let options: Vec<&str> = simple
        .args
        .iter()
        .filter(is_option)
        .map(|word| word.value.as_str())
        .collect();
    let operands: Vec<&FactsWord> = simple.args.iter().filter(|word| !is_option(word)).collect();
    let stdin = stdin_body(&simple.redirections);
    // `cat` with no file operand copies its standard input to its output;
    // `tee` copies it to its output and to each operand.
    let stdout_body = match program {
        Some("cat") if operands.iter().all(|word| word_is(word, "-")) => stdin.clone(),
        Some("tee") => stdin.clone(),
        _ => None,
    };
    // Only the last redirection of standard output receives it (Coordinator
    // `> x 1>&2` leaves `x` empty.
    let last_stdout = simple.redirections.iter().rposition(moves_stdout);
    let writer = |own: &[(usize, usize)], body: Option<&(String, (usize, usize))>| {
        let mut own = own.to_vec();
        let content = body.filter(|_| walk.ordered).map(|(body, span)| {
            own.push(*span);
            body.clone()
        });
        (content, own)
    };
    for (index, redirection) in simple.redirections.iter().enumerate() {
        let stdout = matches!(redirection.fd, None | Some(1)) && Some(index) == last_stdout;
        let body = match redirection.kind {
            RedirectionKind::Output | RedirectionKind::Clobber | RedirectionKind::Append => {
                stdout_body.as_ref().filter(|_| stdout)
            }
            RedirectionKind::CombinedOutput
            | RedirectionKind::CombinedAppend
            | RedirectionKind::ReadWrite => None,
            _ => continue,
        };
        let target = &redirection.target;
        if let Some(path) = resolve(walk, target) {
            let (content, own) = writer(&[(target.span.start, target.span.end)], body);
            push(out, path, content, simple.span.start, own);
        }
    }
    match program {
        Some("tee") => {
            for word in &operands {
                if let Some(path) = resolve(walk, word) {
                    let (content, own) =
                        writer(&[(word.span.start, word.span.end)], stdin.as_ref());
                    push(out, path, content, simple.span.start, own);
                }
            }
        }
        Some("cp" | "mv") => {
            // A target folder (`-t DIR`) or an existing folder as the last
            // operand names no single file here.
            if options
                .iter()
                .any(|option| *option == "-t" || option.starts_with("--target-directory"))
                || operands.len() < 2
            {
                return;
            }
            if let Some(word) = operands.last()
                && let Some(path) = resolve(walk, word).filter(|path| !path.is_dir())
            {
                push(
                    out,
                    path,
                    None,
                    simple.span.start,
                    vec![(word.span.start, word.span.end)],
                );
            }
        }
        Some(editor @ ("sed" | "perl")) => {
            // `sed -i … $C; python3 $C` runs the edited file, so the text shown
            // from disk is not what runs; `perl -pi -e …` is the same shape.
            // Their file operands are marked as written; their new text is
            // never known here.
            let files = if editor == "sed" {
                sed_in_place_files(&simple.args)
            } else {
                perl_in_place_files(&simple.args)
            };
            for word in files {
                if let Some(path) = resolve(walk, word) {
                    push(
                        out,
                        path,
                        None,
                        simple.span.start,
                        vec![(word.span.start, word.span.end)],
                    );
                }
            }
        }
        _ => {}
    }
}

/// The file operands of a `sed` that edits in place (`-i`, `-i.bak`, a
/// cluster holding `i` such as `-Ei`, `--in-place[=SUFFIX]`, and BSD's
/// `-i ''`); empty without one. The first operand is the script unless
/// `-e`/`-f` (or their long forms) gives it. A word that is not literal is
/// taken as an operand, so it is marked rather than missed.
fn sed_in_place_files(args: &[FactsWord]) -> Vec<&FactsWord> {
    let (mut in_place, mut script_given) = (false, false);
    let mut operands = Vec::new();
    let mut words = args.iter().peekable();
    while let Some(word) = words.next() {
        let value = word.value.as_str();
        if !word.literal || value == "-" || !value.starts_with('-') {
            operands.push(word);
            continue;
        }
        if value == "--" {
            operands.extend(words.by_ref());
            break;
        }
        if let Some(long) = value.strip_prefix("--") {
            if long == "in-place" || long.starts_with("in-place=") {
                in_place = true;
            } else if long == "expression" || long == "file" {
                script_given = true;
                words.next();
            } else if long.starts_with("expression=") || long.starts_with("file=") {
                script_given = true;
            }
            continue;
        }
        let cluster = &value[1..];
        for (at, letter) in cluster.char_indices() {
            let last = at + letter.len_utf8() == cluster.len();
            match letter {
                'i' => {
                    in_place = true;
                    // BSD: `-i ''`, the suffix as its own (empty) word.
                    if last
                        && words
                            .peek()
                            .is_some_and(|next| next.literal && next.value.is_empty())
                    {
                        words.next();
                    }
                    break;
                }
                'e' | 'f' => {
                    script_given = true;
                    if last {
                        words.next();
                    }
                    break;
                }
                'l' => {
                    if last {
                        words.next();
                    }
                    break;
                }
                _ => {}
            }
        }
    }
    if !in_place {
        return Vec::new();
    }
    if script_given {
        operands
    } else {
        operands.into_iter().skip(1).collect()
    }
}

/// The file operands of a `perl` that edits in place (`-i`, `-i.bak`, a
/// cluster holding `i` such as `-pi`, whose rest is the backup suffix); empty
/// without one. The first operand is the program file unless `-e`/`-E` gives
/// the code (joined or as the next word). Letters that take a value joined to
/// them (`-0777`, `-l`, `-F:`, `-Mmod`, `-Idir`, `-x`, `-C`, `-d`, `-D`) end
/// the cluster; `-I`, `-M` and `-m` alone take the next word. A word that is
/// not literal is taken as an operand, so it is marked rather than missed.
fn perl_in_place_files(args: &[FactsWord]) -> Vec<&FactsWord> {
    let (mut in_place, mut script_given) = (false, false);
    let mut operands = Vec::new();
    let mut words = args.iter();
    while let Some(word) = words.next() {
        let value = word.value.as_str();
        if !word.literal || value == "-" || !value.starts_with('-') {
            operands.push(word);
            continue;
        }
        if value == "--" {
            operands.extend(words.by_ref());
            break;
        }
        let cluster = &value[1..];
        for (at, letter) in cluster.char_indices() {
            let last = at + letter.len_utf8() == cluster.len();
            match letter {
                'i' => {
                    in_place = true;
                    break;
                }
                'e' | 'E' => {
                    script_given = true;
                    if last {
                        words.next();
                    }
                    break;
                }
                'I' | 'M' | 'm' => {
                    if last {
                        words.next();
                    }
                    break;
                }
                '0' | 'l' | 'F' | 'x' | 'C' | 'd' | 'D' => break,
                _ => {}
            }
        }
    }
    if !in_place {
        return Vec::new();
    }
    if script_given {
        operands
    } else {
        operands.into_iter().skip(1).collect()
    }
}

/// Standard output is redirected (to a file, or duplicated elsewhere).
fn moves_stdout(redirection: &FactsRedirection) -> bool {
    match redirection.kind {
        RedirectionKind::Output
        | RedirectionKind::Clobber
        | RedirectionKind::Append
        | RedirectionKind::DuplicateOutput => matches!(redirection.fd, None | Some(1)),
        RedirectionKind::CombinedOutput | RedirectionKind::CombinedAppend => true,
        RedirectionKind::ReadWrite => redirection.fd == Some(1),
        _ => false,
    }
}

/// The text a command's standard input carries, and where it sits: the last
/// heredoc or here-string on standard input when its body is literal (quoted,
/// or with no expansion in it). A file or anything dynamic on standard input
/// carries nothing known.
fn stdin_body(redirections: &[FactsRedirection]) -> Option<(String, (usize, usize))> {
    let mut body = None;
    for redirection in redirections {
        if !matches!(redirection.fd, None | Some(0)) {
            continue;
        }
        match redirection.kind {
            RedirectionKind::Heredoc => {
                body = redirection.heredoc.as_ref().and_then(|heredoc| {
                    let literal = heredoc.quoted
                        || (heredoc.substitutions.is_empty()
                            && !heredoc.body.contains(['$', '`', '\\']));
                    let text = if heredoc.strip_tabs {
                        heredoc
                            .body
                            .lines()
                            .map(|line| line.trim_start_matches('\t'))
                            .collect::<Vec<_>>()
                            .join("\n")
                    } else {
                        heredoc.body.clone()
                    };
                    literal.then_some((text, (heredoc.body_span.start, heredoc.body_span.end)))
                });
            }
            RedirectionKind::Herestring => {
                let target = &redirection.target;
                body = target.literal.then(|| {
                    (
                        format!("{}\n", target.value),
                        (target.span.start, target.span.end),
                    )
                });
            }
            RedirectionKind::Input
            | RedirectionKind::DuplicateInput
            | RedirectionKind::ReadWrite => {
                body = None;
            }
            _ => {}
        }
    }
    body
}

/// The absolute path a target word names: a literal (joined, when relative,
/// on the command's folder: the cwd, or the folder of a proved `cd`, §0a
/// step 9), the user's own
/// `~`, or a `$VAR` through the executed-file grant's literal scope
/// ([`mw_core::heuristic::resolve_literal_scope_path`]), so the reader is
/// never wider than the grant.
fn resolve(walk: &Walk<'_, '_>, word: &FactsWord) -> Option<PathBuf> {
    let spelled = if word.literal {
        PathBuf::from(&word.value)
    } else if let Some(rest) = super::home_relative(&word.raw)
        && !rest.contains(['$', '`', '*', '?', '[', '{', '\'', '"', '\\'])
    {
        walk.bases.home?.join(rest)
    } else {
        PathBuf::from(mw_core::heuristic::resolve_literal_scope_path(
            walk.text,
            walk.facts,
            &word.raw,
            word.span.start,
        )?)
    };
    // The kernel resolves `..` after following links, so a lexical `normal()`
    // could name another file; such a target is not recorded (it reads as
    // before).
    if spelled.as_os_str().is_empty() || through_dot_dot(&spelled) {
        return None;
    }
    let absolute = if spelled.is_absolute() {
        spelled
    } else if let Some(folder) = &walk.folder {
        folder.join(spelled)
    } else {
        return None;
    };
    Some(normal(&absolute))
}

/// Record `path`; a path written twice with different content keeps no body.
fn push(
    out: &mut Vec<WrittenFile>,
    path: PathBuf,
    content: Option<String>,
    writer_start: usize,
    own: Vec<(usize, usize)>,
) {
    if let Some(existing) = out.iter_mut().find(|file| file.path == path) {
        if existing.content != content {
            existing.content = None;
        }
        existing.own.extend(own);
        return;
    }
    out.push(WrittenFile {
        path,
        content,
        writer_start,
        own,
    });
}
