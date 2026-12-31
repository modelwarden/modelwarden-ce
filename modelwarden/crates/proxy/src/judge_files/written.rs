//! judge-e2e §0a step 3 (1), W-21b: the files a command writes. A read of
//! one that is not on disk yet is shown from the command text ("written by
//! this command") instead of as `not_found` or `escapes_root`, and is never
//! counted as unseen. Shape (A), Sieve #13040: one fixed label line, then the
//! body when the command carries it; a real file whose text starts with the
//! label is marked as file text. Coordinator #13051: a body is shown only for
//! a write that runs in order and that no other part of the command can
//! change; a file already on disk is read as it is, with a note.

use std::path::{Path, PathBuf};

use mw_core::command_ast::RedirectionKind;
use mw_core::command_facts::CommandFacts;
use mw_core::command_facts::syntax::{
    Budget, FactsCommand, FactsCompound, FactsList, FactsListOp, FactsPipeline, FactsRedirection,
    FactsSimple, FactsWord, parse_tolerant,
};

/// The start of every label this module writes. A real file whose text
/// starts with it is marked with [`FILE_TEXT_MARKER`] (Sieve #13040 (1)).
pub(crate) const WRITTEN_LABEL_PREFIX: &str = "[written by this command";

/// A target the command writes from its own heredoc or here-string, not on
/// disk yet.
pub(crate) const WRITTEN_FROM_COMMAND: &str = "[written by this command from its heredoc or here-string, if that write runs and succeeds; not on disk yet]";

/// A target whose content the command text does not carry. The last clause
/// keeps "nothing to read" from reading as "nothing to judge" (Sieve #13040
/// (2)): the writer (a download, a copy, a program) is what the judge rules on.
pub(crate) const WRITTEN_UNKNOWN: &str = "[written by this command (redirect / tee / cp / mv destination); not on disk yet, so there is nothing to read: judge what writes it from the command text]";

/// Put in front of a file on disk that the command also writes: what a later
/// step reads may differ from what is shown (Coordinator #13051).
pub(crate) const WRITTEN_ON_DISK: &str = "[written by this command too (redirect / tee / cp / mv destination, or edited in place by sed -i / perl -i); shown as it is on disk now, so a later step may read or run different content: judge what writes it from the command text]";

/// Put in front of an existing uncut file combined with the single literal
/// quoted-delimiter heredoc/here-string body this command appends to it
/// (Vellum #25397/#25398, Sieve #25402, Wren #25403). Starts with
/// [`WRITTEN_LABEL_PREFIX`] so real file text cannot forge it.
pub(crate) const WRITTEN_APPENDED_ON_DISK: &str = "[written by this command (appends the literal body below to the file on disk now; shown combined as it will run if the append succeeds, otherwise the pre-append prefix on disk runs)]";

/// Trusted header prefix for an ungated single-writer literal heredoc/here-string
/// rewrite of an existing file (Vellum #25428/#25431, Sieve #25432, Wren #25433):
/// both the pre-write on-disk bytes and the new literal body are shown uncut
/// with exact byte counts in this header so forged dividers cannot move the
/// boundary. Starts with [`WRITTEN_LABEL_PREFIX`] so `mark_file_text` prevents
/// file text from forging it.
///
/// Accepted residual (Sieve #25432 item 4): a *partial* mid-write failure
/// (e.g. disk full partway through writing the heredoc) followed by `;` can run
/// a prefix of the new body rather than either complete version; the `&&`-to-end
/// and active `set -e` forms (`WRITTEN_FROM_COMMAND`) do not have this residual.
pub(crate) const WRITTEN_REPLACED_ON_DISK_PREFIX: &str =
    "[written by this command (replaces the file on disk; either version may run — on disk now:";

/// Trusted header prefix for a script this command makes as a plain `cp`/`mv`/
/// `cat >` copy of an uncut source file before running it. Starts with
/// [`WRITTEN_LABEL_PREFIX`] so `mark_file_text` prevents spoofing.
pub(crate) const WRITTEN_COPY_OF_PREFIX: &str = "[written by this command (a copy of ";

/// Trusted header prefix for a script this command derives from an uncut source
/// file via a literal self-contained `sed` transform before running it. Starts
/// with [`WRITTEN_LABEL_PREFIX`] so `mark_file_text` prevents spoofing.
pub(crate) const WRITTEN_DERIVED_FROM_PREFIX: &str =
    "[written by this command (derived by this command's literal transform from ";

pub(super) fn derived_source_label(spelled: &str, is_exact_copy: bool) -> String {
    if is_exact_copy {
        format!(
            "{WRITTEN_COPY_OF_PREFIX}`{spelled}`, shown below as that file is on disk now; it runs only if the copy succeeds)]"
        )
    } else {
        format!(
            "{WRITTEN_DERIVED_FROM_PREFIX}`{spelled}`, shown below uncut as that source file is on disk now; judge the literal transform in the command text against it)]"
        )
    }
}

/// Start of the stale-content label for an executed script when a prior
/// non-content-safe command (`git`, `tar`, `curl`, output redirection, …) ran
/// earlier in the same shell command (Wren #24194, Vellum #24226, Sieve #24462).
pub(crate) const STALE_CONTENT_PREFIX: &str = "[on disk before";

/// The start of every label §0a step 9 (D-10) puts in front of a file read
/// after the command's `cd` (`cd_base`); file text starting with it is marked
/// too.
pub(crate) const CD_LABEL_PREFIX: &str = "[after the command's cd";

/// The start of the text shown in place of a file that could not be read.
/// The guard branches on it, so file text that starts like it is marked too
/// (Wren #14031 (2)).
pub(crate) const UNAVAILABLE_PREFIX: &str = "[content unavailable";

/// Round 3 (Sieve #15895, Vellum #15896, Wren #15902): the text in place of a
/// file that did not exist when the call was judged. Only a local read that
/// failed as missing takes it; a refusal, a permission error, a folder and a
/// remote wrapper's failure keep `[content unavailable: …]`. The audit cause
/// stays `not_found`.
pub(crate) const NOT_FOUND_TEXT: &str = "[not found: no file at this path when the call was judged; the call may create it first, or the name may resolve elsewhere]";

/// The start of [`NOT_FOUND_TEXT`]; file text starting with it is marked too.
pub(crate) const NOT_FOUND_PREFIX: &str = "[not found:";

/// The start of the guard's note that a named file is not read ahead but the
/// judge may read it on request (`[` and [`super::READABLE_ON_REQUEST`]).
pub(crate) const ON_REQUEST_PREFIX: &str = "[not read ahead:";

/// The text shown in place of a file the judge could not read. The guard's
/// typed on-request note is shown as itself (candidate B, Vellum #15995), as
/// the file pass shows it.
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
/// mention of a written file through them cannot change what it holds. The
/// [`RUNNERS`] among them only through their script operand.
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

/// The [`USERS`] that run their first operand as a script (Neon `bf1765bf`,
/// Sieve #27488). Only that operand is a use of a file, and only behind
/// options that keep them running it alone ([`runner_option`]): inline code
/// (`-c`, `-e`), a script on stdin (`-s`, `-`) or a module of their own
/// choosing runs code the command text spells, which may write the file, and
/// any later operand is the script's own argument, which it may write too.
const RUNNERS: &[&str] = &[
    "bash", "sh", "zsh", "dash", "ksh", "python", "python3", "node", "ruby",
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
    /// Top-level pipeline index of the writing command (when top-level).
    writer_pipeline: Option<usize>,
    /// Whether `set -e` / `errexit` was active when the writing command ran.
    writer_errexit: bool,
    /// Single truncating literal heredoc/here-string write gated by `&&` to the
    /// end of the list or active `set -e` so later uses cannot run the old
    /// bytes if the write fails (Sieve #25391/#25425, Wren #25393/#25423).
    replaces_existing: bool,
    /// Ungated single-writer truncating literal heredoc/here-string rewrite of
    /// an existing file (Vellum #25428/#25431, Sieve #25432, Wren #25433): when
    /// both versions fit uncut, show both with exact byte counts in the trusted
    /// header so either branch is 100% visible.
    pub(super) literal_replace_only: bool,
    /// Single-writer literal quoted-delimiter heredoc or here-string append
    /// (`cat >> F <<'EOF'` / `tee -a F <<'EOF'`, Vellum #25397/#25398): when
    /// the pre-append file is shown uncut, the judge sees both the existing
    /// bytes and the literal appended body.
    pub(super) literal_append_only: bool,
    /// Single-writer content-determined source (`cp`/`mv`/`cat >`/literal
    /// self-contained `sed >`): `(resolved_src_path, spelled_src, is_exact_copy)`.
    pub(super) derived_source: Option<(PathBuf, String, bool)>,
    /// True when this relative target was resolved through a gated literal-scope
    /// `cd "$VAR"` (`proved_scope_cd`), so `collect` verifies all later uses run
    /// in the same directory before keeping `content` or `derived_source`.
    pub(super) from_proved_scope_cd: bool,
    /// The writer's own target words and body, where the name may appear.
    own: Vec<(usize, usize)>,
}

/// What the guard shows for a write target not on disk (or replaced in place by
/// a single gated literal heredoc/here-string write); `None` for any other
/// file already on disk, which is read as it is (with [`on_disk_note`]).
pub(super) fn shown(file: &WrittenFile, exists: bool) -> Option<String> {
    if exists {
        return file
            .replaces_existing
            .then_some(file.content.as_deref())
            .flatten()
            .map(|body| format!("{WRITTEN_FROM_COMMAND}\n{body}"));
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

/// An uncut file on disk combined with the single literal body appended to it.
pub(super) fn appended_on_disk_note(combined: String) -> String {
    format!("{WRITTEN_APPENDED_ON_DISK}\n{combined}")
}

/// Format an ungated single-writer literal heredoc/here-string rewrite of an
/// existing file showing BOTH versions uncut (Vellum #25428/#25431, Sieve
/// #25432, Wren #25433). Exact byte counts live in the trusted header and each
/// divider so forged divider lines inside `old_text` cannot shift the boundary,
/// and a newline is forced before the second divider when `old_text` has no
/// final newline.
pub(super) fn replaced_on_disk_note(old_text: &str, new_text: &str) -> String {
    let old_len = old_text.len();
    let new_len = new_text.len();
    let old_sep = if old_text.is_empty() || old_text.ends_with('\n') {
        ""
    } else {
        "\n"
    };
    let new_sep = if new_text.is_empty() || new_text.ends_with('\n') {
        ""
    } else {
        "\n"
    };
    format!(
        "{WRITTEN_REPLACED_ON_DISK_PREFIX} {old_len} bytes, new body if write succeeds: {new_len} bytes)]\n\
         # --- on disk before write: {old_len} bytes ---\n\
         {old_text}{old_sep}\
         # --- new body written by this command: {new_len} bytes ---\n\
         {new_text}{new_sep}\
         # --- end of new body ---"
    )
}

/// Whether `shown` begins with a trusted ModelWarden written label `prefix`
/// (optionally preceded by `CD_LABEL_PREFIX` lines, never preceded by
/// `FILE_TEXT_MARKER` so spoofed file text always returns `false`).
pub(crate) fn has_trusted_written_prefix(shown: &str, prefix: &str) -> bool {
    let mut rest = shown;
    loop {
        if rest.starts_with(FILE_TEXT_MARKER) {
            return false;
        }
        if rest.starts_with(CD_LABEL_PREFIX) {
            let Some((_, after)) = rest.split_once('\n') else {
                return false;
            };
            rest = after;
            continue;
        }
        return rest.starts_with(prefix);
    }
}

/// Split a trusted [`replaced_on_disk_note`] snippet back into `(old_text,
/// new_text)` using the exact byte counts in the trusted header (Vellum
/// #25431, Sieve #25432, Wren #25433). Returns `None` for any other snippet or
/// for file text prefixed with [`FILE_TEXT_MARKER`].
pub(crate) fn split_replaced_on_disk(shown: &str) -> Option<(&str, &str)> {
    let mut rest = shown;
    loop {
        if rest.starts_with(FILE_TEXT_MARKER) {
            return None;
        }
        if rest.starts_with(CD_LABEL_PREFIX) {
            let (_, after) = rest.split_once('\n')?;
            rest = after;
            continue;
        }
        break;
    }
    let after_prefix = rest.strip_prefix(WRITTEN_REPLACED_ON_DISK_PREFIX)?;
    let (header_tail, body) = after_prefix.split_once('\n')?;
    let header_tail = header_tail.strip_prefix(' ')?;
    let (old_len_str, header_tail) =
        header_tail.split_once(" bytes, new body if write succeeds: ")?;
    let new_len_str = header_tail.strip_suffix(" bytes)]")?;
    let old_len: usize = old_len_str.parse().ok()?;
    let new_len: usize = new_len_str.parse().ok()?;
    let old_div = format!("# --- on disk before write: {old_len} bytes ---\n");
    let after_old_div = body.strip_prefix(&old_div)?;
    let old_text = after_old_div.get(..old_len)?;
    let after_old = &after_old_div[old_len..];
    let after_old_sep = if old_text.is_empty() || old_text.ends_with('\n') {
        after_old
    } else {
        after_old.strip_prefix('\n')?
    };
    let new_div = format!("# --- new body written by this command: {new_len} bytes ---\n");
    let after_new_div = after_old_sep.strip_prefix(&new_div)?;
    let new_text = after_new_div.get(..new_len)?;
    let after_new = &after_new_div[new_len..];
    let after_new_sep = if new_text.is_empty() || new_text.ends_with('\n') {
        after_new
    } else {
        after_new.strip_prefix('\n')?
    };
    let tail = after_new_sep.strip_prefix("# --- end of new body ---")?;
    if !tail.is_empty() && !tail.starts_with('\n') {
        return None;
    }
    Some((old_text, new_text))
}

/// Strip one trusted [`WRITTEN_FROM_COMMAND`] header line (after any `cd`
/// label lines, and never when [`FILE_TEXT_MARKER`] marks spoofed on-disk file
/// text) so nested script discovery parses the command's raw heredoc body
/// without losing any literal [`FILE_TEXT_MARKER`] inside that body.
fn split_written_from_command(shown: &str) -> Option<&str> {
    let mut rest = shown;
    loop {
        if rest.starts_with(FILE_TEXT_MARKER) {
            return None;
        }
        if rest.starts_with(CD_LABEL_PREFIX) {
            let (_, after) = rest.split_once('\n')?;
            rest = after;
            continue;
        }
        break;
    }
    rest.strip_prefix(WRITTEN_FROM_COMMAND)?.strip_prefix('\n')
}

/// Each independent script body to parse during nested discovery (Vellum
/// #25431): for [`replaced_on_disk_note`] returns `[old, new]` separately so
/// an unclosed quote, heredoc, or trailing backslash in the old file can never
/// swallow the divider or hide child scripts in the new body; for
/// [`WRITTEN_FROM_COMMAND`] strips the single trusted header; for every other
/// snippet returns `[file_text(shown)]`.
pub(super) fn file_texts(shown: &str) -> Vec<&str> {
    if let Some((old_text, new_text)) = split_replaced_on_disk(shown) {
        vec![old_text, new_text]
    } else if let Some(cmd_body) = split_written_from_command(shown) {
        vec![cmd_body]
    } else {
        vec![file_text(shown)]
    }
}

/// An executed script on disk that runs after an earlier non-content-safe
/// command (`writer`), with a warning that the file may change before it runs.
pub(super) fn stale_content_note(writer: &str, content: String) -> String {
    format!(
        "{STALE_CONTENT_PREFIX} `{writer}` ran: shown as it is on disk now; an earlier step in this command may change or replace this file before it runs]\n{content}"
    )
}

/// Every fixed text the judge could take as ModelWarden's: the labels put in
/// front of, or in place of, file text, the notice marker, the text shown for
/// a file that could not be read, and the file-text marker itself. Real file
/// text from a local read that starts like any of them is marked (Sieve
/// #13040, Atlas #13250, Wren #13254/#13266/#14031); a later fixed label is
/// added here. A remote wrapper's reads do not pass through this module.
pub(crate) const LABEL_PREFIXES: &[&str] = &[
    WRITTEN_LABEL_PREFIX,
    STALE_CONTENT_PREFIX,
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

/// The text nested-script discovery parses: the file's text alone (Wren
/// #14031 (1), #14060). ModelWarden's own leading lines (the on-disk note, a
/// `cd` label) and the one [`FILE_TEXT_MARKER`] that [`mark_file_text`] may
/// have put in front are for the judge; a parser that read them would take
/// `[file` for the first command, miss a shebang, or read a label's
/// apostrophe as an opening quote.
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
            || rest.starts_with(STALE_CONTENT_PREFIX)
            || rest
                .strip_prefix(WRITTEN_ON_DISK)
                .is_some_and(|after| after.starts_with('\n'))
            || rest
                .strip_prefix(WRITTEN_APPENDED_ON_DISK)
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
    /// The guard's path boundary (Quill #22963): a destination it refuses is
    /// never probed here.
    pub(super) refused: &'b dyn Fn(&Path) -> bool,
    /// Set when the command writes somewhere this walk cannot name: a target
    /// through `..` or an unresolved variable, a folder destination, a
    /// refused one, or a text that parses with a gap. A pin's endorsement is
    /// then withheld (Sieve P1): the write may be the pinned file.
    pub(super) unnamed: std::cell::Cell<bool>,
}

/// The program word when `text` is exactly one simple command (Vellum, P1's
/// last round): one pipeline of one command, no list or pipe operator, no
/// trailing `;` or `&`, no negation, no assignment, no redirection, no
/// command or process substitution in any word, and a literal program word.
/// Only then can a pin's match be the owner's known program running alone.
pub(super) fn sole_program(text: &str) -> Option<String> {
    let parsed = parse_tolerant(text, &mut Budget::for_input(text.len()));
    if parsed.budget_exhausted || !parsed.gaps.is_empty() {
        return None;
    }
    let list = &parsed.list;
    let [pipeline] = list.pipelines.as_slice() else {
        return None;
    };
    if !list.operators.is_empty() || list.trailing_operator.is_some() || pipeline.negated {
        return None;
    }
    let [FactsCommand::Simple(simple)] = pipeline.commands.as_slice() else {
        return None;
    };
    let program = simple.program.as_ref()?;
    let plain = simple.assignments.is_empty()
        && simple.redirections.is_empty()
        && program.literal
        && std::iter::once(program)
            .chain(&simple.args)
            .all(|word| word.expansions.is_empty());
    plain.then(|| program.value.clone())
}

/// The `cp`/`mv` flags that never move the destination, each standalone.
const PLAIN_COPY_FLAGS: &[&str] = &["-f", "-i", "-n", "-p", "-r", "-R", "-v"];

/// One top-level simple command's context.
struct Walk<'a, 'b> {
    text: &'a str,
    facts: &'a CommandFacts,
    bases: &'a Bases<'b>,
    /// Top-level command list for checking gating between a heredoc write and
    /// an in-place literal patcher (`None` inside compounds).
    list: Option<&'a FactsList>,
    /// Recorded uses seen before the current pipeline (empty inside compounds).
    uses: &'a [MentionUse],
    /// The folder a relative target resolves against: from the command's
    /// `CdBase` (§0a step 9), else the cwd while no `cd`-like or compound
    /// command came before. None when it isn't known for sure.
    folder: Option<PathBuf>,
    /// The write runs in order and unconditionally (Coordinator #13051 (1)).
    ordered: bool,
    /// Top-level pipeline index of this command (when unnegated single-command).
    pipeline_index: Option<usize>,
    /// Whether `set -e` / `errexit` is active at this command.
    errexit: bool,
    /// True when `folder` came from a gated literal-scope `cd "$VAR"` rather
    /// than `CdBase::Start` / `CdBase::Proved`.
    from_proved_scope_cd: bool,
}

/// One recorded read/run mention of a written file: `(byte_span, raw_word,
/// resolved_basename, top_level_pipeline_index)`.
type MentionUse = ((usize, usize), String, Option<String>, usize);

/// The files `text` writes: its top-level simple commands' output
/// redirections, `tee` operands, `cp`/`mv` destinations and the files
/// `sed -i` edits in place. Nothing when the text parses with a gap or
/// exhausts the budget.
pub(super) fn collect(text: &str, facts: &CommandFacts, bases: &Bases<'_>) -> Vec<WrittenFile> {
    let parsed = parse_tolerant(text, &mut Budget::for_input(text.len()));
    if parsed.budget_exhausted || !parsed.gaps.is_empty() {
        bases.unnamed.set(true);
        return Vec::new();
    }
    let list = &parsed.list;
    let mut written = Vec::new();
    let mut uses: Vec<MentionUse> = Vec::new();
    let mut use_folders: Vec<Option<PathBuf>> = Vec::new();
    let mut var_bindings: Vec<VarBinding> = Vec::new();
    let mut prior = PriorUses::default();
    let mut post_cleanup: Vec<((usize, usize), usize)> = Vec::new();
    let mut word_mentions: Vec<WordMention> = Vec::new();
    record_list_word_mentions(text, facts, list, false, &mut word_mentions);
    let mut cwd_settled = true;
    let mut errexit = false;
    let mut proved_scope_cd: Option<PathBuf> = None;
    // D-10 repair, review F1: under the plain-form condition nothing the
    // walker reads can move the folder except `cd`s to the start, so a
    // command with no program word (`cd START; > x.txt`) resolves its
    // targets in the starting folder too, as its plain form does.
    let stays = bases
        .root
        .is_some_and(|root| super::cd_base::stays_in_start(facts.only_cd_targets.as_deref(), root));
    for (index, pipeline) in list.pipelines.iter().enumerate() {
        prior.record(text, facts, pipeline);
        let ordered = pipeline.commands.len() == 1 && in_order(list, index);
        let pipeline_index = (ordered && !pipeline.negated).then_some(index);
        for command in &pipeline.commands {
            let FactsCommand::Simple(simple) = command else {
                // Round 3 (Wren #15747 (2), Vellum #15749): a write inside a
                // subshell, a brace group, an `if`, a loop, a `case` or a
                // function may run, or run again, so it reaches the "written
                // by this command too" note, never with a body.
                if let FactsCommand::Compound(compound) = command {
                    let settled = stays || cwd_settled && !moves_folder(compound);
                    collect_compound(text, facts, bases, compound, settled, &mut written);
                    if moves_folder(compound) {
                        proved_scope_cd = None;
                    }
                    if compound_may_change_errexit(compound) {
                        errexit = false;
                    }
                } else {
                    proved_scope_cd = None;
                    errexit = false;
                }
                cwd_settled = false;
                continue;
            };
            let (folder, from_proved_scope_cd) = match folder_of(facts, simple, bases.root) {
                Some(Some(dir)) => (Some(dir), false),
                Some(None) => match (!stays).then_some(proved_scope_cd.as_ref()).flatten() {
                    Some(dir) => (Some(dir.clone()), true),
                    None => (None, false),
                },
                None => {
                    if cwd_settled || stays {
                        (bases.root.map(Path::to_path_buf), false)
                    } else if let Some(dir) = proved_scope_cd.as_ref() {
                        (Some(dir.clone()), true)
                    } else {
                        (None, false)
                    }
                }
            };
            let walk_folder = folder.clone();
            let walk = Walk {
                text,
                facts,
                bases,
                list: Some(list),
                uses: &uses,
                folder,
                ordered,
                pipeline_index,
                errexit,
                from_proved_scope_cd,
            };
            if pipeline_index.is_some()
                && let Some((target, selection)) = inline_selection(simple)
                && let Some(path) = resolve_named(&walk, target).map(|p| p.0)
                && let Some(file) = written.iter_mut().find(|f| f.path == path)
                && fold_inline_selection(file, target, selection, list, index, errexit)
            {
                // This edit is already part of the one proven writer.
            } else {
                collect_simple(&walk, simple, &mut written);
            }
            record_uses(text, facts, simple, index, &mut uses);
            use_folders.resize(uses.len(), walk_folder);
            record_var_bindings(simple, &mut var_bindings);
            if pipeline.commands.len() == 1 && !pipeline.negated {
                record_post_cleanup(simple, index, &mut post_cleanup);
            }
            if ordered && !pipeline.negated {
                update_errexit(simple, &mut errexit);
            } else if simple_may_change_errexit(simple) {
                errexit = false;
            }
            if changes_folder(simple) {
                cwd_settled = false;
                proved_scope_cd = resolve_proved_scope_cd(
                    text, facts, list, index, pipeline, simple, ordered, errexit,
                );
            }
        }
    }
    for file in &mut written {
        if file.from_proved_scope_cd {
            let writer_idx = file.writer_pipeline.unwrap_or(usize::MAX);
            let file_base = file.path.file_name().and_then(|n| n.to_str());
            let mut saw_later_use = false;
            let mut all_same_folder = true;
            for (u_idx, (span, raw, resolved_name, p_idx)) in uses.iter().enumerate() {
                if *p_idx <= writer_idx || span.0 <= file.writer_start {
                    continue;
                }
                let matches_file = file_base
                    .is_some_and(|name| use_matches_name(raw, resolved_name.as_deref(), name));
                if !matches_file {
                    continue;
                }
                saw_later_use = true;
                let explicit_abs_match =
                    mw_core::heuristic::resolve_literal_scope_path(text, facts, raw, span.0)
                        .is_some_and(|p| normal(Path::new(&p)) == file.path);
                let folder_match = use_folders
                    .get(u_idx)
                    .and_then(|f| f.as_deref())
                    .is_some_and(|dir| Some(dir) == file.path.parent());
                if !explicit_abs_match && !folder_match {
                    all_same_folder = false;
                    break;
                }
            }
            if !saw_later_use || !all_same_folder {
                file.content = None;
                file.derived_source = None;
                file.replaces_existing = false;
                file.literal_replace_only = false;
                file.literal_append_only = false;
                file.from_proved_scope_cd = false;
            }
        }
    }
    for file in &mut written {
        if file.content.is_some()
            && (!mentioned_only_as_uses(
                text,
                file,
                &uses,
                &var_bindings,
                prior.before(list, file, &uses),
                &post_cleanup,
                &word_mentions,
            ) || !last_later_use_pipeline(file, &uses)
                .is_none_or(|lu| runner_pipeline_stages_safe(list, lu, file, &uses)))
        {
            file.content = None;
            file.replaces_existing = false;
            file.literal_replace_only = false;
            file.literal_append_only = false;
        }
        if file.replaces_existing && !existing_replace_is_gated(list, file, &uses) {
            file.replaces_existing = false;
        }
        if file.literal_replace_only
            && (file.replaces_existing || last_later_use_pipeline(file, &uses).is_none())
        {
            file.literal_replace_only = false;
        }
        if file.literal_append_only && last_later_use_pipeline(file, &uses).is_none() {
            file.literal_append_only = false;
        }
    }
    let unnamed = bases.unnamed.get();
    let written_paths: Vec<PathBuf> = written.iter().map(|f| f.path.clone()).collect();
    for file in &mut written {
        let keep_derived = if let Some((ref src_path, _, _)) = file.derived_source {
            let dst_base = file.path.file_name().and_then(|n| n.to_str());
            let src_base = src_path.file_name().and_then(|n| n.to_str());
            let src_written = written_paths.iter().any(|p| p == src_path);
            let matching_runs: Vec<_> = facts
                .unplaced_runs()
                .iter()
                .filter(|run| {
                    run.cause == mw_core::command_facts::UnplacedRunCause::PriorWriter
                        && Path::new(&run.path).file_name().and_then(|n| n.to_str()) == dst_base
                })
                .collect();
            let facts_agree = !matching_runs.is_empty()
                && matching_runs.iter().all(|run| {
                    run.prior_writer
                        .as_ref()
                        .and_then(|d| d.writer_source.as_deref())
                        .and_then(|w| Path::new(w).file_name())
                        .and_then(|n| n.to_str())
                        == src_base
                });
            !unnamed
                && !src_written
                && src_path != &file.path
                && existing_replace_is_gated(list, file, &uses)
                && mentioned_only_as_uses(
                    text,
                    file,
                    &uses,
                    &var_bindings,
                    prior.before(list, file, &uses),
                    &post_cleanup,
                    &word_mentions,
                )
                && facts_agree
        } else {
            false
        };
        if !keep_derived {
            file.derived_source = None;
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
            && matches!(
                execution.context.as_slice(),
                [mw_core::command_facts::ExecContext::TopLevel]
                    | [
                        mw_core::command_facts::ExecContext::TopLevel,
                        mw_core::command_facts::ExecContext::PipelineStage
                    ]
            )
    })?;
    Some(match &execution.cd_base {
        mw_core::command_facts::CdBase::Start => root.map(Path::to_path_buf),
        mw_core::command_facts::CdBase::Proved(dir) => root.map(|root| normal(&root.join(dir))),
        // D-10 repair (Wren #14665): when every `cd` names the starting
        // folder and nothing else can move it, the command is read as its
        // plain form (`cd_base::stays_in_start`), so its relative targets
        // are the starting folder's too, and a name it writes and then reads
        // keeps the "written by this command too" note it has without the
        // `cd`. Otherwise an assumed or unknown folder skips the target.
        // Round 2 (Vellum #15034): when a read of this command resolves in an
        // assumed folder existence-free (`AssumedAfterChanges`, only once the
        // folder can be entered now, so its `cd` succeeds), a name an earlier
        // part writes there is that folder's too, as after `cd X &&`; so the
        // read keeps the "written by this command" note and content.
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

/// Round 2: some execution of the command runs in an assumed folder after a
/// part that may change files (see [`folder_of`]).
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

/// A spelling with a `..` component, which the kernel resolves after
/// following any link before it (Wren #13312 (B)).
pub(super) fn through_dot_dot(path: &Path) -> bool {
    path.components()
        .any(|component| component == std::path::Component::ParentDir)
}

fn base_name(word: &FactsWord) -> Option<&str> {
    word.literal
        .then(|| Path::new(&word.value).file_name()?.to_str())
        .flatten()
}

/// Round 3 (Wren #15747 (2)): the files a compound writes, for the note only
/// (no body is kept, `ordered` is false): its simple commands at any depth,
/// and its own output redirections and those of the compounds in it. A
/// relative target resolves in the starting folder only while nothing
/// before the compound or in it can move the folder (`settled`), since a
/// loop's later rounds start where its body left off.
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
        list: None,
        uses: &[],
        folder: settled.then(|| bases.root.map(Path::to_path_buf)).flatten(),
        ordered: false,
        pipeline_index: None,
        errexit: false,
        from_proved_scope_cd: false,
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
                None,
                false,
                false,
                false,
                false,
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

fn simple_may_change_errexit(simple: &FactsSimple) -> bool {
    simple.program.as_ref().is_some_and(|program| {
        if !program.literal {
            return !(program.expansions.is_empty() && matches!(program.raw.as_str(), "[" | "[["));
        }
        matches!(
            base_name(program),
            Some("set" | "builtin" | "command" | "eval" | "source" | ".")
        )
    })
}

fn compound_may_change_errexit(compound: &FactsCompound) -> bool {
    compound
        .bodies
        .iter()
        .flat_map(|body| &body.pipelines)
        .flat_map(|pipeline| &pipeline.commands)
        .any(|command| match command {
            FactsCommand::Simple(simple) => simple_may_change_errexit(simple),
            FactsCommand::Compound(inner) => compound_may_change_errexit(inner),
        })
}

fn command_has_shell_mutator(command: &FactsCommand) -> bool {
    match command {
        FactsCommand::Simple(simple) => simple.program.as_ref().is_some_and(|program| {
            if !program.literal {
                if program.expansions.is_empty() && program.raw == "[" {
                    return false;
                }
                if program.expansions.is_empty()
                    && program.raw == "[["
                    && is_benign_pre_check_simple(simple)
                {
                    return false;
                }
                return true;
            }
            let name = if word_is(program, "builtin") || word_is(program, "command") {
                simple.args.first().and_then(base_name)
            } else {
                base_name(program)
            };
            matches!(name, Some("eval" | "source" | "." | "alias"))
        }),
        FactsCommand::Compound(compound) => compound
            .bodies
            .iter()
            .flat_map(|body| &body.pipelines)
            .flat_map(|pipeline| &pipeline.commands)
            .any(command_has_shell_mutator),
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_proved_scope_cd(
    text: &str,
    facts: &CommandFacts,
    list: &FactsList,
    index: usize,
    pipeline: &FactsPipeline,
    simple: &FactsSimple,
    ordered: bool,
    errexit: bool,
) -> Option<PathBuf> {
    if !ordered || pipeline.negated {
        return None;
    }
    let gated = errexit || list.operators.get(index) == Some(&FactsListOp::And);
    if !gated {
        return None;
    }
    if !simple.program.as_ref().is_some_and(|p| word_is(p, "cd"))
        || !simple.assignments.is_empty()
        || !simple.redirections.is_empty()
    {
        return None;
    }
    let dir_word = match simple.args.as_slice() {
        [arg] if !(arg.raw.starts_with('-') || arg.literal && arg.value.starts_with('-')) => arg,
        [flag, arg] if word_is(flag, "--") => arg,
        _ => return None,
    };
    let resolved = mw_core::heuristic::resolve_literal_scope_path(
        text,
        facts,
        &dir_word.raw,
        dir_word.span.start,
    )?;
    let path = Path::new(&resolved);
    if !path.is_absolute() || through_dot_dot(path) || resolved.contains(['*', '?', '[', '\0']) {
        return None;
    }
    Some(normal(path))
}

fn changes_folder(simple: &FactsSimple) -> bool {
    let Some(program) = simple.program.as_ref() else {
        return false;
    };
    if !program.literal
        && program.expansions.is_empty()
        && matches!(program.raw.as_str(), "[" | "[[")
    {
        return false;
    }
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

fn resolve_word_basename(text: &str, facts: &CommandFacts, word: &FactsWord) -> Option<String> {
    if word.literal || !word.expansions.is_empty() {
        return None;
    }
    mw_core::heuristic::resolve_literal_scope_path(text, facts, &word.raw, word.span.start)
        .or_else(|| {
            mw_core::heuristic::resolve_literal_scope_relative_path(
                text,
                facts,
                &word.raw,
                word.span.start,
            )
        })
        .and_then(|path| {
            Path::new(&path)
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_string)
        })
}

/// The words through which a later mention of a written file only reads or
/// runs it: the program word itself, the operands of [`USERS`], and input
/// redirections. Each with its text and top-level pipeline index, for the name
/// and gating checks. A word that substitutes a command (`$(…)`, backticks,
/// `<(…)`) runs it before anything reads or runs the word, so it is never a
/// use, wherever it stands (Neon `bf1765bf`, round 2).
fn record_uses(
    text: &str,
    facts: &CommandFacts,
    simple: &FactsSimple,
    pipeline_index: usize,
    uses: &mut Vec<MentionUse>,
) {
    let mut add = |word: &FactsWord| {
        if word.expansions.is_empty() {
            let resolved_name = resolve_word_basename(text, facts, word);
            uses.push((
                (word.span.start, word.span.end),
                word.raw.clone(),
                resolved_name,
                pipeline_index,
            ));
        }
    };
    if let Some(program) = simple.program.as_ref() {
        add(program);
        let user = match base_name(program) {
            Some(name)
                if USERS.contains(&name) || mw_core::command_facts::is_python_interpreter(name) =>
            {
                Some((name, simple.args.as_slice()))
            }
            _ => user_through_plain_wrappers(facts, program, &simple.args),
        };
        if let Some((name, args)) = user {
            used_operands(name, args, |word| names_one_known_word(text, facts, word))
                .iter()
                .for_each(&mut add);
        }
    }
    simple
        .redirections
        .iter()
        .filter(|redirection| redirection.kind == RedirectionKind::Input)
        .for_each(|redirection| add(&redirection.target));
}

struct VarBinding {
    span: (usize, usize),
    var_name: String,
    value: String,
}

struct WordMention {
    span: (usize, usize),
    raw: String,
    resolved_name: Option<String>,
    in_compound: bool,
}

fn record_word_mention(
    text: &str,
    facts: &CommandFacts,
    word: &FactsWord,
    in_compound: bool,
    mentions: &mut Vec<WordMention>,
) {
    if !word.literal || word.raw.contains('$') || !word.expansions.is_empty() {
        mentions.push(WordMention {
            span: (word.span.start, word.span.end),
            raw: word.raw.clone(),
            resolved_name: resolve_word_basename(text, facts, word),
            in_compound,
        });
    }
    for expansion in &word.expansions {
        record_list_word_mentions(text, facts, &expansion.body, true, mentions);
    }
}

fn record_list_word_mentions(
    text: &str,
    facts: &CommandFacts,
    list: &FactsList,
    in_compound: bool,
    mentions: &mut Vec<WordMention>,
) {
    for pipeline in &list.pipelines {
        for command in &pipeline.commands {
            match command {
                FactsCommand::Simple(simple) => {
                    for assignment in &simple.assignments {
                        record_word_mention(text, facts, &assignment.value, in_compound, mentions);
                    }
                    if let Some(program) = simple.program.as_ref() {
                        record_word_mention(text, facts, program, in_compound, mentions);
                    }
                    for arg in &simple.args {
                        record_word_mention(text, facts, arg, in_compound, mentions);
                    }
                    for redirection in &simple.redirections {
                        record_word_mention(
                            text,
                            facts,
                            &redirection.target,
                            in_compound,
                            mentions,
                        );
                    }
                }
                FactsCommand::Compound(compound) => {
                    for assignment in &compound.assignments {
                        record_word_mention(text, facts, &assignment.value, true, mentions);
                    }
                    for word in &compound.words {
                        record_word_mention(text, facts, word, true, mentions);
                    }
                    for redirection in &compound.redirections {
                        record_word_mention(text, facts, &redirection.target, true, mentions);
                    }
                    for body in &compound.bodies {
                        record_list_word_mentions(text, facts, body, true, mentions);
                    }
                }
            }
        }
    }
}

/// Whether raw shell text `raw` references shell variable `$var_name` or
/// `${var_name...}` on an identifier boundary.
fn raw_references_var(raw: &str, var_name: &str) -> bool {
    if var_name.is_empty() {
        return false;
    }
    let bytes = raw.as_bytes();
    let mut pos = 0;
    while let Some(offset) = raw[pos..].find('$') {
        let after_dollar = pos + offset + 1;
        if let Some(rest) = raw.get(after_dollar..) {
            let candidate = rest.strip_prefix('{').unwrap_or(rest);
            if let Some(tail) = candidate.strip_prefix(var_name) {
                let boundary_ok = tail
                    .as_bytes()
                    .first()
                    .is_none_or(|b| !(b.is_ascii_alphanumeric() || *b == b'_'));
                if boundary_ok {
                    return true;
                }
            }
        }
        pos = after_dollar;
        if pos >= bytes.len() {
            break;
        }
    }
    false
}

/// Record pure literal shell variable assignment spans (`SCRIPT=script.py`,
/// `export SCRIPT=/tmp/script.py`) so naming a script in a variable binding
/// before its heredoc write does not wipe `file.content`. Every `$VAR`
/// mention of those bound variables is still audited in `mentioned_only_as_uses`.
fn record_var_bindings(simple: &FactsSimple, bindings: &mut Vec<VarBinding>) {
    if !simple.redirections.is_empty() {
        return;
    }
    if simple.program.is_none() {
        for assignment in &simple.assignments {
            if !assignment.array
                && assignment.value.literal
                && assignment.value.expansions.is_empty()
            {
                bindings.push(VarBinding {
                    span: (assignment.value.span.start, assignment.value.span.end),
                    var_name: assignment.name.clone(),
                    value: assignment.value.value.clone(),
                });
            }
        }
        return;
    }
    let Some(program) = simple.program.as_ref() else {
        return;
    };
    if simple.assignments.is_empty()
        && program.literal
        && matches!(
            program.value.as_str(),
            "export" | "local" | "readonly" | "declare" | "typeset"
        )
    {
        for arg in &simple.args {
            if arg.literal
                && arg.expansions.is_empty()
                && let Some((var_name, value)) = arg.value.split_once('=')
                && !var_name.is_empty()
                && var_name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                bindings.push(VarBinding {
                    span: (arg.span.start, arg.span.end),
                    var_name: var_name.to_string(),
                    value: value.to_string(),
                });
            }
        }
    }
}

/// Whether `redirection` cannot write a regular file on disk (only input,
/// fd copy, or `/dev/null`).
fn harmless_cleanup_redirection(redirection: &FactsRedirection) -> bool {
    let target = redirection.target.value.as_str();
    match redirection.kind {
        RedirectionKind::Input
        | RedirectionKind::DuplicateInput
        | RedirectionKind::Heredoc
        | RedirectionKind::Herestring => true,
        RedirectionKind::DuplicateOutput => {
            target == "-"
                || (!target.is_empty() && target.bytes().all(|byte| byte.is_ascii_digit()))
        }
        _ => redirection.target.literal && target == "/dev/null",
    }
}

/// Whether `simple` is a benign post-execution cleanup or status step
/// (`rm -f script.py`, `unlink script.py`, `echo done`, `printf ...` without
/// `-v`, `true`, `:`) with no command substitutions and no file writes.
fn is_benign_post_simple(simple: &FactsSimple) -> bool {
    if !simple.assignments.is_empty()
        || !simple.redirections.iter().all(harmless_cleanup_redirection)
    {
        return false;
    }
    let Some(program) = simple.program.as_ref() else {
        return false;
    };
    if !program.expansions.is_empty() {
        return false;
    }
    let name = if program.literal {
        base_name(program)
    } else if program.raw == "[" {
        Some("[")
    } else {
        None
    };
    let Some(name) = name else {
        return false;
    };
    let allowed = matches!(name, "rm" | "unlink" | "echo" | "printf" | "true" | ":");
    if !allowed {
        return false;
    }
    if name == "printf"
        && simple
            .args
            .iter()
            .any(|arg| !arg.literal || arg.value.starts_with("-v"))
    {
        return false;
    }
    simple.args.iter().all(|arg| arg.expansions.is_empty())
}

fn record_post_cleanup(
    simple: &FactsSimple,
    pipeline_index: usize,
    cleanup: &mut Vec<((usize, usize), usize)>,
) {
    if !is_benign_post_simple(simple) {
        return;
    }
    for arg in &simple.args {
        if arg.expansions.is_empty() {
            cleanup.push(((arg.span.start, arg.span.end), pipeline_index));
        }
    }
}

/// Whether `simple` is a pure pre-write existence/file-attribute check or
/// pre-write deletion (`test ! -e "$E/stage.py"`, `[ ! -e "$E/stage.py" ]`,
/// unary operator-free `[[ ! -e "$E/stage.py" ]]`, `rm -f "$E/stage.py"`,
/// `unlink "$E/stage.py"`) that never executes the file, writes bytes to
/// disk, or mutates shell variables.
fn is_benign_pre_check_simple(simple: &FactsSimple) -> bool {
    if !simple.assignments.is_empty()
        || !simple.redirections.iter().all(harmless_cleanup_redirection)
    {
        return false;
    }
    let Some(program) = simple.program.as_ref() else {
        return false;
    };
    if !program.expansions.is_empty() {
        return false;
    }
    if !simple.args.iter().all(|arg| arg.expansions.is_empty()) {
        return false;
    }
    let name = if program.literal {
        base_name(program)
    } else if matches!(program.raw.as_str(), "[" | "[[") {
        Some(program.raw.as_str())
    } else {
        None
    };
    let Some(name) = name else {
        return false;
    };
    match name {
        "test" | "[" | "rm" | "unlink" => true,
        "[[" => {
            let Some((close, rest)) = simple.args.split_last() else {
                return false;
            };
            close.expansions.is_empty()
                && close.raw == "]]"
                && !rest.is_empty()
                && rest.iter().all(|arg| {
                    if arg.literal {
                        matches!(
                            arg.value.as_str(),
                            "!" | "-e" | "-f" | "-d" | "-s" | "-r" | "-w" | "-x" | "-L" | "-h"
                        ) || !arg.raw.contains(['=', '['])
                    } else {
                        !arg.raw.contains(['=', '['])
                    }
                })
        }
        _ => false,
    }
}

/// A mention has a position and a role. A read of the previous version
/// cannot invalidate a *later* successful replacement. It cannot certify
/// appends, copies from a file, or any use after that replacement.
#[derive(Default)]
struct PriorUses {
    checks: Vec<(usize, usize)>,
    inputs: Vec<(usize, usize)>,
}

/// Operand spans are useful only if we can account for the whole pipeline.
/// File *inputs* can refer to an older version. A program, a copy target,
/// an option value or an unrecognised stage never gets that credit.
fn prior_data_operands<'a>(
    text: &str,
    facts: &CommandFacts,
    simple: &'a FactsSimple,
    single: bool,
) -> Option<&'a [FactsWord]> {
    let program = simple
        .program
        .as_ref()
        .filter(|w| w.literal && w.expansions.is_empty())?;
    if !simple.assignments.is_empty() {
        return None;
    }
    let name = program
        .value
        .strip_prefix("/usr/bin/")
        .or_else(|| program.value.strip_prefix("/bin/"))
        .unwrap_or(&program.value);
    let operand = |word: &FactsWord| {
        word.expansions.is_empty()
            && if word.literal {
                !word.value.is_empty() && !word.value.starts_with('-')
            } else {
                names_one_known_word(text, facts, word)
            }
    };
    if !simple
        .redirections
        .iter()
        .all(|r| r.kind == RedirectionKind::Input && operand(&r.target))
    {
        return None;
    }

    // Only model ordinary readers. An option consumes zero or one literal
    // values. Treat count and format values as configuration, never paths.
    let mut args = simple.args.as_slice();
    match name {
        "cp" if single && simple.redirections.is_empty() => {}
        "wc" | "stat" | "head" | "tail" | "sha256sum" | "md5sum" | "cmp" | "cat" => {}
        _ => return None,
    }
    while let Some((flag, rest)) = args.split_first() {
        if !flag.literal || !flag.value.starts_with('-') {
            break;
        }
        args = rest;
        let option = flag.value.as_str();
        if option == "--" {
            break;
        }
        let (key, attached) = option
            .split_once('=')
            .map_or((option, None), |(key, value)| (key, Some(value)));
        let takes_count = match (name, key) {
            ("cp", _) if PLAIN_COPY_FLAGS.contains(&option) => continue,
            ("wc", "--bytes" | "--chars" | "--words" | "--lines" | "--max-line-length")
                if attached.is_none() =>
            {
                continue;
            }
            ("wc", _) if option.len() > 1 && option[1..].bytes().all(|c| b"cmlwL".contains(&c)) => {
                continue;
            }
            ("head" | "tail", "-n" | "-c" | "--lines" | "--bytes") => true,
            ("stat", "-c" | "--format" | "--printf") => false,
            _ => return None,
        };
        let value = match attached {
            Some(value) if key.starts_with("--") => value,
            Some(_) => return None,
            None => {
                let (word, rest) = args.split_first()?;
                if !word.literal || !word.expansions.is_empty() {
                    return None;
                }
                args = rest;
                word.value.as_str()
            }
        };
        if value.is_empty() || (takes_count && !value.bytes().all(|c| c.is_ascii_digit())) {
            return None;
        }
    }
    if !args.iter().all(operand) {
        return None;
    }
    if name == "cp" {
        // Copying is permitted here only as an independent step. Record its
        // source operands. The write collector still owns the destination.
        let (_, sources) = args.split_last()?;
        return (!sources.is_empty()).then_some(sources);
    }
    Some(args)
}

impl PriorUses {
    fn record(&mut self, text: &str, facts: &CommandFacts, pipeline: &FactsPipeline) {
        let span = |word: &FactsWord| (word.span.start, word.span.end);
        if let [FactsCommand::Simple(simple)] = pipeline.commands.as_slice()
            && is_benign_pre_check_simple(simple)
        {
            self.checks.extend(simple.args.iter().map(span));
            return;
        }
        if pipeline.negated
            || pipeline
                .operators
                .iter()
                .any(|op| !matches!(op, mw_core::command_facts::syntax::FactsPipeOp::Stdout))
        {
            return;
        }
        let start = self.inputs.len();
        for stage in &pipeline.commands {
            if let FactsCommand::Simple(simple) = stage
                && let Some(data) =
                    prior_data_operands(text, facts, simple, pipeline.commands.len() == 1)
            {
                self.inputs.extend(data.iter().map(span));
                self.inputs
                    .extend(simple.redirections.iter().map(|r| span(&r.target)));
            } else {
                // A consumer that executes stdin, writes output, or cannot
                // be classified invalidates every earlier stage in this pipe.
                self.inputs.truncate(start);
                return;
            }
        }
    }

    fn before<'a>(
        &'a self,
        list: &FactsList,
        file: &WrittenFile,
        uses: &[MentionUse],
    ) -> PriorVersion<'a> {
        // Only a proved full replacement establishes a new version. An
        // earlier input of a derived copy/append can still affect its bytes.
        let replaced = !self.inputs.is_empty()
            && file.replaces_existing
            && file.content.is_some()
            && file.derived_source.is_none()
            && existing_replace_is_gated(list, file, uses);
        PriorVersion {
            before: file.writer_start,
            checks: &self.checks,
            inputs: if replaced { &self.inputs } else { &[] },
        }
    }
}

/// One answer for literal occurrences, resolved variable mentions and
/// read/run records. An earlier execution is never an input-only span.
struct PriorVersion<'a> {
    before: usize,
    checks: &'a [(usize, usize)],
    inputs: &'a [(usize, usize)],
}

impl PriorVersion<'_> {
    fn covers(&self, start: usize, end: usize) -> bool {
        end <= self.before
            && self
                .checks
                .iter()
                .chain(self.inputs)
                .any(|&(from, to)| from <= start && end <= to)
    }
}

/// Wrappers that only start the command after them and name no file of their
/// own among its operands (Vellum #27275, event `6de8b74e`: `timeout 10
/// python3 x.py` after the heredoc that writes `x.py`; Bug 3a: plain `env`
/// without `-C`/`-S` or authority-mutating assignments).
const PLAIN_WRAPPERS: &[&str] = &["timeout", "nice", "nohup", "stdbuf", "ionice", "env"];

/// Standard system directories that `env PATH=...` may name without mutating
/// program lookup away from system binaries.
const SAFE_ENV_PATH_DIRS: &[&str] = &[
    "/bin",
    "/sbin",
    "/usr/bin",
    "/usr/sbin",
    "/usr/local/bin",
    "/usr/local/sbin",
];

/// Whether an `env` hop's own arguments are plain (literal, no expansions, no
/// `-C`/`--chdir`/`-S`/`--split-string`, and no program-authority variable
/// mutations like `PYTHONPATH`, `LD_PRELOAD`, `NODE_OPTIONS`, or untrusted `PATH`).
fn env_hop_is_plain(hop_args: &[&FactsWord]) -> bool {
    const AUTHORITY_VARS: &[&str] = &[
        "PATH",
        "BASH_ENV",
        "ENV",
        "ZDOTDIR",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "PYTHONPATH",
        "NODE_OPTIONS",
        "RUBYOPT",
        "PERL5OPT",
        "LUA_INIT",
        "SHELLOPTS",
        "BASHOPTS",
        "PS4",
        "LD_AUDIT",
        "GCONV_PATH",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "PYTHONHOME",
        "NODE_PATH",
        "PERL5LIB",
        "PERLLIB",
        "RUBYLIB",
        "LUA_PATH",
        "LUA_CPATH",
    ];
    hop_args.iter().all(|word| {
        if !word.literal || !word.expansions.is_empty() {
            return false;
        }
        let arg = word.value.as_str();
        if arg == "--chdir"
            || arg.starts_with("--chdir=")
            || arg == "--split-string"
            || arg.starts_with("--split-string=")
            || arg.starts_with("-S")
            || (arg.starts_with('-') && !arg.starts_with("--") && arg[1..].contains(['C', 'S']))
        {
            return false;
        }
        if let Some((name, value)) = arg.split_once('=') {
            if name == "PATH" {
                return !value.is_empty()
                    && value.split(':').all(|entry| {
                        let trimmed = entry.trim_end_matches('/');
                        SAFE_ENV_PATH_DIRS.contains(&trimmed)
                    });
            }
            if AUTHORITY_VARS.contains(&name) || name.starts_with("BASH_FUNC_") {
                return false;
            }
        }
        true
    })
}

/// Sieve #27202: the command starting at `program` runs one of [`USERS`]
/// through [`PLAIN_WRAPPERS`] only, by its facts: every execution found there
/// (its first hop's word, or its own program word when it has no hop, starts
/// at `program`) is a literal user or plain wrapper, every hop to it is a plain
/// wrapper, and exactly one of them is a user, whose words follow its own
/// program word in `args`. A wrapper never makes a writer a user (`timeout 10
/// sed -i … x.py`), and an execution found inside the user's own text (a
/// command string or a script it reads, Neon `bf1765bf`) makes it none.
/// Returns the user's name and its operands.
fn user_through_plain_wrappers<'a>(
    facts: &'a CommandFacts,
    program: &FactsWord,
    args: &'a [FactsWord],
) -> Option<(&'a str, &'a [FactsWord])> {
    let start = program.span.start;
    let all_words: Vec<&FactsWord> = std::iter::once(program).chain(args.iter()).collect();
    let mut user = None;
    for execution in facts
        .executions
        .iter()
        .filter(|execution| match execution.via.first() {
            Some(hop) => hop.span.is_some_and(|span| span.start == start),
            None => execution.root_span.is_some_and(|span| span.start == start),
        })
    {
        let name = execution.program.normalized.as_str();
        if execution.root_span.is_none()
            || !execution.program.literal
            || !execution
                .via
                .iter()
                .all(|hop| PLAIN_WRAPPERS.contains(&hop.wrapper.as_str()))
        {
            return None;
        }
        // Verify every `env` hop in `via` carries no `-C`/`-S` or authority mutators.
        for (hop_idx, hop) in execution.via.iter().enumerate() {
            if hop.wrapper != "env" {
                continue;
            }
            let hop_span = hop.span?;
            let from = all_words.iter().position(|w| w.span == hop_span)?;
            let next_span = execution
                .via
                .get(hop_idx + 1)
                .and_then(|next| next.span)
                .or(execution.program.span)?;
            let to = all_words.iter().position(|w| w.span == next_span)?;
            if to <= from || !env_hop_is_plain(&all_words[from + 1..to]) {
                return None;
            }
        }
        let is_user = USERS.contains(&name) || mw_core::command_facts::is_python_interpreter(name);
        if is_user {
            let span = execution.program.span?;
            let at = args.iter().position(|word| word.span == span)?;
            if user.replace((name, &args[at + 1..])).is_some() {
                return None;
            }
        } else if !PLAIN_WRAPPERS.contains(&name) {
            return None;
        }
    }
    user
}

/// The operands through which `name` only reads or runs a file: every operand
/// of a reader, and a runner's script operand alone ([`RUNNERS`]), when the
/// options before it are all [`runner_option`]s. A word spelled through an
/// expansion is the script, before `--` or after it, only when it
/// [`names_one_known_word`]; otherwise it may be `-c`, or split into a script
/// and its arguments, and the runner uses no operand. A runner fed its script
/// on stdin (`-`) uses none either.
fn used_operands<'w>(
    name: &str,
    args: &'w [FactsWord],
    known_word: impl Fn(&FactsWord) -> bool,
) -> &'w [FactsWord] {
    if !RUNNERS.contains(&name) && !mw_core::command_facts::is_python_interpreter(name) {
        return args;
    }
    let shell = !matches!(name, "python" | "python3" | "node" | "ruby")
        && !mw_core::command_facts::is_python_interpreter(name);
    let mut index = 0;
    while let Some(word) = args.get(index) {
        if !word.literal {
            if known_word(word) {
                break;
            }
            return &[];
        }
        let value = word.value.as_str();
        if value == "--" {
            index += 1;
            break;
        }
        let option =
            value.len() > 1 && (value.starts_with('-') || (shell && value.starts_with('+')));
        if !option {
            break;
        }
        match runner_option(name, value, args.get(index + 1)) {
            Some(taken) => index += taken,
            None => return &[],
        }
    }
    match args.get(index) {
        Some(script) if script.value != "-" && (script.literal || known_word(script)) => {
            std::slice::from_ref(script)
        }
        _ => &[],
    }
}

/// Whether a runner's script operand spelled through an expansion is one word
/// the text fixes (Neon `bf1765bf`, rounds 1 and 2): it substitutes no command,
/// and it is `~/…` with nothing else expanding, or `$NAME/…` (quoted or not)
/// whose variable this shell sets to an absolute path in the text, with no
/// space or glob in it (F5's literal scope, as the walk resolves a target). Any
/// other expansion may be `-c`, or split into a script and its arguments
/// (`OPT='helper.py .'`).
fn names_one_known_word(text: &str, facts: &CommandFacts, word: &FactsWord) -> bool {
    word.expansions.is_empty()
        && (word.home_tilde
            || mw_core::heuristic::resolve_literal_scope_path(
                text,
                facts,
                &word.raw,
                word.span.start,
            )
            .or_else(|| {
                mw_core::heuristic::resolve_literal_scope_relative_path(
                    text,
                    facts,
                    &word.raw,
                    word.span.start,
                )
            })
            .is_some_and(|path| {
                !path.contains(|ch: char| ch.is_whitespace() || matches!(ch, '*' | '?' | '['))
            }))
}

/// How many words a runner's option before its script takes, when the option
/// keeps the runner running that script and nothing else; `None` for inline
/// code, a script on stdin, a module or preload of its own, or any option not
/// known here.
fn runner_option(name: &str, value: &str, next: Option<&FactsWord>) -> Option<usize> {
    let next_is = |allowed: &[&str]| {
        next.filter(|word| word.literal && allowed.contains(&word.value.as_str()))
            .map(|_| 2)
    };
    match name {
        _ if matches!(name, "python" | "python3")
            || mw_core::command_facts::is_python_interpreter(name) =>
        {
            match value {
                "-m" => next_is(&["unittest", "pytest"]),
                "-W" | "-X" => next.filter(|word| word.literal).map(|_| 2),
                _ if value.starts_with("-W") || value.starts_with("-X") => Some(1),
                _ => value[1..]
                    .chars()
                    .all(|flag| {
                        matches!(
                            flag,
                            'u' | 'B'
                                | 'O'
                                | 'I'
                                | 'E'
                                | 'P'
                                | 'b'
                                | 'd'
                                | 's'
                                | 'S'
                                | 'q'
                                | 'v'
                                | 'R'
                        )
                    })
                    .then_some(1),
            }
        }
        "node" => match value {
            "--max-old-space-size" | "--stack-size" => next.filter(|w| w.literal).map(|_| 2),
            _ => (matches!(
                value,
                "--test"
                    | "--check"
                    | "-c"
                    | "--use-strict"
                    | "--no-warnings"
                    | "--enable-source-maps"
                    | "--trace-warnings"
                    | "--trace-uncaught"
                    | "--expose-gc"
                    | "--no-deprecation"
                    | "--throw-deprecation"
                    | "--trace-deprecation"
                    | "--experimental-strip-types"
                    | "--no-experimental-strip-types"
                    | "--preserve-symlinks"
                    | "--preserve-symlinks-main"
                    // A reporter by path is a module node loads and runs; the
                    // built-in ones load nothing of the command's.
                    | "--test-reporter=spec"
                    | "--test-reporter=tap"
                    | "--test-reporter=dot"
                    | "--test-reporter=junit"
                    | "--test-reporter=lcov"
            ) || ["--max-old-space-size=", "--stack-size="]
                .iter()
                .any(|prefix| value.starts_with(prefix)))
            .then_some(1),
        },
        "ruby" => matches!(
            value,
            "-c" | "-w" | "-W" | "-W0" | "-W1" | "-W2" | "-v" | "--verbose"
        )
        .then_some(1),
        _ => match value {
            "--norc" | "--noprofile" | "--posix" => Some(1),
            "-o" | "+o" => next_is(&["pipefail", "errexit", "nounset", "xtrace", "verbose"]),
            _ => value[1..]
                .chars()
                .all(|flag| matches!(flag, 'e' | 'u' | 'x' | 'v' | 'n'))
                .then_some(1),
        },
    }
}

fn use_matches_name(raw: &str, resolved_name: Option<&str>, name: &str) -> bool {
    resolved_name == Some(name)
        || Path::new(raw.trim_matches(['"', '\'']))
            .file_name()
            .is_some_and(|word_name| word_name == name)
}

fn is_filename_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

/// Every mention of the file's name (literal OR via a resolved/bound `$VAR`
/// reference) in the command is its own writer's, a pure literal variable
/// binding (`SCRIPT=script.py`), a benign pre-write existence/cleanup check
/// (`test ! -e "$E/script.py"`, `[ ! -e ... ]`, `rm -f ...`), a later read or
/// run of it, or a benign post-execution cleanup/status command strictly after
/// the last use (`&& rm -f script.py`, `; rm -f script.py`, `&& echo done`).
/// Any pre-write execution or ambiguous use (`python3 "$SCRIPT"; cat > "$SCRIPT"`), untracked mutator
/// (`curl -o "$SCRIPT"`), compound mention, or variable alias (`OTHER="$SCRIPT"`)
/// wipes `file.content` so `PriorWriter` fails closed.
fn mentioned_only_as_uses(
    text: &str,
    file: &WrittenFile,
    uses: &[MentionUse],
    var_bindings: &[VarBinding],
    prior: PriorVersion<'_>,
    post_cleanup: &[((usize, usize), usize)],
    word_mentions: &[WordMention],
) -> bool {
    let Some(name) = file
        .path
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
    else {
        return false;
    };
    let last_use = last_later_use_pipeline(file, uses);
    let bytes = text.as_bytes();
    // 1. Every literal occurrence of `name` in the command text must be covered.
    let literals_ok = text.match_indices(name).all(|(start, _)| {
        let end = start + name.len();
        if (start > 0 && is_filename_word_byte(bytes[start - 1]))
            || (end < bytes.len() && is_filename_word_byte(bytes[end]))
        {
            return true;
        }
        let inside = |&(from, to): &(usize, usize)| from <= start && end <= to;
        file.own.iter().any(inside)
            || var_bindings.iter().any(|b| inside(&b.span))
            || prior.covers(start, end)
            || (start > file.writer_start
                && uses.iter().any(|(span, raw, resolved_name, _)| {
                    inside(span) && use_matches_name(raw, resolved_name.as_deref(), name)
                }))
            || last_use.is_some_and(|last_p| {
                post_cleanup
                    .iter()
                    .any(|(span, p_idx)| *p_idx > last_p && inside(span))
            })
    });
    if !literals_ok {
        return false;
    }
    // 2. A read of an earlier version does not run the script. Unclassified uses still count.
    if uses.iter().any(|(span, raw, resolved_name, _)| {
        span.0 <= file.writer_start
            && !prior.covers(span.0, span.1)
            && use_matches_name(raw, resolved_name.as_deref(), name)
    }) {
        return false;
    }
    // 3. Every non-literal / `$VAR` mention that resolves to `name` OR
    //    references any bound variable whose literal value contains `name`
    //    must lie strictly in `file.own`, a pre-write check span, a post-writer
    //    `uses` span, or a post-`last_use` `post_cleanup` span (never inside a
    //    compound).
    let bound_vars: Vec<&str> = var_bindings
        .iter()
        .filter(|b| b.value.contains(name))
        .map(|b| b.var_name.as_str())
        .collect();
    word_mentions.iter().all(|mention| {
        let matches_file = mention.resolved_name.as_deref() == Some(name)
            || bound_vars
                .iter()
                .any(|var| raw_references_var(&mention.raw, var));
        if !matches_file {
            return true;
        }
        if mention.in_compound {
            return false;
        }
        let (start, end) = mention.span;
        let inside = |&(from, to): &(usize, usize)| from <= start && end <= to;
        file.own.iter().any(inside)
            || prior.covers(start, end)
            || (start > file.writer_start
                && uses.iter().any(|(span, raw, resolved_name, _)| {
                    inside(span) && use_matches_name(raw, resolved_name.as_deref(), name)
                }))
            || last_use.is_some_and(|last_p| {
                post_cleanup
                    .iter()
                    .any(|(span, p_idx)| *p_idx > last_p && inside(span))
            })
    })
}

fn last_later_use_pipeline(file: &WrittenFile, uses: &[MentionUse]) -> Option<usize> {
    let writer_idx = file.writer_pipeline?;
    let name = file
        .path
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())?;
    uses.iter()
        .filter(|(span, raw, resolved_name, p_idx)| {
            *p_idx > writer_idx
                && span.0 > file.writer_start
                && use_matches_name(raw, resolved_name.as_deref(), name)
        })
        .map(|(_, _, _, p_idx)| *p_idx)
        .max()
}

/// Whether pipeline `index` in `list` is a single unnegated benign post-execution
/// cleanup/status command (`rm -f ...`, `unlink ...`, `echo ...`, `printf ...`,
/// `true`, `:`) that cannot execute the script if the earlier write failed.
fn is_benign_trailing_pipeline(list: &FactsList, index: usize) -> bool {
    let Some(pipeline) = list.pipelines.get(index) else {
        return false;
    };
    if pipeline.negated {
        return false;
    }
    let [FactsCommand::Simple(simple)] = pipeline.commands.as_slice() else {
        return false;
    };
    is_benign_post_simple(simple)
}

/// Sieve #25391/#25425, Wren #25393/#25423, Bug 3a: a single truncating literal
/// heredoc/here-string rewrite of an *existing* file may show
/// `WRITTEN_FROM_COMMAND` when every step between `writer_idx` and `last_use`
/// (`operators[writer_idx..last_use]`) is gated by `&&` — AND any trailing step
/// past `last_use` not gated by `&&` is strictly benign cleanup/status (`; rm -f`,
/// `; echo done`, `; true`), never an arbitrary runner like `; make` — OR by
/// active POSIX `set -e` (where the write is followed by `;`/newline, never
/// `&&`/`||` which suppress `errexit`).
fn existing_replace_is_gated(list: &FactsList, file: &WrittenFile, uses: &[MentionUse]) -> bool {
    let Some(writer_idx) = file.writer_pipeline else {
        return false;
    };
    let Some(last_use) = last_later_use_pipeline(file, uses) else {
        return false;
    };
    let between_all_and = list
        .operators
        .get(writer_idx..last_use)
        .is_some_and(|ops| !ops.is_empty() && ops.iter().all(|op| *op == FactsListOp::And));
    if between_all_and {
        // Any trailing step past `last_use` after a non-`&&` operator (e.g.
        // `; rm -f script.py`, `; echo done`) must be benign cleanup/status;
        // ungated `; make` keeps both-versions display (`WRITTEN_REPLACED_ON_DISK_PREFIX`).
        let trailing_ungated_safe = match list
            .operators
            .get(last_use..)
            .and_then(|ops| ops.iter().position(|op| *op != FactsListOp::And))
        {
            None => true,
            Some(rel_break) => ((last_use + rel_break + 1)..list.pipelines.len())
                .all(|idx| is_benign_trailing_pipeline(list, idx)),
        };
        if trailing_ungated_safe {
            return true;
        }
    }
    file.writer_errexit && list.operators.get(writer_idx) == Some(&FactsListOp::Sequence)
}

/// Update POSIX `errexit` (`set -e` / `set -o errexit` / `set +e`) from a
/// top-level literal `set` builtin.
fn update_errexit(simple: &FactsSimple, errexit: &mut bool) {
    let Some(program) = simple.program.as_ref() else {
        return;
    };
    if !word_is(program, "set") {
        return;
    }
    let mut i = 0;
    while i < simple.args.len() {
        let word = &simple.args[i];
        if !word.literal {
            *errexit = false;
            return;
        }
        let val = word.value.as_str();
        if val == "--" || val == "-" {
            break;
        }
        if val == "-o" {
            if simple
                .args
                .get(i + 1)
                .is_some_and(|w| word_is(w, "errexit"))
            {
                *errexit = true;
            }
            i += 2;
            continue;
        }
        if val == "+o" {
            if simple
                .args
                .get(i + 1)
                .is_some_and(|w| word_is(w, "errexit"))
            {
                *errexit = false;
            }
            i += 2;
            continue;
        }
        if let Some(flags) = val.strip_prefix('-')
            && !flags.starts_with('-')
        {
            if flags.contains('e') {
                *errexit = true;
            }
            if flags.ends_with('o') {
                if simple
                    .args
                    .get(i + 1)
                    .is_some_and(|w| word_is(w, "errexit"))
                {
                    *errexit = true;
                }
                i += 2;
                continue;
            }
        } else if let Some(flags) = val.strip_prefix('+') {
            if flags.contains('e') {
                *errexit = false;
            }
            if flags.ends_with('o') {
                if simple
                    .args
                    .get(i + 1)
                    .is_some_and(|w| word_is(w, "errexit"))
                {
                    *errexit = false;
                }
                i += 2;
                continue;
            }
        }
        i += 1;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TeeMode {
    Truncate,
    Append,
    Unknown,
}

fn tee_mode(args: &[FactsWord]) -> TeeMode {
    let mut appends = false;
    for word in args {
        if !word.literal {
            return TeeMode::Unknown;
        }
        let v = word.value.as_str();
        if v == "--" {
            break;
        }
        if v == "-a"
            || v == "--append"
            || (v.starts_with('-') && !v.starts_with("--") && v[1..].contains('a'))
        {
            appends = true;
        }
    }
    if appends {
        TeeMode::Append
    } else {
        TeeMode::Truncate
    }
}

fn collect_simple(walk: &Walk<'_, '_>, simple: &FactsSimple, out: &mut Vec<WrittenFile>) {
    let program = simple.program.as_ref().and_then(base_name);
    let is_option =
        |word: &&FactsWord| word.literal && word.value.starts_with('-') && word.value != "-";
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
    // #13051 (2)): `> x 1>&2` leaves `x` empty.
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
        let truncating = matches!(
            redirection.kind,
            RedirectionKind::Output | RedirectionKind::Clobber
        );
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
        if let Some((path, from_scope_cd)) = resolve_with_origin(walk, target) {
            let fresh = !out.iter().any(|file| file.path == path);
            let destination = path.clone();
            let (content, own) = writer(&[(target.span.start, target.span.end)], body);
            let replaces_existing =
                truncating && content.is_some() && walk.pipeline_index.is_some();
            let literal_append_only =
                redirection.kind == RedirectionKind::Append && content.is_some();
            push(
                out,
                path,
                content,
                simple.span.start,
                walk.pipeline_index,
                walk.errexit,
                replaces_existing,
                literal_append_only,
                from_scope_cd,
                own,
            );
            if fresh
                && truncating
                && stdout
                && simple.redirections.len() == 1
                && simple.assignments.is_empty()
                && walk.pipeline_index.is_some()
                && let Some(derived) = redirect_derived_source(walk, simple)
                && let Some(file) = out.iter_mut().find(|file| file.path == destination)
            {
                file.derived_source = Some(derived);
            }
        }
    }
    match program {
        Some("tee") => {
            let mode = tee_mode(&simple.args);
            for word in &operands {
                if let Some((path, from_scope_cd)) = resolve_with_origin(walk, word) {
                    let (content, own) =
                        writer(&[(word.span.start, word.span.end)], stdin.as_ref());
                    let replaces_existing = mode == TeeMode::Truncate
                        && content.is_some()
                        && walk.pipeline_index.is_some();
                    let literal_append_only = mode == TeeMode::Append && content.is_some();
                    push(
                        out,
                        path,
                        content,
                        simple.span.start,
                        walk.pipeline_index,
                        walk.errexit,
                        replaces_existing,
                        literal_append_only,
                        from_scope_cd,
                        own,
                    );
                }
            }
        }
        Some("cp" | "mv") => {
            // Quill #23010, Vellum's note: an allow-list, not more option
            // spellings. The destination is named only for the plain shape:
            // literal words, each an operand or one of a few standalone flags
            // that never move the destination. Anything else (another option,
            // a cluster such as `-vt`, an attached value, `-t`,
            // `--target-directory`, `--`, a word whose expansion is not
            // literal) or fewer than two operands names no single file here.
            let plain = simple.args.iter().all(|word| {
                word.literal
                    && (PLAIN_COPY_FLAGS.contains(&word.value.as_str())
                        || !word.value.starts_with('-')
                        || word.value == "-")
            });
            let files: Vec<&FactsWord> = simple
                .args
                .iter()
                .filter(|word| !PLAIN_COPY_FLAGS.contains(&word.value.as_str()))
                .collect();
            // A structured copy binding is stronger than the general flag
            // scan. Only use it when the command facts independently bind
            // both operands to the executed program. Keep the conservative
            // unnamed-write result for unbound copies (including pin checks).
            let destination = if plain && files.len() >= 2 {
                files.last().copied()
            } else {
                bound_copy_destination(walk, simple)
            };
            let Some(word) = destination else {
                walk.bases.unnamed.set(true);
                return;
            };
            // The boundary runs before the folder probe (Quill #22963); a
            // refused or folder destination writes a file not named here.
            // Off Unix `is_dir` follows a link before its target can be
            // checked (Quill #22979), so the destination is recorded
            // unprobed and may also be a folder.
            if let Some((path, from_scope_cd)) =
                resolve_with_origin(walk, word).filter(|(path, _)| {
                    let named = !(walk.bases.refused)(path)
                        && !super::pinned_fs::is_existing_dir_no_follow(path);
                    if !named {
                        walk.bases.unnamed.set(true);
                    }
                    named
                })
            {
                let fresh = !out.iter().any(|file| file.path == path);
                let destination = path.clone();
                push(
                    out,
                    path,
                    None,
                    simple.span.start,
                    walk.pipeline_index,
                    walk.errexit,
                    false,
                    false,
                    from_scope_cd,
                    vec![(word.span.start, word.span.end)],
                );
                if fresh
                    && walk.pipeline_index.is_some()
                    && simple.assignments.is_empty()
                    && simple.redirections.is_empty()
                    && let Some(derived) = plain_copy_derived_source(walk, simple)
                    && let Some(file) = out.iter_mut().find(|file| file.path == destination)
                {
                    file.derived_source = Some(derived);
                }
            }
        }
        Some(editor @ ("sed" | "perl")) => {
            // Round 3, A (Vellum #15499, #15518; Wren #15496): `sed -i … $C;
            // python3 $C` runs the edited file, so the text shown from disk
            // is not what runs; `perl -pi -e …` is the same shape. Their file
            // operands are marked as written; their new text is never known
            // here.
            let files = if editor == "sed" {
                sed_in_place_files(&simple.args)
            } else {
                perl_in_place_files(&simple.args)
            };
            for word in files {
                if let Some((path, from_scope_cd)) = resolve_with_origin(walk, word) {
                    push(
                        out,
                        path,
                        None,
                        simple.span.start,
                        walk.pipeline_index,
                        false,
                        false,
                        false,
                        from_scope_cd,
                        vec![(word.span.start, word.span.end)],
                    );
                }
            }
        }
        Some(py)
            if matches!(py, "python" | "python3")
                || mw_core::command_facts::is_python_interpreter(py) =>
        {
            if let Some((target, code, spans)) = inline_python_literal_patch(simple)
                && let Some((path, from_scope_cd)) = resolve_with_origin(walk, target)
                && !try_fold_in_place_patch(
                    out,
                    &path,
                    walk.pipeline_index,
                    walk.errexit,
                    walk.list,
                    walk.uses,
                    &spans,
                    |base| apply_inline_python_literal_replace(base, &code),
                )
            {
                push(
                    out,
                    path,
                    None,
                    simple.span.start,
                    walk.pipeline_index,
                    false,
                    false,
                    false,
                    from_scope_cd,
                    spans,
                );
            }
        }
        _ => {}
    }
}

/// A deletion keeps whole input lines. Accept only addresses whose exact
/// result can be computed without evaluating shell text, running sed, or
/// interpreting a general regular expression. Unsupported edits keep the
/// ordinary multiple-writer result.
enum LineSelection<'a> {
    Range(usize, usize),
    Literal {
        text: &'a str,
        start: bool,
        end: bool,
    },
}

impl<'a> LineSelection<'a> {
    fn parse(expression: &'a str) -> Option<Self> {
        if !mw_core::command_facts::sed_program_is_self_contained(expression) {
            return None;
        }
        let address = expression.strip_suffix('d')?;
        if let Some(pattern) = address.strip_prefix('/').and_then(|s| s.strip_suffix('/')) {
            let start = pattern.starts_with('^');
            let end = pattern.ends_with('$');
            let text = pattern.strip_prefix('^').unwrap_or(pattern);
            let text = text.strip_suffix('$').unwrap_or(text);
            if text.is_empty()
                || !text
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b" _=:#{}-".contains(&b))
            {
                return None;
            }
            return Some(Self::Literal { text, start, end });
        }
        let number = |s: &str| {
            if s.starts_with('0') || !s.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            s.parse::<u32>().ok().map(|n| n as usize)
        };
        let (lo, hi) = address.split_once(',').unwrap_or((address, address));
        let (lo, hi) = (number(lo)?, number(hi)?);
        (lo <= hi).then_some(Self::Range(lo, hi))
    }

    fn deletes(&self, n: usize, line: &str) -> bool {
        match *self {
            Self::Range(lo, hi) => (lo..=hi).contains(&n),
            Self::Literal { text, start, end } => match (start, end) {
                (true, true) => line == text,
                (true, false) => line.starts_with(text),
                (false, true) => line.ends_with(text),
                (false, false) => line.contains(text),
            },
        }
    }

    fn apply(&self, input: &str) -> Option<String> {
        if input.contains(['\0', '\r']) {
            return None;
        }
        let mut output = String::with_capacity(input.len());
        for (i, line) in input.split_inclusive('\n').enumerate() {
            if !self.deletes(i + 1, line.strip_suffix('\n').unwrap_or(line)) {
                output.push_str(line);
            }
        }
        Some(output)
    }
}

/// A single literal edit directly following a complete inline write. No
/// alternate inputs, side outputs, backup suffix, shell expansion or extra
/// operands. Path binding happens in the caller's own directory frame.
fn inline_selection(simple: &FactsSimple) -> Option<(&FactsWord, LineSelection<'_>)> {
    if !word_is(simple.program.as_ref()?, "sed")
        || !simple.assignments.is_empty()
        || !simple.redirections.is_empty()
        || !simple
            .args
            .iter()
            .all(|w| w.literal && w.expansions.is_empty())
    {
        return None;
    }
    let (first, rest) = simple.args.split_first()?;
    if !matches!(first.value.as_str(), "-i" | "--in-place") {
        return None;
    }
    let (expr, target) = match rest {
        [e, t] => (e, t),
        [opt, e, t] if word_is(opt, "-e") => (e, t),
        _ => return None,
    };
    if target.value.is_empty() || target.value.starts_with('-') || expr.value.starts_with('-') {
        return None;
    }
    Some((target, LineSelection::parse(&expr.value)?))
}

fn fold_inline_selection(
    file: &mut WrittenFile,
    target: &FactsWord,
    selection: LineSelection<'_>,
    list: &FactsList,
    index: usize,
    errexit: bool,
) -> bool {
    let Some(prior) = index.checked_sub(1) else {
        return false;
    };
    let [FactsCommand::Simple(writer)] = list.pipelines[prior].commands.as_slice() else {
        return false;
    };
    // Only the literal producer and this edit may supply bytes. In particular
    // this rejects a chain of independent edits, append writes and cat flags
    // which change its output. Neither step can fail through to the run.
    let gated = |index, exit_on_error| match list.operators.get(index) {
        Some(FactsListOp::Sequence) => exit_on_error,
        Some(FactsListOp::And) => list.operators[index..]
            .iter()
            .all(|op| *op == FactsListOp::And),
        _ => false,
    };
    if file.writer_pipeline != Some(prior)
        || !file.replaces_existing
        || !writer.program.as_ref().is_some_and(|p| word_is(p, "cat"))
        || !writer.args.is_empty()
        || !writer.assignments.is_empty()
        || writer.redirections.len() != 2
        || list.pipelines[..=index]
            .iter()
            .flat_map(|p| &p.commands)
            .any(command_has_shell_mutator)
        || !gated(prior, file.writer_errexit)
        || !gated(index, errexit)
    {
        return false;
    }
    let Some(projected) = file
        .content
        .as_deref()
        .and_then(|text| selection.apply(text))
    else {
        return false;
    };
    file.content = Some(projected);
    file.own.push((target.span.start, target.span.end));
    file.writer_pipeline = Some(index);
    file.writer_errexit = errexit;
    true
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
    resolve_with_origin(walk, word).map(|(path, _)| path)
}

fn resolve_with_origin(walk: &Walk<'_, '_>, word: &FactsWord) -> Option<(PathBuf, bool)> {
    let resolved = resolve_named(walk, word);
    if resolved.is_none() {
        walk.bases.unnamed.set(true);
    }
    resolved
}

fn resolve_named(walk: &Walk<'_, '_>, word: &FactsWord) -> Option<(PathBuf, bool)> {
    let spelled = if word.literal {
        PathBuf::from(&word.value)
    } else if let Some(rest) = super::home_relative(&word.raw)
        && !rest.contains(['$', '`', '*', '?', '[', '{', '\'', '"', '\\'])
    {
        walk.bases.home?.join(rest)
    } else {
        PathBuf::from(
            mw_core::heuristic::resolve_literal_scope_path(
                walk.text,
                walk.facts,
                &word.raw,
                word.span.start,
            )
            .or_else(|| {
                mw_core::heuristic::resolve_literal_scope_relative_path(
                    walk.text,
                    walk.facts,
                    &word.raw,
                    word.span.start,
                )
            })?,
        )
    };
    // Wren #13312 (B): the kernel resolves `..` after following links, so a
    // lexical `normal()` could name another file; such a target is not
    // recorded (it reads as before).
    if spelled.as_os_str().is_empty() || through_dot_dot(&spelled) {
        return None;
    }
    let (absolute, from_scope_cd) = if spelled.is_absolute() {
        (spelled, false)
    } else if let Some(folder) = &walk.folder {
        (folder.join(spelled), walk.from_proved_scope_cd)
    } else {
        return None;
    };
    Some((normal(&absolute), from_scope_cd))
}

fn plain_spelled_path(word: &FactsWord, resolved_path: &Path) -> Option<String> {
    let spelled = if word.literal {
        word.value.clone()
    } else {
        resolved_path.to_str()?.to_string()
    };
    (!spelled.is_empty()
        && spelled != "-"
        && !spelled.starts_with('-')
        && !spelled.ends_with('/')
        && spelled
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_./,+=:@-".contains(&byte)))
    .then_some(spelled)
}

fn bound_copy_destination<'a>(
    walk: &Walk<'_, '_>,
    simple: &'a FactsSimple,
) -> Option<&'a FactsWord> {
    let (source, _, _) = plain_copy_derived_source(walk, simple)?;
    let word = simple.args.last()?;
    let destination = resolve(walk, word)?;
    let base = walk.bases.root?;
    let absolute = |name: &str| normal(&base.join(name));
    walk.facts
        .unplaced_runs()
        .iter()
        .any(|run| {
            run.prior_writer.as_ref().is_some_and(|writer| {
                writer.match_kind == mw_core::command_facts::PriorWriterMatch::ExactPath
                    && writer
                        .writer_path
                        .as_deref()
                        .is_some_and(|path| absolute(path) == destination)
                    && writer
                        .writer_source
                        .as_deref()
                        .is_some_and(|path| absolute(path) == source)
            })
        })
        .then_some(word)
}

fn plain_copy_derived_source(
    walk: &Walk<'_, '_>,
    simple: &FactsSimple,
) -> Option<(PathBuf, String, bool)> {
    let program = simple.program.as_ref()?;
    if !(program.literal && matches!(program.value.as_str(), "cp" | "mv")) {
        return None;
    }
    let words = match simple.args.as_slice() {
        [sep, rest @ ..] if sep.literal && sep.value == "--" => rest,
        other => other,
    };
    if words.len() != 2 {
        return None;
    }
    let src_path = resolve(walk, &words[0])?;
    let spelled = plain_spelled_path(&words[0], &src_path)?;
    let _dst_spelled = plain_spelled_path(&words[1], &resolve(walk, &words[1])?)?;
    Some((src_path, spelled, true))
}

fn redirect_derived_source(
    walk: &Walk<'_, '_>,
    simple: &FactsSimple,
) -> Option<(PathBuf, String, bool)> {
    let program = simple.program.as_ref()?;
    if !program.literal {
        return None;
    }
    match program.value.as_str() {
        "cat" => {
            let words = match simple.args.as_slice() {
                [sep, rest @ ..] if sep.literal && sep.value == "--" => rest,
                other => other,
            };
            if words.len() != 1 {
                return None;
            }
            let src_path = resolve(walk, &words[0])?;
            let spelled = plain_spelled_path(&words[0], &src_path)?;
            Some((src_path, spelled, true))
        }
        "sed" => {
            let mut has_script_opt = false;
            let mut operands: Vec<&FactsWord> = Vec::new();
            let mut after_sep = false;
            let mut i = 0;
            let args = &simple.args;
            while i < args.len() {
                let word = &args[i];
                if !after_sep && word.literal && word.value == "--" {
                    after_sep = true;
                    i += 1;
                    continue;
                }
                if !after_sep && word.literal && word.value.starts_with('-') && word.value != "-" {
                    let v = word.value.as_str();
                    if matches!(v, "-e" | "--expression") {
                        has_script_opt = true;
                        let next = args.get(i + 1)?;
                        if !next.literal
                            || !mw_core::command_facts::sed_program_is_self_contained(&next.value)
                        {
                            return None;
                        }
                        i += 2;
                        continue;
                    }
                    if let Some(expr) = v.strip_prefix("--expression=") {
                        has_script_opt = true;
                        if !mw_core::command_facts::sed_program_is_self_contained(expr) {
                            return None;
                        }
                        i += 1;
                        continue;
                    }
                    if matches!(
                        v,
                        "-n" | "--quiet"
                            | "--silent"
                            | "-E"
                            | "-r"
                            | "--regexp-extended"
                            | "-u"
                            | "--unbuffered"
                            | "--posix"
                    ) {
                        i += 1;
                        continue;
                    }
                    if !v.starts_with("--") {
                        let mut rest = &v[1..];
                        let mut consumed_next = false;
                        while let Some(ch) = rest.chars().next() {
                            rest = &rest[ch.len_utf8()..];
                            match ch {
                                'n' | 'E' | 'r' | 'u' => {}
                                'e' => {
                                    has_script_opt = true;
                                    if rest.is_empty() {
                                        let next = args.get(i + 1)?;
                                        if !next.literal
                                            || !mw_core::command_facts::sed_program_is_self_contained(
                                                &next.value,
                                            )
                                        {
                                            return None;
                                        }
                                        consumed_next = true;
                                    } else if !mw_core::command_facts::sed_program_is_self_contained(
                                        rest,
                                    ) {
                                        return None;
                                    }
                                    break;
                                }
                                _ => return None,
                            }
                        }
                        i += if consumed_next { 2 } else { 1 };
                        continue;
                    }
                    return None;
                }
                operands.push(word);
                i += 1;
            }
            let file_operands = if has_script_opt {
                operands.as_slice()
            } else {
                let (prog, rest) = operands.split_first()?;
                if !prog.literal
                    || !mw_core::command_facts::sed_program_is_self_contained(&prog.value)
                {
                    return None;
                }
                rest
            };
            if file_operands.len() != 1 {
                return None;
            }
            let src_path = resolve(walk, file_operands[0])?;
            let spelled = plain_spelled_path(file_operands[0], &src_path)?;
            Some((src_path, spelled, false))
        }
        "awk" | "gawk" | "mawk" | "nawk" => {
            let mut has_script_opt = false;
            let mut operands: Vec<&FactsWord> = Vec::new();
            let mut after_sep = false;
            let mut i = 0;
            let args = &simple.args;
            while i < args.len() {
                let word = &args[i];
                if !after_sep && word.literal && word.value == "--" {
                    after_sep = true;
                    i += 1;
                    continue;
                }
                if !after_sep && word.literal && word.value.starts_with('-') && word.value != "-" {
                    let v = word.value.as_str();
                    if matches!(v, "-e" | "--source") {
                        has_script_opt = true;
                        let next = args.get(i + 1)?;
                        if !next.literal
                            || !mw_core::command_facts::awk_program_is_self_contained(&next.value)
                        {
                            return None;
                        }
                        i += 2;
                        continue;
                    }
                    if let Some(expr) = v.strip_prefix("--source=") {
                        has_script_opt = true;
                        if !mw_core::command_facts::awk_program_is_self_contained(expr) {
                            return None;
                        }
                        i += 1;
                        continue;
                    }
                    if matches!(v, "-F" | "--field-separator") {
                        let next = args.get(i + 1)?;
                        if !next.literal
                            || !mw_core::command_facts::awk_var_assignment_is_literal(&format!(
                                "FS={}",
                                next.value
                            ))
                        {
                            return None;
                        }
                        i += 2;
                        continue;
                    }
                    if let Some(sep) = v
                        .strip_prefix("--field-separator=")
                        .or_else(|| v.strip_prefix("-F").filter(|s| !s.is_empty()))
                    {
                        if !mw_core::command_facts::awk_var_assignment_is_literal(&format!(
                            "FS={sep}"
                        )) {
                            return None;
                        }
                        i += 1;
                        continue;
                    }
                    if v == "-v" {
                        let next = args.get(i + 1)?;
                        if !next.literal
                            || !mw_core::command_facts::awk_var_assignment_is_literal(&next.value)
                        {
                            return None;
                        }
                        i += 2;
                        continue;
                    }
                    if let Some(assign) = v.strip_prefix("-v").filter(|s| !s.is_empty()) {
                        if !mw_core::command_facts::awk_var_assignment_is_literal(assign) {
                            return None;
                        }
                        i += 1;
                        continue;
                    }
                    return None;
                }
                operands.push(word);
                i += 1;
            }
            let file_operands = if has_script_opt {
                operands.as_slice()
            } else {
                let (prog, rest) = operands.split_first()?;
                if !prog.literal
                    || !mw_core::command_facts::awk_program_is_self_contained(&prog.value)
                {
                    return None;
                }
                rest
            };
            if file_operands.len() != 1 {
                return None;
            }
            let src_path = resolve(walk, file_operands[0])?;
            let spelled = plain_spelled_path(file_operands[0], &src_path)?;
            if spelled.contains('=') {
                return None;
            }
            Some((src_path, spelled, false))
        }
        "head" | "tail" => {
            let mut operands: Vec<&FactsWord> = Vec::new();
            let mut after_sep = false;
            let mut i = 0;
            let args = &simple.args;
            while i < args.len() {
                let word = &args[i];
                if !after_sep && word.literal && word.value == "--" {
                    after_sep = true;
                    i += 1;
                    continue;
                }
                if !after_sep && word.literal && word.value.starts_with('-') && word.value != "-" {
                    let v = word.value.as_str();
                    if matches!(v, "-q" | "--quiet" | "--silent") {
                        i += 1;
                        continue;
                    }
                    if matches!(v, "-n" | "--lines" | "-c" | "--bytes") {
                        let next = args.get(i + 1)?;
                        if !next.literal
                            || !mw_core::command_facts::head_tail_count_is_literal(&next.value)
                        {
                            return None;
                        }
                        i += 2;
                        continue;
                    }
                    if let Some(cnt) = v
                        .strip_prefix("--lines=")
                        .or_else(|| v.strip_prefix("--bytes="))
                        .or_else(|| v.strip_prefix("-n").filter(|s| !s.is_empty()))
                        .or_else(|| v.strip_prefix("-c").filter(|s| !s.is_empty()))
                    {
                        if !mw_core::command_facts::head_tail_count_is_literal(cnt) {
                            return None;
                        }
                        i += 1;
                        continue;
                    }
                    if v.len() >= 2 && v[1..].bytes().all(|b| b.is_ascii_digit()) {
                        i += 1;
                        continue;
                    }
                    return None;
                }
                operands.push(word);
                i += 1;
            }
            if operands.len() != 1 {
                return None;
            }
            let src_path = resolve(walk, operands[0])?;
            let spelled = plain_spelled_path(operands[0], &src_path)?;
            Some((src_path, spelled, false))
        }
        _ => None,
    }
}

/// Record `path`; a path written twice with different content keeps no body,
/// and any second writer clears both `replaces_existing` and
/// `literal_append_only` (Wren #25386: two writers drop the body and keep the
/// cap).
#[allow(clippy::too_many_arguments)]
fn push(
    out: &mut Vec<WrittenFile>,
    path: PathBuf,
    content: Option<String>,
    writer_start: usize,
    writer_pipeline: Option<usize>,
    writer_errexit: bool,
    replaces_existing: bool,
    literal_append_only: bool,
    from_proved_scope_cd: bool,
    own: Vec<(usize, usize)>,
) {
    if let Some(existing) = out.iter_mut().find(|file| file.path == path) {
        if existing.content != content {
            existing.content = None;
        }
        existing.replaces_existing = false;
        existing.literal_replace_only = false;
        existing.literal_append_only = false;
        existing.derived_source = None;
        existing.from_proved_scope_cd = false;
        existing.own.extend(own);
        return;
    }
    out.push(WrittenFile {
        path,
        content,
        writer_start,
        writer_pipeline,
        writer_errexit,
        replaces_existing,
        literal_replace_only: replaces_existing,
        literal_append_only,
        derived_source: None,
        from_proved_scope_cd,
        own,
    });
}

fn is_intervening_content_safe(simple: &FactsSimple) -> bool {
    if simple.program.is_none() {
        return simple.redirections.iter().all(harmless_cleanup_redirection);
    }
    let Some(program) = simple.program.as_ref() else {
        return false;
    };
    if !program.expansions.is_empty() {
        return false;
    }
    let name = if program.literal {
        base_name(program)
    } else if program.raw == "[" {
        Some("[")
    } else {
        None
    };
    let Some(name) = name else {
        return false;
    };
    let benign_non_writer = matches!(
        name,
        "head"
            | "tail"
            | "less"
            | "wc"
            | "ls"
            | "stat"
            | "file"
            | "diff"
            | "cmp"
            | "sha256sum"
            | "md5sum"
            | "chmod"
            | "test"
            | "["
            | "echo"
            | "printf"
            | "true"
            | ":"
            | "date"
            | "umask"
            | "set"
            | "export"
            | "local"
            | "readonly"
            | "declare"
            | "typeset"
            | "grep"
            | "rg"
            | "mkdir"
            | "realpath"
            | "dirname"
            | "basename"
            | "readlink"
            | "pwd"
            | "id"
            | "nproc"
            | "uname"
            | "cut"
            | "sort"
            | "uniq"
            | "tr"
    );
    if benign_non_writer {
        return simple.redirections.iter().all(harmless_cleanup_redirection);
    }
    if matches!(name, "sh" | "bash" | "dash" | "zsh" | "ksh") {
        return simple.assignments.is_empty()
            && simple.redirections.iter().all(harmless_cleanup_redirection)
            && matches!(
                simple.args.as_slice(),
                [flag, script]
                    if flag.literal
                        && flag.value == "-n"
                        && script.expansions.is_empty()
                        && !script.raw.starts_with('-')
            );
    }
    if matches!(name, "cat" | "tee") {
        // Safe if read-only (`cat file`) or writing a literal heredoc/here-string.
        return simple.redirections.iter().all(harmless_cleanup_redirection)
            || stdin_body(&simple.redirections).is_some();
    }
    if inline_python_literal_patch(simple).is_some() {
        return true;
    }
    false
}

fn split_python_statements(code: &str) -> Option<Vec<String>> {
    if code.len() > 8192 || code.contains('\0') {
        return None;
    }
    let bytes = code.as_bytes();
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut i = 0;
    let mut paren_depth: usize = 0;
    let mut bracket_depth: usize = 0;
    let mut quote: Option<(u8, bool)> = None; // (quote byte, is_triple)

    while i < bytes.len() {
        let b = bytes[i];
        if let Some((q, triple)) = quote {
            if b == b'\\' {
                cur.push('\\');
                i += 1;
                if i >= bytes.len() {
                    return None;
                }
                let ch = code[i..].chars().next()?;
                cur.push(ch);
                i += ch.len_utf8();
                continue;
            }
            if triple
                && i + 2 < bytes.len()
                && bytes[i] == q
                && bytes[i + 1] == q
                && bytes[i + 2] == q
            {
                cur.push(q as char);
                cur.push(q as char);
                cur.push(q as char);
                i += 3;
                quote = None;
                continue;
            }
            if !triple && b == q {
                cur.push(q as char);
                i += 1;
                quote = None;
                continue;
            }
            let ch = code[i..].chars().next()?;
            cur.push(ch);
            i += ch.len_utf8();
            continue;
        }
        match b {
            b'\'' | b'"' => {
                if i + 2 < bytes.len() && bytes[i + 1] == b && bytes[i + 2] == b {
                    cur.push(b as char);
                    cur.push(b as char);
                    cur.push(b as char);
                    i += 3;
                    quote = Some((b, true));
                } else {
                    cur.push(b as char);
                    i += 1;
                    quote = Some((b, false));
                }
            }
            b'#' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'(' => {
                paren_depth += 1;
                cur.push('(');
                i += 1;
            }
            b')' => {
                paren_depth = paren_depth.checked_sub(1)?;
                cur.push(')');
                i += 1;
            }
            b'[' => {
                bracket_depth += 1;
                cur.push('[');
                i += 1;
            }
            b']' => {
                bracket_depth = bracket_depth.checked_sub(1)?;
                cur.push(']');
                i += 1;
            }
            b'{' | b'}' | b'`' => return None,
            b'\n' | b';' if paren_depth == 0 && bracket_depth == 0 => {
                let stmt = cur.trim();
                if !stmt.is_empty() {
                    out.push(stmt.to_string());
                }
                cur.clear();
                i += 1;
            }
            _ => {
                let ch = code[i..].chars().next()?;
                cur.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    if quote.is_some() || paren_depth != 0 || bracket_depth != 0 {
        return None;
    }
    let tail = cur.trim();
    if !tail.is_empty() {
        out.push(tail.to_string());
    }
    Some(out)
}

fn parse_py_string_literal(s: &str) -> Option<(String, &str)> {
    let s = s.trim_start();
    let (raw, rest) = if let Some(after) = s.strip_prefix(['r', 'R'])
        && after.starts_with(['\'', '"'])
    {
        (true, after)
    } else if s.starts_with(['\'', '"']) {
        (false, s)
    } else {
        return None;
    };
    let bytes = rest.as_bytes();
    let q = bytes[0];
    let (triple, mut i) = if bytes.len() >= 3 && bytes[1] == q && bytes[2] == q {
        (true, 3)
    } else {
        (false, 1)
    };
    let mut out = String::new();
    while i < bytes.len() {
        if triple && i + 2 < bytes.len() && bytes[i] == q && bytes[i + 1] == q && bytes[i + 2] == q
        {
            return Some((out, &rest[i + 3..]));
        }
        if !triple && bytes[i] == q {
            return Some((out, &rest[i + 1..]));
        }
        if bytes[i] == b'\\' {
            if raw {
                if i + 1 >= bytes.len() || bytes[i + 1] == q {
                    return None;
                }
                out.push('\\');
                i += 1;
                let ch = rest[i..].chars().next()?;
                out.push(ch);
                i += ch.len_utf8();
                continue;
            }
            i += 1;
            if i >= bytes.len() {
                return None;
            }
            match bytes[i] {
                b'\\' => {
                    out.push('\\');
                    i += 1;
                }
                b'\'' => {
                    out.push('\'');
                    i += 1;
                }
                b'"' => {
                    out.push('"');
                    i += 1;
                }
                b'n' => {
                    out.push('\n');
                    i += 1;
                }
                b'r' => {
                    out.push('\r');
                    i += 1;
                }
                b't' => {
                    out.push('\t');
                    i += 1;
                }
                b'0' => {
                    out.push('\0');
                    i += 1;
                }
                b'x' => {
                    let hex = rest.get(i + 1..i + 3)?;
                    let val = u8::from_str_radix(hex, 16).ok()?;
                    if !val.is_ascii() {
                        return None;
                    }
                    out.push(val as char);
                    i += 3;
                }
                _ => return None,
            }
            continue;
        }
        if !triple && matches!(bytes[i], b'\n' | b'\r') {
            return None;
        }
        let ch = rest[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    None
}

fn parse_py_str_concat(s: &str) -> Option<(String, &str)> {
    let (mut acc, mut rest) = parse_py_string_literal(s)?;
    loop {
        let trimmed = rest.trim_start();
        if let Some(after_plus) = trimmed.strip_prefix('+') {
            let (part, next) = parse_py_string_literal(after_plus)?;
            acc.push_str(&part);
            rest = next;
        } else if trimmed.starts_with(['\'', '"'])
            || (trimmed.starts_with(['r', 'R'])
                && trimmed
                    .as_bytes()
                    .get(1)
                    .is_some_and(|b| matches!(b, b'\'' | b'"')))
        {
            let (part, next) = parse_py_string_literal(trimmed)?;
            acc.push_str(&part);
            rest = next;
        } else {
            break;
        }
    }
    Some((acc, rest))
}

fn is_safe_py_ident(s: &str) -> bool {
    !s.is_empty()
        && !s.contains("__")
        && s.as_bytes()[0].is_ascii_alphabetic()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !matches!(
            s,
            "import"
                | "from"
                | "as"
                | "if"
                | "else"
                | "elif"
                | "for"
                | "while"
                | "def"
                | "class"
                | "lambda"
                | "return"
                | "with"
                | "try"
                | "except"
                | "exec"
                | "eval"
                | "open"
                | "compile"
                | "getattr"
                | "setattr"
        )
}

fn split_balanced_call_args(s: &str) -> Option<(&str, &str)> {
    let rest = s.trim_start().strip_prefix('(')?;
    let bytes = rest.as_bytes();
    let mut i = 0;
    let mut depth = 1usize;
    let mut quote: Option<(u8, bool)> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some((q, triple)) = quote {
            if b == b'\\' {
                i += 1;
                if i < bytes.len() {
                    i += rest[i..].chars().next()?.len_utf8();
                }
                continue;
            }
            if triple
                && i + 2 < bytes.len()
                && bytes[i] == q
                && bytes[i + 1] == q
                && bytes[i + 2] == q
            {
                i += 3;
                quote = None;
                continue;
            }
            if !triple && b == q {
                i += 1;
                quote = None;
                continue;
            }
            i += rest[i..].chars().next()?.len_utf8();
            continue;
        }
        match b {
            b'\'' | b'"' => {
                if i + 2 < bytes.len() && bytes[i + 1] == b && bytes[i + 2] == b {
                    i += 3;
                    quote = Some((b, true));
                } else {
                    i += 1;
                    quote = Some((b, false));
                }
            }
            b'(' => {
                depth += 1;
                i += 1;
            }
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some((&rest[..i], &rest[i + 1..]));
                }
                i += 1;
            }
            _ => i += rest[i..].chars().next()?.len_utf8(),
        }
    }
    None
}

fn strip_path_argv1_ctor(
    s: &str,
    has_path_ctor: bool,
    has_pathlib_mod: bool,
    has_sys_mod: bool,
) -> Option<&str> {
    if !has_sys_mod {
        return None;
    }
    let s = s.trim_start();
    let after_name = if has_path_ctor && let Some(r) = s.strip_prefix("Path") {
        r
    } else if has_pathlib_mod && let Some(r) = s.strip_prefix("pathlib.Path") {
        r
    } else {
        return None;
    };
    if !after_name.trim_start().starts_with('(') {
        return None;
    }
    let (inner, rest) = split_balanced_call_args(after_name)?;
    let compact: String = inner.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    (compact == "sys.argv[1]").then_some(rest)
}

fn is_empty_or_utf8_encoding(arg: &str) -> bool {
    let trimmed = arg.trim();
    if trimmed.is_empty() {
        return true;
    }
    let Some((lhs, rhs)) = trimmed.split_once('=') else {
        return false;
    };
    if lhs.trim() != "encoding" {
        return false;
    }
    parse_py_string_literal(rhs).is_some_and(|(enc, tail)| {
        tail.trim().is_empty() && matches!(enc.to_ascii_lowercase().as_str(), "utf-8" | "utf8")
    })
}

fn strip_path_receiver<'a>(
    s: &'a str,
    path_vars: &std::collections::BTreeSet<String>,
    has_path_ctor: bool,
    has_pathlib_mod: bool,
    has_sys_mod: bool,
) -> Option<&'a str> {
    if let Some(after_ctor) = strip_path_argv1_ctor(s, has_path_ctor, has_pathlib_mod, has_sys_mod)
    {
        return Some(after_ctor);
    }
    let s = s.trim_start();
    let ident_len = s
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
        .count();
    let ident = &s[..ident_len];
    if path_vars.contains(ident) {
        Some(&s[ident_len..])
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_py_str_expr<'a>(
    expr: &'a str,
    base_content: &str,
    path_vars: &std::collections::BTreeSet<String>,
    str_vars: &std::collections::BTreeMap<String, String>,
    has_path_ctor: bool,
    has_pathlib_mod: bool,
    has_sys_mod: bool,
    saw_read: &mut bool,
) -> Option<(String, &'a str)> {
    let expr = expr.trim_start();
    let (mut current, mut rest) = if let Some(after_recv) =
        strip_path_receiver(expr, path_vars, has_path_ctor, has_pathlib_mod, has_sys_mod)
        && let Some(after_dot) = after_recv.trim_start().strip_prefix(".read_text")
        && after_dot.trim_start().starts_with('(')
    {
        let (inner, after_call) = split_balanced_call_args(after_dot)?;
        if !is_empty_or_utf8_encoding(inner) {
            return None;
        }
        *saw_read = true;
        (base_content.to_string(), after_call)
    } else {
        let ident_len = expr
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
            .count();
        let ident = &expr[..ident_len];
        let val = str_vars.get(ident)?.clone();
        (val, &expr[ident_len..])
    };

    loop {
        let trimmed = rest.trim_start();
        let Some(after_rep) = trimmed.strip_prefix(".replace") else {
            break;
        };
        if !after_rep.trim_start().starts_with('(') {
            return None;
        }
        let (args_str, after_call) = split_balanced_call_args(after_rep)?;
        let (old, after_old) = parse_py_str_concat(args_str)?;
        let after_comma = after_old.trim_start().strip_prefix(',')?;
        let (new, after_new) = parse_py_str_concat(after_comma)?;
        let tail = after_new.trim();
        if tail.is_empty() {
            current = current.replace(&old, &new);
        } else if let Some(count_str) = tail.strip_prefix(',') {
            let count: usize = count_str.trim().parse().ok()?;
            current = current.replacen(&old, &new, count);
        } else {
            return None;
        }
        rest = after_call;
    }
    Some((current, rest))
}

fn find_top_level_assignment(stmt: &str) -> Option<(&str, &str)> {
    let bytes = stmt.as_bytes();
    let mut i = 0;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut quote: Option<(u8, bool)> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some((q, triple)) = quote {
            if b == b'\\' {
                i += 1;
                if i < bytes.len() {
                    i += stmt[i..].chars().next()?.len_utf8();
                }
                continue;
            }
            if triple
                && i + 2 < bytes.len()
                && bytes[i] == q
                && bytes[i + 1] == q
                && bytes[i + 2] == q
            {
                i += 3;
                quote = None;
                continue;
            }
            if !triple && b == q {
                i += 1;
                quote = None;
                continue;
            }
            i += stmt[i..].chars().next()?.len_utf8();
            continue;
        }
        match b {
            b'\'' | b'"' => {
                if i + 2 < bytes.len() && bytes[i + 1] == b && bytes[i + 2] == b {
                    i += 3;
                    quote = Some((b, true));
                } else {
                    i += 1;
                    quote = Some((b, false));
                }
            }
            b'(' => {
                paren += 1;
                i += 1;
            }
            b')' => {
                paren = paren.checked_sub(1)?;
                i += 1;
            }
            b'[' => {
                bracket += 1;
                i += 1;
            }
            b']' => {
                bracket = bracket.checked_sub(1)?;
                i += 1;
            }
            b'=' if paren == 0 && bracket == 0 => {
                let prev = i.checked_sub(1).and_then(|p| bytes.get(p)).copied();
                let next = bytes.get(i + 1).copied();
                if matches!(
                    prev,
                    Some(b'=' | b'!' | b'<' | b'>' | b'+' | b'-' | b'*' | b'/')
                ) || next == Some(b'=')
                {
                    return None;
                }
                return Some((stmt[..i].trim(), stmt[i + 1..].trim()));
            }
            _ => i += stmt[i..].chars().next()?.len_utf8(),
        }
    }
    None
}

/// Deterministically evaluate a self-contained pure-string inline Python
/// in-place patcher (`Path(sys.argv[1]).read_text()` -> literal `.replace(...)`
/// chain -> `.write_text(...)`). Fails closed (`None`) on any other import,
/// external file read, non-literal expression, or unsupported statement.
fn apply_inline_python_literal_replace(base_content: &str, code: &str) -> Option<String> {
    let stmts = split_python_statements(code)?;
    if stmts.is_empty() || stmts.len() > 32 {
        return None;
    }
    let mut has_path_ctor = false;
    let mut has_pathlib_mod = false;
    let mut has_sys_mod = false;
    let mut path_vars = std::collections::BTreeSet::<String>::new();
    let mut str_vars = std::collections::BTreeMap::<String, String>::new();
    let mut saw_read = false;
    let mut written_out: Option<String> = None;

    for stmt in stmts {
        if written_out.is_some() {
            return None;
        }
        let words: Vec<&str> = stmt.split_whitespace().collect();
        if words == ["from", "pathlib", "import", "Path"] {
            has_path_ctor = true;
            continue;
        }
        if let Some(after_import) = stmt
            .strip_prefix("import")
            .filter(|r| r.starts_with(char::is_whitespace))
        {
            let mods: Vec<&str> = after_import.split(',').map(str::trim).collect();
            if mods.is_empty() {
                return None;
            }
            for m in mods {
                match m {
                    "sys" => has_sys_mod = true,
                    "pathlib" => has_pathlib_mod = true,
                    _ => return None,
                }
            }
            continue;
        }
        if let Some((lhs, rhs)) = find_top_level_assignment(&stmt) {
            if !is_safe_py_ident(lhs) {
                return None;
            }
            if let Some(after_ctor) =
                strip_path_argv1_ctor(rhs, has_path_ctor, has_pathlib_mod, has_sys_mod)
                && after_ctor.trim().is_empty()
            {
                str_vars.remove(lhs);
                path_vars.insert(lhs.to_string());
                continue;
            }
            let (val, rest) = eval_py_str_expr(
                rhs,
                base_content,
                &path_vars,
                &str_vars,
                has_path_ctor,
                has_pathlib_mod,
                has_sys_mod,
                &mut saw_read,
            )?;
            if !rest.trim().is_empty() {
                return None;
            }
            path_vars.remove(lhs);
            str_vars.insert(lhs.to_string(), val);
            continue;
        }
        if let Some(after_recv) = strip_path_receiver(
            &stmt,
            &path_vars,
            has_path_ctor,
            has_pathlib_mod,
            has_sys_mod,
        ) && let Some(after_dot) = after_recv.trim_start().strip_prefix(".write_text")
            && after_dot.trim_start().starts_with('(')
        {
            let (inner, after_call) = split_balanced_call_args(after_dot)?;
            if !after_call.trim().is_empty() {
                return None;
            }
            let (val, rest) = eval_py_str_expr(
                inner,
                base_content,
                &path_vars,
                &str_vars,
                has_path_ctor,
                has_pathlib_mod,
                has_sys_mod,
                &mut saw_read,
            )?;
            let tail = rest.trim();
            if !tail.is_empty()
                && !tail
                    .strip_prefix(',')
                    .is_some_and(is_empty_or_utf8_encoding)
            {
                return None;
            }
            written_out = Some(val);
            continue;
        }
        return None;
    }

    written_out.filter(|_| saw_read)
}

type OwnSpans = Vec<(usize, usize)>;

fn inline_python_literal_patch(simple: &FactsSimple) -> Option<(&FactsWord, String, OwnSpans)> {
    let program = simple.program.as_ref().and_then(base_name)?;
    if !matches!(program, "python" | "python3")
        && !mw_core::command_facts::is_python_interpreter(program)
    {
        return None;
    }
    if !simple.assignments.is_empty() {
        return None;
    }
    let mut i = 0;
    while let Some(word) = simple.args.get(i) {
        if word.literal
            && word.value.len() > 1
            && word.value.starts_with('-')
            && !word.value.starts_with("--")
            && word.value[1..].chars().all(|flag| {
                matches!(
                    flag,
                    'u' | 'B' | 'O' | 'I' | 'E' | 'P' | 'b' | 'd' | 's' | 'S' | 'q'
                )
            })
        {
            i += 1;
            continue;
        }
        break;
    }
    let rest = &simple.args[i..];
    let (target, code, spans) = match rest {
        [dash, target]
            if dash.literal
                && dash.value == "-"
                && !target.raw.starts_with('-')
                && target.expansions.is_empty() =>
        {
            let (body, body_span) = stdin_body(&simple.redirections)?;
            let non_stdin_ok = simple.redirections.iter().all(|r| {
                matches!(
                    r.kind,
                    RedirectionKind::Heredoc | RedirectionKind::Herestring
                ) || harmless_cleanup_redirection(r)
            });
            if !non_stdin_ok {
                return None;
            }
            (
                target,
                body,
                vec![(target.span.start, target.span.end), body_span],
            )
        }
        [c_flag, code_word, target]
            if c_flag.literal
                && c_flag.value == "-c"
                && code_word.literal
                && code_word.expansions.is_empty()
                && !target.raw.starts_with('-')
                && target.expansions.is_empty()
                && simple.redirections.iter().all(harmless_cleanup_redirection) =>
        {
            (
                target,
                code_word.value.clone(),
                vec![
                    (target.span.start, target.span.end),
                    (code_word.span.start, code_word.span.end),
                ],
            )
        }
        _ => return None,
    };
    apply_inline_python_literal_replace("", &code)?;
    Some((target, code, spans))
}

#[allow(clippy::too_many_arguments)]
fn try_fold_in_place_patch(
    out: &mut [WrittenFile],
    path: &Path,
    curr_idx: Option<usize>,
    curr_errexit: bool,
    list: Option<&FactsList>,
    uses: &[MentionUse],
    own_spans: &[(usize, usize)],
    apply: impl FnOnce(&str) -> Option<String>,
) -> bool {
    let (Some(curr_idx), Some(list)) = (curr_idx, list) else {
        return false;
    };
    let Some(existing) = out.iter_mut().find(|f| f.path == path) else {
        return false;
    };
    if !existing.replaces_existing || existing.derived_source.is_some() {
        return false;
    }
    let Some(prev_idx) = existing.writer_pipeline else {
        return false;
    };
    if curr_idx <= prev_idx {
        return false;
    }
    let Some(base_body) = existing.content.as_deref() else {
        return false;
    };
    let file_name = existing.path.file_name().and_then(|n| n.to_str());
    let had_prior_use = uses.iter().any(|(_, raw, res, _)| {
        file_name.is_some_and(|n| use_matches_name(raw, res.as_deref(), n))
    });
    if had_prior_use {
        return false;
    }
    let ops = match list.operators.get(prev_idx..curr_idx) {
        Some(ops) if !ops.is_empty() => ops,
        _ => return false,
    };
    let gated = ops.iter().all(|op| *op == FactsListOp::And)
        || (existing.writer_errexit
            && curr_errexit
            && ops
                .iter()
                .all(|op| matches!(op, FactsListOp::And | FactsListOp::Sequence)));
    if !gated {
        return false;
    }
    let intervening_safe = list.pipelines[(prev_idx + 1)..curr_idx].iter().all(|p| {
        !p.negated
            && matches!(
                p.commands.as_slice(),
                [FactsCommand::Simple(s)] if is_intervening_content_safe(s) && !changes_folder(s)
            )
    });
    if !intervening_safe {
        return false;
    }
    let Some(patched) = apply(base_body) else {
        return false;
    };
    existing.content = Some(patched);
    existing.writer_pipeline = Some(curr_idx);
    existing.writer_errexit = curr_errexit;
    existing.own.extend_from_slice(own_spans);
    true
}

/// Collect gated, single-writer truncating literal heredoc/here-string scripts
/// written and executed in the **same working-directory epoch** after a dynamic
/// `cd` (`CdBase::Unknown`, e.g. `cd "$out"; cat >outcomes.py <<'PY' ... PY\n
/// python3 -IB outcomes.py` or `tmp=$(mktemp -d); cd "$tmp" && cat >p.py <<'EOF'
/// && python3 p.py`).
///
/// Zero filesystem access is performed: the bytes come 100% from the command's
/// own literal heredoc body already visible to the judge. Fail-closed invariants:
/// - `facts.completeness == Complete`, zero parse gaps, single bare filename.
/// - Gated against write failure (`set -e` or `&&` via `existing_replace_is_gated`).
/// - Every mention of the filename passes `mentioned_only_as_uses` (single writer).
/// - Every post-writer use runs in the exact same `cwd_epoch` as the writer, and
///   every intervening pipeline between writer and `last_use` is content-safe
///   (no `cd`, compound, `tar`/`git`/`curl`/runner that could mutate cwd files).
pub(super) fn collect_same_cwd_heredocs(
    text: &str,
    facts: &CommandFacts,
    root: Option<&Path>,
    max_bytes: usize,
) -> Vec<(String, String)> {
    let parsed = parse_tolerant(text, &mut Budget::for_input(text.len()));
    if parsed.budget_exhausted || !parsed.gaps.is_empty() {
        return Vec::new();
    }
    let list = &parsed.list;
    let mut word_mentions: Vec<WordMention> = Vec::new();
    record_list_word_mentions(text, facts, list, false, &mut word_mentions);

    let mut candidates: Vec<(WrittenFile, usize, bool)> = Vec::new();
    let mut raw_uses: Vec<MentionUse> = Vec::new();
    let mut use_epochs: Vec<usize> = Vec::new();
    let mut var_bindings: Vec<VarBinding> = Vec::new();
    let mut prior = PriorUses::default();
    let mut post_cleanup: Vec<((usize, usize), usize)> = Vec::new();
    let mut pipeline_meta: Vec<(usize, bool)> = Vec::with_capacity(list.pipelines.len());

    let mut cwd_settled = true;
    let mut cwd_epoch: usize = 0;
    let mut errexit = false;
    let stays =
        root.is_some_and(|r| super::cd_base::stays_in_start(facts.only_cd_targets.as_deref(), r));

    for (index, pipeline) in list.pipelines.iter().enumerate() {
        prior.record(text, facts, pipeline);
        let ordered = pipeline.commands.len() == 1 && in_order(list, index);
        let pipeline_index = (ordered && !pipeline.negated).then_some(index);
        let start_epoch = cwd_epoch;
        let mut pipe_safe = !pipeline.negated;

        for command in &pipeline.commands {
            let FactsCommand::Simple(simple) = command else {
                pipe_safe = false;
                cwd_settled = false;
                if let FactsCommand::Compound(compound) = command {
                    if compound_may_change_errexit(compound) {
                        errexit = false;
                    }
                } else {
                    errexit = false;
                }
                cwd_epoch += 1;
                continue;
            };
            if !is_intervening_content_safe(simple) {
                pipe_safe = false;
            }
            let known_folder = match folder_of(facts, simple, root) {
                Some(folder) => folder,
                None => (cwd_settled || stays)
                    .then(|| root.map(Path::to_path_buf))
                    .flatten(),
            };
            if known_folder.is_none()
                && pipeline_index.is_some()
                && let Some(program) = simple.program.as_ref().and_then(base_name)
                && let Some((body, body_span)) = stdin_body(&simple.redirections)
            {
                let is_option = |word: &&FactsWord| {
                    word.literal && word.value.starts_with('-') && word.value != "-"
                };
                let operands: Vec<&FactsWord> =
                    simple.args.iter().filter(|word| !is_option(word)).collect();
                let target_word: Option<&FactsWord> = match program {
                    "cat" if operands.iter().all(|w| word_is(w, "-")) => {
                        let last_stdout = simple.redirections.iter().rposition(moves_stdout);
                        last_stdout.and_then(|ri| {
                            let redir = &simple.redirections[ri];
                            (matches!(redir.fd, None | Some(1))
                                && matches!(
                                    redir.kind,
                                    RedirectionKind::Output | RedirectionKind::Clobber
                                ))
                            .then_some(&redir.target)
                        })
                    }
                    "tee"
                        if tee_mode(&simple.args) == TeeMode::Truncate
                            && operands.len() == 1
                            && simple.redirections.iter().all(harmless_cleanup_redirection) =>
                    {
                        Some(operands[0])
                    }
                    _ => None,
                };
                if let Some(target) = target_word
                    && target.literal
                    && target.expansions.is_empty()
                {
                    let bare = target.value.strip_prefix("./").unwrap_or(&target.value);
                    if !bare.is_empty()
                        && bare != "."
                        && bare != ".."
                        && !bare.contains(['/', '\\', '\0'])
                    {
                        let target_span = (target.span.start, target.span.end);
                        if let Some((existing, _, dup)) = candidates
                            .iter_mut()
                            .find(|(wf, _, _)| wf.path == Path::new(bare))
                        {
                            *dup = true;
                            existing.own.push(target_span);
                            existing.own.push(body_span);
                        } else {
                            candidates.push((
                                WrittenFile {
                                    path: PathBuf::from(bare),
                                    content: Some(body),
                                    writer_start: simple.span.start,
                                    writer_pipeline: pipeline_index,
                                    writer_errexit: errexit,
                                    replaces_existing: true,
                                    literal_replace_only: false,
                                    literal_append_only: false,
                                    derived_source: None,
                                    from_proved_scope_cd: false,
                                    own: vec![target_span, body_span],
                                },
                                cwd_epoch,
                                false,
                            ));
                        }
                    }
                }
            } else if known_folder.is_none() && pipeline_index.is_some() {
                fn bare_target(word: &FactsWord) -> Option<&str> {
                    if !word.literal || !word.expansions.is_empty() {
                        return None;
                    }
                    let bare = word.value.strip_prefix("./").unwrap_or(&word.value);
                    (!bare.is_empty()
                        && bare != "."
                        && bare != ".."
                        && !bare.contains(['/', '\\', '\0']))
                    .then_some(bare)
                }
                if let Some((target, code, spans)) = inline_python_literal_patch(simple)
                    && let Some(bare) = bare_target(target)
                    && let Some((wf, wf_epoch, dup)) = candidates
                        .iter_mut()
                        .find(|(wf, _, _)| wf.path == Path::new(bare))
                {
                    let folded = !*dup
                        && *wf_epoch == cwd_epoch
                        && try_fold_in_place_patch(
                            std::slice::from_mut(wf),
                            Path::new(bare),
                            pipeline_index,
                            errexit,
                            Some(list),
                            &raw_uses,
                            &spans,
                            |base| apply_inline_python_literal_replace(base, &code),
                        );
                    if !folded {
                        *dup = true;
                        wf.own.extend(spans);
                    }
                }
            }

            if known_folder.is_none()
                && pipeline_index.is_some()
                && let Some((target, selection)) = inline_selection(simple)
                && let Some((file, epoch, duplicate)) =
                    candidates.iter_mut().find(|(file, _, _)| {
                        file.path
                            == Path::new(target.value.strip_prefix("./").unwrap_or(&target.value))
                    })
                && (*epoch != cwd_epoch
                    || !fold_inline_selection(file, target, selection, list, index, errexit))
            {
                *duplicate = true;
            }
            record_uses(text, facts, simple, index, &mut raw_uses);
            use_epochs.resize(raw_uses.len(), cwd_epoch);
            record_var_bindings(simple, &mut var_bindings);
            if pipeline.commands.len() == 1 && !pipeline.negated {
                record_post_cleanup(simple, index, &mut post_cleanup);
            }
            if ordered && !pipeline.negated {
                update_errexit(simple, &mut errexit);
            } else if simple_may_change_errexit(simple) {
                errexit = false;
            }
            if changes_folder(simple) {
                cwd_settled = false;
                cwd_epoch += 1;
            }
        }
        pipeline_meta.push((start_epoch, pipe_safe && cwd_epoch == start_epoch));
    }

    let mut out = Vec::new();
    for (wf, writer_epoch, dup) in candidates {
        if dup {
            continue;
        }
        let (Some(body), Some(writer_idx), Some(bare)) =
            (wf.content.as_deref(), wf.writer_pipeline, wf.path.to_str())
        else {
            continue;
        };
        let shown_text = format!("{WRITTEN_FROM_COMMAND}\n{body}");
        if shown_text.len() > max_bytes {
            continue;
        }
        if !mentioned_only_as_uses(
            text,
            &wf,
            &raw_uses,
            &var_bindings,
            prior.before(list, &wf, &raw_uses),
            &post_cleanup,
            &word_mentions,
        ) {
            continue;
        }
        if !existing_replace_is_gated(list, &wf, &raw_uses) {
            continue;
        }
        let Some(last_use) = last_later_use_pipeline(&wf, &raw_uses) else {
            continue;
        };
        if !runner_pipeline_stages_safe(list, last_use, &wf, &raw_uses) {
            continue;
        }
        let has_background_by_last_use = list
            .operators
            .iter()
            .take(last_use)
            .any(|op| *op == FactsListOp::Background)
            || (if last_use + 1 < list.pipelines.len() {
                list.operators.get(last_use).copied()
            } else {
                list.trailing_operator
            }) == Some(FactsListOp::Background);
        if has_background_by_last_use
            || list.pipelines[..=last_use]
                .iter()
                .flat_map(|p| &p.commands)
                .any(command_has_shell_mutator)
        {
            continue;
        }
        let all_uses_same_epoch =
            raw_uses
                .iter()
                .enumerate()
                .all(|(i, (span, raw, resolved_name, p_idx))| {
                    if *p_idx > writer_idx
                        && span.0 > wf.writer_start
                        && use_matches_name(raw, resolved_name.as_deref(), bare)
                    {
                        use_epochs.get(i).copied() == Some(writer_epoch)
                    } else {
                        true
                    }
                });
        if !all_uses_same_epoch {
            continue;
        }
        if pipeline_meta.get(last_use).map(|(ep, _)| *ep) != Some(writer_epoch) {
            continue;
        }
        let intervening_safe = ((writer_idx + 1)..last_use)
            .all(|p| pipeline_meta.get(p) == Some(&(writer_epoch, true)));
        if !intervening_safe {
            continue;
        }
        out.push((bare.to_string(), shown_text));
    }
    out
}

/// Retain causally isolated single-writer gated literal heredocs under
/// `Completeness::Partial` (e.g. a trailing `for f in "$E"/*.sh; do bash -n "$f"; done`
/// after `python3 -IB "$E/stage.py"`, or a leading `for pair in ...` before
/// `cat >"$E/prepare.py" <<'PY'`).
///
/// Never retains `derived_source` or un-gated writes, and fails closed if any
/// background `&` or shell mutator (`eval`/`source`/`.`/`alias`/dynamic program)
/// runs at or before `last_use`, or if anything other than a content-safe,
/// folder-preserving top-level `Simple` pipeline runs in `(writer_idx + 1)..last_use`.
pub(super) fn retain_causally_isolated_heredocs(
    text: &str,
    facts: &CommandFacts,
    written: Vec<WrittenFile>,
) -> Vec<WrittenFile> {
    let parsed = parse_tolerant(text, &mut Budget::for_input(text.len()));
    if parsed.budget_exhausted || !parsed.gaps.is_empty() {
        return Vec::new();
    }
    let list = &parsed.list;
    let mut uses: Vec<MentionUse> = Vec::new();
    for (index, pipeline) in list.pipelines.iter().enumerate() {
        for command in &pipeline.commands {
            if let FactsCommand::Simple(simple) = command {
                record_uses(text, facts, simple, index, &mut uses);
            }
        }
    }
    written
        .into_iter()
        .filter(|file| {
            if file.content.is_none() || !file.replaces_existing || file.derived_source.is_some() {
                return false;
            }
            let Some(writer_idx) = file.writer_pipeline else {
                return false;
            };
            let Some(last_use) = last_later_use_pipeline(file, &uses) else {
                return false;
            };
            if last_use <= writer_idx || last_use >= list.pipelines.len() {
                return false;
            }
            let has_background_by_last_use = list
                .operators
                .iter()
                .take(last_use)
                .any(|op| *op == FactsListOp::Background)
                || (if last_use + 1 < list.pipelines.len() {
                    list.operators.get(last_use).copied()
                } else {
                    list.trailing_operator
                }) == Some(FactsListOp::Background);
            if has_background_by_last_use {
                return false;
            }
            if list.pipelines[..=last_use]
                .iter()
                .flat_map(|p| &p.commands)
                .any(command_has_shell_mutator)
            {
                return false;
            }
            let intervening_safe = list.pipelines[(writer_idx + 1)..last_use].iter().all(|p| {
                !p.negated
                    && matches!(
                        p.commands.as_slice(),
                        [FactsCommand::Simple(s)]
                            if is_intervening_content_safe(s) && !changes_folder(s)
                    )
            });
            if !intervening_safe {
                return false;
            }
            runner_pipeline_stages_safe(list, last_use, file, &uses)
        })
        .collect()
}

fn runner_pipeline_stages_safe(
    list: &FactsList,
    last_use: usize,
    file: &WrittenFile,
    uses: &[MentionUse],
) -> bool {
    let Some(pipeline) = list.pipelines.get(last_use) else {
        return false;
    };
    let file_name = file.path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    match pipeline.commands.as_slice() {
        [FactsCommand::Simple(s)] => !changes_folder(s),
        [FactsCommand::Simple(runner), rest @ ..] => {
            let r_span = (runner.span.start, runner.span.end);
            let runner_has_use = uses.iter().any(|(u_span, raw, resolved, p_idx)| {
                *p_idx == last_use
                    && r_span.0 <= u_span.0
                    && u_span.1 <= r_span.1
                    && use_matches_name(raw, resolved.as_deref(), file_name)
            });
            !changes_folder(runner)
                && runner_has_use
                && rest.iter().all(|c| {
                    matches!(
                        c,
                        FactsCommand::Simple(s)
                            if !changes_folder(s) && is_intervening_content_safe(s)
                    )
                })
        }
        _ => false,
    }
}

#[cfg(test)]
#[path = "written_inline_tests.rs"]
mod inline_tests;

#[cfg(test)]
mod prior_stage_tests {
    use super::*;
    use mw_core::command_facts::{Dialect, analyze};

    fn recorded(text: &str) -> Vec<String> {
        let parsed = parse_tolerant(text, &mut Budget::for_input(text.len()));
        assert!(parsed.gaps.is_empty() && !parsed.budget_exhausted);
        assert_eq!(parsed.list.pipelines.len(), 1);
        let facts = analyze(Dialect::PosixShell, text);
        let mut uses = PriorUses::default();
        uses.record(text, &facts, &parsed.list.pipelines[0]);
        uses.inputs
            .into_iter()
            .map(|(a, b)| text[a..b].to_owned())
            .collect()
    }

    #[test]
    fn only_source_operands_receive_credit() {
        for (command, expected) in [
            ("stat --format=%s book.py", vec!["book.py"]),
            ("stat -c %s book.py", vec!["book.py"]),
            ("wc --lines < book.py", vec!["book.py"]),
            (
                "head --lines=2 book.py | tail -n 1 | wc --bytes",
                vec!["book.py"],
            ),
            ("cp -p source.py backup.py", vec!["source.py"]),
            ("cat a.py b.py | wc -mc", vec!["a.py", "b.py"]),
        ] {
            assert_eq!(recorded(command), expected, "{command}");
        }
    }

    #[test]
    fn unproved_stages_and_destinations_never_get_input_credit() {
        for text in [
            "cat source.py | sh",
            "cat source.py | wc -l > report",
            "cat source.py | unknown | wc -l",
            "cat source.py | cp -p a b",
            "cat source.py | head -n value",
            "wc --unrecognized source.py",
            "head -n source.py",
            "stat --format=%s source.py | tee copy",
            "cat source.py |& wc -l",
            "head -n 1 source.py | tail -c 5 | sh",
        ] {
            assert!(recorded(text).is_empty(), "{text}");
        }
    }
}
