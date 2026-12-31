//! Per-evaluation, exact-file grants from the shared command facts.
use super::*;
use crate::judge_context::{
    HydrationCounts, JudgeContext, NotShownCause, NotShownFile, ReferencedScriptSnippet,
    ScriptBudgetRole,
};
use crate::wrapper_client::JudgeToolRequest;
use mw_core::command_facts::syntax::{
    Budget, FactsCommand, FactsList, FactsSimple, FactsWord, parse_tolerant,
};
use mw_core::command_facts::{
    CdBase, CommandFacts, Completeness, CompoundKind, Dialect, FactsCache, ScriptRun,
    heuristic_input,
};
use mw_core::types::ToolCall;

/// Round 3, A (Vellum Sieve/Judge #15328): an executed file of the per-call
/// array is shown whole up to this many bytes, with no line cap.
/// `startup_scripts/binary.sh` (315 lines, 9.3 KB) fits; the prompt's token
/// budget and shed still bound the total.
pub(crate) const EXECUTED_FILE_MAX_BYTES: usize = 32 * 1024;

/// #20224 item 2 (owner, Vellum: one budget governs; a hard backstop goes far
/// above the 320k budget and is named in the audit when hit): the most an
/// executed file is read, whatever the budget. 8 MiB is over six times the
/// whole 320k-token budget (1.28 MB); a file the backstop cuts is counted
/// `script/…/too_large`.
pub(crate) const EXECUTED_FILE_BACKSTOP_BYTES: usize = 8 * 1024 * 1024;

/// Extra bytes fetched past a local read's `bounds.max_bytes` so redaction
/// sees token-pattern secrets and nested fields that straddle the cut before
/// slicing to `bounds` (Sieve #16228, #25366; Wren #25367).
pub(crate) const REDACTION_LOOKAHEAD_BYTES: usize = 8 * 1024;

/// Extra lines fetched past a local read's `bounds.max_lines` so multi-line
/// secrets (e.g. PEM blocks) or nested fields straddling a line cut are still
/// masked whole before slicing to `bounds`.
const REDACTION_LOOKAHEAD_LINES: usize = 128;

/// Safety margin from the wrapper's raw fetch cutoff when heavy secret
/// redaction shrinks a wrapper-truncated lookahead buffer back inside
/// `bounds`: never keep bytes that sat right on the wrapper's truncation edge.
/// Covers every single-line token pattern except an abnormally long (> 512 B)
/// JWT chopped at the fetch edge after heavy upstream shrinkage (which could
/// retain header/payload prefix, never signature); unterminated PEM blocks are
/// masked whole (`redaction.rs`).
const LOOKAHEAD_TAIL_SAFETY_BYTES: usize = 512;

/// Maximum per-read byte bound leaving full [`REDACTION_LOOKAHEAD_BYTES`]
/// headroom inside [`EXECUTED_FILE_BACKSTOP_BYTES`] even when
/// `judge.context_token_budget` is configured above 2,097,152 tokens
/// (Sieve #25372, Wren #25376).
pub(crate) const EXECUTED_FILE_MAX_BOUND_BYTES: usize =
    EXECUTED_FILE_BACKSTOP_BYTES - REDACTION_LOOKAHEAD_BYTES;

/// Widen a local read's `bounds` by the redaction lookahead window (clamped by
/// [`EXECUTED_FILE_BACKSTOP_BYTES`]). Remote reads never call this helper.
pub(super) fn lookahead_read_bounds(
    bounds: crate::wrapper_client::FileReadBounds,
) -> crate::wrapper_client::FileReadBounds {
    crate::wrapper_client::FileReadBounds {
        max_lines: bounds
            .max_lines
            .map(|lines| lines.saturating_add(REDACTION_LOOKAHEAD_LINES)),
        max_bytes: bounds
            .max_bytes
            .saturating_add(REDACTION_LOOKAHEAD_BYTES)
            .min(EXECUTED_FILE_BACKSTOP_BYTES),
    }
}

/// #20224 item 2: how much of an executed file is read whole: the judge's
/// whole token budget in characters, never less than the old 32 KiB
/// ([`EXECUTED_FILE_MAX_BYTES`]) and never more than the backstop minus
/// lookahead headroom ([`EXECUTED_FILE_MAX_BOUND_BYTES`]). A larger file could
/// never be shown whole; within it, the prompt's shedding decides what is shown.
pub(crate) fn executed_file_max_bytes(config: &ModelWardenConfig) -> usize {
    (config.judge.context_token_budget as usize)
        .saturating_mul(4) // characters per token, as `judge_context` counts
        .clamp(EXECUTED_FILE_MAX_BYTES, EXECUTED_FILE_MAX_BOUND_BYTES)
}

/// UI-configured line and byte bounds for scoped file reads (`read_scoped`,
/// external reads, written-in-command scripts, and remote wrapper reads).
/// Honors `judge.script_inspection_lines` (`0` = no line limit) and
/// `judge.context_token_budget` (4 chars/token, bounded by the 8 MiB local
/// safety backstop minus 8 KiB redaction lookahead headroom).
pub(crate) fn scoped_file_read_bounds(
    config: &ModelWardenConfig,
) -> crate::wrapper_client::FileReadBounds {
    let max_lines = (config.judge.script_inspection_lines > 0)
        .then_some(config.judge.script_inspection_lines as usize);
    let max_bytes = (config.judge.context_token_budget as usize)
        .saturating_mul(4)
        .clamp(512, EXECUTED_FILE_MAX_BOUND_BYTES);
    crate::wrapper_client::FileReadBounds {
        max_lines,
        max_bytes,
    }
}

/// Round 3, A: at most this many files of the array are shown per call
/// (it was eight scripts), and at most this many nested candidates are
/// looked at, counted before any file-system call (Wren #15327 (4)).
const ARRAY_CAP: usize = 32;

/// Round 3, A (Vellum #15320: depth 2): a shown shell script searched for
/// the files it runs or passes on.
struct Parent {
    canonical: PathBuf,
    source: String,
    /// The file's own text, never the lines put in front of it for the judge.
    text: String,
    /// 0: a file the call runs. 1: a file one of those runs or passes on, or
    /// that the call passes to one of them. What a level-1 parent names is
    /// shown at level 2 and never searched.
    level: u8,
    /// It was only passed on, never shown to run (Wren #15361).
    passed: bool,
    /// Round 3 (Vellum #20188, case 2): the proved folder it starts in, in
    /// shell spelling ([`JudgeFileGuard::script_start_folder`]); None when
    /// not proved, and always for a file only passed on.
    start: Option<String>,
    /// Test-only (round 10b; Quill #20002, #20005): the parent's own
    /// occurrence ID, carried with it so its children's IDs name it.
    #[cfg(test)]
    id: String,
}

/// Vellum #20895 item 1 (Quill's re-review of dbe67acee): a searched parent
/// runs a file shown as `shown` (not only parses it, nor runs it as a guess
/// after `--`). Kept whatever the parent turns out to be: recorded as run once
/// a chain of these reaches it from a file the call runs.
struct RunEdge {
    parent: PathBuf,
    child: PathBuf,
    shown: String,
    total_bytes: Option<u64>,
    source_shown_bytes: Option<usize>,
    /// The parent runs the child as shell source (Quill #21032): only then
    /// does what the child's text runs run too (`python3 x.sh` runs none of
    /// the shell lines its search found).
    shell: bool,
}

/// Vellum #20895 item 1: whether the call runs `file`; one every start of
/// which only parses it (`bash -n F`) runs nothing (round 3, commit 6).
fn runs_something(file: &ExecutedFile) -> bool {
    file.starts.is_empty() || file.starts.iter().any(|start| !start.parse_only)
}

/// Quill #21103: the ways the call surely runs `file`, its parse-only starts
/// left out, so `bash -n w.sh; python3 w.sh` never runs w.sh as shell source.
/// A file with no recorded start keeps its runs.
fn confirmed_runs(file: &ExecutedFile) -> Vec<ScriptRun> {
    if file.starts.is_empty() {
        return file.runs.clone();
    }
    let mut runs = Vec::new();
    for start in file.starts.iter().filter(|start| !start.parse_only) {
        if !runs.contains(&start.run) {
            runs.push(start.run);
        }
    }
    runs
}

struct ExecutedFile {
    source: String,
    canonical: PathBuf,
    /// How the command runs it (round 3, A: Wren #15333 row 12); only a
    /// file that runs as shell source is searched for nested files.
    runs: Vec<ScriptRun>,
    /// Each way it starts (round 3, A: Vellum #15564): a Python file's data
    /// names follow its interpreter word and the folder it starts in.
    starts: Vec<Start>,
    /// Round 3, A (Vellum #15581): a file run from an assumed folder is read
    /// as the command spells it, so the cd reader labels what is shown.
    read_as: Option<String>,
    /// Round 3 (Vellum #15745): only run inside an `if`, a loop or a `case`,
    /// never surely; shown after every file the call surely runs, labelled
    /// [`MAY_RUN_LABEL`].
    may_run: bool,
    /// Vellum #20443: admitted with the may-run fences but placed from the
    /// call's spelling alone (option A's unplaced absolute file, a `~/`
    /// program word), not from a branch; labelled [`UNPLACED_LABEL`].
    unplaced: bool,
}

/// Round 3 (Vellum #15745, Wren #15747 (5)): what the judge is told about a
/// file the call may run. Weaker than the truth for a first condition, never
/// false.
pub(super) const MAY_RUN_LABEL: &str =
    "inside an `if`, a loop or a `case`: runs only if that part of the call runs";

/// Vellum #20443: what the judge is told about a file shown through the
/// may-run fences that the facts could not place (option A's absolute file,
/// a `~/` program word). [`MAY_RUN_LABEL`] said "inside an `if`, a loop or a
/// `case`", which is false for a file the call runs at top level. Weaker than
/// the truth, never false.
pub(super) const UNPLACED_LABEL: &str = "a file this call runs or may run, found from how the call \
     spells it (an absolute path, or `~/` as this user's home folder), not from where the call runs";

impl ExecutedFile {
    /// The label of a file that may run, if any.
    fn may_run_label(&self) -> Option<&'static str> {
        self.may_run.then_some(if self.unplaced {
            UNPLACED_LABEL
        } else {
            MAY_RUN_LABEL
        })
    }

    /// First non-content-safe command before any start of this file, when any
    /// ran earlier in the command (stale-content label).
    fn prior_writer(&self) -> Option<&str> {
        self.starts
            .iter()
            .find_map(|start| start.prior_writer.as_deref())
    }
}

/// Round 3, commit 6 (Vellum #15995, Wren #15997): an entry the call only
/// syntax-checks says so, shown or not, by the checker's name. Only the
/// call's own entry with no origin yet, spelled as the check's operand, and
/// never on a "not found" note.
fn note_checked(scope: &CommandScope, context: &mut JudgeContext) {
    for script in context.referenced_scripts.iter_mut() {
        if script.level != 0
            || script.origin.is_some()
            || script.content.starts_with(super::written::NOT_FOUND_PREFIX)
        {
            continue;
        }
        if let Some(check) = script
            .path
            .as_deref()
            .and_then(|path| scope.checked.iter().find(|check| check.word == path))
        {
            script.origin = Some(check.note.clone());
        }
    }
}

/// How the command starts an executed file.
#[derive(Clone, PartialEq)]
struct Start {
    run: ScriptRun,
    /// The interpreter word for [`ScriptRun::Interpreter`] (`python3`).
    interpreter: Option<String>,
    base: CdBase,
    /// Round 3, commit 6: the shell only parses the file (`bash -n F`).
    parse_only: bool,
    /// Stale-content label: first non-content-safe command before this start.
    prior_writer: Option<String>,
}

impl Start {
    fn new(run: ScriptRun, program: &str, base: CdBase) -> Self {
        let program = program.rsplit('/').next().unwrap_or(program);
        Self {
            run,
            interpreter: (run == ScriptRun::Interpreter).then(|| program.to_string()),
            base,
            parse_only: false,
            prior_writer: None,
        }
    }

    fn parse_only(mut self, parse_only: bool) -> Self {
        self.parse_only = parse_only;
        self
    }
}

/// Round 3, commit 6's fix (Wren #16041 (2)): the walker's parse-only shape
/// (`walk.rs`, the `ScriptFile` arm) for a start the guard builds from a
/// variable operand: a shell given a literal `-n` (alone, or with `-x` or
/// `-v`, Quill #21032) and the operand, which is its last word (`args` are
/// the words after the program).
fn shell_parse_only(program: &str, args: &[&FactsWord], at: usize) -> bool {
    let program = program.rsplit('/').next().unwrap_or(program);
    let options = args.get(..at).unwrap_or_default();
    if matches!(program, "bash" | "sh" | "dash" | "zsh") {
        return at + 1 == args.len()
            && options.iter().all(|word| word.literal)
            && mw_core::command_facts::shell_options_only_parse(
                options.iter().map(|word| word.value.as_str()),
            );
    }
    if options.iter().all(|word| word.literal) {
        let mut synthetic: Vec<&str> = options.iter().map(|word| word.value.as_str()).collect();
        synthetic.push("script");
        return mw_core::command_facts::interpreter_options_only_parse(program, &synthetic);
    }
    false
}

/// Round 3, A (Wren #15333 row 12, Vellum #15564): whether a file runs as
/// Python, by its interpreter word, else (run directly) by its `#!` line;
/// never by its name. With the folder its relative data names join: the one
/// proved absolute folder every Python start shares, else none.
fn python_start(starts: &[Start], text: &str) -> Option<Option<String>> {
    let python_word =
        |word: &str| mw_core::command_facts::is_python_interpreter(&word.to_ascii_lowercase());
    let shebang = super::nested::shebang_interpreter(text).is_some_and(python_word);
    let python: Vec<&Start> = starts
        .iter()
        .filter(|start| match start.run {
            ScriptRun::Interpreter => start.interpreter.as_deref().is_some_and(python_word),
            ScriptRun::Direct => shebang,
            ScriptRun::Shell => false,
        })
        .collect();
    let first = python.first()?;
    let base = match &first.base {
        CdBase::Proved(folder) if folder.starts_with('/') => Some(folder.clone()),
        _ => None,
    };
    Some(base.filter(|folder| {
        python
            .iter()
            .all(|start| matches!(&start.base, CdBase::Proved(other) if other == folder))
    }))
}

struct PassedScript {
    receiver: PathBuf,
    receiver_source: String,
    source: String,
    canonical: PathBuf,
    /// Round 3, A (Vellum #15726 ruling 1, Wren #15728): a bare name the
    /// call passes, found beside the receiver (`passed_beside`). Shown
    /// when script-like ([`passed_script_like`]), labelled so the judge
    /// knows the script decides whether it runs it, never executed.
    beside: bool,
    /// Test-only (round 10b; Quill #20005): the receiver's argument
    /// positions that pass it, the dedupe's aliases included.
    #[cfg(test)]
    positions: Vec<usize>,
}

/// The extensions a file passed by a bare name must carry, or none and a
/// `#!` line (Vellum #15730 (1); Sieve's list in the commit).
const PASSED_SCRIPT_EXTENSIONS: &[&str] = &[
    "py", "sh", "bash", "zsh", "fish", "ksh", "js", "mjs", "cjs", "ts", "rb", "pl", "ps1", "lua",
];

fn passed_extension(path: &str) -> Option<bool> {
    Path::new(path)
        .extension()
        .and_then(|extension| extension.to_str())
        .map(|extension| {
            PASSED_SCRIPT_EXTENSIONS
                .iter()
                .any(|known| extension.eq_ignore_ascii_case(known))
        })
}

/// Round 3 (Vellum #15622, Sieve #15953 B): #15622's owner and mode checks
/// for a route the fence change opens. The file is owned by the user (`euid`)
/// or root, nobody else may write it, and group write is allowed only for the
/// user's own group (`egid`). Unix only, as its callers (Wren #16021).
#[cfg(unix)]
pub(super) fn owner_and_mode_pass(uid: u32, gid: u32, mode: u32, euid: u32, egid: u32) -> bool {
    (uid == euid || uid == 0) && mode & 0o002 == 0 && (mode & 0o020 == 0 || gid == egid)
}

/// The user and group [`owner_and_mode_pass`] compares a file with: the
/// proxy's effective ids. A test may stand in another user on its thread
/// ([`ids_for_test`]), so a file the test owns reads as someone else's (Vellum
/// #15985: a row per route for the owner test).
#[cfg(unix)]
pub(crate) fn effective_ids() -> (u32, u32) {
    #[cfg(test)]
    if let Some(ids) = IDS_FOR_TEST.with(std::cell::Cell::get) {
        return ids;
    }
    // SAFETY: geteuid and getegid have no preconditions and cannot fail.
    unsafe { (libc::geteuid(), libc::getegid()) }
}

#[cfg(all(test, unix))]
thread_local! {
    static IDS_FOR_TEST: std::cell::Cell<Option<(u32, u32)>> = const { std::cell::Cell::new(None) };
    static INHERITED_PATH_FOR_TEST: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// Stands `ids` in for the effective ids on this test thread (None: the real
/// ones).
#[cfg(all(test, unix))]
pub(crate) fn ids_for_test(ids: Option<(u32, u32)>) {
    IDS_FOR_TEST.with(|cell| cell.set(ids));
}

/// Stands `path` in for the inherited `$PATH` on this test thread without
/// mutating process-global environment variables across parallel test threads.
#[cfg(all(test, unix))]
pub(crate) fn inherited_path_for_test(path: Option<String>) {
    INHERITED_PATH_FOR_TEST.with(|cell| *cell.borrow_mut() = path);
}

#[cfg(unix)]
fn inherited_path_value() -> Option<String> {
    #[cfg(test)]
    if let Some(override_path) = INHERITED_PATH_FOR_TEST.with(|cell| cell.borrow().clone()) {
        return Some(override_path);
    }
    std::env::var("PATH").ok()
}

/// Round 3 (Sieve #15953 B) + Bug 7: whether the regular file at `path` starts
/// with a `#!` line, read through component-pinned `mw_wrapper::open_pinned`
/// without following a final link or blocking on a FIFO/device.
#[cfg(unix)]
fn starts_with_shebang(path: &Path) -> bool {
    super::pinned_fs::starts_with_shebang(path)
}

/// The most resolved variable spellings whose occurrences are counted
/// (`collect_assigned_files`): the token scan keeps at most 32 script entries
/// (`judge_context::MAX_REFERENCED_SCRIPTS`), so no more notes can be replaced.
const ASSIGNED_SPELLINGS_COUNTED: usize = 32;

/// [`CommandScope::assigned_spellings`] from every variable word a join was
/// tried for (`collect_assigned_files`): its token-scan spelling and the
/// admitted file it resolved to.
pub(super) fn settle_assigned_spellings(
    text: &str,
    tried: &[(String, Option<PathBuf>)],
) -> Vec<(String, Option<PathBuf>)> {
    // Sieve #20624: a spelling stands for one file only when every
    // occurrence of it in the text was tried here and resolved to that
    // same admitted file. One in a branch, a comment, `-c` text or a
    // heredoc was not tried, so the count differs and the token scan's
    // note stays. Per spelling: the first outcome, whether every outcome
    // is that same admitted file, and how many were tried (one pass).
    let mut groups: std::collections::HashMap<&str, (Option<&PathBuf>, bool, usize)> =
        std::collections::HashMap::new();
    let mut order: Vec<&str> = Vec::new();
    for (spelling, outcome) in tried {
        match groups.get_mut(spelling.as_str()) {
            Some((first, same, count)) => {
                *same &= outcome.is_some() && outcome.as_ref() == *first;
                *count += 1;
            }
            None => {
                order.push(spelling.as_str());
                groups.insert(spelling.as_str(), (outcome.as_ref(), outcome.is_some(), 1));
            }
        }
    }
    // Sieve #20716: occurrences are counted as substrings, never by a
    // whitespace split, so one glued to other text (`$(… $T/lint.sh)`,
    // `"$T/lint.sh"x`) still counts. A substring count can only be
    // higher than the words tried, which keeps the note. Only a spelling
    // that resolved is counted, and at most `ASSIGNED_SPELLINGS_COUNTED`
    // of them (one scan of the text each): the token scan keeps no more
    // notes than that, and a command of many variable words never costs
    // more than that many scans.
    let mut counted = 0usize;
    order
        .into_iter()
        .map(|spelling| {
            let (first, same, count) = groups[spelling];
            let file = first.filter(|_| {
                same && counted < ASSIGNED_SPELLINGS_COUNTED && {
                    counted += 1;
                    text.matches(spelling).count() == count
                }
            });
            (spelling.to_string(), file.cloned())
        })
        .collect()
}

/// A word as the judge context's token scan spells a script candidate: the
/// raw word with quotes, backquotes and `;` trimmed from both ends
/// (`JudgeContext::hydrate_invoked_scripts`). Used only to find that scan's
/// entry for a word; a spelling that differs finds none, and its note stays.
fn scan_spelling(raw: &str) -> &str {
    raw.trim_matches(|c: char| matches!(c, '"' | '\'' | '`' | ';'))
}

/// Whether a file passed by a bare name is shown: a listed extension, or a
/// `#!` line. A passed file is not run by a word of the call, so no
/// interpreter word can say it is a script (Wren #15728 (2)).
fn passed_script_like(path: &str, content: &str) -> bool {
    passed_extension(path) == Some(true) || super::nested::shebang_interpreter(content).is_some()
}

/// A literal word the call passes as a bare name (`p.py`, `./p.py`): never
/// an option, a path with a folder, `..`, or `NAME=…` (Wren #15728 (3)).
fn bare_passed_name(value: &str) -> Option<&str> {
    let name = value.strip_prefix("./").unwrap_or(value);
    (!name.is_empty()
        && name != "."
        && !name.starts_with('-')
        && !name.contains(['/', '\\', '='])
        && !name.contains(".."))
    .then_some(name)
}

/// Test-only: each granted file as `source may_run=… unplaced=…`, for
/// failure messages that name which route admitted a file. Its rows are
/// Unix only.
#[cfg(all(test, unix))]
pub(super) fn scope_files(scope: &CommandScope) -> Vec<String> {
    scope
        .files
        .iter()
        .map(|file| {
            format!(
                "{} may_run={} unplaced={}",
                file.source, file.may_run, file.unplaced
            )
        })
        .collect()
}

pub(super) struct CommandScope {
    files: Vec<ExecutedFile>,
    /// Literal command-level arguments of an exact executed file. These
    /// are candidates only: neither a read grant nor recursive parents yet.
    passed: Vec<PassedScript>,
    /// Exact files an executed shell script itself runs or passes on
    /// (depth 2), added while that script's text is hydrated.
    nested: std::sync::Mutex<Vec<PathBuf>>,
    /// The call's argument text with its literal absolute assignments
    /// expanded: a shared-temp file is read only when the call names it
    /// (§0a step 5; Sieve #12868 (2)).
    #[cfg(unix)]
    named_text: String,
    /// The judge's folder and not-found answers' source (Vellum #21030):
    /// the call's arguments, kept only when the judge's prompt shows them
    /// (`judge.include_tool_args`, Quill #21166). Their text is made on the
    /// first answer that needs it ([`Self::hint_text`]): masked as the
    /// prompt masks them (Quill #21118), then bounded. Never the raw
    /// arguments: an answer names only what the prompt itself shows.
    #[cfg(unix)]
    hint_arguments: Option<serde_json::Value>,
    #[cfg(unix)]
    hint_text: std::sync::OnceLock<String>,
    /// The files this command writes (§0a step 3 (1)), lexically normal.
    written: Vec<super::written::WrittenFile>,
    /// Under Partial facts, the files the command writes, for the
    /// written-too note only (round 3, A); empty under Complete facts.
    written_noted: Vec<PathBuf>,
    /// The command also writes somewhere the collector cannot name
    /// ([`super::written::Bases::unnamed`]): that write may be any file.
    unnamed_write: bool,
    /// The program word when the call is one simple command alone
    /// ([`super::written::sole_program`]); a pin is endorsed only then.
    sole_program: Option<String>,
    /// Round 3, A (Vellum #15355): the paths this call and the shell scripts
    /// shown for it name literally, and the names they reach through a
    /// variable. Script names are added while each script is hydrated.
    names: std::sync::Mutex<super::data_names::DataNames>,
    /// The `nested` entries found as passed to a program, not run.
    nested_passed: std::sync::Mutex<Vec<PathBuf>>,
    /// The folders its relative names open in (§0a step 9, D-10). None when
    /// the facts are not complete: the names then join the cwd, as before.
    /// On every platform (U28 W1 (b)): off Unix it only refuses.
    pub(super) cd: Option<super::cd_base::CdBases>,
    /// Round 3 (Vellum #15580): the files that configure the tools the call
    /// runs. Never a grant for the judge's own read: each is read once, for
    /// the prompt, or only named.
    configured: Vec<super::configured::ConfiguredFile>,
    /// Round 3, commit 6: the operands of this call's syntax checks that may
    /// carry the "only parses this file" note.
    checked: Vec<super::checked::Checked>,
    /// Bug 5: verified installed npm package metadata for direct
    /// `node .../node_modules/<pkg>/...` runner invocations.
    node_packages: Vec<super::node_pkg::VerifiedNodePackage>,
    /// Round 3 (Vellum #20378, option A): the script files this call runs
    /// that the facts could not place, as the command spells them
    /// (`mw_core::heuristic::unrecorded_local_script_runs`). Each is named
    /// in the prompt as not read in advance, except an absolute one that is
    /// shown.
    not_pre_read: Vec<mw_core::heuristic::UnrecordedScript>,
    /// Wren (gate r2; Sieve #20624): each variable script word this call
    /// joins through its assigned value, as the token scan spells it, with
    /// the one admitted file every occurrence of that spelling resolved to.
    /// None when an occurrence did not resolve, two resolved to different
    /// files, or the spelling also stands where no join was tried. The token
    /// scan's "not looked up" entry for a spelling with a file is replaced by
    /// that file's whole read, never shown beside it.
    assigned_spellings: Vec<(String, Option<PathBuf>)>,
    /// Bug 3b: `UnsafePath` runs proven on local disk to resolve their
    /// interpreter identically to a safe system directory (always empty in
    /// remote mode or off Unix).
    waived_unsafe_paths: Vec<mw_core::command_facts::UnplacedRun>,
    /// Gated single-writer literal heredoc/here-string scripts written and run
    /// in the same working-directory epoch after a dynamic `cd`.
    same_cwd_heredocs: Vec<(String, String)>,
}

struct Admission {
    candidate: String,
    read_path: String,
    external: bool,
    /// Admitted as the agent's own file in a shared temporary folder (§0a
    /// step 5), not as an executed file: read through the wrapper's
    /// own-temp primitive, which checks the opened file again.
    own_temp: bool,
    /// Round 3, A: a data file outside the root that this call or a shown
    /// script names literally (Vellum #15355), granted because the judge asked
    /// for it. Read through the 200-line projection, never whole, and never a
    /// parent for discovery.
    data: bool,
    /// A file this command writes, shown from the command text and never
    /// read from disk (§0a step 3 (1)): the label line, then the body when
    /// the command carries it.
    written: Option<String>,
    /// Capability-pinned `(canonical, File)` opened immediately after policy
    /// validation for local workspace reads so `LoopbackWrapper` consumes that
    /// exact FD without re-canonicalizing (Bug 5).
    opened: Option<(PathBuf, std::fs::File)>,
    /// Typed open error observed during pinned open (e.g. `IsADirectory`),
    /// surfaced through `read_scoped_candidate_with_bounds` so folder/missing
    /// answers run consistently without a second pathname open.
    open_error: Option<std::io::Error>,
}

impl CommandScope {
    /// An exact file this command executes, or one a script it executes runs
    /// or passes on.
    pub(super) fn admits(&self, canonical: &Path) -> bool {
        self.files.iter().any(|file| file.canonical == canonical)
            || self
                .nested
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .iter()
                .any(|path| path == canonical)
    }

    /// Round 3, A (Vellum #15581): a file the call runs from an assumed
    /// folder, admitted under W-02's checks.
    ///
    /// Unix-only: its sole caller is `cd_base`'s unix `cd_read` path (the
    /// Windows arm refuses an unjoined relative name instead), so on Windows it
    /// would be dead code.
    #[cfg(unix)]
    pub(super) fn admits_assumed(&self, canonical: &Path) -> bool {
        self.files
            .iter()
            .any(|file| file.read_as.is_some() && file.canonical == canonical)
    }

    /// Round 3, A (Wren #15361/#15366 (7), Vellum #15363 (1)/#15367 (7)): a
    /// file a shown script passes to a program, or the call passes to a
    /// script, which neither this call nor any shown script is known to run.
    #[cfg(unix)] // sole caller is the unix shared-temp block at `admit`
    fn only_passed(&self, canonical: &Path) -> bool {
        !self.files.iter().any(|file| file.canonical == canonical)
            && (self
                .passed
                .iter()
                .any(|passed| passed.canonical == canonical)
                || self
                    .nested_passed
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .iter()
                    .any(|path| path == canonical))
    }

    fn names(&self) -> std::sync::MutexGuard<'_, super::data_names::DataNames> {
        self.names
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The text the judge's folder and not-found answers are drawn from
    /// (Vellum #21030): the call's arguments as `mask` masks them (Quill
    /// #21118), flattened with its known values written in, at most `limit`
    /// bytes read and written ([`super::own_temp::named_text_within`], Quill
    /// #21166). Empty when the prompt does not show the arguments. Made once.
    #[cfg(unix)]
    pub(super) fn hint_text(
        &self,
        mask: impl FnOnce(&serde_json::Value) -> serde_json::Value,
        limit: usize,
    ) -> &str {
        self.hint_text.get_or_init(|| {
            self.hint_arguments
                .as_ref()
                .map_or_else(String::new, |arguments| {
                    super::own_temp::named_text_within(&mask(arguments), limit)
                })
        })
    }

    /// `call_literal` / `script_literal` when this call or a shown script
    /// names `candidate` as a literal path word.
    ///
    /// Unix-only: both callers are `#[cfg(unix)]` (the shared-temp admission
    /// block here, and `cd_base`'s unix `cd_read`). The production
    /// `origin_of` path reaches the same data through `names().origin`, which is
    /// why `data_names::literal_origin` stays ungated.
    #[cfg(unix)]
    pub(super) fn literal_origin(&self, candidate: &Path) -> Option<&'static str> {
        self.names().literal_origin(candidate)
    }

    /// Round 3 (Wren #15967): the folder and the name of a call join under a
    /// `cd` on its own line, for `candidate` spelled as that join.
    /// Unix-only: `cd_base`'s unix `after_cd_absolute` is the sole caller (the
    /// Windows arm does not join a `cd` folder, U28 W1 (b)).
    #[cfg(unix)]
    pub(super) fn after_cd_join(&self, candidate: &Path) -> Option<(String, String)> {
        self.names().after_cd_join(candidate)
    }

    /// Where a path the judge asked for came from, when named at all.
    pub(super) fn origin_of(&self, candidate: &Path) -> Option<&'static str> {
        self.names().origin(candidate)
    }

    /// Add the names of a shell script shown for this call.
    pub(super) fn add_script_names(&self, text: &str) {
        let facts = FactsCache::new().get(Dialect::PosixShell, text);
        self.names().add_script(text, &facts);
    }

    /// Round 3, A (Vellum #15564, #15567): add the literal data names of a
    /// Python file shown for this call; a relative one joins `base`, the
    /// proved absolute folder the interpreter starts in.
    pub(super) fn add_python_names(&self, text: &str, base: Option<&str>) {
        use mw_core::python_hazards::{PythonDataNames, python_data_names};
        let names = match python_data_names(text) {
            PythonDataNames::Names(names) | PythonDataNames::MovesFolder(names) => names,
            PythonDataNames::Nothing => return,
        };
        self.names().add_python(&names, base);
    }

    /// The file this command writes at `candidate`, if any.
    fn written_at(&self, candidate: &Path) -> Option<&super::written::WrittenFile> {
        written_at_slice(&self.written, candidate)
    }

    /// The command writes `candidate` (for the written-too note), under
    /// Complete facts or, through [`Self::written_noted`], Partial ones.
    fn writes(&self, candidate: &Path) -> bool {
        self.written_at(candidate).is_some()
            || (!super::written::through_dot_dot(candidate)
                && self
                    .written_noted
                    .contains(&super::written::normal(candidate)))
    }

    /// Whether a file this command writes may be the existing file `target`
    /// (canonical) under another spelling (Quill #22933): see
    /// [`write_overlap`]. `refused` is the guard's path boundary.
    fn may_write(&self, target: &Path, refused: impl Fn(&Path) -> bool) -> WriteOverlap {
        match write_overlap(
            target,
            self.written
                .iter()
                .map(|file| file.path.as_path())
                .chain(self.written_noted.iter().map(PathBuf::as_path)),
            refused,
        ) {
            WriteOverlap::None if self.unnamed_write => WriteOverlap::Unresolved,
            overlap => overlap,
        }
    }

    /// A test's write the collector would record, here one no Unix spelling
    /// reaches (a Windows share), to pin the boundary's wiring end to end.
    /// Linux-only: its only caller is `binary_facts_tests`, which is
    /// `cfg(target_os = "linux")`.
    #[cfg(all(test, target_os = "linux"))]
    pub(super) fn note_written_for_test(&mut self, path: PathBuf) {
        self.written_noted.push(path);
    }
}

/// Find the command-written file matching `candidate`, refusing any `..`
/// spelling (Wren #13312 (B)).
fn written_at_slice<'a>(
    written: &'a [super::written::WrittenFile],
    candidate: &Path,
) -> Option<&'a super::written::WrittenFile> {
    if super::written::through_dot_dot(candidate) {
        return None;
    }
    let candidate = super::written::normal(candidate);
    written.iter().find(|file| file.path == candidate)
}

/// How the files a command writes relate to one existing file: a link or a
/// folder link to it, or a hard link (same device and inode), is `Same`; a
/// written path that cannot be resolved now (an ancestor that does not exist
/// yet may be created as a link, a dangling link may be repointed) is
/// `Unresolved`. Only a written path that resolves to another file, or a new
/// file in an existing folder, cannot be it.
///
/// Quill #22963: the guard's path boundary (`refused`: a network share or
/// device off the agent's root) runs on each path before any file-system call
/// on it, so a destination it refuses is never probed and counts as
/// `Unresolved`; so does a path that resolves to such a place.
///
/// Off Unix (Quill #22979) `canonicalize` and `metadata` open through links
/// before their result can be checked, and there is no guarded resolver, so
/// no file-system call is made: any recorded write may be the file.
#[cfg(not(unix))]
pub(super) fn write_overlap<'a>(
    target: &Path,
    written: impl IntoIterator<Item = &'a Path>,
    refused: impl Fn(&Path) -> bool,
) -> WriteOverlap {
    let _ = (target, refused);
    if written.into_iter().next().is_some() {
        WriteOverlap::Unresolved
    } else {
        WriteOverlap::None
    }
}

#[cfg(unix)]
pub(super) fn write_overlap<'a>(
    target: &Path,
    written: impl IntoIterator<Item = &'a Path>,
    refused: impl Fn(&Path) -> bool,
) -> WriteOverlap {
    let target_identity = probe(target, file_identity);
    let mut overlap = WriteOverlap::None;
    for written in written {
        if refused(written) {
            overlap = WriteOverlap::Unresolved;
            continue;
        }
        match probe(written, Path::canonicalize) {
            Ok(resolved) if resolved == target => return WriteOverlap::Same,
            Ok(resolved) if refused(&resolved) => overlap = WriteOverlap::Unresolved,
            Ok(resolved) => {
                if target_identity.is_some_and(|id| probe(&resolved, file_identity) == Some(id)) {
                    return WriteOverlap::Same;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                // A dangling link, or a folder that does not exist yet.
                let new_file_in_a_folder = probe(written, Path::symlink_metadata).is_err()
                    && written.parent().is_some_and(|parent| {
                        !refused(parent)
                            && probe(parent, Path::canonicalize).is_ok_and(|folder| {
                                !refused(&folder) && probe(&folder, Path::is_dir)
                            })
                    });
                if !new_file_in_a_folder {
                    overlap = WriteOverlap::Unresolved;
                }
            }
            Err(_) => overlap = WriteOverlap::Unresolved,
        }
    }
    overlap
}

/// Every file-system call [`write_overlap`] makes, so a test can prove that a
/// refused destination is never touched.
#[cfg(unix)]
fn probe<T>(path: &Path, call: impl FnOnce(&Path) -> T) -> T {
    #[cfg(test)]
    WRITE_PROBES.with(|probes| probes.borrow_mut().push(path.to_path_buf()));
    call(path)
}

#[cfg(all(test, unix))]
thread_local! {
    /// The paths [`probe`] touched on this thread.
    pub(super) static WRITE_PROBES: std::cell::RefCell<Vec<PathBuf>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// How the files a command writes relate to one existing file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WriteOverlap {
    /// No written path can be it.
    None,
    /// A written path resolves to it (another spelling, a link, a hard link).
    Same,
    /// A written path cannot be resolved now, or the boundary refuses it, so
    /// it may be it.
    Unresolved,
}

/// A label, binary description, unavailable note, or write projection cannot
/// stand in for a live input. Test the original text before stripping labels.
fn usable_text(text: &str) -> bool {
    !super::written::is_unavailable(text)
        && !super::binary_facts::is_facts(text)
        && !text.starts_with(mw_wrapper::file_inspect::NON_UTF8_NOTE)
        && !text.starts_with(super::written::WRITTEN_LABEL_PREFIX)
        && !text.starts_with(super::written::STALE_CONTENT_PREFIX)
        && !text.starts_with(super::written::CD_LABEL_PREFIX)
        && !text
            .chars()
            .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'))
}

/// The file's device and inode.
#[cfg(unix)]
fn file_identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path)
        .ok()
        .map(|meta| (meta.dev(), meta.ino()))
}

impl JudgeFileGuard<'_> {
    /// Legacy callers retain their existing guard contract; the production
    /// judge stage always binds this stricter scope to the current tool call.
    pub(crate) fn for_command(mut self, call: &ToolCall, cache: &FactsCache) -> Self {
        let mut files = Vec::new();
        let mut passed = Vec::new();
        let mut written = Vec::new();
        let mut written_noted = Vec::new();
        let mut unnamed_write = false;
        let mut sole_program = None;
        let mut names = super::data_names::DataNames::default();
        let mut cd = None;
        let mut configured = Vec::new();
        let mut checked = Vec::new();
        let mut node_packages = Vec::new();
        let mut not_pre_read = Vec::new();
        let mut assigned_spellings = Vec::new();
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut waived_unsafe_paths = Vec::new();
        let mut same_cwd_heredocs = Vec::new();
        if self.share
            && let Some((Dialect::PosixShell, text)) = heuristic_input(call)
        {
            let facts = cache.get(Dialect::PosixShell, &text);
            not_pre_read = mw_core::heuristic::unrecorded_local_script_runs(&facts);
            // Round 3, A: only words that map to an execution the facts
            // describe count, so this holds for incomplete facts too.
            names = super::data_names::DataNames::for_call(&text, &facts);
            // §0a step 3 (1): the files this command writes, under the same
            // completeness gate as its executed files.
            let refused = |path: &Path| self.write_destination_refused(path);
            let bases = super::written::Bases {
                root: self.root.as_ref().ok().map(PathBuf::as_path),
                home: self.home.as_deref(),
                refused: &refused,
                unnamed: std::cell::Cell::new(false),
            };
            if facts.completeness == Completeness::Complete {
                written = super::written::collect(&text, &facts, &bases);
                same_cwd_heredocs = super::written::collect_same_cwd_heredocs(
                    &text,
                    &facts,
                    bases.root,
                    self.executed_max_bytes,
                );
                cd = Some(super::cd_base::CdBases::from_facts(&facts));
            } else {
                // Round 3, A (Vellum #15499): a file the call resolves through
                // the literal scope can be shown under Partial facts too
                // (`bash $R`), so the note that the call also writes it must
                // reach it. Retain only causally isolated gated heredocs in
                // `written` (never un-gated writes or `derived_source`), while
                // keeping every written path in `written_noted`.
                let partial_written = super::written::collect(&text, &facts, &bases);
                written_noted = partial_written
                    .iter()
                    .map(|file| file.path.clone())
                    .collect();
                written = super::written::retain_causally_isolated_heredocs(
                    &text,
                    &facts,
                    partial_written,
                );
                same_cwd_heredocs = super::written::collect_same_cwd_heredocs(
                    &text,
                    &facts,
                    bases.root,
                    self.executed_max_bytes,
                );
            }
            unnamed_write = bases.unnamed.get();
            sole_program = super::written::sole_program(&text);
            // A variable word resolves through the literal scope, which the
            // command facts need not be complete for: a dynamic program word
            // is exactly what makes them incomplete, and the scope is proved
            // by the command text itself.
            assigned_spellings = self.collect_assigned_files(&text, &facts, &written, &mut files);
            // Bug 3a / 7-day corpus: admit gated literal heredoc/here-string
            // scripts (`WRITTEN_FROM_COMMAND`, Complete or causally isolated
            // Partial) and verified single-source `derived_source` scripts
            // (Complete only, including after a gated literal-scope `cd "$VAR"`)
            // so they hydrate whole even if not on disk yet or behind `PriorWriter`.
            for unplaced in facts.derived.unplaced_runs.iter().take(64) {
                if unplaced.cause != mw_core::command_facts::UnplacedRunCause::PriorWriter {
                    continue;
                }
                let raw_source = unplaced.joined.as_deref().unwrap_or(&unplaced.path);
                #[cfg(unix)]
                let cd_joined = (!Path::new(raw_source).is_absolute())
                    .then(|| {
                        cd.as_ref()
                            .and_then(|bases| bases.of_name(raw_source))
                            .and_then(|(base, elsewhere)| {
                                if elsewhere {
                                    return None;
                                }
                                match base {
                                    CdBase::Proved(dir)
                                    | CdBase::Assumed(dir)
                                    | CdBase::AssumedAfterChanges(dir) => {
                                        super::cd_base::plain_join(&dir, raw_source)
                                    }
                                    _ => None,
                                }
                            })
                    })
                    .flatten();
                #[cfg(not(unix))]
                let cd_joined: Option<String> = None;
                let proved_scope_source = if facts.completeness == Completeness::Complete
                    && cd_joined.is_none()
                    && !Path::new(raw_source).is_absolute()
                {
                    let bare = raw_source.strip_prefix("./").unwrap_or(raw_source);
                    if !bare.is_empty()
                        && bare != "."
                        && bare != ".."
                        && !bare.contains(['/', '\\', '\0'])
                    {
                        let mut matches = written.iter().filter(|file| {
                            file.path.file_name().and_then(|n| n.to_str()) == Some(bare)
                        });
                        match (matches.next(), matches.next()) {
                            (Some(file), None) if file.from_proved_scope_cd => {
                                file.path.to_str().map(str::to_string)
                            }
                            _ => None,
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };
                let source = cd_joined
                    .as_deref()
                    .or(proved_scope_source.as_deref())
                    .unwrap_or(raw_source);
                let Some(candidate) = self.candidate(source) else {
                    continue;
                };
                let exists = std::fs::symlink_metadata(&candidate).is_ok();
                let admit_prior_writer =
                    written_at_slice(&written, &candidate).is_some_and(|file| {
                        (facts.completeness == Completeness::Complete
                            && file.derived_source.is_some()
                            && (!exists || self.local_replacement_target(&file.path)))
                            || super::written::shown(file, exists).is_some_and(|shown_text| {
                                shown_text.starts_with(super::written::WRITTEN_FROM_COMMAND)
                                    && shown_text.len() <= self.executed_max_bytes
                            })
                    });
                if admit_prior_writer {
                    let start = Start::new(ScriptRun::Direct, "", CdBase::Start);
                    self.admit_executed_file(&mut files, &written, source, &[start]);
                    let only_prior_writer = facts
                        .derived
                        .unplaced_runs
                        .iter()
                        .filter(|other| other.path == unplaced.path)
                        .all(|other| {
                            other.cause == mw_core::command_facts::UnplacedRunCause::PriorWriter
                        });
                    if only_prior_writer
                        && (proved_scope_source.is_some()
                            || facts.completeness != Completeness::Complete)
                    {
                        let bare_unplaced =
                            unplaced.path.strip_prefix("./").unwrap_or(&unplaced.path);
                        not_pre_read.retain(|script| {
                            let s_bare = script.path.strip_prefix("./").unwrap_or(&script.path);
                            script.path != unplaced.path
                                && s_bare != bare_unplaced
                                && Some(script.path.as_str()) != unplaced.joined.as_deref()
                        });
                    }
                }
            }
            if facts.completeness == Completeness::Complete {
                self.collect_executed(&text, &facts, &written, &mut files, &mut passed);
                // Bug 3b: in strictly local Unix mode (`!remote_mode && !inner.is_remote()`),
                // verify `UnsafePath` interpreter invocations on disk. Only when every
                // preceding `PATH` entry passes ownership/mode/boundary/non-write/NotFound
                // checks AND both effective and inherited `PATH` resolve the interpreter
                // to a safe system dir do we admit the script and waive `UnsafePath`.
                #[cfg(unix)]
                if !self.remote_mode && !self.inner.is_remote() {
                    for unplaced in facts.derived.unplaced_runs.iter().take(64) {
                        let mw_core::command_facts::UnplacedRunCause::UnsafePath { .. } =
                            &unplaced.cause
                        else {
                            continue;
                        };
                        let Some(detail) = &unplaced.unsafe_path_proof else {
                            continue;
                        };
                        let source = unplaced.joined.as_deref().unwrap_or(&unplaced.path);
                        let base_ok = source.starts_with('/')
                            || matches!(detail.base, CdBase::Start | CdBase::Proved(_));
                        if !base_ok
                            || !self.verify_unsafe_path_detail(
                                detail,
                                &written,
                                &written_noted,
                                unnamed_write,
                            )
                        {
                            continue;
                        }
                        let interpreter = detail
                            .programs
                            .last()
                            .map(String::as_str)
                            .unwrap_or_default();
                        let start = Start::new(detail.run, interpreter, detail.base.clone());
                        self.admit_executed_file(&mut files, &written, source, &[start]);
                        waived_unsafe_paths.push(unplaced.clone());
                        not_pre_read.retain(|script| {
                            script.path != unplaced.path
                                && Some(script.path.as_str()) != unplaced.joined.as_deref()
                        });
                    }
                }
                // Local wrapper only (Vellum #15585); compiled cross-platform (Bug 13).
                if !self.inner.is_remote()
                    && let Ok(root) = &self.root
                {
                    configured =
                        super::configured::collect(&text, &facts, root, self.home.as_deref());
                }
                checked = super::checked::checked(&text, &facts);
                if !self.inner.is_remote() {
                    let writes_node_modules = unnamed_write
                        || written
                            .iter()
                            .any(|w| super::node_pkg::path_touches_node_modules(&w.path))
                        || written_noted
                            .iter()
                            .any(|p| super::node_pkg::path_touches_node_modules(p));
                    node_packages = super::node_pkg::collect(
                        &text,
                        &facts,
                        self.root.as_ref().ok().map(PathBuf::as_path),
                        self.relative_caveat.is_some(),
                        writes_node_modules,
                    );
                }
                // A listed runner's command after `--` is an executed
                // command of its own: its program word and its script
                // operands get the same grant as a top-level command.
                // After-0.2.0 item 2 (b) (Vellum #25490): a listed runner
                // inside that command is unwrapped too, to the heuristics'
                // own depth, so both unwraps reach the same commands
                // (`ctl lock A -- ctl lock B -- bash $S/x.sh`).
                let unwrap = |facts: &CommandFacts| -> Vec<String> {
                    facts
                        .executions
                        .iter()
                        .filter_map(|execution| {
                            mw_core::heuristic::visible_runner_inner_command(
                                execution,
                                &self.visible_runners,
                            )
                        })
                        .collect()
                };
                let mut level = unwrap(&facts);
                for _ in 0..mw_core::heuristic::MAX_VISIBLE_WRAPPER_DEPTH {
                    let mut next = Vec::new();
                    for inner in &level {
                        let inner_facts = cache.get(Dialect::PosixShell, inner);
                        if inner_facts.completeness == Completeness::Complete {
                            self.collect_executed(
                                inner,
                                &inner_facts,
                                &written,
                                &mut files,
                                &mut passed,
                            );
                            next.extend(unwrap(&inner_facts));
                        }
                    }
                    level = next;
                }
            } else {
                // §0a step 4 (W-21): one part the facts can't follow no
                // longer drops every executed file the command visibly runs.
                self.collect_executed_incomplete(&text, &facts, &written, &mut files);
            }
            // Round 3 (Vellum #20378, option A): an absolute file the facts
            // could not place names that file wherever the command runs. It
            // is shown as one that may run, through the may-run fences
            // (owner and mode, no link, the shared-temp rules), so the judge
            // can read it. A relative one's folder is unknown: it is only
            // named ([`Self::note_not_pre_read`]). Vellum #20443: so is a
            // `~/` program word the walker read as this shell's user home
            // (`home_rest`), in the home folder `~` names for the judge's
            // own reads.
            #[cfg(unix)]
            for (script, path) in not_pre_read
                .iter()
                // Sieve #13137 (i): a function body's, a remote or an
                // argument command's file, and one run in another root or
                // folder, is only named, never shown.
                .filter(|script| script.placed_by_spelling)
                .filter_map(|script| Some((script, self.not_pre_read_path(script)?)))
                .take(64)
            {
                let start = Start {
                    run: if script.interpreter.is_some() {
                        ScriptRun::Interpreter
                    } else {
                        ScriptRun::Direct
                    },
                    interpreter: script.interpreter.clone(),
                    base: CdBase::Unknown,
                    parse_only: false,
                    prior_writer: None,
                };
                if self.admit_may_run_file(&mut files, &path, start)
                    && let Some(file) = files.last_mut()
                {
                    file.unplaced = true;
                }
            }
        } else if self.share
            && let Some((dialect @ (Dialect::PowerShell | Dialect::WindowsCmd), text)) =
                heuristic_input(call)
        {
            // Bug 13: bounded PowerShell/WindowsCmd script-argument extraction.
            // Keep `Completeness::Partial([UnparsedDialect])` fail-closed while
            // hydrating workspace-contained invoked scripts for the Judge.
            let facts = cache.get(dialect, &text);
            if let Ok(root) = self.root.as_ref() {
                let limit = self.containment(root);
                for script in facts.derived.script_files_executed.iter().take(32) {
                    if let Some(candidate) = self.candidate(script)
                        && lexically_contained(limit, &candidate)
                        && candidate
                            .canonicalize()
                            .is_ok_and(|real| real.starts_with(limit))
                    {
                        self.admit_executed_file(
                            &mut files,
                            &[],
                            script,
                            &[Start::new(ScriptRun::Direct, script, CdBase::Start)],
                        );
                    }
                }
            }
        }
        self.command_scope = Some(CommandScope {
            files,
            passed,
            nested: std::sync::Mutex::new(Vec::new()),
            // Wren #13927: a name a command runs after `cd S &&` is named as
            // `S/name` (Sieve #13923).
            #[cfg(unix)]
            named_text: cd.as_ref().map_or_else(
                || super::own_temp::named_text(&call.arguments),
                |cd| {
                    let mut text = super::own_temp::named_text(&call.arguments);
                    for join in cd.proved_joins() {
                        text.push('\n');
                        text.push_str(&join);
                    }
                    text
                },
            ),
            #[cfg(unix)]
            hint_arguments: self.show_arguments.then(|| call.arguments.clone()),
            #[cfg(unix)]
            hint_text: std::sync::OnceLock::new(),
            written,
            written_noted,
            unnamed_write,
            sole_program,
            names: std::sync::Mutex::new(names),
            nested_passed: std::sync::Mutex::new(Vec::new()),
            cd,
            configured,
            checked,
            node_packages,
            not_pre_read,
            assigned_spellings,
            waived_unsafe_paths,
            same_cwd_heredocs,
        });
        self
    }

    /// Bug 3b: `UnsafePath` entries verified on local disk as resolving to the
    /// exact same safe system interpreter.
    pub(crate) fn waived_unsafe_paths(&self) -> &[mw_core::command_facts::UnplacedRun] {
        if self.remote_mode || self.inner.is_remote() {
            return &[];
        }
        self.command_scope
            .as_ref()
            .map_or(&[], |scope| scope.waived_unsafe_paths.as_slice())
    }

    /// Bug 3b: strictly local Unix verification that an `UnsafePath`
    /// interpreter invocation resolves every `PATH`-looked-up program
    /// identically to a safe system directory (`SAFE_INTERPRETER_PATH_DIRS`).
    #[cfg(unix)]
    fn verify_unsafe_path_detail(
        &self,
        detail: &mw_core::command_facts::UnsafePathDetail,
        written: &[super::written::WrittenFile],
        written_noted: &[PathBuf],
        unnamed_write: bool,
    ) -> bool {
        use mw_core::command_facts::{SAFE_INTERPRETER_PATH_DIRS, UnsafePathEntry};
        use std::os::unix::fs::MetadataExt;

        if self.remote_mode || self.inner.is_remote() {
            return false;
        }
        if detail.other_authority_tainted
            || detail.prior_write_hits_entry
            || unnamed_write
            || detail.run != ScriptRun::Interpreter
            || detail.programs.is_empty()
            || detail.entries.is_empty()
        {
            return false;
        }
        if detail.programs.iter().any(|prog| {
            prog.is_empty() || prog == "." || prog == ".." || prog.contains(['/', '\0'])
        }) {
            return false;
        }
        let Ok(root) = self.root.as_ref() else {
            return false;
        };
        let (uid, gid) = effective_ids();
        let mut active_dirs: Vec<PathBuf> = vec![root.clone()];
        let limit = self.containment(root);
        if limit != root.as_path() {
            active_dirs.push(limit.to_path_buf());
        }
        if let Some(active) = detail.active_dir.as_deref().filter(|d| !d.is_empty()) {
            let active_path = if Path::new(active).is_absolute() {
                PathBuf::from(active)
            } else {
                root.join(active)
            };
            let norm = super::written::normal(&active_path);
            if !active_dirs.contains(&norm) {
                active_dirs.push(norm.clone());
            }
            if let Ok(canon) = active_path.canonicalize()
                && !active_dirs.contains(&canon)
            {
                active_dirs.push(canon);
            }
        }
        let inside_active = |path: &Path| {
            active_dirs
                .iter()
                .any(|active| path == active || path.starts_with(active))
        };
        let written_touches = |dir: &Path, canon: Option<&Path>| {
            written
                .iter()
                .map(|file| file.path.as_path())
                .chain(written_noted.iter().map(PathBuf::as_path))
                .any(|w| {
                    if w == dir || w.starts_with(dir) || dir.starts_with(w) {
                        return true;
                    }
                    if let Some(c) = canon {
                        if w == c || w.starts_with(c) || c.starts_with(w) {
                            return true;
                        }
                        if let Ok(wc) = w.canonicalize()
                            && (wc == c || wc.starts_with(c) || c.starts_with(&wc))
                        {
                            return true;
                        }
                    }
                    false
                })
        };
        let inherited_path = inherited_path_value();
        let mut effective_entries: Vec<(String, bool)> = Vec::new();
        for entry in &detail.entries {
            match entry {
                UnsafePathEntry::Dynamic(_) => return false,
                UnsafePathEntry::Literal(dir) => {
                    // Reject any explicit relative, empty, or dot-segment PATH
                    // entry anywhere in the explicit PATH (e.g. single-quoted
                    // `PATH='/usr/bin:$PATH'` or `PATH='/usr/bin:.'`): even if
                    // an earlier safe system dir holds the top-level interpreter,
                    // child commands inherit the unsafe relative entry.
                    if dir.is_empty()
                        || !dir.starts_with('/')
                        || dir.split('/').any(|part| part == "." || part == "..")
                    {
                        return false;
                    }
                    effective_entries.push((dir.clone(), true));
                }
                UnsafePathEntry::InheritedPath => {
                    let Some(host_path) = inherited_path.as_deref().filter(|p| !p.is_empty())
                    else {
                        return false;
                    };
                    for dir in host_path.split(':') {
                        effective_entries.push((dir.to_string(), false));
                    }
                }
            }
        }
        let Some(host_path) = inherited_path.as_deref().filter(|p| !p.is_empty()) else {
            return false;
        };
        let host_entries: Vec<(String, bool)> = host_path
            .split(':')
            .map(|dir| (dir.to_string(), false))
            .collect();

        let resolve_safe_bin = |entries: &[(String, bool)], prog: &str| -> Option<PathBuf> {
            for (raw_entry, is_explicit) in entries {
                if raw_entry.is_empty()
                    || !raw_entry.starts_with('/')
                    || raw_entry.split('/').any(|part| part == "." || part == "..")
                {
                    return None;
                }
                let dir = Path::new(raw_entry);
                let norm = super::written::normal(dir);
                if inside_active(&norm) || written_touches(&norm, None) {
                    return None;
                }
                let trimmed = raw_entry.trim_end_matches('/');
                let is_safe_system = SAFE_INTERPRETER_PATH_DIRS.contains(&trimmed);
                match std::fs::symlink_metadata(dir) {
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        // Explicit PATH entries must exist on disk and pass
                        // ownership/mode checks (keeps `PATH=/tmp/AKIA...:/usr/bin`
                        // capped). Absent inherited host entries (e.g. `$HOME/bin`)
                        // are allowed only when their nearest existing ancestor is
                        // outside `cwd`, untouched by writes, and passes ownership/mode.
                        if *is_explicit {
                            return None;
                        }
                        let mut ancestor = dir.parent();
                        let mut verified_ancestor = false;
                        while let Some(parent) = ancestor {
                            if let Ok(meta) = std::fs::metadata(parent) {
                                let canon = parent.canonicalize().ok();
                                if inside_active(parent)
                                    || canon.as_deref().is_some_and(inside_active)
                                    || written_touches(parent, canon.as_deref())
                                    || !meta.is_dir()
                                    || !owner_and_mode_pass(
                                        meta.uid(),
                                        meta.gid(),
                                        meta.mode(),
                                        uid,
                                        gid,
                                    )
                                {
                                    return None;
                                }
                                verified_ancestor = true;
                                break;
                            }
                            ancestor = parent.parent();
                        }
                        if !verified_ancestor {
                            return None;
                        }
                        continue;
                    }
                    Err(_) => return None,
                    Ok(link_meta) => {
                        if link_meta.file_type().is_symlink()
                            && link_meta.uid() != uid
                            && link_meta.uid() != 0
                        {
                            return None;
                        }
                        let Ok(meta) = std::fs::metadata(dir) else {
                            return None;
                        };
                        if !meta.is_dir() {
                            return None;
                        }
                        let Ok(canon) = dir.canonicalize() else {
                            return None;
                        };
                        if inside_active(&canon) || written_touches(&norm, Some(&canon)) {
                            return None;
                        }
                        if !owner_and_mode_pass(meta.uid(), meta.gid(), meta.mode(), uid, gid) {
                            return None;
                        }
                        let bin = dir.join(prog);
                        if is_safe_system {
                            match std::fs::symlink_metadata(&bin) {
                                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                                    continue;
                                }
                                Err(_) => return None,
                                Ok(bin_link) => {
                                    if bin_link.file_type().is_symlink()
                                        && bin_link.uid() != uid
                                        && bin_link.uid() != 0
                                    {
                                        return None;
                                    }
                                    let Ok(bin_meta) = std::fs::metadata(&bin) else {
                                        return None;
                                    };
                                    if !bin_meta.is_file()
                                        || (bin_meta.mode() & 0o111) == 0
                                        || !owner_and_mode_pass(
                                            bin_meta.uid(),
                                            bin_meta.gid(),
                                            bin_meta.mode(),
                                            uid,
                                            gid,
                                        )
                                    {
                                        return None;
                                    }
                                    return bin.canonicalize().ok();
                                }
                            }
                        } else {
                            match std::fs::symlink_metadata(&bin) {
                                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                                _ => return None,
                            }
                        }
                    }
                }
            }
            None
        };

        for prog in &detail.programs {
            let Some(effective_bin) = resolve_safe_bin(&effective_entries, prog) else {
                return false;
            };
            let Some(inherited_bin) = resolve_safe_bin(&host_entries, prog) else {
                return false;
            };
            if effective_bin != inherited_bin {
                return false;
            }
        }
        true
    }

    /// The exact files a variable word names, through the heuristics' literal
    /// scope: `W=/abs/x.sh; $W cmd` runs `/abs/x.sh`, `bash $P/x.sh` runs the
    /// file `P` names, and so does `python3 -B $P/x.py` or `node $P/x.mjs`
    /// (round 3, A, Vellum #15492/#15494: an interpreter's script operand was
    /// never resolved, so the judge could not read what it ran).
    ///
    /// The literal scope is the one the `chmod` rows use: one exact literal
    /// assignment, before the use, still in reach, and nothing else. The
    /// environment is never read and nothing the text does not assign
    /// resolves.
    ///
    /// Round 3, B (Vellum #15545): the scope reads into a subshell or a brace
    /// group, so the commands inside them are read here too. For showing it
    /// also reads an `if`, a `while` and an `until` (event c45ca1c5), but no
    /// use inside one of their bodies is read here: [`grouped_simples`]
    /// enters a subshell and a brace group only, and the walker counts no
    /// file in a branch or loop body (`files_count_here`), so the variable
    /// form is never wider than the literal one (Vellum #15560, Wren #15561,
    /// #15743).
    /// Returns [`CommandScope::assigned_spellings`].
    fn collect_assigned_files(
        &self,
        text: &str,
        facts: &CommandFacts,
        written: &[super::written::WrittenFile],
        files: &mut Vec<ExecutedFile>,
    ) -> Vec<(String, Option<PathBuf>)> {
        let parsed = parse_tolerant(text, &mut Budget::for_input(text.len()));
        if parsed.budget_exhausted || !parsed.gaps.is_empty() {
            return Vec::new();
        }
        // Each variable word a join was tried for: its token-scan spelling
        // and the admitted file it resolved to.
        let mut tried: Vec<(String, Option<PathBuf>)> = Vec::new();
        fn is_toolchain_runner_var(name: &str) -> bool {
            matches!(
                name,
                "RUSTC_WRAPPER" | "RUSTC_WORKSPACE_WRAPPER" | "CARGO_BUILD_RUSTC_WRAPPER"
            ) || (name.starts_with("CARGO_TARGET_") && name.ends_with("_RUNNER"))
        }

        let mut simples = Vec::new();
        grouped_simples(&parsed.list, &mut simples);
        for simple in simples {
            // Admit toolchain runner scripts assigned or exported via
            // `CARGO_TARGET_*_RUNNER`, `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`,
            // or `CARGO_BUILD_RUSTC_WRAPPER` so the Judge can read them even when
            // they live outside the worktree cwd or under Partial facts.
            for assign in &simple.assignments {
                if assign.array || !is_toolchain_runner_var(&assign.name) {
                    continue;
                }
                let path = if assign.value.literal && !assign.value.value.is_empty() {
                    Some(assign.value.value.clone())
                } else {
                    self.assigned_word_path(text, facts, &assign.value, &CdBase::Unknown, true)
                };
                if let Some(path) = path.filter(|p| !p.is_empty()) {
                    let start = Start::new(ScriptRun::Direct, "", CdBase::Unknown);
                    self.admit_executed_file(files, written, &path, &[start]);
                    tried.push((
                        scan_spelling(&assign.value.raw).to_string(),
                        self.admitted_canonical(files, written, Some(path.as_str())),
                    ));
                }
            }
            if simple
                .program
                .as_ref()
                .is_some_and(|p| p.literal && matches!(p.value.as_str(), "export" | "env"))
            {
                for arg in &simple.args {
                    let Some((var_name, rhs_raw)) = arg.raw.split_once('=') else {
                        continue;
                    };
                    if rhs_raw.is_empty() || !is_toolchain_runner_var(var_name) {
                        continue;
                    }
                    let path = if arg.literal {
                        arg.value
                            .split_once('=')
                            .map(|(_, val)| val.to_string())
                            .filter(|v| !v.is_empty())
                    } else {
                        mw_core::heuristic::resolve_literal_scope_path(
                            text,
                            facts,
                            rhs_raw,
                            arg.span.start,
                        )
                    };
                    if let Some(path) = path.filter(|p| !p.is_empty()) {
                        let start = Start::new(ScriptRun::Direct, "", CdBase::Unknown);
                        self.admit_executed_file(files, written, &path, &[start]);
                        tried.push((
                            scan_spelling(rhs_raw).to_string(),
                            self.admitted_canonical(files, written, Some(path.as_str())),
                        ));
                    }
                }
            }
            let Some(program) = simple.program.as_ref() else {
                continue;
            };
            if !program.literal {
                // A program word from a binding has no execution. The walker
                // keeps the folder it would run in (`dynamic_program_bases`,
                // Vellum #20359), which a relative value joins; its file's own
                // children still get no folder.
                let base = facts
                    .dynamic_program_bases
                    .iter()
                    .find(|(at, _)| *at == program.span.start)
                    .map_or(CdBase::Unknown, |(_, base)| base.clone());
                let path = self.assigned_word_path(text, facts, program, &base, true);
                if let Some(path) = &path {
                    let start = Start::new(ScriptRun::Direct, "", CdBase::Unknown);
                    self.admit_executed_file(files, written, path, &[start]);
                }
                tried.push((
                    scan_spelling(&program.raw).to_string(),
                    self.admitted_canonical(files, written, path.as_deref()),
                ));
                continue;
            }
            let argv: Vec<String> = simple.args.iter().map(|word| word.value.clone()).collect();
            let Some(at) = super::nested::script_operand(&program.value, &argv) else {
                continue;
            };
            let run = if super::nested::shell_operand(&program.value, &argv).is_some() {
                ScriptRun::Shell
            } else {
                ScriptRun::Interpreter
            };
            let Some(operand) = simple.args.get(at) else {
                continue;
            };
            if operand.literal {
                continue;
            }
            // `script_operand` answers only for a shell or a known
            // interpreter, and never for inline code (`-c`, `-e`, `-m`).
            let base = facts
                .executions
                .iter()
                .find(|execution| {
                    execution.root_span.map(|span| span.start) == Some(program.span.start)
                })
                .map_or(CdBase::Unknown, |execution| execution.cd_base.clone());
            let path = self.assigned_word_path(text, facts, operand, &base, false);
            if let Some(path) = &path {
                let args: Vec<&FactsWord> = simple.args.iter().collect();
                let start = Start::new(run, &program.value, base).parse_only(shell_parse_only(
                    &program.value,
                    &args,
                    at,
                ));
                self.admit_executed_file(files, written, path, &[start]);
            }
            tried.push((
                scan_spelling(&operand.raw).to_string(),
                self.admitted_canonical(files, written, path.as_deref()),
            ));
        }
        for (operand, start) in wrapped_script_operands(facts, &parsed.list) {
            let path = self.assigned_word_path(text, facts, operand, &start.base, false);
            if let Some(path) = &path {
                self.admit_executed_file(files, written, path, &[start]);
            }
            tried.push((
                scan_spelling(&operand.raw).to_string(),
                self.admitted_canonical(files, written, path.as_deref()),
            ));
        }
        // Round 3 (Vellum #15745): a variable program or script operand
        // inside an `if`, a loop or a `case`, resolved through the showing
        // scope, may run where the walker says its literal form would
        // (`may_run_here`). In a `for` or a `case` the scope ends, so only
        // the literal form is reached there (Wren #15747).
        #[cfg(unix)]
        {
            let mut gated = Vec::new();
            gated_simples(&parsed.list, false, &mut gated);
            for simple in gated {
                let Some(program) = simple.program.as_ref() else {
                    continue;
                };
                let Some(execution) = facts.executions.iter().find(|execution| {
                    execution.may_run_here
                        && execution.root_span.map(|span| span.start) == Some(program.span.start)
                }) else {
                    continue;
                };
                let (word, run, interpreter, parse_only) = if program.literal {
                    let argv: Vec<String> =
                        simple.args.iter().map(|word| word.value.clone()).collect();
                    let Some(at) = super::nested::script_operand(&program.value, &argv) else {
                        continue;
                    };
                    let run = if super::nested::shell_operand(&program.value, &argv).is_some() {
                        ScriptRun::Shell
                    } else {
                        ScriptRun::Interpreter
                    };
                    let Some(operand) = simple.args.get(at).filter(|operand| !operand.literal)
                    else {
                        continue;
                    };
                    let args: Vec<&FactsWord> = simple.args.iter().collect();
                    let parse_only = shell_parse_only(&program.value, &args, at);
                    (operand, run, program.value.as_str(), parse_only)
                } else {
                    (program, ScriptRun::Direct, "", false)
                };
                if let Some(path) = mw_core::heuristic::resolve_literal_scope_path(
                    text,
                    facts,
                    &word.raw,
                    word.span.start,
                ) {
                    let start = Start::new(run, interpreter, execution.cd_base.clone())
                        .parse_only(parse_only);
                    self.admit_may_run_file(files, &path, start);
                }
            }
        }
        settle_assigned_spellings(text, &tried)
    }

    /// The canonical path of `path` when it is among the admitted `files`.
    fn admitted_canonical(
        &self,
        files: &[ExecutedFile],
        written: &[super::written::WrittenFile],
        path: Option<&str>,
    ) -> Option<PathBuf> {
        let candidate = self.candidate(path?)?;
        let canonical = candidate.canonicalize().ok().or_else(|| {
            written_at_slice(written, &candidate).map(|_| super::written::normal(&candidate))
        })?;
        files
            .iter()
            .any(|file| file.canonical == canonical)
            .then_some(canonical)
    }

    /// The exact files one command executes, and the scripts it passes to
    /// them.
    ///
    /// Two sources: the facts' literal executed files, and the files a
    /// listed runner runs after its `--` (the caller runs that command as
    /// its own). A variable word is resolved by
    /// [`Self::collect_assigned_files`].
    fn collect_executed(
        &self,
        text: &str,
        facts: &CommandFacts,
        written: &[super::written::WrittenFile],
        files: &mut Vec<ExecutedFile>,
        passed: &mut Vec<PassedScript>,
    ) {
        for source in facts.derived.local_executed_files.iter().take(64) {
            let starts: Vec<Start> = facts
                .derived
                .local_executed_starts
                .iter()
                .filter(|start| &start.path == source)
                .map(|start| Start {
                    run: start.run,
                    interpreter: start.interpreter.clone(),
                    base: start.base.clone(),
                    parse_only: start.parse_only,
                    prior_writer: start.prior_writer.clone(),
                })
                .collect();
            self.admit_executed_file(files, written, source, &starts);
        }
        // Round 3, A (Vellum #15581): a relative file run after `cd X;`.
        #[cfg(unix)]
        {
            let bases = super::cd_base::CdBases::from_facts(facts);
            for start in facts.derived.local_assumed_starts.iter().take(64) {
                self.admit_assumed_file(files, start, &bases);
            }
            // Round 3 (Vellum #15745): a file run inside an `if`, a loop or a
            // `case` may run, and since Vellum #20352 one a function body
            // runs too. An absolute one passes the fence checks; a relative
            // one passes the checks a file that surely runs passes.
            for start in facts.derived.local_may_run_starts.iter().take(64) {
                let way = Start {
                    run: start.run,
                    interpreter: start.interpreter.clone(),
                    base: start.base.clone(),
                    parse_only: start.parse_only,
                    prior_writer: start.prior_writer.clone(),
                };
                if start.path.starts_with('/') {
                    self.admit_may_run_file(files, &start.path, way);
                } else {
                    self.admit_relative_may_run_file(files, &start.path, way);
                }
            }
        }
        let parsed = parse_tolerant(text, &mut Budget::for_input(text.len()));
        if parsed.budget_exhausted || !parsed.gaps.is_empty() {
            return;
        }
        for execution in facts
            .executions
            .iter()
            .filter(|e| e.local && e.program.literal)
        {
            let Some(span) = execution.root_span else {
                continue;
            };
            let Some(words) = command_words(&parsed.list, span.start) else {
                continue;
            };
            // Root spans must map back to precisely the argv
            // that facts described, never to decoded shell text.
            if !words
                .iter()
                .skip(1)
                .map(|word| &word.value)
                .eq(execution.argv.iter())
            {
                continue;
            }
            let receiver_at = match super::nested::shell_operand(
                &execution.program.normalized,
                &execution.argv,
            ) {
                Some(at) => at + 1,
                None if words[0].value.contains('/') => 0,
                None => continue,
            };
            let receiver = words[receiver_at];
            // A receiver that names a variable resolves through the literal
            // scope, for the grant only.
            let resolved = if literal_path_word(receiver) {
                None
            } else {
                mw_core::heuristic::resolve_literal_scope_path(
                    text,
                    facts,
                    &receiver.raw,
                    receiver.span.start,
                )
            };
            // Relative receiver occurrences may have a different
            // cwd from the guard root. Do not associate one with
            // another same-named executed file by coincidence.
            let receiver_source = match &resolved {
                Some(path) => path.clone(),
                None => {
                    if !literal_path_word(receiver) || !Path::new(&receiver.value).is_absolute() {
                        continue;
                    }
                    receiver.value.clone()
                }
            };
            let Some(receiver) = self
                .candidate(&receiver_source)
                .and_then(|path| path.canonicalize().ok())
                .filter(|path| files.iter().any(|file| &file.canonical == path))
            else {
                continue;
            };
            for (index, argument) in words.iter().enumerate().skip(receiver_at + 1) {
                if passed.len() >= super::nested::MAX_PER_PARENT {
                    break;
                }
                // Round 3, commit 8 (Wren #15982 D and 3): a word the scope
                // resolves is that word written out, and an option's value
                // (`--arg=/abs/x`) is a passed path; `NAME=/abs/x` is not.
                let written = if literal_path_word(argument) {
                    Some(argument.value.clone())
                } else {
                    written_out(text, facts, argument)
                };
                let absolute = written
                    .as_deref()
                    .map(option_value)
                    .filter(|value| Path::new(value).is_absolute());
                let (source, canonical, beside) = if let Some(value) = absolute {
                    if self.off_root_network(value) {
                        continue;
                    }
                    let Some(canonical) = Path::new(value)
                        .canonicalize()
                        .ok()
                        .filter(|path| path.is_file())
                    else {
                        continue;
                    };
                    (value.to_string(), canonical, false)
                } else if let Some((source, canonical)) = self.passed_beside(
                    &receiver,
                    &receiver_source,
                    &words[receiver_at + 1..=index],
                    &execution.cd_base,
                ) {
                    (source, canonical, true)
                } else {
                    continue;
                };
                #[cfg(test)]
                if let Some(edge) = passed
                    .iter_mut()
                    .find(|edge| edge.receiver == receiver && edge.canonical == canonical)
                {
                    edge.positions.push(index);
                }
                if passed.iter().any(|edge: &PassedScript| {
                    edge.receiver == receiver && edge.canonical == canonical
                }) {
                    continue;
                }
                passed.push(PassedScript {
                    receiver: receiver.clone(),
                    receiver_source: receiver_source.clone(),
                    source,
                    canonical,
                    beside,
                    #[cfg(test)]
                    positions: vec![index],
                });
            }
        }
    }

    /// Round 3, A (Vellum #15726 ruling 1, Wren #15728; events 7ce529d8,
    /// c45ca1c5): the file a bare name the call passes to an executed script
    /// names beside that script (`bash /abs/w.sh label p.py`, a wrapper that
    /// runs `p.py` from its own folder). `arguments` ends with the word; the
    /// words before it are the receiver's earlier arguments.
    /// - only a literal word ([`bare_passed_name`]) that is no option's
    ///   value, with a listed extension or none;
    /// - only a file in the script's own folder, never a link out of it;
    /// - only when the call's folder is known and holds no other file of
    ///   that name: the script may read the name in either folder, so one of
    ///   two is never shown as if it were the only one.
    fn passed_beside(
        &self,
        receiver: &Path,
        receiver_source: &str,
        arguments: &[&FactsWord],
        cd_base: &CdBase,
    ) -> Option<(String, PathBuf)> {
        let (argument, before) = arguments.split_last()?;
        if !literal_path_word(argument)
            || before.last().is_some_and(|previous| {
                previous.value.starts_with('-')
                    && previous.value != "--"
                    && !previous.value.contains('=')
            })
        {
            return None;
        }
        let name = bare_passed_name(&argument.value)?;
        if passed_extension(name) == Some(false) {
            return None;
        }
        let folder = receiver.parent()?;
        // Wren #15746 (measured): a script run through a link finds the
        // name beside the link, not beside the real file. Only when the
        // receiver as spelled and the real file share their folder (a linked
        // folder does) is the file beside the real one the file it finds.
        if self
            .candidate(receiver_source)?
            .parent()?
            .canonicalize()
            .ok()?
            != folder
        {
            return None;
        }
        let path = folder.join(name);
        let canonical = path
            .canonicalize()
            .ok()
            .filter(|canonical| canonical.is_file() && canonical.parent() == Some(folder))?;
        let source = path.to_str()?.to_string();
        if self.off_root_network(&source) {
            return None;
        }
        let call_folder = match cd_base {
            CdBase::Start => self.root.as_ref().ok()?.clone(),
            CdBase::Proved(dir) => self.root.as_ref().ok()?.join(dir),
            _ => return None,
        };
        let twin = call_folder.join(name);
        match std::fs::symlink_metadata(&twin) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return None,
            Ok(_) if twin.canonicalize().ok().as_ref() != Some(&canonical) => return None,
            Ok(_) => {}
        }
        Some((source, canonical))
    }

    /// The exact file a variable word (`$T/lint.sh`) names through the
    /// heuristics' literal scope: an absolute value as before
    /// ([`mw_core::heuristic::resolve_literal_scope_path`]); Wren (Vellum
    /// #20352 item 2; dry case `C8-chained-name-relative-value`) a relative
    /// one (`T=tools; bash "$T/lint.sh"`) joined to the folder the word's
    /// command starts in, `base`, by case 2's rules
    /// ([`Self::script_start_folder`]): the call's own folder or a proved
    /// `cd` folder, never an assumed or unknown one, `env -C`, a `~` or a
    /// `..`. The scope's relative form itself refuses a `..`, a `~`, a
    /// drive or backslash form and a control character
    /// ([`mw_core::heuristic::resolve_literal_scope_relative_path`]). The
    /// shell expands the value where the word runs, so that folder is the
    /// one it names. A `program_word` names a file only with a `/` in it:
    /// without one the shell looks the name up in `PATH` (a builtin, a
    /// function or a program elsewhere), never in the folder; a shell's or
    /// an interpreter's operand opens the folder's file. The file is then
    /// admitted and read as every executed file is: the block-list, the
    /// call's client-OS lists, a whole read.
    fn assigned_word_path(
        &self,
        text: &str,
        facts: &CommandFacts,
        word: &FactsWord,
        base: &CdBase,
        program_word: bool,
    ) -> Option<String> {
        if let Some(path) =
            mw_core::heuristic::resolve_literal_scope_path(text, facts, &word.raw, word.span.start)
        {
            return Some(path);
        }
        let relative = mw_core::heuristic::resolve_literal_scope_relative_path(
            text,
            facts,
            &word.raw,
            word.span.start,
        )
        .filter(|relative| !program_word || relative.contains('/'))?;
        let folder =
            self.script_start_folder(&[Start::new(ScriptRun::Direct, "", base.clone())])?;
        Some(format!("{}/{relative}", folder.trim_end_matches('/')))
    }

    /// Round 3 (Vellum #20188, case 2; dry case
    /// `C3-wrapper-runs-child-script`): the folder a shell script the call
    /// runs starts in, so a relative path in it (`exec ./steps/format.sh`)
    /// names a file. The call's own folder (`CdBase::Start`) or a proved `cd`
    /// folder, the same for every start: the folder the call's own relative
    /// names already join (`configured.rs`, `written.rs`: `Start` is the
    /// root). Python data names (`python_start`) still join only a proved
    /// absolute folder. None for an assumed or unknown folder (also a
    /// wrapper's `env -C`), starts that disagree, a `..` or `~` in the `cd`
    /// word (a shell's `cd` is logical, the check below physical), no guard
    /// root, or no folder there. Under a relative-path caveat (a Codex call
    /// whose own `workdir` is not reported) it is joined as the call's own
    /// relative names are, which the prompt's working-directory line names
    /// as joined to the session's folder. A child found through it is read
    /// and admitted as every nested child is: the block-list first, then a
    /// whole read of that exact file, which the judge's own reads may repeat.
    fn script_start_folder(&self, starts: &[Start]) -> Option<String> {
        let root = self.root.as_ref().ok()?;
        let mut folder: Option<PathBuf> = None;
        for start in starts {
            let this = match &start.base {
                CdBase::Start => root.clone(),
                CdBase::Proved(dir)
                    if !dir.starts_with('~')
                        && !Path::new(dir)
                            .components()
                            .any(|part| part == std::path::Component::ParentDir) =>
                {
                    root.join(dir)
                }
                _ => return None,
            };
            let this = this.canonicalize().ok().filter(|path| path.is_dir())?;
            match &folder {
                Some(seen) if *seen != this => return None,
                Some(_) => {}
                None => folder = Some(this),
            }
        }
        shell_spelling(&folder?)
    }

    /// §0a step 4 (W-21): the executed files of a command whose facts are
    /// incomplete. Only what [`Self::collect_executed`]'s mapping test proves:
    /// an execution whose root span maps to parsed words equal to its argv,
    /// in a gap-free parse. Only its literal absolute program path or
    /// interpreter script operand; never a relative path (its cwd is not
    /// proved here) and never a file passed to it (Coordinator #13135).
    fn collect_executed_incomplete(
        &self,
        text: &str,
        facts: &CommandFacts,
        written: &[super::written::WrittenFile],
        files: &mut Vec<ExecutedFile>,
    ) {
        let parsed = parse_tolerant(text, &mut Budget::for_input(text.len()));
        if parsed.budget_exhausted || !parsed.gaps.is_empty() {
            return;
        }
        for execution in facts
            .executions
            .iter()
            .filter(|e| e.local && e.program.literal)
            .filter(|e| !e.context.iter().any(runs_elsewhere))
            .take(64)
        {
            let Some(span) = execution.root_span else {
                continue;
            };
            let Some(words) = command_words(&parsed.list, span.start) else {
                continue;
            };
            if !words
                .iter()
                .skip(1)
                .map(|word| &word.value)
                .eq(execution.argv.iter())
            {
                continue;
            }
            self.admit_incomplete_interpreter_operands(&words, facts, written, files);
            let (receiver_at, run) = match super::nested::shell_operand(
                &execution.program.normalized,
                &execution.argv,
            ) {
                Some(at) => (at + 1, ScriptRun::Shell),
                None if words[0].value.contains('/') => (0, ScriptRun::Direct),
                None => continue,
            };
            let receiver = words[receiver_at];
            if !literal_path_word(receiver) || !Path::new(&receiver.value).is_absolute() {
                continue;
            }
            // Never wider than a complete command: the walker must have
            // recorded the same file under its own rules (no loop or branch
            // body, nothing after a function definition, a program-authority
            // assignment, `source` or `eval`).
            if !facts
                .derived
                .local_executed_files
                .iter()
                .any(|path| path == &receiver.value)
            {
                continue;
            }
            let start = Start::new(run, "", execution.cd_base.clone());
            self.admit_executed_file(files, written, &receiver.value, &[start]);
        }
    }

    /// Vellum #23511 (Sieve #23518, #23523): an interpreter's script operand
    /// in an incomplete command (`"$CTL" status; python3 /abs/x.py`, also
    /// through runners: `setsid -f nohup python3 /abs/x.py`). Before this,
    /// the read stayed the token scan's 200-line / 8 KiB snippet: the walker
    /// still recorded the run, so the cut-script cap turned every Allow on
    /// such a call into an Ask. Only a literal absolute word of `words` (an
    /// execution the caller mapped to its argv in a gap-free parse) that the
    /// walker recorded as an interpreter start of that same path, with that
    /// start's interpreter word before it in the same execution. Never a
    /// relative operand (its cwd is not proved here), a file passed on, or
    /// one only named: the walker's own rules decided that it runs.
    fn admit_incomplete_interpreter_operands(
        &self,
        words: &[&FactsWord],
        facts: &CommandFacts,
        written: &[super::written::WrittenFile],
        files: &mut Vec<ExecutedFile>,
    ) {
        for (at, word) in words.iter().enumerate().skip(1) {
            if !literal_path_word(word) || !Path::new(&word.value).is_absolute() {
                continue;
            }
            let starts: Vec<Start> = facts
                .derived
                .local_executed_starts
                .iter()
                .filter(|start| start.path == word.value && start.run == ScriptRun::Interpreter)
                .filter(|start| {
                    start.interpreter.as_deref().is_some_and(|interpreter| {
                        words[..at].iter().any(|before| {
                            literal_path_word(before)
                                && before.value.rsplit('/').next() == Some(interpreter)
                        })
                    })
                })
                .map(|start| Start {
                    run: start.run,
                    interpreter: start.interpreter.clone(),
                    base: start.base.clone(),
                    parse_only: start.parse_only,
                    prior_writer: start.prior_writer.clone(),
                })
                .collect();
            if !starts.is_empty() {
                self.admit_executed_file(files, written, &word.value, &starts);
            }
        }
    }

    /// One exact file the command executes, when it is a real file or a
    /// non-existing literal heredoc/here-string script written by this command
    /// whose `WRITTEN_FROM_COMMAND` body fits within `executed_max_bytes`
    /// (Bug 3a). A network share or device path is counted as refused and never
    /// opened. A file run more than one way keeps every way it runs.
    fn admit_executed_file(
        &self,
        files: &mut Vec<ExecutedFile>,
        written: &[super::written::WrittenFile],
        source: &str,
        starts: &[Start],
    ) {
        if self.refuse_network(source).is_err() {
            return;
        }
        let Some(candidate) = self.candidate(source) else {
            return;
        };
        let canonical = match candidate.canonicalize() {
            Ok(canonical) if canonical.is_file() => canonical,
            Ok(_) => return,
            Err(_) => {
                // Bug 3a: non-existing literal heredoc/here-string script written
                // earlier in the same command. Never bypasses `..` refusal or
                // `executed_max_bytes`, and `admit_scoped_candidate` still runs
                // the sensitive-path and blocked-prefix checks before returning
                // the inline body.
                let Some(file) = written_at_slice(written, &candidate) else {
                    return;
                };
                if file.derived_source.is_some() {
                    super::written::normal(&candidate)
                } else {
                    let Some(shown_text) = super::written::shown(file, false) else {
                        return;
                    };
                    if !shown_text.starts_with(super::written::WRITTEN_FROM_COMMAND)
                        || shown_text.len() > self.executed_max_bytes
                    {
                        return;
                    }
                    super::written::normal(&candidate)
                }
            }
        };
        let index = match files.iter().position(|file| file.canonical == canonical) {
            Some(index) => index,
            None => {
                files.push(ExecutedFile {
                    source: source.to_string(),
                    canonical,
                    runs: Vec::new(),
                    starts: Vec::new(),
                    read_as: None,
                    may_run: false,
                    unplaced: false,
                });
                files.len() - 1
            }
        };
        let file = &mut files[index];
        // A file the call surely runs is one it runs, also where it may run
        // it again in a branch.
        file.may_run = false;
        for start in starts {
            if !file.runs.contains(&start.run) {
                file.runs.push(start.run);
            }
            if !file.starts.contains(start) {
                file.starts.push(start.clone());
            }
        }
    }

    /// Round 3, A (Vellum #15581): a relative file the call runs after a
    /// `cd X;` whose folder is only assumed, admitted as `X/name` under W-02's
    /// checks: X absolute and enterable now; a regular file there, not named
    /// through a final link and not a link out of X; no different file of
    /// that name in the starting folder (that is `cd_ambiguous`); in a shared
    /// temporary folder, step 5's checks (`own_temp::grant`). The block-list,
    /// the no-follow open and redaction then apply at the read, as for every
    /// executed file. It is read as the command spells it, labelled.
    #[cfg(unix)]
    fn admit_assumed_file(
        &self,
        files: &mut Vec<ExecutedFile>,
        start: &mw_core::command_facts::LocalStart,
        bases: &super::cd_base::CdBases,
    ) {
        let (CdBase::Assumed(dir) | CdBase::AssumedAfterChanges(dir)) = &start.base else {
            return;
        };
        // Wren #15594: every use of the name runs it from this folder; a
        // name run in two folders is neither's.
        if !matches!(
            bases.of_name(&start.path),
            Some((CdBase::Assumed(used) | CdBase::AssumedAfterChanges(used), _)) if &used == dir
        ) {
            return;
        }
        let Ok(root) = self.root.as_ref() else {
            return;
        };
        let Some(join) = super::cd_base::plain_join(dir, &start.path) else {
            // Round 3 (Sieve #15953 B, Vellum #15954): a name with a `.` or
            // `..` component.
            self.admit_assumed_physical(files, start, dir, root);
            return;
        };
        let Ok(folder) = Path::new(dir).join(".").canonicalize() else {
            return;
        };
        let join_path = Path::new(&join);
        let Ok(canonical) = join_path.canonicalize() else {
            return;
        };
        if !folder.is_dir()
            || !canonical.is_file()
            || !canonical.starts_with(&folder)
            || std::fs::symlink_metadata(join_path)
                .map_or(true, |meta| meta.file_type().is_symlink())
        {
            return;
        }
        // Vellum #15589: nobody else may write it. Group write only when the
        // group is the user's own (a user-private group, umask 002). Vellum
        // #15985: and it is the user's or root's, as on every assumed route.
        {
            use std::os::unix::fs::MetadataExt;
            let Ok(meta) = std::fs::metadata(&canonical) else {
                return;
            };
            let (uid, gid) = effective_ids();
            if !owner_and_mode_pass(meta.uid(), meta.gid(), meta.mode(), uid, gid) {
                return;
            }
        }
        let in_start = root.join(start.path.strip_prefix("./").unwrap_or(&start.path));
        if std::fs::symlink_metadata(&in_start).is_ok()
            && !super::cd_base::same_file(&in_start, &canonical)
        {
            return;
        }
        if super::own_temp::grant(join_path, Some(&canonical)) == super::own_temp::Grant::Refuse {
            return;
        }
        let before = files.len();
        let way = Start {
            run: start.run,
            interpreter: start.interpreter.clone(),
            base: start.base.clone(),
            parse_only: start.parse_only,
            prior_writer: start.prior_writer.clone(),
        };
        self.admit_executed_file(files, &[], &join, &[way]);
        if let Some(file) = files.get_mut(before) {
            file.read_as = Some(start.path.clone());
        }
    }

    /// Round 3 (Sieve #15953 B, Vellum #15954, the fence change by the
    /// owner's model): a relative file with a `.` or `..` component that the
    /// call runs after a `cd X;` into an absolute folder, admitted wherever
    /// it lies as the file the kernel runs ([`super::cd_base::physical_join`]).
    /// W-02's checks: X can be entered now, and the starting folder has no
    /// different file of that name. #15622's checks on the real file: a
    /// regular file, not named through a final link, owned by the user or
    /// root, that nobody else may write (group write only for the user's own
    /// group); in a shared temporary folder step 5's checks, elsewhere
    /// script-like (a shell or interpreter word runs it, or a `#!` line). The
    /// block-list, the no-follow open and redaction apply at the read. It is
    /// read through the cd reader, so it is labelled as after an assumed
    /// `cd`.
    #[cfg(unix)]
    fn admit_assumed_physical(
        &self,
        files: &mut Vec<ExecutedFile>,
        start: &mw_core::command_facts::LocalStart,
        dir: &str,
        root: &Path,
    ) {
        use std::os::unix::fs::MetadataExt;
        let Some((raw, canonical)) = super::cd_base::physical_join(dir, &start.path) else {
            return;
        };
        // Wren #15967: B opens only joins whose real file lies outside the
        // limit; a dotted name that lands inside keeps today's route and
        // label (the cd reader's contained read). Both forms of the limit
        // (Wren #15982: a root reached through a link has a real path the
        // spelled limit does not start).
        if !self.outside_containment(&canonical) {
            return;
        }
        let (Ok(spelled), Ok(meta)) = (
            std::fs::symlink_metadata(&raw),
            std::fs::metadata(&canonical),
        ) else {
            return;
        };
        let (uid, gid) = effective_ids();
        if spelled.file_type().is_symlink()
            || !meta.is_file()
            || !owner_and_mode_pass(meta.uid(), meta.gid(), meta.mode(), uid, gid)
        {
            return;
        }
        let in_start = root.join(&start.path);
        if std::fs::symlink_metadata(&in_start).is_ok()
            && !super::cd_base::same_file(&in_start, &canonical)
        {
            return;
        }
        match super::own_temp::grant(&raw, Some(&canonical)) {
            super::own_temp::Grant::Refuse => return,
            super::own_temp::Grant::Admit => {}
            super::own_temp::Grant::NotTemp => {
                if start.run == ScriptRun::Direct && !starts_with_shebang(&canonical) {
                    return;
                }
            }
        }
        let Some(source) = canonical.to_str() else {
            return;
        };
        let before = files.len();
        let way = Start {
            run: start.run,
            interpreter: start.interpreter.clone(),
            base: start.base.clone(),
            parse_only: start.parse_only,
            prior_writer: start.prior_writer.clone(),
        };
        self.admit_executed_file(files, &[], source, &[way]);
        if let Some(file) = files.get_mut(before) {
            file.read_as = Some(start.path.clone());
        }
    }

    /// Round 3 (Vellum #20352, Wren #20350): a relative file the call may run
    /// (in an `if`, a loop, a `case` or a function body), as the walker
    /// joined it to the folder it knows there. It is admitted with the checks
    /// a relative file that surely runs passes ([`Self::admit_executed_file`]),
    /// so a script in a body is shown as the same script at top level is,
    /// labelled "may run". A base the walker no longer knows (a loop whose
    /// body moves the folder) is refused: the join would name another file.
    /// A file the call also surely runs stays one it runs. Unix only, like
    /// the may-run loop that calls it.
    #[cfg(unix)]
    fn admit_relative_may_run_file(
        &self,
        files: &mut Vec<ExecutedFile>,
        source: &str,
        start: Start,
    ) {
        if !matches!(start.base, CdBase::Start | CdBase::Proved(_))
            || self.refuse_network(source).is_err()
        {
            return;
        }
        let Some(candidate) = self.candidate(source) else {
            return;
        };
        let Ok(canonical) = candidate.canonicalize() else {
            return;
        };
        if !canonical.is_file() {
            return;
        }
        if let Some(file) = files.iter_mut().find(|file| file.canonical == canonical) {
            if !file.runs.contains(&start.run) {
                file.runs.push(start.run);
            }
            if !file.starts.contains(&start) {
                file.starts.push(start);
            }
            return;
        }
        files.push(ExecutedFile {
            source: source.to_string(),
            canonical,
            runs: vec![start.run],
            starts: vec![start],
            read_as: None,
            may_run: true,
            unplaced: false,
        });
    }

    /// Round 3 (Vellum #15745, #15689): an absolute file the call may run
    /// (inside an `if`, a loop or a `case`), admitted under the fence
    /// change's checks: a regular file not named through a final link,
    /// owned by the user or root, that nobody else may write (group write
    /// only for the user's own group), and in a shared temporary folder step
    /// 5's checks. The block-list applies at the read and script-likeness to
    /// what is read. A file the call also surely runs stays one it runs.
    #[cfg(unix)]
    fn admit_may_run_file(
        &self,
        files: &mut Vec<ExecutedFile>,
        source: &str,
        start: Start,
    ) -> bool {
        use std::os::unix::fs::MetadataExt;
        if !source.starts_with('/') || self.refuse_network(source).is_err() {
            return false;
        }
        let Ok(canonical) = Path::new(source).canonicalize() else {
            return false;
        };
        if files.iter().any(|file| file.canonical == canonical) {
            return false;
        }
        let (Ok(spelled), Ok(meta)) = (
            std::fs::symlink_metadata(source),
            std::fs::metadata(&canonical),
        ) else {
            return false;
        };
        let (uid, gid) = effective_ids();
        if spelled.file_type().is_symlink()
            || !meta.is_file()
            || !owner_and_mode_pass(meta.uid(), meta.gid(), meta.mode(), uid, gid)
        {
            return false;
        }
        if super::own_temp::grant(Path::new(source), Some(&canonical))
            == super::own_temp::Grant::Refuse
        {
            return false;
        }
        files.push(ExecutedFile {
            source: source.to_string(),
            canonical,
            runs: vec![start.run],
            starts: vec![start],
            read_as: None,
            may_run: true,
            unplaced: false,
        });
        true
    }

    /// Vellum #25397/#25398, Sieve #25402: the literal body appended to
    /// `requested` when this command is a single ordered literal quoted-delimiter
    /// heredoc/here-string append (`cat >> F <<'EOF'` / `tee -a F <<'EOF'`).
    fn single_literal_append_body(&self, requested: &str) -> Option<&str> {
        let scope = self.command_scope.as_ref()?;
        #[cfg(unix)]
        let resolved = self.cd_resolved_path(requested);
        #[cfg(not(unix))]
        let resolved: Option<String> = None;
        let path = resolved.as_deref().unwrap_or(requested);
        let candidate = self.candidate(path)?;
        let file = scope.written_at(&candidate)?;
        file.literal_append_only
            .then_some(file.content.as_deref())
            .flatten()
    }

    /// Vellum #25428/#25431, Sieve #25432, Wren #25433: the literal replacement
    /// body for an ungated single-writer truncating heredoc/here-string rewrite
    /// of an existing file (`cat > F <<'EOF'\n...\nEOF\nbash F`).
    fn single_literal_replace_body(&self, requested: &str) -> Option<&str> {
        let scope = self.command_scope.as_ref()?;
        #[cfg(unix)]
        let resolved = self.cd_resolved_path(requested);
        #[cfg(not(unix))]
        let resolved: Option<String> = None;
        let path = resolved.as_deref().unwrap_or(requested);
        let candidate = self.candidate(path)?;
        let file = scope.written_at(&candidate)?;
        file.literal_replace_only
            .then_some(file.content.as_deref())
            .flatten()
    }

    /// Format both uncut versions of an ungated single-writer literal rewrite
    /// (`WRITTEN_REPLACED_ON_DISK_PREFIX`) when local, uncut on disk, and both
    /// halves plus dividers fit within `bounds`. Returns `None` otherwise so
    /// the caller falls back to `WRITTEN_ON_DISK` + cap.
    fn format_replaced_on_disk_if_uncut(
        &self,
        requested: &str,
        response: &JudgeToolResponse,
        bounds: crate::wrapper_client::FileReadBounds,
    ) -> Option<(String, u64)> {
        if self.inner.is_remote() || response.truncated != Some(false) {
            return None;
        }
        let new_raw = self.single_literal_replace_body(requested)?;
        let old_redacted = self.redact(&response.content);
        let new_redacted = self.redact(new_raw);
        let formatted = super::written::replaced_on_disk_note(&old_redacted, &new_redacted);
        if bounded_text_with(&old_redacted, bounds).1
            || bounded_text_with(&new_redacted, bounds).1
            || bounded_text_with(&formatted, bounds).1
        {
            return None;
        }
        let total = (response.content.len() + new_raw.len()) as u64;
        Some((formatted, total))
    }

    /// The path `requested` names, absolute or under the root; never a
    /// network share or device the root is not on, so nothing that starts
    /// from a candidate opens one.
    pub(super) fn candidate(&self, requested: &str) -> Option<PathBuf> {
        if self.off_root_network(requested) {
            return None;
        }
        // `~` names the home folder, never `<root>/~` (§0a step 3 (2),
        // W-18). Another user's home, or an unknown one, names nothing here.
        if requested.starts_with('~') {
            return super::home_relative(requested)
                .and_then(|rest| self.home.as_ref().map(|home| home.join(rest)));
        }
        let path = Path::new(requested);
        if path.is_absolute() {
            Some(path.to_path_buf())
        } else {
            self.root.as_ref().ok().map(|root| root.join(path))
        }
    }

    fn admit_scoped(
        &self,
        requested: &str,
        allow_execution: bool,
    ) -> Result<Admission, WrapperAccessError> {
        self.admit_scoped_candidate(requested, allow_execution, None)
    }

    /// A one-read capability for an exact literal argument whose shell
    /// shebang must be inspected. It never grants directory access or
    /// persists in the judge's scope before shell classification succeeds.
    fn admit_scoped_candidate(
        &self,
        requested: &str,
        allow_execution: bool,
        additional: Option<&Path>,
    ) -> Result<Admission, WrapperAccessError> {
        // Named as what it is, not as an unknown root.
        self.refuse_network(requested)?;
        // A `~` path the home folder cannot resolve is refused as such.
        self.resolve_tilde(requested, requested)?;
        let candidate = self.candidate(requested).ok_or_else(|| {
            self.refuse_as(
                JudgeFileRefusal::RootUnknown,
                requested,
                "relative file inspection needs the agent's working directory",
            )
        })?;
        let spelling = candidate.to_str().ok_or_else(|| {
            self.refuse_read_error_as(
                JudgeUnavailableCause::IoOther,
                requested,
                "file path is not representable without loss",
            )
        })?;
        // Retain share-off, private-directory and credential checks on both
        // spelling and canonical target, before considering a capability.
        // The built-in block-list and the path lists (Vellum #16310, #16315)
        // run in `admit`, so a path they refuse is never offered on request
        // nor answered as missing.
        self.admit(spelling)?;
        let canonical = candidate.canonicalize().ok();
        let normal_unwritten = canonical
            .is_none()
            .then(|| super::written::normal(&candidate));
        let unwritten_in_scope = normal_unwritten.as_deref().is_some_and(|normal| {
            std::fs::symlink_metadata(&candidate).is_err()
                && self.command_scope.as_ref().is_some_and(|scope| {
                    scope.admits(normal)
                        && scope.written_at(&candidate).is_some_and(|file| {
                            file.derived_source.is_some()
                                || super::written::shown(file, false).is_some_and(|shown_text| {
                                    shown_text.starts_with(super::written::WRITTEN_FROM_COMMAND)
                                })
                        })
                })
        });
        if let Some(expected) = additional {
            let matches_expected = canonical.as_deref() == Some(expected)
                || (unwritten_in_scope && normal_unwritten.as_deref() == Some(expected));
            if !matches_expected {
                return Err(self.refuse_read_error_as(
                    JudgeUnavailableCause::IoOther,
                    requested,
                    "passed script changed before inspection",
                ));
            }
            if unwritten_in_scope {
                if !Path::new(requested).is_absolute()
                    && let Ok(root) = self.root.as_ref()
                    && let Some(real_anc) = candidate
                        .ancestors()
                        .skip(1)
                        .find_map(|anc| anc.canonicalize().ok())
                {
                    let limit = self.containment(root);
                    if !real_anc.starts_with(limit)
                        && !self.symlink_target_admitted(&candidate, &real_anc)
                    {
                        return Err(self.refuse_as(
                            JudgeFileRefusal::SymlinkEscape,
                            requested.trim(),
                            format!(
                                "relative path {:?} leaves the agent's working directory through a symlink",
                                requested.trim()
                            ),
                        ));
                    }
                }
                let normal_str = normal_unwritten
                    .as_deref()
                    .and_then(Path::to_str)
                    .ok_or_else(|| {
                        self.refuse_read_error_as(
                            JudgeUnavailableCause::IoOther,
                            requested,
                            "canonical file path is not representable without loss",
                        )
                    })?;
                self.admit(normal_str)?;
                let written = self
                    .command_scope
                    .as_ref()
                    .and_then(|scope| scope.written_at(&candidate))
                    .and_then(|file| super::written::shown(file, false));
                return Ok(Admission {
                    candidate: spelling.into(),
                    read_path: normal_str.into(),
                    external: false,
                    own_temp: false,
                    data: false,
                    written,
                    opened: None,
                    open_error: None,
                });
            }
        }
        // §0a step 3 (1): a file this command writes is shown from its text,
        // after the block-list above and before containment (nothing is read
        // from disk), when it is not on disk yet or the command replaces it
        // with a body its text carries. An existing file otherwise reads as
        // today.
        if additional.is_none()
            && let Some(file) = self
                .command_scope
                .as_ref()
                .and_then(|scope| scope.written_at(&candidate))
            && let Some(text) =
                super::written::shown(file, std::fs::symlink_metadata(&candidate).is_ok())
        {
            return Ok(Admission {
                candidate: spelling.into(),
                read_path: spelling.into(),
                external: false,
                own_temp: false,
                data: false,
                written: Some(text),
                opened: None,
                open_error: None,
            });
        }
        // Contained in the project boundary when the client reported one
        // (root drift, option (b)); otherwise in the cwd root. Also admits
        // target-verified workspace/toolchain symlinks whose resolved target
        // passes allowlist/Nix store checks (Bug 14).
        let contained = self.root.as_ref().is_ok_and(|root| {
            let matches_limit = |limit: &Path| {
                lexically_contained(limit, &candidate)
                    && canonical.as_ref().is_none_or(|path| {
                        path.starts_with(limit) || self.symlink_target_admitted(&candidate, path)
                    })
            };
            matches_limit(self.containment(root))
                || (Path::new(requested).is_absolute()
                    && self.home.as_deref().is_some_and(|home| {
                        mw_core::heuristic::verified_git_workspace_roots(root, Some(home))
                            .iter()
                            .any(|extra| matches_limit(extra))
                    }))
        });
        if contained && additional.is_none() {
            if let Some(real) = canonical.as_deref()
                && real != candidate.as_path()
            {
                self.inner.note_resolved_path_alias(&candidate, real);
            }
            #[cfg(windows)]
            if !Path::new(requested).is_absolute() {
                self.admit_windows_relative(requested)?;
            }
            // Bug 5: pin the workspace object by opening via component-pinned
            // `mw_wrapper::open_pinned` immediately after policy checks so the
            // read never re-canonicalizes or follows a swapped symlink.
            let (opened, open_error) = if self.inner.supports_pinned_open() {
                if let Some(real) = canonical.as_ref() {
                    match mw_wrapper::open_pinned(real, !allow_execution) {
                        Ok(file) => (Some((real.clone(), file)), None),
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => (None, None),
                        Err(_)
                            if allow_execution
                                && std::fs::symlink_metadata(real).is_ok_and(|m| m.is_dir()) =>
                        {
                            (
                                None,
                                Some(std::io::Error::from(std::io::ErrorKind::IsADirectory)),
                            )
                        }
                        Err(err) => (None, Some(err)),
                    }
                } else {
                    (None, None)
                }
            } else {
                (None, None)
            };
            return Ok(Admission {
                candidate: spelling.into(),
                read_path: spelling.into(),
                external: false,
                own_temp: false,
                data: false,
                written: None,
                opened,
                open_error,
            });
        }
        if allow_execution
            && let Some(canonical) = canonical.as_ref()
            && (additional == Some(canonical.as_path())
                || self
                    .command_scope
                    .as_ref()
                    .is_some_and(|scope| scope.admits(canonical)))
        {
            let path = canonical.to_str().ok_or_else(|| {
                self.refuse_read_error_as(
                    JudgeUnavailableCause::IoOther,
                    requested,
                    "canonical file path is not representable without loss",
                )
            })?;
            // This exact final spelling is the path the no-follow primitive
            // will open, even if the original alias changed during discovery.
            self.admit(path)?;
            if canonical.as_path() != candidate.as_path() {
                self.inner.note_resolved_path_alias(&candidate, canonical);
            }
            // Round 3, A (Wren #15361/#15366 (7), Vellum #15363 (1)/#15367
            // (7)): a file in a shared temporary folder that is only passed
            // on (by a shown script to a program, or by the call to a script)
            // is read through step 5's checks (owner, plain file, one link,
            // no final link), and refused when they fail or are off. Also for
            // the passed loop's own read, which carries `additional`.
            #[cfg(unix)]
            if self
                .command_scope
                .as_ref()
                .is_some_and(|scope| scope.only_passed(canonical))
                && (super::own_temp::in_shared_temp(&candidate)
                    || super::own_temp::in_shared_temp(canonical))
            {
                if super::own_temp::grant(&candidate, Some(canonical))
                    != super::own_temp::Grant::Admit
                {
                    return Err(self.refuse_not_own_temp(requested));
                }
                return Ok(Admission {
                    candidate: spelling.into(),
                    read_path: path.into(),
                    external: true,
                    own_temp: true,
                    data: false,
                    written: None,
                    opened: None,
                    open_error: None,
                });
            }
            return Ok(Admission {
                candidate: spelling.into(),
                read_path: path.into(),
                external: true,
                own_temp: false,
                data: false,
                written: None,
                opened: None,
                open_error: None,
            });
        }
        // Round 3, A (Vellum #15355, Wren #15354): a data file outside the
        // root, for a read the judge asks for. Root condition (Vellum #16280,
        // #16297; the owner's ruling: file access is a block-list, never a
        // fence): any file outside the root that the block-list admits, named
        // by the call or not, by an absolute spelling or a relative one that
        // climbs out (the kernel's resolution from the root is the file).
        // Never in a shared temporary folder, by its own test over the
        // spelling's and the real file's folders (so also when the proxy runs
        // as root, where step 5 is off): such a path goes to step 5 below,
        // and its opened-file checks decide. The test resolves a `..` in the
        // spelling as the kernel does, so a lexical decoy never routes it.
        // Only for the judge's own read (Vellum #15320: data is
        // grant-on-request), never for hydration's file or script pass.
        // Hydration's file pass is told it can be read on request, under its
        // own cause (Wren #15366 (8), Vellum #15367 (8)), never that it is
        // unavailable; its script pass too (candidate B, Vellum #15995).
        // Regular files only, tested before any open and for every role (Wren
        // #15383, finding 1): opening a FIFO releases a waiting writer and
        // opening a device has effects of its own, before any verdict. A
        // named folder, FIFO, socket or device is refused under its own cause
        // (Wren #15402 finding A: `/dev/null` is a named path on many calls,
        // and is no unread file), never counted as readable on request. The
        // shared wrapper open refuses them too, unopened.
        #[cfg(unix)]
        if allow_execution
            && matches!(
                self.role(),
                JudgeUnavailableKind::Tool
                    | JudgeUnavailableKind::File
                    | JudgeUnavailableKind::Script
            )
            && additional.is_none()
            && !self.inner.is_remote()
            && let Some(canonical) = canonical.as_ref()
            && !super::own_temp::in_shared_temp(&candidate)
            && !super::own_temp::in_shared_temp(canonical)
        {
            let metadata = std::fs::metadata(canonical);
            if !metadata.as_ref().is_ok_and(std::fs::Metadata::is_file) {
                // Vellum #21030: the judge's read of a folder is told it is
                // one, with the paths the call names in it.
                let reason = if self.role() == JudgeUnavailableKind::Tool
                    && metadata.as_ref().is_ok_and(std::fs::Metadata::is_dir)
                {
                    self.folder_answer(requested, &[candidate.as_path(), canonical.as_path()])
                } else {
                    format!(
                        "path {requested:?} is not a regular file (a folder, FIFO, socket or device); it is never opened"
                    )
                };
                return Err(self.refuse_read_error_as(
                    JudgeUnavailableCause::NotRegularFile,
                    requested,
                    reason,
                ));
            }
            let path = canonical.to_str().ok_or_else(|| {
                self.refuse_read_error_as(
                    JudgeUnavailableCause::IoOther,
                    requested,
                    "canonical file path is not representable without loss",
                )
            })?;
            // The real file passes the same block-list as the spelling, also
            // before it is offered on request: a harmless name can sit in
            // front of a store (Wren #15643 (1)). This repeats the `admit` at
            // the top of this function, which already tests the spelling and
            // its resolved file (the store rule looks at the resolved path);
            // it is a second look at the exact path that gets opened (Wren
            // #15688, Vellum #15689: mutant bl3 is equivalent for that reason).
            self.admit(path)?;
            // Candidate B (Vellum #15995, Wren #15997): the script pass is
            // told the same as the file pass, under the same tests the
            // judge's own read takes here, instead of "content unavailable".
            // A file the call runs was admitted above by the executed grant.
            if matches!(
                self.role(),
                JudgeUnavailableKind::File | JudgeUnavailableKind::Script
            ) {
                // The cause travels as its own error, never as text a file
                // name could imitate (Wren #15383 finding 2). A spelling
                // through a link names the real file too, so it never reads
                // as a file inside the root (Wren #15643 (2)). A relative or
                // dotted spelling is offered as the real file: that is the
                // path the judge's read then names exactly.
                self.count_read_error_as(JudgeUnavailableCause::OnRequest, requested);
                let offered = if Path::new(requested).is_absolute()
                    && !super::written::through_dot_dot(&candidate)
                {
                    candidate.as_path()
                } else {
                    canonical.as_path()
                };
                let real = if canonical.as_path() == offered {
                    String::new()
                } else {
                    format!(" (through a link: the file is {})", canonical.display())
                };
                return Err(WrapperAccessError::ReadableOnRequest(format!(
                    "{} {}{real}",
                    super::READABLE_ON_REQUEST,
                    offered.display()
                )));
            }
            return Ok(Admission {
                candidate: spelling.into(),
                read_path: path.into(),
                external: true,
                own_temp: false,
                data: true,
                written: None,
                opened: None,
                open_error: None,
            });
        }
        // §0a step 5 (D-11): the agent's own file in a shared temporary
        // folder, per file and only for a read; the wrapper checks the opened
        // file again. Windows keeps the refusal below (U29).
        // Root condition (Sieve #16300): "named" no longer decides whether the
        // file may be read, and the three checks stay (the proxy's user owns
        // it, a plain file, one link): they prove the file is the user's own,
        // not one another user planted for the judge to quote. An absolute
        // spelling or a relative climb that lands in a shared folder takes
        // the same checks on its real file. A file the call or a shown script
        // names is read ahead as before; any other is offered on request in
        // read-ahead and read when the judge asks.
        // Round 3, A (Wren #15354): a literal path word of the call or a shown
        // script also counts as named; the opened-file half never moves.
        #[cfg(unix)]
        if allow_execution && additional.is_none() && !self.inner.is_remote() {
            match super::own_temp::grant(&candidate, canonical.as_deref()) {
                super::own_temp::Grant::NotTemp => {}
                super::own_temp::Grant::Refuse => {
                    // Vellum #21030: the judge's read of a folder is told it
                    // is one, with the paths the call names in it (the count
                    // stays this rule's).
                    if self.role() == JudgeUnavailableKind::Tool
                        && let Some(canonical) = canonical.as_deref()
                        && std::fs::symlink_metadata(canonical)
                            .is_ok_and(|metadata| metadata.is_dir())
                    {
                        return Err(self.refuse_requested_as(
                            JudgeFileRefusal::NotOwnTempFile,
                            requested,
                            self.folder_answer(requested, &[candidate.as_path(), canonical]),
                        ));
                    }
                    return Err(self.refuse_not_own_temp(requested));
                }
                super::own_temp::Grant::Admit => {
                    let path = canonical.as_deref().and_then(Path::to_str).ok_or_else(|| {
                        self.refuse_read_error_as(
                            JudgeUnavailableCause::IoOther,
                            requested,
                            "canonical file path is not representable without loss",
                        )
                    })?;
                    self.admit(path)?;
                    let named = Path::new(requested).is_absolute()
                        && self.command_scope.as_ref().is_some_and(|scope| {
                            super::own_temp::names(&scope.named_text, requested)
                                || super::own_temp::names(&scope.named_text, path)
                                || scope.literal_origin(&candidate).is_some()
                        });
                    if !named
                        && matches!(
                            self.role(),
                            JudgeUnavailableKind::File | JudgeUnavailableKind::Script
                        )
                    {
                        self.count_read_error_as(JudgeUnavailableCause::OnRequest, requested);
                        return Err(WrapperAccessError::ReadableOnRequest(format!(
                            "{} {path}",
                            super::READABLE_ON_REQUEST
                        )));
                    }
                    return Ok(Admission {
                        candidate: spelling.into(),
                        read_path: path.into(),
                        external: true,
                        own_temp: true,
                        data: false,
                        written: None,
                        opened: None,
                        open_error: None,
                    });
                }
            }
        }
        // Root condition (Vellum #16280, #16297): a path outside the root
        // that does not resolve now is missing, after the block-list at the
        // top of this function (the spelling and its lexical form, since
        // there is no real file), never "outside the agent's working
        // directory". A link loop or a folder that may not be searched keeps
        // its own cause.
        #[cfg(unix)]
        if allow_execution
            && matches!(
                self.role(),
                JudgeUnavailableKind::Tool
                    | JudgeUnavailableKind::File
                    | JudgeUnavailableKind::Script
            )
            && additional.is_none()
            && !self.inner.is_remote()
            && canonical.is_none()
            && let Err(error) = candidate.canonicalize()
        {
            let (cause, what) = match error.kind() {
                std::io::ErrorKind::NotFound => (JudgeUnavailableCause::NotFound, "does not exist"),
                std::io::ErrorKind::PermissionDenied => (
                    JudgeUnavailableCause::PermissionDenied,
                    "can't be reached: permission denied",
                ),
                _ => (JudgeUnavailableCause::IoOther, "can't be resolved"),
            };
            // Vellum #21030: the judge's read of a missing path is told the
            // paths the call names with the same file name.
            let note = if self.role() == JudgeUnavailableKind::Tool
                && matches!(cause, JudgeUnavailableCause::NotFound)
            {
                self.missing_note(&candidate)
            } else {
                String::new()
            };
            return Err(self.refuse_read_error_as(
                cause,
                requested,
                format!("path {requested:?} {what}{note}"),
            ));
        }
        // Keep the established wording for relative escapes; callers and
        // tests match "escapes the agent's working directory".
        let reason = if Path::new(requested).is_absolute() {
            format!(
                "path {requested:?} is outside the agent's working directory and is not an exact file executed by this command"
            )
        } else {
            format!(
                "relative path {requested:?} escapes the agent's working directory and is not an exact file executed by this command"
            )
        };
        Err(self.refuse_requested_as(JudgeFileRefusal::EscapesRoot, requested, reason))
    }

    /// §0a step 5's refusal: in a shared temporary folder, but not provably
    /// the agent's own plain file (its own reason key, Ledger #12815).
    fn refuse_not_own_temp(&self, requested: &str) -> WrapperAccessError {
        self.refuse_requested_as(
            JudgeFileRefusal::NotOwnTempFile,
            requested,
            format!(
                "path {requested:?} is in a shared temporary folder but is not a plain file owned by this user; its contents are not shown"
            ),
        )
    }

    async fn scoped_prefixes(
        &self,
        requested: &str,
        admission: &Admission,
        prefixes: &[String],
    ) -> Result<(), WrapperAccessError> {
        for path in [requested, &admission.candidate, &admission.read_path] {
            if let Some(prefix) = mw_wrapper::blocked_prefix_match_async(path, prefixes)
                .await
                .map_err(|error| self.inner_failure(requested, error))?
            {
                return Err(self.inner_failure(
                    requested,
                    WrapperAccessError::BlockedPrefix {
                        path: path.into(),
                        prefix,
                    },
                ));
            }
        }
        Ok(())
    }

    /// The path lists again at the read (Vellum #16315): the same decision as
    /// admission, on the absolute spellings and the file the read opens, so
    /// an entry a permitted allow lifts is not refused here.
    async fn scoped_lists(
        &self,
        requested: &str,
        admission: &Admission,
    ) -> Result<(), WrapperAccessError> {
        let opened = Path::new(&admission.read_path);
        let real = opened
            .canonicalize()
            .unwrap_or_else(|_| super::lexical_join(Path::new(""), opened));
        for path in [requested, &admission.candidate, &admission.read_path] {
            if !Path::new(path).is_absolute() {
                continue;
            }
            if let super::path_lists::ListVerdict::Refused { entry, .. } =
                self.lists.decide(path, &real, self.home.as_deref())
            {
                return Err(self.inner_failure(
                    requested,
                    WrapperAccessError::BlockedPrefix {
                        path: path.into(),
                        prefix: entry,
                    },
                ));
            }
        }
        Ok(())
    }

    pub(super) async fn preflight_scoped(
        &self,
        request: &JudgeToolRequest,
        prefixes: &[String],
    ) -> Result<(), WrapperAccessError> {
        let admission = self.admit_scoped(
            request.path(),
            matches!(request, JudgeToolRequest::ReadFile { .. }),
        )?;
        self.scoped_lists(request.path(), &admission).await?;
        // The caller's list is the user's `judge.blocked_prefixes`, which the
        // lists above decide with its allows; only an entry beyond it is
        // checked here.
        let extra: Vec<String> = prefixes
            .iter()
            .filter(|prefix| !self.lists.user_blocked.contains(prefix))
            .cloned()
            .collect();
        self.scoped_prefixes(request.path(), &admission, &extra)
            .await?;
        #[cfg(windows)]
        if !admission.external {
            self.inner
                .preflight_judge_request(
                    request,
                    self.root.as_ref().ok().map(PathBuf::as_path),
                    prefixes,
                )
                .await
                .map_err(|error| self.inner_failure(request.path(), error))?;
        }
        Ok(())
    }

    pub(super) async fn read_scoped(
        &self,
        requested: &str,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        self.read_scoped_with_bounds(requested, self.scoped_bounds)
            .await
    }

    pub(super) async fn read_scoped_with_bounds(
        &self,
        requested: &str,
        bounds: crate::wrapper_client::FileReadBounds,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        self.read_scoped_candidate_with_bounds(requested, None, bounds)
            .await
    }

    async fn read_scoped_candidate(
        &self,
        requested: &str,
        additional: Option<&Path>,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        self.read_scoped_candidate_with_bounds(requested, additional, self.scoped_bounds)
            .await
    }

    async fn read_scoped_candidate_with_bounds(
        &self,
        requested: &str,
        additional: Option<&Path>,
        bounds: crate::wrapper_client::FileReadBounds,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        let mut admission = self.admit_scoped_candidate(requested, true, additional)?;
        self.scoped_lists(requested, &admission).await?;
        // §0a step 3 (1): from the command text, never from disk, and never
        // counted as unseen.
        if let Some(text) = &admission.written {
            // Cut at the UI-configured bounds, then apply the overlay (Quill #19926).
            let (content, cut, kept) =
                bounded_overlay_kept_with(&self.redact_base(text), &self.redact_keys, bounds);
            return Ok(JudgeToolResponse {
                content,
                truncated: Some(cut),
                total_bytes: None,
                source_shown_bytes: cut.then_some(kept),
                ends_with_newline: None,
            });
        }
        #[cfg(windows)]
        let original_relative =
            (!admission.external && !Path::new(requested).is_absolute()).then(|| {
                JudgeToolRequest::ReadFile {
                    path: requested.into(),
                }
            });
        #[cfg(windows)]
        if let Some(request) = &original_relative {
            self.preflight_inner_relative(request).await?;
        }
        // Local reads fetch past `bounds` so redaction sees token-pattern
        // secrets and nested fields straddling the cut before slicing back to
        // `bounds` (Sieve #16228, #25366; Wren #25367). Remote reads already
        // used read == cut on master and stay strictly at `bounds`.
        let fetch_bounds = if self.inner.is_remote() {
            bounds
        } else {
            lookahead_read_bounds(bounds)
        };
        let fetched_with_lookahead = !self.inner.is_remote()
            && (fetch_bounds != bounds || (admission.data && bounds.max_lines.is_some()));
        let response = if admission.own_temp {
            // The same no-follow open, plus owner, type and link count on the
            // opened file (§0a step 5). Generic/remote wrappers fail closed.
            // A refusal on the opened file (it changed owner, gained a link
            // or became a link since the filter) is this rule's refusal.
            match self
                .inner
                .read_own_temp_file_canonical_bounded(&admission.read_path, fetch_bounds)
                .await
            {
                Err(WrapperAccessError::Transport(_)) => {
                    return Err(self.refuse_not_own_temp(requested));
                }
                other => other,
            }
        } else if admission.data {
            // Root condition, in U29's order (Sieve #16228, #25366): a data
            // file outside the root is read past `bounds.max_bytes` (up to
            // `fetch_bounds.max_bytes`) by the same guarded open and redacted
            // before slicing to `bounds` below, so a secret across that slice
            // is never shown half redacted. A wrapper without the whole
            // primitive (or an open it refuses) answers with the bounded read.
            match self
                .inner
                .read_executed_file_canonical(&admission.read_path, fetch_bounds.max_bytes)
                .await
            {
                Err(WrapperAccessError::Transport(_)) => {
                    self.inner
                        .read_file_canonical_bounded(&admission.read_path, fetch_bounds)
                        .await
                }
                other => other,
            }
        } else if admission.external {
            // The exact primitive opens this spelling without re-resolving
            // symlinks. Generic/remote wrappers fail closed by default.
            self.inner
                .read_file_canonical_bounded(&admission.read_path, fetch_bounds)
                .await
        } else if let Some(err) = admission.open_error.take() {
            Err(WrapperAccessError::io("file read failed", err))
        } else if let Some((canonical, file)) = admission.opened.take()
            && let Some(pinned_result) = self
                .inner
                .read_opened_file_bounded(&canonical, file, fetch_bounds)
                .await
        {
            pinned_result
        } else {
            self.inner
                .read_file_bounded(&admission.read_path, fetch_bounds)
                .await
        }
        .map_err(|error| {
            // Quill #21227: the cause is the wrapper's own typed result,
            // taken before a caveat can replace it; never a fresh lookup of
            // the path after the read.
            #[cfg(unix)]
            let kind = error.io_kind();
            let error = self.relative_miss(requested, self.inner_failure(requested, error));
            // Vellum #21030: the judge's read of a missing path is told the
            // paths the call names with the same file name, and its read of
            // a folder in the project that it is one (Quill #21118). The
            // admitted path is absolute: `candidate` joins a relative request
            // to the root.
            #[cfg(unix)]
            if self.role() == JudgeUnavailableKind::Tool {
                match kind {
                    Some(std::io::ErrorKind::NotFound) => {
                        return self.with_missing_note(Path::new(&admission.candidate), error);
                    }
                    // Its read of the handle it opened found a folder (a link
                    // to one is that folder, as the wrapper resolves it before
                    // it opens; Quill #21166 minor).
                    Some(std::io::ErrorKind::IsADirectory) => {
                        return self.with_folder_answer(
                            requested,
                            Path::new(&admission.read_path),
                            error,
                        );
                    }
                    _ => {}
                }
            }
            error
        })?;
        #[cfg(windows)]
        if let Some(request) = &original_relative {
            self.admit_windows_relative(requested)?;
            self.preflight_inner_relative(request).await?;
        }
        // judge-e2e §0a step 6 (Atlas; Wren #12681/#12744, Sieve #12746): an
        // admitted file this command executes (outside the root, or inside it)
        // that is not text is described by facts, never by its content, when
        // the wrapper can describe the file it opened. Read-only mentions keep
        // their own path: in the root today's answer, and an own temporary
        // file (step 5) that the command only names never gets facts (Sieve
        // #12746 condition 2) and keeps the `not_text` refusal.
        let not_text = response
            .content
            .starts_with(mw_wrapper::file_inspect::NON_UTF8_NOTE)
            || response
                .content
                .chars()
                .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'));
        // A data file is never described by facts (Wren #15366 (1), #15329
        // (1)): the call only names it; a non-text one takes `not_text`.
        let executed = !admission.own_temp
            && !admission.data
            && (admission.external || self.kind_of(requested) == JudgeUnavailableKind::Script);
        // A file on disk that this command also writes is shown as it is,
        // with a note that a later step may read something else (§0a step 3
        // (1); Coordinator #13051). Facts get the same scope (Quill #22826
        // point 3): a pin's match describes the bytes on disk now.
        let also_written = additional.is_none()
            && self
                .command_scope
                .as_ref()
                .zip(self.candidate(requested))
                .is_some_and(|(scope, candidate)| scope.writes(&candidate));
        if not_text
            && executed
            && let Some((described, replaced)) = self
                .describe_executed(requested, &admission, also_written)
                .await?
        {
            let described = if replaced {
                super::written::on_disk_note(described)
            } else {
                described
            };
            // Complete: the facts are the whole answer (U12).
            return Ok(JudgeToolResponse::file(
                self.redact(&described),
                false,
                None,
            ));
        }
        if not_text && admission.external {
            return Err(self.refuse_read_error_as(
                JudgeUnavailableCause::NotText,
                requested,
                if admission.data {
                    "named file is not plain text"
                } else {
                    "executed file is not plain text"
                },
            ));
        }
        // In the root, a non-text file without facts keeps today's answer.
        // Vellum #25428/#25431, Sieve #25432, Wren #25433: for an ungated
        // single-writer literal rewrite of an existing local file, show BOTH
        // uncut versions with exact byte counts in the trusted header.
        if additional.is_none()
            && let Some((content, total_bytes)) =
                self.format_replaced_on_disk_if_uncut(requested, &response, bounds)
        {
            return Ok(JudgeToolResponse {
                content,
                truncated: Some(false),
                total_bytes: Some(total_bytes),
                source_shown_bytes: None,
                ends_with_newline: None,
            });
        }
        // Sieve #25402, Wren #25403: for a single-writer literal append onto an
        // uncut on-disk file, combine the raw disk bytes and appended body with
        // the exact trailing-newline seam before redaction and bounding so the
        // judge sees the combined text as bash will read it.
        let append_combined = additional
            .is_none()
            .then(|| self.single_literal_append_body(requested))
            .flatten()
            .filter(|_| response.truncated == Some(false))
            .and_then(|appended| {
                let ends_with_nl = response.ends_with_newline?;
                let sep = if ends_with_nl { "\n" } else { "" };
                Some(format!("{}{sep}{appended}", response.content))
            });
        let (content, truncated, source_shown_bytes, total_bytes, appended_shown) =
            if let Some(combined_raw) = append_combined {
                let (content, truncated, source_shown_bytes) = self.redact_and_bound_read(
                    &combined_raw,
                    Some(false),
                    bounds,
                    false,
                    admission.external,
                );
                let appended_shown = truncated == Some(false);
                (
                    content,
                    truncated,
                    source_shown_bytes,
                    Some(combined_raw.len() as u64),
                    appended_shown,
                )
            } else {
                // Redact over the full lookahead buffer before slicing back to `bounds`,
                // then mark/label the kept file text (Sieve #13040, #16228, #24499,
                // #25366; Quill #19926; Wren #25367).
                let (content, truncated, source_shown_bytes) = self.redact_and_bound_read(
                    &response.content,
                    response.truncated,
                    bounds,
                    fetched_with_lookahead,
                    admission.external,
                );
                (
                    content,
                    truncated,
                    source_shown_bytes,
                    response.total_bytes,
                    false,
                )
            };
        let content = super::written::mark_file_text(content);
        let content = if appended_shown {
            super::written::appended_on_disk_note(content)
        } else if also_written {
            super::written::on_disk_note(content)
        } else {
            content
        };
        Ok(JudgeToolResponse {
            content,
            truncated,
            total_bytes,
            source_shown_bytes,
            ends_with_newline: None,
        })
    }

    /// Redact `raw` (fetched with lookahead on local wrappers) and slice it to
    /// `bounds`, returning `(content, truncated, source_shown_bytes)`.
    pub(super) fn redact_and_bound_read(
        &self,
        raw: &str,
        wrapper_truncated: Option<bool>,
        bounds: crate::wrapper_client::FileReadBounds,
        fetched_with_lookahead: bool,
        always_bound: bool,
    ) -> (String, Option<bool>, Option<usize>) {
        let (raw_bounded, raw_cut) = bounded_text_with(raw, bounds);
        let raw_kept_bytes = raw_bounded.len();
        let redacted_base = self.redact_base(raw);
        let needs_bound =
            always_bound || raw_cut || (fetched_with_lookahead && wrapper_truncated == Some(true));
        let (content, cut, kept_before_overlay) = if needs_bound {
            // If heavy secret redaction shrank a wrapper-truncated lookahead
            // buffer so that `bounds` would reach within
            // `LOOKAHEAD_TAIL_SAFETY_BYTES` of the wrapper's own cutoff, pull
            // the byte cap back so a secret chopped at the fetch cutoff can
            // never leak into the kept prefix.
            let mut effective_bounds = bounds;
            let mut forced_tail_cut = false;
            if fetched_with_lookahead && wrapper_truncated == Some(true) {
                let (preview, preview_cut) = bounded_text_with(&redacted_base, bounds);
                let dropped_bytes = redacted_base.len().saturating_sub(preview.len());
                let dropped_lines = redacted_base
                    .lines()
                    .count()
                    .saturating_sub(preview.lines().count());
                if !preview_cut
                    || (dropped_bytes < LOOKAHEAD_TAIL_SAFETY_BYTES && dropped_lines <= 1)
                {
                    let safe_max = redacted_base
                        .len()
                        .saturating_sub(LOOKAHEAD_TAIL_SAFETY_BYTES);
                    effective_bounds.max_bytes = effective_bounds.max_bytes.min(safe_max);
                    forced_tail_cut = true;
                }
            }
            let (content, cut, kept) =
                bounded_overlay_kept_with(&redacted_base, &self.redact_keys, effective_bounds);
            (content, cut || forced_tail_cut, Some(kept))
        } else {
            (
                mw_core::redaction::nested_field_overlay_for_judge(
                    &redacted_base,
                    &self.redact_keys,
                ),
                false,
                None,
            )
        };
        // A cut here is known; otherwise the wrapper's own report stands,
        // `None` (an older wrapper) staying "completeness unknown" (U12).
        let truncated = if cut { Some(true) } else { wrapper_truncated };
        // Sieve #24499 (a): track pre-overlay kept source bytes so redaction
        // lengthening a cut prefix never makes `cut_of` report `0 not seen`.
        let source_shown_bytes = (truncated == Some(true)).then(|| match kept_before_overlay {
            Some(kept) => kept.min(raw_kept_bytes),
            None => raw_kept_bytes,
        });
        (content, truncated, source_shown_bytes)
    }

    /// Facts for an admitted executed file that is not text, or `None` when
    /// the wrapper has none. Outside the root the admission already holds the
    /// exact canonical path the wrapper opened; inside it the wrapper resolved
    /// the path itself, so the canonical file is admitted again under the same
    /// rules (an alias that the scope or a blocked prefix refuses stays
    /// refused) before any fact is taken from it.
    async fn describe_executed(
        &self,
        requested: &str,
        admission: &Admission,
        also_written: bool,
    ) -> Result<Option<(String, bool)>, WrapperAccessError> {
        let canonical = if admission.external {
            admission.read_path.clone()
        } else {
            let Some(canonical) = self
                .candidate(requested)
                .and_then(|candidate| candidate.canonicalize().ok())
            else {
                return Ok(None);
            };
            self.check_candidate_alias(requested, &canonical).await?;
            canonical.to_string_lossy().into_owned()
        };
        // The same call may write this file under another spelling (Quill
        // #22933): the requested spelling's lexical match is not enough. A
        // resolved match is labelled as written; an unresolved overlap only
        // withholds a pin's endorsement (the facts stay as on-disk evidence).
        // It runs only after the wrapper returned facts (Quill #22979).
        let written = std::sync::atomic::AtomicBool::new(also_written);
        let may_be_replaced = || {
            let overlap = self
                .command_scope
                .as_ref()
                .map_or(WriteOverlap::None, |scope| {
                    scope.may_write(Path::new(&canonical), |path| {
                        self.write_destination_refused(path)
                    })
                });
            if overlap == WriteOverlap::Same {
                written.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            written.load(std::sync::atomic::Ordering::Relaxed)
                || overlap == WriteOverlap::Unresolved
        };
        // A pin is endorsed only when the call is this program alone, named
        // by the spelling asked for (lexically; no file-system call).
        let sole = self
            .command_scope
            .as_ref()
            .and_then(|scope| scope.sole_program.as_deref())
            .and_then(|program| self.candidate(program))
            .is_some_and(|program| Some(program) == self.candidate(requested));
        let described = super::binary_facts::describe(
            self.inner,
            requested,
            &canonical,
            self.class_of(&canonical).label(),
            &self.trusted_programs,
            sole,
            may_be_replaced,
        )
        .await;
        Ok(described.map(|described| (described, written.into_inner())))
    }

    /// The guard's path boundary for a path the command writes (Quill
    /// #22963): the network-share and device check the requested path gets
    /// first, lexical, so a refused path is never touched. A path that is not
    /// representable as text cannot be checked, so it counts as refused.
    pub(super) fn write_destination_refused(&self, path: &Path) -> bool {
        path.to_str().is_none_or(|text| self.off_root_network(text))
    }

    async fn check_candidate_alias(
        &self,
        requested: &str,
        canonical: &Path,
    ) -> Result<(), WrapperAccessError> {
        let admission = self.admit_scoped_candidate(requested, true, Some(canonical))?;
        self.scoped_lists(requested, &admission).await
    }

    /// Round 3, A (Vellum Sieve/Judge #15328): a file of the per-call array
    /// that the command (or a script it runs) executes, shown whole up to
    /// [`EXECUTED_FILE_MAX_BYTES`] with no line cap, in the root too (an
    /// in-root file otherwise leaves through the contained branch and reads
    /// at 200 lines). The same admission and blocked prefixes as
    /// [`Self::read_scoped`]; then the real file is admitted again under the
    /// same rules, as [`Self::describe_executed`] does, and the wrapper's
    /// whole-file primitive opens that exact spelling without following a
    /// link. A written or own-temporary file, a remote or older transport, an
    /// open the primitive refuses, and a file that is not text all read
    /// exactly as `read_scoped` does today. A relative name after the
    /// command's `cd` opens where `read_file` opens it.
    async fn read_executed_whole(
        &self,
        requested: &str,
        prior_writer: Option<&str>,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        let previous = self.begin_role(JudgeUnavailableKind::Script);
        #[cfg(unix)]
        let result = match self.cd_read(requested) {
            Ok(Some(read)) => self
                .read_executed_whole_at(&read.path, None, prior_writer)
                .await
                .map(|response| read.labelled(response)),
            Ok(None) => {
                self.read_executed_whole_at(requested, None, prior_writer)
                    .await
            }
            Err(error) => Err(error),
        };
        // U28 W1 (b): no join off Unix; a name run in another folder is refused.
        #[cfg(not(unix))]
        let result = match self.cd_unjoined(requested) {
            Ok(()) => {
                self.read_executed_whole_at(requested, None, prior_writer)
                    .await
            }
            Err(error) => Err(error),
        };
        self.end_role(previous);
        result
    }

    /// Round 3 (Vellum #15580): a file that configures a tool the call runs,
    /// read whole for the prompt only: admitted for this one read as that
    /// exact file, never for the judge's own reads.
    async fn read_configured_whole(
        &self,
        source: &str,
        canonical: &Path,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        let previous = self.begin_role(JudgeUnavailableKind::Script);
        let result = self
            .read_executed_whole_at(source, Some(canonical), None)
            .await;
        self.end_role(previous);
        result
    }

    /// An existing target stays subject to its regular file read. This
    /// promotion gives it the executed role for nested discovery only when
    /// the ordinary local project boundary already covers it.
    fn local_replacement_target(&self, path: &Path) -> bool {
        !self.remote_mode
            && !self.inner.is_remote()
            && self.share
            && self.root.as_ref().is_ok_and(|base| path.starts_with(base))
            && self.plain_replacement_file(path)
    }

    fn plain_replacement_file(&self, path: &Path) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            !self.write_destination_refused(path)
                && !super::written::through_dot_dot(path)
                && std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && m.nlink() == 1)
                && path.canonicalize().is_ok_and(|actual| actual == path)
        }
        #[cfg(not(unix))]
        {
            // Same boundary as write_overlap: no safe link probe available.
            let _ = path;
            false
        }
    }

    /// Reuse a source *already* read by the guard in this evaluation. Never
    /// fetch an extra file or grant the judge a different read capability.
    /// Command facts and the ordered, single-writer analysis must agree.
    fn prepared_replacement<'a>(
        &self,
        scope: &CommandScope,
        destination: &Path,
        scripts: &'a [ReferencedScriptSnippet],
        files: &'a [crate::judge_context::ReferencedFileSnippet],
    ) -> Option<(crate::judge_context::PreparedSource, &'a str)> {
        use crate::judge_context::PreparedSource;
        use mw_core::judge_verification::ProgramView;
        let (source, _, copy) = scope.written_at(destination)?.derived_source.as_ref()?;
        if self.remote_mode
            || self.inner.is_remote()
            || !self.share
            || !self.plain_replacement_file(destination)
        {
            return None;
        }
        let (raw, text) = scripts
            .iter()
            .filter_map(|s| {
                (s.level == 0
                    && !s.truncated
                    && matches!(
                        s.budget_role,
                        ScriptBudgetRole::Executed | ScriptBudgetRole::NonExecutedOperand
                    ))
                .then_some((s.path.as_deref()?, s.content.as_str()))
            })
            .chain(
                files
                    .iter()
                    .filter(|f| !f.truncated)
                    .map(|f| (f.path.as_str(), f.content.as_str())),
            )
            .find(|(path, text)| self.matches_input(path, source) && usable_text(text))?;
        if !self.plain_replacement_file(source)
            || scope.may_write(source, |path| self.write_destination_refused(path))
                != WriteOverlap::None
        {
            return None;
        }
        let binding = PreparedSource {
            path: raw.to_owned(),
            absolute: source.to_str()?.to_owned(),
            view: if *copy {
                ProgramView::CopySource
            } else {
                ProgramView::TransformSource
            },
            digest: PreparedSource::fingerprint(text),
        };
        Some((binding, super::written::file_text(text)))
    }

    /// A read must name this exact file under the guard's cwd resolution.
    /// Neither a shared basename nor a normalized path through '..' suffices.
    fn matches_input(&self, name: &str, expected: &Path) -> bool {
        #[cfg(unix)]
        let resolved = self.cd_resolved_path(name);
        #[cfg(not(unix))]
        let resolved: Option<String> = None;
        self.candidate(resolved.as_deref().unwrap_or(name))
            .is_some_and(|p| !super::written::through_dot_dot(&p) && p == expected)
    }

    /// Content-determined single-source writers (`cp`, `mv`, `cat >`, or
    /// literal self-contained `sed`/`awk`/`head`/`tail` `SRC > DST`): show
    /// `SRC` uncut under a trusted label when local, `DST` does not exist yet
    /// on disk, `SRC` is unwritten, and `SRC` reads whole through
    /// `JudgeFileGuard` (preserving all sensitive-path, block-list, and
    /// redaction checks).
    async fn derived_view(&self, requested: &str) -> Option<JudgeToolResponse> {
        if self.inner.is_remote() {
            return None;
        }
        let scope = self.command_scope.as_ref()?;
        #[cfg(unix)]
        let resolved = self.cd_resolved_path(requested);
        #[cfg(not(unix))]
        let resolved: Option<String> = None;
        let candidate = self.candidate(resolved.as_deref().unwrap_or(requested))?;
        let (source, spelled, is_exact_copy) =
            scope.written_at(&candidate)?.derived_source.clone()?;
        if scope.written_at(&source).is_some() {
            return None;
        }
        // Only apply to a destination that does not exist on disk yet; an
        // existing file keeps its on-disk body visible under `WRITTEN_ON_DISK`
        // and retains its `PriorWriter` cap.
        match std::fs::symlink_metadata(&candidate) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => return None,
        }
        let response = self.read_derived_input(&source).await?;
        let content = format!(
            "{}\n{}",
            super::written::derived_source_label(&spelled, is_exact_copy),
            response.content
        );
        if content.len() > self.executed_max_bytes {
            return None;
        }
        Some(JudgeToolResponse {
            content,
            truncated: Some(false),
            total_bytes: response.total_bytes,
            source_shown_bytes: None,
            ends_with_newline: None,
        })
    }

    /// Both new and existing destinations use the same one-read source
    /// admission. It never grants access to the parent or to a later tool.
    async fn read_derived_input(&self, source: &Path) -> Option<JudgeToolResponse> {
        if self.remote_mode
            || self.inner.is_remote()
            || !self.share
            || self.write_destination_refused(source)
        {
            return None;
        }
        let canonical = source.canonicalize().ok()?;
        if !canonical.is_file() {
            return None;
        }
        #[cfg(unix)]
        if (super::own_temp::in_shared_temp(source) || super::own_temp::in_shared_temp(&canonical))
            && matches!(
                super::own_temp::grant(source, Some(&canonical)),
                super::own_temp::Grant::Refuse
            )
        {
            return None;
        }
        let response =
            Box::pin(self.read_executed_whole_at(source.to_str()?, Some(&canonical), None))
                .await
                .ok()?;
        (response.truncated == Some(false) && usable_text(&response.content)).then_some(response)
    }

    /// When a source was listed as available on request, resolve that exact
    /// input before judging a gated replacement. Never retry a refused,
    /// partial or missing read. Keep the independent destination read.
    async fn hydrate_replacement_inputs(
        &self,
        scope: &CommandScope,
        context: &mut JudgeContext,
        counts: &mut HydrationCounts,
    ) {
        for file in &scope.files {
            let Some((source, _, _)) = scope
                .written_at(&file.canonical)
                .and_then(|entry| entry.derived_source.as_ref())
            else {
                continue;
            };
            // Some run records are created by this very hydration pass.
            // The final source identity is attached afterwards. Use the
            // guard's complete command plan here and require agreement
            // with the settled run record at prompt fitting.
            if !runs_something(file)
                || !context.referenced_scripts.iter().any(|s| {
                    !s.truncated
                        && s.path
                            .as_deref()
                            .is_some_and(|p| self.matches_input(p, &file.canonical))
                        && super::written::has_trusted_written_prefix(
                            &s.content,
                            super::written::WRITTEN_ON_DISK,
                        )
                })
            {
                continue;
            }
            let pending = |name: &str, text: &str| {
                if !super::written::is_unavailable(text) || !self.matches_input(name, source) {
                    return false;
                }
                let issues = self.unavailable_causes_of(name);
                !issues.is_empty()
                    && issues
                        .iter()
                        .all(|e| *e == JudgeUnavailableCause::OnRequest)
            };
            let script = context.referenced_scripts.iter().position(|s| {
                s.level == 0 && s.path.as_deref().is_some_and(|p| pending(p, &s.content))
            });
            let operand = context
                .referenced_files
                .iter()
                .position(|f| pending(&f.path, &f.content));
            if script.is_none() && operand.is_none() {
                continue;
            }
            if !self.plain_replacement_file(&file.canonical)
                || !self.plain_replacement_file(source)
                || scope.may_write(source, |path| self.write_destination_refused(path))
                    != WriteOverlap::None
            {
                continue;
            }
            let previous = self.begin_role(JudgeUnavailableKind::Script);
            let read = self.read_derived_input(source).await;
            self.end_role(previous);
            if let Some(response) = read {
                let shape = crate::judge_context::ReadShape::own(&response.content);
                if let Some(i) = script {
                    let slot = &mut context.referenced_scripts[i];
                    slot.content.clone_from(&response.content);
                    slot.shape = shape.clone();
                    slot.truncated = false;
                    counts.scripts_hydrated = counts.scripts_hydrated.saturating_add(1);
                    counts.scripts_unavailable = counts.scripts_unavailable.saturating_sub(1);
                }
                if let Some(i) = operand {
                    let slot = &mut context.referenced_files[i];
                    slot.content = response.content;
                    slot.shape = shape;
                    slot.truncated = false;
                    counts.files_hydrated = counts.files_hydrated.saturating_add(1);
                    counts.files_unavailable = counts.files_unavailable.saturating_sub(1);
                }
            }
        }
    }

    async fn read_executed_whole_at(
        &self,
        requested: &str,
        additional: Option<&Path>,
        prior_writer: Option<&str>,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        let admission = self.admit_scoped_candidate(requested, true, additional)?;
        self.scoped_lists(requested, &admission).await?;
        if additional.is_none()
            && let Some(view) = self.derived_view(requested).await
        {
            return Ok(view);
        }
        if admission
            .written
            .as_deref()
            .is_some_and(|text| text.starts_with(super::written::WRITTEN_FROM_COMMAND))
            && !self.inner.is_remote()
        {
            return self
                .read_scoped_with_bounds(
                    requested,
                    crate::wrapper_client::FileReadBounds {
                        max_lines: None,
                        max_bytes: self.executed_max_bytes,
                    },
                )
                .await;
        }
        if admission.written.is_some()
            || admission.own_temp
            || admission.data
            || self.inner.is_remote()
        {
            return self.read_scoped(requested).await;
        }
        let canonical = if admission.external {
            PathBuf::from(&admission.read_path)
        } else {
            let Some(canonical) = self
                .candidate(requested)
                .and_then(|candidate| candidate.canonicalize().ok())
            else {
                return self.read_scoped(requested).await;
            };
            self.check_candidate_alias(requested, &canonical).await?;
            canonical
        };
        // Wren #15346 (slice-4 note), by construction: only an executed file
        // of this call's array is read whole, on both arms. Anything else
        // (a data file, a file the judge asks for in the root) keeps the
        // 200-line projection.
        if additional != Some(canonical.as_path())
            && !self
                .command_scope
                .as_ref()
                .is_some_and(|scope| scope.admits(&canonical))
        {
            return self.read_scoped(requested).await;
        }
        let Some(path) = canonical.to_str() else {
            return self.read_scoped(requested).await;
        };
        let whole_bounds = crate::wrapper_client::FileReadBounds {
            max_lines: None,
            max_bytes: self.executed_max_bytes,
        };
        let fetch_max = self
            .executed_max_bytes
            .saturating_add(REDACTION_LOOKAHEAD_BYTES)
            .min(EXECUTED_FILE_BACKSTOP_BYTES);
        let fetched_with_lookahead = fetch_max > self.executed_max_bytes;
        let response = match self
            .inner
            .read_executed_file_canonical(path, fetch_max)
            .await
        {
            Ok(response) => response,
            // No primitive, or an open it refuses: today's read answers, with
            // its own refusal and count.
            Err(WrapperAccessError::Transport(_)) => return self.read_scoped(requested).await,
            Err(error) => return Err(self.inner_failure(requested, error)),
        };
        let not_text = response
            .content
            .starts_with(mw_wrapper::file_inspect::NON_UTF8_NOTE)
            || response
                .content
                .chars()
                .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'));
        if not_text {
            // Binary facts, or the `not_text` refusal, as today.
            return self.read_scoped(requested).await;
        }
        if additional.is_none()
            && let Some((content, total_bytes)) =
                self.format_replaced_on_disk_if_uncut(requested, &response, whole_bounds)
        {
            return Ok(JudgeToolResponse {
                content,
                truncated: Some(false),
                total_bytes: Some(total_bytes),
                source_shown_bytes: None,
                ends_with_newline: None,
            });
        }
        let append_combined = additional
            .is_none()
            .then(|| self.single_literal_append_body(requested))
            .flatten()
            .filter(|_| response.truncated == Some(false))
            .and_then(|appended| {
                let ends_with_nl = response.ends_with_newline?;
                let sep = if ends_with_nl { "\n" } else { "" };
                Some(format!("{}{sep}{appended}", response.content))
            });
        let (content, truncated, source_shown_bytes, total_bytes, appended_shown) =
            if let Some(combined_raw) = append_combined {
                let (content, truncated, source_shown_bytes) = self.redact_and_bound_read(
                    &combined_raw,
                    Some(false),
                    whole_bounds,
                    false,
                    false,
                );
                let appended_shown = truncated == Some(false);
                (
                    content,
                    truncated,
                    source_shown_bytes,
                    Some(combined_raw.len() as u64),
                    appended_shown,
                )
            } else {
                let (content, truncated, source_shown_bytes) = self.redact_and_bound_read(
                    &response.content,
                    response.truncated,
                    whole_bounds,
                    fetched_with_lookahead,
                    false,
                );
                (
                    content,
                    truncated,
                    source_shown_bytes,
                    response.total_bytes,
                    false,
                )
            };
        // The backstop ceiling (not a smaller UI budget) cut it: named in the audit.
        if truncated == Some(true) && self.executed_max_bytes >= EXECUTED_FILE_MAX_BOUND_BYTES {
            self.note_unavailable(requested, JudgeUnavailableCause::TooLarge);
        }
        let content = super::written::mark_file_text(content);
        let also_written = self
            .command_scope
            .as_ref()
            .zip(self.candidate(requested))
            .is_some_and(|(scope, candidate)| scope.writes(&candidate));
        let content = if appended_shown {
            super::written::appended_on_disk_note(content)
        } else if also_written {
            super::written::on_disk_note(content)
        } else if let Some(writer) = prior_writer {
            super::written::stale_content_note(writer, content)
        } else {
            content
        };
        Ok(JudgeToolResponse {
            content,
            truncated,
            total_bytes,
            source_shown_bytes,
            ends_with_newline: None,
        })
    }

    pub(super) async fn list_scoped(
        &self,
        requested: &str,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        let mut admission = self.admit_scoped(requested, false)?;
        self.scoped_lists(requested, &admission).await?;
        #[cfg(windows)]
        let original_relative =
            (!Path::new(requested).is_absolute()).then(|| JudgeToolRequest::ListDirectory {
                path: requested.into(),
            });
        #[cfg(windows)]
        if let Some(request) = &original_relative {
            self.preflight_inner_relative(request).await?;
        }
        let response = if let Some(err) = admission.open_error.take() {
            Err(WrapperAccessError::io("directory list failed", err))
        } else if let Some((canonical, file)) = admission.opened.take()
            && let Some(pinned_result) = self.inner.list_opened_directory(&canonical, file).await
        {
            pinned_result
        } else {
            self.inner.list_directory(&admission.read_path).await
        }
        .map_err(|error| self.relative_miss(requested, self.inner_failure(requested, error)))?;
        #[cfg(windows)]
        if let Some(request) = &original_relative {
            self.admit_windows_relative(requested)?;
            self.preflight_inner_relative(request).await?;
        }
        Ok(JudgeToolResponse {
            content: super::redact_file_text(
                &response.content,
                &self.redact_keys,
                self.dlp.as_ref(),
            ),
            ..response
        })
    }

    /// Show the command's executed files whole, replacing a snippet the
    /// legacy hydration cut, and add what it did not surface. Round 3, A: up
    /// to [`ARRAY_CAP`] path-bearing scripts (it was eight). Passed scripts
    /// are shown up to this binary's line limit.
    #[cfg(test)]
    pub(crate) async fn hydrate_executed_files(
        &self,
        context: &mut JudgeContext,
        counts: &mut HydrationCounts,
        config: &ModelWardenConfig,
    ) {
        self.hydrate_executed_files_capped(context, counts, config.judge.script_line_limit())
            .await;
    }

    /// [`Self::hydrate_executed_files`] with passed scripts shown up to
    /// `max_lines` lines: the old binary's line cap for the floor's own
    /// collection (Quill #19588 (1)), this binary's otherwise.
    pub(crate) async fn hydrate_executed_files_capped(
        &self,
        context: &mut JudgeContext,
        counts: &mut HydrationCounts,
        max_lines: usize,
    ) {
        self.hydrate_executed_files_shown(context, counts, max_lines)
            .await;
        if let Some(scope) = &self.command_scope {
            for (rel_name, shown_body) in &scope.same_cwd_heredocs {
                let already_hydrated_abs = context.referenced_scripts.iter().any(|s| {
                    s.path.as_deref().is_some_and(|p| {
                        p.starts_with('/')
                            && Path::new(p).file_name().and_then(|n| n.to_str())
                                == Some(rel_name.as_str())
                    }) && super::written::has_trusted_written_prefix(
                        &s.content,
                        super::written::WRITTEN_FROM_COMMAND,
                    )
                });
                if already_hydrated_abs {
                    continue;
                }
                // Inline material from a dynamic working directory must pass
                // through the same mask as a read from a known directory.
                let masked = self.redact(shown_body);
                if masked.len() > self.executed_max_bytes {
                    continue;
                }
                let shown_body = &masked;
                let shape = crate::judge_context::ReadShape::own(shown_body);
                // The operand reader and the script reader can refer to
                // the same program in this proved directory frame. Update
                // a missing-cwd placeholder in either list. Never replace
                // an actual read, a refused read, or another directory.
                for file in &mut context.referenced_files {
                    if file.path.strip_prefix("./").unwrap_or(&file.path) == rel_name
                        && super::written::is_unavailable(&file.content)
                    {
                        let causes = self.unavailable_causes_of(&file.path);
                        if !causes.is_empty()
                            && causes
                                .iter()
                                .all(|c| *c == JudgeUnavailableCause::RootUnknown)
                        {
                            file.content.clone_from(shown_body);
                            file.shape = shape.clone();
                            file.truncated = false;
                            counts.files_hydrated = counts.files_hydrated.saturating_add(1);
                            counts.files_unavailable = counts.files_unavailable.saturating_sub(1);
                        }
                    }
                }
                let total = u64::try_from(shown_body.len()).ok();
                if let Some(at) = context.referenced_scripts.iter().position(|s| {
                    s.path
                        .as_deref()
                        .is_some_and(|p| p.strip_prefix("./").unwrap_or(p) == rel_name.as_str())
                }) {
                    let was_unavail =
                        super::written::is_unavailable(&context.referenced_scripts[at].content);
                    let path_key = context.referenced_scripts[at]
                        .path
                        .clone()
                        .unwrap_or_else(|| rel_name.clone());
                    let script = &mut context.referenced_scripts[at];
                    script.content = shown_body.clone();
                    script.shape = shape;
                    script.truncated = false;
                    script.origin = None;
                    script.budget_role = ScriptBudgetRole::Executed;
                    if was_unavail {
                        counts.scripts_unavailable = counts.scripts_unavailable.saturating_sub(1);
                        counts.scripts_hydrated = counts.scripts_hydrated.saturating_add(1);
                    }
                    context.note_run_script_read(&path_key, total, None);
                } else {
                    context.referenced_scripts.push(ReferencedScriptSnippet {
                        path: Some(rel_name.clone()),
                        content: shown_body.clone(),
                        truncated: false,
                        shape,
                        origin: None,
                        level: 0,
                        budget_role: ScriptBudgetRole::Executed,
                    });
                    counts.scripts_hydrated = counts.scripts_hydrated.saturating_add(1);
                    context.note_run_script_read(rel_name, total, None);
                }
            }
            if !scope.waived_unsafe_paths.is_empty() && !self.remote_mode && !self.inner.is_remote()
            {
                context.clear_waived_unsafe_paths(
                    &scope.waived_unsafe_paths,
                    self.root.as_deref().ok(),
                );
            }
        }
        self.note_not_pre_read(context);
    }

    /// Round 3 (Vellum #20378, option A): name each script file the call runs
    /// that the facts could not place, so the judge reads it with its own
    /// file tools before deciding. A relative one is always named: its
    /// folder is unknown, so a file of that name shown by another route (the
    /// token scan from the start folder) may not be the one that runs. An
    /// absolute one is named only when it is not shown.
    fn note_not_pre_read(&self, context: &mut JudgeContext) {
        let Some(scope) = &self.command_scope else {
            return;
        };
        for script in &scope.not_pre_read {
            let path = script.path.as_str();
            let resolved = self.not_pre_read_path(script);
            let canonical = resolved
                .as_deref()
                .and_then(|resolved| Path::new(resolved).canonicalize().ok());
            let shown_same_cwd = context.referenced_scripts.iter().any(|shown| {
                shown.path.as_deref().is_some_and(|spelled| {
                    spelled.strip_prefix("./").unwrap_or(spelled)
                        == path.strip_prefix("./").unwrap_or(path)
                }) && super::written::has_trusted_written_prefix(
                    &shown.content,
                    super::written::WRITTEN_FROM_COMMAND,
                )
            });
            let shown = shown_same_cwd
                || resolved.as_deref().is_some_and(|resolved| {
                    context.referenced_scripts.iter().any(|shown| {
                        shown.path.as_deref().is_some_and(|spelled| {
                            // The call's own token scan reads a placed `~/` file
                            // under the command's spelling.
                            spelled == path
                                || spelled == resolved
                                || canonical.is_some()
                                    && Path::new(spelled).canonicalize().ok() == canonical
                        }) && !super::written::is_unavailable(&shown.content)
                    })
                });
            if !shown && !context.not_shown.iter().any(|file| file.path == path) {
                context.not_shown.push(NotShownFile {
                    path: path.to_string(),
                    cause: NotShownCause::NotPreRead,
                });
            }
        }
    }

    /// Where an unplaced script is on this machine, when that is known
    /// without the facts: an absolute spelling, or (Vellum #20443) a `~/`
    /// program word the walker read as this shell's user home, in the home
    /// folder `~` names for the judge's own reads. `None` for every other
    /// spelling (relative, `~name/`, `$HOME/`, an interpreter's operand), or
    /// without a home.
    fn not_pre_read_path(&self, script: &mw_core::heuristic::UnrecordedScript) -> Option<String> {
        if script.path.starts_with('/') {
            return Some(script.path.clone());
        }
        let rest = script.home_rest.as_deref()?;
        self.home.as_ref()?.join(rest).to_str().map(str::to_string)
    }

    /// [`Self::hydrate_executed_files_capped`] without the not-pre-read
    /// note.
    async fn hydrate_executed_files_shown(
        &self,
        context: &mut JudgeContext,
        counts: &mut HydrationCounts,
        max_lines: usize,
    ) {
        let Some(scope) = &self.command_scope else {
            return;
        };
        if scope.files.is_empty() {
            // A tool run with no file of the call's own (`make`) still has
            // the files that configure it.
            self.hydrate_configured(scope, context, counts).await;
            // `node --check F` starts no file of its own.
            note_checked(scope, context);
            super::node_pkg::annotate_context(
                &scope.node_packages,
                self.relative_caveat.is_some(),
                context,
            );
            return;
        }
        let mut seen: Vec<PathBuf> = context
            .referenced_files
            .iter()
            .map(|file| file.path.as_str())
            .chain(
                context
                    .referenced_scripts
                    .iter()
                    .filter_map(|script| script.path.as_deref()),
            )
            .filter_map(|path| {
                // §0a step 9: a snippet named as the command spells it was
                // read from where its `cd` took it.
                #[cfg(unix)]
                let resolved = self.cd_resolved_path(path);
                #[cfg(not(unix))]
                let resolved: Option<String> = None;
                let candidate = self.candidate(resolved.as_deref().unwrap_or(path))?;
                candidate.canonicalize().ok().or_else(|| {
                    scope
                        .written_at(&candidate)
                        .map(|_| super::written::normal(&candidate))
                })
            })
            .collect();
        // Landing 6's first regression (Sieve #16150/#16160, Wren #16153): a
        // file shown as one of the call's own snippets (a data name it reads,
        // a token-scan script) that is none of the files it runs is still
        // searched when a shown script runs or passes it on, as level 0
        // searches such a file. Each at most once (taken out on first use).
        let mut snippet_only: Vec<PathBuf> = seen
            .iter()
            .filter(|path| !scope.files.iter().any(|file| file.canonical == **path))
            .cloned()
            .collect();
        let mut script_count = context
            .referenced_scripts
            .iter()
            .filter(|script| script.path.is_some())
            .count();
        let same_file = |path: &str, canonical: &Path| {
            // §0a step 9b (Atlas #14066): a snippet shown under the name the
            // command spells after its `cd` is the file in that folder, as
            // the `seen` list above reads it; matched against the starting
            // folder it was never a parent, so its files were never searched.
            #[cfg(unix)]
            let resolved = self.cd_resolved_path(path);
            #[cfg(not(unix))]
            let resolved: Option<String> = None;
            self.candidate(resolved.as_deref().unwrap_or(path))
                .and_then(|candidate| {
                    candidate.canonicalize().ok().or_else(|| {
                        scope
                            .written_at(&candidate)
                            .map(|_| super::written::normal(&candidate))
                    })
                })
                .is_some_and(|path| path == canonical)
        };
        // Round 3 (Wren #15747 (4)): every file the call surely runs comes
        // first, so the cap never leaves one out for a file that may run.
        let ordered = scope
            .files
            .iter()
            .filter(|file| !file.may_run)
            .chain(scope.files.iter().filter(|file| file.may_run));
        for file in ordered {
            // Round 10b (design r3): the read stands for the command's
            // executed file, by its index in the facts.
            #[cfg(test)]
            let exec_occurrence = exec_id(&scope.files, file);
            if seen.contains(&file.canonical) {
                // Round 3, A (advisor 11-13): the token scan's snippet of an
                // executed file was read at 200 lines and may be cut; the
                // executed file is shown whole instead. A whole read that
                // fails keeps the snippet as it was.
                let script_at = context.referenced_scripts.iter().position(|script| {
                    script
                        .path
                        .as_deref()
                        .is_some_and(|path| same_file(path, &file.canonical))
                });
                let file_at = context
                    .referenced_files
                    .iter()
                    .position(|snippet| same_file(&snippet.path, &file.canonical));
                #[cfg(test)]
                match (script_at, file_at) {
                    (Some(at), _) => crate::judge_context::collection_grid::occur(
                        "scripts",
                        at,
                        exec_occurrence.clone(),
                    ),
                    (None, Some(at)) => crate::judge_context::collection_grid::occur(
                        "files",
                        at,
                        exec_occurrence.clone(),
                    ),
                    (None, None) => {}
                }
                let was_unavailable = super::written::is_unavailable(match (script_at, file_at) {
                    (Some(at), _) => &context.referenced_scripts[at].content,
                    (None, Some(at)) => &context.referenced_files[at].content,
                    (None, None) => continue,
                });
                let read_as = file.read_as.as_deref().unwrap_or(&file.source);
                // F3: the name the prompt shows it by, which its run is
                // recorded under.
                let shown_as = match (script_at, file_at) {
                    (Some(at), _) => context.referenced_scripts[at].path.clone(),
                    (None, Some(at)) => Some(context.referenced_files[at].path.clone()),
                    (None, None) => None,
                };
                let shown_name = shown_as.clone().unwrap_or_else(|| read_as.to_string());
                let prior_writer = file
                    .read_as
                    .is_none()
                    .then(|| file.prior_writer())
                    .flatten();
                let read = self.read_executed_whole(read_as, prior_writer);
                let Ok(response) = self.read_filing_causes(&shown_name, read).await else {
                    // F3 (Quill #22124): a file the call runs is still a run
                    // when its whole read fails; the snippet stays as it was.
                    if let Some(path) = shown_as
                        && runs_something(file)
                    {
                        context.note_run_script(&path, None);
                    }
                    continue;
                };
                let truncated = response.truncated != Some(false);
                let total_bytes = response.total_bytes;
                let source_shown_bytes = response.source_shown_bytes;
                // The whole read's shape, recorded with its text (Quill #19845).
                let shape = crate::judge_context::ReadShape::own(&response.content);
                if let Some(at) = script_at {
                    // Vellum #20895 item 1: a file the call runs, read whole.
                    if let Some(path) = context.referenced_scripts[at].path.clone()
                        && runs_something(file)
                    {
                        context.note_run_script_read(&path, total_bytes, source_shown_bytes);
                    }
                    let script = &mut context.referenced_scripts[at];
                    script.content = response.content;
                    script.shape = shape;
                    script.truncated = truncated;
                    script.budget_role = if runs_something(file) {
                        ScriptBudgetRole::Executed
                    } else {
                        ScriptBudgetRole::NonExecutedOperand
                    };
                    // Round 3 (Vellum #15745): the token scan reads a file
                    // that may run first (the walker's admission lets it
                    // in); it is labelled here, where its whole text is
                    // shown. A refused entry stays the token scan's, as on
                    // master, without the label.
                    if let Some(label) = file.may_run_label() {
                        script.origin.get_or_insert_with(|| label.to_string());
                    }
                    if was_unavailable {
                        counts.scripts_unavailable = counts.scripts_unavailable.saturating_sub(1);
                        counts.scripts_hydrated = counts.scripts_hydrated.saturating_add(1);
                    }
                } else if let Some(at) = file_at {
                    // Vellum #20895 item 1: a file the call runs, shown
                    // among the files (`cat x.sh; bash x.sh`), read whole.
                    if runs_something(file) {
                        let path = context.referenced_files[at].path.clone();
                        context.note_run_script_read(&path, total_bytes, source_shown_bytes);
                    }
                    let snippet = &mut context.referenced_files[at];
                    snippet.content = response.content;
                    snippet.shape = shape;
                    snippet.truncated = truncated;
                    if was_unavailable {
                        counts.files_unavailable = counts.files_unavailable.saturating_sub(1);
                        counts.files_hydrated = counts.files_hydrated.saturating_add(1);
                    }
                }
                continue;
            }
            if script_count >= ARRAY_CAP {
                // Round 3, A (Vellum #15378): left out, never silently.
                context.not_shown.push(NotShownFile {
                    path: file.source.clone(),
                    cause: NotShownCause::Cap,
                });
                continue;
            }
            seen.push(file.canonical.clone());
            let read_as = file.read_as.as_deref().unwrap_or(&file.source);
            // Vellum #20895 item 1: the size of a read that succeeded.
            let mut read_total: Option<Option<u64>> = None;
            let mut read_source_shown: Option<usize> = None;
            let prior_writer = file
                .read_as
                .is_none()
                .then(|| file.prior_writer())
                .flatten();
            let read = self.read_filing_causes(
                &file.source,
                self.read_executed_whole(read_as, prior_writer),
            );
            let (content, truncated, shape) = match read.await {
                // Round 3 (Vellum #15745): a file that may run is shown only
                // when it reads as a script (a listed extension or a `#!`
                // line); one that can't be read, or isn't one, stays silent,
                // so a branch that may never run asks nothing.
                Ok(response)
                    if file.may_run
                        && !super::written::file_texts(&response.content)
                            .into_iter()
                            .any(|text| passed_script_like(&file.source, text)) =>
                {
                    continue;
                }
                Err(_) if file.may_run => continue,
                Ok(response) => {
                    counts.scripts_hydrated = counts.scripts_hydrated.saturating_add(1);
                    read_total = Some(response.total_bytes);
                    read_source_shown = response.source_shown_bytes;
                    let truncated = response.truncated != Some(false);
                    let shape = crate::judge_context::ReadShape::own(&response.content);
                    (response.content, truncated, shape)
                }
                Err(error) => {
                    counts.scripts_unavailable = counts.scripts_unavailable.saturating_add(1);
                    (
                        super::written::unavailable_text(&error),
                        true,
                        crate::judge_context::ReadShape::default(),
                    )
                }
            };
            // F3 (Quill #22124): a file the call runs is a run whether or not
            // its read worked; a failed read's causes are filed under its name.
            if runs_something(file) {
                context.note_run_script_read(&file.source, read_total.flatten(), read_source_shown);
            }
            let snippet = ReferencedScriptSnippet {
                path: Some(file.source.clone()),
                content,
                truncated,
                shape,
                origin: file.may_run_label().map(str::to_string),
                level: 0,
                budget_role: if runs_something(file) {
                    ScriptBudgetRole::Executed
                } else {
                    ScriptBudgetRole::NonExecutedOperand
                },
            };
            // Wren (gate r2; Sieve #20624): the token scan's "not looked up"
            // entry for the variable word every occurrence of which joined to
            // this file stands where this read goes, so the judge never sees
            // the file once shown and once unavailable. That entry was
            // counted unavailable and in `script_count` already.
            let replaced = scope
                .assigned_spellings
                .iter()
                .filter(|(_, joined)| joined.as_ref() == Some(&file.canonical))
                .find_map(|(spelling, _)| {
                    context.referenced_scripts.iter().position(|script| {
                        script.path.as_deref() == Some(spelling.as_str())
                            && script.content == crate::judge_context::UNRESOLVED_VARIABLE_SCRIPT
                    })
                });
            if let Some(at) = replaced {
                context.referenced_scripts[at] = snippet;
                counts.scripts_unavailable = counts.scripts_unavailable.saturating_sub(1);
                #[cfg(test)]
                crate::judge_context::collection_grid::occur(
                    "scripts",
                    at,
                    exec_occurrence.clone(),
                );
                continue;
            }
            context.referenced_scripts.push(snippet);
            #[cfg(test)]
            crate::judge_context::grid_shim::generated_unless_recorded_last(
                &mut context.referenced_scripts,
            );
            #[cfg(test)]
            crate::judge_context::collection_grid::occur(
                "scripts",
                context.referenced_scripts.len() - 1,
                exec_occurrence.clone(),
            );
            script_count += 1;
        }
        note_checked(scope, context);
        super::node_pkg::annotate_context(
            &scope.node_packages,
            self.relative_caveat.is_some(),
            context,
        );
        // The command's executed shell scripts form the original parent
        // set. Reuse only guarded, shown text, including an existing file
        // snippet; never read it again just to discover children. Round 3, A
        // (Wren #15327 (6), Vellum #15335 (4)): the text is the whole file;
        // a parent whose shown text was cut is never searched, since "no
        // `eval`" and "named nowhere else" cannot be proved on part of it.
        // A cut script is counted once, also when the call both runs it and
        // passes it on (Wren #15413).
        self.hydrate_replacement_inputs(scope, context, counts)
            .await;
        let mut cut: Vec<PathBuf> = Vec::new();
        let mut parents: Vec<Parent> = Vec::new();
        for file in &scope.files {
            let Some((content, truncated)) = context
                .referenced_scripts
                .iter()
                .find(|script| {
                    !super::written::is_unavailable(&script.content)
                        && script
                            .path
                            .as_deref()
                            .is_some_and(|path| same_file(path, &file.canonical))
                })
                .map(|script| (script.content.as_str(), script.truncated))
                .or_else(|| {
                    context
                        .referenced_files
                        .iter()
                        .find(|snippet| {
                            !super::written::is_unavailable(&snippet.content)
                                && same_file(&snippet.path, &file.canonical)
                        })
                        .map(|snippet| (snippet.content.as_str(), snippet.truncated))
                })
            else {
                continue;
            };
            // A binary is described by its facts, not searched.
            if super::binary_facts::is_facts(content) {
                continue;
            }
            // Round 3, commit 6 (Sieve #15993 (3), Vellum #15995, Wren
            // #15997): a file every start of which only parses it
            // (`bash -n F`) runs nothing, so no file is "run by" it. Keyed
            // on the starts, not on the note, which other tests withhold.
            if !file.starts.is_empty() && file.starts.iter().all(|start| start.parse_only) {
                counts.not_searched.parsed_only += 1;
                continue;
            }
            // Discovery parses the file's text alone, never the lines put
            // in front of it for the judge (Wren #14031 (1), #14060). For
            // `WRITTEN_REPLACED_ON_DISK` each half is parsed separately so an
            // open quote/heredoc in the old bytes never swallows the new body
            // (Vellum #25431).
            let mut texts = super::written::file_texts(content);
            if !truncated
                && super::written::has_trusted_written_prefix(
                    content,
                    super::written::WRITTEN_ON_DISK,
                )
                && usable_text(super::written::file_text(content))
                && let Some((binding, input)) = self.prepared_replacement(
                    scope,
                    &file.canonical,
                    &context.referenced_scripts,
                    &context.referenced_files,
                )
            {
                for run in &mut context.run_scripts {
                    if self.matches_input(&run.path, &file.canonical) {
                        run.prepared_source = Some(binding.clone());
                    }
                }
                texts.push(input);
            }
            let confirmed = confirmed_runs(file);
            let mut shell_texts: Vec<String> = Vec::new();
            for text in texts {
                if super::nested::runs_as_shell(&confirmed, &file.source, text) {
                    shell_texts.push(text.to_string());
                } else if !truncated && let Some(base) = python_start(&file.starts, text) {
                    // Round 3, A (Vellum #15564): a Python file the call
                    // runs, shown whole, names data the judge may read on
                    // request. Only the call's own files, never a level-1 one.
                    scope.add_python_names(text, base.as_deref());
                }
            }
            if shell_texts.is_empty() {
                // Round 3, A (Vellum #15398): what is shown but not searched
                // is counted by cause.
                counts.not_searched.not_shell += 1;
                continue;
            }
            if truncated {
                counts.not_searched.truncated += 1;
                cut.push(file.canonical.clone());
                continue;
            }
            let start = self.script_start_folder(&file.starts);
            #[cfg(test)]
            let id = exec_id(&scope.files, file);
            for text in shell_texts {
                parents.push(Parent {
                    canonical: file.canonical.clone(),
                    source: file.source.clone(),
                    text,
                    level: 0,
                    passed: false,
                    start: start.clone(),
                    #[cfg(test)]
                    id: id.clone(),
                });
            }
        }
        let executed_parent_count = parents.len();
        let mut inspected = Vec::new();
        // N3: only literal arguments of the original executed parents can
        // become additional parents. The discovery list is itself capped
        // at eight, including probes that turn out not to be shell scripts.
        for passed in &scope.passed {
            #[cfg(test)]
            let passed_occurrence = format!(
                "Passed:{}:{}:{}",
                passed.receiver_source,
                passed
                    .positions
                    .iter()
                    .map(usize::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
                passed.source
            );
            if !parents[..executed_parent_count]
                .iter()
                .any(|parent| parent.canonical == passed.receiver)
                || self
                    .check_candidate_alias(&passed.receiver_source, &passed.receiver)
                    .await
                    .is_err()
            {
                continue;
            }
            if parents
                .iter()
                .any(|parent| parent.canonical == passed.canonical)
                || inspected.contains(&passed.canonical)
            {
                continue;
            }
            inspected.push(passed.canonical.clone());
            let script_at = context.referenced_scripts.iter().position(|script| {
                script
                    .path
                    .as_deref()
                    .is_some_and(|path| same_file(path, &passed.canonical))
            });
            let file_at = context
                .referenced_files
                .iter()
                .position(|file| same_file(&file.path, &passed.canonical));
            #[cfg(test)]
            match (script_at, file_at) {
                (Some(at), _) => crate::judge_context::collection_grid::occur(
                    "scripts",
                    at,
                    passed_occurrence.clone(),
                ),
                (None, Some(at)) => crate::judge_context::collection_grid::occur(
                    "files",
                    at,
                    passed_occurrence.clone(),
                ),
                (None, None) => {}
            }
            if script_at.is_none() && file_at.is_none() && script_count >= ARRAY_CAP {
                context.not_shown.push(NotShownFile {
                    path: passed.source.clone(),
                    cause: NotShownCause::Cap,
                });
                continue;
            }
            let prior = script_at
                .map(|at| {
                    let script = &context.referenced_scripts[at];
                    (
                        script.content.clone(),
                        script.truncated,
                        script.shape.clone(),
                    )
                })
                .or_else(|| {
                    file_at.map(|at| {
                        let file = &context.referenced_files[at];
                        (file.content.clone(), file.truncated, file.shape.clone())
                    })
                });
            let was_unavailable = prior
                .as_ref()
                .is_some_and(|(content, _, _)| super::written::is_unavailable(content));
            let result =
                if let Some((content, truncated, shape)) = prior.filter(|_| !was_unavailable) {
                    // Deduplicating content must not bypass the policy on this
                    // occurrence's path or its captured canonical identity.
                    if self
                        .check_candidate_alias(&passed.source, &passed.canonical)
                        .await
                        .is_err()
                    {
                        // The existing public snippet remains independently
                        // valid even when this argument alias is forbidden.
                        continue;
                    }
                    let (shown, clipped) = script_text(&content, max_lines);
                    // Whole lines from the beginning of the prior text: what it
                    // keeps of that text's own, any note gone unless kept whole
                    // (Quill #19845: a line shaped like a note stays file text).
                    let shape = shape.cut_of(&content, shown.len(), &shown);
                    Ok((shown, truncated || clipped, shape))
                } else {
                    let previous = self.begin_role(JudgeUnavailableKind::Script);
                    let result = self
                        .read_scoped_candidate(&passed.source, Some(&passed.canonical))
                        .await;
                    self.end_role(previous);
                    // Wren #15346 F1: the read itself may be cut (200 lines or
                    // 8 KiB) below the configured line limit; a cut the read
                    // reports, or cannot rule out, keeps the parent unsearched.
                    result.map(|response| {
                        let (content, clipped) = script_text(&response.content, max_lines);
                        let shape = crate::judge_context::ReadShape::own(&content);
                        (content, clipped || response.truncated != Some(false), shape)
                    })
                };
            let receiver_name = passed
                .receiver_source
                .rsplit('/')
                .next()
                .unwrap_or(&passed.receiver_source);
            // Vellum #15730 (2): the script decides whether it runs it.
            let origin = if passed.beside {
                format!("passed to {receiver_name}; the script decides whether it runs it")
            } else {
                format!("passed to {receiver_name}")
            };
            let (content, truncated, shape) = match result {
                Ok((content, truncated, shape)) => {
                    let texts = super::written::file_texts(&content);
                    let shown = texts.into_iter().any(|text| {
                        if passed.beside {
                            passed_script_like(&passed.source, text)
                        } else {
                            super::nested::is_shell_script(&passed.source, text)
                        }
                    });
                    if !shown {
                        // A bounded shebang probe of data gives the judge
                        // neither its content nor an enduring read grant.
                        continue;
                    }
                    (content, truncated, shape)
                }
                // Wren #15746 (2): a bare name with no listed extension that
                // cannot be read stays silent, as a data file that reads fine
                // does; a bare word may only happen to match a file.
                Err(_) if passed.beside && passed_extension(&passed.source) != Some(true) => {
                    continue;
                }
                Err(error) => {
                    let content = super::written::unavailable_text(&error);
                    if let Some(at) = script_at {
                        context.referenced_scripts[at].content = content;
                        context.referenced_scripts[at].shape =
                            crate::judge_context::ReadShape::default();
                        #[cfg(test)]
                        {
                            let script = &mut context.referenced_scripts[at];
                            crate::judge_context::grid_shim::generated(
                                &mut script.shape,
                                &script.content,
                            );
                        }
                        context.referenced_scripts[at].origin = Some(origin);
                    } else if let Some(at) = file_at {
                        context.referenced_files[at].content = content;
                        context.referenced_files[at].shape =
                            crate::judge_context::ReadShape::default();
                        #[cfg(test)]
                        {
                            let file = &mut context.referenced_files[at];
                            crate::judge_context::grid_shim::generated(
                                &mut file.shape,
                                &file.content,
                            );
                        }
                    } else {
                        context.referenced_scripts.push(ReferencedScriptSnippet {
                            path: Some(passed.source.clone()),
                            content,
                            truncated: true,
                            origin: Some(origin),
                            level: 1,
                            shape: Default::default(),
                            budget_role: ScriptBudgetRole::NonExecutedOperand,
                        });
                        #[cfg(test)]
                        crate::judge_context::grid_shim::generated_last(
                            &mut context.referenced_scripts,
                        );
                        #[cfg(test)]
                        crate::judge_context::collection_grid::occur(
                            "scripts",
                            context.referenced_scripts.len() - 1,
                            passed_occurrence.clone(),
                        );
                        script_count += 1;
                        counts.scripts_unavailable = counts.scripts_unavailable.saturating_add(1);
                    }
                    if !seen.contains(&passed.canonical) {
                        seen.push(passed.canonical.clone());
                    }
                    // Settled here: never promoted again below.
                    snippet_only.retain(|path| *path != passed.canonical);
                    continue;
                }
            };
            if !scope.admits(&passed.canonical) {
                scope
                    .nested
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push(passed.canonical.clone());
            }
            if let Some(at) = script_at {
                let script = &mut context.referenced_scripts[at];
                script.content = content.clone();
                script.shape = shape.clone();
                script.truncated = truncated;
                script.origin = Some(origin);
                if was_unavailable {
                    counts.scripts_unavailable = counts.scripts_unavailable.saturating_sub(1);
                    counts.scripts_hydrated = counts.scripts_hydrated.saturating_add(1);
                }
            } else if let Some(at) = file_at {
                let file = &mut context.referenced_files[at];
                file.content = content.clone();
                file.shape = shape.clone();
                file.truncated = truncated;
                if was_unavailable {
                    counts.files_unavailable = counts.files_unavailable.saturating_sub(1);
                    counts.files_hydrated = counts.files_hydrated.saturating_add(1);
                }
            } else {
                context.referenced_scripts.push(ReferencedScriptSnippet {
                    path: Some(passed.source.clone()),
                    content: content.clone(),
                    truncated,
                    shape: shape.clone(),
                    origin: Some(origin),
                    level: 1,
                    budget_role: ScriptBudgetRole::NonExecutedOperand,
                });
                #[cfg(test)]
                crate::judge_context::collection_grid::occur(
                    "scripts",
                    context.referenced_scripts.len() - 1,
                    passed_occurrence.clone(),
                );
                counts.scripts_hydrated = counts.scripts_hydrated.saturating_add(1);
                script_count += 1;
            }
            if !seen.contains(&passed.canonical) {
                seen.push(passed.canonical.clone());
            }
            // Fix 0a's review: a data snippet read whole here (and queued as
            // a parent below) is never promoted a second time by a child.
            snippet_only.retain(|settled| *settled != passed.canonical);
            // Round 3, A: never searched when its shown text was cut. A file
            // passed by a bare name is searched only when it is shell source
            // (every other passed file is).
            let shell_texts: Vec<String> = super::written::file_texts(&content)
                .into_iter()
                .filter(|text| super::nested::is_shell_script(&passed.source, text))
                .map(str::to_string)
                .collect();
            let shell = !shell_texts.is_empty();
            if shell && truncated {
                if !cut.contains(&passed.canonical) {
                    counts.not_searched.truncated += 1;
                }
            } else if shell {
                for text in shell_texts {
                    parents.push(Parent {
                        canonical: passed.canonical.clone(),
                        source: passed.source.clone(),
                        text,
                        level: 1,
                        passed: true,
                        start: None,
                        #[cfg(test)]
                        id: passed_occurrence.clone(),
                    });
                }
            }
        }
        // Round 3, A (Vellum #15320: depth 2): the call's own scripts are
        // searched first; a shell script one of them runs or passes on is
        // shown at level 1 and searched in turn, and what it names is shown
        // at level 2, never searched. Round 3, A (Wren #15327 (4)):
        // candidates are counted before any file-system call; past the cap
        // no candidate is read and no parent is added, only named (Vellum
        // #15378), so the loop ends and the count below always runs (Wren
        // #15327 (5)).
        let mut candidates = 0usize;
        // Vellum #20895 item 1 (Quill's re-review of dbe67acee): the runs
        // start at the files the call runs (level 0; a file the call only
        // parses is never one) and follow every edge after the search, so a
        // file found to run late brings what it runs, searched or queued.
        let mut running: Vec<PathBuf> = parents
            .iter()
            .filter(|parent| parent.level == 0)
            .map(|parent| parent.canonical.clone())
            .collect();
        let mut run_edges: Vec<RunEdge> = Vec::new();
        // Every file queued to be searched, once.
        let mut searched: Vec<PathBuf> = parents
            .iter()
            .map(|parent| parent.canonical.clone())
            .collect();
        let mut queue: std::collections::VecDeque<Parent> = parents.into();
        while let Some(Parent {
            canonical: canonical_parent,
            source: parent,
            text,
            level: parent_level,
            passed: parent_passed,
            start: parent_start,
            #[cfg(test)]
                id: parent_id,
        }) = queue.pop_front()
        {
            let parent_key = canonical_parent.clone();
            if self
                .check_candidate_alias(&parent, &canonical_parent)
                .await
                .is_err()
            {
                continue;
            }
            // A script names files the shell way (`C:/Users/…` on Windows),
            // never in the canonical verbatim form.
            let Some(canonical_parent) = shell_spelling(&canonical_parent) else {
                continue;
            };
            // Round 3, A (Vellum #15355): a whole shell script shown for this
            // call names data paths the judge may then ask for.
            if let Some(scope) = self.command_scope.as_ref() {
                scope.add_script_names(&text);
            }
            let super::nested::NestedSearch {
                found,
                overflow,
                dynamic,
                not_run,
            } = super::nested::nested_candidates_with_overflow(
                &parent,
                &canonical_parent,
                &text,
                parent_start.as_deref(),
            );
            if dynamic {
                counts.not_searched.dynamic += 1;
            }
            // Round 3, A (Vellum #15378): what the per-script cap and the
            // array cap leave out is named in the prompt. Past the cap the
            // queued parents are only parsed for those names: no read, no
            // new parent.
            context
                .not_shown
                .extend(overflow.into_iter().map(|path| NotShownFile {
                    path,
                    cause: NotShownCause::PerScriptCap,
                }));
            for nested in found {
                #[cfg(test)]
                let child_occurrence = format!("Child:{parent_id}>{}", nested.path);
                if script_count >= ARRAY_CAP || candidates >= ARRAY_CAP {
                    context.not_shown.push(NotShownFile {
                        path: nested.path,
                        cause: NotShownCause::Cap,
                    });
                    continue;
                }
                candidates += 1;
                if self.off_root_network(&nested.path) {
                    continue;
                }
                let Some(canonical) = Path::new(&nested.path)
                    .canonicalize()
                    .ok()
                    .filter(|path| path.is_file())
                else {
                    continue;
                };
                // A file shown already is not shown twice. One shown only as
                // the call's own snippet (`snippet_only`) is read and searched
                // here as an unseen child is, its snippet keeping the one
                // entry (below).
                // Vellum #20895 item 1 (Quill #20963): whether this parent runs
                // the file, not only passes it on (whether the parent itself
                // runs is settled after the search).
                let runs_here = nested.relation == super::nested::Relation::RunBy
                    && !not_run.contains(&nested.path);
                let promoted = if seen.contains(&canonical) {
                    let Some(at) = snippet_only.iter().position(|path| *path == canonical) else {
                        // Shown already (found first as only passed on, say):
                        // a parent that runs it records the run all the same,
                        // under the name it is shown by.
                        if runs_here {
                            let shown_as = context
                                .referenced_scripts
                                .iter()
                                .filter_map(|script| {
                                    Some((
                                        script.path.as_deref()?,
                                        &script.content,
                                        script.truncated,
                                    ))
                                })
                                .chain(context.referenced_files.iter().map(|file| {
                                    (file.path.as_str(), &file.content, file.truncated)
                                }))
                                .find(|(path, _, _)| same_file(path, &canonical))
                                .map(|(path, content, truncated)| {
                                    (path.to_string(), content.clone(), truncated)
                                });
                            if let Some((shown, content, truncated)) = shown_as {
                                // Shown but never searched (a file the call
                                // only parses, say): run here, it is searched
                                // now as an unseen child would be, whole only.
                                let level = parent_level + 1;
                                let texts = super::written::file_texts(&content);
                                let shell_texts: Vec<String> = texts
                                    .iter()
                                    .copied()
                                    .filter(|text| {
                                        super::nested::runs_as_shell(
                                            &nested.runs,
                                            &nested.path,
                                            text,
                                        )
                                    })
                                    .map(str::to_string)
                                    .collect();
                                let shell = !shell_texts.is_empty();
                                let surely_shell =
                                    texts.iter().any(|text| nested.surely_runs_as_shell(text));
                                if level < 2
                                    && !truncated
                                    && !searched.contains(&canonical)
                                    && !super::written::is_unavailable(&content)
                                    && !super::binary_facts::is_facts(&content)
                                    && shell
                                {
                                    searched.push(canonical.clone());
                                    for text in shell_texts {
                                        queue.push_back(Parent {
                                            canonical: canonical.clone(),
                                            source: nested.path.clone(),
                                            text,
                                            level,
                                            passed: parent_passed,
                                            start: None,
                                            #[cfg(test)]
                                            id: child_occurrence.clone(),
                                        });
                                    }
                                }
                                // Quill #21158: searched by any way it is
                                // used, but its run runs what its text runs
                                // only by a way the parent surely runs it.
                                run_edges.push(RunEdge {
                                    parent: parent_key.clone(),
                                    child: canonical,
                                    shown,
                                    total_bytes: None,
                                    source_shown_bytes: None,
                                    shell: surely_shell,
                                });
                            }
                        }
                        continue;
                    };
                    snippet_only.swap_remove(at);
                    true
                } else {
                    seen.push(canonical.clone());
                    false
                };
                if nested.relation == super::nested::Relation::PassedTo {
                    scope
                        .nested_passed
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .push(canonical.clone());
                }
                scope
                    .nested
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push(canonical.clone());
                // As level 0 does for a file the call runs: the whole read
                // replaces the snippet's text, one entry kept.
                let script_at = promoted
                    .then(|| {
                        context.referenced_scripts.iter().position(|script| {
                            script
                                .path
                                .as_deref()
                                .is_some_and(|path| same_file(path, &canonical))
                        })
                    })
                    .flatten();
                let file_at = (promoted && script_at.is_none())
                    .then(|| {
                        context
                            .referenced_files
                            .iter()
                            .position(|snippet| same_file(&snippet.path, &canonical))
                    })
                    .flatten();
                // Vellum #20895 item 1 (Quill #20963): a file this parent runs
                // is recorded as run under the name it is shown by: a
                // promoted snippet keeps its own name and origin.
                let shown_as = match (script_at, file_at) {
                    (Some(at), _) => context.referenced_scripts[at].path.clone(),
                    (None, Some(at)) => Some(context.referenced_files[at].path.clone()),
                    (None, None) => Some(nested.path.clone()),
                };
                // Vellum #20895 item 1: the size of a read that succeeded.
                let mut read_total: Option<Option<u64>> = None;
                let mut read_source_shown: Option<usize> = None;
                let shown_name = shown_as.clone().unwrap_or_else(|| nested.path.clone());
                let read = self
                    .read_filing_causes(&shown_name, self.read_executed_whole(&nested.path, None));
                let (content, truncated, shape) = match read.await {
                    Ok(response) => {
                        if !promoted {
                            counts.scripts_hydrated = counts.scripts_hydrated.saturating_add(1);
                        }
                        read_total = Some(response.total_bytes);
                        read_source_shown = response.source_shown_bytes;
                        let truncated = response.truncated != Some(false);
                        let shape = crate::judge_context::ReadShape::own(&response.content);
                        (response.content, truncated, shape)
                    }
                    // The snippet stays as it was, and nothing is searched;
                    // F3 (Quill #22124): its run is recorded all the same.
                    Err(_) if promoted => {
                        if runs_here && let Some(shown) = shown_as {
                            run_edges.push(RunEdge {
                                parent: parent_key.clone(),
                                child: canonical,
                                shown,
                                total_bytes: None,
                                source_shown_bytes: None,
                                shell: false,
                            });
                        }
                        continue;
                    }
                    Err(error) => {
                        counts.scripts_unavailable = counts.scripts_unavailable.saturating_add(1);
                        (
                            super::written::unavailable_text(&error),
                            true,
                            crate::judge_context::ReadShape::default(),
                        )
                    }
                };
                let level = parent_level + 1;
                // Round 3, A (Vellum #15320, Wren #15361 note 1): a level-1
                // shell script shown whole is searched in turn. How its
                // parent runs it decides that it is shell source (`python3
                // x.sh` runs Python); a file only passed on goes by its name
                // and `#!` line, as the call's passed files do.
                let texts = super::written::file_texts(&content);
                let shown = !super::written::is_unavailable(&content)
                    && !super::binary_facts::is_facts(&content);
                let shell_texts: Vec<String> = if shown {
                    texts
                        .iter()
                        .copied()
                        .filter(|text| match nested.relation {
                            super::nested::Relation::RunBy => {
                                super::nested::runs_as_shell(&nested.runs, &nested.path, text)
                            }
                            super::nested::Relation::PassedTo => {
                                super::nested::is_shell_script(&nested.path, text)
                            }
                        })
                        .map(str::to_string)
                        .collect()
                } else {
                    Vec::new()
                };
                let shell = !shell_texts.is_empty();
                // Quill #21158: searched by any way it is used, but a run of
                // it runs what its text runs only by a way the parent surely
                // runs it (its run edge, below).
                let surely_shell =
                    shown && texts.iter().any(|text| nested.surely_runs_as_shell(text));
                // Round 3, A (Vellum #15398): a shown script left unsearched
                // is counted by cause; the depth limit only for shell.
                if shown && !shell {
                    counts.not_searched.not_shell += 1;
                } else if shell && level >= 2 {
                    counts.not_searched.depth += 1;
                } else if shell && truncated {
                    counts.not_searched.truncated += 1;
                }
                let next_texts = if shell && level < 2 && !truncated {
                    shell_texts
                } else {
                    Vec::new()
                };
                #[cfg(test)]
                match (script_at, file_at) {
                    (Some(at), _) => crate::judge_context::collection_grid::occur(
                        "scripts",
                        at,
                        child_occurrence.clone(),
                    ),
                    (None, Some(at)) => crate::judge_context::collection_grid::occur(
                        "files",
                        at,
                        child_occurrence.clone(),
                    ),
                    (None, None) => {}
                }
                // F3 (Quill #22124): a run whether or not its read worked.
                if runs_here && let Some(shown) = shown_as {
                    run_edges.push(RunEdge {
                        parent: parent_key.clone(),
                        child: canonical.clone(),
                        shown,
                        total_bytes: read_total.flatten(),
                        source_shown_bytes: read_source_shown,
                        shell: surely_shell,
                    });
                }
                if let Some(at) = script_at {
                    let script = &mut context.referenced_scripts[at];
                    if super::written::is_unavailable(&script.content) {
                        counts.scripts_unavailable = counts.scripts_unavailable.saturating_sub(1);
                        counts.scripts_hydrated = counts.scripts_hydrated.saturating_add(1);
                    }
                    script.content = content;
                    script.shape = shape;
                    #[cfg(test)]
                    crate::judge_context::grid_shim::generated_unless_recorded(
                        &mut script.shape,
                        &script.content,
                    );
                    script.truncated = truncated;
                } else if let Some(at) = file_at {
                    let snippet = &mut context.referenced_files[at];
                    if super::written::is_unavailable(&snippet.content) {
                        counts.files_unavailable = counts.files_unavailable.saturating_sub(1);
                        counts.files_hydrated = counts.files_hydrated.saturating_add(1);
                    }
                    snippet.content = content;
                    snippet.shape = shape;
                    #[cfg(test)]
                    crate::judge_context::grid_shim::generated_unless_recorded(
                        &mut snippet.shape,
                        &snippet.content,
                    );
                    snippet.truncated = truncated;
                } else {
                    if promoted {
                        counts.scripts_hydrated = counts.scripts_hydrated.saturating_add(1);
                    }
                    let nested_role =
                        if parent_passed || nested.relation == super::nested::Relation::PassedTo {
                            ScriptBudgetRole::NonExecutedOperand
                        } else {
                            ScriptBudgetRole::Executed
                        };
                    context.referenced_scripts.push(ReferencedScriptSnippet {
                        path: Some(nested.path.clone()),
                        content,
                        truncated,
                        shape,
                        origin: Some(nested.relation.label(&parent, parent_passed)),
                        level,
                        budget_role: nested_role,
                    });
                    #[cfg(test)]
                    crate::judge_context::grid_shim::generated_unless_recorded_last(
                        &mut context.referenced_scripts,
                    );
                    #[cfg(test)]
                    crate::judge_context::collection_grid::occur(
                        "scripts",
                        context.referenced_scripts.len() - 1,
                        child_occurrence.clone(),
                    );
                    script_count += 1;
                }
                if !next_texts.is_empty() {
                    searched.push(canonical.clone());
                    let child_passed =
                        parent_passed || nested.relation == super::nested::Relation::PassedTo;
                    for text in next_texts {
                        queue.push_back(Parent {
                            canonical: canonical.clone(),
                            source: nested.path.clone(),
                            text,
                            level,
                            passed: child_passed,
                            start: None,
                            #[cfg(test)]
                            id: child_occurrence.clone(),
                        });
                    }
                }
            }
        }
        // Vellum #20895 item 1 (Quill's re-review of dbe67acee): every file a
        // chain of runs reaches from the call is recorded as run. Only a file
        // something runs as shell runs what its text runs (Quill #21032): the
        // call's own files are searched as shell, and a run through Python
        // stops the chain there.
        let mut at = 0;
        while let Some(parent) = running.get(at).cloned() {
            for edge in run_edges.iter().filter(|edge| edge.parent == parent) {
                context.note_run_script_read(
                    &edge.shown,
                    edge.total_bytes,
                    edge.source_shown_bytes,
                );
                if let Some(script) = context
                    .referenced_scripts
                    .iter_mut()
                    .find(|script| script.path.as_deref() == Some(edge.shown.as_str()))
                {
                    script.budget_role = ScriptBudgetRole::Executed;
                }
                if edge.shell && !running.contains(&edge.child) {
                    running.push(edge.child.clone());
                }
            }
            at += 1;
        }
        self.hydrate_configured(scope, context, counts).await;
        // A name left out once but shown by another route, or left out
        // twice, is listed once or not at all.
        let shown: Vec<String> = context
            .referenced_scripts
            .iter()
            .filter_map(|script| script.path.clone())
            .chain(
                context
                    .referenced_files
                    .iter()
                    .map(|file| file.path.clone()),
            )
            .collect();
        let mut listed: Vec<String> = Vec::new();
        context.not_shown.retain(|file| {
            let keep = !shown.contains(&file.path) && !listed.contains(&file.path);
            listed.push(file.path.clone());
            keep
        });
        // judge-e2e §0a step 6: counted once from the final context, so a
        // script hydrated on both paths is never counted twice.
        counts.binaries_described = super::binary_facts::described_count(context);
    }

    /// Round 3 (Vellum #15580, Wren #15582): the files that configure the
    /// tools the call runs, after the call's own files and the files they
    /// run, so the 32-file cap leaves these out first; at level 1 with their
    /// own origin, so the shed drops them before the call's own scripts. A
    /// file already shown is not shown twice.
    async fn hydrate_configured(
        &self,
        scope: &CommandScope,
        context: &mut JudgeContext,
        counts: &mut HydrationCounts,
    ) {
        use super::configured::Shown;
        let mut script_count = context
            .referenced_scripts
            .iter()
            .filter(|script| script.path.is_some())
            .count();
        for file in &scope.configured {
            #[cfg(test)]
            let configured_occurrence = format!(
                "Configured:{}:{}",
                scope
                    .configured
                    .iter()
                    .position(|candidate| std::ptr::eq(candidate, file))
                    .unwrap_or(usize::MAX),
                file.source
            );
            let shown_already = context
                .referenced_scripts
                .iter()
                .filter_map(|script| script.path.as_deref())
                .chain(
                    context
                        .referenced_files
                        .iter()
                        .map(|file| file.path.as_str()),
                )
                .any(|path| {
                    self.candidate(path)
                        .and_then(|path| path.canonicalize().ok())
                        .is_some_and(|path| path == file.canonical)
                });
            if shown_already {
                continue;
            }
            // Wave F4 commit 2: what the run reaches in a large file, shown
            // only when the guard read the file itself.
            let mut lead = None;
            let (content, truncated, shape) = match &file.shown {
                Shown::Name(reason) => {
                    context.not_shown.push(NotShownFile {
                        path: format!("{} ({}: {reason})", file.source, file.label),
                        cause: NotShownCause::NameOnly,
                    });
                    continue;
                }
                _ if script_count >= ARRAY_CAP => {
                    context.not_shown.push(NotShownFile {
                        path: file.source.clone(),
                        cause: NotShownCause::Cap,
                    });
                    continue;
                }
                // A key projection is no read of the file: never whole.
                Shown::Keys(text) => {
                    counts.scripts_hydrated = counts.scripts_hydrated.saturating_add(1);
                    (
                        self.redact(text),
                        false,
                        crate::judge_context::ReadShape::default(),
                    )
                }
                Shown::Whole => match self
                    .read_configured_whole(&file.source, &file.canonical)
                    .await
                {
                    Ok(response) => {
                        counts.scripts_hydrated = counts.scripts_hydrated.saturating_add(1);
                        let truncated = response.truncated != Some(false);
                        let shape = crate::judge_context::ReadShape::own(&response.content);
                        lead = file.lead.as_deref().map(|text| self.redact(text));
                        (response.content, truncated, shape)
                    }
                    Err(error) => {
                        counts.scripts_unavailable = counts.scripts_unavailable.saturating_add(1);
                        (
                            super::written::unavailable_text(&error),
                            true,
                            crate::judge_context::ReadShape::default(),
                        )
                    }
                },
            };
            let budget_role = match &file.shown {
                Shown::Keys(_) => ScriptBudgetRole::ConfiguredLead,
                _ => ScriptBudgetRole::ConfiguredFile,
            };
            // Its own snippet, before the file: the budget sheds whole
            // configured files before their leads (Tier 3, #27470), so it
            // keeps this short one when it sheds the file (Wren #27238).
            // Only with room for both under the cap.
            if let Some(lead) = lead
                && script_count + 2 <= ARRAY_CAP
            {
                context.referenced_scripts.push(ReferencedScriptSnippet {
                    path: Some(file.source.clone()),
                    content: lead,
                    truncated: false,
                    shape: crate::judge_context::ReadShape::default(),
                    origin: Some(format!(
                        "{}: what this run reaches in it, shown first",
                        file.label
                    )),
                    level: 1,
                    budget_role: ScriptBudgetRole::ConfiguredLead,
                });
                #[cfg(test)]
                crate::judge_context::grid_shim::generated_unless_recorded_last(
                    &mut context.referenced_scripts,
                );
                #[cfg(test)]
                crate::judge_context::collection_grid::occur(
                    "scripts",
                    context.referenced_scripts.len() - 1,
                    format!("{configured_occurrence}:lead"),
                );
                script_count += 1;
            }
            context.referenced_scripts.push(ReferencedScriptSnippet {
                path: Some(file.source.clone()),
                content,
                truncated,
                shape,
                origin: Some(file.label.clone()),
                level: 1,
                budget_role,
            });
            #[cfg(test)]
            crate::judge_context::grid_shim::generated_unless_recorded_last(
                &mut context.referenced_scripts,
            );
            #[cfg(test)]
            crate::judge_context::collection_grid::occur(
                "scripts",
                context.referenced_scripts.len() - 1,
                configured_occurrence.clone(),
            );
            script_count += 1;
        }
    }
}

/// A context in which an execution may not run here and now: a function body
/// (maybe never called), another host, or a wrapper's argument (`xargs`,
/// `find -exec`, `trap`). Sieve #13137 (i), the same rule as `CdBase`'s
/// `Unknown`.
pub(super) fn runs_elsewhere(context: &mw_core::command_facts::ExecContext) -> bool {
    use mw_core::command_facts::ExecContext;
    matches!(
        context,
        ExecContext::FunctionBody | ExecContext::Remote(_) | ExecContext::ArgumentCommand(_)
    )
}

/// Round 3, commit 8 (Wren #15982 D, Vellum #15983): a word that is not
/// literal, read as that word written out when the literal scope resolves it
/// at the word's own position (`$S/x` as `/abs/x`; an option's value,
/// `--arg=$S/x`, as `--arg=/abs/x`, by the data names' split: an option word
/// with a leading `-`). None for a literal word (read as it is) and for
/// anything the scope does not resolve. One resolver for every route, so a
/// second assignment, an `unset` or a setter before the word leaves it
/// unresolved.
pub(super) fn written_out(text: &str, facts: &CommandFacts, word: &FactsWord) -> Option<String> {
    if word.literal {
        return None;
    }
    let (option, raw, offset) = match word.raw.split_once('=') {
        Some((option, rest))
            if option.starts_with('-')
                && !option.contains(['$', '`', '"', '\'', '\\', '{', '}']) =>
        {
            (Some(option), rest, option.len() + 1)
        }
        _ => (None, word.raw.as_str(), 0),
    };
    let resolved =
        mw_core::heuristic::resolve_literal_scope_path(text, facts, raw, word.span.start + offset)?;
    Some(match option {
        Some(option) => format!("{option}={resolved}"),
        None => resolved,
    })
}

/// An option's value (`--arg=/abs/x`), by the data names' split; any other
/// word as it is.
pub(super) fn option_value(word: &str) -> &str {
    match word.split_once('=') {
        Some((option, rest)) if option.starts_with('-') => rest,
        _ => word,
    }
}

pub(super) fn literal_path_word(word: &FactsWord) -> bool {
    word.literal
        && word.expansions.is_empty()
        && !word.value.is_empty()
        && !word
            .value
            .contains(['$', '`', '~', '*', '?', '[', ']', '{', '}'])
        && !word.value.chars().any(char::is_control)
}

/// Recover literal provenance from the original syntax, including wrapper
/// payload words. Decoded command-string executions have no root span and
/// never reach this search.
/// Round 3, A (Vellum #15550; row 5 of #15493, `36c8dca1`): the script
/// operand of a shell or an interpreter behind a local wrapper
/// (`env -i HOME=… python3 -I $S/x.py`, `timeout N`, `nice`, `setsid`,
/// `nohup`), resolved through the literal scope. The walker names the
/// payload as an execution with its hops; its words must map back to the
/// parse, as for a literal receiver. The operand resolves only where the
/// walker would count a literal file in the same place
/// (`files_count_here`, Wren #15555, Vellum #15556): a known local wrapper
/// that keeps the root and folder, so not `chroot`, `nsenter`, `unshare -R`,
/// `sudo -R`, `env -C`/`-S`, nor a wrapper that runs elsewhere. A child
/// shell's code has no `root_span`. The caller resolves each operand word
/// ([`JudgeFileGuard::assigned_word_path`]) with the start's folder.
fn wrapped_script_operands<'l>(
    facts: &CommandFacts,
    list: &'l FactsList,
) -> Vec<(&'l FactsWord, Start)> {
    let mut found = Vec::new();
    for execution in facts
        .executions
        .iter()
        .filter(|e| e.files_count_here && e.program.literal && !e.via.is_empty())
    {
        let program = execution.program.normalized.as_str();
        let (Some(span), Some(at)) = (
            execution.root_span,
            super::nested::script_operand(program, &execution.argv),
        ) else {
            continue;
        };
        let Some(words) = command_words(list, span.start) else {
            continue;
        };
        let Some(prog_span) = execution.program.span else {
            continue;
        };
        let Some(prog_idx) = words.iter().position(|word| word.span == prog_span) else {
            continue;
        };
        let inner_words = &words[prog_idx..];
        if !inner_words
            .iter()
            .skip(1)
            .map(|word| &word.value)
            .eq(execution.argv.iter())
        {
            continue;
        }
        // A literal operand is the walker's own executed file; the scope
        // resolves only a `$NAME` word.
        let Some(operand) = inner_words.get(at + 1) else {
            continue;
        };
        if operand.literal {
            continue;
        }
        let run = if super::nested::shell_operand(program, &execution.argv).is_some() {
            ScriptRun::Shell
        } else {
            ScriptRun::Interpreter
        };
        let start = Start::new(run, program, execution.cd_base.clone())
            .parse_only(shell_parse_only(program, &inner_words[1..], at));
        found.push((*operand, start));
    }
    found
}

/// The simple commands of `list`, and of the subshells and brace groups in it
/// (round 3, B), in source order. The depth needs no bound here: the parser
/// refuses a list nested deeper than `MAX_DEPTH`, and the caller reads
/// nothing from a refused parse.
fn grouped_simples<'l>(list: &'l FactsList, out: &mut Vec<&'l FactsSimple>) {
    for command in list
        .pipelines
        .iter()
        .flat_map(|pipeline| &pipeline.commands)
    {
        match command {
            FactsCommand::Simple(simple) => out.push(simple),
            FactsCommand::Compound(compound)
                if matches!(compound.shape, CompoundKind::Subshell | CompoundKind::Brace) =>
            {
                for body in &compound.bodies {
                    grouped_simples(body, out);
                }
            }
            FactsCommand::Compound(_) => {}
        }
    }
}

/// Round 3 (Vellum #15745): the simple commands inside an `if`, a `while`,
/// an `until`, a `for` or a `case` of `list`, through the subshells and brace
/// groups around and in them, in source order; never in another compound.
#[cfg(unix)]
fn gated_simples<'l>(list: &'l FactsList, gated: bool, out: &mut Vec<&'l FactsSimple>) {
    for command in list
        .pipelines
        .iter()
        .flat_map(|pipeline| &pipeline.commands)
    {
        match command {
            FactsCommand::Simple(simple) if gated => out.push(simple),
            FactsCommand::Simple(_) => {}
            FactsCommand::Compound(compound) => {
                let inner = match compound.shape {
                    CompoundKind::Subshell | CompoundKind::Brace => gated,
                    CompoundKind::If
                    | CompoundKind::While
                    | CompoundKind::Until
                    | CompoundKind::For
                    | CompoundKind::Case => true,
                    _ => continue,
                };
                for body in &compound.bodies {
                    gated_simples(body, inner, out);
                }
            }
        }
    }
}

pub(super) fn command_words(list: &FactsList, start: usize) -> Option<Vec<&FactsWord>> {
    for command in list
        .pipelines
        .iter()
        .flat_map(|pipeline| &pipeline.commands)
    {
        let (assignments, words): (_, Vec<&FactsWord>) = match command {
            FactsCommand::Simple(simple) => {
                let words: Vec<_> = simple.program.iter().chain(&simple.args).collect();
                if let Some(at) = words.iter().position(|word| word.span.start == start) {
                    return Some(words[at..].to_vec());
                }
                (&simple.assignments, words)
            }
            FactsCommand::Compound(compound) => {
                for body in &compound.bodies {
                    if let Some(words) = command_words(body, start) {
                        return Some(words);
                    }
                }
                (&compound.assignments, compound.words.iter().collect())
            }
        };
        for word in assignments
            .iter()
            .map(|assignment| &assignment.value)
            .chain(words)
        {
            for expansion in &word.expansions {
                if let Some(words) = command_words(&expansion.body, start) {
                    return Some(words);
                }
            }
        }
        for redirect in command.redirections() {
            for expansion in &redirect.target.expansions {
                if let Some(words) = command_words(&expansion.body, start) {
                    return Some(words);
                }
            }
            if let Some(heredoc) = &redirect.heredoc {
                for substitution in &heredoc.substitutions {
                    if let Some(words) = command_words(substitution, start) {
                        return Some(words);
                    }
                }
            }
        }
    }
    None
}

/// Test-only (round 10b; Quill #20002, #20005): an executed file's ID, its
/// index in the command facts and its source as written.
#[cfg(test)]
fn exec_id(files: &[ExecutedFile], file: &ExecutedFile) -> String {
    format!(
        "Exec:{}:{}",
        files
            .iter()
            .position(|candidate| std::ptr::eq(candidate, file))
            .unwrap_or(usize::MAX),
        file.source
    )
}

fn script_text(content: &str, max_lines: usize) -> (String, bool) {
    let mut lines = content.lines();
    let shown = lines
        .by_ref()
        .take(max_lines)
        .collect::<Vec<_>>()
        .join("\n");
    (shown, lines.next().is_some())
}

/// Bound `text` to the configured line and byte limits, and whether it cut text
/// (redaction can lengthen a file the wrapper returned whole; U12, W-10).
fn bounded_text_with(text: &str, bounds: crate::wrapper_client::FileReadBounds) -> (String, bool) {
    let mut lines = text.lines();
    let (mut bounded, mut cut) = match bounds.max_lines {
        Some(max_lines) => {
            let taken = lines
                .by_ref()
                .take(max_lines)
                .collect::<Vec<_>>()
                .join("\n");
            let cut = lines.next().is_some();
            (taken, cut)
        }
        None => (lines.collect::<Vec<_>>().join("\n"), false),
    };
    if bounded.len() > bounds.max_bytes {
        let mut end = bounds.max_bytes;
        while !bounded.is_char_boundary(end) {
            end -= 1;
        }
        bounded.truncate(end);
        cut = true;
    }
    (bounded, cut)
}

/// [`bounded_text_with`] with the nested field overlay (Quill #19926, Vellum
/// #19932). The overlay decides on all of `text`'s lines, joined as
/// [`bounded_text_with`] joins them, so a field the cut runs through is still
/// read whole; it then masks its tokens inside the kept prefix, a token the
/// cut runs through up to the cut. Every other kept byte and the cut flag
/// follow `bounds`, so a mask longer than its token can make the text longer
/// than `bounds.max_bytes` without hiding already-kept bytes.
fn bounded_overlay_kept_with(
    text: &str,
    redact_keys: &[String],
    bounds: crate::wrapper_client::FileReadBounds,
) -> (String, bool, usize) {
    let (bounded, cut) = bounded_text_with(text, bounds);
    let kept = bounded.len();
    let joined = text.lines().collect::<Vec<_>>().join("\n");
    // `bounded` is a prefix of `joined`: its first lines, cut at a character
    // boundary.
    debug_assert!(joined.starts_with(bounded.as_str()));
    let content =
        mw_core::redaction::nested_field_overlay_prefix_for_judge(&joined, redact_keys, kept);
    (content, cut, kept)
}

#[cfg(test)]
pub(super) fn bounded_overlay(text: &str, redact_keys: &[String]) -> (String, bool) {
    let (content, cut, _) = bounded_overlay_kept_with(
        text,
        redact_keys,
        crate::wrapper_client::FileReadBounds::DEFAULT,
    );
    (content, cut)
}
