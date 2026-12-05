//! Per-evaluation, exact-file grants from the shared command facts.
use super::*;
use crate::judge_context::{
    HydrationCounts, JudgeContext, NotShownCause, NotShownFile, ReferencedScriptSnippet,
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

/// An executed file of the per-call array is shown whole up to at least this
/// many bytes, with no line cap. `scripts/build.sh` (315 lines, 9.3 KB) fits;
/// the prompt's token budget and shed still bound the total.
pub(crate) const EXECUTED_FILE_MAX_BYTES: usize = 32 * 1024;

/// Local safety backstop for any single executed-file or lookahead read.
pub(crate) const EXECUTED_FILE_BACKSTOP_BYTES: usize = 8 * 1024 * 1024;

/// Extra bytes fetched past a local read's `bounds.max_bytes` so redaction
/// sees token-pattern secrets that straddle the cut before slicing to `bounds`.
pub(crate) const REDACTION_LOOKAHEAD_BYTES: usize = 8 * 1024;

/// Extra lines fetched past a local read's `bounds.max_lines` so multi-line
/// secrets (e.g. PEM blocks) straddling a line cut are still masked whole
/// before slicing to `bounds`.
const REDACTION_LOOKAHEAD_LINES: usize = 128;

/// Safety margin from the wrapper's raw fetch cutoff when heavy secret
/// redaction shrinks a wrapper-truncated lookahead buffer back inside
/// `bounds`: never keep bytes that sat right on the wrapper's truncation edge.
/// Covers single-line token patterns (up to 512 B); unterminated PEM blocks
/// are masked whole.
const LOOKAHEAD_TAIL_SAFETY_BYTES: usize = 512;

/// Maximum per-read byte bound leaving full [`REDACTION_LOOKAHEAD_BYTES`]
/// headroom inside [`EXECUTED_FILE_BACKSTOP_BYTES`] even when
/// `judge.context_token_budget` is configured above 2,097,152 tokens.
pub(crate) const EXECUTED_FILE_MAX_BOUND_BYTES: usize =
    EXECUTED_FILE_BACKSTOP_BYTES - REDACTION_LOOKAHEAD_BYTES;

/// Widen a local read's `bounds` by the redaction lookahead window (clamped by
/// [`EXECUTED_FILE_BACKSTOP_BYTES`]).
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

/// Maximum bytes read whole for an executed file: the judge's token budget in
/// characters, never less than [`EXECUTED_FILE_MAX_BYTES`] (32 KiB) and never
/// more than the backstop minus lookahead headroom
/// ([`EXECUTED_FILE_MAX_BOUND_BYTES`]).
pub(crate) fn executed_file_max_bytes(config: &ModelWardenConfig) -> usize {
    (config.judge.context_token_budget as usize)
        .saturating_mul(4)
        .clamp(EXECUTED_FILE_MAX_BYTES, EXECUTED_FILE_MAX_BOUND_BYTES)
}

/// Configured line and byte bounds for scoped file reads (`read_scoped`,
/// external reads, and written-in-command scripts). Honors
/// `judge.script_inspection_lines` (`0` = no line limit) and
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

/// At most this many files of the array are shown per call (it was eight
/// scripts), and at most this many nested candidates are looked at, counted
/// before any file-system call.
const ARRAY_CAP: usize = 32;

/// A shown shell script searched for the files it runs or passes on.
struct Parent {
    canonical: PathBuf,
    source: String,
    /// The file's own text, never the lines put in front of it for the judge.
    text: String,
    /// 0: a file the call runs. 1: a file one of those runs or passes on, or
    /// that the call passes to one of them. What a level-1 parent names is
    /// shown at level 2 and never searched.
    level: u8,
    /// It was only passed on, never shown to run.
    passed: bool,
}

struct ExecutedFile {
    source: String,
    canonical: PathBuf,
    /// How the command runs it (round 3, A); only a file that runs as shell
    /// source is searched for nested files.
    runs: Vec<ScriptRun>,
    /// Each way it starts (round 3, A): a Python file's data names follow its
    /// interpreter word and the folder it starts in.
    starts: Vec<Start>,
    /// A file run from an assumed folder is read as the command spells it, so
    /// the cd reader labels what is shown.
    read_as: Option<String>,
    /// Only run inside an `if`, a loop or a `case`, never surely; shown after
    /// every file the call surely runs, labelled [`MAY_RUN_LABEL`].
    may_run: bool,
}

/// What the judge is told about a file the call may run. Weaker than the truth
/// for a first condition, never false.
pub(super) const MAY_RUN_LABEL: &str =
    "inside an `if`, a loop or a `case`: runs only if that part of the call runs";

/// An entry the call only syntax-checks says so, shown or not, by the checker's
/// name. Only the call's own entry with no origin yet, spelled as the check's
/// operand, and never on a "not found" note.
#[cfg(unix)]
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
    /// The shell only parses the file (`bash -n F`).
    parse_only: bool,
}

impl Start {
    fn new(run: ScriptRun, program: &str, base: CdBase) -> Self {
        let program = program.rsplit('/').next().unwrap_or(program);
        Self {
            run,
            interpreter: (run == ScriptRun::Interpreter).then(|| program.to_string()),
            base,
            parse_only: false,
        }
    }

    fn parse_only(mut self, parse_only: bool) -> Self {
        self.parse_only = parse_only;
        self
    }
}

/// The walker's parse-only shape (`walk.rs`, the `ScriptFile` arm) for a start
/// the guard builds from a variable operand: a shell given exactly a literal
/// `-n` and the operand, which is its last word (`args` are the words after the
/// program).
fn shell_parse_only(program: &str, args: &[&FactsWord], at: usize) -> bool {
    let program = program.rsplit('/').next().unwrap_or(program);
    matches!(program, "bash" | "sh" | "dash" | "zsh")
        && at == 1
        && args.len() == 2
        && args[0].literal
        && args[0].value == "-n"
}

/// Whether a file runs as Python, by its interpreter word, else (run directly)
/// by its `#!` line; never by its name. With the folder its relative data names
/// join: the one proved absolute folder every Python start shares, else none.
fn python_start(starts: &[Start], text: &str) -> Option<Option<String>> {
    let python_word = |word: &str| matches!(word, "python" | "python3");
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
    /// A bare name the call passes, found beside the receiver
    /// (`passed_beside`). Shown when script-like ([`passed_script_like`]),
    /// labelled so the judge knows the script decides whether it runs it, never
    /// executed.
    beside: bool,
}

/// The extensions a file passed by a bare name must carry, or none and a `#!`
/// line ( (1); Verifier's list in the commit).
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

/// 's owner and mode checks for a route the fence change opens. The file is
/// owned by the user (`euid`) or root, nobody else may write it, and group
/// write is allowed only for the user's own group (`egid`). Unix only, as its
/// callers.
#[cfg(unix)]
pub(super) fn owner_and_mode_pass(uid: u32, gid: u32, mode: u32, euid: u32, egid: u32) -> bool {
    (uid == euid || uid == 0) && mode & 0o002 == 0 && (mode & 0o020 == 0 || gid == egid)
}

/// The user and group [`owner_and_mode_pass`] compares a file with: the
/// proxy's effective ids. A test may stand in another user on its thread
/// ([`ids_for_test`]), so a file the test owns reads as someone else's (Reviewer
/// A row per route for the owner test).
#[cfg(unix)]
pub(super) fn effective_ids() -> (u32, u32) {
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
}

/// Stands `ids` in for the effective ids on this test thread (None: the real
/// ones).
#[cfg(all(test, unix))]
pub(super) fn ids_for_test(ids: Option<(u32, u32)>) {
    IDS_FOR_TEST.with(|cell| cell.set(ids));
}

/// Whether the regular file at `path` starts with a `#!` line, from its first
/// two bytes. Opened without following a final link and non-blocking, so a file
/// swapped for a FIFO since its check can't hold the judge.
#[cfg(unix)]
fn starts_with_shebang(path: &Path) -> bool {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt;
    let mut two = [0u8; 2];
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .and_then(|mut file| file.read_exact(&mut two))
        .is_ok()
        && &two == b"#!"
}

/// Whether a file passed by a bare name is shown: a listed extension, or a `#!`
/// line. A passed file is not run by a word of the call, so no interpreter word
/// can say it is a script ( (2)).
fn passed_script_like(path: &str, content: &str) -> bool {
    passed_extension(path) == Some(true) || super::nested::shebang_interpreter(content).is_some()
}

/// A literal word the call passes as a bare name (`p.py`, `./p.py`): never an
/// option, a path with a folder, `..`, or `NAME=…` ( (3)).
fn bare_passed_name(value: &str) -> Option<&str> {
    let name = value.strip_prefix("./").unwrap_or(value);
    (!name.is_empty()
        && name != "."
        && !name.starts_with('-')
        && !name.contains(['/', '\\', '='])
        && !name.contains(".."))
    .then_some(name)
}

pub(super) struct CommandScope {
    files: Vec<ExecutedFile>,
    /// Literal command-level arguments of an exact executed file. These
    /// are candidates only: neither a read grant nor recursive parents yet.
    passed: Vec<PassedScript>,
    /// Exact files an executed shell script itself runs or passes on
    /// (depth 2), added while that script's text is hydrated.
    nested: std::sync::Mutex<Vec<PathBuf>>,
    /// The call's argument text with its literal absolute assignments expanded:
    /// a shared-temp file is read only when the call names it (§0a step 5;
    /// (2)).
    #[cfg(unix)]
    named_text: String,
    /// The files this command writes (§0a step 3 (1)), lexically normal.
    written: Vec<super::written::WrittenFile>,
    /// Under Partial facts, the files the command writes, for the
    /// written-too note only (round 3, A); empty under Complete facts.
    written_noted: Vec<PathBuf>,
    /// The paths this call and the shell scripts shown for it name literally,
    /// and the names they reach through a variable. Script names are added
    /// while each script is hydrated.
    names: std::sync::Mutex<super::data_names::DataNames>,
    /// The `nested` entries found as passed to a program, not run.
    nested_passed: std::sync::Mutex<Vec<PathBuf>>,
    /// The folders its relative names open in (§0a step 9, D-10). None when
    /// the facts are not complete: the names then join the cwd, as before.
    #[cfg(unix)]
    pub(super) cd: Option<super::cd_base::CdBases>,
    /// The files that configure the tools the call runs. Never a grant for the
    /// judge's own read: each is read once, for the prompt, or only named.
    #[cfg(unix)]
    configured: Vec<super::configured::ConfiguredFile>,
    /// The operands of this call's syntax checks that may carry the "only
    /// parses this file" note.
    #[cfg(unix)]
    checked: Vec<super::checked::Checked>,
}

struct Admission {
    candidate: String,
    read_path: String,
    external: bool,
    /// Admitted as the agent's own file in a shared temporary folder (§0a
    /// step 5), not as an executed file: read through the wrapper's
    /// own-temp primitive, which checks the opened file again.
    own_temp: bool,
    /// A data file outside the root that this call or a shown script names
    /// literally, granted because the judge asked for it. Read through the
    /// 200-line projection, never whole, and never a parent for discovery.
    data: bool,
    /// A file this command writes, shown from the command text and never
    /// read from disk (§0a step 3 (1)): the label line, then the body when
    /// the command carries it.
    written: Option<String>,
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

    /// A file the call runs from an assumed folder, admitted under W-02's
    /// checks.
    pub(super) fn admits_assumed(&self, canonical: &Path) -> bool {
        self.files
            .iter()
            .any(|file| file.read_as.is_some() && file.canonical == canonical)
    }

    /// A file a shown script passes to a program, or the call passes to a
    /// script, which neither this call nor any shown script is known to run.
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

    /// `call_literal` / `script_literal` when this call or a shown script
    /// names `candidate` as a literal path word.
    pub(super) fn literal_origin(&self, candidate: &Path) -> Option<&'static str> {
        self.names().literal_origin(candidate)
    }

    /// The folder and the name of a call join under a `cd` on its own line, for
    /// `candidate` spelled as that join.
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

    /// Add the literal data names of a Python file shown for this call; a
    /// relative one joins `base`, the proved absolute folder the interpreter
    /// starts in.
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
        // A read spelled through `..` may open another file than the lexical
        // match ( (B)); it reads as before.
        if super::written::through_dot_dot(candidate) {
            return None;
        }
        let candidate = super::written::normal(candidate);
        self.written.iter().find(|file| file.path == candidate)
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
}

impl JudgeFileGuard<'_> {
    /// Legacy callers retain their existing guard contract; the production
    /// judge stage always binds this stricter scope to the current tool call.
    pub(crate) fn for_command(mut self, call: &ToolCall, cache: &FactsCache) -> Self {
        let mut files = Vec::new();
        let mut passed = Vec::new();
        let mut written = Vec::new();
        let mut written_noted = Vec::new();
        let mut names = super::data_names::DataNames::default();
        #[cfg(unix)]
        let mut cd = None;
        #[cfg(unix)]
        let mut configured = Vec::new();
        #[cfg(unix)]
        let mut checked = Vec::new();
        if self.share
            && let Some((Dialect::PosixShell, text)) = heuristic_input(call)
        {
            let facts = cache.get(Dialect::PosixShell, &text);
            // Only words that map to an execution the facts describe count, so
            // this holds for incomplete facts too.
            names = super::data_names::DataNames::for_call(&text, &facts);
            // §0a step 3 (1): the files this command writes, under the same
            // completeness gate as its executed files.
            let bases = super::written::Bases {
                root: self.root.as_ref().ok().map(PathBuf::as_path),
                home: self.home.as_deref(),
            };
            if facts.completeness == Completeness::Complete {
                written = super::written::collect(&text, &facts, &bases);
                #[cfg(unix)]
                {
                    cd = Some(super::cd_base::CdBases::from_facts(&facts));
                }
            } else {
                // A file the call resolves through the literal scope can be
                // shown under Partial facts too (`bash $R`), so the note that
                // the call also writes it must reach it. Only the note: never a
                // body shown in its place.
                written_noted = super::written::collect(&text, &facts, &bases)
                    .into_iter()
                    .map(|file| file.path)
                    .collect();
            }
            // A variable word resolves through the literal scope, which the
            // command facts need not be complete for: a dynamic program word
            // is exactly what makes them incomplete, and the scope is proved
            // by the command text itself.
            self.collect_assigned_files(&text, &facts, &mut files);
            if facts.completeness == Completeness::Complete {
                self.collect_executed(&text, &facts, &mut files, &mut passed);
                // Local wrapper only.
                #[cfg(unix)]
                if let Ok(root) = &self.root {
                    configured =
                        super::configured::collect(&text, &facts, root, self.home.as_deref());
                }
                #[cfg(unix)]
                {
                    checked = super::checked::checked(&text, &facts);
                }
                // A listed runner's command after `--` is an executed
                // command of its own: its program word and its script
                // operands get the same grant as a top-level command.
                for execution in facts.executions.iter() {
                    let Some(inner) = mw_core::heuristic::visible_runner_inner_command(
                        execution,
                        &self.visible_runners,
                    ) else {
                        continue;
                    };
                    let inner_facts = cache.get(Dialect::PosixShell, &inner);
                    if inner_facts.completeness == Completeness::Complete {
                        self.collect_executed(&inner, &inner_facts, &mut files, &mut passed);
                    }
                }
            } else {
                // §0a step 4: one part the facts can't follow no longer drops
                // every executed file the command visibly runs.
                self.collect_executed_incomplete(&text, &facts, &mut files);
            }
        }
        self.command_scope = Some(CommandScope {
            files,
            passed,
            nested: std::sync::Mutex::new(Vec::new()),
            // A name a command runs after `cd S &&` is named as `S/name`.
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
            written,
            written_noted,
            names: std::sync::Mutex::new(names),
            nested_passed: std::sync::Mutex::new(Vec::new()),
            #[cfg(unix)]
            cd,
            #[cfg(unix)]
            configured,
            #[cfg(unix)]
            checked,
        });
        self
    }

    /// The exact files a variable word names, through the heuristics' literal
    /// scope: `W=/abs/x.sh; $W cmd` runs `/abs/x.sh`, `bash $P/x.sh` runs the
    /// file `P` names, and so does `python3 -B $P/x.py` or `node $P/x.mjs`
    /// (round 3, A, so the judge could not read what it ran).
    ///
    /// The literal scope is the one the `chmod` rows use: one exact literal
    /// assignment, before the use, still in reach, and nothing else. The
    /// environment is never read and nothing the text does not assign
    /// resolves.
    ///
    /// The scope reads into a subshell or a brace group, so the commands inside
    /// them are read here too. For showing it also reads an `if`, a `while` and
    /// an `until` (event c45ca1c5), but no use inside one of their bodies is
    /// read here: [`grouped_simples`] enters a subshell and a brace group only,
    /// and the walker counts no file in a branch or loop body
    /// (`files_count_here`), so the variable form is never wider than the
    /// literal one (,
    /// ).
    fn collect_assigned_files(
        &self,
        text: &str,
        facts: &CommandFacts,
        files: &mut Vec<ExecutedFile>,
    ) {
        let parsed = parse_tolerant(text, &mut Budget::for_input(text.len()));
        if parsed.budget_exhausted || !parsed.gaps.is_empty() {
            return;
        }
        let mut simples = Vec::new();
        grouped_simples(&parsed.list, &mut simples);
        for simple in simples {
            let Some(program) = simple.program.as_ref() else {
                continue;
            };
            if !program.literal {
                if let Some(path) = mw_core::heuristic::resolve_literal_scope_path(
                    text,
                    facts,
                    &program.raw,
                    program.span.start,
                ) {
                    // A program word from a binding has no execution, so no
                    // proved folder.
                    let start = Start::new(ScriptRun::Direct, "", CdBase::Unknown);
                    self.admit_executed_file(files, &path, &[start]);
                }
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
            if let Some(path) = mw_core::heuristic::resolve_literal_scope_path(
                text,
                facts,
                &operand.raw,
                operand.span.start,
            ) {
                // `script_operand` answers only for a shell or a known
                // interpreter, and never for inline code (`-c`, `-e`, `-m`).
                let base = facts
                    .executions
                    .iter()
                    .find(|execution| {
                        execution.root_span.map(|span| span.start) == Some(program.span.start)
                    })
                    .map_or(CdBase::Unknown, |execution| execution.cd_base.clone());
                let args: Vec<&FactsWord> = simple.args.iter().collect();
                let start = Start::new(run, &program.value, base).parse_only(shell_parse_only(
                    &program.value,
                    &args,
                    at,
                ));
                self.admit_executed_file(files, &path, &[start]);
            }
        }
        for (path, start) in wrapped_script_operands(text, facts, &parsed.list) {
            self.admit_executed_file(files, &path, &[start]);
        }
        // A variable program or script operand inside an `if`, a loop or a
        // `case`, resolved through the showing scope, may run where the walker
        // says its literal form would (`may_run_here`). In a `for` or a `case`
        // the scope ends, so only the literal form is reached there.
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
                })
                .collect();
            self.admit_executed_file(files, source, &starts);
        }
        // A relative file run after `cd X;`.
        #[cfg(unix)]
        {
            let bases = super::cd_base::CdBases::from_facts(facts);
            for start in facts.derived.local_assumed_starts.iter().take(64) {
                self.admit_assumed_file(files, start, &bases);
            }
            // An absolute file run inside an `if`, a loop or a `case` may run.
            for start in facts.derived.local_may_run_starts.iter().take(64) {
                let way = Start {
                    run: start.run,
                    interpreter: start.interpreter.clone(),
                    base: start.base.clone(),
                    parse_only: start.parse_only,
                };
                self.admit_may_run_file(files, &start.path, way);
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
                // A word the scope resolves is that word written out, and an
                // option's value (`--arg=/abs/x`) is a passed path;
                // `NAME=/abs/x` is not.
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
                });
            }
        }
    }

    /// The file a bare name the call passes to an executed script names beside
    /// that script (`bash /abs/w.sh label p.py`, a wrapper that runs `p.py`
    /// from its own folder). `arguments` ends with the word; the words before
    /// it are the receiver's earlier arguments.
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
        // A script run through a link finds the name beside the link, not
        // beside the real file. Only when the receiver as spelled and the real
        // file share their folder (a linked folder does) is the file beside the
        // real one the file it finds.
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

    /// §0a step 4: the executed files of a command whose facts are incomplete.
    /// Only what [`Self::collect_executed`]'s mapping test proves: an execution
    /// whose root span maps to parsed words equal to its argv, in a gap-free
    /// parse. Only its literal absolute program path or interpreter script
    /// operand; never a relative path (its cwd is not proved here) and never a
    /// file passed to it.
    fn collect_executed_incomplete(
        &self,
        text: &str,
        facts: &CommandFacts,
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
            self.admit_incomplete_interpreter_operands(&words, facts, files);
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
            self.admit_executed_file(files, &receiver.value, &[start]);
        }
    }

    /// Admit an interpreter's literal absolute script operand in an incomplete
    /// command (e.g. `"$CTL" status; python3 /abs/x.py`, including through
    /// runners like `setsid -f nohup python3 /abs/x.py`) so the whole script is
    /// hydrated rather than truncated to a snippet. Only admits a literal
    /// absolute word recorded by the walker as an interpreter start of that
    /// same path with the interpreter word preceding it in the same execution.
    fn admit_incomplete_interpreter_operands(
        &self,
        words: &[&FactsWord],
        facts: &CommandFacts,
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
                })
                .collect();
            if !starts.is_empty() {
                self.admit_executed_file(files, &word.value, &starts);
            }
        }
    }

    /// One exact file the command executes, when it is a real file. A
    /// network share or device path is counted as refused and never opened.
    /// A file run more than one way keeps every way it runs.
    fn admit_executed_file(&self, files: &mut Vec<ExecutedFile>, source: &str, starts: &[Start]) {
        if self.refuse_network(source).is_err() {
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

    /// A relative file the call runs after a `cd X;` whose folder is only
    /// assumed, admitted as `X/name` under W-02's checks: X absolute and
    /// enterable now; a regular file there, not named through a final link and
    /// not a link out of X; no different file of that name in the starting
    /// folder (that is `cd_ambiguous`); in a shared temporary folder, step 5's
    /// checks (`own_temp::grant`). The block-list, the no-follow open and
    /// redaction then apply at the read, as for every executed file. It is read
    /// as the command spells it, labelled.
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
        // Every use of the name runs it from this folder; a name run in two
        // folders is neither's.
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
            // A name with a `.` or `..` component.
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
        // Nobody else may write it. Group write only when the group is the
        // user's own (a user-private group, umask 002). Reviewer
        // And it is the user's or root's, as on every assumed route.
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
        };
        self.admit_executed_file(files, &join, &[way]);
        if let Some(file) = files.get_mut(before) {
            file.read_as = Some(start.path.clone());
        }
    }

    /// A relative file with a `.` or `..` component that the call runs after a
    /// `cd X;` into an absolute folder, admitted wherever it lies as the file
    /// the kernel runs ([`super::cd_base::physical_join`]). W-02's checks: X
    /// can be entered now, and the starting folder has no different file of
    /// that name. 's checks on the real file: a regular file, not named through
    /// a final link, owned by the user or root, that nobody else may write
    /// (group write only for the user's own group); in a shared temporary
    /// folder step 5's checks, elsewhere script-like (a shell or interpreter
    /// word runs it, or a `#!` line). The block-list, the no-follow open and
    /// redaction apply at the read. It is read through the cd reader, so it is
    /// labelled as after an assumed `cd`.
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
        // B opens only joins whose real file lies outside the limit; a dotted
        // name that lands inside keeps today's route and label (the cd reader's
        // contained read). Both forms of the limit (a root reached through a
        // link has a real path the spelled limit does not start).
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
        };
        self.admit_executed_file(files, source, &[way]);
        if let Some(file) = files.get_mut(before) {
            file.read_as = Some(start.path.clone());
        }
    }

    /// An absolute file the call may run (inside an `if`, a loop or a `case`),
    /// admitted under the fence change's checks: a regular file not named
    /// through a final link, owned by the user or root, that nobody else may
    /// write (group write only for the user's own group), and in a shared
    /// temporary folder step 5's checks. The block-list applies at the read and
    /// script-likeness to what is read. A file the call also surely runs stays
    /// one it runs.
    #[cfg(unix)]
    fn admit_may_run_file(&self, files: &mut Vec<ExecutedFile>, source: &str, start: Start) {
        use std::os::unix::fs::MetadataExt;
        if !source.starts_with('/') || self.refuse_network(source).is_err() {
            return;
        }
        let Ok(canonical) = Path::new(source).canonicalize() else {
            return;
        };
        if files.iter().any(|file| file.canonical == canonical) {
            return;
        }
        let (Ok(spelled), Ok(meta)) = (
            std::fs::symlink_metadata(source),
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
        if super::own_temp::grant(Path::new(source), Some(&canonical))
            == super::own_temp::Grant::Refuse
        {
            return;
        }
        files.push(ExecutedFile {
            source: source.to_string(),
            canonical,
            runs: vec![start.run],
            starts: vec![start],
            read_as: None,
            may_run: true,
        });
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
        self.admit(spelling)?;
        let canonical = candidate.canonicalize().ok();
        if additional.is_some() && canonical.as_deref() != additional {
            return Err(self.refuse_read_error_as(
                JudgeUnavailableCause::IoOther,
                requested,
                "passed script changed before inspection",
            ));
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
            });
        }
        // Contained in the project boundary when the client reported one
        // (root drift, option (b)); otherwise in the cwd root.
        let contained = self.root.as_ref().is_ok_and(|root| {
            let limit = self.containment(root);
            lexically_contained(limit, &candidate)
                && canonical
                    .as_ref()
                    .is_none_or(|path| path.starts_with(limit))
        });
        if contained && additional.is_none() {
            return Ok(Admission {
                candidate: spelling.into(),
                read_path: spelling.into(),
                external: false,
                own_temp: false,
                data: false,
                written: None,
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
            // A file in a shared temporary folder that is only passed on (by a
            // shown script to a program, or by the call to a script) is read
            // through step 5's checks (owner, plain file, one link, no final
            // link), and refused when they fail or are off. Also for the passed
            // loop's own read, which carries `additional`.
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
                });
            }
            return Ok(Admission {
                candidate: spelling.into(),
                read_path: path.into(),
                external: true,
                own_temp: false,
                data: false,
                written: None,
            });
        }
        // A data file outside the root that this call or a shown script names
        // as a literal path word, for a read the judge asks for. Never in a
        // shared temporary folder, by its own test over the spelling's and the
        // real file's folders (so also when the proxy runs as root, where step
        // 5 is off): such a path goes to step 5 below with "named" true, and
        // its opened-file checks decide. Absolute requests only: a relative
        // climb stays an escape. Only for the judge's own read (data is
        // grant-on-request), never for hydration's file or script pass.
        // Hydration's file pass is told it can be read on request, under its
        // own cause ( (8), (8)), never that it is unavailable; its script pass
        // too (candidate B). Regular files only, tested before any open and for
        // every role (Maintainer
        // Opening a FIFO releases a waiting writer and opening a device has
        // effects of its own, before any verdict. A named folder, FIFO, socket
        // or device is refused under its own cause (`/dev/null` is a named path
        // on many calls, and is no unread file), never counted as readable on
        // request. The shared wrapper open refuses them too, unopened.
        #[cfg(unix)]
        if allow_execution
            && matches!(
                self.role(),
                JudgeUnavailableKind::Tool
                    | JudgeUnavailableKind::File
                    | JudgeUnavailableKind::Script
            )
            && additional.is_none()
            && Path::new(requested).is_absolute()
            && let Some(canonical) = canonical.as_ref()
            && self
                .command_scope
                .as_ref()
                .and_then(|scope| scope.literal_origin(&candidate))
                .is_some()
            && !super::own_temp::in_shared_temp(&candidate)
            && !super::own_temp::in_shared_temp(canonical)
        {
            if !std::fs::metadata(canonical).is_ok_and(|metadata| metadata.is_file()) {
                return Err(self.refuse_read_error_as(
                    JudgeUnavailableCause::NotRegularFile,
                    requested,
                    format!(
                        "path {requested:?} is not a regular file (a folder, FIFO, socket or device); it is never opened"
                    ),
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
            // before it is offered on request: a harmless name can sit in front
            // of a store ( (1)). This repeats the `admit` at the top of this
            // function, which already tests the spelling and its resolved file
            // (the store rule looks at the resolved path); it is a second look
            // at the exact path that gets opened (Maintainer
            // Mutant bl3 is equivalent for that reason).
            self.admit(path)?;
            // Candidate B: the script pass is told the same as the file pass,
            // under the same tests the judge's own read takes here, instead of
            // "content unavailable". A file the call runs was admitted above by
            // the executed grant.
            if matches!(
                self.role(),
                JudgeUnavailableKind::File | JudgeUnavailableKind::Script
            ) {
                // The cause travels as its own error, never as text a file name
                // could imitate. A spelling through a link names the real file
                // too, so it never reads as a file inside the root ( (2)).
                self.count_read_error_as(JudgeUnavailableCause::OnRequest, requested);
                let real = if canonical.as_path() == candidate.as_path() {
                    String::new()
                } else {
                    format!(" (through a link: the file is {})", canonical.display())
                };
                return Err(WrapperAccessError::ReadableOnRequest(format!(
                    "{} {}{real}",
                    super::READABLE_ON_REQUEST,
                    candidate.display()
                )));
            }
            return Ok(Admission {
                candidate: spelling.into(),
                read_path: path.into(),
                external: true,
                own_temp: false,
                data: true,
                written: None,
            });
        }
        // §0a step 5 (D-11): the agent's own file in a shared temporary folder,
        // per file and only for a read; the wrapper checks the opened file
        // again. Windows keeps the refusal below.
        #[cfg(unix)]
        // Only an absolute request: a relative climb out of the root stays an
        // escape even when it lands in a shared temporary folder (the root may
        // itself sit in /var/tmp), so the boundary keeps one meaning. Round 3,
        // A: a literal path word of the call or a shown script also counts as
        // named; the opened-file half never moves.
        if allow_execution
            && additional.is_none()
            && Path::new(requested).is_absolute()
            && self.command_scope.as_ref().is_some_and(|scope| {
                super::own_temp::names(&scope.named_text, requested)
                    || canonical
                        .as_deref()
                        .and_then(Path::to_str)
                        .is_some_and(|path| super::own_temp::names(&scope.named_text, path))
                    || scope.literal_origin(&candidate).is_some()
            })
        {
            match super::own_temp::grant(&candidate, canonical.as_deref()) {
                super::own_temp::Grant::NotTemp => {}
                super::own_temp::Grant::Refuse => {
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
                    return Ok(Admission {
                        candidate: spelling.into(),
                        read_path: path.into(),
                        external: true,
                        own_temp: true,
                        data: false,
                        written: None,
                    });
                }
            }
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

    /// §0a step 5's refusal: in a shared temporary folder, but not provably the
    /// agent's own plain file (its own reason key).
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

    pub(super) async fn preflight_scoped(
        &self,
        request: &JudgeToolRequest,
        prefixes: &[String],
    ) -> Result<(), WrapperAccessError> {
        let admission = self.admit_scoped(
            request.path(),
            matches!(request, JudgeToolRequest::ReadFile { .. }),
        )?;
        self.scoped_prefixes(request.path(), &admission, &self.blocked_prefixes)
            .await?;
        self.scoped_prefixes(request.path(), &admission, prefixes)
            .await?;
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
        let admission = self.admit_scoped_candidate(requested, true, additional)?;
        self.scoped_prefixes(requested, &admission, &self.blocked_prefixes)
            .await?;
        // §0a step 3 (1): from the command text, never from disk, and never
        // counted as unseen.
        if let Some(text) = &admission.written {
            let (content, cut) = bounded_text_with(&self.redact(text), bounds);
            return Ok(JudgeToolResponse::file(content, cut, None));
        }
        // Fetch past `bounds` on local reads so redaction sees token-pattern
        // secrets straddling the cut before slicing back to `bounds`.
        let fetch_bounds = lookahead_read_bounds(bounds);
        let fetched_with_lookahead = fetch_bounds != bounds;
        let response = if admission.own_temp {
            // The same no-follow open, plus owner, type and link count on the
            // opened file (§0a step 5). Generic wrappers fail closed.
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
        } else if admission.external {
            // The exact primitive opens this spelling without re-resolving
            // symlinks. Generic wrappers fail closed by default.
            self.inner
                .read_file_canonical_bounded(&admission.read_path, fetch_bounds)
                .await
        } else {
            self.inner
                .read_file_bounded(&admission.read_path, fetch_bounds)
                .await
        }
        .map_err(|error| {
            self.relative_miss(
                requested,
                &admission.read_path,
                self.inner_failure(requested, error),
            )
        })?;
        // An admitted file this command executes (outside the root, or inside
        // it) that is not text is described by facts, never by its content,
        // when the wrapper can describe the file it opened. Read-only mentions
        // keep their own path: in the root today's answer, and an own temporary
        // file (step 5) that the command only names never gets facts
        // and keeps the `not_text` refusal.
        let not_text = response
            .content
            .starts_with(mw_wrapper::file_inspect::NON_UTF8_NOTE)
            || response
                .content
                .chars()
                .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'));
        // A data file is never described by facts: the call only names it; a
        // non-text one takes `not_text`.
        let executed = !admission.own_temp
            && !admission.data
            && (admission.external || self.kind_of(requested) == JudgeUnavailableKind::Script);
        if not_text
            && executed
            && let Some(described) = self.describe_executed(requested, &admission).await?
        {
            // Complete: the facts are the whole answer.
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
        // Redact over the full lookahead window before slicing back to `bounds`,
        // then mark/label the kept file text.
        let (content, truncated) = self.redact_and_bound_read(
            &response.content,
            response.truncated,
            bounds,
            fetched_with_lookahead,
            admission.external,
        );
        let content = super::written::mark_file_text(content);
        // A file on disk that this command also writes is shown as it is, with
        // a note that a later step may read something else (§0a step 3 (1)).
        let also_written = additional.is_none()
            && self
                .command_scope
                .as_ref()
                .zip(self.candidate(requested))
                .is_some_and(|(scope, candidate)| scope.writes(&candidate));
        let content = if also_written {
            super::written::on_disk_note(content)
        } else {
            content
        };
        Ok(JudgeToolResponse {
            content,
            truncated,
            total_bytes: response.total_bytes,
        })
    }

    /// Redact `raw` (fetched with lookahead on local wrappers) and slice it to
    /// `bounds`, returning `(content, truncated)`.
    pub(super) fn redact_and_bound_read(
        &self,
        raw: &str,
        wrapper_truncated: Option<bool>,
        bounds: crate::wrapper_client::FileReadBounds,
        fetched_with_lookahead: bool,
        always_bound: bool,
    ) -> (String, Option<bool>) {
        let (_, raw_cut) = bounded_text_with(raw, bounds);
        let redacted = self.redact(raw);
        let needs_bound =
            always_bound || raw_cut || (fetched_with_lookahead && wrapper_truncated == Some(true));
        let (content, cut) = if needs_bound {
            // If heavy secret redaction shrunk a wrapper-truncated lookahead
            // buffer back inside `bounds` (or within `LOOKAHEAD_TAIL_SAFETY_BYTES`
            // of the wrapper's cutoff), pull the byte cap back so a secret
            // chopped at the fetch cutoff can never leak into the kept prefix.
            let mut effective_bounds = bounds;
            let mut forced_tail_cut = false;
            if fetched_with_lookahead && wrapper_truncated == Some(true) {
                let (preview, preview_cut) = bounded_text_with(&redacted, bounds);
                let dropped_bytes = redacted.len().saturating_sub(preview.len());
                let dropped_lines = redacted
                    .lines()
                    .count()
                    .saturating_sub(preview.lines().count());
                if !preview_cut
                    || (dropped_bytes < LOOKAHEAD_TAIL_SAFETY_BYTES && dropped_lines <= 1)
                {
                    let safe_max = redacted.len().saturating_sub(LOOKAHEAD_TAIL_SAFETY_BYTES);
                    effective_bounds.max_bytes = effective_bounds.max_bytes.min(safe_max);
                    forced_tail_cut = true;
                }
            }
            let (bounded, cut) = bounded_text_with(&redacted, effective_bounds);
            (bounded, cut || forced_tail_cut)
        } else {
            (redacted, false)
        };
        let truncated = if cut { Some(true) } else { wrapper_truncated };
        (content, truncated)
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
    ) -> Result<Option<String>, WrapperAccessError> {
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
        Ok(super::binary_facts::describe(
            self.inner,
            requested,
            &canonical,
            self.class_of(&canonical).label(),
        )
        .await)
    }

    async fn check_candidate_alias(
        &self,
        requested: &str,
        canonical: &Path,
    ) -> Result<(), WrapperAccessError> {
        let admission = self.admit_scoped_candidate(requested, true, Some(canonical))?;
        self.scoped_prefixes(requested, &admission, &self.blocked_prefixes)
            .await
    }

    /// A file of the per-call array that the command (or a script it runs)
    /// executes, shown whole up to [`EXECUTED_FILE_MAX_BYTES`] with no line
    /// cap, in the root too (an in-root file otherwise leaves through the
    /// contained branch and reads at 200 lines). The same admission and blocked
    /// prefixes as [`Self::read_scoped`]; then the real file is admitted again
    /// under the same rules, as [`Self::describe_executed`] does, and the
    /// wrapper's whole-file primitive opens that exact spelling without
    /// following a link. A written or own-temporary file, a remote or older
    /// transport, an open the primitive refuses, and a file that is not text
    /// all read exactly as `read_scoped` does today. A relative name after the
    /// command's `cd` opens where `read_file` opens it.
    async fn read_executed_whole(
        &self,
        requested: &str,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        let previous = self.begin_role(JudgeUnavailableKind::Script);
        #[cfg(unix)]
        let result = match self.cd_read(requested) {
            Ok(Some(read)) => self
                .read_executed_whole_at(&read.path, None)
                .await
                .map(|response| read.labelled(response)),
            Ok(None) => self.read_executed_whole_at(requested, None).await,
            Err(error) => Err(error),
        };
        #[cfg(not(unix))]
        let result = self.read_executed_whole_at(requested, None).await;
        self.end_role(previous);
        result
    }

    /// A file that configures a tool the call runs, read whole for the prompt
    /// only: admitted for this one read as that exact file, never for the
    /// judge's own reads.
    #[cfg(unix)]
    async fn read_configured_whole(
        &self,
        source: &str,
        canonical: &Path,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        let previous = self.begin_role(JudgeUnavailableKind::Script);
        let result = self.read_executed_whole_at(source, Some(canonical)).await;
        self.end_role(previous);
        result
    }

    async fn read_executed_whole_at(
        &self,
        requested: &str,
        additional: Option<&Path>,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        let admission = self.admit_scoped_candidate(requested, true, additional)?;
        self.scoped_prefixes(requested, &admission, &self.blocked_prefixes)
            .await?;
        if admission.written.is_some() || admission.own_temp || admission.data {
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
        // Only an executed file of this call's array is read whole, on both
        // arms. Anything else (a data file, a file the judge asks for in the
        // root) keeps the 200-line projection.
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
        let (content, truncated) = self.redact_and_bound_read(
            &response.content,
            response.truncated,
            whole_bounds,
            fetched_with_lookahead,
            false,
        );
        let content = super::written::mark_file_text(content);
        let also_written = self
            .command_scope
            .as_ref()
            .zip(self.candidate(requested))
            .is_some_and(|(scope, candidate)| scope.writes(&candidate));
        let content = if also_written {
            super::written::on_disk_note(content)
        } else {
            content
        };
        Ok(JudgeToolResponse {
            content,
            truncated,
            total_bytes: response.total_bytes,
        })
    }

    pub(super) async fn list_scoped(
        &self,
        requested: &str,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        let admission = self.admit_scoped(requested, false)?;
        self.scoped_prefixes(requested, &admission, &self.blocked_prefixes)
            .await?;
        let response = self
            .inner
            .list_directory(&admission.read_path)
            .await
            .map_err(|error| {
                self.relative_miss(
                    requested,
                    &admission.read_path,
                    self.inner_failure(requested, error),
                )
            })?;
        Ok(response)
    }

    /// Show the command's executed files whole, replacing a snippet the
    /// legacy hydration cut, and add what it did not surface. Round 3, A: up
    /// to [`ARRAY_CAP`] path-bearing scripts (it was eight).
    pub(crate) async fn hydrate_executed_files(
        &self,
        context: &mut JudgeContext,
        counts: &mut HydrationCounts,
        config: &ModelWardenConfig,
    ) {
        let Some(scope) = &self.command_scope else {
            return;
        };
        if scope.files.is_empty() {
            // A tool run with no file of the call's own (`make`) still has
            // the files that configure it.
            #[cfg(unix)]
            self.hydrate_configured(scope, context, counts).await;
            // `node --check F` starts no file of its own.
            #[cfg(unix)]
            note_checked(scope, context);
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
                self.candidate(resolved.as_deref().unwrap_or(path))?
                    .canonicalize()
                    .ok()
            })
            .collect();
        // Landing 6's first regression: a file shown as one of the call's own
        // snippets (a data name it reads, a token-scan script) that is none of
        // the files it runs is still searched when a shown script runs or
        // passes it on, as level 0 searches such a file. Each at most once
        // (taken out on first use).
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
            // §0a step 9b: a snippet shown under the name the command spells
            // after its `cd` is the file in that folder, as the `seen` list
            // above reads it; matched against the starting folder it was never
            // a parent, so its files were never searched.
            #[cfg(unix)]
            let resolved = self.cd_resolved_path(path);
            #[cfg(not(unix))]
            let resolved: Option<String> = None;
            self.candidate(resolved.as_deref().unwrap_or(path))
                .and_then(|path| path.canonicalize().ok())
                .is_some_and(|path| path == canonical)
        };
        // Every file the call surely runs comes first, so the cap never leaves
        // one out for a file that may run.
        let ordered = scope
            .files
            .iter()
            .filter(|file| !file.may_run)
            .chain(scope.files.iter().filter(|file| file.may_run));
        for file in ordered {
            if seen.contains(&file.canonical) {
                // The token scan's snippet of an executed file was read at 200
                // lines and may be cut; the executed file is shown whole
                // instead. A whole read that fails keeps the snippet as it was.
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
                let was_unavailable = super::written::is_unavailable(match (script_at, file_at) {
                    (Some(at), _) => &context.referenced_scripts[at].content,
                    (None, Some(at)) => &context.referenced_files[at].content,
                    (None, None) => continue,
                });
                let read_as = file.read_as.as_deref().unwrap_or(&file.source);
                let Ok(response) = self.read_executed_whole(read_as).await else {
                    continue;
                };
                let truncated = response.truncated != Some(false);
                if let Some(at) = script_at {
                    let script = &mut context.referenced_scripts[at];
                    script.content = response.content;
                    script.truncated = truncated;
                    // The token scan reads a file that may run first (the
                    // walker's admission lets it in); it is labelled here,
                    // where its whole text is shown. A refused entry stays the
                    // token scan's, as on master, without the label.
                    if file.may_run {
                        script
                            .origin
                            .get_or_insert_with(|| MAY_RUN_LABEL.to_string());
                    }
                    if was_unavailable {
                        counts.scripts_unavailable = counts.scripts_unavailable.saturating_sub(1);
                        counts.scripts_hydrated = counts.scripts_hydrated.saturating_add(1);
                    }
                } else if let Some(at) = file_at {
                    let snippet = &mut context.referenced_files[at];
                    snippet.content = response.content;
                    snippet.truncated = truncated;
                    if was_unavailable {
                        counts.files_unavailable = counts.files_unavailable.saturating_sub(1);
                        counts.files_hydrated = counts.files_hydrated.saturating_add(1);
                    }
                }
                continue;
            }
            if script_count >= ARRAY_CAP {
                // Left out, never silently.
                context.not_shown.push(NotShownFile {
                    path: file.source.clone(),
                    cause: NotShownCause::Cap,
                });
                continue;
            }
            seen.push(file.canonical.clone());
            let read_as = file.read_as.as_deref().unwrap_or(&file.source);
            let (content, truncated) = match self.read_executed_whole(read_as).await {
                // A file that may run is shown only when it reads as a script
                // (a listed extension or a `#!` line); one that can't be read,
                // or isn't one, stays silent, so a branch that may never run
                // asks nothing.
                Ok(response)
                    if file.may_run
                        && !passed_script_like(
                            &file.source,
                            super::written::file_text(&response.content),
                        ) =>
                {
                    continue;
                }
                Err(_) if file.may_run => continue,
                Ok(response) => {
                    counts.scripts_hydrated = counts.scripts_hydrated.saturating_add(1);
                    let truncated = response.truncated != Some(false);
                    (response.content, truncated)
                }
                Err(error) => {
                    counts.scripts_unavailable = counts.scripts_unavailable.saturating_add(1);
                    (super::written::unavailable_text(&error), true)
                }
            };
            context.referenced_scripts.push(ReferencedScriptSnippet {
                path: Some(file.source.clone()),
                content,
                truncated,
                origin: file.may_run.then(|| MAY_RUN_LABEL.to_string()),
                level: 0,
            });
            script_count += 1;
        }
        #[cfg(unix)]
        note_checked(scope, context);
        // The command's executed shell scripts form the original parent set.
        // Reuse only guarded, shown text, including an existing file snippet;
        // never read it again just to discover children. Round 3, A ( (6),
        // (4)): the text is the whole file; a parent whose shown text was cut
        // is never searched, since "no `eval`" and "named nowhere else" cannot
        // be proved on part of it. A cut script is counted once, also when the
        // call both runs it and passes it on.
        let mut cut: Vec<PathBuf> = Vec::new();
        let mut parents: Vec<Parent> = scope
            .files
            .iter()
            .filter_map(|file| {
                let (content, truncated) = context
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
                    })?;
                // A binary is described by its facts, not searched.
                if super::binary_facts::is_facts(content) {
                    return None;
                }
                // Round 3, commit 6 ( (3), Maintainer
                // A file every start of which only parses it (`bash -n F`) runs
                // nothing, so no file is "run by" it. Keyed on the starts, not
                // on the note, which other tests withhold.
                if !file.starts.is_empty() && file.starts.iter().all(|start| start.parse_only) {
                    counts.not_searched.parsed_only += 1;
                    return None;
                }
                // Discovery parses the file's text alone, never the lines put
                // in front of it for the judge ( (1), ).
                let text = super::written::file_text(content).to_string();
                // What is shown but not searched is counted by cause.
                if !super::nested::runs_as_shell(&file.runs, &file.source, &text) {
                    counts.not_searched.not_shell += 1;
                    // A Python file the call runs, shown whole, names data the
                    // judge may read on request. Only the call's own files,
                    // never a level-1 one.
                    if !truncated && let Some(base) = python_start(&file.starts, &text) {
                        scope.add_python_names(&text, base.as_deref());
                    }
                    return None;
                }
                if truncated {
                    counts.not_searched.truncated += 1;
                    cut.push(file.canonical.clone());
                    return None;
                }
                Some(Parent {
                    canonical: file.canonical.clone(),
                    source: file.source.clone(),
                    text,
                    level: 0,
                    passed: false,
                })
            })
            .collect();
        let executed_parent_count = parents.len();
        let mut inspected = Vec::new();
        // N3: only literal arguments of the original executed parents can
        // become additional parents. The discovery list is itself capped
        // at eight, including probes that turn out not to be shell scripts.
        for passed in &scope.passed {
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
                    (script.content.clone(), script.truncated)
                })
                .or_else(|| {
                    file_at.map(|at| {
                        let file = &context.referenced_files[at];
                        (file.content.clone(), file.truncated)
                    })
                });
            let was_unavailable = prior
                .as_ref()
                .is_some_and(|(content, _)| super::written::is_unavailable(content));
            let result = if let Some((content, truncated)) = prior.filter(|_| !was_unavailable) {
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
                let (content, clipped) = script_text(&content, config);
                Ok((content, truncated || clipped))
            } else {
                let previous = self.begin_role(JudgeUnavailableKind::Script);
                let result = self
                    .read_scoped_candidate(&passed.source, Some(&passed.canonical))
                    .await;
                self.end_role(previous);
                // The read itself may be cut (200 lines or 8 KiB) below the
                // configured line limit; a cut the read reports, or cannot rule
                // out, keeps the parent unsearched.
                result.map(|response| {
                    let (content, clipped) = script_text(&response.content, config);
                    (content, clipped || response.truncated != Some(false))
                })
            };
            let receiver_name = passed
                .receiver_source
                .rsplit('/')
                .next()
                .unwrap_or(&passed.receiver_source);
            // The script decides whether it runs it.
            let origin = if passed.beside {
                format!("passed to {receiver_name}; the script decides whether it runs it")
            } else {
                format!("passed to {receiver_name}")
            };
            let (content, truncated) = match result {
                Ok((content, truncated)) => {
                    let text = super::written::file_text(&content);
                    let shown = if passed.beside {
                        passed_script_like(&passed.source, text)
                    } else {
                        super::nested::is_shell_script(&passed.source, text)
                    };
                    if !shown {
                        // A bounded shebang probe of data gives the judge
                        // neither its content nor an enduring read grant.
                        continue;
                    }
                    (content, truncated)
                }
                // A bare name with no listed extension that cannot be read
                // stays silent, as a data file that reads fine does; a bare
                // word may only happen to match a file.
                Err(_) if passed.beside && passed_extension(&passed.source) != Some(true) => {
                    continue;
                }
                Err(error) => {
                    let content = super::written::unavailable_text(&error);
                    if let Some(at) = script_at {
                        context.referenced_scripts[at].content = content;
                        context.referenced_scripts[at].origin = Some(origin);
                    } else if let Some(at) = file_at {
                        context.referenced_files[at].content = content;
                    } else {
                        context.referenced_scripts.push(ReferencedScriptSnippet {
                            path: Some(passed.source.clone()),
                            content,
                            truncated: true,
                            origin: Some(origin),
                            level: 1,
                        });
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
                script.truncated = truncated;
                script.origin = Some(origin);
                if was_unavailable {
                    counts.scripts_unavailable = counts.scripts_unavailable.saturating_sub(1);
                    counts.scripts_hydrated = counts.scripts_hydrated.saturating_add(1);
                }
            } else if let Some(at) = file_at {
                let file = &mut context.referenced_files[at];
                file.content = content.clone();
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
                    origin: Some(origin),
                    level: 1,
                });
                counts.scripts_hydrated = counts.scripts_hydrated.saturating_add(1);
                script_count += 1;
            }
            if !seen.contains(&passed.canonical) {
                seen.push(passed.canonical.clone());
            }
            // Fix 0a's review: a data snippet read whole here (and queued as
            // a parent below) is never promoted a second time by a child.
            snippet_only.retain(|settled| *settled != passed.canonical);
            // Never searched when its shown text was cut. A file passed by a
            // bare name is searched only when it is shell source (every other
            // passed file is).
            let shell =
                super::nested::is_shell_script(&passed.source, super::written::file_text(&content));
            if shell && truncated {
                if !cut.contains(&passed.canonical) {
                    counts.not_searched.truncated += 1;
                }
            } else if shell {
                parents.push(Parent {
                    canonical: passed.canonical.clone(),
                    source: passed.source.clone(),
                    text: super::written::file_text(&content).to_string(),
                    level: 1,
                    passed: true,
                });
            }
        }
        // The call's own scripts are searched first; a shell script one of them
        // runs or passes on is shown at level 1 and searched in turn, and what
        // it names is shown at level 2, never searched. Round 3, A ( (4)):
        // candidates are counted before any file-system call; past the cap no
        // candidate is read and no parent is added, only named (Reviewer
        // ), so the loop ends and the count below always runs (Maintainer
        // (5)).
        let mut candidates = 0usize;
        let mut queue: std::collections::VecDeque<Parent> = parents.into();
        while let Some(Parent {
            canonical: canonical_parent,
            source: parent,
            text,
            level: parent_level,
            passed: parent_passed,
        }) = queue.pop_front()
        {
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
            // A whole shell script shown for this call names data paths the
            // judge may then ask for.
            if let Some(scope) = self.command_scope.as_ref() {
                scope.add_script_names(&text);
            }
            let super::nested::NestedSearch {
                found,
                overflow,
                dynamic,
            } = super::nested::nested_candidates_with_overflow(&parent, &canonical_parent, &text);
            if dynamic {
                counts.not_searched.dynamic += 1;
            }
            // What the per-script cap and the array cap leave out is named in
            // the prompt. Past the cap the queued parents are only parsed for
            // those names: no read, no new parent.
            context
                .not_shown
                .extend(overflow.into_iter().map(|path| NotShownFile {
                    path,
                    cause: NotShownCause::PerScriptCap,
                }));
            for nested in found {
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
                let promoted = if seen.contains(&canonical) {
                    let Some(at) = snippet_only.iter().position(|path| *path == canonical) else {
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
                let (content, truncated) = match self.read_executed_whole(&nested.path).await {
                    Ok(response) => {
                        if !promoted {
                            counts.scripts_hydrated = counts.scripts_hydrated.saturating_add(1);
                        }
                        let truncated = response.truncated != Some(false);
                        (response.content, truncated)
                    }
                    // The snippet stays as it was, and nothing is searched.
                    Err(_) if promoted => continue,
                    Err(error) => {
                        counts.scripts_unavailable = counts.scripts_unavailable.saturating_add(1);
                        (super::written::unavailable_text(&error), true)
                    }
                };
                let level = parent_level + 1;
                // A level-1 shell script shown whole is searched in turn. How
                // its parent runs it decides that it is shell source (`python3
                // x.sh` runs Python); a file only passed on goes by its name
                // and `#!` line, as the call's passed files do.
                let text = super::written::file_text(&content);
                let shown = !super::written::is_unavailable(&content)
                    && !super::binary_facts::is_facts(&content);
                let shell = shown
                    && match nested.relation {
                        super::nested::Relation::RunBy => {
                            super::nested::runs_as_shell(&nested.runs, &nested.path, text)
                        }
                        super::nested::Relation::PassedTo => {
                            super::nested::is_shell_script(&nested.path, text)
                        }
                    };
                // A shown script left unsearched is counted by cause; the depth
                // limit only for shell.
                if shown && !shell {
                    counts.not_searched.not_shell += 1;
                } else if shell && level >= 2 {
                    counts.not_searched.depth += 1;
                } else if shell && truncated {
                    counts.not_searched.truncated += 1;
                }
                let next = (shell && level < 2 && !truncated).then(|| text.to_string());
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
                if let Some(at) = script_at {
                    let script = &mut context.referenced_scripts[at];
                    if super::written::is_unavailable(&script.content) {
                        counts.scripts_unavailable = counts.scripts_unavailable.saturating_sub(1);
                        counts.scripts_hydrated = counts.scripts_hydrated.saturating_add(1);
                    }
                    script.content = content;
                    script.truncated = truncated;
                } else if let Some(at) = file_at {
                    let snippet = &mut context.referenced_files[at];
                    if super::written::is_unavailable(&snippet.content) {
                        counts.files_unavailable = counts.files_unavailable.saturating_sub(1);
                        counts.files_hydrated = counts.files_hydrated.saturating_add(1);
                    }
                    snippet.content = content;
                    snippet.truncated = truncated;
                } else {
                    if promoted {
                        counts.scripts_hydrated = counts.scripts_hydrated.saturating_add(1);
                    }
                    context.referenced_scripts.push(ReferencedScriptSnippet {
                        path: Some(nested.path.clone()),
                        content,
                        truncated,
                        origin: Some(nested.relation.label(&parent, parent_passed)),
                        level,
                    });
                    script_count += 1;
                }
                if let Some(text) = next {
                    queue.push_back(Parent {
                        canonical,
                        source: nested.path,
                        text,
                        level,
                        passed: parent_passed
                            || nested.relation == super::nested::Relation::PassedTo,
                    });
                }
            }
        }
        #[cfg(unix)]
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
        // Counted once from the final context, so a script hydrated on both
        // paths is never counted twice.
        counts.binaries_described = super::binary_facts::described_count(context);
    }

    /// The files that configure the tools the call runs, after the call's own
    /// files and the files they run, so the 32-file cap leaves these out first;
    /// at level 1 with their own origin, so the shed drops them before the
    /// call's own scripts. A file already shown is not shown twice.
    #[cfg(unix)]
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
            let (content, truncated) = match &file.shown {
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
                Shown::Keys(text) => {
                    counts.scripts_hydrated = counts.scripts_hydrated.saturating_add(1);
                    (self.redact(text), false)
                }
                Shown::Whole => match self
                    .read_configured_whole(&file.source, &file.canonical)
                    .await
                {
                    Ok(response) => {
                        counts.scripts_hydrated = counts.scripts_hydrated.saturating_add(1);
                        let truncated = response.truncated != Some(false);
                        (response.content, truncated)
                    }
                    Err(error) => {
                        counts.scripts_unavailable = counts.scripts_unavailable.saturating_add(1);
                        (super::written::unavailable_text(&error), true)
                    }
                },
            };
            context.referenced_scripts.push(ReferencedScriptSnippet {
                path: Some(file.source.clone()),
                content,
                truncated,
                origin: Some(file.label.clone()),
                level: 1,
            });
            script_count += 1;
        }
    }
}

/// A context in which an execution may not run here and now: a function body
/// (maybe never called), another host, or a wrapper's argument (`xargs`, `find
/// -exec`, `trap`). (i), the same rule as `CdBase`'s `Unknown`.
pub(super) fn runs_elsewhere(context: &mw_core::command_facts::ExecContext) -> bool {
    use mw_core::command_facts::ExecContext;
    matches!(
        context,
        ExecContext::FunctionBody | ExecContext::Remote(_) | ExecContext::ArgumentCommand(_)
    )
}

/// A word that is not literal, read as that word written out when the literal
/// scope resolves it at the word's own position (`$S/x` as `/abs/x`; an
/// option's value, `--arg=$S/x`, as `--arg=/abs/x`, by the data names' split:
/// an option word with a leading `-`). None for a literal word (read as it is)
/// and for anything the scope does not resolve. One resolver for every route,
/// so a second assignment, an `unset` or a setter before the word leaves it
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
/// payload words. Decoded command-string executions have no root span and never
/// reach this search. Round 3, A: the script operand of a shell or an
/// interpreter behind a local wrapper (`env -i HOME=… python3 -I $S/x.py`,
/// `timeout N`, `nice`, `setsid`, `nohup`), resolved through the literal scope.
/// The walker names the payload as an execution with its hops; its words must
/// map back to the parse, as for a literal receiver. The operand resolves only
/// where the walker would count a literal file in the same place
/// (`files_count_here`): a known local wrapper that keeps the root and folder,
/// so not `chroot`, `nsenter`, `unshare -R`, `sudo -R`, `env -C`/`-S`, nor a
/// wrapper that runs elsewhere. A child shell's code has no `root_span`.
fn wrapped_script_operands(
    text: &str,
    facts: &CommandFacts,
    list: &FactsList,
) -> Vec<(String, Start)> {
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
        if !words
            .iter()
            .skip(1)
            .map(|word| &word.value)
            .eq(execution.argv.iter())
        {
            continue;
        }
        // A literal operand is the walker's own executed file; the scope
        // resolves only a `$NAME` word.
        let Some(operand) = words.get(at + 1) else {
            continue;
        };
        let run = if super::nested::shell_operand(program, &execution.argv).is_some() {
            ScriptRun::Shell
        } else {
            ScriptRun::Interpreter
        };
        if let Some(path) = mw_core::heuristic::resolve_literal_scope_path(
            text,
            facts,
            &operand.raw,
            operand.span.start,
        ) {
            let start = Start::new(run, program, execution.cd_base.clone())
                .parse_only(shell_parse_only(program, &words[1..], at));
            found.push((path, start));
        }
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

/// The simple commands inside an `if`, a `while`, an `until`, a `for` or a
/// `case` of `list`, through the subshells and brace groups around and in them,
/// in source order; never in another compound.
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

fn script_text(content: &str, config: &ModelWardenConfig) -> (String, bool) {
    let limit = config.judge.script_inspection_lines as usize;
    if limit == 0 {
        return (content.to_string(), false);
    }
    let mut lines = content.lines();
    let shown = lines.by_ref().take(limit).collect::<Vec<_>>().join("\n");
    (shown, lines.next().is_some())
}

/// Bound `text` to the configured line and byte limits, and report whether it
/// cut text (redaction can lengthen a file the wrapper returned whole).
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
