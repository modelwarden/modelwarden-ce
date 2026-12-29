//! Data model of the command-facts layer (shared-command-parser plan, T0.7).
//!
//! Facts describe what a shell command runs. They are never verdicts.

use std::sync::Arc;

use serde::Serialize;

use crate::command_ast::{RedirectionKind, Span};

/// How a tool's command text is interpreted. Only `PosixShell` text is
/// analysed; every other dialect yields no executions, and no gaps except an
/// unparsed shell's one [`GapKind::UnparsedDialect`] gap.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub enum Dialect {
    PosixShell,
    /// A shell whose grammar is not modelled (`tcsh`, `fish`, `nix-shell`, `guix`).
    UnsupportedShell(String),
    PowerShell,
    WindowsCmd,
    /// Interpreter source such as Python or Node code.
    InterpreterSource(String),
    Editor,
    /// Assistant prose evaluated through the text doorway (`text_content`).
    Prose,
    NotWrapped,
}

/// Shape of a compound command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum CompoundKind {
    Subshell,
    Brace,
    If,
    While,
    Until,
    For,
    Select,
    Case,
    FunctionDef,
    Test,
    Arith,
    Coproc,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ProgramName {
    /// Lower-case basename used for matching.
    pub normalized: String,
    pub raw: String,
    pub literal: bool,
    /// Relative to the text the execution was found in.
    pub span: Option<Span>,
}

/// A wrapper the command passes through (`sudo`, `env`, `timeout`, …).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct WrapperHop {
    pub wrapper: String,
    pub span: Option<Span>,
}

/// One level of the context stack an execution was found in.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub enum ExecContext {
    TopLevel,
    PipelineStage,
    CompoundBody(CompoundKind),
    FunctionBody,
    CommandSubstitution,
    ProcessSubstitution,
    ShellCString,
    HeredocScript,
    StdinScript,
    /// A command carried as an argument of the named wrapper (`find -exec`,
    /// `xargs`, `watch`, `trap`, …).
    ArgumentCommand(String),
    /// A payload that runs on another host or container via the named wrapper.
    Remote(String),
}

/// A program the command runs. Every wrapper hop up to and including a
/// `Remote` hop is itself a local execution; only a remote payload has
/// `local == false`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Execution {
    pub program: ProgramName,
    pub argv: Vec<String>,
    /// judge-oms-path-var-effects (Vellum #24328, #24334): each argv word's
    /// value when it is exactly `$NAME`, `${NAME}`, `"$NAME"` or `$NAME/…`,
    /// resolved through this shell's
    /// leading literal path assignments (F5's `path_vars`, by the rule read
    /// detection uses), else `None`; empty when nothing was resolved.
    /// [`crate::file_effects::execution_effects`] reads an operand through
    /// it, so a write target's variable and literal spellings agree. `argv`
    /// keeps the spelling. Not serialized.
    #[serde(skip)]
    pub argv_resolved: Vec<Option<String>>,
    /// Train 2 row 1 (Sieve, Vellum #28274): whether each argv word's value
    /// is exactly what this shell passes: literal (no expansion, glob, brace
    /// or tilde, so quoting decides nothing but the bytes) and not ANSI-C
    /// quoted (`$'…'`, which the walker decodes to characters where the shell
    /// gives bytes). Index-aligned with `argv`; empty when unknown. A listed
    /// wrapper's unwrap shows such a word as its value. Not serialized.
    #[serde(skip)]
    pub argv_literal: Vec<bool>,
    /// Source text of the enclosing pipeline, in the text the execution was
    /// found in (root input, decoded script or normalizer variant). Shared
    /// by the executions of one pipeline, never copied per execution.
    #[serde(serialize_with = "serialize_shared_text")]
    pub scope_text: Arc<str>,
    /// Span in the root input, only when the execution was found there.
    pub root_span: Option<Span>,
    pub via: Vec<WrapperHop>,
    pub context: Vec<ExecContext>,
    pub local: bool,
    /// Round 3, A (Wren #15555, Vellum #15556): whether a local file this
    /// execution names may count as run here, by the walker's own rule for a
    /// literal file (`record_local_file`): it is local, every wrapper hop
    /// before it is a known one that keeps the root and folder
    /// (`exact_local_resolution`, `sets_child_folder`, an interpreter's own
    /// folder option), and it is not in a function body, a remote or
    /// argument command, or a compound body other than a subshell. The
    /// executed-file grant reads it for a variable operand behind a wrapper,
    /// so the literal and the variable form cannot disagree. Not serialized.
    #[serde(skip)]
    pub files_count_here: bool,
    /// Round 3 (Vellum #15745, Wren #15747 (1)): a file this execution names
    /// may run: every test of `files_count_here` holds but the body one, and
    /// the execution is inside an `if`, a `while`, an `until`, a `for` or a
    /// `case`. The judge's file guard reads it for a variable word resolved
    /// through the showing scope, so the literal and the variable form
    /// cannot disagree. Not serialized.
    #[serde(skip)]
    pub may_run_here: bool,
    /// End round (Sieve, option A's `chroot` hole): a wrapper hop before it
    /// starts it in another root or folder (`chroot`, `nsenter`, `sudo
    /// --chroot`, `unshare --root`, `env -C`), the walker's own
    /// `foreign_folder` test. An absolute word it runs may name another
    /// root's file, so its spelling alone never places a file here. Not
    /// serialized.
    #[serde(skip)]
    pub starts_elsewhere: bool,
    /// D-10: the folder this execution runs in, relative to the folder the
    /// command starts in. Omitted when it is the starting folder.
    #[serde(skip_serializing_if = "CdBase::is_start")]
    pub cd_base: CdBase,
}

/// D-10 (PLAN judge-e2e §0a step 9, owner #12565): the folder an execution
/// runs in, from syntax only. Nothing is looked up: a consumer that reads
/// files checks it (W-02's checks for [`CdBase::Assumed`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub enum CdBase {
    /// The folder the command starts in: no `cd` before it in this shell.
    Start,
    /// A literal `cd X &&` whose success gates this execution. `X` is
    /// absolute, or relative to the starting folder.
    Proved(String),
    /// A literal `cd X` this execution follows after `;`, a newline, `||` or
    /// `&`: it runs in `X` only if that `cd` succeeded. Given only when every
    /// earlier part of the command is inert (no write redirection, only
    /// programs that create, move or remove nothing).
    Assumed(String),
    /// Round 2 (Vellum #15034, phase-9 follow-up): as [`CdBase::Assumed`],
    /// but a part between that `cd` and this execution may change files.
    /// Every part before the `cd` itself is inert, so nothing in the command
    /// could have changed whether `X` can be entered: the `cd` succeeds when
    /// `X` is a folder that can be entered, and this execution then runs in
    /// `X` exactly as after a proved `cd X &&`. A consumer reads a name in
    /// `X` only after checking that `X` is such a folder now; otherwise the
    /// folder is unknown. Never a proof for grants (`Proved` only).
    ///
    /// Review of round 2 item 1: the `cd` must surely run once the command
    /// gets there (not after `&&` or `||`, not in an `if`, `case`, loop or
    /// coprocess body, no redirection or prefix assignment of its own), and
    /// no part after it may run in this shell (a builtin or reserved word,
    /// zsh's `-`, a program word that is not literal, bash 5.3's `${ list; }`
    /// or a zsh glob qualifier that runs code). The consumer also keeps
    /// W-02's comparison with the starting folder: a different same-named
    /// file there is `cd_ambiguous`, so a `cd` that fails at run time can't
    /// run a file the judge was not shown. Residuals shared with `Proved`:
    /// a shell function or alias the environment defines under a plain name
    /// (a `cd` override, zoxide's `z`, zsh `chpwd` hooks) runs in this
    /// shell, and a child shell's startup file (`BASH_ENV`, `ENV`,
    /// `ZDOTDIR`) runs before its script.
    AssumedAfterChanges(String),
    /// The folder can't be known: a bare `cd foo` (CDPATH), a variable,
    /// `cd -`, `~`, `pushd`/`popd`, a function body, a payload run later or
    /// elsewhere, a loop whose body changes the folder, or an assumed folder
    /// after a part that may change files when that `cd` may not run or a
    /// part after it may run in this shell.
    Unknown,
}

impl CdBase {
    pub fn is_start(&self) -> bool {
        matches!(self, Self::Start)
    }
}

/// Why part of a command could not be analysed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum GapKind {
    UnsupportedSyntax,
    DynamicProgram,
    IncompleteWrapper,
    UnresolvedCommandString,
    UnknownStdinScript,
    Malformed,
    Budget,
    /// Round 3 (C1): a `~/` program word whose home folder this text does
    /// not know (`HOME` may have been set before it, or another shell, host
    /// or a later function call expands it). A `~/` program of this shell is
    /// an execution, not a gap.
    UnknownHome,
    /// A shell dialect this layer does not parse (PowerShell, cmd, an
    /// unsupported shell): its text runs commands nobody listed, so its facts
    /// are never `Complete` (Sieve #16294). Not an incomplete-flag kind: by
    /// itself it adds no Flag.
    UnparsedDialect,
}

/// The gap kinds that make the incomplete-analysis flag fire (D7; the U3(b)
/// decision). `DynamicProgram` is excluded. Shared by the heuristic engine
/// and the benign-compound report.
pub const INCOMPLETE_FLAG_KINDS: &[GapKind] = &[
    GapKind::UnsupportedSyntax,
    GapKind::IncompleteWrapper,
    GapKind::UnresolvedCommandString,
    GapKind::UnknownStdinScript,
    GapKind::Malformed,
    GapKind::Budget,
    GapKind::UnknownHome,
];

/// A located gap. `span` is relative to `at_text`, which is shared by the
/// gaps of one text, never copied per gap.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Gap {
    pub span: Option<Span>,
    #[serde(serialize_with = "serialize_shared_text")]
    pub at_text: Arc<str>,
    pub kind: GapKind,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub enum Completeness {
    Complete,
    Partial(Vec<Gap>),
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RedirectTarget {
    pub kind: RedirectionKind,
    pub target: String,
}

/// One entry of [`DerivedFacts::unlisted_write_targets`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlistedWriteTarget {
    pub kind: RedirectionKind,
    /// The target's text, quotes removed: the file's name when bash writes it
    /// as written (a quoted name, or a glob that matches nothing).
    pub value: String,
    /// For an unquoted glob, the pattern bash matches: its unquoted `*`, `?`
    /// and `[` are active, and a quoted or backslash-escaped one is a
    /// one-character class (`[*]`, `[?]`, `[[]`), so `'mw-[x]'/a?` keeps the
    /// folder's brackets literal and the `?` active (Quill #24796 item 1).
    /// `None` for a quoted name.
    pub pattern: Option<String>,
}

/// One write-kind redirection recorded before the literal filter (D7 in
/// `judge-standing-grants.md`), so standing-grant checks see non-literal,
/// quoted, glob, and descriptor-ambiguous write targets alike.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawWriteRedirect {
    pub kind: RedirectionKind,
    pub raw_target: String,
    pub target_value: String,
    pub literal: bool,
}

/// How a local executed file is run (round 3, A: Wren #15333 row 12,
/// measured in python3 3.14.4, node 24.15.0, bash 5.3.9, zsh 5.9 and dash).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum ScriptRun {
    /// A shell runs it (`bash x`, `sh x`, `source x`, `. x`): shell source,
    /// whatever its name or first line.
    Shell,
    /// It is the program word: the system reads its `#!` line.
    Direct,
    /// Another interpreter runs it (`python3 x.sh`, `node x`): never shell
    /// source.
    Interpreter,
}

/// How one local executed file starts (round 3, A).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalStart {
    /// The file, as in `local_executed_files`.
    pub path: String,
    pub run: ScriptRun,
    /// For [`ScriptRun::Interpreter`], the interpreter word as the walker
    /// normalized it (`python3`); otherwise none.
    pub interpreter: Option<String>,
    /// The folder the program starts in, as for an execution.
    pub base: CdBase,
    /// Round 3, commit 6 (Sieve #15993 (3), Wren #15997): the shell only
    /// parses the file (`bash -n F`, also `sh`, `dash` and `zsh`, the
    /// measured shape exactly). A start of its own, so `bash -n F; bash F`
    /// keeps two.
    pub parse_only: bool,
    /// Stale-content label (Wren #24194, Vellum #24226, Sieve #24462): when a
    /// non-content-safe command or output redirection ran earlier in the same
    /// shell command (`git checkout b; cd W && bash rel.sh`, `cd W && git pull
    /// && bash rel.sh`), names that first writer (normalized program name,
    /// `"output redirection"`, or `"earlier command"`). `None` when every
    /// earlier part was content-safe (inert probes, `mkdir`/`rmdir`/`rm`).
    pub prior_writer: Option<String>,
}

/// Option A1 (Sieve #25319, Wren #25321, Vellum #25318): why the command facts
/// refused to place a script run as proven to execute the bytes on disk now.
/// When a run carries one of these causes, the shown text is still displayed so
/// the judge can Deny on it, while `cap_allow_on_cut_scripts` caps an Allow
/// into an Ask with an honest per-cause reason at any file size.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum UnplacedRunCause {
    /// An earlier step in the command writes to (or extracts into) this script
    /// before it runs, or prevents proving the `cd` folder before it.
    PriorWriter,
    /// An earlier `rm`/`rmdir`/`unlink` may remove this bare POSIX shell script
    /// name (`bash`/`sh`/`dash`/`ksh`/`zsh`/`source`/`.`), causing the shell
    /// to fall back to `PATH` lookup.
    PriorRemovalPathLookup,
    /// A non-literal word appears between the interpreter or shell and the
    /// literal script operand (`python3 $OPTS x.py`), so that word could be
    /// `-c`, `-m`, or another script path.
    NonLiteralBeforeOperand,
    /// An `env` or shell `PATH` puts an untrusted/workspace/relative entry
    /// before the first safe system interpreter folder, so the interpreter
    /// itself may resolve to an untrusted binary.
    UnsafePath { entry: String },
}

/// Which matching arm in `PriorWriteTracker` flagged an
/// [`UnplacedRunCause::PriorWriter`] (diagnostic metadata for corpus counting
/// and `cwd`-aware proxy disambiguation; never shown in judge reason text).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PriorWriterMatch {
    /// Exact normalized path match in the same coordinate frame.
    ExactPath,
    /// One side was absolute and the other relative (no `cwd` known in facts);
    /// the proxy resolves both against the real `cwd` when known.
    AbsRelSuffix,
    /// Non-literal directory redirection matched by literal basename (`> $E/x.py`).
    UnknownDirBasename,
    /// Folder extraction/copy (`tar -x`, `unzip`, `cp -t`, `mv -t`) covering the
    /// script's directory in the same frame (or the unknown starting folder).
    FolderWrite,
    /// Cross-frame folder extraction/copy (one side absolute, the other
    /// relative); the proxy resolves both against the real `cwd` when known
    /// and fails closed when `cwd` is unknown (Wren #25423, Sieve #25425).
    FolderWriteCrossFrame,
}

/// Diagnostic details for an [`UnplacedRunCause::PriorWriter`] entry.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PriorWriterDetail {
    pub match_kind: PriorWriterMatch,
    /// Writer family (e.g. `"redirection"`, `"heredoc_redirection"`,
    /// `"herestring_redirection"`, `"append_redirection"`, `"sed"`, `"perl"`,
    /// `"cp"`, `"mv"`, `"install"`, `"tar"`, `"unzip"`, `"curl"`, `"wget"`,
    /// `"tee"`, `"dd"`, `"git"`).
    pub writer_kind: String,
    /// Normalized path of the matched writer (file path on `ExactPath`/
    /// `AbsRelSuffix`, or folder path on `FolderWriteCrossFrame` for `cwd`
    /// containment checks). `None` for basename or blanket folder matches.
    pub writer_path: Option<String>,
    /// Content-determined single-source writer (`cp SRC DST`, `mv SRC DST`,
    /// `cat SRC > DST`, or literal self-contained `sed <prog> SRC > DST`):
    /// on an `ExactPath` match, the normalized literal/resolved source path
    /// when `DST` had no other writer, `SRC` was not written earlier, and no
    /// basename or folder write also covers the script. `None` otherwise.
    pub writer_source: Option<String>,
}

/// One entry in a modified `PATH` value captured by the disk-free command
/// walker so the local proxy can verify interpreter resolution on disk
/// (Bug 3b).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum UnsafePathEntry {
    /// A literal directory spelling (may still be empty, relative, or contain
    /// `.`/`..`, all of which fail closed on proxy verification).
    Literal(String),
    /// An inherited `$PATH` / `${PATH}` reference to the process environment.
    InheritedPath,
    /// Any other unexpanded or command-substituted component (always fails closed).
    Dynamic(String),
}

/// Disk-free metadata attached to an [`UnplacedRunCause::UnsafePath`] entry on
/// an interpreter invocation so strictly local proxy verification can prove
/// identical system interpreter resolution without moving filesystem access
/// into `mw-core` (Bug 3b).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UnsafePathDetail {
    /// Bare program names resolved via `PATH` in this invocation (the invoked
    /// interpreter and any outer `PATH`-affected wrapper hops lacking `/`).
    pub programs: Vec<String>,
    /// Effective `PATH` entries in search order.
    pub entries: Vec<UnsafePathEntry>,
    /// Active directory (`cd`) tracked by the walker, if any.
    pub active_dir: Option<String>,
    /// Whether `PriorWriteTracker` saw any earlier write/extraction that may
    /// touch one of the `PATH` entries or create one of `programs`.
    pub prior_write_hits_entry: bool,
    /// Whether any non-`PATH` program-authority mutation (`PYTHONPATH`,
    /// `LD_PRELOAD`, `NODE_OPTIONS`, `alias`, `eval`, `source`, function def,
    /// unknown wrapper, etc.) also disabled placement.
    pub other_authority_tainted: bool,
    /// How the script is run (`ScriptRun::Interpreter` only for waiver).
    pub run: ScriptRun,
    /// Directory base for resolving a relative script path when admitted.
    pub base: CdBase,
}

/// A script run that the command facts refused to place for one of the four
/// [`UnplacedRunCause`] security reasons.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UnplacedRun {
    /// The script path as spelled in the command.
    pub path: String,
    /// Optional `cwd`-joined path when a literal `cd` was active.
    pub joined: Option<String>,
    pub cause: UnplacedRunCause,
    /// Diagnostic metadata for [`UnplacedRunCause::PriorWriter`] (never shown
    /// in judge reason text).
    pub prior_writer: Option<PriorWriterDetail>,
    /// Disk-free metadata for [`UnplacedRunCause::UnsafePath`] (never shown
    /// in judge reason text; verified strictly locally by `mw-proxy`).
    pub unsafe_path_proof: Option<UnsafePathDetail>,
}

/// Facts derived from the executions (filled from plan task T7.1).
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct DerivedFacts {
    /// Possible output paths already identified by the command walker for
    /// file transfers. For in-memory correlation only, never serialized.
    #[serde(skip)]
    pub download_targets: Vec<String>,
    pub script_files_executed: Vec<String>,
    /// The same scripts spelled as the command writes them, before any
    /// `cd` join (§0a step 9, D-10): a reader passes these and the judge's
    /// file guard resolves each from its execution's `CdBase`. Not
    /// serialized; additive to `script_files_executed`, which the heuristics
    /// keep matching on.
    #[serde(skip)]
    pub script_words_executed: Vec<String>,
    /// Of `script_words_executed`, the words some use of which runs the
    /// file, not only parses it (`bash -n F`, Quill #21032): a word every use
    /// of which only parses it is left out, whether or not a start could be
    /// placed for it (Quill #21214). Not serialized.
    #[serde(skip)]
    pub script_words_run: Vec<String>,
    /// Exact local executable files with a known directory context.
    pub local_executed_files: Vec<String>,
    /// How each of `local_executed_files` is run, one entry per distinct
    /// (file, way), in walk order (round 3, A: Wren #15333 row 12). The
    /// judge's reader parses a file as shell source only when it runs as
    /// one. Not serialized.
    #[serde(skip)]
    pub local_executed_runs: Vec<(String, ScriptRun)>,
    /// How each of `local_executed_files` starts, one entry per distinct
    /// start, in walk order (round 3, A: Wren #15333 rows 5 and 12, Vellum
    /// #15564): the reader takes a file's language from the interpreter word
    /// and joins its relative data names to the folder it starts in. Not
    /// serialized.
    #[serde(skip)]
    pub local_executed_starts: Vec<LocalStart>,
    /// Round 3, A (Vellum #15581): a relative file run after a `cd X` whose
    /// folder is only assumed (`cd X;`, a newline), with `path` as the
    /// command spells it and an `Assumed`/`AssumedAfterChanges` base with an
    /// absolute X. Never in `local_executed_files`: only the judge's file
    /// guard reads these, under W-02's checks. Not serialized.
    #[serde(skip)]
    pub local_assumed_starts: Vec<LocalStart>,
    /// Round 3 (Vellum #15745, Wren #15747): an absolute file run inside an
    /// `if`, a `while`, an `until`, a `for` or a `case` (in a condition, a
    /// branch or a body), where every other test of `local_executed_files`
    /// holds: it may run. Never in `local_executed_files`: only the judge's
    /// file guard reads these, labelled, under the fence change's checks.
    /// `base` is the walker's folder there (`Unknown` after a loop whose body
    /// moves). Not serialized.
    #[serde(skip)]
    pub local_may_run_starts: Vec<LocalStart>,
    /// Option A1 (Sieve #25319, Wren #25321, Vellum #25318): script runs the
    /// walker refused to prove safe to Allow because an earlier step writes or
    /// removes the file, a non-literal word precedes the operand, or an unsafe
    /// `PATH` entry precedes the system interpreter folder. Not serialized.
    #[serde(skip)]
    pub unplaced_runs: Vec<UnplacedRun>,
    pub files_read: Vec<String>,
    /// Files read as spelled in the command (excluding synthetic `cd`-joined
    /// absolute duplicates appended for heuristics), used by `JudgeContext` so
    /// `JudgeFileGuard` resolves relative reads once via `CdBase`. Not serialized.
    #[serde(skip)]
    pub files_read_spelled: Vec<String>,
    pub redirect_targets: Vec<RedirectTarget>,
    /// judge-glob-redirect-state (Vellum #24645, probes P1/P4): a write
    /// redirection whose target [`literal_target_path`](super::derived) refuses
    /// although its text is known: an unquoted glob (`> …/sessio?.json`, which
    /// bash expands when it matches one file) or a quoted name holding `$`,
    /// `` ` ``, `*`, `?`, `[`, `<`, `>` or `|` (a folder named `mw-[x]`). Never
    /// in `redirect_targets`, so `file_effects` and its other readers do not
    /// see it; only the protected-file and owner-mode checks read it. A target
    /// that expands (`$X`, a substitution, a brace list) is not here: it stays
    /// with the judge. Not serialized.
    #[serde(skip)]
    pub unlisted_write_targets: Vec<UnlistedWriteTarget>,
    pub network_programs: Vec<String>,
    /// Vellum #15061: a word the walker read holds an unquoted zsh glob
    /// qualifier group that may run code (`*(e:…:)` with any separator,
    /// `*(+fn)`). That code is not parsed into executions, so the heuristics
    /// send the call to the judge with an "unparsed zsh qualifier code" note.
    /// Not serialized.
    #[serde(skip)]
    pub unparsed_zsh_qualifier: bool,
    /// D1 (`judge-standing-grants.md`): true when the parsed command contains
    /// any compound command (`[[ ]]`, `(( ))`, subshell, brace group, `if`,
    /// loop, `case`, function definition, coprocess). Not serialized.
    #[serde(skip)]
    pub compound: bool,
    /// D2 (`judge-standing-grants.md`): true when the command carries any
    /// bare/prefix variable assignment or `NAME+=…`/`NAME[…]…` program word.
    /// Not serialized.
    #[serde(skip)]
    pub assigns: bool,
    /// D7 (`judge-standing-grants.md`): every write-kind redirection recorded
    /// before the literal target filter (`>`, `>|`, `>>`, `&>`, `&>>`, `<>`,
    /// and `>&` whose target isn't literal digits or `-`). Not serialized.
    #[serde(skip)]
    pub write_redirects: Vec<RawWriteRedirect>,
}

/// Everything the layer knows about one command text.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CommandFacts {
    pub dialect: Dialect,
    pub executions: Vec<Execution>,
    pub derived: DerivedFacts,
    pub completeness: Completeness,
    /// D-10 repair (2026-11-10, Ledger #14556, Wren #14646 and #14665): the
    /// operands of the command's `cd`s when every command the walker reads
    /// that can move the shell's folder is a `cd` with one literal absolute
    /// operand; empty when nothing can move the folder. `None` when anything
    /// else may move it, or the text was not analysed. It covers the
    /// commands the walker reads, not code a command builds at run time.
    /// A consumer that knows the starting folder uses it for one thing: a
    /// command whose `cd`s all name that folder is read exactly as the same
    /// command without those `cd`s. That pairing is the invariant, and it is
    /// pinned as a test. It does not say that nothing moves: an earlier part
    /// of the command can change what a `cd`'s operand names, just as it can
    /// change a file's name with no `cd` at all.
    #[serde(skip)]
    pub only_cd_targets: Option<Vec<String>>,
    /// Round 3 (Vellum #20359, for Wren #20357): the folder at each
    /// `DynamicProgram` gap in the root input, read before the gap loses it.
    /// Each entry is the program word's byte offset and the folder it would
    /// run in. Only the judge's grant for a program word like
    /// `T=tools; "$T/lint.sh"` reads it. Not serialized.
    #[serde(skip)]
    pub dynamic_program_bases: Vec<(usize, CdBase)>,
    /// After-0.2.0 item 1 (Sieve #25401, #25408): the script of each shell
    /// that reads its script from stdin, as the walker walks it: the shell's
    /// own heredoc body or literal here-string, or a literal producer stage's
    /// output (`cat <<'EOF' | bash`). The executions inside are recorded as
    /// for any script; this is the text itself, for a rule that reads a
    /// script's own syntax as a shell layer. Not serialized.
    #[serde(skip)]
    pub stdin_scripts: Vec<StdinScriptText>,
    /// Heredoc consumer-gate item, arm N (Vellum #26253, #26363): the source
    /// each interpreter reads as its program, as the walker walks it: its own
    /// heredoc or literal here-string, a literal producer stage's output
    /// (`cat <<'EOF' | python3`), or an inline operand (`-c`, `-e`, `-r`,
    /// `--eval`, `deno eval`). Only the `interpreter_process_control` row
    /// reads it. Not serialized.
    #[serde(skip)]
    pub interpreter_sources: Vec<InterpreterSourceText>,
    /// Deterministic measure of the analysis work spent.
    pub work_units: u64,
}

/// One entry of [`CommandFacts::interpreter_sources`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterpreterSourceText {
    /// The interpreter, normalized (lower-case basename).
    pub program: String,
    pub origin: InterpreterSourceOrigin,
    pub text: String,
    /// Where the source sits in the analysed input, when it is that input's
    /// own text (not a re-parsed string) and the calling shell expands
    /// nothing in it: a quoted heredoc's body, or a literal inline operand
    /// or here-string word (quotes included). `None` otherwise (an unquoted
    /// heredoc body, a piped producer, an attached `-cCODE` operand).
    pub span: Option<Span>,
}

/// Where an [`InterpreterSourceText`] came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterpreterSourceOrigin {
    /// The interpreter's own heredoc or literal here-string.
    Heredoc,
    /// A literal producer stage piped into the interpreter.
    Piped,
    /// An inline operand: `-c`, `-e`, `-E`, `-r`, `--eval`, `deno eval`, ….
    Inline,
}

/// One entry of [`CommandFacts::stdin_scripts`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StdinScriptText {
    pub text: String,
    /// The calling shell expands the text before the inner shell reads it (an
    /// unquoted heredoc body holding `$`, a backtick or a backslash), so it is
    /// not exactly the script that runs.
    pub expanded: bool,
}

impl CommandFacts {
    /// Option A1 (Vellum #25318, Sieve #25319, Wren #25321): script runs the
    /// command facts refused to place because the bytes on disk may not be the
    /// program that runs.
    pub fn unplaced_runs(&self) -> &[UnplacedRun] {
        &self.derived.unplaced_runs
    }
}

/// Serializes a shared text as a plain string (the `rc` serde feature is
/// not enabled).
fn serialize_shared_text<S: serde::Serializer>(
    text: &Arc<str>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(text)
}
