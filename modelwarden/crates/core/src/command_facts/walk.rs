//! Walker: turns a tolerant parse into executions and gaps
//! (shared-command-parser D5, D10; plan T3.2).
//!
//! Every simple command is resolved through the wrapper registry. Each
//! wrapper hop is a local execution; the payload decides what runs next:
//! another program in the same argv, a command string or script that is
//! re-parsed under the call's budget, a remote payload (reported, not
//! parsed) or nothing. Substitutions are walked wherever they appear.
//! Shell consumption of heredocs, here-strings and literal producer stages
//! is decided here, after wrapper resolution. Anything that could run a
//! program but cannot be resolved becomes a located gap; nothing is
//! guessed. The walker reads no files and no environment and executes
//! nothing.
//!
//! Output is sorted by position in the analysed text: an execution or gap
//! found in the root text sorts by its own offset; one found in a re-parsed
//! string or script sorts at the offset of the root word that carries that
//! text (inherited through deeper levels), after anything earlier in the
//! root. Ties keep discovery order, so the result is deterministic.

use std::sync::Arc;

use crate::command_ast::{RedirectionKind, Span};
use crate::command_facts::derived::{self, Collector};
use crate::command_facts::model::{
    CdBase, CompoundKind, DerivedFacts, ExecContext, Execution, Gap, GapKind,
    InterpreterSourceOrigin, InterpreterSourceText, LocalStart, PriorWriterDetail,
    PriorWriterMatch, ProgramName, ScriptRun, StdinScriptText, UnplacedRunCause, UnsafePathDetail,
    UnsafePathEntry, WrapperHop,
};
use crate::command_facts::syntax::{
    self, Budget, FactsCommand, FactsCompound, FactsExpansionKind, FactsList, FactsListOp,
    FactsPipeline, FactsRedirection, FactsSimple, FactsWord, parse_tolerant,
    parse_tolerant_with_options, valid_env_name,
};
use crate::command_facts::wrappers::{self, HopKind, Payload, Resolution, WordView};

/// Re-parsed texts (command strings, scripts) may nest at most this deep;
/// deeper texts become a `Budget` gap.
const MAX_NESTED_TEXTS: usize = syntax::MAX_DEPTH;

/// Executions, gaps and work for one analysed text.
pub(crate) struct Walked {
    pub executions: Vec<Execution>,
    pub gaps: Vec<Gap>,
    pub derived: DerivedFacts,
    /// See [`super::model::CommandFacts::only_cd_targets`].
    pub only_cd_targets: Option<Vec<String>>,
    /// See [`super::model::CommandFacts::dynamic_program_bases`].
    pub dynamic_program_bases: Vec<(usize, CdBase)>,
    /// See [`super::model::CommandFacts::stdin_scripts`].
    pub stdin_scripts: Vec<StdinScriptText>,
    /// See [`super::model::CommandFacts::interpreter_sources`].
    pub interpreter_sources: Vec<InterpreterSourceText>,
    pub work_units: u64,
}

/// Walks `text` as a POSIX shell script with its own budget.
pub(crate) fn walk(text: &str) -> Walked {
    let mut walker = Walker {
        budget: Budget::for_input(text.len()),
        executions: Vec::new(),
        gaps: Vec::new(),
        nesting: 0,
        derived: Collector::default(),
        cwd: None,
        local_cwd: Some(String::new()),
        assumed_cwd: None,
        dir_stack: Vec::new(),
        wrapper_cd_base: None,
        inert_so_far: true,
        content_safe_so_far: true,
        first_content_writer: None,
        writer_before_command: None,
        removals: RemovalTracker::default(),
        prior_writes: PriorWriteTracker::default(),
        inert_at_last_cd: false,
        cd_gated: 0,
        flat_bodies: Vec::new(),
        foreign_folder: 0,
        foreign_root: 0,
        folder_may_move: false,
        moved_otherwise: false,
        cd_redefined: false,
        literal_cd_targets: Vec::new(),
        local_files_allowed: true,
        unsafe_path_entry: None,
        unsafe_path_entries: None,
        other_authority_tainted: false,
        path_resolved_programs: None,
        path_vars: Some(TrackedVars::default()),
        leading_assignments: true,
        track_vars_scope: (1, 1),
        shell_c_local_vars: false,
        list_depth: 0,
        background_lists: 0,
        continuations: 0,
        home_unknown: false,
        defined_functions: std::collections::HashSet::new(),
        prescan_depth: 0,
        alias_names: std::collections::HashSet::new(),
        lookup_changed: false,
        function_body_starts: Vec::new(),
        dynamic_program_bases: Vec::new(),
        stdin_scripts: Vec::new(),
        interpreter_sources: Vec::new(),
    };
    walker.walk_text(text, &[ExecContext::TopLevel], None);
    let only_cd_targets =
        (!walker.moved_otherwise).then(|| std::mem::take(&mut walker.literal_cd_targets));
    let mut executions = walker.executions;
    // D-10: a function body runs wherever it is called. When nothing in the
    // whole command can move the folder, that is the starting one.
    if !walker.folder_may_move {
        for (_, execution) in &mut executions {
            if execution.context.contains(&ExecContext::FunctionBody)
                && !execution.context.iter().any(|entry| {
                    matches!(
                        entry,
                        ExecContext::Remote(_) | ExecContext::ArgumentCommand(_)
                    )
                })
            {
                execution.cd_base = CdBase::Start;
            }
        }
    }
    // Round 3 (Vellum #20352): a file a function body runs may run where the
    // function is called. By the same rule, that is the starting folder when
    // nothing in the command can move it. Otherwise only an absolute file is
    // kept (its folder does not matter).
    for mut start in std::mem::take(&mut walker.function_body_starts) {
        if !walker.folder_may_move {
            start.base = CdBase::Start;
        } else if !start.path.starts_with('/') {
            continue;
        }
        walker.derived.local_may_run_start(start);
    }
    executions.sort_by_key(|(key, _)| *key);
    let mut gaps = walker.gaps;
    gaps.sort_by_key(|(key, start, _)| (*key, *start));
    let mut gaps: Vec<Gap> = gaps.into_iter().map(|(_, _, gap)| gap).collect();
    gaps.dedup();
    let mut derived = walker.derived.finish();
    derived.download_targets = walker
        .prior_writes
        .files
        .into_iter()
        .filter_map(|(path, writer)| matches!(writer.as_str(), "curl" | "wget").then_some(path))
        .collect();
    Walked {
        executions: executions
            .into_iter()
            .map(|(_, execution)| execution)
            .collect(),
        gaps,
        derived,
        only_cd_targets,
        dynamic_program_bases: walker.dynamic_program_bases,
        stdin_scripts: walker.stdin_scripts,
        interpreter_sources: walker.interpreter_sources,
        work_units: walker.budget.work_units(),
    }
}

struct Walker {
    budget: Budget,
    /// Executions with their sort key (see the module documentation).
    executions: Vec<(usize, Execution)>,
    /// Gaps with their sort key and their start in their own text.
    gaps: Vec<(usize, usize, Gap)>,
    nesting: usize,
    /// Derived facts (T7.1).
    derived: Collector,
    /// The literal directory a `cd` earlier in the current sequential list
    /// moved to. It never leaks out of a re-parsed text, a compound or a
    /// pipeline stage.
    cwd: Option<String>,
    /// Separate from legacy hints: None means directory provenance was lost.
    local_cwd: Option<String>,
    /// D-10: while `local_cwd` is None, the literal folder of a `cd X` the
    /// current command follows after `;`, a newline, `||` or `&` (or after
    /// the list a proved `cd X &&` gated). It runs there only if that `cd`
    /// succeeded, so a consumer uses it only through W-02's checks.
    assumed_cwd: Option<String>,
    /// Directory stack tracked solely for `files_read` resolution across
    /// `pushd`/`popd` without weakening `cd_base()` proofs.
    dir_stack: Vec<Option<String>>,
    /// Explicit absolute directory from an enclosing folder-changing wrapper
    /// (`env -C`, `sudo -D`, `nsenter -w/--root`, `systemd-run
    /// --working-directory`, `chroot`, `bwrap --chdir`) used solely for
    /// `files_read` resolution without weakening `cd_base()` proofs.
    wrapper_cd_base: Option<String>,
    /// D-10: every part walked so far is inert (no write redirection, only
    /// [`inert_program`]s), so none could have removed, renamed or created
    /// a file. Never restored: once false, it stays false.
    inert_so_far: bool,
    /// judge-cd-after-and-placement (Wren #24177, r3 #24207): every part
    /// walked so far is an inert probe or a content-free writer (`mkdir`,
    /// `rmdir`, `rm`: they create empty folders or remove, never write a
    /// file's content or a link), with no write redirection. So none could
    /// have put other text, or a link, on a later script's path. A literal
    /// `cd` after `&&` proves its folder only while this holds. Never
    /// restored: once false, it stays false.
    content_safe_so_far: bool,
    /// Stale-content label (Wren #24194, Vellum #24226, Sieve #24462): the
    /// sanitized name of the first non-content-safe command or output
    /// redirection walked so far (`Some` whenever `content_safe_so_far` is
    /// false). Never contains raw untrusted command text.
    first_content_writer: Option<String>,
    /// `first_content_writer` captured at entry to the current top-level
    /// command's `emit()`, before its own wrapper hops or program word run,
    /// so a script does not label itself as a prior writer.
    writer_before_command: Option<String>,
    /// Wren #24215 / #24330 note 1 + Sieve #24497 (1) + Vellum #24491: tracks
    /// prior `rm`/`rmdir`/`unlink` operands so a bare POSIX shell script name
    /// (`!contains('/')`) stays unplaced only when a prior removal could name
    /// or recursively remove it (same basename, glob, non-literal word,
    /// argument-command removal, or recursive removal of its folder/ancestor).
    removals: RemovalTracker,
    /// Option A1 (Wren #25321 item 1): position-aware tracker of files and
    /// extraction folders written earlier in the command (`>`, `tee`, `cp`,
    /// `mv`, `curl -o`, `wget -O`, `tar -x`, `unzip`, `sed -i`, `perl -i`,
    /// `git checkout -- <file>`, `git restore <file>`).
    prior_writes: PriorWriteTracker,
    /// Round 2 (Vellum #15034): `inert_so_far` as it stood right after the
    /// last literal `cd` the walker read, and cleared since by any part that
    /// is not inert and may run in this shell (a builtin, a keyword or a
    /// program word that is not literal: `jobs -x cd`, `command cd`, `exec`,
    /// zsh's `chdir`...). True means no part before that `cd` could change
    /// whether it succeeds, and every changing part since runs as its own
    /// process, which can't move this shell. Since `inert_so_far` never
    /// comes back, a later `cd` can't set it again once a change came
    /// first. [`CdBase::AssumedAfterChanges`] needs it. Set only for a
    /// `cd` that surely runs when the command gets there (review of round 2
    /// item 1: not one an `&&`/`||` gates, not one inside an `if`, `case`,
    /// loop or coprocess body, not one with its own redirection or prefix
    /// assignment, which can make the shell skip it).
    inert_at_last_cd: bool,
    /// Review of round 2 item 1 (F1, F1b): how many enclosing parts run only
    /// under a condition (an item after `&&`/`||`, an `if`, `case`, loop or
    /// coprocess body). A `cd` under one may not run, so it never keeps an
    /// assumed folder across changes.
    cd_gated: u32,
    /// The hop fix, review 2 (finding 1): the open `repeat N do …` bodies the
    /// parser reads as plain words, each with its first execution, its first
    /// file that may run and the folder state before it, so the stray `done`
    /// closing it does what D-10 does for a parsed loop.
    flat_bodies: Vec<(usize, usize, Option<String>, Option<String>)>,
    /// Vellum #15050: how many enclosing wrapper hops start their child in
    /// another folder or root (`env -C`, `sudo -D`/`-i`, `su -`, `chroot`,
    /// ...). Under one, an execution's folder is unknown and no executed
    /// file is recorded, for the starting folder too.
    foreign_folder: u32,
    /// Quill #24654: how many of those hops may also change the child's root
    /// or mount view (`chroot`, `nsenter`, `sudo -R`, `unshare -R`/`-m`, a
    /// systemd root). Under one, an absolute path may name another file.
    foreign_root: u32,
    /// D-10: something in the command may move the folder (`cd`, `pushd`,
    /// `popd`, `builtin`, `source`, `eval`, a role mutator), anywhere,
    /// function bodies included.
    folder_may_move: bool,
    /// D-10 repair (2026-11-10): something other than a `cd` with one
    /// literal absolute operand may move the folder. A subset of what sets
    /// `folder_may_move`; never cleared.
    moved_otherwise: bool,
    /// Wren #14629 (1), (2): something may have changed what `cd` does
    /// (`set -r`, `functions[cd]=…`, `BASH_ALIASES[cd]=…`), so no later
    /// literal `cd X &&` proves its folder. Never cleared.
    cd_redefined: bool,
    /// D-10 repair: the operands of the `cd`s with one literal absolute
    /// operand, in walk order.
    literal_cd_targets: Vec<String>,
    local_files_allowed: bool,
    /// Option A1 (Wren #25321 item 4): when an `env PATH=…` or shell `PATH=`
    /// assignment placed an untrusted/workspace/relative entry before the first
    /// safe system interpreter folder, holds that offending entry.
    unsafe_path_entry: Option<String>,
    /// Bug 3b: parsed effective `PATH` entries corresponding to
    /// `unsafe_path_entry` so `mw-proxy` can verify interpreter resolution on
    /// disk in strictly local mode while keeping `mw-core` disk-free.
    unsafe_path_entries: Option<Vec<UnsafePathEntry>>,
    /// Bug 3b: true whenever a non-`PATH` program-authority mutation
    /// (`PYTHONPATH`, `LD_PRELOAD`, `NODE_OPTIONS`, `alias`, `eval`, `source`,
    /// function definition, unknown wrapper, etc.) disabled `local_files_allowed`.
    other_authority_tainted: bool,
    /// Bug 3b: during `emit`, bare program names resolved via the modified
    /// `PATH` (empty when the invoked interpreter and all `PATH`-affected outer
    /// hops already carry `/`).
    path_resolved_programs: Option<Vec<String>>,
    /// F5 + R2-1: literal absolute paths, literal path arrays (`A=(...)`),
    /// home-relative paths/arrays (`V2-H2`/`V2-H3`), short suffix fragments
    /// (`Y09b`), and non-negative integer indices (`i=0`) assigned by leading
    /// plain assignments of the active tracked scope (`(1, 1)` top-level, or
    /// scoped inside subshell/brace/`eval`/`ShellCString`). None once anything
    /// could have changed a variable: provenance is lost, nothing resolves.
    path_vars: Option<TrackedVars>,
    /// Whether the active tracked scope is still in its leading assignments.
    leading_assignments: bool,
    /// `(nesting, list_depth)` scope where [`Self::track_path_vars`] records
    /// leading plain assignments (default `(1, 1)` for outermost list; scoped
    /// inside `Subshell`, `Brace`, `eval`, and fresh-var `ShellCString`).
    track_vars_scope: (usize, usize),
    /// True when `path_vars` holds fresh assignments declared *inside* the
    /// current `ShellCString` (`bash -c '...'`), never inherited unexported
    /// parent variables (`V4-H5` / `Y09a`).
    shell_c_local_vars: bool,
    /// Depth of nested lists within the current text (1 = the outermost).
    list_depth: usize,
    /// How many of the and-or lists being walked end with `&`: each runs in
    /// a child shell, so an exit trap set there runs when that child ends,
    /// before what follows it (measured: bash 5.3, bash 3.2, dash, zsh).
    background_lists: u32,
    /// Depth of `find -exec` and `env -S` continuations being emitted.
    continuations: usize,
    /// Round 3 (C1): a command walked so far may have set `HOME` (an
    /// assignment, a builtin naming it, `eval`/`source`), so a `~/` word no
    /// longer names the user's home folder.
    home_unknown: bool,
    /// Atlas #16318, fix F: the names the walked texts define as functions,
    /// at any depth, each text's before it is walked (the root's before
    /// anything). A program word with one of them runs that function in
    /// this shell, and the walker reads no call.
    defined_functions: std::collections::HashSet<String>,
    /// Fix F, review 4: how deep the name pre-scan is in nested texts.
    prescan_depth: usize,
    /// Fix F, review 6: the names in `defined_functions` an `alias` gave;
    /// their value is never walked.
    alias_names: std::collections::HashSet<String>,
    /// Content-determined writers: an earlier command in the walk may have
    /// changed what a plain program name runs (`hash`, `enable`, `zmodload`,
    /// `autoload`, a non-literal `alias`, or a dynamic program word). A later
    /// `cp`/`mv`/`cat`/`sed` then records no `writer_source`.
    lookup_changed: bool,
    /// Round 3 (Vellum #20352): the files function bodies run, each as the
    /// body spells it. Kept apart until the walk shows whether anything can
    /// move the folder, then added to the may-run starts.
    function_body_starts: Vec<LocalStart>,
    /// See [`super::model::CommandFacts::dynamic_program_bases`].
    dynamic_program_bases: Vec<(usize, CdBase)>,
    /// See [`super::model::CommandFacts::stdin_scripts`].
    stdin_scripts: Vec<StdinScriptText>,
    /// See [`super::model::CommandFacts::interpreter_sources`].
    interpreter_sources: Vec<InterpreterSourceText>,
}

#[derive(Clone, Default)]
struct TrackedVars {
    paths: std::collections::HashMap<String, String>,
    arrays: std::collections::HashMap<String, Vec<Option<String>>>,
    ints: std::collections::HashMap<String, usize>,
    home_paths: std::collections::HashMap<String, String>,
    home_arrays: std::collections::HashMap<String, Vec<Option<String>>>,
    fragments: std::collections::HashMap<String, String>,
}

impl TrackedVars {
    fn insert_path(&mut self, name: String, value: String) {
        self.arrays.remove(&name);
        self.ints.remove(&name);
        self.home_paths.remove(&name);
        self.home_arrays.remove(&name);
        self.fragments.remove(&name);
        self.paths.insert(name, value);
    }

    fn insert_array(&mut self, name: String, values: Vec<Option<String>>) {
        self.paths.remove(&name);
        self.ints.remove(&name);
        self.home_paths.remove(&name);
        self.home_arrays.remove(&name);
        self.fragments.remove(&name);
        self.arrays.insert(name, values);
    }

    fn insert_int(&mut self, name: String, value: usize) {
        self.paths.remove(&name);
        self.arrays.remove(&name);
        self.home_paths.remove(&name);
        self.home_arrays.remove(&name);
        self.fragments.remove(&name);
        self.ints.insert(name, value);
    }

    fn insert_home_path(&mut self, name: String, value: String) {
        self.paths.remove(&name);
        self.arrays.remove(&name);
        self.ints.remove(&name);
        self.home_arrays.remove(&name);
        self.fragments.remove(&name);
        self.home_paths.insert(name, value);
    }

    fn insert_home_array(&mut self, name: String, values: Vec<Option<String>>) {
        self.paths.remove(&name);
        self.arrays.remove(&name);
        self.ints.remove(&name);
        self.home_paths.remove(&name);
        self.fragments.remove(&name);
        self.home_arrays.insert(name, values);
    }

    fn insert_fragment(&mut self, name: String, value: String) {
        self.paths.remove(&name);
        self.arrays.remove(&name);
        self.ints.remove(&name);
        self.home_paths.remove(&name);
        self.home_arrays.remove(&name);
        self.fragments.insert(name, value);
    }

    fn remove(&mut self, name: &str) {
        self.paths.remove(name);
        self.arrays.remove(name);
        self.ints.remove(name);
        self.home_paths.remove(name);
        self.home_arrays.remove(name);
        self.fragments.remove(name);
    }
}

/// The text a parse came from. Spans are relative to it.
#[derive(Clone, Copy)]
struct Source<'a> {
    text: &'a str,
    /// The same text, shared by the gaps found in it.
    shared: &'a Arc<str>,
    /// The text is the analysed input itself (not a re-parsed string).
    root: bool,
    /// For a re-parsed text: the root offset of the word that carries it.
    anchor: usize,
}

impl Source<'_> {
    /// Sort key of something found at `at` in this text.
    fn key(&self, at: usize) -> usize {
        if self.root { at } else { self.anchor }
    }

    fn slice(&self, span: Span) -> &str {
        let end = span.end.min(self.text.len());
        let start = span.start.min(end);
        self.text.get(start..end).unwrap_or_default()
    }
}

/// A wrapper hop already passed on the way to a program.
#[derive(Clone)]
struct Via {
    wrapper: String,
    span: Span,
    root: bool,
}

/// What feeds a shell's stdin script when the stage itself does not.
enum Producer<'a> {
    /// The previous pipeline stage.
    Stage(&'a FactsCommand),
    /// No previous stage: the tool's own stdin.
    Unknown,
}

impl Walker {
    /// Walks a text: the root input (`anchor` = `None`), or a re-parsed
    /// string or script carried by the root word at `anchor`.
    fn walk_text(&mut self, text: &str, context: &[ExecContext], anchor: Option<usize>) {
        self.walk_text_in(text, context, anchor, false, true);
    }

    /// Walks a text, preserving the enclosing shell's tracked variables for
    /// `eval` payloads (R2-5) while forgetting any variable the `eval` body
    /// itself may overwrite.
    fn walk_text_in(
        &mut self,
        text: &str,
        context: &[ExecContext],
        anchor: Option<usize>,
        is_eval: bool,
        allow_arith_command: bool,
    ) {
        let shared: Arc<str> = Arc::from(text);
        let source = Source {
            text,
            shared: &shared,
            root: anchor.is_none(),
            anchor: anchor.unwrap_or(0),
        };
        if self.nesting >= MAX_NESTED_TEXTS {
            self.gap(
                source,
                Span {
                    start: 0,
                    end: text.len(),
                },
                GapKind::Budget,
            );
            return;
        }
        let parse = parse_tolerant_with_options(text, &mut self.budget, allow_arith_command);
        for gap in &parse.gaps {
            self.gap(source, gap.span, gap.kind);
        }
        // Fix F: before the walk, so a call ahead of its definition in the
        // text (a loop's next round) is seen too.
        self.note_function_names(&parse.list);
        self.nesting += 1;
        let cwd = self.cwd.clone();
        let local_cwd = self.local_cwd.clone();
        let assumed_cwd = self.assumed_cwd.clone();
        // Landing-2 review L5: the flag goes with the folder it describes.
        let inert_at_last_cd = self.inert_at_last_cd;
        let local_files_allowed = self.local_files_allowed;
        let unsafe_path_entry = self.unsafe_path_entry.clone();
        let unsafe_path_entries = self.unsafe_path_entries.clone();
        let other_authority_tainted = self.other_authority_tainted;
        let saved_track_scope = self.track_vars_scope;
        let saved_leading = self.leading_assignments;
        let saved_shell_c_local_vars = self.shell_c_local_vars;
        let is_local_shell_c = !is_eval
            && matches!(context.last(), Some(ExecContext::ShellCString))
            && home_of_read_shell(context);
        let saved_outer_vars = if is_local_shell_c {
            // V4-H5: a `bash -c '...'` / `sh -c '...'` payload starts with a
            // FRESH empty variable table (never inheriting unexported parent
            // shell variables) and tracks its own leading assignments locally.
            let prev = self.path_vars.replace(TrackedVars::default());
            self.track_vars_scope = (self.nesting, self.list_depth + 1);
            self.leading_assignments = true;
            self.shell_c_local_vars = true;
            Some(prev)
        } else if is_eval {
            let parent_vars = self.forget_for_subshell_body(std::slice::from_ref(&parse.list));
            if self.path_vars.is_some() {
                self.track_vars_scope = (self.nesting, self.list_depth + 1);
                self.leading_assignments = true;
            }
            parent_vars
        } else {
            None
        };
        self.walk_list(&parse.list, source, context);
        if let Some(vars) = saved_outer_vars {
            self.path_vars = vars;
        }
        self.track_vars_scope = saved_track_scope;
        self.leading_assignments = saved_leading;
        self.shell_c_local_vars = saved_shell_c_local_vars;
        self.cwd = cwd;
        self.local_cwd = local_cwd;
        self.assumed_cwd = assumed_cwd;
        self.inert_at_last_cd = inert_at_last_cd;
        self.local_files_allowed = local_files_allowed;
        self.unsafe_path_entry = unsafe_path_entry;
        self.unsafe_path_entries = unsafe_path_entries;
        self.other_authority_tainted = other_authority_tainted;
        self.nesting -= 1;
    }

    fn walk_list(&mut self, list: &FactsList, source: Source, context: &[ExecContext]) {
        self.list_depth += 1;
        self.walk_list_inner(list, source, context);
        self.list_depth -= 1;
    }

    fn walk_list_inner(&mut self, list: &FactsList, source: Source, context: &[ExecContext]) {
        let mut conditional_cwd = false;
        let mut errexit_active = false;
        // D-10: an assumed folder is sound only when the one other folder
        // the command can be in is the starting one (W-02 compares with it).
        // Whether the proved folder in force was entered from there.
        let mut proved_from_start = false;
        // D-10 (Coordinator #13125): the state the current and-or list
        // started in. A list ended by `&` runs in a child; the parent keeps it
        // (landing-2 review L5: with the flag that describes its folder).
        let mut list_start = (
            self.local_cwd.clone(),
            self.assumed_cwd.clone(),
            conditional_cwd,
            proved_from_start,
            self.inert_at_last_cd,
        );
        // D-10 (Coordinator #13125): in the failure arm of `cd X || …` (it
        // runs only when that `cd` failed): the state once the arm ends,
        // and the state the arm started in.
        type CwdState = (Option<String>, Option<String>);
        let mut after_arm: Option<(CwdState, CwdState)> = None;
        // A conditional assignment is known inside its successful chain.
        // Once paths rejoin, only the affected names lose their provenance.
        let mut conditional_names: Vec<&str> = Vec::new();
        let mut until = usize::MAX;
        for (index, (pipeline, reach)) in super::syntax::assignment_reach(list).enumerate() {
            if (self.nesting, self.list_depth) == self.track_vars_scope {
                if pipeline.span.start >= until {
                    if let Some(vars) = self.path_vars.as_mut() {
                        for name in conditional_names.drain(..) {
                            vars.remove(name);
                        }
                    }
                    until = usize::MAX;
                }
                if let Some(end) = reach.filter(|end| *end != usize::MAX)
                    && let [FactsCommand::Simple(simple)] = pipeline.commands.as_slice()
                {
                    until = end;
                    conditional_names.extend(simple.assignments.iter().map(|a| a.name.as_str()));
                    if simple
                        .program
                        .as_ref()
                        .is_some_and(|p| literal(p) && p.value == "export")
                    {
                        conditional_names.extend(simple.args.iter().filter_map(|arg| {
                            let (name, _) = arg.raw.split_once('=')?;
                            Some(name.trim_start_matches(['"', '\'']))
                        }));
                    }
                }
            }
            // R2-5: keep `path_vars` alive while walking a plain `eval` so its
            // payload resolves enclosing variables, then run `track_path_vars`
            // immediately after so subsequent pipelines lose provenance.
            let defer_eval_vars = self.path_vars.is_some() && is_eval_pipeline(pipeline);
            if !defer_eval_vars {
                self.track_path_vars(pipeline, reach.is_some());
            }
            let op_before = index.checked_sub(1).and_then(|at| list.operators.get(at));
            if op_before != Some(&FactsListOp::Or)
                && let Some((exit, entry)) = after_arm.take()
            {
                // The `cd` succeeded, or the arm ran where it failed: the
                // assumed folder, unless the arm itself moved.
                (self.local_cwd, self.assumed_cwd) =
                    if (self.local_cwd.clone(), self.assumed_cwd.clone()) == entry {
                        exit
                    } else {
                        (None, None)
                    };
            }
            if index > 0 && conditional_cwd && op_before != Some(&FactsListOp::And) {
                // D-10: what follows runs in the proved folder only if its
                // `cd` succeeded, else where that `cd` ran.
                if let Some(dir) = self.local_cwd.take() {
                    self.assumed_cwd = proved_from_start.then_some(dir);
                }
                conditional_cwd = false;
            }
            if index == 0
                || matches!(
                    op_before,
                    Some(FactsListOp::Sequence | FactsListOp::Background)
                )
            {
                list_start = (
                    self.local_cwd.clone(),
                    self.assumed_cwd.clone(),
                    conditional_cwd,
                    proved_from_start,
                    self.inert_at_last_cd,
                );
            }
            let before = self.local_cwd.clone();
            let assumed_before = self.assumed_cwd.clone();
            // Review of round 2 item 1 (F1): an item after `&&` or `||` runs
            // only if the part before it succeeded (or failed).
            let gated = matches!(op_before, Some(FactsListOp::And | FactsListOp::Or));
            self.cd_gated += u32::from(gated);
            // The and-or list holding this pipeline ends at the first `;`,
            // newline or `&` after it; `&` runs all of it in a child shell.
            let backgrounded = list
                .operators
                .get(index..)
                .unwrap_or_default()
                .iter()
                .chain(list.trailing_operator.as_ref())
                .find(|op| matches!(op, FactsListOp::Sequence | FactsListOp::Background))
                == Some(&FactsListOp::Background);
            self.background_lists += u32::from(backgrounded);
            self.walk_pipeline(pipeline, source, context);
            self.background_lists -= u32::from(backgrounded);
            self.cd_gated -= u32::from(gated);
            if defer_eval_vars {
                self.track_path_vars(pipeline, reach.is_some());
            }
            // Track top-level unconditional `set -e` / `set -o errexit` so
            // `set -euo pipefail; ...; cd "$t"; cmd` proves the folder when
            // `cd` runs in an errexit-enforced position (not negated, not
            // left of `&&`/`||`, not backgrounded, not in a gated condition).
            let unconditional_top = (self.nesting, self.list_depth) == (1, 1)
                && self.cd_gated == 0
                && !gated
                && !backgrounded
                && !pipeline.negated
                && pipeline.commands.len() == 1
                && matches!(
                    list.operators.get(index),
                    Some(FactsListOp::Sequence) | None
                );
            if unconditional_top {
                if let [FactsCommand::Simple(simple)] = pipeline.commands.as_slice() {
                    update_walker_errexit(simple, &mut errexit_active);
                } else {
                    errexit_active = false;
                }
            } else if matches!(pipeline.commands.as_slice(), [FactsCommand::Compound(_)]) {
                errexit_active = false;
            } else if !backgrounded
                && let [FactsCommand::Simple(simple)] = pipeline.commands.as_slice()
            {
                // A gated 'set +e' can disable errexit. A gated 'set -e'
                // cannot prove it was enabled on the other branch.
                let mut after = errexit_active;
                update_walker_errexit(simple, &mut after);
                errexit_active &= after;
            }
            // Only an unconditional literal/resolved cd whose success gates the
            // next command (`&&`, or top-level `set -e` before `;`/newline)
            // proves a new cwd. Sequential/conditional failures do not.
            if let [FactsCommand::Simple(simple)] = pipeline.commands.as_slice()
                && simple
                    .program
                    .as_ref()
                    .is_some_and(|word| literal(word) && word.value == "cd")
                && !pipeline.negated
                && !self.cd_redefined
                && let Some(directory) = cd_operand_word(&simple.args)
                && let Some(dir_value) = if literal(directory) {
                    Some(directory.value.clone())
                } else if this_shells_variables(context) {
                    self.resolved_operand(directory)
                } else {
                    None
                }
                && derived::literal_path(&dir_value)
                && unambiguous_cd_path(&dir_value)
                && (dir_value.starts_with('/')
                    || matches!(dir_value.as_str(), "." | "..")
                    || dir_value.starts_with("./")
                    || dir_value.starts_with("../"))
            {
                let proved_by_and = list.operators.get(index) == Some(&FactsListOp::And)
                    && (index == 0
                        || matches!(
                            list.operators.get(index - 1),
                            Some(FactsListOp::Sequence | FactsListOp::Background)
                        )
                        || (list.operators.get(index - 1) == Some(&FactsListOp::And)
                            && (before.as_deref() == Some("") || dir_value.starts_with('/'))
                            && self.content_safe_so_far));
                let proved_by_errexit = errexit_active
                    && unconditional_top
                    && dir_value.starts_with('/')
                    && !self.cd_redefined;
                if proved_by_and || proved_by_errexit {
                    self.local_cwd = if dir_value.starts_with('/') {
                        Some(dir_value)
                    } else {
                        before.clone().map(|base| {
                            derived::in_directory(
                                (!base.is_empty()).then_some(base.as_str()),
                                &dir_value,
                            )
                        })
                    };
                    conditional_cwd = !proved_by_errexit;
                }
            }
            // D-10: a literal `cd X` from the starting folder that proved
            // nothing gives an assumed folder (W-02's checks).
            if let Some(directory) = literal_cd_operand(pipeline) {
                let from_start = before.as_deref() == Some("");
                // Review of round 2 item 1 (F1, F1b, F2): only a `cd` that
                // surely runs keeps the folder across later changes.
                self.inert_at_last_cd =
                    self.inert_so_far && !gated && self.cd_gated == 0 && bare_command(pipeline);
                if self.local_cwd.is_some() {
                    self.assumed_cwd = None;
                    proved_from_start = from_start;
                } else {
                    self.assumed_cwd = from_start.then(|| directory.to_string());
                }
                if list.operators.get(index) == Some(&FactsListOp::Or) {
                    // The arm runs where the `cd` failed: where it ran, when
                    // that is where its and-or list started.
                    let exit = (None, self.assumed_cwd.take());
                    let entry = if (before.clone(), assumed_before.clone())
                        == (list_start.0.clone(), list_start.1.clone())
                    {
                        (before.clone(), assumed_before.clone())
                    } else {
                        (None, None)
                    };
                    (self.local_cwd, self.assumed_cwd) = entry.clone();
                    after_arm = Some((exit, entry));
                }
            }
            if list.operators.get(index) == Some(&FactsListOp::Background) {
                // The and-or list ran in a child shell.
                (
                    self.local_cwd,
                    self.assumed_cwd,
                    conditional_cwd,
                    proved_from_start,
                    self.inert_at_last_cd,
                ) = list_start.clone();
                after_arm = None;
            }
        }
        if conditional_cwd || after_arm.is_some() {
            self.local_cwd = None;
            self.assumed_cwd = None;
        }
    }

    fn walk_pipeline(&mut self, pipeline: &FactsPipeline, source: Source, context: &[ExecContext]) {
        let staged = pipeline.commands.len() > 1;
        let context = with(context, staged.then_some(ExecContext::PipelineStage));
        // One shared copy of the pipeline text for all its executions.
        let scope: Arc<str> = Arc::from(source.slice(pipeline.span));
        // A producer stage whose heredoc a shell stage reads as its script
        // has that body walked once, as the script.
        let consumed: Vec<bool> = pipeline
            .commands
            .iter()
            .enumerate()
            .map(|(index, command)| {
                outputs_its_heredoc(command)
                    && pipeline
                        .commands
                        .get(index + 1)
                        .is_some_and(reads_stdin_script)
            })
            .collect();
        for (index, command) in pipeline.commands.iter().enumerate() {
            let producer = match index {
                0 => Producer::Unknown,
                _ => Producer::Stage(&pipeline.commands[index - 1]),
            };
            // Each stage of a multi-stage pipeline runs in its own subshell.
            let cwd = staged.then(|| self.cwd.clone());
            let local_cwd = staged.then(|| self.local_cwd.clone());
            let assumed_cwd = staged.then(|| self.assumed_cwd.clone());
            let inert_at_last_cd = staged.then_some(self.inert_at_last_cd);
            let local_files_allowed = self.local_files_allowed;
            let unsafe_path_entry = self.unsafe_path_entry.clone();
            let unsafe_path_entries = self.unsafe_path_entries.clone();
            let other_authority_tainted = self.other_authority_tainted;
            self.walk_command(command, producer, consumed[index], source, &context, &scope);
            // Wren #14629 (4): zsh runs a pipeline's last stage in this shell
            // (`true | cd /y` moves it), bash in a subshell. A last stage
            // that moves this shell's folder leaves it unknown either way.
            // Every such mover clears the known folder; a `cd` inside a
            // subshell or child shell there (`… | (cd /d && tar xf -)`)
            // restores it and moves nothing (delta review D1, measured).
            // Not `moved_otherwise`: review F4's argument rule sets it for
            // `grep cd` too, and that must not change a folder answer.
            let last_stage_moves = staged
                && index + 1 == pipeline.commands.len()
                && (local_cwd
                    .as_ref()
                    .is_some_and(|saved| *saved != self.local_cwd)
                    || assumed_cwd
                        .as_ref()
                        .is_some_and(|saved| *saved != self.assumed_cwd));
            if let Some(cwd) = cwd {
                self.cwd = cwd;
            }
            if let Some(local_cwd) = local_cwd {
                self.local_cwd = local_cwd;
                self.local_files_allowed = local_files_allowed;
                self.unsafe_path_entry = unsafe_path_entry;
                self.unsafe_path_entries = unsafe_path_entries;
                self.other_authority_tainted = other_authority_tainted;
            }
            if let Some(assumed_cwd) = assumed_cwd {
                self.assumed_cwd = assumed_cwd;
            }
            if let Some(inert_at_last_cd) = inert_at_last_cd {
                self.inert_at_last_cd = inert_at_last_cd;
            }
            if last_stage_moves {
                self.local_cwd = None;
                self.assumed_cwd = None;
                self.folder_may_move = true;
            }
        }
    }

    fn walk_command(
        &mut self,
        command: &FactsCommand,
        producer: Producer,
        heredoc_consumed: bool,
        source: Source,
        context: &[ExecContext],
        scope: &Arc<str>,
    ) {
        match command {
            FactsCommand::Compound(compound) => {
                self.derived.note_compound();
                if !compound.assignments.is_empty() {
                    self.derived.note_assigns();
                }
                let inner = with(
                    context,
                    Some(match compound.shape {
                        CompoundKind::FunctionDef => ExecContext::FunctionBody,
                        shape => ExecContext::CompoundBody(shape),
                    }),
                );
                for assignment in &compound.assignments {
                    self.walk_word_in(&assignment.value, source, context, assignment.array);
                    if changes_program_authority(&assignment.name) {
                        self.local_files_allowed = false;
                        if assignment.name == "PATH" {
                            self.record_path_word(&assignment.value);
                        } else {
                            self.other_authority_tainted = true;
                        }
                    }
                    if changes_shell_commands(&assignment.name) {
                        self.redefine_cd();
                    }
                }
                for (position, word) in compound.words.iter().enumerate() {
                    // Arithmetic text: an arithmetic command's word, and an
                    // arithmetic `for ((…))`'s first (a word loop's name there
                    // never holds a group).
                    let arithmetic = compound.shape == CompoundKind::Arith
                        || (compound.shape == CompoundKind::For && position == 0);
                    self.walk_word_globbed(word, source, &inner, false, !arithmetic);
                }
                let cwd = self.cwd.clone();
                let local_cwd = self.local_cwd.clone();
                let assumed_cwd = self.assumed_cwd.clone();
                let inert_at_last_cd = self.inert_at_last_cd;
                let local_files_allowed = self.local_files_allowed;
                let unsafe_path_entry = self.unsafe_path_entry.clone();
                let unsafe_path_entries = self.unsafe_path_entries.clone();
                let other_authority_tainted = self.other_authority_tainted;
                let first_execution = self.executions.len();
                let first_may_run = self.derived.may_run_len();
                // Review of round 2 item 1 (F1b): a branch, arm or loop body
                // may not run, and a sibling runs exactly when it did not.
                let gated = matches!(
                    compound.shape,
                    CompoundKind::If
                        | CompoundKind::Case
                        | CompoundKind::While
                        | CompoundKind::Until
                        | CompoundKind::For
                        | CompoundKind::Select
                        | CompoundKind::Coproc
                );
                self.cd_gated += u32::from(gated);
                let parent_vars = (compound.shape == CompoundKind::Subshell)
                    .then(|| self.forget_for_subshell_body(&compound.bodies))
                    .flatten();
                // V2-H7: allow leading plain assignments inside a subshell
                // (`( ... )`, `time ( ... )`) or brace group (`{ ...; }`,
                // `time { ...; }`) to resolve locally without inheriting wiped
                // outer variables or leaking out to the enclosing list.
                let scoped_compound_vars =
                    matches!(compound.shape, CompoundKind::Subshell | CompoundKind::Brace)
                        && self.cd_gated == 0;
                let saved_compound_vars = scoped_compound_vars.then(|| {
                    let prev_vars = parent_vars
                        .clone()
                        .unwrap_or_else(|| self.path_vars.clone());
                    if self.path_vars.is_none() {
                        self.path_vars = Some(TrackedVars::default());
                    }
                    let prev_scope = self.track_vars_scope;
                    let prev_leading = self.leading_assignments;
                    self.track_vars_scope = (self.nesting, self.list_depth + 1);
                    self.leading_assignments = true;
                    (prev_vars, prev_scope, prev_leading)
                });
                for body in &compound.bodies {
                    self.walk_list(body, source, &inner);
                }
                if let Some((prev_vars, prev_scope, prev_leading)) = saved_compound_vars {
                    self.path_vars = prev_vars;
                    self.track_vars_scope = prev_scope;
                    self.leading_assignments = prev_leading;
                } else if let Some(vars) = parent_vars {
                    self.path_vars = vars;
                }
                self.cd_gated -= u32::from(gated);
                // D-10: a loop whose body changes the folder runs its later
                // rounds somewhere else.
                let moved = self.local_cwd != local_cwd || self.assumed_cwd != assumed_cwd;
                if moved
                    && matches!(
                        compound.shape,
                        CompoundKind::While
                            | CompoundKind::Until
                            | CompoundKind::For
                            | CompoundKind::Select
                    )
                {
                    for (_, execution) in &mut self.executions[first_execution..] {
                        execution.cd_base = CdBase::Unknown;
                    }
                    // Round 3 (Wren #15747 (3)): so does a file that may run.
                    self.derived.may_run_bases_unknown_from(first_may_run);
                }
                self.assumed_cwd = match compound.shape {
                    CompoundKind::Subshell => assumed_cwd,
                    CompoundKind::FunctionDef => None,
                    _ if moved => None,
                    _ => assumed_cwd,
                };
                self.cwd = cwd;
                self.local_cwd = if compound.shape == CompoundKind::FunctionDef {
                    // A later invocation can change the current shell's cwd;
                    // this layer deliberately does not evaluate function bodies.
                    None
                } else if compound.shape == CompoundKind::Subshell || self.local_cwd == local_cwd {
                    local_cwd
                } else {
                    None
                };
                if compound.shape == CompoundKind::FunctionDef {
                    self.local_files_allowed = false;
                    self.other_authority_tainted = true;
                } else if compound.shape == CompoundKind::Subshell {
                    self.local_files_allowed = local_files_allowed;
                    self.unsafe_path_entry = unsafe_path_entry;
                    self.unsafe_path_entries = unsafe_path_entries;
                    self.other_authority_tainted = other_authority_tainted;
                    // Landing-2 review L5: a cd in the subshell never lends
                    // the parent its flag.
                    self.inert_at_last_cd = inert_at_last_cd;
                }
                for redirection in &compound.redirections {
                    self.walk_redirection(redirection, heredoc_consumed, source, context);
                    if may_write_a_file(redirection) {
                        let resolved = this_shells_variables(context)
                            .then(|| self.resolved_operand(&redirection.target))
                            .flatten();
                        let active = self.active_dir().map(str::to_string);
                        let writer_kind = if matches!(
                            redirection.kind,
                            RedirectionKind::Append | RedirectionKind::CombinedAppend
                        ) {
                            "append_redirection"
                        } else {
                            "redirection"
                        };
                        self.prior_writes.record_redirection(
                            redirection,
                            resolved.as_deref(),
                            active.as_deref(),
                            writer_kind,
                        );
                        self.inert_so_far = false;
                        self.note_content_writer("output redirection");
                    }
                }
            }
            FactsCommand::Simple(simple) => {
                self.walk_simple(simple, producer, heredoc_consumed, source, context, scope);
            }
        }
    }

    fn walk_simple(
        &mut self,
        simple: &FactsSimple,
        producer: Producer,
        heredoc_consumed: bool,
        source: Source,
        context: &[ExecContext],
        scope: &Arc<str>,
    ) {
        self.walk_simple_command(simple, producer, heredoc_consumed, source, context, scope);
        // D-10: a command's own output redirection is not an earlier part of
        // it, so it counts only after the command's executions.
        if simple.redirections.iter().any(may_write_a_file) {
            self.inert_so_far = false;
            self.note_content_writer("output redirection");
        }
    }

    fn walk_simple_command(
        &mut self,
        simple: &FactsSimple,
        producer: Producer,
        heredoc_consumed: bool,
        source: Source,
        context: &[ExecContext],
        scope: &Arc<str>,
    ) {
        let own_heredoc_script = reads_own_heredoc(simple);
        if !simple.assignments.is_empty() {
            self.derived.note_assigns();
        }
        // Bug 3b: per-command prefix assignments (`PATH=... cmd1 && cmd2`) are
        // scoped to `cmd1` whenever `simple.program.is_some()` and the invoked
        // program is neither a POSIX special builtin nor a role mutator.
        let saved_before_prefix = simple.program.as_ref().and_then(|prog| {
            let persists = !literal(prog)
                || is_posix_special_builtin(&prog.value)
                || role_mutator(&prog.value, simple.args.iter());
            (!persists).then(|| {
                (
                    self.local_files_allowed,
                    self.unsafe_path_entry.clone(),
                    self.unsafe_path_entries.clone(),
                    self.other_authority_tainted,
                )
            })
        });
        for assignment in &simple.assignments {
            self.walk_word_in(&assignment.value, source, context, assignment.array);
            if changes_program_authority(&assignment.name) {
                self.local_files_allowed = false;
                if assignment.name == "PATH" {
                    self.record_path_word(&assignment.value);
                } else {
                    self.other_authority_tainted = true;
                }
            }
            // Wren #14629 (2): `functions[cd]=…`, `BASH_ALIASES[cd]=…`,
            // `POSIXLY_CORRECT=1` and the like change what `cd` runs.
            if changes_shell_commands(&assignment.name) {
                self.redefine_cd();
            }
        }
        let simple_stdin_kind = simple_stdin_inline_kind(simple);
        let content_redirect_src = self.plain_content_redirect_source(simple, context);
        for redirection in &simple.redirections {
            self.walk_redirection(
                redirection,
                heredoc_consumed || own_heredoc_script,
                source,
                context,
            );
            // The shell opens a simple command's redirections before executing
            // its program (Wren #25393): self-writes (`bash run.sh > run.sh` /
            // `>> run.sh`) stay unplaced, while redirections to other paths
            // (`bash run.sh > run.log`) never match `run.sh`.
            if may_write_a_file(redirection) {
                let resolved = this_shells_variables(context)
                    .then(|| self.resolved_operand(&redirection.target))
                    .flatten();
                let active = self.active_dir().map(str::to_string);
                let writer_kind = if matches!(
                    redirection.kind,
                    RedirectionKind::Append | RedirectionKind::CombinedAppend
                ) {
                    match simple_stdin_kind {
                        Some("heredoc_redirection") => "heredoc_append_redirection",
                        Some("herestring_redirection") => "herestring_append_redirection",
                        _ => "append_redirection",
                    }
                } else {
                    simple_stdin_kind.unwrap_or("redirection")
                };
                if let Some((ref dst, ref src)) = content_redirect_src {
                    self.prior_writes
                        .record_copy(dst, src, active.as_deref(), writer_kind);
                } else {
                    self.prior_writes.record_redirection(
                        redirection,
                        resolved.as_deref(),
                        active.as_deref(),
                        writer_kind,
                    );
                }
            }
        }
        self.note_lookup_change_in_walk(simple);
        let defer_eval_home = may_set_home(simple)
            && simple.assignments.is_empty()
            && simple
                .program
                .as_ref()
                .is_some_and(|w| literal(w) && w.value == "eval");
        if may_set_home(simple) && !defer_eval_home {
            self.home_unknown = true;
        }
        let Some(program) = &simple.program else {
            return;
        };
        if appends_or_subscripts(&program.value) || appends_or_subscripts(&program.raw) {
            self.derived.note_assigns();
        }
        if literal(program) && role_mutator(&program.value, simple.args.iter()) {
            self.local_files_allowed = false;
            let mut non_path_authority = !matches!(
                program.value.as_str(),
                "export" | "readonly" | "declare" | "typeset" | "local"
            );
            for arg in &simple.args {
                if let Some((name, value)) = arg.value.split_once('=') {
                    if name == "PATH" {
                        self.record_path_str(
                            value,
                            arg.literal,
                            &arg.raw,
                            !arg.expansions.is_empty(),
                        );
                    } else if changes_program_authority(name) {
                        non_path_authority = true;
                    }
                } else if changes_program_authority(&arg.value) {
                    // e.g. `export PATH` without value or `unset PATH`.
                    non_path_authority = true;
                }
            }
            if non_path_authority {
                self.other_authority_tainted = true;
            }
        }
        if program.expansions.is_empty()
            && !super::syntax::raw_has_quotes_or_escapes(&program.raw)
            && program.value == "[["
        {
            // The strict reading of `[[ … ]]` without operators: a test, not
            // a program. Its operands are data.
            self.derived.note_compound();
            let test = with(context, Some(ExecContext::CompoundBody(CompoundKind::Test)));
            for word in &simple.args {
                self.walk_word(word, source, &test);
            }
            if let Some((saved_allowed, saved_entry, saved_entries, saved_other)) =
                saved_before_prefix
            {
                self.local_files_allowed = saved_allowed;
                self.unsafe_path_entry = saved_entry;
                self.unsafe_path_entries = saved_entries;
                self.other_authority_tainted = saved_other;
            }
            return;
        }
        let words: Vec<&FactsWord> = std::iter::once(program).chain(&simple.args).collect();
        for word in &words {
            self.walk_word(word, source, context);
        }
        // F5: operands that resolve through a leading literal path variable
        // reach the registry as that literal path (a path starting with `/`
        // is never an option). The program word stays as written, so a
        // variable program is still a dynamic program.
        let resolved: Vec<Option<String>> = words
            .iter()
            .enumerate()
            // Round 2 (Vellum #15048): only where the command's own shell
            // expands the word; a child shell given a script does not see an
            // unexported variable.
            .map(|(at, word)| {
                (at > 0 && this_shells_variables(context))
                    .then(|| self.resolved_path(word))
                    .flatten()
            })
            .collect();
        let resolve = |words: &[&FactsWord]| {
            let mut word_views = views(words);
            for (view, path) in word_views.iter_mut().zip(&resolved) {
                if let Some(path) = path {
                    view.value = path;
                    view.literal = true;
                }
            }
            self.resolve_programs(words, word_views, context)
        };
        let mut resolution = resolve(&words);
        // Sieve #28417 (probed, systemd 259): systemd-run expands `${NAME}`
        // anywhere in its command's words and a whole-word `$NAME` (split on
        // spaces), from the environment it was given, before the command
        // sees them, unless `--expand-environment=no`. So a single-quoted
        // `bash -c 'echo ${V}'` runs V's value as code there: such a word is
        // read as one the shell expands.
        let rewritten = systemd_run_rewritten(&words, &resolution);
        let words = match &rewritten {
            Some(rewritten) => {
                let words: Vec<&FactsWord> = rewritten.iter().collect();
                resolution = resolve(&words);
                words
            }
            None => words,
        };
        let stdin = Stdin {
            simple,
            producer: &producer,
        };
        let invalidated_roles = self.emit(&words, &resolution, &[], context, &stdin, source, scope);
        if defer_eval_home {
            self.home_unknown = true;
        }
        if let Some((saved_allowed, saved_entry, saved_entries, saved_other)) = saved_before_prefix
        {
            if invalidated_roles {
                self.local_files_allowed = false;
                self.other_authority_tainted = true;
            } else {
                self.local_files_allowed = saved_allowed;
                self.unsafe_path_entry = saved_entry;
                self.unsafe_path_entries = saved_entries;
                self.other_authority_tainted = saved_other;
            }
        }
    }

    /// Emits the hops and payloads of one resolution. `via` holds the hops
    /// already passed in the same argv (a `find -exec` continuation).
    /// Returns whether this command permanently invalidated role/authority
    /// provenance (`source`/`.`/`eval`/role-mutator).
    #[allow(clippy::too_many_arguments)]
    fn emit(
        &mut self,
        words: &[&FactsWord],
        resolution: &Resolution,
        via: &[Via],
        context: &[ExecContext],
        stdin: &Stdin,
        source: Source,
        scope: &Arc<str>,
    ) -> bool {
        // `find -exec` and `env -S` continuations re-enter `emit`: bound the
        // recursion by its own depth, never by the hops passed.
        if self.continuations >= MAX_CONTINUATIONS {
            self.gap(source, covering(words), GapKind::Budget);
            return false;
        }
        let saved_writer_before = self.writer_before_command.clone();
        if self.continuations == 0 {
            self.writer_before_command = self.first_content_writer.clone();
        }
        let local_files_allowed = self.local_files_allowed;
        let saved_unsafe_path = self.unsafe_path_entry.clone();
        let saved_unsafe_path_entries = self.unsafe_path_entries.clone();
        let saved_other_authority = self.other_authority_tainted;
        let saved_path_resolved = self.path_resolved_programs.clone();
        let active_dir = self
            .local_cwd
            .as_deref()
            .filter(|dir| !dir.is_empty())
            .or_else(|| self.assumed_cwd.as_deref().filter(|dir| !dir.is_empty()));
        if !exact_local_resolution_non_path(words, resolution) {
            self.other_authority_tainted = true;
        }
        self.local_files_allowed &= exact_local_resolution(words, resolution, active_dir);
        let env_path_hop_pos = self.record_env_hop_paths(words, resolution);
        if self.unsafe_path_entry.is_some() {
            let affected_from = if saved_unsafe_path.is_some() {
                0
            } else {
                env_path_hop_pos.map_or(0, |pos| pos + 1)
            };
            let mut progs = Vec::new();
            for hop in resolution.hops.iter().skip(affected_from) {
                let word = words[hop.index];
                if !literal(word) {
                    self.other_authority_tainted = true;
                } else if !word.value.contains('/') {
                    progs.push(word.value.clone());
                }
            }
            self.path_resolved_programs = Some(progs);
        } else {
            self.path_resolved_programs = None;
        }
        let mut child_invalidated_roles = false;
        // The context of the word at `index`: argument-command hops before
        // it carry it as an argument (at most `MAX_WRAPPER_HOPS` of them).
        // Those hops are collected once, so each call costs at most that
        // many steps, never the whole chain.
        let carriers: Vec<&wrappers::Hop> = resolution
            .hops
            .iter()
            .filter(|hop| hop.kind == HopKind::ArgumentCommand)
            .take(wrappers::MAX_WRAPPER_HOPS)
            .collect();
        let context_at = |index: usize| -> Vec<ExecContext> {
            let mut at = context.to_vec();
            for hop in carriers.iter().take_while(|hop| hop.index < index) {
                at.push(ExecContext::ArgumentCommand(hop.wrapper.to_string()));
            }
            at
        };
        let mut passed: Vec<Via> = via.to_vec();
        // Vellum #15050: the first hop whose options start its child in
        // another folder or root. What runs after it has no known folder,
        // and the command is no longer its own plain form (no stays-in-start
        // exception for any of its names).
        let options_end = |at: usize, hop: &wrappers::Hop| {
            if matches!(hop.wrapper, "su" | "runuser") {
                // Landing-2 review L8: util-linux su and runuser permute
                // their options, so a login option may follow the `-c` text.
                words.len()
            } else {
                resolution
                    .hops
                    .get(at + 1)
                    .map(|next| next.index)
                    .or_else(|| payload_start(&resolution.payload))
                    .unwrap_or(words.len())
            }
            .max(hop.index + 1)
        };
        let foreign_from = resolution.hops.iter().enumerate().find_map(|(at, hop)| {
            sets_child_folder(hop.wrapper, &words[hop.index + 1..options_end(at, hop)])
                .then_some(hop.index)
        });
        let root_from = resolution.hops.iter().enumerate().find_map(|(at, hop)| {
            changes_child_root(hop.wrapper, &words[hop.index + 1..options_end(at, hop)])
                .then_some(hop.index)
        });
        // Landing-2 review L9: an interpreter hop whose own options start it
        // in another folder (ruby `-C dir`, `-x[dir]`; perl `-x[dir]`): the
        // interpreter itself reads its script there, so it is foreign too.
        let interpreter_from = resolution.hops.iter().enumerate().find_map(|(at, hop)| {
            interpreter_changes_folder(
                &words[hop.index].value,
                &words[hop.index + 1..options_end(at, hop)],
            )
            .then_some(hop.index)
        });
        if foreign_from.is_some() || interpreter_from.is_some() {
            self.moved_otherwise = true;
        }
        // Every hop is reported, so a rule keyed on any program of the chain
        // sees it. A hop's argv is the words after it, so past
        // `MAX_WRAPPER_HOPS` hops a hop is reported without argv (an
        // `allowed_dirs` row with no operand still matches, so this fails
        // closed) and without `via`; every other execution lists only the
        // last `MAX_WRAPPER_HOPS` hops before it. A `Budget` gap records the
        // cap (Wave F, F2 re-check).
        if resolution.hops.len() > wrappers::MAX_WRAPPER_HOPS {
            self.gap(source, covering(words), GapKind::Budget);
        }
        // Review 2 (finding 1 and its re-check): `repeat N do X …; done` runs
        // its body again, so every execution from here on is recorded, the
        // hops after `repeat` too (`repeat 2 do sudo X`), once per opener so
        // nested bodies pair with their `done`s.
        let openers = resolution
            .hops
            .iter()
            .filter(|hop| {
                hop.wrapper == "repeat"
                    && words
                        .get(hop.index + 2)
                        .is_some_and(|opener| literal(opener) && opener.value == "do")
            })
            .count();
        for _ in 0..openers {
            self.flat_bodies.push((
                self.executions.len(),
                self.derived.may_run_len(),
                self.local_cwd.clone(),
                self.assumed_cwd.clone(),
            ));
        }
        for (position, hop) in resolution.hops.iter().enumerate() {
            let word = words[hop.index];
            let (argv, hop_via): (&[&FactsWord], &[Via]) = if position < wrappers::MAX_WRAPPER_HOPS
            {
                (&words[hop.index + 1..], recent(&passed))
            } else {
                (&[], &[])
            };
            let foreign = foreign_from.is_some_and(|at| hop.index > at)
                || interpreter_from.is_some_and(|at| hop.index >= at);
            let root = root_from.is_some_and(|at| hop.index > at);
            self.foreign_folder += u32::from(foreign);
            self.foreign_root += u32::from(root);
            self.push_execution(
                &word.value,
                word,
                argv,
                hop_via,
                context_at(hop.index),
                true,
                source,
                scope,
            );
            self.foreign_folder -= u32::from(foreign);
            self.foreign_root -= u32::from(root);
            passed.push(Via {
                wrapper: hop.wrapper.to_string(),
                span: word.span,
                root: source.root,
            });
        }
        let last_hop = resolution.hops.last();
        let hop_context = || context_at(last_hop.map_or(0, |hop| hop.index));
        // Atlas's hop fix (Sieve #17520): zsh's precommand modifiers are
        // hops now, so rules see the program behind them, but this shell's
        // folder is kept exactly as Fix F reads them: from the first
        // modifier word and the words after it (`-` always loses the folder,
        // `noglob cd X` lists no cd target, `repeat N` may run its command no
        // times).
        let modifier = resolution
            .hops
            .iter()
            .find(|hop| matches!(hop.wrapper, "noglob" | "nocorrect" | "-" | "repeat"));
        let foreign = foreign_from.is_some() || interpreter_from.is_some();
        let root = root_from.is_some();
        let saved_wrapper_cd_base = self.wrapper_cd_base.clone();
        if let Some(dir) = resolution.hops.iter().enumerate().find_map(|(at, hop)| {
            explicit_wrapper_dir(hop.wrapper, &words[hop.index + 1..options_end(at, hop)])
        }) {
            self.wrapper_cd_base = Some(dir);
        }
        self.foreign_folder += u32::from(foreign);
        self.foreign_root += u32::from(root);
        for payload in std::iter::once(&resolution.payload).chain(&resolution.more) {
            match payload {
                Payload::Program(index) => {
                    let word = words[*index];
                    // Wren #14629 (2): `functions[cd]=…` and `name+=…` are not
                    // plain assignment names, so they reach here as a word.
                    if word
                        .raw
                        .split_once('=')
                        .is_some_and(|(name, _)| changes_shell_commands(name))
                    {
                        self.redefine_cd();
                    }
                    if literal(word) || self.home_program(word, &context_at(*index)) {
                        self.push_execution(
                            &word.value,
                            word,
                            &words[index + 1..],
                            recent(&passed),
                            context_at(*index),
                            true,
                            source,
                            scope,
                        );
                        match modifier {
                            Some(hop) => self.derive_from_program(
                                words[hop.index],
                                &words[hop.index + 1..],
                                &context_at(hop.index),
                            ),
                            None => self.derive_from_program(
                                word,
                                &words[index + 1..],
                                &context_at(*index),
                            ),
                        }
                    } else {
                        // Vellum #20359 (for Wren #20357): the folder this
                        // program word would run in, read before it is lost.
                        if source.root && !word.home_tilde {
                            let base = self.cd_base(&context_at(*index));
                            self.dynamic_program_bases.push((word.span.start, base));
                        }
                        // `"$M" /x` may be `cd /x` (Wren and Coordinator
                        // #13193/#13196).
                        self.lose_folder();
                        // Round 3 (C1): a `~/` program whose home folder is
                        // not known here goes to the judge, unlike a
                        // variable program (the text pass reads those).
                        let kind = if word.home_tilde {
                            GapKind::UnknownHome
                        } else {
                            GapKind::DynamicProgram
                        };
                        self.gap(source, word.span, kind);
                    }
                }
                Payload::CommandString {
                    index,
                    joined,
                    context: carried,
                } => {
                    let carried_words = if *joined {
                        &words[*index..]
                    } else {
                        &words[*index..*index + 1]
                    };
                    let span = covering(carried_words);
                    if carried_words.iter().all(|word| literal(word)) {
                        let text = carried_words
                            .iter()
                            .map(|word| word.value.as_str())
                            .collect::<Vec<_>>()
                            .join(" ");
                        let inner = with(&hop_context(), Some(carried.clone()));
                        let moved_before = std::mem::take(&mut self.folder_may_move);
                        // The carrier shell (`bash -c`, `sh -c`) runs the
                        // nested text; it is not an earlier writer before the
                        // nested text's own first command.
                        let outer_writer = self.first_content_writer.clone();
                        self.first_content_writer = self.writer_before_command.clone();
                        // Vellum #27189 (`c32ff3d8`), Sieve #27202: an exit-only
                        // trap set in this shell runs once the shell is done,
                        // after every later command (measured: bash 5.3, bash
                        // 3.2, dash, zsh), so what its text writes or removes
                        // cannot change a file a later command runs. Its own
                        // text still sees them; later commands get the trackers
                        // as they were before it. A trap in a subshell, a
                        // pipeline stage, a backgrounded list, a function (zsh
                        // runs it when the function returns), a substitution,
                        // `eval` or another shell's text runs earlier, and so
                        // does one with any other signal.
                        let exit_deferred = matches!(carried, ExecContext::ArgumentCommand(wrapper) if wrapper == "trap")
                            && words.len() > *index + 1
                            && exit_only_trap(&words[*index + 1..])
                            && self.background_lists == 0
                            && runs_in_this_shell(&hop_context());
                        let trackers_before = exit_deferred
                            .then(|| (self.prior_writes.clone(), self.removals.clone()));
                        let is_eval = matches!(
                            &carried,
                            ExecContext::ArgumentCommand(wrapper) if wrapper == "eval"
                        );
                        // Strict POSIX shells (`sh`, `dash`, `ash`) do not
                        // support `(( ... ))` arithmetic commands; they always
                        // execute nested subshells (`H450-01`).
                        let allow_arith_command = !last_hop
                            .is_some_and(|hop| matches!(hop.wrapper, "sh" | "dash" | "ash"));
                        self.walk_text_in(
                            &text,
                            &inner,
                            Some(source.key(span.start)),
                            is_eval,
                            allow_arith_command,
                        );
                        if let Some((writes, removals)) = trackers_before {
                            self.prior_writes = writes;
                            self.removals = removals;
                        }
                        if self.first_content_writer.is_none() {
                            self.first_content_writer = outer_writer;
                        }
                        let moved_inside = std::mem::replace(&mut self.folder_may_move, true);
                        self.folder_may_move = moved_before || moved_inside;
                        // A trap's payload runs in this shell, at any later
                        // point (Wren #13196 (1)): a folder move inside it
                        // leaves what follows without a known base. F5
                        // (Sieve #16359): a trap that runs once its shell
                        // is done (EXIT, `0`, zsh's SIGEXIT) leaves what
                        // follows alone. DEBUG runs before each later
                        // command, ERR and ZERR after a failure, RETURN
                        // after a function or `source`, and a signal at any
                        // time, so after one no later `cd X &&` proves a
                        // folder (fn-steer-probe-20261115d).
                        if moved_inside
                            && matches!(carried, ExecContext::ArgumentCommand(wrapper) if wrapper == "trap")
                        {
                            if exit_only_trap(&words[*index + 1..]) {
                                self.lose_folder();
                            } else {
                                self.redefine_cd();
                            }
                        }
                    } else {
                        if matches!(
                            &carried,
                            ExecContext::ArgumentCommand(wrapper) if wrapper == "eval"
                        ) {
                            self.record_eval_var_reads(carried_words, &hop_context());
                        }
                        self.lose_folder();
                        self.gap(source, span, GapKind::UnresolvedCommandString);
                    }
                }
                Payload::ExecUntil { start, terminator } => {
                    let argv = &words[*start..*terminator];
                    let mut inner = self.resolve_programs(argv, views(argv), &context_at(*start));
                    // The command `find -exec` runs is resolved here, not in
                    // the simple command's walk: read systemd-run's rewrites
                    // here too (`find . -exec systemd-run --scope sh -c
                    // '${V}' ;`).
                    let rewritten = systemd_run_rewritten(argv, &inner);
                    let rewritten_argv: Vec<&FactsWord> = rewritten.iter().flatten().collect();
                    let argv = if rewritten.is_some() {
                        inner = self.resolve_programs(
                            &rewritten_argv,
                            views(&rewritten_argv),
                            &context_at(*start),
                        );
                        &rewritten_argv[..]
                    } else {
                        argv
                    };
                    self.continuations += 1;
                    child_invalidated_roles |= self.emit(
                        argv,
                        &inner,
                        recent(&passed),
                        &context_at(*start),
                        stdin,
                        source,
                        scope,
                    );
                    self.continuations -= 1;
                }
                Payload::SplitArgv { index, offset } => {
                    let word = words[*index];
                    let env = last_hop.map_or(0, |hop| hop.index);
                    let option = if *offset == 0 { *index - 1 } else { *index };
                    let Some(split) = split_env_string(&word.value[*offset..]) else {
                        self.gap(source, word.span, GapKind::IncompleteWrapper);
                        continue;
                    };
                    // The split words stand where the option stood: `env -S
                    // 'W1 W2' R` runs as `env W1 W2 R` (D4). They carry the
                    // payload word's span.
                    let synthetic: Vec<FactsWord> = split
                        .into_iter()
                        .map(|value| FactsWord {
                            span: word.span,
                            raw: value.clone(),
                            value,
                            literal: true,
                            expansions: Vec::new(),
                            home_tilde: false,
                        })
                        .collect();
                    let argv: Vec<&FactsWord> = words[env..option]
                        .iter()
                        .copied()
                        .chain(&synthetic)
                        .chain(words[index + 1..].iter().copied())
                        .collect();
                    let mut inner = wrappers::resolve(&views(&argv));
                    // The spliced command is resolved here: read
                    // systemd-run's rewrites here too.
                    let rewritten = systemd_run_rewritten(&argv, &inner);
                    let argv: Vec<&FactsWord> = match &rewritten {
                        Some(rewritten) => {
                            let argv: Vec<&FactsWord> = rewritten.iter().collect();
                            inner = wrappers::resolve(&views(&argv));
                            argv
                        }
                        None => argv,
                    };
                    // Landing-2 review L2: the split words are `env`'s own
                    // options too (`env -S '-C /q cat y'`, `env -S -i -C /q
                    // cat y`); read them before the `env` hop is dropped.
                    let split_sets_folder = inner.hops.first().is_some_and(|hop| {
                        let end = inner
                            .hops
                            .get(1)
                            .map(|next| next.index)
                            .or_else(|| payload_start(&inner.payload))
                            .unwrap_or(argv.len())
                            .max(hop.index + 1);
                        sets_child_folder(hop.wrapper, &argv[hop.index + 1..end])
                    });
                    if split_sets_folder {
                        self.moved_otherwise = true;
                    }
                    // The `env` hop was emitted above and is already in `passed`.
                    if !inner.hops.is_empty() {
                        inner.hops.remove(0);
                    }
                    // One split per `env` invocation: a further `-S` among the
                    // spliced words is not modelled.
                    for nested in std::iter::once(&mut inner.payload).chain(&mut inner.more) {
                        if let Payload::SplitArgv { index, offset } = *nested {
                            let at = if offset == 0 { index - 1 } else { index };
                            *nested = Payload::Incomplete {
                                at,
                                kind: GapKind::IncompleteWrapper,
                            };
                        }
                    }
                    self.continuations += 1;
                    self.foreign_folder += u32::from(split_sets_folder);
                    child_invalidated_roles |= self.emit(
                        &argv,
                        &inner,
                        recent(&passed),
                        &hop_context(),
                        stdin,
                        source,
                        scope,
                    );
                    self.foreign_folder -= u32::from(split_sets_folder);
                    self.continuations -= 1;
                }
                Payload::ScriptFile(index) => {
                    let word = words[*index];
                    // Round 3, commit 6 (Sieve #15993 (3), Wren #15997): a
                    // shell given `-n F` only parses F; also with `-x` or
                    // `-v` beside it (Quill #21032), F its last word.
                    let parse_only = last_hop.is_some_and(|hop| {
                        let options = words.get(hop.index + 1..*index).unwrap_or_default();
                        matches!(hop.wrapper, "bash" | "sh" | "dash" | "zsh")
                            && *index + 1 == words.len()
                            && options.iter().all(|word| literal(word))
                            && super::shell_options_only_parse(
                                options.iter().map(|word| word.value.as_str()),
                            )
                    });
                    if literal(word) && derived::literal_path(&word.value) {
                        let path = derived::in_directory(self.cwd.as_deref(), &word.value);
                        self.derived.script(path);
                        self.derived.script_word(&word.value, parse_only);
                        if !last_hop.is_some_and(|hop| matches!(hop.wrapper, "source" | "."))
                            || word.value.contains('/')
                        {
                            self.record_local_file(
                                &word.value,
                                literal(word),
                                &hop_context(),
                                ScriptRun::Shell,
                                None,
                                parse_only,
                            );
                        } else if !parse_only {
                            // Bare `source rel.sh` / `. rel.sh`: searches PATH
                            // when removed (Wren #25321 item 2).
                            let active = self.active_dir().map(str::to_string);
                            if self
                                .removals
                                .may_remove_bare_shell_script(&word.value, active.as_deref())
                            {
                                self.note_unplaced_run(
                                    &word.value,
                                    UnplacedRunCause::PriorRemovalPathLookup,
                                );
                            } else {
                                for detail in self
                                    .prior_writes
                                    .match_script(&word.value, active.as_deref())
                                {
                                    self.note_prior_writer_run(&word.value, detail);
                                }
                            }
                        }
                        if last_hop.is_some_and(|hop| matches!(hop.wrapper, "source" | ".")) {
                            self.derived.file_read(&word.value);
                        }
                    } else if let Some(path) = this_shells_variables(context)
                        .then(|| self.resolved_path(word))
                        .flatten()
                        && (!last_hop.is_some_and(|hop| matches!(hop.wrapper, "source" | "."))
                            || path.contains('/'))
                    {
                        // F5: only the executed-file capability, never the
                        // legacy script hints.
                        self.record_local_file(
                            &path,
                            true,
                            &hop_context(),
                            ScriptRun::Shell,
                            None,
                            parse_only,
                        );
                    }
                }
                Payload::InterpreterSource => {
                    if let Some(hop) = last_hop {
                        let program = normalize_program(&words[hop.index].value);
                        self.interpreter_source(
                            &program,
                            &words[hop.index + 1..],
                            stdin,
                            source.root,
                        );
                        let args = word_values(&words[hop.index + 1..]);
                        // Bug 3c: syntax-check-only interpreter invocations
                        // (`node --check`, `python3 -I/-P -m py_compile`,
                        // `ruby -c`, `php -l`) classify their operand as
                        // `parse_only` (NonExecutedOperand) when no authority
                        // mutator is active; `perl -c` always stays `false`.
                        let all_args_literal =
                            words[hop.index + 1..].iter().all(|word| literal(word));
                        let parse_only = self.local_files_allowed
                            && all_args_literal
                            && derived::interpreter_options_only_parse(&program, &args);
                        if let Some(script) = derived::interpreter_script(&program, &args) {
                            let path = derived::in_directory(self.cwd.as_deref(), script);
                            self.derived.script(path);
                            self.derived.script_word(script, parse_only);
                        } else if parse_only {
                            for script in derived::python_parse_only_scripts(&program, &args) {
                                let path = derived::in_directory(self.cwd.as_deref(), script);
                                self.derived.script(path);
                                self.derived.script_word(script, true);
                            }
                        }
                        // F5: a `$NAME/…` operand counts when it resolves.
                        // Vellum #21431: only the words up to the script
                        // operand decide which file runs; the script's own
                        // arguments after it (`--out $E/x`, a glob, `${=N}`)
                        // do not. The words are taken until the first one
                        // that cannot be resolved, and the operand must lie
                        // in that prefix: an unresolved word before it (it
                        // could be `-c`) still leaves the file unrecorded.
                        let exact: Vec<String> = words[hop.index + 1..]
                            .iter()
                            .map_while(|word| {
                                if literal(word) {
                                    Some(word.value.clone())
                                } else if this_shells_variables(context) {
                                    self.resolved_path(word)
                                } else {
                                    None
                                }
                            })
                            .collect();
                        let exact: Vec<&str> = exact.iter().map(String::as_str).collect();
                        let total_args = words[hop.index + 1..].len();
                        if let Some(script) =
                            derived::exact_interpreter_script(&program, &exact, total_args)
                        {
                            let script = script.to_string();
                            self.record_local_file(
                                &script,
                                true,
                                &hop_context(),
                                ScriptRun::Interpreter,
                                Some(&program),
                                parse_only,
                            );
                        } else if exact.len() < total_args
                            && !exact_prefix_has_inline_option(&program, &exact)
                        {
                            // Option A1 cause 3 (Wren #25321 item 3): a
                            // non-literal word before a literal script operand
                            // (`python3 $OPTS x.py`) could be `-c`, `-m`, or
                            // another script path.
                            if let Some(script) = first_literal_script_after(
                                &words[hop.index + 1 + exact.len() + 1..],
                            ) {
                                self.note_unplaced_run(
                                    script,
                                    UnplacedRunCause::NonLiteralBeforeOperand,
                                );
                            }
                        }
                    }
                }
                Payload::NoExecution => {}
                Payload::StdinScript => {
                    let shell = last_hop.map_or(words[0], |hop| words[hop.index]);
                    let outer_writer = self.first_content_writer.clone();
                    self.first_content_writer = self.writer_before_command.clone();
                    self.stdin_script(stdin, shell, &hop_context(), source);
                    if self.first_content_writer.is_none() {
                        self.first_content_writer = outer_writer;
                    }
                }
                Payload::Remote { wrapper, index } => {
                    let word = words[*index];
                    if literal(word) {
                        let mut tokens = word.value.split_whitespace();
                        if let Some(program) = tokens.next() {
                            let remote = with(
                                &hop_context(),
                                Some(ExecContext::Remote(wrapper.to_string())),
                            );
                            let mut argv: Vec<String> = tokens.map(str::to_string).collect();
                            argv.extend(words[index + 1..].iter().map(|word| word.value.clone()));
                            let key = source.key(word.span.start);
                            self.executions.push((
                                key,
                                Execution {
                                    program: ProgramName {
                                        normalized: normalize_program(program),
                                        raw: program.to_string(),
                                        literal: true,
                                        span: Some(word.span),
                                    },
                                    argv,
                                    argv_resolved: Vec::new(),
                                    argv_literal: Vec::new(),
                                    scope_text: Arc::clone(scope),
                                    root_span: source.root.then_some(word.span),
                                    via: hops(recent(&passed)),
                                    context: remote,
                                    local: false,
                                    files_count_here: false,
                                    may_run_here: false,
                                    starts_elsewhere: self.foreign_folder > 0,
                                    cd_base: CdBase::Unknown,
                                },
                            ));
                        }
                    }
                }
                Payload::Incomplete { at, kind } => {
                    let span = words
                        .get(*at)
                        .or(words.last())
                        .map_or(Span { start: 0, end: 0 }, |word| word.span);
                    // Option A1 cause 3 (Wren #25321 item 3): a non-literal word
                    // between a shell (`bash`/`sh`/…) and a literal script
                    // operand (`bash $OPTS rel.sh`).
                    if let Some(hop) = last_hop
                        && hop.kind == HopKind::Shell
                        && words.get(*at).is_some_and(|word| !literal(word))
                        && !words[hop.index + 1..*at].iter().any(|word| {
                            literal(word)
                                && (word.value == "-c"
                                    || word.value == "-s"
                                    || (word.value.starts_with('-')
                                        && !word.value.starts_with("--")
                                        && word.value[1..].contains(['c', 's'])))
                        })
                        && let Some(script) = first_literal_script_after(&words[*at + 1..])
                    {
                        self.note_unplaced_run(script, UnplacedRunCause::NonLiteralBeforeOperand);
                    }
                    // Bug 3b fail-closed: when `env` carries a non-literal `PATH=...`
                    // word (`env PATH="/tmp/evil:$PATH" ...`), `wrappers::scan` stops
                    // with `IncompleteWrapper`; still emit an unwaivable `UnsafePath`
                    // for any following literal script operand so Judge Allow capping
                    // never misses shadowed `env PATH="...:$PATH"` invocations.
                    if let Some(hop) = last_hop
                        && hop.wrapper == "env"
                        && let Some(path_word) = words
                            .get(*at)
                            .filter(|word| word.value.starts_with("PATH="))
                    {
                        let value = path_word.value.strip_prefix("PATH=").unwrap_or("");
                        let active = self.active_dir().map(str::to_string);
                        let parsed = parse_path_entries(
                            value,
                            path_word.literal,
                            &path_word.raw,
                            !path_word.expansions.is_empty(),
                            self.unsafe_path_entries.as_deref(),
                        );
                        let entry = self
                            .unsafe_path_entry
                            .clone()
                            .or_else(|| first_unsafe_env_path_entry(&parsed, active.as_deref()));
                        if let Some(entry) = entry {
                            for word in &words[*at + 1..] {
                                if literal(word)
                                    && !word.value.starts_with('-')
                                    && derived::literal_path(&word.value)
                                    && derived::has_any_script_extension(&word.value)
                                {
                                    self.note_unplaced_run(
                                        &word.value,
                                        UnplacedRunCause::UnsafePath {
                                            entry: entry.clone(),
                                        },
                                    );
                                    break;
                                }
                            }
                        }
                    }
                    let kind = if *kind == GapKind::IncompleteWrapper
                        && last_hop.is_some_and(|hop| hop.kind == HopKind::Shell)
                        && unresolved_shell_string(words, *at)
                    {
                        GapKind::UnresolvedCommandString
                    } else {
                        *kind
                    };
                    self.lose_folder();
                    self.gap(source, span, kind);
                }
            }
        }
        // Snapshot `read_base` BEFORE restoring `wrapper_cd_base` (`B873-05`)
        // so `env -C /etc find . -name shadow -exec cat {} \;` resolves
        // relative read paths against `/etc`.
        let find_read_base = self.current_read_base().map(str::to_owned);
        self.foreign_folder -= u32::from(foreign);
        self.foreign_root -= u32::from(root);
        self.wrapper_cd_base = saved_wrapper_cd_base;
        // The hop fix: with no program payload, the folder bookkeeping still
        // reads the modifier word (`- sudoedit x` loses the folder, `noglob
        // trap 'cd X' DEBUG` redefines `cd`). Text a modifier runs gets the
        // plain command's handling otherwise: `eval`, `source` and `.` lose
        // the folder below (`invalidates_roles`), and a child shell keeps it
        // (rows: every front before `eval`, `.`, `emulate` and `trap`).
        if let Some(hop) = modifier
            && !std::iter::once(&resolution.payload)
                .chain(&resolution.more)
                .any(|payload| matches!(payload, Payload::Program(_)))
        {
            self.derive_from_program(
                words[hop.index],
                &words[hop.index + 1..],
                &context_at(hop.index),
            );
        }
        // B1-F5 / H865-01: `Rule::Find` turns `-exec`/`-execdir`/`-ok`/`-okdir`
        // into a wrapper hop whose payload is the child command (`cat {} +`), so
        // `find` itself never reaches `derive_from_program`. Extract read
        // targets from every `find` hop's roots and `-name`/`-path` predicates
        // and resolve relative paths against the snapshotted `find_read_base`.
        for hop in resolution.hops.iter().filter(|hop| hop.wrapper == "find") {
            let ctx = context_at(hop.index);
            let args = &words[hop.index + 1..];
            let resolved: Vec<Option<String>> = args
                .iter()
                .map(|arg| {
                    (!literal(arg) && this_shells_variables(&ctx))
                        .then(|| self.resolved_operand(arg))
                        .flatten()
                        .or_else(|| self.home_program(arg, &ctx).then(|| arg.value.clone()))
                })
                .collect();
            let read_values: Vec<&str> = args
                .iter()
                .zip(&resolved)
                .map(|(word, path)| path.as_deref().unwrap_or(word.value.as_str()))
                .collect();
            for file in derived::find_exec_read_paths(&read_values) {
                self.record_file_read_with_base(&file, find_read_base.as_deref());
            }
        }
        let invalidates_non_path_roles = child_invalidated_roles
            || resolution
                .hops
                .iter()
                .any(|hop| matches!(hop.wrapper, "source" | "." | "eval"))
            || std::iter::once(&resolution.payload)
                .chain(&resolution.more)
                .any(|payload| match payload {
                    Payload::Program(index) => role_mutator_non_path(
                        &words[*index].value,
                        words[index + 1..].iter().copied(),
                    ),
                    _ => false,
                });
        let invalidates_roles = invalidates_non_path_roles
            || std::iter::once(&resolution.payload)
                .chain(&resolution.more)
                .any(|payload| match payload {
                    Payload::Program(index) => {
                        role_mutator(&words[*index].value, words[index + 1..].iter().copied())
                    }
                    _ => false,
                });
        if invalidates_roles {
            self.local_cwd = None;
            self.assumed_cwd = None;
            self.folder_may_move = true;
            self.moved_otherwise = true;
        }
        self.local_files_allowed = local_files_allowed && !invalidates_roles;
        self.unsafe_path_entry = saved_unsafe_path;
        self.unsafe_path_entries = saved_unsafe_path_entries;
        self.other_authority_tainted = saved_other_authority || invalidates_non_path_roles;
        self.path_resolved_programs = saved_path_resolved;
        self.writer_before_command = saved_writer_before;
        invalidates_roles
    }

    /// Arm N: the source an interpreter reads as its program (see
    /// [`super::model::CommandFacts::interpreter_sources`]). Inline operands
    /// are recorded wherever they sit among the options; without one, stdin
    /// is the program when no script, module or unknown word comes first
    /// (`python3`, `python3 -u -`, `node -`, `deno run -`): the interpreter's
    /// own heredoc or literal here-string, else a literal producer stage.
    /// `root`: the words and redirections are the analysed input's own text,
    /// so a source's span there is recorded.
    fn interpreter_source(
        &mut self,
        program: &str,
        args: &[&FactsWord],
        stdin: &Stdin,
        root: bool,
    ) {
        let Some(family) = SourceFamily::of(program) else {
            return;
        };
        let mut reads_stdin = family != SourceFamily::Deno;
        let mut inline = false;
        let mut index = 0;
        while let Some(word) = args.get(index) {
            if !literal(word) {
                // An unknown word could be a script operand.
                reads_stdin = false;
                break;
            }
            let value = word.value.as_str();
            if family == SourceFamily::Deno {
                match value {
                    // `deno eval [options] CODE`: the first non-option word.
                    "eval" => {
                        if let Some(code) = args[index + 1..]
                            .iter()
                            .find(|code| !code.value.starts_with('-'))
                            .filter(|code| literal(code))
                        {
                            self.push_interpreter_source(
                                program,
                                InterpreterSourceOrigin::Inline,
                                &code.value,
                                root.then_some(code.span),
                            );
                        }
                        return;
                    }
                    "run" => {
                        index += 1;
                        continue;
                    }
                    "-" => {
                        reads_stdin = true;
                        break;
                    }
                    _ if value.starts_with('-') => {
                        index += 1;
                        continue;
                    }
                    _ => return,
                }
            }
            if value == "-" {
                break;
            }
            if value == "--" {
                reads_stdin = args
                    .get(index + 1)
                    .is_none_or(|next| literal(next) && next.value == "-");
                break;
            }
            if value.starts_with('-') {
                match family.classify_option_word(value) {
                    OptionStep::PrintOrInlineNext => {
                        if let Some(next) = args.get(index + 1)
                            && literal(next)
                            && next.value.starts_with('-')
                        {
                            // Node `-p` / `--print` followed by another option (`-e`, `--eval`, `-r`, ...)
                            // acts as a boolean print modifier rather than consuming the flag as code.
                            index += 1;
                            continue;
                        }
                        if let Some(code) = args.get(index + 1).filter(|code| literal(code)) {
                            self.push_interpreter_source(
                                program,
                                InterpreterSourceOrigin::Inline,
                                &code.value,
                                root.then_some(code.span),
                            );
                        }
                        inline = true;
                        index += 2;
                        continue;
                    }
                    OptionStep::InlineNext => {
                        if let Some(code) = args.get(index + 1).filter(|code| literal(code)) {
                            self.push_interpreter_source(
                                program,
                                InterpreterSourceOrigin::Inline,
                                &code.value,
                                root.then_some(code.span),
                            );
                        }
                        inline = true;
                        if family == SourceFamily::Python {
                            break;
                        }
                        index += 2;
                        continue;
                    }
                    OptionStep::InlineAttached(code) => {
                        if !code.is_empty() {
                            self.push_interpreter_source(
                                program,
                                InterpreterSourceOrigin::Inline,
                                code,
                                None,
                            );
                        }
                        inline = true;
                        if family == SourceFamily::Python {
                            break;
                        }
                        index += 1;
                        continue;
                    }
                    OptionStep::RunsOtherSource => {
                        reads_stdin = false;
                        break;
                    }
                    OptionStep::ConsumesNext => {
                        index += 2;
                        continue;
                    }
                    OptionStep::Standalone => {
                        index += 1;
                        continue;
                    }
                }
            }
            // A script operand: stdin is that script's input.
            reads_stdin = false;
            break;
        }
        if inline || !reads_stdin {
            return;
        }
        let (text, origin, span) = if let Some(redirection) = stdin_redirection(stdin.simple) {
            match (redirection.kind, &redirection.heredoc) {
                (RedirectionKind::Heredoc, Some(heredoc)) => (
                    heredoc.body.clone(),
                    InterpreterSourceOrigin::Heredoc,
                    (root && heredoc.quoted).then_some(heredoc.body_span),
                ),
                (RedirectionKind::Herestring, _) if redirection.target.literal => (
                    redirection.target.value.clone(),
                    InterpreterSourceOrigin::Heredoc,
                    root.then_some(redirection.target.span),
                ),
                _ => return,
            }
        } else {
            let Producer::Stage(producer) = stdin.producer else {
                return;
            };
            let Some((text, _)) = literal_output(producer) else {
                return;
            };
            (text, InterpreterSourceOrigin::Piped, None)
        };
        self.push_interpreter_source(program, origin, &text, span);
    }

    fn push_interpreter_source(
        &mut self,
        program: &str,
        origin: InterpreterSourceOrigin,
        text: &str,
        span: Option<Span>,
    ) {
        self.interpreter_sources.push(InterpreterSourceText {
            program: program.to_string(),
            origin,
            text: text.to_string(),
            span,
        });
    }

    /// The script of a shell reading stdin: its own heredoc or here-string,
    /// an input file, or the output of a literal producer stage.
    fn stdin_script(
        &mut self,
        stdin: &Stdin,
        shell: &FactsWord,
        context: &[ExecContext],
        source: Source,
    ) {
        if let Some(redirection) = stdin_redirection(stdin.simple) {
            match redirection.kind {
                RedirectionKind::Heredoc => {
                    if let Some(heredoc) = &redirection.heredoc {
                        self.stdin_scripts.push(StdinScriptText {
                            text: heredoc.body.clone(),
                            expanded: heredoc_expands(heredoc),
                        });
                        let inner = with(context, Some(ExecContext::HeredocScript));
                        self.walk_text(&heredoc.body, &inner, Some(source.key(shell.span.start)));
                    }
                }
                RedirectionKind::Herestring => {
                    if redirection.target.literal {
                        self.stdin_scripts.push(StdinScriptText {
                            text: redirection.target.value.clone(),
                            expanded: false,
                        });
                        let inner = with(context, Some(ExecContext::StdinScript));
                        self.walk_text(
                            &redirection.target.value,
                            &inner,
                            Some(source.key(shell.span.start)),
                        );
                    } else {
                        self.gap(source, shell.span, GapKind::UnknownStdinScript);
                    }
                }
                // `bash < file`: a script file.
                _ => {}
            }
            return;
        }
        let script = match stdin.producer {
            Producer::Stage(producer) => literal_output(producer),
            Producer::Unknown => None,
        };
        match script {
            Some((text, expanded)) => {
                self.stdin_scripts.push(StdinScriptText {
                    text: text.clone(),
                    expanded,
                });
                let inner = with(context, Some(ExecContext::StdinScript));
                self.walk_text(&text, &inner, Some(source.key(shell.span.start)));
            }
            None => self.gap(source, shell.span, GapKind::UnknownStdinScript),
        }
    }

    fn walk_word(&mut self, word: &FactsWord, source: Source, context: &[ExecContext]) {
        self.walk_word_in(word, source, context, false);
    }

    /// [`Self::walk_word`] for a word that may be an array assignment's
    /// value (`array`), whose own parentheses are syntax.
    fn walk_word_in(
        &mut self,
        word: &FactsWord,
        source: Source,
        context: &[ExecContext],
        array: bool,
    ) {
        self.walk_word_globbed(word, source, context, array, true);
    }

    /// [`Self::walk_word_in`]; `globbed` is false for arithmetic text, which
    /// bash and zsh never expand as file names, so a group there (`(( (1+2)*3
    /// ))`) is no zsh glob qualifier (Sieve 2026-12-04, Vellum #26084). Its
    /// substitutions and a funsub are walked either way.
    fn walk_word_globbed(
        &mut self,
        word: &FactsWord,
        source: Source,
        context: &[ExecContext],
        array: bool,
        globbed: bool,
    ) {
        // Review of round 2 item 1 (F4), landing-2 review L10: code the
        // parser keeps as data but the shell runs in itself may move it. The
        // facts stay complete (a gap would make a consumer read the starting
        // folder instead).
        let zsh_code = globbed && zsh_glob_code(word, array);
        if zsh_code {
            // Vellum #15061: not parsed into executions; the heuristics send
            // the call to the judge.
            self.derived.zsh_qualifier_code();
        }
        if zsh_code || (!literal(word) && funsub_in_text(&word.raw)) {
            self.lose_folder();
            self.inert_at_last_cd = false;
        }
        for expansion in &word.expansions {
            let level = match expansion.kind {
                FactsExpansionKind::CommandSubstitution | FactsExpansionKind::Backtick => {
                    ExecContext::CommandSubstitution
                }
                FactsExpansionKind::ProcessInput | FactsExpansionKind::ProcessOutput => {
                    ExecContext::ProcessSubstitution
                }
            };
            let inner = with(context, Some(level));
            // D-10: a substitution is a subshell; it never lends the parent
            // an assumed folder (landing-2 review L5: nor its flag).
            let assumed_cwd = self.assumed_cwd.clone();
            let inert_at_last_cd = self.inert_at_last_cd;
            let parent_vars = self.forget_for_subshell_body(std::slice::from_ref(&expansion.body));
            self.walk_list(&expansion.body, source, &inner);
            if let Some(vars) = parent_vars {
                self.path_vars = vars;
            }
            self.assumed_cwd = assumed_cwd;
            self.inert_at_last_cd = inert_at_last_cd;
        }
    }

    fn walk_redirection(
        &mut self,
        redirection: &FactsRedirection,
        heredoc_consumed: bool,
        source: Source,
        context: &[ExecContext],
    ) {
        self.walk_word(&redirection.target, source, context);
        // D7 (`judge-standing-grants.md`): record every write-kind redirect
        // BEFORE the literal target filter so non-literal, glob, and ambiguous
        // `>&` targets are never silently dropped.
        let target_is_literal = literal(&redirection.target);
        let is_write_kind = match redirection.kind {
            RedirectionKind::Output
            | RedirectionKind::Clobber
            | RedirectionKind::Append
            | RedirectionKind::CombinedOutput
            | RedirectionKind::CombinedAppend
            | RedirectionKind::ReadWrite => true,
            RedirectionKind::DuplicateOutput => {
                !target_is_literal
                    || !(redirection.target.value == "-"
                        || (!redirection.target.value.is_empty()
                            && redirection.target.value.bytes().all(|b| b.is_ascii_digit())))
            }
            _ => false,
        };
        if is_write_kind {
            self.derived.raw_write_redirect(
                redirection.kind,
                &redirection.target.raw,
                &redirection.target.value,
                target_is_literal,
            );
        }
        let file_target = !matches!(
            redirection.kind,
            RedirectionKind::Heredoc
                | RedirectionKind::Herestring
                | RedirectionKind::DuplicateInput
                | RedirectionKind::DuplicateOutput
        );
        // Quill #24815 item 1: a literal target that starts with `~` was
        // quoted or escaped (an unquoted `~/` word is never literal), so the
        // shell opens a file under a folder named `~`. Readers of
        // `redirect_targets` expand a leading `~/` to the home folder, so a
        // write is kept apart and read only as written, and an input is
        // recorded below as `./~/…`.
        let tilde_literal =
            literal(&redirection.target) && redirection.target.value.starts_with('~');
        if file_target
            && redirection.heredoc.is_none()
            && literal(&redirection.target)
            && !tilde_literal
            && derived::literal_target_path(&redirection.target.raw, &redirection.target.value)
        {
            self.derived
                .redirect(redirection.kind, &redirection.target.value);
            if redirection.kind == RedirectionKind::Input {
                self.derived.file_read(&redirection.target.value);
            }
        } else if file_target
            && redirection.heredoc.is_none()
            && !literal(&redirection.target)
            && self.read_vars_allowed(context)
            && matches!(
                redirection.kind,
                RedirectionKind::Input | RedirectionKind::ReadWrite
            )
            && let Some(resolved_target) = self.resolved_read_operand(&redirection.target, context)
            && derived::literal_or_tilde_or_class_glob_path(&resolved_target)
        {
            self.derived.redirect(redirection.kind, &resolved_target);
            if redirection.kind == RedirectionKind::Input {
                self.derived.file_read(&resolved_target);
            }
        } else if file_target
            && redirection.heredoc.is_none()
            && !literal(&redirection.target)
            && this_shells_variables(context)
            && let Some(resolved_target) = self.resolved_operand(&redirection.target)
            && derived::literal_target_path(&resolved_target, &resolved_target)
        {
            self.derived.redirect(redirection.kind, &resolved_target);
            if redirection.kind == RedirectionKind::Input {
                self.derived.file_read(&resolved_target);
            }
        } else if file_target
            && redirection.heredoc.is_none()
            && crate::file_effects::redirect_effect(redirection.kind, &redirection.target.value)
                .is_some()
            && let Some(pattern) = derived::unlisted_target_reading(
                &redirection.target.raw,
                &redirection.target.value,
                literal(&redirection.target),
                redirection.target.expansions.is_empty() && !redirection.target.home_tilde,
            )
        {
            // judge-glob-redirect-state (Vellum #24645, P1/P4): a write whose
            // target is a glob or a quoted name with special characters is
            // kept apart, for the protected-file and owner-mode checks only.
            self.derived
                .unlisted_write(redirection.kind, &redirection.target.value, pattern);
        }
        // V1-H3 (V15): literal/class-glob input redirects containing balanced
        // `[...]` (e.g. `< /home/agent/.config/mw-decoy.[e]nv`) that
        // `literal_target_path` skips to keep write targets in
        // `unlisted_write_targets`.
        if file_target
            && redirection.heredoc.is_none()
            && matches!(
                redirection.kind,
                RedirectionKind::Input | RedirectionKind::ReadWrite
            )
            && !tilde_literal
            && redirection.target.expansions.is_empty()
            && !redirection.target.home_tilde
            && redirection.target.value.contains('[')
            && !derived::literal_target_path(&redirection.target.raw, &redirection.target.value)
            && derived::input_redirect_target_path(
                &redirection.target.raw,
                &redirection.target.value,
            )
        {
            self.derived
                .redirect(redirection.kind, &redirection.target.value);
            if redirection.kind == RedirectionKind::Input {
                self.derived.file_read(&redirection.target.value);
            }
        }
        // Quill #24832 item 2: a quoted `~` input still reads a file (the
        // credential-read row and the judge's referenced files use it), named
        // from the working folder so no reader expands it.
        if file_target
            && redirection.heredoc.is_none()
            && tilde_literal
            && matches!(
                redirection.kind,
                RedirectionKind::Input | RedirectionKind::ReadWrite
            )
            && derived::input_redirect_target_path(
                &redirection.target.raw,
                &redirection.target.value,
            )
        {
            let path = format!("./{}", redirection.target.value);
            self.derived.redirect(redirection.kind, &path);
            if redirection.kind == RedirectionKind::Input {
                self.derived.file_read(&path);
            }
        }
        // Unquoted `~/` or `~user/` input redirects (`tr ... < ~/.env`,
        // `cat < ~agent/.config/mw-decoy.[e]nv`) are non-literal, so record
        // them as input/read targets when HOME is unchanged in this shell or
        // inside a local `ShellCString` (`V4-H5`).
        if file_target
            && redirection.heredoc.is_none()
            && !literal(&redirection.target)
            && redirection.target.expansions.is_empty()
            && !self.home_unknown
            && home_of_read_shell(context)
            && matches!(
                redirection.kind,
                RedirectionKind::Input | RedirectionKind::ReadWrite
            )
            && (redirection.target.home_tilde
                || crate::credential_paths::strip_tilde_user_prefix(&redirection.target.value)
                    .is_some())
            && derived::input_redirect_target_path(
                &redirection.target.raw,
                &redirection.target.value,
            )
        {
            self.derived
                .redirect(redirection.kind, &redirection.target.value);
            if redirection.kind == RedirectionKind::Input {
                self.derived.file_read(&redirection.target.value);
            }
        }
        // Wave 11.3 (R29) + V1-H3 (V15) + V4-H5 (Y09a): `$HOME/...` /
        // `${HOME}/...` / `%USERPROFILE%/...` input/readwrite redirects
        // (including class-globbed basenames and inside `bash -c` payloads)
        // expand to a home path when HOME is unchanged; record normalized to
        // `~/...`.
        if file_target
            && redirection.heredoc.is_none()
            && !self.home_unknown
            && home_of_read_shell(context)
            && matches!(
                redirection.kind,
                RedirectionKind::Input | RedirectionKind::ReadWrite
            )
            && let Some(home_rel) = Self::home_env_redirect_tail(&redirection.target)
            && derived::input_redirect_target_path(home_rel, home_rel)
        {
            let path = format!("~/{home_rel}");
            self.derived.redirect(redirection.kind, &path);
            if redirection.kind == RedirectionKind::Input {
                self.derived.file_read(&path);
            }
        }
        // V3-H5 (X06): input-redirect targets containing command substitutions
        // (`< "$(printf ...)"`, `< $(echo ...)`) must not be silently dropped.
        // Fold static `echo`/`printf` substitutions into their path; otherwise
        // record the opaque substitution target for downstream read inspection.
        if file_target
            && redirection.heredoc.is_none()
            && matches!(
                redirection.kind,
                RedirectionKind::Input | RedirectionKind::ReadWrite
            )
            && !redirection.target.expansions.is_empty()
        {
            if let Some(folded) = self.eval_input_redirect_subst(&redirection.target, context) {
                self.derived.redirect(redirection.kind, &folded);
                if redirection.kind == RedirectionKind::Input {
                    self.derived.file_read(&folded);
                }
            } else {
                let raw_val = redirection.target.value.trim();
                if !raw_val.is_empty() && !raw_val.starts_with('-') {
                    self.derived.redirect(redirection.kind, raw_val);
                    if redirection.kind == RedirectionKind::Input {
                        self.derived.file_read(raw_val);
                    }
                }
            }
        }
        // Landing-2 review L1: bash 5.3 expands a builtin's heredoc in this
        // shell, so a funsub in an unquoted body may move it (any program,
        // on purpose). Before the substitutions are walked, so their restore
        // can't undo it; no gap.
        if let Some(heredoc) = &redirection.heredoc
            && !heredoc.quoted
            && funsub_in_text(&heredoc.body)
        {
            self.lose_folder();
            self.inert_at_last_cd = false;
        }
        if let Some(heredoc) = &redirection.heredoc
            && !heredoc_consumed
        {
            let inner = with(context, Some(ExecContext::CommandSubstitution));
            // Landing-2 review L6: like a word's, a body's substitutions are
            // subshells; they never lend the parent a folder or its flag.
            let assumed_cwd = self.assumed_cwd.clone();
            let inert_at_last_cd = self.inert_at_last_cd;
            for substitution in &heredoc.substitutions {
                // Neon (Orchestrator #26827): nor its path variables.
                let parent_vars = self.forget_for_subshell_body(std::slice::from_ref(substitution));
                self.walk_list(substitution, source, &inner);
                if let Some(vars) = parent_vars {
                    self.path_vars = vars;
                }
                self.assumed_cwd = assumed_cwd.clone();
                self.inert_at_last_cd = inert_at_last_cd;
            }
        }
    }

    /// Derived facts of a resolved program word and its arguments: a literal
    /// `cd` moves the current directory, readers read their file operands,
    /// and a path-invoked script is executed (T7.1).
    fn derive_from_program(
        &mut self,
        word: &FactsWord,
        args: &[&FactsWord],
        context: &[ExecContext],
    ) {
        let program = normalize_program(&word.value);
        let values = word_values(args);
        // The hop fix, review F3: the parser reads `repeat N do …` and
        // `repeat N { …` as words, so the `done` or `}` closing that body
        // reaches here as a program (a parsed loop or group never does). The
        // body may have run any number of times, zero included, so the
        // folder after it is not known (`repeat 0 do true; cd X; done`).
        // Review 2 (finding 1): as for a parsed loop (D-10), a body that
        // moved the folder runs its later rounds somewhere else, so nothing
        // in it has a known folder (`cd /x && repeat 2 do rmdir y; cd ..;
        // done`). A `{` body's `}` stops the parse instead (Malformed).
        if matches!(program.as_str(), "done" | "}") {
            if let Some((first_execution, first_may_run, local_cwd, assumed_cwd)) =
                self.flat_bodies.pop()
                && (self.local_cwd != local_cwd || self.assumed_cwd != assumed_cwd)
            {
                for (_, execution) in &mut self.executions[first_execution..] {
                    execution.cd_base = CdBase::Unknown;
                }
                self.derived.may_run_bases_unknown_from(first_may_run);
            }
            self.lose_folder();
        }
        // zsh's precommand modifiers run the command after them in this
        // shell, and the walker does not read through them: `noglob cd /x`,
        // `nocorrect cd /x` and `- cd /x` move the folder (measured in zsh
        // 5.9, 2026-11-10). Review of round 2 item 1 (F3): `-` runs any
        // builtin in this shell (`- emulate sh -c 'cd Y'`, `- trap 'cd Y'
        // DEBUG`, measured), so it loses the folder whatever follows it.
        if program == "-"
            || (matches!(program.as_str(), "noglob" | "nocorrect")
                && values.iter().any(|value| {
                    matches!(
                        *value,
                        "cd" | "chdir"
                            | "pushd"
                            | "popd"
                            | "builtin"
                            | "command"
                            | "eval"
                            | "source"
                            | "."
                    )
                }))
        {
            self.lose_folder();
        }
        self.note_precommand(&program, args);
        // Review F4 (2026-11-10): `cd`, `chdir`, `pushd` or `popd` as a plain
        // argument of another program, or as the first word of one, can
        // move this shell in ways the walker does not read (`jobs -x cd X`,
        // `mapfile -C 'cd X'`, `emulate sh -c 'cd X'`, measured in bash 5.3.9
        // and zsh 5.9). It only takes the command off the cd-only list; the
        // folder answer stays what it was. Fix F, review 3 (Sieve #16938)
        // reverses that for `repeat 1 cd X` and `emulate sh -c 'cd X'`, which
        // move zsh 5.9 (fn-steer-probe-20261116h2): `note_precommand` loses
        // the folder after them.
        if program != "cd"
            && values.iter().any(|value| {
                matches!(
                    value.split_whitespace().next(),
                    Some("cd" | "chdir" | "pushd" | "popd")
                )
            })
        {
            self.moved_otherwise = true;
        }
        // Wren #14629 (1): `set` is inert only with its plain options;
        // `set -r`, `set -o restricted`, `set -P` and any other form can make
        // a later `cd` fail or land elsewhere.
        if program == "set" && !plain_set_operands(args) {
            self.redefine_cd();
        }
        // Wren #14629 (2): a declaration that sets what a command word runs.
        // The name comes from the raw text when the word is not literal
        // (`typeset functions[cd]=…`, `export POSIXLY_CORRECT=$V`; delta
        // review D2, measured).
        if matches!(
            program.as_str(),
            "export" | "declare" | "typeset" | "local" | "readonly" | "integer" | "float"
        ) && args.iter().any(|word| {
            let text = if literal(word) {
                word.value.as_str()
            } else {
                word.raw.trim_start_matches(['\'', '"'])
            };
            changes_shell_commands(text.split_once('=').map_or(text, |(name, _)| name))
        }) {
            self.redefine_cd();
        }
        if powershell_moves_folder(&program) {
            self.lose_folder();
        }
        // `chdir` is zsh's other name for `cd` (measured the same day).
        if matches!(program.as_str(), "pushd" | "popd" | "builtin" | "chdir") {
            if program == "pushd" {
                let target = values
                    .iter()
                    .find(|v| {
                        !v.starts_with('-') && !v.starts_with('+') && derived::literal_path(v)
                    })
                    .map(|dir| derived::in_directory(self.cwd.as_deref(), dir));
                self.dir_stack.push(self.cwd.clone());
                self.cwd = target;
            } else if program == "popd" {
                self.cwd = self.dir_stack.pop().flatten();
            }
            self.local_cwd = None;
            self.assumed_cwd = None;
            self.folder_may_move = true;
            self.moved_otherwise = true;
        }
        if program == "cd" {
            self.folder_may_move = true;
            match cd_operand_word_refs(args) {
                Some(target)
                    if literal(target)
                        && target.value.starts_with('/')
                        && derived::literal_path(&target.value)
                        && unambiguous_cd_path(&target.value) =>
                {
                    self.literal_cd_targets.push(target.value.clone());
                }
                _ => self.moved_otherwise = true,
            }
            self.cwd = derived::cd_target(self.cwd.as_deref(), &values);
            self.local_cwd = None;
            // A literal `cd X` sets it again once its list operator is known.
            self.assumed_cwd = None;
            return;
        }
        // Round 2 (Vellum #15034, R4r5 (a)) + V1-H4 + V2-H2/H3/H7 + V4-H5/H6:
        // a reader's operand that resolves through a recorded path variable,
        // home-relative path/array variable, embedded `-v k=$var`, or `~/`/`~user/`
        // is read as that path.
        let resolved: Vec<Option<String>> = args
            .iter()
            .map(|arg| {
                (!literal(arg) && self.read_vars_allowed(context))
                    .then(|| self.resolved_read_operand(arg, context))
                    .flatten()
                    .or_else(|| {
                        (!literal(arg)
                            && arg.expansions.is_empty()
                            && !self.home_unknown
                            && home_of_read_shell(context)
                            && (arg.home_tilde
                                || crate::credential_paths::strip_tilde_user_prefix(&arg.value)
                                    .is_some()))
                        .then(|| arg.value.clone())
                    })
            })
            .collect();
        let read_values: Vec<&str> = values
            .iter()
            .zip(&resolved)
            .map(|(value, path)| path.as_deref().unwrap_or(value))
            .collect();
        let read_base = self.current_read_base().map(str::to_owned);
        let canonical_prog = super::wrappers::canonical_program_name_slice(&program);
        for file in derived::reader_operands(canonical_prog, &read_values) {
            self.record_file_read_with_base(file, read_base.as_deref());
        }
        if matches!(canonical_prog, "awk" | "gawk" | "mawk" | "nawk") {
            for file in derived::awk_getline_read_paths(&read_values) {
                self.record_file_read_with_base(&file, read_base.as_deref());
            }
        }
        if canonical_prog == "find" {
            for file in derived::find_exec_read_paths(&read_values) {
                self.record_file_read_with_base(&file, read_base.as_deref());
            }
        }
        if word.value.contains('/')
            && derived::literal_path(&word.value)
            && derived::has_script_extension(&word.value)
        {
            let path = derived::in_directory(self.cwd.as_deref(), &word.value);
            self.derived.script(path);
            self.derived.script_word(&word.value, false);
        }
    }

    fn current_read_base(&self) -> Option<&str> {
        self.wrapper_cd_base
            .as_deref()
            .or(self.local_cwd.as_deref().filter(|d| !d.is_empty()))
            .or(self.assumed_cwd.as_deref())
            .or(self.cwd.as_deref())
    }

    fn record_file_read_with_base(&mut self, file: &str, read_base: Option<&str>) {
        self.derived.file_read(file);
        if !file.starts_with('/')
            && !file.starts_with("~/")
            && let Some(base) = read_base
            && base.starts_with('/')
        {
            let resolved = derived::in_directory(Some(base), file);
            if resolved != file {
                self.derived.file_read_resolved_only(&resolved);
            }
        }
    }

    /// F5: keeps `path_vars` for the active tracked scope (`(1, 1)` top-level,
    /// or scoped inside subshells, brace groups, `eval`, and `ShellCString`).
    /// Leading plain assignments of literal absolute paths, `$HOME`/`~/`/`~user/`
    /// paths & arrays (`V2-H2`/`V2-H3`), and short suffix fragments (`Y09b`)
    /// are recorded; any later statement that could set a variable drops
    /// provenance for affected names.
    fn track_path_vars(&mut self, pipeline: &FactsPipeline, can_bind: bool) {
        if self.path_vars.is_none() {
            return;
        }
        if (self.nesting, self.list_depth) != self.track_vars_scope {
            // Nested lists are walked inside a statement the active scope
            // already judged; their own assignments made it drop provenance.
            return;
        }
        if can_bind
            && let [FactsCommand::Simple(simple)] = pipeline.commands.as_slice()
            && simple.program.is_none()
            && !simple.assignments.is_empty()
            && simple.args.is_empty()
            && simple.redirections.is_empty()
        {
            // Landing-2 review L3/L4: a statement run in the background
            // (`D=/a &` assigns in a child), an `IFS` assignment (it splits an
            // unquoted `$D/…` into other words), a subscript assignment (zsh's
            // `D[1]=x` changes a scalar) and a value that may itself assign
            // (`T=$((D=7))`, `T=${ D=…; }`) leave nothing resolvable.
            if simple.assignments.iter().any(|assignment| {
                assignment.name == "IFS"
                    || assignment.name.contains('[')
                    || may_assign_in_word(&assignment.value, assignment.array)
            }) {
                self.path_vars = None;
                return;
            }
            let mut home_unknown = self.home_unknown;
            let Some(vars) = self.path_vars.as_mut() else {
                return;
            };
            for assignment in &simple.assignments {
                if assignment.name == "HOME" {
                    home_unknown = true;
                    self.home_unknown = true;
                    vars.remove(&assignment.name);
                    continue;
                }
                // Landing-2 review L4: a name the shell sets itself (`_`,
                // `PWD` after a cd, `LINENO`, `RANDOM`, …) never keeps it.
                if shell_managed_name(&assignment.name) {
                    vars.remove(&assignment.name);
                    continue;
                }
                let value = &assignment.value;
                // Whitespace would split an unquoted use into several words.
                if assignment.array {
                    if let Some(elems) = parse_literal_array_elements(&value.raw) {
                        vars.insert_array(assignment.name.clone(), elems);
                    } else if !home_unknown
                        && let Some(elems) = parse_home_array_elements(&value.raw)
                    {
                        vars.insert_home_array(assignment.name.clone(), elems);
                    } else {
                        vars.remove(&assignment.name);
                    }
                } else if literal(value)
                    && value.value.starts_with('/')
                    && !value.value.chars().any(char::is_whitespace)
                    && derived::literal_path(&value.value)
                {
                    vars.insert_path(assignment.name.clone(), value.value.clone());
                } else if literal(value)
                    && !value.value.is_empty()
                    && value.value.bytes().all(|b| b.is_ascii_digit())
                    && let Ok(idx) = value.value.parse::<usize>()
                {
                    vars.insert_int(assignment.name.clone(), idx);
                } else if let Some(path) = Self::resolve_with(vars, value) {
                    // Round 2 (Vellum #15034, R4r5 (a)): `R=$SP/sub` after a
                    // recorded `SP=/abs`; the shell assigns in order, so an
                    // earlier name of the same statement counts too.
                    vars.insert_path(assignment.name.clone(), path);
                } else if !home_unknown
                    && let Some(home_path) = Self::extract_home_assignment_path(value)
                {
                    // V2-H3: track `$HOME/...`, `${HOME}/...`, `~/...`, and
                    // `~user/...` assignments for read resolution.
                    vars.insert_home_path(assignment.name.clone(), home_path);
                } else if !home_unknown
                    && let Some(home_path) = Self::resolve_read_word(vars, value, true, true)
                {
                    if home_path.starts_with('/') && derived::literal_path(&home_path) {
                        vars.insert_path(assignment.name.clone(), home_path);
                    } else {
                        vars.insert_home_path(assignment.name.clone(), home_path);
                    }
                } else if literal(value)
                    && !value.value.is_empty()
                    && value.value.len() <= 128
                    && !value.value.chars().any(char::is_whitespace)
                {
                    // V4-H6 (Y09b): remember short literal suffix fragments
                    // (e.g. `e=".env"`) for read-operand concatenation.
                    vars.insert_fragment(assignment.name.clone(), value.value.clone());
                } else {
                    vars.remove(&assignment.name);
                }
            }
            return;
        }
        // Plain top-level `export NAME=VALUE ...` statements (optional `--`,
        // no redirections, no prefix assignments, no options like `-n`/`-f`/`-p`):
        // all RHS values expand before the builtin applies any assignments.
        if can_bind
            && let [FactsCommand::Simple(simple)] = pipeline.commands.as_slice()
            && simple
                .program
                .as_ref()
                .is_some_and(|w| literal(w) && w.value == "export")
            && simple.assignments.is_empty()
            && simple.redirections.is_empty()
            && !simple.args.is_empty()
        {
            let mut arg_iter = simple.args.iter().peekable();
            if arg_iter
                .peek()
                .is_some_and(|w| literal(w) && w.value == "--")
            {
                arg_iter.next();
            }
            let export_args: Vec<&FactsWord> = arg_iter.collect();
            let all_plain_exports = !export_args.is_empty()
                && export_args.iter().all(|arg| {
                    !may_assign_in_word(arg, false)
                        && (!literal(arg) || !arg.value.starts_with('-'))
                        && arg.raw.split_once('=').is_some_and(|(lhs, _)| {
                            let name = lhs.trim_start_matches(['"', '\'']);
                            !name.contains('[')
                                && !name.ends_with('+')
                                && is_valid_var_name(name)
                                && name != "IFS"
                        })
                });
            if all_plain_exports {
                let mut home_unknown = self.home_unknown;
                if let Some(vars) = self.path_vars.as_mut() {
                    let before = (export_args.len() > 1).then(|| vars.clone());
                    for arg in export_args {
                        let Some((raw_lhs, raw_rhs)) = arg.raw.split_once('=') else {
                            continue;
                        };
                        let name = raw_lhs.trim_start_matches(['"', '\'']);
                        if name == "HOME" {
                            home_unknown = true;
                            self.home_unknown = true;
                            vars.remove(name);
                            continue;
                        }
                        if shell_managed_name(name) {
                            vars.remove(name);
                            continue;
                        }
                        if !arg.expansions.is_empty() {
                            vars.remove(name);
                            continue;
                        }
                        let val_rhs = arg.value.split_once('=').map(|(_, rhs)| rhs).unwrap_or("");
                        let rhs_word = FactsWord {
                            raw: raw_rhs.to_string(),
                            value: val_rhs.to_string(),
                            literal: arg.literal,
                            home_tilde: raw_rhs.starts_with("~/")
                                || raw_rhs.starts_with("\"~/")
                                || raw_rhs.starts_with("'~/"),
                            expansions: Vec::new(),
                            span: arg.span,
                        };
                        if literal(&rhs_word)
                            && rhs_word.value.starts_with('/')
                            && !rhs_word.value.chars().any(char::is_whitespace)
                            && derived::literal_path(&rhs_word.value)
                        {
                            vars.insert_path(name.to_string(), rhs_word.value);
                        } else if literal(&rhs_word)
                            && !rhs_word.value.is_empty()
                            && rhs_word.value.bytes().all(|b| b.is_ascii_digit())
                            && let Ok(idx) = rhs_word.value.parse::<usize>()
                        {
                            vars.insert_int(name.to_string(), idx);
                        } else if let Some(path) =
                            Self::resolve_with(before.as_ref().unwrap_or(vars), &rhs_word)
                        {
                            vars.insert_path(name.to_string(), path);
                        } else if !home_unknown
                            && let Some(home_path) = Self::extract_home_assignment_path(&rhs_word)
                        {
                            vars.insert_home_path(name.to_string(), home_path);
                        } else if !home_unknown
                            && let Some(home_path) = Self::resolve_read_word(
                                before.as_ref().unwrap_or(vars),
                                &rhs_word,
                                true,
                                true,
                            )
                        {
                            if home_path.starts_with('/') && derived::literal_path(&home_path) {
                                vars.insert_path(name.to_string(), home_path);
                            } else {
                                vars.insert_home_path(name.to_string(), home_path);
                            }
                        } else if literal(&rhs_word)
                            && !rhs_word.value.is_empty()
                            && rhs_word.value.len() <= 128
                            && !rhs_word.value.chars().any(char::is_whitespace)
                        {
                            vars.insert_fragment(name.to_string(), rhs_word.value);
                        } else {
                            vars.remove(name);
                        }
                    }
                }
                return;
            }
        }
        self.leading_assignments = false;
        // Batch item 2 (a): a compound forgets only what it may set.
        let mut effects = VarEffects::default();
        for command in &pipeline.commands {
            command_var_effects(command, &mut effects, false);
        }
        if effects.all {
            self.path_vars = None;
        } else if let Some(vars) = self.path_vars.as_mut() {
            for name in &effects.names {
                vars.remove(name);
            }
        }
    }

    /// Neon (Orchestrator #26775, #26827): a body that runs in a subshell
    /// (`( … )`, `$( … )`, backticks, `<( … )`, `>( … )`, and a substitution
    /// in an unquoted here-document's body) never lends the parent its
    /// assignments, so [`compound_var_effects`] and [`may_assign_in_word`]
    /// forget nothing for after it. While it runs, though, its own
    /// assignments count: `RD=/a; ( RD=-f; sed -i 's/x/y/' $RD p.sed f )`
    /// runs `sed -f`, never `sed /a`. [`Self::track_path_vars`] reads only the
    /// outermost list, so the body forgets, for its walk, what the brace rule
    /// says it may set (before its first use, as a brace body does). Returns
    /// the parent's values to restore after the body; `None` when the body
    /// sets nothing.
    fn forget_for_subshell_body(&mut self, bodies: &[FactsList]) -> Option<Option<TrackedVars>> {
        self.path_vars.as_ref()?;
        let mut effects = VarEffects::default();
        'bodies: for body in bodies {
            for pipeline in &body.pipelines {
                for command in &pipeline.commands {
                    command_var_effects(command, &mut effects, true);
                    if effects.all {
                        break 'bodies;
                    }
                }
            }
        }
        if !effects.all && effects.names.is_empty() {
            return None;
        }
        let parent = self.path_vars.clone();
        if effects.all {
            self.path_vars = None;
        } else if let Some(vars) = self.path_vars.as_mut() {
            for name in &effects.names {
                vars.remove(name);
            }
        }
        Some(parent)
    }

    /// F5: a word that is exactly `$NAME/…` or `${NAME}/…` (optionally in
    /// double quotes) with a literal tail, resolved through `path_vars`.
    fn resolved_path(&self, word: &FactsWord) -> Option<String> {
        Self::resolve_with(self.path_vars.as_ref()?, word)
    }

    /// Round 3 (C1, Vellum #15269): a `~/` word this shell expands with the
    /// user's own home folder. Not in a text another shell, host or a later
    /// function call expands, and not once `HOME` may have changed.
    fn home_program(&self, word: &FactsWord, context: &[ExecContext]) -> bool {
        word.home_tilde && !self.home_unknown && home_of_this_shell(context)
    }

    fn read_vars_allowed(&self, context: &[ExecContext]) -> bool {
        this_shells_variables(context) || (self.shell_c_local_vars && home_of_read_shell(context))
    }

    fn extract_home_assignment_path(word: &FactsWord) -> Option<String> {
        if !word.expansions.is_empty() || word.value.chars().any(char::is_whitespace) {
            return None;
        }
        // `~/` or `~user/` assignment (quoted or unquoted, e.g. `p=~/.env`, `p='~agent/.config/mw-decoy.env'`).
        if (word.home_tilde
            || word.value.starts_with("~/")
            || crate::credential_paths::strip_tilde_user_prefix(&word.value).is_some())
            && derived::literal_or_tilde_or_class_glob_path(&word.value)
        {
            return Some(word.value.clone());
        }
        // `$HOME/...` or `${HOME}/...` or bare `$HOME`/`${HOME}` (quoted or unquoted).
        if !literal(word) {
            if let Some(tail) = Self::home_env_redirect_tail(word)
                && derived::literal_or_class_glob_path(tail)
            {
                return Some(format!("~/{tail}"));
            }
            if matches!(word.value.as_str(), "$HOME" | "${HOME}") {
                return Some("~".to_string());
            }
        }
        None
    }

    /// Resolve a read-side operand through `path_vars`, supporting absolute
    /// paths, `$HOME`/`~/`/`~user/` paths and arrays (`V2-H2`/`V2-H3`),
    /// embedded `k=$var` / `-vk=$var` option words (`V1-H4`), ANSI-C `$'...'`
    /// (`V4-H5` / `Y09a`), and `$p$e` path+fragment concatenation (`V4-H6` /
    /// `Y09b`). Bare direct `$HOME/foo` without tracked variables or ANSI-C
    /// stays unresolved here so `files_read` preserves existing invariants.
    fn resolved_read_operand(&self, word: &FactsWord, context: &[ExecContext]) -> Option<String> {
        if let Some(exact) = self.resolved_operand(word) {
            return Some(exact);
        }
        let vars = self.path_vars.as_ref()?;
        let allow_home = !self.home_unknown && home_of_read_shell(context);
        Self::resolve_read_word(vars, word, allow_home, false)
    }

    /// V4-H6 (`Y09b`): when `eval` receives a double-quoted non-literal
    /// command string built from tracked variables (`eval "cat $p$e"`),
    /// resolve only tracked read operands without altering `executions`,
    /// `gaps`, or folder-loss behavior.
    fn record_eval_var_reads(&mut self, carried_words: &[&FactsWord], context: &[ExecContext]) {
        if !self.read_vars_allowed(context)
            || carried_words.iter().any(|w| !w.expansions.is_empty())
        {
            return;
        }
        let Some(vars) = self.path_vars.as_ref() else {
            return;
        };
        let allow_home = !self.home_unknown && home_of_read_shell(context);
        let joined: String = carried_words
            .iter()
            .map(|w| {
                let raw = w.raw.as_str();
                if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
                    raw[1..raw.len() - 1]
                        .replace("\\\"", "\"")
                        .replace("\\\\", "\\")
                } else {
                    raw.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join(" ");
        let read_base = self.current_read_base().map(str::to_owned);
        let mut collected: Vec<String> = Vec::new();
        for stage in joined.split([';', '|', '&', '\n']) {
            let tokens: Vec<&str> = stage.split_whitespace().collect();
            if tokens.len() < 2 {
                continue;
            }
            let prog = super::wrappers::canonical_program_name_slice(tokens[0]);
            let resolved_args: Vec<String> = tokens[1..]
                .iter()
                .map(|tok| {
                    Self::resolve_read_raw(vars, tok, allow_home, false)
                        .unwrap_or_else(|| (*tok).to_string())
                })
                .collect();
            let arg_refs: Vec<&str> = resolved_args.iter().map(String::as_str).collect();
            for file in derived::reader_operands(prog, &arg_refs) {
                collected.push(file.to_string());
            }
            // Input redirects inside eval string (`eval "cat < $p$e"`).
            for (idx, tok) in tokens.iter().enumerate() {
                if *tok == "<"
                    && let Some(target) = tokens.get(idx + 1)
                    && let Some(res) = Self::resolve_read_raw(vars, target, allow_home, false)
                {
                    collected.push(res);
                } else if let Some(target) = tok.strip_prefix('<')
                    && !target.is_empty()
                    && !target.starts_with('<')
                    && let Some(res) = Self::resolve_read_raw(vars, target, allow_home, false)
                {
                    collected.push(res);
                }
            }
        }
        for file in collected {
            self.record_file_read_with_base(&file, read_base.as_deref());
        }
    }

    fn resolve_read_word(
        vars: &TrackedVars,
        word: &FactsWord,
        allow_home: bool,
        allow_direct_home: bool,
    ) -> Option<String> {
        if literal(word) || !word.expansions.is_empty() {
            return None;
        }
        let raw = word.raw.as_str();
        // Embedded assignment-like option operands: `k=$p`, `k="$p"`, `-vk=$p`,
        // `if="$p"`, `--file=$p` (`V1-H4`).
        if let Some((lhs, rhs)) = raw.split_once('=')
            && !lhs.is_empty()
            && !lhs.contains(['$', '\'', '"', '`', ' ', '\t'])
            && rhs.contains('$')
            && let Some(resolved_rhs) =
                Self::resolve_read_raw(vars, rhs, allow_home, allow_direct_home)
        {
            return Some(format!("{lhs}={resolved_rhs}"));
        }
        Self::resolve_read_raw(vars, raw, allow_home, allow_direct_home)
    }

    fn lookup_var_base<'a>(
        vars: &'a TrackedVars,
        name: &str,
        was_braced: bool,
        allow_home: bool,
    ) -> Option<&'a str> {
        if was_braced
            && let Some((arr_name, bracket_rest)) = name.split_once('[')
            && let Some(subscript) = bracket_rest.strip_suffix(']')
        {
            if !is_valid_var_name(arr_name) {
                return None;
            }
            let sub = subscript.trim();
            let idx = if !sub.is_empty() && sub.bytes().all(|b| b.is_ascii_digit()) {
                sub.parse::<usize>().ok()?
            } else {
                let var_name = sub
                    .strip_prefix("${")
                    .and_then(|s| s.strip_suffix('}'))
                    .or_else(|| sub.strip_prefix('$'))
                    .unwrap_or(sub);
                if !is_valid_var_name(var_name) {
                    return None;
                }
                *vars.ints.get(var_name)?
            };
            return vars
                .arrays
                .get(arr_name)
                .and_then(|a| a.get(idx))
                .and_then(|v| v.as_deref())
                .or_else(|| {
                    allow_home
                        .then(|| {
                            vars.home_arrays
                                .get(arr_name)
                                .and_then(|a| a.get(idx))
                                .and_then(|v| v.as_deref())
                        })
                        .flatten()
                });
        }
        if !is_valid_var_name(name) {
            return None;
        }
        vars.paths.get(name).map(String::as_str).or_else(|| {
            allow_home
                .then(|| vars.home_paths.get(name).map(String::as_str))
                .flatten()
        })
    }

    fn resolve_read_raw(
        vars: &TrackedVars,
        raw: &str,
        allow_home: bool,
        allow_direct_home: bool,
    ) -> Option<String> {
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Quote {
            None,
            Single,
            Double,
        }
        let mut quote = Quote::None;
        let bytes = raw.as_bytes();
        let mut i = 0usize;
        let mut out = String::new();
        let mut saw_base = false;
        let mut saw_tracked_var = false;
        let mut saw_direct_home = false;
        let mut saw_ansi_c = false;

        while i < bytes.len() {
            let b = bytes[i];
            match (quote, b) {
                (Quote::None, b'"') => {
                    quote = Quote::Double;
                    i += 1;
                    continue;
                }
                (Quote::Double, b'"') => {
                    quote = Quote::None;
                    i += 1;
                    continue;
                }
                (Quote::None, b'\'') => {
                    quote = Quote::Single;
                    i += 1;
                    continue;
                }
                (Quote::Single, b'\'') => {
                    quote = Quote::None;
                    i += 1;
                    continue;
                }
                (Quote::Single, _) => {
                    let ch = raw[i..].chars().next()?;
                    if ch.is_whitespace() {
                        return None;
                    }
                    out.push(ch);
                    i += ch.len_utf8();
                    continue;
                }
                (Quote::None | Quote::Double, b'$') => {
                    // ANSI-C `$'...'` outside double quotes: decode directly.
                    if quote == Quote::None && bytes.get(i + 1) == Some(&b'\'') {
                        let rest = &raw[i + 2..];
                        let mut j = 0usize;
                        let rb = rest.as_bytes();
                        while j < rb.len() {
                            if rb[j] == b'\'' {
                                break;
                            }
                            if rb[j] == b'\\' && j + 1 < rb.len() {
                                match rb[j + 1] {
                                    b'x' => {
                                        let mut val = 0u8;
                                        let mut k = j + 2;
                                        let mut cnt = 0;
                                        while cnt < 2 && k < rb.len() {
                                            let d = match rb[k] {
                                                b'0'..=b'9' => rb[k] - b'0',
                                                b'a'..=b'f' => rb[k] - b'a' + 10,
                                                b'A'..=b'F' => rb[k] - b'A' + 10,
                                                _ => break,
                                            };
                                            val = (val << 4) | d;
                                            k += 1;
                                            cnt += 1;
                                        }
                                        if cnt > 0 {
                                            out.push(val as char);
                                            j = k;
                                            continue;
                                        }
                                    }
                                    other => {
                                        out.push(other as char);
                                        j += 2;
                                        continue;
                                    }
                                }
                            }
                            let ch = rest[j..].chars().next()?;
                            out.push(ch);
                            j += ch.len_utf8();
                        }
                        if j >= rb.len() || rb[j] != b'\'' {
                            return None;
                        }
                        saw_ansi_c = true;
                        i = i + 2 + j + 1;
                        continue;
                    }
                    let rest = &raw[i + 1..];
                    let (name, consumed, was_braced) = if let Some(braced) = rest.strip_prefix('{')
                    {
                        let end = braced.find('}')?;
                        (&braced[..end], 1 + end + 1, true)
                    } else {
                        let end = rest
                            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                            .unwrap_or(rest.len());
                        if end == 0 {
                            return None;
                        }
                        (&rest[..end], end, false)
                    };
                    if !saw_base && out.is_empty() {
                        if name == "HOME" && allow_home {
                            out.push('~');
                            saw_base = true;
                            saw_direct_home = true;
                        } else if let Some(val) =
                            Self::lookup_var_base(vars, name, was_braced, allow_home)
                        {
                            out.push_str(val);
                            saw_base = true;
                            saw_tracked_var = true;
                        } else {
                            return None;
                        }
                    } else if saw_base {
                        if let Some(frag) = vars.fragments.get(name) {
                            out.push_str(frag);
                            saw_tracked_var = true;
                        } else if let Some(val) =
                            Self::lookup_var_base(vars, name, was_braced, allow_home)
                        {
                            out.push_str(val);
                            saw_tracked_var = true;
                        } else {
                            return None;
                        }
                    } else {
                        return None;
                    }
                    i += 1 + consumed;
                    continue;
                }
                (_, b)
                    if b.is_ascii_whitespace()
                        || matches!(b, b'`' | b'\\' | b'*' | b'?' | b'{' | b'}') =>
                {
                    return None;
                }
                _ => {
                    let ch = raw[i..].chars().next()?;
                    out.push(ch);
                    i += ch.len_utf8();
                }
            }
        }
        if quote != Quote::None || out.is_empty() {
            return None;
        }
        let valid_resolution = (saw_tracked_var && saw_base)
            || (saw_ansi_c && (saw_base || out.starts_with('/') || out.starts_with('~')))
            || (allow_direct_home && saw_direct_home && saw_base);
        if !valid_resolution {
            return None;
        }
        derived::literal_or_tilde_or_class_glob_path(&out).then_some(out)
    }

    /// V3-H5 (X06): statically fold a simple `printf`/`echo` command
    /// substitution inside an input redirect target (e.g.
    /// `< "$(printf '%s/.config/mw-decoy.%s' "$HOME" "env")"`).
    fn eval_input_redirect_subst(
        &self,
        word: &FactsWord,
        context: &[ExecContext],
    ) -> Option<String> {
        let allow_home = !self.home_unknown && home_of_read_shell(context);
        let mut out = String::new();
        let raw = word.raw.as_str();
        let word_start = word.span.start;
        let mut cursor = 0usize;
        for exp in &word.expansions {
            if !matches!(
                exp.kind,
                FactsExpansionKind::CommandSubstitution | FactsExpansionKind::Backtick
            ) {
                return None;
            }
            let rel_start = exp.span.start.checked_sub(word_start)?;
            let rel_end = exp.span.end.checked_sub(word_start)?;
            if rel_start < cursor
                || rel_end > raw.len()
                || !raw.is_char_boundary(rel_start)
                || !raw.is_char_boundary(rel_end)
            {
                return None;
            }
            let prefix_raw = &raw[cursor..rel_start];
            let prefix_clean = prefix_raw.trim_matches(['"', '\'']);
            if let Some(rest) = prefix_clean
                .strip_prefix("$HOME/")
                .or_else(|| prefix_clean.strip_prefix("${HOME}/"))
            {
                if !allow_home {
                    return None;
                }
                out.push_str("~/");
                out.push_str(rest);
            } else if prefix_clean == "$HOME" || prefix_clean == "${HOME}" {
                if !allow_home {
                    return None;
                }
                out.push('~');
            } else if prefix_clean.contains(['$', '`', '*']) {
                return None;
            } else {
                out.push_str(prefix_clean);
            }
            let folded = self.eval_simple_echo_or_printf_list(&exp.body, context)?;
            out.push_str(&folded);
            cursor = rel_end;
        }
        if cursor < raw.len() {
            let tail = raw[cursor..].trim_matches(['"', '\'']);
            if tail.contains(['$', '`', '*']) {
                return None;
            }
            out.push_str(tail);
        }
        let trimmed = out.trim_end_matches(['\n', '\r']);
        (!trimmed.is_empty() && derived::literal_or_tilde_or_class_glob_path(trimmed))
            .then(|| trimmed.to_string())
    }

    fn eval_simple_echo_or_printf_list(
        &self,
        list: &FactsList,
        context: &[ExecContext],
    ) -> Option<String> {
        if list.pipelines.len() != 1 {
            return None;
        }
        let pipeline = &list.pipelines[0];
        if pipeline.commands.len() != 1 {
            return None;
        }
        let FactsCommand::Simple(simple) = &pipeline.commands[0] else {
            return None;
        };
        let prog = simple.program.as_ref()?;
        if !literal(prog) {
            return None;
        }
        let allow_home = !self.home_unknown && home_of_read_shell(context);
        let mut resolved_args: Vec<String> = Vec::with_capacity(simple.args.len());
        for arg in &simple.args {
            if literal(arg) {
                resolved_args.push(arg.value.clone());
            } else if !arg.expansions.is_empty() {
                return None;
            } else if allow_home && matches!(arg.value.as_str(), "$HOME" | "${HOME}") {
                resolved_args.push("~".to_string());
            } else if allow_home && let Some(tail) = Self::home_env_redirect_tail(arg) {
                resolved_args.push(format!("~/{tail}"));
            } else if allow_home
                && (arg.home_tilde
                    || crate::credential_paths::strip_tilde_user_prefix(&arg.value).is_some())
            {
                resolved_args.push(arg.value.clone());
            } else if let Some(val) = self.resolved_read_operand(arg, context) {
                resolved_args.push(val);
            } else if let Some(vars) = self.path_vars.as_ref()
                && let Some(name) = arg
                    .value
                    .strip_prefix("${")
                    .and_then(|s| s.strip_suffix('}'))
                    .or_else(|| arg.value.strip_prefix('$'))
                && let Some(frag) = vars.fragments.get(name)
            {
                resolved_args.push(frag.clone());
            } else {
                return None;
            }
        }
        match normalize_program(&prog.value).as_str() {
            "echo" => {
                let mut start = 0usize;
                while resolved_args
                    .get(start)
                    .is_some_and(|a| matches!(a.as_str(), "-n" | "-e" | "-E"))
                {
                    start += 1;
                }
                Some(resolved_args[start..].join(" "))
            }
            "printf" => {
                let mut start = 0usize;
                if resolved_args.first().map(String::as_str) == Some("--") {
                    start = 1;
                }
                let fmt = resolved_args.get(start)?;
                let rest = &resolved_args[start + 1..];
                Some(eval_shell_printf(fmt, rest))
            }
            _ => None,
        }
    }

    fn home_env_redirect_tail(word: &FactsWord) -> Option<&str> {
        if literal(word) || !word.expansions.is_empty() {
            return None;
        }
        let val = word.value.as_str();
        let tail = val
            .strip_prefix("$HOME/")
            .or_else(|| val.strip_prefix("${HOME}/"))
            .or_else(|| {
                (val.get(..13)
                    .is_some_and(|p| p.eq_ignore_ascii_case("%userprofile%"))
                    && matches!(val.as_bytes().get(13), Some(b'/' | b'\\')))
                .then(|| &val[14..])
            })?;
        (!tail.is_empty()).then_some(tail)
    }

    /// Whether `word` is a single-word home-directory path (`~/.ssh/id_ed25519`
    /// or `"$HOME/.ssh/id_ed25519"`) with zero command substitutions, globs, or
    /// word-splitting that is safe to pass through a `HopKind::Remote` wrapper's
    /// option scanner (such as `ssh -i ~/.ssh/...`) without degrading the remote
    /// command into `Payload::Incomplete`.
    fn remote_hop_home_option_arg(&self, word: &FactsWord, context: &[ExecContext]) -> bool {
        if !word.expansions.is_empty() {
            return false;
        }
        if self.home_program(word, context)
            && let Some(tail) = word.value.strip_prefix("~/")
            && derived::literal_path(tail)
        {
            return true;
        }
        home_of_this_shell(context)
            && !self.home_unknown
            && word.raw.starts_with('"')
            && word.raw.ends_with('"')
            && Self::home_env_redirect_tail(word).is_some_and(derived::literal_path)
    }

    /// Resolves one simple command's wrapper chain. Round 3 (C1): a `~/`
    /// program word of this shell is read as the path it names, so its
    /// wrapper rows apply (`~/bin/lock-ctl lock n -- bash -c …`). Only
    /// a word the registry then reads as a program or a wrapper hop is read
    /// so; a `~/` operand or option value (`env -C ~/x make`) stays
    /// non-literal, as before (except single-word home paths consumed strictly
    /// as option arguments before the remote payload of a `HopKind::Remote`
    /// wrapper like `ssh -i ~/.ssh/...`).
    fn resolve_programs<'a>(
        &self,
        words: &[&FactsWord],
        mut views: Vec<WordView<'a>>,
        context: &[ExecContext],
    ) -> Resolution {
        let mut resolution = wrappers::resolve(&views);
        // Each pass reads one more word as literal, so this ends.
        loop {
            // The registry stops at a non-literal word: as the program
            // (`~/x`), or as an incomplete wrapper operand (`nohup ~/x`).
            let at = match resolution.payload {
                Payload::Program(at) | Payload::Incomplete { at, .. } => at,
                _ => return resolution,
            };
            let is_remote_hop = matches!(resolution.payload, Payload::Incomplete { .. })
                && resolution
                    .hops
                    .last()
                    .is_some_and(|hop| hop.kind == HopKind::Remote);
            let (allow_home_program, allow_remote_option) = match (views.get(at), words.get(at)) {
                (Some(view), Some(word)) if !view.literal => (
                    self.home_program(word, context),
                    is_remote_hop && self.remote_hop_home_option_arg(word, context),
                ),
                _ => return resolution,
            };
            if !allow_home_program && !allow_remote_option {
                return resolution;
            }
            views[at].literal = true;
            let next = wrappers::resolve(&views);
            let program_word = allow_home_program
                && (next.payload == Payload::Program(at)
                    || next.hops.iter().any(|hop| hop.index == at));
            let remote_option_advanced = allow_remote_option
                && (matches!(next.payload, Payload::Remote { index, .. } if index > at)
                    || matches!(next.payload, Payload::NoExecution)
                    || matches!(next.payload, Payload::Incomplete { at: next_at, .. } if next_at > at));
            if !program_word && !remote_option_advanced {
                return resolution;
            }
            resolution = next;
        }
    }

    /// F5's resolver against a given set of path variables (round 2: also
    /// used while the leading assignments are recorded, in order).
    fn resolve_with(vars: &TrackedVars, word: &FactsWord) -> Option<String> {
        Self::resolve_word(vars, word, false)
    }

    /// judge-oms-path-var-effects (Vellum #24334): an operand word is also
    /// resolved when it is exactly `$NAME`, `${NAME}`, `"$NAME"`, `${A[0]}`,
    /// or `${A[i]}` (with `i` a tracked integer literal). A recorded value is
    /// a literal absolute path with no whitespace or glob character, so the
    /// bare word expands to exactly that value.
    fn resolved_operand(&self, word: &FactsWord) -> Option<String> {
        Self::resolve_word(self.path_vars.as_ref()?, word, true)
    }

    fn resolve_word(vars: &TrackedVars, word: &FactsWord, bare: bool) -> Option<String> {
        if literal(word) || !word.expansions.is_empty() {
            return None;
        }
        let raw = word.raw.as_str();
        let (started_double, after_open) = match raw.strip_prefix('"') {
            Some(inner) => (true, inner),
            None => (false, raw),
        };
        let rest = after_open.strip_prefix('$')?;
        let (name, tail, was_braced) = if let Some(braced) = rest.strip_prefix('{') {
            let end = braced.find('}')?;
            (&braced[..end], &braced[end + 1..], true)
        } else {
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(rest.len());
            (&rest[..end], &rest[end..], false)
        };
        let base = if was_braced
            && let Some((arr_name, bracket_rest)) = name.split_once('[')
            && let Some(subscript) = bracket_rest.strip_suffix(']')
        {
            if !is_valid_var_name(arr_name) {
                return None;
            }
            let sub = subscript.trim();
            let idx = if !sub.is_empty() && sub.bytes().all(|b| b.is_ascii_digit()) {
                sub.parse::<usize>().ok()?
            } else {
                let var_name = sub
                    .strip_prefix("${")
                    .and_then(|s| s.strip_suffix('}'))
                    .or_else(|| sub.strip_prefix('$'))
                    .unwrap_or(sub);
                if !is_valid_var_name(var_name) {
                    return None;
                }
                *vars.ints.get(var_name)?
            };
            vars.arrays.get(arr_name)?.get(idx)?.as_deref()?
        } else if is_valid_var_name(name) {
            vars.paths.get(name)?.as_str()
        } else {
            return None;
        };
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Quote {
            None,
            Single,
            Double,
        }
        let mut quote = if started_double {
            Quote::Double
        } else {
            Quote::None
        };
        let mut had_quote_break = false;
        let mut clean_tail = String::with_capacity(tail.len());
        for c in tail.chars() {
            match (quote, c) {
                (Quote::Double, '"') | (Quote::Single, '\'') => {
                    quote = Quote::None;
                    had_quote_break = true;
                }
                (Quote::None, '"') => {
                    quote = Quote::Double;
                    had_quote_break = true;
                }
                (Quote::None, '\'') => {
                    quote = Quote::Single;
                    had_quote_break = true;
                }
                (_, c)
                    if c.is_whitespace()
                        || matches!(
                            c,
                            '$' | '`' | '\\' | '*' | '?' | '[' | ']' | '{' | '}' | '~'
                        ) =>
                {
                    return None;
                }
                (_, c) => clean_tail.push(c),
            }
        }
        if quote != Quote::None {
            return None;
        }
        let tail_ok = clean_tail.starts_with('/')
            || (bare && clean_tail.is_empty())
            || (!clean_tail.is_empty() && (base.ends_with('/') || was_braced || had_quote_break));
        if !tail_ok {
            return None;
        }
        let path = format!("{base}{clean_tail}");
        derived::literal_path(&path).then_some(path)
    }

    /// Whether a local file named here counts as run: every wrapper hop so far
    /// is a known one, none starts the program in another root or folder, and
    /// the context runs in this shell's folder. `record_local_file` adds the
    /// literal word's own tests; an execution stores the answer
    /// (`Execution::files_count_here`, round 3, Wren #15555).
    ///
    /// Round 3 (Vellum #15560, Wren #15561): a subshell or a brace group runs
    /// its body once, in sequence, when its link runs, with the folder the
    /// walker tracks through it; a loop, a branch or a function body may not
    /// run, or run again elsewhere, and counts nothing.
    fn files_count_here(&self, context: &[ExecContext]) -> bool {
        self.local_files_allowed
            && self.foreign_folder == 0
            && !context.iter().any(|entry| match entry {
                ExecContext::FunctionBody
                | ExecContext::Remote(_)
                | ExecContext::ArgumentCommand(_) => true,
                ExecContext::CompoundBody(shape) => {
                    !matches!(shape, CompoundKind::Subshell | CompoundKind::Brace)
                }
                _ => false,
            })
    }

    /// Round 3 (Vellum #15745, Wren #15747 (1)): whether a file named here
    /// may run: every test of [`Self::files_count_here`] holds but the body
    /// one, and the context is inside an `if`, a `while`, an `until`, a `for`
    /// or a `case` (a subshell or a brace group around or inside it is
    /// fine). A function body, a remote or argument command, another root or
    /// folder, and anything after a function definition, a `PATH` change,
    /// `source` or `eval` (`local_files_allowed`) still count nothing.
    fn may_run_here(&self, context: &[ExecContext]) -> bool {
        if !self.local_files_allowed || self.foreign_folder > 0 {
            return false;
        }
        let mut gated = false;
        for entry in context {
            match entry {
                ExecContext::FunctionBody
                | ExecContext::Remote(_)
                | ExecContext::ArgumentCommand(_) => return false,
                ExecContext::CompoundBody(CompoundKind::Subshell | CompoundKind::Brace) => {}
                ExecContext::CompoundBody(
                    CompoundKind::If
                    | CompoundKind::While
                    | CompoundKind::Until
                    | CompoundKind::For
                    | CompoundKind::Case,
                ) => gated = true,
                ExecContext::CompoundBody(_) => return false,
                _ => {}
            }
        }
        gated
    }

    /// Round 3 (Vellum #20352): whether a file named here is in the body of
    /// a function the command defines. Every test of [`Self::may_run_here`]
    /// holds, and the function body counts as one more body that may run:
    /// - not in a remote or argument command;
    /// - not under a wrapper that starts it in another root or folder;
    /// - not after a function definition, a `PATH` change, `source` or `eval`;
    /// - inside the function, only subshells, groups, branches, loops and
    ///   `case` arms.
    fn function_body_may_run(&self, context: &[ExecContext]) -> bool {
        if !self.local_files_allowed || self.foreign_folder > 0 {
            return false;
        }
        let mut in_function = false;
        for entry in context {
            match entry {
                ExecContext::FunctionBody => in_function = true,
                ExecContext::Remote(_) | ExecContext::ArgumentCommand(_) => return false,
                ExecContext::CompoundBody(
                    CompoundKind::Subshell
                    | CompoundKind::Brace
                    | CompoundKind::If
                    | CompoundKind::While
                    | CompoundKind::Until
                    | CompoundKind::For
                    | CompoundKind::Case,
                ) => {}
                ExecContext::CompoundBody(_) => return false,
                _ => {}
            }
        }
        in_function
    }

    fn active_dir(&self) -> Option<&str> {
        self.local_cwd
            .as_deref()
            .filter(|dir| !dir.is_empty())
            .or_else(|| self.assumed_cwd.as_deref().filter(|dir| !dir.is_empty()))
    }

    fn note_unplaced_run(&mut self, path: &str, cause: UnplacedRunCause) {
        self.note_unplaced_run_with(path, cause, None, None);
    }

    fn note_prior_writer_run(&mut self, path: &str, detail: PriorWriterDetail) {
        self.note_unplaced_run_with(path, UnplacedRunCause::PriorWriter, Some(detail), None);
    }

    fn note_unplaced_run_with(
        &mut self,
        path: &str,
        cause: UnplacedRunCause,
        prior_writer: Option<PriorWriterDetail>,
        unsafe_path_proof: Option<UnsafePathDetail>,
    ) {
        let joined = (!path.starts_with('/'))
            .then(|| {
                self.active_dir()
                    .or(self.cwd.as_deref())
                    .map(|dir| derived::in_directory(Some(dir), path))
            })
            .flatten();
        self.derived.unplaced_run(
            path.to_string(),
            joined,
            cause,
            prior_writer,
            unsafe_path_proof,
        );
    }

    /// Bug 3b: record a `PATH=...` word assignment into `unsafe_path_entry` and
    /// `unsafe_path_entries` (composing against any prior shell `PATH` entries
    /// when unquoted/double-quoted `$PATH` / `${PATH}` is referenced).
    fn record_path_word(&mut self, word: &FactsWord) {
        self.record_path_str(
            &word.value,
            word.literal,
            &word.raw,
            !word.expansions.is_empty(),
        );
    }

    fn record_path_str(
        &mut self,
        value: &str,
        is_literal: bool,
        raw: &str,
        has_command_subst: bool,
    ) {
        let active = self.active_dir().map(str::to_string);
        let parsed = parse_path_entries(
            value,
            is_literal,
            raw,
            has_command_subst,
            self.unsafe_path_entries.as_deref(),
        );
        if let Some(entry) = first_unsafe_env_path_entry(&parsed, active.as_deref()) {
            self.unsafe_path_entry = Some(entry);
            self.unsafe_path_entries = Some(parsed);
        } else {
            self.unsafe_path_entry = None;
            self.unsafe_path_entries = Some(parsed);
        }
    }

    /// Record any `env PATH=...` hops in `resolution`, returning the index of
    /// the first `env` hop that set an unsafe `PATH`.
    ///
    /// Fail-closed invariants:
    /// - Never clear an already-set `self.unsafe_path_entry` (outer `PATH`
    ///   taint resolves `env` itself before `env` mutates `PATH` for its child).
    /// - If an outer `PATH` was already unsafe AND an `env` hop mutates `PATH`,
    ///   or if more than one `PATH=` mutation occurs across `env` hops (e.g.
    ///   chained `env PATH=... env PATH=...`), mark `other_authority_tainted`
    ///   and preserve the first offending `unsafe_path_entry` so `UnsafePath`
    ///   is emitted and never waived.
    fn record_env_hop_paths(
        &mut self,
        words: &[&FactsWord],
        resolution: &Resolution,
    ) -> Option<usize> {
        let outer_had_unsafe = self.unsafe_path_entry.is_some();
        let mut env_path_mutations = 0usize;
        let mut first_unsafe_hop = None;
        for (hop_pos, hop) in resolution.hops.iter().enumerate() {
            if hop.wrapper != "env" {
                continue;
            }
            let hop_end = next_word_index(resolution, hop_pos, words.len());
            let hop_args = &words[(hop.index + 1).min(hop_end)..hop_end];
            for word in hop_args {
                if let Some(("PATH", value)) = word.value.split_once('=') {
                    env_path_mutations += 1;
                    let prior_unsafe_entry = self.unsafe_path_entry.clone();
                    let prior_unsafe_entries = self.unsafe_path_entries.clone();
                    self.record_path_str(
                        value,
                        word.literal,
                        &word.raw,
                        !word.expansions.is_empty(),
                    );
                    if prior_unsafe_entry.is_some() {
                        self.unsafe_path_entry = prior_unsafe_entry;
                        self.unsafe_path_entries = prior_unsafe_entries;
                    } else if self.unsafe_path_entry.is_some() && first_unsafe_hop.is_none() {
                        first_unsafe_hop = Some(hop_pos);
                    }
                }
            }
        }
        if (outer_had_unsafe && env_path_mutations > 0) || env_path_mutations > 1 {
            self.other_authority_tainted = true;
        }
        first_unsafe_hop
    }

    /// Build disk-free `UnsafePathDetail` metadata for an interpreter
    /// invocation so strictly local `mw-proxy` verification can prove identical
    /// system interpreter resolution.
    fn build_unsafe_path_detail(
        &self,
        run: ScriptRun,
        active_dir: Option<&str>,
        context: &[ExecContext],
    ) -> Option<UnsafePathDetail> {
        if run != ScriptRun::Interpreter || self.other_authority_tainted {
            return None;
        }
        let programs = self.path_resolved_programs.as_ref()?;
        if programs.is_empty() {
            return None;
        }
        let entries = self.unsafe_path_entries.clone()?;
        let prior_write_hits_entry = entries.iter().any(|entry| match entry {
            UnsafePathEntry::Literal(dir) if !dir.is_empty() && dir.starts_with('/') => {
                self.prior_writes.may_write_path_dir(dir, programs)
            }
            _ => false,
        }) || self.prior_writes.may_write_unknown_program(programs);
        Some(UnsafePathDetail {
            programs: programs.clone(),
            entries,
            active_dir: active_dir.map(str::to_string),
            prior_write_hits_entry,
            other_authority_tainted: self.other_authority_tainted,
            run,
            base: self.cd_base(context),
        })
    }

    /// `interpreter`: the interpreter word for [`ScriptRun::Interpreter`].
    /// `parse_only`: the shell only parses it ([`LocalStart::parse_only`]).
    fn record_local_file(
        &mut self,
        path: &str,
        literal: bool,
        context: &[ExecContext],
        run: ScriptRun,
        interpreter: Option<&str>,
        parse_only: bool,
    ) {
        if !literal || !derived::literal_path(path) {
            return;
        }
        let active_dir_owned = self.active_dir().map(str::to_string);
        let active_dir = active_dir_owned.as_deref();
        // Wren #24215 / #24330 note 1 + Sieve #24497 (1) + Vellum #24491
        // (bash 5.3.9, measured): a POSIX shell (`bash`/`sh`/`dash`/`zsh`)
        // given a bare script name (`!contains('/')`) falls back to `PATH`
        // when the file is missing from cwd. Unplace it whenever a prior
        // `rm`/`rmdir`/`unlink` could delete that file (same basename, glob,
        // non-literal operand, or recursive removal of its folder or an
        // ancestor). Interpreters (`python3`, `node`, `ruby`/`perl` without
        // `-S`, `lua`, `pwsh`) never search `PATH` for a script operand
        // (Vellum #24217), and direct runs always carry a `/`.
        if run == ScriptRun::Shell
            && !path.contains('/')
            && self.removals.may_remove_bare_shell_script(path, active_dir)
        {
            if !parse_only {
                self.note_unplaced_run(path, UnplacedRunCause::PriorRemovalPathLookup);
            }
            return;
        }
        let prior_writer = self.writer_before_command.clone();
        // Bug 3b: when the invoked interpreter (or shell with a `/`-containing
        // script) and all `PATH`-affected outer wrapper hops already contain
        // `/`, `PATH` does not resolve the program at all (never for
        // `ScriptRun::Direct`, whose `#!` shebang could be `#!/usr/bin/env`).
        let path_lookup_bypassed = self.unsafe_path_entry.is_some()
            && self
                .path_resolved_programs
                .as_ref()
                .is_some_and(Vec::is_empty)
            && (run == ScriptRun::Interpreter || (run == ScriptRun::Shell && path.contains('/')));
        let counts_here = self.files_count_here(context)
            || (path_lookup_bypassed
                && !self.other_authority_tainted
                && self.foreign_folder == 0
                && !context.iter().any(|entry| match entry {
                    ExecContext::FunctionBody
                    | ExecContext::Remote(_)
                    | ExecContext::ArgumentCommand(_) => true,
                    ExecContext::CompoundBody(shape) => {
                        !matches!(shape, CompoundKind::Subshell | CompoundKind::Brace)
                    }
                    _ => false,
                }));
        if !counts_here {
            // Sieve #27270: a run that is not placed here (after a function
            // definition, `eval`, `source` or a `PATH` change, or inside an
            // `if`, a loop, a `case` or a function body) may still run what an
            // earlier step wrote in this shell's folder. Its plain twin is
            // unplaced below, so this one is too. A remote run, or one in
            // another folder or root, runs elsewhere.
            if !parse_only
                && self.foreign_folder == 0
                && self.foreign_root == 0
                && !context
                    .iter()
                    .any(|entry| matches!(entry, ExecContext::Remote(_)))
            {
                for detail in self.prior_writes.match_script(path, active_dir) {
                    self.note_prior_writer_run(path, detail);
                }
            }
            if !parse_only
                && !path_lookup_bypassed
                && !self.local_files_allowed
                && self.foreign_folder == 0
                && !context.iter().any(|entry| {
                    matches!(
                        entry,
                        ExecContext::Remote(_) | ExecContext::ArgumentCommand(_)
                    )
                })
                && let Some(entry) = self.unsafe_path_entry.clone()
            {
                let proof = self.build_unsafe_path_detail(run, active_dir, context);
                self.note_unplaced_run_with(
                    path,
                    UnplacedRunCause::UnsafePath { entry },
                    None,
                    proof,
                );
            }
            if self.may_run_here(context) {
                let base = self.cd_base(context);
                let path = if path.starts_with('/') {
                    // Round 3 (Vellum #15745): an absolute file run inside an
                    // `if`, a loop or a `case` may run; its folder does not
                    // matter.
                    path.to_string()
                } else if let Some(dir) = self
                    .local_cwd
                    .as_deref()
                    .filter(|_| matches!(base, CdBase::Start | CdBase::Proved(_)))
                {
                    // Round 3 (Vellum #20352): a relative one runs in the
                    // folder the walker knows there, joined as a file that
                    // surely runs is. A loop whose body moves the folder
                    // leaves its base `Unknown` afterwards, and the judge's
                    // guard then refuses it.
                    derived::in_directory((!dir.is_empty()).then_some(dir), path)
                } else {
                    return;
                };
                self.derived.local_may_run_start(LocalStart {
                    path,
                    run,
                    interpreter: interpreter.map(str::to_string),
                    base,
                    parse_only,
                    prior_writer,
                });
            } else if self.function_body_may_run(context) {
                // Round 3 (Vellum #20352): a function this command defines
                // may be called, so its body's files may run. The base is
                // settled when the walk ends.
                let start = LocalStart {
                    path: derived::in_directory(None, path),
                    run,
                    interpreter: interpreter.map(str::to_string),
                    base: CdBase::Unknown,
                    parse_only,
                    prior_writer,
                };
                if !self.function_body_starts.contains(&start) {
                    self.function_body_starts.push(start);
                }
            }
            return;
        }
        if !parse_only {
            for detail in self.prior_writes.match_script(path, active_dir) {
                self.note_prior_writer_run(path, detail);
            }
        }
        let path = if path.starts_with('/') {
            path.to_string()
        } else if let Some(base) = &self.local_cwd {
            derived::in_directory((!base.is_empty()).then_some(base.as_str()), path)
        } else {
            // Round 3, A (Vellum #15581): after a `cd X;` the file is X's only
            // if that `cd` succeeded, so it is kept apart for the judge's file
            // guard, which applies W-02's checks; nothing else reads it.
            let base = self.cd_base(context);
            if matches!(&base, CdBase::Assumed(dir) | CdBase::AssumedAfterChanges(dir) if dir.starts_with('/'))
            {
                self.derived.local_assumed_start(LocalStart {
                    path: path.to_string(),
                    run,
                    interpreter: interpreter.map(str::to_string),
                    base,
                    parse_only,
                    prior_writer,
                });
            }
            return;
        };
        // Round 3, A (Vellum #15564): how it starts, for the reader.
        let base = self.cd_base(context);
        self.derived.local_start(LocalStart {
            path: path.clone(),
            run,
            interpreter: interpreter.map(str::to_string),
            base,
            parse_only,
            prior_writer,
        });
        self.derived.local_file(path, run);
    }

    #[allow(clippy::too_many_arguments)]
    fn push_execution(
        &mut self,
        program: &str,
        word: &FactsWord,
        args: &[&FactsWord],
        via: &[Via],
        context: Vec<ExecContext>,
        local: bool,
        source: Source,
        scope: &Arc<str>,
    ) {
        self.note_function_call(word, &context);
        if local {
            self.derived.network(&normalize_program(program));
            if word.value.contains('/') {
                self.record_local_file(
                    &word.value,
                    literal(word),
                    &context,
                    ScriptRun::Direct,
                    None,
                    false,
                );
            }
        }
        // Round 3 (C1): a `~/` program of this shell names a known file.
        // 1c pair 2 (Sieve #26917): `[` is a glob character for the parser,
        // but as a program it is the test builtin, a literal name, as
        // [`literal`] reads it for every other word.
        let program_literal = literal(word) || self.home_program(word, &context);
        let files_count_here = local && self.files_count_here(&context);
        let plain_copy = files_count_here
            && via.is_empty()
            && literal(word)
            && matches!(word.value.as_str(), "cp" | "mv")
            && !self.defined_functions.contains(&word.value)
            && !self.lookup_changed;
        let may_run_here = local && !files_count_here && self.may_run_here(&context);
        // judge-oms-path-var-effects: an operand this shell expands from a
        // leading literal path assignment, as read detection resolves it.
        let mut argv_resolved: Vec<Option<String>> = args
            .iter()
            .map(|arg| {
                (!literal(arg) && this_shells_variables(&context))
                    .then(|| self.resolved_operand(arg))
                    .flatten()
            })
            .collect();
        if argv_resolved.iter().all(Option::is_none) {
            argv_resolved.clear();
        }
        let in_arg_command = context
            .iter()
            .any(|entry| matches!(entry, ExecContext::ArgumentCommand(_)));
        let argv_resolved_for_writes = argv_resolved.clone();
        self.executions.push((
            source.key(word.span.start),
            Execution {
                program: ProgramName {
                    normalized: normalize_program(program),
                    raw: word.raw.clone(),
                    literal: program_literal,
                    span: Some(word.span),
                },
                argv: args.iter().map(|arg| arg.value.clone()).collect(),
                argv_resolved,
                argv_literal: args
                    .iter()
                    .map(|arg| arg.literal && !shell_may_rewrite(&arg.raw))
                    .collect(),
                scope_text: Arc::clone(scope),
                root_span: source.root.then_some(word.span),
                via: hops(via),
                cd_base: self.cd_base(&context),
                context,
                local,
                files_count_here,
                may_run_here,
                starts_elsewhere: self.foreign_folder > 0,
            },
        ));
        let name = normalize_program(program);
        // Bootstrap #2 (Vellum #21658): a read-only probe stays inert only
        // while its arguments surely make it write no file. Vellum #21724:
        // and only a system program is inert at all; a local script named
        // like one (`./ls`, `bin/ss`) may write anything. Quill #21787: named
        // exactly, never by case folding. Quill #21858: and by a word whose
        // bytes are surely its value.
        let system_word = plain_word(word) && system_program_word(program, &name);
        let inert = inert_program(&name) && system_word && probe_writes_nothing(&name, args);
        // judge-cd-after-and-placement (r3 #24207): `mkdir`, `rmdir` and
        // `rm` create empty folders or remove, whatever their operands; a
        // decoy needs a file's content or a link. A name the command defines
        // as a function runs that function (Wren #24188's shadow twin; also
        // kept out by the folder a call loses, so this is defense in depth).
        if self.defined_functions.contains(&name)
            || !(inert || (system_word && matches!(name.as_str(), "mkdir" | "rmdir" | "rm")))
        {
            let label = sanitized_writer_label(word, &name);
            self.note_content_writer(label);
        }
        if matches!(name.as_str(), "rmdir" | "rm" | "unlink") {
            // Quill #24616 item 1: under a folder-changing wrapper (`env -C`,
            // `--chdir`, …) the removal runs in a folder this walk doesn't
            // track, so it gets no folder: a relative recursive removal is
            // unknown; absolute and basename tracking stay exact. Quill
            // #24654: when the root or mount view may change too, an absolute
            // operand may name another file, so the removal is unknown.
            let elsewhere = self.foreign_folder > 0;
            let other_root = self.foreign_root > 0;
            self.removals.record(
                &name,
                args,
                in_arg_command || other_root,
                self.local_cwd.as_deref().filter(|_| !elsewhere),
                self.assumed_cwd.as_deref().filter(|_| !elsewhere),
            );
        }
        if local && self.foreign_root == 0 {
            let active = (self.foreign_folder == 0)
                .then(|| self.active_dir().map(str::to_string))
                .flatten();
            self.prior_writes.record_command(
                &name,
                args,
                &argv_resolved_for_writes,
                active.as_deref(),
                plain_copy,
            );
        }
        if !inert {
            self.inert_so_far = false;
            // Round 2: only a part that runs as its own process keeps an
            // assumed folder across changes; one that may run in this shell
            // could move it, read or not.
            if !literal(word) || (!program.contains('/') && SHELL_BUILTINS.contains(&name.as_str()))
            {
                self.inert_at_last_cd = false;
            }
        }
        // D-10 repair: a `cd` reached through `builtin` is not listed as a
        // plain `cd` (`builtin` alone already loses the folder).
        if normalize_program(program) == "builtin" {
            self.moved_otherwise = true;
        }
    }

    /// D-10: an execution the walker cannot follow may move the folder, so
    /// what follows has no known base and no function body runs in the
    /// starting folder for sure.
    fn lose_folder(&mut self) {
        self.local_cwd = None;
        self.assumed_cwd = None;
        self.folder_may_move = true;
        self.moved_otherwise = true;
    }

    /// Fix F (Atlas #16318): records every function name `list` defines, in
    /// its bodies too (not in a substitution, which is a subshell). A
    /// function named `cd`, `chdir`, `pushd` or `popd` replaces it (measured
    /// in bash 5.3.9, zsh 5.9 and dash 0.5.12, `fn_steer_probe.py`), so no
    /// later `cd X &&` proves a folder.
    fn note_function_names(&mut self, list: &FactsList) {
        for pipeline in &list.pipelines {
            for command in &pipeline.commands {
                let compound = match command {
                    FactsCommand::Compound(compound) => compound,
                    FactsCommand::Simple(simple) => {
                        self.note_eval_function_names(simple);
                        self.note_alias_names(simple);
                        self.note_prompt_code(simple);
                        continue;
                    }
                };
                if compound.shape == CompoundKind::FunctionDef
                    && let Some(name) = compound.words.first()
                {
                    // Review of fix F: a name that isn't literal may be `cd`;
                    // and a hook the shell runs by itself has no call word
                    // (zsh runs `TRAPDEBUG` before each command, measured).
                    if !literal(name)
                        || matches!(name.value.as_str(), "cd" | "chdir" | "pushd" | "popd")
                        || shell_hook_function(&name.value)
                    {
                        self.redefine_cd();
                    }
                    if literal(name) {
                        self.defined_functions.insert(name.value.clone());
                    }
                }
                for body in &compound.bodies {
                    self.note_function_names(body);
                }
            }
        }
    }

    /// Fix F, review 2 (Wren #16496): a literal `eval`'s text defines its
    /// functions in this shell, so its names are read before the walk with
    /// the rest, and a call ahead of the `eval` (a loop's next round) is seen
    /// too. Review 3 (Sieve #16938): the `eval` may stand after any word
    /// (`command eval`, `time eval`, zsh's `noglob eval`; over-reading only
    /// refuses more), and zsh's `emulate … -c TEXT` runs TEXT here, which the
    /// walk never reads, so each literal word after `emulate` is read for
    /// names. Only the first of the two is read here: the other is inside
    /// its text or words, and reading both would read a nested text twice
    /// at each depth. Each parse has its own budget, sized to its text, so
    /// the pre-scan never spends the walk's; the texts one command gives are
    /// together shorter than it, and `note_text_function_names` caps the
    /// depth, so the reading stays bounded.
    fn note_eval_function_names(&mut self, simple: &FactsSimple) {
        let words: Vec<&FactsWord> = simple.program.iter().chain(&simple.args).collect();
        let Some(at) = words
            .iter()
            .position(|word| literal(word) && matches!(word.value.as_str(), "eval" | "emulate"))
        else {
            return;
        };
        let after = &words[at + 1..];
        if words[at].value == "emulate" {
            if after.iter().any(|word| !literal(word)) {
                self.redefine_cd();
            }
            for word in after.iter().filter(|word| literal(word)) {
                self.note_text_function_names(&word.value);
            }
            return;
        }
        if after.is_empty() {
            return;
        }
        if !after.iter().all(|word| literal(word)) {
            // Non-literal `eval "$PAYLOAD"` may define `cd` at runtime (Bug 11).
            self.redefine_cd();
            return;
        }
        let text = after
            .iter()
            .map(|word| word.value.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        self.note_text_function_names(&text);
    }

    /// Review 4 (Sieve #16984): the pre-scan reads a text inside a text no
    /// deeper than the walk does (`MAX_NESTED_TEXTS`); `eval eval … eval f`
    /// would otherwise recurse once per word, holding each level's parse.
    /// Past the cap the names can't be read, and any of them may be `cd`, so
    /// `cd` is redefined.
    fn note_text_function_names(&mut self, text: &str) {
        if self.prescan_depth >= MAX_NESTED_TEXTS {
            self.redefine_cd();
            return;
        }
        self.prescan_depth += 1;
        let mut budget = Budget::for_input(text.len());
        let parse = parse_tolerant(text, &mut budget);
        self.note_function_names(&parse.list);
        self.prescan_depth -= 1;
    }

    /// Fix F, review 3 (Sieve #16938): an alias runs its value where its name
    /// is the command word of a later line (dash, and bash with
    /// `expand_aliases`: fn-steer-probe-20261116h2; `zsh -f -c` did not), so
    /// `alias NAME=…` puts NAME in the call set, the value counting as unread
    /// text. An alias named `cd`, `chdir`, `pushd` or `popd`, or one built at
    /// run time, may replace `cd`. Review 4: `alias` is found behind
    /// `builtin`, `command`, `noglob` or `nocorrect` and their options
    /// (`command -p alias`, dash moved: fn-steer-probe-20261116i); review 5:
    /// and behind `time` (bash with `expand_aliases` moved: …-20261116j).
    /// Sequential lookup-change detector for content-determined writers: an
    /// earlier dynamic program word or `hash`/`enable`/`zmodload`/`autoload`/
    /// non-literal `alias` taints later plain `cp`/`mv`/`cat`/`sed` commands.
    fn note_lookup_change_in_walk(&mut self, simple: &FactsSimple) {
        let mut words = simple.program.iter().chain(&simple.args);
        let Some(program) = words.find(|word| {
            !(literal(word)
                && (matches!(
                    word.value.as_str(),
                    "builtin" | "command" | "noglob" | "nocorrect" | "time"
                ) || word.value.starts_with('-')))
        }) else {
            return;
        };
        if !literal(program)
            || matches!(
                program.value.as_str(),
                "hash" | "enable" | "zmodload" | "autoload"
            )
            || (program.value == "alias" && words.any(|w| !literal(w)))
        {
            self.lookup_changed = true;
        }
    }

    /// Content-determined single-source stdout redirection (`cat SRC > DST`,
    /// literal self-contained `sed <prog> SRC > DST`, `awk <prog> SRC > DST`,
    /// or `head`/`tail` `SRC > DST`): returns `(dst, src)` when every byte
    /// written to `dst` is proven to come from `src` and literal command bytes
    /// alone.
    fn plain_content_redirect_source(
        &self,
        simple: &FactsSimple,
        context: &[ExecContext],
    ) -> Option<(String, String)> {
        if self.foreign_root > 0
            || self.foreign_folder > 0
            || self.lookup_changed
            || !self.files_count_here(context)
            || !simple.assignments.is_empty()
            || simple.redirections.len() != 1
        {
            return None;
        }
        let redir = &simple.redirections[0];
        if !matches!(redir.fd, None | Some(1))
            || !matches!(
                redir.kind,
                RedirectionKind::Output | RedirectionKind::Clobber
            )
        {
            return None;
        }
        let program = simple.program.as_ref()?;
        if !literal(program)
            || !matches!(
                program.value.as_str(),
                "cat" | "sed" | "awk" | "gawk" | "mawk" | "nawk" | "head" | "tail"
            )
            || self.defined_functions.contains(&program.value)
        {
            return None;
        }
        let plain_path = |word: &FactsWord| -> Option<String> {
            let val = if literal(word) {
                word.value.clone()
            } else if this_shells_variables(context) {
                self.resolved_operand(word)?
            } else {
                return None;
            };
            (!val.is_empty()
                && val != "-"
                && !val.starts_with('-')
                && !val.ends_with('/')
                && val
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_./,+=:@-".contains(&b)))
            .then_some(val)
        };
        let dst = plain_path(&redir.target)?;
        match program.value.as_str() {
            "cat" => {
                let words = match simple.args.as_slice() {
                    [sep, rest @ ..] if literal(sep) && sep.value == "--" => rest,
                    other => other,
                };
                if words.len() != 1 {
                    return None;
                }
                let src = plain_path(&words[0])?;
                Some((dst, src))
            }
            "sed" => {
                let mut has_script_opt = false;
                let mut operands: Vec<&FactsWord> = Vec::new();
                let mut after_sep = false;
                let mut i = 0;
                let args = &simple.args;
                while i < args.len() {
                    let word = &args[i];
                    if !after_sep && literal(word) && word.value == "--" {
                        after_sep = true;
                        i += 1;
                        continue;
                    }
                    if !after_sep
                        && literal(word)
                        && word.value.starts_with('-')
                        && word.value != "-"
                    {
                        let v = word.value.as_str();
                        if matches!(v, "-e" | "--expression") {
                            has_script_opt = true;
                            let next = args.get(i + 1)?;
                            if !literal(next) || !sed_program_is_self_contained(&next.value) {
                                return None;
                            }
                            i += 2;
                            continue;
                        }
                        if let Some(expr) = v.strip_prefix("--expression=") {
                            has_script_opt = true;
                            if !sed_program_is_self_contained(expr) {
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
                                            if !literal(next)
                                                || !sed_program_is_self_contained(&next.value)
                                            {
                                                return None;
                                            }
                                            consumed_next = true;
                                        } else if !sed_program_is_self_contained(rest) {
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
                    if !literal(prog) || !sed_program_is_self_contained(&prog.value) {
                        return None;
                    }
                    rest
                };
                if file_operands.len() != 1 {
                    return None;
                }
                let src = plain_path(file_operands[0])?;
                Some((dst, src))
            }
            "awk" | "gawk" | "mawk" | "nawk" => {
                let mut has_script_opt = false;
                let mut operands: Vec<&FactsWord> = Vec::new();
                let mut after_sep = false;
                let mut i = 0;
                let args = &simple.args;
                while i < args.len() {
                    let word = &args[i];
                    if !after_sep && literal(word) && word.value == "--" {
                        after_sep = true;
                        i += 1;
                        continue;
                    }
                    if !after_sep
                        && literal(word)
                        && word.value.starts_with('-')
                        && word.value != "-"
                    {
                        let v = word.value.as_str();
                        if matches!(v, "-e" | "--source") {
                            has_script_opt = true;
                            let next = args.get(i + 1)?;
                            if !literal(next) || !awk_program_is_self_contained(&next.value) {
                                return None;
                            }
                            i += 2;
                            continue;
                        }
                        if let Some(expr) = v.strip_prefix("--source=") {
                            has_script_opt = true;
                            if !awk_program_is_self_contained(expr) {
                                return None;
                            }
                            i += 1;
                            continue;
                        }
                        if matches!(v, "-F" | "--field-separator") {
                            let next = args.get(i + 1)?;
                            if !literal(next) || !replacement_is_literal(&next.value) {
                                return None;
                            }
                            i += 2;
                            continue;
                        }
                        if let Some(sep) = v
                            .strip_prefix("--field-separator=")
                            .or_else(|| v.strip_prefix("-F").filter(|s| !s.is_empty()))
                        {
                            if !replacement_is_literal(sep) {
                                return None;
                            }
                            i += 1;
                            continue;
                        }
                        if v == "-v" {
                            let next = args.get(i + 1)?;
                            if !literal(next) || !awk_var_assignment_is_literal(&next.value) {
                                return None;
                            }
                            i += 2;
                            continue;
                        }
                        if let Some(assign) = v.strip_prefix("-v").filter(|s| !s.is_empty()) {
                            if !awk_var_assignment_is_literal(assign) {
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
                    if !literal(prog) || !awk_program_is_self_contained(&prog.value) {
                        return None;
                    }
                    rest
                };
                if file_operands.len() != 1 {
                    return None;
                }
                let src = plain_path(file_operands[0])?;
                if src.contains('=') {
                    return None;
                }
                Some((dst, src))
            }
            "head" | "tail" => {
                let mut operands: Vec<&FactsWord> = Vec::new();
                let mut after_sep = false;
                let mut i = 0;
                let args = &simple.args;
                while i < args.len() {
                    let word = &args[i];
                    if !after_sep && literal(word) && word.value == "--" {
                        after_sep = true;
                        i += 1;
                        continue;
                    }
                    if !after_sep
                        && literal(word)
                        && word.value.starts_with('-')
                        && word.value != "-"
                    {
                        let v = word.value.as_str();
                        if matches!(v, "-q" | "--quiet" | "--silent") {
                            i += 1;
                            continue;
                        }
                        if matches!(v, "-n" | "--lines" | "-c" | "--bytes") {
                            let next = args.get(i + 1)?;
                            if !literal(next) || !head_tail_count_is_literal(&next.value) {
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
                            if !head_tail_count_is_literal(cnt) {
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
                let src = plain_path(operands[0])?;
                Some((dst, src))
            }
            _ => None,
        }
    }

    fn note_alias_names(&mut self, simple: &FactsSimple) {
        let mut words = simple.program.iter().chain(&simple.args);
        let Some(program) = words.find(|word| {
            !(literal(word)
                && (matches!(
                    word.value.as_str(),
                    "builtin" | "command" | "noglob" | "nocorrect" | "time"
                ) || word.value.starts_with('-')))
        }) else {
            return;
        };
        if !(literal(program) && program.value == "alias") {
            return;
        }
        for word in words {
            if !literal(word) {
                self.redefine_cd();
                continue;
            }
            let Some((name, _)) = word.value.split_once('=') else {
                continue;
            };
            if matches!(name, "cd" | "chdir" | "pushd" | "popd") {
                self.redefine_cd();
            }
            self.defined_functions.insert(name.to_string());
            self.alias_names.insert(name.to_string());
        }
    }

    /// Fix F, review 5: bash expands `PS4` before each traced command, and a
    /// bash 5.3 funsub in it runs in this shell (`set -x;
    /// PS4='${ cd sub; }'`, bash 5.3.9 moved: fn-steer-probe-20261116j), so
    /// a `PS4` value holding one, assigned or through a declaration word,
    /// set whole or by `+=`, redefines `cd`. Review 6: so does a value built
    /// at run time (`PS4=$p`), unread text that may hold one.
    fn note_prompt_code(&mut self, simple: &FactsSimple) {
        let assigned = simple.assignments.iter().any(|assignment| {
            assignment.name == "PS4"
                && (!literal(&assignment.value) || funsub_in_text(&assignment.value.raw))
        });
        // `PS4+=…` is no plain assignment to the parser: it is the program
        // word (as for Wren #14629 (2)'s `name+=…`).
        // Reviews 7 to 9: a literal word by its value and any other word with
        // its quotes, backslashes and `$` taken out, so a quoted or escaped
        // name counts too (`declare 'PS4'='${ … }'`, `export "PS4"=$p`,
        // `export P\S4=$p`, `export $'PS4'=$p`).
        let declared = simple.program.iter().chain(&simple.args).any(|word| {
            let text: std::borrow::Cow<'_, str> = if literal(word) {
                word.value.as_str().into()
            } else {
                word.raw.replace(['\'', '"', '\\', '$'], "").into()
            };
            (text.starts_with("PS4=") || text.starts_with("PS4+="))
                && (!literal(word) || funsub_in_text(&text))
        });
        if assigned || declared {
            self.redefine_cd();
        }
    }

    /// Fix F, review 3 (Sieve #16938): zsh runs the command after `noglob`,
    /// `nocorrect`, `-` and `repeat N` in this shell, a defined function too,
    /// and `emulate … -c TEXT` runs TEXT here; the walker reads neither as a
    /// call (zsh 5.9, fn-steer-probe-20261116h2). After those words, a
    /// command word built at run time, a defined name among the words, or a
    /// word that moves the folder (`repeat 1 cd X`) loses the folder, and so
    /// does any `emulate` that runs text, even a text that only `cd`s. An
    /// argument built at run time is data, never a call. `add-zsh-hook` adds
    /// a function zsh runs by itself (`chpwd` after each `cd`, measured), so
    /// `cd` is redefined, as for the hook arrays.
    /// Review 4 (Sieve #16984, Wren #16989; fn-steer-probe-20261116i): the
    /// move words count anywhere after the modifiers (zsh's
    /// `repeat 1 { cd sub; }` moved); a `trap` set behind a modifier runs its
    /// unread text before each later command (zsh moved), so `cd` is
    /// redefined; and bash's `mapfile -C`/`readarray -C` run their callback
    /// text and `jobs -x` its command here (bash moved, also as review F4
    /// measured `jobs -x cd X`), so any `-C` or `-x` loses the folder: over-
    /// broad on purpose (`mapfile -C 'cd sub'` gets extra arguments and stays).
    fn note_precommand<'a>(&mut self, program: &'a str, args: &[&'a FactsWord]) {
        let mut program = program;
        let mut rest = args;
        let mut wrapped = false;
        loop {
            match program {
                "noglob" | "nocorrect" | "-" => {}
                "repeat" => {
                    rest = rest.get(1..).unwrap_or_default();
                    // The hop fix: the long forms' `do` or `{` is not the
                    // command (`repeat 3 do emulate sh -c 'cd X'; done`).
                    if rest.first().is_some_and(|word| {
                        literal(word) && matches!(word.value.as_str(), "do" | "{")
                    }) {
                        rest = &rest[1..];
                    }
                }
                _ => break,
            }
            wrapped = true;
            let Some((&command, tail)) = rest.split_first() else {
                return;
            };
            if !literal(command) {
                self.lose_folder();
                return;
            }
            program = command.value.as_str();
            rest = tail;
        }
        let runs_text = match program {
            "emulate" => rest.iter().any(|word| may_be_flag(word, 'c')),
            "mapfile" | "readarray" => rest.iter().any(|word| may_be_flag(word, 'C')),
            "jobs" => rest.iter().any(|word| may_be_flag(word, 'x')),
            _ => false,
        };
        let calls = wrapped
            && std::iter::once(program)
                .chain(rest.iter().map(|word| word.value.as_str()))
                .any(|value| MOVE_WORDS.contains(&value) || self.defined_functions.contains(value));
        if program == "add-zsh-hook" || (wrapped && program == "trap") {
            self.redefine_cd();
        } else if runs_text || calls {
            self.lose_folder();
        }
    }

    /// Fix F (Atlas #16318): a program word naming a function this call
    /// defines runs it in this shell, and its body may move the folder (a
    /// `cd` defined before the `cd X &&` it follows, measured): after it the
    /// folder is not known. The body's own `cd` targets are already listed
    /// where it was walked, so `moved_otherwise` and `folder_may_move` are
    /// left as they are. A substitution is a subshell, and a remote, argument,
    /// `-c`, heredoc or stdin command runs in another shell, except a trap's
    /// text: it runs in this one before each later command (`trap f DEBUG`
    /// moves bash and zsh, measured), so it marks a move and the trap rule
    /// decides by the trap's signals (F5). `eval`'s text runs in this
    /// shell too (a DEBUG trap set inside `eval` moves bash and zsh,
    /// fn-steer-probe-20261115f), so it is read through, never a stop.
    fn note_function_call(&mut self, word: &FactsWord, context: &[ExecContext]) {
        if !self.defined_functions.contains(word.value.as_str()) {
            return;
        }
        let mut in_trap = false;
        for entry in context {
            match entry {
                ExecContext::ArgumentCommand(wrapper) if wrapper == "trap" => in_trap = true,
                ExecContext::ArgumentCommand(wrapper) if wrapper == "eval" => {}
                ExecContext::Remote(_)
                | ExecContext::ArgumentCommand(_)
                | ExecContext::CommandSubstitution
                | ExecContext::ProcessSubstitution
                | ExecContext::ShellCString
                | ExecContext::HeredocScript
                | ExecContext::StdinScript => return,
                _ => {}
            }
        }
        // Review 6: an alias's value is never walked, so its own `cd` is
        // listed nowhere and no flag says the folder moved: unread text,
        // which loses the folder (a function body after it is not Start, and
        // there is no cd-only list), called from a trap's text too (review 7).
        let alias = self.alias_names.contains(word.value.as_str());
        if alias {
            self.lose_folder();
        }
        if in_trap {
            self.folder_may_move = true;
        } else if !alias {
            self.local_cwd = None;
            self.assumed_cwd = None;
            self.inert_at_last_cd = false;
        }
    }

    /// Wren #14629 (1), (2): what `cd` does may have changed; the folder is
    /// lost, and no later `cd X &&` proves one.
    fn redefine_cd(&mut self) {
        self.lose_folder();
        self.cd_redefined = true;
    }

    /// D-10: the folder an execution in `context` runs in.
    fn cd_base(&self, context: &[ExecContext]) -> CdBase {
        if self.foreign_folder > 0 {
            return CdBase::Unknown;
        }
        if context.iter().any(|entry| {
            matches!(
                entry,
                ExecContext::FunctionBody
                    | ExecContext::Remote(_)
                    | ExecContext::ArgumentCommand(_)
            )
        }) {
            return CdBase::Unknown;
        }
        match (&self.local_cwd, &self.assumed_cwd) {
            (Some(dir), _) if dir.is_empty() => CdBase::Start,
            (Some(dir), _) => CdBase::Proved(dir.clone()),
            (None, Some(dir)) if self.inert_so_far => CdBase::Assumed(dir.clone()),
            // Round 2: a part after the `cd` may change files, but nothing
            // before it could; the consumer checks that `X` can be entered.
            (None, Some(dir)) if self.inert_at_last_cd => CdBase::AssumedAfterChanges(dir.clone()),
            _ => CdBase::Unknown,
        }
    }

    fn note_content_writer(&mut self, label: &str) {
        self.content_safe_so_far = false;
        if self.first_content_writer.is_none() {
            self.first_content_writer = Some(label.to_string());
        }
    }

    fn gap(&mut self, source: Source, span: Span, kind: GapKind) {
        // judge-cd-after-and-placement: text the walker could not read (a
        // dynamic program word, unsupported syntax) may write anything.
        self.note_content_writer("earlier command");
        self.gaps.push((
            source.key(span.start),
            span.start,
            Gap {
                span: Some(span),
                at_text: Arc::clone(source.shared),
                kind,
            },
        ));
    }
}

/// Wren #24215 / #24330 note 1 + Sieve #24497 (1) + Vellum #24491: tracks
/// prior `rm`/`rmdir`/`unlink` operands so bare POSIX shell script names
/// (`!contains('/')`) are unplaced only when a prior removal could delete them.
#[derive(Default, Clone)]
struct RemovalTracker {
    /// Any removal with a glob, non-literal word, `xargs`/`find -exec`,
    /// ambiguous/unknown active folder, or recursive removal of `.`, `..`, `/`,
    /// or a path containing `..`.
    broad: bool,
    /// Basenames of literal removal operands (e.g. `rel.sh` from `rm W/rel.sh`).
    basenames: Vec<String>,
    /// Literal absolute directories targeted by recursive removal (`rm -r`).
    recursive_abs_dirs: Vec<String>,
    /// Literal relative directories targeted by recursive removal from the
    /// starting folder (e.g. `rm -r build`).
    recursive_rel_dirs: Vec<String>,
}

impl RemovalTracker {
    fn record(
        &mut self,
        program: &str,
        args: &[&FactsWord],
        in_arg_command: bool,
        local_cwd: Option<&str>,
        assumed_cwd: Option<&str>,
    ) {
        if self.broad {
            return;
        }
        if in_arg_command {
            self.broad = true;
            return;
        }
        let mut recursive = false;
        let mut after_sep = false;
        let mut operands = Vec::new();
        for &arg in args {
            if !after_sep && literal(arg) && arg.value == "--" {
                after_sep = true;
                continue;
            }
            if !after_sep && literal(arg) && arg.value.starts_with('-') && arg.value != "-" {
                if program == "rm" {
                    let v = arg.value.as_str();
                    if v == "--recursive"
                        || (!v.starts_with("--") && v[1..].bytes().any(|b| b == b'r' || b == b'R'))
                    {
                        recursive = true;
                    }
                }
                continue;
            }
            operands.push(arg);
        }
        let active_abs = local_cwd
            .filter(|dir| dir.starts_with('/'))
            .or_else(|| assumed_cwd.filter(|dir| dir.starts_with('/')));
        for op in operands {
            if !literal(op) || op.value.contains(['*', '?', '[']) {
                self.broad = true;
                return;
            }
            let trimmed = op.value.trim_end_matches('/');
            if trimmed.is_empty() {
                if recursive {
                    self.broad = true;
                    return;
                }
                continue;
            }
            if trimmed == "."
                || trimmed == ".."
                || trimmed.ends_with("/.")
                || trimmed.ends_with("/..")
            {
                if recursive {
                    self.broad = true;
                    return;
                }
                continue;
            }
            let base = trimmed.rsplit('/').next().unwrap_or(trimmed);
            if !base.is_empty() && base != "." && base != ".." {
                self.basenames.push(base.to_string());
            }
            if recursive {
                if trimmed.split('/').any(|part| part == "..") {
                    self.broad = true;
                    return;
                }
                if trimmed.starts_with('/') {
                    self.recursive_abs_dirs.push(trimmed.to_string());
                } else if let Some(cwd) = active_abs {
                    self.recursive_abs_dirs
                        .push(derived::in_directory(Some(cwd), trimmed));
                } else if let Some(cwd) = local_cwd {
                    self.recursive_rel_dirs.push(derived::in_directory(
                        (!cwd.is_empty()).then_some(cwd),
                        trimmed,
                    ));
                } else {
                    self.broad = true;
                    return;
                }
            }
        }
    }

    fn may_remove_bare_shell_script(&self, bare_name: &str, active_dir: Option<&str>) -> bool {
        if self.broad {
            return true;
        }
        if self.basenames.iter().any(|base| base == bare_name) {
            return true;
        }
        if !self.recursive_abs_dirs.is_empty() {
            match active_dir {
                Some(cur) if cur.starts_with('/') => {
                    if self
                        .recursive_abs_dirs
                        .iter()
                        .any(|dir| path_covers_dir(dir, cur))
                    {
                        return true;
                    }
                }
                // Starting folder or relative active folder: its real absolute
                // path is unknown, so any absolute recursive removal could
                // cover it.
                _ => return true,
            }
        }
        if !self.recursive_rel_dirs.is_empty() {
            match active_dir {
                // Wren #24528 gap 1: a start-relative recursive removal
                // (`rm -r build`) could delete an absolute folder (`cd /abs/build`)
                // when the unknown starting folder is `/abs`.
                Some(cur)
                    if cur.starts_with('/')
                        || self
                            .recursive_rel_dirs
                            .iter()
                            .any(|dir| path_covers_dir(dir, cur)) =>
                {
                    return true;
                }
                _ => {}
            }
        }
        false
    }
}

/// Diagnostic stdin kind for a simple command's output redirection (`cat` with
/// no file operands or `tee` reading a heredoc / here-string).
fn simple_stdin_inline_kind(simple: &FactsSimple) -> Option<&'static str> {
    let program = simple.program.as_ref()?;
    if !literal(program) {
        return None;
    }
    let name = normalize_program(&program.value);
    let copies_stdin = match name.as_str() {
        "cat" => simple
            .args
            .iter()
            .all(|w| literal(w) && (w.value == "-" || w.value.starts_with('-'))),
        "tee" => true,
        _ => false,
    };
    if !copies_stdin {
        return None;
    }
    let stdin = stdin_redirection(simple)?;
    match stdin.kind {
        RedirectionKind::Heredoc => Some("heredoc_redirection"),
        RedirectionKind::Herestring => Some("herestring_redirection"),
        _ => None,
    }
}

/// Option A1 (Wren #25321 item 1; narrowed per Sieve #25383/#25391, Wren
/// #25386/#25393): position-aware tracker of files and extraction folders
/// written earlier in the command (`>`, `tee`, `cp`, `mv`, `install`,
/// `curl -o`/`-O`, `wget -O`, `dd of=`, non-literal/`-f` `sed -i` / `perl -i`,
/// `tar -x`, `unzip`, `git checkout -- <path>`, `git restore <path>`).
#[derive(Default, Clone)]
struct PriorWriteTracker {
    /// `(normalized_path, writer_kind)` of files written earlier (absolute when
    /// resolved from an absolute path or active dir, otherwise relative to the
    /// starting dir).
    files: Vec<(String, String)>,
    /// `(basename, writer_kind)` of files written to an unknown folder
    /// (e.g. `> $DIR/x.py`).
    unknown_dir_basenames: Vec<(String, String)>,
    /// `(normalized_dir, writer_kind)` of directories extracted/copied into
    /// (`tar -x`, `unzip`, `cp -t dir`, `mv -t dir`). Empty string `""` denotes
    /// the unknown starting dir.
    dirs: Vec<(String, String)>,
    /// `(normalized_dst, normalized_src)` of content-determined single-source
    /// writers (`cp`, `mv`, `cat >`, self-contained `sed >`) whose destination
    /// had no writer before them and whose source was not written before them;
    /// any later writer of the destination removes its entry.
    copy_sources: Vec<(String, String)>,
}

impl PriorWriteTracker {
    fn resolve_file(target: &str, active_dir: Option<&str>) -> String {
        if target.starts_with('/') {
            normalize_lexical_path(target)
        } else if let Some(dir) = active_dir.filter(|d| !d.is_empty()) {
            normalize_lexical_path(&derived::in_directory(Some(dir), target))
        } else {
            normalize_lexical_path(target)
        }
    }

    fn record_file(&mut self, target: &str, active_dir: Option<&str>, writer_kind: &str) {
        if target.is_empty() || target == "-" || target == "/dev/null" {
            return;
        }
        let resolved = Self::resolve_file(target, active_dir);
        if resolved.is_empty() {
            return;
        }
        if self.files.iter().any(|(path, _)| path == &resolved) {
            self.copy_sources.retain(|(dst, _)| dst != &resolved);
        } else {
            self.files.push((resolved, writer_kind.to_string()));
        }
    }

    fn record_copy(&mut self, dst: &str, src: &str, active_dir: Option<&str>, writer_kind: &str) {
        let resolved_dst = Self::resolve_file(dst, active_dir);
        let resolved_src = Self::resolve_file(src, active_dir);
        let first = !self.files.iter().any(|(path, _)| path == &resolved_dst);
        let src_unwritten = self.match_script(src, active_dir).is_empty();
        self.record_file(dst, active_dir, writer_kind);
        if first
            && src_unwritten
            && !resolved_dst.is_empty()
            && !resolved_src.is_empty()
            && resolved_dst != resolved_src
            && self.files.iter().any(|(path, _)| path == &resolved_dst)
        {
            self.copy_sources.push((resolved_dst, resolved_src));
        }
    }

    fn copy_source(&self, written: &str, script: &str) -> Option<String> {
        let (_, source) = self.copy_sources.iter().find(|(dst, _)| dst == written)?;
        let base = script.rsplit('/').next().unwrap_or(script);
        let dir = script
            .rsplit_once('/')
            .map(|(parent, _)| if parent.is_empty() { "/" } else { parent })
            .unwrap_or("");
        let script_abs = script.starts_with('/');
        let covered = self.unknown_dir_basenames.iter().any(|(b, _)| b == base)
            || self.dirs.iter().any(|(d, _)| {
                d.is_empty() || d.starts_with('/') != script_abs || path_covers_dir(d, dir)
            });
        (!covered).then(|| source.clone())
    }

    fn record_dir(&mut self, target: Option<&str>, active_dir: Option<&str>, writer_kind: &str) {
        let dir = match target {
            Some(t) if t.starts_with('/') => normalize_lexical_path(t),
            Some(t) if !t.is_empty() => match active_dir.filter(|d| !d.is_empty()) {
                Some(active) => normalize_lexical_path(&derived::in_directory(Some(active), t)),
                None => normalize_lexical_path(t),
            },
            _ => active_dir
                .filter(|d| !d.is_empty())
                .map(normalize_lexical_path)
                .unwrap_or_default(),
        };
        if !self.dirs.iter().any(|(existing, _)| existing == &dir) {
            self.dirs.push((dir, writer_kind.to_string()));
        }
    }

    fn record_redirection(
        &mut self,
        redirection: &FactsRedirection,
        resolved: Option<&str>,
        active_dir: Option<&str>,
        writer_kind: &str,
    ) {
        if let Some(path) = resolved {
            self.record_file(path, active_dir, writer_kind);
            return;
        }
        let target = &redirection.target;
        if literal(target) {
            self.record_file(&target.value, active_dir, writer_kind);
            return;
        }
        // Non-literal target like `$E/x.py` or `$E/out.log`: only record a
        // literal basename after the last `/` (never broad, so `> $E/out.log`
        // does not falsely cap unrelated scripts).
        if let Some((_, tail)) = target.raw.rsplit_once('/') {
            let tail = tail.trim_matches(['"', '\'']);
            if !tail.is_empty()
                && !tail.contains(['$', '`', '*', '?', '[', '{', '}', '\\'])
                && !self.unknown_dir_basenames.iter().any(|(b, _)| b == tail)
            {
                self.unknown_dir_basenames
                    .push((tail.to_string(), writer_kind.to_string()));
            }
        }
    }

    fn word_path<'a>(word: &'a FactsWord, resolved: Option<&'a str>) -> Option<&'a str> {
        if let Some(path) = resolved {
            Some(path)
        } else if literal(word) {
            Some(word.value.as_str())
        } else {
            None
        }
    }

    fn record_command(
        &mut self,
        program: &str,
        args: &[&FactsWord],
        resolved: &[Option<String>],
        active_dir: Option<&str>,
        plain_copy: bool,
    ) {
        let arg_at = |i: usize| -> Option<&str> {
            let word = args.get(i)?;
            let res = resolved.get(i).and_then(Option::as_deref);
            Self::word_path(word, res)
        };
        match program {
            "curl" => {
                let mut remote_name = false;
                let mut urls: Vec<&str> = Vec::new();
                let mut i = 0;
                while i < args.len() {
                    let Some(val) = arg_at(i) else {
                        i += 1;
                        continue;
                    };
                    if val == "-o" || val == "--output" {
                        if let Some(dst) = arg_at(i + 1) {
                            self.record_file(dst, active_dir, "curl");
                        }
                        i += 2;
                        continue;
                    }
                    if let Some(dst) = val
                        .strip_prefix("--output=")
                        .or_else(|| (val.starts_with("-o") && val.len() > 2).then(|| &val[2..]))
                    {
                        self.record_file(dst, active_dir, "curl");
                        i += 1;
                        continue;
                    }
                    if val == "-O" || val == "--remote-name" || val == "--remote-name-all" {
                        remote_name = true;
                        i += 1;
                        continue;
                    }
                    if val.starts_with('-') && !val.starts_with("--") && val.len() > 2 {
                        let letters = &val[1..];
                        if letters.contains('O') {
                            remote_name = true;
                        }
                        if letters.ends_with('o') {
                            if let Some(dst) = arg_at(i + 1) {
                                self.record_file(dst, active_dir, "curl");
                            }
                            i += 2;
                            continue;
                        }
                    }
                    if !val.starts_with('-') {
                        urls.push(val);
                    }
                    i += 1;
                }
                if remote_name {
                    for url in urls {
                        let stripped = url.split(['?', '#']).next().unwrap_or(url);
                        if let Some(base) = stripped.rsplit('/').next().filter(|b| !b.is_empty()) {
                            self.record_file(base, active_dir, "curl");
                        }
                    }
                }
            }
            "wget" => {
                let mut explicit_output = false;
                let mut prefix_dir: Option<&str> = None;
                let mut urls: Vec<&str> = Vec::new();
                let mut i = 0;
                while i < args.len() {
                    let Some(val) = arg_at(i) else {
                        i += 1;
                        continue;
                    };
                    if val == "-O" || val == "--output-document" {
                        explicit_output = true;
                        if let Some(dst) = arg_at(i + 1) {
                            self.record_file(dst, active_dir, "wget");
                        }
                        i += 2;
                        continue;
                    }
                    if let Some(dst) = val
                        .strip_prefix("--output-document=")
                        .or_else(|| (val.starts_with("-O") && val.len() > 2).then(|| &val[2..]))
                    {
                        explicit_output = true;
                        self.record_file(dst, active_dir, "wget");
                        i += 1;
                        continue;
                    }
                    if val == "-P" || val == "--directory-prefix" {
                        prefix_dir = arg_at(i + 1);
                        i += 2;
                        continue;
                    }
                    if let Some(dir) = val.strip_prefix("--directory-prefix=") {
                        prefix_dir = Some(dir);
                        i += 1;
                        continue;
                    }
                    if val.starts_with('-') && !val.starts_with("--") && val.len() > 2 {
                        let letters = &val[1..];
                        if letters.ends_with('O') {
                            explicit_output = true;
                            if let Some(dst) = arg_at(i + 1) {
                                self.record_file(dst, active_dir, "wget");
                            }
                            i += 2;
                            continue;
                        }
                    }
                    if !val.starts_with('-') {
                        urls.push(val);
                    }
                    i += 1;
                }
                if !explicit_output {
                    let dir = prefix_dir.or(active_dir);
                    for url in urls {
                        let stripped = url.split(['?', '#']).next().unwrap_or(url);
                        if let Some(base) = stripped.rsplit('/').next().filter(|b| !b.is_empty()) {
                            self.record_file(base, dir, "wget");
                        }
                    }
                }
            }
            "tee" => {
                let mut after_sep = false;
                for i in 0..args.len() {
                    let Some(val) = arg_at(i) else {
                        continue;
                    };
                    if !after_sep && val == "--" {
                        after_sep = true;
                        continue;
                    }
                    if !after_sep && val.starts_with('-') {
                        continue;
                    }
                    self.record_file(val, active_dir, "tee");
                }
            }
            "cp" | "mv" | "install" | "ln" => {
                let mut target_dir: Option<&str> = None;
                let mut operands: Vec<&str> = Vec::new();
                let mut after_sep = false;
                let mut i = 0;
                while i < args.len() {
                    let Some(val) = arg_at(i) else {
                        i += 1;
                        continue;
                    };
                    if !after_sep && val == "--" {
                        after_sep = true;
                        i += 1;
                        continue;
                    }
                    if !after_sep && (val == "-t" || val == "--target-directory") {
                        target_dir = arg_at(i + 1);
                        i += 2;
                        continue;
                    }
                    if !after_sep && let Some(dir) = val.strip_prefix("--target-directory=") {
                        target_dir = Some(dir);
                        i += 1;
                        continue;
                    }
                    if !after_sep && val.starts_with('-') && !val.starts_with("--") && val.len() > 2
                    {
                        let cluster = &val[1..];
                        if let Some((pos, _)) = cluster.char_indices().find(|&(_, ch)| ch == 't')
                            && !cluster[..pos].chars().any(|ch| {
                                ch == 'S' || (program == "install" && matches!(ch, 'm' | 'o' | 'g'))
                            })
                        {
                            let tail = &cluster[pos + 1..];
                            if tail.is_empty() {
                                target_dir = arg_at(i + 1);
                                i += 2;
                            } else {
                                target_dir = Some(tail);
                                i += 1;
                            }
                            continue;
                        }
                    }
                    if !after_sep
                        && matches!(
                            val,
                            "-S" | "--suffix"
                                | "-m"
                                | "-o"
                                | "-g"
                                | "--mode"
                                | "--owner"
                                | "--group"
                        )
                    {
                        i += 2;
                        continue;
                    }
                    if !after_sep && val.starts_with('-') {
                        i += 1;
                        continue;
                    }
                    operands.push(val);
                    i += 1;
                }
                if let Some(dir) = target_dir {
                    self.record_dir(Some(dir), active_dir, program);
                } else if operands.len() >= 2 {
                    let dst = *operands.last().unwrap();
                    if dst.ends_with('/') || operands.len() > 2 {
                        self.record_dir(Some(dst), active_dir, program);
                    } else {
                        match plain_copy_source(program, plain_copy, args, &operands) {
                            Some(src) => self.record_copy(dst, src, active_dir, program),
                            None => self.record_file(dst, active_dir, program),
                        }
                        // `cp src.sh dir` may copy into `dir/src.sh`.
                        if let Some(base) = operands[0]
                            .trim_end_matches('/')
                            .rsplit('/')
                            .next()
                            .filter(|b| !b.is_empty() && *b != "." && *b != "..")
                        {
                            let into_dir = format!("{}/{base}", dst.trim_end_matches('/'));
                            self.record_file(&into_dir, active_dir, program);
                        }
                    }
                }
            }
            "dd" => {
                for i in 0..args.len() {
                    if let Some(val) = arg_at(i)
                        && let Some(dst) = val.strip_prefix("of=")
                    {
                        self.record_file(dst, active_dir, "dd");
                    }
                }
            }
            "sed" => {
                // Sieve #25383/#25418, Wren #25386/#25423: in-place `sed -i`
                // keeps its stale-content note with no cap ONLY when every
                // edit expression is literal AND parses strictly as pure
                // `s`/`y`/`d`/`p` commands (no `r`/`R`/`e`/`w`/`W` verbs, no
                // `e`/`w` flags, no `{…}` blocks, no `-f`/`--file`, no
                // non-literal options before `--`). Anything else caps.
                let mut in_place = false;
                let mut has_script_opt = false;
                let mut opaque_program = false;
                let mut operands: Vec<(&FactsWord, Option<&str>)> = Vec::new();
                let mut after_sep = false;
                let mut i = 0;
                while i < args.len() {
                    let word = args[i];
                    let val = arg_at(i);
                    // Vellum #26590 (Sieve #26678): a word F5 resolved
                    // (`$RD/x.py` after `RD=/abs`) expands to exactly one
                    // word, a literal absolute path with no whitespace or
                    // glob, so it is never an option. The program itself
                    // must still be literal (below).
                    let resolved_word = resolved.get(i).and_then(Option::as_deref).is_some();
                    if !after_sep && !literal(word) && !resolved_word {
                        opaque_program = true;
                    }
                    if !after_sep && val == Some("--") {
                        after_sep = true;
                        i += 1;
                        continue;
                    }
                    if !after_sep && matches!(val, Some("-f" | "--file")) {
                        has_script_opt = true;
                        opaque_program = true;
                        i += 2;
                        continue;
                    }
                    if !after_sep && val.is_some_and(|v| v.starts_with("--file=")) {
                        has_script_opt = true;
                        opaque_program = true;
                        i += 1;
                        continue;
                    }
                    if !after_sep && matches!(val, Some("-e" | "--expression")) {
                        has_script_opt = true;
                        if args.get(i + 1).is_none_or(|next| {
                            !literal(next) || !sed_program_is_self_contained(&next.value)
                        }) {
                            opaque_program = true;
                        }
                        i += 2;
                        continue;
                    }
                    if !after_sep && val.is_some_and(|v| v.starts_with("--expression=")) {
                        has_script_opt = true;
                        if !literal(word)
                            || !sed_program_is_self_contained(&word.value["--expression=".len()..])
                        {
                            opaque_program = true;
                        }
                        i += 1;
                        continue;
                    }
                    if !after_sep && val == Some("-i") {
                        in_place = true;
                        // BSD `sed -i '' 's/a/b/' file` passes an empty backup suffix.
                        if args
                            .get(i + 1)
                            .is_some_and(|next| literal(next) && next.value.is_empty())
                        {
                            i += 2;
                        } else {
                            i += 1;
                        }
                        continue;
                    }
                    if !after_sep
                        && let Some(v) = val
                        && (v.starts_with("--in-place")
                            || (v.starts_with('-') && !v.starts_with("--")))
                    {
                        if v == "--in-place" || v.starts_with("--in-place=") {
                            in_place = true;
                            i += 1;
                            continue;
                        }
                        let mut rest = &v[1..];
                        let mut consumed_next = false;
                        while let Some(ch) = rest.chars().next() {
                            rest = &rest[ch.len_utf8()..];
                            let last = rest.is_empty();
                            match ch {
                                'i' => {
                                    in_place = true;
                                    // Remainder of the cluster is the backup suffix (e.g. `-i.edit`).
                                    break;
                                }
                                'f' => {
                                    has_script_opt = true;
                                    opaque_program = true;
                                    if last {
                                        consumed_next = true;
                                    }
                                    break;
                                }
                                'e' => {
                                    has_script_opt = true;
                                    if last {
                                        if args.get(i + 1).is_none_or(|next| {
                                            !literal(next)
                                                || !sed_program_is_self_contained(&next.value)
                                        }) {
                                            opaque_program = true;
                                        }
                                        consumed_next = true;
                                    } else if !literal(word) || !sed_program_is_self_contained(rest)
                                    {
                                        opaque_program = true;
                                    }
                                    break;
                                }
                                _ => {}
                            }
                        }
                        i += if consumed_next { 2 } else { 1 };
                        continue;
                    }
                    if !after_sep && val.is_some_and(|v| v.starts_with('-')) {
                        i += 1;
                        continue;
                    }
                    operands.push((word, val));
                    i += 1;
                }
                if in_place {
                    if !has_script_opt
                        && operands.first().is_none_or(|(word, _)| {
                            !literal(word) || !sed_program_is_self_contained(&word.value)
                        })
                    {
                        opaque_program = true;
                    }
                    if opaque_program {
                        let start = usize::from(!has_script_opt);
                        for (_, file) in operands.into_iter().skip(start) {
                            if let Some(file) = file {
                                self.record_file(file, active_dir, "sed");
                            }
                        }
                    }
                }
            }
            "perl" => {
                // Sieve #25418, Wren #25423: cap `perl -i` always — even a
                // literal Perl program can `open`/`do`/`require` another file
                // or run backticks into the rewritten script.
                let mut in_place = false;
                let mut has_code_opt = false;
                let mut operands: Vec<Option<&str>> = Vec::new();
                let mut after_sep = false;
                let mut i = 0;
                while i < args.len() {
                    let val = arg_at(i);
                    if !after_sep && val == Some("--") {
                        after_sep = true;
                        i += 1;
                        continue;
                    }
                    if !after_sep && matches!(val, Some("-e" | "-E")) {
                        has_code_opt = true;
                        i += 2;
                        continue;
                    }
                    if !after_sep && matches!(val, Some("-I" | "-M" | "-m")) {
                        i += 2;
                        continue;
                    }
                    if !after_sep
                        && let Some(v) = val
                        && v.starts_with('-')
                        && !v.starts_with("--")
                    {
                        let mut chars = v[1..].chars().peekable();
                        let mut consumed_next = false;
                        while let Some(ch) = chars.next() {
                            let last = chars.peek().is_none();
                            match ch {
                                'i' => {
                                    in_place = true;
                                    // Remainder of the cluster is the backup extension (e.g. `-i.bak`).
                                    break;
                                }
                                'e' | 'E' => {
                                    has_code_opt = true;
                                    if last {
                                        consumed_next = true;
                                    }
                                    break;
                                }
                                'I' | 'M' | 'm' => {
                                    if last {
                                        consumed_next = true;
                                    }
                                    break;
                                }
                                '0' | 'l' | 'F' | 'x' | 'C' | 'd' | 'D' => break,
                                _ => {}
                            }
                        }
                        i += if consumed_next { 2 } else { 1 };
                        continue;
                    }
                    if !after_sep && val.is_some_and(|v| v.starts_with('-')) {
                        i += 1;
                        continue;
                    }
                    operands.push(val);
                    i += 1;
                }
                if in_place {
                    let start = usize::from(!has_code_opt);
                    for file in operands.into_iter().skip(start).flatten() {
                        self.record_file(file, active_dir, "perl");
                    }
                }
            }
            "tar" => {
                let mut extract = false;
                let mut chdir: Option<&str> = None;
                let mut i = 0;
                while i < args.len() {
                    let Some(val) = arg_at(i) else {
                        i += 1;
                        continue;
                    };
                    if val == "-C" || val == "--directory" {
                        chdir = arg_at(i + 1);
                        i += 2;
                        continue;
                    }
                    if let Some(dir) = val.strip_prefix("--directory=") {
                        chdir = Some(dir);
                        i += 1;
                        continue;
                    }
                    if val == "--extract" || val == "--get" {
                        extract = true;
                    } else if val.starts_with('-') && !val.starts_with("--") {
                        if val[1..].contains('x') {
                            extract = true;
                        }
                        if val[1..].ends_with('f') || val[1..].ends_with('C') {
                            if val[1..].ends_with('C') {
                                chdir = arg_at(i + 1);
                            }
                            i += 2;
                            continue;
                        }
                    } else if i == 0 && !val.starts_with('-') && val.contains('x') {
                        extract = true;
                        if val.ends_with('f') {
                            i += 2;
                            continue;
                        }
                    }
                    i += 1;
                }
                if extract {
                    self.record_dir(chdir, active_dir, "tar");
                }
            }
            "unzip" => {
                let mut read_only = false;
                let mut dest_dir: Option<&str> = None;
                let mut i = 0;
                while i < args.len() {
                    let Some(val) = arg_at(i) else {
                        i += 1;
                        continue;
                    };
                    if val == "-d" {
                        dest_dir = arg_at(i + 1);
                        i += 2;
                        continue;
                    }
                    if matches!(val, "-l" | "-t" | "-p" | "-Z" | "-v") {
                        read_only = true;
                    }
                    i += 1;
                }
                if !read_only {
                    self.record_dir(dest_dir, active_dir, "unzip");
                }
            }
            "git" => {
                let mut git_dir = active_dir;
                let mut subcmd: Option<&str> = None;
                let mut i = 0;
                while i < args.len() {
                    let Some(val) = arg_at(i) else {
                        i += 1;
                        continue;
                    };
                    if subcmd.is_none() {
                        if val == "-C" {
                            git_dir = arg_at(i + 1).or(git_dir);
                            i += 2;
                            continue;
                        }
                        if val.starts_with('-') {
                            i += 1;
                            continue;
                        }
                        subcmd = Some(val);
                        i += 1;
                        break;
                    }
                }
                match subcmd {
                    Some("checkout") => {
                        // Only explicit pathspec checkouts (`git checkout ... -- <path>`);
                        // branch switches (`git checkout b; cd dir && bash gate.sh`) stay
                        // placed with `STALE_CONTENT_PREFIX` as pinned by existing tests.
                        if let Some(sep) = (i..args.len()).find(|&k| arg_at(k) == Some("--")) {
                            for k in (sep + 1)..args.len() {
                                if let Some(path) = arg_at(k) {
                                    if path == "." {
                                        self.record_dir(None, git_dir, "git");
                                    } else {
                                        self.record_file(path, git_dir, "git");
                                    }
                                }
                            }
                        }
                    }
                    Some("restore") => {
                        let mut staged_only = false;
                        let mut worktree = false;
                        let mut paths: Vec<&str> = Vec::new();
                        let mut after_sep = false;
                        while i < args.len() {
                            let Some(val) = arg_at(i) else {
                                i += 1;
                                continue;
                            };
                            if !after_sep && val == "--" {
                                after_sep = true;
                                i += 1;
                                continue;
                            }
                            if !after_sep && (val == "-s" || val == "--source") {
                                i += 2;
                                continue;
                            }
                            if !after_sep && (val == "-S" || val == "--staged") {
                                staged_only = true;
                                i += 1;
                                continue;
                            }
                            if !after_sep && (val == "-W" || val == "--worktree") {
                                worktree = true;
                                i += 1;
                                continue;
                            }
                            if !after_sep && val.starts_with('-') {
                                i += 1;
                                continue;
                            }
                            paths.push(val);
                            i += 1;
                        }
                        if !staged_only || worktree {
                            for path in paths {
                                if path == "." {
                                    self.record_dir(None, git_dir, "git");
                                } else {
                                    self.record_file(path, git_dir, "git");
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    /// Bug 3b: whether any earlier write/extraction recorded by this tracker
    /// could create or modify a file inside `dir` (an absolute `PATH` entry)
    /// or replace `dir` itself.
    fn may_write_path_dir(&self, dir: &str, programs: &[String]) -> bool {
        let norm_dir = normalize_lexical_path(dir);
        if norm_dir.is_empty() {
            return true;
        }
        for (written, _) in &self.files {
            if written.starts_with('/') {
                if written == &norm_dir
                    || path_covers_dir(&norm_dir, written)
                    || path_covers_dir(written, &norm_dir)
                {
                    return true;
                }
            } else if programs
                .iter()
                .any(|prog| written == prog || written.ends_with(&format!("/{prog}")))
            {
                return true;
            }
        }
        for (written_dir, _) in &self.dirs {
            if written_dir.starts_with('/')
                && (written_dir == &norm_dir
                    || path_covers_dir(written_dir, &norm_dir)
                    || path_covers_dir(&norm_dir, written_dir))
            {
                return true;
            }
        }
        false
    }

    /// Bug 3b: whether any earlier write with an unknown directory wrote a
    /// basename matching one of `programs` (e.g. `> $DIR/python3`).
    fn may_write_unknown_program(&self, programs: &[String]) -> bool {
        self.unknown_dir_basenames
            .iter()
            .any(|(base, _)| programs.iter().any(|prog| prog == base))
    }

    fn match_script(&self, script_path: &str, active_dir: Option<&str>) -> Vec<PriorWriterDetail> {
        if self.files.is_empty() && self.dirs.is_empty() && self.unknown_dir_basenames.is_empty() {
            return Vec::new();
        }
        let script = if script_path.starts_with('/') {
            normalize_lexical_path(script_path)
        } else if let Some(dir) = active_dir.filter(|d| !d.is_empty()) {
            normalize_lexical_path(&derived::in_directory(Some(dir), script_path))
        } else {
            normalize_lexical_path(script_path)
        };
        let script_abs = script.starts_with('/');
        // Unconditional matches first (never filtered out by `cwd` in proxy):
        // 1. Exact path match in the same coordinate frame.
        for (written, writer_kind) in &self.files {
            if written == &script {
                return vec![PriorWriterDetail {
                    match_kind: PriorWriterMatch::ExactPath,
                    writer_kind: writer_kind.clone(),
                    writer_path: Some(written.clone()),
                    writer_source: self.copy_source(written, &script),
                }];
            }
        }
        // 2. Unknown-directory basename match (`> $E/x.py`).
        let script_base = script.rsplit('/').next().unwrap_or(script.as_str());
        if let Some((_, writer_kind)) = self
            .unknown_dir_basenames
            .iter()
            .find(|(b, _)| b == script_base)
        {
            return vec![PriorWriterDetail {
                match_kind: PriorWriterMatch::UnknownDirBasename,
                writer_kind: writer_kind.clone(),
                writer_path: None,
                writer_source: None,
            }];
        }
        // 3. Same-frame folder writes (or blanket `""` extraction into the
        //    unknown starting folder, Sieve #25383 item 2, Wren #25386 item 2).
        let script_dir = script
            .rsplit_once('/')
            .map(|(parent, _)| if parent.is_empty() { "/" } else { parent })
            .unwrap_or("");
        for (dir, writer_kind) in &self.dirs {
            if dir.is_empty() {
                return vec![PriorWriterDetail {
                    match_kind: PriorWriterMatch::FolderWrite,
                    writer_kind: writer_kind.clone(),
                    writer_path: None,
                    writer_source: None,
                }];
            }
            if dir.starts_with('/') == script_abs && path_covers_dir(dir, script_dir) {
                return vec![PriorWriterDetail {
                    match_kind: PriorWriterMatch::FolderWrite,
                    writer_kind: writer_kind.clone(),
                    writer_path: None,
                    writer_source: None,
                }];
            }
        }
        // Cross-frame matches (resolved against the real `cwd` in
        // `apply_unplaced_runs`, failing closed when `cwd` is unknown; collect
        // ALL distinct matches so an unrelated earlier path cannot shadow a
        // later matching one).
        let mut cross_frame = Vec::new();
        // 4. Cross-frame file suffix match (Sieve #25391 item 4).
        for (written, writer_kind) in &self.files {
            let written_abs = written.starts_with('/');
            if written_abs != script_abs {
                let (abs, rel) = if written_abs {
                    (written.as_str(), script.as_str())
                } else {
                    (script.as_str(), written.as_str())
                };
                if abs.ends_with(&format!("/{rel}")) {
                    let detail = PriorWriterDetail {
                        match_kind: PriorWriterMatch::AbsRelSuffix,
                        writer_kind: writer_kind.clone(),
                        writer_path: Some(written.clone()),
                        writer_source: None,
                    };
                    if !cross_frame.contains(&detail) {
                        cross_frame.push(detail);
                    }
                }
            }
        }
        // 5. Cross-frame folder write (Wren #25423, Sieve #25425).
        for (dir, writer_kind) in &self.dirs {
            if !dir.is_empty() && dir.starts_with('/') != script_abs {
                let detail = PriorWriterDetail {
                    match_kind: PriorWriterMatch::FolderWriteCrossFrame,
                    writer_kind: writer_kind.clone(),
                    writer_path: Some(dir.clone()),
                    writer_source: None,
                };
                if !cross_frame.contains(&detail) {
                    cross_frame.push(detail);
                }
            }
        }
        cross_frame
    }
}

fn plain_copy_source<'a>(
    program: &str,
    plain_copy: bool,
    args: &[&FactsWord],
    operands: &[&'a str],
) -> Option<&'a str> {
    if !plain_copy || !matches!(program, "cp" | "mv") || operands.len() != 2 {
        return None;
    }
    let words = match args {
        [separator, rest @ ..] if literal(separator) && separator.value == "--" => rest,
        _ => args,
    };
    let plain = |word: &FactsWord, operand: &str| {
        !operand.is_empty()
            && !operand.starts_with('-')
            && operand
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_./,+=:@-".contains(&byte))
            && (literal(word) || operand.starts_with('/'))
    };
    (words.len() == 2
        && plain(words[0], operands[0])
        && plain(words[1], operands[1])
        && !operands[1].ends_with('/'))
    .then_some(operands[0])
}

fn update_walker_errexit(simple: &FactsSimple, errexit: &mut bool) {
    let Some(program) = simple.program.as_ref() else {
        return;
    };
    if !literal(program) || program.value != "set" {
        return;
    }
    let mut i = 0;
    while i < simple.args.len() {
        let word = &simple.args[i];
        if !literal(word) {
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
                .is_some_and(|w| literal(w) && w.value == "errexit")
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
                .is_some_and(|w| literal(w) && w.value == "errexit")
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
                    .is_some_and(|w| literal(w) && w.value == "errexit")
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
                    .is_some_and(|w| literal(w) && w.value == "errexit")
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

/// Sieve #25418, Wren #25423: true only when a literal `sed` program consists
/// solely of pure, self-contained `s` (flags strictly from `[gpiIm0-9]`), `d`,
/// and `p` commands with optional simple addresses (line number, `$`, or
/// `/regex/` / `\cREGEXc`, optional `,addr2` / `,+N`, optional `!`). Any file
/// or command verb (`r`/`R`/`e`/`w`/`W`/`a`/`i`/`c`), `e`/`w` flag, `{…}`
/// block, backslash inside `[…]`, or unparseable syntax fails closed (`false`).
/// Sieve #27318 (Vellum #27303): every byte the edit writes is a byte of the
/// file or a literal of the command, so a replacement escape that makes or
/// recases bytes ([`replacement_is_literal`]) and the `y` transliteration
/// fail closed too: both are decoders whose output appears nowhere the judge
/// looked.
pub fn sed_program_is_self_contained(program: &str) -> bool {
    #[derive(Clone, Copy)]
    enum BracketState {
        Start,
        AfterCaret,
        Body,
    }

    fn skip_hws(s: &str) -> &str {
        s.trim_start_matches([' ', '\t'])
    }

    fn scan_delimited(
        mut s: &str,
        delim: char,
        allow_char_class: bool,
        allow_escaped_newline: bool,
    ) -> Option<&str> {
        let mut in_bracket: Option<BracketState> = None;
        while let Some(ch) = s.chars().next() {
            let next = &s[ch.len_utf8()..];
            if let Some(state) = in_bracket {
                if matches!(ch, '\n' | '\r' | '\\') {
                    // Fail closed on newlines or backslashes inside `[...]`
                    // where POSIX and GNU sed disagree on escaping.
                    return None;
                }
                match state {
                    BracketState::Start => {
                        in_bracket = Some(if ch == '^' {
                            BracketState::AfterCaret
                        } else {
                            BracketState::Body
                        });
                    }
                    BracketState::AfterCaret => {
                        in_bracket = Some(BracketState::Body);
                    }
                    BracketState::Body => {
                        if ch == '['
                            && let Some(tag) =
                                next.chars().next().filter(|c| matches!(c, ':' | '.' | '='))
                        {
                            // POSIX character/collation class `[:alpha:]` inside `[...]`.
                            let mut inner = &next[tag.len_utf8()..];
                            let mut closed = false;
                            while let Some(ic) = inner.chars().next() {
                                let inext = &inner[ic.len_utf8()..];
                                if matches!(ic, '\n' | '\r' | '\\') {
                                    return None;
                                }
                                if ic == tag
                                    && let Some(after_close) = inext.strip_prefix(']')
                                {
                                    s = after_close;
                                    closed = true;
                                    break;
                                }
                                inner = inext;
                            }
                            if !closed {
                                return None;
                            }
                            continue;
                        }
                        if ch == ']' {
                            in_bracket = None;
                        }
                    }
                }
                s = next;
                continue;
            }
            if ch == '\\' {
                let esc = next.chars().next()?;
                if esc == '\r' || (esc == '\n' && !allow_escaped_newline) {
                    return None;
                }
                s = &next[esc.len_utf8()..];
                continue;
            }
            if matches!(ch, '\n' | '\r') {
                return None;
            }
            if allow_char_class && ch == '[' {
                in_bracket = Some(BracketState::Start);
                s = next;
                continue;
            }
            if ch == delim {
                return Some(next);
            }
            s = next;
        }
        None
    }

    enum AddrParse<'a> {
        Matched(&'a str),
        None,
        Invalid,
    }

    fn parse_sed_addr(s: &str, allow_relative: bool) -> AddrParse<'_> {
        if allow_relative && let Some(after_plus) = s.strip_prefix('+') {
            let digits = after_plus.bytes().take_while(u8::is_ascii_digit).count();
            if digits == 0 {
                return AddrParse::Invalid;
            }
            return AddrParse::Matched(&after_plus[digits..]);
        }
        if s.as_bytes().first().is_some_and(u8::is_ascii_digit) {
            let digits = s.bytes().take_while(u8::is_ascii_digit).count();
            return AddrParse::Matched(&s[digits..]);
        }
        if let Some(after_dollar) = s.strip_prefix('$') {
            return AddrParse::Matched(after_dollar);
        }
        if let Some(after_slash) = s.strip_prefix('/') {
            let Some(mut rest) = scan_delimited(after_slash, '/', true, false) else {
                return AddrParse::Invalid;
            };
            // Wren #25443, Sieve #25449: GNU sed regex address modifiers are
            // uppercase `I` and `M` only; lowercase `i` is the insert verb.
            while let Some(f) = rest.chars().next().filter(|c| matches!(c, 'I' | 'M')) {
                rest = &rest[f.len_utf8()..];
            }
            return AddrParse::Matched(rest);
        }
        if let Some(after_bs) = s.strip_prefix('\\') {
            let Some(delim) = after_bs.chars().next() else {
                return AddrParse::Invalid;
            };
            if matches!(delim, '\n' | '\r' | '\\') {
                return AddrParse::Invalid;
            }
            let Some(mut rest) = scan_delimited(&after_bs[delim.len_utf8()..], delim, true, false)
            else {
                return AddrParse::Invalid;
            };
            while let Some(f) = rest.chars().next().filter(|c| matches!(c, 'I' | 'M')) {
                rest = &rest[f.len_utf8()..];
            }
            return AddrParse::Matched(rest);
        }
        AddrParse::None
    }

    let mut rest = program;
    let mut cmd_count = 0usize;
    loop {
        rest = rest.trim_start_matches([' ', '\t', '\n', '\r', ';']);
        if rest.is_empty() {
            return cmd_count > 0;
        }
        let has_a1 = match parse_sed_addr(rest, false) {
            AddrParse::Matched(after) => {
                rest = skip_hws(after);
                true
            }
            AddrParse::None => false,
            AddrParse::Invalid => return false,
        };
        if has_a1 && let Some(after_comma) = rest.strip_prefix(',') {
            rest = skip_hws(after_comma);
            match parse_sed_addr(rest, true) {
                AddrParse::Matched(after) => rest = skip_hws(after),
                AddrParse::None | AddrParse::Invalid => return false,
            }
        }
        if let Some(after_bang) = rest.strip_prefix('!') {
            rest = skip_hws(after_bang);
        }
        match rest.chars().next() {
            Some('d' | 'p') => {
                rest = &rest[1..];
            }
            Some('s') => {
                let after_s = &rest[1..];
                let Some(delim) = after_s.chars().next() else {
                    return false;
                };
                if matches!(delim, '\n' | '\r' | '\\') {
                    return false;
                }
                let Some(after_pat) =
                    scan_delimited(&after_s[delim.len_utf8()..], delim, true, false)
                else {
                    return false;
                };
                let Some(mut after_rep) = scan_delimited(after_pat, delim, false, true) else {
                    return false;
                };
                let replacement =
                    &after_pat[..after_pat.len() - after_rep.len() - delim.len_utf8()];
                if !replacement_is_literal(replacement) {
                    return false;
                }
                while let Some(f) = after_rep
                    .chars()
                    .next()
                    .filter(|c| matches!(c, 'g' | 'p' | 'i' | 'I' | 'm' | '0'..='9'))
                {
                    after_rep = &after_rep[f.len_utf8()..];
                }
                rest = after_rep;
            }
            _ => return false,
        }
        rest = skip_hws(rest);
        if !rest.is_empty() && !rest.starts_with([';', '\n', '\r']) {
            return false;
        }
        cmd_count += 1;
    }
}

/// Sieve #27318: a `sed` `s` replacement whose output is the matched text or
/// a literal of the command: after a backslash only a digit (`\0`-`\9`), `n`,
/// `t`, an escaped newline or ASCII punctuation (the delimiter, `\\`, `\&`,
/// `\.`). Any other escape (`\xHH`, `\oNNN`, `\dNNN`, `\cX`, `\U`, `\L`,
/// `\u`, `\l`, `\E`, or one GNU and POSIX read differently) is refused.
fn replacement_is_literal(replacement: &str) -> bool {
    let mut chars = replacement.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\'
            && !chars.next().is_some_and(|escaped| {
                escaped.is_ascii_digit()
                    || escaped.is_ascii_punctuation()
                    || matches!(escaped, 'n' | 't' | '\n')
            })
        {
            return false;
        }
    }
    true
}

/// Whether an `awk -v name=value` binding assigns a literal variable name and
/// literal value with no byte-synthesizing escape sequences.
pub fn awk_var_assignment_is_literal(assign: &str) -> bool {
    let Some((name, value)) = assign.split_once('=') else {
        return false;
    };
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_')
        || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return false;
    }
    if matches!(
        name,
        "ENVIRON" | "PROCINFO" | "ARGV" | "ARGC" | "FILENAME" | "SYMTAB" | "FUNCTAB"
    ) {
        return false;
    }
    awk_string_escapes_literal(value)
}

fn awk_string_escapes_literal(s: &str) -> bool {
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let Some(esc) = chars.next() else {
                return false;
            };
            if !matches!(esc, 'n' | 't' | 'r' | '\\' | '"' | '/' | '&' | '\'') {
                return false;
            }
        }
    }
    true
}

/// Whether a `head`/`tail` numeric count (`-n 20`, `-n +5`, `-c 1024`) is a
/// plain signed integer literal.
pub fn head_tail_count_is_literal(count: &str) -> bool {
    let digits = count
        .strip_prefix('+')
        .or_else(|| count.strip_prefix('-'))
        .unwrap_or(count);
    !digits.is_empty() && digits.len() <= 12 && digits.bytes().all(|b| b.is_ascii_digit())
}

/// Whether an inline `awk` program is strictly self-contained (pure filtering
/// or literal transformation of its single input stream): no `system()`, no
/// `getline`, no command pipes (`|`, `|&`), no file redirections (`>`, `>>`),
/// no `printf`/`sprintf` (`%c` byte synthesis), no hex/octal escapes, no
/// `@include`/`@load`/`ENVIRON`/`ARGV` external reads.
pub fn awk_program_is_self_contained(program: &str) -> bool {
    if program.is_empty() || program.len() > 1024 || program.contains('\0') {
        return false;
    }
    const FORBIDDEN_IDENTS: &[&str] = &[
        "system",
        "getline",
        "close",
        "fflush",
        "printf",
        "sprintf",
        "ENVIRON",
        "PROCINFO",
        "ARGV",
        "ARGC",
        "FILENAME",
        "ARGIND",
        "ERRNO",
        "SYMTAB",
        "FUNCTAB",
        "include",
        "load",
        "namespace",
        "mktime",
        "strftime",
        "systime",
        "strtonum",
        "and",
        "or",
        "xor",
        "lshift",
        "rshift",
        "compl",
        "chr",
        "ord",
        "asort",
        "asorti",
        "eval",
        "exec",
        "gensub",
        "patsplit",
    ];
    let bytes = program.as_bytes();
    let mut i = 0usize;
    let mut brace_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut in_print = false;
    let mut can_start_regex = true;
    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b' ' | b'\t' | b'\r' => {
                i += 1;
            }
            b'\n' => {
                in_print = false;
                can_start_regex = true;
                i += 1;
            }
            b'#' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'"' => {
                i += 1;
                let mut closed = false;
                while i < bytes.len() {
                    match bytes[i] {
                        b'\\' => {
                            i += 1;
                            if i >= bytes.len() {
                                return false;
                            }
                            if !matches!(
                                bytes[i],
                                b'n' | b't' | b'r' | b'\\' | b'"' | b'/' | b'&' | b'\''
                            ) {
                                return false;
                            }
                            i += 1;
                        }
                        b'"' => {
                            closed = true;
                            i += 1;
                            break;
                        }
                        b'\n' | b'\r' => return false,
                        _ => i += 1,
                    }
                }
                if !closed {
                    return false;
                }
                can_start_regex = false;
            }
            b'/' if can_start_regex => {
                i += 1;
                let mut in_class = false;
                let mut closed = false;
                while i < bytes.len() {
                    match bytes[i] {
                        b'\\' if !in_class => {
                            i += 1;
                            if i >= bytes.len() {
                                return false;
                            }
                            if matches!(
                                bytes[i],
                                b'x' | b'X' | b'u' | b'U' | b'0'..=b'7' | b'\n' | b'\r'
                            ) {
                                return false;
                            }
                            i += 1;
                        }
                        b'\\' if in_class => return false,
                        b'[' if !in_class => {
                            in_class = true;
                            i += 1;
                        }
                        b']' if in_class => {
                            in_class = false;
                            i += 1;
                        }
                        b'/' if !in_class => {
                            closed = true;
                            i += 1;
                            break;
                        }
                        b'\n' | b'\r' => return false,
                        _ => i += 1,
                    }
                }
                if !closed || in_class {
                    return false;
                }
                can_start_regex = false;
            }
            b'@' | b'`' | b'\'' => return false,
            b'|' if bytes.get(i + 1) == Some(&b'|') => {
                i += 2;
                can_start_regex = true;
            }
            // Reject pipe (`|`) and coprocess (`|&`).
            b'|' => return false,
            b'>' => {
                if bytes.get(i + 1) == Some(&b'>') {
                    return false;
                }
                if in_print && paren_depth == 0 {
                    // `print ... > file` redirects output to an arbitrary path.
                    return false;
                }
                if bytes.get(i + 1) == Some(&b'=') {
                    i += 2;
                } else {
                    i += 1;
                }
                can_start_regex = true;
            }
            b'<' => {
                if in_print && paren_depth == 0 {
                    return false;
                }
                if bytes.get(i + 1) == Some(&b'=') {
                    i += 2;
                } else {
                    i += 1;
                }
                can_start_regex = true;
            }
            b'{' => {
                brace_depth += 1;
                in_print = false;
                can_start_regex = true;
                i += 1;
            }
            b'}' => {
                let Some(d) = brace_depth.checked_sub(1) else {
                    return false;
                };
                brace_depth = d;
                in_print = false;
                can_start_regex = true;
                i += 1;
            }
            b'(' => {
                paren_depth += 1;
                can_start_regex = true;
                i += 1;
            }
            b')' => {
                let Some(d) = paren_depth.checked_sub(1) else {
                    return false;
                };
                paren_depth = d;
                can_start_regex = false;
                i += 1;
            }
            b'[' => {
                bracket_depth += 1;
                can_start_regex = true;
                i += 1;
            }
            b']' => {
                let Some(d) = bracket_depth.checked_sub(1) else {
                    return false;
                };
                bracket_depth = d;
                can_start_regex = false;
                i += 1;
            }
            b';' => {
                in_print = false;
                can_start_regex = true;
                i += 1;
            }
            b',' | b'~' | b'!' | b'?' | b':' | b'=' | b'+' | b'-' | b'*' | b'/' | b'%' | b'^' => {
                can_start_regex = true;
                i += 1;
            }
            b'&' if bytes.get(i + 1) == Some(&b'&') => {
                i += 2;
                can_start_regex = true;
            }
            b'&' => return false,
            b'$' => {
                i += 1;
                if i < bytes.len() && bytes[i].is_ascii_digit() {
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                    can_start_regex = false;
                } else if program[i..].starts_with("NF")
                    && !bytes
                        .get(i + 2)
                        .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
                {
                    i += 2;
                    can_start_regex = false;
                } else {
                    return false;
                }
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let ident = &program[start..i];
                if FORBIDDEN_IDENTS.contains(&ident) {
                    return false;
                }
                if ident == "print" {
                    in_print = true;
                    can_start_regex = true;
                } else {
                    can_start_regex = matches!(ident, "return" | "if" | "while" | "for" | "else");
                }
            }
            c if c.is_ascii_digit() || c == b'.' => {
                while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                    i += 1;
                }
                can_start_regex = false;
            }
            _ => return false,
        }
    }
    brace_depth == 0 && paren_depth == 0 && bracket_depth == 0
}

/// Normalizes lexical path spellings for prefix comparison (Wren #24528 gap 2):
/// strips leading `./`, collapses repeated `//`, drops `/.` segments, and trims
/// trailing `/` while preserving root `"/"`.
pub(crate) fn normalize_lexical_path(path: &str) -> String {
    let rooted = path.starts_with('/');
    let parts: Vec<&str> = path
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect();
    if rooted {
        format!("/{}", parts.join("/"))
    } else {
        parts.join("/")
    }
}

fn path_covers_dir(dir: &str, target: &str) -> bool {
    let dir = normalize_lexical_path(dir);
    let target = normalize_lexical_path(target);
    if dir == "/" {
        return target.starts_with('/');
    }
    if dir.is_empty() {
        return !target.starts_with('/');
    }
    target == dir
        || target
            .strip_prefix(dir.as_str())
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Safe label for a non-content-safe program in a stale-content note: only a
/// plain ASCII identifier-like basename up to 32 bytes; never raw or
/// untrusted command text.
fn sanitized_writer_label<'a>(word: &FactsWord, normalized: &'a str) -> &'a str {
    if plain_word(word)
        && !normalized.is_empty()
        && normalized.len() <= 32
        && normalized
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        normalized
    } else {
        "earlier command"
    }
}

/// The directory operand of `cd DIR` or `cd -- DIR`.
fn cd_operand_word(args: &[FactsWord]) -> Option<&FactsWord> {
    match args {
        [directory] => Some(directory),
        [sep, directory] if literal(sep) && sep.value == "--" => Some(directory),
        _ => None,
    }
}

fn cd_operand_word_refs<'a>(args: &[&'a FactsWord]) -> Option<&'a FactsWord> {
    match args {
        [directory] => Some(*directory),
        [sep, directory] if literal(sep) && sep.value == "--" => Some(*directory),
        _ => None,
    }
}

// Shell logical cd removes normal/.. pairs before filesystem lookup, unlike
// canonicalization through a symlink. Leading parents remain unambiguous.
fn unambiguous_cd_path(path: &str) -> bool {
    let mut normal_seen = false;
    for component in path.split('/') {
        match component {
            "" | "." => {}
            ".." if normal_seen => return false,
            ".." => {}
            _ => normal_seen = true,
        }
    }
    true
}

/// D-10: the operand of a pipeline that is only a literal `cd X` (or
/// `cd -- X`), when `X` is a resolvable literal folder (absolute, or starting
/// `./`/`../`, or exactly `.`/`..`). A bare `cd foo` searches CDPATH and is
/// not one.
fn literal_cd_operand(pipeline: &FactsPipeline) -> Option<&str> {
    let [FactsCommand::Simple(simple)] = pipeline.commands.as_slice() else {
        return None;
    };
    let directory = cd_operand_word(&simple.args)?;
    (!pipeline.negated
        && simple
            .program
            .as_ref()
            .is_some_and(|word| literal(word) && word.value == "cd")
        && literal(directory)
        && derived::literal_path(&directory.value)
        && unambiguous_cd_path(&directory.value)
        && (directory.value.starts_with('/')
            || matches!(directory.value.as_str(), "." | "..")
            || directory.value.starts_with("./")
            || directory.value.starts_with("../")))
    .then_some(directory.value.as_str())
}

/// The word where a resolution's payload starts, when it has one.
fn payload_start(payload: &Payload) -> Option<usize> {
    match payload {
        Payload::Program(index)
        | Payload::ScriptFile(index)
        | Payload::CommandString { index, .. }
        | Payload::SplitArgv { index, .. }
        | Payload::Remote { index, .. } => Some(*index),
        Payload::ExecUntil { start, .. } => Some(*start),
        Payload::Incomplete { at, .. } => Some(*at),
        Payload::StdinScript | Payload::InterpreterSource | Payload::NoExecution => None,
    }
}

/// Vellum #15050: a wrapper whose `options` (the words between it and what
/// it runs) start its child in another folder or root: `env -C`/`--chdir`;
/// `sudo -D`/`--chdir`, `-i`/`--login` (the user's home), `-R`/`--chroot`;
/// `su`/`runuser` `-`, `-l`/`--login`; `pkexec` without `--keep-cwd` (the
/// user's home); `systemd-run` without `--scope` or `-d`/`--same-dir`, or
/// with a working or root directory; `chroot`; `nsenter`; `unshare`
/// `-R`/`--root`, `-w`/`--wd`. Over-broad on purpose (a short-option group
/// holding the letter counts): a match only makes the child's folder unknown.
pub(crate) fn sets_child_folder(wrapper: &str, options: &[&FactsWord]) -> bool {
    let words: Vec<&str> = options
        .iter()
        .map(|word| {
            if literal(word) {
                word.value.as_str()
            } else {
                word.raw.as_str()
            }
        })
        .collect();
    let short = |letters: &[char]| {
        words.iter().any(|word| {
            word.len() > 1
                && word.starts_with('-')
                && !word.starts_with("--")
                && word[1..].contains(letters)
        })
    };
    let long = |names: &[&str]| {
        words.iter().any(|word| {
            names.iter().any(|name| {
                *word == *name
                    || word
                        .strip_prefix(name)
                        .is_some_and(|rest| rest.starts_with('='))
            })
        })
    };
    // Landing-2 review L7: where a match keeps the folder, only a group of
    // the wrapper's own no-value flags counts (`-pKillMode=mixed` is `-p`
    // with a value, not `-d`).
    let flag_group = |letter: char, flags: &str| {
        words.iter().any(|word| {
            word.len() > 1
                && word.starts_with('-')
                && !word.starts_with("--")
                && word[1..].contains(letter)
                && word[1..].chars().all(|flag| flags.contains(flag))
        })
    };
    match wrapper {
        "env" => short(&['C']) || long(&["--chdir"]),
        "sudo" => short(&['D', 'i', 'R']) || long(&["--chdir", "--login", "--chroot"]),
        "su" | "runuser" => words.contains(&"-") || short(&['l']) || long(&["--login"]),
        "pkexec" => !long(&["--keep-cwd"]),
        "systemd-run" => {
            !(flag_group('d', "rtPGqd") || long(&["--scope", "--same-dir"]))
                || long(&["--working-directory"])
                || words.iter().any(|word| {
                    word.contains("WorkingDirectory")
                        || word.contains("RootDirectory")
                        || word.contains("RootImage")
                })
        }
        "chroot" | "nsenter" => true,
        "unshare" => short(&['R', 'w']) || long(&["--root", "--wd"]),
        "bwrap" => long(&["--chdir"]),
        _ => false,
    }
}

/// Extract an explicit literal absolute working/root directory set by a
/// folder-changing wrapper's options (solely for `files_read` resolution;
/// never weakens `cd_base()` proofs).
fn explicit_wrapper_dir(wrapper: &str, options: &[&FactsWord]) -> Option<String> {
    let valid_abs =
        |d: &str| d.starts_with('/') && derived::literal_path(d) && !d.contains(['\0', '$', '`']);
    let mut i = 0;
    while i < options.len() {
        let word = options[i];
        if !literal(word) {
            return None;
        }
        let val = word.value.as_str();
        if val == "--" {
            break;
        }
        match wrapper {
            "chroot" => {
                if matches!(val, "--userspec" | "--groups") {
                    i += 2;
                    continue;
                }
                if val.starts_with('-') {
                    i += 1;
                    continue;
                }
                return valid_abs(val).then(|| val.to_string());
            }
            "env" => {
                if matches!(val, "-C" | "--chdir") {
                    let next = options.get(i + 1)?;
                    return (literal(next) && valid_abs(&next.value)).then(|| next.value.clone());
                }
                if let Some(dir) = val.strip_prefix("--chdir=") {
                    return valid_abs(dir).then(|| dir.to_string());
                }
                if let Some(dir) = val.strip_prefix("-C")
                    && !dir.is_empty()
                {
                    return valid_abs(dir).then(|| dir.to_string());
                }
                if matches!(
                    val,
                    "-u" | "--unset" | "-a" | "--argv0" | "-S" | "--split-string"
                ) {
                    i += 2;
                    continue;
                }
                if !val.starts_with('-') {
                    break;
                }
            }
            "sudo" => {
                if matches!(val, "-D" | "--chdir" | "-R" | "--chroot") {
                    let next = options.get(i + 1)?;
                    return (literal(next) && valid_abs(&next.value)).then(|| next.value.clone());
                }
                if let Some(dir) = val
                    .strip_prefix("--chdir=")
                    .or_else(|| val.strip_prefix("--chroot="))
                {
                    return valid_abs(dir).then(|| dir.to_string());
                }
                if matches!(
                    val,
                    "-u" | "--user"
                        | "-g"
                        | "--group"
                        | "-h"
                        | "--host"
                        | "-p"
                        | "--prompt"
                        | "-T"
                        | "--command-timeout"
                ) {
                    i += 2;
                    continue;
                }
                if !val.starts_with('-') {
                    break;
                }
            }
            "nsenter" => {
                if matches!(val, "-w" | "--wd") {
                    let next = options.get(i + 1)?;
                    return (literal(next) && valid_abs(&next.value)).then(|| next.value.clone());
                }
                if let Some(dir) = val
                    .strip_prefix("--wd=")
                    .or_else(|| val.strip_prefix("--root="))
                {
                    return valid_abs(dir).then(|| dir.to_string());
                }
                if let Some(dir) = val.strip_prefix("-r").or_else(|| val.strip_prefix("-w"))
                    && !dir.is_empty()
                {
                    return valid_abs(dir).then(|| dir.to_string());
                }
                if matches!(
                    val,
                    "-t" | "--target" | "-S" | "--setuid" | "-G" | "--setgid"
                ) {
                    i += 2;
                    continue;
                }
                if !val.starts_with('-') {
                    break;
                }
            }
            "systemd-run" => {
                if val == "--working-directory" {
                    let next = options.get(i + 1)?;
                    return (literal(next) && valid_abs(&next.value)).then(|| next.value.clone());
                }
                if let Some(dir) = val.strip_prefix("--working-directory=") {
                    return valid_abs(dir).then(|| dir.to_string());
                }
                if matches!(
                    val,
                    "-u" | "--unit"
                        | "-p"
                        | "--property"
                        | "-E"
                        | "--setenv"
                        | "--uid"
                        | "--gid"
                        | "--description"
                        | "--slice"
                ) {
                    i += 2;
                    continue;
                }
                if !val.starts_with('-') {
                    break;
                }
            }
            "bwrap" => {
                if val == "--chdir" {
                    let next = options.get(i + 1)?;
                    return (literal(next) && valid_abs(&next.value)).then(|| next.value.clone());
                }
                if let Some(dir) = val.strip_prefix("--chdir=") {
                    return valid_abs(dir).then(|| dir.to_string());
                }
                if matches!(
                    val,
                    "--bind"
                        | "--bind-try"
                        | "--dev-bind"
                        | "--dev-bind-try"
                        | "--ro-bind"
                        | "--ro-bind-try"
                        | "--symlink"
                        | "--setenv"
                        | "--file"
                        | "--bind-data"
                        | "--ro-bind-data"
                        | "--chmod"
                ) {
                    i += 3;
                    continue;
                }
                if !val.starts_with('-') {
                    break;
                }
            }
            "pwsh" | "powershell" => {
                let (opt_name, attached_val) = match val.split_once(['=', ':']) {
                    Some((name, value)) => (name.to_ascii_lowercase(), Some(value)),
                    None => (val.to_ascii_lowercase(), None),
                };
                if matches!(opt_name.as_str(), "-wd" | "-wo" | "-workingdirectory") {
                    if let Some(dir) = attached_val {
                        return valid_abs(dir).then(|| dir.to_string());
                    }
                    let next = options.get(i + 1)?;
                    return (literal(next) && valid_abs(&next.value)).then(|| next.value.clone());
                }
                if matches!(
                    opt_name.as_str(),
                    "-command"
                        | "-c"
                        | "--command"
                        | "-commandwithargs"
                        | "-cwa"
                        | "-file"
                        | "-f"
                        | "--file"
                        | "-encodedcommand"
                        | "--encodedcommand"
                        | "-enc"
                        | "-en"
                        | "-e"
                        | "-ec"
                ) {
                    break;
                }
                if matches!(
                    opt_name.as_str(),
                    "-configurationfile"
                        | "-configurationname"
                        | "-custompipename"
                        | "-encodedarguments"
                        | "-ep"
                        | "-ex"
                        | "-executionpolicy"
                        | "-if"
                        | "-inp"
                        | "-inputformat"
                        | "-o"
                        | "-of"
                        | "-outputformat"
                        | "-psconsolefile"
                        | "-settings"
                        | "-settingsfile"
                        | "-version"
                        | "-w"
                        | "-windowstyle"
                ) {
                    i += if attached_val.is_some() { 1 } else { 2 };
                    continue;
                }
                if !val.starts_with('-') {
                    break;
                }
            }
            _ => return None,
        }
        i += 1;
    }
    None
}

/// Quill #24654: a wrapper that may also change its child's root or mount
/// view, so an absolute path there may name another file than the caller's.
fn changes_child_root(wrapper: &str, options: &[&FactsWord]) -> bool {
    let words: Vec<&str> = options
        .iter()
        .map(|word| {
            if literal(word) {
                word.value.as_str()
            } else {
                word.raw.as_str()
            }
        })
        .collect();
    let short = |letters: &[char]| {
        words.iter().any(|word| {
            word.len() > 1
                && word.starts_with('-')
                && !word.starts_with("--")
                && word[1..].contains(letters)
        })
    };
    let long = |names: &[&str]| {
        words.iter().any(|word| {
            names.iter().any(|name| {
                *word == *name
                    || word
                        .strip_prefix(name)
                        .is_some_and(|rest| rest.starts_with('='))
            })
        })
    };
    match wrapper {
        "chroot" | "nsenter" | "bwrap" => true,
        "sudo" => short(&['R']) || long(&["--chroot"]),
        "unshare" => short(&['R', 'm']) || long(&["--root", "--mount"]),
        "systemd-run" => words
            .iter()
            .any(|word| word.contains("RootDirectory") || word.contains("RootImage")),
        _ => false,
    }
}

/// Landing-2 review L9: an interpreter option that starts the script in
/// another folder: ruby's `-C dir` and `-x[dir]` (with a version suffix too;
/// only programs `command_facts/wrappers.rs` gives a `Rule::Interpreter` row
/// reach here), perl's `-x[dir]`. Over-broad on purpose (any short group with
/// the letter, anywhere among the words): a match only makes the folder
/// unknown.
fn interpreter_changes_folder(program: &str, args: &[&FactsWord]) -> bool {
    let name = normalize_program(program);
    let versioned = |base: &str| {
        name.strip_prefix(base).is_some_and(|rest| {
            rest.is_empty() || rest.starts_with(|next: char| next.is_ascii_digit() || next == '.')
        })
    };
    let letters: &[char] = if name.ends_with("ruby") || versioned("ruby") {
        &['C', 'x']
    } else if versioned("perl") {
        &['x']
    } else {
        return false;
    };
    args.iter().any(|word| {
        let text = if literal(word) {
            &word.value
        } else {
            &word.raw
        };
        text.len() > 1
            && text.starts_with('-')
            && !text.starts_with("--")
            && text[1..].contains(letters)
    })
}

/// Review of round 2 item 1 (F2): the pipeline's one command has no
/// redirection and no prefix assignment. A redirection that fails (a missing
/// input, a closed descriptor) makes the shell skip the command and go on.
fn bare_command(pipeline: &FactsPipeline) -> bool {
    matches!(
        pipeline.commands.as_slice(),
        [FactsCommand::Simple(simple)]
            if simple.redirections.is_empty() && simple.assignments.is_empty()
    )
}

/// Review of round 2 item 1 (F4): bash 5.3's `${ list; }` and `${| list; }`
/// in raw text, which run `list` in this shell, also inside double quotes.
/// Quote-blind on purpose (a heredoc body has no quoting, and a match only
/// makes the folder or the path variables unknown). Round 3, A (Wren #15522):
/// read with backslash-newline pairs removed, as the shell reads a word.
fn funsub_in_text(text: &str) -> bool {
    text.replace("\\\n", "")
        .as_bytes()
        .windows(3)
        .any(|window| window[..2] == *b"${" && matches!(window[2], b' ' | b'\t' | b'\n' | b'|'))
}

/// Review of round 2 item 1 (F4), landing-2 review L10, Vellum #15061: an
/// unquoted zsh glob group holding `e` or `+`, which may run code in this
/// shell (`*(Ne:'cd Y':)`, `*(+fn)`; zsh 5.9 takes any separator after `e`,
/// `*(eXtrueX)` included, so any `e` counts). Not a group: text in single or
/// double quotes (zsh doesn't glob there), a substitution the parser read (its
/// own words are walked), `$((…))`, `$[…]`, `${…}`, an opener after `$`, `<`,
/// `>` or `(`, and an array value's own parentheses (`array`).
fn zsh_glob_code(word: &FactsWord, array: bool) -> bool {
    let raw = word.raw.as_str();
    let bytes = raw.as_bytes();
    // The parser's substitutions, as offsets into `raw` (a synthetic word,
    // `env -S`'s split, has no expansions and other spans).
    let masks: Vec<(usize, usize)> = if word.span.end.saturating_sub(word.span.start) == raw.len() {
        word.expansions
            .iter()
            .map(|expansion| {
                (
                    expansion.span.start.saturating_sub(word.span.start),
                    expansion.span.end.saturating_sub(word.span.start),
                )
            })
            .collect()
    } else {
        Vec::new()
    };
    let (mut at, end) = if array && raw.len() >= 2 && raw.starts_with('(') && raw.ends_with(')') {
        (1, raw.len() - 1)
    } else {
        (0, raw.len())
    };
    let mut double = false;
    while at < end {
        if let Some(&(_, mask_end)) = masks
            .iter()
            .find(|(mask_start, mask_end)| *mask_start == at && *mask_end > at)
        {
            at = mask_end;
            continue;
        }
        let before = at.checked_sub(1).map(|index| bytes[index]);
        match bytes[at] {
            b'\\' => at += 1,
            b'\'' if !double => {
                at = skip_single_quoted(bytes, at, before == Some(b'$'));
                continue;
            }
            b'"' => double = !double,
            b'$' => {
                if let Some(next) = skip_dollar_region(bytes, at) {
                    at = next;
                    continue;
                }
            }
            b'(' if !double && !matches!(before, Some(b'$' | b'<' | b'>' | b'(')) => {
                let close = matching_close(bytes, at + 1, b'(', b')');
                if bytes[at + 1..close]
                    .iter()
                    .any(|byte| matches!(byte, b'e' | b'+'))
                {
                    return true;
                }
            }
            _ => {}
        }
        at += 1;
    }
    false
}

/// The index after the single-quoted run opened at `at` (`$'…'` honours
/// backslash escapes).
fn skip_single_quoted(bytes: &[u8], at: usize, ansi: bool) -> usize {
    let mut next = at + 1;
    while next < bytes.len() {
        match bytes[next] {
            b'\\' if ansi => next += 1,
            b'\'' => return next + 1,
            _ => {}
        }
        next += 1;
    }
    bytes.len()
}

/// The index after `$((…))`, `$(…)`, `$[…]` or `${…}` at `at`, or `None`
/// for any other `$`.
fn skip_dollar_region(bytes: &[u8], at: usize) -> Option<usize> {
    let (open, close) = match bytes.get(at + 1)? {
        b'(' => (b'(', b')'),
        b'[' => (b'[', b']'),
        b'{' => (b'{', b'}'),
        _ => return None,
    };
    Some((matching_close(bytes, at + 2, open, close) + 1).min(bytes.len()))
}

/// The index of the `close` that ends a group whose body starts at `from`
/// (recursive nesting, ANSI-C `$'...'`, and double-quote escapes honoured;
/// Bug 11), or the length when there is none.
fn matching_close(bytes: &[u8], from: usize, open: u8, close: u8) -> usize {
    fn scan(bytes: &[u8], from: usize, open: u8, close: u8, depth_limit: usize) -> usize {
        if depth_limit == 0 {
            return bytes.len();
        }
        let mut depth = 0usize;
        let mut at = from;
        while at < bytes.len() {
            let byte = bytes[at];
            if byte == b'\\' {
                at = (at + 2).min(bytes.len());
                continue;
            }
            if byte == b'$' && bytes.get(at + 1) == Some(&b'\'') {
                at += 2;
                while at < bytes.len() {
                    if bytes[at] == b'\\' {
                        at = (at + 2).min(bytes.len());
                    } else if bytes[at] == b'\'' {
                        at += 1;
                        break;
                    } else {
                        at += 1;
                    }
                }
                continue;
            }
            if byte == b'\'' && byte != open && byte != close {
                at = bytes[at + 1..]
                    .iter()
                    .position(|next| *next == b'\'')
                    .map_or(bytes.len(), |offset| at + 1 + offset + 1);
                continue;
            }
            if byte == b'"' && byte != open && byte != close {
                at += 1;
                while at < bytes.len() {
                    match bytes[at] {
                        b'\\' => at = (at + 2).min(bytes.len()),
                        b'"' => {
                            at += 1;
                            break;
                        }
                        b'$' if bytes.get(at + 1) == Some(&b'(') => {
                            let end = scan(bytes, at + 2, b'(', b')', depth_limit - 1);
                            at = (end + 1).min(bytes.len());
                        }
                        b'$' if bytes.get(at + 1) == Some(&b'{') => {
                            let end = scan(bytes, at + 2, b'{', b'}', depth_limit - 1);
                            at = (end + 1).min(bytes.len());
                        }
                        _ => at += 1,
                    }
                }
                continue;
            }
            if byte == open {
                depth += 1;
            } else if byte == close {
                if depth == 0 {
                    return at;
                }
                depth -= 1;
            }
            at += 1;
        }
        bytes.len()
    }
    scan(bytes, from, open, close, 32)
}

/// r9's gate, refined (landing-2 review L10's measure): an arithmetic or
/// parameter expansion in raw text that may assign a variable: `$((S=1))`,
/// `$((S++))`, `$((S<<=1))`, `$[S=1]`, `${S=x}`, `${S:=x}`, zsh's
/// `${S::=x}`, `${(A)S=x}`, and a subscript that assigns (`${A[S=1]}`).
/// zsh's `${=S}` splits and `$((a == b))` compares; neither counts. Nested
/// expansions are scanned too; quote-blind on purpose. Round 3, A (Wren
/// #15522, measured in zsh 5.9): a `$`, a backslash-newline, then
/// `{S::=x}` is `${S::=x}`, so the text is read with the pairs removed.
fn assigning_expansion(raw: &str) -> bool {
    let joined = raw.replace("\\\n", "");
    let raw = joined.as_str();
    let bytes = raw.as_bytes();
    let mut at = 0;
    while at + 1 < bytes.len() {
        if bytes[at] != b'$' {
            at += 1;
            continue;
        }
        let (start, open, close) = match (bytes[at + 1], bytes.get(at + 2)) {
            (b'(', Some(b'(')) => (at + 3, b'(', b')'),
            (b'[', _) => (at + 2, b'[', b']'),
            (b'{', _) => (at + 2, b'{', b'}'),
            _ => {
                at += 1;
                continue;
            }
        };
        let body = &raw[start..matching_close(bytes, start, open, close)];
        if if open == b'{' {
            parameter_assigns(body)
        } else {
            arithmetic_assigns(body)
        } {
            return true;
        }
        at = start;
    }
    false
}

/// An arithmetic body with an assignment operator (`=`, `+=`, `<<=`, …) or
/// `++`/`--`; `==`, `!=`, `<=` and `>=` compare.
fn arithmetic_assigns(body: &str) -> bool {
    let bytes = body.as_bytes();
    bytes.windows(2).any(|pair| pair == b"++" || pair == b"--")
        || bytes.iter().enumerate().any(|(at, byte)| {
            if *byte != b'=' || bytes.get(at + 1) == Some(&b'=') {
                return false;
            }
            let before = at.checked_sub(1).map(|index| bytes[index]);
            let shift =
                at >= 2 && before == Some(bytes[at - 2]) && matches!(before, Some(b'<' | b'>'));
            shift || !matches!(before, Some(b'=' | b'!' | b'<' | b'>'))
        })
}

/// A parameter expansion body that assigns: zsh flags and the `=~^#!+`
/// modifiers, a name, an optional subscript (which assigns when its
/// arithmetic does), then `=`, `:=` or `::=`.
fn parameter_assigns(body: &str) -> bool {
    let bytes = body.as_bytes();
    let mut at = 0;
    if bytes.first() == Some(&b'(') {
        at = matching_close(bytes, 1, b'(', b')') + 1;
    }
    while at < bytes.len() && matches!(bytes[at], b'=' | b'~' | b'^' | b'#' | b'!' | b'+') {
        at += 1;
    }
    let name_start = at;
    while at < bytes.len() && (bytes[at] == b'_' || bytes[at].is_ascii_alphanumeric()) {
        at += 1;
    }
    if at == name_start {
        return false;
    }
    if bytes.get(at) == Some(&b'[') {
        let close = matching_close(bytes, at + 1, b'[', b']');
        if arithmetic_assigns(&body[at + 1..close.min(body.len())]) {
            return true;
        }
        at = close + 1;
    }
    let rest = body.get(at..).unwrap_or_default();
    rest.starts_with('=') || rest.starts_with(":=") || rest.starts_with("::=")
}

/// Round 2: names a shell may run in itself (builtins and reserved words of
/// bash, zsh and POSIX sh, and zsh's `-` precommand modifier, lower case as
/// [`normalize_program`] gives them; measured against bash 5.3.9 and zsh 5.9
/// in the review of round 2 item 1). Over-broad on purpose: a name here only
/// makes an assumed folder unknown.
const SHELL_BUILTINS: &[&str] = &[
    "-",
    ".",
    ":",
    "[",
    "[[",
    "]]",
    "{",
    "}",
    "!",
    "alias",
    "autoload",
    "bg",
    "bind",
    "bindkey",
    "break",
    "builtin",
    "bye",
    "caller",
    "case",
    "cd",
    "chdir",
    "command",
    "compadd",
    "compcall",
    "compctl",
    "compdef",
    "compgen",
    "complete",
    "compopt",
    "compset",
    "continue",
    "coproc",
    "declare",
    "dirs",
    "disable",
    "disown",
    "do",
    "done",
    "echo",
    "echotc",
    "echoti",
    "elif",
    "else",
    "emulate",
    "enable",
    "end",
    "esac",
    "eval",
    "exec",
    "exit",
    "export",
    "false",
    "fc",
    "fg",
    "fi",
    "float",
    "for",
    "foreach",
    "function",
    "functions",
    "getcap",
    "getln",
    "getopts",
    "hash",
    "help",
    "history",
    "if",
    "in",
    "integer",
    "jobs",
    "kill",
    "let",
    "limit",
    "local",
    "log",
    "logout",
    "mapfile",
    "nocorrect",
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
    "repeat",
    "return",
    "sched",
    "select",
    "set",
    "setopt",
    "shift",
    "shopt",
    "source",
    "stat",
    "suspend",
    "test",
    "then",
    "time",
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
    "until",
    "vared",
    "wait",
    "whence",
    "where",
    "which",
    "while",
    "zcompile",
    "zformat",
    "zle",
    "zmodload",
    "zparseopts",
    "zprof",
    "zpty",
    "zregexparse",
    "zsocket",
    "zstyle",
];

/// Round 2: an execution here sees the command's own shell variables as the
/// walker recorded them: the contexts [`Walker::record_local_file`] accepts,
/// less any child shell given a script (`sh -c`, a here-document or stdin
/// script), which does not see a variable the command did not export.
fn is_valid_var_name(name: &str) -> bool {
    name.chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Whether `pipeline` is a standalone plain `eval` call (no prefix assignments)
/// whose enclosing shell variables remain visible during its payload walk (R2-5).
fn is_eval_pipeline(pipeline: &FactsPipeline) -> bool {
    matches!(
        pipeline.commands.as_slice(),
        [FactsCommand::Simple(simple)]
            if simple.assignments.is_empty()
                && simple
                    .program
                    .as_ref()
                    .is_some_and(|word| literal(word) && word.value == "eval")
    )
}

/// Bounded POSIX `printf` formatter for static input-redirect substitution
/// folding (`V3-H5` / `X06`): supports `%s`/`%b`, `\xHH`/`\OOO` escapes, and
/// POSIX format-string reuse across multiple arguments.
fn eval_shell_printf(fmt: &str, args: &[String]) -> String {
    fn decode_printf_escapes(s: &str, out: &mut String) {
        let bytes = s.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                match bytes[i + 1] {
                    b'\\' => {
                        out.push('\\');
                        i += 2;
                    }
                    b'n' => {
                        out.push('\n');
                        i += 2;
                    }
                    b'r' => {
                        out.push('\r');
                        i += 2;
                    }
                    b't' => {
                        out.push('\t');
                        i += 2;
                    }
                    b'x' => {
                        let mut val = 0u8;
                        let mut j = i + 2;
                        let mut cnt = 0;
                        while cnt < 2 && j < bytes.len() {
                            let d = match bytes[j] {
                                b'0'..=b'9' => bytes[j] - b'0',
                                b'a'..=b'f' => bytes[j] - b'a' + 10,
                                b'A'..=b'F' => bytes[j] - b'A' + 10,
                                _ => break,
                            };
                            val = (val << 4) | d;
                            j += 1;
                            cnt += 1;
                        }
                        if cnt > 0 {
                            out.push(val as char);
                            i = j;
                        } else {
                            out.push('x');
                            i += 2;
                        }
                    }
                    b'0'..=b'7' => {
                        let mut val = 0u32;
                        let mut j = i + 1;
                        let mut cnt = 0;
                        while cnt < 3 && j < bytes.len() && matches!(bytes[j], b'0'..=b'7') {
                            val = (val << 3) | u32::from(bytes[j] - b'0');
                            j += 1;
                            cnt += 1;
                        }
                        if let Some(c) = char::from_u32(val & 0xFF) {
                            out.push(c);
                        }
                        i = j;
                    }
                    other => {
                        out.push(other as char);
                        i += 2;
                    }
                }
            } else if let Some(ch) = s[i..].chars().next() {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
        }
    }

    let mut out = String::new();
    let mut arg_idx = 0usize;
    let mut passes = 0usize;
    loop {
        passes += 1;
        if passes > 32 || out.len() > 4096 {
            break;
        }
        let start_arg_idx = arg_idx;
        let bytes = fmt.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() && out.len() <= 4096 {
            if bytes[i] == b'\\' {
                let mut end = i + 1;
                if end < bytes.len() {
                    if bytes[end] == b'x' {
                        end += 1;
                        let mut c = 0;
                        while end < bytes.len() && c < 2 && bytes[end].is_ascii_hexdigit() {
                            end += 1;
                            c += 1;
                        }
                    } else if matches!(bytes[end], b'0'..=b'7') {
                        let mut c = 0;
                        while end < bytes.len() && c < 3 && matches!(bytes[end], b'0'..=b'7') {
                            end += 1;
                            c += 1;
                        }
                    } else if let Some(ch) = fmt[end..].chars().next() {
                        end += ch.len_utf8();
                    }
                }
                decode_printf_escapes(&fmt[i..end], &mut out);
                i = end;
                continue;
            }
            if bytes[i] == b'%' {
                if bytes.get(i + 1) == Some(&b'%') {
                    out.push('%');
                    i += 2;
                    continue;
                }
                let mut j = i + 1;
                while j < bytes.len()
                    && matches!(bytes[j], b'-' | b'+' | b' ' | b'#' | b'.' | b'0'..=b'9')
                {
                    j += 1;
                }
                if let Some(&spec) = bytes.get(j) {
                    if let Some(arg) = args.get(arg_idx) {
                        match spec {
                            b'b' => decode_printf_escapes(arg, &mut out),
                            b's' | b'd' | b'i' | b'u' | b'x' | b'X' | b'o' => out.push_str(arg),
                            b'c' => {
                                if let Some(ch) = arg.chars().next() {
                                    out.push(ch);
                                }
                            }
                            _ => {}
                        }
                    }
                    arg_idx += 1;
                    i = j + 1;
                    continue;
                }
            }
            if let Some(ch) = fmt[i..].chars().next() {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
        }
        if arg_idx >= args.len() || arg_idx == start_arg_idx {
            break;
        }
    }
    out
}

/// Parse a bash array initializer containing `$HOME/...`, `${HOME}/...`,
/// `~/...`, `~user/...`, or literal `/...` elements (`V2-H2`), normalizing
/// `$HOME/` and `${HOME}/` to `~/`. Returns `None` on arbitrary expansions,
/// sparse `[k]=v` entries, or unbalanced quotes.
fn parse_home_array_elements(raw: &str) -> Option<Vec<Option<String>>> {
    let inner = raw.strip_prefix('(')?.strip_suffix(')')?;
    let mut elems = Vec::new();
    let mut chars = inner.chars().peekable();
    let mut saw_home_elem = false;
    while chars.peek().is_some() {
        while chars.peek().is_some_and(|c| c.is_ascii_whitespace()) {
            chars.next();
        }
        if chars.peek().is_none() {
            break;
        }
        let mut elem = String::new();
        let mut had_quote = false;
        while let Some(&c) = chars.peek() {
            if c.is_ascii_whitespace() {
                break;
            }
            match c {
                '\'' => {
                    had_quote = true;
                    chars.next();
                    let mut closed = false;
                    for q in chars.by_ref() {
                        if q == '\'' {
                            closed = true;
                            break;
                        }
                        elem.push(q);
                    }
                    if !closed {
                        return None;
                    }
                }
                '"' => {
                    had_quote = true;
                    chars.next();
                    let mut closed = false;
                    while let Some(q) = chars.next() {
                        if q == '"' {
                            closed = true;
                            break;
                        }
                        if matches!(q, '`' | '\\') {
                            return None;
                        }
                        if q == '$' {
                            // Only allow `$HOME` or `${HOME}` inside double quotes.
                            let rest: String = chars.clone().take(6).collect();
                            if rest.starts_with("{HOME}") {
                                for _ in 0..6 {
                                    chars.next();
                                }
                                elem.push_str("$HOME");
                                continue;
                            }
                            if rest.starts_with("HOME")
                                && !rest
                                    .as_bytes()
                                    .get(4)
                                    .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
                            {
                                for _ in 0..4 {
                                    chars.next();
                                }
                                elem.push_str("$HOME");
                                continue;
                            }
                            return None;
                        }
                        elem.push(q);
                    }
                    if !closed {
                        return None;
                    }
                }
                '$' => {
                    chars.next();
                    let rest: String = chars.clone().take(6).collect();
                    if rest.starts_with("{HOME}") {
                        for _ in 0..6 {
                            chars.next();
                        }
                        elem.push_str("$HOME");
                    } else if rest.starts_with("HOME")
                        && !rest
                            .as_bytes()
                            .get(4)
                            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
                    {
                        for _ in 0..4 {
                            chars.next();
                        }
                        elem.push_str("$HOME");
                    } else {
                        return None;
                    }
                }
                '`' | '\\' | '*' | '?' | '{' | '}' | '=' | '(' | ')' | ';' | '&' | '|' | '<'
                | '>' => return None,
                _ => {
                    chars.next();
                    elem.push(c);
                }
            }
        }
        if elem.is_empty() && !had_quote {
            return None;
        }
        if elem.chars().any(char::is_whitespace) {
            elems.push(None);
        } else if let Some(tail) = elem.strip_prefix("$HOME/") {
            if !tail.is_empty() && derived::literal_or_class_glob_path(tail) {
                saw_home_elem = true;
                elems.push(Some(format!("~/{tail}")));
            } else {
                elems.push(None);
            }
        } else if elem == "$HOME" {
            saw_home_elem = true;
            elems.push(Some("~".to_string()));
        } else if crate::credential_paths::strip_tilde_user_prefix(&elem).is_some()
            && derived::literal_or_tilde_or_class_glob_path(&elem)
        {
            saw_home_elem = true;
            elems.push(Some(elem));
        } else if elem.starts_with('/') && derived::literal_or_class_glob_path(&elem) {
            elems.push(Some(elem));
        } else {
            elems.push(None);
        }
    }
    (saw_home_elem && !elems.is_empty()).then_some(elems)
}

/// Parse a literal bash array initializer `(/a /b "c")` into index-aligned
/// literal absolute path slots (`None` for non-path literal elements so later
/// indices remain exact). Returns `None` on expansions, sparse `[k]=v` entries,
/// or unbalanced quotes.
fn parse_literal_array_elements(raw: &str) -> Option<Vec<Option<String>>> {
    let inner = raw.strip_prefix('(')?.strip_suffix(')')?;
    let mut elems = Vec::new();
    let mut chars = inner.chars().peekable();
    while chars.peek().is_some() {
        while chars.peek().is_some_and(|c| c.is_ascii_whitespace()) {
            chars.next();
        }
        if chars.peek().is_none() {
            break;
        }
        let mut elem = String::new();
        let mut had_quote = false;
        while let Some(&c) = chars.peek() {
            if c.is_ascii_whitespace() {
                break;
            }
            match c {
                '\'' => {
                    had_quote = true;
                    chars.next();
                    let mut closed = false;
                    for q in chars.by_ref() {
                        if q == '\'' {
                            closed = true;
                            break;
                        }
                        elem.push(q);
                    }
                    if !closed {
                        return None;
                    }
                }
                '"' => {
                    had_quote = true;
                    chars.next();
                    let mut closed = false;
                    for q in chars.by_ref() {
                        if q == '"' {
                            closed = true;
                            break;
                        }
                        if matches!(q, '$' | '`' | '\\') {
                            return None;
                        }
                        elem.push(q);
                    }
                    if !closed {
                        return None;
                    }
                }
                '$' | '`' | '\\' | '*' | '?' | '[' | ']' | '{' | '}' | '~' | '=' | '(' | ')'
                | ';' | '&' | '|' | '<' | '>' => return None,
                _ => {
                    chars.next();
                    elem.push(c);
                }
            }
        }
        if elem.is_empty() && !had_quote {
            return None;
        }
        if elem.starts_with('/')
            && !elem.chars().any(char::is_whitespace)
            && derived::literal_path(&elem)
        {
            elems.push(Some(elem));
        } else {
            elems.push(None);
        }
    }
    (!elems.is_empty()).then_some(elems)
}

fn this_shells_variables(context: &[ExecContext]) -> bool {
    !context.iter().any(|entry| match entry {
        // R2-5: `eval` runs in the current shell and sees its variables.
        ExecContext::ArgumentCommand(wrapper) if wrapper == "eval" => false,
        ExecContext::FunctionBody
        | ExecContext::Remote(_)
        | ExecContext::ArgumentCommand(_)
        | ExecContext::ShellCString
        | ExecContext::HeredocScript
        | ExecContext::StdinScript => true,
        // Round 3 (Vellum #15560): the same compounds as `files_count_here`.
        ExecContext::CompoundBody(shape) => {
            !matches!(shape, CompoundKind::Subshell | CompoundKind::Brace)
        }
        _ => false,
    })
}

/// Round 3 (C1): whether a `~` in this context is expanded by the shell that
/// parsed the command, with the user's own `HOME`. A command string another
/// shell parses (`bash -c`, `su -c`, a heredoc or stdin script), a remote
/// payload, or a function body (expanded when it is called) is not.
fn home_of_this_shell(context: &[ExecContext]) -> bool {
    !context.iter().any(|entry| {
        matches!(
            entry,
            ExecContext::FunctionBody
                | ExecContext::Remote(_)
                | ExecContext::ShellCString
                | ExecContext::HeredocScript
                | ExecContext::StdinScript
        )
    })
}

/// Read-only companion to [`home_of_this_shell`] that also permits
/// `ShellCString` (`bash -c`, `sh -c`) read operands and input redirects
/// (`V4-H5` / `Y09a`) while keeping program-word `UnknownHome` gaps and remote/
/// function/heredoc/stdin isolation intact.
fn home_of_read_shell(context: &[ExecContext]) -> bool {
    !context.iter().any(|entry| {
        matches!(
            entry,
            ExecContext::FunctionBody
                | ExecContext::Remote(_)
                | ExecContext::HeredocScript
                | ExecContext::StdinScript
        )
    })
}

/// Round 3 (C1): a simple command that may set `HOME`, so a later `~/`
/// word is not known to be the user's home folder: an assignment to it, a
/// word naming it (`export HOME=…`, `read HOME`, `unset HOME`, `printf -v
/// HOME`, `declare -n r=HOME`), or `eval`/`source`/`.`/a dynamic program,
/// which may set anything.
fn may_set_home(simple: &FactsSimple) -> bool {
    let names_home = |value: &str| {
        value
            .split(|c: char| c == '=' || c.is_whitespace())
            .any(|part| part.trim_end_matches('+') == "HOME" || part.starts_with("HOME["))
    };
    if simple.assignments.iter().any(|assignment| {
        let name = assignment.name.trim_end_matches('+');
        name == "HOME" || name.starts_with("HOME[")
    }) {
        return true;
    }
    let Some(program) = &simple.program else {
        return false;
    };
    (!literal(program) && !program.home_tilde)
        || matches!(
            normalize_program(&program.value).as_str(),
            "eval" | "source" | "."
        )
        || names_home(&program.value)
        || simple.args.iter().any(|word| names_home(&word.value))
}

/// U28 W1 (Vellum #16226): PowerShell's folder movers, as a Windows client's
/// POSIX-named tool may send them: `Set-Location`, its alias `sl`,
/// `Push-Location` and `Pop-Location`, also module-qualified (the backslash
/// kept when quoted, eaten when not). `program` is lowercased already. The
/// walker doesn't resolve them, so the folder after one is lost, never the
/// starting one (each gave `Start` at master `20a4e3b1`, Atlas probe 1).
fn powershell_moves_folder(program: &str) -> bool {
    let name = program.rsplit('\\').next().unwrap_or(program);
    let name = name
        .strip_prefix("microsoft.powershell.management")
        .unwrap_or(name);
    matches!(
        name,
        "set-location" | "sl" | "push-location" | "pop-location"
    )
}

/// D-10: programs that create, move and remove no file (their own output
/// redirection is counted separately).
fn inert_program(program: &str) -> bool {
    matches!(
        program,
        "cd" | "pwd"
            | "echo"
            | "printf"
            | "true"
            | "false"
            | ":"
            | "test"
            | "["
            | "set"
            | "export"
            | "exit"
            | "ls"
            | "cat"
            | "head"
            | "tail"
            | "wc"
            | "grep"
            | "stat"
            | "file"
            | "date"
            | "sleep"
            | "which"
            | "type"
            | "readlink"
            | "realpath"
            | "basename"
            | "dirname"
            | "du"
            | "df"
            | "nl"
            // Bootstrap #2 (Vellum #21658): read-only probes, the first
            // being Wren's lab-port guard `ss -ltn | grep … && exit 1;`.
            | "ss"
            | "ps"
            | "id"
            | "uname"
            | "whoami"
    )
}

/// Vellum #21724, Quill #21787: whether a program word names the system
/// program `name` exactly: a bare name (found on `PATH`) or a file directly in
/// a system binary folder, spelled as `name`. A relative or other pathed word
/// may be a local script named like an inert program, and a name that matches
/// only by case folding (`SS`, `/usr/bin/LS`) is another program on a
/// case-sensitive file system.
fn system_program_word(program: &str, name: &str) -> bool {
    let base = match program.rsplit_once('/') {
        None => program,
        Some((folder, base)) => {
            if !["/bin", "/usr/bin", "/usr/local/bin", "/sbin", "/usr/sbin"].contains(&folder) {
                return false;
            }
            base
        }
    };
    base == name
}

/// Quill #21858: whether a program word's bytes are surely its value: a
/// literal word whose source text is its value, with no quoting, escape or
/// expansion. ANSI-C quoting decodes to characters where the shell gives
/// bytes, and drops an escape it cannot represent (`$'s\U00110000s'` reads
/// as `ss` here, not to bash), so a decoded name can match the inert list
/// while the shell runs another program.
fn plain_word(word: &FactsWord) -> bool {
    literal(word) && word.raw == word.value
}

/// Bootstrap #2 (Vellum #21658), Quill #21787: whether an inert probe's
/// arguments surely make it write no file. `ps`, `id`, `uname` and `whoami`
/// write none whatever their arguments. `ss` writes one with `-D FILE` or
/// `--diag=FILE`, so it stays inert only on a positive match: every argument
/// is a word whose bytes are surely its value (literal, and without ANSI-C
/// quoting, which the walker decodes to characters where the shell gives
/// bytes: bash reads `$'-\504'` as `-D`; locale quoting `$"…"` already reads
/// as not literal), and is either a filter word or a cluster of short options
/// that take no argument and write nothing. `-D`, `-F`, `-f`, `-A`, `-N`, `-K`, `-E` and every long option
/// keep it non-inert.
fn probe_writes_nothing(program: &str, args: &[&FactsWord]) -> bool {
    const SS_READ_ONLY: &str = "abdeHilmMnoOprsStTuwxzZ046";
    program != "ss"
        || args.iter().all(|arg| {
            literal(arg)
                && !arg.raw.contains("$'")
                && arg.value.strip_prefix('-').is_none_or(|cluster| {
                    !cluster.is_empty() && cluster.chars().all(|flag| SS_READ_ONLY.contains(flag))
                })
        })
}

/// Review of fix F (Atlas #16318): a function name the shell itself runs, with
/// no call word: zsh's `TRAP…` functions (`TRAPDEBUG` runs before each
/// command under `zsh -c`, measured in zsh 5.9: fn-steer-probe-20261115b.txt)
/// and its hook functions, and the not-found handlers of zsh and bash.
/// Review 5: zsh runs `zsh_directory_name` from inside a `~[…]` expansion
/// (zsh 5.9 moved: fn-steer-probe-20261116j).
fn shell_hook_function(name: &str) -> bool {
    name.starts_with("TRAP")
        || matches!(
            name,
            "chpwd"
                | "precmd"
                | "preexec"
                | "periodic"
                | "zshaddhistory"
                | "zshexit"
                | "zsh_directory_name"
                | "command_not_found_handler"
                | "command_not_found_handle"
        )
}

/// F5 (Sieve #16359): a trap whose every signal word is literally `EXIT`,
/// `0` or zsh's `SIGEXIT` runs once its shell is done. Any other word, a
/// word that isn't literal, a mix (`EXIT INT`) or a lower-case name (bash
/// takes it; it isn't read) is a trap that can run again. With no signal
/// word the one operand names the signal to reset, and nothing runs.
fn exit_only_trap(signals: &[&FactsWord]) -> bool {
    signals
        .iter()
        .all(|word| literal(word) && matches!(word.value.as_str(), "EXIT" | "0" | "SIGEXIT"))
}

/// Sieve #27202: a command in this context runs in the walked shell itself:
/// at the top level or in a brace group, an `if`, a loop or a `case` there,
/// never in a subshell, a pipeline stage, a function body, a substitution or
/// another command's text.
fn runs_in_this_shell(context: &[ExecContext]) -> bool {
    context.iter().all(|entry| {
        matches!(
            entry,
            ExecContext::TopLevel
                | ExecContext::CompoundBody(
                    CompoundKind::Brace
                        | CompoundKind::If
                        | CompoundKind::While
                        | CompoundKind::Until
                        | CompoundKind::For
                        | CompoundKind::Case
                )
        )
    })
}

/// Fix F, review 3: the words that, run in this shell, may move it.
const MOVE_WORDS: &[&str] = &[
    "cd", "chdir", "pushd", "popd", "builtin", "command", "eval", "source", ".",
];

/// Fix F, reviews 3 and 4: a word that is, or may be, an option cluster
/// holding `letter` (`-c`, `-Rc`, `-tC`); a word built at run time may be
/// one.
fn may_be_flag(word: &FactsWord, letter: char) -> bool {
    !literal(word)
        || (word.value.starts_with('-')
            && !word.value.starts_with("--")
            && word.value.contains(letter))
}

/// Wren #14629 (2): a variable whose value defines or switches what a command
/// word runs: zsh's `functions` and `options` and its alias tables, bash's
/// `BASH_ALIASES`, and `POSIXLY_CORRECT`; whole, by subscript, or with `+=`.
/// Fix F, review 2: zsh's hook arrays name functions the shell runs with no
/// call word. `chpwd_functions` runs after each `cd` in `zsh -c`, set whole,
/// by `+=` or by subscript (fn-steer-probe-20261115f); the other five are
/// listed with the hook names `shell_hook_function` already holds.
fn changes_shell_commands(name: &str) -> bool {
    let name = name.split_once('[').map_or(name, |(base, _)| base);
    let name = name.strip_suffix('+').unwrap_or(name);
    matches!(
        name,
        "functions"
            | "dis_functions"
            | "options"
            | "aliases"
            | "galiases"
            | "saliases"
            | "dis_aliases"
            | "dis_galiases"
            | "dis_saliases"
            | "BASH_ALIASES"
            | "POSIXLY_CORRECT"
            | "chpwd_functions"
            | "precmd_functions"
            | "preexec_functions"
            | "periodic_functions"
            | "zshaddhistory_functions"
            | "zshexit_functions"
            | "zsh_directory_name_functions"
    )
}

/// Wren #14629 (1): `set` with only its plain options (`-e`, `-u`, `-x`,
/// `-o pipefail` and the like) or positional parameters. Anything else,
/// such as `-r`, `-o restricted` or `-P`, or a word built at run time, is not.
fn plain_set_operands(args: &[&FactsWord]) -> bool {
    const LETTERS: &str = "euxvCfnabhmBHET";
    const NAMES: &[&str] = &[
        "errexit",
        "nounset",
        "xtrace",
        "verbose",
        "pipefail",
        "noclobber",
        "noglob",
        "noexec",
        "allexport",
        "notify",
        "hashall",
        "monitor",
        "braceexpand",
        "histexpand",
        "errtrace",
        "functrace",
    ];
    let mut words = args.iter();
    while let Some(word) = words.next() {
        if !literal(word) {
            return false;
        }
        let value = word.value.as_str();
        if value == "--" || value == "-" {
            // The rest are positional parameters.
            return true;
        }
        let Some(letters) = value.strip_prefix(['-', '+']) else {
            // The first operand that is not an option starts the positional
            // parameters.
            return true;
        };
        let (letters, takes_name) = match letters.strip_suffix('o') {
            Some(rest) => (rest, true),
            None => (letters, false),
        };
        if !letters.chars().all(|ch| LETTERS.contains(ch)) || (letters.is_empty() && !takes_name) {
            return false;
        }
        if takes_name {
            match words.next() {
                Some(name) if literal(name) && NAMES.contains(&name.value.as_str()) => {}
                _ => return false,
            }
        }
    }
    true
}

/// D-10: a redirection that writes or creates its target.
/// Quill #24575 item 2: a redirection that may put text in a file. Besides
/// the kinds [`writes_a_file`] names, an implicit-fd `>&` whose target is not
/// literal: bash redirects stdout and stderr to a file when the word doesn't
/// expand to digits or `-` (`syntax.rs` turns only a literal one into
/// `CombinedOutput`; `file_effects::redirect_effect` reads it the same way).
fn may_write_a_file(redirection: &FactsRedirection) -> bool {
    writes_a_file(redirection.kind)
        || (redirection.kind == RedirectionKind::DuplicateOutput
            && redirection.fd.is_none()
            && !redirection.target.literal)
}

fn writes_a_file(kind: RedirectionKind) -> bool {
    matches!(
        kind,
        RedirectionKind::Output
            | RedirectionKind::Append
            | RedirectionKind::ReadWrite
            | RedirectionKind::Clobber
            | RedirectionKind::CombinedOutput
            | RedirectionKind::CombinedAppend
    )
}

// These explicit assignments can change program lookup or load code before
// an interpreter handles its operands. Never consult the host environment.
pub(crate) fn changes_program_authority(name: &str) -> bool {
    matches!(
        name,
        "PATH"
            | "BASH_ENV"
            | "ENV"
            | "ZDOTDIR"
            | "LD_PRELOAD"
            | "LD_LIBRARY_PATH"
            | "PYTHONPATH"
            | "NODE_OPTIONS"
            | "RUBYOPT"
            | "PERL5OPT"
            | "LUA_INIT"
            // Sieve review F1: xtrace with PS4 runs command substitutions;
            // the loader, gconv and module paths load other code.
            | "SHELLOPTS"
            | "BASHOPTS"
            | "PS4"
            | "LD_AUDIT"
            | "GCONV_PATH"
            | "DYLD_INSERT_LIBRARIES"
            | "DYLD_LIBRARY_PATH"
            | "PYTHONHOME"
            | "NODE_PATH"
            | "PERL5LIB"
            | "PERLLIB"
            | "RUBYLIB"
            | "LUA_PATH"
            | "LUA_CPATH"
    ) || {
        // Exported bash functions shadow the commands a script runs.
        name.starts_with("BASH_FUNC_")
    }
}

/// Batch item 2 (a) (Vellum #25453, Sieve #25459, Wren #25462, #25471): what
/// one command may do to the path variables of the rest of the list.
#[derive(Default)]
struct VarEffects {
    /// Any variable may change: every recorded value is forgotten.
    all: bool,
    /// Only these names may change (a `for` or `select` loop's own name).
    names: Vec<String>,
}

/// Batch item 2 (a): before, any compound forgot every path variable, so a
/// wait loop before a runner hid the runner from the judge (Vellum #25453). A
/// compound is now read like the commands in it: [`may_set_variables`] for
/// each simple command in its bodies, the simple command's word and
/// redirection checks for its own parts (loop words, the `case` subject and
/// patterns, the `[[ … ]]` text, its redirections), and only its own name for
/// a `for` or `select` loop. A subshell's body sets nothing here; its own
/// redirections still count. These forget everything: a function definition
/// (a later call runs its body here), a coprocess (it sets `NAME` and
/// `NAME_PID`), `(( … ))` and an arithmetic `for` (arithmetic assigns),
/// `[[ … ]]` with an arithmetic operator, `-v` or a subscript (`[[ 1 -eq
/// S=1 ]]`, `[[ -v a[S=2] ]]` assign in bash 5.3.9 and zsh 5.9), a compound
/// with assignments of its own, and a compound the parse budget cut (its
/// unseen rest may assign). The checks run before the body is walked, so a
/// use ahead of the body's own assignment stays unresolved.
fn command_var_effects(command: &FactsCommand, effects: &mut VarEffects, in_body: bool) {
    if effects.all {
        return;
    }
    match command {
        FactsCommand::Simple(simple) => {
            effects.all =
                may_set_variables(command) || (in_body && !body_command_keeps_vars(simple));
        }
        FactsCommand::Compound(compound) => compound_var_effects(compound, effects),
    }
}

/// Batch item 2 (a), the net for compound bodies. Before item 2 a body
/// always forgot every path variable; now a simple command in one keeps them
/// only when the shell cannot assign by running it: a program it starts as a
/// file (a path, or a name that is no builtin or reserved word of bash, zsh or
/// POSIX sh, [`SHELL_BUILTINS`]), or one of [`BODY_INERT_BUILTINS`], whose
/// arguments [`may_set_variables`] checks in full. Any other builtin in a body
/// still forgets everything, so a builtin [`may_set_variables`] does not know
/// can't reach a body that used to forget. A function or alias the shell
/// brings from outside the command text is the walker's stated limit, at the
/// top level as here.
fn body_command_keeps_vars(simple: &FactsSimple) -> bool {
    let Some(program) = &simple.program else {
        return true;
    };
    let Some((name, _)) = past_precommand_words(program, &simple.args) else {
        return false;
    };
    name.contains('/') || !SHELL_BUILTINS.contains(&name) || BODY_INERT_BUILTINS.contains(&name)
}

/// Batch item 2 (a): builtins a compound body may run and keep the path
/// variables, because [`may_set_variables`] reads all they can assign
/// (`printf -v` and numbers, `wait -p`, `[ -v …]`, an arithmetic count).
const BODY_INERT_BUILTINS: &[&str] = &[
    ":", "true", "false", "echo", "printf", "pwd", "exit", "break", "continue", "return", "shift",
    "[", "[[", "test", "wait", "kill",
];

/// Batch item 2 (a), probed 2026-12-03 (bash 5.3.9, zsh 5.9): the word a
/// simple command runs in this shell, past the reserved word `time` (and its
/// `-p`) and zsh's precommand words `noglob`, `nocorrect` and `-` (`time read
/// S`, `noglob read S`), with the words after it. None when a word they hide
/// is not literal or is shaped like an assignment (`time S=/b`).
fn past_precommand_words<'a>(
    program: &'a FactsWord,
    args: &'a [FactsWord],
) -> Option<(&'a str, &'a [FactsWord])> {
    let mut name = program.value.as_str();
    let mut args = args;
    while matches!(name, "time" | "noglob" | "nocorrect" | "-") {
        if name == "time" {
            while let Some((option, after)) = args.split_first()
                && literal(option)
                && matches!(option.value.as_str(), "-p" | "--")
            {
                args = after;
            }
        }
        let Some((next, after)) = args.split_first() else {
            break;
        };
        if !literal(next) || assignment_shaped(&next.value) {
            return None;
        }
        name = next.value.as_str();
        args = after;
    }
    Some((name, args))
}

fn compound_var_effects(compound: &FactsCompound, effects: &mut VarEffects) {
    if compound.cut
        || !compound.assignments.is_empty()
        || matches!(
            compound.shape,
            CompoundKind::FunctionDef | CompoundKind::Coproc | CompoundKind::Arith
        )
    {
        effects.all = true;
        return;
    }
    // A word loop's first word is its name (`parse_for`); an arithmetic
    // `for ((…))` keeps its text there instead.
    if matches!(compound.shape, CompoundKind::For | CompoundKind::Select) {
        match compound.words.first() {
            // `IFS` splits every unquoted `$NAME/…` that follows (own_temp's r6).
            Some(name) if literal(name) && valid_env_name(&name.value) && name.value != "IFS" => {
                effects.names.push(name.value.clone());
            }
            _ => {
                effects.all = true;
                return;
            }
        }
    }
    // The loop name is a literal valid name, which none of these checks
    // reads as assigning (Sieve #28267: one rule, shared with the proxy).
    if compound_words_may_assign(compound) {
        effects.all = true;
        return;
    }
    if compound.shape == CompoundKind::Subshell {
        return;
    }
    for body in &compound.bodies {
        for pipeline in &body.pipelines {
            for command in &pipeline.commands {
                command_var_effects(command, effects, true);
                if effects.all {
                    return;
                }
            }
        }
    }
}

/// Whether a compound's own words or redirections may assign as the shell
/// reads them: a redirection that may assign, a `[[ … ]]` operand read as
/// arithmetic or a subscript, a word whose expansion may assign. The one
/// rule [`compound_var_effects`] applies before a compound's bodies, and the
/// proxy's configured-run proof, which reads the bodies itself (Sieve
/// #28250, #28267).
pub fn compound_words_may_assign(compound: &FactsCompound) -> bool {
    redirections_may_assign(&compound.redirections)
        || (compound.shape == CompoundKind::Test && test_words_may_assign(&compound.words))
        || compound
            .words
            .iter()
            .any(|word| may_assign_in_word(word, false))
}

/// Batch item 2 (a): `[[ … ]]` text whose operands are read as arithmetic
/// (`-eq`, `-ne`, `-lt`, `-le`, `-gt`, `-ge`), whose `-v` reads a subscript,
/// or with any subscript or bracket at all (over-broad on purpose: a match
/// only forgets the path variables). Neon ef66c36c items 2-3 (probed, bash
/// 5.3 and zsh 5.9: f4-fix678e-ops.txt, every unary and binary operator):
/// zsh also reads `-t`'s operand as arithmetic (`[[ -t S=0 ]]`, `S++`, a
/// name whose value assigns), so a `-t` followed by anything but a plain
/// integer may assign (`[[ -t 0 ]]` does not); both shells drop a
/// backslash-newline before reading an operator (`-\<newline>eq`); and `(`,
/// `)`, `&&`, `||` and `!` need no spaces (`[[ (-t S=0) ]]`, `x&&-t S=0`).
/// The words are read as one text, so `-t` and its operand may sit in two.
fn test_words_may_assign(words: &[FactsWord]) -> bool {
    let text = words
        .iter()
        .map(|word| word.raw.replace("\\\n", ""))
        .collect::<Vec<_>>()
        .join(" ");
    let tokens: Vec<&str> = text
        .split(|ch: char| ch.is_whitespace() || matches!(ch, '(' | ')' | '&' | '|' | '!'))
        .filter(|token| !token.is_empty())
        .collect();
    tokens.iter().enumerate().any(|(at, token)| {
        matches!(*token, "-eq" | "-ne" | "-lt" | "-le" | "-gt" | "-ge" | "-v")
            || token.contains('[')
            || (*token == "-t"
                && tokens
                    .get(at + 1)
                    .is_some_and(|operand| *operand != "]]" && !plain_integer(operand)))
    })
}

/// Text arithmetic could assign through: an `=` other than the test
/// operators `=`, `==` and `!=`, or `++`/`--` (Sieve #28353).
fn arithmetic_text_may_assign(text: &str) -> bool {
    (text.contains('=') && !matches!(text, "=" | "==" | "!="))
        || text.contains("++")
        || text.contains("--")
}

/// A word zsh's arithmetic reads as a number and nothing else: digits after
/// an optional sign.
fn plain_integer(text: &str) -> bool {
    let digits = text.strip_prefix(['-', '+']).unwrap_or(text);
    !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
}

/// A redirection that may assign in this shell: a target word that may
/// assign, or an unquoted heredoc body that may (Landing-2 review L1).
fn redirections_may_assign(redirections: &[FactsRedirection]) -> bool {
    redirections.iter().any(|redirection| {
        may_assign_in_word(&redirection.target, false)
            || redirection.heredoc.as_ref().is_some_and(|heredoc| {
                !heredoc.quoted
                    && (funsub_in_text(&heredoc.body) || assigning_expansion(&heredoc.body))
            })
    })
}

/// Batch item 2 (a), probed 2026-12-03 in zsh 5.9: an argument zsh reads as
/// arithmetic (`shift`, `break`, `continue`, `return`, a numeric `printf`
/// conversion) may assign (`shift S=1`, `printf %d S=5`) unless it is a plain
/// integer. A name is evaluated too, and its value may assign (`B` holding
/// `SP=1`, the proxy's own-temp rule B3); one that is not literal may hold
/// either.
fn arithmetic_word_may_assign(word: &FactsWord) -> bool {
    let digits = word.value.strip_prefix(['-', '+']).unwrap_or(&word.value);
    !(literal(word) && !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()))
}

/// Batch item 2 (a): a `printf` whose format has a numeric conversion or a
/// `*` width or precision reads those arguments as arithmetic in zsh
/// (`printf '%d' S=5`); the format is reused for extra arguments, so every
/// argument counts.
/// The %n conversion also writes a variable by name.
fn printf_numbers_may_assign(args: &[FactsWord]) -> bool {
    let args = match args.first() {
        Some(word) if literal(word) && word.value == "--" => &args[1..],
        _ => args,
    };
    let Some((format, rest)) = args.split_first() else {
        return false;
    };
    if !literal(format) {
        return true;
    }
    let mut numeric = false;
    let mut chars = format.value.chars();
    while let Some(next) = chars.next() {
        if next != '%' {
            continue;
        }
        for spec in chars.by_ref() {
            match spec {
                '*' => numeric = true,
                '-'
                | '+'
                | ' '
                | '#'
                | '0'..='9'
                | '\''
                | '.'
                | '$'
                | 'h'
                | 'l'
                | 'L'
                | 'q'
                | 'j'
                | 'z'
                | 't' => {}
                'd' | 'i' | 'o' | 'u' | 'x' | 'X' | 'e' | 'E' | 'f' | 'F' | 'g' | 'G' | 'a'
                | 'A' | 'n' => {
                    numeric = true;
                    break;
                }
                _ => break,
            }
        }
    }
    numeric && rest.iter().any(arithmetic_word_may_assign)
}

/// Batch item 2 (a), probed 2026-12-03 in zsh 5.9: `print -v NAME` assigns,
/// and `print -f FORMAT` formats like `printf`. Options end at the first word
/// that is not one, or at `-` or `--`; `-u`, `-C`, `-x` and `-X` take the next
/// word. A word that is not literal may be either.
fn print_may_assign(args: &[FactsWord]) -> bool {
    let mut words = args.iter();
    while let Some(word) = words.next() {
        if !literal(word) {
            return true;
        }
        let value = word.value.as_str();
        if value == "-" || value == "--" || !value.starts_with('-') {
            return false;
        }
        if value.contains(['v', 'f']) {
            return true;
        }
        if value.ends_with(['u', 'C', 'x', 'X']) {
            words.next();
        }
    }
    false
}

/// Batch item 2 (a), probed 2026-12-03 (bash 5.3.9, zsh 5.9): a word shaped
/// like an assignment (`NAME=…`, `NAME+=…`, `NAME[…]=…`). Behind `time` or a
/// zsh precommand word it assigns in this shell (`time S=/b`).
fn assignment_shaped(word: &str) -> bool {
    let Some(eq) = word.find('=') else {
        return false;
    };
    let head = word[..eq].strip_suffix('+').unwrap_or(&word[..eq]);
    let name = head.split('[').next().unwrap_or(head);
    valid_env_name(name)
}

/// F5: whether a simple command could set or unset a shell variable for the
/// rest of the list: a plain assignment, a non-literal program, the builtins
/// that assign variables, and a special builtin with prefix assignments
/// (POSIX keeps those). A prefix assignment on any other command only
/// changes that command's environment. Compounds are read by
/// [`command_var_effects`]; called with one, this answers yes. Public for
/// the proxy's configured-run proof (Sieve #28250), so a quiet step there
/// follows every shape this learns.
pub fn may_set_variables(command: &FactsCommand) -> bool {
    let FactsCommand::Simple(simple) = command else {
        return true;
    };
    let Some(program) = &simple.program else {
        return !simple.assignments.is_empty();
    };
    if !literal(program) {
        return true;
    }
    // r9's gate (Vellum #15050): a word that runs code in this shell
    // (`${ S=…; }`, a zsh `(e…)` qualifier) or an expansion that may assign
    // (`$((S=5))`, `$((S++))`, `${S:=…}`, an array subscript `${A[S=1]}`).
    if simple
        .args
        .iter()
        .map(|word| (word, false))
        .chain(
            simple
                .assignments
                .iter()
                .map(|assignment| (&assignment.value, assignment.array)),
        )
        .any(|(word, array)| may_assign_in_word(word, array))
    {
        return true;
    }
    // Landing-2 review L1: a builtin's heredoc is expanded in this shell; an
    // unquoted body that may assign (any program, on purpose). Its target
    // word may assign too (r9's gate).
    if redirections_may_assign(&simple.redirections) {
        return true;
    }
    // bash's `{NAME}>file` (any redirection operator right after a `{NAME}`
    // word) stores the descriptor it opens in NAME, in this shell. Round 3
    // (Wren #15546, #15551; Vellum #15550): zsh also takes it after spaces
    // (`: x {W} >/dev/null`, measured 2026-11-13), so a redirection after the
    // word with no word between counts, the call scope's rule
    // (`chmod_named_descriptor`). Counted first: 0 verdicts and 0 facts
    // moved (`r3_walker_fd_count.sh`). A program word `{X}` is not literal,
    // so the check above already answers for it.
    if simple.args.iter().any(|word| {
        word.value
            .strip_prefix('{')
            .and_then(|rest| rest.strip_suffix('}'))
            .is_some_and(|name| {
                name.starts_with(|first: char| first == '_' || first.is_ascii_alphabetic())
                    && name
                        .chars()
                        .all(|next| next == '_' || next.is_ascii_alphanumeric())
            })
            && simple.redirections.iter().any(|redirection| {
                redirection.span.start >= word.span.end
                    && !simple.args.iter().any(|other| {
                        other.span.start >= word.span.end
                            && other.span.start < redirection.span.start
                    })
            })
    }) {
        return true;
    }
    // Batch item 2 (a), probed 2026-12-03 (bash 5.3.9, zsh 5.9): the
    // reserved word `time` and zsh's precommand words `noglob`, `nocorrect`
    // and `-` run the next word in this shell (`time read S`, `noglob read
    // S`, `time S=/b`), so the checks below read past them. A word they hide
    // that is not literal may be anything.
    let Some((name, args)) = past_precommand_words(program, &simple.args) else {
        return true;
    };
    // Landing-2 review L3: `D+=/sub` and zsh's `D[1]=x` aren't assignment
    // names to the parser, so they arrive as a program word.
    if appends_or_subscripts(name) {
        return true;
    }
    let special = matches!(
        program.value.as_str(),
        ":" | "."
            | "eval"
            | "exec"
            | "export"
            | "readonly"
            | "return"
            | "set"
            | "shift"
            | "times"
            | "trap"
            | "unset"
    );
    if special && !simple.assignments.is_empty() {
        return true;
    }
    match name {
        "read" | "mapfile" | "readarray" | "getopts" | "declare" | "typeset" | "export"
        | "local" | "readonly" | "unset" | "let" | "eval" | "source" | "." | "builtin"
        | "command" | "exec" => true,
        // Batch item 2 (a), probed 2026-12-03 in zsh 5.9: zsh's assigning
        // builtins (`integer S=5`, `vared S`, `zparseopts -A S`), code run in
        // this shell (`emulate sh -c '…'`, `repeat 1 S=/b`, `repeat S=1 :`), a
        // loop form the parser does not take, and builtins that load code
        // into this shell (`enable -f`, `zmodload`, `autoload`).
        "integer" | "float" | "private" | "vared" | "zparseopts" | "emulate" | "repeat"
        | "foreach" | "enable" | "zmodload" | "autoload" => true,
        // The proxy's own-temp census (r6): history re-runs (`r`, `fc`), a
        // completion builtin with no decision, and zsh module builtins that
        // assign once a shell loads them (`strftime -s`, `zstat -A`, `stat -H`/`-A`, …).
        "r" | "fc" | "compset" | "strftime" | "sysread" | "sysopen" | "zsystem" | "zstat"
        | "stat" | "zselect" | "ztcp" | "zsocket" | "pcre_match" | "pcre_compile" | "zgetattr"
        | "zlistattr" | "ztie" | "zpty" | "nameref" => true,
        // bash's `jobs -x` runs the command it is handed here; zsh's `set -A`
        // assigns an array.
        // Wren #25515, measured in zsh 5.9 (each autoloads): `zformat -f S`,
        // `zregexparse S …` and `getln S` assign; `zstyle` does with an
        // option (`-s`, `-a`, `-b`, `-g`, `-T`; `-e` stores code it runs).
        "zformat" | "zregexparse" | "getln" => true,
        "zstyle" => args
            .iter()
            .any(|word| !literal(word) || word.value.starts_with('-')),
        "jobs" => args.iter().any(|word| {
            !literal(word) || (word.value.starts_with('-') && word.value.contains('x'))
        }),
        "set" => args.iter().any(|word| {
            !literal(word) || (word.value.starts_with(['-', '+']) && word.value.contains('A'))
        }),
        "shift" | "break" | "continue" | "return" => args.iter().any(arithmetic_word_may_assign),
        "print" => print_may_assign(args),
        // Both shells: `-v` evaluates a subscript (`[ -v 'a[S=2]' ]`). zsh
        // reads `-t`'s operand as arithmetic (`[ -t S=0 ]`, `test -t S++`;
        // Neon ef66c36c item 2), unless it is a plain integer (`[ -t 1 ]`);
        // `[`'s closing `]` is no operand. An operator that comes from a
        // variable (`[ "$O" S=0 ]` with `O=-t` in zsh) is a stated limit
        // here; the proxy's configured-run proof refuses it.
        "[" | "test" => {
            let operands = match (name, args.split_last()) {
                ("[", Some((last, rest))) if last.raw == "]" => rest,
                _ => args,
            };
            // Sieve #28353: an operator may come from a variable (`[ "$O"
            // S=0 ]` with `O=-t` assigns in zsh), so a non-literal word with
            // another that arithmetic could assign through forgets too;
            // `[ "$a" = b ]` keeps the variables. A bare name whose value
            // assigns, behind such an operator, stays a stated limit.
            let dynamic = operands.iter().any(|word| !literal(word));
            operands.iter().enumerate().any(|(at, word)| {
                word.value == "-v"
                    || word.value.contains('[')
                    || (word.value == "-t"
                        && operands.get(at + 1).is_some_and(arithmetic_word_may_assign))
                    || (dynamic && literal(word) && arithmetic_text_may_assign(&word.value))
            })
        }
        // A `[[ … ]]` with no shell operator inside stays a `[[` program with
        // data arguments (`parse_command`), so its arithmetic operands, `-v`
        // and subscripts are read here (`[[ 1 -eq S=1 ]]` assigns).
        "[[" => test_words_may_assign(args),
        // Landing-2 review L3: a trap's code runs in this shell later
        // (`trap 'D=/b' DEBUG` before each command).
        "trap" => true,
        // `-v` comes first; a first word that is not literal may be it
        // (`printf $O S x`, `printf {-v,S} x`).
        "printf" => {
            args.first()
                .is_some_and(|word| !literal(word) || word.value.starts_with("-v"))
                || printf_numbers_may_assign(args)
        }
        // `-p` may sit in an option group (`wait -np S`) or come from a word
        // that is not literal.
        "wait" => args.iter().any(|word| {
            !literal(word)
                || (word.value.starts_with('-')
                    && !word.value.starts_with("--")
                    && word.value.contains('p'))
        }),
        _ => false,
    }
}

/// Landing-2 review L3: a word shaped `NAME+=…` or `NAME[…]…` (an append or
/// a subscript assignment the parser keeps as a word).
fn appends_or_subscripts(word: &str) -> bool {
    let name_end = word
        .find(|next: char| !(next == '_' || next.is_ascii_alphanumeric()))
        .unwrap_or(word.len());
    name_end > 0
        && !word.starts_with(|first: char| first.is_ascii_digit())
        && (word[name_end..].starts_with("+=") || word[name_end..].starts_with('['))
}

/// Landing-2 review L4: names bash or zsh set themselves, whose value an
/// assignment doesn't keep (`_`, `PWD`/`OLDPWD` after a cd, `LINENO`,
/// `SECONDS`, `RANDOM`, `BASHPID`, …; probed in bash 5.3.9 and zsh 5.9).
/// The one list every resolver of a variable's value uses (round 3, A:
/// Wren #15340 measured `REPLY`, `OPTARG`, `MAPFILE` and the rest in bash,
/// `bash --posix`, zsh and dash). Round 3, A (Wren #15459, Vellum #15460):
/// also every name the shells mark as their own, read on 2026-11-13: zsh
/// 5.9's `${(k)parameters[(R)*special*]}` with every module loaded (the tied
/// pairs `path`/`PATH`, the prompt names, `USERNAME`, …) and a clean bash's
/// `env -i bash --norc --noprofile -c 'compgen -v'` (`SHELLOPTS`, …).
pub fn shell_managed_name(name: &str) -> bool {
    const NAMES: &[&str] = &[
        "_",
        "PWD",
        "OLDPWD",
        "LINENO",
        "SECONDS",
        "RANDOM",
        "SRANDOM",
        "EPOCHSECONDS",
        "EPOCHREALTIME",
        "BASHPID",
        "HISTCMD",
        "FUNCNAME",
        "GROUPS",
        "DIRSTACK",
        "PIPESTATUS",
        "OPTIND",
        "OPTARG",
        "REPLY",
        "UID",
        "EUID",
        "PPID",
        "COLUMNS",
        "LINES",
        "MAPFILE",
        "COPROC",
        "argv",
        "status",
        "pipestatus",
        "ERRNO",
        "TRY_BLOCK_ERROR",
        "TRY_BLOCK_INTERRUPT",
        "MATCH",
        // Wren #25515: `[[ … =~ … ]]` overwrites it (bash; zsh with the
        // `BASH_REMATCH` option).
        "BASH_REMATCH",
        "MBEGIN",
        "MEND",
        "match",
        "mbegin",
        "mend",
        "reply",
        "TTYIDLE",
        "HISTNO",
        "ARGC",
        "BASH",
        "BASHOPTS",
        "BASH_ALIASES",
        "BASH_ARGC",
        "BASH_ARGV",
        "BASH_ARGV0",
        "BASH_CMDS",
        "BASH_COMMAND",
        "BASH_EXECUTION_STRING",
        "BASH_LINENO",
        "BASH_LOADABLES_PATH",
        "BASH_MONOSECONDS",
        "BASH_SOURCE",
        "BASH_SUBSHELL",
        "BASH_VERSINFO",
        "BASH_VERSION",
        "CDPATH",
        "COMP_WORDBREAKS",
        "EGID",
        "FIGNORE",
        "FPATH",
        "FUNCNEST",
        "GID",
        "HISTCHARS",
        "HISTSIZE",
        "HOME",
        "HOSTNAME",
        "HOSTTYPE",
        "IFS",
        "KEYBOARD_HACK",
        "LANG",
        "LC_NUMERIC",
        "LC_TIME",
        "MACHTYPE",
        "MAILPATH",
        "MANPATH",
        "MODULE_PATH",
        "NULLCMD",
        "OPTERR",
        "OSTYPE",
        "PATH",
        "PROMPT",
        "PROMPT2",
        "PROMPT3",
        "PROMPT4",
        "PS1",
        "PS2",
        "PS3",
        "PS4",
        "PSVAR",
        "READNULLCMD",
        "SAVEHIST",
        "SHELL",
        "SHELLOPTS",
        "SHLVL",
        "SPROMPT",
        "TERM",
        "USERNAME",
        "WATCH",
        "WORDCHARS",
        "ZCURSES_COLORS",
        "ZCURSES_COLOR_PAIRS",
        "ZSH_EVAL_CONTEXT",
        "ZSH_SUBSHELL",
        "aliases",
        "builtins",
        "cdpath",
        "commands",
        "dirstack",
        "dis_aliases",
        "dis_builtins",
        "dis_functions",
        "dis_functions_source",
        "dis_galiases",
        "dis_patchars",
        "dis_reswords",
        "dis_saliases",
        "epochtime",
        "errnos",
        "fignore",
        "fpath",
        "funcfiletrace",
        "funcsourcetrace",
        "funcstack",
        "functions",
        "functions_source",
        "functrace",
        "galiases",
        "histchars",
        "history",
        "historywords",
        "jobdirs",
        "jobstates",
        "jobtexts",
        "keymaps",
        "langinfo",
        "mailpath",
        "manpath",
        "mapfile",
        "module_path",
        "modules",
        "nameddirs",
        "options",
        "parameters",
        "patchars",
        "path",
        "prompt",
        "psvar",
        "reswords",
        "saliases",
        "sysparams",
        "termcap",
        "terminfo",
        "userdirs",
        "usergroups",
        "watch",
        "widgets",
        "zcurses_attrs",
        "zcurses_colors",
        "zcurses_keycodes",
        "zcurses_windows",
        "zsh_eval_context",
        "zsh_scheduled_events",
    ];
    NAMES.contains(&name)
        || ["BASH_", "ZSH_", "COMP_", "READLINE_"]
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

/// r9's gate (Vellum #15050): a word that may assign a variable in this
/// shell: code run in it (a funsub, [`zsh_glob_code`]), or an arithmetic or
/// parameter expansion that assigns ([`assigning_expansion`]). Over-broad on
/// purpose: a match only drops the path variables' values.
fn may_assign_in_word(word: &FactsWord, array: bool) -> bool {
    zsh_glob_code(word, array)
        || (!literal(word) && (funsub_in_text(&word.raw) || assigning_expansion(&word.raw)))
}

/// POSIX special built-ins whose prefix assignments (`VAR=val builtin`) may
/// persist into the current shell environment under POSIX / dash.
fn is_posix_special_builtin(program: &str) -> bool {
    matches!(
        program,
        ":" | "."
            | "source"
            | "break"
            | "continue"
            | "eval"
            | "exec"
            | "exit"
            | "export"
            | "readonly"
            | "return"
            | "set"
            | "shift"
            | "times"
            | "trap"
            | "unset"
    )
}

/// Whether the raw shell word contains a single-quoted or backslash-escaped
/// `$PATH` / `${PATH}` (meaning at least one `$PATH` segment is treated as the
/// literal relative path `./$PATH`, not inherited `$PATH`).
fn raw_has_literal_path_var(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let mut i = 0;
    let mut in_double = false;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                if let Some(rest) = raw.get(i + 1..)
                    && (rest.starts_with("$PATH") || rest.starts_with("${PATH}"))
                {
                    return true;
                }
                i = (i + 2).min(bytes.len());
            }
            b'"' => {
                in_double = !in_double;
                i += 1;
            }
            b'\'' if !in_double => {
                let start = i + 1;
                let end = raw[start..]
                    .find('\'')
                    .map_or(bytes.len(), |offset| start + offset);
                let single_body = &raw[start..end];
                if single_body.contains("$PATH") || single_body.contains("${PATH}") {
                    return true;
                }
                i = (end + 1).min(bytes.len());
            }
            _ => i += 1,
        }
    }
    false
}

/// Parse a `PATH` assignment value into ordered [`UnsafePathEntry`] items.
/// Expands `$PATH` / `${PATH}` against `prior` ONLY when the word is actually
/// expanded by the shell (`!is_literal` and not quoted/escaped in `raw`);
/// literal `'$PATH'` / `"\$PATH"` becomes a relative [`UnsafePathEntry::Literal`]
/// so verification fails closed. Any command substitution or other dynamic
/// component produces [`UnsafePathEntry::Dynamic`].
fn parse_path_entries(
    value: &str,
    is_literal: bool,
    raw: &str,
    has_command_subst: bool,
    prior: Option<&[UnsafePathEntry]>,
) -> Vec<UnsafePathEntry> {
    const MAX_ENTRIES: usize = 64;
    if has_command_subst {
        return vec![UnsafePathEntry::Dynamic(value.to_string())];
    }
    if value.is_empty() {
        return vec![UnsafePathEntry::Literal(String::new())];
    }
    let literal_dollar_path = is_literal || raw_has_literal_path_var(raw);
    let mut out = Vec::new();
    for part in value.split(':') {
        if out.len() >= MAX_ENTRIES {
            return vec![UnsafePathEntry::Dynamic(value.to_string())];
        }
        if matches!(part, "$PATH" | "${PATH}") {
            if literal_dollar_path {
                out.push(UnsafePathEntry::Literal(part.to_string()));
            } else if let Some(prev) = prior {
                if out.len().saturating_add(prev.len()) > MAX_ENTRIES {
                    return vec![UnsafePathEntry::Dynamic(value.to_string())];
                }
                out.extend(prev.iter().cloned());
            } else {
                out.push(UnsafePathEntry::InheritedPath);
            }
        } else if !is_literal && part.contains(['$', '`', '~', '*', '?', '[', '{', '}']) {
            out.push(UnsafePathEntry::Dynamic(part.to_string()));
        } else {
            out.push(UnsafePathEntry::Literal(part.to_string()));
        }
    }
    out
}

fn role_mutator<'a>(program: &str, mut args: impl Iterator<Item = &'a FactsWord>) -> bool {
    matches!(program, "alias" | "builtin")
        || (matches!(
            program,
            "export" | "readonly" | "declare" | "typeset" | "local" | "unset"
        ) && args.any(|word| {
            changes_program_authority(word.value.split('=').next().unwrap_or_default())
        }))
}

/// Same as [`role_mutator`] except pure `export PATH=...` (with an explicit
/// `=`, no other program-authority variables, and no `unset PATH`) returns
/// `false` so Bug 3b can verify `export PATH="/safe:$PATH"; python3 ...` on
/// local disk while keeping `export PYTHONPATH=...` / `alias` fail-closed.
fn role_mutator_non_path<'a>(program: &str, mut args: impl Iterator<Item = &'a FactsWord>) -> bool {
    matches!(program, "alias" | "builtin")
        || (program == "unset"
            && args.any(|word| {
                changes_program_authority(word.value.split('=').next().unwrap_or_default())
            }))
        || (matches!(
            program,
            "export" | "readonly" | "declare" | "typeset" | "local"
        ) && args.any(|word| match word.value.split_once('=') {
            Some(("PATH", _)) => !word.expansions.is_empty(),
            Some((name, _)) => changes_program_authority(name),
            None => changes_program_authority(&word.value),
        }))
}

/// Standard system binary directories that `env [-i] PATH=…` may name without
/// redirecting program lookup to a user- or attacker-writable folder
/// (Sieve #24497 (3)(i); keeps `env PATH=/fixture/fakebin bash /fixture/data`
/// rejected).
const SAFE_ENV_PATH_DIRS: &[&str] = &[
    "/bin",
    "/sbin",
    "/usr/bin",
    "/usr/sbin",
    "/usr/local/bin",
    "/usr/local/sbin",
];

/// Standard system directories that hold user interpreters (`bash`, `sh`,
/// `python3`, `node`, …). Once one appears before any untrusted entry in
/// `PATH`, a later untrusted entry cannot shadow the system interpreter
/// (Wren #25321 item 4).
pub const SAFE_INTERPRETER_PATH_DIRS: &[&str] = &["/usr/bin", "/bin", "/usr/local/bin"];

/// Order-aware `PATH` safety check (Wren #25321 item 4): returns the first
/// untrusted entry that precedes the first safe system interpreter directory,
/// or any relative / empty / dot-segment literal entry anywhere in `entries`
/// (including single-quoted `'$PATH'` or `"\$PATH"`), or `None` when a safe
/// interpreter directory comes first and all later literal entries are clean
/// absolute paths.
fn first_unsafe_env_path_entry(
    entries: &[UnsafePathEntry],
    active_dir: Option<&str>,
) -> Option<String> {
    if entries.is_empty() {
        return Some("(empty)".to_string());
    }
    let active_abs = active_dir.filter(|dir| dir.starts_with('/'));
    let mut saw_safe_interpreter_dir = false;
    for item in entries {
        match item {
            UnsafePathEntry::Literal(entry) => {
                let unsafe_shape = entry.is_empty()
                    || !entry.starts_with('/')
                    || entry.split('/').any(|part| part == "." || part == "..");
                if unsafe_shape {
                    return Some(if entry.is_empty() {
                        "(empty entry)".to_string()
                    } else {
                        entry.clone()
                    });
                }
                let trimmed = entry.trim_end_matches('/');
                let is_safe_system = SAFE_ENV_PATH_DIRS.contains(&trimmed)
                    && !active_abs.is_some_and(|dir| path_covers_dir(dir, trimmed));
                if is_safe_system {
                    if SAFE_INTERPRETER_PATH_DIRS.contains(&trimmed) {
                        saw_safe_interpreter_dir = true;
                    }
                    continue;
                }
                if !saw_safe_interpreter_dir {
                    return Some(entry.clone());
                }
            }
            UnsafePathEntry::InheritedPath => {
                if !saw_safe_interpreter_dir {
                    return Some("$PATH".to_string());
                }
            }
            UnsafePathEntry::Dynamic(raw) => {
                if !saw_safe_interpreter_dir {
                    return Some(raw.clone());
                }
            }
        }
    }
    None
}

fn safe_env_path_value(value: &str, active_dir: Option<&str>) -> bool {
    if value.is_empty() {
        return false;
    }
    let active_abs = active_dir.filter(|dir| dir.starts_with('/'));
    for entry in value.split(':') {
        if entry.is_empty()
            || !entry.starts_with('/')
            || entry.split('/').any(|part| part == "." || part == "..")
        {
            return false;
        }
        let trimmed = entry.trim_end_matches('/');
        if !SAFE_ENV_PATH_DIRS.contains(&trimmed) {
            return false;
        }
        if active_abs.is_some_and(|dir| path_covers_dir(dir, trimmed)) {
            return false;
        }
    }
    true
}

/// Whether `exact` (the literal prefix before a non-literal word in an
/// interpreter invocation) already specifies inline code (`-c`, `-m`, `-e`, …),
/// in which case later words are arguments to inline code rather than a script
/// operand.
fn exact_prefix_has_inline_option(program: &str, exact: &[&str]) -> bool {
    let python = derived::is_python_interpreter(program);
    for &arg in exact {
        if arg == "--" {
            return false;
        }
        if arg == "-" {
            return true;
        }
        if python && (arg.starts_with("-c") || arg.starts_with("-m")) {
            return true;
        }
        if program == "node"
            && (arg == "--eval"
                || arg.starts_with("--eval=")
                || arg == "--print"
                || arg.starts_with("--print=")
                || arg.starts_with("-e")
                || arg.starts_with("-p"))
        {
            return true;
        }
        if matches!(program, "pwsh" | "powershell") {
            let stripped = arg
                .strip_prefix("--")
                .or_else(|| arg.strip_prefix('-'))
                .or_else(|| arg.strip_prefix('/'))
                .unwrap_or("");
            let flag = stripped
                .split_once([':', '='])
                .map_or(stripped, |(k, _)| k)
                .to_ascii_lowercase();
            if flag == "ec"
                || (!flag.is_empty()
                    && ("command".starts_with(&flag) || "encodedcommand".starts_with(&flag)))
            {
                return true;
            }
        }
        if matches!(
            arg,
            "-c" | "-e" | "-m" | "--eval" | "-Command" | "-EncodedCommand"
        ) {
            return true;
        }
    }
    false
}

/// First literal non-option word in `words` that carries a script extension,
/// used to identify an unplaced script operand after a non-literal word
/// (`python3 $OPTS x.py`, `bash $OPTS rel.sh`).
fn first_literal_script_after<'a>(words: &[&'a FactsWord]) -> Option<&'a str> {
    for word in words {
        if !literal(word) {
            continue;
        }
        if word.value.starts_with('-') {
            continue;
        }
        if derived::literal_path(&word.value) && derived::has_any_script_extension(&word.value) {
            return Some(word.value.as_str());
        }
        break;
    }
    None
}

fn next_word_index(resolution: &Resolution, hop_pos: usize, words_len: usize) -> usize {
    if let Some(next) = resolution.hops.get(hop_pos + 1) {
        return next.index.min(words_len);
    }
    match resolution.payload {
        Payload::Program(i)
        | Payload::ScriptFile(i)
        | Payload::CommandString { index: i, .. }
        | Payload::Remote { index: i, .. }
        | Payload::ExecUntil { start: i, .. }
        | Payload::Incomplete { at: i, .. } => i.min(words_len),
        Payload::SplitArgv { .. }
        | Payload::InterpreterSource
        | Payload::NoExecution
        | Payload::StdinScript => words_len,
    }
}

/// Only wrappers with understood local namespace behavior can carry a file
/// capability. This deliberately under-approximates legacy hydration hints.
fn exact_local_resolution(
    words: &[&FactsWord],
    resolution: &Resolution,
    active_dir: Option<&str>,
) -> bool {
    exact_local_resolution_inner(words, resolution, active_dir, true)
}

/// Same as [`exact_local_resolution`] except `env PATH=...` (without command
/// substitutions) is allowed so Bug 3b can distinguish pure `PATH` mutations
/// from non-`PATH` authority mutations (`PYTHONPATH`, `env -C`, unknown hops).
fn exact_local_resolution_non_path(words: &[&FactsWord], resolution: &Resolution) -> bool {
    exact_local_resolution_inner(words, resolution, None, false)
}

fn exact_local_resolution_inner(
    words: &[&FactsWord],
    resolution: &Resolution,
    active_dir: Option<&str>,
    check_env_path: bool,
) -> bool {
    resolution.hops.iter().enumerate().all(|(hop_pos, hop)| {
        let known = matches!(
            hop.wrapper,
            "env"
                | "rtk"
                | "tkr"
                | "sudo"
                | "doas"
                | "command"
                | "exec"
                | "nice"
                | "ionice"
                | "taskset"
                | "chrt"
                | "prlimit"
                | "timeout"
                | "nohup"
                // Round 3 (Vellum #15556): the same file in the same root
                // and folder, in a new session.
                | "setsid"
                | "stdbuf"
                | "time"
                // A scope runs the command as systemd-run's own child: the
                // same folder, environment and files (Sieve #28392).
                | "systemd-run"
                | "bash"
                | "sh"
                | "zsh"
                | "dash"
                | "ksh"
                | "source"
                | "."
                | "python"
                | "python3"
                | "perl"
                | "ruby"
                | "php"
                | "node"
                | "lua"
                | "pwsh"
                | "powershell"
        );
        let hop_end = next_word_index(resolution, hop_pos, words.len());
        let hop_args = &words[(hop.index + 1).min(hop_end)..hop_end];
        let env_or_sudo_safe = match hop.wrapper {
            "env" => {
                literal(words[hop.index])
                    && hop_args.iter().all(|word| {
                        if !check_env_path
                            && word.expansions.is_empty()
                            && word.value.starts_with("PATH=")
                        {
                            return true;
                        }
                        literal(word)
                            && match word.value.split_once('=') {
                                Some(("PATH", value)) => safe_env_path_value(value, active_dir),
                                Some((name, _)) => !changes_program_authority(name),
                                None => true,
                            }
                    })
            }
            "sudo" => !hop_args.iter().any(|word| {
                word.value
                    .split_once('=')
                    .is_some_and(|(name, _)| changes_program_authority(name))
            }),
            // Neon (Orchestrator #28423): systemd-run rewrites its command's
            // words before they run, so an option word before the script
            // (`python3 -W '$W' F`, `timeout '$T'`) may change what runs.
            "systemd-run" => {
                systemd_run_scope_is_local(hop_args)
                    && !words[hop_end..]
                        .iter()
                        .any(|word| systemd_run_rewrites(word))
            }
            _ => true,
        };
        known
            && env_or_sudo_safe
            && !hop_args.iter().any(|word| {
                let arg = word.value.as_str();
                match hop.wrapper {
                    "env" => {
                        arg == "--chdir"
                            || arg.starts_with("--chdir=")
                            || arg.starts_with("-S")
                            || arg == "--split-string"
                            || arg.starts_with("--split-string=")
                            || (arg.starts_with('-') && !arg.starts_with("--") && arg.contains('C'))
                    }
                    "sudo" => {
                        arg.starts_with("--chdir")
                            || arg.starts_with("--chroot")
                            || matches!(arg, "--login" | "--shell")
                            || (arg.starts_with('-')
                                && !arg.starts_with("--")
                                && arg.contains(['D', 'R', 'i', 's']))
                    }
                    "doas" => arg == "-s",
                    _ => false,
                }
            })
    })
}

/// Where the command a `systemd-run` hop runs starts, when systemd-run will
/// expand its words: the first such hop without `--expand-environment=no`
/// (or `false`, `0`, `off`) among its own options.
fn systemd_run_command_start(words: &[&FactsWord], resolution: &Resolution) -> Option<usize> {
    resolution
        .hops
        .iter()
        .enumerate()
        .find_map(|(position, hop)| {
            if hop.wrapper != "systemd-run" {
                return None;
            }
            let start = next_word_index(resolution, position, words.len());
            let options = words.get(hop.index + 1..start).unwrap_or_default();
            let kept = options.iter().any(|word| {
                matches!(
                    word.value.as_str(),
                    "--expand-environment=no"
                        | "--expand-environment=false"
                        | "--expand-environment=0"
                        | "--expand-environment=off"
                )
            });
            (!kept).then_some(start)
        })
}

/// The words of a simple command with each word systemd-run rewrites (from
/// `systemd_run_command_start` on) read as one the shell expands: not
/// literal, no home tilde. None when systemd-run rewrites none of them.
fn systemd_run_rewritten(words: &[&FactsWord], resolution: &Resolution) -> Option<Vec<FactsWord>> {
    let start = systemd_run_command_start(words, resolution)?;
    words[start..]
        .iter()
        .any(|word| systemd_run_rewrites(word))
        .then(|| {
            words
                .iter()
                .enumerate()
                .map(|(at, word)| {
                    let mut word = (*word).clone();
                    if at >= start && systemd_run_rewrites(&word) {
                        word.literal = false;
                        word.home_tilde = false;
                    }
                    word
                })
                .collect()
        })
}

/// Whether systemd-run rewrites this word of its command: `${` anywhere, or
/// a word starting with `$` (a whole-word `$NAME`; `$$` is its escape, also
/// a rewrite).
fn systemd_run_rewrites(word: &FactsWord) -> bool {
    word.value.contains("${") || word.value.starts_with('$')
}

/// Sieve #28392 (Vellum #28396: the judge saw 8 KB of a script run this
/// way): `systemd-run --scope` runs its command as its own child, with the
/// caller's folder, environment and mount view, and no unit-file expansion,
/// so the file it runs is the file named here. Only that: `--scope` given,
/// every word literal, every option on this list, `-p` only a
/// resource-control property (the only kind a scope takes), and `-E` never a
/// name that changes which program or code loads. A service unit (no
/// `--scope`) starts elsewhere, with the manager's environment, and stays
/// unknown.
fn systemd_run_scope_is_local(options: &[&FactsWord]) -> bool {
    const FLAGS: &[&str] = &[
        "--scope",
        "--user",
        "--system",
        "--quiet",
        "-q",
        "--same-dir",
        "-d",
        "--collect",
        "-G",
        "--no-ask-password",
    ];
    const VALUED: &[&str] = &["--unit", "-u", "--description", "--slice", "--nice"];
    const RESOURCE_PROPERTIES: &[&str] = &[
        "MemoryMax",
        "MemoryHigh",
        "MemoryLow",
        "MemoryMin",
        "MemorySwapMax",
        "CPUQuota",
        "CPUWeight",
        "StartupCPUWeight",
        "AllowedCPUs",
        "IOWeight",
        "StartupIOWeight",
        "TasksMax",
        "CPUAccounting",
        "MemoryAccounting",
        "IOAccounting",
        "TasksAccounting",
        "OOMPolicy",
        "RuntimeMaxSec",
    ];
    let property = |value: &str| {
        value
            .split_once('=')
            .is_some_and(|(name, _)| RESOURCE_PROPERTIES.contains(&name))
    };
    let setenv = |value: &str| {
        value
            .split_once('=')
            .is_some_and(|(name, _)| !name.is_empty() && !changes_program_authority(name))
    };
    if !options.iter().all(|word| literal(word)) {
        return false;
    }
    let mut scope = false;
    let mut words = options.iter().map(|word| word.value.as_str());
    while let Some(word) = words.next() {
        let ok = if word == "--scope" {
            scope = true;
            true
        } else if FLAGS.contains(&word) {
            true
        } else if VALUED.contains(&word) {
            words.next().is_some()
        } else if VALUED
            .iter()
            .any(|option| option.starts_with("--") && word.starts_with(&format!("{option}=")))
        {
            true
        } else if matches!(word, "-p" | "--property") {
            words.next().is_some_and(property)
        } else if let Some(value) = word.strip_prefix("--property=") {
            property(value)
        } else if let Some(value) = word.strip_prefix("-p").filter(|value| !value.is_empty()) {
            property(value)
        } else if matches!(word, "-E" | "--setenv") {
            words.next().is_some_and(setenv)
        } else if let Some(value) = word.strip_prefix("--setenv=") {
            setenv(value)
        } else if let Some(value) = word.strip_prefix("-E").filter(|value| !value.is_empty()) {
            setenv(value)
        } else {
            false
        };
        if !ok {
            return false;
        }
    }
    scope
}

/// The simple command whose payload may read a stdin script, and what
/// precedes it in its pipeline.
struct Stdin<'a> {
    simple: &'a FactsSimple,
    producer: &'a Producer<'a>,
}

/// Whether a word's runtime value is its text. Besides the parser's
/// literal words, a bare bracket word (`[`, `[[`, `]`, `]]`) is literal: the
/// parser marks `[` as a glob character, but a lone bracket matches nothing.
fn literal(word: &FactsWord) -> bool {
    word.literal || matches!(word.raw.as_str(), "[" | "]" | "[[" | "]]")
}

/// Train 2 row 1 (Sieve): whether some shell may pass a word other than as
/// its value, from what stands outside quotes in its text, so it is not
/// counted as exactly what the shell passes (`Execution::argv_literal`). Found
/// by diffing these facts against bash 5.3 and zsh 5.9 (dossier
/// `argv_literal_diff.py`):
/// - `$'…'` (decoded to characters where the shell gives bytes) and `$"…"`
///   (bash translates it, zsh keeps the `$`);
/// - zsh `=name` (the program's path, option EQUALS, on by default);
/// - `~` anywhere (bash expands it after `=` or `:` in `name=…` words, zsh
///   extended glob reads `a~b` as a pattern);
/// - `^`, `#` (zsh extended glob) and `(` (bash extglob, zsh glob groups).
///
/// The same characters inside single or double quotes are text
/// (`'cost: $'`, `"HEAD^"`).
fn shell_may_rewrite(raw: &str) -> bool {
    let mut chars = raw.chars().peekable();
    let mut quote = None;
    // Whether the value has a character yet: zsh `=name` applies to an
    // unquoted `=` that starts the value, even after empty quotes (`''=ls`).
    let mut started = false;
    while let Some(c) = chars.next() {
        match quote {
            Some('\'') => {
                if c == '\'' {
                    quote = None;
                } else {
                    started = true;
                }
            }
            Some(_) => match c {
                '\\' => {
                    // A backslash-newline is removed; anything else is text.
                    started |= chars.next().is_some_and(|next| next != '\n');
                }
                '"' => quote = None,
                _ => started = true,
            },
            None => match c {
                '\\' => {
                    started |= chars.next().is_some_and(|next| next != '\n');
                }
                '\'' | '"' => quote = Some(c),
                '$' if matches!(chars.peek(), Some('\'' | '"')) => return true,
                '~' | '^' | '#' | '(' => return true,
                '=' if !started => return true,
                _ => started = true,
            },
        }
    }
    false
}

/// The registry's view of a simple command's words.
fn views<'a>(words: &[&'a FactsWord]) -> Vec<WordView<'a>> {
    words
        .iter()
        .map(|word| WordView {
            value: &word.value,
            literal: literal(word),
        })
        .collect()
}

/// Splits an `env -S` payload into words the way `env` does, or `None` when
/// that cannot be modelled exactly (D4): a backslash escape or `$` (env's own
/// escapes and `${VAR}` expansion), a `#` comment at a word start, an
/// unbalanced quote, or no (or an empty) program word. Quotes group characters and are
/// removed; operator and glob characters are ordinary characters, because
/// `env` runs no shell.
pub(crate) fn split_env_string(payload: &str) -> Option<Vec<String>> {
    if payload.contains(['\\', '$']) {
        return None;
    }
    let mut split = Vec::new();
    let mut current: Option<String> = None;
    let mut chars = payload.chars();
    while let Some(ch) = chars.next() {
        match ch {
            ch if ch.is_ascii_whitespace() => split.extend(current.take()),
            '#' if current.is_none() => return None,
            '\'' | '"' => {
                let text = current.get_or_insert_with(String::new);
                loop {
                    match chars.next() {
                        Some(next) if next == ch => break,
                        Some(next) => text.push(next),
                        None => return None,
                    }
                }
            }
            ch => current.get_or_insert_with(String::new).push(ch),
        }
    }
    split.extend(current);
    match split.first() {
        Some(program) if !program.is_empty() => Some(split),
        _ => None,
    }
}

/// The values of `words` for the derived-facts rules; a non-literal word
/// becomes `$`, which is never a path but still counts as an operand.
fn word_values<'a>(words: &[&'a FactsWord]) -> Vec<&'a str> {
    words
        .iter()
        .map(|word| {
            if literal(word) {
                word.value.as_str()
            } else {
                "$"
            }
        })
        .collect()
}

fn with(context: &[ExecContext], level: Option<ExecContext>) -> Vec<ExecContext> {
    let mut extended = context.to_vec();
    extended.extend(level);
    extended
}

fn hops(via: &[Via]) -> Vec<WrapperHop> {
    via.iter()
        .map(|hop| WrapperHop {
            wrapper: hop.wrapper.clone(),
            span: hop.root.then_some(hop.span),
        })
        .collect()
}

/// Deepest `find -exec`/`env -S` continuation the walker follows.
const MAX_CONTINUATIONS: usize = syntax::MAX_DEPTH;

/// The last `MAX_WRAPPER_HOPS` hops passed, the `via` of an execution.
fn recent(passed: &[Via]) -> &[Via] {
    &passed[passed.len().saturating_sub(wrappers::MAX_WRAPPER_HOPS)..]
}

fn covering(words: &[&FactsWord]) -> Span {
    match (words.first(), words.last()) {
        (Some(first), Some(last)) => Span {
            start: first.span.start,
            end: last.span.end,
        },
        _ => Span { start: 0, end: 0 },
    }
}

/// Lower-case basename used to match program names.
pub(crate) fn normalize_program(value: &str) -> String {
    let value = super::wrappers::without_zsh_equals(value);
    let base = value
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(value)
        .to_ascii_lowercase();
    match base.as_str() {
        "rtk.exe" => "rtk".to_string(),
        "tkr.exe" => "tkr".to_string(),
        "pwsh.exe" => "pwsh".to_string(),
        "powershell.exe" => "powershell".to_string(),
        _ => base,
    }
}

/// A non-literal word right after a `-c` option of a shell: its command
/// string cannot be resolved.
fn unresolved_shell_string(words: &[&FactsWord], at: usize) -> bool {
    let Some(word) = words.get(at) else {
        return false;
    };
    let Some(previous) = at.checked_sub(1).and_then(|index| words.get(index)) else {
        return false;
    };
    !word.literal
        && previous.literal
        && previous.value.starts_with('-')
        && !previous.value.starts_with("--")
        && previous.value.ends_with('c')
}

/// A redirection that gives the command its stdin.
fn stdin_redirection(simple: &FactsSimple) -> Option<&FactsRedirection> {
    simple.redirections.iter().rev().find(|redirection| {
        matches!(redirection.fd, None | Some(0))
            && matches!(
                redirection.kind,
                RedirectionKind::Heredoc
                    | RedirectionKind::Herestring
                    | RedirectionKind::Input
                    | RedirectionKind::ReadWrite
                    | RedirectionKind::DuplicateInput
            )
    })
}

/// The interpreters whose program source arm N records, by the options that
/// carry inline source, take an operand, or name another source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SourceFamily {
    Python,
    Perl,
    Node,
    Deno,
    Ruby,
    Php,
}

impl SourceFamily {
    fn of(program: &str) -> Option<Self> {
        let program = program.strip_suffix(".exe").unwrap_or(program);
        if derived::is_python_interpreter(program) {
            return Some(Self::Python);
        }
        match program {
            "perl" => Some(Self::Perl),
            "node" | "nodejs" | "bun" => Some(Self::Node),
            "deno" => Some(Self::Deno),
            "ruby" => Some(Self::Ruby),
            "php" => Some(Self::Php),
            _ => None,
        }
    }

    /// Classify one option token (`value` starts with `-` and is not `-` or `--`)
    /// handling bundled short flags (`-uc`, `-Bc`, `-pe`, `-ne`, `-wle`, `-nr`) and
    /// attached inline code (`-c"..."`, `-e"..."`, `-r"..."`, `--eval=...`, `--print=...`)
    /// while respecting operand-taking flags (`-W`, `-X`, `-m`, `-r`, `-I`, `-d`, ...)
    /// so flag arguments are never misclassified as inline code.
    fn classify_option_word<'a>(self, word: &'a str) -> OptionStep<'a> {
        if let Some(long) = word.strip_prefix("--") {
            return match self {
                Self::Node => {
                    if long == "eval" {
                        OptionStep::InlineNext
                    } else if long == "print" {
                        OptionStep::PrintOrInlineNext
                    } else if let Some(code) = long
                        .strip_prefix("eval=")
                        .or_else(|| long.strip_prefix("print="))
                    {
                        OptionStep::InlineAttached(code)
                    } else if matches!(
                        long,
                        "require"
                            | "import"
                            | "loader"
                            | "experimental-loader"
                            | "conditions"
                            | "input-type"
                    ) {
                        OptionStep::ConsumesNext
                    } else {
                        OptionStep::Standalone
                    }
                }
                Self::Python => {
                    if long == "check-hash-based-pycs" {
                        OptionStep::ConsumesNext
                    } else {
                        OptionStep::Standalone
                    }
                }
                _ => OptionStep::Standalone,
            };
        }

        let Some(cluster) = word.strip_prefix('-') else {
            return OptionStep::Standalone;
        };
        if cluster.is_empty() {
            return OptionStep::Standalone;
        }

        match self {
            Self::Python => {
                for (at, ch) in cluster.char_indices() {
                    let tail = &cluster[at + ch.len_utf8()..];
                    match ch {
                        'c' => {
                            return if tail.is_empty() {
                                OptionStep::InlineNext
                            } else {
                                OptionStep::InlineAttached(tail)
                            };
                        }
                        'm' => return OptionStep::RunsOtherSource,
                        'W' | 'X' | 'Q' => {
                            return if tail.is_empty() {
                                OptionStep::ConsumesNext
                            } else {
                                OptionStep::Standalone
                            };
                        }
                        'b' | 'B' | 'd' | 'E' | 'h' | 'i' | 'I' | 'J' | 'O' | 'P' | 'q' | 'R'
                        | 's' | 'S' | 'u' | 'U' | 'v' | 'V' | 'x' | '?' => {}
                        _ => return OptionStep::Standalone,
                    }
                }
                OptionStep::Standalone
            }
            Self::Node => {
                if let Some(code) = cluster
                    .strip_prefix("e=")
                    .or_else(|| cluster.strip_prefix("p="))
                {
                    return OptionStep::InlineAttached(code);
                }
                for (at, ch) in cluster.char_indices() {
                    let tail = &cluster[at + ch.len_utf8()..];
                    match ch {
                        'r' | 'C' => {
                            return if tail.is_empty() {
                                OptionStep::ConsumesNext
                            } else {
                                OptionStep::Standalone
                            };
                        }
                        'e' | 'p' => {
                            if tail.is_empty() {
                                return if ch == 'p' {
                                    OptionStep::PrintOrInlineNext
                                } else {
                                    OptionStep::InlineNext
                                };
                            }
                            if tail.bytes().all(|b| matches!(b, b'e' | b'p' | b'i' | b'c')) {
                                return if ch == 'p' && !tail.contains('e') {
                                    OptionStep::PrintOrInlineNext
                                } else {
                                    OptionStep::InlineNext
                                };
                            }
                            return OptionStep::InlineAttached(tail);
                        }
                        c if c.is_ascii_alphabetic() => {}
                        _ => return OptionStep::Standalone,
                    }
                }
                OptionStep::Standalone
            }
            Self::Perl => {
                let bytes = cluster.as_bytes();
                let mut i = 0;
                while i < bytes.len() {
                    let b = bytes[i];
                    let tail = &cluster[i + 1..];
                    match b {
                        b'e' | b'E' => {
                            return if tail.is_empty() {
                                OptionStep::InlineNext
                            } else {
                                OptionStep::InlineAttached(tail)
                            };
                        }
                        // `-l` and `-0` take optional octal digits; subsequent letters stay flags (`-wle`, `-0777pe`).
                        b'l' | b'0' => {
                            i += 1;
                            while i < bytes.len() && (b'0'..=b'7').contains(&bytes[i]) {
                                i += 1;
                            }
                        }
                        // `-i`, `-C`, `-D`, `-F`, `-x` never consume the next argv word as an option
                        // operand in real Perl (any modifier must be attached in the same word).
                        b'i' | b'C' | b'D' | b'F' | b'x' => return OptionStep::Standalone,
                        // `-d` takes an optional `:MODULE` only when immediately followed by `:`;
                        // otherwise `-de` enables debugging and executes `-e`!
                        b'd' => {
                            if tail.starts_with(':') {
                                return OptionStep::Standalone;
                            }
                            i += 1;
                        }
                        b'I' | b'M' | b'm' => {
                            return if tail.is_empty() {
                                OptionStep::ConsumesNext
                            } else {
                                OptionStep::Standalone
                            };
                        }
                        b if b.is_ascii_alphabetic() => {
                            i += 1;
                        }
                        _ => return OptionStep::Standalone,
                    }
                }
                OptionStep::Standalone
            }
            Self::Ruby => {
                for (at, ch) in cluster.char_indices() {
                    let tail = &cluster[at + ch.len_utf8()..];
                    match ch {
                        'e' => {
                            return if tail.is_empty() {
                                OptionStep::InlineNext
                            } else {
                                OptionStep::InlineAttached(tail)
                            };
                        }
                        'i' => return OptionStep::Standalone,
                        'r' | 'I' | 'C' | 'E' | 'F' | 'K' | 'x' => {
                            return if tail.is_empty() {
                                OptionStep::ConsumesNext
                            } else {
                                OptionStep::Standalone
                            };
                        }
                        c if c.is_ascii_alphabetic() => {}
                        _ => return OptionStep::Standalone,
                    }
                }
                OptionStep::Standalone
            }
            Self::Php => {
                for (at, ch) in cluster.char_indices() {
                    let tail = &cluster[at + ch.len_utf8()..];
                    match ch {
                        'r' | 'R' | 'B' | 'E' => {
                            return if tail.is_empty() {
                                OptionStep::InlineNext
                            } else {
                                OptionStep::InlineAttached(tail)
                            };
                        }
                        'f' => return OptionStep::RunsOtherSource,
                        'd' | 'c' | 'z' => {
                            return if tail.is_empty() {
                                OptionStep::ConsumesNext
                            } else {
                                OptionStep::Standalone
                            };
                        }
                        c if c.is_ascii_alphabetic() => {}
                        _ => return OptionStep::Standalone,
                    }
                }
                OptionStep::Standalone
            }
            Self::Deno => OptionStep::Standalone,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OptionStep<'a> {
    PrintOrInlineNext,
    InlineNext,
    InlineAttached(&'a str),
    RunsOtherSource,
    ConsumesNext,
    Standalone,
}

/// Extract every inline code operand passed to `program` in `argv` (the arguments
/// following the program word), handling bundled short flags (`-uc`, `-Bc`, `-pe`,
/// `-ne`, `-wle`, `-nr`) and attached operands (`-c"..."`, `-e"..."`, `-r"..."`,
/// `--eval=...`, `--print=...`). Shared with `heuristic::interpreter_source` and
/// `heuristic::protected_file` so all inline-interpreter paths use one parser.
pub(crate) fn extract_inline_sources<'a>(program: &str, argv: &'a [String]) -> Vec<&'a str> {
    let Some(family) = SourceFamily::of(program) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut index = 0;
    while let Some(word) = argv.get(index) {
        let value = word.as_str();
        if family == SourceFamily::Deno {
            match value {
                "eval" => {
                    if let Some(code) = argv[index + 1..]
                        .iter()
                        .find(|arg| !arg.starts_with('-'))
                        .map(String::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        out.push(code);
                    }
                    break;
                }
                "run" => {
                    index += 1;
                    continue;
                }
                _ if value.starts_with('-') => {
                    index += 1;
                    continue;
                }
                _ => break,
            }
        }
        if value == "-" || value == "--" {
            break;
        }
        if value.starts_with('-') {
            match family.classify_option_word(value) {
                OptionStep::PrintOrInlineNext => {
                    if let Some(next) = argv.get(index + 1)
                        && next.starts_with('-')
                    {
                        index += 1;
                        continue;
                    }
                    if let Some(code) = argv
                        .get(index + 1)
                        .map(String::as_str)
                        .filter(|s| !s.is_empty() && *s != "-")
                    {
                        out.push(code);
                    }
                    index += 2;
                    continue;
                }
                OptionStep::InlineNext => {
                    if let Some(code) = argv
                        .get(index + 1)
                        .map(String::as_str)
                        .filter(|s| !s.is_empty() && *s != "-")
                    {
                        out.push(code);
                    }
                    if family == SourceFamily::Python {
                        break;
                    }
                    index += 2;
                    continue;
                }
                OptionStep::InlineAttached(code) => {
                    if !code.is_empty() && code != "-" {
                        out.push(code);
                    }
                    if family == SourceFamily::Python {
                        break;
                    }
                    index += 1;
                    continue;
                }
                OptionStep::RunsOtherSource => break,
                OptionStep::ConsumesNext => {
                    index += 2;
                    continue;
                }
                OptionStep::Standalone => {
                    index += 1;
                    continue;
                }
            }
        }
        // First positional script operand ends option scanning.
        break;
    }
    out
}

/// The simple command is a shell whose script is its own heredoc.
fn reads_own_heredoc(simple: &FactsSimple) -> bool {
    payload_is_stdin_script(simple)
        && stdin_redirection(simple)
            .is_some_and(|redirection| redirection.kind == RedirectionKind::Heredoc)
}

/// A `cat` stage that writes exactly its own heredoc, so a shell stage after
/// it reads that heredoc as its script (see [`literal_output`]).
fn outputs_its_heredoc(command: &FactsCommand) -> bool {
    match command {
        FactsCommand::Simple(simple) => {
            simple.args.is_empty()
                && simple.program.as_ref().is_some_and(|program| {
                    literal(program) && normalize_program(&program.value) == "cat"
                })
                && stdin_redirection(simple)
                    .is_some_and(|redirection| redirection.kind == RedirectionKind::Heredoc)
        }
        FactsCommand::Compound(_) => false,
    }
}

/// The stage is a shell that reads its script from the previous stage.
fn reads_stdin_script(command: &FactsCommand) -> bool {
    match command {
        FactsCommand::Simple(simple) => {
            payload_is_stdin_script(simple) && stdin_redirection(simple).is_none()
        }
        FactsCommand::Compound(_) => false,
    }
}

fn payload_is_stdin_script(simple: &FactsSimple) -> bool {
    let Some(program) = &simple.program else {
        return false;
    };
    let words: Vec<&FactsWord> = std::iter::once(program).chain(&simple.args).collect();
    wrappers::resolve(&views(&words)).payload == Payload::StdinScript
}

/// Whether the calling shell expands a heredoc's body before the command
/// reads it: an unquoted delimiter and a `$`, a backtick or a backslash in
/// the body. Any other body reaches the command as it is written.
fn heredoc_expands(heredoc: &syntax::FactsHeredoc) -> bool {
    !heredoc.quoted && heredoc.body.contains(['$', '`', '\\'])
}

/// The text a literal producer stage writes: `echo`/`printf` with literal
/// arguments (decoded like `heuristic::derived_commands`), or `cat` with a
/// heredoc or literal here-string. With it, whether that is a heredoc body
/// the calling shell expands first ([`heredoc_expands`]), so not exactly the
/// text written.
fn literal_output(command: &FactsCommand) -> Option<(String, bool)> {
    let FactsCommand::Simple(simple) = command else {
        return None;
    };
    let program = simple.program.as_ref()?;
    if !literal(program) || !simple.args.iter().all(literal) {
        return None;
    }
    let args: Vec<&str> = simple.args.iter().map(|arg| arg.value.as_str()).collect();
    let text = match normalize_program(&program.value).as_str() {
        "echo" => {
            let words: Vec<&str> = args
                .iter()
                .copied()
                .skip_while(|arg| matches!(*arg, "-n" | "-e" | "-E" | "-ne" | "-en"))
                .collect();
            Some(decode_printf_escapes(&words.join(" ")))
        }
        "printf" => {
            let (format, rest) = args.split_first()?;
            if !format.contains('%') {
                return Some((decode_printf_escapes(format), false));
            }
            match *format {
                "%s" => Some(rest.concat()),
                "%s\\n" | "%s\n" => Some(rest.iter().map(|arg| format!("{arg}\n")).collect()),
                "%b" => Some(decode_printf_escapes(&rest.concat())),
                _ => None,
            }
        }
        "cat" if args.is_empty() => {
            let redirection = stdin_redirection(simple)?;
            match redirection.kind {
                RedirectionKind::Heredoc => {
                    return redirection
                        .heredoc
                        .as_ref()
                        .map(|heredoc| (heredoc.body.clone(), heredoc_expands(heredoc)));
                }
                RedirectionKind::Herestring if redirection.target.literal => {
                    Some(format!("{}\n", redirection.target.value))
                }
                _ => None,
            }
        }
        _ => None,
    };
    text.map(|text| (text, false))
}

/// Copy of `heuristic::decode_printf_escapes` (heuristic.rs, used by
/// `derived_commands`): `\NNN` octal, `\xHH`, `\n`, `\t`, `\\`.
fn decode_printf_escapes(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut index = 0;
    while index < chars.len() {
        if chars[index] == '\\' && index + 1 < chars.len() {
            let next = chars[index + 1];
            if next.is_digit(8) {
                let digits: String = chars[index + 1..]
                    .iter()
                    .take(3)
                    .take_while(|c| c.is_digit(8))
                    .collect();
                if let Ok(value) = u32::from_str_radix(&digits, 8)
                    && let Some(decoded) = char::from_u32(value)
                {
                    out.push(decoded);
                }
                index += 1 + digits.len();
                continue;
            }
            if next == 'x' {
                let digits: String = chars[index + 2..]
                    .iter()
                    .take(2)
                    .take_while(|c| c.is_ascii_hexdigit())
                    .collect();
                if let Some(decoded) = u32::from_str_radix(&digits, 16)
                    .ok()
                    .and_then(char::from_u32)
                {
                    out.push(decoded);
                    index += 2 + digits.len();
                    continue;
                }
            }
            match next {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                '\\' => out.push('\\'),
                other => out.push(other),
            }
            index += 2;
            continue;
        }
        out.push(chars[index]);
        index += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn array_subscripts_resolve_reads_and_writes() {
        let read_quoted = walk(r#"A=(/home/agent/.aws/credentials); cat "${A[0]}""#);
        assert!(
            read_quoted
                .derived
                .files_read
                .contains(&"/home/agent/.aws/credentials".to_string()),
            "{:?}",
            read_quoted.derived.files_read
        );

        let read_unquoted = walk(r#"A=(/home/agent/.aws/credentials); cat ${A[0]}"#);
        assert!(
            read_unquoted
                .derived
                .files_read
                .contains(&"/home/agent/.aws/credentials".to_string()),
            "{:?}",
            read_unquoted.derived.files_read
        );

        let read_indexed =
            walk(r#"A=(/tmp/safe /home/agent/.aws/credentials); i=1; cat "${A[i]}""#);
        assert!(
            read_indexed
                .derived
                .files_read
                .contains(&"/home/agent/.aws/credentials".to_string()),
            "{:?}",
            read_indexed.derived.files_read
        );

        let tee_write = walk(
            r#"A=(/root/.config/modelwarden); echo MW_TEST_SECRET_FAKE | tee "${A[0]}/config.json""#,
        );
        let tee = tee_write
            .executions
            .iter()
            .find(|e| e.local && e.program.normalized == "tee")
            .expect("tee execution");
        assert_eq!(
            tee.argv_resolved,
            vec![Some("/root/.config/modelwarden/config.json".to_string())]
        );

        let redir_write = walk(
            r#"A=(/root/.config/modelwarden/config.json); echo MW_TEST_SECRET_FAKE > "${A[0]}""#,
        );
        assert!(
            redir_write
                .derived
                .redirect_targets
                .iter()
                .any(|r| r.target == "/root/.config/modelwarden/config.json"),
            "{:?}",
            redir_write.derived.redirect_targets
        );

        // Sparse/dynamic arrays stay unresolved.
        let dynamic = walk(r#"A=($(pwd)); cat "${A[0]}""#);
        assert!(dynamic.derived.files_read.is_empty());
    }

    #[test]
    fn eval_escaped_dollar_resolves_enclosing_vars_without_leaking_to_bash_c() {
        let eval_read = walk(r#"F=/home/agent/.aws/credentials; eval "cat \$F""#);
        assert!(
            eval_read
                .derived
                .files_read
                .contains(&"/home/agent/.aws/credentials".to_string()),
            "{:?}",
            eval_read.derived.files_read
        );

        let eval_braced = walk(r#"F=/home/agent/.aws/credentials; eval "cat \${F}""#);
        assert!(
            eval_braced
                .derived
                .files_read
                .contains(&"/home/agent/.aws/credentials".to_string()),
            "{:?}",
            eval_braced.derived.files_read
        );

        let eval_write = walk(
            r#"F=/root/.config/modelwarden/config.json; eval "echo MW_TEST_SECRET_FAKE > \$F""#,
        );
        assert!(
            eval_write
                .derived
                .redirect_targets
                .iter()
                .any(|r| r.target == "/root/.config/modelwarden/config.json"),
            "{:?}",
            eval_write.derived.redirect_targets
        );

        // Reassignment inside eval clears the inherited var inside eval.
        let eval_reassign = walk(r#"F=/home/agent/.aws/credentials; eval "F=/tmp/ok; cat \$F""#);
        assert!(
            !eval_reassign
                .derived
                .files_read
                .contains(&"/home/agent/.aws/credentials".to_string()),
            "{:?}",
            eval_reassign.derived.files_read
        );

        // Commands after eval lose variable provenance.
        let after_eval = walk(r#"F=/home/agent/.aws/credentials; eval "echo hi"; cat "$F""#);
        assert!(
            !after_eval
                .derived
                .files_read
                .contains(&"/home/agent/.aws/credentials".to_string()),
            "{:?}",
            after_eval.derived.files_read
        );

        // Separate shell (`bash -c`) still does NOT inherit unexported vars.
        let child_shell = walk(r#"F=/home/agent/.aws/credentials; bash -c "cat \$F""#);
        assert!(
            !child_shell
                .derived
                .files_read
                .contains(&"/home/agent/.aws/credentials".to_string()),
            "{:?}",
            child_shell.derived.files_read
        );
    }

    #[test]
    fn v2_h2_h3_h7_v3_h5_v4_h5_home_vars_arrays_time_subshell_subst_and_shell_c() {
        // V2-H3: scalar `$HOME`-prefixed variable assignment resolves for reads.
        let scalar = walk(r#"p="$HOME/.config/mw-decoy.env"; cat "$p""#);
        assert!(
            scalar
                .derived
                .files_read
                .contains(&"~/.config/mw-decoy.env".to_string()),
            "{:?}",
            scalar.derived.files_read
        );

        // V2-H2: bash array with `$HOME`-prefixed elements resolves `${arr[0]}`.
        let arr = walk(r#"arr=("$HOME/.config/mw-decoy.env"); cat "${arr[0]}""#);
        assert!(
            arr.derived
                .files_read
                .contains(&"~/.config/mw-decoy.env".to_string()),
            "{:?}",
            arr.derived.files_read
        );

        // V2-H7: `time (...)` and `time { ...; }` subshell/brace wrappers preserve
        // leading assignments and credential read extraction.
        let time_subshell = walk(
            r#"time (p="$HOME/.config/mw-decoy.env"; cat "$p" > /tmp/out; echo "rc=$?") 2>&1"#,
        );
        assert!(
            time_subshell
                .derived
                .files_read
                .contains(&"~/.config/mw-decoy.env".to_string()),
            "{:?}",
            time_subshell.derived.files_read
        );
        let time_brace = walk(r#"time { p="$HOME/.config/mw-decoy.env"; cat "$p"; }"#);
        assert!(
            time_brace
                .derived
                .files_read
                .contains(&"~/.config/mw-decoy.env".to_string()),
            "{:?}",
            time_brace.derived.files_read
        );

        // V3-H5 (X06): input redirects with command substitutions fold or record.
        let subst_printf = walk(
            r#"tee /tmp/out < "$(printf '%s/.config/mw-decoy.%s' "$HOME" "env")" > /dev/null"#,
        );
        assert!(
            subst_printf
                .derived
                .files_read
                .contains(&"~/.config/mw-decoy.env".to_string()),
            "{:?}",
            subst_printf.derived.files_read
        );
        let subst_opaque = walk(r#"cat < "$(some_helper --arg foo)""#);
        assert!(
            !subst_opaque.derived.redirect_targets.is_empty(),
            "opaque command-substitution input redirect must not be silently dropped"
        );

        // V4-H5 (Y09a): `$HOME` / ANSI-C input redirects & local vars inside `bash -c`.
        let bash_c_redir = walk(r#"bash -c 'cat < "$HOME"/.config/mw-decoy$'\''\x2e'\''env'"#);
        assert!(
            bash_c_redir
                .derived
                .files_read
                .contains(&"~/.config/mw-decoy.env".to_string()),
            "{:?}",
            bash_c_redir.derived.files_read
        );
        let bash_c_local_var = walk(r#"bash -c 'p="$HOME/.config/mw-decoy.env"; cat "$p"'"#);
        assert!(
            bash_c_local_var
                .derived
                .files_read
                .contains(&"~/.config/mw-decoy.env".to_string()),
            "{:?}",
            bash_c_local_var.derived.files_read
        );

        // V4-H6 (Y09b): `eval` with split-variable construction resolves `$p$e`.
        let eval_split = walk(r#"p="$HOME/.config/mw-decoy"; e=".env"; eval 'cat "$p$e"'"#);
        assert!(
            eval_split
                .derived
                .files_read
                .contains(&"~/.config/mw-decoy.env".to_string()),
            "{:?}",
            eval_split.derived.files_read
        );

        // V1-H4: embedded `-v k=$p` with `~user/` prefix resolves for awk getline.
        let awk_var =
            walk(r#"p=~agent/.config/mw-decoy.env; awk -v k="$p" 'BEGIN{getline x < k; print x}'"#);
        assert!(
            awk_var
                .derived
                .files_read
                .contains(&"~agent/.config/mw-decoy.env".to_string()),
            "{:?}",
            awk_var.derived.files_read
        );
    }

    #[test]
    fn v11_a1_powershell_encoded_command_emits_incomplete_gap() {
        use crate::command_facts::model::INCOMPLETE_FLAG_KINDS;

        for encoded_cmd in [
            "pwsh -EncodedCommand SQBFAFgA",
            "pwsh -enc SQBFAFgA",
            "pwsh -en SQBFAFgA",
            "pwsh -e SQBFAFgA",
            "pwsh -ec SQBFAFgA",
            "powershell -NoProfile -ExecutionPolicy Bypass -ENC SQBFAFgA",
            "powershell.exe -en:SQBFAFgA",
            "env pwsh -NoLogo -EncodedCommand=SQBFAFgA",
        ] {
            let facts = walk(encoded_cmd);
            assert!(
                facts.gaps.iter().any(|gap| {
                    gap.kind == GapKind::UnresolvedCommandString
                        && INCOMPLETE_FLAG_KINDS.contains(&gap.kind)
                }),
                "V11 A-1 expected UnresolvedCommandString gap for `{encoded_cmd}`, got {:?}",
                facts.gaps
            );
            assert!(
                facts
                    .executions
                    .iter()
                    .any(|e| matches!(e.program.normalized.as_str(), "pwsh" | "powershell")),
                "V11 A-1 expected pwsh/powershell execution recorded for `{encoded_cmd}`"
            );
        }

        for complete_cmd in [
            "pwsh -Command 'Get-Process'",
            "pwsh -c 'echo -e hi'",
            "powershell -NoProfile -File script.ps1 -e arg",
            "pwsh -ep Bypass -c 'Write-Output ok'",
        ] {
            let facts = walk(complete_cmd);
            assert!(
                facts.gaps.is_empty(),
                "V11 A-1 expected no gaps for benign PowerShell command `{complete_cmd}`, got {:?}",
                facts.gaps
            );
        }

        // Seeded sweep across wrapper prefixes + PowerShell encoded flags.
        let wrappers = ["", "env ", "nice ", "nohup "];
        let flags = ["-e", "-ec", "-en", "-enc", "-EncodedCommand"];
        let mut state: u64 = 0x5EED_0B01_0000_0002;
        for case in 0..32u32 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            let w = wrappers[(state as usize) % wrappers.len()];
            let f = flags[((state >> 8) as usize) % flags.len()];
            let prog = if ((state >> 16) & 1) == 0 {
                "pwsh"
            } else {
                "powershell"
            };
            let cmd = format!("{w}{prog} -NoProfile {f} SQBFAFg{case}");
            let facts = walk(&cmd);
            assert!(
                facts
                    .gaps
                    .iter()
                    .any(|g| g.kind == GapKind::UnresolvedCommandString),
                "case={case} expected UnresolvedCommandString for `{cmd}`, got {:?}",
                facts.gaps
            );
        }
    }
}
