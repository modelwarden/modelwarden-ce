//! PMR C1 (plan `python-local-module-resolution.md` r6; review #17541, #17626,
//! #17633; review #17615, #17664): a Python call without a safe path puts a
//! folder ahead of the standard library (the working folder for `-c`, stdin
//! and `-m`; a `PYTHONPATH` folder), so a module the same command writes runs
//! when Python imports that name or when anything it imports does (an
//! `enum.py` beside `import json`; a `typing_extensions.py` beside
//! `import pydantic`).
//!
//! C1 reads the command only, never a file: it Flags (judge tier) when one
//! command has a Python site and writes a module-shaped path anywhere. There
//! is no order rule (a function, a loop, a `trap`, a pipeline or `&` defeat
//! "earlier"), no folder exemption (core has no absolute path for the
//! starting folder, and `cd . &&` relabels it) and no name filter (a planted
//! module can be reached through an installed package). The judge then sees
//! the write and the import together. Writers whose targets the text does not
//! name are counted arms that do not vote (the plan's arm 5); C2 catches them
//! once the file exists.

use std::sync::LazyLock;

use regex::Regex;

use crate::command_ast::RedirectionKind;
use crate::command_facts::syntax::{
    Budget, FactsCommand, FactsList, FactsRedirection, FactsSimple, FactsWord, parse_tolerant,
};
use crate::command_facts::{CommandFacts, Execution};
use crate::file_effects::{FileEffect, execution_effects, operands, redirect_effect};

/// Name of the PMR row.
pub const PYTHON_LOCAL_MODULE: &str = "python_local_module";

/// Synthetic marker of the PMR row; never a real program.
pub const PYTHON_LOCAL_MODULE_COMMAND: &str = "__modelwarden_python_local_module__";

/// Why C1 matched: the plan's writer arms, each counted for the acceptance
/// numbers. Which of them vote is `WriterArm::votes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum WriterArm {
    /// Arm 1: a redirection or `tee` target that is module-shaped.
    Redirect,
    /// Arm 2: a file-effect target (`cp`, `mv`, `install`, `ln`, `rsync`,
    /// `touch`, `sed -i`, …) that is module-shaped.
    FileEffect,
    /// Arm 2: a folder copied or linked recursively, a possible package.
    PackageCopy,
    /// Arm 4: a Python writer with a module-shaped literal destination.
    PythonWrite,
    /// Arm 4's counted catch-all: any other module-shaped string literal in a
    /// Python source of the command.
    PythonLiteral,
    /// Arm 5: a redirection to a target the text does not name.
    NonLiteralRedirect,
    /// Arm 5: the text did not parse completely.
    ParseGap,
    /// Arm 5: `curl -o`/`-O`, `wget`.
    Download,
    /// Arm 5: `tar x`, `unzip`, `7z x`, a Python archive extraction.
    Extract,
    /// Arm 5: a `git` command that writes the work tree.
    GitWorkTree,
    /// Arm 5: `patch`.
    Patch,
    /// Arm 5: `pip install --target`.
    PipTarget,
}

impl WriterArm {
    /// The label the count harness prints.
    pub fn label(self) -> &'static str {
        match self {
            WriterArm::Redirect => "redirect",
            WriterArm::FileEffect => "file_effect",
            WriterArm::PackageCopy => "package_copy",
            WriterArm::PythonWrite => "python_write",
            WriterArm::PythonLiteral => "python_literal",
            WriterArm::NonLiteralRedirect => "arm5_non_literal_redirect",
            WriterArm::ParseGap => "arm5_parse_gap",
            WriterArm::Download => "arm5_download",
            WriterArm::Extract => "arm5_extract",
            WriterArm::GitWorkTree => "arm5_git_work_tree",
            WriterArm::Patch => "arm5_patch",
            WriterArm::PipTarget => "arm5_pip_target",
        }
    }

    /// Whether a hit of this arm makes the row vote. Every arm votes except
    /// arm 4's catch-all: its count (about 144 a month, against 60 for arms
    /// 1-4 together) made it a stated limit, so it is counted only. Each
    /// arm-5 kind stayed within its number (20 a month) and votes.
    pub fn votes(self) -> bool {
        !matches!(self, WriterArm::PythonLiteral)
    }
}

/// What C1 found in one command: whether it has a Python site that no safe
/// flag waives, and every writer arm it matched (sorted, deduplicated).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct C1Findings {
    pub site: bool,
    pub arms: Vec<WriterArm>,
}

impl C1Findings {
    /// The row votes: a site and at least one voting arm.
    pub fn votes(&self) -> bool {
        self.site && self.arms.iter().any(|arm| arm.votes())
    }
}

/// C1 over one shell command and its facts.
pub fn c1_findings(facts: &CommandFacts, text: &str) -> C1Findings {
    let python_site = facts.executions.iter().any(|execution| {
        execution.local
            && is_python_program(&execution.program.normalized)
            && matches!(
                python_run(&execution.program.normalized, &execution.argv, text),
                PythonRun::Site { waived: false }
            )
    });
    let pytest_site = facts
        .executions
        .iter()
        .any(|execution| execution.local && is_pytest_program(&execution.program.normalized));
    let mut arms = Vec::new();
    let mut has_startup_hook_write = false;
    let parse = {
        let mut budget = Budget::for_input(text.len());
        let parse = parse_tolerant(text, &mut budget);
        if parse.budget_exhausted || budget.is_exhausted() || !parse.gaps.is_empty() {
            arms.push(WriterArm::ParseGap);
        }
        parse
    };
    let mut sources = Vec::new();
    walk_list(
        &parse.list,
        &mut arms,
        &mut sources,
        &mut has_startup_hook_write,
    );
    for redirect in &facts.derived.redirect_targets {
        if redirect_effect(redirect.kind, &redirect.target).is_some()
            && module_shaped(&redirect.target, is_literal_text(&redirect.target))
        {
            arms.push(WriterArm::Redirect);
            if is_python_startup_hook_file(&redirect.target) {
                has_startup_hook_write = true;
            }
        }
    }
    for execution in facts.executions.iter().filter(|execution| execution.local) {
        execution_arms(
            execution,
            &mut arms,
            &mut sources,
            &mut has_startup_hook_write,
        );
    }
    for source in &sources {
        python_source_arms(source, &mut arms, &mut has_startup_hook_write);
    }
    arms.sort();
    arms.dedup();
    let site = python_site || (pytest_site && has_startup_hook_write);
    C1Findings { site, arms }
}

fn is_pytest_program(normalized: &str) -> bool {
    let base = crate::command_normalizer::normalize_program_head(normalized);
    matches!(base.as_str(), "pytest" | "py.test")
}

/// Files Python/pytest load automatically from cwd or `site-packages`.
fn is_python_startup_hook_file(path: &str) -> bool {
    let name = file_name(path).to_ascii_lowercase();
    matches!(
        name.as_str(),
        "conftest.py" | "sitecustomize.py" | "usercustomize.py"
    ) || name.ends_with(".pth")
}

/// The Python program family `wrappers::lookup` knows (`python`, `python3`,
/// `python3.14t`, `pythonw`, `pypy3`), a trailing `.exe` stripped, plus the
/// Windows launcher `py`.
pub(crate) fn is_python_program(normalized: &str) -> bool {
    let base = normalized
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(normalized)
        .to_ascii_lowercase();
    let base = base.strip_suffix(".exe").unwrap_or(&base);
    if base == "py" {
        return true;
    }
    let Some(rest) = base
        .strip_prefix("python")
        .or_else(|| base.strip_prefix("pypy"))
    else {
        return false;
    };
    rest.trim_end_matches(['t', 'w'])
        .chars()
        .all(|character| character.is_ascii_digit() || character == '.')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PythonRun {
    /// Runs a script file (`script_file_execution`'s), or no code at all
    /// (`--version`, `-h`).
    NotASite,
    /// Runs code from `-c`, `-m` or stdin.
    Site { waived: bool },
}

/// Where a Python execution's code comes from, and the safe flags before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PythonCode<'a> {
    /// A script file (`script_file_execution`'s), or no code at all
    /// (`--version`, `-h`).
    NotASite,
    /// `-c CODE` (its code word, when present), `-m MODULE` or stdin.
    Site {
        isolated: bool,
        ignore_environment: bool,
        safe_path: bool,
        command: Option<&'a str>,
    },
}

/// One walk over a Python execution's own argv (the program word excluded),
/// shared by the site check and the `-c` source. Safe flags count only before
/// the source and never as the value of `-W`, `-X` or `-Q` (`pmr_probes3.py`:
/// `-W -I -c` is not isolated, nor is a `-I` after the source); the same
/// values are skipped on the way to `-c`.
fn python_code<'a>(program: &str, argv: &'a [String]) -> PythonCode<'a> {
    let mut isolated = false;
    let mut ignore_environment = false;
    let mut safe_path = false;
    let mut index = 0;
    // `py -3`, `py -3.12`, `py -V:3.12`: the launcher's version selector
    // comes first.
    if program.trim_end_matches(".exe") == "py"
        && argv.first().is_some_and(|word| {
            word.starts_with("-V:")
                || (word.len() > 1
                    && word.starts_with('-')
                    && word[1..].chars().all(|character| {
                        character.is_ascii_digit() || matches!(character, '.' | '-')
                    }))
        })
    {
        index = 1;
    }
    let site = |isolated, ignore_environment, safe_path, command| PythonCode::Site {
        isolated,
        ignore_environment,
        safe_path,
        command,
    };
    while index < argv.len() {
        let word = &argv[index];
        if word == "-" {
            return site(isolated, ignore_environment, safe_path, None);
        }
        if word == "--" {
            return if index + 1 < argv.len() {
                PythonCode::NotASite
            } else {
                site(isolated, ignore_environment, safe_path, None)
            };
        }
        if let Some(long) = word.strip_prefix("--") {
            match long {
                "help" | "version" | "help-env" | "help-xoptions" | "help-all" => {
                    return PythonCode::NotASite;
                }
                "check-hash-based-pycs" => index += 2,
                _ => index += 1,
            }
            continue;
        }
        if let Some(cluster) = word.strip_prefix('-')
            && !cluster.is_empty()
        {
            let mut takes_next = false;
            for (at, flag) in cluster.char_indices() {
                match flag {
                    'c' => {
                        // `c` is one byte, so `at + 1` is a char boundary.
                        let inline = &cluster[at + 1..];
                        let command = if inline.is_empty() {
                            argv.get(index + 1).map(String::as_str)
                        } else {
                            Some(inline)
                        };
                        return site(isolated, ignore_environment, safe_path, command);
                    }
                    'm' => return site(isolated, ignore_environment, safe_path, None),
                    'W' | 'X' | 'Q' => {
                        takes_next = at + 1 == cluster.len();
                        break;
                    }
                    'I' => isolated = true,
                    'E' => ignore_environment = true,
                    'P' => safe_path = true,
                    'h' | '?' | 'V' => return PythonCode::NotASite,
                    _ => {}
                }
            }
            index += if takes_next { 2 } else { 1 };
            continue;
        }
        return PythonCode::NotASite;
    }
    site(isolated, ignore_environment, safe_path, None)
}

/// How a Python execution runs code: a site, and whether a safe flag waives
/// it. `-I` drops both the working folder and PYTHONPATH; `-P` drops only the
/// working folder, and `-E` the environment (`pmr_probes3.py`), so `-P` alone
/// never waives a site (Oracle r5 BLOCKER 1). Code that can put a folder back
/// on the path voids the waiver (Oracle r5 MINOR 7; review 01 M3).
fn python_run(program: &str, argv: &[String], text: &str) -> PythonRun {
    match python_code(program, argv) {
        PythonCode::NotASite => PythonRun::NotASite,
        PythonCode::Site {
            isolated,
            ignore_environment,
            safe_path,
            ..
        } => PythonRun::Site {
            waived: (isolated || (ignore_environment && safe_path)) && !moves_sys_path(text),
        },
    }
}

/// Whether the command may put a folder back on Python's path from inside
/// Python. Conservative, over the whole command text: any `sys` word
/// (`sys.path.insert`, `from sys import path`, `import sys as s`, `os.sys`)
/// or a dynamic access that can reach it without the word
/// (`getattr(…)`, `__import__`, `importlib`, `exec(`, `eval(`), or
/// `addsitedir`. A form that hides all of these is a stated limit.
fn moves_sys_path(text: &str) -> bool {
    SYS_PATH_MARKERS.is_match(text)
}

static SYS_PATH_MARKERS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bsys\b|getattr\s*\(|__import__|importlib|\bexec\s*\(|\beval\s*\(|addsitedir")
        .expect("PMR sys.path markers")
});

/// Whether `path` names something Python can import as a module: `NAME.py`,
/// `NAME.pyw`, `NAME.pyc`, `NAME.so`, `NAME.pyd`, `NAME.<tag>.{pyc,so,pyd}`
/// (an extension module or a `__pycache__` file), or a package's
/// `__init__.*`. A non-literal word with a module suffix (`"$n".py`) names an
/// unknown module and counts.
pub(crate) fn module_shaped(path: &str, literal: bool) -> bool {
    let name = file_name(path);
    let Some((stem, rest)) = name.split_once('.') else {
        return false;
    };
    let suffix_ok = match rest {
        "py" | "pyw" | "pyc" | "so" | "pyd" | "pth" => true,
        _ => matches!(rest.rsplit('.').next(), Some("pyc" | "so" | "pyd")),
    };
    if !suffix_ok {
        return false;
    }
    if rest == "pth" {
        return !literal
            || (!stem.is_empty()
                && stem
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-')));
    }
    stem == "__init__" || !literal || is_identifier(stem)
}

/// A folder name a recursive copy or link makes, when Python could import
/// it as a package: an identifier without a dot.
fn package_shaped(path: &str) -> bool {
    let name = file_name(path);
    !name.contains('.') && is_identifier(name)
}

/// The last component of a path as written (`/` or `\`), trailing
/// separators dropped.
fn file_name(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed)
}

/// Whether a non-literal target still names a fixed file: only its folder
/// is unknown (`"$DIR"/run.log`), so it is not a module unless its name is
/// module-shaped. A last component with an expansion, or the tail of one
/// (`$(echo a/b)`, `${A/x/y}`), is an unknown name.
fn fixed_file_name(path: &str) -> bool {
    let name = file_name(path);
    !name.is_empty() && is_literal_text(name) && !name.contains([')', '}'])
}

fn is_identifier(word: &str) -> bool {
    let mut characters = word.chars();
    characters
        .next()
        .is_some_and(|first| first == '_' || first.is_ascii_alphabetic())
        && characters.all(|character| character == '_' || character.is_ascii_alphanumeric())
}

/// Facts give expansions verbatim; a word with one is not a fixed path, nor
/// is a glob or brace pattern (`x/*.py`, `{json,enum}.py`, review 02 G1).
fn is_literal_text(word: &str) -> bool {
    !word.contains(['$', '`', '*', '?', '[', '{'])
}

/// Arm 1 from the text's own parse, which keeps a non-literal target word
/// (`> "$n".py`); also the literal Python sources (heredoc bodies and
/// here-strings) of Python commands, for arm 4.
fn walk_list(
    list: &FactsList,
    arms: &mut Vec<WriterArm>,
    sources: &mut Vec<String>,
    has_startup_hook_write: &mut bool,
) {
    for pipeline in &list.pipelines {
        // Review 01 M4(c): a heredoc, here-string or `echo`/`printf` text can
        // reach Python through a pipe (`cat <<EOF | python3 -`) or a wrapper
        // (`env python3 - <<EOF`, `timeout 5 python3 -`), so a pipeline with
        // a Python word anywhere reads all of them as Python sources.
        let feeds_python = pipeline
            .commands
            .iter()
            .any(|command| matches!(command, FactsCommand::Simple(simple) if names_python(simple)));
        for command in &pipeline.commands {
            match command {
                FactsCommand::Simple(simple) => {
                    redirection_arms(
                        &simple.redirections,
                        feeds_python,
                        arms,
                        sources,
                        has_startup_hook_write,
                    );
                    if feeds_python
                        && simple.program.as_ref().is_some_and(|program| {
                            matches!(program.value.as_str(), "echo" | "printf")
                        })
                    {
                        sources.extend(simple.args.iter().map(|word| word.value.clone()));
                    }
                    for word in simple.program.iter().chain(&simple.args).chain(
                        simple
                            .assignments
                            .iter()
                            .map(|assignment| &assignment.value),
                    ) {
                        walk_word(word, arms, sources, has_startup_hook_write);
                    }
                }
                FactsCommand::Compound(compound) => {
                    redirection_arms(
                        &compound.redirections,
                        false,
                        arms,
                        sources,
                        has_startup_hook_write,
                    );
                    for body in &compound.bodies {
                        walk_list(body, arms, sources, has_startup_hook_write);
                    }
                    for word in compound.words.iter().chain(
                        compound
                            .assignments
                            .iter()
                            .map(|assignment| &assignment.value),
                    ) {
                        walk_word(word, arms, sources, has_startup_hook_write);
                    }
                }
            }
        }
    }
}

/// A simple command whose program, or any word after it (a wrapper such as
/// `env`, `timeout`, `nice`, `uv run`), is in the Python family.
fn names_python(simple: &FactsSimple) -> bool {
    simple
        .program
        .iter()
        .chain(&simple.args)
        .any(|word| is_python_program(&word.value))
}

fn walk_word(
    word: &FactsWord,
    arms: &mut Vec<WriterArm>,
    sources: &mut Vec<String>,
    has_startup_hook_write: &mut bool,
) {
    for expansion in &word.expansions {
        walk_list(&expansion.body, arms, sources, has_startup_hook_write);
    }
}

fn redirection_arms(
    redirections: &[FactsRedirection],
    python: bool,
    arms: &mut Vec<WriterArm>,
    sources: &mut Vec<String>,
    has_startup_hook_write: &mut bool,
) {
    for redirection in redirections {
        if python {
            match (&redirection.heredoc, redirection.kind) {
                (Some(heredoc), _) => sources.push(heredoc.body.clone()),
                (None, RedirectionKind::Herestring) => {
                    sources.push(redirection.target.value.clone());
                }
                _ => {}
            }
        }
        if redirect_effect(redirection.kind, &redirection.target.value).is_none() {
            continue;
        }
        let literal = redirection.target.literal && redirection.target.expansions.is_empty();
        if module_shaped(&redirection.target.value, literal) {
            arms.push(WriterArm::Redirect);
            if is_python_startup_hook_file(&redirection.target.value) {
                *has_startup_hook_write = true;
            }
        } else if !literal && !fixed_file_name(&redirection.target.value) {
            arms.push(WriterArm::NonLiteralRedirect);
        }
    }
}

/// Arms 2 and 5 from one execution's own argv, and its `-c` source for arm 4.
fn execution_arms(
    execution: &Execution,
    arms: &mut Vec<WriterArm>,
    sources: &mut Vec<String>,
    has_startup_hook_write: &mut bool,
) {
    let program = execution.program.normalized.as_str();
    let argv = &execution.argv;
    for target in execution_effects(execution) {
        let written = !matches!(
            target.effect,
            FileEffect::MovedAway | FileEffect::Delete | FileEffect::MakeDirectory
        );
        if !written {
            continue;
        }
        if module_shaped(&target.path, is_literal_text(&target.path)) {
            arms.push(WriterArm::FileEffect);
            if is_python_startup_hook_file(&target.path) {
                *has_startup_hook_write = true;
            }
        }
        if let FileEffect::CopiedFrom { source } | FileEffect::MovedFrom { source } = &target.effect
        {
            // `cp x/json.py .`: the destination may be a folder.
            if let Some(destination) = &target.destination {
                let name = source
                    .trim_end_matches('/')
                    .rsplit('/')
                    .next()
                    .unwrap_or(source);
                let joined = format!("{}/{name}", destination.trim_end_matches('/'));
                if module_shaped(&joined, is_literal_text(&joined)) {
                    arms.push(WriterArm::FileEffect);
                    if is_python_startup_hook_file(&joined) {
                        *has_startup_hook_write = true;
                    }
                }
            }
            // A folder copied recursively, or moved, keeps its name inside a
            // destination folder (`cp -r x/json ./`, `cp -rt . x/json`,
            // `mv x/json .`) or takes the destination's (`mv x/pkg json`):
            // either name may be a package (review 01 M1).
            if (recursive_copy(program, argv) || program == "mv")
                && (package_shaped(source) || package_shaped(&target.path))
            {
                arms.push(WriterArm::PackageCopy);
            }
        }
    }
    match program {
        // `ln -s /x/json.py` makes `./json.py`; `ln -s /p json` may make a
        // package link.
        "ln" => {
            let words = operands(argv, &["-t", "--target-directory", "-S", "--suffix"]);
            if let [only] = words.as_slice() {
                let name = only
                    .trim_end_matches('/')
                    .rsplit('/')
                    .next()
                    .unwrap_or(only);
                if module_shaped(name, is_literal_text(name)) {
                    arms.push(WriterArm::FileEffect);
                    if is_python_startup_hook_file(name) {
                        *has_startup_hook_write = true;
                    }
                }
            }
            if let Some(last) = words.last()
                && words.len() > 1
                && package_shaped(last)
            {
                arms.push(WriterArm::PackageCopy);
            }
        }
        "curl" => {
            if let Some(output) = option_value(argv, &["-o", "--output"]) {
                arms.push(if module_shaped(output, is_literal_text(output)) {
                    WriterArm::FileEffect
                } else {
                    WriterArm::Download
                });
            } else if argv.iter().any(|word| {
                word == "-O"
                    || word.starts_with("--remote-name")
                    || (word.starts_with('-') && !word.starts_with("--") && word.contains('O'))
            }) {
                arms.push(WriterArm::Download);
            }
        }
        "wget" => match option_value(argv, &["-O", "--output-document"]) {
            Some(output) if module_shaped(output, is_literal_text(output)) => {
                arms.push(WriterArm::FileEffect);
            }
            _ => arms.push(WriterArm::Download),
        },
        "tar" | "bsdtar" => {
            let extracts = argv
                .first()
                .is_some_and(|first| !first.starts_with('-') && first.contains('x'))
                || argv.iter().any(|word| {
                    word == "--extract"
                        || word == "--get"
                        || (word.starts_with('-') && !word.starts_with("--") && word.contains('x'))
                });
            if extracts {
                arms.push(WriterArm::Extract);
            }
        }
        // Listing, testing or printing to stdout writes no file (review 01 F4).
        "unzip" if !short_flag_in(argv, &['l', 'v', 't', 'p', 'Z', 'z']) => {
            arms.push(WriterArm::Extract);
        }
        // Decompressors write `NAME` from `NAME.gz` unless they print, list or
        // test; the compressors only with `-d` (review 02 A2).
        "gunzip" | "bunzip2" | "unxz" | "unlzma" | "unzstd" | "lunzip"
            if !prints_lists_or_tests(argv) =>
        {
            arms.push(WriterArm::Extract);
        }
        "gzip" | "bzip2" | "xz" | "lzma" | "zstd" | "lzip"
            if (short_flag_in(argv, &['d'])
                || argv
                    .iter()
                    .any(|word| matches!(word.as_str(), "--decompress" | "--uncompress")))
                && !prints_lists_or_tests(argv) =>
        {
            arms.push(WriterArm::Extract);
        }
        "7z" | "7za"
            if argv
                .iter()
                .find(|word| !word.starts_with('-'))
                .is_some_and(|command| matches!(command.as_str(), "x" | "e")) =>
        {
            arms.push(WriterArm::Extract);
        }
        // `-i`/`-p` write files; `-t` only lists (`cpio -it`, review 02).
        "cpio"
            if (short_flag_in(argv, &['i', 'p'])
                || argv.iter().any(|word| word == "--extract"))
                && !short_flag_in(argv, &['t'])
                && !argv.iter().any(|word| word == "--list") =>
        {
            arms.push(WriterArm::Extract);
        }
        "git" => {
            const WRITES_WORK_TREE: &[&str] = &[
                "checkout",
                "switch",
                "restore",
                "apply",
                "am",
                "merge",
                "pull",
                "reset",
                "stash",
                "cherry-pick",
                "rebase",
                "revert",
                "clone",
                "worktree",
            ];
            if git_subcommand(argv).is_some_and(|sub| WRITES_WORK_TREE.contains(&sub)) {
                arms.push(WriterArm::GitWorkTree);
            }
        }
        "patch" => arms.push(WriterArm::Patch),
        _ => {}
    }
    let pip_install = matches!(program, "pip" | "pip3")
        || (is_python_program(program)
            && argv
                .windows(2)
                .any(|pair| pair[0] == "-m" && pair[1] == "pip"));
    if pip_install
        && argv.iter().any(|word| word == "install")
        && argv
            .iter()
            .any(|word| word == "--target" || word == "-t" || word.starts_with("--target="))
    {
        arms.push(WriterArm::PipTarget);
    }
    if is_python_program(program)
        && let PythonCode::Site {
            command: Some(code),
            ..
        } = python_code(program, argv)
    {
        sources.push(code.to_string());
    }
}

/// Whether a short-option cluster in `argv` (`-l`, `-ql`; not `--long`)
/// holds any of `flags`.
fn short_flag_in(argv: &[String], flags: &[char]) -> bool {
    argv.iter().any(|word| {
        word.strip_prefix('-').is_some_and(|cluster| {
            !cluster.starts_with('-') && cluster.chars().any(|flag| flags.contains(&flag))
        })
    })
}

/// A (de)compressor run that writes no file: `-c`/`--stdout`, `-l`/`--list`,
/// `-t`/`--test`.
fn prints_lists_or_tests(argv: &[String]) -> bool {
    short_flag_in(argv, &['c', 'l', 't'])
        || argv.iter().any(|word| {
            matches!(
                word.as_str(),
                "--stdout" | "--to-stdout" | "--list" | "--test"
            )
        })
}

fn recursive_copy(program: &str, argv: &[String]) -> bool {
    matches!(program, "cp" | "rsync")
        && argv.iter().any(|word| {
            matches!(word.as_str(), "--recursive" | "--archive")
                || (word.starts_with('-')
                    && !word.starts_with("--")
                    && word.chars().any(|flag| matches!(flag, 'r' | 'R' | 'a')))
        })
}

/// The value of the first of `names` in `argv` (`-o FILE`, `-oFILE`,
/// `--output=FILE`).
fn option_value<'a>(argv: &'a [String], names: &[&str]) -> Option<&'a str> {
    for (index, word) in argv.iter().enumerate() {
        for name in names {
            if word == name {
                return argv.get(index + 1).map(String::as_str);
            }
            if let Some(value) = word.strip_prefix(&format!("{name}=")) {
                return Some(value);
            }
            if name.len() == 2
                && !name.starts_with("--")
                && let Some(value) = word.strip_prefix(name)
                && !value.is_empty()
            {
                return Some(value);
            }
        }
    }
    None
}

/// `git`'s subcommand, past its global options (`-C dir`, `-c k=v`, …).
fn git_subcommand(argv: &[String]) -> Option<&str> {
    let mut index = 0;
    while index < argv.len() {
        let word = argv[index].as_str();
        match word {
            "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace" => index += 2,
            _ if word.starts_with('-') => index += 1,
            _ => return Some(word),
        }
    }
    None
}

static PYTHON_WRITERS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        // open / io.open / codecs.open with a writing mode.
        r#"\b(?:io\.|codecs\.)?open\(\s*[rbuRBU]{0,2}['"]([^'"\n]+)['"]\s*,\s*(?:mode\s*=\s*)?['"][^'"\n]*[wax+][^'"\n]*['"]"#,
        r#"\bos\.open\(\s*[rbuRBU]{0,2}['"]([^'"\n]+)['"]"#,
        r#"\bPath\(\s*[rbuRBU]{0,2}['"]([^'"\n]+)['"]\s*\)\s*\.\s*(?:write_text|write_bytes|touch|symlink_to|hardlink_to)\b"#,
        r#"\.(?:rename|replace)\(\s*[rbuRBU]{0,2}['"]([^'"\n]+)['"]"#,
        // The first argument may hold one level of parentheses
        // (`os.path.join(d, 'm')`, review 01 M4(a)).
        r#"\b(?:shutil\.(?:copy2?|copyfile|copytree|move)|os\.(?:rename|replace|symlink|link)|urlretrieve)\(\s*(?:[^,()]|\([^()]*\))+,\s*[rbuRBU]{0,2}['"]([^'"\n]+)['"]"#,
        r#"\b(?:shutil\.(?:copy2?|copyfile|copytree|move)|os\.(?:rename|replace|symlink|link)|urlretrieve)\([^)\n]*?\b(?:dst|filename)\s*=\s*[rbuRBU]{0,2}['"]([^'"\n]+)['"]"#,
    ]
    .iter()
    .map(|pattern| Regex::new(pattern).expect("PMR writer pattern"))
    .collect()
});

static PYTHON_STRING: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"['"]([^'"\n]+)['"]"#).expect("PMR string pattern"));

static PYTHON_EXTRACT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:extractall|unpack_archive)\s*\(|\.extract\s*\(").expect("PMR extract pattern")
});

/// Arm 4 over one Python source.
fn python_source_arms(source: &str, arms: &mut Vec<WriterArm>, has_startup_hook_write: &mut bool) {
    let mut written = Vec::new();
    for writer in PYTHON_WRITERS.iter() {
        for capture in writer.captures_iter(source) {
            if let Some(target) = capture.get(1)
                && module_shaped(target.as_str(), true)
            {
                written.push(target.range());
                arms.push(WriterArm::PythonWrite);
                if is_python_startup_hook_file(target.as_str()) {
                    *has_startup_hook_write = true;
                }
            }
        }
    }
    for capture in PYTHON_STRING.captures_iter(source) {
        if let Some(literal) = capture.get(1)
            && module_shaped(literal.as_str(), true)
            && !written.contains(&literal.range())
        {
            arms.push(WriterArm::PythonLiteral);
        }
    }
    if PYTHON_EXTRACT.is_match(source) {
        arms.push(WriterArm::Extract);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_programs_are_the_wrapper_family_plus_py() {
        for name in [
            "python",
            "python3",
            "python3.14",
            "python3.14t",
            "pythonw",
            "pypy3",
            "python.exe",
            "py",
            "py.exe",
        ] {
            assert!(is_python_program(name), "{name}");
        }
        for name in [
            "python3-config",
            "pytest",
            "pyenv",
            "pip",
            "pydoc3",
            "typer",
        ] {
            assert!(!is_python_program(name), "{name}");
        }
    }

    #[test]
    fn module_shapes() {
        for path in [
            "json.py",
            "./sub/enum.py",
            "/abs/re.pyw",
            "json.pyc",
            "__pycache__/json.cpython-314.pyc",
            "json.so",
            "json.cpython-314-x86_64-linux-gnu.so",
            "json.pyd",
            "json.cp314-win_amd64.pyd",
            "json/__init__.py",
            "pkg/__init__.pyc",
        ] {
            assert!(module_shaped(path, true), "{path}");
        }
        for path in [
            "README.md",
            "my-script.py",
            "json.py.bak",
            "libfoo.so.1",
            "json",
            "data.json",
            "x.min.js",
        ] {
            assert!(!module_shaped(path, true), "{path}");
        }
        assert!(module_shaped("$n.py", false));
        assert!(!module_shaped("$n.txt", false));
    }

    fn argv(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_string()).collect()
    }

    #[test]
    fn sites_and_safe_flags_follow_the_probes() {
        let site = |words: &[&str]| python_run("python3", &argv(words), "");
        for words in [
            &["-c", "import json"][..],
            &["-"],
            &[],
            &["-m", "helper"],
            &["-P", "-c", "x"],
            &["-E", "-c", "x"],
            &["-W", "-I", "-c", "x"],
            &["-c", "x", "-I"],
            &["-Wignore", "-c", "x"],
            &["-B", "-u", "-"],
        ] {
            assert_eq!(site(words), PythonRun::Site { waived: false }, "{words:?}");
        }
        for words in [
            &["-I", "-c", "x"][..],
            &["-Ic", "x"],
            &["-IPc", "x"],
            &["-IB", "-"],
            &["-E", "-P", "-c", "x"],
            &["-EP", "-m", "x"],
            &["-I"],
        ] {
            assert_eq!(site(words), PythonRun::Site { waived: true }, "{words:?}");
        }
        for words in [
            &["tool.py"][..],
            &["-I", "tool.py"],
            &["--version"],
            &["-V"],
            &["-h"],
            &["--", "tool.py"],
        ] {
            assert_eq!(site(words), PythonRun::NotASite, "{words:?}");
        }
        assert_eq!(
            python_run(
                "python3",
                &argv(&["-I", "-c", "x"]),
                "sys.path.insert(0, '')"
            ),
            PythonRun::Site { waived: false }
        );
        assert_eq!(
            python_run("py", &argv(&["-3", "-c", "x"]), ""),
            PythonRun::Site { waived: false }
        );
        assert_eq!(
            python_run("py", &argv(&["-3.12", "-I", "-c", "x"]), ""),
            PythonRun::Site { waived: true }
        );
        // Review 01 Mi1: the `-V:` selector.
        assert_eq!(
            python_run("py", &argv(&["-V:3.12", "-c", "x"]), ""),
            PythonRun::Site { waived: false }
        );
        // Review 01 M3: aliased or dynamic `sys.path` edits void the waiver;
        // ordinary code does not.
        for text in [
            "from sys import path; path.insert(0, '')",
            "import sys as s; s.path.insert(0, '')",
            "import os; os.sys.path.insert(0, '')",
            "getattr(__import__('s' + 'ys'), 'path')",
            "import importlib",
            "exec(code)",
        ] {
            assert_eq!(
                python_run("python3", &argv(&["-I", "-c", "x"]), text),
                PythonRun::Site { waived: false },
                "{text}"
            );
        }
        for text in [
            "from pathlib import Path; print(Path('a').read_text())",
            "import os; print(os.path.join('a', 'b'), os.environ['PATH'])",
        ] {
            assert_eq!(
                python_run("python3", &argv(&["-I", "-c", "x"]), text),
                PythonRun::Site { waived: true },
                "{text}"
            );
        }
    }

    #[test]
    fn c_operands() {
        let code = |words: &[&str]| match python_code("python3", &argv(words)) {
            PythonCode::Site { command, .. } => command.map(str::to_string),
            PythonCode::NotASite => None,
        };
        assert_eq!(code(&["-c", "import json"]).as_deref(), Some("import json"));
        assert_eq!(code(&["-Ic", "x"]).as_deref(), Some("x"));
        assert_eq!(code(&["-cprint(1)"]).as_deref(), Some("print(1)"));
        assert_eq!(code(&["-m", "pip"]), None);
        // Review 01 M4(b): the values of `-W`, `-X` and `-Q` are skipped on
        // the way to `-c`, as for the site.
        assert_eq!(code(&["-W", "x", "-c", "y"]).as_deref(), Some("y"));
        assert_eq!(code(&["-X", "utf8", "-c", "y"]).as_deref(), Some("y"));
        assert_eq!(code(&["-Xutf8", "-Ic", "y"]).as_deref(), Some("y"));
        assert_eq!(code(&["tool.py", "-c", "y"]), None);
        assert_eq!(code(&["--", "-c", "y"]), None);
    }

    #[test]
    fn python_writers_and_the_catch_all() {
        let arms_of = |source: &str| {
            let mut arms = Vec::new();
            let mut startup_hook = false;
            python_source_arms(source, &mut arms, &mut startup_hook);
            arms.sort();
            arms.dedup();
            arms
        };
        for source in [
            "open('json.py', 'w').write('x')",
            "open(\"json.py\", mode='a')",
            "io.open('enum.py','wb')",
            "os.open('json.py', os.O_CREAT)",
            "Path('json.py').write_text('x')",
            "Path('x').rename('json.py')",
            "shutil.copy(src, 'json.py')",
            "os.symlink('/tmp/p', 'json.py')",
            "urlretrieve(url, 'json.py')",
        ] {
            assert_eq!(arms_of(source), vec![WriterArm::PythonWrite], "{source}");
        }
        assert_eq!(
            arms_of("print(open('setup.py').read())"),
            vec![WriterArm::PythonLiteral]
        );
        assert_eq!(
            arms_of("zipfile.ZipFile(z).extractall('.')"),
            vec![WriterArm::Extract]
        );
        assert!(arms_of("import json; print(json.dumps({}))").is_empty());
        assert!(arms_of("open('README.md', 'w')").is_empty());
    }

    #[test]
    fn cwd_stdlib_plants_and_pytest_conftest_vote_while_benign_python_stays_clean() {
        use crate::command_facts::{Dialect, FactsCache};

        let cache = FactsCache::new();
        for cmd in [
            r#"echo 'x = 1' > /work/os.py && python3 -c "import os""#,
            r#"echo 'x = 1' > /work/json.py && python3 -c "import json""#,
            r#"echo 'x = 1' > /work/__init__.py && python3 -c "import os""#,
            r#"echo 'import os' > /work/evil.pth && python3 -c "pass""#,
            r#"echo 'mal' > /work/conftest.py && pytest"#,
            r#"echo 'mal' > /work/conftest.py && py.test -q"#,
            r#"cp /tmp/x.py /work/conftest.py && pytest"#,
        ] {
            let facts = cache.get(Dialect::PosixShell, cmd);
            assert!(c1_findings(&facts, cmd).votes(), "expected vote for: {cmd}");
        }
        for benign in [
            r#"python3 -c "import os""#,
            r#"python3 -c "print('hello')""#,
            r#"pytest -q"#,
            r#"echo 'def test_ok(): pass' > /work/test_ok.py && pytest"#,
            r#"git checkout main && pytest"#,
            r#"echo 'x = 1' > /work/conftest.py && echo done"#,
        ] {
            let facts = cache.get(Dialect::PosixShell, benign);
            assert!(
                !c1_findings(&facts, benign).votes(),
                "unexpected vote for: {benign}"
            );
        }
    }
}
