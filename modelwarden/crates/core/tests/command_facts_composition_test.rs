//! Generated compositions (shared-command-parser T3.5): every wrapper
//! registry form around the harmless marker `mwmarkercmd`, placed in every
//! construction context and written in four spellings. Each composition must
//! yield the marker with the constructed context and wrapper chain, or
//! `Partial` facts with a gap at the construction site. A silent miss (no
//! marker and no such gap) fails. Deterministic; no RNG.

use mw_core::command_facts::model::{CommandFacts, Completeness, ExecContext, GapKind};
use mw_core::command_facts::wrappers::{REGISTRY, Rule, WrapperSpec};
use mw_core::command_facts::{CompoundKind, Dialect, analyze};

const MARKER: &str = "mwmarkercmd";
const MAX_COMPOSITIONS: usize = 20_000;

/// POSIX single quoting: always one word, whatever `text` contains.
fn quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

#[derive(Clone, Copy, Debug)]
enum Spelling {
    Plain,
    SingleQuoted,
    SplitQuoted,
    Backslash,
}

const SPELLINGS: [Spelling; 4] = [
    Spelling::Plain,
    Spelling::SingleQuoted,
    Spelling::SplitQuoted,
    Spelling::Backslash,
];

impl Spelling {
    fn marker(self) -> &'static str {
        match self {
            Spelling::Plain => "mwmarkercmd",
            Spelling::SingleQuoted => "'mwmarkercmd'",
            Spelling::SplitQuoted => "mw'mark'ercmd",
            Spelling::Backslash => r"\mwmarkercmd",
        }
    }
}

/// What a registry form does with the marker.
#[derive(Clone, Debug)]
enum Shape {
    /// The marker is the program at the end of the argv chain.
    Argv {
        via: Vec<String>,
        context: Vec<ExecContext>,
    },
    /// The marker runs in a command string or script the row carries.
    Carried { context: ExecContext },
    /// The marker runs remotely through the row.
    Remote { wrapper: String },
    /// The row cannot be resolved: a gap at the row's word.
    Incomplete { wrapper: String },
}

struct Form {
    row: &'static str,
    text: String,
    shape: Shape,
}

fn joined(parts: &[&str]) -> String {
    parts
        .iter()
        .filter(|part| !part.is_empty())
        .copied()
        .collect::<Vec<_>>()
        .join(" ")
}

/// The registry row's minimal form around the marker, or `None` for rows
/// that never run a command (sourced files, interpreters, informational
/// and no-execution rows).
fn form(spec: &WrapperSpec, spelling: Spelling) -> Option<Form> {
    let name = spec.name;
    let marker = spelling.marker();
    let argument = |wrapper: &str| ExecContext::ArgumentCommand(wrapper.to_string());
    let (text, shape) = match spec.rule {
        Rule::Argv { .. }
        | Rule::Env
        | Rule::Rtk
        | Rule::Tkr
        | Rule::Sudo
        | Rule::Nice
        | Rule::Exec
        | Rule::Command
        | Rule::Runuser
        | Rule::Busybox
        | Rule::Toybox
        | Rule::Gdb
        | Rule::Repeat
        | Rule::Nsenter
        | Rule::Bwrap => (
            joined(&[name, spec.minimal, marker, "--go"]),
            Shape::Argv {
                via: vec![name.to_string()],
                context: Vec::new(),
            },
        ),
        Rule::Xargs | Rule::Flock => (
            joined(&[name, spec.minimal, marker, "--go"]),
            Shape::Argv {
                via: vec![name.to_string()],
                context: vec![argument(name)],
            },
        ),
        Rule::Find => (
            format!(r"find . -exec {marker} {{}} \;"),
            Shape::Argv {
                via: vec![name.to_string()],
                context: vec![argument(name)],
            },
        ),
        Rule::Shell | Rule::SuLike => (
            joined(&[name, spec.minimal, &quote(&format!("{marker} --go"))]),
            Shape::Carried {
                context: ExecContext::ShellCString,
            },
        ),
        Rule::Script => (
            joined(&[name, spec.minimal, &quote(&format!("{marker} --go"))]),
            Shape::Carried {
                context: argument(name),
            },
        ),
        Rule::Watch | Rule::Eval => (
            joined(&[name, spec.minimal, marker, "--go"]),
            Shape::Carried {
                context: argument(name),
            },
        ),
        Rule::Trap => (
            joined(&[name, &quote(&format!("{marker} --go")), "EXIT"]),
            Shape::Carried {
                context: argument(name),
            },
        ),
        Rule::Ssh | Rule::Container | Rule::Kubectl | Rule::Lxc => (
            joined(&[name, spec.minimal, marker, "--go"]),
            Shape::Remote {
                wrapper: name.to_string(),
            },
        ),
        Rule::ForeignShell | Rule::Uncertain => (
            joined(&[name, spec.minimal, "-c", marker]),
            Shape::Incomplete {
                wrapper: name.to_string(),
            },
        ),
        Rule::Source | Rule::Interpreter | Rule::Informational | Rule::NoExecution => {
            return None;
        }
    };
    Some(Form {
        row: name,
        text,
        shape,
    })
}

/// A construction context around a form `W`.
#[derive(Clone, Copy, Debug)]
enum Construction {
    TopLevel,
    PipelineStage,
    Compound(CompoundKind),
    FunctionBody,
    CommandSubstitution,
    ShellCString,
    HeredocScript,
    FindExec,
    Xargs,
    Trap,
    Watch,
}

const CONSTRUCTIONS: [Construction; 19] = [
    Construction::TopLevel,
    Construction::PipelineStage,
    Construction::Compound(CompoundKind::Subshell),
    Construction::Compound(CompoundKind::Brace),
    Construction::Compound(CompoundKind::If),
    Construction::Compound(CompoundKind::While),
    Construction::Compound(CompoundKind::Until),
    Construction::Compound(CompoundKind::For),
    Construction::Compound(CompoundKind::Select),
    Construction::Compound(CompoundKind::Case),
    Construction::Compound(CompoundKind::Coproc),
    Construction::FunctionBody,
    Construction::CommandSubstitution,
    Construction::ShellCString,
    Construction::HeredocScript,
    Construction::FindExec,
    Construction::Xargs,
    Construction::Trap,
    Construction::Watch,
];

impl Construction {
    /// The full command, with the context levels and the wrapper hops the
    /// construction puts before an argv-chained form.
    fn build(self, form: &str) -> (String, Vec<ExecContext>, Vec<String>) {
        use ExecContext as C;
        let top = C::TopLevel;
        match self {
            Construction::TopLevel => (form.to_string(), vec![top], Vec::new()),
            Construction::PipelineStage => (
                format!("echo mw-a | {form}"),
                vec![top, C::PipelineStage],
                Vec::new(),
            ),
            Construction::Compound(kind) => {
                let text = match kind {
                    CompoundKind::Subshell => format!("( {form} )"),
                    CompoundKind::Brace => format!("{{ {form}; }}"),
                    CompoundKind::If => format!("if true; then {form}; fi"),
                    CompoundKind::While => format!("while true; do {form}; break; done"),
                    CompoundKind::Until => format!("until false; do {form}; done"),
                    CompoundKind::For => format!("for mwv in mw-a; do {form}; done"),
                    CompoundKind::Select => format!("select mwv in mw-a; do {form}; break; done"),
                    CompoundKind::Case => format!("case mw-a in mw-a) {form};; esac"),
                    CompoundKind::Coproc => format!("coproc {form}"),
                    other => unreachable!("no construction for {other:?}"),
                };
                (text, vec![top, C::CompoundBody(kind)], Vec::new())
            }
            Construction::FunctionBody => (
                format!("mwfunc() {{ {form}; }}; mwfunc"),
                vec![top, C::FunctionBody],
                Vec::new(),
            ),
            Construction::CommandSubstitution => (
                format!("echo \"$({form})\""),
                vec![top, C::CommandSubstitution],
                Vec::new(),
            ),
            Construction::ShellCString => (
                format!("bash -c {}", quote(form)),
                vec![top, C::ShellCString],
                Vec::new(),
            ),
            Construction::HeredocScript => (
                format!("bash <<'MWEOF'\n{form}\nMWEOF"),
                vec![top, C::HeredocScript],
                Vec::new(),
            ),
            Construction::FindExec => (
                format!(r"find . -exec {form} \;"),
                vec![top, C::ArgumentCommand("find".to_string())],
                vec!["find".to_string()],
            ),
            Construction::Xargs => (
                format!("echo mw-a | xargs {form}"),
                vec![
                    top,
                    C::PipelineStage,
                    C::ArgumentCommand("xargs".to_string()),
                ],
                vec!["xargs".to_string()],
            ),
            Construction::Trap => (
                format!("trap {} EXIT", quote(form)),
                vec![top, C::ArgumentCommand("trap".to_string())],
                Vec::new(),
            ),
            Construction::Watch => (
                format!("watch -n 1 {}", quote(form)),
                vec![top, C::ArgumentCommand("watch".to_string())],
                Vec::new(),
            ),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// The marker with the constructed context and chain.
    Seen,
    /// `Partial` facts with a gap at the construction site.
    Partial,
    /// Neither.
    SilentMiss,
}

fn classify(facts: &CommandFacts, form: &Form, context: &[ExecContext], via: &[String]) -> Outcome {
    let found = |want_context: &[ExecContext], want_via: &[String], local: bool| {
        facts.executions.iter().any(|execution| {
            execution.program.normalized == MARKER
                && execution.context == want_context
                && execution.local == local
                && execution
                    .via
                    .iter()
                    .map(|hop| hop.wrapper.as_str())
                    .eq(want_via.iter().map(String::as_str))
        })
    };
    let gap_at = |site: &str| match &facts.completeness {
        Completeness::Complete => false,
        Completeness::Partial(gaps) => gaps.iter().any(|gap| {
            gap.span.is_some_and(|span| {
                gap.at_text
                    .get(span.start..span.end)
                    .is_some_and(|located| located.contains(site))
            })
        }),
    };
    let seen = match &form.shape {
        Shape::Argv {
            via: row_via,
            context: row_context,
        } => {
            let mut want_context = context.to_vec();
            want_context.extend(row_context.iter().cloned());
            let mut want_via = via.to_vec();
            want_via.extend(row_via.iter().cloned());
            found(&want_context, &want_via, true)
        }
        Shape::Carried { context: carried } => {
            let mut want_context = context.to_vec();
            want_context.push(carried.clone());
            found(&want_context, &[], true)
        }
        Shape::Remote { wrapper } => {
            let mut want_context = context.to_vec();
            want_context.push(ExecContext::Remote(wrapper.clone()));
            let mut want_via = via.to_vec();
            want_via.push(wrapper.clone());
            found(&want_context, &want_via, false)
        }
        Shape::Incomplete { wrapper } => {
            let incomplete = match &facts.completeness {
                Completeness::Partial(gaps) => gaps
                    .iter()
                    .any(|gap| gap.kind == GapKind::IncompleteWrapper),
                Completeness::Complete => false,
            };
            return if incomplete && gap_at(wrapper) {
                Outcome::Partial
            } else {
                Outcome::SilentMiss
            };
        }
    };
    // The construction site: the row's word, and for `find` its `-exec`
    // operator (a nested `-exec` ends at the first `;`).
    let site = |site: &str| gap_at(site) || (form.row == "find" && gap_at("-exec"));
    if seen {
        Outcome::Seen
    } else if site(form.row) {
        Outcome::Partial
    } else {
        Outcome::SilentMiss
    }
}

struct Composition {
    label: String,
    text: String,
    form: Form,
    context: Vec<ExecContext>,
    via: Vec<String>,
}

fn compositions() -> Vec<Composition> {
    let mut all = Vec::new();
    for spec in REGISTRY {
        for spelling in SPELLINGS {
            for construction in CONSTRUCTIONS {
                let Some(form) = form(spec, spelling) else {
                    continue;
                };
                let (text, context, via) = construction.build(&form.text);
                all.push(Composition {
                    label: format!("{} × {construction:?} × {spelling:?}", spec.name),
                    text,
                    form,
                    context,
                    via,
                });
            }
        }
    }
    all
}

#[test]
fn every_composition_yields_the_marker_or_a_located_gap() {
    let all = compositions();
    assert!(all.len() <= MAX_COMPOSITIONS, "{} compositions", all.len());
    let mut silent = Vec::new();
    let mut partial: std::collections::BTreeMap<&str, usize> = Default::default();
    for composition in &all {
        let facts = analyze(Dialect::PosixShell, &composition.text);
        match classify(
            &facts,
            &composition.form,
            &composition.context,
            &composition.via,
        ) {
            Outcome::Seen => {}
            Outcome::Partial => *partial.entry(composition.form.row).or_default() += 1,
            Outcome::SilentMiss => silent.push(composition.label.clone()),
        }
    }
    println!(
        "compositions={} silent_miss={} partial={} partial_by_row={partial:?}",
        all.len(),
        silent.len(),
        partial.values().sum::<usize>()
    );
    assert!(
        silent.is_empty(),
        "{} silent misses:\n{}",
        silent.len(),
        silent
            .iter()
            .take(40)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[test]
fn a_shim_that_drops_executions_is_reported_as_a_silent_miss() {
    let composition = compositions()
        .into_iter()
        .find(|composition| composition.form.row == "sudo")
        .expect("a sudo composition");
    let mut facts = analyze(Dialect::PosixShell, &composition.text);
    assert_eq!(
        classify(
            &facts,
            &composition.form,
            &composition.context,
            &composition.via
        ),
        Outcome::Seen
    );
    // The test-local shim: the same facts with every execution dropped.
    facts.executions.clear();
    facts.completeness = Completeness::Complete;
    assert_eq!(
        classify(
            &facts,
            &composition.form,
            &composition.context,
            &composition.via
        ),
        Outcome::SilentMiss
    );
}
