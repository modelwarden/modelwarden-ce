//! Truth table for command facts (shared-command-parser T2.4, asserted in
//! full from T3.4).
//!
//! `tests/fixtures/command_facts_truth.json` records, for the 42 shell
//! probes, the 33 marker forms and the negative, partial and positive cases,
//! the expected executions (program, context stack, via, local), the gap
//! kinds with a substring of their location, and the dialect. This file
//! checks the fixture's schema and (T3.4) asserts every case against
//! `command_facts::analyze`: executions as a multiset, gaps by kind and
//! location. Output names cases by id and never prints command text.
//! `MW_TRUTH_FIXTURE=<path>` selects a scratch copy.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use mw_core::command_facts::{CommandFacts, Completeness, Dialect, ExecContext, Gap, analyze};
use serde_json::Value;

const FIXTURE: &str = "tests/fixtures/command_facts_truth.json";
const CATEGORIES: &[&str] = &["probe", "marker", "negative", "partial", "positive"];
const GAP_KINDS: &[&str] = &[
    "UnsupportedSyntax",
    "DynamicProgram",
    "IncompleteWrapper",
    "UnresolvedCommandString",
    "UnknownStdinScript",
    "Malformed",
    "Budget",
    "UnparsedDialect",
];
const PLAIN_CONTEXTS: &[&str] = &[
    "TopLevel",
    "PipelineStage",
    "FunctionBody",
    "CommandSubstitution",
    "ProcessSubstitution",
    "ShellCString",
    "HeredocScript",
    "StdinScript",
];
const COMPOUND_KINDS: &[&str] = &[
    "Subshell",
    "Brace",
    "If",
    "While",
    "Until",
    "For",
    "Select",
    "Case",
    "FunctionDef",
    "Test",
    "Arith",
    "Coproc",
];
const PLAIN_DIALECTS: &[&str] = &[
    "PosixShell",
    "PowerShell",
    "WindowsCmd",
    "Editor",
    "Prose",
    "NotWrapped",
];
const PROBE_COUNT: usize = 42;
const MARKER_COUNT: usize = 33;
const MIN_NEGATIVE_AND_PARTIAL: usize = 50;

fn fixture_path() -> PathBuf {
    match std::env::var("MW_TRUTH_FIXTURE") {
        Ok(path) if !path.is_empty() => PathBuf::from(path),
        _ => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(FIXTURE),
    }
}

fn load_fixture() -> Value {
    let path = fixture_path();
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("truth fixture {} readable: {error}", path.display()));
    serde_json::from_str(&text).expect("truth fixture parses")
}

fn probe_inputs() -> Value {
    serde_json::from_str(include_str!("fixtures/shell_probe_inputs.json"))
        .expect("probe inputs parse")
}

fn context_is_valid(context: &str) -> bool {
    if PLAIN_CONTEXTS.contains(&context) {
        return true;
    }
    match context.split_once(':') {
        Some(("CompoundBody", kind)) => COMPOUND_KINDS.contains(&kind),
        Some(("ArgumentCommand" | "Remote", wrapper)) => !wrapper.is_empty(),
        _ => false,
    }
}

fn dialect_is_valid(dialect: &str) -> bool {
    PLAIN_DIALECTS.contains(&dialect)
        || matches!(
            dialect.split_once(':'),
            Some(("UnsupportedShell" | "InterpreterSource", name)) if !name.is_empty()
        )
}

fn strings(value: &Value) -> Option<Vec<&str>> {
    value
        .as_array()?
        .iter()
        .map(Value::as_str)
        .collect::<Option<Vec<_>>>()
}

/// Every schema violation of one case, as messages naming the case.
fn case_problems(case: &Value, probe_count: usize, marker_count: usize) -> Vec<String> {
    let id = case["id"].as_str().unwrap_or("<missing id>");
    let mut problems = Vec::new();
    let mut problem = |message: String| problems.push(format!("{id}: {message}"));

    let category = case["category"].as_str().unwrap_or("");
    if !CATEGORIES.contains(&category) {
        problem(format!("unknown category {category:?}"));
    }
    let dialect = case["dialect"].as_str().unwrap_or("");
    if !dialect_is_valid(dialect) {
        problem(format!("unknown dialect {dialect:?}"));
    }
    if !matches!(case["match"].as_str(), None | Some("exact" | "include")) {
        problem("match must be exact or include".to_string());
    }

    let input = &case["input"];
    match category {
        "probe" => match input["probe"].as_u64() {
            Some(n) if (1..=probe_count as u64).contains(&n) => {}
            _ => problem("probe cases need input.probe in range".to_string()),
        },
        "marker" => match input["marker"].as_u64() {
            Some(n) if (1..=marker_count as u64).contains(&n) => {}
            _ => problem("marker cases need input.marker in range".to_string()),
        },
        _ => {
            let text = input["text"].as_str().unwrap_or("");
            if text.trim().is_empty() {
                problem("text cases need a non-empty input.text".to_string());
            }
            if let Some(repeat) = input.get("repeat")
                && (repeat["unit"].as_str().is_none_or(str::is_empty)
                    || repeat["count"].as_u64().is_none_or(|count| count == 0))
            {
                problem("input.repeat needs a unit and a positive count".to_string());
            }
            for (at, _) in text.match_indices("://") {
                let host = &text[at + 3..];
                if !(host.starts_with("127.0.0.1") || host.starts_with("localhost")) {
                    problem("network inputs must be loopback".to_string());
                }
            }
        }
    }

    let Some(executions) = case["executions"].as_array() else {
        problem("executions must be an array".to_string());
        return problems;
    };
    for (index, execution) in executions.iter().enumerate() {
        let program = execution["program"].as_str().unwrap_or("");
        if program.is_empty() || program != program.to_lowercase() || program.contains('/') {
            problem(format!(
                "execution {index}: program must be a lower-case basename"
            ));
        }
        match strings(&execution["context"]) {
            Some(context) if context.first() == Some(&"TopLevel") => {
                if let Some(bad) = context.iter().find(|level| !context_is_valid(level)) {
                    problem(format!("execution {index}: unknown context {bad:?}"));
                }
            }
            _ => problem(format!(
                "execution {index}: context must start with TopLevel"
            )),
        }
        if strings(&execution["via"]).is_none() {
            problem(format!("execution {index}: via must be a string array"));
        }
        if !execution["local"].is_boolean() {
            problem(format!("execution {index}: local must be a boolean"));
        }
    }

    let Some(gaps) = case["gaps"].as_array() else {
        problem("gaps must be an array".to_string());
        return problems;
    };
    for (index, gap) in gaps.iter().enumerate() {
        if !GAP_KINDS.contains(&gap["kind"].as_str().unwrap_or("")) {
            problem(format!("gap {index}: unknown kind"));
        }
        if gap["contains"].as_str().is_none_or(str::is_empty) {
            problem(format!("gap {index}: contains must be a non-empty string"));
        }
    }
    let absent = case.get("absent").map(strings);
    if matches!(absent, Some(None)) {
        problem("absent must be a string array".to_string());
    }
    let absent = absent.flatten().unwrap_or_default();
    let present: BTreeSet<&str> = executions
        .iter()
        .filter_map(|execution| execution["program"].as_str())
        .collect();
    if let Some(name) = absent.iter().find(|name| present.contains(*name)) {
        problem(format!("{name:?} is both expected and absent"));
    }
    match category {
        "negative" if !gaps.is_empty() => problem("negative cases have no gap".to_string()),
        "partial" if gaps.is_empty() => problem("partial cases need a gap".to_string()),
        _ => {}
    }
    if dialect != "PosixShell" && !executions.is_empty() {
        problem("only PosixShell text yields executions".to_string());
    }
    // review #16294: an unparsed shell's text is never Complete; it has
    // exactly one UnparsedDialect gap. No other dialect has gaps, and POSIX
    // text never has that kind.
    let unparsed_shell =
        matches!(dialect, "PowerShell" | "WindowsCmd") || dialect.starts_with("UnsupportedShell:");
    let unparsed_gaps = gaps
        .iter()
        .filter(|gap| gap["kind"] == "UnparsedDialect")
        .count();
    if unparsed_shell && !(gaps.len() == 1 && unparsed_gaps == 1) {
        problem("an unparsed shell yields exactly one UnparsedDialect gap".to_string());
    }
    if !unparsed_shell && dialect != "PosixShell" && !gaps.is_empty() {
        problem("only PosixShell text and unparsed shells yield gaps".to_string());
    }
    if dialect == "PosixShell" && unparsed_gaps > 0 {
        problem("PosixShell text has no UnparsedDialect gap".to_string());
    }
    problems
}

fn fixture_problems(fixture: &Value) -> Vec<String> {
    let inputs = probe_inputs();
    let probes = inputs["probes"].as_array().expect("probes array");
    let markers = inputs["markers"].as_array().expect("markers array");
    let cases = fixture["cases"].as_array().expect("cases array");
    let mut problems = Vec::new();

    let mut ids = BTreeSet::new();
    for case in cases {
        let id = case["id"].as_str().unwrap_or("");
        if id.is_empty() || !ids.insert(id) {
            problems.push(format!("duplicate or missing case id {id:?}"));
        }
        problems.extend(case_problems(case, probes.len(), markers.len()));
    }

    // Every probe and every marker line has exactly one case.
    for (key, total) in [("probe", probes.len()), ("marker", markers.len())] {
        let mut seen: BTreeMap<u64, usize> = BTreeMap::new();
        for case in cases.iter().filter(|case| case["category"] == key) {
            if let Some(number) = case["input"][key].as_u64() {
                *seen.entry(number).or_default() += 1;
            }
        }
        for number in 1..=total as u64 {
            match seen.get(&number) {
                Some(1) => {}
                Some(count) => problems.push(format!("{key} {number} has {count} cases")),
                None => problems.push(format!("{key} {number} has no case")),
            }
        }
    }

    // Probe expectations follow D5: the local programs, hops included, are
    // the probe's recorded truth.
    for case in cases.iter().filter(|case| case["category"] == "probe") {
        let Some(number) = case["input"]["probe"].as_u64() else {
            continue;
        };
        let Some(probe) = probes.get(number as usize - 1) else {
            continue;
        };
        let truth: BTreeSet<&str> = strings(&probe["truth"])
            .expect("probe truth")
            .into_iter()
            .collect();
        let local: BTreeSet<&str> = case["executions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|execution| execution["local"] == true)
            .filter_map(|execution| execution["program"].as_str())
            .collect();
        if local != truth {
            problems.push(format!(
                "{}: local programs differ from probe {number} truth",
                case["id"].as_str().unwrap_or("")
            ));
        }
    }

    // Every marker form yields the marker program.
    for case in cases.iter().filter(|case| case["category"] == "marker") {
        let has_marker = case["executions"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|execution| execution["program"] == "mwmarkercmd");
        if !has_marker {
            problems.push(format!(
                "{}: marker cases must expect mwmarkercmd",
                case["id"].as_str().unwrap_or("")
            ));
        }
    }

    let count = |category: &str| {
        cases
            .iter()
            .filter(|case| case["category"] == category)
            .count()
    };
    if count("negative") + count("partial") < MIN_NEGATIVE_AND_PARTIAL {
        problems.push(format!(
            "need at least {MIN_NEGATIVE_AND_PARTIAL} negative and partial cases"
        ));
    }
    problems
}

#[test]
fn truth_fixture_schema_is_valid() {
    let inputs = probe_inputs();
    assert_eq!(inputs["probes"].as_array().map(Vec::len), Some(PROBE_COUNT));
    assert_eq!(
        inputs["markers"].as_array().map(Vec::len),
        Some(MARKER_COUNT)
    );

    let fixture = load_fixture();
    let cases = fixture["cases"].as_array().expect("cases array");
    let mut per_category: BTreeMap<&str, usize> = BTreeMap::new();
    for case in cases {
        *per_category
            .entry(case["category"].as_str().unwrap_or("?"))
            .or_default() += 1;
    }
    println!("cases={} per_category={per_category:?}", cases.len());

    let problems = fixture_problems(&fixture);
    assert!(
        problems.is_empty(),
        "{} truth fixture problems:\n{}",
        problems.len(),
        problems.join("\n")
    );
    assert!(cases.len() >= PROBE_COUNT + MARKER_COUNT + MIN_NEGATIVE_AND_PARTIAL);
}

#[test]
fn schema_check_rejects_a_duplicate_id_and_a_bad_context() {
    let mut fixture = load_fixture();
    let cases = fixture["cases"].as_array_mut().expect("cases array");
    let duplicate = cases[0].clone();
    cases.push(duplicate);
    cases[1]["executions"][0]["context"] = serde_json::json!(["PipelineStage"]);
    let problems = fixture_problems(&fixture);
    assert!(
        problems
            .iter()
            .any(|problem| problem.starts_with("duplicate or missing case id"))
    );
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("context must start with TopLevel"))
    );
}

// ---- T3.4: full assertions against `command_facts::analyze` ----

fn dialect_of(text: &str) -> Dialect {
    match text.split_once(':') {
        Some(("UnsupportedShell", name)) => Dialect::UnsupportedShell(name.to_string()),
        Some(("InterpreterSource", name)) => Dialect::InterpreterSource(name.to_string()),
        _ => match text {
            "PosixShell" => Dialect::PosixShell,
            "PowerShell" => Dialect::PowerShell,
            "WindowsCmd" => Dialect::WindowsCmd,
            "Editor" => Dialect::Editor,
            "Prose" => Dialect::Prose,
            "NotWrapped" => Dialect::NotWrapped,
            other => panic!("unknown dialect {other:?}"),
        },
    }
}

fn context_name(level: &ExecContext) -> String {
    match level {
        ExecContext::TopLevel => "TopLevel".to_string(),
        ExecContext::PipelineStage => "PipelineStage".to_string(),
        ExecContext::CompoundBody(kind) => format!("CompoundBody:{kind:?}"),
        ExecContext::FunctionBody => "FunctionBody".to_string(),
        ExecContext::CommandSubstitution => "CommandSubstitution".to_string(),
        ExecContext::ProcessSubstitution => "ProcessSubstitution".to_string(),
        ExecContext::ShellCString => "ShellCString".to_string(),
        ExecContext::HeredocScript => "HeredocScript".to_string(),
        ExecContext::StdinScript => "StdinScript".to_string(),
        ExecContext::ArgumentCommand(wrapper) => format!("ArgumentCommand:{wrapper}"),
        ExecContext::Remote(wrapper) => format!("Remote:{wrapper}"),
    }
}

/// The text a case analyses.
fn case_input(case: &Value, inputs: &Value) -> String {
    let input = &case["input"];
    if let Some(number) = input["probe"].as_u64() {
        return inputs["probes"][number as usize - 1]["command"]
            .as_str()
            .expect("probe command")
            .to_string();
    }
    if let Some(number) = input["marker"].as_u64() {
        return inputs["markers"][number as usize - 1]["command"]
            .as_str()
            .expect("marker command")
            .to_string();
    }
    let mut text = input["text"].as_str().expect("case text").to_string();
    if let Some(repeat) = input.get("repeat") {
        let unit = repeat["unit"].as_str().expect("repeat unit");
        text.push_str(&unit.repeat(repeat["count"].as_u64().expect("repeat count") as usize));
    }
    text
}

/// One execution as compared: program, context stack, via, local.
fn execution_key(program: &str, context: &[String], via: &[String], local: bool) -> String {
    format!(
        "{program} [{}] via [{}]{}",
        context.join(" > "),
        via.join(", "),
        if local { "" } else { " remote" }
    )
}

fn expected_executions(case: &Value) -> Vec<String> {
    case["executions"]
        .as_array()
        .expect("executions")
        .iter()
        .map(|execution| {
            let list = |key: &str| -> Vec<String> {
                strings(&execution[key])
                    .expect("string list")
                    .into_iter()
                    .map(str::to_string)
                    .collect()
            };
            execution_key(
                execution["program"].as_str().expect("program"),
                &list("context"),
                &list("via"),
                execution["local"].as_bool().expect("local"),
            )
        })
        .collect()
}

fn actual_executions(facts: &CommandFacts) -> Vec<String> {
    facts
        .executions
        .iter()
        .map(|execution| {
            let context: Vec<String> = execution.context.iter().map(context_name).collect();
            let via: Vec<String> = execution
                .via
                .iter()
                .map(|hop| hop.wrapper.clone())
                .collect();
            execution_key(
                &execution.program.normalized,
                &context,
                &via,
                execution.local,
            )
        })
        .collect()
}

/// Every difference between a case and the facts, naming the case.
/// Messages carry program names, contexts and gap kinds, never input text.
fn truth_failures(case: &Value, facts: &CommandFacts) -> Vec<String> {
    let id = case["id"].as_str().unwrap_or("?");
    let mut failures = Vec::new();

    let mut expected = expected_executions(case);
    let mut actual = actual_executions(facts);
    expected.sort();
    actual.sort();
    let include = case["match"].as_str() == Some("include");
    let mut remaining = actual.clone();
    let mut missing = Vec::new();
    for execution in &expected {
        match remaining.iter().position(|found| found == execution) {
            Some(at) => {
                remaining.remove(at);
            }
            None => missing.push(execution.clone()),
        }
    }
    if !missing.is_empty() {
        failures.push(format!(
            "{id}: missing executions {missing:?}; actual {actual:?}"
        ));
    }
    if !include && !remaining.is_empty() {
        failures.push(format!("{id}: unexpected executions {remaining:?}"));
    }
    for name in case.get("absent").and_then(strings).unwrap_or_default() {
        if facts
            .executions
            .iter()
            .any(|execution| execution.program.normalized == name)
        {
            failures.push(format!("{id}: {name:?} must not be an execution"));
        }
    }

    let actual_gaps: Vec<&Gap> = match &facts.completeness {
        Completeness::Complete => Vec::new(),
        Completeness::Partial(gaps) => gaps.iter().collect(),
    };
    let mut unmatched: Vec<&Gap> = actual_gaps.clone();
    for gap in case["gaps"].as_array().expect("gaps") {
        let kind = gap["kind"].as_str().expect("gap kind");
        let contains = gap["contains"].as_str().expect("gap contains");
        let position = unmatched.iter().position(|found| {
            format!("{:?}", found.kind) == kind
                && found.span.is_some_and(|span| {
                    found
                        .at_text
                        .get(span.start..span.end)
                        .is_some_and(|located| located.contains(contains))
                })
        });
        match position {
            Some(at) => {
                unmatched.remove(at);
            }
            None => failures.push(format!(
                "{id}: no {kind} gap at the expected location; actual gap kinds {:?}",
                actual_gaps.iter().map(|gap| gap.kind).collect::<Vec<_>>()
            )),
        }
    }
    if !unmatched.is_empty() {
        failures.push(format!(
            "{id}: unexpected gaps {:?}",
            unmatched.iter().map(|gap| gap.kind).collect::<Vec<_>>()
        ));
    }
    failures
}

fn run_truth_table(fixture: &Value) -> (usize, Vec<String>) {
    let inputs = probe_inputs();
    let cases = fixture["cases"].as_array().expect("cases array");
    let mut failures = Vec::new();
    for case in cases {
        let dialect = dialect_of(case["dialect"].as_str().expect("dialect"));
        let facts = analyze(dialect, &case_input(case, &inputs));
        failures.extend(truth_failures(case, &facts));
    }
    (cases.len(), failures)
}

#[test]
fn truth_table_holds() {
    let fixture = load_fixture();
    let (cases, failures) = run_truth_table(&fixture);
    let failed_cases: BTreeSet<&str> = failures
        .iter()
        .filter_map(|failure| failure.split(':').next())
        .collect();
    println!("cases={cases} passed={}", cases - failed_cases.len());
    assert!(
        failures.is_empty(),
        "{} truth failures:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn an_altered_expectation_fails_and_names_its_case() {
    let mut fixture = load_fixture();
    let cases = fixture["cases"].as_array_mut().expect("cases array");
    let case = cases
        .iter_mut()
        .find(|case| case["id"] == "marker-15")
        .expect("marker-15 case");
    case["executions"][1]["context"] = serde_json::json!(["TopLevel"]);
    let (_, failures) = run_truth_table(&fixture);
    assert!(
        failures
            .iter()
            .any(|failure| failure.starts_with("marker-15:")),
        "{failures:?}"
    );
}

#[test]
fn a_decoded_printf_script_is_scoped_to_the_decoded_text() {
    let facts = analyze(Dialect::PosixShell, "printf 'mwmarkercmd --go\\n' | sh");
    let marker = facts
        .executions
        .iter()
        .find(|execution| execution.program.normalized == "mwmarkercmd")
        .expect("the decoded script runs the marker");
    assert_eq!(&*marker.scope_text, "mwmarkercmd --go");
    assert_eq!(marker.root_span, None);
    assert_eq!(
        marker.context,
        [
            ExecContext::TopLevel,
            ExecContext::PipelineStage,
            ExecContext::StdinScript
        ]
    );
    // Executions found in the root text keep their root span.
    let printf = &facts.executions[0];
    assert_eq!(printf.program.normalized, "printf");
    assert!(printf.root_span.is_some());
}

#[test]
fn output_is_sorted_by_position_in_the_root_text() {
    let facts = analyze(
        Dialect::PosixShell,
        "echo $(mwmarkercmd) && bash -c 'mwmarkertwo' && mwfinal",
    );
    let order: Vec<&str> = facts
        .executions
        .iter()
        .map(|execution| execution.program.normalized.as_str())
        .collect();
    assert_eq!(
        order,
        ["echo", "mwmarkercmd", "bash", "mwmarkertwo", "mwfinal"]
    );
}
