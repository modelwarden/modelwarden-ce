//! Tolerant syntax core and compound grammar (shared-command-parser plan
//! T2.1, T3.1). Commands use harmless placeholders only.

mod common;

use mw_core::command_ast::{AstError, CommandAst, ShellWord, Subcommand, parse_command};
use mw_core::command_facts::syntax::{
    Budget, FactsCommand, FactsList, FactsWord, MAX_DEPTH, MAX_INPUT_BYTES, MAX_TOKENS,
    TolerantParse, WORK_BASE, WORK_PER_BYTE, parse_tolerant,
};
use mw_core::command_facts::{CompoundKind, GapKind};
use serde_json::{Value, json};

fn tolerant(source: &str) -> TolerantParse {
    let mut budget = Budget::for_input(source.len());
    parse_tolerant(source, &mut budget)
}

fn span(start: usize, end: usize) -> Value {
    json!([start, end])
}

fn strict_word(word: &ShellWord) -> Value {
    json!({
        "value": word.value,
        "literal": word.literal,
        "span": span(word.span.start, word.span.end),
        "expansions": word.expansions.iter().map(|expansion| json!({
            "kind": format!("{:?}", expansion.kind),
            "span": span(expansion.span.start, expansion.span.end),
            "body": strict_list(&expansion.ast),
        })).collect::<Vec<_>>(),
    })
}

fn strict_command(command: &Subcommand) -> Value {
    json!({
        "assignments": command.env_assignments.iter().map(|assignment| json!({
            "name": assignment.name,
            "value": strict_word(&assignment.value),
        })).collect::<Vec<_>>(),
        "program": command.program.as_ref().map(strict_word),
        "args": command.args.iter().map(strict_word).collect::<Vec<_>>(),
        "redirections": command.redirections.iter().map(|redirection| json!({
            "kind": format!("{:?}", redirection.kind),
            "fd": redirection.fd,
            "target": strict_word(&redirection.target),
            "heredoc": redirection.heredoc.as_ref().map(|heredoc| json!({
                "delimiter": heredoc.delimiter,
                "quoted": heredoc.is_quoted,
                "body": heredoc.body,
                "substitutions": heredoc.embedded_subshells.iter().map(strict_list).collect::<Vec<_>>(),
            })),
        })).collect::<Vec<_>>(),
        "group": command.group.as_ref().map(|group| json!({
            "kind": format!("{:?}", group.kind),
            "body": strict_list(&group.ast),
        })),
    })
}

fn strict_list(ast: &CommandAst) -> Value {
    json!({
        "pipelines": ast.pipelines.iter().map(|pipeline| json!({
            "negated": pipeline.negated,
            "operators": pipeline.operators.iter().map(|op| format!("{op:?}")).collect::<Vec<_>>(),
            "commands": pipeline.commands.iter().map(strict_command).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "operators": ast.operators.iter().map(|op| format!("{op:?}")).collect::<Vec<_>>(),
        "trailing": ast.trailing_operator.map(|op| format!("{op:?}")),
    })
}

fn facts_word(word: &FactsWord) -> Value {
    json!({
        "value": word.value,
        "literal": word.literal,
        "span": span(word.span.start, word.span.end),
        "expansions": word.expansions.iter().map(|expansion| json!({
            "kind": format!("{:?}", expansion.kind),
            "span": span(expansion.span.start, expansion.span.end),
            "body": facts_list(&expansion.body),
        })).collect::<Vec<_>>(),
    })
}

fn facts_command(command: &FactsCommand) -> Value {
    let (assignments, program, args, group) = match command {
        FactsCommand::Simple(simple) => (
            &simple.assignments,
            simple.program.as_ref().map(facts_word),
            simple.args.iter().map(facts_word).collect::<Vec<_>>(),
            None,
        ),
        FactsCommand::Compound(compound) => (
            &compound.assignments,
            None,
            Vec::new(),
            Some(json!({
                "kind": format!("{:?}", compound.shape),
                "body": compound.bodies.first().map(facts_list),
            })),
        ),
    };
    json!({
        "assignments": assignments.iter().map(|assignment| json!({
            "name": assignment.name,
            "value": facts_word(&assignment.value),
        })).collect::<Vec<_>>(),
        "program": program,
        "args": args,
        "redirections": command.redirections().iter().map(|redirection| json!({
            "kind": format!("{:?}", redirection.kind),
            "fd": redirection.fd,
            "target": facts_word(&redirection.target),
            "heredoc": redirection.heredoc.as_ref().map(|heredoc| json!({
                "delimiter": heredoc.delimiter,
                "quoted": heredoc.quoted,
                "body": heredoc.body,
                "substitutions": heredoc.substitutions.iter().map(facts_list).collect::<Vec<_>>(),
            })),
        })).collect::<Vec<_>>(),
        "group": group,
    })
}

fn facts_list(list: &FactsList) -> Value {
    json!({
        "pipelines": list.pipelines.iter().map(|pipeline| json!({
            "negated": pipeline.negated,
            "operators": pipeline.operators.iter().map(|op| format!("{op:?}")).collect::<Vec<_>>(),
            "commands": pipeline.commands.iter().map(facts_command).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "operators": list.operators.iter().map(|op| format!("{op:?}")).collect::<Vec<_>>(),
        "trailing": list.trailing_operator.map(|op| format!("{op:?}")),
    })
}

/// Literal program names of every simple command, in source order,
/// including nested lists.
fn programs(list: &FactsList) -> Vec<String> {
    fn word(word: &FactsWord, out: &mut Vec<String>) {
        for expansion in &word.expansions {
            walk(&expansion.body, out);
        }
    }
    fn walk(list: &FactsList, out: &mut Vec<String>) {
        for pipeline in &list.pipelines {
            for command in &pipeline.commands {
                match command {
                    FactsCommand::Simple(simple) => {
                        if let Some(program) = &simple.program {
                            out.push(program.value.clone());
                            word(program, out);
                        }
                        for arg in &simple.args {
                            word(arg, out);
                        }
                        for assignment in &simple.assignments {
                            word(&assignment.value, out);
                        }
                    }
                    FactsCommand::Compound(compound) => {
                        for body in &compound.bodies {
                            walk(body, out);
                        }
                        for data in &compound.words {
                            word(data, out);
                        }
                    }
                }
                for redirection in command.redirections() {
                    word(&redirection.target, out);
                    if let Some(heredoc) = &redirection.heredoc {
                        for substitution in &heredoc.substitutions {
                            walk(substitution, out);
                        }
                    }
                }
            }
        }
    }
    let mut out = Vec::new();
    walk(list, &mut out);
    out
}

#[test]
fn tolerant_matches_strict_on_accepted_corpus() {
    let entries = common::load(common::FROZEN_SOURCES);
    let mut accepted = 0usize;
    let mut mismatches = Vec::new();
    for entry in &entries {
        let Ok(ast) = parse_command(&entry.command) else {
            continue;
        };
        accepted += 1;
        let parse = tolerant(&entry.command);
        let expected = strict_list(&ast);
        let actual = facts_list(&parse.list);
        if !parse.gaps.is_empty() || parse.budget_exhausted || expected != actual {
            mismatches.push(format!(
                "{} ({}): gaps {:?}, exhausted {}, equal {}",
                &entry.id[..12],
                entry.src,
                parse.gaps,
                parse.budget_exhausted,
                expected == actual
            ));
        }
    }
    println!(
        "strict-accepted inputs: {accepted} of {}; mismatches: {}",
        entries.len(),
        mismatches.len()
    );
    assert!(accepted > 1000, "corpus unexpectedly small: {accepted}");
    assert!(
        mismatches.is_empty(),
        "{}",
        mismatches
            .iter()
            .take(15)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// Spans of `-c` script arguments of shell programs: the strict parser
/// parses them, the tolerant syntax layer leaves them to the walker.
fn shell_c_script_spans(list: &FactsList, out: &mut Vec<(usize, usize)>) {
    for pipeline in &list.pipelines {
        for command in &pipeline.commands {
            match command {
                FactsCommand::Simple(simple) => {
                    let shell = simple.program.as_ref().is_some_and(|program| {
                        let base = program.value.rsplit('/').next().unwrap_or(&program.value);
                        matches!(base, "sh" | "bash" | "zsh" | "dash" | "ksh")
                    });
                    if shell {
                        for (index, arg) in simple.args.iter().enumerate() {
                            if arg.value.starts_with('-') && arg.value.contains('c') {
                                let end = simple
                                    .args
                                    .get(index + 1)
                                    .map_or(simple.span.end, |next| next.span.end);
                                out.push((arg.span.start, end.max(simple.span.end)));
                            }
                        }
                    }
                    for word in simple.program.iter().chain(&simple.args) {
                        for expansion in &word.expansions {
                            shell_c_script_spans(&expansion.body, out);
                        }
                    }
                }
                FactsCommand::Compound(compound) => {
                    for body in &compound.bodies {
                        shell_c_script_spans(body, out);
                    }
                }
            }
        }
    }
}

#[test]
fn strict_rejected_inputs_yield_located_gaps() {
    let entries = common::load(common::FROZEN_SOURCES);
    let mut rejected = 0usize;
    let mut located = 0usize;
    let mut extensions = Vec::new();
    let mut walker_scripts = 0usize;
    let mut failures = Vec::new();
    for entry in &entries {
        let Err(error) = parse_command(&entry.command) else {
            continue;
        };
        rejected += 1;
        let parse = tolerant(&entry.command);
        let len = entry.command.len();
        for pair in parse.gaps.windows(2) {
            assert!(pair[0].span.start <= pair[1].span.start, "gaps sorted");
        }
        for gap in &parse.gaps {
            assert!(
                gap.span.start <= gap.span.end && gap.span.end <= len,
                "gap in bounds"
            );
        }
        let (offset, must_locate) = match &error {
            AstError::UnterminatedQuote { offset }
            | AstError::UnterminatedHeredoc { offset }
            | AstError::UnexpectedEnd { offset } => (*offset, true),
            AstError::UnexpectedToken { span }
            | AstError::UnsupportedSyntax { span }
            | AstError::InvalidFileDescriptor { span } => (span.start, false),
            _ => continue,
        };
        if parse
            .gaps
            .iter()
            .any(|gap| gap.span.start <= offset && offset <= gap.span.end)
        {
            located += 1;
            continue;
        }
        let mut scripts = Vec::new();
        shell_c_script_spans(&parse.list, &mut scripts);
        if scripts
            .iter()
            .any(|(start, end)| *start <= offset && offset <= *end)
        {
            walker_scripts += 1;
            continue;
        }
        if must_locate {
            failures.push(format!(
                "{} {:?}: gaps {:?}",
                &entry.id[..12],
                error,
                parse.gaps
            ));
        } else {
            // Ids and error kinds only: corpus text is not echoed.
            extensions.push(format!("{} {:?}", &entry.id[..12], error));
        }
    }
    println!(
        "strict-rejected: {rejected}; gap at the strict error: {located}; inside -c scripts (walker): {walker_scripts}; accepted extensions without gap: {}",
        extensions.len()
    );
    for extension in extensions.iter().take(40) {
        println!("  extension: {extension}");
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn heredoc_substitutions_follow_the_delimiter_quoting() {
    let unquoted = tolerant("cat <<EOF\nvalue $(mwmarkercmd)\nEOF\n");
    assert!(unquoted.gaps.is_empty(), "{:?}", unquoted.gaps);
    let FactsCommand::Simple(simple) = &unquoted.list.pipelines[0].commands[0] else {
        panic!("simple command");
    };
    let heredoc = simple.redirections[0].heredoc.as_ref().expect("heredoc");
    assert!(!heredoc.quoted);
    assert_eq!(heredoc.substitutions.len(), 1);
    assert_eq!(programs(&heredoc.substitutions[0]), ["mwmarkercmd"]);

    let quoted = tolerant("cat <<'EOF'\nvalue $(mwmarkercmd)\nEOF\n");
    assert!(quoted.gaps.is_empty(), "{:?}", quoted.gaps);
    let FactsCommand::Simple(simple) = &quoted.list.pipelines[0].commands[0] else {
        panic!("simple command");
    };
    let heredoc = simple.redirections[0].heredoc.as_ref().expect("heredoc");
    assert!(heredoc.quoted);
    assert!(heredoc.substitutions.is_empty());
    assert_eq!(heredoc.body, "value $(mwmarkercmd)\n");
    assert_eq!(programs(&quoted.list), ["cat"]);
}

#[test]
fn d2_data_forms_produce_no_gap() {
    for (input, expected_programs) in [
        ("arr=(mwmarkercmd mwmarkertwo)", vec![]),
        // Without operators the strict reading is kept: a `[[` program with
        // data arguments, which the walker treats as a test.
        ("[[ x =~ y ]]", vec!["[["]),
        // With operators it is a test compound whose operands are data.
        ("[[ -f mwa && -d mwb ]]", vec![]),
        ("ls @(a|b)", vec!["ls"]),
        ("echo $((i+1))", vec!["echo"]),
        ("echo ${v//a/b}", vec!["echo"]),
        ("echo $'mw\\tmarker'", vec!["echo"]),
        ("echo {a,b}", vec!["echo"]),
        ("(( i++ ))", vec![]),
    ] {
        let parse = tolerant(input);
        assert!(parse.gaps.is_empty(), "{input:?}: {:?}", parse.gaps);
        assert_eq!(programs(&parse.list), expected_programs, "{input:?}");
    }
    // Substitutions inside data are still parsed.
    for input in [
        "[[ $(mwmarkercmd) == x ]]",
        "echo $(( $(mwmarkercmd) + 1 ))",
        "echo ${v:-$(mwmarkercmd)}",
        "arr=($(mwmarkercmd))",
    ] {
        let parse = tolerant(input);
        assert!(parse.gaps.is_empty(), "{input:?}: {:?}", parse.gaps);
        assert!(
            programs(&parse.list).contains(&"mwmarkercmd".to_string()),
            "{input:?}: {:?}",
            programs(&parse.list)
        );
    }
}

fn gap_kinds(parse: &TolerantParse) -> Vec<GapKind> {
    parse.gaps.iter().map(|gap| gap.kind).collect()
}

#[test]
fn malformed_input_yields_located_malformed_gaps() {
    for (input, needle) in [
        ("echo \"abc", "\"abc"),
        ("cat <<EOF\nline", "<<EOF"),
        ("echo $(mwmarkercmd", "$(mwmarkercmd"),
    ] {
        let parse = tolerant(input);
        let gap = parse
            .gaps
            .iter()
            .find(|gap| gap.kind == GapKind::Malformed)
            .unwrap_or_else(|| panic!("{input:?}: {:?}", parse.gaps));
        let text = &input[gap.span.start..gap.span.end];
        assert!(text.contains(needle), "{input:?}: gap text {text:?}");
    }
}

#[test]
fn nul_is_a_gap_and_parsing_continues() {
    let parse = tolerant("mwmarkercmd\u{0}x; mwmarkertwo");
    assert!(!parse.gaps.is_empty());
    assert_eq!(programs(&parse.list), ["mwmarkertwo"]);
}

fn assert_budget_cut(parse: &TolerantParse, len: usize) {
    assert!(parse.budget_exhausted);
    let gap = parse.gaps.last().expect("budget gap");
    assert_eq!(gap.kind, GapKind::Budget);
    assert_eq!(gap.span.end, len);
    assert_eq!(
        programs(&parse.list).first().map(String::as_str),
        Some("mwmarkercmd"),
        "executions before the cut are kept"
    );
}

#[test]
fn budgets_cut_with_a_gap_and_keep_earlier_commands() {
    let oversized = "mwmarkercmd; ".repeat(MAX_INPUT_BYTES / 13 + 1) + "x";
    assert!(oversized.len() > MAX_INPUT_BYTES);
    let parse = tolerant(&oversized);
    assert_budget_cut(&parse, oversized.len());
    assert!(parse.gaps.last().unwrap().span.start <= MAX_INPUT_BYTES);

    let deep = format!(
        "mwmarkercmd; echo {}x{}",
        "$(echo ".repeat(17),
        ")".repeat(17)
    );
    assert_budget_cut(&tolerant(&deep), deep.len());

    let many = format!("mwmarkercmd; echo {}", "a ".repeat(MAX_TOKENS + 10));
    assert_budget_cut(&tolerant(&many), many.len());
}

#[test]
fn long_but_bounded_input_is_parsed_without_budget_gap() {
    let input = format!("echo {}; (mwmarkertwo)", "a ".repeat(1100));
    let parse = tolerant(&input);
    assert!(!parse.budget_exhausted);
    assert!(parse.gaps.is_empty(), "{:?}", parse.gaps);
    assert_eq!(programs(&parse.list), ["echo", "mwmarkertwo"]);
}

#[test]
fn a_stray_reserved_word_is_a_gap_and_the_next_command_is_parsed() {
    let parse = tolerant("fi; mwmarkercmd");
    assert_eq!(gap_kinds(&parse), [GapKind::UnsupportedSyntax]);
    assert_eq!(parse.gaps[0].span.start, 0);
    assert_eq!(programs(&parse.list), ["mwmarkercmd"]);
}

/// The probe and marker inputs, 1-based.
fn probe_input(kind: &str, number: usize) -> String {
    let inputs: Value = serde_json::from_str(include_str!("fixtures/shell_probe_inputs.json"))
        .expect("probe inputs parse");
    inputs[kind][number - 1]["command"]
        .as_str()
        .expect("probe command")
        .to_string()
}

#[test]
fn compound_probes_and_markers_parse_without_gaps() {
    for (kind, number, expected) in [
        ("probes", 35, vec!["true", "touch"]),
        ("probes", 36, vec!["bash"]),
        ("probes", 37, vec!["read", "sh"]),
        ("probes", 39, vec!["touch"]),
        ("markers", 15, vec!["true", "mwmarkercmd"]),
        ("markers", 16, vec!["mwmarkercmd", "echo"]),
        ("markers", 17, vec!["mwmarkercmd"]),
        ("markers", 18, vec!["true", "mwmarkercmd", "break"]),
        ("markers", 19, vec!["false", "mwmarkercmd"]),
        ("markers", 20, vec!["mwmarkercmd"]),
        ("markers", 24, vec!["mwmarkercmd", "f"]),
    ] {
        let parse = tolerant(&probe_input(kind, number));
        // Ids and gap kinds only: the input text is not echoed.
        assert!(
            parse.gaps.is_empty(),
            "{kind} {number}: {:?}",
            gap_kinds(&parse)
        );
        assert_eq!(programs(&parse.list), expected, "{kind} {number}");
    }
}

/// The compound commands at the top of `source`'s first pipeline.
fn compound_shape(source: &str) -> Option<CompoundKind> {
    match tolerant(source).list.pipelines.first()?.commands.first()? {
        FactsCommand::Compound(compound) => Some(compound.shape),
        FactsCommand::Simple(_) => None,
    }
}

#[test]
fn every_compound_form_parses() {
    for (input, shape, expected) in [
        (
            "if mwa; then mwb; elif mwc; then mwd; else mwe; fi",
            CompoundKind::If,
            vec!["mwa", "mwb", "mwc", "mwd", "mwe"],
        ),
        (
            "if mwa\nthen\n  mwb\nfi",
            CompoundKind::If,
            vec!["mwa", "mwb"],
        ),
        (
            "while mwa; do mwb; done",
            CompoundKind::While,
            vec!["mwa", "mwb"],
        ),
        (
            "until mwa; do mwb; done",
            CompoundKind::Until,
            vec!["mwa", "mwb"],
        ),
        (
            "for x in mw-a \"$(mwa)\"; do mwb \"$x\"; done",
            CompoundKind::For,
            vec!["mwb", "mwa"],
        ),
        ("for x; do mwb; done", CompoundKind::For, vec!["mwb"]),
        ("for x do mwb; done", CompoundKind::For, vec!["mwb"]),
        (
            "for x in a b\ndo\n mwb\ndone",
            CompoundKind::For,
            vec!["mwb"],
        ),
        (
            "for ((i=0; i<3; i++)); do mwb; done",
            CompoundKind::For,
            vec!["mwb"],
        ),
        (
            "select x in a b; do mwb; break; done",
            CompoundKind::Select,
            vec!["mwb", "break"],
        ),
        (
            "case $x in a|b) mwa;; (c) mwb;& d) mwc;;& *) ;; esac",
            CompoundKind::Case,
            vec!["mwa", "mwb", "mwc"],
        ),
        (
            "case x in\n  a) mwa\n  ;;\n  b) mwb\nesac",
            CompoundKind::Case,
            vec!["mwa", "mwb"],
        ),
        ("mwf() { mwa; }", CompoundKind::FunctionDef, vec!["mwa"]),
        ("mwf () ( mwa )", CompoundKind::FunctionDef, vec!["mwa"]),
        (
            "function mwf { mwa; }",
            CompoundKind::FunctionDef,
            vec!["mwa"],
        ),
        (
            "function mwf() { mwa; }",
            CompoundKind::FunctionDef,
            vec!["mwa"],
        ),
        (
            "mwf() if mwa; then mwb; fi",
            CompoundKind::FunctionDef,
            vec!["mwa", "mwb"],
        ),
        ("coproc mwa --go", CompoundKind::Coproc, vec!["mwa"]),
        ("coproc mwname { mwa; }", CompoundKind::Coproc, vec!["mwa"]),
        (
            "time ( mwa; mwb )",
            CompoundKind::Subshell,
            vec!["mwa", "mwb"],
        ),
        ("time { mwa; }", CompoundKind::Brace, vec!["mwa"]),
        (
            "while read l; do mwa \"$l\"; done < /tmp/mw-in.txt",
            CompoundKind::While,
            vec!["read", "mwa"],
        ),
        (
            "if true; then if mwa; then mwb; fi; fi",
            CompoundKind::If,
            vec!["true", "mwa", "mwb"],
        ),
    ] {
        let parse = tolerant(input);
        assert!(parse.gaps.is_empty(), "{input:?}: {:?}", parse.gaps);
        assert_eq!(compound_shape(input), Some(shape), "{input:?}");
        assert_eq!(programs(&parse.list), expected, "{input:?}");
    }
    // A compound is one pipeline stage and one list item.
    let parse = tolerant("if mwa; then mwb; fi | mwc && while mwd; do mwe; done; mwf");
    assert!(parse.gaps.is_empty(), "{:?}", parse.gaps);
    assert_eq!(parse.list.pipelines.len(), 3);
    assert_eq!(parse.list.pipelines[0].commands.len(), 2);
    assert_eq!(
        programs(&parse.list),
        ["mwa", "mwb", "mwc", "mwd", "mwe", "mwf"]
    );
    // Reserved words are recognised only where a command starts, unquoted.
    for input in ["echo if then fi", "echo done; mwa", "'if' mwa", "mwa do"] {
        assert!(compound_shape(input).is_none(), "{input:?}");
    }
}

#[test]
fn unterminated_compounds_are_malformed_gaps_over_the_compound() {
    for input in [
        "if true; then mwmarkercmd",
        "if true; mwmarkercmd",
        "while true; do mwmarkercmd",
        "for x in a; do mwmarkercmd",
        "case x in a) mwmarkercmd;;",
        "mwf() { mwmarkercmd;",
    ] {
        let parse = tolerant(input);
        assert_eq!(gap_kinds(&parse), [GapKind::Malformed], "{input:?}");
        assert_eq!(parse.gaps[0].span.start, 0, "{input:?}");
        assert_eq!(parse.gaps[0].span.end, input.len(), "{input:?}");
        assert!(programs(&parse.list).is_empty(), "{input:?}");
    }
    let parse = tolerant("mwa; [[ -f x && -d y");
    assert_eq!(gap_kinds(&parse), [GapKind::Malformed]);
    assert_eq!(programs(&parse.list), ["mwa"]);
}

#[test]
fn an_unknown_case_terminator_is_a_located_gap() {
    let input = "case x in a) mwa;| b) mwb;; esac";
    let parse = tolerant(input);
    assert!(!parse.gaps.is_empty());
    assert!(
        parse
            .gaps
            .iter()
            .any(|gap| input[gap.span.start..gap.span.end].contains('|')),
        "{:?}",
        parse.gaps
    );
}

#[test]
fn compound_nesting_past_the_depth_limit_exhausts_the_budget() {
    let input = format!(
        "{}mwmarkercmd{}",
        "if true; then ".repeat(MAX_DEPTH + 1),
        "; fi".repeat(MAX_DEPTH + 1)
    );
    let parse = tolerant(&input);
    assert!(parse.budget_exhausted);
    assert_eq!(gap_kinds(&parse).last(), Some(&GapKind::Budget));
}

#[test]
fn a_thousand_heredocs_stay_within_the_work_bound() {
    let input = "cat <<E\nmw\nE\n".repeat(1000);
    let mut budget = Budget::for_input(input.len());
    let parse = parse_tolerant(&input, &mut budget);
    assert!(!parse.budget_exhausted);
    assert!(parse.gaps.is_empty());
    assert_eq!(parse.list.pipelines.len(), 1000);
    assert!(budget.work_units() <= WORK_BASE + WORK_PER_BYTE * input.len() as u64);
}

/// r9 (Reviewer, 2026-11-11; review round b G3): a word that brace-expands in
/// bash is never literal, whatever is quoted or escaped inside the group;
/// one that does not expand stays literal (measured in bash 5.3.9).
#[test]
fn a_word_that_brace_expands_is_never_literal() {
    fn first_arg(source: &str) -> FactsWord {
        let parse = tolerant(source);
        match &parse.list.pipelines[0].commands[0] {
            FactsCommand::Simple(simple) => simple.args[0].clone(),
            other => panic!("{source}: {other:?}"),
        }
    }
    for word in [
        "a{'}',b}",
        "a{\"}\",b}",
        "a{\\},b}",
        "a{{x},y}",
        "a{{x}..y}",
        "a{'x',b}",
        "{'}',S}=/fixture/b",
        "X{\\},S}",
        "a{b,c}",
        "a{1..3}",
        "a{'}'..'}'}",
        "{-v,S}",
    ] {
        let parsed = first_arg(&format!("echo {word}"));
        assert!(!parsed.literal, "{word}: {parsed:?}");
    }
    for word in [
        "a{b}", "{}", "a{'x'}", "a{b}c", "{x}", "a\\{b,c}", "'a{b,c}'",
    ] {
        let parsed = first_arg(&format!("echo {word}"));
        assert!(parsed.literal, "{word}: {parsed:?}");
    }
    // Over-broad on purpose, kept from the old check: an escaped comma before
    // the first `}` (bash does not expand `a{\,b}`).
    assert!(!first_arg("echo a{\\,b}").literal);
    // The group ends with its word: a later word's `,` and `}` don't count
    // (bash prints `a{x y} b,c}`).
    assert!(first_arg("echo a{'x y}' b,c}").literal);
}

/// review #15050: bash 5.3's `${ list; }` and `${| list; }` run `list` in
/// this shell; its commands are parsed, so each is an execution.
#[test]
fn a_function_substitution_body_is_parsed() {
    for source in [
        ": ${ touch /var/tmp/mwfp; }",
        ": ${| touch /var/tmp/mwfp; }",
        "V=${ touch /var/tmp/mwfp; }",
        ": \"${ touch /var/tmp/mwfp; }\"",
        ": ${\ttouch /var/tmp/mwfp; }",
    ] {
        let parse = tolerant(source);
        assert!(parse.gaps.is_empty(), "{source}: {:?}", parse.gaps);
        assert!(
            programs(&parse.list)
                .iter()
                .any(|program| program == "touch"),
            "{source}: {:?}",
            programs(&parse.list)
        );
    }
}

#[test]
fn arbitrary_bytes_never_panic() {
    // Deterministic pseudo-random inputs over shell metacharacters.
    let alphabet: Vec<char> = "ab $()`'\"\\{}[];&|<>#\n\t=*?!~-c".chars().collect();
    let mut state = 0x2545_f491_u64;
    for length in [1usize, 2, 5, 17, 64, 300] {
        for _ in 0..400 {
            let input: String = (0..length)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    alphabet[(state % alphabet.len() as u64) as usize]
                })
                .collect();
            let parse = tolerant(&input);
            for gap in &parse.gaps {
                assert!(gap.span.start <= gap.span.end && gap.span.end <= input.len());
            }
        }
    }
}

#[test]
fn f1b_h450_01_double_subshell_vs_bash_arithmetic() {
    use mw_core::command_facts::{Dialect, analyze};

    // Double-subshell command execution MUST NEVER be dropped silently as arithmetic.
    for (cmd, expected_prog, expected_file) in [
        ("((cat /etc/shadow))", "cat", Some("/etc/shadow")),
        ("( (cat /etc/shadow) )", "cat", Some("/etc/shadow")),
        ("((echo a); (cat /etc/shadow))", "cat", Some("/etc/shadow")),
        ("sh -c '((id))'", "id", None),
        ("dash -c '((id))'", "id", None),
    ] {
        let facts = analyze(Dialect::PosixShell, cmd);
        assert!(
            facts
                .executions
                .iter()
                .any(|e| e.program.normalized == expected_prog),
            "H450-01 expected execution {expected_prog:?} for {cmd:?}, got {facts:#?}"
        );
        if let Some(file) = expected_file {
            assert!(
                facts.derived.files_read.iter().any(|f| f == file),
                "H450-01 expected files_read {file:?} for {cmd:?}, got {:?}",
                facts.derived.files_read
            );
        }
    }

    // Genuine Bash/Zsh arithmetic stays clean with 0 executions and Complete analysis.
    for arith in [
        "((i++))",
        "((a + b > 0))",
        "(( X[1] == 1 ))",
        "(( (1 + 2) * 3 == 9 ))",
    ] {
        let facts = analyze(Dialect::PosixShell, arith);
        assert!(
            facts.executions.is_empty()
                && facts.completeness == mw_core::command_facts::Completeness::Complete,
            "H450-01 genuine arithmetic {arith:?} must remain clean, got {facts:#?}"
        );
    }
}

#[test]
fn f1b_h450_02_single_quotes_inside_double_quoted_braced_expansion_do_not_mask_subst() {
    use mw_core::command_facts::{Dialect, analyze};

    for cmd in [
        r#"echo "${x:-'$(id)'}""#,
        r#"echo "${x:-$'$(id)'}""#,
        r#"echo "${x:-"'$(id)'"}""#,
        r#"echo "${x:-'`id`'}""#,
    ] {
        let facts = analyze(Dialect::PosixShell, cmd);
        assert!(
            facts
                .executions
                .iter()
                .any(|e| e.program.normalized == "id"),
            "H450-02 expected inner `id` substitution for {cmd:?}, got {facts:#?}"
        );
    }
}
