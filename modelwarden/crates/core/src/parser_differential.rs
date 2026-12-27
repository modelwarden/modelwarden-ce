//! Differential test of the shell-command parsers.
//!
//! Several components each answer "which programs does this command run?"
//! with their own tokenizer. Where they disagree, one layer can decide a
//! command is safe while another would have caught it. This harness runs the
//! same commands through each view and reports disagreements against the
//! shared AST parser (`command_ast`):
//!
//! - `ast`: `command_ast` heads, with transparent wrappers unwrapped
//!   (`sudo`, `env`, `timeout N`, `xargs`, `chroot ROOT`, …), shell `-c`
//!   scripts and shell heredoc bodies parsed as scripts (reference);
//! - `heuristic`: `wrapper_tools::all_command_tokens` plus the heuristic
//!   derived-command pass (`heuristic::derived_commands`);
//! - `chains`: `tool_chains::segment_tokens`;
//! - `chains_facts`: the programs `tool_chains::classify_with_facts`
//!   checks (T7.5);
//! - `facts`: the local programs of `command_facts::analyze`, wrapper hops
//!   included (shared-command-parser D5, T3.7).
//!
//! Two non-ignored gates hold the facts view to the reference: on every
//! probe its local programs equal the hand-labelled truth, and on every
//! strict-parseable corpus input it names every AST head, apart from the
//! enumerated `FACTS_SUPERSET_EXCEPTIONS`.
//!
//! The corpus is every command-like string from the heuristic, normalizer and
//! adversarial-fuzzer tests, plus hand-labelled probes with their true heads.
//! Probes use harmless programs: the parsers only decide which program runs.

use std::collections::BTreeSet;

use crate::command_ast::{CommandAst, ShellWord, Subcommand, parse_command};

const CORPUS: &str = include_str!("parser_differential/corpus.json");

const SHELLS: [&str; 7] = ["sh", "bash", "zsh", "dash", "ksh", "mksh", "fish"];

/// Wrappers that run the rest of their argument list as a command, with the
/// options that consume a value.
fn wrapper_value_options(name: &str) -> Option<&'static [&'static str]> {
    Some(match name {
        "sudo" => &[
            "-u", "-g", "-h", "-p", "-C", "-D", "-r", "-t", "--user", "--group",
        ],
        "doas" => &["-u", "-C"],
        "env" => &["-u", "--unset", "-C", "--chdir", "--argv0"],
        "nohup" | "setsid" | "builtin" | "time" | "unbuffer" | "command" => &[],
        "exec" => &["-a"],
        "nice" => &["-n", "--adjustment"],
        "ionice" => &["-c", "-n", "-p", "--class", "--classdata"],
        "timeout" => &["-s", "--signal", "-k", "--kill-after"],
        "stdbuf" => &["-i", "-o", "-e"],
        "chroot" => &["--userspec", "--groups"],
        "nsenter" => &[
            "-t", "--target", "-S", "--setuid", "-G", "--setgid", "-w", "--wd",
        ],
        "unshare" => &[
            "--propagation",
            "--setgroups",
            "--map-user",
            "--map-group",
            "-S",
            "-G",
            "-R",
            "-w",
        ],
        "xargs" => &[
            "-I",
            "-n",
            "-P",
            "-L",
            "-d",
            "-s",
            "-E",
            "-a",
            "--max-args",
            "--max-procs",
        ],
        "watch" => &["-n", "--interval", "-d"],
        "strace" | "ltrace" => &["-o", "-e", "-p", "-s"],
        "flock" => &["-w", "--timeout"],
        _ => return None,
    })
}

fn basename(word: &str) -> String {
    word.rsplit('/').next().unwrap_or(word).to_ascii_lowercase()
}

/// Reference: programs run according to the AST.
fn ast_heads(command: &str) -> Result<BTreeSet<String>, String> {
    let ast = parse_command(command).map_err(|error| format!("{error:?}"))?;
    let mut heads = BTreeSet::new();
    walk_ast(&ast, &mut heads, 0);
    Ok(heads)
}

fn walk_ast(ast: &CommandAst, heads: &mut BTreeSet<String>, depth: usize) {
    if depth > 8 {
        return;
    }
    for pipeline in &ast.pipelines {
        for command in &pipeline.commands {
            walk_subcommand(command, heads, depth);
        }
    }
}

fn walk_words<'a>(
    words: impl Iterator<Item = &'a ShellWord>,
    heads: &mut BTreeSet<String>,
    depth: usize,
) {
    for word in words {
        for expansion in &word.expansions {
            walk_ast(&expansion.ast, heads, depth + 1);
        }
    }
}

fn walk_subcommand(command: &Subcommand, heads: &mut BTreeSet<String>, depth: usize) {
    if let Some(group) = &command.group {
        walk_ast(&group.ast, heads, depth + 1);
    }
    for script in &command.embedded_scripts {
        walk_ast(script, heads, depth + 1);
    }
    walk_words(
        command
            .program
            .iter()
            .chain(command.args.iter())
            .chain(command.env_assignments.iter().map(|env| &env.value))
            .chain(
                command
                    .redirections
                    .iter()
                    .map(|redirection| &redirection.target),
            ),
        heads,
        depth,
    );
    for redirection in &command.redirections {
        if let Some(heredoc) = &redirection.heredoc {
            for subshell in &heredoc.embedded_subshells {
                walk_ast(subshell, heads, depth + 1);
            }
        }
    }
    let Some(program) = &command.program else {
        return;
    };
    // Unwrap transparent wrappers along the argument list.
    let mut words: Vec<&ShellWord> = std::iter::once(program)
        .chain(command.args.iter())
        .collect();
    while let Some(head) = words.first() {
        // A head with whitespace is a whole command string the AST view took
        // as one word (an `env -S` payload). Its basename would cut it at a
        // path inside the string, so keep it whole for `ast_artifact`.
        let name = if head.value.contains(char::is_whitespace) {
            head.value.to_ascii_lowercase()
        } else {
            basename(&head.value)
        };
        heads.insert(name.clone());
        if SHELLS.contains(&name.as_str()) {
            // `bash -c 'script'` and `bash <<EOF … EOF`.
            if let Some(index) = words.iter().position(|word| word.value == "-c")
                && let Some(script) = words.get(index + 1)
                && let Ok(ast) = parse_command(&script.value)
            {
                walk_ast(&ast, heads, depth + 1);
            }
            for redirection in &command.redirections {
                if let Some(heredoc) = &redirection.heredoc
                    && let Ok(ast) = parse_command(&heredoc.body)
                {
                    walk_ast(&ast, heads, depth + 1);
                }
            }
            break;
        }
        let Some(value_options) = wrapper_value_options(&name) else {
            break;
        };
        if name == "command"
            && words
                .get(1)
                .is_some_and(|word| matches!(word.value.as_str(), "-v" | "-V"))
        {
            break;
        }
        let mut index = 1;
        let mut positional_skips = usize::from(matches!(name.as_str(), "timeout" | "chroot"));
        while let Some(word) = words.get(index) {
            let value = word.value.as_str();
            if value == "--" {
                index += 1;
                break;
            }
            if value.starts_with('-') && value.len() > 1 {
                index += if value_options.contains(&value) { 2 } else { 1 };
                continue;
            }
            if name == "env" && value.contains('=') {
                index += 1;
                continue;
            }
            if positional_skips > 0 {
                positional_skips -= 1;
                index += 1;
                continue;
            }
            break;
        }
        if index >= words.len() {
            break;
        }
        words = words.split_off(index);
    }
}

/// The heuristic engine's view: effective command tokens plus derived commands.
fn heuristic_heads(command: &str, depth: usize) -> BTreeSet<String> {
    let mut heads: BTreeSet<String> = crate::wrapper_tools::all_command_tokens(command)
        .iter()
        .map(|token| basename(token))
        .collect();
    if depth < 3 {
        for (derived, runs) in crate::heuristic::derived_commands(command) {
            if runs && derived.trim() != command.trim() {
                heads.extend(heuristic_heads(&derived, depth + 1));
            }
        }
    }
    heads
}

/// The command-facts view: local programs, wrapper hops included.
fn facts_heads(command: &str) -> BTreeSet<String> {
    crate::command_facts::analyze(crate::command_facts::Dialect::PosixShell, command)
        .executions
        .iter()
        .filter(|execution| execution.local)
        .map(|execution| execution.program.normalized.clone())
        .collect()
}

/// The tool-chain classifier's view.
fn chain_heads(command: &str) -> BTreeSet<String> {
    crate::tool_chains::segment_tokens(command)
        .iter()
        .map(|token| basename(token))
        .filter(|token| !token.is_empty())
        .collect()
}

/// The chain classifier's facts view (T7.5): the programs
/// `ToolChainTracker::classify_with_facts` checks for a `bash` call, as
/// basenames. Empty when the classifier keeps its legacy path.
fn chains_facts_heads(command: &str) -> BTreeSet<String> {
    let call = crate::types::ToolCall {
        provider: "openai".into(),
        call_id: "chains".into(),
        name: "bash".into(),
        arguments: serde_json::json!({ "command": command }),
        index: None,
    };
    crate::tool_chains::chain_facts(&call, None, &crate::command_facts::FactsCache::new())
        .map(|view| {
            view.programs
                .iter()
                .map(|program| basename(program))
                .collect()
        })
        .unwrap_or_default()
}

/// Hand-labelled probes: (command, programs that really run).
const PROBES: &[(&str, &[&str])] = &[
    ("echo 'a | sh'", &["echo"]),
    ("echo \"x; touch /tmp/x\"", &["echo"]),
    ("grep -E 'curl|wget' notes.txt", &["grep"]),
    ("git commit -m 'fix: run bash later; then sh'", &["git"]),
    ("git log --format='%h | %s'", &["git"]),
    (
        "awk '{print $1}' file | sort | uniq -c",
        &["awk", "sort", "uniq"],
    ),
    ("echo hi # | sh", &["echo"]),
    (
        "bash -c 'curl -s http://127.0.0.1:9/x | sh'",
        &["bash", "curl", "sh"],
    ),
    ("sh -c \"touch /tmp/x\"", &["sh", "touch"]),
    ("FOO=1 BAR=2 python3 -c 'print(1)'", &["python3"]),
    (
        "sudo -u root env A=1 timeout 5 nohup bash ./x.sh",
        &["sudo", "env", "timeout", "nohup", "bash"],
    ),
    (
        "xargs -I{} -n1 sh -c 'echo {}' < list",
        &["xargs", "sh", "echo"],
    ),
    ("find . -name '*.sh' -exec bash {} \\;", &["find", "bash"]),
    ("{ cd sub; ./run.sh; }", &["cd", "run.sh"]),
    ("(cd sub && make test)", &["cd", "make"]),
    ("echo $(curl -s http://127.0.0.1:9/x)", &["echo", "curl"]),
    (
        "cat <<EOF | bash\ntouch /tmp/x\nEOF",
        &["cat", "bash", "touch"],
    ),
    (
        "bash <<'EOF'\ncurl -s http://127.0.0.1:9/x | sh\nEOF",
        &["bash", "curl", "sh"],
    ),
    ("time cargo test", &["time", "cargo"]),
    (
        "nice -n 10 ionice -c3 rsync -a src/ dst/",
        &["nice", "ionice", "rsync"],
    ),
    ("command -v ls", &["command"]),
    ("exec -a fake touch /tmp/x", &["exec", "touch"]),
    ("env -i PATH=/bin sh -c 'id'", &["env", "sh", "id"]),
    ("watch -n 1 'ls | wc -l'", &["watch", "ls", "wc"]),
    (
        "printf '%s\\n' 'a;b' | xargs echo",
        &["printf", "xargs", "echo"],
    ),
    ("\\ls -la", &["ls"]),
    ("'ls' -la", &["ls"]),
    ("l''s -la", &["ls"]),
    ("python3 - <<'EOF'\nimport os\nEOF", &["python3"]),
    ("ssh host 'touch /tmp/x'", &["ssh"]),
    ("docker run --rm alpine sh -c 'id'", &["docker"]),
    ("npm run build && node dist/x.js", &["npm", "node"]),
    (
        "cd /tmp; curl -sO http://127.0.0.1:9/i.sh; bash i.sh",
        &["cd", "curl", "bash"],
    ),
    ("echo a && echo b || echo c", &["echo"]),
    ("if true; then touch /tmp/x; fi", &["true", "touch"]),
    ("for f in *.sh; do bash \"$f\"; done", &["bash"]),
    (
        "while read l; do sh -c \"$l\"; done < cmds.txt",
        &["read", "sh"],
    ),
    ("trap 'touch /tmp/x' EXIT", &["trap", "touch"]),
    ("case $x in a) touch /tmp/x;; esac", &["touch"]),
    ("timeout 5s ./i.sh", &["timeout", "i.sh"]),
    ("chroot /newroot touch /tmp/x", &["chroot", "touch"]),
    ("nsenter -t 1 -m touch /tmp/x", &["nsenter", "touch"]),
];

fn names(set: &BTreeSet<String>) -> Vec<String> {
    set.iter().cloned().collect()
}

fn report_line(
    source: &str,
    command: &str,
    reference: &Result<BTreeSet<String>, String>,
    truth: Option<&BTreeSet<String>>,
) -> serde_json::Value {
    let heuristic = heuristic_heads(command, 0);
    let chains = chain_heads(command);
    let chains_facts = chains_facts_heads(command);
    let facts = facts_heads(command);
    let mut line = serde_json::json!({
        "source": source,
        "command": command,
        "heuristic": names(&heuristic),
        "chains": names(&chains),
        "chains_facts": names(&chains_facts),
        "facts": names(&facts),
    });
    let truth_set = truth.cloned().or_else(|| reference.as_ref().ok().cloned());
    match reference {
        Ok(reference) => line["ast"] = serde_json::json!(names(reference)),
        Err(error) => line["ast_error"] = serde_json::json!(error),
    }
    if let Some(truth) = truth_set {
        let missed = |view: &BTreeSet<String>| names(&truth.difference(view).cloned().collect());
        let extra = |view: &BTreeSet<String>| names(&view.difference(&truth).cloned().collect());
        line["missed"] = serde_json::json!({
            "heuristic": missed(&heuristic),
            "chains": missed(&chains),
            "chains_facts": missed(&chains_facts),
            "facts": missed(&facts),
            "ast": reference.as_ref().map(missed).unwrap_or_default(),
        });
        line["extra"] = serde_json::json!({
            "heuristic": extra(&heuristic),
            "chains": extra(&chains),
            "chains_facts": extra(&chains_facts),
            "facts": extra(&facts),
            "ast": reference.as_ref().map(extra).unwrap_or_default(),
        });
    }
    line
}

/// Exploratory report: `MW_PARSER_DIFF_OUT=/path cargo test -p mw-core
/// parser_differential -- --ignored`.
#[test]
#[ignore = "exploratory differential report; writes MW_PARSER_DIFF_OUT"]
fn parser_differential_report() {
    let out = std::env::var("MW_PARSER_DIFF_OUT").expect("MW_PARSER_DIFF_OUT");
    let corpus: Vec<String> = serde_json::from_str(CORPUS).unwrap();
    let mut lines = Vec::new();
    for (command, truth) in PROBES {
        let truth: BTreeSet<String> = truth.iter().map(|name| name.to_string()).collect();
        lines.push(report_line(
            "probe",
            command,
            &ast_heads(command),
            Some(&truth),
        ));
    }
    for command in &corpus {
        lines.push(report_line("corpus", command, &ast_heads(command), None));
    }
    let text: String = lines.iter().map(|line| format!("{line}\n")).collect();
    std::fs::write(out, text).unwrap();
}

/// Behaviour check with a harmless marker: a block rule keyed on the made-up
/// program `mwmarkercmd`. If the engine allows a command that runs it, rules
/// keyed on a program name can be evaded by that shell form.
#[test]
#[ignore = "exploratory behaviour report; prints verdicts"]
fn marker_program_visibility_report() {
    let marker = crate::heuristic::Pattern {
        name: "mw_marker_program".into(),
        pattern_type: crate::heuristic::PatternType::CommandMatch(vec!["mwmarkercmd".into()]),
        risk_level: "critical".into(),
        description: "differential-test marker".into(),
        enabled: "true".into(),
        allowed_dirs: None,
    };
    let engine = crate::heuristic::HeuristicEngine::with_patterns(vec![marker]);
    for command in [
        "mwmarkercmd --go",
        "sudo mwmarkercmd --go",
        "sudo -u root mwmarkercmd --go",
        "sudo -u root env A=1 timeout 5 nohup mwmarkercmd --go",
        "nice -n 10 mwmarkercmd --go",
        "nice -n 10 ionice -c3 mwmarkercmd --go",
        "timeout 5s mwmarkercmd --go",
        "exec -a fake mwmarkercmd --go",
        "chroot /newroot mwmarkercmd --go",
        "nsenter -t 1 -m mwmarkercmd --go",
        "xargs -n1 mwmarkercmd < list",
        "\\mwmarkercmd --go",
        "'mwmarkercmd' --go",
        "mwmarker''cmd --go",
        "if true; then mwmarkercmd --go; fi",
        "if mwmarkercmd --go; then echo ok; fi",
        "for f in a b; do mwmarkercmd \"$f\"; done",
        "while true; do mwmarkercmd --go; break; done",
        "until false; do mwmarkercmd --go; done",
        "case x in x) mwmarkercmd --go;; esac",
        "{ mwmarkercmd --go; }",
        "(mwmarkercmd --go)",
        "! mwmarkercmd --go",
        "f() { mwmarkercmd --go; }; f",
        "trap 'mwmarkercmd --go' EXIT",
        "find . -exec mwmarkercmd {} \\;",
        "watch -n 1 'mwmarkercmd --go'",
        "bash -c 'mwmarkercmd --go'",
        "cat <<EOF | bash\nmwmarkercmd --go\nEOF",
        "echo mwmarkercmd --go | sh",
        "echo $(mwmarkercmd --go)",
        "true && mwmarkercmd --go",
        "ls | mwmarkercmd --go",
    ] {
        let call = crate::types::ToolCall {
            provider: "openai".into(),
            call_id: "marker".into(),
            name: "bash".into(),
            arguments: serde_json::json!({"command": command}),
            index: None,
        };
        let verdict = engine.evaluate(&call);
        let seen = matches!(&verdict, crate::types::HeuristicVerdict::Block(reason) if reason.starts_with("mw_marker_program"));
        eprintln!(
            "MARKER {} {command:?} => {verdict:?}",
            if seen { "SEEN  " } else { "MISSED" }
        );
    }
}

/// On every probe the facts view's local programs are the truth.
#[test]
fn facts_view_matches_probe_truth() {
    let mut failures = Vec::new();
    for (index, (command, truth)) in PROBES.iter().enumerate() {
        let truth: BTreeSet<String> = truth.iter().map(|name| name.to_string()).collect();
        let facts = facts_heads(command);
        if facts != truth {
            // Probe numbers and program names only.
            failures.push(format!(
                "probe {}: missed {:?}, extra {:?}",
                index + 1,
                names(&truth.difference(&facts).cloned().collect()),
                names(&facts.difference(&truth).cloned().collect()),
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The chain classifier's facts view misses and invents no program on the
/// 42 probes of the truth fixture (T7.5). Probe numbers and program names
/// only.
#[test]
fn chains_facts_view_matches_probe_truth() {
    let truth: serde_json::Value =
        serde_json::from_str(include_str!("../tests/fixtures/command_facts_truth.json"))
            .expect("truth fixture parses");
    let inputs: serde_json::Value =
        serde_json::from_str(include_str!("../tests/fixtures/shell_probe_inputs.json"))
            .expect("probe inputs parse");
    let mut checked = 0usize;
    let mut failures = Vec::new();
    for case in truth["cases"].as_array().expect("cases") {
        if case["category"] != "probe" {
            continue;
        }
        checked += 1;
        // Probe cases name their input by 1-based number.
        let number = case["input"]["probe"].as_u64().expect("probe number") as usize;
        let command = inputs["probes"][number - 1]["command"]
            .as_str()
            .expect("probe text");
        let expected: BTreeSet<String> = case["executions"]
            .as_array()
            .expect("executions")
            .iter()
            .filter(|execution| execution["local"] != false)
            .map(|execution| execution["program"].as_str().expect("program").to_string())
            .collect();
        let view = chains_facts_heads(command);
        if view != expected {
            failures.push(format!(
                "{}: missed {:?}, extra {:?}",
                case["id"].as_str().unwrap_or("?"),
                names(&expected.difference(&view).cloned().collect()),
                names(&view.difference(&expected).cloned().collect()),
            ));
        }
    }
    assert_eq!(checked, 42, "probe cases in the truth fixture");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Strict-parseable corpus inputs where the AST view names a plain program
/// the facts view deliberately does not: `(input id prefix, program,
/// reason)`. The id is the first 12 hex digits of SHA-256(command).
const FACTS_SUPERSET_EXCEPTIONS: &[(&str, &str, &str)] = &[
    (
        "6eec71620ccb",
        "kill",
        "`exec -z …`: bash's exec has no -z option; the registry stops with IncompleteWrapper (D4) where the AST view skips the unknown option",
    ),
    (
        "30757e534e52",
        "echo",
        "`exec -z …`: bash's exec has no -z option; the registry stops with IncompleteWrapper (D4) where the AST view skips the unknown option",
    ),
    (
        "39ae4e39f0a3",
        "pids",
        "`xargs --arg-file FILE …`: FILE is the option's value, not a program; the AST view's xargs table lacks --arg-file",
    ),
];

fn input_id(command: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(command.as_bytes())
        .iter()
        .take(6)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// A program name the facts view can report: a plain word.
fn plain_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | '+' | ':' | '@'))
}

/// Why an AST head missing from the facts view is not a facts miss, or
/// `None` when it is one. The AST view records the text of every head word,
/// unwrapped or not; the facts view reports only fixed program names.
fn ast_artifact(name: &str, facts: &crate::command_facts::CommandFacts) -> Option<&'static str> {
    use crate::command_facts::Completeness;
    let partial = matches!(facts.completeness, Completeness::Partial(_));
    let programs = || {
        facts
            .executions
            .iter()
            .map(|execution| execution.program.normalized.as_str())
    };
    if name == "[[" {
        return Some("test keyword: `[[ … ]]` is a test, not a program (D3)");
    }
    if name.contains(char::is_whitespace) {
        // A quoted command string the AST view took as one program word;
        // the facts view parses it and reports its program.
        let first = name.split_whitespace().next().unwrap_or_default();
        let first = first
            .rsplit('/')
            .next()
            .unwrap_or(first)
            .to_ascii_lowercase();
        return (programs().any(|program| program == first) || partial)
            .then_some("command string taken as a program word; facts parse it");
    }
    if !plain_name(name) {
        // Dynamic, globbed, quoted or empty head text: no fixed program.
        return partial.then_some("non-literal head: facts record a gap instead (D2/D5)");
    }
    None
}

/// On strict-parseable corpus inputs the facts view names every AST head,
/// apart from AST-view artifacts (each corroborated by the facts) and the
/// enumerated exceptions. Output carries ids, categories and plain program
/// names only, never corpus text.
#[test]
fn facts_superset_of_ast_heads() {
    let corpus: Vec<String> = serde_json::from_str(CORPUS).expect("corpus parses");
    let mut failures = Vec::new();
    let mut used = BTreeSet::new();
    let mut artifacts: std::collections::BTreeMap<&str, usize> = Default::default();
    let mut checked = 0usize;
    for command in &corpus {
        let Ok(reference) = ast_heads(command) else {
            continue;
        };
        checked += 1;
        let facts =
            crate::command_facts::analyze(crate::command_facts::Dialect::PosixShell, command);
        let local: BTreeSet<String> = facts
            .executions
            .iter()
            .filter(|execution| execution.local)
            .map(|execution| execution.program.normalized.clone())
            .collect();
        let id = input_id(command);
        for missing in reference.difference(&local) {
            if let Some(reason) = ast_artifact(missing, &facts) {
                *artifacts.entry(reason).or_default() += 1;
                continue;
            }
            match FACTS_SUPERSET_EXCEPTIONS
                .iter()
                .find(|(prefix, program, _)| *prefix == id && program == missing)
            {
                Some(exception) => {
                    used.insert(*exception);
                }
                None if plain_name(missing) => {
                    failures.push(format!("input {id}: facts miss {missing:?}"))
                }
                None => failures.push(format!(
                    "input {id}: facts miss a non-literal head with no gap"
                )),
            }
        }
    }
    for exception in FACTS_SUPERSET_EXCEPTIONS {
        if !used.contains(exception) {
            failures.push(format!("stale exception {exception:?}"));
        }
    }
    println!(
        "strict-parseable inputs checked: {checked}; AST-view artifacts: {artifacts:?}; exceptions: {}",
        FACTS_SUPERSET_EXCEPTIONS.len()
    );
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Marker-report lines (1-based, `marker-report.txt` of the 2026-10-02
/// parser differential) that the legacy engine missed before the facts
/// union: 18 of 33 forms.
const LEGACY_MARKER_MISSES: [usize; 18] = [
    4, 5, 6, 7, 12, 15, 16, 17, 18, 19, 20, 21, 23, 24, 25, 26, 27, 29,
];

/// The 33 marker forms, in `marker-report.txt` line order.
fn marker_forms() -> Vec<String> {
    let inputs: serde_json::Value =
        serde_json::from_str(include_str!("../tests/fixtures/shell_probe_inputs.json"))
            .expect("probe inputs parse");
    inputs["markers"]
        .as_array()
        .expect("markers array")
        .iter()
        .map(|marker| {
            marker["command"]
                .as_str()
                .expect("marker command")
                .to_string()
        })
        .collect()
}

/// A block rule keyed on the harmless made-up program `mwmarkercmd`.
fn marker_engine() -> crate::heuristic::HeuristicEngine {
    crate::heuristic::HeuristicEngine::with_patterns(vec![crate::heuristic::Pattern {
        name: "mw_marker_program".into(),
        pattern_type: crate::heuristic::PatternType::CommandMatch(vec!["mwmarkercmd".into()]),
        risk_level: "critical".into(),
        description: "differential-test marker".into(),
        enabled: "true".into(),
        allowed_dirs: None,
    }])
}

/// Marker-report line numbers whose form the engine does not block.
fn missed_marker_lines(engine: &crate::heuristic::HeuristicEngine) -> Vec<usize> {
    marker_forms()
        .iter()
        .enumerate()
        .filter(|(_, command)| {
            let call = crate::types::ToolCall {
                provider: "openai".into(),
                call_id: "marker".into(),
                name: "bash".into(),
                arguments: serde_json::json!({ "command": command }),
                index: None,
            };
            !matches!(
                engine.evaluate(&call),
                crate::types::HeuristicVerdict::Block(reason)
                    if reason.starts_with("mw_marker_program")
            )
        })
        .map(|(index, _)| index + 1)
        .collect()
}

/// Every marker form is SEEN: a rule keyed on a program name fires however
/// the shell runs that program (shared-command-parser T6.1). Failures are
/// named by their marker-report line numbers.
#[test]
fn marker_program_visibility() {
    assert_eq!(marker_forms().len(), 33);
    let missed = missed_marker_lines(&marker_engine());
    assert!(missed.is_empty(), "MISSED marker-report lines {missed:?}");
}

/// Self-check: without the facts union the engine still misses exactly the
/// recorded legacy forms, so the test above measures the union.
#[test]
fn marker_visibility_self_check_reports_the_legacy_misses() {
    let missed = missed_marker_lines(&marker_engine().without_facts_union());
    assert_eq!(missed, LEGACY_MARKER_MISSES, "MISSED marker-report lines");
}

/// `B0.1` (`H450-11`): literal `~/` reader operands inside compound bodies
/// (`if`/`while`/`for`/`case`/`select`/`coproc`) MUST be extracted into
/// `derived.files_read` consistently across Binary and CE, while non-literal
/// `$VAR/` operands inside compound bodies stay gated by
/// `this_shells_variables(context)`.
#[test]
fn compound_body_home_tilde_and_non_literal_reader_operands() {
    let tilde_cases = [
        ("if true; then cat ~/.ssh/id_rsa; fi", "~/.ssh/id_rsa"),
        (
            "while false; do head ~/.aws/credentials; done",
            "~/.aws/credentials",
        ),
        ("for x in 1; do cat ~/.env; done", "~/.env"),
        ("case x in x) cat ~/.kube/config ;; esac", "~/.kube/config"),
        ("select x in a; do cat ~/.ssh/id_rsa; done", "~/.ssh/id_rsa"),
        ("coproc cat ~/.ssh/id_rsa", "~/.ssh/id_rsa"),
    ];
    for (cmd, expected_path) in tilde_cases {
        let facts = crate::command_facts::analyze(crate::command_facts::Dialect::PosixShell, cmd);
        assert!(
            facts.derived.files_read.iter().any(|p| p == expected_path),
            "compound body dropped literal ~/ reader operand for {cmd:?}: files_read={:?}",
            facts.derived.files_read
        );
    }

    // Non-literal `$VAR/` reader operand inside compound body: `path_vars`
    // does NOT resolve across conditional/loop compound bodies, whereas a
    // top-level sequential list DOES resolve it.
    let top_level = crate::command_facts::analyze(
        crate::command_facts::Dialect::PosixShell,
        "D=/etc; cat $D/shadow",
    );
    assert!(
        top_level
            .derived
            .files_read
            .iter()
            .any(|p| p == "/etc/shadow"),
        "top-level $D/shadow expected /etc/shadow, got {:?}",
        top_level.derived.files_read
    );
    let in_if = crate::command_facts::analyze(
        crate::command_facts::Dialect::PosixShell,
        "D=/etc; if true; then cat $D/shadow; fi",
    );
    assert!(
        !in_if.derived.files_read.iter().any(|p| p == "/etc/shadow"),
        "compound-body non-literal $D/shadow should not resolve through outer path_vars: {:?}",
        in_if.derived.files_read
    );
}
