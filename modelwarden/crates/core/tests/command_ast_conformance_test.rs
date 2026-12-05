use mw_core::command_ast::{AstError, parse_command};

/// The fixture records a separate, non-executing Bash -n run. Rust tests do not
/// spawn a shell. This oracle establishes syntax acceptance only, never safety.
#[test]
fn accepted_ast_agrees_with_independent_shell_syntax_oracle() {
    let cases: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("fixtures/command_ast_bash_syntax.json")).unwrap();
    let mut failures = Vec::new();
    for case in &cases {
        let source = case["command"].as_str().unwrap();
        let parsed = parse_command(source);
        let valid = case["bash_accepts"].as_bool().unwrap();
        let warning = case["bash_warning"].as_bool().unwrap();
        let supported = case["supported"].as_bool().unwrap();
        match parsed {
            Ok(_) if !valid => {
                failures.push(format!("{} accepted invalid syntax {source:?}", case["id"]))
            }
            Err(error) if valid && !warning && supported => failures.push(format!(
                "{} rejected supported syntax {source:?}: {error:?}",
                case["id"]
            )),
            Err(error)
                if valid && !warning && !matches!(error, AstError::UnsupportedSyntax { .. }) =>
            {
                failures.push(format!(
                    "{} unsupported syntax needs a typed unsupported result {source:?}: {error:?}",
                    case["id"]
                ))
            }
            _ => {}
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
