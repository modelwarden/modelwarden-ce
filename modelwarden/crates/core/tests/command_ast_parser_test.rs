use mw_core::command_ast::{
    AstError, CommandAst, ExpansionKind, GroupKind, ListOperator, MAX_AST_INPUT_BYTES,
    MAX_AST_RECURSION_DEPTH, MAX_AST_TOKENS, PipeOperator, RedirectionKind, ShellWord, Span,
    parse_command,
};

fn word(ast: &CommandAst, pipeline: usize, command: usize) -> &ShellWord {
    ast.pipelines[pipeline].commands[command]
        .program
        .as_ref()
        .expect("fixture command has a program")
}

fn assert_span(source: &str, span: Span, expected: &str) {
    assert_eq!(&source[span.start..span.end], expected);
}

fn assert_all_spans(source: &str, ast: &CommandAst) {
    assert_eq!(&source[ast.span.start..ast.span.end], ast.raw);
    for pipeline in &ast.pipelines {
        let _ = &source[pipeline.span.start..pipeline.span.end];
        for command in &pipeline.commands {
            assert_eq!(&source[command.span.start..command.span.end], command.raw);
            if let Some(program) = &command.program {
                assert_eq!(&source[program.span.start..program.span.end], program.raw);
                for expansion in &program.expansions {
                    let _ = &source[expansion.span.start..expansion.span.end];
                    assert_all_spans(source, &expansion.ast);
                }
            }
            for argument in &command.args {
                assert_eq!(
                    &source[argument.span.start..argument.span.end],
                    argument.raw
                );
                for expansion in &argument.expansions {
                    let _ = &source[expansion.span.start..expansion.span.end];
                    assert_all_spans(source, &expansion.ast);
                }
            }
            for assignment in &command.env_assignments {
                let _ = &source[assignment.span.start..assignment.span.end];
                assert_eq!(
                    &source[assignment.value.span.start..assignment.value.span.end],
                    assignment.value.raw
                );
                for expansion in &assignment.value.expansions {
                    assert_all_spans(source, &expansion.ast);
                }
            }
            for redirection in &command.redirections {
                let _ = &source[redirection.span.start..redirection.span.end];
                assert_eq!(
                    &source[redirection.target.span.start..redirection.target.span.end],
                    redirection.target.raw
                );
                if let Some(heredoc) = &redirection.heredoc {
                    let _ = &source[heredoc.span.start..heredoc.span.end];
                    for embedded in &heredoc.embedded_subshells {
                        assert_all_spans(source, embedded);
                    }
                }
            }
            if let Some(group) = &command.group {
                assert_all_spans(source, &group.ast);
            }
            for script in &command.embedded_scripts {
                assert_all_spans(source, script);
            }
        }
    }
}

#[test]
fn list_and_pipeline_precedence_and_groups_are_preserved() {
    let source = "echo \"a|b\" |& grep a && (cd /tmp; printf '%s' x) || { echo done; } &";
    let ast = parse_command(source).unwrap();

    assert_eq!(ast.pipelines.len(), 3);
    assert_eq!(ast.operators, vec![ListOperator::And, ListOperator::Or]);
    assert_eq!(ast.trailing_operator, Some(ListOperator::Background));
    assert_eq!(ast.pipelines[0].commands.len(), 2);
    assert_eq!(
        ast.pipelines[0].operators,
        vec![PipeOperator::StdoutAndStderr]
    );
    assert_eq!(ast.pipelines[0].commands[0].args[0].value, "a|b");

    let subshell = ast.pipelines[1].commands[0].group.as_ref().unwrap();
    assert_eq!(subshell.kind, GroupKind::Subshell);
    assert_eq!(subshell.ast.pipelines.len(), 2);
    assert_eq!(subshell.ast.operators, vec![ListOperator::Sequence]);

    let brace = ast.pipelines[2].commands[0].group.as_ref().unwrap();
    assert_eq!(brace.kind, GroupKind::Brace);
    assert_eq!(brace.ast.trailing_operator, Some(ListOperator::Sequence));
    assert_all_spans(source, &ast);

    let multiline = parse_command("printf x | # continued pipeline\n sort").unwrap();
    assert_eq!(multiline.pipelines[0].commands.len(), 2);
    assert_eq!(multiline.pipelines[0].operators, vec![PipeOperator::Stdout]);

    assert!(matches!(
        parse_command("{ echo missing-terminator }"),
        Err(AstError::UnsupportedSyntax { .. })
    ));
    assert!(parse_command("{ echo newline-terminated\n}").is_ok());
}

#[test]
fn comments_quotes_hash_data_and_escaped_newlines_keep_shell_meaning() {
    let source = "printf '# %s | &&' \"x;y\" foo#bar \\\ncontinued # ignored | false\n echo done";
    let ast = parse_command(source).unwrap();

    assert_eq!(ast.pipelines.len(), 2);
    assert_eq!(ast.operators, vec![ListOperator::Sequence]);
    let first = &ast.pipelines[0].commands[0];
    assert_eq!(first.args[0].value, "# %s | &&");
    assert_eq!(first.args[1].value, "x;y");
    assert_eq!(first.args[2].value, "foo#bar");
    assert_eq!(first.args[3].value, "continued");
    assert_eq!(word(&ast, 1, 0).value, "echo");
    assert_all_spans(source, &ast);
}

#[test]
fn double_quotes_preserve_non_special_backslashes_and_literal_process_syntax() {
    let source = r#"printf "%s" "a\q \$HOME \"quote\" \\ <(not-a-command) >(also-data)""#;
    let ast = parse_command(source).unwrap();
    let value = &ast.pipelines[0].commands[0].args[1];

    assert_eq!(
        value.value,
        "a\\q $HOME \"quote\" \\ <(not-a-command) >(also-data)"
    );
    assert!(value.literal);
    assert!(value.expansions.is_empty());
    assert_all_spans(source, &ast);
}

#[test]
fn substitutions_are_nested_with_absolute_unicode_spans() {
    let source = "écho pre$(printf 'ü')post `echo old` <(sort α) >(cat)";
    let ast = parse_command(source).unwrap();
    let command = &ast.pipelines[0].commands[0];

    assert_eq!(
        command.args[0].expansions[0].kind,
        ExpansionKind::CommandSubstitution
    );
    assert_eq!(command.args[1].expansions[0].kind, ExpansionKind::Backtick);
    assert_eq!(
        command.args[2].expansions[0].kind,
        ExpansionKind::ProcessInput
    );
    assert_eq!(
        command.args[3].expansions[0].kind,
        ExpansionKind::ProcessOutput
    );
    let substitution = &command.args[0].expansions[0];
    assert_span(source, substitution.span, "$(printf 'ü')");
    assert_eq!(word(&substitution.ast, 0, 0).value, "printf");
    assert_span(source, substitution.ast.span, "printf 'ü'");
    assert_all_spans(source, &ast);

    for source in ["$()", "$( )", "echo $(printf $( ))"] {
        let ast = parse_command(source).unwrap();
        assert_all_spans(source, &ast);
    }
}

#[test]
fn command_substitutions_use_shell_comments_and_heredoc_boundaries() {
    let comment_source = "echo \"$(printf x # ) is comment\n)\"";
    let comment_ast = parse_command(comment_source).unwrap();
    let comment_expansion = &comment_ast.pipelines[0].commands[0].args[0].expansions[0];
    assert_eq!(word(&comment_expansion.ast, 0, 0).value, "printf");
    assert_eq!(
        comment_expansion.ast.pipelines[0].commands[0].args[0].value,
        "x"
    );
    assert_all_spans(comment_source, &comment_ast);

    let heredoc_source = "echo \"$(cat <<EOF\n) stays in body\nEOF\n)\"";
    let heredoc_ast = parse_command(heredoc_source).unwrap();
    let expansion = &heredoc_ast.pipelines[0].commands[0].args[0].expansions[0];
    let heredoc = expansion.ast.pipelines[0].commands[0].redirections[0]
        .heredoc
        .as_ref()
        .unwrap();
    assert_eq!(heredoc.body, ") stays in body\n");
    assert_all_spans(heredoc_source, &heredoc_ast);
}

#[test]
fn environment_prefixes_and_all_redirection_kinds_are_structural() {
    let source = "A=1 B=$(echo x) cmd 3<input 4>output 5>>append 6<>rw 7>|clobber 8<&0 9>&1 &>both &>>botha <<<here";
    let ast = parse_command(source).unwrap();
    let command = &ast.pipelines[0].commands[0];

    assert_eq!(command.env_assignments.len(), 2);
    assert_eq!(command.env_assignments[0].name, "A");
    assert_eq!(command.env_assignments[0].value.value, "1");
    assert_eq!(command.env_assignments[1].name, "B");
    assert_eq!(command.env_assignments[1].value.expansions.len(), 1);
    assert_eq!(command.program.as_ref().unwrap().value, "cmd");
    assert_eq!(
        command
            .redirections
            .iter()
            .map(|redirection| (redirection.fd, redirection.kind))
            .collect::<Vec<_>>(),
        vec![
            (Some(3), RedirectionKind::Input),
            (Some(4), RedirectionKind::Output),
            (Some(5), RedirectionKind::Append),
            (Some(6), RedirectionKind::ReadWrite),
            (Some(7), RedirectionKind::Clobber),
            (Some(8), RedirectionKind::DuplicateInput),
            (Some(9), RedirectionKind::DuplicateOutput),
            (None, RedirectionKind::CombinedOutput),
            (None, RedirectionKind::CombinedAppend),
            (None, RedirectionKind::Herestring),
        ]
    );
    assert_all_spans(source, &ast);
}

#[test]
fn ampersand_output_uses_target_sensitive_bash_semantics() {
    let source = "echo >&capture >&1 >&- 2>&named";
    let ast = parse_command(source).unwrap();
    let redirects = &ast.pipelines[0].commands[0].redirections;
    assert_eq!(redirects[0].kind, RedirectionKind::CombinedOutput);
    assert_eq!(redirects[0].target.value, "capture");
    assert_eq!(redirects[1].kind, RedirectionKind::DuplicateOutput);
    assert_eq!(redirects[1].target.value, "1");
    assert_eq!(redirects[2].kind, RedirectionKind::DuplicateOutput);
    assert_eq!(redirects[2].target.value, "-");
    assert_eq!(redirects[3].fd, Some(2));
    assert_eq!(redirects[3].kind, RedirectionKind::DuplicateOutput);
    assert_all_spans(source, &ast);

    for source in ["echo >&$DEST", "echo >&\"$DEST\"", "echo >&target*"] {
        assert!(matches!(
            parse_command(source),
            Err(AstError::UnsupportedSyntax { .. })
        ));
    }
}

#[test]
fn only_a_plain_unquoted_name_prefix_is_an_environment_assignment() {
    let ast = parse_command("A=1 B='two words' command").unwrap();
    let command = &ast.pipelines[0].commands[0];
    assert_eq!(command.env_assignments.len(), 2);
    assert_eq!(command.env_assignments[1].value.value, "two words");

    for source in ["'A=1' command", r"A\=1 command", "\"A=1\" command"] {
        let ast = parse_command(source).unwrap();
        let command = &ast.pipelines[0].commands[0];
        assert!(command.env_assignments.is_empty(), "{source:?}");
        assert_eq!(command.program.as_ref().unwrap().value, "A=1");
    }
}

#[test]
fn quoted_reserved_words_and_attached_closing_braces_are_word_data() {
    for source in ["'if'", r"i\f", "echo foo}"] {
        let ast = parse_command(source).unwrap();
        assert_all_spans(source, &ast);
    }
    assert_eq!(word(&parse_command("'if'").unwrap(), 0, 0).value, "if");
    assert_eq!(
        parse_command("echo foo}").unwrap().pipelines[0].commands[0].args[0].value,
        "foo}"
    );
    let escaped_parameter = parse_command(r"echo \${VAR}").unwrap();
    assert_eq!(
        escaped_parameter.pipelines[0].commands[0].args[0].value,
        "${VAR}"
    );
    assert!(escaped_parameter.pipelines[0].commands[0].args[0].literal);
    let parameters = parse_command("echo ${VAR} \"${OTHER}\" pre${THIRD}post").unwrap();
    let arguments = &parameters.pipelines[0].commands[0].args;
    assert_eq!(
        arguments
            .iter()
            .map(|word| word.value.as_str())
            .collect::<Vec<_>>(),
        ["${VAR}", "${OTHER}", "pre${THIRD}post"]
    );
    assert!(arguments.iter().all(|word| !word.literal));
    assert_all_spans("echo ${VAR} \"${OTHER}\" pre${THIRD}post", &parameters);

    for source in [
        "echo ${VAR:-default}",
        "echo ${!VAR}",
        "echo ${VAR[0]}",
        "echo ${VAR",
        "echo foo{a,b}",
    ] {
        assert!(matches!(
            parse_command(source),
            Err(AstError::UnsupportedSyntax { .. })
        ));
    }
}

#[test]
fn multiple_heredocs_preserve_quoting_bodies_expansions_and_trailing_pipeline() {
    let source = "cat <<'LIT' <<-DYN | bash\nliteral $(ignored)\nLIT\n\t$(echo ü)\n\tDYN\n";
    let ast = parse_command(source).unwrap();
    let pipeline = &ast.pipelines[0];
    let first = &pipeline.commands[0];
    assert_eq!(first.redirections.len(), 2);

    let literal = first.redirections[0].heredoc.as_ref().unwrap();
    assert_eq!(literal.delimiter, "LIT");
    assert!(literal.is_quoted);
    assert_eq!(literal.body, "literal $(ignored)\n");
    assert!(literal.embedded_subshells.is_empty());
    assert_eq!(literal.trailing_pipeline, vec![pipeline.commands[1].span]);

    let dynamic = first.redirections[1].heredoc.as_ref().unwrap();
    assert_eq!(dynamic.delimiter, "DYN");
    assert!(!dynamic.is_quoted);
    assert!(dynamic.strip_tabs);
    assert_eq!(dynamic.body, "\t$(echo ü)\n");
    assert_eq!(dynamic.embedded_subshells.len(), 1);
    assert_eq!(word(&dynamic.embedded_subshells[0], 0, 0).value, "echo");
    assert_all_spans(source, &ast);
}

#[test]
fn escaped_and_parameter_only_heredoc_content_does_not_create_sub_asts() {
    let source = "cat <<EOF\n\\$(echo escaped) ${DYNAMIC}\nEOF\n";
    let ast = parse_command(source).unwrap();
    let heredoc = ast.pipelines[0].commands[0].redirections[0]
        .heredoc
        .as_ref()
        .unwrap();
    assert!(heredoc.embedded_subshells.is_empty());
    assert_eq!(heredoc.body, "\\$(echo escaped) ${DYNAMIC}\n");
}

#[test]
fn heredoc_delimiters_preserve_cr_and_honor_unquoted_line_continuation() {
    assert!(matches!(
        parse_command("cat <<EOF\ntext\nEOF\r\n"),
        Err(AstError::UnterminatedHeredoc { .. })
    ));

    let source = "cat <<EOF\ntext\nEOF\\\n";
    let ast = parse_command(source).unwrap();
    let heredoc = ast.pipelines[0].commands[0].redirections[0]
        .heredoc
        .as_ref()
        .unwrap();
    assert_eq!(heredoc.body, "text\n");
    assert_eq!(heredoc.span.end, source.len());
    assert_all_spans(source, &ast);
}

#[test]
fn literal_shell_c_scripts_are_parsed_without_invented_offsets() {
    let source = "bash -c 'echo one | grep one'";
    let ast = parse_command(source).unwrap();
    let command = &ast.pipelines[0].commands[0];
    assert_eq!(command.embedded_scripts.len(), 1);
    let script = &command.embedded_scripts[0];
    assert_eq!(script.pipelines.len(), 1);
    assert_eq!(script.pipelines[0].commands.len(), 2);
    assert_span(source, script.span, "echo one | grep one");
    assert_all_spans(source, &ast);

    assert!(matches!(
        parse_command("bash -c \"$SCRIPT\""),
        Err(AstError::UnsupportedSyntax { .. })
    ));
    assert!(matches!(
        parse_command("bash -c \"echo\\ one\""),
        Err(AstError::UnsupportedSyntax { .. })
    ));

    for source in [
        "bash -lc 'echo login'",
        "bash -e -c 'echo strict'",
        "sh -xec 'echo combined'",
    ] {
        let ast = parse_command(source).unwrap();
        assert_eq!(ast.pipelines[0].commands[0].embedded_scripts.len(), 1);
    }

    for source in ["bash -- -c 'echo data'", "bash script -c 'echo data'"] {
        let ast = parse_command(source).unwrap();
        assert!(ast.pipelines[0].commands[0].embedded_scripts.is_empty());
    }

    assert!(matches!(
        parse_command("bash -O extglob -c 'echo unsupported option parsing'"),
        Err(AstError::UnsupportedSyntax { .. })
    ));
    assert!(matches!(
        parse_command(r"echo `printf \\%s x`"),
        Err(AstError::UnsupportedSyntax { .. })
    ));
}

#[test]
fn malformed_or_unsupported_syntax_never_becomes_a_safe_simple_command() {
    let cases = [
        "echo 'unterminated",
        "echo |",
        "echo &&",
        "echo &&\n",
        "echo &&\n# trailing comment\n",
        "(echo x",
        "echo x)",
        "if true; then echo x; fi",
        "(( 1 + 2 ))",
        "echo $((1 + 2))",
        "printf $'nul\\x00byte'",
        "cat <<EOF\nmissing terminator\n",
        "999999999999999999999999999999>out echo x",
        "echo before\0after",
    ];
    for source in cases {
        assert!(
            parse_command(source).is_err(),
            "unexpectedly parsed {source:?}"
        );
    }
}

#[test]
fn input_and_token_caps_accept_boundary_and_reject_one_beyond() {
    let exact_input = "x".repeat(MAX_AST_INPUT_BYTES);
    assert!(parse_command(&exact_input).is_ok());
    assert_eq!(
        parse_command(&(exact_input + "x")),
        Err(AstError::InputBytesLimitExceeded)
    );

    let exact_tokens = std::iter::repeat_n("x", MAX_AST_TOKENS)
        .collect::<Vec<_>>()
        .join(" ");
    assert!(parse_command(&exact_tokens).is_ok());
    let beyond_tokens = std::iter::repeat_n("x", MAX_AST_TOKENS + 1)
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(
        parse_command(&beyond_tokens),
        Err(AstError::TokenCountExceeded)
    );
}

#[test]
fn recursion_and_nested_token_budgets_are_global() {
    fn nested(levels: usize) -> String {
        let mut command = "echo leaf".to_string();
        for _ in 0..levels {
            command = format!("echo $({command})");
        }
        command
    }

    assert!(parse_command(&nested(MAX_AST_RECURSION_DEPTH)).is_ok());
    assert_eq!(
        parse_command(&nested(MAX_AST_RECURSION_DEPTH + 1)),
        Err(AstError::RecursionLimitExceeded)
    );

    let nested_many = format!(
        "echo $({})",
        std::iter::repeat_n("x", MAX_AST_TOKENS)
            .collect::<Vec<_>>()
            .join(" ")
    );
    assert_eq!(
        parse_command(&nested_many),
        Err(AstError::TokenCountExceeded)
    );
}

#[test]
fn generated_complex_commands_roundtrip_and_never_panic() {
    for index in 0..128usize {
        let source = format!(
            "V{index}={index} echo 'item #{index}' | sed -e \"s/{index}/{index}/\" && (printf {index} >out{index}); echo done"
        );
        let ast = std::panic::catch_unwind(|| parse_command(&source))
            .expect("parser must not panic")
            .expect("generated supported command must parse");
        assert_all_spans(&source, &ast);
        let encoded = serde_json::to_vec(&ast).unwrap();
        let decoded: CommandAst = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded, ast);
    }

    for index in 0..128usize {
        let source = format!("echo {index} && (((unterminated-{index}");
        let outcome = std::panic::catch_unwind(|| parse_command(&source));
        assert!(outcome.is_ok(), "malformed input panicked at case {index}");
        assert!(outcome.unwrap().is_err());
    }
}
