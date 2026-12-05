use mw_core::allocations::seed::{distributable_seed_pattern, distributable_seed_tool};
use mw_core::allocations::{AllocationError, AllocationKind, MAX_ALLOCATION_PATTERN_BYTES};

fn public(pattern: &str, kind: AllocationKind) -> bool {
    distributable_seed_pattern(pattern, kind).unwrap()
}

#[test]
fn tool_names_use_an_exact_positive_public_vocabulary() {
    for tool in [
        "Bash",
        "bash",
        "shell",
        "exec_command",
        "read_file",
        "write_file",
        "edit",
        "glob",
        "grep_search",
    ] {
        assert!(distributable_seed_tool(tool), "{tool:?}");
    }

    for tool in [
        "",
        " Shell",
        "bash-private",
        "customer_deploy",
        "mcp__company__execute",
        "apply_patch",
        "tool",
    ] {
        assert!(!distributable_seed_tool(tool), "{tool:?}");
    }
}

#[test]
fn common_git_cargo_and_system_patterns_are_distributable() {
    for pattern in [
        "git status",
        "git diff --stat",
        "git log --oneline -n 10",
        "git rev-parse --show-toplevel",
        "/usr/bin/git status",
        "cargo fmt -- --check",
        "cargo clippy --workspace --all-targets",
        "cargo metadata --no-deps",
        "cat Cargo.toml",
        "head -n 100 README.md",
        "find . -type f",
        "rg --files . | wc -l",
        "(git status && cargo check)",
        "{ git status; cargo check; }",
        "cat Cargo.toml >/dev/null",
        "git status 2>&1",
        "python3 --version",
        "env -- git status",
        "rm -rf /",
    ] {
        assert!(public(pattern, AllocationKind::Exact), "{pattern:?}");
    }
}

#[test]
fn positional_templates_allow_only_the_three_complete_placeholders() {
    for pattern in [
        "git show {ident}",
        "git log -n {int}",
        "cargo check -p {ident}",
        "cat {workspace_path}",
        "rg {ident} {workspace_path}",
        "(git show {ident}) | head -n {int}",
    ] {
        assert!(public(pattern, AllocationKind::Template), "{pattern:?}");
    }

    for pattern in [
        "{ident} status",
        "echo prefix-{ident}",
        "echo {unknown}",
        "echo {ident}/suffix",
        "echo '{ident}'",
        "A={ident} echo status",
    ] {
        let result = distributable_seed_pattern(pattern, AllocationKind::Template);
        assert_eq!(result, Err(AllocationError::InvalidTemplate), "{pattern:?}");
    }
    assert!(!public("echo {ident}", AllocationKind::Exact));
    assert!(!public("echo $(printf {ident})", AllocationKind::Template));
}

#[test]
fn arbitrary_operands_paths_domains_and_private_notes_are_not_public() {
    for pattern in [
        "echo customer-secret",
        "git checkout feature/acme-migration",
        "cat /home/alice/private.txt",
        "curl https://internal.example.test/api",
        "git remote add upstream ssh://private.example/repo",
        "printf deployment-note",
        "rg client-name .",
        "cat .env",
        "git config user.email",
        "cargo test -p private-crate",
    ] {
        assert!(!public(pattern, AllocationKind::Exact), "{pattern:?}");
    }
}

#[test]
fn credentials_comments_expansions_and_spelling_tricks_are_rejected() {
    for pattern in [
        "echo api_key=sk-private-canary",
        "echo status # private customer note",
        "echo $PRIVATE_VALUE",
        "echo ${PRIVATE_VALUE}",
        "echo $(cat Cargo.toml)",
        "echo `pwd`",
        "echo *",
        "echo 'private customer status'",
        "echo 'api_key=sk-private-canary'",
        "git 'status' # private customer note",
        "echo café",
        "HOME=/tmp git status",
    ] {
        let result = distributable_seed_pattern(pattern, AllocationKind::Exact);
        assert!(matches!(result, Ok(false)), "{pattern:?}: {result:?}");
    }
}

#[test]
fn literal_quotes_and_escapes_are_validated_by_their_complete_word_value() {
    for pattern in [
        "'git' status",
        "git 'status'",
        "git \"status\"",
        "git st\\atus",
        "cat \"Cargo.toml\"",
        "cat \\/dev/null",
    ] {
        assert!(public(pattern, AllocationKind::Exact), "{pattern:?}");
    }

    for pattern in [
        "git 'customer-private-branch'",
        "cat '/home/alice/private.txt'",
        "echo 'customer credential sk-private-canary'",
        "git st\\atus # customer-private-note",
        "echo \"$PRIVATE_VALUE\"",
    ] {
        assert!(!public(pattern, AllocationKind::Exact), "{pattern:?}");
    }
}

#[test]
fn heredocs_and_private_redirection_targets_never_enter_a_seed() {
    for pattern in [
        "cat <<EOF\nCargo.toml\nEOF\n",
        "cat <<'EOF'\nprivate note\nEOF\n",
        "cat <<< README.md",
        "cat Cargo.toml > private.log",
        "cat < private-input",
        "git status 9>/dev/null",
    ] {
        assert!(!public(pattern, AllocationKind::Exact), "{pattern:?}");
    }

    assert!(public(
        "cat Cargo.toml >/dev/null 2>&1",
        AllocationKind::Exact
    ));
}

#[test]
fn nested_groups_are_fully_examined() {
    assert!(public(
        "(git status && cargo check) | wc -l",
        AllocationKind::Exact
    ));
    assert!(!public(
        "(git status && echo private-customer-note)",
        AllocationKind::Exact
    ));
    assert!(!public(
        "{ git status; cat /home/alice/private; }",
        AllocationKind::Exact
    ));
    assert!(!public(
        "git status | (cat Cargo.toml; echo $PRIVATE)",
        AllocationKind::Exact
    ));
}

#[test]
fn malformed_and_resource_limited_patterns_return_typed_errors() {
    assert_eq!(
        distributable_seed_pattern("", AllocationKind::Exact),
        Err(AllocationError::InvalidPattern)
    );
    assert_eq!(
        distributable_seed_pattern("git status\0", AllocationKind::Exact),
        Err(AllocationError::InvalidPattern)
    );
    assert_eq!(
        distributable_seed_pattern("if true; then git status", AllocationKind::Exact),
        Err(AllocationError::InvalidPattern)
    );
    assert_eq!(
        distributable_seed_pattern("echo {ident", AllocationKind::Template),
        Err(AllocationError::InvalidTemplate)
    );

    let oversized = format!("echo {}", "a".repeat(MAX_ALLOCATION_PATTERN_BYTES));
    assert_eq!(
        distributable_seed_pattern(&oversized, AllocationKind::Exact),
        Err(AllocationError::BoundExceeded)
    );
}

#[test]
fn valid_private_text_is_a_false_result_and_is_never_sanitized() {
    let private = "git checkout customer-private-branch";
    assert_eq!(
        distributable_seed_pattern(private, AllocationKind::Exact),
        Ok(false)
    );
    assert_eq!(
        distributable_seed_pattern("git checkout {ident}", AllocationKind::Template),
        Ok(true)
    );
}
