//! R7: chmod names in a quoted Python text-edit body are data when the
//! interpreter cannot run a process or change a file mode. All commands below
//! are inert strings; the port marker outside each body exercises the raw
//! whole-command chmod fallback.
//!
//! Backticked spellings reproduce the live notes' legacy command-extraction
//! trigger. At base 5eb28011 all four positive cases are chmod blocks; the
//! negative cases are chmod blocks except the two explicitly reviewed cases.
use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

fn verdict(command: &str) -> HeuristicVerdict {
    HeuristicEngine::new().evaluate(&ToolCall {
        provider: "anthropic".into(),
        call_id: "chmod-python-body".into(),
        name: "Bash".into(),
        arguments: json!({ "command": command }),
        index: None,
    })
}

#[derive(Clone, Copy, Debug)]
enum Expect {
    /// No chmod block; other heuristics may still require review.
    Cleared,
    /// A chmod block.
    Blocked,
    /// Anything but Allow (reviewed by another rule).
    Reviewed,
}

fn check(command: &str, expect: Expect) {
    let verdict = verdict(command);
    let chmod_block =
        matches!(&verdict, HeuristicVerdict::Block(rule) if rule.starts_with("chmod"));
    let ok = match expect {
        Expect::Cleared => !chmod_block,
        Expect::Blocked => chmod_block,
        Expect::Reviewed => !matches!(verdict, HeuristicVerdict::Allow),
    };
    assert!(ok, "{expect:?} {command}: {verdict:?}");
}

#[test]
fn quoted_log_edit_with_chmod_literals_is_data() {
    check(
        r#"F=/var/tmp/mwdir/log.md
printf '3758\n'
python3 -I - "$F" <<'EOF'
import sys
from pathlib import Path
p = Path(sys.argv[1])
text = p.read_text()
text = text.replace("old note", "new note")
p.write_text(text + "\nReviewed `chmod u+s` and `4755` as quoted text.\n")
EOF
tail -n 2 "$F""#,
        Expect::Cleared,
    );
}

#[test]
fn quoted_rust_source_edit_with_helper_is_data() {
    check(
        r#"printf '3758\n'
python3 -I - crates/core/src/heuristic.rs <<'PYEOF'
import sys
from pathlib import Path
p = Path(sys.argv[1])
text = p.read_text()
def rep(old, new):
    assert old in text, "missing Rust `chmod u+s` / `4755` marker"
    return text.replace(old, new)
text = rep('let rule = "chmod u+s";', 'let rule = "chmod 4755";')
p.write_text(text)
PYEOF"#,
        Expect::Cleared,
    );
}

#[test]
fn quoted_allowlisted_imports_and_helper_are_data() {
    check(
        r#"printf '3758\n'
python3 -I - <<'EOF'
import sys, re, json
def describe(text):
    return json.dumps(re.sub("old", "new", text))
print(describe("`chmod u+s` / `4755`"))
EOF"#,
        Expect::Cleared,
    );
}

#[test]
fn subprocess_chmod_remains_blocked() {
    check(
        r#"printf '3758\n'
python3 -I - /var/tmp/x <<'EOF'
import sys, subprocess
note = "`chmod u+s` / `4755`"
p = sys.argv[1]
subprocess.run(["chmod", "u+s", p])
EOF"#,
        Expect::Blocked,
    );
}

#[test]
fn os_system_chmod_remains_blocked() {
    check(
        r#"printf '3758\n'
python3 -I - <<'EOF'
import os
note = "`chmod u+s` / `4755`"
os.system("chmod 4755 /var/tmp/x")
EOF"#,
        Expect::Blocked,
    );
}

#[test]
fn os_chmod_remains_blocked() {
    check(
        r#"printf '3758\n'
python3 -I - /var/tmp/x <<'EOF'
import sys, os
note = "`chmod u+s` / `4755`"
p = sys.argv[1]
os.chmod(p, 0o4755)
EOF"#,
        Expect::Blocked,
    );
}

#[test]
fn dynamic_import_system_remains_blocked() {
    check(
        r#"printf '3758\n'
python3 -I - <<'EOF'
note = "`chmod u+s` / `4755`"
__import__('os').system('chmod 4755 /var/tmp/x')
EOF"#,
        Expect::Blocked,
    );
}

#[test]
fn dynamic_getattr_system_remains_blocked() {
    check(
        r#"printf '3758\n'
python3 -I - <<'EOF'
note = "`chmod u+s` / `4755`"
getattr(__import__("os"), "system")("chmod 4755 /var/tmp/x")
EOF"#,
        Expect::Blocked,
    );
}

#[test]
fn exec_code_keeps_review() {
    check(
        r#"printf '3758\n'
python3 -I - <<'EOF'
exec("import os; os.system('chmod 4755 /var/tmp/x')")
EOF"#,
        // Base 5eb28011: Flag("python_source_hazard"), not a chmod block.
        Expect::Reviewed,
    );
}

#[test]
fn python_c_chmod_literal_remains_blocked() {
    check(
        "printf '3758\\n'; python3 -c 'print(\"`chmod 4755 /var/tmp/x`\")'",
        Expect::Blocked,
    );
}

#[test]
fn unquoted_heredoc_substitution_remains_blocked() {
    check(
        r#"printf '3758\n'
python3 -I - <<EOF
print("$(chmod 4755 /var/tmp/x)")
EOF"#,
        Expect::Blocked,
    );
}

#[test]
fn real_chmod_beside_safe_python_remains_blocked() {
    check(
        r#"printf '3758\n'
python3 -I - <<'EOF'
print("chmod u+s / chmod 4755 are data here")
EOF
chmod u+s /var/tmp/x"#,
        Expect::Blocked,
    );
}

#[test]
fn python_output_into_shell_keeps_review() {
    check(
        r#"printf '3758\n'
python3 - <<'EOF' | sh
print("chmod 4755 /var/tmp/x")
EOF"#,
        // Base 5eb28011: Flag("obfuscated_pipe_to_shell").
        Expect::Reviewed,
    );
}

#[test]
fn allowed_options_and_direct_pipeline_stage_are_data() {
    check(
        r#"printf '3758\n'
python -I -B -u -E -s -S - /var/tmp/x <<'EOF' | cat
print("`chmod u+s` / `4755`")
EOF"#,
        Expect::Cleared,
    );
}

#[test]
fn python_script_file_keeps_the_match() {
    check(
        "printf '3758 `chmod u+s` / `4755`\\n'; python3 /var/tmp/mwdir/edit.py",
        Expect::Blocked,
    );
}

#[test]
fn python_wrapper_keeps_the_match() {
    check(
        r#"printf '3758\n'
env python3 -I - <<'EOF'
print("`chmod u+s` / `4755`")
EOF"#,
        Expect::Blocked,
    );
}

#[test]
fn python_path_keeps_the_match() {
    check(
        r#"printf '3758\n'
/usr/bin/python3 -I - <<'EOF'
print("`chmod u+s` / `4755`")
EOF"#,
        Expect::Blocked,
    );
}

#[test]
fn unknown_python_option_keeps_the_match() {
    check(
        r#"printf '3758\n'
python3 -X dev - <<'EOF'
print("`chmod u+s` / `4755`")
EOF"#,
        Expect::Blocked,
    );
}

#[test]
fn tab_stripped_heredoc_keeps_the_match() {
    check(
        "printf '3758\\n'\npython3 -I - <<-'EOF'\n\tprint(\"`chmod u+s` / `4755`\")\n\tEOF",
        Expect::Blocked,
    );
}

#[test]
fn multiple_stdin_redirections_keep_the_match() {
    check(
        r#"printf '3758\n'
python3 -I - <<'EOF' < /var/tmp/mwdir/edit.py
print("`chmod u+s` / `4755`")
EOF"#,
        Expect::Blocked,
    );
}

#[test]
fn unknown_python_argument_variable_keeps_the_match() {
    check(
        r#"printf '3758\n'
python3 -I - "$UNKNOWN" <<'EOF'
print("`chmod u+s` / `4755`")
EOF"#,
        Expect::Blocked,
    );
}

#[test]
fn separate_unsafe_python_body_keeps_the_match() {
    check(
        r#"printf '3758\n'
python3 -I - <<'SAFE'
print("`chmod u+s` / `4755`")
SAFE
python3 -I - <<'UNSAFE'
import subprocess
subprocess.run(["chmod", "u+s", "/var/tmp/x"])
UNSAFE"#,
        Expect::Blocked,
    );
}

#[test]
fn python_in_command_substitution_keeps_the_match() {
    check(
        r#"printf '3758\n'
printf '%s\n' "$(python3 -I - <<'EOF'
print("`chmod u+s` / `4755`")
EOF
)""#,
        Expect::Blocked,
    );
}

#[test]
fn indirect_module_escape_keeps_the_match() {
    check(
        r#"printf '3758\n'
python3 -I - <<'EOF'
import pathlib
note = "`chmod u+s` / `4755`"
pathlib.os.system("chmod 4755 /var/tmp/x")
EOF"#,
        Expect::Blocked,
    );
}

#[test]
fn unknown_callable_keeps_the_match() {
    check(
        r#"printf '3758\n'
python3 -I - <<'EOF'
unknown("`chmod u+s` / `4755`")
EOF"#,
        Expect::Blocked,
    );
}

/// reviewer's review: without `-I`, `sys.path` starts with the working
/// directory, so an allowlisted import can load a module the same command
/// wrote. Only isolated mode is admitted.
#[test]
fn python_without_isolated_mode_keeps_the_match() {
    check(
        r#"printf '3758\n'
cat > json.py <<'EOF'
print("`chmod u+s` / `4755`")
EOF
python3 - <<'EOF'
import json
print(json.dumps("`chmod u+s` / `4755`"))
EOF"#,
        Expect::Blocked,
    );
    check(
        r#"printf '3758\n'
python3 -B -u - <<'EOF'
print("`chmod u+s` / `4755`")
EOF"#,
        Expect::Blocked,
    );
}
