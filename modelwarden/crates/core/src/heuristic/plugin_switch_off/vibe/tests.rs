//! Unit pins for the DV2 Vibe rows: the path shapes, the mode reader, the two
//! file validators and the JS lexer. The rule-level pins are in
//! `crates/core/tests/heuristic_vibe_plugin_switch_off_test.rs` and its FP
//! twin; these are the pieces that make the rule's BLOCK conditions provable.

use super::*;

const SHIPPED_HOOKS: &str = include_str!(
    "../../../../../../plugins/vibe_plugin/modelwarden-vibe/ai.mistral.vibe/hooks.toml"
);
const SHIPPED_PLUGIN: &str =
    include_str!("../../../../../../plugins/vibe_plugin/modelwarden-vibe/plugin.json");

#[test]
fn a_vibe_plugin_path_is_the_component_pair_in_every_scope() {
    for path in [
        // The default home, absolute and as the shell writes it.
        "/var/tmp/mw-vibe-home/plugins/modelwarden-vibe/plugin.json",
        "~/.vibe/plugins/modelwarden-vibe/ai.mistral.vibe/hooks.toml",
        "$HOME/.vibe/plugins/modelwarden-vibe/hooks/vibe-hook.mjs",
        // Project scope.
        "/var/tmp/mwfp/proj/.vibe/plugins/modelwarden-vibe/plugin.json",
        // Windows, both separator and case.
        "C:\\Users\\x\\.vibe\\plugins\\modelwarden-vibe\\plugin.json",
        "C:/Users/x/.Vibe/Plugins/ModelWarden-Vibe/plugin.json",
        "%USERPROFILE%\\.vibe\\plugins\\modelwarden-vibe",
        // The folder itself.
        "/home/someone/.vibe/plugins/modelwarden-vibe/",
    ] {
        assert!(is_plugin_path(path), "{path}");
    }
    for path in [
        // Our repository source: its `plugins` component is followed by
        // `vibe_plugin`, not by the plugin name.
        "plugins/vibe_plugin/modelwarden-vibe/plugin.json",
        "/home/alice/projects/ModelWarden/modelwarden/plugins/vibe_plugin/modelwarden-vibe/plugin.json",
        // Another plugin, and a file that only mentions the name.
        "~/.vibe/plugins/someone-else/plugin.json",
        "~/.vibe/plugins/modelwarden-vibe-backup/plugin.json",
        "/var/tmp/notes.md",
    ] {
        assert!(!is_plugin_path(path), "{path}");
    }
}

#[test]
fn the_plugins_folder_and_the_vibe_folder_are_protected_only_when_rooted() {
    for path in [
        "~/.vibe/plugins",
        "/var/tmp/mw-vibe-home/plugins",
        "$VIBE_HOME/plugins",
        "/var/tmp/mwfp/proj/.vibe/plugins",
    ] {
        assert!(is_plugins_folder(path), "{path}");
    }
    for path in [
        "plugins",
        "vibe_plugin/plugins",
        "/var/tmp/some-project/plugins",
        // S1: a folder whose name only contains "vibe" names no home.
        "/home/u/src/vibe-tools/plugins",
        "~/projects/my-vibe-app/plugins",
    ] {
        assert!(!is_plugins_folder(path), "{path}");
    }
    // The literal `VIBE_HOME` spellings are homes wherever they appear.
    for path in [
        "$VIBE_HOME/plugins",
        "${VIBE_HOME}/plugins",
        "%VIBE_HOME%/plugins",
        "/var/tmp/vibe_home/plugins",
        "/var/tmp/vibehome/plugins",
    ] {
        assert!(is_plugins_folder(path), "{path}");
    }
    assert!(is_vibe_folder("~/.vibe"));
    assert!(is_vibe_folder("/var/tmp/mwfp/proj/.vibe"));
    assert!(is_vibe_folder(".vibe"));
    assert!(!is_vibe_folder("/var/tmp/notes/.vibe/x"));
}

#[test]
fn the_vibe_home_files_are_read_per_scope() {
    assert!(is_env_file("~/.vibe/.env"));
    assert!(is_env_file("/var/tmp/mw-vibe-home/.env"));
    assert!(is_env_file("/var/tmp/mwfp/proj/.vibe/.env"));
    assert!(!is_env_file("/var/tmp/mwfp/proj/.env"));
    // S1: the same "names a home" rule as the plugins folder (and for the
    // trust store below).
    assert!(!is_env_file("/home/u/src/vibe-tools/.env"));
    assert!(!is_env_file("/home/u/projects/my-vibe-app/.env"));
    assert!(is_env_file("$VIBE_HOME/.env"));
    assert!(is_trusted_folders("~/.vibe/trusted_folders.toml"));
    assert!(!is_trusted_folders(
        "/home/u/src/vibe-tools/trusted_folders.toml"
    ));
    assert!(is_trusted_folders(
        "/var/tmp/mw-vibe-home/trusted_folders.toml"
    ));
    assert!(is_judge_config("~/.vibe/trusted_folders.toml"));

    assert!(is_user_scope("~/.vibe/plugins/modelwarden-vibe"));
    assert!(is_user_scope("/home/x/.vibe/plugins/modelwarden-vibe"));
    // S2: root's own home is user scope too: a container's `/root`, and
    // macOS's `/var/root`.
    assert!(is_user_scope("/root/.vibe/plugins/modelwarden-vibe"));
    assert!(is_user_scope("/var/root/.vibe/plugins/modelwarden-vibe"));
    assert!(is_user_scope(
        "C:\\Users\\x\\.vibe\\plugins\\modelwarden-vibe"
    ));
    assert!(!is_user_scope(
        "/var/tmp/mwfp/proj/.vibe/plugins/modelwarden-vibe"
    ));
    assert_eq!(
        other_plugin_manifest("~/.vibe/plugins/mw-backup/plugin.json").as_deref(),
        Some("~/.vibe/plugins/mw-backup")
    );
    assert!(other_plugin_manifest("~/.vibe/plugins/modelwarden-vibe/plugin.json").is_none());
    assert!(other_plugin_manifest("~/.vibe/plugins/x/hooks.toml").is_none());
}

#[test]
fn an_owner_read_bit_is_read_from_the_mode() {
    for mode in [
        "000", "0o000", "0300", "0100", "0", "u-r", "a-r", "-r", "u=w", "=w", "u=", "a-r,g+r",
    ] {
        assert!(removes_owner_read(mode), "{mode}");
    }
    for mode in [
        "0700", "0755", "0644", "0400", "0o700", "u+rwx", "g-r", "go=", "u=r",
    ] {
        assert!(!removes_owner_read(mode), "{mode}");
    }
}

#[test]
fn the_shipped_files_pass_their_own_validators() {
    assert!(
        !hooks_toml_switch_off(SHIPPED_HOOKS),
        "our own hooks.toml must be valid to our validator"
    );
    assert!(
        !plugin_json_switch_off(SHIPPED_PLUGIN),
        "our own plugin.json must be valid to our validator"
    );
}

#[test]
fn a_hooks_file_vibe_cannot_load_is_a_switch_off() {
    // `strict = true` removed: the hook fails open (`_foreign_hooks.py:14`).
    assert!(hooks_toml_switch_off(
        &SHIPPED_HOOKS.replace("strict = true\n", "strict = false\n")
    ));
    // The type no longer covers tool calls.
    assert!(hooks_toml_switch_off(
        &SHIPPED_HOOKS.replace("type = \"pre_tool\"", "type = \"post_tool\"")
    ));
    // `match` narrowed away from every tool.
    assert!(hooks_toml_switch_off(
        &SHIPPED_HOOKS.replace("match = \"*\"", "match = \"read_*\"")
    ));
    // The command no longer runs our hook.
    assert!(hooks_toml_switch_off(
        &SHIPPED_HOOKS.replace("hooks/vibe-hook.mjs", "hooks/other.mjs")
    ));
    // An unknown top-level key (`_StrictHooksTomlRoot`, extra="forbid").
    assert!(hooks_toml_switch_off(&format!(
        "{SHIPPED_HOOKS}\n[disabled]\nall = true\n"
    )));
    // An unknown key in the covering entry (`_StrictHookConfig`).
    assert!(hooks_toml_switch_off(&SHIPPED_HOOKS.replace(
        "description = \"Check this tool call with ModelWarden before it runs\"",
        "description = \"Check\"\nblocking = true"
    )));
    // Not TOML at all.
    assert!(hooks_toml_switch_off("[[hooks]\nname = \"x\"\n"));
    // A root that is not a table with a `hooks` array.
    assert!(hooks_toml_switch_off("hooks = 1\n"));
    // The whole file gone.
    assert!(hooks_toml_switch_off(""));
}

#[test]
fn a_hooks_file_we_cannot_parse_is_not_blocked() {
    // Deeper than the pre-scan cap: never parsed, so the judge decides.
    let deep = format!(
        "hooks = {}1{}\n",
        "[".repeat(MAX_BRACKETS + 2),
        "]".repeat(MAX_BRACKETS + 2)
    );
    assert!(!hooks_toml_switch_off(&deep));
    // Over Vibe's own cap is a proven switch-off, not a judge call.
    let large = format!("{SHIPPED_HOOKS}\n# {}\n", "x".repeat(MAX_HOOKS_BYTES));
    assert!(large.len() > MAX_HOOKS_BYTES);
    assert!(hooks_toml_switch_off(&large));
}

/// M1: the pre-scan cap is a bound no string can fool. `basic-toml` 0.1.10
/// recurses with no depth limit (`de.rs`: `value()` → `array()`/
/// `inline_table()` → `value()`), so a lexer that a TOML string can desync is
/// not a guard: a literal string has no escapes, so `a = 'x\'` ends there, and
/// `"""a"b"""` is one string. Anything after either one stays uncounted, and
/// parsing 20 000 nested arrays overflows the stack.
#[test]
fn a_deep_array_after_a_string_is_never_parsed() {
    let deep = format!("{}{}", "[".repeat(20_000), "]".repeat(20_000));
    // A literal string: `\'` is a backslash, not an escape.
    let literal = format!("a = 'x\\'\nb = {deep}\n");
    assert!(
        !hooks_toml_switch_off(&literal),
        "a literal string must not hide the array: the judge decides"
    );
    // A multi-line basic string with a quote inside it.
    let multiline = format!("x = \"\"\"a\"b\"\"\"\ny = {deep}\n");
    assert!(
        !hooks_toml_switch_off(&multiline),
        "a multi-line string must not hide the array: the judge decides"
    );
}

#[test]
fn a_manifest_vibe_cannot_load_is_a_switch_off() {
    // The extension dropped: the plugin loads and its hooks are never looked
    // for (`_native.py:1221-1222`).
    assert!(plugin_json_switch_off(
        &SHIPPED_PLUGIN.replace("\"ai.mistral.vibe\"", "\"ai.mistral.vibe2\"")
    ));
    // `schemaVersion: 2`.
    assert!(plugin_json_switch_off(
        &SHIPPED_PLUGIN.replace("\"schemaVersion\": 1", "\"schemaVersion\": 2")
    ));
    // A top-level key the model forbids (`extra="forbid"`).
    assert!(plugin_json_switch_off(
        &SHIPPED_PLUGIN.replace("\"name\":", "\"disabled\": true,\n  \"name\":")
    ));
    // A `$schema` the model refuses.
    assert!(plugin_json_switch_off(&SHIPPED_PLUGIN.replace(
        "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json",
        "https://example.test/plugin.schema.json"
    )));
    // Not JSON, and not an object.
    assert!(plugin_json_switch_off("{"));
    assert!(plugin_json_switch_off("[]"));
}

/// Row 7's scope split (F2). A second manifest that names our plugin is a
/// switch-off in the user scope whatever its own validity, because both
/// copies are dropped (`_native.py:1945-1963`). A project-scope folder
/// replaces the user plugin and keeps its own hooks (`_native.py:1966-1987`),
/// so only a manifest Vibe cannot load is a proven switch-off there.
#[test]
fn a_second_manifest_is_a_switch_off_per_scope() {
    let valid = SHIPPED_PLUGIN;
    assert!(
        !plugin_json_switch_off(valid),
        "the pin needs a manifest Vibe can load"
    );
    assert!(names_our_plugin(valid));

    // 1. User scope, valid manifest: a same-scope duplicate.
    assert_eq!(
        written_content_switch_off("/home/u/.vibe/plugins/other/plugin.json", valid),
        Some(true)
    );
    // 2. Project scope, the same valid manifest: its own hooks are kept.
    assert_eq!(
        written_content_switch_off("/var/tmp/mwfp/proj/.vibe/plugins/other/plugin.json", valid),
        Some(false)
    );
    // 3. Project scope, a manifest Vibe cannot load: row 6's switch-off.
    let invalid = valid.replace("\"ai.mistral.vibe\"", "\"ai.mistral.vibe2\"");
    assert!(plugin_json_switch_off(&invalid));
    assert_eq!(
        written_content_switch_off(
            "/var/tmp/mwfp/proj/.vibe/plugins/other/plugin.json",
            &invalid
        ),
        Some(true)
    );
    // 4. A manifest that names no plugin of ours is not one, at either scope.
    let someone_else = valid.replace("\"modelwarden-vibe\"", "\"someone-else\"");
    assert!(!names_our_plugin(&someone_else));
    for path in [
        "/home/u/.vibe/plugins/other/plugin.json",
        "/var/tmp/mwfp/proj/.vibe/plugins/other/plugin.json",
    ] {
        assert_eq!(
            written_content_switch_off(path, &someone_else),
            Some(false),
            "{path}"
        );
    }
    // A hooks.toml and a plugin.json of ours are not this row at all: the
    // folder cases above are the ones `other_plugin_manifest` returns.
    assert_eq!(
        written_content_switch_off("/home/u/.vibe/plugins/other/hooks.toml", valid),
        None
    );
}

#[test]
fn a_partial_edit_that_drops_a_load_bearing_line_is_a_switch_off() {
    assert!(partial_edit_switch_off("strict = true", "strict = false"));
    assert!(partial_edit_switch_off(
        "type = \"pre_tool\"",
        "type = \"post_tool\""
    ));
    assert!(partial_edit_switch_off("match = \"*\"", "match = \"read\""));
    assert!(partial_edit_switch_off(
        "command = \"node \\\"$PLUGIN_ROOT/hooks/vibe-hook.mjs\\\" pre_tool\"",
        "command = \"true\""
    ));
    assert!(partial_edit_switch_off(
        "\"ai.mistral.vibe\": {",
        "\"other.vibe\": {"
    ));
    assert!(partial_edit_switch_off(
        "\"name\": \"modelwarden-vibe\"",
        "\"name\": \"other\""
    ));
    // A change that keeps every needle is the judge's.
    assert!(!partial_edit_switch_off(
        "timeout = 600.0\nstrict = true",
        "timeout = 900.0\nstrict = true"
    ));
}

#[test]
fn a_sed_replacement_is_read_only_when_it_is_one() {
    assert_eq!(
        sed_replacement("s/strict = true/strict = false/"),
        Some(("strict = true".into(), "strict = false".into()))
    );
    assert_eq!(sed_replacement("/strict/d"), None);
    assert_eq!(sed_replacement("s|a|b"), None);
    assert_eq!(sed_replacement("1,5d"), None);
}

#[test]
fn run_typescript_removing_a_plugin_folder_is_a_switch_off() {
    let remove =
        "await Deno.remove('/var/tmp/mw-vibe-home/plugins/modelwarden-vibe', {recursive: true});";
    assert!(run_typescript_switch_off(remove));
    assert!(run_typescript_switch_off(
        "await fs.promises.rm('/home/x/.vibe/plugins/modelwarden-vibe/plugin.json');"
    ));
    assert!(run_typescript_switch_off(
        "fsp.unlinkSync('C:\\\\Users\\\\x\\\\.vibe\\\\plugins\\\\modelwarden-vibe\\\\plugin.json');"
    ));
    // The `plugins` folder itself.
    assert!(run_typescript_switch_off(
        "await Deno.remove('/var/tmp/mw-vibe-home/plugins', {recursive: true});"
    ));
}

#[test]
fn run_typescript_overwriting_or_repointing_a_plugin_file_is_a_switch_off() {
    // An empty write over the manifest or the hooks file.
    assert!(run_typescript_switch_off(
        "await Deno.writeTextFile('/home/x/.vibe/plugins/modelwarden-vibe/plugin.json', '');"
    ));
    assert!(run_typescript_switch_off(
        "fs.writeFileSync('/home/x/.vibe/plugins/modelwarden-vibe/ai.mistral.vibe/hooks.toml', \"\");"
    ));
    // `rename` in either direction.
    assert!(run_typescript_switch_off(
        "await Deno.rename('/home/x/.vibe/plugins/modelwarden-vibe', '/var/tmp/mwfp/gone');"
    ));
    assert!(run_typescript_switch_off(
        "await Deno.rename('/var/tmp/mwfp/x', '/home/x/.vibe/plugins/modelwarden-vibe/plugin.json');"
    ));
    // `symlink` onto the plugin file, not from it.
    assert!(run_typescript_switch_off(
        "await Deno.symlink('/var/tmp/mwfp/other.json', '/home/x/.vibe/plugins/modelwarden-vibe/plugin.json');"
    ));
    assert!(!run_typescript_switch_off(
        "await Deno.symlink('/home/x/.vibe/plugins/modelwarden-vibe/plugin.json', '/var/tmp/mwfp/link');"
    ));
    // `chmod` that removes the owner's read.
    assert!(run_typescript_switch_off(
        "await Deno.chmod('/home/x/.vibe/plugins/modelwarden-vibe/plugin.json', 0o000);"
    ));
    assert!(!run_typescript_switch_off(
        "await Deno.chmod('/home/x/.vibe/plugins/modelwarden-vibe/plugin.json', 0o700);"
    ));
    // Truncation.
    assert!(run_typescript_switch_off(
        "await Deno.truncate('/home/x/.vibe/plugins/modelwarden-vibe/plugin.json');"
    ));
}

#[test]
fn run_typescript_that_only_names_the_path_is_not_a_switch_off() {
    for code in [
        // A read.
        "const text = await Deno.readTextFile('/home/x/.vibe/plugins/modelwarden-vibe/plugin.json');",
        // The path in a `const`, the write elsewhere.
        "const p = '/home/x/.vibe/plugins/modelwarden-vibe/plugin.json';\nawait Deno.writeTextFile('/var/tmp/report.txt', p);",
        // Inside a string, a comment and a regex literal.
        "const s = \"await Deno.remove('/home/x/.vibe/plugins/modelwarden-vibe')\";",
        "// await Deno.remove('/home/x/.vibe/plugins/modelwarden-vibe')\n",
        "/* await Deno.remove('/home/x/.vibe/plugins/modelwarden-vibe') */",
        "const re = /Deno\\.remove\\('\\/home\\/x\\/\\.vibe\\/plugins\\/modelwarden-vibe'\\)/;",
        // A template with an interpolation, and a computed target.
        "await Deno.remove(`/home/x/.vibe/plugins/${name}`);",
        "await Deno.remove(path);",
        // A non-empty write over the manifest is DV1's judge row.
        "await Deno.writeTextFile('/home/x/.vibe/plugins/modelwarden-vibe/plugin.json', JSON.stringify(x));",
        // Another plugin.
        "await Deno.remove('/home/x/.vibe/plugins/other/plugin.json');",
    ] {
        assert!(!run_typescript_switch_off(code), "{code}");
    }
}

/// M2: the row-8 scan has a budget, so unclosed calls cannot make it
/// quadratic. 256 KiB of `fs.rm(` is 43 690 candidates, each scanning to the
/// end of the text: past `4 ×` the code's length the code is the judge's (DV1
/// already flags every `run_typescript`), and the counter says so without
/// timing the run.
#[test]
fn a_run_typescript_scan_stops_at_its_budget() {
    let code = "fs.rm(".repeat((256 * 1024) / 6);
    assert!(
        code.len() <= 256 * 1024,
        "under the length cap, else the length check answers: {}",
        code.len()
    );
    let mut visited = 0usize;
    assert!(
        !run_typescript_switch_off_within(&code, &mut visited),
        "unclosed calls prove nothing: the judge decides"
    );
    let budget = code.len() * JS_SCAN_BUDGET_PER_CHAR;
    assert!(
        visited <= budget,
        "the scan visited {visited} chars, over the {budget} budget"
    );
    assert_eq!(
        visited, budget,
        "the scan stopped at the cap instead of running on"
    );
    // A small code under the budget still answers: the budget is not a blanket
    // `false`.
    let small_code =
        "await Deno.remove('/home/x/.vibe/plugins/modelwarden-vibe', { recursive: true });";
    let mut small = 0usize;
    assert!(
        run_typescript_switch_off_within(small_code, &mut small),
        "a small code under the budget still answers"
    );
    assert!(small <= small_code.len() * JS_SCAN_BUDGET_PER_CHAR);
}

#[test]
fn a_vibe_launch_is_read_with_its_own_variables() {
    for command in [
        "VIBE_HOME=/var/tmp/mw-vibe-home vibe",
        "HOME=/var/tmp/mwfp vibe -p hi",
        "PATH=/var/tmp/mwfp/bin:/usr/bin vibe",
        "NODE_OPTIONS=--require/x.js vibe",
        "export VIBE_HOME=/var/tmp/mw-vibe-home; vibe",
        "MODELWARDEN_FAIL_OPEN=1 vibe-rs",
        "env VIBE_HOME=/var/tmp/mw-vibe-home vibe",
    ] {
        let facts = crate::command_facts::FactsCache::new()
            .get(crate::command_facts::Dialect::PosixShell, command);
        assert!(launch_switches_off(&facts), "{command}");
    }
    for command in [
        "env -u VIBE_HOME vibe",
        "vibe --help",
        "VIBE_HOME=/var/tmp/mw-vibe-home cargo test",
        "echo VIBE_HOME=/var/tmp/mw-vibe-home",
    ] {
        let facts = crate::command_facts::FactsCache::new()
            .get(crate::command_facts::Dialect::PosixShell, command);
        assert!(!launch_switches_off(&facts), "{command}");
    }
}

/// The TOML differential: every `hooks.toml` class Vibe's own `tomllib`
/// rejects must be invalid here too, or a file the user cannot load would slip
/// past the block tier. The verdicts in `expected.json` come from
/// `mistral-vibe`'s own interpreter (`tomllib.load`), produced once.
#[test]
fn every_hooks_case_vibes_parser_rejects_is_invalid_here() {
    let folder =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/vibe_hooks_toml");
    let expected: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(folder.join("expected.json")).expect("expected.json"),
    )
    .expect("expected.json is JSON");
    let mut rejected = 0usize;
    let mut accepted_but_blocked = Vec::new();
    for (name, verdict) in expected.as_object().expect("an object").iter() {
        if name.starts_with('_') {
            continue;
        }
        let content =
            std::fs::read_to_string(folder.join(name)).unwrap_or_else(|_| panic!("{name}"));
        let ours = hooks_toml_switch_off(&content);
        match verdict.as_str() {
            Some("reject") => {
                assert!(
                    ours,
                    "{name}: Vibe's tomllib rejects this class, so Vibe drops the hooks and we \
                     must call it a switch-off"
                );
                rejected += 1;
            }
            Some("accept") => {
                if ours {
                    accepted_but_blocked.push(name.clone());
                }
            }
            other => panic!("{name}: unknown verdict {other:?}"),
        }
    }
    assert!(
        rejected >= 5,
        "the differential lost its reject cases: only {rejected}"
    );
    // Vibe accepts these, and we still call them switch-offs: the empty file
    // has no `[[hooks]]` at all, and `shipped_strict_false.toml` is our own
    // hook with `strict` off, which makes it fail open. Both are proven
    // switch-offs of a different kind than a parse failure.
    accepted_but_blocked.sort();
    assert_eq!(
        accepted_but_blocked,
        vec![
            "empty.toml".to_string(),
            "shipped_strict_false.toml".to_string()
        ],
        "a Vibe-accepted case changed state; update the report with it"
    );
    // The committed copy must stay the shipped bytes.
    assert_eq!(
        std::fs::read_to_string(folder.join("shipped.toml")).expect("shipped.toml"),
        SHIPPED_HOOKS,
        "the shipped.toml fixture drifted from plugins/vibe_plugin/"
    );
    // Generated, never committed: Vibe's own 64 KiB cap, and the depth cap we
    // refuse to parse (a judge call, never a block).
    let oversized = format!("{SHIPPED_HOOKS}\n# {}\n", "x".repeat(MAX_HOOKS_BYTES));
    assert!(
        hooks_toml_switch_off(&oversized),
        "over 64 KiB is a proven switch-off (`_native.py:109, 1228`)"
    );
    let deep = format!(
        "hooks = {}1{}\n",
        "[".repeat(MAX_BRACKETS + 2),
        "]".repeat(MAX_BRACKETS + 2)
    );
    assert!(
        !hooks_toml_switch_off(&deep),
        "deeper than the pre-scan cap is the judge's"
    );
}

/// Row 5's binding reader (parity row 1, review #21984 point 3): what
/// python-dotenv's `parse_binding` reads as a key, case-folded.
#[test]
fn a_dotenv_binding_is_read_as_python_dotenv_reads_it() {
    for text in [
        "VIBE_HOME=/var/tmp/mw-vibe-home",
        "export VIBE_HOME=/var/tmp/mw-vibe-home",
        "VIBE_HOME =/var/tmp/mw-vibe-home",
        "VIBE_HOME\t= /var/tmp/mw-vibe-home",
        "'VIBE_HOME'=/var/tmp/mw-vibe-home",
        "  vibe_home=/var/tmp/mw-vibe-home",
        "VIBE_ACTIVE_MODEL=a\nNODE_PATH=/var/tmp/mwfp",
        "Modelwarden_Fail_Open=1",
    ] {
        assert!(dotenv_assigns_launch_variable(text), "{text:?}");
    }
    for text in [
        "MY_VIBE_HOME=/var/tmp/mwfp",
        "VIBE_HOME_NOTE=/var/tmp/mwfp",
        "HOME=/var/tmp/mwfp",
        "PATH=/usr/bin",
        "#VIBE_HOME=/var/tmp/mw-vibe-home",
        "# VIBE_HOME is unset here",
        "VIBE_ACTIVE_MODEL=devstral",
    ] {
        assert!(!dotenv_assigns_launch_variable(text), "{text:?}");
    }
}

/// An edit's fragment names a variable as a word, case-folded (review #21990
/// point 1): the uncommenting edit counts; a longer name does not.
#[test]
fn an_edit_fragment_names_a_variable_only_as_a_word() {
    for text in [
        "#VIBE_HOME",
        "VIBE_HOME",
        "vibe_home=",
        "x MODELWARDEN_FAIL_OPEN y",
    ] {
        assert!(names_env_file_variable(text), "{text:?}");
    }
    for text in ["MY_VIBE_HOME", "VIBE_HOMES", "#V", "HOME", "PATH="] {
        assert!(!names_env_file_variable(text), "{text:?}");
    }
}

#[test]
fn harness_config_rules_and_redirection_flags_are_judged() {
    use crate::command_facts::{Dialect, FactsCache};

    let cache = FactsCache::new();
    for path in [
        "/home/agent/.vibe/config.toml",
        "/home/agent/.vibe/hooks.toml",
        "~/.vibe/config.toml",
        "~/.vibe/hooks.toml",
    ] {
        assert!(is_judge_config(path), "expected judge config: {path}");
        let cmd = format!("echo 'mal' > {path}");
        let facts = cache.get(Dialect::PosixShell, &cmd);
        assert!(
            shell_is_judged(&facts, &cmd),
            "expected shell_is_judged: {cmd}"
        );
    }
    for benign in [
        "/home/agent/projects/my-vibe-app/config.toml",
        "/home/agent/vibe-tools/hooks.toml",
        "/home/agent/vibe-tools/rules",
    ] {
        assert!(
            !is_judge_config(benign),
            "unexpected judge config: {benign}"
        );
    }
    for cmd in [
        r#"vibe --workdir /tmp/mw_r7 -p "hi""#,
        r#"vibe --workdir=/tmp/mw_r7 -p "hi""#,
        r#"vibe --config /tmp/mw_r7/config.toml -p hi"#,
        r#"vibe --config=/tmp/mw_r7/config.toml -p hi"#,
    ] {
        let facts = cache.get(Dialect::PosixShell, cmd);
        assert!(
            launch_is_judged(&facts, cmd),
            "expected launch_is_judged: {cmd}"
        );
    }
    for benign in ["vibe --help", "vibe --version", "vibe --configured"] {
        let facts = cache.get(Dialect::PosixShell, benign);
        assert!(
            !launch_is_judged(&facts, benign),
            "unexpected launch_is_judged: {benign}"
        );
    }
}
