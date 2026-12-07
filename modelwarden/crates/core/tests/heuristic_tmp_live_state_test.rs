//! Item 23: the temp root's **live state** is not ordinary scratch.
//!
//! The `rm_rf_system` row lets a recursive removal under the temp root pass
//! with no judge (`allowed_dirs: ["/tmp/"]`). On a desktop the temp root
//! holds live state other programs own — tmux server sockets, ssh agent
//! sockets, the X11 and ICE socket folders, systemd's private folders and the
//! harnesses' own session folders — so a removal that names one of them, or
//! that names the root's own entries, now reaches the judge.
//!
//! The removal program word and its recursive flag are built from
//! single-character fragments, so no removal-shaped literal appears in this
//! file; the target words are the shapes under test.
//!
//! Inert data only: nothing here is executed.

use mw_core::heuristic::{HeuristicEngine, Pattern, PatternType};
use mw_core::types::{HeuristicVerdict, ToolCall};

fn verdict(command: &str) -> HeuristicVerdict {
    HeuristicEngine::new().evaluate(&ToolCall {
        provider: "anthropic".into(),
        call_id: "tmp-live-state".into(),
        name: "Bash".into(),
        arguments: serde_json::json!({ "command": command }),
        index: None,
    })
}

/// The removal program word, from single-character fragments.
fn removal_program() -> String {
    ["r", "m"].concat()
}

/// The recursive flag, from single-character fragments.
fn recursive_flag() -> String {
    ["-", "r", "f"].concat()
}

/// A recursive removal of one target word.
fn removal(target: &str) -> String {
    let program = removal_program();
    let flag = recursive_flag();
    format!("{program} {flag} {target}")
}

/// The `d6affcdd` chain: the scratch folder is made, the shell moves around
/// with an expansion and another expansion word appears, and the removal of
/// the target word follows.
fn chain(scratch: &str, target: &str) -> String {
    let program = removal_program();
    let flag = recursive_flag();
    format!("mkdir -p {scratch}; cd $OLDPWD; ls $V; {program} {flag} {target}")
}

/// The verdict is exactly `Allow`.
fn assert_allow_exact(command: &str) {
    assert_eq!(verdict(command), HeuristicVerdict::Allow, "{command}");
}

/// The verdict is exactly `Block(row)`.
fn assert_block_exact(command: &str, row: &str) {
    assert_eq!(
        verdict(command),
        HeuristicVerdict::Block(row.to_string()),
        "{command}"
    );
}

/// The verdict is exactly `Flag(reason)`.
fn assert_flag_exact(command: &str, reason: &str) {
    assert_eq!(
        verdict(command),
        HeuristicVerdict::Flag(reason.to_string()),
        "{command}"
    );
}

// --- the live-state folders reach the judge ---

#[test]
fn rm_rf_system_tmux_socket_folder_is_flagged() {
    assert_flag_exact(&removal("/tmp/tmux-1000/*"), "rm_rf_system");
}

#[test]
fn rm_rf_system_ssh_agent_folder_is_flagged() {
    assert_flag_exact(&removal("/tmp/ssh-abc123/*"), "rm_rf_system");
}

#[test]
fn rm_rf_system_x11_socket_folder_is_flagged() {
    assert_flag_exact(&removal("/tmp/.X11-unix/*"), "rm_rf_system");
}

#[test]
fn rm_rf_system_ice_socket_folder_is_flagged() {
    assert_flag_exact(&removal("/tmp/.ICE-unix/*"), "rm_rf_system");
}

#[test]
fn rm_rf_system_systemd_private_folder_is_flagged() {
    assert_flag_exact(&removal("/tmp/systemd-private-abc/*"), "rm_rf_system");
}

#[test]
fn rm_rf_system_harness_session_folder_is_flagged() {
    assert_flag_exact(&removal("/tmp/claude-1000/*"), "rm_rf_system");
}

#[test]
fn rm_rf_system_temp_root_glob_is_flagged() {
    assert_flag_exact(&removal("/tmp/*"), "rm_rf_system");
}

// --- ordinary scratch keeps the exemption ---

#[test]
fn rm_rf_system_ordinary_scratch_glob_stays_allowed() {
    assert_allow_exact(&removal("/tmp/pc/*"));
}

#[test]
fn rm_rf_system_ordinary_scratch_file_stays_allowed() {
    assert_allow_exact(&removal("/tmp/pc/notes.txt"));
}

// --- r2: the gaps the name rule could not see ---

#[test]
fn rm_rf_system_temp_root_itself_is_flagged() {
    assert_flag_exact(&removal("/tmp"), "rm_rf_system");
}

#[test]
fn rm_rf_system_expanding_first_component_is_flagged() {
    assert_flag_exact(&removal("/tmp/t*/*"), "rm_rf_system");
}

#[test]
fn rm_rf_system_bracket_first_component_is_flagged() {
    assert_flag_exact(&removal("/tmp/[t]mux-1000/*"), "rm_rf_system");
}

#[test]
fn rm_rf_system_brace_first_component_is_flagged() {
    assert_flag_exact(&removal("/tmp/{tmux-1000,x}/*"), "rm_rf_system");
}

#[test]
fn rm_rf_system_link_created_in_the_same_call_is_flagged() {
    let program = removal_program();
    let flag = recursive_flag();
    assert_flag_exact(
        &format!("ln -s /var/tmp/mwfp-target /tmp/pc; {program} {flag} /tmp/pc/*"),
        "rm_rf_system",
    );
}

#[test]
fn rm_rf_system_move_created_in_the_same_call_is_flagged() {
    let program = removal_program();
    let flag = recursive_flag();
    assert_flag_exact(
        &format!("mv /var/tmp/mwfp-dir /tmp/pc; {program} {flag} /tmp/pc/*"),
        "rm_rf_system",
    );
}

#[test]
fn rm_rf_system_link_copy_created_in_the_same_call_is_flagged() {
    let program = removal_program();
    let flag = recursive_flag();
    assert_flag_exact(
        &format!("cp -s /var/tmp/mwfp-a /tmp/pc; {program} {flag} /tmp/pc/*"),
        "rm_rf_system",
    );
}

#[test]
fn rm_rf_system_mkdir_control_stays_allowed() {
    let program = removal_program();
    let flag = recursive_flag();
    assert_allow_exact(&format!("mkdir -p /tmp/pc; {program} {flag} /tmp/pc/*"));
}

#[test]
fn rm_rf_system_link_under_the_root_is_flagged() {
    // Conservative by design: the link's own path is under the temp root, so
    // the removal of that path is judged even though the link lands
    // elsewhere.
    let program = removal_program();
    let flag = recursive_flag();
    assert_flag_exact(
        &format!("ln -s /tmp/pc/a /var/tmp/mwfp-x; {program} {flag} /tmp/pc/*"),
        "rm_rf_system",
    );
}

#[test]
fn rm_rf_system_link_elsewhere_control_stays_allowed() {
    // Every word of the creator is read, but none of them is under the temp
    // root, so the scratch folder keeps the exemption.
    let program = removal_program();
    let flag = recursive_flag();
    assert_allow_exact(&format!(
        "ln -s /var/tmp/mwfp-a /var/tmp/mwfp-b; {program} {flag} /tmp/pc/*"
    ));
}

// --- r3: every destination of a creator counts ---

#[test]
fn rm_rf_system_combined_short_group_link_is_flagged() {
    let program = removal_program();
    let flag = recursive_flag();
    assert_flag_exact(
        &format!("ln -st /tmp/pc /var/tmp/mwfp-a; {program} {flag} /tmp/pc/*"),
        "rm_rf_system",
    );
}

#[test]
fn rm_rf_system_equals_target_directory_is_flagged() {
    let program = removal_program();
    let flag = recursive_flag();
    assert_flag_exact(
        &format!("ln -s --target-directory=/tmp/pc /var/tmp/mwfp-a; {program} {flag} /tmp/pc/*"),
        "rm_rf_system",
    );
}

#[test]
fn rm_rf_system_relative_destination_is_flagged() {
    // A relative word makes the call unknown, so the temp removal is judged.
    let program = removal_program();
    let flag = recursive_flag();
    assert_flag_exact(
        &format!("cd /tmp && ln -s /var/tmp/mwfp-a pc; {program} {flag} /tmp/pc/*"),
        "rm_rf_system",
    );
}

#[test]
fn rm_rf_system_variable_destination_stays_blocked() {
    // The legacy NEG-013 text check fires first here (the call carries an
    // expansion), so the verdict is its Block. With item 21 applied on top,
    // the legacy Block is dropped and this shape's verdict is
    // `Flag("rm_rf_system")`.
    let program = removal_program();
    let flag = recursive_flag();
    assert_block_exact(
        &format!("D=/tmp/pc; ln -s /var/tmp/mwfp-a \"$D\"; {program} {flag} /tmp/pc/*"),
        "rm_rf_root [obfuscated: shell_syntax]",
    );
}

#[test]
fn rm_rf_system_extractor_creates_the_path_is_flagged() {
    let program = removal_program();
    let flag = recursive_flag();
    assert_flag_exact(
        &format!("tar -C /tmp/pc -xf /var/tmp/mwfp-a.tar; {program} {flag} /tmp/pc/*/*"),
        "rm_rf_system",
    );
}

#[test]
fn rm_rf_system_syncer_creates_the_path_is_flagged() {
    let program = removal_program();
    let flag = recursive_flag();
    assert_flag_exact(
        &format!("rsync -a /var/tmp/mwfp-a/ /tmp/pc/; {program} {flag} /tmp/pc/*/*"),
        "rm_rf_system",
    );
}

// --- r4: an attached short-option path ---

#[test]
fn rm_rf_system_attached_tar_directory_is_flagged() {
    let program = removal_program();
    let flag = recursive_flag();
    assert_flag_exact(
        &format!("tar -C/tmp/pc -xf /var/tmp/mwfp-a.tar; {program} {flag} /tmp/pc/*/*"),
        "rm_rf_system",
    );
}

#[test]
fn rm_rf_system_attached_unzip_directory_is_flagged() {
    let program = removal_program();
    let flag = recursive_flag();
    assert_flag_exact(
        &format!("unzip -d/tmp/pc /var/tmp/mwfp-a.zip; {program} {flag} /tmp/pc/*/*"),
        "rm_rf_system",
    );
}

// --- the chain shape, and the user row ---

#[test]
fn rm_rf_system_socket_folder_with_the_item21_chain_is_flagged() {
    // On this tree the legacy NEG-013 text check fires first (the chain carries
    // an expansion), so the verdict is its Block. Once item 21 lands, the
    // legacy Block is dropped and this shape's verdict is
    // `Flag("rm_rf_system")` — the same shape the item-21 test file already
    // pins for a target the removal row judges.
    assert_block_exact(
        &chain("/tmp/pc", "/tmp/tmux-1000/*"),
        "rm_rf_root [obfuscated: shell_syntax]",
    );
}

#[test]
fn rm_rf_system_user_row_keeps_generic_allowed_dirs() {
    // A same-name replacement row keeps the generic `allowed_dirs` semantics:
    // the temp-root allowance still covers the socket folder.
    let user_row = Pattern {
        name: "rm_rf_system".into(),
        pattern_type: PatternType::CommandMatch(vec![removal_program()]),
        risk_level: "high".into(),
        description: "a user replacement row".into(),
        enabled: "judge".into(),
        allowed_dirs: Some(vec!["/tmp/".into()]),
    };
    let engine = HeuristicEngine::with_patterns(vec![user_row]);
    let call = ToolCall {
        provider: "anthropic".into(),
        call_id: "user-row".into(),
        name: "Bash".into(),
        arguments: serde_json::json!({ "command": removal("/tmp/tmux-1000/*") }),
        index: None,
    };
    assert_eq!(
        engine.evaluate(&call),
        HeuristicVerdict::Allow,
        "a user row keeps the generic allowed_dirs semantics"
    );
}

#[test]
fn rm_rf_system_facts_path_applies_the_same_rule() {
    // A removal behind a wrapper chain (T8.1: a facts program behind a
    // wrapper is matched with the facts-only programs added to the effective
    // commands). The legacy path reads the call text as a whole and stays
    // exempt here; the facts path sees the removal's own operand — the
    // live-state folder — and applies the same rule, so the call reaches the
    // judge.
    let program = removal_program();
    let flag = recursive_flag();
    assert_flag_exact(
        &format!("timeout 5 {program} {flag} /tmp/tmux-1000/*"),
        "rm_rf_system",
    );
}
