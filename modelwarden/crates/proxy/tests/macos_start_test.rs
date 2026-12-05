// Import the actual pure decision path on every host. No launchctl/process,
// filesystem, config or credential operations occur in these tests.
#[path = "../src/background/macos/start.rs"]
mod start;

use std::{cell::Cell, io};

const DOMAIN: &str = "gui/501";
const TARGET: &str = "gui/501/ai.modelwarden.proxy";
const AGENT: &str = "/Users/Alice/Library/LaunchAgents/ai.modelwarden.proxy.plist";
const MISSING: &[u8] =
    b"Could not find service \"ai.modelwarden.proxy\" in domain for user gui: 501\n";

fn print(body: &str) -> Vec<u8> {
    format!("{TARGET} = {{\n{body}}}\n").into_bytes()
}

fn commands(bytes: Option<Vec<u8>>) -> io::Result<Vec<Vec<String>>> {
    let mut calls = Vec::new();
    start::ensure_started(
        DOMAIN,
        TARGET,
        AGENT,
        || Ok(bytes),
        |arguments| {
            calls.push(
                arguments
                    .iter()
                    .map(|argument| (*argument).to_string())
                    .collect(),
            );
            Ok(())
        },
    )?;
    Ok(calls)
}

fn refuses_without_mutation(bytes: Vec<u8>) {
    let called = Cell::new(false);
    let error = start::ensure_started(
        DOMAIN,
        TARGET,
        AGENT,
        || Ok(Some(bytes)),
        |_| {
            called.set(true);
            Ok(())
        },
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(!called.get(), "unknown output must not authorize mutation");
}

#[test]
fn running_and_repeated_start_preserve_the_existing_instance() {
    let bytes = print("\tstate = running\n\tpid = 712\n");
    let serving_pid = Cell::new(712u32);
    let mutation_count = Cell::new(0);
    for _ in 0..3 {
        start::ensure_started(
            DOMAIN,
            TARGET,
            AGENT,
            || Ok(Some(bytes.clone())),
            |_| {
                mutation_count.set(mutation_count.get() + 1);
                serving_pid.set(900);
                Ok(())
            },
        )
        .unwrap();
    }
    assert_eq!(serving_pid.get(), 712);
    assert_eq!(mutation_count.get(), 0);
}

#[test]
fn incomplete_liveness_fields_do_not_authorize_start() {
    refuses_without_mutation(print("\tpid = 712\n"));
    refuses_without_mutation(print("\tstate = running\n"));
}

#[test]
fn known_stopped_registration_uses_non_forcing_kickstart() {
    for body in [
        "\tstate = not running\n",
        "\tstate = not running\n\tpid = 0\n",
    ] {
        assert_eq!(
            commands(Some(print(body))).unwrap(),
            vec![vec!["kickstart", TARGET]]
        );
    }
}

#[test]
fn stopped_service_racing_to_running_never_requests_a_kill() {
    let serving_pid = Cell::new(0u32);
    start::ensure_started(
        DOMAIN,
        TARGET,
        AGENT,
        || {
            let observed = print("\tstate = not running\n");
            serving_pid.set(713); // Another Start wins after this observation.
            Ok(Some(observed))
        },
        |arguments| {
            assert_eq!(arguments, ["kickstart", TARGET]);
            assert!(!arguments.contains(&"-k"));
            assert_eq!(serving_pid.get(), 713);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(serving_pid.get(), 713);
}

#[test]
fn verified_service_absence_uses_only_fixed_bootstrap_arguments() {
    assert_eq!(
        commands(None).unwrap(),
        vec![vec!["bootstrap", DOMAIN, AGENT]]
    );
}

#[test]
fn query_error_preserves_diagnostic_and_does_not_mutate() {
    let called = Cell::new(false);
    let error = start::ensure_started(
        DOMAIN,
        TARGET,
        AGENT,
        || {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "own query failure",
            ))
        },
        |_| {
            called.set(true);
            Ok(())
        },
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(error.to_string(), "own query failure");
    assert!(!called.get());
}

#[test]
fn mutation_error_is_not_converted_to_a_successful_start() {
    for bytes in [None, Some(print("\tstate = not running\n"))] {
        let error = start::ensure_started(
            DOMAIN,
            TARGET,
            AGENT,
            || Ok(bytes),
            |_| {
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "own launch failure",
                ))
            },
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(error.to_string(), "own launch failure");
    }
}

#[test]
fn nested_fields_do_not_authorize_running_or_stopped() {
    refuses_without_mutation(print(
        "\tproperties = {\n\t\tstate = running\n\t\tpid = 712\n\t}\n",
    ));
    let body = "\tstate = not running\n\tproperties = {\n\t\tstate = running\n\t\tpid = 712\n\t}\n";
    assert_eq!(
        commands(Some(print(body))).unwrap(),
        vec![vec!["kickstart", TARGET]]
    );
    let body = "\tstate = running\n\tpid = 712\n\tproperties = {\n\t\tstate = not running\n\t\tpid = 0\n\t}\n";
    assert!(commands(Some(print(body))).unwrap().is_empty());
}

#[test]
fn unknown_duplicate_conflicting_and_malformed_fields_refuse() {
    for body in [
        "",
        "\tpid = 0\n",
        "\tstate = waiting\n",
        "\tstate = waiting\n\tpid = 712\n",
        "\tstate = running\n\tstate = running\n",
        "\tpid = 712\n\tpid = 712\n",
        "\tstate = running\n\tpid = 0\n",
        "\tstate = not running\n\tpid = 712\n",
        "\tstate = not running\n\tpid = true\n",
        "\tpid = -1\n",
        "\tpid = +1\n",
        "\tpid = 4294967296\n",
        "\tpid = 712 comment\n",
        "state = running\n",
    ] {
        refuses_without_mutation(print(body));
    }
}

#[test]
fn wrong_envelope_extra_output_incomplete_braces_and_invalid_bytes_refuse() {
    for bytes in [
        b"gui/502/ai.modelwarden.proxy = {\n\tstate = not running\n}\n".to_vec(),
        b"state = not running\n".to_vec(),
        format!("{TARGET} = {{\n\tstate = not running\n").into_bytes(),
        [print("\tstate = not running\n"), b"unexpected\n".to_vec()].concat(),
        print("\targuments = {\n\t\t}\n\tstate = not running\n"),
        print("\tstate = not running\0\n"),
        vec![0xff],
    ] {
        refuses_without_mutation(bytes);
    }
}

#[test]
fn bounded_bytes_lines_and_sections_refuse_without_mutation() {
    refuses_without_mutation(vec![b'x'; 64 * 1024 + 1]);
    let lines = print(&"\tignored\n".repeat(4096));
    let error = commands(Some(lines.clone())).unwrap_err();
    assert!(error.to_string().contains("line bound"));
    refuses_without_mutation(lines);
    let mut body = String::new();
    for depth in 1..=33 {
        body.push_str(&format!("{}nested = {{\n", "\t".repeat(depth)));
    }
    refuses_without_mutation(print(&body));
}

#[test]
fn final_readback_uses_the_same_strict_direct_field_classifier() {
    assert!(start::is_running(&print("\tstate = running\n\tpid = 712\n"), TARGET).unwrap());
    assert!(!start::is_running(&print("\tstate = not running\n"), TARGET).unwrap());
    for body in [
        "\tproperties = {\n\t\tstate = running\n\t\tpid = 712\n\t}\n",
        "\tstate = waiting\n",
        "\tstate = running\n",
        "\tstate = not running\n\tpid = 712\n",
    ] {
        assert_eq!(
            start::is_running(&print(body), TARGET).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}

#[test]
fn exact_gui_service_missing_profile_is_bound_to_exit_domain_and_label() {
    assert!(start::service_missing(
        Some(113),
        b"",
        MISSING,
        DOMAIN,
        TARGET
    ));
    assert!(start::service_missing(
        Some(113),
        b"",
        &MISSING[..MISSING.len() - 1],
        DOMAIN,
        TARGET
    ));
    for code in [None, Some(0), Some(1), Some(112), Some(114)] {
        assert!(!start::service_missing(code, b"", MISSING, DOMAIN, TARGET));
    }
    for (domain, target) in [
        ("gui/502", TARGET),
        (DOMAIN, "gui/501/other.service"),
        ("gui/0501", "gui/0501/ai.modelwarden.proxy"),
        ("gui/0", "gui/0/ai.modelwarden.proxy"),
        ("system", "system/ai.modelwarden.proxy"),
        (DOMAIN, "gui/501/ai.modelwarden.proxy/extra"),
    ] {
        assert!(!start::service_missing(
            Some(113),
            b"",
            MISSING,
            domain,
            target
        ));
    }
}

#[test]
fn missing_service_mixed_unrelated_and_malformed_diagnostics_are_not_absence() {
    assert!(!start::service_missing(
        Some(113),
        b"unexpected stdout",
        MISSING,
        DOMAIN,
        TARGET
    ));
    for stderr in [
        b"No such process\n".to_vec(),
        b"Could not find service \"other.service\" in domain for user gui: 501\n".to_vec(),
        b"Could not find service \"ai.modelwarden.proxy\" in domain for user gui: 502\n".to_vec(),
        [MISSING, b"Permission denied\n"].concat(),
        [b"Permission denied\n".as_slice(), MISSING].concat(),
        [MISSING, b"\n"].concat(),
        b"Could not find service \"ai.modelwarden.proxy\" in domain for user gui: 501\r\n".to_vec(),
        vec![0xff],
    ] {
        assert!(!start::service_missing(
            Some(113),
            b"",
            &stderr,
            DOMAIN,
            TARGET
        ));
    }
}

#[test]
fn query_spawn_not_found_never_authorizes_bootstrap() {
    let called = Cell::new(false);
    let error = start::ensure_started(
        DOMAIN,
        TARGET,
        AGENT,
        || {
            Err(io::Error::new(
                io::ErrorKind::NotFound,
                "launchctl could not spawn",
            ))
        },
        |_| {
            called.set(true);
            Ok(())
        },
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert_eq!(error.to_string(), "launchctl could not spawn");
    assert!(!called.get());
}
