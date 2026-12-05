#![cfg(unix)]

// Import the actual collector on Linux as well as Darwin. Production still
// exposes only fixed /bin/launchctl; arbitrary commands exist only under cfg(test).
#[path = "../src/background/macos/command.rs"]
mod command;

use std::{
    io,
    process::Command,
    sync::{Mutex, MutexGuard},
    time::{Duration, Instant},
};

static FIXTURE_SERIAL: Mutex<()> = Mutex::new(());

fn serial_fixture() -> MutexGuard<'static, ()> {
    FIXTURE_SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn fixture(name: &str) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command.args([
        "--exact",
        name,
        "--ignored",
        "--nocapture",
        "--test-threads=1",
    ]);
    command
}

#[test]
fn finite_fixture_collects_both_streams_and_verifies_direct_exit() {
    let _fixture_guard = serial_fixture();
    let output =
        command::run_fixture(fixture("fixtures::normal"), Duration::from_secs(2), 4096).unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("fixture stdout"));
    assert!(String::from_utf8_lossy(&output.stderr).contains("fixture stderr"));
    output.require_success("run fixture").unwrap();
}

#[test]
fn nonzero_direct_exit_is_preserved_with_complete_diagnostics() {
    let _fixture_guard = serial_fixture();
    let output =
        command::run_fixture(fixture("fixtures::nonzero"), Duration::from_secs(2), 4096).unwrap();
    assert_eq!(output.status.code(), Some(7));
    assert!(String::from_utf8_lossy(&output.stderr).contains("fixture nonzero"));
    assert!(
        output
            .failure_message("fixture operation")
            .contains("fixture nonzero")
    );
    assert!(output.require_success("fixture operation").is_err());
}

#[test]
fn stdout_overflow_is_an_error_never_a_truncated_complete_result() {
    let _fixture_guard = serial_fixture();
    let error = command::run_fixture(
        fixture("fixtures::stdout_overflow"),
        Duration::from_secs(2),
        4096,
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("stdout exceeded"));
    assert!(error.to_string().contains("output is incomplete"));
    assert!(!error.to_string().contains("ownership unresolved"));
}

#[test]
fn stderr_overflow_is_an_error_never_a_truncated_complete_result() {
    let _fixture_guard = serial_fixture();
    let error = command::run_fixture(
        fixture("fixtures::stderr_overflow"),
        Duration::from_secs(2),
        4096,
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("stderr exceeded"));
    assert!(!error.to_string().contains("ownership unresolved"));
}

#[test]
fn eof_while_direct_child_is_alive_is_not_success() {
    let _fixture_guard = serial_fixture();
    let before = Instant::now();
    let error = command::run_fixture(
        fixture("fixtures::alive_after_eof"),
        Duration::from_secs(2),
        4096,
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(!error.to_string().contains("ownership unresolved"));
    assert!(before.elapsed() < Duration::from_secs(4));
}

#[test]
fn reaped_child_with_an_open_pipe_writer_fails_without_waiting_for_that_writer() {
    let _fixture_guard = serial_fixture();
    let before = Instant::now();
    let error = command::run_fixture_with_held_writer(
        fixture("fixtures::normal"),
        Duration::from_millis(500),
        4096,
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(!error.to_string().contains("ownership unresolved"));
    assert!(before.elapsed() < Duration::from_secs(2));
}

#[test]
fn invalid_limits_are_refused_before_fixture_launch() {
    let _fixture_guard = serial_fixture();
    assert!(command::run_fixture(fixture("fixtures::normal"), Duration::ZERO, 4096).is_err());
    assert!(command::run_fixture(fixture("fixtures::normal"), Duration::from_secs(1), 0).is_err());
    assert!(
        command::run_fixture(fixture("fixtures::normal"), Duration::from_secs(1), 65537).is_err()
    );
    // Refer to the closed production entrypoint without executing launchctl.
    let _fixed_entrypoint: fn(
        [&'static str; 0],
        Duration,
        usize,
    ) -> io::Result<command::CommandOutput> = command::run;
}

#[test]
fn unsafe_sigchld_policy_is_refused_in_an_isolated_finite_fixture() {
    let _fixture_guard = serial_fixture();
    let output = command::run_fixture(
        fixture("fixtures::unsafe_sigchld_policy"),
        Duration::from_secs(2),
        4096,
    )
    .unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("unsafe policy refused"));
}

mod fixtures {
    use super::{command, fixture};
    use std::{io::Write, time::Duration};

    #[test]
    #[ignore = "finite subprocess fixture invoked only by the collector tests"]
    fn normal() {
        println!("fixture stdout");
        eprintln!("fixture stderr");
        std::process::exit(0);
    }

    #[test]
    #[ignore = "finite subprocess fixture invoked only by the collector tests"]
    fn nonzero() {
        eprintln!("fixture nonzero");
        std::process::exit(7);
    }

    #[test]
    #[ignore = "finite subprocess fixture invoked only by the collector tests"]
    fn stdout_overflow() {
        let _ = std::io::stdout().lock().write_all(&[b'x'; 16384]);
        std::process::exit(0);
    }

    #[test]
    #[ignore = "finite subprocess fixture invoked only by the collector tests"]
    fn stderr_overflow() {
        let _ = std::io::stderr().lock().write_all(&[b'x'; 16384]);
        std::process::exit(0);
    }

    #[test]
    #[ignore = "finite direct-child fixture; no descendants are spawned"]
    fn alive_after_eof() {
        // These are only this disposable fixture's stdout/stderr descriptors.
        unsafe {
            libc::close(libc::STDOUT_FILENO);
            libc::close(libc::STDERR_FILENO);
        }
        std::thread::sleep(Duration::from_secs(5));
        std::process::exit(0);
    }

    #[test]
    #[ignore = "signal mutation is confined to this finite disposable fixture"]
    fn unsafe_sigchld_policy() {
        let mut original: libc::sigaction = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::sigaction(libc::SIGCHLD, std::ptr::null(), &mut original) },
            0
        );
        let mut ignored: libc::sigaction = unsafe { std::mem::zeroed() };
        ignored.sa_sigaction = libc::SIG_IGN;
        assert_eq!(unsafe { libc::sigemptyset(&mut ignored.sa_mask) }, 0);
        assert_eq!(
            unsafe { libc::sigaction(libc::SIGCHLD, &ignored, std::ptr::null_mut()) },
            0
        );
        let result =
            command::run_fixture(fixture("fixtures::normal"), Duration::from_secs(1), 4096);
        assert_eq!(
            unsafe { libc::sigaction(libc::SIGCHLD, &original, std::ptr::null_mut()) },
            0
        );
        assert_eq!(
            result.unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        println!("unsafe policy refused");
        std::process::exit(0);
    }
}
