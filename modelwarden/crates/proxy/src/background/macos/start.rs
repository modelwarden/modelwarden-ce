//! Non-forcing Start decisions over a bounded successful launchctl print.
//!
//! This recognizes a narrow human-readable service envelope, not a stable
//! launchd protocol. Unknown output is refusal; native compatibility remains
//! a qualification requirement. Retained path checks and native calls stay with
//! the caller. A concurrent start is harmless because kickstart omits `-k`.

use std::io;

const MAX_PRINT_BYTES: usize = 64 * 1024;
const MAX_PRINT_LINES: usize = 4096;
const MAX_DEPTH: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ServiceState {
    Running,
    Stopped,
}

pub(super) fn ensure_started(
    domain: &str,
    target: &str,
    agent_path: &str,
    query: impl FnOnce() -> io::Result<Option<Vec<u8>>>,
    mut run: impl FnMut(&[&str]) -> io::Result<()>,
) -> io::Result<()> {
    match query()? {
        None => run(&["bootstrap", domain, agent_path]),
        Some(bytes) if is_running(&bytes, target)? => Ok(()),
        Some(_) => run(&["kickstart", target]),
    }
}

/// The Start caller must use the same strict classifier for final readback.
pub(super) fn is_running(bytes: &[u8], target: &str) -> io::Result<bool> {
    service_state(bytes, target).map(|state| state == ServiceState::Running)
}

/// Only this exact bounded GUI-service absence profile can authorize bootstrap.
/// A spawn error, unrelated diagnostic or future native variant is not absence.
pub(super) fn service_missing(
    exit_code: Option<i32>,
    stdout: &[u8],
    stderr: &[u8],
    domain: &str,
    target: &str,
) -> bool {
    if exit_code != Some(113) || !stdout.is_empty() || stderr.len() > MAX_PRINT_BYTES {
        return false;
    }
    let Some(uid) = domain.strip_prefix("gui/") else {
        return false;
    };
    let Ok(parsed_uid) = uid.parse::<u32>() else {
        return false;
    };
    if parsed_uid == 0 || parsed_uid.to_string() != uid {
        return false;
    }
    let prefix = format!("{domain}/");
    let Some(label) = target.strip_prefix(&prefix) else {
        return false;
    };
    if label.is_empty()
        || !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return false;
    }
    let expected = format!("Could not find service \"{label}\" in domain for user gui: {uid}");
    let Ok(stderr) = std::str::from_utf8(stderr) else {
        return false;
    };
    stderr == expected || stderr.strip_suffix('\n') == Some(expected.as_str())
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn service_state(bytes: &[u8], target: &str) -> io::Result<ServiceState> {
    if bytes.is_empty() || bytes.len() > MAX_PRINT_BYTES {
        return Err(invalid("LaunchAgent print is empty or exceeds its bound"));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| invalid("LaunchAgent print is not UTF-8"))?;
    if text.contains('\0') {
        return Err(invalid("LaunchAgent print contains NUL"));
    }
    let mut lines = text.lines();
    let expected = format!("{target} = {{");
    if lines.next() != Some(expected.as_str()) {
        return Err(invalid(
            "LaunchAgent print has an unexpected service envelope",
        ));
    }
    // Record the opening line's indentation. A list value containing a bare
    // brace at deeper indentation cannot close a structural section and turn
    // its later fields into direct service state/PID observations.
    let mut openings = vec![0usize];
    let mut state = None;
    let mut pid = None;
    let mut closed = false;
    for (index, line) in lines.enumerate() {
        if index >= MAX_PRINT_LINES - 1 {
            return Err(invalid("LaunchAgent print exceeds its line bound"));
        }
        let value = line.trim();
        if value.is_empty() {
            continue;
        }
        if closed {
            return Err(invalid(
                "LaunchAgent print has data after its service envelope",
            ));
        }
        let indentation = line
            .bytes()
            .take_while(|byte| matches!(*byte, b' ' | b'\t'))
            .count();
        let opening = *openings.last().expect("open service envelope");
        if value == "}" {
            if indentation != opening {
                return Err(invalid("LaunchAgent print has an ambiguous closing brace"));
            }
            openings.pop();
            closed = openings.is_empty();
            continue;
        }
        if indentation <= opening {
            return Err(invalid("LaunchAgent print has ambiguous field placement"));
        }
        if let Some((key, field)) = value.split_once('=') {
            let key = key.trim();
            let field = field.trim();
            if openings.len() == 1 {
                match key {
                    "state" => {
                        if state.is_some() {
                            return Err(invalid("LaunchAgent print repeats direct state"));
                        }
                        state = Some(match field {
                            "running" => ServiceState::Running,
                            "not running" => ServiceState::Stopped,
                            _ => return Err(invalid("LaunchAgent print has unknown direct state")),
                        });
                    }
                    "pid" => {
                        if pid.is_some()
                            || field.is_empty()
                            || !field.bytes().all(|byte| byte.is_ascii_digit())
                        {
                            return Err(invalid(
                                "LaunchAgent print has duplicate or malformed direct PID",
                            ));
                        }
                        pid = Some(
                            field
                                .parse::<u32>()
                                .map_err(|_| invalid("LaunchAgent print PID exceeds its bound"))?,
                        );
                    }
                    _ => {}
                }
            }
            if field == "{" {
                if key.is_empty() || openings.len() >= MAX_DEPTH {
                    return Err(invalid("LaunchAgent print exceeds its section bound"));
                }
                openings.push(indentation);
            }
        }
    }
    if !closed {
        return Err(invalid(
            "LaunchAgent print has an incomplete service envelope",
        ));
    }
    match (state, pid) {
        (Some(ServiceState::Running), Some(pid)) if pid > 0 => Ok(ServiceState::Running),
        (Some(ServiceState::Stopped), None | Some(0)) => Ok(ServiceState::Stopped),
        _ => Err(invalid(
            "LaunchAgent print has incomplete or conflicting direct state/PID",
        )),
    }
}
