//! Bounded direct-child control for the fixed, trusted `/bin/launchctl`.
//!
//! This is not a Darwin descendant-containment backend. A writer keeping a
//! captured pipe open after launchctl exits causes bounded failure, not success.
//! The runner must be the sole wait owner and SIGCHLD policy must stay stable.
//! Read-only policy checks reject automatic reaping; they cannot exclude a
//! concurrent foreign waiter or foreign signal-policy change inside this process.
use std::{
    ffi::OsStr,
    io::{self, Read},
    os::fd::AsRawFd,
    process::{Child, Command, ExitStatus, Stdio},
    sync::{Mutex, MutexGuard, TryLockError},
    time::{Duration, Instant},
};

const LAUNCHCTL: &str = "/bin/launchctl";
const POLL_INTERVAL: Duration = Duration::from_millis(10);
const MAX_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_STREAM_BYTES: usize = 64 * 1024;

// No reaper thread, retry, or numeric-PID signal is attached to these owners.
// If wait ownership became uncertain, even later polling could reap a PID that
// another component already consumed. Keep the original Child and refuse reuse.
static UNRESOLVED_CHILDREN: Mutex<Vec<Child>> = Mutex::new(Vec::new());
static RUN_GATE: Mutex<()> = Mutex::new(());

#[derive(Debug)]
pub(super) struct CommandOutput {
    pub(super) status: ExitStatus,
    pub(super) stdout: Vec<u8>,
    pub(super) stderr: Vec<u8>,
}

pub(super) fn run<I, S>(
    arguments: I,
    timeout: Duration,
    maximum: usize,
) -> io::Result<CommandOutput>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut command = Command::new(LAUNCHCTL);
    command.args(arguments);
    run_command(command, timeout, maximum)
}

fn require_no_unresolved() -> io::Result<()> {
    let retained = UNRESOLVED_CHILDREN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if retained.is_empty() {
        Ok(())
    } else {
        Err(io::Error::other(
            "launchctl runner disabled: unresolved direct-child ownership is retained; restart the owning process",
        ))
    }
}

struct Deadlines {
    work: Instant,
    terminal: Instant,
}

impl Deadlines {
    fn new(timeout: Duration) -> io::Result<Self> {
        if timeout.is_zero() || timeout > MAX_TIMEOUT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "launchctl timeout must be greater than zero and at most 120 seconds",
            ));
        }
        let now = Instant::now();
        let terminal = now.checked_add(timeout).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "launchctl deadline overflow")
        })?;
        let reserve = (timeout / 5).min(Duration::from_secs(1));
        Ok(Self {
            work: terminal - reserve,
            terminal,
        })
    }
}

fn work_remaining(deadline: Instant) -> io::Result<Duration> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "launchctl command or captured pipe exceeded its work deadline",
        ))
    } else {
        Ok(remaining)
    }
}

fn acquire_gate(gate: &Mutex<()>, deadline: Instant) -> io::Result<MutexGuard<'_, ()>> {
    loop {
        let remaining = work_remaining(deadline)?;
        match gate.try_lock() {
            Ok(guard) => return Ok(guard),
            Err(TryLockError::Poisoned(_)) => {
                return Err(io::Error::other(
                    "launchctl runner disabled: ownership gate is poisoned",
                ));
            }
            Err(TryLockError::WouldBlock) => {
                std::thread::sleep(remaining.min(POLL_INTERVAL));
            }
        }
    }
}

fn validate_wait_policy(handler: usize, flags: libc::c_int) -> io::Result<()> {
    if handler == libc::SIG_IGN || flags & libc::SA_NOCLDWAIT != 0 {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "launchctl direct-child ownership requires SIGCHLD without automatic reaping",
        ))
    } else {
        Ok(())
    }
}

fn verify_process_wait_policy() -> io::Result<()> {
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    if unsafe { libc::sigaction(libc::SIGCHLD, std::ptr::null(), &mut action) } != 0 {
        return Err(io::Error::last_os_error());
    }
    validate_wait_policy(action.sa_sigaction, action.sa_flags)
}

fn run_command(
    mut command: Command,
    timeout: Duration,
    maximum: usize,
) -> io::Result<CommandOutput> {
    if maximum == 0 || maximum > MAX_STREAM_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "launchctl stream limit must be between 1 and 65536 bytes",
        ));
    }
    // Setup, collection, and terminal cleanup share this original budget.
    let deadlines = Deadlines::new(timeout)?;
    // Serialize check-through-cleanup so a caller cannot pass the quarantine
    // check and spawn after a concurrent caller makes ownership uncertain.
    let _run_guard = acquire_gate(&RUN_GATE, deadlines.work)?;
    require_no_unresolved()?;
    verify_process_wait_policy()?;
    work_remaining(deadlines.work)?;
    let child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear()
        .spawn()?;
    let mut owner = ChildOwner::new(child);
    let stdout = owner.process.as_mut().and_then(|child| child.stdout.take());
    let stderr = owner.process.as_mut().and_then(|child| child.stderr.take());
    let (Some(stdout), Some(stderr)) = (stdout, stderr) else {
        return Err(finish_error(
            owner,
            io::Error::other("launchctl captured pipe is absent"),
            deadlines.terminal,
        ));
    };
    collect(owner, stdout, stderr, maximum, deadlines)
}

trait DirectChild: Sized {
    fn verify_wait_policy(&self) -> io::Result<()>;
    fn poll_exit(&mut self) -> io::Result<Option<ExitStatus>>;
    fn terminate(&mut self) -> io::Result<()>;
    fn retain_unresolved(self);
}

impl DirectChild for Child {
    fn verify_wait_policy(&self) -> io::Result<()> {
        verify_process_wait_policy()
    }

    fn poll_exit(&mut self) -> io::Result<Option<ExitStatus>> {
        verify_process_wait_policy()?;
        self.try_wait()
    }

    fn terminate(&mut self) -> io::Result<()> {
        self.kill()
    }

    fn retain_unresolved(self) {
        UNRESOLVED_CHILDREN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(self);
    }
}

struct ChildOwner<P: DirectChild> {
    process: Option<P>,
    status: Option<ExitStatus>,
    wait_uncertain: bool,
    termination_attempted: bool,
}

impl<P: DirectChild> ChildOwner<P> {
    fn new(process: P) -> Self {
        Self {
            process: Some(process),
            status: None,
            wait_uncertain: false,
            termination_attempted: false,
        }
    }

    fn poll_exit(&mut self) -> io::Result<Option<ExitStatus>> {
        if self.status.is_some() {
            return Ok(self.status);
        }
        if self.wait_uncertain {
            return Err(io::Error::other("direct-child wait ownership is uncertain"));
        }
        match self
            .process
            .as_mut()
            .expect("owned direct child")
            .poll_exit()
        {
            Ok(status) => {
                self.status = status;
                Ok(status)
            }
            Err(error) => {
                self.wait_uncertain = true;
                Err(error)
            }
        }
    }
}

impl<P: DirectChild> Drop for ChildOwner<P> {
    fn drop(&mut self) {
        if self.status.is_none()
            && let Some(process) = self.process.take()
        {
            process.retain_unresolved();
        }
    }
}

struct Capture<R> {
    reader: Option<R>,
    bytes: Vec<u8>,
}

impl<R: Read + AsRawFd> Capture<R> {
    fn new(reader: R) -> Self {
        Self {
            reader: Some(reader),
            bytes: Vec::new(),
        }
    }

    fn make_nonblocking(&self, deadline: Instant) -> io::Result<()> {
        work_remaining(deadline)?;
        let fd = self.reader.as_ref().expect("captured pipe").as_raw_fd();
        // These descriptors are owned pipe readers, never arbitrary paths.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let checked = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if checked < 0 {
            return Err(io::Error::last_os_error());
        }
        if checked & libc::O_NONBLOCK == 0 {
            return Err(io::Error::other("captured pipe did not become nonblocking"));
        }
        work_remaining(deadline)?;
        Ok(())
    }

    fn read_once(&mut self, maximum: usize, label: &str) -> io::Result<bool> {
        let Some(reader) = self.reader.as_mut() else {
            return Ok(false);
        };
        let mut buffer = [0u8; 4096];
        let remaining = maximum.saturating_sub(self.bytes.len());
        // Read one extra byte to distinguish exactly-at-cap from truncation.
        let amount = (remaining + 1).min(buffer.len());
        match reader.read(&mut buffer[..amount]) {
            Ok(0) => {
                self.reader = None;
                Ok(true)
            }
            Ok(count) if count > remaining => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("launchctl {label} exceeded its {maximum}-byte cap; output is incomplete"),
            )),
            Ok(count) => {
                self.bytes.extend_from_slice(&buffer[..count]);
                Ok(true)
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }

    fn poll_fd(&self) -> libc::pollfd {
        libc::pollfd {
            fd: self.reader.as_ref().map_or(-1, AsRawFd::as_raw_fd),
            events: libc::POLLIN,
            revents: 0,
        }
    }
}

fn collect<P, O, E>(
    mut owner: ChildOwner<P>,
    stdout: O,
    stderr: E,
    maximum: usize,
    deadlines: Deadlines,
) -> io::Result<CommandOutput>
where
    P: DirectChild,
    O: Read + AsRawFd,
    E: Read + AsRawFd,
{
    let mut stdout = Capture::new(stdout);
    let mut stderr = Capture::new(stderr);
    let result = (|| {
        stdout.make_nonblocking(deadlines.work)?;
        stderr.make_nonblocking(deadlines.work)?;
        loop {
            work_remaining(deadlines.work)?;
            let status = owner.poll_exit()?;
            let stdout_progress = stdout.read_once(maximum, "stdout")?;
            work_remaining(deadlines.work)?;
            let stderr_progress = stderr.read_once(maximum, "stderr")?;
            work_remaining(deadlines.work)?;
            if let Some(status) = status
                && stdout.reader.is_none()
                && stderr.reader.is_none()
            {
                return Ok(status);
            }
            if stdout_progress || stderr_progress {
                continue;
            }
            let remaining = work_remaining(deadlines.work)?;
            let mut descriptors = [stdout.poll_fd(), stderr.poll_fd()];
            let wait = remaining.min(POLL_INTERVAL);
            // Round down so poll never requests time outside the work budget.
            let millis = wait.as_millis() as libc::c_int;
            let ready = unsafe {
                libc::poll(
                    descriptors.as_mut_ptr(),
                    descriptors.len() as libc::nfds_t,
                    millis,
                )
            };
            if ready < 0 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
            if descriptors
                .iter()
                .any(|fd| fd.revents & libc::POLLNVAL != 0)
            {
                return Err(io::Error::other("launchctl captured pipe became invalid"));
            }
        }
    })();
    // Drop read ends before error cleanup. Never wait for an unrelated writer.
    stdout.reader = None;
    stderr.reader = None;
    match result {
        Ok(status) => Ok(CommandOutput {
            status,
            stdout: stdout.bytes,
            stderr: stderr.bytes,
        }),
        Err(primary) => Err(finish_error(owner, primary, deadlines.terminal)),
    }
}

fn finish_error<P: DirectChild>(
    mut owner: ChildOwner<P>,
    primary: io::Error,
    deadline: Instant,
) -> io::Error {
    let mut notes = Vec::new();
    if owner.status.is_none() && !owner.wait_uncertain && !owner.termination_attempted {
        // A fresh Child, or a successful None wait, still owns an unreaped PID.
        // One nonwaiting termination is allowed even if setup overran budget.
        match owner
            .process
            .as_ref()
            .expect("owned direct child")
            .verify_wait_policy()
        {
            Ok(()) => {
                owner.termination_attempted = true;
                if let Err(error) = owner
                    .process
                    .as_mut()
                    .expect("owned direct child")
                    .terminate()
                {
                    notes.push(format!("direct-child termination failed: {error}"));
                }
            }
            Err(error) => {
                owner.wait_uncertain = true;
                notes.push(format!(
                    "termination withheld: direct-child wait policy is unsafe or unknown: {error}"
                ));
            }
        }
    }
    while owner.status.is_none() && !owner.wait_uncertain && Instant::now() < deadline {
        match owner.poll_exit() {
            Ok(Some(_)) => break,
            Ok(None) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                std::thread::sleep(remaining.min(POLL_INTERVAL));
            }
            Err(error) => notes.push(format!("direct-child cleanup wait failed: {error}")),
        }
    }
    if owner.status.is_none() {
        notes.push(
            "direct-child ownership unresolved; original owner retained and launchctl runner disabled"
                .to_owned(),
        );
    }
    if notes.is_empty() {
        primary
    } else {
        io::Error::new(
            primary.kind(),
            format!("{primary}; cleanup: {}", notes.join("; ")),
        )
    }
}

impl CommandOutput {
    pub(super) fn require_success(self, operation: &str) -> io::Result<()> {
        if self.status.success() {
            Ok(())
        } else {
            Err(io::Error::other(self.failure_message(operation)))
        }
    }

    pub(super) fn failure_message(&self, operation: &str) -> String {
        let detail = if self.stderr.is_empty() {
            String::from_utf8_lossy(&self.stdout)
        } else {
            String::from_utf8_lossy(&self.stderr)
        };
        let detail = detail.trim();
        if detail.is_empty() {
            format!("could not {operation} (status {})", self.status)
        } else {
            format!("could not {operation} (status {}): {detail}", self.status)
        }
    }
}

#[cfg(test)]
#[allow(
    dead_code,
    reason = "used by tests/macos_command_test.rs, which includes this file via #[path]; the lib's own macOS test build does not call it"
)]
pub(super) fn run_fixture(
    command: Command,
    timeout: Duration,
    maximum: usize,
) -> io::Result<CommandOutput> {
    run_command(command, timeout, maximum)
}

#[cfg(test)]
#[allow(
    dead_code,
    reason = "used by tests/macos_command_test.rs, which includes this file via #[path]; the lib's own macOS test build does not call it"
)]
pub(super) fn run_fixture_with_held_writer(
    mut command: Command,
    timeout: Duration,
    maximum: usize,
) -> io::Result<CommandOutput> {
    use std::{fs::File, os::fd::FromRawFd};

    let deadlines = Deadlines::new(timeout)?;
    let _run_guard = acquire_gate(&RUN_GATE, deadlines.work)?;
    require_no_unresolved()?;
    verify_process_wait_policy()?;
    work_remaining(deadlines.work)?;
    let mut descriptors = [-1; 2];
    if unsafe { libc::pipe(descriptors.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let reader = unsafe { File::from_raw_fd(descriptors[0]) };
    let writer = unsafe { File::from_raw_fd(descriptors[1]) };
    for fd in descriptors {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    // The controller owns the extra writer. No orphaned descendant is created.
    let held_writer = writer.try_clone()?;
    let child = command
        .stdin(Stdio::null())
        .stdout(Stdio::from(writer))
        .stderr(Stdio::piped())
        .env_clear()
        .spawn()?;
    let mut owner = ChildOwner::new(child);
    let Some(stderr) = owner.process.as_mut().and_then(|child| child.stderr.take()) else {
        return Err(finish_error(
            owner,
            io::Error::other("fixture stderr pipe is absent"),
            deadlines.terminal,
        ));
    };
    let result = collect(owner, reader, stderr, maximum, deadlines);
    drop(held_writer);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        collections::VecDeque,
        os::unix::{net::UnixStream, process::ExitStatusExt},
        sync::Arc,
    };

    #[derive(Default)]
    struct CallLedger {
        polls: usize,
        terminations: usize,
        retained: usize,
    }

    struct FixtureChild {
        ledger: Arc<Mutex<CallLedger>>,
        exits: VecDeque<io::Result<Option<ExitStatus>>>,
        terminate_error: bool,
        wait_policy_error: bool,
    }

    impl DirectChild for FixtureChild {
        fn verify_wait_policy(&self) -> io::Result<()> {
            if self.wait_policy_error {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "fixture unsafe wait policy",
                ))
            } else {
                Ok(())
            }
        }

        fn poll_exit(&mut self) -> io::Result<Option<ExitStatus>> {
            self.ledger.lock().unwrap().polls += 1;
            self.exits.pop_front().unwrap_or(Ok(None))
        }

        fn terminate(&mut self) -> io::Result<()> {
            self.ledger.lock().unwrap().terminations += 1;
            if self.terminate_error {
                Err(io::Error::other("fixture termination error"))
            } else {
                Ok(())
            }
        }

        fn retain_unresolved(self) {
            self.ledger.lock().unwrap().retained += 1;
        }
    }

    fn fixture_owner(
        exits: Vec<io::Result<Option<ExitStatus>>>,
    ) -> (ChildOwner<FixtureChild>, Arc<Mutex<CallLedger>>) {
        let ledger = Arc::new(Mutex::new(CallLedger::default()));
        let owner = ChildOwner::new(FixtureChild {
            ledger: Arc::clone(&ledger),
            exits: exits.into(),
            terminate_error: false,
            wait_policy_error: false,
        });
        (owner, ledger)
    }

    fn exited() -> io::Result<Option<ExitStatus>> {
        Ok(Some(ExitStatus::from_raw(0)))
    }

    #[test]
    fn expired_cleanup_attempts_one_termination_and_retains_without_waiting() {
        let (owner, ledger) = fixture_owner(vec![]);
        let error = finish_error(
            owner,
            io::Error::new(io::ErrorKind::TimedOut, "primary timeout"),
            Instant::now(),
        );
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(error.to_string().starts_with("primary timeout; cleanup:"));
        assert!(error.to_string().contains("original owner retained"));
        let ledger = ledger.lock().unwrap();
        assert_eq!(ledger.terminations, 1);
        assert_eq!(ledger.polls, 0);
        assert_eq!(ledger.retained, 1);
    }

    #[test]
    fn wait_ownership_error_never_signals_or_polls_again() {
        let (mut owner, ledger) =
            fixture_owner(vec![Err(io::Error::from_raw_os_error(libc::ECHILD))]);
        let primary = owner.poll_exit().unwrap_err();
        let error = finish_error(owner, primary, Instant::now() + Duration::from_secs(1));
        assert!(error.to_string().contains("original owner retained"));
        let ledger = ledger.lock().unwrap();
        assert_eq!(ledger.polls, 1);
        assert_eq!(ledger.terminations, 0);
        assert_eq!(ledger.retained, 1);
    }

    #[test]
    fn reaped_child_is_never_signaled_when_pipe_collection_fails() {
        let (mut owner, ledger) = fixture_owner(vec![exited()]);
        assert!(owner.poll_exit().unwrap().is_some());
        let error = finish_error(
            owner,
            io::Error::new(io::ErrorKind::TimedOut, "pipe remained open"),
            Instant::now(),
        );
        assert_eq!(error.to_string(), "pipe remained open");
        let ledger = ledger.lock().unwrap();
        assert_eq!(ledger.polls, 1);
        assert_eq!(ledger.terminations, 0);
        assert_eq!(ledger.retained, 0);
    }

    #[test]
    fn termination_error_preserves_primary_even_when_exit_is_then_verified() {
        let (mut owner, ledger) = fixture_owner(vec![exited()]);
        owner.process.as_mut().unwrap().terminate_error = true;
        let error = finish_error(
            owner,
            io::Error::new(io::ErrorKind::InvalidData, "primary output overflow"),
            Instant::now() + Duration::from_secs(1),
        );
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(
            error
                .to_string()
                .starts_with("primary output overflow; cleanup:")
        );
        assert!(error.to_string().contains("fixture termination error"));
        assert!(!error.to_string().contains("ownership unresolved"));
        let ledger = ledger.lock().unwrap();
        assert_eq!(ledger.terminations, 1);
        assert_eq!(ledger.polls, 1);
        assert_eq!(ledger.retained, 0);
    }

    #[test]
    fn cleanup_wait_error_preserves_primary_and_retains_owner() {
        let (owner, ledger) = fixture_owner(vec![Err(io::Error::other("fixture wait error"))]);
        let error = finish_error(
            owner,
            io::Error::new(io::ErrorKind::InvalidData, "primary overflow"),
            Instant::now() + Duration::from_secs(1),
        );
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("fixture wait error"));
        assert!(error.to_string().contains("ownership unresolved"));
        let ledger = ledger.lock().unwrap();
        assert_eq!(ledger.terminations, 1);
        assert_eq!(ledger.polls, 1);
        assert_eq!(ledger.retained, 1);
    }

    struct ErrorReader(UnixStream);

    impl AsRawFd for ErrorReader {
        fn as_raw_fd(&self) -> std::os::fd::RawFd {
            self.0.as_raw_fd()
        }
    }

    impl Read for ErrorReader {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "fixture read error",
            ))
        }
    }

    #[test]
    fn collector_read_failure_uses_the_same_checked_direct_child_cleanup() {
        let (stdout, _stdout_writer) = UnixStream::pair().unwrap();
        let (stderr, _stderr_writer) = UnixStream::pair().unwrap();
        let (owner, ledger) = fixture_owner(vec![Ok(None), exited()]);
        let error = collect(
            owner,
            ErrorReader(stdout),
            stderr,
            16,
            Deadlines::new(Duration::from_secs(1)).unwrap(),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(error.to_string(), "fixture read error");
        let ledger = ledger.lock().unwrap();
        assert_eq!(ledger.polls, 2);
        assert_eq!(ledger.terminations, 1);
        assert_eq!(ledger.retained, 0);
    }

    #[test]
    fn interrupted_owner_drop_retains_without_unbounded_cleanup_or_signal() {
        let (owner, ledger) = fixture_owner(vec![]);
        drop(owner);
        let ledger = ledger.lock().unwrap();
        assert_eq!(ledger.polls, 0);
        assert_eq!(ledger.terminations, 0);
        assert_eq!(ledger.retained, 1);
    }

    #[test]
    fn cleanup_reservation_is_inside_the_original_budget() {
        let before = Instant::now();
        let deadlines = Deadlines::new(Duration::from_secs(5)).unwrap();
        assert!(deadlines.work < deadlines.terminal);
        assert_eq!(
            deadlines.terminal.duration_since(deadlines.work),
            Duration::from_secs(1)
        );
        assert!(deadlines.terminal.duration_since(before) >= Duration::from_secs(5));
        assert!(Deadlines::new(Duration::ZERO).is_err());
        assert!(Deadlines::new(Duration::from_secs(121)).is_err());
    }

    #[test]
    fn ownership_gate_contention_obeys_deadline_without_spawn_or_worker() {
        let gate = Mutex::new(());
        let _held = gate.lock().unwrap();
        let before = Instant::now();
        let error = acquire_gate(&gate, before + Duration::from_millis(30)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(before.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn automatic_reaping_policy_is_refused_without_mutating_signals() {
        assert!(validate_wait_policy(libc::SIG_DFL, 0).is_ok());
        assert_eq!(
            validate_wait_policy(libc::SIG_IGN, 0).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(validate_wait_policy(libc::SIG_DFL, libc::SA_NOCLDWAIT).is_err());
    }

    #[test]
    fn unsafe_cleanup_wait_policy_retains_without_signal_or_wait() {
        let (mut owner, ledger) = fixture_owner(vec![exited()]);
        owner.process.as_mut().unwrap().wait_policy_error = true;
        let error = finish_error(
            owner,
            io::Error::new(io::ErrorKind::TimedOut, "primary timeout"),
            Instant::now() + Duration::from_secs(1),
        );
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(error.to_string().contains("termination withheld"));
        assert!(error.to_string().contains("ownership unresolved"));
        let ledger = ledger.lock().unwrap();
        assert_eq!(ledger.polls, 0);
        assert_eq!(ledger.terminations, 0);
        assert_eq!(ledger.retained, 1);
    }
}
