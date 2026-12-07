//! Bounded orderly cleanup of an MCP server's managed Unix process group.
//!
//! This is a partial macOS lifecycle mechanism, not descendant containment.
//! A server can escape with setsid/setpgid, and gateway death has no group
//! kill-on-close guarantee. The caller owns captured-pipe reader tasks.
//!
//! This module must be the sole wait owner. SIGCHLD must not be automatically
//! reaped, and its policy must stay stable. Read-only checks cannot exclude a
//! concurrent foreign waiter or policy change inside the gateway process.
//! Never poll wait before the final group signal: the unreaped leader reserves
//! the PID/PGID against reuse. Once waiting starts, no further signal is allowed.

use std::{
    collections::BTreeMap,
    io,
    process::{ExitStatus, Stdio},
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

use tokio::{
    process::{Child, ChildStdin, ChildStdout, Command},
    time::Instant,
};

const MAX_CLEANUP: Duration = Duration::from_secs(3);
const TERM_GRACE: Duration = Duration::from_millis(250);
const GROUP_POLL: Duration = Duration::from_millis(5);

static UNRESOLVED: OnceLock<Arc<Registry>> = OnceLock::new();

#[derive(Debug, Default)]
struct Registry {
    children: Mutex<Vec<RetainedChild>>,
}

#[derive(Debug)]
struct RetainedChild {
    // These owners are never polled, signaled or dropped by production code.
    // An id after uncertain wait is diagnostic only, not signal authority.
    child: Option<Child>,
    leader: libc::pid_t,
    wait_started: bool,
    reason: String,
}

impl Registry {
    fn require_empty(&self) -> io::Result<std::sync::MutexGuard<'_, Vec<RetainedChild>>> {
        let children = self.children.lock().map_err(|_| {
            io::Error::other("Mac MCP group ownership registry is poisoned; launch refused")
        })?;
        if let Some(first) = children.first() {
            return Err(io::Error::other(format!(
                "Mac MCP group launch refused: {} unresolved owners retained; first leader {}, diagnostic child id {:?}, wait started {}: {}",
                children.len(),
                first.leader,
                first.child.as_ref().and_then(Child::id),
                first.wait_started,
                first.reason
            )));
        }
        Ok(children)
    }

    /// Reap any already-exited retained direct children without sending new
    /// numeric signals, and drop entries whose managed process group is now
    /// provably absent (`ESRCH`). Returns the count of still-unresolved entries.
    fn prune_resolved(&self) -> usize {
        let mut children = self
            .children
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        children.retain_mut(|entry| {
            if let Some(child) = entry.child.as_mut()
                && matches!(child.try_wait(), Ok(Some(_)))
            {
                entry.child = None;
            }
            if entry.child.is_none() && managed_group_absent(entry.leader).unwrap_or(false) {
                return false;
            }
            true
        });
        children.len()
    }

    fn retain(&self, child: RetainedChild) {
        self.children
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(child);
    }
}

#[derive(Clone, Debug)]
struct Failure {
    kind: io::ErrorKind,
    message: String,
}

impl Failure {
    fn error(&self) -> io::Error {
        io::Error::new(self.kind, self.message.clone())
    }
}

#[derive(Debug)]
pub(super) struct GroupChild {
    child: Option<Child>,
    leader: libc::pid_t,
    registry: Arc<Registry>,
    cleanup_deadline: Option<Instant>,
    term_attempted: bool,
    kill_attempted: bool,
    wait_started: bool,
    signal_authority: bool,
    // The leader exited inside its managed group but is still unreaped, so
    // its PID and the managed PGID stay reserved. Only the group is signalled.
    leader_exited: bool,
    reaped: bool,
    group_absent: bool,
    failure: Option<Failure>,
}

impl GroupChild {
    /// The environment is the caller's already-built minimal environment.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(super) fn spawn(
        command: &[String],
        environment: &BTreeMap<String, String>,
    ) -> io::Result<Self> {
        let registry = UNRESOLVED
            .get_or_init(|| Arc::new(Registry::default()))
            .clone();
        let remaining = registry.prune_resolved();
        if remaining > 0 {
            tracing::warn!(
                unresolved_count = remaining,
                "Mac MCP group registry still holds unresolved prior owners; continuing launch without global poison"
            );
        }
        Self::spawn_inner(command, environment, registry, false)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn spawn_with_registry(
        command: &[String],
        environment: &BTreeMap<String, String>,
        registry: Arc<Registry>,
    ) -> io::Result<Self> {
        Self::spawn_inner(command, environment, registry, true)
    }

    fn spawn_inner(
        command: &[String],
        environment: &BTreeMap<String, String>,
        registry: Arc<Registry>,
        enforce_empty: bool,
    ) -> io::Result<Self> {
        let Some(program) = command.first() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "MCP server command is empty",
            ));
        };
        // Hold the registry lock through spawn so quarantine and a future
        // launch cannot pass each other between the check and creation.
        let launch_guard = if enforce_empty {
            Some(registry.require_empty()?)
        } else {
            Some(
                registry
                    .children
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            )
        };
        verify_wait_policy()?;
        let mut command_builder = Command::new(program);
        command_builder
            .args(&command[1..])
            .env_clear()
            .envs(environment)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .process_group(0)
            .kill_on_drop(true);
        let child = command_builder.spawn()?;
        let leader = child
            .id()
            .and_then(|id| libc::pid_t::try_from(id).ok())
            .unwrap_or(0);
        drop(launch_guard);
        let mut owner = Self {
            child: Some(child),
            leader,
            registry,
            cleanup_deadline: None,
            term_attempted: false,
            kill_attempted: false,
            wait_started: false,
            signal_authority: leader > 0 && leader != unsafe { libc::getpid() },
            leader_exited: false,
            reaped: false,
            group_absent: false,
            failure: None,
        };
        if !owner.signal_authority {
            let error =
                io::Error::other("spawned MCP leader identity unavailable; custody retained");
            return Err(owner.fail(error));
        }
        Ok(owner)
    }

    pub(super) fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.child.as_mut()?.stdin.take()
    }

    pub(super) fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.child.as_mut()?.stdout.take()
    }

    /// Stops the managed group and reaps its direct child within one deadline.
    /// Success covers these operations only; it is not proof about escapees.
    /// The first deadline is retained and cannot be extended by repeat calls.
    pub(super) async fn cleanup(&mut self, deadline: Instant) -> io::Result<()> {
        if let Some(failure) = &self.failure {
            return Err(failure.error());
        }
        if self.reaped && self.group_absent {
            return Ok(());
        }
        let now = Instant::now();
        let deadline = *self
            .cleanup_deadline
            .get_or_insert(deadline.min(now + MAX_CLEANUP));
        let mut operation = CleanupOperation {
            owner: self,
            finished: false,
        };
        let result = operation.run(deadline).await;
        operation.finished = true;
        result.map_err(|error| operation.owner.fail(error))
    }

    fn verify_signal_authority(&mut self) -> io::Result<()> {
        if !self.signal_authority || self.wait_started || self.reaped {
            return Err(io::Error::other(
                "MCP leader cannot authorize further numeric signals",
            ));
        }
        if self.child.as_ref().and_then(Child::id) != u32::try_from(self.leader).ok() {
            self.signal_authority = false;
            return Err(io::Error::other(
                "MCP leader identity changed; no numeric signal permitted",
            ));
        }
        if let Err(error) = verify_wait_policy() {
            self.signal_authority = false;
            return Err(error);
        }
        // A held leader whose own group changed no longer authorizes the
        // originally selected managed-group operation. Fail closed.
        let group = unsafe { libc::getpgid(self.leader) };
        if group == self.leader {
            return Ok(());
        }
        if group < 0 {
            let error = io::Error::last_os_error();
            // Darwin answers getpgid() with ESRCH for an exited, unreaped
            // leader (a zombie), where Linux still reports its group. A
            // non-consuming wait proves that case; the leader can no longer
            // move, and its reserved PID keeps the managed PGID unreusable.
            if error.raw_os_error() == Some(libc::ESRCH)
                && leader_exited_unreaped(self.leader).unwrap_or(false)
            {
                self.leader_exited = true;
                return Ok(());
            }
            self.signal_authority = false;
            return Err(io::Error::new(
                error.kind(),
                format!("MCP leader group query failed; signal authority lost: {error}"),
            ));
        }
        self.signal_authority = false;
        Err(io::Error::other(
            "MCP leader moved out of its managed group; signal authority lost",
        ))
    }

    fn signal_group_and_leader(&mut self, signal: libc::c_int) -> io::Result<()> {
        if signal == libc::SIGTERM && self.term_attempted {
            return Err(io::Error::other(
                "MCP managed-group TERM was already attempted",
            ));
        }
        self.verify_signal_authority()?;
        if signal == libc::SIGKILL {
            self.kill_attempted = true;
        } else {
            self.term_attempted = true;
        }
        // The direct child is also targeted while its PID is reserved, because
        // it might have moved out of the originally assigned group itself.
        let group = send_signal(-self.leader, signal);
        // With the leader already exited, the reserved PGID can only name the
        // original group. ESRCH means no member is left; Darwin reports EPERM
        // when the only remaining members are zombies. Neither leaves anything
        // to signal, and the post-reap absence check still decides the result.
        let group = match group {
            Err(error)
                if self.leader_exited
                    && matches!(error.raw_os_error(), Some(libc::ESRCH | libc::EPERM)) =>
            {
                Ok(())
            }
            other => other,
        };
        let leader = if self.leader_exited {
            Ok(())
        } else {
            send_signal(self.leader, signal)
        };
        // An absent target before verified reap is not successful delivery or
        // a group-absence proof. Stop all later numeric signaling; the terminal
        // error retains custody. Only the post-reap diagnostic classifies ESRCH.
        if group
            .as_ref()
            .is_err_and(|error| error.raw_os_error() == Some(libc::ESRCH))
            || leader
                .as_ref()
                .is_err_and(|error| error.raw_os_error() == Some(libc::ESRCH))
        {
            self.signal_authority = false;
        }
        match (group, leader) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(io::Error::new(
                error.kind(),
                format!("MCP managed signal {signal} failed before verified reap: {error}"),
            )),
            (Err(primary), Err(secondary)) => Err(io::Error::new(
                primary.kind(),
                format!("{primary}; direct-child signal also failed: {secondary}"),
            )),
        }
    }

    fn accept_wait_result(&mut self, result: io::Result<ExitStatus>) -> io::Result<()> {
        match result {
            Ok(_status) => {
                self.reaped = true;
                self.signal_authority = false;
                // Tokio has recorded the terminal status: dropping this Child
                // no longer schedules a kill against a numeric PID.
                self.child.take();
                Ok(())
            }
            Err(error) => {
                self.signal_authority = false;
                Err(io::Error::new(
                    error.kind(),
                    format!("MCP direct-child wait failed: {error}"),
                ))
            }
        }
    }

    fn fail(&mut self, primary: io::Error) -> io::Error {
        let kind = primary.kind();
        let mut message = primary.to_string();
        // A nonwaiting emergency KILL is allowed only before any wait poll,
        // with checked, unreaped sole ownership. Never refresh the deadline.
        if self.child.is_some()
            && self.signal_authority
            && !self.wait_started
            && !self.kill_attempted
            && let Err(error) = self.signal_group_and_leader(libc::SIGKILL)
        {
            message.push_str(&format!("; emergency managed-group kill failed: {error}"));
        }
        let child = self.child.take();
        if child.is_some() || !self.group_absent {
            message.push_str(
                "; unresolved child/group custody retained; future Mac group launches refused",
            );
            self.registry.retain(RetainedChild {
                child,
                leader: self.leader,
                wait_started: self.wait_started,
                reason: message.clone(),
            });
        }
        self.signal_authority = false;
        self.failure = Some(Failure { kind, message });
        self.failure
            .as_ref()
            .expect("stored cleanup failure")
            .error()
    }
}

struct CleanupOperation<'a> {
    owner: &'a mut GroupChild,
    finished: bool,
}

impl CleanupOperation<'_> {
    async fn run(&mut self, deadline: Instant) -> io::Result<()> {
        require_time(deadline)?;
        self.owner.signal_group_and_leader(libc::SIGTERM)?;
        // Do not poll try_wait during grace. Even an already-exited leader
        // must remain unreaped until all group signaling is complete.
        let now = Instant::now();
        let grace = TERM_GRACE.min(deadline.saturating_duration_since(now) / 2);
        tokio::time::sleep_until(now + grace).await;
        require_time(deadline)?;
        self.owner.signal_group_and_leader(libc::SIGKILL)?;
        require_time(deadline)?;
        if let Err(error) = verify_wait_policy() {
            self.owner.signal_authority = false;
            return Err(error);
        }
        // Mark this before constructing/polling wait. A cancelled or failed
        // wait leaves no authority for Drop or a repeat call to signal again.
        self.owner.wait_started = true;
        let child = self.owner.child.as_mut().expect("retained MCP child");
        match tokio::time::timeout_at(deadline, child.wait()).await {
            Ok(result) => self.owner.accept_wait_result(result)?,
            Err(_elapsed) => {
                self.owner.signal_authority = false;
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "MCP direct-child reap deadline exceeded",
                ));
            }
        }
        // A ready wait can be polled before timeout checks; preserve a genuine
        // budget overrun even when the child is known reaped afterwards.
        require_time(deadline)?;
        loop {
            require_time(deadline)?;
            // After reap the PGID is diagnostic only: it can never authorize
            // another destructive signal. A reused group can cause refusal,
            // never destruction or a claim about escaped descendants.
            if managed_group_absent(self.owner.leader)? {
                self.owner.group_absent = true;
                return require_time(deadline);
            }
            let pause = GROUP_POLL.min(deadline.saturating_duration_since(Instant::now()));
            tokio::time::sleep(pause).await;
        }
    }
}

impl Drop for CleanupOperation<'_> {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.owner.fail(io::Error::new(
                io::ErrorKind::Interrupted,
                "MCP managed-group cleanup future cancelled; original deadline not extended",
            ));
        }
    }
}

impl Drop for GroupChild {
    fn drop(&mut self) {
        if self.child.is_some() {
            let _ = self.fail(io::Error::other(
                "MCP managed-group owner dropped before checked cleanup completed",
            ));
        }
    }
}

fn require_time(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "MCP managed-group cleanup deadline exceeded",
        ))
    } else {
        Ok(())
    }
}

fn validate_wait_policy(handler: usize, flags: libc::c_int) -> io::Result<()> {
    if handler == libc::SIG_IGN || flags & libc::SA_NOCLDWAIT != 0 {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "MCP group ownership requires SIGCHLD without automatic reaping",
        ))
    } else {
        Ok(())
    }
}

fn verify_wait_policy() -> io::Result<()> {
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    if unsafe { libc::sigaction(libc::SIGCHLD, std::ptr::null(), &mut action) } != 0 {
        return Err(io::Error::last_os_error());
    }
    validate_wait_policy(action.sa_sigaction, action.sa_flags)
}

/// Reports whether `leader` has exited but is not yet reaped, without
/// consuming its status (`WNOWAIT`), so the PID stays reserved.
fn leader_exited_unreaped(leader: libc::pid_t) -> io::Result<bool> {
    let Ok(id) = libc::id_t::try_from(leader) else {
        return Ok(false);
    };
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let flags = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
    if unsafe { libc::waitid(libc::P_PID, id, &mut info, flags) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { info.si_pid() } == leader)
}

fn send_signal(target: libc::pid_t, signal: libc::c_int) -> io::Result<()> {
    if unsafe { libc::kill(target, signal) } == 0 {
        return Ok(());
    }
    Err(io::Error::last_os_error())
}

fn managed_group_absent(leader: libc::pid_t) -> io::Result<bool> {
    let result = if unsafe { libc::kill(-leader, 0) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    };
    classify_group_query(result)
}

/// Only ESRCH proves the group empty. Darwin answers EPERM, not ESRCH, while
/// the group's remaining members are zombies whose own parents have not
/// reaped them yet (native semantics probe, run 31; native run 42). That is
/// "not absent yet": the caller keeps polling within the original deadline,
/// so a group that never empties still fails closed at that deadline.
fn classify_group_query(result: io::Result<()>) -> io::Result<bool> {
    let error = match result {
        Ok(()) => return Ok(false),
        Err(error) => error,
    };
    match error.raw_os_error() {
        Some(libc::ESRCH) => Ok(true),
        Some(libc::EPERM) => Ok(false),
        _ => Err(io::Error::new(
            error.kind(),
            format!("MCP managed-group residual query failed: {error}"),
        )),
    }
}

#[cfg(test)]
mod tests;
