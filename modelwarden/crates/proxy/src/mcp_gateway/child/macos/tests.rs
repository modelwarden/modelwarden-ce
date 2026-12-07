//! Unix mechanics tests, not macOS native qualification. Each negative case
//! has a private registry, so it cannot disable unrelated gateway tests.

use super::*;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

fn fixture(script: &str) -> (GroupChild, Arc<Registry>) {
    let registry = Arc::new(Registry::default());
    let command = vec!["/bin/sh".to_string(), "-c".to_string(), script.to_string()];
    let owner = GroupChild::spawn_with_registry(&command, &BTreeMap::new(), registry.clone())
        .expect("spawn own bounded fixture");
    (owner, registry)
}

async fn ready(owner: &mut GroupChild) -> BufReader<ChildStdout> {
    let mut reader = BufReader::new(owner.take_stdout().expect("own fixture stdout"));
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line))
        .await
        .expect("fixture readiness bounded")
        .expect("fixture readiness read");
    assert!(
        line.starts_with("ready"),
        "unexpected own fixture readiness: {line:?}"
    );
    reader
}

async fn require_eof(mut reader: BufReader<ChildStdout>) {
    let mut remainder = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), reader.read_to_end(&mut remainder))
        .await
        .expect("managed fixture writers must close stdout")
        .expect("fixture stdout close read");
}

async fn dispose_retained_fixture(registry: &Registry) {
    // Test-only final collection of a known fixture already sent KILL. This
    // never signals a retained PID and is not a production quarantine retry.
    let records = std::mem::take(&mut *registry.children.lock().expect("private registry"));
    for mut record in records {
        if let Some(mut child) = record.child.take() {
            tokio::time::timeout(Duration::from_secs(2), child.wait())
                .await
                .expect("already killed own fixture must finish")
                .expect("collect own fixture");
        }
    }
}

#[test]
fn automatic_reaping_policy_is_refused_without_mutating_signals() {
    assert!(validate_wait_policy(libc::SIG_DFL, 0).is_ok());
    assert_eq!(
        validate_wait_policy(libc::SIG_IGN, 0).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        validate_wait_policy(libc::SIG_DFL, libc::SA_NOCLDWAIT)
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
}

#[tokio::test]
async fn empty_command_refuses_before_spawn() {
    let error =
        GroupChild::spawn_with_registry(&[], &BTreeMap::new(), Arc::new(Registry::default()))
            .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
}

#[tokio::test]
async fn complete_environment_is_passed_without_inheritance() {
    let registry = Arc::new(Registry::default());
    let environment = BTreeMap::from([("MARKER".to_string(), "fixture".to_string())]);
    let command = vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        "read -r input; printf 'ready:%s:%s:%s\\n' \"$MARKER\" \"${HOME-unset}\" \"$input\"; exec /bin/sleep 30".to_string(),
    ];
    let mut owner =
        GroupChild::spawn_with_registry(&command, &environment, registry.clone()).unwrap();
    let mut stdin = owner.take_stdin().expect("owned child stdin");
    tokio::time::timeout(Duration::from_secs(2), stdin.write_all(b"roundtrip\n"))
        .await
        .unwrap()
        .unwrap();
    let mut reader = BufReader::new(owner.take_stdout().unwrap());
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(line, "ready:fixture:unset:roundtrip\n");
    owner
        .cleanup(Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    require_eof(reader).await;
    assert!(registry.require_empty().is_ok());
}

#[tokio::test]
async fn group_grandchild_and_stdout_holder_are_stopped_and_reaped_by_fixture_parents() {
    // Both shells reap their own children on TERM. No orphan/zombie is left
    // for the host's PID 1, including inside a container with no init reaper.
    let script = "trap 'wait; exit 0' TERM; /bin/sh -c 'trap \"wait; exit 0\" TERM; /bin/sleep 30 & printf \"ready:%s\\n\" \"$!\"; wait' & wait";
    let (mut owner, registry) = fixture(script);
    let reader = ready(&mut owner).await;
    let leader = owner.leader;
    assert_eq!(unsafe { libc::getpgid(leader) }, leader);
    owner
        .cleanup(Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    require_eof(reader).await;
    assert!(owner.reaped && owner.group_absent);
    assert!(registry.require_empty().is_ok());
}

#[tokio::test]
async fn term_ignoring_direct_child_requires_kill_and_repeat_is_terminal() {
    let (mut owner, registry) = fixture("trap '' TERM; printf 'ready\\n'; exec /bin/sleep 30");
    let reader = ready(&mut owner).await;
    owner
        .cleanup(Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    assert!(owner.kill_attempted && owner.wait_started && owner.reaped && owner.group_absent);
    let original_deadline = owner.cleanup_deadline;
    owner
        .cleanup(Instant::now() + Duration::from_secs(20))
        .await
        .unwrap();
    assert_eq!(owner.cleanup_deadline, original_deadline);
    assert!(owner.signal_group_and_leader(libc::SIGKILL).is_err());
    require_eof(reader).await;
    assert!(registry.require_empty().is_ok());
}

#[tokio::test]
async fn expired_deadline_retains_custody_and_refuses_new_launch() {
    let (mut owner, registry) = fixture("printf 'ready\\n'; exec /bin/sleep 30");
    let reader = ready(&mut owner).await;
    let error = owner.cleanup(Instant::now()).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(!owner.wait_started);
    assert!(owner.kill_attempted);
    assert!(owner.child.is_none());
    let command = vec!["/bin/sleep".to_string(), "30".to_string()];
    assert!(GroupChild::spawn_with_registry(&command, &BTreeMap::new(), registry.clone()).is_err());
    let original_deadline = owner.cleanup_deadline;
    assert_eq!(
        owner
            .cleanup(Instant::now() + Duration::from_secs(30))
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(owner.cleanup_deadline, original_deadline);
    dispose_retained_fixture(&registry).await;
    require_eof(reader).await;
}

#[tokio::test]
async fn cancelled_cleanup_keeps_first_deadline_and_never_restarts() {
    let (mut owner, registry) = fixture("trap '' TERM; printf 'ready\\n'; exec /bin/sleep 30");
    let reader = ready(&mut owner).await;
    let deadline = Instant::now() + Duration::from_secs(2);
    assert!(
        tokio::time::timeout(Duration::from_millis(10), owner.cleanup(deadline))
            .await
            .is_err()
    );
    assert!(owner.kill_attempted);
    assert!(!owner.wait_started);
    assert_eq!(owner.cleanup_deadline, Some(deadline));
    assert_eq!(
        owner
            .cleanup(Instant::now() + Duration::from_secs(30))
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::Interrupted
    );
    assert_eq!(owner.cleanup_deadline, Some(deadline));
    dispose_retained_fixture(&registry).await;
    require_eof(reader).await;
}

#[tokio::test]
async fn wait_error_retains_primary_and_prohibits_signaling_even_if_id_is_gone() {
    let (mut owner, registry) = fixture("printf 'ready\\n'; exec /bin/sleep 30");
    let reader = ready(&mut owner).await;
    owner.signal_group_and_leader(libc::SIGKILL).unwrap();
    owner.wait_started = true;
    // Collect our known fixture first, then inject ECHILD through the actual
    // production result classifier. Its cached Child cannot target a reused PID.
    tokio::time::timeout(Duration::from_secs(2), owner.child.as_mut().unwrap().wait())
        .await
        .unwrap()
        .unwrap();
    let error = owner
        .accept_wait_result(Err(io::Error::from_raw_os_error(libc::ECHILD)))
        .unwrap_err();
    let error = owner.fail(error);
    assert!(error.to_string().contains("wait failed"));
    assert!(owner.signal_group_and_leader(libc::SIGKILL).is_err());
    assert_eq!(registry.children.lock().unwrap().len(), 1);
    assert_eq!(
        registry.children.lock().unwrap()[0]
            .child
            .as_ref()
            .unwrap()
            .id(),
        None
    );
    assert!(
        owner
            .cleanup(Instant::now() + Duration::from_secs(2))
            .await
            .is_err()
    );
    dispose_retained_fixture(&registry).await;
    require_eof(reader).await;
}

#[tokio::test]
async fn residual_group_failure_latches_without_a_reaped_child_owner() {
    let (mut owner, registry) = fixture("printf 'ready\\n'; exec /bin/sleep 30");
    let reader = ready(&mut owner).await;
    owner
        .cleanup(Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    // Inject an observed unresolved group at the post-reap boundary. Avoid
    // manufacturing actual orphan zombies merely to exercise the residue latch.
    owner.group_absent = false;
    let error = owner.fail(io::Error::new(
        io::ErrorKind::TimedOut,
        "observed managed group remained",
    ));
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    {
        let records = registry.children.lock().unwrap();
        assert_eq!(records.len(), 1);
        assert!(records[0].child.is_none());
        assert!(records[0].wait_started);
    }
    assert!(registry.require_empty().is_err());
    assert!(owner.signal_group_and_leader(libc::SIGKILL).is_err());
    require_eof(reader).await;
}

#[tokio::test]
async fn expired_wait_retains_owner_without_another_signal_attempt() {
    let (mut owner, registry) = fixture("printf 'ready\\n'; exec /bin/sleep 30");
    let reader = ready(&mut owner).await;
    owner.signal_group_and_leader(libc::SIGKILL).unwrap();
    owner.wait_started = true;
    owner.signal_authority = false;
    let error = owner.fail(io::Error::new(
        io::ErrorKind::TimedOut,
        "injected expired reap budget",
    ));
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(owner.signal_group_and_leader(libc::SIGKILL).is_err());
    assert!(registry.children.lock().unwrap()[0].wait_started);
    assert!(
        owner
            .cleanup(Instant::now() + Duration::from_secs(30))
            .await
            .is_err()
    );
    dispose_retained_fixture(&registry).await;
    require_eof(reader).await;
}

#[tokio::test]
async fn drop_before_cleanup_kills_only_unreaped_own_group_and_retains_owner() {
    let (mut owner, registry) = fixture("printf 'ready\\n'; exec /bin/sleep 30");
    let reader = ready(&mut owner).await;
    drop(owner);
    assert!(registry.require_empty().is_err());
    dispose_retained_fixture(&registry).await;
    require_eof(reader).await;
}

#[tokio::test]
async fn exited_leader_is_cleaned_without_losing_group_authority() {
    // Darwin reports ESRCH from getpgid() for an exited, unreaped leader and
    // EPERM from killpg() when only zombies remain (native macOS runs 28/29).
    let (mut owner, registry) = fixture("echo ready");
    let reader = ready(&mut owner).await;
    require_eof(reader).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    owner
        .cleanup(Instant::now() + Duration::from_secs(3))
        .await
        .expect("an exited leader with an empty group cleans up");
    assert!(owner.reaped && owner.group_absent);
    assert!(
        registry
            .children
            .lock()
            .expect("private registry")
            .is_empty()
    );
}

#[tokio::test]
async fn exited_leader_with_a_live_group_member_signals_the_group() {
    let (mut owner, registry) = fixture("sleep 30 >/dev/null 2>&1 & echo ready; exit 0");
    let reader = ready(&mut owner).await;
    require_eof(reader).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    owner
        .cleanup(Instant::now() + Duration::from_secs(3))
        .await
        .expect("the live member of an exited leader's group is stopped");
    assert!(owner.reaped && owner.group_absent);
    assert!(
        registry
            .children
            .lock()
            .expect("private registry")
            .is_empty()
    );
}

#[test]
fn only_esrch_proves_the_group_absent_and_eperm_keeps_polling() {
    assert!(!classify_group_query(Ok(())).unwrap());
    assert!(classify_group_query(Err(io::Error::from_raw_os_error(libc::ESRCH))).unwrap());
    assert!(!classify_group_query(Err(io::Error::from_raw_os_error(libc::EPERM))).unwrap());
    let error = classify_group_query(Err(io::Error::from_raw_os_error(libc::EINVAL))).unwrap_err();
    assert!(
        error.to_string().contains("residual query failed"),
        "{error}"
    );
}

#[tokio::test]
async fn production_spawn_prunes_resolved_and_does_not_poison_future_launches() {
    let (mut first, registry) = fixture("printf 'ready\\n'; exec /bin/sleep 30");
    let reader = ready(&mut first).await;
    // Dropping without cleanup retains custody (emergency SIGKILL sent).
    drop(first);
    assert!(registry.require_empty().is_err());
    require_eof(reader).await;

    // Poll briefly until the killed fixture exits and `prune_resolved()` reaps it.
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && registry.prune_resolved() > 0 {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(registry.prune_resolved(), 0);

    // Even while an unresolved record is retained in `registry`, production
    // `enforce_empty = false` does not permanently brick unrelated launches.
    registry.retain(RetainedChild {
        child: None,
        leader: unsafe { libc::getpid() },
        wait_started: true,
        reason: "synthetic unresolved group".to_string(),
    });
    assert!(registry.require_empty().is_err());
    let command = vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        "echo ready".to_string(),
    ];
    let mut third = GroupChild::spawn_inner(&command, &BTreeMap::new(), registry.clone(), false)
        .expect("non-poisoning launch must succeed even when prior owner is unresolved");
    let reader3 = ready(&mut third).await;
    require_eof(reader3).await;
    third
        .cleanup(Instant::now() + Duration::from_secs(2))
        .await
        .expect("third cleanup");
}
