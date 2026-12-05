//! Deterministic race controls using owned, synthetic files only.
use super::*;
use std::{os::unix::fs::symlink, sync::Arc, time::Duration};

async fn read_after_swap(
    replace_parent: bool,
    after_open: bool,
) -> Result<JudgeToolResponse, WrapperAccessError> {
    let root = tempfile::tempdir().unwrap();
    let allowed = root.path().join("allowed");
    let blocked = root.path().join("blocked");
    std::fs::create_dir(&allowed).unwrap();
    std::fs::create_dir(&blocked).unwrap();
    std::fs::write(allowed.join("item.txt"), "allowed fixture bytes").unwrap();
    std::fs::write(blocked.join("item.txt"), "blocked synthetic canary").unwrap();
    let (checked_tx, checked_rx) = std::sync::mpsc::sync_channel(1);
    let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel(1);
    let mut wrapper = LoopbackWrapper::with_config(
        WrapperConfig::for_workspace(root.path())
            .with_blocked_prefixes(vec![blocked.to_str().unwrap().to_owned()]),
    );
    let gate = Some(Arc::new(ReadPathGate {
        checked: checked_tx,
        resume: std::sync::Mutex::new(resume_rx),
    }));
    if after_open {
        wrapper.opened_path_gate = gate;
    } else {
        wrapper.read_path_gate = gate;
    }
    let swapper = std::thread::spawn(move || {
        checked_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        if replace_parent {
            std::fs::rename(&allowed, allowed.with_file_name("original-allowed")).unwrap();
            symlink(&blocked, &allowed).unwrap();
        } else {
            std::fs::remove_file(allowed.join("item.txt")).unwrap();
            symlink(blocked.join("item.txt"), allowed.join("item.txt")).unwrap();
        }
        resume_tx.send(()).unwrap();
    });
    let response = wrapper.read_file("allowed/item.txt").await;
    swapper.join().unwrap();
    response
}

#[tokio::test]
async fn read_file_never_follows_a_leaf_replaced_after_validation() {
    let result = read_after_swap(false, false).await;
    assert!(
        result.is_err(),
        "validated leaf replacement returned {result:?}"
    );
}

#[tokio::test]
async fn read_file_never_follows_a_parent_replaced_after_validation() {
    let result = read_after_swap(true, false).await;
    assert!(
        result.is_err(),
        "validated parent replacement returned {result:?}"
    );
}

async fn list_after_swap(
    replace_parent: bool,
    after_open: bool,
) -> Result<JudgeToolResponse, WrapperAccessError> {
    let root = tempfile::tempdir().unwrap();
    let allowed = root.path().join("allowed");
    let blocked = root.path().join("blocked");
    std::fs::create_dir_all(allowed.join("child")).unwrap();
    std::fs::create_dir_all(blocked.join("child")).unwrap();
    std::fs::write(allowed.join("child/allowed-entry"), "synthetic").unwrap();
    std::fs::write(blocked.join("child/blocked-entry"), "synthetic").unwrap();
    let (checked_tx, checked_rx) = std::sync::mpsc::sync_channel(1);
    let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel(1);
    let mut wrapper = LoopbackWrapper::with_config(
        WrapperConfig::for_workspace(root.path())
            .with_blocked_prefixes(vec![blocked.to_str().unwrap().to_owned()]),
    );
    let gate = Some(Arc::new(ReadPathGate {
        checked: checked_tx,
        resume: std::sync::Mutex::new(resume_rx),
    }));
    if after_open {
        wrapper.opened_path_gate = gate;
    } else {
        wrapper.read_path_gate = gate;
    }
    let swapper = std::thread::spawn(move || {
        checked_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let (source, target) = if replace_parent {
            (allowed, blocked)
        } else {
            (allowed.join("child"), blocked.join("child"))
        };
        std::fs::rename(&source, source.with_file_name("original-directory")).unwrap();
        symlink(target, source).unwrap();
        resume_tx.send(()).unwrap();
    });
    let response = wrapper.list_directory("allowed/child").await;
    swapper.join().unwrap();
    response
}

#[tokio::test]
async fn list_directory_never_follows_a_leaf_replaced_after_validation() {
    let result = list_after_swap(false, false).await;
    assert!(
        result.is_err(),
        "validated directory replacement returned {result:?}"
    );
}

#[tokio::test]
async fn list_directory_never_follows_a_parent_replaced_after_validation() {
    let result = list_after_swap(true, false).await;
    assert!(
        result.is_err(),
        "validated directory parent replacement returned {result:?}"
    );
}

#[tokio::test]
async fn read_file_consumes_the_opened_object_after_path_replacement() {
    for replace_parent in [false, true] {
        let result = read_after_swap(replace_parent, true).await.unwrap();
        assert_eq!(result.content, "allowed fixture bytes");
    }
}

#[tokio::test]
async fn list_directory_consumes_the_opened_object_after_path_replacement() {
    for replace_parent in [false, true] {
        let result = list_after_swap(replace_parent, true).await.unwrap();
        assert_eq!(result.content, "allowed-entry");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn paused_filesystem_work_does_not_stall_the_async_executor() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("fixture"), "allowed fixture bytes").unwrap();
    let (checked_tx, checked_rx) = std::sync::mpsc::sync_channel(1);
    let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel(1);
    let mut wrapper = LoopbackWrapper::with_config(
        WrapperConfig::for_workspace(root.path()).with_blocked_prefixes(Vec::new()),
    );
    wrapper.read_path_gate = Some(Arc::new(ReadPathGate {
        checked: checked_tx,
        resume: std::sync::Mutex::new(resume_rx),
    }));
    let request = tokio::spawn(async move { wrapper.read_file("fixture").await });
    tokio::task::spawn_blocking(move || checked_rx.recv_timeout(Duration::from_secs(5)))
        .await
        .unwrap()
        .unwrap();
    // This continuation must run on the single executor thread while the
    // filesystem operation is paused. No sleep or timing race is required.
    resume_tx.send(()).unwrap();
    assert_eq!(
        request.await.unwrap().unwrap().content,
        "allowed fixture bytes"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn reading_a_file_does_not_require_listing_its_ancestors() {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    let traverse = root.path().join("search-only");
    std::fs::create_dir(&traverse).unwrap();
    std::fs::write(traverse.join("fixture"), "allowed fixture bytes").unwrap();
    std::fs::set_permissions(&traverse, std::fs::Permissions::from_mode(0o111)).unwrap();
    let wrapper = LoopbackWrapper::with_config(
        WrapperConfig::for_workspace(root.path()).with_blocked_prefixes(Vec::new()),
    );
    let response = wrapper.read_file("search-only/fixture").await;
    std::fs::set_permissions(&traverse, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(response.unwrap().content, "allowed fixture bytes");
}
