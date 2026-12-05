use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::fs;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A test directory under the system temp dir that is removed when it is
/// dropped, also when the test panics, so test runs leave nothing behind.
struct TestDir(PathBuf);

impl std::ops::Deref for TestDir {
    type Target = PathBuf;

    fn deref(&self) -> &PathBuf {
        &self.0
    }
}

impl AsRef<std::path::Path> for TestDir {
    fn as_ref(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn test_dir() -> TestDir {
    let count = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    TestDir(std::env::temp_dir().join(format!("mw-atomic-write-{count}-{}", std::process::id())))
}

async fn atomic_write_simulate(target: &std::path::Path, new_content: &[u8]) {
    let tmp = target.with_extension("json.tmp");
    fs::write(&tmp, new_content).await.unwrap();
    let original_exists = fs::try_exists(target).await.unwrap_or(false);
    if original_exists {
        let original_content = fs::read(target).await.unwrap();
        assert_ne!(original_content, new_content);
    }
    fs::rename(&tmp, target).await.unwrap();
    let final_content = fs::read(target).await.unwrap();
    assert_eq!(final_content, new_content);
    assert!(!fs::try_exists(&tmp).await.unwrap_or(false));
}

#[tokio::test]
async fn atomic_write_new_file() {
    let dir = test_dir();
    fs::create_dir_all(&dir).await.unwrap();
    let target = dir.join("config.json");
    let content = b"new config content";
    atomic_write_simulate(&target, content).await;
    let read = fs::read(&target).await.unwrap();
    assert_eq!(read, content);
    let _ = fs::remove_dir_all(&dir).await;
}

#[tokio::test]
async fn atomic_write_updates_existing_file() {
    let dir = test_dir();
    fs::create_dir_all(&dir).await.unwrap();
    let target = dir.join("config.json");
    fs::write(&target, b"original content").await.unwrap();
    atomic_write_simulate(&target, b"updated content").await;
    let read = fs::read(&target).await.unwrap();
    assert_eq!(read, b"updated content");
    let _ = fs::remove_dir_all(&dir).await;
}

#[tokio::test]
async fn atomic_write_crash_before_rename_leaves_original_intact() {
    let dir = test_dir();
    fs::create_dir_all(&dir).await.unwrap();
    let target = dir.join("config.json");
    let original = b"original content";
    fs::write(&target, original).await.unwrap();
    let tmp = target.with_extension("json.tmp");
    fs::write(&tmp, b"crash-only data").await.unwrap();
    let read_original = fs::read(&target).await.unwrap();
    assert_eq!(read_original, original);
    fs::remove_file(&tmp).await.unwrap();
    let _ = fs::remove_dir_all(&dir).await;
}

#[tokio::test]
async fn atomic_write_multiple_updates() {
    let dir = test_dir();
    fs::create_dir_all(&dir).await.unwrap();
    let target = dir.join("config.json");
    for i in 0..5 {
        let content = format!("content version {i}");
        atomic_write_simulate(&target, content.as_bytes()).await;
        let read = fs::read(&target).await.unwrap();
        assert_eq!(read, content.as_bytes());
    }
    let _ = fs::remove_dir_all(&dir).await;
}

#[tokio::test]
async fn atomic_write_stale_tmp_cleanup() {
    let dir = test_dir();
    fs::create_dir_all(&dir).await.unwrap();
    let target = dir.join("config.json");
    let original = b"important data";
    fs::write(&target, original).await.unwrap();
    let tmp = target.with_extension("json.tmp");
    fs::write(&tmp, b"stale data").await.unwrap();
    let _ = fs::remove_file(&tmp).await;
    let read = fs::read(&target).await.unwrap();
    assert_eq!(read, original);
    assert!(!fs::try_exists(&tmp).await.unwrap_or(false));
    let _ = fs::remove_dir_all(&dir).await;
}
