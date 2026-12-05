//! Tests never touch the developer's real OAuth store.
use super::*;
use std::ffi::OsString;

const VAR: &str = "MODELWARDEN_OAUTH_STORE_DIR";

/// Sets the variable while holding the lock and returns the value before.
async fn seed(value: Option<&OsString>) -> Option<OsString> {
    let _guard = OAUTH_ENV_LOCK.lock().await;
    let before = std::env::var_os(VAR);
    // SAFETY: OAUTH_ENV_LOCK is held.
    unsafe {
        match value {
            Some(value) => std::env::set_var(VAR, value),
            None => std::env::remove_var(VAR),
        }
    }
    before
}

async fn current() -> Option<OsString> {
    let _guard = OAUTH_ENV_LOCK.lock().await;
    std::env::var_os(VAR)
}

/// One sequential test: seeding the variable races with any other test that
/// seeds it, so all seeded scenarios live here. Every other test only uses
/// `OAuthStoreOverride`, which always restores what it found.
#[tokio::test]
async fn store_override_restores_and_the_real_store_never_resolves() {
    let previous = OsString::from("/mw-test/previous-store");
    let original = seed(Some(&previous)).await;

    // A previous value comes back after the override.
    {
        let _store = OAuthStoreOverride::set(Path::new("/mw-test/override-store")).await;
        assert_eq!(
            std::env::var_os(VAR),
            Some(OsString::from("/mw-test/override-store"))
        );
    }
    assert_eq!(current().await, Some(previous));

    // An unset variable stays unset after the override.
    seed(None).await;
    {
        let _store = OAuthStoreOverride::set(Path::new("/mw-test/override-store")).await;
    }
    assert_eq!(current().await, None);

    // With no override, resolving the real store panics in unit tests.
    let resolved = {
        let _guard = OAUTH_ENV_LOCK.lock().await;
        std::panic::catch_unwind(oauth_store_dir)
    };

    seed(original.as_ref()).await;
    let message = resolved.expect_err("the real OAuth store must not resolve in tests");
    let message = message
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| message.downcast_ref::<&str>().map(|text| text.to_string()))
        .unwrap_or_default();
    assert!(
        message.contains("disposable MODELWARDEN_OAUTH_STORE_DIR"),
        "{message}"
    );
}
