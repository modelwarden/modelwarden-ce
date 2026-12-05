//! Dedicated integration test for the `local_timezone()` seam.
//!
//! This is deliberately a SEPARATE test binary: it mutates the process `TZ`
//! environment variable (`unsafe` in edition 2024), which would race with any
//! parallel lib tests. All other wall-clock tests inject `Tz` directly and
//! never touch the environment.

use mw_core::config::local_timezone;

/// Single test function = sequential execution, no parallel env races even if
/// the harness runs this binary with multiple threads.
#[test]
fn local_timezone_follows_tz_env_with_utc_fallback() {
    // SAFETY: single-purpose test binary; no other tests read TZ concurrently
    // because this file contains exactly one #[test] fn run sequentially.
    unsafe { std::env::set_var("TZ", "America/New_York") };
    assert_eq!(local_timezone(), chrono_tz::America::New_York);

    unsafe { std::env::set_var("TZ", "UTC") };
    assert_eq!(local_timezone(), chrono_tz::UTC);

    // Unparseable value falls through to the /etc/localtime symlink fallback
    // (best-effort seam contract). On hosts without a resolvable symlink the
    // result is UTC with a warning; assert consistency with that contract
    // instead of hardcoding either zone.
    unsafe { std::env::set_var("TZ", "Not/AZone") };
    let fallback = local_timezone();

    // Absent TZ: same fallback chain — /etc/localtime symlink when it
    // resolves into a zoneinfo database (typical systemd hosts), else UTC.
    unsafe { std::env::remove_var("TZ") };
    assert_eq!(local_timezone(), fallback);

    let symlink_zone = std::fs::read_link("/etc/localtime").ok().and_then(|t| {
        let target = t.to_string_lossy().to_string();
        target
            .rfind("zoneinfo/")
            .map(|i| {
                target[i + "zoneinfo/".len()..]
                    .trim_start_matches('/')
                    .to_string()
            })
            .and_then(|name| name.parse::<chrono_tz::Tz>().ok())
    });
    if symlink_zone.is_none() {
        assert_eq!(fallback, chrono_tz::UTC);
    }
}
