//! Release-inspection sentinels for remaining test-build features.
//!
//! Each remaining development feature compiles its own prefixed marker.
//! Normal builds contain none; release inspection can distinguish these
//! markers from ordinary diagnostic text. Startup passes the array through
//! `std::hint::black_box` so every linker keeps enabled sentinels.

/// Prefix shared by every forbidden-feature sentinel.
pub const FORBIDDEN_FEATURE_SENTINEL_PREFIX: &str = "mw.release.sentinel.forbidden-feature=";

#[cfg(feature = "debug-unredacted")]
const DEBUG_UNREDACTED: Option<&str> =
    Some("mw.release.sentinel.forbidden-feature=debug-unredacted");
#[cfg(not(feature = "debug-unredacted"))]
const DEBUG_UNREDACTED: Option<&str> = None;

#[cfg(feature = "test-helpers")]
const TEST_HELPERS: Option<&str> = Some("mw.release.sentinel.forbidden-feature=test-helpers");
#[cfg(not(feature = "test-helpers"))]
const TEST_HELPERS: Option<&str> = None;

/// The sentinels of the forbidden features enabled in this build.
pub const FORBIDDEN_FEATURE_SENTINELS: [Option<&str>; 2] = [DEBUG_UNREDACTED, TEST_HELPERS];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sentinels_follow_the_enabled_features_exactly() {
        let expected = [
            ("debug-unredacted", cfg!(feature = "debug-unredacted")),
            ("test-helpers", cfg!(feature = "test-helpers")),
        ];
        assert_eq!(expected.len(), FORBIDDEN_FEATURE_SENTINELS.len());
        for ((feature, enabled), sentinel) in expected.iter().zip(FORBIDDEN_FEATURE_SENTINELS) {
            match sentinel {
                Some(value) => {
                    assert!(*enabled, "{feature} sentinel present without the feature");
                    assert_eq!(
                        value,
                        format!("{FORBIDDEN_FEATURE_SENTINEL_PREFIX}{feature}")
                    );
                }
                None => assert!(!*enabled, "{feature} enabled without its sentinel"),
            }
        }
    }
}
