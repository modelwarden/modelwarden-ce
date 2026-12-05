use std::time::{Duration, Instant};

use mw_core::rate_limit::{BucketKind, RateLimitConfig, RateLimiter, TokenBucket};

#[test]
fn token_bucket_exhausts_and_reports_retry_after() {
    let start = Instant::now();
    let mut bucket = TokenBucket::with_clock(2, start);

    assert!(bucket.try_take_at(1.0, start).allowed);
    assert!(bucket.try_take_at(1.0, start).allowed);

    let denied = bucket.try_take_at(1.0, start);
    assert!(!denied.allowed);
    assert_eq!(denied.retry_after, Some(Duration::from_secs(30)));
}

#[test]
fn token_bucket_refills_continuously_without_sleeping() {
    let start = Instant::now();
    let mut bucket = TokenBucket::with_clock(60, start);

    assert!(bucket.try_take_at(60.0, start).allowed);
    assert!(!bucket.try_take_at(1.0, start).allowed);

    assert!(
        bucket
            .try_take_at(30.0, start + Duration::from_secs(30))
            .allowed
    );
    assert!(
        !bucket
            .try_take_at(31.0, start + Duration::from_secs(30))
            .allowed
    );
}

#[test]
fn zero_rate_is_unlimited() {
    let start = Instant::now();
    let mut bucket = TokenBucket::with_clock(0, start);

    for _ in 0..1_000 {
        let decision = bucket.try_take_at(1.0, start);
        assert!(decision.allowed);
        assert_eq!(decision.retry_after, None);
    }
}

#[test]
fn limiter_isolates_sessions_and_bucket_kinds() {
    let start = Instant::now();
    let limiter = RateLimiter::with_clock(start);
    let limits = RateLimitConfig {
        requests_per_minute: 2,
        judge_calls_per_minute: 1,
    };

    assert!(
        limiter
            .check_at("session-a", BucketKind::Request, limits, start)
            .allowed
    );
    assert!(
        limiter
            .check_at("session-a", BucketKind::Request, limits, start)
            .allowed
    );
    assert!(
        !limiter
            .check_at("session-a", BucketKind::Request, limits, start)
            .allowed
    );

    assert!(
        limiter
            .check_at("session-b", BucketKind::Request, limits, start)
            .allowed
    );

    assert!(
        limiter
            .check_at("session-a", BucketKind::JudgeCall, limits, start)
            .allowed
    );
    assert!(
        !limiter
            .check_at("session-a", BucketKind::JudgeCall, limits, start)
            .allowed
    );
}
