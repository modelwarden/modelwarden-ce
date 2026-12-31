//! Memory accounting for inputs that must be materialized before inspection.
//! A length field is a claim, never an allocation request. The small control
//! protocols keep their own lower limits.
use axum::{
    body::{Body, Bytes},
    extract::Request,
    http::{StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use futures::StreamExt;
use std::{
    io,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::io::{AsyncRead, AsyncReadExt};

const MIB: usize = 1024 * 1024;
const FALLBACK_AVAILABLE: u64 = 512 * MIB as u64;

#[cfg(target_os = "linux")]
fn headroom() -> Option<u64> {
    use std::{fs, path::Path};
    let mut free = fs::read_to_string("/proc/meminfo").ok().and_then(|text| {
        text.lines().find_map(|line| {
            line.strip_prefix("MemAvailable:")?
                .split_whitespace()
                .next()?
                .parse::<u64>()
                .ok()?
                .checked_mul(1024)
        })
    });
    // The host can have ample RAM while this service or its parent slice
    // has almost none. Include the mount root for a namespaced container.
    let root = Path::new("/sys/fs/cgroup");
    let membership = fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    let relative = membership
        .lines()
        .find_map(|line| line.strip_prefix("0::/"))
        .filter(|s| {
            Path::new(s)
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_)))
        })
        .unwrap_or_default();
    for dir in root
        .join(relative)
        .ancestors()
        .take_while(|p| p.starts_with(root))
    {
        let read = |file: &str| {
            fs::read_to_string(dir.join(file))
                .ok()?
                .trim()
                .parse::<u64>()
                .ok()
        };
        if let Some(max) = read("memory.max")
            && let Some(used) = read("memory.current")
        {
            // memory.current includes reclaimable file cache.
            let cached = fs::read_to_string(dir.join("memory.stat"))
                .ok()
                .and_then(|s| {
                    s.lines()
                        .find_map(|l| l.strip_prefix("inactive_file ")?.parse::<u64>().ok())
                })
                .unwrap_or(0);
            let room = max.saturating_sub(used.saturating_sub(cached));
            free = Some(free.map_or(room, |n| n.min(room)));
        }
    }
    free
}

#[cfg(windows)]
fn headroom() -> Option<u64> {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    let mut status = MEMORYSTATUSEX {
        dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    // SAFETY: status is writable, initialized, and its size matches the OS ABI.
    (unsafe { GlobalMemoryStatusEx(&mut status) } != 0).then_some(status.ullAvailPhys)
}

#[cfg(not(any(windows, target_os = "linux")))]
fn headroom() -> Option<u64> {
    None
}

fn budget(free: Option<u64>) -> usize {
    // Leave room for the original bytes, JSON tree, rewritten requests,
    // rule evaluation and other connections. Keep sizes representable on
    // narrow targets. Unknown memory never means unbounded buffering.
    usize::try_from(free.unwrap_or(FALLBACK_AVAILABLE) / 8)
        .unwrap_or(usize::MAX)
        .min(isize::MAX as usize / 2)
}

pub(crate) fn frame_bytes() -> usize {
    static SNAPSHOT: Mutex<Option<(Instant, usize)>> = Mutex::new(None);
    let mut cache = SNAPSHOT.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((at, bytes)) = *cache
        && at.elapsed() < Duration::from_secs(1)
    {
        return bytes;
    }
    let bytes = budget(headroom());
    *cache = Some((Instant::now(), bytes));
    bytes
}

/// For length-prefixed streams. A truncated frame must never reserve the
/// unsent suffix or consume bytes from the next frame.
pub(crate) async fn read_payload<R: AsyncRead + Unpin>(
    reader: &mut R,
    length: usize,
) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut limited = reader.take(length as u64);
    while buf.len() < length {
        if buf.len() == buf.capacity() {
            buf.try_reserve((length - buf.len()).min(64 * 1024))
                .map_err(io::Error::other)?;
        }
        if limited.read_buf(&mut buf).await? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "incomplete frame",
            ));
        }
    }
    Ok(buf)
}

struct Reservation<'a> {
    pool: &'a AtomicUsize,
    held: usize,
}

impl Reservation<'_> {
    fn grow(&mut self, n: usize, total: usize) -> bool {
        if self
            .pool
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(n).filter(|v| *v <= total)
            })
            .is_err()
        {
            return false;
        }
        self.held += n;
        true
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        self.pool.fetch_sub(self.held, Ordering::AcqRel);
    }
}

async fn collect(
    body: Body,
    limit: usize,
    held: &mut Reservation<'_>,
) -> Result<Bytes, StatusCode> {
    let mut data = Vec::new();
    let mut chunks = body.into_data_stream();
    while let Some(chunk) = chunks.next().await {
        let chunk = chunk.map_err(|_| StatusCode::BAD_REQUEST)?;
        if chunk.len() > limit.saturating_sub(data.len()) {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        if !held.grow(chunk.len(), limit.saturating_mul(2)) {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        data.try_reserve(chunk.len())
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        data.extend_from_slice(&chunk);
    }
    Ok(Bytes::from(data))
}

/// Call only after route-specific header checks. Count chunked requests
/// exactly like fixed-length ones, retaining the reservation through parsing.
pub(crate) async fn forward(request: Request, next: Next) -> Response {
    static IN_USE: AtomicUsize = AtomicUsize::new(0);
    let (parts, body) = request.into_parts();
    let mut held = Reservation {
        pool: &IN_USE,
        held: 0,
    };
    let limit = frame_bytes();
    if parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u128>().ok())
        .is_some_and(|n| n > limit as u128)
    {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            "Request exceeds the available buffer budget",
        )
            .into_response();
    }
    match collect(body, limit, &mut held).await {
        Ok(bytes) => {
            next.run(Request::from_parts(parts, Body::from(bytes)))
                .await
        }
        Err(StatusCode::PAYLOAD_TOO_LARGE) => (
            StatusCode::PAYLOAD_TOO_LARGE,
            "Request exceeds the available buffer budget",
        )
            .into_response(),
        Err(StatusCode::SERVICE_UNAVAILABLE) => {
            (StatusCode::SERVICE_UNAVAILABLE, "Request buffer is busy").into_response()
        }
        Err(code) => code.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn memory_budget_scales_and_is_finite() {
        assert_eq!(budget(Some(0)), 0);
        assert!(budget(None) >= 16 * MIB);
        assert!(budget(Some(8 << 30)) > budget(Some(1 << 30)));
        assert!(budget(Some(u64::MAX)) <= isize::MAX as usize / 2);
    }

    #[tokio::test]
    async fn seeded_chunking_limits_are_exact_and_release_on_all_exits() {
        const SEED: usize = 0x61a7;
        let pool = AtomicUsize::new(0);
        for case in 0..96 {
            let width = (case * 33 + SEED) % 91 + 1;
            let len = 128 + case % 3;
            {
                let mut held = Reservation {
                    pool: &pool,
                    held: 0,
                };
                let bytes = vec![b'x'; len];
                let chunks: Vec<_> = bytes
                    .chunks(width)
                    .map(|s| Ok::<_, io::Error>(Bytes::copy_from_slice(s)))
                    .collect();
                let actual = collect(
                    Body::from_stream(futures::stream::iter(chunks)),
                    129,
                    &mut held,
                )
                .await;
                if len <= 129 {
                    assert_eq!(actual.unwrap(), bytes, "seed {SEED:x} case {case}");
                } else {
                    assert_eq!(
                        actual.unwrap_err(),
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "seed {SEED:x} case {case}"
                    );
                }
                assert!(!held.grow(usize::MAX, 258));
            }
            assert_eq!(pool.load(Ordering::Acquire), 0);
        }
        let mut occupied = Reservation {
            pool: &pool,
            held: 0,
        };
        assert!(occupied.grow(193, 258));
        let mut held = Reservation {
            pool: &pool,
            held: 0,
        };
        assert_eq!(
            collect(Body::from(vec![b'x'; 100]), 129, &mut held)
                .await
                .unwrap_err(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        drop(occupied);
        assert!(
            collect(Body::from(vec![b'x'; 100]), 129, &mut held)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn read_exactly_one_frame_and_reject_a_truncated_length() {
        let mut input = &b"firstsecond"[..];
        assert_eq!(&read_payload(&mut input, 5).await.unwrap(), b"first");
        assert_eq!(input, b"second");
        let err = read_payload(&mut input, u32::MAX as usize)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }
}
