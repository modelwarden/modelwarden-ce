//! P3 contract (red first): reading one row deep in a large compressed day
//! has bounded memory and decompresses only the members holding the row.
//! Its own test binary, with a single test, so the counting allocator below
//! measures only this read. Synthetic files in a private directory only.
use chrono::{Duration, Local};
use mw_core::audit_day_file::{AuditDayFile, BLOCK_BYTES, OpenMode, compress_days};
use std::alloc::{GlobalAlloc, Layout, System};
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};

/// The stated cap for one row read: two decoded members, one stored member
/// and the member table, with headroom.
const CAP: usize = 4 * 1024 * 1024;
/// A day several times larger than the cap.
const DAY_BYTES: usize = 16 * 1024 * 1024;

struct Counting;

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn grew(by: usize) {
    let now = CURRENT.fetch_add(by, Ordering::Relaxed) + by;
    PEAK.fetch_max(now, Ordering::Relaxed);
}

// SAFETY: every call forwards to the system allocator unchanged; only the
// byte counters are updated.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            grew(layout.size());
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        unsafe { System.dealloc(pointer, layout) };
        CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let moved = unsafe { System.realloc(pointer, layout, new_size) };
        if !moved.is_null() {
            if new_size > layout.size() {
                grew(new_size - layout.size());
            } else {
                CURRENT.fetch_sub(layout.size() - new_size, Ordering::Relaxed);
            }
        }
        moved
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

#[test]
fn one_row_deep_in_a_large_compressed_day_stays_under_the_cap() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let today = Local::now().date_naive();
    let name = format!("audit-{}.jsonl", today - Duration::days(10));
    let path = dir.path().join(&name);
    let mut target = None;
    {
        let protected = mw_core::sensitive_file::create_protected_file_for_append(&path).unwrap();
        let mut file = std::io::BufWriter::new(protected.file());
        let mut written = 0_usize;
        let mut i = 0_usize;
        while written < DAY_BYTES {
            let row = format!(
                "{{\"timestamp\":\"2026-10-01T10:00:00.{:06}Z\",\"event_id\":\"{}\",\"tool_name\":\"synthetic-tool-{}\",\"tool_args_redacted\":{{\"command\":\"echo {} {}\"}}}}\n",
                i % 1_000_000,
                uuid::Uuid::from_u128(0x9000_0000 + i as u128),
                i % 17,
                i,
                "y".repeat(300 + (i * 53) % 900)
            );
            if target.is_none() && written >= DAY_BYTES - 2 * BLOCK_BYTES / 3 {
                target = Some((written as u64, row.clone().into_bytes()));
            }
            file.write_all(row.as_bytes()).unwrap();
            written += row.len();
            i += 1;
        }
        file.flush().unwrap();
        protected.file().sync_all().unwrap();
    }
    let (offset, expected) = target.unwrap();
    assert_eq!(
        compress_days(dir.path(), today, 7).compressed,
        vec![name.clone()]
    );

    let mut row = vec![0_u8; expected.len()];
    let baseline = CURRENT.load(Ordering::Relaxed);
    PEAK.store(baseline, Ordering::Relaxed);
    let day = AuditDayFile::open(dir.path(), &name, OpenMode::Protected)
        .unwrap()
        .unwrap();
    day.read_exact_at(offset, &mut row).unwrap();
    let peak = PEAK.load(Ordering::Relaxed).saturating_sub(baseline);
    let stats = day.stats();
    drop(day);

    assert_eq!(row, expected);
    assert!(
        peak < CAP,
        "one row read used {peak} bytes; the cap is {CAP} for a {DAY_BYTES}-byte day"
    );
    assert!(
        stats.members_inflated <= 2 && stats.inflated_bytes <= 2 * BLOCK_BYTES as u64,
        "only the members holding the row are decompressed: {stats:?}"
    );
}
