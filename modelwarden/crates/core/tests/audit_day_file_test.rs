//! P3 contract (red first): gzip compression of old daily audit files.
//! A compressed day decompresses byte-identically, is read by its logical
//! name in its uncompressed stream, and the original is removed only after
//! the stored file verified. Failures keep the original; crash leftovers are
//! reconciled on the next pass; today, the chain files and other logs are
//! never touched; retention removes both forms; Free never compresses.
//! Synthetic files in private temporary directories only.
use chrono::{Duration, Local, NaiveDate};
use mw_core::audit::AuditLogger;
use mw_core::audit_day_file::{
    AuditDayFile, BLOCK_BYTES, CompressionPass, CompressionStage, DayEncoding, OpenMode,
    compress_days, compress_days_with, compressed_name, write_block_gzip,
};
use mw_core::config::{AuditConfig, ModelWardenConfig};
use mw_core::sensitive_file::{
    ProtectedFileAccess, open_protected_file, private_test_tempdir, write_protected_file_sync,
};
use mw_core::types::AuditEvent;
use serde_json::json;
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;
use tokio::sync::RwLock;

fn scratch() -> tempfile::TempDir {
    private_test_tempdir().unwrap()
}

fn today() -> NaiveDate {
    Local::now().date_naive()
}

/// The daily file name `back` days before `today` (negative: later).
fn day_name(today: NaiveDate, back: i64) -> String {
    format!("audit-{}.jsonl", today - Duration::days(back))
}

/// Distinct JSON rows of varying length; compressible like audit rows.
fn synthetic_day(rows: usize, tag: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    for i in 0..rows {
        let value = json!({
            "timestamp": format!("2026-10-01T10:{:02}:{:02}.{:06}Z", (i / 60) % 60, i % 60, i),
            "event_id": uuid::Uuid::from_u128(0x7000_0000 + i as u128).to_string(),
            "session_id": format!("synthetic-session-{}", i % 7),
            "tool_name": format!("synthetic-tool-{}", i % 13),
            "final_action": if i % 5 == 0 { "Block" } else { "Allow" },
            "risk_level": "low",
            "tool_args_redacted": {
                "command": format!("echo {tag}-{i} {}", "x".repeat(200 + (i * 37) % 700))
            },
        });
        serde_json::to_writer(&mut bytes, &value).unwrap();
        bytes.push(b'\n');
    }
    bytes
}

fn block_gzip(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut source = bytes;
    write_block_gzip(&mut source, &mut out).unwrap();
    out
}

fn decompress(path: &Path) -> Vec<u8> {
    let stored = fs::read(path).unwrap();
    let mut decoded = Vec::new();
    flate2::read::MultiGzDecoder::new(&stored[..])
        .read_to_end(&mut decoded)
        .unwrap();
    decoded
}

fn no_temporaries(dir: &Path) {
    let leftovers: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(".audit-") && name.ends_with(".tmp"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "compressor temporaries left: {leftovers:?}"
    );
}

fn config(dir: &Path, persist: bool, compress_after_days: u32) -> AuditConfig {
    AuditConfig {
        enabled: true,
        persist_enabled: persist,
        log_allowed: true,
        log_denied: true,
        log_dir: dir.to_string_lossy().into_owned(),
        compress_after_days,
        ..ModelWardenConfig::default_valid().audit
    }
}

fn event(n: u128) -> AuditEvent {
    AuditEvent {
        event_id: uuid::Uuid::from_u128(n),
        timestamp: chrono::Utc::now().to_rfc3339(),
        session_id: "synthetic-session".into(),
        tool_name: "read_file".into(),
        final_action: "Allow".into(),
        heuristic_result: "allow".into(),
        risk_level: "low".into(),
        provider: "synthetic-provider".into(),
        model: "synthetic-model".into(),
        ..Default::default()
    }
}

#[test]
fn a_compressed_day_decompresses_byte_identically_and_reads_like_its_plain_file() {
    let dir = scratch();
    let today = today();
    let old = day_name(today, 10);
    let original = synthetic_day(3_000, "roundtrip");
    assert!(original.len() > 2 * BLOCK_BYTES, "the day spans members");
    let plain = dir.path().join(&old);
    write_protected_file_sync(&plain, &original).unwrap();
    let modified = fs::metadata(&plain).unwrap().modified().unwrap();
    let month_ago = today - Duration::days(30);
    let untouched = [
        (day_name(today, 0), synthetic_day(20, "today")),
        (
            "audit_chain_evidence.jsonl".to_owned(),
            b"{\"seq\":1}\n".to_vec(),
        ),
        ("audit_chain.jsonl".to_owned(), b"{\"seq\":1}\n".to_vec()),
        (
            format!("mw-{month_ago}.jsonl"),
            b"{\"event\":\"synthetic\"}\n".to_vec(),
        ),
        (
            format!("failovers-{month_ago}.jsonl"),
            b"{\"provider\":\"synthetic\"}\n".to_vec(),
        ),
    ];
    for (name, bytes) in &untouched {
        write_protected_file_sync(&dir.path().join(name), bytes).unwrap();
    }

    let pass = compress_days(dir.path(), today, 7);
    assert_eq!(pass.compressed, vec![old.clone()]);
    assert!(pass.skipped.is_empty(), "{:?}", pass.skipped);
    assert!(!plain.exists(), "the verified original is removed");
    let compressed = dir.path().join(compressed_name(&old));
    let stored = fs::read(&compressed).unwrap();
    assert!(stored.len() < original.len());
    // Any gzip reader reads the whole day as one stream.
    assert_eq!(decompress(&compressed), original);
    // Members are independent: the first alone holds the first block.
    let mut first = Vec::new();
    flate2::read::GzDecoder::new(&stored[..])
        .read_to_end(&mut first)
        .unwrap();
    assert_eq!(first, &original[..BLOCK_BYTES]);
    assert_eq!(&stored[..4], &[0x1f_u8, 0x8b, 0x08, 0x04][..]);
    assert_eq!(&stored[12..14], b"MW");
    // Same modification time and owner-only protection as the original.
    assert_eq!(
        fs::metadata(&compressed).unwrap().modified().unwrap(),
        modified
    );
    open_protected_file(&compressed, ProtectedFileAccess::ReadOnly).unwrap();

    // The opener names the day logically and reads the uncompressed stream.
    let day = AuditDayFile::open(dir.path(), &old, OpenMode::Protected)
        .unwrap()
        .unwrap();
    assert_eq!(day.encoding(), DayEncoding::Gzip);
    assert_eq!(day.logical_name(), old);
    assert_eq!(day.logical_len().unwrap(), original.len() as u64);
    for (offset, len) in [
        (0, 10),
        (BLOCK_BYTES - 7, 300),
        (2 * BLOCK_BYTES - 1, 2),
        (original.len() - 5, 5),
    ] {
        let mut bytes = vec![0_u8; len];
        day.read_exact_at(offset as u64, &mut bytes).unwrap();
        assert_eq!(bytes, &original[offset..offset + len], "range at {offset}");
    }
    let mut rest = Vec::new();
    day.reader_from(BLOCK_BYTES as u64 + 3)
        .unwrap()
        .read_to_end(&mut rest)
        .unwrap();
    assert_eq!(rest, &original[BLOCK_BYTES + 3..]);
    let mut past = [0_u8; 1];
    assert!(day.read_exact_at(original.len() as u64, &mut past).is_err());

    for (name, bytes) in &untouched {
        assert_eq!(&fs::read(dir.path().join(name)).unwrap(), bytes, "{name}");
        assert!(!dir.path().join(format!("{name}.gz")).exists(), "{name}");
    }
    no_temporaries(dir.path());
}

#[test]
fn a_failed_or_corrupted_compression_keeps_the_original_and_is_retried() {
    for stage in [
        CompressionStage::TemporaryWritten,
        CompressionStage::Verified,
        CompressionStage::Installed,
    ] {
        let dir = scratch();
        let today = today();
        let name = day_name(today, 9);
        let original = synthetic_day(1_500, "fault");
        let plain = dir.path().join(&name);
        let compressed = dir.path().join(compressed_name(&name));
        write_protected_file_sync(&plain, &original).unwrap();
        let mut seen = Vec::new();
        let pass = compress_days_with(dir.path(), today, 7, &mut |at: CompressionStage,
                                                                  path: &Path|
         -> std::io::Result<()> {
            seen.push((at, plain.exists(), compressed.exists()));
            if at != stage {
                return Ok(());
            }
            if at == CompressionStage::TemporaryWritten {
                // Corrupt the stored temporary; verification must refuse it.
                let mut file = fs::OpenOptions::new().append(true).open(path)?;
                file.write_all(b"not a gzip member")?;
                return Ok(());
            }
            Err(std::io::Error::other("synthetic fault"))
        });
        assert!(pass.compressed.is_empty(), "{stage:?}");
        assert_eq!(pass.skipped.len(), 1, "{stage:?}: {:?}", pass.skipped);
        assert_eq!(pass.skipped[0].0, name);
        assert!(
            seen.iter().all(|(_, plain_present, _)| *plain_present),
            "{stage:?}: the original stays through every stage: {seen:?}"
        );
        assert!(
            seen.iter()
                .filter(|(at, _, _)| *at != CompressionStage::Installed)
                .all(|(_, _, compressed_present)| !compressed_present),
            "{stage:?}: nothing is installed before verification: {seen:?}"
        );
        assert_eq!(fs::read(&plain).unwrap(), original, "{stage:?}");
        no_temporaries(dir.path());
        if stage == CompressionStage::Installed {
            // Both forms: the plain file is the record and readers use it.
            assert!(compressed.exists());
            let day = AuditDayFile::open(dir.path(), &name, OpenMode::Protected)
                .unwrap()
                .unwrap();
            assert_eq!(day.encoding(), DayEncoding::Plain);
            drop(day);
            let next = compress_days(dir.path(), today, 7);
            assert_eq!(next.reconciled, vec![name.clone()]);
        } else {
            assert!(!compressed.exists(), "{stage:?}: nothing installed");
            if stage == CompressionStage::TemporaryWritten {
                assert!(
                    pass.skipped[0].1.contains("decompress")
                        || pass.skipped[0].1.contains("differ"),
                    "{:?}",
                    pass.skipped
                );
            }
            let next = compress_days(dir.path(), today, 7);
            assert_eq!(next.compressed, vec![name.clone()], "{stage:?}: retried");
        }
        assert!(!plain.exists(), "{stage:?}");
        assert_eq!(decompress(&compressed), original, "{stage:?}");
        no_temporaries(dir.path());
    }
}

#[test]
fn with_both_forms_the_plain_file_wins_and_the_next_pass_reconciles() {
    let today = today();
    let original = synthetic_day(1_200, "both");
    let mut differs = original.clone();
    differs[10] ^= 1;
    let half = original[..original.len() / 2].to_vec();
    let cases: [(&str, Vec<u8>); 4] = [
        ("equal", block_gzip(&original)),
        ("prefix", block_gzip(&half)),
        ("unreadable", b"definitely not a gzip file".to_vec()),
        ("differs", block_gzip(&differs)),
    ];
    for (case, copy) in cases {
        let dir = scratch();
        let name = day_name(today, 8);
        let plain = dir.path().join(&name);
        let compressed = dir.path().join(compressed_name(&name));
        write_protected_file_sync(&plain, &original).unwrap();
        write_protected_file_sync(&compressed, &copy).unwrap();
        let day = AuditDayFile::open(dir.path(), &name, OpenMode::Protected)
            .unwrap()
            .unwrap();
        assert_eq!(day.encoding(), DayEncoding::Plain, "{case}: plain wins");
        assert_eq!(day.logical_len().unwrap(), original.len() as u64);
        drop(day);
        let pass = compress_days(dir.path(), today, 7);
        match case {
            "equal" => assert_eq!(pass.reconciled, vec![name.clone()], "{case}"),
            "prefix" | "unreadable" => {
                assert_eq!(pass.compressed, vec![name.clone()], "{case}: replaced")
            }
            _ => {
                assert_eq!(pass.skipped.len(), 1, "{case}");
                assert!(pass.skipped[0].1.contains("differ"), "{:?}", pass.skipped);
                assert_eq!(fs::read(&plain).unwrap(), original, "{case}: both kept");
                assert_eq!(decompress(&compressed), differs, "{case}: both kept");
                continue;
            }
        }
        assert!(!plain.exists(), "{case}");
        assert_eq!(decompress(&compressed), original, "{case}");
        no_temporaries(dir.path());
    }
}

#[test]
fn leftover_temporaries_of_the_compressor_are_removed_and_nothing_else() {
    let dir = scratch();
    let today = today();
    let name = day_name(today, 12);
    let leftover = format!(
        ".{}.0123456789abcdef0123456789abcdef.tmp",
        compressed_name(&name)
    );
    let others = [
        format!(".{}.not-a-nonce.tmp", compressed_name(&name)),
        ".config.json.0123456789abcdef0123456789abcdef.tmp".to_owned(),
        ".audit-index-synthetic.sqlite3".to_owned(),
    ];
    write_protected_file_sync(&dir.path().join(&leftover), b"partial").unwrap();
    for other in &others {
        write_protected_file_sync(&dir.path().join(other), b"keep").unwrap();
    }
    let pass = compress_days(dir.path(), today, 0);
    assert_eq!(pass.temporaries_removed, 1);
    assert!(!dir.path().join(&leftover).exists());
    for other in &others {
        assert!(dir.path().join(other).exists(), "{other}");
    }
}

#[test]
fn zero_compresses_nothing_and_today_or_later_is_never_compressed() {
    let dir = scratch();
    let today = today();
    let names: Vec<String> = [-1_i64, 0, 1, 30]
        .iter()
        .map(|back| day_name(today, *back))
        .collect();
    for name in &names {
        write_protected_file_sync(&dir.path().join(name), &synthetic_day(10, name)).unwrap();
    }
    assert_eq!(
        compress_days(dir.path(), today, 0),
        CompressionPass::default()
    );
    for name in &names {
        assert!(dir.path().join(name).exists(), "{name}");
        assert!(!dir.path().join(compressed_name(name)).exists(), "{name}");
    }
    let pass = compress_days(dir.path(), today, 1);
    assert_eq!(pass.compressed, vec![names[3].clone(), names[2].clone()]);
    for name in &names[..2] {
        assert!(dir.path().join(name).exists(), "{name}: today or later");
        assert!(!dir.path().join(compressed_name(name)).exists(), "{name}");
    }
}

#[tokio::test]
async fn a_writer_whose_day_is_compressed_restores_it_and_appends() {
    let dir = scratch();
    let name = day_name(today(), 0);
    let earlier = synthetic_day(3_000, "restored");
    assert!(earlier.len() > BLOCK_BYTES, "the day spans members");
    // The compressor refuses today, so install today's compressed day with
    // the low-level block writer, as if the local date had moved back.
    let compressed = dir.path().join(compressed_name(&name));
    write_protected_file_sync(&compressed, &block_gzip(&earlier)).unwrap();
    let logger = AuditLogger::new(config(dir.path(), true, 7), vec![]);
    let logged = event(1);
    logger.log(&logged).await.unwrap();
    let mut expected = earlier.clone();
    serde_json::to_writer(
        &mut expected,
        &mw_core::redaction::redact_audit_event(&logged, &[]),
    )
    .unwrap();
    expected.push(b'\n');
    assert_eq!(
        fs::read(dir.path().join(&name)).unwrap(),
        expected,
        "the old rows, byte-exact, then the new row"
    );
    assert!(!compressed.exists(), "no compressed copy left");
    open_protected_file(&dir.path().join(&name), ProtectedFileAccess::ReadOnly).unwrap();
    no_temporaries(dir.path());
}

/// Well-formed members of a same-length but different stream pass every CRC,
/// length and layout check; only the SHA-256 against the original refuses
/// them, so the original stays and nothing is installed.
#[test]
fn a_valid_compressed_copy_of_different_bytes_is_refused_by_its_digest() {
    let dir = scratch();
    let today = today();
    let name = day_name(today, 9);
    let original = synthetic_day(1_500, "digest");
    let mut altered = original.clone();
    let middle = altered.len() / 2;
    altered[middle] = if altered[middle] == b'x' { b'y' } else { b'x' };
    let forged = block_gzip(&altered);
    let plain = dir.path().join(&name);
    let compressed = dir.path().join(compressed_name(&name));
    write_protected_file_sync(&plain, &original).unwrap();
    let pass = compress_days_with(dir.path(), today, 7, &mut |at: CompressionStage,
                                                              path: &Path|
     -> std::io::Result<()> {
        if at == CompressionStage::TemporaryWritten {
            // The same file (identity unchanged), rewritten in place.
            let mut file = fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(path)?;
            file.write_all(&forged)?;
            file.sync_all()?;
        }
        Ok(())
    });
    assert!(pass.compressed.is_empty(), "{:?}", pass.compressed);
    assert_eq!(pass.skipped.len(), 1, "{:?}", pass.skipped);
    assert!(pass.skipped[0].1.contains("differ"), "{:?}", pass.skipped);
    assert_eq!(fs::read(&plain).unwrap(), original);
    assert!(!compressed.exists(), "nothing installed");
    no_temporaries(dir.path());
}

/// A reader that stops at the day's length never reaches the last member's
/// trailer, so the member must be verified before its bytes are released.
#[test]
fn a_sequential_read_that_stops_at_the_day_length_still_checks_the_last_member() {
    let dir = scratch();
    let name = day_name(today(), 3);
    let original = synthetic_day(3_000, "limited");
    assert!(
        original.len() > 2 * BLOCK_BYTES,
        "the day spans three members"
    );
    let mut stored = block_gzip(&original);
    let crc = stored.len() - 6; // Inside the last member's CRC32.
    stored[crc] ^= 0xff;
    write_protected_file_sync(&dir.path().join(compressed_name(&name)), &stored).unwrap();
    let day = AuditDayFile::open(dir.path(), &name, OpenMode::Protected)
        .unwrap()
        .expect("the compressed day opens by its logical name");
    let mut read = Vec::new();
    let result = day
        .reader_from(0)
        .unwrap()
        .take(original.len() as u64)
        .read_to_end(&mut read);
    assert!(
        result.is_err(),
        "a corrupt last member must fail the read, not end it quietly"
    );
    assert!(
        read.len() < original.len(),
        "no byte of the corrupt member is released"
    );
}

#[tokio::test]
async fn a_writer_that_cannot_restore_a_compressed_day_fails_its_daily_write() {
    let dir = scratch();
    let name = day_name(today(), 0);
    let mut stored = block_gzip(&synthetic_day(30, "unrestorable"));
    let crc = stored.len() - 6; // Inside the last member's CRC32.
    stored[crc] ^= 0xff;
    let compressed = dir.path().join(compressed_name(&name));
    write_protected_file_sync(&compressed, &stored).unwrap();
    let logger = AuditLogger::new(config(dir.path(), true, 7), vec![]);
    let error = logger
        .log(&event(1))
        .await
        .expect_err("an unrestorable compressed day fails the daily write");
    let message = error.to_string();
    assert!(message.contains("could not be restored"), "{message}");
    assert!(
        message.contains("audit chain and daily log kept consistent"),
        "{message}"
    );
    assert!(
        !dir.path().join(&name).exists(),
        "no plain file next to the compressed day"
    );
    assert_eq!(
        fs::read(&compressed).unwrap(),
        stored,
        "the compressed day is untouched"
    );
    no_temporaries(dir.path());
}

#[tokio::test]
async fn retention_removes_both_forms_past_the_cutoff_and_never_today() {
    let dir = scratch();
    let removed = ["audit-2026-03-01.jsonl", "audit-2026-03-02.jsonl.gz"];
    let kept = [
        "audit-2026-05-03.jsonl.gz",
        "audit-2026-05-04.jsonl",
        "audit-2026-05-04.jsonl.gz",
        "audit_chain.jsonl",
        "audit-2026-03-03.jsonl.gz.bak",
        "mw-2026-03-01.jsonl",
    ];
    for name in removed.iter().chain(kept.iter()) {
        write_protected_file_sync(&dir.path().join(name), b"{}\n").unwrap();
    }
    let mut config = config(dir.path(), true, 0);
    config.retention_days = 1;
    let logger = AuditLogger::new(config, vec![]);
    logger.cleanup_for_date("2026-05-04").await.unwrap();
    for name in removed {
        assert!(!dir.path().join(name).exists(), "{name} removed");
    }
    for name in kept {
        assert!(dir.path().join(name).exists(), "{name} kept");
    }
}

#[test]
fn the_setting_defaults_to_seven_and_accepts_only_whole_days() {
    assert_eq!(
        ModelWardenConfig::default_valid().audit.compress_after_days,
        7
    );
    let parse = |value: serde_json::Value| serde_json::from_value::<AuditConfig>(value);
    assert_eq!(parse(json!({})).unwrap().compress_after_days, 7);
    assert_eq!(
        parse(json!({"compress_after_days": 0}))
            .unwrap()
            .compress_after_days,
        0
    );
    assert_eq!(
        parse(json!({"compress_after_days": 30}))
            .unwrap()
            .compress_after_days,
        30
    );
    for invalid in [
        json!(-1),
        json!(1.5),
        json!("7"),
        json!(null),
        json!(4_294_967_296_u64),
    ] {
        assert!(
            parse(json!({ "compress_after_days": invalid })).is_err(),
            "{invalid}"
        );
    }
    mw_core::config::validate_config(&ModelWardenConfig::default_valid()).unwrap();
}

#[tokio::test]
async fn free_never_compresses_or_creates_an_index() {
    let dir = scratch();
    let today = today();
    let old = day_name(today, 20);
    let original = synthetic_day(50, "free");
    write_protected_file_sync(&dir.path().join(&old), &original).unwrap();
    let logger = AuditLogger::new(config(dir.path(), false, 1), vec![]);
    logger.log(&event(2)).await.unwrap();
    logger
        .cleanup_for_date(&today.format("%Y-%m-%d").to_string())
        .await
        .unwrap();
    logger.force_cleanup().await.unwrap();
    assert_eq!(fs::read(dir.path().join(&old)).unwrap(), original);
    assert!(!dir.path().join(compressed_name(&old)).exists());
    assert!(!dir.path().join("audit-index.sqlite3").exists());
}

#[tokio::test]
async fn jsonl_ingest_replays_a_compressed_day_once() {
    use mw_core::observability::audit_jsonl_ingest::{capture_replay_snapshot, ingest_audit_jsonl};
    use mw_core::observability::store::ObservabilityStore;
    let dir = scratch();
    let today = today();
    let name = day_name(today, 3);
    let mut rows = Vec::new();
    for n in 0..4 {
        serde_json::to_writer(&mut rows, &event(100 + n)).unwrap();
        rows.push(b'\n');
    }
    write_protected_file_sync(&dir.path().join(&name), &rows).unwrap();
    assert_eq!(compress_days(dir.path(), today, 1).compressed, vec![name]);
    let store = Arc::new(RwLock::new(ObservabilityStore::new()));
    let snapshot = capture_replay_snapshot(dir.path());
    ingest_audit_jsonl(&store, snapshot, std::time::Duration::from_secs(86_400)).await;
    assert_eq!(store.read().await.get_overview(1440).total_calls, 4);
}
