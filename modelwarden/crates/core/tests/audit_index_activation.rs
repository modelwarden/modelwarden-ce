// Apply and run this target BEFORE the proposed audit_index module source.
// Uses only the current public AuditLogger API plus the lead-supplied SQLite dependency.
#[path = "support/audit_fixture.rs"]
mod support;
use support::*;
#[test]
fn logger_eventually_indexes_only_successfully_persisted_redacted_rows() {
    let dir = scratch();
    let logger = AuditLogger::new(config(dir.path(), true), vec!["token".into()]);
    for n in 1..=9 {
        fixture_runtime().block_on(logger.log(&event(n))).unwrap();
    }
    wait_count(dir.path(), 9);
    let db = open(dir.path());
    assert_eq!(
        db.query_row("PRAGMA journal_mode", [], |r| r.get::<_, String>(0))
            .unwrap(),
        "wal"
    );
    let mut stmt = db
        .prepare("SELECT file,byte_offset,byte_len FROM events")
        .unwrap();
    for row in stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                usize::try_from(r.get::<_, i64>(1)?).unwrap(),
                usize::try_from(r.get::<_, i64>(2)?).unwrap(),
            ))
        })
        .unwrap()
    {
        let (file, offset, len) = row.unwrap();
        let path = PathBuf::from(file);
        let bytes = fs::read(if path.is_absolute() {
            path
        } else {
            dir.path().join(path)
        })
        .unwrap();
        let body = &bytes[offset..offset + len];
        let row: serde_json::Value = serde_json::from_slice(body).unwrap();
        assert_ne!(row["tool_args_redacted"]["token"], "must-redact");
        assert!(!String::from_utf8_lossy(body).contains("must-redact"));
    }
    for (file, offset, _) in cursors(dir.path()) {
        let path = PathBuf::from(file);
        assert_eq!(
            offset as u64,
            fs::metadata(if path.is_absolute() {
                path
            } else {
                dir.path().join(path)
            })
            .unwrap()
            .len()
        );
    }
}
