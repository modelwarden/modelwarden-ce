//! Derived SQLite metadata index for retained Session Replay history.
//!
//! Stores per-file tail cursors and compact summary rows in
//! `session-replay-index.sqlite3` beside `session-replay/*.jsonl` without
//! storing full request/response bodies inside SQLite. Every displayed disk row
//! is still sought from its protected sidecar file and verified against its
//! stored `line_sha256`, `id`, and `timestamp_ms` before being returned.

use super::{
    ReplayEntry, disk,
    history::{
        ReplayHistoryError, ReplayHistoryFilter, ReplayHistoryPage, ReplayHistoryPageRequest,
        ReplayQueryCancellation, Source, read_bounded_line, read_chunk,
    },
};
use crate::sensitive_file::{create_protected_file_for_append, protect_library_created_file};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params, types::Value as SqlValue};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs,
    io::{self, BufReader, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};
use uuid::Uuid;

const INDEX_SCHEMA_VERSION: i64 = 2;
const TAIL_CHECKPOINT_BYTES: u64 = 4096;
const MAX_SEARCH_TEXT_BYTES: usize = 4096;
const SQLITE_BUSY_TIMEOUT_MS: u64 = 5000;
const SQLITE_IN_CHUNK: usize = 500;
const UNIT_SEP: char = '\x1f';

const INDEX_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS replay_meta (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    schema_version INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS replay_files (
    file_name TEXT PRIMARY KEY,
    file_date TEXT NOT NULL,
    file_seq INTEGER NOT NULL,
    dev INTEGER NOT NULL,
    ino INTEGER NOT NULL,
    byte_offset INTEGER NOT NULL CHECK(byte_offset >= 0),
    tail_sha256 BLOB NOT NULL,
    malformed_count INTEGER NOT NULL DEFAULT 0 CHECK(malformed_count >= 0)
);
CREATE TABLE IF NOT EXISTS replay_entries (
    id BLOB PRIMARY KEY CHECK(length(id) = 16),
    id_text TEXT NOT NULL,
    file_name TEXT NOT NULL,
    byte_offset INTEGER NOT NULL CHECK(byte_offset >= 0),
    byte_len INTEGER NOT NULL CHECK(byte_len > 0),
    line_sha256 BLOB NOT NULL CHECK(length(line_sha256) = 32),
    timestamp_ms INTEGER NOT NULL,
    session_id TEXT NOT NULL,
    session_id_lower TEXT NOT NULL,
    trace_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    status TEXT NOT NULL,
    tool_names_summary TEXT NOT NULL,
    verdict_summary TEXT NOT NULL,
    search_text TEXT NOT NULL,
    search_text_complete INTEGER NOT NULL CHECK(search_text_complete IN (0, 1)),
    file_date TEXT NOT NULL,
    file_seq INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_replay_entries_time
    ON replay_entries(timestamp_ms DESC, id ASC);
CREATE INDEX IF NOT EXISTS idx_replay_entries_time_asc
    ON replay_entries(timestamp_ms ASC, id ASC);
CREATE INDEX IF NOT EXISTS idx_replay_entries_session
    ON replay_entries(session_id, timestamp_ms DESC, id ASC);
CREATE INDEX IF NOT EXISTS idx_replay_entries_trace
    ON replay_entries(trace_id) WHERE trace_id != '';
CREATE INDEX IF NOT EXISTS idx_replay_entries_provider
    ON replay_entries(provider, timestamp_ms DESC);
CREATE INDEX IF NOT EXISTS idx_replay_entries_model
    ON replay_entries(model, timestamp_ms DESC);
CREATE INDEX IF NOT EXISTS idx_replay_entries_status
    ON replay_entries(status, timestamp_ms DESC);
CREATE INDEX IF NOT EXISTS idx_replay_entries_file
    ON replay_entries(file_name);
"#;

static DIR_LOCKS: OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>> = OnceLock::new();

fn lock_for_dir(dir: &Path) -> Arc<Mutex<()>> {
    let key = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let mut map = DIR_LOCKS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    if map.len() > 128 {
        map.retain(|_, lock| Arc::strong_count(lock) > 1);
    }
    map.entry(key)
        .or_insert_with(|| Arc::new(Mutex::new(())))
        .clone()
}

fn index_path(dir: &Path) -> PathBuf {
    dir.join(disk::INDEX_FILE_NAME)
}

fn sidecar_path(base: &Path, suffix: &str) -> PathBuf {
    let mut name = base.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

fn verify_index_files_safe(db_path: &Path) -> io::Result<()> {
    for suffix in ["", "-wal", "-shm"] {
        let path = sidecar_path(db_path, suffix);
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if !meta.file_type().is_file() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "session replay index path is not a regular file",
                    ));
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    let uid = unsafe { libc::geteuid() };
                    if meta.uid() != uid {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "session replay index file is owned by another user",
                        ));
                    }
                    if meta.mode() & 0o077 != 0 || meta.mode() & 0o600 != 0o600 {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "session replay index file has unsafe permissions",
                        ));
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn protect_index_sidecars(db_path: &Path) -> io::Result<()> {
    for suffix in ["", "-wal", "-shm"] {
        let path = sidecar_path(db_path, suffix);
        match protect_library_created_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn remove_corrupt_index(db_path: &Path) -> io::Result<()> {
    verify_index_files_safe(db_path)?;
    for suffix in ["", "-wal", "-shm"] {
        let path = sidecar_path(db_path, suffix);
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn sql_io(error: rusqlite::Error) -> ReplayHistoryError {
    ReplayHistoryError::Io(io::Error::other(format!(
        "session replay index sqlite error: {}",
        error.sqlite_error_code().map_or("other", |c| match c {
            rusqlite::ErrorCode::DatabaseBusy => "busy",
            rusqlite::ErrorCode::DatabaseLocked => "locked",
            rusqlite::ErrorCode::DatabaseCorrupt => "corrupt",
            rusqlite::ErrorCode::NotADatabase => "not_a_database",
            rusqlite::ErrorCode::CannotOpen => "cant_open",
            rusqlite::ErrorCode::DiskFull => "disk_full",
            _ => "sqlite_failure",
        })
    )))
}

/// Pre-create missing index/WAL/SHM files privately (`0o600` / private DACL)
/// and safely tighten owner-owned permissive sidecar files via `O_NOFOLLOW` +
/// `fchmod` before SQLite opens the database. Symlinks, non-regular files, and
/// files owned by another user are strictly rejected with `PermissionDenied`.
fn ensure_protected_index_files(db_path: &Path) -> io::Result<()> {
    for suffix in ["", "-wal", "-shm"] {
        let path = sidecar_path(db_path, suffix);
        match protect_library_created_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if !meta.file_type().is_file() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "session replay index path is not a regular file",
                    ));
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
                    let uid = unsafe { libc::geteuid() };
                    if meta.uid() != uid {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "session replay index file is owned by another user",
                        ));
                    }
                    if meta.mode() & 0o077 != 0 || meta.mode() & 0o600 != 0o600 {
                        let file = fs::OpenOptions::new()
                            .read(true)
                            .custom_flags(libc::O_NOFOLLOW)
                            .open(&path)?;
                        let fmeta = file.metadata()?;
                        if !fmeta.file_type().is_file() || fmeta.uid() != uid {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "session replay index file changed during permission repair",
                            ));
                        }
                        file.set_permissions(fs::Permissions::from_mode(0o600))?;
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                match create_protected_file_for_append(&path) {
                    Ok(created) => drop(created),
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(error) => return Err(error),
                }
            }
            Err(error) => return Err(error),
        }
    }
    verify_index_files_safe(db_path)
}

fn open_connection(db_path: &Path) -> Result<Connection, ReplayHistoryError> {
    ensure_protected_index_files(db_path)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_CREATE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let conn = Connection::open_with_flags(db_path, flags).map_err(sql_io)?;
    conn.busy_timeout(Duration::from_millis(SQLITE_BUSY_TIMEOUT_MS))
        .map_err(sql_io)?;
    // Preserve pre-created protected `-wal` and `-shm` files across connection
    // close so SQLite does not unlink and recreate them under a permissive
    // process umask or inherited directory DACL.
    let mut persist: std::ffi::c_int = 1;
    // SAFETY: `conn.handle()` is live, SQLite takes a synchronous pointer to
    // an `int`, and `SQLITE_FCNTL_PERSIST_WAL` accepts a null database name
    // for `"main"`.
    let rc = unsafe {
        rusqlite::ffi::sqlite3_file_control(
            conn.handle(),
            std::ptr::null(),
            rusqlite::ffi::SQLITE_FCNTL_PERSIST_WAL,
            (&mut persist as *mut std::ffi::c_int).cast(),
        )
    };
    if rc != rusqlite::ffi::SQLITE_OK {
        return Err(ReplayHistoryError::Io(io::Error::other(
            "session replay index WAL persistence unsupported",
        )));
    }
    let journal: String = conn
        .query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))
        .map_err(sql_io)?;
    if !journal.eq_ignore_ascii_case("wal") {
        return Err(ReplayHistoryError::Io(io::Error::other(
            "session replay index WAL unavailable",
        )));
    }
    conn.execute_batch(
        "PRAGMA synchronous = NORMAL;
         PRAGMA busy_timeout = 5000;
         PRAGMA trusted_schema = OFF;
         PRAGMA temp_store = MEMORY;",
    )
    .map_err(sql_io)?;
    protect_index_sidecars(db_path)?;
    verify_index_files_safe(db_path)?;
    Ok(conn)
}

fn ensure_schema(conn: &Connection) -> Result<bool, rusqlite::Error> {
    let quick: String = conn.query_row("PRAGMA quick_check", [], |r| r.get(0))?;
    if quick != "ok" {
        return Ok(false);
    }
    let has_meta: bool = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='replay_meta'",
            [],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false);
    if has_meta {
        let version: Option<i64> = conn
            .query_row(
                "SELECT schema_version FROM replay_meta WHERE singleton = 1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        if version == Some(INDEX_SCHEMA_VERSION)
            && conn
                .prepare("SELECT id,id_text,file_name,byte_offset,byte_len,line_sha256,timestamp_ms,session_id,session_id_lower,trace_id,provider,model,endpoint,status,tool_names_summary,verdict_summary,search_text,search_text_complete,file_date,file_seq FROM replay_entries LIMIT 0")
                .is_ok()
            && conn
                .prepare("SELECT file_name,file_date,file_seq,dev,ino,byte_offset,tail_sha256,malformed_count FROM replay_files LIMIT 0")
                .is_ok()
        {
            return Ok(true);
        }
        return Ok(false);
    }
    conn.execute_batch(INDEX_SCHEMA)?;
    conn.execute(
        "INSERT INTO replay_meta(singleton, schema_version) VALUES(1, ?1)",
        [INDEX_SCHEMA_VERSION],
    )?;
    Ok(true)
}

fn open_and_prepare(dir: &Path) -> Result<Connection, ReplayHistoryError> {
    let db_path = index_path(dir);
    match open_connection(&db_path) {
        Ok(conn) => match ensure_schema(&conn) {
            Ok(true) => Ok(conn),
            Ok(false) | Err(_) => {
                drop(conn);
                remove_corrupt_index(&db_path)?;
                let conn = open_connection(&db_path)?;
                if !ensure_schema(&conn).map_err(sql_io)? {
                    return Err(ReplayHistoryError::Io(io::Error::other(
                        "session replay index schema initialization failed",
                    )));
                }
                Ok(conn)
            }
        },
        Err(ReplayHistoryError::Io(err)) if err.kind() == io::ErrorKind::PermissionDenied => {
            Err(ReplayHistoryError::Io(err))
        }
        Err(_) => {
            remove_corrupt_index(&db_path)?;
            let conn = open_connection(&db_path)?;
            if !ensure_schema(&conn).map_err(sql_io)? {
                return Err(ReplayHistoryError::Io(io::Error::other(
                    "session replay index schema initialization failed",
                )));
            }
            Ok(conn)
        }
    }
}

struct StoredFileCursor {
    file_date: String,
    file_seq: i64,
    dev: i64,
    ino: i64,
    byte_offset: u64,
    tail_sha256: Vec<u8>,
    malformed_count: u64,
}

#[derive(Clone)]
struct IndexedRowRef {
    id: [u8; 16],
    timestamp_ms: i64,
    file_name: String,
    byte_offset: u64,
    byte_len: u64,
    line_sha256: [u8; 32],
}

fn read_tail_checkpoint(
    source: &Source,
    end_offset: u64,
    cancellation: &ReplayQueryCancellation,
) -> Result<[u8; 32], ReplayHistoryError> {
    cancellation.check()?;
    let start = end_offset.saturating_sub(TAIL_CHECKPOINT_BYTES);
    let len = usize::try_from(end_offset - start)
        .map_err(|_| ReplayHistoryError::Io(io::Error::other("checkpoint overflow")))?;
    let mut file = source.open()?;
    file.seek(SeekFrom::Start(start))?;
    let mut buf = vec![0u8; len];
    if len > 0 {
        file.read_exact(&mut buf).map_err(|err| {
            if err.kind() == io::ErrorKind::UnexpectedEof {
                ReplayHistoryError::Changed
            } else {
                ReplayHistoryError::Io(err)
            }
        })?;
    }
    Ok(Sha256::digest(&buf).into())
}

fn push_search_piece(search: &mut String, complete: &mut bool, piece: &str) {
    if piece.is_empty() || !*complete {
        return;
    }
    let lower = piece.to_lowercase();
    let needed = lower.len() + usize::from(!search.is_empty());
    if search.len() + needed <= MAX_SEARCH_TEXT_BYTES {
        if !search.is_empty() {
            search.push('\n');
        }
        search.push_str(&lower);
    } else {
        *complete = false;
        if search.len() < MAX_SEARCH_TEXT_BYTES {
            if !search.is_empty() && search.len() + 1 < MAX_SEARCH_TEXT_BYTES {
                search.push('\n');
            }
            let room = MAX_SEARCH_TEXT_BYTES.saturating_sub(search.len());
            if room > 0 {
                let mut end = room.min(lower.len());
                while end > 0 && !lower.is_char_boundary(end) {
                    end -= 1;
                }
                search.push_str(&lower[..end]);
            }
        }
    }
}

fn value_is_empty_for_search(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Null => true,
        serde_json::Value::String(text) => text.is_empty(),
        _ => false,
    }
}

fn build_summaries(entry: &ReplayEntry) -> (String, String, String, bool) {
    let mut tool_names = String::new();
    let mut verdicts = String::new();
    if !entry.tool_calls.is_empty() {
        tool_names.push(UNIT_SEP);
        verdicts.push(UNIT_SEP);
        for call in &entry.tool_calls {
            tool_names.push_str(&call.name.to_lowercase());
            tool_names.push(UNIT_SEP);
            verdicts.push_str(&call.decision.to_string());
            verdicts.push(UNIT_SEP);
        }
    }

    // Store ONLY safe structured metadata in SQLite `search_text`: never copy
    // `request_body_redacted`, `response_body_redacted`, tool `arguments_redacted`,
    // or free-text `reason` into SQLite. That preserves the zero-bodies-in-SQLite
    // invariant (including when `config.redact_keys` tightens later) and avoids
    // false-negative free-text searches on JSON escapes or joined stream blocks.
    let mut search = String::new();
    let mut metadata_complete = true;

    push_search_piece(&mut search, &mut metadata_complete, &entry.id.to_string());
    push_search_piece(&mut search, &mut metadata_complete, &entry.session_id);
    if let Some(trace_id) = entry.trace_id {
        push_search_piece(&mut search, &mut metadata_complete, &trace_id.to_string());
    }
    push_search_piece(&mut search, &mut metadata_complete, &entry.model);
    push_search_piece(&mut search, &mut metadata_complete, &entry.endpoint);
    push_search_piece(&mut search, &mut metadata_complete, &entry.provider);
    push_search_piece(&mut search, &mut metadata_complete, &entry.status);
    for call in &entry.tool_calls {
        push_search_piece(&mut search, &mut metadata_complete, &call.name);
        push_search_piece(
            &mut search,
            &mut metadata_complete,
            &call.decision.to_string(),
        );
    }

    // Free-text queries can match request/response bodies, tool arguments, or
    // tool reasons (none of which are stored in SQLite). Mark
    // `search_text_complete` true only when every searchable metadata piece
    // fit in `search_text` and no unindexed body/argument/reason text exists.
    let has_unindexed_content = !value_is_empty_for_search(&entry.request_body_redacted)
        || !value_is_empty_for_search(&entry.response_body_redacted)
        || entry.tool_calls.iter().any(|call| {
            !value_is_empty_for_search(&call.arguments_redacted)
                || call.reason.as_deref().is_some_and(|r| !r.is_empty())
        });
    let complete = metadata_complete && !has_unindexed_content;

    (tool_names, verdicts, search, complete)
}

fn index_file_range(
    tx: &rusqlite::Transaction<'_>,
    source: &Source,
    start_offset: u64,
    prior_malformed: u64,
    cancellation: &ReplayQueryCancellation,
) -> Result<(), ReplayHistoryError> {
    cancellation.check()?;
    let mut file = source.open()?;
    file.seek(SeekFrom::Start(start_offset))?;
    let to_read = source.bytes.saturating_sub(start_offset);
    let mut reader = BufReader::with_capacity(64 * 1024, file.take(to_read));

    let mut insert_stmt = tx
        .prepare_cached(
            "INSERT INTO replay_entries (
                id, id_text, file_name, byte_offset, byte_len, line_sha256,
                timestamp_ms, session_id, session_id_lower, trace_id,
                provider, model, endpoint, status,
                tool_names_summary, verdict_summary,
                search_text, search_text_complete, file_date, file_seq
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6,
                ?7, ?8, ?9, ?10,
                ?11, ?12, ?13, ?14,
                ?15, ?16,
                ?17, ?18, ?19, ?20
             )
             ON CONFLICT(id) DO UPDATE SET
                id_text = excluded.id_text,
                file_name = excluded.file_name,
                byte_offset = excluded.byte_offset,
                byte_len = excluded.byte_len,
                line_sha256 = excluded.line_sha256,
                timestamp_ms = excluded.timestamp_ms,
                session_id = excluded.session_id,
                session_id_lower = excluded.session_id_lower,
                trace_id = excluded.trace_id,
                provider = excluded.provider,
                model = excluded.model,
                endpoint = excluded.endpoint,
                status = excluded.status,
                tool_names_summary = excluded.tool_names_summary,
                verdict_summary = excluded.verdict_summary,
                search_text = excluded.search_text,
                search_text_complete = excluded.search_text_complete,
                file_date = excluded.file_date,
                file_seq = excluded.file_seq
             WHERE (excluded.file_date, excluded.file_seq, excluded.byte_offset)
                >= (replay_entries.file_date, replay_entries.file_seq, replay_entries.byte_offset)",
        )
        .map_err(sql_io)?;

    let file_name = source.file_name();
    let file_date = source.date_str();
    let file_seq = i64::try_from(source.sequence())
        .map_err(|_| ReplayHistoryError::Io(io::Error::other("replay sequence overflow")))?;
    let (dev, ino) = source.dev_ino();

    let mut line = Vec::new();
    let mut offset = start_offset;
    let mut malformed = prior_malformed;

    while let Some((byte_len, oversized)) = read_bounded_line(&mut reader, &mut line, cancellation)?
    {
        if oversized || line.len() > disk::MAX_REPLAY_LINE_BYTES {
            malformed = malformed.saturating_add(1);
            offset = offset.saturating_add(byte_len);
            continue;
        }
        if !line.iter().all(u8::is_ascii_whitespace) {
            match serde_json::from_slice::<ReplayEntry>(&line) {
                Ok(entry) => {
                    let digest: [u8; 32] = Sha256::digest(&line).into();
                    let (tool_names, verdicts, search_text, complete) = build_summaries(&entry);
                    let id_bytes = entry.id.as_bytes();
                    let id_text = entry.id.to_string();
                    let trace_id = entry.trace_id.map(|t| t.to_string()).unwrap_or_default();
                    let offset_i64 = i64::try_from(offset).map_err(|_| {
                        ReplayHistoryError::Io(io::Error::other("replay offset overflow"))
                    })?;
                    let len_i64 = i64::try_from(byte_len).map_err(|_| {
                        ReplayHistoryError::Io(io::Error::other("replay length overflow"))
                    })?;
                    insert_stmt
                        .execute(params![
                            &id_bytes[..],
                            id_text,
                            file_name,
                            offset_i64,
                            len_i64,
                            &digest[..],
                            entry.timestamp_ms,
                            entry.session_id,
                            entry.session_id.to_lowercase(),
                            trace_id,
                            entry.provider.to_lowercase(),
                            entry.model.to_lowercase(),
                            entry.endpoint.to_lowercase(),
                            entry.status.to_lowercase(),
                            tool_names,
                            verdicts,
                            search_text,
                            i64::from(complete),
                            file_date,
                            file_seq,
                        ])
                        .map_err(sql_io)?;
                }
                Err(_) => {
                    malformed = malformed.saturating_add(1);
                }
            }
        }
        offset = offset.saturating_add(byte_len);
    }

    if offset != source.bytes {
        return Err(ReplayHistoryError::Changed);
    }
    let tail_sha256 = read_tail_checkpoint(source, source.bytes, cancellation)?;
    let offset_i64 = i64::try_from(source.bytes)
        .map_err(|_| ReplayHistoryError::Io(io::Error::other("replay offset overflow")))?;
    let malformed_i64 = i64::try_from(malformed)
        .map_err(|_| ReplayHistoryError::Io(io::Error::other("replay malformed overflow")))?;
    tx.execute(
        "INSERT INTO replay_files (
            file_name, file_date, file_seq, dev, ino, byte_offset, tail_sha256, malformed_count
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(file_name) DO UPDATE SET
            file_date = excluded.file_date,
            file_seq = excluded.file_seq,
            dev = excluded.dev,
            ino = excluded.ino,
            byte_offset = excluded.byte_offset,
            tail_sha256 = excluded.tail_sha256,
            malformed_count = excluded.malformed_count",
        params![
            file_name,
            file_date,
            file_seq,
            dev,
            ino,
            offset_i64,
            &tail_sha256[..],
            malformed_i64,
        ],
    )
    .map_err(sql_io)?;
    Ok(())
}

/// Incrementally synchronize SQLite index against the captured `sources`.
/// Reads ONLY newly appended bytes when a file's `(dev, ino)` and checkpoint
/// `tail_sha256` match; rebuilds cleanly if any file was truncated, replaced,
/// or a non-oldest file vanished.
fn sync_index(
    conn: &mut Connection,
    sources: &[Source],
    cancellation: &ReplayQueryCancellation,
) -> Result<usize, ReplayHistoryError> {
    cancellation.check()?;
    let mut stored_files: HashMap<String, StoredFileCursor> = HashMap::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT file_name, file_date, file_seq, dev, ino, byte_offset, tail_sha256, malformed_count FROM replay_files",
            )
            .map_err(sql_io)?;
        let mut rows = stmt.query([]).map_err(sql_io)?;
        while let Some(row) = rows.next().map_err(sql_io)? {
            let name: String = row.get(0).map_err(sql_io)?;
            let byte_offset = u64::try_from(row.get::<_, i64>(5).map_err(sql_io)?)
                .map_err(|_| ReplayHistoryError::Io(io::Error::other("negative offset")))?;
            let malformed_count = u64::try_from(row.get::<_, i64>(7).map_err(sql_io)?)
                .map_err(|_| ReplayHistoryError::Io(io::Error::other("negative malformed")))?;
            stored_files.insert(
                name,
                StoredFileCursor {
                    file_date: row.get(1).map_err(sql_io)?,
                    file_seq: row.get(2).map_err(sql_io)?,
                    dev: row.get(3).map_err(sql_io)?,
                    ino: row.get(4).map_err(sql_io)?,
                    byte_offset,
                    tail_sha256: row.get(6).map_err(sql_io)?,
                    malformed_count,
                },
            );
        }
    }

    let current_names: HashSet<&str> = sources.iter().map(Source::file_name).collect();
    let oldest_current = sources.first().map(|s| {
        (
            s.date_str(),
            i64::try_from(s.sequence()).unwrap_or(i64::MAX),
        )
    });

    let mut needs_full_rebuild = false;
    let mut removed_oldest: Vec<String> = Vec::new();
    for (name, cursor) in &stored_files {
        if !current_names.contains(name.as_str()) {
            let is_strictly_older = oldest_current.as_ref().is_none_or(|(date, seq)| {
                (cursor.file_date.as_str(), cursor.file_seq) < (*date, *seq)
            });
            if is_strictly_older {
                removed_oldest.push(name.clone());
            } else {
                needs_full_rebuild = true;
                break;
            }
        }
    }

    // Determine per-file work: skip, append-only incremental, or full rebuild.
    let mut incremental_work: Vec<(usize, u64, u64)> = Vec::new();
    if !needs_full_rebuild {
        for (idx, source) in sources.iter().enumerate() {
            cancellation.check()?;
            let (dev, ino) = source.dev_ino();
            match stored_files.get(source.file_name()) {
                Some(cursor) => {
                    if cursor.dev != dev || cursor.ino != ino || source.bytes < cursor.byte_offset {
                        needs_full_rebuild = true;
                        break;
                    }
                    let actual_tail =
                        read_tail_checkpoint(source, cursor.byte_offset, cancellation)?;
                    if actual_tail.as_slice() != cursor.tail_sha256.as_slice() {
                        needs_full_rebuild = true;
                        break;
                    }
                    if source.bytes > cursor.byte_offset {
                        incremental_work.push((idx, cursor.byte_offset, cursor.malformed_count));
                    }
                }
                None => {
                    incremental_work.push((idx, 0, 0));
                }
            }
        }
    }

    if needs_full_rebuild {
        let tx = conn.transaction().map_err(sql_io)?;
        tx.execute("DELETE FROM replay_entries", [])
            .map_err(sql_io)?;
        tx.execute("DELETE FROM replay_files", []).map_err(sql_io)?;
        for source in sources {
            index_file_range(&tx, source, 0, 0, cancellation)?;
        }
        tx.commit().map_err(sql_io)?;
    } else if !removed_oldest.is_empty() || !incremental_work.is_empty() {
        let tx = conn.transaction().map_err(sql_io)?;
        for name in &removed_oldest {
            tx.execute("DELETE FROM replay_entries WHERE file_name = ?1", [name])
                .map_err(sql_io)?;
            tx.execute("DELETE FROM replay_files WHERE file_name = ?1", [name])
                .map_err(sql_io)?;
        }
        for (idx, start_offset, prior_malformed) in incremental_work {
            index_file_range(
                &tx,
                &sources[idx],
                start_offset,
                prior_malformed,
                cancellation,
            )?;
        }
        tx.commit().map_err(sql_io)?;
    }

    let total_malformed: i64 = conn
        .query_row(
            "SELECT COALESCE(SUM(malformed_count), 0) FROM replay_files",
            [],
            |r| r.get(0),
        )
        .map_err(sql_io)?;
    Ok(usize::try_from(total_malformed).unwrap_or(0))
}

fn build_where_clause(
    filter: &ReplayHistoryFilter,
    include_query_hint: bool,
) -> (String, Vec<SqlValue>) {
    let mut clauses: Vec<String> = Vec::new();
    let mut params_out: Vec<SqlValue> = Vec::new();
    let mut push_param = |val: SqlValue| -> usize {
        params_out.push(val);
        params_out.len()
    };

    if let Some(from_ms) = filter.from_ms {
        let p = push_param(SqlValue::Integer(from_ms));
        clauses.push(format!("timestamp_ms >= ?{p}"));
    }
    if let Some(to_ms) = filter.to_ms {
        let p = push_param(SqlValue::Integer(to_ms));
        clauses.push(format!("timestamp_ms <= ?{p}"));
    }
    if let Some((ts, id)) = filter.at_or_before {
        let p_ts = push_param(SqlValue::Integer(ts));
        let p_id = push_param(SqlValue::Blob(id.as_bytes().to_vec()));
        clauses.push(format!(
            "(timestamp_ms < ?{p_ts} OR (timestamp_ms = ?{p_ts} AND id <= ?{p_id}))"
        ));
    }
    if let Some((ts, id)) = filter.after {
        let p_ts = push_param(SqlValue::Integer(ts));
        let p_id = push_param(SqlValue::Blob(id.as_bytes().to_vec()));
        clauses.push(format!(
            "(timestamp_ms > ?{p_ts} OR (timestamp_ms = ?{p_ts} AND id > ?{p_id}))"
        ));
    }
    if let Some(provider) = &filter.provider_contains {
        let p = push_param(SqlValue::Text(provider.clone()));
        clauses.push(format!("instr(provider, ?{p}) > 0"));
    }
    if let Some(model) = &filter.model_contains {
        let p = push_param(SqlValue::Text(model.clone()));
        clauses.push(format!("instr(model, ?{p}) > 0"));
    }
    if let Some(status) = &filter.status_contains {
        let p = push_param(SqlValue::Text(status.clone()));
        clauses.push(format!("instr(status, ?{p}) > 0"));
    }
    if let Some(endpoint) = &filter.endpoint_contains {
        let p = push_param(SqlValue::Text(endpoint.clone()));
        clauses.push(format!("instr(endpoint, ?{p}) > 0"));
    }
    if let Some(session_id) = &filter.session_id_contains {
        let p = push_param(SqlValue::Text(session_id.clone()));
        clauses.push(format!("instr(session_id_lower, ?{p}) > 0"));
    }
    if let Some(session_exact) = &filter.session_id_exact {
        let p = push_param(SqlValue::Text(session_exact.clone()));
        clauses.push(format!("session_id = ?{p}"));
    }
    if let Some(trace_id) = &filter.trace_id_contains {
        let p = push_param(SqlValue::Text(trace_id.clone()));
        clauses.push(format!("trace_id != '' AND instr(trace_id, ?{p}) > 0"));
    }
    if let Some(tool) = &filter.tool_contains {
        if tool.contains(UNIT_SEP) {
            clauses.push("0".to_string());
        } else {
            let p = push_param(SqlValue::Text(tool.clone()));
            clauses.push(format!("instr(tool_names_summary, ?{p}) > 0"));
        }
    }
    if let Some(decision) = &filter.decision_exact {
        if decision.contains(UNIT_SEP) {
            clauses.push("0".to_string());
        } else {
            let wrapped = format!("{UNIT_SEP}{decision}{UNIT_SEP}");
            let p = push_param(SqlValue::Text(wrapped));
            clauses.push(format!("instr(verdict_summary, ?{p}) > 0"));
        }
    }
    if include_query_hint && let Some(query) = &filter.query {
        let p = push_param(SqlValue::Text(query.clone()));
        clauses.push(format!(
            "(search_text_complete = 0 OR instr(search_text, ?{p}) > 0)"
        ));
    }

    if clauses.is_empty() {
        (String::new(), params_out)
    } else {
        (format!(" WHERE {}", clauses.join(" AND ")), params_out)
    }
}

fn order_cmp(a: (i64, [u8; 16]), b: (i64, [u8; 16]), oldest_first: bool) -> std::cmp::Ordering {
    if oldest_first {
        a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1))
    } else {
        b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1))
    }
}

fn load_and_verify_row(
    row: &IndexedRowRef,
    source_by_name: &HashMap<&str, &Source>,
    cancellation: &ReplayQueryCancellation,
) -> Result<ReplayEntry, ReplayHistoryError> {
    cancellation.check()?;
    if row.byte_len > disk::MAX_REPLAY_LINE_BYTES as u64 {
        return Err(ReplayHistoryError::Changed);
    }
    let source = source_by_name
        .get(row.file_name.as_str())
        .ok_or(ReplayHistoryError::Changed)?;
    let mut file = source.open()?;
    file.seek(SeekFrom::Start(row.byte_offset))?;
    let mut bytes = Vec::with_capacity(usize::try_from(row.byte_len).unwrap_or(0).min(256 * 1024));
    let mut reader = BufReader::new(file.take(row.byte_len));
    while read_chunk(&mut reader, &mut bytes, cancellation)? {}
    if bytes.len() as u64 != row.byte_len || Sha256::digest(&bytes).as_slice() != row.line_sha256 {
        return Err(ReplayHistoryError::Changed);
    }
    let entry: ReplayEntry =
        serde_json::from_slice(&bytes).map_err(|_| ReplayHistoryError::Changed)?;
    if entry.id.as_bytes() != &row.id || entry.timestamp_ms != row.timestamp_ms {
        return Err(ReplayHistoryError::Changed);
    }
    Ok(entry)
}

fn dedup_recent(recent: &[ReplayEntry]) -> Vec<&ReplayEntry> {
    let mut seen = HashSet::with_capacity(recent.len());
    let mut unique = Vec::with_capacity(recent.len());
    for entry in recent {
        if seen.insert(*entry.id.as_bytes()) {
            unique.push(entry);
        }
    }
    unique
}

fn count_overlap_ids(conn: &Connection, ids: &[[u8; 16]]) -> Result<usize, ReplayHistoryError> {
    let mut overlap = 0usize;
    for chunk in ids.chunks(SQLITE_IN_CHUNK) {
        let placeholders: Vec<String> = (1..=chunk.len()).map(|i| format!("?{i}")).collect();
        let sql = format!(
            "SELECT COUNT(*) FROM replay_entries WHERE id IN ({})",
            placeholders.join(",")
        );
        let values: Vec<SqlValue> = chunk.iter().map(|id| SqlValue::Blob(id.to_vec())).collect();
        let count: i64 = conn
            .query_row(&sql, rusqlite::params_from_iter(values.iter()), |r| {
                r.get(0)
            })
            .map_err(sql_io)?;
        overlap = overlap.saturating_add(usize::try_from(count).unwrap_or(0));
    }
    Ok(overlap)
}

fn matching_overlap_keys(
    conn: &Connection,
    where_clause: &str,
    base_params: &[SqlValue],
    ids: &[[u8; 16]],
    oldest_first: bool,
) -> Result<Vec<(i64, [u8; 16])>, ReplayHistoryError> {
    let mut out = Vec::new();
    for chunk in ids.chunks(SQLITE_IN_CHUNK) {
        let mut params_vec = base_params.to_vec();
        let start_idx = params_vec.len() + 1;
        let placeholders: Vec<String> = (start_idx..start_idx + chunk.len())
            .map(|i| format!("?{i}"))
            .collect();
        for id in chunk {
            params_vec.push(SqlValue::Blob(id.to_vec()));
        }
        let connector = if where_clause.is_empty() {
            " WHERE "
        } else {
            " AND "
        };
        let sql = format!(
            "SELECT timestamp_ms, id FROM replay_entries{where_clause}{connector}id IN ({})",
            placeholders.join(",")
        );
        let mut stmt = conn.prepare(&sql).map_err(sql_io)?;
        let mut rows = stmt
            .query(rusqlite::params_from_iter(params_vec.iter()))
            .map_err(sql_io)?;
        while let Some(row) = rows.next().map_err(sql_io)? {
            let ts: i64 = row.get(0).map_err(sql_io)?;
            let id_blob: Vec<u8> = row.get(1).map_err(sql_io)?;
            let id: [u8; 16] = id_blob
                .as_slice()
                .try_into()
                .map_err(|_| ReplayHistoryError::Io(io::Error::other("invalid id blob")))?;
            out.push((ts, id));
        }
    }
    out.sort_by(|a, b| order_cmp(*a, *b, oldest_first));
    Ok(out)
}

fn parse_row_ref(row: &rusqlite::Row<'_>) -> Result<IndexedRowRef, ReplayHistoryError> {
    let id_blob: Vec<u8> = row.get(0).map_err(sql_io)?;
    let id: [u8; 16] = id_blob
        .as_slice()
        .try_into()
        .map_err(|_| ReplayHistoryError::Io(io::Error::other("invalid id blob")))?;
    let timestamp_ms: i64 = row.get(1).map_err(sql_io)?;
    let file_name: String = row.get(2).map_err(sql_io)?;
    let byte_offset = u64::try_from(row.get::<_, i64>(3).map_err(sql_io)?)
        .map_err(|_| ReplayHistoryError::Io(io::Error::other("invalid offset")))?;
    let byte_len = u64::try_from(row.get::<_, i64>(4).map_err(sql_io)?)
        .map_err(|_| ReplayHistoryError::Io(io::Error::other("invalid length")))?;
    let digest_blob: Vec<u8> = row.get(5).map_err(sql_io)?;
    let line_sha256: [u8; 32] = digest_blob
        .as_slice()
        .try_into()
        .map_err(|_| ReplayHistoryError::Io(io::Error::other("invalid digest blob")))?;
    Ok(IndexedRowRef {
        id,
        timestamp_ms,
        file_name,
        byte_offset,
        byte_len,
        line_sha256,
    })
}

pub(super) fn query_page_indexed(
    dir: &Path,
    recent: &[ReplayEntry],
    sources: &[Source],
    request: ReplayHistoryPageRequest,
    filter: &ReplayHistoryFilter,
    mut extra_match: impl FnMut(&ReplayEntry) -> bool,
    cancellation: &ReplayQueryCancellation,
) -> Result<ReplayHistoryPage, ReplayHistoryError> {
    cancellation.check()?;
    let limit = request.limit.min(200);
    let unique_recent = dedup_recent(recent);
    let recent_id_set: HashSet<[u8; 16]> = unique_recent
        .iter()
        .map(|entry| *entry.id.as_bytes())
        .collect();
    let recent_ids: Vec<[u8; 16]> = unique_recent
        .iter()
        .map(|entry| *entry.id.as_bytes())
        .collect();

    let mut recent_matches: Vec<&ReplayEntry> = unique_recent
        .iter()
        .copied()
        .filter(|entry| filter.matches_structured(entry) && extra_match(entry))
        .collect();
    recent_matches.sort_by(|a, b| {
        order_cmp(
            (a.timestamp_ms, *a.id.as_bytes()),
            (b.timestamp_ms, *b.id.as_bytes()),
            request.oldest_first,
        )
    });

    if sources.is_empty() {
        let total = unique_recent.len();
        let filtered_total = recent_matches.len();
        let sessions = recent_matches
            .into_iter()
            .skip(request.start)
            .take(limit)
            .cloned()
            .collect();
        return Ok(ReplayHistoryPage {
            sessions,
            total,
            filtered_total,
            malformed: 0,
            scanned_files: 0,
            #[cfg(test)]
            sort_spills: 0,
        });
    }

    let dir_lock = lock_for_dir(dir);
    let _guard = dir_lock.lock().unwrap_or_else(|error| error.into_inner());
    let mut conn = open_and_prepare(dir)?;
    let malformed = sync_index(&mut conn, sources, cancellation)?;
    let source_by_name: HashMap<&str, &Source> = sources
        .iter()
        .map(|source| (source.file_name(), source))
        .collect();

    let disk_total: usize = usize::try_from(
        conn.query_row("SELECT COUNT(*) FROM replay_entries", [], |r| {
            r.get::<_, i64>(0)
        })
        .map_err(sql_io)?,
    )
    .unwrap_or(0);
    let overlap_total = count_overlap_ids(&conn, &recent_ids)?;
    let total = disk_total
        .saturating_sub(overlap_total)
        .saturating_add(unique_recent.len());

    let order_sql = if request.oldest_first {
        " ORDER BY timestamp_ms ASC, id ASC"
    } else {
        " ORDER BY timestamp_ms DESC, id ASC"
    };

    if filter.query.is_some() {
        // Free-text body query: SQLite pre-filters by all structured columns
        // plus complete `search_text` non-matches, then only candidate disk
        // rows are sought/verified and evaluated against live redaction keys.
        let (where_clause, base_params) = build_where_clause(filter, true);
        let sql = format!(
            "SELECT id, timestamp_ms, file_name, byte_offset, byte_len, line_sha256 FROM replay_entries{where_clause}{order_sql}"
        );
        let mut stmt = conn.prepare(&sql).map_err(sql_io)?;
        let mut rows = stmt
            .query(rusqlite::params_from_iter(base_params.iter()))
            .map_err(sql_io)?;

        let mut recent_iter = recent_matches.into_iter().peekable();
        let mut filtered_total = 0usize;
        let mut sessions = Vec::with_capacity(limit);

        while let Some(row) = rows.next().map_err(sql_io)? {
            cancellation.check()?;
            let row_ref = parse_row_ref(row)?;
            if recent_id_set.contains(&row_ref.id) {
                continue;
            }
            let entry = load_and_verify_row(&row_ref, &source_by_name, cancellation)?;
            if !extra_match(&entry) {
                continue;
            }
            let disk_key = (entry.timestamp_ms, *entry.id.as_bytes());
            while let Some(&rec) = recent_iter.peek() {
                let rec_key = (rec.timestamp_ms, *rec.id.as_bytes());
                if order_cmp(rec_key, disk_key, request.oldest_first).is_lt() {
                    if filtered_total >= request.start && sessions.len() < limit {
                        sessions.push(rec.clone());
                    }
                    filtered_total = filtered_total.saturating_add(1);
                    recent_iter.next();
                } else {
                    break;
                }
            }
            if filtered_total >= request.start && sessions.len() < limit {
                sessions.push(entry);
            }
            filtered_total = filtered_total.saturating_add(1);
        }
        for rec in recent_iter {
            if filtered_total >= request.start && sessions.len() < limit {
                sessions.push(rec.clone());
            }
            filtered_total = filtered_total.saturating_add(1);
        }

        drop(rows);
        drop(stmt);
        drop(conn);
        for source in sources {
            cancellation.check()?;
            source.verify()?;
        }
        cancellation.check()?;
        return Ok(ReplayHistoryPage {
            sessions,
            total,
            filtered_total,
            malformed,
            scanned_files: sources.len(),
            #[cfg(test)]
            sort_spills: 0,
        });
    }

    // Structured/unfiltered fast path: pure SQLite COUNT(*) + LIMIT/OFFSET,
    // merging with the <= 500 in-memory recent overrides and seeking/verifying
    // ONLY the displayed rows!
    let (where_clause, base_params) = build_where_clause(filter, false);
    let count_sql = format!("SELECT COUNT(*) FROM replay_entries{where_clause}");
    let disk_filtered_all: usize = usize::try_from(
        conn.query_row(
            &count_sql,
            rusqlite::params_from_iter(base_params.iter()),
            |r| r.get::<_, i64>(0),
        )
        .map_err(sql_io)?,
    )
    .unwrap_or(0);
    let shadowed_disk_keys = matching_overlap_keys(
        &conn,
        &where_clause,
        &base_params,
        &recent_ids,
        request.oldest_first,
    )?;
    let filtered_total = disk_filtered_all
        .saturating_sub(shadowed_disk_keys.len())
        .saturating_add(recent_matches.len());

    let mut sessions = Vec::with_capacity(limit);
    if limit > 0 && request.start < filtered_total {
        let r_len = recent_matches.len();
        let s_len = shadowed_disk_keys.len();
        let sql_offset = request.start.saturating_sub(r_len);
        let sql_limit = limit.saturating_add(r_len).saturating_add(s_len);

        let mut page_params = base_params.clone();
        let p_lim = page_params.len() + 1;
        page_params.push(SqlValue::Integer(
            i64::try_from(sql_limit).unwrap_or(i64::MAX),
        ));
        let p_off = page_params.len() + 1;
        page_params.push(SqlValue::Integer(
            i64::try_from(sql_offset).unwrap_or(i64::MAX),
        ));

        let page_sql = format!(
            "SELECT id, timestamp_ms, file_name, byte_offset, byte_len, line_sha256 \
             FROM replay_entries{where_clause}{order_sql} LIMIT ?{p_lim} OFFSET ?{p_off}"
        );
        let mut stmt = conn.prepare(&page_sql).map_err(sql_io)?;
        let mut rows = stmt
            .query(rusqlite::params_from_iter(page_params.iter()))
            .map_err(sql_io)?;
        let mut disk_window: Vec<IndexedRowRef> = Vec::new();
        while let Some(row) = rows.next().map_err(sql_io)? {
            cancellation.check()?;
            disk_window.push(parse_row_ref(row)?);
        }
        drop(rows);
        drop(stmt);

        // Compute the exact starting merged position of `disk_window[0]` (or
        // end-of-disk if `disk_window` is empty), then two-way merge with
        // `recent_matches` to pick the exact slice `[start .. start + limit]`.
        let (first_disk_non_shadowed_before, recent_start_idx) =
            if let Some(first) = disk_window.first() {
                let first_key = (first.timestamp_ms, first.id);
                let s_before = shadowed_disk_keys
                    .partition_point(|k| order_cmp(*k, first_key, request.oldest_first).is_lt());
                let non_shadowed_before = sql_offset.saturating_sub(s_before);
                // Count how many recent matches precede `first_key` so we can skip
                // recent entries before `start` accurately.
                let r_before = recent_matches.partition_point(|entry| {
                    order_cmp(
                        (entry.timestamp_ms, *entry.id.as_bytes()),
                        first_key,
                        request.oldest_first,
                    )
                    .is_lt()
                });
                // Any recent item with index `< r_before` comes BEFORE `first_disk`.
                // Its exact merged index is `non_shadowed_before_that_recent + recent_idx`,
                // wait: earlier non-shadowed disk rows could lie between recent items
                // before `first_key`! If `sql_offset == 0`, `non_shadowed_before == 0`,
                // so recent items `0..r_before` have merged indices `0..r_before` directly!
                // What if `sql_offset > 0`? Then `first_disk` has merged index
                // `non_shadowed_before + r_before <= start` (guaranteed because
                // `sql_offset = start - r_len`, so `non_shadowed_before + r_before
                // <= start - r_len + r_before <= start`!).
                // Therefore EVERY item strictly before `first_disk` (including all
                // `r_before` recent items!) has merged index `< start` and is NOT
                // part of our page! So we start merging right at `merged_idx =
                // non_shadowed_before + r_before` with `recent_idx = r_before`!
                (non_shadowed_before, r_before)
            } else {
                // All disk rows precede `sql_offset`.
                let non_shadowed_disk_total = disk_filtered_all.saturating_sub(s_len);
                (non_shadowed_disk_total, 0)
            };

        enum Selected<'a> {
            Recent(&'a ReplayEntry),
            Disk(IndexedRowRef),
        }

        let mut selected: Vec<Selected<'_>> = Vec::with_capacity(limit);
        if disk_window.is_empty() {
            // Only recent matches can appear past the end of disk rows, OR
            // when `sql_offset == 0` and there are no disk matches at all.
            let mut merged_idx = first_disk_non_shadowed_before;
            for rec in &recent_matches {
                if merged_idx >= request.start && selected.len() < limit {
                    selected.push(Selected::Recent(rec));
                }
                merged_idx = merged_idx.saturating_add(1);
                if selected.len() >= limit {
                    break;
                }
            }
        } else {
            let mut merged_idx = first_disk_non_shadowed_before.saturating_add(recent_start_idx);
            let mut r_idx = if sql_offset == 0 { 0 } else { recent_start_idx };
            if sql_offset == 0 {
                merged_idx = 0;
            }
            let mut d_idx = 0usize;
            while selected.len() < limit
                && (d_idx < disk_window.len() || r_idx < recent_matches.len())
            {
                // Skip shadowed disk rows (overridden by `self.recent`).
                while d_idx < disk_window.len() && recent_id_set.contains(&disk_window[d_idx].id) {
                    d_idx += 1;
                }
                let take_recent = match (recent_matches.get(r_idx), disk_window.get(d_idx)) {
                    (Some(rec), Some(disk_row)) => {
                        let rk = (rec.timestamp_ms, *rec.id.as_bytes());
                        let dk = (disk_row.timestamp_ms, disk_row.id);
                        order_cmp(rk, dk, request.oldest_first).is_lt()
                    }
                    (Some(_), None) => true,
                    (None, Some(_)) => false,
                    (None, None) => break,
                };
                if take_recent {
                    if merged_idx >= request.start {
                        selected.push(Selected::Recent(recent_matches[r_idx]));
                    }
                    r_idx += 1;
                    merged_idx = merged_idx.saturating_add(1);
                } else {
                    if merged_idx >= request.start {
                        selected.push(Selected::Disk(disk_window[d_idx].clone()));
                    }
                    d_idx += 1;
                    merged_idx = merged_idx.saturating_add(1);
                }
            }
        }

        // Release SQLite connection before seeking/verifying displayed rows on disk.
        drop(conn);
        for item in selected {
            match item {
                Selected::Recent(entry) => sessions.push(entry.clone()),
                Selected::Disk(row_ref) => {
                    sessions.push(load_and_verify_row(
                        &row_ref,
                        &source_by_name,
                        cancellation,
                    )?);
                }
            }
        }
    } else {
        drop(conn);
    }

    for source in sources {
        cancellation.check()?;
        source.verify()?;
    }
    cancellation.check()?;
    Ok(ReplayHistoryPage {
        sessions,
        total,
        filtered_total,
        malformed,
        scanned_files: sources.len(),
        #[cfg(test)]
        sort_spills: 0,
    })
}

pub(super) fn find_indexed(
    dir: &Path,
    sources: &[Source],
    id: Uuid,
    cancellation: &ReplayQueryCancellation,
) -> Result<(Option<ReplayEntry>, usize), ReplayHistoryError> {
    cancellation.check()?;
    if sources.is_empty() {
        return Ok((None, 0));
    }
    let dir_lock = lock_for_dir(dir);
    let _guard = dir_lock.lock().unwrap_or_else(|error| error.into_inner());
    let mut conn = open_and_prepare(dir)?;
    let malformed = sync_index(&mut conn, sources, cancellation)?;

    let row_ref: Option<IndexedRowRef> = conn
        .query_row(
            "SELECT id, timestamp_ms, file_name, byte_offset, byte_len, line_sha256 \
             FROM replay_entries WHERE id = ?1",
            [&id.as_bytes()[..]],
            |row| Ok(parse_row_ref(row)),
        )
        .optional()
        .map_err(sql_io)?
        .transpose()?;
    drop(conn);

    let source_by_name: HashMap<&str, &Source> = sources
        .iter()
        .map(|source| (source.file_name(), source))
        .collect();
    let found = match row_ref {
        Some(row_ref) => Some(load_and_verify_row(
            &row_ref,
            &source_by_name,
            cancellation,
        )?),
        None => None,
    };

    for source in sources {
        cancellation.check()?;
        source.verify()?;
    }
    cancellation.check()?;
    Ok((found, malformed))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_entry() -> ReplayEntry {
        ReplayEntry {
            id: Uuid::new_v4(),
            session_id: "sess-1".into(),
            trace_id: None,
            timestamp_ms: 1_700_000_000_000,
            endpoint: "/v1/messages".into(),
            provider: "anthropic".into(),
            model: "claude".into(),
            request_body_redacted: serde_json::Value::Null,
            response_body_redacted: serde_json::Value::Null,
            tool_calls: Vec::new(),
            status: "allow".into(),
            latency_ms: 12,
            wire_format: String::new(),
            client_capture: None,
            upstream_provider_name: String::new(),
            upstream_model: String::new(),
            route_model: String::new(),
            reasoning_effort: None,
        }
    }

    #[test]
    fn r17_o6_build_summaries_computes_accurate_search_text_complete() {
        let metadata_only = sample_entry();
        let (_, _, _, complete) = build_summaries(&metadata_only);
        assert!(complete);

        let mut with_body = sample_entry();
        with_body.response_body_redacted = serde_json::json!({"text": "hello"});
        let (_, _, _, complete_body) = build_summaries(&with_body);
        assert!(!complete_body);

        let mut truncated_meta = sample_entry();
        truncated_meta.session_id = "s".repeat(MAX_SEARCH_TEXT_BYTES + 100);
        let (_, _, _, complete_trunc) = build_summaries(&truncated_meta);
        assert!(!complete_trunc);
    }

    #[test]
    fn r17_o3_read_chunk_and_bounded_line_enforce_max_replay_line_bytes() {
        let cancel = ReplayQueryCancellation::default();
        let mut oversized = vec![b'a'; disk::MAX_REPLAY_LINE_BYTES + 128];
        oversized.push(b'\n');
        oversized.extend_from_slice(b"{\"ok\":true}\n");

        let mut reader = BufReader::new(oversized.as_slice());
        let mut line = Vec::new();
        assert_eq!(
            read_bounded_line(&mut reader, &mut line, &cancel).unwrap(),
            Some(((disk::MAX_REPLAY_LINE_BYTES + 129) as u64, true))
        );
        assert!(line.is_empty());
        assert_eq!(
            read_bounded_line(&mut reader, &mut line, &cancel).unwrap(),
            Some((12, false))
        );
        assert_eq!(line, b"{\"ok\":true}\n");

        let mut chunk_reader = BufReader::new(oversized.as_slice());
        let mut chunk_buf = Vec::new();
        let err = loop {
            match read_chunk(&mut chunk_reader, &mut chunk_buf, &cancel) {
                Ok(true) => continue,
                Ok(false) => panic!("expected oversized error"),
                Err(err) => break err,
            }
        };
        assert!(matches!(err, ReplayHistoryError::Io(_)));
    }

    #[test]
    fn r43_a2_load_and_verify_row_rejects_oversized_byte_len() {
        let cancel = ReplayQueryCancellation::default();
        let row = IndexedRowRef {
            id: [0u8; 16],
            timestamp_ms: 0,
            file_name: "replay-2026-12-22.jsonl".to_string(),
            byte_offset: 0,
            byte_len: (disk::MAX_REPLAY_LINE_BYTES as u64).saturating_add(1),
            line_sha256: [0u8; 32],
        };
        let sources = HashMap::new();
        let err = load_and_verify_row(&row, &sources, &cancel).unwrap_err();
        assert!(matches!(err, ReplayHistoryError::Changed));
    }
}
