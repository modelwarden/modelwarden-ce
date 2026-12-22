//! Retained Replay queries. Call outside the async executor and store lock.
//!
//! Payload memory is the recent store snapshot, one decoded input record, and
//! the requested page (at most 200 records). Large legacy records stay readable.
//! Sort runs contain only fixed-size IDs, times, locations and content digests;
//! anonymous private temporary files are closed on success, failure or cancellation.

use super::{ReplayEntry, disk};
use crate::sensitive_file::{
    ProtectedFileAccess, ProtectedFileIdentity, SecurityMetadataFingerprint, open_protected_file,
};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, Metadata},
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use uuid::Uuid;

mod sort;
#[cfg(test)]
mod tests;

use sort::{Record, SortOrder, Sorter};

#[derive(Debug, thiserror::Error)]
pub enum ReplayHistoryError {
    #[error("Replay history changed during the query; retry the request")]
    Changed,
    #[error("Replay history query was cancelled")]
    Cancelled,
    #[error("Replay history storage operation failed")]
    Io(#[from] io::Error),
}

type Result<T> = std::result::Result<T, ReplayHistoryError>;

#[derive(Clone, Default)]
pub struct ReplayQueryCancellation(Arc<AtomicBool>);

impl ReplayQueryCancellation {
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    pub(super) fn check(&self) -> Result<()> {
        if self.0.load(Ordering::Relaxed) {
            Err(ReplayHistoryError::Cancelled)
        } else {
            Ok(())
        }
    }
}

#[derive(Clone, Copy)]
pub struct ReplayHistoryPageRequest {
    pub start: usize,
    pub limit: usize,
    pub oldest_first: bool,
}

/// Structured filter pushed down into the derived SQLite replay index.
///
/// String substring fields (`*_contains`, `query`) and `decision_exact` are
/// expected to be trimmed and lowercased by the caller; `session_id_exact` is
/// matched case-sensitively.
#[derive(Clone, Debug, Default)]
pub struct ReplayHistoryFilter {
    pub from_ms: Option<i64>,
    pub to_ms: Option<i64>,
    pub provider_contains: Option<String>,
    pub model_contains: Option<String>,
    pub status_contains: Option<String>,
    pub endpoint_contains: Option<String>,
    pub session_id_contains: Option<String>,
    pub session_id_exact: Option<String>,
    pub trace_id_contains: Option<String>,
    pub tool_contains: Option<String>,
    pub decision_exact: Option<String>,
    pub query: Option<String>,
    pub at_or_before: Option<(i64, Uuid)>,
    pub after: Option<(i64, Uuid)>,
}

impl ReplayHistoryFilter {
    pub fn matches_structured(&self, entry: &ReplayEntry) -> bool {
        fn contains(filter: &Option<String>, value: &str) -> bool {
            filter
                .as_ref()
                .is_none_or(|needle| value.to_lowercase().contains(needle))
        }
        self.from_ms.is_none_or(|from| entry.timestamp_ms >= from)
            && self.to_ms.is_none_or(|to| entry.timestamp_ms <= to)
            && self
                .at_or_before
                .is_none_or(|bound| (entry.timestamp_ms, entry.id) <= bound)
            && self
                .after
                .is_none_or(|bound| (entry.timestamp_ms, entry.id) > bound)
            && contains(&self.provider_contains, &entry.provider)
            && contains(&self.model_contains, &entry.model)
            && contains(&self.status_contains, &entry.status)
            && contains(&self.endpoint_contains, &entry.endpoint)
            && contains(&self.session_id_contains, &entry.session_id)
            && self
                .session_id_exact
                .as_deref()
                .is_none_or(|exact| entry.session_id == exact)
            && self.trace_id_contains.as_ref().is_none_or(|trace| {
                entry
                    .trace_id
                    .is_some_and(|id| id.to_string().contains(trace))
            })
            && self.tool_contains.as_ref().is_none_or(|tool| {
                entry
                    .tool_calls
                    .iter()
                    .any(|call| call.name.to_lowercase().contains(tool))
            })
            && self.decision_exact.as_ref().is_none_or(|decision| {
                entry
                    .tool_calls
                    .iter()
                    .any(|call| call.decision.to_string() == *decision)
            })
    }
}

#[derive(Debug)]
pub struct ReplayHistoryPage {
    pub sessions: Vec<ReplayEntry>,
    /// Unique valid IDs, including recent memory-only captures.
    pub total: usize,
    pub filtered_total: usize,
    /// Corrupt nonempty records skipped. Totals exclude these records.
    pub malformed: usize,
    pub scanned_files: usize,
    #[cfg(test)]
    pub(super) sort_spills: usize,
}

pub struct ReplayHistorySnapshot {
    // Newest capture first; these copies take precedence over sidecar truncation.
    recent: Vec<ReplayEntry>,
    directory: Option<PathBuf>,
}

impl ReplayHistorySnapshot {
    pub(super) fn new(recent: Vec<ReplayEntry>, directory: Option<PathBuf>) -> Self {
        Self { recent, directory }
    }

    pub fn recent_entries(&self) -> &[ReplayEntry] {
        &self.recent
    }

    pub fn is_persistent(&self) -> bool {
        self.directory.is_some()
    }

    pub fn page(
        &self,
        request: ReplayHistoryPageRequest,
        matches: impl FnMut(&ReplayEntry) -> bool,
        cancellation: &ReplayQueryCancellation,
    ) -> Result<ReplayHistoryPage> {
        self.page_with_run_size(request, matches, cancellation, 2048)
    }

    /// Indexed retained-history page query backed by the derived SQLite
    /// metadata index (`session-replay-index.sqlite3`).
    ///
    /// Structured filters run directly in SQLite (`COUNT(*)` + `LIMIT`/`OFFSET`)
    /// and only the displayed disk rows are sought and verified against
    /// `line_sha256`. When `filter.query` is `Some`, `extra_match` is called on
    /// candidate entries to evaluate free-text body matching under live
    /// redaction keys.
    pub fn page_filtered(
        &self,
        request: ReplayHistoryPageRequest,
        filter: &ReplayHistoryFilter,
        extra_match: impl FnMut(&ReplayEntry) -> bool,
        cancellation: &ReplayQueryCancellation,
    ) -> Result<ReplayHistoryPage> {
        cancellation.check()?;
        let sources = self.sources(cancellation)?;
        match &self.directory {
            Some(dir) if !sources.is_empty() => super::index::query_page_indexed(
                dir,
                &self.recent,
                &sources,
                request,
                filter,
                extra_match,
                cancellation,
            ),
            _ => super::index::query_page_indexed(
                std::path::Path::new(""),
                &self.recent,
                &[],
                request,
                filter,
                extra_match,
                cancellation,
            ),
        }
    }

    fn page_with_run_size(
        &self,
        request: ReplayHistoryPageRequest,
        mut matches: impl FnMut(&ReplayEntry) -> bool,
        cancellation: &ReplayQueryCancellation,
        run_size: usize,
    ) -> Result<ReplayHistoryPage> {
        cancellation.check()?;
        let sources = self.sources(cancellation)?;
        let mut identities = Sorter::new(SortOrder::Identity, run_size);
        let mut malformed = 0usize;
        for (index, source) in sources.iter().enumerate() {
            malformed = malformed.saturating_add(source.scan(
                cancellation,
                |entry, offset, bytes, digest| {
                    identities.push(
                        Record {
                            id: *entry.id.as_bytes(),
                            timestamp: entry.timestamp_ms,
                            source: index as u64,
                            offset,
                            bytes,
                            digest,
                            matches: matches(&entry),
                        },
                        cancellation,
                    )
                },
            )?);
        }
        for (index, entry) in self.recent.iter().enumerate() {
            identities.push(
                Record {
                    id: *entry.id.as_bytes(),
                    timestamp: entry.timestamp_ms,
                    source: u64::MAX,
                    offset: u64::MAX - index as u64,
                    bytes: 0,
                    digest: [0; 32],
                    matches: matches(entry),
                },
                cancellation,
            )?;
        }
        let mut identities = identities.finish(cancellation)?;
        let mut timeline = Sorter::new(
            SortOrder::Time {
                oldest: request.oldest_first,
            },
            run_size,
        );
        let mut total = 0usize;
        let mut filtered_total = 0usize;
        let mut previous_id = None;
        while let Some(record) = identities.next(cancellation)? {
            if previous_id == Some(record.id) {
                continue;
            }
            previous_id = Some(record.id);
            total = total.saturating_add(1);
            // Deduplicate BEFORE filtering: an older matching copy must not
            // resurrect an ID whose authoritative memory/latest version differs.
            if record.matches {
                filtered_total = filtered_total.saturating_add(1);
                timeline.push(record, cancellation)?;
            }
        }
        let mut timeline = timeline.finish(cancellation)?;
        let mut sessions = Vec::new();
        let limit = request.limit.min(200);
        let mut index = 0usize;
        while let Some(record) = timeline.next(cancellation)? {
            if index >= request.start && sessions.len() < limit {
                sessions.push(self.load(&record, &sources, cancellation)?);
            }
            index = index.saturating_add(1);
            if index >= request.start && sessions.len() >= limit {
                break;
            }
        }
        // Removal, replacement or truncation must never become a successful
        // empty/partial page with a purportedly complete count.
        for source in &sources {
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
            sort_spills: identities.spills + timeline.spills,
        })
    }

    /// Exact-ID detail/export lookup. Memory wins; on disk the latest retained
    /// file/line wins via the derived SQLite index, with `line_sha256`
    /// verification on the loaded disk record. Returns skipped-record
    /// information even when absent.
    pub fn find(
        &self,
        id: Uuid,
        cancellation: &ReplayQueryCancellation,
    ) -> Result<(Option<ReplayEntry>, usize)> {
        cancellation.check()?;
        if let Some(entry) = self.recent.iter().find(|entry| entry.id == id) {
            return Ok((Some(entry.clone()), 0));
        }
        let sources = self.sources(cancellation)?;
        let Some(dir) = &self.directory else {
            return Ok((None, 0));
        };
        if sources.is_empty() {
            return Ok((None, 0));
        }
        super::index::find_indexed(dir, &sources, id, cancellation)
    }

    fn sources(&self, cancellation: &ReplayQueryCancellation) -> Result<Vec<Source>> {
        cancellation.check()?;
        let Some(directory) = &self.directory else {
            return Ok(Vec::new());
        };
        disk::inventory(directory)
            .map_err(source_error)?
            .files
            .into_iter()
            .map(|file| {
                cancellation.check()?;
                let source = Source::capture(file)?;
                Ok(source)
            })
            .collect()
    }

    fn load(
        &self,
        record: &Record,
        sources: &[Source],
        cancellation: &ReplayQueryCancellation,
    ) -> Result<ReplayEntry> {
        cancellation.check()?;
        if record.source == u64::MAX {
            return self
                .recent
                .get((u64::MAX - record.offset) as usize)
                .cloned()
                .ok_or(ReplayHistoryError::Changed);
        }
        let source = sources
            .get(record.source as usize)
            .ok_or(ReplayHistoryError::Changed)?;
        let mut file = source.open()?;
        file.seek(SeekFrom::Start(record.offset))?;
        let mut bytes = Vec::new();
        let mut reader = BufReader::new(file.take(record.bytes));
        while read_chunk(&mut reader, &mut bytes, cancellation)? {}
        if bytes.len() as u64 != record.bytes || Sha256::digest(&bytes).as_slice() != record.digest
        {
            return Err(ReplayHistoryError::Changed);
        }
        let entry: ReplayEntry =
            serde_json::from_slice(&bytes).map_err(|_| ReplayHistoryError::Changed)?;
        if entry.id.as_bytes() != &record.id || entry.timestamp_ms != record.timestamp {
            return Err(ReplayHistoryError::Changed);
        }
        Ok(entry)
    }
}

pub(super) struct Source {
    path: PathBuf,
    file_name: String,
    date_str: String,
    sequence: u64,
    pub(super) bytes: u64,
    metadata: Metadata,
    identity: ProtectedFileIdentity,
    security_fingerprint: SecurityMetadataFingerprint,
}

impl Source {
    fn capture(file: disk::Sidecar) -> Result<Self> {
        let protected =
            open_protected_file(&file.path, ProtectedFileAccess::ReadOnly).map_err(source_error)?;
        let metadata = protected.file().metadata()?;
        if !metadata.is_file() || metadata.len() < file.bytes {
            return Err(ReplayHistoryError::Changed);
        }
        let file_name = file
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(ReplayHistoryError::Changed)?
            .to_owned();
        let date_str = file.date.format("%Y-%m-%d").to_string();
        Ok(Self {
            path: file.path,
            file_name,
            date_str,
            sequence: file.sequence,
            bytes: file.bytes,
            metadata,
            identity: protected.identity().clone(),
            security_fingerprint: protected.fingerprint(),
        })
    }

    pub(super) fn file_name(&self) -> &str {
        &self.file_name
    }

    pub(super) fn date_str(&self) -> &str {
        &self.date_str
    }

    pub(super) fn sequence(&self) -> u64 {
        self.sequence
    }

    pub(super) fn dev_ino(&self) -> (i64, i64) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            (self.metadata.dev() as i64, self.metadata.ino() as i64)
        }
        #[cfg(not(unix))]
        {
            let created = self
                .metadata
                .created()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok());
            created.map_or((0, 0), |d| {
                (d.as_secs() as i64, i64::from(d.subsec_nanos()))
            })
        }
    }

    fn check_metadata(&self, metadata: &Metadata) -> Result<()> {
        if !metadata.is_file() || metadata.len() < self.bytes {
            return Err(ReplayHistoryError::Changed);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.dev() != self.metadata.dev() || metadata.ino() != self.metadata.ino() {
                return Err(ReplayHistoryError::Changed);
            }
        }
        // An ordinary append may change mtime while preserving the captured prefix.
        // In-place changes at the same length are never ordinary appends.
        if metadata.len() == self.metadata.len()
            && metadata.modified().ok() != self.metadata.modified().ok()
        {
            return Err(ReplayHistoryError::Changed);
        }
        #[cfg(not(unix))]
        if metadata.created().ok() != self.metadata.created().ok() {
            return Err(ReplayHistoryError::Changed);
        }
        Ok(())
    }

    pub(super) fn verify(&self) -> Result<()> {
        let _ = self.open()?;
        Ok(())
    }

    pub(super) fn open(&self) -> Result<File> {
        // Capture established that this exact path was a valid protected
        // sidecar. Any later failure to reopen it, including replacement with
        // a symlink/reparse point, means the captured source changed while the
        // query was in progress.
        let protected = open_protected_file(&self.path, ProtectedFileAccess::ReadOnly)
            .map_err(|_| ReplayHistoryError::Changed)?;
        if protected.identity() != &self.identity
            || protected.fingerprint() != self.security_fingerprint
        {
            return Err(ReplayHistoryError::Changed);
        }
        let file = protected.into_file();
        self.check_metadata(&file.metadata()?)?;
        Ok(file)
    }

    fn scan(
        &self,
        cancellation: &ReplayQueryCancellation,
        mut visit: impl FnMut(ReplayEntry, u64, u64, [u8; 32]) -> Result<()>,
    ) -> Result<usize> {
        let mut reader = BufReader::new(self.open()?.take(self.bytes));
        let mut line = Vec::new();
        let mut offset = 0u64;
        let mut malformed = 0usize;
        loop {
            line.clear();
            let mut raw_bytes = 0u64;
            let mut oversized = false;
            loop {
                cancellation.check()?;
                let available = reader.fill_buf()?;
                if available.is_empty() {
                    break;
                }
                let (take, hit_newline) = match available.iter().position(|byte| *byte == b'\n') {
                    Some(idx) => (idx + 1, true),
                    None => (available.len(), false),
                };
                raw_bytes = raw_bytes.saturating_add(take as u64);
                if !oversized {
                    if line.len().saturating_add(take) > disk::MAX_REPLAY_LINE_BYTES {
                        oversized = true;
                        line.clear();
                        line.shrink_to_fit();
                    } else {
                        line.extend_from_slice(&available[..take]);
                    }
                }
                reader.consume(take);
                if hit_newline {
                    break;
                }
            }
            if raw_bytes == 0 {
                break;
            }
            if oversized {
                malformed = malformed.saturating_add(1);
            } else if !line.iter().all(u8::is_ascii_whitespace) {
                match serde_json::from_slice(&line) {
                    Ok(entry) => visit(entry, offset, raw_bytes, Sha256::digest(&line).into())?,
                    Err(_) => malformed = malformed.saturating_add(1),
                }
            }
            offset = offset.saturating_add(raw_bytes);
        }
        if offset != self.bytes {
            return Err(ReplayHistoryError::Changed);
        }
        self.verify()?;
        Ok(malformed)
    }
}

/// One bounded buffer read, stopping at a newline. Cancellation is checked even
/// within a legacy multi-megabyte record, rather than only between records.
/// Enforces [`disk::MAX_REPLAY_LINE_BYTES`] so callers cannot accumulate
/// unbounded bytes in `bytes`.
pub(super) fn read_chunk(
    reader: &mut impl BufRead,
    bytes: &mut Vec<u8>,
    cancellation: &ReplayQueryCancellation,
) -> Result<bool> {
    cancellation.check()?;
    let buffer = reader.fill_buf()?;
    if buffer.is_empty() {
        return Ok(false);
    }
    let count = buffer
        .iter()
        .position(|byte| *byte == b'\n')
        .map_or(buffer.len(), |position| position + 1);
    if bytes.len().saturating_add(count) > disk::MAX_REPLAY_LINE_BYTES {
        reader.consume(count);
        return Err(ReplayHistoryError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "replay line exceeds maximum byte limit",
        )));
    }
    bytes.extend_from_slice(&buffer[..count]);
    reader.consume(count);
    Ok(true)
}

/// Read one line into `line`, enforcing [`disk::MAX_REPLAY_LINE_BYTES`].
/// If a line exceeds the cap, drains through its terminating newline (or EOF)
/// in constant memory and returns `Ok(Some((raw_bytes, true)))` with `line`
/// cleared. Returns `Ok(None)` at EOF.
pub(super) fn read_bounded_line(
    reader: &mut impl BufRead,
    line: &mut Vec<u8>,
    cancellation: &ReplayQueryCancellation,
) -> Result<Option<(u64, bool)>> {
    line.clear();
    let mut raw_bytes = 0u64;
    let mut oversized = false;
    loop {
        cancellation.check()?;
        let available = reader.fill_buf()?;
        if available.is_empty() {
            break;
        }
        let (take, hit_newline) = match available.iter().position(|byte| *byte == b'\n') {
            Some(idx) => (idx + 1, true),
            None => (available.len(), false),
        };
        raw_bytes = raw_bytes.saturating_add(take as u64);
        if !oversized {
            if line.len().saturating_add(take) > disk::MAX_REPLAY_LINE_BYTES {
                oversized = true;
                line.clear();
                line.shrink_to_fit();
            } else {
                line.extend_from_slice(&available[..take]);
            }
        }
        reader.consume(take);
        if hit_newline {
            break;
        }
    }
    if raw_bytes == 0 {
        return Ok(None);
    }
    Ok(Some((raw_bytes, oversized)))
}

fn source_error(error: io::Error) -> ReplayHistoryError {
    if error.kind() == io::ErrorKind::NotFound {
        ReplayHistoryError::Changed
    } else {
        ReplayHistoryError::Io(error)
    }
}
