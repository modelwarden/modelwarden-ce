//! Flat Replay file inventory, rotation and explicit disk-budget admission.

use super::{SIDECAR_FILE_PREFIX, SIDECAR_FILE_SUFFIX};
use crate::sensitive_file::{
    ProtectedFileAccess, create_private_directory, open_protected_file,
    open_protected_file_for_append, remove_protected_file_if_identity,
};
use chrono::NaiveDate;
use std::{
    fs, io,
    path::{Path, PathBuf},
};

/// Hard cap on a single replay JSONL line during hydration and history scans
/// (16 MiB — preserves large multi-MiB legacy records while preventing OOM on
/// corrupt newline-free files; Antinomy #012 Bug 9).
pub(super) const MAX_REPLAY_LINE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Default)]
pub(super) struct ReadSummary {
    pub malformed: usize,
}

#[cfg(test)]
pub(super) fn read_entries(
    path: &Path,
    mut visit: impl FnMut(super::ReplayEntry),
) -> io::Result<ReadSummary> {
    use io::{BufRead, Read};
    let file = open_protected_file(path, ProtectedFileAccess::ReadOnly)?.into_file();
    // Appends after this file snapshot belong to a subsequent read.
    let bytes = file.metadata()?.len();
    let mut reader = io::BufReader::new(file.take(bytes));
    let mut summary = ReadSummary::default();
    let mut line = Vec::new();
    let mut oversized;
    loop {
        line.clear();
        oversized = false;
        let mut saw_any = false;
        loop {
            let available = match reader.fill_buf() {
                Ok(buf) => buf,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            if available.is_empty() {
                break;
            }
            saw_any = true;
            let (take, hit_newline) = match available.iter().position(|byte| *byte == b'\n') {
                Some(idx) => (idx + 1, true),
                None => (available.len(), false),
            };
            if !oversized {
                if line.len().saturating_add(take) > MAX_REPLAY_LINE_BYTES {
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
        if !saw_any {
            break;
        }
        if oversized {
            summary.malformed = summary.malformed.saturating_add(1);
            continue;
        }
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        match serde_json::from_slice(&line) {
            Ok(entry) => visit(entry),
            Err(_) => summary.malformed = summary.malformed.saturating_add(1),
        }
    }
    Ok(summary)
}

pub(super) const INDEX_FILE_NAME: &str = "session-replay-index.sqlite3";

pub(super) fn is_derived_index_file(name: &str) -> bool {
    matches!(
        name,
        "session-replay-index.sqlite3"
            | "session-replay-index.sqlite3-wal"
            | "session-replay-index.sqlite3-shm"
    )
}

/// Read up to `max_entries` newest valid entries from the END of `path` using
/// reverse-chunk seeks from EOF, returning them newest-first.
///
/// Avoids forward-scanning multi-hundred-MiB daily sidecars on boot when only
/// the newest `max_capacity` entries are needed in memory. Handles arbitrarily
/// large legacy lines without quadratic copying.
pub(super) fn read_tail_entries(
    path: &Path,
    max_entries: usize,
) -> io::Result<(Vec<super::ReplayEntry>, ReadSummary)> {
    use io::{Read, Seek, SeekFrom};
    let mut file = open_protected_file(path, ProtectedFileAccess::ReadOnly)?.into_file();
    let mut summary = ReadSummary::default();
    if max_entries == 0 {
        return Ok((Vec::new(), summary));
    }
    let file_len = file.metadata()?.len();
    if file_len == 0 {
        return Ok((Vec::new(), summary));
    }

    const CHUNK_SIZE: u64 = 128 * 1024;
    let mut newest_first = Vec::with_capacity(max_entries.min(512));
    // Segments of a line spanning chunk boundaries, stored in reverse order
    // (the suffix read from newer chunks first). Total buffered bytes are
    // capped at MAX_REPLAY_LINE_BYTES to prevent OOM on newline-free files.
    let mut trailing_parts: Vec<Vec<u8>> = Vec::new();
    let mut trailing_bytes: usize = 0;
    let mut skip_oversized_line = false;
    let mut line_buf: Vec<u8> = Vec::new();
    let mut pos = file_len;

    let parse_slice =
        |slice: &[u8], newest_first: &mut Vec<super::ReplayEntry>, summary: &mut ReadSummary| {
            if slice.iter().all(u8::is_ascii_whitespace) {
                return;
            }
            match serde_json::from_slice::<super::ReplayEntry>(slice) {
                Ok(entry) => newest_first.push(entry),
                Err(_) => summary.malformed = summary.malformed.saturating_add(1),
            }
        };

    'chunks: while pos > 0 && newest_first.len() < max_entries {
        let start = pos.saturating_sub(CHUNK_SIZE);
        let chunk_len = usize::try_from(pos - start)
            .map_err(|_| io::Error::other("replay chunk length overflow"))?;
        let mut chunk = vec![0u8; chunk_len];
        file.seek(SeekFrom::Start(start))?;
        file.read_exact(&mut chunk)?;
        pos = start;

        let mut end = chunk.len();
        while let Some(nl) = chunk[..end].iter().rposition(|&byte| byte == b'\n') {
            let head = &chunk[nl + 1..end];
            if skip_oversized_line {
                summary.malformed = summary.malformed.saturating_add(1);
                skip_oversized_line = false;
                trailing_parts.clear();
                trailing_bytes = 0;
            } else if trailing_parts.is_empty() {
                if head.len() > MAX_REPLAY_LINE_BYTES {
                    summary.malformed = summary.malformed.saturating_add(1);
                } else {
                    parse_slice(head, &mut newest_first, &mut summary);
                }
            } else {
                let total_len = trailing_bytes.saturating_add(head.len());
                if total_len > MAX_REPLAY_LINE_BYTES {
                    summary.malformed = summary.malformed.saturating_add(1);
                } else {
                    line_buf.clear();
                    line_buf.extend_from_slice(head);
                    for part in trailing_parts.iter().rev() {
                        line_buf.extend_from_slice(part);
                    }
                    parse_slice(&line_buf, &mut newest_first, &mut summary);
                }
                trailing_parts.clear();
                trailing_bytes = 0;
            }
            end = nl;
            if newest_first.len() >= max_entries {
                break 'chunks;
            }
        }
        if end > 0 && !skip_oversized_line {
            let next_bytes = trailing_bytes.saturating_add(end);
            if next_bytes > MAX_REPLAY_LINE_BYTES {
                skip_oversized_line = true;
                trailing_parts.clear();
                trailing_parts.shrink_to_fit();
                trailing_bytes = 0;
            } else {
                trailing_bytes = next_bytes;
                trailing_parts.push(chunk[..end].to_vec());
            }
        }
    }

    if pos == 0 && newest_first.len() < max_entries {
        if skip_oversized_line {
            summary.malformed = summary.malformed.saturating_add(1);
        } else if !trailing_parts.is_empty() {
            if trailing_bytes > MAX_REPLAY_LINE_BYTES {
                summary.malformed = summary.malformed.saturating_add(1);
            } else {
                line_buf.clear();
                for part in trailing_parts.iter().rev() {
                    line_buf.extend_from_slice(part);
                }
                parse_slice(&line_buf, &mut newest_first, &mut summary);
            }
        }
    }

    Ok((newest_first, summary))
}

#[derive(Debug, Clone)]
pub(super) struct Sidecar {
    pub date: NaiveDate,
    pub sequence: u64,
    pub path: PathBuf,
    pub bytes: u64,
}

pub(super) struct Inventory {
    pub files: Vec<Sidecar>,
    pub other_bytes: u64,
}

pub(super) fn parse_name(name: &str) -> Option<(NaiveDate, u64)> {
    let stem = name
        .strip_prefix(SIDECAR_FILE_PREFIX)?
        .strip_suffix(SIDECAR_FILE_SUFFIX)?;
    let day = stem.get(..10)?;
    let date = NaiveDate::parse_from_str(day, "%Y-%m-%d").ok()?;
    if date.format("%Y-%m-%d").to_string() != day {
        return None;
    }
    let suffix = stem.get(10..)?;
    let sequence = if suffix.is_empty() {
        0
    } else {
        let digits = suffix.strip_prefix('-')?;
        if digits.len() < 6 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let sequence = digits.parse::<u64>().ok()?;
        if sequence == 0 {
            return None;
        }
        sequence
    };
    Some((date, sequence))
}

pub(super) fn inventory(dir: &Path) -> io::Result<Inventory> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(Inventory {
                files: Vec::new(),
                other_bytes: 0,
            });
        }
        Err(error) => return Err(error),
    };
    create_private_directory(dir)?;
    let mut result = Inventory {
        files: Vec::new(),
        other_bytes: 0,
    };
    for entry in entries {
        let entry = entry?;
        let metadata = fs::symlink_metadata(entry.path())?;
        let name = entry.file_name();
        if metadata.is_file()
            && let Some((date, sequence)) = name.to_str().and_then(parse_name)
        {
            let protected = open_protected_file(&entry.path(), ProtectedFileAccess::ReadOnly)?;
            let opened_metadata = protected.file().metadata()?;
            if opened_metadata.len() != metadata.len() {
                return Err(io::Error::other("Replay sidecar changed during inventory"));
            }
            result.files.push(Sidecar {
                date,
                sequence,
                path: entry.path(),
                bytes: opened_metadata.len(),
            });
        } else if metadata.is_file() && name.to_str().is_some_and(is_derived_index_file) {
            // Derived SQLite metadata index beside sidecars is owned by ModelWarden
            // and never counts as unrelated content blocking the disk budget.
            continue;
        } else {
            // Never follow a link or remove unrecognized content to make room.
            // Subdirectory contents are outside this flat-store namespace.
            result.other_bytes = result.other_bytes.saturating_add(metadata.len());
        }
    }
    result
        .files
        .sort_by(|a, b| (a.date, a.sequence, &a.path).cmp(&(b.date, b.sequence, &b.path)));
    Ok(result)
}

pub(super) fn append_path(
    dir: &Path,
    today: NaiveDate,
    bytes: u64,
    budget: u64,
    files: &[Sidecar],
) -> io::Result<PathBuf> {
    let daily = dir.join(format!("{SIDECAR_FILE_PREFIX}{today}{SIDECAR_FILE_SUFFIX}"));
    if budget == 0 {
        // After disabling a budget, continue the newest existing segment.
        // Reusing the legacy daily file would make later captures appear older.
        return Ok(files
            .iter()
            .rev()
            .find(|file| file.date == today)
            .map(|file| file.path.clone())
            .unwrap_or(daily));
    }
    let segment_size = (budget / 4).clamp(1, 8 * 1024 * 1024);
    let latest = files.iter().rev().find(|file| file.date == today);
    match latest {
        Some(file) if file.bytes.saturating_add(bytes) <= segment_size => Ok(file.path.clone()),
        Some(file) => {
            let next = file
                .sequence
                .checked_add(1)
                .ok_or_else(|| io::Error::other("Replay file sequence exhausted"))?;
            Ok(dir.join(format!(
                "{SIDECAR_FILE_PREFIX}{today}-{next:06}{SIDECAR_FILE_SUFFIX}"
            )))
        }
        None => Ok(daily),
    }
}

/// Reserve an append, or enforce the startup budget with `required = 0`.
/// Updates `inventory.files` in-place when oldest files are removed so callers
/// can maintain cached byte totals without rescanning the directory on every
/// write. False means the clock guard, unrelated content, or an oversized
/// record prevents admission. All such cases preserve the blocked history.
pub(super) fn reserve(
    inventory: &mut Inventory,
    today: NaiveDate,
    budget: u64,
    required: u64,
    append_path: Option<&Path>,
) -> io::Result<bool> {
    if budget == 0 {
        return Ok(true);
    }
    if required > budget {
        return Ok(false);
    }
    if inventory.other_bytes.saturating_add(required) > budget {
        return Ok(false);
    }
    let mut total = inventory
        .files
        .iter()
        .fold(inventory.other_bytes, |sum, file| {
            sum.saturating_add(file.bytes)
        });
    if total.saturating_add(required) <= budget {
        return Ok(true);
    }
    if inventory.files.iter().any(|file| file.date > today) {
        return Ok(false);
    }
    let mut removed_paths = Vec::new();
    for file in &inventory.files {
        if append_path == Some(file.path.as_path()) {
            continue;
        }
        let metadata = match fs::symlink_metadata(&file.path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                total = total.saturating_sub(file.bytes);
                removed_paths.push(file.path.clone());
                continue;
            }
            Err(error) => {
                inventory
                    .files
                    .retain(|sidecar| !removed_paths.contains(&sidecar.path));
                return Err(error);
            }
        };
        if !metadata.is_file() || metadata.len() != file.bytes {
            inventory
                .files
                .retain(|sidecar| !removed_paths.contains(&sidecar.path));
            return Err(io::Error::other(
                "Replay files changed during disk-budget reservation",
            ));
        }
        let protected = match open_protected_file(&file.path, ProtectedFileAccess::ReadWrite) {
            Ok(protected) => protected,
            Err(error) => {
                inventory
                    .files
                    .retain(|sidecar| !removed_paths.contains(&sidecar.path));
                return Err(error);
            }
        };
        if protected.file().metadata()?.len() != file.bytes {
            inventory
                .files
                .retain(|sidecar| !removed_paths.contains(&sidecar.path));
            return Err(io::Error::other(
                "Replay file changed during disk-budget reservation",
            ));
        }
        if let Err(error) = remove_protected_file_if_identity(&file.path, protected.identity()) {
            inventory
                .files
                .retain(|sidecar| !removed_paths.contains(&sidecar.path));
            let (state, source) = error.into_state_parts();
            let message = match state {
                crate::sensitive_file::ProtectedRemoveState::NotRemoved => {
                    "Replay file could not be removed"
                }
                crate::sensitive_file::ProtectedRemoveState::Removed => {
                    "Replay file was removed, but deletion durability is uncertain"
                }
                crate::sensitive_file::ProtectedRemoveState::Unknown => {
                    "Replay file removal outcome is unknown"
                }
            };
            return Err(io::Error::new(
                source.kind(),
                format!("{message}: {source}"),
            ));
        }
        removed_paths.push(file.path.clone());
        total = total.saturating_sub(file.bytes);
        if total.saturating_add(required) <= budget {
            inventory
                .files
                .retain(|sidecar| !removed_paths.contains(&sidecar.path));
            return Ok(true);
        }
    }
    inventory
        .files
        .retain(|sidecar| !removed_paths.contains(&sidecar.path));
    Ok(total.saturating_add(required) <= budget)
}

pub(super) fn open_append(path: &Path) -> io::Result<fs::File> {
    Ok(open_protected_file_for_append(path)?.into_file())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sensitive_file::write_sensitive_file_sync;

    #[test]
    fn r17_o3_read_tail_entries_enforces_max_replay_line_bytes() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("oversized.jsonl");
        let entry = super::super::ReplayEntry {
            id: uuid::Uuid::new_v4(),
            session_id: "s1".into(),
            trace_id: None,
            timestamp_ms: 1,
            endpoint: "/v1/chat/completions".into(),
            provider: "p".into(),
            model: "m".into(),
            request_body_redacted: serde_json::Value::Null,
            response_body_redacted: serde_json::Value::Null,
            tool_calls: Vec::new(),
            status: "allow".into(),
            latency_ms: 1,
            wire_format: String::new(),
            client_capture: None,
            upstream_provider_name: String::new(),
            upstream_model: String::new(),
            route_model: String::new(),
            reasoning_effort: None,
        };
        let mut content = vec![b'x'; MAX_REPLAY_LINE_BYTES + 1024];
        content.push(b'\n');
        content.extend_from_slice(serde_json::to_string(&entry).unwrap().as_bytes());
        content.push(b'\n');
        write_sensitive_file_sync(&path, &content).unwrap();

        let (entries, summary) = read_tail_entries(&path, 10).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].id, entry.id);
        assert_eq!(summary.malformed, 1);

        // Pure newline-free oversized file is dropped as malformed.
        let nl_free = dir.path().join("nl-free.jsonl");
        write_sensitive_file_sync(&nl_free, &vec![b'y'; MAX_REPLAY_LINE_BYTES + 4096]).unwrap();
        let (entries2, summary2) = read_tail_entries(&nl_free, 10).unwrap();
        assert!(entries2.is_empty());
        assert_eq!(summary2.malformed, 1);
    }
}
