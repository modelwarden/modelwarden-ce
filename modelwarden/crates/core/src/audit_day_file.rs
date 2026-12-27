//! Daily audit files by logical name, plain or gzip-compressed.
//!
//! A day is named `audit-YYYY-MM-DD.jsonl` everywhere: in the derived index,
//! in cross-check selectors and in every reader. Its physical file is that
//! name, or `audit-YYYY-MM-DD.jsonl.gz` once the daily cleanup compressed it.
//! When both exist (a pass stopped between installing the compressed file and
//! removing the original), the plain file is the record and wins; the next
//! pass verifies the compressed copy against it before removing either.
//! Offsets always address the uncompressed stream, which a verified
//! compression keeps byte-identical, so stored offsets never change.
//!
//! Compressed days use block-member gzip: independent gzip members, each
//! holding at most [`BLOCK_BYTES`] of the uncompressed stream, with the
//! member's stored length and uncompressed length in an `MW` FEXTRA subfield.
//! Any gzip reader (`gzip -dc`, `zcat`, `MultiGzDecoder`) reads the file as
//! one stream. This module hops the member headers once per open to read a
//! row without decompressing the part of the day before it, and keeps decoded
//! members in a small cache that one request shares across its files. A gzip
//! file without the subfield is still read, sequentially.
//!
//! Only past days are compressed, by the daily cleanup, while the day's
//! append lock is held. A writer whose local date moved back to a compressed
//! day never creates an empty plain file next to it: under the same lock it
//! restores the day's plain file from the compressed one first
//! ([`reinflate_day`]), then appends.
use crate::audit::DailySourceIdentity;
use crate::sensitive_file::{self, ProtectedFile, ProtectedFileAccess};
use chrono::NaiveDate;
use sha2::{Digest, Sha256};
use std::cell::{Cell, OnceCell};
use std::collections::{BTreeSet, HashSet, VecDeque};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime};
use zeroize::Zeroizing;

/// Suffix of a compressed day file.
pub const COMPRESSED_SUFFIX: &str = ".gz";
/// Uncompressed bytes per gzip member the compressor writes.
pub const BLOCK_BYTES: usize = 1024 * 1024;
/// Decoded members one request keeps, whatever the number of compressed
/// days it reads: the request's memory bound for random reads.
pub const REQUEST_CACHE_MEMBERS: usize = 4;
/// Decoded members a file opened on its own keeps.
const PRIVATE_CACHE_MEMBERS: usize = 2;
/// Largest member a reader accepts, so other block sizes stay readable.
const MAX_MEMBER_BYTES: u64 = 4 * 1024 * 1024;
/// Absolute uncompressed-byte ceiling for non-block ("stream"-mode) gzip days (A-2).
const MAX_STREAM_UNCOMPRESSED_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum expansion ratio (uncompressed / stored) allowed for stream-mode gzip days (A-2).
const MAX_STREAM_EXPANSION_RATIO: u64 = 64;
/// Floor applied before the expansion ratio rejects small repetitive gzip files (A-2).
const STREAM_RATIO_MIN_BYTES: u64 = 16 * 1024 * 1024;
const COMPRESSION_LEVEL: u32 = 6;
/// Fixed gzip header (10), XLEN (2), subfield id and length (4), data (8).
const HEADER_BYTES: usize = 24;
/// CRC32 and ISIZE.
const TRAILER_BYTES: usize = 8;
/// Header, the shortest deflate stream and the trailer.
const MIN_MEMBER_STORED: u64 = (HEADER_BYTES + 2 + TRAILER_BYTES) as u64;
const GZIP_PREFIX: [u8; 4] = [0x1f, 0x8b, 0x08, 0x04];
const SUBFIELD: [u8; 4] = [b'M', b'W', 8, 0];
const STORED_TAIL_BYTES: u64 = 4096;
const IO_BUFFER: usize = 64 * 1024;
/// How long the compressor waits for a day's append lock before it skips
/// the day until the next pass.
const LOCK_WAIT: Duration = Duration::from_secs(30);

static NEXT_FILE: AtomicU64 = AtomicU64::new(1);

/// Whether `name` is a daily audit file name `audit-YYYY-MM-DD.jsonl`: the
/// logical name of a day.
pub fn is_daily_name(name: &str) -> bool {
    name.len() == 22
        && name.starts_with("audit-")
        && name.ends_with(".jsonl")
        && name
            .get(6..16)
            .is_some_and(|day| NaiveDate::parse_from_str(day, "%Y-%m-%d").is_ok())
}

/// The date of a daily audit file name.
pub fn day_of(name: &str) -> Option<NaiveDate> {
    if !is_daily_name(name) {
        return None;
    }
    NaiveDate::parse_from_str(name.get(6..16)?, "%Y-%m-%d").ok()
}

/// The compressed file name of a day: `audit-YYYY-MM-DD.jsonl.gz`.
pub fn compressed_name(logical: &str) -> String {
    format!("{logical}{COMPRESSED_SUFFIX}")
}

/// The day a compressed file name holds: `audit-YYYY-MM-DD.jsonl.gz` gives
/// `audit-YYYY-MM-DD.jsonl`. Any other name, including a compressed file of
/// another name, gives `None` and is not an audit day.
pub fn compressed_logical_name(name: &str) -> Option<&str> {
    name.strip_suffix(COMPRESSED_SUFFIX)
        .filter(|logical| is_daily_name(logical))
}

/// The name a reader shows for a listed audit file: a compressed day by its
/// logical name, any other file by its own name.
pub fn listed_name(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    Some(compressed_logical_name(name).unwrap_or(name).to_owned())
}

/// The day of a temporary an interrupted pass left behind: a compression
/// temporary `.audit-YYYY-MM-DD.jsonl.gz.<32 lowercase hex>.tmp` or a
/// restore temporary `.audit-YYYY-MM-DD.jsonl.<32 lowercase hex>.tmp`.
pub fn temporary_day(name: &str) -> Option<&str> {
    let rest = name.strip_prefix('.')?.strip_suffix(".tmp")?;
    let (target, nonce) = rest.rsplit_once('.')?;
    let logical =
        compressed_logical_name(target).or_else(|| is_daily_name(target).then_some(target))?;
    (nonce.len() == 32
        && nonce
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')))
    .then_some(logical)
}

fn temporary_name(target: &str) -> String {
    format!(".{target}.{}.tmp", uuid::Uuid::new_v4().simple())
}

/// Whether the day at `plain_path` exists only compressed: its plain file is
/// absent and its compressed file is present. A writer must not recreate
/// such a day.
pub fn compressed_only(plain_path: &Path) -> bool {
    let Some(name) = plain_path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    if !is_daily_name(name) {
        return false;
    }
    matches!(std::fs::symlink_metadata(plain_path), Err(error) if error.kind() == io::ErrorKind::NotFound)
        && std::fs::symlink_metadata(plain_path.with_file_name(compressed_name(name))).is_ok()
}

/// The physical form of a day file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DayEncoding {
    Plain,
    Gzip,
}

impl DayEncoding {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Plain => "plain",
            Self::Gzip => "gzip",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "plain" => Some(Self::Plain),
            "gzip" => Some(Self::Gzip),
            _ => None,
        }
    }
}

/// How a day file is opened: through the protected-file boundary (identity,
/// owner-only access) or as an ordinary file, as each reader did before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenMode {
    Protected,
    Plain,
}

/// Decoded members shared by the files one request opens. A request keeps at
/// most `capacity` decoded members, each at most [`BLOCK_BYTES`] for files
/// this compressor wrote.
#[derive(Clone)]
pub struct BlockCache {
    inner: Arc<Mutex<CacheState>>,
}

type CacheKey = (u64, usize);
type Block = Arc<Zeroizing<Vec<u8>>>;

struct CacheState {
    capacity: usize,
    entries: VecDeque<(CacheKey, Block)>,
}

impl BlockCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(CacheState {
                capacity: capacity.max(1),
                entries: VecDeque::new(),
            })),
        }
    }

    fn get(&self, key: CacheKey) -> Option<Block> {
        let mut state = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        let position = state.entries.iter().position(|(entry, _)| *entry == key)?;
        let entry = state.entries.remove(position)?;
        let block = entry.1.clone();
        state.entries.push_front(entry);
        Some(block)
    }

    fn put(&self, key: CacheKey, block: Block) {
        let mut state = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        state.entries.retain(|(entry, _)| *entry != key);
        state.entries.push_front((key, block));
        while state.entries.len() > state.capacity {
            state.entries.pop_back();
        }
    }
}

impl std::fmt::Debug for BlockCache {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("BlockCache")
    }
}

/// Random-read work one open file did: members it decompressed and their
/// uncompressed bytes. Sequential streams are not counted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DayReadStats {
    pub members_inflated: u64,
    pub inflated_bytes: u64,
}

enum Handle {
    Protected(ProtectedFile),
    Plain(File),
}

impl Handle {
    fn file(&self) -> &File {
        match self {
            Self::Protected(file) => file.file(),
            Self::Plain(file) => file,
        }
    }

    fn into_file(self) -> File {
        match self {
            Self::Protected(file) => file.into_file(),
            Self::Plain(file) => file,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Member {
    stored_offset: u64,
    stored_len: u64,
    offset: u64,
    len: u64,
}

enum Layout {
    Blocks {
        members: Vec<Member>,
        len: u64,
    },
    /// A gzip file without the member subfield: read from its start.
    Stream,
}

/// One opened day file. Reads address the uncompressed stream whatever the
/// physical form. Not `Sync`: one request or thread uses it at a time.
pub struct AuditDayFile {
    logical: String,
    path: PathBuf,
    encoding: DayEncoding,
    handle: Handle,
    layout: OnceCell<Layout>,
    stream_len: Cell<Option<u64>>,
    cache: BlockCache,
    uid: u64,
    stats: Cell<DayReadStats>,
}

/// Open an audit day file without following symlinks or blocking on FIFOs/devices (A-1).
fn open_regular_non_symlink_readonly(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)?
    };
    #[cfg(not(unix))]
    let file = {
        let meta = std::fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "audit day file is not a regular file",
            ));
        }
        File::open(path)?
    };
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "audit day file is not a regular file",
        ));
    }
    Ok(file)
}

impl AuditDayFile {
    /// Open a day by its logical name: the plain file when it exists, else
    /// the compressed file; `None` when neither exists. A plain file that
    /// exists but cannot be opened is an error, never a reason to read the
    /// compressed copy.
    pub fn open(dir: &Path, logical: &str, mode: OpenMode) -> io::Result<Option<Self>> {
        Self::open_with_cache(dir, logical, mode, &BlockCache::new(PRIVATE_CACHE_MEMBERS))
    }

    pub fn open_with_cache(
        dir: &Path,
        logical: &str,
        mode: OpenMode,
        cache: &BlockCache,
    ) -> io::Result<Option<Self>> {
        if !is_daily_name(logical) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a daily audit file name",
            ));
        }
        for (name, encoding) in [
            (logical.to_owned(), DayEncoding::Plain),
            (compressed_name(logical), DayEncoding::Gzip),
        ] {
            let path = dir.join(&name);
            match Self::open_handle(&path, mode) {
                Ok(handle) => {
                    return Ok(Some(Self::from_handle(
                        logical.to_owned(),
                        path,
                        encoding,
                        handle,
                        cache.clone(),
                    )));
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        Ok(None)
    }

    /// Open a file a directory listing returned. A canonical compressed day
    /// name is read as gzip and shown by its logical name; any other name is
    /// read as it is.
    pub fn open_path(path: &Path, mode: OpenMode) -> io::Result<Self> {
        Self::open_path_with_cache(path, mode, &BlockCache::new(PRIVATE_CACHE_MEMBERS))
    }

    pub fn open_path_with_cache(
        path: &Path,
        mode: OpenMode,
        cache: &BlockCache,
    ) -> io::Result<Self> {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "audit file name is not text")
            })?;
        let (logical, encoding) = match compressed_logical_name(name) {
            Some(logical) => (logical.to_owned(), DayEncoding::Gzip),
            None => (name.to_owned(), DayEncoding::Plain),
        };
        let handle = Self::open_handle(path, mode)?;
        Ok(Self::from_handle(
            logical,
            path.to_owned(),
            encoding,
            handle,
            cache.clone(),
        ))
    }

    fn open_handle(path: &Path, mode: OpenMode) -> io::Result<Handle> {
        Ok(match mode {
            OpenMode::Protected => Handle::Protected(sensitive_file::open_protected_file(
                path,
                ProtectedFileAccess::ReadOnly,
            )?),
            OpenMode::Plain => Handle::Plain(open_regular_non_symlink_readonly(path)?),
        })
    }

    fn from_handle(
        logical: String,
        path: PathBuf,
        encoding: DayEncoding,
        handle: Handle,
        cache: BlockCache,
    ) -> Self {
        Self {
            logical,
            path,
            encoding,
            handle,
            layout: OnceCell::new(),
            stream_len: Cell::new(None),
            cache,
            uid: NEXT_FILE.fetch_add(1, Ordering::Relaxed),
            stats: Cell::new(DayReadStats::default()),
        }
    }

    /// The day's logical name (`audit-YYYY-MM-DD.jsonl`), or a listed plain
    /// file's own name.
    pub fn logical_name(&self) -> &str {
        &self.logical
    }

    /// The physical file this value reads.
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn encoding(&self) -> DayEncoding {
        self.encoding
    }

    pub fn file(&self) -> &File {
        self.handle.file()
    }

    pub fn protected(&self) -> Option<&ProtectedFile> {
        match &self.handle {
            Handle::Protected(file) => Some(file),
            Handle::Plain(_) => None,
        }
    }

    /// The protected object the bytes are read through.
    pub fn source_identity(&self) -> Option<DailySourceIdentity> {
        self.protected()
            .map(|file| DailySourceIdentity::from_protected(file.identity()))
    }

    /// The protected object's identity as the derived index records it.
    pub fn identity_text(&self) -> Option<String> {
        self.protected().map(|file| {
            format!(
                "{}:{:02x?}",
                file.identity().volume(),
                file.identity().object()
            )
        })
    }

    /// Bytes stored on disk.
    pub fn stored_len(&self) -> io::Result<u64> {
        Ok(self.file().metadata()?.len())
    }

    /// The physical file's modification time.
    pub fn modified(&self) -> io::Result<SystemTime> {
        self.file().metadata()?.modified()
    }

    /// SHA-256 (lower-case hex) of the last stored bytes, at most 4 KiB. For
    /// a compressed day this covers its last member's trailer, so replacing,
    /// truncating or extending the file changes it without decompressing.
    pub fn stored_tail_sha256(&self) -> io::Result<String> {
        let len = self.stored_len()?;
        let start = len.saturating_sub(STORED_TAIL_BYTES);
        let mut tail = Zeroizing::new(vec![0_u8; (len - start) as usize]);
        read_exact_at(self.file(), start, &mut tail)?;
        Ok(format!("{:x}", Sha256::digest(&tail[..])))
    }

    /// Prove the pathname still names the protected object this value reads.
    /// Ordinary opens have nothing to prove.
    pub fn revalidate_current_path(&self) -> io::Result<()> {
        match &self.handle {
            Handle::Protected(file) => file.revalidate_current_path(&self.path).map(|_| ()),
            Handle::Plain(_) => Ok(()),
        }
    }

    pub fn stats(&self) -> DayReadStats {
        self.stats.get()
    }

    /// Length of the uncompressed stream.
    pub fn logical_len(&self) -> io::Result<u64> {
        match self.encoding {
            DayEncoding::Plain => self.stored_len(),
            DayEncoding::Gzip => match self.layout()? {
                Layout::Blocks { len, .. } => Ok(*len),
                Layout::Stream => self.stream_len(),
            },
        }
    }

    /// Read exactly `buffer.len()` uncompressed bytes at `offset`. A
    /// compressed day decompresses only the members the range touches.
    pub fn read_exact_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<()> {
        if buffer.is_empty() {
            return Ok(());
        }
        match self.encoding {
            DayEncoding::Plain => read_exact_at(self.file(), offset, buffer),
            DayEncoding::Gzip => match self.layout()? {
                Layout::Blocks { members, len } => {
                    let end = offset.checked_add(buffer.len() as u64).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidInput, "audit read range overflows")
                    })?;
                    if end > *len {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "audit read range ends after the day",
                        ));
                    }
                    let mut index =
                        members.partition_point(|member| member.offset + member.len <= offset);
                    let mut written = 0_usize;
                    while written < buffer.len() {
                        let member = members.get(index).ok_or_else(|| {
                            invalid_data("compressed audit day member table ended early")
                        })?;
                        let block = self.member(index, member)?;
                        let position = offset + written as u64;
                        let start = usize::try_from(position - member.offset)
                            .map_err(|_| invalid_data("compressed audit day member offset"))?;
                        let take = block
                            .len()
                            .checked_sub(start)
                            .ok_or_else(|| invalid_data("compressed audit day member offset"))?
                            .min(buffer.len() - written);
                        buffer[written..written + take]
                            .copy_from_slice(&block[start..start + take]);
                        written += take;
                        index += 1;
                    }
                    Ok(())
                }
                Layout::Stream => self.reader_from(offset)?.read_exact(buffer),
            },
        }
    }

    /// The uncompressed stream from `offset` to its end, borrowing this file.
    /// A compressed day starts decompressing at the member holding `offset`.
    pub fn reader_from(&self, offset: u64) -> io::Result<Box<dyn BufRead + '_>> {
        match self.encoding {
            DayEncoding::Plain => Ok(Box::new(BufReader::with_capacity(
                IO_BUFFER,
                PositionalReader::new(self.file(), offset),
            ))),
            DayEncoding::Gzip => {
                match self.layout()? {
                    Layout::Blocks { members, len } => {
                        if offset > *len {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "audit read starts after the day",
                            ));
                        }
                        let index =
                            members.partition_point(|member| member.offset + member.len <= offset);
                        let skip = members
                            .get(index)
                            .map_or(0, |member| offset - member.offset);
                        // Member by member through the verified decoder: no byte
                        // is released before its member's CRC32 and lengths are
                        // proven, even for a caller that stops at the day's
                        // length and so never reaches the last trailer.
                        Ok(Box::new(BufReader::with_capacity(
                            IO_BUFFER,
                            MemberReader {
                                day: self,
                                members,
                                index,
                                block: None,
                                position: usize::try_from(skip).map_err(|_| {
                                    invalid_data("compressed audit day member too large")
                                })?,
                            },
                        )))
                    }
                    Layout::Stream => {
                        let mut stream = self.stream_from_stored(0)?;
                        discard(&mut stream, offset)?;
                        Ok(stream)
                    }
                }
            }
        }
    }

    /// The whole uncompressed stream from its start, owning the file: for
    /// readers that list a directory and read each file once.
    pub fn into_reader(self) -> Box<dyn BufRead> {
        match self.encoding {
            DayEncoding::Plain => {
                Box::new(BufReader::with_capacity(IO_BUFFER, self.handle.into_file()))
            }
            DayEncoding::Gzip => match self.layout() {
                Ok(Layout::Blocks { members, .. }) => {
                    let members = members.clone();
                    Box::new(BufReader::with_capacity(
                        IO_BUFFER,
                        OwnedMemberReader {
                            day: self,
                            members,
                            index: 0,
                            block: None,
                            position: 0,
                        },
                    ))
                }
                Ok(Layout::Stream) => {
                    let stored_limit = match self.stored_len() {
                        Ok(len) => stream_output_limit(len),
                        Err(error) => {
                            return Box::new(BufReader::with_capacity(
                                IO_BUFFER,
                                ErrorReader { error: Some(error) },
                            ));
                        }
                    };
                    let decoder = flate2::bufread::MultiGzDecoder::new(BufReader::with_capacity(
                        IO_BUFFER,
                        self.handle.into_file(),
                    ));
                    Box::new(BufReader::with_capacity(
                        IO_BUFFER,
                        BoundedDecompressReader::new(decoder, stored_limit),
                    ))
                }
                Err(error) => {
                    let error = io::Error::new(error.kind(), error.to_string());
                    Box::new(BufReader::with_capacity(
                        IO_BUFFER,
                        ErrorReader { error: Some(error) },
                    ))
                }
            },
        }
    }

    fn stream_from_stored(&self, stored_offset: u64) -> io::Result<Box<dyn BufRead + '_>> {
        let limit = stream_output_limit(self.stored_len()?);
        Ok(Box::new(BufReader::with_capacity(
            IO_BUFFER,
            BoundedDecompressReader::new(
                flate2::bufread::MultiGzDecoder::new(BufReader::with_capacity(
                    IO_BUFFER,
                    PositionalReader::new(self.file(), stored_offset),
                )),
                limit,
            ),
        )))
    }

    fn stream_len(&self) -> io::Result<u64> {
        if let Some(len) = self.stream_len.get() {
            return Ok(len);
        }
        let mut stream = self.stream_from_stored(0)?;
        let len = io::copy(&mut stream, &mut io::sink())?;
        self.stream_len.set(Some(len));
        Ok(len)
    }

    fn layout(&self) -> io::Result<&Layout> {
        if let Some(layout) = self.layout.get() {
            return Ok(layout);
        }
        let layout = build_layout(self.file(), self.stored_len()?)?;
        Ok(self.layout.get_or_init(|| layout))
    }

    fn member(&self, index: usize, member: &Member) -> io::Result<Block> {
        let key = (self.uid, index);
        if let Some(block) = self.cache.get(key) {
            return Ok(block);
        }
        let block: Block = Arc::new(inflate_member(self.file(), member)?);
        let mut stats = self.stats.get();
        stats.members_inflated += 1;
        stats.inflated_bytes += member.len;
        self.stats.set(stats);
        self.cache.put(key, block.clone());
        Ok(block)
    }
}

/// The uncompressed stream of a block-member day, one verified member at a
/// time (at most one decoded member held, plus the day's cache).
struct MemberReader<'a> {
    day: &'a AuditDayFile,
    members: &'a [Member],
    index: usize,
    block: Option<Block>,
    position: usize,
}

impl Read for MemberReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            if let Some(block) = &self.block {
                if self.position < block.len() {
                    let count = buffer.len().min(block.len() - self.position);
                    buffer[..count].copy_from_slice(&block[self.position..self.position + count]);
                    self.position += count;
                    return Ok(count);
                }
                self.block = None;
                self.index += 1;
                self.position = 0;
            }
            let Some(member) = self.members.get(self.index) else {
                return Ok(0);
            };
            self.block = Some(self.day.member(self.index, member)?);
        }
    }
}

/// Owned equivalent of [`MemberReader`] for [`AuditDayFile::into_reader`],
/// verifying each `Layout::Blocks` member's exact header length and CRC32
/// without applying the legacy `Layout::Stream` compression-ratio cap (`DE702-01`).
struct OwnedMemberReader {
    day: AuditDayFile,
    members: Vec<Member>,
    index: usize,
    block: Option<Block>,
    position: usize,
}

impl Read for OwnedMemberReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            if let Some(block) = &self.block {
                if self.position < block.len() {
                    let count = buffer.len().min(block.len() - self.position);
                    buffer[..count].copy_from_slice(&block[self.position..self.position + count]);
                    self.position += count;
                    return Ok(count);
                }
                self.block = None;
                self.index += 1;
                self.position = 0;
            }
            let Some(member) = self.members.get(self.index) else {
                return Ok(0);
            };
            self.block = Some(self.day.member(self.index, member)?);
        }
    }
}

/// Fails closed when `into_reader` encounters an invalid gzip layout or
/// unreadable metadata (`DE702-01`).
struct ErrorReader {
    error: Option<io::Error>,
}

impl Read for ErrorReader {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(self
            .error
            .take()
            .unwrap_or_else(|| invalid_data("compressed audit day could not be read")))
    }
}

fn stream_output_limit(stored_len: u64) -> u64 {
    stored_len
        .saturating_mul(MAX_STREAM_EXPANSION_RATIO)
        .clamp(STREAM_RATIO_MIN_BYTES, MAX_STREAM_UNCOMPRESSED_BYTES)
}

/// Bounds stream-mode gzip decompression and fails closed with `InvalidData`
/// instead of silently truncating at the limit (A-2).
struct BoundedDecompressReader<R> {
    inner: R,
    emitted: u64,
    limit: u64,
}

impl<R> BoundedDecompressReader<R> {
    fn new(inner: R, limit: u64) -> Self {
        Self {
            inner,
            emitted: 0,
            limit,
        }
    }
}

impl<R: Read> Read for BoundedDecompressReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        if self.emitted >= self.limit {
            let mut probe = [0_u8; 1];
            return match self.inner.read(&mut probe) {
                Ok(0) => Ok(0),
                Ok(_) => Err(invalid_data(
                    "compressed audit day exceeds decompression limit",
                )),
                Err(error) => Err(error),
            };
        }
        let remaining = self.limit - self.emitted;
        let max_read = buffer
            .len()
            .min(usize::try_from(remaining).unwrap_or(usize::MAX));
        let read = self.inner.read(&mut buffer[..max_read])?;
        self.emitted = self.emitted.saturating_add(read as u64);
        Ok(read)
    }
}

/// Reads a file at an explicit position, so streams and random reads over
/// one handle never move each other's position.
struct PositionalReader<'a> {
    file: &'a File,
    position: u64,
}

impl<'a> PositionalReader<'a> {
    fn new(file: &'a File, position: u64) -> Self {
        Self { file, position }
    }
}

impl Read for PositionalReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = read_at(self.file, buffer, self.position)?;
        self.position += read as u64;
        Ok(read)
    }
}

#[cfg(unix)]
fn read_at(file: &File, buffer: &mut [u8], offset: u64) -> io::Result<usize> {
    std::os::unix::fs::FileExt::read_at(file, buffer, offset)
}

#[cfg(windows)]
fn read_at(file: &File, buffer: &mut [u8], offset: u64) -> io::Result<usize> {
    std::os::windows::fs::FileExt::seek_read(file, buffer, offset)
}

#[cfg(not(any(unix, windows)))]
fn read_at(file: &File, buffer: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::io::{Seek, SeekFrom};
    let mut file = file;
    file.seek(SeekFrom::Start(offset))?;
    file.read(buffer)
}

/// Read exactly `buffer.len()` stored bytes at `offset`.
pub fn read_exact_at(file: &File, mut offset: u64, mut buffer: &mut [u8]) -> io::Result<()> {
    while !buffer.is_empty() {
        match read_at(file, buffer, offset) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "audit file ended before the requested bytes",
                ));
            }
            Ok(read) => {
                offset += read as u64;
                buffer = &mut buffer[read..];
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn read_full(reader: &mut impl Read, buffer: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

fn discard(reader: &mut impl Read, count: u64) -> io::Result<()> {
    let skipped = io::copy(&mut reader.take(count), &mut io::sink())?;
    if skipped != count {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "compressed audit day ended early",
        ));
    }
    Ok(())
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn member_header(stored: u32, len: u32) -> [u8; HEADER_BYTES] {
    let mut header = [0_u8; HEADER_BYTES];
    // Magic, deflate, FEXTRA only; MTIME 0 (not recorded); XFL 0.
    header[..4].copy_from_slice(&GZIP_PREFIX);
    header[9] = 0xff; // OS: unknown.
    header[10..12].copy_from_slice(&12_u16.to_le_bytes());
    header[12..16].copy_from_slice(&SUBFIELD);
    header[16..20].copy_from_slice(&stored.to_le_bytes());
    header[20..24].copy_from_slice(&len.to_le_bytes());
    header
}

/// `(stored member bytes, uncompressed bytes)` of a block member header.
fn parse_member_header(header: &[u8; HEADER_BYTES]) -> Option<(u64, u64)> {
    if header[..4] != GZIP_PREFIX
        || header[10..12] != 12_u16.to_le_bytes()
        || header[12..16] != SUBFIELD
    {
        return None;
    }
    let stored = u32::from_le_bytes(header[16..20].try_into().ok()?);
    let len = u32::from_le_bytes(header[20..24].try_into().ok()?);
    Some((u64::from(stored), u64::from(len)))
}

/// Deflate's stored-block expansion plus the member header and trailer.
fn max_stored(len: u64) -> u64 {
    len + len / 256 + 1024 + (HEADER_BYTES + TRAILER_BYTES) as u64
}

fn build_layout(file: &File, stored_len: u64) -> io::Result<Layout> {
    let mut members = Vec::new();
    let (mut stored, mut len) = (0_u64, 0_u64);
    while stored < stored_len {
        let remaining = stored_len - stored;
        let mut header = [0_u8; HEADER_BYTES];
        let parsed = if remaining >= MIN_MEMBER_STORED {
            read_exact_at(file, stored, &mut header)?;
            parse_member_header(&header)
        } else {
            None
        };
        let Some((member_stored, member_len)) = parsed else {
            if stored == 0 {
                return Ok(Layout::Stream);
            }
            return Err(invalid_data(
                "compressed audit day member header is not a block member",
            ));
        };
        if member_stored < MIN_MEMBER_STORED
            || member_stored > remaining
            || member_len == 0
            || member_len > MAX_MEMBER_BYTES
            || member_stored > max_stored(member_len)
        {
            return Err(invalid_data(
                "compressed audit day member sizes are inconsistent",
            ));
        }
        members.push(Member {
            stored_offset: stored,
            stored_len: member_stored,
            offset: len,
            len: member_len,
        });
        stored = stored
            .checked_add(member_stored)
            .ok_or_else(|| invalid_data("compressed audit day stored length overflow"))?;
        len = len
            .checked_add(member_len)
            .ok_or_else(|| invalid_data("compressed audit day length overflow"))?;
    }
    if members.is_empty() {
        return Err(invalid_data("compressed audit day is empty"));
    }
    Ok(Layout::Blocks { members, len })
}

/// Decompress one member and prove it is exactly what its header claims:
/// its CRC32 and ISIZE (checked by the decoder), its uncompressed length and
/// its stored length.
fn inflate_member(file: &File, member: &Member) -> io::Result<Zeroizing<Vec<u8>>> {
    let stored_len = usize::try_from(member.stored_len)
        .map_err(|_| invalid_data("compressed audit day member too large"))?;
    let mut stored = Zeroizing::new(vec![0_u8; stored_len]);
    read_exact_at(file, member.stored_offset, &mut stored)?;
    let len = usize::try_from(member.len)
        .map_err(|_| invalid_data("compressed audit day member too large"))?;
    let mut decoder = flate2::bufread::GzDecoder::new(&stored[..]);
    let mut out = Zeroizing::new(Vec::with_capacity(len));
    (&mut decoder).take(member.len + 1).read_to_end(&mut out)?;
    if out.len() != len || !decoder.into_inner().is_empty() {
        return Err(invalid_data(
            "compressed audit day member does not match its header",
        ));
    }
    Ok(out)
}

/// What [`write_block_gzip`] wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockGzipSummary {
    /// Uncompressed bytes read from the source.
    pub len: u64,
    /// Bytes written.
    pub stored_len: u64,
    pub members: u64,
    /// SHA-256 of the uncompressed bytes.
    pub sha256: [u8; 32],
}

/// Write `source` as block-member gzip: one member per [`BLOCK_BYTES`] of
/// input (the last may be shorter), each self-describing through its `MW`
/// subfield. An empty source writes nothing. Memory: one block and its
/// compressed form.
pub fn write_block_gzip(
    source: &mut impl Read,
    out: &mut impl Write,
) -> io::Result<BlockGzipSummary> {
    let mut block = Zeroizing::new(vec![0_u8; BLOCK_BYTES]);
    let mut hasher = Sha256::new();
    let mut summary = BlockGzipSummary {
        len: 0,
        stored_len: 0,
        members: 0,
        sha256: [0; 32],
    };
    loop {
        let filled = read_full(source, &mut block)?;
        if filled == 0 {
            break;
        }
        let data = &block[..filled];
        hasher.update(data);
        let mut encoder = flate2::write::DeflateEncoder::new(
            Vec::with_capacity(filled / 2 + 64),
            flate2::Compression::new(COMPRESSION_LEVEL),
        );
        encoder.write_all(data)?;
        let deflated = Zeroizing::new(encoder.finish()?);
        let mut crc = flate2::Crc::new();
        crc.update(data);
        let stored = HEADER_BYTES + deflated.len() + TRAILER_BYTES;
        let stored_u32 =
            u32::try_from(stored).map_err(|_| io::Error::other("audit day member too large"))?;
        let len_u32 =
            u32::try_from(filled).map_err(|_| io::Error::other("audit day member too large"))?;
        out.write_all(&member_header(stored_u32, len_u32))?;
        out.write_all(&deflated)?;
        out.write_all(&crc.sum().to_le_bytes())?;
        out.write_all(&len_u32.to_le_bytes())?;
        summary.len += filled as u64;
        summary.stored_len += stored as u64;
        summary.members += 1;
        if filled < BLOCK_BYTES {
            break;
        }
    }
    summary.sha256 = hasher.finalize().into();
    Ok(summary)
}

// ---------------------------------------------------------------------------
// Compressor. Runs in the daily cleanup pass, off the producer's path.
// ---------------------------------------------------------------------------

/// What one compression pass did. Skips carry the logged reason; a skipped
/// day keeps its original and is retried on the next pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompressionPass {
    pub compressed: Vec<String>,
    /// Days whose compressed copy, left by an earlier interrupted pass, was
    /// verified against the plain file before the plain file was removed.
    pub reconciled: Vec<String>,
    pub skipped: Vec<(String, String)>,
    pub temporaries_removed: usize,
}

/// A point inside one day's compression, for the fault seam.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionStage {
    /// The temporary is written and synced, not yet verified.
    TemporaryWritten,
    /// The temporary decompressed to the original's SHA-256.
    Verified,
    /// The compressed file is installed; the original is not yet removed.
    Installed,
}

/// Compress every day strictly older than `today` and at least
/// `compress_after_days` days old; `0` compresses nothing. Leftover
/// temporaries of this compressor are removed first. Blocking: run off the
/// async executor. Never touches today's file, the chain files or other logs.
pub fn compress_days(dir: &Path, today: NaiveDate, compress_after_days: u32) -> CompressionPass {
    compress_days_with(
        dir,
        today,
        compress_after_days,
        &mut |_: CompressionStage, _: &Path| -> io::Result<()> { Ok(()) },
    )
}

/// [`compress_days`] with a fault seam called at each [`CompressionStage`].
/// An error from the seam fails that day like any other failure.
#[doc(hidden)]
pub fn compress_days_with(
    dir: &Path,
    today: NaiveDate,
    compress_after_days: u32,
    hook: &mut dyn FnMut(CompressionStage, &Path) -> io::Result<()>,
) -> CompressionPass {
    let mut pass = CompressionPass::default();
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return pass,
        Err(error) => {
            skip(
                &mut pass,
                "*",
                format!("audit directory unreadable: {error}"),
            );
            return pass;
        }
    };
    // Only days with a plain file have work: a day stored only compressed is
    // complete, and a day stored both ways is reconciled below.
    let mut plain = BTreeSet::new();
    let mut temporaries = Vec::new();
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if is_daily_name(&name) {
            plain.insert(name);
        } else if let Some(logical) = temporary_day(&name) {
            temporaries.push((name.clone(), logical.to_owned()));
        }
    }
    for (name, logical) in temporaries {
        // The day's lock excludes a concurrent pass still writing it.
        let removed = lock_day(dir, &logical).and_then(|_guard| {
            sensitive_file::remove_protected_file(&dir.join(&name))
                .map(|_| ())
                .map_err(|error| error.to_string())
        });
        match removed {
            Ok(()) => pass.temporaries_removed += 1,
            Err(reason) => skip(
                &mut pass,
                &logical,
                format!("leftover temporary not removed: {reason}"),
            ),
        }
    }
    if compress_after_days == 0 {
        return pass;
    }
    for logical in &plain {
        let Some(date) = day_of(logical) else {
            continue;
        };
        if date >= today || (today - date).num_days() < i64::from(compress_after_days) {
            continue;
        }
        let guard = match lock_day(dir, logical) {
            Ok(guard) => guard,
            Err(reason) => {
                skip(&mut pass, logical, reason);
                continue;
            }
        };
        let outcome = compress_day(dir, logical, hook);
        drop(guard);
        match outcome {
            Ok(DayOutcome::Compressed) => pass.compressed.push(logical.clone()),
            Ok(DayOutcome::Reconciled) => pass.reconciled.push(logical.clone()),
            Ok(DayOutcome::Unchanged) => {}
            Err(reason) => skip(&mut pass, logical, reason),
        }
    }
    pass
}

fn skip(pass: &mut CompressionPass, logical: &str, reason: String) {
    tracing::warn!(day = %logical, reason = %reason, "audit day compression skipped; the next cleanup pass retries it");
    pass.skipped.push((logical.to_owned(), reason));
}

/// The day's append lock, shared with writers, the derived index, and peer
/// processes (`mw-proxy` / `mw-proxy mcp`) via an OS lock file.
fn lock_day(dir: &Path, logical: &str) -> Result<crate::audit::DailyLockGuard, String> {
    crate::audit::try_lock_daily_exclusive_sync(&dir.join(logical), LOCK_WAIT)
        .map_err(|_| "daily lock unavailable".to_owned())?
        .ok_or_else(|| "the day is busy".to_owned())
}

enum DayOutcome {
    Compressed,
    Reconciled,
    Unchanged,
}

/// Compress one day under its append lock. The original is removed only
/// after the compressed file decompressed to the original's SHA-256 and is
/// installed under its name; any failure before that leaves the original and
/// discards this pass's temporary.
fn compress_day(
    dir: &Path,
    logical: &str,
    hook: &mut dyn FnMut(CompressionStage, &Path) -> io::Result<()>,
) -> Result<DayOutcome, String> {
    let plain_path = dir.join(logical);
    let compressed_path = dir.join(compressed_name(logical));
    let original =
        match sensitive_file::open_protected_file(&plain_path, ProtectedFileAccess::ReadOnly) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(DayOutcome::Unchanged);
            }
            Err(error) => return Err(format!("original unreadable: {error}")),
        };
    let metadata = original
        .file()
        .metadata()
        .map_err(|error| format!("original unreadable: {error}"))?;
    let len = metadata.len();
    let modified = metadata
        .modified()
        .map_err(|error| format!("original unreadable: {error}"))?;
    if len == 0 {
        return Ok(DayOutcome::Unchanged);
    }
    match std::fs::symlink_metadata(&compressed_path) {
        Ok(found) if found.file_type().is_file() => {
            match reconcile(&original, len, &compressed_path)? {
                Reconcile::Same => {
                    remove_original(&original, &plain_path)?;
                    return Ok(DayOutcome::Reconciled);
                }
                Reconcile::Replace => {}
            }
        }
        Ok(_) => return Err("the compressed name is not a regular file".to_owned()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("compressed name unreadable: {error}")),
    }
    let temporary_path = dir.join(temporary_name(&compressed_name(logical)));
    let temporary = sensitive_file::create_protected_file_for_append(&temporary_path)
        .map_err(|error| format!("temporary not created: {error}"))?;
    let job = Job {
        dir,
        logical,
        original: &original,
        len,
        modified,
        plain_path: &plain_path,
        temporary: &temporary,
        temporary_path: &temporary_path,
        compressed_path: &compressed_path,
    };
    if let Err(reason) = job.write_verify_install(hook) {
        // An absent temporary (already renamed) is fine; a leftover one is
        // removed by the next pass.
        let _ = sensitive_file::remove_protected_file_if_identity(
            &temporary_path,
            temporary.identity(),
        );
        return Err(reason);
    }
    drop(temporary);
    remove_original(&original, &plain_path).map_err(|reason| {
        format!(
            "{reason}; the verified compressed file stays and the next pass removes the original"
        )
    })?;
    Ok(DayOutcome::Compressed)
}

struct Job<'a> {
    dir: &'a Path,
    logical: &'a str,
    original: &'a ProtectedFile,
    len: u64,
    modified: SystemTime,
    plain_path: &'a Path,
    temporary: &'a ProtectedFile,
    temporary_path: &'a Path,
    compressed_path: &'a Path,
}

impl Job<'_> {
    fn write_verify_install(
        &self,
        hook: &mut dyn FnMut(CompressionStage, &Path) -> io::Result<()>,
    ) -> Result<(), String> {
        let summary = {
            let mut source =
                BufReader::with_capacity(IO_BUFFER, PositionalReader::new(self.original.file(), 0))
                    .take(self.len);
            let mut sink = io::BufWriter::with_capacity(IO_BUFFER, self.temporary.file());
            let summary = write_block_gzip(&mut source, &mut sink)
                .map_err(|error| format!("compression failed: {error}"))?;
            sink.flush()
                .map_err(|error| format!("compression failed: {error}"))?;
            summary
        };
        if summary.len != self.len {
            return Err("the original changed while it was read".to_owned());
        }
        self.temporary
            .file()
            .sync_all()
            .map_err(|error| format!("temporary not durable: {error}"))?;
        hook(CompressionStage::TemporaryWritten, self.temporary_path)
            .map_err(|error| format!("compression interrupted: {error}"))?;
        let now = self
            .original
            .file()
            .metadata()
            .map_err(|error| format!("original unreadable: {error}"))?;
        if now.len() != self.len || now.modified().ok() != Some(self.modified) {
            return Err("the original changed while it was read".to_owned());
        }
        self.original
            .revalidate_current_path(self.plain_path)
            .map_err(|_| "the original was replaced while it was read".to_owned())?;
        self.verify(&summary.sha256)?;
        hook(CompressionStage::Verified, self.temporary_path)
            .map_err(|error| format!("compression interrupted: {error}"))?;
        if let Err(error) = preserve_modified(self.temporary, self.temporary_path, self.modified) {
            tracing::warn!(day = %self.logical, %error, "compressed audit day keeps its compression time as modification time");
        }
        match std::fs::symlink_metadata(self.compressed_path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Ok(_) => return Err("a compressed file appeared during the pass".to_owned()),
            Err(error) => return Err(format!("compressed name unreadable: {error}")),
        }
        std::fs::rename(self.temporary_path, self.compressed_path)
            .map_err(|error| format!("compressed file not installed: {error}"))?;
        let installed = sensitive_file::open_protected_file(
            self.compressed_path,
            ProtectedFileAccess::ReadOnly,
        )
        .map_err(|error| format!("installed file unreadable: {error}"))?;
        if DailySourceIdentity::from_protected(installed.identity())
            != DailySourceIdentity::from_protected(self.temporary.identity())
        {
            return Err("the installed file is not the verified temporary".to_owned());
        }
        sync_directory(self.dir).map_err(|error| format!("directory not durable: {error}"))?;
        hook(CompressionStage::Installed, self.compressed_path)
            .map_err(|error| format!("compression interrupted: {error}"))?;
        Ok(())
    }

    /// Decompress the stored temporary through a fresh protected handle and
    /// compare its member table, length and SHA-256 with the original's.
    fn verify(&self, sha256: &[u8; 32]) -> Result<(), String> {
        let reopened =
            sensitive_file::open_protected_file(self.temporary_path, ProtectedFileAccess::ReadOnly)
                .map_err(|error| format!("temporary unreadable: {error}"))?;
        if DailySourceIdentity::from_protected(reopened.identity())
            != DailySourceIdentity::from_protected(self.temporary.identity())
        {
            return Err("the temporary was replaced before verification".to_owned());
        }
        let day = AuditDayFile::from_handle(
            self.logical.to_owned(),
            self.temporary_path.to_owned(),
            DayEncoding::Gzip,
            Handle::Protected(reopened),
            BlockCache::new(1),
        );
        match day.layout() {
            Ok(Layout::Blocks { len, .. }) if *len == self.len => {}
            Ok(_) => return Err("the temporary's members do not cover the original".to_owned()),
            Err(error) => return Err(format!("the temporary does not decompress: {error}")),
        }
        let mut reader = day
            .reader_from(0)
            .map_err(|error| format!("the temporary does not decompress: {error}"))?;
        let mut hasher = Sha256::new();
        let mut buffer = Zeroizing::new(vec![0_u8; IO_BUFFER]);
        let mut total = 0_u64;
        loop {
            let read = match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => read,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(format!("the temporary does not decompress: {error}")),
            };
            hasher.update(&buffer[..read]);
            total += read as u64;
        }
        if total != self.len || hasher.finalize().as_slice() != sha256 {
            return Err("decompressed bytes differ from the original".to_owned());
        }
        Ok(())
    }
}

enum Reconcile {
    /// The compressed copy equals the plain file.
    Same,
    /// The stale or unreadable compressed copy was removed; the plain file,
    /// which holds everything it held, is compressed again.
    Replace,
}

enum Comparison {
    Equal,
    CompressedIsPrefix,
    CompressedUnreadable,
    Differs,
}

/// Both forms exist. The plain file is the record: verify the copy against
/// it. A writer never recreates a compressed day, so the plain file is never
/// smaller than the copy; a copy that is not a prefix of it is kept, with
/// the plain file, and reported.
fn reconcile(
    original: &ProtectedFile,
    len: u64,
    compressed_path: &Path,
) -> Result<Reconcile, String> {
    let compressed = AuditDayFile::open_path(compressed_path, OpenMode::Protected)
        .map_err(|error| format!("compressed copy failed validation: {error}"))?;
    match compare_forms(original.file(), len, &compressed)? {
        Comparison::Equal => Ok(Reconcile::Same),
        Comparison::CompressedIsPrefix | Comparison::CompressedUnreadable => {
            let identity = compressed
                .protected()
                .map(|file| file.identity().clone())
                .ok_or_else(|| "compressed copy failed validation".to_owned())?;
            drop(compressed);
            sensitive_file::remove_protected_file_if_identity(compressed_path, &identity)
                .map_err(|error| format!("stale compressed copy not removed: {error}"))?;
            Ok(Reconcile::Replace)
        }
        Comparison::Differs => {
            Err("the plain and compressed files differ; both are kept".to_owned())
        }
    }
}

fn compare_forms(plain: &File, len: u64, compressed: &AuditDayFile) -> Result<Comparison, String> {
    let mut record = BufReader::with_capacity(IO_BUFFER, PositionalReader::new(plain, 0)).take(len);
    let mut copy = match compressed.reader_from(0) {
        Ok(reader) => reader,
        Err(_) => return Ok(Comparison::CompressedUnreadable),
    };
    let mut left = Zeroizing::new(vec![0_u8; IO_BUFFER]);
    let mut right = Zeroizing::new(vec![0_u8; IO_BUFFER]);
    loop {
        let read = read_full(&mut record, &mut left)
            .map_err(|error| format!("original unreadable: {error}"))?;
        let want = read.max(1);
        let copied = match read_full(&mut copy, &mut right[..want]) {
            Ok(copied) => copied,
            Err(_) => return Ok(Comparison::CompressedUnreadable),
        };
        if read == 0 {
            return Ok(if copied == 0 {
                Comparison::Equal
            } else {
                Comparison::Differs
            });
        }
        if left[..copied] != right[..copied] {
            return Ok(Comparison::Differs);
        }
        if copied < read {
            return Ok(Comparison::CompressedIsPrefix);
        }
    }
}

fn remove_original(original: &ProtectedFile, plain_path: &Path) -> Result<(), String> {
    sensitive_file::remove_protected_file_if_identity(plain_path, original.identity())
        .map(|_| ())
        .map_err(|error| format!("original not removed: {error}"))
}

/// Give the compressed file the original's modification time, so readers
/// that select files by modification time see the day unchanged.
fn preserve_modified(
    temporary: &ProtectedFile,
    path: &Path,
    modified: SystemTime,
) -> io::Result<()> {
    #[cfg(windows)]
    {
        // The protected append handle has no FILE_WRITE_ATTRIBUTES access.
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        let _ = temporary;
        std::fs::OpenOptions::new()
            .access_mode(FILE_WRITE_ATTRIBUTES)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?
            .set_modified(modified)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        temporary.file().set_modified(modified)
    }
}

/// Persist the directory entries this pass changed. Windows has no
/// unprivileged directory flush; its renames and removals are synchronous.
fn sync_directory(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        File::open(dir)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

/// Restore the plain file of a day that exists only compressed, so a writer
/// whose local date moved back to that day can append to it. The caller holds
/// the day's append lock. The compressed stream is decompressed (every member
/// checks its CRC32 and length) into a protected temporary in the same
/// directory, which is synced and read back against the stream's SHA-256 and
/// length, renamed to the plain name only while that name is absent, and the
/// directory is synced. The compressed file is then removed, identity-checked;
/// if that removal fails the plain file is still the complete record (the
/// plain file wins) and the next compression pass reconciles the two. Any
/// failure before the rename leaves the compressed file untouched and removes
/// the temporary. Blocking: run off the async executor.
pub fn reinflate_day(plain_path: &Path) -> io::Result<()> {
    let logical = plain_path
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| is_daily_name(name))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not a daily audit file"))?
        .to_owned();
    let dir = plain_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let compressed_path = dir.join(compressed_name(&logical));
    let compressed = AuditDayFile::open_path(&compressed_path, OpenMode::Protected)?;
    let compressed_identity = compressed
        .protected()
        .map(|file| file.identity().clone())
        .ok_or_else(|| io::Error::other("compressed audit day is not protected"))?;
    let temporary_path = dir.join(temporary_name(&logical));
    let temporary = sensitive_file::create_protected_file_for_append(&temporary_path)?;
    let restored = (|| -> io::Result<()> {
        let mut hasher = Sha256::new();
        let mut len = 0_u64;
        {
            let mut reader = compressed.reader_from(0)?;
            let mut sink = io::BufWriter::with_capacity(IO_BUFFER, temporary.file());
            let mut buffer = Zeroizing::new(vec![0_u8; IO_BUFFER]);
            loop {
                let read = match reader.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(read) => read,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error),
                };
                hasher.update(&buffer[..read]);
                sink.write_all(&buffer[..read])?;
                len += read as u64;
            }
            sink.flush()?;
        }
        if len != compressed.logical_len()? {
            return Err(invalid_data("restored audit day length differs"));
        }
        temporary.file().sync_all()?;
        let expected: [u8; 32] = hasher.finalize().into();
        let reopened =
            sensitive_file::open_protected_file(&temporary_path, ProtectedFileAccess::ReadOnly)?;
        if DailySourceIdentity::from_protected(reopened.identity())
            != DailySourceIdentity::from_protected(temporary.identity())
        {
            return Err(io::Error::other("restore temporary was replaced"));
        }
        let mut check = Sha256::new();
        let mut checked = 0_u64;
        let mut reader =
            BufReader::with_capacity(IO_BUFFER, PositionalReader::new(reopened.file(), 0));
        let mut buffer = Zeroizing::new(vec![0_u8; IO_BUFFER]);
        loop {
            let read = match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => read,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            check.update(&buffer[..read]);
            checked += read as u64;
        }
        if checked != len || check.finalize().as_slice() != &expected[..] {
            return Err(invalid_data(
                "restored audit day differs from its compressed stream",
            ));
        }
        match std::fs::symlink_metadata(plain_path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Ok(_) => {
                return Err(io::Error::other(
                    "the plain audit day appeared during the restore",
                ));
            }
            Err(error) => return Err(error),
        }
        std::fs::rename(&temporary_path, plain_path)?;
        let installed =
            sensitive_file::open_protected_file(plain_path, ProtectedFileAccess::ReadOnly)?;
        if DailySourceIdentity::from_protected(installed.identity())
            != DailySourceIdentity::from_protected(temporary.identity())
        {
            return Err(io::Error::other(
                "the restored plain file is not the verified temporary",
            ));
        }
        sync_directory(dir)
    })();
    if let Err(error) = restored {
        // Absent once renamed; a leftover is removed by the next pass.
        let _ = sensitive_file::remove_protected_file_if_identity(
            &temporary_path,
            temporary.identity(),
        );
        return Err(error);
    }
    drop(temporary);
    drop(compressed);
    if let Err(error) =
        sensitive_file::remove_protected_file_if_identity(&compressed_path, &compressed_identity)
    {
        tracing::warn!(day = %logical, %error, "restored audit day keeps its compressed copy until the next cleanup pass");
        return Ok(());
    }
    if let Err(error) = sync_directory(dir) {
        tracing::warn!(day = %logical, %error, "restored audit day directory sync failed");
    }
    Ok(())
}

static FLIGHTS: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();

/// At most one background compression pass per audit directory.
pub struct CompressionFlight(PathBuf);

impl CompressionFlight {
    /// `None` while another background pass runs for this directory.
    pub fn begin(dir: &Path) -> Option<Self> {
        let key = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_owned());
        let mut flights = FLIGHTS
            .get_or_init(|| Mutex::new(HashSet::new()))
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if flights.insert(key.clone()) {
            Some(Self(key))
        } else {
            None
        }
    }
}

impl Drop for CompressionFlight {
    fn drop(&mut self) {
        if let Some(flights) = FLIGHTS.get() {
            flights
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .remove(&self.0);
        }
    }
}

#[cfg(test)]
mod stream_limit_tests {
    use super::*;

    #[test]
    fn bounded_decompress_reader_allows_exact_limit_and_rejects_one_byte_over() {
        let mut exact = BoundedDecompressReader::new(&b"abcdef"[..], 6);
        let mut out = Vec::new();
        exact.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"abcdef");

        let mut over = BoundedDecompressReader::new(&b"abcdefg"[..], 6);
        let mut buf = Vec::new();
        let err = over.read_to_end(&mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn stream_mode_gzip_bomb_fails_closed_across_all_readers() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("audit-2026-01-01.jsonl.gz");
        {
            let file = File::create(&path).unwrap();
            let mut enc = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
            let chunk = vec![b'0'; 64 * 1024];
            let target = (STREAM_RATIO_MIN_BYTES as usize) + chunk.len();
            let mut written = 0usize;
            while written < target {
                enc.write_all(&chunk).unwrap();
                written += chunk.len();
            }
            enc.finish().unwrap();
        }
        let day = AuditDayFile::open_path(&path, OpenMode::Plain).unwrap();
        assert_eq!(
            day.logical_len().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let err = io::copy(&mut day.reader_from(0).unwrap(), &mut io::sink()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let mut reader = day.into_reader();
        let err = io::copy(&mut reader, &mut io::sink()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn h30_01_block_mode_forged_mw_header_gzip_bomb_fails_closed_in_into_reader() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();

        // 1. Forged `MW` FEXTRA header claiming 64 uncompressed bytes while the
        // deflate body actually expands to 64 KiB of zeros -> `into_reader` MUST fail closed.
        let forged_path = dir.path().join("audit-2026-01-02.jsonl.gz");
        {
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            enc.write_all(&vec![b'0'; 64 * 1024]).unwrap();
            let raw_gz = enc.finish().unwrap();
            assert!(raw_gz.len() > 10);
            let deflate_and_trailer = &raw_gz[10..];
            let stored = HEADER_BYTES + deflate_and_trailer.len();
            let header = member_header(u32::try_from(stored).unwrap(), 64);
            let mut file = File::create(&forged_path).unwrap();
            file.write_all(&header).unwrap();
            file.write_all(deflate_and_trailer).unwrap();
        }
        let forged_day = AuditDayFile::open_path(&forged_path, OpenMode::Plain).unwrap();
        assert!(matches!(
            forged_day.layout(),
            Ok(Layout::Blocks { len: 64, .. })
        ));
        let mut reader = forged_day.into_reader();
        let err = io::copy(&mut reader, &mut io::sink()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // 2. Genuine block-member gzip file still reads cleanly end-to-end via `into_reader`.
        let valid_path = dir.path().join("audit-2026-01-03.jsonl.gz");
        let payload = b"{\"seq\":1}\n{\"seq\":2}\n".repeat(100);
        {
            let mut file = File::create(&valid_path).unwrap();
            write_block_gzip(&mut io::Cursor::new(&payload), &mut file).unwrap();
        }
        let valid_day = AuditDayFile::open_path(&valid_path, OpenMode::Plain).unwrap();
        let mut out = Vec::new();
        valid_day.into_reader().read_to_end(&mut out).unwrap();
        assert_eq!(out, payload);
    }

    #[test]
    fn de702_01_high_ratio_valid_block_day_reads_completely_via_into_reader() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("audit-2026-01-04.jsonl.gz");
        // >16 MiB highly repetitive JSONL compresses well past 64:1; Layout::Blocks
        // verifies each member's header length & CRC32 and must not trip stream_output_limit.
        let line = b"{\"seq\":1,\"action\":\"allow\",\"payload\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}\n";
        let repeats = (17 * 1024 * 1024) / line.len() + 1;
        let expected_len = (repeats * line.len()) as u64;
        let mut source = Vec::with_capacity(expected_len as usize);
        for _ in 0..repeats {
            source.extend_from_slice(line);
        }
        let summary = {
            let mut file = File::create(&path).unwrap();
            write_block_gzip(&mut io::Cursor::new(&source), &mut file).unwrap()
        };
        assert!(summary.len > STREAM_RATIO_MIN_BYTES);
        assert!(
            summary.len > stream_output_limit(summary.stored_len),
            "fixture must exceed stream_output_limit to exercise DE702-01"
        );

        let day = AuditDayFile::open_path(&path, OpenMode::Plain).unwrap();
        let mut reader = day.into_reader();
        let read_len = io::copy(&mut reader, &mut io::sink()).unwrap();
        assert_eq!(read_len, expected_len);
    }
}
