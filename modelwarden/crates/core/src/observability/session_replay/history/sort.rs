//! Fixed-size private metadata runs; at most one run per binary-merge level.
//! Each merge opens only two input runs and one output. Waiting levels use
//! O(log(record count)) file handles; payload bodies never enter these files.

use super::{ReplayQueryCancellation, Result};
use std::{
    cmp::Ordering,
    fs::File,
    io::{self, BufReader, BufWriter, Read, Seek, Write},
};

const RECORD_BYTES: usize = 81;

#[derive(Clone, Debug)]
pub(super) struct Record {
    pub id: [u8; 16],
    pub timestamp: i64,
    pub source: u64,
    pub offset: u64,
    pub bytes: u64,
    pub digest: [u8; 32],
    pub matches: bool,
}

#[derive(Clone, Copy)]
pub(super) enum SortOrder {
    Identity,
    Time { oldest: bool },
}

impl SortOrder {
    fn compare(self, a: &Record, b: &Record) -> Ordering {
        match self {
            Self::Identity => {
                a.id.cmp(&b.id)
                    .then_with(|| b.source.cmp(&a.source))
                    .then_with(|| b.offset.cmp(&a.offset))
            }
            Self::Time { oldest } => {
                let timestamp = a.timestamp.cmp(&b.timestamp);
                (if oldest {
                    timestamp
                } else {
                    timestamp.reverse()
                })
                .then_with(|| a.id.cmp(&b.id))
            }
        }
    }
}

pub(super) struct Sorter {
    order: SortOrder,
    capacity: usize,
    buffer: Vec<Record>,
    levels: Vec<Option<File>>,
    spills: usize,
}

impl Sorter {
    pub fn new(order: SortOrder, capacity: usize) -> Self {
        Self {
            order,
            capacity: capacity.max(1),
            buffer: Vec::new(),
            levels: Vec::new(),
            spills: 0,
        }
    }

    pub fn push(&mut self, record: Record, cancellation: &ReplayQueryCancellation) -> Result<()> {
        cancellation.check()?;
        self.buffer.push(record);
        if self.buffer.len() >= self.capacity {
            self.flush(cancellation)?;
        }
        Ok(())
    }

    fn flush(&mut self, cancellation: &ReplayQueryCancellation) -> Result<()> {
        if self.buffer.is_empty() {
            return Ok(());
        }
        cancellation.check()?;
        self.buffer
            .sort_unstable_by(|a, b| self.order.compare(a, b));
        let mut writer = BufWriter::new(tempfile::tempfile()?);
        for record in self.buffer.drain(..) {
            cancellation.check()?;
            write_record(&mut writer, &record)?;
        }
        writer.flush()?;
        let mut file = writer.into_inner().map_err(|error| error.into_error())?;
        file.rewind()?;
        self.spills += 1;
        let mut level = 0;
        loop {
            cancellation.check()?;
            if level == self.levels.len() {
                self.levels.push(None);
            }
            if let Some(previous) = self.levels[level].take() {
                file = merge(previous, file, self.order, cancellation)?;
                level += 1;
            } else {
                self.levels[level] = Some(file);
                return Ok(());
            }
        }
    }

    pub fn finish(mut self, cancellation: &ReplayQueryCancellation) -> Result<Sorted> {
        cancellation.check()?;
        if self.levels.is_empty() {
            self.buffer
                .sort_unstable_by(|a, b| self.order.compare(a, b));
            return Ok(Sorted {
                source: SortedSource::Memory(self.buffer.into_iter()),
                #[cfg(test)]
                spills: 0,
            });
        }
        self.flush(cancellation)?;
        let mut merged = None;
        for file in self.levels.into_iter().flatten() {
            merged = Some(match merged {
                Some(previous) => merge(previous, file, self.order, cancellation)?,
                None => file,
            });
        }
        Ok(Sorted {
            source: match merged {
                Some(file) => SortedSource::Disk(BufReader::new(file)),
                None => SortedSource::Memory(Vec::new().into_iter()),
            },
            #[cfg(test)]
            spills: self.spills,
        })
    }
}

enum SortedSource {
    Memory(std::vec::IntoIter<Record>),
    Disk(BufReader<File>),
}

pub(super) struct Sorted {
    source: SortedSource,
    #[cfg(test)]
    pub spills: usize,
}

impl Sorted {
    pub fn next(&mut self, cancellation: &ReplayQueryCancellation) -> Result<Option<Record>> {
        cancellation.check()?;
        Ok(match &mut self.source {
            SortedSource::Memory(records) => records.next(),
            SortedSource::Disk(reader) => read_record(reader)?,
        })
    }
}

fn merge(
    a: File,
    b: File,
    order: SortOrder,
    cancellation: &ReplayQueryCancellation,
) -> Result<File> {
    let mut a = BufReader::new(a);
    let mut b = BufReader::new(b);
    let mut next_a = read_record(&mut a)?;
    let mut next_b = read_record(&mut b)?;
    let mut writer = BufWriter::new(tempfile::tempfile()?);
    loop {
        cancellation.check()?;
        let choose_a = match (&next_a, &next_b) {
            (None, None) => break,
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (Some(a), Some(b)) => order.compare(a, b).is_le(),
        };
        let (next, reader) = if choose_a {
            (&mut next_a, &mut a)
        } else {
            (&mut next_b, &mut b)
        };
        if let Some(record) = next.take() {
            write_record(&mut writer, &record)?;
        }
        *next = read_record(reader)?;
    }
    writer.flush()?;
    let mut file = writer.into_inner().map_err(|error| error.into_error())?;
    file.rewind()?;
    Ok(file)
}

fn write_record(writer: &mut impl Write, record: &Record) -> io::Result<()> {
    let mut bytes = [0u8; RECORD_BYTES];
    bytes[..16].copy_from_slice(&record.id);
    bytes[16..24].copy_from_slice(&record.timestamp.to_le_bytes());
    bytes[24..32].copy_from_slice(&record.source.to_le_bytes());
    bytes[32..40].copy_from_slice(&record.offset.to_le_bytes());
    bytes[40..48].copy_from_slice(&record.bytes.to_le_bytes());
    bytes[48..80].copy_from_slice(&record.digest);
    bytes[80] = u8::from(record.matches);
    writer.write_all(&bytes)
}

fn field<const N: usize>(bytes: &[u8; RECORD_BYTES], start: usize) -> [u8; N] {
    let mut field = [0; N];
    field.copy_from_slice(&bytes[start..start + N]);
    field
}

fn read_record(reader: &mut impl Read) -> io::Result<Option<Record>> {
    let mut bytes = [0u8; RECORD_BYTES];
    if reader.read(&mut bytes[..1])? == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut bytes[1..])?;
    Ok(Some(Record {
        id: field(&bytes, 0),
        timestamp: i64::from_le_bytes(field(&bytes, 16)),
        source: u64::from_le_bytes(field(&bytes, 24)),
        offset: u64::from_le_bytes(field(&bytes, 32)),
        bytes: u64::from_le_bytes(field(&bytes, 40)),
        digest: field(&bytes, 48),
        matches: bytes[80] != 0,
    }))
}
