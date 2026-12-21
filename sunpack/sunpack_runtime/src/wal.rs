//! Shared binary persistence envelope. No text formats or format migration.
use crate::io::scratch::{Blob, Spool};
use crc32fast::Hasher;
use serde::de::DeserializeOwned;
use std::io::{self, BufRead, BufReader, BufWriter, Cursor, Read, Seek, SeekFrom, Write};

pub(crate) const FILE_HEADER_BYTES: u64 = 16;
const FRAME_HEADER_BYTES: usize = 16;
pub(crate) const MAX_FRAME_BYTES: usize = 64 * 1024 * 1024;
const BUFFER_BYTES: usize = 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub(crate) enum Kind {
    TaskWal = 1,
    CatalogWal = 2,
    TaskSnapshot = 3,
    CatalogSnapshot = 4,
    DedupWal = 5,
}

pub(crate) fn invalid(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

pub(crate) fn file_header(kind: Kind) -> [u8; 16] {
    let mut header = [0; 16];
    header[..4].copy_from_slice(b"SPWL");
    let version: u16 = match kind {
        // Check the whole file once before decoding positional records.
        Kind::TaskWal | Kind::TaskSnapshot => 4,
        Kind::CatalogWal | Kind::CatalogSnapshot => 3,
        // Dedup stores native Windows timestamps and physical identities.
        Kind::DedupWal => 6,
    };
    header[4..6].copy_from_slice(&version.to_le_bytes());
    header[6..8].copy_from_slice(&(kind as u16).to_le_bytes());
    header
}

// MORE fragments share one sequence. Only the final CRC commits the transaction.
const MORE: u32 = 1 << 31;
// The complete outgoing fragment fits in one buffer, including its header.
const WRITE_FRAME_BYTES: usize = BUFFER_BYTES - FRAME_HEADER_BYTES;

fn fragment_header(seq: u64, bytes: &[u8], more: bool) -> [u8; FRAME_HEADER_BYTES] {
    let mut header = [0; FRAME_HEADER_BYTES];
    let len = bytes.len() as u32 | if more { MORE } else { 0 };
    header[..4].copy_from_slice(&len.to_le_bytes());
    header[4..12].copy_from_slice(&seq.to_le_bytes());
    let mut hash = Hasher::new();
    hash.update(&header[..12]);
    hash.update(bytes);
    header[12..].copy_from_slice(&hash.finalize().to_le_bytes());
    header
}

/// Encode directly into a batch of complete frames. The current fragment
/// always has its own length and CRC, even when earlier frames share the write.
pub(crate) struct FrameWriter<'a, W> {
    output: &'a mut W,
    buffer: &'a mut Vec<u8>,
    start: usize,
    seq: u64,
    written: u64,
}

impl<'a, W: Write> FrameWriter<'a, W> {
    pub(crate) fn new(output: &'a mut W, buffer: &'a mut Vec<u8>) -> Self {
        buffer.clear();
        Self { output, buffer, start: 0, seq: 0, written: 0 }
    }

    fn begin_fragment(&mut self) {
        self.start = self.buffer.len();
        self.buffer.resize(self.start + FRAME_HEADER_BYTES, 0);
    }

    fn emit(&mut self, more: bool) -> io::Result<()> {
        let (header, bytes) = self.buffer[self.start..].split_at_mut(FRAME_HEADER_BYTES);
        if bytes.is_empty() {
            return Err(invalid("empty WAL transaction"));
        }
        header.copy_from_slice(&fragment_header(self.seq, bytes, more));
        // Keep fragment boundaries independent of batching. At most a
        // partial batch plus the current fragment can be resident.
        if more || self.buffer.len() >= BUFFER_BYTES {
            self.drain()?;
        }
        Ok(())
    }

    fn drain(&mut self) -> io::Result<()> {
        self.output.write_all(self.buffer)?;
        self.written += self.buffer.len() as u64;
        self.buffer.clear();
        Ok(())
    }

    pub(crate) fn append(
        &mut self, seq: u64, encode: impl FnOnce(&mut dyn Write) -> io::Result<()>,
    ) -> io::Result<()> {
        self.seq = seq;
        self.begin_fragment();
        encode(self)?;
        self.emit(false)
    }

    pub(crate) fn finish(mut self) -> io::Result<u64> {
        if !self.buffer.is_empty() { self.drain()?; }
        Ok(self.written)
    }
}

impl<W: Write> Write for FrameWriter<'_, W> {
    fn write(&mut self, mut bytes: &[u8]) -> io::Result<usize> {
        let length = bytes.len();
        while !bytes.is_empty() {
            if self.buffer.len() - self.start == BUFFER_BYTES {
                self.emit(true)?;
                self.begin_fragment();
            }
            let take = bytes.len().min(self.start + BUFFER_BYTES - self.buffer.len());
            self.buffer.extend_from_slice(&bytes[..take]);
            bytes = &bytes[take..];
        }
        Ok(length)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) fn append_frame<W: Write>(
    output: &mut W,
    buffer: &mut Vec<u8>,
    seq: u64,
    encode: impl FnOnce(&mut dyn Write) -> io::Result<()>,
) -> io::Result<()> {
    let mut writer = FrameWriter::new(output, buffer);
    writer.append(seq, encode)?;
    writer.finish().map(|_| ())
}

pub(crate) fn framed_payload_bytes(bytes: usize) -> u64 {
    bytes as u64 + bytes.div_ceil(WRITE_FRAME_BYTES) as u64 * FRAME_HEADER_BYTES as u64
}

pub(crate) fn decode<T: DeserializeOwned>(bytes: &[u8]) -> io::Result<T> {
    let mut cursor = Cursor::new(bytes);
    let value = T::deserialize(&mut rmp_serde::Deserializer::new(&mut cursor)).map_err(invalid)?;
    if cursor.position() != bytes.len() as u64 {
        return Err(invalid("trailing WAL payload"));
    }
    Ok(value)
}

pub(crate) struct Transaction<'a> {
    pub seq: u64,
    pub bytes: u64,
    pub payload: &'a [u8],
}

// Common single-fragment transactions stay in BufReader until the next call.
// Only fragmented records or those straddling a refill need a separate copy.
enum Payload {
    Buffered(usize),
    Assembled(Blob),
}

pub(crate) struct Reader<R> {
    input: BufReader<R>,
    end: u64,
    pub valid_end: u64,
    pub torn: bool,
    payload: Payload,
}
impl<R: Read + Seek> Reader<R> {
    pub fn new(mut input: R, kind: Kind) -> io::Result<Self> {
        let end = input.seek(SeekFrom::End(0))?;
        input.rewind()?;
        let mut input = BufReader::with_capacity(end.min(BUFFER_BYTES as u64) as usize, input);
        let mut header = [0; 16];
        let available = end.min(FILE_HEADER_BYTES) as usize;
        input.read_exact(&mut header[..available])?;
        if header[..available] != file_header(kind)[..available] {
            return Err(invalid("unsupported binary WAL header"));
        }
        Ok(Self {
            input,
            end,
            valid_end: if available == 16 { 16 } else { 0 },
            torn: available != 16,
            payload: Payload::Buffered(0),
        })
    }
    pub fn next(&mut self, checkpoint: Option<u64>) -> io::Result<Option<Transaction<'_>>> {
        if let Payload::Buffered(len) = std::mem::replace(&mut self.payload, Payload::Buffered(0)) {
            self.input.consume(len);
        }
        if self.torn {
            return Ok(None);
        }
        let mut cursor = self.valid_end;
        let mut payload = Spool::default();
        let mut sequence = None;
        while cursor < self.end {
            if self.end - cursor < FRAME_HEADER_BYTES as u64 {
                self.torn = true;
                return Ok(None);
            }
            let mut header = [0; FRAME_HEADER_BYTES];
            self.input.read_exact(&mut header)?;
            let framed_len = u32::from_le_bytes(header[..4].try_into().unwrap());
            let len = (framed_len & !MORE) as usize;
            let seq = u64::from_le_bytes(header[4..12].try_into().unwrap());
            if len == 0 || len > MAX_FRAME_BYTES || sequence.is_some_and(|previous| previous != seq)
            {
                return Err(invalid("invalid WAL fragment"));
            }
            sequence = Some(seq);
            if self.end - cursor - (FRAME_HEADER_BYTES as u64) < len as u64 {
                self.torn = true;
                return Ok(None);
            }
            // The snapshot already represents this transaction. Still check
            // its framing and checksum without assembling or spilling it.
            let retain = checkpoint.is_none_or(|checkpoint| seq > checkpoint);
            let mut hash = Hasher::new();
            hash.update(&header[..12]);
            let mut remaining = len;
            let mut buffered = false;
            while remaining > 0 {
                let buffer = self.input.fill_buf()?;
                if buffer.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "failed to fill whole buffer",
                    ));
                }
                let take = remaining.min(buffer.len());
                hash.update(&buffer[..take]);
                if retain {
                    if take == len && cursor == self.valid_end && framed_len & MORE == 0 {
                        buffered = true;
                        break;
                    }
                    payload.write_all(&buffer[..take])?;
                }
                self.input.consume(take);
                remaining -= take;
            }
            if hash.finalize() != u32::from_le_bytes(header[12..].try_into().unwrap()) {
                return Err(invalid("WAL checksum mismatch"));
            }
            cursor += (FRAME_HEADER_BYTES + len) as u64;
            if framed_len & MORE == 0 {
                let bytes = cursor - self.valid_end;
                if retain {
                    self.payload = if buffered { Payload::Buffered(len) } else { Payload::Assembled(payload.finish()?) };
                    self.valid_end = cursor;
                    let payload = match &self.payload {
                        Payload::Buffered(len) => &self.input.buffer()[..*len],
                        Payload::Assembled(blob) => &blob[..],
                    };
                    return Ok(Some(Transaction { seq, bytes, payload }));
                }
                self.valid_end = cursor;
                sequence = None;
            }
        }
        // EOF inside a multi-fragment transaction is still a torn tail.
        self.torn = sequence.is_some();
        Ok(None)
    }
}

struct Checked<T> {
    inner: T,
    hash: Hasher,
    bytes: u64,
}
impl<W: Write> Write for Checked<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(bytes)?;
        self.hash.update(&bytes[..n]);
        self.bytes += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
impl<R: Read> Read for Checked<R> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(bytes)?;
        self.hash.update(&bytes[..n]);
        self.bytes += n as u64;
        Ok(n)
    }
}

/// Snapshot payload streams directly from/to native state; no whole-file byte copy.
pub(crate) fn write_snapshot<W: Write + Seek>(
    file: &mut W,
    kind: Kind,
    seq: u64,
    encode: impl FnOnce(&mut dyn Write) -> io::Result<()>,
) -> io::Result<u64> {
    file.write_all(&file_header(kind))?;
    file.write_all(&[0; 24])?;
    let mut checked = Checked {
        inner: file,
        hash: Hasher::new(),
        bytes: 0,
    };
    {
        // Hash buffer-sized writes, not every MessagePack scalar.
        let mut output = BufWriter::with_capacity(BUFFER_BYTES, &mut checked);
        encode(&mut output)?;
        output.flush()?;
    }
    let len = checked.bytes;
    let mut header = [0; 24];
    header[..8].copy_from_slice(&seq.to_le_bytes());
    header[8..16].copy_from_slice(&len.to_le_bytes());
    checked.hash.update(&header[..16]);
    header[16..20].copy_from_slice(&checked.hash.finalize().to_le_bytes());
    checked.inner.seek(SeekFrom::Start(FILE_HEADER_BYTES))?;
    checked.inner.write_all(&header)?;
    checked.inner.flush()?;
    Ok(FILE_HEADER_BYTES + 24 + len)
}

pub(crate) fn read_snapshot<R: Read + Seek, T: DeserializeOwned>(
    mut file: R,
    kind: Kind,
) -> io::Result<(u64, T)> {
    let end = file.seek(SeekFrom::End(0))?;
    file.rewind()?;
    let mut header = [0; 16];
    file.read_exact(&mut header)?;
    if header != file_header(kind) {
        return Err(invalid("unsupported binary snapshot header"));
    }
    let mut header = [0; 24];
    file.read_exact(&mut header)?;
    let seq = u64::from_le_bytes(header[..8].try_into().unwrap());
    let len = u64::from_le_bytes(header[8..16].try_into().unwrap());
    if end.checked_sub(40) != Some(len) || header[20..] != [0; 4] {
        return Err(invalid("invalid snapshot length"));
    }
    let checked = Checked {
        inner: file.take(len),
        hash: Hasher::new(),
        bytes: 0,
    };
    let mut input = BufReader::with_capacity(BUFFER_BYTES, checked);
    let value = T::deserialize(&mut rmp_serde::Deserializer::new(&mut input)).map_err(invalid)?;
    if !input.fill_buf()?.is_empty() {
        return Err(invalid("trailing snapshot payload"));
    }
    let mut checked = input.into_inner();
    if checked.bytes != len {
        return Err(invalid("trailing snapshot payload"));
    }
    checked.hash.update(&header[..16]);
    if checked.hash.finalize() != u32::from_le_bytes(header[16..20].try_into().unwrap()) {
        return Err(invalid("snapshot checksum mismatch"));
    }
    Ok((seq, value))
}

#[cfg(test)]
#[path = "../tests/unit/wal/tests.rs"]
mod tests;
