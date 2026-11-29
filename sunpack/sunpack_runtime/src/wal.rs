//! Shared binary persistence envelope. No text formats or format migration.
use crate::io::scratch::{Blob, Spool};
use crc32fast::Hasher;
use serde::{de::DeserializeOwned, Serialize};
use std::io::{self, BufRead, BufReader, BufWriter, Cursor, Read, Seek, SeekFrom, Write};

pub(crate) const FILE_HEADER_BYTES: u64 = 16;
pub(crate) const FRAME_HEADER_BYTES: usize = 16;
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
        // Task persistence includes the flatten intent and relocation payload.
        Kind::TaskWal | Kind::TaskSnapshot => 2,
        // Dedup derives last-write time from the saved physical generation.
        Kind::DedupWal => 5,
        _ => 1,
    };
    header[4..6].copy_from_slice(&version.to_le_bytes());
    header[6..8].copy_from_slice(&(kind as u16).to_le_bytes());
    header
}

// MORE fragments share one sequence. Only the final CRC commits the transaction.
const MORE: u32 = 1 << 31;
const WRITE_FRAME_BYTES: usize = 1024 * 1024;

fn write_fragment(
    output: &mut impl Write, seq: u64, bytes: &[u8], more: bool,
) -> io::Result<()> {
    let mut header = [0; FRAME_HEADER_BYTES];
    let len = bytes.len() as u32 | if more { MORE } else { 0 };
    header[..4].copy_from_slice(&len.to_le_bytes());
    header[4..12].copy_from_slice(&seq.to_le_bytes());
    let mut hash = Hasher::new();
    hash.update(&header[..12]);
    hash.update(bytes);
    header[12..].copy_from_slice(&hash.finalize().to_le_bytes());
    output.write_all(&header)?;
    output.write_all(bytes)
}

struct Fragments<'a, W> {
    output: &'a mut W,
    seq: u64,
    buffer: &'a mut Vec<u8>,
}
impl<W: Write> Fragments<'_, W> {
    fn emit(&mut self, more: bool) -> io::Result<()> {
        if self.buffer.is_empty() {
            return Err(invalid("empty WAL transaction"));
        }
        write_fragment(self.output, self.seq, self.buffer, more)?;
        self.buffer.clear();
        Ok(())
    }
}
impl<W: Write> Write for Fragments<'_, W> {
    fn write(&mut self, mut bytes: &[u8]) -> io::Result<usize> {
        let length = bytes.len();
        while !bytes.is_empty() {
            if self.buffer.len() == WRITE_FRAME_BYTES {
                self.emit(true)?;
            }
            let take = bytes.len().min(WRITE_FRAME_BYTES - self.buffer.len());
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
    buffer.clear();
    let mut writer = Fragments { output, seq, buffer };
    encode(&mut writer)?;
    writer.emit(false)
}

pub(crate) fn framed_payload_bytes(bytes: usize) -> u64 {
    bytes as u64 + bytes.div_ceil(WRITE_FRAME_BYTES) as u64 * FRAME_HEADER_BYTES as u64
}

/// Frame an already serialized payload directly from its resident or mapped storage.
pub(crate) fn append_payload(output: &mut impl Write, seq: u64, bytes: &[u8]) -> io::Result<()> {
    if bytes.is_empty() {
        return Err(invalid("empty WAL transaction"));
    }
    let mut fragments = bytes.chunks(WRITE_FRAME_BYTES);
    while let Some(fragment) = fragments.next() {
        write_fragment(output, seq, fragment, fragments.len() != 0)?;
    }
    Ok(())
}

pub(crate) fn decode<T: DeserializeOwned>(bytes: &[u8]) -> io::Result<T> {
    let mut cursor = Cursor::new(bytes);
    let value = T::deserialize(&mut rmp_serde::Deserializer::new(&mut cursor)).map_err(invalid)?;
    if cursor.position() != bytes.len() as u64 {
        return Err(invalid("trailing WAL payload"));
    }
    Ok(value)
}

/// Reuses one input buffer; payloads spill through Spool. Only an incomplete
/// final frame may be discarded.
pub(crate) struct Reader<R> {
    input: BufReader<R>,
    end: u64,
    pub valid_end: u64,
    pub torn: bool,
    pub payload: Blob,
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
            payload: Vec::new().into(),
        })
    }
    pub fn next(&mut self, checkpoint: Option<u64>) -> io::Result<Option<u64>> {
        // The caller consumed the previous transaction. Release its allocation
        // or mapping before building another, including on EOF and failure.
        self.payload = Vec::new().into();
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
                if retain {
                    self.payload = payload.finish()?;
                    self.valid_end = cursor;
                    return Ok(Some(seq));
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
pub(crate) fn write_snapshot<W: Write + Seek, T: Serialize>(
    file: &mut W,
    kind: Kind,
    seq: u64,
    value: &T,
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
        rmp_serde::encode::write(&mut output, value).map_err(invalid)?;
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
