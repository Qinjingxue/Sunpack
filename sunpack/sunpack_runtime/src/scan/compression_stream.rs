use crate::formats::zstd::{frame_header_size, FrameHeader, MAGIC as ZSTD_MAGIC, MAX_FRAME_HEADER_SIZE};
use crate::io::reader::{CachedBytes, ManagedReader};
use super::dispatch::Lease;
use crc32fast::{hash as crc32, Hasher};
use std::borrow::Cow;
use std::io;

const BUFFER_SIZE: usize = 64 * 1024;
const INITIAL_PROBE_BYTES: usize = 256;
use crate::formats::signatures::{GZIP as GZIP_MAGIC, BZIP2 as BZIP2_MAGIC, XZ as XZ_MAGIC};
const BZIP2_BLOCK_MARKER: u64 = 0x3141_5926_5359;
const BZIP2_END_MARKER: u64 = 0x1772_4538_5090;
const XZ_STREAM_HEADER_SIZE: usize = 12;
pub(crate) const MAX_XZ_PREFIX_SIZE: usize = XZ_STREAM_HEADER_SIZE + 1024;

#[derive(Debug)]
pub(crate) enum ValidationError {
    Io(io::Error),
    Invalid(&'static str),
}

impl From<io::Error> for ValidationError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

#[cfg(test)]
impl ValidationError {
    fn code(&self) -> &'static str {
        match self {
            Self::Io(_) => "os_error",
            Self::Invalid(code) => code,
        }
    }
}

pub(crate) type ValidationResult<T> = Result<T, ValidationError>;

pub(crate) enum StreamReadiness {
    Candidate,
    Truncated,
}

fn invalid<T>(code: &'static str) -> ValidationResult<T> {
    Err(ValidationError::Invalid(code))
}

struct ByteCursor<'a, B = CachedBytes> {
    read: &'a mut dyn FnMut(u64, usize) -> io::Result<B>,
    pos: u64,
    limit: u64,
    buffer_start: u64,
    buffer: B,
}

impl<'a, B: AsRef<[u8]>> ByteCursor<'a, B> {
    fn new(
        read: &'a mut dyn FnMut(u64, usize) -> io::Result<B>,
        pos: u64,
        limit: u64,
        buffer: B,
    ) -> Self {
        Self {
            read,
            pos,
            limit,
            buffer_start: pos,
            buffer,
        }
    }

    fn position(&self) -> u64 {
        self.pos
    }

    fn read_byte(&mut self) -> ValidationResult<u8> {
        let value = self.available()?[0];
        self.pos += 1;
        Ok(value)
    }

    fn available(&mut self) -> ValidationResult<&[u8]> {
        if self.pos >= self.limit {
            return invalid("unexpected_end_of_stream");
        }
        let outside = self.pos < self.buffer_start
            || self.pos >= self.buffer_start + self.buffer.as_ref().len() as u64;
        if outside {
            self.refill()?;
        }
        let start = (self.pos - self.buffer_start) as usize;
        Ok(&self.buffer.as_ref()[start..])
    }

    #[inline(always)]
    fn buffered_from(&self, at: u64) -> Option<&[u8]> {
        let start = usize::try_from(at.checked_sub(self.buffer_start)?).ok()?;
        self.buffer.as_ref().get(start..)
    }

    fn buffered_field<const N: usize>(&self) -> Option<&[u8; N]> {
        self.buffered_from(self.pos)?.first_chunk()
    }

    // Keep refill policy out of the per-byte Huffman/deflate hot path.
    #[inline(never)]
    fn refill(&mut self) -> ValidationResult<()> {
        // Grow after consuming each window so short carrier streams do
        // not jump directly from a tiny probe to a full bulk read.
        let window_size = if self.buffer.as_ref().is_empty() {
            INITIAL_PROBE_BYTES
        } else {
            self.buffer
                .as_ref()
                .len()
                .saturating_mul(4)
                .min(BUFFER_SIZE)
        };
        // Only the first byte is required here. Read-ahead, especially
        // after adopting a helper's window, can reach an unrelated carrier.
        match self.refill_window(window_size) {
            Err(ValidationError::Io(e)) if self.limit - self.pos > 1
                && !crate::io::cancellation::is_cancellation(&e) => self.refill_window(1),
            result => result,
        }
    }

    fn refill_window(&mut self, window_size: usize) -> ValidationResult<()> {
        self.buffer_start = self.pos;
        let count = (window_size as u64).min(self.limit - self.pos) as usize;
        self.buffer = (self.read)(self.pos, count)?;
        if self.buffer.as_ref().is_empty() {
            return invalid("unexpected_end_of_stream");
        }
        Ok(())
    }

    fn check_read_len(&self, count: usize) -> ValidationResult<()> {
        let end = self
            .pos
            .checked_add(count as u64)
            .ok_or(ValidationError::Invalid("stream_offset_overflow"))?;
        if end > self.limit {
            return invalid("unexpected_end_of_stream");
        }
        Ok(())
    }

    fn read_chunks(&mut self, count: usize, mut append: impl FnMut(&[u8])) -> ValidationResult<()> {
        self.check_read_len(count)?;
        let mut remaining = count;
        while remaining > 0 {
            let next = self.available()?;
            let take = remaining.min(next.len());
            append(&next[..take]);
            self.pos += take as u64;
            remaining -= take;
        }
        Ok(())
    }

    fn read_array<const N: usize>(&mut self) -> ValidationResult<[u8; N]> {
        // Most fields fit wholly within the current cursor window.
        if let Some(&field) = self.buffered_field() {
            self.check_read_len(N)?;
            self.pos += N as u64;
            return Ok(field);
        }
        let mut output = [0; N];
        let mut filled = 0;
        self.read_chunks(N, |chunk| {
            output[filled..filled + chunk.len()].copy_from_slice(chunk);
            filled += chunk.len();
        })?;
        Ok(output)
    }

    // The first member must validate. Later members require a matching
    // prefix. Reuse the cursor window, probing only N bytes on a miss.
    fn next_member<const N: usize>(
        &mut self, root: u64, accepts: impl FnOnce(&[u8; N]) -> bool,
    ) -> ValidationResult<bool> {
        if self.pos == root { return Ok(true); }
        if self.limit.saturating_sub(self.pos) < N as u64 { return Ok(false); }
        if let Some(head) = self.buffered_field() {
            return Ok(accepts(head));
        }
        let probe = (self.read)(self.pos, N)?;
        Ok(probe.as_ref().first_chunk().is_some_and(accepts))
    }

    fn skip_header_string(&mut self, mut crc: Option<&mut Hasher>) -> ValidationResult<()> {
        loop {
            let tail = self.available()?;
            let terminator = memchr::memchr(0, tail);
            let consumed = terminator.map_or(tail.len(), |index| index + 1);
            if let Some(hasher) = crc.as_mut() {
                // The terminating NUL belongs to the RFC 1952 header CRC.
                hasher.update(&tail[..consumed]);
            }
            self.pos += consumed as u64;
            if terminator.is_some() {
                return Ok(());
            }
        }
    }

    fn skip(&mut self, count: u64) -> ValidationResult<()> {
        let end = self
            .pos
            .checked_add(count)
            .ok_or(ValidationError::Invalid("stream_offset_overflow"))?;
        if end > self.limit {
            return invalid("unexpected_end_of_stream");
        }
        self.pos = end;
        Ok(())
    }
}

// DEFLATE packs low bits first, BZip2 high bits first. Both keep the next
// symbol at one end of the accumulator and return whole lookahead bytes.
struct Bits<'a, 'b, const MSB: bool, B = CachedBytes> {
    cursor: &'a mut ByteCursor<'b, B>,
    bits: u64,
    count: u8,
}

type LsbBits<'a, 'b, B = CachedBytes> = Bits<'a, 'b, false, B>;
type MsbBits<'a, 'b, B = CachedBytes> = Bits<'a, 'b, true, B>;

impl<'a, 'b, const MSB: bool, B: AsRef<[u8]>> Bits<'a, 'b, MSB, B> {
    fn new(cursor: &'a mut ByteCursor<'b, B>) -> Self {
        Self {
            cursor,
            bits: 0,
            count: 0,
        }
    }

    #[inline(always)]
    fn read(&mut self, count: u8) -> ValidationResult<u32> {
        if MSB && count == 0 {
            return Ok(0);
        }
        self.fill_available(count)?;
        if self.count < count {
            return invalid("unexpected_end_of_stream");
        }
        let value = self.peek(count);
        self.consume(count);
        Ok(value)
    }

    fn peek(&self, count: u8) -> u32 {
        if MSB {
            (self.bits >> (64 - count)) as u32
        } else {
            (self.bits & ((1u64 << count) - 1)) as u32
        }
    }

    fn consume(&mut self, count: u8) {
        if MSB {
            self.bits <<= count;
        } else {
            self.bits >>= count;
        }
        self.count -= count;
    }

    #[inline(always)]
    fn fill_available(&mut self, count: u8) -> ValidationResult<()> {
        if self.count >= count {
            return Ok(());
        }
        debug_assert!(count <= 32);
        // As in libdeflate, read a full word but charge only the whole
        // bytes that fit. Any extra bits start the next byte in this same
        // window and will be ORed with identical bits on the next refill.
        if let Some(&word) = self.cursor.buffered_field() {
            self.bits |= if MSB {
                u64::from_be_bytes(word) >> self.count
            } else {
                u64::from_le_bytes(word) << self.count
            };
            self.cursor.pos += u64::from(7 - self.count / 8);
            self.count |= 56;
            return Ok(());
        }
        self.fill_bytes(count)
    }

    #[cold]
    fn fill_bytes(&mut self, count: u8) -> ValidationResult<()> {
        while self.count < count && self.cursor.pos < self.cursor.limit {
            let byte = u64::from(self.cursor.read_byte()?);
            self.bits |= byte << if MSB { 56 - self.count } else { self.count };
            self.count += 8;
        }
        Ok(())
    }

    fn align_byte(&mut self) {
        self.cursor.pos -= u64::from(self.count / 8);
        self.bits = 0;
        self.count = 0;
    }

    fn align_zero(&mut self) -> ValidationResult<()> {
        let padding = self.count % 8;
        if padding != 0 && self.peek(padding) != 0 {
            return invalid("nonzero_stream_padding");
        }
        self.align_byte();
        Ok(())
    }
}

const HUFFMAN_LOOKUP_BITS: u8 = 10;
const MAX_CODE_BITS: usize = 20;
const LONG_CODE_LENGTHS: usize = MAX_CODE_BITS - HUFFMAN_LOOKUP_BITS as usize;
const HUFFMAN_LENGTH_BITS: u8 = 5;
const HUFFMAN_LENGTH_MASK: u16 = (1 << HUFFMAN_LENGTH_BITS) - 1;

// Canonical codes of each length form a contiguous interval. Keep ranges
// only for lengths not represented in the prefix table.
#[derive(Clone, Copy, Default)]
struct CodeRange {
    first: u32,
    end: u32,
    offset: u16,
    length: u8,
}

#[derive(Default)]
struct Huffman<const MSB: bool> {
    lookup: Cow<'static, [u16]>,
    lookup_bits: u8,
    ranges: [CodeRange; LONG_CODE_LENGTHS],
    range_count: u8,
}

impl<const MSB: bool> Huffman<MSB> {
    fn rebuild(&mut self, lengths: &[u8], max_allowed: usize) -> ValidationResult<()> {
        debug_assert!(lengths.len() <= 1 << (u16::BITS - u32::from(HUFFMAN_LENGTH_BITS)));
        let mut counts = [0u16; MAX_CODE_BITS + 1];
        let mut max_len = 0;
        for &length in lengths {
            let len = usize::from(length);
            if len > max_allowed || len >= counts.len() {
                return invalid("invalid_huffman_code_length");
            }
            counts[len] += 1;
            max_len = max_len.max(len);
        }
        if max_len == 0 {
            return invalid("empty_huffman_tree");
        }
        self.lookup_bits = HUFFMAN_LOOKUP_BITS.min(max_len as u8);
        let width = self.lookup_bits;
        self.range_count = 0;
        let prefix_len = 1usize << width;
        let mut total = prefix_len;
        let mut next = [0u32; MAX_CODE_BITS + 1];
        let mut code = 0u32;
        for length in 1..=max_len {
            code <<= 1;
            let count = u32::from(counts[length]);
            if code + count > 1 << length {
                return invalid("oversubscribed_huffman_tree");
            }
            // The same counters assign canonical codes for prefix entries
            // and dense symbol indices for the remaining lengths.
            if length <= usize::from(width) {
                next[length] = code;
            } else if count != 0 {
                next[length] = total as u32;
                self.ranges[usize::from(self.range_count)] = CodeRange {
                    first: code,
                    end: code + count,
                    offset: total as u16,
                    length: length as u8,
                };
                self.range_count += 1;
                total += count as usize;
            }
            code += count;
        }
        let lookup = self.lookup.to_mut();
        lookup.clear();
        // Keep long symbols directly after the prefix entries and reuse
        // this allocation for all blocks and members of the stream.
        if total > lookup.capacity() && total > prefix_len {
            // One slot per alphabet symbol is sufficient for any code lengths.
            lookup.reserve_exact(prefix_len + lengths.len() - usize::from(counts[0]));
        }
        lookup.resize(total, 0);
        for (symbol, &length) in lengths.iter().enumerate() {
            if length == 0 {
                continue;
            }
            let slot = &mut next[usize::from(length)];
            let index = *slot;
            *slot += 1;
            if length > width {
                lookup[index as usize] = symbol as u16;
                continue;
            }
            let entry = ((symbol as u16) << HUFFMAN_LENGTH_BITS) | u16::from(length);
            if MSB {
                let suffix = width - length;
                let first = (index as usize) << suffix;
                lookup[first..first + (1 << suffix)].fill(entry);
            } else {
                let first = index.reverse_bits() >> (u32::BITS - u32::from(length));
                for slot in lookup[..prefix_len]
                    .iter_mut()
                    .skip(first as usize)
                    .step_by(1 << length)
                {
                    *slot = entry;
                }
            }
        }
        Ok(())
    }

    #[inline(always)]
    fn decode(&self, bits: &mut Bits<'_, '_, MSB, impl AsRef<[u8]>>) -> ValidationResult<u16> {
        let width = self.lookup_bits;
        if width == 0 {
            return invalid("empty_huffman_tree");
        }
        bits.fill_available(width)?;
        self.decode_buffered(bits)
    }

    #[inline(always)]
    fn decode_buffered(&self, bits: &mut Bits<'_, '_, MSB, impl AsRef<[u8]>>) -> ValidationResult<u16> {
        let width = self.lookup_bits;
        // At EOF unused accumulator bits are zero. Only accept a lookup
        // result if every bit of the code was actually in the input.
        let entry = self.lookup[bits.peek(width) as usize];
        let length = (entry & HUFFMAN_LENGTH_MASK) as u8;
        if length != 0 && length <= bits.count {
            bits.consume(length);
            return Ok(entry >> HUFFMAN_LENGTH_BITS);
        }
        self.decode_long(bits)
    }

    #[inline(always)]
    fn decode_long(&self, bits: &mut Bits<'_, '_, MSB, impl AsRef<[u8]>>) -> ValidationResult<u16> {
        if bits.count < self.lookup_bits {
            return invalid("unexpected_end_of_stream");
        }
        for group in &self.ranges[..usize::from(self.range_count)] {
            bits.fill_available(group.length)?;
            if bits.count < group.length {
                return invalid("unexpected_end_of_stream");
            }
            let code = if MSB {
                bits.peek(group.length)
            } else {
                (bits.bits as u32).reverse_bits() >> (32 - group.length)
            };
            if code >= group.first && code < group.end {
                bits.consume(group.length);
                return Ok(self.lookup[usize::from(group.offset) + (code - group.first) as usize]);
            }
        }
        invalid("invalid_huffman_symbol")
    }
}

// RFC 1951 fixed codes are input-independent protocol constants. Generate
// their lookup entries at compile time and use the same LSB decoder as dynamic
// tables, including its short-code fallback at the physical end of a stream.
const fn fixed_lookup<const N: usize>(distance: bool) -> [u16; N] {
    let mut entries = [0; N];
    let mut i = 0;
    while i < N {
        let (length, symbol) = if distance {
            (5, (i as u32).reverse_bits() >> 27)
        } else {
            let code = (i as u32).reverse_bits() >> 23;
            if code >> 2 < 24 {
                (7, 256 + (code >> 2))
            } else if code >> 1 < 192 {
                (8, (code >> 1) - 48)
            } else if code >> 1 < 200 {
                (8, 280 + (code >> 1) - 192)
            } else {
                (9, 144 + code - 400)
            }
        };
        entries[i] = ((symbol as u16) << HUFFMAN_LENGTH_BITS) | length as u16;
        i += 1;
    }
    entries
}

const fn fixed_tree(lookup: &'static [u16], lookup_bits: u8) -> Huffman<false> {
    Huffman {
        lookup: Cow::Borrowed(lookup),
        lookup_bits,
        ranges: [CodeRange {
            first: 0,
            end: 0,
            offset: 0,
            length: 0,
        }; LONG_CODE_LENGTHS],
        range_count: 0,
    }
}
static FIXED_LITERAL_TREE: Huffman<false> = fixed_tree(&fixed_lookup::<512>(false), 9);
static FIXED_DISTANCE_TREE: Huffman<false> = fixed_tree(&fixed_lookup::<32>(true), 5);

// Reuse the literal, distance and code-length tables throughout one scan.
type DeflateTables = [Huffman<false>; 3];

fn dynamic_deflate_trees(
    bits: &mut LsbBits<'_, '_, impl AsRef<[u8]>>,
    [literal, distance, code]: &mut DeflateTables,
) -> ValidationResult<()> {
    let literal_count = bits.read(5)? as usize + 257;
    let distance_count = bits.read(5)? as usize + 1;
    let code_count = bits.read(4)? as usize + 4;
    if literal_count > 286 || distance_count > 32 {
        return invalid("invalid_deflate_dynamic_counts");
    }
    const ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let mut code_lengths = [0u8; 19];
    for &slot in &ORDER[..code_count] {
        code_lengths[slot] = bits.read(3)? as u8;
    }
    code.rebuild(&code_lengths, 7)?;
    let total = literal_count + distance_count;
    let mut lengths = [0u8; 286 + 32];
    let mut pos = 0;
    while pos < total {
        let symbol = code.decode(bits)?;
        let (value, count) = match symbol {
            0..=15 => (symbol as u8, 1),
            16 if pos == 0 => return invalid("deflate_repeat_without_previous_length"),
            16 => (lengths[pos - 1], bits.read(2)? as usize + 3),
            17 => (0, bits.read(3)? as usize + 3),
            18 => (0, bits.read(7)? as usize + 11),
            _ => return invalid("invalid_deflate_code_length_symbol"),
        };
        if pos + count > total {
            return invalid(if symbol == 16 {
                "deflate_code_length_repeat_overflow"
            } else {
                "deflate_zero_repeat_overflow"
            });
        }
        lengths[pos..pos + count].fill(value);
        pos += count;
    }
    if lengths[256] == 0 {
        return invalid("deflate_end_code_missing");
    }
    literal.rebuild(&lengths[..literal_count], 15)?;
    let distances = &lengths[literal_count..total];
    if distances.iter().all(|&len| len == 0) {
        // No matches allowed in this block. Invalidate any previous tree.
        distance.lookup_bits = 0;
    } else {
        distance.rebuild(distances, 15)?;
    }
    Ok(())
}

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

fn add_decoded_size(size: u64, count: u64) -> ValidationResult<u64> {
    size.checked_add(count)
        .ok_or(ValidationError::Invalid("decoded_size_overflow"))
}

fn stored_deflate_length(header: &[u8; 4]) -> ValidationResult<u16> {
    let length = u16::from_le_bytes([header[0], header[1]]);
    let complement = u16::from_le_bytes([header[2], header[3]]);
    if length != !complement {
        return invalid("deflate_stored_length_mismatch");
    }
    Ok(length)
}

fn parse_deflate(
    bits: &mut LsbBits<'_, '_, impl AsRef<[u8]>>,
    tables: &mut DeflateTables,
) -> ValidationResult<u64> {
    let mut decoded_size = 0u64;
    loop {
        let header = bits.read(3)?;
        let final_block = header & 1 != 0;
        let block_type = header >> 1;
        if block_type == 0 {
            bits.align_byte();
            let length = u64::from(stored_deflate_length(&bits.cursor.read_array()?)?);
            bits.cursor.skip(length)?;
            decoded_size = add_decoded_size(decoded_size, length)?;
        } else if block_type == 1 || block_type == 2 {
            let (literal_tree, distance_tree) = if block_type == 1 {
                (&FIXED_LITERAL_TREE, &FIXED_DISTANCE_TREE)
            } else {
                dynamic_deflate_trees(bits, tables)?;
                (&tables[0], &tables[1])
            };
            loop {
                let count = match literal_tree.decode(bits)? {
                    0..=255 => 1,
                    256 => break,
                    symbol @ 257..=285 => {
                        let index = usize::from(symbol - 257);
                        let length = u64::from(LENGTH_BASE[index])
                            + u64::from(bits.read(LENGTH_EXTRA[index])?);
                        let distance_symbol = distance_tree.decode(bits)? as usize;
                        if distance_symbol >= DIST_BASE.len() {
                            return invalid("invalid_deflate_distance_symbol");
                        }
                        let distance = u64::from(DIST_BASE[distance_symbol])
                            + u64::from(bits.read(DIST_EXTRA[distance_symbol])?);
                        // A valid distance symbol and its extra bits encode at most 32768.
                        if distance > decoded_size {
                            return invalid("deflate_distance_out_of_range");
                        }
                        length
                    }
                    _ => return invalid("invalid_deflate_literal_symbol"),
                };
                decoded_size = add_decoded_size(decoded_size, count)?;
            }
        } else {
            return invalid("reserved_deflate_block_type");
        }
        if final_block {
            bits.align_byte();
            return Ok(decoded_size);
        }
    }
}

pub(crate) fn gzip_fixed_header_flags(fixed: &[u8; 10]) -> ValidationResult<u8> {
    if !fixed.starts_with(GZIP_MAGIC) {
        return invalid("gzip_magic_not_found");
    }
    let flags = fixed[3];
    if flags & 0xe0 != 0 {
        return invalid("gzip_reserved_flags_set");
    }
    Ok(flags)
}

fn gzip_field<T>(result: ValidationResult<T>, field: &'static str) -> ValidationResult<T> {
    result.map_err(|error| match error {
        ValidationError::Invalid(_) => ValidationError::Invalid(field),
        error => error,
    })
}

fn read_gzip_header(input: &mut ByteCursor<'_, impl AsRef<[u8]>>) -> ValidationResult<()> {
    let fixed = gzip_field(input.read_array::<10>(), "short_gzip_header")?;
    let flags = gzip_fixed_header_flags(&fixed)?;
    let has_crc = flags & 0x02 != 0;
    let mut hasher = Hasher::new();
    if has_crc {
        hasher.update(&fixed);
    }
    if flags & 0x04 != 0 {
        let bytes = gzip_field(input.read_array::<2>(), "gzip_extra_length_missing")?;
        if has_crc {
            hasher.update(&bytes);
        }
        let length = u16::from_le_bytes(bytes) as usize;
        let consumed = if has_crc {
            input.read_chunks(length, |bytes| hasher.update(bytes))
        } else {
            input.skip(length as u64)
        };
        gzip_field(consumed, "gzip_extra_out_of_range")?;
    }
    for (flag, error) in [
        (0x08, "gzip_name_unterminated"),
        (0x10, "gzip_comment_unterminated"),
    ] {
        if flags & flag != 0 {
            gzip_field(
                input.skip_header_string(has_crc.then_some(&mut hasher)),
                error,
            )?;
        }
    }
    if has_crc {
        let stored = u16::from_le_bytes(gzip_field(
            input.read_array::<2>(),
            "gzip_header_crc_missing",
        )?);
        if stored != (hasher.finalize() & 0xffff) as u16 {
            return invalid("gzip_header_crc_bad");
        }
    }
    Ok(())
}

pub(crate) fn gzip_head_extent(
    prefix: &[u8],
    limit: u64,
    mut read: impl FnMut(u64, usize) -> io::Result<Vec<u8>>,
) -> ValidationResult<StreamReadiness> {
    let mut read = |offset, count| read(offset, count).map(Cow::Owned);
    let mut cursor = ByteCursor::new(&mut read, 0, limit, Cow::Borrowed(prefix));
    read_gzip_header(&mut cursor)?;
    let first_block = cursor.position();
    let stored = cursor.available()?[0] & 6 == 0;
    validate_gzip_deflate_identity(&mut cursor)?;
    if stored {
        cursor.pos = first_block;
        if matches!(stored_gzip_truncated(&mut cursor), Ok(true)) {
            return Ok(StreamReadiness::Truncated);
        }
    }
    Ok(StreamReadiness::Candidate)
}

fn validate_gzip_deflate_identity(
    cursor: &mut ByteCursor<'_, impl AsRef<[u8]>>,
) -> ValidationResult<()> {
    use flate2::{Decompress, FlushDecompress, Status};

    let mut decoder = Decompress::new(false);
    let mut output = [0; 1024];
    loop {
        let next = cursor.available()?;
        let before = decoder.total_in();
        let status = decoder
            .decompress(next, &mut output, FlushDecompress::None)
            .map_err(|_| ValidationError::Invalid("gzip_deflate_invalid"))?;
        let consumed = decoder.total_in() - before;
        cursor.pos += consumed;
        let produced = decoder.total_out() as usize;
        if status == Status::StreamEnd {
            let trailer = cursor.read_array::<8>()?;
            if trailer[..4] != crc32(&output[..produced]).to_le_bytes()
                || trailer[4..] != (produced as u32).to_le_bytes()
            {
                return invalid("gzip_trailer_mismatch");
            }
            return Ok(());
        }
        if produced != 0 {
            return Ok(());
        }
        if consumed == 0 {
            return invalid("gzip_deflate_made_no_progress");
        }
    }
}

fn gzip_may_end_in_stored_block(tail: &[u8]) -> bool {
    // A stored final block is byte-aligned, with LEN/NLEN before its payload
    // and the eight-byte Gzip trailer immediately after it.
    let Some(last_header) = tail.len().checked_sub(13) else {
        return false;
    };
    tail[..tail.len() - 8].windows(5).enumerate().any(|(offset, header)| {
        header[0] & 7 == 1
            && stored_deflate_length(header[1..].try_into().unwrap())
                .is_ok_and(|length| usize::from(length) == last_header - offset)
    })
}

fn stored_gzip_truncated(cursor: &mut ByteCursor<'_, impl AsRef<[u8]>>) -> ValidationResult<bool> {
    let mut header = cursor.read_array::<5>()?;
    let first_length = stored_deflate_length(header[1..].try_into().unwrap())?;
    let minimum_remaining = u64::from(first_length) + 8;
    let remaining = cursor.limit - cursor.pos;
    if remaining < minimum_remaining {
        return Ok(true);
    }
    if header[0] & 1 != 0 && remaining == minimum_remaining {
        return Ok(false);
    }
    // Encoders generally write similarly sized stored blocks, with a shorter
    // final block. A possible ending leaves all validation to the decoder.
    let window = cursor.limit.min(u64::from(first_length) + 13) as usize;
    let start = cursor.limit - window as u64;
    let buffered_tail = cursor.buffered_from(start).and_then(|tail| tail.get(..window));
    let may_end = if let Some(tail) = buffered_tail {
        gzip_may_end_in_stored_block(tail)
    } else {
        let tail = (cursor.read)(start, window)?;
        tail.as_ref().len() != window || gzip_may_end_in_stored_block(tail.as_ref())
    };
    if may_end {
        return Ok(false);
    }

    let mut member_size = 0u32;
    loop {
        if header[0] & 6 != 0 {
            // Huffman blocks need token traversal. The decoder does that once.
            return Ok(false);
        }
        let length = stored_deflate_length(header[1..].try_into().unwrap())?;
        if u64::from(length) > cursor.limit - cursor.pos {
            return Ok(true);
        }
        cursor.skip(u64::from(length))?;
        member_size = member_size.wrapping_add(u32::from(length));
        let is_final = header[0] & 1 != 0;
        if cursor.limit - cursor.pos < 8 {
            return Ok(true);
        }
        // Read a short window after skipping a large payload gap. Dense
        // small blocks keep the cursor's normal growing read windows.
        if cursor
            .pos
            .saturating_sub(cursor.buffer_start + cursor.buffer.as_ref().len() as u64)
            >= 4096
        {
            cursor.refill_window(64)?;
        }
        if is_final {
            let trailer = cursor.read_array::<8>()?;
            if trailer[4..] != member_size.to_le_bytes() {
                return Ok(false);
            }
            match cursor.limit - cursor.pos {
                0 => return Ok(false),
                1 => return Ok(cursor.read_array::<1>()? == GZIP_MAGIC[..1]),
                2 => return Ok(cursor.read_array::<2>()? == GZIP_MAGIC[..2]),
                _ => {}
            }
            if cursor.read_array::<3>()? != GZIP_MAGIC {
                return Ok(false);
            }
            cursor.pos -= 3;
            if cursor.limit - cursor.pos < 10 {
                return Ok(true);
            }
            read_gzip_header(cursor)?;
            member_size = 0;
            if cursor.limit - cursor.pos < 8 {
                return Ok(true);
            }
        }
        header = cursor.read_array()?;
    }
}

type NextMember<'a> = dyn FnMut(u64) -> Option<u64> + 'a;

// Resume at the caller's existing bulk window boundaries. Starting a fresh
// probe at every cut could turn an unrelated tail fault into a member error.
struct StreamWindow {
    position: u64,
    start: u64,
    bytes: CachedBytes,
}

impl ByteCursor<'_> {
    fn enter_partition(&mut self, origin: u64, end: u64) -> ValidationResult<()> {
        let at = self.pos;
        let window = BUFFER_SIZE as u64;
        let pages = (end - origin).div_ceil(window);
        self.limit = self.limit.min(origin.saturating_add(pages.saturating_mul(window)));
        self.pos = at - (at - origin) % window;
        self.refill_window(BUFFER_SIZE)?;
        self.pos = at;
        Ok(())
    }

    fn into_window(self) -> StreamWindow {
        StreamWindow { position: self.pos, start: self.buffer_start, bytes: self.buffer }
    }

    fn resume(&mut self, window: StreamWindow) {
        self.pos = window.position;
        self.buffer_start = window.start;
        self.buffer = window.bytes;
    }
}

trait Member<const N: usize>: Default {
    fn accepts(head: &[u8; N]) -> bool;
    fn read(
        &mut self, reader: &ManagedReader, cursor: &mut ByteCursor<'_>, next: &mut NextMember<'_>,
    ) -> ValidationResult<u64>;
}

impl Member<3> for DeflateTables {
    fn accepts(head: &[u8; 3]) -> bool { head == GZIP_MAGIC }

    fn read(
        &mut self, _: &ManagedReader, cursor: &mut ByteCursor<'_>, _: &mut NextMember<'_>,
    ) -> ValidationResult<u64> {
        read_gzip_header(cursor)?;
        let member_size = parse_deflate(&mut LsbBits::new(cursor), self)?;
        let trailer = cursor.read_array::<8>()?;
        let stored_size = u32::from_le_bytes(trailer[4..8].try_into().unwrap());
        if stored_size != member_size as u32 {
            return invalid("gzip_isize_mismatch");
        }
        Ok(member_size)
    }
}

// Only propose work after a complete member and an adjacent header. Space
// cuts by a cursor window and grow the lookahead from the confirmed prefix.
fn member_ranges(
    root: u64, mut at: u64, limit: u64, find: &mut NextMember<'_>,
) -> Vec<std::ops::Range<u64>> {
    let helpers = Lease::available();
    let proven = at - root;
    let horizon = limit.min(at.saturating_add(proven.saturating_mul(1 + helpers as u64)));
    let mut ranges: Vec<std::ops::Range<u64>> = Vec::new();
    for _ in 0..helpers {
        let Some(next) = find(at + 1) else { break; };
        if next - at < BUFFER_SIZE as u64 || next >= horizon { break; }
        if let Some(last) = ranges.last_mut() { last.end = next; }
        ranges.push(next..horizon);
        at = next;
    }
    ranges
}

fn walk_members<const N: usize, T: Member<N>>(
    reader: &ManagedReader, prefix: std::ops::Range<u64>, limit: u64,
    mut expected_first_end: Option<u64>, mut visit: impl FnMut(u64) -> ValidationResult<()>,
    mut hints: Option<&mut NextMember<'_>>,
) -> ValidationResult<(u64, bool)> {
    let mut read = |offset, count| reader.read_cached_at(offset, count);
    let mut cursor = ByteCursor::new(&mut read, prefix.end, limit, CachedBytes::default());
    let mut decoded = 0;
    let mut tables = T::default();
    let mut previous = 0;
    let mut ready = Vec::new().into_iter().flatten().peekable();
    while cursor.next_member(prefix.start, T::accepts)? {
        let at = cursor.pos;
        visit(at)?;
        // Errors and suffix visits are observable only in physical order.
        // A spurious cut may have left a gap. Keep later completed members
        // while the main cursor fills it, discarding only covered proposals.
        while ready.next_if(|(start, _)| *start < at).is_some() {}
        let size = if let Some((_, result)) = ready.next_if(|(start, _)| *start == at) {
            let (window, size) = result?;
            cursor.resume(window);
            size
        } else {
            let ranges = match hints.as_deref_mut() {
                Some(find) if ready.peek().is_none() && previous >= BUFFER_SIZE as u64 =>
                        member_ranges(prefix.start, at, limit, find),
                _ => Vec::new(),
            };
            if let Some(lease) = Lease::for_stream(ranges.len()) {
                let origin = cursor.buffer_start;
                let next = ranges[0].start;
                let (size, pieces) = parallel_ranges(
                    lease,
                    || tables.read(reader, &mut cursor, &mut |from| (next >= from).then_some(next)),
                    |i| {
                        let range = &ranges[i - 1];
                        let mut read = |offset, count| reader.read_cached_at(offset, count);
                        let mut part = ByteCursor::new(&mut read, range.start, limit, CachedBytes::default());
                        // The aligned prefetch may start before this member.
                        // Let the main cursor verify it if that window fails.
                        part.enter_partition(origin, range.end).ok()?;
                        let result = T::default().read(reader, &mut part, &mut |_| None);
                        // A candidate inside a payload can cut a valid member.
                        // Its artificial EOF cannot establish a structural error.
                        if part.limit < limit && matches!(result, Err(ValidationError::Invalid(_))) { return None; }
                        Some((range.start, result.map(|size| (part.into_window(), size))))
                    },
                )?;
                ready = pieces.into_iter().flatten().peekable();
                size
            } else {
                let mut next = |from| expected_first_end.filter(|&end| end >= from)
                    .or_else(|| hints.as_mut().and_then(|find| find(from)));
                tables.read(reader, &mut cursor, &mut next)?
            }
        };
        decoded = add_decoded_size(decoded, size)?;
        previous = cursor.pos - at;
        // ZIP method 12 payloads own exactly one validated Bzip2 stream.
        if expected_first_end.take() == Some(cursor.pos) { return Ok((cursor.pos, true)); }
    }
    Ok((cursor.pos, false))
}

pub(super) fn validate_indexed_members(
    reader: &ManagedReader, offset: u64, limit: u64, format: crate::formats::StreamFormat,
    zip_end: Option<u64>, visit: &mut dyn FnMut(u64) -> ValidationResult<()>,
    hints: &mut NextMember<'_>,
) -> ValidationResult<(u64, bool)> {
    use crate::formats::StreamFormat;
    match format {
        StreamFormat::Gzip => walk_members::<3, DeflateTables>(reader, offset..offset, limit, None, visit, Some(hints)),
        StreamFormat::Bzip2 => walk_members::<4, BzipTables>(reader, offset..offset, limit, zip_end, visit, Some(hints)),
        _ => unreachable!(),
    }
}

pub(crate) fn validate_gzip_structure(
    reader: &ManagedReader,
    prefix: std::ops::Range<u64>,
    limit: u64,
    visit: impl FnMut(u64) -> ValidationResult<()>,
) -> ValidationResult<u64> {
    walk_members::<3, DeflateTables>(reader, prefix, limit, None, visit, None).map(|(end, _)| end)
}


pub(crate) fn bzip2_header_block_limit(header: &[u8; 4]) -> ValidationResult<usize> {
    if !header.starts_with(BZIP2_MAGIC) || !(b'1'..=b'9').contains(&header[3]) {
        return invalid("bzip2_magic_not_found");
    }
    Ok(usize::from(header[3] - b'0') * 100_000)
}

pub(crate) fn bzip2_marker_is_end(marker: u64) -> ValidationResult<bool> {
    match marker {
        BZIP2_END_MARKER => Ok(true),
        BZIP2_BLOCK_MARKER => Ok(false),
        _ => invalid("bzip2_block_marker_invalid"),
    }
}

/// Check for the bit-aligned end marker followed by a CRC and byte padding.
/// A candidate marker still requires the decoder to validate the stream and CRC.
pub(crate) fn bzip2_may_end_at(tail: &[u8]) -> bool {
    let (marker_bytes, mut shifts) = match tail.len() {
        0..10 => return false,
        10 => (tail, 0..=0),
        len => (&tail[len - 11..], 1..=8),
    };
    let word = u64::from_be_bytes(*marker_bytes.first_chunk::<8>().unwrap());
    shifts.any(|shift| (word << shift) >> 16 == BZIP2_END_MARKER)
}

pub(crate) fn bzip2_prefix_valid(prefix: &[u8; 10]) -> bool {
    read_bzip2_prefix(prefix).is_ok()
}

fn read_bzip2_prefix(prefix: &[u8; 10]) -> ValidationResult<(usize, bool)> {
    let block_limit = bzip2_header_block_limit(prefix[..4].try_into().unwrap())?;
    let marker = prefix[4..].iter().fold(0, |n, b| (n << 8) | u64::from(*b));
    Ok((block_limit, bzip2_marker_is_end(marker)?))
}

// Stream header, marker and CRC (14 bytes), then at most 315 bits through
// the selector count. Detection already has these bytes in its file head.
pub(crate) fn validate_bzip2_identity(prefix: &[u8], file_size: u64) -> ValidationResult<()> {
    let Some(fixed) = prefix.first_chunk::<14>() else {
        return invalid("bzip2_header_invalid");
    };
    let (block_limit, is_end) = read_bzip2_prefix(fixed[..10].try_into().unwrap())?;
    if is_end {
        return if fixed[10..14] == [0; 4] {
            Ok(())
        } else {
            invalid("bzip2_combined_crc_mismatch")
        };
    }
    // Use the same bit reader as the full walk, bounded to the existing prefix.
    let mut no_more = |_, _| Ok(&[][..]);
    let mut cursor = ByteCursor::new(&mut no_more, 14, prefix.len() as u64, &prefix[14..]);
    let mut bits = MsbBits::new(&mut cursor);
    let (orig_ptr, n_in_use, group_count, selector_count) = read_bzip2_block_header(&mut bits)?;
    let position = bits.cursor.position() as usize * 8 - usize::from(bits.count);
    if orig_ptr >= block_limit {
        return invalid("bzip2_orig_ptr_out_of_range");
    }
    // Selectors cost at least one bit each. Each table has a five-bit starting
    // length and at least one bit per symbol (including RUNB/RUNA and EOB).
    // A nonempty block also needs data, EOB, and the eventual stream trailer.
    let minimum_bits = position + selector_count + group_count * (5 + n_in_use + 2) + 2 + 80;
    if file_size < minimum_bits.div_ceil(8) as u64 {
        return invalid("unexpected_end_of_stream");
    }
    Ok(())
}

fn read_bzip2_block_header(
    bits: &mut MsbBits<'_, '_, impl AsRef<[u8]>>,
) -> ValidationResult<(usize, usize, usize, usize)> {
    let _randomized = bits.read(1)?;
    let orig_ptr = bits.read(24)? as usize;
    let in_use16 = bits.read(16)?;
    let mut n_in_use = 0usize;
    for group in 0..16 {
        if in_use16 & (1 << (15 - group)) != 0 {
            n_in_use += bits.read(16)?.count_ones() as usize;
        }
    }
    if n_in_use == 0 {
        return invalid("bzip2_empty_symbol_map");
    }
    let group_count = bits.read(3)? as usize;
    let selector_count = bits.read(15)? as usize;
    if !(2..=6).contains(&group_count) || selector_count == 0 {
        return invalid("bzip2_huffman_counts_invalid");
    }
    Ok((orig_ptr, n_in_use, group_count, selector_count))
}

// A helper can only propose a continuation. The caller still owns the
// reader, the physical-order walk, and the decision to accept its result.
fn parallel_ranges<T: Send, R>(
    lease: Lease,
    first: impl FnOnce() -> ValidationResult<R>,
    other: impl Fn(usize) -> Option<T> + Sync,
) -> ValidationResult<(R, Vec<Option<T>>)> {
    let cancel = crate::io::cancellation::Cancellation::current();
    let mut results: Vec<_> = (1..lease.window()).map(|_| None).collect();
    let main = rayon::in_place_scope(|scope| {
        for (i, slot) in results.iter_mut().enumerate() {
            let (cancel, other) = (&cancel, &other);
            scope.spawn(move |_| *slot = cancel.run(|| other(i + 1)));
        }
        first()
    });
    cancel.check_io()?;
    Ok((main?, results))
}

#[derive(Default)]
struct BzipTables {
    selectors: Vec<u8>,
    tables: [Huffman<true>; 6],
}

#[derive(Default)]
struct BzipRun {
    crc: u32,
    blocks: u64,
    at_end: bool,
}

fn bzip_marker(bits: &mut MsbBits<'_, '_>) -> ValidationResult<bool> {
    bzip2_marker_is_end((u64::from(bits.read(24)?) << 24) | u64::from(bits.read(24)?))
}

// Immediately after a validated 48-bit marker. Keep the byte and shift
// separate so that a large virtual or multivolume offset cannot overflow.
fn bzip_position(bits: &MsbBits<'_, '_>) -> BzipPosition {
    (bits.cursor.pos - u64::from(bits.count.div_ceil(8)), bits.count.wrapping_neg() & 7)
}

impl BzipTables {
    // Enter after a block marker. Leave after the next marker at or beyond
    // the partition boundary, or after this member's end marker.
    fn walk(
        &mut self, bits: &mut MsbBits<'_, '_>, block_limit: usize, until: u64,
    ) -> ValidationResult<BzipRun> {
        let Self { selectors, tables } = self;
        let mut lengths = [0u8; 258];
        let mut run = BzipRun::default();
        loop {
            run.blocks += 1;
            run.crc = run.crc.rotate_left(1) ^ bits.read(32)?;
            let (orig_ptr, n_in_use, group_count, selector_count) =
                read_bzip2_block_header(bits)?;
            let alpha_size = n_in_use + 2;
            // bzip2 1.0.8 and 7-Zip consume extra selector records emitted
            // by lbzip2. At most 18,002 can be used by a 900 KB block.
            let retained = selector_count.min(18_002);
            let mut mtf_groups = [0u8, 1, 2, 3, 4, 5];
            selectors.clear();
            selectors.reserve_exact(retained);
            for slot in 0..selector_count {
                let mut index = 0usize;
                while bits.read(1)? != 0 {
                    index += 1;
                    if index >= group_count {
                        return invalid("bzip2_selector_invalid");
                    }
                }
                if slot < retained {
                    let value = mtf_groups[index];
                    mtf_groups.copy_within(..index, 1);
                    mtf_groups[0] = value;
                    selectors.push(value);
                }
            }
            for table in &mut tables[..group_count] {
                let mut current = bits.read(5)? as i32;
                let lengths = &mut lengths[..alpha_size];
                for length in &mut *lengths {
                    while bits.read(1)? != 0 {
                        if bits.read(1)? == 0 {
                            current += 1;
                        } else {
                            current -= 1;
                        }
                        if !(1..=20).contains(&current) {
                            return invalid("bzip2_code_length_invalid");
                        }
                    }
                    *length = current as u8;
                }
                table.rebuild(lengths, 20)?;
            }

            let eob = (n_in_use + 1) as u16;
            let mut nblock = 0usize;
            let mut weight = 1usize;
            'symbols: {
                // One selector owns up to 50 symbols. A run may continue
                // across selectors, so keep its state outside the group.
                for &selector in selectors.iter() {
                    let table = &tables[usize::from(selector)];
                    // One refill covers even the longest first code and the
                    // next prefix. The long-code path fills any remaining bits.
                    let longest = table.ranges[..usize::from(table.range_count)]
                        .last().map_or(table.lookup_bits, |range| range.length);
                    for _ in 0..25 {
                        bits.fill_available(longest + table.lookup_bits)?;
                        for _ in 0..2 {
                            let symbol = table.decode_buffered(bits)?;
                            if symbol == eob {
                                break 'symbols;
                            }
                            // RUNA adds the current weight, RUNB its double.
                            // Other symbols add one and reset the weight. Prior
                            // symbols bounded nblock, so weight <= nblock + 1.
                            let next_weight = if symbol <= 1 { weight << 1 } else { 1 };
                            nblock += if symbol == 0 { weight } else { next_weight };
                            weight = next_weight;
                            if nblock > block_limit {
                                return invalid("bzip2_block_size_exceeded");
                            }
                        }
                    }
                }
                return invalid("bzip2_selector_underflow");
            }
            if nblock == 0 || orig_ptr >= nblock {
                return invalid("bzip2_orig_ptr_out_of_range");
            }
            run.at_end = bzip_marker(bits)?;
            if run.at_end || bzip_position(bits).0 - 6 >= until {
                return Ok(run);
            }
        }
    }
}

// Sample 13 bits at a fixed point in each four-byte stride. Every possible
// alignment of both bzip2 markers gives a distinct key. Always verify the
// full 48 bits; a matching marker alone never proves a block boundary.
static BZIP_MARKERS: [u8; 8192] = {
    let mut map = [0; 8192];
    let mut i = 0;
    while i < 64 {
        let marker = if i < 32 { BZIP2_BLOCK_MARKER } else { BZIP2_END_MARKER };
        let key = ((marker >> (i % 32 + 3)) & 8191) as usize;
        assert!(map[key] == 0);
        map[key] = i + 1;
        i += 1;
    }
    map
};

fn bzip_boundary(cursor: &mut ByteCursor<'_>, until: u64) -> Option<u8> {
    while cursor.pos < until {
        cursor.refill_window(BUFFER_SIZE).ok()?;
        let mut offset = 0;
        while let Some(chunk) = cursor.buffer[offset..].first_chunk::<11>() {
            let key = u16::from_be_bytes([chunk[4], chunk[5]]) >> 3;
            let entry = BZIP_MARKERS[key as usize];
            if entry != 0 {
                let shift = (entry - 1) & 31;
                let skip = usize::from(shift / 8);
                let word = u64::from_be_bytes(*chunk[skip..].first_chunk().unwrap());
                let marker = (word << (shift & 7)) >> 16;
                if marker == BZIP2_END_MARKER { return None; }
                if marker == BZIP2_BLOCK_MARKER {
                    cursor.pos += (offset + skip) as u64;
                    return (cursor.pos < until).then_some(shift & 7);
                }
            }
            offset += 4;
        }
        if offset == 0 { break; }
        // Revisit the short suffix so markers can straddle read windows.
        cursor.pos += offset as u64;
    }
    None
}

type BzipPosition = (u64, u8);
struct BzipPiece {
    start: BzipPosition,
    result: ValidationResult<BzipRun>,
    bits: u64,
    count: u8,
    window: StreamWindow,
}

fn bzip_piece(
    reader: &ManagedReader, origin: u64, start: u64, until: u64, limit: u64, block_limit: usize,
) -> Option<BzipPiece> {
    if start >= until { return None; }
    let mut read = |offset, count| reader.read_cached_at(offset, count);
    let mut cursor = ByteCursor::new(&mut read, start, limit, CachedBytes::default());
    // One speculative cut per worker. A nominal block is a search hint,
    // never a restriction on a valid block or on the serial parser.
    let shift = bzip_boundary(&mut cursor, until.min(start.saturating_add(block_limit as u64)))?;
    cursor.pos += 6;
    let start = (cursor.pos, shift);
    cursor.enter_partition(origin, until.saturating_add(block_limit as u64)).ok()?;
    let mut bits = MsbBits::new(&mut cursor);
    bits.read(shift).ok()?;
    let result = BzipTables::default().walk(&mut bits, block_limit, until);
    if bits.cursor.limit < limit && matches!(result, Err(ValidationError::Invalid(_))) { return None; }
    Some(BzipPiece {
        start, result, bits: bits.bits, count: bits.count, window: cursor.into_window(),
    })
}

impl BzipRun {
    fn append(&mut self, part: Self) {
        self.crc = self.crc.rotate_left(part.blocks as u32) ^ part.crc;
        self.blocks += part.blocks;
        self.at_end = part.at_end;
    }
}

impl Member<4> for BzipTables {
    fn accepts(head: &[u8; 4]) -> bool { bzip2_header_block_limit(head).is_ok() }

    fn read(
        &mut self, reader: &ManagedReader, cursor: &mut ByteCursor<'_>, next: &mut NextMember<'_>,
    ) -> ValidationResult<u64> {
        let start = cursor.pos;
        let block_limit = bzip2_header_block_limit(&cursor.read_array()?)?;
        let limit = cursor.limit;
        let mut bits = MsbBits::new(cursor);
        let mut total = BzipRun { at_end: bzip_marker(&mut bits)?, ..Default::default() };
        let mut hint = 0;
        while !total.at_end {
            let from = bzip_position(&bits).0 - 6;
            let proven = from - start;
            let window = BUFFER_SIZE as u64;
            if from >= hint && total.blocks > 1 && Lease::available() != 0 {
                hint = next(from + 1).unwrap_or(limit).min(limit);
            }
            let stop = if hint > from { hint } else { limit };
            let remaining = stop - from;
            // Avoid reading a whole unknown carrier suffix for a short stream.
            // Grow both the lane count and their span from confirmed blocks.
            let slots = (remaining / window).min(total.blocks);
            let Some(lease) = Lease::for_stream(slots.saturating_sub(1) as usize)
            else {
                let until = from.saturating_add(proven.max(window));
                total.append(self.walk(&mut bits, block_limit, until)?);
                continue;
            };

            let stride = remaining.div_ceil(lease.window() as u64).min(proven);
            let origin = bits.cursor.buffer_start;
            let (run, pieces) = parallel_ranges(
                lease,
                || self.walk(&mut bits, block_limit, from + stride),
                |i| {
                    let lo = from.saturating_add(stride.saturating_mul(i as u64));
                    bzip_piece(reader, origin, lo, stop.min(lo.saturating_add(stride)), limit, block_limit)
                },
            )?;
            total.append(run);
            for piece in pieces.into_iter().flatten() {
                // Walk a missed or spurious cut only up to the next proposal.
                if !total.at_end && piece.start > bzip_position(&bits) {
                    total.append(self.walk(&mut bits, block_limit, piece.start.0 - 6)?);
                }
                if total.at_end || piece.start != bzip_position(&bits) { continue; }
                total.append(piece.result?);
                bits.cursor.resume(piece.window);
                bits.bits = piece.bits;
                bits.count = piece.count;
            }
        }
        if bits.read(32)? != total.crc { return invalid("bzip2_combined_crc_mismatch"); }
        bits.align_zero()?;
        Ok(0)
    }
}

pub(crate) fn validate_bzip2_structure(
    reader: &ManagedReader,
    prefix: std::ops::Range<u64>,
    limit: u64,
    visit: impl FnMut(u64) -> ValidationResult<()>,
) -> ValidationResult<u64> {
    walk_members::<4, BzipTables>(reader, prefix, limit, None, visit, None).map(|(end, _)| end)
}


pub(crate) fn read_vli_slice(data: &[u8], cursor: &mut usize) -> ValidationResult<u64> {
    read_vli(|| {
        let byte = *data
            .get(*cursor)
            .ok_or(ValidationError::Invalid("xz_vli_truncated"))?;
        *cursor += 1;
        Ok(byte)
    })
}

fn read_vli_index(cursor: &mut ByteCursor<'_>, hasher: &mut Hasher) -> ValidationResult<u64> {
    read_vli(|| {
        let byte = cursor.read_byte()?;
        hasher.update(&[byte]);
        Ok(byte)
    })
}

fn read_vli(mut byte: impl FnMut() -> ValidationResult<u8>) -> ValidationResult<u64> {
    let mut value = 0u64;
    for index in 0..9 {
        let byte = byte()?;
        value |= u64::from(byte & 0x7f) << (index * 7);
        if byte & 0x80 == 0 {
            if index > 0 && byte == 0 {
                return invalid("xz_vli_noncanonical");
            }
            return Ok(value);
        }
    }
    invalid("xz_vli_overflow")
}

fn xz_check_size(check_id: u8) -> ValidationResult<u64> {
    match check_id {
        0 => Ok(0),
        1 => Ok(4),
        4 => Ok(8),
        10 => Ok(32),
        _ => invalid("xz_check_type_unsupported"),
    }
}

#[derive(Clone, Copy)]
pub(crate) struct XzFooter {
    end: u64,
    flags: [u8; 2],
    index_size: u64,
}

fn read_xz_footer(reader: &ManagedReader, end: u64) -> ValidationResult<XzFooter> {
    let start = end
        .checked_sub(12)
        .ok_or(ValidationError::Invalid("xz_footer_missing"))?;
    let footer = reader.read_cached_at(start, 12)?;
    parse_xz_footer(&footer, end)
}

pub(crate) fn parse_xz_footer(footer: &[u8], end: u64) -> ValidationResult<XzFooter> {
    let footer = xz_footer_fields(footer, end)?;
    xz_check_size(footer.flags[1] & 0x0f)?;
    Ok(footer)
}

pub(crate) fn check_xz_footer(footer: &[u8], end: u64) -> ValidationResult<XzFooter> {
    let footer = xz_footer_fields(footer, end)?;
    // The final stream may follow other streams. Its Index must still fit
    // between its minimum possible header position and this footer.
    if footer.index_size < 8 || footer.index_size + 24 > end {
        return invalid("xz_backward_size_out_of_range");
    }
    Ok(footer)
}

pub(crate) fn xz_has_terminal_footer<B: AsRef<[u8]>>(
    size: u64,
    read: impl FnMut(u64, usize) -> io::Result<B>,
) -> io::Result<bool> {
    Ok(xz_terminal_footer(size, read)?.is_some())
}

fn xz_terminal_footer<B: AsRef<[u8]>>(
    size: u64,
    mut read: impl FnMut(u64, usize) -> io::Result<B>,
) -> io::Result<Option<XzFooter>> {
    if size < 32 || size % 4 != 0 {
        return Ok(None);
    }
    let mut end = size;
    let mut window = 12;
    while end >= 32 {
        let count = end.min(window) as usize;
        let start = end - count as u64;
        let tail = read(start, count)?;
        let tail = tail.as_ref();
        if tail.len() != count {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let Some(last) = tail.iter().rposition(|&byte| byte != 0) else {
            // Padding has no length field. Only this exceptional path needs
            // larger windows, so the ordinary case reads just the footer.
            end = start;
            window = (window * 4).clamp(INITIAL_PROBE_BYTES as u64, BUFFER_SIZE as u64);
            continue;
        };
        end = start + last as u64 + 1;
        if end < 32 || end % 4 != 0 {
            return Ok(None);
        }
        let before_padding = &tail[..=last];
        if let Some(start) = before_padding.len().checked_sub(12) {
            return Ok(check_xz_footer(&before_padding[start..], end).ok());
        }
        let footer = read(end - 12, 12)?;
        if footer.as_ref().len() != 12 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        return Ok(check_xz_footer(footer.as_ref(), end).ok());
    }
    Ok(None)
}

// Validate concatenation backwards using only each stream's footer, Index and header.
pub(crate) fn xz_streams_fill(reader: &ManagedReader, offset: u64, mut end: u64) -> io::Result<bool> {
    while end > offset {
        let Some(mut footer) = xz_terminal_footer(end - offset,
            |at, size| reader.read_cached_at(offset + at, size))? else { break };
        footer.end += offset;
        if xz_check_size(footer.flags[1] & 0x0f).is_err() { break; }
        match read_xz_index_boundary(reader, footer, offset) {
            Ok(start) if start == offset => return Ok(true),
            Ok(start) if start < end => end = start,
            Err(ValidationError::Io(e)) => return Err(e),
            _ => break,
        }
    }
    Ok(false)
}

fn xz_footer_fields(footer: &[u8], end: u64) -> ValidationResult<XzFooter> {
    if footer.len() != 12 || &footer[10..12] != b"YZ" {
        return invalid("xz_footer_magic_invalid");
    }
    let flags = [footer[8], footer[9]];
    if flags[0] != 0 || flags[1] & 0xf0 != 0 {
        return invalid("xz_stream_flags_invalid");
    }
    if u32::from_le_bytes(footer[0..4].try_into().unwrap()) != crc32(&footer[4..10]) {
        return invalid("xz_footer_crc_bad");
    }
    Ok(XzFooter {
        end,
        flags,
        index_size: (u64::from(u32::from_le_bytes(footer[4..8].try_into().unwrap())) + 1) * 4,
    })
}

pub(crate) fn resolve_xz_stream_start(
    reader: &ManagedReader,
    minimum_offset: u64,
    end: u64,
) -> ValidationResult<u64> {
    if end < minimum_offset.saturating_add(24) {
        return invalid("xz_header_or_footer_missing");
    }
    read_xz_index_boundary(reader, read_xz_footer(reader, end)?, minimum_offset)
}

fn read_xz_index_boundary(
    reader: &ManagedReader,
    footer: XzFooter,
    minimum_offset: u64,
) -> ValidationResult<u64> {
    let footer_start = footer.end - 12;
    let index_start = footer_start
        .checked_sub(footer.index_size)
        .ok_or(ValidationError::Invalid("xz_backward_size_out_of_range"))?;
    if footer.index_size < 8 || index_start < minimum_offset {
        return invalid("xz_backward_size_out_of_range");
    }
    let index_crc_pos = footer_start - 4;
    let mut read = |offset, count| reader.read_cached_at(offset, count);
    let mut index_cursor = ByteCursor::new(
        &mut read,
        index_start,
        index_crc_pos,
        CachedBytes::default(),
    );
    let mut index_hasher = Hasher::new();
    let indicator = index_cursor.read_byte()?;
    index_hasher.update(&[indicator]);
    if indicator != 0 {
        return invalid("xz_index_indicator_invalid");
    }
    let record_count = read_vli_index(&mut index_cursor, &mut index_hasher)?;
    // Each record needs at least two VLI bytes. This is a physical bound,
    // checked before walking an untrusted count, rather than a record quota.
    if record_count > (index_crc_pos - index_cursor.position()) / 2 {
        return invalid("xz_index_size_mismatch");
    }
    let mut padded_blocks_size = 0u64;
    for _ in 0..record_count {
        let unpadded = read_vli_index(&mut index_cursor, &mut index_hasher)?;
        let _uncompressed = read_vli_index(&mut index_cursor, &mut index_hasher)?;
        if unpadded == 0 {
            return invalid("xz_index_record_invalid");
        }
        let padded = unpadded
            .checked_add((4 - unpadded % 4) % 4)
            .ok_or(ValidationError::Invalid("xz_block_size_overflow"))?;
        padded_blocks_size = padded_blocks_size
            .checked_add(padded)
            .ok_or(ValidationError::Invalid("xz_block_size_overflow"))?;
    }
    if index_crc_pos - index_cursor.position() > 3 {
        return invalid("xz_index_padding_invalid");
    }
    while index_cursor.position() < index_crc_pos {
        let byte = index_cursor.read_byte()?;
        index_hasher.update(&[byte]);
        if byte != 0 {
            return invalid("xz_index_padding_invalid");
        }
    }
    if index_cursor.position() != index_crc_pos {
        return invalid("xz_index_size_mismatch");
    }
    let stored_index_crc = reader.read_cached_at(index_crc_pos, 4)?;
    if stored_index_crc.len() != 4 {
        return invalid("unexpected_end_of_stream");
    }
    if u32::from_le_bytes(stored_index_crc.as_slice().try_into().unwrap())
        != index_hasher.finalize()
    {
        return invalid("xz_index_crc_bad");
    }
    let stream_span = padded_blocks_size
        .checked_add(12)
        .ok_or(ValidationError::Invalid("xz_stream_start_out_of_range"))?;
    let stream_start = index_start
        .checked_sub(stream_span)
        .ok_or(ValidationError::Invalid("xz_stream_start_out_of_range"))?;
    if stream_start < minimum_offset {
        return invalid("xz_stream_start_out_of_range");
    }
    let header = reader.read_cached_at(stream_start, 12)?;
    validate_xz_header(&header)?;
    if header[6..8] != footer.flags {
        return invalid("xz_stream_flags_mismatch");
    }
    Ok(stream_start)
}

pub(crate) fn validate_xz_header(header: &[u8]) -> ValidationResult<()> {
    if header.len() != 12 || !header.starts_with(XZ_MAGIC) {
        return invalid("xz_header_magic_invalid");
    }
    if header[6] != 0 || header[7] & 0xf0 != 0 {
        return invalid("xz_stream_flags_invalid");
    }
    if u32::from_le_bytes(header[8..12].try_into().unwrap()) != crc32(&header[6..8]) {
        return invalid("xz_header_crc_bad");
    }
    Ok(())
}

fn parse_xz_block_header(block_header: &[u8]) -> ValidationResult<(Option<u64>, Option<u64>)> {
    let stored_crc = u32::from_le_bytes(block_header[block_header.len() - 4..].try_into().unwrap());
    if stored_crc != crc32(&block_header[..block_header.len() - 4]) {
        return invalid("xz_block_header_crc_bad");
    }
    let block_flags = block_header[1];
    if block_flags & 0x3c != 0 {
        return invalid("xz_block_flags_invalid");
    }
    let mut field_cursor = 2usize;
    let declared_compressed = if block_flags & 0x40 != 0 {
        Some(read_vli_slice(
            &block_header[..block_header.len() - 4],
            &mut field_cursor,
        )?)
    } else {
        None
    };
    let declared_uncompressed = if block_flags & 0x80 != 0 {
        Some(read_vli_slice(
            &block_header[..block_header.len() - 4],
            &mut field_cursor,
        )?)
    } else {
        None
    };
    for _ in 0..usize::from(block_flags & 0x03) + 1 {
        let _filter_id =
            read_vli_slice(&block_header[..block_header.len() - 4], &mut field_cursor)?;
        let property_size =
            read_vli_slice(&block_header[..block_header.len() - 4], &mut field_cursor)?;
        if property_size > (block_header.len() - 4 - field_cursor) as u64 {
            return invalid("xz_filter_properties_truncated");
        }
        field_cursor += property_size as usize;
    }
    if block_header[field_cursor..block_header.len() - 4]
        .iter()
        .any(|byte| *byte != 0)
    {
        return invalid("xz_block_header_padding_invalid");
    }
    Ok((declared_compressed, declared_uncompressed))
}

fn validate_xz_empty_index(empty: &[u8], flags: &[u8]) -> ValidationResult<()> {
    let footer = xz_footer_fields(&empty[8..], 32)?;
    if empty[..4] != [0; 4]
        || empty[4..8] != crc32(&empty[..4]).to_le_bytes()
        || footer.index_size != 8
        || flags != footer.flags
    {
        return invalid("xz_empty_stream_invalid");
    }
    Ok(())
}

// Returns the exact prefix length still needed, or None once the first
// block header (or the entire empty stream) has been checked.
pub(crate) fn check_xz_prefix(
    prefix: &[u8], packed: Option<u64>, unpacked: Option<u64>,
) -> ValidationResult<Option<usize>> {
    let Some(magic) = prefix.get(..XZ_MAGIC.len()) else { return Ok(Some(XZ_MAGIC.len())); };
    if magic != XZ_MAGIC {
        return invalid("xz_header_magic_invalid");
    }
    if packed.is_some_and(|size| size < 32) {
        return invalid("xz_stream_out_of_range");
    }
    let Some(header) = prefix.get(..XZ_STREAM_HEADER_SIZE) else {
        return Ok(Some(XZ_STREAM_HEADER_SIZE));
    };
    validate_xz_header(header)?;
    let Some(&size) = prefix.get(XZ_STREAM_HEADER_SIZE) else {
        return Ok(Some(XZ_STREAM_HEADER_SIZE + 1));
    };
    if size == 0 {
        let Some(empty) = prefix.get(XZ_STREAM_HEADER_SIZE..32) else { return Ok(Some(32)); };
        validate_xz_empty_index(empty, &header[6..8])?;
        // An empty stream can be followed by another XZ stream.
        return Ok(None);
    }

    let block_end = XZ_STREAM_HEADER_SIZE + (usize::from(size) + 1) * 4;
    // Check length is defined even for IDs without a supported checksum.
    let check = header[7];
    let check_size = if check == 0 { 0 } else { 4u64 << ((check - 1) / 3) };
    let block_overhead = (block_end - XZ_STREAM_HEADER_SIZE) as u64 + check_size;
    // The Stream Header, minimum Index and Stream Footer also occupy space.
    let overhead = block_end as u64 + check_size + 20;
    if packed.is_some_and(|limit| overhead + 4 > limit) {
        return invalid("xz_block_out_of_range");
    }
    let Some(block) = prefix.get(XZ_STREAM_HEADER_SIZE..block_end) else {
        return Ok(Some(block_end));
    };
    let (compressed, uncompressed) = parse_xz_block_header(block)?;
    if compressed.is_some_and(|size| {
        size == 0 || size > i64::MAX as u64 - block_overhead
            || packed.is_some_and(|limit| size.next_multiple_of(4) > limit - overhead)
    }) || uncompressed.zip(unpacked).is_some_and(|(size, limit)| size > limit) {
        return invalid("xz_block_out_of_range");
    }
    Ok(None)
}

pub(crate) fn validate_xz_identity(
    header: &[u8],
    file_size: u64,
    read_header: impl FnOnce(usize) -> io::Result<Vec<u8>>,
) -> ValidationResult<usize> {
    let Some(stream_header) = header.get(..12) else {
        return invalid("xz_header_or_footer_missing");
    };
    validate_xz_header(stream_header)?;
    let check_size = xz_check_size(stream_header[7] & 0x0f)?;
    let Some(&size_byte) = header.get(12) else {
        return invalid("xz_block_header_missing");
    };
    if size_byte == 0 {
        // An empty stream has an eight-byte Index and a matching footer.
        let Some(empty) = header.get(12..32) else {
            return invalid("xz_empty_stream_truncated");
        };
        validate_xz_empty_index(empty, &stream_header[6..8])?;
        return Ok(0);
    }
    let block_size = (usize::from(size_byte) + 1) * 4;
    // At least eight Index bytes and the twelve-byte footer follow the block.
    let overhead = 12 + block_size as u64 + check_size + 20;
    if file_size <= overhead {
        return invalid("xz_block_out_of_range");
    }
    let mut bytes_read = 0;
    let extended;
    let block = if let Some(block) = header.get(12..12 + block_size) {
        block
    } else {
        extended = read_header(block_size)?;
        if extended.len() != block_size {
            return invalid("xz_block_header_truncated");
        }
        bytes_read = block_size;
        &extended
    };
    let (compressed, _) = parse_xz_block_header(block)?;
    if compressed.is_some_and(|size| size == 0 || size > file_size - overhead) {
        return invalid("xz_block_out_of_range");
    }
    Ok(bytes_read)
}

pub(crate) fn validate_zstd_structure(
    reader: &ManagedReader,
    prefix: std::ops::Range<u64>,
    limit: u64,
    visit: impl FnMut(u64) -> ValidationResult<()>,
) -> ValidationResult<u64> {
    let mut read = |offset, count| reader.read_cached_at(offset, count);
    let mut bytes = ByteCursor::new(&mut read, prefix.end, limit, CachedBytes::default());
    walk_zstd_frames(&mut bytes, visit, !prefix.is_empty(), &mut false)
}

pub(crate) fn zstd_head_extent(
    head: &[u8],
    size: u64,
    mut read: impl FnMut(u64, usize) -> io::Result<Vec<u8>>,
) -> Option<StreamReadiness> {
    let mut buffered_end = head.len() as u64;
    let mut sparse = |offset, count: usize| {
        // Dense headers can grow their read window. After a seek past a
        // block payload, start with a small window near the next header.
        let count = if offset == buffered_end { count } else { count.min(INITIAL_PROBE_BYTES) };
        let bytes = read(offset, count)?;
        if bytes.len() != count {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        buffered_end = offset + count as u64;
        Ok(Cow::Owned(bytes))
    };
    let mut bytes = ByteCursor::new(&mut sparse, 0, size, Cow::Borrowed(head));
    let mut saw_block = false;
    let extent = walk_zstd_frames(&mut bytes, |_| Ok(()), false, &mut saw_block);
    saw_block.then(|| match extent {
        Ok(end) if end < size && size - end < 4 => StreamReadiness::Truncated,
        Err(ValidationError::Invalid("unexpected_end_of_stream")) => StreamReadiness::Truncated,
        _ => StreamReadiness::Candidate,
    })
}

fn walk_zstd_frames(
    bytes: &mut ByteCursor<'_, impl AsRef<[u8]>>,
    mut visit: impl FnMut(u64) -> ValidationResult<()>,
    mut has_frame: bool,
    saw_block: &mut bool,
) -> ValidationResult<u64> {
    let mut end = bytes.position();
    while bytes.limit.saturating_sub(end) >= 4 {
        let magic = u32::from_le_bytes(bytes.read_array()?);
        if (0x184d2a50..=0x184d2a5f).contains(&magic) {
            visit(end)?;
            let size = u32::from_le_bytes(bytes.read_array()?);
            bytes.skip(u64::from(size))?;
        } else if magic == ZSTD_MAGIC {
            visit(end)?;
            let descriptor = bytes.read_byte()?;
            if descriptor & 0x18 != 0 {
                return invalid("zstd_reserved_or_unused_bit_set");
            }
            let size = frame_header_size(descriptor);
            let mut header = [0; MAX_FRAME_HEADER_SIZE];
            header[0] = descriptor;
            let mut copied = 1;
            bytes.read_chunks(size - 1, |part| {
                header[copied..copied + part.len()].copy_from_slice(part);
                copied += part.len();
            })?;
            let frame = FrameHeader::parse(&header[..size])
                .ok_or(ValidationError::Invalid("zstd_frame_header_invalid"))?;
            loop {
                let block = frame.block(bytes.read_array()?)
                    .ok_or(ValidationError::Invalid("zstd_block_header_invalid"))?;
                bytes.skip(block.encoded_size)?;
                *saw_block = true;
                if block.last {
                    break;
                }
            }
            if frame.has_checksum {
                bytes.skip(4)?;
            }
            has_frame = true;
        } else {
            break;
        }
        end = bytes.position();
    }
    if !has_frame {
        return invalid("zstd_frame_missing");
    }
    Ok(end)
}

#[cfg(test)]
#[path = "../../tests/unit/scan/compression_stream/tests.rs"]
mod tests;
