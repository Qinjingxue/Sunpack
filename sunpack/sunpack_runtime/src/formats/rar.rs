/// Data following one RAR4 header. LONG_BLOCK stores its low word at offset
/// seven; large file headers extend it with HIGH_PACK_SIZE at offset 32.
/// Callers supply the complete declared header, including decrypted headers.
pub(crate) fn rar4_data_size(header: &[u8]) -> Option<u64> {
    let flags = u16::from_le_bytes(header.get(3..5)?.try_into().ok()?);
    // PACK_SIZE is a fixed file/service field even when a writer omits
    // LONG_BLOCK. The flag controls ADD_SIZE on other block types.
    let file = matches!(header[2], 0x74 | 0x7a);
    if !file && flags & 0x8000 == 0 {
        return Some(0);
    }
    let low = u32::from_le_bytes(header.get(7..11)?.try_into().ok()?) as u64;
    let high = if file && flags & 0x0100 != 0 {
        // Both high size words belong to the fixed large-file header.
        let large = header.get(32..40)?;
        u64::from(u32::from_le_bytes(large[..4].try_into().ok()?)) << 32
    } else {
        0
    };
    Some(high | low)
}

pub(crate) const RAR4_MAIN_HEADER_PASSWORD: u16 = 0x0080;

pub(crate) fn rar4_main_header_size(data: &[u8]) -> Option<usize> {
    let size = usize::from(u16::from_le_bytes(data.get(5..7)?.try_into().ok()?));
    (data[2] == 0x73 && size >= 13).then_some(size)
}

pub(crate) fn rar4_main_header(data: &[u8]) -> Option<(u16, usize)> {
    let size = rar4_main_header_size(data)?;
    if !rar4_header_crc_matches(data.get(..size)?) {
        return None;
    }
    Some((u16::from_le_bytes([data[3], data[4]]), size))
}

/// The declared header includes any old-style comment, but its parent CRC
/// may stop at the fixed main fields or at the end of the file metadata.
pub(crate) fn rar4_header_crc_matches(header: &[u8]) -> bool {
    let stored = u16::from_le_bytes([header[0], header[1]]);
    let matches_crc = |end| header.get(2..end).is_some_and(|data| crc32fast::hash(data) as u16 == stored);
    if matches_crc(header.len()) { return true; }
    let end = match header[2] {
        0x73 => Some(13),
        0x74 => rar4_file_header_crc_end(header),
        _ => None,
    };
    end.is_some_and(|end| end != header.len() && matches_crc(end))
}

fn rar4_file_header_crc_end(header: &[u8]) -> Option<usize> {
    let flags = u16::from_le_bytes(header[3..5].try_into().unwrap());
    let name_size = usize::from(u16::from_le_bytes(header.get(26..28)?.try_into().unwrap()));
    let mut end = 32 + name_size + usize::from(flags & 0x100 != 0) * 8 + usize::from(flags & 0x400 != 0) * 8;
    if flags & 0x1000 != 0 {
        if let Some(times) = header.get(end..end + 2) {
            end += 2;
            let masks = [times[1] >> 4, times[1] & 15, times[0] >> 4];
            for (index, mask) in masks.into_iter().enumerate() {
                if mask & 8 != 0 {
                    end += usize::from(mask & 3) + usize::from(index != 0) * 4;
                }
            }
        }
    }
    Some(end)
}

/// Old UO subblocks include the user and group strings beyond HEAD_SIZE
/// in the CRC. Only read this data for the exact legacy layout.
pub(crate) fn rar4_block_crc_matches<B: AsRef<[u8]>, E>(
    header: &[u8], read_owner: impl FnOnce(usize) -> Result<B, E>,
) -> Result<bool, E> {
    if header[2] != 0x77 || header.len() != 18 || header[4] & 0x80 == 0 || header[11..13] != [1, 1] {
        return Ok(rar4_header_crc_matches(header));
    }
    let word = |at: usize| u16::from_le_bytes([header[at], header[at + 1]]);
    let size = usize::from(word(14)) + usize::from(word(16));
    if rar4_data_size(header) != Some(size as u64) { return Ok(false); }
    let names = read_owner(size)?;
    let mut digest = crc32fast::Hasher::new();
    digest.update(&header[2..]);
    digest.update(names.as_ref());
    Ok(names.as_ref().len() == size && digest.finalize() as u16 == word(0))
}

/// RAR's unsigned, at most 64-bit variable integer. Shared by relation and
/// password readers so malformed fields cannot acquire different identities.
pub(crate) fn read_vint(data: &[u8], offset: usize) -> Option<(u64, usize)> {
    let mut value = 0u64;
    for (index, &byte) in data.get(offset..)?.iter().take(10).enumerate() {
        if index == 9 && byte & 0xfe != 0 {
            return None;
        }
        value |= u64::from(byte & 0x7f) << (index * 7);
        if byte & 0x80 == 0 {
            return Some((value, offset + index + 1));
        }
    }
    None
}

/// Header size counts from the type onward. Only its own vint is limited
/// to three bytes, so a full header can be seven bytes longer than 0x1fffff.
pub(crate) fn rar5_header_span(data: &[u8]) -> Option<std::ops::Range<usize>> {
    let (size, start) = read_vint(&data[..data.len().min(7)], 4)?;
    (size >= 2).then_some(start..start + size as usize)
}

/// A parsed main header identifies either a standalone archive or a one-based
/// volume, regardless of how the first volume was encoded.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Rar5Volume {
    pub(crate) number: Option<u32>,
}

pub(crate) enum Rar5ArchiveHeader<'a> {
    Main { volume: Rar5Volume, service_offset: Option<u64> },
    Encryption(&'a [u8]),
}

/// The first record is either the main header or the encryption descriptor.
/// Validate its length and CRC once, before dispatching on the type.
pub(crate) fn rar5_archive_header(data: &[u8]) -> Option<(usize, Rar5ArchiveHeader<'_>)> {
    let span = rar5_header_span(data)?;
    let header = data.get(..span.end)?;
    let stored = u32::from_le_bytes(header.get(..4)?.try_into().ok()?);
    if crc32fast::hash(&header[4..]) != stored {
        return None;
    }
    let fields = rar5_common_fields(header, span.start)?;
    let extra = header.len().checked_sub(usize::try_from(fields.extra_size).ok()?)?;
    let record = match fields.kind {
        1 => Rar5ArchiveHeader::Main {
            volume: fields.main_volume(header)?,
            service_offset: locator_service_offset(&header[extra..]),
        },
        4 => Rar5ArchiveHeader::Encryption(header.get(fields.body..extra)?),
        _ => return None,
    };
    Some((span.end, record))
}

/// Largest nonzero locator offset relative to the main header. An unknown or
/// malformed optional record does not establish a required extent.
fn locator_service_offset(mut extras: &[u8]) -> Option<u64> {
    while !extras.is_empty() {
        let (size, start) = read_vint(extras, 0)?;
        let end = start.checked_add(usize::try_from(size).ok()?)?;
        let record = extras.get(start..end)?;
        let (kind, cursor) = read_vint(record, 0)?;
        if kind == 1 {
            let (flags, mut cursor) = read_vint(record, cursor)?;
            let mut furthest = 0;
            for flag in [1, 2] {
                if flags & flag != 0 {
                    let (offset, next) = read_vint(record, cursor)?;
                    furthest = furthest.max(offset);
                    cursor = next;
                }
            }
            return (furthest != 0).then_some(furthest);
        }
        extras = &extras[end..];
    }
    None
}

pub(crate) struct Rar5CommonFields {
    pub(crate) kind: u64,
    pub(crate) flags: u64,
    pub(crate) extra_size: u64,
    pub(crate) data_size: u64,
    pub(crate) body: usize,
}

impl Rar5CommonFields {
    /// Reads main-header fields from a complete, CRC-checked header.
    pub(crate) fn main_volume(&self, header: &[u8]) -> Option<Rar5Volume> {
        if self.kind != 1 {
            return None;
        }
        let extra = usize::try_from(self.extra_size).ok()?;
        let fields = header.get(..header.len().checked_sub(extra)?)?;
        let (archive_flags, cursor) = read_vint(fields, self.body)?;
        let number = match archive_flags & 3 {
            0 => None,
            1 => Some(1),
            // Explicit zero and an omitted first-volume number are equivalent.
            3 => Some(u32::try_from(read_vint(fields, cursor)?.0).ok()?.checked_add(1)?),
            _ => return None, // Number without the volume flag.
        };
        Some(Rar5Volume { number })
    }
}

pub(crate) fn rar5_common_fields(header: &[u8], start: usize) -> Option<Rar5CommonFields> {
    let (kind, cursor) = read_vint(header, start)?;
    let (flags, mut body) = read_vint(header, cursor)?;
    let extra_size = if flags & 1 != 0 {
        let (size, next) = read_vint(header, body)?;
        body = next;
        size
    } else {
        0
    };
    let data_size = if flags & 2 != 0 {
        let (size, next) = read_vint(header, body)?;
        body = next;
        size
    } else {
        0
    };
    Some(Rar5CommonFields { kind, flags, extra_size, data_size, body })
}

/// ENDARC optional data CRC precedes the zero-based current volume number.
/// The caller has already validated the complete (possibly decrypted) CRC.
pub(crate) fn rar4_end_volume(header: &[u8]) -> Option<u32> {
    if *header.get(2)? != 0x7b {
        return None;
    }
    let flags = u16::from_le_bytes(header.get(3..5)?.try_into().ok()?);
    if flags & 8 == 0 {
        return None;
    }
    let start = 7 + if flags & 2 != 0 { 4 } else { 0 };
    Some(
        u32::from(u16::from_le_bytes(
            header.get(start..start + 2)?.try_into().ok()?,
        )) + 1,
    )
}
