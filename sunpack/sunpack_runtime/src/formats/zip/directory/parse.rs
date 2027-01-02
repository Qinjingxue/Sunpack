#[derive(Clone, Copy)]
pub(crate) struct EocdInfo {
    pub(crate) offset: usize,
    pub(crate) end: usize,
}

impl EocdInfo {
    pub(crate) fn directory(self, tail: &[u8], tail_start: u64) -> RelationDirectory {
        let record = tail[self.offset..].first_chunk::<22>().unwrap();
        RelationDirectory::from_eocd(record, tail_start + self.offset as u64)
    }
}

/// The common EOCD search already owns some or all of the ZIP64 tail.
pub(crate) fn read_from_tail(
    tail: &[u8],
    tail_start: u64,
    at: u64,
    size: usize,
    read: impl FnOnce() -> std::io::Result<Vec<u8>>,
) -> std::io::Result<std::borrow::Cow<'_, [u8]>> {
    use std::borrow::Cow;
    match at.checked_sub(tail_start)
        .and_then(|start| tail.get(start as usize..))
        .and_then(|data| data.get(..size))
    {
        Some(bytes) => Ok(Cow::Borrowed(bytes)),
        None => read().map(Cow::Owned),
    }
}

pub(crate) fn find_eocd_record(data: &[u8], allow_trailing_junk: bool) -> Option<EocdInfo> {
    eocd_records(data).find(|record| allow_trailing_junk || record.end == data.len())
}

pub(crate) fn find_eocd_prefer_exact(data: &[u8]) -> Option<EocdInfo> {
    let mut records = eocd_records(data);
    let latest = records.next()?;
    if latest.end == data.len() {
        return Some(latest);
    }
    records.find(|record| record.end == data.len()).or(Some(latest))
}

pub(crate) fn eocd_records(data: &[u8]) -> impl Iterator<Item = EocdInfo> + '_ {
    memchr::memmem::rfind_iter(data, EOCD_SIG).filter_map(move |pos| {
        let fixed_end = pos + 22;
        if fixed_end > data.len() {
            return None;
        }
        let end = fixed_end + usize::from(u16_le(data, pos + 20));
        (end <= data.len()).then_some(EocdInfo { offset: pos, end })
    })
}

pub(crate) struct CentralDirectoryRecord<'a> {
    pub(crate) flags: u16,
    pub(crate) method: u16,
    pub(crate) crc32: u32,
    pub(crate) name: &'a [u8],
    pub(crate) extra: &'a [u8],
}

pub(crate) fn central_directory_record_len(header: &[u8]) -> Option<usize> {
    if header.len() < 46 || !header.starts_with(CD_SIG) {
        return None;
    }
    Some(
        46 + u16_le(header, 28) as usize
            + u16_le(header, 30) as usize
            + u16_le(header, 32) as usize,
    )
}

pub(crate) fn parse_central_directory_record(data: &[u8]) -> Option<CentralDirectoryRecord<'_>> {
    let length = central_directory_record_len(data)?;
    let entry = data.get(..length)?;
    let name_end = 46 + usize::from(u16_le(entry, 28));
    let extra_end = name_end + usize::from(u16_le(entry, 30));
    Some(CentralDirectoryRecord {
        flags: u16_le(entry, 8),
        method: u16_le(entry, 10),
        crc32: u32_le(entry, 16),
        name: &entry[46..name_end],
        extra: &entry[name_end..extra_end],
    })
}

/// Walk the declared directory in bounded windows. Accept a preloaded EOCD
/// tail, and grow a window only when a single record is larger than it.
fn visit_central_directory(
    range: std::ops::Range<u64>,
    count: u64,
    (mut start, mut window): (u64, Vec<u8>),
    mut read: impl FnMut(u64, usize, &mut Vec<u8>) -> std::io::Result<()>,
    mut visit: impl FnMut(u64, &[u8], &CentralDirectoryRecord<'_>) -> std::io::Result<bool>,
) -> std::io::Result<bool> {
    const WINDOW: usize = 64 * 1024;
    let mut cursor = range.start;
    let end = range.end;
    if cursor > end || count > (end - cursor) / 46 {
        return Ok(false);
    }
    window.truncate(end.saturating_sub(start) as usize);
    for _ in 0..count {
        crate::io::cancellation::Cancellation::check_current_io()?;
        let remaining = end - cursor;
        if remaining < 46 {
            return Ok(false);
        }
        if cursor < start || cursor - start + 46 > window.len() as u64 {
            start = cursor;
            read(cursor, (remaining as usize).min(WINDOW), &mut window)?;
        }
        let offset = (cursor - start) as usize;
        let Some(length) = central_directory_record_len(&window[offset..]) else {
            return Ok(false);
        };
        if length as u64 > remaining {
            return Ok(false);
        }
        if offset + length > window.len() {
            start = cursor;
            read(cursor, (remaining as usize).min(WINDOW.max(length)), &mut window)?;
        }
        let offset = (cursor - start) as usize;
        let Some(entry) = window.get(offset..offset + length) else { return Ok(false); };
        let Some(record) = parse_central_directory_record(entry) else { return Ok(false); };
        if !visit(cursor, entry, &record)? {
            return Ok(false);
        }
        cursor += length as u64;
    }
    if let Some(signature) = cursor.checked_sub(start)
        .and_then(|offset| window.get(offset as usize..))
        .and_then(|tail| tail.first_chunk::<6>())
    {
        return central_directory_complete(cursor, end, |_, _| Ok(signature));
    }
    central_directory_complete(cursor, end, |at, len| {
        read(at, len, &mut window).map(|()| std::mem::take(&mut window))
    })
}

fn extra_fields(mut extra: &[u8], id: u16) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        while let Some((header, rest)) = extra.split_at_checked(4) {
            let (field, remaining) = rest.split_at_checked(u16_le(header, 2) as usize)?;
            extra = remaining;
            if u16_le(header, 0) == id {
                return Some(field);
            }
        }
        None
    })
}
