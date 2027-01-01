// Shared, allocation-free ZIP64 field parsing. Callers supply already-read
// bytes so all analysis views retain their existing read budgets and layouts.
use super::{extra_fields, u16_le, u32_le, u64_le};

const OFFSET_LIMIT: u64 = 1 << 63;

#[derive(Clone, Copy)]
pub(crate) struct EndRecord {
    pub record_size: u64,
    pub disk: u32,
    pub cd_disk: u32,
    pub disk_entries: u64,
    pub total_entries: u64,
    pub cd_size: u64,
    pub cd_offset: u64,
}

impl EndRecord {
    pub(crate) fn single_disk_at(&self, offset: u64) -> bool {
        self.disk == 0
            && self.cd_disk == 0
            && self.disk_entries == self.total_entries
            && self.cd_offset.checked_add(self.cd_size) == Some(offset)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Locator {
    pub record_disk: u32,
    pub record_offset: u64,
    total_disks: u32,
}

impl Locator {
    // Some single-disk writers leave the count zero. Disk 0 is then the
    // only candidate, subject to evidence from the matching end record.
    pub(crate) fn last_disk(self) -> u32 {
        self.total_disks.saturating_sub(1)
    }
}

pub(crate) fn record_size(bytes: &[u8]) -> Option<u64> {
    if bytes.len() < 12 || !bytes.starts_with(b"PK\x06\x06") {
        return None;
    }
    let size = u64_le(bytes, 4);
    (44..1 << 62).contains(&size).then_some(size)
}

pub(crate) fn parse_record(bytes: &[u8]) -> Option<EndRecord> {
    if bytes.len() < 56 {
        return None;
    }
    let record = EndRecord {
        record_size: record_size(bytes)?,
        disk: u32_le(bytes, 16),
        cd_disk: u32_le(bytes, 20),
        disk_entries: u64_le(bytes, 24),
        total_entries: u64_le(bytes, 32),
        cd_size: u64_le(bytes, 40),
        cd_offset: u64_le(bytes, 48),
    };
    if record.cd_size >= OFFSET_LIMIT
        || record.cd_offset >= OFFSET_LIMIT
        || record
            .cd_offset
            .checked_add(record.cd_size)
            .is_none_or(|end| end >= OFFSET_LIMIT)
    {
        return None;
    }
    Some(record)
}

pub(crate) fn parse_locator(bytes: &[u8]) -> Result<Locator, &'static str> {
    if bytes.len() < 20 || !bytes.starts_with(b"PK\x06\x07") {
        return Err("zip64_locator_invalid");
    }
    let locator = Locator {
        record_disk: u32_le(bytes, 4),
        record_offset: u64_le(bytes, 8),
        total_disks: u32_le(bytes, 16),
    };
    if locator.record_offset >= OFFSET_LIMIT {
        return Err("zip64_locator_offset_overflow");
    }
    if locator.record_disk > locator.last_disk() {
        return Err("zip64_locator_invalid");
    }
    Ok(locator)
}

#[derive(Clone, Copy)]
pub(crate) struct LocatedEndRecord {
    pub offset: u64,
    pub record: EndRecord,
    pub locator: Locator,
}

/// One locator/extent model for byte slices, files and logical volume views.
/// Try the disk-relative locator first. SFX/carriers can shift that offset;
/// recover by scanning backwards in bounded windows, accepting only a record
/// whose declared variable extent ends exactly at the adjacent locator.
/// An absent locator is `Ok(None)`; invalid declarations and failed reads
/// abort this probe with `Err(())`.
pub(crate) fn locate_end_record<B: AsRef<[u8]>>(
    eocd: u64,
    disk_starts: Option<&[u64]>,
    mut read: impl FnMut(u64, usize) -> std::io::Result<B>,
) -> Result<Option<LocatedEndRecord>, ()> {
    let Some(locator_offset) = eocd.checked_sub(20) else {
        return Ok(None);
    };
    let mut read = |offset, size| read(offset, size).map_err(drop);
    let bytes = read(locator_offset, 20)?;
    let bytes = bytes.as_ref();
    if !bytes.starts_with(b"PK\x06\x07") {
        return Ok(None);
    }
    let locator = parse_locator(bytes).map_err(drop)?;
    let base = match disk_starts {
        Some(starts) => *starts.get(locator.record_disk as usize).ok_or(())?,
        None => 0,
    };
    locate_record_before(locator_offset, base, locator, read).map(Some)
}

pub(crate) fn locate_record_before<B: AsRef<[u8]>>(
    locator_offset: u64,
    base: u64,
    locator: Locator,
    mut read: impl FnMut(u64, usize) -> Result<B, ()>,
) -> Result<LocatedEndRecord, ()> {
    let declared = base.checked_add(locator.record_offset).ok_or(())?;
    let check = |offset: u64, fixed: &[u8]| -> Result<Option<LocatedEndRecord>, ()> {
        if fixed.len() < 56 || !fixed.starts_with(b"PK\x06\x06") {
            return Ok(None);
        }
        if offset
            .checked_add(12)
            .and_then(|start| start.checked_add(u64_le(fixed, 4)))
            != Some(locator_offset)
        {
            return Ok(None);
        }
        // The extent proves this is the actual record, rather than a magic
        // string inside its extension. Reject invalid fields immediately;
        // a malformed directory declaration must not trigger a file scan.
        let record = parse_record(fixed).ok_or(())?;
        if record.disk != locator.last_disk()
            || (locator.total_disks == 0 && !record.single_disk_at(locator.record_offset))
        {
            return Err(());
        }
        Ok(Some(LocatedEndRecord {
            offset,
            record,
            locator,
        }))
    };
    let fixed_start = locator_offset.checked_sub(56).filter(|&start| start != declared);
    for offset in [Some(declared), fixed_start].into_iter().flatten() {
        if offset
            .checked_add(56)
            .is_some_and(|end| end <= locator_offset)
        {
            if let Some(found) = check(offset, read(offset, 56)?.as_ref())? {
                return Ok(found);
            }
        }
    }
    // 55 bytes of overlap retain fixed headers crossing a window boundary.
    // Extension bytes are never allocated as one object or decoded.
    let mut end = locator_offset;
    while end > base {
        let start = end.saturating_sub(64 * 1024).max(base);
        let stop = end.saturating_add(55).min(locator_offset);
        let window = read(start, (stop - start) as usize)?;
        let window = window.as_ref();
        for index in memchr::memmem::rfind_iter(window, b"PK\x06\x06") {
            if let Some(found) = check(start + index as u64, &window[index..])? {
                return Ok(found);
            }
        }
        end = start;
    }
    Err(())
}

/// ZIP64 extra values follow the sentinel fields in this fixed order. All
/// consumers share the same bounds checks instead of skipping fields ad hoc.
pub(crate) struct CentralValues {
    pub uncompressed: u64,
    pub compressed: u64,
    pub local_offset: u64,
    pub disk: u64,
}

pub(super) fn local_sizes(compressed: u32, uncompressed: u32, extra: &[u8]) -> Option<(u64, u64)> {
    let values = expand_entry_values(CentralValues {
        compressed: compressed.into(),
        uncompressed: uncompressed.into(),
        local_offset: 0,
        disk: 0,
    }, extra)?;
    Some((values.compressed, values.uncompressed))
}

pub(crate) fn central_entry_values(header: &[u8], extra: &[u8]) -> Option<CentralValues> {
    if header.len() < 46 {
        return None;
    }
    expand_entry_values(CentralValues {
        uncompressed: u32_le(header, 24) as u64,
        compressed: u32_le(header, 20) as u64,
        local_offset: u32_le(header, 42) as u64,
        disk: u16_le(header, 34) as u64,
    }, extra)
}

fn expand_entry_values(mut values: CentralValues, extra: &[u8]) -> Option<CentralValues> {
    let sentinels = [
        values.uncompressed == u32::MAX as u64,
        values.compressed == u32::MAX as u64,
        values.local_offset == u32::MAX as u64,
        values.disk == u16::MAX as u64,
    ];
    if !sentinels.iter().any(|value| *value) {
        return Some(values);
    }
    let payload = extra_fields(extra, 1).next()?;
    let mut at = 0usize;
    for (needed, width, target) in [
        (sentinels[0], 8, &mut values.uncompressed),
        (sentinels[1], 8, &mut values.compressed),
        (sentinels[2], 8, &mut values.local_offset),
        (sentinels[3], 4, &mut values.disk),
    ] {
        if needed {
            let bytes = payload.get(at..at + width)?;
            *target = if width == 4 {
                u32::from_le_bytes(bytes.try_into().ok()?) as u64
            } else {
                u64::from_le_bytes(bytes.try_into().ok()?)
            };
            at += width;
        }
    }
    Some(values)
}
