/// Disk-relative directory coordinates retained once with the terminal fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct RelationDirectory {
    pub disk: u32,
    pub cd_disk: u32,
    pub offset: u64,
    pub size: u64,
    pub entries: u64,
    pub disk_entries: u64,
    pub end: u64,
}

impl RelationDirectory {
    pub(crate) fn from_eocd(record: &[u8; 22], end: u64) -> Self {
        use super::{u16_le, u32_le};
        Self {
            disk: u16_le(record, 4).into(),
            cd_disk: u16_le(record, 6).into(),
            disk_entries: u16_le(record, 8).into(),
            entries: u16_le(record, 10).into(),
            size: u32_le(record, 12).into(),
            offset: u32_le(record, 16).into(),
            end,
        }
    }

    pub(crate) fn needs_zip64(&self) -> bool {
        // A classic ZIP can have exactly 65,535 entries. Both counts agree
        // unless the directory starts on an earlier disk.
        let max = u64::from(u16::MAX);
        self.disk == u32::from(u16::MAX)
            || self.cd_disk == u32::from(u16::MAX)
            || self.size == u64::from(u32::MAX)
            || self.offset == u64::from(u32::MAX)
            || (self.entries != self.disk_entries
                && (self.disk_entries == max || (self.entries == max && self.cd_disk == self.disk)))
    }

    pub(crate) fn ends_at_eocd(&self, disk_start: u64) -> bool {
        self.disk == self.cd_disk
            && disk_start.checked_add(self.offset).and_then(|at| at.checked_add(self.size)) == Some(self.end)
    }

    pub(crate) fn single_disk_at(&self, offset: u64) -> bool {
        self.disk == 0 && self.cd_disk == 0 && self.disk_entries == self.entries
            && self.offset.checked_add(self.size) == Some(offset)
    }

    /// A wide record can supply missing fields or just the physical end
    /// of the directory. It cannot override a concrete classic field.
    pub(crate) fn with_zip64(self, wide: Self) -> Option<Self> {
        let matches = |field, max, value| field == max || field == value;
        let max = u64::from(u16::MAX);
        (matches(u64::from(self.disk), max, u64::from(wide.disk))
            && matches(u64::from(self.cd_disk), max, u64::from(wide.cd_disk))
            && matches(self.disk_entries, max, wide.disk_entries)
            && matches(self.entries, max, wide.entries)
            && matches(self.size, u64::from(u32::MAX), wide.size)
            && matches(self.offset, u64::from(u32::MAX), wide.offset))
            .then_some(wide)
    }

    pub(crate) fn resolve_tail<B: AsRef<[u8]>>(
        self,
        disk_starts: Option<&[u64]>,
        mut read: impl FnMut(u64, usize) -> std::io::Result<B>,
    ) -> Option<Self> {
        use super::zip64;
        let required = self.needs_zip64();
        // No gap on this disk leaves no space for an optional ZIP64 EOCD.
        // Avoid even a locator read on the ordinary comment-free fast path.
        let base = |disk: u32| disk_starts.map_or(Some(0), |starts| starts.get(disk as usize).copied());
        if !required && base(self.disk).is_some_and(|start| self.ends_at_eocd(start)) {
            return Some(self);
        }
        let wide = self.end.checked_sub(20).and_then(|at| {
            let locator = zip64::parse_locator(read(at, 20).ok()?.as_ref()).ok()?;
            if locator.record_disk != locator.last_disk()
                || (self.disk != u32::from(u16::MAX) && self.disk != locator.record_disk)
            {
                return None;
            }
            let directory = zip64::locate_record_before(at, base(locator.record_disk)?, locator, &self,
                |offset, size| read(offset, size).map_err(drop)).ok()?;
            self.with_zip64(directory)
        });
        wide.or_else(|| (!required).then_some(self))
    }

    /// A raw ZIP tail stores an offset in the concatenated archive. The walk
    /// of its directory opens only the terminal file.
    pub(crate) fn in_raw_tail(mut self) -> Option<Self> {
        self.offset = self.end.checked_sub(self.size)?;
        Some(self)
    }
}

/// Read one directory record at a time. No payload reads or directory-sized
/// allocation; callers discard tentative matches if the extent is incomplete.
pub(crate) fn visit_relation_directory(
    reader: &crate::io::reader::ManagedReader,
    directory: RelationDirectory,
    mut visit: impl FnMut(&super::CentralDirectoryRecord<'_>, super::zip64::CentralValues),
) -> std::io::Result<bool> {
    let count = directory.disk_entries;
    let start = if directory.cd_disk == directory.disk {
        let Some(start) = directory.end.checked_sub(directory.size) else {
            return Ok(false);
        };
        if directory.offset > start {
            return Ok(false);
        }
        if directory.entries != count {
            return Ok(false);
        }
        start
    } else {
        0
    };
    if directory.end > reader.len() {
        return Ok(false);
    }
    // Read only the directory. Reuse a private window without populating the
    // shared block cache or acquiring its locks for every fixed header/name.
    let reader = reader.probe_reader();
    super::visit_central_directory(
        start..directory.end, count, (start, Vec::new()),
        |at, length, window| {
            if length > window.capacity() {
                *window = crate::io::resource_error::bytes_with_capacity(length)?;
            }
            window.resize(length, 0);
            let read = reader.read_into_at(at, window)?;
            window.truncate(read);
            Ok(())
        },
        |at, entry, record| {
            // Promotion can close the source between two buffered records.
            reader.validate_cached_range(at, entry.len())?;
            let Some(values) = super::zip64::central_entry_values(entry, record.extra) else { return Ok(false); };
            if values.disk > u64::from(directory.disk) { return Ok(false); }
            visit(record, values);
            Ok(true)
        },
    )
}

pub(crate) fn relation_first_local_key(
    reader: &crate::io::reader::ManagedReader, directory: RelationDirectory,
) -> std::io::Result<Option<(u64, RelationLocalKey)>> {
    if directory.cd_disk != directory.disk || directory.entries != directory.disk_entries
        || directory.entries == 0 || directory.end > reader.len()
    {
        return Ok(None);
    }
    let Some(start) = directory.end.checked_sub(directory.size) else { return Ok(None); };
    let reader = reader.probe_reader();
    // This probe needs only the first record, even for a large directory.
    let mut fixed = [0; 46];
    if directory.size < 46 || reader.read_into_at(start, &mut fixed)? != fixed.len() {
        return Ok(None);
    }
    let Some(len) = super::central_directory_record_len(&fixed)
        .filter(|&len| len as u64 <= directory.size) else { return Ok(None); };
    let mut entry = crate::io::resource_error::bytes_with_capacity(len)?;
    entry.extend_from_slice(&fixed);
    entry.resize(len, 0);
    if reader.read_into_at(start + 46, &mut entry[46..])? != len - 46 { return Ok(None); }
    let Some(record) = super::parse_central_directory_record(&entry) else { return Ok(None); };
    let Some(values) = super::zip64::central_entry_values(&entry, record.extra) else { return Ok(None); };
    if values.disk != 0 || record.flags & 0x2000 != 0 { return Ok(None); }
    Ok(Some((values.local_offset, RelationLocalKey {
        name: record.name.to_vec(),
        fields: RelationLocalFields::new(record.method, record.flags, record.crc32,
            values.compressed, values.uncompressed),
    })))
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct RelationLocalKey {
    pub name: Vec<u8>,
    pub fields: RelationLocalFields,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct RelationLocalFields {
    method: u16,
    flags: u16,
    crc32: u32,
    compressed: u64,
    uncompressed: u64,
}

impl RelationLocalFields {
    pub(crate) fn new(
        method: u16,
        flags: u16,
        crc32: u32,
        compressed: u64,
        uncompressed: u64,
    ) -> Self {
        let descriptor = flags & 8 != 0;
        Self {
            method,
            flags,
            crc32: if descriptor { 0 } else { crc32 },
            compressed: if descriptor { 0 } else { compressed },
            uncompressed: if descriptor { 0 } else { uncompressed },
        }
    }
}

pub(crate) fn relation_local_key(
    path: &str,
    view: Option<&std::sync::Arc<crate::io::view::ReadView>>,
    offset: u64,
) -> std::io::Result<Option<RelationLocalKey>> {
    let reader = crate::io::reader::ManagedReader::open(path)?.with_view(view)?;
    let fixed = reader.read_cached_at(offset, super::LOCAL_HEADER_LEN)?;
    let Some(len) = super::relation_local_header_len(&fixed, 0) else {
        return Ok(None);
    };
    let bytes = reader.read_cached_at(offset, len)?;
    let Some(local) = super::parse_local_prefix(&bytes) else {
        return Ok(None);
    };
    // Central-directory encryption may deliberately mask local names.
    if local.flags & 0x2000 != 0 {
        return Ok(None);
    }
    let Some(extra) = bytes.get(super::LOCAL_HEADER_LEN + local.name.len()..local.len) else {
        return Ok(None);
    };
    let Some(values) = super::zip64::local_entry_values(&bytes, extra) else {
        return Ok(None);
    };
    Ok(Some(RelationLocalKey {
        name: local.name.to_vec(),
        fields: RelationLocalFields::new(
            local.method,
            local.flags,
            local.crc32,
            values.compressed,
            values.uncompressed,
        ),
    }))
}

/// A member's declared end, possibly spanning into the following disk.
/// Reuse the local/descriptor parsers; never read or inflate the payload.
pub(crate) fn relation_member_end(
    reader: &crate::io::reader::ManagedReader,
    base: u64,
    limit: u64,
    record: &super::CentralDirectoryRecord<'_>,
    values: &super::zip64::CentralValues,
) -> std::io::Result<Option<u64>> {
    let Some(start) = base.checked_add(values.local_offset) else {
        return Ok(None);
    };
    let prefix_len = super::LOCAL_HEADER_LEN + record.name.len();
    if start.checked_add(prefix_len as u64).is_none_or(|end| end > limit) {
        return Ok(None);
    }
    let bytes = reader.read_cached_at(start, prefix_len)?;
    let Some(local) = super::parse_local_prefix(&bytes) else {
        return Ok(None);
    };
    if local.name != record.name || local.method != record.method || local.flags != record.flags {
        return Ok(None);
    }
    let Some(end) = start.checked_add(local.len as u64)
        .filter(|&n| n <= limit)
        .and_then(|n| n.checked_add(values.compressed))
        .filter(|&end| end <= limit || record.flags & 8 == 0)
    else {
        return Ok(None);
    };
    if record.flags & 8 == 0 {
        return Ok(Some(end));
    }
    let descriptor = reader.read_cached_at(end, (limit - end).min(24) as usize)?;
    Ok(super::matching_descriptor_len(
        &descriptor,
        record.crc32,
        values.compressed,
        values.uncompressed,
    )
    .and_then(|len| end.checked_add(len as u64)))
}
