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
    let Some((compressed, uncompressed)) = super::zip64::local_sizes(
        super::u32_le(&bytes, 18), super::u32_le(&bytes, 22), extra,
    ) else {
        return Ok(None);
    };
    Ok(Some(RelationLocalKey {
        name: local.name.to_vec(),
        fields: RelationLocalFields::new(
            local.method,
            local.flags,
            local.crc32,
            compressed,
            uncompressed,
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
