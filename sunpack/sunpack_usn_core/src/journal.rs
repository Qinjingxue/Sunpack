use crate::protocol::{short_file_id, FILE_ID_BYTES, MAX_DIRECTORY_RESPONSE_BYTES};
use crate::{ChangeReasons, UsnRecord};
use std::collections::{hash_map::Entry, HashMap};
use std::ffi::c_void;
use std::hash::BuildHasher;
use std::io;
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA, GENERIC_READ, GENERIC_WRITE, HANDLE,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::IO::DeviceIoControl;

const FSCTL_QUERY_USN_JOURNAL: u32 = 0x0009_00f4;
const FSCTL_CREATE_USN_JOURNAL: u32 = 0x0009_00e7;
const FSCTL_READ_USN_JOURNAL: u32 = 0x0009_00bb;
const ALL_USN_REASONS: u32 = 0xffff_ffff;
#[cfg(test)]
const USN_REASON_CLOSE: u32 = 0x8000_0000;
const JOURNAL_BUFFER_BYTES: usize = 64 * 1024;
const SMALL_JOURNAL_BYTES: usize = 1024;
const VOLUME_GUID_LEN: usize = 48;

pub struct DirectoryChangesPage {
    pub payload: Vec<u8>,
    pub count: u32,
    pub next_usn: i64,
}

#[derive(Default)]
pub struct DirectoryParents {
    single: Option<[u8; FILE_ID_BYTES]>,
    short: HashMap<[u8; 8], u16>,
    wide: HashMap<[u8; FILE_ID_BYTES], u16>,
}

impl DirectoryParents {
    // Each fragment contains consecutive wire positions. A repeated ID
    // takes its last position even when its run crosses a fragment boundary.
    pub fn insert_fragment(&mut self, ids: &[[u8; FILE_ID_BYTES]], start: usize, total: usize) {
        let Some(first) = ids.first() else { return };
        if start == 0 {
            // A single root needs only an ID comparison per journal record.
            if total == 1 {
                self.single = Some(*first);
                return;
            }
            // Sample a fixed prefix before allocating. Dense queries get one
            // initial allocation, recurring IDs grow only as keys arrive.
            let short = short_file_id(first).is_some();
            if ids.iter().take(8).enumerate().all(|(i, id)| {
                short_file_id(id).is_some() == short && !ids[..i].contains(id)
            }) {
                let capacity = total.min(2 * ids.len());
                if short {
                    self.short.reserve(capacity);
                } else {
                    self.wide.reserve(capacity);
                }
            }
        }
        let mut next = start;
        for group in ids.chunk_by(|a, b| a == b) {
            next += group.len();
            self.insert(group[0], (next - 1) as u16);
        }
        // Reserve the rest only after two full fragments of distinct IDs
        // with the same width. A short final fragment needs no reservation.
        if start == ids.len() && total > next && self.len() == next {
            if self.wide.is_empty() {
                self.short.reserve(total - next);
            } else if self.short.is_empty() {
                self.wide.reserve(total - next);
            }
        }
    }

    fn insert(&mut self, id: [u8; FILE_ID_BYTES], index: u16) {
        if let Some(short) = short_file_id(&id) {
            self.short.insert(*short, index);
        } else {
            self.wide.insert(id, index);
        }
    }

    pub fn len(&self) -> usize {
        usize::from(self.single.is_some()) + self.short.len() + self.wide.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn get(&self, id: &[u8]) -> Option<u16> {
        if let Some(single) = &self.single {
            return (id == single || (id.len() == 8 && short_file_id(single).is_some_and(|short| id == short)))
                .then_some(0);
        }
        if let Ok(short) = <&[u8; 8]>::try_from(id) {
            return self.short.get(short).copied();
        }
        let wide = id.try_into().ok()?;
        if let Some(short) = short_file_id(wide) {
            self.short.get(short).copied()
        } else {
            self.wide.get(wide).copied()
        }
    }
}

const ERROR_INVALID_HANDLE: i32 = 6;
const ERROR_NOT_READY: i32 = 21;
const ERROR_DEVICE_NOT_CONNECTED: i32 = 1167;
const ERROR_JOURNAL_NOT_ACTIVE: i32 = 1179;

#[repr(C)]
struct ReadUsnJournalData {
    start_usn: i64,
    reason_mask: u32,
    return_only_on_close: u32,
    timeout: u64,
    bytes_to_wait_for: u64,
    usn_journal_id: u64,
    min_major_version: u16,
    max_major_version: u16,
}

fn read_usn_journal_request(start_usn: i64, usn_journal_id: u64) -> ReadUsnJournalData {
    ReadUsnJournalData {
        start_usn,
        reason_mask: ALL_USN_REASONS,
        return_only_on_close: 0,
        timeout: 0,
        bytes_to_wait_for: 0,
        usn_journal_id,
        // READ_USN_JOURNAL_DATA_V1: ReFS needs the full 128-bit V3 IDs.
        // V2/V3 carry names; V4 extent records cannot drive directory recovery.
        min_major_version: 2,
        max_major_version: 3,
    }
}

struct OwnedHandle(HANDLE);

unsafe impl Send for OwnedHandle {}

impl OwnedHandle {
    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

pub struct JournalReader {
    volume_guid: Arc<str>,
    handle: Option<OwnedHandle>,
}

impl JournalReader {
    pub fn new(volume_guid: Arc<str>) -> io::Result<Self> {
        validate_volume_guid(&volume_guid)?;
        Ok(Self {
            volume_guid,
            handle: None,
        })
    }

    pub fn volume_guid(&self) -> &Arc<str> {
        &self.volume_guid
    }

    pub fn has_open_volume(&self) -> bool {
        self.handle.is_some()
    }

    pub fn probe_volume(&mut self) -> io::Result<(u64, i64)> {
        self.with_volume(|volume, volume_guid| {
            let (journal_id, next_usn) =
                query_or_create_journal(|| query_journal(volume), || create_journal(volume_guid))?;
            // At the journal head, the probe only needs to confirm read access.
            // Concurrent writes may place new records there before the read.
            JournalBuffer::new().read(next_usn, next_usn, |cursor, output| {
                read_journal_page(volume, journal_id, cursor, output)
            })?;
            Ok((journal_id, next_usn))
        })
    }

    pub fn read_change_reasons(
        &mut self,
        expected_file_id: &[u8],
        previous_usn: i64,
        current_usn: i64,
    ) -> io::Result<(u64, ChangeReasons)> {
        if previous_usn <= 0
            || current_usn <= previous_usn
            || !matches!(expected_file_id.len(), 8 | FILE_ID_BYTES)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid USN reason query",
            ));
        }
        self.with_volume(|volume, _| {
            let (journal_id, _) = query_journal(volume)?;
            let reasons = scan_change_reasons(
                file_id_value(expected_file_id),
                previous_usn,
                current_usn,
                |cursor, output| read_journal_page(volume, journal_id, cursor, output),
            )?;
            Ok((journal_id, reasons))
        })
    }

    pub fn read_directories_changes(
        &mut self,
        expected_journal: u64,
        parents: &DirectoryParents,
        start_usn: i64,
        end_usn: i64,
    ) -> io::Result<DirectoryChangesPage> {
        if start_usn < 0 || end_usn <= start_usn || parents.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid directory recovery query",
            ));
        }
        self.with_volume(|volume, _| {
            let (journal_id, first_usn, next_usn) = query_journal_bounds(volume)?;
            if expected_journal != journal_id || start_usn < first_usn {
                return Err(io::Error::from_raw_os_error(1178));
            }
            if end_usn > next_usn {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "recovery end USN is beyond journal head",
                ));
            }
            scan_directories_page(parents, start_usn, end_usn, |cursor, output| {
                read_journal_page(volume, journal_id, cursor, output)
            })
        })
    }

    fn with_volume<T>(
        &mut self,
        operation: impl FnOnce(HANDLE, &str) -> io::Result<T>,
    ) -> io::Result<T> {
        let handle = match &self.handle {
            Some(handle) => handle,
            None => self
                .handle
                .insert(open_volume(&self.volume_guid, GENERIC_READ)?),
        };
        let result = operation(handle.raw(), &self.volume_guid);
        if result.as_ref().err().is_some_and(stale_volume_handle_error) {
            self.handle = None;
        }
        result
    }
}

fn validate_volume_guid(value: &str) -> io::Result<()> {
    let bytes = value.as_bytes();
    let valid = bytes.len() == VOLUME_GUID_LEN
        && value
            .get(..11)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(r"\\?\Volume{"))
        && bytes[47] == b'}'
        && [19usize, 24, 29, 34]
            .iter()
            .all(|index| bytes[*index] == b'-')
        && bytes[11..47]
            .iter()
            .enumerate()
            .all(|(index, byte)| matches!(index, 8 | 13 | 18 | 23) || byte.is_ascii_hexdigit());
    if valid {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid NT volume GUID",
        ))
    }
}

fn open_volume(volume_guid: &str, access: u32) -> io::Result<OwnedHandle> {
    let wide = crate::wide_ascii::<{ VOLUME_GUID_LEN + 1 }>(volume_guid);
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(OwnedHandle(handle))
}

// Only the first failed probe can create a journal; normal queries stay read-only.
fn query_or_create_journal(
    mut query: impl FnMut() -> io::Result<(u64, i64)>,
    create: impl FnOnce() -> io::Result<()>,
) -> io::Result<(u64, i64)> {
    match query() {
        Err(error) if error.raw_os_error() == Some(ERROR_JOURNAL_NOT_ACTIVE) => {
            // Independent read handles can probe the same inactive journal.
            // Serialize creation only, since creating an active journal can
            // change its size settings.
            static CREATE: Mutex<()> = Mutex::new(());
            let _creating = CREATE
                .lock()
                .map_err(|_| io::Error::other("journal creation lock poisoned"))?;
            match query() {
                Err(error) if error.raw_os_error() == Some(ERROR_JOURNAL_NOT_ACTIVE) => {}
                result => return result,
            }
            create()?;
            query()
        }
        result => result,
    }
}

fn create_journal(volume_guid: &str) -> io::Result<()> {
    // Keep the cached query handle read-only; writable access is only needed
    // on this rare first-use path. Values match a 32 MiB / 8 MiB USN journal.
    let volume = open_volume(volume_guid, GENERIC_WRITE)?;
    let sizes = [32_u64 * 1024 * 1024, 8_u64 * 1024 * 1024];
    device_io_control(
        volume.raw(),
        FSCTL_CREATE_USN_JOURNAL,
        sizes.as_ptr().cast(),
        std::mem::size_of_val(&sizes) as u32,
        &mut [],
    )?;
    Ok(())
}

fn query_journal(volume: HANDLE) -> io::Result<(u64, i64)> {
    query_journal_bounds(volume).map(|(journal, _, next)| (journal, next))
}
fn query_journal_bounds(volume: HANDLE) -> io::Result<(u64, i64, i64)> {
    let mut output = [0u8; 80];
    let bytes_returned =
        device_io_control(volume, FSCTL_QUERY_USN_JOURNAL, null(), 0, &mut output)?;
    if bytes_returned < 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated USN journal metadata",
        ));
    }
    Ok((
        u64::from_le_bytes(output[0..8].try_into().unwrap()),
        i64::from_le_bytes(output[8..16].try_into().unwrap())
            .max(i64::from_le_bytes(output[24..32].try_into().unwrap())),
        i64::from_le_bytes(output[16..24].try_into().unwrap()),
    ))
}

fn read_journal_page(
    volume: HANDLE,
    journal_id: u64,
    cursor: i64,
    output: &mut [u8],
) -> io::Result<usize> {
    let request = read_usn_journal_request(cursor, journal_id);
    device_io_control(
        volume,
        FSCTL_READ_USN_JOURNAL,
        &request as *const _ as *const c_void,
        std::mem::size_of::<ReadUsnJournalData>() as u32,
        output,
    )
}

fn split_journal_reply(output: &[u8], bytes_returned: usize) -> io::Result<(i64, &[u8])> {
    if bytes_returned < 8 || bytes_returned > output.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated USN journal reply",
        ));
    }
    let next = i64::from_le_bytes(output[..8].try_into().unwrap());
    Ok((next, &output[8..bytes_returned]))
}

struct JournalBuffer {
    small: [u8; SMALL_JOURNAL_BYTES],
    large: Vec<u8>,
}

impl JournalBuffer {
    fn new() -> Self {
        Self {
            small: [0; SMALL_JOURNAL_BYTES],
            large: Vec::new(),
        }
    }

    fn read(
        &mut self,
        cursor: i64,
        end: i64,
        mut read: impl FnMut(i64, &mut [u8]) -> io::Result<usize>,
    ) -> io::Result<(i64, &[u8])> {
        // USN distance is only a sizing hint. Leave room for the final
        // record, and retry the same cursor if a larger record won't fit.
        if self.large.is_empty() && end - cursor <= (SMALL_JOURNAL_BYTES / 2) as i64 {
            match read(cursor, &mut self.small) {
                Ok(size) => {
                    let reply = split_journal_reply(&self.small, size)?;
                    if cursor == end || reply.0 > cursor {
                        return Ok(reply);
                    }
                }
                Err(error) if matches!(
                    error.raw_os_error().map(|code| code as u32),
                    Some(ERROR_INSUFFICIENT_BUFFER | ERROR_MORE_DATA)
                ) => {}
                Err(error) => return Err(error),
            }
        }
        self.large.resize(JOURNAL_BUFFER_BYTES, 0);
        let size = read(cursor, &mut self.large)?;
        split_journal_reply(&self.large, size)
    }
}

// Each row starts within the wire page and occupies at least eight bytes.
const _: () = assert!(MAX_DIRECTORY_RESPONSE_BYTES <= u16::MAX as usize + 1);

#[derive(Clone, Copy, Default)]
struct DirectoryRow {
    offset: u16,
    previous: u16,
    next: u16,
}

#[derive(Default)]
struct DirectoryPageBuilder {
    payload: Vec<u8>,
    by_hash: HashMap<u64, (u16, u16)>, // insertion order and byte offset
    // Allocate links only if the last occurrence changes the order.
    rows: Vec<DirectoryRow>,
}

impl DirectoryPageBuilder {
    // A duplicate fits even on a full page. Probe the index only once.
    fn try_append(&mut self, mut hash: u64, (index, name): DirectoryChange<'_>) -> bool {
        let count = self.by_hash.len() as u16;
        let header = (u64::from(index) | (name.len() as u64) << 32).to_le_bytes();
        let slot = loop {
            let entry = match self.by_hash.entry(hash) {
                Entry::Vacant(entry) => break entry,
                Entry::Occupied(entry) => entry,
            };
            let &(id, offset) = entry.get();
            let record = &self.payload[offset as usize..];
            if record[..8] == header && record[8..8 + name.len()] == *name.as_bytes() {
                if !name.is_empty() { self.touch(id, count); }
                return true;
            }
            // The index is append-only for this page. Compare the full
            // directory/name pair at every slot, including after a collision.
            hash = hash.wrapping_add(1);
        };
        let needed = self.payload.len() + 8 + name.len();
        if needed > MAX_DIRECTORY_RESPONSE_BYTES {
            return false;
        }
        if needed > self.payload.capacity() {
            let capacity = needed.next_power_of_two().min(MAX_DIRECTORY_RESPONSE_BYTES);
            self.payload.reserve_exact(capacity - self.payload.len());
        }
        let id = count + 1;
        let offset = self.payload.len() as u16;
        slot.insert((id, offset));
        if !self.rows.is_empty() {
            self.rows.push(DirectoryRow { offset, ..DirectoryRow::default() });
            self.link_last(id);
        }
        self.payload.extend_from_slice(&header);
        self.payload.extend_from_slice(name.as_bytes());
        true
    }

    // Records arrive in journal order. A -> a -> A must end in A.
    fn touch(&mut self, id: u16, count: u16) {
        if self.rows.is_empty() {
            if id == count { return; }
            // Index zero links the first and last rows.
            self.rows.resize(count as usize + 1, DirectoryRow::default());
            self.rows[0].next = 1;
            self.rows[0].previous = count;
            for &(i, offset) in self.by_hash.values() {
                self.rows[i as usize] = DirectoryRow {
                    offset, previous: i - 1, next: if i == count { 0 } else { i + 1 },
                };
            }
        }
        let DirectoryRow { previous, next, .. } = self.rows[id as usize];
        if next != 0 {
            self.rows[previous as usize].next = next;
            self.rows[next as usize].previous = previous;
            self.link_last(id);
        }
    }

    fn link_last(&mut self, id: u16) {
        let previous = self.rows[0].previous;
        self.rows[previous as usize].next = id;
        self.rows[id as usize].previous = previous;
        self.rows[id as usize].next = 0;
        self.rows[0].previous = id;
    }

    fn count(&self) -> u32 {
        self.by_hash.len() as u32
    }

    fn finish(self, next_usn: i64) -> DirectoryChangesPage {
        let count = self.count();
        let payload = if !self.rows.is_empty() {
            drop(self.by_hash);
            let mut ordered = Vec::with_capacity(self.payload.len());
            let mut id = self.rows[0].next;
            while id != 0 {
                let row = &self.rows[id as usize];
                id = row.next;
                // A partially admitted final record may have been rolled back.
                let record = &self.payload[row.offset as usize..];
                if record.is_empty() { continue; }
                let length = u32::from_le_bytes(record[4..8].try_into().unwrap()) as usize;
                ordered.extend_from_slice(&record[..8 + length]);
            }
            ordered
        } else {
            self.payload
        };
        DirectoryChangesPage { count, payload, next_usn }
    }
}

// Resume at the USN of an entire unconsumed record, never at the next buffer.
// A record may yield both a directory change and a child name; keep it atomic.
fn scan_directories_page(
    parents: &DirectoryParents,
    start_usn: i64,
    end_usn: i64,
    mut read: impl FnMut(i64, &mut [u8]) -> io::Result<usize>,
) -> io::Result<DirectoryChangesPage> {
    let mut cursor = start_usn;
    let mut page = DirectoryPageBuilder::default();
    let mut name = String::new();
    let mut output = JournalBuffer::new();
    'journal: while cursor < end_usn {
        let (returned_next, mut records) = output.read(cursor, end_usn, &mut read)?;
        if returned_next <= cursor {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "USN recovery made no progress; fallback scan required",
            ));
        }
        while !records.is_empty() {
            let record = record_directory_changes(&mut records, parents, cursor, end_usn, &mut name)?;
            if record.usn >= end_usn {
                break 'journal;
            }
            let start = page.payload.len();
            let count = page.count();
            for change in record.changes.into_iter().flatten() {
                let hash = page.by_hash.hasher().hash_one(change);
                if page.try_append(hash, change) {
                    continue;
                }
                if start == 0 || record.usn <= start_usn {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "non-progressing USN page",
                    ));
                }
                // Undo any prefix of this record before ordering the completed rows.
                page.payload.truncate(start);
                return Ok(DirectoryChangesPage { count, ..page.finish(record.usn) });
            }
        }
        cursor = returned_next;
    }
    Ok(page.finish(end_usn))
}

type DirectoryChange<'a> = (u32, &'a str);

struct DirectoryRecord<'a> {
    usn: i64,
    changes: [Option<DirectoryChange<'a>>; 2],
}

fn record_directory_changes<'a>(
    records: &mut &[u8],
    parents: &DirectoryParents,
    start_usn: i64,
    end_usn: i64,
    name: &'a mut String,
) -> io::Result<DirectoryRecord<'a>> {
    let UsnRecord { file_id, usn, bytes: record } = UsnRecord::read(records)?;
    let mut result = DirectoryRecord {
        usn,
        changes: [None; 2],
    };
    if usn < start_usn || usn >= end_usn {
        return Ok(result);
    }
    let usn_offset = 8 + 2 * file_id.len();
    let parent = &record[8 + file_id.len()..usn_offset];
    if let Some(index) = parents.get(file_id) {
        result.changes[0] = Some((u32::from(index), ""));
    }
    if let Some(index) = parents.get(parent) {
        let length_offset = usn_offset + 32;
        let offset_offset = length_offset + 2;
        if record.len() < offset_offset + 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated USN file name metadata",
            ));
        }
        let length =
            u16::from_le_bytes(record[length_offset..length_offset + 2].try_into().unwrap())
                as usize;
        let offset =
            u16::from_le_bytes(record[offset_offset..offset_offset + 2].try_into().unwrap())
                as usize;
        if length == 0
            || length % 2 != 0
            || offset < offset_offset + 2
            || offset.saturating_add(length) > record.len()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid USN file name range",
            ));
        }
        // Retain scratch capacity when a journal repeats the same child name.
        // The page only allocates an owned copy for a new directory/name pair.
        name.clear();
        name.reserve(length / 2);
        let units = record[offset..offset + length]
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]));
        for ch in char::decode_utf16(units) {
            name.push(
                ch.map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid USN UTF-16"))?,
            );
        }
        let name = name.as_str();
        if name.contains(['/', '\\', '\0']) || name == "." || name == ".." {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid USN child name",
            ));
        }
        result.changes[1] = Some((u32::from(index), name));
    }
    Ok(result)
}

fn scan_change_reasons(
    expected_file_id: u128,
    previous_usn: i64,
    current_usn: i64,
    mut read: impl FnMut(i64, &mut [u8]) -> io::Result<usize>,
) -> io::Result<ChangeReasons> {
    let mut next_usn = previous_usn;
    let mut reasons = ChangeReasons::default();
    let mut found_current = false;
    let mut output = JournalBuffer::new();
    'journal: while next_usn <= current_usn {
        // Reason scans include the record at current_usn.
        let (returned_next, mut records) =
            output.read(next_usn, current_usn.saturating_add(1), &mut read)?;
        if returned_next <= next_usn {
            return Err(io::Error::other("USN observation made no progress"));
        }
        while !records.is_empty() {
            let record = UsnRecord::read(&mut records)?;
            // The reason follows the USN and timestamp. An incomplete record
            // invalidates the interval even if it belongs to another file.
            let offset = 8 + 2 * record.file_id.len() + 16;
            let bytes = record.bytes.get(offset..offset + 4).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "truncated USN reason")
            })?;
            // The kernel returns journal order. Equal USNs still belong to this query.
            if record.usn > current_usn {
                break 'journal;
            }
            if record.usn <= previous_usn || file_id_value(record.file_id) != expected_file_id {
                continue;
            }
            found_current |= record.usn == current_usn;
            reasons.observe(u32::from_le_bytes(bytes.try_into().unwrap()));
        }
        next_usn = returned_next;
    }
    if !found_current {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "USN journal did not contain the current file record",
        ));
    }
    Ok(reasons)
}

fn file_id_value(bytes: &[u8]) -> u128 {
    match bytes.len() {
        8 => u128::from(u64::from_le_bytes(bytes.try_into().unwrap())),
        FILE_ID_BYTES => u128::from_le_bytes(bytes.try_into().unwrap()),
        _ => unreachable!(),
    }
}

fn device_io_control(
    handle: HANDLE,
    code: u32,
    input_buffer: *const c_void,
    input_buffer_size: u32,
    output: &mut [u8],
) -> io::Result<usize> {
    let mut bytes_returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            code,
            input_buffer,
            input_buffer_size,
            if output.is_empty() { null_mut() } else { output.as_mut_ptr().cast() },
            output.len() as u32,
            &mut bytes_returned,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(bytes_returned as usize)
}

fn stale_volume_handle_error(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(ERROR_INVALID_HANDLE) | Some(ERROR_NOT_READY) | Some(ERROR_DEVICE_NOT_CONNECTED)
    )
}

#[cfg(test)]
#[path = "../tests/unit/journal/tests.rs"]
mod tests;
