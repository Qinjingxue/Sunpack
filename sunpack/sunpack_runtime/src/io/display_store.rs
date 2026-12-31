//! Disposable display history: compressed records and a fixed-width disk index.
//! Runs are ordered by UTC; clock rollback starts another run. No WAL or replay.
use super::resource_lifecycle::{NativeResourceGuard, TrackedFile};
use serde::{Deserialize, Serialize};
use crate::event_log::{segment_id, TaskEvent, TaskGroup, TaskKind, TaskSegment};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub(crate) const ENTRY_BYTES: usize = 64;
const FORMAT: u32 = 2;
const RECORD_BLOCK_BYTES: usize = 1024 * 1024;
const REUSABLE_COMPRESS_BYTES: usize = 64 * 1024;
pub(crate) const DAY_US: i64 = 86_400_000_000;
unsafe extern "C" {
    fn LZ4_compressBound(size: i32) -> i32;
    fn LZ4_compress_default(src: *const u8, dst: *mut u8, size: i32, capacity: i32) -> i32;
}
pub(crate) fn utc_us() -> i64 {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(time) => time.as_micros().min(i64::MAX as u128) as i64,
        Err(error) => -(error.duration().as_micros().min(i64::MAX as u128) as i64),
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[derive(Default, Serialize, Deserialize)]
pub(crate) struct Run {
    pub name: String,
    pub first: i64,
    pub last: i64,
    pub head: u64,
    pub count: u64,
    #[serde(default)]
    pub unordered: bool,
}
#[derive(Default, Serialize, Deserialize)]
pub(crate) struct Manifest {
    pub format: u32,
    #[serde(default)]
    pub task_revision: u64,
    pub runs: Vec<Run>,
    pub live: Option<Run>,
}
struct Live {
    files: RunFiles,
    rows: HashMap<Arc<str>, LiveRow>,
    time: BTreeMap<(i64, u64), Arc<str>>,
    free: Vec<u64>,
    bytes: u64,
    revision: u64,
}

struct LiveRow {
    slot: u64,
    stamp: i64,
    offset: u64,
    size: u64,
    // The first slot owns the entire group. Secondary rows have no children.
    group_len: usize,
}

struct RunFiles {
    data: TrackedFile,
    index: TrackedFile,
    end: u64,
}

impl RunFiles {
    fn open(folder: &Path, run: &Run) -> io::Result<Self> {
        let (data, index) = files(folder, &run.name);
        let mut data = open_sparse(&data)?;
        let mut index = open_sparse(&index)?;
        // Reading the last published entry also positions the index handle
        // at its append offset. Expiration uses separate handles.
        let end = if run.count == 0 {
            0
        } else {
            let last = entry(&mut index, run.count - 1)?;
            let end = offset(&last).saturating_add(record_size(&mut data, &last)?);
            data.set_len(end)?;
            data.seek(SeekFrom::Start(end))?;
            index.set_len(run.count * ENTRY_BYTES as u64)?;
            end
        };
        Ok(Self { data, index, end })
    }
}

impl Live {
    fn set_revision(&mut self, revision: u64) -> io::Result<()> {
        if self.revision != revision {
            self.files.index.seek(SeekFrom::Start(0))?;
            self.files.index.write_all(&revision.to_le_bytes())?;
            self.revision = revision;
        }
        Ok(())
    }
    fn remove(&mut self, id: &str) -> io::Result<Option<usize>> {
        if let Some(row) = self.rows.remove(id) {
            self.set_revision(0)?;
            let slot = row.slot;
            let group_len = row.group_len;
            zero(
                &self.files.index,
                slot * ENTRY_BYTES as u64,
                (slot + 1) * ENTRY_BYTES as u64,
            )?;
            self.release_data(row)?;
            self.free.push(slot);
            return Ok(Some(group_len));
        }
        Ok(None)
    }

    fn release_data(&mut self, row: LiveRow) -> io::Result<()> {
        zero(&self.files.data, row.offset, row.offset + row.size)?;
        self.bytes -= row.size;
        self.time.remove(&(row.stamp, row.slot));
        Ok(())
    }
}
pub(crate) struct Store {
    path: PathBuf,
    folder: PathBuf,
    pub manifest: Manifest,
    oldest_history: Option<i64>,
    current: Option<RunFiles>,
    compressed: Vec<u8>,
    obsolete: Vec<String>,
    live: Option<Live>,
    pub(crate) expired_live: Vec<Arc<str>>,
}
fn files(folder: &Path, name: &str) -> (PathBuf, PathBuf) {
    (
        folder.join(format!("{name}.data")),
        folder.join(format!("{name}.index")),
    )
}
fn open_sparse(path: &Path) -> io::Result<TrackedFile> {
    let file = TrackedFile::open_with(path, |o| {
        o.read(true).write(true).create(true);
    })?;
    sparse(&file)?;
    Ok(file)
}
fn control(
    file: &TrackedFile,
    code: u32,
    input: *const std::ffi::c_void,
    size: u32,
) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn DeviceIoControl(
            h: *mut std::ffi::c_void,
            code: u32,
            input: *const std::ffi::c_void,
            size: u32,
            out: *mut std::ffi::c_void,
            out_size: u32,
            returned: *mut u32,
            overlapped: *mut std::ffi::c_void,
        ) -> i32;
    }
    let mut returned = 0;
    if unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            code,
            input,
            size,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
fn sparse(file: &TrackedFile) -> io::Result<()> {
    control(file, 0x900c4, std::ptr::null(), 0)
}
fn zero(file: &TrackedFile, start: u64, end: u64) -> io::Result<()> {
    if start >= end {
        return Ok(());
    }
    let range = [start as i64, end as i64];
    control(file, 0x980c8, range.as_ptr().cast(), 16)
}
fn compress_block<'a>(raw: &[u8], compressed: &'a mut Vec<u8>) -> io::Result<&'a [u8]> {
    let bound = unsafe { LZ4_compressBound(raw.len() as i32) };
    if bound <= 0 {
        return Err(invalid("display block cannot be compressed"));
    }
    compressed.clear();
    compressed.try_reserve(bound as usize).map_err(|error|
        io::Error::new(io::ErrorKind::OutOfMemory, error))?;
    let len = unsafe {
        LZ4_compress_default(
            raw.as_ptr(),
            compressed.as_mut_ptr(),
            raw.len() as i32,
            bound,
        )
    };
    if len <= 0 {
        return Err(invalid("display compression failed"));
    }
    // LZ4 initializes the prefix it reports on success.
    unsafe { compressed.set_len(len as usize) };
    Ok(compressed)
}
fn record_size(data: &mut TrackedFile, entry: &[u8]) -> io::Result<u64> {
    let size = u32::from_le_bytes(entry[16..20].try_into().unwrap());
    if size != 0 {
        return Ok(size as u64);
    }
    data.seek(SeekFrom::Start(offset(entry)))?;
    let mut header = [0; 24];
    data.read_exact(&mut header)?;
    let size = u64::from_le_bytes(header[8..16].try_into().unwrap());
    if &header[..4] != b"SPDC"
        || size < 24
        || offset(entry)
            .checked_add(size)
            .is_none_or(|end| end > data.metadata().map(|meta| meta.len()).unwrap_or(0))
    {
        return Err(invalid("invalid chunked display record"));
    }
    Ok(size)
}
fn entry(file: &mut TrackedFile, index: u64) -> io::Result<[u8; ENTRY_BYTES]> {
    file.seek(SeekFrom::Start(index * ENTRY_BYTES as u64))?;
    let mut bytes = [0; ENTRY_BYTES];
    file.read_exact(&mut bytes)?;
    Ok(bytes)
}
fn stamp(bytes: &[u8]) -> i64 {
    i64::from_le_bytes(bytes[..8].try_into().unwrap())
}
fn offset(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes[8..16].try_into().unwrap())
}
// One filter per task. Reset the rolling window at each member boundary.
// Keep the on-disk layout in sync with gui/src/display_history.hpp.
fn add_path(bits: &mut [u64; 4], path: &str) {
    fn hash(key: u64) -> u32 {
        let h = key.wrapping_mul(0x9e3779b185ebca87);
        ((h ^ (h >> 32)).wrapping_mul(0xc2b2ae3d27d4eb4f) >> 32) as u32
    }
    const SLASH: u16 = b'/' as u16;
    let mut window = 0u64;
    let mut repeats = 0u64;
    for (i, unit) in path.encode_utf16().enumerate() {
        let ch = match unit {
            SLASH => b'\\' as u16,
            0xd800..=0xdfff => unit,
            _ => crate::path_keys::case_key_unit(unit),
        };
        repeats = if i > 0 && window as u16 == ch { repeats + 1 } else { 0 };
        window = (window << 16) | u64::from(ch);
        // Keep ASCII letters and digits distinct. Non-ASCII units and runs
        // contribute one bit per word so short or repetitive queries can prune.
        bits[0] |= if ch < 128 { 1 << ((ch as u8).to_ascii_uppercase() & 63) } else { 1 };
        if ch >= 128 || repeats != 0 {
            let h = hash((repeats << 16) | u64::from(ch));
            for (lane, word) in bits.iter_mut().enumerate() {
                *word |= 1 << ((h >> (lane * 8)) & 63);
            }
        }
        if i >= 1 && repeats == 0 { bits[1] |= 1 << (hash(window & 0xffff_ffff) & 63); }
        if i >= 2 { bits[2] |= 1 << (hash(window & 0xffff_ffff_ffff) & 63); }
        if i >= 3 { bits[3] |= 1 << (hash(window) & 63); }
    }
}
fn filter(path: &str, group: Option<&TaskGroup>) -> [u64; 4] {
    let mut bits = [0; 4];
    add_path(&mut bits, path);
    if let Some(group) = group {
        if group.path != path {
            add_path(&mut bits, &group.path);
        }
        for member in &group.members {
            if member != path && member != &group.path {
                add_path(&mut bits, member);
            }
        }
    }
    bits
}

struct RecordIndex {
    ts: i64,
    kind: u32,
    filter: [u64; 4],
}

// Both live and historical rows use this borrowed view. A carrier's summary
// remains a diagnostic, while its segments have independent search indexes.
#[derive(Serialize)]
struct DisplayRow<'a> {
    event: TaskKind,
    ts: f64,
    task_id: &'a str,
    path: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    owner: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    group: Option<&'a TaskGroup>,
    #[serde(skip_serializing_if = "Option::is_none")]
    members: Option<&'a [String]>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    multipart: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_kind: Option<crate::pipeline::FailureKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    success_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    partial_success_count: Option<usize>,
    output_dirs: &'a [PathBuf],
    #[serde(skip_serializing_if = "Option::is_none")]
    failures: Option<[crate::runtime::FailureReport<'a>; 1]>,
}

pub(crate) struct DisplayRecord {
    index: RecordIndex,
    raw: super::scratch::Blob,
}

impl DisplayRecord {
    pub(crate) fn task(task: &TaskEvent, id: &str, segment: Option<&TaskSegment>) -> io::Result<Self> {
        let event = segment.and_then(|row| row.event).unwrap_or(task.event);
        let kind = match event {
            _ if segment.is_none() && task.segments.as_ref().is_some_and(|rows| !rows.is_empty()) => 0,
            TaskKind::ProcessingStarted => 1,
            TaskKind::FailedPassword => 2,
            TaskKind::SuspendedMissingVolume => 3,
            TaskKind::Done | TaskKind::WatchDeduplicated => 4,
            TaskKind::FailedTerminal => 5,
            _ => 0,
        };
        let (path, group, error, error_kind, outputs, counts, failure) = match segment {
            Some(row) => (&row.group.path, Some(&row.group), &row.error, row.error_kind, row.output.as_slice(), None, None),
            None => (&task.path, task.group.as_deref(), &task.error, task.error_kind, task.output.as_slice(), task.counts, task.failure.as_deref()),
        };
        let filter = if kind == 0 { [0; 4] } else { filter(path, group) };
        Self::encode(RecordIndex { ts: task.timestamp(), kind, filter }, &DisplayRow {
            event, ts: task.ts, task_id: id, path, owner: task.owner.as_deref(),
            group: group.filter(|_| segment.is_none()),
            members: segment.map(|row| row.group.members.as_slice()),
            multipart: segment.is_some_and(|row| row.group.multipart),
            error: error.as_deref(), error_kind,
            success_count: counts.map(|counts| counts.success_count),
            partial_success_count: counts.map(|counts| counts.partial_success_count),
            output_dirs: outputs,
            failures: failure.map(|(failure, language)| [crate::runtime::FailureReport::from_failure(failure, *language)]),
        })
    }

    pub(crate) fn diagnostic(
        ts: i64, name: &str, fields: usize,
        write: impl FnOnce(&mut rmp_serde::encode::Compound<'_, &mut super::scratch::Spool,
            rmp_serde::config::StructMapConfig<rmp_serde::config::DefaultConfig>>)
            -> Result<(), rmp_serde::encode::Error>,
    ) -> io::Result<Self> {
        use serde::{ser::SerializeStruct, Serializer};
        let mut raw = super::scratch::Spool::default();
        let mut serializer = rmp_serde::Serializer::new(&mut raw).with_struct_map();
        let mut record = serializer.serialize_struct("Event", 2 + fields).map_err(io::Error::other)?;
        record.serialize_field("event", name).map_err(io::Error::other)?;
        record.serialize_field("ts", &(ts as f64 / 1_000_000.0)).map_err(io::Error::other)?;
        write(&mut record).map_err(io::Error::other)?;
        record.end().map_err(io::Error::other)?;
        Ok(Self { index: RecordIndex { ts, kind: 0, filter: [0; 4] }, raw: raw.finish()? })
    }

    fn encode(index: RecordIndex, payload: &impl Serialize) -> io::Result<Self> {
        let mut raw = super::scratch::Spool::default();
        rmp_serde::encode::write_named(&mut raw, payload).map_err(io::Error::other)?;
        Ok(Self { index, raw: raw.finish()? })
    }

    pub(crate) fn timestamp(&self) -> i64 { self.index.ts }

    pub(crate) fn memory_bytes(&self) -> usize {
        let bytes = match &self.raw {
            super::scratch::Blob::Memory(raw) => raw.capacity(),
            // A mapped record occupies one batch no matter its length.
            super::scratch::Blob::Mapped(_) => super::scratch::MEMORY_BYTES,
        };
        std::mem::size_of::<Self>() + bytes
    }
}

impl Store {
    pub(crate) fn rebuild(path: PathBuf) -> io::Result<Self> {
        let folder = path.with_file_name(format!(
            "{}.store",
            path.file_name().unwrap().to_string_lossy()
        ));
        if let Err(error) = fs::remove_file(&path) {
            if error.kind() != io::ErrorKind::NotFound {
                return Err(error);
            }
        }
        if let Err(error) = fs::remove_dir_all(&folder) {
            if error.kind() != io::ErrorKind::NotFound {
                return Err(error);
            }
        }
        Self::open(path)
    }
    pub(crate) fn open(path: PathBuf) -> io::Result<Self> {
        let folder = path.with_file_name(format!(
            "{}.store",
            path.file_name().unwrap().to_string_lossy()
        ));
        fs::create_dir_all(&folder)?;
        let manifest = match TrackedFile::open_reader(&path) {
            Ok(file) => serde_json::from_reader(std::io::BufReader::new(file))
                .map_err(|e| invalid(&e.to_string()))?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Manifest {
                format: FORMAT,
                ..Manifest::default()
            },
            Err(e) => return Err(e),
        };
        let mut store = Self {
            path,
            folder,
            oldest_history: manifest.runs.iter().map(|run| run.first).min(),
            manifest,
            current: None,
            compressed: Vec::new(),
            obsolete: Vec::new(),
            live: None,
            expired_live: Vec::new(),
        };
        if store.manifest.format != FORMAT {
            return Err(invalid("unsupported display history"));
        }
        // Unpublished files are disposable, not transactions to replay.
        let published: HashSet<_> = store
            .manifest
            .runs
            .iter()
            .chain(store.manifest.live.iter())
            .map(|r| r.name.as_str())
            .collect();
        for item in fs::read_dir(&store.folder)? {
            let item = item?;
            let name = item.file_name();
            let name = name.to_string_lossy();
            let stem = name.rsplit_once('.').map(|p| p.0).unwrap_or("");
            if !published.contains(stem) {
                fs::remove_file(item.path())?;
            }
        }
        if let Some(run) = store.manifest.runs.last() {
            store.current = Some(RunFiles::open(&store.folder, run)?);
        }
        Ok(store)
    }
    fn create_run(prefix: &str) -> Run {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT_RUN: AtomicU64 = AtomicU64::new(0);
        let nonce = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            Ok(time) => time.as_nanos(),
            Err(error) => error.duration().as_nanos() | (1u128 << 127),
        };
        let serial = NEXT_RUN.fetch_add(1, Ordering::Relaxed);
        Run {
            name: format!("{prefix}-{nonce:032x}-{:x}-{serial:x}", std::process::id()),
            ..Run::default()
        }
    }

    // The data handle always advances sequentially. Live index slots may
    // be reused, so only the caller knows where to position the index.
    fn write_record(
        compressed: &mut Vec<u8>, files: &mut RunFiles, slot: u64, row: &DisplayRecord,
    ) -> io::Result<u64> {
        let data = &mut files.data;
        let position = files.end;
        let raw = &row.raw;
        let record = &row.index;
        let (packed_length, raw_length, size) = if raw.len() <= super::scratch::MEMORY_BYTES {
            let packed = compress_block(raw, compressed)?;
            data.write_all(packed)?;
            (packed.len() as u32, raw.len() as u32, packed.len() as u64)
        } else {
            // Zero sizes in the fixed index select a u64 envelope of bounded
            // LZ4 blocks. Publish the index only after the complete record.
            let mut header = [0u8; 24];
            header[..4].copy_from_slice(b"SPDC");
            header[16..24].copy_from_slice(&(raw.len() as u64).to_le_bytes());
            data.write_all(&header)?;
            let mut size = header.len() as u64;
            for block in raw.chunks(RECORD_BLOCK_BYTES) {
                let packed = compress_block(block, compressed)?;
                data.write_all(&(packed.len() as u32).to_le_bytes())?;
                data.write_all(&(block.len() as u32).to_le_bytes())?;
                data.write_all(packed)?;
                size += 8 + packed.len() as u64;
            }
            header[8..16].copy_from_slice(&size.to_le_bytes());
            data.seek(SeekFrom::Start(position))?;
            data.write_all(&header)?;
            data.seek(SeekFrom::Start(position + size))?;
            (0, 0, size)
        };
        let mut bytes = [0; ENTRY_BYTES];
        bytes[..8].copy_from_slice(&record.ts.to_le_bytes());
        bytes[8..16].copy_from_slice(&position.to_le_bytes());
        bytes[16..20].copy_from_slice(&packed_length.to_le_bytes());
        bytes[20..24].copy_from_slice(&raw_length.to_le_bytes());
        bytes[24..28].copy_from_slice(&record.kind.to_le_bytes());
        bytes[28..32].copy_from_slice(&(slot as u32).to_le_bytes());
        for (i, bits) in record.filter.iter().enumerate() {
            bytes[32 + i * 8..40 + i * 8].copy_from_slice(&bits.to_le_bytes());
        }
        files.index.write_all(&bytes)?;
        files.end += size;
        Ok(size)
    }
    pub(crate) fn append(&mut self, record: &DisplayRecord) -> io::Result<()> {
        let ts = record.timestamp();
        if record.index.kind != 0 {
            self.manifest.task_revision += 1;
        }
        let new = self
            .manifest
            .runs
            .last()
            .is_none_or(|r| ts < r.last || ts.div_euclid(DAY_US) != r.last.div_euclid(DAY_US));
        if new {
            let run = Self::create_run("history");
            self.current = Some(RunFiles::open(&self.folder, &run)?);
            self.manifest.runs.push(run);
        }
        let current = self.current.as_mut().unwrap();
        let run = self.manifest.runs.last_mut().unwrap();
        Self::write_record(&mut self.compressed, current, run.count, record)?;
        if run.count == 0 {
            run.first = ts;
            self.oldest_history = Some(self.oldest_history.map_or(ts, |first| first.min(ts)));
        }
        run.last = ts;
        run.count += 1;
        Ok(())
    }
    fn new_live(&self) -> io::Result<(Run, Live)> {
        let mut run = Self::create_run("live");
        run.unordered = true;
        // The first index entry is a commit marker, outside the row range.
        // Zero rejects readers while slots/data are changing; publish installs
        // the manifest's task revision before making that manifest visible.
        run.head = 1;
        run.count = 1;
        let (data, index) = files(&self.folder, &run.name);
        let mut index = open_sparse(&index)?;
        index.write_all(&[0; ENTRY_BYTES])?;
        Ok((
            run,
            Live {
                files: RunFiles { data: open_sparse(&data)?, index, end: 0 },
                rows: HashMap::new(),
                time: BTreeMap::new(),
                free: Vec::new(),
                bytes: 0,
                revision: 0,
            },
        ))
    }
    pub(crate) fn update_live(
        &mut self,
        rows: impl IntoIterator<Item = (Arc<str>, Option<Arc<TaskEvent>>)>,
        reset: bool,
        cutoff: Option<i64>,
    ) -> io::Result<()> {
        let mut changed = false;
        if reset {
            self.live = None;
            if let Some(old) = self.manifest.live.take() {
                self.obsolete.push(old.name);
                changed = true;
            }
        }
        for (id, event) in rows {
            let previous = self.live.as_ref().and_then(|live| live.rows.get(&id))
                .map_or(0, |row| row.group_len);
            let mut next = 0;
            if let Some(event) = event {
                if cutoff.is_some_and(|ts| event.timestamp() <= ts) {
                    self.expired_live.push(Arc::clone(&id));
                } else {
                    let segments = event.segments.as_deref().unwrap_or_default();
                    next = segments.len().max(1);
                    for index in 0..next {
                        let id = segment_id(&id, index);
                        let row = DisplayRecord::task(&event, &id, segments.get(index))?;
                        self.write_live(id, &row, if index == 0 { next } else { 0 })?;
                    }
                    changed = true;
                }
            }
            if let Some(live) = &mut self.live {
                for index in next..previous {
                    changed |= live.remove(&segment_id(&id, index))?.is_some();
                }
            }
        }
        if changed {
            self.manifest.task_revision += 1;
            self.finish_live()?;
        }
        Ok(())
    }

    fn write_live(&mut self, id: Arc<str>, record: &DisplayRecord, group_len: usize) -> io::Result<()> {
        if self.live.is_none() {
            let (run, live) = self.new_live()?;
            if let Some(old) = self.manifest.live.replace(run) {
                self.obsolete.push(old.name);
            }
            self.live = Some(live);
        }
        let live = self.live.as_mut().unwrap();
        let run = self.manifest.live.as_mut().unwrap();
        live.set_revision(0)?;
        let slot = if let Some(row) = live.rows.remove(id.as_ref()) {
            let slot = row.slot;
            live.release_data(row)?;
            slot
        } else {
            live.free.pop().unwrap_or(run.count)
        };
        live.files.index.seek(SeekFrom::Start(slot * ENTRY_BYTES as u64))?;
        let offset = live.files.end;
        let size = Self::write_record(&mut self.compressed, &mut live.files, slot, record)?;
        let stamp = record.timestamp();
        run.count = run.count.max(slot + 1);
        live.bytes += size;
        live.time.insert((stamp, slot), Arc::clone(&id));
        live.rows.insert(id, LiveRow { slot, stamp, offset, size, group_len });
        Ok(())
    }
    fn finish_live(&mut self) -> io::Result<()> {
        let Some(live) = &mut self.live else {
            return Ok(());
        };
        let Some((&(first, _), _)) = live.time.first_key_value() else {
            self.live = None;
            self.obsolete.push(self.manifest.live.take().unwrap().name);
            return Ok(());
        };
        let run = self.manifest.live.as_mut().unwrap();
        run.first = first;
        let (&(last, _), _) = live.time.last_key_value().unwrap();
        run.last = last;
        if live.files.end > (4 * 1024 * 1024).max(live.bytes.saturating_mul(2))
            || run.count > 256.max(live.rows.len() as u64 * 4)
        {
            self.repack_live()?;
        }
        Ok(())
    }
    fn repack_live(&mut self) -> io::Result<()> {
        let (mut run, mut new) = self.new_live()?;
        let old = self.live.as_mut().unwrap();
        let mut buffer = [0u8; 65536];
        for ((ts, _), id) in &old.time {
            let row = &old.rows[id];
            let mut bytes = entry(&mut old.files.index, row.slot)?;
            let position = new.bytes;
            old.files.data.seek(SeekFrom::Start(row.offset))?;
            let mut remaining = row.size;
            while remaining != 0 {
                let count = remaining.min(buffer.len() as u64) as usize;
                old.files.data.read_exact(&mut buffer[..count])?;
                new.files.data.write_all(&buffer[..count])?;
                remaining -= count as u64;
            }
            bytes[8..16].copy_from_slice(&position.to_le_bytes());
            bytes[28..32].copy_from_slice(&(run.count as u32).to_le_bytes());
            new.files.index.write_all(&bytes)?;
            new.time.insert((*ts, run.count), id.clone());
            new.rows.insert(id.clone(), LiveRow {
                slot: run.count,
                stamp: *ts,
                offset: position,
                size: row.size,
                group_len: row.group_len,
            });
            run.count += 1;
            new.bytes += row.size;
        }
        new.files.end = new.bytes;
        let current = self.manifest.live.as_mut().unwrap();
        run.first = current.first;
        run.last = current.last;
        self.obsolete.push(std::mem::replace(current, run).name);
        self.live = Some(new);
        Ok(())
    }
    pub(crate) fn expire(&mut self, cutoff: i64) -> io::Result<Option<i64>> {
        if self.oldest_history.is_some_and(|first| first <= cutoff) {
            self.expire_history(cutoff)?;
            self.oldest_history = self.manifest.runs.iter().map(|run| run.first).min();
        }
        let mut expired = false;
        if let Some(live) = &mut self.live {
            while let Some(((ts, _), id)) = live.time.first_key_value() {
                if *ts > cutoff {
                    break;
                }
                let id = id.clone();
                let removed = live.remove(id.as_ref())?;
                debug_assert!(removed.is_some());
                if removed.is_some_and(|len| len != 0) { self.expired_live.push(id); }
                expired = true;
            }
        }
        if expired {
            self.manifest.task_revision += 1;
            self.finish_live()?;
        }
        let oldest_live = self.live.as_ref().and(self.manifest.live.as_ref()).map(|run| run.first);
        Ok(self.oldest_history.into_iter().chain(oldest_live).min())
    }
    fn expire_history(&mut self, cutoff: i64) -> io::Result<()> {
        let runs = &mut self.manifest.runs;
        for run in runs
            .iter_mut()
            .filter(|run| run.first <= cutoff && run.last > cutoff)
        {
            let (data_path, index_path) = files(&self.folder, &run.name);
            let mut index = open_sparse(&index_path)?;
            let mut lo = run.head;
            let mut hi = run.count;
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                if stamp(&entry(&mut index, mid)?) <= cutoff {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            let first = entry(&mut index, lo)?;
            let data = open_sparse(&data_path)?;
            let start = offset(&entry(&mut index, run.head)?);
            zero(
                &index,
                run.head * ENTRY_BYTES as u64,
                lo * ENTRY_BYTES as u64,
            )?;
            zero(&data, start, offset(&first))?;
            run.head = lo;
            run.first = stamp(&first);
        }
        if runs.last().is_some_and(|run| run.last <= cutoff) {
            self.current = None;
        }
        self.obsolete.extend(
            runs.extract_if(.., |run| run.last <= cutoff)
                .map(|run| run.name),
        );
        if runs.capacity() > 256.max(runs.len().saturating_mul(4)) {
            runs.shrink_to(runs.len().saturating_mul(2));
        }
        if self.current.is_none() {
            if let Some(run) = runs.last() {
                self.current = Some(RunFiles::open(&self.folder, run)?);
            }
        }
        self.manifest.task_revision += 1;
        Ok(())
    }
    pub(crate) fn publish(&mut self) -> io::Result<()> {
        // Keep normal event scratch, but retire capacity from large groups
        // once the writer finishes the batch that needed it.
        if self.compressed.capacity() > REUSABLE_COMPRESS_BYTES {
            self.compressed = Vec::new();
        }
        if let Some(live) = &mut self.live {
            live.set_revision(self.manifest.task_revision)?;
        }
        let temp = self.path.with_file_name(format!(
            "{}.tmp",
            self.path.file_name().unwrap().to_string_lossy()
        ));
        let _publication =
            NativeResourceGuard::register([self.path.clone(), temp.clone()])?;
        let mut file = BufWriter::new(
            fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&temp)?,
        );
        serde_json::to_writer(&mut file, &self.manifest).map_err(|e| invalid(&e.to_string()))?;
        file.flush()?;
        drop(file);
        if let Err(error) = super::atomic_file::replace_once(&temp, &self.path) {
            let _ = fs::remove_file(&temp);
            return Err(error);
        }
        let mut cleanup_error = None;
        // The manifest is committed. A reader can still hold an obsolete run;
        // keep its name for the next publication and retire other runs now.
        self.obsolete.retain(|name| {
            let (data, index) = files(&self.folder, name);
            let mut pending = false;
            for path in [data, index] {
                if let Err(error) = fs::remove_file(path) {
                    if error.kind() != io::ErrorKind::NotFound {
                        cleanup_error.get_or_insert(error);
                        pending = true;
                    }
                }
            }
            pending
        });
        if self.obsolete.capacity() > 256.max(self.obsolete.len().saturating_mul(4)) {
            self.obsolete.shrink_to(self.obsolete.len().saturating_mul(2));
        }
        cleanup_error.map_or(Ok(()), Err)
    }
}
