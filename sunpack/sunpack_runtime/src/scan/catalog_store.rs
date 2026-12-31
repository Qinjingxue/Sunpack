//! Disposable filename cache. Reuses the Watch journal writer on a separate stream.
use crate::postprocess::FileBaseline;
use super::catalog::{CatalogInput, CatalogRowView, NativeWatchObservation, ScopeCatalog};
use super::directory::DirectoryEntryRecord;
use crate::io::scratch::Spool;
use crate::path_keys::path_key;
use crate::wal::{self, Kind};
use crate::watch_journal::{JournalSegment, NativeJournalStream};
use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Serialize, Deserialize)]
pub(super) struct Stamp {
    pub identity: crate::filesystem::ObjectId,
    pub depth: Option<usize>,
    pub excluded: super::scope::ExcludedSubtrees,
    pub cursor: (String, u64, i64),
}
#[derive(Deserialize)]
struct Delta {
    pub scope: String,
    pub removed: Vec<String>,
    pub rows: Vec<StoredRow>,
    pub stamp: Option<Stamp>,
}
// The catalog is a private, versioned MessagePack stream. Serialize a fixed
// sequence and never duplicate an accepted generation in an output snapshot.
// A later ordinary observation can diverge from the original output receipt.
#[derive(Serialize, Deserialize)]
struct StoredRow {
    path: String,
    is_dir: bool,
    size: Option<u64>,
    mtime_ns: Option<u64>,
    observed: Option<FileBaseline>,
    generated: Option<FileBaseline>,
    shared: bool,
}

impl Serialize for CatalogRowView<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let Self(key, row, generated) = *self;
        let observed = row.observation.as_ref().map(|o| o.baseline);
        let shared = observed.is_some() && observed.as_ref() == generated;
        StoredRow {
            path: row.path(key), is_dir: row.is_dir(), size: row.size(), mtime_ns: row.mtime_ns(),
            observed, generated: if shared { None } else { generated.copied() }, shared,
        }.serialize(serializer)
    }
}

impl StoredRow {
    fn insert(self, catalog: &mut ScopeCatalog) {
        let key: Arc<str> = Arc::from(path_key(&self.path));
        catalog.insert_row(Arc::clone(&key), DirectoryEntryRecord {
            path: self.path,
            is_dir: self.is_dir,
            size: self.size,
            mtime_ns: self.mtime_ns,
            ..DirectoryEntryRecord::default()
        }, CatalogInput::Replay(self.observed.map(|baseline| Box::new(NativeWatchObservation {
            baseline, quiet: Default::default(),
        }))));
        let generated = if self.shared { self.observed } else { self.generated };
        if let Some(baseline) = generated {
            catalog.set_generated(&key, baseline);
        } else {
            catalog.generated.remove(key.as_ref());
        }
    }
}
#[derive(Serialize)]
pub(super) struct DeltaView<'a> {
    pub scope: &'a str,
    pub removed: &'a [String],
    pub rows: Vec<CatalogRowView<'a>>,
    pub stamp: Option<Stamp>,
}
const BATCH_BYTES: usize = 256 * 1024;
const BATCH_DELTAS: usize = 64;
const MIN_CHECKPOINT_BYTES: u64 = 4 * 1024 * 1024;
const MAX_WAL_BYTES: u64 = 64 * 1024 * 1024;
#[derive(Deserialize)]
struct Snapshot {
    stamps: HashMap<String, Stamp>,
    rows: HashMap<String, ScopeInput>,
}

struct ScopeInput(ScopeCatalog);
impl<'de> Deserialize<'de> for ScopeInput {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = ScopeInput;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("catalog rows")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut catalog = ScopeCatalog::default();
                while let Some(row) = seq.next_element::<StoredRow>()? {
                    row.insert(&mut catalog);
                }
                Ok(ScopeInput(catalog))
            }
        }
        deserializer.deserialize_seq(Visitor)
    }
}

pub(super) struct CatalogStore {
    folder: PathBuf,
    segment: Arc<JournalSegment>,
    handle: Option<NativeJournalStream>,
    seq: u64,
    edits: usize,
    wal_bytes: u64,
    snapshot_bytes: u64,
    pending: Spool,
    pending_deltas: usize,
    pub stamps: HashMap<String, Stamp>,
    // Drop after the writer handle. Windows also removes this file on a crash.
    _ownership: File,
}
impl CatalogStore {
    pub fn open(folder: &Path, catalogs: &mut HashMap<String, ScopeCatalog>) -> io::Result<Self> {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_DELETE_ON_CLOSE;
        fs::create_dir_all(folder)?;
        let ownership = fs::OpenOptions::new()
            .read(true).write(true).create(true)
            .share_mode(0).custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
            .open(folder.join("catalog.lock"))?;
        // Only the owner may touch a checkpoint interrupted before publication.
        let _ = fs::remove_file(folder.join("catalog.snapshot.bin.tmp"));
        let mut store = Self {
            folder: folder.to_owned(),
            segment: Arc::new(JournalSegment { start: 1, path: folder.join("catalog.wal.bin") }),
            handle: None,
            seq: 0,
            edits: 0,
            wal_bytes: 0,
            snapshot_bytes: 0,
            pending: Spool::default(),
            pending_deltas: 0,
            stamps: HashMap::new(),
            _ownership: ownership,
        };
        let load = (|| -> io::Result<()> {
            let snapshot = folder.join("catalog.snapshot.bin");
            if snapshot.exists() {
                store.snapshot_bytes = fs::metadata(&snapshot)?.len();
                let (seq, snapshot): (_, Snapshot) =
                    wal::read_snapshot(File::open(snapshot)?, Kind::CatalogSnapshot)?;
                store.seq = seq;
                store.stamps = snapshot.stamps;
                catalogs.extend(
                    snapshot
                        .rows
                        .into_iter()
                        .map(|(scope, rows)| (scope, rows.0)),
                );
            }
            let wal = &store.segment.path;
            if wal.exists() {
                store.wal_bytes = fs::metadata(wal)?.len();
                let mut reader = wal::Reader::new(File::open(wal)?, Kind::CatalogWal)?;
                while let Some(transaction) = reader.next(Some(store.seq))? {
                    let seq = transaction.seq;
                    let deltas: Vec<Delta> = wal::decode(transaction.payload)?;
                    if deltas.is_empty() {
                        return Err(wal::invalid("empty catalog transaction"));
                    }
                    if store.seq.checked_add(1) != Some(seq) {
                        return Err(wal::invalid("catalog WAL gap"));
                    }
                    for delta in deltas {
                        store.edits += delta.rows.len() + delta.removed.len() + 1;
                        let catalog = catalogs.entry(delta.scope.clone()).or_default();
                        catalog.remove_many(delta.removed.iter().map(String::as_str));
                        for row in delta.rows {
                            row.insert(catalog);
                        }
                        if let Some(stamp) = delta.stamp {
                            store.stamps.insert(delta.scope, stamp);
                        }
                    }
                    store.seq = seq;
                }
                if reader.torn {
                    return Err(wal::invalid("torn catalog WAL"));
                }
            }
            Ok(())
        })();
        if load.is_err() {
            // A cache never controls the task WAL. Discard it as a unit.
            catalogs.clear();
            store.stamps.clear();
            store.seq = 0;
            store.edits = 0;
            store.wal_bytes = 0;
            store.snapshot_bytes = 0;
            for path in [&folder.join("catalog.snapshot.bin"), &store.segment.path] {
                if path.exists() {
                    fs::remove_file(path)?;
                }
            }
        } else if store.snapshot_bytes != 0 && store.edits == 0 {
            // Successful replay proved that every complete transaction was
            // already covered. Do not rewrite an unchanged snapshot to retire it.
            if fs::remove_file(&store.segment.path).is_ok() {
                store.wal_bytes = 0;
            }
        }
        store.handle = Some(NativeJournalStream::open(
            store.segment.path.to_string_lossy().into_owned(), store.seq,
        )?);
        Ok(store)
    }
    pub fn append(&mut self, delta: DeltaView<'_>) -> io::Result<()> {
        let previous_end = self.pending.len();
        if self.pending_deltas == 0 {
            // One array32 header allows borrowed deltas to be encoded in place.
            self.pending.write_all(&[0xdd, 0, 0, 0, 0])?;
        }
        if let Err(error) = rmp_serde::encode::write(&mut self.pending, &delta) {
            self.pending.truncate(previous_end)?;
            return Err(wal::invalid(error));
        }
        self.edits += delta.rows.len() + delta.removed.len() + 1;
        let cursor_barrier = delta.stamp.is_some();
        if let Some(stamp) = delta.stamp {
            self.stamps.insert(delta.scope.to_owned(), stamp);
        }
        self.pending_deltas += 1;
        if cursor_barrier
            || self.pending_deltas >= BATCH_DELTAS
            || self.pending.len() >= BATCH_BYTES as u64
        {
            self.commit()?;
        }
        Ok(())
    }
    pub fn commit(&mut self) -> io::Result<()> {
        if self.pending_deltas == 0 {
            return Ok(());
        }
        self.pending.seek(SeekFrom::Start(1))?;
        self.pending
            .write_all(&(self.pending_deltas as u32).to_be_bytes())?;
        let bytes = std::mem::take(&mut self.pending).finish()?;
        let next = self.seq + 1;
        let written = self
            .handle
            .as_ref()
            .ok_or_else(|| io::Error::other("catalog stream is closed"))?
            .append_catalog(Arc::clone(&self.segment), next, bytes)?;
        self.wal_bytes = self.wal_bytes.saturating_add(written);
        self.seq = next;
        self.pending_deltas = 0;
        Ok(())
    }
    pub fn flush(&mut self) -> io::Result<()> {
        self.commit()?;
        if let Some(handle) = &self.handle { handle.request_flush(self.seq)?.wait()?; }
        Ok(())
    }
    pub fn checkpoint(&mut self, catalogs: &HashMap<String, ScopeCatalog>, reopen: bool) -> io::Result<()> {
        if self.edits == 0 {
            return Ok(());
        }
        self.commit()?;
        let flushed = self.handle
            .as_ref()
            .ok_or_else(|| io::Error::other("catalog stream is closed"))?
            .request_flush(self.seq)?;
        #[derive(Serialize)]
        struct View<'a> {
            stamps: &'a HashMap<String, Stamp>,
            rows: CatalogRows<'a>,
        }
        let view = View {
            stamps: &self.stamps,
            rows: CatalogRows(catalogs),
        };
        let temp = self.folder.join("catalog.snapshot.bin.tmp");
        let snapshot = (|| {
            let mut file = File::create(&temp)?;
            let bytes = wal::write_snapshot(&mut file, Kind::CatalogSnapshot, self.seq, |out| {
                rmp_serde::encode::write(out, &view).map_err(wal::invalid)
            })?;
            file.sync_all()?;
            drop(file);
            // Publish only after the older WAL is durable. Serialization and
            // the file flush can run alongside the journal writer's flush.
            flushed.wait()?;
            crate::io::atomic_file::move_replace(&temp, &self.folder.join("catalog.snapshot.bin"))?;
            Ok::<_, io::Error>(bytes)
        })();
        if snapshot.is_err() { let _ = fs::remove_file(&temp); }
        let snapshot_bytes = snapshot?;
        if let Some(handle) = self.handle.take() {
            handle.close()?;
        }
        let wal = &self.segment.path;
        if let Err(error) = fs::remove_file(wal) {
            if error.kind() != io::ErrorKind::NotFound { return Err(error); }
        }
        if reopen {
            self.handle = Some(NativeJournalStream::open(wal.to_string_lossy().into_owned(), self.seq)?);
        }
        self.edits = 0;
        self.wal_bytes = 0;
        self.snapshot_bytes = snapshot_bytes;
        Ok(())
    }
    pub fn mark_rebuilt(&mut self) {
        self.edits += 1;
    }
    pub fn checkpoint_due(&self, idle: bool) -> bool {
        self.wal_bytes >= MAX_WAL_BYTES
            || (idle
                && self.edits >= 1024
                && self.wal_bytes >= self.snapshot_bytes.max(MIN_CHECKPOINT_BYTES))
    }
}

impl Drop for CatalogStore {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            // The writer must release its stream before another owner loads
            // and retires the WAL. Drop of a bare stream queues this asynchronously.
            let _ = handle.close();
        }
    }
}

// Stream the existing maps without a second O(N) collection of row pointers.
struct CatalogRows<'a>(&'a HashMap<String, ScopeCatalog>);
impl Serialize for CatalogRows<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map =
            serializer.serialize_map(Some(self.0.len() - usize::from(self.0.contains_key(""))))?;
        for (scope, table) in self.0.iter().filter(|(key, _)| !key.is_empty()) {
            map.serialize_entry(scope, &ScopeRows(table))?;
        }
        map.end()
    }
}
struct ScopeRows<'a>(&'a ScopeCatalog);
impl Serialize for ScopeRows<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut rows = serializer.serialize_seq(Some(self.0.persistent_len))?;
        let mut generated = self.0.generated.iter().peekable();
        for (key, row) in self.0.rows.iter().filter(|(_, row)| row.persistent()) {
            while generated.peek().is_some_and(|(candidate, _)| *candidate < key) {
                generated.next();
            }
            let baseline = generated.next_if(|(candidate, _)| *candidate == key).map(|(_, baseline)| baseline);
            rows.serialize_element(&CatalogRowView(key, row, baseline))?;
        }
        rows.end()
    }
}
#[cfg(test)]
#[path = "../../tests/unit/scan/catalog_store/tests.rs"]
mod tests;
