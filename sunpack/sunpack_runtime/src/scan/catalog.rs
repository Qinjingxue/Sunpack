//! Compact resident rows. Accepted file baselines are durable; scan anchors are disposable.
use super::directory::DirectoryEntryRecord;
use crate::analysis_native::volume_anchor::CheapAnchorCell;
use serde::ser::SerializeMap;
use serde::Serialize;
use std::collections::{hash_map::Entry, BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;

const DIRECTORY: u8 = 1;
const HAS_SIZE: u8 = 2;
const HAS_MTIME: u8 = 4;
const TRANSIENT: u8 = 8;
const READY_MEMBER: u8 = 16;
// Scratch bit under the catalog lock. Never serialized or used outside reconciliation.
const UNSEEN: u8 = 32;

#[derive(Clone, Eq, PartialEq)]
enum FileId {
    Usn { bytes: [u8; 16], len: u8 },
    Other(Box<str>),
}

impl Serialize for FileId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.text(&mut [0; 32]))
    }
}

impl<'de> serde::Deserialize<'de> for FileId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = FileId;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("file identifier")
            }
            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<FileId, E> {
                Ok(FileId::new(value))
            }
        }
        deserializer.deserialize_str(Visitor)
    }
}

impl FileId {
    fn new(value: &str) -> Self {
        if matches!(value.len(), 16 | 32)
            && value
                .bytes()
                .all(|ch| ch.is_ascii_digit() || (b'a'..=b'f').contains(&ch))
        {
            let mut bytes = [0; 16];
            for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
                let digit = |ch: u8| {
                    if ch <= b'9' {
                        ch - b'0'
                    } else {
                        ch - b'a' + 10
                    }
                };
                bytes[index] = digit(pair[0]) * 16 + digit(pair[1]);
            }
            Self::Usn {
                bytes,
                len: (value.len() / 2) as u8,
            }
        } else {
            Self::Other(value.into())
        }
    }
    fn text<'a>(&'a self, buffer: &'a mut [u8; 32]) -> &'a str {
        match self {
            Self::Other(value) => value,
            Self::Usn { bytes, len } => {
                const HEX: &[u8] = b"0123456789abcdef";
                let text = &mut buffer[..usize::from(*len) * 2];
                for (pair, byte) in text.chunks_exact_mut(2).zip(bytes) {
                    pair[0] = HEX[(byte >> 4) as usize];
                    pair[1] = HEX[(byte & 15) as usize];
                }
                std::str::from_utf8(text).unwrap()
            }
        }
    }
}

// Only the learned state survives admission. The sample window stays with
// the active writer and is released when the activity ends.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct QuietSummary {
    pub seconds: f64,
    pub cadence: f64,
    pub tentative: f64,
    pub last: Option<f64>,
}

impl QuietSummary {
    pub(crate) fn end_phase(&mut self) {
        self.tentative = 0.0;
        self.last = None;
    }
}

/// Accepted-event metadata, independent of a newer directory scan.
#[derive(Clone, PartialEq, Serialize, serde::Deserialize)]
pub(crate) struct NativeWatchObservation {
    // Accepted-event metadata must survive a newer scan until admission. It is
    // a different version from the directory view, not a second directory row.
    pub size: u64,
    pub mtime: f64,
    file_id: FileId,
    pub change_usn: i64,
    #[serde(skip)]
    pub quiet: QuietSummary,
}

impl NativeWatchObservation {
    pub(crate) fn file_id(&self) -> String {
        self.file_id.text(&mut [0; 32]).to_owned()
    }

    pub(super) fn physical_id(&self) -> Option<[u8; 16]> {
        let FileId::Usn { mut bytes, len } = self.file_id else { return None; };
        // USN text prints the little-endian identifier most significant byte first.
        bytes[..usize::from(len)].reverse();
        Some(bytes)
    }

    fn new(size: u64, mtime: f64, file_id: FileId, change_usn: i64) -> Self {
        Self {
            size,
            mtime,
            file_id,
            change_usn,
            quiet: QuietSummary::default(),
        }
    }
    fn update(&mut self, size: u64, mtime: f64, file_id: FileId, change_usn: i64) {
        self.size = size;
        self.mtime = mtime;
        self.file_id = file_id;
        self.change_usn = change_usn;
    }
}

#[derive(Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub(super) struct GeneratedBaseline {
    size: u64,
    mtime: f64,
    file_id: FileId,
    pub(super) usn: i64,
}

impl GeneratedBaseline {
    pub(super) fn new(size: u64, mtime: f64, id: &str, usn: i64) -> Self {
        Self { size, mtime, file_id: FileId::new(id), usn }
    }

    pub(super) fn observation(&self) -> NativeWatchObservation {
        NativeWatchObservation::new(self.size, self.mtime, self.file_id.clone(), self.usn)
    }

    pub(super) fn source_changed(&self, current: &crate::postprocess::WatchCandidateRow) -> bool {
        crate::postprocess::watch_source_changed(
            self.size, self.mtime, self.file_id.text(&mut [0; 32]), self.usn, current,
        )
    }
}

pub(super) struct CatalogRow {
    parent: Arc<str>,
    name: Box<str>,
    size: u64,
    mtime_ns: u64,
    flags: u8,
    pub cheap_anchor: Option<CheapAnchorCell>,
    pub observation: Option<Box<NativeWatchObservation>>,
}

impl CatalogRow {
    pub fn name(&self) -> &str { &self.name }

    pub fn remember_observation(
        &mut self,
        size: u64,
        mtime: f64,
        file_id: &str,
        change_usn: i64,
        phase_boundary: bool,
    ) -> bool {
        let file_id = FileId::new(file_id);
        let unchanged = self.observation.as_ref().is_some_and(|old| {
            old.size == size
                && old.mtime == mtime
                && old.change_usn == change_usn
                && old.file_id == file_id
        });
        if !unchanged {
            self.cheap_anchor = None;
            crate::io::reader::invalidate_reader_path(|| self.path());
        }
        let observation = match self.observation.as_mut() {
            Some(observation) => {
                observation.update(size, mtime, file_id, change_usn);
                observation
            }
            None => self.observation.insert(Box::new(NativeWatchObservation::new(
                size, mtime, file_id, change_usn,
            ))),
        };
        if phase_boundary {
            observation.quiet.end_phase();
        }
        !unchanged
    }
    pub fn path(&self) -> String {
        let mut path = String::with_capacity(self.parent.len() + self.name.len());
        path.push_str(&self.parent);
        path.push_str(&self.name);
        path
    }
    pub fn matches_path(&self, path: &str) -> bool {
        path.strip_prefix(self.parent.as_ref()) == Some(self.name.as_ref())
    }
    pub fn is_dir(&self) -> bool {
        self.flags & DIRECTORY != 0
    }
    pub fn persistent(&self) -> bool {
        self.flags & TRANSIENT == 0
    }
    pub fn size(&self) -> Option<u64> {
        (self.flags & HAS_SIZE != 0).then_some(self.size)
    }
    pub fn mtime_ns(&self) -> Option<u64> {
        (self.flags & HAS_MTIME != 0).then_some(self.mtime_ns)
    }
    pub fn unseen(&self) -> bool {
        self.flags & UNSEEN != 0
    }
    pub fn same_entry(&self, record: &DirectoryEntryRecord) -> bool {
        self.persistent() && self.is_dir() == record.is_dir && self.matches_path(&record.path)
    }
    fn metadata_flags(record: &DirectoryEntryRecord) -> u8 {
        (u8::from(record.is_dir) * DIRECTORY)
            | (u8::from(record.size.is_some()) * HAS_SIZE)
            | (u8::from(record.mtime_ns.is_some()) * HAS_MTIME)
    }
    // Called only for the same persistent name and type. Refreshing the
    // metadata also clears the scan mark without touching the ready revision.
    pub fn refresh(&mut self, record: &DirectoryEntryRecord, input: CatalogInput) -> bool {
        let changed = self.size() != record.size || self.mtime_ns() != record.mtime_ns;
        if let CatalogInput::Replay(saved) = input {
            self.observation = saved;
        } else if changed {
            self.cheap_anchor = None;
            crate::io::reader::invalidate_reader_path(|| &record.path);
        }
        self.size = record.size.unwrap_or(0);
        self.mtime_ns = record.mtime_ns.unwrap_or(0);
        self.flags = (self.flags & READY_MEMBER) | Self::metadata_flags(record);
        changed
    }
    pub fn record(&self) -> DirectoryEntryRecord {
        DirectoryEntryRecord {
            path: self.path(),
            is_dir: self.is_dir(),
            size: self.size(),
            mtime_ns: self.mtime_ns(),
            relation_member_eligible: false,
            relation_anchor: None,
        }
    }
}

pub(super) struct CatalogRowView<'a>(pub &'a CatalogRow, pub Option<&'a GeneratedBaseline>);

impl Serialize for CatalogRowView<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let Self(row, generated) = *self;
        let len = 4 + usize::from(row.observation.is_some()) + usize::from(generated.is_some());
        let mut map = serializer.serialize_map(Some(len))?;
        map.serialize_entry("path", &row.path())?;
        map.serialize_entry("is_dir", &row.is_dir())?;
        map.serialize_entry("size", &row.size())?;
        map.serialize_entry("mtime_ns", &row.mtime_ns())?;
        if let Some(o) = &row.observation {
            map.serialize_entry("observed", o)?;
        }
        if let Some(baseline) = generated {
            map.serialize_entry("generated", baseline)?;
        }
        map.end()
    }
}

enum BucketRows {
    One(Arc<str>),
    Many(Vec<Arc<str>>),
}
impl BucketRows {
    pub fn iter(&self) -> std::slice::Iter<'_, Arc<str>> {
        match self {
            Self::One(key) => std::slice::from_ref(key).iter(),
            Self::Many(keys) => keys.iter(),
        }
    }
    fn push(&mut self, key: Arc<str>) {
        match self {
            Self::One(first) => *self = Self::Many(vec![Arc::clone(first), key]),
            Self::Many(keys) => keys.push(key),
        }
    }
    fn retain(&mut self, mut keep: impl FnMut(&Arc<str>) -> bool) -> bool {
        match self {
            Self::One(first) => !keep(first),
            Self::Many(keys) => {
                keys.retain(|value| keep(value));
                if keys.is_empty() {
                    return true;
                }
                if keys.len() == 1 {
                    *self = Self::One(keys.pop().unwrap());
                } else if keys.capacity() > keys.len().saturating_mul(2).max(4) {
                    keys.shrink_to_fit();
                }
                false
            }
        }
    }
}

pub(super) struct CatalogBucket {
    rows: BucketRows,
    pub ready_revision: u64,
}
static NEXT_REVISION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
pub(crate) fn current_revision() -> u64 {
    NEXT_REVISION.load(std::sync::atomic::Ordering::Relaxed) - 1
}
fn next_revision() -> u64 {
    NEXT_REVISION.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}
impl CatalogBucket {
    fn new(key: Arc<str>) -> Self {
        Self { rows: BucketRows::One(key), ready_revision: 0 }
    }
    pub fn iter(&self) -> std::slice::Iter<'_, Arc<str>> { self.rows.iter() }
    fn advance(&mut self) { self.ready_revision = next_revision(); }
}

#[derive(Default)]
pub(super) struct ScopeCatalog {
    pub rows: BTreeMap<Arc<str>, CatalogRow>,
    pub generated: BTreeMap<Arc<str>, GeneratedBaseline>,
    pub buckets: HashMap<Box<str>, CatalogBucket>,
    parents: HashSet<Arc<str>>,
    pub persistent_len: usize,
}

pub(crate) fn catalog_stem(path: &str) -> String {
    crate::path_keys::case_key(catalog_stem_source(path))
}

pub(crate) fn catalog_stem_into(path: &str, stem: &mut String) {
    crate::path_keys::case_key_into(catalog_stem_source(path), stem);
}

fn catalog_stem_source(path: &str) -> &str {
    let name = Path::new(path).file_name().and_then(|name| name.to_str()).unwrap_or_default();
    crate::relations::first_dot_stem(name)
}

pub(super) enum CatalogInput {
    Scan,
    Transient,
    // Snapshot and WAL rows replace the entire saved observation, even when absent.
    Replay(Option<Box<NativeWatchObservation>>),
}

impl ScopeCatalog {
    pub fn rows_at_or_under(&self, key: &str) -> impl Iterator<Item = (&Arc<str>, &CatalogRow)> {
        use std::ops::Bound::{Excluded, Included};
        let descendants = crate::path_keys::descendant_key_range(key);
        let first = if key == descendants.start {
            Excluded(descendants.start.as_str())
        } else {
            Included(descendants.start.as_str())
        };
        self.rows.get_key_value(key).into_iter()
            .chain(self.rows.range::<str, _>((first, Excluded(descendants.end.as_str()))))
    }

    // The caller trims the trailing separator, so the exact key and its
    // descendants are disjoint. Re-mark the entire range even after an
    // interrupted scan. A failed enumeration never sweeps its range.
    pub fn begin_reconciliation(&mut self, key: &str) -> bool {
        use std::ops::Bound::{Excluded, Included};
        if self.rows.is_empty() { return false; }
        debug_assert!(!key.ends_with('\\'));
        let mut any = false;
        if let Some(row) = self.rows.get_mut(key) {
            row.flags |= UNSEEN;
            any = true;
        }
        let range = crate::path_keys::descendant_key_range(key);
        for (_, row) in self.rows.range_mut::<str, _>((Included(range.start.as_str()), Excluded(range.end.as_str()))) {
            row.flags |= UNSEEN;
            any = true;
        }
        any
    }

    pub fn set_generated(&mut self, key: &str, baseline: GeneratedBaseline) {
        let (stored_key, _) = self.rows.get_key_value(key).expect("generated catalog row");
        self.generated.insert(Arc::clone(stored_key), baseline);
    }

    pub fn generated_keys_under(&self, mut key: String) -> impl Iterator<Item = &Arc<str>> {
        use std::ops::Bound::{Included, Unbounded};
        let exact = if key.ends_with('\\') {
            None
        } else {
            let exact = self.generated.get_key_value(key.as_str()).map(|(key, _)| key);
            key.push('\\');
            exact
        };
        exact.into_iter().chain(self.generated.range::<str, _>((Included(key.as_str()), Unbounded))
            .map(|(candidate, _)| candidate)
            .take_while(move |candidate| candidate.starts_with(&key)))
    }

    pub fn row_view(&self, key: &str) -> Option<CatalogRowView<'_>> {
        self.rows.get(key).map(|row| CatalogRowView(row, self.generated.get(key)))
    }

    pub fn invalidate_member(&mut self, key: &str, sealed_empty: bool) {
        self.generated.remove(key);
        let Some(row) = self.rows.get_mut(key) else { return; };
        row.flags &= !READY_MEMBER;
        // No admission follows a writer-excluding open of an empty file.
        // Keep persistent inventory, but retire the old generation now.
        if sealed_empty {
            if row.persistent() {
                row.observation = None;
                row.cheap_anchor = None;
            } else {
                self.remove(key);
            }
        }
    }

    // A new pathname or a changed generation becomes a dependency only
    // when the existing Watch admission has accepted it as ready.
    pub fn admit_member(&mut self, key: &str, newly_available: bool, quiet: Option<QuietSummary>) -> bool {
        let Some(row) = self.rows.get_mut(key) else { return false; };
        if !row.persistent() {
            self.remove(key);
            return false;
        }
        if let (Some(observation), Some(summary)) = (row.observation.as_mut(), quiet) {
            observation.quiet = summary;
        }
        if row.flags & (DIRECTORY | READY_MEMBER) != 0 { return false; }
        row.flags |= READY_MEMBER;
        if !newly_available { return false; }
        let stem = catalog_stem(row.name());
        self.buckets.get_mut(stem.as_str()).expect("indexed file").advance();
        true
    }

    pub fn insert_row(&mut self, key: Arc<str>, record: DirectoryEntryRecord, input: CatalogInput) {
        use std::collections::btree_map::Entry as RowEntry;
        let transient = matches!(input, CatalogInput::Transient);
        let flags = CatalogRow::metadata_flags(&record) | (u8::from(transient) * TRANSIENT);
        let mut reuse_indexes = false;
        let mut ready = 0;
        let mut observation = None;
        let slot = match self.rows.entry(key) {
            RowEntry::Vacant(slot) => slot,
            RowEntry::Occupied(mut slot) => {
                let old = slot.get_mut();
                reuse_indexes = !transient && old.persistent() && old.is_dir() == record.is_dir;
                if reuse_indexes && old.matches_path(&record.path) {
                    old.refresh(&record, input);
                    return;
                }
                let (key, mut old) = slot.remove_entry();
                observation = old.observation.take();
                if reuse_indexes {
                    ready = old.flags & READY_MEMBER;
                    self.release_parent(&old);
                } else {
                    self.remove_indexes(&key, &old, None);
                }
                let RowEntry::Vacant(slot) = self.rows.entry(key) else { unreachable!() };
                slot
            }
        };
        if let CatalogInput::Replay(saved) = input { observation = saved; }
        let split = record.path.rfind(['\\', '/']).map_or(0, |index| index + 1);
        let (parent, name) = record.path.split_at(split);
        let parent = if let Some(value) = self.parents.get(parent) {
            Arc::clone(value)
        } else {
            let value: Arc<str> = Arc::from(parent);
            self.parents.insert(Arc::clone(&value));
            value
        };
        if !transient && !reuse_indexes {
            self.persistent_len += 1;
            if !record.is_dir {
                let stem = catalog_stem(name).into_boxed_str();
                let key = Arc::clone(slot.key());
                match self.buckets.entry(stem) {
                    Entry::Occupied(mut bucket) => bucket.get_mut().rows.push(key),
                    Entry::Vacant(bucket) => { bucket.insert(CatalogBucket::new(key)); }
                }
            }
        }
        slot.insert(CatalogRow {
            parent,
            name: name.into(),
            size: record.size.unwrap_or(0),
            mtime_ns: record.mtime_ns.unwrap_or(0),
            flags: flags | ready,
            observation,
            cheap_anchor: None,
        });
    }
    fn remove_indexes(&mut self, key: &str, row: &CatalogRow, dirty: Option<&mut HashSet<String>>) {
        if row.persistent() {
            self.persistent_len -= 1;
            if !row.is_dir() {
                let stem = catalog_stem(&row.name);
                if let Some(bucket) = self.buckets.get_mut(stem.as_str()) {
                    if row.flags & READY_MEMBER != 0 {
                        bucket.advance();
                    }
                    if let Some(dirty) = dirty.filter(|_| matches!(&bucket.rows, BucketRows::Many(_))) {
                        dirty.insert(stem);
                    } else if bucket.rows.retain(|value| value.as_ref() != key) {
                        self.buckets.remove(stem.as_str());
                    }
                }
            }
        }
        self.release_parent(row);
    }
    fn release_parent(&mut self, row: &CatalogRow) {
        if Arc::strong_count(&row.parent) == 2 {
            self.parents.remove(row.parent.as_ref());
        }
    }
    pub fn remove(&mut self, key: &str) {
        self.remove_many(std::iter::once(key));
    }
    pub fn remove_many<'a>(&mut self, keys: impl IntoIterator<Item = &'a str>) {
        let mut keys = keys.into_iter().peekable();
        let Some(first) = keys.next() else { return; };
        let batch = keys.peek().is_some();
        let mut dirty = HashSet::new();
        for key in std::iter::once(first).chain(keys) {
            if let Some(row) = self.rows.remove(key) {
                self.generated.remove(key);
                self.remove_indexes(key, &row, batch.then_some(&mut dirty));
            }
        }
        for stem in dirty {
            if self
                .buckets
                .get_mut(stem.as_str())
                .is_some_and(|bucket| bucket.rows.retain(|key| self.rows.contains_key(key)))
            {
                self.buckets.remove(stem.as_str());
            }
        }
    }
    pub fn trim_capacity(&mut self) {
        if self.buckets.is_empty() {
            self.buckets = HashMap::new();
        } else if self.buckets.capacity() > self.buckets.len().saturating_mul(2).max(16) {
            self.buckets.shrink_to_fit();
        }
        if self.parents.is_empty() {
            self.parents = HashSet::new();
        } else if self.parents.capacity() > self.parents.len().saturating_mul(2).max(16) {
            self.parents.shrink_to_fit();
        }
    }

}

#[cfg(test)]
#[path = "../../tests/unit/scan/catalog/tests.rs"]
mod tests;
