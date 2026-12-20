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

#[derive(Clone, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(from = "String", into = "String")]
enum FileId {
    Usn { bytes: [u8; 16], len: u8 },
    Other(Box<str>),
}

impl From<String> for FileId {
    fn from(value: String) -> Self { Self::new(&value) }
}

impl From<FileId> for String {
    fn from(value: FileId) -> Self { value.text() }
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
    fn text(&self) -> String {
        match self {
            Self::Other(value) => value.to_string(),
            Self::Usn { bytes, len } => {
                const HEX: &[u8] = b"0123456789abcdef";
                let mut text = String::with_capacity(*len as usize * 2);
                for byte in &bytes[..*len as usize] {
                    text.push(HEX[(byte >> 4) as usize] as char);
                    text.push(HEX[(byte & 15) as usize] as char);
                }
                text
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
#[derive(Clone, PartialEq)]
pub(crate) struct NativeWatchObservation {
    // Accepted-event metadata must survive a newer scan until admission. It is
    // a different version from the directory view, not a second directory row.
    pub size: u64,
    pub mtime: f64,
    file_id: FileId,
    pub change_usn: i64,
    pub quiet: QuietSummary,
}

impl NativeWatchObservation {
    pub(crate) fn file_id(&self) -> String {
        self.file_id.text()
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
            self.size, self.mtime, &self.file_id.text(), self.usn, current,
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
            crate::io::reader::invalidate_reader_path(Path::new(&self.path()));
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
    pub fn matches(&self, record: &DirectoryEntryRecord) -> bool {
        self.persistent()
            && self.is_dir() == record.is_dir
            && self.size() == record.size
            && self.mtime_ns() == record.mtime_ns
            && self.matches_path(&record.path)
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
            map.serialize_entry("observed", &(o.size, o.mtime, o.file_id(), o.change_usn))?;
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
    fn remove(&mut self, key: &str) -> bool {
        self.retain(|value| value.as_ref() != key)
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
    fn push(&mut self, key: Arc<str>) { self.rows.push(key); }
    fn remove(&mut self, key: &str) -> bool { self.rows.remove(key) }
    fn retain(&mut self, keep: impl FnMut(&Arc<str>) -> bool) -> bool { self.rows.retain(keep) }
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

    pub fn insert_key(&mut self, key: Arc<str>, record: DirectoryEntryRecord) {
        self.insert_row(key, record, false);
    }
    pub fn insert_transient(&mut self, key: Arc<str>, record: DirectoryEntryRecord) {
        self.insert_row(key, record, true);
    }
    fn insert_row(&mut self, mut key: Arc<str>, record: DirectoryEntryRecord, transient: bool) {
        if let Some(old) = self.rows.get_mut(key.as_ref()) {
            if !transient
                && old.persistent()
                && old.is_dir() == record.is_dir
                && old.matches_path(&record.path)
            {
                if old.size() != record.size || old.mtime_ns() != record.mtime_ns {
                    old.cheap_anchor = None;
                    crate::io::reader::invalidate_reader_path(Path::new(&record.path));
                }
                old.size = record.size.unwrap_or(0);
                old.mtime_ns = record.mtime_ns.unwrap_or(0);
                old.flags = (old.flags & READY_MEMBER) | u8::from(record.is_dir) * DIRECTORY
                    | u8::from(record.size.is_some()) * HAS_SIZE
                    | u8::from(record.mtime_ns.is_some()) * HAS_MTIME;
                return;
            }
        }
        let split = record.path.rfind(['\\', '/']).map_or(0, |index| index + 1);
        let (parent, name) = record.path.split_at(split);
        let parent = if let Some(value) = self.parents.get(parent) {
            Arc::clone(value)
        } else {
            let value: Arc<str> = Arc::from(parent);
            self.parents.insert(Arc::clone(&value));
            value
        };
        let mut row = CatalogRow {
            parent,
            name: name.into(),
            size: record.size.unwrap_or(0),
            mtime_ns: record.mtime_ns.unwrap_or(0),
            flags: u8::from(record.is_dir) * DIRECTORY
                | u8::from(record.size.is_some()) * HAS_SIZE
                | u8::from(record.mtime_ns.is_some()) * HAS_MTIME
                | u8::from(transient) * TRANSIENT,
            observation: None,
            cheap_anchor: None,
        };
        let mut reuse_indexes = false;
        if let Some((old_key, mut old)) = self.rows.remove_entry(key.as_ref()) {
            key = old_key;
            row.observation = old.observation.take();
            reuse_indexes = old.persistent() && row.persistent() && old.is_dir() == row.is_dir();
            if reuse_indexes {
                row.flags |= old.flags & READY_MEMBER;
                self.release_parent(&old);
            } else {
                self.remove_indexes(&key, &old, None);
            }
        }
        if row.persistent() {
            self.persistent_len += usize::from(!reuse_indexes);
            if !row.is_dir() {
                let stem = catalog_stem(&record.path).into_boxed_str();
                match self.buckets.entry(stem) {
                    Entry::Occupied(mut bucket) => {
                        if !reuse_indexes { bucket.get_mut().push(Arc::clone(&key)); }
                    }
                    Entry::Vacant(bucket) => {
                        debug_assert!(!reuse_indexes);
                        bucket.insert(CatalogBucket::new(Arc::clone(&key)));
                    }
                }
            }
        }
        self.rows.insert(key, row);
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
                    } else if bucket.remove(key) {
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
                .is_some_and(|bucket| bucket.retain(|key| self.rows.contains_key(key)))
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
