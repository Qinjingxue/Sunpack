use super::resources::{self, FileMutex};
use crate::{
    fast_hash_core::Hash128,
    io::{
        atomic_file,
        reader::{capture_file_generation, physical_file_generation, PhysicalFileGeneration},
        resource_lifecycle::TrackedFile,
    },
    path_keys::absolute_path_key,
};
use serde::{
    de::{self, value::MapAccessDeserializer, DeserializeSeed, MapAccess, SeqAccess, Visitor},
    Deserialize, Deserializer, Serialize,
};
use serde_json::value::RawValue;
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    fmt,
    fs,
    io::{self, BufWriter, Read, Write},
    marker::PhantomData,
    ops::Range,
    path::{Path, PathBuf},
    sync::{
        atomic::Ordering,
        Arc, Mutex, Weak,
    },
};
use windows_sys::Win32::Foundation::HWND;
use xxhash_rust::xxh3::xxh3_128;

pub(crate) const FILENAME: &str = "builtin_passwords.json";
const DEFAULT_DOCUMENT: &str = "{\n  \"passwords\": [],\n  \"clipboard_history\": [],\n  \"recent_success_history\": []\n}\n";

#[derive(Clone, Copy)]
pub(crate) enum History {
    Clipboard,
    RecentSuccess,
}

impl History {
    fn key(self) -> &'static str {
        match self {
            Self::Clipboard => "clipboard_history",
            Self::RecentSuccess => "recent_success_history",
        }
    }
}

#[derive(Default)]
pub(crate) struct Bucket {
    values: RuleList,
    disabled: RuleList,
    digest: [u8; 16],
}

// Build in the published map. A single rule needs no list allocation, and
// only a second distinct value needs a vector.
#[derive(Default)]
enum RuleList {
    #[default]
    Empty,
    One(Arc<str>),
    Many(Vec<Arc<str>>),
}

impl RuleList {
    fn push(&mut self, value: &Arc<str>) {
        match self {
            Self::Empty => *self = Self::One(value.clone()),
            Self::One(first) if !Arc::ptr_eq(first, value) => {
                *self = Self::Many(vec![first.clone(), value.clone()]);
            }
            Self::One(_) => (),
            Self::Many(entries) => entries.push(value.clone()),
        }
    }

    fn dedupe(&mut self) {
        if let Self::Many(entries) = self {
            // The first two values are distinct by construction.
            if entries.len() > 2 {
                let mut seen = HashSet::with_capacity(entries.len());
                entries.retain(|value| seen.insert(Arc::as_ptr(value)));
                entries.shrink_to_fit();
            }
        }
    }

    fn as_slice(&self) -> &[Arc<str>] {
        match self {
            Self::Empty => &[],
            Self::One(value) => std::slice::from_ref(value),
            Self::Many(entries) => entries,
        }
    }
}

type ScopedBuckets = HashMap<Box<str>, Bucket>;

pub struct PasswordSnapshot {
    manual: Arc<[Arc<str>]>,
    history: Arc<[Arc<str>]>,
    scoped: Arc<ScopedBuckets>,
    recent_success: Arc<[Arc<str>]>,
    recent_has_duplicates: bool,
    manual_digest: [u8; 32],
    global_digest: [u8; 32],
    scoped_digest: [u8; 32],
    clipboard_len: usize,
    signature: Box<str>,
}

#[derive(Clone, Copy)]
pub(crate) struct PasswordList<'a>([&'a [Arc<str>]; 2]);

impl<'a> PasswordList<'a> {
    pub(crate) fn len(self) -> usize {
        self.0[0].len() + self.0[1].len()
    }

    pub(crate) fn iter(self) -> impl Iterator<Item = &'a Arc<str>> {
        self.0[0].iter().chain(self.0[1])
    }
}

impl Serialize for PasswordList<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut sequence = serializer.serialize_seq(Some(self.len()))?;
        for value in self.iter() {
            sequence.serialize_element(value)?;
        }
        sequence.end()
    }
}

pub(crate) fn hash_passwords<'a>(
    hash: &mut Hash128, len: usize, passwords: impl IntoIterator<Item = &'a Arc<str>>,
) {
    hash.update(&(len as u64).to_le_bytes());
    for value in passwords {
        hash.update(&(value.len() as u64).to_le_bytes());
        hash.update(value.as_bytes());
    }
}

impl Bucket {
    pub(crate) fn values(&self) -> &[Arc<str>] {
        self.values.as_slice()
    }

    pub(crate) fn disabled(&self) -> &[Arc<str>] {
        self.disabled.as_slice()
    }

    fn finish(&mut self, previous: Option<&Self>) -> bool {
        self.values.dedupe();
        self.disabled.dedupe();
        let (values, disabled) = (self.values(), self.disabled());
        if let Some(old) = previous.filter(|old| old.values() == values && old.disabled() == disabled) {
            self.digest = old.digest;
            return false;
        }
        let mut hash = Hash128::new();
        hash_passwords(&mut hash, values.len(), values);
        if !disabled.is_empty() {
            hash_passwords(&mut hash, disabled.len(), disabled);
        }
        self.digest = hash.digest();
        true
    }
}

impl Default for PasswordSnapshot {
    fn default() -> Self {
        let mut hash = Hash128::new();
        hash_passwords(&mut hash, 0, []);
        let manual_digest = hash.hex_digest();
        let scoped = Arc::default();
        let scoped_digest = scoped_digest(&scoped);
        Self {
            manual: Arc::from([]),
            history: Arc::from([]),
            recent_success: Arc::from([]),
            recent_has_duplicates: false,
            signature: password_source_signature(manual_digest, scoped_digest).into_boxed_str(),
            scoped,
            manual_digest,
            global_digest: manual_digest,
            scoped_digest,
            clipboard_len: 0,
        }
    }
}

fn scoped_digest(scoped: &ScopedBuckets) -> [u8; 32] {
    let mut hash = Hash128::new();
    let mut entries: Vec<_> = scoped.iter().collect();
    entries.sort_unstable_by(|(left, _), (right, _)| left.cmp(right));
    for (scope, bucket) in entries {
        hash.update(&(scope.len() as u64).to_le_bytes());
        hash.update(scope.as_bytes());
        hash.update(&Hash128::hex(bucket.digest));
    }
    hash.hex_digest()
}

pub(crate) fn password_source_signature(global_digest: impl AsRef<[u8]>, scoped_digest: impl AsRef<[u8]>) -> String {
    let mut hash = Hash128::new();
    hash.update(global_digest.as_ref());
    hash.update(scoped_digest.as_ref());
    hash.hexdigest()
}

impl PasswordSnapshot {
    #[cfg(test)]
    pub(crate) fn from_test_document(text: &str) -> Self {
        let document = Document::parse(text).unwrap();
        document.snapshot(&Self::default(), false).unwrap().unwrap_or_default()
    }

    fn with_histories(
        &self,
        manual: Option<Vec<Arc<str>>>,
        scoped: Arc<ScopedBuckets>,
        clipboard: &[HistoryEntry<'_>],
        recent: &[HistoryEntry<'_>],
    ) -> Option<Self> {
        // Appending to an unlimited history leaves the previous entries in place.
        fn reuse(previous: &[Arc<str>], index: usize, value: &str) -> Arc<str> {
            previous.get(index).filter(|old| old.as_ref() == value)
                .cloned().unwrap_or_else(|| Arc::from(value))
        }
        let recent_changed = recent.len() != self.recent_success.len()
            || !recent.iter().map(HistoryEntry::as_str).eq(self.recent_success.iter().map(AsRef::as_ref));
        let recent_success: Arc<[Arc<str>]> = if recent_changed {
            recent.iter().enumerate().map(|(i, value)| reuse(&self.recent_success, i, value.as_str())).collect()
        } else {
            Arc::clone(&self.recent_success)
        };
        // History changes share the ordered manual list and its digest with in-flight requests.
        let (manual, manual_digest) = if let Some(manual) = manual.filter(|values| *values != *self.manual) {
            let mut hash = Hash128::new();
            hash_passwords(&mut hash, manual.len(), &manual);
            (Arc::from(manual), hash.hex_digest())
        } else {
            (Arc::clone(&self.manual), self.manual_digest)
        };
        let mut unseen = HashSet::with_capacity(clipboard.len() + recent.len());
        unseen.extend(recent.iter().map(HistoryEntry::as_str));
        let recent_has_duplicates = unseen.len() != recent.len();
        unseen.extend(clipboard.iter().map(HistoryEntry::as_str));
        if !unseen.is_empty() {
            for value in manual.iter() {
                if unseen.remove(value.as_ref()) && unseen.is_empty() { break; }
            }
        }
        let mut history = Vec::with_capacity(unseen.len());
        history.extend(clipboard.iter().map(HistoryEntry::as_str)
            .filter(|value| unseen.remove(value)).enumerate().map(|(i, value)| reuse(&self.history, i, value)));
        let clipboard_len = history.len();
        history.extend(recent_success.iter().filter(|value| unseen.remove(value.as_ref())).cloned());

        drop(unseen);
        let history_changed = clipboard_len != self.clipboard_len || history != *self.history;
        let scoped_changed = !Arc::ptr_eq(&self.scoped, &scoped);
        if Arc::ptr_eq(&self.manual, &manual) && !history_changed && !scoped_changed && !recent_changed {
            return None;
        }
        let history = if history_changed { Arc::from(history) } else { Arc::clone(&self.history) };
        let global_digest = if history.is_empty() {
            manual_digest
        } else if history_changed || manual_digest != self.manual_digest {
            let mut hash = Hash128::new();
            hash.update(&manual_digest);
            let (clipboard, recent) = history.split_at(clipboard_len);
            // A different order of the same recent candidates cannot unblock a job.
            let mut sorted_recent: Vec<_> = recent.iter().collect();
            sorted_recent.sort_unstable();
            hash_passwords(&mut hash, clipboard.len(), clipboard);
            hash_passwords(&mut hash, sorted_recent.len(), sorted_recent);
            hash.hex_digest()
        } else {
            self.global_digest
        };
        let scoped_digest = if scoped_changed { scoped_digest(&scoped) } else { self.scoped_digest };
        let signature = if scoped_digest != self.scoped_digest || global_digest != self.global_digest {
            password_source_signature(global_digest, scoped_digest).into_boxed_str()
        } else {
            self.signature.clone()
        };
        Some(Self {
            manual, history, scoped, recent_success, recent_has_duplicates,
            manual_digest, global_digest, scoped_digest, clipboard_len, signature,
        })
    }

    pub fn signature(&self) -> &str {
        &self.signature
    }

    pub fn scope_signature(&self, path: &Path) -> String {
        self.scope_hash(path).hexdigest()
    }

    pub(crate) fn scope_hash(&self, path: &Path) -> Hash128 {
        let mut hash = Hash128::new();
        hash.update(&self.global_digest);
        for bucket in self.scoped_buckets(path) {
            hash.update(&Hash128::hex(bucket.digest));
        }
        hash
    }

    pub(crate) fn global(&self) -> PasswordList<'_> {
        PasswordList([&self.manual, &self.history])
    }

    pub(crate) fn manual(&self) -> &[Arc<str>] {
        &self.manual
    }

    pub(crate) fn recent_success(&self) -> &[Arc<str>] {
        &self.recent_success
    }

    pub(crate) fn has_scopes(&self) -> bool {
        !self.scoped.is_empty()
    }

    pub(crate) fn scoped_buckets(&self, path: &Path) -> impl Iterator<Item = &Bucket> + '_ {
        // Take one normalized path key per candidate scope. Ancestors are
        // borrowed from that key and share it through the rest of this lookup.
        let key = self.has_scopes().then(|| absolute_path_key(path));
        let mut ancestors = key.as_deref().map(str::len);
        std::iter::from_fn(move || {
            let key = key.as_deref()?;
            while let Some(end) = ancestors {
                let current = key[..end].trim_end_matches(['\\', '/']);
                ancestors = Path::new(&key[..end])
                    .parent()
                    .filter(|path| !path.as_os_str().is_empty())
                    .and_then(Path::to_str)
                    .map(str::len);
                if let Some(bucket) = self.scoped.get(current) {
                    return Some(bucket);
                }
            }
            None
        })
    }
}

// Borrow plain JSON strings until the document is dropped. Only escaped entries need a copy.
#[derive(Deserialize)]
#[serde(transparent)]
struct HistoryEntry<'a>(#[serde(borrow)] Cow<'a, str>);

impl HistoryEntry<'_> {
    fn as_str(&self) -> &str { &self.0 }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document<'a> {
    #[serde(borrow)]
    passwords: &'a RawValue,
    #[serde(borrow, default, deserialize_with = "present")]
    clipboard_history: Option<&'a RawValue>,
    #[serde(borrow)]
    recent_success_history: &'a RawValue,
}

// Missing is optional. An explicit null must still fail input validation.
fn present<'de, T: Deserialize<'de>, D: Deserializer<'de>>(deserializer: D) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, bound(deserialize = "P: Deserialize<'de>"))]
struct Record<'a, P = String> {
    enabled: bool,
    #[serde(borrow)]
    value: Cow<'a, str>,
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    scopes: Option<Vec<P>>,
}

// Serde also accepts positional arrays for structs unless we require a map.
struct JsonObject<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for JsonObject<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
            type Value = JsonObject<T>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(JsonObject)
            }
        }
        deserializer.deserialize_map(ObjectVisitor(PhantomData))
    }
}

fn valid_text(value: &str) -> Result<(), &'static str> {
    if value.contains('\0') {
        Err("password fields must be strings without NUL")
    } else {
        Ok(())
    }
}

#[derive(Default)]
struct IndexBuilder {
    // A scoped occurrence can precede the first global occurrence.
    values: HashMap<Arc<str>, bool>,
    global: Vec<Arc<str>>,
    scoped: ScopedBuckets,
}

impl IndexBuilder {
    fn intern(&mut self, value: &str, global: bool) -> Option<Arc<str>> {
        let value = match self.values.get_key_value(value) {
            Some((old, _)) if !global => return Some(old.clone()),
            Some((_, true)) => return None,
            Some((old, false)) => old.clone(),
            None => Arc::from(value),
        };
        self.values.insert(value.clone(), global);
        if global {
            self.global.push(value);
            None
        } else {
            Some(value)
        }
    }

    fn finish(mut self, previous: &Arc<ScopedBuckets>) -> (Vec<Arc<str>>, Arc<ScopedBuckets>) {
        drop(self.values);
        let mut changed = self.scoped.len() != previous.len();
        for (scope, bucket) in &mut self.scoped {
            changed |= bucket.finish(previous.get(scope.as_ref()));
        }
        (self.global, if changed { Arc::new(self.scoped) } else { Arc::clone(previous) })
    }
}

fn directory_scope_key(path: &Path) -> String {
    let mut key = absolute_path_key(path);
    key.truncate(key.trim_end_matches(['\\', '/']).len());
    key
}

struct PasswordAddition<'a> {
    value: &'a str,
    global: bool,
    scopes: Vec<Option<&'a Path>>,
    pending_scopes: HashMap<String, usize>,
}

struct Passwords<'a, 'b> {
    index: Option<&'a mut IndexBuilder>,
    addition: Option<&'a mut PasswordAddition<'b>>,
}

impl<'de> DeserializeSeed<'de> for Passwords<'_, '_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for Passwords<'_, '_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an array of password records")
    }

    fn visit_seq<A: SeqAccess<'de>>(mut self, mut entries: A) -> Result<(), A::Error> {
        while let Some(JsonObject(record)) = entries.next_element::<JsonObject<Record<'_>>>()? {
            valid_text(&record.value).map_err(de::Error::custom)?;
            let mut addition = self.addition.as_deref_mut().filter(|addition| addition.value == record.value);
            if record.scopes.is_none() {
                if let Some(addition) = addition.as_deref_mut() {
                    addition.global = false;
                }
                if !record.enabled { continue; }
            }
            let password = self
                .index
                .as_deref_mut()
                .and_then(|index| index.intern(&record.value, record.scopes.is_none()));
            if let Some(scopes) = record.scopes {
                if scopes.is_empty() {
                    return Err(de::Error::custom(
                        "scopes must be a non-empty array of absolute directories",
                    ));
                }
                for scope in scopes {
                    let path = Path::new(&scope);
                    if !path.is_absolute() || scope.contains('\0') {
                        return Err(de::Error::custom(
                            "scope must be an absolute Windows directory",
                        ));
                    }
                    if let (Some(index), Some(password)) = (self.index.as_deref_mut(), &password) {
                        let bucket = index.scoped.entry(directory_scope_key(path).into_boxed_str()).or_default();
                        let list = if record.enabled { &mut bucket.values } else { &mut bucket.disabled };
                        list.push(password);
                    } else if let Some(addition) = addition.as_deref_mut().filter(|addition| !addition.pending_scopes.is_empty()) {
                        if let Some(index) = addition.pending_scopes.remove(&directory_scope_key(path)) {
                            addition.scopes[index] = None;
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

fn invalid_json(error: serde_json::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

impl<'a> Document<'a> {
    fn parse(text: &'a str) -> io::Result<Self> {
        serde_json::from_str(text).map(|JsonObject(document)| document).map_err(invalid_json)
    }

    fn read_passwords(&self, index: Option<&mut IndexBuilder>) -> io::Result<()> {
        self.scan_passwords(index, None)
    }

    fn scan_passwords(&self, index: Option<&mut IndexBuilder>, addition: Option<&mut PasswordAddition<'_>>) -> io::Result<()> {
        Passwords { index, addition }
            .deserialize(&mut serde_json::Deserializer::from_str(
                self.passwords.get(),
            ))
            .map_err(invalid_json)
    }

    fn history_value(&self, history: History) -> Option<&'a RawValue> {
        match history {
            History::Clipboard => self.clipboard_history,
            History::RecentSuccess => Some(self.recent_success_history),
        }
    }

    fn history(&self, history: History) -> io::Result<Vec<HistoryEntry<'a>>> {
        let Some(raw) = self.history_value(history) else {
            return Ok(Vec::new());
        };
        let values: Vec<HistoryEntry<'_>> = serde_json::from_str(raw.get()).map_err(invalid_json)?;
        for value in &values {
            valid_text(value.as_str())
                .map_err(|message| io::Error::new(io::ErrorKind::InvalidData, message))?;
        }
        Ok(values)
    }

    fn snapshot(&self, previous: &PasswordSnapshot, reuse_records: bool) -> io::Result<Option<PasswordSnapshot>> {
        let clipboard = self.history(History::Clipboard)?;
        let recent = self.history(History::RecentSuccess)?;
        let (manual, scoped) = if reuse_records {
            (None, Arc::clone(&previous.scoped))
        } else {
            let mut index = IndexBuilder::default();
            self.read_passwords(Some(&mut index))?;
            let (manual, scoped) = index.finish(&previous.scoped);
            (Some(manual), scoped)
        };
        Ok(previous.with_histories(manual, scoped, &clipboard, &recent))
    }
}

#[derive(Default)]
struct StoreState {
    missing_since: Option<std::time::Instant>,
    generation: Option<PhysicalFileGeneration>,
    observed: Option<([u8; 16], bool)>,
    validated_records: Option<u128>,
    snapshot: Arc<PasswordSnapshot>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadMode {
    Refresh,
    Observe,
    CheckStamp,
}

pub(crate) fn editable_path(cwd: &Path) -> io::Result<PathBuf> {
    let path = resources::writable_data_dir(cwd)?.join(FILENAME);
    resources::ensure_editable_file(&path, DEFAULT_DOCUMENT)?;
    Ok(path)
}

fn raw_span(text: &str, raw: &RawValue) -> Range<usize> {
    let raw = raw.get();
    let start = raw.as_ptr() as usize - text.as_ptr() as usize;
    start..start + raw.len()
}

pub struct BuiltinStore {
    path: PathBuf,
    state: Mutex<StoreState>,
    dirty: std::sync::atomic::AtomicBool,
}

impl BuiltinStore {
    pub fn shared(cwd: &Path) -> io::Result<Arc<Self>> {
        static SOURCE: Mutex<Option<Weak<BuiltinStore>>> = Mutex::new(None);
        let path = resources::writable_data_dir(cwd)?.join(FILENAME);
        let mut source = SOURCE.lock().unwrap_or_else(|error| error.into_inner());
        let existing = source
            .as_ref()
            .and_then(Weak::upgrade)
            .filter(|store| store.path == path);
        if let Some(store) = existing {
            return Ok(store);
        }
        let store = Arc::new(Self::open(path)?);
        *source = Some(Arc::downgrade(&store));
        Ok(store)
    }

    fn open(path: PathBuf) -> io::Result<Self> {
        resources::ensure_editable_file(&path, DEFAULT_DOCUMENT)?;
        Ok(Self {
            path,
            state: Mutex::default(),
            dirty: std::sync::atomic::AtomicBool::new(true),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn snapshot(&self) -> Arc<PasswordSnapshot> {
        self.state.lock().unwrap_or_else(|error| error.into_inner()).snapshot.clone()
    }

    pub(crate) fn validated_fallback(&self) -> Option<Arc<PasswordSnapshot>> {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        state.validated_records.map(|_| Arc::clone(&state.snapshot))
    }

    pub(crate) fn release_missing_snapshot(&self) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if state.missing_since.is_some_and(|since| since.elapsed() >= resources::EDITABLE_FILE_RETRY)
            && matches!(self.path.try_exists(), Ok(false))
        {
            *state = StoreState::default();
        }
    }

    pub fn reload(&self) -> io::Result<Arc<PasswordSnapshot>> {
        // File change notifications can observe writes with identical metadata.
        self.read_snapshot(ReadMode::Refresh)
    }

    pub(crate) fn invalidate(&self) {
        self.dirty.store(true, std::sync::atomic::Ordering::Release);
    }

    pub(crate) fn observed_snapshot(&self) -> Arc<PasswordSnapshot> {
        self.request_snapshot(ReadMode::Observe)
    }

    pub(crate) fn snapshot_for_request(&self) -> Arc<PasswordSnapshot> {
        self.request_snapshot(ReadMode::CheckStamp)
    }

    fn request_snapshot(&self, mode: ReadMode) -> Arc<PasswordSnapshot> {
        self.read_snapshot(mode).unwrap_or_else(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                // This request observed an absent file. Watch keeps its published
                // generation until reload confirms the deletion or replacement.
                static EMPTY: std::sync::LazyLock<Arc<PasswordSnapshot>> = std::sync::LazyLock::new(Arc::default);
                return Arc::clone(&EMPTY);
            }
            eprintln!("Cannot load password JSON; keeping the last valid snapshot: {error}");
            self.snapshot()
        })
    }

    fn read_snapshot(&self, mode: ReadMode) -> io::Result<Arc<PasswordSnapshot>> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        // Claim the notification under the lock that publishes its snapshot.
        // Concurrent readers must wait for this reload before using the cache.
        let dirty = self.dirty.swap(false, Ordering::AcqRel);
        if !dirty && mode == ReadMode::Observe {
            return Ok(state.snapshot.clone());
        }
        let mut file = match TrackedFile::open_reader(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if state.observed.is_some() {
                    // ReplaceFileW can briefly remove the name before installing its
                    // replacement. Keep the published snapshot until a later
                    // open confirms deletion or reads a valid replacement.
                    let now = std::time::Instant::now();
                    if now.duration_since(*state.missing_since.get_or_insert(now)) < resources::EDITABLE_FILE_RETRY {
                        self.invalidate();
                        return Err(error);
                    }
                    *state = StoreState::default();
                }
                return Ok(state.snapshot.clone());
            }
            Err(error) => {
                self.invalidate();
                return Err(error);
            }
        };
        state.missing_since = None;
        let generation = physical_file_generation(&file).ok();
        if !dirty && mode == ReadMode::CheckStamp && generation.is_some() && generation == state.generation {
            return Ok(state.snapshot.clone());
        }
        // The stamp already has the byte length. Keep reading through EOF in
        // case the file grows while open.
        let mut text = crate::io::resource_error::bytes_with_capacity(
            generation.as_ref().map_or(0, |stamp| stamp.len as usize)
        ).inspect_err(|_| self.invalidate())?;
        file.read_to_end(&mut text).inspect_err(|_| self.invalidate())?;
        drop(file);
        state.generation = generation;
        let observed = xxh3_128(&text).to_ne_bytes();
        // An explicit Watch reload must distinguish invalid input from a usable snapshot.
        if state.observed.is_some_and(|(hash, valid)| hash == observed && (valid || mode != ReadMode::Refresh)) {
            return Ok(state.snapshot.clone());
        }
        // Invalid input is remembered, but its generation cannot attest to the
        // last valid history when deciding whether a write is a no-op.
        state.observed = Some((observed, false));
        let text = std::str::from_utf8(&text)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
        let document = Document::parse(text)?;
        let records = xxh3_128(document.passwords.get().as_bytes());
        if let Some(updated) = document.snapshot(&state.snapshot, state.validated_records == Some(records))? {
            state.snapshot = Arc::new(updated);
        }
        state.validated_records = Some(records);
        state.observed = Some((observed, true));
        Ok(state.snapshot.clone())
    }

    fn recent_already_last(&self, value: &str, max_entries: usize) -> bool {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let recent = state.snapshot.recent_success();
        if self.dirty.load(Ordering::Acquire) || !state.observed.is_some_and(|(_, valid)| valid)
            || state.snapshot.recent_has_duplicates
            || (max_entries != 0 && recent.len() > max_entries)
            || recent.last().is_none_or(|last| last.as_ref() != value)
        {
            return false;
        }
        // Use the same physical stamp as request reads to account for other writers.
        state.generation.as_ref().is_some_and(|known|
                capture_file_generation(&self.path).is_ok_and(|current| &current == known))
            && !self.dirty.load(Ordering::Acquire)
    }

    pub(crate) fn merge_history(
        &self,
        source: History,
        values: &[impl AsRef<str>],
        max_entries: usize,
    ) -> io::Result<bool> {
        if values.is_empty() {
            return Ok(false);
        }
        if let (History::RecentSuccess, [last]) = (source, values) {
            if self.recent_already_last(last.as_ref(), max_entries) {
                return Ok(false);
            }
        }
        self.edit_document(|original, document| {
            let history = document.history(source)?;
            let mut seen = HashSet::with_capacity(history.len() + values.len());
            let mut recent = Vec::with_capacity(values.len());
            for value in values {
                let value = value.as_ref();
                valid_text(value)
                    .map_err(|message| io::Error::new(io::ErrorKind::InvalidData, message))?;
                if seen.insert(value) {
                    recent.push(value);
                }
            }
            let mut updated = Vec::with_capacity(history.len() + recent.len());
            updated.extend(history.iter().map(HistoryEntry::as_str).filter(|value| seen.insert(*value)));
            drop(seen);
            updated.extend(recent);
            let start = if max_entries == 0 { 0 } else { updated.len().saturating_sub(max_entries) };
            let updated = &updated[start..];
            if updated
                .iter()
                .copied()
                .eq(history.iter().map(HistoryEntry::as_str))
            {
                return Ok(false);
            }
            // History writes leave the configured records byte-for-byte intact.
            // A fingerprint of that exact span can reuse the last validation.
            let records = xxh3_128(document.passwords.get().as_bytes());
            let validated = self.state.lock().unwrap_or_else(|error| error.into_inner())
                .validated_records == Some(records);
            if !validated {
                document.read_passwords(None)?;
            }
            document.history(match source {
                History::Clipboard => History::RecentSuccess,
                History::RecentSuccess => History::Clipboard,
            })?;
            let span = match document.history_value(source) {
                Some(history) => raw_span(original, history),
                None => {
                    let end = raw_span(original, document.passwords).end;
                    end..end
                }
            };
            self.replace_span(original, span.clone(), |file| {
                if span.is_empty() {
                    write!(file, ",\n  \"{}\": ", source.key())?;
                }
                serde_json::to_writer(file, updated).map_err(invalid_json)
            })
        })
    }

    pub(crate) fn append_password(&self, value: &str, scopes: &[PathBuf]) -> io::Result<bool> {
        valid_text(value).map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;
        let mut addition = PasswordAddition {
            value,
            global: scopes.is_empty(),
            scopes: Vec::new(),
            pending_scopes: HashMap::new(),
        };
        for scope in scopes {
            if !scope.is_absolute() || scope.as_os_str().to_string_lossy().contains('\0') {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "scope must be an absolute Windows directory"));
            }
            addition.pending_scopes.entry(directory_scope_key(scope)).or_insert_with(|| {
                let index = addition.scopes.len();
                addition.scopes.push(Some(scope.as_path()));
                index
            });
        }
        self.edit_document(|original, document| {
            document.scan_passwords(None, Some(&mut addition))?;
            if !addition.global && addition.pending_scopes.is_empty() {
                return Ok(false);
            }
            document.history(History::Clipboard)?;
            document.history(History::RecentSuccess)?;
            let list = document.passwords.get();
            let entries = list[1..list.len() - 1].trim_end();
            let end = raw_span(original, document.passwords).start + 1 + entries.len();
            let scopes = (!addition.global).then(|| addition.scopes.into_iter().flatten().collect::<Vec<_>>());
            let record = Record { enabled: true, value: Cow::Borrowed(value), scopes };
            self.replace_span(original, end..end, |file| {
                if !entries.is_empty() {
                    file.write_all(b",")?;
                }
                serde_json::to_writer(file, &record).map_err(invalid_json)
            })
        })
    }

    fn edit_document(&self, edit: impl FnOnce(&str, &Document<'_>) -> io::Result<bool>) -> io::Result<bool> {
        use crate::io::resource_lifecycle::read_shared_utf8_text;
        let _lock = FileMutex::lock(&self.path, "SunPack.EditableFile")?;
        let original = match read_shared_utf8_text(&self.path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                resources::ensure_editable_file(&self.path, DEFAULT_DOCUMENT)?;
                read_shared_utf8_text(&self.path)?
            }
            original => original?,
        };
        let document = Document::parse(original.strip_prefix('\u{feff}').unwrap_or(&original))?;
        edit(&original, &document)
    }

    fn replace_span(
        &self,
        original: &str,
        span: Range<usize>,
        write: impl FnOnce(&mut BufWriter<&mut fs::File>) -> io::Result<()>,
    ) -> io::Result<bool> {
        // Readers publish under state. Serialize only the name swap and
        // invalidation with them, leaving all serialization and writes outside.
        resources::publish_editable_file(&self.path, |from, to| {
            let _state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            atomic_file::replace_once(from, to)?;
            self.invalidate();
            Ok(())
        }, |file| {
            let mut file = BufWriter::new(file);
            file.write_all(original[..span.start].as_bytes())?;
            write(&mut file)?;
            file.write_all(original[span.end..].as_bytes())?;
            file.flush()
        })?;
        Ok(true)
    }
}

pub fn clipboard_passwords(window: HWND) -> io::Result<Vec<String>> {
    let Some(text) = clipboard_text(window)? else {
        return Ok(Vec::new());
    };
    let mut seen = HashSet::new();
    let values = text
        .split([
            '\n', '\r', '\u{000b}', '\u{000c}', '\u{001c}', '\u{001d}', '\u{001e}', '\u{0085}',
            '\u{2028}', '\u{2029}',
        ])
        .filter(|part| {
            !part.is_empty()
                && part.chars().count() <= 512
                && !part.chars().any(|ch| ch < ' ' && ch != '\t')
        })
        .filter(|part| seen.insert(*part))
        .map(str::to_owned)
        .collect();
    Ok(values)
}

fn clipboard_text(window: HWND) -> io::Result<Option<String>> {
    use windows_sys::Win32::System::{
        DataExchange::{CloseClipboard, GetClipboardData, IsClipboardFormatAvailable, OpenClipboard},
        Memory::{GlobalLock, GlobalSize, GlobalUnlock},
    };

    const CF_UNICODETEXT: u32 = 13;
    const LIMIT: usize = 64 * 1024;
    struct Clipboard;
    impl Drop for Clipboard {
        fn drop(&mut self) {
            unsafe {
                CloseClipboard();
            }
        }
    }
    unsafe {
        if OpenClipboard(window) == 0 {
            return Err(io::Error::last_os_error());
        }
        let _clipboard = Clipboard;
        if IsClipboardFormatAvailable(CF_UNICODETEXT) == 0 {
            return Ok(None);
        }
        let handle = GetClipboardData(CF_UNICODETEXT);
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let units = GlobalSize(handle) / std::mem::size_of::<u16>();
        if units == 0 || units > LIMIT + 1 {
            return Ok(None);
        }
        let data = GlobalLock(handle).cast::<u16>();
        if data.is_null() {
            return Err(io::Error::last_os_error());
        }
        let text = std::slice::from_raw_parts(data, units);
        let end = text
            .iter()
            .position(|&ch| ch == 0)
            .unwrap_or(units)
            .min(LIMIT);
        let result = String::from_utf16(&text[..end]).ok();
        GlobalUnlock(handle);
        Ok(result)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/core/passwords/tests.rs"]
mod tests;
