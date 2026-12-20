//! Resident Watch state records owned by Rust.
//!
//! Typed record maps, operation application, and the snapshot and journal codecs
//! share one durable representation with the Watch scheduler.

use crate::collections::trim_map;
use crate::io::resource_lifecycle::TrackedFile;
use crate::path_keys::descendant_key_range;
use crate::wal::{self, Kind};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Bound::{Included, Unbounded};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

pub(crate) mod active_outputs;

pub(crate) fn recorded_file_is_absent(path: &str) -> bool {
    match std::fs::metadata(path) {
        Ok(metadata) => !metadata.is_file(),
        Err(error) => matches!(
            error.kind(),
            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
        ),
    }
}

// Serialize the original spelling and store it only when it differs from the key.
// Ancestor lookup and subtree retirement do not scan unrelated sibling outputs.
#[derive(Debug, Clone, Default)]
pub(crate) struct PathSet(BTreeMap<String, Option<String>>);
impl Serialize for PathSet {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.iter())
    }
}
impl<'de> Deserialize<'de> for PathSet {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let paths = Vec::<String>::deserialize(deserializer)?;
        let mut set = Self::default();
        for path in paths { set.insert(path); }
        Ok(set)
    }
}
impl PathSet {
    pub(crate) fn iter(&self) -> impl Iterator<Item = &String> {
        self.0.iter().map(|(key, spelling)| spelling.as_ref().unwrap_or(key))
    }
    pub(crate) fn contains(&self, path: &str) -> bool {
        self.0.contains_key(&watch_path_key(path))
    }
    fn covers_key(&self, key: &str) -> bool {
        std::iter::successors(Some(key), |ancestor| ancestor.rsplit_once('\\').map(|(parent, _)| parent))
            .any(|ancestor| self.0.contains_key(ancestor))
    }
    fn drain_under(&mut self, key: &str) -> impl Iterator<Item = String> + '_ {
        let root = self.0.remove_entry(key);
        self.0.extract_if(descendant_key_range(key), |_, _| true)
            .chain(root)
            .map(|(key, spelling)| spelling.unwrap_or(key))
    }
    fn insert(&mut self, path: String) {
        let key = watch_path_key(&path);
        let spelling = (path != key).then_some(path);
        self.0.insert(key, spelling);
    }
    fn retain_root(&mut self, path: &str, key: String) -> Vec<String> {
        if self.covers_key(&key) {
            return Vec::new();
        }
        let removed = self.drain_under(&key).collect();
        let spelling = (path != key).then(|| path.to_owned());
        self.0.insert(key, spelling);
        removed
    }
}

// A carrier and its logical segments can have the same physical source.
// Keep their output ownership independent without inventing synthetic paths.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct ActiveOutputs(BTreeMap<String, Vec<String>>);

impl ActiveOutputs {
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn keys(&self) -> impl Iterator<Item = &String> {
        self.0.keys()
    }

    pub(crate) fn values(&self) -> impl Iterator<Item = &String> {
        self.0.values().flatten()
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (&String, &String)> {
        self.0.iter().flat_map(|(task, outputs)| outputs.iter().map(move |output| (task, output)))
    }

    fn contains(&self, task: &str, output: &str) -> bool {
        self.0.get(task).is_some_and(|outputs| outputs.iter().any(|value| value == output))
    }

    fn insert(&mut self, task: String, output: String) {
        let outputs = self.0.entry(task).or_default();
        if !outputs.contains(&output) {
            outputs.push(output);
        }
    }

    fn remove(&mut self, task: &str, output: &str) {
        if let Some(outputs) = self.0.get_mut(task) {
            outputs.retain(|value| value != output);
            if outputs.is_empty() {
                self.0.remove(task);
            }
        }
    }

    fn relocate(&mut self, relocate: impl Fn(&str) -> Option<String>) {
        // A wrapper and its promoted leaf can map to the same task. Move
        // affected keys after traversal so neither reservation is overwritten.
        let mut moved = Vec::new();
        self.0.retain(|task, outputs| {
            for output in outputs.iter_mut() {
                if let Some(path) = relocate(output) {
                    *output = path;
                }
            }
            let Some(target) = relocate(task) else { return true; };
            moved.push((target, std::mem::take(outputs)));
            false
        });
        for (task, outputs) in moved {
            use std::collections::btree_map::Entry;
            match self.0.entry(task) {
                Entry::Vacant(slot) => { slot.insert(outputs); }
                Entry::Occupied(mut slot) => {
                    let target = slot.get_mut();
                    target.extend(outputs);
                    target.sort_unstable();
                    target.dedup();
                }
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum OutputChange {
    Start {
        task: String,
        output: String,
        identity: String,
    },
    Finish {
        task: String,
        output: String,
        keep: bool,
        identity: Option<String>,
    },
    Relocate {
        source: String,
        leaf: String,
        destination: String,
        identity: String,
    },
    Protect {
        sources: [String; 1],
    },
    ExcludeRecovery { paths: Vec<String> },
}

impl PendingRecord {
    fn change_output(&mut self, change: &OutputChange) {
        match change {
            OutputChange::Start {
                task,
                output,
                identity,
            } => {
                self.active_outputs.insert(task.clone(), output.clone());
                self.output_identities
                    .insert(output.clone(), identity.clone());
            }
            OutputChange::Finish {
                task,
                output,
                keep,
                identity,
            } => {
                self.active_outputs.remove(task, output);
                let output_key = watch_path_key(output);
                let removed = if *keep {
                    let remaining = self.active_outputs.0.get(task);
                    if watch_path_key(task) != watch_path_key(&self.path)
                        && remaining.is_none()
                    {
                        self.completed_sources.insert(task.clone());
                    }
                    let mut removed = Vec::new();
                    // Once a segment commits, its enclosing active carrier is
                    // no longer disposable. Unfinished siblings remain active
                    // and can still be removed individually on recovery.
                    for parent in remaining.into_iter().flatten() {
                        let parent_key = watch_path_key(parent);
                        if is_path_under(&output_key, &parent_key) {
                            removed.extend(self.committed_roots.retain_root(parent, parent_key));
                        }
                    }
                    removed.extend(self.committed_roots.retain_root(output, output_key));
                    removed
                } else {
                    self.completed_sources.drain_under(&output_key).for_each(drop);
                    self.committed_roots.drain_under(&output_key).collect()
                };
                let retained = |path: &str| self.committed_roots.contains(path)
                    || self.active_outputs.values().any(|value| value == path);
                for path in removed.iter().filter(|path| path.as_str() != output && !retained(path)) {
                    self.output_identities.remove(path);
                }
                if !retained(output) {
                    self.output_identities.remove(output);
                } else if let Some(identity) = identity {
                    self.output_identities.insert(output.clone(), identity.clone());
                }
            }
            OutputChange::Relocate {
                source,
                leaf,
                destination,
                identity,
            } => self.apply_output_relocation(source, leaf, destination, identity),
            OutputChange::ExcludeRecovery { paths } => {
                for path in paths { self.completed_sources.insert(path.clone()); }
            }
            OutputChange::Protect {
                sources: [source],
            } => {
                self.durable_owner = true;
                let source = watch_path_key(source);
                for output in self.active_outputs.values() {
                    let root = watch_path_key(output);
                    if source == root || is_path_under(&source, &root) {
                        for path in self.committed_roots.retain_root(output, root) {
                            if !self.active_outputs.values().any(|p| p == &path) {
                                self.output_identities.remove(&path);
                            }
                        }
                    }
                }
            }
        }
    }

    fn apply_output_relocation(&mut self, source: &str, leaf: &str, destination: &str, identity: &str) {
        let source_key = watch_path_key(source);
        let leaf_key = watch_path_key(leaf);
        let leaf_depth = Path::new(leaf).components().count();
        let relocate = |path: &str| {
            let key = watch_path_key(path);
            if is_path_under(&key, &leaf_key) {
                let mut rebased = std::path::PathBuf::from(destination);
                rebased.extend(Path::new(path).components().skip(leaf_depth));
                Some(rebased.to_string_lossy().into_owned())
            } else if key == leaf_key || (key == source_key || is_path_under(&key, &source_key))
                && is_path_under(&leaf_key, &key)
            {
                (path != destination).then(|| destination.to_owned())
            } else {
                None
            }
        };
        self.active_outputs.relocate(&relocate);
        let committed: Vec<_> = self.committed_roots.drain_under(&source_key).collect();
        for path in committed {
            let relocated = relocate(&path).unwrap_or(path);
            self.committed_roots.retain_root(&relocated, watch_path_key(&relocated));
        }
        let completed: Vec<_> = self.completed_sources.drain_under(&source_key).collect();
        for path in completed {
            self.completed_sources.insert(relocate(&path).unwrap_or(path));
        }
        // Remove the source receipts before inserting any rebased path, since
        // a promoted child can reuse the spelling of one of the old wrappers.
        let mut moved: Vec<_> = self.output_identities
            .extract_if(descendant_key_range(source), |_, _| true)
            .collect();
        if let Some(id) = self.output_identities.remove(source) {
            moved.push((source.to_owned(), id));
        }
        for (path, id) in moved {
            self.output_identities.insert(relocate(&path).unwrap_or(path), id);
        }
        if self.committed_roots.contains(destination)
            || self.active_outputs.values().any(|p| p == destination)
        {
            self.output_identities.insert(destination.to_owned(), identity.to_owned());
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PendingRecord {
    pub(crate) path: String,
    pub(crate) size: i64,
    pub(crate) mtime: f64,
    pub(crate) file_id: String,
    pub(crate) change_usn: i64,
    pub(crate) force: bool,
    pub(crate) password_scope_dir: String,
    pub(crate) source_input_root: String,
    pub(crate) internal_recovery: bool,
    pub(crate) discovery_scope: Arc<Map<String, Value>>,
    pub(crate) durable_owner: bool,
    pub(crate) active_outputs: ActiveOutputs,
    pub(crate) committed_roots: PathSet,
    pub(crate) completed_sources: PathSet,
    pub(crate) output_identities: BTreeMap<String, String>,
}

impl PendingRecord {
    pub(crate) fn matches_observation(&self, candidate: &crate::postprocess::WatchCandidateRow) -> bool {
        self.size == candidate.size.min(i64::MAX as u64) as i64
            && self.mtime == candidate.mtime
            && self.file_id == candidate.observation.file_id
            && self.change_usn == candidate.observation.change_usn
    }

    pub(crate) fn has_output_work(&self) -> bool {
        !self.active_outputs.is_empty()
            || self.committed_roots.iter().next().is_some()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EntryRecord {
    pub(crate) path: String,
    pub(crate) size: i64,
    pub(crate) mtime: f64,
    pub(crate) file_id: String,
    pub(crate) change_usn: i64,
    pub(crate) status: String,
    pub(crate) last_error: String,
    pub(crate) failure_kind: String,
    pub(crate) failure_payload: Map<String, Value>,
    pub(crate) last_attempt_at: f64,
    // Catalog revisions belong to the running process. Reconcile restored entries against the new catalog.
    #[serde(skip)]
    pub(crate) layout_checked_at: u64,
    // Only competing selections needed by a live blocker survive restart.
    // Share the same immutable records as the source membership index.
    #[serde(default, skip_serializing_if = "<[_]>::is_empty")]
    pub(crate) selections: Box<[Arc<crate::runtime::CompletedFamily>]>,
}

impl EntryRecord {
    // Keep the paths of an unresolved layout exactly once. Only singleton
    // choices common to every layout are fixed. Other paths still wake this
    // head, but are not aliases of the live task while there are alternatives.
    pub(crate) fn partition_volumes(&mut self, plan: &crate::io::archive_state::VolumeAttemptPlan) {
        if plan.layouts.is_empty() || plan.sources.iter().any(|s| s.start != 0 || s.view.is_some()) { return; }
        let Some(members) = self.failure_payload.get_mut("source_group")
            .and_then(|g| g["members"].as_array_mut()) else { return; };
        let mut fixed = HashMap::new();
        let mut required = usize::MAX;
        for (index, layout) in plan.layouts.iter().enumerate() {
            let count = if layout.minimum_slots == 0 { layout.slots.len() } else { layout.minimum_slots };
            required = required.min(count);
            for slot in layout.slots.iter().take(count.saturating_sub(1)).chain(layout.slots.last()) {
                if let [i] = plan.domains[slot.domain].choices.as_slice() {
                    let path = plan.sources[*i].path.as_str();
                    let seen = fixed.entry(path).or_insert(0usize);
                    if *seen == index { *seen += 1; }
                }
            }
        }
        let mut candidates = Vec::new();
        members.retain_mut(|path| {
            let name = path.as_str().unwrap_or_default();
            if name == self.path || fixed.get(name) == Some(&plan.layouts.len()) { return true; }
            candidates.push(path.take());
            false
        });
        if !candidates.is_empty() {
            // Variable-length layouts can admit just head + tail by name.
            // Relations also supplies a byte lower bound for this archive.
            if let Some(total) = plan.minimum_size {
                let largest = plan.sources.iter().map(|s| s.end.unwrap_or(u64::MAX)).max().unwrap_or(0);
                if largest != 0 { required = required.max(total.div_ceil(largest) as usize); }
            }
            let mut pool = serde_json::json!({"slots":required.saturating_sub(members.len())});
            pool["members"] = Value::Array(candidates);
            self.failure_payload.insert("volume_candidates".into(), pool);
        }
    }

    pub(crate) fn resolve_volume_candidates(&mut self, mut taken: impl FnMut(&str) -> bool) {
        let Some(pool) = self.failure_payload.get_mut("volume_candidates") else { return; };
        let slots = pool["slots"].as_u64().unwrap_or_default() as usize;
        let Some(candidates) = pool["members"].as_array_mut() else { return; };
        // A shortage alone proves no ownership: two incomplete heads can
        // both need every remaining disk. Narrow only on a real selection.
        let before = candidates.len();
        candidates.retain(|path| !path.as_str().is_some_and(|path| taken(&watch_path_key(path))));
        if candidates.len() < before && candidates.len() <= slots {
            let remaining = std::mem::take(candidates);
            self.failure_payload.remove("volume_candidates");
            if let Some(members) = self.failure_payload.get_mut("source_group").and_then(|g| g["members"].as_array_mut()) {
                members.extend(remaining);
            }
        }
    }

    pub(crate) fn displays_blocker(&self) -> bool {
        matches!(self.status.as_str(), "failed_password" | "suspended_missing_volume")
    }

    pub(crate) fn is_missing_volume(&self) -> bool {
        self.status == "suspended_missing_volume"
    }

    pub(crate) fn waits_for_volume(&self) -> bool {
        self.is_missing_volume() || self.waits_for_layout()
    }

    pub(crate) fn volume_members(&self) -> impl Iterator<Item = &str> {
        ["source_group", "volume_candidates"].into_iter()
            .filter_map(move |field| self.failure_payload.get(field)?.get("members")?.as_array())
            .flatten().filter_map(Value::as_str)
    }

    pub(crate) fn waits_for_layout(&self) -> bool {
        matches!(self.status.as_str(), "failed_password" | "failed_terminal")
            && self.failure_payload.get("source_group").is_some_and(|group| group["multipart"] == true)
    }

    pub(crate) fn continuation(&self) -> Option<&str> {
        self.failure_payload.get("discovery_scope")?["parent"]["id"].as_str()
    }

    fn blocks(&self, blocker: &str) -> bool {
        self.failure_payload
            .get("blockers")
            .and_then(Value::as_array)
            .is_some_and(|values| values.iter().any(|value| value.as_str() == Some(blocker)))
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Cursor {
    pub(crate) journal_id: i128,
    pub(crate) next_usn: i128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PendingObservation(pub String, pub i64, pub f64, pub String, pub i64);

pub(crate) type PendingUpdate = (PendingObservation, String, Option<Arc<Map<String, Value>>>);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingRefresh {
    update: PendingUpdate,
    password_scope_dir: String,
    force: bool,
    internal_recovery: bool,
}

impl PendingRefresh {
    fn apply(&self, record: &mut PendingRecord) {
        let (PendingObservation(path, size, mtime, file_id, change_usn), root, scope) = &self.update;
        if !self.password_scope_dir.is_empty() {
            record.password_scope_dir.clone_from(&self.password_scope_dir);
        } else if record.password_scope_dir.is_empty() {
            record.password_scope_dir = Path::new(path)
                .parent()
                .and_then(Path::to_str)
                .unwrap_or_default()
                .to_owned();
        }
        if !root.is_empty() {
            record.source_input_root.clone_from(root);
        }
        if let Some(scope) = scope.as_ref().filter(|scope| !scope.is_empty()) {
            record.discovery_scope = Arc::clone(scope);
        }
        record.path.clone_from(path);
        record.size = *size;
        record.mtime = *mtime;
        record.file_id.clone_from(file_id);
        record.change_usn = *change_usn;
        record.force = self.force;
        record.internal_recovery |= self.internal_recovery;
        record.durable_owner = true;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Collection {
    Pending,
    Entries,
    SettledEntries,
}

pub(crate) const CONTINUATION_PREFIX: &str = "continuation|";
pub(crate) const CONTINUATION_OUTPUT_PREFIX: &str = "continuation-output|";
pub(crate) const SOURCE_DELETE_PREFIX: &str = "delete-source|";

#[derive(Debug, Clone)]
enum Operation {
    Output(String, OutputChange),
    ObservePending(String, Box<PendingRefresh>),
    PutEntry(String, Arc<EntryRecord>),
    RefreshEntry(String, f64, i64),
    Delete(Collection, String),
    SetMetadata(i64, String),
    SetCursors(BTreeMap<String, Cursor>),
    Runtime(String, Option<Arc<Value>>),
}

// Fixed numeric opcodes and tuple fields; put records persist their path once.
impl Serialize for Operation {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Output(key, change) => (7u8, key, change).serialize(serializer),
            Self::ObservePending(_, refresh) => (9u8, refresh).serialize(serializer),
            Self::PutEntry(_, record) => (1u8, record).serialize(serializer),
            Self::RefreshEntry(key, mtime, usn) => (10u8, key, mtime, usn).serialize(serializer),
            Self::Delete(Collection::Pending, key) => (2u8, key).serialize(serializer),
            Self::Delete(Collection::Entries, key) => (3u8, key).serialize(serializer),
            Self::Delete(Collection::SettledEntries, key) => (8u8, key).serialize(serializer),
            Self::SetMetadata(generation, signature) => {
                (4u8, generation, signature).serialize(serializer)
            }
            Self::SetCursors(cursors) => (5u8, cursors).serialize(serializer),
            Self::Runtime(key, value) => (6u8, key, value).serialize(serializer),
        }
    }
}
impl<'de> Deserialize<'de> for Operation {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Operation;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a typed Watch operation")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Operation, A::Error> {
                use serde::de::Error;
                fn field<'de, A: serde::de::SeqAccess<'de>, T: Deserialize<'de>>(
                    seq: &mut A,
                ) -> Result<T, A::Error> {
                    seq.next_element()?
                        .ok_or_else(|| A::Error::custom("missing operation field"))
                }
                let tag: u8 = field(&mut seq)?;
                let op = match tag {
                    1 => {
                        let record: Arc<EntryRecord> = field(&mut seq)?;
                        Operation::PutEntry(watch_path_key(&record.path), record)
                    }
                    2 | 3 | 8 => {
                        let key: String = field(&mut seq)?;
                        if key.is_empty() {
                            return Err(A::Error::custom("empty record key"));
                        }
                        Operation::Delete(
                            match tag {
                                2 => Collection::Pending,
                                3 => Collection::Entries,
                                _ => Collection::SettledEntries,
                            },
                            key,
                        )
                    }
                    4 => {
                        let generation = field(&mut seq)?;
                        if generation < 0 {
                            return Err(A::Error::custom("negative password generation"));
                        }
                        Operation::SetMetadata(generation, field(&mut seq)?)
                    }
                    5 => Operation::SetCursors(field(&mut seq)?),
                    6 => {
                        let key: String = field(&mut seq)?;
                        if key != "watch_control" && !key.starts_with("flatten|")
                            && !key.starts_with(CONTINUATION_PREFIX) && !key.starts_with(CONTINUATION_OUTPUT_PREFIX)
                            && !key.starts_with(SOURCE_DELETE_PREFIX)
                        {
                            return Err(A::Error::custom("unknown runtime record"));
                        }
                        Operation::Runtime(key, field(&mut seq)?)
                    }
                    7 => Operation::Output(field(&mut seq)?, field(&mut seq)?),
                    9 => {
                        let refresh: Box<PendingRefresh> = field(&mut seq)?;
                        let (PendingObservation(path, ..), _, _) = &refresh.update;
                        Operation::ObservePending(crate::path_keys::path_key(path), refresh)
                    }
                    10 => {
                        let key: String = field(&mut seq)?;
                        if key.is_empty() {
                            return Err(A::Error::custom("empty record key"));
                        }
                        Operation::RefreshEntry(key, field(&mut seq)?, field(&mut seq)?)
                    }
                    _ => return Err(A::Error::custom("unknown operation opcode")),
                };
                if seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
                    return Err(A::Error::custom("unexpected operation field"));
                }
                Ok(op)
            }
        }
        deserializer.deserialize_seq(Visitor)
    }
}

// Index only dependencies of live multipart groups. Both the WAL projection
// and completed sources use the same exact-member and subtree lookup.
pub(crate) struct MemberIndex<T>(BTreeMap<Arc<str>, crate::collections::SmallOrderedSet<T>>);

impl<T> Default for MemberIndex<T> {
    fn default() -> Self { Self(BTreeMap::new()) }
}

impl<T: Ord + ?Sized> MemberIndex<Arc<T>> {
    pub(crate) fn is_empty(&self) -> bool { self.0.is_empty() }

    pub(crate) fn insert(&mut self, path: Arc<str>, owner: &Arc<T>) {
        self.0.entry(path).and_modify(|keys| keys.insert(owner.clone()))
            .or_insert_with(|| crate::collections::SmallOrderedSet::One(owner.clone()));
    }

    pub(crate) fn remove<Q: Ord + ?Sized>(&mut self, path: &str, owner: &Q)
    where Arc<T>: std::borrow::Borrow<Q> {
        if self.0.get_mut(path).is_some_and(|keys| keys.remove(owner)) { self.0.remove(path); }
    }

    pub(crate) fn owners(&self, path: &str) -> impl Iterator<Item = &Arc<T>> {
        self.0.get(path).into_iter().flat_map(crate::collections::SmallOrderedSet::iter)
    }

    pub(crate) fn affected(&self, path: &str, recursive: bool) -> Vec<Arc<T>> {
        if self.is_empty() { return Vec::new(); }
        let mut owners: Vec<_> = self.owners(path).cloned().collect();
        if recursive {
            let range = descendant_key_range(path);
            owners.extend(self.0.range::<str, _>((Included(range.start.as_str()), std::ops::Bound::Excluded(range.end.as_str())))
                .flat_map(|(_, keys)| keys.iter().cloned()));
            // All links for one owner share an allocation. Comparing the
            // full layout for each alias would be quadratic on large sets.
            owners.sort_unstable_by_key(|owner| Arc::as_ptr(owner).cast::<()>());
            owners.dedup_by(|a, b| Arc::ptr_eq(a, b));
        }
        owners
    }
}

impl MemberIndex<Arc<str>> {
    fn update(&mut self, key: &str, entry: &EntryRecord, insert: bool) {
        if !entry.waits_for_volume() { return; }
        let head = insert.then(|| Arc::<str>::from(key));
        if let Some(head) = &head { self.insert(Arc::clone(head), head); }
        else { self.remove(key, key); }
        // Retirement borrows both keys. Reuse one normalization buffer
        // across all volumes, including when a WAL put replaces an entry.
        let mut path = String::new();
        for member in entry.volume_members() {
            crate::path_keys::path_key_into(member, &mut path);
            if path == key { continue; }
            if let Some(head) = &head { self.insert(Arc::from(path.as_str()), head); }
            else { self.remove(&path, key); }
        }
    }
}

struct VolumeCheck {
    revision: u64,
    prepared: Option<Arc<crate::pipeline::PreparedVolume>>,
}

#[derive(Default)]
pub(crate) struct StateData {
    pending: HashMap<String, Arc<PendingRecord>>,
    entries: HashMap<String, Arc<EntryRecord>>,
    volume_members: MemberIndex<Arc<str>>,
    missing_volume_count: usize,
    // Runtime cache owned by live missing-volume entries. Never checkpointed.
    volume_checks: HashMap<String, VolumeCheck>,
    password_generation: i64,
    password_source_signature: String,
    cursors: BTreeMap<String, Cursor>,
    runtime: BTreeMap<String, Arc<Value>>,
}

impl StateData {
    fn runtime_prefix<'a>(&'a self, prefix: &'a str) -> impl Iterator<Item = (&'a String, &'a Arc<Value>)> {
        self.runtime.range::<str, _>((Included(prefix), Unbounded))
            .take_while(move |(key, _)| key.starts_with(prefix))
    }

    fn owns_volume_check(&self, key: &str, entry: &EntryRecord) -> bool {
        entry.waits_for_volume()
            && self.entries.get(key).is_some_and(|current| std::ptr::eq(current.as_ref(), entry))
    }

    fn trim_retired_storage(&mut self) {
        trim_map(&mut self.pending);
        trim_map(&mut self.entries);
        self.trim_volume_checks();
    }

    fn trim_volume_checks(&mut self) {
        if self.volume_checks.capacity() > 256 {
            trim_map(&mut self.volume_checks);
        }
    }

    fn apply(&mut self, operation: &Operation) -> Option<Arc<crate::pipeline::PreparedVolume>> {
        match operation {
            Operation::Output(key, change) => {
                if let Some(record) = self.pending.get_mut(key) {
                    Arc::make_mut(record).change_output(change);
                }
                if let OutputChange::Finish {
                    output,
                    keep: false,
                    ..
                } = change
                {
                    let mut output_key = None;
                    for _ in self.runtime.extract_if(
                        "flatten|".to_owned().."flatten}".to_owned(),
                        |_, record| {
                            if !record["owner"].as_str().is_some_and(|path| watch_path_key(path) == *key) {
                                return false;
                            }
                            let output_key = output_key.get_or_insert_with(|| watch_path_key(output));
                            ["root", "work"].iter().any(|field| {
                                record[*field].as_str()
                                    .is_some_and(|path| watch_path_key(path) == *output_key)
                            })
                        },
                    ) {}
                }
            }
            Operation::Runtime(key, value) => {
                if let Some(value) = value {
                    self.runtime.insert(key.clone(), value.clone());
                } else if key.starts_with(CONTINUATION_PREFIX) {
                    self.retire_continuation(key);
                } else {
                    self.runtime.remove(key);
                }
            }
            Operation::ObservePending(key, refresh) => {
                // Preserve output changes already applied at this WAL position.
                if let Some(record) = self.pending.get_mut(key) {
                    refresh.apply(Arc::make_mut(record));
                } else {
                    let mut record = PendingRecord::default();
                    refresh.apply(&mut record);
                    self.pending.insert(key.clone(), Arc::new(record));
                }
            }
            Operation::PutEntry(key, record) => {
                let previous = self.entries.insert(key.clone(), Arc::clone(record));
                self.missing_volume_count += usize::from(record.is_missing_volume());
                let waiting = record.waits_for_volume();
                if let Some(before) = &previous { self.volume_members.update(key, before, false); }
                self.volume_members.update(key, record, true);
                if let Some(before) = previous.filter(|entry| entry.waits_for_volume()) {
                    self.missing_volume_count -= usize::from(before.is_missing_volume());
                    // Metadata refreshes can replace the Arc without changing the input.
                    if !waiting || before.is_missing_volume() != record.is_missing_volume() || before.file_id != record.file_id || before.size != record.size {
                        return self.volume_checks.remove(key).and_then(|check| check.prepared);
                    }
                }
            }
            Operation::RefreshEntry(key, mtime, usn) => {
                if let Some(record) = self.entries.get_mut(key) {
                    let record = Arc::make_mut(record);
                    record.mtime = *mtime;
                    record.change_usn = *usn;
                }
            }
            Operation::Delete(Collection::Pending, key) => {
                self.pending.remove(key);
            }
            Operation::Delete(collection @ (Collection::Entries | Collection::SettledEntries), key) => {
                let previous = self.entries.remove(key);
                if *collection == Collection::Entries {
                    if let Some(id) = previous.as_deref().and_then(EntryRecord::continuation) {
                        if let Some(record) = self.runtime.get_mut(id) {
                            let record = Arc::make_mut(record);
                            let remaining = record["remaining"].as_u64().unwrap_or_default().saturating_sub(1);
                            record["remaining"] = remaining.into();
                            record["abandoned"] = true.into();
                            if remaining == 0 { self.retire_continuation(id); }
                        }
                    }
                }
                if let Some(before) = previous.filter(|entry| entry.waits_for_volume()) {
                    self.volume_members.update(key, &before, false);
                    self.missing_volume_count -= usize::from(before.is_missing_volume());
                    return self.volume_checks.remove(key).and_then(|check| check.prepared);
                }
            }
            Operation::SetMetadata(generation, signature) => {
                self.password_generation = *generation;
                self.password_source_signature = signature.clone();
            }
            Operation::SetCursors(cursors) => self.cursors = cursors.clone(),
        }
        None
    }

    fn retire_continuation(&mut self, id: &str) {
        if self.runtime.remove(id).is_none() { return; }
        let start = continuation_output_key(id, "");
        // The ASCII '}' immediately follows the output key's '|' separator.
        let end = format!("{CONTINUATION_OUTPUT_PREFIX}{id}}}");
        for _ in self.runtime.extract_if(start..end, |_, _| true) {}
    }
}

/// A batch of decoded operations, shared with the WAL writer at submission.
#[derive(Default, Serialize)]
#[serde(transparent)]
pub(crate) struct NativeWatchOperations(Vec<Operation>);

impl NativeWatchOperations {
    pub(crate) fn empty() -> Self {
        Self::default()
    }

    pub(crate) fn set_runtime(&mut self, key: String, value: Option<Value>) {
        self.0.push(Operation::Runtime(key, value.map(Arc::new)));
    }

    pub(crate) fn exclude_recovery_files(owner: &str, paths: Vec<String>) -> Self {
        Self(vec![Operation::Output(watch_path_key(owner), OutputChange::ExcludeRecovery { paths })])
    }

    pub(crate) fn finished_output_identity(&self) -> Option<&str> {
        match self.0.last()? {
            Operation::Output(_, OutputChange::Finish { identity, keep: true, .. }) => identity.as_deref(),
            _ => None,
        }
    }

    pub(crate) fn relocate_output(
        &mut self,
        owner: &str,
        source: String,
        leaf: String,
        destination: String,
        identity: String,
    ) {
        self.0.push(Operation::Output(
            watch_path_key(owner),
            OutputChange::Relocate { source, leaf, destination, identity },
        ));
    }

    pub(crate) fn put_entry(&mut self, entry: Arc<EntryRecord>) {
        self.0.push(Operation::PutEntry(watch_path_key(&entry.path), entry));
    }

    pub(crate) fn finish_pending(&mut self, path: &str, entry: Option<Arc<EntryRecord>>) {
        self.complete_entry(path, entry, false, true);
    }

    pub(crate) fn complete_entry(&mut self, path: &str, entry: Option<Arc<EntryRecord>>, settled: bool, retire_pending: bool) {
        let key = watch_path_key(path);
        let collection = if settled { Collection::SettledEntries } else { Collection::Entries };
        if retire_pending { self.retire_pending(key.clone()); }
        let retry = match entry {
            Some(entry) => Operation::PutEntry(key, entry),
            None => Operation::Delete(collection, key),
        };
        self.0.push(retry);
    }

    pub(crate) fn retire_pending(&mut self, key: String) {
        self.0.push(Operation::Delete(Collection::Pending, key));
    }

    pub(crate) fn update_volume_candidates(&mut self, state: &NativeWatchState,
        mut selected: impl Iterator<Item = String>, mut resolve: impl FnMut(&mut EntryRecord)) {
        let Some(first) = selected.next() else { return; };
        let mut affected = HashMap::new();
        {
            let data = state.lock();
            if data.volume_members.is_empty() { return; }
            for path in std::iter::once(first).chain(selected) {
                for head in data.volume_members.owners(&path) {
                    let entry = &data.entries[head.as_ref()];
                    if entry.failure_payload.contains_key("volume_candidates") {
                        affected.entry(Arc::clone(head)).or_insert_with(|| Arc::clone(entry));
                    }
                }
            }
        }
        if affected.is_empty() { return; }
        // A newer disposition in this batch supersedes the previous blocker.
        for op in &self.0 {
            if let Operation::PutEntry(id, _) | Operation::Delete(Collection::Entries | Collection::SettledEntries, id) = op {
                affected.remove(id.as_str());
            }
        }
        for entry in affected.into_values() {
            let mut next = entry.as_ref().clone();
            resolve(&mut next);
            if next.failure_payload.get("volume_candidates") != entry.failure_payload.get("volume_candidates") {
                self.put_entry(Arc::new(next));
            }
        }
    }

    pub(crate) fn retire_entries(keys: impl IntoIterator<Item = String>) -> Self {
        Self(keys.into_iter()
            .map(|key| Operation::Delete(Collection::Entries, key))
            .collect())
    }

    pub(crate) fn password_generation(generation: i64, signature: String) -> Self {
        Self(vec![Operation::SetMetadata(generation, signature)])
    }

    pub(crate) fn extend(&mut self, other: Self) {
        self.0.extend(other.0);
    }
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Frozen checkpoint view; writing it never touches the live maps.
#[derive(Serialize)]
pub(crate) struct NativeWatchSnapshot {
    #[serde(skip)]
    checkpoint_seq: u64,
    password_generation: i64,
    password_source_signature: String,
    watch_cursors: BTreeMap<String, Cursor>,
    // Only records go on disk. Keep the immutable records without their
    // derived map keys, retry counters or look-up tables.
    pending_work: Vec<Arc<PendingRecord>>,
    entries: Vec<Arc<EntryRecord>>,
    runtime: BTreeMap<String, Arc<Value>>,
}

trait RecordPath {
    fn path(&self) -> &str;
}
impl RecordPath for PendingRecord {
    fn path(&self) -> &str {
        &self.path
    }
}
impl RecordPath for EntryRecord {
    fn path(&self) -> &str {
        &self.path
    }
}

fn read_records<'de, D, T>(deserializer: D) -> Result<HashMap<String, Arc<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de> + RecordPath,
{
    struct Visitor<T>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de> + RecordPath> serde::de::Visitor<'de> for Visitor<T> {
        type Value = HashMap<String, Arc<T>>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("state records")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let mut records = HashMap::with_capacity(seq.size_hint().unwrap_or(0).min(4096));
            while let Some(record) = seq.next_element::<T>()? {
                if records
                    .insert(watch_path_key(record.path()), Arc::new(record))
                    .is_some()
                {
                    return Err(serde::de::Error::custom("duplicate state record"));
                }
            }
            Ok(records)
        }
    }
    deserializer.deserialize_seq(Visitor(std::marker::PhantomData))
}

#[derive(Deserialize)]
struct SnapshotInput {
    password_generation: i64,
    password_source_signature: String,
    watch_cursors: BTreeMap<String, Cursor>,
    #[serde(deserialize_with = "read_records")]
    pending_work: HashMap<String, Arc<PendingRecord>>,
    #[serde(deserialize_with = "read_records")]
    entries: HashMap<String, Arc<EntryRecord>>,
    runtime: BTreeMap<String, Arc<Value>>,
}

impl NativeWatchSnapshot {
    /// Encode, write and fsync the snapshot to a temporary file.
    pub(crate) fn write(&self, path: &Path) -> std::io::Result<u64> {
        let mut file = TrackedFile::open_with(path, |options| {
            options.write(true).create(true).truncate(true);
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                const FILE_FLAG_SEQUENTIAL_SCAN: u32 = 0x0800_0000;
                options.custom_flags(FILE_FLAG_SEQUENTIAL_SCAN);
            }
        })?;
        let bytes = wal::write_snapshot(
            &mut file,
            Kind::TaskSnapshot,
            self.checkpoint_seq,
            self,
        )?;
        file.sync_all()?;
        Ok(bytes)
    }
}

/// Records applied from one journal segment.
pub(crate) struct NativeWatchReplay {
    pub(crate) applied_seq: u64,
    pub(crate) records: u64,
    pub(crate) bytes: u64,
    pub(crate) truncate_to: Option<u64>,
}

fn entry_event(record: &EntryRecord) -> Value {
    let mut event = serde_json::json!({"event":record.status,"path":record.path,"ts":record.last_attempt_at,
        "error":record.last_error,"error_kind":record.failure_kind});
    if let Some(group) = record.failure_payload.get("source_group") {
        event["group"] = group.clone();
    }
    if let Some(segments) = record.failure_payload.get("segments") {
        event["segments"] = segments.clone();
    }
    event
}

pub(crate) struct NativeWatchState {
    data: Arc<Mutex<StateData>>,
    pub(crate) outputs: active_outputs::OutputReservations,
    events: Mutex<Option<std::sync::Weak<crate::event_log::Shared>>>,
}

/// A catalog can outlive its journal. Never keep the journal's prepared
/// discovery plans alive through their own catalog.
pub(crate) struct VolumeOwners(std::sync::Weak<Mutex<StateData>>);

impl VolumeOwners {
    pub(crate) fn contains(&self, key: &str) -> bool {
        self.0.upgrade().is_some_and(|state| {
            let data = state.lock().unwrap_or_else(|e| e.into_inner());
            data.entries.get(key).is_some_and(|entry| entry.waits_for_volume())
                || data.pending.get(key).is_some_and(|pending| pending.has_output_work())
        })
    }
}

impl NativeWatchState {
    pub(crate) fn volume_owners(&self) -> VolumeOwners {
        VolumeOwners(Arc::downgrade(&self.data))
    }

    pub(crate) fn with_event_projection<T>(&self, publish: impl FnOnce(Vec<Value>) -> T) -> T {
        // Use the existing sink mutex to order snapshot publication with apply's
        // state mutation + notifications. The data-map lock still ends before
        // member checks and projection serialization.
        let _publication = self.events.lock().unwrap();
        publish(self.event_projection())
    }
    fn event_projection(&self) -> Vec<Value> {
        let mut entries: Vec<_> = {
            let data = self.lock();
            data.entries
                .values()
                .filter(|record| record.displays_blocker())
                .cloned()
                .collect()
        };
        let mut rows = Vec::new();
        let mut member_presence = HashMap::new();
        entries.sort_by(|a, b| {
            a.last_attempt_at
                .total_cmp(&b.last_attempt_at)
                .then_with(|| a.path.cmp(&b.path))
        });
        for record in &entries {
            let mut status = entry_event(record);
            if let Some(group) = status.get_mut("group") {
                // A member can disappear after its blocker WAL commit (even
                // while offline). Verify only recorded member presence; never
                // probe or rediscover an archive for the GUI projection.
                if let Some(members) = group["members"].as_array_mut() {
                    let count = members.len();
                    members.retain(|member| {
                        member.as_str().is_some_and(|member| {
                            !*member_presence
                                .entry(watch_path_key(member))
                                .or_insert_with(|| recorded_file_is_absent(member))
                        })
                    });
                    if members.len() != count {
                        crate::event_log::retain_waiting_members(&mut status, |member|
                            !member_presence.get(&watch_path_key(member)).copied().unwrap_or(false));
                    }
                }
            }
            rows.push(status);
        }
        rows
    }
    pub(crate) fn lock(&self) -> MutexGuard<'_, StateData> {
        self.data
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
    pub(crate) fn apply(&self, operations: &NativeWatchOperations) -> Vec<Arc<crate::pipeline::PreparedVolume>> {
        enum Notification {
            Blocked(Arc<EntryRecord>),
            Cleared(Arc<EntryRecord>),
        }
        let publication = self.events.lock().unwrap();
        let events = publication.as_ref().and_then(std::sync::Weak::upgrade);
        let mut notifications = Vec::new();
        let mut retired_plans = Vec::new();
        {
            let mut data = self.lock();
            let mut removed = Vec::new();
            let mut blockers = Vec::new();
            for operation in operations.0.iter() {
                if events.is_some() {
                    match operation {
                        Operation::Delete(Collection::Entries | Collection::SettledEntries, path) => {
                            if let Some(record) = data.entries.get(path) {
                                removed.push(Arc::clone(record));
                            }
                        }
                        Operation::PutEntry(path, record) if record.displays_blocker() => {
                            blockers.push((path, record));
                        }
                        _ => {}
                    }
                }
                retired_plans.extend(data.apply(operation));
            }
            data.trim_retired_storage();
            // One WAL batch can replace a provisional member with its real
            // head. Publish the committed state, never the temporary gap
            // between Delete(old) and PutEntry(head), which clears GUI groups.
            if events.is_some() {
                for record in removed {
                    let group = record.failure_payload.get("source_group");
                    let remaining = group
                        .and_then(|g| g["members"].as_array())
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .chain(std::iter::once(record.path.as_str()))
                        .filter_map(|member| data.entries.get(&watch_path_key(member)))
                        .max_by(|a, b| a.last_attempt_at.total_cmp(&b.last_attempt_at));
                    if let Some(record) = remaining {
                        notifications.push(Notification::Blocked(Arc::clone(record)));
                    } else {
                        notifications.push(Notification::Cleared(record));
                    }
                }
                for (path, record) in blockers {
                    if data.entries.get(path).is_some_and(|current| Arc::ptr_eq(current, record)) {
                        notifications.push(Notification::Blocked(Arc::clone(record)));
                    }
                }
            }
        }
        // The authoritative map lock never covers log projection/serialization.
        if let Some(events) = events {
            let mut published = (notifications.len() > 1).then(HashSet::new);
            for notification in notifications {
                let event = match notification {
                    Notification::Blocked(record) => {
                        if published.as_mut().is_some_and(|seen| !seen.insert(Arc::as_ptr(&record))) {
                            continue;
                        }
                        entry_event(&record)
                    }
                    Notification::Cleared(record) => {
                        let task_path = record.failure_payload.get("source_group")
                            .and_then(|group| group["path"].as_str()).unwrap_or(&record.path);
                        serde_json::json!({"event":"blocker_cleared","path":record.path,"task_path":task_path})
                    }
                };
                let _ = events.submit(event);
            }
        }
        // Retire large prepared plans after the caller releases the WAL frontier.
        retired_plans
    }

}

pub(crate) fn continuation_output_key(id: &str, path: &str) -> String {
    format!("{CONTINUATION_OUTPUT_PREFIX}{id}|{path}")
}

pub(crate) enum OutputAction<'a> {
    Start { exclusive: bool, unpublished: &'a mut Option<std::fs::File> },
    Finish(bool),
}

impl NativeWatchState {
    pub(crate) fn refresh_entry_observation(
        &self, key: &str, before: &EntryRecord, mtime: f64, change_usn: i64,
    ) -> NativeWatchOperations {
        if self.lock().entries.get(key).is_some_and(|entry| std::ptr::eq(entry.as_ref(), before)) {
            NativeWatchOperations(vec![Operation::RefreshEntry(key.to_owned(), mtime, change_usn)])
        } else {
            NativeWatchOperations::empty()
        }
    }

    /// Preserve output ownership while updating the input observation. The same
    /// operations back in-memory queues, admissions and durable USN checkpoints.
    pub(crate) fn pending_operations(
        &self,
        updates: impl IntoIterator<Item = PendingUpdate>,
        force: bool,
        password_scope_dir: &str,
        internal_recovery: bool,
        cursors: Option<BTreeMap<String, Cursor>>,
    ) -> NativeWatchOperations {
        let recovery_batch = cursors.is_some();
        let mut operations = Vec::with_capacity(1);
        for update in updates {
            let (PendingObservation(path, size, mtime, file_id, change_usn), root, scope) = &update;
            let key = crate::path_keys::path_key(path);
            // The cursor barrier also covers previously persisted observations.
            if recovery_batch && self.lock().pending.get(&key).is_some_and(|record| {
                record.durable_owner
                    && record.size == *size
                    && record.mtime == *mtime
                    && record.file_id == *file_id
                    && record.change_usn == *change_usn
                    && record.force == force
                    && (root.is_empty() || record.source_input_root == *root)
                    && scope.as_ref().is_none_or(|scope| record.discovery_scope == *scope)
            }) {
                continue;
            }
            operations.push(Operation::ObservePending(key, Box::new(PendingRefresh {
                update,
                password_scope_dir: password_scope_dir.to_owned(),
                force,
                internal_recovery,
            })));
        }
        if let Some(cursors) = cursors {
            let mut merged = self.lock().cursors.clone();
            merged.extend(cursors);
            operations.push(Operation::SetCursors(merged));
        }
        NativeWatchOperations(operations)
    }

    pub(crate) fn protect_output_operation(
        &self,
        owner: &str,
        source: String,
    ) -> Option<NativeWatchOperations> {
        let key = watch_path_key(owner);
        self.lock()
            .pending
            .contains_key(&key)
            .then(|| NativeWatchOperations(vec![Operation::Output(
                key,
                OutputChange::Protect { sources: [source] },
            )]))
    }
    /// Build a bounded WAL delta without exporting a growing pending record.
    pub(crate) fn output_operation(
        &self,
        owner: &str,
        task: String,
        output: String,
        action: OutputAction<'_>,
    ) -> std::io::Result<Option<NativeWatchOperations>> {
        use crate::filesystem::unpublished_output;
        let key = watch_path_key(owner);
        {
            let data = self.lock();
            let Some(record) = data.pending.get(&key) else {
                return Ok(None);
            };
            if let OutputAction::Finish(keep) = action {
                let active = record.active_outputs.contains(&task, &output);
                if !active {
                    let output_key = watch_path_key(&output);
                    if !keep {
                        // Rollback can remove a previously committed output.
                        // Finish must revoke its retained recovery output
                        // even after the active reservation has been cleared.
                        if !record.committed_roots.covers_key(&output_key) {
                            return Ok(None);
                        }
                    } else if !record.committed_roots.0.contains_key(&output_key) {
                        return Ok(record.committed_roots.covers_key(&output_key).then(NativeWatchOperations::empty));
                    }
                }
            }
        }
        let change = match action {
            OutputAction::Finish(keep) => {
                // Flattening can replace the directory. Bind the cleanup receipt to
                // the object still present at the final path.
                let identity = if keep { Some(crate::filesystem::directory_identity(&output)?) } else { None };
                OutputChange::Finish { task, output, keep, identity }
            }
            OutputAction::Start { exclusive, unpublished } => {
                let path = Path::new(&output);
                let source = Path::new(&task);
                let mut created = unpublished_output::open_root(source, path, exclusive).map_err(|error| {
                    if exclusive && error.kind() == std::io::ErrorKind::AlreadyExists {
                        crate::pipeline::OutputCreateError::wrap(error)
                    } else { error }
                })?;
                // The create handle already proves this object is a directory.
                // Bind its identity and resolved name to that same object.
                let identity = match &created {
                    Some(file) => crate::io::reader::windows_file_id(file).map(crate::filesystem::format_object_id),
                    None => crate::filesystem::directory_identity(&output),
                };
                let (identity, paths) = identity.and_then(|id| {
                    crate::path_keys::output_path_aliases_from(path, created.as_ref()).map(|paths| (id, paths))
                }).inspect_err(|_| {
                    if created.is_some() {
                        drop(created.take());
                        unpublished_output::reclaim_empty(source, path);
                    }
                })?;
                *unpublished = created;
                if paths.iter().any(|path| self.owns_path(path)) {
                    if self.lock().pending.get(&key).is_some_and(|record| {
                        record.active_outputs.contains(&task, &output)
                            && record.output_identities.get(&output) == Some(&identity)
                    }) {
                        return Ok(Some(NativeWatchOperations::empty()));
                    }
                } else {
                    self.register_output_paths(&paths, &[&identity]);
                }
                OutputChange::Start { task, output, identity }
            }
        };
        Ok(Some(NativeWatchOperations(vec![Operation::Output(key, change)])))
    }

    pub(crate) fn runtime_record(&self, key: &str) -> Option<Arc<Value>> {
        self.lock().runtime.get(key).cloned()
    }

    pub(crate) fn take_source_cleanup(&self, key: &str) -> Option<Arc<Value>> {
        debug_assert!(key.starts_with(SOURCE_DELETE_PREFIX));
        self.lock().runtime.remove(key)
    }

    pub(crate) fn runtime_keys(&self, prefix: &str) -> Vec<String> {
        self.project_runtime(prefix, |key, _| Some(key.to_owned()))
    }

    pub(crate) fn project_runtime<T>(
        &self,
        prefix: &str,
        mut project: impl FnMut(&str, &Arc<Value>) -> Option<T>,
    ) -> Vec<T> {
        self.lock().runtime_prefix(prefix).filter_map(|(key, value)| project(key, value)).collect()
    }

    pub(crate) fn owns_path(&self, path: &str) -> bool {
        active_outputs::covers_path(&self.outputs, path)
    }

    pub(crate) fn new() -> Self {
        Self {
            data: Arc::default(),
            outputs: Arc::default(),
            events: Mutex::new(None),
        }
    }

    pub(crate) fn attach_events(&self, log: &crate::event_log::NativeEventLog) {
        *self.events.lock().unwrap() = Some(Arc::downgrade(log.shared()));
    }

    pub(crate) fn unload(&self) {
        *self.lock() = StateData::default();
    }

    pub(crate) fn password_generation(&self) -> i64 {
        self.lock().password_generation
    }

    pub(crate) fn password_source_signature(&self) -> String {
        self.lock().password_source_signature.clone()
    }

    pub(crate) fn pending(&self, path: &str) -> Option<Arc<PendingRecord>> {
        self.pending_by_key(&watch_path_key(path))
    }

    pub(crate) fn pending_by_key(&self, key: &str) -> Option<Arc<PendingRecord>> {
        self.lock().pending.get(key).cloned()
    }

    pub(crate) fn entry(&self, path: &str) -> Option<Arc<EntryRecord>> {
        self.entry_by_key(&watch_path_key(path))
    }

    pub(crate) fn entry_by_key(&self, key: &str) -> Option<Arc<EntryRecord>> {
        self.lock().entries.get(key).cloned()
    }

    pub(crate) fn volume_check_needed(&self, key: &str, entry: &EntryRecord, revision: u64, force: bool) -> bool {
        let data = self.lock();
        data.owns_volume_check(key, entry)
            && (force || data.volume_checks.get(key).is_none_or(|check| check.revision != revision))
    }

    pub(crate) fn record_volume_check(&self, key: String, entry: &EntryRecord, revision: u64,
        prepared: Option<Arc<crate::pipeline::PreparedVolume>>,
    ) {
        let mut data = self.lock();
        if data.owns_volume_check(&key, entry) {
            let old = data.volume_checks.insert(key, VolumeCheck { revision, prepared });
            drop(data);
            drop(old);
        }
    }

    pub(crate) fn take_prepared_volumes<'a>(&self, keys: impl Iterator<Item = &'a str>,
        plans: &mut Vec<Arc<crate::pipeline::PreparedVolume>>,
    ) -> u64 {
        let mut revision = crate::scan::catalog::current_revision();
        let mut data = self.lock();
        if data.volume_checks.is_empty() { return revision; }
        for key in keys {
            if let Some(check) = data.volume_checks.get_mut(key) {
                if let Some(plan) = check.prepared.take() {
                    revision = revision.min(check.revision);
                    plans.push(plan);
                }
            }
        }
        revision
    }

    pub(crate) fn forget_volume_checks(&self, key: &str, recursive: bool) {
        let mut data = self.lock();
        let own = data.volume_checks.remove(key);
        let descendants: Vec<_> = if recursive {
            data.volume_checks.extract_if(|path, _| is_path_under(path, key))
                .filter_map(|(_, check)| check.prepared).collect()
        } else { Vec::new() };
        data.trim_volume_checks();
        drop(data);
        drop((own, descendants));
    }

    pub(crate) fn clear_volume_checks(&self) {
        let retired = std::mem::take(&mut self.lock().volume_checks);
        drop(retired);
    }

    pub(crate) fn has_missing_volume_blockers(&self) -> bool {
        self.lock().missing_volume_count != 0
    }

    // Snapshot and WAL decoding create separate copies of a winning layout
    // for each blocker. Re-share them on startup before checking files, even
    // when a stale layout will not be admitted to the live index.
    pub(crate) fn restore_selections(&self) -> std::collections::BTreeSet<Arc<crate::runtime::CompletedFamily>> {
        let mut unique = std::collections::BTreeSet::new();
        for entry in self.lock().entries.values_mut() {
            if entry.selections.is_empty() { continue; }
            for family in &mut Arc::make_mut(entry).selections {
                if let Some(shared) = unique.get(family) {
                    *family = Arc::clone(shared);
                } else {
                    unique.insert(Arc::clone(family));
                }
            }
        }
        unique
    }

    pub(crate) fn has_volume_waiters(&self) -> bool {
        !self.lock().volume_members.is_empty()
    }

    pub(crate) fn volume_entries(&self, key: &str, recursive: bool) -> Vec<(Arc<str>, Arc<EntryRecord>)> {
        let data = self.lock();
        data.volume_members.affected(key, recursive).into_iter().map(|head| {
            let entry = Arc::clone(&data.entries[head.as_ref()]);
            (head, entry)
        }).collect()
    }

    pub(crate) fn pending_items(&self) -> Vec<Arc<PendingRecord>> {
        self.lock().pending.values().cloned().collect()
    }

    pub(crate) fn entry_items(&self, blocker: &str) -> Vec<Arc<EntryRecord>> {
        self.lock()
            .entries
            .values()
            .filter(|value| value.blocks(blocker))
            .cloned()
            .collect()
    }

    /// Configuration retirement only visits resident state, never file-index rows.
    pub(crate) fn scope_retirement_operations(
        &self,
        scopes: &[crate::scan::scope::NativeDiscoveryScope],
    ) -> NativeWatchOperations {
        let scope_roots: HashMap<_, _> = scopes.iter().map(|scope| (scope.key(), scope)).collect();
        let (mut operations, cursor_check) = {
            let data = self.lock();
            let recovery_roots: HashSet<_> = data
                .pending
                .values()
                .flat_map(|record| {
                    record
                        .active_outputs
                        .keys()
                        .chain(record.active_outputs.values())
                        .chain(record.committed_roots.iter())
                        .map(|path| watch_path_key(path))
                })
                .map(|mut key| {
                    key.truncate(key.trim_end_matches('\\').len());
                    key
                })
                .collect();
            let operations = data
                .entries
                .iter()
                .filter(|(key, record)| {
                    !crate::path_keys::path_ancestors(key).any(|ancestor| {
                        scope_roots.get(ancestor).is_some_and(|scope| scope.contains_key(key))
                    })
                        && !record
                            .failure_payload
                            .get("source_input_root")
                            .and_then(Value::as_str)
                            .filter(|_| record.failure_payload.contains_key("discovery_scope"))
                            .is_some_and(|root| scope_roots.contains_key(watch_path_key(root).trim_end_matches('\\')))
                        && !data.pending.contains_key(*key)
                        && !crate::path_keys::path_ancestors(key)
                            .any(|ancestor| recovery_roots.contains(ancestor))
                })
                .map(|(key, _)| Operation::Delete(Collection::Entries, key.clone()))
                .collect::<Vec<_>>();
            let cursor_check = (!data.cursors.is_empty()).then(|| {
                let directories: HashSet<_> = scopes
                    .iter()
                    .map(|scope| scope.root.as_str())
                    .chain(data.pending.values().map(|record| {
                        Path::new(&record.path)
                            .parent()
                            .and_then(Path::to_str)
                            .unwrap_or(&record.path)
                    }))
                    .collect();
                (
                    directories.into_iter().map(str::to_owned).collect::<Vec<_>>(),
                    data.cursors.clone(),
                )
            });
            (operations, cursor_check)
        };

        // The journal commit orders cursor changes. Release the resident state
        // lock for readers while the resolver accesses the filesystem.
        if let Some((directories, mut cursors)) = cursor_check {
            if let Some(volumes) = directories.iter().map(|directory| {
                crate::filesystem::resolve_output_volume_key(directory).map(|volume| volume.to_lowercase())
            }).collect::<Option<HashSet<_>>>() {
                let previous_count = cursors.len();
                cursors.retain(|key, _| volumes.contains(key));
                if cursors.len() != previous_count {
                    operations.push(Operation::SetCursors(cursors));
                }
            }
        }
        NativeWatchOperations(operations)
    }

    pub(crate) fn entries_in_scope(
        &self,
        key: Option<&str>,
        recursive: bool,
    ) -> Vec<(String, Arc<EntryRecord>)> {
        let data = self.lock();
        let owned = |(key, record): (&String, &Arc<EntryRecord>)| (key.clone(), Arc::clone(record));
        match key {
            None => data.entries.iter().map(owned).collect(),
            Some(key) if !recursive => data.entries.get_key_value(key).map(owned).into_iter().collect(),
            Some(key) => data.entries.iter()
                .filter(|(candidate, _)| *candidate == key || is_path_under(candidate, key))
                .map(owned)
                .collect(),
        }
    }

    pub(crate) fn departure_operations(
        &self,
        missing: impl Iterator<Item = (String, Arc<EntryRecord>)>,
        departed_admissions: Vec<String>,
    ) -> NativeWatchOperations {
        let mut operations = NativeWatchOperations::empty();
        let mut entries = {
            let data = self.lock();
            let mut entries: Vec<_> = missing.filter_map(|(key, entry)| {
                data.entries.get(&key).is_some_and(|current| Arc::ptr_eq(&entry, current)).then_some(key)
            }).collect();
            for key in departed_admissions {
                let pending = data.pending.get(&key);
                if pending.is_some_and(|record| record.has_output_work()) { continue; }
                let has_entry = data.entries.contains_key(&key);
                match (pending.is_some(), has_entry) {
                    (true, true) => { operations.retire_pending(key.clone()); entries.push(key); }
                    (true, false) => operations.retire_pending(key),
                    (false, true) => entries.push(key),
                    (false, false) => (),
                }
            }
            entries
        };
        entries.sort_unstable();
        entries.dedup();
        operations.0.extend(entries.into_iter().map(|key| Operation::Delete(Collection::Entries, key)));
        operations
    }

    #[cfg(test)]
    pub(crate) fn watch_cursors(&self) -> BTreeMap<String, Cursor> {
        self.lock().cursors.clone()
    }

    pub(crate) fn watch_cursor(&self, volume_key: &str) -> Option<Cursor> {
        self.lock().cursors.get(&volume_key.to_lowercase()).copied()
    }

    pub(crate) fn capture(&self, checkpoint_seq: u64) -> NativeWatchSnapshot {
        let data = self.lock();
        NativeWatchSnapshot {
            checkpoint_seq,
            password_generation: data.password_generation,
            password_source_signature: data.password_source_signature.clone(),
            watch_cursors: data.cursors.clone(),
            pending_work: data.pending.values().cloned().collect(),
            entries: data.entries.values().cloned().collect(),
            runtime: data.runtime.clone(),
        }
    }

    /// Replace the maps with the snapshot at ``path``.
    pub(crate) fn load_snapshot(&self, path: &Path) -> std::io::Result<u64> {
        let (checkpoint_seq, data) = load_snapshot_file(path)?;
        *self.lock() = data;
        Ok(checkpoint_seq)
    }

    /// Replay already established this boundary while holding the path gate.
    pub(crate) fn truncate_journal_tail(path: &Path, valid_bytes: u64) -> std::io::Result<()> {
        let file = TrackedFile::open_with(path, |options| {
            options.read(true).write(true);
        })?;
        file.set_len(valid_bytes)?;
        file.sync_all()
    }

    /// Apply one journal segment after ``checkpoint_seq``; errors carry the WAL diagnosis.
    pub(crate) fn replay_segment(
        &self,
        path: &Path,
        checkpoint_seq: u64,
        expected_seq: u64,
    ) -> std::io::Result<NativeWatchReplay> {
        let mut data = self.lock();
        let result = replay_segment_file(&mut data, path, checkpoint_seq, expected_seq);
        data.trim_retired_storage();
        result
    }
}

/// Absolute Windows filesystem key shared with discovery.
pub(crate) fn watch_path_key(path: &str) -> String {
    let absolute = if path.is_empty() {
        std::env::current_dir().unwrap_or_default()
    } else {
        std::path::absolute(path).unwrap_or_else(|_| Path::new(path).to_path_buf())
    };
    crate::path_keys::path_key(&absolute.to_string_lossy())
}

pub(crate) fn is_path_under(path: &str, root: &str) -> bool {
    let root = root.trim_end_matches('\\');
    path.len() > root.len() && path.starts_with(root) && path.as_bytes()[root.len()] == b'\\'
}

fn invalid(message: impl Into<String>) -> std::io::Error {
    std::io::Error::other(message.into())
}

fn load_snapshot_file(path: &Path) -> std::io::Result<(u64, StateData)> {
    let file = TrackedFile::open(path)?;
    let (checkpoint_seq, snapshot): (_, SnapshotInput) =
        wal::read_snapshot(file, Kind::TaskSnapshot)
            .map_err(|error| invalid(format!("corrupt watch state snapshot at {}: {error}", path.display())))?;
    if snapshot.password_generation < 0 {
        return Err(invalid(format!(
            "corrupt watch state snapshot at {}: negative password_generation", path.display()
        )));
    }
    let password_generation = snapshot.password_generation;
    let mut volume_members = MemberIndex::default();
    for (key, entry) in &snapshot.entries { volume_members.update(key, entry, true); }
    let data = StateData {
        runtime: snapshot.runtime,
        pending: snapshot.pending_work,
        missing_volume_count: snapshot.entries.values().filter(|entry| entry.is_missing_volume()).count(),
        volume_members,
        entries: snapshot.entries,
        password_generation,
        password_source_signature: snapshot.password_source_signature,
        cursors: snapshot
            .watch_cursors
            .into_iter()
            .map(|(key, cursor)| (key.to_lowercase(), cursor))
            .collect(),
        volume_checks: HashMap::new(),
    };
    Ok((checkpoint_seq, data))
}

fn replay_segment_file(
    data: &mut StateData,
    path: &Path,
    checkpoint_seq: u64,
    mut expected_seq: u64,
) -> std::io::Result<NativeWatchReplay> {
    let diagnose = |error| invalid(format!("corrupt watch state journal at {}: {error}", path.display()));
    let file = TrackedFile::open(path)?;
    let mut reader = wal::Reader::new(file, Kind::TaskWal).map_err(diagnose)?;
    let mut replay = NativeWatchReplay {
        applied_seq: 0,
        records: 0,
        bytes: 0,
        truncate_to: None,
    };
    while let Some(seq) = reader.next(Some(checkpoint_seq)).map_err(diagnose)? {
        let decoded: Vec<Operation> = wal::decode(&reader.payload).map_err(|error| {
            invalid(format!("invalid watch state operation at {}: {error}", path.display()))
        })?;
        if decoded.is_empty() {
            return Err(invalid(format!("invalid watch state operations at {}", path.display())));
        }
        if seq != expected_seq {
            return Err(invalid(format!(
                "non-contiguous watch state sequence at {}: expected {expected_seq}, got {seq}", path.display()
            )));
        }
        for operation in &decoded {
            let _ = data.apply(operation);
        }
        replay.applied_seq = seq;
        expected_seq = seq
            .checked_add(1)
            .ok_or_else(|| invalid("watch state sequence overflow"))?;
        replay.records += 1;
        replay.bytes += (wal::FRAME_HEADER_BYTES + reader.payload.len()) as u64;
    }
    replay.truncate_to = reader.torn.then_some(reader.valid_end);
    Ok(replay)
}

#[cfg(test)]
#[path = "../tests/unit/watch_store/tests.rs"]
mod tests;
