//! Resident Watch state records owned by Rust.
//!
//! Typed record maps, operation application, and the snapshot and journal codecs
//! share one durable representation with the Watch scheduler.

use crate::collections::{trim_map, SmallOrderedSet};
use crate::event_log::TaskEvent;
use crate::filesystem::ObjectId;
use crate::postprocess::FileBaseline;
use crate::io::resource_lifecycle::TrackedFile;
use crate::path_keys::{descendant_key_range, path_ancestors};
pub(crate) use crate::path_keys::absolute_path_key as watch_path_key;
use crate::pipeline::{FailureKind, GeneratedSource};
use crate::wal::{self, Kind};
use serde::{Deserialize, Serialize};
pub(crate) mod runtime_records;
use runtime_records::{read_runtime, RuntimeKey, RuntimeRecord};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Bound::{Included, Unbounded};
use std::path::{Path, PathBuf};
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
pub(crate) struct PathSet(BTreeMap<Box<str>, Option<Box<str>>>);
impl Serialize for PathSet {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.iter())
    }
}
impl<'de> Deserialize<'de> for PathSet {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_seq(Self::default())
    }
}
impl<'de> serde::de::Visitor<'de> for PathSet {
    type Value = Self;
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("watch paths")
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(mut self, mut paths: A) -> Result<Self, A::Error> {
        while let Some(path) = paths.next_element()? { self.insert(path); }
        Ok(self)
    }
}
fn stored_path(path: String) -> (Box<str>, Option<Box<str>>) {
    let key = watch_path_key(&path);
    let spelling = (path != key).then(|| path.into_boxed_str());
    (key.into_boxed_str(), spelling)
}

fn stored_descendants(key: &str) -> std::ops::Range<Box<str>> {
    let range = descendant_key_range(key);
    range.start.into()..range.end.into()
}

impl PathSet {
    pub(crate) fn iter(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(|(key, spelling)| spelling.as_deref().unwrap_or(key))
    }
    pub(crate) fn contains(&self, path: &str) -> bool {
        self.0.contains_key(watch_path_key(path).as_str())
    }
    fn drain_under(&mut self, key: &str) -> impl Iterator<Item = Box<str>> + '_ {
        let root = self.0.remove_entry(key);
        self.0.extract_if(stored_descendants(key), |_, _| true).chain(root)
            .map(|(key, spelling)| spelling.unwrap_or(key))
    }
    fn insert(&mut self, path: String) {
        let (key, spelling) = stored_path(path);
        self.0.insert(key, spelling);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum OutputChange {
    Start {
        task: String,
        output: String,
        identity: ObjectId,
    },
    Finish {
        task: String,
        output: String,
        keep: bool,
        identity: Option<ObjectId>,
    },
    Relocate {
        source: String,
        leaf: String,
        destination: String,
        identity: ObjectId,
    },
    Protect { source: String },
    ExcludeRecovery { paths: Vec<String> },
}

// One receipt per Windows output key. A promoted directory can be shared
// by several tasks, but it has exactly one on-disk identity.
#[derive(Debug, Clone)]
pub(crate) struct OutputReceipt {
    spelling: Option<Box<str>>,
    pub(crate) identity: ObjectId,
    pub(crate) tasks: SmallOrderedSet<Arc<str>>,
    committed: bool,
}

impl OutputReceipt {
    pub(crate) fn path<'a>(&'a self, key: &'a str) -> &'a str {
        self.spelling.as_deref().unwrap_or(key)
    }

    fn attach(&mut self, active: &mut BTreeMap<Arc<str>, usize>, task: &str) {
        if self.tasks.contains(task) { return; }
        let owner = active.get_key_value(task)
            .map_or_else(|| Arc::from(task), |(name, _)| Arc::clone(name));
        self.tasks.insert(Arc::clone(&owner));
        *active.entry(owner).or_default() += 1;
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct PendingOutputs {
    pub(crate) paths: BTreeMap<Box<str>, OutputReceipt>,
    active: BTreeMap<Arc<str>, usize>,
    pub(crate) completed_sources: PathSet,
}

// Name each directory once. Rebuild the lookup keys and intern shared task
// names as the snapshot streams in, without keeping a second copy of the tree.
impl Serialize for PendingOutputs {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut rows = serializer.serialize_seq(Some(self.paths.len() + 1))?;
        rows.serialize_element(&self.completed_sources)?;
        for (key, row) in &self.paths {
            rows.serialize_element(&(row.path(key), row.identity, &row.tasks, row.committed))?;
        }
        rows.end()
    }
}
impl<'de> Deserialize<'de> for PendingOutputs {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_seq(Self::default())
    }
}
impl<'de> serde::de::Visitor<'de> for PendingOutputs {
    type Value = Self;
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("completed sources and output directories")
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(mut self, mut rows: A) -> Result<Self, A::Error> {
        self.completed_sources = rows.next_element()?.ok_or_else(|| serde::de::Error::invalid_length(0, &self))?;
        while let Some((path, identity, tasks, committed)) =
            rows.next_element::<(String, _, SmallOrderedSet<String>, _)>()?
        {
            let (key, spelling) = stored_path(path);
            let mut row = OutputReceipt { spelling, identity, tasks: Default::default(), committed };
            for task in tasks.iter() { row.attach(&mut self.active, task); }
            if self.paths.insert(key, row).is_some() {
                return Err(serde::de::Error::custom("duplicate output directory"));
            }
        }
        Ok(self)
    }
}

impl PendingOutputs {
    fn is_empty(&self) -> bool {
        self.paths.is_empty() && self.completed_sources.0.is_empty()
    }

    pub(crate) fn has_active(&self) -> bool {
        !self.active.is_empty()
    }

    pub(crate) fn uncommitted(&self) -> impl Iterator<Item = (&str, &OutputReceipt)> {
        self.paths.iter().filter(|(_, row)| !row.committed).map(|(key, row)| (key.as_ref(), row))
    }

    pub(crate) fn committed(&self) -> impl Iterator<Item = (&str, &OutputReceipt)> {
        self.paths.iter().filter(|(_, row)| row.committed).map(|(key, row)| (key.as_ref(), row))
    }

    fn covers(&self, key: &str) -> bool {
        path_ancestors(key).any(|path| self.paths.get(path).is_some_and(|row| row.committed))
    }

    fn outermost<'a>(&self, key: &'a str, task: Option<&str>) -> Option<&'a str> {
        path_ancestors(key).filter(|path| self.paths.get(*path).is_some_and(|row| {
            task.map_or_else(|| !row.tasks.is_empty(), |task| row.tasks.contains(task))
        })).last()
    }

    fn demote_children(&mut self, key: &str) {
        self.paths.extract_if(stored_descendants(key), |_, row| {
            row.committed = false;
            row.tasks.is_empty()
        }).for_each(drop);
    }

    fn commit(&mut self, key: &str) {
        if self.covers(key) { return; }
        if let Some(row) = self.paths.get_mut(key) {
            row.committed = true;
            self.demote_children(key);
        }
    }

    fn change_output(&mut self, owner: &str, change: &OutputChange) {
        match change {
            OutputChange::Start { task, output, identity } => {
                let key = watch_path_key(output).into_boxed_str();
                let entry = self.paths.entry(key);
                let canonical = entry.key().as_ref() == output;
                entry.and_modify(|row| row.identity = *identity).or_insert_with(|| OutputReceipt {
                    spelling: (!canonical).then(|| output.as_str().into()),
                    identity: *identity, tasks: Default::default(), committed: false,
                }).attach(&mut self.active, task);
            }
            OutputChange::Finish { task, output, keep, identity } => {
                let key = watch_path_key(output).into_boxed_str();
                if let Some(row) = self.paths.get_mut(&key) {
                    if row.tasks.remove(task.as_str()) {
                        let count = self.active.get_mut(task.as_str()).unwrap();
                        *count -= 1;
                        if *count == 0 { self.active.remove(task.as_str()); }
                    }
                    if !keep { row.committed = false; }
                }
                if *keep {
                    // A committed segment protects its outermost active carrier.
                    let root = if self.active.contains_key(task.as_str()) {
                        self.outermost(&key, Some(task)).unwrap_or(&key)
                    } else {
                        if task != owner && watch_path_key(task) != watch_path_key(owner) {
                            self.completed_sources.insert(task.clone());
                        }
                        &key
                    };
                    self.commit(root);
                } else {
                    self.completed_sources.drain_under(&key).for_each(drop);
                    self.demote_children(&key);
                }
                if let Some(row) = self.paths.get_mut(&key) {
                    if !row.committed && row.tasks.is_empty() {
                        self.paths.remove(&key);
                    } else if let Some(identity) = identity {
                        row.identity = *identity;
                    }
                }
            }
            OutputChange::Relocate { source, leaf, destination, identity } =>
                self.apply_output_relocation(source, leaf, destination, *identity),
            OutputChange::ExcludeRecovery { paths } => {
                for path in paths { self.completed_sources.insert(path.clone()); }
            }
            OutputChange::Protect { source } => {
                let key = watch_path_key(source);
                if let Some(root) = self.outermost(&key, None) { self.commit(root); }
            }
        }
    }

    fn apply_output_relocation(&mut self, source: &str, leaf: &str, destination: &str, identity: ObjectId) {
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
        let completed: Vec<_> = self.completed_sources.drain_under(&source_key).collect();
        for path in completed {
            self.completed_sources.insert(relocate(&path).unwrap_or_else(|| path.into()));
        }
        // Remove the entire source range before rebasing. A promoted child
        // can reuse the old wrapper's name or another task's output.
        let root = self.paths.remove_entry(source_key.as_str());
        let moved: Vec<_> = self.paths.extract_if(stored_descendants(&source_key), |_, _| true)
            .chain(root).collect();
        let mut commits = Vec::new();
        let mut merged = false;
        for (key, mut row) in moved {
            let (key, spelling) = match relocate(row.path(&key)) {
                Some(path) => stored_path(path),
                None => (key, row.spelling.take()),
            };
            row.spelling = spelling;
            if std::mem::take(&mut row.committed) { commits.push(key.clone()); }
            if let Some(existing) = self.paths.get_mut(&key) {
                merged = true;
                existing.identity = row.identity;
                for owner in row.tasks.iter() { existing.tasks.insert(owner.clone()); }
            } else {
                self.paths.insert(key, row);
            }
        }
        for key in commits {
            self.commit(&key);
            if self.paths.get(&key).is_some_and(|row| !row.committed && row.tasks.is_empty()) {
                self.paths.remove(&key);
            }
        }
        if let Some(row) = self.paths.get_mut(watch_path_key(destination).as_str()) {
            row.identity = identity;
        }
        if merged || self.active.keys().any(|task| relocate(task).is_some()) {
            // Promotion can merge tasks. Count each owner only once per directory.
            let mut active = BTreeMap::<Arc<str>, usize>::new();
            for row in self.paths.values_mut().filter(|row| !row.tasks.is_empty()) {
                let tasks = std::mem::take(&mut row.tasks);
                for old in tasks.iter() {
                    row.attach(&mut active, relocate(old).as_deref().unwrap_or(old));
                }
            }
            self.active = active;
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ContinuationParent {
    pub(crate) id: String,
    pub(crate) depth: usize,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StoredScope {
    pub(crate) discovery: crate::scan::scope::ScopeRecord,
    pub(crate) extract_depth: Option<usize>,
    pub(crate) parent: Option<ContinuationParent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PendingRecord {
    pub(crate) path: String,
    pub(crate) baseline: FileBaseline,
    pub(crate) force: bool,
    password_scope_dir: Box<str>,
    source_input_root: Box<str>,
    pub(crate) internal_recovery: bool,
    pub(crate) discovery_scope: Option<Arc<StoredScope>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    outputs: Option<Box<PendingOutputs>>,
}

impl PendingRecord {
    // A new observation replaces candidate metadata, never prior output
    // claims or recovery information omitted by a normal directory scan.
    fn refresh(&mut self, observed: &Self) {
        if !observed.password_scope_dir.is_empty() {
            self.password_scope_dir.clone_from(&observed.password_scope_dir);
        }
        if !observed.source_input_root.is_empty() || observed.discovery_scope.is_some() {
            self.source_input_root.clone_from(&observed.source_input_root);
        }
        if let Some(scope) = &observed.discovery_scope {
            self.discovery_scope = Some(Arc::clone(scope));
        }
        self.path.clone_from(&observed.path);
        self.baseline = observed.baseline;
        self.force = observed.force;
        self.internal_recovery |= observed.internal_recovery;
    }

    pub(crate) fn outputs(&self) -> &PendingOutputs {
        static EMPTY: PendingOutputs = PendingOutputs {
            paths: BTreeMap::new(),
            active: BTreeMap::new(),
            completed_sources: PathSet(BTreeMap::new()),
        };
        self.outputs.as_deref().unwrap_or(&EMPTY)
    }

    fn change_output(&mut self, change: &OutputChange) {
        let outputs = self.outputs.get_or_insert_with(Box::default);
        outputs.change_output(&self.path, change);
        if outputs.is_empty() { self.outputs = None; }
    }

    // Ordinary candidates inherit both directories. Recovery can instead
    // belong to another watched root or use the original admission's folder.
    pub(crate) fn source_input_root(&self) -> &str {
        if !self.source_input_root.is_empty() { return &self.source_input_root; }
        self.discovery_scope.as_ref().map_or("", |scope| &scope.discovery.root)
    }

    pub(crate) fn password_scope_dir(&self) -> &str {
        if !self.password_scope_dir.is_empty() { return &self.password_scope_dir; }
        Path::new(&self.path).parent().and_then(Path::to_str).unwrap_or_default()
    }

    pub(crate) fn has_output_work(&self) -> bool {
        self.outputs.as_ref().is_some_and(|outputs| !outputs.paths.is_empty())
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum EntryStatus {
    Done,
    FailedPassword,
    SuspendedMissingVolume,
    FailedTerminal,
    Interrupted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct VolumeCandidates {
    pub(crate) slots: usize,
    pub(crate) members: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FailurePayload {
    pub(crate) last_error: Box<str>,
    pub(crate) failure_kind: Option<FailureKind>,
    pub(crate) last_attempt_at: f64,
    pub(crate) source_group: Option<Arc<crate::event_log::TaskGroup>>,
    pub(crate) segments: Option<Arc<[crate::event_log::TaskSegment]>>,
    pub(crate) volume_candidates: Option<Box<VolumeCandidates>>,
    pub(crate) discovery_scope: Option<Arc<StoredScope>>,
    pub(crate) source_input_root: Option<Box<Path>>,
    pub(crate) generated_sources: Option<Arc<[GeneratedSource]>>,
    pub(crate) password_scope_dir: PathBuf,
    pub(crate) password_signature: Option<Box<str>>,
    // Catalog revisions belong to this process. Reconcile restored blockers against the new catalog.
    #[serde(skip)]
    pub(crate) layout_checked_at: u64,
    // Only a blocker competing for disks needs a winning selection on restart.
    #[serde(default, skip_serializing_if = "<[_]>::is_empty")]
    pub(crate) selections: Box<[Arc<crate::runtime::CompletedFamily>]>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EntryRecord {
    pub(crate) path: String,
    pub(crate) baseline: FileBaseline,
    pub(crate) status: EntryStatus,
    // Successful range receipts and interrupted admissions need no blocker data.
    pub(crate) failure_payload: Option<Box<FailurePayload>>,
    pub(crate) input_checkpoints: crate::pipeline::StoredCheckpoints,
}

impl EntryRecord {
    fn last_attempt_at(&self) -> f64 {
        self.failure_payload.as_ref().map_or(0.0, |payload| payload.last_attempt_at)
    }

    pub(crate) fn source_group(&self) -> Option<&Arc<crate::event_log::TaskGroup>> {
        self.failure_payload.as_ref()?.source_group.as_ref()
    }

    pub(crate) fn segments(&self) -> Option<&Arc<[crate::event_log::TaskSegment]>> {
        self.failure_payload.as_ref()?.segments.as_ref()
    }

    pub(crate) fn volume_candidates(&self) -> Option<&VolumeCandidates> {
        self.failure_payload.as_ref()?.volume_candidates.as_deref()
    }

    pub(crate) fn payload_mut(&mut self) -> &mut FailurePayload {
        self.failure_payload.get_or_insert_with(Box::default)
    }

    // Reordering the same members needs no partition. With alternative
    // members, keep common singleton choices as aliases and use the other
    // paths only to wake the head.
    pub(crate) fn partition_volumes(&mut self, plan: &crate::io::archive_state::VolumeAttemptPlan) {
        if plan.layouts.is_empty() || plan.requires_all_sources()
            || plan.sources.iter().any(|s| s.start != 0 || s.view.is_some()) { return; }
        let Some(payload) = &mut self.failure_payload else { return; };
        let Some(group) = &mut payload.source_group else { return; };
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
        // Keep sharing the event's group when every member is unambiguous.
        let candidate = |name: &str| name != self.path && fixed.get(name) != Some(&plan.layouts.len());
        let Some(first) = group.members.iter().position(|path| candidate(path)) else { return; };
        let members = &mut Arc::make_mut(group).members;
        let candidates = members.extract_if(first.., |path| candidate(path)).collect();
        crate::collections::trim_vec(members);
        // Variable-length layouts can admit just head + tail by name.
        // Relations also supplies a byte lower bound for this archive.
        if let Some(total) = plan.minimum_size {
            let largest = plan.sources.iter().map(|s| s.end.unwrap_or(u64::MAX)).max().unwrap_or(0);
            if largest != 0 { required = required.max(total.div_ceil(largest) as usize); }
        }
        payload.volume_candidates = Some(Box::new(VolumeCandidates {
            slots: required.saturating_sub(members.len()), members: candidates,
        }));
    }

    pub(crate) fn resolve_volume_candidates(&mut self, mut taken: impl FnMut(&str) -> bool) -> bool {
        let Some(payload) = &mut self.failure_payload else { return false; };
        let Some(pool) = &mut payload.volume_candidates else { return false; };
        let candidates = &mut pool.members;
        // A shortage alone proves no ownership: two incomplete heads can
        // both need every remaining disk. Narrow only on a real selection.
        let before = candidates.len();
        candidates.retain(|path| !taken(&watch_path_key(path)));
        if candidates.len() == before { return false; }
        if candidates.len() <= pool.slots {
            let remaining = payload.volume_candidates.take().unwrap().members;
            if let Some(group) = payload.source_group.as_mut().filter(|_| !remaining.is_empty()) {
                Arc::make_mut(group).members.extend(remaining);
            }
        } else {
            crate::collections::trim_vec(candidates);
        }
        true
    }

    pub(crate) fn displays_blocker(&self) -> bool {
        matches!(self.status, EntryStatus::FailedPassword | EntryStatus::SuspendedMissingVolume)
    }

    pub(crate) fn waits_for_retry(&self) -> bool {
        self.displays_blocker() || self.waits_for_layout()
    }

    pub(crate) fn is_missing_volume(&self) -> bool {
        self.status == EntryStatus::SuspendedMissingVolume
    }

    pub(crate) fn waits_for_volume(&self) -> bool {
        self.is_missing_volume() || self.waits_for_layout()
    }

    pub(crate) fn volume_members(&self) -> impl Iterator<Item = &str> {
        self.source_group().into_iter().flat_map(|group| &group.members)
            .chain(self.volume_candidates().into_iter().flat_map(|pool| &pool.members))
            .map(String::as_str)
    }

    pub(crate) fn waits_for_layout(&self) -> bool {
        matches!(self.status, EntryStatus::FailedPassword | EntryStatus::FailedTerminal)
            && self.source_group().is_some_and(|group| group.multipart)
    }

    pub(crate) fn continuation(&self) -> Option<&str> {
        Some(&self.failure_payload.as_ref()?.discovery_scope.as_ref()?.parent.as_ref()?.id)
    }

    pub(crate) fn password_signature(&self) -> Option<&str> {
        // A carrier can wait for a password and a missing volume at once.
        self.failure_payload.as_ref()?.password_signature.as_deref()
    }
}

/// The broker returns the journal identifier and the next signed USN.
pub(crate) type Cursor = (u64, i64);

pub(crate) type PendingUpdate = (String, FileBaseline, String, Option<Arc<StoredScope>>);

pub(crate) const CONTINUATION_PREFIX: &str = "continuation|";
pub(crate) const CONTINUATION_OUTPUT_PREFIX: &str = "continuation-output|";
pub(crate) const SOURCE_DELETE_PREFIX: &str = "delete-source|";

enum Operation {
    Output(String, OutputChange),
    ObservePending(String, Arc<PendingRecord>),
    PutEntry { key: String, record: Arc<EntryRecord>, retire_pending: bool },
    RefreshEntry(String, f64, i64),
    DeleteEntry { key: String, settled: bool, retire_pending: bool },
    RetirePending(String),
    SetMetadata(i64, String),
    SetCursor(String, Option<Cursor>),
    Runtime(String, Option<RuntimeRecord>),
}

// Fixed numeric opcodes and tuple fields; put records persist their path once.
impl Serialize for Operation {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Output(key, change) => (7u8, key, change).serialize(serializer),
            Self::ObservePending(_, record) => (9u8, record).serialize(serializer),
            Self::PutEntry { record, retire_pending, .. } => (1u8, record, retire_pending).serialize(serializer),
            Self::RefreshEntry(key, mtime, usn) => (10u8, key, mtime, usn).serialize(serializer),
            Self::RetirePending(key) => (2u8, key).serialize(serializer),
            Self::DeleteEntry { key, settled, retire_pending } => (3u8, key, settled, retire_pending).serialize(serializer),
            Self::SetMetadata(generation, signature) => {
                (4u8, generation, signature).serialize(serializer)
            }
            Self::SetCursor(volume, cursor) => (5u8, volume, cursor).serialize(serializer),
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
                        Operation::PutEntry {
                            key: watch_path_key(&record.path), record, retire_pending: field(&mut seq)?,
                        }
                    }
                    2 | 3 | 10 => {
                        let key: String = field(&mut seq)?;
                        if key.is_empty() {
                            return Err(A::Error::custom("empty record key"));
                        }
                        match tag {
                            2 => Operation::RetirePending(key),
                            3 => Operation::DeleteEntry {
                                key, settled: field(&mut seq)?, retire_pending: field(&mut seq)?,
                            },
                            _ => Operation::RefreshEntry(key, field(&mut seq)?, field(&mut seq)?),
                        }
                    }
                    4 => {
                        let generation = field(&mut seq)?;
                        if generation < 0 {
                            return Err(A::Error::custom("negative password generation"));
                        }
                        Operation::SetMetadata(generation, field(&mut seq)?)
                    }
                    5 => Operation::SetCursor(field(&mut seq)?, field(&mut seq)?),
                    6 => {
                        let key: String = field(&mut seq)?;
                        let value = seq.next_element_seed(RuntimeKey(&key))?
                            .ok_or_else(|| A::Error::custom("missing runtime payload"))?;
                        Operation::Runtime(key, value)
                    }
                    7 => Operation::Output(field(&mut seq)?, field(&mut seq)?),
                    9 => {
                        let record: Arc<PendingRecord> = field(&mut seq)?;
                        if record.outputs.is_some() {
                            return Err(A::Error::custom("pending observation contains output receipts"));
                        }
                        Operation::ObservePending(crate::path_keys::path_key(&record.path), record)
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
        self.0.entry(path).or_default().insert(owner.clone());
    }

    pub(crate) fn remove<Q: Ord + ?Sized>(&mut self, path: &str, owner: &Q)
    where Arc<T>: std::borrow::Borrow<Q> {
        if self.0.get_mut(path).is_some_and(|keys| keys.remove_last(owner)) { self.0.remove(path); }
    }

    pub(crate) fn owners(&self, path: &str) -> impl Iterator<Item = &Arc<T>> {
        self.0.get(path).into_iter().flat_map(crate::collections::SmallOrderedSet::iter)
    }

    pub(crate) fn affected(&self, path: &str, recursive: bool) -> Vec<Arc<T>> {
        if self.is_empty() { return Vec::new(); }
        let mut owners: Vec<_> = self.owners(path).cloned().collect();
        if recursive {
            let range = descendant_key_range(path);
            let descendants = self.0.range::<str, _>((Included(range.start.as_str()), std::ops::Bound::Excluded(range.end.as_str())));
            for (_, keys) in descendants {
                // Adjacent volumes usually share one owner. Skip the run before
                // cloning. Arbitrary names and shared tails can still interleave.
                for owner in keys.iter() {
                    if owners.last().is_none_or(|previous| !Arc::ptr_eq(previous, owner)) {
                        owners.push(Arc::clone(owner));
                    }
                }
            }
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
    runtime: BTreeMap<String, RuntimeRecord>,
}

impl StateData {
    fn runtime_prefix<'a>(&'a self, prefix: &'a str) -> impl Iterator<Item = (&'a String, &'a RuntimeRecord)> {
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
                            let RuntimeRecord::Flatten(record) = record else { return false; };
                            if watch_path_key(&record.owner) != *key { return false; }
                            let output_key = output_key.get_or_insert_with(|| watch_path_key(output));
                            watch_path_key(&record.root) == *output_key
                                || record.work_paths.iter().any(|path| watch_path_key(path) == *output_key)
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
            Operation::ObservePending(key, record) => {
                if let Some(current) = self.pending.get_mut(key) {
                    Arc::make_mut(current).refresh(record);
                } else {
                    self.pending.insert(key.clone(), Arc::clone(record));
                }
            }
            Operation::PutEntry { key, record, retire_pending } => {
                if *retire_pending { self.pending.remove(key); }
                let previous = self.entries.insert(key.clone(), Arc::clone(record));
                self.missing_volume_count += usize::from(record.is_missing_volume());
                let waiting = record.waits_for_volume();
                if let Some(before) = &previous { self.volume_members.update(key, before, false); }
                self.volume_members.update(key, record, true);
                if let Some(before) = previous.filter(|entry| entry.waits_for_volume()) {
                    self.missing_volume_count -= usize::from(before.is_missing_volume());
                    // Metadata refreshes can replace the Arc without changing the input.
                    if !waiting || before.is_missing_volume() != record.is_missing_volume() || before.baseline.file_id != record.baseline.file_id || before.baseline.size != record.baseline.size {
                        return self.volume_checks.remove(key).and_then(|check| check.prepared);
                    }
                }
            }
            Operation::RefreshEntry(key, mtime, usn) => {
                if let Some(record) = self.entries.get_mut(key) {
                    let record = Arc::make_mut(record);
                    record.baseline.mtime = *mtime;
                    record.baseline.change_usn = *usn;
                }
            }
            Operation::RetirePending(key) => {
                self.pending.remove(key);
            }
            Operation::DeleteEntry { key, settled, retire_pending } => {
                if *retire_pending { self.pending.remove(key); }
                let previous = self.entries.remove(key);
                if !settled {
                    if let Some(id) = previous.as_deref().and_then(EntryRecord::continuation) {
                        if let Some(RuntimeRecord::Continuation(record)) = self.runtime.get_mut(id) {
                            let record = Arc::make_mut(record);
                            record.remaining = record.remaining.saturating_sub(1);
                            record.abandoned = true;
                            if record.remaining == 0 { self.retire_continuation(id); }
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
            Operation::SetCursor(volume, cursor) => match cursor {
                Some(cursor) => {
                    if let Some(current) = self.cursors.get_mut(volume) {
                        *current = *cursor;
                    } else {
                        self.cursors.insert(volume.clone(), *cursor);
                    }
                }
                None => { self.cursors.remove(volume); }
            },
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

// Positional structs only permit omission at the tail. Full retry receipts and
// failure evidence omit fields in the middle, so name fields in those frames.
fn encode_records(out: &mut dyn std::io::Write, records: &impl Serialize, named: bool) -> std::io::Result<()> {
    if named {
        rmp_serde::encode::write_named(out, records)
    } else {
        rmp_serde::encode::write(out, records)
    }.map_err(wal::invalid)
}

fn sparse_runtime(record: &RuntimeRecord) -> bool {
    matches!(record, RuntimeRecord::Continuation(row) if row.event.as_ref().is_some_and(|event| event.failure.is_some()))
}

impl NativeWatchOperations {
    pub(crate) fn encode(&self, out: &mut dyn std::io::Write) -> std::io::Result<()> {
        let named = self.0.iter().any(|operation| match operation {
            Operation::PutEntry { record, .. } => matches!(record.input_checkpoints, crate::pipeline::StoredCheckpoints::Recovery(_)),
            Operation::Runtime(_, Some(record)) => sparse_runtime(record),
            _ => false,
        });
        encode_records(out, self, named)
    }

    pub(crate) fn empty() -> Self {
        Self::default()
    }

    /// Merge at the WAL position so an intervening output claim survives.
    pub(crate) fn observe_pending(
        &mut self, update: PendingUpdate, force: bool, password_scope_dir: String, internal_recovery: bool,
    ) {
        let (path, baseline, source_input_root, discovery_scope) = update;
        self.0.push(Operation::ObservePending(crate::path_keys::path_key(&path), Arc::new(PendingRecord {
            path, baseline, force,
            password_scope_dir: password_scope_dir.into(),
            source_input_root: source_input_root.into(),
            internal_recovery, discovery_scope, outputs: None,
        })));
    }

    pub(crate) fn update_cursors(&mut self, cursors: BTreeMap<String, Cursor>) {
        self.0.extend(cursors.into_iter().map(|(volume, cursor)| Operation::SetCursor(volume, Some(cursor))));
    }

    pub(crate) fn set_runtime(&mut self, key: String, value: Option<RuntimeRecord>) {
        self.0.push(Operation::Runtime(key, value));
    }

    pub(crate) fn exclude_recovery_files(owner: &str, paths: Vec<String>) -> Self {
        Self(vec![Operation::Output(watch_path_key(owner), OutputChange::ExcludeRecovery { paths })])
    }

    pub(crate) fn finished_output_identity(&self) -> Option<ObjectId> {
        match self.0.last()? {
            Operation::Output(_, OutputChange::Finish { identity, keep: true, .. }) => *identity,
            _ => None,
        }
    }

    pub(crate) fn relocate_output(
        &mut self,
        owner: &str,
        source: String,
        leaf: String,
        destination: String,
        identity: ObjectId,
    ) {
        self.0.push(Operation::Output(
            watch_path_key(owner),
            OutputChange::Relocate { source, leaf, destination, identity },
        ));
    }

    pub(crate) fn put_entry(&mut self, entry: Arc<EntryRecord>) {
        self.0.push(Operation::PutEntry { key: watch_path_key(&entry.path), record: entry, retire_pending: false });
    }

    pub(crate) fn finish_pending(&mut self, path: &str, entry: Option<Arc<EntryRecord>>) {
        self.complete_entry(path, entry, false, true);
    }

    pub(crate) fn complete_entry(&mut self, path: &str, entry: Option<Arc<EntryRecord>>, settled: bool, retire_pending: bool) {
        let key = watch_path_key(path);
        // Retiring the matching admission is part of this same WAL update.
        // The pending owner can outlive a peer's result when it was not admitted.
        self.0.push(match entry {
            Some(record) => Operation::PutEntry { key, record, retire_pending },
            None => Operation::DeleteEntry { key, settled, retire_pending },
        });
    }

    pub(crate) fn retire_pending(&mut self, key: String) {
        self.0.push(Operation::RetirePending(key));
    }

    pub(crate) fn update_volume_candidates(&mut self, state: &NativeWatchState,
        mut selected: impl Iterator<Item = String>, mut resolve: impl FnMut(&mut EntryRecord) -> bool) {
        let Some(first) = selected.next() else { return; };
        let mut affected = HashMap::new();
        {
            let data = state.lock();
            if data.volume_members.is_empty() { return; }
            for path in std::iter::once(first).chain(selected) {
                for head in data.volume_members.owners(&path) {
                    let entry = &data.entries[head.as_ref()];
                    if entry.volume_candidates().is_some() {
                        affected.entry(Arc::clone(head)).or_insert_with(|| Arc::clone(entry));
                    }
                }
            }
        }
        if affected.is_empty() { return; }
        // A newer disposition in this batch supersedes the previous blocker.
        for op in &self.0 {
            if let Operation::PutEntry { key, .. } | Operation::DeleteEntry { key, .. } = op {
                affected.remove(key.as_str());
            }
        }
        for entry in affected.into_values() {
            let mut next = entry.as_ref().clone();
            if resolve(&mut next) {
                self.put_entry(Arc::new(next));
            }
        }
    }

    pub(crate) fn retire_entries(keys: impl IntoIterator<Item = String>) -> Self {
        Self(keys.into_iter()
            .map(|key| Operation::DeleteEntry { key, settled: false, retire_pending: false })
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
    runtime: BTreeMap<String, RuntimeRecord>,
}

// The wire format has no shared pointers. Reuse one ordinary discovery
// scope per root during decoding, without retaining a cache in live state.
type RestoredScopes = HashMap<String, Arc<StoredScope>>;

impl PendingRecord {
    fn share_scope(&mut self, scopes: &mut RestoredScopes) {
        if self.internal_recovery { return; }
        let Some(scope) = &mut self.discovery_scope else { return; };
        let root = &scope.discovery.root;
        if let Some(shared) = scopes.get_mut(root) {
            // A configuration change can put two policies for one root in a WAL.
            if *shared == *scope { *scope = Arc::clone(shared); }
            else { *shared = Arc::clone(scope); }
        } else {
            scopes.insert(root.clone(), Arc::clone(scope));
        }
    }
}

trait SnapshotRecord {
    fn restore_key(&mut self, scopes: &mut RestoredScopes) -> String;
}
impl SnapshotRecord for PendingRecord {
    fn restore_key(&mut self, scopes: &mut RestoredScopes) -> String {
        self.share_scope(scopes);
        crate::path_keys::path_key(&self.path)
    }
}
impl SnapshotRecord for EntryRecord {
    fn restore_key(&mut self, _: &mut RestoredScopes) -> String {
        watch_path_key(&self.path)
    }
}

fn read_records<'de, D, T>(deserializer: D) -> Result<HashMap<String, Arc<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de> + SnapshotRecord,
{
    struct Visitor<T>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de> + SnapshotRecord> serde::de::Visitor<'de> for Visitor<T> {
        type Value = HashMap<String, Arc<T>>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("state records")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let mut records = HashMap::with_capacity(seq.size_hint().unwrap_or(0).min(4096));
            let mut scopes = RestoredScopes::new();
            while let Some(mut record) = seq.next_element::<T>()? {
                if records
                    .insert(record.restore_key(&mut scopes), Arc::new(record))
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
    #[serde(deserialize_with = "read_runtime")]
    runtime: BTreeMap<String, RuntimeRecord>,
}

impl NativeWatchSnapshot {
    /// Encode, write and fsync the snapshot to a temporary file.
    pub(crate) fn write(&self, path: &Path) -> std::io::Result<u64> {
        let mut file = TrackedFile::open_with(path, |options| {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_SEQUENTIAL_SCAN;
            options.write(true).create(true).truncate(true).custom_flags(FILE_FLAG_SEQUENTIAL_SCAN);
        })?;
        let bytes = wal::write_snapshot(
            &mut file,
            Kind::TaskSnapshot,
            self.checkpoint_seq,
            |out| {
                let named = self.entries.iter().any(|entry| matches!(entry.input_checkpoints, crate::pipeline::StoredCheckpoints::Recovery(_)))
                    || self.runtime.values().any(sparse_runtime);
                encode_records(out, self, named)
            },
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

fn entry_event(record: &EntryRecord) -> TaskEvent {
    let mut event = TaskEvent::new(record.status.into(), &record.path);
    if let Some(payload) = &record.failure_payload {
        event.ts = payload.last_attempt_at;
        event.error = Some(payload.last_error.to_string());
        event.error_kind = payload.failure_kind;
        event.group.clone_from(&payload.source_group);
        event.segments.clone_from(&payload.segments);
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

    pub(crate) fn with_event_projection<T>(&self, publish: impl FnOnce(Vec<TaskEvent>) -> T) -> T {
        // Use the existing sink mutex to order snapshot publication with apply's
        // state mutation + notifications. The data-map lock still ends before
        // member checks and projection serialization.
        let _publication = self.events.lock().unwrap();
        publish(self.event_projection())
    }
    fn event_projection(&self) -> Vec<TaskEvent> {
        let mut entries: Vec<_> = {
            let data = self.lock();
            data.entries
                .values()
                .filter(|record| record.displays_blocker())
                .cloned()
                .collect()
        };
        let mut member_presence = HashMap::new();
        entries.sort_unstable_by(|a, b| {
            a.last_attempt_at().total_cmp(&b.last_attempt_at()).then_with(|| a.path.cmp(&b.path))
        });
        entries.into_iter().map(|record| {
            let mut status = entry_event(&record);
            if let Some(group) = status.group.as_mut() {
                // Keep the committed group shared unless a member disappeared
                // offline. Never rediscover archives for the display store.
                let mut missing = false;
                for member in &group.members {
                    missing |= *member_presence.entry(watch_path_key(member))
                        .or_insert_with(|| recorded_file_is_absent(member));
                }
                if missing {
                    let present = |path: &str| !member_presence.get(&watch_path_key(path)).copied().unwrap_or(false);
                    Arc::make_mut(group).members.retain(|member| present(member));
                    status.retain_waiting_members(present);
                }
            }
            status
        }).collect()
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
                        Operation::DeleteEntry { key, .. } => {
                            if let Some(record) = data.entries.get(key) {
                                removed.push((key, Arc::clone(record)));
                            }
                        }
                        Operation::PutEntry { key, record, .. } if record.displays_blocker() => {
                            blockers.push((key, record));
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
                for (key, record) in removed {
                    let remaining = record.source_group().into_iter()
                        .flat_map(|group| &group.members)
                        .filter(|member| **member != record.path)
                        .filter_map(|member| data.entries.get(&watch_path_key(member)))
                        .chain(data.entries.get(key))
                        .filter(|entry| entry.displays_blocker())
                        .max_by(|a, b| a.last_attempt_at().total_cmp(&b.last_attempt_at()));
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
                match notification {
                    Notification::Blocked(record) => {
                        if published.as_mut().is_some_and(|seen| !seen.insert(Arc::as_ptr(&record))) {
                            continue;
                        }
                        let _ = events.submit(entry_event(&record));
                    }
                    Notification::Cleared(record) => {
                        let path = record.source_group().map_or(&record.path, |group| &group.path);
                        events.clear_blocker(path);
                    }
                }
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

    pub(crate) fn protect_output_operation(
        &self,
        owner: &str,
        source: String,
    ) -> Option<NativeWatchOperations> {
        let key = watch_path_key(owner);
        let active = self.lock().pending.get(&key)?.outputs().has_active();
        Some(if active {
            NativeWatchOperations(vec![Operation::Output(key, OutputChange::Protect { source })])
        } else { NativeWatchOperations::empty() })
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
                let Some(record) = record.outputs.as_deref() else { return Ok(None); };
                let output_key = watch_path_key(&output);
                let receipt = record.paths.get(output_key.as_str());
                if !receipt.is_some_and(|row| row.tasks.contains(task.as_str())) {
                    if !keep {
                        // Rollback can remove a previously committed output.
                        // Finish must revoke its retained recovery output
                        // even after the active reservation has been cleared.
                        if !record.covers(&output_key) {
                            return Ok(None);
                        }
                    } else if !receipt.is_some_and(|row| row.committed) {
                        return Ok(record.covers(&output_key).then(NativeWatchOperations::empty));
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
                    Some(file) => crate::io::reader::windows_file_id(file),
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
                if !active_outputs::register(&self.outputs, &paths, &[identity], active_outputs::Registration::Create)
                    && self.lock().pending.get(&key).and_then(|record| record.outputs.as_deref()).is_some_and(|record| {
                        record.paths.get(watch_path_key(&output).as_str()).is_some_and(|row|
                            row.tasks.contains(task.as_str()) && row.identity == identity)
                    })
                {
                    return Ok(Some(NativeWatchOperations::empty()));
                }
                OutputChange::Start { task, output, identity }
            }
        };
        Ok(Some(NativeWatchOperations(vec![Operation::Output(key, change)])))
    }

    pub(crate) fn runtime_record(&self, key: &str) -> Option<RuntimeRecord> {
        self.lock().runtime.get(key).cloned()
    }

    pub(crate) fn take_source_cleanup(&self, key: &str) -> Option<RuntimeRecord> {
        debug_assert!(key.starts_with(SOURCE_DELETE_PREFIX));
        self.lock().runtime.remove(key)
    }

    pub(crate) fn runtime_keys(&self, prefix: &str) -> Vec<String> {
        self.project_runtime(prefix, |key, _| Some(key.to_owned()))
    }

    pub(crate) fn project_runtime<T>(
        &self,
        prefix: &str,
        mut project: impl FnMut(&str, &RuntimeRecord) -> Option<T>,
    ) -> Vec<T> {
        self.lock().runtime_prefix(prefix).filter_map(|(key, value)| project(key, value)).collect()
    }

    #[cfg(test)]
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

    pub(crate) fn has_password_signature(&self, signature: &str) -> bool {
        self.lock().password_source_signature == signature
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

    pub(crate) fn records_by_key(&self, key: &str) -> (Option<Arc<EntryRecord>>, Option<Arc<PendingRecord>>) {
        let data = self.lock();
        (data.entries.get(key).cloned(), data.pending.get(key).cloned())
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
    // when a layout cannot be verified because a volume is temporarily offline.
    pub(crate) fn restore_selections(&self, mut retain: impl FnMut(&Arc<crate::runtime::CompletedFamily>) -> bool) {
        let mut unique = std::collections::BTreeSet::new();
        for entry in self.lock().entries.values_mut() {
            if entry.failure_payload.as_ref().is_none_or(|payload| payload.selections.is_empty()) { continue; }
            for family in &mut Arc::make_mut(entry).payload_mut().selections {
                if let Some(shared) = unique.get(family) {
                    *family = Arc::clone(shared);
                } else {
                    unique.insert(Arc::clone(family));
                }
            }
        }
        // Release obsolete receipts from the blockers as well as the live index.
        // Check each physical layout once, with the state lock released.
        let stale: HashSet<_> = unique.iter().filter(|family| !retain(family)).map(Arc::as_ptr).collect();
        if stale.is_empty() { return; }
        for entry in self.lock().entries.values_mut() {
            let Some(payload) = &entry.failure_payload else { continue; };
            if !payload.selections.iter().any(|family| stale.contains(&Arc::as_ptr(family))) { continue; }
            let selections = &mut Arc::make_mut(entry).payload_mut().selections;
            let mut retained = std::mem::take(selections).into_vec();
            retained.retain(|family| !stale.contains(&Arc::as_ptr(family)));
            *selections = retained.into_boxed_slice();
        }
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

    pub(crate) fn entry_items(&self, include: impl Fn(&EntryRecord) -> bool) -> Vec<Arc<EntryRecord>> {
        self.lock()
            .entries
            .values()
            .filter(|entry| include(entry))
            .cloned()
            .collect()
    }

    /// Configuration retirement only visits resident state, never file-index rows.
    pub(crate) fn scope_retirement_operations(
        &self,
        scopes: &[crate::scan::scope::NativeDiscoveryScope],
    ) -> NativeWatchOperations {
        let scope_roots: HashMap<_, _> = scopes.iter().map(|scope| (scope.key(), scope)).collect();
        let (mut operations, mut stale) = {
            let data = self.lock();
            let cursors = data.cursors.keys().cloned().collect::<HashSet<_>>();
            if data.entries.is_empty() && cursors.is_empty() {
                return NativeWatchOperations::empty();
            }
            let recovery_roots: HashSet<_> = data
                .pending
                .values()
                .filter_map(|record| record.outputs.as_deref())
                .flat_map(|record| {
                    record.active.keys().map(|task| watch_path_key(task.as_ref()))
                        .chain(record.paths.keys().map(ToString::to_string))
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
                        && !record.failure_payload.as_ref().filter(|payload| payload.discovery_scope.is_some())
                            .and_then(|payload| payload.source_input_root.as_deref())
                            .is_some_and(|root| scope_roots.contains_key(watch_path_key(root).trim_end_matches('\\')))
                        && !data.pending.contains_key(*key)
                        && !crate::path_keys::path_ancestors(key)
                            .any(|ancestor| recovery_roots.contains(ancestor))
                })
                .map(|(key, _)| Operation::DeleteEntry { key: key.clone(), settled: false, retire_pending: false })
                .collect::<Vec<_>>();
            (operations, cursors)
        };

        // The journal commit orders pending and cursor changes. Resolve paths
        // outside the state lock and only visit pending directories if needed.
        if stale.is_empty() { return NativeWatchOperations(operations); }
        let mut check = |directory: &str| {
            // An unresolved directory can still own any remaining volume.
            let Some(volume) = crate::filesystem::resolve_output_volume_key(directory) else { return false; };
            stale.remove(&volume);
            !stale.is_empty()
        };
        if !scopes.iter().all(|scope| check(&scope.root)) { return NativeWatchOperations(operations); }
        let directories = {
            let data = self.lock();
            let parents: HashSet<_> = data.pending.values().map(|record| {
                Path::new(&record.path).parent().and_then(Path::to_str).unwrap_or(&record.path)
            }).collect();
            parents.into_iter().map(str::to_owned).collect::<Vec<_>>()
        };
        if directories.iter().all(|directory| check(directory)) {
            operations.extend(stale.into_iter().map(|volume| Operation::SetCursor(volume, None)));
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
        let entries = {
            let data = self.lock();
            // A missing blocker and its admission can leave in the same burst.
            // Merge the two retirements without sorting or duplicating the key.
            let mut entries = HashMap::new();
            for key in departed_admissions {
                let pending = data.pending.get(&key);
                if pending.is_some_and(|record| record.has_output_work()) { continue; }
                if data.entries.contains_key(&key) {
                    entries.insert(key, pending.is_some());
                } else if pending.is_some() {
                    operations.retire_pending(key);
                }
            }
            // The state snapshot already has unique keys. Only the intersection
            // with departed admissions needs a lookup during a whole-root sweep.
            for (key, entry) in missing {
                if data.entries.get(&key).is_some_and(|current| Arc::ptr_eq(&entry, current)) {
                    let retire_pending = entries.remove(&key).unwrap_or(false);
                    operations.0.push(Operation::DeleteEntry { key, settled: false, retire_pending });
                }
            }
            entries
        };
        operations.0.extend(entries.into_iter().map(|(key, retire_pending)| Operation::DeleteEntry { key, settled: false, retire_pending }));
        operations
    }

    pub(crate) fn watch_cursor(&self, volume_key: &str) -> Option<Cursor> {
        self.lock().cursors.get(volume_key).copied()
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

pub(crate) fn is_path_under(path: &str, root: &str) -> bool {
    let root = root.trim_end_matches('\\');
    path.len() > root.len() && path.starts_with(root) && path.as_bytes()[root.len()] == b'\\'
}

fn invalid(message: impl Into<String>) -> std::io::Error {
    std::io::Error::other(message.into())
}

fn load_snapshot_file(path: &Path) -> std::io::Result<(u64, StateData)> {
    let file = TrackedFile::open_reader(path)?;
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
    let mut missing_volume_count = 0;
    for (key, entry) in &snapshot.entries {
        missing_volume_count += usize::from(entry.is_missing_volume());
        volume_members.update(key, entry, true);
    }
    let data = StateData {
        runtime: snapshot.runtime,
        pending: snapshot.pending_work,
        missing_volume_count,
        volume_members,
        entries: snapshot.entries,
        password_generation,
        password_source_signature: snapshot.password_source_signature,
        cursors: snapshot.watch_cursors,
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
    let file = TrackedFile::open_reader(path)?;
    let mut reader = wal::Reader::new(file, Kind::TaskWal).map_err(diagnose)?;
    let mut scopes = RestoredScopes::new();
    let mut replay = NativeWatchReplay {
        applied_seq: 0,
        records: 0,
        bytes: 0,
        truncate_to: None,
    };
    while let Some(transaction) = reader.next(Some(checkpoint_seq)).map_err(diagnose)? {
        let seq = transaction.seq;
        let decoded: Vec<Operation> = wal::decode(transaction.payload).map_err(|error| {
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
        for mut operation in decoded {
            if let Operation::ObservePending(_, pending) = &mut operation {
                Arc::make_mut(pending).share_scope(&mut scopes);
            }
            let _ = data.apply(&operation);
        }
        replay.applied_seq = seq;
        expected_seq = seq
            .checked_add(1)
            .ok_or_else(|| invalid("watch state sequence overflow"))?;
        replay.records += 1;
        replay.bytes += transaction.bytes;
    }
    replay.truncate_to = reader.torn.then_some(reader.valid_end);
    Ok(replay)
}

#[cfg(test)]
#[path = "../tests/unit/watch_store/tests.rs"]
mod tests;
