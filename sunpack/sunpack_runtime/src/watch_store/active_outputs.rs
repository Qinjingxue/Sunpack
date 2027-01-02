//! Process-local output visibility. Recovery receipts live in the task journal;
//! these reservations end when the final directory inventory is published.
use super::{watch_path_key, NativeWatchState, ObjectId};
use crate::path_keys::{path_ancestors, resolved_path_key};
use crate::scan::scope::NativeDiscoveryScope;
use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex};

pub(crate) type ReservationMap = BTreeMap<Arc<str>, Arc<OutputReservation>>;
pub(crate) type OutputReservations = Arc<Mutex<OutputIndex>>;

#[derive(Debug, Default)]
pub(crate) struct OutputIndex {
    records: ReservationMap,
    pub(crate) roots: Arc<OutputRoots>,
}

/// An observer reports its configured spelling, even for a junction root.
/// Resolve only on attachment or topology changes. The same view also applies
/// to writers that registered before Watch started or before a mount changed.
#[derive(Clone, Debug, Default)]
pub(crate) struct OutputRoots(BTreeMap<String, (String, NativeDiscoveryScope)>);

impl OutputRoots {
    pub(crate) fn update<'a>(&mut self, scopes: impl Iterator<Item = &'a NativeDiscoveryScope>) {
        for scope in scopes {
            let mut physical = resolved_path_key(Path::new(&scope.root));
            physical.truncate(physical.trim_end_matches('\\').len());
            if physical == scope.key() {
                self.0.remove(scope.key());
            } else {
                self.0.insert(scope.key().to_owned(), (physical, scope.clone()));
            }
        }
    }

    // A remounted root can reuse a previous writer's literal spelling.
    // Only the physical reservation belongs to this observer generation.
    fn resolve<'a>(&self, key: &'a str) -> (Cow<'a, str>, Option<&NativeDiscoveryScope>) {
        if !self.0.is_empty() {
            if let Some((physical, scope)) = path_ancestors(key).find_map(|parent| self.0.get(parent)) {
                if scope.contains_key(key) {
                    let suffix = &key[scope.key().len()..];
                    return (Cow::Owned(format!("{physical}{suffix}")), Some(scope));
                }
            }
        }
        (Cow::Borrowed(key), None)
    }

    pub(crate) fn target<'a>(&self, scope: &'a NativeDiscoveryScope, key: &'a str) -> Option<Cow<'a, str>> {
        let Some((physical, _)) = self.0.get(scope.key()) else {
            return scope.output_target(key).map(Cow::Borrowed);
        };
        if physical == key || super::is_path_under(physical, key) {
            return scope.contains_key(scope.key()).then_some(Cow::Borrowed(scope.key()));
        }
        if !super::is_path_under(key, physical) { return None; }
        let target = format!("{}{}", scope.key(), &key[physical.len()..]);
        scope.contains_key(&target).then_some(Cow::Owned(target))
    }

    pub(crate) fn target_path<'a>(&self, scope: &'a NativeDiscoveryScope, path: &str, target: &'a str) -> Cow<'a, str> {
        if target == scope.key() { return Cow::Borrowed(&scope.root); }
        let (physical, _) = &self.0[scope.key()];
        crate::path_keys::relative_to(Path::new(path), Path::new(physical))
            .map(|tail| Cow::Owned(Path::new(&scope.root).join(tail).to_string_lossy().into_owned()))
            .unwrap_or(Cow::Borrowed(target))
    }
}

#[derive(Debug)]
pub(crate) struct OutputReservation {
    aliases: Box<[OutputAlias]>,
    identities: Box<[ObjectId]>,
}

#[derive(Debug)]
struct OutputAlias {
    key: Arc<str>,
    spelling: Option<Box<str>>,
}

impl OutputReservation {
    pub(crate) fn path(&self, key: &str) -> &str {
        let alias = self.aliases.iter().find(|alias| alias.key.as_ref() == key)
            .expect("registered output alias");
        alias.spelling.as_deref().unwrap_or(&alias.key)
    }
}

pub(crate) fn covers_path(state: &OutputReservations, path: &str) -> bool {
    covers_key(state, &watch_path_key(path))
}

pub(crate) fn covers_key(state: &OutputReservations, key: &str) -> bool {
    state.lock().unwrap_or_else(|e| e.into_inner()).covers(key)
}

impl OutputIndex {
    fn covers(&self, key: &str) -> bool {
        !self.records.is_empty()
            && path_ancestors(&self.roots.resolve(key).0).any(|path| self.records.contains_key(path))
    }
}

pub(crate) fn owned_roots(state: &OutputReservations, under: &str) -> Vec<String> {
    let key = watch_path_key(under);
    let data = state.lock().unwrap_or_else(|e| e.into_inner());
    if data.records.is_empty() { return Vec::new(); }
    let (key, scope) = data.roots.resolve(&key);
    let prefix = format!("{}\\", key.trim_end_matches('\\'));
    let children = data.records.range::<str, _>((std::ops::Bound::Included(prefix.as_str()), std::ops::Bound::Unbounded))
        .take_while(|(path, _)| path.starts_with(&prefix)).map(|(path, _)| path.as_ref());
    path_ancestors(&key).filter(|key| data.records.contains_key(*key)).chain(children)
        .filter_map(|path| match scope {
            Some(scope) => data.roots.target(scope, path).map(Cow::into_owned),
            None => Some(path.to_owned()),
        }).collect()
}

pub(crate) fn keys(paths: impl Iterator<Item = impl AsRef<Path>>) -> Vec<String> {
    // Registration stores output_path_aliases, whose keys omit the verbatim prefix.
    paths.map(|path| crate::path_keys::normalize_windows_extended_prefix(watch_path_key(&path))).collect()
}

pub(crate) fn records(state: &OutputReservations, keys: impl IntoIterator<Item = impl AsRef<str>>) -> (ReservationMap, Arc<OutputRoots>) {
    let data = state.lock().unwrap_or_else(|e| e.into_inner());
    let mut records = ReservationMap::new();
    for key in keys {
        let key = key.as_ref();
        if records.contains_key(key) { continue; }
        if let Some(record) = data.records.get(key) {
            for alias in &record.aliases {
                if data.records.get(&alias.key).is_some_and(|value| Arc::ptr_eq(value, record)) {
                    records.insert(Arc::clone(&alias.key), Arc::clone(record));
                }
            }
        }
    }
    (records, Arc::clone(&data.roots))
}

impl OutputIndex {
    fn release_alias(&mut self, key: &Arc<str>, record: &Arc<OutputReservation>) {
        if self.records.get(key).is_some_and(|value| Arc::ptr_eq(value, record)) {
            self.records.remove(key);
        }
    }
}

pub(crate) fn release(state: &OutputReservations, records: &ReservationMap) {
    let mut data = state.lock().unwrap_or_else(|e| e.into_inner());
    for (key, record) in records { data.release_alias(key, record); }
}

// The caller excludes Watch attachment. Without a catalog there is no I/O
// between lookup and release, so no snapshot of the reservation tree is needed.
pub(crate) fn release_unobserved(state: &OutputReservations, keys: &[Arc<str>]) {
    let mut data = state.lock().unwrap_or_else(|e| e.into_inner());
    for key in keys {
        if let Some(record) = data.records.remove(key) {
            for alias in &record.aliases {
                if alias.key != *key { data.release_alias(&alias.key, &record); }
            }
        }
    }
}

pub(crate) enum Registration {
    Create,
    Relocate,
}

// A nested create shares its ancestor's lifetime. A relocation replaces the
// old reservation even if one of its aliases is already present.
pub(crate) fn register<'a>(
    outputs: &OutputReservations,
    paths: impl IntoIterator<Item = &'a String>,
    identities: &[ObjectId],
    mode: Registration,
) -> bool {
    let aliases: Box<[_]> = paths.into_iter().map(|path| {
        let key = watch_path_key(path);
        let spelling = (*path != key).then(|| Box::from(path.as_str()));
        OutputAlias { key: Arc::from(key), spelling }
    }).collect();
    let mut data = outputs.lock().unwrap();
    if matches!(mode, Registration::Create) && aliases.iter().any(|alias| data.covers(&alias.key)) {
        return false;
    }
    let record = Arc::new(OutputReservation {
        aliases,
        identities: identities.into(),
    });
    for alias in &record.aliases { data.records.insert(Arc::clone(&alias.key), Arc::clone(&record)); }
    true
}

impl NativeWatchState {
    #[cfg(test)]
    pub(crate) fn active_output_keys(&self) -> Vec<String> { self.outputs.lock().unwrap().records.keys().map(ToString::to_string).collect() }

    #[cfg(test)]
    pub(crate) fn register_output_paths(&self, paths: &[String], identities: &[ObjectId]) {
        register(&self.outputs, paths, identities, Registration::Relocate);
    }

    pub(crate) fn remove_active_output<'a>(&self, paths: impl Iterator<Item = &'a str>, identity: ObjectId) {
        let mut data = self.outputs.lock().unwrap();
        for path in paths {
            let key = watch_path_key(path);
            if data.records.get(key.as_str()).is_some_and(|record| record.identities.contains(&identity)) {
                data.records.remove(key.as_str());
            }
        }
    }

    pub(crate) fn owned_event_records<'a>(&self, paths: impl Iterator<Item = &'a Path>) -> ReservationMap {
        let data = self.outputs.lock().unwrap();
        let mut records = BTreeMap::new();
        if data.records.is_empty() { return records; }
        for path in paths {
            let key = watch_path_key(path);
            for parent in path_ancestors(&data.roots.resolve(&key).0) {
                if let Some((key, record)) = data.records.get_key_value(parent) {
                    records.entry(Arc::clone(key)).or_insert_with(|| Arc::clone(record));
                }
            }
        }
        records
    }

    pub(crate) fn owned_event_filter(&self, boundary: &Path, records: ReservationMap) -> Option<OwnedEventFilter> {
        if records.is_empty() { return None; }
        let data = self.outputs.lock().unwrap();
        let owned: HashSet<_> = records.into_iter().filter_map(|(key, record)| {
            data.records.get(&key).is_some_and(|value| Arc::ptr_eq(value, &record)).then_some(key)
        }).collect();
        let roots = Arc::clone(&data.roots);
        drop(data);
        (!owned.is_empty()).then(|| OwnedEventFilter { boundary: watch_path_key(boundary), owned, roots })
    }
}

pub(crate) struct OwnedEventFilter { boundary: String, owned: HashSet<Arc<str>>, roots: Arc<OutputRoots> }
impl OwnedEventFilter {
    pub(crate) fn contains(&self, path: &Path) -> bool {
        let key = watch_path_key(path);
        key != self.boundary && path_ancestors(&self.roots.resolve(&key).0).any(|path| self.owned.contains(path))
    }
}
