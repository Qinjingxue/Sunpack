//! The filesystem boundary shared by discovery, relation recovery and Watch.
use crate::path_keys::path_key;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::Arc;

/// Normalized subtree keys shared by discovery, cursor validation and recovery.
pub(crate) type ExcludedSubtrees = Option<Arc<HashSet<String>>>;

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeRecord {
    pub root: String,
    pub max_depth: Option<usize>,
    #[serde(serialize_with = "serialize_exclusions")]
    excluded_subtrees: ExcludedSubtrees,
}

fn serialize_exclusions<S: serde::Serializer>(keys: &ExcludedSubtrees, serializer: S) -> Result<S::Ok, S::Error> {
    if !serializer.is_human_readable() { return keys.serialize(serializer); }
    // User reports require a stable order. Watch compares sets, including
    // after replay, and can write the shared keys directly into the WAL.
    let mut paths: Vec<_> = keys.as_deref().into_iter().flatten().collect();
    paths.sort_unstable();
    paths.serialize(serializer)
}

impl From<&NativeDiscoveryScope> for ScopeRecord {
    fn from(scope: &NativeDiscoveryScope) -> Self {
        Self { root: scope.root.clone(), max_depth: scope.max_depth, excluded_subtrees: scope.excluded.clone() }
    }
}

impl From<&ScopeRecord> for NativeDiscoveryScope {
    fn from(record: &ScopeRecord) -> Self {
        Self::with_excluded_keys(record.root.clone(), record.max_depth, record.excluded_subtrees.clone())
    }
}

#[derive(Clone, Debug)]
pub(crate) struct NativeDiscoveryScope {
    pub root: String,
    pub max_depth: Option<usize>,
    key: String,
    pub(crate) excluded: ExcludedSubtrees,
}

impl NativeDiscoveryScope {
    pub(crate) fn has_exclusions(&self) -> bool {
        self.excluded.is_some()
    }

    pub(crate) fn key(&self) -> &str {
        &self.key
    }

    pub(crate) fn contains_key(&self, key: &str) -> bool {
        if key == self.key {
            return !self.excluded.as_ref().is_some_and(|excluded| excluded.contains(key));
        }
        let Some(relative) = key
            .strip_prefix(&self.key)
            .and_then(|p| p.strip_prefix('\\'))
        else {
            return false;
        };
        !self
            .max_depth
            .is_some_and(|depth| relative.bytes().filter(|c| *c == b'\\').count() > depth)
            && !self.excludes_key(key)
    }

    /// An output may contain the watched root instead of being inside it.
    pub(crate) fn output_target<'a>(&'a self, key: &'a str) -> Option<&'a str> {
        if self.contains_key(key) { Some(key) }
        else if crate::watch_store::is_path_under(self.key(), key) { Some(self.key()) }
        else { None }
    }

    /// Explicit dependencies can live outside this scope. Ordinary output
    /// inventory must respect disabled roots and independently watched children.
    pub(crate) fn output_inventory(&self, target: &str, dependency: bool) -> Self {
        Self::with_excluded_keys(target.to_owned(), None, if dependency { None } else { self.excluded.clone() })
    }

    fn excludes_key(&self, key: &str) -> bool {
        let Some(excluded) = &self.excluded else {
            return false;
        };
        let mut current = key.trim_end_matches('\\');
        loop {
            if excluded.contains(current) {
                return true;
            }
            let Some((parent, _)) = current.rsplit_once('\\') else {
                return false;
            };
            if parent.len() < self.key.len() {
                return false;
            }
            current = parent;
        }
    }

    pub(crate) fn exclude_roots(&mut self, roots: impl Iterator<Item = String>) {
        let mut roots = roots.peekable();
        if roots.peek().is_some() {
            let excluded = self.excluded.get_or_insert_with(Arc::default);
            Arc::make_mut(excluded).extend(roots.map(|path| subtree_key(&path)));
        }
    }

    pub(crate) fn directory_depth(&self, path: &str) -> Option<usize> {
        let key = path_key(path);
        let key = key.trim_end_matches('\\');
        if key == self.key {
            return Some(0);
        }
        let relative = key.strip_prefix(&self.key)?.strip_prefix('\\')?;
        Some(relative.bytes().filter(|byte| *byte == b'\\').count() + 1)
    }
}

impl NativeDiscoveryScope {
    pub fn new(root: String, max_depth: Option<usize>, excluded_subtrees: Vec<String>) -> Self {
        let excluded = (!excluded_subtrees.is_empty()).then(|| {
            Arc::new(excluded_subtrees.into_iter().map(|path| subtree_key(&path)).collect())
        });
        Self::with_excluded_keys(root, max_depth, excluded)
    }

    fn with_excluded_keys(root: String, max_depth: Option<usize>, excluded: ExcludedSubtrees) -> Self {
        Self { key: subtree_key(&root), root, max_depth, excluded }
    }

    pub fn contains(&self, path: &str) -> bool {
        self.contains_key(&path_key(path))
    }

    pub fn excludes(&self, path: &str) -> bool {
        self.has_exclusions() && self.excludes_key(&path_key(path))
    }
}

fn subtree_key(path: &str) -> String {
    let mut key = path_key(path);
    key.truncate(key.trim_end_matches('\\').len());
    key
}

pub(crate) fn create_output_root_exclusive(path: &std::path::Path) -> std::io::Result<()> {
    create_output_leaf(path, |p| std::fs::create_dir(p))
}

pub(crate) fn create_output_leaf<T>(path: &std::path::Path, create: impl Fn(&std::path::Path) -> std::io::Result<T>) -> std::io::Result<T> {
    match create(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                match create_output_root_exclusive(parent) {
                    Ok(()) => crate::io::atomic_file::sync_parent(parent)?,
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists && parent.is_dir() => {}
                    Err(error) => return Err(error),
                }
            }
            create(path)
        }
        result => result,
    }
}

/// Until publication succeeds, only an exclusively created, still empty root
/// may be rolled back. Reused directories and concurrent arrivals are retained.
pub(crate) struct OutputRootCreation<'a> {
    path: &'a std::path::Path,
    rollback: bool,
}

impl<'a> OutputRootCreation<'a> {
    pub(crate) fn create(path: &'a std::path::Path, exclusive: bool) -> std::io::Result<Self> {
        if let Err(error) = create_output_root_exclusive(path) {
            if exclusive || error.kind() != std::io::ErrorKind::AlreadyExists || !path.is_dir() {
                return Err(error);
            }
        }
        Ok(Self { path, rollback: exclusive })
    }

    pub(crate) fn commit(mut self) { self.rollback = false; }
}

impl Drop for OutputRootCreation<'_> {
    fn drop(&mut self) {
        if self.rollback { let _ = std::fs::remove_dir(self.path); }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/scan/scope/tests.rs"]
mod tests;
