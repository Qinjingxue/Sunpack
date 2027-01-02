//! Request-local result blocks. Recursive returns splice ownership rather than
//! copying every descendant through every ancestor. Public results remain Vecs.
use super::{ArchiveResult, CleanupResult, FailureKind, InputError,
    InputErrorKind, InputCheckpoint, Outcome, GeneratedSource, ScanTaskFailure};
use std::borrow::Borrow;
use std::collections::{hash_map::Entry, HashMap, LinkedList};
use std::path::PathBuf;
#[cfg(test)]
use std::ops::Index;

pub(crate) enum ArchiveGroup<T> {
    One(T),
    Segments(Vec<T>),
}

impl<T> ArchiveGroup<T> {
    pub(crate) fn push(&mut self, archive: T) {
        if let Self::Segments(entries) = self {
            entries.push(archive);
        } else {
            let Self::One(first) = std::mem::replace(self, Self::Segments(Vec::new())) else { unreachable!() };
            *self = Self::Segments(vec![first, archive]);
        }
    }

    pub(crate) fn as_slice(&self) -> &[T] {
        match self {
            Self::One(entry) => std::slice::from_ref(entry),
            Self::Segments(entries) => entries,
        }
    }
}

pub(crate) fn group_archives<T: Borrow<ArchiveResult>>(
    archives: impl IntoIterator<Item = T>,
    path_key: impl Fn(&str) -> String,
) -> Vec<ArchiveGroup<T>> {
    let mut positions = HashMap::new();
    let mut groups: Vec<ArchiveGroup<T>> = Vec::new();
    for archive in archives {
        let entry = archive.borrow();
        // Segments normally arrive together. Only a different spelling or
        // depth needs the full Windows key lookup, including interleaved roots.
        if let Some(group) = groups.last_mut() {
            let first = group.as_slice()[0].borrow();
            if first.depth == entry.depth && first.path.as_os_str() == entry.path.as_os_str() {
                group.push(archive);
                continue;
            }
        }
        let key = (path_key(&entry.path.to_string_lossy()), entry.depth);
        match positions.entry(key) {
            Entry::Vacant(position) => {
                position.insert(groups.len());
                groups.push(ArchiveGroup::One(archive));
            }
            Entry::Occupied(position) => groups[*position.get()].push(archive),
        }
    }
    groups
}

pub(super) trait ResultFacts {
    fn incomplete(&self) -> bool { false }
    fn cancelled(&self) -> bool { false }
}
impl ResultFacts for ArchiveResult {
    fn incomplete(&self) -> bool { self.failure.is_some() || self.partial }
    fn cancelled(&self) -> bool {
        self.failure.as_ref().is_some_and(|failure| failure.kind == FailureKind::Cancelled)
    }
}
impl ResultFacts for InputError {
    fn incomplete(&self) -> bool {
        self.kind != InputErrorKind::EmbeddedDiscovery
    }
}
impl ResultFacts for CleanupResult {
    fn incomplete(&self) -> bool { self.mode == "flatten" }
}
impl ResultFacts for InputCheckpoint {}
impl ResultFacts for GeneratedSource {}
#[cfg(test)]
impl ResultFacts for String {}

#[derive(Debug)]
pub(super) struct Results<T> {
    blocks: LinkedList<Vec<T>>,
    tail: Vec<T>,
    len: usize,
    incomplete: usize,
    cancelled: usize,
}
impl<T> Default for Results<T> {
    fn default() -> Self { Self { blocks: LinkedList::new(), tail: Vec::new(), len: 0, incomplete: 0, cancelled: 0 } }
}
impl<T: ResultFacts> Results<T> {
    pub fn len(&self) -> usize { self.len }
    pub fn is_empty(&self) -> bool { self.len == 0 }
    #[cfg(test)]
    pub fn capacity(&self) -> usize { self.blocks.iter().map(Vec::capacity).sum::<usize>() + self.tail.capacity() }
    #[cfg(test)]
    pub fn last(&self) -> Option<&T> { self.iter().last() }
    pub fn iter(&self) -> impl Iterator<Item = &T> { self.blocks.iter().flatten().chain(&self.tail) }
    pub fn push(&mut self, item: T) {
        self.len += 1;
        self.incomplete += usize::from(item.incomplete());
        self.cancelled += usize::from(item.cancelled());
        self.tail.push(item);
    }
    pub fn append(&mut self, other: &mut Self) {
        if other.len == 0 { return; }
        self.len += std::mem::take(&mut other.len);
        self.incomplete += std::mem::take(&mut other.incomplete);
        self.cancelled += std::mem::take(&mut other.cancelled);
        if !self.tail.is_empty() { self.blocks.push_back(std::mem::take(&mut self.tail)); }
        self.blocks.append(&mut other.blocks);
        self.tail = std::mem::take(&mut other.tail);
    }
    pub fn retain_mut(&mut self, mut keep: impl FnMut(&mut T) -> bool) {
        let (mut len, mut incomplete, mut cancelled) = (0, 0, 0);
        let mut filter = |block: &mut Vec<T>| {
            block.retain_mut(|item| {
                if !keep(item) { return false; }
                incomplete += usize::from(item.incomplete());
                cancelled += usize::from(item.cancelled());
                true
            });
            len += block.len();
            block.is_empty()
        };
        self.blocks.extract_if(&mut filter).for_each(drop);
        if filter(&mut self.tail) { self.tail = Vec::new(); }
        (self.len, self.incomplete, self.cancelled) = (len, incomplete, cancelled);
    }
    pub fn into_vec(mut self) -> Vec<T> {
        if self.blocks.is_empty() { return self.tail; }
        if self.blocks.len() == 1 && self.tail.is_empty() { return self.blocks.pop_front().unwrap(); }
        let mut result = Vec::with_capacity(self.len);
        for mut block in self.blocks { result.append(&mut block); }
        result.append(&mut self.tail);
        result
    }
    // Carrier flatten temporarily appends its own completed segment batch.
    // Taking that batch back must not traverse/reallocate descendant blocks.
    pub fn take_tail(&mut self) -> Vec<T> {
        let tail = std::mem::take(&mut self.tail);
        self.len -= tail.len();
        for item in &tail {
            self.incomplete -= usize::from(item.incomplete());
            self.cancelled -= usize::from(item.cancelled());
        }
        tail
    }

}
impl<T: ResultFacts> From<Vec<T>> for Results<T> {
    fn from(items: Vec<T>) -> Self {
        let (incomplete, cancelled) = items.iter().fold((0, 0), |(incomplete, cancelled), item| {
            (incomplete + usize::from(item.incomplete()), cancelled + usize::from(item.cancelled()))
        });
        Self { blocks: LinkedList::new(), len: items.len(), tail: items, incomplete, cancelled }
    }
}
impl<T: ResultFacts> Extend<T> for Results<T> {
    fn extend<I: IntoIterator<Item = T>>(&mut self, items: I) {
        let block: Vec<_> = items.into_iter().collect();
        self.append(&mut Self::from(block));
    }
}
#[cfg(test)]
impl<T: ResultFacts> Index<usize> for Results<T> {
    type Output = T;
    fn index(&self, index: usize) -> &T { self.iter().nth(index).expect("result index") }
}
impl<'a, T> IntoIterator for &'a Results<T> {
    type Item = &'a T;
    type IntoIter = std::iter::Chain<std::iter::Flatten<std::collections::linked_list::Iter<'a, Vec<T>>>, std::slice::Iter<'a, T>>;
    fn into_iter(self) -> Self::IntoIter { self.blocks.iter().flatten().chain(&self.tail) }
}
impl<'a, T> IntoIterator for &'a mut Results<T> {
    // Path relocation preserves classification. Rollback refreshes the facts.
    type Item = &'a mut T;
    type IntoIter = std::iter::Chain<std::iter::Flatten<std::collections::linked_list::IterMut<'a, Vec<T>>>, std::slice::IterMut<'a, T>>;
    fn into_iter(self) -> Self::IntoIter { self.blocks.iter_mut().flatten().chain(&mut self.tail) }
}

#[derive(Debug, Default)]
pub(super) struct RunOutcome {
    pub archives: Results<ArchiveResult>,
    pub errors: Results<InputError>,
    pub scan_failures: Vec<ScanTaskFailure>,
    pub checkpoints: Results<InputCheckpoint>,
    pub cleanup_results: Results<CleanupResult>,
    pub generated_sources: Results<GeneratedSource>,
    pub deferred_flatten: LinkedList<PathBuf>,
    pub scan_incomplete: bool,
    pub uncommitted: bool,
}
impl RunOutcome {
    pub fn settled(&self) -> bool { !self.uncommitted && self.archives.cancelled == 0 }
    pub fn subtree_complete(&self) -> bool {
        !self.uncommitted && self.archives.incomplete == 0
            && self.errors.incomplete == 0 && self.cleanup_results.incomplete == 0
    }

    /// Keep the physical task summary after the root's observer has consumed
    /// the detailed results and completed any relocation.
    pub fn compact_completed_extract(&mut self, watch: bool) {
        if !self.settled() { return; }
        // A blocked descendant needs receipts for its ancestors and siblings.
        if !self.scan_incomplete && self.errors.is_empty() && self.cleanup_results.is_empty()
            && (self.archives.incomplete == 0 || self.archives.iter().all(|archive| archive.failure.is_none()))
        {
            // Watch publishes shared volume owners at batch completion. Roots
            // already published by the observer have returned an empty outcome.
            if watch {
                self.checkpoints.retain_mut(|c| c.bound_segment(c.carrier()));
            } else {
                self.checkpoints = Results::default();
            }
            self.generated_sources = Results::default();
        }
        if self.archives.len() <= 1 {
            for archive in &mut self.archives {
                if archive.failure.is_none() && !archive.partial {
                    archive.output = archive.output.as_deref().and_then(|path| std::path::absolute(path).ok());
                }
                archive.release_extract_provenance(watch);
            }
            return;
        }
        let Results { blocks, tail, incomplete, cancelled, .. } = std::mem::take(&mut self.archives);
        let entries = blocks.into_iter().flatten().chain(tail).map(|mut archive| {
            archive.release_extract_provenance(watch);
            archive
        });
        let groups = group_archives(entries, crate::path_keys::path_key);
        let mut archives = Vec::with_capacity(groups.len());
        for group in groups {
            match group {
                ArchiveGroup::One(mut entry) => {
                    if entry.failure.is_none() && !entry.partial {
                        entry.output = entry.output.as_deref().and_then(|path| std::path::absolute(path).ok());
                    }
                    archives.push(entry);
                }
                ArchiveGroup::Segments(entries) => {
                    if entries.iter().all(|entry| entry.failure.is_none() && !entry.partial) {
                        let output = super::common_ancestor(entries.iter().filter_map(|entry| entry.output.as_deref()));
                        let mut entries = entries.into_iter();
                        let mut first = entries.next().unwrap();
                        first.output = output;
                        for entry in entries {
                            first.files += entry.files;
                            first.bytes += entry.bytes;
                        }
                        archives.push(first);
                    } else {
                        archives.extend(entries);
                    }
                }
            }
        }
        // Only complete successes are merged, so the failure counts are unchanged.
        self.archives = Results { blocks: LinkedList::new(), len: archives.len(), tail: archives, incomplete, cancelled };
    }
}
impl From<Outcome> for RunOutcome {
    fn from(value: Outcome) -> Self {
        Self { archives: value.archives.into(), errors: value.errors.into(),
            scan_failures: value.scan_failures,
            checkpoints: value.checkpoints.into(), cleanup_results: value.cleanup_results.into(),
            generated_sources: value.generated_sources.into(),
            deferred_flatten: value.deferred_flatten,
            scan_incomplete: value.scan_incomplete, uncommitted: value.uncommitted }
    }
}
impl From<RunOutcome> for Outcome {
    fn from(value: RunOutcome) -> Self {
        Self { archives: value.archives.into_vec(), errors: value.errors.into_vec(),
            scan_failures: value.scan_failures,
            checkpoints: value.checkpoints.into_vec(), cleanup_results: value.cleanup_results.into_vec(),
            generated_sources: value.generated_sources.into_vec(), coalesced_from: None,
            deferred_flatten: value.deferred_flatten,
            scan_incomplete: value.scan_incomplete, uncommitted: value.uncommitted }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/pipeline/results/tests.rs"]
mod tests;
