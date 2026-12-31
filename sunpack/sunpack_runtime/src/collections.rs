use std::borrow::Borrow;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::hash::Hash;

fn trim_target(len: usize, capacity: usize) -> Option<usize> {
    (len == 0 || capacity > 256.max(len.saturating_mul(4))).then(|| len * 2)
}

pub(crate) fn trim_map<K: Eq + Hash, V>(map: &mut HashMap<K, V>) {
    if let Some(target) = trim_target(map.len(), map.capacity()) {
        map.shrink_to(target);
    }
}

pub(crate) fn trim_set<K: Eq + Hash>(set: &mut HashSet<K>) {
    if let Some(target) = trim_target(set.len(), set.capacity()) {
        set.shrink_to(target);
    }
}

pub(crate) fn trim_deque<T>(queue: &mut VecDeque<T>) {
    if let Some(target) = trim_target(queue.len(), queue.capacity()) {
        queue.shrink_to(target);
    }
}

pub(crate) fn trim_vec<T>(values: &mut Vec<T>) {
    if trim_target(values.len(), values.capacity()).is_some() {
        values.shrink_to_fit();
    }
}

// Reverse-index keys usually belong to one entry. Allocate an ordered set
// only when the key is shared.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(bound(deserialize = "T: Ord + serde::Deserialize<'de>"))]
pub(crate) enum SmallOrderedSet<T> {
    Empty,
    One(T),
    Many(Box<BTreeSet<T>>),
}

impl<T> Default for SmallOrderedSet<T> {
    fn default() -> Self { Self::Empty }
}

impl<T: Ord + Clone> SmallOrderedSet<T> {
    pub(crate) fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }

    pub(crate) fn contains<Q: Ord + ?Sized>(&self, value: &Q) -> bool
    where T: Borrow<Q> {
        match self {
            Self::Empty => false,
            Self::One(first) => first.borrow() == value,
            Self::Many(values) => values.contains(value),
        }
    }

    pub(crate) fn insert(&mut self, value: T) {
        match self {
            Self::Empty => *self = Self::One(value),
            Self::One(first) if *first != value => {
                *self = Self::Many(Box::new(BTreeSet::from([first.clone(), value])));
            }
            Self::One(_) => (),
            Self::Many(values) => {
                values.insert(value);
            }
        }
    }

    pub(crate) fn remove<Q: Ord + ?Sized>(&mut self, value: &Q) -> bool
    where T: Borrow<Q> {
        match self {
            Self::Empty => false,
            Self::One(first) if Borrow::<Q>::borrow(&*first) == value => {
                *self = Self::Empty;
                true
            }
            Self::One(_) => false,
            Self::Many(values) => {
                let removed = values.remove(value);
                if values.len() == 1 {
                    *self = Self::One(values.pop_first().unwrap());
                }
                removed
            }
        }
    }

    /// Remove the value and report whether to drop its enclosing map entry.
    pub(crate) fn remove_last<Q: Ord + ?Sized>(&mut self, value: &Q) -> bool
    where T: Borrow<Q> {
        self.remove(value) && self.is_empty()
    }

    pub(crate) fn iter(&self) -> impl DoubleEndedIterator<Item = &T> {
        let (one, many) = match self {
            Self::Empty => (None, None),
            Self::One(value) => (Some(value), None),
            Self::Many(values) => (None, Some(values.iter())),
        };
        one.into_iter().chain(many.into_iter().flatten())
    }
}

// Slots form a ring. The predecessor of the oldest slot is the newest.
// Eviction just rotates the ring. A hit changes only links,
// with no key clone, allocation, ordered-tree operation, or growing timestamp.
// A fixed limit of zero disables eviction. Otherwise reuse the oldest slot.
pub(crate) struct CacheOrder<K, V> {
    entries: HashMap<K, usize>,
    slots: Vec<CacheEntry<K, V>>,
    oldest: usize,
}

struct CacheEntry<K, V> {
    key: K,
    value: V,
    previous: usize,
    next: usize,
}

impl<K, V> Default for CacheOrder<K, V> {
    fn default() -> Self {
        Self { entries: HashMap::new(), slots: Vec::new(), oldest: 0 }
    }
}

impl<K: Eq + Hash + Clone, V> CacheOrder<K, V> {
    fn touch(&mut self, index: usize) {
        let next = self.slots[index].next;
        if index == self.oldest {
            self.oldest = next;
            return;
        }
        if next == self.oldest {
            return;
        }
        let previous = self.slots[index].previous;
        self.slots[previous].next = next;
        self.slots[next].previous = previous;
        let newest = self.slots[self.oldest].previous;
        self.slots[newest].next = index;
        self.slots[index].previous = newest;
        self.slots[index].next = self.oldest;
        self.slots[self.oldest].previous = index;
    }

    pub(crate) fn get(&mut self, key: &K) -> Option<&V> {
        self.get_mut(key).map(|value| &*value)
    }

    pub(crate) fn get_mut<Q: Eq + Hash + ?Sized>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
    {
        let index = *self.entries.get(key)?;
        self.touch(index);
        Some(&mut self.slots[index].value)
    }

    pub(crate) fn peek_mut<Q: Eq + Hash + ?Sized>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
    {
        let index = *self.entries.get(key)?;
        Some(&mut self.slots[index].value)
    }

    #[cfg(test)]
    pub(crate) fn peek<Q: Eq + Hash + ?Sized>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
    {
        let index = *self.entries.get(key)?;
        Some(&self.slots[index].value)
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.slots.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    pub(crate) fn keys(&self) -> impl Iterator<Item = &K> {
        let mut index = self.oldest;
        (0..self.slots.len()).map(move |_| {
            let entry = &self.slots[index];
            index = entry.next;
            &entry.key
        })
    }

    pub(crate) fn insert(&mut self, key: K, value: V, limit: usize) -> Option<(K, V)> {
        if let Some(&index) = self.entries.get(&key) {
            self.slots[index].value = value;
            self.touch(index);
            return None;
        }
        let (index, evicted) = if limit != 0 && self.slots.len() == limit {
            let index = self.oldest;
            self.oldest = self.slots[index].next;
            self.entries.remove(&self.slots[index].key);
            let old_key = std::mem::replace(&mut self.slots[index].key, key.clone());
            let old_value = std::mem::replace(&mut self.slots[index].value, value);
            (index, Some((old_key, old_value)))
        } else {
            let index = self.slots.len();
            let newest = self.slots.get(self.oldest).map_or(index, |slot| slot.previous);
            self.slots.push(CacheEntry { key: key.clone(), value, previous: newest, next: self.oldest });
            self.slots[newest].next = index;
            self.slots[self.oldest].previous = index;
            (index, None)
        };
        self.entries.insert(key, index);
        evicted
    }
}

#[cfg(test)]
#[path = "../tests/unit/collections/tests.rs"]
mod tests;
