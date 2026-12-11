//! Exact password proof reuse while readers share a physical source.
use crate::collections::CacheOrder;
use crate::io::archive_state::{ArchiveInput, OpenMode};
use crate::io::cancellation::Cancellation;
use crate::io::reader::NativeArchiveSession;
use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex};

const BATCH_SIZE: usize = super::VERIFICATION_BATCH_SIZE;
pub(crate) const MAX_SUCCESSES: usize = 1024;
pub(crate) const MAX_REJECTIONS: usize = 8192;

// Compact exact identities, not hash-only fingerprints: a collision must never
// skip a password. Single files stay allocation-free; compound keys reuse the
// existing binary serializer and are shared between plans and cache entries.

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Key {
    generation: u64,
    format: &'static str,
    start: u64,
    end: Option<u64>,
    eocd: Option<u64>,
    native_disks: bool,
    compound: Option<Arc<[u8]>>,
    compound_hash: u64,
}

impl std::hash::Hash for Key {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        // Negative entries are keyed per candidate. Hash a compound layout
        // once when planning, not once per password; Eq still checks the full
        // identity, so a fast-hash collision cannot reuse another proof.
        std::hash::Hash::hash(&(
            self.generation, self.format, self.start, self.end, self.eocd,
            self.native_disks, self.compound.is_some(), self.compound_hash,
        ), state);
    }
}

impl Key {
    pub(crate) fn for_input<'a>(input: &ArchiveInput, sessions: &'a [NativeArchiveSession]) -> Option<(Self, &'a AttemptCache)> {
        let format = match input.format_hint.as_str() {
            "zip" => "zip", "rar" => "rar", "7z" => "7z", "enc" => "enc",
            _ => return None,
        };
        let (path, start, end) = match input.mode {
            OpenMode::File => (input.entry_path.as_str(), 0, None),
            OpenMode::FileRange => {
                let extent = &input.parts.first()?.extent;
                (extent.path.as_str(), extent.start, extent.end)
            }
            _ => (input.entry_path.as_str(), 0, None),
        };
        let session = sessions.iter().find(|session| session.path() == path)?;
        let (generation, compound): (_, Option<Arc<[u8]>>) = if input.volume_attempts.is_some() || input.parts.first().is_some_and(|p| p.extent.view.is_some())
            || !matches!(input.mode, OpenMode::File | OpenMode::FileRange) {
            // Iteration follows the descriptor, not HashMap order. Binding all
            // candidate sources prevents stale proof reuse after a volume edit.
            let generations = sessions.iter().map(NativeArchiveSession::generation)
                .collect::<io::Result<HashMap<_, _>>>().ok()?;
            let members = input.physical_paths().chain(std::iter::once(input.entry_path.as_str()))
                .map(|path| Some((path, *generations.get(path)?)))
                .collect::<Option<Vec<_>>>()?;
            // A giant layout still goes through the normal verifier. Only its
            // optional memoization key is omitted if it cannot fit here.
            const COMPOUND_KEY_BYTES: usize = 4096;
            let mut storage = [0; COMPOUND_KEY_BYTES];
            let mut remaining = storage.as_mut_slice();
            rmp_serde::encode::write_named(&mut remaining, &(
                input.mode, &members, &input.parts,
                &input.volume_attempts,
            )).ok()?;
            let len = COMPOUND_KEY_BYTES - remaining.len();
            (*generations.get(path)?, Some(Arc::from(&storage[..len])))
        } else {
            let (_, generation) = session.generation().ok()?;
            (generation, None)
        };
        let compound_hash = compound.as_deref().map_or(0, |bytes| crate::fast_hash_core::xxh64(bytes, 0));
        let cache = session.attempt_cache();
        Some((Self { generation, format, start, end,
            eocd: input.analysis.zip_eocd_offset, native_disks: input.analysis.zip_spanned || input.analysis.rar_native_volume,
            compound, compound_hash }, cache))
    }

    #[cfg(test)]
    pub(crate) fn synthetic(generation: u64, compound: Option<Arc<[u8]>>) -> Self {
        Self { generation, format: "zip", start: 0, end: None, eocd: None,
            native_disks: false, compound, compound_hash: 0 }
    }
}

#[derive(Default)]
pub(crate) struct AttemptCache(Mutex<AttemptCacheState>);

#[derive(Default)]
struct AttemptCacheState {
    // Independent budgets keep negative candidates from evicting positive proofs.
    successes: CacheOrder<Key, Option<Arc<str>>>,
    negative: CacheOrder<(Key, Arc<str>), ()>,
}

impl AttemptCache {
    pub(crate) fn proof(&self, key: &Key) -> Option<Option<Arc<str>>> {
        self.0.lock().unwrap().successes.get(key).cloned()
    }

    pub(crate) fn rejected(&self, key: &Key, password: &Arc<str>) -> bool {
        self.0.lock().unwrap().negative.get(&(key.clone(), Arc::clone(password))).is_some()
    }

    pub(crate) fn fill_available<'p>(
        &self,
        key: &Key,
        batch: &mut Vec<Arc<str>>,
        candidates: &mut impl Iterator<Item = &'p Arc<str>>,
        limit: usize,
        cancellation: &Cancellation,
    ) -> io::Result<()> {
        if batch.len() >= limit {
            return Ok(());
        }
        cancellation.check_io()?;
        let cold = self.0.lock().unwrap().negative.is_empty();
        if cold {
            batch.extend(candidates.by_ref().take(limit - batch.len()).cloned());
            return Ok(());
        }

        let mut window = [None; BATCH_SIZE];
        loop {
            // The scoped iterator may filter many entries between candidates.
            // Advance it before locking and never consume past the batch limit.
            let size = (limit - batch.len()).min(window.len());
            let mut count = 0;
            for (slot, candidate) in window[..size].iter_mut().zip(candidates.by_ref()) {
                *slot = Some(candidate);
                count += 1;
            }
            if count != 0 {
                let mut state = self.0.lock().unwrap();
                for candidate in window[..count].iter().flatten() {
                    let entry = (key.clone(), Arc::clone(candidate));
                    if state.negative.get(&entry).is_none() {
                        batch.push(entry.1);
                    }
                }
            }
            if count < size || batch.len() == limit {
                return Ok(());
            }
            cancellation.check_io()?;
        }
    }

    pub(crate) fn remember_proof(&self, key: Key, proof: Option<Arc<str>>) {
        self.0.lock().unwrap().successes.insert(key, proof, MAX_SUCCESSES);
    }

    pub(crate) fn reject(&self, key: Key, candidates: &[Arc<str>]) {
        for batch in candidates.chunks(BATCH_SIZE) {
            let mut state = self.0.lock().unwrap();
            for password in batch {
                state.negative.insert((key.clone(), Arc::clone(password)), (), MAX_REJECTIONS);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidate_filter_runs_outside_cache_lock_with_or_without_rejections() {
        let cache = AttemptCache::default();
        let key = Key::synthetic(0, None);
        let passwords = [Arc::from("first"), Arc::from("second"), Arc::from("third"), Arc::from("buffered")];
        for skipped in 0..=1 {
            cache.reject(key.clone(), &passwords[..skipped]);
            let mut candidates = passwords.iter().inspect(|_| {
                assert!(cache.0.try_lock().is_ok());
            });
            let mut batch = Vec::new();
            cache.fill_available(&key, &mut batch, &mut candidates, 2, &Cancellation::current()).unwrap();
            assert_eq!(batch, passwords[skipped..skipped + 2]);
            assert_eq!(candidates.next(), Some(&passwords[skipped + 2]));
        }
    }
}

