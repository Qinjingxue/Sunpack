use std::path::Path;

// Identity is independent of which USN record version supplied the bytes.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct FileId {
    pub(crate) bytes: [u8; sunpack_usn_core::protocol::FILE_ID_BYTES],
}

impl FileId {
    pub(crate) fn from_bytes(raw: &[u8]) -> Self {
        debug_assert!(matches!(raw.len(), 8 | 16));
        let mut bytes = [0; 16];
        bytes[..raw.len()].copy_from_slice(raw);
        Self { bytes }
    }

    fn encoded(&self) -> &[u8] {
        sunpack_usn_core::protocol::short_file_id(&self.bytes)
            .map_or(&self.bytes[..], |short| &short[..])
    }

    pub(crate) fn change_reasons(&self, volume: &str, previous: i64, current: i64) -> Option<sunpack_usn_core::ChangeReasons> {
        if previous <= 0 || previous >= current { return None; }
        sunpack_usn_core::broker_read_change_reasons(volume, self.encoded(), previous, current).ok()
    }
}

impl serde::Serialize for FileId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(self.encoded())
    }
}

impl<'de> serde::Deserialize<'de> for FileId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = FileId;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("64-bit or 128-bit file identifier")
            }
            fn visit_bytes<E: serde::de::Error>(self, value: &[u8]) -> Result<FileId, E> {
                match value.len() {
                    8 | 16 => Ok(FileId::from_bytes(value)),
                    len => Err(E::invalid_length(len, &self)),
                }
            }
        }
        deserializer.deserialize_bytes(Visitor)
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct WatchFileObservation {
    pub(crate) file_id: FileId,
    pub(crate) change_usn: i64,
    pub(crate) change_reasons: Option<sunpack_usn_core::ChangeReasons>,
}

mod windows;
pub(crate) mod unpublished_output;

pub(crate) use sunpack_usn_core::{
    broker_acquire as watch_broker_acquire, broker_release as watch_broker_release,
    broker_volume_cursor as watch_volume_cursor,
};
pub(crate) use windows::{
    WatchMount, unlink_open, watch_file_observation,
    watch_observed_file_snapshot, watch_ready_file_snapshot, watch_ready_file_snapshot_status,
    directory_identity, open_identity, watch_root_checkpoint, watch_volume_device,
    with_readable_watch_file, WatchFileSnapshot, WatchSnapshotResult,
};

pub(crate) fn resolve_output_volume_key(path: &str) -> Option<String> {
    // Unresolvable volume: the caller falls back to a synthetic per-job key.
    windows::resolve_output_volume(Path::new(path)).ok()
}

/// Volume serial and FILE_ID_128, as returned by FileIdInfo.
pub(crate) type ObjectId = (u64, [u8; 16]);

/// Identities are valid only across contiguous, successfully read intervals.
/// Changed subtrees are evicted before the next query; roots are always checked.
#[derive(Default)]
pub(crate) struct DirectoryRecoveryCache {
    journal: u64,
    next_usn: i64,
    ids: std::collections::BTreeMap<String, [u8; 16]>,
    pub(crate) roots: std::collections::HashMap<String, [u8; 16]>,
}

impl DirectoryRecoveryCache {
    pub(crate) fn changes<'a>(
        &mut self,
        directories: std::collections::HashSet<String>,
        roots: impl Iterator<Item = &'a str>,
        volume: &str,
        journal: u64,
        start_usn: i64,
        end_usn: i64,
    ) -> std::io::Result<Vec<(String, String)>> {
        let mut previous = std::mem::take(&mut self.ids);
        let previous_roots = std::mem::take(&mut self.roots);
        if self.journal != journal || self.next_usn != start_usn {
            previous.clear();
        }
        let identity = |directory: &str| windows::directory_file_id(Path::new(directory), volume);
        let mut fresh = std::collections::HashMap::new();
        for root in roots {
            let key = crate::path_keys::path_key(root);
            match identity(root) {
                Ok(id) => {
                    if previous_roots.get(&key) != Some(&id) {
                        previous.clear();
                    }
                    fresh.insert(key, id);
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => previous.clear(),
                Err(error) => return Err(error),
            }
        }
        drop(previous_roots);
        let mut retained = std::collections::BTreeMap::new();
        let mut retained_bytes = 0;
        let mut live = Vec::with_capacity(directories.len());
        let mut ids = Vec::with_capacity(directories.len());
        // Both halves of a case-only rename address the same Watch key.
        // Keep the last spelling in journal order for case-sensitive filters.
        let mut paths = std::collections::BTreeMap::new();
        for directory in directories {
            let key = crate::path_keys::path_key(&directory);
            match fresh
                .get(&key)
                .copied()
                .or_else(|| previous.remove(&key))
                .map(Ok)
                .unwrap_or_else(|| identity(&directory))
            {
                Ok(id) => {
                    // An acceleration budget, never a recovery/scan limit.
                    // Include the key, ID and conservative B-tree node overhead.
                    let bytes = key.capacity() + 96;
                    if retained_bytes + bytes <= 2 * 1024 * 1024 {
                        retained_bytes += bytes;
                        retained.insert(key, id);
                    }
                    live.push(directory);
                    ids.push(id);
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    paths.insert(key, directory);
                }
                Err(error) => return Err(error),
            }
        }
        drop(previous);
        if start_usn < end_usn && !ids.is_empty() {
            sunpack_usn_core::broker_for_each_directory_change(
                volume,
                journal,
                &ids,
                start_usn,
                end_usn,
                |index, name| {
                    let root = &live[index];
                    if name.is_empty() {
                        // A directory invalidation has no new spelling. Keep any
                        // name already reported by its parent.
                        paths.entry(crate::path_keys::path_key(root)).or_insert_with(|| root.clone());
                    } else {
                        let path = Path::new(root).join(name).to_string_lossy().into_owned();
                        paths.insert(crate::path_keys::path_key(&path), path);
                    }
                    Ok(())
                },
            )?;
        }
        drop(ids);
        drop(live);
        let changes = paths.into_iter().map(|(key, path)| {
            retained.remove(&key);
            retained.extract_if(crate::path_keys::descendant_key_range(&key), |_, _| true).for_each(drop);
            (path, key)
        }).collect();
        self.ids = retained;
        self.journal = journal;
        self.next_usn = end_usn;
        self.roots = fresh;
        Ok(changes)
    }
}

pub(crate) fn watch_file_is_ready(path: &str) -> std::io::Result<bool> {
    with_readable_watch_file(Path::new(path), false, |_| Ok(())).map(|file| file.is_some())
}
