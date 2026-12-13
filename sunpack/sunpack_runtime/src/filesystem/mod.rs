use std::path::Path;

#[derive(Clone, Debug)]
pub(crate) struct WatchFileObservation {
    pub(crate) file_id: String,
    pub(crate) change_usn: i64,
    #[cfg(windows)]
    pub(crate) change_reasons: Option<sunpack_usn_core::ChangeReasons>,
}

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) mod unpublished_output;

#[cfg(windows)]
pub(crate) use windows::{
    unlink_open, watch_observed_file_snapshot, watch_ready_file_snapshot, watch_ready_file_snapshot_status,
    WatchFileSnapshot, WatchSnapshotResult,
};

#[cfg(not(windows))]
pub(crate) fn watch_file_observation(
    _path: &Path,
    _since_usn: Option<i64>,
) -> std::io::Result<WatchFileObservation> {
    Err(std::io::Error::other("watch mode requires Windows NTFS or ReFS"))
}

pub(crate) fn watch_file_observation_known_kind(
    path: &Path,
    since_usn: Option<i64>,
    is_directory: bool,
) -> std::io::Result<WatchFileObservation> {
    #[cfg(windows)]
    {
        windows::watch_file_observation_known_kind(path, since_usn, is_directory)
    }
    #[cfg(not(windows))]
    {
        let _ = is_directory;
        watch_file_observation(path, since_usn)
    }
}

pub(crate) fn watch_filesystem_type(path: &str) -> std::io::Result<String> {
    #[cfg(windows)]
    {
        return windows::filesystem_type(Path::new(path));
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Err(std::io::Error::other("watch mode requires Windows NTFS or ReFS"))
    }
}

pub(crate) fn supports_watch_filesystem(name: &str) -> bool {
    name.eq_ignore_ascii_case("NTFS") || name.eq_ignore_ascii_case("ReFS")
}

pub(crate) fn validate_watch_root(path: &str) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        let path = Path::new(path);
        let filesystem = windows::filesystem_type(path)?;
        if !supports_watch_filesystem(&filesystem) {
            return Err(std::io::Error::other(format!(
                "watch mode requires NTFS or ReFS: '{}' is on {}",
                path.display(),
                filesystem
            )));
        }
        // Probe/create through the existing broker before observing a file on
        // a fresh volume. Both NTFS and ReFS use the same first-use path.
        windows::validate_volume_journal(path).map_err(|error| {
            std::io::Error::other(format!(
                "watch mode requires volume-level USN journal access for '{}': {}",
                path.display(),
                error
            ))
        })?;
        windows::watch_file_observation(path, None).map_err(|error| {
            std::io::Error::other(format!(
                "watch mode requires readable file identity for '{}': {}",
                path.display(),
                error
            ))
        })?;
        return Ok(());
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Err(std::io::Error::other("watch mode requires Windows NTFS or ReFS"))
    }
}

pub(crate) fn resolve_output_volume_key(path: &str) -> Option<String> {
    #[cfg(windows)]
    {
        // Unresolvable volume: the caller falls back to a synthetic per-job key.
        windows::resolve_output_volume(Path::new(path)).ok()
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        None
    }
}

pub(crate) fn watch_broker_acquire() -> std::io::Result<()> {
    #[cfg(windows)]
    {
        return sunpack_usn_core::broker_acquire();
    }
    #[cfg(not(windows))]
    {
        Err(std::io::Error::other("watch mode requires Windows NTFS or ReFS"))
    }
}

pub(crate) fn watch_broker_release() -> std::io::Result<()> {
    #[cfg(windows)]
    {
        return sunpack_usn_core::broker_release();
    }
    #[cfg(not(windows))]
    {
        Ok(())
    }
}

/// Namespace ownership needs stable object identity, not a change journal.
/// Reuse the reader's by-handle identity fallback for FAT/exFAT and SMB.
pub(crate) fn directory_identity(path: &str) -> std::io::Result<String> {
    crate::io::reader::capture_directory_identity(Path::new(path), true).map(format_directory_identity)
}

fn format_directory_identity(identity: crate::io::reader::DirectoryIdentity) -> String {
    format_object_id(identity.object_id())
}

pub(crate) fn format_object_id((volume, id): (u64, [u8; 16])) -> String {
    format!("{volume:016x}|{}", sunpack_usn_core::protocol::format_file_id(&id))
}

#[cfg(windows)]
pub(crate) fn watch_root_checkpoint(path: &str) -> (Option<String>, std::io::Result<String>) {
    let (identity, volume) = windows::watch_root_checkpoint(Path::new(path));
    (identity.map(format_directory_identity), volume)
}

/// Identities are valid only across contiguous, successfully read intervals.
/// Changed subtrees are evicted before the next query; roots are always checked.
#[derive(Default)]
pub(crate) struct DirectoryRecoveryCache {
    journal: u64,
    next_usn: i64,
    ids: std::collections::BTreeMap<String, [u8; 16]>,
    pub(crate) roots: std::collections::HashMap<String, [u8; 16]>,
}

pub(crate) fn watch_directories_changes_cached_impl(
    directories: Vec<String>,
    roots: &[String],
    volume: &str,
    journal: u64,
    start_usn: i64,
    end_usn: i64,
    cache: &mut DirectoryRecoveryCache,
) -> std::io::Result<Vec<(String, String)>> {
    #[cfg(windows)]
    {
        if start_usn == end_usn {
            return Ok(Vec::new());
        }
        let mut previous = std::mem::take(&mut cache.ids);
        let previous_roots = std::mem::take(&mut cache.roots);
        if cache.journal != journal || cache.next_usn != start_usn {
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
        let mut paths = std::collections::BTreeSet::new();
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
                    paths.insert(directory);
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
                    paths.insert(if name.is_empty() {
                        live[index as usize].clone()
                    } else {
                        Path::new(&live[index as usize])
                            .join(name)
                            .to_string_lossy()
                            .into_owned()
                    });
                    Ok(())
                },
            )?;
        }
        drop(ids);
        drop(live);
        let changes = paths.into_iter().map(|path| {
            let key = crate::path_keys::path_key(&path);
            retained.remove(&key);
            let removed: Vec<_> = retained
                .range(crate::path_keys::descendant_key_range(&key))
                .map(|(key, _)| key.clone())
                .collect();
            for key in removed {
                retained.remove(&key);
            }
            (path, key)
        }).collect();
        cache.ids = retained;
        cache.journal = journal;
        cache.next_usn = end_usn;
        cache.roots = fresh;
        Ok(changes)
    }
    #[cfg(not(windows))]
    {
        let _ = (
            directories,
            roots,
            volume,
            journal,
            start_usn,
            end_usn,
            cache,
        );
        Err(std::io::Error::other("watch mode requires Windows NTFS or ReFS"))
    }
}

pub(crate) fn watch_volume_device(path: &str) -> std::io::Result<String> {
    #[cfg(windows)]
    {
        return windows::watch_volume_device(Path::new(path));
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Err(std::io::Error::other("watch mode requires Windows NTFS or ReFS"))
    }
}

pub(crate) fn watch_volume_cursor(volume: &str) -> std::io::Result<(u64, i64)> {
    #[cfg(windows)]
    {
        return sunpack_usn_core::broker_volume_cursor(volume);
    }
    #[cfg(not(windows))]
    {
        let _ = volume;
        Err(std::io::Error::other("watch mode requires Windows NTFS or ReFS"))
    }
}

pub(crate) fn watch_file_is_ready(path: &str) -> std::io::Result<bool> {
    with_readable_watch_file(path, false, |_| Ok(())).map(|file| file.is_some())
}

pub(crate) fn with_readable_watch_file<T>(
    path: &str, allow_writer: bool, capture: impl FnOnce(&std::fs::File) -> std::io::Result<T>,
) -> std::io::Result<Option<T>> {
    #[cfg(windows)]
    {
        return windows::with_readable_watch_file(Path::new(path), allow_writer, capture);
    }
    #[cfg(not(windows))]
    {
        let _ = (path, allow_writer, capture);
        Err(std::io::Error::other("watch mode requires Windows NTFS or ReFS"))
    }
}
