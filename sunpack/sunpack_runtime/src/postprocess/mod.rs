use crate::io::atomic_file::rename_no_replace;
use std::fs;
use std::os::windows::fs::MetadataExt;
use std::io;
use std::path::{Path, PathBuf};

use crate::filesystem::{watch_observed_file_snapshot, FileId, WatchFileSnapshot};

// A durable observation excludes change reasons, which describe only the latest interval.
#[derive(Clone, Copy, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct FileBaseline {
    pub(crate) size: u64,
    pub(crate) mtime: f64,
    pub(crate) file_id: FileId,
    pub(crate) change_usn: i64,
}

impl FileBaseline {
    pub(crate) fn replaced_or_truncated(&self, current: &Self) -> bool {
        self.file_id != current.file_id || self.size > current.size
    }

    pub(crate) fn content_changed(&self, current: &WatchCandidateRow) -> bool {
        let next = &current.baseline;
        self.file_id != next.file_id || self.size != next.size || watch_usn_content_changed(
            self.mtime, self.change_usn, next.mtime, next.change_usn, current.change_reasons,
        )
    }

    /// Recovery permissions belong to the original location as well as its bytes.
    pub(crate) fn source_changed(&self, current: &WatchCandidateRow) -> bool {
        self.content_changed(current)
            || (self.change_usn != current.baseline.change_usn && current.change_reasons
                .is_some_and(|reasons| reasons.without_close & 0x3000 != 0))
    }
}

#[derive(Clone)]
pub(crate) struct WatchCandidateRow {
    pub(crate) path: String,
    pub(crate) baseline: FileBaseline,
    pub(crate) change_reasons: Option<sunpack_usn_core::ChangeReasons>,
}

impl WatchCandidateRow {
    pub(crate) fn from_snapshot<T>(path: String, snapshot: &WatchFileSnapshot<T>) -> Self {
        let baseline = FileBaseline {
            size: snapshot.metadata.len(),
            mtime: crate::io::reader::filetime_seconds(snapshot.metadata.last_write_time()),
            file_id: snapshot.observation.file_id,
            change_usn: snapshot.observation.change_usn,
        };
        Self { path, baseline, change_reasons: snapshot.observation.change_reasons }
    }
}

pub(crate) fn remove_owned_file(path: &Path) -> io::Result<()> {
    remove_with_readonly(path, |path| fs::remove_file(path))
}

fn remove_with_readonly(path: &Path, remove: impl Fn(&Path) -> io::Result<()>) -> io::Result<()> {
    match remove(path) {
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            let metadata = fs::symlink_metadata(path)?;
            let permissions = metadata.permissions();
            // Never change a reparse target's attributes. Only deletion-owned
            // regular entries may have their read-only bit cleared.
            if !permissions.readonly() || metadata.file_attributes() & 0x400 != 0 {
                return Err(error);
            }
            let mut writable = permissions.clone();
            writable.set_readonly(false);
            fs::set_permissions(path, writable)?;
            let result = remove(path);
            if result.is_err() {
                let _ = fs::set_permissions(path, permissions);
            }
            result
        }
        result => result,
    }
}

pub(crate) fn remove_owned_tree(path: &Path) -> io::Result<()> {
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            let metadata = fs::symlink_metadata(path)?;
            if !metadata.is_dir() || metadata.file_attributes() & 0x400 != 0 {
                return Err(error);
            }
            // The normal path uses std's native tree removal. Walk only the
            // retained subtree after a read-only/permission failure, streaming
            // entries without following directory links.
            for entry in fs::read_dir(path)? {
                let entry = entry?;
                let kind = entry.file_type()?;
                if kind.is_dir() && !kind.is_symlink() {
                    remove_owned_tree(&entry.path())?;
                } else {
                    remove_owned_file(&entry.path())?;
                }
            }
            remove_with_readonly(path, |path| fs::remove_dir(path))
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
type WatchObservationHook = (PathBuf, fn(&Path) -> io::Result<()>);

#[cfg(test)]
pub(crate) static WATCH_OBSERVATION_HOOK: std::sync::Mutex<Option<WatchObservationHook>> =
    std::sync::Mutex::new(None);

pub(crate) fn watch_candidate_for_path(
    path: &Path,
    since_usn: Option<i64>,
) -> io::Result<Option<WatchCandidateRow>> {
    Ok(watch_candidate(path, since_usn, false, |_, _| Ok(()))?.map(|(row, ())| row))
}

pub(crate) fn watch_candidate_for_observation(
    path: &Path,
    since_usn: Option<i64>,
) -> io::Result<Option<WatchCandidateRow>> {
    Ok(watch_candidate(path, since_usn, true, |_, _| Ok(()))?.map(|(row, ())| row))
}

pub(crate) fn watch_candidate_with_generation(
    path: &Path,
    since_usn: Option<i64>,
) -> io::Result<Option<(WatchCandidateRow, crate::io::reader::PhysicalFileGeneration)>> {
    Ok(watch_candidate(path, since_usn, false, |file, metadata| {
        Ok(crate::io::reader::physical_file_generation_from_metadata(file, metadata).ok())
    })?.and_then(|(candidate, generation)| generation.map(|generation| (candidate, generation))))
}

fn watch_candidate<T>(
    path: &Path,
    since_usn: Option<i64>,
    report_absent: bool,
    capture: impl FnOnce(&fs::File, &fs::Metadata) -> io::Result<T>,
) -> io::Result<Option<(WatchCandidateRow, T)>> {
    let Some(snapshot) = watch_observed_file_snapshot(path, since_usn, report_absent, |file, metadata| {
        #[cfg(test)]
        {
            let hook = WATCH_OBSERVATION_HOOK.lock().unwrap().as_ref()
                .filter(|(target, _)| target == path).map(|(_, hook)| *hook);
            if let Some(hook) = hook { hook(path)?; }
        }
        capture(file, metadata)
    })? else {
        return Ok(None);
    };
    // The observation belongs to the name we opened. Resolving it again
    // after a rename can attach that observation to another Watch root.
    let event_path = if path.is_absolute() {
        path.to_string_lossy().into_owned()
    } else {
        std::path::absolute(path)?.to_string_lossy().into_owned()
    };
    let candidate = WatchCandidateRow::from_snapshot(event_path, &snapshot);
    Ok(Some((candidate, snapshot.captured)))
}

#[cfg_attr(test, derive(Debug))]
pub(crate) enum FlattenOutcome {
    Unmoved(String),
    Staged(String),
    Published { cleanup_error: Option<String> },
}

pub(crate) enum FlattenLeaf<'a> {
    Prepared(&'a Path),
    Resume { leaf: &'a Path, published: bool },
}

pub(crate) fn flatten_single_branch_directories(
    root: &Path,
    work: &Path,
    leaf: FlattenLeaf<'_>,
    destination: &Path,
) -> FlattenOutcome {
    let (leaf, resume, published) = match leaf {
        FlattenLeaf::Prepared(path) => (path, false, false),
        FlattenLeaf::Resume { leaf, published } => (leaf, true, published),
    };
    let leaf_relative = match leaf.strip_prefix(root) {
        Ok(relative) if !relative.as_os_str().is_empty() => relative,
        _ => {
            return FlattenOutcome::Unmoved(format!(
                "{}: flatten leaf is not below output root",
                normalize_path(root)
            ));
        }
    };

    if !resume {
        if let Err(error) = rename_no_replace(root, work) {
            return FlattenOutcome::Unmoved(format!("{}: {error}", normalize_path(work)));
        }
    }
    let leaf_in_work = work.join(leaf_relative);
    if !published {
        if let Err(error) = rename_no_replace(&leaf_in_work, destination) {
            // Keep the complete payload under work if exclusive publication fails.
            return FlattenOutcome::Staged(format!(
                "{} -> {}: {}",
                normalize_path(&leaf_in_work),
                normalize_path(destination),
                error
            ));
        }
    }
    FlattenOutcome::Published {
        cleanup_error: remove_empty_flatten_wrappers(work, &leaf_in_work).err(),
    }
}

pub(crate) fn discover_flatten_leaf(root: &Path) -> Option<PathBuf> {
    let mut current = only_child_directory(root)?;
    while let Some(child) = only_child_directory(&current) {
        current = child;
    }
    Some(current)
}

fn only_child_directory(dir: &Path) -> Option<PathBuf> {
    let mut entries = fs::read_dir(dir).ok()?;
    let first = entries.next()?.ok()?;
    if entries.next().is_some() {
        return None;
    }
    first.metadata().ok()?.is_dir().then(|| first.path())
}


fn remove_empty_flatten_wrappers(work: &Path, leaf: &Path) -> Result<(), String> {
    for directory in leaf.ancestors().skip(1) {
        if !directory.starts_with(work) {
            break;
        }
        match fs::remove_dir(directory) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!("{}: {}", normalize_path(directory), error));
            }
        }
        if directory == work {
            break;
        }
    }

    Ok(())
}

fn normalize_path(path: &Path) -> String {
    let text = path
        .canonicalize()
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .to_string();
    crate::path_keys::normalize_windows_extended_prefix(text)
}

#[cfg(test)]
#[path = "../../tests/unit/postprocess/tests.rs"]
mod tests;

pub(crate) fn watch_usn_content_changed(
    mtime: f64,
    usn: i64,
    current_mtime: f64,
    current_usn: i64,
    change_reasons: Option<sunpack_usn_core::ChangeReasons>,
) -> bool {
    if usn == current_usn {
        return false;
    }
    if let Some(reasons) = change_reasons {
        return reasons.without_close & 7 != 0;
    }
    current_mtime >= mtime - 2.0
}
