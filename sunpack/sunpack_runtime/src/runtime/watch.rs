use super::{cli, windows};
use crate::collections::SmallOrderedSet;
use crate::io::reply::Reply;
use crate::pipeline::{block_on, AsyncGate, Stage};
use std::future::poll_fn;
use std::task::{Poll, Waker};
use crate::core::config::{self, Config, Snapshot};
use crate::core::passwords::{BuiltinStore, History};
use crate::core::resources::{self, FileMutex, EDITABLE_FILE_RETRY};
use crate::event_log::{history, CompletionSuccessCounts, DiagnosticFailure, TaskEvent, TaskGroup, TaskKind, TaskSegment};
use crate::filesystem;
use crate::filesystem::{directory_identity as output_identity, ObjectId, WatchSnapshotResult};
use crate::io::config_changes::{DirectoryChange, NativeConfigChanges};
use crate::io::reader::PhysicalFileGeneration;
use crate::pipeline::cleanup::{CleanupReceipt, CleanupSource};
use crate::pipeline::{
    ArchiveGroup, ArchiveResult, Cancellation, Engine, Event, Failure, FailureKind, Mode, Observer, Origin, Outcome,
    CandidateSet, GeneratedSource, Request, InputFailure, StoredCheckpoints,
};
use crate::postprocess::{watch_candidate_for_path, FileBaseline, WatchCandidateRow};
use crate::scan::directory::{CatalogUpdate, GeneratedBaseline, NativeDirectoryScanOptions, NativeWatchCatalog, OutputOrigin, PathFilterScratch};
use crate::scan::scope::NativeDiscoveryScope;
use crate::watch_store::active_outputs::{self, Registration};
use crate::postprocess::{Flatten, FlattenPhase};
use crate::watch_store::runtime_records::{FlattenRecord, RuntimeRecord, SourceCleanupPublication};
use crate::watch_store::{is_path_under, recorded_file_is_absent, watch_path_key as key, EntryStatus, OutputAction, StoredScope, SOURCE_DELETE_PREFIX};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
#[cfg(test)]
use std::sync::mpsc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

mod dedup;
mod dedup_hash;
mod continuation;
mod journal;
mod quiet;
#[cfg(test)]
#[path = "../../tests/unit/runtime/watch/crash_boundaries.rs"]
mod crash_boundaries;
#[cfg(test)]
#[path = "../../tests/unit/runtime/watch/admission_tests.rs"]
mod admission_tests;
#[cfg(test)]
#[path = "../../tests/unit/runtime/watch/quiet_replay.rs"]
mod quiet_replay;
#[cfg(test)]
#[path = "../../tests/unit/runtime/watch/completion_tests.rs"]
mod completion_tests;

const ROOTS_FILE: &str = "sunpack_watch_roots.txt";
const WATCH_METADATA: &str = ".sunpack_watch";
const PAUSED: &str = "sunpack_watch.paused";
const ROOTS_LOCK: &str = "SunPackWatchRoots";

#[inline]
fn admission_now() -> Instant {
    #[cfg(test)]
    if let Some(now) = quiet_replay::now() { return now; }
    Instant::now()
}

#[inline]
fn admission_readable(path: &str) -> io::Result<bool> {
    #[cfg(test)]
    if let Some(readable) = quiet_replay::readable(path) { return Ok(readable); }
    filesystem::watch_file_is_ready(path)
}

// Sample metadata and USN from the same handle that excludes writers.
fn admission_snapshot(path: &str, since_usn: i64) -> io::Result<AdmissionSnapshot> {
    #[cfg(test)]
    if let Some(readable) = quiet_replay::readable(path) {
        return Ok(if readable {
            quiet_replay::sealed(Path::new(path), Some(since_usn))
                .map_or(AdmissionSnapshot::NotReady(Readiness::Unavailable), AdmissionSnapshot::Ready)
        } else {
            AdmissionSnapshot::NotReady(Readiness::Busy)
        });
    }
    Ok(match filesystem::watch_ready_file_snapshot_status(Path::new(path), Some(since_usn), |_, _| Ok(()))? {
        WatchSnapshotResult::Ready(snapshot) => {
            AdmissionSnapshot::Ready(WatchCandidateRow::from_snapshot(path.to_owned(), &snapshot))
        }
        WatchSnapshotResult::Busy => AdmissionSnapshot::NotReady(Readiness::Busy),
        WatchSnapshotResult::Empty => AdmissionSnapshot::Empty,
        WatchSnapshotResult::Unavailable => AdmissionSnapshot::NotReady(Readiness::Unavailable),
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Readiness { Ready, Busy, Unavailable }

enum AdmissionSnapshot {
    Ready(WatchCandidateRow),
    Empty,
    NotReady(Readiness),
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Root {
    enabled: bool,
    path: PathBuf,
    output: Option<PathBuf>,
    recursive: bool,
    deep: bool,
    scanned: bool,
}

impl Root {
    fn directories(&self) -> impl Iterator<Item = (&Path, &Path)> {
        std::iter::once(self.path.as_path()).chain(self.output.as_deref())
            .filter_map(|target| nearest_directory(target).map(|directory| (target, directory)))
    }

    fn same_policy(&self, other: &Self) -> bool {
        let output_key = |root: &Self| {
            root.output.as_deref().or_else(|| (!root.recursive).then_some(root.path.as_path())).map(root_key)
        };
        self.recursive == other.recursive && self.deep == other.deep
            && output_key(self) == output_key(other)
    }

    fn scope(&self, excluded: Vec<String>) -> NativeDiscoveryScope {
        NativeDiscoveryScope::new(
            self.path.to_string_lossy().into_owned(),
            (!self.recursive).then_some(0),
            excluded,
        )
    }
}

fn root_scopes(entries: &[Root], metadata: &[String]) -> BTreeMap<String, (Root, NativeDiscoveryScope)> {
    // Scope IDs flow through catalog publication, observer notifications and
    // recovery. Keep the absolute filesystem spelling on Root, never in the ID.
    let roots: Vec<_> = entries.iter().map(|root| (root_key(&root.path), root)).collect();
    let positions: HashMap<_, _> = roots.iter().enumerate()
        .map(|(index, (id, _))| (id.as_str(), index)).collect();
    let mut excluded: Vec<_> = roots.iter().map(|(_, root)| {
        if root.enabled { metadata.to_vec() } else { Vec::new() }
    }).collect();
    for (id, root) in &roots {
        // Disabled roots still fence off their subtree. An explicitly enabled
        // descendant of one gets its own independent scope.
        let parent = crate::path_keys::path_ancestors(id).skip(1)
            .find_map(|ancestor| positions.get(ancestor));
        if let Some(&parent) = parent.filter(|&&index| roots[index].1.enabled) {
            excluded[parent].push(root.path.to_string_lossy().into_owned());
        }
    }
    roots.into_iter().zip(excluded).filter_map(|((id, root), excluded)| {
        root.enabled.then(|| (id, (root.clone(), root.scope(excluded))))
    }).collect()
}

fn configured_root_scopes(cwd: &Path, entries: &[Root]) -> io::Result<BTreeMap<String, (Root, NativeDiscoveryScope)>> {
    let dir = state_dir(cwd)?;
    let state = dir.to_string_lossy().into_owned();
    let resolved_state = crate::path_keys::resolved_path_key(&dir);
    let mut metadata = Vec::with_capacity(2);
    if crate::path_keys::path_key(&state) != resolved_state { metadata.push(resolved_state); }
    metadata.push(state);
    Ok(root_scopes(entries, &metadata))
}

fn root_policy_changed(
    previous: &BTreeMap<String, (Root, NativeDiscoveryScope)>,
    next: &BTreeMap<String, (Root, NativeDiscoveryScope)>,
) -> bool {
    previous.len() != next.len() || next.iter().any(|(id, (root, scope))| {
        previous.get(id).is_none_or(|(old, old_scope)| {
            !old.same_policy(root) || old_scope.excluded != scope.excluded
        })
    })
}

fn containing_root<'a>(
    roots: &'a BTreeMap<String, (Root, NativeDiscoveryScope)>,
    path_key: &str,
) -> Option<(&'a String, &'a (Root, NativeDiscoveryScope))> {
    if roots.len() <= 1 {
        return roots.first_key_value().filter(|(_, (_, scope))| scope.contains_key(path_key));
    }
    // Keep outermost-first precedence.
    crate::path_keys::path_ancestors(path_key)
        .filter_map(|ancestor| roots.get_key_value(ancestor))
        .filter(|(_, (_, scope))| scope.contains_key(path_key)).last()
}

// Expand DOS aliases at the configuration boundary, not during event lookup.
// GetLongPathName preserves junction spellings (canonicalize would redirect
// them). Resolve only the existing prefix so offline/new children stay valid.
fn configured_path(path: &Path) -> Cow<'_, Path> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use windows_sys::Win32::Storage::FileSystem::GetLongPathNameW;
    if path.as_os_str().encode_wide().any(|unit| unit == b'~' as u16) {
        for ancestor in path.ancestors() {
            let input: Vec<_> = ancestor.as_os_str().encode_wide().chain(Some(0)).collect();
            let length = unsafe { GetLongPathNameW(input.as_ptr(), std::ptr::null_mut(), 0) };
            if length == 0 { continue; }
            let mut output = vec![0; length as usize];
            let written = unsafe { GetLongPathNameW(input.as_ptr(), output.as_mut_ptr(), length) };
            if written == 0 || written >= length { continue; }
            output.truncate(written as usize);
            let resolved = PathBuf::from(std::ffi::OsString::from_wide(&output));
            if let Ok(suffix) = path.strip_prefix(ancestor) {
                return Cow::Owned(if suffix.as_os_str().is_empty() { resolved } else { resolved.join(suffix) });
            }
        }
    }
    Cow::Borrowed(path)
}

fn root_key(path: &Path) -> String {
    let mut id = key(path);
    id.truncate(id.trim_end_matches('\\').len());
    id
}

fn resolve_output(root: &Path, value: &str) -> io::Result<PathBuf> {
    // Resolve the current-user home prefix before making a relative output
    // path absolute against its Watch input root.
    if value == "~" || value.starts_with("~/") || value.starts_with("~\\") {
        let home = std::env::var_os("USERPROFILE").or_else(|| {
            let path = std::env::var_os("HOMEPATH")?;
            let mut home = std::env::var_os("HOMEDRIVE").unwrap_or_default();
            home.push(path);
            Some(home)
        });
        if let Some(home) = home {
            let path = PathBuf::from(home).join(value[1..].trim_start_matches(['/', '\\']));
            return cli::resolve(root, &path.to_string_lossy()).map(|path| configured_path(&path).into_owned());
        }
    }
    cli::resolve(root, value).map(|path| configured_path(&path).into_owned())
}

fn roots_path(cwd: &Path) -> io::Result<PathBuf> {
    Ok(resources::writable_data_dir(cwd)?.join(ROOTS_FILE))
}

pub(super) fn diagnostic_roots(cwd: &Path) -> io::Result<Vec<PathBuf>> {
    read_roots(&roots_path(cwd)?).map(|roots| roots.into_iter().map(|root| root.path).collect())
}

fn configuration_changes(
    files: &HashMap<String, (bool, bool)>,
    changes: Option<&[DirectoryChange]>,
) -> (bool, bool) {
    let Some(changes) = changes else {
        // Overflow/invalidated subscriptions cannot identify a single source.
        return (true, files.values().any(|(_, passwords)| *passwords));
    };
    changes.iter().filter_map(|change| files.get(&crate::path_keys::case_key(&change.name)))
        .fold((false, false), |(reload, passwords), (config, password)|
            (reload || *config, passwords || *password))
}

fn read_roots(path: &Path) -> io::Result<Vec<Root>> {
    let mut roots = read_root_records_or_empty(path)?;
    roots.retain(|root| root.enabled);
    Ok(roots)
}

fn read_root_records_or_empty(path: &Path) -> io::Result<Vec<Root>> {
    match read_root_records(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        result => result,
    }
}

fn read_root_records(path: &Path) -> io::Result<Vec<Root>> {
    let text = fs::read_to_string(path)?;
    let mut roots: Vec<Root> = Vec::new();
    let mut positions = HashMap::new();
    let cwd = std::env::current_dir()?;
    for (index, line) in text.trim_start_matches('\u{feff}').lines().flat_map(|line| line.split('\r')).enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split('|').map(str::trim);
        let input = fields.next().unwrap();
        if input.is_empty() {
            continue;
        }
        let input = configured_path(&cli::resolve(&cwd, input)?).into_owned();
        let output = fields
            .next()
            .filter(|output| !output.is_empty())
            .map(|output| resolve_output(&input, output))
            .transpose()?;
        let mut boolean = |field: &str| match fields.next().unwrap_or("").to_ascii_lowercase().as_str() {
            "" | "false" => Ok(false),
            "true" => Ok(true),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}:{}: {field} must be true or false", path.display(), index + 1),
            )),
        };
        let deep = boolean("deep_detect")?;
        let scanned = boolean("initial_scanned")?;
        let recursive = boolean("recursive")?;
        let enabled = fields.next().and_then(|s| s.to_ascii_lowercase().parse::<bool>().ok());
        if enabled.is_none() || fields.next().is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{}:{}: expected input | output | deep_detect | initial_scanned | recursive | enabled",
                    path.display(),
                    index + 1
                ),
            ));
        }
        let id = root_key(&input);
        let mut root = Root {
            enabled: enabled.unwrap(),
            path: input,
            output,
            recursive,
            deep,
            scanned,
        };
        if let Some(position) = positions.get(&id).copied() {
            let old: &mut Root = &mut roots[position];
            root.path = old.path.clone();
            *old = root;
        } else {
            positions.insert(id, roots.len());
            roots.push(root);
        }
    }
    Ok(roots)
}

fn write_roots(path: &Path, roots: &[Root]) -> io::Result<()> {
    use std::fmt::Write;
    let mut text = String::new();
    if let Ok(previous) = fs::read_to_string(path) {
        for comment in previous.trim_start_matches('\u{feff}')
            .split(['\r', '\n'])
            .filter(|line| line.trim_start().starts_with('#'))
        {
            writeln!(text, "{comment}").unwrap();
        }
    }
    if !text.is_empty() && !roots.is_empty() {
        text.push('\n');
    }
    for root in roots {
        let output = root
            .output
            .as_ref()
            .map(|path| path.to_string_lossy())
            .unwrap_or_default();
        writeln!(
            text,
            "{} | {} | {} | {} | {} | {}",
            root.path.display(),
            output,
            root.deep,
            root.scanned,
            root.recursive,
            root.enabled
        )
        .unwrap();
    }
    fs::create_dir_all(path.parent().unwrap())?;
    let suffix = windows::random_bytes::<8>()?;
    let temp = path.with_extension(format!("txt.{:016x}.tmp", u64::from_ne_bytes(suffix)));
    let result = (|| {
        use std::io::Write as _;
        let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&temp)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        crate::io::atomic_file::replace(&temp, path)?;
        crate::io::atomic_file::sync_parent(path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}

fn state_dir(cwd: &Path) -> io::Result<PathBuf> {
    Ok(resources::writable_data_dir(cwd)?.join(WATCH_METADATA))
}

// Presence is the saved pause, including when there is no daemon. Never
// replay tasks or start a scheduler to answer a status request.
fn saved_enabled(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => Ok(false),
        Ok(_) => Err(io::Error::new(io::ErrorKind::InvalidData, "invalid Watch pause marker")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(error),
    }
}

fn nearest_directory(path: &Path) -> Option<&Path> {
    // A missing child inherits its parent's volume. Never cross an inaccessible
    // path or a dangling junction to classify it using the host filesystem.
    for ancestor in path.ancestors() {
        match fs::symlink_metadata(ancestor) {
            Ok(meta) if meta.is_symlink() => return ancestor.is_dir().then_some(ancestor),
            Ok(meta) => return meta.is_dir().then_some(ancestor),
            Err(error) if missing_path(&error) => continue,
            Err(_) => return None,
        }
    }
    None
}

fn remove_unsupported_roots(
    path: &Path,
    entries: &mut Vec<Root>,
    mounts: &mut HashMap<PathBuf, io::Result<filesystem::WatchMount>>,
) -> io::Result<Vec<(PathBuf, String)>> {
    let mut rejected = Vec::new();
    entries.retain(|entry| {
        if !entry.enabled { return true; }
        for (target, directory) in entry.directories() {
            let mount = mounts.entry(directory.to_owned())
                .or_insert_with(|| filesystem::WatchMount::query(directory));
            if let Ok(filesystem::WatchMount::Unsupported(name)) = mount {
                let description = if target == entry.path {
                    format!("{} ({name})", target.display())
                } else {
                    format!("{} → {} ({name})", entry.path.display(), target.display())
                };
                rejected.push((entry.path.clone(), description));
                return false;
            }
        }
        true
    });
    if !rejected.is_empty() {
        write_roots(path, entries)?;
    }
    Ok(rejected)
}

struct BrokerLease;

impl BrokerLease {
    fn acquire() -> io::Result<Arc<Self>> {
        filesystem::watch_broker_acquire()?;
        Ok(Arc::new(Self))
    }
}

impl Drop for BrokerLease {
    fn drop(&mut self) {
        let _ = filesystem::watch_broker_release();
    }
}

// Dropping an unserved command wakes its caller.
struct CommandReply<T>(Option<Arc<Reply<T>>>);

impl<T> CommandReply<T> {
    fn send(mut self, value: io::Result<T>) {
        self.0.take().unwrap().complete(value);
    }
}
impl<T> Drop for CommandReply<T> {
    fn drop(&mut self) {
        if let Some(reply) = self.0.take() {
            reply.complete(Err(io::ErrorKind::Interrupted.into()));
        }
    }
}
fn command_reply<T>() -> (CommandReply<T>, Arc<Reply<T>>) {
    let reply = Arc::new(Reply::default());
    (CommandReply(Some(Arc::clone(&reply))), reply)
}

#[derive(Default)]
struct WatchWaiters {
    next: AtomicU64,
    wakers: Mutex<HashMap<u64, Waker>>,
}

impl WatchWaiters {
    fn register(&self) -> WatchWait<'_> {
        WatchWait { waiters: self, id: self.next.fetch_add(1, Ordering::Relaxed) }
    }

    fn wake_all(&self) {
        let wakers = std::mem::take(&mut *self.wakers.lock().unwrap());
        for wake in wakers.into_values() { wake.wake(); }
    }

    fn remove(&self, id: u64) -> Option<Waker> {
        let mut wakers = self.wakers.lock().unwrap();
        let wake = wakers.remove(&id);
        if wakers.capacity() > 256 { crate::collections::trim_map(&mut wakers); }
        wake
    }
}

struct WatchWait<'a> { waiters: &'a WatchWaiters, id: u64 }
impl WatchWait<'_> {
    fn poll<T>(&self, cx: &std::task::Context<'_>, ready: impl FnOnce() -> Poll<T>) -> Poll<T> {
        let mut wakers = self.waiters.wakers.lock().unwrap();
        let result = ready();
        if result.is_pending() {
            wakers.entry(self.id).and_modify(|wake| wake.clone_from(cx.waker()))
                .or_insert_with(|| cx.waker().clone());
        }
        result
    }
}
impl Drop for WatchWait<'_> {
    fn drop(&mut self) { self.waiters.remove(self.id); }
}

// Publish the result after the scheduler releases its resources. This is
// also the activity boundary, independent of the OS thread's epilogue.
#[derive(Default)]
struct RunCompletion {
    result: OnceLock<Result<(), (io::ErrorKind, String)>>,
    waiters: WatchWaiters,
}
impl RunCompletion {
    async fn wait(&self) -> io::Result<()> {
        let result = |value: &Result<(), (io::ErrorKind, String)>|
            value.clone().map_err(|(kind, text)| io::Error::new(kind, text));
        if let Some(value) = self.result.get() { return result(value); }
        let wait = self.waiters.register();
        poll_fn(|cx| wait.poll(cx, || self.result.get().map_or(Poll::Pending, |v| Poll::Ready(result(v))))).await
    }
}
struct FinishRun(Arc<Hub>);
impl FinishRun {
    fn complete(&self, result: &io::Result<()>) {
        let hub = &self.0;
        {
            let mut signals = hub.signals.lock().unwrap_or_else(|error| error.into_inner());
            hub.stopped.store(true, Ordering::Release);
            let saved = result.as_ref().copied().map_err(|error| (error.kind(), error.to_string()));
            let _ = hub.completion.result.set(saved);
            let pending = std::mem::take(&mut *signals);
            drop(signals);
            for root in pending.roots {
                root.reply.complete(Err(io::ErrorKind::Interrupted.into()));
            }
        }
        hub.completion.waiters.wake_all();
        hub.publish_status();
        if let Some(wake) = &hub.wake_host { wake(); }
    }
}
impl Drop for FinishRun {
    fn drop(&mut self) {
        if self.0.completion.result.get().is_none() {
            self.complete(&Err(io::Error::other("Watch thread failed")));
        }
    }
}

#[derive(Default)]
struct WatchPhase {
    name: &'static str,
    tray_window: Option<usize>,
}

impl WatchPhase {
    fn monitoring(&self) -> bool { self.name == "running" }
}

#[derive(Default)]
struct WatchStatus {
    revision: AtomicU64,
    waiters: WatchWaiters,
    phase: Mutex<WatchPhase>,
    shutdown: AtomicBool,
}
impl WatchStatus {
    fn request_shutdown(&self) {
        if !self.shutdown.swap(true, Ordering::AcqRel) {
            self.notify();
        }
    }

    fn notify(&self) {
        self.revision.fetch_add(1, Ordering::AcqRel);
        self.waiters.wake_all();
    }
}

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub(super) struct WatchActivity {
    pub(super) running: bool,
    enabled: bool,
    pub phase: &'static str,
}

#[derive(Serialize)]
pub(super) struct Status {
    #[serde(flatten)]
    pub activity: WatchActivity,
    generation: u64,
    pending: usize,
    last_error: String,
    state_dir: PathBuf,
}

#[derive(Serialize)]
pub(super) struct Reload {
    pub running: bool,
    pub reloaded: bool,
    generation: u64,
}

#[derive(Serialize)]
pub(super) struct Added {
    pub added: Vec<PathBuf>,
    pub updated: Vec<PathBuf>,
    pub rejected: Vec<PathBuf>,
}

#[derive(Serialize)]
pub(super) struct Removed {
    pub removed: Vec<PathBuf>,
}

#[derive(Serialize)]
pub(super) struct RootChange<T> {
    roots_path: PathBuf,
    #[serde(flatten)]
    pub paths: T,
    apply: Option<Applied>,
}

#[derive(Serialize)]
struct Applied {
    applied: bool,
    generation: u64,
}

pub(super) struct Watch {
    lifecycle: AsyncGate,
    status: Arc<WatchStatus>,
    running: Mutex<Option<Running>>,
    wake_host: Arc<dyn Fn() + Send + Sync>,
    external: Arc<OutputPublications>,
    generation: AtomicU64,
    last_error: Arc<Mutex<Option<String>>>,
}

// Reservations follow writer lifetime, including a Watch stop/start while a
// foreground request is still extracting. The current catalog is replaceable.
#[derive(Default)]
struct OutputPublications {
    current: RwLock<Option<ExternalOutputs>>,
    reservations: active_outputs::OutputReservations,
}

impl OutputPublications {
    fn retire(&self, journal: &Arc<journal::Journal>) {
        let retired = {
            let mut current = self.current.write().unwrap_or_else(|error| error.into_inner());
            if !current.as_ref().is_some_and(|outputs| outputs.journal.as_ptr() == Arc::as_ptr(journal)) {
                return;
            }
            self.reservations.lock().unwrap_or_else(|error| error.into_inner()).roots = Arc::default();
            current.take()
        };
        drop(retired);
    }
}

struct ExternalOutputs {
    journal: Weak<journal::Journal>,
    scopes: Arc<[NativeDiscoveryScope]>,
    catalog: Arc<NativeWatchCatalog>,
    options: NativeDirectoryScanOptions,
    hub: Weak<Hub>,
}

impl ExternalOutputs {
    fn active_journal(&self) -> Option<Arc<journal::Journal>> {
        self.journal.upgrade().filter(|journal| !journal.suspended())
    }
}

impl Watch {
    pub(super) fn new(wake_host: Arc<dyn Fn() + Send + Sync>) -> Self {
        Self {
            lifecycle: AsyncGate::new(),
            status: Arc::default(),
            running: Mutex::default(),
            wake_host,
            external: Arc::default(),
            generation: AtomicU64::new(0),
            last_error: Arc::default(),
        }
    }

    pub(super) fn is_running(&self) -> bool {
        self.running
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(Running::active)
    }

    pub(super) fn status_revision(&self) -> u64 { self.status.revision.load(Ordering::Acquire) }
    pub(super) fn request_shutdown(&self) { self.status.request_shutdown(); }
    pub(super) fn shutdown_requested(&self) -> bool { self.status.shutdown.load(Ordering::Acquire) }
    pub(super) async fn wait_status_change(&self, revision: u64, cancel: &Cancellation) -> io::Result<()> {
        let guard = self.status.waiters.register();
        let status = Arc::downgrade(&self.status);
        let id = guard.id;
        let _subscription = cancel.subscribe(move || {
            if let Some(waker) = status.upgrade().and_then(|status| status.waiters.remove(id)) {
                waker.wake();
            }
        });
        poll_fn(|cx| guard.poll(cx, || {
            // Cancellation removes its waiter under this same lock. It
            // either sees the registration or is visible to this check.
            if let Err(error) = cancel.check_io() { return Poll::Ready(Err(error)); }
            if self.status_revision() != revision { return Poll::Ready(Ok(())); }
            Poll::Pending
        })).await
    }

    pub(super) fn foreground_finished(&self, when_unwatched: impl FnOnce()) {
        let running = self.running.lock().unwrap();
        let external = self.external.current.read().unwrap();
        let delivered = running.as_ref().filter(|run| run.active()).is_some_and(|run| {
            run.hub.update(|signals| signals.foreground_finished = true)
        });
        let defer_priority = delivered && external.as_ref().is_some_and(|external| !external.scopes.is_empty());
        drop(external);
        drop(running);
        if !defer_priority {
            when_unwatched();
        }
    }

    pub(super) fn generation(&self) -> u64 { self.generation.load(Ordering::Acquire) }

    fn snapshot(&self, dir: &Path) -> io::Result<(WatchActivity, u64, usize)> {
        let slot = self.running.lock().unwrap();
        let generation = self.generation.load(Ordering::Relaxed);
        let run = slot.as_ref().filter(|run| run.active());
        let pending = run.map_or(0, |run| run.hub.pending_count.load(Ordering::Relaxed));
        let (phase, enabled) = match run {
            Some(run) => {
                let phase = self.status.phase.lock().unwrap();
                (phase.name, (phase.name != "starting").then(|| run.hub.enabled()))
            }
            None => ("stopped", None),
        };
        drop(slot);
        let enabled = match enabled {
            Some(enabled) => enabled,
            None => saved_enabled(&dir.with_file_name(PAUSED))?,
        };
        Ok((WatchActivity { running: phase != "stopped", enabled, phase }, generation, pending))
    }

    pub(super) fn activity(&self, cwd: &Path) -> io::Result<WatchActivity> {
        Ok(self.snapshot(&state_dir(cwd)?)?.0)
    }

    pub(super) fn status(&self, cwd: &Path) -> io::Result<Status> {
        let state_dir = state_dir(cwd)?;
        let (activity, generation, pending) = self.snapshot(&state_dir)?;
        Ok(Status {
            activity, generation, pending, state_dir,
            last_error: self.last_error.lock().unwrap().clone().unwrap_or_default(),
        })
    }

    pub(super) async fn start_async(&self, cwd: &Path, engine: Arc<Engine>, tray: bool) -> io::Result<(bool, u64)> {
        self.start_with_intent(cwd, engine, tray, false).await
    }

    async fn start_with_intent(&self, cwd: &Path, engine: Arc<Engine>, tray: bool, pause_on_start: bool) -> io::Result<(bool, u64)> {
        let lifecycle = self.lifecycle.lock().await;
        if self.shutdown_requested() { return Err(io::ErrorKind::Interrupted.into()); }
        let previous = {
            let mut slot = self.running.lock().unwrap();
            if slot.as_ref().is_some_and(Running::active) {
                super::diagnostics::event!("watch_start_reused");
                return Ok((false, self.generation.load(Ordering::Relaxed)));
            }
            slot.take()
        };
        if let Some(previous) = previous { let _ = Self::join_run(previous).await; }
        let (running, ready) = self.spawn_run(cwd, engine, tray, pause_on_start).await?;
        let hub = Arc::clone(&running.hub);
        *self.running.lock().unwrap() = Some(running);
        // Readiness may have been published before the run became visible.
        self.status.notify();
        let generation = self.generation.load(Ordering::Relaxed);
        super::diagnostics::event!("watch_starting", tray_enabled: tray);
        // Like main, publish the host-owned service before readiness and allow
        // stop to interrupt startup without cancelling the caller's future.
        drop(lifecycle);
        (self.wake_host)();
        if let Err(error) = ready.wait().await {
            let _lifecycle = self.lifecycle.lock().await;
            let failed = {
                let mut slot = self.running.lock().unwrap();
                if slot.as_ref().is_some_and(|run| Arc::ptr_eq(&run.hub, &hub)) { slot.take() } else { None }
            };
            if let Some(failed) = failed { let _ = Self::join_run(failed).await; }
            return Err(error);
        }
        super::diagnostics::event!("watch_started");
        Ok((true, generation))
    }

    async fn spawn_run(&self, cwd: &Path, engine: Arc<Engine>, tray: bool, pause_on_start: bool) -> io::Result<(Running, Arc<Reply<()>>)> {
        let cancel = Cancellation::new();
        Stage::Work.enter(&cancel).await?;
        let snapshot = config::load_snapshot(cwd)?;
        // main applies the configured QoS before opening/handshaking the
        // shared engine. Worker acknowledgement is an async wait, not a
        // blocking Watch startup stage.
        super::diagnostics::retention(snapshot.config.watch.event_log_retention_days);
        windows::configure_priority_async(&engine, snapshot.config.runtime.process_mode).await;
        engine.worker_ready(&snapshot.config.performance.worker, &cancel).await?;
        let cwd = cwd.to_path_buf();
        let mut hub = Hub::new();
        hub.status = Arc::clone(&self.status);
        hub.wake_host = Some(Arc::clone(&self.wake_host));
        *hub.enabled.get_mut() = !pause_on_start;
        hub.status.phase.lock().unwrap().name = "starting";
        let hub = Arc::new(hub);
        let external = Arc::clone(&self.external);
        let last_error = Arc::clone(&self.last_error);
        let (ready, wait) = command_reply();
        let finished = FinishRun(Arc::clone(&hub));
        Stage::Work.enter(&cancel).await?;
        self.generation.fetch_add(1, Ordering::Relaxed);
        let thread = thread::Builder::new().name("sunpack-watch".into()).spawn(move || {
            let result = match Scheduler::open(cwd, engine, Arc::clone(&finished.0), tray, external, snapshot) {
                Ok(scheduler) => {
                    ready.send(Ok(()));
                    scheduler.run_service(&last_error)
                }
                Err(error) => {
                    ready.send(Err(io::Error::new(error.kind(), error.to_string())));
                    Err(error)
                }
            };
            if let Err(error) = &result {
                *last_error.lock().unwrap() = Some(error.to_string());
                super::diagnostics::event!("watch_failed", error: error.to_string());
            }
            finished.complete(&result);
            result
        })?;
        Ok((Running { hub, thread }, wait))
    }

    async fn join_run(running: Running) -> io::Result<()> {
        let _ = running.hub.completion.wait().await;
        // Completion precedes only thread epilogue. Join/reap is blocking work,
        // never an await on a live scheduler while holding an executor slot.
        if !running.thread.is_finished() {
            Stage::Cleanup.enter(&Cancellation::default()).await?;
        }
        running.thread.join().map_err(|_| io::Error::other("Watch thread failed"))?
    }

    pub(super) async fn stop_async(&self) -> io::Result<()> {
        let lifecycle = self.lifecycle.lock().await;
        let (current, retired) = {
            let mut slot = self.running.lock().unwrap();
            let retired = slot.take_if(|run| !run.active());
            (slot.as_ref().map(|run| Arc::clone(&run.hub)), retired)
        };
        drop(retired);
        let Some(hub) = current else {
            super::diagnostics::event!("watch_stop_ignored");
            return Ok(());
        };
        super::diagnostics::event!("watch_stopping");
        hub.set_phase("stopping");
        hub.stop();
        // Keep the old service published while it drains, as main does.
        // Concurrent start sees that service; concurrent stop joins the same
        // completion rather than serializing a new lifecycle transaction.
        drop(lifecycle);
        let result = hub.completion.wait().await;
        let _lifecycle = self.lifecycle.lock().await;
        let running = {
            let mut slot = self.running.lock().unwrap();
            if slot.as_ref().is_some_and(|run| Arc::ptr_eq(&run.hub, &hub)) { slot.take() } else { None }
        };
        let joined = if let Some(running) = running { Self::join_run(running).await } else { Ok(()) };
        result?;
        joined?;
        super::diagnostics::event!("watch_stopped");
        Ok(())
    }

    pub(super) async fn set_enabled_async(&self, cwd: &Path, engine: Arc<Engine>, enabled: bool) -> io::Result<()> {
        self.start_with_intent(cwd, engine, true, !enabled).await?;
        let hub = self.running.lock().unwrap().as_ref().map(|run| Arc::clone(&run.hub))
            .ok_or_else(|| io::Error::other("Daemon stopped"))?;
        let (reply, wait) = command_reply();
        hub.update(|signals| signals.monitor_commands.push((enabled, Some(reply))));
        wait.wait().await
    }

    pub(super) async fn reload_async(&self) -> Reload {
        let result = self.reload_result().await;
        let running = result.is_some();
        if !running { super::diagnostics::event!("watch_reload_ignored"); }
        let reloaded = result.is_some_and(|result| result.unwrap_or(false));
        Reload { running, reloaded, generation: self.generation.load(Ordering::Relaxed) }
    }

    async fn reload_result(&self) -> Option<io::Result<bool>> {
        let hub = self.running.lock().unwrap().as_ref().filter(|run| run.active()).map(|run| Arc::clone(&run.hub))?;
        let (ready, wait) = command_reply();
        hub.queue_reload(Some(ready));
        Some(wait.wait().await)
    }

    // Final shutdown can run after the control driver has stopped.
    pub(super) fn stop(&self) -> io::Result<()> { block_on(self.stop_async()) }

    pub(super) fn roots(cwd: &Path) -> io::Result<(PathBuf, Vec<PathBuf>)> {
        let path = roots_path(cwd)?;
        let roots = read_roots(&path)?
            .into_iter()
            .map(|root| root.path)
            .collect();
        Ok((path, roots))
    }

    pub(super) async fn add_async(
        &self,
        cwd: &Path,
        paths: &[PathBuf],
        output: Option<&str>,
        deep: bool,
        recursive: bool,
    ) -> io::Result<RootChange<Added>> {
        Stage::Work.enter(&Cancellation::default()).await?;
        let path = roots_path(cwd)?;
        let mut added = Vec::new();
        let mut updated = Vec::new();
        let mut rejected = Vec::new();
        let running = self.is_running();
        {
            let _lock = FileMutex::lock(&path, ROOTS_LOCK)?;
            let mut roots = read_root_records_or_empty(&path)?;
            let mut positions: HashMap<_, _> = roots.iter().enumerate()
                .map(|(index, root)| (root_key(&root.path), index)).collect();
            for root in paths {
                let root = configured_path(root).into_owned();
                let id = root_key(&root);
                if let Some(&index) = positions.get(&id) {
                    let existing = &mut roots[index];
                    let changed = !existing.enabled || (recursive && !existing.recursive) || (deep && !existing.deep);
                    existing.scanned &= !recursive || existing.recursive;
                    existing.enabled = true;
                    existing.recursive |= recursive;
                    existing.deep |= deep;
                    if changed {
                        updated.push(existing.path.clone());
                    }
                    continue;
                }
                positions.insert(id, roots.len());
                roots.push(Root {
                    enabled: true,
                    path: root.clone(),
                    output: output.map(str::trim).filter(|value| !value.is_empty())
                        .map(|value| resolve_output(&root, value)).transpose()?,
                    deep,
                    recursive,
                    scanned: false,
                });
                added.push(root);
            }
            if !added.is_empty() || !updated.is_empty() {
                write_roots(&path, &roots)?;
            }
        }
        let changed = !added.is_empty() || !updated.is_empty();
        let apply = self.root_change_status(running, changed).await?;
        if running && changed {
            Stage::Work.enter(&Cancellation::default()).await?;
            let retained: HashSet<_> = read_roots(&path)?.iter().map(|root| root_key(&root.path)).collect();
            for changes in [&mut added, &mut updated] {
                changes.retain(|root| {
                    let keep = retained.contains(&root_key(&configured_path(root)));
                    if !keep {
                        rejected.push(root.clone());
                    }
                    keep
                });
            }
        }
        let apply = apply.map(|mut change| {
            change.applied &= !added.is_empty() || !updated.is_empty();
            super::diagnostics::event!("watch_roots_added", added: added, updated: updated, applied: change.applied);
            change
        });
        Ok(RootChange { roots_path: path, paths: Added { added, updated, rejected }, apply })
    }

    pub(super) async fn remove_async(&self, cwd: &Path, paths: &[PathBuf]) -> io::Result<RootChange<Removed>> {
        Stage::Work.enter(&Cancellation::default()).await?;
        let path = roots_path(cwd)?;
        let mut removed = Vec::new();
        {
            let _lock = FileMutex::lock(&path, ROOTS_LOCK)?;
            let keys: HashSet<_> = paths.iter().map(|path| root_key(&configured_path(path))).collect();
            let mut roots = read_root_records_or_empty(&path)?;
            roots.retain(|root| {
                if keys.contains(&root_key(&root.path)) {
                    removed.push(root.path.clone());
                    false
                } else {
                    true
                }
            });
            if !removed.is_empty() {
                write_roots(&path, &roots)?;
            }
        }
        let apply = self.root_change_status(self.is_running(), !removed.is_empty()).await?;
        if let Some(change) = &apply {
            super::diagnostics::event!("watch_roots_removed", removed: removed, applied: change.applied);
        }
        Ok(RootChange { roots_path: path, paths: Removed { removed }, apply })
    }

    async fn root_change_status(&self, running: bool, changed: bool) -> io::Result<Option<Applied>> {
        if !running {
            return Ok(None);
        }
        let applied = changed && self.reload_result().await.transpose()?.is_some();
        Ok(Some(Applied { applied, generation: self.generation.load(Ordering::Relaxed) }))
    }

    pub(super) async fn rebuild_log_async(&self, cwd: &Path) -> io::Result<bool> {
        let hub = self
            .running
            .lock()
            .unwrap()
            .as_ref()
            .filter(|run| run.active())
            .map(|run| Arc::clone(&run.hub));
        if let Some(hub) = hub {
            let (send, receive) = command_reply();
            hub.update(|signals| signals.rebuild.push(send));
            return receive.wait().await;
        }
        Stage::Work.enter(&Cancellation::default()).await?;
        let dir = state_dir(cwd)?;
        let snapshot = config::load_snapshot(cwd)?;
        Ok(journal::Journal::open(&dir, snapshot.config.watch.event_log_retention_days)
            .and_then(|state| state.rebuild_log()).unwrap_or(false))
    }

    pub(super) async fn cancel_batch_async(&self, id: &str) -> bool {
        let hub = self
            .running
            .lock()
            .unwrap()
            .as_ref()
            .filter(|run| run.active())
            .map(|run| Arc::clone(&run.hub));
        let Some(hub) = hub else {
            return false;
        };
        let (send, receive) = command_reply();
        hub.update(|signals| signals.cancel.push((id.to_owned(), send)));
        receive.wait().await.unwrap_or(false)
    }
}

impl Watch {
    pub(super) async fn register_external_output(&self, path: &Path, exclusive: bool) -> io::Result<()> {
        let reserve = |outputs: &active_outputs::OutputReservations| -> io::Result<()> {
            let creation = crate::scan::scope::OutputRootCreation::create(path, exclusive)
                .map_err(crate::pipeline::OutputCreateError::wrap)?;
            let paths = crate::path_keys::output_path_aliases(path)?;
            active_outputs::register(outputs, &paths, &[], Registration::Create);
            creation.commit();
            Ok(())
        };
        loop {
            let journal = {
                // Prevent a Watch attachment between creation and registration.
                // Independent foreground writers can create their directories concurrently.
                let external = self.external.current.read().unwrap();
                let Some(journal) = external.as_ref().and_then(ExternalOutputs::active_journal) else {
                    return reserve(&self.external.reservations);
                };
                journal
            };
            // With an active Watch, mkdir and reservation share the observer publication gate.
            let mut created = false;
            journal.publish_output(Stage::Work, || journal.commit(true, |state| {
                reserve(&state.outputs)?;
                created = true;
                Ok(crate::watch_store::NativeWatchOperations::empty())
            })).await?;
            if created { return Ok(()); }
            // Root removal suspended this journal before the callback.
            // Re-read the publication target without creating twice.
        }
    }

    pub(super) fn finish_external_outputs(&self, keys: Vec<Arc<str>>) -> io::Result<()> {
        if keys.is_empty() { return Ok(()); }
        // Keep the catalog attached until its inventory replaces the
        // reservations. Other lookups can still reach the journal.
        let external = self.external.current.read().unwrap();
        if let Some(external) = external.as_ref() {
            let published = external.catalog.publish_outputs(keys, external.scopes.iter(), &external.options, OutputOrigin::Foreground)?;
            if let Some(hub) = external.hub.upgrade().filter(|_| !published.is_empty()) {
                hub.update(|signals| signals.published_outputs.extend(published));
            }
        } else {
            active_outputs::release_unobserved(&self.external.reservations, &keys);
        }
        Ok(())
    }

    pub(super) async fn prepare_external_flatten(&self, layout: Flatten<'_>) -> io::Result<()> {
        let plan = FlattenPlan::new(layout)?;
        let journal;
        let confirmation = {
            // Freeze the attached scopes and aliases through registration.
            // Independent foreground outputs can publish under the same view.
            let external = self.external.current.read().unwrap();
            let Some(active) = external.as_ref()
                .filter(|outputs| plan.intersects(&outputs.scopes, &self.external.reservations))
                .and_then(ExternalOutputs::active_journal) else {
                    // Reservations survive attachment of a new Watch while the rename runs.
                    plan.reserve(&self.external.reservations, &[]);
                    return Ok(());
                };
            journal = active;
            journal.publish_output(Stage::Commit, || plan.prepare(&journal, "", None, None))
        };
        confirmation.await
    }

    pub(super) async fn finish_external_flatten(&self, output: &Path) -> io::Result<()> {
        let journal = self.external.current.read().unwrap().as_ref().and_then(|external| external.journal.upgrade());
        if let Some(journal) = journal {
            journal.publish_output(Stage::Work, || finish_flatten(&journal, &output.to_string_lossy())).await?;
        }
        Ok(())
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn validate_outputs(roots: &[Root]) -> io::Result<()> {
    let outputs: Vec<_> = roots.iter().filter(|root| root.enabled).filter_map(|root| {
        let output = root.output.as_deref()?;
        Some((root_key(output), &root.path, output))
    }).collect();
    let positions: HashMap<_, _> = outputs.iter().map(|(id, root, output)| (id.as_str(), (root, output))).collect();
    for (id, root, output) in &outputs {
        if let Some((parent, parent_output)) = crate::path_keys::path_ancestors(id).skip(1)
            .find_map(|ancestor| positions.get(ancestor))
        {
            return Err(io::Error::other(format!(
                "watch output roots must not contain one another: {} -> {}; {} -> {}",
                parent.display(), parent_output.display(), root.display(), output.display(),
            )));
        }
    }
    Ok(())
}

struct Running {
    hub: Arc<Hub>,
    thread: JoinHandle<io::Result<()>>,
}

impl Running {
    fn active(&self) -> bool { self.hub.completion.result.get().is_none() }
}

// Keep the native volume facts until roots can be selected without filesystem IO.
// Both directions require rearm/checkpoint; only arrival requests directory work.
#[derive(Default)]
struct VolumeChanges {
    affected: u32,
    arrivals: u32,
    initial: bool,
}

impl VolumeChanges {
    fn add(&mut self, mask: u32, arrived: bool) {
        if mask == 0 { self.initial = true; }
        else {
            self.affected |= mask;
            if arrived { self.arrivals |= mask; }
        }
    }
    fn is_empty(&self) -> bool { self.affected == 0 && !self.initial }
    fn disk(path: &Path) -> u32 {
        match path.components().next() {
            Some(std::path::Component::Prefix(prefix)) => match prefix.kind() {
                std::path::Prefix::Disk(letter) | std::path::Prefix::VerbatimDisk(letter)
                    if letter.is_ascii_alphabetic() => 1 << (letter.to_ascii_uppercase() - b'A'),
                _ => 0,
            },
            _ => 0,
        }
    }
    fn affects(&self, root: &Path, observed: bool) -> bool {
        self.affected & Self::disk(root) != 0 || (self.initial && !observed)
    }
    fn arrives(&self, root: &Path, observed: bool) -> bool {
        self.arrivals & Self::disk(root) != 0 || (self.initial && !observed)
    }
}

// Only ordinary native notifications carry provenance. Recovery/checkpoint
// observations must not inherit an unrelated event from an earlier burst.
#[derive(Debug, PartialEq, Eq)]
enum CandidateEvent {
    Created,
    Removed,
    Modified,
    Moved(PathBuf),
    Business(&'static str),
}

impl CandidateEvent {
    fn native(action: u32, path: &Path, rename_source: &mut Option<PathBuf>) -> Option<Self> {
        match action {
            1 => Some(Self::Created),
            2 => Some(Self::Removed),
            3 => Some(Self::Modified),
            4 => { *rename_source = Some(path.to_owned()); None }
            5 => rename_source.take().map(Self::Moved),
            _ => None,
        }
    }

    fn kind(&self) -> &'static str {
        match self { Self::Created => "created", Self::Removed => "removed", Self::Modified => "modified", Self::Moved(_) => "moved", Self::Business(kind) => kind }
    }

    fn source(&self) -> std::borrow::Cow<'_, str> {
        match self { Self::Moved(path) => path.to_string_lossy(), _ => "".into() }
    }
}

#[derive(Default)]
struct Signals {
    changes: RootChanges,
    reload: bool,
    reload_waiters: Vec<CommandReply<bool>>,
    monitor_commands: Vec<(bool, Option<CommandReply<()>>)>,
    password_changed: bool,
    foreground_finished: bool,
    published_outputs: Vec<(String, HashSet<Arc<str>>)>,
    maintenance: bool,
    volumes: VolumeChanges,
    rebuild: Vec<CommandReply<bool>>,
    cancel: Vec<(String, CommandReply<bool>)>,
    roots: Vec<RootCompleted>,
    completed: Vec<Arc<str>>,
    dedup_completed: Option<(u64, io::Result<()>)>,
    dedup_rebuild: bool,
    claimed: HashSet<String>,
}

type PathChanges = HashMap<PathBuf, PathChange>;
type ChangedRoots = HashMap<String, PathChanges>;

#[derive(Default)]
struct RootChanges {
    changed_roots: ChangedRoots,
    topology_roots: HashSet<String>,
}

type CapturedPath = (quiet::Activity, quiet::Observation);

#[derive(Default, PartialEq, Eq)]
enum PathState {
    #[default]
    Named,
    ModifiedOnly,
    Dependency,
    Departed,
}

#[derive(Default)]
struct PathChange {
    state: PathState,
    event: Option<CandidateEvent>,
    observation: Option<Box<CapturedPath>>,
}

impl PathChange {
    fn insert(self, changes: &mut PathChanges, path: PathBuf) {
        use std::collections::hash_map::Entry;
        let current = match changes.entry(path) {
            Entry::Vacant(entry) => { entry.insert(self); return; }
            Entry::Occupied(entry) => entry.into_mut(),
        };
        if self.state != PathState::ModifiedOnly { current.state = self.state; }
        // A removal survives a coalesced add, even if the same file object
        // is already back by the time the scheduler reads the directory.
        if current.event.is_none() || matches!(self.event, Some(CandidateEvent::Removed))
            || matches!(current.event, Some(CandidateEvent::Modified)) && matches!(self.event, Some(CandidateEvent::Moved(_))) {
            current.event = self.event;
        }
        // A later notification invalidates the earlier snapshot even when
        // its probe returned no file.
        current.observation = self.observation;
    }
}

impl RootChanges {
    fn root_changed(&mut self, id: &str, paths: impl Into<PathChanges>) {
        // An ordinary source can also be another root's generated dependency.
        // Transfer the observer's whole table on the first wake, keeping each
        // root's captures and event provenance independent.
        let paths = paths.into();
        if let Some(changed) = self.changed_roots.get_mut(id) {
            for (path, change) in paths { change.insert(changed, path); }
        } else {
            self.changed_roots.insert(id.to_owned(), paths);
        }
    }

    fn topology_changed(&mut self, id: String) {
        self.topology_roots.insert(id.clone());
        self.changed_roots.entry(id).or_default();
    }
    fn needs_checkpoint(&mut self, is_known_file: impl Fn(&str, &Path) -> bool) -> bool {
        let mut checkpoint = !self.topology_roots.is_empty();
        // Directory modified is not an arrival. Its USN progress is merged
        // by idle maintenance, not a named subtree scan.
        for (root, paths) in &mut self.changed_roots {
            paths.retain(|path, change| {
                if change.observation.is_some() { return true; }
                let modified = change.state == PathState::ModifiedOnly;
                match fs::metadata(path) {
                    Ok(metadata) if metadata.is_dir() && modified => return false,
                    Ok(metadata) if metadata.is_file() => {}
                    Err(error) if missing_path(&error) && is_known_file(root, path) => {
                        change.state = PathState::Departed;
                    }
                    _ if modified => {}
                    _ => checkpoint = true,
                }
                true
            });
        }
        checkpoint
    }

}

pub(super) struct Hub {
    enabled: AtomicBool,
    status: Arc<WatchStatus>,
    wake_host: Option<Arc<dyn Fn() + Send + Sync>>,
    stopped: AtomicBool,
    signals: Mutex<Signals>,
    wake: std::sync::Condvar,
    claims: Mutex<SourceClaims>,
    completed_families: CompletedFamilies,
    activities: Arc<quiet::Activities>,
    pending_count: AtomicUsize,
    completion: RunCompletion,
}

type SourceGenerations = HashMap<String, PhysicalFileGeneration>;
// Map the old key to the destination key and its physical observation.
type SourceMoves = HashMap<String, (String, WatchCandidateRow)>;

// One record per live multipart source. All member paths point to this same
// immutable record. A removal unlinks it from every member before rediscovery.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, serde::Serialize, Deserialize)]
struct CompletedMember {
    path: Arc<str>,
    object: ObjectId,
    size: u64,
    change_time: i64,
    // Bytes excluded from the physical end of a continuation.
    trim: u64,
}

impl CompletedMember {
    fn matches(&self, current: &PhysicalFileGeneration) -> bool {
        current.len == self.size && current.object_id() == self.object
    }

    fn same_version(&self, current: &PhysicalFileGeneration) -> bool {
        self.change_time == current.change_time && self.matches(current)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, serde::Serialize, Deserialize)]
pub(crate) struct CompletedFamily {
    deep: bool,
    layout: u128,
    members: Box<[CompletedMember]>,
    heads: Box<[CompletedHead]>,
}

impl CompletedFamily {
    fn matches(&self, sources: &SourceGenerations) -> bool {
        self.members.iter().all(|member| sources.get(member.path.as_ref()).is_some_and(|g| member.matches(g)))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, serde::Serialize, Deserialize)]
enum CompletedEntry {
    View(usize),
    Volumes(Box<[usize]>),
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, serde::Serialize, Deserialize)]
struct CompletedHead {
    entry: CompletedEntry,
    format: String,
    start: u64,
    end: Option<u64>,
    // Only plain, whole-file volume selections are retained across runs.
    #[serde(skip)]
    view: Option<crate::io::archive_state::ViewReport>,
    directory: Option<Arc<str>>,
}

impl CompletedHead {
    fn index(&self) -> usize {
        match &self.entry {
            CompletedEntry::Volumes(disks) => disks[0],
            CompletedEntry::View(index) => *index,
        }
    }

    fn covers(&self, members: &[CompletedMember], path: &str, archive: &ArchiveResult) -> bool {
        let CompletedEntry::View(index) = self.entry else { return archive.scan_layout.is_none(); };
        let plain = crate::pipeline::ScanLayout::default();
        let layout = archive.scan_layout.as_deref().unwrap_or(&plain);
        members[index].path.as_ref() == path && self.format == archive.format && self.start == archive.offset
            && self.view == layout.head_view
            && self.end == archive.end_offset.filter(|_| layout.distinguish_end)
            && layout.zip_directory_id.as_ref().is_none_or(|id| self.directory.as_ref() == Some(id))
    }
}

type CompletedIndex = crate::watch_store::MemberIndex<Arc<CompletedFamily>>;

#[derive(Default)]
struct CompletedFamilies(Mutex<CompletedIndex>);

impl CompletedFamilies {
    fn insert(index: &mut CompletedIndex, family: &Arc<CompletedFamily>) {
        for member in &family.members { index.insert(Arc::clone(&member.path), family); }
    }

    fn take(index: &mut CompletedIndex, id: &str, recursive: bool) -> Vec<Arc<CompletedFamily>> {
        let families = index.affected(id, recursive);
        for family in &families {
            for member in &family.members { index.remove(&member.path, family); }
        }
        families
    }

    fn invalidate(&self, id: &str, recursive: bool) -> HashSet<Arc<str>> {
        let removed = Self::take(&mut self.0.lock().unwrap(), id, recursive);
        let mut retry = HashSet::new();
        for family in removed {
            for head in &family.heads {
                let path = &family.members[head.index()].path;
                if path.as_ref() != id && !(recursive && is_path_under(path, id)) {
                    retry.insert(Arc::clone(path));
                }
            }
        }
        retry
    }

    fn rename(&self, moves: &SourceMoves) {
        let mut index = self.0.lock().unwrap();
        if index.is_empty() { return; }
        // Unlink every old name first. A swap must not move a family twice,
        // and renaming many disks in one family only needs one reindex.
        let mut affected = Vec::new();
        for old in moves.keys() { affected.extend(Self::take(&mut index, old, false)); }
        for mut family in affected {
            for member in &mut Arc::make_mut(&mut family).members {
                if let Some((new, _)) = moves.get(member.path.as_ref()) {
                    member.path = Arc::from(new.as_str());
                }
            }
            Self::insert(&mut index, &family);
        }
    }

    fn remember(&self, sources: SourceGenerations, deep: bool, layout: u128, archives: &[ArchiveResult],
        selected: Option<&crate::io::archive_state::ArchiveInput>) {
        if sources.is_empty() { return; }
        let mut members: Box<[_]> = sources.into_iter().map(|(path, generation)| CompletedMember {
            path: Arc::from(path), object: generation.object_id(), size: generation.len,
            change_time: generation.change_time, trim: 0,
        }).collect();
        members.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        let index = |path: &Path| {
            let path = key(path);
            members.binary_search_by(|member| member.path.as_ref().cmp(&path)).ok()
        };
        let heads: Box<[_]> = archives.iter().filter_map(|archive| {
            let layout = archive.scan_layout.as_deref();
            let entry = if layout.is_some() {
                CompletedEntry::View(index(&archive.path)?)
            } else {
                let disks = archive.source_paths.iter().map(|path| index(path)).collect::<Option<Box<[_]>>>()?;
                if disks.len() != members.len() || disks.first().copied()? != index(&archive.path)? { return None; }
                CompletedEntry::Volumes(disks)
            };
            Some(CompletedHead {
                entry, format: archive.format.clone(), start: archive.offset,
                end: archive.end_offset.filter(|_| layout.is_none_or(|layout| layout.distinguish_end)),
                view: layout.and_then(|layout| layout.head_view),
                directory: layout.and_then(|layout| layout.zip_directory_id.clone()),
            })
        }).collect();
        if let (Some(input), [CompletedHead { entry: CompletedEntry::Volumes(disks), .. }]) = (selected, &*heads) {
            // The receipt owns the selected order. Keep only the suffix length
            // excluded from each continuation, never the plan or its read views.
            if input.parts.len() != disks.len() { return; }
            for (&disk, extent) in disks.iter().zip(input.physical_extents()).skip(1) {
                if extent.start != 0 || extent.view.is_some() { return; }
                let member = &mut members[disk];
                let Some(trim) = member.size.checked_sub(extent.end.unwrap_or(member.size)) else { return; };
                member.trim = trim;
            }
        }
        let family = Arc::new(CompletedFamily { deep, layout, members, heads });
        Self::insert(&mut self.0.lock().unwrap(), &family);
    }

    fn contains(&self, generations: &SourceGenerations, deep: bool, layout: u128) -> bool {
        let Some(path) = generations.keys().next() else { return false; };
        self.0.lock().unwrap().owners(path).any(|family| family.deep == deep && family.layout == layout
            && family.members.len() == generations.len() && family.matches(generations))
    }

    fn candidates(&self, physical: &str, deep: bool) -> Vec<Arc<CompletedFamily>> {
        self.0.lock().unwrap().owners(physical).filter(|family| family.deep == deep).cloned().collect()
    }

    fn live(&self, family: &Arc<CompletedFamily>) -> bool {
        self.0.lock().unwrap().owners(&family.members[0].path).any(|current| Arc::ptr_eq(current, family))
    }

    // A later lease for a competing head can supersede the claim observation.
    // Match the physical version actually delivered by the winning head.
    fn delivered(&self, path: &str, head: &str, current: &PhysicalFileGeneration) -> bool {
        self.0.lock().unwrap().owners(path).any(|family| {
            let [winner] = &*family.heads else { return false; };
            if family.members[winner.index()].path.as_ref() != head { return false; }
            // A rename preserves the disk indices but can change the sort order.
            let members = &family.members;
            members.binary_search_by(|m| m.path.as_ref().cmp(path)).ok().map(|i| &members[i])
                .or_else(|| members.iter().find(|m| m.path.as_ref() == path))
                .is_some_and(|m| m.same_version(current))
        })
    }

    fn volume(&self, generations: &SourceGenerations, deep: bool, input: &crate::io::archive_state::ArchiveInput)
        -> Option<()> {
        use crate::io::archive_state::{DomainMembers, VolumeSelection};
        let path = crate::path_keys::path_key(&input.entry_path);
        let positions = std::cell::OnceCell::new();
        let mut domains = DomainMembers::default();
        for family in self.candidates(&path, deep) {
            let [head] = family.heads.as_ref() else { continue; };
            let CompletedEntry::Volumes(disks) = &head.entry else { continue; };
            // Relations identifies the RAR family. The worker reports the
            // concrete handler after decoding the same physical head.
            let same_format = head.format == input.format_hint
                || (input.format_hint == "rar" && matches!(head.format.as_str(), "rar4" | "rar5"));
            if family.members[disks[0]].path.as_ref() != path || !same_format
                || head.directory != input.analysis.zip_directory_id || head.view.is_some()
                || !family.matches(generations) { continue; }
            // Choices can appear or disappear. Compare the selected order
            // in both directions, treating an omitted end as physical EOF.
            let same_range = |index: usize, extent: &crate::io::archive_state::InputExtent, end: Option<u64>| {
                let member = &family.members[disks[index]];
                let expected = if index == 0 { head.end.unwrap_or(member.size) } else { member.size - member.trim };
                extent.view.is_none() && extent.start == 0 && end.unwrap_or(member.size) == expected
            };
            if head.start != 0 { continue; }
            let Some(plan) = input.volume_attempts.as_deref() else {
                if input.parts.len() != disks.len() { continue; }
                let mut member = String::new();
                let same_order = input.parts.iter().enumerate().all(|(i, part)| {
                    crate::path_keys::path_key_into(&part.extent.path, &mut member);
                    family.members[disks[i]].path.as_ref() == member && same_range(i, &part.extent, part.extent.end)
                });
                if same_order && self.live(&family) { return Some(()); }
                continue;
            };
            let positions = positions.get_or_init(|| plan.sources.iter().enumerate()
                .map(|(i, extent)| (key(&extent.path), i)).collect::<HashMap<_, _>>());
            if positions.len() != plan.sources.len() { return None; }
            let Some(sources) = disks.iter().map(|&i| positions.get(family.members[i].path.as_ref()).copied())
                .collect::<Option<Vec<_>>>() else { continue; };
            // Extents are invariant across layouts. Check them once, without
            // materializing names or copying parts for rejected layouts.
            let Ok(end) = plan.selected_head_end(&sources) else { continue; };
            if !sources.iter().enumerate().all(|(i, &source)| {
                let extent = &plan.sources[source];
                same_range(i, extent, if i == 0 { end } else { extent.end })
            }) { continue; }
            let mut selection = VolumeSelection { layout: 0, sources };
            for layout in 0..plan.layouts.len() {
                selection.layout = layout;
                if plan.visit_selection(&selection, &mut domains, |_, _| {}).is_err() { continue; }
                if self.live(&family) {
                    return Some(());
                }
                break;
            }
        }
        None
    }

    fn resolve(&self, entry: &mut crate::watch_store::EntryRecord, deep: bool) -> bool {
        if entry.volume_candidates().is_none() { return false; }
        let head = key(&entry.path);
        let index = self.0.lock().unwrap();
        let mut selections = HashMap::new();
        for family in entry.payload_mut().selections.iter() {
            // Snapshot decoding allocates one copy per blocker. Rebind to
            // the shared index record even when this copy wasn't inserted.
            let Some(first) = family.members.first() else { continue; };
            if let Some(live) = index.owners(&first.path).find(|live| *live == family) {
                selections.insert(Arc::as_ptr(live), Arc::clone(live));
            }
        }
        let narrowed = entry.resolve_volume_candidates(|path| {
            let Some(family) = index.owners(path).find(|family| family.deep == deep
                && matches!(&*family.heads, [other] if matches!(other.entry, CompletedEntry::Volumes(_))
                    && other.start == 0 && other.view.is_none() && family.members[other.index()].path.as_ref() != head))
                else { return false; };
            selections.entry(Arc::as_ptr(family)).or_insert_with(|| Arc::clone(family));
            true
        });
        entry.payload_mut().selections = selections.into_values().collect();
        narrowed
    }

    fn restore(&self, state: &crate::watch_store::NativeWatchState) {
        // While offline there were no invalidation callbacks. Validate each
        // source object and its change time before admitting an old order.
        state.restore_selections(|family| {
            let [head] = &*family.heads else { return false; };
            let CompletedEntry::Volumes(disks) = &head.entry else { return false; };
            if disks.is_empty() || disks.len() != family.members.len() || disks.iter().any(|&i| i >= disks.len()) { return false; }
            for member in &family.members {
                if member.trim > member.size { return false; }
                // A disconnected disk cannot disprove the saved selection.
                let Ok(now) = crate::io::reader::capture_file_generation(Path::new(member.path.as_ref())) else { return true; };
                if !member.same_version(&now) { return false; }
            }
            Self::insert(&mut self.0.lock().unwrap(), family);
            true
        });
    }

    fn covers(&self, path: &Path, deep: bool, failure: Option<&ArchiveResult>) -> bool {
        let physical = key(path);
        let failure_path = failure.map(|archive| {
            if path == archive.path { Cow::Borrowed(physical.as_str()) }
            else { Cow::Owned(key(&archive.path)) }
        });
        for family in self.candidates(&physical, deep) {
            if let Some((archive, path)) = failure.zip(failure_path.as_deref()) {
                let covered = if family.heads.is_empty() { archive.scan_layout.is_none() }
                    else { family.heads.iter().any(|head| head.covers(&family.members, path, archive)) };
                if !covered { continue; }
            }
            if family.members.iter().all(|member| {
                crate::io::reader::capture_file_generation(Path::new(member.path.as_ref()))
                    .is_ok_and(|current| member.matches(&current))
            }) && self.live(&family) { return true; }
        }
        false
    }
}

impl Hub {
    pub(super) fn new() -> Self {
        Self {
            enabled: AtomicBool::new(true),
            wake_host: None,
            status: Arc::default(),
            stopped: AtomicBool::new(false),
            signals: Mutex::default(),
            wake: std::sync::Condvar::new(),
            claims: Mutex::default(),
            completed_families: CompletedFamilies::default(),
            activities: Arc::default(),
            pending_count: AtomicUsize::new(0),
            completion: RunCompletion::default(),
        }
    }

    fn publish_status(&self) { self.status.notify(); }
    fn set_phase(&self, phase: &'static str) {
        {
            let mut current = self.status.phase.lock().unwrap();
            let was_monitoring = current.monitoring();
            current.name = phase;
            if was_monitoring != current.monitoring() {
                if let Some(window) = current.tray_window {
                    super::tray::refresh_icon(window);
                }
            }
        }
        self.publish_status();
    }

    fn persist_enabled(&self, path: &Path, enabled: bool) -> io::Result<()> {
        if enabled {
            fs::remove_file(path)?;
        } else {
            fs::File::create_new(path)?;
        }
        // Once the directory entry changes, the live switch must agree with
        // the next start even if the directory flush reports an error.
        self.enabled.store(enabled, Ordering::Release);
        crate::io::atomic_file::sync_parent(path)
    }

    fn publish_ready(&self) {
        self.set_phase(if self.enabled() { "running" } else { "disabled" });
    }

    pub(super) fn set_tray_window(&self, window: Option<usize>) {
        self.status.phase.lock().unwrap().tray_window = window;
    }

    pub(super) fn monitoring(&self) -> bool { self.status.phase.lock().unwrap().monitoring() }
    pub(super) fn enabled(&self) -> bool { self.enabled.load(Ordering::Acquire) }

    pub(super) fn tray_action(&self, action: super::tray::Action) {
        match action {
            super::tray::Action::Reload => self.queue_reload(None),
            super::tray::Action::Monitor => {
                let enabled = !self.enabled();
                self.update(|signals| signals.monitor_commands.push((enabled, None)));
            }
            super::tray::Action::Stop => {
                self.status.request_shutdown();
                if let Some(wake) = &self.wake_host { wake(); }
            }
        }
    }

    fn stop(&self) {
        {
            let _guard = self.signals.lock().unwrap();
            self.stopped.store(true, Ordering::Release);
        }
        self.wake.notify_one();
    }

    fn clear_completed_families(&self) {
        // A new monitoring scope has its own source inventory.
        let retired = std::mem::take(&mut *self.completed_families.0.lock()
            .unwrap_or_else(|error| error.into_inner()));
        drop(retired);
    }

    fn root_completed(&self, root: RootCompleted) {
        let mut signals = self.signals.lock().unwrap_or_else(|error| error.into_inner());
        if self.completion.result.get().is_some() {
            drop(signals);
            root.reply.complete(Err(io::ErrorKind::Interrupted.into()));
            return;
        }
        signals.roots.push(root);
        drop(signals);
        self.wake.notify_one();
    }

    fn batch_completed(&self, batch: Arc<str>) {
        // Intake is stopped before drain, but in-flight completions still own
        // the wake that lets drain finish without polling or blocking joins.
        let mut signals = self.signals.lock().unwrap_or_else(|error| error.into_inner());
        if self.completion.result.get().is_some() { return; }
        signals.completed.push(batch);
        drop(signals);
        self.wake.notify_one();
    }

    fn wait_drain(&self) -> Signals {
        let guard = self.signals.lock().unwrap();
        let mut guard = self.wake.wait_while(guard, |signals| {
            signals.completed.is_empty()
                && signals.roots.is_empty()
                && signals.cancel.is_empty()
        }).unwrap();
        // Policy reload drains the old generation without consuming its next
        // configuration and root notifications.
        Signals {
            roots: std::mem::take(&mut guard.roots),
            completed: std::mem::take(&mut guard.completed),
            cancel: std::mem::take(&mut guard.cancel),
            ..Signals::default()
        }
    }

    fn update(&self, update: impl FnOnce(&mut Signals)) -> bool {
        let mut signals = self.signals.lock().unwrap();
        if self.stopped.load(Ordering::Acquire) {
            return false;
        }
        update(&mut signals);
        drop(signals);
        self.wake.notify_one();
        true
    }

    fn queue_reload(&self, wait: Option<CommandReply<bool>>) {
        self.update(|signals| {
            signals.reload = true;
            signals.reload_waiters.extend(wait);
        });
    }

    fn wait(&self, deadline: Option<Instant>) -> Signals {
        let guard = self.signals.lock().unwrap();
        let unchanged = |value: &mut Signals| {
            !self.stopped.load(Ordering::Acquire)
                && value.changes.changed_roots.is_empty()
                && !value.reload
                && !value.password_changed
                && !value.maintenance
                && !value.foreground_finished
                && value.published_outputs.is_empty()
                && value.volumes.is_empty()
                && value.monitor_commands.is_empty()
                && value.rebuild.is_empty()
                && value.cancel.is_empty()
                && value.claimed.is_empty()
                && value.completed.is_empty()
                && value.dedup_completed.is_none()
                && !value.dedup_rebuild
                && value.roots.is_empty()
        };
        let mut guard = if let Some(deadline) = deadline {
            self.wake
                .wait_timeout_while(
                    guard,
                    deadline.saturating_duration_since(Instant::now()),
                    unchanged,
                )
                .unwrap()
                .0
        } else {
            self.wake.wait_while(guard, unchanged).unwrap()
        };
        std::mem::take(&mut *guard)
    }
}

fn configuration_targets(paths: &[PathBuf], passwords: &Path) -> io::Result<HashMap<PathBuf, HashMap<String, (bool, bool)>>> {
    let mut targets: HashMap<PathBuf, HashMap<String, (bool, bool)>> = HashMap::new();
    for path in paths.iter().map(PathBuf::as_path).filter(|path| *path != passwords).chain([passwords]) {
        let password = path == passwords;
        // Source selection retains the lexical path so replacement or a new
        // higher-priority file can wake the runtime. Watch its resolved name
        // too when a config file points elsewhere, as main does.
        let resolved: Option<PathBuf> = (!password).then(|| fs::canonicalize(path).ok())
            .flatten()
            .map(|path| PathBuf::from(crate::path_keys::normalize_windows_extended_prefix(path.to_string_lossy().into_owned())))
            .filter(|resolved| key(resolved) != key(path));
        for path in std::iter::once(path).chain(resolved.as_deref()) {
            let parent = path.parent().and_then(nearest_directory).ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, format!("No observable configuration directory for {}", path.display()))
            })?;
            let Some(name) = path.strip_prefix(parent).ok().and_then(|path| path.components().next()) else {
                continue;
            };
            let target = targets.entry(parent.to_owned()).or_default().entry(
                crate::path_keys::case_key(&name.as_os_str().to_string_lossy()),
            ).or_default();
            // A missing parent is watched through its nearest ancestor. Its
            // arrival can replace configuration and password sources together.
            target.0 |= !password || parent.join(name.as_os_str()) != path;
            target.1 |= password;
        }
    }
    Ok(targets)
}

pub(super) fn observes_files(paths: &[PathBuf], passwords: &Path, observers: &[ConfigSubscription]) -> bool {
    let Ok(targets) = configuration_targets(paths, passwords) else { return false; };
    targets.len() == observers.len() && observers.iter().all(|subscription| {
        subscription.alive() && targets.get(&subscription.directory.path).is_some_and(|files| {
            subscription.directory.listeners.lock().unwrap().get(&subscription.id)
                .is_some_and(|listener| listener.files == *files)
        })
    })
}

pub(super) fn observe_files(
    paths: &[PathBuf], passwords: &Path,
    notify: impl Fn(bool, bool) + Send + Sync + 'static,
) -> io::Result<Vec<ConfigSubscription>> {
    let targets = configuration_targets(paths, passwords)?;
    let notify = Arc::new(notify);
    targets.into_iter().map(|(dir, files)| {
        let notify = Arc::clone(&notify);
        ConfigSubscription::start(dir, files, notify)
    }).collect()
}

// Configuration readers share native subscriptions by directory. File filters
// remain per reader, so a Watch reload and a CLI cache invalidation use their
// existing notification paths without duplicating threads and handles.
type ConfigNotify = Arc<dyn Fn(bool, bool) + Send + Sync>;
struct ConfigListener {
    files: HashMap<String, (bool, bool)>,
    notify: ConfigNotify,
}
struct ConfigDirectory {
    path: PathBuf,
    observer: FileObserver,
    listeners: Arc<Mutex<HashMap<u64, ConfigListener>>>,
}
static CONFIG_DIRECTORIES: OnceLock<Mutex<HashMap<String, Weak<ConfigDirectory>>>> = OnceLock::new();

pub(super) struct ConfigSubscription {
    directory: Arc<ConfigDirectory>,
    id: u64,
}
impl ConfigSubscription {
    pub(super) fn alive(&self) -> bool { self.directory.observer.alive() }

    fn start(path: PathBuf, files: HashMap<String, (bool, bool)>, notify: ConfigNotify) -> io::Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path_key = key(&path);
        let mut directories = CONFIG_DIRECTORIES.get_or_init(Mutex::default).lock().unwrap();
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let listener = ConfigListener { files, notify };
        let directory = match directories.get(&path_key).and_then(Weak::upgrade)
            .filter(|entry| entry.observer.alive()) {
            Some(directory) => {
                directory.listeners.lock().unwrap().insert(id, listener);
                directory
            }
            None => {
                let listeners = Arc::new(Mutex::new(HashMap::from([(id, listener)])));
                let events = Arc::clone(&listeners);
                let observer = FileObserver::start(&path, false, 0x01 | 0x02 | 0x08 | 0x10, 4096, move |changes| {
                    for listener in events.lock().unwrap().values() {
                        let (config, passwords) = configuration_changes(&listener.files, changes.as_deref());
                        if config || passwords { (listener.notify)(config, passwords); }
                    }
                })?;
                let directory = Arc::new(ConfigDirectory { path, observer, listeners });
                directories.insert(path_key, Arc::downgrade(&directory));
                directory
            }
        };
        Ok(Self { directory, id })
    }
}
impl Drop for ConfigSubscription {
    fn drop(&mut self) {
        let mut listeners = self.directory.listeners.lock().unwrap();
        let retired = listeners.remove(&self.id);
        let last = listeners.is_empty();
        crate::collections::trim_map(&mut listeners);
        drop(listeners);
        drop(retired);
        if !last { return; }

        let key = key(&self.directory.path);
        let mut directories = CONFIG_DIRECTORIES.get().unwrap().lock().unwrap();
        // Another subscription may have reused this observer or replaced it
        // between locks. Check both its current registration and listeners.
        if directories.get(&key).is_some_and(|entry| std::ptr::eq(entry.as_ptr(), Arc::as_ptr(&self.directory)))
            && self.directory.listeners.lock().unwrap().is_empty()
        {
            directories.remove(&key);
            crate::collections::trim_map(&mut directories);
        }
    }
}

struct FileObserver {
    changes: Arc<NativeConfigChanges>,
    stopping: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl FileObserver {
    pub(super) fn alive(&self) -> bool { !self.stopping.load(Ordering::Acquire) }

    fn start(
        path: &Path,
        recursive: bool,
        filter: u32,
        buffer_bytes: usize,
        notify: impl Fn(Option<Vec<DirectoryChange>>) + Send + 'static,
    ) -> io::Result<Self> {
        let changes = Arc::new(NativeConfigChanges::observe(path, recursive, filter, buffer_bytes)?);
        let stopping = Arc::new(AtomicBool::new(false));
        let read = Arc::clone(&changes);
        let stop = Arc::clone(&stopping);
        let thread = thread::Builder::new()
            .name("sunpack-directory-events".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                while !stop.load(Ordering::Acquire) {
                    let result = read.read();
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    match result {
                        Ok(names) => notify(names),
                        Err(_) => {
                            stop.store(true, Ordering::Release);
                            // The subscription owner can survive an observer error.
                            // Retire its native request and buffer before reporting the gap.
                            read.close();
                            notify(None);
                            break;
                        }
                    }
                }
            })?;
        Ok(Self {
            changes,
            stopping,
            thread: Some(thread),
        })
    }
}

impl Drop for FileObserver {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        self.changes.close();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct RootObserver {
    observer: FileObserver,
    identity: ObjectId,
}

impl RootObserver {
    fn matches(&self, path: &Path) -> bool {
        // All three observer maps already selected this normalized path.
        self.observer.alive()
            && output_identity(&path).is_ok_and(|identity| identity == self.identity)
    }

    fn start(
        directory: &Path,
        root: &Root,
        scope: NativeDiscoveryScope,
        passwords: &Path,
        hub: &Arc<Hub>,
        journal: &Arc<journal::Journal>,
        catalog: &Arc<NativeWatchCatalog>, dependency_only: bool,
    ) -> io::Result<Self> {
        let identity = output_identity(&directory)?;
        let id = scope.key().to_owned();
        let watched_dir = directory.to_owned();
        let recursive = root.recursive || dependency_only;
        let password_path = key(passwords);
        let hub = Arc::clone(hub);
        let journal = Arc::clone(journal);
        let catalog = Arc::clone(catalog);
        // Match watchdog's business-root notifications, including ACL and
        // attributes-only changes that can make an unreadable candidate usable.
        // Use watchdog 6.0.0's exact 64,000-byte business-root buffer; small
        // configuration/ancestor subscriptions keep their 4 KiB allocation.
        let observer = FileObserver::start(
            directory, recursive, 0x01 | 0x02 | 0x04 | 0x08 | 0x10 | 0x20 | 0x40 | 0x100, 64_000, move |names| {
            let mut password_changed = false;
            let paths = names.map(|names| {
                let mut changes = PathChanges::new();
                let mut rename_source = None;
                let mut scope_key = String::new();
                for change in names {
                    let path = watched_dir.join(&change.name);
                    let event = CandidateEvent::native(change.action, &path, &mut rename_source);
                    crate::path_keys::path_key_into(&path.to_string_lossy(), &mut scope_key);
                    if scope_key == password_path {
                        password_changed = true;
                        continue;
                    }
                    let ordinary = scope.contains_key(&scope_key);
                    if dependency_only && ordinary { continue; }
                    if !ordinary && !catalog.generated_under_key(&scope, &scope_key)
                        && journal.state().entry_by_key(&scope_key).is_none() { continue; }
                    let state = if !ordinary { PathState::Dependency }
                        else if change.action == 3 { PathState::ModifiedOnly } else { PathState::Named };
                    PathChange { state, event, observation: None }.insert(&mut changes, path);
                }
                if let Some(filter) = journal.owned_event_filter(changes.keys().map(PathBuf::as_path), &watched_dir) {
                    changes.retain(|path, _| !filter.contains(path));
                    crate::collections::trim_map(&mut changes);
                }
                for (path, change) in &mut changes {
                    if change.state == PathState::Dependency { continue; }
                    crate::path_keys::path_key_into(&path.to_string_lossy(), &mut scope_key);
                    if hub.claims.lock().unwrap().contains_key(&scope_key) { continue; }
                    let activity = hub.activities.bind(&scope_key, || catalog.observation_by_key(&scope_key));
                    if let Ok(Some(observation)) = activity.capture(path, &hub.claims) {
                        change.observation = Some(Box::new((activity, observation)));
                    }
                }
                changes
            });
            let root_changed = paths.as_ref().is_none_or(|paths| !paths.is_empty());
            if password_changed || root_changed {
                hub.update(|signals| {
                    signals.password_changed |= password_changed;
                    if !root_changed { return; }
                    if let Some(paths) = paths {
                        signals.changes.root_changed(&id, paths);
                    } else if dependency_only {
                        signals.changes.root_changed(&id, [(watched_dir.clone(), PathChange::default())]);
                    } else {
                        signals.changes.topology_changed(id.clone());
                    }
                });
            }
        })?;
        Ok(Self { observer, identity })
    }
}

// Retirement, scanning and recovery acknowledge separate parts of a durable
// policy change. Publishing roots must not erase obligations on partial failure.
#[derive(Default)]
struct RootPolicyProgress {
    retirement: bool,
    checkpoint: bool,
    recovery: bool,
}

impl RootPolicyProgress {
    fn observe(&mut self, policy_changed: bool, initialize: bool) -> bool {
        self.checkpoint |= policy_changed;
        self.recovery |= policy_changed;
        self.retirement |= policy_changed || initialize;
        self.retirement
    }

    fn checkpoint_finished(&mut self, result: &io::Result<()>) {
        if result.is_ok() { self.checkpoint = false; }
    }
}

// These settings apply to live services without invalidating discovery or retries.
fn scheduler_configuration_changed(previous: &Config, next: &Config) -> bool {
    let mut normalized = next.clone();
    normalized.watch.tray_enabled = previous.watch.tray_enabled;
    normalized.watch.event_log_retention_days = previous.watch.event_log_retention_days;
    normalized.watch.toast_report_retention_days = previous.watch.toast_report_retention_days;
    normalized.runtime.process_mode = previous.runtime.process_mode;
    normalized.extraction.content_requirement = previous.extraction.content_requirement;
    previous != &normalized
}

fn watch_scan_options(config: &Config, has_roots: bool) -> io::Result<Option<NativeDirectoryScanOptions>> {
    if has_roots {
        // Main compiles ordinary rules even when every configured root is deep.
        crate::pipeline::scan_options(config, false).map(Some)
    } else {
        Ok(None)
    }
}

// Parent notifications are shared; root identities are still checked by each
// root observer when the fanout reaches the scheduler.
struct ParentObserver {
    observer: RootObserver,
    members: Arc<Mutex<ParentMembers>>,
}

// Several configured paths can resolve to the same notification target.
type ParentMembers = BTreeSet<(String, String)>;

fn parent_memberships<'a>(roots: impl Iterator<Item = &'a Root>) -> HashMap<String, (PathBuf, ParentMembers)> {
    let mut desired = HashMap::<String, (PathBuf, ParentMembers)>::new();
    for root in roots {
        if let Some(parent) = root.path.parent().and_then(nearest_directory) {
            let directory = std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_owned());
            let event_path = directory.join(root.path.strip_prefix(parent).unwrap_or(&root.path));
            desired.entry(key(&directory)).or_insert_with(|| (directory, BTreeSet::new()))
                .1.insert((key(&event_path), root_key(&root.path)));
        }
    }
    desired
}

fn affected_parent_roots(members: &ParentMembers, changed: Option<&[String]>) -> Vec<String> {
    let Some(changed) = changed else { return members.iter().map(|(_, root)| root.clone()).collect(); };
    let mut affected = HashSet::new();
    for path in changed {
        let exact = members.range((path.clone(), String::new())..)
            .take_while(|(target, _)| target == path);
        // A target below a missing directory is invalidated when that
        // ancestor appears. The range also handles names containing dots.
        let range = crate::path_keys::descendant_key_range(path);
        let descendants = members.range((range.start, String::new())..(range.end, String::new()));
        affected.extend(exact.chain(descendants).map(|(_, root)| root));
    }
    affected.into_iter().cloned().collect()
}

impl ParentObserver {
    fn start(directory: &Path, members: ParentMembers, hub: &Arc<Hub>) -> io::Result<Self> {
        let identity = output_identity(&directory)?;
        let members = Arc::new(Mutex::new(members));
        let watched_members = Arc::clone(&members);
        let watched_dir = directory.to_owned();
        let hub = Arc::clone(hub);
        let observer = FileObserver::start(directory, false, 0x01 | 0x02 | 0x08 | 0x10, 4096, move |names| {
            let changed = names.map(|names| names.into_iter()
                .filter(|change| change.action != 3)
                .map(|change| key(&watched_dir.join(change.name))).collect::<Vec<_>>());
            let affected = affected_parent_roots(&watched_members.lock().unwrap(), changed.as_deref());
            if !affected.is_empty() {
                hub.update(|signals| for root in affected {
                    signals.changes.topology_changed(root);
                });
            }
        })?;
        Ok(Self { observer: RootObserver { observer, identity }, members })
    }
}

// Like main's _pop_ready, bound both the readiness probes in this round and
// the temporary key snapshot. Unselected due entries keep their old deadlines.
type AdmissionDeadlines = BTreeSet<(Instant, Arc<str>)>;

fn due_admissions(
    due: &AdmissionDeadlines,
    now: Instant,
    limit: usize,
    mut eligible: impl FnMut(&str) -> bool,
) -> Vec<(Instant, Arc<str>)> {
    due.iter()
        .take_while(|(deadline, _)| *deadline <= now)
        .filter(|(_, path)| eligible(path))
        .take(limit)
        .cloned()
        .collect()
}

#[derive(Default)]
struct BusyRetry {
    until: Option<Instant>,
    delay_ms: u16,
}

impl BusyRetry {
    fn update(
        &mut self,
        readiness: Readiness,
        cadence: Option<f64>,
        now: impl FnOnce() -> Instant,
    ) {
        if readiness == Readiness::Busy {
            // Start at a longer interval, then grow by the current cadence's
            // base step on each conflict.
            let base_ms = cadence.map_or(45.0, |seconds| (500.0 * seconds).clamp(35.0, 70.0));
            let cap_ms = 150.0 + base_ms;
            let next_ms = if self.delay_ms == 0 {
                base_ms.hypot(cap_ms / 2.0)
            } else {
                f64::from(self.delay_ms) + base_ms
            };
            self.delay_ms = next_ms.min(cap_ms).round() as u16;
            self.until = Some(now() + Duration::from_millis(u64::from(self.delay_ms)));
        } else {
            *self = Self::default();
        }
    }

    fn close_can_accelerate(&self, due: Instant, now: Instant) -> bool {
        // Require a larger saving after a known conflict, when a short
        // close/reopen gap could otherwise cause an extra admission.
        let minimum = if self.until.is_some() { 150 } else { 100 };
        self.deadline(due).saturating_duration_since(now) >= Duration::from_millis(minimum)
    }

    fn deadline(&self, due: Instant) -> Instant {
        self.until.map_or(due, |retry| retry.max(due))
    }
}

struct Pending {
    busy_retry: BusyRetry,
    root: String,
    candidate: WatchCandidateRow,
    quiet: quiet::Activity,
    due: Instant,
    force: bool,
    recovery: Option<Arc<Recovery>>,
}

impl Pending {
    fn deadline(&self) -> (Instant, Arc<str>) { (self.due, self.quiet.key()) }
}

// One bounded history for both admission waits (30s) and observation errors
// (300s), matching main's event/path diagnostic ownership and expiry.
#[derive(Default)]
struct CandidateDiagnostics {
    // Each path links directly to its four possible events. Retirement of one
    // arriving/departing file must not walk every other file's diagnostics.
    paths: HashMap<Arc<str>, [u64; 4]>,
    queues: [BTreeMap<u64, DiagnosticExpiry>; 2],
    sequence: u64,
}

struct DiagnosticExpiry {
    expires: Instant,
    path: Arc<str>,
    event: usize,
}

impl CandidateDiagnostics {
    fn remove_first(paths: &mut HashMap<Arc<str>, [u64; 4]>, queue: &mut BTreeMap<u64, DiagnosticExpiry>) {
        let (_, entry) = queue.pop_first().unwrap();
        let events = paths.get_mut(&entry.path).unwrap();
        events[entry.event] = 0;
        if *events == [0; 4] { paths.remove(&entry.path); }
    }

    fn clear_expired(&mut self, now: Instant) {
        let before = self.len();
        for queue in &mut self.queues {
            while queue.first_key_value().is_some_and(|(_, entry)| entry.expires <= now) {
                Self::remove_first(&mut self.paths, queue);
            }
        }
        if self.len() != before { crate::collections::trim_map(&mut self.paths); }
    }

    fn retire_path(&mut self, path: &str, recursive: bool) {
        let queues = &mut self.queues;
        let mut unlink = |events: [u64; 4]| {
            for (event, sequence) in events.into_iter().enumerate() {
                if sequence != 0 { queues[event / 2].remove(&sequence); }
            }
        };
        if recursive {
            for (_, events) in self.paths.extract_if(|candidate, _| candidate.as_ref() == path || is_path_under(candidate, path)) {
                unlink(events);
            }
        } else if let Some(events) = self.paths.remove(path) {
            unlink(events);
        } else {
            return;
        }
        crate::collections::trim_map(&mut self.paths);
    }

    fn deadline(&self) -> Option<Instant> {
        self.queues.iter().filter_map(|queue| queue.first_key_value().map(|(_, entry)| entry.expires)).min()
    }

    fn len(&self) -> usize { self.queues[0].len() + self.queues[1].len() }

    fn admit(&mut self, now: Instant, id: &str, event: usize) -> bool {
        self.clear_expired(now);
        if self.paths.get(id).is_some_and(|events| events[event] != 0) { return false; }
        if self.len() == 2048 {
            let oldest = self.queues.iter_mut().filter(|queue| !queue.is_empty())
                .min_by_key(|queue| *queue.first_key_value().unwrap().0).unwrap();
            Self::remove_first(&mut self.paths, oldest);
        }
        let id = self.paths.get_key_value(id).map(|(id, _)| Arc::clone(id))
            .unwrap_or_else(|| Arc::from(id));
        // A fixed lifetime per queue keeps creation and expiry in the same order.
        self.sequence += 1;
        self.paths.entry(Arc::clone(&id)).or_default()[event] = self.sequence;
        let seconds = if event < 2 { 30 } else { 300 };
        self.queues[event / 2].insert(self.sequence, DiagnosticExpiry {
            expires: now + std::time::Duration::from_secs(seconds),
            path: id,
            event,
        });
        true
    }

    fn error_type(error: &io::Error) -> &'static str {
        match error.kind() {
            io::ErrorKind::PermissionDenied => "PermissionError",
            io::ErrorKind::NotFound => "FileNotFoundError",
            _ => "OSError",
        }
    }

    fn log_observation(&mut self, journal: &journal::Journal, now: Instant,
        id: &str, path: &str, error: &io::Error, event: Option<&CandidateEvent>) {
        if !self.admit(now, id, 2) { return; }
        journal.log(history!("candidate_ignored", path: path, reason: "observation_error",
            event_type: event.map_or("unknown", CandidateEvent::kind),
            src_path: event.map_or_else(|| "".into(), CandidateEvent::source),
            error: format!("{}: {error}", Self::error_type(error))));
    }

    fn log_unobservable(&mut self, journal: &journal::Journal, now: Instant, id: &str, path: &str) {
        if self.admit(now, id, 3) {
            journal.log(history!("candidate_ignored", path: path,
                reason: "not_a_file_or_unreadable"));
        }
    }

    fn log_wait(&mut self, journal: &journal::Journal, now: Instant, id: &str,
                path: &str, error: Option<&io::Error>) {
        if !self.admit(now, id, usize::from(error.is_some())) { return; }
        match error {
            Some(error) => journal.log(history!("candidate_error", path: path,
                error: error.to_string(), error_type: Self::error_type(error),)),
            None => journal.log(history!("candidate_busy", path: path)),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CandidateAdmission {
    Observe,
    Retry,
    VolumeRetry,
    QueuedRecovery,
    CrashRecovery,
    PasswordRetry,
    // Startup USN recovery and pipeline completion errors may clear an
    // interrupted generation even when the content is unchanged.
    ExplicitRetry,
}

// A physical candidate can be leased by independent requests. The common
// case stores one batch inline and repeated plans of that batch are idempotent.
type SourceClaims = HashMap<String, SmallOrderedSet<Arc<str>>>;

// Park only deadlines, retaining the sealed observations for completion and
// durable recovery. A stale notification after release must not park new work.
fn park_claimed_deadlines(
    pending: &HashMap<String, Pending>,
    due: &mut AdmissionDeadlines,
    claims: &SourceClaims,
    paths: HashSet<String>,
) {
    for path in paths {
        if claims.contains_key(&path) {
            if let Some(pending) = pending.get(&path) {
                due.remove(&pending.deadline());
            }
        }
    }
}

// Claims park admissions. Only a selected volume can settle another file's
// queued observation. Unselected peers resume on the normal claim release.
fn consume_claimed_pending<'a>(
    pending: &mut HashMap<String, Pending>,
    due: &mut AdmissionDeadlines,
    unpublished: &mut HashSet<Arc<str>>,
    paths: impl Iterator<Item = (&'a String, Option<&'a TaskGroup>)>,
    selected_head: impl Fn(&str) -> Option<&'a Path>,
    claimed: &Mutex<ClaimedSources>,
    inputs: &mut HashMap<String, AdmittedInput>,
    families: &CompletedFamilies,
    mut verified: impl FnMut(&str, &WatchCandidateRow),
) {
    if pending.is_empty() { return; }
    for (path, group) in paths {
        let Some(queued) = pending.get_mut(path) else { continue; };
        // A readable download may be leased as a possible disk before it
        // passes its own readiness gate. Failed layouts prove no ownership.
        let selected = if let Some(group) = group {
            if group.multipart && selected_head(path).is_none()
                && !inputs.contains_key(path) && key(&group.path) != *path { continue; }
            None
        } else {
            let Some(head) = selected_head(path) else { continue; };
            Some(key(head))
        };
        // A queued observation can precede the claim or race ahead of it.
        // Shared claims need the winner's version even if the last lease agrees.
        let disputed = {
            let claims = claimed.lock().unwrap();
            if let (Some(head), Some(owners)) = (selected.as_deref(), claims.revised.get(path)) {
                if !owners.contains(head) { continue; }
            }
            claims.candidates.get(path).and_then(Option::as_ref)
                .filter(|before| selected.is_some() || before.baseline != queued.candidate.baseline).cloned()
        };
        if selected.is_some() && disputed.is_none() { continue; }
        if let Some(before) = disputed {
            let since = Some(before.baseline.change_usn);
            let current = if let Some(head) = selected.as_deref() {
                let Ok(Some((current, generation))) = crate::postprocess::watch_candidate_with_generation(
                    Path::new(&before.path), since) else { continue; };
                if !families.delivered(path, head, &generation) { continue; }
                current
            } else {
                let Ok(Some(current)) = watch_candidate_for_path(Path::new(&before.path), since) else { continue; };
                current
            };
            if before.baseline.content_changed(&current) { continue; }
            if queued.recovery.is_none() { verified(path, &current); }
            queued.candidate = before;
        }
        if let Some((id, queued)) = pending.remove_entry(path) {
            due.remove(&queued.deadline());
            unpublished.remove(path.as_str());
            // The original admission wins when the same member was queued
            // again. Keep the live cadence tracker from its latest observation.
            match inputs.entry(id) {
                std::collections::hash_map::Entry::Occupied(mut entry) => entry.get_mut().quiet = queued.quiet,
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(AdmittedInput { candidate: queued.candidate, quiet: queued.quiet });
                }
            }
            if pending.is_empty() { break; }
        }
    }
}

// Keep the durable blocker and a generation already queued for regroup under
// the admitting root, preserving the nested input's original recovery scope.
fn handoff_nested_blocker(
    entry: &mut Arc<crate::watch_store::EntryRecord>,
    root_id: &str,
    root: &Root,
    recovery: Recovery,
    pending: Option<&mut Pending>,
) {
    Arc::make_mut(entry).payload_mut().source_input_root = Some(root.path.as_path().into());
    if let Some(pending) = pending {
        pending.root = root_id.to_owned();
        pending.recovery = Some(Arc::new(recovery));
    }
}

#[derive(Clone, Debug)]
struct Recovery {
    max_depth: Option<usize>,
    scope: NativeDiscoveryScope,
    password_scope: PathBuf,
    parent: Option<continuation::Parent>,
}

impl Recovery {
    fn from_record(scope: &StoredScope, password_scope: &Path) -> Self {
        Self {
            max_depth: scope.extract_depth,
            scope: (&scope.discovery).into(),
            password_scope: password_scope.to_owned(),
            parent: scope.parent.clone(),
        }
    }

    fn record(&self) -> StoredScope {
        StoredScope {
            extract_depth: self.max_depth,
            parent: self.parent.clone(),
            ..scope_record(&self.scope)
        }
    }

    fn start_depth(&self) -> usize { self.parent.as_ref().map_or(1, |parent| parent.depth) }

    fn password_dir<'a>(&'a self, path: &'a Path) -> &'a Path {
        if self.password_scope.as_os_str().is_empty() {
            path.parent().unwrap_or(Path::new(""))
        } else {
            &self.password_scope
        }
    }
}

fn scope_record(scope: &NativeDiscoveryScope) -> StoredScope {
    StoredScope {
        discovery: scope.into(),
        extract_depth: None, parent: None,
    }
}

#[derive(Default)]
struct ClaimedSources {
    layout_checked_at: u64,
    cancelled: bool,
    coalesced: bool,
    deduplicated: HashSet<String>,
    candidates: HashMap<String, Option<WatchCandidateRow>>,
    // Only contested versions need provenance. Equal-length writes can
    // share a ChangeTime, but only heads claiming the latest USN may retire it.
    revised: HashMap<String, SmallOrderedSet<Arc<str>>>,
    // A settled member protects the handoff from concurrent cancellation.
    finished: HashSet<String>,
}

impl ClaimedSources {
    fn capture(&mut self, head: &str, members: &[String], observations: Vec<Option<WatchCandidateRow>>) -> io::Result<Vec<String>> {
        if self.cancelled {
            return Err(crate::io::cancellation::cancelled_io());
        }
        let mut observations = observations.into_iter();
        let owner = std::cell::OnceCell::<Arc<str>>::new();
        let owner = || Arc::clone(owner.get_or_init(|| key(head).into()));
        // Share the normalized keys with ownership, scheduling and notification.
        // Keep the original spelling for physical probes and durable receipts.
        let mut keys = Vec::with_capacity(members.len());
        for member in members {
            let id = key(member);
            // A volume retry acquires a new lease. Only the observation taken
            // on that lease's handle can supersede a previous claim. A missing
            // sample or bookkeeping-only claim must never resample a replacement.
            match observations.next() {
                Some(Some(row)) => {
                    let baseline = row.baseline;
                    if let Some(previous) = self.candidates.insert(id.clone(), Some(row)) {
                        if previous.is_none_or(|old| old.baseline != baseline) {
                            self.revised.insert(id.clone(), SmallOrderedSet::One(owner()));
                        } else if let Some(owners) = self.revised.get_mut(&id) {
                            owners.insert(owner());
                        }
                    }
                }
                Some(None) => { self.candidates.entry(id.clone()).or_insert(None); }
                None => { self.candidates.entry(id.clone()).or_insert_with(||
                    watch_candidate_for_path(Path::new(member), None).ok().flatten()); }
            }
            keys.push(id);
        }
        Ok(keys)
    }
}

// Final request retirement owns every captured physical claim, including
// ambiguous shared aliases intentionally absent from result projection.
fn completion_claims<'a>(
    groups: &'a HashMap<String, Arc<TaskGroup>>,
    final_claims: Option<&'a ClaimedSources>,
) -> impl Iterator<Item = &'a String> {
    groups.keys().chain(final_claims.into_iter()
        .flat_map(|claimed| claimed.candidates.keys()).filter(move |path| !groups.contains_key(*path)))
}

struct AdmittedInput {
    candidate: WatchCandidateRow,
    quiet: quiet::Activity,
}

// Admission fixes the policy for the entire request. Its observer and every
// root completion share that snapshot and the same two ownership tables.
struct WatchBatch {
    id: Arc<str>,
    max_depth: usize,
    deep: bool,
    root: String,
    recovery: Option<Arc<Recovery>>,
    password_scope: PathBuf,
    password_signature: String,
    groups: Mutex<SourceGroups>,
    claimed: Mutex<ClaimedSources>,
    toast: Option<super::toast::Activity>,
}

// A new observation can be superseded by a claim. A request to rediscover
// another archive must survive even when the claimed bytes are current.
#[derive(Default)]
struct DeferredChange {
    removed: bool,
    heads: quiet::RetryHeads,
}

struct Active {
    batch: Arc<WatchBatch>,
    inputs: HashMap<String, AdmittedInput>,
    dirty: HashMap<String, DeferredChange>,
    cancel: Cancellation,
    request: crate::pipeline::RequestHandle<Completed>,
}

struct RootReportCompletion {
    activity: super::toast::Activity,
    id: crate::pipeline::TaskId,
    failed: bool,
}

impl Drop for RootReportCompletion {
    fn drop(&mut self) { self.activity.report_finished(self.id, self.failed); }
}

struct RootCompleted {
    request: u64,
    reply: Arc<Reply<Outcome>>,
    batch: Arc<str>,
    root_key: String,
    groups: HashMap<String, Arc<TaskGroup>>,
    completed: Completed,
}

struct CompletionContext<'a> {
    batch: &'a WatchBatch,
    inputs: HashMap<String, AdmittedInput>,
    dirty: HashMap<String, DeferredChange>,
    // Only this completion's aliases. Other roots can still be processing.
    groups: &'a HashMap<String, Arc<TaskGroup>>,
}

struct Completed {
    cancelled: bool,
    result: io::Result<Outcome>,
    outputs: BTreeMap<String, String>,
}

// Logical tasks own groups; physical members may have several live consumers.
#[derive(Default)]
struct SourceGroups {
    // Original admissions still needed for output ownership or failure reports.
    owners: HashMap<Arc<str>, SourceOwner>,
    planned: HashMap<String, Vec<String>>,
    roots: HashMap<String, Arc<TaskGroup>>,
    members: HashMap<String, usize>,
}

struct SourceOwner {
    path: Box<str>,
    // Keep the aggregate when one of several consumers has already settled.
    shared: bool,
}

impl From<&str> for SourceOwner {
    fn from(path: &str) -> Self {
        Self { path: path.into(), shared: false }
    }
}

impl SourceGroups {
    fn replace_plan(&mut self, root: &str, members: &[String]) {
        if let Some(planned) = self.planned.remove(root) {
            // The common plan -> claim handoff already owns these counts.
            if planned == members { return; }
            for member in planned { self.release_member(&member); }
        }
        for member in members {
            let count = self.members.entry(member.clone()).or_default();
            *count += 1;
            // A retry can add a shared disk that wasn't in the initial plan.
            // Its aggregate outlives the first consumer to release the disk.
            if *count == 2 {
                if let Some(owner) = self.owners.get_mut(member.as_str()) { owner.shared = true; }
            }
        }
    }

    fn plan(&mut self, root: String, members: Vec<String>) {
        self.replace_plan(&root, &members);
        self.planned.insert(root, members);
    }

    fn insert_claim(&mut self, group: Arc<TaskGroup>, keys: &[String]) {
        let root = key(&group.path);
        if let Some(previous) = self.roots.remove(&root) { self.release(&previous); }
        self.replace_plan(&root, keys);
        self.roots.insert(root, group);
    }

    fn can_finish_root(&self, root: &str) -> bool {
        if let Some(owner) = self.owners.get(root) {
            return !owner.shared && self.members.get(root).is_none_or(|&count| count <= 1);
        }
        let Some(group) = self.roots.get(root) else { return false; };
        let mut has_owner = false;
        for member in &group.members {
            let member = key(member);
            if let Some(owner) = self.owners.get(member.as_str()) {
                if owner.shared || self.members.get(&member) != Some(&1) {
                    return false;
                }
                has_owner = true;
            }
        }
        has_owner
    }

    fn into_aliases(self) -> HashMap<String, Arc<TaskGroup>> {
        let mut aliases = self.roots;
        let groups = aliases.values().cloned().collect::<Vec<_>>();
        for group in groups {
            for member in &group.members {
                let id = key(member);
                // A physical alias with multiple consumers has an aggregate
                // result, not an arbitrary head chosen by HashMap iteration.
                if self.members.get(&id) == Some(&1) {
                    aliases.entry(id).or_insert_with(|| Arc::clone(&group));
                }
            }
        }
        aliases
    }

    fn release(&mut self, group: &TaskGroup) {
        for member in &group.members {
            self.release_member(&key(member));
        }
    }

    fn release_member(&mut self, id: &str) {
        if let Some(count) = self.members.get_mut(id) {
            *count -= 1;
            if *count == 0 { self.members.remove(id); }
        }
    }

    fn take(&mut self, root: &str) -> HashMap<String, Arc<TaskGroup>> {
        self.replace_plan(root, &[]);
        let Some(group) = self.roots.remove(root) else { return HashMap::new(); };
        let aliases = group.members.iter().filter_map(|member| {
            let member = key(member);
            self.release_member(&member);
            // A discovered task retains its durable owner even before claim.
            // A tail belongs to this head only after its last consumer settles.
            (member == root || (!self.planned.contains_key(&member) && !self.members.contains_key(&member)))
                .then(|| (member, Arc::clone(&group)))
        }).collect();
        if self.planned.capacity() > 256 { crate::collections::trim_map(&mut self.planned); }
        if self.roots.capacity() > 256 { crate::collections::trim_map(&mut self.roots); }
        if self.members.capacity() > 256 { crate::collections::trim_map(&mut self.members); }
        aliases
    }
}

struct DedupRebuild {
    generation: u64,
    cancel: Cancellation,
    handle: Option<crate::pipeline::scheduling::Join<()>>,
    last_root: Option<String>,
    baseline_paths: Option<Arc<HashSet<Arc<str>>>>,
}
impl Drop for DedupRebuild {
    fn drop(&mut self) {
        self.cancel.cancel();
        // Cancellation interrupts pending IOCP reads and queued stages. Join
        // before releasing/reopening the journal: a cancelled callback must
        // not retain the old service WAL lock across daemon restart.
        if let Some(handle) = self.handle.take() { let _ = handle.join(); }
    }
}

struct Scheduler {
    resuming: bool,
    baseline_roots: HashSet<String>,
    #[cfg(test)]
    admission_checkpoint: Option<Box<dyn FnOnce(&mut Self) -> io::Result<()> + Send>>,
    candidate_diagnostics: CandidateDiagnostics,
    cwd: PathBuf,
    root_file: PathBuf,
    roots: BTreeMap<String, (Root, NativeDiscoveryScope)>,
    root_scope_records: HashMap<String, Arc<StoredScope>>,
    available_roots: HashSet<String>,
    settings: Arc<Config>,
    engine: Arc<Engine>,
    journal: Arc<journal::Journal>,
    catalog: Arc<NativeWatchCatalog>,
    dedup: Arc<Mutex<dedup::Index>>,
    dedup_rebuild: Option<DedupRebuild>,
    recovery_ids: HashMap<String, filesystem::DirectoryRecoveryCache>,
    options: Option<NativeDirectoryScanOptions>,
    deep_options: NativeDirectoryScanOptions,
    passwords: Arc<BuiltinStore>,
    hub: Arc<Hub>,
    root_observers: HashMap<String, RootObserver>,
    root_progress: RootPolicyProgress,
    parent_observers: HashMap<String, ParentObserver>,
    dependency_observers: HashMap<(String, String), RootObserver>,
    config_observers: Vec<ConfigSubscription>,
    pending: HashMap<String, Pending>,
    unpublished: HashSet<Arc<str>>,
    due: AdmissionDeadlines,
    active: HashMap<Arc<str>, Active>,
    active_paths: HashMap<Arc<str>, Arc<str>>,
    tray_enabled: bool,
    tray: Option<super::tray::Tray>,
    monitor: Option<(crate::core::clipboard_monitor::Monitor, bool, usize)>,
    toast: Option<super::toast::Toast>,
    // WAL keys for failed moves only. A joined request and existing cache
    // maintenance each offer a fresh opportunity after readers have retired.
    flatten_retries: HashMap<String, HashSet<String>>,
    cache_deadline: Option<Instant>,
    password_reload: PasswordReload,
    external: Arc<OutputPublications>,
    broker_lease: Option<Arc<BrokerLease>>,
}

#[derive(Default)]
struct PasswordReload {
    due: Option<Instant>,
    startup_pending: bool,
}

impl Drop for Scheduler {
    fn drop(&mut self) {
        // Startup can fail after installing the catalog for foreground work.
        self.external.retire(&self.journal);
        // The service keeps the Hub while waiting for a repair. Only the
        // scheduler that owned this inventory may use its completed families.
        self.hub.clear_completed_families();
    }
}

impl Scheduler {
    fn enabled(&self) -> bool { self.hub.enabled() }

    /// A mode/scope rebuild uses the ordinary executor, not the service thread.
    /// Pending proposals keep collecting USN/quiet evidence until this baseline
    /// has been indexed, and control/configuration commands remain responsive.
    fn rebuild_dedup(
        &mut self, scopes_changed: bool, refresh_journals: bool, live_policy_change: bool,
    ) -> io::Result<()> {
        if self.settings.watch.deduplication == config::WatchDeduplication::None { return Ok(()); }
        if refresh_journals {
            self.engine.run_watch_stage("watch_dedup_journal", || {
                let mut volumes = HashMap::new();
                let stamps = self.roots.values().map(|(_, scope)| {
                    let stamp = filesystem::watch_volume_device(Path::new(&scope.root)).ok().and_then(|volume| {
                        let cursor = volumes.entry(volume.clone()).or_insert_with(|| filesystem::watch_volume_cursor(&volume).ok());
                        cursor.map(|(journal, _)| (volume, journal))
                    }).unwrap_or_default();
                    (scope.key().to_owned(), stamp.0, stamp.1)
                }).collect::<Vec<_>>();
                self.dedup.lock().unwrap().reconcile_journals(&stamps)
            })??;
        }
        let generation = {
            let mut index = self.dedup.lock().unwrap();
            if !scopes_changed && (!index.needs_rebuild()
                || self.dedup_rebuild.as_ref().is_some_and(|job| job.generation == index.generation()))
            {
                return Ok(());
            }
            index.begin_rebuild()?;
            index.generation()
        };
        let baseline_paths = (live_policy_change && self.enabled() && !scopes_changed).then(|| {
            let mut paths = self.catalog.dedup_baseline_paths(self.roots.values().map(|(_, scope)| scope));
            // Do not confer an owner exemption on an admission that was still
            // queued at cutover. Durable recovery keeps its separate ownership.
            for (key, pending) in &self.pending {
                if pending.recovery.is_none() && self.journal.state().entry_by_key(key).is_none() {
                    paths.remove(key.as_str());
                }
            }
            Arc::new(paths)
        });
        self.dedup_rebuild = Some(DedupRebuild {
            generation,
            cancel: Cancellation::new(), handle: None,
            last_root: None,
            baseline_paths,
        });
        self.advance_dedup_rebuild();
        Ok(())
    }

    fn advance_dedup_rebuild(&mut self) {
        let Some(job) = &mut self.dedup_rebuild else { return; };
        job.handle.take();
        // A policy change cancels this job before replacing the root map.
        // Keep only the cursor between requests, even for many nested roots.
        use std::ops::Bound::{Excluded, Unbounded};
        let start = job.last_root.as_deref().map_or(Unbounded, Excluded);
        let Some((id, (root, scope))) = self.roots.range::<str, _>((start, Unbounded)).next() else {
            let generation = job.generation;
            self.dedup_rebuild.take();
            match self.dedup.lock().unwrap().finish_rebuild_if(generation) {
                Ok(true) => self.journal.log(history!("watch_dedup_rebuilt", mode: self.settings.watch.deduplication, scope: self.settings.watch.deduplication_scope, roots: self.roots.len())),
                Ok(false) => (),
                Err(error) => self.journal.log(history!("watch_dedup_rebuild_failed", error: error.to_string())),
            }
            return;
        };
        job.last_root = Some(id.clone());
        let scope = scope.clone();
        let mut request = Request::with_config(
            Arc::from([root.path.clone()]), Mode::Scan, Arc::clone(&self.settings),
            CandidateSet::for_watch(self.passwords.snapshot(), &root.path), job.cancel.clone(),
        );
        request.origin = Origin::Watch;
        request.recursive = root.recursive;
        request.deep = root.deep;
        request.discovery_scope = Some(scope.clone());
        request.watch_catalog = Some(Arc::clone(&self.catalog));
        let index = Arc::clone(&self.dedup);
        let journal = Arc::clone(&self.journal);
        let baseline_paths = job.baseline_paths.clone();
        let generation = job.generation;
        let hub = Arc::clone(&self.hub);
        job.handle = Some(self.engine.submit_discovery(request, move |owner, inputs| {
            let owner = owner.to_string_lossy();
            let in_baseline = |path: &str| baseline_paths.as_ref().is_none_or(|paths| {
                paths.contains(crate::path_keys::path_key(path).as_str())
            });
            if !in_baseline(&owner) || inputs.iter().flat_map(|input| input.physical_paths())
                .any(|path| !scope.contains(path) || !in_baseline(path)) {
                return Ok(());
            }
            let result = dedup::consider(&index, &owner, scope.key(), inputs, generation, true);
            if let Err(error) = result {
                journal.log(history!("watch_dedup_unavailable", path: owner, error: error.to_string()));
            }
            Ok(())
        }, move |result| {
            // Only one root is submitted at a time. Replacing a job joins
            // its callback before the next generation can publish here.
            hub.update(|signals| signals.dedup_completed = Some((generation, result)));
        }));
    }

    fn persist_baseline(journal: &journal::Journal, baseline_roots: &HashSet<String>) -> io::Result<()> {
        journal.commit(true, |state| {
            let mut operations = crate::watch_store::NativeWatchOperations::empty();
            if !baseline_roots.is_empty() {
                operations.set_runtime("watch_baseline".into(), Some(RuntimeRecord::Baseline(Arc::new(baseline_roots.clone()))));
            } else if state.runtime_record("watch_baseline").is_some() {
                operations.set_runtime("watch_baseline".into(), None);
            }
            Ok(operations)
        })?;
        // A deferred stage must reach the same WAL boundary as a direct commit.
        journal.wait_before_mutation()
    }

    fn set_enabled(&mut self, enabled: bool) -> io::Result<()> {
        if self.enabled() == enabled { return Ok(()); }
        self.hub.set_phase(if enabled { "enabling" } else { "disabling" });
        let result = if enabled {
            self.resuming = true;
            self.baseline_roots.extend(self.roots.keys().cloned());
            let result: io::Result<()> = (|| {
                if self.journal.resume()? {
                    self.catalog = Arc::new(NativeWatchCatalog::new(self.journal.state(),
                        Some(state_dir(&self.cwd)?.to_string_lossy().into_owned())));
                }
                self.activate_scan_options()?;
                // Subscribe before taking the baseline boundary. Events beyond
                // that boundary remain queued for ordinary enabled admission.
                self.rearm_root_observers(None)?;
                self.checkpoint(None, false)?;
                self.root_progress.checkpoint = false;
                self.recover_pending(None)?;
                self.password_update(true)?;
                self.retry_missing_volumes(None)?;
                self.root_progress.recovery = false;
                Self::persist_baseline(&self.journal, &self.baseline_roots)?;
                // Publish enabled only after the resume baseline is durable.
                self.hub.persist_enabled(&self.root_file.with_file_name(PAUSED), true)
            })();
            self.resuming = false;
            if result.is_err() && !self.enabled() {
                self.stop_watch_sources();
                self.release_admission();
            }
            result
        } else {
            (|| {
                // Accepted work survives a pause; new arrivals after this
                // explicit command are not turned into recovery intent.
                self.persist_candidates(BTreeMap::new(), true)?;
                self.journal.wait_before_mutation()?;
                let result = self.hub.persist_enabled(&self.root_file.with_file_name(PAUSED), false);
                if !self.enabled() {
                    self.drain_active(&mut Ok(()))?;
                    self.persist_candidates(BTreeMap::new(), true)?;
                    self.release_admission();
                }
                result
            })()
        };
        self.reconcile_shell();
        self.hub.publish_ready();
        result?;
        self.journal.log(history!(if enabled { "watch_enabled" } else { "watch_disabled" }));
        self.suspend_empty_scheduler()?;
        if !enabled { self.arm_idle_cleanup(); }
        Ok(())
    }

    fn open(
        cwd: PathBuf, engine: Arc<Engine>, hub: Arc<Hub>,
        tray_enabled: bool, external: Arc<OutputPublications>, snapshot: Snapshot,
    ) -> io::Result<Self> {
        Self::open_with_lease(cwd, engine, hub, tray_enabled, external, snapshot, None)
    }

    fn open_with_lease(
        cwd: PathBuf, engine: Arc<Engine>, hub: Arc<Hub>,
        tray_enabled: bool, external: Arc<OutputPublications>, snapshot: Snapshot,
        lease: Option<Arc<BrokerLease>>,
    ) -> io::Result<Self> {
        let executor = Arc::clone(&engine);
        executor.run_watch_stage("watch_start", || {
            Self::open_blocking(cwd, engine, hub, tray_enabled, external, snapshot, lease)
        })?
    }

    fn open_blocking(
        cwd: PathBuf,
        engine: Arc<Engine>,
        hub: Arc<Hub>,
        tray_enabled: bool,
        external: Arc<OutputPublications>,
        snapshot: Snapshot,
        lease: Option<Arc<BrokerLease>>,
    ) -> io::Result<Self> {
        let root_file = roots_path(&cwd)?;
        let dir = state_dir(&cwd)?;
        let journal = Arc::new(journal::Journal::open_with_outputs(&dir, snapshot.config.watch.event_log_retention_days, Arc::clone(&external.reservations))?);
        let maintenance_hub = Arc::downgrade(&hub);
        journal.set_maintenance(Arc::new(move || {
            if let Some(hub) = maintenance_hub.upgrade() {
                hub.update(|signals| signals.maintenance = true);
            }
        }));
        let catalog = Arc::new(NativeWatchCatalog::new(
            journal.state(),
            Some(dir.to_string_lossy().into_owned()),
        ));
        // With no scheduler roots main never compiles scan rules. Reconcile
        // the root policy before activating its scan options below.
        let deep_options = crate::pipeline::scan_options(&snapshot.config, true)?;
        let passwords = BuiltinStore::shared(&cwd)?;
        let config_observers = Self::observe_config(&cwd, &snapshot, &root_file, passwords.path(), &hub)?;
        let baseline_roots = match journal.state().runtime_record("watch_baseline") {
            Some(RuntimeRecord::Baseline(roots)) => Arc::unwrap_or_clone(roots),
            _ => HashSet::new(),
        };
        // A cold disable suppresses startup recovery. A cold enable must
        // first cross the ordinary resume barrier via its queued command.
        let pause = dir.with_file_name(PAUSED);
        if !saved_enabled(&pause)? {
            hub.enabled.store(false, Ordering::Release);
        } else if !hub.enabled() {
            hub.persist_enabled(&pause, false)?;
        }
        let enabled = hub.enabled();
        let dedup = Arc::new(Mutex::new(dedup::Index::open(&dir, snapshot.config.watch.deduplication, snapshot.config.watch.deduplication_scope, snapshot.config.filesystem.read_views.clone())?));
        let mut scheduler = Self {
            resuming: false,
            baseline_roots,
            #[cfg(test)]
            admission_checkpoint: None,
            cwd,
            root_file,
            roots: BTreeMap::new(),
            root_scope_records: HashMap::new(),
            available_roots: HashSet::new(),
            settings: snapshot.config,
            engine,
            journal,
            catalog,
            dedup,
            dedup_rebuild: None,
            recovery_ids: HashMap::new(),
            options: None,
            deep_options,
            passwords,
            hub,
            root_observers: HashMap::new(),
            root_progress: RootPolicyProgress::default(),
            parent_observers: HashMap::new(),
            dependency_observers: HashMap::new(),
            config_observers,
            pending: HashMap::new(),
            unpublished: HashSet::new(),
            due: AdmissionDeadlines::new(),
            active: HashMap::new(),
            active_paths: HashMap::new(),
            tray_enabled,
            tray: None,
            monitor: None,
            toast: None,
            flatten_retries: HashMap::new(),
            cache_deadline: None,
            password_reload: PasswordReload::default(),
            candidate_diagnostics: CandidateDiagnostics::default(),
            external,
            broker_lease: lease,
        };
        // Install the observer before reading once for both recovery and retry.
        let initial_passwords = scheduler.load_password_snapshot(enabled);
        scheduler.reconcile_roots(false)?;
        scheduler.activate_scan_options()?;
        scheduler.hub.completed_families.restore(scheduler.journal.state());
        scheduler.rebuild_dedup(false, true, false)?;
        scheduler.reconcile_shell();
        if enabled {
            scheduler.recover_pending(None)?;
            // Replay moves while their old names still own retry records.
            // Passwords available at startup must retry the destination.
            scheduler.checkpoint(None, true)?;
            scheduler.root_progress.checkpoint = false;
        }
        scheduler.retire_missing_entries(None, true, Vec::new())?;
        if enabled {
            if let Some(passwords) = initial_passwords {
                scheduler.reconcile_password_snapshot(&passwords, true)?;
            }
            scheduler.retry_missing_volumes(None)?;
            scheduler.root_progress.recovery = false;
        }
        scheduler.hub.publish_ready();
        scheduler
            .hub
            .pending_count
            .store(scheduler.pending.len(), Ordering::Relaxed);
        scheduler
            .journal
            .log(history!("watch_started", roots: scheduler.roots.len()));
        scheduler.suspend_empty_scheduler()?;
        Ok(scheduler)
    }

    fn suspend_empty_scheduler(&mut self) -> io::Result<()> {
        if !self.roots.is_empty() { return Ok(()); }
        if self.journal.suspended() {
            self.broker_lease.take();
            return Ok(());
        }
        // Reconciliation has already drained requests and retired removed scopes.
        // Keep only the configuration/tray/log shell; durable recovery belongs to
        // the next scheduler, not to an idle service with no roots.
        self.stop_watch_sources();
        self.toast.take();
        self.external.retire(&self.journal);
        self.broker_lease.take();
        self.commit_idle_catalog();
        self.journal.suspend()?;
        self.catalog.close();
        self.catalog = Arc::new(NativeWatchCatalog::new(self.journal.state(), None));
        self.release_admission();
        self.active = HashMap::new();
        self.active_paths = HashMap::new();
        Ok(())
    }

    fn stop_watch_sources(&mut self) {
        self.root_observers = HashMap::new();
        self.dependency_observers = HashMap::new();
        self.parent_observers = HashMap::new();
        self.monitor.take();
    }

    fn release_admission(&mut self) {
        // While paused there is no diagnostic expiry deadline. Release that
        // history and the transient admission tables with the paused queue.
        self.pending = HashMap::new();
        self.unpublished = HashSet::new();
        // A drive can be replaced while volume notifications are paused.
        self.available_roots = HashSet::new();
        self.journal.state().clear_volume_checks();
        self.root_scope_records = HashMap::new();
        self.recovery_ids = HashMap::new();
        self.due.clear();
        self.flatten_retries = HashMap::new();
        self.candidate_diagnostics = CandidateDiagnostics::default();
        self.cache_deadline = None;
        self.hub.clear_completed_families();
    }

    fn commit_idle_catalog(&mut self) {
        self.recovery_ids = HashMap::new();
        if let Ok(mut dedup) = self.dedup.try_lock() {
            dedup.release_write_buffer();
        }
        self.catalog.commit(true);
    }

    fn observe_config(
        cwd: &Path,
        snapshot: &Snapshot,
        roots: &Path,
        passwords: &Path,
        hub: &Arc<Hub>,
    ) -> io::Result<Vec<ConfigSubscription>> {
        let mut paths = config::watch_paths(cwd, &snapshot.sources);
        paths.push(roots.to_owned());
        let hub = Arc::clone(hub);
        observe_files(&paths, passwords, move |reload, passwords| {
            hub.update(|signals| {
                signals.reload |= reload;
                signals.password_changed |= passwords;
            });
        })
    }

    fn reconcile_tray(cwd: &Path, settings: &Config, enabled: bool, hub: &Arc<Hub>,
        log: &Arc<crate::event_log::NativeEventLog>, tray: &mut Option<super::tray::Tray>) {
        let show_tray = enabled && settings.watch.tray_enabled;
        if show_tray && tray.is_none() {
            let diagnostic = Arc::downgrade(log);
            match super::tray::Tray::start(cwd, settings.cli.language, Arc::clone(hub), move |message, error| {
                if let Some(log) = diagnostic.upgrade() {
                    let _ = log.record(history!("tray_callback_error", error: error.to_string(),
                        error_type: format!("{:?}", error.kind()), message: message));
                }
            }) {
                Ok(value) => *tray = Some(value),
                Err(error) => { let _ = log.record(history!("tray_start_error", error: error.to_string())); }
            }
        } else if !show_tray {
            tray.take();
        } else if let Some(tray) = tray {
            tray.set_language(settings.cli.language);
        }
    }

    fn reconcile_shell(&mut self) {
        Self::reconcile_tray(&self.cwd, &self.settings, self.tray_enabled,
            &self.hub, self.journal.event_log(), &mut self.tray);
        if self.options.is_some() && !self.roots.is_empty() && self.settings.watch.toast_enabled {
            if self.toast.is_none() {
                let journal = Arc::downgrade(&self.journal);
                match state_dir(&self.cwd).and_then(|dir| {
                    super::toast::Toast::start(
                        &self.cwd,
                        Arc::clone(&self.engine),
                        dir.join("failures"),
                        self.settings.watch.toast_report_retention_days,
                        move |event, error| {
                            if let Some(journal) = journal.upgrade() {
                                journal.log(history!(event, error: error.to_string()));
                            }
                        },
                    )
                }) {
                    Ok(toast) => self.toast = Some(toast),
                    Err(error) => self
                        .journal
                        .log(history!("toast_start_failed", error: error.to_string())),
                }
            } else if let Some(toast) = &self.toast {
                toast.set_report_retention(self.settings.watch.toast_report_retention_days);
            }
        } else {
            self.toast.take();
        }
        if !self.enabled() || self.roots.is_empty() || self.options.is_none() {
            self.monitor.take();
            return;
        }
        let clipboard = self.settings.watch.clipboard_monitor_enabled;
        let clipboard_limit = self.settings.watch.clipboard_builtin_max_entries;
        if self.monitor.is_none()
            || self.monitor.as_ref().is_some_and(|(_, enabled, limit)| {
                *enabled != clipboard || *limit != clipboard_limit
            })
        {
            let hub = Arc::clone(&self.hub);
            let passwords = Arc::clone(&self.passwords);
            let journal = Arc::clone(&self.journal);
            self.monitor.take();
            let monitor =
                crate::core::clipboard_monitor::Monitor::start(clipboard, true, move |change| {
                    match change {
                        crate::core::clipboard_monitor::Notification::Clipboard(values) => {
                            // The window thread owns clipboard persistence, as in main.
                            // Only publish an invalidation to the scheduler after saving.
                            match passwords.merge_history(History::Clipboard, &values, clipboard_limit) {
                                Ok(true) => { hub.update(|signals| signals.password_changed = true); }
                                Ok(false) => {},
                                Err(error) => journal.log(history!("watch_clipboard_password_save_failed", error: error.to_string(),)),
                            }
                        }
                        crate::core::clipboard_monitor::Notification::ClipboardReadFailed(error) => {
                            journal.log(history!("watch_clipboard_password_read_failed", error: error.to_string(),));
                        }
                        crate::core::clipboard_monitor::Notification::VolumeChanged { unitmask, arrived } => {
                            hub.update(|signals| signals.volumes.add(unitmask, arrived));
                        }
                    }
                });
            match monitor {
                Ok(monitor) => self.monitor = Some((monitor, clipboard, clipboard_limit)),
                Err(error) => self
                    .journal
                    .log(history!("shell_monitor_failed", error: error.to_string())),
            }
        }
    }

    fn reconcile_roots(&mut self, restart_scheduler: bool) -> io::Result<(bool, bool)> {
        let engine = Arc::clone(&self.engine);
        let policy = engine.run_watch_stage("watch_directory", || -> io::Result<_> {
        let mut mounts = HashMap::new();
        let (entries, rejected) = {
            // Read, classify, and prune the same root policy. GUI and CLI
            // writers share this lock; pruning an older snapshot can remove a
            // root that has since moved back onto a supported filesystem.
            let _guard = FileMutex::lock(&self.root_file, ROOTS_LOCK)?;
            let mut entries = match read_root_records(&self.root_file) {
                // An absent file is normal before the first root is added. It
                // carries no authority to retire the previous catalog or WAL.
                Err(error) if self.roots.is_empty() && error.kind() == io::ErrorKind::NotFound => {
                    return Ok(None);
                }
                result => result?,
            };
            let rejected = remove_unsupported_roots(&self.root_file, &mut entries, &mut mounts)?;
            (entries, rejected)
        };
        if !rejected.is_empty() {
            let paths = rejected.iter().map(|(_, line)| line.as_str()).collect::<Vec<_>>().join("\n");
            let message = self.settings.cli.language.translate("watch.unsupported_filesystem_removed", &[("paths", &paths)]);
            self.journal.log(history!("watch_unsupported_filesystem_roots_removed",
                roots: rejected.iter().map(|(path, _)| path).collect::<Vec<_>>(),
                message: message,));
            let title = self.settings.cli.language.text("watch.error_title").to_owned();
            if let Err(error) = spawn_error_dialog(&self.journal, move || {
                windows::show_error(&title, &message)
            }) {
                self.journal.log(history!("watch_error_dialog_failed", error: error.to_string()));
            }
        }
        validate_outputs(&entries)?;
        let next = configured_root_scopes(&self.cwd, &entries)?;
        // The first root needs the broker for validation and recovery. Keep
        // this lease local until the root policy is published so a failed add
        // cannot leave the rootless service holding a connection.
        let lease = if self.roots.is_empty() && !next.is_empty() && self.broker_lease.is_none() {
            Some(BrokerLease::acquire()?)
        } else {
            None
        };
        // Shared targets and missing siblings can resolve to the same directory.
        // Only inputs require volume-level USN access. All Watch targets need EAs.
        let mut directories = HashMap::new();
        for (id, (root, _)) in &next {
            if !self.roots.contains_key(id) {
                if let Some(directory) = nearest_directory(&root.path) {
                    directories.insert(directory, true);
                }
            }
            if let Some(directory) = root.output.as_deref().and_then(nearest_directory) {
                directories.entry(directory).or_insert(false);
            }
        }
        let mut ready_volumes = HashSet::new();
        for (directory, input) in directories {
            // A directory can appear between the policy snapshot and admission.
            let mount = mounts.remove(directory).unwrap_or_else(|| filesystem::WatchMount::query(directory))?;
            if input {
                mount.validate_input(directory, &mut ready_volumes)?;
            } else {
                mount.require(directory)?;
            }
        }
        let mut baseline_roots = self.baseline_roots.clone();
        baseline_roots.retain(|id| next.get(id).is_some_and(|(root, _)| root.scanned));
        baseline_roots.extend(entries.iter().filter(|root| !root.enabled && root.scanned)
            .map(|root| root_key(&root.path)));
        let policy_changed = root_policy_changed(&self.roots, &next);
            Ok(Some((next, baseline_roots, policy_changed, lease)))
        })??;
        let Some((next, baseline_roots, policy_changed, lease)) = policy else {
            return Ok((false, false));
        };
        let baseline_changed = self.baseline_roots != baseline_roots;
        if next.is_empty() && self.journal.suspended() && !baseline_changed { return Ok((false, false)); }
        if self.journal.resume()? {
            self.catalog = Arc::new(NativeWatchCatalog::new(self.journal.state(),
                Some(state_dir(&self.cwd)?.to_string_lossy().into_owned())));
        }
        // Validate the latest root file before stopping the running scheduler.
        // Draining async requests must never hold a blocking-stage permit.
        if restart_scheduler || policy_changed {
            self.dedup_rebuild.take();
            self.drain_active(&mut Ok(()))?;
            self.hub.clear_completed_families();
            // Main builds its new scheduler from the durable work. In-memory
            // candidates produced by the stop checkpoint must not mask pending
            // output cleanup or retained recovery under the new policy.
            self.persist_candidates(BTreeMap::new(), true)?;
            self.pending = HashMap::new();
            self.unpublished = HashSet::new();
            self.journal.state().clear_volume_checks();
            self.due.clear();
            if let Some(toast) = &self.toast {
                toast.reset_batches();
            }
        }
        engine.run_watch_stage("watch_directory", || {
        if baseline_changed {
            // Publish disabled roots' intent before dropping their checkpoints.
            Self::persist_baseline(&self.journal, &baseline_roots)?;
            self.baseline_roots = baseline_roots;
        }
        let refresh_catalog = self.root_progress.observe(policy_changed, self.roots.is_empty());
        self.available_roots.retain(|id| next.contains_key(id));
        if refresh_catalog {
            self.root_scope_records = HashMap::new();
        } else {
            self.root_scope_records.retain(|id, _| {
                self.roots.get(id).zip(next.get(id)).is_some_and(|(old, next)| old.1.root == next.1.root)
            });
        }
        self.roots = next;
        if refresh_catalog && self.settings.watch.deduplication != config::WatchDeduplication::None {
            self.dedup.lock().unwrap().reconcile_scopes(self.roots.values().map(|(_, scope)| scope))?;
        }
        if let Some(lease) = lease {
            self.broker_lease = Some(lease);
        }
        if !refresh_catalog && !restart_scheduler {
            // A no-op reload still updates initial-scan markers above. The
            // existing observers and output ownership need no reconciliation.
            return Ok((self.root_progress.checkpoint, self.root_progress.recovery));
        }
        // Root policy is already durable. Publish it independently of WAL
        // retirement, and always restore subscriptions even if retirement fails.
        let retirement: io::Result<()> = (|| {
            if refresh_catalog {
                self.root_observers.clear();
                self.dependency_observers.clear();
                self.recovery_ids.clear();
                let scopes: Arc<[_]> = self.roots.values()
                    .map(|(_, scope)| scope.clone()).collect::<Vec<_>>().into();
                let mut aliases = active_outputs::OutputRoots::default();
                aliases.update(scopes.iter());
                let mut external = self.external.current.write().unwrap();
                self.catalog.retain_roots(&scopes);
                self.external.reservations.lock().unwrap().roots = Arc::new(aliases);
                *external = Some(ExternalOutputs {
                    journal: Arc::downgrade(&self.journal),
                    scopes: Arc::clone(&scopes),
                    catalog: Arc::clone(&self.catalog),
                    options: self.deep_options.clone(),
                    hub: Arc::downgrade(&self.hub),
                });
                drop(external);
                self.journal.commit(true, |state| Ok(state.scope_retirement_operations(&scopes)))?;
            }
            Ok(())
        })();
        self.rearm_root_observers_blocking(None);
        retirement?;
        self.reconcile_generated_sources()?;
        self.root_progress.retirement = false;
        Ok((self.root_progress.checkpoint, self.root_progress.recovery))
        })?
    }

    fn rearm_root_observers(&mut self, changed: Option<&HashSet<String>>) -> io::Result<()> {
        let engine = Arc::clone(&self.engine);
        engine.run_watch_stage("watch_rearm", || {
            let mut aliases = Arc::clone(&self.external.reservations.lock().unwrap().roots);
            Arc::make_mut(&mut aliases).update(self.roots.iter()
                .filter(|(id, _)| changed.is_none_or(|changed| changed.contains(*id)))
                .map(|(_, (_, scope))| scope));
            {
                // Exclude ongoing foreground publications while replacing the
                // aliases used to map their reservations to watched roots.
                let external = self.external.current.write().unwrap();
                if external.as_ref().is_some_and(|outputs| outputs.journal.as_ptr() == Arc::as_ptr(&self.journal)) {
                    self.external.reservations.lock().unwrap().roots = aliases;
                }
            }
            self.rearm_root_observers_blocking(changed);
            self.reconcile_generated_sources()
        })?
    }

    fn rearm_root_observers_blocking(&mut self, changed: Option<&HashSet<String>>) {
        if !self.enabled() && !self.resuming { return; }
        // Ordinary content notifications never invalidate these subscriptions.
        // Resolve only topology-invalidated roots; preserve other memberships.
        let desired = parent_memberships(self.roots.iter()
            .filter(|(id, _)| changed.is_none_or(|changed| changed.contains(*id)))
            .map(|(_, (root, _))| root));
        for parent in self.parent_observers.values() {
            parent.members.lock().unwrap().retain(|(_, id)|
                self.roots.contains_key(id) && changed.is_some_and(|changed| !changed.contains(id)));
        }
        for (id, (directory, mut members)) in desired {
            if let Some(parent) = self.parent_observers.get(&id) {
                if parent.observer.matches(&directory) {
                    parent.members.lock().unwrap().extend(members);
                    continue;
                }
                members.extend(parent.members.lock().unwrap().iter().cloned());
                self.parent_observers.remove(&id);
            }
            match ParentObserver::start(&directory, members, &self.hub) {
                Ok(parent) => { self.parent_observers.insert(id, parent); }
                Err(error) => self.journal.log(history!("watch_parent_unavailable", path: directory, error: error.to_string())),
            }
        }
        self.parent_observers.retain(|_, parent| !parent.members.lock().unwrap().is_empty());
        self.root_observers.retain(|id, _| self.roots.contains_key(id));
        crate::collections::trim_map(&mut self.parent_observers);
        crate::collections::trim_map(&mut self.root_observers);
        for (id, (root, scope)) in self.roots.iter()
            .filter(|(id, _)| changed.is_none_or(|changed| changed.contains(*id)))
        {
            // A root may grant access even if its parent sentinel failed to open.
            if let Some(observer) = self.root_observers.get(id) {
                if observer.matches(&root.path) { continue; }
                self.root_observers.remove(id);
                self.available_roots.remove(id);
            }
            if root.path.is_dir() {
                match RootObserver::start(&root.path, root, scope.clone(), self.passwords.path(),
                    &self.hub, &self.journal, &self.catalog, false) {
                    Ok(observer) => { self.root_observers.insert(id.clone(), observer); }
                    Err(error) => self.journal.log(history!("watch_root_unavailable", root: root.path, error: error.to_string())),
                }
            }
        }
    }

    fn reload(&mut self, retry: &mut Option<Instant>) -> io::Result<bool> {
        let result = self.reload_loaded(retry);
        // Invalid config/root policy or rollback failures may follow a resume.
        // The rootless shell releases that temporary state on every exit path.
        let suspended = self.suspend_empty_scheduler();
        result.and_then(|changed| suspended.map(|()| {
            super::diagnostics::event!(if changed { "watch_reloaded" } else { "watch_reload_skipped" });
            changed
        }))
    }

    fn reload_loaded(&mut self, retry: &mut Option<Instant>) -> io::Result<bool> {
        let confirmation = retry.take();
        let snapshot = self.engine.run_watch_stage("watch_config_reload", || config::reload_snapshot(&self.cwd))??;
        let config_changed = self.settings != snapshot.config;
        let scheduler_changed = config_changed && scheduler_configuration_changed(&self.settings, &snapshot.config);
        // ReplaceFileW can briefly hide the user file. A replacement event
        // applies immediately. Only a deletion needs confirmation before
        // defaults can restart the scheduler and replay volume blockers.
        if scheduler_changed && snapshot.sources.simple.is_none() {
            let now = Instant::now();
            let due = confirmation.unwrap_or(now + EDITABLE_FILE_RETRY);
            if due > now {
                *retry = Some(due);
                return Ok(false);
            }
        }
        let tray_changed = self.settings.watch.tray_enabled != snapshot.config.watch.tray_enabled
            || self.settings.cli.language != snapshot.config.cli.language;
        let process_mode_changed = self.settings.runtime.process_mode != snapshot.config.runtime.process_mode;
        let dedup_changed = self.settings.watch.deduplication != snapshot.config.watch.deduplication
            || self.settings.watch.deduplication_scope != snapshot.config.watch.deduplication_scope
            || self.settings.filesystem.read_views != snapshot.config.filesystem.read_views;
        let mut observed_paths = config::watch_paths(&self.cwd, &snapshot.sources);
        observed_paths.push(self.root_file.clone());
        let observers_changed = !observes_files(&observed_paths, self.passwords.path(), &self.config_observers);
        // Keep the previous subscriptions alive until apply succeeds. A failed
        // apply must not publish sources or lose the old recovery notifications.
        let observers = observers_changed.then(|| self.engine.run_watch_stage("watch_rearm", || Self::observe_config(
            &self.cwd, &snapshot, &self.root_file, self.passwords.path(), &self.hub,
        )).and_then(|result| result)).transpose()?;
        let (roots_changed, root_policy_changed) = match self.reconcile_roots(scheduler_changed) {
            Ok(changed) => changed,
            Err(error) => {
                // Reconciliation can fail after publishing durable root edits.
                // Its subscriptions are repaired before it returns; reconcile
                // root-bound shell resources against that same policy as well.
                self.reconcile_shell();
                return Err(error);
            }
        };
        let scheduler_changed = scheduler_changed || root_policy_changed;
        let previous = config_changed.then(|| std::mem::replace(&mut self.settings, snapshot.config));

        let apply = (|| {
            if scheduler_changed || roots_changed {
                self.journal.state().clear_volume_checks();
                self.activate_scan_options()?;
            }
            if config_changed {
                self.journal.set_retention(self.settings.watch.event_log_retention_days);
            }
            if dedup_changed {
                self.dedup_rebuild.take();
                self.dedup.lock().unwrap().reset(self.settings.watch.deduplication, self.settings.watch.deduplication_scope, self.settings.filesystem.read_views.clone())?;
            }
            // A no-op reload can retry an abandoned rebuild, but a running
            // baseline and a ready index already have their journal stamps.
            let retry_dedup = self.dedup_rebuild.is_none() && self.dedup.lock().unwrap().needs_rebuild();
            self.rebuild_dedup(roots_changed, roots_changed || dedup_changed || retry_dedup, dedup_changed)?;
            if !self.enabled() { return Ok(()); }
            if scheduler_changed { self.recover_pending(None)?; }
            self.checkpoint_reload(scheduler_changed || roots_changed)?;
            if scheduler_changed {
                // main restarts its scheduler on semantic policy changes,
                // including reconciliation of existing missing-volume blockers.
                self.retry_missing_volumes(None)?;
                self.root_progress.recovery = false;
            }
            Ok(())
        })();
        if let Err(error) = apply {
            if let Some(settings) = previous {
                self.settings = settings;
            }
            // Root edits are durable and are never rolled back. Recover
            // ordinary settings against the latest root file, like main.
            let rollback: io::Result<()> = (|| {
                self.journal.set_retention(self.settings.watch.event_log_retention_days);
                if dedup_changed {
                    self.dedup_rebuild.take();
                    self.dedup.lock().unwrap().reset(self.settings.watch.deduplication, self.settings.watch.deduplication_scope, self.settings.filesystem.read_views.clone())?;
                    self.rebuild_dedup(false, true, true)?;
                }
                let (latest_roots_changed, latest_policy_changed) = self.reconcile_roots(false)?;
                self.activate_scan_options()?;
                if !self.enabled() { return Ok(()); }
                let restart = scheduler_changed || latest_policy_changed;
                if restart {
                    self.recover_pending(None)?;
                }
                self.checkpoint_reload(restart || roots_changed || latest_roots_changed)?;
                if restart {
                    self.retry_missing_volumes(None)?;
                    self.root_progress.recovery = false;
                }
                Ok(())
            })();
            if let Err(rollback_error) = rollback {
                self.journal.log(history!("config_reload_rollback_failed", error: rollback_error.to_string()));
                // Keep the service listening for a corrected configuration;
                // no scheduler may admit work until its options activate.
            }
            // Shell state/priority were never published, but durable root
            // changes can still require stopping their root-bound resources.
            self.reconcile_shell();
            return Err(error);
        }
        if let Some(observers) = observers { self.config_observers = observers; }
        let changed = config_changed || roots_changed;
        if changed {
            super::diagnostics::retention(self.settings.watch.event_log_retention_days);
            windows::configure_priority(&self.engine, self.settings.runtime.process_mode);
        }
        self.reconcile_shell();
        if changed {
            self.journal.log(history!("service_reloaded", state_dir: self.root_file.with_file_name(WATCH_METADATA),
                roots: self.roots.values().map(|(root, _)| &root.path).collect::<Vec<_>>(),
                scheduler_restarted: scheduler_changed, tray_reconciled: tray_changed,
                runtime_process_mode_changed: process_mode_changed));
        } else {
            self.journal.log(history!("service_reload_skipped", reason: "no_semantic_change"));
        }
        Ok(changed)
    }

    fn checkpoint_reload(&mut self, scheduler_changed: bool) -> io::Result<()> {
        if scheduler_changed || self.root_progress.checkpoint {
            let result = self.checkpoint(None, false);
            self.root_progress.checkpoint_finished(&result);
            result
        } else {
            // Tray/process-priority changes and semantic no-ops only scan
            // pending roots; neither restarts main's scheduler.
            let pending: ChangedRoots = self.roots.iter().filter(|(_, (root, _))| !root.scanned)
                .map(|(id, _)| (id.clone(), PathChanges::new())).collect();
            if pending.is_empty() { Ok(()) } else { self.checkpoint(Some(&pending), false) }
        }
    }

    // Both shutdown and semantic reload finish submitted work and its root
    // completion/report chain under the old policy. No admission occurs here.
    fn drain_active(&mut self, result: &mut io::Result<()>) -> io::Result<()> {
        // Match main's stop boundary: checkpoint while directory observers are
        // armed, then join producers before draining submitted requests.
        if !self.roots.is_empty() && (self.enabled() || self.resuming) {
            if result.is_ok() {
                if let Err(error) = self.checkpoint(None, false) { *result = Err(error); }
            }
        }
        self.stop_watch_sources();
        let mut failure_observed = false;
        while !self.active.is_empty() {
            if result.is_err() && !failure_observed {
                // An internal failure is not user cancellation. Leave pending
                // WAL intent for restart rather than suppressing its generation.
                for active in self.active.values() {
                    active.cancel.cancel();
                }
                failure_observed = true;
            }
            let signals = self.hub.wait_drain();
            for (batch, waiter) in signals.cancel {
                waiter.send(self.cancel_display_batch(&batch));
            }
            let failed_before_harvest = result.is_err();
            if let Err(error) = self.complete_roots(signals.roots) { *result = Err(error); }
            if failed_before_harvest {
                // Closing an already failed scheduler only releases requests;
                // its untrusted projection must not create new state changes.
                for batch in signals.completed { self.abandon_completed(&batch); }
            } else if let Err(error) = self.complete_requests(signals.completed) { *result = Err(error); }
        }
        // A failed completion may leave durable recovery intent. Do not resume
        // admission with the partially retired in-memory request indexes.
        if result.is_err() { self.options = None; }
        result.as_ref().map(|_| ()).map_err(|error|
            io::Error::new(error.kind(), error.to_string()))
    }

    // The persistent service owns configuration observation and the tray;
    // a failed data scheduler must not take those repair controls down with it.
    fn run_service(mut self, last_error: &Mutex<Option<String>>) -> io::Result<()> {
        loop {
            let result = self.run();
            if result.is_ok() || self.hub.stopped.load(Ordering::Acquire) { return result; }
            let error = result.unwrap_err();
            *last_error.lock().unwrap() = Some(error.to_string());
            self.hub.set_phase("error");
            self.journal.log(history!("scheduler_error", error: error.to_string()));
            let cwd = self.cwd.clone();
            let engine = Arc::clone(&self.engine);
            let hub = Arc::clone(&self.hub);
            let external = Arc::clone(&self.external);
            let mut settings = Arc::clone(&self.settings);
            let password_path = self.passwords.path().to_owned();
            let log = Arc::clone(self.journal.event_log());
            let roots = std::mem::take(&mut self.roots);
            let tray_enabled = self.tray_enabled;
            let mut observers = std::mem::take(&mut self.config_observers);
            let mut tray = self.tray.take();
            // The service shell owns the Broker connection throughout repair.
            // A failed reopen must release its WAL without giving up that lease.
            let lease = self.broker_lease.clone();
            // Drop the faulted stream and its lock before reopening; never
            // clear a WAL error in place or write the failed memory projection.
            drop(self);
            hub.pending_count.store(0, Ordering::Relaxed);
            let mut repaired = None;
            while !hub.stopped.load(Ordering::Acquire) {
                let signals = hub.wait(None);
                for ( _, waiter) in signals.cancel { waiter.send(Ok(false)); }
                if !signals.rebuild.is_empty() {
                    log.rebuild(None);
                    let rebuilt = log.flush().is_ok();
                    for waiter in signals.rebuild { waiter.send(Ok(rebuilt)); }
                }
                for root in signals.roots { root.reply.complete(Err(io::Error::other(error.to_string()))); }
                for (_, waiter) in signals.monitor_commands {
                    if let Some(waiter) = waiter { waiter.send(Err(io::Error::other(error.to_string()))); }
                }
                if !signals.reload { continue; }
                let reload = (|| {
                    let snapshot = config::reload_snapshot(&cwd)?;
                    let root_file = roots_path(&cwd)?;
                    let entries = if roots.is_empty() {
                        read_root_records_or_empty(&root_file)?
                    } else {
                        read_root_records(&root_file)?
                    };
                    let next_roots = configured_root_scopes(&cwd, &entries)?;
                    let changed = scheduler_configuration_changed(&settings, &snapshot.config)
                        || root_policy_changed(&roots, &next_roots);
                    let shell_changed = settings != snapshot.config;
                    if !changed && (signals.reload_waiters.is_empty() || shell_changed) {
                        // A failed scheduler does not disable service-only policy
                        // changes. Keep the existing tray/configuration shell alive.
                        let next_observers = Self::observe_config(&cwd, &snapshot,
                            &roots_path(&cwd)?, &password_path, &hub)?;
                        settings = snapshot.config;
                        super::diagnostics::retention(settings.watch.event_log_retention_days);
                        log.configure_retention(settings.watch.event_log_retention_days);
                        windows::configure_priority(&engine, settings.runtime.process_mode);
                        Self::reconcile_tray(&cwd, &settings, tray_enabled, &hub,
                            &log, &mut tray);
                        observers = next_observers;
                        return Ok(shell_changed);
                    }
                    repaired = Some(Self::open_with_lease(cwd.clone(), Arc::clone(&engine), Arc::clone(&hub),
                        false, Arc::clone(&external), snapshot,
                        lease.clone())?);
                    Ok(true)
                })();
                for waiter in signals.reload_waiters {
                    waiter.send(reload.as_ref().copied()
                        .map_err(|error: &io::Error| io::Error::new(error.kind(), error.to_string())));
                }
                match reload {
                    Ok(changed) => super::diagnostics::event!(if changed { "watch_reloaded" } else { "watch_reload_skipped" }),
                    Err(error) => { *last_error.lock().unwrap() = Some(error.to_string()); }
                }
                if repaired.is_some() { break; }
            }
            drop(observers);
            drop(tray);
            let Some(mut scheduler) = repaired else { return Ok(()); };
            scheduler.tray_enabled = tray_enabled;
            scheduler.reconcile_shell();
            *last_error.lock().unwrap() = None;
            self = scheduler;
        }
    }

    fn run(&mut self) -> io::Result<()> {
        let mut result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.run_inner()))
            .unwrap_or_else(|_| {
                self.hub.stop();
                Err(io::Error::other("Watch scheduler panicked"))
            });
        if result.is_ok() { self.hub.stop(); }
        self.dedup_rebuild.take();
        let _ = self.drain_active(&mut result);
        self.journal.state().clear_volume_checks();
        let signals = if self.hub.stopped.load(Ordering::Acquire) {
            self.hub.wait(None)
        } else { Signals::default() };
        drop(signals.cancel);
        for waiter in signals.reload_waiters {
            waiter.send(Err(io::ErrorKind::Interrupted.into()));
        }
        for waiter in signals.rebuild {
            waiter.send(Err(io::ErrorKind::Interrupted.into()));
        }
        self.external.retire(&self.journal);
        *self.hub.claims.lock().unwrap() = HashMap::new();
        let engine = Arc::clone(&self.engine);
        engine.run_watch_stage("watch_close", || {
            self.commit_idle_catalog();
            self.catalog.close();
            self.journal.log(history!("watch_stopped"));
            self.journal.flush()
        })??;
        result
    }

    fn run_inner(&mut self) -> io::Result<()> {
        self.arm_idle_cleanup();
        let mut reload_retry = None;
        while !self.hub.stopped.load(Ordering::Acquire) {
            if self.enabled() && self.dedup_rebuild.is_none() { self.dispatch_ready()?; }
            self.hub
                .pending_count
                .store(self.pending.len(), Ordering::Relaxed);
            if self.active.is_empty() && self.pending.is_empty() {
                if self.catalog.commit_pending() || self.journal.compaction_pending() {
                    self.engine.run_watch_stage("catalog_commit", || {
                        // A gap between bursts is not the idle-cache deadline.
                        self.catalog.commit(false);
                        self.journal.commit(false, |_| Ok(crate::watch_store::NativeWatchOperations::empty()))?;
                        self.journal.compact()
                    })??;
                }
                // An idle control or maintenance wake can borrow the stage pool.
                // Return it when the scheduler goes back to sleep.
                if self.cache_deadline.is_none() {
                    windows::retire_idle_stage_pool(&self.engine);
                }
            }
            // The resident CLI delegates cache cleanup to a live Watch. Its
            // deadline remains relevant while Watch admission is paused.
            let deadline = if self.enabled() {
                let due = if self.dedup_rebuild.is_none() { self.next_admission() } else { None };
                self.cache_deadline.into_iter().chain(due).chain(self.password_reload.due)
                    .chain(self.candidate_diagnostics.deadline()).min()
            } else {
                self.cache_deadline
            };
            let mut signals = self.hub.wait(deadline.into_iter().chain(reload_retry).min());
            self.candidate_diagnostics.clear_expired(Instant::now());
            for (batch, waiter) in signals.cancel {
                waiter.send(self.cancel_display_batch(&batch));
            }
            // Claims arrive from pipeline workers. Remove each queued deadline
            // once; keep its observation for generation-safe completion.
            if !signals.claimed.is_empty() {
                let claims = self.hub.claims.lock().unwrap();
                park_claimed_deadlines(&self.pending, &mut self.due, &claims, signals.claimed);
            }
            let mut completion_error = None;
            if let Err(error) = self.complete_roots(signals.roots) { completion_error = Some(error); }
            if let Err(error) = self.complete_requests(signals.completed) {
                completion_error = Some(error);
            }
            // Every notification in this taken batch must be harvested, even
            // when an earlier completion failed. Drain cannot wait for a wake
            // that was already removed from the Hub.
            if let Some(error) = completion_error {
                return Err(error);
            }
            // Starting a rebuild writes the WAL and may fail. Harvest the
            // completion notifications above first, so drain cannot lose them.
            if signals.dedup_rebuild { self.rebuild_dedup(false, false, false)?; }
            if let Some((_, result)) = signals.dedup_completed.filter(|(generation, _)|
                self.dedup_rebuild.as_ref().is_some_and(|job| job.generation == *generation))
            {
                match result {
                    Ok(()) => self.advance_dedup_rebuild(),
                    Err(error) => {
                        self.dedup_rebuild.take();
                        self.journal.log(history!("watch_dedup_rebuild_failed", error: error.to_string()));
                    }
                }
            }
            for (enabled, waiter) in std::mem::take(&mut signals.monitor_commands) {
                let result = self.set_enabled(enabled);
                let failure = result.as_ref().err().filter(|_| self.options.is_none())
                    .map(|error| io::Error::new(error.kind(), error.to_string()));
                if let Some(waiter) = waiter { waiter.send(result); }
                // Failed completion/drain invalidates the scheduler projection.
                // Reuse service repair rather than advertising an inactive model.
                if let Some(error) = failure { return Err(error); }
            }
            if self.enabled() && !signals.published_outputs.is_empty() && self.journal.state().has_volume_waiters() {
                // Resolve file stems only for live waiters, after completions
                // have installed their blockers and released output ownership.
                let mut publications = HashMap::new();
                for (root, targets) in signals.published_outputs {
                    match publications.entry(key(&root)) {
                        std::collections::hash_map::Entry::Vacant(slot) => { slot.insert(targets); }
                        std::collections::hash_map::Entry::Occupied(mut slot) => slot.get_mut().extend(targets),
                    }
                }
                let mut retried = HashSet::new();
                for (root, targets) in publications {
                    if let Some((_, scope)) = self.roots.get(&root) {
                        let scope = scope.clone();
                        for stem in self.catalog.published_stems(&scope, &targets) {
                            self.retry_volume_peers(&scope, &stem, &mut retried)?;
                        }
                    }
                }
            }
            for waiter in signals.rebuild {
                let result = self.engine.run_watch_stage("catalog_maintenance", || self.journal.rebuild_log()).and_then(|result| result);
                waiter.send(result);
            }
            if self.enabled() && (signals.password_changed || !signals.reload_waiters.is_empty()
                || self.password_reload.due.is_some_and(|deadline| deadline <= Instant::now()))
            {
                self.password_update(false)?;
            }
            if signals.foreground_finished {
                self.arm_idle_cleanup();
            } else if signals.password_changed && self.cache_deadline.is_none() {
                let path = self.passwords.path().to_string_lossy();
                if containing_root(&self.roots, &crate::path_keys::path_key(&path)).is_some() {
                    self.arm_idle_cleanup();
                }
            }
            if signals.reload || reload_retry.is_some_and(|deadline| deadline <= Instant::now()) {
                let retrying = reload_retry.is_some();
                let reload = self.reload(&mut reload_retry);
                let retry = reload.as_ref().is_err_and(crate::io::atomic_file::sharing_conflict);
                if let Err(error) = &reload {
                    if !retrying || !retry {
                        self.journal
                            .log(history!("watch_reload_failed", error: error.to_string()));
                    }
                    if self.config_observers.iter().any(|observer| !observer.alive()) {
                        // Do not advertise a healthy Watch after a failed event
                        // subscription. Startup/restart can report the real error.
                        return Err(io::Error::other(format!("Configuration observer recovery failed: {error}")));
                    }
                }
                for waiter in signals.reload_waiters {
                    waiter.send(
                        reload.as_ref().copied().map_err(|error| io::Error::new(error.kind(), error.to_string())),
                    );
                }
                // The new name may be visible before the replacement writer
                // releases its handle. Closing it need not produce an event.
                if retry { reload_retry = Some(Instant::now() + EDITABLE_FILE_RETRY); }
            }
            let enabled = self.enabled();
            if enabled && !signals.volumes.is_empty() {
                for (id, (root, _)) in &self.roots {
                    let observed = self.root_observers.contains_key(id);
                    let output_changed = root.output.as_deref().is_some_and(|path| signals.volumes.affects(path, true));
                    if output_changed || signals.volumes.affects(&root.path, observed) {
                        signals.changes.topology_changed(id.clone());
                        if output_changed || signals.volumes.arrives(&root.path, observed) {
                            self.available_roots.remove(id);
                        }
                    }
                }
            }
            if enabled && !signals.changes.changed_roots.is_empty() {
                if self.options.is_some() && !signals.changes.topology_roots.is_empty() {
                    self.rearm_root_observers(Some(&signals.changes.topology_roots))?;
                }
                self.observe_root_changes(&mut signals.changes)?;
                self.hub
                    .pending_count
                    .store(self.pending.len(), Ordering::Relaxed);
            }
            if self
                .cache_deadline
                .is_some_and(|deadline| deadline <= Instant::now())
            {
                self.cache_deadline = None;
                if self.active.is_empty() && self.pending.is_empty() {
                    let engine = Arc::clone(&self.engine);
                    windows::maintain_when_foreground_idle(&engine, || {
                        self.passwords.release_missing_snapshot();
                        if !enabled { return Ok(()); }
                        self.checkpoint(None, false)?;
                        engine.run_watch_stage("catalog_maintenance", || {
                            self.commit_idle_catalog();
                            std::mem::take(&mut self.flatten_retries).into_iter()
                                .try_for_each(|(batch, ids)| self.retry_batch_flattens(&batch, ids, false))
                        })?
                    })?;
                }
            }
        }
        Ok(())
    }
}

impl Scheduler {
    fn activate_scan_options(&mut self) -> io::Result<()> {
        self.deep_options = crate::pipeline::scan_options(&self.settings, true)?;
        self.options = None;
        match watch_scan_options(&self.settings, !self.roots.is_empty()) {
            Ok(options) => { self.options = options; Ok(()) }
            Err(error) => {
                self.stop_watch_sources();
                Err(error)
            }
        }
    }

    fn scan_options(&self, deep: bool) -> io::Result<&NativeDirectoryScanOptions> {
        let options = self.options.as_ref()
            .ok_or_else(|| io::Error::other("Watch scheduler is not active"))?;
        Ok(if deep { &self.deep_options } else { options })
    }

    fn reconcile_generated_sources(&mut self) -> io::Result<()> {
        let scopes: Vec<_> = self.roots.values().map(|(_, scope)| scope.clone()).collect();
        for scope in scopes {
            let baselines = self.catalog.generated_baselines(&scope, None::<std::iter::Empty<&Path>>);
            if baselines.is_empty() { continue; }
            // Subscribe before inspecting the files. Use the same generation
            // for the subscription paths and the subsequent identity checks.
            self.ensure_dependency_observers(scope.key(), baselines.iter().filter_map(|(_, p, _)| Path::new(p).parent()))?;
            let invalid = self.validate_generated_sources(&scope, baselines)?;
            self.retire_recovery(invalid.into_iter())?;
        }
        self.retire_dependency_observers();
        Ok(())
    }

    fn validate_generated_sources(
        &self, scope: &NativeDiscoveryScope, baselines: Vec<GeneratedBaseline>,
    ) -> io::Result<Vec<String>> {
        let mut deferred = None;
        let invalid = self.catalog.validate_generated(scope, baselines, Some(&mut |promotion, path| {
            deferred.get_or_insert_with(HashMap::new).entry(promotion)
                .or_insert_with(Vec::new).push(PathBuf::from(path));
        }))?;
        // Subscribe once per conflicting mutation for this batch. Its release
        // resubmits only the affected paths through normal Watch notifications.
        for (promotion, paths) in deferred.into_iter().flatten() {
            let hub = Arc::downgrade(&self.hub);
            let root = scope.key().to_owned();
            promotion.notify(move || {
                if let Some(hub) = hub.upgrade() {
                    let paths = paths.into_iter().map(|path| (path, PathChange::default())).collect::<PathChanges>();
                    hub.update(|signals| signals.changes.root_changed(&root, paths));
                }
            })?;
        }
        Ok(invalid)
    }

    fn ensure_dependency_observers<'a>(&mut self, root_id: &str, directories: impl Iterator<Item = &'a Path>) -> io::Result<()> {
        if !self.enabled() && !self.resuming { return Ok(()); }
        let Some((root, scope)) = self.roots.get(root_id) else { return Ok(()); };
        let mut directories_seen = HashSet::new();
        let mut bases_seen = HashSet::new();
        let output = root.output.as_deref().map(|path| (path, key(path)));
        for directory in directories {
            if !directories_seen.insert(directory) { continue; }
            let directory_key = key(directory);
            if root.recursive && scope.contains_key(&directory_key)
                && crate::scan::directory::walk_can_reach(scope.key(), &directory.to_string_lossy()) { continue; }
            let contains = |parent: &str| directory_key == parent || is_path_under(&directory_key, parent);
            let base = output.as_ref().filter(|(_, id)| contains(id)).map(|(path, _)| *path)
                .or_else(|| contains(root_id).then_some(root.path.as_path())).unwrap_or(directory);
            if !bases_seen.insert(base) { continue; }
            let base = match fs::canonicalize(base) {
                Ok(base) => PathBuf::from(crate::path_keys::normalize_windows_extended_prefix(base.to_string_lossy().into_owned())),
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            let id = (root_id.to_owned(), key(&base));
            if self.dependency_observers.get(&id).is_some_and(|observer| observer.matches(&base)) { continue; }
            let observer = RootObserver::start(&base, root, scope.clone(), self.passwords.path(),
                &self.hub, &self.journal, &self.catalog, true)?;
            self.dependency_observers.insert(id, observer);
        }
        Ok(())
    }

    fn retire_dependency_observers(&mut self) {
        self.dependency_observers.retain(|(root, directory), _| self.roots.get(root).is_some_and(|(_, scope)|
            self.catalog.generated_under_key(scope, directory)));
        crate::collections::trim_map(&mut self.dependency_observers);
    }

    fn invalidate_recovery<'a>(&mut self, paths: impl Iterator<Item = impl Into<Cow<'a, str>>>) -> io::Result<()> {
        let mut retired = Vec::new();
        for path in paths {
            let path = path.into();
            let key = key(path.as_ref());
            let Some(entry) = self.journal.state().entry_by_key(&key) else { continue; };
            // Ordinary carriers go through observe_candidate_with_event and
            // departed. Don't rescan their entire USN interval on every write.
            if self.claimed_continuation(&entry, &key) || has_segment_receipts(&entry) { continue; }
            let changed = match watch_candidate_for_path(Path::new(path.as_ref()), Some(entry.baseline.change_usn)) {
                Ok(Some(current)) => entry.baseline.source_changed(&current),
                Ok(None) => true,
                Err(error) if error.kind() == io::ErrorKind::NotFound => true,
                Err(_) => continue,
            };
            if changed { retired.push(path.into_owned()); }
        }
        self.retire_recovery(retired.into_iter())
    }

    fn retire_recovery(&mut self, paths: impl Iterator<Item = String>) -> io::Result<()> {
        let mut operations = crate::watch_store::NativeWatchOperations::empty();
        let mut retired = Vec::new();
        for path in paths {
            let id = key(&path);
            // Reobserve a changed recovery source when its active owner settles.
            if self.defer_claimed_path(&id, false) { continue; }
            let entry = self.journal.state().entry_by_key(&id);
            if !self.pending.contains_key(&id) && entry.is_none()
                && self.journal.state().pending_by_key(&id).is_none() { continue; }
            self.unpublished.remove(id.as_str());
            if let Some(pending) = self.pending.remove(&id) { self.due.remove(&pending.deadline()); }
            operations.finish_pending(&path, None);
            retired.push(path);
        }
        if retired.is_empty() { return Ok(()); }
        self.journal.commit(false, |_| Ok(operations))?;
        for path in retired { self.journal.event_log().shared().departed(&path, false); }
        Ok(())
    }

    fn observe_file_changes_blocking(&mut self, changed: &mut ChangedRoots) -> io::Result<()> {
        if self.options.is_none() { return Ok(()); }
        // Match main's ordinary file-event path: enqueue in memory without
        // refreshing the durable inventory or advancing its USN stamp. The
        // captured burst is reconciled once at admission/recovery instead.
        // observe_root_changes has already filtered these paths by scope.
        let mut retried = HashSet::new();
        let retry_volumes = self.journal.state().has_missing_volume_blockers();
        for (id, paths) in changed {
            let Some((root, scope)) = self.roots.get(id) else { continue };
            let deep = root.deep;
            let scope = scope.clone();
            if self.settings.watch.deduplication != config::WatchDeduplication::None {
                // This fast path does not pass through the USN checkpoint's
                // invalidation. Departures already retire their exact inverse
                // index entries below; check only the remaining named changes.
                let changed: Vec<_> = paths.iter().filter(|(_, change)| change.state != PathState::Departed)
                    .map(|(path, _)| path.to_string_lossy())
                    .filter(|path| !self.catalog.is_owned(path)).collect();
                dedup::invalidate(&self.dedup, changed)?;
            }
            let mut stems = HashSet::new();
            let mut root_available = None;
            for (path, change) in paths {
                let source = path.to_string_lossy();
                if self.catalog.is_owned(&source) { continue; }
                if change.state == PathState::Departed && *root_available.get_or_insert_with(|| Path::new(&scope.root).is_dir()) {
                    // Like main's file departure, update only the named path.
                    // A missing Broker must not turn a delete into a root scan.
                    self.scan_options(deep)?.catalog_update(&self.catalog, &scope, Some(&source), CatalogUpdate::Inventory)?;
                    self.departed(&source, false, None)?;
                }
                if retry_volumes { stems.insert(crate::scan::catalog::catalog_stem(&source)); }
                self.observe_candidate_with_event(id, source.into_owned(), CandidateAdmission::Observe,
                    None, None, change.event.as_ref(), change.observation.take())?;
            }
            // Check a stem once against the inventory after this event burst.
            for stem in stems {
                self.retry_volume_peers(&scope, &stem, &mut retried)?;
            }
        }
        if self.cache_deadline.is_none() { self.arm_idle_cleanup(); }
        Ok(())
    }

    fn settled_source(&self, id: &str) -> Option<FileBaseline> {
        let before = self.catalog.observation_by_key(id)?;
        if self.pending.contains_key(id) || self.active_paths.contains_key(id)
            || self.journal.state().pending_by_key(id).is_some()
            || self.hub.claims.lock().unwrap().contains_key(id) { return None; }
        Some(before.baseline)
    }

    // USN does not pair names, and a native burst can contain a whole chain
    // of renames. Match one root's delta before inventory retires old rows.
    fn recover_renames<'a>(
        &self, volume: &str,
        old_names: impl Iterator<Item = (&'a Path, Cow<'a, str>)>,
        new_names: impl Iterator<Item = &'a Path>,
        refresh: bool,
    ) -> io::Result<()> {
        let mut sources = HashMap::new();
        for (path, id) in old_names {
            let Some(before) = self.settled_source(&id) else { continue; };
            // Snapshot before writing any destination (including name swaps).
            // Ambiguous aliases must not transfer an unrelated result.
            sources.entry(before.file_id.bytes).and_modify(|source| *source = None)
                .or_insert(Some((path, before)));
        }
        let mut filters = None;
        let mut moves = SourceMoves::new();
        for new in new_names {
            if sources.is_empty() { break; }
            let Ok(Some(now)) = watch_candidate_for_path(new, None) else { continue; };
            let Some(Some((old, before))) = sources.remove(&now.baseline.file_id.bytes) else { continue; };
            if old != new {
                self.stage_rename(old, new, &mut filters, Some((volume, before, now)), refresh, &mut moves)?;
            }
        }
        self.apply_renames(moves)
    }

    // Rename pairs within one watched scope preserve the source.
    // Transfer only settled observations. Pending downloads still need their
    // first admission under the new name.
    fn stage_rename<'a>(
        &'a self, old: &Path, new: &Path, filters: &mut Option<PathFilterScratch<'a>>,
        recovered: Option<(&str, FileBaseline, WatchCandidateRow)>, refresh: bool, moves: &mut SourceMoves,
    ) -> io::Result<()> {
        let from = key(old);
        let to = key(new);
        let Some((_, (root, scope))) = containing_root(&self.roots, &from) else { return Ok(()); };
        if !scope.contains_key(&to) || self.catalog.is_owned(&to) { return Ok(()); }
        let Some(previous) = recovered.as_ref().map(|(_, before, _)| *before)
            .or_else(|| self.settled_source(&from)) else { return Ok(()); };
        let options = self.scan_options(root.deep)?;
        if from == to {
            // Spelling changes share one catalog row, including during USN replay.
            if options.has_path_filters() && old != new {
                options.catalog_update(&self.catalog, scope, Some(&new.to_string_lossy()), CatalogUpdate::Refresh)?;
            }
            return Ok(());
        }
        // A filtered name also has a settled observation. It cannot suppress
        // admission under a name with different discovery eligibility.
        if !options.rename_preserves_filters(filters, Path::new(&scope.root), old, new, previous.size) {
            return Ok(());
        }
        let since = previous.change_usn;
        let current = if let Some((volume, _, mut row)) = recovered {
            // The directory journal reports names without pairing them. A
            // matching file ID alone could also be a new hard link.
            const RENAME: u32 = 0x1000 | 0x2000;
            const HARD_LINK_CHANGE: u32 = 0x10000;
            row.change_reasons = row.baseline.file_id.change_reasons(volume, since, row.baseline.change_usn);
            if !row.change_reasons.is_some_and(|r| r.without_close & RENAME == RENAME && r.all & HARD_LINK_CHANGE == 0) {
                return Ok(());
            }
            row
        } else {
            let Ok(Some(row)) = watch_candidate_for_path(new, Some(since)) else { return Ok(()); };
            row
        };
        if previous.content_changed(&current) { return Ok(()); }
        // USN replay already refreshes each changed path below.
        if refresh {
            options.catalog_update(&self.catalog, scope, Some(&current.path), CatalogUpdate::Inventory)?;
        }
        moves.insert(from, (to, current));
        Ok(())
    }

    fn apply_renames(&self, moves: SourceMoves) -> io::Result<()> {
        if moves.is_empty() { return Ok(()); }
        self.hub.completed_families.rename(&moves);
        let state = self.journal.state();
        let mut entries = HashMap::new();
        for (from, (to, current)) in &moves {
            self.catalog.remember_observation_by_key(None, to, &current.path, current.baseline, quiet::is_boundary(current));
            entries.extend(state.volume_entries(from, false));
            if let Some(entry) = state.entry_by_key(from).filter(|e| !e.waits_for_volume()) {
                entries.insert(Arc::from(from.as_str()), entry);
            }
        }
        entries.retain(|_, entry| entry.continuation().is_none());
        if entries.is_empty() { return Ok(()); }
        // Only settled sources move. Delete their old records before writing
        // any destination, in one WAL transaction even when names are swapped.
        let mut ops = crate::watch_store::NativeWatchOperations::retire_entries(
            entries.keys().filter(|id| moves.contains_key(id.as_ref())).map(ToString::to_string));
        let mut key = String::new();
        let mut replace = |path: &mut String| {
            crate::path_keys::path_key_into(path, &mut key);
            if let Some((_, current)) = moves.get(&key) { path.clone_from(&current.path); }
        };
        for (id, mut entry) in entries {
            let record = Arc::make_mut(&mut entry);
            if let Some((_, current)) = moves.get(id.as_ref()) {
                record.path.clone_from(&current.path);
                record.baseline = current.baseline;
            } else {
                state.forget_volume_checks(&id, false);
            }
            if let Some(payload) = &mut record.failure_payload {
                if let Some(pool) = &mut payload.volume_candidates {
                    pool.members.iter_mut().for_each(&mut replace);
                }
                let mut relocate = |group: &mut crate::event_log::TaskGroup| {
                    replace(&mut group.path);
                    group.members.iter_mut().for_each(&mut replace);
                };
                if let Some(segments) = &mut payload.segments {
                    for segment in Arc::make_mut(segments) { relocate(&mut segment.group); }
                }
                if let Some(group) = &mut payload.source_group { relocate(Arc::make_mut(group)); }
            }
            ops.put_entry(entry);
        }
        self.journal.commit(false, |_| Ok(ops))
    }

    fn observe_root_changes(&mut self, changes: &mut RootChanges) -> io::Result<()> {
        if self.settings.watch.deduplication != config::WatchDeduplication::None {
            for root in &changes.topology_roots {
                if let Some((root, _)) = self.roots.get(root) {
                    dedup::invalidate_tree(&self.dedup, &root.path.to_string_lossy())?;
                }
            }
        }
        if !self.baseline_roots.is_empty() {
            let baseline: HashMap<_, _> = changes.changed_roots
                .extract_if(|root, _| self.baseline_roots.contains(root))
                .collect();
            if !baseline.is_empty() {
                changes.topology_roots.retain(|root| !baseline.contains_key(root));
                self.checkpoint(Some(&baseline), false)?;
                if changes.changed_roots.is_empty() { return Ok(()); }
            }
        }
        let engine = Arc::clone(&self.engine);
        engine.run_watch_stage("watch_directory", || {
            {
                // Reuse matcher scratch only for this notification batch.
                let mut filters = None;
                let mut moves = SourceMoves::new();
                for (id, paths) in &changes.changed_roots {
                    let mut pairs = paths.iter().filter_map(|(path, change)| match &change.event {
                        Some(CandidateEvent::Moved(old)) if change.state != PathState::Dependency => Some((old, path)),
                        _ => None,
                    }).peekable();
                    if pairs.peek().is_none() { continue; }
                    // If a source was also a destination, following single
                    // pairs can overwrite a blocker before its final move.
                    if pairs.clone().any(|(old, _)| paths.get(old).is_some_and(|v|
                        matches!(v.event, Some(CandidateEvent::Moved(_))))) {
                        let Some((root, _)) = self.roots.get(id) else { continue; };
                        let Ok(volume) = filesystem::watch_volume_device(&root.path) else { continue; };
                        self.recover_renames(&volume,
                            pairs.clone().map(|(old, _)| (old.as_path(), Cow::Owned(key(old)))),
                            pairs.map(|(_, new)| new.as_path()), true)?;
                    } else {
                        for (old, path) in pairs {
                            self.stage_rename(old, path, &mut filters, None, true, &mut moves)?;
                        }
                    }
                }
                self.apply_renames(moves)?;
            }
            for (id, paths) in &changes.changed_roots {
                if let Some((_, scope)) = self.roots.get(id) {
                    let baselines = self.catalog.generated_baselines(scope, Some(paths.keys().map(PathBuf::as_path)));
                    let invalid = self.validate_generated_sources(scope, baselines)?;
                    self.retire_recovery(invalid.into_iter())?;
                    self.invalidate_recovery(paths.keys().map(|p| p.to_string_lossy()))?;
                }
            }
            self.retire_dependency_observers();
            // Filtering the last dependency path must not discard an
            // independent topology notification in the same burst.
            changes.changed_roots.retain(|id, paths| {
                let Some((_, scope)) = self.roots.get(id) else { return false };
                if paths.is_empty() { return true; }
                paths.retain(|path, _| scope.contains(&path.to_string_lossy()));
                !paths.is_empty() || changes.topology_roots.contains(id)
            });
            if changes.needs_checkpoint(|id, path| {
                self.roots.get(id).is_some_and(|(_, scope)| {
                    self.catalog.path_is_directory(scope, &path.to_string_lossy()) == Some(false)
                })
            }) {
                self.checkpoint_blocking(Some(&changes.changed_roots), false)
            } else {
                self.observe_file_changes_blocking(&mut changes.changed_roots)
            }
        })?
    }

    fn checkpoint(&mut self, changed: Option<&ChangedRoots>, startup: bool) -> io::Result<()> {
        let engine = Arc::clone(&self.engine);
        engine.run_watch_stage("watch_usn_checkpoint", || {
            self.checkpoint_blocking(changed, startup)
        })?
    }

    fn checkpoint_blocking(&mut self, changed: Option<&ChangedRoots>, startup: bool) -> io::Result<()> {
        if self.options.is_none() || (!self.enabled() && !self.resuming) { return Ok(()); }
        use rayon::prelude::*;
        let mut groups: HashMap<String, (u64, i64, i64, Vec<NativeDiscoveryScope>)> =
            HashMap::new();
        let mut probes = Vec::new();
        let mut reopened = HashSet::new();
        'roots: for (id, (root, scope)) in self.roots.iter()
            .filter(|(id, _)| changed.is_none_or(|roots| roots.contains_key(*id)))
        {
            let reopening = !startup && !self.available_roots.contains(id);
            if reopening {
                let mut unavailable = None;
                for (_, directory) in root.directories() {
                    match filesystem::WatchMount::query(directory) {
                        Ok(filesystem::WatchMount::Supported(_)) => {}
                        Ok(filesystem::WatchMount::Unsupported(_)) => {
                            // Only reload can confirm the current rule under the
                            // shared file lock and retire its work and observers.
                            self.hub.queue_reload(None);
                            continue 'roots;
                        }
                        Err(error) => unavailable = Some(error),
                    }
                }
                if let Some(error) = unavailable {
                    self.root_observers.remove(id);
                    self.journal.log(history!("watch_root_unavailable", root: root.path, error: error.to_string()));
                    continue;
                }
            }
            if !root.path.is_dir() {
                self.available_roots.remove(id);
                if self.settings.watch.deduplication != config::WatchDeduplication::None {
                    dedup::invalidate_tree(&self.dedup, &scope.root)?;
                }
                continue;
            }
            if reopening || startup {
                if reopening { reopened.insert(id.clone()); }
                self.available_roots.insert(id.clone());
            }
            // Use the same directory generation to validate and publish this
            // cursor. A rename may replace its path while recovery is running.
            let (identity, volume) = filesystem::watch_root_checkpoint(Path::new(&scope.root));
            probes.push((id.clone(), root.clone(), scope.clone(), identity, volume));
        }
        // Mount aliases share one checkpoint boundary per physical volume.
        let volumes: HashSet<_> = probes.iter()
            .filter_map(|(_, _, _, _, volume)| volume.as_deref().ok()).collect();
        let state = self.journal.state();
        let volume_cursors: HashMap<_, _> = volumes.into_par_iter()
            .map(|volume| {
                let current = filesystem::watch_volume_cursor(volume).map_err(Arc::new);
                (volume.to_owned(), (current, state.watch_cursor(volume)))
            })
            .collect();
        if self.settings.watch.deduplication != config::WatchDeduplication::None {
            let stamps = probes.iter().map(|(_, _, scope, _, volume)| {
                let stamp = volume.as_ref().ok().and_then(|volume|
                    volume_cursors.get(volume).and_then(|(cursor, _)| cursor.as_ref().ok()).map(|(journal, _)| (volume.clone(), *journal)))
                    .unwrap_or_default();
                (scope.key().to_owned(), stamp.0, stamp.1)
            }).collect::<Vec<_>>();
            if self.dedup.lock().unwrap().reconcile_journals(&stamps)? {
                self.hub.update(|signals| signals.dedup_rebuild = true);
            }
        }
        if !self.recovery_ids.is_empty() {
            let mounted_roots: HashMap<_, _> = probes.iter()
                .map(|(id, _, _, _, volume)| (id.as_str(), volume.as_deref().ok())).collect();
            // Retire cached directory IDs when a root goes offline or changes volumes.
            // Roots outside this checkpoint keep their last observed availability.
            self.recovery_ids.retain(|volume, cache| {
                cache.roots.keys().all(|root| {
                    self.available_roots.contains(root)
                        && mounted_roots.get(root.as_str()).is_none_or(|current| *current == Some(volume.as_str()))
                })
            });
            crate::collections::trim_map(&mut self.recovery_ids);
        }
        let probes = probes.into_iter().map(|(id, root, scope, identity, volume)| {
            let current = volume.map_err(Arc::new).and_then(|volume| {
                volume_cursors[volume.as_str()].0.clone().map(|(journal, end)| (volume, journal, end))
            });
            let cached = identity.and_then(|identity| self.catalog.cursor(&scope, identity));
            // Only roots with a trusted cursor can consume a replay. A new
            // root must not widen a sibling's range before its own inventory.
            let replay = match (&current, &cached) {
                (Ok((volume, journal, end)), Some((old_volume, old_journal, old_end)))
                    if root.scanned && volume == old_volume && journal == old_journal
                        && (1..=*end).contains(old_end) =>
                {
                    let start = volume_cursors[volume.as_str()].1
                        .filter(|(saved_journal, next)| saved_journal == journal && (0..=*end).contains(next))
                        .map_or(*old_end, |(_, next)| (*old_end).min(next));
                    let (_, first, _, scopes) = groups.entry(volume.clone())
                        .or_insert_with(|| (*journal, start, *end, Vec::new()));
                    *first = (*first).min(start);
                    scopes.push(scope.clone());
                    true
                }
                _ => false,
            };
            (id, root, scope, identity, current, cached, replay)
        }).collect::<Vec<_>>();
        if !self.resuming && !reopened.is_empty() {
            // A returning root can have durable work with the same inventory
            // and no USN delta. Resume only the affected ownership scopes.
            self.recover_pending(Some(&reopened))?;
            self.retry_missing_volumes(Some(&reopened))?;
            let passwords = self.passwords.snapshot();
            self.retry_password_failures(&passwords, Some(&reopened), "password_retry")?;
        }
        let jobs: Vec<_> = groups.into_iter().map(|(volume, range)| {
            let cache = self.recovery_ids.remove(&volume).unwrap_or_default();
            (volume, range, cache)
        }).collect();
        let catalog = &self.catalog;
        let roots = &self.roots;
        let recovered: Vec<_> = jobs.into_par_iter().map(|(volume, (journal, start, end, scopes), mut cache)| {
            let changed = catalog
                .recover_changes(&scopes, &volume, journal, start, end, &mut cache)
                .map(|paths| {
                    // One volume replay serves several disjoint configured scopes.
                    let mut routed = HashMap::<String, Vec<_>>::new();
                    for (path, path_id) in paths {
                        let Some((root, _)) = containing_root(roots, &path_id) else { continue; };
                        if let Some(changes) = routed.get_mut(root) { changes.push((path, path_id)); }
                        else { routed.insert(root.clone(), vec![(path, path_id)]); }
                    }
                    for changes in routed.values_mut() {
                        changes.sort_unstable_by_key(|(path, _)| path.len());
                    }
                    routed
                });
            (volume, changed, cache)
        }).collect();
        let mut ranges = HashMap::with_capacity(recovered.len());
        for (volume, changed, cache) in recovered {
            if !cache.roots.is_empty() {
                self.recovery_ids.insert(volume.clone(), cache);
            }
            ranges.insert(volume, changed);
        }
        let mut marks = HashSet::new();
        let mut admitted = HashSet::new();
        let mut retried = HashSet::new();
        let retry_volumes = self.journal.state().has_missing_volume_blockers();
        let mut cursors = Vec::new();
        let mut failures = HashSet::new();
        let mut baseline_count = 0;
        for (id, root, scope, identity, current, cached, replay) in probes {
            let baseline = self.resuming || self.baseline_roots.contains(&id);
            let mut removed = Vec::new();
            let update = if baseline { CatalogUpdate::Adopt } else { CatalogUpdate::Refresh };
            let mut refresh = |options: &NativeDirectoryScanOptions, catalog: &NativeWatchCatalog, path: Option<&str>| {
                options.catalog_update(catalog, &scope, path, update).map(|(errors, arrivals, mut departed)| {
                    removed.append(&mut departed);
                    (errors, arrivals)
                })
            };
            let range = current.as_ref().ok().filter(|_| replay).and_then(|(volume, _, _)| {
                Some((volume, ranges.get(volume)?.as_ref().ok()?))
            });
            baseline_count += usize::from(baseline);
            let named_changes = changed.and_then(|roots| roots.get(&id));
            let mut paths = Vec::new();
            let mut errors = Vec::new();
            if let Some((volume, changes)) = range {
                let mut covered = HashSet::new();
                let mut full_refresh = false;
                // A directory notification can arrive before its USN record
                // becomes readable. Visit both sources through the same catalog.
                let mut named = named_changes.into_iter().flat_map(PathChanges::keys).collect::<Vec<_>>();
                named.sort_unstable_by_key(|path| path.as_os_str().len());
                let recovered = changes.get(&id).map_or(&[][..], Vec::as_slice);
                if !baseline && recovered.len() > 1 {
                    self.recover_renames(volume,
                        recovered.iter().map(|(path, id)| (Path::new(path), Cow::Borrowed(id.as_str()))),
                        recovered.iter().map(|(path, _)| Path::new(path)), false)?;
                }
                let recovered = recovered.iter().map(|(path, id)| {
                    (std::borrow::Cow::Borrowed(path.as_str()), std::borrow::Cow::Borrowed(id.as_str()))
                });
                let named = named.into_iter().map(|path| {
                    let path = path.to_string_lossy();
                    let id = crate::path_keys::path_key(&path);
                    (path, std::borrow::Cow::Owned(id))
                }).filter(|(_, id)| scope.contains_key(id));
                for (path, path_id) in recovered.chain(named) {
                    let path = path.as_ref();
                    if covered.contains(path_id.as_ref()) {
                        continue;
                    }
                    if self.catalog.is_owned(path) {
                        continue;
                    }
                    let metadata = fs::metadata(path);
                    let missing = metadata.as_ref().is_err_and(missing_path);
                    let recursive_departure =
                        missing && self.catalog.path_is_directory(&scope, path).unwrap_or(true);
                    if !full_refresh && !crate::path_keys::path_ancestors(path_id.as_ref())
                        .skip(1).any(|parent| covered.contains(parent)) {
                        let options = self.scan_options(root.deep)?;
                        match collect_catalog_arrivals(refresh(options, &self.catalog, Some(path)), &mut paths) {
                            Ok(()) => {}
                            Err(reason) => {
                                full_refresh = true;
                                match refresh(options, &self.catalog, None) {
                                    Ok((failed, mut arrivals)) => {
                                        errors = failed;
                                        paths.append(&mut arrivals);
                                        self.journal.log(history!("catalog_rebuilt", root: root.path,
                                            reason: reason, errors: errors));
                                    }
                                    Err(error) => {
                                        self.journal.log(history!("filesystem_scan_failed", path: root.path,
                                            error: error.to_string(), reason: reason));
                                        errors.push(("scan".into(), root.path.to_string_lossy().into_owned(), error.to_string()));
                                    }
                                }
                            }
                        }
                    }
                    covered.insert(path_id);
                    if missing {
                        self.departed(path, recursive_departure, None)?;
                    }
                    if !baseline && (missing || metadata.is_ok_and(|metadata| metadata.is_file())) {
                        paths.push(path.to_owned());
                    }
                }
            } else {
                // A normal live refresh reports arrivals even without a trusted
                // cursor. Startup with no prior cursor adopts inventory quietly.
                let options = self.scan_options(root.deep)?;
                let scan = if baseline || !startup || cached.is_some() {
                    refresh(options, &self.catalog, None)
                } else {
                    options.catalog_update(&self.catalog, &scope, None, CatalogUpdate::Inventory)
                        .map(|(errors, arrivals, _)| (errors, arrivals))
                };
                match scan {
                    Ok((failures, arrivals)) => {
                        errors = failures;
                        paths = arrivals;
                    }
                    Err(error) => {
                        self.journal.log(history!("filesystem_scan_failed", path: root.path, error: error.to_string()));
                        if let Ok((volume, _, _)) = current {
                            failures.insert(volume);
                        }
                        continue;
                    }
                }
                self.journal
                    .log(history!("catalog_rebuilt", root: root.path, errors: errors));
                // The catalog compares size and timestamps. Named notifications
                // can also report a replacement or overwrite with identical metadata.
                if let Some(changes) = named_changes {
                    for path in changes.keys() {
                        let path = path.to_string_lossy();
                        if !scope.contains(&path) || self.catalog.is_owned(&path) {
                            continue;
                        }
                        match fs::metadata(path.as_ref()) {
                            Ok(metadata) if metadata.is_file() && !baseline => paths.push(path.into_owned()),
                            Err(error) if missing_path(&error) => {
                                self.departed(&path, true, None)?;
                                if !baseline { paths.push(path.into_owned()); }
                            }
                            _ => {}
                        }
                    }
                }
            }
            // An overflow or a directory-only notification may have no
            // individual removal names. Use the same catalog delta as the WAL.
            for member in removed {
                if recorded_file_is_absent(&member) { self.departed(&member, false, None)?; }
            }
            if self.settings.watch.deduplication != config::WatchDeduplication::None {
                if baseline {
                    // Resume deliberately absorbs offline changes rather than
                    // returning arrivals. Retire stale indexed inputs once at
                    // that same scope boundary, without rehashing live ones.
                    dedup::invalidate_tree(&self.dedup, &scope.root)?;
                } else {
                    dedup::invalidate(&self.dedup, paths.iter().map(String::as_str))?;
                }
            }
            let recovered_paths = paths.len();
            if !root.scanned {
                if !baseline { paths.extend(self.catalog.candidate_paths(&scope)); }
                // The initial scan records a completed directory enumeration.
                // It has its own durable candidate barrier below, even when
                // the USN cursor is temporarily unavailable.
                if errors.is_empty() {
                    marks.insert(id.clone());
                }
            }
            let mut stems = HashSet::new();
            for (index, path) in paths.into_iter().enumerate() {
                let path_id = key(&path);
                // Initial inventory is not an explicit retry. Only paths
                // reported by startup recovery bypass an interrupted entry.
                let admission = if startup && index < recovered_paths {
                    // A blocker belongs to its recorded file generation. Let
                    // ordinary observation reject unchanged failures only after
                    // checking identity; a replaced parent can reuse every name.
                    if self.catalog.observation_by_key(&path_id).is_some()
                        || self.journal.state().entry_by_key(&path_id).is_some_and(|entry| {
                            entry.waits_for_retry() || has_segment_receipts(&entry)
                        })
                    {
                        CandidateAdmission::Observe
                    } else { CandidateAdmission::ExplicitRetry }
                } else {
                    CandidateAdmission::Observe
                };
                if !admitted.insert(path_id) { continue; }
                if retry_volumes { stems.insert(crate::scan::catalog::catalog_stem(&path)); }
                let event = named_changes.and_then(|changes| changes.get(Path::new(&path))).and_then(|change| change.event.as_ref());
                self.observe_candidate_with_event(&id, path, admission,
                    None, None, Some(event.unwrap_or(&CandidateEvent::Business(
                        if index >= recovered_paths { "initial_scan" }
                        else if startup { "startup_usn_recovery" } else { "usn_recovery" }))), None)?;
            }
            for stem in stems {
                self.retry_volume_peers(&scope, &stem, &mut retried)?;
            }
            match (current, identity) {
                (Ok((volume, journal, end)), Some(identity)) if errors.is_empty() => {
                    let changed = cached.as_ref().is_none_or(|(old_volume, old_journal, old_end)| {
                        (old_volume, *old_journal, *old_end) != (&volume, journal, end)
                    });
                    cursors.push((baseline.then_some(id), changed.then_some((scope, identity)), volume, journal, end));
                }
                (Ok((volume, _, _)), _) => { failures.insert(volume); }
                (Err(error), _) => {
                    if self.resuming { return Err(io::Error::new(error.kind(), error.to_string())); }
                    self.journal.log(history!("usn_cursor_unavailable", root: root.path, error: error.to_string()));
                },
            }
        }
        if self.resuming && !failures.is_empty() {
            return Err(io::Error::other("Cannot establish the resumed Watch baseline"));
        }
        // Every root on a volume was scanned against the same queried end.
        // A single failed root blocks publication for that entire volume.
        let operations = volume_cursors.into_iter().filter_map(|(volume, (current, saved))| {
            let cursor = current.ok()?;
            (saved != Some(cursor) && !failures.contains(&volume)).then_some((volume, cursor))
        }).collect();
        // Recovery/admission owns the durable cursor, never ordinary file
        // notifications. Publish candidates and cursor in one transaction.
        self.persist_candidates(operations, true)?;
        let mut baselined = HashSet::new();
        for (baseline, changed, volume, journal, end) in cursors {
            if failures.contains(&volume) { continue; }
            if let Some((scope, identity)) = changed {
                self.catalog.set_cursor(&scope, identity, volume, journal, end);
            }
            baselined.extend(baseline);
        }
        if !marks.is_empty() {
            // Candidate/cursor durability above is mandatory. This separate
            // user configuration marker must not stop unrelated roots.
            let marked = (|| -> io::Result<Vec<PathBuf>> {
                let _lock = FileMutex::lock(&self.root_file, ROOTS_LOCK)?;
                let mut latest = read_root_records(&self.root_file)?;
                let mut dirty = false;
                let mut matched = Vec::new();
                for root in &mut latest {
                    let id = root_key(&root.path);
                    if root.enabled && marks.contains(&id) {
                        if let Some((current, _)) = self.roots.get_mut(&id) {
                            if root.same_policy(current) {
                                dirty |= !root.scanned;
                                root.scanned = true;
                                matched.push(id);
                            }
                        }
                    }
                }
                if dirty {
                    write_roots(&self.root_file, &latest)?;
                }
                let roots = matched.iter().filter_map(|id| {
                    let (current, _) = self.roots.get_mut(id)?;
                    current.scanned = true;
                    Some(current.path.clone())
                }).collect();
                Ok(roots)
            })();
            match marked {
                Ok(roots) => self.journal.log(history!("initial_scan_completed", roots: roots)),
                Err(error) => self.journal.log(history!("scheduler_error", error: error.to_string())),
            }
        }
        if startup || !admitted.is_empty() {
            self.journal.log(history!(if startup { "usn_startup_recovered" } else { "usn_checkpoint" },
                changed: admitted.len(), queued: self.pending.len()),
            );
        }
        if !baselined.is_empty() {
            self.catalog.flush()?;
            let pending = self.baseline_roots.difference(&baselined).cloned().collect();
            // Only an already-enabled scheduler publishes partial root recovery.
            // Explicit resume publishes intent once its complete barrier finishes.
            if self.enabled() { Self::persist_baseline(&self.journal, &pending)?; }
            self.baseline_roots = pending;
        }
        self.catalog.commit(false);
        if let Some(error) = self.catalog.error() {
            if baseline_count != 0 { return Err(io::Error::other(error)); }
            self.journal.log(history!("catalog_persistence_failed", error: error));
        }
        if baselined.len() != baseline_count {
            return Err(io::Error::other("Cannot establish the resumed Watch baseline"));
        }
        Ok(())
    }

    fn retire_missing_entries(&self, path_key: Option<&str>, recursive: bool, departed_admissions: Vec<String>) -> io::Result<()> {
        let mut available = HashMap::new();
        let mut missing = self
            .journal
            .state()
            .entries_in_scope(path_key, recursive)
            .into_iter()
            .filter_map(|(id, entry)| {
                if self.claimed_continuation(&entry, &id) { return None; }
                let root = containing_root(&self.roots, &id)
                    .map(|(_, (root, _))| &root.path)
                    .or_else(|| {
                        let source = entry.failure_payload.as_ref()?.source_input_root.as_deref()?;
                        self.roots
                            .get(&root_key(source))
                            .map(|(root, _)| &root.path)
                    })?;
                (*available.entry(root).or_insert_with(|| root.is_dir())
                    && recorded_file_is_absent(&entry.path))
                .then_some((id, entry, root))
            })
            .collect::<Vec<_>>();
        if missing.is_empty() && departed_admissions.is_empty() {
            return Ok(());
        }
        // A volume can disappear during the probe. Keep its durable blockers.
        available.clear();
        self.journal.commit(false, |state| {
            missing.retain(|(_, _, root)| *available.entry(root).or_insert_with(|| root.is_dir()));
            Ok(state.departure_operations(missing.into_iter().map(|(key, entry, _)| (key, entry)), departed_admissions))
        })
    }

    fn claimed_continuation(&self, entry: &crate::watch_store::EntryRecord, key: &str) -> bool {
        entry.continuation().is_some()
            && (self.active_paths.contains_key(key) || self.hub.claims.lock().unwrap().contains_key(key))
    }

    fn content_changed(&self, key: &str, sealed_empty: bool) {
        self.catalog.content_changed(key, sealed_empty, |root| {
            self.roots.get(root).is_some_and(|(_, scope)| scope.contains_key(key))
        });
    }

    // A content write and a departure end the same source lifetime. Only
    // actual members can retire a result, even after a filename change.
    fn invalidate_member(&mut self, id: &str, recursive: bool, arriving: Option<&quiet::Activity>) -> io::Result<()> {
        let mut heads = self.hub.completed_families.invalidate(id, recursive);
        let state = self.journal.state();
        let mut retired = Vec::new();
        for (name, entry) in state.volume_entries(id, recursive) {
            if name.as_ref() == id || (recursive && is_path_under(&name, id)) { continue; }
            // Multi-segment carriers own successful sibling checkpoints.
            // Existing per-segment recovery revalidates the affected input.
            if entry.continuation().is_some() || entry.segments().is_some() {
                state.forget_volume_checks(&name, false);
                if arriving.is_none() { heads.insert(name); }
                continue;
            }
            retired.push(name.to_string());
            heads.insert(name);
        }
        if !retired.is_empty() {
            self.journal.commit(false, |_| Ok(crate::watch_store::NativeWatchOperations::retire_entries(retired)))?;
        }
        for head in heads {
            if let Some(quiet) = arriving {
                // An open writer gates the retry, including an embedded head.
                quiet.retry_head(Path::new(head.as_ref()));
            } else if !self.pending.contains_key(head.as_ref()) {
                let Some((root, _)) = containing_root(&self.roots, &head) else { continue; };
                self.observe_candidate_with_event(&root.clone(), head.to_string(), CandidateAdmission::VolumeRetry,
                    None, None, Some(&CandidateEvent::Business("volume_departed")), None)?;
            }
        }
        Ok(())
    }

    fn departed(&mut self, path: &str, recursive: bool, detached_admission: Option<&str>) -> io::Result<()> {
        if self.settings.watch.deduplication != config::WatchDeduplication::None {
            if recursive { dedup::invalidate_tree(&self.dedup, path)?; }
            else { dedup::invalidate(&self.dedup, [path])?; }
        }
        let path_key = key(path);
        if !recursive { self.defer_claimed_path(&path_key, true); }
        self.candidate_diagnostics.retire_path(&path_key, recursive);
        self.journal.state().forget_volume_checks(&path_key, recursive);
        let mut available = HashMap::new();
        let mut is_missing = |pending: &Pending| {
            recorded_file_is_absent(&pending.candidate.path)
                && self
                    .roots
                    .get(&pending.root)
                    .is_some_and(|(root, _)| *available.entry(&root.path).or_insert_with(|| root.path.is_dir()))
        };
        let mut departed_admissions = Vec::new();
        let mut retire = |id: String, pending: Pending| {
            self.due.remove(&pending.deadline());
            self.unpublished.remove(id.as_str());
            departed_admissions.push(id);
        };
        if recursive {
            for (id, pending) in self.pending.extract_if(|key, pending| {
                (key == &path_key || is_path_under(key, &path_key)) && is_missing(pending)
            }) {
                retire(id, pending);
            }
        } else if self.pending.get(&path_key).is_some_and(is_missing) {
            let (id, pending) = self.pending.remove_entry(&path_key).unwrap();
            retire(id, pending);
        }
        if !departed_admissions.is_empty() { crate::collections::trim_map(&mut self.pending); }
        departed_admissions.extend(detached_admission.map(str::to_owned));
        if !departed_admissions.is_empty() {
            let claims = self.hub.claims.lock().unwrap();
            departed_admissions.retain(|id| !self.active_paths.contains_key(id.as_str()) && !claims.contains_key(id));
        }
        self.journal.event_log().shared().departed(path, recursive);
        self.catalog.forget_missing_observation(path, recursive);
        self.retire_missing_entries(Some(&path_key), recursive, departed_admissions)?;
        self.invalidate_member(&path_key, recursive, None)
    }

    #[cfg(test)]
    fn enqueue(&mut self, root_id: &str, path: String, admission: CandidateAdmission) -> io::Result<()> {
        let event = match admission {
            CandidateAdmission::PasswordRetry => Some(CandidateEvent::Business("password_retry")),
            CandidateAdmission::CrashRecovery => Some(CandidateEvent::Business("crash_recovery")),
            _ => None,
        };
        self.observe_candidate_with_event(root_id, path, admission, None, None, event.as_ref(), None)
    }

    fn defer_claimed_path(&mut self, id: &str, removed: bool) -> bool {
        self.defer_change(id, |change| change.removed |= removed)
    }

    fn defer_change(&mut self, id: &str, update: impl FnOnce(&mut DeferredChange)) -> bool {
        // One observation suffices. Release re-enters admission and hands
        // it to any remaining consumer before it can be scheduled again.
        let owner = self.active_paths.get(id).cloned().or_else(||
            self.hub.claims.lock().unwrap().get(id)?.iter().next().cloned());
        let Some(owner) = owner else { return false; };
        if let Some(active) = self.active.get_mut(owner.as_ref()) {
            if let Some(change) = active.dirty.get_mut(id) {
                update(change);
            } else {
                let mut change = DeferredChange::default();
                update(&mut change);
                active.dirty.insert(id.to_owned(), change);
            }
        }
        true
    }

    // A peer can leave pending before preflight reports the stale plan.
    // Route the dependency to its current owner, including successive claims.
    fn retain_retry_heads(&mut self, id: &str, heads: quiet::RetryHeads, head: Option<&Path>) {
        let head = head.filter(|path| key(path) != id);
        if heads.is_empty() && head.is_none() { return; }
        let update = |target: &mut quiet::RetryHeads| {
            target.merge(heads);
            if let Some(path) = head { target.insert(path); }
        };
        if let Some(pending) = self.pending.get(id) {
            pending.quiet.update_retry_heads(update);
        } else {
            self.defer_change(id, |change| update(&mut change.heads));
        }
    }

    fn observe_candidate_with_event(
        &mut self, root_id: &str, path: String, admission: CandidateAdmission,
        recovery: Option<Arc<Recovery>>, captured: Option<&WatchCandidateRow>,
        event: Option<&CandidateEvent>, capture: Option<Box<CapturedPath>>,
    ) -> io::Result<()> {
        let Some((_, scope)) = self.roots.get(root_id) else {
            return Ok(());
        };
        let lexical_key = crate::path_keys::path_key(&path);
        if !recovery.as_ref().map_or(scope, |recovery| &recovery.scope).contains_key(&lexical_key) {
            return Ok(());
        }
        let id = key(&path);
        if recovery.is_none()
            && active_outputs::covers_key(&self.journal.state().outputs, &id)
        {
            return Ok(());
        }
        let returned = matches!(event, Some(CandidateEvent::Removed));
        if self.defer_claimed_path(&id, returned) { return Ok(()); }
        let previous = self.catalog.observation_by_key(&lexical_key);
        let blocked = self.journal.state().entry_by_key(&id);
        let interrupted = blocked
            .as_ref()
            .filter(|entry| entry.status == EntryStatus::Interrupted);
        let baseline = interrupted
            .map(|entry| entry.baseline.change_usn)
            .or_else(|| self.pending.get(&id).map(|entry| entry.candidate.baseline.change_usn))
            .or_else(|| captured.map(|value| value.baseline.change_usn))
            .or_else(|| previous.as_ref().map(|value| value.baseline.change_usn))
            .or_else(|| blocked.as_ref().map(|value| value.baseline.change_usn));
        // Pending and active inputs already hold their registered activity.
        // The native capture owns the same tracker as its observation.
        let (activity, observation) = match capture {
            Some(pair) if pair.0.key().as_ref() == id => (pair.0, Some(pair.1)),
            _ => (self.hub.activities.bind(&id, || previous.clone()), None),
        };
        // A coalesced capture can cover a shorter USN interval than the
        // scheduler's saved observation. Re-read only when that interval is
        // needed to classify the change against the older generation.
        let current = match observation.filter(|observation| {
            observation.since_usn.unwrap_or(0) == baseline.unwrap_or(0)
                || baseline == Some(observation.candidate.baseline.change_usn)
        }) {
            Some(observation) => Ok((Some(observation.candidate), observation.now, observation.at)),
            None => activity.probe(Path::new(&path), baseline),
        };
        let (candidate, observed_now, observed_at) = match current {
            Ok((Some(candidate), now, at)) => (candidate, now, at),
            Ok((None, _, _)) => {
                self.candidate_diagnostics.log_unobservable(
                    &self.journal, admission_now(), &id, &path);
                return Ok(());
            }
            Err(error) if missing_path(&error) => {
                self.candidate_diagnostics.retire_path(&id, false);
                return Ok(());
            }
            Err(error) => {
                self.candidate_diagnostics.log_observation(
                    &self.journal, admission_now(), &id, &path, &error, event);
                return Ok(());
            }
        };
        // Workers can acquire a sibling while the filesystem probe runs.
        if self.defer_claimed_path(&id, returned) { return Ok(()); }
        if recovery.is_some() && blocked.as_ref().is_some_and(|before|
            before.baseline.source_changed(&candidate)) {
            self.retire_recovery(std::iter::once(path))?;
            return Ok(());
        }
        let blocked_unchanged = !returned && blocked.as_ref().is_some_and(|before| !before.baseline.content_changed(&candidate));
        let unchanged = !returned && self.pending.get(&id).map(|entry| &entry.candidate)
            .or(captured).map(|row| &row.baseline)
            .or_else(|| previous.as_ref().map(|entry| &entry.baseline))
            .map_or(blocked_unchanged, |before| !before.content_changed(&candidate));
        let boundary = quiet::is_boundary(&candidate);
        let force = !matches!(admission, CandidateAdmission::Observe | CandidateAdmission::QueuedRecovery);
        if (admission != CandidateAdmission::ExplicitRetry && interrupted.is_some() && blocked_unchanged)
            || (admission == CandidateAdmission::Observe && (unchanged || blocked_unchanged))
        {
            if let Some(before) = blocked.filter(|before| {
                blocked_unchanged
                    && before.baseline != candidate.baseline
            }) {
                let key = id.as_str();
                let mtime = candidate.baseline.mtime;
                let change_usn = candidate.baseline.change_usn;
                self.journal.commit(false, move |state| {
                    Ok(state.refresh_entry_observation(key, &before, mtime, change_usn))
                })?;
            }
            if recovery.is_none()
                && previous.as_ref().map_or(captured.is_some(), |previous| {
                    previous.baseline != candidate.baseline
                })
            {
                self.catalog.remember_observation_by_key(Some(root_id), &lexical_key, &candidate.path, candidate.baseline, boundary);
            }
            if let Some(pending) = self.pending.get_mut(&id) {
                let now = admission_now();
                if boundary && baseline != Some(candidate.baseline.change_usn) {
                    pending.quiet.metadata(&candidate, observed_now);
                    // CLOSE is a useful hint only if a writer hasn't reopened
                    // the file. Keep short existing waits on their cadence.
                    if pending.busy_retry.close_can_accelerate(pending.due, now)
                        && admission_readable(&candidate.path).unwrap_or(false)
                    {
                        self.due.remove(&pending.deadline());
                        pending.quiet.accelerate(observed_now, now);
                        pending.due = now;
                        pending.busy_retry = BusyRetry::default();
                        if !self.active_paths.contains_key(id.as_str())
                            && !self.hub.claims.lock().unwrap().contains_key(&id)
                        {
                            self.due.insert(pending.deadline());
                        }
                    }
                }
                if pending.candidate.baseline != candidate.baseline {
                    self.unpublished.insert(pending.quiet.key());
                    pending.candidate = candidate;
                }
            }
            return Ok(());
        }
        if !unchanged {
            self.content_changed(&lexical_key, false);
            // A writer may still be replacing the peer in place. Preserve
            // its heads until either new content or a sealed empty file.
            if candidate.baseline.size != 0 && (returned || previous.is_some() || captured.is_some() || blocked.is_some()) {
                self.invalidate_member(&id, false, Some(&activity))?;
            }
        }
        // Retire blockers from the replaced generation before peer recovery
        // can invalidate that old input and discard this new pending arrival.
        if let Some(retired) = interrupted.or_else(|| blocked.as_ref().filter(|before|
            !blocked_unchanged && (returned || !may_append(before, &candidate)))) {
            self.journal.commit(false, |state| {
                Ok(if state.entry_by_key(&id).is_some_and(|current| Arc::ptr_eq(retired, &current)) {
                    crate::watch_store::NativeWatchOperations::retire_entries(std::iter::once(id.clone()))
                } else {
                    crate::watch_store::NativeWatchOperations::empty()
                })
            })?;
        }
        let prior = self.pending.remove(&id);
        let became_active = prior.is_none();
        let new_identity = returned || prior.as_ref().map(|old| &old.candidate.baseline)
            .or_else(|| previous.as_ref().map(|old| &old.baseline))
            .or_else(|| captured.map(|old| &old.baseline))
            .is_some_and(|old| old.replaced_or_truncated(&candidate.baseline));
        let busy_retry = prior.map_or_else(BusyRetry::default, |old| {
            self.due.remove(&old.deadline());
            if new_identity { BusyRetry::default() } else { old.busy_retry }
        });
        let quiet = activity;
        let retry_unchanged = became_active && match admission {
            CandidateAdmission::PasswordRetry => blocked_unchanged,
            CandidateAdmission::QueuedRecovery | CandidateAdmission::CrashRecovery
            | CandidateAdmission::VolumeRetry => unchanged,
            _ => false,
        };
        // Force admission of a stable head when a peer arrives, without
        // learning a write interval from that unchanged input. An already
        // pending candidate keeps main's explicit content observation.
        let forced_content_change = if !force {
            None
        } else if !became_active {
            Some(true)
        } else if unchanged {
            Some(false)
        } else {
            None
        };
        let (due, quiet_seconds) = quiet.content_deadline(
            &candidate, observed_now, observed_at, new_identity, retry_unchanged, forced_content_change,
        );
        // Keep the queue itself behind the sharing retry. Otherwise every
        // intervening write can schedule a wake just to postpone this input.
        let due = busy_retry.deadline(due);
        if recovery.is_none() {
            self.catalog.remember_observation_by_key(Some(root_id), &lexical_key, &candidate.path, candidate.baseline, boundary);
        }
        if became_active {
            self.journal.log(history!("candidate_active", path: candidate.path, force: force,
                event_type: event.map_or("unknown", CandidateEvent::kind),
                src_path: event.map_or_else(|| "".into(), CandidateEvent::source),
                size: candidate.baseline.size, mtime: candidate.baseline.mtime,
                quiet_seconds: quiet_seconds, pending: self.pending.len() + 1,));
        }
        self.due.insert((due, quiet.key()));
        self.unpublished.insert(quiet.key());
        self.pending.insert(
            id,
            Pending {
                busy_retry,
                root: root_id.to_owned(),
                candidate,
                quiet,
                due,
                force,
                recovery,
            },
        );
        self.cache_deadline = None;
        Ok(())
    }

    fn persist_candidates(
        &mut self,
        cursors: BTreeMap<String, crate::watch_store::Cursor>,
        durable: bool,
    ) -> io::Result<()> {
        self.persist_candidates_and_retire(cursors, durable, None, &[])
    }

    fn persist_candidates_and_retire(
        &mut self,
        cursors: BTreeMap<String, crate::watch_store::Cursor>,
        durable: bool,
        retire: Option<&str>,
        prepared: &[(String, Pending)],
    ) -> io::Result<()> {
        if self.unpublished.is_empty() && cursors.is_empty() && retire.is_none() {
            return Ok(());
        }
        let keys = &self.unpublished;
        let root_scope_records = &mut self.root_scope_records;
        self.journal.commit(durable, |state| {
            use crate::watch_store::NativeWatchOperations;
            let mut operations = NativeWatchOperations::empty();
            let mut forced = NativeWatchOperations::empty();
            let mut recoveries = NativeWatchOperations::empty();
            let pending = keys.iter().filter_map(|key| self.pending.get(key.as_ref()).map(|p| (key.as_ref(), p)))
                .chain(prepared.iter().filter(|(key, _)| keys.contains(key.as_str())).map(|(key, p)| (key.as_str(), p)));
            for (id, pending) in pending {
                let Some((_, scope)) = self.roots.get(&pending.root) else { continue; };
                let candidate = &pending.candidate;
                if let Some(recovery) = &pending.recovery {
                    let update = (candidate.path.clone(), candidate.baseline, scope.root.clone(), Some(Arc::new(recovery.record())));
                    recoveries.observe_pending(update, pending.force, recovery.password_scope.to_string_lossy().into_owned(), true);
                    continue;
                }
                // All queued observations for this root share the same immutable scope.
                let record = root_scope_records.get(&pending.root).cloned().unwrap_or_else(|| {
                    let record = Arc::new(scope_record(scope));
                    root_scope_records.insert(pending.root.clone(), Arc::clone(&record));
                    record
                });
                // A cursor barrier covers unchanged ordinary observations. Compare
                // before copying the path, file identity and root into a WAL record.
                if !pending.force && !cursors.is_empty() && state.pending_by_key(id).is_some_and(|saved| {
                    !saved.force && saved.baseline == candidate.baseline
                        && saved.source_input_root() == scope.root
                        && saved.discovery_scope.as_ref().is_some_and(|old| Arc::ptr_eq(old, &record) || *old == record)
                }) { continue; }
                let target = if pending.force { &mut forced } else { &mut operations };
                target.observe_pending((candidate.path.clone(), candidate.baseline, String::new(), Some(record)),
                    pending.force, String::new(), false);
            }
            operations.update_cursors(cursors);
            operations.extend(forced);
            operations.extend(recoveries);
            if let Some(owner) = retire {
                operations.finish_pending(owner, state.entry(owner));
            }
            Ok(operations)
        })?;
        if self.unpublished.capacity() > 256 { self.unpublished = HashSet::new(); }
        else { self.unpublished.clear(); }
        Ok(())
    }

    fn password_update(&mut self, startup: bool) -> io::Result<()> {
        let engine = Arc::clone(&self.engine);
        engine.run_watch_stage("password_reload", || self.password_update_blocking(startup))?
    }

    fn password_update_blocking(&mut self, startup: bool) -> io::Result<()> {
        let startup = startup || self.password_reload.startup_pending;
        if let Some(snapshot) = self.load_password_snapshot(startup) {
            self.reconcile_password_snapshot(&snapshot, startup)?;
        }
        Ok(())
    }

    fn load_password_snapshot(&mut self, startup: bool) -> Option<Arc<crate::core::passwords::PasswordSnapshot>> {
        let result = self.passwords.reload();
        let missing = result.as_ref().is_err_and(|error| error.kind() == io::ErrorKind::NotFound);
        let retry = missing || result.as_ref().is_err_and(crate::io::atomic_file::sharing_conflict);
        // A lasting deletion or a released sharing handle need not send another notification.
        let already_waiting = self.password_reload.due.is_some();
        self.password_reload.due = retry.then(|| Instant::now() + EDITABLE_FILE_RETRY);
        let snapshot = match result {
            Ok(snapshot) => Some(snapshot),
            Err(error) => {
                if !missing && (!retry || !already_waiting) {
                    self.journal
                        .log(history!("watch_password_reload_failed", error: error.to_string()));
                }
                // A malformed replacement can restore the previously validated
                // candidates after an observation of the missing name.
                self.passwords.validated_fallback()
            }
        };
        self.password_reload.startup_pending = startup && snapshot.is_none();
        snapshot
    }

    fn reconcile_password_snapshot(&mut self, snapshot: &crate::core::passwords::PasswordSnapshot, startup: bool) -> io::Result<()> {
        if self.journal.suspended() { return Ok(()); }
        let signature = snapshot.signature();
        let state = self.journal.state();
        let changed = !state.has_password_signature(signature);
        if changed { state.clear_volume_checks(); }
        if changed || startup {
            // A prior runtime can publish the password generation before
            // scheduling every affected blocker. Reconcile entries once when
            // taking ownership, even if the global generation is current.
            self.retry_password_failures(snapshot, None,
                if startup { "startup_password_reconcile" } else { "password_retry" })?;
            self.persist_candidates(BTreeMap::new(), !changed)?;
        }
        if !changed {
            return Ok(());
        }
        let generation = self.journal.state().password_generation().saturating_add(1);
        self.journal.commit(true, |_| {
            Ok(
                crate::watch_store::NativeWatchOperations::password_generation(
                    generation, signature.to_owned(),
                ),
            )
        })?;
        self.journal
            .log(history!("password_source_changed", password_generation: generation));
        Ok(())
    }

    fn retry_password_failures(&mut self,
        snapshot: &crate::core::passwords::PasswordSnapshot,
        roots: Option<&HashSet<String>>, event: &'static str,
    ) -> io::Result<()> {
        for entry in self.journal.state().entry_items(|entry| entry.password_signature().is_some()) {
            let route = self.blocker_route(&entry);
            if roots.is_some_and(|roots| !route.as_ref().is_some_and(|(root, _)| roots.contains(root))) {
                continue;
            }
            self.invalidate_recovery(std::iter::once(entry.path.as_str()))?;
            let id = key(&entry.path);
            if self.journal.state().entry_by_key(&id).is_none() { continue; }
            let Some((root, recovery)) = route else {
                continue;
            };
            let directory = candidate_password_scope(self.journal.state(), &id, &entry.path, recovery.as_deref());
            if entry.password_signature()
                .is_some_and(|before| before == snapshot.scope_signature(&directory))
            {
                continue;
            }
            self.observe_candidate_with_event(&root, entry.path.clone(),
                CandidateAdmission::PasswordRetry, recovery, None, Some(&CandidateEvent::Business(event)), None)?;
            self.journal
                .log(history!("retry_password_failure", path: entry.path));
        }
        Ok(())
    }

    fn retry_volume_peers(&mut self, scope: &NativeDiscoveryScope, stem: &str, retried: &mut HashSet<Arc<str>>) -> io::Result<()> {
        for id in self.catalog.bucket_keys(scope, stem) {
            if retried.contains(&id) { continue; }
            if let Some(entry) = self.journal.state().entry_by_key(&id)
                .filter(|entry| entry.waits_for_volume()) {
                retried.insert(id);
                self.check_volume_waiter(&entry, None)?;
            }
        }
        Ok(())
    }

    fn check_volume_waiter(
        &mut self,
        entry: &crate::watch_store::EntryRecord,
        reconciled_route: Option<(String, Option<Arc<Recovery>>)>,
    ) -> io::Result<()> {
        let retry_incomplete = reconciled_route.is_some();
        let Some((root, recovery)) = reconciled_route.or_else(|| self.blocker_route(entry)) else { return Ok(()); };
        let id = key(&entry.path);
        let watched = &self.roots[&root].1;
        let catalog_visible = self.catalog.dependency_contains(watched, &entry.path) && !self.catalog.is_owned(&entry.path);
        let scope = if catalog_visible { watched.clone() }
            else if let Some(recovery) = &recovery { recovery.scope.clone() }
            else { return Ok(()); };
        let revision = if catalog_visible { self.catalog.bucket_ready_revision(&scope, &entry.path) } else { 0 };
        if !retry_incomplete
            && (catalog_visible || !entry.is_missing_volume())
            && revision <= entry.failure_payload.as_ref().map_or(0, |payload| payload.layout_checked_at)
        { return Ok(()); }
        if !entry.is_missing_volume() && self.pending.contains_key(&id) { return Ok(()); }
        if !self.journal.state().volume_check_needed(&id, entry, revision, retry_incomplete) { return Ok(()); }
        // Reconciliation can run before a restored writer's first readiness
        // check. Its admission or confirmed departure will wake this head.
        if catalog_visible && !self.pending.is_empty() && entry.volume_members().any(|member| {
            let key = key(member);
            key != id && self.pending.get(&key).is_some_and(|peer| peer.recovery.is_none() && peer.root == root)
        }) { return Ok(()); }
        self.invalidate_recovery(std::iter::once(entry.path.as_str()))?;
        if self.journal.state().entry_by_key(&id).is_none() || self.defer_claimed_path(&id, false) { return Ok(()); }
        let policy = &self.roots[&root].0;
        let password_scope = candidate_password_scope(self.journal.state(), &id, &entry.path, recovery.as_deref());
        let mut request = Request::with_config(
            Arc::from([PathBuf::from(&entry.path)]), Mode::Extract, Arc::clone(&self.settings),
            CandidateSet::for_watch(self.passwords.snapshot(), &password_scope), Cancellation::default(),
        );
        request.origin = Origin::Watch;
        request.deep = policy.deep;
        request.discovery_scope = Some(scope);
        if catalog_visible { request.watch_catalog = Some(Arc::clone(&self.catalog)); }
        let engine = Arc::clone(&self.engine);
        let options = if policy.deep { &self.deep_options } else { self.options.as_ref().unwrap_or(&self.deep_options) };
        let lookup = engine.run_watch_stage("volume_lookup", || engine.find_watch_volume(&request, options, retry_incomplete))?;
        self.retire_dependency_observers();
        let prepared = match lookup {
            Ok(prepared) => prepared,
            Err(error) if crate::io::reader::InputChanged::is(&error) => {
                // No stable plan to cache. Let normal discovery gate the changing disks.
                return self.observe_candidate_with_event(&root, entry.path.clone(), CandidateAdmission::Retry,
                    recovery, None, Some(&CandidateEvent::Business("pipeline_input_changed")), None);
            }
            Err(error) => {
                self.journal.log(history!("volume_lookup_failed", path: entry.path, error: error.to_string()));
                return Ok(());
            }
        };
        if prepared.is_some() {
            // A claim or a replacement can arrive during lookup. Keep a
            // prepared plan only while there is an admission to hand it to.
            self.journal.state().forget_volume_checks(&id, false);
            self.observe_candidate_with_event(&root, entry.path.clone(), CandidateAdmission::Retry,
                recovery, None, Some(&CandidateEvent::Business("volume_changed")), None)?;
            if !self.pending.contains_key(&id) { return Ok(()); }
        }
        self.journal.state().record_volume_check(id, entry, revision, prepared);
        Ok(())
    }

    fn retry_missing_volumes(&mut self, roots: Option<&HashSet<String>>) -> io::Result<()> {
        let state = self.journal.state();
        if state.has_missing_volume_blockers() {
            for entry in state.entry_items(crate::watch_store::EntryRecord::is_missing_volume) {
                let Some(route) = self.blocker_route(&entry) else { continue; };
                if roots.is_none_or(|roots| roots.contains(&route.0)) {
                    self.check_volume_waiter(&entry, Some(route))?;
                }
            }
        }
        self.persist_candidates(BTreeMap::new(), true)
    }

    fn blocker_route(
        &self,
        entry: &crate::watch_store::EntryRecord,
    ) -> Option<(String, Option<Arc<Recovery>>)> {
        route_blocker(entry, &self.roots)
    }

    fn publish_recovered_flattens(&self, settled: Vec<(Arc<FlattenRecord>, String)>) -> io::Result<()> {
        for (record, previous) in settled {
            let origin = if record.owner.is_empty() { OutputOrigin::Foreground }
                else { OutputOrigin::Relocated(&previous) };
            self.publish_recovered_outputs(std::slice::from_ref(&record.destination), origin)?;
        }
        Ok(())
    }

    fn publish_recovered_outputs(&self, paths: &[impl AsRef<Path>], origin: OutputOrigin<'_>) -> io::Result<()> {
        if paths.is_empty() { return Ok(()); }
        let scopes = self.roots.values().map(|(_, scope)| scope);
        let keys = active_outputs::keys(paths.iter());
        let published = self.catalog.publish_outputs(keys, scopes, &self.deep_options, origin)?;
        if !published.is_empty() { self.hub.update(|signals| signals.published_outputs.extend(published)); }
        Ok(())
    }

    fn recover_pending(&mut self, roots: Option<&HashSet<String>>) -> io::Result<()> {
        let state = self.journal.state();
        let settled = recover_flattens(&self.journal, state.runtime_keys("flatten|"), |record| {
            roots.is_none_or(|roots| {
                let owner = key(&record.owner);
                (state.pending_by_key(&owner).is_some_and(|record| roots.contains(&root_key(Path::new(record.source_input_root()))))
                    || containing_root(&self.roots, &owner).is_some_and(|(root, _)| roots.contains(root)))
                    && !self.active_paths.contains_key(owner.as_str())
                    && !self
                        .hub
                        .claims
                        .lock()
                        .unwrap()
                        .contains_key(&owner)
            })
        }, |batch, id| { self.flatten_retries.entry(batch.to_owned()).or_default().insert(id); })?;
        self.recover_source_cleanup(roots, SOURCE_DELETE_PREFIX);
        self.recover_continuations(roots)?;
        let journal = Arc::clone(&self.journal);
        let state = journal.state();
        let flatten_owners: HashSet<_> = state
            .project_runtime("flatten|", |_, record| match record {
                RuntimeRecord::Flatten(record) => Some(key(&record.owner)),
                _ => None,
            })
            .into_iter()
            .collect();
        'pending: for pending in self.journal.state().pending_items() {
            let id = key(&pending.path);
            if flatten_owners.contains(&id)
                || self.pending.contains_key(&id)
                || self.active_paths.contains_key(id.as_str())
                || self.hub.claims.lock().unwrap().contains_key(&id)
            {
                continue;
            }
            let original = root_key(Path::new(pending.source_input_root()));
            let root = self
                .roots
                .get(&original)
                .and_then(|(_, scope)| {
                    (pending.internal_recovery || scope.contains_key(&id)).then_some(original)
                })
                .or_else(|| {
                    containing_root(&self.roots, &id).map(|(id, _)| id.clone())
                });
            let Some(root) = root else {
                continue;
            };
            if roots.is_some_and(|roots| !roots.contains(&root)) {
                continue;
            }
            let Some((source_root, scope)) = self.roots.get(&root) else {
                continue;
            };
            if !source_root.path.is_dir() {
                continue;
            }
            let scope = scope.clone();
            if pending.internal_recovery
                && pending.discovery_scope.as_ref().is_some_and(|scope| !Path::new(&scope.discovery.root).is_dir())
            {
                continue;
            }
            if pending.internal_recovery {
                let changed = match watch_candidate_for_path(Path::new(&pending.path), Some(pending.baseline.change_usn)) {
                    Ok(Some(current)) => pending.baseline.source_changed(&current),
                    Ok(None) => true,
                    Err(error) if missing_path(&error) => true,
                    Err(_) => continue,
                };
                if changed {
                    self.retire_recovery(std::iter::once(pending.path.clone()))?;
                    continue;
                }
            }
            let source = Path::new(&pending.path);
            let entry = state.entry_by_key(&id);
            // Failure recovery may retain a carrier across a retry. Successful
            // work is recovered through the pending output records below.
            let mut retained_containers = HashSet::new();
            if let Some(container) = entry.as_ref().and_then(|e| e.input_checkpoints.container()) {
                retained_containers.insert(key(container));
            }
            for checkpoint in entry.iter().flat_map(|entry| entry.input_checkpoints.recovery()) {
                if let Some(container) = checkpoint.retained_container() {
                    retained_containers.insert(key(container));
                }
            }
            let mut revisit = BTreeMap::new();
            let mut cleanup_failed = false;
            let check_output = |path: &str, identity| {
                recovery_output_matches(path, identity).inspect_err(|error| {
                    self.journal.log(history!("crash_output_identity_failed", output_dir: path, error: error.to_string()));
                })
            };
            let outputs = pending.outputs();
            let has_active_output = outputs.has_active();
            for (output_key, receipt) in outputs.uncommitted() {
                if retained_containers.contains(output_key) { continue; }
                let output = receipt.path(output_key);
                match check_output(output, receipt.identity) {
                    Ok(true) => {
                        if let Err(error) = crate::postprocess::remove_owned_tree(Path::new(output)) {
                            cleanup_failed = true;
                            self.journal.log(history!("crash_output_cleanup", path: output, error: error.to_string()));
                        }
                    }
                    Ok(false) => self.journal.log(history!("crash_output_identity_changed", owner_path: pending.path, output_dir: output)),
                    Err(_) => cleanup_failed = true,
                }
                for task in receipt.tasks.iter() {
                    revisit.entry(key(task.as_ref())).or_insert_with(|| task.to_string());
                }
            }
            if cleanup_failed { continue; }
            // A carrier may own many unfinished segments. Inspect its source
            // once, after cleanup has removed any enclosing output directories.
            revisit.retain(|_, task| !outputs.completed_sources.contains(task) && Path::new(task).is_file());
            let interrupted = entry.filter(|entry| {
                if entry.status != EntryStatus::Interrupted {
                    return false;
                }
                match watch_candidate_for_path(source, Some(entry.baseline.change_usn)) {
                    Ok(Some(current)) => !entry.baseline.content_changed(&current),
                    Ok(None) => false,
                    Err(_) => {
                        entry.baseline.file_id == pending.baseline.file_id
                            && entry.baseline.size == pending.baseline.size
                            && entry.baseline.change_usn == pending.baseline.change_usn
                    }
                }
            });
            if let Some(entry) = interrupted {
                self.journal.commit(true, |_| {
                    let mut operations = crate::watch_store::NativeWatchOperations::empty();
                    operations.finish_pending(&pending.path, Some(entry));
                    Ok(operations)
                })?;
                continue;
            }
            let has_output_work = pending.has_output_work();
            if !has_output_work && source.is_file() {
                revisit.insert(id.clone(), pending.path.clone());
            }
            let mut verified = Vec::new();
            let mut missing_output = false;
            for (output_key, receipt) in outputs.committed() {
                let output = receipt.path(output_key);
                match check_output(output, receipt.identity) {
                    Ok(true) => verified.push(output),
                    Ok(false) => missing_output = true,
                    Err(_) => continue 'pending,
                }
            }
            if missing_output {
                if !source.is_file() {
                    self.journal.log(history!("crash_committed_output_missing", owner_path: pending.path),
                    );
                    continue;
                }
                revisit.insert(id.clone(), pending.path.clone());
            }
            // Missing siblings may require the owner to be rebuilt, but do
            // not replace recovery of unfinished descendants in surviving outputs.
            let password_scope = Path::new(pending.password_scope_dir());
            let mut recoveries = HashMap::with_capacity(verified.len());
            for output in &verified {
                let output_scope = NativeDiscoveryScope::new((*output).to_owned(), None, Vec::new());
                if recovery_scan_paths(&self.journal, &pending.path, &output_scope, |path| {
                    if !outputs.completed_sources.contains(&path) {
                        revisit.insert(key(&path), path);
                    }
                }).is_err() {
                    continue 'pending;
                }
                recoveries.insert(key(output).trim_end_matches('\\').to_owned(), Arc::new(Recovery {
                    max_depth: None,
                    scope: output_scope,
                    password_scope: password_scope.to_owned(),
                    parent: None,
                }));
            }
            if revisit.is_empty() && verified.is_empty() {
                if has_active_output {
                    self.journal.log(history!("crash_recovery_source_missing", owner_path: pending.path));
                    continue;
                }
                if source.is_file() {
                    revisit.insert(id.clone(), pending.path.clone());
                } else if !recorded_file_is_absent(&pending.path) {
                    continue;
                } else {
                    // The missing pending name was never delivered. Retire
                    // its observation before USN replay sees the new name.
                    self.catalog.forget_missing_observation(&pending.path, false);
                }
            }
            // Preserve the observation that authorized this delivery. A metadata-only
            // journal event after restart can then be compared with the original input.
            if !verified.is_empty() && !missing_output && !pending.internal_recovery
                && !revisit.contains_key(&id) && source.is_file() {
                self.catalog.remember_observation(&pending.path, pending.baseline, false);
            }
            let owner = id;
            let mut rebase = !revisit.contains_key(&owner);
            let admission = if pending.internal_recovery || has_output_work {
                CandidateAdmission::CrashRecovery
            } else if pending.force {
                CandidateAdmission::Retry
            } else {
                CandidateAdmission::QueuedRecovery
            };
            let event = CandidateEvent::Business(if has_output_work { "crash_recovery" } else { "recovery" });
            let saved_recovery = std::cell::OnceCell::new();
            for (id, path) in revisit {
                if state.entry_by_key(&id).is_some_and(|entry| {
                    entry.waits_for_retry()
                        && !(id == owner && pending.force && entry.waits_for_layout())
                }) {
                    continue;
                }
                let recovery = if id == owner && !pending.internal_recovery {
                    None
                } else {
                    let nested = crate::path_keys::path_ancestors(&id).skip(1)
                        .find_map(|ancestor| recoveries.get(ancestor));
                    let recovery = nested.or_else(|| {
                        saved_recovery.get_or_init(|| {
                            pending.discovery_scope.as_deref().filter(|scope| !scope.discovery.root.is_empty())
                                .map(|scope| Arc::new(Recovery::from_record(scope, password_scope)))
                        }).as_ref().filter(|recovery| recovery.scope.contains(&path))
                    });
                    Some(recovery.cloned().unwrap_or_else(|| Arc::new(Recovery {
                        max_depth: None,
                        scope: if scope.contains(&path) {
                            scope.clone()
                        } else {
                            let parent = Path::new(&path).parent().unwrap_or(Path::new("."));
                            NativeDiscoveryScope::new(
                                parent.to_string_lossy().into_owned(),
                                Some(0),
                                Vec::new(),
                            )
                        },
                        password_scope: password_scope.to_owned(),
                        parent: None,
                    })))
                };
                self.observe_candidate_with_event(&root, path.clone(), admission, recovery, None,
                    Some(&event), None)?;
                if !self.pending.contains_key(&id) && !recorded_file_is_absent(&path) {
                    rebase = false;
                }
            }
            self.persist_candidates_and_retire(
                BTreeMap::new(),
                true,
                rebase.then_some(pending.path.as_str()),
                &[],
            )?;
        }
        // Crash admission can invalidate a new pathname. Transfer the old
        // generation only after all such admissions have been recorded.
        self.publish_recovered_flattens(settled)?;
        self.persist_candidates(BTreeMap::new(), true)?;
        Ok(())
    }

    fn retry_batch_flattens(&mut self, batch: &str, ids: HashSet<String>, after_join: bool) -> io::Result<()> {
        let journal = &self.journal;
        let settled = recover_flattens(journal, ids, |record| {
            if record.cleanup_batch.as_deref() != Some(batch) { return false; }
            let owner = key(&record.owner);
            !self.active_paths.contains_key(owner.as_str()) && !self.hub.claims.lock().unwrap().contains_key(&owner)
        }, |batch, id| {
            if after_join { self.flatten_retries.entry(batch.to_owned()).or_default().insert(id); }
        })?;
        if !settled.is_empty() {
            self.recover_source_cleanup(None, &format!("{SOURCE_DELETE_PREFIX}{batch}|"));
            self.publish_recovered_flattens(settled)?;
        }
        Ok(())
    }

    fn recover_source_cleanup(&self, roots: Option<&HashSet<String>>, prefix: &str) {
        recover_source_cleanup(&self.journal, &self.engine, prefix,
            self.roots.values().map(|(root, _)| root.path.as_path()),
            |batch, record| {
                !self.active.contains_key(batch)
                    && roots.is_none_or(|roots| {
                        containing_root(&self.roots, &key(&record.owner))
                            .is_some_and(|(root, _)| roots.contains(root))
                    })
                    && !record.sources.iter().any(|source| {
                        let key = key(&source.path);
                        self.active_paths.contains_key(key.as_str()) || self.hub.claims.lock().unwrap().contains_key(&key)
                    })
            },
        )
    }
}

fn recover_source_cleanup<'a>(
    journal: &journal::Journal,
    engine: &Engine,
    prefix: &str,
    roots: impl Iterator<Item = &'a Path>,
    eligible: impl Fn(&str, &SourceCleanupPublication) -> bool,
) {
    let state = journal.state();
    let ids = state.runtime_keys(prefix);
    if ids.is_empty() { return; }
    let boundaries: HashSet<_> = roots.map(crate::pipeline::cleanup_boundary_key).collect();
    for id in ids {
        let Some((batch, _)) = id[SOURCE_DELETE_PREFIX.len()..].split_once('|') else { continue; };
        let Some(RuntimeRecord::Cleanup(record)) = state.runtime_record(&id) else { continue; };
        if !eligible(batch, &record) { continue; }
        if record.alternate.is_some()
            && state.runtime_record(&format!("flatten|{}", key(&record.output.0))).is_some()
        { continue; }
        let mut verified = false;
        let mut inaccessible = false;
        for (path, expected) in std::iter::once(&record.output).chain(record.alternate.as_ref()) {
            match recovery_output_matches(path, *expected) {
                Ok(true) => { verified = true; break; }
                Ok(false) => {}
                Err(error) if error.kind() == io::ErrorKind::InvalidData => {}
                Err(_) => inaccessible = true,
            }
        }
        if !verified && inaccessible { continue; }
        if !verified || engine.recover_cleanup_sources(
            &record.sources,
            |parent| !boundaries.is_empty() && boundaries.contains(&crate::pipeline::cleanup_boundary_key(parent)),
            |source, error| journal.log(history!("crash_source_cleanup", path: source.path, error: error.to_string())),
        ) {
            journal.retire_source_cleanup(id);
        }
    }
}

fn missing_path(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    )
}

// An inaccessible directory must keep its cleanup receipt. Only an absent
// path or a different object proves that the original directory is gone.
fn recovery_output_matches(path: &str, expected: ObjectId) -> io::Result<bool> {
    match output_identity(path) {
        Ok(actual) => Ok(actual == expected),
        Err(error) if missing_path(&error) => Ok(false),
        Err(error) => Err(error),
    }
}

impl Scheduler {
    fn admission_available(&self) -> usize {
        if self.options.is_none() { return 0; }
        // Main admits one request per candidate. Batching must not turn that
        // candidate window into a batch window. This existing index contains
        // admitted inputs, not discovered claims, and completion removes each
        // settled owner (including aliases) before its siblings finish. Failure
        // while retiring indexes stops admission rather than reusing them.
        crate::pipeline::MAX_PENDING_JOBS.saturating_sub(self.active_paths.len())
    }

    fn next_admission(&self) -> Option<Instant> {
        if self.due.is_empty() || self.admission_available() == 0 {
            // Completions wake the Hub. A full window must not turn an old
            // pending deadline into an idle spin while extraction is parked.
            return None;
        }
        let claims = self.hub.claims.lock().unwrap();
        self.due.iter().find_map(|(due, path)| {
            (!self.active_paths.contains_key(path.as_ref()) && !claims.contains_key(path.as_ref()))
                .then_some(*due)
        })
    }

    fn prepare_ready(&mut self, now: Instant, available: usize) -> io::Result<Vec<(String, Pending)>> {
        let engine = Arc::clone(&self.engine);
        engine.run_watch_stage("watch_admission", || self.prepare_ready_blocking(now, available))?
    }

    fn prepare_ready_blocking(&mut self, now: Instant, available: usize) -> io::Result<Vec<(String, Pending)>> {
        let ready = {
            let claims = self.hub.claims.lock().unwrap();
            due_admissions(&self.due, now, available, |path| {
                !self.active_paths.contains_key(path) && !claims.contains_key(path)
            })
        };
        let mut prepared: Vec<(String, Pending)> = Vec::new();
        let mut prepared_heads = HashSet::<Arc<str>>::new();
        let mut ready = ready.into_iter();
        let mut heads = Vec::new();
        while let Some((due, queued_id)) = ready.next().or_else(|| heads.pop()) {
            if self.hub.stopped.load(Ordering::Acquire) {
                break;
            }
            let Some((id, mut pending)) = self.pending.remove_entry(queued_id.as_ref()) else {
                continue;
            };
            self.due.remove(&(due, queued_id));
            if let Some(deadline) = pending.quiet.deadline().filter(|deadline| *deadline > now && *deadline > pending.due) {
                self.requeue(id, pending, deadline);
                continue;
            }
            if self.retire_owned_admission(&id, &pending)? { continue; }
            let path = &pending.candidate.path;
            let previous_usn = pending.candidate.baseline.change_usn;
            // A capture racing the strict open must still be able to veto admission.
            let observed_now = admission_now();
            let observed_at = windows::monotonic_seconds();
            #[cfg(test)]
            let observed_at = quiet_replay::relative_time().unwrap_or(observed_at);
            #[cfg(test)]
            admission_tests::before_readiness(path);
            let (current, readiness, observed_now, observed_at) = match admission_snapshot(path, previous_usn) {
                Ok(AdmissionSnapshot::Ready(current)) => (current, Readiness::Ready, observed_now, observed_at),
                Ok(AdmissionSnapshot::Empty) => {
                    if let Err(deadline) = pending.quiet.admit(observed_now, admission_now()) {
                        self.requeue(id, pending, deadline);
                        continue;
                    }
                    self.unpublished.remove(id.as_str());
                    self.retire_recovery(std::iter::once(path.clone()))?;
                    self.content_changed(&crate::path_keys::path_key(path), true);
                    self.invalidate_member(&id, false, None)?;
                    continue;
                }
                fallback => {
                    let (current, stamp, at) = match pending.quiet.probe(Path::new(path), Some(previous_usn)) {
                        Ok((Some(current), stamp, at)) => (current, stamp, at),
                        Ok((None, _, _)) => {
                            self.retire_admission(&id, &pending)?;
                            continue;
                        }
                        Err(error) if missing_path(&error) => {
                            self.retire_admission(&id, &pending)?;
                            continue;
                        }
                        Err(error) => {
                            self.retry_read_error(id, pending, &error);
                            continue;
                        }
                    };
                    // The loose observation can update pending content but never admit it.
                    // If the path reappeared after the strict open, keep it pending.
                    let readiness = match fallback {
                        Ok(AdmissionSnapshot::NotReady(readiness)) => readiness,
                        Err(error) if missing_path(&error) => Readiness::Unavailable,
                        Err(error) => {
                            self.retry_read_error(id, pending, &error);
                            continue;
                        }
                        Ok(AdmissionSnapshot::Ready(_) | AdmissionSnapshot::Empty) => unreachable!(),
                    };
                    (current, readiness, stamp, at)
                }
            };
            // A callback can arrive while the filesystem readiness probe runs.
            // Read its generation, deadline and learned cadence atomically.
            if pending.recovery.is_some() && pending.candidate.baseline.source_changed(&current) {
                self.retire_recovery(std::iter::once(pending.candidate.path.clone()))?;
                continue;
            }
            let (captured, deadline, cadence) = pending.quiet.observation(&current, readiness == Readiness::Busy);
            pending.busy_retry.update(readiness, cadence, admission_now);
            if let Some(deadline) = deadline.filter(|deadline| *deadline > now && *deadline > pending.due) {
                self.requeue(id, pending, deadline);
                continue;
            }
            let content_changed = pending.candidate.baseline.content_changed(&current);
            if content_changed && current.baseline.size != 0 {
                self.content_changed(&crate::path_keys::path_key(&current.path), false);
                self.invalidate_member(&id, false, Some(&pending.quiet))?;
            }
            if content_changed && !captured {
                let boundary = quiet::is_boundary(&current);
                pending.quiet.boundary_observation(&current, observed_now, observed_at,
                    self.settings.watch.boundary_confirmation_seconds);
                self.catalog.remember_observation(&current.path, current.baseline, boundary);
                pending.candidate = current;
                self.unpublished.insert(pending.quiet.key());
                self.delay(id, pending, now);
                continue;
            }
            if quiet::is_boundary(&current) {
                pending.quiet.metadata(&current, observed_now);
            }
            if pending.candidate.baseline != current.baseline {
                if pending.recovery.is_none() {
                    self.catalog.remember_observation(&current.path, current.baseline, quiet::is_boundary(&current));
                }
                self.unpublished.insert(pending.quiet.key());
            }
            pending.candidate = current;
            if readiness != Readiness::Ready {
                self.candidate_diagnostics.log_wait(&self.journal, admission_now(), &id, &pending.candidate.path, None);
                if let (Readiness::Busy, false, Some(retry)) =
                    (readiness, content_changed, pending.busy_retry.until)
                {
                    // An unchanged file keeps its content deadline. Only the
                    // sharing conflict starts a new wait.
                    let content_due = pending.quiet.deadline().unwrap_or(retry);
                    self.requeue(id, pending, content_due);
                } else {
                    self.delay(id, pending, admission_now());
                }
                continue;
            }
            let retry_heads = match pending.quiet.admit(observed_now, admission_now()) {
                Ok(heads) => heads,
                Err(deadline) => {
                    self.requeue(id, pending, deadline);
                    continue;
                }
            };
            // A carrier may be discoverable only from the logical head. A
            // writer on a peer gates its rediscovery; never force the stable
            // head around that writer's normal readiness checks.
            for head in retry_heads.as_deref().into_iter().flat_map(|heads| heads.iter()) {
                let head_id = key(head);
                if self.pending.contains_key(&head_id) || self.active_paths.contains_key(head_id.as_str())
                    || self.hub.claims.lock().unwrap().contains_key(&head_id)
                { continue; }
                // Only a peer retry needs this lookup. Index the unseen prefix
                // as far as the requested head, sharing the registered keys.
                if prepared_heads.contains(head_id.as_str())
                    || prepared[prepared_heads.len()..].iter().any(|(path, input)| {
                        prepared_heads.insert(input.quiet.key());
                        *path == head_id
                    })
                { continue; }
                // A blocked head owns its discovery scope and continuation.
                // Its peer becoming ready must not admit it under the peer's scope.
                if let Some(entry) = self.journal.state().entry_by_key(&head_id)
                    .filter(|entry| entry.waits_for_volume()) {
                    self.check_volume_waiter(&entry, None)?;
                    continue;
                }
                self.observe_candidate_with_event(&pending.root, head.to_string_lossy().into_owned(),
                    CandidateAdmission::VolumeRetry, pending.recovery.clone(), None,
                    Some(&CandidateEvent::Business("volume_changed")), None)?;
                if prepared.len() + ready.len() + heads.len() + 1 < available {
                    if let Some(entry) = self.pending.get(&head_id).filter(|entry| entry.due <= admission_now()) {
                        heads.push(entry.deadline());
                    }
                }
            }
            prepared.push((id, pending));
        }
        // A successful admission ends this generation's readiness diagnostics.
        if !self.candidate_diagnostics.paths.is_empty() {
            for (id, _) in &prepared { self.candidate_diagnostics.retire_path(id, false); }
        }
        Ok(prepared)
    }

    fn dispatch_ready(&mut self) -> io::Result<()> {
        let available = self.admission_available();
        if available == 0 {
            return Ok(());
        }
        let now = Instant::now();
        if self.due.first().is_none_or(|(due, _)| *due > now) {
            return Ok(());
        }
        let prepared = self.prepare_ready(now, available)?;
        if prepared.is_empty() {
            // Retirement during readiness can drain the last pending item
            // without a completion event to arm cache cleanup.
            self.arm_idle_cleanup();
            return Ok(());
        }
        // main persists the first admitted generation before checkpointing the
        // event burst, then submits that same batch without another readiness
        // gate. Events during checkpoint remain independent pending candidates.
        self.persist_candidates_and_retire(BTreeMap::new(), true, None, &prepared)?;
        self.checkpoint(None, false)?;
        #[cfg(test)]
        if let Some(check) = self.admission_checkpoint.take() { check(self)?; }
        let mut groups = BTreeMap::new();
        let mut changed_buckets = HashSet::new();
        let retry_volumes = self.journal.state().has_volume_waiters();
        for (id, pending) in prepared {
            // main's submit still checks output ownership and active claims;
            // these are not a second quiet/readiness decision.
            if self.retire_owned_admission(&id, &pending)? { continue; }
            if self.active_paths.contains_key(id.as_str()) || self.hub.claims.lock().unwrap().contains_key(&id) {
                // A checkpoint event may already have queued a newer generation.
                // Never replace that pending observation with this admitted one.
                let pending = self.pending.entry(id).or_insert(pending);
                self.due.insert(pending.deadline());
                continue;
            }
            if (retry_volumes || !self.active.is_empty()) && pending.recovery.is_none() {
                // A named arrival can be ready before its USN record is visible.
                let (policy, scope) = &self.roots[&pending.root];
                if self.catalog.peer_needs_inventory(scope, &id, &pending.candidate.path) {
                    self.scan_options(policy.deep)?.catalog_update(&self.catalog, scope, Some(&pending.candidate.path), CatalogUpdate::Inventory)?;
                }
            }
            // A newer content observation at the checkpoint owns the ready
            // transition. Submitting the prepared request must not consume it.
            if !self.pending.contains_key(&id)
                && self.retire_admitted_observation(&id, &pending) && retry_volumes
            {
                changed_buckets.insert((pending.root.clone(), crate::scan::catalog::catalog_stem(&pending.candidate.path)));
            }
            let password_scope = candidate_password_scope(self.journal.state(), &id,
                &pending.candidate.path, pending.recovery.as_deref());
            // Local recovery has its own discovery and durable owner. Catalog
            // discovery keeps each relation family's errors inside the batch.
            let recovery_owner = pending.recovery.as_ref().map(|_| pending.candidate.path.clone());
            let (_, candidates) = groups
                .entry((pending.root, password_scope, recovery_owner))
                .or_insert_with(|| (pending.recovery, Vec::new()));
            candidates.push((id, AdmittedInput { candidate: pending.candidate, quiet: pending.quiet }));
        }
        let mut retried = HashSet::new();
        for (root, stem) in changed_buckets {
            let scope = self.roots[&root].1.clone();
            self.retry_volume_peers(&scope, &stem, &mut retried)?;
        }
        if groups.is_empty() {
            self.arm_idle_cleanup();
            return Ok(());
        }
        let engine = Arc::clone(&self.engine);
        engine.run_watch_stage("watch_admission", || {
            for ((root, password_scope, _), (recovery, candidates)) in groups {
                if self.hub.stopped.load(Ordering::Acquire) {
                    // These candidates still have durable pending intent.
                    break;
                }
                self.start_batch(root, candidates, recovery, password_scope)?;
            }
            Ok(())
        })?
    }

    #[inline]
    fn retire_admitted_observation(&self, id: &str, pending: &Pending) -> bool {
        if pending.recovery.is_some() { return false; }
        // A restored blocker already proves that its own head was admitted.
        let newly_available = !pending.force || !self.journal.state().entry_by_key(id).is_some_and(|e| e.waits_for_volume());
        self.catalog.retire_observation(&pending.candidate.path, pending.quiet.summary(), newly_available)
    }

    fn retire_owned_admission(&mut self, id: &str, pending: &Pending) -> io::Result<bool> {
        if pending.recovery.is_some() || !active_outputs::covers_key(&self.journal.state().outputs, id) {
            return Ok(false);
        }
        // A checkpoint may have queued another generation under this key.
        // Retiring the admitted generation must not clear that update's WAL work.
        if !self.pending.contains_key(id) {
            self.unpublished.remove(id);
            self.journal.state().forget_volume_checks(id, false);
        }
        self.journal.commit(false, |state| {
            let mut operations = crate::watch_store::NativeWatchOperations::empty();
            if state.pending_by_key(id).is_some_and(|record| {
                record.baseline == pending.candidate.baseline && !record.has_output_work()
            }) {
                operations.retire_pending(id.to_owned());
            }
            Ok(operations)
        })?;
        self.journal.event_log().shared().departed(&pending.candidate.path, false);
        Ok(true)
    }

    fn retire_admission(&mut self, id: &str, pending: &Pending) -> io::Result<()> {
        self.unpublished.remove(id);
        let path = &pending.candidate.path;
        if self
            .roots
            .get(&pending.root)
            .is_some_and(|(root, _)| root.path.is_dir())
            && pending
                .recovery
                .as_ref()
                .is_none_or(|recovery| Path::new(&recovery.scope.root).is_dir())
            && recorded_file_is_absent(path)
        {
            self.departed(path, false, Some(id))?;
        } else {
            self.journal.state().forget_volume_checks(id, false);
        }
        Ok(())
    }

    fn retry_read_error(&mut self, id: String, mut pending: Pending, error: &io::Error) {
        // A file may allow reading attributes but deny reading data. A fresh
        // tracker has no quiet interval, so retry on the same clock as a writer.
        let now = admission_now();
        pending.busy_retry.update(Readiness::Busy, pending.quiet.retry_cadence(), || now);
        self.candidate_diagnostics.log_wait(&self.journal, now, &id, &pending.candidate.path, Some(error));
        self.delay(id, pending, now);
    }

    fn delay(&mut self, id: String, pending: Pending, now: Instant) {
        let quiet_due = pending.quiet.boundary_deadline(
            now, self.settings.watch.boundary_confirmation_seconds,
        );
        self.requeue(id, pending, quiet_due);
    }

    fn requeue(&mut self, id: String, mut pending: Pending, deadline: Instant) {
        pending.due = pending.busy_retry.deadline(deadline);
        self.due.insert(pending.deadline());
        self.pending.insert(id, pending);
    }

    fn start_batch(
        &mut self,
        id: String,
        candidates: Vec<(String, AdmittedInput)>,
        recovery: Option<Arc<Recovery>>,
        password_scope: PathBuf,
    ) -> io::Result<()> {
        let Some((root, scope)) = self.roots.get(&id) else {
            return Ok(());
        };
        let mut token = windows::random_bytes::<16>()?;
        // The other half of the token space is reserved for Toast groups.
        token[0] &= 0x7f;
        let batch_id: Arc<str> = super::hex(&token).into();
        let cancel = Cancellation::new();
        let passwords = self.passwords.snapshot();
        let password_signature = passwords.scope_signature(&password_scope);
        let mut request = Request::with_config(
            candidates.iter().map(|(_, input)| PathBuf::from(&input.candidate.path)).collect(),
            Mode::Extract,
            Arc::clone(&self.settings),
            CandidateSet::for_watch(passwords, &password_scope),
            cancel.clone(),
        );
        request.origin = Origin::Watch;
        request.cleanup_boundaries = self.roots.values().map(|(root, _)| root.path.clone()).collect();
        // Catalog-backed recovery can join ordinary and generated peers.
        // The local scope remains the fallback when no catalog row is visible.
        let catalog_recovery = recovery.is_some()
            && candidates.iter().all(|(_, input)| self.catalog.dependency_contains(scope, &input.candidate.path)
                && !self.catalog.is_owned(&input.candidate.path));
        let local_recovery = recovery.as_ref().filter(|_| !catalog_recovery);
        let nested_recovery = recovery.as_ref().is_some_and(|recovery| recovery.scope.key() != scope.key());
        if !nested_recovery {
            request.output_root = root.output.clone();
        }
        request.max_depth = cli::depth(self.settings.recursive_extract).min(recovery.as_ref().and_then(|r| r.max_depth).unwrap_or(usize::MAX));
        request.start_depth = recovery.as_deref().map_or(1, Recovery::start_depth);
        request.deep = root.deep;
        request.password_store = Some(Arc::clone(&self.passwords));
        if let Some(recovery) = local_recovery {
            request.discovery_scope = Some(recovery.scope.clone());
        } else {
            request.discovery_scope = Some(scope.clone());
            request.watch_catalog = Some(Arc::clone(&self.catalog));
        }
        let mut outputs = BTreeMap::new();
        for (id, input) in &candidates {
            restore_checkpoints(self.journal.state(), id, &input.candidate, &mut outputs, &mut request);
        }
        let layout_checked_at = self.journal.state().take_prepared_volumes(candidates.iter().map(|(key, _)| key.as_str()),
            &mut request.prepared_volumes);
        let engine = Arc::clone(&self.engine);
        let journal = Arc::clone(&self.journal);
        let hub = Arc::clone(&self.hub);
        // The activity already owns the normalized admission key. Both live
        // indexes share it without extending the activity's lifetime.
        let owners = candidates
            .iter()
            .map(|(_, input)| (input.quiet.key(), SourceOwner::from(input.candidate.path.as_str())))
            .collect();

        let toast = self
            .toast
            .as_ref()
            .map(|toast| toast.register(Arc::clone(&batch_id), self.settings.cli.language));
        let report_path = toast
            .as_ref()
            .and_then(|_| candidates.first())
            .map(|(_, input)| PathBuf::from(&input.candidate.path));
        let batch = Arc::new(WatchBatch {
            id: Arc::clone(&batch_id),
            max_depth: request.max_depth,
            deep: root.deep,
            root: id,
            recovery,
            password_scope,
            password_signature,
            groups: Mutex::new(SourceGroups { owners, ..SourceGroups::default() }),
            claimed: Mutex::new(ClaimedSources { layout_checked_at, ..ClaimedSources::default() }),
            toast,
        });
        let worker_cancel = cancel.clone();
        self.journal
            .log(history!("pipeline_request_started", owner: batch_id,
            path: candidates.first().map(|(_, input)| &input.candidate.path), count: candidates.len()));
        let observer = Arc::new(WatchObserver {
            batch: Arc::clone(&batch),
            dedup: (self.settings.watch.deduplication != config::WatchDeduplication::None)
                .then(|| DedupAdmission {
                    index: Arc::clone(&self.dedup),
                    generation: self.dedup.lock().unwrap().generation(),
                    scope: scope.clone(),
                }),
            catalog: Arc::clone(&self.catalog),
            journal,
            outputs: Mutex::new(ObservedOutputs::from(outputs)),
            hub: Arc::clone(&hub),
        });
        let request_handle = engine.submit(request, Arc::clone(&observer), move |result| {
            let cancelled = worker_cancel.cancelled();
            let report_path = report_path.filter(|_| !result.as_ref().is_ok_and(|outcome| {
                outcome.coalesced_from.is_some()
            }));
            if let (Some(toast), Some(path)) = (&observer.batch.toast, report_path) {
                let claimed = observer.batch.claimed.lock().unwrap();
                let groups = observer.batch.groups.lock().unwrap();
                let outputs = observer.outputs.lock().unwrap();
                if result.is_err() {
                    let sources = groups.owners.iter().filter_map(|(source_key, source)| {
                        if claimed.finished.contains(source_key.as_ref()) { return None; }
                        Some(groups.roots.get(source_key.as_ref())
                            .map_or(Path::new(source.path.as_ref()), |group| Path::new(&group.path)))
                    });
                    toast.record(sources, &result, cancelled,
                        |path| completion_owner(path, &outputs.paths, &groups.roots));
                } else {
                    toast.record(
                        [path.as_path()],
                        &result,
                        cancelled,
                        |path| completion_owner(path, &outputs.paths, &groups.roots),
                    );
                }
            }
            let outputs = std::mem::take(&mut *observer.outputs.lock().unwrap()).paths;
            Completed {
                cancelled,
                result,
                outputs,
            }
        });
        // Like main's task completion callback, notify only after all owned
        // children have joined. A root panic must not make Watch block in join
        // while another child still needs its durable completion reply.
        request_handle.on_ready(move || hub.batch_completed(batch_id));
        for (_, input) in &candidates {
            self.active_paths.insert(input.quiet.key(), Arc::clone(&batch.id));
        }
        self.active.insert(
            Arc::clone(&batch.id),
            Active {
                batch,
                inputs: candidates.into_iter().collect(),
                dirty: HashMap::new(),
                cancel,
                request: request_handle,
            },
        );
        Ok(())
    }

    fn cancel_display_batch(&mut self, id: &str) -> io::Result<bool> {
        if matches!(id.as_bytes().first(), Some(b'8'..=b'9' | b'a'..=b'f')) {
            let Some(toast) = &self.toast else { return Ok(false); };
            let requests = toast.stop_group(id);
            if requests.is_empty() { return Ok(true); }
            // Keep each request's existing durable boundary. An arbitrarily
            // large display group must not become a single WAL record.
            let engine = Arc::clone(&self.engine);
            let journal = Arc::clone(&self.journal);
            let result = engine.run_watch_stage("watch_cancel", || {
                let (cancellations, durable) = journal.defer_waits(|| requests.iter()
                    .filter_map(|request| self.prepare_cancel_batch(request)).collect::<Vec<_>>());
                if let Err(error) = durable {
                    journal.log(history!("watch_cancel_persistence_failed", error: error.to_string()));
                }
                for cancel in cancellations { cancel.cancel(); }
            });
            if let Err(error) = &result {
                journal.log(history!("watch_cancel_persistence_failed", error: error.to_string()));
                for request in requests { if let Some(active) = self.active.get(request.as_ref()) { active.cancel.cancel(); } }
            }
            result.map(|()| true)
        } else {
            Ok(self.cancel_batch(id))
        }
    }

    fn cancel_batch(&mut self, batch: &str) -> bool {
        let Some(cancel) = self.prepare_cancel_batch(batch) else { return false; };
        cancel.cancel();
        true
    }

    fn prepare_cancel_batch(&mut self, batch: &str) -> Option<Cancellation> {
        let Some(active) = self.active.get(batch) else {
            return None;
        };
        if active.request.is_finished() || active.cancel.cancelled() {
            return None;
        }
        let mut claimed = active.batch.claimed.lock().unwrap();
        claimed.cancelled = true;
        if claimed.coalesced {
            return Some(active.cancel.clone());
        }
        let siblings = claimed.candidates.iter()
            .filter(|(path, _)| !active.inputs.contains_key(*path))
            .filter_map(|(id, candidate)| candidate.as_ref().map(|input| (id, input)));
        let mut interrupted = crate::watch_store::NativeWatchOperations::empty();
        for (id, input) in active.inputs.iter().map(|(id, input)| (id, &input.candidate)).chain(siblings) {
            if claimed.finished.contains(id)
                || self.active_paths.get(id.as_str()).is_some_and(|owner| owner.as_ref() != batch)
                || self.hub.claims.lock().unwrap().get(id).is_some_and(|owners| owners.iter().any(|owner| owner.as_ref() != batch))
                || self.pending.get(id).is_some_and(|pending| input.baseline.content_changed(&pending.candidate))
                || recorded_file_is_absent(&input.path)
            {
                continue;
            }
            interrupted.put_entry(Arc::new(observed_entry(input, EntryStatus::Interrupted)));
            if let Some(pending) = self.pending.remove(id) {
                self.due.remove(&pending.deadline());
                self.unpublished.remove(id.as_str());
            }
        }
        // Claims now see the cancellation flag. The scheduler applies any
        // completion after this commit, so the durable wait needs no claim lock.
        drop(claimed);
        if let Err(error) = self.journal.commit(true, |_| Ok(interrupted)) {
            self.journal.log(history!("watch_cancel_persistence_failed", owner: batch, error: error.to_string()));
        }
        // Stop the workers even when the state volume failed the durable write.
        Some(active.cancel.clone())
    }

    fn abandon_completed(&mut self, batch: &str) {
        if let Some(active) = self.active.remove(batch) {
            // Its completion notification guarantees the join cannot depend
            // on another scheduler turn. Preserve all durable recovery intent.
            let _ = active.request.join();
        }
        self.release_request_display_claims(batch);
    }

    fn complete_roots(&mut self, roots: Vec<RootCompleted>) -> io::Result<()> {
        if roots.is_empty() { return Ok(()); }
        let engine = Arc::clone(&self.engine);
        let journal = Arc::clone(&self.journal);
        let waiting: Vec<_> = roots.iter().map(|root| Arc::clone(&root.reply)).collect();
        let result = engine.run_watch_stage("watch_complete_state", || {
            roots.into_iter().filter_map(|root| {
                if !self.active.contains_key(&root.batch) {
                    root.reply.complete(Err(io::Error::other("Watch request already retired")));
                    return None;
                }
                let reply = super::cli::reporting::FailedReply(Arc::clone(&root.reply));
                let request = root.request;
                let (result, tickets) = journal.prepare_waits(|| self.prepare_root(root));
                Some((reply, request, result, tickets))
            }).collect::<Vec<_>>()
        }).map(|replies| {
            // The Watch scheduler owns the batch boundary. Return its blocking
            // stage to other requests before waiting for WAL acknowledgements.
            let mut failure = None;
            for (reply, request, result, tickets) in replies {
                let durable = journal.wait_prepared(tickets);
                let result = result.and_then(|(outcome, members)| durable.map(|()| {
                    engine.retire_watch_inputs(request, &members);
                    outcome
                }));
                if let Err(error) = &result {
                    failure = Some(io::Error::new(error.kind(), error.to_string()));
                }
                reply.0.complete(result);
            }
            failure.map_or(Ok(()), Err)
        });
        if let Err(error) = &result {
            for reply in waiting { reply.complete(Err(io::Error::new(error.kind(), error.to_string()))); }
        }
        result?
    }

    #[cfg(test)]
    fn complete_root(&mut self, root: RootCompleted) -> io::Result<()> {
        self.complete_roots(vec![root])
    }

    fn prepare_root(&mut self, root: RootCompleted) -> io::Result<(Outcome, HashSet<String>)> {
        let Some(active) = self.active.get_mut(&root.batch) else {
            return Err(io::Error::other("Watch request already retired"));
        };
        let mut inputs = HashMap::new();
        let mut dirty = HashMap::new();
        let ungrouped = (!root.groups.contains_key(&root.root_key)).then_some(&root.root_key);
        for member in root.groups.keys().chain(ungrouped) {
            if let Some((path, change)) = active.dirty.remove_entry(member) { dirty.insert(path, change); }
            if let Some((path, input)) = active.inputs.remove_entry(member) {
                inputs.insert(path, input);
            }
        }
        crate::collections::trim_map(&mut active.inputs);
        if active.dirty.capacity() > 256 { crate::collections::trim_map(&mut active.dirty); }
        let batch = Arc::clone(&active.batch);
        let context = CompletionContext {
            batch: &batch, inputs, dirty, groups: &root.groups,
        };
        let result = self.apply_completion(context, root.completed);
        if let Some(group) = root.groups.values().next() {
            self.journal.event_log().shared().release(&root.batch, Some(&group.path));
        }
        let (outcome, _) = result?;
        self.engine.release_watch_outputs(root.request, &outcome.checkpoints);
        // Only the root's Toast callback reads this reply. Release all other
        // receipts before batching WAL waits with unrelated completions.
        let outcome = if batch.toast.is_some() { outcome } else { Outcome::default() };
        // Move the alias keys into the release set once projection has finished.
        let mut retired: HashSet<_> = root.groups.into_keys().collect();
        retired.insert(root.root_key);
        let mut claimed = batch.claimed.lock().unwrap();
        let mut groups = batch.groups.lock().unwrap();
        retired.retain(|member| !groups.members.contains_key(member));
        // Completion has consumed the observations, including dirty paths.
        // Keep a shared member's original generation until its last owner settles.
        for member in &retired {
            claimed.candidates.remove(member);
            claimed.revised.remove(member);
            claimed.deduplicated.remove(member);
            claimed.finished.remove(member);
            groups.owners.remove(member.as_str());
        }
        crate::collections::trim_map(&mut claimed.candidates);
        crate::collections::trim_map(&mut claimed.revised);
        crate::collections::trim_map(&mut groups.owners);
        if claimed.finished.capacity() > 256 { crate::collections::trim_set(&mut claimed.finished); }
        if claimed.deduplicated.capacity() > 256 { crate::collections::trim_set(&mut claimed.deduplicated); }
        Ok((outcome, retired))
    }

    fn complete_requests(&mut self, batches: Vec<Arc<str>>) -> io::Result<()> {
        if batches.is_empty() { return Ok(()); }
        let engine = Arc::clone(&self.engine);
        let journal = Arc::clone(&self.journal);
        // Hub publishes these only after request completion. Their join cannot
        // wait for a root reply, unlike arbitrary still-active requests.
        let result = engine.run_watch_stage("watch_complete_state", || {
            let mut prepared = Vec::with_capacity(batches.len());
            for batch in &batches {
                // main gathers every finished request independently. A failed
                // sibling must not suppress another request's projection.
                prepared.push(journal.prepare_waits(|| self.complete(batch)));
            }
            prepared
        }).and_then(|prepared| {
            let mut result = Ok(());
            for (completion, tickets) in prepared {
                let durable = journal.wait_prepared(tickets);
                match completion.and_then(|finish| durable.map(|()| finish)) {
                    Ok(Some(finish)) => finish.publish(),
                    Ok(None) => {},
                    Err(error) => result = Err(error),
                }
            }
            result
        });
        if result.is_err() {
            for batch in &batches { self.abandon_completed(batch); }
        }
        result?;
        if batches.iter().any(|batch| self.flatten_retries.contains_key(batch.as_ref())) {
            engine.run_watch_stage("watch_flatten_recovery", || {
                batches.iter().try_for_each(|batch| {
                    let Some(ids) = self.flatten_retries.remove(batch.as_ref()) else { return Ok(()); };
                    self.retry_batch_flattens(batch, ids, true)
                })
            })??;
        }
        Ok(())
    }

    fn complete(&mut self, batch: &str) -> io::Result<Option<super::toast::Finish>> {
        let Some(active) = self.active.remove(batch) else { return Ok(None); };
        let result = active.request.join()
            .map_err(|_| io::Error::other("Watch extraction request failed"))
            .and_then(|mut completed| {
                completed.cancelled |= active.cancel.cancelled();
                let groups = std::mem::take(&mut *active.batch.groups.lock().unwrap()).into_aliases();
                self.apply_completion(CompletionContext {
                    batch: &active.batch, inputs: active.inputs, dirty: active.dirty, groups: &groups,
                }, completed).map(|(_, finish)| finish)
            });
        self.release_request_display_claims(batch);
        result
    }

    fn observe_released_member(&mut self, root: &str, id: &str, claimed: &Mutex<ClaimedSources>,
        change: DeferredChange) -> io::Result<bool> {
        let DeferredChange { removed, heads } = change;
        if removed && recorded_file_is_absent(id) {
            // A departure can race the publication of a successful range.
            self.retire_missing_entries(Some(id), false, Vec::new())?;
            self.invalidate_member(id, false, None)?;
            return Ok(false);
        }
        if !self.pending.contains_key(id) {
            let before = claimed.lock().unwrap().candidates.get(id).and_then(Option::as_ref).cloned();
            // The lookup key is case-folded. Keep the physical spelling used by
            // discovery so a write during publication can match its saved layout.
            let path = before.as_ref().map_or(id, |row| row.path.as_str());
            // Only a surviving blocker may authorize a retry outside the watched root.
            let admission = if heads.is_empty() { CandidateAdmission::Observe } else { CandidateAdmission::VolumeRetry };
            self.observe_candidate_with_event(root, path.to_owned(), admission,
                None, before.as_ref(),
                Some(if removed { &CandidateEvent::Removed }
                    else { &CandidateEvent::Business("pipeline_claim_released") }), None)?;
        }
        self.retain_retry_heads(id, heads, None);
        Ok(self.pending.contains_key(id))
    }

    fn apply_completion(&mut self, mut active: CompletionContext<'_>, completed: Completed) -> io::Result<(Outcome, Option<super::toast::Finish>)> {
        // Root and request completion already run on the shared blocking stage.
        let batch = active.batch;
        let mut dirty = std::mem::take(&mut active.dirty);
        let cancelled = completed.cancelled;
        let result = self.apply_completion_blocking(&mut active, completed, &mut dirty)?;
        // Publish the old generation first. An interrupted blocker then
        // suppresses only that generation, not a replacement during claim.
        for (path, change) in dirty {
            if self.observe_released_member(&batch.root, &path, &batch.claimed, change)? {
                if let Some(group) = active.groups.get(&path).filter(|_| !cancelled) {
                    self.pending[&path].quiet.retry_head(Path::new(&group.path));
                }
            } else {
                if let Some(entry) = self.journal.state().entry_by_key(&path)
                    .filter(|entry| entry.waits_for_volume()) {
                    self.check_volume_waiter(&entry, None)?;
                }
            }
        }
        Ok(result)
    }

    fn apply_completion_blocking(&mut self, active: &mut CompletionContext<'_>, completed: Completed,
        dirty: &mut HashMap<String, DeferredChange>) -> io::Result<(Outcome, Option<super::toast::Finish>)> {
        let request = active.batch;
        let batch = request.id.as_ref();
        let published_outputs = if completed.outputs.is_empty() {
            Vec::new()
        } else {
            self.ensure_dependency_observers(&request.root, completed.outputs.keys().map(Path::new))?;
            let keys = active_outputs::keys(completed.outputs.keys());
            let scopes = self.roots.values().map(|(_, scope)| scope);
            self.catalog.publish_outputs(keys, scopes, &self.deep_options, OutputOrigin::Watch(&request.root))?
        };
        let groups = active.groups;
        let start_depth = request.recovery.as_deref().map_or(1, Recovery::start_depth);
        let outcome = completed.result.as_ref().ok();
        let coalesced_from = outcome.and_then(|outcome| outcome.coalesced_from);
        let input_failures = outcome.map(Outcome::input_failures).unwrap_or_default();
        let (by_path, mut success_counts) = outcome.map(|outcome|
            completion_archives(outcome, &completed.outputs, groups, &input_failures)).unwrap_or_default();
        let selected_head = |id: &str| {
            let [archive] = by_path.get(id)?.as_slice() else { return None; };
            (archive.depth == start_depth && archive.failure.is_none() && !archive.partial
                && archive.source_paths.len() > 1).then_some(archive.path.as_path())
        };
        let final_request = !self.active.contains_key(batch);
        // Shared candidates have no unique alias until the last owner settles.
        let shared = final_request && !completed.cancelled && request.recovery.is_none();
        let paths = groups.iter().map(|(id, group)| (id, Some(group.as_ref())))
            .chain(shared.then(|| by_path.keys()).into_iter().flatten()
                .filter(|id| !groups.contains_key(*id)).map(|id| (id, None)));
        consume_claimed_pending(
            &mut self.pending, &mut self.due, &mut self.unpublished,
            paths.filter(|(id, _)| self.active_paths.get(id.as_str()).is_none_or(|owner| owner == &request.id)),
            selected_head, &request.claimed, &mut active.inputs, &self.hub.completed_families,
            |id, current| {
                if dirty.get(id).is_some_and(|change| !change.removed && change.heads.is_empty()) {
                    dirty.remove(id);
                }
                self.catalog.remember_observation(&current.path, current.baseline, quiet::is_boundary(current));
            },
        );
        let mut unfinished = HashSet::new();
        if completed.cancelled && coalesced_from.is_none() {
            let state = self.journal.state();
            for (id, input) in &active.inputs {
                let Some(record) = state.pending_by_key(id) else {
                    continue;
                };
                let outputs = record.outputs();
                if let Some(output) = outputs.uncommitted().find_map(|(key, row)| {
                    let path = row.path(key);
                    recovery_output_matches(path, row.identity).unwrap_or(true).then_some(path)
                }) {
                    unfinished.insert(id.clone());
                    self.journal
                        .log(history!("watch_cancel_output_pending", owner: batch,
                        path: input.candidate.path, output_dir: output));
                };
            }
        }
        let finish = request.toast.as_ref().filter(|_| final_request).and_then(|toast| {
            toast.prepare_finish(
                &completed.result,
                completed.cancelled && coalesced_from.is_none(),
                !unfinished.is_empty(),
                |path| completion_owner(path, &completed.outputs, groups),
            )
        });
        {
            // A root finishes while the batch is still active. Only the final
            // request (removed before joining) owns the remaining claims.
            let remaining = (!final_request).then(|| request.groups.lock().unwrap());
            let claimed = final_request.then(|| request.claimed.lock().unwrap());
            let mut claims = self.hub.claims.lock().unwrap();
            let mut release = |path: &str| {
                if remaining.as_ref().is_some_and(|groups| groups.members.contains_key(path)) { return; }
                if claims.get_mut(path).is_some_and(|owners| owners.remove_last(batch)) {
                    claims.remove(path);
                }
            };
            for path in completion_claims(groups, claimed.as_deref()) { release(path); }
            for id in active.inputs.keys() { release(id); }
            crate::collections::trim_map(&mut claims);
            drop(claims);
            drop(remaining);
            // Changes observed during ownership belong to the next generation.
            for path in completion_claims(groups, claimed.as_deref()) {
                if let Some(pending) = self.pending.get(path) {
                    if let Some(group) = groups.get(path).filter(|_| !completed.cancelled) {
                        pending.quiet.retry_head(Path::new(&group.path));
                    }
                    self.due.insert(pending.deadline());
                }
            }
        }
        for id in active.inputs.keys() {
            self.active_paths.remove(id.as_str());
            if let Some(pending) = self.pending.get(id) {
                self.due.insert(pending.deadline());
            }
        }
        if coalesced_from.is_some() {
            // The leader publishes the physical outcome and its blockers.
            // Retire only follower observations which are still current.
            use crate::watch_store::NativeWatchOperations;
            self.journal.commit(false, |state| {
                let mut operations = NativeWatchOperations::empty();
                for (id, input) in &active.inputs {
                    if !self.pending.contains_key(id) && state.pending_by_key(id)
                        .is_some_and(|record| record.baseline == input.candidate.baseline && !record.has_output_work())
                    {
                        operations.retire_pending(id.clone());
                    }
                }
                Ok(operations)
            })?;
            self.arm_idle_cleanup();
            return Ok((Outcome::default(), finish));
        }
        // A producer can rename an admitted file before discovery opens it.
        // Do not transfer the old name's observation as a settled delivery.
        // Use the same absence check as for sources consumed by cleanup.
        let sources = match &completed.result {
            Ok(outcome) => outcome.archives.iter()
                .flat_map(|archive| archive.source_paths.iter().map(PathBuf::as_path))
                .chain(outcome.errors.iter().map(|error| error.path.as_path()))
                .collect::<HashSet<_>>(),
            Err(_) if !completed.cancelled => active.inputs.values().map(|input| Path::new(&input.candidate.path)).collect(),
            Err(_) => HashSet::new(),
        };
        let consumed = self.catalog.retire_consumed(sources.into_iter());
        if !consumed.is_empty() {
            let mut index = self.hub.completed_families.0.lock().unwrap();
            for path in consumed { CompletedFamilies::take(&mut index, &path, false); }
        }
        let outcome = match &completed.result {
            Ok(outcome) => outcome,
            Err(error) if completed.cancelled => {
                self.journal.log(history!("pipeline_request_interrupted", owner: batch, error: error.to_string()));
                self.arm_idle_cleanup();
                return Ok((Outcome::default(), finish));
            }
            Err(error) => {
                let mut absent = crate::watch_store::NativeWatchOperations::empty();
                let error_kind = error.kind();
                let error = error.to_string();
                for (id, input) in &active.inputs {
                    self.retry_pipeline_error(active, id, &input.candidate.path, &error, error_kind, &mut absent)?;
                }
                self.journal.commit(true, |_| Ok(absent))?;
                self.persist_candidates(BTreeMap::new(), true)?;
                self.arm_idle_cleanup();
                return Ok((Outcome::default(), finish));
            }
        };
        for archive in &outcome.archives {
            if let Some(failure) = archive
                .failure
                .as_ref()
                .filter(|failure| failure.evidence.is_some() || matches!(failure.context.as_deref(),
                    Some(crate::pipeline::FailureContext::Discovery { .. })))
            {
                // Emit once per logical archive, including carrier segments and
                // recursive children, rather than repeating it for every volume.
                self.journal.log(history!("archive_failure_evidence", path: archive.path,
                    owner: batch, depth: archive.depth, offset: archive.offset, failure: DiagnosticFailure(failure)));
            }
        }
        if outcome.cleanup_results.iter().any(|cleanup| cleanup.mode == "flatten") {
            for path in completed.outputs.keys() {
                let id = format!("flatten|{path}");
                if matches!(self.journal.state().runtime_record(&id), Some(RuntimeRecord::Flatten(record)) if record.cleanup_batch.as_deref() == Some(batch)) {
                    self.flatten_retries.entry(batch.to_owned()).or_default().insert(id);
                }
            }
        }
        for cleanup in &outcome.cleanup_results {
            self.journal.log(history!("pipeline_cleanup_failed", path: cleanup.path,
                owner: batch, cleanup: cleanup),
            );
        }
        let mut last_change = None;
        let mut changed_peers = HashMap::new();
        for error in &outcome.errors {
            if let crate::pipeline::InputErrorKind::WatchInputChanged(change) = &error.kind {
                // Rediscovery attaches the same change to each admitted alias.
                // Process the member list once even for a large volume set.
                if completed.cancelled || last_change == Some(Arc::as_ptr(change)) { continue; }
                last_change = Some(Arc::as_ptr(change));
                // Preflight can reject a plan before it has claimed a source
                // group. Only the changed physical inputs need a new gate.
                for path in &change.members {
                    let id = key(path);
                    let heads = dirty.remove(&id).unwrap_or_default().heads;
                    if !self.pending.contains_key(&id) {
                        self.observe_candidate_with_event(&request.root, path.to_string_lossy().into_owned(),
                            CandidateAdmission::Retry, request.recovery.clone(), None,
                            Some(&CandidateEvent::Business("pipeline_input_changed")), None)?;
                    }
                    self.retain_retry_heads(&id, heads, Some(&change.entry));
                    if path == &change.entry && !groups.contains_key(&id) {
                        changed_peers.entry(crate::scan::catalog::catalog_stem(&id)).or_insert(id);
                    }
                }
                continue;
            }
            if error.kind == crate::pipeline::InputErrorKind::FilesystemScan {
                // Discovery diagnostics do not change extraction completion.
                // Preserve the diagnostic without turning an accepted archive
                // or a retryable blocker into a terminal Watch failure.
                self.journal.log(history!("filesystem_scan_failed",
                    path: error.path, owner: batch, error: error.message));
            }
        }
        let error_paths = completion_input_errors(&outcome.errors, &completed.outputs, groups, &active.inputs);
        // Before grouping, a changed peer may be the only retry trigger.
        // Attach unresolved seeds to one readiness check per affected bucket.
        if !changed_peers.is_empty() {
            let mut stem = String::new();
            for (id, input) in &active.inputs {
                if groups.contains_key(id) || by_path.contains_key(id) || error_paths.contains_key(id) { continue; }
                crate::scan::catalog::catalog_stem_into(id, &mut stem);
                if let Some(peer) = changed_peers.get(&stem) {
                    self.retain_retry_heads(peer, Default::default(), Some(Path::new(&input.candidate.path)));
                }
            }
        }
        drop(changed_peers);
        let mut operations = crate::watch_store::NativeWatchOperations::empty();
        let current_password_signature = std::cell::OnceCell::new();
        let password_updated = |record: &crate::watch_store::EntryRecord, scheduler: &Self| {
            record.password_signature()
                .is_some_and(|before| {
                    before != current_password_signature.get_or_init(|| {
                        scheduler.passwords.snapshot().scope_signature(&request.password_scope)
                    })
                })
        };
        let mut retry = Vec::new();
        let mut regrouped_recoveries = Vec::new();
        let mut published = HashSet::new();
        let parent = request.recovery.as_ref().and_then(|recovery| recovery.parent.as_ref())
            .filter(|_| !active.inputs.is_empty());
        let mut resumed = match parent {
            Some(parent) => continuation::Continuation::load(&self.journal, &parent.id)?
                .map(|continuation| (parent.id.clone(), continuation)),
            None => None,
        };
        let mut parents = HashMap::<String, (String, continuation::Continuation)>::new();
        let mut continuations = Vec::new();
        let generated = std::cell::OnceCell::new();
        let layout_checked_at = request.claimed.lock().unwrap().layout_checked_at;
        let recovery_receipts = std::cell::OnceCell::new();
        let recovery_receipts = || recovery_receipts.get_or_init(|| RecoveryReceipts::new(&outcome.checkpoints));
        for archive in outcome
            .archives
            .iter()
            .filter(|archive| archive.depth > start_depth && nested_retry(archive, &input_failures))
        {
            let input_failure = &input_failures[&crate::path_keys::path_key(&archive.path.to_string_lossy())];
            let failure = input_failure.failure().expect("retained input has a retry cause");
            let lost = failure.worker_lost();
            let retry_execution = lost || failure.output_filesystem_error();
            if retry_execution && completed.cancelled { continue; }
            let id = key(&archive.path);
            if !published.insert(id.clone()) { continue; }
            let Some((candidate, generation)) = crate::postprocess::watch_candidate_with_generation(&archive.path, None)? else {
                continue;
            };
            // The completion must not grant recovery to a replacement made
            // after this nested input was examined by the pipeline.
            let sources = generated.get_or_init(|| outcome.generated_sources.iter()
                .map(|source| (key(source.path()), source)).collect::<HashMap<_, _>>());
            if !sources.get(&id).is_some_and(|source| source.matches(&generation)) { continue; }
            if self.active_paths.contains_key(id.as_str()) {
                continue;
            }
            if is_only_blocked_layout(archive, by_path.get(&id).map_or(&[], ArchiveGroup::as_slice))
                && self.hub.completed_families.covers(&archive.path, request.deep, Some(archive)) {
                operations.finish_pending(&candidate.path, None);
                continue;
            }
            let regroup = failure.kind == FailureKind::MissingVolume || archive.source_paths.len() > 1;
            if let Some(pending) = self.pending.get(&id) {
                if candidate.baseline.content_changed(&pending.candidate) {
                    continue;
                }
                if !regroup {
                    let pending = self.pending.remove(&id).unwrap();
                    self.due.remove(&pending.deadline());
                    self.unpublished.remove(id.as_str());
                    self.journal.state().forget_volume_checks(&id, false);
                }
            }
            let group = Arc::new(TaskGroup::from_paths(&archive.path, &archive.source_paths, archive.source_paths.len() > 1));
            let directory = archive.path.parent().unwrap_or(Path::new(""));
            let continuation = resumed.as_mut().or_else(|| {
                let owner = completion_owner(&archive.path, &completed.outputs, groups)?;
                Some(parents.entry(owner.clone()).or_insert_with(|| {
                    (continuation::Continuation::id(batch, &owner), continuation::Continuation::default())
                }))
            });
            let parent = continuation.map(|(record, continuation)| {
                continuation.block(id.clone());
                continuation::Parent { id: record.clone(), depth: archive.depth }
            });
            // A generated input resumes at its original depth and password scope.
            let recovery = Recovery {
                max_depth: Some(request.max_depth),
                scope: NativeDiscoveryScope::new(directory.to_string_lossy().into_owned(), Some(0), Vec::new()),
                password_scope: request.password_scope.clone(),
                parent,
            };
            let mut entry = make_blocker(
                &candidate,
                &super::failure::message(failure, self.settings.cli.language),
                input_failure,
                &request.password_signature,
                Some(&group),
                Some(&recovery),
                &request.password_scope,
            );
            let record = Arc::make_mut(&mut entry);
            store_checkpoints(record, &recovery_receipts().select(archive.source_paths.iter().map(PathBuf::as_path)));
            let payload = record.payload_mut();
            payload.layout_checked_at = layout_checked_at;
            payload.generated_sources = Some(archive.source_paths.iter()
                .filter_map(|path| sources.get(&key(path)).copied()).cloned().collect());
            let route_root = &request.root;
            let (root, scope) = &self.roots[route_root];
            payload.source_input_root = Some(Path::new(&scope.root).into());
            if regroup {
                for path in &group.members {
                    if scope.contains(path) && !self.catalog.is_owned(path) {
                        self.scan_options(root.deep)?.catalog_update(
                            &self.catalog, scope, Some(path), CatalogUpdate::Inventory,
                        )?;
                    }
                }
            }
            let password_updated = password_updated(&entry, self);
            let pending = regroup.then(|| self.pending.get_mut(&id)).flatten();
            let handed_off = pending.is_some();
            if let Some(queued) = &pending { self.unpublished.insert(queued.quiet.key()); }
            // The owner can be consumed before this child resumes. Persist the child's
            // admission in the same transaction as its parent and recovery receipts.
            if retry_execution {
                let update = (candidate.path.clone(), candidate.baseline, scope.root.clone(),
                    entry.failure_payload.as_ref().and_then(|payload| payload.discovery_scope.clone()));
                operations.observe_pending(update, true, recovery.password_scope.to_string_lossy().into_owned(), true);
            }
            handoff_nested_blocker(&mut entry, route_root, root,
                recovery, pending);
            if handed_off || retry_execution {
                operations.put_entry(entry);
            } else {
                operations.finish_pending(&candidate.path, Some(entry));
            }
            if lost {
                retry.push((candidate.path.clone(), CandidateAdmission::ExplicitRetry));
            } else if (regroup && !self.pending.contains_key(&id)) || password_updated {
                retry.push((candidate.path.clone(), if password_updated {
                    CandidateAdmission::PasswordRetry
                } else { CandidateAdmission::Retry }));
            }
        }
        let output_containers = completion_output_containers(outcome);
        let completion_event = |mut event: TaskEvent, archives: &[&ArchiveResult], group: Option<&Arc<TaskGroup>>| {
            event.owner = Some(Arc::clone(&request.id));
            event.output = completion_output(archives.iter().filter_map(|item| item.output.as_deref()), &output_containers);
            if event.segments.is_none() && event.event.terminal() {
                if let Some(archive) = archives.iter().find(|item| item.depth == start_depth && item.source_paths.len() > 1) {
                    event.group = Some(Arc::new(TaskGroup::from_paths(&archive.path, &archive.source_paths, true)));
                } else {
                    event.group = group.filter(|group| group.members.len() > 1).cloned();
                }
            }
            event
        };
        let mut projected_groups = HashSet::new();
        let mut reported_discovery = HashSet::new();
        for (id, input) in &active.inputs {
            let candidate = &input.candidate;
            if self.pending.contains_key(id) || unfinished.contains(id) {
                continue;
            }
            // A shared proposal has no unique owner until selection. Resolve
            // its successful aliases from the actual result, so each physical
            // arrival retires its own WAL row but only one head publishes done.
            let group = groups.get(id);
            let canonical = group.map(|group| Path::new(&group.path)).or_else(|| {
                selected_head(id).filter(|_| !error_paths.contains_key(id))
            }).map_or(Cow::Borrowed(candidate.path.as_str()), |path| path.to_string_lossy());
            let canonical_key = if canonical.as_ref() == candidate.path {
                Cow::Borrowed(id.as_str())
            } else {
                Cow::Owned(key(canonical.as_ref()))
            };
            let canonical_id = canonical_key.as_ref();
            let alias = (canonical_id != id).then_some(id.as_str());
            let archives = by_path.get(canonical_id).or_else(|| alias.and_then(|id| by_path.get(id)))
                .map(ArchiveGroup::as_slice);
            let input_error = error_paths.get(canonical_id).or_else(|| alias.and_then(|id| error_paths.get(id)));
            if let Some(error) = input_error {
                if !completed.cancelled && matches!(error.kind, crate::pipeline::InputErrorKind::WatchInputChanged(_)) {
                    operations.complete_entry(&candidate.path, None, false, true);
                    continue;
                }
                if let crate::pipeline::InputErrorKind::WatchDiscoveryIo(kind) = error.kind {
                    if !completed.cancelled {
                        self.retry_pipeline_error(active, id, &candidate.path,
                            &error.message, kind, &mut operations)?;
                        continue;
                    }
                }
            }
            // One logical result owns the blocker and archive evidence. For
            // the other volumes, retire only their physical pending records.
            if !completed.cancelled {
                if id != canonical_id {
                    operations.complete_entry(&candidate.path, None, resumed.is_some(), true);
                }
                if self.pending.contains_key(canonical_id)
                    || !projected_groups.insert(canonical_key.clone())
                {
                    continue;
                }
            }
            let discovery_failure = input_error.and_then(|error| error.failure.as_deref());
            let failed_archive = (input_error.is_none() || discovery_failure.is_some())
                .then(|| archives.and_then(|items| completion_failed_archive(items, &input_failures))).flatten();
            let (mut segments, segment_blockers) = archives
                .filter(|_| group.is_some() && !completed.cancelled)
                .and_then(|archives| completion_segments(archives, start_depth, &input_failures, self.settings.cli.language))
                .map_or((None, InputFailure::default()), |(rows, blockers)| (Some(rows), blockers));
            // Keep the physical claim retryable if any segment is blocked,
            // even if another segment finished with a terminal failure.
            let segment_blocker = watch_retryable(&segment_blockers, false).then_some(&segment_blockers);
            let input_failure = segment_blocker.or_else(|| failed_archive.and_then(|archive| input_failures
                .get(&crate::path_keys::path_key(&archive.path.to_string_lossy()))));
            let failure = segment_blocker.and_then(InputFailure::failure).or(discovery_failure)
                .or_else(|| input_failure.and_then(InputFailure::failure));
            let defer_output = !completed.cancelled && failure.is_some_and(Failure::output_filesystem_error)
                && failed_archive.is_some_and(|archive| archive.depth == start_depth);
            if let Some(lost) = failure.filter(|f| !completed.cancelled
                && failed_archive.is_some_and(|archive| archive.depth == start_depth)
                && f.worker_lost()) {
                self.retry_pipeline_error(active, canonical_id, &canonical,
                    &lost.message, io::ErrorKind::BrokenPipe, &mut operations)?;
                continue;
            }
            let failure_message = failure.map(|failure| super::failure::message(failure, self.settings.cli.language));
            let error = failure_message.as_deref()
                .or_else(|| input_error.map(|error| error.message.as_str()));
            let multipart_failure = failed_archive.is_some_and(|archive| archive.depth == start_depth)
                && group.is_some_and(|group| group.members.len() > 1);
            let blocker = input_failure.filter(|input| watch_retryable(input, multipart_failure));
            let retryable = blocker.is_some();
            let admitted = if completed.cancelled || id == canonical_id {
                Some(candidate)
            } else {
                active.inputs.get(canonical_id).map(|input| &input.candidate)
            };
            // A failed multipart read can precede delivery of the writer's
            // notification. Reconcile the claimed versions before persisting
            // a password/layout blocker. The changed member owns the retry.
            if multipart_failure && !completed.cancelled && !defer_output && request.recovery.is_none()
                && !archives.is_some_and(|items| items.iter().any(|item| item.partial || item.failure.is_none()))
            {
                let mut changed = false;
                for member in &group.unwrap().members {
                    let member_id = key(member);
                    let change = dirty.remove(&member_id).unwrap_or_default();
                    if self.observe_released_member(&request.root, &member_id, &request.claimed, change)? {
                        self.pending[&member_id].quiet.retry_head(Path::new(&group.unwrap().path));
                        changed = true;
                    }
                }
                if changed {
                    if !self.pending.contains_key(canonical_id) {
                        operations.complete_entry(&canonical, None, false, admitted.is_some());
                    }
                    continue;
                }
            }
            // Recovery evidence belongs to the execution snapshot. The
            // original admission can be older, and a fresh open can be newer.
            let has_receipts = !outcome.checkpoints.is_empty() && request.recovery.is_none()
                && !completed.cancelled;
            let sealed = if (error.is_some() || has_receipts) && !completed.cancelled {
                request.claimed.lock().unwrap().candidates.get(canonical_id).and_then(Option::as_ref).cloned()
            } else { None };
            let candidate = if let Some(input) = sealed {
                std::borrow::Cow::Owned(input)
            } else if let Some(input) = admitted {
                std::borrow::Cow::Borrowed(input)
            } else if error.is_none() {
                // Successful source cleanup may already have removed the
                // head. No blocker observation is needed for a success.
                let mut head = candidate.clone();
                head.path = canonical.as_ref().to_owned();
                std::borrow::Cow::Owned(head)
            } else {
                let Ok(Some(head)) = watch_candidate_for_path(Path::new(canonical.as_ref()), None) else {
                    continue;
                };
                std::borrow::Cow::Owned(head)
            };
            // Project a tail's result onto its head, but only this completion's
            // admitted observations can release a durable output owner.
            let finish = |ops: &mut crate::watch_store::NativeWatchOperations, entry, settled| {
                ops.complete_entry(&candidate.path, entry, settled, admitted.is_some());
            };
            // A retained terminal child may outlive its successfully consumed
            // outer source. That is still this owner's failure.
            let check_failure_source = error.is_some()
                && !failed_archive.is_some_and(|archive| archive.depth > 1)
                && (discovery_failure.is_none() || retryable);
            let save_ranges = has_receipts && candidate.baseline.change_usn > 0
                && (error.is_none() || segments.is_some() && failed_archive.is_some_and(|archive| archive.depth == start_depth));
            // Probe once after cleanup, before indexing or packing any ranges.
            let absent = (check_failure_source || save_ranges) && recorded_file_is_absent(&canonical);
            let stale = check_failure_source && (absent || !retryable && group.is_some_and(|group| {
                group.members.len() > 1 && group.members.iter().any(|path| {
                    match filesystem::watch_file_is_ready(path) {
                        Ok(ready) => !ready,
                        Err(error) => error.kind() == io::ErrorKind::NotFound,
                    }
                })
            }));
            if stale {
                // A sibling can trigger discovery while the selected head is
                // being renamed or consumed by a different request. Its old
                // name no longer represents a live extraction failure.
                let entry = (canonical.as_ref() != candidate.path)
                    .then(|| self.journal.state().entry(&candidate.path)).flatten();
                finish(&mut operations, entry, false);
                continue;
            }
            if (retryable || discovery_failure.is_some_and(|failure| failure.kind == FailureKind::MissingVolume || failure.is_password_retry()))
                && (failed_archive.is_some() || !self.settings.filesystem.read_views.has_mapped_views())
                && failed_archive.is_none_or(|archive| is_only_blocked_layout(archive, archives.unwrap_or_default()))
                && self.hub.completed_families.covers(Path::new(canonical.as_ref()), request.deep, failed_archive) {
                finish(&mut operations, None, false);
                continue;
            }
            // An ordinary arrival can resolve to a generated head. That is a
            // new top-level attempt; any subsequent blocker stays at that head
            // with this attempt's depth/password context, not the old decision.
            let regrouped_recovery = (retryable && request.recovery.is_none()
                && self.catalog.generated_observation(&candidate.path).is_some()).then(|| Recovery {
                    max_depth: Some(request.max_depth),
                    scope: NativeDiscoveryScope::new(Path::new(&candidate.path).parent().unwrap_or(Path::new(""))
                        .to_string_lossy().into_owned(), Some(0), Vec::new()),
                    password_scope: request.password_scope.clone(),
                    parent: None,
                });
            let deferred = parents.remove(canonical_id);
            let recovery = request.recovery.as_deref().or(regrouped_recovery.as_ref());
            let linked_recovery = blocker.and_then(|_| resumed.as_ref().or(deferred.as_ref())).map(|(id, _)| {
                let mut recovery = recovery.cloned().unwrap_or_else(|| Recovery {
                    max_depth: Some(request.max_depth),
                    scope: self.roots[&request.root].1.clone(),
                    password_scope: request.password_scope.clone(),
                    parent: None,
                });
                recovery.parent = Some(continuation::Parent { id: id.clone(), depth: start_depth });
                recovery
            });
            let recovery = linked_recovery.as_ref().or(recovery);
            let record = if completed.cancelled {
                // Only the cancelled generation is retired. A generation
                // queued while the batch was in flight is left in the WAL.
                self.journal
                    .state()
                    .entry(&candidate.path)
                    .filter(|entry| entry.status == EntryStatus::Interrupted)
            } else if let Some(blocker) = blocker {
                error.map(|error| {
                    let record_error = if discovery_failure.is_some() {
                        blocker.failure()
                            .map(|failure| super::failure::message(failure, self.settings.cli.language))
                    } else {
                        None
                    };
                    let mut entry = make_blocker(
                        &candidate,
                        record_error.as_deref().unwrap_or(error),
                        blocker,
                        &request.password_signature,
                        group,
                        recovery,
                        &request.password_scope,
                    );
                    let record = Arc::make_mut(&mut entry);
                    if let Some(plan) = failed_archive.filter(|archive| segments.is_none()
                        && archive.scan_layout.is_none() && archive.discovery_source == crate::pipeline::DiscoverySource::Relations)
                        .and_then(|archive| archive.volume_attempts.as_deref()) {
                        record.partition_volumes(plan);
                        self.hub.completed_families.resolve(record, request.deep);
                    }
                    store_checkpoints(record, &recovery_receipts().select([Path::new(canonical.as_ref())]));
                    let payload = record.payload_mut();
                    payload.layout_checked_at = layout_checked_at;
                    payload.segments = segments.take();
                    if recovery.is_some() {
                        if let Some(previous) = self.journal.state().entry_by_key(canonical_id) {
                            payload.generated_sources = previous.failure_payload.as_ref()
                                .and_then(|previous| previous.generated_sources.clone());
                        }
                        if let Some((root, _)) = self.roots.get(&request.root) {
                            payload.source_input_root = Some(root.path.as_path().into());
                        }
                    }
                    if regrouped_recovery.is_some() { regrouped_recoveries.push(candidate.path.clone()); }
                    entry
                })
            } else if save_ranges && !absent {
                // Both complete carriers and terminal failures can own closed
                // segments. Use the same WAL entry and departure lifetime.
                let path = Path::new(&candidate.path);
                // Most completions publish one carrier. Its receipts are already
                // contiguous and ordered, with no need for a source/descendant index.
                let receipts = if active.inputs.len() == 1 && outcome.checkpoints.iter().all(|c| c.bound_segment(path)) {
                    StoredCheckpoints::pack(&candidate.baseline, &outcome.checkpoints)
                } else {
                    let direct: Vec<_> = recovery_receipts().direct(path).filter(|c| c.bound_segment(path)).collect();
                    StoredCheckpoints::pack(&candidate.baseline, &direct)
                };
                (!receipts.is_empty()).then(|| {
                    let mut entry = observed_entry(&candidate, if error.is_some() { EntryStatus::FailedTerminal } else { EntryStatus::Done });
                    entry.input_checkpoints = receipts;
                    Arc::new(entry)
                })
            } else {
                None
            };
            if let Some(record) = &record {
                if password_updated(record, self) {
                    retry.push((candidate.path.clone(), CandidateAdmission::PasswordRetry));
                } else if record.waits_for_layout() {
                    // The canonical head can differ from the physical input that
                    // started this request. Reconcile peer changes during either claim.
                    retry.push((record.path.clone(), CandidateAdmission::Retry));
                }
            }
            if !defer_output && resumed.is_none() && deferred.is_none()
                && record.as_ref().is_some_and(|entry| entry.displays_blocker()
                    && (discovery_failure.is_none() || entry.segments().is_some()))
            {
                // Only visible blockers are projected by the WAL. A damaged
                // multipart layout can retain segments and still need history.
                if let Some(input_error) = input_error.filter(|_| discovery_failure.is_some()) {
                    reported_discovery.insert(input_error.path.as_path());
                }
                finish(&mut operations, record, false);
                continue;
            }
            // Normal completions were grouped above and only need to avoid
            // duplicating nested results. Cancellation bypasses that grouping.
            let publish = if completed.cancelled {
                published.insert(canonical_id.to_owned())
            } else {
                !published.contains(canonical_id)
            };
            if publish {
                let counts = success_counts.remove(canonical_id).unwrap_or_default();
                let kind = if completed.cancelled {
                    TaskKind::PipelineRequestInterrupted
                } else if discovery_failure.is_some() && segment_blocker.is_none() {
                    TaskKind::FailedTerminal
                } else if let Some(record) = &record {
                    record.status.into()
                } else if error.is_some() {
                    TaskKind::FailedTerminal
                } else if archives.is_some() {
                    TaskKind::Done
                } else if request.claimed.lock().unwrap().deduplicated.contains(canonical_id) {
                    TaskKind::WatchDeduplicated
                } else {
                    TaskKind::NoTasksFound
                };
                let mut event = completion_event(TaskEvent {
                    error: error.map(str::to_owned),
                    error_kind: failure.map(|failure| failure.kind),
                    segments: segments.or_else(|| record.as_ref().filter(|_| resumed.is_none())?.segments().cloned()),
                    counts: (kind == TaskKind::Done).then_some(counts),
                    ..TaskEvent::new(kind, canonical.as_ref())
                }, archives.unwrap_or_default(), group);
                if let (Some(input_error), Some(failure)) = (input_error, discovery_failure) {
                    reported_discovery.insert(input_error.path.as_path());
                    event.failure = Some(Arc::new((failure.clone(), self.settings.cli.language)));
                }
                let deferred_completion = resumed.is_some() || deferred.is_some();
                if let Some((_, continuation)) = resumed.as_mut() {
                    if record.is_none() || !retryable {
                        continuation.settle(event);
                    }
                } else if let Some((id, mut continuation)) = deferred {
                    if record.is_some() && retryable {
                        continuation.block(key(&candidate.path));
                        event.event = TaskKind::Done;
                        event.error = None;
                        event.error_kind = None;
                        event.counts = Some(counts);
                    }
                    continuation.begin(&request.root, event);
                    continuations.push((id, continuation));
                } else {
                    self.journal.task(event);
                }
                if deferred_completion && record.is_none() {
                    // Remove the running card. The parent publishes history when
                    // the last blocking input has settled.
                    self.journal.task(TaskEvent {
                        owner: Some(Arc::clone(&request.id)),
                        ..TaskEvent::new(TaskKind::NoTasksFound, canonical.as_ref())
                    });
                }
            }
            if defer_output {
                // Keep the failed generation for the next normal Watch startup. Repeated
                // writes against the same failing device must not drive a live retry loop.
                if admitted.is_some() || !self.active_paths.contains_key(key(&candidate.path).as_str()) {
                    let update = (candidate.path.clone(), candidate.baseline, self.roots[&request.root].1.root.clone(),
                        recovery.map(|r| Arc::new(r.record())));
                    operations.observe_pending(update, true, request.password_scope.to_string_lossy().into_owned(), recovery.is_some());
                }
                if let Some(entry) = record { operations.put_entry(entry); }
            } else {
                finish(&mut operations, record, resumed.is_some());
            }
        }
        if !completed.cancelled {
            // A shared tail can trigger several heads. Selection may leave a
            // completed head with no admitted member. Publish its result without
            // retiring a peer request's pending observation or output owner.
            for (id, counts) in success_counts {
                let (Some(group), Some(archives)) = (groups.get(&id), by_path.get(&id)) else { continue };
                if projected_groups.contains(id.as_str()) || self.pending.contains_key(&id)
                    || error_paths.contains_key(&id) || parents.contains_key(&id) || resumed.is_some()
                {
                    continue;
                }
                let archives = archives.as_slice();
                if !archives.iter().any(|item| item.depth == start_depth && item.path == Path::new(&group.path))
                    || completion_failed_archive(archives, &input_failures).is_some()
                {
                    continue;
                }
                self.journal.task(completion_event(TaskEvent {
                    counts: Some(counts),
                    segments: completion_segments(archives, start_depth, &input_failures, self.settings.cli.language)
                        .map(|(rows, _)| rows),
                    ..TaskEvent::new(TaskKind::Done, &group.path)
                }, archives, Some(group)));
            }
            for error in &outcome.errors {
                let Some(failure) = error.failure.as_deref() else { continue; };
                // Top-level discovery can fail on a peer that was never
                // admitted as a task. Its request still has a terminal failure.
                if reported_discovery.insert(error.path.as_path()) {
                    self.journal.task(TaskEvent {
                        owner: Some(Arc::clone(&request.id)),
                        error: Some(super::failure::message(failure, self.settings.cli.language).into_owned()),
                        error_kind: Some(failure.kind),
                        failure: Some(Arc::new((failure.clone(), self.settings.cli.language))),
                        ..TaskEvent::new(TaskKind::FailedTerminal, error.path.to_string_lossy())
                    });
                }
            }
        }
        continuations.extend(resumed);
        let mut ready = Vec::new();
        for (id, mut continuation) in continuations {
            continuation.defer(&self.journal, &id, &outcome.deferred_flatten, &mut operations);
            if continuation.ready() { ready.push((id.clone(), continuation.clone())); }
            continuation.store(id, &mut operations);
        }
        // A selection may arrive after a competing head was already blocked.
        // Reconcile only reverse links of the winning disks, in this WAL batch.
        let selected = outcome.archives.iter()
            .filter(|a| a.failure.is_none() && !a.partial && a.scan_layout.is_none() && a.source_paths.len() > 1)
            .flat_map(|a| a.source_paths.iter().map(key));
        operations.update_volume_candidates(self.journal.state(), selected,
            |entry| self.hub.completed_families.resolve(entry, request.deep));
        self.journal.commit(true, |_| Ok(operations))?;
        for (id, continuation) in ready { self.finish_continuation(&id, continuation)?; }
        // A change observed during an active retry must not be overwritten
        // by that retry's late completion of the original generation.
        if request.recovery.is_some() || !regrouped_recoveries.is_empty() {
            self.invalidate_recovery(regrouped_recoveries.into_iter().chain(active.inputs.values()
                .filter(|_| request.recovery.is_some()).map(|input| input.candidate.path.clone())))?;
        }
        self.retire_dependency_observers();
        if !published_outputs.is_empty() {
            self.hub.update(|signals| signals.published_outputs.extend(published_outputs));
        }
        for id in active.inputs.keys() {
            if let Some(entry) = self.journal.state().entry_by_key(id)
                .filter(|entry| entry.is_missing_volume()) {
                self.check_volume_waiter(&entry, None)?;
            }
        }
        for (path, admission) in retry {
            if admission == CandidateAdmission::Retry {
                if let Some(entry) = self.journal.state().entry(&path) { self.check_volume_waiter(&entry, None)?; }
                continue;
            }
            if let Some((root, recovery)) = self.journal.state().entry(&path)
                .and_then(|entry| self.blocker_route(&entry))
            {
                let reason = if admission == CandidateAdmission::PasswordRetry { "password_retry" } else { "pipeline_worker_retry" };
                self.observe_candidate_with_event(&root, path, admission, recovery, None,
                    Some(&CandidateEvent::Business(reason)), None)?;
            }
        }
        let discovery_retry = outcome.errors.iter()
            .any(|error| matches!(error.kind, crate::pipeline::InputErrorKind::WatchDiscoveryIo(_)
                | crate::pipeline::InputErrorKind::WatchInputChanged(_)));
        self.persist_candidates(BTreeMap::new(), discovery_retry)?;
        self.arm_idle_cleanup();
        Ok((completed.result?, finish))
    }

    fn arm_idle_cleanup(&mut self) {
        // Admission/completion owns the transient tables. Keep a small
        // reusable allocation and discard batch high water as it drains.
        if self.pending.capacity() > 256 {
            crate::collections::trim_map(&mut self.pending);
        }
        if self.unpublished.capacity() > 256 { crate::collections::trim_set(&mut self.unpublished); }
        if self.active.capacity() > 256 {
            crate::collections::trim_map(&mut self.active);
        }
        if self.active_paths.capacity() > 256 {
            crate::collections::trim_map(&mut self.active_paths);
        }
        if self.active.is_empty() && self.pending.is_empty() && !windows::foreground_active() {
            self.cache_deadline = Instant::now().checked_add(self.settings.performance.idle.caches);
        }
    }

    fn retry_pipeline_error(
        &mut self, active: &CompletionContext<'_>, id: &str,
        path: &str, error: &str, kind: io::ErrorKind,
        operations: &mut crate::watch_store::NativeWatchOperations,
    ) -> io::Result<()> {
        if self.pending.contains_key(id) || self.defer_claimed_path(id, false) { return Ok(()); }
        if recorded_file_is_absent(path) {
            operations.finish_pending(path, None);
            return Ok(());
        }
        // Main re-admits an infrastructure/read exception, unlike a
        // terminal archive result or a password/volume blocker.
        // If a file vanished during discovery but its name is present again,
        // the current file still needs admission. Do not attach the old
        // missing-path failure to that newly observed generation.
        let retry = match kind {
            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => Some("pipeline_discovery_retry"),
            io::ErrorKind::BrokenPipe => Some("pipeline_worker_retry"),
            _ => None,
        };
        if let Some(retry) = retry {
            self.journal.log(history!(retry, path: path, owner: active.batch.id, error: error));
        } else {
            self.journal.task(TaskEvent {
                owner: Some(Arc::clone(&active.batch.id)),
                error: Some(error.to_owned()),
                ..TaskEvent::new(TaskKind::FailedTerminal, path)
            });
        }
        self.observe_candidate_with_event(
            &active.batch.root, path.to_owned(), CandidateAdmission::ExplicitRetry, active.batch.recovery.clone(),
            None, Some(&CandidateEvent::Business("pipeline_completion_error")), None,
        )
    }

    fn release_request_display_claims(&self, batch: &str) {
        self.journal.event_log().shared().release(batch, None);
    }
}

// Reuse the output ownership captured by the observer. Descendants can finish
// after their source was retained or removed, so filesystem discovery cannot
// recover their request association at completion time.
fn output_owner<'a>(outputs: &'a BTreeMap<String, String>, path: &str) -> Option<&'a str> {
    let mut boundary = path.len();
    loop {
        if let Some(owner) = outputs.get(&path[..boundary]) {
            return Some(owner);
        }
        boundary = path[..boundary].rfind('\\')?;
    }
}

struct RecoveryReceipts<'a> {
    checkpoints: &'a [crate::pipeline::InputCheckpoint],
    // Both carrier and source keys select direct receipts. Only physical
    // sources can attach a receipt to another receipt's retained output.
    paths: Vec<(String, usize, bool)>,
}

impl<'a> RecoveryReceipts<'a> {
    fn new(checkpoints: &'a [crate::pipeline::InputCheckpoint]) -> Self {
        let mut paths = Vec::with_capacity(checkpoints.len());
        for (index, checkpoint) in checkpoints.iter().enumerate() {
            let carrier = key(checkpoint.carrier());
            let mut carrier_is_source = false;
            for source in checkpoint.source_paths() {
                let source = key(source);
                carrier_is_source |= source == carrier;
                paths.push((source, index, true));
            }
            if !carrier_is_source {
                paths.push((carrier, index, false));
            }
        }
        paths.sort_unstable_by(|left, right| left.0.cmp(&right.0));
        Self { checkpoints, paths }
    }

    fn path_range(&self, key: &str, prefix: bool) -> std::ops::Range<usize> {
        let start = self.paths.partition_point(|(path, _, _)| path.as_str() < key);
        let len = self.paths[start..].partition_point(|(path, _, _)| {
            if prefix { path.starts_with(key) } else { path == key }
        });
        start..start + len
    }

    fn direct(&self, path: &Path) -> impl Iterator<Item = &'a crate::pipeline::InputCheckpoint> + '_ {
        self.paths[self.path_range(&key(path), false)].iter().map(|&(_, index, _)| &self.checkpoints[index])
    }

    fn select<'s>(&self, sources: impl IntoIterator<Item = &'s Path>) -> Vec<&'a crate::pipeline::InputCheckpoint> {
        let mut matches = Vec::new();
        for source in sources {
            matches.extend(self.paths[self.path_range(&key(source), false)].iter().map(|(_, index, _)| *index));
        }
        matches.sort_unstable();
        matches.dedup();

        // Hand off descendant receipts under the directly selected outputs,
        // even when their carrier has moved. Keep original receipt order.
        // Merge overlapping ranges so a stack of retained outputs does not
        // repeatedly visit every source below the outermost output.
        let mut ranges = Vec::new();
        for &index in &matches {
            let checkpoint = &self.checkpoints[index];
            if !checkpoint.has_output() { continue; }
            let mut root = key(checkpoint.output());
            ranges.push(self.path_range(&root, false));
            root.push('\\');
            ranges.push(self.path_range(&root, true));
        }
        ranges.sort_unstable_by_key(|range| range.start);
        let mut covered = 0;
        for range in ranges {
            if range.end <= covered { continue; }
            matches.extend(self.paths[range.start.max(covered)..range.end].iter()
                .filter_map(|(_, index, source)| source.then_some(*index)));
            covered = range.end;
        }
        matches.sort_unstable();
        matches.dedup();
        matches.into_iter().map(|index| &self.checkpoints[index]).collect()
    }
}

fn watch_retryable(input: &InputFailure<'_>, multipart: bool) -> bool {
    input.retryable() || input.failure().is_some_and(|failure| failure.worker_lost() || failure.output_filesystem_error() || (multipart && failure.kind == FailureKind::Damaged))
}

fn nested_retry(archive: &ArchiveResult, failures: &HashMap<String, InputFailure<'_>>) -> bool {
    archive.depth > 1 && !archive.partial && archive.failure.is_some() && failures
        .get(&crate::path_keys::path_key(&archive.path.to_string_lossy()))
        .is_some_and(|input| watch_retryable(input, archive.source_paths.len() > 1))
}

fn is_only_blocked_layout(archive: &ArchiveResult, related: &[&ArchiveResult]) -> bool {
    // A matching view receipt can retire one failure. The physical Watch entry
    // must survive if it still owns another failed logical archive.
    archive.scan_layout.is_none() || related.iter().copied().all(|other|
        std::ptr::eq(archive, other) || other.partial || other.failure.is_none())
}

// Completion and persisted retry admission share the Watch boundary. Keep
// nested recovery scopes even when their source is an owned output subtree.
fn route_blocker(
    entry: &crate::watch_store::EntryRecord,
    roots: &BTreeMap<String, (Root, NativeDiscoveryScope)>,
) -> Option<(String, Option<Arc<Recovery>>)> {
    if let Some(crate::watch_store::FailurePayload {
        source_input_root: Some(root), discovery_scope, password_scope_dir, ..
    }) = entry.failure_payload.as_deref() {
        let root = root_key(root);
        roots.get(&root)?;
        if let Some(scope) = discovery_scope {
            let recovery = Recovery::from_record(scope, password_scope_dir);
            if recovery.scope.contains(&entry.path) {
                return Some((root, Some(Arc::new(recovery))));
            }
        }
    }
    containing_root(roots, &crate::path_keys::path_key(&entry.path)).map(|(id, _)| (id.clone(), None))
}

fn completion_owner(
    path: &Path,
    outputs: &BTreeMap<String, String>,
    groups: &HashMap<String, Arc<TaskGroup>>,
) -> Option<String> {
    completion_owner_key(&key(path), outputs, groups)
}

fn completion_owner_key(
    path: &str, outputs: &BTreeMap<String, String>, groups: &HashMap<String, Arc<TaskGroup>>,
) -> Option<String> {
    if let Some(group) = groups.get(path) {
        return Some(key(&group.path));
    }
    let owner = key(output_owner(outputs, path)?);
    Some(groups.get(&owner).map(|group| key(&group.path)).unwrap_or(owner))
}

fn completion_input_errors<'a>(
    errors: &'a [crate::pipeline::InputError],
    outputs: &BTreeMap<String, String>,
    groups: &HashMap<String, Arc<TaskGroup>>,
    inputs: &HashMap<String, AdmittedInput>,
) -> HashMap<String, &'a crate::pipeline::InputError> {
    use crate::scan::catalog::{catalog_stem, catalog_stem_into};
    use crate::pipeline::InputErrorKind;
    let mut paths = HashMap::new();
    let mut residual = HashMap::new();
    for error in errors {
        if error.kind == InputErrorKind::FilesystemScan {
            continue;
        }
        let path = key(&error.path);
        let owner = completion_owner_key(&path, outputs, groups);
        if owner.is_none() && error.kind == InputErrorKind::EmbeddedDiscovery && !inputs.contains_key(&path) {
            // A residual peer can fail discovery without being admitted. Its
            // fallback must never mask a later error on the exact input.
            residual.entry(catalog_stem(&path)).or_insert((error, None::<&String>));
        }
        paths.entry(path).or_insert(error);
        if let Some(owner) = owner {
            paths.entry(owner).or_insert(error);
        }
    }
    if !residual.is_empty() {
        let mut stem = String::new();
        for (id, input) in inputs {
            catalog_stem_into(&input.candidate.path, &mut stem);
            if let Some((_, owner)) = residual.get_mut(&stem) {
                // Choose consistently across same-stem folders.
                if owner.is_none_or(|current| id < current) && !paths.contains_key(id) {
                    *owner = Some(id);
                }
            }
        }
        for (error, owner) in residual.into_values() {
            if let Some(id) = owner { paths.insert(id.clone(), error); }
        }
    }
    paths
}

// Receipts retain the physical carrier container even when only one segment
// survived. A common ancestor of logical outputs alone would open that segment.
pub(super) fn completion_output_containers(outcome: &Outcome) -> HashMap<&Path, &Path> {
    outcome.checkpoints.iter()
        .filter_map(|checkpoint| checkpoint.container().map(|container| (checkpoint.output(), container)))
        .collect()
}

fn completion_output<'a>(
    outputs: impl IntoIterator<Item = &'a Path>, containers: &HashMap<&Path, &Path>,
) -> Option<PathBuf> {
    crate::pipeline::common_ancestor(outputs.into_iter()
        .map(|output| containers.get(output).copied().unwrap_or(output)))
}

fn completion_archives<'a>(
    outcome: &'a Outcome,
    outputs: &BTreeMap<String, String>,
    groups: &HashMap<String, Arc<TaskGroup>>,
    failures: &HashMap<String, InputFailure<'_>>,
) -> (HashMap<String, ArchiveGroup<&'a ArchiveResult>>, HashMap<String, CompletionSuccessCounts>) {
    let mut by_path = HashMap::<String, ArchiveGroup<&ArchiveResult>>::new();
    let mut counted: HashMap<(String, usize), (String, bool)> = HashMap::new();
    for archive in &outcome.archives {
        // Main summarizes physical tasks, not carrier segments. Reuse the
        // carrier failure verdict and the display's accepted-partial status.
        let path = key(&archive.path);
        if failures.is_empty() || !failures.get(&crate::path_keys::path_key(&archive.path.to_string_lossy()))
            .is_some_and(|failure| failure.failed)
        {
            let partial = crate::pipeline::TaskStatus::of(archive) == crate::pipeline::TaskStatus::Partial;
            counted.entry((path.clone(), archive.depth)).or_insert_with(|| {
                // Flattening can move the output beyond the original source path.
                let owner = completion_owner_key(&path, outputs, groups)
                    .or_else(|| archive.output.as_deref().and_then(|output| completion_owner(output, outputs, groups)))
                    .unwrap_or_else(|| path.clone());
                (owner, false)
            }).1 |= partial;
        }
        // A volume can appear as a source, a claim alias and an output owner.
        // Store a single reference inline until another logical result arrives.
        let mut project = |id| {
            by_path.entry(id).and_modify(|related| {
                if related.as_slice().last().is_none_or(|last| !std::ptr::eq(*last, archive)) {
                    related.push(archive);
                }
            }).or_insert(ArchiveGroup::One(archive));
        };
        for source in archive.source_paths.iter().filter(|source| *source != &archive.path) {
            let source = key(source);
            if source != path { project(source); }
        }
        if let Some(owner) = groups.get(&path).filter(|group| Path::new(&group.path) != archive.path)
            .map(|group| key(&group.path)).filter(|owner| *owner != path)
        {
            project(owner);
        }
        if archive.depth > 1 && !archive.partial && archive.failure.is_some() && !nested_retry(archive, failures)
        {
            // Nested retry blockers get their own durable entry below. All
            // other nested failures belong to the original top-level card.
            if let Some(owner) = output_owner(outputs, &path) {
                let owner = key(owner);
                let owner = groups.get(&owner).map(|group| key(&group.path)).unwrap_or(owner);
                if owner != path { project(owner); }
            }
        }
        project(path);
    }
    let mut counts = HashMap::<String, CompletionSuccessCounts>::new();
    for (owner, partial) in counted.into_values() {
        let count = counts.entry(owner).or_default();
        count.success_count += 1;
        count.partial_success_count += usize::from(partial);
    }
    (by_path, counts)
}

fn completion_failed_archive<'a>(
    archives: &[&'a ArchiveResult], inputs: &HashMap<String, InputFailure<'_>>,
) -> Option<&'a ArchiveResult> {
    let mut failures = archives.iter().copied()
        .filter(|archive| !archive.partial && archive.failure.is_some());
    let first = failures.next()?;
    // Independent terminal children win, while all segments of a physical
    // carrier share its password/missing-volume disposition.
    std::iter::once(first).chain(failures).find(|archive| inputs
        .get(&crate::path_keys::path_key(&archive.path.to_string_lossy()))
        .is_some_and(|input| !input.retryable()))
        .or(Some(first))
}

fn completion_segments<'a>(
    archives: &[&'a ArchiveResult], depth: usize, failures: &HashMap<String, InputFailure<'_>>,
    language: crate::core::i18n::Language,
) -> Option<(Arc<[TaskSegment]>, InputFailure<'a>)> {
    let inputs = || archives.iter().copied().filter(|archive| archive.depth == depth);
    if inputs().nth(1).is_none() { return None; }
    // Use actual input layouts after selection and recovery. Recursive files
    // keep their own Watch cards when retryable and otherwise affect their parent.
    let mut nested = archives.iter().copied().filter(|archive|
        archive.depth > depth && !archive.partial && archive.failure.is_some()
            && !nested_retry(archive, failures)).peekable();
    let mut segment_outputs = HashMap::new();
    if nested.peek().is_some() {
        segment_outputs.extend(inputs().filter_map(|archive| archive.output.as_ref().map(|path| (key(path), None))));
        for child in nested {
            let path = key(&child.path);
            for ancestor in crate::path_keys::path_ancestors(&path).skip(1) {
                if let Some(failure) = segment_outputs.get_mut(ancestor) {
                    if failure.is_none() { *failure = child.failure.as_ref(); }
                    break;
                }
            }
        }
    }
    let mut blockers = InputFailure::default();
    let rows = inputs().map(|archive| {
        let failure = archive.failure.as_ref().filter(|_| !archive.partial);
        let nested = if segment_outputs.is_empty() {
            None
        } else {
            archive.output.as_ref().and_then(|path| segment_outputs.get(&key(path)).copied().flatten())
        };
        let event = match failure {
            Some(failure) if failure.kind == FailureKind::MissingVolume => {
                blockers.missing.get_or_insert(failure);
                TaskKind::SuspendedMissingVolume
            }
            Some(failure) if failure.is_password_retry() => {
                blockers.password.get_or_insert(failure);
                TaskKind::FailedPassword
            }
            Some(failure) if failure.output_filesystem_error() => {
                blockers.terminal.get_or_insert(failure);
                TaskKind::FailedTerminal
            }
            Some(_) => TaskKind::FailedTerminal,
            None if nested.is_some() => TaskKind::FailedTerminal,
            None => TaskKind::Done,
        };
        let multipart = archive.source_paths.len() > 1 || archive.volume_completeness.is_some()
            || archive.volume_attempts.is_some();
        let terminal = (event == TaskKind::FailedTerminal).then(|| failure.or(nested).expect("terminal segment failure"));
        TaskSegment {
            group: TaskGroup::from_paths(&archive.path, &archive.source_paths, multipart),
            event: Some(event),
            output: archive.output.clone(),
            error: terminal.map(|failure| super::failure::message(failure, language).into_owned()),
            error_kind: terminal.map(|failure| failure.kind),
        }
    }).collect();
    blockers.failed = blockers.missing.is_some() || blockers.password.is_some() || blockers.terminal.is_some();
    Some((rows, blockers))
}

// Main fixes the request password directory before discovery can replace a
// tail-volume candidate with the family's head. A saved retry keeps that scope.
fn candidate_password_scope(
    state: &crate::watch_store::NativeWatchState, id: &str, path: &str, recovery: Option<&Recovery>,
) -> PathBuf {
    if let Some(recovery) = recovery { return recovery.password_dir(Path::new(path)).to_owned(); }
    let (entry, pending) = state.records_by_key(id);
    let scope = if let Some(entry) = entry.as_ref().filter(|entry| entry.waits_for_retry()) {
        entry.failure_payload.as_ref().map(|payload| payload.password_scope_dir.as_path())
    } else {
        pending.as_ref().map(|pending| Path::new(pending.password_scope_dir()))
    };
    scope.filter(|path| !path.as_os_str().is_empty())
        .or_else(|| Path::new(path).parent()).unwrap_or(Path::new("")).to_owned()
}

fn make_blocker(
    candidate: &WatchCandidateRow,
    error: &str,
    failure: &InputFailure<'_>,
    password_signature: &str,
    group: Option<&Arc<TaskGroup>>,
    recovery: Option<&Recovery>,
    password_scope: &Path,
) -> Arc<crate::watch_store::EntryRecord> {
    debug_assert!(watch_retryable(failure, group.is_some_and(|g| g.members.len() > 1)));
    let primary = failure.failure();
    let password = failure.password.is_some();
    let missing = failure.missing.is_some();
    let status = if missing { EntryStatus::SuspendedMissingVolume }
        else if password { EntryStatus::FailedPassword }
        else { EntryStatus::FailedTerminal };
    let mut entry = observed_entry(candidate, status);
    entry.failure_payload = Some(Box::new(crate::watch_store::FailurePayload {
        last_error: error.into(),
        failure_kind: primary.map(|failure| failure.kind),
        last_attempt_at: crate::io::display_store::utc_us() as f64 / 1_000_000.0,
        source_group: group.cloned(),
        discovery_scope: recovery.map(|recovery| Arc::new(recovery.record())),
        password_scope_dir: password_scope.into(),
        password_signature: password.then(|| password_signature.into()),
        ..Default::default()
    }));
    Arc::new(entry)
}

fn observed_entry(
    candidate: &WatchCandidateRow,
    status: EntryStatus,
) -> crate::watch_store::EntryRecord {
    crate::watch_store::EntryRecord {
        path: candidate.path.clone(),
        baseline: candidate.baseline,
        status,
        failure_payload: None,
        input_checkpoints: Default::default(),
    }
}

#[derive(Default)]
struct ObservedOutputs {
    paths: BTreeMap<String, String>,
    owners: HashMap<String, SmallOrderedSet<String>>,
}

impl From<BTreeMap<String, String>> for ObservedOutputs {
    fn from(paths: BTreeMap<String, String>) -> Self {
        let mut owners = HashMap::<_, SmallOrderedSet<_>>::new();
        for (path, owner) in &paths {
            owners.entry(key(owner)).or_default().insert(path.clone());
        }
        Self { paths, owners }
    }
}

impl ObservedOutputs {
    fn insert(&mut self, path: String, owner: String) {
        let owner_key = key(&owner);
        if let Some(previous) = self.paths.insert(path.clone(), owner) {
            let previous_key = key(&previous);
            if previous_key == owner_key { return; }
            Self::remove_owner_path(&mut self.owners, &path, &previous_key);
        }
        self.owners.entry(owner_key).or_default().insert(path);
    }

    fn remove_owner_path(owners: &mut HashMap<String, SmallOrderedSet<String>>, path: &str, owner: &str) {
        if owners.get_mut(owner).is_some_and(|paths| paths.remove_last(path)) {
            owners.remove(owner);
        }
    }

    fn replace_tree(&mut self, root: &str, output: String, owner: String) {
        let removed_root = self.paths.remove_entry(root);
        let descendants = self.paths.extract_if(crate::path_keys::descendant_key_range(root), |_, _| true);
        for (path, owner) in removed_root.into_iter().chain(descendants) {
            Self::remove_owner_path(&mut self.owners, &path, &key(&owner));
        }
        self.insert(output, owner);
    }

    fn take_owners<'a>(&mut self, owners: impl Iterator<Item = &'a str>) -> BTreeMap<String, String> {
        let mut outputs = BTreeMap::new();
        for owner in owners {
            let Some(paths) = self.owners.remove(owner) else { continue; };
            for path in paths.iter() {
                if let Some((path, owner)) = self.paths.remove_entry(path) { outputs.insert(path, owner); }
            }
        }
        if self.owners.capacity() > 256 { crate::collections::trim_map(&mut self.owners); }
        outputs
    }
}

struct DedupAdmission {
    index: Arc<Mutex<dedup::Index>>,
    generation: u64,
    scope: NativeDiscoveryScope,
}

struct WatchObserver {
    batch: Arc<WatchBatch>,
    dedup: Option<DedupAdmission>,
    catalog: Arc<NativeWatchCatalog>,
    journal: Arc<journal::Journal>,
    outputs: Mutex<ObservedOutputs>,
    hub: Arc<Hub>,
}

impl WatchObserver {
    fn owner<'a>(&'a self, archive: &'a ArchiveResult) -> Option<String> {
        self.owner_for_sources(&archive.path, &archive.source_paths)
    }

    fn owner_for_sources(&self, path: &Path, sources: &[PathBuf]) -> Option<String> {
        let owner = {
            let groups = self.batch.groups.lock().unwrap();
            std::iter::once(path)
                .chain(sources.iter().map(PathBuf::as_path))
                .find_map(|path| groups.owners.get(key(path).as_str()).map(|owner| owner.path.to_string()))
        };
        owner.or_else(|| self.owner_for_path(path))
    }

    fn owner_for_path(&self, path: &Path) -> Option<String> {
        output_owner(&self.outputs.lock().unwrap().paths, &key(path)).map(str::to_owned)
    }

    fn prepare_finished_output(&self, archive: &ArchiveResult, checkpoint: Option<&mut crate::pipeline::InputCheckpoint>,
        cleanup: Option<CleanupReceipt<'_>>) -> io::Result<()> {
        let Some(output) = &archive.output else {
            return Ok(());
        };
        let Some(owner) = self.owner(archive) else {
            return Ok(());
        };
        let output = output.to_string_lossy().into_owned();
        finish_flatten(&self.journal, &output)?;
        let task = archive.path.to_string_lossy().into_owned();
        self.journal.commit(true, |state| {
            use crate::watch_store::NativeWatchOperations;
            let keep = archive.failure.is_none() || archive.partial;
            let intent = cleanup.filter(|receipt| keep && !receipt.sources.is_empty()).and_then(|receipt| {
                let id = source_cleanup_id(&self.batch.id, receipt.id);
                state.runtime_record(&id).is_none().then(|| (id, receipt))
            });
            let mut operations = state.output_operation(&owner, task, output.clone(), OutputAction::Finish(keep))?
                .unwrap_or_else(NativeWatchOperations::empty);
            if let Some(checkpoint) = checkpoint {
                checkpoint.bind_segment_output(operations.finished_output_identity());
            }
            if let Some((id, receipt)) = intent {
                if let Some(identity) = operations.finished_output_identity() {
                    store_source_cleanup(&mut operations, id, &owner, (&output, identity), None, receipt.sources);
                }
            }
            if cleanup.is_some() && archive.source_paths.len() > 1 && keep {
                // The owner can replay the whole family if its output is lost.
                // Only this batch's own admissions can be retired here. A
                // discovered peer may be another request's sole WAL owner,
                // even before that request acquires its first claim.
                let claimed = self.batch.claimed.lock().unwrap();
                let groups = self.batch.groups.lock().unwrap();
                let owner_key = key(&owner);
                for path in &archive.source_paths {
                    let peer = key(path);
                    if peer == owner_key || groups.owners.get(peer.as_str()).is_none_or(|owner| owner.shared)
                        || groups.members.get(&peer) != Some(&1) { continue; }
                    if let Some(Some(row)) = claimed.candidates.get(&peer) {
                        if state.pending_by_key(&peer).is_some_and(|p| !p.has_output_work() && p.baseline == row.baseline) {
                            operations.retire_pending(peer);
                        }
                    }
                }
            }
            Ok(operations)
        })
    }
}

impl Observer for WatchObserver {
    const PUBLISHES_ROOTS: bool = true;

    fn output_exists(&self, source: &Path, path: &Path) -> io::Result<bool> {
        use crate::filesystem::unpublished_output;
        if !path.try_exists()? { return Ok(false); }
        Ok(!unpublished_output::reclaim_empty(source, path))
    }

    fn input_admission_enabled(&self) -> bool { self.dedup.is_some() }

    fn admit_inputs(&self, owner: &Path, inputs: &[&crate::io::archive_state::ArchiveInput], members: &[String], depth: usize) -> io::Result<bool> {
        let Some(dedup) = &self.dedup else { return Ok(true); };
        if depth != 1 || inputs.iter().flat_map(|input| input.physical_paths()).any(|path| !dedup.scope.contains(path)) {
            return Ok(true);
        }
        // Rebuilding a disposable index must not revoke already-durable
        // password/output recovery. A merely incomplete new family has no
        // retained work and may still deduplicate once its layout becomes fixed.
        let owner_path = owner.to_string_lossy();
        let owner_id = key(owner);
        let (entry, pending) = self.journal.state().records_by_key(&owner_id);
        if entry.is_some_and(|entry|
            entry.status == EntryStatus::FailedPassword || entry.waits_for_layout())
            || pending.is_some_and(|pending| pending.has_output_work()) {
            return Ok(true);
        }
        let duplicate = match dedup::consider(&dedup.index, &owner_path, dedup.scope.key(), inputs, dedup.generation, false) {
            Ok(duplicate) => duplicate,
            Err(error) => {
                self.journal.log(history!("watch_dedup_unavailable", path: owner, error: error.to_string()));
                false
            }
        };
        if duplicate {
            // Claim the physical proposal exactly as an ordinary root does so
            // root_finished retires every pending member. No successful archive
            // result is manufactured and no extraction/cleanup is entered.
            self.claim_sources(owner, members, depth, inputs.iter().copied(), Vec::new())?;
            self.batch.claimed.lock().unwrap().deduplicated.insert(owner_id);
        }
        Ok(!duplicate)
    }


    fn coalesced(&self) {
        self.batch.claimed.lock().unwrap().coalesced = true;
    }

    fn roots_planned<'a>(&self, roots: impl Iterator<Item = (&'a str, &'a [String])>) {
        let mut groups = self.batch.groups.lock().unwrap();
        for (path, members) in roots {
            groups.plan(key(path), members.iter().map(key).collect());
        }
    }

    async fn root_finished(
        &self, id: crate::pipeline::TaskId, path: &Path, outcome: Outcome, request: u64,
    ) -> io::Result<Outcome> {
        let root = key(path);
        // Move only this logical owner's state. A shared member stays claimed
        // until its final consumer settles; another admitted root never moves.
        let (groups, outputs) = {
        let mut claimed = self.batch.claimed.lock().unwrap();
        let mut groups = self.batch.groups.lock().unwrap();
        // A tail can own the WAL and outputs of several independent heads.
        // Keep their aggregate until request finish, even after a peer settles.
        if !groups.can_finish_root(&root) {
            return Ok(outcome);
        }
        let aliases = groups.take(&root);
        drop(groups);
        let members = aliases.keys().map(String::as_str)
            .chain((!aliases.contains_key(&root)).then_some(root.as_str()));
        claimed.finished.extend(members.clone().map(str::to_owned));
        drop(claimed);
        let mut shared_outputs = self.outputs.lock().unwrap();
        let outputs = shared_outputs.take_owners(members);
        drop(shared_outputs);
        (aliases, outputs)
        };
        let reply = Arc::new(Reply::default());
        self.hub.root_completed(RootCompleted {
            request,
            reply: Arc::clone(&reply), batch: Arc::clone(&self.batch.id), root_key: root, groups,
            completed: Completed { cancelled: false, result: Ok(outcome), outputs },
        });
        let outcome = reply.wait().await?;
        if let Some(toast) = &self.batch.toast {
            let mut completion = RootReportCompletion { activity: toast.clone(), id, failed: true };
            // Output probes and report writes run on the root's own stage;
            // independent roots can finish while the scheduler admits new work.
            Stage::Work.enter(&Cancellation::default()).await?;
            if toast.root_finished(id, &outcome) {
                toast.record_root(id, path, &outcome);
            }
            completion.failed = false;
        }
        Ok(Outcome::default())
    }

    fn worker_updates(&self) -> crate::pipeline::WorkerUpdates {
        if self.batch.toast.is_some() {
            crate::pipeline::WorkerUpdates::All
        } else {
            crate::pipeline::WorkerUpdates::None
        }
    }

    fn generated_source(&self, path: &str) -> Option<GeneratedSource> {
        let before = self.catalog.generated_observation(path)?;
        // Observe and capture the receipt from the same handle. Pipeline
        // admission validates this generation before using it.
        let path = Path::new(path);
        let (current, generation) = crate::postprocess::watch_candidate_with_generation(path, Some(before.change_usn)).ok()??;
        (!before.source_changed(&current))
            .then(|| GeneratedSource::from_generation(path, &generation))
    }

    fn completed_sources(&self, generations: &SourceGenerations, layout: u128,
        volume: Option<&crate::io::archive_state::ArchiveInput>) -> bool {
        let completed = &self.hub.completed_families;
        completed.contains(generations, self.batch.deep, layout)
            || volume.is_some_and(|input| completed.volume(generations, self.batch.deep, input).is_some())
    }

    fn sources_processed(&self, generations: SourceGenerations, layout: u128, archives: &[ArchiveResult],
        selected: Option<&crate::io::archive_state::ArchiveInput>) {
        self.hub.completed_families.remember(generations, self.batch.deep, layout, archives, selected);
    }

    fn claim_sources<'a>(&self, path: &Path, members: &[String], depth: usize,
        inputs: impl ExactSizeIterator<Item = &'a crate::io::archive_state::ArchiveInput>,
        observations: Vec<Option<WatchCandidateRow>>,
    ) -> io::Result<()> {
        if depth != 1 {
            return Ok(());
        }
        let mut members = members.to_vec();
        let main = path.to_string_lossy();
        if !members.iter().any(|member| member == &main) {
            members.push(main.to_string());
        }
        let group = Arc::new(TaskGroup {
            path: main.into_owned(),
            multipart: members.len() > 1,
            members,
        });
        let keys = {
            let mut claimed = self.batch.claimed.lock().unwrap();
            // Serialize the execution snapshot with cancellation.
            let keys = claimed.capture(&group.path, &group.members, observations)?;
            let mut aliases = self.batch.groups.lock().unwrap();
            aliases.insert_claim(Arc::clone(&group), &keys);
            let mut claims = self.hub.claims.lock().unwrap();
            for key in &keys {
                claims.entry(key.clone()).or_default().insert(Arc::clone(&self.batch.id));
            }
            keys
        };
        self.hub.update(|signals| signals.claimed.extend(keys));
        let mut inputs = inputs;
        let group = if inputs.len() == 1 && inputs.next().unwrap().volume_attempts.as_ref()
            .is_some_and(|plan| !plan.requires_all_sources()
                && (plan.layouts.len() > 1 || plan.domains.iter().any(|d| d.choices.len() > 1))) {
            // Until selection, the other possible disks are leases, not aliases.
            Arc::new(TaskGroup { path: group.path.clone(), members: vec![group.path.clone()], multipart: true })
        } else {
            group
        };
        let segments = (inputs.len() > 1).then(|| inputs.map(|input| {
            let members: Vec<_> = input.physical_paths().map(str::to_owned).collect();
            TaskSegment {
                group: TaskGroup {
                    path: input.entry_path.clone(),
                    multipart: input.mode.structured() || members.len() > 1,
                    members,
                },
                ..Default::default()
            }
        }).collect());
        self.journal.task(TaskEvent {
            owner: Some(Arc::clone(&self.batch.id)),
            segments,
            ..TaskEvent::processing(group)
        });
        Ok(())
    }

    fn notify(&self, event: Event) {
        if let Some(toast) = &self.batch.toast {
            toast.event(event);
        }
    }

    fn task_finished(&self, id: crate::pipeline::TaskId, _: impl FnOnce() -> crate::pipeline::TaskCompletion) {
        if let Some(toast) = &self.batch.toast {
            toast.task_finished(id);
        }
    }

    async fn register_output(&self, archive: &ArchiveResult, path: &Path, exclusive: bool) -> io::Result<()> {
        let Some(owner) = self.owner(archive).or_else(|| self.owner_for_path(path)) else {
            return Err(io::Error::other("Watch output has no durable input owner"));
        };
        let output = path.to_string_lossy().into_owned();
        let task = archive.path.to_string_lossy().into_owned();
        let mut unpublished = None;
        self.journal.publish_output(Stage::Work, || self.journal.commit(true, |state| {
            let action = OutputAction::Start { exclusive, unpublished: &mut unpublished };
            state.output_operation(&owner, task, output, action)?
                .ok_or_else(|| io::Error::other("Watch input owner was retired before output"))
        })).await?;
        if let Some(file) = unpublished { crate::filesystem::unpublished_output::clear(&file)?; }
        self.outputs.lock().unwrap().insert(key(path), owner);
        Ok(())
    }

    async fn before_flatten(&self, layout: Flatten<'_>, cleanup: Option<CleanupReceipt<'_>>) -> io::Result<()> {
        let owner = self.owner_for_path(layout.root).unwrap_or_default();
        let plan = FlattenPlan::new(layout)?;
        self.journal.publish_output(Stage::Commit, || {
            plan.prepare(&self.journal, &owner, None, Some((&self.batch.id, cleanup)))
        }).await?;
        if let Some(work) = layout.staging.filter(|_| !owner.is_empty()) {
            self.outputs.lock().unwrap().insert(key(work), owner);
        }
        Ok(())
    }

    async fn after_flatten(&self, _: crate::pipeline::TaskId, plan: Flatten<'_>) -> io::Result<()> {
        if plan.phase != FlattenPhase::Published { return Ok(()); }
        self.journal.publish_output(Stage::Work, || finish_flatten(&self.journal, &plan.root.to_string_lossy())).await?;
        if plan.staging.is_none() {
            let root_key = key(plan.root);
            let mut outputs = self.outputs.lock().unwrap();
            if let Some(owner) = output_owner(&outputs.paths, &root_key).map(str::to_owned) {
                outputs.replace_tree(&root_key, key(plan.destination), owner);
            }
        }
        Ok(())
    }

    fn exclude_recovery_files(&self, archive: &ArchiveResult, paths: Vec<String>) -> io::Result<()> {
        if let Some(owner) = self.owner(archive) {
            // A child publication can make the parent tree recoverable before
            // the parent finishes. Save exclusions before dispatching children.
            self.journal.commit(true, |_| Ok(crate::watch_store::NativeWatchOperations::exclude_recovery_files(&owner, paths)))?;
        }
        Ok(())
    }

    async fn after_outputs<'a>(&self, mut archives: impl Iterator<Item = (&'a ArchiveResult, Option<&'a mut crate::pipeline::InputCheckpoint>)> + Send,
        cleanup: Option<CleanupReceipt<'_>>) -> io::Result<()> {
        self.journal.publish_output(Stage::Work, || archives.try_for_each(|(archive, checkpoint)|
            self.prepare_finished_output(archive, checkpoint, cleanup))).await
    }

    fn source_cleanup_done(&self, id: crate::pipeline::TaskId) {
        self.journal.retire_source_cleanup(source_cleanup_id(&self.batch.id, id));
    }

    fn discard_output(&self, archive: &Path, sources: &[PathBuf], output: &Path) -> io::Result<()> {
        let Some(owner) = self.owner_for_sources(archive, sources) else {
            return Ok(());
        };
        let task = archive.to_string_lossy().into_owned();
        let output = output.to_string_lossy().into_owned();
        self.journal.commit(true, |state| {
            Ok(state.output_operation(&owner, task, output, OutputAction::Finish(false))?
                .unwrap_or_else(crate::watch_store::NativeWatchOperations::empty))
        })
    }
}

fn source_cleanup_id(batch: &str, id: crate::pipeline::TaskId) -> String {
    format!("{SOURCE_DELETE_PREFIX}{batch}|{id}")
}

fn store_source_cleanup(operations: &mut crate::watch_store::NativeWatchOperations, id: String, owner: &str,
    output: (&str, ObjectId), alternate: Option<(&str, ObjectId)>, sources: &[CleanupSource]) {
    operations.set_runtime(id, Some(RuntimeRecord::Cleanup(Arc::new(SourceCleanupPublication {
        owner: owner.to_owned(),
        output: (output.0.to_owned(), output.1),
        alternate: alternate.map(|(path, identity)| (path.to_owned(), identity)),
        sources: sources.to_vec(),
    }))));
}

// Compute lexical and resolved names once, before taking the journal lock.
struct FlattenPlan<'a> {
    layout: Flatten<'a>,
    work_paths: Vec<String>,
    destination_paths: Vec<String>,
}

impl<'a> FlattenPlan<'a> {
    fn new(layout: Flatten<'a>) -> io::Result<Self> {
        use crate::path_keys::output_path_aliases;
        Ok(Self {
            layout,
            work_paths: output_path_aliases(layout.staging.unwrap_or(layout.root))?,
            destination_paths: output_path_aliases(layout.destination)?,
        })
    }

    fn intersects(&self, scopes: &[NativeDiscoveryScope], outputs: &active_outputs::OutputReservations) -> bool {
        let roots = Arc::clone(&outputs.lock().unwrap().roots);
        self.work_paths.iter().chain(&self.destination_paths).any(|path| {
            let key = key(path);
            scopes.iter().any(|scope| roots.target(scope, &key).is_some())
        })
    }

    fn reserve(&self, outputs: &active_outputs::OutputReservations, identities: &[ObjectId]) {
        let paths = self.work_paths.iter().chain(&self.destination_paths);
        active_outputs::register(outputs, paths, identities, Registration::Relocate);
    }

    fn prepare(
        self, journal: &journal::Journal, owner: &str, continuation: Option<&str>,
        publication: Option<(&str, Option<CleanupReceipt<'_>>)>,
    ) -> io::Result<()> {
        let Flatten { root, leaf, destination, .. } = self.layout;
        let old = output_identity(root)?;
        let new = output_identity(leaf)?;
        journal.commit(true, |state| {
            use crate::watch_store::NativeWatchOperations;
            let mut operations = NativeWatchOperations::empty();
            if !owner.is_empty() {
                if let Some(checkpoint) = state.protect_output_operation(
                    owner, root.to_string_lossy().into_owned(),
                ) {
                    operations.extend(checkpoint);
                    if let Some((batch, Some(receipt))) = publication.filter(|(_, receipt)| receipt.is_some_and(|r| !r.sources.is_empty())) {
                        store_source_cleanup(&mut operations, source_cleanup_id(batch, receipt.id), owner,
                            (&root.to_string_lossy(), old), Some((&destination.to_string_lossy(), new)), receipt.sources);
                    }
                }
            }
            self.reserve(&state.outputs, &[old, new]);
            let record = FlattenRecord {
                owner: owner.to_owned(),
                root: root.to_string_lossy().into_owned(),
                leaf: leaf.to_string_lossy().into_owned(),
                destination: destination.to_string_lossy().into_owned(),
                old_identity: old,
                new_identity: new,
                work_paths: self.work_paths,
                continuation: continuation.map(str::to_owned),
                cleanup_batch: publication.map(|(batch, _)| batch.to_owned()),
                outputs_rebased: false,
            };
            operations.set_runtime(format!("flatten|{}", key(root)), Some(RuntimeRecord::Flatten(Arc::new(record))));
            Ok(operations)
        })?;
        if continuation.is_some() { journal.wait_before_mutation()?; }
        Ok(())
    }
}

fn finish_flatten(journal: &journal::Journal, root: &str) -> io::Result<()> {
    journal.commit(true, |state| finish_flatten_operations(state, root))
}

fn recover_finish_flatten(journal: &journal::Journal, root: &str) -> io::Result<()> {
    journal.commit(true, |state| {
        match finish_flatten_operations(state, root) {
            Ok(operations) => Ok(operations),
            Err(error) => {
                journal.log(history!("flatten_recovery_failed", path: root, error: error.to_string()));
                Ok(crate::watch_store::NativeWatchOperations::empty())
            }
        }
    })
}

fn finish_flatten_operations(state: &crate::watch_store::NativeWatchState, root: &str)
    -> io::Result<crate::watch_store::NativeWatchOperations>
{
    use crate::watch_store::NativeWatchOperations;
    let record_key = format!("flatten|{}", key(root));
    let Some(RuntimeRecord::Flatten(record)) = state.runtime_record(&record_key) else {
        return Ok(NativeWatchOperations::empty());
    };
    let layout = flatten_layout(&record)?;
    let (leaf, destination) = (record.leaf.as_str(), record.destination.as_str());
    let work_paths = record.work_paths.iter().map(String::as_str);
    let old = record.old_identity;
    let expected = &record.new_identity;
    let mut work_exists = false;
    for alias in work_paths.clone() {
        work_exists |= Path::new(alias).try_exists()?;
    }
    let target = output_identity(destination);
    // An intact original directory is still a pending move. A reader of a
    // descendant can deny a directory rename despite sharing the file for
    // deletion. Keep both the flatten intent and its source cleanup barrier
    // until the expected leaf actually reaches the final name.
    if !target.as_ref().is_ok_and(|identity| identity == expected) {
        if !work_exists && !target.as_ref().is_ok_and(|id| *id == old) {
            target?;
            return Err(io::Error::other("flatten destination was replaced"));
        }
        return Ok(NativeWatchOperations::empty());
    }
    let current = target?;
    let already_rebased = record.outputs_rebased;
    if work_exists && already_rebased {
        return Ok(NativeWatchOperations::empty());
    }
    let mut paths = crate::path_keys::output_path_aliases(Path::new(destination))?;
    let mut operations = NativeWatchOperations::empty();
    operations.set_runtime(record_key, work_exists.then(|| {
        RuntimeRecord::Flatten(Arc::new(FlattenRecord { outputs_rebased: true, ..(*record).clone() }))
    }));
    if !already_rebased && !record.owner.is_empty() {
        let owner = &record.owner;
        operations.relocate_output(owner, root.to_owned(), leaf.to_owned(), destination.to_owned(), current);
        if let Some(work) = layout.staging {
            let work = work.to_string_lossy().into_owned();
            operations.relocate_output(owner, work.clone(), work, destination.to_owned(), current);
        }
    }
    if !already_rebased {
        if let Some(batch) = record.cleanup_batch.as_deref() {
            rebase_cleanup_sources(state, batch, Path::new(leaf), Path::new(destination), &mut operations);
        }
        if let Some(id) = record.continuation.as_deref() {
            continuation::relocate_output(state, id, Path::new(root), Path::new(destination), &mut operations)?;
        }
    }
    if work_exists { paths.extend(work_paths.clone().map(str::to_owned)); }
    active_outputs::register(&state.outputs, &paths, &[current, old], Registration::Relocate);
    if !work_exists {
        state.remove_active_output(work_paths, old);
    }
    Ok(operations)
}

fn rebase_cleanup_sources(
    state: &crate::watch_store::NativeWatchState,
    batch: &str,
    leaf: &Path,
    destination: &Path,
    operations: &mut crate::watch_store::NativeWatchOperations,
) {
    // Rebase pending descendant retries and the parent's alternate receipt.
    let prefix = format!("{SOURCE_DELETE_PREFIX}{batch}|");
    let records = state.project_runtime(&prefix, |id, value| {
        let RuntimeRecord::Cleanup(record) = value else { return None; };
        std::iter::once(&record.output).chain(record.alternate.as_ref())
            .any(|(path, _)| Path::new(path).starts_with(leaf))
            .then(|| (id.to_owned(), Arc::clone(record)))
    });
    let moved = |path: &Path| path.strip_prefix(leaf).ok().map(|suffix| destination.join(suffix));
    for (id, mut value) in records {
        let record = Arc::make_mut(&mut value);
        for (path, _) in std::iter::once(&mut record.output).chain(record.alternate.as_mut()) {
            if let Some(next) = moved(Path::new(path)) { *path = next.to_string_lossy().into_owned(); }
        }
        for source in &mut record.sources {
            if let Some(next) = moved(&source.path) { source.path = next; }
        }
        operations.set_runtime(id, Some(RuntimeRecord::Cleanup(value)));
    }
}

fn flatten_layout(record: &FlattenRecord) -> io::Result<Flatten<'_>> {
    // The lexical name comes first. For direct publication this is the
    // old wrapper, for outer naming it is the reserved sibling.
    let work = record.work_paths.first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Invalid flatten work paths"))?;
    let staged = *work != record.root && (record.root == record.destination || key(&record.root) == key(&record.destination));
    Ok(Flatten::new(Path::new(&record.root), Path::new(&record.leaf), Path::new(&record.destination),
        staged.then(|| Path::new(work))))
}

fn has_segment_receipts(entry: &crate::watch_store::EntryRecord) -> bool {
    !entry.input_checkpoints.is_empty() && entry.failure_payload.as_ref().is_none_or(|payload|
        payload.discovery_scope.is_none() && (payload.segments.is_some() || payload.source_group.is_none()))
}

// Growth only defers retirement. Prove the entire interval once, after the
// writer closes, even across coalesced notifications and process restart.
fn may_append(entry: &crate::watch_store::EntryRecord, current: &WatchCandidateRow) -> bool {
    entry.baseline.size > 0 && current.baseline.size > entry.baseline.size && entry.baseline.change_usn > 0
        && entry.baseline.file_id == current.baseline.file_id && has_segment_receipts(entry)
}

fn restore_checkpoints(
    state: &crate::watch_store::NativeWatchState,
    id: &str,
    candidate: &WatchCandidateRow,
    outputs: &mut BTreeMap<String, String>,
    request: &mut Request,
) {
    let owner = candidate.path.as_str();
    let (entry, pending) = state.records_by_key(id);
    if let Some(sources) = entry.as_ref().and_then(|entry| entry.failure_payload.as_ref()?.generated_sources.as_deref()) {
        request.generated_sources.extend_from_slice(sources);
    }
    let start = request.checkpoints.len();
    if let Some(entry) = entry.as_deref().filter(|entry| may_append(entry, candidate)) {
        // Include CLOSE records: they can carry accumulated reasons.
        const DATA_EXTEND: u32 = 0x02;
        const DATA_OR_LIFETIME: u32 = 0x07 | 0x300 | 0x3000;
        let path = Path::new(owner);
        let append = filesystem::watch_ready_file_snapshot(path, Some(entry.baseline.change_usn),
            crate::io::reader::physical_file_generation_from_metadata).ok().flatten().filter(|snapshot|
            snapshot.observation.change_usn == candidate.baseline.change_usn
                && snapshot.captured.len == candidate.baseline.size
                && snapshot.observation.change_reasons.is_some_and(|r| r.all & DATA_OR_LIFETIME == DATA_EXTEND));
        if let Some(snapshot) = append {
            let mut checkpoints = entry.input_checkpoints.on_append(&entry.path, &entry.baseline, &snapshot.captured);
            checkpoints.retain(|c| c.output_unchanged());
            if !checkpoints.is_empty() {
                request.delivered.insert(entry.path.clone(), start..start + checkpoints.len());
                if start == 0 { request.checkpoints = checkpoints; }
                else { request.checkpoints.extend(checkpoints); }
            }
        }
    } else if let Some(entry) = entry.as_deref().filter(|entry| entry.status != EntryStatus::Done) {
        request.checkpoints.extend_from_slice(entry.input_checkpoints.recovery());
    }
    // Reusing a receipt deliberately skips register_output's exclusive create.
    // Restore its routing separately, before the engine discovers children.
    for checkpoint in &request.checkpoints[start..] {
        if checkpoint.has_output() {
            outputs.insert(key(checkpoint.output()), owner.to_owned());
        }
    }
    if let Some(pending) = pending {
        // The enclosing output can differ from an individual logical input's
        // output (carrier siblings and completed flatten operations).
        for (container, _) in pending.outputs().committed() {
            outputs.insert(container.to_owned(), owner.to_owned());
        }
    }
}

fn store_checkpoints(entry: &mut crate::watch_store::EntryRecord, checkpoints: &[&crate::pipeline::InputCheckpoint]) {
    entry.input_checkpoints = StoredCheckpoints::for_retry(checkpoints);
}

fn recover_flattens(
    journal: &journal::Journal, ids: impl IntoIterator<Item = String>, mut eligible: impl FnMut(&FlattenRecord) -> bool,
    mut blocked: impl FnMut(&str, String),
) -> io::Result<Vec<(Arc<FlattenRecord>, String)>> {
    let mut settled = Vec::new();
    for id in ids {
        let Some(RuntimeRecord::Flatten(record)) = journal.state().runtime_record(&id) else { continue; };
        if !eligible(&record) { continue; }
        let (root, destination) = (record.root.as_str(), record.destination.as_str());
        let (old, new) = (record.old_identity, record.new_identity);
        let mut layout = match flatten_layout(&record) {
            Ok(layout) => layout,
            Err(error) => {
                journal.log(history!("flatten_recovery_failed", path: root, error: error.to_string()));
                continue;
            }
        };
        let mut retry = |id, message: &str| {
            journal.log(history!("flatten_recovery_failed", path: root, error: message));
            if let Some(batch) = record.cleanup_batch.as_deref() { blocked(batch, id); }
        };
        // Recovery can overlap cache holders and foreground discovery just like a
        // live flatten. The same namespace guard evicts cached handles and
        // prevents a new reader between identity validation and physical rename.
        let secondary = layout.staging.unwrap_or(layout.root);
        let promotion = match crate::io::resource_lifecycle::Promotion::begin(
            [secondary.to_owned(), layout.destination.to_owned()],
        ) {
            Ok(guard) => guard,
            Err(error) => { retry(id, &error.to_string()); continue; }
        };
        if !matches!(journal.state().runtime_record(&id), Some(RuntimeRecord::Flatten(current)) if Arc::ptr_eq(&record, &current)) { continue; }
        let Ok(other) = identity_if_present(&secondary.to_string_lossy()) else { continue; };
        let Ok(target) = identity_if_present(destination) else { continue; };
        // Only the recorded leaf may move. Never remove a wrapper that
        // somebody else recreated while the journal was offline.
        let direct = layout.staging.is_none();
        let (wrapper, staging) = if direct { (other, None) } else { (target, other) };
        if target == Some(new) {
            if other.is_some() && !(direct && wrapper == Some(old)) { continue; }
            layout.phase = FlattenPhase::Published;
        } else if wrapper.is_none_or(|id| id == old) && staging == Some(new) {
            layout.phase = FlattenPhase::Staged;
        } else if wrapper != Some(old) || staging.is_some() || (direct && target.is_some())
            || !output_identity(layout.leaf).is_ok_and(|id| id == new) {
            continue;
        }
        let previous = crate::path_keys::resolved_path_key(layout.payload());
        let result = layout.publish();
        drop(promotion);
        if let Err(error) = result {
            retry(id.clone(), &error.to_string());
            if layout.phase != FlattenPhase::Published { continue; }
        }
        if let Err(error) = crate::io::atomic_file::sync_parent(layout.destination) {
            journal.log(history!("flatten_recovery_failed", path: destination, error: error.to_string()));
            continue;
        }
        recover_finish_flatten(journal, root)?;
        if journal.state().runtime_record(&id).is_none() { settled.push((record, previous)); }
    }
    Ok(settled)
}

// Directory enumeration can return readable files alongside local errors.
// Only a whole-scan failure postpones the owner's recovery.
fn recovery_scan_paths(
    journal: &journal::Journal,
    owner: &str,
    scope: &NativeDiscoveryScope,
    visit: impl FnMut(String) + Send,
) -> io::Result<()> {
    let root = &scope.root;
    match crate::scan::directory::scan_recovery_files(scope, visit) {
        Ok(errors) => {
            for (operation, path, error) in errors {
                journal.log(history!("crash_resume_scan_failed", owner_path: owner,
                    root: root, operation: operation, path: path, error: error));
            }
            Ok(())
        }
        Err(error) => {
            journal.log(history!("crash_resume_scan_failed", owner_path: owner,
                root: root, error: error.to_string()));
            Err(error)
        }
    }
}

// A refresh publishes successful rows even when another row failed. Preserve
// its arrivals before fallback: the full refresh may see them as unchanged.
fn collect_catalog_arrivals(
    result: io::Result<(Vec<crate::io::directory_errors::DirectoryReadError>, Vec<String>)>,
    paths: &mut Vec<String>,
) -> Result<(), String> {
    let (errors, mut arrivals) = result.map_err(|error| error.to_string())?;
    paths.append(&mut arrivals);
    if errors.is_empty() { Ok(()) } else { Err(format!("{errors:?}")) }
}

fn identity_if_present(path: &str) -> io::Result<Option<ObjectId>> {
    match output_identity(path) {
        Ok(identity) => Ok(Some(identity)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

// A dismissed/erroring notice may log to the live session, but an open modal
// dialog must never retain that session's exclusive state lock across stop.
fn spawn_error_dialog(
    journal: &Arc<journal::Journal>,
    show: impl FnOnce() -> io::Result<()> + Send + 'static,
) -> io::Result<JoinHandle<()>> {
    let journal = Arc::downgrade(journal);
    thread::Builder::new().name("sunpack-watch-error".into()).spawn(move || {
        if let Err(error) = show() {
            if let Some(journal) = journal.upgrade() {
                journal.log(history!("watch_error_dialog_failed", error: error.to_string()));
            }
        }
    })
}

#[cfg(test)]
#[path = "../../tests/unit/runtime/watch/tests.rs"]
mod tests;
