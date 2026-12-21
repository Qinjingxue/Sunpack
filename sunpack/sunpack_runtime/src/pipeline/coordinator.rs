use super::results::RunOutcome as Outcome;
use super::checkpoint::{CheckpointKey, checkpoint_input_id, InputCheckpoint, InputRecovery, GeneratedSource, ReportState};
use super::cleanup::{CleanupReceipt, CleanupSource};
use super::discovery::{self, Discovered, LogicalInput, Task};
use super::passwords::CandidateSet;
use crate::core::passwords::History;
use super::scheduling::{boxed_phase, Stage, Scheduler, Spawner};
use super::shell_updates::{ShellNotifier, ShellUpdates};
use super::worker::{self, Process};
use super::{
    ArchiveResult, BusyConflict, Cancellation, CleanupResult, CleanupStatus, DiscoverySource,
    Event, Failure, FailureEvidence, FailureKind, FailureRead, InputError, InputErrorKind, Mode,
    Observer, Origin, Outcome as PublicOutcome, Request, ScanTaskFailure, Segment, TaskId,
};
use crate::collections::{CacheOrder, SmallOrderedSet};
use crate::core::config::{CleanupMode, ContentRequirement, ProcessMode, Recursion, WorkerConfig};
use crate::io::archive_state::{
    ArchiveInput, VolumeCompleteness, VolumeSelection,
};
#[cfg(test)]
use crate::io::archive_state::OpenMode;
use crate::io::cancellation::{is_cancellation, Subscription};
use crate::io::directory_errors::DirectoryReadErrors;
use crate::io::reader::{
    capture_file_generation, windows_file_id, PhysicalFileGeneration,
};
#[cfg(test)]
use crate::io::reader::release_reader_resources_under_roots;
use crate::io::resource_lifecycle::Promotion;
use crate::path_keys::{descendant_key_range, normalize_windows_extended_prefix, path_ancestors, path_key, relative_to, resolved_path_key as output_key};
use crate::postprocess::{
    discover_flatten_leaf, flatten_single_branch_directories, remove_owned_tree,
    watch_candidate_with_generation, FlattenLeaf, FlattenOutcome, WatchCandidateRow,
};
use crate::scan::directory::{
    scan_output_stats, NativeDirectoryScanOptions, NativeOutputInventory,
};
use crate::scan::worker_event::WorkerFrame;
use serde::Deserialize;
#[cfg(test)]
use serde_json::json;
use serde_json::Value;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::future::poll_fn;
use std::io;
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::{atomic::Ordering, mpsc};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Poll, Waker};

#[derive(Clone)]
pub struct Engine(Arc<EngineState>);

impl std::ops::Deref for Engine {
    type Target = EngineState;
    fn deref(&self) -> &Self::Target { &self.0 }
}

pub struct EngineState {
    worker_path: PathBuf,
    worker: Mutex<WorkerOwner>,
    mode_changes: super::AsyncGate,
    leases: Arc<Leases>,
    scheduler: OnceLock<Arc<Scheduler>>,
    shell: ShellNotifier,
    output_names: Arc<Mutex<OutputNames>>,
}

struct WorkerOwner {
    process: Option<Arc<Process>>,
    desired_mode: ProcessMode,
}

impl Engine {
    pub fn new(worker: PathBuf) -> Self {
        Self(Arc::new(EngineState {
            worker_path: worker,
            worker: Mutex::new(WorkerOwner {
                process: None,
                desired_mode: ProcessMode::Normal,
            }),
            mode_changes: super::AsyncGate::default(),
            leases: Arc::new(Leases::default()),
            scheduler: OnceLock::new(),
            shell: ShellNotifier::default(),
            output_names: Arc::default(),
        }))
    }

    fn next_id(&self) -> u64 {
        self.scheduler.get_or_init(Scheduler::new).next_id()
    }

    pub(crate) fn with_scheduler(worker: PathBuf, scheduler: Arc<Scheduler>) -> Self {
        let engine = Self::new(worker);
        assert!(engine.scheduler.set(scheduler).is_ok());
        engine
    }

    pub(crate) fn spawn_control<T: Send + 'static>(
        &self, origin: Origin, cancel: &Cancellation,
        future: impl std::future::Future<Output = T> + Send + 'static,
    ) -> io::Result<super::scheduling::Join<T>> {
        let (id, prepared) = self.prepare_control()?;
        Ok(prepared.submit(id, origin, cancel, |_| Box::pin(future)))
    }

    pub(crate) fn prepare_control(&self) -> io::Result<(u64, super::scheduling::PreparedSubmit<'_>)> {
        let id = self.next_id();
        Ok((id, self.scheduler.get_or_init(Scheduler::new).prepare_submit()?))
    }

    pub(crate) async fn reserve_foreground_async(
        &self, inputs: &[PathBuf], cancel: &Cancellation,
    ) -> io::Result<RequestClaimGuard> {
        let id = self.next_id();
        self.leases.reserve_request_async(id, Origin::Foreground, inputs, cancel).await
    }

    #[cfg(test)]
    pub(crate) async fn reserve_watch_inputs_for_test(
        &self, request: u64, paths: &[PathBuf], cancel: &Cancellation,
    ) -> io::Result<RequestClaimGuard> {
        self.leases.reserve_request_async(request, Origin::Watch, paths, cancel).await
    }

    pub(crate) async fn run_reserved_async<O: Observer + 'static>(
        &self, request: Request, observer: Arc<O>, reservation: Arc<RequestClaimGuard>,
    ) -> io::Result<PublicOutcome> {
        debug_assert!(Arc::ptr_eq(&reservation.registry, &self.leases));
        self.submit_with_claim(request, observer, Some(reservation), |result| result).wait().await
    }

    /// Synchronous service work uses the same admission and fixed executor as
    /// archive stages. Nested blocking helpers reuse the admitted stage.
    pub(crate) fn run_watch_stage<T: Send>(
        &self, name: &'static str, work: impl FnOnce() -> T + Send,
    ) -> io::Result<T> {
        if super::scheduling::in_stage() { return Ok(work()); }
        let cancel = Cancellation::default();
        let id = self.next_id();
        // The scoped scheduler joins its tasks before rethrowing. Return that
        // failure to Watch so it can drain active requests and retain recovery intent.
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.scheduler.get_or_init(Scheduler::new).run(id, Origin::Watch, &cancel, |_| Box::pin(async {
                Stage::Work.enter(&cancel).await?;
                Ok(work())
            }))
        }))
        .unwrap_or_else(|_| Err(io::Error::other(format!("Watch stage {name} panicked"))))
    }

    pub(crate) fn finalize_directory(
        &self, observer: &impl Observer, source: &Path, output: PathBuf,
        naming: crate::core::config::FlattenDirectoryName,
    ) -> io::Result<(Option<PathBuf>, Vec<super::CleanupResult>)> {
        if output_is_gone(&output, true) { return Ok((None, Vec::new())); }
        let id = self.next_id();
        let names = OutputReservationGuard { registry: Arc::clone(&self.output_names), owner: id };
        let mut result = ArchiveResult { path: source.to_owned(), output: Some(output), ..ArchiveResult::default() };
        let mut outcome = Outcome::default();
        super::block_on(flatten_result(observer, id, &mut result, &mut outcome, None, &names, naming, None))?;
        Ok((result.output, outcome.cleanup_results.into_vec()))
    }

    pub(crate) fn submit<O: Observer + 'static, T: Send + 'static>(
        &self, request: Request, observer: Arc<O>,
        complete: impl FnOnce(io::Result<PublicOutcome>) -> T + Send + 'static,
    ) -> super::scheduling::Join<T> {
        self.submit_with_claim(request, observer, None, complete)
    }

    fn submit_with_claim<O: Observer + 'static, T: Send + 'static>(
        &self, request: Request, observer: Arc<O>, reservation: Option<Arc<RequestClaimGuard>>,
        complete: impl FnOnce(io::Result<PublicOutcome>) -> T + Send + 'static,
    ) -> super::scheduling::Join<T> {
        let request_id = reservation.as_ref().map_or_else(
            || self.next_id(), |claim| claim.id);
        let engine = self.clone();
        let scheduler = self.scheduler.get_or_init(Scheduler::new);
        let prepared = match scheduler.prepare_submit() {
            Ok(prepared) => prepared,
            Err(error) => return super::scheduling::Join::ready(complete(Err(error))),
        };
        prepared.submit(
            request_id, request.origin, &request.cancel.clone(), move |spawner| {
                Box::pin(async move {
                    let result = async {
                        let _claim = if reservation.is_some() {
                            reservation
                        } else if request.mode == Mode::Extract {
                            Stage::Preflight.enter(&request.cancel).await?;
                            Some(Arc::new(engine.leases.reserve_request_async(request_id, request.origin,
                                &request.inputs, &request.cancel).await?))
                        } else { None };
                        Stage::Work.enter(&request.cancel).await?;
                        let run = engine.prepare(request, observer, request_id)?;
                        run.execute_request(spawner).await
                    }.await;
                    // Failure to create the executor is an error completion,
                    // not permission to run normal reporting on the driver.
                    match Stage::Work.enter(&Cancellation::default()).await {
                        Ok(()) => complete(result),
                        Err(error) => complete(Err(error)),
                    }
                })
            })
    }

    fn prepare<O: Observer + 'static>(
        &self, mut request: Request, observer: Arc<O>, request_id: u64,
    ) -> io::Result<Arc<Run<'static, O>>> {
        // Watch supplies its own root mapping, including an empty mapping for
        // nested recovery. Only foreground requests inherit the saved root;
        // their CLI -o overrides root without replacing fixed_root.
        if request.output_root.is_none() && request.origin == Origin::Foreground {
            request.output_root = request.config.output.root.clone();
        }
        if let Some(output) = request.output_root.take() {
            request.output_root = Some(std::path::absolute(output)?);
        }
        if !request.config.passwords.recent_success_enabled {
            request.password_store = None;
        }
        let resolve_aliases = request.inputs.len() > 1 && self.leases.has_aliases(request_id);
        let candidates = CandidateSet::new(
            Arc::clone(&request.passwords),
            request.password_snapshot.clone(),
            request.password_scope.as_deref(),
        );
        let options = OnceLock::new();
        let deep_options = request.deep.then(|| discovery::scan_options(&request.config, true)).transpose()?;
        let output_base = request
            .output_root
            .as_ref()
            .filter(|_| request.origin == Origin::Foreground)
            .and_then(|_| {
                request
                    .output_base
                    .take()
                    .or_else(|| common_output_base(&request.inputs))
            });
        let mut checkpoints: RecoveryCheckpointIndex = HashMap::new();
        let mut position = 0;
        for rows in request.checkpoints.chunk_by(|a, b| a.carrier() == b.carrier()) {
            let carrier = rows[0].carrier().to_string_lossy();
            let append = request.delivered.contains_key(carrier.as_ref());
            let group = checkpoints.entry(Arc::from(path_key(&carrier))).or_default();
            group.reserve(rows.len());
            for checkpoint in rows {
                let key = CheckpointKey::segment(checkpoint.input(), append).unwrap_or_else(|| checkpoint.key());
                group.insert(key, position);
                position += 1;
            }
        }
        let generated_sources = request
            .generated_sources
            .iter().enumerate()
            .map(|(index, source)| (path_key(&source.path().to_string_lossy()), index))
            .collect();
        let cleanup_boundaries = cleanup_boundaries(&request);
        Ok(Arc::new(Run {
            engine: self.clone(),
            request: Arc::new(request),
            resolve_aliases,
            candidates,
            options,
            deep_options,
            observer: ObserverRef::Owned(observer, std::marker::PhantomData),
            recursion: RecursivePrompts::default(),
            output_names: OutputReservationGuard { registry: Arc::clone(&self.output_names), owner: request_id },
            created_outputs: Mutex::default(),
            output_base,
            checkpoints,
            checkpoint_anchors: OnceLock::new(),
            watch_input_positions: OnceLock::new(),
            generated_sources,
            cleanup_boundaries,
            scan_errors: Mutex::new(DirectoryReadErrors::report()),
            cleanup_tasks: Mutex::default(),
            cleanup_refs: Arc::default(),
            initial_owners: OnceLock::new(),
            completed_passwords: Mutex::default(),
        }))
    }

    /// Discover without extraction, then visit plans through the same bounded
    /// consumer pool as extraction. IO/hash work never blocks the Watch driver.
    pub(crate) fn submit_discovery<T: Send + 'static>(
        &self, request: Request,
        visit: impl Fn(&Path, &[&ArchiveInput]) -> io::Result<()> + Send + Sync + 'static,
        complete: impl FnOnce(io::Result<()>) -> T + Send + 'static,
    ) -> super::scheduling::Join<T> {
        let id = self.next_id();
        let scheduler = self.scheduler.get_or_init(Scheduler::new);
        let prepared = match scheduler.prepare_submit() {
            Ok(prepared) => prepared,
            Err(error) => return super::scheduling::Join::ready(complete(Err(error))),
        };
        prepared.submit(id, request.origin, &request.cancel.clone(), move |spawner| {
            Box::pin(async move {
                let result = async {
                    Stage::Work.enter(&request.cancel).await?;
                    let candidates = CandidateSet::new(Arc::clone(&request.passwords),
                        request.password_snapshot.clone(),
                        request.password_scope.as_deref());
                    let options = discovery::scan_options(&request.config, request.deep)?;
                    // Keep only projected inputs and the first scan error while
                    // visitors process the batch, which can outlive the catalog.
                    let Discovered { mut tasks, scan_errors, .. } =
                        discovery::discover(&request, &options, &candidates, false)?;
                    let scan_error = scan_errors.into_messages().into_iter().next();
                    let cancel = request.cancel.clone();
                    drop((request, candidates, options));
                    tasks.retain(|task|
                        !task.inputs.is_empty() && task.inputs.iter().all(|input| input.failure.is_none()));
                    let expected = tasks.len();
                    let visitor_cancel = cancel.clone();
                    let visit = Arc::new(visit);
                    let results = spawner.bounded_map(tasks.into_iter(), move |task| {
                        let cancel = visitor_cancel.clone();
                        let visit = Arc::clone(&visit);
                        Box::pin(async move {
                            Stage::Work.enter(&cancel).await?;
                            task.visit_inputs(&*visit)
                        })
                    }).await;
                    cancel.check_io()?;
                    debug_assert_eq!(expected, results.len());
                    for result in results { result?; }
                    if let Some((operation, path, detail)) = scan_error {
                        return Err(io::Error::other(format!("{operation}: {path}: {detail}")));
                    }
                    Ok(())
                }.await;
                complete(result)
            })
        })
    }

    pub(crate) fn find_watch_volume(&self, request: &Request, options: &NativeDirectoryScanOptions, retry_incomplete: bool) -> io::Result<Option<Arc<super::PreparedVolume>>> {
        let candidates = CandidateSet::new(Arc::clone(&request.passwords), request.password_snapshot.clone(),
            request.password_scope.as_deref());
        discovery::find_watch_volume(request, options, &candidates, retry_incomplete)
    }

    pub(crate) async fn worker_ready(&self, config: &WorkerConfig, cancel: &Cancellation) -> io::Result<()> {
        self.worker(config, cancel).await.map(|_| ()).map_err(super::startup_error)
    }

    async fn worker(&self, config: &WorkerConfig, cancel: &Cancellation) -> io::Result<Arc<Process>> {
        loop {
            cancel.check_io()?;
            let current = self.worker.lock().unwrap().process.as_ref()
                .filter(|worker| worker.alive()).cloned();
            let process = if let Some(process) = current {
                process
            } else {
                // Replacements after an abandoned handshake resume on the
                // control driver too. Only creation/reaping uses a stage slot.
                Stage::Work.enter(cancel).await?;
                let mut owner = self.worker.lock().unwrap();
                if let Some(worker) = owner.process.as_ref().filter(|worker| worker.alive()) {
                    Arc::clone(worker)
                } else {
                    let process = Arc::new(Process::start(&self.worker_path, config, owner.desired_mode)?);
                    owner.process = Some(Arc::clone(&process));
                    process
                }
            };
            match process.ready(cancel).await {
                Ok(thread_capacity) => {
                    self.scheduler.get_or_init(Scheduler::new)
                        .configure_capacity(thread_capacity);
                    return Ok(process);
                }
                // A new borrower may arrive while an abandoned generation is
                // reaping. Await that cleanup, then retry instead of inheriting
                // another request's cancellation. Genuine failures still return.
                Err(_) if !cancel.cancelled() && process.startup_abandoned() => continue,
                Err(error) => return Err(error),
            }
        }
    }

    pub(crate) fn worker_pid(&self) -> u32 {
        self.worker.lock().unwrap().process.as_ref().map_or(0, |process| process.pid())
    }

    pub(crate) fn set_process_mode(&self, mode: ProcessMode) -> io::Result<bool> {
        super::scheduling::block_on(self.set_process_mode_async(mode))
    }

    pub(crate) async fn set_process_mode_async(&self, mode: ProcessMode) -> io::Result<bool> {
        // Serialize control acknowledgments, but never hold the ownership lock
        // while stdin or its ACK is pending: scheduled jobs need that lock to
        // borrow the live worker. A replacement starts with desired_mode even
        // if the old process exits during this transition.
        let _change = self.mode_changes.lock().await;
        let process = {
            let mut owner = self.worker.lock().unwrap();
            owner.desired_mode = mode;
            let process = owner.process.as_ref().filter(|process| process.alive()).cloned();
            if let Some(process) = &process {
                process.desire_mode(mode);
            }
            process
        };
        match process {
            Some(process) => process.set_process_mode_async(mode).await,
            None => Ok(false),
        }
    }

    pub(crate) fn stage_pool_retained(&self) -> bool {
        self.scheduler.get().is_some_and(|scheduler| scheduler.pool_retained())
    }

    pub(crate) fn clear_idle_stage_pool(&self) {
        if let Some(scheduler) = self.scheduler.get() {
            scheduler.clear_idle_pool();
        }
    }

    pub(crate) fn clear_idle_caches(&self) {
        self.clear_idle_stage_pool();
        crate::io::reader::clear_idle_reader_bookkeeping();
        crate::analysis_native::volume_anchor::clear_cheap_probe_pool();
        crate::password::seven_zip::clear_password_pool();
        crate::relations::clear_regex_caches();
        self.output_names.lock().unwrap().clear_history();
        crate::core::process::release_idle_heap_pages();
    }
}

enum ObserverRef<'a, O> {
    #[cfg(test)]
    Borrowed(&'a O),
    Owned(Arc<O>, std::marker::PhantomData<&'a O>),
}

impl<O> std::ops::Deref for ObserverRef<'_, O> {
    type Target = O;
    fn deref(&self) -> &O {
        match self {
            #[cfg(test)]
            Self::Borrowed(value) => value,
            Self::Owned(value, _) => value,
        }
    }
}

type RecoveryCheckpointIndex = HashMap<Arc<str>, HashMap<CheckpointKey, usize>>;
type RecoveryAnchor = (String, u64, Option<Arc<crate::io::view::ReadView>>);
type RecoveryAnchorIndex = HashMap<String, HashMap<RecoveryAnchor, Vec<(Arc<str>, usize)>>>;
type SourceGenerations = HashMap<String, PhysicalFileGeneration>;
type WatchGenerations = BTreeMap<String, PhysicalFileGeneration>;
type WatchBatchGenerations = (Arc<WatchGenerations>, Arc<[u128]>);
type WatchTaskGenerations = (Arc<WatchGenerations>, Option<u128>);

enum TaskAdmission {
    Execute(Option<(Arc<SourceGenerations>, u128)>),
    Skip,
    Changed(Vec<PathBuf>),
}

struct Run<'a, O> {
    engine: Engine,
    request: Arc<Request>,
    resolve_aliases: bool,
    candidates: CandidateSet,
    options: OnceLock<io::Result<NativeDirectoryScanOptions>>,
    deep_options: Option<NativeDirectoryScanOptions>,
    observer: ObserverRef<'a, O>,
    recursion: RecursivePrompts,
    output_names: OutputReservationGuard,
    created_outputs: Mutex<CreatedOutputs>,
    output_base: Option<PathBuf>,
    checkpoints: RecoveryCheckpointIndex,
    checkpoint_anchors: OnceLock<RecoveryAnchorIndex>,
    watch_input_positions: OnceLock<HashMap<String, SmallOrderedSet<usize>>>,
    generated_sources: HashMap<String, usize>,
    cleanup_boundaries: HashSet<String>,
    scan_errors: Mutex<DirectoryReadErrors>,
    cleanup_tasks: Mutex<CleanupTasks>,
    cleanup_refs: Arc<Mutex<CleanupRefs>>,
    initial_owners: OnceLock<Arc<RequestDecision>>,
    completed_passwords: Mutex<CompletedPasswords>,
}

// Request-local cleanup ownership follows the planned consumers, not the
// duration of an individual worker lease. A failed owner vetoes shared deletion.
#[derive(Default)]
struct CleanupRefs {
    paths: HashMap<Arc<str>, (usize, bool, bool)>,
    publication: Option<Arc<Leases>>,
}

struct CleanupOwner {
    registry: Arc<Mutex<CleanupRefs>>,
    paths: HashSet<Arc<str>>,
}

impl CleanupOwner {
    fn new(registry: &Arc<Mutex<CleanupRefs>>, paths: &[String]) -> Self {
        let mut owner = Self { registry: Arc::clone(registry), paths: HashSet::new() };
        owner.refresh(paths);
        owner
    }

    fn refresh(&mut self, paths: &[String]) {
        if paths.is_empty() && self.paths.is_empty() { return; }
        let paths: HashSet<Arc<str>> = paths.iter().map(|path| Arc::from(namespace_key(Path::new(path)))).collect();
        let mut refs = self.registry.lock().unwrap();
        for key in self.paths.difference(&paths) {
            let entry = refs.paths.get_mut(key).expect("registered cleanup owner");
            entry.0 -= 1;
            if entry.0 == 0 { refs.paths.remove(key); }
        }
        for key in paths.difference(&self.paths) {
            let entry = refs.paths.entry(Arc::clone(key)).or_default();
            entry.0 += 1;
            entry.2 |= entry.0 > 1;
        }
        self.paths = paths;
    }

    fn release(&mut self, eligible: bool) {
        if self.paths.is_empty() { return; }
        let paths = std::mem::take(&mut self.paths);
        let mut refs = self.registry.lock().unwrap();
        for key in &paths {
            let entry = refs.paths.get_mut(key).expect("registered cleanup owner");
            entry.0 -= 1;
            entry.1 |= !eligible;
            if entry.0 == 0 {
                refs.paths.remove(key);
            }
        }
        if refs.paths.capacity() > 256 {
            crate::collections::trim_map(&mut refs.paths);
        }
    }

    async fn publication(&self) -> io::Result<Option<Lease>> {
        let (registry, keys) = {
            let mut refs = self.registry.lock().unwrap();
            let keys: HashSet<Arc<str>> = self.paths.iter()
                .filter(|key| refs.paths[*key].2).cloned().collect();
            if keys.is_empty() { return Ok(None); }
            (Arc::clone(refs.publication.get_or_insert_with(Arc::default)), keys)
        };
        // Only overlapping publishers need to order their durable receipts.
        // Acquire the entire key set atomically, including intersecting split families.
        let settlement = Cancellation::default();
        let guard = registry.acquire_paths(keys, None, &settlement).await?;
        Stage::Work.resume(&settlement).await?;
        Ok(Some(guard))
    }

    fn allowed(&self) -> HashSet<&str> {
        let refs = self.registry.lock().unwrap();
        self.paths.iter().filter(|&key| {
            let (count, veto, _) = refs.paths[key];
            count == 1 && !veto
        }).map(AsRef::as_ref).collect()
    }
}

#[derive(Default)]
struct SourceCleanup {
    sources: Vec<CleanupSource>,
    multipart: bool,
}

impl SourceCleanup {
    fn receipt(&self, id: TaskId) -> Option<CleanupReceipt<'_>> {
        (self.multipart || !self.sources.is_empty()).then_some(CleanupReceipt { id, sources: &self.sources })
    }
}

impl Drop for CleanupOwner {
    fn drop(&mut self) {
        self.release(false);
    }
}

enum RetryOutput<'a> {
    Recreate(&'a Path),
    Existing(&'a Path),
}

#[derive(Default)]
struct CleanupTasks {
    next_id: u64,
    active: HashMap<u64, PendingCleanup>,
    by_path: BTreeMap<Arc<str>, SmallOrderedSet<u64>>,
    failures: BTreeMap<String, CleanupResult>,
}

impl CleanupTasks {
    fn register(&mut self, id: u64, paths: Vec<Arc<str>>, task: super::scheduling::Join<Vec<CleanupResult>>) {
        for path in &paths {
            self.by_path.entry(Arc::clone(path)).and_modify(|owners| owners.insert(id))
                .or_insert(SmallOrderedSet::One(id));
        }
        self.active.insert(id, PendingCleanup { paths, task });
    }

    fn remove(&mut self, id: u64) -> Option<PendingCleanup> {
        let pending = self.active.remove(&id)?;
        for path in &pending.paths {
            if self.by_path.get_mut(path).is_some_and(|owners| owners.remove(&id)) {
                self.by_path.remove(path);
            }
        }
        if self.active.capacity() > 256 {
            crate::collections::trim_map(&mut self.active);
        }
        Some(pending)
    }

    fn take_pending(&mut self, root: Option<&str>) -> Vec<super::scheduling::Join<Vec<CleanupResult>>> {
        let Some(root) = root else {
            self.by_path.clear();
            return std::mem::take(&mut self.active).into_values().map(|pending| pending.task).collect();
        };
        let range = descendant_key_range(root);
        let ids: HashSet<_> = self.by_path.get(root).into_iter().chain(self.by_path.range::<str, _>((
            std::ops::Bound::Included(range.start.as_str()), std::ops::Bound::Excluded(range.end.as_str()),
        )).map(|(_, owners)| owners)).flat_map(SmallOrderedSet::iter).copied().collect();
        ids.into_iter().filter_map(|id| self.remove(id).map(|pending| pending.task)).collect()
    }

    fn retire(&mut self, id: u64, failures: Vec<CleanupResult>) -> Vec<CleanupResult> {
        if self.remove(id).is_some() {
            for failure in failures {
                self.record_failure(failure);
            }
            Vec::new()
        } else {
            failures
        }
    }

    fn record_failure(&mut self, failure: CleanupResult) {
        self.failures.insert(namespace_key(&failure.path), failure);
    }

    fn take_failures(&mut self, key: Option<&str>) -> Vec<CleanupResult> {
        let Some(key) = key else {
            return std::mem::take(&mut self.failures).into_values().collect();
        };
        self.failures.remove(key).into_iter().chain(
            self.failures.extract_if(descendant_key_range(key), |_, _| true).map(|(_, failure)| failure),
        ).collect()
    }
}

struct PendingCleanup {
    paths: Vec<Arc<str>>,
    task: super::scheduling::Join<Vec<CleanupResult>>,
}

/// One shared decision per depth, like main's prompt gates. Only the blocking
/// Observer interaction runs outside Rayon; all archive waiters use the existing
/// scheduler's Pending/Waker path and return their host admission slots.
#[derive(Default)]
struct RecursivePrompts {
    decisions: Arc<Mutex<HashMap<usize, Arc<RequestDecision>>>>,
    #[cfg(test)]
    requests: OnceLock<mpsc::Sender<Option<RecursivePrompt>>>,
}

#[cfg(test)]
type RecursivePrompt = (usize, usize, Arc<RequestDecision>);

#[derive(Default)]
struct RequestDecision(Mutex<RequestDecisionState>);

#[derive(Default)]
struct RequestDecisionState {
    value: Option<bool>,
    next_waiter: u64,
    waiters: HashMap<u64, Waker>,
}

impl RequestDecision {
    fn complete(&self, value: bool) {
        let mut state = self.0.lock().unwrap();
        // Cancellation can settle a gate before a late input answer arrives.
        state.value.get_or_insert(value);
        let waiters = std::mem::take(&mut state.waiters);
        drop(state);
        for waker in waiters.into_values() {
            waker.wake();
        }
    }

    async fn wait(&self, cancel: &Cancellation) -> bool {
        let mut waiter = None;
        poll_fn(|cx| {
            let mut state = self.0.lock().unwrap();
            if cancel.cancelled() {
                return Poll::Ready(false);
            }
            if let Some(value) = state.value {
                return Poll::Ready(value);
            }
            let id = *waiter.get_or_insert_with(|| {
                state.next_waiter += 1;
                state.next_waiter
            });
            state.waiters.insert(id, cx.waker().clone());
            Poll::Pending
        }).await
    }

}

// A failed or unwinding discovery must release any early missing-volume retry.
struct InitialOwners<'a>(&'a RequestDecision);

impl Drop for InitialOwners<'_> {
    fn drop(&mut self) { self.0.complete(false); }
}

impl RecursivePrompts {
    #[cfg(test)]
    fn serve<T>(
        &self,
        cancel: &Cancellation,
        prompt: impl Fn(usize, usize) -> bool + Sync,
        execute: impl FnOnce() -> T,
    ) -> T {
        let (send, receive) = mpsc::channel();
        assert!(self.requests.set(send.clone()).is_ok());
        let decisions = Arc::clone(&self.decisions);
        let _cancellation = cancel.subscribe(move || {
            let decisions: Vec<_> = decisions.lock().unwrap().values().cloned().collect();
            for decision in decisions {
                decision.complete(false);
            }
        });
        std::thread::scope(|scope| {
            // This thread belongs to the request, not to each recursive branch.
            // Its scoped join keeps the borrowed Observer alive until it stops.
            let prompt = &prompt;
            scope.spawn(move || {
                let _panic = CancelPromptPanic(cancel);
                while let Ok(Some((depth, pending, decision))) = receive.recv() {
                    let allowed = !cancel.cancelled() && cancel.run(|| prompt(depth, pending));
                    decision.complete(allowed);
                }
            });
            let _close = ClosePrompts { send, cancel };
            execute()
        })
    }

    async fn allow<F: std::future::Future<Output = bool> + Send>(
        &self, depth: usize, pending: usize, cancel: &Cancellation,
        inline: Option<impl FnOnce(usize, usize) -> F + Send>,
    ) -> bool {
        if cancel.cancelled() {
            return false;
        }
        let (decision, first) = {
            let mut decisions = self.decisions.lock().unwrap();
            match decisions.entry(depth) {
                std::collections::hash_map::Entry::Occupied(entry) => (Arc::clone(entry.get()), false),
                std::collections::hash_map::Entry::Vacant(entry) => {
                    (Arc::clone(entry.insert(Arc::default())), true)
                }
            }
        };
        if first {
            if let Some(prompt) = inline {
                decision.complete(prompt(depth, pending).await);
            } else {
                #[cfg(test)]
                {
                    let request = Some((depth, pending, Arc::clone(&decision)));
                    if self.requests.get().expect("prompt service is running").send(request).is_err() {
                        decision.complete(false);
                    }
                }
                #[cfg(not(test))]
                unreachable!("production prompts use the async observer");
            }
        }
        decision.wait(cancel).await
    }
}

#[cfg(test)]
struct ClosePrompts<'a> {
    send: mpsc::Sender<Option<RecursivePrompt>>,
    cancel: &'a Cancellation,
}

#[cfg(test)]
impl Drop for ClosePrompts<'_> {
    fn drop(&mut self) {
        // Also release the receiver if execution unwinds before its result.
        if std::thread::panicking() {
            self.cancel.cancel();
        }
        let _ = self.send.send(None);
    }
}

#[cfg(test)]
struct CancelPromptPanic<'a>(&'a Cancellation);

#[cfg(test)]
impl Drop for CancelPromptPanic<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            // A panicking Observer must not leave the scheduler's gates parked.
            self.0.cancel();
        }
    }
}

/// Shared across requests, with the same ownership rule as main's
/// OutputReservationRegistry: only recursive inputs inside this request's
/// generated tree may enter it. Independent siblings must never overlap.
#[derive(Default)]
struct OutputNames {
    indices: CacheOrder<Arc<str>, OutputHistory>,
    slots: HashMap<Arc<str>, HashMap<Arc<str>, usize>>,
    claimed: BTreeMap<Arc<str>, OutputClaim>,
    owners: HashMap<u64, HashSet<Arc<str>>>,
}

const OUTPUT_HISTORY_LIMIT: usize = 256;

struct OutputHistory {
    next: usize,
    available: BTreeSet<usize>,
    observed: HashSet<Arc<str>>,
}

impl OutputHistory {
    fn take(&mut self) -> usize {
        if self.available.first().is_some_and(|index| *index < self.next) {
            return self.available.pop_first().unwrap();
        }
        let index = self.next;
        self.next += 1;
        self.available.remove(&index);
        index
    }

    fn release(&mut self, index: usize) {
        if self.available.len() >= OUTPUT_HISTORY_LIMIT {
            self.next = self.next.min(index).min(*self.available.first().unwrap());
            self.available.clear();
        } else {
            self.available.insert(index);
        }
    }
}

struct OutputClaim {
    owner: u64,
    source: String,
}

struct OutputReservationGuard {
    registry: Arc<Mutex<OutputNames>>,
    owner: u64,
}

impl Drop for OutputReservationGuard {
    fn drop(&mut self) {
        self.registry.lock().unwrap().release(self.owner);
    }
}

impl OutputNames {
    fn claim(&mut self, key: &str, owner: u64, source: String) {
        let key: Arc<str> = Arc::from(key);
        if self.claimed.insert(Arc::clone(&key), OutputClaim { owner, source }).is_none() {
            self.owners.entry(owner).or_default().insert(key);
        }
    }

    fn release_path(&mut self, key: &str, owner: u64) {
        if self.claimed.get(key).is_none_or(|claim| claim.owner != owner) { return; }
        if let Some(paths) = self.owners.get_mut(&owner) {
            paths.remove(key);
            if paths.is_empty() { self.owners.remove(&owner); }
        }
        self.release_key(key);
    }

    fn release_key(&mut self, key: &str) {
        self.claimed.remove(key);
        for candidate in path_ancestors(key) {
            if let Some(slots) = self.slots.remove(candidate) {
                for (family, index) in slots {
                    if let Some(history) = self.indices.peek_mut(&family) {
                        history.observed.remove(candidate);
                        if history.observed.capacity() > 256 {
                            crate::collections::trim_set(&mut history.observed);
                        }
                        history.release(index);
                    }
                }
            }
        }
    }

    fn release(&mut self, owner: u64) {
        for key in self.owners.remove(&owner).into_iter().flatten() {
            self.release_key(&key);
        }
        crate::collections::trim_map(&mut self.owners);
        crate::collections::trim_map(&mut self.slots);
    }

    fn clear_history(&mut self) {
        self.indices = CacheOrder::default();
        self.slots = HashMap::new();
    }

    fn next_index(&mut self, family: &Arc<str>) -> usize {
        if let Some(history) = self.indices.get_mut(family) {
            return history.take();
        }
        let history = OutputHistory { next: 2, available: BTreeSet::new(), observed: HashSet::new() };
        if let Some((old, history)) = self.indices.insert(Arc::clone(family), history, OUTPUT_HISTORY_LIMIT) {
            for path in history.observed {
                if let Some(slots) = self.slots.get_mut(&path) {
                    slots.remove(&old);
                    if slots.is_empty() { self.slots.remove(&path); }
                }
            }
        }
        1
    }

    fn observe_slot(&mut self, path: &str, family: &Arc<str>, index: usize) {
        let path: Arc<str> = Arc::from(path);
        self.slots.entry(Arc::clone(&path)).or_default().insert(Arc::clone(family), index);
        self.indices.peek_mut(family).unwrap().observed.insert(path);
    }

    fn has_under(&self, key: &str) -> bool {
        if self.claimed.contains_key(key) {
            return true;
        }
        let prefix = format!("{}\\", key.trim_end_matches('\\'));
        self.claimed.range::<str, _>((
            std::ops::Bound::Included(prefix.as_str()), std::ops::Bound::Unbounded,
        )).next()
            .is_some_and(|(path, _)| path.starts_with(&prefix))
    }

    fn conflicting_ancestor<'a>(&self, parent: &'a str, owner: u64, input: Option<&str>) -> Option<&'a str> {
        // Keep the root-most conflict so rerouting leaves every owning tree.
        let mut conflict = None;
        for ancestor in path_ancestors(parent) {
            if let Some(claim) = self.claimed.get(ancestor) {
                if claim.owner == owner && input.is_some_and(|input| {
                    input == ancestor || input.strip_prefix(ancestor).is_some_and(|tail| tail.starts_with('\\'))
                }) {
                    continue;
                }
                conflict = Some(ancestor);
            }
        }
        conflict
    }

    fn retain(registry: &Mutex<Self>, path: &Path, owner: u64, source: &Path, input: Option<&Path>) -> bool {
        let key = output_key(path);
        let source = resolved_key(source);
        let parent = path.parent().unwrap_or(Path::new("."));
        let other = input.filter(|&path| path != parent).map(output_key);
        let parent = output_key(parent);
        let input = input.map(|_| other.as_deref().unwrap_or(&parent));
        let mut names = registry.lock().unwrap();
        // Several continued carrier segments share one container. Only the
        // same physical source in this request may reuse that exact claim.
        if names.claimed.get(key.as_str()).is_some_and(|claim| {
            claim.owner == owner && claim.source == source
        }) {
            return true;
        }
        if names.conflicting_ancestor(&parent, owner, input).is_some() || names.has_under(&key) {
            return false;
        }
        names.claim(&key, owner, source);
        true
    }

    async fn reserve(
        registry: &Mutex<Self>, preferred: PathBuf, result: &ArchiveResult,
        observer: &impl Observer, owner: u64, input: Option<&Path>,
    ) -> io::Result<Result<PathBuf, Failure>> {
        loop {
            let (path, claim_key) = match Self::plan_checked(
                registry, &preferred, &result.path, owner, input,
                |path| observer.output_exists(&result.path, path),
            )? {
                Ok(plan) => plan,
                Err(failure) => return Ok(Err(failure)),
            };
            // The memory claim prevents peers selecting this tree. Creation
            // and durable publication have their own exclusive boundary and
            // must not block unrelated Engine name allocations.
            match observer.register_output(result, &path, true).await {
                Ok(()) => return Ok(Ok(path)),
                Err(error) => {
                    registry.lock().unwrap().release_path(&claim_key, owner);
                    let creation_error = error.get_ref().is_some_and(|inner| {
                        inner.is::<super::OutputCreateError>()
                    });
                    if creation_error && error.kind() == io::ErrorKind::AlreadyExists
                        && path.try_exists().unwrap_or(false)
                    {
                        continue;
                    }
                    if !creation_error { return Err(error); }
                    return Ok(Err(output_create_failure(error, &path)));
                }
            }
        }
    }

    #[cfg(test)]
    fn plan(
        registry: &Mutex<Self>, preferred: PathBuf, source: &Path,
        owner: u64, input: Option<&Path>,
    ) -> io::Result<Result<PathBuf, Failure>> {
        Self::plan_checked(registry, &preferred, source, owner, input, Path::try_exists)
            .map(|result| result.map(|(path, _)| path))
    }

    fn plan_checked(
        registry: &Mutex<Self>, preferred: &Path, source: &Path,
        owner: u64, input: Option<&Path>, mut exists: impl FnMut(&Path) -> io::Result<bool>,
    ) -> io::Result<Result<(PathBuf, String), Failure>> {
        // Resolve aliases before taking the naming lock. All keys below are
        // derived from this namespace; the lock protects only memory claims.
        let mut parent = output_key(preferred.parent().unwrap_or(Path::new(".")));
        let source = resolved_key(source);
        let input = input.map(output_key);
        let mut occupied_preferred = None;
        let mut rebased_parent: Option<(PathBuf, String)> = None;
        loop {
            let (path, key, slot, suffix) = {
                let mut names = registry.lock().unwrap();
                let (base, base_parent, suffix) = match names.conflicting_ancestor(&parent, owner, input.as_deref()) {
                    Some(ancestor) => {
                        let (base, suffix) = conflicting_output_base(preferred, &parent, ancestor)?;
                        // Number the caller's spelling, which may be a junction
                        // at a different depth from its physical destination.
                        // Resolve that sibling namespace outside the lock, then
                        // recheck the ancestor before choosing a candidate.
                        if rebased_parent.as_ref().is_none_or(|(path, _)| path != base) {
                            drop(names);
                            rebased_parent = Some((base.to_owned(), output_key(base.parent().unwrap_or(Path::new(".")))));
                            continue;
                        }
                        let base_parent = rebased_parent.as_ref().unwrap().1.as_str();
                        if names.conflicting_ancestor(base_parent, owner, input.as_deref()).is_some() {
                            // The alias's containing tree can itself belong to
                            // another request. Rebase that tree before claiming.
                            let preferred_key = format!("{}\\{}", Self::candidate_key(base, base_parent), path_key(&suffix.to_string_lossy()));
                            parent = preferred_key.rsplit_once('\\').unwrap().0.to_owned();
                            continue;
                        }
                        (base, base_parent, Some(suffix))
                    }
                    None => (preferred, parent.as_str(), None),
                };
                let (path, key, slot) = names.next_available(base, base_parent, occupied_preferred.as_deref());
                (path, key, slot, suffix)
            };
            // A query must not reserve a tree that may already exist on disk:
            // peers may legitimately create children there. Only the numbered
            // index is taken while IO is in flight; publish after revalidation.
            let checked = exists(&path);
            let mut names = registry.lock().unwrap();
            let occupied = names.has_under(&key);
            let candidate_parent = key.rsplit_once('\\').unwrap().0;
            let conflicting = names.conflicting_ancestor(candidate_parent, owner, input.as_deref()).is_some();
            if let Some((family, index)) = &slot {
                // Another request may have evicted this bounded history while
                // we were on the network. Claims, not history, prove exclusivity.
                if names.indices.peek_mut(family).is_some() {
                    if occupied || matches!(checked, Ok(false)) && !conflicting {
                        names.observe_slot(&key, family, *index);
                    } else if !matches!(checked, Ok(true)) {
                        names.indices.peek_mut(family).unwrap().release(*index);
                    }
                }
            }
            match checked {
                Ok(false) => {
                    if occupied || conflicting {
                        continue;
                    }
                    let (path, key) = if let Some(suffix) = suffix {
                        // A nonexistent ancestor makes its mirrored leaf free.
                        // The leaf's release also returns the ancestor's slot.
                        (path.join(&suffix), format!("{}\\{}", key, path_key(&suffix.to_string_lossy())))
                    } else {
                        (path, key)
                    };
                    names.claim(&key, owner, source);
                    return Ok(Ok((path, key)));
                }
                Ok(true) => occupied_preferred = Some(slot.map_or(key, |(family, _)| family.to_string())),
                Err(error) => return Ok(Err(file_failure(error))),
            }
        }
    }

    fn candidate_key(path: &Path, parent: &str) -> String {
        format!("{}\\{}", parent.trim_end_matches('\\'),
            crate::path_keys::case_key(&path.file_name().unwrap().to_string_lossy()))
    }

    // Both a leaf and a rebased ancestor use the same reservation-aware history.
    // Selection takes only an index; plan_checked probes and revalidates the tree.
    fn next_available(&mut self, preferred: &Path, parent: &str, occupied: Option<&str>)
        -> (PathBuf, String, Option<(Arc<str>, usize)>)
    {
        let preferred_key = Self::candidate_key(preferred, parent);
        if occupied != Some(preferred_key.as_str()) && !self.has_under(&preferred_key) {
            return (preferred.to_owned(), preferred_key, None);
        }
        let preferred_key: Arc<str> = Arc::from(preferred_key);
        loop {
            let index = self.next_index(&preferred_key);
            let path = numbered(preferred, index);
            let key = Self::candidate_key(&path, parent);
            if !self.has_under(&key) {
                return (path, key, Some((preferred_key, index)));
            }
            self.observe_slot(&key, &preferred_key, index);
        }
    }
}

fn conflicting_output_base<'a>(
    preferred: &'a Path,
    parent: &str,
    ancestor_key: &str,
) -> io::Result<(&'a Path, PathBuf)> {
    // Each separator below the ancestor adds a directory to the leaf.
    let count = parent.trim_end_matches('\\').strip_prefix(ancestor_key)
        .filter(|tail| tail.is_empty() || tail.starts_with('\\'))
        .map(|tail| tail.split('\\').count())
        .ok_or_else(|| io::Error::other("unable to relocate conflicting output ancestor"))?;
    let base = preferred.ancestors().nth(count).ok_or_else(|| {
        io::Error::other("unable to locate conflicting output ancestor")
    })?;
    let relative = preferred.strip_prefix(base).map_err(io::Error::other)?.to_path_buf();
    Ok((base, relative))
}

/// Newly created trees only. Continued roots are never registered here; their
/// newly created children are. Completed subtrees retire once no other tracked
/// uncommitted ancestor owns them, before their archive source can be deleted.
#[derive(Default)]
struct CreatedOutputs(BTreeMap<String, CreatedOutput>);

struct CreatedOutput {
    path: PathBuf,
    // Only root publishers need source ownership to retire a journal entry.
    publication: Option<(PathBuf, Vec<PathBuf>)>,
}

#[derive(Default)]
struct CompletedPasswords {
    all: CacheOrder<Arc<str>, ()>,
    committed: Option<CacheOrder<Arc<str>, ()>>,
}

impl CompletedPasswords {
    fn record(&mut self, password: &Arc<str>, committed: bool, limit: usize) {
        // Only roots that still own rollback output need a separate order.
        // Their hits must be unable to evict an earlier committed password.
        if !committed && self.committed.is_none() {
            let mut earlier = CacheOrder::default();
            for password in self.all.keys() {
                earlier.insert(Arc::clone(password), (), limit);
            }
            self.committed = Some(earlier);
        }
        let record = |order: &mut CacheOrder<Arc<str>, ()>| {
            if order.get_mut(password.as_ref()).is_none() {
                order.insert(Arc::clone(password), (), limit);
            }
        };
        record(&mut self.all);
        if committed {
            if let Some(earlier) = &mut self.committed {
                record(earlier);
            }
        }
    }

    fn finish(self, cancelled: bool) -> CacheOrder<Arc<str>, ()> {
        if cancelled { self.committed.unwrap_or(self.all) } else { self.all }
    }
}

impl CreatedOutputs {
    fn register(registry: &Mutex<Self>, path: &Path, publication: Option<&ArchiveResult>) {
        let key = output_key(path);
        let output = CreatedOutput {
            path: path.to_owned(),
            publication: publication.map(|result| (result.path.clone(), result.source_paths.clone())),
        };
        registry.lock().unwrap().0.insert(key, output);
    }

    fn commit_if_unowned(registry: &Mutex<Self>, root: &Path) {
        let key = output_key(root);
        let mut outputs = registry.lock().unwrap();
        if !path_ancestors(&key).skip(1)
            .any(|ancestor| outputs.0.contains_key(ancestor))
        {
            outputs.commit_key(&key);
        }
    }

    fn commit(registry: &Mutex<Self>, root: &Path) {
        let key = output_key(root);
        registry.lock().unwrap().commit_key(&key);
    }

    fn commit_key(&mut self, key: &str) {
        self.0.remove(key);
        self.0.extract_if(descendant_key_range(key), |_, _| true).for_each(drop);
    }

    fn owns(registry: &Mutex<Self>, path: &Path) -> bool {
        let key = output_key(path);
        let mut ancestors = path_ancestors(&key);
        let outputs = registry.lock().unwrap();
        ancestors.any(|ancestor| outputs.0.contains_key(ancestor))
    }

    fn relocate_flatten(registry: &Mutex<Self>, root: &Path, source: &Path, destination: &Path) {
        let key = output_key(root);
        let destination_key = if destination == root { key.clone() } else { output_key(destination) };
        let mut outputs = registry.lock().unwrap();
        let relocate = |_: &String, output: &mut CreatedOutput| {
            super::relocate_flatten_output(&mut output.path, root, source, destination)
        };
        // Detach the whole moved tree before reinserting it. Its new keys may
        // overlap old keys, including the root itself for outer-name flatten.
        let root = outputs.0.extract_if(&key..=&key, relocate).next().map(|(_, owner)| owner);
        let descendants: Vec<_> = outputs.0.extract_if(descendant_key_range(&key), relocate)
            .map(|(_, output)| output).collect();
        for mut output in root.into_iter().chain(descendants) {
            if let Some((archive, sources)) = &mut output.publication {
                if let Ok(tail) = archive.strip_prefix(source) {
                    *archive = destination.join(tail);
                }
                for path in sources {
                    if let Ok(tail) = path.strip_prefix(source) {
                        *path = destination.join(tail);
                    }
                }
            }
            // Root first so a flattened leaf cannot replace its receipt.
            let key = if output.path == destination { destination_key.clone() } else { output_key(&output.path) };
            outputs.0.entry(key).or_insert(output);
        }
    }

    fn rollback(&mut self, observer: &impl Observer, outcome: &mut Outcome) -> io::Result<()> {
        if self.0.is_empty() { return Ok(()); }
        // Parents precede children. A failed removal also covers its tree:
        // don't retry the descendants or discard their recovery records.
        let mut roots = HashMap::new();
        for (key, output) in &self.0 {
            if path_ancestors(key).skip(1).any(|ancestor| roots.contains_key(ancestor)) {
                continue;
            }
            let result = cleanup_owned_output(&output.path);
            roots.insert(key.clone(), result.is_ok());
            if let Err(error) = result {
                record_cleanup(outcome, &output.path, "rollback", Err(error));
            }
        }
        if !roots.values().any(|&removed| removed) { return Ok(()); }
        let removed = |key: &str| path_ancestors(key)
            .find_map(|ancestor| roots.get(ancestor)).copied().unwrap_or(false);
        let discarded = |path: &Path| removed(&output_key(path));
        outcome.archives.retain_mut(|archive| {
            if archive.output.as_deref().is_some_and(&discarded) {
                archive.output = None;
                archive.files = 0;
                archive.bytes = 0;
                archive.partial = false;
                archive.recovered_complete_files = 0;
                archive.failure = Some(Failure::new(FailureKind::Cancelled, "Operation interrupted"));
            }
            true
        });
        outcome.checkpoints.retain_mut(|checkpoint| !checkpoint.has_output() || !discarded(checkpoint.output()));
        // Only retire recovery/WAL ownership for trees actually removed. A
        // journal failure is not a filesystem cleanup failure: propagate it,
        // but still finish independent notifications and outcome accounting.
        let mut observer_error = None;
        self.0.retain(|key, output| {
            if !removed(key) {
                return true;
            }
            let Some((archive, sources)) = &output.publication else { return false; };
            match observer.discard_output(archive, sources, &output.path) {
                Ok(()) => false,
                Err(error) => {
                    if observer_error.is_none() {
                        observer_error = Some(error);
                    }
                    true
                }
            }
        });
        match observer_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

impl Segment {
    fn from_input(input: &ArchiveInput, index: usize) -> Self {
        let extent = input.physical_extents().next();
        Self { format: input.format_hint.clone(), index,
            offset: extent.map_or(0, |extent| extent.start),
            end_offset: extent.and_then(|extent| extent.end) }
    }
}

struct SegmentSlot {
    id: TaskId,
    path: Option<PathBuf>,
    recovery: SegmentRecovery,
}

#[derive(Clone, Copy, Default)]
enum SegmentRecovery {
    #[default]
    None,
    Previous(usize),
    Retained(usize),
    RetrySlot(usize),
}

impl SegmentRecovery {
    fn previous(self, request: &Request) -> Option<&InputCheckpoint> {
        match self {
            Self::None => None,
            Self::Previous(i) | Self::Retained(i) | Self::RetrySlot(i) => Some(&request.checkpoints[i]),
        }
    }

    fn retained(self, request: &Request) -> Option<&InputCheckpoint> {
        if let Self::Retained(i) = self { Some(&request.checkpoints[i]) } else { None }
    }
}

#[derive(Default)]
enum SegmentState {
    #[default]
    Pending,
    // A Watch carrier must not publish an enclosing root before every
    // sibling has finished extraction. Discovery itself is read-only.
    Discovered(Box<(Discovered, bool)>),
    Settled(Option<Box<(Outcome, bool)>>),
}

struct SegmentOutput {
    slot: SegmentSlot,
    executed: Executed,
    attempted: Vec<String>,
    before_worker: bool,
    subtree: SegmentState,
    cleanup: super::results::Results<CleanupResult>,
}

struct Executed {
    // Only a slot with no retained payload needs a separate path. Otherwise
    // the result already owns the path used by a volume retry.
    planned_output: Option<PathBuf>,
    result: ArchiveResult,
    inventory: Option<NativeOutputInventory>,
    input: Arc<ArchiveInput>,
}

enum ExecutedTask<'a> {
    Complete(Outcome),
    Finalize(super::scheduling::Task<'a, io::Result<Outcome>>),
}

enum BatchTaskResult {
    Completed(Outcome),
    Cancelled(TaskId, ArchiveResult),
    Failed(io::Error),
}

impl Outcome {
    fn append_batch(&mut self, mut other: Self) {
        for mut failure in other.scan_failures {
            failure.archives.start += self.archives.len();
            failure.archives.end += self.archives.len();
            self.scan_failures.push(failure);
        }
        self.archives.append(&mut other.archives);
        self.errors.append(&mut other.errors);
        self.scan_incomplete |= other.scan_incomplete;
        self.uncommitted |= other.uncommitted;
        self.checkpoints.append(&mut other.checkpoints);
        self.cleanup_results.append(&mut other.cleanup_results);
        self.deferred_flatten.append(&mut other.deferred_flatten);
        self.generated_sources.append(&mut other.generated_sources);
    }
}

impl<'run, O: Observer> Run<'run, O> {
    async fn execute_request(self: &Arc<Self>, spawner: Spawner<'run>) -> io::Result<PublicOutcome> {
        let _cancellation = if self.request.config.recursive_extract == Recursion::Prompt {
            let decisions = Arc::clone(&self.recursion.decisions);
            self.request.cancel.subscribe(move || {
                let decisions: Vec<_> = decisions.lock().unwrap().values().cloned().collect();
                for decision in decisions { decision.complete(false); }
            })
        } else { None };
        self.request.cancel.check_io()?;
        let options = self.options_at(1)?;
        // Scanning and Watch need the worker even for an empty result. Its
        // handshake can proceed while Rust inventories and identifies inputs.
        let startup = (self.request.origin == Origin::Watch || self.request.mode == Mode::Scan).then(|| {
            let owner = Arc::clone(self);
            spawner.spawn(Box::pin(async move {
                owner.engine.worker_ready(&owner.request.config.performance.worker, &owner.request.cancel).await
            }))
        });
        let inherited_scope = self.request.password_scope.as_deref()
            .filter(|_| self.request.start_depth > 1)
            .map(|path| self.candidates.with_scope(Some(path)));
        let mut early = None;
        let mut registration = None;
        let mut cancellation_signal = None;
        let mut dispatch = |tasks: Vec<Task>| {
            let owner = Arc::clone(self);
            let children = spawner.clone();
            let scope = inherited_scope.clone();
            let sources = self.cleanup_owners(&tasks);
            if sources.is_some() {
                let signal = self.initial_owners.get_or_init(Arc::default);
                registration = Some(InitialOwners(signal));
                let signal = Arc::clone(signal);
                cancellation_signal = self.request.cancel.subscribe(move || signal.complete(false));
            }
            early = Some(spawner.spawn(Box::pin(async move {
                owner.engine.worker_ready(&owner.request.config.performance.worker, &owner.request.cancel).await?;
                Stage::Work.resume(&owner.request.cancel).await?;
                owner.execute_batch(Discovered { tasks, ..Default::default() }, owner.request.start_depth,
                    scope, None, children, None, sources).await
            })));
        };
        // Watch ownership and unresolved explicit-selection aliases require a
        // complete batch. Extract admission already checked foreground aliases.
        let stream = self.request.origin == Origin::Foreground && !self.resolve_aliases
            && (self.request.mode == Mode::Extract || self.request.inputs.len() == 1)
            && !self.request.deep && self.request.watch_catalog.is_none();
        let discovered = discovery::discover_ready(&self.request, options, &self.candidates, true,
            stream.then_some(&mut dispatch as &mut dyn FnMut(_)));
        // Establish all remaining consumers before a worker can expand an early
        // task's cleanup ownership to one of their paths during volume recovery.
        let sources = registration.and_then(|guard| {
            let batch = discovered.as_ref().ok()?;
            let sources = self.cleanup_owners(&batch.tasks);
            guard.0.complete(true);
            sources
        });
        drop(cancellation_signal);
        let worker = if let Some(startup) = startup {
            startup.wait().await
        } else if self.request.mode == Mode::Extract && discovered.as_ref().is_ok_and(|batch|
            batch.tasks.iter().flat_map(|task| &task.inputs).any(|logical|
                logical.failure.as_ref().is_none_or(|failure| failure.kind == FailureKind::MissingVolume))) {
            self.engine.worker_ready(&self.request.config.performance.worker, &self.request.cancel).await
        } else { Ok(()) };
        // A completed handshake may have resumed this request on the control
        // driver. Generations, leases and batch planning can all touch disk.
        let discovered = match worker.and(discovered) {
            Ok(batch) => Stage::Work.resume(&self.request.cancel).await.map(|()| batch),
            Err(error) => Err(error),
        };
        let discovered = match discovered {
            Ok(result) => result,
            Err(error) => {
                if let Some(early) = early {
                    let _ = early.wait().await;
                    return self.finish(Err(error)).await.map(PublicOutcome::from);
                }
                return Err(error);
            }
        };
        let requested = self.watch_generations(&discovered);
        let mut watch = None;
        if let Some((members, layouts)) = &requested {
            match self.engine.leases.claim_watch(self.output_names.owner, members, layouts, &self.request) {
                WatchFamily::Owner(owner) => watch = Some(owner),
                WatchFamily::Follower(key, owner, completion) => {
                    self.observer.coalesced();
                    drop(requested);
                    drop(discovered);
                    self.engine.leases.join_watch(&key, owner, &completion, &self.request.cancel).await?;
                    return Ok(PublicOutcome { coalesced_from: Some(owner), ..PublicOutcome::default() });
                }
            }
        }
        // Request admission covers only the user's original selections, as in
        // main. Discovery may resolve different selections to one volume family;
        // claim_task shares reads within a request and serializes other requests.
        let executed = self.execute_batch(discovered, self.request.start_depth, inherited_scope, None, spawner, requested, sources).await;
        let executed = if let Some(early) = early {
            early.wait().await.and_then(|mut first| {
                first.append_batch(executed?);
                Ok(first)
            })
        } else { executed };
        let result = self.finish(executed).await.map(PublicOutcome::from);
        if let Some(watch) = watch { watch.finish(&result, &self.request.cancel); }
        result
    }

    fn cleanup_owners(&self, tasks: &[Task]) -> Option<Vec<CleanupOwner>> {
        tracks_source_cleanup(&self.request).then(|| tasks.iter()
            .map(|task| CleanupOwner::new(&self.cleanup_refs, &task.owned_paths)).collect())
    }

    fn watch_generations(&self, discovered: &Discovered) -> Option<WatchBatchGenerations> {
        if self.request.origin != Origin::Watch || self.request.mode != Mode::Extract
            || !self.request.checkpoints.is_empty() || !self.request.generated_sources.is_empty()
            || !discovered.errors.is_empty() || !discovered.scan_errors.is_empty()
            || !discovered.tasks.iter().any(|task| task.owned_paths.len() > 1)
        {
            return None;
        }
        // Different selections of a shared tail can resolve to multiple heads.
        // Capture each physical path once, regardless of the number of tasks.
        let mut members = BTreeMap::new();
        for task in &discovered.tasks {
            for path in &task.owned_paths {
                if let std::collections::btree_map::Entry::Vacant(entry) = members.entry(path_key(path)) {
                    let generation = task.planned_generation(path, entry.key()).ok()?;
                    entry.insert(generation);
                }
            }
        }
        let object = |key: &str| members.get(key).map(PhysicalFileGeneration::object_id);
        let layouts = discovered.tasks.iter().map(|task| completed_source_layout(task, object)).collect();
        Some((Arc::new(members), layouts))
    }

    async fn finish(&self, mut executed: io::Result<Outcome>) -> io::Result<Outcome> {
        // Drain background releases before request completion and rollback,
        // without retaining the archive consumer while cleanup runs.
        let mut cleanup = Outcome::default();
        self.drain_cleanup(None, &mut cleanup).await;
        if let Ok(outcome) = &mut executed {
            outcome.cleanup_results.append(&mut cleanup.cleanup_results);
        }
        // Scheduler completion joins every writer, even on cancellation. Never
        // roll back a tree while a native job or recursive branch can write it.
        let cancelled = self.request.cancel.cancelled();
        let rollback = async {
            if cancelled {
                Stage::Cleanup.enter(&Cancellation::default()).await?;
                let mut discarded = Outcome::default();
                self.created_outputs.lock().unwrap().rollback(
                    &*self.observer, executed.as_mut().unwrap_or(&mut discarded),
                )?;
            }
            Ok::<_, io::Error>(())
        }.await;
        let publication = self.observer.outputs_finished(|| {
            self.output_names.registry.lock().unwrap().owners
                .get(&self.output_names.owner).into_iter().flatten().map(ToString::to_string).collect()
        });
        rollback?;
        publication?;
        if let Some(store) = &self.request.password_store {
            let completed = std::mem::take(&mut *self.completed_passwords.lock().unwrap()).finish(cancelled);
            if !completed.is_empty() {
                let limit = self.request.config.passwords.recent_success_max_entries;
                let values: Vec<_> = completed.keys().map(AsRef::<str>::as_ref).collect();
                let saved = Stage::Work.enter(&Cancellation::default()).await
                    .and_then(|()| store.merge_history(History::RecentSuccess, &values, limit));
                if let Err(error) = saved {
                    eprintln!("Cannot save recent successful passwords: {error}");
                }
            }
        }
        let mut outcome = executed?;
        outcome.errors.extend(
            std::mem::replace(&mut *self.scan_errors.lock().unwrap(), DirectoryReadErrors::report())
                .into_messages()
                .into_iter()
                .map(|(operation, path, detail)| InputError {
                    path: PathBuf::from(path),
                    message: detail,
                    kind: InputErrorKind::FilesystemScan,
                    scan_operation: Some(operation),
                    failure: None,
                }),
        );
        Ok(outcome)
    }

    async fn drain_cleanup(&self, root: Option<&Path>, outcome: &mut Outcome) {
        let root_key = root.map(namespace_key);
        let (mut failures, pending) = {
            let mut tasks = self.cleanup_tasks.lock().unwrap();
            (tasks.take_failures(root_key.as_deref()), tasks.take_pending(root_key.as_deref()))
        };
        for pending in pending {
            let mut results = pending.wait().await;
            if let Some(root_key) = root_key.as_ref().filter(|_| !results.is_empty()) {
                let descendants = descendant_key_range(root_key);
                let mut tasks = self.cleanup_tasks.lock().unwrap();
                for failure in results.extract_if(.., |failure| {
                    let key = namespace_key(&failure.path);
                    key != *root_key && !descendants.contains(&key)
                }) {
                    tasks.record_failure(failure);
                }
            }
            failures.append(&mut results);
        }
        outcome.cleanup_results.extend(failures);
    }

    fn filtered_options(&self) -> io::Result<&NativeDirectoryScanOptions> {
        // Deep discovery does not use configured filters. Compile them only
        // when a recursive output actually enters ordinary discovery, sharing
        // the same result across concurrently completed archive outputs.
        self.options.get_or_init(|| discovery::scan_options(&self.request.config, false))
            .as_ref().map_err(|error| io::Error::new(error.kind(), error.to_string()))
    }

    fn options_at(&self, depth: usize) -> io::Result<&NativeDirectoryScanOptions> {
        if depth == 1 {
            if let Some(options) = &self.deep_options {
                return Ok(options);
            }
        }
        self.filtered_options()
    }

    async fn execute_batch(
        self: &Arc<Self>,
        mut batch: Discovered,
        depth: usize,
        inherited_scope: Option<CandidateSet>,
        parent_id: Option<TaskId>,
        spawner: Spawner<'run>,
        requested: Option<WatchBatchGenerations>,
        registered: Option<Vec<CleanupOwner>>,
    ) -> io::Result<Outcome> {
        // Blocked paths are only used while projecting discovery candidates.
        drop(batch.blocked_paths);
        let request_entry = depth == self.request.start_depth;
        // Scan has no request claim to reveal aliases. Reuse the resolved
        // paths from deduplication for read leases in both modes.
        let dedup_aliases = request_entry && batch.tasks.len() > 1
            && (self.resolve_aliases || (self.request.mode == Mode::Scan && self.request.inputs.len() > 1));
        let resolved_paths = if dedup_aliases {
            dedup_resolved_plans(&mut batch.tasks)
        } else {
            HashMap::new()
        };
        let mut root_errors = HashMap::new();
        if request_entry && self.request.watch_catalog.is_some()
            && batch.errors.iter().any(|error| error.kind == InputErrorKind::EmbeddedDiscovery)
        {
            use crate::scan::catalog::catalog_stem;

            let mut roots = HashMap::new();
            for task in &batch.tasks {
                roots.entry(catalog_stem(&task.entry().entry_path))
                    .or_insert(task.entry().entry_path.as_str());
            }
            for error in std::mem::take(&mut batch.errors) {
                let root = (error.kind == InputErrorKind::EmbeddedDiscovery)
                    .then(|| catalog_stem(&error.path.to_string_lossy()))
                    .and_then(|stem| roots.get(&stem).copied());
                // The request owns residual failures from the same discovery
                // bucket, including when a sibling archive makes it visible.
                if let Some(path) = root {
                    root_errors.entry(path.to_owned()).or_insert_with(Vec::new).push(error);
                } else {
                    batch.errors.push(error);
                }
            }
        }
        let mut outcome = Outcome {
            errors: batch.errors.into(),
            scan_incomplete: self.record_scan_errors(batch.scan_errors),
            ..Outcome::default()
        };
        let children = spawner.clone();
        let owner = Arc::clone(self);
        let has_root_errors = !root_errors.is_empty();
        let root_errors = Mutex::new(root_errors);
        let task_count = batch.tasks.len();
        if request_entry {
            self.observer.roots_planned(batch.tasks.iter().map(|task| {
                (task.entry().entry_path.as_str(), task.owned_paths.as_slice())
            }));
        }
        // Register every planned consumer before any one of them can finish.
        debug_assert!(registered.as_ref().is_none_or(|owners| !dedup_aliases && owners.len() == batch.tasks.len()));
        let mut sources = registered.or_else(|| self.cleanup_owners(&batch.tasks)).map(Vec::into_iter);
        let tasks = batch.tasks.into_iter().enumerate().map(move |(index, task)| {
            let sources = sources.as_mut().and_then(Iterator::next);
            (index, task, sources)
        });
        let executed = spawner.bounded_map(tasks, move |(index, task, sources)| {
            let keys = (!resolved_paths.is_empty()).then(|| source_lease_keys(&task, &resolved_paths));
            let requested = requested.as_ref().filter(|_| task.owned_paths.len() > 1)
                .map(|(members, layouts)| (Arc::clone(members), (!dedup_aliases).then(|| layouts[index])));
            let root_errors = has_root_errors
                .then(|| root_errors.lock().unwrap().remove(&task.entry().entry_path))
                .flatten();
            let this = Arc::clone(&owner);
            let children = children.clone();
            let scope = inherited_scope.clone();
            Box::pin(async move {
                let entry = task.entry();
                let extent = entry.physical_extents().next();
                let path = PathBuf::from(&entry.entry_path);
                // Keep only the coordinates needed to report a cancelled task.
                let format = entry.format_hint.clone();
                let encrypted = entry.analysis.password_required.then_some(true);
                let offset = extent.map_or(0, |extent| extent.start);
                let end_offset = extent.and_then(|extent| extent.end);
                let discovery_source = task.source;
                let ready = if this.observer.worker_updates() == super::WorkerUpdates::All {
                    Stage::Work.enter(&Cancellation::default()).await
                } else {
                    Ok(())
                };
                let id = this.queue_task(task.entry(), parent_id, || None);
                let mut result = match ready {
                    Ok(()) => this.execute_task((task, sources, keys, requested), id, depth, scope, children).await,
                    Err(error) => Err(error),
                };
                let unowned_errors = match (&mut result, root_errors) {
                    (Ok(outcome), Some(errors)) => {
                        outcome.errors.extend(errors);
                        None
                    }
                    (_, errors) => errors,
                };
                let result = if request_entry && (this.request.mode == Mode::Extract || O::PUBLISHES_ROOTS) {
                    let publication = boxed_phase(|| this.finish_root(id, &path, result));
                    publication.await
                } else {
                    result
                };
                let result = match result {
                    Ok(outcome) => BatchTaskResult::Completed(outcome),
                    Err(error) if is_cancellation(&error) => BatchTaskResult::Cancelled(
                        id, ArchiveResult {
                            path, format, encrypted, depth, offset, end_offset, discovery_source,
                            failure: Some(Failure::new(FailureKind::Cancelled, "Operation interrupted")),
                            ..ArchiveResult::default()
                        },
                    ),
                    Err(error) => BatchTaskResult::Failed(error),
                };
                (result, unowned_errors)
            })
        }).await;
        Stage::Work.enter(&Cancellation::default()).await?;
        outcome.uncommitted |= executed.len() != task_count;
        let mut first_error = None;
        for (branch, unowned_errors) in executed {
            if let Some(errors) = unowned_errors {
                outcome.errors.extend(errors);
            }
            let branch = match branch {
                BatchTaskResult::Completed(branch) => branch,
                BatchTaskResult::Cancelled(id, cancelled) => {
                    self.notify(|| Event::Finished {
                        id,
                        result: super::TaskCompletion::from_result(&cancelled),
                    });
                    outcome.archives.push(cancelled);
                    continue;
                }
                BatchTaskResult::Failed(error) => {
                    first_error.get_or_insert(error);
                    continue;
                }
            };
            outcome.append_batch(branch);
        }
        first_error.map_or(Ok(outcome), Err)
    }

    async fn finish_root(&self, id: TaskId, path: &Path, result: io::Result<Outcome>) -> io::Result<Outcome> {
        let compact = self.request.mode == Mode::Extract;
        let mut outcome = result?;
        if !outcome.settled() { return Ok(outcome); }
        Stage::Work.enter(&Cancellation::default()).await?;
        if compact && self.request.password_store.is_some() {
            self.record_completed_passwords(outcome.archives.iter());
        }
        if O::PUBLISHES_ROOTS {
            outcome = self.observer.root_finished(id, path, outcome.into(), self.output_names.owner).await?.into();
        }
        if compact {
            outcome.compact_completed_extract(self.request.origin == Origin::Watch);
        }
        Ok(outcome)
    }

    fn record_completed_passwords<'a>(&self, archives: impl Iterator<Item = &'a ArchiveResult>) {
        // Retained receipts already completed on an earlier request.
        let mut passwords = archives
            .filter(|archive| archive.failure.is_none() && !archive.partial
                && !archive.retained && archive.encrypted == Some(true))
            .filter_map(|archive| {
                let password = archive.password.as_ref().filter(|value| !value.contains('\0'))?;
                Some((password, archive.output.as_deref()))
            })
            .peekable();
        if passwords.peek().is_none() { return; }
        let limit = self.request.config.passwords.recent_success_max_entries;
        if self.created_outputs.lock().unwrap().0.is_empty() {
            let mut completed = self.completed_passwords.lock().unwrap();
            for (password, _) in passwords { completed.record(password, true, limit); }
            return;
        }
        // A settled root cannot gain new descendants. Resolve its paths
        // outside both locks, then publish the batch in completion order.
        let records: Vec<_> = passwords.map(|(password, output)| {
            (password, !output.is_some_and(|path| CreatedOutputs::owns(&self.created_outputs, path)))
        }).collect();
        let mut completed = self.completed_passwords.lock().unwrap();
        for (password, committed) in records {
            completed.record(password, committed, limit);
        }
    }

    fn notify(&self, event: impl FnOnce() -> Event) {
        if self.observer.worker_updates() == super::WorkerUpdates::All {
            self.observer.notify(event());
        }
    }

    fn queue_task(
        &self,
        input: &ArchiveInput,
        parent: Option<TaskId>,
        segment: impl FnOnce() -> Option<Segment>,
    ) -> TaskId {
        let id = self.engine.next_id();
        self.notify(|| Event::Queued {
            id,
            parent,
            path: PathBuf::from(&input.entry_path),
            segment: segment(),
        });
        id
    }

    // Segment IDs are display rows. Worker jobs have independent IDs and
    // cleanup receipts always belong to the physical task.
    fn needs_segment_ids(&self) -> bool {
        #[cfg(debug_assertions)]
        if resolution_trace_enabled() { return true; }
        self.observer.worker_updates() == super::WorkerUpdates::All
    }

    fn queue_inputs(&self, task: &Task, task_id: TaskId, recovery: &[SegmentRecovery]) -> Vec<TaskId> {
        let count = task.inputs.len();
        if count == 1 || !self.needs_segment_ids() { return Vec::new(); }
        let position = |index: usize| recovery.get(index).and_then(|slot| slot.previous(&self.request))
            .and_then(InputCheckpoint::report_position).unwrap_or(index + 1);
        let register = |index: usize| {
            let input = &task.inputs[index].input;
            self.queue_task(input, Some(task_id), || Some(Segment::from_input(input, position(index))))
        };
        // Main merges unchanged siblings into the selected display plan and
        // orders that merged plan by its stable positions. Those siblings are
        // already in our task.inputs: only registration order changes, never
        // input execution order. Ordinary and already ordered plans allocate no
        // extra ordering buffer.
        if recovery.iter().any(|slot| matches!(slot, SegmentRecovery::Retained(_)))
            && (1..count).any(|index| position(index - 1) > position(index)) {
            let mut order: Vec<_> = (0..count).collect();
            order.sort_by_key(|&index| position(index));
            let mut ids = vec![task_id; count];
            for index in order { ids[index] = register(index); }
            ids
        } else {
            (0..count).map(register).collect()
        }
    }

    fn replan_input(&self, task_id: TaskId, input: &ArchiveInput,
        previous: Option<&InputCheckpoint>) -> (TaskId, Option<TaskId>) {
        if !self.needs_segment_ids() { return (task_id, None); }
        self.notify(|| Event::Replanned {
            id: task_id, path: PathBuf::from(&input.entry_path),
        });
        let Some(previous) = previous.filter(|checkpoint| !checkpoint.same_report_input(input)) else {
            return (task_id, None);
        };
        // main task_replanned registers the current input, then merges the
        // retained first attempt by stable position. No execution is queued.
        let active = self.queue_task(input, Some(task_id), || Some(Segment::from_input(input, 1)));
        let retained = self.queue_task(previous.input(), Some(task_id),
            || Some(Segment::from_input(previous.input(), previous.report_position().unwrap_or(1))));
        if let Some(failure) = previous.failure() {
            self.notify(|| {
                let mut result = super::TaskCompletion::failed(failure);
                result.output = previous.has_output().then(|| previous.output().to_path_buf());
                Event::Finished { id: retained, result }
            });
        }
        self.notify(|| Event::Started { id: active });
        (active, Some(retained))
    }

    fn record_scan_errors(&self, errors: DirectoryReadErrors) -> bool {
        if errors.is_empty() {
            return false;
        }
        self.scan_errors.lock().unwrap().merge_report(errors);
        true
    }

    #[cfg(test)]
    fn register_task(&self, task: Task) -> (Task, Option<CleanupOwner>, Option<HashSet<Arc<str>>>, Option<WatchTaskGenerations>) {
        let sources = self.cleanup_owners(std::slice::from_ref(&task)).and_then(|mut owners| owners.pop());
        (task, sources, None, None)
    }

    fn execute_task(
        self: &Arc<Self>,
        (mut task, mut sources, keys, requested): (Task, Option<CleanupOwner>, Option<HashSet<Arc<str>>>, Option<WatchTaskGenerations>),
        task_id: TaskId,
        depth: usize,
        inherited_scope: Option<CandidateSet>,
        spawner: Spawner<'run>,
    ) -> super::scheduling::Task<'run, io::Result<Outcome>> {
        let owner = Arc::clone(self);
        Box::pin(async move {
            let this = &owner;
            let cancel = &this.request.cancel;
            cancel.check_io()?;
            Stage::Preflight.enter(cancel).await?;
            let watch_root = depth == this.request.start_depth
                && this.request.origin == Origin::Watch
                && this.request.mode == Mode::Extract;
            let captured = requested.is_none().then(|| this.requested_generation(&task, watch_root)).flatten();
            let mut lease = this.claim_task(&task, keys).await?;
            Stage::Preflight.resume(cancel).await?;
            // Stage and lease waiters keep the planned input, without the execution frame.
            let execution = boxed_phase(move || async move {
                let mut outcome = Outcome::default();
                let mut shell = this.engine.shell.branch();
                let (mut generations, mut missing, observations) = this.capture_generations(&task, watch_root);
                let admission = this.task_admission(&task, &generations, &missing, watch_root,
                    |path| requested.as_ref().and_then(|(members, _)| members.get(path))
                        .or_else(|| captured.as_ref().and_then(|members| members.get(path))),
                    requested.as_ref().and_then(|(_, layout)| *layout));
                drop((requested, captured));
                let mut completed_family = match admission {
                    TaskAdmission::Execute(family) => family,
                    TaskAdmission::Changed(changed) => {
                        this.rediscover_task(&task, task_id, changed, &mut outcome);
                        return Ok(ExecutedTask::Complete(outcome));
                    }
                    TaskAdmission::Skip => {
                        this.notify(|| Event::Skipped { id: task_id });
                        return Ok(ExecutedTask::Complete(outcome));
                    }
                };
                let (discovery_scope, mut retry) = task.take_context(this.request.mode == Mode::Extract);
                if this.request.config.filesystem.read_views.has_mapped_views()
                    && admit_changed_views(&mut task, &generations)
                {
                    completed_family = None;
                }
                if watch_root && this.observer.input_admission_enabled() && !task.inputs.is_empty()
                    && task.inputs.iter().all(|input| input.failure.is_none())
                {
                    if !task.visit_inputs(|path, inputs|
                        this.observer.admit_inputs(path, inputs, &task.owned_paths, depth))?
                    {
                        this.notify(|| Event::Skipped { id: task_id });
                        return Ok(ExecutedTask::Complete(outcome));
                    }
                }
                this.notify(|| Event::Started { id: task_id });
                // Claims belong to the dispatched request. Archive depth still
                // belongs to the original recursive tree.
                let dispatch_depth = depth - this.request.start_depth + 1;
                this.observer.claim_sources(Path::new(&task.entry().entry_path), &task.owned_paths,
                    dispatch_depth, task.inputs.iter().map(|logical| &logical.input), observations)?;
                let owner_path = PathBuf::from(&task.entry().entry_path);
                let discovery_blocked = task.inputs.iter().all(failed_discovery);
                // A shared admission failure belongs to the carrier. Preserve the
                // original segment failures for display and scan receipts. Only a
                // single input can continue through the volume replacement path.
                let single = task.inputs.len() == 1;
                let admission = !missing.is_empty() && !discovery_blocked;
                if single && admission {
                    task.inputs[0].failure = Some(missing_input_failure(std::mem::take(&mut missing)));
                }
                let single_volume_retry = single && task.inputs[0].failure.as_ref()
                    .is_some_and(|failure| failure.kind == FailureKind::MissingVolume);
                if !single_volume_retry && (admission || discovery_blocked) {
                    let failure = if admission { missing_input_failure(missing) }
                        else { task.inputs[0].failure.as_ref().unwrap().clone() };
                    // task_started in main registers segment rows even when task
                    // preflight prevents execution. Queued here only registers the
                    // observer row; no segment is submitted to the scheduler.
                    if task.inputs.len() > 1 && this.observer.worker_updates() == super::WorkerUpdates::All {
                        for (index, id) in this.queue_inputs(&task, task_id, &[]).into_iter().enumerate() {
                            let logical = &task.inputs[index];
                            this.notify(|| Event::Finished {
                                id,
                                result: logical.failure.as_ref().map_or_else(|| super::TaskCompletion {
                                    status: super::TaskStatus::Skipped, failure: None, output: None,
                                }, super::TaskCompletion::failed),
                            });
                        }
                    }
                    let show_segments = watch_root && task.inputs.len() > 1;
                    let mut completed: Vec<_> = if this.request.mode == Mode::Scan || discovery_blocked || show_segments {
                        // main scan_items still projects every original descriptor.
                        task.inputs.iter_mut().map(|logical| {
                            let mut result = receipt(&logical.input, task.source, depth);
                            if this.request.mode == Mode::Scan || this.watch_view_layout() {
                                result.scan_layout = super::ScanLayout::from_input(&logical.input, this.request.mode);
                            }
                            result.password = logical.password.take();
                            result.volume_attempts = logical.input.volume_attempts.take();
                            // scan_items gives the original node failure precedence
                            // over the terminal task's admission failure.
                            result.failure = logical.failure.take();
                            result
                        }).collect()
                    } else {
                        let mut result = receipt(task.entry(), task.source, depth);
                        if this.watch_view_layout() {
                            result.scan_layout = super::ScanLayout::from_input(task.entry(), this.request.mode);
                        }
                        vec![result]
                    };
                    let discovery_scope = discovery_scope.as_deref()
                        .filter(|_| this.request.mode == Mode::Extract)
                        .map(|scope| Arc::new(super::FailureScope::from_scope(scope)));
                    for result in &mut completed {
                        result.failure.get_or_insert_with(|| failure.clone());
                        if this.request.mode == Mode::Extract {
                            if admission && !show_segments { result.source_paths = task.owned_paths.iter().map(PathBuf::from).collect(); }
                            if let Some(scope) = &discovery_scope {
                                result.failure.as_mut().unwrap().discovery_scope = Some(Arc::clone(scope));
                            }
                        }
                    }
                    outcome.generated_sources.extend(task.owned_paths.iter().filter_map(|path|
                        this.generated_source(path, &generations, watch_root, depth)));
                    drop(lease);
                    this.notify(|| {
                        let mut completion = if discovery_blocked {
                            super::TaskCompletion::from_group(&completed)
                        } else { super::TaskCompletion::from_result(&completed[0]) };
                        if admission && this.request.mode == Mode::Scan { completion.failure = Some(failure.clone()); }
                        Event::Finished { id: task_id, result: completion }
                    });
                    if this.request.mode == Mode::Scan {
                        outcome.scan_failures.push(ScanTaskFailure {
                            path: owner_path,
                            archives: 0..completed.len(),
                            preflight: Some(Box::new(failure)),
                        });
                    }
                    outcome.archives = completed.into();
                    if depth == 1 && this.request.mode == Mode::Extract && !cancel.cancelled() {
                        this.observer.scope_finished(task_id, outcome.archives.iter()).await?;
                    }
                    return Ok(ExecutedTask::Complete(outcome));
                }
                let candidates = inherited_scope.unwrap_or_else(|| this.candidates.with_scope(owner_path.parent()));
                let multi = task.inputs.len() > 1;
                // A writer can resume before cleanup. Watch decides which receipts
                // to persist once cleanup has finished and the source is known.
                let keep_ranges = watch_root && depth == 1 && O::PUBLISHES_ROOTS;
                let positions = this.checkpoint_positions(&owner_path, &task.inputs);
                let mut had_checkpoints = positions.iter().any(Option::is_some);
                let preferred_carrier = (this.request.mode == Mode::Extract && (multi || had_checkpoints))
                    .then(|| this.preferred_output(task.entry(), depth));
                // Keep one plan per matched input. Reserve every retained output
                // before retry slots, and all retry slots before allocating names.
                let mut retained_container = None;
                let mut recovery: Vec<_> = positions.into_iter().enumerate().map(|(index, position)| {
                    let Some(p) = position else { return SegmentRecovery::None };
                    let logical = &task.inputs[index];
                    // A new suffix can turn an old ZIP end into an unfinished continuation.
                    if logical.failure.is_some() && this.request.checkpoints[p].bound_segment(&owner_path) {
                        return SegmentRecovery::None;
                    }
                    if this.request.mode == Mode::Extract && !logical.failure.as_ref().is_some_and(|failure|
                        matches!(failure.context.as_deref(), Some(super::FailureContext::InputAdmission { .. })))
                        && this.retain_checkpoint(&logical.input, &this.request.checkpoints[p], &generations,
                            preferred_carrier.as_deref().expect("extract recovery has a preferred output"), depth,
                            &candidates, retained_container)
                    {
                        let checkpoint = &this.request.checkpoints[p];
                        if retained_container.is_none() && checkpoint.retained_container().is_some() {
                            retained_container = Some(checkpoint);
                        }
                        SegmentRecovery::Retained(p)
                    } else { SegmentRecovery::Previous(p) }
                }).collect();
                let mut split_input = task.entry().mode.structured() || task.entry().physical_paths().nth(1).is_some();
                let count = task.inputs.len();
                let continued_output = recovery.iter().filter_map(|slot| slot.retained(&this.request))
                    .any(InputCheckpoint::continuable_output);
                let report_count = if continued_output {
                    recovery.iter().filter_map(|slot| slot.previous(&this.request)).map(InputCheckpoint::report_input_count)
                        .max().unwrap_or(0).max(count)
                } else { count };
                let ids = this.queue_inputs(&task, task_id, &recovery);
                let mut carrier = if this.request.mode == Mode::Extract && multi {
                    match retained_container.and_then(InputCheckpoint::container) {
                        Some(path) => Some(path.to_owned()),
                        None if task.inputs.iter().enumerate()
                            .any(|(index, input)| !matches!(recovery.get(index), Some(SegmentRecovery::Retained(_))) && input.failure.is_none()) => {
                            let receipt = receipt(task.entry(), task.source, depth);
                            match this.reserve_output(preferred_carrier.expect("carrier has a preferred output"), &receipt, None).await? {
                                Ok(path) => {
                                    shell.output(&path);
                                    Some(path)
                                }
                                Err(failure) => {
                                    for logical in &mut task.inputs {
                                        logical.failure.get_or_insert_with(|| failure.clone());
                                    }
                                    None
                                }
                            }
                        }
                        None => None,
                    }
                } else {
                    None
                };
                // A retry can invalidate the old result without invalidating its
                // output slot. Main keeps those slots only inside a carrier whose
                // unchanged siblings already justified retaining the root.
                let mut planned_slots = Vec::new();
                if let Some(root) = carrier.as_deref() {
                    for (slot, logical) in recovery.iter_mut().zip(&task.inputs) {
                        if let SegmentRecovery::Previous(p) = *slot {
                            if this.retain_retry_slot(&logical.input, &this.request.checkpoints[p], root) {
                                *slot = SegmentRecovery::RetrySlot(p);
                            }
                        }
                    }
                    // Reserve logical names in input order before discovery/password
                    // failures can return. A planned slot is not a physical output.
                    planned_slots.reserve_exact(count);
                    for (index, logical) in task.inputs.iter_mut().enumerate() {
                        let slot = match recovery.get(index) {
                            Some(SegmentRecovery::RetrySlot(p)) => this.request.checkpoints[*p].output_slot(),
                            Some(SegmentRecovery::Retained(p)) => {
                                let checkpoint = &this.request.checkpoints[*p];
                                // A single delivered segment can gain siblings on append.
                                // Its directory stays in place and owns no slot in the new root.
                                if checkpoint.has_output() && checkpoint.container().is_none() {
                                    planned_slots.push(None);
                                    continue;
                                }
                                checkpoint.output_slot().filter(|path| checkpoint.container() == Some(root)
                                    && (checkpoint.has_output() || OutputNames::retain(&this.output_names.registry,
                                        path, this.output_names.owner, Path::new(&logical.input.entry_path), Some(root))))
                            }
                            _ => None,
                        };
                        let slot = if let Some(slot) = slot {
                            Some(slot.to_owned())
                        } else {
                            let source = Path::new(&logical.input.entry_path);
                            match OutputNames::plan_checked(&this.output_names.registry, &root.join(archive_name(&logical.input)),
                                source, this.output_names.owner, Some(root), |path| this.observer.output_exists(source, path))?
                            {
                                Ok((slot, _)) => Some(slot),
                                Err(failure) => {
                                    logical.failure.get_or_insert(failure);
                                    None
                                }
                            }
                        };
                        planned_slots.push(slot);
                    }
                }
                let mut parent_checkpoints = Vec::new();
                let mut replacement_retained = None;
                let mut replacement_rows = None;
                let mut volume_receipt = completed_family.is_some() && this.ordinary_volume_plan(&task);
                let mut physical_sources = task.owned_paths;
                drop(task.primary);
                let mut superseded_candidates = HashSet::new();
                let source = task.source;
                let mut slots = planned_slots.into_iter();
                let mut recovery = recovery.into_iter();
                let mut segment_ids = ids.into_iter();
                let mut inputs = task.inputs.into_iter().map(move |logical| {
                    let id = segment_ids.next().unwrap_or(task_id);
                    (logical, SegmentSlot { id, path: slots.next().flatten(), recovery: recovery.next().unwrap_or_default() })
                });
                let mut executed_inputs = Vec::new();
                let mut physical_complete = true;
                let single = if multi {
                    let run = Arc::clone(this);
                    let carrier: Option<Arc<Path>> = carrier.as_deref().map(Arc::from);
                    let candidates = candidates.clone();
                    let children = spawner.clone();
                    let versions = completed_family.as_ref().map(|(members, _)| Arc::clone(members));
                    executed_inputs = spawner.bounded_map(inputs, move |(logical, slot)| {
                        let run = Arc::clone(&run);
                        let carrier = carrier.clone();
                        let candidates = candidates.clone();
                        let children = children.clone();
                        let versions = versions.clone();
                        Box::pin(async move {
                            let mut created = None;
                            let result = run.execute_segment(logical, slot, source, depth, true, carrier.as_deref(),
                                versions.as_deref(), &candidates, &children, |path| created = Some(path.to_owned())).await;
                            (result, created)
                        })
                    }).await;
                    for (segment, path) in &mut executed_inputs {
                        if let Some(path) = path.take() { shell.output(&path); }
                        physical_complete &= segment.as_ref().is_ok_and(|s| {
                            let result = &s.executed.result;
                            result.failure.is_none() && !result.partial
                        });
                    }
                    if executed_inputs.len() != count { cancel.check_io()?; }
                    Stage::Work.resume(&Cancellation::default()).await?;
                    None
                } else {
                    let (logical, slot) = inputs.next().expect("a physical task has an input");
                    Some(this.execute_segment(logical, slot, source, depth, false, None,
                        completed_family.as_ref().map(|(members, _)| members.as_ref()),
                        &candidates, &spawner, |path| shell.output(path)).await)
                };
                // Successful siblings need report IDs and pre-cleanup paths only
                // when another segment failed. A single input can still be replanned.
                let report_enabled = this.request.mode == Mode::Extract && (!multi || !physical_complete)
                    && physical_sources.iter().all(|path| generations.contains_key(&path_key(path)));
                let mut parent_outputs = Vec::with_capacity(count);
                let mut segment_outputs = Vec::new();
                for (index, segment) in single.into_iter().chain(executed_inputs.into_iter().map(|(segment, _)| segment)).enumerate() {
                    let SegmentOutput { slot, mut executed, before_worker, mut attempted, subtree, mut cleanup } = segment?;
                    outcome.cleanup_results.append(&mut cleanup);
                    let previous = slot.recovery.previous(&this.request);
                    let checkpoint = slot.recovery.retained(&this.request);
                    let planned_slot = slot.path.as_deref();
                    let mut id = slot.id;
                    let mut replacement_checkpoint = None;
                    let retry_context = retry.take().filter(|_| {
                        !cancel.cancelled()
                            && !multi
                            && (before_worker || this.request.mode == Mode::Extract)
                            && executed
                                .result
                                .failure
                                .as_ref()
                                .is_some_and(|failure| failure.kind == FailureKind::MissingVolume)
                    });
                    let retry_context = match (retry_context, this.initial_owners.get()) {
                        (Some(_), Some(ready)) if depth == this.request.start_depth && !ready.wait(cancel).await => {
                            cancel.check_io()?;
                            None
                        }
                        (context, _) => context,
                    };
                    if let Some(context) = retry_context {
                        this.notify(|| Event::ResolvingVolumes { id });
                        Stage::Work.enter(cancel).await?;
                        let missing = match executed.result.failure.as_ref().and_then(|failure| failure.context.as_deref()) {
                            Some(super::FailureContext::InputAdmission { missing_paths }) => missing_paths,
                            _ => &missing,
                        };
                        let replacement = discovery::retry_volume(
                            &executed.input, &executed.result.source_paths,
                            missing,
                            &context,
                            this.options_at(depth)?,
                            &candidates,
                            &this.request,
                        )?;
                        drop(context);
                        if let Some(mut replacement) = replacement {
                            // Main replaces the whole single-input extraction only
                            // after resolving a usable physical family. Until then,
                            // its damaged payload remains available for recovery.
                            let retry_output = executed.result.output.as_deref().or(executed.planned_output.as_deref());
                            // checkpoint_inputs runs before the replacement callback
                            // in main. Capture the first attempt with its own lease
                            // generation, not the generation of the replacement.
                            let first_checkpoint = if report_enabled && !before_worker {
                                InputCheckpoint::create(&owner_path, Arc::clone(&executed.input), &executed.result, &generations, carrier.as_deref())
                                    .and_then(|mut checkpoint| {
                                        let state = InputCheckpoint::report_state(&executed.input,
                                            &executed.result, retry_output,
                                            previous, index + 1, report_count)?;
                                        checkpoint.install_report(Some(state));
                                        Some(checkpoint)
                                    })
                            } else { None };
                            let cleaned = match retry_output {
                                Some(output) => this.discard_failed_output(&executed.result, output, &mut outcome)?,
                                None => true,
                            };
                            if cleaned {
                                replacement_checkpoint = first_checkpoint;
                                had_checkpoints |= replacement_checkpoint.is_some();
                                let retry_output = executed.result.output.take().or(executed.planned_output.take());
                                this.observer.after_outputs(std::iter::once((&executed.result, None)), None).await?;
                                if let Some(sources) = &mut sources { sources.refresh(&replacement.owned_paths); }
                                drop(lease);
                                let requested = this.requested_generation(&replacement, watch_root);
                                lease = this.claim_task(&replacement, None).await?;
                                Stage::Preflight.resume(cancel).await?;
                                let (current_generations, missing, observations) = this.capture_generations(&replacement, watch_root);
                                generations = current_generations;
                                let admission = this.task_admission(&replacement, &generations, &missing, watch_root,
                                    |path| requested.as_ref().and_then(|members| members.get(path)), None);
                                drop(requested);
                                completed_family = match admission {
                                    TaskAdmission::Execute(family) => family,
                                    TaskAdmission::Changed(changed) => {
                                        this.rediscover_task(&replacement, task_id, changed, &mut outcome);
                                        return Ok(ExecutedTask::Complete(outcome));
                                    }
                                    TaskAdmission::Skip => {
                                        this.notify(|| Event::Skipped { id: task_id });
                                        return Ok(ExecutedTask::Complete(outcome));
                                    }
                                };
                                if this.request.config.filesystem.read_views.has_mapped_views()
                                    && admit_changed_views(&mut replacement, &generations)
                                {
                                    completed_family = None;
                                }
                                if !missing.is_empty() && !failed_discovery(&replacement.inputs[0]) {
                                    replacement.inputs[0].failure = Some(missing_input_failure(missing));
                                }
                                this.observer.claim_sources(Path::new(&replacement.entry().entry_path),
                                    &replacement.owned_paths, dispatch_depth,
                                    replacement.inputs.iter().map(|logical| &logical.input), observations)?;
                                attempted = this.attempted_paths(replacement.entry(), depth);
                                split_input = replacement.entry().mode.structured()
                                    || replacement.entry().physical_paths().nth(1).is_some();
                                volume_receipt = completed_family.is_some() && this.ordinary_volume_plan(&replacement);
                                physical_sources = std::mem::take(&mut replacement.owned_paths);
                                let (active, retained) = this.replan_input(task_id,
                                    replacement.entry(), replacement_checkpoint.as_ref());
                                id = active;
                                replacement_rows = retained.map(|retained| (active, retained));
                                let logical = replacement
                                    .inputs
                                    .into_iter()
                                    .next()
                                    .expect("volume retry has one logical input");
                                executed = this
                                    .execute_input(
                                        logical,
                                        id,
                                        replacement.source,
                                        depth,
                                        None,
                                        retry_output.as_deref().map(RetryOutput::Recreate),
                                        completed_family.as_ref().map(|(members, _)| members.as_ref()),
                                        &candidates,
                                        |path| shell.output(path),
                                        &mut outcome,
                                    )
                                    .await?;
                            }
                        }
                    }
                    let Executed {
                        planned_output,
                        mut result,
                        mut inventory,
                        mut input,
                    } = executed;
                    if this.request.mode == Mode::Scan || this.watch_view_layout() {
                        result.scan_layout = super::ScanLayout::from_input(&input, this.request.mode);
                    }
                    // Watch needs the unresolved domains through root handoff.
                    // Successful attempts already have the selected source_paths.
                    if watch_root && result.failure.is_some() && !multi {
                        result.volume_attempts = input.volume_attempts.clone();
                    }
                    if this.request.mode == Mode::Scan {
                        if input.volume_attempts.is_some() {
                            result.volume_attempts = Arc::make_mut(&mut input).volume_attempts.take();
                        }
                        if result
                            .failure
                            .as_ref()
                            .is_some_and(|failure| failure.kind == FailureKind::MissingVolume)
                        {
                            result.volume_completeness = Some(VolumeCompleteness::Missing);
                        }
                    }
                    if !multi { physical_complete = result.failure.is_none() && !result.partial; }
                    if result.failure.is_none() {
                        superseded_candidates.extend(attempted);
                    }
                    let replacement_matches = replacement_checkpoint.as_ref()
                        .is_some_and(|previous| previous.same_report_input(&input));
                    let state_previous = if replacement_checkpoint.is_some() {
                        replacement_checkpoint.as_ref().filter(|_| replacement_matches)
                    } else { previous };
                    let keeps_replaced = replacement_checkpoint.is_some() && !replacement_matches;
                    let mut report = if report_enabled && (multi || result.failure.is_some() || keeps_replaced) {
                        // An ordinary success has no recovery report.
                        let mut state = InputCheckpoint::report_state(&input, &result,
                            planned_output.as_deref().or(planned_slot),
                            state_previous, index + 1, report_count);
                        if result.retained && result.output.is_none() && checkpoint.is_some_and(|checkpoint| checkpoint.has_output()) {
                            InputCheckpoint::clear_report_output(&mut state);
                        }
                        state
                    } else { None };
                    if keeps_replaced {
                        // A different logical ID leaves the failed first attempt
                        // in the carrier result even when its replacement succeeds.
                        replacement_retained = replacement_checkpoint;
                    }
                    // Segment progress ends with its own extraction, as main's
                    // input_finished does. Physical root completion still waits
                    // for every recursive subtree and the final source cleanup.
                    if replacement_rows.is_some() {
                        this.notify(|| Event::Finished {
                        id,
                            result: super::TaskCompletion::from_result(&result),
                        });
                    }
                    // All sibling workers have joined. Apply the output policy before
                    // capturing the final receipt, while the segment plan is still here.
                    this.apply_complete_content_policy(&mut result, &mut inventory, &mut report,
                        replacement_retained.as_mut(), &mut outcome)?;
                    if this.request.mode == Mode::Extract
                        && (multi || result.failure.is_some() || keeps_replaced
                            || keep_ranges && InputCheckpoint::can_append(&input))
                    {
                        if index == 0 { parent_checkpoints.reserve_exact(count); }
                        let container = carrier.as_deref().filter(|root| result.output.as_deref()
                            .is_none_or(|output| output.starts_with(root)));
                        let mut receipt = match checkpoint.filter(|c| result.retained && c.bound_segment(&owner_path)) {
                            Some(saved) => Some(saved.retained(input)),
                            None => InputCheckpoint::create(&owner_path, input, &result, &generations, container),
                        };
                        if let Some(c) = &mut receipt {
                            c.install_report(report);
                            c.set_planned_output(slot.path);
                            c.set_password_signature(|path| candidates.signature(path));
                        }
                        parent_checkpoints.push(receipt);
                    }
                    parent_outputs.push((result, inventory, id));
                    if multi { segment_outputs.push(subtree); }
                }
                let postprocess = boxed_phase(move || async move {
                    let _shell = shell;
                    let replacement_result = replacement_retained.map(|checkpoint| {
                        let mut retained = checkpoint.result(depth);
                        if this.request.mode == Mode::Scan || this.watch_view_layout() {
                            retained.scan_layout = super::ScanLayout::from_input(checkpoint.input(), this.request.mode);
                        }
                        // First-attempt history precedes the replacement and its children.
                        outcome.checkpoints.push(checkpoint);
                        // These are two logical input IDs of the same replanned carrier,
                        // not two independent top-level paths in the result tree.
                        if let Some((current, ..)) = parent_outputs.first() { retained.path = current.path.clone(); }
                        retained.partial = retained.failure.as_ref().is_some_and(|failure|
                            accepts_partial_content(this.request.config.extraction.content_requirement,
                                failure.kind, retained.recovered_complete_files));
                        retained
                    });
                    let settled = || parent_outputs.iter().map(|(result, ..)| result)
                        .chain(replacement_result.iter());
                    if !superseded_candidates.is_empty() {
                        let retained: HashSet<_> = settled()
                            .flat_map(|result| {
                                result
                                    .source_paths
                                    .iter()
                                    .map(|path| path_key(&path.to_string_lossy()))
                            })
                            .collect();
                        physical_sources.retain(|path| {
                            let key = path_key(path);
                            !superseded_candidates.contains(&key) || retained.contains(&key)
                        });
                        // A late disk for a different head changes the candidate
                        // pool. Remember only the generations we actually read.
                        if volume_receipt {
                            if let Some((family, _)) = &mut completed_family {
                                Arc::make_mut(family).retain(|path, _| retained.contains(path));
                            }
                        }
                        if let Some(sources) = &mut sources { sources.refresh(&physical_sources); }
                    }
                    // A replaced attempt is report history after successful cleanup,
                    // not a failed input of the replacement's physical execution.
                    let cleanup_eligible = physical_complete && replacement_result.as_ref()
                        .is_none_or(|result| result.failure.is_none() && !result.partial);
                    let cleanup_mode = if dispatch_depth > 1 { CleanupMode::Delete }
                        else { this.request.config.post_extract.archive_cleanup_mode };
                    let mut cleanup_plan = None;
                    // Watch's durable segment publication also promotes its active
                    // container. Only expose these subtrees after every sibling
                    // worker has joined. Run their descendants concurrently and
                    // commit the group after all writers finish. CLI segments
                    // normally arrive already published.
                    let mut pending = Vec::new();
                    for (index, state) in segment_outputs.iter_mut().enumerate() {
                        if !matches!(state, SegmentState::Settled(_)) {
                            let (result, inventory, id) = &mut parent_outputs[index];
                            pending.push((index, std::mem::take(result), inventory.take(), *id, std::mem::take(state)));
                        }
                    }
                    if !pending.is_empty() {
                        let owner = Arc::clone(this);
                        let children = spawner.clone();
                        let candidates = candidates.clone();
                        let count = pending.len();
                        let results = spawner.bounded_map(pending.into_iter(), move |(index, mut result, inventory, id, state)| {
                            let run = Arc::clone(&owner);
                            let candidates = candidates.clone();
                            let children = children.clone();
                            Box::pin(async move {
                                let finished = run.finish_segment(&mut result, inventory, state, depth, id, &candidates, &children).await?;
                                Ok::<_, io::Error>((index, result, finished))
                            })
                        }).await;
                        if results.len() != count { cancel.check_io()?; }
                        Stage::Work.resume(&Cancellation::default()).await?;
                        for entry in results {
                            let (index, result, state) = entry?;
                            parent_outputs[index].0 = result;
                            segment_outputs[index] = state;
                        }
                    }
                    let mut subtrees = segment_outputs.into_iter();
                    let report_segments = multi && this.observer.worker_updates() == super::WorkerUpdates::All;
                    let mut ids = if report_segments { Vec::with_capacity(count) } else { Vec::new() };
                    let mut completed = Vec::with_capacity(count);
                    let mut outputs_committed = true;
                    let mut layout_complete = true;
                    let mut carrier_children_complete = true;
                    let mut children = Outcome::default();
                    for (index, (mut result, inventory, id)) in parent_outputs.into_iter().enumerate() {
                        if report_segments { ids.push(id); }
                        let (mut descendants, ran_recursive_children) = match subtrees.next() {
                            Some(SegmentState::Settled(Some(branch))) => *branch,
                            Some(SegmentState::Settled(None)) => (Outcome::default(), false),
                            Some(_) => unreachable!("segment publication joined"),
                            None => match inventory {
                                Some(inventory) => {
                                    let (nested, scanned) = this.discover_children(inventory, depth, &candidates).await?;
                                    this.descend_discovered(nested, scanned, depth, id, &candidates, &spawner).await?
                                }
                                None => (Outcome::default(), false),
                            },
                        };
                        if !multi { this.settle_output_tree(&mut result, &mut descendants, ran_recursive_children).await?; }
                        let mut children_complete = !cancel.cancelled() && descendants.subtree_complete();
                        // A carrier's segments are independent output trees. Their
                        // containers must keep the original layout for continuation.
                        let flatten = !multi
                            && !result.retained
                            && result.failure.is_none()
                            && this.request.config.post_extract.flatten_single_directory
                            && !cancel.cancelled();
                        if flatten && children_complete {
                            if !ran_recursive_children {
                                if let Some(output) = result.output.as_deref() {
                                    this.drain_cleanup(Some(output), &mut descendants).await;
                                }
                                Stage::Commit.resume(cancel).await?;
                            }
                        }
                        let source = sources.as_mut().filter(|_| !multi && cleanup_eligible && !cancel.cancelled());
                        let _sharing = match &source {
                            Some(owner) => owner.publication().await?,
                            None => None,
                        };
                        let plan = source.as_ref().map(|s| this.plan_cleanup(s, &physical_sources,
                            &generations, cleanup_mode, watch_root, depth));
                        let delete_receipt = plan.as_ref().and_then(|p| p.receipt(task_id));
                        if flatten && children_complete {
                            layout_complete = flatten_result(
                                &*this.observer, task_id, &mut result, &mut descendants, Some(&this.created_outputs), &this.output_names,
                                this.request.config.post_extract.flatten_directory_name, delete_receipt,
                            ).await?;
                            children_complete &= descendants.subtree_complete();
                        } else if flatten && this.request.origin == Origin::Watch {
                            if let Some(output) = &result.output { outcome.deferred_flatten.push_back(output.clone()); }
                        }
                        outcome.deferred_flatten.append(&mut descendants.deferred_flatten);
                        carrier_children_complete &= children_complete;
                        let mut checkpoint = parent_checkpoints.get_mut(index).and_then(Option::as_mut);
                        if let Some(c) = checkpoint.as_deref_mut() {
                            c.settle_output(result.output.as_deref());
                        }
                        // A cancelled newly created root remains uncommitted until
                        // request-level rollback has joined all recursive writers.
                        let commit_completed = !cancel.cancelled();
                        outputs_committed &= commit_completed || result.retained || result.output.is_none();
                        if !multi && (commit_completed || result.retained) {
                            this.observer.after_outputs(std::iter::once((&result, checkpoint.filter(|_| keep_ranges))),
                                delete_receipt.filter(|_| layout_complete)).await?;
                            // Cancellation after this durable commit must not roll it
                            // back. Match main's commit/check then retire ordering.
                            if commit_completed && physical_complete {
                                if let Some(output) = result.output.as_deref() {
                                    CreatedOutputs::commit_if_unowned(&this.created_outputs, output);
                                }
                            }
                        }
                        if let Some(source) = source {
                            source.release(commit_completed && layout_complete);
                            if commit_completed && layout_complete { cleanup_plan = plan; }
                        }
                        children.checkpoints.append(&mut descendants.checkpoints);
                        outcome
                            .generated_sources
                            .append(&mut descendants.generated_sources);
                        children.archives.append(&mut descendants.archives);
                        children.errors.append(&mut descendants.errors);
                        children.scan_incomplete |= descendants.scan_incomplete;
                        children.uncommitted |= descendants.uncommitted;
                        children
                            .cleanup_results
                            .append(&mut descendants.cleanup_results);
                        completed.push(result);
                    }
                    if multi && this.request.origin == Origin::Watch {
                        // The first finished segment can promote the whole carrier
                        // into the WAL's committed roots. Preserve the subtree
                        // boundary and acknowledge this group with one durable wait.
                        let publish = !cancel.cancelled();
                        if !publish {
                            outputs_committed &= completed.iter().all(|result| result.retained || result.output.is_none());
                        }
                        let bind = keep_ranges || watch_root && !physical_complete;
                        let mut receipts = parent_checkpoints.iter_mut();
                        this.observer.after_outputs(completed.iter().filter_map(move |result| {
                            let receipt = receipts.next().and_then(Option::as_mut).filter(|_| bind);
                            (publish || result.retained).then_some((result, receipt))
                        }), None).await?;
                    }
                    for checkpoint in parent_checkpoints.into_iter().flatten() { outcome.checkpoints.push(checkpoint); }
                    if let Some(retained) = replacement_result { completed.push(retained); }
                    // Only the final carrier namespace is flattened. Individual segment
                    // layouts remain intact while any input or recursive subtree may resume.
                    let flatten = multi && outputs_committed
                        && completed.iter().all(|result| result.failure.is_none())
                        && !continued_output
                        && this.request.config.post_extract.flatten_single_directory
                        && !cancel.cancelled();
                    let flatten_root = if flatten && carrier_children_complete {
                        carrier.clone().filter(|_| completed.iter().any(|result| result.output.is_some()))
                    } else { None };
                    if let Some(root) = &flatten_root {
                        this.drain_cleanup(Some(root), &mut children).await;
                        Stage::Commit.resume(cancel).await?;
                    }
                    {
                    let source = sources.as_mut().filter(|_| multi && cleanup_eligible && !cancel.cancelled());
                    let _sharing = match &source {
                        Some(owner) => owner.publication().await?,
                        None => None,
                    };
                    let plan = source.as_ref().map(|s| this.plan_cleanup(s, &physical_sources,
                        &generations, cleanup_mode, watch_root, depth));
                    let delete_receipt = plan.as_ref().and_then(|p| p.receipt(task_id));
                    if let Some(root) = flatten_root {
                            children.archives.append(&mut std::mem::take(&mut completed).into());
                            let has_local_checkpoints = outcome.checkpoints.len() != 0;
                            children.checkpoints.append(&mut outcome.checkpoints);
                            let input = ArchiveInput::file(owner_path.to_string_lossy().into_owned(), String::new(), String::new());
                            let mut container = receipt(&input, task.source, depth);
                            container.output = Some(root.clone());
                            let flattened = flatten_result(
                                &*this.observer, task_id, &mut container, &mut children, Some(&this.created_outputs), &this.output_names,
                                this.request.config.post_extract.flatten_directory_name, delete_receipt,
                            ).await;
                            completed = children.archives.take_tail();
                            if has_local_checkpoints {
                                outcome.checkpoints = children.checkpoints.take_tail().into();
                            }
                            carrier = container.output;
                            layout_complete = flattened?;
                    } else if flatten && this.request.origin == Origin::Watch {
                        if let Some(root) = &carrier { outcome.deferred_flatten.push_back(root.clone()); }
                    }
                    if multi && outputs_committed && children.settled()
                        && completed.iter().all(|result| !result.failure.as_ref()
                            .is_some_and(|failure| failure.kind == FailureKind::Cancelled))
                    {
                        if let Some(root) = carrier.as_ref().filter(|_| {
                            completed.iter().any(|result| result.output.is_some())
                        }) {
                            // The segments have separate receipts. Retire the carrier
                            // registration too, before its ancestors can commit and
                            // source cleanup can consume the archive.
                            // An accepted segment keeps the shared container's Watch
                            // receipt. A purely failed carrier retains bytes only.
                            let accepted = completed.iter().position(|result|
                                result.output.is_some() && (result.failure.is_none() || result.partial));
                            let index = accepted.or_else(|| completed.iter().position(|result| result.output.is_some()))
                                .expect("carrier has a retained output");
                            let first = &mut completed[index];
                            let segment = first.output.replace(root.clone());
                            let published = this.observer.after_outputs(std::iter::once((&*first, None)), delete_receipt.filter(|_| layout_complete)).await;
                            first.output = segment;
                            published?;
                        }
                        // Only physical complete success retires rollback ownership
                        // early. Accepted partial/salvage bytes survive normal request
                        // completion, but a later cancelled sibling must discard them.
                        if physical_complete {
                            if let Some(root) = carrier.as_deref() {
                                CreatedOutputs::commit_if_unowned(&this.created_outputs, root);
                            }
                            for output in completed.iter().filter_map(|result| result.output.as_deref()) {
                                CreatedOutputs::commit_if_unowned(&this.created_outputs, output);
                            }
                        }
                    }
                    if let Some(source) = source {
                        source.release(!cancel.cancelled() && layout_complete);
                        if !cancel.cancelled() && layout_complete { cleanup_plan = plan; }
                    }
                    }
                    if let Some(root) = &carrier {
                        if completed.iter().all(|entry| entry.output.is_none()) {
                            if output_is_gone(root, true) {
                                if let Some(result) = completed.first() {
                                    this.observer.discard_output(&result.path, &result.source_paths, root)?;
                                    CreatedOutputs::commit(&this.created_outputs, root);
                                }
                            }
                        }
                    }
                    if this.request.mode == Mode::Extract {
                        if let Some(scope) = discovery_scope.as_deref() {
                            let mut report_scope = None;
                            for failure in completed.iter_mut().filter_map(|result| result.failure.as_mut()) {
                                failure.discovery_scope.get_or_insert_with(|| Arc::clone(
                                    report_scope.get_or_insert_with(|| Arc::new(super::FailureScope::from_scope(scope)))
                                ));
                            }
                        }
                    }
                    if this.request.mode == Mode::Extract && completed.iter().any(|result| result.failure.is_some()) {
                        // Receipts have already followed flattening. Preserve the
                        // pre-cleanup facts, but do not reconstruct them from final IO.
                        let retry_output = continued_output || ((multi || had_checkpoints) && completed.iter().any(|result|
                            result.output.is_some() && (result.failure.is_none() || result.partial)));
                        if let Some(recovery) = InputRecovery::capture(&outcome.checkpoints,
                            &owner_path, completed.first().map(|result| result.path.as_path()),
                            carrier.as_deref(), report_count, had_checkpoints, retry_output)
                        {
                            for failure in completed.iter_mut().filter_map(|result| result.failure.as_mut()) {
                                failure.recovery = Some(Arc::clone(&recovery));
                            }
                        }
                    }
                    // Cleanup belongs to this physical source family, not its output
                    // descendants. A failed/partial inner archive must keep its own
                    // source, but does not revoke a fully extracted outer source.
                    let sources_complete = layout_complete && completed
                        .iter()
                        .all(|result| result.failure.is_none() && !result.partial)
                        && !cancel.cancelled();
                    let mut root_cleanup = None;
                    if let Some(sources) = sources.as_mut().filter(|_| sources_complete) {
                        if let Some((family, layout)) = completed_family {
                            Stage::Work.enter(&Cancellation::default()).await?;
                            this.observer.sources_processed(Arc::unwrap_or_clone(family), layout, &completed);
                        }
                        let SourceCleanup { sources: actions, .. } = cleanup_plan.unwrap_or_else(|| {
                            let plan = this.plan_cleanup(sources, &physical_sources, &generations,
                                cleanup_mode, watch_root, depth);
                            sources.release(true);
                            plan
                        });
                        if actions.is_empty() {
                            drop(lease);
                        } else {
                            let paths = (!watch_root).then(|| actions.iter().map(|source| &source.path)
                                .map(|path| Arc::from(namespace_key(path))).collect());
                            let cleanup = Arc::clone(this);
                            let work = async move {
                                // Keep other requests off these sources until cleanup
                                // finishes. CleanupRefs has already released the last
                                // planned owner of each path in this request.
                                let _sources = lease;
                                let mut failures = Vec::new();
                                if Stage::Background.enter(&cleanup.request.cancel).await.is_ok() {
                                    let mut shell = cleanup.engine.shell.branch();
                                    if cleanup.engine.cleanup_sources(&actions, cleanup.request.origin == Origin::Watch,
                                        |parent| !cleanup.cleanup_boundaries.is_empty()
                                            && cleanup.cleanup_boundaries.contains(&resolved_key(parent)), &mut shell,
                                        |source, error| failures.extend(cleanup_failure(&source.path, if source.recycle { "recycle" } else { "delete" }, Err(error))),
                                    ) {
                                        cleanup.observer.source_cleanup_done(task_id);
                                    }
                                }
                                failures
                            };
                            if let Some(paths) = paths {
                                // Register under the same lock used by retirement.
                                let mut tasks = this.cleanup_tasks.lock().unwrap();
                                let id = tasks.next_id;
                                tasks.next_id += 1;
                                let cleanup = Arc::clone(this);
                                let task = spawner.spawn(Box::pin(async move {
                                    let failures = work.await;
                                    cleanup.cleanup_tasks.lock().unwrap().retire(id, failures)
                                }));
                                tasks.register(id, paths, task);
                            } else {
                                root_cleanup = Some(spawner.spawn(Box::pin(work)));
                            }
                        }
                    } else {
                        if let Some(change) = completed_family.as_ref().filter(|_| !cancel.cancelled())
                            .and_then(|(family, _)| changed_worker_input(&completed, &physical_sources, family))
                        {
                            outcome.errors.push(watch_change_error(change.entry.clone(), Arc::new(change)));
                        }
                        outcome.generated_sources.extend(physical_sources.iter().filter_map(|path|
                            this.generated_source(path, &generations, watch_root, depth)));
                        drop(lease);
                    }
                    if this.request.mode == Mode::Extract {
                        project_possible_missing_volume(&mut completed, split_input);
                    }
                    // Refresh segment rows after carrier policy and flattening,
                    // just as main's task_finished refreshes its input_results.
                    if multi {
                        for (&id, result) in ids.iter().zip(&completed) {
                            this.notify(|| Event::Finished {
                                id,
                                result: super::TaskCompletion::from_result(result),
                            });
                        }
                    }
                    if let Some((active, retained)) = replacement_rows {
                        // The execution result stays first and the retained first
                        // attempt is appended to the physical result group.
                        for (id, result) in [active, retained].into_iter().zip(&completed) {
                            this.notify(|| Event::Finished { id,
                                result: super::TaskCompletion::from_result(result) });
                        }
                    }
                    if let Some(result) = completed.first() {
                        if this.request.mode == Mode::Scan && completed.iter().any(|result| result.failure.is_some()) {
                            outcome.scan_failures.push(ScanTaskFailure {
                                path: if multi { owner_path.clone() } else { result.path.clone() },
                                archives: 0..completed.len(),
                                preflight: None,
                            });
                        }
                        this.notify(|| Event::Finished {
                            id: task_id,
                            result: {
                                let mut completion = super::TaskCompletion::from_group(&completed);
                                // A carrier's physical container is not derivable from
                                // the surviving segment paths when only one succeeded.
                                if multi && completion.output.is_some() {
                                    completion.output = carrier.clone();
                                }
                                completion
                            },
                        });
                    }
                    // Recovery is local to a physical carrier. Successful, committed
                    // subtrees need no input plans retained by their ancestors; blocked
                    // descendants and same-carrier success siblings still keep theirs.
                    if outputs_committed && !cancel.cancelled()
                        && completed.iter().all(|result| result.failure.is_none() && !result.partial)
                        && children.subtree_complete() && children.checkpoints.len() == 0
                    {
                        if keep_ranges {
                            outcome.checkpoints.retain_mut(|checkpoint| checkpoint.bound_segment(&owner_path));
                        } else {
                            outcome.checkpoints = Default::default();
                        }
                    }
                    // Capture above visits only this carrier's receipts, never its
                    // descendant tree. Splice outstanding descendant ownership last.
                    outcome.checkpoints.append(&mut children.checkpoints);
                    outcome.archives.append(&mut completed.into());
                    outcome.archives.append(&mut children.archives);
                    outcome.errors.append(&mut children.errors);
                    outcome.scan_incomplete |= children.scan_incomplete;
                    outcome
                        .cleanup_results
                        .append(&mut children.cleanup_results);
                    outcome.uncommitted = !outputs_committed || children.uncommitted;
                    // Watch releases this root's admission claim after publication.
                    // Its source cleanup shares the task lease until it has finished.
                    if let Some(cleanup) = root_cleanup {
                        outcome.cleanup_results.append(&mut cleanup.wait().await.into());
                    }
                    if depth == 1 && this.request.mode == Mode::Extract && !cancel.cancelled() {
                        this.observer.scope_finished(task_id, outcome.archives.iter()).await?;
                    }
                    Ok(outcome)
                });
                Ok::<_, io::Error>(ExecutedTask::Finalize(postprocess))
            });
            // Finishing execution releases its frame before scheduling post-processing.
            match execution.await? {
                ExecutedTask::Complete(outcome) => Ok(outcome),
                ExecutedTask::Finalize(postprocess) => postprocess.await,
            }
        })
    }

    fn generated_source(
        &self,
        path: &str,
        generations: &HashMap<String, PhysicalFileGeneration>,
        watch_root: bool,
        depth: usize,
    ) -> Option<GeneratedSource> {
        if depth == self.request.start_depth && !watch_root && self.generated_sources.is_empty() {
            return None;
        }
        let key = path_key(path);
        let generation = generations.get(&key)?;
        if depth > self.request.start_depth { return Some(GeneratedSource::from_generation(Path::new(path), generation)); }
        self.generated_sources
            .get(&key)
            .map(|&index| &self.request.generated_sources[index])
            .filter(|source| source.matches(generation))
            .cloned()
            .or_else(|| {
                watch_root
                    .then(|| self.observer.generated_source(path))
                    .flatten()
                    .filter(|source| source.matches(generation))
            })
    }

    fn retain_checkpoint(
        &self,
        input: &ArchiveInput,
        checkpoint: &InputCheckpoint,
        generations: &HashMap<String, PhysicalFileGeneration>,
        preferred_carrier: &Path,
        depth: usize,
        candidates: &CandidateSet,
        retained_container: Option<&InputCheckpoint>,
    ) -> bool {
        if changed_view_source(input, generations).is_some()
            || !checkpoint.valid_for(input, generations)
            || !checkpoint.password_unchanged(|| candidates.signature(&input.entry_path)) {
            return false;
        }
        if !checkpoint.has_output() { return true; }
        let source = Path::new(&input.entry_path);
        let nested = (depth > 1).then_some(source);
        if let Some(container) = checkpoint.container() {
            // Siblings on the same physical input share the validated container
            // reservation. A different volume still has to prove its own route.
            let shared = retained_container.is_some_and(|prior| prior.container() == Some(container)
                && prior.carrier() == checkpoint.carrier() && prior.input().entry_path == input.entry_path);
            if !shared {
                if !output_candidate(preferred_carrier, container)
                    && !(depth == self.request.start_depth && self.generated_source(&input.entry_path, generations,
                        self.request.origin == Origin::Watch, depth).is_some()) {
                    return false;
                }
                if !OutputNames::retain(&self.output_names.registry, container, self.output_names.owner, checkpoint.carrier(), nested) {
                    return false;
                }
            }
        } else if checkpoint.bound_segment(source) {
            // Flattening can adopt an inner name. The identity was checked on restore.
            if preferred_carrier.parent().map(resolved_key) != checkpoint.output().parent().map(resolved_key) { return false; }
        } else if !output_candidate(&self.preferred_output(input, depth), checkpoint.output()) {
            return false;
        }
        OutputNames::retain(&self.output_names.registry, checkpoint.output(), self.output_names.owner, source,
            checkpoint.container().or(nested))
    }

    fn checkpoint_anchor_index(&self) -> &RecoveryAnchorIndex {
        self.checkpoint_anchors.get_or_init(|| {
            let mut index: HashMap<String, HashMap<_, Vec<(Arc<str>, usize)>>> = HashMap::new();
            for (owner, group) in &self.checkpoints {
                for &position in group.values() {
                    let input = self.request.checkpoints[position].input();
                    let anchors = if let Some(anchors) = index.get_mut(&input.format_hint) {
                        anchors
                    } else {
                        index.entry(input.format_hint.clone()).or_default()
                    };
                    for anchor in recovery_anchors(input) {
                        anchors.entry(anchor).or_default().push((Arc::clone(owner), position));
                    }
                }
            }
            index
        })
    }

    /// Recovery belongs to one physical task, not the whole request. A newly
    /// arrived first volume can change its carrier; only a unique old carrier
    /// reached by its physical sources supplies that task's recovery scope.
    fn checkpoint_positions(&self, carrier: &Path, inputs: &[LogicalInput]) -> Vec<Option<usize>> {
        if self.checkpoints.is_empty() { return Vec::new(); }
        let carrier = carrier.to_string_lossy();
        let append = self.request.delivered.contains_key(carrier.as_ref());
        let carrier = path_key(&carrier);
        let group = self.checkpoints.get_key_value(carrier.as_str()).or_else(|| {
            let index = self.checkpoint_anchor_index();
            let mut owner = None;
            for logical in inputs {
                let input = &logical.input;
                let Some(anchors) = index.get(&input.format_hint) else { continue; };
                for anchor in recovery_anchors(input) {
                    if let Some(matches) = anchors.get(&anchor) {
                        // Each carrier contributes one contiguous run to this anchor.
                        let first = &matches.first().unwrap().0;
                        let last = &matches.last().unwrap().0;
                        if first != last || owner.is_some_and(|owner| owner != first) { return None; }
                        owner = Some(first);
                    }
                }
            }
            owner.and_then(|owner| self.checkpoints.get_key_value(owner.as_ref()))
        });
        let Some((owner, group)) = group else { return vec![None; inputs.len()]; };
        // A fallback anchor can be shared by several views or directories.
        // Reserve exact identities first so input order cannot steal a receipt.
        let mut needs_anchors = false;
        let mut exact: Vec<_> = inputs.iter().map(|logical| {
            if let Some(key) = CheckpointKey::segment(&logical.input, append) {
                return group.get(&key).copied();
            }
            let key = CheckpointKey::Logical(checkpoint_input_id(&logical.input).into());
            let position = group.get(&key).copied();
            needs_anchors |= position.is_none();
            position
        }).collect();
        if !needs_anchors {
            return exact;
        }
        let mut used: HashSet<_> = exact.iter().flatten().copied().collect();
        for (logical, position) in inputs.iter().zip(&mut exact) {
            if position.is_some() { continue; }
            let input = &logical.input;
            let Some(anchors) = self.checkpoint_anchor_index().get(&input.format_hint) else { continue };
            'search: for anchor in recovery_anchors(input) {
                for (candidate_owner, candidate) in anchors.get(&anchor).into_iter().flatten() {
                    let candidate = *candidate;
                    if used.contains(&candidate) || candidate_owner != owner { continue; }
                    let saved = &self.request.checkpoints[candidate].input().analysis;
                    if !saved.compatible_directory(&input.analysis) { continue; }
                    if position.is_some_and(|previous| previous != candidate) {
                        *position = None;
                        break 'search;
                    }
                    *position = Some(candidate);
                }
            }
            if let Some(index) = *position { used.insert(index); }
        }
        exact
    }

    #[cfg(test)]
    fn select_checkpoints(&self, carrier: &Path, inputs: &[LogicalInput]) -> Vec<Option<&InputCheckpoint>> {
        self.checkpoint_positions(carrier, inputs).into_iter()
            .map(|position| position.map(|p| &self.request.checkpoints[p])).collect()
    }

    fn retain_retry_slot(&self, input: &ArchiveInput, checkpoint: &InputCheckpoint, carrier: &Path) -> bool {
        if !checkpoint.output_slot_for(input, carrier) { return false; }
        // The root was retained through an unchanged sibling above.
        OutputNames::retain(&self.output_names.registry,
            checkpoint.output_slot().expect("matching output slot"), self.output_names.owner,
            Path::new(&input.entry_path), Some(carrier),
        )
    }

    async fn claim_task(&self, task: &Task, keys: Option<HashSet<Arc<str>>>) -> io::Result<Lease> {
        let keys = keys.unwrap_or_else(|| source_lease_keys(task, &HashMap::new()));
        self.engine.leases.acquire_paths(keys, Some(self.output_names.owner), &self.request.cancel).await
    }

    fn capture_generations(&self, task: &Task, watch_root: bool)
        -> (SourceGenerations, Vec<PathBuf>, Vec<Option<WatchCandidateRow>>) {
        // Only an explicit NotFound means a member is missing. A failed Watch
        // observation can still supply metadata through the ordinary fallback.
        let mut missing = Vec::new();
        let capture_watch = watch_root && O::PUBLISHES_ROOTS;
        let mut observations = if capture_watch { Vec::with_capacity(task.owned_paths.len()) } else { Vec::new() };
        let retain_generations = self.request.mode == Mode::Extract || !self.generated_sources.is_empty()
            || self.request.config.filesystem.read_views.has_mapped_views()
                && task.inputs.iter().any(|logical| logical.input.source_extents().any(|extent| extent.view.is_some()));
        let mut generations = if retain_generations || capture_watch {
            HashMap::with_capacity(task.owned_paths.len())
        } else {
            HashMap::new()
        };
        for path in &task.owned_paths {
            // Seal the Watch observation on the same handle as the execution
            // generation. A later reopen must remain visible on claim release.
            if capture_watch {
                if let Ok(Some((row, generation))) = watch_candidate_with_generation(Path::new(path), None) {
                    observations.push(Some(row));
                    generations.insert(path_key(path), generation);
                    continue;
                }
                observations.push(None);
            }
            // Plain scans only need to detect a departed member after the lease.
            // Keep the tracked open for missing or ambiguous paths so promotion
            // and sharing errors still follow the same admission rules.
            if !retain_generations && matches!(Path::new(path).try_exists(), Ok(true)) {
                continue;
            }
            match capture_file_generation(Path::new(path)) {
                Ok(generation) if retain_generations => { generations.insert(path_key(path), generation); }
                Err(error) if error.kind() == io::ErrorKind::NotFound => missing.push(PathBuf::from(path)),
                _ => {}
            }
        }
        // Standalone SFX launchers can belong to cleanup without being read.
        // As in main, only members of the execution plan can block admission.
        if !missing.is_empty() {
            let members: HashSet<_> = task.input_paths().map(path_key).collect();
            missing.retain(|path| members.contains(&path_key(&path.to_string_lossy())));
        }
        (generations, missing, observations)
    }

    fn requested_generation(&self, task: &Task, watch_root: bool) -> Option<SourceGenerations> {
        if !watch_root || task.owned_paths.len() < 2 { return None; }
        let mut generations = HashMap::new();
        for path in task.input_paths() {
            if let std::collections::hash_map::Entry::Vacant(entry) = generations.entry(path_key(path)) {
                let generation = task.planned_generation(path, entry.key()).ok()?;
                entry.insert(generation);
            }
        }
        (generations.len() > 1).then_some(generations)
    }

    fn watch_view_layout(&self) -> bool {
        self.request.origin == Origin::Watch && self.request.config.filesystem.read_views.has_mapped_views()
    }

    fn ordinary_volume_plan(&self, task: &Task) -> bool {
        !self.watch_view_layout() && task.ordinary_volume_plan()
    }

    fn task_admission<'a>(
        &self,
        task: &Task,
        generations: &HashMap<String, PhysicalFileGeneration>,
        missing: &[PathBuf],
        watch_root: bool,
        requested: impl Fn(&str) -> Option<&'a PhysicalFileGeneration>,
        requested_layout: Option<u128>,
    ) -> TaskAdmission {
        // Check the resolved physical family only after its lease is acquired.
        // Departed discovery proposals are not successful output reuse.
        if !missing.is_empty() {
            let departed: HashSet<_> = missing.iter().map(|path| path_key(&path.to_string_lossy())).collect();
            if task.input_paths().all(|path| departed.contains(&path_key(path))) {
                return TaskAdmission::Skip;
            }
        }
        if let Some(peers) = task.watch_peers().filter(|_| watch_root) {
            // A sibling can grow or be replaced between discovery and the
            // lease. Neither its old layout nor its failures describe this input.
            let changed: HashSet<_> = generations.iter().filter_map(|(key, current)|
                peers.get(key.as_str()).filter(|before| !current.matches_input(before)).map(|_| key.as_str())
            ).collect();
            if !changed.is_empty() {
                return TaskAdmission::Changed(task.owned_paths.iter()
                    .filter(|path| changed.contains(path_key(path).as_str())).map(PathBuf::from).collect());
            }
        }
        if watch_root && task.owned_paths.len() > 1 {
            // Cache the execution candidates before the worker narrows them to
            // a winning composition. Cleanup-only companions stay outside this key.
            let members: HashSet<_> = task.input_paths().map(path_key).collect();
            if members.len() < 2 { return TaskAdmission::Execute(None); }
            // main retains the complete pre-wait generation when a prior owner
            // consumed members, but only while every surviving member is unchanged.
            let complete = members.iter().all(|path| generations.contains_key(path));
            let version = if complete && generations.len() == members.len() {
                // A completion-cache hit only needs a borrowed view of the batch.
                Some(Cow::Borrowed(generations))
            } else {
                members.into_iter().map(|path| {
                    let current = generations.get(&path);
                    if complete {
                        Some((path, current.unwrap().clone()))
                    } else {
                        let previous = requested(&path)?;
                        current.is_none_or(|current| current.matches_input(previous))
                            .then(|| (path, previous.clone()))
                    }
                }).collect::<Option<SourceGenerations>>().map(Cow::Owned)
            };
            if let Some(version) = version {
                // The layout digest uses object IDs. Version matching and
                // cache lookup still use each captured input generation.
                let layout = requested_layout.filter(|_| version.iter().all(|(key, current)| {
                    requested(key).is_some_and(|previous| current.object_id() == previous.object_id())
                })).unwrap_or_else(|| completed_source_layout(task, |key| version.get(key).map(PhysicalFileGeneration::object_id)));
                let volume = (missing.is_empty() && self.ordinary_volume_plan(task)).then(|| task.entry());
                if self.observer.completed_sources(&version, layout, volume) {
                    if self.watch_view_layout() && task.inputs.iter()
                        .any(|logical| changed_view_source(&logical.input, &version).is_some()) {
                        return TaskAdmission::Execute(None);
                    }
                    // Only the request that delivered the source publishes success.
                    return TaskAdmission::Skip;
                }
                return TaskAdmission::Execute(Some((Arc::new(version.into_owned()), layout)));
            }
        }
        TaskAdmission::Execute(None)
    }

    fn rediscover_task(&self, task: &Task, id: TaskId, changed: Vec<PathBuf>, outcome: &mut Outcome) {
        self.notify(|| Event::Skipped { id });
        // Only originally admitted inputs have pending owners. A borrowed
        // member keeps its own readiness tracking until it is admitted.
        let change = Arc::new(super::WatchInputChange {
            entry: PathBuf::from(&task.entry().entry_path),
            members: changed,
        });
        // A burst of replaced volumes can invalidate many tasks in one batch.
        // Index the original spellings once, only if a task needs rediscovery.
        let positions = self.watch_input_positions.get_or_init(|| {
            let mut positions = HashMap::with_capacity(self.request.inputs.len());
            for (index, path) in self.request.inputs.iter().enumerate() {
                positions.entry(path_key(&path.to_string_lossy()))
                    .and_modify(|rows: &mut SmallOrderedSet<_>| rows.insert(index))
                    .or_insert(SmallOrderedSet::One(index));
            }
            positions
        });
        let mut selected: Vec<_> = task.owned_paths.iter()
            .filter_map(|path| positions.get(&path_key(path)))
            .flat_map(SmallOrderedSet::iter).copied().collect();
        selected.sort_unstable();
        selected.dedup();
        for index in selected {
            outcome.errors.push(watch_change_error(self.request.inputs[index].clone(), Arc::clone(&change)));
        }
    }

    fn attempted_paths(&self, input: &ArchiveInput, depth: usize) -> Vec<String> {
        // No cleanup or generated-source receipts to narrow to selected volumes.
        if input.volume_attempts.is_none() || (!tracks_source_cleanup(&self.request)
            && depth == self.request.start_depth && self.generated_sources.is_empty())
        {
            return Vec::new();
        }
        input.physical_paths().map(path_key).collect()
    }

    async fn execute_segment(
        self: &Arc<Self>, logical: LogicalInput, slot: SegmentSlot, source: DiscoverySource,
        depth: usize, multi: bool, carrier: Option<&Path>, versions: Option<&SourceGenerations>,
        candidates: &CandidateSet, spawner: &Spawner<'run>, created: impl FnOnce(&Path) + Send,
    ) -> io::Result<SegmentOutput> {
        let id = slot.id;
        if multi { self.notify(|| Event::Started { id }); }
        let mut outcome = Outcome::default();
        let before_worker = logical.failure.is_some();
        let attempted = self.attempted_paths(&logical.input, depth);
        let mut executed = if let Some(checkpoint) = slot.recovery.retained(&self.request) {
            let input = checkpoint.retained_input(logical.input);
            let mut result = checkpoint.result_for(&input, depth);
            if multi && checkpoint.container() != carrier && result.failure.is_some() {
                // A purely failed old carrier is not a reusable output
                // root. Carry its logical failure, not its output slot.
                result.output = None;
            }
            if let Some(failure) = result.failure.as_ref() {
                // Receipts preserve extraction facts, not the old policy's
                // acceptance decision. Main reevaluates retained results
                // after a content-policy reload in either direction.
                result.partial = result.output.is_some()
                    && accepts_partial_content(
                        self.request.config.extraction.content_requirement,
                        failure.kind, result.recovered_complete_files,
                    );
            }
            // Main never rediscovers retained outputs on a sibling retry.
            // The previous attempt already owned their recursive work.
            Executed {
                planned_output: None,
                input,
                result,
                inventory: None,
            }
        } else {
            let retry_output = if let SegmentRecovery::RetrySlot(p) = slot.recovery {
                let previous = &self.request.checkpoints[p];
                Stage::Preflight.enter(&self.request.cancel).await?;
                let result = previous.result(depth);
                let slot = previous.output_slot().expect("selected retry slot");
                let cleared = !previous.has_output()
                    || self.discard_failed_output(&result, slot, &mut outcome)?;
                // Main records cleanup errors but still executes this
                // selected input in its fixed slot. Never turn the old
                // result into a receipt for the changed dependencies.
                Some(if cleared { RetryOutput::Recreate(slot) }
                     else { RetryOutput::Existing(slot) })
            } else { slot.path.as_deref().map(RetryOutput::Recreate) };
            self.execute_input(
                logical,
                id,
                source,
                depth,
                carrier,
                retry_output,
                versions,
                candidates,
                created,
                &mut outcome,
            )
            .await?
        };
        let mut subtree = SegmentState::Pending;
        if multi {
            self.notify(|| Event::Finished { id, result: super::TaskCompletion::from_result(&executed.result) });
            // Failed segments under Complete are discarded before publication.
            let independent = executed.result.failure.is_none()
                || self.request.config.extraction.content_requirement != ContentRequirement::Complete;
            if independent {
                if self.request.origin == Origin::Watch {
                    if let Some(inventory) = executed.inventory.take() {
                        let nested = self.discover_children(inventory, depth, candidates).await?;
                        subtree = SegmentState::Discovered(Box::new(nested));
                    }
                } else {
                    subtree = self.finish_segment(&mut executed.result, executed.inventory.take(),
                        subtree, depth, id, candidates, spawner).await?;
                }
            }
        }
        Ok(SegmentOutput { slot, executed, attempted, before_worker, subtree, cleanup: outcome.cleanup_results })
    }

    async fn settle_output_tree(&self, result: &mut ArchiveResult, descendants: &mut Outcome, scanned: bool) -> io::Result<()> {
        Stage::Work.resume(&Cancellation::default()).await?;
        if result.failure.is_none() && descendants.subtree_complete() && !self.request.cancel.cancelled() {
            if let Some(output) = result.output.as_deref() {
                if scanned {
                    self.drain_cleanup(Some(output), descendants).await;
                    Stage::Commit.resume(&self.request.cancel).await?;
                }
                if output_is_gone(output, scanned) {
                    self.observer.discard_output(&result.path, &result.source_paths, output)?;
                    CreatedOutputs::commit(&self.created_outputs, output);
                    result.output = None;
                }
            }
        }
        Ok(())
    }

    async fn finish_segment(
        self: &Arc<Self>, result: &mut ArchiveResult, inventory: Option<NativeOutputInventory>,
        state: SegmentState, depth: usize, id: TaskId, candidates: &CandidateSet, spawner: &Spawner<'run>,
    ) -> io::Result<SegmentState> {
        let nested = match state {
            SegmentState::Discovered(nested) => Some(*nested),
            SegmentState::Pending => match inventory {
                Some(inventory) => Some(self.discover_children(inventory, depth, candidates).await?),
                None => None,
            },
            settled @ SegmentState::Settled(_) => return Ok(settled),
        };
        let mut branch = match nested {
            Some((nested, scanned)) => Some(Box::new(self.descend_discovered(nested, scanned, depth, id, candidates, spawner).await?)),
            None => None,
        };
        let mut empty = Outcome::default();
        let (outcome, scanned) = branch.as_deref_mut()
            .map_or((&mut empty, false), |(outcome, scanned)| (outcome, *scanned));
        self.settle_output_tree(result, outcome, scanned).await?;
        if self.request.origin != Origin::Watch && (!self.request.cancel.cancelled() || result.retained) {
            self.observer.after_outputs(std::iter::once((&*result, None)), None).await?;
        }
        Ok(SegmentState::Settled(branch))
    }

    async fn descend_discovered(
        self: &Arc<Self>, nested: Discovered, scanned: bool, depth: usize, id: TaskId,
        candidates: &CandidateSet, spawner: &Spawner<'run>,
    ) -> io::Result<(Outcome, bool)> {
        let outcome = if scanned {
            self.execute_batch(nested, depth + 1, Some(candidates.clone()), Some(id), spawner.clone(), None, None).await?
        } else {
            Outcome {
                errors: nested.errors.into(), scan_incomplete: self.record_scan_errors(nested.scan_errors),
                ..Outcome::default()
            }
        };
        Ok((outcome, scanned))
    }

    async fn execute_input(
        &self,
        logical: LogicalInput,
        id: TaskId,
        source: DiscoverySource,
        depth: usize,
        carrier: Option<&Path>,
        retry_output: Option<RetryOutput<'_>>,
        versions: Option<&SourceGenerations>,
        candidates: &CandidateSet,
        created: impl FnOnce(&Path) + Send,
        outcome: &mut Outcome,
    ) -> io::Result<Executed> {
        let LogicalInput {
            mut input,
            password,
            failure,
        } = logical;
        let mut result = receipt(&input, source, depth);
        result.password = password.clone();
        let truncated = input.analysis.standalone_truncated;
        let requirement = self.request.config.extraction.content_requirement;
        if let Some(failure) = failure {
            result.failure = Some(failure);
            return Ok(Executed {
                planned_output: None,
                result,
                inventory: None,
                input: Arc::new(input),
            });
        }
        if self.request.cancel.cancelled() {
            result.failure = Some(Failure::new(FailureKind::Cancelled, "Operation interrupted"));
            return Ok(Executed { planned_output: None, result, inventory: None, input: Arc::new(input) });
        }
        if !super::scheduling::in_stage() {
            Stage::Preflight.enter(&self.request.cancel).await?;
        }
        self.notify(|| Event::Extracting { id });
        let mut output = if self.request.mode == Mode::Extract {
            let reserved = match retry_output {
                Some(slot) => self.retry_reserved_output(slot, &result).await?,
                None => {
                    let preferred = carrier.map_or_else(
                        || self.preferred_output(&input, depth),
                        |root| root.join(archive_name(&input)),
                    );
                    self.reserve_output(preferred, &result, carrier).await?
                }
            };
            match reserved {
                Ok(path) => {
                    created(&path);
                    Some(path)
                }
                Err(failure) => {
                    let planned_output = match failure.context.as_deref() {
                        Some(super::FailureContext::OutputCreate { path, .. }) => path.clone(),
                        _ => None,
                    };
                    result.failure = Some(failure);
                    return Ok(Executed {
                        planned_output,
                        result,
                        inventory: None,
                        input: Arc::new(input),
                    });
                }
            }
        } else {
            None
        };
        let plan = candidates.plan(&mut input, password, &self.request.cancel, self.request.mode)
            .map_err(|error| {
                if input.mode.structured() && error.kind() == io::ErrorKind::NotFound {
                    Failure::new(FailureKind::MissingVolume, error.to_string())
                } else {
                    self.process_or_file_failure(error, false)
                }
            })
            .and_then(|plan| plan.map_err(|failure| failure.with_context(super::FailureContext::PasswordResolution)));
        let mut plan = match plan {
            Ok(plan) => plan,
            Err(failure) => {
                result.failure = Some(failure);
                if let Some(path) = output.as_deref() {
                    if !self.discard_failed_output(&result, path, outcome)? { result.output = output.take(); }
                }
                return Ok(Executed {
                    planned_output: output,
                    result,
                    inventory: None,
                    input: Arc::new(input),
                });
            }
        };
        #[cfg(debug_assertions)]
        let resolution_plan = resolution_trace_enabled().then(|| {
            let ready_at = crate::runtime::monotonic_seconds();
            let volume_complete = !input.mode.structured()
                || input.analysis.volume_completeness == Some(VolumeCompleteness::Complete);
            (ready_at, volume_complete && input.volume_attempts.is_none(),
             plan.verified_password.is_some(), plan.encrypted)
        });
        if let Some(password) = &plan.verified_password {
            result.password = Some(Arc::clone(password));
            if self.request.mode == Mode::Scan && !truncated && complete_verified_scan_layout(&mut input, &mut result) {
                #[cfg(debug_assertions)]
                if let Some((ready_at, _, _, _)) = resolution_plan {
                    eprintln!("sunpack-resolution {}", serde_json::json!({
                        "task": id, "rust_plan_qpc_seconds": ready_at,
                        "rust_scan_resolve_qpc_seconds": crate::runtime::monotonic_seconds(),
                        "rust_scan_return": true,
                        "confirmed_password_rank": candidates.resolution_password_rank(result.password.as_deref()),
                        "password_confirmed": true,
                        "volume_complete": !input.mode.structured()
                            || input.analysis.volume_completeness == Some(VolumeCompleteness::Complete),
                        "resolved_extents": resolution_extents(&input)
                    }));
                }
                self.request.cancel.check_io()?;
                result.encrypted = plan.encrypted;
                self.notify(|| Event::Finalizing { id });
                return Ok(Executed {
                    planned_output: None,
                    result,
                    inventory: None,
                    input: Arc::new(input),
                });
            }
        }
        let codepage = if self.request.mode == Mode::Extract
            && input.format_hint == "zip"
        {
            crate::formats::zip::analyze_zip_filename_encoding(&input)
                .ok()
                .flatten()
        } else {
            None
        };
        let job_id = format!(
            "{}:{}",
            std::process::id(),
            self.engine.next_id()
        );
        let output_string = output
            .as_ref()
            .map(|path| path.to_string_lossy())
            .unwrap_or_default();
        self.notify(|| Event::Waiting { id });
        let guarded = versions.is_some() && input.mode.structured();
        if guarded { bind_worker_versions(&mut input, versions); }
        let mut input = Arc::new(input);
        let native = match self.engine.worker(&self.request.config.performance.worker, &self.request.cancel).await {
            Ok(worker) => {
                Stage::Work.resume(&self.request.cancel).await?;
                // Materialize the worker request only when it can be sent.
                // Pending jobs keep their plans without a second JSON copy.
                let volume_key = if output_string.is_empty() {
                    String::new()
                } else {
                    crate::filesystem::resolve_output_volume_key(&output_string)
                        .unwrap_or_else(|| format!("job:{job_id}"))
                };
                let request = worker::WorkerRequest {
                    job_id,
                    operation: if self.request.mode == Mode::Scan { "scan" } else { "extract" },
                    origin: if self.request.origin == Origin::Watch { "watch" } else { "foreground" },
                    output_dir: output_string.to_string(),
                    output_volume_key: volume_key,
                    archive_input: Arc::clone(&input),
                    password_candidates: plan.candidates.clone(),
                    layout_passwords: std::mem::take(&mut plan.layout_passwords),
                    verified_password: plan.verified_password.clone(),
                    encrypted: plan.encrypted,
                    codepage,
                    report_progress: false,
                    output_inventory: self.request.mode == Mode::Extract && depth <= self.request.max_depth,
                };
                worker
                    .submit(
                        request,
                        &self.request.cancel,
                        self.observer.worker_updates(),
                        |update| {
                            let event = match update {
                                worker::Update::Started => Event::Working { id },
                                worker::Update::Progress(progress) => Event::Progress {
                                    id,
                                    completed_bytes: progress.completed,
                                    total_bytes: progress.total,
                                },
                                worker::Update::ResourceWait(state) => Event::ResourceWait {
                                    id,
                                    path: result.path.clone(),
                                    state,
                                },
                            };
                            self.observer.notify(event);
                        },
                    )
                    .await
            }
            Err(error) => Err(error),
        };
        if guarded { bind_worker_versions(Arc::make_mut(&mut input), None); }
        Stage::Work.enter(&self.request.cancel).await?;
        self.notify(|| Event::Finalizing { id });
        let mut inventory = None;
        match native {
            Ok(mut frame) => {
                let manifest = frame.take_manifest();
                let value = &frame.summary;
                let format = worker::string(value, "archive_type");
                if !format.is_empty()
                    && (self.request.mode == Mode::Extract || result.format.is_empty())
                {
                    result.format = format.to_owned();
                }
                result.encrypted = value
                    .get("encrypted")
                    .and_then(Value::as_bool)
                    .or(plan.encrypted);
                let matched_index = value
                    .get("matched_index")
                    .and_then(Value::as_u64)
                    .and_then(|index| usize::try_from(index).ok());
                let success = worker::string(value, "status") == "ok";
                let scan_selection = self.request.mode == Mode::Scan && value.get("volume_selection").is_some();
                // A selected composition already replaces the plan. Resolve
                // its source IDs against the request before any compaction.
                if self.request.mode == Mode::Scan && !scan_selection {
                    if flag(value, "volume_candidates_exhausted")
                        && worker::string(value, "failure_kind") == "missing_volume"
                    {
                        if let Some(plan) = &input.volume_attempts {
                            let empty = plan.with_remaining(Vec::new(), Vec::new());
                            Arc::make_mut(&mut input).volume_attempts = Some(Arc::new(empty));
                        }
                    } else if let Some(plan) = &input.volume_attempts {
                        let first = value.get("first_remaining_volume").map(VolumeSelection::deserialize).transpose()?;
                        let paths: Vec<_> = value.get("discarded_volume_paths").map(Vec::deserialize).transpose()?.unwrap_or_default();
                        let prefixes: Vec<_> = value.get("discarded_volume_prefixes").map(Vec::deserialize).transpose()?.unwrap_or_default();
                        let layouts: Vec<_> = value.get("discarded_volume_layouts").map(Vec::deserialize).transpose()?.unwrap_or_default();
                        if first.is_some() || !paths.is_empty() || !prefixes.is_empty() || !layouts.is_empty() {
                            let remaining = crate::password::evidence::remove_scan_paths(plan, paths, prefixes, layouts, first.as_ref())?;
                            Arc::make_mut(&mut input).volume_attempts = Some(Arc::new(remaining));
                        }
                    }
                }
                if input.volume_attempts.is_some()
                    && (scan_selection || (success && self.request.mode == Mode::Extract)) {
                    let selected = value
                        .get("volume_selection")
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "worker omitted successful volume selection",
                            )
                        })
                        .and_then(|raw| {
                            VolumeSelection::deserialize(raw).map_err(io::Error::from)
                        });
                    let completeness = input.analysis.volume_completeness;
                    match selected.and_then(|selected| Arc::make_mut(&mut input).select_volumes(&selected)) {
                        Ok(()) => {
                            record_selected_layout(&input, &mut result);
                            if scan_selection {
                                // A unique composition can still be missing archive data.
                                Arc::make_mut(&mut input).analysis.volume_completeness = completeness;
                            } else {
                                result.volume_completeness = Some(VolumeCompleteness::Complete);
                            }
                        }
                        Err(error) => {
                            result.failure =
                                Some(Failure::new(FailureKind::ProcessError, error.to_string()));
                        }
                    }
                }
                let succeeded = success && result.failure.is_none();
                if succeeded && result.encrypted == Some(true) && (self.request.mode == Mode::Extract
                    || plan.verified_password.is_some() || flag(value, "password_verified"))
                {
                    result.password = plan.resolved_password(matched_index);
                }
                #[cfg(debug_assertions)]
                if let Some((ready_at, fixed_complete, password_verified, encrypted)) = resolution_plan {
                    let resolved = succeeded && !truncated && input.volume_attempts.is_none();
                    eprintln!("sunpack-resolution {}", serde_json::json!({
                        "task": id, "rust_plan_qpc_seconds": ready_at,
                        "rust_fixed_complete": fixed_complete, "rust_password_verified": password_verified,
                        "rust_encrypted": encrypted, "worker_ok": succeeded,
                        "confirmed_password_rank": candidates.resolution_password_rank(result.password.as_deref()),
                        "password_confirmed": result.password.is_some(),
                        "volume_complete": fixed_complete
                            || result.volume_completeness == Some(VolumeCompleteness::Complete),
                        "worker_job": value.get("job_id"), "worker_volume_selection": value.get("volume_selection"),
                        "worker_matched_index": matched_index, "worker_password_verified": flag(value, "password_verified"),
                        "worker_scan_qpc": value.get("resolution_scan_qpc"),
                        "worker_probe_qpc": value.get("resolution_probe_qpc"),
                        "worker_member_qpc": value.get("resolution_member_qpc"),
                        "worker_decode_qpc": value.get("resolution_decode_qpc"),
                        "worker_extract_calls": value.get("resolution_extract_calls"),
                        "worker_volume_compositions_prepared": value.get("resolution_volume_compositions"),
                        "worker_volume_probes_scheduled": value.get("resolution_volume_probes"),
                        "resolved_extents": resolved.then(|| resolution_extents(&input))
                    }));
                }
                if succeeded {
                    if self.request.mode == Mode::Extract && input.analysis.zip_spanned
                        && input.parts.iter().any(|p| p.extent.unconfirmed_volume) {
                        let confirmed = Arc::make_mut(&mut input);
                        for part in &mut confirmed.parts { part.extent.unconfirmed_volume = false; }
                        confirmed.analysis.volume_completeness = Some(VolumeCompleteness::Complete);
                        result.volume_completeness = Some(VolumeCompleteness::Complete);
                    }
                    if output.is_some() {
                        let collect_rows = depth <= self.request.max_depth;
                        let stats = manifest
                            .and_then(|manifest| manifest.into_output_stats(&output_string, collect_rows))
                            .unwrap_or_else(|| scan_output_stats(&output_string, collect_rows));
                        result.files = stats.file_count;
                        result.bytes = stats.total_size;
                        result.output = output.take();
                        inventory = stats.inventory;
                    }
                    // A recovery-enabled decoder may report only the members it
                    // found. The native extent still rules out complete success.
                    if truncated {
                        result.failure = discovery::discovery_failure("corrupt_archive", source, &input.entry_path);
                        result.recovered_complete_files = result.files;
                        result.partial = accepts_partial_content(requirement, FailureKind::Damaged, result.files);
                    }
                } else if result.failure.is_none() {
                    let split = input.mode.structured() || input.physical_paths().nth(1).is_some()
                        || looks_like_split_archive_name(&input.entry_path);
                    let mut failure = classify_worker_failure(value, plan.evidence, split);
                    if matches!(failure.kind, FailureKind::WrongPassword | FailureKind::PasswordInconclusive) {
                        result.password = None;
                    }
                    let proven_on_scan = self.request.mode == Mode::Scan && failure.kind == FailureKind::MissingVolume
                        && flag(value, "password_verified");
                    if proven_on_scan || (failure.kind == FailureKind::Damaged && worker::number(value, "password_crc_proven_items") != 0) {
                        result.password = plan.resolved_password(matched_index);
                    }
                    if let Some((_, verified_files)) = output.as_ref().zip(
                        (failure.kind != FailureKind::PasswordInconclusive)
                            .then(|| recoverable_file_count(&frame)).flatten(),
                    ) {
                        let complete_files = recovery_complete_files(&failure, verified_files);
                        let partial = accepts_partial_content(
                            self.request.config.extraction.content_requirement,
                            failure.kind, complete_files,
                        );
                        let stats = scan_output_stats(&output_string, false);
                        if let Some(manifest) = manifest {
                            let (verified, excluded) = manifest.partial_inventory(&output_string,
                                self.request.origin == Origin::Watch, partial && depth <= self.request.max_depth);
                            if !excluded.is_empty() { self.observer.exclude_recovery_files(&result, excluded)?; }
                            inventory = verified;
                        }
                        // Retaining damaged payload is not partial success:
                        // main keeps nonempty failed output for manual recovery,
                        // but only verified files authorize recursive processing.
                        if verified_files > 0 || stats.file_count > 0 {
                            result.recovered_complete_files = complete_files;
                            result.partial = partial;
                            result.files = stats.file_count;
                            result.bytes = stats.total_size;
                            result.output = output.take();
                        }
                    }
                    failure.evidence = worker_evidence(value, plan.evidence);
                    let context = if failure.kind == FailureKind::Unknown {
                        super::FailureContext::WorkerWarning
                    } else {
                        super::FailureContext::Extraction
                    };
                    result.failure = Some(failure.with_context(context));
                }
            }
            Err(error) => result.failure = Some(self.process_or_file_failure(error, true)),
        }
        if result.failure.is_some() && result.output.is_none() {
            if let Some(path) = &output {
                self.discard_failed_output(&result, path, outcome)?;
            }
        }
        Ok(Executed {
            planned_output: output,
            result,
            inventory,
            input,
        })
    }

    fn apply_complete_content_policy(
        &self, result: &mut ArchiveResult, inventory: &mut Option<NativeOutputInventory>,
        report: &mut Option<ReportState>, replacement_retained: Option<&mut InputCheckpoint>, outcome: &mut Outcome,
    ) -> io::Result<()> {
        if self.request.config.extraction.content_requirement != ContentRequirement::Complete {
            return Ok(());
        }
        // A replacement already discarded the first attempt's physical slot.
        if let Some(checkpoint) = replacement_retained { checkpoint.clear_recovery_output(); }
        if result.failure.is_none() { return Ok(()); }
        *inventory = None;
        if let Some(output) = result.output.as_deref() {
            if !self.discard_failed_output(result, output, outcome)? { return Ok(()); }
            result.output = None;
            result.files = 0;
            result.bytes = 0;
            result.recovered_complete_files = 0;
        }
        InputCheckpoint::clear_report_output(report);
        Ok(())
    }

    fn discard_failed_output(
        &self, result: &ArchiveResult, path: &Path, outcome: &mut Outcome,
    ) -> io::Result<bool> {
        if let Err(error) = cleanup_owned_output(path) {
            // Physical deletion is local to this failed archive. Keep its
            // durable guard, but do not discard the other logical results.
            record_cleanup(outcome, path, "delete", Err(error));
            return Ok(false);
        }
        self.observer.discard_output(&result.path, &result.source_paths, path)?;
        // No recursive children have started for this worker's failed output.
        // Retire ownership only after both deletion and journal update succeed.
        CreatedOutputs::commit(&self.created_outputs, path);
        Ok(true)
    }

    fn process_or_file_failure(&self, error: io::Error, worker: bool) -> Failure {
        if crate::io::resource_error::is_memory_error(&error) {
            Failure::new(FailureKind::ResourceUnavailable, error.to_string())
        } else if is_cancellation(&error) {
            Failure::new(FailureKind::Cancelled, "Operation interrupted")
        } else if worker {
            {
                let mut failure = Failure::new(FailureKind::ProcessError, error.to_string())
                    .with_context(super::FailureContext::Extraction);
                let evidence = failure.evidence.get_or_insert_with(Default::default);
                let kind = error.get_ref()
                    .and_then(|error| error.downcast_ref::<super::worker::CommunicationError>())
                    .map_or("process_io", |error| error.kind);
                evidence.native_kind = Some(kind.into());
                evidence.stage = Some(if kind == "process_start" { "worker_start" }
                    else { "worker_communication" }.into());
                failure
            }
        } else {
            file_failure(error)
        }
    }

    async fn discover_children(
        &self, inventory: NativeOutputInventory, depth: usize, candidates: &CandidateSet,
    ) -> io::Result<(Discovered, bool)> {
        if depth > self.request.max_depth || self.request.cancel.cancelled() {
            return Ok((Discovered::default(), false));
        }
        Stage::Work.enter(&self.request.cancel).await?;
        let output = discovery::OutputDiscovery::prepare(inventory, self.filtered_options()?)?;
        let scan_errors = output.scan_errors();
        let scanned = output.has_files() && self.allow_recursive(depth + 1, 1).await;
        let mut nested = if scanned {
            Stage::Work.enter(&self.request.cancel).await?;
            match output.discover(candidates, &self.request) {
                Ok(nested) => nested,
                Err(error) if is_cancellation(&error) => Discovered::default(),
                Err(error) => return Err(error),
            }
        } else {
            Discovered::default()
        };
        nested.scan_errors.extend(scan_errors);
        Ok((nested, scanned))
    }

    async fn allow_recursive(&self, depth: usize, pending: usize) -> bool {
        if self.request.config.recursive_extract != Recursion::Prompt {
            return true;
        }
        let inline = Some(|depth, pending| self.observer.allow_recursive_async(depth, pending));
        #[cfg(test)]
        let inline = inline.filter(|_| matches!(self.observer, ObserverRef::Owned(..)));
        self.recursion.allow(depth, pending, &self.request.cancel, inline).await
    }

    fn preferred_output(&self, input: &ArchiveInput, depth: usize) -> PathBuf {
        let path = Path::new(&input.entry_path);
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let Some(output_root) = self.request.output_root.as_ref().filter(|_| depth == 1) else {
            return parent.join(archive_name(input));
        };
        let mut root = output_root.clone();
        if self.request.origin == Origin::Foreground && !self.request.config.output.fixed_root {
            if let Some(relative) = relative_to(parent, output_root) {
                root.push(relative);
            } else if let Some(base) = &self.output_base {
                if let Some(relative) = relative_to(parent, base) {
                    root.push(relative);
                } else {
                    root.push(mirrored_parent_component(parent));
                }
            }
        }
        root.push(archive_name(input));
        root
    }

    async fn retry_reserved_output(&self, slot: RetryOutput<'_>, result: &ArchiveResult) -> io::Result<Result<PathBuf, Failure>> {
        let (path, exclusive) = match slot {
            RetryOutput::Recreate(path) => (path, true),
            // A claimed slot whose cleanup failed can still be reused.
            RetryOutput::Existing(path) => (path, false),
        };
        match self.observer.register_output(result, path, exclusive).await {
            Ok(()) => {
                CreatedOutputs::register(&self.created_outputs, path, O::PUBLISHES_ROOTS.then_some(result));
                Ok(Ok(path.to_owned()))
            }
            Err(error) if error.get_ref().is_some_and(|inner| inner.is::<super::OutputCreateError>()) => {
                Ok(Err(output_create_failure(error, path)))
            }
            Err(error) => Err(error),
        }
    }

    async fn reserve_output(
        &self,
        preferred: PathBuf,
        result: &ArchiveResult,
        carrier: Option<&Path>,
    ) -> io::Result<Result<PathBuf, Failure>> {
        // Claim under the naming gate; publish without holding it.
        let input = carrier.or_else(|| (result.depth > 1).then_some(result.path.as_path()));
        let reserved = OutputNames::reserve(&self.output_names.registry,
            preferred, result, &*self.observer, self.output_names.owner, input,
        ).await?;
        if let Ok(path) = &reserved {
            CreatedOutputs::register(&self.created_outputs, path, O::PUBLISHES_ROOTS.then_some(result));
        }
        Ok(reserved)
    }

    fn plan_cleanup(
        &self,
        owner: &CleanupOwner,
        paths: &[String],
        generations: &SourceGenerations,
        mode: CleanupMode,
        watch_root: bool,
        depth: usize,
    ) -> SourceCleanup {
        let mut plan = SourceCleanup { multipart: watch_root && paths.len() > 1, ..Default::default() };
        if mode == CleanupMode::Keep && depth == self.request.start_depth
            && !watch_root && self.generated_sources.is_empty()
        {
            return plan;
        }
        let mut allowed = owner.allowed();
        for path in paths {
            let source = Path::new(path);
            if !allowed.remove(namespace_key(source).as_str()) { continue; }
            let delete = mode == CleanupMode::Delete || self.generated_source(path, generations, watch_root, depth).is_some();
            if delete || mode == CleanupMode::Recycle {
                if let Some(generation) = generations.get(&path_key(path)) {
                    plan.sources.push(CleanupSource { path: source.to_owned(), generation: generation.clone(), recycle: !delete });
                }
            }
        }
        plan
    }

}

impl Engine {
    pub(crate) fn recover_cleanup_sources(
        &self,
        sources: &[CleanupSource],
        protected: impl Fn(&Path) -> bool,
        failure: impl FnMut(&CleanupSource, io::Error),
    ) -> bool {
        // Recovery runs outside a pipeline request. Take the same namespace
        // and request claims, but never wait behind a live consumer.
        let mut request = RequestClaim::new(Origin::Watch);
        let mut keys = HashSet::with_capacity(sources.len());
        for source in sources {
            let key = resolved_key(&source.path);
            keys.insert(Arc::from(key.as_str()));
            request.add(ClaimedInput {
                path: source.path.clone(), key, directory: false, alias: false,
                object: Some(source.generation.object_id()),
            });
        }
        let id = self.next_id();
        let (_claim, _lease) = {
            let mut state = self.leases.state.lock().unwrap();
            if keys.iter().any(|key| state.active.contains_key(key))
                || state.requests.values().any(|active| request.overlaps(active))
            { return false; }
            state.requests.insert(id, request);
            for key in &keys { state.active.insert(Arc::clone(key), (None, 1)); }
            (
                RequestClaimGuard { registry: Arc::clone(&self.leases), id },
                Lease { owner: Arc::clone(&self.leases), keys },
            )
        };
        self.cleanup_sources(sources, true, protected, &mut self.shell.branch(), failure)
    }

    fn cleanup_sources(
        &self,
        sources: &[CleanupSource],
        durable: bool,
        protected: impl Fn(&Path) -> bool,
        shell: &mut ShellUpdates<'_>,
        mut failure: impl FnMut(&CleanupSource, io::Error),
    ) -> bool {
        if sources.is_empty() { return true; }
        let _promotion = match Promotion::begin(sources.iter().map(|source| source.path.clone())) {
            Ok(promotion) => promotion,
            Err(error) => {
                for source in sources { failure(source, copy_io_error(&error)); }
                return false;
            }
        };
        let clean = |source: &CleanupSource| super::cleanup::clean_source(source, durable);
        if let [source] = sources {
            return match clean(source) {
                Ok(true) => {
                    if let Some(parent) = source.path.parent() { source_directory_changed(parent, &protected, shell); }
                    true
                }
                Ok(false) => true,
                Err(error) => { failure(source, error); false }
            };
        }
        // Two hard links can refer to the same NTFS object. Their validated
        // deletion handles exclude one another, even when the names differ.
        let parallel = rayon::current_thread_index().is_some() && rayon::current_num_threads() > 1 && {
            let mut objects = HashSet::with_capacity(sources.len());
            sources.iter().all(|s| objects.insert(s.generation.object_id()))
        };
        let mut parents = BTreeSet::new();
        let mut settled = true;
        let mut record = |(index, result): (usize, io::Result<bool>)| {
            let source = &sources[index];
            match result {
                Ok(true) => { if let Some(parent) = source.path.parent() { parents.insert(parent); } }
                Ok(false) => {}
                Err(error) => { settled = false; failure(source, error); }
            }
        };
        if parallel {
            use rayon::prelude::*;
            let results: Vec<_> = sources.par_iter().map(clean).collect();
            results.into_iter().enumerate().for_each(record);
        } else {
            for (index, source) in sources.iter().enumerate() { record((index, clean(source))); }
        }
        // Descendants precede ancestors. A split family usually has one parent.
        for parent in parents.into_iter().rev() { source_directory_changed(parent, &protected, shell); }
        settled
    }
}

fn source_directory_changed(parent: &Path, protected: impl FnOnce(&Path) -> bool, shell: &mut ShellUpdates<'_>) {
    shell.directory(parent);
    // RemoveDirectory checks emptiness atomically. Never recurse.
    if parent.parent().is_some() && !protected(parent) && fs::remove_dir(parent).is_ok() { shell.parent(parent); }
}

async fn flatten_result(
    observer: &impl Observer,
    id: TaskId,
    result: &mut ArchiveResult,
    children: &mut Outcome,
    created: Option<&Mutex<CreatedOutputs>>,
    names: &OutputReservationGuard,
    naming: crate::core::config::FlattenDirectoryName,
    cleanup: Option<CleanupReceipt<'_>>,
) -> io::Result<bool> {
    let Some(output) = result.output.as_ref() else {
        return Ok(true);
    };
    let Some(leaf) = discover_flatten_leaf(output) else {
        return Ok(true);
    };
    let mut destination_claim = None;
    let attempted: io::Result<_> = async {
        use crate::core::config::FlattenDirectoryName;
        let mut destination = output.as_path();
        let mut alias = None;
        if naming == FlattenDirectoryName::Inner {
            let preferred = output.with_file_name(leaf.file_name().expect("flatten leaf has a name"));
            if path_key(&preferred.to_string_lossy()) == path_key(&output.to_string_lossy()) {
                destination = alias.insert(preferred);
            } else {
                destination_claim = Some(OutputNames::plan_checked(
                    &names.registry, &preferred, &result.path, names.owner, Some(output), Path::try_exists,
                )?.map_err(|failure| io::Error::other(failure.message))?);
                destination = &destination_claim.as_ref().unwrap().0;
            }
        }
        let mut work = output.as_os_str().to_os_string();
        work.push(".__sunpack_flatten_work__");
        let work = PathBuf::from(work);
        let (available, available_key) = OutputNames::plan_checked(&names.registry,
            &work, &result.path, names.owner, Some(output), Path::try_exists,
        )?.map_err(|failure| io::Error::other(failure.message))?;
        let attempt: io::Result<_> = async {
            let _promotion = Promotion::begin(std::iter::once(output.to_owned())
                .chain(destination_claim.as_ref().map(|(path, _)| path.clone())))?;
            match observer.before_flatten(output, &available, &leaf, destination, cleanup).await {
                Ok(()) => Ok(flatten_single_branch_directories(output, &available, FlattenLeaf::Prepared(&leaf), destination)),
                Err(error) => Ok(FlattenOutcome::Unmoved(format!("{}: {error}", available.display()))),
            }
        }.await;
        names.registry.lock().unwrap().release_path(&available_key, names.owner);
        attempt.map(|outcome| (outcome, available, alias))
    }.await;
    if let Some((_, key)) = &destination_claim {
        if !matches!(attempted, Ok((FlattenOutcome::Published { .. }, _, _))) {
            names.registry.lock().unwrap().release_path(key, names.owner);
        }
    }
    let (outcome, work, alias) = match attempted {
        Ok(parts) => parts,
        Err(error) if is_cancellation(&error) || error.kind() == io::ErrorKind::Interrupted => {
            return Err(error);
        }
        Err(error) => {
            record_cleanup(children, output, "flatten", Err(io::Error::other(error)));
            return Ok(false);
        }
    };
    let published = matches!(outcome, FlattenOutcome::Published { .. });
    let (old, new) = match outcome {
        FlattenOutcome::Unmoved(error) => {
            record_cleanup(children, output, "flatten", Err(io::Error::other(error)));
            return Ok(false);
        }
        FlattenOutcome::Staged(error) => {
            record_cleanup(children, &work, "flatten", Err(io::Error::other(error)));
            (output.as_path(), work)
        }
        FlattenOutcome::Published { cleanup_error } => {
            let destination = destination_claim.map(|(path, _)| path).or(alias)
                .unwrap_or_else(|| output.clone());
            if let Some(error) = cleanup_error {
                record_cleanup(children, &destination, "flatten", Err(io::Error::other(error)));
            }
            (leaf.as_path(), destination)
        }
    };
    // Rollback follows the payload even if durable publication fails.
    if let Some(created) = created {
        CreatedOutputs::relocate_flatten(created, output, old, &new);
    }
    crate::io::atomic_file::sync_parent(&new)?;
    observer.after_flatten(id, output, old, &new).await?;
    for checkpoint in &mut children.checkpoints {
        checkpoint.relocate_flatten(output, old, &new);
    }
    let mut relocated_recoveries = HashMap::new();
    for child in &mut children.archives {
        if let Some(failure) = &mut child.failure {
            if let Some(recovery) = &mut failure.recovery {
                let key = Arc::as_ptr(recovery);
                let relocated = relocated_recoveries.entry(key).or_insert_with(|| {
                    let mut snapshot = recovery.as_ref().clone();
                    snapshot.relocate_flatten(output, old, &new);
                    Arc::new(snapshot)
                });
                *recovery = Arc::clone(relocated);
            }
        }
        if let Some(path) = child.output.as_mut() {
            super::relocate_flatten_output(path, output, old, &new);
        }
    }
    for receipt in &mut children.cleanup_results {
        if let Some(suffix) = relative_to(&receipt.path, old) {
            receipt.path = new.join(suffix);
        }
    }
    result.output = Some(new);
    Ok(published)
}

fn record_cleanup(outcome: &mut Outcome, path: &Path, mode: &'static str, removed: io::Result<()>) {
    if let Some(failure) = cleanup_failure(path, mode, removed) {
        outcome.cleanup_results.push(failure);
    }
}

fn cleanup_failure(path: &Path, mode: &'static str, removed: io::Result<()>) -> Option<CleanupResult> {
    let error = removed.err()?;
    if error.kind() == io::ErrorKind::NotFound {
        return None;
    }
    Some(CleanupResult {
        path: path.to_path_buf(),
        mode,
        status: CleanupStatus::Failed,
        error_code: error.raw_os_error().unwrap_or(0),
        message: error.to_string(),
    })
}

#[cfg(debug_assertions)]
fn resolution_trace_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("SUNPACK_SEVENZIP_PROFILE_PIPELINE").is_some_and(|v| v == "1"))
}

#[cfg(debug_assertions)]
fn resolution_extents(input: &ArchiveInput) -> Vec<Value> {
    let mut extents: Vec<_> = input.physical_extents().map(|extent| {
        serde_json::json!({"path": extent.path, "start": extent.start, "end": extent.end})
    }).collect();
    if extents.is_empty() {
        extents.push(serde_json::json!({"path": input.entry_path, "start": 0, "end": null}));
    }
    extents
}

fn complete_verified_scan_layout(input: &mut ArchiveInput, result: &mut ArchiveResult) -> bool {
    use crate::io::archive_state::contiguous_volume_prefix;
    let complete = |parts: &[crate::io::archive_state::InputPart]| {
        !parts.is_empty() && contiguous_volume_prefix(parts).len() == parts.len()
    };
    if let Some(plan) = &input.volume_attempts {
        let Some(parts) = plan.sole_parts().filter(|parts| complete(parts)) else { return false; };
        input.parts = parts;
        input.volume_attempts = None;
        record_selected_layout(input, result);
        return true;
    }
    !input.mode.structured() || complete(&input.parts)
}

fn watch_change_error(path: PathBuf, change: Arc<super::WatchInputChange>) -> InputError {
    InputError {
        path, kind: InputErrorKind::WatchInputChanged(change),
        message: "Archive input changed".into(), failure: None, scan_operation: None,
    }
}

fn changed_worker_input(archives: &[ArchiveResult], paths: &[String], versions: &SourceGenerations)
    -> Option<super::WatchInputChange> {
    // The worker may see the mismatch before the writer's close reaches
    // Watch. A named-volume callback reports the HRESULT without a path.
    // Resolve the actual members only for this failure, while still leased.
    const FILE_INVALID: u32 = 0x8007_03ee; // HRESULT_FROM_WIN32(ERROR_FILE_INVALID)
    let failed = archives.iter().find(|archive| archive.failure.as_ref()
        .and_then(|failure| failure.evidence.as_ref()).is_some_and(|evidence|
            evidence.native_kind.as_deref() == Some("input_stream")
                && evidence.hresult.map(|code| code as u32) == Some(FILE_INVALID)))?;
    if archives.iter().any(|archive| archive.partial || archive.failure.is_none()) { return None; }
    let members = paths.iter().filter_map(|path| {
        let before = versions.get(&path_key(path))?;
        let current = capture_file_generation(Path::new(path)).ok()?;
        (!current.matches_input(before)).then(|| PathBuf::from(path))
    }).collect::<Vec<_>>();
    (!members.is_empty()).then(|| super::WatchInputChange { entry: failed.path.clone(), members })
}

// The worker validates mapped extents on the actual read handle. Apply the
// same check to plain Watch volumes, including alternative parts. These
// identity mappings are wire-only: never change the plan or its receipt.
fn bind_worker_versions(input: &mut ArchiveInput, versions: Option<&SourceGenerations>) {
    use crate::io::view::{ReadView, Span, ViewMethod};
    let bind = |extent: &mut crate::io::archive_state::InputExtent| {
        let Some(versions) = versions else {
            if extent.view.as_ref().is_some_and(|view| view.method == ViewMethod::Plain) {
                extent.view = None;
            }
            return;
        };
        if extent.view.is_some() { return; }
        let Some(version) = versions.get(&path_key(&extent.path)) else { return; };
        extent.view = Some(Arc::new(ReadView {
            method: ViewMethod::Plain, depth: 0, physical_size: version.len,
            spans: if version.len == 0 { Vec::new() }
                else { vec![Span { start: 0, end: version.len, reverse: false }] },
            generation: Some(Arc::new(version.clone())),
        }));
    };
    if let Some(attempts) = input.volume_attempts.as_mut() {
        Arc::make_mut(attempts).sources.iter_mut().for_each(bind);
    } else {
        input.parts.iter_mut().for_each(|part| bind(&mut part.extent));
    }
}

fn record_selected_layout(input: &ArchiveInput, result: &mut ArchiveResult) {
    let head = input.physical_extents().next();
    result.offset = head.map_or(0, |extent| extent.start);
    result.end_offset = head.and_then(|extent| extent.end);
    result.source_paths = input.physical_paths().map(PathBuf::from).collect();
}

fn receipt(input: &ArchiveInput, source: DiscoverySource, depth: usize) -> ArchiveResult {
    let mut result = ArchiveResult {
        path: PathBuf::from(&input.entry_path),
        format: input.format_hint.clone(),
        output: None,
        failure: None,
        files: 0,
        bytes: 0,
        encrypted: input.analysis.password_required.then_some(true),
        depth,
        offset: 0,
        end_offset: None,
        volume_attempts: None,
        volume_completeness: input.analysis.volume_completeness,
        source_paths: Vec::new(),
        password: None,
        discovery_source: source,
        partial: false,
        retained: false,
        recovered_complete_files: 0,

        scan_layout: super::ScanLayout::default(),
    };
    record_selected_layout(input, &mut result);
    dedup_paths(&mut result.source_paths);
    result
}

fn recovery_anchors(input: &ArchiveInput) -> impl Iterator<Item = RecoveryAnchor> + '_ {
    let plan = input.volume_attempts.as_ref();
    let empty = plan.map_or(input.parts.is_empty(), |plan| plan.sources.is_empty());
    input.source_extents().map(|extent| (path_key(&extent.path), extent.start, extent.view.clone()))
        .chain(empty.then(|| (path_key(&input.entry_path), 0, None)))
}

pub(super) fn changed_view_source<'a>(input: &'a ArchiveInput, generations: &SourceGenerations) -> Option<&'a str> {
    input.source_extents().find_map(|extent| extent.view.as_ref()
        .filter(|view| !view.matches_generation(generations.get(&path_key(&extent.path))))
        .map(|_| extent.path.as_str()))
}

fn admit_changed_views(task: &mut Task, generations: &SourceGenerations) -> bool {
    let mut changed = false;
    for logical in &mut task.inputs {
        if logical.failure.is_some() { continue; }
        if let Some(path) = changed_view_source(&logical.input, generations) {
            let message = format!("file changed after read view discovery: {path}");
            logical.failure = Some(Failure::new(FailureKind::FilesystemError, message));
            changed = true;
        }
    }
    changed
}

fn completed_source_layout(task: &Task, object_id: impl Fn(&str) -> Option<(u64, [u8; 16])>) -> u128 {
    use crate::io::archive_state::InputExtent;
    use std::hash::Hash;
    use xxhash_rust::xxh3::Xxh3;

    // Keep only the execution geometry in the short-lived completion cache.
    // Object IDs preserve a layout across a rename or a different spelling.
    let mut hash = Xxh3::new();
    let member = |path: &str, hash: &mut Xxh3| {
        let key = path_key(path);
        let object = object_id(&key);
        object.hash(hash);
        if object.is_none() { key.hash(hash); }
    };
    let extent = |extent: &InputExtent, hash: &mut Xxh3| {
        member(&extent.path, hash);
        (extent.start, extent.end, &extent.view).hash(hash);
    };
    task.inputs.len().hash(&mut hash);
    for logical in &task.inputs {
        let input = &logical.input;
        (input.mode, &input.format_hint, &input.volume_style, &input.analysis.zip_directory_id,
            input.uses_named_volumes(), input.analysis.standalone_truncated, input.execution_evidence(),
            logical.failure.as_ref().map(|failure| failure.kind as u8)).hash(&mut hash);
        input.volume_attempts.is_some().hash(&mut hash);
        if let Some(plan) = &input.volume_attempts {
            plan.sources.len().hash(&mut hash);
            for source in &plan.sources { extent(source, &mut hash); }
            (&plan.domains, plan.head_size_from_total, plan.minimum_size, &plan.tail_totals).hash(&mut hash);
            plan.layouts.len().hash(&mut hash);
            for layout in &plan.layouts {
                (layout.minimum_slots, layout.slots.len()).hash(&mut hash);
                for slot in &layout.slots { (slot.number, slot.domain).hash(&mut hash); }
            }
        } else {
            input.parts.len().hash(&mut hash);
            if input.parts.is_empty() { member(&input.entry_path, &mut hash); }
            for part in &input.parts {
                extent(&part.extent, &mut hash);
                (part.role, part.volume_number).hash(&mut hash);
            }
        }
    }
    hash.digest128()
}

fn output_create_failure(error: io::Error, path: &Path) -> Failure {
    let mut failure = file_failure(error);
    if let Some(context) = &mut failure.context {
        if let super::FailureContext::OutputCreate { path: attempted, .. } = Arc::make_mut(context) {
            *attempted = Some(path.to_owned());
        }
    }
    failure
}

fn failed_discovery(logical: &LogicalInput) -> bool {
    matches!(logical.failure.as_ref().and_then(|failure| failure.context.as_deref()),
        Some(super::FailureContext::Discovery { .. }))
}

fn missing_input_failure(missing_paths: Vec<PathBuf>) -> Failure {
    Failure::new(FailureKind::MissingVolume, crate::core::i18n::Language::En.text("failure.missing_volume"))
        .with_context(super::FailureContext::InputAdmission { missing_paths })
}

fn file_failure(error: io::Error) -> Failure {
    let original = error.get_ref().and_then(|inner| inner.downcast_ref::<super::OutputCreateError>())
        .map_or(&error, |created| &created.0);
    let kind = if crate::io::resource_error::is_memory_error(original) {
        FailureKind::ResourceUnavailable
    } else {
        FailureKind::FilesystemError
    };
    let failure = Failure::new(kind, error.to_string());
    if error.get_ref().is_some_and(|inner| inner.is::<super::OutputCreateError>()) {
        failure.with_context(super::FailureContext::OutputCreate { error: original.to_string(), path: None })
    } else {
        failure
    }
}

fn flag(result: &Value, name: &str) -> bool {
    result.get(name).and_then(Value::as_bool) == Some(true)
}

fn worker_evidence(
    result: &Value,
    password_evidence: Option<&str>,
) -> Option<Box<FailureEvidence>> {
    let field = |name: &str| {
        let text = worker::string(result, name);
        (!text.is_empty()).then(|| text.to_owned())
    };
    let hresult = result["hresult"].as_i64();
    // Keep the scalar proof behind the classification, not passwords or the
    // complete worker payload. Main exposes these in its failure details.
    // Explicit rejection takes precedence over fallback evidence in main.
    let weak_failure = !flag(result, "password_candidates_all_rejected")
        && weak_password_failure(result, password_evidence);
    let proof_count = weak_failure.then(|| worker::number(result, "password_crc_proven_items"))
        .filter(|count| *count != 0);
    let (classification_evidence, password_crc_proven_items, backend_operation_result) =
        if let Some(count) = proof_count {
            (Some("entry_crc_proven_before_failure".to_owned()), Some(count), None)
        } else if weak_failure {
            (Some(match password_evidence {
                Some("empty_password_direct") => "empty_password_failed_without_crc_proof",
                Some("zip_pkware_strong_padding") => "pkware_strong_failure_without_password_proof",
                _ => "zipcrypto_failure_without_password_proof",
            }.to_owned()),
             None, Some(worker::string(result, "operation_result_name").to_owned()))
        } else { (None, None, None) };
    let stage = field("failure_stage");
    let native_kind = field("failure_kind");
    let missing_volume_suspected = flag(result, "missing_volume_suspected");
    let missing_volume_name = field("missing_volume_name");
    let missing_volume_evidence = field("missing_volume_evidence");
    let input = &result["input_trace"];
    let last = &input["last_read"];
    let path = worker::string(last, "source_path");
    let read_error = flag(input, "read_error");
    let read = (!path.is_empty() || read_error).then(|| FailureRead {
        source_path: path.to_owned(),
        source_offset: worker::number(last, "source_offset"),
        virtual_offset: worker::number(last, "virtual_offset"),
        requested: worker::number(last, "requested"),
        win32_error: input["last_win32_error"].as_i64().unwrap_or_default(),
        read_error,
    });
    (hresult.is_some() || classification_evidence.is_some() || missing_volume_suspected
        || stage.is_some()
        || native_kind.is_some()
        || missing_volume_name.is_some()
        || missing_volume_evidence.is_some()
        || read.is_some())
    .then(|| {
        Box::new(FailureEvidence {
            hresult, classification_evidence, password_crc_proven_items, backend_operation_result,
            missing_volume_suspected,
            stage,
            native_kind,
            missing_volume_name,
            missing_volume_evidence,
            read,
            ..Default::default()
        })
    })
}

fn weak_password_failure(result: &Value, evidence: Option<&str>) -> bool {
    (matches!(evidence, Some("zipcrypto_header_byte" | "zip_pkware_strong_padding"))
        || (evidence == Some("empty_password_direct") && flag(result, "encrypted")))
        && (matches!(worker::string(result, "operation_result_name"), "wrong_password" | "data_error" | "crc_error")
            || matches!(worker::string(result, "failure_kind"),
                "encrypted_or_wrong_password" | "data_error" | "checksum_error" | "crc_error"))
}

// main also recognizes a split-style filename for conflicting native damage
// and password evidence, even when relation discovery proved a standalone file.
fn looks_like_split_archive_name(path: &str) -> bool {
    fn has_digits(value: &str, count: usize) -> bool {
        let mut chars = value.chars();
        (0..count).all(|_| chars.next().and_then(crate::core::config::decimal_digit).is_some())
            && chars.next().is_none()
    }
    fn rar_part(stem: &str) -> bool {
        let Some((_, marker)) = stem.rsplit_once('.') else { return false; };
        let Some(prefix) = marker.get(..4) else { return false; };
        let digits = &marker[4..];
        prefix.eq_ignore_ascii_case("part") && !digits.is_empty()
            && digits.chars().all(|c| crate::core::config::decimal_digit(c).is_some())
    }
    let name = Path::new(path).file_name().unwrap_or_default().to_string_lossy();
    let Some((base, suffix)) = name.rsplit_once('.') else { return false; };
    if has_digits(suffix, 3)
        || (suffix.as_bytes().first().is_some_and(|b| b.eq_ignore_ascii_case(&b'z'))
            && has_digits(&suffix[1..], 2))
        || (suffix.eq_ignore_ascii_case("rar") && rar_part(base))
    {
        return true;
    }
    !suffix.is_empty() && base.rsplit_once('.').is_some_and(|(stem, extension)| {
        has_digits(extension, 3) || (extension.eq_ignore_ascii_case("rar") && rar_part(stem))
    })
}

fn classify_worker_failure(
    result: &Value,
    password_evidence: Option<&str>,
    split: bool,
) -> Failure {
    let native = worker::string(result, "native_status");
    let failure = worker::string(result, "failure_kind");
    let operation = worker::string(result, "operation_result_name");
    let hresult = result["hresult"]
        .as_i64()
        .map(|value| value as u32);
    let payload_damage = flag(result, "checksum_error")
        || flag(result, "damaged")
        || native == "damaged"
        || matches!(failure, "corrupted_data" | "data_error" | "checksum_error" | "crc_error");
    let kind = if failure == "resource_unavailable"
        || matches!(hresult, Some(0x80070008 | 0x8007000e | 0x800705af))
    {
        FailureKind::ResourceUnavailable
    } else if flag(result, "missing_volume") {
        FailureKind::MissingVolume
    } else if failure == "password_or_volume_inconclusive" {
        FailureKind::PasswordInconclusive
    } else if flag(result, "password_candidates_all_rejected") {
        return Failure::password();
    } else if weak_password_failure(result, password_evidence)
    {
        if worker::number(result, "password_crc_proven_items") != 0 {
            FailureKind::Damaged
        } else if password_evidence == Some("empty_password_direct") {
            return Failure::password();
        } else {
            FailureKind::PasswordInconclusive
        }
    } else if split && payload_damage {
        FailureKind::Damaged
    } else if flag(result, "wrong_password")
        || flag(result, "password_rejected")
        || native == "wrong_password"
        || operation == "wrong_password"
        || matches!(failure, "wrong_password" | "encrypted_or_wrong_password")
    {
        return Failure::password();
    } else if payload_damage || flag(result, "missing_volume_suspected") {
        FailureKind::Damaged
    } else if flag(result, "unsupported_method") || native == "unsupported" {
        FailureKind::Unsupported
    } else if native == "cancelled" {
        FailureKind::Cancelled
    } else {
        FailureKind::Unknown
    };
    let message = worker::string(result, "message");
    let mut classified = Failure::new(
        kind,
        if message.is_empty() {
            format!("{kind:?}")
        } else {
            message.to_owned()
        },
    );
    classified.password_retry = kind == FailureKind::PasswordInconclusive
        && failure == "password_or_volume_inconclusive";
    classified
}

// Report the carrier-level warning without rewriting failure categories used
// by password blockers and recovery. Main retains those causes under its
// extraction_report wrapper too.
fn project_possible_missing_volume(results: &mut [ArchiveResult], split: bool) {
    let confirmed = results.iter().any(|result| result.failure.as_ref()
        .is_some_and(|failure| failure.kind == FailureKind::MissingVolume));
    let partial = results.iter().any(|result| result.partial)
        && results.iter().all(|result| result.failure.is_none() || result.partial);
    let suspected = results.iter().filter_map(|result| result.failure.as_ref())
        .filter_map(|failure| failure.evidence.as_deref())
        .any(|evidence| evidence.missing_volume_suspected
            || evidence.archive_read_fault.as_ref().is_some_and(|fault| fault.possible_missing_volume));
    let warning = split && !confirmed && (partial || suspected);
    for failure in results.iter_mut().filter_map(|result| result.failure.as_mut()) {
        if warning {
            failure.evidence.get_or_insert_with(Default::default).possible_missing_volume = true;
        } else if let Some(evidence) = &mut failure.evidence {
            evidence.possible_missing_volume = false;
        }
    }
}

// Raw successful members may survive for manual recovery. Only main's
// recoverable failure classes grant a checkpoint permission to reuse that root.
fn recovery_complete_files(failure: &Failure, verified_files: u64) -> u64 {
    if matches!(failure.kind, FailureKind::Damaged | FailureKind::MissingVolume)
    { verified_files } else { 0 }
}

fn accepts_partial_content(requirement: ContentRequirement, failure: FailureKind, complete_files: u64) -> bool {
    requirement == ContentRequirement::AllowPartial
        && matches!(failure, FailureKind::Damaged | FailureKind::MissingVolume)
        && complete_files > 0
}

fn recoverable_file_count(frame: &WorkerFrame) -> Option<u64> {
    let kind = frame.summary["failure_kind"].as_str().unwrap_or_default();
    let stage = frame.summary["failure_stage"].as_str().unwrap_or_default();
    if matches!(
        kind,
        "output_filesystem"
            | "process_start"
            | "process_timeout"
            | "process_stall"
            | "process_exit"
            | "process_signal"
    ) || !(matches!(
        kind,
        "checksum_error"
            | "corrupted_data"
            | "data_error"
            | "unexpected_end"
            | "input_truncated"
            | "stream_truncated"
    ) || matches!(stage, "item_extract" | "archive_extract" | "archive_read"))
    {
        return None;
    }
    Some(worker::number(&frame.summary, "recovered_complete_files"))
}

fn output_is_gone(output: &Path, prune_empty: bool) -> bool {
    let regular_directory = match fs::symlink_metadata(output) {
        Ok(metadata) => metadata.is_dir() && !crate::scan::directory::is_reparse_point(&metadata),
        Err(error) => return error.kind() == io::ErrorKind::NotFound,
    };
    if !prune_empty || !regular_directory {
        return false;
    }
    match fs::remove_dir(output) {
        Ok(()) => true,
        Err(error) => error.kind() == io::ErrorKind::NotFound,
    }
}

fn archive_name(input: &ArchiveInput) -> String {
    crate::output_names::output_name_component(&input.logical_name)
}

fn mirrored_parent_component(parent: &Path) -> String {
    let mut components = parent.components();
    let (prefix, tail) = match components.next() {
        Some(std::path::Component::Prefix(prefix)) => {
            (prefix.as_os_str().to_string_lossy(), components.as_path())
        }
        _ => (std::borrow::Cow::Borrowed(""), parent),
    };
    let tail = tail.to_string_lossy();
    let joined = format!(
        "{}_{}",
        prefix.trim_end_matches(':'),
        tail.trim_matches(['\\', '/'])
    );
    let value = joined.trim_matches('_');
    if value.is_empty() {
        return "input".into();
    }
    value
        .chars()
        .map(|ch| {
            if ch.is_alphanumeric() || matches!(ch, '.' | '_' | '-') {
                ch
            } else {
                '_'
            }
        })
        .collect()
}

pub(crate) fn common_output_base(inputs: &[PathBuf]) -> Option<PathBuf> {
    let mut base = match common_ancestor(inputs) {
        Some(base) => base,
        None => {
            let mut first = inputs
                .iter()
                .find_map(|path| std::path::absolute(path).ok())?;
            if !first.is_dir() {
                first.pop();
            }
            return Some(first);
        }
    };
    if base.is_file() {
        base.pop();
    }
    Some(base)
}

pub(crate) fn common_ancestor(
    paths: impl IntoIterator<Item = impl AsRef<Path>>,
) -> Option<PathBuf> {
    let mut location = CommonAncestor::default();
    for path in paths {
        location.include(path.as_ref());
        if matches!(location, CommonAncestor::Disjoint) {
            break;
        }
    }
    match location {
        CommonAncestor::Shared(path) => Some(path),
        _ => None,
    }
}

#[derive(Default)]
pub(crate) enum CommonAncestor {
    #[default]
    Empty,
    Unresolved,
    Shared(PathBuf),
    Disjoint,
}

impl CommonAncestor {
    pub(crate) fn include(&mut self, path: &Path) {
        if matches!(self, Self::Disjoint) {
            return;
        }
        let Ok(path) = std::path::absolute(path) else {
            if matches!(self, Self::Empty) {
                *self = Self::Unresolved;
            }
            return;
        };
        let Self::Shared(base) = self else {
            *self = Self::Shared(path);
            return;
        };
        while relative_to(&path, base).is_none() {
            if !base.pop() || !base.is_absolute() {
                *self = Self::Disjoint;
                break;
            }
        }
    }
}

fn output_candidate(preferred: &Path, actual: &Path) -> bool {
    if preferred == actual || resolved_key(preferred) == resolved_key(actual) {
        return true;
    }
    if preferred.parent().map(resolved_key) != actual.parent().map(resolved_key) {
        return false;
    }
    let Some(base) = preferred.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let Some(name) = actual.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let preferred = crate::path_keys::case_key(base);
    let name = crate::path_keys::case_key(name);
    let (base, start) = numbered_suffix(&preferred).unwrap_or((&preferred, 0));
    numbered_suffix(&name).is_some_and(|(actual_base, index)| {
        (actual_base == base && index > start)
            || (actual_base.strip_suffix(' ') == Some(preferred.as_str()) && index > 0)
    })
}

fn numbered(path: &Path, index: usize) -> PathBuf {
    let name = path.file_name().unwrap_or(path.as_os_str());
    if let Some((base, index)) = name
        .to_str()
        .and_then(numbered_suffix)
        .and_then(|(base, start)| start.checked_add(index).map(|index| (base, index)))
    {
        return path.with_file_name(format!("{base}({index})"));
    }
    let mut name = name.to_os_string();
    name.push(format!("({index})"));
    path.with_file_name(name)
}

fn numbered_suffix(name: &str) -> Option<(&str, usize)> {
    let (base, index) = name.strip_suffix(')')?.rsplit_once('(')?;
    if index.is_empty() { return None; }
    let index = index.chars().try_fold(0usize, |value, character| {
        value.checked_mul(10)?.checked_add(crate::core::config::decimal_digit(character)? as usize)
    })?;
    Some((base, index))
}

fn dedup_paths(paths: &mut Vec<PathBuf>) {
    if paths.len() < 2 { return; }
    let mut seen = HashSet::new();
    paths.retain(|path| seen.insert(path_key(&path.to_string_lossy())));
}

pub(crate) fn resolved_key(path: &Path) -> String {
    match fs::canonicalize(path) {
        Ok(canonical) => namespace_key(&canonical),
        Err(_) => namespace_key(path),
    }
}

fn source_lease_keys(task: &Task, resolved: &HashMap<String, Arc<str>>) -> HashSet<Arc<str>> {
    task.owned_paths.iter().map(|path| {
        resolved.get(path).map_or_else(|| Arc::from(resolved_key(Path::new(path))), Arc::clone)
    }).collect()
}

// Nested inputs and generated Watch sources can still be deleted in Keep mode.
// Otherwise foreground Keep needs read leases only, including on volume retry.
fn tracks_source_cleanup(request: &Request) -> bool {
    request.mode == Mode::Extract && (request.origin == Origin::Watch
        || request.max_depth >= request.start_depth
        || !request.generated_sources.is_empty()
        || request.config.post_extract.archive_cleanup_mode != CleanupMode::Keep)
}

fn cleanup_boundaries(request: &Request) -> HashSet<String> {
    if !tracks_source_cleanup(request) {
        return HashSet::new();
    }
    request.cleanup_boundaries.iter().chain(request.inputs.iter().filter(|path| path.is_dir()))
        .map(|path| resolved_key(path)).collect()
}

fn dedup_resolved_plans(tasks: &mut Vec<Task>) -> HashMap<String, Arc<str>> {
    // Alias paths can have different scan filters. Resolve them after discovery
    // so the path that actually supplied a plan stays eligible for extraction.
    type Extent = (Arc<str>, crate::io::archive_state::PhysicalRanges);
    let mut paths = HashMap::<String, Arc<str>>::new();
    let mut resolved = |path: &str| {
        if let Some(key) = paths.get(path) {
            return Arc::clone(key);
        }
        let key: Arc<str> = resolved_key(Path::new(path)).into();
        paths.insert(path.to_owned(), Arc::clone(&key));
        key
    };
    // Borrow layout/domain metadata while indexing, including the unresolved
    // choices. Resolving an alias changes physical spelling only.
    let mut plans = HashSet::new();
    let mut keep = Vec::new();
    for logical in tasks.iter().flat_map(|task| &task.inputs) {
        let input = &logical.input;
        let key = |extent: &crate::io::archive_state::InputExtent| {
            (resolved(&extent.path), extent.physical_ranges())
        };
        let mut extents: Box<[Extent]> = input.source_extents().map(key).collect();
        if extents.is_empty() {
            extents = Box::new([(resolved(&input.entry_path), crate::io::archive_state::PhysicalRanges::Forward(0, None))]);
        }
        let domains = input.volume_attempts.as_ref().map(|plan| (
            &plan.layouts, &plan.domains, plan.head_size_from_total, plan.minimum_size, &plan.tail_totals,
        ));
        keep.push(plans.insert((input.mode, input.format_hint.as_str(), extents, domains)));
    }
    drop(plans);
    let mut keep = keep.into_iter();
    tasks.retain_mut(|task| {
        task.inputs.retain(|_| keep.next().unwrap());
        !task.inputs.is_empty()
    });
    paths
}

fn namespace_key(path: &Path) -> String {
    let path = path.to_string_lossy();
    if path.starts_with(r"\\?\") {
        path_key(&normalize_windows_extended_prefix(path.into_owned()))
    } else {
        path_key(&path)
    }
}

fn cleanup_owned_output(path: &Path) -> io::Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    use std::os::windows::fs::MetadataExt;
    if metadata.file_attributes() & 0x400 != 0 {
        return Err(io::Error::other("output root is a reparse point"));
    }
    if !metadata.is_dir() {
        return Err(io::Error::other("managed output is no longer a directory"));
    }
    let _promotion = Promotion::begin([path.to_owned()])?;
    remove_owned_tree(path)
}

#[derive(Default)]
struct Leases {
    state: Mutex<LeaseState>,
}

#[derive(Default)]
struct LeaseState {
    active: HashMap<Arc<str>, (Option<u64>, usize)>,
    requests: HashMap<u64, RequestClaim>,
    watch: HashMap<Arc<str>, Vec<ActiveWatchFamily>>,
    next_waiter: u64,
    waiters: HashMap<u64, LeaseWaiter>,
    blocked_by: HashMap<LeaseBlocker, SmallOrderedSet<u64>>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum LeaseBlocker {
    Request(u64),
    Watch(u64),
    Path(Arc<str>),
}

type WatchSettlement = OnceLock<io::Result<()>>;

struct ActiveWatchFamily {
    id: u64,
    members: Arc<WatchGenerations>,
    layouts: Arc<[u128]>,
    request: Arc<Request>,
    settlement: Arc<WatchSettlement>,
}

enum WatchFamily {
    Owner(WatchFamilyOwner),
    Follower(Arc<str>, u64, Arc<WatchSettlement>),
}

struct WatchFamilyOwner {
    leases: Arc<Leases>,
    key: Arc<str>,
    id: u64,
    settlement: Arc<WatchSettlement>,
}

impl WatchFamilyOwner {
    fn finish(self, result: &io::Result<PublicOutcome>, cancel: &Cancellation) {
        // The owner publishes terminal results and interruption. Propagate
        // infrastructure errors without retaining a second discovery plan.
        let settled = match result {
            Ok(_) => Ok(()),
            Err(error) if cancel.cancelled() && is_cancellation(error) => Ok(()),
            Err(error) => Err(copy_io_error(error)),
        };
        let _ = self.settlement.set(settled);
    }
}

fn copy_io_error(error: &io::Error) -> io::Error {
    error.raw_os_error().map_or_else(
        || io::Error::new(error.kind(), error.to_string()), io::Error::from_raw_os_error,
    )
}

impl Drop for WatchFamilyOwner {
    fn drop(&mut self) {
        let mut state = self.leases.state.lock().unwrap();
        let owners = state.watch.get_mut(&self.key).expect("registered Watch family");
        let index = owners.iter().position(|owner| owner.id == self.id).expect("registered Watch owner");
        let removed = owners.swap_remove(index);
        if owners.is_empty() { state.watch.remove(&self.key); }
        crate::collections::trim_map(&mut state.watch);
        let mut wakes = Vec::new();
        state.released(&LeaseBlocker::Watch(self.id), &mut wakes);
        drop(state);
        drop(removed);
        for wake in wakes { wake.wake(); }
    }
}

struct LeaseWaiter {
    waker: Waker,
    blockers: HashSet<LeaseBlocker>,
}

impl LeaseState {
    fn remove_waiter(&mut self, id: u64) -> Option<Waker> {
        let waiter = self.waiters.remove(&id)?;
        for blocker in waiter.blockers {
            if self.blocked_by.get_mut(&blocker).is_some_and(|ids| ids.remove(&id)) {
                self.blocked_by.remove(&blocker);
            }
        }
        Some(waiter.waker)
    }

    fn wait(&mut self, id: u64, blockers: HashSet<LeaseBlocker>, waker: &Waker) {
        if let Some(waiter) = self.waiters.get_mut(&id) {
            if waiter.blockers == blockers {
                waiter.waker.clone_from(waker);
                return;
            }
        }
        self.remove_waiter(id);
        for blocker in &blockers {
            self.blocked_by.entry(blocker.clone()).and_modify(|ids| ids.insert(id))
                .or_insert(SmallOrderedSet::One(id));
        }
        self.waiters.insert(id, LeaseWaiter { waker: waker.clone(), blockers });
    }

    fn released(&mut self, blocker: &LeaseBlocker, wakes: &mut Vec<Waker>) {
        let Some(ids) = self.blocked_by.remove(blocker) else { return; };
        // Every blocker must change before admission can succeed. Remove each
        // edge once; the final wake rechecks all claims under this same lock.
        for id in ids.iter() {
            let waiter = self.waiters.get_mut(id).expect("indexed lease waiter");
            waiter.blockers.remove(blocker);
            if waiter.blockers.is_empty() {
                wakes.push(self.waiters.remove(id).unwrap().waker);
            } else if waiter.blockers.capacity() > 256 {
                crate::collections::trim_set(&mut waiter.blockers);
            }
        }
        if self.blocked_by.capacity() > 256 {
            crate::collections::trim_map(&mut self.blocked_by);
        }
    }
}

struct RequestClaim {
    origin: Origin,
    paths: HashMap<String, ClaimPath>,
    has_aliases: bool,
    watch_keys: HashMap<String, String>,
    directories: HashSet<String>,
    objects: HashMap<(u64, [u8; 16]), usize>,
}

impl RequestClaim {
    fn new(origin: Origin) -> Self {
        Self {
            origin,
            paths: HashMap::new(),
            has_aliases: false,
            watch_keys: HashMap::new(),
            directories: HashSet::new(),
            objects: HashMap::new(),
        }
    }

    fn add(&mut self, input: ClaimedInput) {
        if input.directory {
            self.directories
                .insert(input.key.trim_end_matches('\\').to_owned());
        }
        self.has_aliases |= input.alias;
        // Watch completions carry the selected spelling. Only noncanonical
        // spellings need a reverse lookup, including extended Windows paths.
        if self.origin == Origin::Watch && (input.alias || input.path.as_os_str().as_encoded_bytes().starts_with(br"\\?\")) {
            self.watch_keys.insert(path_key(&input.path.to_string_lossy()), input.key.clone());
        }
        match self.paths.entry(input.key) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                if let Some(identity) = input.object {
                    *self.objects.entry(identity).or_default() += 1;
                }
                entry.insert(ClaimPath { path: input.path, watch_aliases: BTreeMap::new(), object: input.object });
            }
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                if self.origin == Origin::Watch && entry.get().path != input.path {
                    let spelling = path_key(&input.path.to_string_lossy());
                    if spelling != path_key(&entry.get().path.to_string_lossy()) {
                        entry.get_mut().watch_aliases.insert(spelling, input.path);
                    }
                }
            }
        }
    }

    fn includes_directory(&self, path: &str) -> bool {
        path_ancestors(path).any(|ancestor| self.directories.contains(ancestor))
    }

    fn overlaps(&self, other: &Self) -> bool {
        let (few_objects, many_objects) = if self.objects.len() <= other.objects.len() {
            (&self.objects, &other.objects)
        } else {
            (&other.objects, &self.objects)
        };
        if few_objects.keys().any(|id| many_objects.contains_key(id)) {
            return true;
        }
        let (small, large) = if self.paths.len() <= other.paths.len() {
            (self, other)
        } else {
            (other, self)
        };
        small
            .paths
            .keys()
            .any(|path| large.paths.contains_key(path))
            || (!self.directories.is_empty()
                && other.paths.keys().any(|path| self.includes_directory(path)))
            || (!other.directories.is_empty()
                && self.paths.keys().any(|path| other.includes_directory(path)))
    }

    fn conflict(&self) -> BusyConflict {
        let mut paths: Vec<_> = self.paths.values().map(|input| input.path.clone()).collect();
        paths.sort_unstable();
        BusyConflict {
            origin: self.origin,
            paths,
        }
    }
}

struct ClaimPath {
    path: PathBuf,
    watch_aliases: BTreeMap<String, PathBuf>,
    object: Option<(u64, [u8; 16])>,
}

struct ClaimedInput {
    path: PathBuf,
    key: String,
    directory: bool,
    alias: bool,
    object: Option<(u64, [u8; 16])>,
}

impl ClaimedInput {
    fn new(path: &Path) -> io::Result<Self> {
        let path = std::path::absolute(path)?;
        // Resolve the spelling, type and physical identity from one opened object.
        // A claim needs neither a data reader nor a full content generation.
        let file = crate::filesystem::open_identity(&path).ok();
        let canonical = file.as_ref()
            .and_then(|file| crate::io::resource_lifecycle::resolved_reader_path(file).ok())
            .or_else(|| fs::canonicalize(&path).ok());
        let resolved = canonical.as_deref().unwrap_or(&path);
        let directory = file.as_ref().and_then(|file| file.metadata().ok())
            .map_or_else(|| resolved.is_dir(), |metadata| metadata.is_dir());
        let object = file.as_ref().and_then(|file| windows_file_id(file).ok());
        let key = namespace_key(resolved);
        let spelling = path.to_string_lossy();
        let alias =
            if spelling.is_ascii() && !spelling.starts_with(r"\\?\") && !spelling.contains('/') {
                !key.eq_ignore_ascii_case(&spelling)
            } else {
                key != namespace_key(&path)
            };
        Ok(Self {
            key,
            path,
            directory,
            alias,
            object,
        })
    }
}

pub(crate) struct RequestClaimGuard {
    registry: Arc<Leases>,
    id: u64,
}

impl Engine {
    /// A published Watch root can be admitted again before its batch exits.
    /// Retire only this owner's finished trees, including nested reservations.
    pub(crate) fn release_watch_outputs(&self, owner: u64, checkpoints: &[InputCheckpoint]) {
        let mut previous = None;
        for checkpoint in checkpoints {
            if !checkpoint.bound_segment(checkpoint.carrier()) { continue; }
            let root = checkpoint.container().unwrap_or_else(|| checkpoint.output());
            if previous == Some(root) { continue; }
            previous = Some(root);
            let key = output_key(root);
            let mut names = self.output_names.lock().unwrap();
            names.release_path(&key, owner);
            let range = descendant_key_range(&key);
            let bounds = (std::ops::Bound::Included(range.start.as_str()), std::ops::Bound::Excluded(range.end.as_str()));
            while let Some((child, claim)) = names.claimed.range::<str, _>(bounds).next() {
                if claim.owner != owner { break; }
                let child = Arc::clone(child);
                names.release_path(&child, owner);
            }
        }
    }

    pub(crate) fn retire_watch_inputs(&self, request: u64, paths: &HashSet<String>) {
        let mut state = self.leases.state.lock().unwrap();
        let Some(claim) = state.requests.get_mut(&request) else { return; };
        if claim.origin != Origin::Watch || !claim.directories.is_empty() { return; }
        let mut changed = false;
        for path in paths {
            let alias = claim.watch_keys.remove(path);
            let key = alias.as_ref().unwrap_or(path);
            if alias.is_some() || !claim.watch_keys.is_empty() {
                // A canonical name may retire before its selected aliases.
                // Visit only this claim, never the rest of the Watch batch.
                let Some(input) = claim.paths.get_mut(key) else { continue };
                if input.watch_aliases.remove(path).is_some() { continue; }
                if path_key(&input.path.to_string_lossy()) != *path { continue; }
                if let Some((_, next)) = input.watch_aliases.pop_first() {
                    input.path = next;
                    continue;
                }
            }
            let Some(input) = claim.paths.remove(key) else { continue };
            changed = true;
            if let Some(identity) = input.object {
                let count = claim.objects.get_mut(&identity).expect("claimed file identity");
                *count -= 1;
                if *count == 0 { claim.objects.remove(&identity); }
            }
        }
        if claim.watch_keys.capacity() > 256 { crate::collections::trim_map(&mut claim.watch_keys); }
        if !changed { return; }
        if claim.paths.is_empty() {
            state.requests.remove(&request);
            crate::collections::trim_map(&mut state.requests);
        } else {
            crate::collections::trim_map(&mut claim.paths);
            crate::collections::trim_map(&mut claim.objects);
        }
        let mut waiters = Vec::new();
        state.released(&LeaseBlocker::Request(request), &mut waiters);
        drop(state);
        for waiter in waiters { waiter.wake(); }
    }
}

impl Drop for RequestClaimGuard {
    fn drop(&mut self) {
        let mut state = self.registry.state.lock().unwrap();
        let removed = state.requests.remove(&self.id);
        crate::collections::trim_map(&mut state.requests);
        let mut waiters = Vec::new();
        state.released(&LeaseBlocker::Request(self.id), &mut waiters);
        drop(state);
        for waker in waiters { waker.wake(); }
        drop(removed);
    }
}

struct Lease {
    owner: Arc<Leases>,
    keys: HashSet<Arc<str>>,
}

impl Leases {
    fn claim_watch(
        self: &Arc<Self>, id: u64, members: &Arc<WatchGenerations>, layouts: &Arc<[u128]>, request: &Arc<Request>,
    ) -> WatchFamily {
        // Compare the full generation union and the decoded layouts in the
        // bucket anchored by the first physical path.
        let mut layouts = Arc::clone(layouts);
        if !layouts.is_sorted() {
            Arc::make_mut(&mut layouts).sort_unstable();
        }
        let anchor = members.first_key_value().expect("resolved Watch family").0.as_str();
        let mut state = self.state.lock().unwrap();
        let key = state.watch.get_key_value(anchor).map_or_else(
            || Arc::<str>::from(anchor), |(key, _)| Arc::clone(key));
        let owners = state.watch.entry(Arc::clone(&key)).or_default();
        let active = owners.iter().find(|active| {
            let owner = &active.request;
            // A configuration change can alter output, cleanup or password
            // candidates. Only share a result when it is valid for both runs.
            request.deep == owner.deep && request.max_depth == owner.max_depth
                && request.output_root == owner.output_root && request.password_scope == owner.password_scope
                && request.recursive == owner.recursive
                && Arc::ptr_eq(&request.config, &owner.config)
                && request.passwords == owner.passwords
                && match (&request.password_snapshot, &owner.password_snapshot) {
                    (Some(request), Some(owner)) => Arc::ptr_eq(request, owner),
                    (None, None) => true,
                    _ => false,
                } && layouts == active.layouts && members == &active.members && !owner.cancel.cancelled()
        });
        if let Some(active) = active {
            return WatchFamily::Follower(key, active.id, Arc::clone(&active.settlement));
        }
        let settlement = Arc::new(WatchSettlement::new());
        owners.push(ActiveWatchFamily {
            id, members: Arc::clone(members), layouts,
            request: Arc::clone(request), settlement: Arc::clone(&settlement),
        });
        WatchFamily::Owner(WatchFamilyOwner { leases: Arc::clone(self), key, id, settlement })
    }

    async fn join_watch(
        self: &Arc<Self>, key: &str, owner: u64, settlement: &WatchSettlement, cancel: &Cancellation,
    ) -> io::Result<()> {
        let mut waiting = LeaseWait::new(self);
        poll_fn(|cx| {
            let state = self.state.lock().unwrap();
            if cancel.cancelled() { return Poll::Ready(Ok(())); }
            if !state.watch.get(key).is_some_and(|owners| owners.iter().any(|active| active.id == owner)) {
                return Poll::Ready(settlement.get().map_or_else(
                    || Err(io::Error::other("Watch extraction request failed")),
                    |result| result.as_ref().copied().map_err(copy_io_error),
                ));
            }
            waiting.park(state, HashSet::from([LeaseBlocker::Watch(owner)]), cancel, cx.waker())
        }).await
    }

    fn has_aliases(&self, id: u64) -> bool {
        self.state
            .lock()
            .unwrap()
            .requests
            .get(&id)
            .is_some_and(|claim| claim.has_aliases)
    }

    #[cfg(test)]
    fn reserve_request(
        self: &Arc<Self>, id: u64, origin: Origin, paths: &[PathBuf], cancel: &Cancellation,
    ) -> io::Result<RequestClaimGuard> {
        super::scheduling::block_on(self.reserve_request_async(id, origin, paths, cancel))
    }

    async fn reserve_request_async(
        self: &Arc<Self>, id: u64, origin: Origin, paths: &[PathBuf], cancel: &Cancellation,
    ) -> io::Result<RequestClaimGuard> {
        let mut claim = RequestClaim::new(origin);
        for path in paths {
            cancel.check_io()?;
            claim.add(ClaimedInput::new(path)?);
        }
        let mut claim = Some(claim);
        let mut waiting = LeaseWait::new(self);
        poll_fn(|cx| {
            let mut state = self.state.lock().unwrap();
            if let Err(error) = cancel.check_io() { return Poll::Ready(Err(error)); }
            let mut blockers = HashSet::new();
            for (&owner, current) in &state.requests {
                if claim.as_ref().unwrap().overlaps(current) {
                    if origin == Origin::Foreground {
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::WouldBlock, current.conflict())));
                    }
                    blockers.insert(LeaseBlocker::Request(owner));
                }
            }
            if blockers.is_empty() {
                state.requests.insert(id, claim.take().unwrap());
                return Poll::Ready(Ok(RequestClaimGuard { registry: Arc::clone(self), id }));
            }
            waiting.park(state, blockers, cancel, cx.waker())
        }).await
    }

    async fn acquire_paths(
        self: &Arc<Self>, keys: HashSet<Arc<str>>,
        request: Option<u64>, cancel: &Cancellation,
    ) -> io::Result<Lease> {
        let mut waiting = LeaseWait::new(self);
        poll_fn(|cx| {
            let mut state = self.state.lock().unwrap();
            if let Err(error) = cancel.check_io() {
                return Poll::Ready(Err(error));
            }
            let blockers: HashSet<_> = keys.iter().filter(|key| {
                state.active.get(*key).is_some_and(|(owner, _)| request.is_none() || *owner != request)
            }).cloned().map(LeaseBlocker::Path).collect();
            if blockers.is_empty() {
                for key in &keys {
                    state.active.entry(Arc::clone(key)).or_insert((request, 0)).1 += 1;
                }
                return Poll::Ready(Ok(()));
            }
            waiting.park(state, blockers, cancel, cx.waker())
        })
        .await?;
        Ok(Lease { owner: Arc::clone(self), keys })
    }
}

struct LeaseWait<'a> {
    owner: &'a Arc<Leases>,
    id: Option<u64>,
    subscription: Option<Subscription>,
}

impl<'a> LeaseWait<'a> {
    fn new(owner: &'a Arc<Leases>) -> Self {
        Self { owner, id: None, subscription: None }
    }

    fn park<T>(
        &mut self, mut state: std::sync::MutexGuard<'_, LeaseState>,
        blockers: HashSet<LeaseBlocker>, cancel: &Cancellation, waker: &Waker,
    ) -> Poll<T> {
        let id = *self.id.get_or_insert_with(|| {
            state.next_waiter += 1;
            state.next_waiter
        });
        state.wait(id, blockers, waker);
        // subscribe can invoke the callback inline if cancellation won the race.
        drop(state);
        if self.subscription.is_none() {
            let owner = Arc::clone(self.owner);
            self.subscription = cancel.subscribe(move || {
                let wake = owner.state.lock().unwrap().remove_waiter(id);
                if let Some(wake) = wake { wake.wake(); }
            });
        }
        Poll::Pending
    }
}

impl Drop for LeaseWait<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.id {
            let mut state = self.owner.state.lock().unwrap();
            state.remove_waiter(id);
            if state.waiters.capacity() > 256 {
                crate::collections::trim_map(&mut state.waiters);
            }
            if state.blocked_by.capacity() > 256 {
                crate::collections::trim_map(&mut state.blocked_by);
            }
        }
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let mut state = self.owner.state.lock().unwrap();
        let mut waiters = Vec::new();
        for key in self.keys.drain() {
            let (_, count) = state.active.get_mut(&key).expect("lease owns its path");
            *count -= 1;
            if *count == 0 {
                state.active.remove(&key);
                state.released(&LeaseBlocker::Path(key), &mut waiters);
            }
        }
        if state.active.capacity() > 256 {
            crate::collections::trim_map(&mut state.active);
        }
        drop(state);
        for waker in waiters { waker.wake(); }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/pipeline/coordinator/tests.rs"]
mod tests;
