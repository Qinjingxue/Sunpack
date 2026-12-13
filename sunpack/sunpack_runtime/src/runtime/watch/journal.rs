use super::key;
use crate::event_log::NativeEventLog;
use crate::pipeline::scheduling::current_task_identity;
use crate::watch_journal::{JournalSegment, NativeJournalStream, NativeJournalTicket};
use crate::watch_store::{NativeWatchOperations, NativeWatchState};
use serde_json::Value;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};

// Rayon can poll another request on this thread during a volume lookup.
// An unscoped commit from that request must still wait for its own WAL.
thread_local! {
    static DEFERRED: std::cell::RefCell<Option<Deferred>> = const { std::cell::RefCell::new(None) };
}

struct Deferred {
    journal: *const Journal,
    task: *const (),
    tickets: PendingCommits,
}

impl Deferred {
    fn owns(&self, journal: &Journal) -> bool {
        std::ptr::eq(self.journal, journal) && self.task == current_task_identity()
    }
}

#[derive(Default)]
pub(super) struct PendingCommits {
    last: Option<NativeJournalTicket>,
    durable: Option<NativeJournalTicket>,
}

impl PendingCommits {
    fn push(&mut self, ticket: NativeJournalTicket) {
        // One deferred scope belongs to one journal stream. The most recent
        // durable append covers every earlier durability requirement.
        if ticket.requires_durability() {
            self.durable = None;
        } else if self.last.as_ref().is_some_and(NativeJournalTicket::requires_durability) {
            self.durable = self.last.take();
        }
        self.last = Some(ticket);
    }
}

// Hold the interrupted scope on the call stack, including on unwind. Never
// merge an inner publication's acknowledgement into its caller's tickets.
struct DeferredScope(Option<Deferred>);
impl Drop for DeferredScope {
    fn drop(&mut self) { DEFERRED.with(|slot| { slot.replace(self.0.take()); }); }
}

const CHECKPOINT_RECORDS: u64 = 8192;
const CHECKPOINT_BYTES: u64 = 8 * 1024 * 1024;
const SNAPSHOT_TEMP_NAME: &str = "state.snapshot.tmp";

struct Frontier {
    retired_source_cleanup: Vec<String>,
    open: Option<OpenJournal>,
    seq: u64,
    records: u64,
    bytes: u64,
    observed_written_bytes: u64,
    fault: Option<String>,
    retirement: Option<u64>,
}

struct OpenJournal {
    stream: NativeJournalStream,
    segment: Arc<JournalSegment>,
}

impl Frontier {
    fn needs_checkpoint(&self) -> bool {
        self.records >= CHECKPOINT_RECORDS || self.bytes >= CHECKPOINT_BYTES
    }
}

enum CheckpointResult {
    Published { retirement: Option<u64> },
    SnapshotFailed(io::Error),
}

struct Checkpoint {
    job: JoinHandle<io::Result<CheckpointResult>>,
    records: u64,
    bytes: u64,
    ready: Arc<AtomicBool>,
}

impl Checkpoint {
    fn ready(&self) -> bool {
        self.ready.load(Ordering::Acquire) || self.job.is_finished()
    }
}

pub(super) struct Journal {
    state: NativeWatchState,
    // Foreground publication checks this while holding the external output
    // gate. It must not acquire the frontier lock just to choose a route.
    suspended: AtomicBool,
    log: Arc<NativeEventLog>,
    frontier: Mutex<Frontier>,
    checkpoint: Mutex<Option<Checkpoint>>,
    maintenance: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    snapshot: PathBuf,
    _lock: File,
}

impl Journal {
    pub(super) fn open(dir: &Path, retention_days: u64) -> io::Result<Self> {
        Self::open_with_outputs(dir, retention_days, Arc::default())
    }

    pub(super) fn open_with_outputs(dir: &Path, retention_days: u64,
        outputs: crate::watch_store::active_outputs::OutputReservations) -> io::Result<Self> {
        fs::create_dir_all(dir)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .share_mode(0)
            .open(dir.join("state.runtime.lock"))?;
        let snapshot = dir.join("state.snapshot");
        let mut state = NativeWatchState::new();
        state.outputs = outputs;
        let frontier = Self::restore_state(&state, dir)?;
        let log = Arc::new(NativeEventLog::new(dir.join("events.json"), retention_days.min(u32::MAX.into()) as u32, true)?);
        state.attach_events(&log);
        log.recover(&state);
        Ok(Self {
            state,
            suspended: AtomicBool::new(false),
            log,
            frontier: Mutex::new(frontier),
            checkpoint: Mutex::default(),
            maintenance: Mutex::default(),
            snapshot,
            _lock: lock,
        })
    }

    fn restore_state(state: &NativeWatchState, dir: &Path) -> io::Result<Frontier> {
        let snapshot = dir.join("state.snapshot");
        let checkpoint = match state.load_snapshot(&snapshot) {
            Ok(checkpoint) => checkpoint,
            Err(error) if error.kind() == io::ErrorKind::NotFound => 0,
            Err(error) => return Err(error),
        };
        let mut frontier = Frontier {
            retired_source_cleanup: Vec::new(),
            open: None,
            seq: checkpoint,
            records: 0,
            bytes: 0,
            observed_written_bytes: 0,
            fault: None,
            retirement: None,
        };
        let mut segment_start = checkpoint + 1;
        let mut tail = None;
        let mut retirement_boundary = checkpoint;
        let mut paths = segments(dir)?;
        paths.sort_unstable_by_key(|(start, _)| *start);
        for (start, path) in &paths {
            let replay = state.replay_segment(path, checkpoint, frontier.seq + 1)?;
            if replay.records != 0 {
                retirement_boundary = retirement_boundary.min(start.saturating_sub(1));
                frontier.seq = replay.applied_seq;
                frontier.records += replay.records;
                frontier.bytes += replay.bytes;
            }
            tail = Some((*start, path, replay.records, replay.truncate_to));
        }
        if let Some((start, path, records, truncate_to)) = tail {
            if records != 0 || start == frontier.seq + 1 {
                if let Some(valid_bytes) = truncate_to {
                    NativeWatchState::truncate_journal_tail(path, valid_bytes)?;
                }
                segment_start = start;
            }
        }
        if retire_segments(dir, retirement_boundary, || Ok(paths)) {
            frontier.retirement = Some(retirement_boundary);
        }
        frontier.open = Some(OpenJournal {
            stream: NativeJournalStream::open_seeded(key(&snapshot), frontier.seq)
                .map_err(io::Error::other)?,
            segment: journal_segment(dir, segment_start),
        });
        Ok(frontier)
    }

    #[cfg(test)]
    pub(super) fn fail_for_test(&self) {
        self.frontier.lock().unwrap().fault = Some("injected unavailable WAL".into());
    }

    #[cfg(test)]
    pub(super) fn frontier_seq_for_test(&self) -> u64 {
        self.frontier.lock().unwrap().seq
    }

    pub(super) fn suspended(&self) -> bool {
        self.suspended.load(Ordering::Acquire)
    }

    // The control/logging shell stays alive without roots, but must not retain
    // recovery receipts. WAL is durable before releasing its in-memory views.
    pub(super) fn suspend(&self) -> io::Result<()> {
        if self.suspended() { return Ok(()); }
        self.flush()?;
        let mut checkpoint = self.checkpoint.lock().unwrap();
        self.harvest_checkpoint(checkpoint.take())?;
        let mut frontier = self.frontier.lock().unwrap();
        let Some(active) = frontier.open.as_ref() else { return Ok(()); };
        // Foreground work can append between flush and acquiring the lock.
        // Preserve the resident projection if that prefix cannot be flushed.
        active.stream.request_flush(frontier.seq)?.wait()?;
        let released = frontier.open.take().unwrap().stream.close().map_err(io::Error::other);
        self.suspended.store(true, Ordering::Release);
        self.state.unload();
        released
    }

    pub(super) fn resume(&self) -> io::Result<bool> {
        let mut frontier = self.frontier.lock().unwrap();
        if frontier.open.is_some() { return Ok(false); }
        // Load into a temporary state so an IO error cannot publish a partially
        // replayed generation to the live catalog or a later retry.
        let restored = NativeWatchState::new();
        let next = Self::restore_state(&restored, self.snapshot.parent().unwrap())?;
        *self.state.lock() = std::mem::take(&mut *restored.lock());
        *frontier = next;
        self.suspended.store(false, Ordering::Release);
        Ok(true)
    }

    pub(super) fn set_maintenance(&self, notify: Arc<dyn Fn() + Send + Sync>) {
        *self.maintenance.lock().unwrap() = Some(notify);
    }

    pub(super) fn state(&self) -> &NativeWatchState {
        &self.state
    }

    pub(super) fn retire_source_cleanup(&self, id: String) {
        // Order removal against publication, rebasing, and snapshot capture.
        // Release the completed payload now. Only its WAL deletion is deferred.
        let mut frontier = self.frontier.lock().unwrap();
        let retired = self.state.take_source_cleanup(&id);
        if retired.is_some() { frontier.retired_source_cleanup.push(id); }
        drop(frontier);
        drop(retired);
    }

    pub(super) fn event_log(&self) -> &Arc<NativeEventLog> {
        &self.log
    }

    pub(super) fn log(&self, value: Value) {
        #[cfg(test)]
        if super::quiet_replay::now().is_some() { return; }
        if self.log.write(value).is_err() {
            let _ = self.rebuild_log();
        }
    }

    pub(super) fn log_failure(&self, value: Value, failure: &crate::pipeline::Failure) {
        if self.log.write_failure(value, failure).is_err() {
            let _ = self.rebuild_log();
        }
    }

    pub(super) fn rebuild_log(&self) -> io::Result<bool> {
        self.log.rebuild();
        self.log.recover(&self.state);
        self.log.flush()?;
        Ok(self.log.error().is_none())
    }

    pub(super) fn set_retention(&self, days: u64) {
        self.log
            .configure_retention(days.min(u32::MAX.into()) as u32)
    }

    pub(super) fn commit(
        &self,
        durable: bool,
        prepare: impl FnOnce(&NativeWatchState) -> io::Result<NativeWatchOperations>,
    ) -> io::Result<()> {
        let (ticket, retired_plans) = {
            let mut frontier = self.frontier.lock().unwrap();
            ensure_healthy(&frontier)?;
            // A foreground publication captured before the final root was
            // removed no longer belongs to an active Watch scheduler.
            if frontier.open.is_none() { return Ok(()); }
            let mut operations = prepare(&self.state)?;
            if operations.is_empty() && frontier.retired_source_cleanup.is_empty() {
                return Ok(());
            }
            let seq = frontier
                .seq
                .checked_add(1)
                .ok_or(io::ErrorKind::InvalidData)?;
            // Piggyback settled deletions. Until this append or a snapshot is
            // durable, a crash may replay the idempotent deletion.
            for id in std::mem::take(&mut frontier.retired_source_cleanup) {
                operations.set_runtime(id, None);
            }
            let active = frontier.open.as_ref().unwrap();
            let operations = Arc::new(operations);
            let ticket = active.stream.submit_task_append(
                Arc::clone(&active.segment),
                seq,
                Arc::clone(&operations),
                durable,
            ).inspect_err(|error| {
                // Submission only fails when the writer channel has closed.
                // Block snapshots of this projection until recovery replays WAL.
                frontier.fault.get_or_insert_with(|| error.to_string());
            })?;
            let retired_plans = self.state.apply(&operations);
            frontier.seq = seq;
            frontier.records += 1;
            (ticket, retired_plans)
        };
        drop(retired_plans);
        let ticket = DEFERRED.with(|slot| {
            let mut slot = slot.borrow_mut();
            if let Some(scope) = slot.as_mut().filter(|scope| scope.owns(self)) {
                scope.tickets.push(ticket);
                None
            } else { Some(ticket) }
        });
        match ticket {
            Some(ticket) => self.wait_commits(&ticket, None),
            None => Ok(()),
        }
    }

    pub(super) fn prepare_waits<T>(&self, prepare: impl FnOnce() -> T) -> (T, PendingCommits) {
        let scope = DeferredScope(DEFERRED.with(|slot| slot.replace(Some(Deferred {
            journal: self,
            task: current_task_identity(),
            tickets: PendingCommits::default(),
        }))));
        let result = prepare();
        let tickets = DEFERRED.with(|slot| slot.take().unwrap().tickets);
        drop(scope);
        (result, tickets)
    }

    pub(super) fn wait_prepared(&self, tickets: PendingCommits) -> io::Result<()> {
        match tickets.last {
            Some(last) => self.wait_commits(&last, tickets.durable.as_ref()),
            None => Ok(()),
        }
    }

    // Prepare and apply a publication under the caller's gate. Only its WAL
    // acknowledgement crosses the async boundary. All appends in this scope
    // request durability, so the last sequence covers the whole publication.
    pub(super) fn publish_output(&self, continuation: &'static str, prepare: impl FnOnce() -> io::Result<()>)
        -> impl std::future::Future<Output = io::Result<()>> + Send + '_ {
        let (prepared, tickets) = self.prepare_waits(prepare);
        async move {
            let Some(mut last) = tickets.last else { return prepared; };
            debug_assert!(tickets.durable.is_none() && last.requires_durability());
            let written = last.wait_durable_append().await;
            crate::pipeline::resume_stage(continuation, &crate::pipeline::Cancellation::default()).await?;
            let durable = self.account_commit(&last, written);
            prepared.and(durable)
        }
    }

    // A deferred completion must make its intent durable before changing files.
    pub(super) fn wait_before_mutation(&self) -> io::Result<()> {
        let tickets = DEFERRED.with(|slot| slot.borrow_mut().as_mut()
            .filter(|scope| scope.owns(self))
            .map(|scope| std::mem::take(&mut scope.tickets)).unwrap_or_default());
        self.wait_prepared(tickets)
    }

    pub(super) fn defer_waits<T>(&self, prepare: impl FnOnce() -> T) -> (T, io::Result<()>) {
        let (result, tickets) = self.prepare_waits(prepare);
        (result, self.wait_prepared(tickets))
    }

    fn wait_commits(&self, last: &NativeJournalTicket, durable: Option<&NativeJournalTicket>) -> io::Result<()> {
        self.account_commit(last, last.wait_append(durable))
    }

    fn account_commit(&self, last: &NativeJournalTicket, result: io::Result<u64>) -> io::Result<()> {
        let mut frontier = self.frontier.lock().unwrap();
        if !frontier.open.as_ref().is_some_and(|active| active.stream.owns(last)) {
            return result.map(|_| ());
        }
        let bytes = result.inspect_err(|error| {
            frontier.fault.get_or_insert_with(|| error.to_string());
        })?;
        // Concurrent waiters may observe the same count or return out of
        // order. The stream only contributes each written byte once.
        let appended = bytes.saturating_sub(frontier.observed_written_bytes);
        frontier.bytes = frontier.bytes.saturating_add(appended);
        frontier.observed_written_bytes = frontier.observed_written_bytes.max(bytes);
        ensure_healthy(&frontier)?;
        let needs_checkpoint = frontier.needs_checkpoint();
        drop(frontier);
        if needs_checkpoint {
            self.compact()?;
        }
        Ok(())
    }

    /// Use the existing publication gate without emitting a WAL record or
    /// advancing a cursor. An output's mkdir and temporary registration cannot
    /// be observed halfway through by a directory-notification callback.
    pub(super) fn owned_event_filter<'a>(
        &self, paths: impl Iterator<Item = &'a Path>, boundary: &Path,
    ) -> Option<crate::watch_store::active_outputs::OwnedEventFilter> {
        let records = {
            let frontier = self.frontier.lock().unwrap();
            if frontier.fault.is_some() { return None; }
            self.state.owned_event_records(paths)
        };
        self.state.owned_event_filter(boundary, records)
    }

    #[cfg(test)]
    fn filter_owned_events(&self, paths: &mut Vec<PathBuf>, boundary: &Path) {
        if let Some(filter) = self.owned_event_filter(paths.iter().map(PathBuf::as_path), boundary) {
            paths.retain(|path| !filter.contains(path));
        }
    }

    pub(super) fn flush(&self) -> io::Result<()> {
        self.commit(false, |_| Ok(NativeWatchOperations::empty()))?;
        let ticket = {
            let frontier = self.frontier.lock().unwrap();
            ensure_healthy(&frontier)?;
            frontier.open.as_ref().map(|active| active.stream.request_flush(frontier.seq)).transpose()?
        };
        if let Some(ticket) = ticket { ticket.wait()?; }
        self.wait_for_checkpoint()?;
        self.compact()?;
        self.wait_for_checkpoint()?;
        // Display history is best-effort, unlike the durable journal above.
        // Its writer retains the fault and retries recovery on later writes.
        let _ = self.log.flush();
        Ok(())
    }

    pub(super) fn compaction_pending(&self) -> bool {
        if self.suspended() { return false; }
        let checkpoint = self.checkpoint.lock().unwrap();
        if let Some(job) = checkpoint.as_ref() { return job.ready(); }
        let frontier = self.frontier.lock().unwrap();
        !frontier.retired_source_cleanup.is_empty() || frontier.fault.is_some()
            || frontier.retirement.is_some() || frontier.needs_checkpoint()
    }

    pub(super) fn compact(&self) -> io::Result<()> {
        if self.suspended() { return Ok(()); }
        let mut active = self.checkpoint.lock().unwrap();
        if active.as_ref().is_some_and(|checkpoint| !checkpoint.ready()) {
            return Ok(());
        }
        self.harvest_checkpoint(active.take())?;
        let (checkpoint, seal, boundary, records, bytes) = {
            let mut frontier = self.frontier.lock().unwrap();
            ensure_healthy(&frontier)?;
            let Some(journal) = frontier.open.as_ref() else { return Ok(()); };
            if !frontier.needs_checkpoint() {
                if let Some(boundary) = frontier.retirement {
                    let dir = self.snapshot.parent().unwrap().to_owned();
                    let notify = self.maintenance.lock().unwrap().clone();
                    let ready = Arc::new(AtomicBool::new(false));
                    let completed = Arc::clone(&ready);
                    let job = thread::Builder::new().name("sunpack-watch-retirement".into())
                        .stack_size(512 * 1024)
                        .spawn(move || {
                            let retirement = retire_segments(&dir, boundary, || segments(&dir)).then_some(boundary);
                            // A persistent sharing conflict gets one immediate
                            // retry; only success wakes another maintenance turn.
                            if retirement.is_none() {
                                completed.store(true, Ordering::Release);
                                if let Some(notify) = notify { notify(); }
                            }
                            Ok(CheckpointResult::Published { retirement })
                        })?;
                    *active = Some(Checkpoint { job, records: 0, bytes: 0, ready });
                }
                return Ok(());
            }
            let seal = journal.stream.submit_seal(
                Arc::clone(&journal.segment),
                frontier.seq,
            )?;
            let checkpoint = self.state.capture(frontier.seq);
            frontier.open.as_mut().unwrap().segment =
                journal_segment(self.snapshot.parent().unwrap(), frontier.seq + 1);
            (checkpoint, seal, frontier.seq, frontier.records, frontier.bytes)
        };
        let snapshot = self.snapshot.clone();
        let notify = self.maintenance.lock().unwrap().clone();
        let ready = Arc::new(AtomicBool::new(false));
        let completed = Arc::clone(&ready);
        // The append stream already seals the captured prefix in sequence.
        // Leave serialization and disk I/O off the Watch and extraction paths.
        let job = thread::Builder::new()
            .name("sunpack-watch-checkpoint".into())
            .stack_size(512 * 1024)
            .spawn(move || {
                // A failed WAL seal is a persistence fault, not a snapshot
                // retry: never hide it behind the recoverable publication path.
                seal.wait()?;
                let dir = snapshot.parent().unwrap();
                let temp = dir.join(SNAPSHOT_TEMP_NAME);
                let publication = (|| {
                    checkpoint.write(&temp)?;
                    crate::io::atomic_file::replace_once(&temp, &snapshot)?;
                    // Publication must be durable before retiring its WAL prefix.
                    // Windows requires a writable handle for FlushFileBuffers.
                    OpenOptions::new().read(true).write(true).open(&snapshot)?.sync_all()
                })();
                let _ = fs::remove_file(&temp);
                if let Err(error) = publication {
                    return Ok(CheckpointResult::SnapshotFailed(error));
                }
                let retirement = retire_segments(dir, boundary, || segments(dir)).then_some(boundary);
                // Make the result harvestable before waking idle maintenance:
                // the callback can run before JoinHandle::is_finished flips.
                completed.store(true, Ordering::Release);
                if let Some(notify) = notify { notify(); }
                Ok(CheckpointResult::Published { retirement })
            });
        match job {
            Ok(job) => *active = Some(Checkpoint { job, records, bytes, ready }),
            Err(error) => self.record_checkpoint_error(error)?,
        }
        Ok(())
    }

    fn wait_for_checkpoint(&self) -> io::Result<()> {
        let mut active = self.checkpoint.lock().unwrap();
        self.harvest_checkpoint(active.take())
    }

    fn harvest_checkpoint(&self, checkpoint: Option<Checkpoint>) -> io::Result<()> {
        let Some(checkpoint) = checkpoint else { return Ok(()); };
        match join_checkpoint(checkpoint.job) {
            Ok(CheckpointResult::Published { retirement }) => {
                let mut frontier = self.frontier.lock().unwrap();
                frontier.records = frontier.records.saturating_sub(checkpoint.records);
                // A late append acknowledgement may conservatively retain a
                // few already checkpointed bytes. Never undercount live WAL.
                frontier.bytes = frontier.bytes.saturating_sub(checkpoint.bytes);
                frontier.retirement = retirement;
                ensure_healthy(&frontier)
            }
            Ok(CheckpointResult::SnapshotFailed(error)) => self.record_checkpoint_error(error),
            Err(error) => {
                self.frontier.lock().unwrap().fault.get_or_insert_with(|| error.to_string());
                Err(error)
            }
        }
    }

    fn record_checkpoint_error(&self, error: io::Error) -> io::Result<()> {
        // The sealed WAL remains replayable. Keep it until a durable
        // snapshot is published, even if snapshot publication must retry.
        self.log(serde_json::json!({"event":"watch_checkpoint_failed","error":error.to_string()}));
        ensure_healthy(&self.frontier.lock().unwrap())
    }
}

impl Drop for Journal {
    fn drop(&mut self) {
        if let Ok(active) = self.checkpoint.get_mut() {
            if let Some(checkpoint) = active.take() {
                let _ = join_checkpoint(checkpoint.job);
            }
        }
    }
}

fn join_checkpoint(job: JoinHandle<io::Result<CheckpointResult>>) -> io::Result<CheckpointResult> {
    job.join().map_err(|_| io::Error::other("Watch checkpoint thread failed"))?
}

fn ensure_healthy(frontier: &Frontier) -> io::Result<()> {
    if let Some(error) = &frontier.fault {
        Err(io::Error::other(error.clone()))
    } else {
        Ok(())
    }
}

// A published snapshot covers this prefix. Failure only leaves redundant WAL;
// retry on an existing idle maintenance or the next open, never on a timer.
fn retire_segments(
    dir: &Path, boundary: u64, list: impl FnOnce() -> io::Result<Vec<(u64, PathBuf)>>,
) -> bool {
    // A hard stop can leave a large unpublished checkpoint. The journal's
    // exclusive service lock and single active checkpoint own this path.
    let mut pending = fs::remove_file(dir.join(SNAPSHOT_TEMP_NAME))
        .is_err_and(|error| error.kind() != io::ErrorKind::NotFound);
    let Ok(paths) = list() else { return true; };
    for (_, path) in paths.into_iter().filter(|(start, _)| *start <= boundary) {
        if let Err(error) = fs::remove_file(path) {
            pending |= error.kind() != io::ErrorKind::NotFound;
        }
    }
    pending
}

fn journal_segment(dir: &Path, start: u64) -> Arc<JournalSegment> {
    Arc::new(JournalSegment { start, path: segment_path(dir, start) })
}

fn segment_path(dir: &Path, start: u64) -> PathBuf {
    dir.join(format!("state.journal.{start:020}.wal"))
}

fn segments(dir: &Path) -> io::Result<Vec<(u64, PathBuf)>> {
    let mut paths = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(start) = name
            .to_str()
            .and_then(|name| name.strip_prefix("state.journal."))
            .and_then(|name| name.strip_suffix(".wal"))
            .and_then(|number| number.parse::<u64>().ok())
            .filter(|start| *start != 0)
        else {
            continue;
        };
        paths.push((start, entry.path()));
    }
    Ok(paths)
}

#[cfg(test)]
#[path = "../../../tests/unit/runtime/watch/journal/tests.rs"]
mod tests;
