use crate::io::resource_lifecycle::TrackedFile;
use crate::wal::{self, Kind};
use crate::watch_store::NativeWatchOperations;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::io;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Condvar, Mutex, MutexGuard, OnceLock, Weak};
use std::task::{Poll, Waker};
use std::thread;

const WRITER_BATCH_MAX_RECORDS: usize = 64;

#[derive(Clone, Copy, Debug)]
enum TicketGoal {
    Written,
    Durable,
    Sealed,
}

pub(crate) struct NativeJournalTicket {
    shared: Arc<Shared>,
    stream: Arc<StreamId>,
    seq: u64,
    goal: TicketGoal,
}

impl NativeJournalTicket {
    fn new(shared: Arc<Shared>, stream: Arc<StreamId>, seq: u64, goal: TicketGoal) -> Self {
        Self {
            shared,
            stream,
            seq,
            goal,
        }
    }

    fn wait_for(&self, goal: TicketGoal) -> Result<u64, String> {
        self.shared.wait_for(&self.stream, self.seq, goal)
    }
}

impl Shared {
    fn wait_for(&self, id: &Arc<StreamId>, seq: u64, goal: TicketGoal) -> Result<u64, String> {
        let mut state = lock_state(self);
        loop {
            if let Poll::Ready(result) = state.progress(id, seq, goal) { return result; }
            state = id
                .progress
                .wait(state)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }
}

impl RuntimeState {
    fn progress(&self, id: &Arc<StreamId>, seq: u64, goal: TicketGoal) -> Poll<Result<u64, String>> {
        let live = self.streams.get(id.key.as_ref()).filter(|stream| Arc::ptr_eq(&stream.id, id));
        let frontier = live.map(|stream| &stream.frontier).or_else(|| id.retired.get())
            .ok_or("Watch journal stream is unavailable")?;
        if let Some(error) = &frontier.error { return Poll::Ready(Err(error.clone())); }
        let reached = match goal {
            TicketGoal::Written => frontier.written_seq,
            TicketGoal::Durable => frontier.durable_seq,
            TicketGoal::Sealed => frontier.sealed_seq,
        };
        if reached >= seq {
            Poll::Ready(Ok(frontier.written_bytes))
        } else if live.is_none() {
            Poll::Ready(Err("Watch journal stream closed before the requested frontier".into()))
        } else {
            Poll::Pending
        }
    }
}

#[derive(Default)]
struct StreamFrontier {
    written_seq: u64,
    written_bytes: u64,
    durable_seq: u64,
    sealed_seq: u64,
    error: Option<String>,
}

struct StreamId {
    key: Arc<str>,
    progress: Condvar,
    retired: OnceLock<StreamFrontier>,
}

/// A store owns a stream until drain/checkpoint completion. Dropping a store
/// also submits release through the existing writer, without blocking the caller.
pub(crate) struct NativeJournalStream {
    runtime: Arc<JournalRuntime>,
    stream: Option<Arc<StreamId>>,
}

#[derive(Eq, PartialEq)]
pub(crate) struct JournalSegment {
    pub(crate) start: u64,
    pub(crate) path: PathBuf,
}

impl NativeJournalStream {
    pub(crate) fn open_seeded(stream: String, seq: u64) -> Result<Self, String> {
        let handle = runtime().open(stream)?;
        handle.runtime.seed(&handle.id().key, seq)?;
        Ok(handle)
    }

    fn id(&self) -> &Arc<StreamId> {
        self.stream.as_ref().expect("open Watch journal stream")
    }

    pub(crate) fn owns(&self, ticket: &NativeJournalTicket) -> bool {
        Arc::ptr_eq(self.id(), &ticket.stream)
    }

    pub(crate) fn submit_task_append(
        &self,
        segment: Arc<JournalSegment>,
        seq: u64,
        operations: Arc<NativeWatchOperations>,
        durable: bool,
    ) -> io::Result<NativeJournalTicket> {
        self.runtime
            .submit_append(
                self.id(),
                segment,
                seq,
                JournalPayload::Task(operations),
                durable,
            )
            .map_err(io::Error::other)
    }

    pub(crate) fn submit_seal(
        &self,
        segment: Arc<JournalSegment>,
        boundary: u64,
    ) -> io::Result<NativeJournalTicket> {
        self.runtime
            .submit_seal(self.id(), segment, boundary)
            .map_err(io::Error::other)
    }

    pub(crate) fn request_flush(&self, seq: u64) -> io::Result<NativeJournalTicket> {
        self.runtime
            .request_flush(self.id(), seq)
            .map_err(io::Error::other)
    }

    pub(crate) fn append_catalog(
        &self,
        segment: Arc<JournalSegment>,
        seq: u64,
        value: crate::io::scratch::Blob,
    ) -> io::Result<u64> {
        let bytes = wal::framed_payload_bytes(value.len());
        self.runtime
            .submit_append(
                self.id(),
                segment,
                seq,
                JournalPayload::Catalog(value),
                false,
            )
            .map_err(io::Error::other)?
            .wait()?;
        Ok(bytes)
    }

    pub(crate) fn close(mut self) -> Result<(), String> {
        self.runtime
            .release(self.stream.take().expect("open Watch journal stream"))
    }
}

impl Drop for NativeJournalStream {
    fn drop(&mut self) {
        if let Some(stream) = self.stream.take() {
            let _ = self
                .runtime
                .writer_tx
                .send(WriterCommand::Release { stream, done: None });
        }
    }
}

impl NativeJournalTicket {
    pub(crate) fn wait(&self) -> std::io::Result<()> {
        self.wait_for(self.goal).map(|_| ()).map_err(io::Error::other)
    }

    pub(crate) fn requires_durability(&self) -> bool {
        matches!(self.goal, TicketGoal::Durable)
    }

    pub(crate) fn wait_append(&self, durable: Option<&Self>) -> io::Result<u64> {
        if !self.requires_durability() {
            if let Some(durable) = durable { durable.wait()?; }
        }
        self.wait_for(self.goal).map_err(io::Error::other)
    }

    // Each submitted append owns a distinct sequence. Only its owner may
    // register the async acknowledgement, including across a stream restart.
    pub(crate) async fn wait_durable_append(&mut self) -> io::Result<u64> {
        debug_assert!(self.requires_durability());
        let mut wait = DurableAppendWait { ticket: self, registered: false };
        std::future::poll_fn(|cx| {
            let ticket = &wait.ticket;
            let mut state = lock_state(&ticket.shared);
            let progress = state.progress(&ticket.stream, ticket.seq, TicketGoal::Durable);
            if progress.is_pending() {
                let stream = state.streams.get_mut(&ticket.stream.key).unwrap();
                stream.durable_waiters.entry(ticket.seq)
                    .and_modify(|wake| wake.clone_from(cx.waker())).or_insert_with(|| cx.waker().clone());
                wait.registered = true;
            } else {
                wait.registered = false;
            }
            progress
        }).await.map_err(io::Error::other)
    }
}

struct DurableAppendWait<'a> {
    ticket: &'a NativeJournalTicket,
    registered: bool,
}

impl Drop for DurableAppendWait<'_> {
    fn drop(&mut self) {
        if self.registered {
            let mut state = lock_state(&self.ticket.shared);
            if let Some(stream) = state.streams.get_mut(&self.ticket.stream.key)
                .filter(|stream| Arc::ptr_eq(&stream.id, &self.ticket.stream)) {
                stream.durable_waiters.remove(&self.ticket.seq);
            }
        }
    }
}

struct SegmentState {
    segment: Arc<JournalSegment>,
    file: Arc<TrackedFile>,
    last_seq: u64,
    sealed_end: Option<u64>,
}

struct StreamState {
    owners: usize,
    id: Arc<StreamId>,
    frontier: StreamFrontier,
    requested_seq: u64,
    flush_queued: bool,
    durable_waiters: BTreeMap<u64, Waker>,
    segments: BTreeMap<u64, SegmentState>,
    #[cfg(test)]
    write_calls: u64,
    #[cfg(test)]
    flush_calls: u64,
}

impl StreamState {
    fn new(key: Arc<str>) -> Self {
        Self {
            owners: 0,
            id: Arc::new(StreamId {
                key,
                progress: Condvar::new(),
                retired: OnceLock::new(),
            }),
            frontier: StreamFrontier::default(),
            requested_seq: 0,
            flush_queued: false,
            durable_waiters: BTreeMap::new(),
            segments: BTreeMap::new(),
            #[cfg(test)]
            write_calls: 0,
            #[cfg(test)]
            flush_calls: 0,
        }
    }

    fn flush_ready(&self) -> bool {
        self.frontier.error.is_none()
            && self.requested_seq > self.frontier.durable_seq
            && self.frontier.written_seq >= self.requested_seq
    }

    fn request_flush(&mut self, queue: &mut VecDeque<Weak<StreamId>>, shared: &Shared, target: u64) {
        self.requested_seq = self.requested_seq.max(target);
        if !self.flush_queued && self.flush_ready() {
            self.flush_queued = true;
            queue.push_back(Arc::downgrade(&self.id));
            if queue.len() == 1 { shared.flush_ready.notify_one(); }
        }
    }
}

#[derive(Default)]
struct RuntimeState {
    streams: HashMap<Arc<str>, StreamState>,
    // Coalesce by stream. A failed, retired incarnation cannot keep its
    // stream data alive or trigger work for the next owner of that key.
    flush_queue: VecDeque<Weak<StreamId>>,
}

struct Shared {
    state: Mutex<RuntimeState>,
    flush_ready: Condvar,
}

impl Shared {
    fn new() -> Self {
        Self {
            state: Mutex::new(RuntimeState::default()),
            flush_ready: Condvar::new(),
        }
    }
}

enum WriterCommand {
    Open {
        key: Arc<str>,
        done: mpsc::Sender<Arc<StreamId>>,
    },
    Release {
        stream: Arc<StreamId>,
        done: Option<mpsc::Sender<u64>>,
    },
    Append(AppendWorkItem),
    Seal {
        stream: Arc<StreamId>,
        segment: Arc<JournalSegment>,
        boundary: u64,
    },
}

struct JournalRuntime {
    shared: Arc<Shared>,
    writer_tx: mpsc::Sender<WriterCommand>,
}

impl JournalRuntime {
    fn open(self: &Arc<Self>, stream: String) -> Result<NativeJournalStream, String> {
        // Ownership admission shares the writer's ordering with Release. A
        // queued GC release cannot retire a newly opened incarnation, and a
        // failed old stream's queued appends are drained before reopening.
        let (tx, rx) = mpsc::channel();
        self.writer_tx
            .send(WriterCommand::Open {
                key: stream.into(),
                done: tx,
            })
            .map_err(|_| "native Watch journal writer is unavailable".to_string())?;
        let stream = rx
            .recv()
            .map_err(|_| "native Watch journal open barrier failed".to_string())?;
        Ok(NativeJournalStream {
            runtime: self.clone(),
            stream: Some(stream),
        })
    }

    fn release(&self, stream: Arc<StreamId>) -> Result<(), String> {
        let (tx, rx) = mpsc::channel();
        self.writer_tx
            .send(WriterCommand::Release {
                stream: stream.clone(),
                done: Some(tx),
            })
            .map_err(|_| "native Watch journal writer is unavailable".to_string())?;
        let target = rx
            .recv()
            .map_err(|_| "native Watch journal release barrier failed".to_string())?;
        // The flusher retires the last owner's stream under the same state
        // lock that publishes durability, so this also waits for retirement.
        self.shared.wait_for(&stream, target, TicketGoal::Durable).map(|_| ())
    }

    fn start() -> Arc<Self> {
        let shared = Arc::new(Shared::new());
        let (writer_tx, writer_rx) = mpsc::channel();
        let runtime = Arc::new(Self {
            shared: shared.clone(),
            writer_tx,
        });

        let writer_shared = shared.clone();
        thread::Builder::new()
            .name("sunpack-watch-journal-writer".to_string())
            .spawn(move || writer_loop(writer_shared, writer_rx))
            .expect("failed to start native Watch journal writer");

        thread::Builder::new()
            .name("sunpack-watch-journal-flusher".to_string())
            .spawn(move || flusher_loop(shared))
            .expect("failed to start native Watch journal flusher");

        runtime
    }

    fn submit_append(
        &self,
        stream: &Arc<StreamId>,
        segment: Arc<JournalSegment>,
        seq: u64,
        operations: JournalPayload,
        durable: bool,
    ) -> Result<NativeJournalTicket, String> {
        let goal = if durable {
            TicketGoal::Durable
        } else {
            TicketGoal::Written
        };
        let ticket = NativeJournalTicket::new(self.shared.clone(), stream.clone(), seq, goal);
        self.writer_tx
            .send(WriterCommand::Append(AppendWorkItem {
                stream: stream.clone(),
                segment,
                seq,
                operations,
                durable,
            }))
            .map_err(|_| "native Watch journal writer is unavailable".to_string())?;
        Ok(ticket)
    }

    fn submit_seal(
        &self,
        stream: &Arc<StreamId>,
        segment: Arc<JournalSegment>,
        boundary: u64,
    ) -> Result<NativeJournalTicket, String> {
        let ticket = NativeJournalTicket::new(
            self.shared.clone(),
            stream.clone(),
            boundary,
            TicketGoal::Sealed,
        );
        self.writer_tx
            .send(WriterCommand::Seal {
                stream: stream.clone(),
                segment,
                boundary,
            })
            .map_err(|_| "native Watch journal writer is unavailable".to_string())?;
        Ok(ticket)
    }

    fn request_flush(
        &self,
        stream: &Arc<StreamId>,
        target_seq: u64,
    ) -> Result<NativeJournalTicket, String> {
        let mut state = lock_state(&self.shared);
        let RuntimeState { streams, flush_queue } = &mut *state;
        let stream_state = streams
            .get_mut(stream.key.as_ref())
            .filter(|state| Arc::ptr_eq(&state.id, stream))
            .ok_or("Watch journal stream is unavailable")?;
        if target_seq > stream_state.requested_seq {
            stream_state.request_flush(flush_queue, &self.shared, target_seq);
        }
        Ok(NativeJournalTicket::new(
            self.shared.clone(),
            stream.clone(),
            target_seq,
            TicketGoal::Durable,
        ))
    }

    fn seed(&self, stream: &str, seq: u64) -> Result<(), String> {
        let mut state = lock_state(&self.shared);
        let stream_state = state
            .streams
            .get_mut(stream)
            .filter(|stream| stream.owners != 0)
            .ok_or("Watch journal stream is unavailable")?;
        if stream_state.frontier.written_bytes == 0 && stream_state.segments.is_empty() {
            stream_state.frontier.written_seq = stream_state.frontier.written_seq.max(seq);
            stream_state.frontier.durable_seq = stream_state.frontier.durable_seq.max(seq);
            stream_state.requested_seq = stream_state.requested_seq.max(stream_state.frontier.durable_seq);
        } else if seq > stream_state.frontier.written_seq {
            return Err(format!(
                "cannot seed active Watch journal stream to {seq} past written frontier {}",
                stream_state.frontier.written_seq
            ));
        }
        publish_frontier(state, stream);
        Ok(())
    }

}

static JOURNAL_RUNTIME: OnceLock<Arc<JournalRuntime>> = OnceLock::new();

fn runtime() -> &'static Arc<JournalRuntime> {
    JOURNAL_RUNTIME.get_or_init(JournalRuntime::start)
}

fn lock_state(shared: &Shared) -> MutexGuard<'_, RuntimeState> {
    shared
        .state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn fail_stream(shared: &Shared, stream: &str, error: impl Into<String>) {
    let mut state = lock_state(shared);
    if let Some(stream_state) = state.streams.get_mut(stream) {
        stream_state.frontier.error.get_or_insert_with(|| error.into());
    }
    publish_frontier(state, stream);
}

fn publish_frontier(mut state: MutexGuard<'_, RuntimeState>, key: &str) {
    let mut wakes = BTreeMap::new();
    if let Some(stream) = state.streams.get_mut(key) {
        let frontier = &stream.frontier;
        let retire = stream.owners == 0 && (frontier.error.is_some() || frontier.durable_seq >= frontier.written_seq);
        if !stream.durable_waiters.is_empty() {
            let through = if retire || frontier.error.is_some() { u64::MAX } else { frontier.durable_seq };
            if stream.durable_waiters.first_key_value().is_some_and(|(&seq, _)| seq <= through) {
                wakes = std::mem::take(&mut stream.durable_waiters);
                if wakes.last_key_value().is_some_and(|(&seq, _)| seq > through) {
                    stream.durable_waiters = wakes.split_off(&(through + 1));
                }
            }
        }
        stream.id.progress.notify_all();
        if retire {
            let stream = state.streams.remove(key).unwrap();
            // Tickets for this incarnation retain its final result across reopen.
            let _ = stream.id.retired.set(stream.frontier);
            crate::collections::trim_map(&mut state.streams);
        }
    }
    drop(state);
    for wake in wakes.into_values() { wake.wake(); }
}

fn open_segment(path: &Path, kind: Kind) -> io::Result<TrackedFile> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = TrackedFile::open_with(path, |options| {
        options.create(true).append(true).read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_SHARE_READ: u32 = 0x0000_0001;
            const FILE_SHARE_WRITE: u32 = 0x0000_0002;
            const FILE_SHARE_DELETE: u32 = 0x0000_0004;
            options.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
        }
    })?;
    let length = file.metadata()?.len();
    if length == 0 {
        file.write_all(&wal::file_header(kind))?;
    } else {
        let mut header = [0; 16];
        file.read_exact(&mut header)?;
        if header != wal::file_header(kind) {
            return Err(wal::invalid("unsupported binary WAL header"));
        }
    }
    Ok(file)
}

fn segment_file(
    shared: &Shared,
    stream: &str,
    descriptor: &Arc<JournalSegment>,
    kind: Kind,
) -> io::Result<Arc<TrackedFile>> {
    {
        let state = lock_state(shared);
        if let Some(segment) = state
            .streams
            .get(stream)
            .and_then(|stream_state| stream_state.segments.get(&descriptor.start))
        {
            if &segment.segment != descriptor {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Watch journal segment start was reused for a different path",
                ));
            }
            return Ok(segment.file.clone());
        }
    }

    let file = Arc::new(open_segment(&descriptor.path, kind)?);
    let mut state = lock_state(shared);
    let stream_state = state
        .streams
        .get_mut(stream)
        .ok_or_else(|| io::Error::other("Watch journal stream is unavailable"))?;
    // Only the writer inserts segments. The flusher can retire existing ones.
    stream_state.segments.insert(
        descriptor.start,
        SegmentState {
            segment: Arc::clone(descriptor),
            file: file.clone(),
            last_seq: 0,
            sealed_end: None,
        },
    );
    Ok(file)
}

enum JournalPayload {
    Task(Arc<NativeWatchOperations>),
    Catalog(crate::io::scratch::Blob),
}
impl JournalPayload {
    fn kind(&self) -> Kind {
        match self {
            Self::Task(_) => Kind::TaskWal,
            Self::Catalog(_) => Kind::CatalogWal,
        }
    }
}

struct AppendWorkItem {
    stream: Arc<StreamId>,
    segment: Arc<JournalSegment>,
    seq: u64,
    operations: JournalPayload,
    durable: bool,
}

fn write_append_batch(shared: &Shared, batch: &[AppendWorkItem]) -> io::Result<()> {
    let first = batch
        .first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty journal batch"))?;
    let mut previous = {
        let state = lock_state(shared);
        let stream = state
            .streams
            .get(first.stream.key.as_ref())
            .ok_or_else(|| io::Error::other("Watch journal stream is unavailable"))?;
        if stream.frontier.error.is_some() {
            return Ok(());
        }
        stream.frontier.written_seq
    };
    let mut payload = crate::io::scratch::Spool::default();
    let mut frame_buffer = Vec::new();
    let mut requested = 0;
    for item in batch {
        if previous.checked_add(1) != Some(item.seq) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "non-monotonic Watch journal sequence: written={previous}, got={}",
                    item.seq
                ),
            ));
        }
        if item.operations.kind() != first.operations.kind() {
            return Err(wal::invalid("mixed WAL types"));
        }
        match &item.operations {
            JournalPayload::Task(ops) => wal::append_frame(&mut payload, &mut frame_buffer, item.seq, |out| {
                rmp_serde::encode::write(out, ops.as_ref()).map_err(wal::invalid)
            })?,
            JournalPayload::Catalog(bytes) => wal::append_payload(&mut payload, item.seq, bytes)?,
        }
        if item.durable {
            requested = item.seq;
        }
        previous = item.seq;
    }

    let file = segment_file(
        shared,
        &first.stream.key,
        &first.segment,
        first.operations.kind(),
    )?;
    let written_bytes = payload.len()?;
    file.write_shared(&payload.finish()?)?;

    let mut state = lock_state(shared);
    let RuntimeState { streams, flush_queue } = &mut *state;
    let stream_state = streams
        .get_mut(first.stream.key.as_ref())
        .ok_or_else(|| io::Error::other("Watch journal stream is unavailable"))?;
    let last_seq = batch.last().expect("non-empty batch").seq;
    {
        let segment = stream_state
            .segments
            .get_mut(&first.segment.start)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "Watch journal segment disappeared")
            })?;
        segment.last_seq = last_seq;
    }
    stream_state.frontier.written_seq = last_seq;
    stream_state.frontier.written_bytes = stream_state.frontier.written_bytes.saturating_add(written_bytes);
    #[cfg(test)]
    {
        stream_state.write_calls += 1;
    }
    // A flush request may have arrived before its append was written.
    stream_state.request_flush(flush_queue, shared, requested);
    stream_state.id.progress.notify_all();
    Ok(())
}

fn writer_loop(shared: Arc<Shared>, rx: mpsc::Receiver<WriterCommand>) {
    let mut pending: Option<WriterCommand> = None;
    let mut batch = Vec::new();
    loop {
        let command = match pending.take() {
            Some(command) => command,
            None => match rx.recv() {
                Ok(command) => command,
                Err(_) => break,
            },
        };
        match command {
            WriterCommand::Open { key, done } => {
                let mut state = lock_state(&shared);
                let entry = state
                    .streams
                    .entry(key.clone())
                    .or_insert_with(|| StreamState::new(key));
                entry.owners += 1;
                let id = entry.id.clone();
                drop(state);
                let _ = done.send(id);
            }
            WriterCommand::Release { stream, done } => {
                let mut state = lock_state(&shared);
                let mut target = 0;
                let RuntimeState { streams, flush_queue } = &mut *state;
                if let Some(entry) = streams.get_mut(stream.key.as_ref()) {
                    target = entry.frontier.written_seq;
                    entry.request_flush(flush_queue, &shared, target);
                    entry.owners = entry.owners.saturating_sub(1);
                }
                publish_frontier(state, &stream.key);
                if let Some(done) = done {
                    let _ = done.send(target);
                }
            }
            WriterCommand::Append(first) => {
                batch.push(first);
                // Zero-wait opportunistic batching: once one append is ready,
                // consume only commands that are already queued for the same
                // stream/segment. Never sleep to manufacture a writer batch.
                while batch.len() < WRITER_BATCH_MAX_RECORDS {
                    match rx.try_recv() {
                        Ok(WriterCommand::Append(next))
                            if Arc::ptr_eq(&next.stream, &batch[0].stream)
                                && next.segment == batch[0].segment =>
                        {
                            batch.push(next);
                        }
                        Ok(other) => {
                            pending = Some(other);
                            break;
                        }
                        Err(mpsc::TryRecvError::Empty) => break,
                        Err(mpsc::TryRecvError::Disconnected) => break,
                    }
                }

                let batch_stream = &batch[0].stream.key;
                if let Err(error) = write_append_batch(&shared, &batch) {
                    fail_stream(
                        &shared,
                        batch_stream,
                        format!("native Watch journal append failed: {error}"),
                    );
                }
                batch.clear();
            }
            WriterCommand::Seal {
                stream,
                segment: sealed,
                boundary,
            } => {
                let mut state = lock_state(&shared);
                let RuntimeState { streams, flush_queue } = &mut *state;
                let Some(stream_state) = streams
                    .get_mut(stream.key.as_ref())
                    .filter(|stream| stream.frontier.error.is_none())
                else {
                    continue;
                };
                let frontier = &mut stream_state.frontier;
                if let Some(segment) = stream_state.segments.get_mut(&sealed.start) {
                    if segment.segment != sealed {
                        drop(state);
                        fail_stream(
                            &shared,
                            &stream.key,
                            "native Watch journal seal path did not match active segment",
                        );
                        continue;
                    }
                    segment.sealed_end = Some(boundary);
                    let required = segment.last_seq.max(boundary);
                    if required <= frontier.durable_seq {
                        stream_state.segments.remove(&sealed.start);
                        frontier.sealed_seq = frontier.sealed_seq.max(boundary);
                    } else {
                        stream_state.request_flush(flush_queue, &shared, required);
                        continue;
                    }
                } else if frontier.durable_seq >= boundary {
                    // A segment loaded from a previous process has no native handle;
                    // startup seeding already establishes that prefix as durable.
                    frontier.sealed_seq = frontier.sealed_seq.max(boundary);
                } else {
                    drop(state);
                    fail_stream(
                        &shared,
                        &stream.key,
                        format!(
                            "cannot seal unknown non-durable Watch journal segment through {boundary}"
                        ),
                    );
                    continue;
                }
                stream_state.id.progress.notify_all();
            }
        }
    }
}

struct FlushWork {
    stream: Arc<StreamId>,
    target: u64,
    files: Vec<Arc<TrackedFile>>,
}

fn close_ready_segments(stream: &mut StreamState) {
    let frontier = &mut stream.frontier;
    stream.segments.retain(|_, segment| {
        let ready = segment
            .sealed_end
            .filter(|&boundary| segment.last_seq.max(boundary) <= frontier.durable_seq);
        if let Some(boundary) = ready {
            frontier.sealed_seq = frontier.sealed_seq.max(boundary);
            return false;
        }
        true
    });
}

fn next_flush_work(shared: &Shared) -> FlushWork {
    let mut state = lock_state(shared);
    loop {
        if let Some(id) = state.flush_queue.pop_front() {
            if state.flush_queue.capacity() > 256 { crate::collections::trim_deque(&mut state.flush_queue); }
            let Some(id) = id.upgrade() else { continue; };
            let Some(stream) = state.streams.get_mut(&id.key)
                .filter(|stream| Arc::ptr_eq(&stream.id, &id)) else { continue; };
            // A new durable batch during fsync goes behind other ready
            // streams. The previous sync may already cover a queued request.
            stream.flush_queued = false;
            if !stream.flush_ready() { continue; }
            let frontier = &mut stream.frontier;
            let target = frontier.written_seq;
            // Coalesce the records already written through this snapshot.
            // Appends published during I/O have a higher sequence than target.
            let files: Vec<_> = stream
                .segments
                .values()
                .filter(|segment| segment.last_seq > frontier.durable_seq)
                .map(|segment| segment.file.clone())
                .collect();

            if files.is_empty() {
                frontier.durable_seq = frontier.durable_seq.max(target);
                close_ready_segments(stream);
                let key = Arc::clone(&stream.id.key);
                publish_frontier(state, &key);
                state = lock_state(shared);
                continue;
            }

            return FlushWork {
                stream: id,
                target,
                files,
            };
        }

        state = shared
            .flush_ready
            .wait(state)
            .unwrap_or_else(|poisoned| poisoned.into_inner());
    }
}

fn flusher_loop(shared: Arc<Shared>) {
    loop {
        let work = next_flush_work(&shared);
        let FlushWork {
            stream,
            target,
            files,
        } = work;
        #[cfg(test)]
        let flush_calls = files.len() as u64;
        let result = files.into_iter().try_for_each(|file| file.sync_all());

        let mut state = lock_state(&shared);
        let Some(stream_state) = state.streams.get_mut(stream.key.as_ref()) else {
            continue;
        };
        // A failed old stream may have been retired and reopened during fsync.
        if !Arc::ptr_eq(&stream_state.id, &stream) {
            continue;
        }
        if let Err(error) = result {
            stream_state
                .frontier
                .error
                .get_or_insert_with(|| format!("native Watch journal flush failed: {error}"));
            publish_frontier(state, &stream.key);
            continue;
        }
        #[cfg(test)]
        {
            stream_state.flush_calls += flush_calls;
        }
        stream_state.frontier.durable_seq = stream_state.frontier.durable_seq.max(target);
        close_ready_segments(stream_state);
        publish_frontier(state, &stream.key);
    }
}

#[cfg(test)]
#[path = "../tests/unit/watch_journal/tests.rs"]
mod tests;
