use crate::io::resource_lifecycle::TrackedFile;
use crate::wal::{self, Kind};
use crate::watch_store::NativeWatchOperations;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::io;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Condvar, LazyLock, Mutex, MutexGuard, OnceLock, Weak};
use std::task::{Poll, Waker};
use std::thread;

const WRITER_BATCH_MAX_RECORDS: usize = 64;

#[derive(Clone, Copy, Debug)]
enum TicketGoal {
    // A later ordinary write can follow a durable publication in one scope.
    Written { durable_through: u64 },
    Durable,
    Sealed,
}

pub(crate) struct NativeJournalTicket {
    stream: Arc<StreamId>,
    seq: u64,
    goal: TicketGoal,
}

impl RuntimeState {
    fn progress(&self, id: &Arc<StreamId>, seq: u64, goal: TicketGoal) -> Poll<Result<u64, String>> {
        let live = self.streams.get(id.key.as_ref()).filter(|stream| Arc::ptr_eq(&stream.id, id));
        let frontier = live.map(|stream| &stream.frontier).or_else(|| id.retired.get())
            .ok_or("Watch journal stream is unavailable")?;
        if let Some(error) = &frontier.error { return Poll::Ready(Err(error.clone())); }
        let reached = match goal {
            TicketGoal::Written { durable_through } =>
                frontier.written_seq >= seq && frontier.durable_seq >= durable_through,
            TicketGoal::Durable => frontier.durable_seq >= seq,
            TicketGoal::Sealed => frontier.sealed_seq >= seq,
        };
        if reached {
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
    stream: Option<Arc<StreamId>>,
}

#[derive(Eq, PartialEq)]
pub(crate) struct JournalSegment {
    pub(crate) start: u64,
    pub(crate) path: PathBuf,
}

impl NativeJournalStream {
    pub(crate) fn open(key: String, seq: u64) -> io::Result<Self> {
        // Initialize the recovered frontier in writer order, before admitting
        // any other opener or append for this incarnation.
        let (tx, rx) = mpsc::channel();
        WriterCommand::Open { key: key.into(), seq, done: tx }.send()?;
        let stream = rx.recv().map_err(|_| io::Error::other("native Watch journal open barrier failed"))??;
        Ok(Self { stream: Some(stream) })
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
        self.submit_append(segment, seq, JournalPayload::Task(operations), durable)
    }

    fn submit_append(
        &self, segment: Arc<JournalSegment>, seq: u64, operations: JournalPayload, durable: bool,
    ) -> io::Result<NativeJournalTicket> {
        let stream = self.id();
        WriterCommand::Append(AppendWorkItem {
            stream: Arc::clone(stream), segment, seq, operations, durable,
        }).send()?;
        let goal = if durable { TicketGoal::Durable } else { TicketGoal::Written { durable_through: 0 } };
        Ok(NativeJournalTicket { stream: Arc::clone(stream), seq, goal })
    }

    pub(crate) fn submit_seal(
        &self,
        segment: Arc<JournalSegment>,
        boundary: u64,
    ) -> io::Result<NativeJournalTicket> {
        let stream = self.id();
        WriterCommand::Seal { stream: Arc::clone(stream), segment, boundary }.send()?;
        Ok(NativeJournalTicket { stream: Arc::clone(stream), seq: boundary, goal: TicketGoal::Sealed })
    }

    pub(crate) fn request_flush(&self, seq: u64) -> io::Result<NativeJournalTicket> {
        let stream = self.id();
        let mut state = lock_state(&SHARED);
        let RuntimeState { streams, flush_queue } = &mut *state;
        let current = streams.get_mut(&stream.key).filter(|current| Arc::ptr_eq(&current.id, stream))
            .ok_or_else(|| io::Error::other("Watch journal stream is unavailable"))?;
        if seq > current.requested_seq {
            current.request_flush(flush_queue, &SHARED, seq);
        }
        Ok(NativeJournalTicket { stream: Arc::clone(stream), seq, goal: TicketGoal::Durable })
    }

    pub(crate) fn append_catalog(
        &self,
        segment: Arc<JournalSegment>,
        seq: u64,
        value: crate::io::scratch::Blob,
    ) -> io::Result<u64> {
        let bytes = wal::framed_payload_bytes(value.len());
        self.submit_append(segment, seq, JournalPayload::Catalog(value), false)?.wait()?;
        Ok(bytes)
    }

    pub(crate) fn close(mut self) -> io::Result<()> {
        let stream = self.stream.take().expect("open Watch journal stream");
        let (tx, rx) = mpsc::channel();
        WriterCommand::Release { stream: Arc::clone(&stream), done: Some(tx) }.send()?;
        let seq = rx.recv().map_err(|_| io::Error::other("native Watch journal release barrier failed"))?;
        // The final owner's retirement and durable frontier are published together.
        NativeJournalTicket { stream, seq, goal: TicketGoal::Durable }.wait().map(|_| ())
    }
}

impl Drop for NativeJournalStream {
    fn drop(&mut self) {
        if let Some(stream) = self.stream.take() {
            let _ = WriterCommand::Release { stream, done: None }.send();
        }
    }
}

impl NativeJournalTicket {
    pub(crate) fn durable_through(&self) -> u64 {
        match self.goal {
            TicketGoal::Written { durable_through } => durable_through,
            TicketGoal::Durable | TicketGoal::Sealed => self.seq,
        }
    }

    pub(crate) fn defer(self, pending: &mut Option<Self>) {
        let mut next = self;
        if let (TicketGoal::Written { durable_through }, Some(previous)) = (&mut next.goal, pending.as_ref()) {
            // Suspension drains the old stream. Never transfer its sequence
            // numbers to a new stream that happens to have the same path.
            if Arc::ptr_eq(&previous.stream, &next.stream) {
                *durable_through = previous.durable_through();
            }
        }
        *pending = Some(next);
    }

    pub(crate) fn wait(&self) -> io::Result<u64> {
        let mut state = lock_state(&SHARED);
        loop {
            if let Poll::Ready(result) = state.progress(&self.stream, self.seq, self.goal) {
                return result.map_err(io::Error::other);
            }
            state = self.stream.progress.wait(state).unwrap_or_else(|error| error.into_inner());
        }
    }

    // Each submitted append owns a distinct sequence. Only its owner may
    // register the async acknowledgement, including across a stream restart.
    pub(crate) async fn wait_durable_append(&mut self) -> io::Result<u64> {
        debug_assert!(matches!(self.goal, TicketGoal::Durable));
        let mut wait = DurableAppendWait { ticket: self, registered: false };
        std::future::poll_fn(|cx| {
            let ticket = &wait.ticket;
            let mut state = lock_state(&SHARED);
            let progress = state.progress(&ticket.stream, ticket.seq, ticket.goal);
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
            let mut state = lock_state(&SHARED);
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
    write_batches: u64,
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
            write_batches: 0,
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

#[derive(Default)]
struct Shared {
    state: Mutex<RuntimeState>,
    flush_ready: Condvar,
}

// All journal streams use one process-wide writer and flusher. The stream
// identity is enough to resolve a ticket, even after the last owner closes.
static SHARED: LazyLock<Shared> = LazyLock::new(Shared::default);

enum WriterCommand {
    Open {
        key: Arc<str>,
        seq: u64,
        done: mpsc::Sender<io::Result<Arc<StreamId>>>,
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

impl WriterCommand {
    fn send(self) -> io::Result<()> {
        static WRITER: LazyLock<mpsc::Sender<WriterCommand>> = LazyLock::new(|| {
            let (tx, rx) = mpsc::channel();
            thread::Builder::new()
                .name("sunpack-watch-journal-writer".to_string())
                .spawn(move || writer_loop(&SHARED, rx))
                .expect("failed to start native Watch journal writer");
            thread::Builder::new()
                .name("sunpack-watch-journal-flusher".to_string())
                .spawn(|| flusher_loop(&SHARED))
                .expect("failed to start native Watch journal flusher");
            tx
        });
        WRITER.send(self).map_err(|_| io::Error::other("native Watch journal writer is unavailable"))
    }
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
    let file = segment_file(shared, &first.stream.key, &first.segment, first.operations.kind())?;
    let mut output = &**file;
    let mut buffer = Vec::new();
    let mut writer = wal::FrameWriter::new(&mut output, &mut buffer);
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
        writer.append(item.seq, |out| match &item.operations {
            JournalPayload::Task(ops) => ops.encode(out),
            JournalPayload::Catalog(bytes) => out.write_all(bytes),
        })?;
        if item.durable {
            requested = item.seq;
        }
        previous = item.seq;
    }

    let written_bytes = writer.finish()?;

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
        stream_state.write_batches += 1;
    }
    // A flush request may have arrived before its append was written.
    stream_state.request_flush(flush_queue, shared, requested);
    stream_state.id.progress.notify_all();
    Ok(())
}

fn writer_loop(shared: &Shared, rx: mpsc::Receiver<WriterCommand>) {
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
            WriterCommand::Open { key, seq, done } => {
                let mut state = lock_state(shared);
                let entry = state.streams.entry(Arc::clone(&key)).or_insert_with(|| StreamState::new(key));
                let written = entry.frontier.written_seq;
                if seq > written && (entry.frontier.written_bytes != 0 || !entry.segments.is_empty()) {
                    drop(state);
                    let _ = done.send(Err(io::Error::other(format!(
                        "cannot seed active Watch journal stream to {seq} past written frontier {written}"
                    ))));
                    continue;
                }
                entry.owners += 1;
                let id = Arc::clone(&entry.id);
                if seq > written {
                    entry.frontier.written_seq = seq;
                    entry.frontier.durable_seq = seq;
                    entry.requested_seq = entry.requested_seq.max(seq);
                    publish_frontier(state, &id.key);
                } else {
                    drop(state);
                }
                let _ = done.send(Ok(id));
            }
            WriterCommand::Release { stream, done } => {
                let mut state = lock_state(shared);
                let mut target = 0;
                let RuntimeState { streams, flush_queue } = &mut *state;
                if let Some(entry) = streams.get_mut(stream.key.as_ref()) {
                    target = entry.frontier.written_seq;
                    entry.request_flush(flush_queue, shared, target);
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
                if let Err(error) = write_append_batch(shared, &batch) {
                    fail_stream(
                        shared,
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
                let mut state = lock_state(shared);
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
                            shared,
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
                        stream_state.request_flush(flush_queue, shared, required);
                        continue;
                    }
                } else if frontier.durable_seq >= boundary {
                    // A segment loaded from a previous process has no native handle;
                    // startup seeding already establishes that prefix as durable.
                    frontier.sealed_seq = frontier.sealed_seq.max(boundary);
                } else {
                    drop(state);
                    fail_stream(
                        shared,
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

fn next_flush_work(shared: &Shared, files: &mut Vec<Arc<TrackedFile>>) -> (Arc<StreamId>, u64) {
    debug_assert!(files.is_empty());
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
            files.extend(stream
                .segments
                .values()
                .filter(|segment| segment.last_seq > frontier.durable_seq)
                .map(|segment| Arc::clone(&segment.file)));

            if files.is_empty() {
                frontier.durable_seq = frontier.durable_seq.max(target);
                close_ready_segments(stream);
                publish_frontier(state, &id.key);
                state = lock_state(shared);
                continue;
            }

            return (id, target);
        }

        state = shared
            .flush_ready
            .wait(state)
            .unwrap_or_else(|poisoned| poisoned.into_inner());
    }
}

fn flusher_loop(shared: &Shared) {
    let mut files = Vec::new();
    loop {
        let (stream, target) = next_flush_work(shared, &mut files);
        #[cfg(test)]
        let flush_calls = files.len() as u64;
        // Drop every file before publishing durability, including on a failed sync.
        let result = files.drain(..).try_for_each(|file| file.sync_all());
        if files.capacity() > 256 { crate::collections::trim_vec(&mut files); }

        let mut state = lock_state(shared);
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
