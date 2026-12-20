//! Scoped callers and owned background requests share one task state machine.
//! Async control stays outside host capacity; explicit blocking stages enter Rayon.

use super::{Cancellation, Origin};
use crate::io::resource_lifecycle::IdleRayonPool;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::future::{poll_fn, Future};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::task::{Context, Poll, Wake, Waker};

/// Serializes async lifecycle transitions without blocking the shared control driver.
pub(crate) struct AsyncGate(Mutex<GateState>);
pub(crate) struct AsyncGateGuard<'a>(&'a AsyncGate);

struct GateState {
    locked: bool,
    next: u64,
    waiters: BTreeMap<u64, Waker>,
}

struct GateWait<'a> {
    gate: &'a AsyncGate,
    ticket: Option<u64>,
}

impl AsyncGate {
    pub(crate) const fn new() -> Self {
        Self(Mutex::new(GateState { locked: false, next: 0, waiters: BTreeMap::new() }))
    }

    pub(crate) async fn lock(&self) -> AsyncGateGuard<'_> {
        let mut wait = GateWait { gate: self, ticket: None };
        poll_fn(|cx| {
            let mut state = self.0.lock().unwrap();
            let front = state.waiters.first_key_value().map(|(&ticket, _)| ticket);
            if !state.locked && front == wait.ticket {
                state.locked = true;
                let waker = wait.ticket.take().and_then(|ticket| state.waiters.remove(&ticket));
                drop(state);
                let guard = AsyncGateGuard(self);
                drop(waker);
                return Poll::Ready(guard);
            }
            if let Some(ticket) = wait.ticket {
                state.waiters.get_mut(&ticket).unwrap().clone_from(cx.waker());
            } else {
                let ticket = state.next;
                state.next += 1;
                state.waiters.insert(ticket, cx.waker().clone());
                wait.ticket = Some(ticket);
            }
            Poll::Pending
        }).await
    }
}

impl Default for AsyncGate {
    fn default() -> Self { Self::new() }
}

impl Drop for GateWait<'_> {
    fn drop(&mut self) {
        let Some(ticket) = self.ticket else { return; };
        let mut state = self.gate.0.lock().unwrap();
        let handoff = !state.locked && state.waiters.first_key_value().is_some_and(|(&first, _)| first == ticket);
        let removed = state.waiters.remove(&ticket);
        let next = if handoff { state.waiters.first_key_value().map(|(_, waker)| waker.clone()) } else { None };
        drop(state);
        drop(removed);
        if let Some(waker) = next { waker.wake(); }
    }
}

impl Drop for AsyncGateGuard<'_> {
    fn drop(&mut self) {
        let mut state = self.0.0.lock().unwrap();
        state.locked = false;
        let next = state.waiters.first_key_value().map(|(_, waker)| waker.clone());
        drop(state);
        if let Some(waker) = next { waker.wake(); }
    }
}

/// Synchronous callers may await the same wakeable operation without creating
/// another service thread. Background requests use the Future directly.
pub(crate) fn block_on<F: Future>(future: F) -> F::Output {
    struct ThreadWake(std::thread::Thread);
    impl Wake for ThreadWake {
        fn wake(self: Arc<Self>) { self.0.unpark(); }
        fn wake_by_ref(self: &Arc<Self>) { self.0.unpark(); }
    }
    let wake = Waker::from(Arc::new(ThreadWake(std::thread::current())));
    let mut future = std::pin::pin!(future);
    loop {
        match future.as_mut().poll(&mut Context::from_waker(&wake)) {
            Poll::Ready(value) => return value,
            Poll::Pending => std::thread::park(),
        }
    }
}

pub(crate) const MAX_PENDING_JOBS: usize = 4096;

pub(crate) struct Scheduler {
    capacity: usize,
    next_id: AtomicU64,
    pool: IdleRayonPool,
    state: Mutex<Admission>,
    driver: OnceLock<mpsc::Sender<DriverEvent>>,
    initialize: Mutex<()>,
    #[cfg(test)]
    pub(super) fail_pool: AtomicUsize,
    #[cfg(test)]
    pub(super) fail_driver: AtomicBool,
}

#[derive(Default)]
struct Admission {
    active: usize,
    limit: Option<usize>,
    pending: usize,
    sequence: u64,
    waiting: VecDeque<(u64, Origin, Grant)>,
    foreground: Queue,
    watch: Queue,
}

#[derive(Default)]
struct Queue {
    order: BTreeMap<u64, u64>,
    requests: HashMap<u64, (u64, StageQueue)>,
}

struct Grant {
    id: usize,
    tx: Signals,
    priority: usize,
    sequence: u64,
}

impl Grant {
    fn send(self, scheduler: &Arc<Scheduler>) -> bool {
        let slot = Slot(Some(Arc::clone(scheduler)));
        match self.tx.send(Signal::Granted(self.id, slot)) {
            Ok(()) => true,
            Err(mpsc::SendError(Signal::Granted(_, mut slot))) => {
                // The request unwound. Pass the slot on without recursively
                // dropping the rest of the disconnected request's grants.
                slot.0.take();
                false
            }
            Err(_) => unreachable!(),
        }
    }
}

#[derive(Default)]
struct StageQueue([VecDeque<Grant>; 6]);
impl StageQueue {
    fn push(&mut self, grant: Grant) { self.0[grant.priority].push_back(grant); }
    fn is_empty(&self) -> bool { self.0.iter().all(VecDeque::is_empty) }
    fn pop(&mut self, sequence: u64) -> Grant {
        let priority = self.0.iter().enumerate().filter_map(|(priority, bucket)| {
            bucket.front().map(|grant| (priority, priority as u64 * 10 + (sequence - grant.sequence) / 32, grant.sequence))
        }).max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.2.cmp(&a.2))).unwrap().0;
        let bucket = &mut self.0[priority];
        let grant = bucket.pop_front().unwrap();
        if bucket.capacity() > 256 { crate::collections::trim_deque(bucket); }
        grant
    }
    fn remove(&mut self, id: usize) -> bool {
        for bucket in &mut self.0 {
            if let Some(index) = bucket.iter().position(|grant| grant.id == id) {
                bucket.remove(index);
                if bucket.capacity() > 256 { crate::collections::trim_deque(bucket); }
                return true;
            }
        }
        false
    }
}

fn stage_priority(stage: &str) -> usize {
    if stage.contains("background") { 0 }
    else if ["cancel", "close", "cleanup"].iter().any(|word| stage.contains(word)) { 5 }
    else if ["commit", "postprocess", "promotion"].iter().any(|word| stage.contains(word)) { 4 }
    else if ["verify", "continuation"].iter().any(|word| stage.contains(word)) { 3 }
    else if ["preflight", "admission", "plan"].iter().any(|word| stage.contains(word)) { 2 }
    else { 1 }
}

impl Queue {
    fn push(&mut self, request: u64, grant: Grant) {
        let (_, tasks) = self.requests.entry(request).or_insert_with(|| {
            self.order.insert(grant.sequence, request);
            (grant.sequence, StageQueue::default())
        });
        tasks.push(grant);
    }
    fn pop(&mut self, sequence: u64) -> Option<Grant> {
        // Keep the first batch at the head until its ready stages drain.
        let (&position, &request) = self.order.first_key_value()?;
        let (_, tasks) = self.requests.get_mut(&request).unwrap();
        let grant = tasks.pop(sequence);
        if tasks.is_empty() {
            self.requests.remove(&request);
            self.order.remove(&position);
            crate::collections::trim_map(&mut self.requests);
        }
        Some(grant)
    }
    fn remove(&mut self, request: u64, id: usize) -> bool {
        let Some((position, tasks)) = self.requests.get_mut(&request) else { return false };
        let removed = tasks.remove(id);
        if tasks.is_empty() {
            self.order.remove(position);
            self.requests.remove(&request);
            crate::collections::trim_map(&mut self.requests);
        }
        removed
    }
}

impl Admission {
    fn has_queued_work(&self) -> bool {
        self.pending != self.active || !self.waiting.is_empty()
    }

    fn queue(&mut self, request: u64, origin: Origin, mut grant: Grant) {
        self.sequence += 1;
        grant.sequence = self.sequence;
        self.pending += 1;
        match origin { Origin::Foreground => &mut self.foreground, Origin::Watch => &mut self.watch }.push(request, grant);
    }
    fn promote_waiters(&mut self, limit: usize) {
        while self.pending < limit {
            let Some((request, origin, grant)) = self.waiting.pop_front() else { break };
            self.queue(request, origin, grant);
        }
        crate::collections::trim_deque(&mut self.waiting);
    }
    fn pop(&mut self) -> Option<Grant> {
        self.foreground.pop(self.sequence).or_else(|| self.watch.pop(self.sequence))
    }
}

struct Slot(Option<Arc<Scheduler>>);

impl Drop for Slot {
    fn drop(&mut self) {
        if let Some(scheduler) = self.0.take() {
            scheduler.release();
        }
    }
}

impl Scheduler {
    pub(crate) fn new() -> Arc<Self> {
        Self::with_capacity(crate::core::available_parallelism())
    }

    fn with_capacity(capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            capacity,
            next_id: AtomicU64::new(1),
            pool: IdleRayonPool::new(),
            state: Mutex::default(),
            driver: OnceLock::new(),
            initialize: Mutex::new(()),
            #[cfg(test)]
            fail_pool: AtomicUsize::new(0),
            #[cfg(test)]
            fail_driver: AtomicBool::new(false),
        })
    }

    fn pool(&self) -> io::Result<Arc<rayon::ThreadPool>> {
        self.pool.acquire_with(|| {
            #[cfg(test)]
            {
                let mut left = self.fail_pool.load(Ordering::Relaxed);
                while left != 0 {
                    match self.fail_pool.compare_exchange_weak(left, left - 1, Ordering::Relaxed, Ordering::Relaxed) {
                        Ok(_) => return Err(io::Error::other("injected stage thread creation failure")),
                        Err(current) => left = current,
                    }
                }
            }
            let threads = self.capacity.min(crate::core::available_parallelism());
            rayon::ThreadPoolBuilder::new().num_threads(threads)
                .thread_name(|id| format!("sunpack-stage-{id}"))
                .build().map(Some).map_err(io::Error::other)
        }).map(|pool| pool.expect("stage pool is required"))
    }

    pub(crate) fn clear_idle_pool(&self) {
        self.pool.clear();
    }

    pub(crate) fn pool_retained(&self) -> bool {
        self.pool.is_retained()
    }

    pub(crate) fn prepare_submit(self: &Arc<Self>) -> io::Result<PreparedSubmit<'_>> {
        if self.driver.get().is_none() {
            let _initialize = self.initialize.lock().unwrap();
            if self.driver.get().is_none() {
                #[cfg(test)]
                if self.fail_driver.swap(false, Ordering::Relaxed) { return Err(io::Error::other("injected driver thread creation failure")); }
                let (tx, rx) = mpsc::channel();
                std::thread::Builder::new().name("sunpack-request-driver".into())
                    .spawn(move || drive_owned(rx))?;
                let _ = self.driver.set(tx);
            }
        }
        Ok(PreparedSubmit(self))
    }

    pub(crate) fn next_id(&self) -> u64 { self.next_id.fetch_add(1, Ordering::Relaxed) }

    fn acquire_or_queue(
        self: &Arc<Self>, request: u64, origin: Origin, id: usize, tx: &Signals, stage: &str,
    ) -> Option<Slot> {
        let mut state = self.state.lock().unwrap();
        let spare = state.active < state.limit.unwrap_or(self.capacity);
        if spare && !state.has_queued_work() {
            // With no older work, hand the slot straight to the request
            // driver. Queueing would allocate a bucket and send it back to
            // the same driver as a Granted signal.
            state.sequence += 1;
            state.active += 1;
            state.pending += 1;
            return Some(Slot(Some(Arc::clone(self))));
        }
        let grant = Grant { id, tx: tx.clone(), priority: stage_priority(stage), sequence: 0 };
        if state.pending == MAX_PENDING_JOBS.max(self.capacity) {
            state.waiting.push_back((request, origin, grant));
            return None;
        }
        state.queue(request, origin, grant);
        // A slot release or a capacity increase dispatches pending work.
        // Saturated submissions need only acquire the admission lock once.
        if spare {
            drop(state);
            self.dispatch();
        }
        None
    }

    /// main's worker handshake can change admission only within the original
    /// finite executor ceiling; already executing work is never preempted.
    pub(super) fn configure_capacity(self: &Arc<Self>, value: usize) {
        let value = value.max(1).min(self.capacity);
        let grew = {
            let mut state = self.state.lock().unwrap();
            let previous = state.limit.unwrap_or(self.capacity);
            state.limit = Some(value);
            value > previous
        };
        if grew { self.dispatch(); }
    }

    fn dispatch(self: &Arc<Self>) {
        loop {
            let grant = {
                let mut state = self.state.lock().unwrap();
                state.promote_waiters(MAX_PENDING_JOBS.max(self.capacity));
                if state.active >= state.limit.unwrap_or(self.capacity) { return; }
                let Some(grant) = state.pop() else { return };
                state.active += 1;
                grant
            };
            if !grant.send(self) {
                let mut state = self.state.lock().unwrap();
                state.active -= 1;
                state.pending -= 1;
            }
        }
    }

    fn withdraw(&self, request: u64, origin: Origin, id: usize) -> bool {
        let mut state = self.state.lock().unwrap();
        let queue = match origin { Origin::Foreground => &mut state.foreground, Origin::Watch => &mut state.watch };
        if queue.remove(request, id) {
            state.pending -= 1;
            state.promote_waiters(MAX_PENDING_JOBS.max(self.capacity));
            return true;
        }
        if let Some(index) = state.waiting.iter().position(|(owner, _, grant)| *owner == request && grant.id == id) {
            state.waiting.remove(index);
            crate::collections::trim_deque(&mut state.waiting);
            return true;
        }
        false
    }

    fn release(self: &Arc<Self>) {
        let has_queued_work = {
            let mut state = self.state.lock().unwrap();
            state.active -= 1;
            state.pending -= 1;
            state.has_queued_work()
        };
        if has_queued_work {
            self.dispatch();
        }
    }

    pub(super) fn run<'a, T: Send + 'a>(
        self: &Arc<Self>,
        request: u64,
        origin: Origin,
        cancel: &Cancellation,
        run: impl FnOnce(Spawner<'a>) -> Task<'a, T>,
    ) -> T {
        let (tx, ready) = mpsc::channel();
        let (spawner, mut state) = RequestState::new(self, request, origin, cancel.clone(), Signals::Scoped(tx));
        let mut result = spawner.spawn(run(spawner.clone()));
        // Poll lightweight roots on the caller until real stage work is admitted.
        let first = loop {
            let Ok(signal) = ready.recv() else { break None; };
            if let Some(job) = state.handle(signal) {
                if job.slot.is_some() {
                    match self.pool() {
                        Ok(pool) => break Some((job, pool)),
                        Err(error) => job.fail_stage(error),
                    }
                } else { job.poll(); }
            }
            if state.finished() { break None; }
        };
        if let Some((first, pool)) = first { pool.in_place_scope(|scope| {
            scope.spawn(move |_| first.poll());
            while let Ok(signal) = ready.recv() {
                if let Some(job) = state.handle(signal) {
                    if job.slot.is_some() { scope.spawn(move |_| job.poll()); }
                    else { job.poll(); }
                }
                if state.finished() { break; }
            }
        });
        }
        result.take().expect("root poll produced a result")
    }

    /// Suspended owned requests share one wake-driven driver. Blocking stages
    /// share admission with scoped callers; no request owns an OS thread.
    fn submit_ready<T: Send + 'static>(
        self: &Arc<Self>,
        request: u64,
        origin: Origin,
        cancel: &Cancellation,
        run: impl FnOnce(Spawner<'static>) -> Task<'static, T>,
    ) -> Join<T> {
        let driver = self.driver.get().expect("prepared driver").clone();
        let (spawner, state) = RequestState::new(self, request, origin, cancel.clone(), Signals::Owned(request, driver.clone()));
        let result = spawner.enqueue(run(spawner.clone()));
        let completed = Arc::new(Completion::default());
        let reply = Arc::clone(&completed);
        let finish = Box::new(move || {
            let value = result.0.state.lock().unwrap().0.take().expect("root poll produced a result");
            reply.complete(value);
        });
        assert!(driver.send(DriverEvent::Start(Box::new((state, finish)))).is_ok());
        Join(completed)
    }
}

#[derive(Clone)]
enum Signals {
    Scoped(mpsc::Sender<Signal>),
    Owned(u64, mpsc::Sender<DriverEvent>),
}

impl Signals {
    fn send(&self, signal: Signal) -> Result<(), mpsc::SendError<Signal>> {
        match self {
            Self::Scoped(tx) => tx.send(signal),
            Self::Owned(request, driver) => driver.send(DriverEvent::Signal(*request, signal)).map_err(|error| {
                let DriverEvent::Signal(_, signal) = error.0 else { unreachable!() };
                mpsc::SendError(signal)
            }),
        }
    }
}

type Finish = Box<dyn FnOnce() + Send>;
enum DriverEvent {
    Start(Box<(RequestState<'static>, Finish)>),
    Signal(u64, Signal),
}

fn drive_owned(rx: mpsc::Receiver<DriverEvent>) {
    let mut requests = HashMap::new();
    while let Ok(event) = rx.recv() {
        let (request, signal) = match event {
            DriverEvent::Start(start) => {
                let id = start.0.request;
                assert!(requests.insert(id, start).is_none());
                (id, None)
            }
            DriverEvent::Signal(id, signal) => (id, Some(signal)),
        };
        let Some(entry) = requests.get_mut(&request) else { continue };
        let state = &mut entry.0;
        if let Some(signal) = signal {
            if let Some(job) = state.handle(signal) { dispatch_owned(state, job); }
        } else {
            // Register the root and any children spawned during construction
            // before polling. Their Spawned signals may have preceded Start.
            while let Ok(future) = state.rx.try_recv() { state.register(future); }
            for id in 0..state.next_id {
                let job = state.job(id, None);
                dispatch_owned(state, job);
            }
        }
        if state.finished() {
            let (_, finish) = *requests.remove(&request).unwrap();
            crate::collections::trim_map(&mut requests);
            finish();
        }
    }
}

fn dispatch_owned(state: &RequestState<'static>, job: PollJob<'static>) {
    if job.slot.is_some() {
        match state.scheduler.pool() {
            Ok(pool) => {
                let active = Arc::clone(&pool);
                pool.spawn(move || {
                    let _pool = active;
                    job.poll();
                });
            }
            Err(error) => job.fail_stage(error),
        }
    } else { job.poll(); }
}

pub(crate) struct PreparedSubmit<'a>(&'a Arc<Scheduler>);
impl PreparedSubmit<'_> {
    pub(crate) fn submit<T: Send + 'static>(self, request: u64, origin: Origin,
        cancel: &Cancellation, run: impl FnOnce(Spawner<'static>) -> Task<'static, T>) -> Join<T> {
        self.0.submit_ready(request, origin, cancel, run)
    }
}
#[cfg(test)]
impl Scheduler {
    pub(crate) fn submit<T: Send + 'static>(self: &Arc<Self>, request: u64, origin: Origin,
        cancel: &Cancellation, run: impl FnOnce(Spawner<'static>) -> Task<'static, T>) -> Join<T> {
        self.prepare_submit().unwrap().submit(request, origin, cancel, run)
    }
}

struct RequestState<'a> {
    scheduler: Arc<Scheduler>,
    request: u64,
    origin: Origin,
    cancel: Cancellation,
    rx: mpsc::Receiver<Task<'a, ()>>,
    signals: Signals,
    tasks: HashMap<usize, TaskState<'a>>,
    next_id: usize,
}

impl<'a> RequestState<'a> {
    fn new(scheduler: &Arc<Scheduler>, request: u64, origin: Origin,
        cancel: Cancellation, signals: Signals,
    ) -> (Spawner<'a>, Self) {
        let (tx, rx) = mpsc::channel();
        let spawner = Spawner {
            tx, signals: signals.clone(), cancel: cancel.clone(),
            consumers: Arc::new(AtomicUsize::new(MAX_PENDING_JOBS.max(scheduler.capacity))),
        };
        (spawner, Self { scheduler: Arc::clone(scheduler), request, origin, cancel,
            rx, signals, tasks: HashMap::new(), next_id: 0 })
    }

    fn finished(&self) -> bool { self.next_id != 0 && self.tasks.is_empty() }

    fn register(&mut self, future: Task<'a, ()>) -> usize {
        let id = self.next_id;
        self.next_id += 1;
        let wake = Arc::new(TaskWake { id, pending: AtomicBool::new(false), tx: self.signals.clone() });
        self.tasks.insert(id, TaskState { wake,
            future: Arc::new(Mutex::new(Some(future))), status: Status::Parked });
        id
    }

    fn job(&mut self, id: usize, slot: Option<Slot>) -> PollJob<'a> {
        let task = self.tasks.get_mut(&id).unwrap();
        let cancel = match std::mem::replace(&mut task.status, Status::Running { notified: false }) {
            Status::Queued { cancel, .. } => cancel,
            _ => self.cancel.clone(),
        };
        PollJob { slot, wake: Arc::clone(&task.wake), parked: Arc::clone(&task.future),
            failure: None, cancel }
    }

    fn handle(&mut self, signal: Signal) -> Option<PollJob<'a>> {
        match signal {
            Signal::Spawned => {
                // A spawn racing Start may already have been registered.
                let future = self.rx.try_recv().ok()?;
                let id = self.register(future);
                return Some(self.job(id, None));
            }
            Signal::Wake(id) => {
                if let Some(task) = self.tasks.get_mut(&id) {
                    task.wake.pending.store(false, Ordering::Release);
                    match &mut task.status {
                        Status::Parked => return Some(self.job(id, None)),
                        Status::Running { notified } => *notified = true,
                        Status::Queued { cancel, .. } => {
                            if cancel.cancelled() && self.scheduler.withdraw(self.request, self.origin, id) {
                                return Some(self.job(id, None));
                            }
                        }
                    }
                }
            }
            Signal::Granted(id, slot) => {
                // Dispatch owns the grant once it leaves the queue. Cancellation
                // before its first poll still skips the operation in stage().
                return Some(self.job(id, Some(slot)));
            }
            Signal::Parked(id, Some(StageIntent { name, cancel })) => {
                let cancelled = cancel.cancelled();
                let slot = if cancelled { None } else {
                    self.scheduler.acquire_or_queue(self.request, self.origin, id, &self.signals, name)
                };
                let task = self.tasks.get_mut(&id).unwrap();
                // Only a queued stage needs a cancellation wake. subscribe also
                // wakes if cancellation raced with admission.
                let queued = !cancelled && slot.is_none();
                let subscription = if queued {
                    let wake = Arc::clone(&task.wake);
                    cancel.subscribe(move || wake.wake_by_ref())
                } else { None };
                task.status = Status::Queued { cancel, _subscription: subscription };
                if !queued { return Some(self.job(id, slot)); }
            }
            Signal::Parked(id, None) => {
                let task = self.tasks.get_mut(&id).unwrap();
                if matches!(task.status, Status::Running { notified: true }) {
                    return Some(self.job(id, None));
                } else { task.status = Status::Parked; }
            }
            Signal::Done(id) => {
                self.tasks.remove(&id);
                crate::collections::trim_map(&mut self.tasks);
            }
        }
        None
    }

}

struct PollJob<'a> {
    slot: Option<Slot>,
    wake: Arc<TaskWake>,
    parked: Arc<Mutex<Option<Task<'a, ()>>>>,
    failure: Option<io::Error>,
    cancel: Cancellation,
}

impl PollJob<'_> {
    fn fail_stage(mut self, error: io::Error) {
        self.failure = Some(error);
        drop(self.slot.take());
        self.poll();
    }

    fn poll(self) {
        let mut future = self.parked.lock().unwrap().take().unwrap();
        // A stage grant applies to this continuation only. External async wakes
        // resume as control work unless a new explicit stage boundary is reached.
        let previous = CURRENT_TASK.with(|task| task.replace(Some(PollContext {
            identity: Arc::as_ptr(&self.wake).cast(), in_stage: self.slot.is_some(),
            failure: self.failure, next: None,
        })));
        let _current = CurrentTask(previous);
        let waker = Waker::from(Arc::clone(&self.wake));
        // Spawner catches task panics and settles their Join before this returns.
        let signal = match self.cancel.run(|| future.as_mut().poll(&mut Context::from_waker(&waker))) {
            Poll::Ready(()) => {
                drop(future);
                Signal::Done(self.wake.id)
            }
            Poll::Pending => {
                *self.parked.lock().unwrap() = Some(future);
                let next = CURRENT_TASK.with(|task| task.borrow_mut().as_mut().unwrap().next.take());
                Signal::Parked(self.wake.id, next)
            }
        };
        drop(self.slot);
        let _ = self.wake.tx.send(signal);
    }
}

struct TaskState<'a> {
    wake: Arc<TaskWake>,
    future: Arc<Mutex<Option<Task<'a, ()>>>>,
    status: Status,
}

enum Status {
    Queued { cancel: Cancellation, _subscription: Option<crate::io::cancellation::Subscription> },
    Running { notified: bool },
    Parked,
}

enum Signal {
    Spawned,
    Wake(usize),
    Granted(usize, Slot),
    Parked(usize, Option<StageIntent>),
    Done(usize),
}

struct TaskWake {
    id: usize,
    pending: AtomicBool,
    tx: Signals,
}

struct PollContext {
    identity: *const (),
    in_stage: bool,
    failure: Option<io::Error>,
    next: Option<StageIntent>,
}
thread_local! {
    static CURRENT_TASK: RefCell<Option<PollContext>> = const { RefCell::new(None) };
}
/// Compare only within a synchronous scope. PollJob keeps this allocation
/// alive even while Rayon runs another task on the same worker.
pub(crate) fn current_task_identity() -> *const () {
    CURRENT_TASK.with(|task| task.borrow().as_ref().map_or(std::ptr::null(), |task| task.identity))
}

pub(crate) fn in_control_poll() -> bool {
    CURRENT_TASK.with(|task| task.borrow().as_ref().is_some_and(|task| !task.in_stage))
}

/// Continue a short blocking phase in the current slot. After an async wait
/// parks the task, its control poll must reacquire a slot before touching IO.
pub(crate) async fn resume_stage(name: &'static str, cancel: &Cancellation) -> io::Result<()> {
    if in_control_poll() { stage(name, cancel).await } else { cancel.check_io() }
}

pub(super) fn in_stage() -> bool {
    CURRENT_TASK.with(|task| task.borrow().as_ref().is_some_and(|task| task.in_stage))
}
struct CurrentTask(Option<PollContext>);
impl Drop for CurrentTask {
    fn drop(&mut self) { CURRENT_TASK.with(|task| { task.replace(self.0.take()); }); }
}
struct StageIntent {
    name: &'static str,
    cancel: Cancellation,
}

/// The future owns its stack across this boundary. Only the synchronous stage
/// continuation consumes blocking capacity; ordinary async wakeups do not.
pub(crate) async fn stage(name: &'static str, cancel: &Cancellation) -> io::Result<()> {
    let mut requested = false;
    poll_fn(|_| CURRENT_TASK.with(|task| {
        cancel.check_io()?;
        let mut current = task.borrow_mut();
        let Some(task) = current.as_mut() else {
            // Synchronous helpers/tests outside a request already own their caller.
            return Poll::Ready(Ok(()));
        };
        if !requested {
            // Parked delivers the intent to the driver in the same event.
            task.next = Some(StageIntent { name, cancel: cancel.clone() });
            requested = true;
        } else if let Some(error) = task.failure.take() {
            return Poll::Ready(Err(error));
        } else if task.in_stage && task.next.is_none() {
            // A fresh poll owns the grant. A second poll of this future
            // inside the requesting continuation must still yield.
            return Poll::Ready(Ok(()));
        }
        Poll::Pending
    })).await
}

impl Wake for TaskWake {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        if !self.pending.swap(true, Ordering::AcqRel) {
            let _ = self.tx.send(Signal::Wake(self.id));
        }
    }
}

pub(crate) type Task<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

// Keep the concrete phase type out of the awaiting frame. The caller retains
// only the boxed future while suspended.
pub(super) fn boxed_phase<'a, F>(create: impl FnOnce() -> F) -> Task<'a, F::Output>
where
    F: Future + Send + 'a,
{
    Box::pin(create())
}

#[derive(Clone)]
pub(crate) struct Spawner<'a> {
    tx: mpsc::Sender<Task<'a, ()>>,
    signals: Signals,
    cancel: Cancellation,
    consumers: Arc<AtomicUsize>,
}

struct ConsumerReservation {
    available: Arc<AtomicUsize>,
    count: usize,
}

impl Drop for ConsumerReservation {
    fn drop(&mut self) {
        if self.count != 0 {
            self.available.fetch_add(self.count, Ordering::AcqRel);
        }
    }
}

type Panic = Box<dyn std::any::Any + Send>;
struct Completion<T> {
    state: Mutex<(Option<Result<T, Panic>>, Option<Waker>, Option<Finish>)>,
}
impl<T> Default for Completion<T> {
    fn default() -> Self { Self { state: Mutex::new((None, None, None)) } }
}
impl<T> Completion<T> {
    fn complete(&self, value: Result<T, Panic>) {
        let (wake, notify) = {
            let mut state = self.state.lock().unwrap();
            state.0 = Some(value);
            (state.1.take(), state.2.take())
        };
        if let Some(wake) = wake { wake.wake(); }
        if let Some(notify) = notify { notify(); }
    }
}

pub(crate) struct Join<T>(Arc<Completion<T>>);
fn completed<T>(value: Result<T, Panic>) -> T {
    value.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}
impl<T> Join<T> {
    pub(crate) fn ready(value: T) -> Self {
        let result = Arc::new(Completion::default());
        result.complete(Ok(value));
        Self(result)
    }
    fn take(&mut self) -> Option<T> {
        let value = self.0.state.lock().unwrap().0.take();
        value.map(completed)
    }
    /// Like main's Task done callback, notify only after the complete request
    /// (including all children) has published its result, never from root Drop.
    pub(crate) fn on_ready(&self, notify: impl FnOnce() + Send + 'static) {
        let notify: Finish = Box::new(notify);
        let mut state = self.0.state.lock().unwrap();
        if state.0.is_none() {
            assert!(state.2.is_none(), "completion notification already registered");
            state.2 = Some(notify);
        } else {
            drop(state);
            notify();
        }
    }
    pub(crate) fn is_finished(&self) -> bool { self.0.state.lock().unwrap().0.is_some() }
    pub(crate) fn join(self) -> std::thread::Result<T> { block_on(self.result()) }
    #[cfg(test)]
    fn blocking_wait(self) -> T { completed(self.join()) }
    pub(crate) async fn wait(self) -> T { completed(self.result().await) }
    async fn result(self) -> std::thread::Result<T> {
        poll_fn(|cx| {
            let mut state = self.0.state.lock().unwrap();
            if let Some(value) = state.0.take() { Poll::Ready(value) }
            else { state.1 = Some(cx.waker().clone()); Poll::Pending }
        }).await
    }
}

impl<'a> Spawner<'a> {
    /// Consume a batch using a shared request-level budget, as the original
    /// coordinator did. A recursive batch with no free consumers runs inline
    /// in its parent, so parents never wait for admission held by themselves.
    /// Each consumer takes the next item immediately after finishing its own;
    /// a slow early item cannot stall admission of the rest of the batch.
    pub(crate) fn bounded_map<I, T, F>(&self, items: I, operation: F) -> Task<'a, Vec<T>>
    where
        I: ExactSizeIterator + Send + 'a,
        I::Item: Send + 'a,
        T: Send + 'a,
        F: Fn(I::Item) -> Task<'a, T> + Send + Sync + 'a,
    {
        let spawner = self.clone();
        Box::pin(async move {
            let len = items.len();
            if len == 0 || spawner.cancel.cancelled() { return Vec::new(); }
            if len == 1 {
                let future = operation(items.into_iter().next().unwrap());
                drop((operation, spawner));
                return vec![future.await];
            }
            let count = spawner.consumers.try_update(Ordering::AcqRel, Ordering::Acquire,
                |available| Some(available.saturating_sub(len))).unwrap().min(len);
            let mut reservation = ConsumerReservation {
                available: Arc::clone(&spawner.consumers),
                count,
            };
            // The caller can drive a single consumer without a join or shared
            // result and iterator state. Work still enters the same stages.
            if count <= 1 {
                let mut results = Vec::with_capacity(len);
                for item in items {
                    if spawner.cancel.cancelled() { break; }
                    results.push(operation(item).await);
                }
                return results;
            }
            let results = Arc::new(Mutex::new(
                std::iter::repeat_with(|| None).take(len).collect::<Vec<Option<T>>>(),
            ));
            let remaining = Arc::new(Mutex::new(Some(items.enumerate())));
            let operation = Arc::new(operation);
            let mut consumers = Vec::with_capacity(count);
            for _ in 0..count {
                // Return each permit when its consumer drains. A slow sibling
                // can then use the released capacity for its own descendants.
                reservation.count -= 1;
                let permit = ConsumerReservation { available: Arc::clone(&spawner.consumers), count: 1 };
                let remaining = Arc::clone(&remaining);
                let operation = Arc::clone(&operation);
                let results = Arc::clone(&results);
                let cancel = spawner.cancel.clone();
                consumers.push(spawner.spawn(Box::pin(async move {
                    let _permit = permit;
                    loop {
                        // Cancellation stops claiming the tail, but already
                        // started operations still run to their cleanup barrier.
                        if cancel.cancelled() { break; }
                        // Release the source Vec and any parallel iterators as
                        // soon as the last item is claimed. A slow descendant
                        // can keep the consumers alive for the whole subtree.
                        let (index, item) = {
                            let mut queue = remaining.lock().unwrap();
                            let Some(next) = queue.as_mut().and_then(Iterator::next) else { break };
                            if next.0 + 1 == len {
                                let drained = queue.take();
                                drop(queue);
                                drop(drained);
                            }
                            next
                        };
                        let result = operation(item).await;
                        results.lock().unwrap()[index] = Some(result);
                    }
                })));
            }
            drop(remaining);
            drop(operation);
            for consumer in consumers {
                consumer.wait().await;
            }
            // Keep discovery-order aggregation and first-error behavior in
            // linear time, without retaining a result vector for each worker.
            // Every consumer has joined. Cancelled batches leave unclaimed
            // slots empty; retain only dispatched results, in discovery order.
            let results = std::mem::take(&mut *results.lock().unwrap());
            results.into_iter().flatten().collect()
        })
    }

    pub(crate) fn spawn<T: Send + 'a>(&self, future: Task<'a, T>) -> Join<T> {
        let result = self.enqueue(future);
        assert!(self.signals.send(Signal::Spawned).is_ok());
        result
    }

    fn enqueue<T: Send + 'a>(&self, future: Task<'a, T>) -> Join<T> {
        let cell = Arc::new(Completion::default());
        let receiver = Arc::clone(&cell);
        let cancel = self.cancel.clone();
        let mut future = future;
        let future = Box::pin(async move {
            let value = poll_fn(|cx| {
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| future.as_mut().poll(cx))) {
                    Ok(Poll::Pending) => Poll::Pending,
                    Ok(Poll::Ready(value)) => Poll::Ready(Ok(value)),
                    Err(panic) => { cancel.cancel(); Poll::Ready(Err(panic)) }
                }
            }).await;
            cell.complete(value);
        });
        assert!(self.tx.send(future).is_ok());
        Join(receiver)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/pipeline/scheduling/tests.rs"]
mod tests;
