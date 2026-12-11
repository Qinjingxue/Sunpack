//! Admit extra file producers as earlier reads complete. Queued files own no
//! descriptors or scan buffers. Producers never wait for an admission slot.
use crate::io::cancellation::Cancellation;
use crate::scan::embedded::MAX_DISCOVERY_IOCP_CHUNK_SIZE;
use rayon::Scope;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use crate::io::scan_capacity::{AdaptiveWidth, scan_memory_capacity};

// A simultaneous CLI/Watch/recursive batch can always make forward progress
// on its caller, but all batches borrow their speculative workers together.
static ACTIVE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static OCCUPIED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

struct Producer(bool);
impl Producer {
    fn caller() -> Self {
        let nested = OCCUPIED.get();
        if !nested { ACTIVE.fetch_add(1, Ordering::Relaxed); }
        Self(!nested)
    }

    fn borrow(capacity: usize) -> Option<Self> {
        ACTIVE.try_update(Ordering::Relaxed, Ordering::Relaxed,
            |count| (count < capacity).then_some(count + 1)).ok().map(|_| Self(true))
    }
}
impl Drop for Producer {
    fn drop(&mut self) {
        if self.0 { ACTIVE.fetch_sub(1, Ordering::Relaxed); }
    }
}

fn memory_capacity(capacity: usize) -> usize {
    scan_memory_capacity(capacity, MAX_DISCOVERY_IOCP_CHUNK_SIZE + crate::io::scratch::MEMORY_BYTES)
}

/// The issuing producer can lend its own core to completion callbacks. Other
/// active file producers already have work and keep their share of the CPUs.
pub(super) fn matching_capacity() -> usize {
    let processors = crate::core::available_parallelism().min(rayon::current_num_threads());
    processors.saturating_sub(ACTIVE.load(Ordering::Relaxed).saturating_sub(1)).max(1)
}

#[derive(Clone, Copy)]
pub(crate) struct History {
    width: usize,
    units_per_file: u128,
}

fn single<T>(size: u64, run: impl FnOnce(bool) -> T) -> T {
    let _producer = Producer::caller();
    let _occupied = Occupied::enter();
    let inline = size > MAX_DISCOVERY_IOCP_CHUNK_SIZE as u64 && (
        ACTIVE.load(Ordering::Relaxed) > 1 || memory_capacity(crate::core::available_parallelism()) == 1);
    run(!inline)
}

struct Occupied(bool);
impl Occupied {
    fn enter() -> Self { Self(OCCUPIED.replace(true)) }
}
impl Drop for Occupied {
    fn drop(&mut self) { OCCUPIED.set(self.0); }
}

struct Page<'a, I, T> {
    capacity: usize,
    cancel: &'a Cancellation,
    state: Mutex<Progress<I>>,
    results: Mutex<Vec<(usize, T)>>,
}

struct Progress<I> {
    work: std::vec::IntoIter<(usize, u64, I)>,
    live: usize,
    active: usize,
    width: AdaptiveWidth,
    remaining_bytes: u128,
}
impl<I: Send, T: Send> Page<'_, I, T> {
    fn drive<'scope, F>(&'scope self, scope: &Scope<'scope>, run: &'scope F, _producer: Producer)
    where F: Fn(I, bool) -> Option<T> + Sync {
        self.cancel.run(|| {
            let _occupied = Occupied::enter();
            let mut completed = Vec::new();
            let mut finished: Option<u64> = None;
            loop {
                let mut state = self.state.lock().unwrap();
                if let Some(size) = finished.take() {
                    state.remaining_bytes -= u128::from(size);
                    let live = state.active;
                    state.active -= 1;
                    state.width.record(size.max(MAX_DISCOVERY_IOCP_CHUNK_SIZE as u64), live, || memory_capacity(self.capacity));
                }
                if self.cancel.cancelled() || state.work.len() == 0 || state.live > state.width.goal() {
                    state.live -= 1;
                    break;
                }
                let (position, size, item) = state.work.next().unwrap();
                state.active += 1;
                while state.live < state.width.goal() && state.live - 1 < state.work.len() {
                    let Some(slot) = Producer::borrow(self.capacity) else { break; };
                    state.live += 1;
                    scope.spawn(move |scope| self.drive(scope, run, slot));
                }
                // A file larger than all remaining peers together lies on the
                // critical path. Give it chunk parallelism; independent peers
                // otherwise read and match one buffer on the same thread.
                let read_ahead = u128::from(size) * 2 > state.remaining_bytes && state.width.goal() > 1
                    && ACTIVE.load(Ordering::Relaxed) <= state.live;
                drop(state);
                if let Some(outcome) = run(item, read_ahead) {
                    completed.push((position, outcome));
                }
                finished = Some(size);
            }
            if !completed.is_empty() { self.results.lock().unwrap().append(&mut completed); }
        });
    }
}

pub(crate) fn scan<I: Send, T: Send>(
    items: impl IntoIterator<Item = I>, size: impl Fn(&I) -> u64,
    cancel: &Cancellation, history: &mut Option<History>, run: impl Fn(I, bool) -> Option<T> + Sync,
) -> Vec<(usize, T)> {
    let mut items = items.into_iter();
    let Some(first) = items.next() else { return Vec::new(); };
    let Some(second) = items.next() else {
        if cancel.cancelled() { return Vec::new(); }
        return cancel.run(|| single(size(&first), |read_ahead| run(first, read_ahead)))
            .into_iter().map(|result| (0, result)).collect();
    };
    let processors = crate::core::available_parallelism().min(rayon::current_num_threads());
    let items = [first, second].into_iter().chain(items).enumerate();
    if processors == 1 {
        let _producer = Producer::caller();
        let _occupied = Occupied::enter();
        return cancel.run(|| items.take_while(|_| !cancel.cancelled()).filter_map(|(position, item)| {
            run(item, false).map(|outcome| (position, outcome))
        }).collect());
    }
    let mut work: Vec<_> = items.map(|(position, item)| (position, size(&item), item)).collect();
    let capacity = processors.min(work.len());
    let remaining_bytes = work.iter().map(|(_, size, _)| u128::from(*size)).sum();
    let units_per_file = work.iter().map(|(_, size, _)| u128::from((*size).max(MAX_DISCOVERY_IOCP_CHUNK_SIZE as u64)))
        .sum::<u128>() / work.len() as u128;
    // Comparable rounds of the same discovery can carry their measured width.
    let goal = history.filter(|h| h.units_per_file <= units_per_file * 2 && units_per_file <= h.units_per_file * 2)
        .map_or(1 + (processors - 1).isqrt(), |h| h.width).min(memory_capacity(capacity));
    work.sort_unstable_by_key(|(position, size, _)| (std::cmp::Reverse(*size), *position));
    let page = Page {
        capacity, cancel, results: Mutex::default(),
        state: Mutex::new(Progress { work: work.into_iter(), live: 1, active: 0, width: AdaptiveWidth::new(goal), remaining_bytes }),
    };
    let producer = Producer::caller();
    rayon::in_place_scope(|scope| page.drive(scope, &run, producer));
    if let Some(width) = page.state.into_inner().unwrap().width.measured_width() {
        *history = Some(History { width, units_per_file });
    }
    let mut results = page.results.into_inner().unwrap();
    results.sort_unstable_by_key(|&(position, _)| position);
    results
}
