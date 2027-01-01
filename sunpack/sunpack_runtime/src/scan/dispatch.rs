//! Independent files and their overlapped matchers share physical cores.
//! Queued files own no buffers. A caller always runs and never waits for credit.
use crate::io::cancellation::Cancellation;
use rayon::Scope;
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

static ACTIVE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    // Nested discovery reuses its caller's slot and affinity snapshot.
    static LIMIT: Cell<usize> = const { Cell::new(0) };
}

pub(super) struct Lease(usize);

impl Lease {
    fn borrow(limit: usize, wanted: usize) -> Option<Self> {
        let mut used = ACTIVE.load(Ordering::Relaxed);
        while used < limit {
            let take = wanted.min(limit - used);
            match ACTIVE.compare_exchange_weak(used, used + take, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return Some(Self(take)),
                Err(now) => used = now,
            }
        }
        None
    }

    pub(super) fn for_chunks() -> Option<Self> {
        // The issuing producer contributes the first of at most four slots.
        Self::borrow(LIMIT.get(), 3)
    }

    pub(super) fn for_stream(helpers: usize) -> Option<Self> {
        if helpers == 0 { return None; }
        Self::borrow(LIMIT.get(), helpers)
    }

    pub(super) fn available() -> usize {
        LIMIT.get().saturating_sub(ACTIVE.load(Ordering::Relaxed))
    }

    pub(super) fn window(&self) -> usize { 1 + self.0 }
}

impl Drop for Lease {
    fn drop(&mut self) {
        ACTIVE.fetch_sub(self.0, Ordering::Relaxed);
    }
}

pub(super) struct Producer {
    previous: usize,
    _lease: Lease,
}

impl Producer {
    // Also covers direct scans outside a discovery page.
    pub(super) fn caller() -> Option<Self> {
        if LIMIT.get() != 0 { return None; }
        let limit = crate::core::available_parallelism();
        ACTIVE.fetch_add(1, Ordering::Relaxed);
        Some(Self::enter(limit, Lease(1)))
    }

    fn enter(limit: usize, lease: Lease) -> Self {
        Self { previous: LIMIT.replace(limit), _lease: lease }
    }
}

impl Drop for Producer {
    fn drop(&mut self) { LIMIT.set(self.previous); }
}

struct Page<'a, I, T> {
    limit: usize,
    cancel: &'a Cancellation,
    queue: Mutex<Queue<I>>,
    results: Mutex<Vec<(usize, T)>>,
}

struct Queue<I> {
    work: std::vec::IntoIter<(usize, u64, I)>,
    producers: usize,
}

impl<I: Send, T: Send> Page<'_, I, T> {
    fn drive<'scope, F>(&'scope self, scope: &Scope<'scope>, run: &'scope F)
    where F: Fn(I) -> Option<T> + Sync {
        self.cancel.run(|| {
            let mut completed = Vec::new();
            while !self.cancel.cancelled() {
                let mut queue = self.queue.lock().unwrap();
                let Some((position, _, item)) = queue.work.next() else { break; };
                // Claim files before the first matcher can borrow. On later
                // completions another root may have returned some slots.
                while queue.producers < self.limit && queue.producers <= queue.work.len() {
                    let Some(slot) = Lease::borrow(self.limit, 1) else { break; };
                    queue.producers += 1;
                    scope.spawn(move |scope| {
                        let _producer = Producer::enter(self.limit, slot);
                        self.drive(scope, run);
                    });
                }
                // The last file can outlive all its siblings. Its input
                // has moved out, so the work allocation can go now.
                if queue.work.len() == 0 { queue.work = Default::default(); }
                drop(queue);
                if let Some(outcome) = run(item) { completed.push((position, outcome)); }
            }
            if !completed.is_empty() {
                let mut results = self.results.lock().unwrap();
                if results.is_empty() { *results = completed; }
                else { results.append(&mut completed); }
            }
        });
    }
}

pub(crate) fn scan<I: Send, T: Send>(
    items: impl IntoIterator<Item = I>, size: impl Fn(&I) -> u64,
    cancel: &Cancellation, run: impl Fn(I) -> Option<T> + Sync,
) -> Vec<(usize, T)> {
    let mut items = items.into_iter();
    let Some(first) = items.next() else { return Vec::new(); };
    if cancel.cancelled() { return Vec::new(); }
    let _producer = Producer::caller();
    let Some(second) = items.next() else {
        return cancel.run(|| run(first)).into_iter().map(|result| (0, result)).collect();
    };
    let limit = LIMIT.get();
    let items = [first, second].into_iter().chain(items).enumerate();
    if limit == 1 {
        return cancel.run(|| items.take_while(|_| !cancel.cancelled()).filter_map(|(position, item)| {
            run(item).map(|outcome| (position, outcome))
        }).collect());
    }
    let mut work: Vec<_> = items.map(|(position, item)| (position, size(&item), item)).collect();
    work.sort_unstable_by_key(|(position, size, _)| (std::cmp::Reverse(*size), *position));
    let page = Page {
        limit, cancel, queue: Mutex::new(Queue { work: work.into_iter(), producers: 1 }), results: Mutex::default(),
    };
    rayon::in_place_scope(|scope| page.drive(scope, &run));
    let mut results = page.results.into_inner().unwrap();
    results.sort_unstable_by_key(|&(position, _)| position);
    results
}
