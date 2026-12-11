//! Completion-driven admission for independent files and overlapped read slots.
use std::time::Instant;

#[cfg(windows)]
pub(crate) fn scan_memory_capacity(capacity: usize, bytes_per_slot: usize) -> usize {
    use std::sync::Mutex;
    use std::time::Duration;

    if capacity <= 1 { return 1; }
    // All active files and completion ports sample the same process. Reuse a
    // recent observation across waves; sampling has no timer or background work.
    static SAMPLE: Mutex<Option<(Instant, u64)>> = Mutex::new(None);
    let now = Instant::now();
    let mut sample = SAMPLE.lock().unwrap();
    let room = match *sample {
        Some((at, room)) if now.saturating_duration_since(at) < Duration::from_millis(100) => room,
        _ => {
            let room = available_bytes();
            *sample = Some((now, room));
            room
        }
    };
    capacity.min(usize::try_from(room / bytes_per_slot.max(1) as u64).unwrap_or(usize::MAX)).max(1)
}

#[cfg(windows)]
fn available_bytes() -> u64 {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::sync::OnceLock;
    use windows_sys::Win32::System::Memory::{
        CreateMemoryResourceNotification, LowMemoryResourceNotification, QueryMemoryResourceNotification,
    };
    // One process-wide notification object, queried only when sizing a new
    // wave of work. No monitoring thread, timer, or per-file memory query.
    static LOW: OnceLock<Option<OwnedHandle>> = OnceLock::new();
    let handle = LOW.get_or_init(|| {
        let raw = unsafe { CreateMemoryResourceNotification(LowMemoryResourceNotification) };
        (!raw.is_null()).then(|| unsafe { OwnedHandle::from_raw_handle(raw) })
    });
    let mut signalled = 0;
    if handle.as_ref().is_some_and(|handle| unsafe {
        QueryMemoryResourceNotification(handle.as_raw_handle(), &mut signalled) != 0 && signalled != 0
    }) { return 0; }
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    let mut memory = MEMORYSTATUSEX { dwLength: size_of::<MEMORYSTATUSEX>() as u32, ..Default::default() };
    if unsafe { GlobalMemoryStatusEx(&mut memory) } == 0 { return u64::MAX; }
    memory.ullAvailPhys.min(memory.ullAvailPageFile)
}
#[cfg(not(windows))]
pub(crate) fn scan_memory_capacity(capacity: usize, _: usize) -> usize { capacity }

#[derive(Clone, Copy, PartialEq)]
enum Direction { Grow, Shrink, Hold }

pub(crate) struct AdaptiveWidth {
    goal: usize,
    since: Instant,
    finished: usize,
    peak: usize,
    units: u128,
    best: Option<(usize, f64)>,
    direction: Direction,
}

impl AdaptiveWidth {
    pub(crate) fn new(goal: usize) -> Self {
        Self { goal: goal.max(1), since: Instant::now(), finished: 0, peak: 0,
            units: 0, best: None, direction: Direction::Grow }
    }

    pub(crate) fn goal(&self) -> usize { self.goal }

    pub(crate) fn measured_width(&self) -> Option<usize> { self.best.map(|(width, _)| width) }

    /// Account only for observed work. A full window of completions amortizes
    /// clock and pressure queries; there is no sampling thread or waiting.
    pub(crate) fn record(&mut self, units: u64, active: usize, capacity: impl FnOnce() -> usize) {
        self.finished += 1;
        self.peak = self.peak.max(active);
        self.units += u128::from(units);
        // Observe two waves so that a single unusually cheap completion on a
        // small machine does not choose the width for the rest of the scan.
        if self.finished < self.goal.saturating_mul(2) { return; }
        let now = Instant::now();
        let seconds = (now - self.since).as_secs_f64();
        self.finished = 0;
        let peak = std::mem::take(&mut self.peak);
        let units = std::mem::take(&mut self.units);
        self.since = now;
        let capacity = capacity().max(1);
        if self.goal > capacity || self.best.is_some_and(|(width, _)| width > capacity) {
            self.goal = self.goal.min(capacity);
            self.best = None;
            self.direction = Direction::Grow;
            return;
        }
        if peak != self.goal || seconds <= 0.0 || units == 0 { return; }
        let rate = units as f64 / seconds;
        if let Some((width, best)) = self.best {
            if self.direction == Direction::Hold {
                if rate * 2.0 >= best && rate <= best * 2.0 { return; }
                self.direction = if rate < best { Direction::Shrink } else { Direction::Grow };
            } else if rate < best || (rate == best && self.goal > width) {
                // Prefer a narrower width on a tie. A shorter sampling wave
                // on a small machine cannot justify accepting a slower rate.
                if self.direction == Direction::Grow && width > 1 {
                    self.direction = Direction::Shrink;
                    self.goal = width.div_ceil(2);
                } else {
                    self.direction = Direction::Hold;
                    self.goal = width;
                }
                return;
            }
        }
        self.best = Some((self.goal, rate));
        if self.goal == capacity && self.direction == Direction::Grow {
            self.direction = Direction::Shrink;
        }
        self.goal = match self.direction {
            Direction::Grow => capacity.min(self.goal.saturating_mul(2)),
            Direction::Shrink if self.goal > 1 => self.goal.div_ceil(2),
            _ => { self.direction = Direction::Hold; self.goal }
        };
    }
}

#[cfg(test)]
#[path = "../../tests/unit/io/scan_capacity/tests.rs"]
mod tests;
