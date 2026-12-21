//! Runtime events share the asynchronous event store used by Watch.
use std::{io, path::PathBuf, sync::{Arc, Mutex, Weak}};
use crate::io::display_store::DisplayRecord;
use crate::{core::config::ProcessMode, event_log::NativeEventLog};

static CURRENT: Mutex<Weak<Log>> = Mutex::new(Weak::new());

// Evaluate diagnostic fields only for a live sink. All event kinds use the
// same ordered MessagePack writer, including data supplied by the host.
macro_rules! event {
    (@log $log:expr, $name:expr $(, $field:ident: $value:expr)* $(,)?) => {
        $log.write(|stamp, generation| $crate::event_log::history!(
            $name, host_pid: std::process::id(), watch_generation: generation $(, $field: $value)*
        )(stamp))
    };
    ($name:expr $(, $field:ident: $value:expr)* $(,)?) => {
        if let Some(log) = $crate::runtime::diagnostics::current() {
            $crate::runtime::diagnostics::event!(@log log, $name $(, $field: $value)*);
        }
    };
}
pub(super) use event;

pub(super) fn current() -> Option<Arc<Log>> {
    CURRENT.lock().unwrap().upgrade()
}

pub(super) struct Log {
    events: NativeEventLog,
    watch: Weak<super::watch::Watch>,
}
impl Log {
    pub(super) fn open(path: PathBuf, days: u64, watch: &Arc<super::watch::Watch>) -> io::Result<Arc<Self>> {
        let log = Arc::new(Self { events: NativeEventLog::new(path, days.min(u32::MAX as u64) as u32, false)?, watch: Arc::downgrade(watch) });
        *CURRENT.lock().unwrap() = Arc::downgrade(&log);
        event!(@log log, "host_started");
        Ok(log)
    }
    pub(super) fn finish(&self, reason: &str) {
        event!(@log self, "host_stopped", exit_reason: reason);
        let _ = self.events.flush();
    }

    pub(super) fn write(&self, build: impl FnOnce(i64, u64) -> io::Result<DisplayRecord>) {
        let generation = self.watch.upgrade().map_or(0, |watch| watch.generation());
        let _ = self.events.record(|stamp| build(stamp, generation));
    }
}
pub(super) fn retention(days: u64) {
    if let Some(log) = current() { log.events.configure_retention(days.min(u32::MAX as u64) as u32); }
}
pub(super) fn qos(mode: ProcessMode, worker_pid: impl FnOnce() -> u32, host: &io::Result<()>, worker: &io::Result<bool>) {
    let Some(log) = current() else { return; };
    let mode = match mode { ProcessMode::Background => "background", ProcessMode::Normal => "normal", ProcessMode::High => "high" };
    let pid = worker_pid();
    event!(@log log, "qos_changed", mode: mode, worker_pid: pid, host_applied: host.is_ok(),
        worker_applied: matches!(worker, Ok(true)), host_error: host.as_ref().err().map(ToString::to_string),
        worker_error: worker.as_ref().err().map(ToString::to_string));
}

#[cfg(test)]
#[path = "../../tests/unit/runtime/diagnostics/tests.rs"]
mod tests;
