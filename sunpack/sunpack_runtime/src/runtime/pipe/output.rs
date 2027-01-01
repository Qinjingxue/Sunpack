//! main's byte-bounded connection output queue. Blocking producers may wait
//! from a stage; control continuations use enqueue().await or try_enqueue().
use std::collections::VecDeque;
use std::future::poll_fn;
use std::io;
use std::sync::Mutex;
use std::task::{Poll, Waker};

const CAPACITY: usize = 1024 * 1024;
#[derive(Default)]
pub(super) struct Output(Mutex<State>);
#[derive(Default)]
struct State {
    frames: VecDeque<Vec<u8>>,
    bytes: usize,
    writing: bool,
    closed: bool,
    reader: Option<Waker>,
    space_waiters: Vec<Waker>,
    drain_waiter: Option<Waker>,
}
fn closed() -> io::Error { io::ErrorKind::ConnectionAborted.into() }
fn wait(waiters: &mut Vec<Waker>, waker: &Waker) {
    if !waiters.iter().any(|old| old.will_wake(waker)) { waiters.push(waker.clone()); }
}
impl State {
    fn push(&mut self, header: &[u8], data: &[u8]) -> Option<Waker> {
        // Preserve the wire frames, but share one byte-pipe write for small
        // frames already queued. Never delay a write to fill a buffer.
        let len = header.len() + data.len();
        let packet = match self.frames.back_mut() {
            Some(tail) if tail.len() + len <= super::PIPE_BUFFER => tail,
            _ => {
                self.frames.push_back(Vec::with_capacity(len));
                self.frames.back_mut().unwrap()
            }
        };
        packet.extend_from_slice(header);
        packet.extend_from_slice(data);
        self.bytes += len;
        self.reader.take()
    }
}
fn wake(waiters: impl IntoIterator<Item = Waker>) { for waiter in waiters { waiter.wake(); } }
impl Output {
    pub(super) fn closed(&self) -> bool { self.0.lock().unwrap().closed }
    pub(super) fn try_enqueue(&self, header: &[u8], data: &[u8], control: bool) -> io::Result<()> {
        let len = header.len() + data.len();
        if len > CAPACITY { return Err(io::ErrorKind::InvalidData.into()); }
        let reader = {
            let mut state = self.0.lock().unwrap();
            if state.closed { return Err(closed()); }
            if !control && state.bytes + len > CAPACITY { return Err(io::ErrorKind::WouldBlock.into()); }
            state.push(header, data)
        };
        wake(reader);
        Ok(())
    }
    pub(super) async fn enqueue(&self, header: &[u8], data: &[u8]) -> io::Result<()> {
        let len = header.len() + data.len();
        if len > CAPACITY { return Err(io::ErrorKind::InvalidData.into()); }
        poll_fn(|cx| {
            let mut state = self.0.lock().unwrap();
            if state.closed { return Poll::Ready(Err(closed())); }
            if state.bytes + len > CAPACITY {
                wait(&mut state.space_waiters, cx.waker());
                return Poll::Pending;
            }
            let reader = state.push(header, data);
            drop(state);
            wake(reader);
            Poll::Ready(Ok(()))
        }).await
    }
    pub(super) async fn next(&self) -> Option<Vec<u8>> {
        poll_fn(|cx| {
            let mut state = self.0.lock().unwrap();
            if let Some(frame) = state.frames.pop_front() {
                state.bytes -= frame.len();
                debug_assert!(!state.writing);
                state.writing = true;
                let waiters = std::mem::take(&mut state.space_waiters);
                drop(state);
                wake(waiters);
                Poll::Ready(Some(frame))
            } else if state.closed { Poll::Ready(None) }
            else { state.reader = Some(cx.waker().clone()); Poll::Pending }
        }).await
    }
    pub(super) fn acknowledge(&self) {
        let waiter = {
            let mut state = self.0.lock().unwrap();
            debug_assert!(state.writing);
            state.writing = false;
            if !state.frames.is_empty() { return; }
            state.drain_waiter.take()
        };
        wake(waiter);
    }
    // The connection's finish request is the sole drain consumer.
    pub(super) async fn drain(&self) {
        poll_fn(|cx| {
            let mut state = self.0.lock().unwrap();
            if !state.writing && state.frames.is_empty() { Poll::Ready(()) }
            else { state.drain_waiter = Some(cx.waker().clone()); Poll::Pending }
        }).await
    }
    pub(super) fn close(&self) {
        let (frames, reader, space, drained) = {
            let mut state = self.0.lock().unwrap();
            state.closed = true;
            state.bytes = 0;
            let drained = if !state.writing {
                state.drain_waiter.take()
            } else { None };
            (std::mem::take(&mut state.frames), state.reader.take(), std::mem::take(&mut state.space_waiters), drained)
        };
        wake(reader.into_iter().chain(space).chain(drained));
        drop(frames);
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/runtime/pipe/output/tests.rs"]
mod tests;
