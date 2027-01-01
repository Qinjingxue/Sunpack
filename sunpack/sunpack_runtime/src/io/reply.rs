use std::future::poll_fn;
use std::io;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

/// One receiver. The first completion wins, including races with cancellation.
pub(crate) struct Reply<T>(Mutex<State<T>>);

enum State<T> {
    Pending(Option<Waker>),
    Ready(io::Result<T>),
    Consumed,
}

impl<T> Default for Reply<T> {
    fn default() -> Self {
        Self(Mutex::new(State::Pending(None)))
    }
}

impl<T> Reply<T> {
    pub(crate) fn complete(&self, value: io::Result<T>) {
        let mut state = self.0.lock().unwrap();
        let State::Pending(waker) = &mut *state else { return };
        let waker = waker.take();
        *state = State::Ready(value);
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(crate) fn poll(&self, cx: &mut Context<'_>) -> Poll<io::Result<T>> {
        let mut state = self.0.lock().unwrap();
        match &mut *state {
            State::Pending(waker) => {
                *waker = Some(cx.waker().clone());
                Poll::Pending
            }
            State::Ready(_) => {
                let State::Ready(value) = std::mem::replace(&mut *state, State::Consumed)
                    else { unreachable!() };
                Poll::Ready(value)
            }
            State::Consumed => Poll::Ready(Err(io::Error::other("reply already consumed"))),
        }
    }

    pub(crate) async fn wait(&self) -> io::Result<T> {
        poll_fn(|cx| self.poll(cx)).await
    }
}
