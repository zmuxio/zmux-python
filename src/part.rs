//! Ownership of a stream direction lives in its frozen Python handle.
//! An operation moves the part out, including across awaits. Its drop
//! restores ownership on cancellation. No lock guards a core operation.
use std::ops::{Deref, DerefMut};
use std::sync::{Mutex, OnceLock};
use tokio::sync::Notify;

use super::{PyResult, busy, lock, rt, stream_err, taken};

type End<T> = fn(&mut T, zmux::VarInt) -> Result<(), zmux::StreamError>;

enum State<T> {
    Ready(T),
    Busy(Option<(End<T>, zmux::VarInt)>),
    Taken,
}

pub(crate) struct Slot<T> {
    state: Mutex<State<T>>,
    released: OnceLock<Box<Notify>>,
}

pub(crate) struct Active<'a, T> {
    slot: &'a Slot<T>,
    part: Option<T>,
}

impl<T> Slot<T> {
    pub(crate) fn new(part: T) -> Self {
        Self {
            state: Mutex::new(State::Ready(part)),
            released: OnceLock::new(),
        }
    }

    // Err means temporary contention. A consumed handle cannot become ready.
    fn claim(&self, end: Option<(End<T>, zmux::VarInt)>) -> Result<PyResult<Active<'_, T>>, ()> {
        let mut state = lock(&self.state);
        match &mut *state {
            State::Taken => {
                drop(state);
                Ok(Err(taken()))
            }
            State::Busy(pending) => {
                // Only the first reset/stop can end a direction.
                if pending.is_none() {
                    *pending = end;
                }
                Err(())
            }
            State::Ready(_) => {
                let State::Ready(part) = std::mem::replace(&mut *state, State::Busy(None)) else {
                    unreachable!()
                };
                Ok(Ok(Active {
                    slot: self,
                    part: Some(part),
                }))
            }
        }
    }

    pub(crate) fn now(&self) -> PyResult<Active<'_, T>> {
        rt::when_free(|| self.claim(None)).map_err(|()| busy())?
    }

    pub(crate) async fn acquire(&self) -> PyResult<Active<'_, T>> {
        if let Ok(result) = self.claim(None) {
            return result;
        }
        let notify = self.released.get_or_init(Box::default);
        loop {
            // Register before the check. Only local ownership waits here.
            // The core supplies the actual flow and budget readiness waits.
            let released = notify.notified();
            if let Ok(result) = self.claim(None) {
                return result;
            }
            released.await;
        }
    }

    pub(crate) fn end(&self, op: End<T>, code: zmux::VarInt) -> PyResult<()> {
        match self.claim(Some((op, code))) {
            Err(()) => Ok(()), // handed to the current operation
            Ok(active) => {
                let mut part = active?;
                op(&mut part, code).map_err(stream_err)
            }
        }
    }
}

impl<T> Active<'_, T> {
    /// Commit a validated ownership transfer to a pipe, splice or packet stream.
    pub(crate) fn take(mut self) -> T {
        self.part.take().expect("active direction")
    }
}

impl<T> Deref for Active<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.part.as_ref().expect("active direction")
    }
}

impl<T> DerefMut for Active<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        self.part.as_mut().expect("active direction")
    }
}

impl<T> Drop for Active<'_, T> {
    fn drop(&mut self) {
        let mut state = lock(&self.slot.state);
        if let Some(mut part) = self.part.take() {
            if let State::Busy(Some((op, code))) = *state {
                drop(state);
                let _ = op(&mut part, code);
                state = lock(&self.slot.state);
            }
            *state = State::Ready(part);
        } else {
            *state = State::Taken;
        }
        drop(state);
        if let Some(notify) = self.slot.released.get() {
            notify.notify_waiters();
        }
    }
}
