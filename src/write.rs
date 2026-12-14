//! Convert byte buffers only after the core grants write room.
use std::sync::{Arc, Mutex as StdMutex};

use bytes::Bytes;
use pyo3::buffer::PyBuffer;
use pyo3::exceptions::PyTypeError;
use pyo3::prelude::*;
use pyo3::types::{PyMemoryView, PySlice};
use zmux::{Attribution, Chunk, ReserveError, WriteReservation};

use super::{SendStream, lock, raise_kind, rt, stream_err, taken};

pub(super) fn budget_error(permanent: bool) -> PyErr {
    rt::decorate(
        raise_kind(
            "MemoryBudgetError",
            "insufficient memory for operation",
            "MemoryBudget",
            !permanent,
            None,
        ),
        move |_, value| {
            let _ = value.setattr("permanent", permanent);
        },
    )
}

pub(super) fn reserve_error(error: ReserveError) -> PyErr {
    match error {
        ReserveError::Exhausted => budget_error(false),
        ReserveError::Impossible => budget_error(true),
        ReserveError::Closed => taken(),
    }
}

// Reservations collapse terminal errors into Closed. Query the terminal
// write result once to preserve a peer stop code or session error. This
// never parks a waiter or commits a byte.
fn admission_error(error: ReserveError, handle: &zmux::StreamHandle) -> PyErr {
    use std::task::{Context, Poll, Waker};
    if matches!(error, ReserveError::Closed)
        && let Poll::Ready(Err(cause)) =
            std::pin::pin!(handle.writable()).poll(&mut Context::from_waker(Waker::noop()))
    {
        return stream_err(cause);
    }
    reserve_error(error)
}

// Choose the admission predicate before borrowing any queue space. Only
// the immutable variant has a verifiable root identity and capacity.
pub(super) enum Input {
    Shared(Chunk),
    Copy(Export),
}

pub(super) struct Export {
    view: Py<PyAny>,
    pub(super) len: usize,
}

impl Input {
    pub(super) fn new(data: &Bound<'_, PyAny>) -> PyResult<Self> {
        let view = PyMemoryView::from(data)?.into_any();
        let contiguous = view.getattr("c_contiguous")?.is_truthy()?;
        let view = if contiguous {
            view.call_method1("cast", ("B",))?
        } else {
            if view.getattr("ndim")?.extract::<usize>()? != 1 {
                return Err(PyTypeError::new_err("expected a byte vector"));
            }
            view
        };
        let buffer = PyBuffer::<u8>::get(&view)?;
        let len = buffer.len_bytes();
        if contiguous
            && len != 0
            && let Some(chunk) =
                super::owner::from_export(&view.getattr("obj")?, buffer.buf_ptr() as usize, len)?
        {
            return Ok(Self::Shared(chunk));
        }
        Ok(Self::Copy(Export {
            view: view.unbind(),
            len,
        }))
    }
}

impl Export {
    // PyBuffer performs the strided copy directly into the destination.
    // A memoryview export pins the size, including on free-threaded Python.
    pub(super) fn fill(&self, py: Python<'_>, offset: usize, out: &mut [u8]) -> PyResult<()> {
        let source = self.view.bind(py);
        if offset == 0 && out.len() == self.len {
            return PyBuffer::<u8>::get(source)?.copy_to_slice(py, out);
        }
        let range = PySlice::new(
            py,
            offset.cast_signed(),
            (offset + out.len()).cast_signed(),
            1,
        );
        PyBuffer::<u8>::get(&source.get_item(range)?)?.copy_to_slice(py, out)
    }

    fn commit(&self, py: Python<'_>, offset: usize, grant: WriteReservation) -> PyResult<usize> {
        accepted(grant.commit_with(|out| self.fill(py, offset, out))?)
    }
}

// Price the root and the alternative compact prefix in the same core
// transaction. A single byte is indivisible to the reservation API, so
// use the core's ordinary chunk operation for that last byte (it also
// handles a byte pinning a much larger, unaffordable exporter).
fn try_shared(stream: &mut zmux::SendStream, mut view: Chunk) -> PyResult<usize> {
    if view.len() == 1 {
        return stream.try_write_chunk(&mut view).map_err(stream_err);
    }
    match stream.try_reserve_chunk_prefix(&view, 1, 0, Attribution::Core) {
        Ok(ticket) => {
            let len = ticket.len();
            accepted(ticket.commit_chunk(view.slice(..len)))
        }
        Err(ReserveError::Exhausted) => Ok(0),
        Err(e) => Err(admission_error(e, &stream.handle())),
    }
}

fn prefix(stream: &zmux::SendStream, len: usize) -> PyResult<Option<WriteReservation>> {
    match stream.try_reserve_prefix(len, 1, 0, Attribution::Core) {
        Ok(grant) => Ok(Some(grant)),
        Err(ReserveError::Exhausted) => Ok(None),
        Err(e) => Err(admission_error(e, &stream.handle())),
    }
}

// A blocked one-shot iterator must keep the same head. Wait for either
// way to fund it, without committing bytes in the cancellable future.
pub(super) fn wait_input<'py>(
    part: Py<SendStream>,
    data: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    let input = Input::new(data)?;
    rt::future_into_py(data.py(), async move {
        let stream = part.get().0.acquire().await?;
        let copy = stream.reserve(1, 0, Attribution::Core);
        let result = if let Input::Shared(chunk) = input {
            let first = chunk.slice(..1);
            let shared = stream.reserve_chunk(&first, 0, Attribution::Core);
            tokio::pin!(copy, shared);
            tokio::select! {
                r = &mut shared => if matches!(r, Err(ReserveError::Impossible)) { copy.await } else { r },
                r = &mut copy => if matches!(r, Err(ReserveError::Impossible)) { shared.await } else { r },
            }
        } else {
            copy.await
        };
        result
            .map(drop)
            .map_err(|e| admission_error(e, &stream.handle()))
    })
}

fn accepted(n: usize) -> PyResult<usize> {
    if n == 0 { Err(taken()) } else { Ok(n) }
}

pub(super) fn all<'py>(
    part: Py<SendStream>,
    data: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    let py = data.py();
    let input = match Input::new(data)? {
        Input::Shared(chunk) => {
            return rt::future_into_py(py, async move {
                let mut stream = part.get().0.acquire().await?;
                let mut offset = 0;
                while offset < chunk.len() {
                    let n = try_shared(&mut stream, chunk.slice(offset..))?;
                    if n == 0 {
                        // Rust parks on this root's own admission predicate.
                        return stream
                            .write_chunk(chunk.slice(offset..))
                            .await
                            .map_err(stream_err);
                    }
                    offset += n;
                }
                Ok(())
            });
        }
        Input::Copy(input) => input,
    };
    rt::future_on_loop(py, async move {
        let stream = part.get().0.acquire().await?;
        let mut offset = 0;
        while offset < input.len {
            let grant = match prefix(&stream, input.len - offset)? {
                Some(grant) => grant,
                None => stream
                    .reserve(1, 0, Attribution::Core)
                    .await
                    .map_err(|e| admission_error(e, &stream.handle()))?,
            };
            offset += Python::attach(|py| input.commit(py, offset, grant))?;
        }
        Ok(rt::deferred(|py| Ok(py.None())))
    })
}

pub(super) fn one(
    stream: &mut zmux::SendStream,
    data: &Bound<'_, PyAny>,
) -> PyResult<(usize, usize)> {
    let input = match Input::new(data)? {
        Input::Shared(view) => {
            let len = view.len();
            return Ok((try_shared(stream, view)?, len));
        }
        Input::Copy(input) => input,
    };
    let len = input.len;
    if len == 0 {
        return Ok((0, 0));
    }
    let Some(grant) = prefix(stream, len)? else {
        return Ok((0, len));
    };
    Ok((input.commit(data.py(), 0, grant)?, len))
}

pub(super) fn vector(stream: &mut zmux::SendStream, buffers: &Bound<'_, PyAny>) -> PyResult<usize> {
    let mut total = 0;
    for item in buffers.try_iter()? {
        match item.and_then(|b| one(stream, &b)) {
            Ok((n, len)) => {
                total += n;
                if n < len {
                    break;
                }
            }
            Err(_) if total != 0 => break,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

enum Payload {
    Frozen(Vec<u8>),
    Shared(Chunk),
}

// Reject repeated transitions at the Python boundary before calling
// reservation methods with strict preconditions.
#[derive(PartialEq, Eq)]
enum Stage {
    Reserved,
    Queued,
    Flushing,
}

// Payload drops before the ticket on all abandonment paths.
struct Batch {
    payload: Payload,
    ticket: WriteReservation,
    stage: Stage,
    #[cfg(feature = "test-hooks")]
    segments: usize,
}

/// One funded convenience write. It can be consumed only once.
#[pyclass(frozen, module = "zmux._zmux", name = "_WriteBatch")]
pub(super) struct WriteBatch {
    pending: Arc<StdMutex<Option<Batch>>>,
    _close: rt::OnClose,
}

impl WriteBatch {
    pub(super) fn reserve(
        handle: &zmux::StreamHandle,
        data: &Bound<'_, PyAny>,
        overhead: usize,
        segments: usize,
    ) -> PyResult<Self> {
        let py = data.py();
        let lp = rt::LoopRef::running(py, "StreamPairWriter.write")?;
        let input = Input::new(data)?;
        // Only binding-owned state belongs here. Rust prices the core
        // descriptor and the queued payload.
        let native = size_of::<StdMutex<Option<Batch>>>()
            + size_of::<[usize; 2]>() // Arc header
            + size_of::<std::sync::Weak<StdMutex<Option<Batch>>>>()
            + size_of::<(usize, Box<dyn FnOnce() + Send>)>(); // shutdown hook
        let wrapper = py
            .get_type::<Self>()
            .getattr("__basicsize__")?
            .extract::<usize>()?;
        // Only external metadata belongs in overhead. Root capacity and
        // deduplication are resolved together by the core at reservation.
        let metadata = overhead.saturating_add(native + wrapper);
        let options = zmux::WriteOptions { segments };
        let (payload, ticket) = match input {
            Input::Shared(view) => {
                let ticket = py
                    .detach(|| {
                        handle.try_reserve_chunk_with(
                            &view,
                            metadata,
                            Attribution::Asyncio,
                            &options,
                        )
                    })
                    .map_err(|e| admission_error(e, handle))?;
                (Payload::Shared(view), ticket)
            }
            Input::Copy(export) => {
                let ticket = py
                    .detach(|| {
                        handle.try_reserve_with(
                            export.len,
                            metadata,
                            Attribution::Asyncio,
                            &options,
                        )
                    })
                    .map_err(|e| admission_error(e, handle))?;
                // Freeze synchronously in one unique exact-size root.
                let mut payload = vec![0; export.len];
                export.fill(py, 0, &mut payload)?;
                (Payload::Frozen(payload), ticket)
            }
        };
        let pending = Arc::new(StdMutex::new(Some(Batch {
            payload,
            ticket,
            stage: Stage::Reserved,
            #[cfg(feature = "test-hooks")]
            segments,
        })));
        let weak = Arc::downgrade(&pending);
        let close = lp.on_close(
            weak.as_ptr() as usize,
            Box::new(move || {
                if let Some(slot) = weak.upgrade() {
                    let old = lock(&slot).take();
                    drop(old);
                }
            }),
        );
        Ok(Self {
            pending,
            _close: close,
        })
    }
}

#[pymethods]
impl WriteBatch {
    /// Publish acceptance by the asyncio queue, after freezing succeeds.
    fn mark_queued(&self) -> PyResult<()> {
        let mut slot = lock(&self.pending);
        let batch = slot
            .as_mut()
            .filter(|b| b.stage == Stage::Reserved)
            .ok_or_else(taken)?;
        batch.ticket.mark_queued();
        batch.stage = Stage::Queued;
        Ok(())
    }

    /// Move this entry out of the FIFO and into the active flush.
    fn begin_flush(&self) -> PyResult<()> {
        let mut slot = lock(&self.pending);
        let batch = slot
            .as_mut()
            .filter(|b| b.stage == Stage::Queued)
            .ok_or_else(taken)?;
        batch.ticket.begin_flush();
        batch.stage = Stage::Flushing;
        Ok(())
    }

    /// Step a split handoff on a funded immutable root in a contract test.
    #[cfg(feature = "test-hooks")]
    #[pyo3(name = "_commit_prefix")]
    fn commit_prefix(&self, py: Python<'_>, n: usize) -> PyResult<usize> {
        let (grant, prefix) = {
            let mut slot = lock(&self.pending);
            let batch = slot
                .as_mut()
                .filter(|b| b.stage == Stage::Flushing && b.segments > 1)
                .ok_or_else(taken)?;
            let Payload::Shared(view) = &mut batch.payload else {
                return Err(taken());
            };
            if n == 0 || n > view.len().saturating_sub(batch.segments - 1) {
                return Err(taken());
            }
            let prefix = view.slice(..n);
            *view = view.slice(n..);
            batch.segments -= 1;
            (batch.ticket.split_to(n), prefix)
        };
        py.detach(move || accepted(grant.commit_chunk(prefix)))
    }

    /// Transfer the remaining bytes and return the batch overhead.
    fn commit(&self, py: Python<'_>) -> PyResult<usize> {
        let Batch {
            payload, ticket, ..
        } = lock(&self.pending)
            .take_if(|b| b.stage == Stage::Flushing)
            .ok_or_else(taken)?;
        py.detach(move || {
            accepted(match payload {
                Payload::Frozen(data) => ticket.commit_bytes(Bytes::from(data)),
                Payload::Shared(view) => ticket.commit_chunk(view),
            })
        })
    }

    /// Return an unsubmitted batch immediately, even if a traceback holds it.
    fn discard(&self) {
        let pending = lock(&self.pending).take();
        drop(pending);
    }
}

/// A raw core ticket for measuring simultaneous grants without an asyncio
/// queue. Keep the weak probe after commit to observe the last view's drop.
#[cfg(feature = "test-hooks")]
#[pyclass(frozen, module = "zmux._zmux", name = "_TestChunkGrant")]
pub(super) struct TestChunkGrant {
    pending: StdMutex<Option<(Chunk, WriteReservation)>>,
    root: zmux::WeakChunk,
}

#[cfg(feature = "test-hooks")]
impl TestChunkGrant {
    pub(super) fn reserve(handle: &zmux::StreamHandle, data: &Bound<'_, PyAny>) -> PyResult<Self> {
        let Input::Shared(view) = Input::new(data)? else {
            return Err(PyTypeError::new_err("expected an immutable bytes root"));
        };
        let mut ticket = handle
            .try_reserve_chunk(&view, 0, Attribution::Asyncio)
            .map_err(|e| admission_error(e, handle))?;
        ticket.mark_queued();
        Ok(Self {
            root: view.downgrade(),
            pending: StdMutex::new(Some((view, ticket))),
        })
    }
}

#[cfg(feature = "test-hooks")]
#[pymethods]
impl TestChunkGrant {
    /// Commit the reserved view once.
    fn commit(&self) -> PyResult<usize> {
        let (view, ticket) = lock(&self.pending).take().ok_or_else(taken)?;
        accepted(ticket.commit_chunk(view))
    }

    /// Whether the original root can still be upgraded.
    fn alive(&self) -> bool {
        self.root.upgrade().is_some()
    }
}
