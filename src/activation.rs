//! The acceptor's activation hook, the inbound Join report and the listener's
//! attachment callback (`Config.hooks.before_active`, `Config.hooks.inbound_join`,
//! `ListenerConfig.on_pipe_attached`).

use std::sync::Arc;

use pyo3::prelude::*;

use crate::rt::{LoopRef, unit_future_into_py};
use crate::{admission, types};

/// Signals that a `before_active` hook should return: the session ended, or
/// `before_active_timeout` passed. The engine still waits for the return.
#[pyclass(frozen, module = "zmux")]
pub(crate) struct ActiveCancel(zmux::ActiveCancel);

#[pymethods]
impl ActiveCancel {
    /// Whether the hook should return now.
    #[getter]
    fn is_cancelled(&self) -> bool {
        self.0.is_cancelled()
    }

    /// Resolves once the hook should return.
    fn cancelled<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        let cancel = self.0.clone();
        unit_future_into_py(py, async move { cancel.cancelled().await })
    }
}

fn refused() -> Result<(), zmux::ActivationError> {
    Err("activation hook failed".into())
}

/// `Config(before_active=...)`: called on `lp`'s loop with the point, awaited
/// there when it returns an awaitable. An exception refuses the pipe (it is
/// also reported as unraisable).
pub(crate) fn before_active(f: Py<PyAny>, lp: LoopRef) -> zmux::BeforeActive {
    let f = Arc::new(f);
    zmux::BeforeActive::new_async(move |point| {
        lp.decide(
            &f,
            move |f| {
                let py = f.py();
                let obj = types(py)?.getattr("ActivePoint")?.call1((
                    point.session.get(),
                    point.pipe.get(),
                    point.bootstrap,
                    admission::admitted_obj(py, point.admitted.as_ref()),
                    ActiveCancel(point.cancel.clone()),
                ))?;
                f.call1((obj,))
            },
            |_| Ok(Ok(())),
            refused,
        )
    })
}

/// A join's end for `raise`: the variant names the exception's `kind`.
#[derive(Debug)]
struct Ended<'a>(&'a zmux::JoinError);

impl std::fmt::Display for Ended<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the join ended: {:?}", self.0)
    }
}

/// The exception a failed inbound Join reports.
fn join_error(e: &zmux::JoinError) -> PyErr {
    use zmux::JoinError as E;
    let e = &Ended(e);
    match e.0 {
        E::CallerDeadline | E::Timeout => crate::raise("DeadlineExceededError", e, true, None),
        E::Refused | E::Denied | E::AuthorizationChanged | E::UnknownSource | E::Capacity => {
            crate::raise("JoinRefusedError", e, false, None)
        }
        E::Evicted => crate::raise("JoinEvictedError", e, true, None),
        E::ListenerClosed => crate::raise("ListenerClosedError", e, false, None),
        E::PipeGone(carrier) => crate::caused(
            crate::raise("PipeGoneError", e, true, None),
            carrier.as_ref().and_then(crate::carrier_cause),
        ),
        E::PipeAborted => crate::raise("PipeAbortedError", e, false, None),
        E::Handshake(p) => crate::pipe_err(p.clone()),
        E::SessionLost(s) => crate::session_err(s.clone()),
        _ => crate::raise("PipeError", e, false, None),
    }
}

/// `Config(inbound_join=...)`: called once per authorized inbound Join, on
/// `lp`'s loop, with an `InboundJoin`. An exception is reported as unraisable.
pub(crate) fn inbound_join(f: Py<PyAny>, lp: LoopRef) -> zmux::InboundJoinHook {
    let f = Arc::new(f);
    zmux::InboundJoinHook::new(move |join| {
        let f = f.clone();
        lp.post_in_context(move |py| {
            let called = (|| {
                let error = match &join.result {
                    Ok(()) => py.None(),
                    Err(e) => join_error(e).into_value(py).into_any(),
                };
                let obj = types(py)?.getattr("InboundJoin")?.call1((
                    join.pipe.get(),
                    admission::admitted_obj(py, join.admitted.as_ref()),
                    error,
                ))?;
                f.bind(py).call1((obj,)).map(drop)
            })();
            if let Err(e) = called {
                e.write_unraisable(py, Some(f.bind(py)));
            }
        });
    })
}

/// `ListenerConfig(on_pipe_attached=...)`: called once per bootstrap or Join
/// the listener installed, on `lp`'s loop, with the session and the pipe. The
/// session is a handle of the one `Listener.accept` returns. An exception is
/// reported as unraisable.
pub(crate) fn pipe_attached(f: Py<PyAny>, lp: LoopRef) -> zmux::OnPipeAttached {
    let f = Arc::new(f);
    zmux::OnPipeAttached::new(move |session, pipe| {
        let f = f.clone();
        lp.post_in_context(move |py| {
            let called = (|| {
                let session = Py::new(py, crate::Session::new(session))?;
                let pipe = crate::Pipe(pipe, session.clone_ref(py));
                f.bind(py).call1((session, pipe)).map(drop)
            })();
            if let Err(e) = called {
                e.write_unraisable(py, Some(f.bind(py)));
            }
        });
    })
}

pub(crate) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<ActiveCancel>()?;
    Ok(())
}
