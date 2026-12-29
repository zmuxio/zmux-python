//! `PyO3` bindings over the zmux Rust crates. Every I/O operation runs on the
//! tokio runtime of the binding ([`rt`]); Python awaits futures that
//! resolve on its asyncio loop. No protocol logic lives here.

use std::collections::VecDeque;
use std::fmt::{Debug, Display};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use bytes::Bytes;
use pyo3::IntoPyObjectExt;
use pyo3::exceptions::{PyStopAsyncIteration, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::PyType;
use pyo3::types::{PyBytes, PyDict, PyString, PyTuple};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{MappedMutexGuard, Mutex, MutexGuard};
use zmux::shaping::{AccountKind, Budget};

mod activation;
mod admission;
mod choice;
mod control;
mod datagram;
#[cfg(feature = "footprint")]
mod footprint;
mod helpers;
mod host;
mod layer;
#[cfg(feature = "test-hooks")]
mod matrix;
mod memory;
mod owner;
mod packet;
mod part;
use memory::MemoryBudget;
mod physical;
mod prefix;
mod rt;
mod seal;
mod shaping;
mod splice;
mod takeover;
mod write;
use admission::Admission;
use helpers::lock;
use rt::future_into_py;

// ---- errors ---------------------------------------------------------------------------

fn kind_of(e: &impl Debug) -> String {
    let s = format!("{e:?}");
    s.split(['(', ' ', '{']).next().unwrap_or("").to_owned()
}

/// The `zmux` exception class `name` (module `zmux._errors`).
pub(crate) fn err_type<'p>(py: Python<'p>, name: &str) -> Bound<'p, PyType> {
    static ERRORS: PyOnceLock<Py<PyModule>> = PyOnceLock::new();
    let m = ERRORS
        .get_or_try_init(py, || py.import("zmux._errors").map(Bound::unbind))
        .expect("zmux._errors is importable")
        .bind(py);
    m.getattr(name)
        .and_then(|t| Ok(t.cast_into::<PyType>()?))
        .expect("a zmux exception class")
}

/// An exception of the class `name` with the message `msg`.
pub(crate) fn new_err(name: &'static str, msg: impl Into<String>) -> PyErr {
    let msg = msg.into();
    rt::lazy_err(move |py| PyErr::from_type(err_type(py, name), msg))
}

/// Builds an exception of the class `name` with the attributes `kind`,
/// `retryable` and `code`.
pub(crate) fn raise(
    name: &'static str,
    e: &(impl Debug + Display),
    retryable: bool,
    code: Option<u64>,
) -> PyErr {
    raise_kind(name, e.to_string(), kind_of(e), retryable, code)
}

/// Builds the same metadata for adapter errors with an explicitly named kind.
fn raise_kind(
    name: &'static str,
    msg: impl Into<String>,
    kind: impl Into<String>,
    retryable: bool,
    code: Option<u64>,
) -> PyErr {
    let (msg, kind) = (msg.into(), kind.into());
    rt::lazy_err(move |py| {
        let err = PyErr::from_type(err_type(py, name), msg);
        let v = err.value(py);
        let _ = v.setattr("kind", typed(py, "ErrorKind", kind));
        let _ = v.setattr("retryable", retryable);
        let _ = v.setattr("code", code);
        err
    })
}

/// A `zmux._types` enum member for `v`, or `v` itself when unknown.
pub(crate) fn typed<'p>(py: Python<'p>, enum_name: &str, v: String) -> Bound<'p, PyAny> {
    types(py)
        .and_then(|t| t.getattr("_enum_of")?.call1((t.getattr(enum_name)?, &v)))
        .unwrap_or_else(|_| v.into_pyobject(py).unwrap().into_any())
}

fn types(py: Python<'_>) -> PyResult<Bound<'_, PyModule>> {
    py.import("zmux._types")
}

fn session_err(e: zmux::SessionError) -> PyErr {
    use zmux::SessionError as E;
    if let E::WithDrainIncomplete(cause) = e {
        return rt::decorate(session_err(*cause), |py, v| {
            let _ = v.setattr("__cause__", session_err(E::DrainIncomplete).into_value(py));
        });
    }
    let (code, reason, remote) = match &e {
        E::ApplicationClosed {
            code,
            reason,
            remote,
        } => (Some(code.into_inner()), Some(reason.clone()), Some(*remote)),
        E::TransportClosed {
            code,
            reason,
            remote,
            ..
        } => (Some(code.0), Some(reason.clone()), Some(*remote)),
        E::IdleTimeout { remote } => (None, None, Some(*remote)),
        _ => (None, None, None),
    };
    let (code, reason, remote) = match &e {
        E::ResumeFailed { reason, remote } => (code, Some(reason.clone()), Some(*remote)),
        _ => (code, reason, remote),
    };
    let r = e.is_retryable();
    let last = match &e {
        E::ResumeTimeout { last } | E::PipesLost { last } => last.clone(),
        _ => None,
    };
    let err = match &e {
        E::DrainIncomplete => raise("DrainIncompleteError", &e, false, None),
        E::ApplicationClosed { .. } => raise("ApplicationClosedError", &e, r, code),
        E::TransportClosed {
            code: zmux::TransportErrorCode::CONNECTION_REFUSED,
            ..
        } => rt::decorate(raise("ConnectionRefusedError", &e, true, code), |py, v| {
            let _ = v.setattr("kind", typed(py, "ErrorKind", "ConnectionRefused".into()));
        }),
        E::TransportClosed { .. } => raise("TransportClosedError", &e, r, code),
        E::IdleTimeout { .. } => raise("IdleTimeoutError", &e, r, code),
        E::HandshakeTimeout => raise("HandshakeTimeoutError", &e, r, code),
        E::ResumeTimeout { .. } => raise("ResumeTimeoutError", &e, r, code),
        E::PipesLost { .. } => raise("PipesLostError", &e, r, code),
        E::ResumeFailed { .. } => raise("ResumeFailedError", &e, r, code),
        _ => raise("SessionClosedError", &e, r, code),
    };
    let cause = match &e {
        E::HandshakeFailed(e) => carrier_cause(e),
        _ => last.map(|l| pipe_err(zmux::PipeError::Failed(l))),
    };
    let transport = match e {
        E::TransportClosed {
            frame_type,
            details,
            ..
        } => Some((frame_type, details)),
        _ => None,
    };
    rt::decorate(err, move |py, v| {
        let _ = v.setattr("reason", reason.map(|r| PyBytes::new(py, &r)));
        let _ = v.setattr("remote", remote);
        if let Some((frame_type, details)) = transport {
            let _ = v.setattr("frame_type", frame_type);
            let details = details.into_iter().map(|(k, v)| (k.name(), v));
            if let Ok(details) = PyTuple::new(py, details) {
                let _ = v.setattr("details", details);
            }
        }
        if let Some(c) = cause {
            let _ = v.setattr("__cause__", c.into_value(py));
        }
    })
}

fn preamble_err(e: &(impl Debug + Display), max: u64, retryable: bool) -> PyErr {
    rt::decorate(
        raise("PreambleTooLargeError", e, retryable, None),
        move |_, v| {
            let _ = v.setattr("max", max);
        },
    )
}

fn stream_err(e: zmux::StreamError) -> PyErr {
    match &e {
        zmux::StreamError::MemoryBudget { permanent } => write::budget_error(*permanent),
        zmux::StreamError::Reset {
            code,
            reliable_size,
        } => {
            let err = raise(
                "StreamResetError",
                &e,
                e.is_retryable(),
                Some(code.into_inner()),
            );
            let reliable_size = *reliable_size;
            rt::decorate(err, move |_, v| {
                let _ = v.setattr("reliable_size", reliable_size);
            })
        }
        zmux::StreamError::Stopped(code) => raise(
            "StreamStoppedError",
            &e,
            e.is_retryable(),
            Some(code.into_inner()),
        ),
        zmux::StreamError::SessionLost(s) => session_err(s.clone()),
        zmux::StreamError::PreambleTooLarge { max } => preamble_err(&e, *max, e.is_retryable()),
        zmux::StreamError::Rejected => raise("StreamRejectedError", &e, e.is_retryable(), None),
        zmux::StreamError::GoingAway => raise("GoingAwayError", &e, e.is_retryable(), None),
        zmux::StreamError::ClosedLocally => raise("StreamClosedError", &e, false, None),
        zmux::StreamError::BorrowLimit => raise("BorrowLimitError", &e, false, None),
        zmux::StreamError::NotNegotiated => raise("NotNegotiatedError", &e, false, None),
        zmux::StreamError::NotEstablished => raise("NotEstablishedError", &e, false, None),
        zmux::StreamError::InvalidArgument => raise("InvalidArgumentError", &e, false, None),
        _ => raise("StreamError", &e, e.is_retryable(), None),
    }
}

/// An open's failure, classified by what happened.
fn open_err(e: zmux::OpenError) -> PyErr {
    match &e {
        zmux::OpenError::MemoryBudget => raise("MemoryBudgetError", &e, false, None),
        zmux::OpenError::SessionLost(s) => session_err(s.clone()),
        zmux::OpenError::PreambleTooLarge { max } => preamble_err(&e, *max, e.is_retryable()),
        zmux::OpenError::GoingAway => raise("GoingAwayError", &e, e.is_retryable(), None),
        zmux::OpenError::NotNegotiated => raise("NotNegotiatedError", &e, false, None),
        zmux::OpenError::NotEstablished => raise("NotEstablishedError", &e, false, None),
        zmux::OpenError::InvalidArgument => raise("InvalidArgumentError", &e, false, None),
        _ => raise("StreamError", &e, e.is_retryable(), None),
    }
}

fn datagram_err(e: zmux::DatagramError) -> PyErr {
    match &e {
        zmux::DatagramError::SessionLost(s) => session_err(s.clone()),
        zmux::DatagramError::NotNegotiated => raise("NotNegotiatedError", &e, false, None),
        zmux::DatagramError::ClosedStream => raise("StreamClosedError", &e, false, None),
        zmux::DatagramError::TooLarge { max } => {
            let max = *max;
            rt::decorate(
                raise("DatagramTooLargeError", &e, false, None),
                move |_, v| {
                    let _ = v.setattr("max", max);
                },
            )
        }
        zmux::DatagramError::Dropped(reason) => {
            let reason = helpers::snake(&kind_of(reason));
            rt::decorate(
                raise("DatagramDroppedError", &e, false, None),
                move |py, v| {
                    let _ = v.setattr("reason", typed(py, "DatagramDrop", reason));
                },
            )
        }
        zmux::DatagramError::ResourceExhausted => write::budget_error(false),
        zmux::DatagramError::Blocked => raise("DatagramBlockedError", &e, false, None),
        _ => raise("DatagramError", &e, e.is_retryable(), None),
    }
}

fn pipe_err(e: zmux::PipeError) -> PyErr {
    use zmux::PipeFailure as F;
    if let zmux::PipeError::CallerCancelled(Some(error)) | zmux::PipeError::Io(error) = &e
        && let Some(original) = error
            .get_ref()
            .and_then(|cause| cause.downcast_ref::<PyErr>())
    {
        return Python::attach(|py| original.clone_ref(py));
    }
    match &e {
        zmux::PipeError::MemoryBudget => raise("MemoryBudgetError", &e, false, None),
        zmux::PipeError::Failed(zmux::PipeFailure::CallerDeadline) => {
            raise("DeadlineExceededError", &e, false, None)
        }
        zmux::PipeError::SessionLost(s) => session_err(s.clone()),
        zmux::PipeError::InvalidOptions(_) | zmux::PipeError::InvalidArgument => {
            raise("InvalidArgumentError", &e, false, None)
        }
        zmux::PipeError::NotNegotiated => raise("NotNegotiatedError", &e, false, None),
        zmux::PipeError::NotEstablished => raise("NotEstablishedError", &e, true, None),
        zmux::PipeError::JoinPending(_) => raise("JoinPendingError", &e, e.is_retryable(), None),
        zmux::PipeError::JoinSecretSet => raise("JoinSecretSetError", &e, false, None),
        zmux::PipeError::UnknownPipe => raise("PipeGoneError", &e, false, None),
        zmux::PipeError::WrongDirection => raise("PipeDirectionError", &e, false, None),
        zmux::PipeError::NotHeld => raise("PipeNotHeldError", &e, false, None),
        // The peer sent an authenticated refusal. Closing without a Reply
        // follows the underlying confirmation failure instead.
        zmux::PipeError::Failed(F::JoinRefused) => {
            raise("JoinRefusedError", &e, e.is_retryable(), None)
        }
        zmux::PipeError::Failed(F::JoinTimedOut) => {
            raise("DeadlineExceededError", &e, e.is_retryable(), None)
        }
        zmux::PipeError::Failed(F::Aborted) => {
            raise("PipeAbortedError", &e, e.is_retryable(), None)
        }
        zmux::PipeError::Failed(F::Carrier(carrier)) => caused(
            raise("PipeError", &e, e.is_retryable(), None),
            carrier_cause(carrier),
        ),
        zmux::PipeError::Io(error) => caused(
            raise("PipeError", &e, e.is_retryable(), None),
            carrier_cause(&error.clone().into()),
        ),
        _ => raise("PipeError", &e, e.is_retryable(), None),
    }
}

/// A prepared join and explicit capacity changes share the same error boundary.
/// The attempt owner has already settled the outcome before we see it.
fn change_error(error: zmux::ChangeError) -> PyErr {
    use zmux::{AttemptReason, ChangeError, PipeError, PipeFailure};
    match error {
        ChangeError::Closed(e) => session_err(e),
        ChangeError::Drain(e) => pipe_err(e),
        ChangeError::NotNegotiated => pipe_err(PipeError::NotNegotiated),
        ChangeError::Deadline => pipe_err(PipeError::Failed(PipeFailure::CallerDeadline)),
        ChangeError::Capacity => raise("JoinPendingError", &error, true, None),
        ChangeError::Attempt { reason, error } => {
            let name = kind_of(&reason);
            let outer = match reason {
                AttemptReason::Deadline => pipe_err(PipeError::Failed(PipeFailure::JoinTimedOut)),
                AttemptReason::JoinRefused => pipe_err(PipeError::Failed(PipeFailure::JoinRefused)),
                _ => raise_kind(
                    "CapacityChangeError",
                    format!("Join ended with {name}"),
                    name.clone(),
                    false,
                    None,
                ),
            };
            let cause = error.map(pipe_err);
            rt::decorate(outer, move |py, value| {
                let _ = value.setattr("reason", name);
                if let Some(cause) = cause {
                    let _ = value.setattr("__cause__", cause.into_value(py));
                }
            })
        }
        _ => raise("CapacityChangeError", &error, false, None),
    }
}

/// An invalid configuration value: `InvalidArgumentError` of kind `InvalidConfig`.
fn config_err(e: zmux::InvalidConfig) -> PyErr {
    raise("InvalidArgumentError", &e, false, None)
}

fn connect_err(e: zmux::ConnectError) -> PyErr {
    match &e {
        zmux::ConnectError::MemoryBudget => raise("MemoryBudgetError", &e, false, None),
        zmux::ConnectError::SessionLost(s) => session_err(s.clone()),
        zmux::ConnectError::InvalidConfig(_) => raise("InvalidArgumentError", &e, false, None),
        zmux::ConnectError::Io(error) => caused(
            raise("ConnectError", &e, e.is_retryable(), None),
            carrier_cause(&error.clone().into()),
        ),
        _ => raise("ConnectError", &e, e.is_retryable(), None),
    }
}

fn export_err(e: zmux::ExportError) -> PyErr {
    let retryable = matches!(e, zmux::ExportError::Unavailable);
    if matches!(e, zmux::ExportError::NoExporter) {
        return raise("NoExporterError", &e, retryable, None);
    }
    raise("ExportError", &e, retryable, None)
}

/// A Python exception carried through a core I/O callback.
fn py_io(e: PyErr) -> std::io::Error {
    std::io::Error::other(e)
}

/// `err` with `cause` as its `__cause__`.
pub(crate) fn caused(err: PyErr, cause: Option<PyErr>) -> PyErr {
    let Some(cause) = cause else { return err };
    rt::decorate(err, move |py, v| {
        let _ = v.setattr("__cause__", cause.into_value(py));
    })
}

/// The exception of the error a carrier failed with, when its type has one:
/// the exception itself for a carrier in Python.
pub(crate) fn typed_err(e: &zmux::CarrierError) -> Option<PyErr> {
    let source = std::error::Error::source(e)?;
    macro_rules! dispatch {
        ($($ty:ty => $map:expr),+ $(,)?) => {
            $(
                if let Some(e) = source.downcast_ref::<$ty>() {
                    return Some(($map)(e.clone()));
                }
            )+
        };
    }
    if let Some(e) = source.downcast_ref::<PyErr>() {
        return Some(Python::attach(|py| e.clone_ref(py)));
    }
    dispatch!(
        zmux::adapter::redirect::RedirectError => redirect_err,
        zmux::SessionError => session_err,
        zmux::ConnectError => connect_err,
        zmux::PipeError => pipe_err,
        zmux::StreamError => stream_err,
        zmux::OpenError => open_err,
        zmux::DatagramError => datagram_err,
    );
    None
}

/// The `__cause__` of an exception that reports a failed carrier: the one
/// of the carrier's error, else the built-in exception of an I/O error.
/// `None` when the carrier reported no error.
pub(crate) fn carrier_cause(e: &zmux::CarrierError) -> Option<PyErr> {
    let io = e.io_error()?;
    Some(typed_err(e).unwrap_or_else(|| match io.raw_os_error() {
        Some(errno) => pyo3::exceptions::PyOSError::new_err((errno, io.to_string())),
        None => std::io::Error::from(e.clone()).into(),
    }))
}

/// Translates the typed error carried by I/O, or classifies an ordinary
/// I/O failure as `ConnectError`.
fn io_err(e: impl Into<zmux::CarrierError>) -> PyErr {
    let e = e.into();
    typed_err(&e).unwrap_or_else(|| {
        let message = std::io::Error::from(e.clone()).to_string();
        caused(
            raise_kind("ConnectError", message, "Io", false, None),
            carrier_cause(&e),
        )
    })
}

/// A redirect that a carrier did not follow.
fn redirect_err(e: zmux::adapter::redirect::RedirectError) -> PyErr {
    let err = raise_kind("RedirectError", e.to_string(), "Redirect", false, None);
    rt::decorate(err, move |_, v| {
        let _ = v.setattr("status", e.status);
        let _ = v.setattr("location", e.location);
        let _ = v.setattr("reason", e.reason);
    })
}

fn busy() -> PyErr {
    new_err(
        "StreamBusyError",
        "another operation on this stream is in progress",
    )
}

// ---- configuration --------------------------------------------------------------------

fn memory_budget(value: &Bound<'_, PyAny>) -> PyResult<Option<zmux::MemoryBudget>> {
    Ok(value
        .extract::<Option<PyRef<'_, MemoryBudget>>>()?
        .map(|b| b.core().clone()))
}

/// Session configuration from the fields of `zmux.Config`, every one
/// given: a value, `None` for the off or unlimited setting of a field that
/// has one, or a setting object (`zmux.AUTO`, `zmux.STAGED`). An unknown
/// field raises `TypeError`, `None` for a field without an off setting
/// `ValueError`.
#[pyclass(frozen, module = "zmux")]
#[derive(Clone)]
struct Config(Arc<zmux::Config>, rt::LoopRef);

/// Whether `v` is the setting object `name` (`AUTO`, `STAGED`, `INHERIT`,
/// `CLEAR`) of `zmux._types`.
pub(crate) fn is_setting(v: &Bound<'_, PyAny>, name: &str) -> PyResult<bool> {
    Ok(v.is(&types(v.py())?.getattr(name)?))
}

/// The setting object `name` of `zmux._types`.
fn setting<'p>(py: Python<'p>, name: &str) -> PyResult<Bound<'p, PyAny>> {
    types(py)?.getattr(name)
}

/// A Python optional value, with None treated as absent.
fn optional<'a, 'py>(v: &'a Bound<'py, PyAny>) -> Option<&'a Bound<'py, PyAny>> {
    (!v.is_none()).then_some(v)
}

/// `ValueError` for `None` given to a field without an off setting.
fn required<'a, 'py>(name: &str, v: &'a Bound<'py, PyAny>) -> PyResult<&'a Bound<'py, PyAny>> {
    if v.is_none() {
        return Err(PyValueError::new_err(format!(
            "{name} has no off setting: give a value or leave it out"
        )));
    }
    Ok(v)
}

/// A non-negative duration of the field `name` in seconds.
fn field_secs(name: &str, v: &Bound<'_, PyAny>) -> PyResult<Duration> {
    seconds(name, required(name, v)?.extract()?)
}

/// A timer or period in seconds; `None` is no timeout or off.
fn field_opt_secs(name: &str, v: &Bound<'_, PyAny>) -> PyResult<Option<Duration>> {
    if v.is_none() {
        return Ok(None);
    }
    field_secs(name, v).map(Some)
}

/// Millisecond wire deadlines reject sub-millisecond input before conversion
/// to Rust's nanosecond precision can round it up.
fn field_wire_timeout(name: &str, v: &Bound<'_, PyAny>) -> PyResult<Option<Duration>> {
    if v.is_none() {
        return Ok(None);
    }
    let value: f64 = v.extract()?;
    if (0.0..0.001).contains(&value) {
        return Err(PyValueError::new_err(format!(
            "{name}={value}: set at least 0.001 s or use None to turn it off"
        )));
    }
    seconds(name, value).map(Some)
}

fn safe_count(v: &Bound<'_, PyAny>) -> String {
    if v.is_exact_instance_of::<pyo3::types::PyInt>()
        && let Ok(i) = v.extract::<i128>()
    {
        return i.to_string();
    }
    "<invalid>".into()
}

/// A count of the field `name`.
fn field_count<T: for<'a, 'py> FromPyObject<'a, 'py>>(
    name: &str,
    v: &Bound<'_, PyAny>,
) -> PyResult<T> {
    required(name, v)?.extract().map_err(|_| {
        PyValueError::new_err(format!(
            "{name}={}: set a non-negative integer in range for {}",
            safe_count(v),
            std::any::type_name::<T>()
        ))
    })
}

/// A cap: `zmux.AUTO` is auto, a value fixes it.
fn field_cap(name: &str, v: &Bound<'_, PyAny>) -> PyResult<zmux::Cap> {
    if is_setting(v, "AUTO")? {
        return Ok(zmux::Cap::Auto);
    }
    Ok(zmux::Cap::Fixed(field_count(name, v)?))
}

/// The Python value of a cap.
fn cap_obj(py: Python<'_>, c: zmux::Cap) -> PyResult<Bound<'_, PyAny>> {
    match c {
        zmux::Cap::Auto => setting(py, "AUTO"),
        zmux::Cap::Fixed(v) => Ok(v.into_pyobject(py)?.into_any()),
    }
}

/// A period: `None` off, `zmux.AUTO` derived, else a value in seconds.
fn opt_cap_secs(name: &str, v: &Bound<'_, PyAny>) -> PyResult<Option<zmux::Cap<Duration>>> {
    if v.is_none() {
        return Ok(None);
    }
    if is_setting(v, "AUTO")? {
        return Ok(Some(zmux::Cap::Auto));
    }
    Ok(Some(zmux::Cap::Fixed(field_secs(name, v)?)))
}

/// The Python value of a period that can be off or derived.
fn opt_cap_obj(py: Python<'_>, p: Option<zmux::Cap<Duration>>) -> PyResult<Bound<'_, PyAny>> {
    match p {
        None => Ok(py.None().into_bound(py)),
        Some(zmux::Cap::Auto) => setting(py, "AUTO"),
        Some(zmux::Cap::Fixed(d)) => Ok(d.as_secs_f64().into_pyobject(py)?.into_any()),
    }
}

const SCHEDULERS: &[(&str, zmux::sched::Scheduler)] = {
    use zmux::sched::Scheduler as S;
    &[
        ("affinity", S::Affinity),
        ("session-affinity", S::SessionAffinity),
        ("spread-eta", S::SpreadEta),
        ("spread-round-robin", S::SpreadRoundRobin),
        ("spread-rate-weighted", S::SpreadRateWeighted),
    ]
};

/// The scheduling policy of a name.
fn policy(name: &str) -> PyResult<zmux::sched::Scheduler> {
    SCHEDULERS
        .iter()
        .find(|(label, _)| *label == name)
        .map(|(_, policy)| policy.clone())
        .ok_or_else(|| PyValueError::new_err(format!("unknown scheduler {name:?}")))
}

/// The scheduling policy of a `zmux.Scheduler` or its name; `None` is none.
fn scheduler_of(v: Option<&Bound<'_, PyAny>>) -> PyResult<Option<zmux::sched::Scheduler>> {
    match v {
        Some(v) if !v.is_none() => policy(&v.str()?.extract::<String>()?).map(Some),
        _ => Ok(None),
    }
}

/// The name of a built-in scheduling policy.
fn policy_name(p: &zmux::sched::Scheduler) -> &'static str {
    SCHEDULERS
        .iter()
        .find(|(_, policy)| policy == p)
        .map_or("affinity", |(name, _)| *name)
}

/// The native backoff of a `zmux.Backoff`.
pub(crate) fn backoff_of(v: &Bound<'_, PyAny>) -> PyResult<zmux::Backoff> {
    let min = field_secs("min", &v.getattr("min")?)?;
    let max = field_secs("max", &v.getattr("max")?)?;
    let mut b = zmux::Backoff::new(min, max);
    b.jitter = required("jitter", &v.getattr("jitter")?)?.extract()?;
    b.jitter_up = v.getattr("jitter_up")?.extract()?;
    b.validate().map_err(value_err)?;
    Ok(b)
}

/// Borrow JSON text from a string or bytes object.
fn json_text<'a>(value: &'a Bound<'_, PyAny>) -> PyResult<Option<&'a [u8]>> {
    if let Ok(s) = value.cast::<PyString>() {
        return Ok(Some(s.to_str()?.as_bytes()));
    }
    Ok(value.cast::<PyBytes>().ok().map(PyBytesMethods::as_bytes))
}

/// An integer argument: a value outside the Rust type's range (negative for
/// an unsigned one, or too large) is `ValueError`, as every out-of-range
/// argument is, where `PyO3` raises `OverflowError`.
pub(crate) fn ranged<T>(obj: &Bound<'_, PyAny>) -> PyResult<T>
where
    T: for<'a, 'py> FromPyObject<'a, 'py, Error = PyErr>,
{
    obj.extract::<T>().map_err(|e| {
        if e.is_instance_of::<pyo3::exceptions::PyOverflowError>(obj.py()) {
            PyValueError::new_err(format!("{obj} is out of range"))
        } else {
            e
        }
    })
}

/// [`ranged`] for an argument that may be `None`.
pub(crate) fn ranged_opt<T>(obj: &Bound<'_, PyAny>) -> PyResult<Option<T>>
where
    T: for<'a, 'py> FromPyObject<'a, 'py, Error = PyErr>,
{
    if obj.is_none() {
        Ok(None)
    } else {
        ranged(obj).map(Some)
    }
}

/// zmux's log level as `logging`'s.
fn log_level(level: zmux::LogLevel) -> u8 {
    match level {
        zmux::LogLevel::Debug => 10,
        zmux::LogLevel::Info => 20,
        zmux::LogLevel::Warn => 30,
        _ => 40,
    }
}

/// Calls `method` of `target` with `args`; an exception is reported as
/// unraisable.
fn tell<'py>(
    target: &Bound<'py, PyAny>,
    method: &str,
    args: impl FnOnce() -> PyResult<Bound<'py, PyTuple>>,
) {
    if let Err(e) = args().and_then(|a| target.call_method1(method, a)) {
        e.write_unraisable(target.py(), Some(target));
    }
}

/// The Python observers of a subscription: a `logging.Logger` and a `zmux.Tracer`.
#[derive(Default)]
struct Observers {
    logger: Option<Py<PyAny>>,
    tracer: Option<Py<PyAny>>,
}

impl Observers {
    fn is_empty(&self) -> bool {
        self.logger.is_none() && self.tracer.is_none()
    }

    /// Tells the observer of `e`, on the loop.
    fn deliver(&self, py: Python<'_>, e: zmux::HostEvent) {
        use zmux::{HostEvent as H, TraceRecord as T};
        let tracer = self.tracer.as_ref().map(|t| t.bind(py));
        match (e, tracer) {
            (H::Log { level, message, .. }, _) => {
                if let Some(l) = &self.logger {
                    tell(l.bind(py), "log", || {
                        (log_level(level), message).into_pyobject(py)
                    });
                }
            }
            (H::Trace { session, record }, Some(t)) => {
                let id = session.get();
                match record {
                    T::Established => tell(t, "established", || (id,).into_pyobject(py)),
                    T::Event(ev) => tell(t, "event", || {
                        PyTuple::new(
                            py,
                            [
                                id.into_pyobject(py)?.into_any().unbind(),
                                event_obj(py, &ev)?,
                            ],
                        )
                    }),
                    T::Dropped(n) => tell(t, "dropped", || (id, n).into_pyobject(py)),
                    T::Closed(reason) => tell(t, "closed", || {
                        (id, session_err(reason).into_value(py)).into_pyobject(py)
                    }),
                    _ => {}
                }
            }
            (H::Overflowed(n), _) => {
                // Only the logger receives a warning about lost log lines.
                if let Some(l) = &self.logger {
                    let text = format!("{n} zmux log lines dropped: the event loop fell behind");
                    tell(l.bind(py), "log", || (30u8, text).into_pyobject(py));
                }
            }
            _ => {}
        }
    }
}

/// The loop that runs `what`'s hooks: the running one, else
/// `NoRunningLoopError`.
fn hook_loop(py: Python<'_>, owner: &str, what: &str) -> PyResult<rt::LoopRef> {
    rt::LoopRef::current(py).map_err(|_| {
        new_err(
            "NoRunningLoopError",
            format!("{what} needs the {owner} made inside a running event loop, which runs it"),
        )
    })
}

/// `authorize_join(facts)`: the acceptor's further check of a join, on
/// `lp`'s loop; falsy or an exception refuses it.
fn authorize_join(f: Py<PyAny>, lp: rt::LoopRef) -> zmux::AuthorizeJoin {
    let f = Arc::new(f);
    let owner = f.clone();
    let auth = zmux::AuthorizeJoin::new_async(move |pipe| {
        lp.decide(
            &f,
            move |f| f.call1((host::join_authorization(f.py(), pipe)?,)),
            |v| v.is_truthy(),
            || false,
        )
    });
    zmux::__private::with_authorizer_owner(auth, owner)
}

/// `allow_connection_window_increase(increase)`, on `lp`'s loop: falsy or
/// an exception refuses the increase.
fn window_increase(f: Py<PyAny>, lp: rt::LoopRef) -> zmux::WindowIncrease {
    let f = Arc::new(f);
    zmux::WindowIncrease::new_async(move |n| {
        lp.decide(&f, move |f| f.call1((n,)), |v| v.is_truthy(), || false)
    })
}

/// The join credentials of a `zmux.PipeAuth`.
fn pipe_auth(v: &Bound<'_, PyAny>) -> PyResult<zmux::PipeAuth> {
    let exporter: bool = v.getattr("exporter")?.extract()?;
    let end_to_end: bool = v.getattr("end_to_end")?.extract()?;
    let psk: Option<Vec<u8>> = v.getattr("psk")?.extract()?;
    let deferred: bool = v.getattr("deferred_psk")?.extract()?;
    Ok(zmux::PipeAuth {
        exporter,
        end_to_end,
        psk: psk.map(zmux::JoinSecret::new),
        deferred_psk: deferred,
    })
}

/// The native settings of a `zmux.Liveness`.
fn liveness(v: &Bound<'_, PyAny>) -> PyResult<zmux::Liveness> {
    let opt = |n: &str| field_opt_secs(n, &v.getattr(n)?);
    let dead = v.getattr("dead_timeout")?;
    Ok(zmux::Liveness {
        keep_alive_period: opt("keep_alive_period")?,
        suspect_floor: field_secs("suspect_floor", &v.getattr("suspect_floor")?)?,
        dead_timeout: dead_timeout(&dead)?,
        standby_probe: opt("standby_probe")?,
        probe_interval: opt_cap_secs("probe_interval", &v.getattr("probe_interval")?)?,
        probe_jitter: required("probe_jitter", &v.getattr("probe_jitter")?)?.extract()?,
    })
}

/// The Python fields of native liveness settings.
fn liveness_fields<'p>(py: Python<'p>, l: &zmux::Liveness) -> PyResult<Bound<'p, PyDict>> {
    let d = PyDict::new(py);
    d.set_item("keep_alive_period", dur(l.keep_alive_period))?;
    d.set_item("suspect_floor", l.suspect_floor.as_secs_f64())?;
    d.set_item("dead_timeout", dead_timeout_obj(py, l.dead_timeout)?)?;
    d.set_item("standby_probe", dur(l.standby_probe))?;
    d.set_item("probe_interval", opt_cap_obj(py, l.probe_interval)?)?;
    d.set_item("probe_jitter", l.probe_jitter)?;
    Ok(d)
}

/// The `zmux.Liveness` of native settings.
fn liveness_obj<'p>(py: Python<'p>, l: &zmux::Liveness) -> PyResult<Bound<'p, PyAny>> {
    types(py)?
        .getattr("Liveness")?
        .call((), Some(&liveness_fields(py, l)?))
}

/// A dead timeout: `AUTO` derived, `None` off (stall-based failure off),
/// else at least 1 s.
fn dead_timeout(v: &Bound<'_, PyAny>) -> PyResult<zmux::DeadTimeout> {
    if is_setting(v, "AUTO")? {
        return Ok(zmux::DeadTimeout::Auto);
    }
    if v.is_none() {
        return Ok(zmux::DeadTimeout::Off);
    }
    Ok(zmux::DeadTimeout::After(field_secs("dead_timeout", v)?))
}

/// The Python value of a dead timeout.
fn dead_timeout_obj(py: Python<'_>, d: zmux::DeadTimeout) -> PyResult<Bound<'_, PyAny>> {
    Ok(match d {
        zmux::DeadTimeout::Auto => setting(py, "AUTO")?,
        zmux::DeadTimeout::Off => py.None().into_bound(py),
        zmux::DeadTimeout::After(t) => t.as_secs_f64().into_pyobject(py)?.into_any(),
    })
}

/// The native policy of a `zmux.EpochPolicy`: `None` never advances by
/// time or by count.
fn epoch_policy(v: &Bound<'_, PyAny>) -> PyResult<zmux::EpochPolicy> {
    Ok(zmux::EpochPolicy {
        period: field_opt_secs("epoch_policy.period", &v.getattr("period")?)?,
        joins: ranged_opt(&v.getattr("joins")?)?,
        after_first_pipe: v.getattr("after_first_pipe")?.extract()?,
        after_resume: v.getattr("after_resume")?.extract()?,
    })
}

/// A field of a pipe's settings that follows the session's unless set.
fn inherit<T>(
    v: &Bound<'_, PyAny>,
    set: impl FnOnce(&Bound<'_, PyAny>) -> PyResult<T>,
) -> PyResult<zmux::Inherit<T>> {
    if is_setting(v, "INHERIT")? {
        return Ok(zmux::Inherit::Session);
    }
    set(v).map(zmux::Inherit::Set)
}

/// The Python value of a field that follows the session's unless set.
fn inherit_obj<'p, T>(
    py: Python<'p>,
    v: zmux::Inherit<T>,
    set: impl FnOnce(T) -> PyResult<Bound<'p, PyAny>>,
) -> PyResult<Bound<'p, PyAny>> {
    match v {
        zmux::Inherit::Session => setting(py, "INHERIT"),
        zmux::Inherit::Set(t) => set(t),
    }
}

/// The native settings of a `zmux.PipeLiveness`.
pub(crate) fn pipe_liveness(v: &Bound<'_, PyAny>) -> PyResult<zmux::PipeLiveness> {
    let get = |n: &str| v.getattr(n);
    let l = zmux::PipeLiveness {
        suspect_floor: inherit(&get("suspect_floor")?, |x| field_secs("suspect_floor", x))?,
        dead_timeout: inherit(&get("dead_timeout")?, dead_timeout)?,
        probe_interval: inherit(&get("probe_interval")?, |x| {
            field_opt_secs("probe_interval", x)
        })?,
        probe_jitter: inherit(&get("probe_jitter")?, |x| {
            required("probe_jitter", x)?.extract()
        })?,
    };
    l.validate().map_err(value_err)?;
    Ok(l)
}

/// The `zmux.PipeLiveness` of native settings.
pub(crate) fn pipe_liveness_obj<'p>(
    py: Python<'p>,
    l: &zmux::PipeLiveness,
) -> PyResult<Bound<'p, PyAny>> {
    let secs = |d: Duration| Ok(d.as_secs_f64().into_pyobject(py)?.into_any());
    let d = PyDict::new(py);
    d.set_item("suspect_floor", inherit_obj(py, l.suspect_floor, secs)?)?;
    d.set_item(
        "dead_timeout",
        inherit_obj(py, l.dead_timeout, |t| dead_timeout_obj(py, t))?,
    )?;
    d.set_item(
        "probe_interval",
        inherit_obj(py, l.probe_interval, |d| {
            Ok(dur(d).into_pyobject(py)?.into_any())
        })?,
    )?;
    d.set_item(
        "probe_jitter",
        inherit_obj(py, l.probe_jitter, |j| Ok(j.into_pyobject(py)?.into_any()))?,
    )?;
    types(py)?.getattr("PipeLiveness")?.call((), Some(&d))
}

/// Validate an `EpochPolicy` at construction using the core's policy validation.
#[pyfunction(name = "_check_epoch_policy")]
fn check_epoch_policy(policy: &Bound<'_, PyAny>) -> PyResult<()> {
    epoch_policy(policy)?.validate().map_err(value_err)
}

fn epoch_fields(e: zmux::EpochPolicy) -> (Option<f64>, Option<u64>, bool, bool) {
    (dur(e.period), e.joins, e.after_first_pipe, e.after_resume)
}

/// A future that panics, for the test of how a panic reaches its awaiter.
#[cfg(feature = "test-hooks")]
#[pyfunction(name = "_panic")]
fn panic_future(py: Python<'_>) -> PyResult<Bound<'_, PyAny>> {
    future_into_py(py, async move {
        std::hint::black_box(Err::<(), &str>("no value")).expect("deliberate");
        Ok(())
    })
}

#[cfg(feature = "test-hooks")]
#[pyfunction(name = "_error_data")]
fn error_data() -> Vec<PyErr> {
    use zmux::{DetailKey, PipeFailure, SessionError};
    let redirect = || {
        let location = "https://elsewhere.example/".to_owned();
        std::io::Error::from(zmux::adapter::redirect::RedirectError::new(
            307,
            location,
            "not followed",
        ))
    };
    vec![
        session_err(SessionError::TransportClosed {
            code: zmux::TransportErrorCode(7),
            frame_type: 8,
            reason: Bytes::from_static(b"limit exceeded"),
            details: vec![(DetailKey::Limit, 1 << 40), (DetailKey::Limit, 7)],
            remote: true,
        }),
        stream_err(zmux::StreamError::Reset {
            code: zmux::VarInt::from_u32(42),
            reliable_size: 1 << 40,
        }),
        session_err(SessionError::ResumeTimeout {
            last: Some(PipeFailure::JoinRefused),
        }),
        session_err(SessionError::PipesLost {
            last: Some(PipeFailure::Aborted),
        }),
        session_err(SessionError::PipesLost { last: None }),
        session_err(SessionError::PipesLost {
            last: Some(PipeFailure::Carrier(redirect().into())),
        }),
        session_err(SessionError::HandshakeFailed(redirect().into())),
        connect_err(zmux::ConnectError::Io(redirect().into())),
        pipe_err(zmux::PipeError::Io(
            std::io::Error::new(std::io::ErrorKind::BrokenPipe, "gone").into(),
        )),
        pipe_err(zmux::PipeError::Failed(PipeFailure::Carrier(
            py_io(PyValueError::new_err("carrier")).into(),
        ))),
        pipe_err(zmux::PipeError::Failed(PipeFailure::Carrier(
            std::io::ErrorKind::UnexpectedEof.into(),
        ))),
    ]
}

/// The library's defaults of the `zmux.Config` fields that hold values,
/// the one source of the Python defaults; `liveness` the defaults of
/// `zmux.Liveness`.
#[pyfunction(name = "_config_defaults")]
fn config_defaults(py: Python<'_>) -> PyResult<Bound<'_, PyDict>> {
    let c = zmux::Config::default();
    let d = PyDict::new(py);
    d.set_item("handshake_timeout", dur(c.timeouts.handshake_timeout))?;
    d.set_item("join_timeout", c.timeouts.join_timeout.as_secs_f64())?;
    d.set_item("max_idle_timeout", dur(c.timeouts.max_idle_timeout))?;
    d.set_item("peer_quality", c.scheduling.peer_quality)?;
    d.set_item(
        "queue_delay_window",
        c.scheduling.queue_delay_window.as_secs_f64(),
    )?;
    d.set_item(
        "initial_stream_receive_window",
        c.windows.initial_stream_receive_window,
    )?;
    d.set_item(
        "max_stream_receive_window",
        cap_obj(py, c.windows.max_stream_receive_window)?,
    )?;
    d.set_item("latency_budget", c.windows.latency_budget.as_secs_f64())?;
    d.set_item(
        "initial_connection_receive_window",
        c.windows.initial_connection_receive_window,
    )?;
    d.set_item(
        "max_connection_receive_window",
        cap_obj(py, c.windows.max_connection_receive_window)?,
    )?;
    d.set_item("memory_budget", c.memory_budget.map(MemoryBudget::wrap))?;
    d.set_item("max_incoming_streams", c.max_incoming_streams)?;
    d.set_item(
        "max_incoming_uni_streams",
        match c.max_incoming_uni_streams {
            zmux::UniCredit::Limit(n) => n.into_pyobject(py)?.into_any(),
            zmux::UniCredit::Staged => setting(py, "STAGED")?,
        },
    )?;
    d.set_item("enable_datagrams", c.enable_datagrams)?;
    d.set_item("datagram_send_queue", c.datagram.send_queue)?;
    d.set_item("datagram_receive_queue", c.datagram.receive_queue)?;
    d.set_item("datagram_stream_queue", c.datagram.stream_queue)?;
    d.set_item("datagram_receive_bytes", c.datagram.receive_bytes)?;
    d.set_item("datagram_send_bytes", c.datagram.send_bytes.get())?;
    d.set_item("datagram", datagram::defaults(py)?)?;
    d.set_item("datagram_queue_delay", dur(c.datagram.queue_delay))?;
    d.set_item("before_active_timeout", dur(c.hooks.before_active_timeout))?;
    d.set_item("send_buffer", c.windows.send_buffer)?;
    d.set_item("max_send_record", c.windows.max_send_record)?;
    d.set_item("max_lanes", c.multipath.max_lanes.get())?;
    d.set_item("resume_timeout", dur(c.multipath.resume_timeout))?;
    d.set_item("join_early_hello", c.multipath.join_early_hello)?;
    d.set_item("scheduler", policy_name(&c.scheduling.scheduler))?;
    d.set_item("spread_chunk", c.scheduling.spread_chunk)?;
    d.set_item("probation", opt_cap_obj(py, c.scheduling.probation)?)?;
    d.set_item("overflow_delay", c.scheduling.overflow_delay.as_secs_f64())?;
    d.set_item(
        "redundancy",
        match c.scheduling.redundancy {
            zmux::Redundancy::Off => "off",
            _ => "urgent",
        },
    )?;
    d.set_item(
        "session_crypto",
        (
            &c.security.session_crypto.suites,
            &c.security.session_crypto.groups,
        ),
    )?;
    d.set_item("epoch_policy", epoch_fields(c.security.epoch_policy))?;
    d.set_item(
        "manual_epoch_policy",
        epoch_fields(zmux::EpochPolicy::MANUAL),
    )?;
    d.set_item("liveness", liveness_fields(py, &c.scheduling.liveness)?)?;
    d.set_item(
        "carrier_early_data",
        c.security.early_data.carrier_early_data,
    )?;
    d.set_item("hold_first_flight", c.security.early_data.hold_first_flight)?;
    // The built-in budget's delay bound and its window, the defaults of a
    // `ShapingBudget` and a `ShapingWindow`.
    let builtin = Budget::lightweight();
    let window = builtin
        .accounts
        .iter()
        .find_map(|a| match a.kind {
            AccountKind::Window(w) => Some(w),
            _ => None,
        })
        .expect("the built-in budget has a window");
    d.set_item(
        "shaping_lightweight",
        (
            window.window_seconds,
            window.extra_bytes_ppm,
            window.floor_bytes,
            builtin.max_added_delay.as_secs_f64(),
        ),
    )?;
    d.set_item("steady_attachments", c.multipath.steady_attachments)?;
    d.set_item("join_headroom", c.multipath.join_headroom)?;
    d.set_item(
        "local_carriers",
        c.multipath.local_carriers.map(std::num::NonZeroUsize::get),
    )?;
    d.set_item("pending_peer_joins", c.multipath.pending_peer_joins.get())?;
    d.set_item("recovery_burst", c.multipath.recovery_burst.get())?;
    d.set_item("revision", c.multipath.revision)?;
    d.set_item(
        "stability_hold",
        c.multipath.stability.hold_for.as_secs_f64(),
    )?;
    Ok(d)
}

/// The fields of a `zmux.ListenerLimits`.
fn limits_dict<'p>(py: Python<'p>, l: &zmux::ListenerLimits) -> PyResult<Bound<'p, PyDict>> {
    let d = PyDict::new(py);
    d.set_item("max_pending", l.max_pending)?;
    d.set_item("max_pending_per_source", l.max_pending_per_source)?;
    d.set_item("max_suspended", l.max_suspended)?;
    d.set_item("handshake_timeout", dur(l.handshake_timeout))?;
    d.set_item("first_record_timeout", l.first_record_timeout.as_secs_f64())?;
    d.set_item("pending_join_timeout", l.pending_join_timeout.as_secs_f64())?;
    d.set_item(
        "session_receive_growth_limit",
        l.session_receive_growth_limit,
    )?;
    d.set_item("source_prefix_v4", l.source_prefix_v4)?;
    d.set_item("source_prefix_v6", l.source_prefix_v6)?;
    Ok(d)
}

/// The library's defaults of the `zmux.ListenerConfig` and
/// `zmux.ListenerLimits` fields that hold
/// values, the one source of the Python defaults.
#[pyfunction(name = "_listener_defaults")]
fn listener_defaults(py: Python<'_>) -> PyResult<Bound<'_, PyDict>> {
    let l = zmux::ListenerConfig::default();
    let d = limits_dict(py, &l.limits)?;
    d.set_item("memory_budget", l.memory_budget.map(MemoryBudget::wrap))?;
    d.set_item("max_record_size", l.max_record_size)?;
    d.set_item("accept_sessions", l.accept_sessions)?;
    d.set_item("max_unaccepted", l.max_unaccepted)?;
    Ok(d)
}

#[pymethods]
impl Config {
    #[new]
    #[pyo3(signature = (**fields))]
    fn new(py: Python<'_>, fields: Option<&Bound<'_, PyDict>>) -> PyResult<Self> {
        let mut c = zmux::Config::default();
        // The loop of the hooks: the running one, else that of first use.
        let lp = rt::LoopRef::lazy(py);
        let mut shaping = shaping::ConfigShaping::default();
        let mut observers = Observers::default();
        let mut accounting_tickets = None;
        for (k, v) in fields.into_iter().flatten() {
            let k: String = k.extract()?;
            let v = &v;
            (|| -> PyResult<()> {
                match k.as_str() {
                    "timeouts.handshake_timeout" => {
                        c.timeouts.handshake_timeout = field_opt_secs(&k, v)?;
                    }
                    "timeouts.join_timeout" => c.timeouts.join_timeout = field_secs(&k, v)?,
                    "timeouts.max_idle_timeout" => {
                        c.timeouts.max_idle_timeout = field_wire_timeout(&k, v)?;
                    }
                    "scheduling.rtt_evidence_validity" => {
                        c.scheduling.rtt_evidence_validity = field_opt_secs(&k, v)?;
                    }
                    "scheduling.min_rtt_evidence_validity" => {
                        c.scheduling.min_rtt_evidence_validity = field_opt_secs(&k, v)?;
                    }
                    "scheduling.peer_quality" => {
                        c.scheduling.peer_quality = required(&k, v)?.extract()?;
                    }
                    "scheduling.queue_delay_window" => {
                        c.scheduling.queue_delay_window = field_secs(&k, v)?;
                    }
                    "scheduling.peer_quality_max_age" => {
                        c.scheduling.peer_quality_max_age = field_opt_secs(&k, v)?;
                    }
                    "scheduling.liveness" => c.scheduling.liveness = liveness(required(&k, v)?)?,
                    "windows.initial_stream_receive_window" => {
                        c.windows.initial_stream_receive_window = field_count(&k, v)?;
                    }
                    "windows.max_stream_receive_window" => {
                        c.windows.max_stream_receive_window = field_cap(&k, v)?;
                    }
                    "windows.latency_budget" => c.windows.latency_budget = field_secs(&k, v)?,
                    "windows.initial_connection_receive_window" => {
                        c.windows.initial_connection_receive_window = field_count(&k, v)?;
                    }
                    "windows.max_connection_receive_window" => {
                        c.windows.max_connection_receive_window = field_cap(&k, v)?;
                    }
                    "memory_budget" => c.memory_budget = memory_budget(v)?,
                    "max_incoming_streams" => c.max_incoming_streams = field_count(&k, v)?,
                    "max_incoming_uni_streams" => {
                        c.max_incoming_uni_streams = if is_setting(v, "STAGED")? {
                            zmux::UniCredit::Staged
                        } else {
                            zmux::UniCredit::Limit(field_count(&k, v)?)
                        };
                    }
                    "enable_datagrams" => c.enable_datagrams = required(&k, v)?.extract()?,
                    "datagram" => datagram::config(v, &mut c.datagram)?,
                    "datagram.send_queue" => c.datagram.send_queue = field_count(&k, v)?,
                    "datagram.receive_queue" => c.datagram.receive_queue = field_count(&k, v)?,
                    "datagram.stream_queue" => {
                        c.datagram.stream_queue =
                            optional(v).map(|v| field_count(&k, v)).transpose()?;
                    }
                    "datagram.receive_bytes" => c.datagram.receive_bytes = field_count(&k, v)?,
                    "datagram.send_bytes" => {
                        c.datagram.send_bytes = std::num::NonZeroUsize::new(field_count(&k, v)?)
                            .ok_or_else(|| {
                                PyValueError::new_err("datagram.send_bytes must be positive")
                            })?;
                    }

                    "runtime.clock_domain" => {
                        if let Some(v) = optional(v) {
                            c.runtime.clock_domain = v.cast::<host::ClockDomain>()?.get().0.clone();
                        }
                    }
                    "multipath" => {
                        let p = control::policy_fields(required(&k, v)?, v, &lp)?;
                        c.multipath.steady_attachments = p.limits.steady_attachments;
                        c.multipath.join_headroom = p.limits.join_headroom;
                        c.multipath.local_carriers = p.limits.local_carriers;
                        c.multipath.pending_peer_joins = p.limits.pending_peer_joins;
                        c.multipath.recovery_burst = p.limits.recovery_burst;
                        c.multipath.revision = p.revision;
                        c.multipath.stability = p.stability;
                        c.multipath.authorize_join = p.authorize_join;
                        c.multipath.candidate_exclusions = p.candidate_exclusions;
                        c.multipath.join_source_routes = p.join_source_routes;
                    }
                    "runtime.accounting_tickets" => {
                        if let Some(value) = optional(v) {
                            accounting_tickets =
                                Some(value.cast::<host::AccountingTickets>()?.get().0.clone());
                        }
                    }
                    "runtime.accounting" => {
                        let value = required(&k, v)?;
                        c.runtime.accounting.enabled = value.getattr("enabled")?.extract()?;
                        c.runtime.accounting.source_limit =
                            field_count("source_limit", &value.getattr("source_limit")?)?;
                        c.runtime.accounting.strict = value.getattr("strict")?.extract()?;
                    }
                    "datagram.queue_delay" => c.datagram.queue_delay = field_opt_secs(&k, v)?,
                    "windows.send_buffer" => c.windows.send_buffer = field_count(&k, v)?,
                    "windows.max_send_record" => c.windows.max_send_record = field_count(&k, v)?,
                    "multipath.max_lanes" => {
                        c.multipath.max_lanes = std::num::NonZeroU64::new(field_count(&k, v)?)
                            .ok_or_else(|| PyValueError::new_err("max_lanes is at least 1"))?;
                    }
                    "multipath.resume_timeout" => {
                        c.multipath.resume_timeout = field_wire_timeout(&k, v)?;
                    }
                    "multipath.join_early_hello" => {
                        c.multipath.join_early_hello = if v.is_none() {
                            None
                        } else {
                            Some(field_count(&k, v)?)
                        };
                    }
                    "scheduling.scheduler" => {
                        c.scheduling.scheduler =
                            policy(&required(&k, v)?.str()?.extract::<String>()?)?;
                    }
                    "scheduling.spread_chunk" => c.scheduling.spread_chunk = field_count(&k, v)?,
                    "scheduling.probation" => c.scheduling.probation = opt_cap_secs(&k, v)?,
                    "scheduling.overflow_delay" => c.scheduling.overflow_delay = field_secs(&k, v)?,
                    "scheduling.redundancy" => {
                        c.scheduling.redundancy =
                            match required(&k, v)?.str()?.extract::<String>()?.as_str() {
                                "urgent" => zmux::Redundancy::Urgent,
                                "off" => zmux::Redundancy::Off,
                                r => {
                                    return Err(PyValueError::new_err(format!(
                                        "redundancy is \"urgent\" or \"off\", not {r:?}"
                                    )));
                                }
                            };
                    }
                    "security.session_crypto" => {
                        c.security.session_crypto = seal::session_crypto_of(required(&k, v)?)?;
                    }
                    "security.epoch_policy" => {
                        c.security.epoch_policy = epoch_policy(required(&k, v)?)?;
                    }
                    "security.early_data.carrier_early_data" => {
                        c.security.early_data.carrier_early_data = required(&k, v)?.extract()?;
                    }
                    "security.early_data.hold_first_flight" => {
                        c.security.early_data.hold_first_flight = required(&k, v)?.extract()?;
                    }
                    "shaping.limits" => {
                        c.shaping.limits = optional(v)
                            .map(shaping::limits_of)
                            .transpose()?
                            .map(Box::new);
                    }
                    "multipath.pipe_auth" => {
                        if let Some(v) = optional(v) {
                            c.multipath.pipe_auth = pipe_auth(v)?;
                        }
                    }
                    "hooks.logger" => observers.logger = optional(v).map(|v| v.clone().unbind()),
                    "hooks.tracer" => observers.tracer = optional(v).map(|v| v.clone().unbind()),
                    "hooks.allow_connection_window_increase" => {
                        c.hooks.allow_connection_window_increase =
                            optional(v).map(|v| window_increase(v.clone().unbind(), lp.clone()));
                    }
                    "security.record_policy" => {
                        c.security.record_policy =
                            optional(v).map(seal::record_policy).transpose()?;
                    }
                    "security.allow_record_mode" => {
                        c.security.allow_record_mode = optional(v)
                            .map(|v| seal::allow_record_mode(v.clone().unbind(), lp.clone()));
                    }
                    "hooks.before_active" => {
                        c.hooks.before_active = optional(v)
                            .map(|v| activation::before_active(v.clone().unbind(), lp.clone()));
                    }
                    "hooks.before_active_timeout" => {
                        c.hooks.before_active_timeout = field_opt_secs(&k, v)?;
                    }
                    "hooks.inbound_join" => {
                        c.hooks.inbound_join = optional(v)
                            .map(|v| activation::inbound_join(v.clone().unbind(), lp.clone()));
                    }
                    "runtime.protocols" => c.runtime.protocols = v.extract()?,
                    "shaping.budget" => shaping.budget = optional(v).cloned(),
                    "shaping.by_carrier" => shaping.kinds = optional(v).cloned(),
                    "shaping.handshake_shaper" => shaping.handshake = optional(v).cloned(),
                    "shaping.bundle" => shaping.bundle = optional(v).cloned(),
                    "shaping.by_variant" => shaping.variants = optional(v).cloned(),
                    _ => return Err(PyTypeError::new_err(format!("unknown Config field {k:?}"))),
                }
                Ok(())
            })()
            .map_err(|cause| {
                let detail = cause.value(py).to_string();
                let path = if detail.starts_with(&k) {
                    detail
                } else if matches!(k.as_str(), "multipath" | "datagram") {
                    format!("{k}.{detail}")
                } else {
                    format!("{k}: {detail}")
                };
                let err = raise_kind(
                    "InvalidArgumentError",
                    format!("invalid {path}"),
                    "InvalidConfig",
                    false,
                    None,
                );
                err.set_cause(py, Some(cause));
                err
            })?;
        }
        if let Some(tickets) = accounting_tickets {
            c = c.with_accounting_tickets(&tickets);
        }
        let observing = if observers.is_empty() {
            None
        } else {
            let events = c.events();
            if observers.logger.is_none() {
                c.hooks.logger = None;
            }
            if observers.tracer.is_none() {
                c.hooks.tracer = None;
            }
            Some(events)
        };
        shaping.apply(&mut c)?;
        c.validate().map_err(config_err)?;
        if let Some(events) = observing {
            lp.observe(events, move |py, e| observers.deliver(py, e))?;
        }
        Ok(Config(Arc::new(c), lp))
    }
}

/// The native configuration of a `zmux.Config` (or of this class itself).
fn cfg(c: Option<Bound<'_, PyAny>>) -> PyResult<Arc<zmux::Config>> {
    let Some(c) = c else {
        return Ok(Arc::default());
    };
    let n = if c.is_instance_of::<Config>() {
        c
    } else {
        c.getattr("_native")?
    };
    let c = n.extract::<PyRef<'_, Config>>()?;
    // Its Python hooks run on the loop of its first use.
    c.1.bind(n.py());
    Ok(c.0.clone())
}

/// TLS settings for the TLS and QUIC carriers (rustls). PEM `str` arguments are
/// file paths, `bytes` arguments are PEM contents.
#[pyclass(frozen, module = "zmux")]
#[derive(Clone)]
struct TlsConfig {
    cert: Option<Vec<u8>>,
    key: Option<Vec<u8>>,
    ca: Option<Vec<u8>>,
    verify: bool,
    alpn: Vec<Vec<u8>>,
}

#[derive(FromPyObject)]
enum Pem {
    Path(std::path::PathBuf),
    Data(Vec<u8>),
}

impl Pem {
    fn load(self) -> PyResult<Vec<u8>> {
        match self {
            Pem::Path(p) => std::fs::read(&p)
                .map_err(|e| PyValueError::new_err(format!("{}: {e}", p.display()))),
            Pem::Data(d) => Ok(d),
        }
    }
}

/// Returns the TLS ALPN list for a raw QUIC client or server.
#[pyfunction]
#[pyo3(signature = (identifier=""))]
fn next_protos(identifier: &str) -> Vec<String> {
    zmux::next_protos(identifier.as_bytes())
        .into_iter()
        .map(|id| String::from_utf8(id).expect("ALPN derived from UTF-8"))
        .collect()
}

/// zmux's default ALPN identifiers.
fn zmux_alpn() -> Vec<Vec<u8>> {
    zmux::next_protos(b"")
}

/// HTTP/1.1's ALPN identifier.
fn http1() -> Vec<Vec<u8>> {
    vec![HTTP1.to_vec()]
}

fn pem_err(e: impl Display) -> PyErr {
    PyValueError::new_err(format!("invalid PEM: {e}"))
}

#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

type Chain = (
    Vec<rustls::pki_types::CertificateDer<'static>>,
    rustls::pki_types::PrivateKeyDer<'static>,
);

impl TlsConfig {
    #[allow(
        deprecated,
        reason = "rustls deprecates its ring provider for lacking post-quantum groups; the wheels use ring to build without a C toolchain"
    )]
    fn provider() -> Arc<rustls::crypto::CryptoProvider> {
        Arc::new(rustls::crypto::ring::default_provider())
    }

    fn chain(&self) -> PyResult<Option<Chain>> {
        use rustls::pki_types::pem::PemObject;
        let (Some(cert), Some(key)) = (&self.cert, &self.key) else {
            return Ok(None);
        };
        let certs = rustls::pki_types::CertificateDer::pem_slice_iter(cert)
            .collect::<Result<Vec<_>, _>>()
            .map_err(pem_err)?;
        let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(key).map_err(pem_err)?;
        Ok(Some((certs, key)))
    }

    fn client(&self) -> PyResult<rustls::ClientConfig> {
        use rustls::pki_types::pem::PemObject;
        let builder = rustls::ClientConfig::builder_with_provider(Self::provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        let builder = if self.verify {
            let mut roots = rustls::RootCertStore::empty();
            match &self.ca {
                Some(ca) => {
                    for c in rustls::pki_types::CertificateDer::pem_slice_iter(ca) {
                        roots
                            .add(c.map_err(pem_err)?)
                            .map_err(|e| PyValueError::new_err(e.to_string()))?;
                    }
                }
                None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
            }
            builder.with_root_certificates(roots)
        } else {
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoVerify(Self::provider())))
        };
        let mut c = match self.chain()? {
            Some((certs, key)) => builder
                .with_client_auth_cert(certs, key)
                .map_err(|e| PyValueError::new_err(e.to_string()))?,
            None => builder.with_no_client_auth(),
        };
        c.alpn_protocols.clone_from(&self.alpn);
        Ok(c)
    }

    /// The client configuration with `defaults` when no ALPN is set.
    fn client_alpn(
        &self,
        defaults: impl FnOnce() -> Vec<Vec<u8>>,
    ) -> PyResult<rustls::ClientConfig> {
        let mut c = self.client()?;
        zmux::default_alpn(&mut c.alpn_protocols, defaults);
        Ok(c)
    }

    /// The server configuration with `defaults` when no ALPN is set.
    fn server_alpn(
        &self,
        defaults: impl FnOnce() -> Vec<Vec<u8>>,
    ) -> PyResult<rustls::ServerConfig> {
        let mut c = self.server()?;
        zmux::default_alpn(&mut c.alpn_protocols, defaults);
        Ok(c)
    }

    /// The client configuration of a zmux carrier: zmux's ALPN
    /// identifiers when none is set.
    fn client_zmux(&self) -> PyResult<rustls::ClientConfig> {
        self.client_alpn(zmux_alpn)
    }

    /// The server configuration of a zmux carrier: zmux's ALPN
    /// identifiers when none is set.
    fn server_zmux(&self) -> PyResult<rustls::ServerConfig> {
        self.server_alpn(zmux_alpn)
    }

    /// Verification against the bundled web roots, no client certificate.
    fn web() -> Self {
        TlsConfig {
            cert: None,
            key: None,
            ca: None,
            verify: true,
            alpn: Vec::new(),
        }
    }

    fn server(&self) -> PyResult<rustls::ServerConfig> {
        let (certs, key) = self
            .chain()?
            .ok_or_else(|| PyValueError::new_err("a server needs cert and key"))?;
        let mut c = rustls::ServerConfig::builder_with_provider(Self::provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| PyValueError::new_err(e.to_string()))?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        c.alpn_protocols.clone_from(&self.alpn);
        Ok(c)
    }
}

#[pymethods]
impl TlsConfig {
    #[new]
    #[pyo3(signature = (*, cert=None, key=None, ca=None, verify=true, alpn=None))]
    fn new(
        cert: Option<Pem>,
        key: Option<Pem>,
        ca: Option<Pem>,
        verify: bool,
        alpn: Option<Vec<String>>,
    ) -> PyResult<Self> {
        Ok(TlsConfig {
            cert: cert.map(Pem::load).transpose()?,
            key: key.map(Pem::load).transpose()?,
            ca: ca.map(Pem::load).transpose()?,
            verify,
            alpn: alpn
                .unwrap_or_default()
                .into_iter()
                .map(String::into_bytes)
                .collect(),
        })
    }
}

// ---- pipes ----------------------------------------------------------------------------

/// A carrier's unsent count that the application keeps up to date
/// (`set`), typically at each write to the carrier; the session reads it
/// from its driver without the interpreter lock (`PipeIo.with_unsent`).
#[pyclass(frozen, module = "zmux")]
struct UnsentCount(Arc<std::sync::atomic::AtomicU64>);

impl UnsentCount {
    /// `None` is stored as `u64::MAX`.
    fn decode(c: &std::sync::atomic::AtomicU64) -> Option<u64> {
        match c.load(std::sync::atomic::Ordering::Relaxed) {
            u64::MAX => None,
            n => Some(n),
        }
    }
}

#[pymethods]
impl UnsentCount {
    /// A count of `n` bytes, `None` (the default) when the carrier cannot
    /// tell.
    #[new]
    #[pyo3(signature = (n=None))]
    fn new(#[pyo3(from_py_with = ranged_opt)] n: Option<u64>) -> Self {
        Self(Arc::new(std::sync::atomic::AtomicU64::new(
            n.map_or(u64::MAX, |n| n.min(u64::MAX - 1)),
        )))
    }

    /// Sets the count: the bytes the carrier took and has not yet
    /// transmitted, or `None`.
    #[pyo3(signature = (n))]
    fn set(&self, #[pyo3(from_py_with = ranged_opt)] n: Option<u64>) {
        self.0.store(
            n.map_or(u64::MAX, |n| n.min(u64::MAX - 1)),
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    /// The count as last set.
    #[getter]
    fn value(&self) -> Option<u64> {
        Self::decode(&self.0)
    }
}

/// A Python exporter as an exporter answering later: each value is asked
/// of `export(label, context, length)` on `lp`'s loop (awaited when it
/// returns an awaitable). An exception, or a value of another length, is
/// reported as unraisable and gives none.
fn exporter_of(
    export: Py<PyAny>,
    lp: rt::LoopRef,
) -> impl Fn(
    zmux::adapter::ExportRequest,
) -> std::pin::Pin<Box<dyn Future<Output = std::io::Result<Vec<u8>>> + Send>>
+ Send
+ Sync
+ 'static {
    let export = Arc::new(export);
    move |r: zmux::adapter::ExportRequest| {
        let length = r.length;
        Box::pin(lp.decide(
            &export,
            move |f| f.call1((r.label, PyBytes::new(f.py(), &r.context), r.length)),
            move |v| {
                if v.is_none() {
                    return Ok(Err(std::io::ErrorKind::NotConnected.into()));
                }
                let v: Vec<u8> = v.extract()?;
                if v.len() != length {
                    return Err(PyValueError::new_err(format!(
                        "the exporter gave {} bytes for {length}",
                        v.len()
                    )));
                }
                Ok(Ok(v))
            },
            || Err(std::io::ErrorKind::Other.into()),
        ))
    }
}

/// The `zmux.TlsState` of a handshake.
pub(crate) fn tls_state_obj<'p>(py: Python<'p>, s: &zmux::TlsState) -> PyResult<Bound<'p, PyAny>> {
    let alpn = s.alpn.as_deref().map(|a| PyBytes::new(py, a));
    types(py)?
        .getattr("TlsState")?
        .call1((alpn, s.server_name.as_deref()))
}

/// A carrier connection not yet given to a session; usable once.
#[pyclass(frozen, module = "zmux")]
struct PipeIo(StdMutex<Option<PipeInput>>);

struct PipeInput {
    io: zmux::PipeIo,
    session: Option<seal::EstablishedSession>,
}

impl PipeIo {
    fn wrap(io: zmux::PipeIo) -> Self {
        Self::from_input(PipeInput { io, session: None })
    }

    fn from_input(input: PipeInput) -> Self {
        Self(StdMutex::new(Some(input)))
    }

    fn take(&self) -> PyResult<zmux::PipeIo> {
        Ok(self.take_input()?.io)
    }

    fn take_input(&self) -> PyResult<PipeInput> {
        lock(&self.0).take().ok_or_else(used)
    }

    /// Selects the prepared session without consuming the carrier on a mismatch.
    fn take_for_session(
        &self,
        config: Option<Arc<zmux::Config>>,
        client: bool,
    ) -> PyResult<(zmux::PipeIo, Arc<zmux::Config>)> {
        let mut input = lock(&self.0);
        let session = input.as_ref().ok_or_else(used)?.session.as_ref();
        let config = match session {
            Some(session) => session.config(config.as_ref(), client)?,
            None => config.unwrap_or_default(),
        };
        let pipe = input.take().expect("checked");
        drop(input);
        Ok((pipe.io, config))
    }
}

impl PipeIo {
    /// Changes the carrier in place.
    fn modify(&self, f: impl FnOnce(zmux::PipeIo) -> zmux::PipeIo) -> PyResult<()> {
        let mut g = lock(&self.0);
        let PipeInput { io, session } = g.take().ok_or_else(used)?;
        *g = Some(PipeInput { io: f(io), session });
        Ok(())
    }

    /// Reads the carrier.
    fn read<T>(&self, f: impl FnOnce(&zmux::PipeIo) -> T) -> PyResult<T> {
        let g = lock(&self.0);
        Ok(f(&g.as_ref().ok_or_else(used)?.io))
    }
}

fn used() -> PyErr {
    new_err(
        "PipeUsedError",
        "the pipe input was given to a session already",
    )
}

/// The settings of a pipe input, writable until it is given to a session.
#[pymethods]
impl PipeIo {
    /// Sets the kind and route of each supplied half, preserving its connection identity.
    #[pyo3(signature = (*, send=None, receive=None))]
    fn set_accounting_sources(
        &self,
        send: Option<&Bound<'_, PyAny>>,
        receive: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<()> {
        self.modify(host::accounting_sources(send, receive)?)
    }

    /// The carrier kind (`CarrierKind`), or `None`: what a by-kind shaper
    /// picks by, and the kind in pipe events and statistics.
    #[getter]
    fn carrier_kind<'p>(&self, py: Python<'p>) -> PyResult<Option<Bound<'p, PyAny>>> {
        let k = self.read(zmux::PipeIo::carrier)?;
        Ok(k.map(|k| typed(py, "CarrierKind", k.name().to_owned())))
    }

    #[setter]
    fn set_carrier_kind(&self, kind: &Bound<'_, PyAny>) -> PyResult<()> {
        let k = shaping::carrier_kind(kind)?;
        self.modify(|io| io.with_carrier(k))
    }

    /// The fixed bytes (0 to 65535) the layers below zmux add to each write
    /// on the carrier, such as a wrapping layer's record header and tag,
    /// which a shaper takes into account; zmux does not otherwise use it.
    #[getter]
    fn write_overhead(&self) -> PyResult<u16> {
        self.read(zmux::PipeIo::write_overhead)
    }

    #[setter]
    fn set_write_overhead(&self, #[pyo3(from_py_with = ranged)] overhead: i64) -> PyResult<()> {
        let n = u16::try_from(overhead)
            .map_err(|_| PyValueError::new_err("write_overhead is between 0 and 65535"))?;
        self.modify(|io| io.with_write_overhead(n))
    }

    /// Limits the largest record plaintext the carrier takes, applied beside
    /// the peer's `max_record_size` on every pipe this input becomes: the
    /// smaller of `max` and a limit already set holds, and a Sealed
    /// transform above keeps it less its overhead. 0 keeps the carrier's
    /// default; below 8192, the carrier record floor, `InvalidArgumentError`
    /// (never clamped). There is no upper bound. A pipe whose limit, less a
    /// Sealed transform's overhead, is below 8192 is refused when it is
    /// added or joined.
    fn set_max_record(&self, #[pyo3(from_py_with = ranged)] max: usize) -> PyResult<()> {
        // `with_max_record` consumes the input on an error: check `max`
        // first so that a refused value leaves this one usable.
        zmux::adapter::check_max_record(max).map_err(config_err)?;
        self.modify(|io| io.with_max_record(max).expect("checked"))
    }

    /// Declares the carrier secure: it meets the secure carrier's Bound
    /// contract, record confidentiality and integrity included (an
    /// exporter alone is no such declaration), so a record policy may
    /// choose Bound on it.
    fn declare_carrier_secure(&self) -> PyResult<()> {
        self.modify(zmux::PipeIo::with_carrier_secure)
    }

    /// Whether the carrier reports its own failure: its reads or writes
    /// fail when the path under it fails (a stream of an outer session,
    /// `stream_pipe`, `Session.open_pipe_stream`, which report it). A
    /// stall then never fails the pipe unless its own
    /// `PipeLiveness.dead_timeout` says otherwise.
    #[getter]
    fn reports_failure(&self) -> PyResult<bool> {
        self.read(zmux::PipeIo::reports_failure)
    }

    #[setter]
    fn set_reports_failure(&self, on: bool) -> PyResult<()> {
        self.modify(|io| io.with_reports_failure(on))
    }

    /// The host's name of the transform the carrier runs, or `None`:
    /// reported in `PipeStats.variant`, and what a shaper by variant picks
    /// by.
    #[getter]
    fn variant(&self) -> PyResult<Option<String>> {
        self.read(|io| io.variant().map(ToString::to_string))
    }

    #[setter]
    fn set_variant(&self, variant: &str) -> PyResult<()> {
        self.modify(|io| io.with_variant(variant))
    }

    /// What the TLS or QUIC handshake this process ran for the carrier
    /// negotiated (`TlsState`), or `None`. Assigning a `TlsState` declares
    /// such a handshake, complete.
    #[getter]
    fn terminated_tls<'p>(&self, py: Python<'p>) -> PyResult<Option<Bound<'p, PyAny>>> {
        // Python runs with the lock released: a thread that waits for it holds the
        // interpreter.
        let state = self.read(zmux::PipeIo::terminated_tls)?;
        state.map(|s| tls_state_obj(py, &s)).transpose()
    }

    #[setter]
    fn set_terminated_tls(&self, state: &Bound<'_, PyAny>) -> PyResult<()> {
        let alpn: Option<Vec<u8>> = state.getattr("alpn")?.extract()?;
        let server_name: Option<String> = state.getattr("server_name")?.extract()?;
        let state = zmux::TlsState::new(alpn, server_name);
        self.modify(move |io| io.with_terminated_tls(move || Some(state.clone())))
    }

    /// The carrier's halves as one byte stream (`CarrierStream`), for a
    /// layer that runs over a stream; bytes a listener already read from it
    /// come first. Every other property of the carrier is dropped (`wrap`
    /// keeps them). This object is used up.
    #[allow(clippy::wrong_self_convention)] // Python's name; the object is used up
    fn into_stream(&self) -> PyResult<layer::CarrierStream> {
        Ok(layer::CarrierStream::new(self.take()?.into_stream()))
    }

    /// Runs a layer over the carrier: `layer(reader, writer)`, given the
    /// carrier as an asyncio stream pair, returns the layer's pair (for
    /// example after `writer.start_tls(...)`), which becomes the carrier's
    /// halves. The carrier keeps its framing, kind and other properties.
    /// Each write on the result is one write on the layer's writer, then a
    /// drain, so that a layer that writes once below for each write on it
    /// (asyncio's TLS does) keeps one carrier write per write. With
    /// `server_side`, `writer.start_tls` takes the server side. This object
    /// is used up; needs a running event loop, on which the layer runs.
    #[pyo3(name = "wrap", signature = (layer, *, server_side=false))]
    fn wrap_layer<'p>(
        &self,
        py: Python<'p>,
        layer: Py<PyAny>,
        server_side: bool,
    ) -> PyResult<Bound<'p, PyAny>> {
        let lp = rt::LoopRef::running(py, "PipeIo.wrap")?;
        let PipeInput { io, session } = self.take_input()?;
        future_into_py(py, async move {
            let io = layer::wrap(io, layer, server_side, lp)
                .await
                .map_err(io_err)?;
            Ok(PipeIo::from_input(PipeInput { io, session }))
        })
    }
}

// Both halves of the Rust endpoint share this stream. Its drop distinguishes
// release of the carrier from a graceful EOF in just one direction.
struct BridgeStream {
    inner: tokio::io::DuplexStream,
    _released: tokio::sync::watch::Sender<()>,
}

impl tokio::io::AsyncRead for BridgeStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
impl tokio::io::AsyncWrite for BridgeStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        b: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, b)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A Python worker owns its attachment through transport cleanup and pump revocation.
enum BridgeWorker {
    Waiting,
    Running(Box<dyn Send + Sync>),
    Finished,
}

struct Bridge {
    worker: StdMutex<BridgeWorker>,
    released: tokio::sync::watch::Receiver<()>,
}

impl Bridge {
    fn new(io: Option<&mut zmux::PipeIo>) -> (tokio::sync::watch::Sender<()>, Self) {
        let (release, released) = tokio::sync::watch::channel(());
        (
            release,
            Self {
                worker: StdMutex::new(io.map_or(BridgeWorker::Waiting, |io| {
                    BridgeWorker::Running(Box::new(io.worker_guard()))
                })),
                released,
            },
        )
    }
    fn register(&self, io: Option<&mut zmux::PipeIo>) -> PyResult<()> {
        let mut state = lock(&self.worker);
        if matches!(*state, BridgeWorker::Waiting) {
            *state = BridgeWorker::Running(Box::new(io.ok_or_else(used)?.worker_guard()));
        }
        Ok(())
    }
    fn done(&self) {
        let previous = std::mem::replace(&mut *lock(&self.worker), BridgeWorker::Finished);
        if let BridgeWorker::Running(worker) = previous {
            drop(worker);
        }
    }
    fn released<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        let mut signal = self.released.clone();
        future_into_py(py, async move {
            let _ = signal.changed().await;
            Ok(())
        })
    }
}

/// The far end of `pipe_pair()`: bytes written here are what the pipe reads.
#[pyclass(frozen, module = "zmux")]
struct PipeEnd {
    bridge: Bridge,
    r: Arc<Mutex<tokio::io::ReadHalf<tokio::io::DuplexStream>>>,
    /// Bytes of reads cancelled as they completed.
    unread: Returned<Bytes>,
    w: Arc<Mutex<tokio::io::WriteHalf<tokio::io::DuplexStream>>>,
}

#[pymethods]
impl PipeEnd {
    #[pyo3(name = "_track_bridge")]
    fn track_bridge(&self, pipe: &PipeIo) -> PyResult<()> {
        let mut input = lock(&pipe.0);
        self.bridge
            .register(input.as_mut().map(|input| &mut input.io))
    }
    #[pyo3(name = "_bridge_done")]
    fn bridge_done(&self) {
        self.bridge.done();
    }
    #[pyo3(name = "_released")]
    fn released<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        self.bridge.released(py)
    }
    /// Up to `n` bytes the session wrote; `b""` once the session side closed.
    #[pyo3(signature = (n=65536))]
    fn read<'p>(
        &self,
        py: Python<'p>,
        #[pyo3(from_py_with = ranged)] n: usize,
    ) -> PyResult<Bound<'p, PyAny>> {
        bridge_read(
            py,
            self.r.clone(),
            &self.unread,
            n,
            move |mut r| async move {
                let bytes = read_bridge_bytes(&mut *r, n).await?;
                Ok((bytes, r))
            },
        )
    }
    /// Feeds `data` to the session; `b""` signals end of input.
    fn write<'p>(&self, py: Python<'p>, data: &Bound<'p, PyAny>) -> PyResult<Bound<'p, PyAny>> {
        let (w, data) = (self.w.clone(), chunk_of(data)?);
        future_into_py(py, async move {
            let mut w = w.lock().await;
            let r = if data.is_empty() {
                w.shutdown().await
            } else {
                w.write_all(&data).await
            };
            r.map_err(io_err)
        })
    }
}

/// An in-memory pipe whose other end Python drives (the stream-pair entry).
/// `carrier_kind`: the pipe's carrier kind (`PipeIo.carrier_kind`); `unsent`,
/// the carrier's unsent count the application keeps up to date; `max_record`,
/// the largest record plaintext the carrier takes (`PipeIo.set_max_record`); `exporter(label, context, length)`,
/// the exporter of the carrier's innermost end-to-end handshake.
#[pyfunction]
#[pyo3(signature = (*, carrier_kind=None, unsent=None, max_record=None, exporter=None))]
fn pipe_pair(
    py: Python<'_>,
    carrier_kind: Option<Bound<'_, PyAny>>,
    unsent: Option<PyRef<'_, UnsentCount>>,
    #[pyo3(from_py_with = ranged_opt)] max_record: Option<usize>,
    exporter: Option<Py<PyAny>>,
) -> PyResult<(PipeIo, PipeEnd)> {
    if let Some(size) = max_record {
        zmux::adapter::check_max_record(size).map_err(config_err)?;
    }
    let (a, b) = tokio::io::duplex(256 * 1024);
    let (r, w) = tokio::io::split(b);
    let (release, bridge) = Bridge::new(None);
    let mut io = zmux::PipeIo::new(BridgeStream {
        inner: a,
        _released: release,
    });
    if let Some(k) = carrier_kind {
        io = io.with_carrier(shaping::carrier_kind(&k)?);
    }
    if let Some(count) = unsent {
        let c = count.0.clone();
        io = io.with_unsent(move || UnsentCount::decode(&c));
    }
    if let Some(size) = max_record {
        io = io.with_max_record(size).expect("checked");
    }
    if let Some(export) = exporter {
        let lp = hook_loop(py, "pipe_pair", "exporter")?;
        io = io.with_exporter_async(exporter_of(export, lp));
    }
    Ok((
        PipeIo::wrap(io),
        PipeEnd {
            bridge,
            r: Arc::new(Mutex::new(r)),
            unread: Returned::default(),
            w: Arc::new(Mutex::new(w)),
        },
    ))
}

async fn resolve(addr: &str) -> PyResult<SocketAddr> {
    tokio::net::lookup_host(addr)
        .await
        .map_err(io_err)?
        .next()
        .ok_or_else(|| PyValueError::new_err("no address"))
}

/// [`resolve`] inside a carrier's dial, where errors are I/O errors.
async fn lookup(addr: &str) -> std::io::Result<SocketAddr> {
    tokio::net::lookup_host(addr)
        .await?
        .next()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "no address"))
}

#[pyfunction]
#[pyo3(signature = (host, port, *, carrier_credential=None))]
/// Dial a TCP carrier, optionally submitting a carrier credential.
fn dial_tcp<'p>(
    py: Python<'p>,
    host: Host,
    #[pyo3(from_py_with = ranged)] port: u16,
    carrier_credential: Option<Bound<'p, PyAny>>,
) -> PyResult<Bound<'p, PyAny>> {
    let addr = hostport(&host, port);
    let credential = admission::carrier_credential(carrier_credential)?;
    future_into_py(py, async move {
        zmux::tcp::dial(addr, zmux::DialOptions { credential })
            .await
            .map(PipeIo::wrap)
            .map_err(io_err)
    })
}

/// A dial's bound, `timeout` seconds: positive.
fn dial_timeout(timeout: f64) -> PyResult<Duration> {
    let t = seconds("timeout", timeout)?;
    if t.is_zero() {
        return Err(PyValueError::new_err("timeout is positive"));
    }
    Ok(t)
}

/// The client TLS settings, by default the bundled web roots.
fn client_tls(tls: Option<PyRef<'_, TlsConfig>>) -> TlsConfig {
    tls.map_or_else(TlsConfig::web, |t| t.clone())
}

#[pyfunction]
#[pyo3(signature = (host, port, *, tls=None, server_name=None, carrier_credential=None,
    timeout=zmux::adapter::DIAL_TIMEOUT.as_secs_f64()))]
/// Dial a TLS carrier and verify the server identity.
fn dial_tls<'p>(
    py: Python<'p>,
    host: Host,
    port: u16,
    tls: Option<PyRef<'_, TlsConfig>>,
    server_name: Option<String>,
    carrier_credential: Option<Bound<'p, PyAny>>,
    timeout: f64,
) -> PyResult<Bound<'p, PyAny>> {
    let timeout = dial_timeout(timeout)?;
    let addr = hostport(&host, port);
    let c = Arc::new(client_tls(tls).client_zmux()?);
    let server_name = tls_server_name(&addr, server_name);
    let credential = admission::carrier_credential(carrier_credential)?;
    future_into_py(py, async move {
        let mut options = zmux_rustls::Options::new();
        options.timeout = timeout;
        if let Some(c) = credential {
            options = options.with_credential(c);
        }
        let io = zmux_rustls::dial(addr, &server_name, c, &options).await;
        Ok(PipeIo::wrap(io.map_err(io_err)?))
    })
}

fn quic_options(lanes: u32) -> zmux_quinn::Options {
    zmux_quinn::Options::default().with_windows(owned_quic_windows(lanes))
}

// These endpoints install their own transport configuration, so the
// connection's actual receive window is known when an adapter adopts it.
fn owned_quic_windows(lanes: u32) -> zmux_quinn::LaneWindows {
    let windows = zmux_quinn::LaneWindows::new().with_lanes(lanes);
    windows.with_established_receive_window(windows.receive_window())
}

async fn quic_server_endpoint(
    addr: &str,
    config: quinn::ServerConfig,
) -> PyResult<quinn::Endpoint> {
    let addr = resolve(addr).await?;
    quinn::Endpoint::server(config, addr).map_err(io_err)
}

/// QUIC TLS and credential options for a transient or persistent endpoint.
fn quic_client_config(
    tls: Option<PyRef<'_, TlsConfig>>,
    carrier_credential: Option<Bound<'_, PyAny>>,
    mut opts: zmux_quinn::Options,
) -> PyResult<(quinn::ClientConfig, zmux_quinn::Options)> {
    if let Some(c) = admission::carrier_credential(carrier_credential)? {
        opts = opts.with_credential(c);
    }
    let tls = client_tls(tls);
    let qc = zmux_quinn::client_config(tls.client_zmux()?, &opts).map_err(value_err)?;
    Ok((qc, opts))
}

fn quic_endpoint(
    bind: SocketAddr,
    config: quinn::ClientConfig,
) -> std::io::Result<quinn::Endpoint> {
    // A dual-stack socket is for the wildcard address: Windows refuses the
    // IPv4 options quinn sets on one that is bound to a single IPv6 address.
    let mut endpoint = if bind.ip().is_unspecified() {
        quinn::Endpoint::client(bind)?
    } else {
        quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            std::net::UdpSocket::bind(bind)?,
            Arc::new(quinn::TokioRuntime),
        )?
    };
    endpoint.set_default_client_config(config);
    Ok(endpoint)
}

/// How a QUIC carrier to one server is opened: by `QuicClient.dial`, and by
/// every dial of `Candidate.quic`.
#[derive(Clone)]
pub(crate) struct QuicDial {
    addr: String,
    server_name: String,
    qc: quinn::ClientConfig,
    pub(crate) opts: zmux_quinn::Options,
}

impl QuicDial {
    pub(crate) fn new(
        addr: String,
        tls: Option<PyRef<'_, TlsConfig>>,
        server_name: Option<String>,
        lanes: u32,
        carrier_credential: Option<Bound<'_, PyAny>>,
        timeout: Duration,
    ) -> PyResult<Self> {
        let (qc, opts) = quic_client_config(
            tls,
            carrier_credential,
            quic_options(lanes).with_timeout(timeout),
        )?;
        let server_name = tls_server_name(&addr, server_name);
        Ok(Self {
            addr,
            server_name,
            qc,
            opts,
        })
    }

    /// A pipe on a new connection, from an endpoint of its own.
    pub(crate) async fn open(&self) -> std::io::Result<zmux::PipeIo> {
        let addr = lookup(&self.addr).await?;
        let ep = quic_endpoint(bind_for(&addr), self.qc.clone())?;
        zmux_quinn::dial(&ep, addr, &self.server_name, &self.opts).await
    }
}

/// A configuration or argument error of the core: a `ValueError` of zmux.
fn value_err(e: impl Display) -> PyErr {
    new_err("InvalidArgumentError", e.to_string())
}

const HTTP1: &[u8] = b"http/1.1";

/// The validated request target and carrier options shared by WebSocket dials.
struct WebSocketDial {
    uri: http::Uri,
    tls: Option<tokio_rustls::TlsConnector>,
    options: zmux_websocket::Options,
}

impl WebSocketDial {
    fn new(
        url: &str,
        tls: Option<PyRef<'_, TlsConfig>>,
        carrier_credential: Option<Bound<'_, PyAny>>,
        no_subprotocol: bool,
    ) -> PyResult<Self> {
        use tokio_tungstenite::tungstenite::{client::uri_mode, stream::Mode};
        let uri: http::Uri = url.parse().map_err(value_err)?;
        let mode = uri_mode(&uri).map_err(value_err)?;
        if uri.host().is_none_or(str::is_empty) {
            return Err(value_err("WebSocket URL without a host"));
        }
        let tls = match mode {
            Mode::Plain => None,
            Mode::Tls => Some(tokio_rustls::TlsConnector::from(Arc::new(
                client_tls(tls).client_alpn(http1)?,
            ))),
        };
        let mut options = zmux_websocket::Options::default().with_no_subprotocol(no_subprotocol);
        if let Some(credential) = admission::carrier_credential(carrier_credential)? {
            options = options.with_credential(credential);
        }
        Ok(Self { uri, tls, options })
    }

    fn candidate(self, url: &str) -> zmux::control::Candidate {
        if let Some(tls) = self.tls {
            return zmux_websocket::candidate_tls(url, tls, &self.options);
        }
        let host = self.uri.host().expect("validated WebSocket host");
        let addr = hostport(host, self.uri.port_u16().unwrap_or(80));
        zmux_websocket::candidate(choice::connect(&addr), url, &self.options)
    }
}

/// `ws://` or `wss://` (TLS with `tls`, by default the bundled web roots);
/// `headers` are added to the upgrade request, with the credential's
/// header field. With `no_subprotocol` the request offers no subprotocol.
#[pyfunction]
#[pyo3(signature = (url, *, tls=None, headers=None, carrier_credential=None, no_subprotocol=false,
    timeout=zmux::adapter::DIAL_TIMEOUT.as_secs_f64()))]
fn dial_websocket<'p>(
    py: Python<'p>,
    url: String,
    tls: Option<PyRef<'_, TlsConfig>>,
    headers: Option<Bound<'p, PyAny>>,
    carrier_credential: Option<Bound<'p, PyAny>>,
    no_subprotocol: bool,
    timeout: f64,
) -> PyResult<Bound<'p, PyAny>> {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::http::{HeaderName, HeaderValue};
    let timeout = dial_timeout(timeout)?;
    let WebSocketDial { uri, tls, options } =
        WebSocketDial::new(&url, tls, carrier_credential, no_subprotocol)?;
    let opts = options.with_timeout(timeout);
    let headers: Option<Vec<(String, String)>> = match headers {
        Some(h) if h.hasattr("items")? => Some(
            py.import("builtins")?
                .getattr("list")?
                .call1((h.call_method0("items")?,))?
                .extract()?,
        ),
        Some(h) => Some(h.extract()?),
        None => None,
    };
    let mut req = uri.into_client_request().map_err(value_err)?;
    for (k, v) in headers.unwrap_or_default() {
        req.headers_mut().insert(
            HeaderName::from_bytes(k.as_bytes()).map_err(value_err)?,
            HeaderValue::from_str(&v).map_err(value_err)?,
        );
    }
    future_into_py(py, async move {
        let io = match tls {
            Some(c) => zmux_websocket::dial_tls(req, &c, &opts).await,
            None => zmux_websocket::dial(req, &opts).await,
        }
        .map_err(io_err)?;
        Ok(PipeIo::wrap(io))
    })
}

/// An HTTP/2 connection whose exchanges carry pipes: prior knowledge
/// without `tls`, ALPN `h2` with it.
#[pyclass(frozen, module = "zmux")]
struct Http2Connection(StdMutex<Option<zmux_http::Http2Connection>>);

struct Request {
    dial: zmux::DialRequest,
    private: bool,
}
impl Request {
    fn parse(value: &Bound<'_, PyAny>) -> PyResult<Self> {
        let mut dial = zmux::DialRequest::new(direction_of(&value.getattr("direction")?)?);
        dial.split = value.getattr("split")?.extract()?;
        let credential = value.getattr("credential")?;
        if let Ok(inherited) = credential.cast::<admission::RequestCredential>() {
            dial.default_credential = Some(inherited.get().0.clone());
        } else {
            dial.credential = admission::carrier_credential(optional(&credential).cloned())?;
        }
        Ok(Self {
            dial,
            private: value.getattr("private")?.extract()?,
        })
    }
    fn lease<C: Clone>(&self, slot: &StdMutex<Option<C>>) -> PyResult<C> {
        let mut current = lock(slot);
        if self.private {
            current.take()
        } else {
            current.clone()
        }
        .ok_or_else(used)
    }
}

#[pymethods]
impl Http2Connection {
    #[staticmethod]
    #[pyo3(signature = (host, port, *, path=None, tls=None, server_name=None, carrier_credential=None, pair_field=None))]
    #[allow(clippy::too_many_arguments)]
    fn dial<'p>(
        py: Python<'p>,
        host: Host,
        #[pyo3(from_py_with = ranged)] port: u16,
        path: Option<&str>,
        tls: Option<PyRef<'_, TlsConfig>>,
        server_name: Option<String>,
        carrier_credential: Option<Bound<'p, PyAny>>,
        pair_field: Option<String>,
    ) -> PyResult<Bound<'p, PyAny>> {
        let addr = hostport(&host, port);
        let opts = http_client_options(path, carrier_credential, pair_field)?;
        let tls = tls
            .map(|t| t.client_alpn(|| vec![b"h2".to_vec()]))
            .transpose()?
            .map(|c| tokio_rustls::TlsConnector::from(Arc::new(c)));
        future_into_py(py, async move {
            let conn = match tls {
                None => zmux_http::Http2Connection::dial(&addr, opts).await,
                Some(c) => {
                    let host = tls_server_name(&addr, server_name);
                    let name =
                        rustls::pki_types::ServerName::try_from(host.clone()).map_err(value_err)?;
                    let tcp = tcp_nodelay(&addr).await.map_err(io_err)?;
                    let io = c.connect(name, tcp).await.map_err(io_err)?;
                    let io = zmux_rustls::TlsConnection::client(io, &host);
                    let info = io.info();
                    let opts = opts.with_https(true);
                    zmux_http::Http2Connection::handshake(io, &addr, opts, &info).await
                }
            }
            .map_err(io_err)?;
            Ok(Http2Connection(StdMutex::new(Some(conn))))
        })
    }

    /// Open a request, optionally transferring this connection to the pipe.
    fn open_pipe<'p>(
        &self,
        py: Python<'p>,
        request: &Bound<'_, PyAny>,
    ) -> PyResult<Bound<'p, PyAny>> {
        let req = Request::parse(request)?;
        let c = req.lease(&self.0)?;
        future_into_py(py, async move {
            c.open_pipe(&req.dial)
                .await
                .map(PipeIo::wrap)
                .map_err(io_err)
        })
    }
    /// Select a split Join opener for a reserved capacity change.
    fn split_opener(&self) -> PyResult<choice::Candidate> {
        let c = lock(&self.0).clone().ok_or_else(used)?;
        Ok(choice::Candidate(c.candidate_split()))
    }
    /// Release the connection after its active requests.
    fn close(&self) {
        drop(lock(&self.0).take());
    }
}

/// A host parameter: a `str`, or an `ipaddress.IPv4Address` or
/// `IPv6Address` taken as its text.
pub(crate) struct Host(pub(crate) String);

impl<'a, 'py> FromPyObject<'a, 'py> for Host {
    type Error = PyErr;
    fn extract(obj: Borrowed<'a, 'py, PyAny>) -> PyResult<Self> {
        if let Ok(s) = obj.cast::<PyString>() {
            return Ok(Host(s.to_str()?.to_owned()));
        }
        let py = obj.py();
        let ip = py.import("ipaddress")?;
        if obj.is_instance(&ip.getattr("IPv4Address")?)?
            || obj.is_instance(&ip.getattr("IPv6Address")?)?
        {
            return Ok(Host(obj.str()?.to_str()?.to_owned()));
        }
        Err(PyTypeError::new_err(
            "a host is a str, an IPv4Address or an IPv6Address",
        ))
    }
}

impl std::ops::Deref for Host {
    type Target = String;
    fn deref(&self) -> &String {
        &self.0
    }
}

/// `host:port` as the standard library takes it: an IPv6 host in brackets.
pub(crate) fn hostport(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// A reported address as `(host, port)`.
pub(crate) fn host_port(a: SocketAddr) -> (String, u16) {
    (a.ip().to_string(), a.port())
}

/// SNI defaults to the host in the carrier's socket address.
fn tls_server_name(addr: &str, name: Option<String>) -> String {
    name.unwrap_or_else(|| {
        let host = addr.rsplit_once(':').map_or(addr, |(host, _)| host);
        host.trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned()
    })
}

fn bind_for(addr: &SocketAddr) -> SocketAddr {
    if addr.is_ipv4() {
        (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
    }
}

/// The `host:port` of an `https://` URL.
fn authority_of(uri: &http::Uri) -> PyResult<String> {
    let host = uri
        .host()
        .ok_or_else(|| PyValueError::new_err("URL without a host"))?;
    Ok(format!("{host}:{}", uri.port_u16().unwrap_or(443)))
}

/// How an HTTP/3 carrier is opened: a request to `url` (`https://`) on a
/// new connection to `addr` when given, else to the URL's host and port;
/// by `Http3Connection.dial`, and by every dial of `Candidate.http3`.
#[derive(Clone)]
pub(crate) struct H3Dial {
    uri: http::Uri,
    addr: String,
    qc: quinn::ClientConfig,
    pub(crate) opts: zmux_h3::Options,
}

impl H3Dial {
    pub(crate) fn new(
        url: String,
        tls: Option<PyRef<'_, TlsConfig>>,
        addr: Option<(Host, u16)>,
        lanes: u32,
        carrier_credential: Option<Bound<'_, PyAny>>,
        timeout: Duration,
    ) -> PyResult<Self> {
        let uri: http::Uri = url.parse().map_err(value_err)?;
        let addr = match addr {
            Some((h, p)) => hostport(&h, p),
            None => authority_of(&uri)?,
        };
        let mut opts = zmux_h3::Options::new().with_windows(owned_quic_windows(lanes));
        opts.timeout = timeout;
        if let Some(c) = admission::carrier_credential(carrier_credential)? {
            opts = opts.with_credential(c);
        }
        let qc = zmux_h3::client_config(client_tls(tls).client()?, &opts).map_err(value_err)?;
        Ok(Self {
            uri,
            addr,
            qc,
            opts,
        })
    }

    /// A pipe on a new connection, from an endpoint of its own.
    pub(crate) async fn open(&self) -> std::io::Result<zmux::PipeIo> {
        let addr = lookup(&self.addr).await?;
        let ep = quic_endpoint(bind_for(&addr), self.qc.clone())?;
        Box::pin(zmux_h3::dial(&ep, addr, self.uri.clone(), &self.opts)).await
    }
}

/// A host-owned HTTP/3 connection shared by all its request pipes.
#[pyclass(frozen, module = "zmux")]
struct Http3Connection {
    carrier: StdMutex<Option<zmux_h3::Carrier>>,
}

async fn connect_quic_transport(
    endpoint: &quinn::Endpoint,
    addr: SocketAddr,
    server_name: &str,
) -> std::io::Result<quinn::Connection> {
    endpoint
        .connect(addr, server_name)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidInput, err))?
        .await
        .map_err(std::io::Error::other)
}

#[pymethods]
impl Http3Connection {
    /// Establishes a connection and binds requests to the URL's HTTPS authority.
    #[staticmethod]
    #[pyo3(signature = (url, *, tls=None, addr=None, lanes=zmux_quinn::LaneWindows::default().lanes,
        carrier_credential=None, timeout=zmux::adapter::DIAL_TIMEOUT.as_secs_f64()))]
    fn dial<'py>(
        py: Python<'py>,
        url: String,
        tls: Option<PyRef<'_, TlsConfig>>,
        addr: Option<(Host, u16)>,
        #[pyo3(from_py_with = ranged)] lanes: u32,
        carrier_credential: Option<Bound<'_, PyAny>>,
        timeout: f64,
    ) -> PyResult<Bound<'py, PyAny>> {
        let d = H3Dial::new(
            url,
            tls,
            addr,
            lanes,
            carrier_credential,
            dial_timeout(timeout)?,
        )?;
        future_into_py(py, async move {
            zmux::adapter::within(d.opts.timeout, async {
                let addr = lookup(&d.addr).await?;
                let ep = quic_endpoint(bind_for(&addr), d.qc)?;
                let host = d.uri.host().ok_or(std::io::ErrorKind::InvalidInput)?;
                let owner = connect_quic_transport(&ep, addr, host).await?;
                let carrier = zmux_h3::__private::own_connection(owner, d.uri, &d.opts).await?;
                Ok(Self {
                    carrier: StdMutex::new(Some(carrier)),
                })
            })
            .await
            .map_err(io_err)
        })
    }

    /// Open a request, optionally transferring this connection to the pipe.
    fn open_pipe<'py>(
        &self,
        py: Python<'py>,
        request: &Bound<'_, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let req = Request::parse(request)?;
        if req.dial.split || req.dial.direction != zmux::PipeDirection::Bidi {
            return Err(value_err("this carrier requires a duplex request"));
        }
        let carrier = req.lease(&self.carrier)?;
        future_into_py(py, async move {
            carrier
                .open_pipe(&req.dial)
                .await
                .map(PipeIo::wrap)
                .map_err(io_err)
        })
    }

    /// Whether the connection negotiated HTTP Datagram support with QUIC.
    /// The request pipes carry zmux datagrams in records.
    #[getter]
    fn http_datagrams(&self) -> bool {
        lock(&self.carrier)
            .as_ref()
            .is_some_and(zmux_h3::Carrier::http_datagrams)
    }

    /// Closes the shared QUIC connection and all requests using it.
    fn close(&self) {
        if let Some(c) = lock(&self.carrier).take() {
            c.connection().close(quinn::VarInt::from_u32(0), b"");
        }
    }
}

/// How a WebTransport carrier is opened: a session to `url` (`https://`),
/// on a new QUIC connection to the URL's host, whose exporter a bound
/// credential is given; by `dial_webtransport`, and by every dial of
/// `Candidate.webtransport`.
#[derive(Clone)]
pub(crate) struct WebTransportDial {
    url: zmux_webtransport::Url,
    host: String,
    authority: String,
    qc: quinn::ClientConfig,
    pub(crate) opts: zmux_webtransport::Options,
}

impl WebTransportDial {
    pub(crate) fn new(
        url: String,
        tls: Option<PyRef<'_, TlsConfig>>,
        lanes: u32,
        carrier_credential: Option<Bound<'_, PyAny>>,
        timeout: Duration,
    ) -> PyResult<Self> {
        let url: zmux_webtransport::Url = url.parse().map_err(value_err)?;
        let host = url
            .host_str()
            .ok_or_else(|| PyValueError::new_err("URL without a host"))?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        let authority = format!(
            "{}:{}",
            url.host_str().unwrap_or_default(),
            url.port_or_known_default().unwrap_or(443)
        );
        let mut opts = zmux_webtransport::Options::new()
            .with_windows(owned_quic_windows(lanes))
            .with_timeout(timeout);
        if let Some(c) = admission::carrier_credential(carrier_credential)? {
            opts = opts.with_credential(c);
        }
        let mut c = client_tls(tls).client()?;
        c.alpn_protocols = vec![zmux_webtransport::ALPN.as_bytes().to_vec()];
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(c).map_err(value_err)?;
        let mut qc = quinn::ClientConfig::new(Arc::new(crypto));
        qc.transport_config(Arc::new(opts.transport_config()));
        Ok(Self {
            url,
            host,
            authority,
            qc,
            opts,
        })
    }

    /// A pipe on a new connection, from an endpoint of its own.
    pub(crate) async fn open(&self) -> std::io::Result<zmux::PipeIo> {
        // The connection's handshake is the dial's too.
        zmux::adapter::within(self.opts.timeout, async {
            let addr = lookup(&self.authority).await?;
            let ep = quic_endpoint(bind_for(&addr), self.qc.clone())?;
            let conn = ep
                .connect(addr, &self.host)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?
                .await
                .map_err(std::io::Error::other)?;
            zmux_webtransport::dial_over(conn, self.url.clone(), &self.opts).await
        })
        .await
    }
}

/// A pipe on a new WebTransport session to `url` (`https://`), on a QUIC
/// connection to the URL's host, whose exporter a bound credential is
/// given.
#[pyfunction]
#[pyo3(signature = (url, *, tls=None, lanes=zmux_quinn::LaneWindows::default().lanes,
    carrier_credential=None, timeout=zmux::adapter::DIAL_TIMEOUT.as_secs_f64()))]
fn dial_webtransport<'p>(
    py: Python<'p>,
    url: String,
    tls: Option<PyRef<'_, TlsConfig>>,
    #[pyo3(from_py_with = ranged)] lanes: u32,
    carrier_credential: Option<Bound<'p, PyAny>>,
    timeout: f64,
) -> PyResult<Bound<'p, PyAny>> {
    let d = WebTransportDial::new(url, tls, lanes, carrier_credential, dial_timeout(timeout)?)?;
    future_into_py(py, async move {
        Ok(PipeIo::wrap(d.open().await.map_err(io_err)?))
    })
}

/// An established QUIC connection whose lifetime is controlled by Python.
#[pyclass(frozen, module = "zmux")]
struct QuicConnection {
    carrier: StdMutex<Option<zmux_quinn::Carrier>>,
    options: zmux_quinn::Options,
}

#[pymethods]
impl QuicConnection {
    /// Opens a bidirectional zmux pipe on the existing connection.
    fn open_pipe<'py>(
        &self,
        py: Python<'py>,
        request: &Bound<'_, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let req = Request::parse(request)?;
        if req.dial.split || req.dial.direction != zmux::PipeDirection::Bidi {
            return Err(value_err("this carrier requires a duplex request"));
        }
        let carrier = req.lease(&self.carrier)?;
        let credential = req
            .dial
            .resolve_credential(self.options.credential.as_ref())
            .cloned();
        let timeout = self.options.timeout;
        future_into_py(py, async move {
            zmux::adapter::within(timeout, async {
                let mut pipe = carrier.open_pipe(&[]).await?;
                if let Some(credential) = credential {
                    zmux::present_pipe(&mut pipe, credential.as_ref()).await?;
                }
                Ok(PipeIo::wrap(pipe))
            })
            .await
            .map_err(io_err)
        })
    }

    /// Closes this connection and any pipes still using it.
    fn close(&self) {
        if let Some(c) = lock(&self.carrier).take() {
            c.connection().close(quinn::VarInt::from_u32(0), b"");
        }
    }
}

/// A QUIC endpoint whose connections the application admits individually.
#[pyclass(frozen, module = "zmux")]
struct QuicServer {
    endpoint: quinn::Endpoint,
    options: zmux_quinn::Options,
}

#[pymethods]
impl QuicServer {
    /// Binds a QUIC endpoint for established connections.
    #[staticmethod]
    #[pyo3(signature = (host, *, port=0, tls, lanes=zmux_quinn::LaneWindows::default().lanes))]
    fn bind<'py>(
        py: Python<'py>,
        host: Host,
        #[pyo3(from_py_with = ranged)] port: u16,
        tls: &TlsConfig,
        #[pyo3(from_py_with = ranged)] lanes: u32,
    ) -> PyResult<Bound<'py, PyAny>> {
        let address = hostport(&host, port);
        let options = quic_options(lanes);
        let config = zmux_quinn::server_config(tls.server_zmux()?, &options).map_err(value_err)?;
        future_into_py(py, async move {
            let endpoint = quic_server_endpoint(&address, config).await?;
            Ok(Self { endpoint, options })
        })
    }

    /// The bound address and port.
    #[getter]
    fn local_addr(&self) -> PyResult<(String, u16)> {
        self.endpoint.local_addr().map(host_port).map_err(io_err)
    }

    /// Accepts one established connection and starts its listener service.
    /// Returns None if the listener refuses the connection at its limits.
    fn accept<'py>(&self, py: Python<'py>, listener: &Listener) -> PyResult<Bound<'py, PyAny>> {
        listener.bind(py);
        let listener = listener.inner.clone();
        let endpoint = self.endpoint.clone();
        let options = self.options.clone();
        future_into_py(py, async move {
            let incoming = endpoint
                .accept()
                .await
                .ok_or_else(|| io_err(std::io::Error::from(std::io::ErrorKind::NotConnected)))?;
            let connection = incoming
                .await
                .map_err(|e| io_err(std::io::Error::other(e)))?;
            let service =
                zmux_quinn::adopt_connection(&listener, connection, &options).map_err(io_err)?;
            Ok(service.map(QuicService::start))
        })
    }

    /// Closes the endpoint and its connections.
    fn close(&self) {
        self.endpoint.close(quinn::VarInt::from_u32(0), b"");
    }
}

type QuicTeardown = Result<(), Arc<std::io::Error>>;

/// Admission and teardown of one QUIC connection on a listener.
#[pyclass(frozen, module = "zmux")]
struct QuicService {
    service: Arc<StdMutex<zmux_quinn::ConnService>>,
    finished: tokio::sync::watch::Receiver<Option<QuicTeardown>>,
}

impl QuicService {
    fn start(service: zmux_quinn::ConnService) -> Self {
        let service = Arc::new(StdMutex::new(service));
        let waiting = service.clone();
        let (finish, finished) = tokio::sync::watch::channel(None);
        tokio::spawn(async move {
            // The native join is cancellation-safe. Hold the service only
            // for each poll so stop_admission can act directly on its owner.
            let outcome = std::future::poll_fn(move |cx| {
                let mut service = lock(&waiting);
                std::pin::pin!(service.wait()).poll(cx)
            })
            .await;
            let _ = finish.send(Some(outcome.map_err(Arc::new)));
        });
        Self { service, finished }
    }
}

impl Drop for QuicService {
    fn drop(&mut self) {
        self.stop_admission();
    }
}

#[pymethods]
impl QuicService {
    /// Stops pipe admission and cancels setups still owned by the service.
    /// Handed-off pipes and their lanes continue. Dropping the handle also stops admission.
    fn stop_admission(&self) {
        lock(&self.service).stop_admission();
    }

    /// Waits for the service's pipe and lane receivers to finish.
    /// Cancelling the wait leaves the service running.
    fn wait<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let mut finished = self.finished.clone();
        future_into_py(py, async move {
            let outcome = finished
                .wait_for(Option::is_some)
                .await
                .map_err(|e| io_err(std::io::Error::other(e)))?
                .clone()
                .expect("completion checked by wait_for");
            outcome.map_err(|e| io_err(std::io::Error::new(e.kind(), e)))
        })
    }
}

/// A QUIC client endpoint kept across connections, so that TLS sessions
/// resume; with `zero_rtt` it remembers each server's parameters and
/// sends a session's first records as 0-RTT data when the session's
/// `config.security.early_data.carrier_early_data` allows it.
#[pyclass(frozen, module = "zmux")]
struct QuicClient {
    ep: quinn::Endpoint,
    opts: zmux_quinn::Options,
    memory: Option<zmux_quinn::ParameterMemory>,
}

#[pymethods]
impl QuicClient {
    #[new]
    #[pyo3(signature = (tls=None, *, lanes=zmux_quinn::LaneWindows::default().lanes, zero_rtt=false, memory_capacity=None, bind=(Host("0.0.0.0".to_owned()), 0), carrier_credential=None))]
    fn new(
        tls: Option<PyRef<'_, TlsConfig>>,
        #[pyo3(from_py_with = ranged)] lanes: u32,
        zero_rtt: bool,
        #[pyo3(from_py_with = ranged_opt)] memory_capacity: Option<usize>,
        bind: (Host, u16),
        carrier_credential: Option<Bound<'_, PyAny>>,
    ) -> PyResult<Self> {
        let memory = zero_rtt.then(|| match memory_capacity {
            Some(n) => zmux_quinn::ParameterMemory::with_capacity(n),
            None => zmux_quinn::ParameterMemory::new(),
        });
        let mut opts = quic_options(lanes);
        if let Some(m) = &memory {
            opts = opts.with_zero_rtt(m.clone());
        }
        let (qc, opts) = quic_client_config(tls, carrier_credential, opts)?;
        let bind: SocketAddr = hostport(&bind.0, bind.1).parse().map_err(value_err)?;
        let _g = rt::runtime()?.enter();
        let ep = quic_endpoint(bind, qc).map_err(io_err)?;
        Ok(QuicClient { ep, opts, memory })
    }

    /// Opens a reusable connection with its own close lifetime.
    #[pyo3(signature = (host, port, *, server_name=None))]
    fn dial<'p>(
        &self,
        py: Python<'p>,
        host: Host,
        #[pyo3(from_py_with = ranged)] port: u16,
        server_name: Option<String>,
    ) -> PyResult<Bound<'p, PyAny>> {
        let addr = hostport(&host, port);
        let server_name = tls_server_name(&addr, server_name);
        let (ep, options) = (self.ep.clone(), self.opts.clone());
        future_into_py(py, async move {
            zmux::adapter::within(options.timeout, async {
                let local = ep.local_addr()?;
                let addr = tokio::net::lookup_host(addr)
                    .await
                    .map_err(zmux::__private::lookup_error)?
                    .find(|a| a.is_ipv4() == local.is_ipv4())
                    .ok_or_else(zmux::__private::no_address)?;
                let owner = connect_quic_transport(&ep, addr, &server_name)
                    .await
                    .map_err(|e| zmux::__private::connect_error(addr, e))?;
                let carrier = zmux_quinn::Carrier::new(owner, &options)?;
                Ok(QuicConnection {
                    carrier: StdMutex::new(Some(carrier)),
                    options,
                })
            })
            .await
            .map_err(io_err)
        })
    }

    /// A private session whose `zero_rtt` property reports early data delivery.
    #[pyo3(signature = (host, port, *, server_name=None, config=None))]
    fn connect<'p>(
        &self,
        py: Python<'p>,
        host: Host,
        #[pyo3(from_py_with = ranged)] port: u16,
        server_name: Option<String>,
        config: Option<Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'p, PyAny>> {
        let addr = hostport(&host, port);
        let (ep, opts, c) = (self.ep.clone(), self.opts.clone(), cfg(config)?);
        let server_name = tls_server_name(&addr, server_name);
        future_into_py(py, async move {
            let (s, z) = zmux_quinn::connect(&ep, addr, &server_name, &opts, c)
                .await
                .map_err(connect_err)?;
            Ok(rt::deferred(move |py| {
                Session(
                    s,
                    Some(Py::new(py, ZeroRtt(z))?),
                    SessionReturned::default(),
                )
                .into_py_any(py)
            }))
        })
    }

    /// Forgets the parameters remembered for `server_name`.
    fn forget(&self, server_name: &str) {
        if let Some(m) = &self.memory {
            m.forget(server_name);
        }
    }

    /// Forgets every remembered server.
    fn clear(&self) {
        if let Some(m) = &self.memory {
            m.clear();
        }
    }

    /// Whether parameters are remembered for `server_name`.
    fn remembers(&self, server_name: &str) -> bool {
        self.memory
            .as_ref()
            .is_some_and(|m| m.get(server_name).is_some())
    }
}

/// What became of a session's 0-RTT data.
#[pyclass(frozen, module = "zmux")]
struct ZeroRtt(zmux_quinn::ZeroRtt);

#[pymethods]
impl ZeroRtt {
    #[getter]
    /// Whether the client sent early data.
    fn sent(&self) -> bool {
        self.0.sent()
    }
    /// `None` while unknown or when none was sent.
    #[getter]
    fn accepted(&self) -> Option<bool> {
        self.0.accepted()
    }
    #[getter]
    /// Whether rejected early data was sent again after the handshake.
    fn rewritten(&self) -> bool {
        self.0.rewritten()
    }
}

/// The request field that pairs a split bootstrap's halves, by name
/// (`None`: the default one). Both ends must agree.
pub(crate) fn pair_field_of(name: Option<String>) -> PyResult<Option<zmux_http::PairField>> {
    name.map(|n| zmux_http::PairField::new(&n).map_err(value_err))
        .transpose()
}

/// The common HTTP request target and split-pair header.
fn http_options(path: Option<&str>, pair_field: Option<String>) -> PyResult<zmux_http::Options> {
    let mut opts = zmux_http::Options::default();
    if let Some(path) = path {
        path.clone_into(&mut opts.path);
    }
    if let Some(field) = pair_field_of(pair_field)? {
        opts = opts.with_pair_field(field);
    }
    Ok(opts)
}

async fn tcp_nodelay(
    addr: impl tokio::net::ToSocketAddrs,
) -> std::io::Result<tokio::net::TcpStream> {
    let tcp = zmux::__private::connect_tcp(addr).await?;
    let _ = tcp.set_nodelay(true);
    Ok(tcp)
}

/// A client's HTTP options: `path`, and the credential whose prefix goes
/// sent on each protected request.
fn http_client_options(
    path: Option<&str>,
    carrier_credential: Option<Bound<'_, PyAny>>,
    pair_field: Option<String>,
) -> PyResult<zmux_http::Options> {
    let mut opts = http_options(path, pair_field)?;
    if let Some(c) = admission::carrier_credential(carrier_credential)? {
        opts = opts.with_credential(c);
    }
    Ok(opts)
}

/// Installs a newer datagram evidence source and clears the path's evidence.
#[pyfunction]
#[pyo3(signature = (pipe, generation, *, native))]
fn set_datagram_source_generation(
    pipe: &Pipe,
    #[pyo3(from_py_with = ranged)] generation: u64,
    native: bool,
) -> PyResult<()> {
    pipe.0
        .adapter()
        .set_datagram_source_generation(datagram::channel(native), generation)
        .map_err(pipe_err)
}

/// The request of an HTTP carrier of `direction` (a `Direction`): `bidi`
/// (a `POST` whose bodies carry both directions), `out` (an uplink `POST`
/// whose request body is the only direction) or `in` (a downlink `GET`
/// whose response body is).
fn dial_request(direction: &str) -> PyResult<zmux::DialRequest> {
    Ok(zmux::DialRequest::new(direction_named(direction)?))
}

#[pyfunction]
#[pyo3(signature = (host, port, *, path=None, carrier_credential=None,
    direction="bidi", pair_field=None))]
/// Dial a streaming HTTP carrier in the requested direction.
fn dial_streaming<'p>(
    py: Python<'p>,
    host: Host,
    port: u16,
    path: Option<&str>,
    carrier_credential: Option<Bound<'p, PyAny>>,
    direction: &str,
    pair_field: Option<String>,
) -> PyResult<Bound<'p, PyAny>> {
    let addr = hostport(&host, port);
    let opts = http_client_options(path, carrier_credential, pair_field)?;
    let request = dial_request(direction)?;
    future_into_py(py, async move {
        let tcp = tcp_nodelay(&addr).await.map_err(io_err)?;
        Ok(PipeIo::wrap(
            zmux_http::dial_http1_carrier_over(
                tcp,
                &addr,
                &opts,
                &request,
                &zmux::CarrierInfo::new(),
            )
            .await
            .map_err(io_err)?,
        ))
    })
}

/// A split bootstrap over two HTTP/1.1 connections: an uplink `POST` and
/// a downlink `GET` paired by a fresh token.
#[pyfunction]
#[pyo3(signature = (host, port, *, path=None, carrier_credential=None, pair_field=None))]
fn dial_split<'p>(
    py: Python<'p>,
    host: Host,
    #[pyo3(from_py_with = ranged)] port: u16,
    path: Option<&str>,
    carrier_credential: Option<Bound<'p, PyAny>>,
    pair_field: Option<String>,
) -> PyResult<Bound<'p, PyAny>> {
    let addr = hostport(&host, port);
    let opts = http_client_options(path, carrier_credential, pair_field)?;
    future_into_py(py, async move {
        Ok(PipeIo::wrap(
            zmux_http::dial_http1_split(&addr, &opts)
                .await
                .map_err(io_err)?,
        ))
    })
}

/// The HTTP exchange carrier's options, for `dial_exchange` and
/// `Listener.serve_http(exchange=...)`.
#[pyclass(frozen, module = "zmux")]
struct ExchangeOptions(zmux_http::ExchangeOptions);

#[pymethods]
impl ExchangeOptions {
    /// Every keyword left out keeps the library's default; the piece sizes
    /// and `down_path` take `zmux.AUTO` (the default: from the encoding,
    /// `path`), `max_carriers` `None` (the default: no bound but the
    /// listener's memory budget). Durations are seconds.
    #[new]
    #[pyo3(signature = (*, psk=Vec::new(), encoding="binary".to_owned(),
        path=zmux_http::ExchangeOptions::default().path, down_path=None, query=zmux_http::ExchangeOptions::default().query, down_requests=zmux_http::ExchangeOptions::default().down_requests,
        up_requests=zmux_http::ExchangeOptions::default().up_requests, up_piece=None, max_down_piece=None,
        backoff=None,
        request_timeout=zmux_http::ExchangeOptions::default().request_timeout.as_secs_f64(), deadline=zmux_http::ExchangeOptions::default().deadline.as_secs_f64(),
        hold=zmux_http::ExchangeOptions::default().hold.as_secs_f64(), coalesce=zmux_http::ExchangeOptions::default().coalesce.as_secs_f64(), down_piece=None,
        down_window=zmux_http::ExchangeOptions::default().down_window, max_up_piece=None, up_store=zmux_http::ExchangeOptions::default().up_store,
        idle_timeout=zmux_http::ExchangeOptions::default().idle_timeout.as_secs_f64(), gone_memory=zmux_http::ExchangeOptions::default().gone_memory.as_secs_f64(),
        max_carriers=None, time_window=zmux_http::ExchangeOptions::default().time_window.as_secs_f64(),
        max_recorded=zmux_http::ExchangeOptions::default().max_recorded))]
    #[allow(clippy::too_many_arguments)]
    fn new(
        psk: Vec<u8>,
        encoding: String,
        path: String,
        down_path: Option<Bound<'_, PyAny>>,
        query: String,
        #[pyo3(from_py_with = ranged)] down_requests: usize,
        #[pyo3(from_py_with = ranged)] up_requests: usize,
        up_piece: Option<Bound<'_, PyAny>>,
        max_down_piece: Option<Bound<'_, PyAny>>,
        backoff: Option<Bound<'_, PyAny>>,
        request_timeout: f64,
        deadline: f64,
        hold: f64,
        coalesce: f64,
        down_piece: Option<Bound<'_, PyAny>>,
        #[pyo3(from_py_with = ranged)] down_window: u64,
        max_up_piece: Option<Bound<'_, PyAny>>,
        #[pyo3(from_py_with = ranged)] up_store: usize,
        idle_timeout: f64,
        gone_memory: f64,
        #[pyo3(from_py_with = ranged_opt)] max_carriers: Option<usize>,
        time_window: f64,
        #[pyo3(from_py_with = ranged)] max_recorded: usize,
    ) -> PyResult<Self> {
        // AUTO, or a fixed value.
        fn auto<'py, T: FromPyObjectOwned<'py>>(
            v: Option<Bound<'py, PyAny>>,
        ) -> PyResult<zmux::Cap<T>> {
            match v {
                Some(v) if !is_setting(&v, "AUTO")? => {
                    Ok(zmux::Cap::Fixed(v.extract().map_err(Into::into)?))
                }
                _ => Ok(zmux::Cap::Auto),
            }
        }
        let mut o = zmux_http::ExchangeOptions::new();
        o.encoding = match encoding.as_str() {
            "binary" => zmux_http::BodyEncoding::Binary,
            "base64" => zmux_http::BodyEncoding::Base64,
            e => return Err(PyValueError::new_err(format!("unknown encoding {e:?}"))),
        };
        o.psk = psk;
        o.path = path;
        o.down_path = auto(down_path)?;
        o.query = query;
        o.down_requests = down_requests;
        o.up_requests = up_requests;
        o.up_piece = auto(up_piece)?;
        o.max_down_piece = auto(max_down_piece)?;
        o.down_piece = auto(down_piece)?;
        o.max_up_piece = auto(max_up_piece)?;
        o.down_window = down_window;
        o.up_store = up_store;
        o.max_carriers = max_carriers;
        o.max_recorded = max_recorded;
        if let Some(b) = backoff {
            o.backoff = backoff_of(&b)?;
        }
        o.request_timeout = seconds("request_timeout", request_timeout)?;
        o.deadline = seconds("deadline", deadline)?;
        o.hold = seconds("hold", hold)?;
        o.coalesce = seconds("coalesce", coalesce)?;
        o.idle_timeout = seconds("idle_timeout", idle_timeout)?;
        o.gone_memory = seconds("gone_memory", gone_memory)?;
        o.time_window = seconds("time_window", time_window)?;
        Ok(ExchangeOptions(o))
    }

    #[getter]
    /// Request body encoding.
    fn encoding(&self) -> &'static str {
        match self.0.encoding {
            zmux_http::BodyEncoding::Base64 => "base64",
            _ => "binary",
        }
    }
    #[getter]
    /// Request path.
    fn path(&self) -> &str {
        &self.0.path
    }
    #[getter]
    /// Downlink request path or the inherited setting.
    fn down_path<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        auto_obj(
            py,
            match &self.0.down_path {
                zmux::Cap::Fixed(p) => Some(p.as_str()),
                zmux::Cap::Auto => None,
            },
        )
    }

    fn __repr__(&self) -> String {
        format!("{:?}", self.0)
    }
}

/// An endpoint of the exchange carrier: plain TCP, or TLS whose ALPN
/// chooses `http/1.1`.
fn exchange_endpoint(
    addr: String,
    tls: Option<&tokio_rustls::TlsConnector>,
    server_name: Option<&str>,
) -> PyResult<zmux_http::ExchangeEndpoint> {
    let Some(tls) = tls.cloned() else {
        return Ok(zmux_http::ExchangeEndpoint::tcp(&addr));
    };
    let host = tls_server_name(&addr, server_name.map(str::to_owned));
    let name = rustls::pki_types::ServerName::try_from(host.clone()).map_err(value_err)?;
    let port = addr.rsplit_once(':').map_or("443", |(_, p)| p);
    let authority = if port == "443" {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    Ok(zmux_http::ExchangeEndpoint::new(
        move || {
            let (tls, name, addr) = (tls.clone(), name.clone(), addr.clone());
            let host = host.clone();
            async move {
                let tcp = tcp_nodelay(addr).await?;
                let io = tls.connect(name, tcp).await?;
                let io = zmux_rustls::TlsConnection::client(io, &host);
                let info = io.info();
                Ok((io, info))
            }
        },
        &authority,
    ))
}

/// An exchange carrier: HTTP/1.1 requests to `addr` (and DOWN requests to
/// `down_addr` when given), over TLS with `tls`; with `credential`, its
/// prefix starts the uplink, for a server's admission.
#[pyfunction]
#[pyo3(signature = (host, port, *, options=None, down_addr=None, tls=None, server_name=None,
    carrier_credential=None))]
#[allow(clippy::too_many_arguments)]
fn dial_exchange<'p>(
    py: Python<'p>,
    host: Host,
    port: u16,
    options: Option<PyRef<'_, ExchangeOptions>>,
    down_addr: Option<(Host, u16)>,
    tls: Option<PyRef<'_, TlsConfig>>,
    server_name: Option<String>,
    carrier_credential: Option<Bound<'_, PyAny>>,
) -> PyResult<Bound<'p, PyAny>> {
    let addr = hostport(&host, port);
    let mut opts = options.map_or_else(Default::default, |o| o.0.clone());
    if let Some(c) = admission::carrier_credential(carrier_credential)? {
        opts = opts.with_credential(c);
    }
    let tls = tls
        .map(|t| t.client_alpn(http1))
        .transpose()?
        .map(|c| tokio_rustls::TlsConnector::from(Arc::new(c)));
    let up = exchange_endpoint(addr, tls.as_ref(), server_name.as_deref())?;
    let down = match down_addr {
        Some((h, p)) => exchange_endpoint(hostport(&h, p), tls.as_ref(), server_name.as_deref())?,
        None => up.clone(),
    };
    future_into_py(py, async move {
        Ok(PipeIo::wrap(
            zmux_http::dial_exchange_split(up, down, &opts).map_err(value_err)?,
        ))
    })
}

// ---- session --------------------------------------------------------------------------

fn preamble(
    info: Option<Vec<u8>>,
    tlvs: Option<Vec<(u64, Vec<u8>)>>,
    pipe_carrier: bool,
) -> Option<zmux::Preamble> {
    if info.is_none() && tlvs.as_ref().is_none_or(Vec::is_empty) && !pipe_carrier {
        return None;
    }
    let mut p = zmux::Preamble::new();
    if pipe_carrier {
        p = p.with_pipe_carrier();
    }
    if let Some(i) = info {
        p = p.with_info(i);
    }
    for (t, v) in tlvs.unwrap_or_default() {
        p = p.with_tlv(t, v);
    }
    Some(p)
}

/// The priorities `open_bi` sets on the parts it opened.
struct Prios(Option<zmux::Priority>, Option<zmux::Priority>);

impl Prios {
    fn new(local: Option<Prio>, peer: Option<Prio>) -> Self {
        Prios(local.map(|p| p.0), peer.map(|p| p.0))
    }
    fn apply(&self, (send, recv): &(zmux::SendStream, zmux::RecvStream)) -> PyResult<()> {
        if let Some(p) = self.0 {
            send.set_priority(p).map_err(stream_err)?;
        }
        if let Some(p) = self.1 {
            recv.set_peer_priority(p).map_err(stream_err)?;
        }
        Ok(())
    }
}

/// A `zmux.QualityBand`; an invalid one raises `ValueError`.
fn quality_band(b: &Bound<'_, PyAny>) -> PyResult<zmux::QualityBand> {
    let secs = |name: &str| -> PyResult<Option<Duration>> {
        b.getattr(name)?
            .extract::<Option<f64>>()?
            .map(|v| {
                if v < 1e-9 {
                    return Err(PyValueError::new_err(format!(
                        "{name} must be at least one nanosecond"
                    )));
                }
                seconds(name, v)
            })
            .transpose()
    };
    let band = zmux::QualityBand {
        rtt: secs("rtt")?,
        rate_ratio: b.getattr("rate_ratio")?.extract()?,
        min_interval: secs("min_interval")?,
    };
    band.validate().map_err(config_err)?;
    Ok(band)
}

/// Whether `b`, a `QualityBand`, is in range: `ValueError` if not. The one
/// check of the type, which its constructor runs.
#[pyfunction(name = "_check_quality_band")]
fn check_quality_band(b: &Bound<'_, PyAny>) -> PyResult<()> {
    quality_band(b).map(|_| ())
}

/// The `zmux.QualityBand` of a native band.
fn quality_band_obj(py: Python<'_>, b: zmux::QualityBand) -> PyResult<Bound<'_, PyAny>> {
    let d = PyDict::new(py);
    d.set_item("rtt", dur(b.rtt))?;
    d.set_item("rate_ratio", b.rate_ratio)?;
    d.set_item("min_interval", dur(b.min_interval))?;
    types(py)?.getattr("QualityBand")?.call((), Some(&d))
}

/// A pipe's band setting: `None` is off for the pipe, else a `QualityBand`.
fn pipe_band(v: &Bound<'_, PyAny>) -> PyResult<Option<zmux::QualityBand>> {
    if v.is_none() {
        return Ok(None);
    }
    if !v.is_instance(&types(v.py())?.getattr("QualityBand")?)? {
        return Err(PyTypeError::new_err(
            "quality_band is a QualityBand, None (off for the pipe) or CLEAR \
             (in update; INHERIT in PipeOptions follows the session)",
        ));
    }
    quality_band(v).map(Some)
}

/// The `zmux.CapacityFloor` of a native floor.
fn capacity_floor_obj(py: Python<'_>, f: zmux::CapacityFloor) -> PyResult<Bound<'_, PyAny>> {
    let d = PyDict::new(py);
    d.set_item("rate", f.rate)?;
    d.set_item("recovery_ratio", f.recovery_ratio)?;
    types(py)?.getattr("CapacityFloor")?.call((), Some(&d))
}

/// A `zmux.CapacityFloor`.
fn capacity_floor(f: &Bound<'_, PyAny>) -> PyResult<zmux::CapacityFloor> {
    let floor = zmux::CapacityFloor {
        rate: ranged(&f.getattr("rate")?)?,
        recovery_ratio: f.getattr("recovery_ratio")?.extract()?,
    };
    floor.validate().map_err(config_err)?;
    Ok(floor)
}

/// A `Priority` or an `(urgency, incremental)` pair; an urgency outside 0..=7,
/// of any size, is `ValueError`.
struct Prio(zmux::Priority);

impl<'a, 'py> FromPyObject<'a, 'py> for Prio {
    type Error = PyErr;
    fn extract(obj: Borrowed<'a, 'py, PyAny>) -> PyResult<Self> {
        let (urgency, incremental) = obj.extract::<(Bound<'py, PyAny>, bool)>()?;
        let range = || PyValueError::new_err("urgency out of range");
        let urgency = ranged::<u8>(&urgency)?;
        zmux::Priority::new(urgency, incremental)
            .map(Prio)
            .ok_or_else(range)
    }
}

/// A listener's source prefix length: 0 to `max` bits, `None` for the default.
fn prefix_bits(name: &str, v: Option<i64>, max: u8) -> PyResult<Option<u8>> {
    v.map(|v| {
        u8::try_from(v)
            .ok()
            .filter(|n| *n <= max)
            .ok_or_else(|| PyValueError::new_err(format!("{name} is from 0 to {max}")))
    })
    .transpose()
}

fn varint(v: u64) -> PyResult<zmux::VarInt> {
    zmux::VarInt::from_u64(v).map_err(|_| PyValueError::new_err("code exceeds 2**62-1"))
}

/// A zmux session. Cheap handle; the session runs on the binding's runtime.
#[pyclass(frozen, module = "zmux")]
pub(crate) struct Session(
    pub(crate) zmux::Session,
    Option<Py<ZeroRtt>>,
    SessionReturned,
);

// A quiet connection needs no cancellation queues. Iterators share just
// their result channel with the corresponding session method.
type ResultChannel = Arc<Returned<Py<PyAny>>>;

/// What a session's accepts and datagram reads took back.
struct SessionReturned {
    shaping: PyOnceLock<Py<Shaping>>,
    tuning: PyOnceLock<Py<Tuning>>,
    membership: PyOnceLock<Py<Membership>>,
    observation: PyOnceLock<Py<Observation>>,
    security: PyOnceLock<Py<Security>>,
    bi: std::sync::OnceLock<ResultChannel>,
    uni: std::sync::OnceLock<ResultChannel>,
    datagrams: std::sync::OnceLock<ResultChannel>,
    events: std::sync::OnceLock<ResultChannel>,
}

impl Default for SessionReturned {
    fn default() -> Self {
        Self {
            observation: PyOnceLock::new(),
            security: PyOnceLock::new(),
            shaping: PyOnceLock::new(),
            membership: PyOnceLock::new(),
            tuning: PyOnceLock::new(),
            bi: std::sync::OnceLock::new(),
            uni: std::sync::OnceLock::new(),
            datagrams: std::sync::OnceLock::new(),
            events: std::sync::OnceLock::new(),
        }
    }
}
impl Session {
    pub(crate) fn new(s: zmux::Session) -> Self {
        Session(s, None, SessionReturned::default())
    }
}

fn start<'p>(
    py: Python<'p>,
    pipe: &PipeIo,
    config: Option<Bound<'_, PyAny>>,
    how: zmux::Role,
) -> PyResult<Bound<'p, PyAny>> {
    let config = config.map(|config| cfg(Some(config))).transpose()?;
    let (io, c) = pipe.take_for_session(config, how == zmux::Role::Client)?;
    future_into_py(py, async move {
        let s = zmux::Session::start(io, how, c).await;
        s.map(Session::new).map_err(connect_err)
    })
}

/// The application error code of an abandoned stream or session
/// (`ZMUX_CANCELLED`).
const ZMUX_CANCELLED: u32 = 0x5a4d_0001;

/// A `zmux.BiStream` of the two parts of a bidirectional stream.
fn bi(py: Python<'_>, (s, r): (zmux::SendStream, zmux::RecvStream)) -> PyResult<Py<PyAny>> {
    Ok(types(py)?
        .getattr("BiStream")?
        .call1((SendStream::wrap(s), RecvStream::wrap(r)))?
        .unbind())
}

/// Session security view.
#[pyclass(frozen, module = "zmux")]
struct Security(zmux::Session);
#[pymethods]
impl Security {
    /// Supplies the deferred pre-shared key (`PipeAuth.deferred_psk`), once;
    /// after establishment it derives the join keys and releases the peer's
    /// held joins.
    fn set_join_secret(&self, psk: Vec<u8>) -> PyResult<()> {
        self.0.security().set_join_secret(&psk).map_err(pipe_err)
    }

    /// States that the host has proven pipe 0 end to end, for a session whose first pipe is
    /// outside the secure carrier: the join keys are derived from then on.
    fn declare_end_to_end(&self) {
        self.0.security().declare_end_to_end();
    }

    /// The session epoch new local joins use; `None` outside a multipath session.
    #[getter]
    fn epoch(&self) -> Option<u64> {
        self.0.security().epoch()
    }

    /// `length` bytes exported from the innermost end-to-end handshake of
    /// the bootstrap carrier.
    #[pyo3(signature = (label, *, context=b"".to_vec(), length=32))]
    fn export_keying_material<'p>(
        &self,
        py: Python<'p>,
        label: &str,
        context: Vec<u8>,
        #[pyo3(from_py_with = ranged)] length: usize,
    ) -> PyResult<Bound<'p, PyBytes>> {
        let v = self
            .0
            .security()
            .export_keying_material(label, &context, length)
            .map_err(export_err)?;
        Ok(PyBytes::new(py, &v))
    }

    /// The 32-byte public value that identifies this session at both ends;
    /// `None` before establishment and without multipath.
    #[getter]
    fn session_binding<'p>(&self, py: Python<'p>) -> Option<Bound<'p, PyBytes>> {
        self.0
            .security()
            .session_binding()
            .map(|b| PyBytes::new(py, &b))
    }

    /// Starts a session epoch exchange as soon as this end is Stable.
    fn advance_epoch(&self) -> PyResult<()> {
        self.0.security().advance_epoch().map_err(pipe_err)
    }
    /// Ends `Config(hold_first_flight=True)`: what is queued goes in one
    /// carrier write, as far as one batch holds it. Never blocks.
    fn release_first_flight(&self) {
        self.0.security().release_first_flight();
    }
}
/// Session info snapshot.
#[pyclass(frozen, module = "zmux")]
struct SessionInfo(zmux::SessionInfo);
#[pymethods]
impl SessionInfo {
    /// Whether the joins wait for the deferred pre-shared key.
    #[getter]
    fn join_pending(&self) -> bool {
        self.0.join_pending
    }

    /// The weakest record mode among the session's pipes.
    #[getter]
    fn weakest_record_mode<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        seal::record_mode_obj(py, self.0.weakest_record_mode)
    }

    /// The session's role: `Role.CLIENT` or `Role.SERVER`, negotiated when
    /// it was started as auto.
    #[getter]
    fn role<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        role_obj(py, self.0.role)
    }
    #[getter]
    /// Current round-trip estimate in seconds, when available.
    fn rtt(&self) -> Option<f64> {
        self.0.rtt.map(|d| d.as_secs_f64())
    }
    #[getter]
    /// The effective idle timeout in seconds, or `None`.
    fn idle_timeout(&self) -> Option<f64> {
        dur(self.0.idle_timeout)
    }
    #[getter]
    /// Negotiated application protocol.
    fn protocol(&self) -> Option<String> {
        self.0.protocol.clone()
    }
    #[getter]
    /// Whether the peer negotiated plain `QMux`.
    fn is_plain_qmux_peer(&self) -> bool {
        self.0.is_plain_qmux_peer
    }
    /// Whether establishment has completed.
    #[getter]
    fn is_established(&self) -> bool {
        self.0.is_established
    }
    /// The `QMux` version in use (`"draft-02"`, the only one).
    #[getter]
    fn qmux_version(&self) -> &'static str {
        self.0.qmux_version
    }
    /// The TLS or QUIC handshake this process ran for the bootstrap carrier
    /// (`TlsState`), or `None` where TLS ends outside the process or the
    /// carrier has none.
    #[getter]
    fn tls<'p>(&self, py: Python<'p>) -> PyResult<Option<Bound<'p, PyAny>>> {
        self.0
            .tls
            .as_ref()
            .map(|s| tls_state_obj(py, s))
            .transpose()
    }
    /// DATAGRAM support of each side (`Support`).
    #[getter]
    fn datagram_support<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        support_obj(py, self.0.datagram_support)
    }
    /// `RESET_STREAM_AT` support of each side (`Support`).
    #[getter]
    fn reset_stream_at_support<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        support_obj(py, self.0.reset_stream_at_support)
    }
    /// What became of multipath (`Multipath`).
    #[getter]
    fn multipath<'p>(&self, py: Python<'p>) -> Bound<'p, PyAny> {
        let v = match self.0.multipath {
            zmux::Multipath::InUse => "in_use",
            zmux::Multipath::PeerDeclined => "peer_declined",
            zmux::Multipath::JoinSecurityUnavailable => "join_security_unavailable",
            _ => "off",
        };
        typed(py, "Multipath", v.to_owned())
    }
    /// Whether pipe acknowledgements are in use.
    #[getter]
    fn pipe_ack_in_use(&self) -> bool {
        self.0.pipe_ack_in_use
    }
    /// Whether resume is in use.
    #[getter]
    fn resume_in_use(&self) -> bool {
        self.0.resume_in_use
    }
    /// The watermarks of the latest GOAWAY received (`GoAwayReceived`), or
    /// `None`.
    #[getter]
    fn goaway(&self, py: Python<'_>) -> PyResult<Option<Py<PyAny>>> {
        let Some(g) = self.0.goaway.as_ref() else {
            return Ok(None);
        };
        let d = PyDict::new(py);
        goaway_fields(&d, g)?;
        Ok(Some(
            types(py)?
                .getattr("_event")?
                .call1(("GoAwayReceived", d))?
                .unbind(),
        ))
    }
    #[getter]
    /// Session lifecycle state at the snapshot.
    fn state<'p>(&self, py: Python<'p>) -> Bound<'p, PyAny> {
        typed(py, "SessionState", kind_of(&self.0.state))
    }
    /// What became of the session's early data.
    #[getter]
    fn early_data<'p>(&self, py: Python<'p>) -> Bound<'p, PyAny> {
        typed(py, "EarlyDataState", kind_of(&self.0.early_data))
    }
}
/// Session observation view.
#[pyclass(frozen, module = "zmux")]
struct Observation(zmux::Session);
#[pymethods]
impl Observation {
    /// The default quality band of the session's pipes (`None`: no
    /// reports).
    #[getter]
    fn quality_band<'p>(&self, py: Python<'p>) -> PyResult<Option<Bound<'p, PyAny>>> {
        self.0
            .observation()
            .quality_band()
            .map(|b| quality_band_obj(py, b))
            .transpose()
    }
    #[setter]
    fn set_quality_band(&self, band: Option<Bound<'_, PyAny>>) -> PyResult<()> {
        let native = band.as_ref().map(quality_band).transpose()?;
        self.0
            .observation()
            .set_quality_band(native)
            .map_err(pipe_err)
    }

    /// The floor under the session's outbound capacity (`None`: none).
    #[getter]
    fn capacity_floor<'p>(&self, py: Python<'p>) -> PyResult<Option<Bound<'p, PyAny>>> {
        self.0
            .observation()
            .capacity_floor()
            .map(|f| capacity_floor_obj(py, f))
            .transpose()
    }
    #[setter]
    fn set_capacity_floor(&self, floor: Option<Bound<'_, PyAny>>) -> PyResult<()> {
        let native = floor.as_ref().map(capacity_floor).transpose()?;
        self.0
            .observation()
            .set_capacity_floor(native)
            .map_err(pipe_err)
    }

    /// Reads the Rust scheduler's additional datagram outcome counters.
    fn datagram_stats<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        datagram::stats(py, &self.0.observation().datagram_stats())
    }

    /// Reads independent `DATAGRAM_ACK` evidence for one pipe and carrier mode.
    #[pyo3(signature = (pipe, *, native))]
    fn datagram_feedback<'py>(
        &self,
        py: Python<'py>,
        #[pyo3(from_py_with = ranged)] pipe: u64,
        native: bool,
    ) -> PyResult<Option<Bound<'py, PyAny>>> {
        let channel = datagram::channel(native);
        self.0
            .observation()
            .datagram_feedback(zmux::PipeId::new(pipe), channel)
            .map(|value| datagram::feedback(py, value))
            .transpose()
    }

    /// Reads reportable inbound arrivals for one attachment and carrier mode.
    #[pyo3(signature = (pipe, *, native))]
    fn datagram_arrivals<'py>(
        &self,
        py: Python<'py>,
        #[pyo3(from_py_with = ranged)] pipe: u64,
        native: bool,
    ) -> PyResult<Option<Bound<'py, PyAny>>> {
        self.0
            .observation()
            .datagram_arrivals(zmux::PipeId::new(pipe), datagram::channel(native))
            .map(|value| datagram::arrivals(py, value))
            .transpose()
    }

    /// Measure a round trip in seconds.
    fn ping<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        let s = self.0.clone();
        future_into_py(py, async move {
            s.observation()
                .ping()
                .await
                .map(|d| d.as_secs_f64())
                .map_err(session_err)
        })
    }

    /// Starts buffering directional health events before reading the first event.
    fn subscribe_pipe_health(&self) {
        self.0.observation().subscribe_pipe_health();
    }

    /// Snapshot statistics for all session pipes.
    fn pipe_stats<'p>(&self, py: Python<'p>) -> PyResult<Vec<Bound<'p, PyAny>>> {
        self.0
            .observation()
            .pipe_stats()
            .iter()
            .map(|s| stats_dict(py, s))
            .collect()
    }
}
/// Session membership view.
#[pyclass(frozen, module = "zmux")]
struct Membership(zmux::Session);
#[pymethods]
impl Membership {
    /// Reads the local occupancy and directional coverage in one snapshot.
    fn capacity<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        control::capacity_obj(py, self.0.membership().capacity())
    }

    /// Waits for capacity to change after the given observation watermark.
    fn capacity_changed<'py>(
        &self,
        py: Python<'py>,
        #[pyo3(from_py_with = ranged)] observed: u64,
    ) -> PyResult<Bound<'py, PyAny>> {
        let session = self.0.clone();
        future_into_py(py, async move {
            let capacity = session.membership().capacity_changed(observed).await;
            Ok(rt::deferred(move |py| {
                Ok(control::capacity_obj(py, capacity)?.unbind())
            }))
        })
    }

    /// Looks up the member currently owning an attachment.
    fn member_of(&self, #[pyo3(from_py_with = ranged)] pipe: u64) -> Option<u64> {
        self.0
            .membership()
            .member_of(zmux::PipeId::new(pipe))
            .map(|id| id.0)
    }

    /// Installs a newer local capacity and authorization policy.
    /// Set `policy.revoke_join_authorization` to advance the authorization
    /// generation and revoke previously authorized inbound attachments.
    #[setter]
    fn set_session_policy(&self, py: Python<'_>, policy: Bound<'_, PyAny>) -> PyResult<()> {
        let lp = rt::LoopRef::running(py, "set_session_policy")?;
        let policy = control::policy_of(&policy, &lp)?;
        self.0
            .membership()
            .set_session_policy(policy)
            .map_err(|e| raise("SessionPolicyError", &e, false, None))
    }

    /// Reserves a batch immediately.
    fn begin_change(&self, request: Bound<'_, PyAny>) -> PyResult<control::CapacityChange> {
        self.0
            .membership()
            .begin_change(control::change_request(&request)?)
            .map(control::CapacityChange)
            .map_err(change_error)
    }

    /// Waits for admission. Cancelling this wait withdraws its place in the queue.
    fn queue_change<'py>(
        &self,
        py: Python<'py>,
        request: Bound<'_, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let request = control::change_request(&request)?;
        let session = self.0.clone();
        future_into_py(py, async move {
            session
                .membership()
                .queue_change(request)
                .map_err(change_error)?
                .wait()
                .await
                .map(control::CapacityChange)
                .map_err(change_error)
        })
    }

    /// Revalidates every live outbound pipe after a network change.
    fn revalidate_pipes(&self) -> PyResult<()> {
        self.0.membership().revalidate_pipes().map_err(pipe_err)
    }
    /// Current policy, including the authorizer and automatic limit intent.
    #[getter]
    fn session_policy<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        control::policy_obj(py, self.0.membership().session_policy())
    }
}
/// Session tuning view.
#[pyclass(frozen, module = "zmux")]
struct Tuning(zmux::Session);
#[pymethods]
impl Tuning {
    /// The liveness settings in effect, defaults filled in. Assigning a
    /// `Liveness` replaces them as a whole (a field left at its default is
    /// the default); invalid ones raise `ValueError` and change nothing.
    #[getter]
    fn liveness<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        liveness_obj(py, &self.0.tuning().liveness())
    }

    #[setter]
    fn set_liveness(&self, liveness: &Bound<'_, PyAny>) -> PyResult<()> {
        self.0
            .tuning()
            .set_liveness(&self::liveness(liveness)?)
            .map_err(|e| PyValueError::new_err(e.to_string()))
    }

    /// Raises the streams the peer may have open and sends the credit; the
    /// credit only grows, so 0 raises nothing.
    #[pyo3(signature = (*, bidi=0, uni=0))]
    fn raise_incoming_streams(&self, bidi: i128, uni: i128) -> PyResult<()> {
        let count = |n: &str, v: i128| {
            u64::try_from(v)
                .map_err(|_| PyValueError::new_err(format!("{n} is a non-negative integer")))
        };
        self.0
            .tuning()
            .raise_incoming_streams(count("bidi", bidi)?, count("uni", uni)?)
            .map_err(value_err)
    }

    /// The default scheduling policy of new stream data.
    fn scheduler<'p>(&self, py: Python<'p>, direction: &str) -> PyResult<Bound<'p, PyAny>> {
        Ok(typed(
            py,
            "Scheduler",
            policy_name(&self.0.tuning().scheduler(schedule_direction(direction)?)).to_owned(),
        ))
    }

    /// Set the scheduling policy for one direction.
    fn set_scheduler(&self, direction: &str, scheduler: &Bound<'_, PyAny>) -> PyResult<()> {
        let p = scheduler_of(Some(scheduler))?
            .ok_or_else(|| PyValueError::new_err("scheduler has no off setting"))?;
        self.0
            .tuning()
            .set_scheduler(schedule_direction(direction)?, p);
        Ok(())
    }
}
/// Session shaping view.
#[pyclass(frozen, module = "zmux")]
struct Shaping(zmux::Session);
#[pymethods]
impl Shaping {
    /// The shaping limits in effect. Assigning replaces them; invalid ones
    /// raise `ValueError` and change nothing.
    #[getter]
    fn limits<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        shaping::limits_obj(py, &self.0.shaping().limits())
    }

    #[setter]
    fn set_limits(&self, limits: &Bound<'_, PyAny>) -> PyResult<()> {
        self.0
            .shaping()
            .set_limits(shaping::limits_of(limits)?)
            .map_err(value_err)
    }

    /// The shaper in force on every outbound pipe, as an opaque
    /// `InstalledShaper` (the configuration's or the last one assigned);
    /// `None` for no shaping.
    #[getter]
    fn shaper(&self) -> Option<shaping::InstalledShaper> {
        self.0.shaping().shaper().map(shaping::InstalledShaper)
    }
    #[setter]
    fn set_shaper(&self, shaper: Option<Bound<'_, PyAny>>) -> PyResult<()> {
        shaping::set_shaper(&self.0, shaper.as_ref())
    }

    /// The session's shaping readings.
    fn meters<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        let m = self.0.shaping().meters();
        let accounts = match self.0.shaping().budget() {
            Some(budget) => shaping::account_meters(py, &m, &budget)?,
            None => PyDict::new(py),
        };
        let d = PyDict::new(py);
        d.set_item("accounts", accounts)?;
        d.set_item("stall_left", m.stall_left)?;
        d.set_item("stall_spent", m.stall_spent)?;
        d.set_item("earned_bytes", m.earned_bytes)?;
        d.set_item("wire_out", m.wire_out)?;
        d.set_item("window_out", m.window_out)?;
        Ok(d.into_any())
    }

    /// The budget in force for the direction the session sends: the
    /// configured one, the built-in one before any is installed, or `None`
    /// while shaping is disabled.
    #[getter]
    fn budget<'p>(&self, py: Python<'p>) -> PyResult<Option<Bound<'p, PyAny>>> {
        self.0
            .shaping()
            .budget()
            .map(|budget| shaping::budget_obj(py, &budget))
            .transpose()
    }

    /// The shaping counters of the session.
    fn stats<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        let st = self.0.shaping().stats();
        let d = PyDict::new(py);
        d.set_item("generation", st.generation)?;
        d.set_item("boundary", helpers::snake(&kind_of(&st.boundary)))?;
        d.set_item("precision", helpers::snake(&kind_of(&st.precision)))?;
        d.set_item("accounts", shaping::account_stats(py, &st.accounts)?)?;
        d.set_item(
            "local_accounts",
            shaping::account_stats(py, &st.local_accounts)?,
        )?;
        d.set_item("clipped_bytes", st.clipped_bytes)?;
        d.set_item("baseline_bytes", st.baseline_bytes)?;
        d.set_item("max_added_delay", st.max_added_delay.as_secs_f64())?;
        d.set_item("record_splits", st.record_splits)?;
        d.set_item(
            "record_split_rejected_overhead_limit",
            st.record_split_rejected_overhead_limit,
        )?;
        d.set_item("injection_accepted_bytes", st.injection_accepted_bytes)?;
        d.set_item("injection_sent_bytes", st.injection_sent_bytes)?;
        d.set_item(
            "injection_accepted_requests",
            st.injection_accepted_requests,
        )?;
        d.set_item(
            "injection_rejected_requests",
            st.injection_rejected_requests,
        )?;
        d.set_item(
            "injection_target_met_requests",
            st.injection_target_met_requests,
        )?;
        d.set_item(
            "injection_rejected_disabled",
            st.injection_rejected_disabled,
        )?;
        d.set_item(
            "injection_rejected_rate_limit",
            st.injection_rejected_rate_limit,
        )?;
        d.set_item(
            "injection_rejected_clipped_room",
            st.injection_rejected_clipped_room,
        )?;
        d.set_item(
            "injection_rejected_insufficient_credit",
            st.injection_rejected_insufficient_credit,
        )?;
        d.set_item(
            "injection_rejected_overhead_limit",
            st.injection_rejected_overhead_limit,
        )?;
        d.set_item("runtime_reasons", PyTuple::new(py, st.runtime_reasons)?)?;
        d.set_item("clamped", st.clamped)?;
        d.set_item("stall_spent", st.stall_spent.as_secs_f64())?;
        d.set_item("faults", st.faults)?;
        d.set_item("handshake_unplanned", st.handshake_unplanned)?;
        Ok(d.into_any())
    }
}
#[pymethods]
impl Session {
    /// Wait for the driver to return transient carrier buffers before sampling.
    #[cfg(feature = "footprint")]
    fn wait_quiescent<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let session = self.0.clone();
        future_into_py(py, async move {
            session.wait_quiescent().await;
            Ok(())
        })
    }

    /// Bytes adopted and copied by the core at the write boundary.
    #[cfg(feature = "test-hooks")]
    #[pyo3(name = "_test_write_bytes")]
    fn test_write_bytes(&self) -> (u64, u64) {
        let work = zmux::__private::test_hooks::driver_work(&self.0);
        (work.adopted_bytes, work.copied_bytes)
    }

    #[cfg(feature = "test-hooks")]
    #[pyo3(name = "_test_revision")]
    fn test_revision(&self) -> host::TestRevision {
        host::TestRevision::new(zmux::__private::test_hooks::session_revisions(&self.0))
    }

    #[cfg(feature = "test-hooks")]
    #[pyo3(name = "_test_read_loan_slots")]
    fn test_read_loan_slots(&self, slots: usize) -> PyResult<()> {
        if !zmux::__private::test_hooks::limit_read_leases(&self.0, slots) {
            return Err(PyValueError::new_err("the read lease limit is already set"));
        }
        Ok(())
    }

    /// Establish a session over this carrier with the required role.
    #[staticmethod]
    #[pyo3(signature=(pipe,*,role,config=None))]
    fn start<'p>(
        py: Python<'p>,
        pipe: &PipeIo,
        role: &Bound<'_, PyAny>,
        config: Option<Bound<'p, PyAny>>,
    ) -> PyResult<Bound<'p, PyAny>> {
        start(py, pipe, config, role_of(role)?)
    }

    /// The value the listener's admission gave the carrier that started
    /// the session (`AdmissionVerdict.accept(value=...)`; a split bootstrap's
    /// uplink's), for the session's lifetime; `None` without one and on a
    /// client.
    #[getter]
    fn admitted(&self, py: Python<'_>) -> Option<Py<PyAny>> {
        admission::admitted_obj(py, self.0.admitted().as_ref())
    }

    /// Waits for stream credit with the preamble fixed for the first frame.
    /// A cancelled opener gives up its place in the credit queue.
    #[pyo3(signature = (*, info=None, tlvs=None, pipe_carrier=false, priority=None, peer_priority=None))]
    fn open_bi<'p>(
        &self,
        py: Python<'p>,
        info: Option<Vec<u8>>,
        tlvs: Option<Vec<(u64, Vec<u8>)>>,
        pipe_carrier: bool,
        priority: Option<Prio>,
        peer_priority: Option<Prio>,
    ) -> PyResult<Bound<'p, PyAny>> {
        let s = self.0.clone();
        let p = preamble(info, tlvs, pipe_carrier);
        let prios = Prios::new(priority, peer_priority);
        future_into_py(py, async move {
            let pair = s.open_bi(p.as_ref()).await.map_err(open_err)?;
            prios.apply(&pair)?;
            Ok(rt::deferred(move |py| bi(py, pair)))
        })
    }

    /// Opens a bidirectional stream with the preamble (`info`, `tlvs`) and
    /// wraps it as a `zmux.helpers.PacketStream`.
    #[pyo3(signature = (*, info=None, tlvs=None, policy="prefer_datagram",
        max_packet=zmux::helpers::DEFAULT_MAX_PACKET))]
    fn open_packet_stream<'p>(
        &self,
        py: Python<'p>,
        info: Option<Vec<u8>>,
        tlvs: Option<Vec<(u64, Vec<u8>)>>,
        policy: &str,
        max_packet: usize,
    ) -> PyResult<Bound<'p, PyAny>> {
        let s = self.0.clone();
        let p = preamble(info, tlvs, false).unwrap_or_default();
        let opts = packet::options(policy, max_packet)?;
        future_into_py(py, async move {
            let (tx, rx) = s.open_bi(Some(&p)).await.map_err(open_err)?;
            let ps = zmux::helpers::PacketStream::wrap(tx, rx, opts);
            Ok(packet::PacketStream::from(ps))
        })
    }

    /// Opens a bidirectional stream as an asyncio-style pair
    /// `(StreamPairReader, StreamPairWriter)`: the reader offers
    /// `asyncio.StreamReader`'s reads, the writer `asyncio.StreamWriter`'s
    /// writes (`high_water` the queued bytes above which `drain` waits,
    /// `limit` the reader's buffer limit). The other keywords are those of
    /// `open_bi`.
    #[pyo3(signature = (*, info=None, tlvs=None, priority=None, peer_priority=None,
        high_water=65536, limit=65536))]
    #[allow(clippy::too_many_arguments)]
    fn open_stream_pair<'p>(
        &self,
        py: Python<'p>,
        info: Option<Vec<u8>>,
        tlvs: Option<Vec<(u64, Vec<u8>)>>,
        priority: Option<Prio>,
        peer_priority: Option<Prio>,
        high_water: usize,
        limit: usize,
    ) -> PyResult<Bound<'p, PyAny>> {
        let s = self.0.clone();
        let p = preamble(info, tlvs, false);
        let prios = Prios::new(priority, peer_priority);
        future_into_py(py, async move {
            let pair = s.open_bi(p.as_ref()).await.map_err(open_err)?;
            prios.apply(&pair)?;
            Ok(rt::deferred(move |py| {
                let (send, recv) = pair;
                let pair = py
                    .import("zmux._streams")?
                    .getattr("_stream_pair")?
                    .call1((
                        SendStream::wrap(send),
                        RecvStream::wrap(recv),
                        high_water,
                        limit,
                    ))?;
                Ok(pair.unbind())
            }))
        })
    }

    /// Opens a bidirectional stream if stream credit is available now;
    /// `OpenError` otherwise. Never waits.
    #[pyo3(signature = (*, info=None, tlvs=None, pipe_carrier=false, priority=None, peer_priority=None))]
    fn try_open_bi(
        &self,
        py: Python<'_>,
        info: Option<Vec<u8>>,
        tlvs: Option<Vec<(u64, Vec<u8>)>>,
        pipe_carrier: bool,
        priority: Option<Prio>,
        peer_priority: Option<Prio>,
    ) -> PyResult<Py<PyAny>> {
        let prios = Prios::new(priority, peer_priority);
        let pair = self
            .0
            .try_open_bi(preamble(info, tlvs, pipe_carrier).as_ref())
            .map_err(open_err)?;
        prios.apply(&pair)?;
        bi(py, pair)
    }

    /// Opens a carrier stream (`PIPE_CARRIER`) for a nested session, with the
    /// open info `info` and the application TLVs `tlvs`; returns its
    /// `PipeIo`.
    #[pyo3(signature = (*, info=None, tlvs=None))]
    fn open_pipe_stream<'p>(
        &self,
        py: Python<'p>,
        info: Option<Vec<u8>>,
        tlvs: Option<Vec<(u64, Vec<u8>)>>,
    ) -> PyResult<Bound<'p, PyAny>> {
        let s = self.0.clone();
        let p = preamble(info, tlvs, false).unwrap_or_default();
        future_into_py(py, async move {
            s.open_pipe_stream(&p)
                .await
                .map(PipeIo::wrap)
                .map_err(open_err)
        })
    }

    /// Waits for unidirectional stream credit with the preamble fixed for
    /// the first frame. A cancelled opener gives up its place.
    #[pyo3(signature = (*, info=None, tlvs=None, priority=None))]
    fn open_uni<'p>(
        &self,
        py: Python<'p>,
        info: Option<Vec<u8>>,
        tlvs: Option<Vec<(u64, Vec<u8>)>>,
        priority: Option<Prio>,
    ) -> PyResult<Bound<'p, PyAny>> {
        let s = self.0.clone();
        let p = preamble(info, tlvs, false);
        let prio = priority.map(|p| p.0);
        future_into_py(py, async move {
            let send = s.open_uni(p.as_ref()).await.map_err(open_err)?;
            if let Some(pr) = prio {
                send.set_priority(pr).map_err(stream_err)?;
            }
            Ok(SendStream::wrap(send))
        })
    }

    /// Opens a unidirectional stream if stream credit is available now;
    /// `OpenError` otherwise. Never waits.
    #[pyo3(signature = (*, info=None, tlvs=None, priority=None))]
    fn try_open_uni(
        &self,
        info: Option<Vec<u8>>,
        tlvs: Option<Vec<(u64, Vec<u8>)>>,
        priority: Option<Prio>,
    ) -> PyResult<SendStream> {
        let prio = priority.map(|p| p.0);
        let send = self
            .0
            .try_open_uni(preamble(info, tlvs, false).as_ref())
            .map_err(open_err)?;
        if let Some(pr) = prio {
            send.set_priority(pr).map_err(stream_err)?;
        }
        Ok(SendStream::wrap(send))
    }

    /// Accept the next bidirectional stream. During a peer close, take
    /// queued streams before reporting the session error. Acceptance advances
    /// the read drain. A local close or abort discards pending offers.
    fn accept_bi<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        let s = self.0.clone();
        returned_first(py, self.2.bi.get_or_init(Arc::default), async move {
            let pair = s.accept_bi().await.map_err(session_err)?;
            Ok(rt::deferred(move |py| bi(py, pair)))
        })
    }

    /// Accept the next unidirectional stream, draining offers as in `accept_bi`.
    fn accept_uni<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        let s = self.0.clone();
        returned_first(py, self.2.uni.get_or_init(Arc::default), async move {
            Ok(RecvStream::wrap(s.accept_uni().await.map_err(session_err)?))
        })
    }

    /// Admits a datagram with local send options.
    #[pyo3(signature = (data, *, options=None))]
    fn try_send_datagram(
        &self,
        data: Bound<'_, PyAny>,
        options: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<()> {
        let options = datagram::options(options)?;
        datagram::send(
            &data,
            |view| self.0.try_reserve_datagram_chunk(view, options),
            |len| self.0.try_reserve_datagram(len, options),
        )
    }

    /// Reads the currently eligible original-copy and native payload limits.
    fn datagram_path<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        datagram::path_obj(py, self.0.datagram_path())
    }

    /// Queues a datagram, waiting for a free slot. A cancelled send may
    /// already have admitted the datagram.
    #[pyo3(signature=(data,*,options=None))]
    fn send_datagram_wait<'p>(
        &self,
        data: &Bound<'p, PyAny>,
        options: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'p, PyAny>> {
        datagram::wait(
            datagram::Flow::Session(self.0.clone()),
            data,
            datagram::options(options)?,
            zmux::DatagramWait::QueueAndMemory,
        )
    }

    /// Wait only for memory, applying immediate queue admission.
    #[pyo3(signature=(data,*,options=None))]
    fn send_datagram_wait_memory<'p>(
        &self,
        data: &Bound<'p, PyAny>,
        options: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'p, PyAny>> {
        datagram::wait(
            datagram::Flow::Session(self.0.clone()),
            data,
            datagram::options(options)?,
            zmux::DatagramWait::MemoryOnly,
        )
    }
    /// Receive the next session datagram.
    fn receive_datagram<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        let s = self.0.clone();
        returned_first(py, self.2.datagrams.get_or_init(Arc::default), async move {
            s.receive_datagram().await.map(rt::Bin).map_err(session_err)
        })
    }

    #[getter]
    /// Structural datagram payload ceiling, independent of current path availability.
    fn max_datagram_payload(&self) -> Option<usize> {
        self.0.max_datagram_payload()
    }

    /// Starts the graceful close with the application error `code` and
    /// `reason` (0 and empty: a close without error) and returns without
    /// blocking: the data the streams wrote is sent first, so that the peer
    /// reads it ahead of the code, then `CONNECTION_CLOSE` is handed to every
    /// usable carrier, all within 1 s; streams still open are not waited
    /// for and fail with the session's error. `wait_closed` waits for the
    /// end. Idempotent with `abort`: the first call of either decides what
    /// is sent, code and reason included; an `abort` while the close is
    /// still flushing ends it at once.
    #[pyo3(signature = (code=0, reason=b"".to_vec()))]
    fn close(&self, #[pyo3(from_py_with = ranged)] code: u64, reason: Vec<u8>) -> PyResult<()> {
        // The close starts with the call; its future only waits.
        drop(self.0.close(varint(code)?, &reason));
        Ok(())
    }

    /// Ends the session at once with the application error `code` and
    /// `reason`, draining nothing: data not yet sent is discarded and
    /// `CONNECTION_CLOSE` goes in the background. Returns at once. An abort
    /// while a close is still flushing discards what remains unsent.
    #[pyo3(signature = (code, reason=b"".to_vec()))]
    fn abort(&self, #[pyo3(from_py_with = ranged)] code: u64, reason: Vec<u8>) -> PyResult<()> {
        self.0.abort(varint(code)?, &reason);
        Ok(())
    }

    /// Send GOAWAY and wait for all reliable output to reach a carrier.
    /// Abandoned output raises `DrainIncompleteError`. A concurrent terminal
    /// failure keeps its own type with the drain failure as its cause.
    #[pyo3(signature = (code=0, reason=b"".to_vec()))]
    fn shutdown<'p>(
        &self,
        py: Python<'p>,
        #[pyo3(from_py_with = ranged)] code: u64,
        reason: Vec<u8>,
    ) -> PyResult<Bound<'p, PyAny>> {
        let s = self.0.clone();
        let code = varint(code)?;
        future_into_py(py, async move {
            s.shutdown(code, &reason).await.map_err(session_err)
        })
    }

    /// Waits for the session's whole end and returns the
    /// `SessionClosedError` that describes it (it is not raised). It
    /// returns once every pipe's inbound side has ended (the peer read the
    /// close and ended its side) or the linger timeout has passed, so a
    /// return before the linger confirms that the peer read the close.
    /// "Delivered, or given up after d" is `async with asyncio.timeout(d):
    /// await s.wait_closed()`; a timeout changes nothing in the session.
    fn wait_closed<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        let s = self.0.clone();
        future_into_py(py, async move {
            let e = s.closed().await;
            Ok(rt::deferred(move |py| {
                Ok(session_err(e).into_value(py).into_any())
            }))
        })
    }

    /// The next session event, or `None` once the session ended.
    fn next_event<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        let s = self.0.clone();
        returned_first(py, self.2.events.get_or_init(Arc::default), async move {
            match s.next_event().await {
                Some(e) => Ok(Some(rt::deferred(move |py| event_obj(py, &e)))),
                None => Ok(None),
            }
        })
    }

    /// Session events as an async iterator.
    fn events(&self) -> EventStream {
        EventStream(
            self.0.clone(),
            self.2.events.get_or_init(Arc::default).clone(),
        )
    }

    /// Received datagrams as an async iterator.
    fn datagrams(&self) -> DatagramStream {
        DatagramStream(
            self.0.clone(),
            self.2.datagrams.get_or_init(Arc::default).clone(),
        )
    }

    /// A statistics snapshot.
    fn stats<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        let st = self.0.stats();
        let d = PyDict::new(py);
        macro_rules! put {
            ($($f:ident),*) => { $(d.set_item(stringify!($f), st.$f)?;)* };
        }
        put!(
            bytes_sent,
            bytes_received,
            records_sent,
            records_received,
            bytes_written,
            bytes_read,
            datagram_bytes_sent,
            datagram_bytes_received,
            streams_opened_local,
            streams_opened_remote,
            streams_active,
            stream_credit_waits,
            datagrams_sent,
            datagrams_received,
            datagrams_sent_channel,
            datagrams_received_channel,
            datagrams_dropped_send,
            datagrams_dropped_recv,
            datagrams_dropped_resource,
            packet_resource_refusals,
            datagrams_dropped_limit,
            datagram_copy_budget_dropped,
            datagram_copy_path_dropped,
            datagram_copy_independence_dropped,
            no_effect_budget,
            bytes_reinjected,
            bytes_opportunistic,
            penalties,
            reinjections,
            bytes_redundant,
            bytes_duplicate_received,
            send_buffered,
            recv_buffered,
            retained,
            pipes_active,
            pipes_added,
            pipe_failures,
            join_auth_failures,
            log_lines_dropped,
            join_pending,
            join_batch_dropped,
            join_failures,
            join_replays,
            join_refusals,
            held_arrivals,
            suspensions,
            scheduler_answers,
            scheduler_fallbacks,
            record_splits,
            record_split_rejected_overhead_limit,
            injection_accepted_requests,
            injection_rejected_requests,
            injection_target_met_requests,
            injection_rejected_disabled,
            injection_rejected_rate_limit,
            injection_rejected_clipped_room,
            injection_rejected_insufficient_credit,
            injection_rejected_overhead_limit,
            first_flight_timeouts
        );
        d.set_item("memory", memory::session(py, &st.memory)?)?;
        d.set_item("peer_quality_discards", st.peer_quality.discards)?;
        d.set_item("smoothed_rtt", dur(st.smoothed_rtt))?;
        d.set_item("min_rtt", dur(st.min_rtt))?;
        d.set_item("latest_rtt", dur(st.latest_rtt))?;
        d.set_item("mean_deviation", dur(st.mean_deviation))?;
        d.set_item("drain_outcome", helpers::snake(&kind_of(&st.drain_outcome)))?;
        d.set_item("suspended_time", st.suspended_time.as_secs_f64())?;
        d.set_item("carrier", st.carrier.map(zmux::CarrierKind::name))?;
        let tries = st
            .carrier_candidates
            .iter()
            .map(choice::result_obj)
            .map(|r| r(py))
            .collect::<PyResult<Vec<_>>>()?;
        d.set_item("carrier_candidates", tries)?;
        types(py)?.getattr("SessionStats")?.call((), Some(&d))
    }

    /// How the transport's 0-RTT went, for sessions from `QuicClient.connect`.
    #[getter]
    fn zero_rtt(&self, py: Python<'_>) -> Option<Py<ZeroRtt>> {
        self.1.as_ref().map(|z| z.clone_ref(py))
    }

    /// Adds a carrier as a further pipe (multipath): returns once the peer
    /// confirmed it. Cancelling before the transaction commits releases the carrier.
    #[pyo3(signature = (pipe, *, options=None))]
    fn add_pipe<'p>(
        slf: &Bound<'p, Self>,
        pipe: &PipeIo,
        options: Option<Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'p, PyAny>> {
        let options = pipe_options(options)?;
        let io = pipe.take()?;
        let owner = slf.clone().unbind();
        let session = slf.get().0.clone();
        future_into_py(slf.py(), async move {
            let pipe = session.add_pipe(io, options).await.map_err(change_error)?;
            Ok(Pipe(pipe, owner))
        })
    }

    /// List the currently attached pipes.
    fn pipes(slf: &Bound<'_, Self>) -> Vec<Pipe> {
        let owner = slf.clone().unbind();
        pipes_of(slf.py(), slf.get().0.pipes(), &owner)
    }

    /// The pipe `id`, `None` once the session retired it.
    fn pipe(slf: &Bound<'_, Self>, #[pyo3(from_py_with = ranged)] id: u64) -> Option<Pipe> {
        let owner = slf.clone().unbind();
        pipes_of(
            slf.py(),
            slf.get()
                .0
                .pipe(zmux::PipeId::new(id))
                .into_iter()
                .collect(),
            &owner,
        )
        .pop()
    }

    /// The session's identifier in this process, the one its tracer is told.
    #[getter]
    fn id(&self) -> u64 {
        self.0.id().get()
    }

    /// Read session security.
    #[getter]
    fn security(&self, py: Python<'_>) -> PyResult<Py<Security>> {
        Ok(self
            .2
            .security
            .get_or_try_init(py, || Py::new(py, Security(self.0.clone())))?
            .clone_ref(py))
    }
    /// Read session info.
    #[getter]
    fn info(&self) -> SessionInfo {
        SessionInfo(self.0.info())
    }
    /// Read session observation.
    #[getter]
    fn observation(&self, py: Python<'_>) -> PyResult<Py<Observation>> {
        Ok(self
            .2
            .observation
            .get_or_try_init(py, || Py::new(py, Observation(self.0.clone())))?
            .clone_ref(py))
    }
    /// Read session membership.
    #[getter]
    fn membership(&self, py: Python<'_>) -> PyResult<Py<Membership>> {
        Ok(self
            .2
            .membership
            .get_or_try_init(py, || Py::new(py, Membership(self.0.clone())))?
            .clone_ref(py))
    }
    /// Read session tuning.
    #[getter]
    fn tuning(&self, py: Python<'_>) -> PyResult<Py<Tuning>> {
        Ok(self
            .2
            .tuning
            .get_or_try_init(py, || Py::new(py, Tuning(self.0.clone())))?
            .clone_ref(py))
    }
    /// Read session shaping.
    #[getter]
    fn shaping(&self, py: Python<'_>) -> PyResult<Py<Shaping>> {
        Ok(self
            .2
            .shaping
            .get_or_try_init(py, || Py::new(py, Shaping(self.0.clone())))?
            .clone_ref(py))
    }
    fn __aenter__(slf: Bound<'_, Self>) -> rt::Ready {
        rt::ready(slf.into_any().unbind())
    }
    /// A normal exit closes and waits for the end (`close`, then
    /// `wait_closed`); an exit by an exception starts a close with
    /// `ZMUX_CANCELLED` and an empty reason and returns at once.
    #[pyo3(signature = (exc_type, _exc, _tb, /))]
    fn __aexit__<'p>(
        &self,
        py: Python<'p>,
        exc_type: Bound<'p, PyAny>,
        _exc: Bound<'p, PyAny>,
        _tb: Bound<'p, PyAny>,
    ) -> PyResult<Bound<'p, PyAny>> {
        let s = self.0.clone();
        if !exc_type.is_none() {
            // The close starts with the call; its future only waits.
            drop(s.close(zmux::VarInt::from_u32(ZMUX_CANCELLED), b""));
            return future_into_py(py, async move { Ok(false) });
        }
        future_into_py(py, async move {
            s.close(0u32.into(), b"").await;
            s.closed().await;
            Ok(false)
        })
    }
    fn __aiter__(slf: Bound<'_, Self>) -> Bound<'_, Self> {
        slf
    }
    /// Iterates accepted bidirectional streams until the session ends.
    fn __anext__<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        let s = self.0.clone();
        returned_first(py, self.2.bi.get_or_init(Arc::default), async move {
            match s.accept_bi().await {
                Ok(pair) => Ok(rt::deferred(move |py| bi(py, pair))),
                Err(e) => Err(iteration_end(e)),
            }
        })
    }
}

/// Whether the session ended cleanly: closed by either application with
/// code 0.
fn clean_end(e: &zmux::SessionError) -> bool {
    matches!(e, zmux::SessionError::ApplicationClosed { code, .. } if code.into_inner() == 0)
}

/// The end of an iteration over a session's streams or datagrams: the
/// iteration stops on a clean end and raises any other error.
fn iteration_end(e: zmux::SessionError) -> PyErr {
    if clean_end(&e) {
        PyStopAsyncIteration::new_err(())
    } else {
        session_err(e)
    }
}

fn dur(d: Option<Duration>) -> Option<f64> {
    d.map(|d| d.as_secs_f64())
}

fn support_obj(py: Python<'_>, s: zmux::Support) -> PyResult<Bound<'_, PyAny>> {
    types(py)?.getattr("Support")?.call1((s.local, s.peer))
}

fn goaway_fields(d: &Bound<'_, PyDict>, g: &zmux::GoAway) -> PyResult<()> {
    d.set_item("max_bidi", g.max_bidi)?;
    d.set_item("max_uni", g.max_uni)?;
    d.set_item("code", g.code)
}

fn affinity_cause(cause: zmux::control::AffinityCause) -> String {
    use zmux::control::AffinityCause as C;
    match cause {
        C::Adopted => "adopted".into(),
        C::Initial => "initial".into(),
        C::Failover => "failover".into(),
        C::Return => "return".into(),
        C::Removed => "removed".into(),
        other => kind_of(&other),
    }
}

fn event_obj(py: Python<'_>, e: &zmux::SessionEvent) -> PyResult<Py<PyAny>> {
    use zmux::SessionEvent as E;
    let d = PyDict::new(py);
    let kind = match e {
        E::PipeAdded { pipe, carrier }
        | E::PipeJoined { pipe, carrier }
        | E::PipeSuspect { pipe, carrier }
        | E::PipeRecovered { pipe, carrier } => {
            d.set_item("pipe", pipe.get())?;
            d.set_item("carrier", carrier.map(zmux::CarrierKind::name))?;
            match e {
                E::PipeAdded { .. } => "PipeAdded",
                E::PipeJoined { .. } => "PipeJoined",
                E::PipeSuspect { .. } => "PipeSuspect",
                _ => "PipeRecovered",
            }
        }
        E::PipeFailed {
            pipe,
            failure,
            carrier,
        } => {
            d.set_item("pipe", pipe.get())?;
            d.set_item("failure", failure.as_ref().map(ToString::to_string))?;
            d.set_item("carrier", carrier.map(zmux::CarrierKind::name))?;
            "PipeFailed"
        }
        E::PipeClosed {
            pipe,
            half,
            carrier,
        } => {
            d.set_item("pipe", pipe.get())?;
            d.set_item("half", format!("{half:?}"))?;
            d.set_item("carrier", carrier.map(zmux::CarrierKind::name))?;
            "PipeClosed"
        }
        E::JoinAuthFailed { reason, count, .. } => {
            d.set_item("reason", reason)?;
            d.set_item("count", count)?;
            "JoinAuthFailed"
        }
        E::PipeHealthChanged(change) => {
            d.set_item("change", host::health_change(py, change)?)?;
            "PipeHealthChanged"
        }
        E::TargetChanged {
            generation,
            revision,
            initial,
            predecessor,
        } => {
            d.set_item("generation", generation)?;
            d.set_item("revision", revision)?;
            d.set_item("initial", initial)?;
            d.set_item("predecessor", predecessor)?;
            "TargetChanged"
        }
        E::BatchReserved {
            generation,
            revision,
            batch,
        } => {
            d.set_item("generation", generation)?;
            d.set_item("revision", revision)?;
            d.set_item("batch", batch)?;
            "BatchReserved"
        }
        E::BatchRolledBack { generation, batch } => {
            d.set_item("generation", generation)?;
            d.set_item("batch", batch)?;
            "BatchRolledBack"
        }
        E::DrainCommitted {
            generation,
            batch,
            member,
        } => {
            d.set_item("generation", generation)?;
            d.set_item("batch", batch)?;
            d.set_item("member", member.0)?;
            "DrainCommitted"
        }
        E::AttemptStarted {
            generation,
            batch,
            attempt,
        } => {
            d.set_item("generation", generation)?;
            d.set_item("batch", batch)?;
            d.set_item("attempt", attempt.0)?;
            "AttemptStarted"
        }
        E::AttemptFinished {
            generation,
            batch,
            attempt,
            reason,
        } => {
            d.set_item("generation", generation)?;
            d.set_item("batch", batch)?;
            d.set_item("attempt", attempt.0)?;
            d.set_item("reason", kind_of(reason))?;
            "AttemptFinished"
        }
        E::QuotaCarrierChanged {
            group,
            quota,
            from,
            to,
            cause,
            blocker,
        } => {
            d.set_item("group", group)?;
            d.set_item("quota", quota)?;
            d.set_item("from_", from.as_ref().map(|id| id.0.as_ref()))?;
            d.set_item("to", to.as_ref().map(|id| id.0.as_ref()))?;
            d.set_item("cause", affinity_cause(*cause))?;
            d.set_item("blocker", blocker.map(zmux::control::ControllerBlock::name))?;
            "QuotaCarrierChanged"
        }
        E::PipePriorityChanged {
            pipe,
            send_priority,
            standby,
            weight,
            source,
            ..
        } => {
            d.set_item("pipe", pipe.get())?;
            d.set_item("send_priority", send_priority)?;
            d.set_item("standby", standby)?;
            d.set_item("weight", weight)?;
            d.set_item("source", format!("{source:?}"))?;
            "PipePriorityChanged"
        }
        E::PipeHold {
            pipe,
            held,
            held_by,
            ..
        } => {
            d.set_item("pipe", pipe.get())?;
            d.set_item("held", held)?;
            d.set_item("held_by", hold_sources(*held_by))?;
            "PipeHold"
        }
        E::PipeHoldSettled { pipe, held_by, .. } => {
            d.set_item("pipe", pipe.get())?;
            d.set_item("held_by", hold_sources(*held_by))?;
            "PipeHoldSettled"
        }
        E::PipeQualityChanged {
            pipe,
            smoothed_rtt,
            delivery_rate,
            ..
        } => {
            d.set_item("pipe", pipe.get())?;
            d.set_item("smoothed_rtt", dur(*smoothed_rtt))?;
            d.set_item("delivery_rate", delivery_rate)?;
            "PipeQualityChanged"
        }
        E::TierSaturation {
            priority,
            saturated,
            ..
        } => {
            d.set_item("priority", priority)?;
            d.set_item("saturated", saturated)?;
            "TierSaturation"
        }
        E::CapacityBelow { rate, .. } => {
            d.set_item("rate", rate)?;
            "CapacityBelow"
        }
        E::CapacityRestored { rate, .. } => {
            d.set_item("rate", rate)?;
            "CapacityRestored"
        }
        E::GoAwayReceived(g) => {
            goaway_fields(&d, g)?;
            "GoAwayReceived"
        }
        E::SessionSuspended => "SessionSuspended",
        E::SessionResumed => "SessionResumed",
        E::ResumeUnattended => "ResumeUnattended",
        E::PipesRetired {
            retired,
            failed,
            closed,
            last,
            ..
        } => {
            d.set_item("retired", retired)?;
            d.set_item("failed", failed)?;
            d.set_item("closed", closed)?;
            d.set_item("last", last.iter().map(|p| p.get()).collect::<Vec<_>>())?;
            "PipesRetired"
        }
        E::CarrierCandidate {
            kind,
            variant,
            outcome,
            joined,
            ..
        } => {
            d.set_item("carrier", kind.name())?;
            d.set_item("variant", variant.as_deref())?;
            d.set_item("outcome", outcome.name())?;
            d.set_item("joined", joined)?;
            "CarrierCandidate"
        }
        E::CarrierChosen(kind, variant) => {
            d.set_item("carrier", kind.name())?;
            d.set_item("variant", variant.as_deref())?;
            "CarrierChosen"
        }
        E::EpochCommitted { epoch } => {
            d.set_item("epoch", epoch)?;
            "EpochCommitted"
        }
        E::EpochDeleted { epoch } => {
            d.set_item("epoch", epoch)?;
            "EpochDeleted"
        }
        E::DatagramPathChanged { path } => {
            d.set_item("path", datagram::path_obj(py, *path)?)?;
            "DatagramPathChanged"
        }
        _ => {
            d.set_item("detail", format!("{e:?}"))?;
            "Unknown"
        }
    };
    Ok(types(py)?.getattr("_event")?.call1((kind, d))?.unbind())
}

/// `Session.events()`: session events until the session ended.
#[pyclass(frozen, module = "zmux")]
struct EventStream(zmux::Session, ResultChannel);

#[pymethods]
impl EventStream {
    fn __aiter__(slf: Bound<'_, Self>) -> Bound<'_, Self> {
        slf
    }
    fn __anext__<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        let s = self.0.clone();
        returned_first(py, &self.1, async move {
            match s.next_event().await {
                Some(e) => Ok(rt::deferred(move |py| event_obj(py, &e))),
                None => Err(PyStopAsyncIteration::new_err(())),
            }
        })
    }
}

/// `Session.datagrams()`: received datagrams until the session ended.
#[pyclass(frozen, module = "zmux")]
struct DatagramStream(zmux::Session, ResultChannel);

#[pymethods]
impl DatagramStream {
    fn __aiter__(slf: Bound<'_, Self>) -> Bound<'_, Self> {
        slf
    }
    fn __anext__<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        let s = self.0.clone();
        returned_first(py, &self.1, async move {
            match s.receive_datagram().await {
                Ok(b) => Ok(rt::Bin(b)),
                Err(e) => Err(iteration_end(e)),
            }
        })
    }
}

/// A duration in seconds from Python: finite and non-negative, else
/// `ValueError`.
pub(crate) fn seconds(name: &str, v: f64) -> PyResult<Duration> {
    Duration::try_from_secs_f64(v).map_err(|_| {
        PyValueError::new_err(format!("{name}={v}: set a non-negative number of seconds"))
    })
}

/// A pipe direction of a `zmux.Direction` or its name.
pub(crate) fn direction_of(v: &Bound<'_, PyAny>) -> PyResult<zmux::PipeDirection> {
    direction_named(&v.str()?.extract::<String>()?)
}

/// The pipe direction of a name.
fn direction_named(name: &str) -> PyResult<zmux::PipeDirection> {
    Ok(match name {
        "bidi" => zmux::PipeDirection::Bidi,
        "out" => zmux::PipeDirection::Out,
        "in" => zmux::PipeDirection::In,
        d => {
            return Err(PyValueError::new_err(format!(
                "a direction is bidi, out or in, not {d:?}"
            )));
        }
    })
}

/// The `zmux.Direction` of a pipe direction.
pub(crate) fn direction_obj(py: Python<'_>, d: zmux::PipeDirection) -> Bound<'_, PyAny> {
    let name = match d {
        zmux::PipeDirection::In => "in",
        zmux::PipeDirection::Out => "out",
        zmux::PipeDirection::Bidi => "bidi",
    };
    typed(py, "Direction", name.to_owned())
}

/// The Python value of a local setting that follows the peer's request
/// unless set.
fn auto_obj<'p, T: IntoPyObject<'p>>(py: Python<'p>, v: Option<T>) -> PyResult<Bound<'p, PyAny>> {
    match v {
        None => setting(py, "AUTO"),
        Some(v) => v.into_bound_py_any(py),
    }
}

/// A `zmux._types` integer enum member for `v`, or `v` itself when unknown.
fn typed_int<'p>(py: Python<'p>, enum_name: &str, v: u64) -> PyResult<Bound<'p, PyAny>> {
    let cls = types(py)?.getattr(enum_name)?;
    match cls.call1((v,)) {
        Ok(m) => Ok(m),
        Err(_) => v.into_bound_py_any(py),
    }
}

#[derive(Clone, Copy)]
enum PipeFields {
    Options,
    Update,
}

impl PipeFields {
    /// Parse an updatable field. A missing update is handled by `PipeUpdate::default`.
    fn parse<T>(
        self,
        name: &str,
        v: &Bound<'_, PyAny>,
        set: impl FnOnce(&str, &Bound<'_, PyAny>) -> PyResult<T>,
    ) -> PyResult<zmux::Change<T>> {
        if is_setting(v, "CLEAR")? {
            return match self {
                Self::Options => Err(pipe_clear_error(name)),
                Self::Update => Ok(zmux::Change::Clear),
            };
        }
        if is_setting(v, "INHERIT")? {
            return match self {
                Self::Options => Ok(zmux::Change::Keep),
                Self::Update => Err(PyTypeError::new_err(format!(
                    "{name}=INHERIT is a PipeOptions value; Pipe.update clears with CLEAR"
                ))),
            };
        }
        set(name, v).map(zmux::Change::Set)
    }
}

fn pipe_clear_error(name: &str) -> PyErr {
    PyTypeError::new_err(format!(
        "{name}=CLEAR is for Pipe.update; a PipeOptions leaves a field unset with INHERIT"
    ))
}

/// The Python value of a pipe setting: INHERIT when it is unset, else its value.
fn change_obj<'p, T>(
    py: Python<'p>,
    v: zmux::Change<T>,
    set: impl FnOnce(Python<'p>, T) -> PyResult<Bound<'p, PyAny>>,
) -> PyResult<Bound<'p, PyAny>> {
    match v {
        zmux::Change::Set(t) => set(py, t),
        _ => setting(py, "INHERIT"),
    }
}

fn pipe_bool(name: &str, v: &Bound<'_, PyAny>) -> PyResult<bool> {
    required(name, v)?.extract()
}

fn pipe_value<'p, T: IntoPyObject<'p>>(py: Python<'p>, v: T) -> PyResult<Bound<'p, PyAny>> {
    v.into_bound_py_any(py)
}

/// The fields and conversions of a pipe live together. The same declaration
/// generates construction, update, readback and exported defaults.
macro_rules! pipe_fields {
    (
        fixed { $($fixed:ident: $read_fixed:expr, $write_fixed:expr;)* }
        updatable { $($field:ident: $read:expr, $write:expr;)* }
    ) => {
        pub(crate) fn pipe_options(options: Option<Bound<'_, PyAny>>) -> PyResult<zmux::PipeOptions> {
            let mut o = zmux::PipeOptions::default();
            let Some(opts) = options else {
                return Ok(o);
            };
            $(
                let v = opts.getattr(stringify!($fixed))?;
                if is_setting(&v, "CLEAR")? {
                    return Err(pipe_clear_error(stringify!($fixed)));
                }
                o.$fixed = ($read_fixed)(stringify!($fixed), &v)?;
            )*
            $(
                o.$field = PipeFields::Options.parse(
                    stringify!($field), &opts.getattr(stringify!($field))?, $read,
                )?;
            )*
            o.validate().map_err(pipe_err)?;
            Ok(o)
        }

        fn pipe_update(kw: Option<&Bound<'_, PyDict>>) -> PyResult<zmux::PipeUpdate> {
            let mut u = zmux::PipeUpdate::default();
            for (k, v) in kw.into_iter().flatten() {
                let k: String = k.extract()?;
                match k.as_str() {
                    "hold"=>u.hold=PipeFields::Update.parse(&k,&v,pipe_bool)?,
                    $(stringify!($field) => {
                        u.$field = PipeFields::Update.parse(&k, &v, $read)?;
                    })*
                    $(stringify!($fixed) => {
                        return Err(PyTypeError::new_err(format!("{k} is fixed when the pipe is added")));
                    })*
                    _ => return Err(PyTypeError::new_err(format!("no pipe option {k}"))),
                }
            }
            Ok(u)
        }

        fn pipe_option_fields<'p>(
            py: Python<'p>, o: &zmux::PipeOptions,
        ) -> PyResult<Bound<'p, PyDict>> {
            let d = PyDict::new(py);
            $(d.set_item(stringify!($fixed), ($write_fixed)(py, &o.$fixed)?)?;)*
            $(d.set_item(stringify!($field), change_obj(py, o.$field, $write)?)?;)*
            Ok(d)
        }

        #[pyfunction(name = "_check_pipe_option_sentinels")]
        fn check_pipe_option_sentinels(options: &Bound<'_, PyAny>) -> PyResult<()> {
            let clear = setting(options.py(), "CLEAR")?;
            for name in [$(stringify!($fixed),)* $(stringify!($field),)*] {
                if options.getattr(name)?.is(&clear) {
                    return Err(pipe_clear_error(name));
                }
            }
            Ok(())
        }
    };
}

pipe_fields! {
    fixed {
        direction: |_, v| direction_of(v),
            |py, d: &zmux::PipeDirection| Ok::<_, PyErr>(direction_obj(py, *d));
        record_mode: |_, v| inherit(v, seal::record_mode_of),
            |py, m: &zmux::Inherit<zmux::RecordMode>| inherit_obj(py, *m, |m| seal::record_mode_obj(py, m));
        key_group: |name, v| inherit(v, |x| field_count(name, x)),
            |py, g: &zmux::Inherit<u64>| inherit_obj(py, *g, |g| typed_int(py, "KeyGroup", g));
        label: |_, v: &Bound<'_, PyAny>| Ok::<_, PyErr>(v.extract::<Option<String>>()?.map(Into::into)),
            |py, l: &Option<Arc<str>>| pipe_value(py, l.as_deref());
        fate_group: field_count, |_, n: &u64| Ok::<_, PyErr>(*n);
        hold: |name, v| pipe_bool(name, v), |_, h: &bool| Ok::<_, PyErr>(*h);
        return_on_reply: |name, v| pipe_bool(name, v), |_, h: &bool| Ok::<_, PyErr>(*h);
    }
    updatable {
        send_priority: field_count, pipe_value;
        receive_priority: field_count, pipe_value;
        send_standby: pipe_bool, pipe_value;
        receive_standby: pipe_bool, pipe_value;
        weight: field_count, pipe_value;
        probation: opt_cap_secs, opt_cap_obj;
        liveness: |name, v| pipe_liveness(required(name, v)?), |py, l| pipe_liveness_obj(py, &l);
        quality_band: |_, v| pipe_band(v), |py, band| match band {
            Some(b) => quality_band_obj(py, b),
            None => Ok(py.None().into_bound(py)),
        };
    }
}

/// The Python fields of the core's default pipe options.
#[pyfunction(name = "_pipe_option_defaults")]
fn pipe_option_defaults(py: Python<'_>) -> PyResult<Bound<'_, PyDict>> {
    pipe_option_fields(py, &zmux::PipeOptions::default())
}

/// The Python options of a native pipe.
pub(crate) fn options_obj<'p>(py: Python<'p>, o: &zmux::PipeOptions) -> PyResult<Bound<'p, PyAny>> {
    types(py)?
        .getattr("PipeOptions")?
        .call((), Some(&pipe_option_fields(py, o)?))
}

/// A point in time of the Rust clock on Python's `time.monotonic()`
/// clock: the offset from now on both.
fn monotonic_anchor(py: Python<'_>) -> PyResult<(std::time::Instant, u64)> {
    static CLOCK: std::sync::OnceLock<(std::time::Instant, u64)> = std::sync::OnceLock::new();
    if let Some(anchor) = CLOCK.get() {
        return Ok(*anchor);
    }
    let now = std::time::Instant::now();
    let nanos = py.import("time")?.call_method0("monotonic_ns")?.extract()?;
    Ok(*CLOCK.get_or_init(|| (now, nanos)))
}

fn monotonic_ns(py: Python<'_>, time: std::time::Instant) -> PyResult<u128> {
    let (anchor, python_anchor) = monotonic_anchor(py)?;
    Ok(u128::from(python_anchor)
        .saturating_add(time.saturating_duration_since(anchor).as_nanos())
        .saturating_sub(anchor.saturating_duration_since(time).as_nanos()))
}

fn monotonic(py: Python<'_>, time: std::time::Instant) -> PyResult<f64> {
    Ok(monotonic_ns(py, time)? as f64 / 1e9)
}

/// The role of a `zmux.Role`.
pub(crate) fn role_of(v: &Bound<'_, PyAny>) -> PyResult<zmux::Role> {
    let t = types(v.py())?.getattr("Role")?;
    if !v.is_instance(&t)? {
        return Err(PyTypeError::new_err("expected a zmux.Role"));
    }
    match v.getattr("value")?.extract::<String>()?.as_str() {
        "client" => Ok(zmux::Role::Client),
        "server" => Ok(zmux::Role::Server),
        _ => Ok(zmux::Role::Auto),
    }
}

/// The `zmux.Role` of a role.
pub(crate) fn role_obj(py: Python<'_>, r: zmux::Role) -> PyResult<Bound<'_, PyAny>> {
    let name = match r {
        zmux::Role::Client => "CLIENT",
        zmux::Role::Server => "SERVER",
        zmux::Role::Auto => "AUTO",
    };
    types(py)?.getattr("Role")?.getattr(name)
}

fn carrier_sample_obj<'py>(
    py: Python<'py>,
    sample: &zmux::CarrierSample,
) -> PyResult<Bound<'py, PyTuple>> {
    use zmux::CarrierCounts;
    let sampled_at = monotonic_ns(py, sample.sampled_at)?;
    let counts = sample.counts.map(|pair| match pair {
        CarrierCounts::TcpSegments {
            data_segs_out,
            total_retrans,
        } => ("tcp_segments", data_segs_out, total_retrans),
        CarrierCounts::TcpPackets {
            packets_sent,
            packets_retransmitted,
        } => ("tcp_packets", packets_sent, packets_retransmitted),
        CarrierCounts::Quic {
            packets_sent,
            packets_lost,
        } => ("quic", packets_sent, packets_lost),
    });
    (
        sample.carrier_id.get(),
        sample.generation,
        direction_obj(py, sample.direction),
        sample.source.name(),
        sampled_at,
        counts,
    )
        .into_pyobject(py)
}

/// The holders of an attachment: `"local"`, `"peer"`.
fn hold_sources(held_by: zmux::HoldSource) -> Vec<&'static str> {
    let mut v = Vec::new();
    if held_by.local {
        v.push("local");
    }
    if held_by.peer {
        v.push("peer");
    }
    v
}

fn stats_dict<'p>(py: Python<'p>, s: &zmux::PipeStats) -> PyResult<Bound<'p, PyAny>> {
    let d = PyDict::new(py);
    d.set_item("accounts", shaping::account_stats(py, &s.accounts)?)?;
    d.set_item(
        "local_accounts",
        shaping::account_stats(py, &s.local_accounts)?,
    )?;
    d.set_item("clipped_bytes", s.clipped_bytes)?;
    d.set_item("record_splits", s.record_splits)?;
    d.set_item(
        "record_split_rejected_overhead_limit",
        s.record_split_rejected_overhead_limit,
    )?;
    d.set_item("injection_accepted_requests", s.injection_accepted_requests)?;
    d.set_item("injection_rejected_requests", s.injection_rejected_requests)?;
    d.set_item(
        "injection_target_met_requests",
        s.injection_target_met_requests,
    )?;
    d.set_item("injection_rejected_disabled", s.injection_rejected_disabled)?;
    d.set_item(
        "injection_rejected_rate_limit",
        s.injection_rejected_rate_limit,
    )?;
    d.set_item(
        "injection_rejected_clipped_room",
        s.injection_rejected_clipped_room,
    )?;
    d.set_item(
        "injection_rejected_insufficient_credit",
        s.injection_rejected_insufficient_credit,
    )?;
    d.set_item(
        "injection_rejected_overhead_limit",
        s.injection_rejected_overhead_limit,
    )?;
    d.set_item("health", host::health(py, &s.health)?)?;
    d.set_item(
        "accounting",
        s.accounting
            .as_ref()
            .map(|a| host::accounting(py, a))
            .transpose()?,
    )?;
    d.set_item(
        "carrier_loss",
        s.carrier_loss
            .as_ref()
            .map(|v| host::carrier_loss(py, v))
            .transpose()?,
    )?;
    d.set_item(
        "receive_quality",
        s.receive_quality
            .as_ref()
            .map(|q| host::receive_quality(py, q))
            .transpose()?,
    )?;
    macro_rules! put {
        ($($f:ident),*) => { $(d.set_item(stringify!($f), s.$f)?;)* };
    }
    put!(
        local,
        peer_attached,
        fate_group,
        suspect_count,
        failure_count,
        send_priority,
        standby,
        receive_priority,
        receive_standby,
        request_seq,
        weight,
        in_probation,
        revalidating,
        eligible,
        writable,
        saturated,
        delivery_rate,
        queued_bytes,
        bytes_in_flight,
        bytes_sent,
        bytes_received,
        bytes_acked,
        records_sent,
        records_received,
        bytes_reinjected,
        bytes_lost,
        records_lost,
        bytes_opportunistic,
        bytes_redundant,
        bytes_duplicate_received,
        pings_sent,
        pings_answered,
        lanes_out,
        lanes_in,
        lanes_refused
    );
    d.set_item("pipe", s.pipe.get())?;
    d.set_item("held", s.held)?;
    d.set_item("held_by", hold_sources(s.held_by))?;
    d.set_item("hold_settled", s.hold_settled)?;
    d.set_item("member_id", s.member.map(|m| m.0))?;
    d.set_item(
        "carrier_sample",
        s.carrier_sample
            .as_ref()
            .map(|sample| carrier_sample_obj(py, sample))
            .transpose()?,
    )?;
    d.set_item(
        "record_mode",
        s.record_mode
            .map(|m| seal::record_mode_obj(py, m))
            .transpose()?,
    )?;
    d.set_item("label", s.label.as_deref())?;
    d.set_item("carrier", s.carrier.map(zmux::CarrierKind::name))?;
    d.set_item("variant", s.variant.as_deref())?;
    d.set_item("inbound", s.inbound.map(|x| kind_of(&x)))?;
    d.set_item("outbound", s.outbound.map(|x| kind_of(&x)))?;
    d.set_item("attached_for", s.attached_for.as_secs_f64())?;
    d.set_item("epoch", s.epoch)?;
    d.set_item("failure", s.failure.as_ref().map(ToString::to_string))?;
    d.set_item("send_priority_source", kind_of(&s.send_priority_source))?;
    d.set_item("standby_source", kind_of(&s.standby_source))?;
    d.set_item(
        "peer_request",
        s.peer_request.map(|r| (r.priority, r.standby)),
    )?;
    d.set_item(
        "probation_until",
        s.probation_until.map(|t| monotonic(py, t)).transpose()?,
    )?;
    d.set_item(
        "replace_by",
        s.replace_by.map(|t| monotonic(py, t)).transpose()?,
    )?;
    d.set_item(
        "rtt_source",
        s.rtt_source.map(|r| kind_of(&r).to_lowercase()),
    )?;
    let rtt = |sample: (std::time::Instant, Duration, Duration)| -> PyResult<_> {
        let (at, value, valid_for) = sample;
        types(py)?.getattr("ProtocolRtt")?.call1((
            monotonic(py, at)?,
            value.as_secs_f64(),
            valid_for.as_secs_f64(),
        ))
    };
    d.set_item("protocol_rtt", s.protocol_rtt.map(rtt).transpose()?)?;
    d.set_item("protocol_min_rtt", s.protocol_min_rtt.map(rtt).transpose()?)?;
    let delivery = s.ack_delivery.map(|sample| -> PyResult<_> {
        types(py)?.getattr("AckDelivery")?.call1((
            monotonic(py, sample.start)?,
            monotonic(py, sample.end)?,
            sample.interval.as_secs_f64(),
            sample.delivered,
            sample.bytes_per_second,
            kind_of(&sample.load),
            sample.valid_for.as_secs_f64(),
        ))
    });
    d.set_item("ack_delivery", delivery.transpose()?)?;
    d.set_item("smoothed_rtt", dur(s.smoothed_rtt))?;
    d.set_item("min_rtt", dur(s.min_rtt))?;
    d.set_item("latest_rtt", dur(s.latest_rtt))?;
    d.set_item("since_last_rtt", dur(s.since_last_rtt))?;
    d.set_item("rttvar", dur(s.rttvar))?;
    d.set_item("one_way_delay", dur(s.one_way_delay))?;
    d.set_item("queue_delay", dur(s.queue_delay))?;
    d.set_item("since_last_ack", dur(s.since_last_ack))?;
    d.set_item("since_last_receive", dur(s.since_last_receive))?;
    d.set_item("since_last_traffic", dur(s.since_last_traffic))?;
    let lanes = s
        .lanes
        .iter()
        .map(|l| {
            (
                l.lane.get(),
                l.position_sent,
                l.position_acked,
                l.position_received,
            )
        })
        .collect::<Vec<_>>();
    d.set_item("lanes", lanes)?;
    types(py)?.getattr("_pipe_stats")?.call1((d,))
}

/// One pipe of a session. The Python session it was given by is
/// `Pipe.session`, with what that object's calls took back.
#[pyclass(frozen, module = "zmux")]
pub(crate) struct Pipe(pub(crate) zmux::Pipe, Py<Session>);

/// `pipes` as Python pipes of the session `owner`.
fn pipes_of(py: Python<'_>, pipes: Vec<zmux::Pipe>, owner: &Py<Session>) -> Vec<Pipe> {
    pipes
        .into_iter()
        .map(|p| Pipe(p, owner.clone_ref(py)))
        .collect()
}

/// [`pipes_of`], made on the loop's thread.

#[pymethods]
impl Pipe {
    /// Returns the session owner's current directional health observation.
    fn health<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyAny>>> {
        self.0.health().map(|h| host::health(py, &h)).transpose()
    }

    /// Requests evidence for the attachment's current stability round.
    fn observe_stability(&self) {
        self.0.observe_stability();
    }

    /// Acquires a handle to the attachment's final record totals when enabled.
    fn accounting(&self) -> Option<host::AccountingTicket> {
        self.0.accounting().map(host::AccountingTicket)
    }

    /// The pipe's ID (`PipeId`).
    #[getter]
    fn id(&self) -> u64 {
        self.0.id().get()
    }
    /// The value the listener's admission gave the carrier that brought
    /// the pipe (`AdmissionVerdict.accept(value=...)`): its join's carrier, the
    /// session's for pipe 0; `None` without one and once the session
    /// forgot the pipe.
    #[getter]
    fn admitted(&self, py: Python<'_>) -> Option<Py<PyAny>> {
        admission::admitted_obj(py, self.0.admitted().as_ref())
    }
    /// Waits until the join is confirmed.
    fn wait_joined<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        let p = self.0.clone();
        future_into_py(py, async move { p.wait_joined().await.map_err(pipe_err) })
    }

    /// Waits for the first protocol RTT sample of the send direction.
    /// Raises `NotNegotiatedError` if `PIPE_ACK` is not in use.
    fn wait_first_rtt<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        let p = self.0.clone();
        future_into_py(
            py,
            async move { p.wait_first_rtt().await.map_err(pipe_err) },
        )
    }
    /// Waits until the peer attached the pipe.
    fn wait_attached<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        let p = self.0.clone();
        future_into_py(py, async move { p.wait_attached().await.map_err(pipe_err) })
    }
    /// Waits until this end's hold of the pipe settled (`set_hold`).
    fn wait_held<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        let p = self.0.clone();
        future_into_py(py, async move { p.wait_held().await.map_err(pipe_err) })
    }
    /// Waits for the protocol outcome and release of the carrier, lanes and attachment workers.
    fn wait_closed<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        let p = self.0.clone();
        future_into_py(py, async move { p.closed().await.map_err(pipe_err) })
    }
    /// The session the pipe belongs to.
    #[getter]
    fn session(&self, py: Python<'_>) -> Py<Session> {
        self.1.clone_ref(py)
    }
    /// Changes the settings a live pipe changes, together: a keyword left
    /// out keeps its value, `zmux.CLEAR` clears it (the `send_*` fields
    /// then follow the peer's request, the `receive_*` fields request the
    /// default, `weight` is 1, `probation` and `liveness` follow the
    /// session's), and a value sets it (`probation=None` turns probation
    /// off). A field fixed when the pipe is added or an unknown name
    /// raises `TypeError`; an invalid value raises `ValueError` and
    /// changes nothing.
    #[pyo3(signature = (**fields))]
    fn update(&self, fields: Option<&Bound<'_, PyDict>>) -> PyResult<()> {
        let u = pipe_update(fields)?;
        self.0.update(&u).map_err(pipe_err)
    }

    /// Every option as the pipe holds it: those it was added with, the
    /// fields `update` set, and for a pipe the peer added what the join
    /// made. A field that follows the session (or is unset) reads as
    /// `zmux.INHERIT`; after the pipe ended, the options held last. Never
    /// fails.
    #[getter]
    fn options<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        options_obj(py, &self.0.options())
    }
    /// The outbound direction's state (else the inbound one's).
    #[getter]
    fn state<'p>(&self, py: Python<'p>) -> Option<Bound<'p, PyAny>> {
        let s = self.0.stats()?;
        match (s.outbound, s.inbound) {
            (Some(o), _) => Some(typed(py, "OutboundState", kind_of(&o))),
            (None, Some(i)) => Some(typed(py, "InboundState", kind_of(&i))),
            (None, None) => None,
        }
    }
    fn __aenter__(slf: Bound<'_, Self>) -> rt::Ready {
        rt::ready(slf.into_any().unbind())
    }
    /// A normal exit closes the pipe gracefully, an exit by an exception
    /// aborts it.
    #[pyo3(signature = (exc_type, _exc, _tb, /))]
    fn __aexit__<'p>(
        &self,
        py: Python<'p>,
        exc_type: Bound<'p, PyAny>,
        _exc: Bound<'p, PyAny>,
        _tb: Bound<'p, PyAny>,
    ) -> PyResult<Bound<'p, PyAny>> {
        let _ = if exc_type.is_none() {
            self.0.close()
        } else {
            self.0.abort()
        };
        future_into_py(py, async move { Ok(false) })
    }
    /// Retire the pipe gracefully.
    fn close(&self) -> PyResult<()> {
        self.0.close().map_err(pipe_err)
    }
    /// Abort the pipe immediately.
    fn abort(&self) -> PyResult<()> {
        self.0.abort().map_err(pipe_err)
    }
    /// Read the counters of this pipe while it is attached.
    fn stats<'p>(&self, py: Python<'p>) -> PyResult<Option<Bound<'p, PyAny>>> {
        self.0.stats().map(|s| stats_dict(py, &s)).transpose()
    }
}

type PreambleTuple<'p> = (
    Option<Bound<'p, PyBytes>>,
    Vec<(u64, Bound<'p, PyBytes>)>,
    bool,
);

fn preamble_obj<'p>(py: Python<'p>, p: &zmux::Preamble) -> PyResult<Bound<'p, PyAny>> {
    let t: PreambleTuple<'p> = (
        p.info().map(|b| PyBytes::new(py, b)),
        p.tlvs().map(|(t, v)| (t, PyBytes::new(py, &v))).collect(),
        p.is_pipe_carrier(),
    );
    types(py)?.getattr("_preamble")?.call1(t)
}

// ---- streams --------------------------------------------------------------------------

/// Independently shared packet helper halves.
pub(crate) type Part<T> = Arc<Mutex<Option<T>>>;

/// Take both halves under the common send-then-receive lock order. Validate
/// while both are still present so every failure leaves the halves in place.
fn take_parts<S, R>(
    send: &Part<S>,
    recv: &Part<R>,
    validate: impl FnOnce(&S, &R) -> PyResult<()>,
) -> PyResult<(S, R)> {
    let (mut send, mut recv) =
        rt::when_free(|| Ok::<_, tokio::sync::TryLockError>((send.try_lock()?, recv.try_lock()?)))
            .map_err(|_| busy())?;
    let (Some(s), Some(r)) = (send.as_ref(), recv.as_ref()) else {
        return Err(stream_err(zmux::StreamError::ClosedLocally));
    };
    validate(s, r)?;
    Ok((send.take().expect("checked"), recv.take().expect("checked")))
}

/// The error of a part another call took.
fn taken() -> PyErr {
    stream_err(zmux::StreamError::ClosedLocally)
}

/// The part, waiting for an operation in progress.
async fn held<T>(p: &Part<T>) -> PyResult<MappedMutexGuard<'_, T>> {
    MutexGuard::try_map(p.lock().await, Option::as_mut).map_err(|_| taken())
}

/// The part now, for the calls that never wait; `StreamBusyError` while an
/// operation is in progress.
fn held_now<T>(p: &Part<T>) -> PyResult<MappedMutexGuard<'_, T>> {
    let g = rt::when_free(|| p.try_lock()).map_err(|_| busy())?;
    MutexGuard::try_map(g, Option::as_mut).map_err(|_| taken())
}

/// A received buffer lent to Python without a copy (`memoryview(chunk)`).
#[pyclass(frozen, module = "zmux")]
struct Chunk(Bytes);

#[pymethods]
impl Chunk {
    unsafe fn __getbuffer__(
        slf: Bound<'_, Self>,
        view: *mut pyo3::ffi::Py_buffer,
        flags: std::os::raw::c_int,
    ) -> PyResult<()> {
        if flags & pyo3::ffi::PyBUF_WRITABLE != 0 {
            return Err(pyo3::exceptions::PyBufferError::new_err(
                "the chunk is read-only",
            ));
        }
        let b = &slf.get().0;
        // SAFETY: the view exports the immutable bytes of the chunk, which the
        // exporter object `slf` keeps alive for the view's lifetime.
        unsafe {
            let r = pyo3::ffi::PyBuffer_FillInfo(
                view,
                slf.as_ptr(),
                b.as_ptr().cast_mut().cast(),
                b.len().cast_signed(),
                1,
                flags,
            );
            if r == -1 {
                return Err(PyErr::fetch(slf.py()));
            }
        }
        Ok(())
    }
    unsafe fn __releasebuffer__(&self, _view: *mut pyo3::ffi::Py_buffer) {}
}

fn chunk_view(py: Python<'_>, bytes: Bytes) -> PyResult<Bound<'_, PyAny>> {
    let exporter = Bound::new(py, Chunk(bytes))?;
    Ok(pyo3::types::PyMemoryView::from(&exporter)?.into_any())
}

/// `data` as a chunk to send: without a copy when its bytes cannot change
/// (a `bytes` object, or a `memoryview` of contiguous bytes of one, kept
/// alive by the chunk), else a copy, taken now: the caller may reuse a
/// mutable buffer as soon as the call returns.
pub(crate) fn chunk_of(data: &Bound<'_, PyAny>) -> PyResult<Bytes> {
    let owned =
        |b: &Bound<'_, PyBytes>| Bytes::from_owner(pyo3::pybacked::PyBackedBytes::from(b.clone()));
    if let Ok(b) = data.cast::<PyBytes>() {
        return Ok(owned(b));
    }
    let buf = pyo3::buffer::PyBuffer::<u8>::get(data)?;
    if buf.is_c_contiguous()
        && data.is_instance_of::<pyo3::types::PyMemoryView>()
        && let Ok(base) = data.getattr("obj")?.cast_into::<PyBytes>()
    {
        let start = (buf.buf_ptr() as usize) - (base.as_bytes().as_ptr() as usize);
        return Ok(owned(&base).slice(start..start + buf.len_bytes()));
    }
    Ok(Bytes::from(buf.to_vec(data.py())?))
}

/// A send backing of known size, sampled before an asynchronous write starts.
pub(crate) fn stream_chunk(data: &Bound<'_, PyAny>) -> PyResult<zmux::Chunk> {
    if let Ok(bytes) = data.cast::<PyBytes>() {
        return Ok(zmux::Chunk::copy_from_slice(bytes.as_bytes()));
    }
    Ok(pyo3::buffer::PyBuffer::<u8>::get(data)?
        .to_vec(data.py())?
        .into())
}

/// `zmux._streams.<name>`: the coroutines written in Python.
fn streams_fn<'p>(py: Python<'p>, name: &str) -> PyResult<Bound<'p, PyAny>> {
    static STREAMS: PyOnceLock<Py<PyModule>> = PyOnceLock::new();
    STREAMS
        .get_or_try_init(py, || py.import("zmux._streams").map(Bound::unbind))?
        .bind(py)
        .getattr(name)
}

fn stream_stats<'p>(py: Python<'p>, st: &zmux::StreamStats) -> PyResult<Bound<'p, PyAny>> {
    let d = PyDict::new(py);
    macro_rules! put {
        ($($f:ident),*) => { $(d.set_item(stringify!($f), st.$f)?;)* };
    }
    put!(
        bytes_written,
        bytes_sent,
        bytes_acknowledged,
        bytes_received,
        bytes_read,
        datagrams_sent,
        datagrams_received,
        datagrams_dropped_recv,
        datagrams_expired_recv,
        datagram_bytes_sent,
        datagram_bytes_received,
        send_buffered,
        retained,
        recv_buffered,
        recv_window
    );
    d.set_item("pipe", st.pipe.map(zmux::PipeId::get))?;
    types(py)?.getattr("StreamStats")?.call((), Some(&d))
}

/// The sending part of a stream.
#[pyclass(frozen, module = "zmux")]
pub(crate) struct SendStream(pub(crate) part::Slot<zmux::SendStream>, zmux::StreamHandle);

impl SendStream {
    fn wrap(s: zmux::SendStream) -> Self {
        let h = s.handle();
        SendStream(part::Slot::new(s), h)
    }
}

#[pymethods]
impl SendStream {
    /// Writes funded prefixes until complete. Keep mutable inputs stable
    /// until completion. A cancelled call may have sent a prefix.
    fn write<'p>(slf: Py<Self>, data: &Bound<'p, PyAny>) -> PyResult<Bound<'p, PyAny>> {
        write::all(slf, data)
    }

    /// Hold a raw core grant and a weak probe for the broadcast test.
    #[cfg(feature = "test-hooks")]
    #[pyo3(name = "_test_reserve_chunk")]
    fn test_reserve_chunk(&self, data: &Bound<'_, PyAny>) -> PyResult<write::TestChunkGrant> {
        write::TestChunkGrant::reserve(&self.1, data)
    }

    /// Reserve one entire asyncio write before retaining or copying it.
    #[pyo3(name = "_reserve_batch")]
    #[pyo3(signature = (data, *, overhead, segments=1))]
    fn reserve_batch(
        &self,
        data: &Bound<'_, PyAny>,
        overhead: usize,
        segments: usize,
    ) -> PyResult<write::WriteBatch> {
        write::WriteBatch::reserve(&self.1, data, overhead, segments)
    }

    /// Wait for the head buffer's own funding options, taking no bytes.
    #[pyo3(name = "_wait_write_input")]
    fn wait_write_input<'p>(slf: Py<Self>, data: &Bound<'p, PyAny>) -> PyResult<Bound<'p, PyAny>> {
        write::wait_input(slf, data)
    }

    /// Writes a prefix of `data`, waiting until some can be
    /// written; how many bytes it took. Strictly cancel-safe: it waits for
    /// write readiness, which takes nothing, and writes synchronously.
    fn write_some<'p>(
        slf: &Bound<'p, Self>,
        data: &Bound<'p, PyAny>,
    ) -> PyResult<Bound<'p, PyAny>> {
        streams_fn(slf.py(), "_write_some")?.call1((slf, data))
    }
    /// Writes a prefix of the buffers in order, waiting
    /// until some can be written; how many bytes it took. Strictly
    /// cancel-safe, as `write_some`.
    fn write_vectored<'p>(
        slf: &Bound<'p, Self>,
        buffers: &Bound<'p, PyAny>,
    ) -> PyResult<Bound<'p, PyAny>> {
        streams_fn(slf.py(), "_writev")?.call1((slf, buffers))
    }
    /// Writes as much of `data` as the part takes now
    /// without waiting: the bytes taken, 0 when there is no room (or `data`
    /// is empty); `StreamBusyError` while another operation holds the part.
    fn try_write(&self, data: &Bound<'_, PyAny>) -> PyResult<usize> {
        let mut stream = self.0.now()?;
        write::one(&mut stream, data).map(|(n, _)| n)
    }
    /// `try_write` over several buffers in order: the bytes taken.
    fn try_write_vectored(&self, buffers: &Bound<'_, PyAny>) -> PyResult<usize> {
        let mut stream = self.0.now()?;
        write::vector(&mut stream, buffers)
    }
    /// Opens the stream now and waits until the opening frame and the data
    /// written so far left for a carrier: the peer sees the stream even with
    /// nothing written. A cancelled call leaves the frame owed.
    fn flush(slf: Py<Self>, py: Python<'_>) -> PyResult<Bound<'_, PyAny>> {
        future_into_py(py, async move {
            {
                slf.get()
                    .0
                    .acquire()
                    .await?
                    .flush()
                    .await
                    .map_err(stream_err)
            }
        })
    }
    /// Ends the stream cleanly (FIN).
    /// Waits for an operation in progress (a cancelled one releases at once).
    fn finish(slf: Py<Self>, py: Python<'_>) -> PyResult<Bound<'_, PyAny>> {
        future_into_py(py, async move {
            slf.get().0.acquire().await?.finish().map_err(stream_err)
        })
    }
    /// Abandons the stream with an application error code; never blocks.
    /// While a write is in progress the reset follows once that write
    /// returns or is cancelled. During the read drain after the peer's
    /// close it raises the session's error; the exit of `async with`
    /// ignores it.
    fn reset(&self, #[pyo3(from_py_with = ranged)] code: u64) -> PyResult<()> {
        let code = varint(code)?;
        self.0.end(zmux::SendStream::reset, code)
    }
    /// Marks the bytes written so far as delivered even if the stream is
    /// reset later (`RESET_STREAM_AT`).
    fn set_reliable_boundary(&self) -> PyResult<()> {
        self.0.now()?.set_reliable_boundary().map_err(stream_err)
    }
    /// The stream's `Priority`; assigning a `Priority` (or an
    /// `(urgency, incremental)` pair) changes it.
    #[getter]
    fn priority<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        let p = self.1.priority();
        types(py)?
            .getattr("Priority")?
            .call1((p.urgency(), p.incremental()))
    }
    #[setter]
    fn set_priority(&self, priority: Prio) -> PyResult<()> {
        self.1.set_priority(priority.0).map_err(stream_err)
    }
    /// Quote the funded ordinary copy prefix without reserving it.
    /// A write sharing a funded root can progress independently.
    fn wait_writable(slf: Py<Self>, py: Python<'_>) -> PyResult<Bound<'_, PyAny>> {
        // Waits for an operation that holds the part, then on the handle:
        // the part stays free for `try_write` meanwhile.
        let w = slf.get().1.wait_writable();
        future_into_py(py, async move {
            drop(slf.get().0.acquire().await?);
            w.await.map_err(stream_err)
        })
    }
    /// The bytes the part could transmit now.
    fn send_capacity(&self) -> PyResult<u64> {
        Ok(self.0.now()?.send_capacity())
    }
    /// Waits until the send capacity (the credit statistic, not write
    /// readiness; see `writable`) is at least `minimum` (or above 0 while
    /// nothing is unsent) and returns it.
    fn wait_send_capacity(
        slf: Py<Self>,
        py: Python<'_>,
        #[pyo3(from_py_with = ranged)] minimum: u64,
    ) -> PyResult<Bound<'_, PyAny>> {
        if minimum == 0 {
            return Err(PyValueError::new_err("minimum is at least 1"));
        }
        future_into_py(py, async move {
            slf.get()
                .0
                .acquire()
                .await?
                .wait_send_capacity(minimum)
                .await
                .map_err(stream_err)
        })
    }
    /// The part's unsent byte limit. Assignments have a 16 KiB minimum
    /// and preserve bytes already accepted.
    #[getter]
    fn send_buffer(&self) -> PyResult<usize> {
        Ok(self.1.send_buffer())
    }
    #[setter]
    fn set_send_buffer(&self, #[pyo3(from_py_with = ranged)] n: u64) -> PyResult<()> {
        self.1.set_send_buffer(n).map_err(stream_err)
    }
    /// The part's scheduling policy; `None` follows the session's.
    #[getter]
    fn scheduler<'p>(&self, py: Python<'p>) -> PyResult<Option<Bound<'p, PyAny>>> {
        let p = self.1.scheduler();
        Ok(p.map(|p| typed(py, "Scheduler", policy_name(&p).to_owned())))
    }
    #[setter]
    fn set_scheduler(&self, scheduler: Option<&Bound<'_, PyAny>>) -> PyResult<()> {
        let p = scheduler_of(scheduler)?;
        self.1.set_scheduler(p).map_err(stream_err)
    }
    /// Sends the part's chunks redundantly on a second pipe (multipath):
    /// `True` on, `False` off, `None` following the session's `redundancy`.
    #[getter]
    fn redundant(&self) -> PyResult<Option<bool>> {
        Ok(self.1.redundant())
    }
    #[setter]
    fn set_redundant(&self, on: Option<bool>) -> PyResult<()> {
        self.1.set_redundant(on).map_err(stream_err)
    }
    /// The largest datagram payload the peer accepts on this stream with
    /// the context ID `context`, or `None` without datagram flows.
    #[pyo3(signature = (context=0))]
    fn max_datagram_payload(
        &self,
        #[pyo3(from_py_with = ranged)] context: u64,
    ) -> PyResult<Option<usize>> {
        Ok(self.1.max_datagram_payload(context))
    }

    /// A snapshot of the stream's statistics.
    fn stats<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        stream_stats(py, &self.1.stats())
    }
    /// Admits one datagram on this flow with local send options.
    #[pyo3(signature = (payload, *, options=None, context=0))]
    fn try_send_datagram(
        &self,
        payload: Bound<'_, PyAny>,
        options: Option<&Bound<'_, PyAny>>,
        #[pyo3(from_py_with = ranged)] context: u64,
    ) -> PyResult<()> {
        let options = datagram::options(options)?;
        datagram::send(
            &payload,
            |view| self.1.try_reserve_datagram_chunk(context, view, options),
            |len| self.1.try_reserve_datagram(context, len, options),
        )
    }

    /// Admit a whole datagram. Cancellation may race admission.
    #[pyo3(signature=(data,*,context=0,options=None))]
    fn send_datagram_wait_memory<'p>(
        &self,
        data: &Bound<'p, PyAny>,
        #[pyo3(from_py_with=ranged)] context: u64,
        options: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'p, PyAny>> {
        datagram::wait(
            datagram::Flow::Stream(self.1.clone(), context),
            data,
            datagram::options(options)?,
            zmux::DatagramWait::MemoryOnly,
        )
    }
    /// Admit a whole datagram. Cancellation may race admission.
    #[pyo3(signature=(data,*,context=0,options=None))]
    fn send_datagram_wait<'p>(
        &self,
        data: &Bound<'p, PyAny>,
        #[pyo3(from_py_with=ranged)] context: u64,
        options: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'p, PyAny>> {
        datagram::wait(
            datagram::Flow::Stream(self.1.clone(), context),
            data,
            datagram::options(options)?,
            zmux::DatagramWait::QueueAndMemory,
        )
    }
    /// Sets the outgoing flow's inherited datagram options.
    #[getter]
    fn datagram_defaults<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        datagram::options_obj(py, zmux::__private::datagram_defaults(&self.1))
    }
    #[setter]
    fn set_datagram_defaults(&self, options: &Bound<'_, PyAny>) -> PyResult<()> {
        self.1
            .set_datagram_options(datagram::options(Some(options))?)
            .map_err(datagram_err)
    }

    /// Reads the flow's current original-copy and native payload limits, even during a write.
    #[pyo3(signature = (*, context=0))]
    fn datagram_path<'py>(
        &self,
        py: Python<'py>,
        #[pyo3(from_py_with = ranged)] context: u64,
    ) -> PyResult<Bound<'py, PyAny>> {
        datagram::path_obj(py, self.1.datagram_path(context))
    }

    fn __aenter__(slf: Bound<'_, Self>) -> rt::Ready {
        rt::ready(slf.into_any().unbind())
    }
    /// Finishes on a normal exit (unless already ended), resets with
    /// `ZMUX_CANCELLED` on an exception.
    #[pyo3(signature = (exc_type, _exc, _tb, /))]
    fn __aexit__<'p>(
        slf: Py<Self>,
        py: Python<'p>,
        exc_type: Bound<'p, PyAny>,
        _exc: Bound<'p, PyAny>,
        _tb: Bound<'p, PyAny>,
    ) -> PyResult<Bound<'p, PyAny>> {
        let ok = exc_type.is_none();
        future_into_py(py, async move {
            if !ok {
                // At once, as `reset()`: a write another task has blocked on
                // flow control does not hold the exit.
                let _ = slf.get().0.end(
                    zmux::SendStream::reset,
                    zmux::VarInt::from_u32(ZMUX_CANCELLED),
                );
                return Ok(false);
            }
            let Ok(mut g) = slf.get().0.acquire().await else {
                return Ok(false);
            };
            match g.finish() {
                Err(e) if kind_of(&e) == "ClosedLocally" => Ok(false),
                r => r.map(|()| false).map_err(stream_err),
            }
        })
    }
    /// Waits until the peer stops the stream; returns its code or `None` once all data was acknowledged.
    fn stopped(slf: Py<Self>, py: Python<'_>) -> PyResult<Bound<'_, PyAny>> {
        future_into_py(py, async move {
            // Holds nothing of the part: a write goes on while this waits.
            let fut = slf.get().0.acquire().await?.stopped_owned();
            fut.await
                .map(|c| c.map(zmux::VarInt::into_inner))
                .map_err(stream_err)
        })
    }
    #[getter]
    /// Stream ID once the opening frame has been assigned.
    fn id(&self) -> PyResult<Option<u64>> {
        Ok(self.1.id().map(zmux::StreamId::into_inner))
    }
}

/// Bytes read from a stream and not yet given to an awaiter: reads that take many chunks
/// collect them here, and a read cancelled as it completed returns its result here.
pub(crate) type Unread = Arc<StdMutex<VecDeque<Bytes>>>;

/// Results of one kind of operation that were cancelled as they completed,
/// for the next call of that kind, ahead of new ones: bytes go back to the
/// front of the stream they were read from, objects to the back of their
/// queue. The callable that takes them back is made once, on first use.
pub(crate) struct Returned<T> {
    q: Arc<StdMutex<VecDeque<T>>>,
    /// Woken when a result is taken back, for a call already waiting.
    wake: Arc<tokio::sync::Notify>,
    undo: PyOnceLock<Py<TakeBack>>,
}

impl<T> Default for Returned<T> {
    fn default() -> Self {
        Returned {
            q: Arc::default(),
            wake: Arc::default(),
            undo: PyOnceLock::new(),
        }
    }
}

impl<T> Returned<T> {
    pub(crate) fn queue(&self) -> Arc<StdMutex<VecDeque<T>>> {
        self.q.clone()
    }
    pub(crate) fn woken(&self) -> Arc<tokio::sync::Notify> {
        self.wake.clone()
    }
}

/// What takes results back into a [`Returned`].
pub(crate) trait Kind: Sized {
    fn take_back(r: &Returned<Self>) -> Back;
}

impl Kind for Bytes {
    fn take_back(r: &Returned<Self>) -> Back {
        Back::Bytes(r.q.clone())
    }
}

impl Kind for Py<PyAny> {
    fn take_back(r: &Returned<Self>) -> Back {
        Back::Objects(r.q.clone(), r.wake.clone())
    }
}

impl<T: Kind> Returned<T> {
    pub(crate) fn undo(&self, py: Python<'_>) -> PyResult<Option<Py<PyAny>>> {
        let u = self
            .undo
            .get_or_try_init(py, || Py::new(py, TakeBack(T::take_back(self))))?;
        Ok(Some(u.clone_ref(py).into_any()))
    }
}

/// Where a [`TakeBack`] puts a result.
pub(crate) enum Back {
    Bytes(Unread),
    Objects(Arc<StdMutex<VecDeque<Py<PyAny>>>>, Arc<tokio::sync::Notify>),
}

/// Takes a result cancelled as it completed back for the next call, waking
/// a call already waiting.
#[pyclass(frozen)]
pub(crate) struct TakeBack(Back);

#[pymethods]
impl TakeBack {
    fn __call__(&self, value: &Bound<'_, PyAny>) -> PyResult<()> {
        match &self.0 {
            Back::Bytes(q) => {
                let data = chunk_of(value)?;
                if !data.is_empty() {
                    lock(q).push_front(data);
                }
            }
            Back::Objects(q, wake) => {
                lock(q).push_back(value.clone().unbind());
                wake.notify_one();
            }
        }
        Ok(())
    }
}

/// A result taken back earlier, or a new one.
pub(crate) enum Next<T> {
    Again(Py<PyAny>),
    New(T),
}

impl<'py, T: IntoPyObject<'py>> IntoPyObject<'py> for Next<T> {
    type Target = PyAny;
    type Output = Bound<'py, PyAny>;
    type Error = PyErr;
    fn into_pyobject(self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        match self {
            Next::Again(o) => Ok(o.into_bound(py)),
            Next::New(t) => t.into_bound_py_any(py),
        }
    }
}

/// A returned object takes precedence over a new result, including while
/// waiting. Register before checking the queue so a concurrent return wakes
/// this receiver. A receive future must be safe to drop.
async fn receive_returned_first<T>(
    q: Arc<StdMutex<VecDeque<Py<PyAny>>>>,
    wake: Arc<tokio::sync::Notify>,
    fut: impl Future<Output = T>,
) -> Next<T> {
    let mut fut = std::pin::pin!(fut);
    loop {
        let mut woken = std::pin::pin!(wake.notified());
        woken.as_mut().enable();
        if let Some(o) = lock(&q).pop_front() {
            return Next::Again(o);
        }
        tokio::select! {
            biased;
            () = woken => {}
            r = &mut fut => return Next::New(r),
        }
    }
}

/// Take a result back if its awaiter is cancelled as it completes.
fn returned_first<'p, F, T>(
    py: Python<'p>,
    r: &Returned<Py<PyAny>>,
    fut: F,
) -> PyResult<Bound<'p, PyAny>>
where
    F: Future<Output = PyResult<T>> + Send + 'static,
    T: for<'py> IntoPyObject<'py> + Send + 'static,
{
    let (q, wake) = (r.queue(), r.woken());
    let undo = r.undo(py)?;
    rt::undoable_future_into_py(
        py,
        async move {
            let result = match receive_returned_first(q, wake, fut).await {
                Next::Again(o) => Next::Again(o),
                Next::New(r) => Next::New(r?),
            };
            Ok((result, ()))
        },
        undo,
    )
}

/// The most one stream read allocates up front. A read returns what is
/// there, up to `n`, so a huge `n` must not size the buffer.
const READ_ALLOC_MAX: usize = 1 << 20;

/// The buffer size for a read of up to `n` bytes.
pub(crate) fn read_alloc(n: usize) -> usize {
    n.min(READ_ALLOC_MAX)
}

pub(crate) fn unread_take(unread: &Unread, max: usize) -> Option<Bytes> {
    unread_take_front(&mut lock(unread), max)
}

fn unread_take_front(q: &mut VecDeque<Bytes>, max: usize) -> Option<Bytes> {
    let front = q.front_mut()?;
    if front.len() > max {
        return Some(front.split_to(max));
    }
    q.pop_front()
}

/// Read with cancelled results replayed first. Keep the reader locked until
/// delivery or return, so a later read cannot get ahead of the replay.
fn bridge_read<'p, T, F, Fut>(
    py: Python<'p>,
    reader: Arc<Mutex<T>>,
    returned: &Returned<Bytes>,
    max: usize,
    read: F,
) -> PyResult<Bound<'p, PyAny>>
where
    T: Send + 'static,
    F: FnOnce(tokio::sync::OwnedMutexGuard<T>) -> Fut + Send + 'static,
    Fut: Future<Output = PyResult<(rt::Bin, tokio::sync::OwnedMutexGuard<T>)>> + Send + 'static,
{
    let unread = returned.queue();
    rt::undoable_future_into_py(
        py,
        async move {
            let held = reader.lock_owned().await;
            match unread_take(&unread, max) {
                Some(b) => Ok((rt::Bin(b), held)),
                None => read(held).await,
            }
        },
        returned.undo(py)?,
    )
}

async fn read_bridge_bytes(
    reader: &mut (impl tokio::io::AsyncRead + Unpin),
    n: usize,
) -> PyResult<rt::Bin> {
    let mut buf = bytes::BytesMut::with_capacity(read_alloc(n));
    reader.read_buf(&mut buf).await.map_err(io_err)?;
    Ok(rt::Bin(buf.freeze()))
}

/// The receiving part of a stream.
#[pyclass(frozen, module = "zmux")]
pub(crate) struct RecvStream(
    pub(crate) part::Slot<zmux::RecvStream>,
    /// Bytes a read of many chunks took back when it was cancelled or
    /// failed: they come first.
    std::sync::OnceLock<Box<StdMutex<VecDeque<Bytes>>>>,
    zmux::StreamHandle,
    Opening,
    #[cfg(feature = "test-hooks")] std::sync::atomic::AtomicBool,
);

/// What a stream's opening fixed: read without the part, while an
/// operation holds it.
struct Opening {
    preamble: zmux::Preamble,
    replayable: bool,
    requested: Option<zmux::Priority>,
}

impl RecvStream {
    fn wrap(s: zmux::RecvStream) -> Self {
        let (h, o) = (
            s.handle(),
            Opening {
                preamble: s.preamble(),
                replayable: s.is_replayable(),
                requested: s.preamble_priority(),
            },
        );
        RecvStream(
            part::Slot::new(s),
            std::sync::OnceLock::new(),
            h,
            o,
            #[cfg(feature = "test-hooks")]
            std::sync::atomic::AtomicBool::new(false),
        )
    }

    fn allocate_chunk<'p>(&self, py: Python<'p>, bytes: Bytes) -> PyResult<Bound<'p, PyAny>> {
        #[cfg(feature = "test-hooks")]
        self.check_read_allocation()?;
        chunk_view(py, bytes)
    }

    fn allocate_bytes<'p>(
        &self,
        py: Python<'p>,
        len: usize,
        initialize: impl FnOnce(&mut [u8]),
    ) -> PyResult<Bound<'p, PyAny>> {
        #[cfg(feature = "test-hooks")]
        self.check_read_allocation()?;
        Ok(PyBytes::new_with(py, len, |buf| {
            initialize(buf);
            Ok(())
        })?
        .into_any())
    }

    #[cfg(feature = "test-hooks")]
    fn check_read_allocation(&self) -> PyResult<()> {
        if self.4.swap(false, std::sync::atomic::Ordering::Relaxed) {
            return Err(pyo3::exceptions::PyMemoryError::new_err(
                "injected read allocation failure",
            ));
        }
        Ok(())
    }
}

#[pymethods]
impl RecvStream {
    #[cfg(feature = "test-hooks")]
    #[pyo3(name = "_test_fail_read_allocation")]
    fn test_fail_read_allocation(&self) {
        self.4.store(true, std::sync::atomic::Ordering::Relaxed);
    }

    // Every read waits for readiness on the stream's handle, which takes
    // nothing, and then takes the bytes synchronously on the caller's
    // thread (`zmux._streams`): a cancelled read loses nothing.

    /// Up to `n` bytes; `b""` at the end of the stream.
    #[pyo3(signature = (n=65536))]
    fn read<'p>(
        slf: &Bound<'p, Self>,
        #[pyo3(from_py_with = ranged)] n: usize,
    ) -> PyResult<Bound<'p, PyAny>> {
        streams_fn(slf.py(), "_read")?.call1((slf, n, false))
    }
    /// Up to `n` bytes as a `memoryview` of the received buffer, without
    /// a copy; an empty one at the end of the stream. If the session's lease
    /// limit is reached, raises `BorrowLimitError` without consuming data.
    #[pyo3(signature = (n=65536))]
    fn read_chunk<'p>(
        slf: &Bound<'p, Self>,
        #[pyo3(from_py_with = ranged)] n: usize,
    ) -> PyResult<Bound<'p, PyAny>> {
        streams_fn(slf.py(), "_read")?.call1((slf, n, true))
    }
    /// Exactly `n` bytes, or `IncompleteReadError` (its `partial` the bytes
    /// read) when the stream ends first.
    fn read_exact<'p>(
        slf: &Bound<'p, Self>,
        #[pyo3(from_py_with = ranged)] n: usize,
    ) -> PyResult<Bound<'p, PyAny>> {
        streams_fn(slf.py(), "_read_exact")?.call1((slf, n))
    }
    /// The rest of the stream, at most `limit` bytes.
    #[pyo3(signature = (limit=16 * 1024 * 1024))]
    fn read_to_end<'p>(
        slf: &Bound<'p, Self>,
        #[pyo3(from_py_with = ranged)] limit: usize,
    ) -> PyResult<Bound<'p, PyAny>> {
        streams_fn(slf.py(), "_read_to_end")?.call1((slf, limit))
    }
    /// Up to `max` bytes now, those taken back first: `bytes` (a
    /// `memoryview` with `view`), empty at the end of the stream, `None`
    /// when a read would wait. Private to `zmux._streams`.
    #[pyo3(name = "_take", signature = (max, view, /))]
    fn take<'p>(
        &self,
        py: Python<'p>,
        #[pyo3(from_py_with = ranged)] max: usize,
        view: bool,
    ) -> PyResult<Option<Bound<'p, PyAny>>> {
        let Some(max) = std::num::NonZeroUsize::new(max) else {
            return if view {
                self.allocate_chunk(py, Bytes::new())
            } else {
                self.allocate_bytes(py, 0, |_| {})
            }
            .map(Some);
        };
        let mut recv = self.0.now()?;
        if let Some(queue) = self.1.get() {
            let mut unread = lock(queue);
            if let Some(front) = unread.front() {
                let len = max.get().min(front.len());
                let output = if view {
                    self.allocate_chunk(py, front.slice(..len))?
                } else {
                    self.allocate_bytes(py, len, |buf| buf.copy_from_slice(&front[..len]))?
                };
                unread_take_front(&mut unread, len);
                return Ok(Some(output));
            }
        }

        while let Some(read) = recv.prepare_read(max, view).map_err(stream_err)? {
            let (out, committed) = if let Some(bytes) = read.chunk() {
                let out = self.allocate_chunk(py, bytes.clone())?;
                (out, read.consume())
            } else {
                let mut committed = false;
                let out = self.allocate_bytes(py, read.len(), |buf| {
                    committed = read.copy_into(buf);
                })?;
                (out, committed)
            };
            if committed {
                return Ok(Some(out));
            }
        }
        Ok(None)
    }
    /// Waits until the next read returns at once: data is readable, or the
    /// receiving part has ended (FIN, a reset, a stop by this endpoint, the
    /// session's end). Returns `None` in every one of these cases: the read
    /// that follows reports the data or the end, once. Takes nothing, holds
    /// no part, and a cancelled call has no effect; it fails only with the
    /// caller's own bound (`asyncio.timeout`).
    fn wait_readable<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        let r = self.2.wait_readable();
        rt::unit_future_into_py(py, r)
    }
    /// Up to `n` bytes that are there now, without waiting: `bytes`,
    /// `None` when nothing is readable now, `b""` once the stream has ended
    /// with a FIN and everything was read. A reset or the session's end
    /// raises as a read would. `StreamBusyError` while a read-side call
    /// holds the part.
    #[pyo3(signature = (n=65536))]
    fn try_read<'p>(
        &self,
        py: Python<'p>,
        #[pyo3(from_py_with = ranged)] n: usize,
    ) -> PyResult<Option<Bound<'p, PyAny>>> {
        if n == 0 {
            return Err(PyValueError::new_err("n is at least 1"));
        }
        self.take(py, n, false)
    }
    /// Up to `n` available bytes as a read-only view, or `None` if a read
    /// would wait. A FIN yields an empty view. The last view releases the
    /// receive lease, including any slices or views derived from it.
    #[pyo3(signature = (n=65536))]
    fn try_read_chunk<'p>(
        &self,
        py: Python<'p>,
        #[pyo3(from_py_with = ranged)] n: usize,
    ) -> PyResult<Option<Bound<'p, PyAny>>> {
        if n == 0 {
            return Err(PyValueError::new_err("n is at least 1"));
        }
        self.take(py, n, true)
    }
    /// Puts `chunks` back in front of the stream, in order. Private to
    /// `zmux._streams`.
    #[pyo3(name = "_put_back", signature = (chunks, /))]
    fn put_back(&self, chunks: Vec<Bound<'_, PyAny>>) -> PyResult<()> {
        let chunks = chunks.iter().map(chunk_of).collect::<PyResult<Vec<_>>>()?;
        if chunks.iter().all(Bytes::is_empty) {
            return Ok(());
        }
        let mut q = lock(self.1.get_or_init(Box::default));
        for c in chunks.into_iter().rev().filter(|c| !c.is_empty()) {
            q.push_front(c);
        }
        Ok(())
    }
    /// Asks the peer to stop sending (`STOP_SENDING`); never blocks. While a
    /// read is in progress the stop follows once that read returns or is
    /// cancelled. During the read drain after the peer's close it discards
    /// the unread data and raises the session's error; the exit of
    /// `async with` ignores it.
    fn stop(&self, #[pyo3(from_py_with = ranged)] code: u64) -> PyResult<()> {
        let code = varint(code)?;
        self.0.end(zmux::RecvStream::stop, code)
    }
    /// Declines the stream before reading it (`ZMUX_REJECTED`); the handle
    /// is used up.
    fn reject(&self) -> PyResult<()> {
        self.0.now()?.take().reject().map_err(stream_err)
    }
    /// The receive window settings of the stream, `(initial, maximum)`, as
    /// set: the initial window and the cap on auto-tuning (0: automatic).
    #[getter]
    fn receive_window(&self) -> PyResult<(u64, u64)> {
        Ok(self.2.receive_window())
    }
    #[setter]
    fn set_receive_window(&self, window: (u64, u64)) -> PyResult<()> {
        self.2
            .set_receive_window(window.0, window.1)
            .map_err(stream_err)
    }
    /// The priority last asked of the peer for the stream; `None` when
    /// none was asked.
    #[getter]
    fn peer_priority<'p>(&self, py: Python<'p>) -> PyResult<Option<Bound<'p, PyAny>>> {
        let Some(p) = self.2.peer_priority() else {
            return Ok(None);
        };
        types(py)?
            .getattr("Priority")?
            .call1((p.urgency(), p.incremental()))
            .map(Some)
    }
    #[setter]
    fn set_peer_priority(&self, priority: Prio) -> PyResult<()> {
        self.2.set_peer_priority(priority.0).map_err(stream_err)
    }
    /// The next datagram of the stream: `(context, payload)`.
    fn receive_datagram(slf: Py<Self>, py: Python<'_>) -> PyResult<Bound<'_, PyAny>> {
        future_into_py(py, async move {
            // Holds nothing of the part: a read goes on while this waits.
            let fut = slf.get().0.acquire().await?.receive_datagram_owned();
            let d = fut.await.map_err(stream_err)?;
            Ok(rt::deferred(move |py| {
                Ok(types(py)?
                    .getattr("StreamDatagram")?
                    .call1((d.context, PyBytes::new(py, &d.payload)))?
                    .unbind())
            }))
        })
    }
    /// A snapshot of the stream's statistics.
    fn stats<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        stream_stats(py, &self.2.stats())
    }
    /// The stream's `Preamble`.
    #[getter]
    fn preamble<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        preamble_obj(py, &self.3.preamble)
    }
    fn __aiter__(slf: Bound<'_, Self>) -> Bound<'_, Self> {
        slf
    }
    /// Chunks until the end of the stream.
    fn __anext__<'p>(slf: &Bound<'p, Self>) -> PyResult<Bound<'p, PyAny>> {
        streams_fn(slf.py(), "_anext")?.call1((slf,))
    }
    fn __aenter__(slf: Bound<'_, Self>) -> rt::Ready {
        rt::ready(slf.into_any().unbind())
    }
    /// Releases the stream with `stop(0)` on exit, an exception or not
    /// (automatic release): it returns at once, and is a no-op once the
    /// stream ended.
    #[pyo3(signature = (exc_type, _exc, _tb, /))]
    fn __aexit__<'p>(
        slf: Py<Self>,
        py: Python<'p>,
        exc_type: Bound<'p, PyAny>,
        _exc: Bound<'p, PyAny>,
        _tb: Bound<'p, PyAny>,
    ) -> PyResult<Bound<'p, PyAny>> {
        let _ = exc_type;
        future_into_py(py, async move {
            let _ = slf
                .get()
                .0
                .end(zmux::RecvStream::stop, zmux::VarInt::from_u32(0));
            Ok(false)
        })
    }
    #[getter]
    /// Whether the stream originated in replayable early data.
    fn is_replayable(&self) -> PyResult<bool> {
        Ok(self.3.replayable)
    }
    /// The PRIORITY the peer put in the stream's opening preamble, as a
    /// `Priority`; `None` when it sent none or the stream is a local one.
    /// Later priority updates are not reflected.
    #[getter]
    fn preamble_priority<'p>(&self, py: Python<'p>) -> PyResult<Option<Bound<'p, PyAny>>> {
        self.3
            .requested
            .map(|p| {
                types(py)?
                    .getattr("Priority")?
                    .call1((p.urgency(), p.incremental()))
            })
            .transpose()
    }
    #[getter]
    /// Stream ID once assigned.
    fn id(&self) -> PyResult<Option<u64>> {
        Ok(self.2.id().map(zmux::StreamId::into_inner))
    }
}

// ---- listener -------------------------------------------------------------------------

/// The Python `CarrierIdentity` of a carrier's setup: the one view the
/// listener's hooks share.
fn identity_obj<'p>(py: Python<'p>, carrier: &zmux::CarrierIdentity) -> PyResult<Bound<'p, PyAny>> {
    let info = Py::new(py, admission::CarrierInfo(carrier.info.clone()))?;
    types(py)?.getattr("CarrierIdentity")?.call1((
        info,
        admission::admitted_obj(py, carrier.entry.as_ref()),
        admission::admitted_obj(py, carrier.admitted.as_ref()),
    ))
}

/// What the loop made of a `session_config` call.
type Chosen = Result<Option<zmux::Config>, zmux::RefusalError>;

/// The configuration a hook returned, `None` for the one in force without it.
fn chosen(v: &Bound<'_, PyAny>) -> PyResult<Option<zmux::Config>> {
    if v.is_none() {
        return Ok(None);
    }
    Ok(Some((*cfg(Some(v.clone()))?).clone()))
}

/// The copy of a `zmux.Config` that `SessionRequest.offered` shows.
fn offered_copy(config: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let copy = types(config.py())?.getattr("_offered_copy")?;
    Ok(copy.call1((config,))?.unbind())
}

/// A listener's choice of a session's configuration written in Python:
/// `f(request)` returning a `zmux.Config` or `None`, or a coroutine
/// resolving to one, on `lp`'s loop. `own` is the listener's `Config`, the
/// offered one where `offer_config` gave none. An exception refuses the
/// session ([`seal::host_refusal`]), as another value does.
fn session_config_fn(f: Py<PyAny>, own: Py<PyAny>, lp: rt::LoopRef) -> zmux::SessionConfigFn {
    let (f, own) = (Arc::new(f), Arc::new(own));
    zmux::SessionConfigFn::new_async(move |r| {
        let (hook, reported, own) = (f.clone(), f.clone(), own.clone());
        lp.settled(
            move |py| {
                let offered = match r.offer_value.as_ref() {
                    _ if r.offered.is_none() => None,
                    Some(v) => v.downcast_ref::<Py<PyAny>>().map(|v| v.clone_ref(py)),
                    None => Some(offered_copy(own.bind(py))?),
                };
                let request = types(py)?
                    .getattr("SessionRequest")?
                    .call1((identity_obj(py, &r.carrier)?, offered))?;
                hook.bind(py).call1((request,))
            },
            move |py, r| -> Chosen {
                r.and_then(|v| chosen(&v))
                    .map_err(|e| seal::host_refusal(py, e, Some(reported.bind(py))))
            },
            seal::loop_gone,
        )
    })
}

/// A listener's parameter offer written in Python: `f(request)` returning
/// a `zmux.Config` or `None`. It runs where the listener asks, on a thread
/// of the library, and answers at once. A copy of the returned object goes
/// along with its configuration, for `SessionRequest.offered`. An exception refuses the
/// carrier ([`seal::host_refusal`]), as another value does.
fn offer_config_fn(f: Py<PyAny>) -> zmux::OfferConfigFn {
    zmux::OfferConfigFn::with_value(move |r| {
        rt::hook(|py| {
            let asked = (|| {
                let layer = r
                    .layer
                    .as_ref()
                    .map(|l| {
                        types(py)?.getattr("SecureLayer")?.call1((
                            PyBytes::new(py, &l.handle),
                            l.profile,
                            seal::record_mode_obj(py, l.record_mode)?,
                            PyBytes::new(py, &l.server_key_id),
                        ))
                    })
                    .transpose()?;
                let request = types(py)?
                    .getattr("OfferRequest")?
                    .call1((identity_obj(py, &r.carrier)?, layer))?;
                let v = f.bind(py).call1((request,))?;
                let config = chosen(&v)?;
                config
                    .map(|c| Ok((c, Arc::new(offered_copy(&v)?) as zmux::AdmittedValue)))
                    .transpose()
            })();
            asked.map_err(|e| seal::host_refusal(py, e, Some(f.bind(py))))
        })
        .unwrap_or_else(|| Err(zmux::RefusalError::failed("the interpreter is exiting")))
    })
}

/// A listener's `on_abandon` written in Python: `f(carrier, reason)` once
/// for each new session that never reaches `accept`, a plain call on `lp`'s
/// loop, including new sessions refused during drain. An exception is
/// reported as unraisable.
fn abandon_fn(f: Py<PyAny>, lp: rt::LoopRef) -> zmux::AbandonFn {
    let f = Arc::new(f);
    zmux::AbandonFn::new(move |carrier, why| {
        let (f, carrier, reason) = (f.clone(), carrier.clone(), abandon_reason(why));
        lp.post_in_context(move |py| {
            let called = (|| {
                let reason = typed(py, "AbandonReason", reason.to_owned());
                f.bind(py)
                    .call1((identity_obj(py, &carrier)?, reason))
                    .map(drop)
            })();
            if let Err(e) = called {
                e.write_unraisable(py, Some(f.bind(py)));
            }
        });
    })
}

/// The name of an `AbandonReason`.
fn abandon_reason(why: &zmux::HandleError) -> &'static str {
    use zmux::HandleError as E;
    match why {
        E::Fallback(_) => "fallback",
        E::Refused => "refused",
        E::TimedOut => "timed_out",
        E::SetupFailed => "setup_failed",
        E::NotAdmitted => "not_admitted",
        E::HostRefused(refusal) => match **refusal {
            zmux::RefusalError::Failed(_) => "host_failed",
            _ => "host_refused",
        },
        // `Rejected`, and any reason the core adds that has no name here.
        _ => "rejected",
    }
}

/// A time-windowed single-use filter: each key is accepted once while its
/// stamp is within the window of the clock.
#[pyclass(frozen, module = "zmux")]
struct ReplayFilter(zmux::ReplayFilter);

fn replay_verdict(py: Python<'_>, v: zmux::ReplayVerdict) -> Bound<'_, PyAny> {
    use zmux::ReplayVerdict as V;
    let name = match v {
        V::Fresh => "fresh",
        V::Seen => "seen",
        V::Outside => "outside",
        V::Full => "full",
    };
    typed(py, "ReplayVerdict", name.to_owned())
}

#[pymethods]
impl ReplayFilter {
    /// A filter of `window` seconds (at least 0.001) holding at most
    /// `capacity` keys (at least 1); `not_before` (Unix seconds) rejects
    /// earlier stamps.
    #[new]
    #[pyo3(signature = (window, capacity, *, not_before=None))]
    fn new(
        window: f64,
        #[pyo3(from_py_with = ranged)] capacity: usize,
        not_before: Option<f64>,
    ) -> PyResult<Self> {
        let f = zmux::ReplayFilter::new(seconds("window", window)?, capacity).map_err(value_err)?;
        Ok(Self(match not_before {
            Some(t) => {
                let t = std::time::UNIX_EPOCH
                    .checked_add(seconds("not_before", t)?)
                    .ok_or_else(|| PyValueError::new_err("not_before is out of range"))?;
                f.with_not_before(t)
            }
            None => f,
        }))
    }
    /// Checks `key` stamped `stamp` (Unix milliseconds) by the system clock.
    fn check<'p>(
        &self,
        py: Python<'p>,
        key: &[u8],
        #[pyo3(from_py_with = ranged)] stamp: i64,
    ) -> Bound<'p, PyAny> {
        replay_verdict(py, self.0.check(key, stamp))
    }
    /// Checks `key` stamped `stamp` with the clock at `now` (Unix
    /// milliseconds).
    fn check_at<'p>(
        &self,
        py: Python<'p>,
        key: &[u8],
        #[pyo3(from_py_with = ranged)] stamp: i64,
        #[pyo3(from_py_with = ranged)] now: i64,
    ) -> Bound<'p, PyAny> {
        replay_verdict(py, self.0.check_at(key, stamp, now))
    }
    fn __len__(&self) -> usize {
        self.0.len()
    }
}

/// Whether `data`, a carrier's first bytes, can begin a first record:
/// `(FirstBytes, need)`, `need` the bytes wanted in all for `NEED_MORE` and 0
/// otherwise.
#[pyfunction]
#[pyo3(signature = (data, *, framing="byte_stream"))]
fn classify_first_bytes<'p>(
    py: Python<'p>,
    data: &[u8],
    framing: &str,
) -> PyResult<(Bound<'p, PyAny>, usize)> {
    use zmux::adapter::{FirstBytes as F, Framing};
    let framing = match framing {
        "byte_stream" => Framing::ByteStream,
        "records" => Framing::Records,
        f => return Err(PyValueError::new_err(format!("unknown framing {f:?}"))),
    };
    let (name, need) = match zmux::adapter::classify_first_bytes(data, framing) {
        F::NeedMore(n) => ("need_more", n),
        F::Record => ("record", 0),
        F::Other => ("other", 0),
    };
    Ok((typed(py, "FirstBytes", name.to_owned()), need))
}

/// For an admission's `decide`: whether `prefix`, a byte-stream carrier's
/// first bytes, begins a Join of a session of `listener`: `(JoinPrefix,
/// need)`, `need` the bytes wanted in all for `NEED_MORE` (ask for them
/// with `AdmissionVerdict.more`, within `max_peek`) and 0 otherwise.
/// Advisory: the join still authenticates.
#[pyfunction]
fn join_prefix<'p>(
    py: Python<'p>,
    listener: &Listener,
    prefix: &[u8],
) -> PyResult<(Bound<'p, PyAny>, usize)> {
    use zmux::adapter::JoinPrefix as J;
    let (name, need) = match listener.inner.adapter().join_prefix(prefix) {
        J::Known => ("known", 0),
        J::Unknown => ("unknown", 0),
        J::NotJoin => ("not_join", 0),
        J::Need(n) => ("need_more", n),
        other => {
            return Err(PyValueError::new_err(format!("{other:?}")));
        }
    };
    Ok((typed(py, "JoinPrefix", name.to_owned()), need))
}

/// Whether a pipe added to `session` now would join at once rather than
/// wait: join keys in place, room for a join and no join backoff running.
#[pyfunction]
fn join_ready(session: &Session) -> bool {
    session.0.adapter().join_ready()
}

/// Accepts sessions (and multipath joins) from any number of carriers.
#[pyclass(frozen, module = "zmux")]
struct Listener {
    inner: zmux::Listener,
    /// The carrier servers; `None` once the listener closed, when a bound
    /// socket is released without starting another server.
    tasks: Arc<StdMutex<Option<Vec<tokio::task::JoinHandle<()>>>>>,
    /// Sessions accepted as their accept was cancelled.
    returned: Returned<Py<PyAny>>,
    /// The loops of its Python hooks, bound at its first use.
    loops: Vec<rt::LoopRef>,
}

impl Listener {
    /// Binds the loops of its hooks to the running loop, at a use.
    fn bind(&self, py: Python<'_>) {
        for l in &self.loops {
            l.bind(py);
        }
    }
    fn serve<'p, F, Fut>(&self, py: Python<'p>, addr: String, run: F) -> PyResult<Bound<'p, PyAny>>
    where
        F: FnOnce(zmux::Listener, tokio::net::TcpListener) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let l = self.inner.clone();
        let tasks = self.spawner();
        future_into_py(py, async move {
            let tcp = tokio::net::TcpListener::bind(addr).await.map_err(io_err)?;
            let local = host_port(tcp.local_addr().map_err(io_err)?);
            tasks(run(l, tcp));
            Ok(local)
        })
    }
    fn spawner<F>(&self) -> impl FnOnce(F) + Send + 'static
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let tasks = self.tasks.clone();
        move |server| {
            if let Some(tasks) = lock(&tasks).as_mut() {
                tasks.push(tokio::spawn(server));
            }
        }
    }
    fn stop_servers(tasks: &StdMutex<Option<Vec<tokio::task::JoinHandle<()>>>>) {
        for t in lock(tasks).take().into_iter().flatten() {
            t.abort();
        }
    }
}

/// A timeout without an off setting, in seconds.
fn required_seconds(name: &str, v: Option<f64>) -> PyResult<Duration> {
    v.ok_or_else(|| PyValueError::new_err(format!("{name} has no off setting: give a value")))
        .and_then(|v| seconds(name, v))
}

/// Whether `f` is an `async def` function, which a plain-callable hook
/// would call without awaiting.
fn is_coroutine_function(f: &Bound<'_, PyAny>) -> PyResult<bool> {
    f.py()
        .import("inspect")?
        .call_method1("iscoroutinefunction", (f,))?
        .extract()
}

/// The limits of a `zmux.ListenerLimits`.
fn listener_limits(o: &Bound<'_, PyAny>) -> PyResult<zmux::ListenerLimits> {
    let mut l = zmux::ListenerLimits::default();
    l.max_pending = o.getattr("max_pending")?.extract()?;
    l.max_pending_per_source = o.getattr("max_pending_per_source")?.extract()?;
    l.max_suspended = o.getattr("max_suspended")?.extract()?;
    l.handshake_timeout = o
        .getattr("handshake_timeout")?
        .extract::<Option<f64>>()?
        .map(|v| seconds("handshake_timeout", v))
        .transpose()?;
    l.first_record_timeout = required_seconds(
        "first_record_timeout",
        o.getattr("first_record_timeout")?.extract()?,
    )?;
    l.pending_join_timeout = required_seconds(
        "pending_join_timeout",
        o.getattr("pending_join_timeout")?.extract()?,
    )?;
    l.session_receive_growth_limit = o.getattr("session_receive_growth_limit")?.extract()?;
    l.source_prefix_v4 = prefix_bits(
        "source_prefix_v4",
        o.getattr("source_prefix_v4")?.extract()?,
        32,
    )?;
    l.source_prefix_v6 = prefix_bits(
        "source_prefix_v6",
        o.getattr("source_prefix_v6")?.extract()?,
        128,
    )?;
    Ok(l)
}

#[pymethods]
impl Listener {
    #[cfg(feature = "test-hooks")]
    #[pyo3(name = "_test_revision")]
    fn test_revision(&self) -> host::TestRevision {
        host::TestRevision::new(zmux::__private::test_hooks::listener_revisions(&self.inner))
    }

    #[new]
    #[pyo3(signature = (*, config=None, listener_config=None))]
    fn new(
        py: Python<'_>,
        config: Option<Bound<'_, PyAny>>,
        listener_config: Option<Bound<'_, PyAny>>,
    ) -> PyResult<Self> {
        let lc = match listener_config {
            Some(c) => c,
            None => types(py)?.getattr("ListenerConfig")?.call0()?,
        };
        let get = |n: &str| lc.getattr(n);
        let limits = listener_limits(&get("limits")?)?;
        let max_record_size: u64 = get("max_record_size")?.extract()?;
        let accept_sessions: bool = get("accept_sessions")?.extract()?;
        let max_unaccepted: Option<usize> = get("max_unaccepted")?
            .extract()
            .map_err(|_| PyValueError::new_err("max_unaccepted is a non-negative integer"))?;
        let on_pipe_attached = Some(get("on_pipe_attached")?).filter(|f| !f.is_none());
        let instance_id: Vec<u8> = get("instance_id")?.extract()?;
        let trusted_proxies: Option<Vec<String>> = get("trusted_proxies")?.extract()?;
        let forwarded_header: Option<String> = get("forwarded_header")?.extract()?;
        let proxy_protocol: bool = get("proxy_protocol")?.extract()?;
        let admission: Option<PyRef<'_, Admission>> = get("admission")?.extract()?;
        let inbound_transform = Some(get("inbound_transform")?)
            .filter(|f| !f.is_none())
            .map(Bound::unbind);
        let on_reject = Some(get("on_reject")?)
            .filter(|f| !f.is_none())
            .map(Bound::unbind);
        let fallback = Some(get("fallback")?)
            .filter(|f| !f.is_none())
            .map(Bound::unbind);
        let secure_server: Option<PyRef<'_, seal::SecureServer>> =
            get("secure_server")?.extract()?;
        let session_config = Some(get("session_config")?)
            .filter(|f| !f.is_none())
            .map(Bound::unbind);
        let offer_config = Some(get("offer_config")?).filter(|f| !f.is_none());
        let on_abandon = Some(get("on_abandon")?).filter(|f| !f.is_none());
        let observers = Observers {
            logger: Some(get("logger")?)
                .filter(|f| !f.is_none())
                .map(Bound::unbind),
            tracer: None,
        };
        let mut l = zmux::ListenerConfig::default();
        l.memory_budget = memory_budget(&get("memory_budget")?)?;
        // The loop of the hooks: the running one, else that of first use.
        let lp = rt::LoopRef::lazy(py);
        let mut loops = vec![lp.clone()];
        if !observers.is_empty() {
            let events = l.events(rt::LOG_QUEUE).map_err(write::reserve_error)?;
            lp.observe(events, move |py, e| observers.deliver(py, e))?;
        }
        let mut trusted = zmux::TrustedProxies::new().with_proxy_protocol(proxy_protocol);
        for net in trusted_proxies.unwrap_or_default() {
            trusted = trusted.with_net(net.parse().map_err(value_err)?);
        }
        if let Some(h) = forwarded_header {
            trusted = trusted.with_forwarded_header(h);
        }
        l.trusted_proxies = trusted;
        l.limits = limits;
        l.max_record_size = max_record_size;
        l.accept_sessions = accept_sessions;
        l.max_unaccepted = max_unaccepted;
        if let Some(f) = on_pipe_attached {
            if !f.is_callable() || is_coroutine_function(&f)? {
                return Err(PyTypeError::new_err(
                    "on_pipe_attached is a plain callable taking the session and the pipe",
                ));
            }
            l.on_pipe_attached = Some(activation::pipe_attached(f.unbind(), lp.clone()));
        }
        l.instance_id = instance_id;
        if l.instance_id.len() > zmux::MAX_INSTANCE_ID_LEN {
            return Err(PyValueError::new_err(format!(
                "instance_id is longer than {} bytes",
                zmux::MAX_INSTANCE_ID_LEN
            )));
        }
        if let Some(a) = admission {
            let (a, decider) = a.for_listener();
            l.admission = Some(a);
            loops.extend(decider);
        }
        if let Some(f) = inbound_transform {
            l.inbound_transform = Some(layer::transform(f, lp.clone()));
        }
        // Use the same snapshot for the listener and the selection request.
        let config = match config {
            None if session_config.is_some() => Some(types(py)?.getattr("Config")?.call0()?),
            config => config,
        };
        l.session_config = session_config
            .zip(config.as_ref())
            .map(|(f, own)| session_config_fn(f, own.clone().unbind(), lp.clone()));
        let config = cfg(config)?;
        if let Some(server) = secure_server {
            if l.inbound_transform.is_some() {
                return Err(PyValueError::new_err(
                    "secure_server is a transform: give it or inbound_transform",
                ));
            }
            l.inbound_transform = Some(server.transform(py, lp.clone())?);
        }
        if let Some(f) = fallback {
            l.fallback = Some(takeover::fallback(f, lp.clone()));
        }
        if let Some(f) = on_reject {
            l.on_reject = Some(seal::on_reject(f, lp.clone()));
        }
        if let Some(f) = offer_config {
            if !f.is_callable() || is_coroutine_function(&f)? {
                return Err(PyTypeError::new_err(
                    "offer_config is a plain callable taking the request",
                ));
            }
            l.offer_config = Some(offer_config_fn(f.unbind()));
        }
        if let Some(f) = on_abandon {
            if !f.is_callable() || is_coroutine_function(&f)? {
                return Err(PyTypeError::new_err(
                    "on_abandon is a plain callable taking the carrier and the reason",
                ));
            }
            l.on_abandon = Some(abandon_fn(f.unbind(), lp.clone()));
        }
        let _g = rt::runtime()?.enter();
        Ok(Listener {
            inner: zmux::Listener::new(config, l).map_err(connect_err)?,
            tasks: Arc::new(StdMutex::new(Some(Vec::new()))),
            returned: Returned::default(),
            loops,
        })
    }

    /// Serves plain TCP on `addr`; returns the bound address. With the
    /// listener's `admission`, a connection reaches it only once admitted.
    #[pyo3(signature = (host, port))]
    fn serve_tcp<'p>(
        &self,
        py: Python<'p>,
        host: Host,
        #[pyo3(from_py_with = ranged)] port: u16,
    ) -> PyResult<Bound<'p, PyAny>> {
        self.bind(py);
        self.serve(py, hostport(&host, port), zmux::Listener::serve)
    }
    #[pyo3(signature = (host, port, *, tls))]
    /// Serve TLS connections and return the bound address.
    fn serve_tls<'p>(
        &self,
        py: Python<'p>,
        host: Host,
        #[pyo3(from_py_with = ranged)] port: u16,
        tls: PyRef<'_, TlsConfig>,
    ) -> PyResult<Bound<'p, PyAny>> {
        self.bind(py);
        let addr = hostport(&host, port);
        let c = Arc::new(tls.server_zmux()?);
        self.serve(py, addr, move |l, tcp| zmux_rustls::serve(l, tcp, c))
    }
    /// HTTP/1.1 and HTTP/2 (prior knowledge, or ALPN with `tls`).
    /// With `exchange`, requests to its path are the exchange carrier's.
    ///
    /// Every carrier kind shares `path` (one endpoint, each request
    /// classified by its head): bidirectional, uplink and downlink requests
    /// and split bootstraps, the exchange (with `exchange`), and WebSocket
    /// upgrades (with `websocket`). A connection from a trusted
    /// intermediary configured for the PROXY protocol reads its header
    /// first.
    #[pyo3(signature = (host, port, *, path=None, tls=None, exchange=None,
        websocket=false, websocket_no_subprotocol=false, pair_field=None))]
    #[allow(clippy::too_many_arguments)]
    fn serve_http<'p>(
        &self,
        py: Python<'p>,
        host: Host,
        #[pyo3(from_py_with = ranged)] port: u16,
        path: Option<&str>,
        tls: Option<PyRef<'_, TlsConfig>>,
        exchange: Option<PyRef<'_, ExchangeOptions>>,
        websocket: bool,
        websocket_no_subprotocol: bool,
        pair_field: Option<String>,
    ) -> PyResult<Bound<'p, PyAny>> {
        self.bind(py);
        let addr = hostport(&host, port);
        let mut opts = http_options(path, pair_field)?;
        if let Some(x) = exchange {
            let server =
                zmux_http::ExchangeServer::new(&self.inner, x.0.clone()).map_err(value_err)?;
            opts = opts.with_exchange(server);
        }
        let mut endpoint = zmux_http::Endpoint::new(self.inner.clone(), opts).map_err(io_err)?;
        if websocket {
            endpoint = endpoint.with_websocket(
                zmux_websocket::Options::default().with_no_subprotocol(websocket_no_subprotocol),
            );
        }
        let Some(tls) = tls else {
            return self.serve(py, addr, move |_, tcp| endpoint.serve(tcp));
        };
        let acc = tokio_rustls::TlsAcceptor::from(Arc::new(
            tls.server_alpn(|| vec![b"h2".to_vec(), HTTP1.to_vec()])?,
        ));
        self.serve(py, addr, move |l, tcp| async move {
            let trusted = Arc::new(l.adapter().trusted_proxies().clone());
            endpoint
                .serve_proxied(
                    || tcp.accept(),
                    move |mut conn, peer| {
                        let (acc, trusted) = (acc.clone(), trusted.clone());
                        async move {
                            let source =
                                zmux::adapter::proxied_source(&mut conn, peer, &trusted).await?;
                            let conn = acc.accept(conn).await?;
                            Ok((zmux_rustls::TlsConnection::new(conn), source))
                        }
                    },
                )
                .await;
        })
    }
    /// `ws://`, or `wss://` with `tls`. With the listener's `admission`, an
    /// upgrade is decided on its request head (no prefix), over TLS with
    /// the connection's exporter.
    #[pyo3(signature = (host, port, *, tls=None))]
    fn serve_websocket<'p>(
        &self,
        py: Python<'p>,
        host: Host,
        #[pyo3(from_py_with = ranged)] port: u16,
        tls: Option<PyRef<'_, TlsConfig>>,
    ) -> PyResult<Bound<'p, PyAny>> {
        self.bind(py);
        let addr = hostport(&host, port);
        let options = zmux_websocket::Options::default();
        let Some(tls) = tls else {
            return self.serve(py, addr, |l, tcp| zmux_websocket::serve(l, tcp, options));
        };
        let acc = tokio_rustls::TlsAcceptor::from(Arc::new(tls.server_alpn(http1)?));
        self.serve(py, addr, move |l, tcp| {
            zmux_websocket::serve_tls(l, tcp, acc, options)
        })
    }
    /// HTTP/3 requests to any path carry pipes. With the listener's
    /// `admission`, each request is decided on the first bytes of its body.
    #[pyo3(signature = (host, port, *, tls, lanes=zmux_quinn::LaneWindows::default().lanes))]
    fn serve_http3<'p>(
        &self,
        py: Python<'p>,
        host: Host,
        #[pyo3(from_py_with = ranged)] port: u16,
        tls: PyRef<'_, TlsConfig>,
        #[pyo3(from_py_with = ranged)] lanes: u32,
    ) -> PyResult<Bound<'p, PyAny>> {
        self.bind(py);
        let addr = hostport(&host, port);
        let opts = zmux_h3::Options::new().with_windows(owned_quic_windows(lanes));
        let sc = zmux_h3::server_config(tls.server()?, &opts).map_err(value_err)?;
        let l = self.inner.clone();
        let tasks = self.spawner();
        future_into_py(py, async move {
            let addr = resolve(&addr).await?;
            let ep = quinn::Endpoint::server(sc, addr).map_err(io_err)?;
            let local = host_port(ep.local_addr().map_err(io_err)?);
            tasks(zmux_h3::serve(l, ep, opts));
            Ok(local)
        })
    }
    /// WebTransport sessions carry pipes. With the listener's `admission`, a
    /// session request is decided on its request head (no prefix), with the
    /// QUIC connection's exporter.
    #[pyo3(signature = (host, port, *, tls, lanes=zmux_quinn::LaneWindows::default().lanes))]
    fn serve_webtransport<'p>(
        &self,
        py: Python<'p>,
        host: Host,
        #[pyo3(from_py_with = ranged)] port: u16,
        tls: PyRef<'_, TlsConfig>,
        #[pyo3(from_py_with = ranged)] lanes: u32,
    ) -> PyResult<Bound<'p, PyAny>> {
        self.bind(py);
        let addr = hostport(&host, port);
        let opts = zmux_webtransport::Options::new().with_windows(owned_quic_windows(lanes));
        let mut c = tls.server()?;
        c.alpn_protocols = vec![zmux_webtransport::ALPN.as_bytes().to_vec()];
        c.max_early_data_size = 0;
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(c).map_err(value_err)?;
        let mut sc = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        zmux_quinn::track_server_early_data(&mut sc);
        sc.transport_config(Arc::new(opts.transport_config()));
        let l = self.inner.clone();
        let tasks = self.spawner();
        future_into_py(py, async move {
            let addr = resolve(&addr).await?;
            let ep = quinn::Endpoint::server(sc, addr).map_err(io_err)?;
            let local = host_port(ep.local_addr().map_err(io_err)?);
            tasks(zmux_webtransport::serve(l, ep, opts));
            Ok(local)
        })
    }
    /// QUIC; with `zero_rtt`, 0-RTT data is accepted when the listener's
    /// `config.security.early_data.carrier_early_data` allows it. With
    /// `plain_qmux_resumption` as well, the 0-RTT data accepted is bound to a
    /// plain-qmux resumption context (the host's assertion: set it only for a
    /// context shared with plain-qmux peers alone), so such a peer's
    /// early STREAM frames are processed; without it every application frame
    /// of 0-RTT data closes the session with `PROTOCOL_VIOLATION`.
    /// With the listener's `admission`, a connection reaches the listener
    /// only once the first bytes of its first stream are admitted; it
    /// excludes `zero_rtt`.
    #[pyo3(signature = (host, port, *, tls, lanes=zmux_quinn::LaneWindows::default().lanes, zero_rtt=false, plain_qmux_resumption=false))]
    fn serve_quic<'p>(
        &self,
        py: Python<'p>,
        host: Host,
        #[pyo3(from_py_with = ranged)] port: u16,
        tls: PyRef<'_, TlsConfig>,
        #[pyo3(from_py_with = ranged)] lanes: u32,
        zero_rtt: bool,
        plain_qmux_resumption: bool,
    ) -> PyResult<Bound<'p, PyAny>> {
        self.bind(py);
        let addr = hostport(&host, port);
        if plain_qmux_resumption && !zero_rtt {
            return Err(PyValueError::new_err(
                "plain_qmux_resumption requires zero_rtt",
            ));
        }
        if zero_rtt && self.inner.adapter().admission().is_some() {
            return Err(PyValueError::new_err(
                "zero_rtt and admission are mutually exclusive",
            ));
        }
        let mut opts = quic_options(lanes);
        if zero_rtt {
            opts = opts.with_zero_rtt(zmux_quinn::ParameterMemory::new());
        }
        if plain_qmux_resumption {
            opts = opts.with_plain_qmux_resumption();
        }
        let sc = zmux_quinn::server_config(tls.server_zmux()?, &opts)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        let l = self.inner.clone();
        let tasks = self.spawner();
        future_into_py(py, async move {
            let ep = quic_server_endpoint(&addr, sc).await?;
            let local = host_port(ep.local_addr().map_err(io_err)?);
            tasks(zmux_quinn::serve(l, ep, opts));
            Ok(local)
        })
    }

    /// Hands over a carrier accepted by the application (for example
    /// `pipe_pair()`): `peer` is its directly connected peer and `source`
    /// the client the application resolved (both `(host, port)`; unset, the
    /// source is the peer, and the peer `127.0.0.1:0`). It takes a source
    /// slot and goes through the listener's admission, joins and
    /// resumptions too. Ownership transfers on entry. Completion reports setup;
    /// cancellation after handoff leaves the carrier with its session.
    #[pyo3(signature = (*args, **kwargs), text_signature = "($self, pipe, *, peer=None, source=None)")]
    fn handle_pipe<'p>(
        &self,
        py: Python<'p>,
        args: &Bound<'_, PyTuple>,
        kwargs: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<Bound<'p, PyAny>> {
        let keyword =
            |k| -> PyResult<_> { Ok(kwargs.map(|kw| kw.get_item(k)).transpose()?.flatten()) };
        let candidate = if args.is_empty() {
            keyword("pipe")?.ok_or_else(|| PyTypeError::new_err("handle_pipe requires a PipeIo"))?
        } else {
            args.get_item(0)?
        };
        let io = candidate.cast::<PipeIo>()?.get().take()?;
        if args.len() > 1 || (!args.is_empty() && keyword("pipe")?.is_some()) {
            return Err(PyTypeError::new_err("handle_pipe takes one pipe"));
        }
        if let Some(kw) = kwargs {
            for (key, _) in kw.iter() {
                if !matches!(
                    key.extract::<String>()?.as_str(),
                    "pipe" | "peer" | "source"
                ) {
                    return Err(PyTypeError::new_err("unexpected handle_pipe keyword"));
                }
            }
        }
        self.bind(py);
        let addr = |key| -> PyResult<Option<SocketAddr>> {
            keyword(key)?
                .filter(|obj| !obj.is_none())
                .map(|a| {
                    let (h, p) = a.extract::<(Host, u16)>()?;
                    h.parse::<std::net::IpAddr>()
                        .map(|ip| SocketAddr::new(ip, p))
                        .map_err(value_err)
                })
                .transpose()
        };
        let peer = addr("peer")?.unwrap_or((std::net::Ipv4Addr::LOCALHOST, 0).into());
        let (gate, setup) = self
            .inner
            .adapter()
            .cancellable_setup(io, peer, addr("source")?);
        rt::setup_future_into_py(
            py,
            async move {
                setup.await.map_err(|e| {
                    let err = raise("ConnectError", &e, false, None);
                    if let zmux::HandleError::Fallback(cause) = &e
                        && let Some(original) =
                            cause.0.get_ref().and_then(|e| e.downcast_ref::<PyErr>())
                    {
                        Python::attach(|py| err.set_cause(py, Some(original.clone_ref(py))));
                    }
                    err
                })
            },
            gate,
        )
    }

    /// The next established session; `ListenerClosedError` once closed.
    fn accept<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        self.bind(py);
        let l = self.inner.clone();
        returned_first(py, &self.returned, async move {
            l.accept().await.map(Session::new).ok_or_else(|| {
                raise_kind(
                    "ListenerClosedError",
                    "listener closed",
                    "ListenerClosed",
                    false,
                    None,
                )
            })
        })
    }

    /// Starts an irreversible drain and closes `accept`. New and queued
    /// sessions receive `ConnectionRefusedError` with `reason`. Accepted
    /// sessions shut down with `code` and `reason` while joins and
    /// resumptions remain available. The listener closes when they finish
    /// or when this call is cancelled.
    #[pyo3(signature = (code=0, reason=b"".to_vec()))]
    fn shutdown<'p>(
        &self,
        py: Python<'p>,
        #[pyo3(from_py_with = ranged)] code: u64,
        reason: Vec<u8>,
    ) -> PyResult<Bound<'p, PyAny>> {
        let l = self.inner.clone();
        let code = zmux::VarInt::from_u64(code).map_err(value_err)?;
        let tasks = self.tasks.clone();
        future_into_py(py, async move {
            struct StopServers<'a>(&'a StdMutex<Option<Vec<tokio::task::JoinHandle<()>>>>);
            impl Drop for StopServers<'_> {
                fn drop(&mut self) {
                    Listener::stop_servers(self.0);
                }
            }
            let _stop = StopServers(&tasks);
            l.shutdown(code, &reason).await.map_err(session_err)
        })
    }

    /// Refuses new sessions after authentication and recognition. Dialers
    /// receive `ConnectionRefusedError` with these bytes. Joins and
    /// resumptions continue, and this call does not wait.
    fn drain(&self, reason: &[u8]) {
        self.inner.drain(reason);
    }

    /// Resumes accepting new sessions unless shutdown has begun.
    fn undrain(&self) {
        self.inner.undrain();
    }

    /// Stops accepting carriers. Accepted sessions retain their attached I/O.
    fn close(&self) {
        self.inner.close();
        Listener::stop_servers(&self.tasks);
    }

    /// The admission's verdicts on the carriers it labelled, per label.
    fn variant_stats<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        let v = self.inner.variant_stats();
        let variant_stats = types(py)?.getattr("VariantStats")?;
        let of = |s: &zmux::VariantStats| {
            variant_stats.call1((s.accepted, s.fallback, s.stalled, s.closed, s.takeover))
        };
        let variants = PyDict::new(py);
        for (name, s) in &v.variants {
            variants.set_item(&**name, of(s)?)?;
        }
        types(py)?.getattr("AdmissionVariants")?.call1((variants,))
    }

    /// The limits in effect, as a `zmux.ListenerLimits`.
    #[getter]
    fn limits<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        let d = limits_dict(py, &self.inner.limits())?;
        types(py)?.getattr("ListenerLimits")?.call((), Some(&d))
    }

    /// Replaces the limits of a `zmux.ListenerLimits`.
    #[setter]
    fn set_limits(&self, limits: &Bound<'_, PyAny>) -> PyResult<()> {
        self.inner
            .set_limits(listener_limits(limits)?)
            .map_err(config_err)
    }

    /// What happened to the listener's carriers: counts since it was made.
    fn stats<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        let st = self.inner.stats();
        let d = PyDict::new(py);
        d.set_item("sessions", st.sessions)?;
        d.set_item("joins", st.joins)?;
        d.set_item("setup_failures", st.setup_failures)?;
        d.set_item("rejected", st.rejected)?;
        d.set_item("refused", st.refused)?;
        d.set_item("timed_out", st.timed_out)?;
        d.set_item("peak_pending", st.peak_pending)?;
        let a = &st.admission;
        let ad = PyDict::new(py);
        ad.set_item("accepted", a.accepted)?;
        ad.set_item("fallback", a.fallback)?;
        ad.set_item("takeover", a.takeover)?;
        ad.set_item("stalled", a.stalled)?;
        ad.set_item("closed", a.closed)?;
        ad.set_item("stall_overflow", a.stall_overflow)?;
        ad.set_item("too_large", a.too_large)?;
        ad.set_item("peek_timed_out", a.peek_timed_out)?;
        ad.set_item("handshake_failed", a.handshake_failed)?;
        d.set_item(
            "admission",
            types(py)?.getattr("AdmissionStats")?.call((), Some(&ad))?,
        )?;
        types(py)?.getattr("ListenerStats")?.call((), Some(&d))
    }

    fn __aenter__(slf: Bound<'_, Self>) -> rt::Ready {
        slf.get().bind(slf.py());
        rt::ready(slf.into_any().unbind())
    }
    #[pyo3(signature = (_exc_type, _exc, _tb, /))]
    fn __aexit__<'p>(
        &self,
        py: Python<'p>,
        _exc_type: Bound<'p, PyAny>,
        _exc: Bound<'p, PyAny>,
        _tb: Bound<'p, PyAny>,
    ) -> PyResult<Bound<'p, PyAny>> {
        self.close();
        future_into_py(py, async move { Ok(false) })
    }
    fn __aiter__(slf: Bound<'_, Self>) -> Bound<'_, Self> {
        slf
    }
    fn __anext__<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        let l = self.inner.clone();
        returned_first(py, &self.returned, async move {
            l.accept()
                .await
                .map(Session::new)
                .ok_or_else(|| PyStopAsyncIteration::new_err(()))
        })
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.inner.close();
        Listener::stop_servers(&self.tasks);
    }
}

#[pymodule(name = "_zmux", gil_used = false)]
fn init_module(m: &Bound<'_, PyModule>) -> PyResult<()> {
    rt::register(m)?;
    #[cfg(feature = "footprint")]
    m.add("_footprint_release", !cfg!(debug_assertions))?;
    #[cfg(feature = "footprint")]
    m.add_function(wrap_pyfunction!(footprint::pair, m)?)?;
    #[cfg(feature = "footprint")]
    m.add_function(wrap_pyfunction!(footprint::native_large_blocks, m)?)?;
    #[cfg(feature = "footprint")]
    m.add_function(wrap_pyfunction!(footprint::native_pool_bytes, m)?)?;
    #[cfg(feature = "footprint")]
    m.add_function(wrap_pyfunction!(footprint::native_live_bytes, m)?)?;
    #[cfg(feature = "footprint")]
    m.add_function(wrap_pyfunction!(footprint::native_peak_bytes, m)?)?;
    m.add_class::<MemoryBudget>()?;
    m.add_class::<write::WriteBatch>()?;
    #[cfg(feature = "test-hooks")]
    m.add_class::<write::TestChunkGrant>()?;
    m.add_class::<Config>()?;
    m.add_function(wrap_pyfunction!(config_defaults, m)?)?;
    m.add_function(wrap_pyfunction!(check_epoch_policy, m)?)?;
    m.add_function(wrap_pyfunction!(pipe_option_defaults, m)?)?;
    m.add_function(wrap_pyfunction!(check_pipe_option_sentinels, m)?)?;
    m.add_function(wrap_pyfunction!(check_quality_band, m)?)?;
    #[cfg(feature = "test-hooks")]
    m.add_function(wrap_pyfunction!(panic_future, m)?)?;
    #[cfg(feature = "test-hooks")]
    m.add_function(wrap_pyfunction!(error_data, m)?)?;
    m.add_class::<shaping::ShapingBundle>()?;
    m.add_class::<shaping::InstalledShaper>()?;
    m.add_class::<TlsConfig>()?;
    m.add_class::<PipeIo>()?;
    m.add_class::<UnsentCount>()?;
    m.add_class::<PipeEnd>()?;
    m.add_class::<Security>()?;
    m.add_class::<SessionInfo>()?;
    m.add_class::<Observation>()?;
    m.add_class::<Membership>()?;
    m.add_class::<Tuning>()?;
    m.add_class::<Shaping>()?;
    m.add_class::<Session>()?;
    m.add_class::<Pipe>()?;
    m.add_class::<SendStream>()?;
    m.add_class::<RecvStream>()?;
    m.add_class::<Chunk>()?;
    helpers::register(m)?;
    splice::register(m)?;
    m.add_class::<physical::PhysicalLedger>()?;
    packet::register(m)?;
    m.add_class::<Listener>()?;
    m.add_class::<ReplayFilter>()?;
    m.add_function(wrap_pyfunction!(classify_first_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(join_prefix, m)?)?;
    m.add_function(wrap_pyfunction!(join_ready, m)?)?;
    m.add_function(wrap_pyfunction!(listener_defaults, m)?)?;
    m.add_class::<Http2Connection>()?;
    m.add_class::<Http3Connection>()?;
    m.add_class::<ExchangeOptions>()?;
    admission::register(m)?;
    prefix::register(m)?;
    takeover::register(m)?;
    layer::register(m)?;
    control::register(m)?;
    host::register(m)?;
    #[cfg(feature = "test-hooks")]
    matrix::register(m)?;
    m.add_class::<QuicClient>()?;
    m.add_class::<QuicConnection>()?;
    m.add_class::<QuicServer>()?;
    m.add_class::<QuicService>()?;
    m.add_class::<ZeroRtt>()?;
    m.add_class::<EventStream>()?;
    m.add_class::<DatagramStream>()?;

    m.add_function(wrap_pyfunction!(dial_webtransport, m)?)?;
    m.add_function(wrap_pyfunction!(pipe_pair, m)?)?;
    m.add_function(wrap_pyfunction!(set_datagram_source_generation, m)?)?;
    m.add_function(wrap_pyfunction!(dial_tcp, m)?)?;
    m.add_function(wrap_pyfunction!(dial_tls, m)?)?;

    m.add_function(wrap_pyfunction!(next_protos, m)?)?;
    m.add_function(wrap_pyfunction!(dial_websocket, m)?)?;
    m.add_function(wrap_pyfunction!(dial_streaming, m)?)?;
    m.add_function(wrap_pyfunction!(dial_split, m)?)?;

    choice::register(m)?;
    activation::register(m)?;
    seal::register(m)?;
    defaults(m)?;
    m.add_function(wrap_pyfunction!(dial_exchange, m)?)?;
    Ok(())
}

/// The library defaults, durations in seconds.
fn defaults(m: &Bound<'_, PyModule>) -> PyResult<()> {
    use zmux::__private::session as s;
    m.add(
        "DEFAULT_KEEP_ALIVE_PERIOD",
        s::DEFAULT_KEEP_ALIVE_PERIOD.as_secs_f64(),
    )?;
    m.add(
        "DEFAULT_MAX_IDLE_TIMEOUT",
        zmux::DEFAULT_MAX_IDLE_TIMEOUT.as_secs_f64(),
    )?;
    m.add("DEFAULT_MAX_LANES", zmux::DEFAULT_MAX_LANES.get())?;
    m.add("DEFAULT_PROBE_JITTER", s::DEFAULT_PROBE_JITTER)?;
    m.add(
        "DEFAULT_STANDBY_PROBE",
        s::DEFAULT_STANDBY_PROBE.as_secs_f64(),
    )?;
    m.add(
        "DEFAULT_MAX_RECORD_SIZE",
        zmux::__private::params::DEFAULT_MAX_RECORD_SIZE,
    )?;
    m.add("MAX_ADMISSION_MESSAGE", zmux::MAX_ADMISSION_MESSAGE)?;
    m.add(
        "DEFAULT_MIN_BACKOFF",
        zmux::DEFAULT_MIN_BACKOFF.as_secs_f64(),
    )?;
    m.add(
        "DEFAULT_CARRIER_CACHE_ENTRIES",
        zmux::control::DEFAULT_CARRIER_CACHE_ENTRIES.get(),
    )?;
    m.add(
        "DEFAULT_CARRIER_CACHE_IMPORT_BYTES",
        zmux::control::DEFAULT_CARRIER_CACHE_IMPORT_BYTES,
    )?;
    m.add(
        "DEFAULT_CARRIER_CACHE_IMPORT_ENTRIES",
        zmux::control::DEFAULT_CARRIER_CACHE_IMPORT_ENTRIES,
    )?;
    m.add(
        "DEFAULT_MAX_BACKOFF",
        zmux::DEFAULT_MAX_BACKOFF.as_secs_f64(),
    )?;
    m.add(
        "DEFAULT_JOIN_TIMEOUT",
        zmux::DEFAULT_JOIN_TIMEOUT.as_secs_f64(),
    )?;
    m.add("MAX_JOIN_TIMEOUT", zmux::MAX_JOIN_TIMEOUT.as_secs_f64())?;
    m.add(
        "DEFAULT_FIRST_RECORD_TIMEOUT",
        zmux::DEFAULT_FIRST_RECORD_TIMEOUT.as_secs_f64(),
    )?;
    m.add(
        "DEFAULT_SUSPECT_FLOOR",
        zmux::Liveness::default().suspect_floor.as_secs_f64(),
    )?;
    m.add("DEFAULT_BACKOFF_JITTER", zmux::DEFAULT_BACKOFF_JITTER)?;
    m.add("DEFAULT_LANES", zmux_quinn::LaneWindows::default().lanes)?;
    m.add("MAX_FIRST_BYTES", zmux::adapter::MAX_FIRST_BYTES)?;
    m.add(
        "DEFAULT_RECOVERY_RATIO",
        zmux::CapacityFloor::DEFAULT_RECOVERY_RATIO,
    )?;
    m.add(
        "DEFAULT_MIN_INTERVAL",
        zmux::QualityBand::DEFAULT_MIN_INTERVAL.as_secs_f64(),
    )?;
    m.add("DIAL_TIMEOUT", zmux::adapter::DIAL_TIMEOUT.as_secs_f64())?;
    m.add("MAX_STREAM_CREDIT", zmux::MAX_STREAM_CREDIT)?;
    m.add("PIPE_UNASSIGNED", zmux::PipeId::UNASSIGNED.get())?;
    m.add(
        "RESERVED_EXPORTER_PREFIX",
        zmux::adapter::RESERVED_EXPORTER_PREFIX,
    )?;
    m.add("MIN_MAX_LEN", zmux::shaping::MIN_MAX_LEN)?;
    m.add("DEFAULT_MAX_SLOTS", zmux_shaping::DEFAULT_MAX_SLOTS)?;
    m.add_function(wrap_pyfunction!(shaping::check_kind, m)?)?;
    m.add_function(wrap_pyfunction!(shaping::check_account, m)?)?;
    m.add_function(wrap_pyfunction!(shaping::check_require, m)?)?;
    m.add_function(wrap_pyfunction!(shaping::check_budget, m)?)?;
    m.add_function(wrap_pyfunction!(shaping::check_limits, m)?)?;
    m.add_function(wrap_pyfunction!(shaping::lightweight, m)?)?;
    m.add_function(wrap_pyfunction!(shaping::check_sources, m)?)?;
    m.add_function(wrap_pyfunction!(shaping::shaping_limits_from_json, m)?)?;
    Ok(())
}
fn schedule_direction(name: &str) -> PyResult<zmux::Direction> {
    match name {
        "send" | "out" => Ok(zmux::Direction::Send),
        "receive" | "in" => Ok(zmux::Direction::Receive),
        _ => Err(PyValueError::new_err("expected send or receive")),
    }
}
