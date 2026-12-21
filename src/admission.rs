//! Carrier admission and client credentials: `Admission`, given to a
//! `Listener`, decides at every entry, from a carrier's first bytes or
//! request header, whether the listener takes it (a Python decider,
//! synchronous or `async`, or prefix authentication); `PrefixAuth`, or any object with `prefix` and `header`
//! methods, as a client's credential for `dial_*`.

use std::sync::Arc;

use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyTuple};

use zmux::AdmissionVerdict as Verdict;

use crate::prefix::PrefixAuth;
use crate::ranged;
use crate::rt::LoopRef;
use crate::seconds;

/// The metadata of a carrier, as Python sees it: an owned copy, usable
/// for as long as Python keeps it.
#[pyclass(frozen, module = "zmux")]
pub(crate) struct CarrierInfo(pub(crate) zmux::CarrierInfo);

fn addr(a: Option<std::net::SocketAddr>) -> Option<(String, u16)> {
    a.map(crate::host_port)
}

#[pymethods]
impl CarrierInfo {
    /// The carrier's source, `(host, port)`: the client a trusted
    /// intermediary reports (port 0 when it reported none), or the peer.
    #[getter]
    fn source(&self) -> Option<(String, u16)> {
        addr(self.0.source)
    }
    /// The directly connected peer, `(host, port)`.
    #[getter]
    fn peer(&self) -> Option<(String, u16)> {
        addr(self.0.peer)
    }
    #[getter]
    /// Negotiated ALPN protocol, if known.
    fn alpn<'p>(&self, py: Python<'p>) -> Option<Bound<'p, PyBytes>> {
        self.0.alpn.as_deref().map(|a| PyBytes::new(py, a))
    }
    #[getter]
    /// TLS server name, if known.
    fn server_name(&self) -> Option<&str> {
        self.0.server_name.as_deref()
    }
    #[getter]
    /// Request headers for admission at the request head.
    fn headers<'p>(&self, py: Python<'p>) -> PyResult<Option<Vec<Bound<'p, PyTuple>>>> {
        let mut h: Vec<(String, Vec<u8>)> = Vec::new();
        self.0
            .for_each_header(|n, v| h.push((n.to_owned(), v.to_vec())));
        if self.0.request.is_none() && h.is_empty() {
            return Ok(None);
        }
        h.into_iter()
            .map(|(n, v)| (n, PyBytes::new(py, &v)).into_pyobject(py))
            .collect::<PyResult<_>>()
            .map(Some)
    }
    /// What of the carrier the decision is taken on: `AdmissionStage.HEAD`
    /// (an HTTP request head, no prefix) or `AdmissionStage.CARRIER`.
    #[getter]
    fn stage<'p>(&self, py: Python<'p>) -> Bound<'p, PyAny> {
        let name = match self.0.stage {
            zmux::AdmissionStage::Head => "head",
            _ => "carrier",
        };
        crate::typed(py, "AdmissionStage", name.to_owned())
    }
    /// The carrier's framing at `AdmissionStage.CARRIER` (`Framing.RECORDS`:
    /// the prefix is its first message).
    #[getter]
    fn framing<'p>(&self, py: Python<'p>) -> Bound<'p, PyAny> {
        crate::typed(py, "Framing", framing_name(self.0.framing).to_owned())
    }
    /// The carrier of an HTTP upgrade (WebSocket, WebTransport), on its head
    /// and on the decision a `DEFER` takes on the carrier.
    #[getter]
    fn upgrade(&self) -> bool {
        self.0.upgrade
    }
    /// `length` bytes of the exporter of the carrier's handshake for
    /// `label` and `context`, as it answers without waiting; `None`
    /// without one, or for a value it does not hold.
    #[pyo3(signature = (label, context=b"".to_vec(), length=32))]
    fn export<'p>(
        &self,
        py: Python<'p>,
        label: &str,
        context: Vec<u8>,
        #[pyo3(from_py_with = ranged)] length: usize,
    ) -> Option<Bound<'p, PyBytes>> {
        let value = self.0.export(label, &context, length)?;
        Some(PyBytes::new(py, &value))
    }
    fn __repr__(&self) -> String {
        let stage = if self.0.is_head() { "head" } else { "carrier" };
        format!(
            "CarrierInfo(source={:?}, peer={:?}, server_name={:?}, stage={stage}, framing={}, upgrade={})",
            addr(self.0.source),
            addr(self.0.peer),
            self.0.server_name.as_deref(),
            framing_name(self.0.framing),
            self.0.upgrade
        )
    }
}

pub(crate) fn framing_name(f: zmux::adapter::Framing) -> &'static str {
    match f {
        zmux::adapter::Framing::Records => "records",
        zmux::adapter::Framing::ByteStream => "byte_stream",
    }
}

/// An admission decision for `serve_*`.
#[pyclass(frozen, module = "zmux")]
pub(crate) struct AdmissionVerdict(Verdict);

fn host_value(v: &zmux::AdmittedValue) -> Option<&Py<PyAny>> {
    v.downcast_ref::<Py<PyAny>>()
}

/// The Python object of an admission's value (`AdmittedValue`): the one a
/// decider gave `AdmissionVerdict.accept`, `None` without one.
pub(crate) fn admitted_obj(py: Python<'_>, v: Option<&zmux::AdmittedValue>) -> Option<Py<PyAny>> {
    v.and_then(host_value).map(|o| o.clone_ref(py))
}

impl AdmissionVerdict {
    fn with_value(verdict: Verdict, value: Option<Py<PyAny>>) -> Self {
        Self(match value {
            Some(v) => verdict.with_value(Arc::new(v)),
            None => verdict,
        })
    }
}

#[pymethods]
impl AdmissionVerdict {
    /// Takes the carrier with the first `skip` prefix bytes removed;
    /// `value`, any object, is the carrier's admitted value
    /// (`Session.admitted`, `Pipe.admitted`, `PipeHint.admitted`).
    #[staticmethod]
    #[pyo3(signature = (skip=0, value=None))]
    fn accept(#[pyo3(from_py_with = ranged)] skip: usize, value: Option<Py<PyAny>>) -> Self {
        Self::with_value(Verdict::accept(skip), value)
    }
    /// Hands the carrier to the listener's fallback, what was read
    /// replayed; `value`, any object, is the host's routing of it
    /// (`Takeover.value`).
    #[staticmethod]
    #[pyo3(signature = (value=None))]
    fn fallback(value: Option<Py<PyAny>>) -> Self {
        Self::with_value(Verdict::fallback(), value)
    }
    #[classattr]
    #[allow(non_snake_case)]
    fn STALL() -> AdmissionVerdict {
        AdmissionVerdict(Verdict::Stall)
    }
    #[classattr]
    #[allow(non_snake_case)]
    fn CLOSE() -> AdmissionVerdict {
        AdmissionVerdict(Verdict::Close)
    }
    /// On the head of an HTTP upgrade (`CarrierInfo.upgrade`): completes the
    /// upgrade and decides again on the carrier's first message or bytes.
    #[classattr]
    #[allow(non_snake_case)]
    fn DEFER() -> AdmissionVerdict {
        AdmissionVerdict(Verdict::Defer)
    }
    /// Hands the accepted carrier to the byte-stream target, or stalls without one.
    #[staticmethod]
    #[pyo3(signature = (value=None))]
    fn takeover(value: Option<Py<PyAny>>) -> Self {
        Self::with_value(Verdict::takeover(), value)
    }

    /// Waits for a longer prefix before deciding again.

    #[staticmethod]
    fn more(#[pyo3(from_py_with = ranged)] need: usize) -> Self {
        AdmissionVerdict(Verdict::More { need })
    }
    /// A `Decision` of this verdict with the carrier's label `variant`.
    fn labelled(slf: Py<Self>, variant: String) -> Decision {
        Decision {
            verdict: slf,
            variant: Some(variant),
        }
    }
    /// The total prefix a `more` asks for; `None` for another verdict.
    #[getter]
    fn need(&self) -> Option<usize> {
        match self.0 {
            Verdict::More { need } => Some(need),
            _ => None,
        }
    }
    /// The prefix bytes an accept removes; `None` for another verdict.
    #[getter]
    fn skip(&self) -> Option<usize> {
        match self.0 {
            Verdict::Accept { skip, .. } => Some(skip),
            _ => None,
        }
    }
    /// An accept's or a fallback's value.
    #[getter]
    fn value(&self, py: Python<'_>) -> Option<Py<PyAny>> {
        match &self.0 {
            Verdict::Accept { value, .. }
            | Verdict::Fallback { value }
            | Verdict::Takeover { value } => admitted_obj(py, value.as_ref()),
            _ => None,
        }
    }
    fn __eq__(&self, py: Python<'_>, other: &Bound<'_, PyAny>) -> PyResult<bool> {
        let Ok(o) = other.cast::<AdmissionVerdict>() else {
            return Ok(false);
        };
        Ok(match (&self.0, &o.get().0) {
            (Verdict::Accept { skip: a, value: x }, Verdict::Accept { skip: b, value: y }) => {
                a == b
                    && same(
                        py,
                        x.as_ref().and_then(host_value),
                        y.as_ref().and_then(host_value),
                    )?
            }
            (Verdict::Fallback { value: x }, Verdict::Fallback { value: y })
            | (Verdict::Takeover { value: x }, Verdict::Takeover { value: y }) => same(
                py,
                x.as_ref().and_then(host_value),
                y.as_ref().and_then(host_value),
            )?,
            (Verdict::Stall, Verdict::Stall)
            | (Verdict::Close, Verdict::Close)
            | (Verdict::Defer, Verdict::Defer) => true,
            (Verdict::More { need: a }, Verdict::More { need: b }) => a == b,
            _ => false,
        })
    }
    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        Ok(match &self.0 {
            Verdict::Accept { skip, value: None } => format!("AdmissionVerdict.accept({skip})"),
            Verdict::Accept {
                skip,
                value: Some(v),
            } => format!(
                "AdmissionVerdict.accept({skip}, value={})",
                host_value(v)
                    .expect("Python admission value")
                    .bind(py)
                    .repr()?
            ),
            Verdict::Fallback { value: None } => "AdmissionVerdict.fallback()".into(),
            Verdict::Fallback { value: Some(v) } => {
                format!(
                    "AdmissionVerdict.fallback(value={})",
                    host_value(v)
                        .expect("Python admission value")
                        .bind(py)
                        .repr()?
                )
            }
            Verdict::Takeover { value: None } => "AdmissionVerdict.takeover()".into(),
            Verdict::Takeover { value: Some(v) } => {
                format!(
                    "AdmissionVerdict.takeover(value={})",
                    host_value(v)
                        .expect("Python admission value")
                        .bind(py)
                        .repr()?
                )
            }
            Verdict::Stall => "AdmissionVerdict.STALL".into(),
            Verdict::Close => "AdmissionVerdict.CLOSE".into(),
            Verdict::More { need } => format!("AdmissionVerdict.more({need})"),
            Verdict::Defer => "AdmissionVerdict.DEFER".into(),
            _ => format!("AdmissionVerdict({:?})", self.0),
        })
    }
}

/// Whether two optional values are equal.
fn same(py: Python<'_>, x: Option<&Py<PyAny>>, y: Option<&Py<PyAny>>) -> PyResult<bool> {
    match (x, y) {
        (None, None) => Ok(true),
        (Some(x), Some(y)) => x.bind(py).eq(y.bind(py)),
        _ => Ok(false),
    }
}

/// A decision on a carrier: its verdict and the host's label of the kind of
/// carrier.
#[pyclass(frozen, module = "zmux")]
pub(crate) struct Decision {
    verdict: Py<AdmissionVerdict>,
    variant: Option<String>,
}

#[pymethods]
impl Decision {
    /// `verdict`, labelled `variant`: the label counts the verdict in
    /// `Listener.variant_stats().variants` and, on an accept, becomes the carrier's
    /// variant. One of a few constants of the host, never derived from the
    /// peer's bytes.
    #[new]
    #[pyo3(signature = (verdict, *, variant=None))]
    fn new(verdict: Py<AdmissionVerdict>, variant: Option<String>) -> Self {
        Self { verdict, variant }
    }
    #[getter]
    /// The admission result.
    fn verdict(&self, py: Python<'_>) -> Py<AdmissionVerdict> {
        self.verdict.clone_ref(py)
    }
    #[getter]
    /// Selected transform name, if any.
    fn variant(&self) -> Option<&str> {
        self.variant.as_deref()
    }
    fn __eq__(&self, py: Python<'_>, other: &Bound<'_, PyAny>) -> PyResult<bool> {
        let Ok(o) = other.cast::<Decision>() else {
            return Ok(false);
        };
        let o = o.get();
        Ok(self.variant == o.variant && self.verdict.bind(py).eq(o.verdict.bind(py))?)
    }
    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        Ok(format!(
            "Decision({}, variant={:?})",
            self.verdict.bind(py).repr()?,
            self.variant
        ))
    }
}

/// The native decision of what a decider returned.
fn decision(v: &Bound<'_, PyAny>) -> PyResult<zmux::AdmissionDecision> {
    if let Ok(d) = v.cast::<Decision>() {
        let d = d.get();
        let verdict = d.verdict.get().0.clone();
        return Ok(match &d.variant {
            Some(l) => verdict.labelled(l.as_str()),
            None => verdict.into(),
        });
    }
    Ok(v.cast::<AdmissionVerdict>()?.get().0.clone().into())
}

/// A server's admission of new carriers, given to a `Listener`.
#[pyclass(frozen, module = "zmux")]
pub(crate) struct Admission {
    pub(crate) inner: zmux::Admission,
    /// The event loop for Python admission or ticket authority callbacks.
    lp: Option<LoopRef>,
}

/// An admission's peek timeout argument: `AUTO` (the default) draws it at
/// random, `None` sets none, a positive number of seconds fixes it.
pub(crate) enum PeekTimeout {
    Auto,
    Off,
    After(std::time::Duration),
}

fn peek_timeout_arg(v: &Bound<'_, PyAny>) -> PyResult<PeekTimeout> {
    if v.is_none() {
        return Ok(PeekTimeout::Off);
    }
    if crate::is_setting(v, "AUTO")? {
        return Ok(PeekTimeout::Auto);
    }
    let t = seconds("peek_timeout", v.extract()?)?;
    if t.is_zero() {
        return Err(PyValueError::new_err(
            "peek_timeout is positive, or None for no peek timeout",
        ));
    }
    Ok(PeekTimeout::After(t))
}

/// An admission's stall argument: `AUTO` (the default) draws the interval's
/// upper end at random, a `(min, max)` pair of seconds fixes it. A stall is
/// always bounded, so there is no `None`.
pub(crate) enum Stall {
    Auto,
    Within(std::time::Duration, std::time::Duration),
}

fn stall_arg(v: &Bound<'_, PyAny>) -> PyResult<Stall> {
    if crate::is_setting(v, "AUTO")? {
        return Ok(Stall::Auto);
    }
    if v.is_none() {
        return Err(PyTypeError::new_err(
            "stall is (min, max) seconds or zmux.AUTO; a stall is always bounded",
        ));
    }
    let (min, max): (f64, f64) = v.extract()?;
    let (min, max) = (seconds("stall", min)?, seconds("stall", max)?);
    if max.is_zero() || min > max {
        return Err(PyValueError::new_err(
            "stall is (min, max) with 0 <= min <= max and max positive",
        ));
    }
    Ok(Stall::Within(min, max))
}

impl Admission {
    fn with_times(
        mut a: zmux::Admission,
        lp: Option<LoopRef>,
        peek_timeout: PeekTimeout,
        stall: Stall,
        fallback_on_peek_timeout: bool,
    ) -> PyResult<Self> {
        a = a.with_fallback_on_peek_timeout(fallback_on_peek_timeout);
        a = match peek_timeout {
            PeekTimeout::Auto => a,
            PeekTimeout::Off => a.without_peek_timeout(),
            PeekTimeout::After(t) => a.with_peek_timeout(t),
        };
        if let Stall::Within(min, max) = stall {
            a = a.with_stall_interval(min, max);
        }
        Ok(Admission { inner: a, lp })
    }

    /// The admission for a listener, and the loop of its Python decider,
    /// which the listener binds at its first use unless it is bound.
    pub(crate) fn for_listener(&self) -> (zmux::Admission, Option<LoopRef>) {
        (self.inner.clone(), self.lp.clone())
    }
}

/// A decision written in Python: `decide(info, prefix)` returning a
/// `AdmissionVerdict` or `Decision`, or a coroutine resolving to one.
#[derive(Clone)]
struct PyDecide {
    decide: Arc<Py<PyAny>>,
    lp: LoopRef,
}

/// The decision of a decider's result; an exception or another value is
/// reported as unraisable and closes.
fn settle(
    py: Python<'_>,
    decide: &Py<PyAny>,
    r: PyResult<Bound<'_, PyAny>>,
) -> zmux::AdmissionDecision {
    r.and_then(|v| decision(&v)).unwrap_or_else(|e| {
        e.write_unraisable(py, Some(decide.bind(py)));
        zmux::AdmissionVerdict::Close.into()
    })
}

impl zmux::Decide for PyDecide {
    /// Asks the decider on its loop; the listener drops the answer's
    /// future when it gives the decision up, which cancels the call.
    fn decide(
        &self,
        info: zmux::CarrierInfo,
        prefix: &[u8],
    ) -> zmux::Decision<zmux::AdmissionDecision> {
        self.answer(info, prefix, None)
    }

    fn decide_with_worker(
        &self,
        info: zmux::CarrierInfo,
        prefix: &[u8],
        worker: &mut dyn FnMut() -> Box<dyn Send + Sync>,
    ) -> zmux::Decision<zmux::AdmissionDecision> {
        self.answer(info, prefix, Some(worker()))
    }
}

impl PyDecide {
    fn answer(
        &self,
        info: zmux::CarrierInfo,
        prefix: &[u8],
        worker: Option<Box<dyn Send + Sync>>,
    ) -> zmux::Decision<zmux::AdmissionDecision> {
        let lp = &self.lp;
        let prefix = prefix.to_vec();
        let (decide, settling) = (self.decide.clone(), self.decide.clone());
        zmux::Decision::later(lp.settled(
            move |py| {
                let view = Py::new(py, CarrierInfo(info))?;
                decide.bind(py).call1((view, PyBytes::new(py, &prefix)))
            },
            move |py, r| {
                let _worker = worker;
                settle(py, &settling, r)
            },
            || zmux::AdmissionVerdict::Close.into(),
        ))
    }
}

#[pymethods]
impl Admission {
    /// `decide(info, prefix)` returns an `AdmissionVerdict` or `Decision`, or is
    /// `async` and resolves to one within what remains of the peek timeout; cancelled
    /// (`CancelledError`) when that ends or the listener closes. It runs on
    /// the event loop running when the admission is made, else on that of
    /// the `Listener`'s creation.
    #[new]
    #[pyo3(signature = (decide, *, peek=0, max_peek=0, max_message=0, peek_timeout=PeekTimeout::Auto,
        stall=Stall::Auto, fallback_on_peek_timeout=false))]
    fn new(
        py: Python<'_>,
        decide: Py<PyAny>,
        #[pyo3(from_py_with = ranged)] peek: usize,
        #[pyo3(from_py_with = ranged)] max_peek: usize,
        #[pyo3(from_py_with = ranged)] max_message: usize,
        #[pyo3(from_py_with = peek_timeout_arg)] peek_timeout: PeekTimeout,
        #[pyo3(from_py_with = stall_arg)] stall: Stall,
        fallback_on_peek_timeout: bool,
    ) -> PyResult<Self> {
        let d = PyDecide {
            decide: Arc::new(decide),
            lp: LoopRef::lazy(py),
        };
        let a = zmux::Admission::with_decider(peek, d.clone())
            .with_max_peek(max_peek)
            .with_max_message(max_message);
        Self::with_times(a, Some(d.lp), peek_timeout, stall, fallback_on_peek_timeout)
    }

    /// Redeems a carrier's ticket through the given admission authority.
    #[staticmethod]
    #[pyo3(signature = (store, *, binding="bound", header=None, reject="close", max_skew=None,
        peek_timeout=PeekTimeout::Auto, stall=Stall::Auto, fallback_on_peek_timeout=false))]
    fn prefix_auth(
        store: Bound<'_, PyAny>,
        binding: &str,
        header: Option<String>,
        reject: &str,
        max_skew: Option<u32>,
        #[pyo3(from_py_with = peek_timeout_arg)] peek_timeout: PeekTimeout,
        #[pyo3(from_py_with = stall_arg)] stall: Stall,
        fallback_on_peek_timeout: bool,
    ) -> PyResult<Self> {
        let (a, lp) = crate::prefix::admission(store, binding, header, reject, max_skew)?;
        Self::with_times(a, lp, peek_timeout, stall, fallback_on_peek_timeout)
    }

    /// Verifies cleartext first-message fixture tickets at a fixed Unix time.
    #[cfg(feature = "test-hooks")]
    #[staticmethod]
    #[pyo3(name = "_fixture_first_message_ticket", signature = (store, *, unix_seconds))]
    fn fixture_first_message_ticket(store: &Bound<'_, PyAny>, unix_seconds: u64) -> PyResult<Self> {
        let admission = crate::prefix::fixture_admission(store, unix_seconds)?;
        Self::with_times(admission, None, PeekTimeout::Auto, Stall::Auto, false)
    }

    #[getter]
    /// Maximum prefix bytes inspected.
    fn peek(&self) -> usize {
        self.inner.peek()
    }
    /// The largest prefix of a byte stream `AdmissionVerdict.more` may ask
    /// for, at least `peek`.
    #[getter]
    fn max_peek(&self) -> usize {
        self.inner.max_peek()
    }
    /// The largest first message of a message-framed carrier decided on (a
    /// longer one is closed, counted in `too_large`).
    #[getter]
    fn max_message(&self) -> usize {
        self.inner.max_message()
    }
    /// Whether a carrier whose prefix does not arrive within the peek
    /// timeout goes to the fallback (with the bytes read replayed) instead
    /// of being closed.
    #[getter]
    fn fallback_on_peek_timeout(&self) -> bool {
        self.inner.fallback_on_peek_timeout()
    }
    /// Seconds, or `None` without a peek timeout.
    #[getter]
    fn peek_timeout(&self) -> Option<f64> {
        self.inner.peek_timeout().map(|t| t.as_secs_f64())
    }
    #[getter]
    /// Minimum and maximum stall duration in seconds.
    fn stall(&self) -> (f64, f64) {
        let (min, max) = self.inner.stall_interval();
        (min.as_secs_f64(), max.as_secs_f64())
    }
}

/// A credential implemented in Python: its `prefix(info)` and
/// `header(info)` methods, called with the GIL.
struct PyCarrierCredential(Py<PyAny>);

impl std::fmt::Debug for PyCarrierCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PyCarrierCredential(..)")
    }
}

impl PyCarrierCredential {
    /// `method(info)`, its result taken by `extract`. The Rust trait is
    /// synchronous and asked on the dialing task, so this enters Python
    /// from that thread, through the exit gate.
    fn call<T>(
        &self,
        method: &str,
        info: &zmux::CarrierInfo,
        extract: impl FnOnce(&Bound<'_, PyAny>) -> PyResult<T>,
    ) -> std::io::Result<T> {
        crate::rt::hook_or(Err(crate::rt::exiting()), |py| {
            let view = Py::new(py, CarrierInfo(info.clone()))?;
            let v = self.0.call_method1(py, method, (view,))?;
            extract(v.bind(py))
        })
        .map_err(std::io::Error::other)
    }
}

impl zmux::CarrierCredential for PyCarrierCredential {
    fn prefix(&self, info: &zmux::CarrierInfo) -> std::io::Result<Vec<u8>> {
        self.call("prefix", info, |v| v.extract::<Vec<u8>>())
    }
    fn header(&self, info: &zmux::CarrierInfo) -> std::io::Result<(String, String)> {
        self.call("header", info, |v| v.extract::<(String, String)>())
    }
}

/// A credential borrowed from an admitted capacity operation.
#[pyclass(frozen, module = "zmux._zmux")]
pub(crate) struct RequestCredential(pub(crate) Arc<dyn zmux::CarrierCredential>);

#[pymethods]
impl RequestCredential {
    /// Present this credential on a byte carrier.
    fn prefix<'p>(&self, py: Python<'p>, info: &CarrierInfo) -> PyResult<Bound<'p, PyBytes>> {
        Ok(PyBytes::new(
            py,
            &self.0.prefix(&info.0).map_err(crate::io_err)?,
        ))
    }
    /// Present this credential on a request head.
    fn header(&self, info: &CarrierInfo) -> PyResult<(String, String)> {
        self.0.header(&info.0).map_err(crate::io_err)
    }
}

/// The carrier credential of a `carrier_credential=` argument: a `PrefixAuth`, or an
/// object with `prefix` and `header` methods.
pub(crate) fn carrier_credential(
    obj: Option<Bound<'_, PyAny>>,
) -> PyResult<Option<Arc<dyn zmux::CarrierCredential>>> {
    let Some(obj) = obj else {
        return Ok(None);
    };
    if let Ok(c) = obj.cast::<RequestCredential>() {
        return Ok(Some(c.get().0.clone()));
    }
    if let Ok(p) = obj.cast::<PrefixAuth>() {
        return Ok(Some(Arc::new(p.get().inner.clone())));
    }
    if obj.hasattr("prefix")? && obj.hasattr("header")? {
        return Ok(Some(Arc::new(PyCarrierCredential(obj.unbind()))));
    }
    Err(PyValueError::new_err(
        "a carrier credential is a PrefixAuth or has prefix(info) and header(info) methods",
    ))
}

pub(crate) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<CarrierInfo>()?;
    m.add_class::<AdmissionVerdict>()?;
    m.add_class::<Decision>()?;
    m.add_class::<Admission>()?;
    Ok(())
}
