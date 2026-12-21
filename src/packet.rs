//! Packet streams: `zmux.helpers.PacketStream` and its halves, packets
//! carried over a bidirectional stream as stream datagrams or DATAGRAM
//! capsules.

use std::sync::{Arc, Mutex as StdMutex};

use bytes::Bytes;
use pyo3::exceptions::{PyStopAsyncIteration, PyValueError};
use pyo3::prelude::*;
use pyo3::pybacked::PyBackedBytes;
use pyo3::types::{PyBytes, PyDict};
use tokio::sync::Mutex;
use zmux::helpers as h;

use crate::helpers::lock;
use crate::ranged;
use crate::rt::{deferred, future_into_py, undoable_future_into_py};
use crate::{Part, RecvStream, Returned, SendStream, held, raise, typed, types};

/// `SendPolicy` by value.
pub(crate) fn policy_of(s: &str) -> PyResult<h::SendPolicy> {
    match s {
        "prefer_datagram" => Ok(h::SendPolicy::PreferDatagram),
        "stream_only" => Ok(h::SendPolicy::StreamOnly),
        "datagram_only" => Ok(h::SendPolicy::DatagramOnly),
        _ => Err(PyValueError::new_err(format!("unknown send policy {s:?}"))),
    }
}

/// The options of `policy` and `max_packet`.
pub(crate) fn options(policy: &str, max_packet: usize) -> PyResult<h::PacketOptions> {
    let mut o = h::PacketOptions::with_policy(policy_of(policy)?);
    o.max_packet = max_packet;
    Ok(o)
}

pub(super) fn datagram_err(e: zmux::PacketError) -> PyErr {
    match e {
        zmux::PacketError::TooLarge { max } => {
            crate::datagram_err(zmux::DatagramError::TooLarge { max })
        }
        other => packet_err(other),
    }
}

/// A packet operation's failure, classified by what happened.
fn packet_err(e: zmux::PacketError) -> PyErr {
    use zmux::PacketError as E;
    match e {
        E::ResourceExhausted => crate::write::budget_error(false),
        E::QueueOverflow => crate::datagram_err(zmux::DatagramError::Dropped(
            zmux::DatagramDrop::QueueOverflow,
        )),
        E::Closed => crate::stream_err(zmux::StreamError::ClosedLocally),
        E::Stream(s) => crate::stream_err(s),
        E::Datagram(d) => crate::datagram_err(d),
        E::TooLarge { max } => crate::rt::decorate(
            raise("PacketTooLargeError", &e, false, None),
            move |_, v| {
                let _ = v.setattr("max", max);
            },
        ),
        E::InvalidContext => raise("InvalidArgumentError", &e, false, None),
        E::NotNegotiated => raise("NotNegotiatedError", &e, false, None),
        E::Malformed => raise(
            "MalformedPacketError",
            &e,
            false,
            Some(zmux::ApplicationErrorCode::ZMUX_PACKET_ERROR.0),
        ),
        _ => raise("PacketError", &e, false, None),
    }
}

fn sent_obj(py: Python<'_>, s: h::Sent) -> Py<PyAny> {
    let name = match s {
        h::Sent::Datagram => "datagram",
        h::Sent::Capsule => "capsule",
        other => {
            return crate::helpers::snake(&crate::kind_of(&other))
                .into_pyobject(py)
                .unwrap()
                .into_any()
                .unbind();
        }
    };
    typed(py, "Sent", name.into()).unbind()
}

fn stats_obj(
    py: Python<'_>,
    s: h::PacketStats,
    other: Option<h::PacketStats>,
) -> PyResult<Py<PyAny>> {
    let d = PyDict::new(py);
    let other = other.unwrap_or_default();
    macro_rules! counters {
        ($($field:ident),+ $(,)?) => {
            $(d.set_item(stringify!($field), s.$field + other.$field)?;)+
        };
    }
    counters!(
        sent_datagrams,
        sent_capsules,
        dropped_too_large,
        dropped_limited,
        received_datagrams,
        received_capsules,
        skipped_capsules,
        queued_capsules,
        dropped_overflow,
        dropped_deadline,
        dropped_closed,
        pending_capsule_bytes,
    );
    Ok(types(py)?
        .getattr("PacketStats")?
        .call((), Some(&d))?
        .unbind())
}

/// A half and the counters it had when its last operation completed, read
/// while another operation holds it.
struct Half<T> {
    part: Part<T>,
    last: Arc<StdMutex<h::PacketStats>>,
}

impl<T> Clone for Half<T> {
    fn clone(&self) -> Self {
        Half {
            part: self.part.clone(),
            last: self.last.clone(),
        }
    }
}

trait Counted {
    fn counters(&self) -> h::PacketStats;
}

impl Counted for h::PacketSender {
    fn counters(&self) -> h::PacketStats {
        self.stats()
    }
}

impl Counted for h::PacketReceiver {
    fn counters(&self) -> h::PacketStats {
        self.stats()
    }
}

impl<T: Counted> Half<T> {
    fn new(v: T) -> Self {
        Half {
            last: Arc::new(StdMutex::new(v.counters())),
            part: Arc::new(Mutex::new(Some(v))),
        }
    }

    fn stats(&self) -> h::PacketStats {
        let last = || *lock(&self.last);
        match self.part.try_lock() {
            Ok(g) => g.as_ref().map_or_else(last, Counted::counters),
            Err(_) => last(),
        }
    }

    fn record(&self, v: &T) {
        *lock(&self.last) = v.counters();
    }
}

/// The sending operations, shared by `PacketStream` and `PacketSender`.
fn send<'p>(
    py: Python<'p>,
    tx: &Half<h::PacketSender>,
    payload: PyBackedBytes,
    context: u64,
    options: zmux::DatagramSendOptions,
) -> PyResult<Bound<'p, PyAny>> {
    let tx = tx.clone();
    future_into_py(py, async move {
        let mut g = held(&tx.part).await?;
        let r = g
            .send_packet(context, Bytes::from_owner(payload), options)
            .await;
        tx.record(&g);
        drop(g);
        let s = r.map_err(packet_err)?;
        Ok(deferred(move |py| Ok(sent_obj(py, s))))
    })
}

/// The non-waiting send: `StreamBusyError` while a send or close of the
/// sender is in progress (the core's try write needs the sender itself).
fn try_send(
    py: Python<'_>,
    tx: &Half<h::PacketSender>,
    payload: PyBackedBytes,
    context: u64,
    options: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let options = crate::datagram::options(options)?;
    let mut g = crate::held_now(&tx.part)?;
    let r = g.try_send_packet(context, Bytes::from_owner(payload), options);
    tx.record(&g);
    drop(g);
    r.map(|s| sent_obj(py, s)).map_err(packet_err)
}

fn close<'p>(py: Python<'p>, tx: &Half<h::PacketSender>) -> PyResult<Bound<'p, PyAny>> {
    let tx = tx.clone();
    future_into_py(py, async move {
        let mut g = held(&tx.part).await?;
        let r = g.close().await;
        tx.record(&g);
        r.map_err(packet_err)
    })
}

/// The receiving half and the packets taken back from cancelled receives,
/// one queue for the stream and the receiver split from it.
#[derive(Clone)]
struct Rx {
    half: Half<h::PacketReceiver>,
    back: Arc<Returned<Py<PyAny>>>,
}

impl Rx {
    fn new(r: h::PacketReceiver) -> Self {
        Rx {
            half: Half::new(r),
            back: Arc::default(),
        }
    }

    /// The next packet, or `None` at the end; with `iter` the end is
    /// `StopAsyncIteration`. A packet whose awaiter was cancelled after it
    /// arrived is returned again by the next call.
    fn recv<'p>(&self, py: Python<'p>, iter: bool) -> PyResult<Bound<'p, PyAny>> {
        let rx = self.clone();
        let undo = self.back.undo(py)?;
        let (back, wake) = (self.back.queue(), self.back.woken());
        undoable_future_into_py(
            py,
            async move {
                let mut g = held(&rx.half.part).await?;
                let got = match crate::receive_returned_first(back, wake, g.receive_packet()).await
                {
                    crate::Next::Again(v) => Ok(v),
                    crate::Next::New(r) => {
                        rx.half.record(&g);
                        Err(r.map_err(packet_err)?)
                    }
                };
                drop(g);
                let v = deferred(move |py| match got {
                    // Taken back: the end too, when its awaiter was cancelled.
                    Ok(v) if iter && v.is_none(py) => Err(PyStopAsyncIteration::new_err(())),
                    Ok(v) => Ok(v),
                    Err(Some(p)) => Ok(types(py)?
                        .getattr("Packet")?
                        .call1((p.context, PyBytes::new(py, &p.payload)))?
                        .unbind()),
                    Err(None) if iter => Err(PyStopAsyncIteration::new_err(())),
                    Err(None) => Ok(py.None()),
                });
                Ok((v, ()))
            },
            undo,
        )
    }
}

/// A packet stream: packets over a bidirectional stream, as stream
/// datagrams or DATAGRAM capsules.
#[pyclass(frozen, module = "zmux")]
pub(crate) struct PacketStream {
    tx: Half<h::PacketSender>,
    rx: Rx,
}

impl From<h::PacketStream> for PacketStream {
    fn from(p: h::PacketStream) -> Self {
        let (s, r) = p.split();
        PacketStream {
            tx: Half::new(s),
            rx: Rx::new(r),
        }
    }
}

#[pymethods]
impl PacketStream {
    #[new]
    #[pyo3(signature = (send, recv, *, policy="prefer_datagram", max_packet=h::DEFAULT_MAX_PACKET))]
    fn new(
        send: &Bound<'_, SendStream>,
        recv: &Bound<'_, RecvStream>,
        policy: &str,
        #[pyo3(from_py_with = ranged)] max_packet: usize,
    ) -> PyResult<Self> {
        let opts = options(policy, max_packet)?;
        let (s, r) = crate::helpers::pair(send, recv)?;
        Ok(h::PacketStream::wrap(s, r, opts).into())
    }

    #[pyo3(signature = (payload, *, context=0))]
    /// Send one packet.
    fn send<'p>(
        &self,
        py: Python<'p>,
        payload: PyBackedBytes,
        #[pyo3(from_py_with = ranged)] context: u64,
    ) -> PyResult<Bound<'p, PyAny>> {
        send(
            py,
            &self.tx,
            payload,
            context,
            zmux::DatagramSendOptions::default(),
        )
    }

    /// Sends a packet with local datagram options. Cancellation may have written a capsule prefix.
    #[pyo3(signature = (payload, *, options, context=0))]
    fn send_with<'p>(
        &self,
        py: Python<'p>,
        payload: PyBackedBytes,
        options: &Bound<'_, PyAny>,
        #[pyo3(from_py_with = ranged)] context: u64,
    ) -> PyResult<Bound<'p, PyAny>> {
        send(
            py,
            &self.tx,
            payload,
            context,
            crate::datagram::options(Some(options))?,
        )
    }

    /// Sends a packet without waiting: as a datagram, as a capsule committed
    /// to the stream's send buffer, or queued behind earlier capsules.
    #[pyo3(signature = (payload, *, context=0, options=None))]
    fn try_send(
        &self,
        py: Python<'_>,
        payload: PyBackedBytes,
        #[pyo3(from_py_with = ranged)] context: u64,
        options: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        try_send(py, &self.tx, payload, context, options)
    }

    /// Receive the next packet.
    fn recv<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        self.rx.recv(py, false)
    }

    fn __aiter__(slf: Bound<'_, Self>) -> Bound<'_, Self> {
        slf
    }

    fn __anext__<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        self.rx.recv(py, true)
    }

    /// Finish sending packets.
    fn close<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        close(py, &self.tx)
    }

    /// Snapshot packet counters.
    fn stats(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        stats_obj(py, self.tx.stats(), Some(self.rx.half.stats()))
    }

    /// Transfer the two halves to independent handles.
    fn split(&self) -> PyResult<(PacketSender, PacketReceiver)> {
        let (s, r) = crate::take_parts(&self.tx.part, &self.rx.half.part, |_, _| Ok(()))?;
        // A receive started before the split can be returned after it.
        let rx = Rx {
            half: Half::new(r),
            back: self.rx.back.clone(),
        };
        Ok((PacketSender(Half::new(s)), PacketReceiver(rx)))
    }
}

/// The sending half of a packet stream.
#[pyclass(frozen, module = "zmux")]
pub(crate) struct PacketSender(Half<h::PacketSender>);

#[pymethods]
impl PacketSender {
    #[pyo3(signature = (payload, *, context=0))]
    /// Send one packet.
    fn send<'p>(
        &self,
        py: Python<'p>,
        payload: PyBackedBytes,
        #[pyo3(from_py_with = ranged)] context: u64,
    ) -> PyResult<Bound<'p, PyAny>> {
        send(
            py,
            &self.0,
            payload,
            context,
            zmux::DatagramSendOptions::default(),
        )
    }

    /// Sends a packet with local datagram options. Cancellation may have written a capsule prefix.
    #[pyo3(signature = (payload, *, options, context=0))]
    fn send_with<'p>(
        &self,
        py: Python<'p>,
        payload: PyBackedBytes,
        options: &Bound<'_, PyAny>,
        #[pyo3(from_py_with = ranged)] context: u64,
    ) -> PyResult<Bound<'p, PyAny>> {
        send(
            py,
            &self.0,
            payload,
            context,
            crate::datagram::options(Some(options))?,
        )
    }

    /// Sends a packet without waiting: as a datagram, as a capsule committed
    /// to the stream's send buffer, or queued behind earlier capsules.
    #[pyo3(signature = (payload, *, context=0, options=None))]
    fn try_send(
        &self,
        py: Python<'_>,
        payload: PyBackedBytes,
        #[pyo3(from_py_with = ranged)] context: u64,
        options: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        try_send(py, &self.0, payload, context, options)
    }

    /// Finish sending packets.
    fn close<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        close(py, &self.0)
    }

    /// Snapshot packet counters.
    fn stats(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        stats_obj(py, self.0.stats(), None)
    }
}

/// The receiving half of a packet stream.
#[pyclass(frozen, module = "zmux")]
pub(crate) struct PacketReceiver(Rx);

#[pymethods]
impl PacketReceiver {
    /// Receive the next packet.
    fn recv<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        self.0.recv(py, false)
    }

    fn __aiter__(slf: Bound<'_, Self>) -> Bound<'_, Self> {
        slf
    }

    fn __anext__<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        self.0.recv(py, true)
    }

    /// Snapshot packet counters.
    fn stats(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        stats_obj(py, self.0.half.stats(), None)
    }
}

pub(crate) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PacketStream>()?;
    m.add_class::<PacketSender>()?;
    m.add_class::<PacketReceiver>()?;
    Ok(())
}
