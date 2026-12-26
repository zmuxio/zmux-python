//! Detached views of the core ledger and its pressure recipient.
use std::sync::{Arc, Mutex as StdMutex};

use pyo3::exceptions::PyTypeError;
use pyo3::prelude::*;
use pyo3::types::PyDict;

use super::{lock, ranged_opt, rt, types};

// The session and aggregate records have identical attribution fields.
// Read each field from the supplied cut, never via another live query.
macro_rules! attribution {
    ($d:ident, $cut:ident) => {
        $d.set_item("generation", $cut.generation)?;
        $d.set_item("committed", $cut.committed)?;
        $d.set_item("overflow", $cut.overflow)?;
        $d.set_item("net_releasable", $cut.net_releasable)?;
        $d.set_item("reserved_uncommitted", $cut.reserved_uncommitted)?;
        $d.set_item("preamble_unsent", $cut.preamble_unsent)?;
        $d.set_item("preamble_in_flight", $cut.preamble_in_flight)?;
        $d.set_item("flight_bytes", $cut.flight_bytes)?;
        $d.set_item("foreign", $cut.foreign)?;
        $d.set_item("capsule_backing", $cut.capsule_backing)?;
        $d.set_item("datagram_metadata", $cut.datagram_metadata)?;
        $d.set_item(
            "receive_descriptor_capacity",
            $cut.receive_descriptor_capacity,
        )?;
        $d.set_item("core_committed", $cut.core_committed)?;
        $d.set_item("carrier_committed", $cut.carrier_committed)?;
        $d.set_item("asyncio_committed", $cut.asyncio_committed)?;
        $d.set_item("asyncio_queued", $cut.asyncio_queued)?;
        $d.set_item("asyncio_flushing", $cut.asyncio_flushing)?;
        $d.set_item("live_unique_backing", $cut.live_unique_backing)?;
        $d.set_item(
            "unfulfilled_credit_reserve",
            $cut.unfulfilled_credit_reserve,
        )?;
        $d.set_item("metadata_reserve", $cut.metadata_reserve)?;
        $d.set_item(
            "unspent_progress_workspace",
            $cut.unspent_progress_workspace,
        )?;
        $d.set_item("loaned", $cut.loaned)?;
        $d.set_item("gap_pinned", $cut.gap_pinned)?;
        $d.set_item("workspace_in_use", $cut.workspace_in_use)?;
        $d.set_item("datagram_backing", $cut.datagram_backing)?;
        $d.set_item("carrier_backing", $cut.carrier_backing)?;
        $d.set_item("send_buffered", $cut.send_buffered)?;
        $d.set_item("retained", $cut.retained)?;
        $d.set_item("recv_buffered", $cut.recv_buffered)?;
        $d.set_item("outstanding_credit", $cut.outstanding_credit)?;
        $d.set_item("datagram_send_bytes", $cut.datagram_send_bytes)?;
        $d.set_item("datagram_receive_bytes", $cut.datagram_receive_bytes)?;
        $d.set_item("datagram_receive_entries", $cut.datagram_receive_entries)?;
    };
}

pub(super) fn session<'py>(
    py: Python<'py>,
    cut: &zmux::SessionMemory,
) -> PyResult<Bound<'py, PyAny>> {
    let d = PyDict::new(py);
    attribution!(d, cut);
    types(py)?.getattr("SessionMemory")?.call((), Some(&d))
}

/// A shared memory budget for listeners and standalone sessions.
/// The limit is in bytes. Pass `None` for unlimited memory.
#[pyclass(frozen, weakref, module = "zmux")]
pub(super) struct MemoryBudget(Arc<Slot>);

struct Slot {
    core: zmux::MemoryBudget,
    recipient: StdMutex<Option<Recipient>>,
}

struct Recipient {
    callback: Arc<Py<PyAny>>,
    lp: rt::LoopRef,
    _close: rt::OnClose,
}

impl Slot {
    fn clear(&self, only: Option<&std::sync::Weak<Py<PyAny>>>) {
        let mut slot = lock(&self.recipient);
        if let Some(id) = only
            && !slot
                .as_ref()
                .is_some_and(|r| id.ptr_eq(&Arc::downgrade(&r.callback)))
        {
            return;
        }
        let old = slot.take();
        self.core.on_pressure(None);
        drop(slot);
        drop(old);
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.clear(None);
    }
}

impl MemoryBudget {
    pub(super) fn wrap(core: zmux::MemoryBudget) -> Self {
        Self(Arc::new(Slot {
            core,
            recipient: StdMutex::default(),
        }))
    }

    pub(super) fn core(&self) -> &zmux::MemoryBudget {
        &self.0.core
    }
}

#[pymethods]
impl MemoryBudget {
    /// Creates an independent budget with the given byte limit.
    #[new]
    #[pyo3(signature = (limit))]
    fn new(#[pyo3(from_py_with = ranged_opt)] limit: Option<u64>) -> Self {
        Self::wrap(zmux::MemoryBudget::new(limit))
    }

    /// The current byte limit, or `None` when unlimited.
    fn limit(&self) -> Option<u64> {
        self.core().limit()
    }

    /// Changes the limit for every user of this budget. Below existing
    /// commitments nothing is taken back: open streams go on in the space
    /// their sessions hold, and new work waits or fails until there is room.
    #[pyo3(signature = (limit))]
    fn set_limit(&self, #[pyo3(from_py_with = ranged_opt)] limit: Option<u64>) {
        self.core().set_limit(limit);
    }

    /// Total committed bytes, including unused reservations.
    fn used(&self) -> u64 {
        self.core().used()
    }

    /// Whether the budget is under memory pressure.
    fn pressure(&self) -> bool {
        self.core().pressure()
    }

    /// One detached cut across the budget, including convenience writers.
    fn snapshot<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let cut = py.detach(|| self.core().snapshot());
        let d = PyDict::new(py);
        attribution!(d, cut);
        d.set_item("limit", cut.limit)?;
        d.set_item("pressure", cut.pressure)?;
        d.set_item("sequence", cut.sequence)?;
        d.set_item("pressure_coalesced", cut.pressure_coalesced)?;
        d.set_item("idle_cache", cut.idle_cache)?;
        types(py)?.getattr("MemorySnapshot")?.call((), Some(&d))
    }

    fn __traverse__(&self, visit: pyo3::PyVisit<'_>) -> Result<(), pyo3::PyTraverseError> {
        if let Some(r) = &*lock(&self.0.recipient) {
            visit.call(&*r.callback)?;
            r.lp.visit_context(&visit)?;
        }
        Ok(())
    }

    fn __clear__(&self) {
        self.0.clear(None);
    }

    /// Register callback(PressureEvent) on this loop. The core coalesces
    /// transitions while the callback runs. Pass None to unregister.
    #[pyo3(signature = (callback))]
    fn on_pressure(&self, py: Python<'_>, callback: Option<Py<PyAny>>) -> PyResult<()> {
        let Some(callback) = callback else {
            self.0.clear(None);
            return Ok(());
        };
        if !callback.bind(py).is_callable() {
            return Err(PyTypeError::new_err("callback must be callable or None"));
        }
        let lp = rt::LoopRef::running(py, "MemoryBudget.on_pressure")?;
        let runtime = rt::runtime()?;
        let callback = Arc::new(callback);
        let id = Arc::downgrade(&callback);
        let owner = Arc::downgrade(&self.0);
        let cancel_owner = owner.clone();
        let closing = id.clone();
        let close = lp.on_close(
            id.as_ptr() as usize,
            Box::new(move || {
                if let Some(slot) = owner.upgrade() {
                    slot.clear(Some(&closing));
                }
            }),
        );
        let recipient = Recipient {
            callback,
            lp: lp.clone(),
            _close: close,
        };
        // Keep only a weak identity in the core and in queued jobs. Check
        // it on the loop so unregister also invalidates an undelivered job.
        let hook = Arc::new(move |event: zmux::PressureEvent| {
            let target = id.clone();
            let cancelled = id.clone();
            let slot = cancel_owner.clone();
            // The dedicated delivery worker waits through the Python await.
            // This leaves the only pending snapshot in the core.
            let call = lp.settled(
                move |py| {
                    let Some(callback) = target.upgrade() else {
                        return Ok(py.None().into_bound(py));
                    };
                    let value = types(py)?.getattr("PressureEvent")?.call1((
                        event.sequence,
                        event.pressure,
                        event.used,
                        event.limit,
                    ))?;
                    callback.bind(py).call1((value,))
                },
                move |py, result| {
                    if let Err(e) = result {
                        if e.is_instance_of::<pyo3::exceptions::asyncio::CancelledError>(py) {
                            if let Some(slot) = slot.upgrade() {
                                slot.clear(Some(&cancelled));
                            }
                        } else {
                            e.write_unraisable(py, None);
                        }
                    }
                },
                || (),
            );
            runtime.block_on(async {
                tokio::select! {
                    () = call => (),
                    () = lp.closed() => (),
                }
            });
        });
        let mut slot = lock(&self.0.recipient);
        let old = slot.replace(recipient);
        self.core().on_pressure(Some(hook));
        drop(slot);
        drop(old);
        Ok(())
    }
}
