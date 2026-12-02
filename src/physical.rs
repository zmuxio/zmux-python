//! Python values and handles for host-supplied physical accounting.

use std::num::NonZeroU64;
use std::sync::{Mutex, PoisonError};

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyTuple};
use zmux::carrier as core;

use crate::{field_count, types, value_err};

fn leg(value: &Bound<'_, PyAny>) -> PyResult<core::PhysicalLegId> {
    Ok(core::PhysicalLegId {
        line: value.getattr("line")?.extract()?,
        leg: value.getattr("leg")?.extract()?,
        direction: match value.getattr("direction")?.extract::<&str>()? {
            "send" => core::PhysicalDirection::Send,
            "receive" => core::PhysicalDirection::Receive,
            _ => return Err(PyValueError::new_err("unknown physical direction")),
        },
    })
}

fn observer(value: &Bound<'_, PyAny>) -> PyResult<core::PhysicalObserver> {
    Ok(core::PhysicalObserver {
        name: value.getattr("name")?.extract()?,
        boundary: value.getattr("boundary")?.extract()?,
        scope: value.getattr("scope")?.extract()?,
        classes: value.getattr("classes")?.extract()?,
    })
}

fn counter(value: &Bound<'_, PyAny>) -> PyResult<core::PhysicalCounter> {
    let generation = field_count("generation", &value.getattr("generation")?)?;
    Ok(core::PhysicalCounter {
        at: crate::host::instant(value.py(), "at", value.getattr("at")?.extract()?)?,
        generation: NonZeroU64::new(generation)
            .ok_or_else(|| PyValueError::new_err("generation must be positive"))?,
        bytes: field_count("bytes", &value.getattr("bytes")?)?,
        from_zero: value.getattr("from_zero")?.extract()?,
        final_cut: value.getattr("final_cut")?.extract()?,
        missing_traffic: value.getattr("missing_traffic")?.extract()?,
    })
}

fn leg_obj(py: Python<'_>, id: core::PhysicalLegId) -> PyResult<Bound<'_, PyAny>> {
    let direction = match id.direction {
        core::PhysicalDirection::Send => "send",
        core::PhysicalDirection::Receive => "receive",
    };
    let kwargs = PyDict::new(py);
    kwargs.set_item("leg", id.leg)?;
    kwargs.set_item(
        "direction",
        types(py)?
            .getattr("PhysicalDirection")?
            .call1((direction,))?,
    )?;
    types(py)?
        .getattr("PhysicalLegId")?
        .call((id.line,), Some(&kwargs))
}

fn gap_obj(py: Python<'_>, gap: core::PhysicalGap) -> PyResult<Bound<'_, PyAny>> {
    use core::PhysicalGapReason as Reason;
    let (reason, traffic) = match gap.reason {
        Reason::Tail => ("tail", None),
        Reason::Head => ("head", None),
        Reason::CounterRegression => ("counter_regression", None),
        Reason::ObserverCut => ("observer_cut", None),
        Reason::Overflow => ("overflow", None),
        Reason::MissingTraffic(traffic) => ("missing_traffic", Some(traffic)),
    };
    let kwargs = PyDict::new(py);
    kwargs.set_item("leg", leg_obj(py, gap.leg)?)?;
    kwargs.set_item("generation", gap.generation.map(NonZeroU64::get))?;
    kwargs.set_item("observer", gap.observer)?;
    kwargs.set_item(
        "reason",
        types(py)?.getattr("PhysicalGapReason")?.call1((reason,))?,
    )?;
    kwargs.set_item("traffic", traffic)?;
    types(py)?.getattr("PhysicalGap")?.call((), Some(&kwargs))
}

/// Reconciles host-supplied cumulative counters per billed leg.
#[pyclass(frozen, module = "zmux")]
pub(crate) struct PhysicalLedger(Mutex<core::PhysicalLedger>);

#[pymethods]
impl PhysicalLedger {
    #[new]
    fn new(legs: Vec<Bound<'_, PyAny>>) -> PyResult<Self> {
        let legs = legs
            .into_iter()
            .map(|value| {
                let source = value.getattr("observer")?;
                Ok(core::PhysicalLegConfig {
                    id: leg(&value.getattr("id")?)?,
                    observer: (!source.is_none()).then(|| observer(&source)).transpose()?,
                })
            })
            .collect::<PyResult<Vec<_>>>()?;
        core::PhysicalLedger::new(&legs)
            .map(|ledger| Self(Mutex::new(ledger)))
            .map_err(value_err)
    }

    /// Commits a cumulative counter from the leg's nominated observer.
    #[pyo3(signature = (id, *, observer, counter))]
    fn observe(
        &self,
        id: &Bound<'_, PyAny>,
        observer: &str,
        counter: &Bound<'_, PyAny>,
    ) -> PyResult<()> {
        let id = leg(id)?;
        let counter = self::counter(counter)?;
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .observe(&id, observer, &counter)
            .map_err(value_err)
    }

    /// Nominates a new observer for the leg with its first counter.
    #[pyo3(signature = (id, *, observer, baseline))]
    fn replace_observer(
        &self,
        id: &Bound<'_, PyAny>,
        observer: &Bound<'_, PyAny>,
        baseline: &Bound<'_, PyAny>,
    ) -> PyResult<()> {
        let id = leg(id)?;
        let observer = self::observer(observer)?;
        let baseline = counter(baseline)?;
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .replace_observer(&id, &observer, &baseline)
            .map_err(value_err)
    }

    /// Seals the leg and records a tail gap if the last counter was not final.
    fn finish(&self, id: &Bound<'_, PyAny>) -> PyResult<()> {
        let id = leg(id)?;
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .finish(&id)
            .map_err(value_err)
    }

    /// Returns coverage for a single leg, or for all legs when omitted.
    #[pyo3(signature = (leg=None))]
    fn snapshot<'py>(
        &self,
        py: Python<'py>,
        leg: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let leg = leg.map(self::leg).transpose()?;
        let view = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .snapshot(leg.as_ref());
        let precision = match view.precision {
            core::PhysicalPrecision::Unavailable => "unavailable",
            core::PhysicalPrecision::LowerBound => "lower_bound",
            core::PhysicalPrecision::Exact => "exact",
        };
        let missing = view
            .missing_legs
            .into_iter()
            .map(|id| leg_obj(py, id))
            .collect::<PyResult<Vec<_>>>()?;
        let gaps = view
            .gaps
            .into_iter()
            .map(|gap| gap_obj(py, gap))
            .collect::<PyResult<Vec<_>>>()?;
        let kwargs = PyDict::new(py);
        kwargs.set_item(
            "precision",
            types(py)?
                .getattr("PhysicalPrecision")?
                .call1((precision,))?,
        )?;
        kwargs.set_item("scope", view.scope)?;
        kwargs.set_item("boundary", view.boundary)?;
        kwargs.set_item("known_bytes", view.known_bytes)?;
        kwargs.set_item("legs_counted", view.legs_counted)?;
        kwargs.set_item("missing_legs", PyTuple::new(py, missing)?)?;
        kwargs.set_item("gaps", PyTuple::new(py, gaps)?)?;
        kwargs.set_item("final_cut", view.final_cut)?;
        types(py)?
            .getattr("PhysicalCoverage")?
            .call((), Some(&kwargs))
    }
}
