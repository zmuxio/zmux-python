//! The session controller and explicit capacity transactions.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroUsize;
use std::sync::Arc;

use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyTuple};

use crate::choice::{Candidate, CarrierCache};
use crate::host::{AccountingTicket, at, instant, pipe_ids};
use crate::rt::{LoopRef, deferred, future_into_py, unit_future_into_py};
use crate::{PipeIo, Session, field_count, field_opt_secs, field_secs, kind_of, monotonic, types};

fn nonzero(name: &str, value: usize) -> PyResult<NonZeroUsize> {
    NonZeroUsize::new(value)
        .ok_or_else(|| PyValueError::new_err(format!("{name}=0: set a positive integer")))
}

fn sequence<T>(
    value: &Bound<'_, PyAny>,
    convert: impl Fn(&Bound<'_, PyAny>) -> PyResult<T>,
) -> PyResult<Vec<T>> {
    value.try_iter()?.map(|item| convert(&item?)).collect()
}

fn tuple<'py, T>(
    py: Python<'py>,
    values: &[T],
    convert: impl Fn(&T) -> PyResult<Bound<'py, PyAny>>,
) -> PyResult<Bound<'py, PyTuple>> {
    PyTuple::new(
        py,
        values.iter().map(convert).collect::<PyResult<Vec<_>>>()?,
    )
}

fn directions(value: &Bound<'_, PyAny>) -> PyResult<zmux::Directions> {
    use zmux::Directions as D;
    match value.extract::<u8>()? {
        0 => Ok(D::NONE),
        1 => Ok(D::SEND),
        2 => Ok(D::RECEIVE),
        3 => Ok(D::BOTH),
        _ => Err(PyValueError::new_err("unknown direction bits")),
    }
}

fn directions_obj(py: Python<'_>, dirs: zmux::Directions) -> PyResult<Bound<'_, PyAny>> {
    let send = u8::from(dirs.contains(zmux::Directions::SEND));
    let recv = u8::from(dirs.contains(zmux::Directions::RECEIVE));
    types(py)?
        .getattr("Directions")?
        .call1((send | (recv << 1),))
}

fn count<T: for<'a, 'py> FromPyObject<'a, 'py>>(v: &Bound<'_, PyAny>, name: &str) -> PyResult<T> {
    field_count(name, &v.getattr(name)?)
}

fn preference(value: &Bound<'_, PyAny>) -> PyResult<Option<zmux::PathPreference>> {
    if value.is_none() {
        return Ok(None);
    }
    Ok(Some(zmux::PathPreference {
        tier: count(value, "tier")?,
        standby: value.getattr("standby")?.extract()?,
        weight: count(value, "weight")?,
    }))
}

fn target_of(value: &Bound<'_, PyAny>) -> PyResult<zmux::control::SessionTarget> {
    let groups = sequence(&value.getattr("groups")?, |g| {
        let quotas = sequence(&g.getattr("quotas")?, |q| {
            let candidates = sequence(&q.getattr("candidates")?, |p| {
                Ok(zmux::control::TargetCandidate {
                    id: p.getattr("id")?.extract::<&str>()?.into(),
                    send: preference(&p.getattr("send")?)?,
                    receive: preference(&p.getattr("receive")?)?,
                })
            })?;
            Ok(zmux::control::MemberQuota {
                id: q.getattr("id")?.extract()?,
                count: count(q, "count")?,
                directions: directions(&q.getattr("directions")?)?,
                candidates,
                affinity: affinity_of(&q.getattr("affinity")?)?,
                primary_percent: field_count("primary_percent", &q.getattr("primary_percent")?)?,
            })
        })?;
        let rotation = g.getattr("rotation")?;
        let send = rotation.getattr("send_bytes")?;
        let receive = rotation.getattr("receive_bytes")?;
        let batch = g.getattr("max_replace_batch")?;
        Ok(zmux::control::GroupTarget {
            max_replace_batch: crate::optional(&batch)
                .map(|v| nonzero("max_replace_batch", field_count("max_replace_batch", v)?))
                .transpose()?,
            id: g.getattr("id")?.extract()?,
            quotas,
            rotation: zmux::control::RotationPolicy {
                max_age: field_opt_secs("max_age", &rotation.getattr("max_age")?)?,
                send_bytes: (!send.is_none())
                    .then(|| field_count("send_bytes", &send))
                    .transpose()?,
                receive_bytes: (!receive.is_none())
                    .then(|| field_count("receive_bytes", &receive))
                    .transpose()?,
            },
        })
    })?;
    let replace = sequence(&value.getattr("replace")?, |r| {
        Ok(zmux::control::ReplaceIntent {
            id: r.getattr("id")?.extract()?,
            members: member_ids(&r.getattr("members")?)?,
            min_epoch: count(r, "min_epoch")?,
            avoid: sequence(&r.getattr("avoid")?, |a| {
                Ok(zmux::control::CandidateAvoidance {
                    candidate: a.getattr("candidate")?.extract::<String>()?.as_str().into(),
                    until: a
                        .getattr("until")?
                        .extract::<Option<f64>>()?
                        .map(|value| instant(a.py(), "until", value))
                        .transpose()?,
                })
            })?,
            observations: sequence(&r.getattr("observations")?, |e| {
                Ok(e.cast::<QualityReference>()?.get().0.clone())
            })?,
        })
    })?;
    Ok(zmux::control::SessionTarget {
        credential: crate::admission::carrier_credential(
            crate::optional(&value.getattr("credential")?).cloned(),
        )?,
        revision: count(value, "revision")?,
        groups,
        replace,
    })
}

fn eligibility_of(value: &Bound<'_, PyAny>) -> PyResult<zmux::control::EligibilityUpdate> {
    let positive = |name: &str| {
        std::num::NonZeroU64::new(count::<u64>(value, name)?)
            .ok_or_else(|| PyValueError::new_err(format!("{name}=0: set a positive integer")))
    };
    Ok(zmux::control::EligibilityUpdate {
        generation: positive("generation")?,
        sequence: positive("sequence")?,
        qualifications: sequence(&value.getattr("qualifications")?, |q| {
            let until = q
                .getattr("until")?
                .extract::<Option<f64>>()?
                .map(|v| instant(q.py(), "until", v))
                .transpose()?;
            let state = q.getattr("state")?;
            if !state.is_instance(&types(q.py())?.getattr("CandidateEligibility")?)? {
                return Err(PyTypeError::new_err(
                    "state must be a zmux.CandidateEligibility",
                ));
            }
            let state = match state.getattr("value")?.extract::<&str>()? {
                "unknown" | "healthy" if until.is_some() => {
                    return Err(PyValueError::new_err("only a degraded state takes until"));
                }
                "unknown" => zmux::control::CandidateEligibility::Unknown,
                "healthy" => zmux::control::CandidateEligibility::Healthy,
                "degraded" => zmux::control::CandidateEligibility::Degraded { until },
                _ => return Err(PyValueError::new_err("unknown candidate eligibility")),
            };
            let reference = q.getattr("reference")?;
            Ok(zmux::control::CandidateQualification {
                candidate: q.getattr("candidate")?.extract::<&str>()?.into(),
                direction: directions(&q.getattr("direction")?)?,
                state,
                reference: (!reference.is_none())
                    .then(|| {
                        reference
                            .cast::<QualityReference>()
                            .map(|r| r.get().0.clone())
                    })
                    .transpose()?,
            })
        })?,
    })
}

/// `None` leaves affinity off; an unset `return_hold` selects the default.
fn affinity_of(value: &Bound<'_, PyAny>) -> PyResult<Option<zmux::control::QuotaAffinity>> {
    if value.is_none() {
        return Ok(None);
    }
    let hold = value.getattr("return_hold")?;
    let return_hold = if hold.is_none() {
        None
    } else {
        let seconds = hold.getattr("seconds")?;
        Some(if seconds.is_none() {
            zmux::control::ReturnHold::Never
        } else {
            zmux::control::ReturnHold::After(field_secs("return_hold", &seconds)?)
        })
    };
    Ok(Some(zmux::control::QuotaAffinity { return_hold }))
}

fn claim_of(value: &Bound<'_, PyAny>) -> PyResult<zmux::control::MemberClaim> {
    Ok(zmux::control::MemberClaim::new(
        value.getattr("candidate")?.extract::<&str>()?,
        sequence(&value.getattr("pipes")?, |id| {
            field_count("pipe", id).map(zmux::PipeId::new)
        })?,
    )
    .with_keep(value.getattr("keep")?.extract()?))
}

/// The `claims` of a binding: any iterable of `MemberClaim`.
#[derive(Default)]
struct Claims(Vec<zmux::control::MemberClaim>);

impl<'py> FromPyObject<'_, 'py> for Claims {
    type Error = PyErr;

    fn extract(value: Borrowed<'_, 'py, PyAny>) -> PyResult<Self> {
        sequence(&value, claim_of).map(Self)
    }
}

fn member_ids(value: &Bound<'_, PyAny>) -> PyResult<Vec<zmux::MemberId>> {
    sequence(value, |id| field_count("member", id).map(zmux::MemberId))
}

fn limits_of(v: &Bound<'_, PyAny>) -> PyResult<zmux::CapacityLimits> {
    let mut limits = zmux::CapacityLimits::default();
    limits.steady_attachments = count(v, "steady_attachments")?;
    limits.join_headroom = count(v, "join_headroom")?;
    let carriers = v.getattr("local_carriers")?;
    limits.local_carriers = (!carriers.is_none())
        .then(|| nonzero("local_carriers", field_count("local_carriers", &carriers)?))
        .transpose()?;
    limits.pending_peer_joins = nonzero("pending_peer_joins", count(v, "pending_peer_joins")?)?;
    limits.recovery_burst = nonzero("recovery_burst", count(v, "recovery_burst")?)?;
    Ok(limits)
}

fn limits_obj(py: Python<'_>, l: zmux::CapacityLimits) -> PyResult<Bound<'_, PyAny>> {
    let args = PyDict::new(py);
    args.set_item("steady_attachments", l.steady_attachments)?;
    args.set_item("join_headroom", l.join_headroom)?;
    args.set_item("local_carriers", l.local_carriers.map(NonZeroUsize::get))?;
    args.set_item("pending_peer_joins", l.pending_peer_joins.get())?;
    args.set_item("recovery_burst", l.recovery_burst.get())?;
    types(py)?.getattr("CapacityLimits")?.call((), Some(&args))
}

pub(crate) fn policy_of(v: &Bound<'_, PyAny>, lp: &LoopRef) -> PyResult<zmux::SessionPolicy> {
    let mut policy = policy_fields(v, &v.getattr("limits")?, lp)?;
    policy.revoke_join_authorization = v.getattr("revoke_join_authorization")?.extract()?;
    Ok(policy)
}

pub(crate) fn policy_fields(
    v: &Bound<'_, PyAny>,
    limits: &Bound<'_, PyAny>,
    lp: &LoopRef,
) -> PyResult<zmux::SessionPolicy> {
    let mut policy = zmux::SessionPolicy::default();
    policy.revision = count(v, "revision")?;
    policy.limits = limits_of(limits)?;
    policy.stability.hold_for = field_secs("stability_hold", &v.getattr("stability_hold")?)?;
    if let Some(f) = crate::optional(&v.getattr("authorize_join")?) {
        policy.authorize_join = Some(crate::authorize_join(f.clone().unbind(), lp.clone()));
    }
    let routes = v.getattr("join_source_routes")?;
    if !routes.is_none() {
        policy.join_source_routes = Some(Arc::new(
            sequence(&routes, |r| r.extract::<&str>().map(Arc::from))?
                .into_iter()
                .collect::<BTreeSet<_>>(),
        ));
    }
    let exclusions = v.getattr("candidate_exclusions")?;
    if !exclusions.is_none() {
        let pairs = sequence(&exclusions, |rule| {
            let (id, dirs) = rule.extract::<(String, Bound<'_, PyAny>)>()?;
            let dirs = directions(&dirs)?;
            Ok((
                zmux::CandidateId::from(id.as_str()),
                zmux::DirectionExclusion {
                    send: dirs.contains(zmux::Directions::SEND),
                    receive: dirs.contains(zmux::Directions::RECEIVE),
                },
            ))
        })?;
        policy.candidate_exclusions = Some(Arc::new(pairs.into_iter().collect::<BTreeMap<_, _>>()));
    }
    Ok(policy)
}

pub(crate) fn policy_obj(py: Python<'_>, p: zmux::SessionPolicy) -> PyResult<Bound<'_, PyAny>> {
    let args = PyDict::new(py);
    args.set_item("revision", p.revision)?;
    args.set_item("limits", limits_obj(py, p.limits)?)?;
    args.set_item("stability_hold", p.stability.hold_for.as_secs_f64())?;
    if let Some(auth) = p
        .authorize_join
        .as_ref()
        .and_then(zmux::__private::authorizer_owner::<Py<PyAny>>)
    {
        args.set_item("authorize_join", auth)?;
    }
    if let Some(routes) = p.join_source_routes {
        args.set_item(
            "join_source_routes",
            PyTuple::new(py, routes.iter().map(AsRef::as_ref))?,
        )?;
    }
    if let Some(exclusions) = p.candidate_exclusions {
        let pairs = exclusions
            .iter()
            .map(|(id, d)| {
                Ok((
                    id.0.as_ref(),
                    types(py)?
                        .getattr("Directions")?
                        .call1((u8::from(d.send) | (u8::from(d.receive) << 1),))?,
                ))
            })
            .collect::<PyResult<Vec<_>>>()?;
        args.set_item("candidate_exclusions", PyTuple::new(py, pairs)?)?;
    }
    types(py)?.getattr("SessionPolicy")?.call((), Some(&args))
}
pub(crate) trait CapacityMembers {
    fn snapshots(&self) -> &[zmux::MemberSnapshot];
}

impl CapacityMembers for () {
    fn snapshots(&self) -> &[zmux::MemberSnapshot] {
        &[]
    }
}

impl CapacityMembers for Vec<zmux::MemberSnapshot> {
    fn snapshots(&self) -> &[zmux::MemberSnapshot] {
        self
    }
}

pub(crate) fn capacity_obj(
    py: Python<'_>,
    c: zmux::CapacitySnapshot<impl CapacityMembers>,
) -> PyResult<Bound<'_, PyAny>> {
    let args = PyDict::new(py);
    args.set_item("members", members_obj(py, c.members.snapshots())?)?;
    macro_rules! field {
        ($($name:ident),* $(,)?) => {$(args.set_item(stringify!($name), c.$name)?;)*};
    }
    field!(
        observed,
        reserved_attachments,
        policy_revision,
        auth_generation,
        protocol_envelope,
        local_carrier_limit,
        local_attachments,
        peer_attachments,
        pending_peer_joins,
        authorizing_peer_joins,
        local_carriers,
        held_attachments
    );
    args.set_item("peer_retry_at", at(py, c.peer_retry_at)?)?;
    args.set_item("limits", limits_obj(py, c.limits)?)?;
    args.set_item("required", directions_obj(py, c.required)?)?;
    args.set_item("covered", directions_obj(py, c.covered)?)?;
    args.set_item("stable", directions_obj(py, c.stable)?)?;
    types(py)?
        .getattr("CapacitySnapshot")?
        .call((), Some(&args))
}

pub(crate) fn members_obj<'py>(
    py: Python<'py>,
    values: &[zmux::MemberSnapshot],
) -> PyResult<Bound<'py, PyTuple>> {
    tuple(py, values, |m| {
        types(py)?.getattr("MemberSnapshot")?.call1((
            m.id.0,
            m.candidate.as_ref().map(|id| id.0.as_ref()),
            directions_obj(py, m.expected)?,
            PyTuple::new(py, pipe_ids(&m.pipes))?,
            directions_obj(py, m.covered)?,
            directions_obj(py, m.stable)?,
            m.complete,
            PyTuple::new(py, pipe_ids(&m.held))?,
            m.kept,
        ))
    })
}

fn attachment_of(v: &Bound<'_, PyAny>) -> PyResult<zmux::AttachmentSpec> {
    Ok(zmux::AttachmentSpec::new(
        directions(&v.getattr("directions")?)?,
        crate::pipe_options(Some(v.getattr("options")?))?,
    ))
}

fn attachments_obj<'py>(
    py: Python<'py>,
    values: &[zmux::AttachmentSpec],
) -> PyResult<Bound<'py, PyTuple>> {
    tuple(py, values, |a| {
        let args = PyDict::new(py);
        args.set_item("options", crate::options_obj(py, &a.options)?)?;
        types(py)?
            .getattr("AttachmentSpec")?
            .call((directions_obj(py, a.directions)?,), Some(&args))
    })
}

pub(crate) fn change_request(v: &Bound<'_, PyAny>) -> PyResult<zmux::ChangeRequest> {
    let add = sequence(&v.getattr("add")?, |m| {
        let name = m.getattr("candidate")?.extract::<Option<String>>()?;
        Ok(zmux::MemberSpec {
            candidate: name.as_deref().map(Into::into),
            attachments: sequence(&m.getattr("attachments")?, attachment_of)?,
        })
    })?;
    Ok(zmux::ChangeRequest {
        credential: crate::admission::carrier_credential(
            crate::optional(&v.getattr("credential")?).cloned(),
        )?,
        policy_revision: count(v, "policy_revision")?,
        observed: count(v, "observed")?,
        timeout: field_secs("timeout", &v.getattr("timeout")?)?,
        add,
        drain: member_ids(&v.getattr("drain")?)?,
        min_epoch: count(v, "min_epoch")?,
    })
}

fn attempt_cause(py: Python<'_>, cause: zmux::AttemptCause) -> PyResult<Bound<'_, PyAny>> {
    use zmux::AttemptCause as C;
    let value = match cause {
        C::Initial => "Initial",
        C::Manual => "Manual",
        C::Recovery => "Recovery",
        C::Target => "Target",
        C::Replace => "replace",
    };
    types(py)?.getattr("AttemptCause")?.call1((value,))
}

pub(crate) fn opener(f: Py<PyAny>, lp: LoopRef) -> zmux::CarrierOpener {
    let f = Arc::new(f);
    zmux::CarrierOpener::new(move |r: zmux::OpenRequest| {
        let f = f.clone();
        let call = lp.call(
            move |py| {
                let args = PyDict::new(py);
                args.set_item("attempt", r.attempt.0)?;
                args.set_item("cause", attempt_cause(py, r.cause)?)?;
                args.set_item("need", directions_obj(py, r.need)?)?;
                args.set_item("stage", kind_of(&r.stage))?;
                args.set_item("layout", attachments_obj(py, &r.layout)?)?;
                args.set_item("deadline", monotonic(py, r.deadline)?)?;
                args.set_item(
                    "credential",
                    r.credential.map(crate::admission::RequestCredential),
                )?;
                let request = types(py)?.getattr("OpenRequest")?.call((), Some(&args))?;
                f.call1(py, (request,)).map(|value| value.into_bound(py))
            },
            |value| sequence(value, |pipe| pipe.cast::<PipeIo>()?.get().take()),
        );
        async move { call.await.map_err(crate::py_io) }
    })
}

pub(crate) fn layout(value: &Bound<'_, PyAny>) -> PyResult<Vec<zmux::AttachmentSpec>> {
    sequence(value, attachment_of)
}

fn controller_error(e: zmux::control::ControllerError) -> PyErr {
    match e {
        zmux::control::ControllerError::Config(e) => crate::config_err(e),
        zmux::control::ControllerError::Bootstrap(e) => crate::rt::lazy_err(move |py| {
            let results = e
                .results
                .iter()
                .map(crate::choice::result_obj)
                .map(|convert| convert(py))
                .collect::<PyResult<Vec<_>>>();
            match results {
                Ok(results) => PyErr::from_type(
                    crate::err_type(py, "BootstrapError"),
                    (e.to_string(), results),
                ),
                Err(e) => e,
            }
        }),
        zmux::control::ControllerError::Pipe(e) => {
            crate::raise("SessionControllerError", &e, false, None)
        }
        zmux::control::ControllerError::Change(e) => {
            crate::raise("SessionControllerError", &e, false, None)
        }
        _ => crate::raise("SessionControllerError", &e, false, None),
    }
}

fn open_error(e: &std::io::Error) -> PyErr {
    if let Some(error) = e.get_ref().and_then(|inner| inner.downcast_ref::<PyErr>()) {
        return Python::attach(|py| error.clone_ref(py));
    }
    crate::raise_kind("ConnectError", e.to_string(), "Io", false, None)
}

fn attempt_result<'py>(py: Python<'py>, r: &zmux::AttemptResult) -> PyResult<Bound<'py, PyAny>> {
    types(py)?.getattr("AttemptResult")?.call1((
        r.id.0,
        r.generation,
        r.batch,
        kind_of(&r.reason),
        r.error.clone().map(|e| crate::pipe_err(e).into_value(py)),
        r.open_error
            .as_deref()
            .map(|e| open_error(e).into_value(py)),
        r.member.map(|id| id.0),
        PyTuple::new(py, pipe_ids(&r.pipes))?,
        PyTuple::new(py, r.tickets.iter().cloned().map(AccountingTicket))?,
    ))
}

/// An independently observable carrier opening and confirmation.
#[pyclass(frozen, module = "zmux")]
struct Attempt(zmux::Attempt);

#[pymethods]
impl Attempt {
    /// Reads the current attempt, including assigned and confirmed attachments.
    fn snapshot<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let s = self.0.snapshot();
        let batch = PyDict::new(py);
        batch.set_item("generation", s.generation)?;
        batch.set_item("batch", s.batch)?;
        types(py)?.getattr("AttemptSnapshot")?.call(
            (
                s.id.0,
                attempt_cause(py, s.cause)?,
                directions_obj(py, s.need)?,
                s.candidate.as_ref().map(|id| id.0.as_ref()),
                s.member.0,
                PyTuple::new(py, pipe_ids(&s.pipes))?,
                PyTuple::new(py, pipe_ids(&s.replied))?,
                PyTuple::new(py, pipe_ids(&s.confirmed))?,
                at(py, s.started)?,
                at(py, s.ended)?,
                s.result
                    .as_ref()
                    .map(|r| attempt_result(py, r))
                    .transpose()?,
            ),
            Some(&batch),
        )
    }

    /// Waits for the terminal result. Cancelling this wait leaves the attempt running.
    fn wait<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let attempt = self.0.clone();
        future_into_py(py, async move {
            let result = attempt.wait().await;
            Ok(deferred(
                move |py| Ok(attempt_result(py, &result)?.unbind()),
            ))
        })
    }

    /// Requests cancellation before ownership of the carriers has committed.
    fn cancel(&self) {
        self.0.cancel();
    }
}

/// An admitted batch of member additions and retirements.
#[pyclass(frozen, module = "zmux")]
pub(crate) struct CapacityChange(pub(crate) zmux::CapacityChange);

#[pymethods]
impl CapacityChange {
    /// Starts one reserved member's opener on the calling event loop.
    #[pyo3(signature = (index, *, open))]
    fn start_member(
        &self,
        py: Python<'_>,
        #[pyo3(from_py_with = crate::ranged)] index: usize,
        open: Py<PyAny>,
    ) -> PyResult<Attempt> {
        let lp = LoopRef::running(py, "start_member")?;
        let action = if let Ok(candidate) = open.bind(py).cast::<Candidate>() {
            candidate.get().0.opener().ok_or_else(|| {
                PyValueError::new_err("open: a claim-only candidate has no opener")
            })?
        } else {
            opener(open, lp)
        };
        self.0
            .start_member(index, action)
            .map(Attempt)
            .map_err(crate::change_error)
    }

    /// Commits confirmed additions and drains replaced members after the native checks.
    fn commit<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let result = self.0.commit().map_err(crate::change_error)?;
        types(py)?.getattr("ChangeResult")?.call1((
            PyTuple::new(py, result.draining.iter().map(|id| id.0))?,
            capacity_obj(py, result.capacity)?,
        ))
    }

    /// Cancels a batch that has not committed.
    fn cancel(&self) {
        self.0.cancel();
    }
}

/// One domain's carrier registrations, ranking and work bounds.
#[pyclass(frozen, module = "zmux.control")]
struct SessionController(zmux::control::SessionController);

#[pymethods]
impl SessionController {
    /// Registers candidates for this controller domain.
    #[new]
    #[pyo3(signature = (domain, *, candidates, choice="static", cache=None,
        concurrent_openers=None, attempt_timeout=None, clock_domain=None, upgrade_ratio=1.25))]
    fn new(
        domain: String,
        candidates: &Bound<'_, PyAny>,
        choice: &str,
        cache: Option<&CarrierCache>,
        #[pyo3(from_py_with = crate::ranged_opt)] concurrent_openers: Option<usize>,
        attempt_timeout: Option<f64>,
        clock_domain: Option<&crate::host::ClockDomain>,
        upgrade_ratio: f64,
    ) -> PyResult<Self> {
        let candidates = sequence(candidates, |c| Ok(c.cast::<Candidate>()?.get().0.clone()))?;
        let mut options = zmux::control::ControllerOptions::new(domain, candidates);
        options.upgrade_ratio = upgrade_ratio;
        options.choice = match choice {
            "static" => zmux::control::ChoicePolicy::Static,
            "d160" => zmux::control::ChoicePolicy::D160,
            _ => return Err(PyValueError::new_err("unknown controller choice policy")),
        };
        if let Some(cache) = cache {
            options.clock_domain = cache.0.clock_domain().clone();
            options.cache = Some(cache.0.clone());
        }
        if let Some(domain) = clock_domain {
            options.clock_domain = domain.0.clone();
        }
        if let Some(n) = concurrent_openers {
            options.limits.concurrent_openers = nonzero("concurrent_openers", n)?;
        }
        if let Some(timeout) = attempt_timeout {
            options.limits.attempt_timeout = crate::seconds("attempt_timeout", timeout)?;
        }
        zmux::control::SessionController::new(options)
            .map(Self)
            .map_err(controller_error)
    }

    /// Establishes a session. With an empty target, the control is None
    /// when the peer and client did not negotiate multipath.
    #[pyo3(signature = (target, *, config=None))]
    fn open<'py>(
        &self,
        py: Python<'py>,
        target: &Bound<'_, PyAny>,
        config: Option<Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let target = target_of(target)?;
        let config = crate::cfg(config)?;
        let controller = self.0.clone();
        future_into_py(py, async move {
            let (session, control) = controller
                .open((*config).clone(), target)
                .await
                .map_err(controller_error)?;
            Ok((Session::new(session), control.map(SessionControl)))
        })
    }

    /// Takes ownership of convergence on an established session. `claims`
    /// attributes pipes the controller did not open in the same step.
    #[pyo3(
        signature = (session, *, target, claims=Claims::default()),
        text_signature = "($self, session, *, target, claims=())"
    )]
    fn manage(
        &self,
        session: &Session,
        target: &Bound<'_, PyAny>,
        claims: Claims,
    ) -> PyResult<SessionControl> {
        self.0
            .manage(&session.0, target_of(target)?, &claims.0)
            .map(SessionControl)
            .map_err(controller_error)
    }

    /// Replaces the exact current binding while retaining the session.
    /// `claims` applies as in `manage`.
    #[pyo3(
        signature = (previous, *, target, claims=Claims::default()),
        text_signature = "($self, previous, *, target, claims=())"
    )]
    fn take_over(
        &self,
        previous: &SessionControl,
        target: &Bound<'_, PyAny>,
        claims: Claims,
    ) -> PyResult<SessionControl> {
        self.0
            .take_over(&previous.0, target_of(target)?, &claims.0)
            .map(SessionControl)
            .map_err(controller_error)
    }

    /// Moves registered candidates to new cache keys, for example after a
    /// network change: `keys` maps candidate identities to keys.
    fn rekey_candidates(&self, keys: BTreeMap<String, String>) -> PyResult<()> {
        self.0
            .rekey_candidates(
                keys.into_iter()
                    .map(|(id, key)| (zmux::CandidateId::from(id.as_str()), key))
                    .collect(),
            )
            .map_err(controller_error)
    }

    /// Requests shutdown of the controller and its bindings.
    fn close(&self) {
        self.0.close();
    }

    /// Waits until the controller and all of its bindings have stopped.
    fn done<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let controller = self.0.clone();
        unit_future_into_py(py, async move { controller.done().await })
    }
}

/// Control and progress for one managed session.
#[pyclass(frozen, module = "zmux.control")]
struct SessionControl(zmux::control::SessionControl);

/// An observation captured with the controller's member table.
#[pyclass(frozen, module = "zmux.control")]
struct ControllerPath {
    snapshot: Arc<zmux::control::ControllerSnapshot>,
    index: usize,
}

impl ControllerPath {
    fn path(&self) -> &zmux::PipeStats {
        &self.snapshot.paths[self.index]
    }
}

/// The original observation a replacement relies on.
#[pyclass(frozen, module = "zmux.control")]
struct QualityReference(zmux::control::QualityReference);

#[pymethods]
impl QualityReference {
    /// Original observation time in monotonic seconds.
    #[getter]
    fn sampled_at(&self, py: Python<'_>) -> PyResult<f64> {
        monotonic(py, self.0.sampled_at())
    }

    /// Exclusive expiration in monotonic seconds, if the measurement expires.
    #[getter]
    fn valid_until(&self, py: Python<'_>) -> PyResult<Option<f64>> {
        at(py, self.0.valid_until())
    }

    /// Whether this endpoint measured the value or the peer reported it.
    #[getter]
    fn source<'py>(&self, py: Python<'py>) -> Bound<'py, PyAny> {
        crate::typed(py, "QualitySource", kind_of(&self.0.source()))
    }

    /// The direction the value describes, from this endpoint.
    #[getter]
    fn direction<'py>(&self, py: Python<'py>) -> Bound<'py, PyAny> {
        crate::typed(py, "PipeHalf", kind_of(&self.0.direction()))
    }

    /// The measurement, named as `ControllerPath.quality_reference` takes it.
    #[getter]
    fn measurement(&self) -> &'static str {
        use zmux::control::QualityMeasurement as Q;
        match self.0.measurement() {
            Q::Health => "health",
            Q::CurrentRtt => "current_rtt",
            Q::BaselineRtt => "baseline_rtt",
            Q::Delivery => "delivery",
            Q::Loss(..) => "loss",
            Q::Load => "load",
            Q::QueueDelay(_) => "queue_delay",
            Q::PeerLoss(_) => "peer_loss",
        }
    }

    /// The inbound lane of a `queue_delay` reference, else `None`.
    #[getter]
    fn lane(&self) -> Option<u64> {
        match self.0.measurement() {
            zmux::control::QualityMeasurement::QueueDelay(lane) => Some(*lane),
            _ => None,
        }
    }
}

#[pymethods]
impl ControllerPath {
    /// The member that owns this attachment, if any.
    #[getter]
    fn member(&self) -> Option<u64> {
        self.snapshot
            .members
            .iter()
            .find(|member| member.pipes.contains(&self.path().pipe))
            .map(|member| member.id.0)
    }

    /// The captured statistics and directional health.
    #[getter]
    fn stats<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        crate::stats_dict(py, self.path())
    }

    /// Retains a measurement and its original validity for use in a
    /// replacement. A `queue_delay` names its inbound `lane`; `load`,
    /// `queue_delay` and `peer_loss` exist on the inbound direction only.
    #[pyo3(signature = (measurement="health", *, direction="Outbound", lane=None))]
    fn quality_reference(
        &self,
        measurement: &str,
        direction: &str,
        lane: Option<u64>,
    ) -> PyResult<QualityReference> {
        use zmux::control::QualityMeasurement as Q;
        let missing = || PyValueError::new_err("the path has no evidence for this measurement");
        let direction = match direction {
            "Outbound" => zmux::PipeHalf::Outbound,
            "Inbound" => zmux::PipeHalf::Inbound,
            _ => return Err(PyValueError::new_err("unknown pipe half")),
        };
        if lane.is_some() && measurement != "queue_delay" {
            return Err(PyValueError::new_err("only queue_delay takes a lane"));
        }
        let path = self.path();
        let measurement = match measurement {
            "health" => Q::Health,
            "current_rtt" => Q::CurrentRtt,
            "baseline_rtt" => Q::BaselineRtt,
            "delivery" => Q::Delivery,
            "loss" => {
                let sample = path.carrier_loss.as_ref().ok_or_else(missing)?;
                Q::Loss(sample.connection.clone(), sample.generation)
            }
            "load" => Q::Load,
            "queue_delay" => Q::QueueDelay(
                lane.ok_or_else(|| PyValueError::new_err("queue_delay needs the inbound lane"))?,
            ),
            "peer_loss" => {
                let sample = path
                    .receive_quality
                    .as_ref()
                    .and_then(|receive| receive.physical_loss.as_ref())
                    .ok_or_else(missing)?;
                Q::PeerLoss(sample.value.connection.clone())
            }
            _ => return Err(PyValueError::new_err("unknown quality measurement")),
        };
        self.snapshot
            .quality_reference(path.pipe, direction, measurement)
            .map(QualityReference)
            .ok_or_else(missing)
    }
}

fn controller_snapshot(
    py: Python<'_>,
    s: zmux::control::ControllerSnapshot,
) -> PyResult<Bound<'_, PyAny>> {
    let s = Arc::new(s);
    let paths = PyTuple::new(
        py,
        (0..s.paths.len()).map(|index| ControllerPath {
            snapshot: Arc::clone(&s),
            index,
        }),
    )?;
    let usage = PyDict::new(py);
    usage.set_item("host_calls_in_flight", s.host_calls_in_flight)?;
    usage.set_item("cleanup_in_flight", s.cleanup_in_flight)?;
    usage.set_item("domain_openers", s.domain_openers)?;
    usage.set_item("domain_cleanup", s.domain_cleanup)?;
    usage.set_item(
        "affinity",
        tuple(py, &s.affinity, |v| {
            types(py)?.getattr("QuotaAffinityView")?.call1((
                &v.group,
                &v.quota,
                v.anchor.as_ref().map(|id| id.0.as_ref()),
                v.return_candidate.as_ref().map(|id| id.0.as_ref()),
                at(py, v.return_eligible_at)?,
                v.blocked.map(zmux::control::ControllerBlock::name),
            ))
        })?,
    )?;
    usage.set_item(
        "replacements",
        tuple(py, &s.replacements, |r| {
            types(py)?.getattr("ReplacementState")?.call1((
                &r.intent,
                r.member.0,
                crate::helpers::snake(&kind_of(&r.outcome)),
                crate::helpers::snake(&kind_of(&r.reason)),
            ))
        })?,
    )?;
    usage.set_item(
        "roles",
        tuple(py, &s.roles, |r| {
            types(py)?.getattr("QuotaRoles")?.call1((
                &r.group,
                &r.quota,
                r.primary_percent,
                PyTuple::new(py, r.primary.iter().map(|id| id.0))?,
                PyTuple::new(py, r.standby.iter().map(|id| id.0))?,
            ))
        })?,
    )?;
    let switches = &s.affinity_switches;
    usage.set_item(
        "affinity_switches",
        types(py)?.getattr("AffinitySwitches")?.call1((
            switches.failover,
            switches.returned,
            switches.removed,
        ))?,
    )?;
    types(py)?.getattr("ControllerSnapshot")?.call(
        (
            s.generation,
            s.predecessor,
            s.revision,
            capacity_obj(py, s.capacity)?,
            members_obj(py, &s.members)?,
            paths,
            tuple(py, &s.deficits, |q| {
                types(py)?
                    .getattr("QuotaDeficit")?
                    .call1((&q.group, &q.quota, q.missing))
            })?,
            PyTuple::new(py, s.attempts.iter().map(|id| id.0))?,
            s.last_attempt
                .as_ref()
                .map(|r| attempt_result(py, r))
                .transpose()?,
            s.blocked.map(zmux::control::ControllerBlock::name),
            at(py, s.next_retry)?,
        ),
        Some(&usage),
    )
}

#[pymethods]
impl SessionControl {
    #[cfg(feature = "test-hooks")]
    #[pyo3(name = "_test_revision")]
    fn test_revision(&self) -> crate::host::TestRevision {
        crate::host::TestRevision::controller(self.0.subscribe())
    }

    /// Installs a strictly newer target, or the unchanged current revision.
    fn set_target(&self, target: &Bound<'_, PyAny>) -> PyResult<()> {
        self.0
            .set_target(target_of(target)?)
            .map_err(controller_error)
    }

    /// Attributes pipes the controller did not open to one of its
    /// candidates, or sets `keep` of a member that has it; a rejected claim
    /// changes nothing.
    fn claim(&self, claim: &Bound<'_, PyAny>) -> PyResult<()> {
        self.0.claim(&claim_of(claim)?).map_err(controller_error)
    }

    /// Returns a member to the host; a rejected call changes nothing.
    fn unclaim(&self, member: &Bound<'_, PyAny>) -> PyResult<()> {
        let member = field_count("member", member).map(zmux::MemberId)?;
        self.0.unclaim(member).map_err(controller_error)
    }

    /// Replaces this binding's direction qualifications; a rejected update
    /// changes nothing.
    fn update_eligibility(&self, update: &Bound<'_, PyAny>) -> PyResult<()> {
        self.0
            .update_eligibility(eligibility_of(update)?)
            .map_err(controller_error)
    }

    /// Reads controller progress and the associated capacity observation.
    fn snapshot<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        controller_snapshot(py, self.0.snapshot())
    }

    /// Releases this binding and preserves confirmed coverage.
    fn release(&self) -> PyResult<()> {
        self.0.release().map_err(controller_error)
    }

    /// Waits for the controller binding to stop, independently of other waits.
    fn done<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let control = self.0.clone();
        unit_future_into_py(py, async move { control.done().await })
    }
}

pub(crate) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<CapacityChange>()?;
    m.add_class::<ControllerPath>()?;
    m.add_class::<QualityReference>()?;
    m.add_class::<Attempt>()?;
    m.add_class::<SessionController>()?;
    m.add_class::<SessionControl>()
}
