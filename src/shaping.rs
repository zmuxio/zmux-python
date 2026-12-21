//! Shaping bounds, the seeded random source of `Session.shaping.shaper` and the
//! factory that picks a definition by carrier variant and kind.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyDict, PyMapping, PyString};
use zmux::shaping::{
    Account, AccountId, AccountKind, AccountStats, Balance, Budget, Charge, Factory, Limits,
    Require, Scope, ShapedPipe, Shaper, ShapingBudget, UnitClass, Window,
};
use zmux_shaping::{MachineFactory, Options, SizeLimits, Source};

fn attr<'py, T: FromPyObjectOwned<'py>>(o: &Bound<'py, PyAny>, name: &str) -> PyResult<T> {
    o.getattr(name)?.extract().map_err(Into::into)
}

/// The non-negative integer of the field `name`, not a `bool`.
fn whole<T: for<'a, 'py> FromPyObject<'a, 'py>>(o: &Bound<'_, PyAny>, name: &str) -> PyResult<T> {
    let v = o.getattr(name)?;
    if v.is_instance_of::<PyBool>() {
        return Err(PyValueError::new_err(format!(
            "{name} is a non-negative integer"
        )));
    }
    crate::field_count(name, &v)
}

/// A delay in seconds of the field `name`, to whole microseconds as the
/// configuration format counts it.
fn micros(name: &str, v: &Bound<'_, PyAny>) -> PyResult<Duration> {
    if v.is_instance_of::<PyBool>() {
        return Err(PyValueError::new_err(format!(
            "{name} is a duration in seconds"
        )));
    }
    let d = crate::field_secs(name, v)?;
    Ok(Duration::from_micros(
        (d.as_secs_f64() * 1e6).round().min(u64::MAX as f64) as u64,
    ))
}

/// The class `name` of `zmux._types`.
fn class<'p>(py: Python<'p>, name: &str) -> PyResult<Bound<'p, PyAny>> {
    crate::types(py)?.getattr(name)
}

/// The kind of a `zmux.shaping.ShapingBalance`, `ShapingWindow` or
/// `ShapingOpen`.
fn kind_of(o: &Bound<'_, PyAny>) -> PyResult<AccountKind> {
    let py = o.py();
    if o.is_instance(&class(py, "ShapingBalance")?)? {
        let balance = Balance::new(whole(o, "ceiling")?, whole(o, "initial")?)
            .with_per_mb(whole(o, "per_mb")?)
            .with_per_sec(whole(o, "per_sec")?)
            .with_gated(attr(o, "gated")?);
        return Ok(AccountKind::Balance(balance));
    }
    if o.is_instance(&class(py, "ShapingWindow")?)? {
        return Ok(AccountKind::Window(Window::new(
            whole(o, "window_seconds")?,
            whole(o, "extra_bytes_ppm")?,
            whole(o, "floor_bytes")?,
        )));
    }
    if o.is_instance(&class(py, "ShapingOpen")?)? {
        return Ok(AccountKind::Open);
    }
    Err(PyValueError::new_err(
        "an account's kind is a ShapingBalance, a ShapingWindow or a ShapingOpen",
    ))
}

fn kind_obj<'p>(py: Python<'p>, kind: &AccountKind) -> PyResult<Bound<'p, PyAny>> {
    let d = PyDict::new(py);
    let name = match kind {
        AccountKind::Balance(b) => {
            d.set_item("initial", b.initial)?;
            d.set_item("per_mb", b.per_mb)?;
            d.set_item("per_sec", b.per_sec)?;
            d.set_item("gated", b.gated)?;
            return class(py, "ShapingBalance")?.call((b.ceiling,), Some(&d));
        }
        AccountKind::Window(w) => {
            d.set_item("window_seconds", w.window_seconds)?;
            d.set_item("extra_bytes_ppm", w.extra_bytes_ppm)?;
            d.set_item("floor_bytes", w.floor_bytes)?;
            "ShapingWindow"
        }
        _ => "ShapingOpen",
    };
    class(py, name)?.call((), Some(&d))
}

/// The account `name` of a `zmux.shaping.ShapingAccount`.
fn account_of(name: &str, o: &Bound<'_, PyAny>) -> PyResult<Account> {
    if !o.is_instance(&class(o.py(), "ShapingAccount")?)? {
        return Err(PyValueError::new_err(format!(
            "account {name} is a ShapingAccount"
        )));
    }
    let scope: String = attr(o, "scope")?;
    let scope: Scope = scope
        .parse()
        .map_err(|()| PyValueError::new_err("an account's scope is \"direction\" or \"pipe\""))?;
    Ok(Account::new(name, scope, kind_of(&o.getattr("kind")?)?))
}

fn account_obj<'p>(py: Python<'p>, a: &Account) -> PyResult<Bound<'p, PyAny>> {
    let d = PyDict::new(py);
    d.set_item("scope", a.scope.name())?;
    class(py, "ShapingAccount")?.call((kind_obj(py, &a.kind)?,), Some(&d))
}

/// The items of the mapping `m`, the field `name`.
fn items<'p>(name: &str, m: &Bound<'p, PyAny>) -> PyResult<Bound<'p, pyo3::types::PyList>> {
    m.cast::<PyMapping>()
        .map_err(|_| PyValueError::new_err(format!("{name} is a mapping")))?
        .items()
}

/// A name of a mapping or a list: a `str`.
fn name_of(what: &str, v: &Bound<'_, PyAny>) -> PyResult<String> {
    v.cast::<PyString>()
        .map_err(|_| PyValueError::new_err(format!("{what} is named by a str")))?
        .extract()
}

/// The accounts of the mapping `accounts`, in its order.
fn accounts_of(accounts: &Bound<'_, PyAny>) -> PyResult<Vec<Account>> {
    items("accounts", accounts)?
        .iter()
        .map(|item| {
            let (name, account): (Bound<'_, PyAny>, Bound<'_, PyAny>) = item.extract()?;
            account_of(&name_of("an account", &name)?, &account)
        })
        .collect()
}

fn accounts_obj<'p>(py: Python<'p>, accounts: &[Account]) -> PyResult<Bound<'p, PyDict>> {
    let d = PyDict::new(py);
    for a in accounts {
        d.set_item(&*a.name, account_obj(py, a)?)?;
    }
    Ok(d)
}

fn unit_class(v: &Bound<'_, PyAny>) -> PyResult<UnitClass> {
    name_of("a unit class", v)?.parse().map_err(|()| {
        PyValueError::new_err(
            "a unit class is \"record\", \"datagram\", \"cover\" or \"handshake\"",
        )
    })
}

/// The account of `accounts` that `name` names.
fn account_id(accounts: &[Account], name: &str) -> PyResult<AccountId> {
    accounts
        .iter()
        .position(|a| &*a.name == name)
        .and_then(|i| u8::try_from(i).ok())
        .map(AccountId)
        .ok_or_else(|| PyValueError::new_err(format!("reference: undefined account {name}")))
}

/// The budget of a `zmux.shaping.ShapingBudget`, checked.
pub(crate) fn budget_value(v: &Bound<'_, PyAny>) -> PyResult<Budget> {
    let mut b = Budget::new(micros("max_added_delay", &v.getattr("max_added_delay")?)?);
    b.no_injection = attr(v, "no_injection")?;
    b.required_gate_wait = micros("required_gate_wait", &v.getattr("required_gate_wait")?)?;
    b.accounts = accounts_of(&v.getattr("accounts")?)?;
    // The accounts first: a charge names them by position.
    b.validate().map_err(crate::value_err)?;
    for item in items("charges", &v.getattr("charges")?)?.iter() {
        let (name, chains): (Bound<'_, PyAny>, Bound<'_, PyAny>) = item.extract()?;
        let name = name_of("a charge", &name)?;
        let chains: Vec<Vec<Bound<'_, PyAny>>> = chains.extract().map_err(|_| {
            PyValueError::new_err(format!(
                "charge {name} is a sequence of account name sequences"
            ))
        })?;
        let chains = chains
            .iter()
            .map(|chain| {
                chain
                    .iter()
                    .map(|a| account_id(&b.accounts, &name_of("an account", a)?))
                    .collect()
            })
            .collect::<PyResult<_>>()?;
        b.charges.push(Charge::new(name, chains));
    }
    b.validate().map_err(crate::value_err)?;
    for item in items("defaults", &v.getattr("defaults")?)?.iter() {
        let (class, charge): (Bound<'_, PyAny>, Bound<'_, PyAny>) = item.extract()?;
        let charge = name_of("a default charge", &charge)?;
        let id = b.charge(&charge).ok_or_else(|| {
            PyValueError::new_err(format!("reference: undefined charge {charge}"))
        })?;
        b.defaults[unit_class(&class)?.index()] = Some(id);
    }
    b.validate().map_err(crate::value_err)?;
    Ok(b)
}

/// The `zmux.shaping.ShapingBudget` of a budget.
pub(crate) fn budget_obj<'p>(py: Python<'p>, b: &Budget) -> PyResult<Bound<'p, PyAny>> {
    let d = PyDict::new(py);
    d.set_item("accounts", accounts_obj(py, &b.accounts)?)?;
    let charges = PyDict::new(py);
    for c in &b.charges {
        let chains = c
            .chains
            .iter()
            .map(|chain| {
                let names = chain
                    .iter()
                    .map(|id| b.accounts.get(id.index()).map_or("", |a| &*a.name));
                pyo3::types::PyTuple::new(py, names)
            })
            .collect::<PyResult<Vec<_>>>()?;
        charges.set_item(&*c.name, pyo3::types::PyTuple::new(py, chains)?)?;
    }
    d.set_item("charges", charges)?;
    let defaults = PyDict::new(py);
    for class in UnitClass::ALL {
        if let Some(c) = b
            .default_charge(class)
            .and_then(|id| b.charges.get(id.index()))
        {
            defaults.set_item(class.name(), &*c.name)?;
        }
    }
    d.set_item("defaults", defaults)?;
    d.set_item("max_added_delay", b.max_added_delay.as_secs_f64())?;
    d.set_item("no_injection", b.no_injection)?;
    d.set_item("required_gate_wait", b.required_gate_wait.as_secs_f64())?;
    class(py, "ShapingBudget")?.call((), Some(&d))
}

/// The budget of a `zmux.shaping.ShapingBudget`, the same for every
/// session: a value, so that no session asks Python on the runtime's
/// threads (a shaping bundle draws one per session).
pub(crate) fn budget_of(v: &Bound<'_, PyAny>) -> PyResult<ShapingBudget> {
    let b = budget_value(v)?;
    Ok(ShapingBudget::new(move || b.clone()))
}

/// The classes of a `zmux.shaping.ShapingRequire` (`None`: all).
fn require_classes(o: &Bound<'_, PyAny>) -> PyResult<Option<Vec<UnitClass>>> {
    let classes = o.getattr("classes")?;
    if classes.is_none() {
        return Ok(None);
    }
    if classes.is_instance_of::<PyString>() {
        return Err(PyValueError::new_err(
            "classes is a sequence of unit classes",
        ));
    }
    let classes: Vec<Bound<'_, PyAny>> = classes
        .extract()
        .map_err(|_| PyValueError::new_err("classes is a sequence of unit classes"))?;
    if classes.is_empty() {
        return Err(PyValueError::new_err("classes is not empty"));
    }
    classes
        .iter()
        .map(unit_class)
        .collect::<PyResult<_>>()
        .map(Some)
}

/// The requirement of a `zmux.shaping.ShapingRequire` on `account`.
fn require_on(o: &Bound<'_, PyAny>, account: AccountId) -> PyResult<Require> {
    let r = Require::new(account);
    Ok(match require_classes(o)? {
        Some(classes) => r.with_classes(&classes),
        None => r,
    })
}

/// The requirement of a `zmux.shaping.ShapingRequire` on `accounts`.
fn require_of(o: &Bound<'_, PyAny>, accounts: &[Account]) -> PyResult<Require> {
    if !o.is_instance(&class(o.py(), "ShapingRequire")?)? {
        return Err(PyValueError::new_err("require holds ShapingRequire values"));
    }
    let name = name_of("a required account", &o.getattr("account")?)?;
    require_on(o, account_id(accounts, &name)?)
}

/// The classes of a requirement as `ShapingRequire.classes` holds them:
/// `None` for all four, else in the order of `ShapingUnitClass`.
fn require_classes_obj(
    py: Python<'_>,
    r: Require,
) -> PyResult<Option<Bound<'_, pyo3::types::PyTuple>>> {
    if r.classes.iter().all(|&on| on) {
        return Ok(None);
    }
    let classes = UnitClass::ALL
        .into_iter()
        .filter(|c| r.classes[c.index()])
        .map(UnitClass::name)
        .collect::<Vec<_>>();
    pyo3::types::PyTuple::new(py, classes).map(Some)
}

/// The local limits of a `zmux.shaping.ShapingLimits`, checked.
pub(crate) fn limits_of(o: &Bound<'_, PyAny>) -> PyResult<Limits> {
    let mut l = Limits::default();
    l.no_padding = attr(o, "no_padding")?;
    l.no_pause = attr(o, "no_pause")?;
    l.no_injection = attr(o, "no_injection")?;
    l.max_added_delay = crate::optional(&o.getattr("max_added_delay")?)
        .map(|d| micros("max_added_delay", d))
        .transpose()?;
    l.accounts = accounts_of(&o.getattr("accounts")?)?;
    // The accounts first: a requirement names them by position.
    l.validate().map_err(crate::value_err)?;
    let require = o.getattr("require")?;
    if require.is_instance_of::<PyString>() {
        return Err(PyValueError::new_err(
            "require is a sequence of ShapingRequire",
        ));
    }
    let require: Vec<Bound<'_, PyAny>> = require
        .extract()
        .map_err(|_| PyValueError::new_err("require is a sequence of ShapingRequire"))?;
    l.require = require
        .iter()
        .map(|r| require_of(r, &l.accounts))
        .collect::<PyResult<_>>()?;
    l.validate().map_err(crate::value_err)?;
    Ok(l)
}

/// The `zmux.shaping.ShapingLimits` of local limits.
pub(crate) fn limits_obj<'p>(py: Python<'p>, l: &Limits) -> PyResult<Bound<'p, PyAny>> {
    let d = PyDict::new(py);
    d.set_item("no_padding", l.no_padding)?;
    d.set_item("no_pause", l.no_pause)?;
    d.set_item("no_injection", l.no_injection)?;
    d.set_item(
        "max_added_delay",
        l.max_added_delay.map(|d| d.as_secs_f64()),
    )?;
    d.set_item("accounts", accounts_obj(py, &l.accounts)?)?;
    let require = l
        .require
        .iter()
        .map(|r| {
            let args = PyDict::new(py);
            args.set_item("classes", require_classes_obj(py, *r)?)?;
            let name = l.accounts.get(r.account.index()).map(|a| &*a.name);
            class(py, "ShapingRequire")?.call((name,), Some(&args))
        })
        .collect::<PyResult<Vec<_>>>()?;
    d.set_item("require", pyo3::types::PyTuple::new(py, require)?)?;
    class(py, "ShapingLimits")?.call((), Some(&d))
}

#[pyfunction(name = "_check_shaping_kind")]
pub(crate) fn check_kind(o: &Bound<'_, PyAny>) -> PyResult<()> {
    let mut b = Budget::new(Duration::ZERO);
    b.add_account(Account::new("a", Scope::Direction, kind_of(o)?));
    b.validate().map_err(crate::value_err)
}

#[pyfunction(name = "_check_shaping_account")]
pub(crate) fn check_account(o: &Bound<'_, PyAny>) -> PyResult<()> {
    account_of("a", o).map(drop)
}

#[pyfunction(name = "_check_shaping_require")]
pub(crate) fn check_require<'p>(
    o: &Bound<'p, PyAny>,
) -> PyResult<Option<Bound<'p, pyo3::types::PyTuple>>> {
    name_of("a required account", &o.getattr("account")?)?;
    require_classes_obj(o.py(), require_on(o, AccountId(0))?)
}

#[pyfunction(name = "_check_shaping_budget")]
pub(crate) fn check_budget(o: &Bound<'_, PyAny>) -> PyResult<()> {
    budget_value(o).map(drop)
}

#[pyfunction(name = "_check_shaping_limits")]
pub(crate) fn check_limits(o: &Bound<'_, PyAny>) -> PyResult<()> {
    limits_of(o).map(drop)
}

/// The built-in budget of a direction that configures none.
#[pyfunction(name = "_shaping_lightweight")]
pub(crate) fn lightweight(py: Python<'_>) -> PyResult<Bound<'_, PyAny>> {
    budget_obj(py, &Budget::lightweight())
}

/// The readings of one account.
fn account_stats_obj<'p>(py: Python<'p>, a: &AccountStats) -> PyResult<Bound<'p, PyDict>> {
    let d = PyDict::new(py);
    d.set_item("balance", a.balance)?;
    d.set_item("left", a.left)?;
    d.set_item("credited_bytes", a.credited_bytes)?;
    d.set_item("released_bytes", a.released_bytes)?;
    d.set_item("expired_bytes", a.expired_bytes)?;
    d.set_item("void_bytes", a.void_bytes)?;
    d.set_item("reserved_bytes", a.reserved_bytes)?;
    d.set_item("consumed_bytes", a.consumed_bytes)?;
    d.set_item("unresolved_bytes", a.unresolved_bytes)?;
    d.set_item("short_bytes", a.short_bytes)?;
    d.set_item("baseline_bytes", a.baseline_bytes)?;
    d.set_item("window_bytes", a.window_bytes)?;
    Ok(d)
}

/// The readings of `accounts` by name, in their order: the session gives
/// one reading per name.
pub(crate) fn account_stats<'p>(
    py: Python<'p>,
    accounts: &[AccountStats],
) -> PyResult<Bound<'p, PyDict>> {
    let d = PyDict::new(py);
    for a in accounts {
        d.set_item(&*a.name, account_stats_obj(py, a)?)?;
    }
    Ok(d)
}

/// The readings of the session's meters for the accounts of `budget`, by
/// name.
pub(crate) fn account_meters<'p>(
    py: Python<'p>,
    meters: &zmux::shaping::Meters,
    budget: &Budget,
) -> PyResult<Bound<'p, PyDict>> {
    let d = PyDict::new(py);
    for (i, a) in budget.accounts.iter().enumerate() {
        let Ok(id) = u8::try_from(i) else { break };
        let m = meters.account(AccountId(id));
        let reading = PyDict::new(py);
        reading.set_item("left", m.left)?;
        reading.set_item("consumed", m.consumed)?;
        reading.set_item("earned", m.earned)?;
        d.set_item(&*a.name, reading)?;
    }
    Ok(d)
}

/// Reads local limits from JSON.
#[pyfunction]
pub(crate) fn shaping_limits_from_json<'p>(
    py: Python<'p>,
    text: &str,
) -> PyResult<Bound<'p, PyAny>> {
    let l = zmux_shaping::parse_limits(text.as_bytes())
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    limits_obj(py, &l)
}

/// The definition bounds of a `zmux.ShapingSizeLimits`.
fn size_limits(o: &Bound<'_, PyAny>) -> PyResult<SizeLimits> {
    let mut l = SizeLimits::default();
    l.max_bytes = attr(o, "max_bytes")?;
    l.max_machines = attr(o, "max_machines")?;
    l.max_states = attr(o, "max_states")?;
    l.max_actions = attr(o, "max_actions")?;
    l.max_transitions = attr(o, "max_transitions")?;
    l.max_segments = attr(o, "max_segments")?;
    l.max_slots = attr(o, "max_slots")?;
    Ok(l)
}

/// `SplitMix64`: a deterministic source for tests, not for traffic.
struct SplitMix(u64);

impl Source for SplitMix {
    fn fork(&self) -> Box<dyn Source> {
        Box::new(Self(self.0))
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

/// The state of `seed`: its bytes folded 8 at a time through `SplitMix64`.
fn fold(seed: &[u8]) -> u64 {
    let mut m = SplitMix(seed.len() as u64);
    let mut s = m.next_u64();
    for c in seed.chunks(8) {
        let mut b = [0u8; 8];
        b[..c.len()].copy_from_slice(c);
        m.0 ^= u64::from_le_bytes(b);
        s ^= m.next_u64();
    }
    s
}

/// The executor options of `limits` (definition bounds, default when
/// absent) and `seed` (absent: the operating system's generator).
fn options(limits: Option<&Bound<'_, PyAny>>, seed: Option<Vec<u8>>) -> PyResult<Options> {
    let mut o = Options::default();
    if let Some(l) = limits {
        o = o.with_limits(size_limits(l)?);
    }
    if let Some(seed) = seed {
        let s = fold(&seed);
        o = o.with_source(move || Box::new(SplitMix(s)));
    }
    Ok(o)
}

/// A factory that picks a definition by the pipe's carrier: its variant's
/// own, else its kind's, else the default (`None` key), else no shaping.
struct ByKind {
    variants: HashMap<Arc<str>, MachineFactory>,
    kinds: HashMap<zmux::CarrierKind, MachineFactory>,
    default: Option<MachineFactory>,
}

impl Factory for ByKind {
    fn shaper(&self, pipe: &ShapedPipe) -> Option<Box<dyn Shaper>> {
        let f = pipe
            .variant
            .as_ref()
            .and_then(|v| self.variants.get(v))
            .or_else(|| pipe.carrier.and_then(|k| self.kinds.get(&k)))
            .or(self.default.as_ref())?;
        Some(Box::new(f.shaper()))
    }
}

/// The carrier kind a `CarrierKind` member or its name gives.
pub(crate) fn carrier_kind(k: &Bound<'_, PyAny>) -> PyResult<zmux::CarrierKind> {
    let name: String = match k.getattr("value") {
        Ok(v) if !k.is_instance_of::<PyString>() => v.extract()?,
        _ => k.extract()?,
    };
    crate::choice::kind(&name)
}

/// The factory of `by_kind`, a mapping of carrier kinds (members or names,
/// `None` for the default), and `by_variant`, a mapping of variants, to
/// definitions in the JSON form, each parsed and checked with `o`.
fn by_carrier(
    by_kind: Option<&Bound<'_, PyAny>>,
    by_variant: Option<&Bound<'_, PyAny>>,
    o: &Options,
) -> PyResult<ByKind> {
    let mut f = ByKind {
        variants: HashMap::new(),
        kinds: HashMap::new(),
        default: None,
    };
    let parse = |v: String| {
        MachineFactory::from_json(v.as_bytes(), o.clone())
            .map_err(|e| PyValueError::new_err(e.to_string()))
    };
    if let Some(m) = by_kind {
        for item in items("by_kind", m)?.iter() {
            let (k, v): (Bound<'_, PyAny>, String) = item.extract()?;
            let m = parse(v)?;
            if k.is_none() {
                f.default = Some(m);
            } else {
                f.kinds.insert(carrier_kind(&k)?, m);
            }
        }
    }
    if let Some(m) = by_variant {
        for item in items("by_variant", m)?.iter() {
            let (k, v): (String, String) = item.extract()?;
            f.variants.insert(k.into(), parse(v)?);
        }
    }
    Ok(f)
}

/// A factory under a budget given with it: the budget of either direction,
/// in place of the one the factory has. It travels with the factory, so a
/// session's `InstalledShaper` assigned again keeps it.
struct Budgeted {
    factory: Arc<dyn Factory>,
    budget: ShapingBudget,
}

impl Factory for Budgeted {
    fn shaper(&self, pipe: &ShapedPipe) -> Option<Box<dyn Shaper>> {
        self.factory.shaper(pipe)
    }

    fn required_gate_wait(&self, preamble: u64) -> Duration {
        self.factory.required_gate_wait(preamble)
    }

    fn direction_budget(&self, _: zmux::Role) -> Option<ShapingBudget> {
        Some(self.budget.clone())
    }
}

/// `factory` under `budget` when one is given, else under its own.
fn under(factory: Arc<dyn Factory>, budget: Option<ShapingBudget>) -> Arc<dyn Factory> {
    match budget {
        Some(budget) => Arc::new(Budgeted { factory, budget }),
        None => factory,
    }
}

/// Outbound shaping and the handshake plans that came with it. The budget
/// is the factory's (`Factory::direction_budget`), the one rule of every
/// entry: a budget given with the shaper, else the bundle's for the
/// direction the session sends, else the built-in one.
#[derive(Default)]
struct Outbound {
    factory: Option<Arc<dyn Factory>>,
    handshake: Option<zmux::shaping::HandshakeShaper>,
}

impl Outbound {
    fn bundle(v: &Bound<'_, PyAny>) -> PyResult<Self> {
        let b = v.cast::<ShapingBundle>()?.get().0.clone();
        Ok(Self {
            handshake: Some(b.handshake_shaper()),
            factory: Some(b),
        })
    }
}

#[derive(Default)]
struct Mappings<'py> {
    kinds: Option<Bound<'py, PyAny>>,
    variants: Option<Bound<'py, PyAny>>,
}

impl<'py> Mappings<'py> {
    fn of(v: &Bound<'py, PyAny>) -> PyResult<Self> {
        Ok(Self {
            kinds: crate::optional(&v.getattr("by_kind")?).cloned(),
            variants: crate::optional(&v.getattr("by_variant")?).cloned(),
        })
    }

    fn exclusive(&self, single: bool, message: &str) -> PyResult<()> {
        if single && (self.kinds.is_some() || self.variants.is_some()) {
            return Err(PyValueError::new_err(message.to_owned()));
        }
        Ok(())
    }

    fn factory(&self, o: &Options) -> PyResult<Option<Arc<dyn Factory>>> {
        if self.kinds.is_none() && self.variants.is_none() {
            return Ok(None);
        }
        Ok(Some(Arc::new(by_carrier(
            self.kinds.as_ref(),
            self.variants.as_ref(),
            o,
        )?)))
    }
}

/// Collect Config inputs before selecting one outbound source and its budget.
#[derive(Default)]
pub(crate) struct ConfigShaping<'py> {
    pub(crate) bundle: Option<Bound<'py, PyAny>>,
    pub(crate) kinds: Option<Bound<'py, PyAny>>,
    pub(crate) variants: Option<Bound<'py, PyAny>>,
    pub(crate) budget: Option<Bound<'py, PyAny>>,
    pub(crate) handshake: Option<Bound<'py, PyAny>>,
}

impl ConfigShaping<'_> {
    pub(crate) fn apply(self, c: &mut zmux::Config) -> PyResult<()> {
        let mappings = Mappings {
            kinds: self.kinds,
            variants: self.variants,
        };
        mappings.exclusive(
            self.bundle.is_some(),
            "shaping_bundle cannot be combined with another outbound shaping source",
        )?;
        let outbound = match self.bundle.as_ref() {
            Some(b) => Outbound::bundle(b)?,
            None => Outbound {
                factory: mappings.factory(&Options::default())?,
                ..Outbound::default()
            },
        };
        // The configuration's budget is in force with or without an outbound
        // source; the source carries it too, so that it stays with the shaper
        // when the shaper is installed on a session.
        let budget = self.budget.as_ref().map(budget_of).transpose()?;
        c.shaping.budget.clone_from(&budget);
        c.shaping.shaper = outbound.factory.map(|factory| under(factory, budget));
        if let Some(handshake) = self
            .handshake
            .as_ref()
            .map(hook_of)
            .transpose()?
            .or(outbound.handshake)
        {
            c.shaping.handshake_shaper = Some(handshake);
        }
        Ok(())
    }
}

fn shaper_sources<'py>(v: &Bound<'py, PyAny>) -> PyResult<(Option<String>, Mappings<'py>)> {
    let definition: Option<String> = attr(v, "definition")?;
    let mappings = Mappings::of(v)?;
    mappings.exclusive(
        definition.is_some(),
        "definition and by_kind or by_variant exclude each other",
    )?;
    if definition.is_none() && mappings.kinds.is_none() && mappings.variants.is_none() {
        return Err(PyValueError::new_err(
            "a Shaper has a definition, by_kind or by_variant; None disables shaping",
        ));
    }
    Ok((definition, mappings))
}

#[pyfunction(name = "_check_shaper_sources")]
pub(crate) fn check_sources(v: &Bound<'_, PyAny>) -> PyResult<()> {
    shaper_sources(v).map(|_| ())
}

pub(crate) fn set_shaper(session: &zmux::Session, v: Option<&Bound<'_, PyAny>>) -> PyResult<()> {
    let factory = match v {
        None => None,
        Some(v) if v.is_instance_of::<InstalledShaper>() => {
            Some(v.cast::<InstalledShaper>()?.get().0.clone())
        }
        Some(v) if v.is_instance_of::<ShapingBundle>() => Outbound::bundle(v)?.factory,
        Some(v) => {
            let (definition, mappings) = shaper_sources(v)?;
            let limits = v.getattr("limits")?;
            let o = options(crate::optional(&limits), attr(v, "seed")?)?;
            let factory: Option<Arc<dyn Factory>> = match definition {
                Some(json) => Some(Arc::new(
                    MachineFactory::from_json(json.as_bytes(), o).map_err(crate::value_err)?,
                )),
                None => mappings.factory(&o)?,
            };
            let budget = crate::optional(&v.getattr("budget")?)
                .map(budget_of)
                .transpose()?;
            factory.map(|f| under(f, budget))
        }
    };
    let budget = factory
        .as_ref()
        .and_then(|f| f.direction_budget(session.info().role));
    session
        .shaping()
        .set_shaper(factory, budget)
        .map_err(crate::value_err)
}

fn plan_obj<'p>(py: Python<'p>, p: &zmux::shaping::UnitPlan) -> PyResult<Bound<'p, PyAny>> {
    let d = PyDict::new(py);
    d.set_item("pad_to", p.pad_to)?;
    d.set_item("pad_multiple", p.pad_multiple)?;
    d.set_item("pad", p.pad)?;
    d.set_item("delay", p.delay.as_secs_f64())?;
    crate::types(py)?.getattr("UnitPlan")?.call((), Some(&d))
}

/// The handshake shaper of a `ShapingBundle`: its plans, drawn in Rust per
/// handshake message. A Python callable would be asked on the runtime's
/// threads for every message, so none is taken.
pub(crate) fn hook_of(v: &Bound<'_, PyAny>) -> PyResult<zmux::shaping::HandshakeShaper> {
    Ok(v.cast::<ShapingBundle>()?.get().0.handshake_shaper())
}

/// The shaper in force on a session's outbound pipes, as `Session.shaping.shaper`
/// reads it: opaque, and assignable to `Session.shaping.shaper` of another session.
#[pyclass(frozen, module = "zmux")]
pub(crate) struct InstalledShaper(pub(crate) Arc<dyn Factory>);

/// A configuration bundle: per carrier kind, the machines, handshake plans, budget and pool.
#[pyclass(frozen, module = "zmux")]
pub(crate) struct ShapingBundle(pub(crate) Arc<zmux_shaping::Bundle>);

#[pymethods]
impl ShapingBundle {
    /// Reads a bundle (`str` or `bytes`). Any error raises `ValueError`.
    #[staticmethod]
    #[pyo3(signature = (definition, *, features=Vec::new(), allow_unshaped=false, limits=None, seed=None))]
    fn from_json(
        definition: &Bound<'_, PyAny>,
        features: Vec<String>,
        allow_unshaped: bool,
        limits: Option<&Bound<'_, PyAny>>,
        seed: Option<Vec<u8>>,
    ) -> PyResult<Self> {
        let b = if let Some(text) = crate::json_text(definition)? {
            std::borrow::Cow::Borrowed(text)
        } else {
            std::borrow::Cow::Owned(definition.extract::<Vec<u8>>()?)
        };
        let o = options(limits, seed)?
            .with_features(features)
            .with_allow_unshaped(allow_unshaped);
        let bundle = zmux_shaping::Bundle::from_json(&b, &o)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(Self(Arc::new(bundle)))
    }

    /// The index of the candidate chosen for `kind`, or `None`.
    fn selected(&self, kind: &str) -> Option<usize> {
        self.0.selected(kind)
    }

    /// The kinds all of whose candidates were skipped.
    fn unshaped(&self) -> Vec<String> {
        self.0.unshaped().iter().map(|s| (*s).to_owned()).collect()
    }

    /// The plan of a message on carriers of `kind` (`default` when it has no entry), or `None`.
    fn plan<'p>(
        &self,
        py: Python<'p>,
        kind: &str,
        handshake: &str,
        message: &str,
    ) -> PyResult<Option<Bound<'p, PyAny>>> {
        self.0
            .resolve(kind)
            .and_then(|c| c.plan(handshake, message))
            .map(|p| plan_obj(py, &p))
            .transpose()
    }

    /// One draw of the budget of the direction `role` sends (a client up, a
    /// server down), or `None` without one or for `Role.AUTO`.
    fn direction_budget<'p>(
        &self,
        py: Python<'p>,
        role: &Bound<'p, PyAny>,
    ) -> PyResult<Option<Bound<'p, PyAny>>> {
        self.0
            .direction_budget(crate::role_of(role)?)
            .map(|b| budget_obj(py, &b.ask().map_err(crate::value_err)?))
            .transpose()
    }
}
