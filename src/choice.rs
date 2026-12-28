//! Carrier candidates and shared scoring history.

use std::sync::{
    Arc,
    atomic::{AtomicI64, Ordering},
};
use std::time::{Duration, SystemTime};

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyDict;

use crate::Host;
use crate::ranged;

use crate::{
    ExchangeOptions, H3Dial, QuicDial, TlsConfig, WebSocketDial, WebTransportDial, hostport,
    http_client_options, seconds,
};

/// One try of a candidate as the Python `CandidateResult`.
pub(crate) fn result_obj(
    r: &zmux::CandidateResult,
) -> impl FnOnce(Python<'_>) -> PyResult<Py<PyAny>> + '_ {
    move |py| {
        let d = PyDict::new(py);
        d.set_item("carrier", r.kind.name())?;
        d.set_item("variant", r.variant.as_deref())?;
        d.set_item("outcome", r.outcome.name())?;
        d.set_item("joined", r.joined)?;
        d.set_item("error", r.error.clone())?;
        Ok(crate::types(py)?
            .getattr("_candidate_result")?
            .call1((d,))?
            .unbind())
    }
}

/// A plain connection under way and its metadata.
type Connecting = std::pin::Pin<
    Box<dyn Future<Output = std::io::Result<(tokio::net::TcpStream, zmux::CarrierInfo)>> + Send>,
>;

pub(crate) fn connect(addr: &str) -> impl Fn() -> Connecting + Send + Sync + 'static {
    let addr = addr.to_owned();
    move || {
        let tcp = crate::tcp_nodelay(addr.clone());
        Box::pin(async move { Ok((tcp.await?, zmux::CarrierInfo::new())) })
    }
}

/// One carrier kind a carrier choice may use; each constructor is named
/// after the `dial_*` function that opens the same carrier.
#[pyclass(frozen, module = "zmux.control")]
pub(crate) struct Candidate(pub(crate) zmux::control::Candidate);

impl Candidate {
    fn from_dial<D, F>(
        kind: zmux::CarrierKind,
        dial: D,
        open: impl Fn(D, zmux::DialRequest) -> F + Send + Sync + 'static,
    ) -> Self
    where
        D: Clone + Send + Sync + 'static,
        F: Future<Output = std::io::Result<zmux::PipeIo>> + Send + 'static,
    {
        Self(zmux::control::Candidate::new(
            crate::kind_of(&kind).as_str(),
            kind,
            zmux::CarrierOpener::new(move |request| {
                let f = open(dial.clone(), zmux::DialRequest::from(&request));
                async move { Ok(vec![f.await?]) }
            }),
        ))
    }
}

#[pymethods]
impl Candidate {
    /// A bidirectional streaming `POST` over HTTP/1.1 to `addr` (kind
    /// `streaming`, as `dial_streaming`).
    #[staticmethod]
    #[pyo3(signature = (host, port, *, path=None, carrier_credential=None, pair_field=None))]
    fn streaming(
        host: Host,
        #[pyo3(from_py_with = ranged)] port: u16,
        path: Option<&str>,
        carrier_credential: Option<Bound<'_, PyAny>>,
        pair_field: Option<String>,
    ) -> PyResult<Self> {
        let addr = hostport(&host, port);
        let opts = http_client_options(path, carrier_credential, pair_field)?;
        Ok(Self(zmux_http::candidate(connect(&addr), &addr, &opts)))
    }

    /// A split bootstrap (an uplink `POST` and a downlink `GET`) over
    /// HTTP/1.1 to `addr` (kind `split`, as `dial_split`); as a
    /// further pipe it joins as a downlink and an uplink.
    #[staticmethod]
    #[pyo3(signature = (host, port, *, path=None, carrier_credential=None, pair_field=None))]
    fn split(
        host: Host,
        #[pyo3(from_py_with = ranged)] port: u16,
        path: Option<&str>,
        carrier_credential: Option<Bound<'_, PyAny>>,
        pair_field: Option<String>,
    ) -> PyResult<Self> {
        let addr = hostport(&host, port);
        let opts = http_client_options(path, carrier_credential, pair_field)?;
        Ok(Self(zmux_http::candidate_split(
            connect(&addr),
            &addr,
            &opts,
        )))
    }

    /// The exchange carrier to `addr` (kind `exchange`, as
    /// `dial_exchange`); it authenticates with the options' PSK.
    #[staticmethod]
    #[pyo3(signature = (host, port, *, options=None))]
    fn exchange(
        host: Host,
        #[pyo3(from_py_with = ranged)] port: u16,
        options: Option<PyRef<'_, ExchangeOptions>>,
    ) -> Self {
        let o = options.map_or_else(Default::default, |o| o.0.clone());
        let addr = hostport(&host, port);
        Self(zmux_http::candidate_exchange(connect(&addr), &addr, &o))
    }

    /// A WebSocket to `url` (`ws://`, or `wss://` with `tls`; kind
    /// `websocket`, as `dial_websocket`).
    #[staticmethod]
    #[pyo3(signature = (url, *, tls=None, carrier_credential=None, no_subprotocol=false))]
    fn websocket(
        url: String,
        tls: Option<PyRef<'_, TlsConfig>>,
        carrier_credential: Option<Bound<'_, PyAny>>,
        no_subprotocol: bool,
    ) -> PyResult<Self> {
        Ok(Self(
            WebSocketDial::new(&url, tls, carrier_credential, no_subprotocol)?.candidate(&url),
        ))
    }

    /// A QUIC connection to `addr`, where the client reaches the server
    /// directly (kind `quic`, as `QuicClient.dial`).
    #[staticmethod]
    #[pyo3(signature = (host, port, *, tls=None, server_name=None, lanes=zmux_quinn::LaneWindows::default().lanes, carrier_credential=None))]
    fn quic(
        host: Host,
        #[pyo3(from_py_with = ranged)] port: u16,
        tls: Option<PyRef<'_, TlsConfig>>,
        server_name: Option<String>,
        #[pyo3(from_py_with = ranged)] lanes: u32,
        carrier_credential: Option<Bound<'_, PyAny>>,
    ) -> PyResult<Self> {
        let addr = hostport(&host, port);
        let d = QuicDial::new(
            addr,
            tls,
            server_name,
            lanes,
            carrier_credential,
            zmux::adapter::DIAL_TIMEOUT,
        )?;
        Ok(Self::from_dial(
            zmux::CarrierKind::Quic,
            d,
            |mut d, request| async move {
                d.opts.credential = request
                    .resolve_credential(d.opts.credential.as_ref())
                    .cloned();
                d.open().await
            },
        ))
    }

    /// An HTTP/3 request to `url` (`https://`), sent to `addr` when given
    /// (kind `http3`, as `Http3Connection.dial`).
    #[staticmethod]
    #[pyo3(signature = (url, *, tls=None, addr=None, lanes=zmux_quinn::LaneWindows::default().lanes, carrier_credential=None))]
    fn http3(
        url: String,
        tls: Option<PyRef<'_, TlsConfig>>,
        addr: Option<(Host, u16)>,
        #[pyo3(from_py_with = ranged)] lanes: u32,
        carrier_credential: Option<Bound<'_, PyAny>>,
    ) -> PyResult<Self> {
        let d = H3Dial::new(
            url,
            tls,
            addr,
            lanes,
            carrier_credential,
            zmux::adapter::DIAL_TIMEOUT,
        )?;
        Ok(Self::from_dial(
            zmux::CarrierKind::Http3,
            d,
            |mut d, request| async move {
                d.opts.credential = request
                    .resolve_credential(d.opts.credential.as_ref())
                    .cloned();
                d.open().await
            },
        ))
    }

    /// A WebTransport session to `url` (`https://`; kind `webtransport`,
    /// as `dial_webtransport`).
    #[staticmethod]
    #[pyo3(signature = (url, *, tls=None, lanes=zmux_quinn::LaneWindows::default().lanes, carrier_credential=None))]
    fn webtransport(
        url: String,
        tls: Option<PyRef<'_, TlsConfig>>,
        #[pyo3(from_py_with = ranged)] lanes: u32,
        carrier_credential: Option<Bound<'_, PyAny>>,
    ) -> PyResult<Self> {
        let d = WebTransportDial::new(
            url,
            tls,
            lanes,
            carrier_credential,
            zmux::adapter::DIAL_TIMEOUT,
        )?;
        Ok(Self::from_dial(
            zmux::CarrierKind::WebTransport,
            d,
            |mut d, request| async move {
                d.opts.credential = request
                    .resolve_credential(d.opts.credential.as_ref())
                    .cloned();
                d.open().await
            },
        ))
    }

    /// Registers a host opener and its carrier layout, or a claim-only
    /// candidate without an opener.
    #[new]
    #[pyo3(
        signature = (id, kind, opener=None, *, layout=None),
        text_signature = "(id, kind, opener=None, *, layout=())"
    )]
    fn new(
        py: Python<'_>,
        id: &str,
        kind: &str,
        opener: Option<Py<PyAny>>,
        layout: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Self> {
        let kind = self::kind(kind)?;
        let candidate = if let Some(open) = opener {
            let lp = crate::rt::LoopRef::running(py, "Candidate")?;
            zmux::control::Candidate::new(id, kind, crate::control::opener(open, lp))
        } else {
            zmux::control::Candidate::claim_only(id, kind)
        };
        let layout = layout.map(crate::control::layout).transpose()?;
        Ok(Self(match layout {
            Some(layout) if !layout.is_empty() => candidate.with_layout(layout),
            _ => candidate,
        }))
    }

    /// Registers this candidate's identity and the host's cache key.
    #[pyo3(signature = (id, *, cache_key))]
    fn with_identity(&self, id: String, cache_key: &str) -> Self {
        let mut c = self.0.clone().with_cache_key(cache_key);
        c.id = id.as_str().into();
        Self(c)
    }

    /// Makes this candidate available for Join only.
    fn join_only(&self) -> Self {
        Self(self.0.clone().join_only())
    }

    /// Sets this candidate's tier and standby preference.
    #[pyo3(signature = (tier, *, standby=false))]
    fn with_preference(&self, tier: u64, standby: bool) -> Self {
        Self(self.0.clone().with_tier(tier).with_standby(standby))
    }

    /// The candidate's `CarrierKind`.
    #[getter]
    fn kind<'p>(&self, py: Python<'p>) -> Bound<'p, PyAny> {
        crate::typed(py, "CarrierKind", self.0.kind().name().to_owned())
    }

    /// A copy of this candidate with its carriers labelled `variant`: a kind with
    /// different variants makes different candidates, each with its own
    /// place in the cache.
    fn with_variant(&self, variant: &str) -> Self {
        Self(self.0.clone().with_variant(variant))
    }

    /// The candidate's variant, or `None`.
    #[getter]
    fn variant(&self) -> Option<&str> {
        self.0.variant().map(|v| &**v)
    }

    fn __repr__(&self) -> String {
        match self.0.variant() {
            Some(v) => format!("Candidate({}, variant={v:?})", self.0.kind()),
            None => format!("Candidate({})", self.0.kind()),
        }
    }
}

/// Authority to report sequenced observations for one cache key.
#[pyclass(frozen, module = "zmux.control")]
struct CarrierReportSource(zmux::control::CarrierReportSource);

/// An application-controlled UTC clock for anchoring carrier snapshots.
#[pyclass(frozen, module = "zmux")]
struct WallClock(Arc<AtomicI64>);

#[pymethods]
impl WallClock {
    /// Starts at the supplied signed Unix timestamp in nanoseconds.
    #[new]
    fn new(timestamp_ns: i64) -> Self {
        Self(Arc::new(AtomicI64::new(timestamp_ns)))
    }

    /// Replaces the stored timestamp. The clock may move backward.
    fn set(&self, timestamp_ns: i64) {
        self.0.store(timestamp_ns, Ordering::Relaxed);
    }

    /// Returns the stored Unix timestamp in nanoseconds.
    #[getter]
    fn timestamp_ns(&self) -> i64 {
        self.0.load(Ordering::Relaxed)
    }
}

fn wall_time(nanos: i64) -> SystemTime {
    let duration = Duration::from_nanos(nanos.unsigned_abs());
    if nanos < 0 {
        SystemTime::UNIX_EPOCH - duration
    } else {
        SystemTime::UNIX_EPOCH + duration
    }
}

/// Shared scoring history and retry admission for carrier candidates.
///
/// Scoring history has a `half_life` of 6 h by default. `drop_window`
/// sets the observation period (60 s), `performance_window` the default
/// lifetime of performance samples (60 s), and `health_reset` the continuous
/// healthy interval that clears cooldown (10 min). Durations are in seconds.
///
/// `backoff` defaults to 1 s to 6 h with up to 20% downward jitter.
/// `retry_profile` defaults to no short-drop floor. The short-drop-resilient
/// profile uses 30 s to 30 min with ±20% jitter and a 10 min floor after
/// three short drops in 10 min.
#[pyclass(frozen, module = "zmux.control")]
pub(crate) struct CarrierCache(pub(crate) zmux::control::CarrierCache);

fn cache_error(error: zmux::control::CarrierCacheError) -> PyErr {
    use zmux::control::CarrierCacheError as E;
    let name = match error {
        E::Format => "CarrierCacheFormatError",
        E::Limit => "CarrierCacheLimitError",
        _ => "CarrierCacheValueError",
    };
    crate::new_err(name, error.to_string())
}

#[pymethods]
impl CarrierCache {
    /// Creates an empty cache with optional scoring and retry settings.
    #[new]
    #[pyo3(signature = (*, half_life=None, drop_window=None, performance_window=None,
        health_reset=None, backoff=None, retry_profile=None, kind_priors=None,
        import_limit=Some(zmux::control::DEFAULT_CARRIER_CACHE_IMPORT_ENTRIES),
        import_byte_limit=Some(zmux::control::DEFAULT_CARRIER_CACHE_IMPORT_BYTES),
        max_entries=Some(zmux::control::DEFAULT_CARRIER_CACHE_ENTRIES.get()),
        clock_domain=None, wall_clock=None,
        rtt_quantizer=None))]
    fn new(
        half_life: Option<f64>,
        drop_window: Option<f64>,
        performance_window: Option<f64>,
        health_reset: Option<f64>,
        backoff: Option<Bound<'_, PyAny>>,
        retry_profile: Option<&str>,
        kind_priors: Option<Bound<'_, PyDict>>,
        #[pyo3(from_py_with = crate::ranged_opt)] import_limit: Option<usize>,
        #[pyo3(from_py_with = crate::ranged_opt)] import_byte_limit: Option<usize>,
        #[pyo3(from_py_with = crate::ranged_opt)] max_entries: Option<usize>,
        clock_domain: Option<&crate::host::ClockDomain>,
        wall_clock: Option<&WallClock>,
        rtt_quantizer: Option<Py<PyAny>>,
    ) -> PyResult<Self> {
        let mut config = zmux::control::CarrierCacheConfig::default();
        if let Some(map) = rtt_quantizer {
            if !Python::attach(|py| map.bind(py).is_callable()) {
                return Err(pyo3::exceptions::PyTypeError::new_err(
                    "rtt_quantizer is a callable",
                ));
            }
            // A failing callable leaves the score on the unquantized RTT.
            config = config.with_rtt_quantizer(move |rtt| {
                Python::attach(|py| {
                    map.bind(py)
                        .call1((rtt.as_secs_f64(),))
                        .and_then(|v| v.extract::<f64>())
                        .map_err(|e| e.write_unraisable(py, None))
                        .ok()
                        .and_then(|s| Duration::try_from_secs_f64(s).ok())
                        .unwrap_or(rtt)
                })
            });
        }
        if let Some(clock) = wall_clock {
            let timestamp = clock.0.clone();
            config = config.with_wall_clock(move || wall_time(timestamp.load(Ordering::Relaxed)));
        }
        if let Some(domain) = clock_domain {
            config.clock_domain = domain.0.clone();
        }
        for (name, input, target) in [
            ("half_life", half_life, &mut config.half_life),
            ("drop_window", drop_window, &mut config.drop_window),
            (
                "performance_window",
                performance_window,
                &mut config.performance_window,
            ),
            ("health_reset", health_reset, &mut config.health_reset),
        ] {
            if let Some(input) = input {
                *target = seconds(name, input)?;
            }
        }
        if let Some(backoff) = &backoff {
            config.backoff = crate::backoff_of(backoff)?;
        }
        match retry_profile {
            None => {}
            Some("short_drop_resilient") if backoff.is_none() => {
                config = config.with_short_drop_resilience();
            }
            Some("short_drop_resilient") => {
                return Err(PyValueError::new_err(
                    "backoff and retry_profile are mutually exclusive",
                ));
            }
            Some(_) => return Err(PyValueError::new_err("unknown cache retry profile")),
        }
        if let Some(priors) = kind_priors {
            for (key, prior) in priors.iter() {
                config
                    .kind_priors
                    .insert(kind(key.extract::<&str>()?)?, prior.extract()?);
            }
        }
        config.import_limit = import_limit;
        config.import_byte_limit = import_byte_limit;
        config.max_entries = max_entries
            .map(|n| {
                std::num::NonZeroUsize::new(n)
                    .ok_or_else(|| PyValueError::new_err("max_entries is at least 1, or None"))
            })
            .transpose()?;
        Ok(Self(
            zmux::control::CarrierCache::new(config).map_err(crate::config_err)?,
        ))
    }

    /// Reads the resident-entry and import-truncation counters.
    fn stats<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let s = self.0.stats();
        crate::types(py)?.getattr("CarrierCacheStats")?.call1((
            s.entries,
            s.pinned,
            s.evictions,
            s.import_truncated,
        ))
    }

    /// Reads retry pacing and suppression counters for a candidate.
    #[pyo3(signature = (key, *, kind, variant=""))]
    fn retry_metrics<'py>(
        &self,
        py: Python<'py>,
        key: &str,
        kind: &str,
        variant: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let m = self.0.retry_metrics(key, self::kind(kind)?, variant);
        let suppressions = PyDict::new(py);
        for (reason, count) in m.suppressions {
            suppressions.set_item(reason.name(), count)?;
        }
        crate::types(py)?.getattr("RetryMetrics")?.call1((
            m.attempted_starts,
            m.recovery_nominal.as_secs_f64(),
            m.recovery_sampled.as_secs_f64(),
            crate::host::at(py, m.recovery_retry_at)?,
            m.faults,
            suppressions,
            crate::dur(m.elapsed),
            m.remaining.as_secs_f64(),
            m.in_flight,
        ))
    }

    /// Reads the decayed score, observations and current cooldown.
    #[pyo3(signature = (key, *, kind, variant=""))]
    fn score<'py>(
        &self,
        py: Python<'py>,
        key: &str,
        kind: &str,
        variant: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let score = self.0.score(key, self::kind(kind)?, variant);
        let types = crate::types(py)?;
        let cooldown = score
            .cooldown
            .map(|value| {
                types.getattr("Cooldown")?.call1((
                    value.reason.map(|v| crate::kind_of(&v)),
                    crate::host::at(py, value.started_at)?,
                    value.nominal_wait.as_secs_f64(),
                    crate::dur(value.sampled_wait),
                    crate::monotonic(py, value.retry_at)?,
                    value.remaining.as_secs_f64(),
                ))
            })
            .transpose()?;
        let d = PyDict::new(py);
        d.set_item("score", score.score)?;
        d.set_item("reliability", score.reliability)?;
        d.set_item("attempts", score.attempts)?;
        d.set_item("weight", score.weight)?;
        d.set_item("success_weight", score.success_weight)?;
        d.set_item("window_survived", score.window_survived)?;
        d.set_item("short_drops", score.short_drops)?;
        d.set_item("post_window_faults", score.post_window_faults)?;
        d.set_item("age", crate::dur(score.age))?;
        d.set_item("cooldown", cooldown)?;
        d.set_item("post_window_seconds", score.post_window_seconds)?;
        d.set_item("rtt", measurement(py, score.rtt)?)?;
        d.set_item("rate", measurement(py, score.rate)?)?;
        d.set_item("cooldown_level", score.cooldown_level)?;
        types.getattr("CarrierScore")?.call((), Some(&d))
    }

    /// Registers an independent sequence space for observations of one carrier key.
    #[pyo3(signature = (key, *, kind, variant=""))]
    fn register_report_source(
        &self,
        key: &str,
        kind: &str,
        variant: &str,
    ) -> PyResult<CarrierReportSource> {
        Ok(CarrierReportSource(self.0.register_report_source(
            key,
            self::kind(kind)?,
            variant,
        )))
    }

    /// Applies a typed observation once. Returns whether the observation was new.
    /// For SURVIVED, `at` ends the observation window (now if omitted).
    /// The member joined one `drop_window` earlier.
    #[pyo3(signature = (source, *, sequence, outcome, observation=None))]
    fn report(
        &self,
        source: &CarrierReportSource,
        #[pyo3(from_py_with = ranged)] sequence: u64,
        outcome: &str,
        observation: Option<Bound<'_, PyAny>>,
    ) -> PyResult<bool> {
        use zmux::control::CacheOutcome as O;
        let outcome = match outcome {
            "usable" => O::Usable,
            "failed" => O::Failed,
            "rejected" => O::Rejected,
            "survived" => O::Survived,
            "short_drop" => O::ShortDrop,
            "late_drop" => O::LateDrop,
            "lifetime" => O::Lifetime,
            "performance" => O::Performance,
            "recovered" => O::Recovered,
            _ => {
                return Err(PyValueError::new_err(format!(
                    "unknown cache outcome {outcome:?}"
                )));
            }
        };
        let mut sample = zmux::control::CarrierObservation::default();
        if let Some(value) = observation {
            sample.at = value
                .getattr("at")?
                .extract::<Option<f64>>()?
                .map(|v| crate::host::instant(value.py(), "at", v))
                .transpose()?;
            sample.duration = crate::field_secs("duration", &value.getattr("duration")?)?;
            sample.rtt = crate::field_opt_secs("rtt", &value.getattr("rtt")?)?;
            sample.rate = crate::field_count("rate", &value.getattr("rate")?)?;
            sample.valid_for = crate::field_secs("valid_for", &value.getattr("valid_for")?)?;
        }
        self.0
            .report_from(&source.0, sequence, outcome, sample)
            .map_err(cache_error)
    }

    /// Exports the cache snapshot as UTF-8 JSON bytes.
    fn export(&self, py: Python<'_>) -> PyResult<crate::rt::Bin> {
        py.detach(|| self.0.export())
            .map(crate::rt::Bin::from)
            .map_err(cache_error)
    }

    /// Validates and atomically merges a cache snapshot.
    fn import_snapshot(
        &self,
        py: Python<'_>,
        snapshot: &Bound<'_, pyo3::types::PyBytes>,
    ) -> PyResult<()> {
        let snapshot = snapshot.as_bytes();
        py.detach(|| self.0.import(snapshot)).map_err(cache_error)
    }
}

fn measurement(
    py: Python<'_>,
    value: Option<zmux::control::CarrierMeasurement>,
) -> PyResult<Option<Bound<'_, PyAny>>> {
    let Some(value) = value else {
        return Ok(None);
    };
    let source = match value.source {
        Some(zmux::control::CarrierMeasurementSource::Protocol) => Some("protocol"),
        Some(zmux::control::CarrierMeasurementSource::HostReport) => Some("host_report"),
        _ => None,
    };
    let types = crate::types(py)?;
    let source = source
        .map(|source| types.getattr("CarrierMeasurementSource")?.call1((source,)))
        .transpose()?;
    types
        .getattr("CarrierMeasurement")?
        .call1((
            value.value,
            value.age.as_secs_f64(),
            value.valid_for.as_secs_f64(),
            source,
        ))
        .map(Some)
}

pub(crate) fn kind(name: &str) -> PyResult<zmux::CarrierKind> {
    zmux::CarrierKind::from_name(name)
        .ok_or_else(|| PyValueError::new_err(format!("unknown carrier kind {name:?}")))
}

pub(crate) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Candidate>()?;
    m.add_class::<CarrierCache>()?;
    m.add_class::<CarrierReportSource>()?;
    m.add_class::<WallClock>()?;
    Ok(())
}
