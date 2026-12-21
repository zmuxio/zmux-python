"""Shared CarrierCache vectors exercised through the native binding."""

import json
from pathlib import Path
from typing import Any

import pytest
import zmux
from cache_vectors import CacheVector
from support import TEST_HOOKS

VECTORS = json.loads(
    (Path(__file__).parent / "testdata" / "carrier-cache" / "vectors.json").read_text()
)
KEY = tuple(VECTORS["default_key"])


@pytest.mark.skipif(not TEST_HOOKS, reason="needs a native monotonic clock domain")
@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda case: case["name"])
def test_next_batch_h_shared_cache_vectors(case: dict[str, Any]) -> None:
    run = CacheVector(
        VECTORS["clock_start"], default_key=KEY, backoff=case.get("backoff")
    )
    run.run(case["steps"])


@pytest.mark.skipif(not TEST_HOOKS, reason="needs a native monotonic clock domain")
@pytest.mark.parametrize("case", VECTORS["snapshots"], ids=lambda case: case["name"])
def test_next_batch_h_cache_snapshot_clock_rollback(case: dict[str, Any]) -> None:
    exporter = CacheVector(VECTORS["clock_start"], default_key=KEY)
    exporter.run(case["exporter"])
    importer = CacheVector(case["import_at"], default_key=KEY)
    importer.cache.import_snapshot(exporter.cache.export())
    assert importer.run(case["importer"]) == case["expected"]


def test_next_batch_h_cache_report_replay_and_snapshot_order() -> None:
    cache = zmux.control.CarrierCache()
    for key, kind, variant in (
        ("z", "quic", "v"),
        ("a", "streaming", "z"),
        ("a", "streaming", "a"),
        ("a", "quic", ""),
    ):
        source = cache.register_report_source(key, kind=kind, variant=variant)
        assert cache.report(
            source, sequence=1, outcome=zmux.control.CacheOutcome.FAILED
        )
        assert not cache.report(
            source, sequence=1, outcome=zmux.control.CacheOutcome.USABLE
        )
        score = cache.score(key, kind=kind, variant=variant)
        assert score.attempts == 1 and score.cooldown is not None
    exported = cache.export()
    snapshot = json.loads(exported)
    assert "version" not in snapshot
    entries = snapshot["entries"]
    keys = [(row["key"], row["kind"], row["variant"]) for row in entries]
    assert keys == sorted(keys)
    restored = zmux.control.CarrierCache()
    restored.import_snapshot(exported)
    retry = restored.score("z", kind="quic", variant="v").cooldown
    assert retry is not None
    restored.import_snapshot(exported)
    replay = restored.score("z", kind="quic", variant="v").cooldown
    assert replay is not None and retry.retry_at == replay.retry_at


@pytest.mark.skipif(not TEST_HOOKS, reason="needs a native monotonic clock domain")
def test_next_batch_h_imports_go_cache_snapshot_with_version() -> None:
    data = (
        Path(__file__).parent / "testdata" / "carrier-cache" / "go-v2.json"
    ).read_bytes()
    assert json.loads(data)["version"] == 2
    run = CacheVector(
        "2027-01-15T08:00:02Z",
        default_key=KEY,
        backoff={"min_ms": 30000, "max_ms": 1800000, "jitter_down": 0, "jitter_up": 0},
    )
    run.cache.import_snapshot(data)
    score = run.cache.score("shared", kind="streaming", variant="go")
    assert score.attempts == 1 and score.age == 2
    assert score.cooldown is not None and score.cooldown.remaining == 28
    assert run.cache.score("first", kind="quic").attempts == 1
    run.cache.import_snapshot(data)
    assert run.cache.score("shared", kind="streaming", variant="go") == score
    entries = json.loads(run.cache.export())["entries"]
    assert [row["key"] for row in entries] == ["first", "shared"]


@pytest.mark.skipif(not TEST_HOOKS, reason="needs a native monotonic clock domain")
def test_cache_exposes_each_measurement_and_its_original_validity() -> None:
    run = CacheVector(VECTORS["clock_start"], default_key=KEY)
    key, kind, variant = KEY

    def score() -> zmux.control.CarrierScore:
        return run.cache.score(key, kind=kind, variant=variant)

    empty = score()
    assert empty.age is None
    assert empty.rtt is None
    assert empty.rate is None
    source = run.cache.register_report_source(key, kind=kind, variant=variant)
    assert run.cache.report(
        source,
        sequence=1,
        outcome=zmux.control.CacheOutcome.PERFORMANCE,
        observation=zmux.control.CarrierObservation(rtt=0.0, valid_for=5),
    )
    run.clock.advance(2)
    assert run.cache.report(
        source,
        sequence=2,
        outcome=zmux.control.CacheOutcome.PERFORMANCE,
        observation=zmux.control.CarrierObservation(rate=2_500_000),
    )
    reported = score()
    assert reported.age is None
    host = zmux.control.CarrierMeasurementSource.HOST_REPORT
    assert reported.rtt == zmux.control.CarrierMeasurement(0.0, 2, 5, host)
    assert reported.rate == zmux.control.CarrierMeasurement(2_500_000, 0, 60, host)
    snapshot = run.cache.export()
    run.restart()
    run.cache.import_snapshot(snapshot)
    imported = score()
    assert imported.rtt == zmux.control.CarrierMeasurement(0.0, 2, 5, None)
    assert imported.rate == zmux.control.CarrierMeasurement(2_500_000, 0, 60, None)
    run.clock.advance(3)
    expired = score()
    assert expired.rtt is None
    assert expired.rate == zmux.control.CarrierMeasurement(2_500_000, 3, 60, None)
    assert expired.score < reported.score
    assert expired.post_window_seconds == 0
    source = run.cache.register_report_source(key, kind=kind, variant=variant)
    assert run.cache.report(
        source,
        sequence=1,
        outcome=zmux.control.CacheOutcome.LIFETIME,
        observation=zmux.control.CarrierObservation(duration=10),
    )
    assert score().post_window_seconds == pytest.approx(9.9983956643, rel=1e-8)
