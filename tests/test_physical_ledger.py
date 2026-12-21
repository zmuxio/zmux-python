"""Host physical accounting and datagram evidence generation bindings."""

import time

import pytest
import zmux

from support import tcp_pair


def test_physical_ledger_keeps_coverage_across_a_common_cut() -> None:
    leg = zmux.PhysicalLegId("line", leg="leg", direction=zmux.PhysicalDirection.SEND)
    missing = zmux.PhysicalLegId(
        "line", leg="leg", direction=zmux.PhysicalDirection.RECEIVE
    )
    old = zmux.PhysicalObserver("old", boundary="uplink", scope="whole_leg")
    new = zmux.PhysicalObserver("new", boundary="uplink", scope="whole_leg")
    ledger = zmux.PhysicalLedger(
        (zmux.PhysicalLegConfig(leg, observer=old), zmux.PhysicalLegConfig(missing))
    )
    at = time.monotonic()
    first = zmux.PhysicalCounter(
        at, generation=1, bytes=40, from_zero=True, final_cut=True
    )
    ledger.observe(leg, observer=old.name, counter=first)
    ledger.observe(leg, observer=old.name, counter=first)
    ledger.replace_observer(
        leg, observer=new, baseline=zmux.PhysicalCounter(at, generation=1, bytes=100)
    )
    with pytest.raises(ValueError, match="non-authoritative"):
        ledger.observe(leg, observer=old.name, counter=first)
    ledger.observe(
        leg,
        observer=new.name,
        counter=zmux.PhysicalCounter(at + 1, generation=1, bytes=170, final_cut=True),
    )
    exact = ledger.snapshot(leg)
    assert exact.precision is zmux.PhysicalPrecision.EXACT
    assert exact.known_bytes == 110
    assert exact.final_cut and not exact.gaps
    total = ledger.snapshot()
    assert total.precision is zmux.PhysicalPrecision.LOWER_BOUND
    assert total.missing_legs == (missing,)


def test_physical_ledger_preserves_gap_details() -> None:
    leg = zmux.PhysicalLegId(
        "line", leg="leg", direction=zmux.PhysicalDirection.RECEIVE
    )
    observer = zmux.PhysicalObserver("provider", boundary="uplink", scope="whole_leg")
    ledger = zmux.PhysicalLedger((zmux.PhysicalLegConfig(leg, observer=observer),))
    ledger.observe(
        leg,
        observer=observer.name,
        counter=zmux.PhysicalCounter(
            time.monotonic(),
            generation=42,
            bytes=10,
            from_zero=True,
            missing_traffic=("control",),
        ),
    )
    ledger.finish(leg)
    view = ledger.snapshot()
    assert view.known_bytes == 10
    assert view.precision is zmux.PhysicalPrecision.LOWER_BOUND
    assert view.gaps == (
        zmux.PhysicalGap(
            leg=leg,
            generation=42,
            observer=observer.name,
            reason=zmux.PhysicalGapReason.MISSING_TRAFFIC,
            traffic="control",
        ),
        zmux.PhysicalGap(
            leg=leg,
            generation=42,
            observer=observer.name,
            reason=zmux.PhysicalGapReason.TAIL,
            traffic=None,
        ),
    )


async def test_datagram_source_generation_must_advance_on_a_supported_path() -> None:
    config = zmux.Config(enable_datagrams=True)
    async with tcp_pair(config, config) as (client, _, _):
        pipe = client.pipe(0)
        assert pipe is not None
        with pytest.raises(zmux.InvalidArgumentError):
            zmux.adapter.set_datagram_source_generation(pipe, 0, native=False)
        zmux.adapter.set_datagram_source_generation(pipe, 2, native=False)
        with pytest.raises(zmux.InvalidArgumentError):
            zmux.adapter.set_datagram_source_generation(pipe, 2, native=False)
        with pytest.raises(zmux.InvalidArgumentError):
            zmux.adapter.set_datagram_source_generation(pipe, 1, native=False)
        zmux.adapter.set_datagram_source_generation(pipe, 3, native=False)
        with pytest.raises(zmux.InvalidArgumentError):
            zmux.adapter.set_datagram_source_generation(pipe, 4, native=True)
