"""Binding mapping checks for quota carrier affinity.

The shared quota-affinity scenarios are read by the three core
implementations (Go, Rust and Java). This file checks only that the binding
maps the configuration (unset hold, `ReturnHold.never()`, `ReturnHold.after()`
and its negative-value error) and that a real controller's events, counters
and snapshot fields reach Python with the right names and values.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field, replace
from datetime import timedelta

import pytest
import dataclasses
import zmux
from zmux import _zmux
from support import (
    LOOPBACK,
    TEST_HOOKS,
    WATCHDOG,
    CallbackSignal,
    manual_clock,
    until,
)

# Long enough that a fault's cooldown outlasts each test on a loaded host.
BACKOFF = zmux.Backoff(60.0, max=600.0, jitter=0.0)

pytestmark = pytest.mark.skipif(not TEST_HOOKS, reason="needs the test-hooks build")


def config() -> zmux.Config:
    return zmux.Config(
        multipath=zmux.MultipathConfig(
            steady_attachments=8,
            pipe_auth=zmux.PipeAuth(psk=bytes(32), end_to_end=True),
        ),
        scheduling=zmux.Scheduling(probation=None),
    )


def target(
    revision: int, count: int, affinity: zmux.control.QuotaAffinity | None
) -> zmux.control.SessionTarget:
    quota = zmux.control.MemberQuota(
        "q",
        count=count,
        directions=zmux.Directions.BOTH,
        candidates=(
            zmux.control.TargetCandidate("x"),
            zmux.control.TargetCandidate("y"),
        ),
        affinity=affinity,
    )
    return zmux.control.SessionTarget(
        revision, groups=(zmux.control.GroupTarget("g", quotas=(quota,)),)
    )


@dataclass
class Harness:
    cache: zmux.control.CarrierCache
    controller: zmux.control.SessionController
    session: zmux.Session
    control: zmux.control.SessionControl
    affinity: zmux.control.QuotaAffinity | None
    starts: list[str]
    events: list[zmux.QuotaCarrierChanged] = field(default_factory=list)
    # The collector task appends after the session commit that raised the
    # event, so waits on `events` follow the collector, not the session.
    collected: CallbackSignal = field(default_factory=CallbackSignal)
    revision: int = 1
    faults: int = 0

    def target(self, count: int) -> zmux.control.SessionTarget:
        return target(self.revision, count, self.affinity)

    def complete(self) -> list[zmux.MemberSnapshot]:
        return [m for m in self.control.snapshot().members if m.complete]

    async def grow(self, count: int) -> None:
        self.revision += 1
        self.control.set_target(self.target(count))
        await until(
            self.control,
            lambda: (
                len(self.complete()) >= count and not self.control.snapshot().attempts
            ),
        )

    def fault(self, name: str) -> None:
        """Commits one ordinary cooldown round for the candidate."""
        source = self.cache.register_report_source(name, kind="streaming")
        self.faults += 1
        assert self.cache.report(
            source, sequence=self.faults, outcome=zmux.control.CacheOutcome.FAILED
        )

    def view(self) -> zmux.control.QuotaAffinityView:
        (view,) = self.control.snapshot().affinity
        return view


@asynccontextmanager
async def harness(
    affinity: zmux.control.QuotaAffinity | None,
    *,
    cfg: zmux.Config | None = None,
    clock: _zmux._TestClock | None = None,
) -> AsyncIterator[Harness]:
    """A controller session to the harness listener.

    With a manual `clock` (the clock domain of `cfg`) the graceful close at
    exit advances it: the close waits for the peer's `PIPE_ACK`, which the peer
    may delay by its `zmux_max_ack_delay` on that clock.
    """
    if cfg is None:
        cfg = config()
    async with asyncio.timeout(WATCHDOG), zmux.Listener(config=cfg) as listener:
        address = await listener.serve_tcp(LOOPBACK, 0)
        starts: list[str] = []
        accepted: list[zmux.Session] = []

        def candidate(name: str, tier: int) -> zmux.control.Candidate:
            async def dial(_: zmux.OpenRequest) -> tuple[zmux.PipeIo]:
                starts.append(name)
                return (await zmux.dial_tcp(*address),)

            return (
                zmux.control.Candidate.custom(
                    "streaming",
                    layout=(zmux.AttachmentSpec(zmux.Directions.BOTH),),
                    open=dial,
                )
                .with_identity(name, cache_key=name)
                .with_preference(tier)
            )

        cache = zmux.control.CarrierCache(
            backoff=BACKOFF, clock_domain=cfg.runtime.clock_domain
        )
        controller = zmux.control.SessionController(
            "affinity",
            candidates=[candidate("x", 0), candidate("y", 1)],
            cache=cache,
            clock_domain=cfg.runtime.clock_domain,
        )
        h: Harness | None = None
        try:
            session, control = await controller.open(target(1, 1, affinity), config=cfg)
            accepted.append(await listener.accept())
            assert control is not None
            h = Harness(cache, controller, session, control, affinity, starts)

            async def collect() -> None:
                async for event in session.events():
                    if isinstance(event, zmux.QuotaCarrierChanged):
                        assert h is not None
                        h.events.append(event)
                        h.collected.notify()

            collector = asyncio.create_task(collect())
            ticker: asyncio.Task[None] | None = None
            try:
                async with session:
                    try:
                        yield h
                    finally:
                        if clock is not None:
                            ticker = asyncio.create_task(tick(clock))
            finally:
                for task in (collector, ticker):
                    if task is not None:
                        task.cancel()
                        await asyncio.gather(task, return_exceptions=True)
        finally:
            for s in accepted:
                s.abort(0)
            controller.close()
            await controller.done()
            await asyncio.gather(*(s.wait_closed() for s in accepted))


async def tick(clock: _zmux._TestClock) -> None:
    """Lets manual time pass, a default `zmux_max_ack_delay` per step."""
    while True:
        await asyncio.sleep(0.01)
        clock.advance(0.025)


def test_affinity_config_mapping() -> None:
    assert (
        zmux.control.MemberQuota(
            "q", count=1, directions=zmux.Directions.BOTH, candidates=()
        ).affinity
        is None
    )
    default = zmux.control.QuotaAffinity()
    assert default.return_hold is None
    assert default.effective_return_hold() == 600.0
    assert zmux.control.QuotaAffinity(return_hold=None).effective_return_hold() == 600.0
    assert zmux.control.QuotaAffinity.DEFAULT_RETURN_HOLD == 600.0
    never = zmux.control.QuotaAffinity(return_hold=zmux.control.ReturnHold.never())
    assert never.effective_return_hold() is None
    assert zmux.control.ReturnHold.after(
        timedelta(minutes=5)
    ) == zmux.control.ReturnHold.after(300)
    assert zmux.control.ReturnHold.after(0).seconds == 0.0
    with pytest.raises(ValueError):
        zmux.control.ReturnHold.after(-1)
    switches = zmux.control.AffinitySwitches(failover=2, returned=1, removed=3)
    assert switches.get(zmux.control.AffinityCause.FAILOVER) == 2
    assert switches.get("return") == 1
    assert switches.get(zmux.control.AffinityCause.REMOVED) == 3
    assert switches.get(zmux.control.AffinityCause.INITIAL) == 0
    assert switches.get(zmux.control.AffinityCause.ADOPTED) == 0


async def test_initial_anchor_maps_event_and_view() -> None:
    async with harness(zmux.control.QuotaAffinity()) as h:
        await h.grow(4)
        assert h.starts == ["x", "x", "x", "x"]
        assert h.view().anchor == "x"
        await until(h.collected, lambda: bool(h.events))
        assert [(e.from_, e.to, e.cause) for e in h.events] == [
            (None, "x", zmux.control.AffinityCause.INITIAL)
        ]
        assert h.events[0].group == "g" and h.events[0].quota == "q"
        assert h.events[0].blocker is None
        assert h.control.snapshot().affinity_switches == zmux.control.AffinitySwitches()


async def test_failover_maps_blocker_and_counters() -> None:
    async with harness(zmux.control.QuotaAffinity()) as h:
        h.fault("x")
        await h.grow(2)
        assert h.starts == ["x", "y"]
        assert h.view().anchor == "y"
        await until(h.collected, lambda: len(h.events) >= 2)
        assert [(e.from_, e.to, e.cause, e.blocker) for e in h.events] == [
            (None, "x", zmux.control.AffinityCause.INITIAL, None),
            (
                "x",
                "y",
                zmux.control.AffinityCause.FAILOVER,
                "cooling",
            ),
        ]
        assert isinstance(h.events[1].cause, zmux.control.AffinityCause)
        assert h.control.snapshot().affinity_switches == zmux.control.AffinitySwitches(
            failover=1, returned=0, removed=0
        )


@pytest.mark.parametrize(
    ("affinity", "hold"),
    [
        (zmux.control.QuotaAffinity(), 600.0),
        (zmux.control.QuotaAffinity(return_hold=zmux.control.ReturnHold.never()), None),
    ],
)
async def test_return_hold_maps_to_view(
    affinity: zmux.control.QuotaAffinity, hold: float | None
) -> None:
    assert affinity.effective_return_hold() == hold
    async with harness(affinity) as h:
        h.fault("x")
        await h.grow(2)
        view = h.view()
        assert view.anchor == "y"
        cooldown = h.cache.score("x", kind="streaming").cooldown
        assert cooldown is not None
        retry = cooldown.retry_at
        if hold is None:
            assert view.return_candidate is None
            assert view.return_eligible_at is None
        else:
            assert view.return_candidate == "x"
            assert view.return_eligible_at is not None
            assert view.return_eligible_at == pytest.approx(retry + hold, abs=1e-3)


async def test_replacement_avoidance_and_snapshot_mapping() -> None:
    clock = manual_clock()
    cfg = config().replace(
        runtime=dataclasses.replace(config().runtime, clock_domain=clock.domain)
    )
    async with harness(None, cfg=cfg, clock=clock) as h:
        (member,) = h.complete()
        gone = member.id + 1
        expiry = 2.375
        until_at = clock.domain.now() + expiry
        intent = zmux.control.ReplaceIntent(
            "replace",
            members=(member.id, gone),
            avoid=(
                zmux.control.CandidateAvoidance("x"),
                zmux.control.CandidateAvoidance("y", until=until_at),
            ),
        )
        desired = replace(h.target(1), revision=2, replace=(intent,))
        h.control.set_target(desired)
        h.control.set_target(desired)
        await clock.wait_for_timer(expiry)
        snapshot = h.control.snapshot()
        assert snapshot.blocked == "candidate_avoided"
        metrics = h.cache.retry_metrics("x", kind="streaming")
        assert metrics.suppressions == {"candidate_avoided": 1}
        assert snapshot.next_retry == pytest.approx(until_at, rel=0, abs=1e-8)
        assert snapshot.replacements == (
            zmux.control.ReplacementState("replace", member.id, "pending", "present"),
            zmux.control.ReplacementState("replace", gone, "abandoned", "gone"),
        )
        assert h.starts == ["x"]

        clock.advance(expiry)
        await until(h.session, lambda: h.starts == ["x", "y"])


def degrade(
    h: Harness, generation: int, sequence: int, until_at: float | None
) -> zmux.control.EligibilityUpdate:
    path = h.control.snapshot().paths[0]
    return zmux.control.EligibilityUpdate(
        generation,
        sequence,
        qualifications=tuple(
            zmux.control.CandidateQualification(
                "x",
                direction,
                zmux.control.CandidateEligibility.DEGRADED,
                reference=path.quality_reference("current_rtt", direction=half),
                until=until_at,
            )
            for direction, half in (
                (zmux.Directions.SEND, zmux.PipeHalf.OUTBOUND),
                (zmux.Directions.RECEIVE, zmux.PipeHalf.INBOUND),
            )
        ),
    )


async def test_update_eligibility_maps_degradation() -> None:
    clock = manual_clock()
    cfg = config().replace(
        runtime=dataclasses.replace(config().runtime, clock_domain=clock.domain)
    )
    async with harness(None, cfg=cfg, clock=clock) as h:
        far = clock.domain.now() + 600.0

        def measured(stats: zmux.PipeStats) -> bool:
            return stats.protocol_rtt is not None and stats.receive_quality is not None

        # The controller publishes its path view only when it reconciles, and
        # a quality sample alone does not wake it: wait for the session's own
        # sample, then commit a target so the next snapshot carries it.
        await until(h.session, lambda: measured(h.session.observation.pipe_stats()[0]))
        h.revision += 1
        h.control.set_target(h.target(1))
        await until(h.control, lambda: measured(h.control.snapshot().paths[0].stats))
        h.control.update_eligibility(degrade(h, 1, 1, far))
        await h.grow(2)
        assert h.starts == ["x", "y"]
        # The sequence strictly increases within a generation.
        with pytest.raises(zmux.control.SessionControllerError):
            h.control.update_eligibility(degrade(h, 1, 1, far))
        # A new generation clears every earlier fact and restarts the sequence.
        h.control.update_eligibility(zmux.control.EligibilityUpdate(2, 1))
        with pytest.raises(zmux.control.SessionControllerError):
            h.control.update_eligibility(
                zmux.control.EligibilityUpdate(
                    2,
                    2,
                    qualifications=(
                        zmux.control.CandidateQualification(
                            "missing",
                            zmux.Directions.SEND,
                            zmux.control.CandidateEligibility.UNKNOWN,
                        ),
                    ),
                )
            )
        # Rust judges the evidence: a missing reference, or one that never
        # expires (`health`), is not current.
        health = h.control.snapshot().paths[0].quality_reference()
        for reference in (None, health):
            with pytest.raises(zmux.control.SessionControllerError):
                h.control.update_eligibility(
                    zmux.control.EligibilityUpdate(
                        2,
                        2,
                        qualifications=(
                            zmux.control.CandidateQualification(
                                "x",
                                zmux.Directions.SEND,
                                zmux.control.CandidateEligibility.DEGRADED,
                                reference=reference,
                            ),
                        ),
                    )
                )
        with pytest.raises(TypeError, match="CandidateEligibility"):
            h.control.update_eligibility(
                zmux.control.EligibilityUpdate(
                    2,
                    2,
                    qualifications=(
                        zmux.control.CandidateQualification(
                            "x",
                            zmux.Directions.SEND,
                            "degraded",  # type: ignore[arg-type]
                        ),
                    ),
                )
            )
        with pytest.raises(ValueError, match="generation"):
            h.control.update_eligibility(zmux.control.EligibilityUpdate(0, 1))
        with pytest.raises(ValueError, match="degraded"):
            h.control.update_eligibility(
                zmux.control.EligibilityUpdate(
                    2,
                    3,
                    qualifications=(
                        zmux.control.CandidateQualification(
                            "x",
                            zmux.Directions.SEND,
                            zmux.control.CandidateEligibility.HEALTHY,
                            until=far,
                        ),
                    ),
                )
            )
