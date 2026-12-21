"""The receive direction's quality projection and the first protocol RTT wait.

The scripted tests drive a session over `pipe_pair()` with hand-built records
and a manually advanced clock, so every value is the exact consequence of the
frames and the clock steps written here; nothing waits for real time.
"""

from __future__ import annotations

import asyncio
import dataclasses
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any, NamedTuple

import pytest
import zmux
from scripted_peer import (
    LOAD_BACKLOGGED,
    ScriptedPeer,
    pipe_ack,
    pipe_quality,
    qx_ping_response,
    stream,
    transport_parameters,
)
from support import (
    QUIET_LIVENESS,
    TEST_HOOKS,
    WATCHDOG,
    connected_carriers,
    manual_clock,
    tcp_pair,
    until,
)
from zmux import _zmux

QUIET = dataclasses.replace(QUIET_LIVENESS, suspect_floor=3600)
SECOND = 1_000_000
INBOUND = zmux.PipeHalf.INBOUND


class Scripted(NamedTuple):
    session: zmux.Session
    pipe: zmux.Pipe
    peer: ScriptedPeer
    ping: int
    clock: _zmux._TestClock


@asynccontextmanager
async def scripted(
    *, pipe_acks: bool = True, first_frames: tuple[bytes, ...] = (), **options: Any
) -> AsyncIterator[Scripted]:
    """A client session whose only carrier is the scripted peer's, which offers
    pipe acknowledgements, ACK Time and peer quality."""
    clock = manual_clock()
    config = zmux.Config(
        runtime=zmux.RuntimeConfig(clock_domain=clock.domain),
        timeouts=zmux.Timeouts(max_idle_timeout=None),
        scheduling=zmux.Scheduling(liveness=QUIET, **options),
    )
    pipe_io, end = zmux.adapter.pipe_pair()
    peer = ScriptedPeer(end)
    connect = asyncio.ensure_future(
        zmux.Session.start(pipe_io, role=zmux.Role.CLIENT, config=config)
    )
    async with asyncio.timeout(WATCHDOG):
        session, ping = await peer.bootstrap(
            transport_parameters(
                pipe_acks=pipe_acks, ack_time=pipe_acks, peer_quality=pipe_acks
            ),
            connect,
            first_frames=first_frames,
        )
        pipe = session.pipe(0)
        assert pipe is not None
        try:
            yield Scripted(session, pipe, peer, ping, clock)
        finally:
            await end_session(Scripted(session, pipe, peer, ping, clock))


async def end_session(s: Scripted) -> None:
    """Half-close the scripted peer so close never depends on when
    the background task arms its linger timer on the manual clock."""
    s.session.abort(0)
    await s.peer.end.write(b"")
    await asyncio.gather(s.session.wait_closed(), s.peer.drain())


async def elicit(s: Scripted) -> None:
    """Has the session write one stream byte, and the peer read its record."""
    send, _ = await s.session.open_bi()
    await send.write(b"first RTT")
    await s.peer.record_with(b"first RTT")


async def acknowledge(s: Scripted, *, at: int) -> None:
    """The peer acknowledges every byte the session wrote, ACK Time `at` µs."""
    await s.peer.send(pipe_ack(s.peer.received, ack_time=at))


def snapshot(pipe: zmux.Pipe) -> zmux.PipeStats:
    stats = pipe.stats()
    assert stats is not None
    return stats


def receive(pipe: zmux.Pipe) -> zmux.ReceiveQuality:
    quality = snapshot(pipe).receive_quality
    assert quality is not None
    return quality


def rtt_of(pipe: zmux.Pipe) -> zmux.QualityObservation[float]:
    rtt = receive(pipe).rtt
    assert rtt is not None
    return rtt


async def measured(s: Scripted, *, window_gap: float = 0.5) -> None:
    """Two acknowledgements 0.5 s apart on the clock, the second 20 ms later
    on the peer's: a 50 ms RTT sample at the first and a 20 ms queue delay."""
    await elicit(s)
    s.clock.advance(0.05)
    await acknowledge(s, at=SECOND)
    await until(s.session, lambda: receive(s.pipe).rtt is not None)
    s.clock.advance(window_gap)
    await acknowledge(s, at=SECOND + int(window_gap * SECOND) - 20_000)


@pytest.mark.skipif(not TEST_HOOKS, reason="needs the scripted native observation")
async def test_receive_quality_fields_map_from_rust() -> None:
    async with tcp_pair() as (client, _, _):
        stats, start, end = _zmux._path_samples(client)
    quality = stats.receive_quality
    assert quality is not None
    assert quality.rtt is not None
    # The native end converts integer nanoseconds; the sum here rounds.
    assert quality.rtt.valid_until == pytest.approx(end + 60)
    valid_until = quality.rtt.valid_until
    assert quality.rtt == zmux.QualityObservation(
        zmux.QualitySource.LOCAL, end, valid_until, 0.02
    )
    assert quality.queue_delay == ()
    assert quality.delivery == zmux.QualityObservation(
        zmux.QualitySource.PEER,
        end,
        valid_until,
        zmux.PeerDelivery(start, 0.5, 3000, 12_000),
    )
    assert quality.load == zmux.QualityObservation(
        zmux.QualitySource.PEER, end, valid_until, "CreditLimited"
    )
    loss = quality.physical_loss
    assert loss is not None
    assert (loss.source, loss.at, loss.valid_until) == (
        zmux.QualitySource.PEER,
        end,
        valid_until,
    )
    assert isinstance(loss.value.connection, int)
    assert (loss.value.batch_sequence, loss.value.sent, loss.value.lost) == (7, 100, 3)
    # The loss interval is its own: it starts and lasts apart from the delivery's.
    assert (loss.value.start, loss.value.interval) == (start, 0.75)
    assert loss.value.rate == pytest.approx(0.03)
    assert quality.accepted_delivered == (1 << 70) + 5
    assert quality.last_accepted_batch_sequence == 7
    assert zmux.PeerPhysicalLoss(1, 2, 0.0, 1.0, 0, 0).rate is None


def test_receive_quality_configuration() -> None:
    config = zmux.Config()
    assert config.scheduling.peer_quality is False
    assert config.scheduling.queue_delay_window == 0
    assert config.scheduling.peer_quality_max_age is None
    tuned = zmux.Config(
        scheduling=zmux.Scheduling(
            peer_quality=True, queue_delay_window=2.5, peer_quality_max_age=4
        )
    )
    assert (tuned.scheduling.peer_quality, tuned.scheduling.queue_delay_window) == (
        True,
        2.5,
    )
    assert tuned.scheduling.peer_quality_max_age == 4
    for invalid in (-1.0, float("nan"), float("inf")):
        with pytest.raises(ValueError, match="queue_delay_window"):
            zmux.Config(scheduling=zmux.Scheduling(queue_delay_window=invalid))
    with pytest.raises(ValueError, match="peer_quality_max_age"):
        zmux.Config(scheduling=zmux.Scheduling(peer_quality_max_age=-1))


async def test_the_receive_direction_has_no_queue_delay_unless_enabled() -> None:
    async with scripted() as s:
        await measured(s)
        before = rtt_of(s.pipe).at
        await elicit(s)
        await acknowledge(s, at=3 * SECOND)
        await until(s.session, lambda: rtt_of(s.pipe).at > before)
        quality = receive(s.pipe)
        assert quality.queue_delay == ()
        assert quality.delivery is None and quality.load is None
        assert quality.rtt is not None
        assert quality.rtt.source is zmux.QualitySource.LOCAL


async def test_queue_delay_and_the_peer_report_project_the_receive_direction() -> None:
    async with scripted(peer_quality=True) as s:
        await measured(s)
        await until(s.session, lambda: bool(receive(s.pipe).queue_delay))
        quality = receive(s.pipe)
        (queue,) = quality.queue_delay
        rtt = quality.rtt
        assert rtt is not None
        assert rtt.source is zmux.QualitySource.LOCAL
        assert rtt.value == pytest.approx(0.05)
        assert rtt.valid_until == pytest.approx(rtt.at + 30)
        assert queue.source is zmux.QualitySource.LOCAL
        assert queue.value.lane == 0
        assert queue.value.delay == pytest.approx(0.02)
        assert queue.value.downlink == pytest.approx(0.025 + 0.02)
        assert queue.at == pytest.approx(rtt.at + 0.5)
        assert queue.valid_until == pytest.approx(rtt.at + 30)
        assert quality.delivery is None and quality.physical_loss is None
        assert (quality.accepted_delivered, quality.last_accepted_batch_sequence) == (
            0,
            0,
        )

        await s.peer.send(
            pipe_quality(
                1,
                interval=100_000,
                report_delay=10_000,
                delivered=50_000,
                load=LOAD_BACKLOGGED,
            )
        )
        await until(s.session, lambda: receive(s.pipe).delivery is not None)
        quality = receive(s.pipe)
        # The report's interval ended its delay and the downlink estimate
        # (half the SRTT at the window minimum plus the queue delay) ago.
        ended = queue.at - 0.010 - 0.045
        delivery, load = quality.delivery, quality.load
        assert delivery is not None and load is not None
        assert delivery.source is load.source is zmux.QualitySource.PEER
        assert delivery.at == load.at == pytest.approx(ended)
        assert delivery.valid_until == load.valid_until == pytest.approx(ended + 60)
        assert delivery.value.start == pytest.approx(ended - 0.1)
        assert delivery.value.interval == pytest.approx(0.1)
        assert (delivery.value.bytes, delivery.value.bytes_per_second) == (
            50_000,
            500_000,
        )
        assert load.value == "Backlogged"
        assert quality.physical_loss is None
        assert (quality.accepted_delivered, quality.last_accepted_batch_sequence) == (
            50_000,
            1,
        )
        assert quality.queue_delay == (queue,)


async def test_a_loss_is_reported_apart_from_the_delivery_interval() -> None:
    """A loss has an interval and delay of its own: the report is accepted
    with a loss interval unlike the delivery's. A carrier with unknown
    connection identity reports the loss scoped to its pipe."""
    async with scripted(peer_quality=True) as s:
        await measured(s)
        await until(s.session, lambda: bool(receive(s.pipe).queue_delay))
        await s.peer.send(
            pipe_quality(
                1,
                interval=100_000,
                report_delay=10_000,
                delivered=50_000,
                load=LOAD_BACKLOGGED,
                loss=(1_000_000, 50_000, 100, 3),
            )
        )
        await until(s.session, lambda: receive(s.pipe).delivery is not None)
        quality = receive(s.pipe)
        assert quality.delivery is not None
        assert quality.delivery.value.interval == pytest.approx(0.1)
        assert (quality.accepted_delivered, quality.last_accepted_batch_sequence) == (
            50_000,
            1,
        )
        loss = quality.physical_loss
        assert loss is not None
        assert loss.value.connection is None
        assert loss.value.interval == pytest.approx(1)
        assert (loss.value.sent, loss.value.lost) == (100, 3)


@pytest.mark.parametrize(("window", "effective"), [(0, 30.0), (2.0, 2.0)])
async def test_queue_delay_window_bounds_the_observation(
    window: float, effective: float
) -> None:
    async with scripted(peer_quality=True, queue_delay_window=window) as s:
        await measured(s)
        await until(s.session, lambda: bool(receive(s.pipe).queue_delay))
        first = rtt_of(s.pipe).at
        (queue,) = receive(s.pipe).queue_delay
        assert queue.valid_until == pytest.approx(first + effective)
        # The window runs from the first observation, 0.5 s ago.
        s.clock.advance(effective - 0.5 - 1e-6)
        assert len(receive(s.pipe).queue_delay) == 1
        s.clock.advance(1e-6)
        assert receive(s.pipe).queue_delay == ()


async def test_peer_quality_max_age_bounds_the_reported_delivery() -> None:
    async with scripted(peer_quality=True, peer_quality_max_age=0.5) as s:
        await measured(s)
        await until(s.session, lambda: bool(receive(s.pipe).queue_delay))
        await s.peer.send(
            pipe_quality(
                1,
                interval=100_000,
                report_delay=10_000,
                delivered=50_000,
                load=LOAD_BACKLOGGED,
            )
        )
        await until(s.session, lambda: receive(s.pipe).delivery is not None)
        delivery = receive(s.pipe).delivery
        assert delivery is not None and delivery.valid_until is not None
        # Valid for 0.5 s from the end of the interval, 55 ms before now.
        s.clock.advance(0.5 - 0.055 - 1e-6)
        assert receive(s.pipe).delivery is not None
        s.clock.advance(1e-6)
        quality = receive(s.pipe)
        assert quality.delivery is None and quality.load is None
        assert quality.accepted_delivered == 50_000


async def test_a_report_older_than_the_maximum_age_is_unknown_not_zero() -> None:
    async with scripted(peer_quality=True, peer_quality_max_age=0.5) as s:
        await measured(s)
        await until(s.session, lambda: bool(receive(s.pipe).queue_delay))
        await s.peer.send(
            pipe_quality(
                1,
                interval=100_000,
                report_delay=500_000,
                delivered=50_000,
                load=LOAD_BACKLOGGED,
            )
        )
        await until(
            s.session, lambda: receive(s.pipe).last_accepted_batch_sequence == 1
        )
        quality = receive(s.pipe)
        assert quality.delivery is None and quality.load is None
        assert quality.accepted_delivered == 50_000


async def test_first_rtt_waits_for_a_protocol_sample_and_every_waiter_gets_it() -> None:
    async with scripted() as s:
        first, second = (asyncio.ensure_future(s.pipe.wait_first_rtt()) for _ in "ab")
        # A QX_PING answer and a received record are not RTT samples.
        await s.peer.send(qx_ping_response(s.ping), stream(1, b"incoming", fin=True))
        await s.session.accept_bi()
        assert not first.done() and not second.done()
        await elicit(s)
        assert not first.done() and not second.done()
        s.clock.advance(0.05)
        await acknowledge(s, at=SECOND)
        await asyncio.gather(first, second)
        late = asyncio.ensure_future(s.pipe.wait_first_rtt())
        await late
        assert rtt_of(s.pipe).value == pytest.approx(0.05)


async def test_cancelling_a_first_rtt_wait_ends_only_that_wait() -> None:
    async with scripted() as s:
        cancelled = asyncio.ensure_future(s.pipe.wait_first_rtt())
        survivor = asyncio.ensure_future(s.pipe.wait_first_rtt())
        await asyncio.sleep(0)
        cancelled.cancel()
        with pytest.raises(asyncio.CancelledError):
            await cancelled
        with pytest.raises(TimeoutError):
            async with asyncio.timeout(0):
                await s.pipe.wait_first_rtt()
        assert not survivor.done()
        await elicit(s)
        s.clock.advance(0.05)
        await acknowledge(s, at=SECOND)
        await survivor
        async with asyncio.timeout(WATCHDOG):
            await s.pipe.wait_first_rtt()


async def test_the_first_rtt_result_survives_the_end_of_the_session() -> None:
    async with scripted() as s:
        await elicit(s)
        s.clock.advance(0.05)
        await acknowledge(s, at=SECOND)
        await s.pipe.wait_first_rtt()
        await end_session(s)
        await s.pipe.wait_first_rtt()


async def test_the_end_of_the_send_direction_fails_every_first_rtt_wait() -> None:
    async with scripted() as s:
        waiting = asyncio.ensure_future(s.pipe.wait_first_rtt())
        await asyncio.sleep(0)
        await s.peer.end.write(b"")
        with pytest.raises(zmux.PipesLostError):
            await waiting
        with pytest.raises(zmux.PipesLostError):
            await s.pipe.wait_first_rtt()


async def test_a_receive_only_pipe_fails_the_first_rtt_wait_at_once() -> None:
    config = zmux.Config(
        multipath=zmux.MultipathConfig(
            steady_attachments=3,
            pipe_auth=zmux.PipeAuth(psk=bytes(32), end_to_end=True),
        )
    )
    async with tcp_pair(config, config) as (client, _, listener):
        address = await listener.serve_tcp("127.0.0.1", 0)
        inbound = await client.add_pipe(
            await zmux.dial_tcp(*address),
            options=zmux.PipeOptions(direction=zmux.Direction.IN),
        )
        async with asyncio.timeout(WATCHDOG):
            with pytest.raises(zmux.PipeDirectionError) as error:
                await inbound.wait_first_rtt()
        assert isinstance(error.value, zmux.PipeError)
        # The attachment is intact and the error is not a result.
        with pytest.raises(zmux.PipeDirectionError):
            await inbound.wait_first_rtt()
        assert inbound.state is not None


def multipath() -> zmux.Config:
    return zmux.Config(
        multipath=zmux.MultipathConfig(
            steady_attachments=4,
            pipe_auth=zmux.PipeAuth(psk=bytes(32), end_to_end=True),
        ),
        scheduling=zmux.Scheduling(probation=None),
    )


@asynccontextmanager
async def running(clock: _zmux._TestClock) -> AsyncIterator[None]:
    """Has the clock follow the time that passes: a transfer waits on timers
    of its sessions that a still clock would never end."""

    async def run() -> None:
        last = time.monotonic()
        while True:
            await asyncio.sleep(0.001)
            now = time.monotonic()
            clock.advance(now - last)
            last = now

    task = asyncio.create_task(run())
    try:
        yield
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


async def test_receive_observations_are_referenced_by_a_replacement() -> None:
    clock = manual_clock()
    config = multipath().replace(
        runtime=zmux.RuntimeConfig(clock_domain=clock.domain),
        scheduling=dataclasses.replace(
            multipath().scheduling,
            liveness=QUIET,
            peer_quality=True,
            queue_delay_window=10,
        ),
        timeouts=zmux.Timeouts(max_idle_timeout=None),
        windows=zmux.Windows(
            initial_stream_receive_window=1 << 24,
            initial_connection_receive_window=1 << 24,
        ),
    )
    async with running(clock), tcp_pair(config, config) as (client, server, _):
        # A continuous transfer to the client: the server's delivery windows
        # close with data in flight, and its records carry the report of them.
        async def transfer() -> None:
            outgoing = await server.open_uni()
            # Keep more than the send buffer in one pending write. Returning
            # to Python between smaller writes can let a fast pipe go idle,
            # which discards its delivery window before the next ACK.
            block = bytes(config.windows.initial_stream_receive_window)
            while True:
                await outgoing.write(block)

        writing = asyncio.create_task(transfer())
        try:
            async with asyncio.timeout(WATCHDOG):
                incoming = await client.accept_uni()
                while True:
                    assert await incoming.read(1 << 20)
                    # Advance the peer ACK timestamp past the delivery sampling
                    # floor even when a loopback transfer takes microseconds.
                    clock.advance(0.05)
                    quality = receive(client.pipes()[0])
                    if quality.queue_delay and quality.delivery:
                        break
        finally:
            writing.cancel()
            await asyncio.gather(writing, return_exceptions=True)
        controller = zmux.control.SessionController(
            "receive-observations", candidates=[], clock_domain=clock.domain
        )
        try:
            control = controller.manage(client, target=zmux.control.SessionTarget(1))
            revision = 1

            async def read_path() -> zmux.control.ControllerPath:
                nonlocal revision
                revision += 1
                control.set_target(zmux.control.SessionTarget(revision))
                while True:
                    current = control.snapshot()
                    if current.revision == revision and current.paths:
                        return current.paths[0]
                    await asyncio.sleep(0)

            path = await read_path()
            member = path.member
            assert member is not None
            observed = path.stats.receive_quality
            assert observed is not None
            assert observed.rtt is not None and observed.delivery is not None
            assert observed.load is not None
            (queue,) = observed.queue_delay
            local, peer = zmux.QualitySource.LOCAL, zmux.QualitySource.PEER
            references = (
                path.quality_reference("current_rtt", direction=INBOUND),
                path.quality_reference("delivery", direction=INBOUND),
                path.quality_reference("load", direction=INBOUND),
                path.quality_reference("queue_delay", direction=INBOUND, lane=0),
            )
            # Each reference carries the identity and validity of the
            # observation the projection shows, and its origin.
            expected: tuple[tuple[str, zmux.QualitySource, Any], ...] = (
                ("current_rtt", local, observed.rtt),
                ("delivery", peer, observed.delivery),
                ("load", peer, observed.load),
                ("queue_delay", local, queue),
            )
            for reference, (name, source, observation) in zip(
                references, expected, strict=True
            ):
                assert reference.measurement == name
                assert reference.direction is INBOUND
                assert reference.source is source is observation.source
                assert reference.sampled_at == observation.at
                assert reference.valid_until == observation.valid_until
                assert reference.valid_until is not None
            assert [r.lane for r in references] == [None, None, None, 0]

            with pytest.raises(ValueError, match="needs the inbound lane"):
                path.quality_reference("queue_delay", direction=INBOUND)
            with pytest.raises(ValueError, match="no evidence"):
                path.quality_reference("queue_delay", direction=INBOUND, lane=9)
            with pytest.raises(ValueError, match="only queue_delay"):
                path.quality_reference("delivery", direction=INBOUND, lane=0)
            with pytest.raises(ValueError, match="no evidence"):
                path.quality_reference("baseline_rtt", direction=INBOUND)
            with pytest.raises(ValueError, match="no evidence"):
                path.quality_reference("load")

            # The references fit the revision they were read at.
            intent = zmux.control.ReplaceIntent(
                "receive", members=(member,), observations=references
            )
            control.set_target(
                zmux.control.SessionTarget(revision + 1, replace=(intent,))
            )
            revision += 1

            # Observations read now stop supporting a decision once the
            # earliest of them expires.
            path = await read_path()
            fresh = (
                path.quality_reference("current_rtt", direction=INBOUND),
                path.quality_reference("queue_delay", direction=INBOUND, lane=0),
            )
            expires = min(r.valid_until for r in fresh if r.valid_until is not None)
            clock.advance(expires - fresh[0].sampled_at)
            with pytest.raises(
                zmux.control.SessionControllerError, match="StaleDecision"
            ):
                control.set_target(
                    zmux.control.SessionTarget(
                        revision + 1,
                        replace=(
                            zmux.control.ReplaceIntent(
                                "stale", members=(member,), observations=fresh
                            ),
                        ),
                    )
                )
            control.release()
            await control.done()
        finally:
            controller.close()
            await controller.done()


async def test_peer_loss_has_no_evidence_on_pipes_without_native_counters() -> None:
    clock = manual_clock()
    config = multipath().replace(
        runtime=zmux.RuntimeConfig(clock_domain=clock.domain),
        scheduling=dataclasses.replace(
            multipath().scheduling, liveness=QUIET, peer_quality=True
        ),
        timeouts=zmux.Timeouts(max_idle_timeout=None),
    )
    near, far = await connected_carriers()
    async with asyncio.timeout(WATCHDOG), zmux.Listener(config=config) as listener:
        client, _ = await asyncio.gather(
            zmux.Session.start(near, role=zmux.Role.CLIENT, config=config),
            listener.handle_pipe(far),
        )
        server = await listener.accept()
        await client.observation.ping()
        controller = zmux.control.SessionController(
            "peer-loss", candidates=[], clock_domain=clock.domain
        )
        try:
            control = controller.manage(client, target=zmux.control.SessionTarget(1))
            await until(control, lambda: control.snapshot().paths)
            (path,) = control.snapshot().paths
            observed = path.stats.receive_quality
            assert observed is not None and observed.rtt is not None
            assert observed.physical_loss is None
            path.quality_reference("current_rtt", direction=INBOUND)
            with pytest.raises(ValueError, match="no evidence"):
                path.quality_reference("peer_loss", direction=INBOUND)
            control.release()
            await control.done()
        finally:
            controller.close()
            await controller.done()
            client.abort(0)
            server.abort(0)


async def test_first_rtt_without_pipe_ack_fails_while_pipe_is_live() -> None:
    async with scripted(pipe_acks=False) as s:
        with pytest.raises(zmux.NotNegotiatedError):
            await s.pipe.wait_first_rtt()
        await s.peer.send(stream(1, b"still open", fin=True))
        _, recv = await s.session.accept_bi()
        assert await recv.read_to_end() == b"still open"


async def test_quality_in_first_record_is_ignored_and_counted() -> None:
    report = pipe_quality(
        1, interval=100_000, report_delay=0, delivered=1, load=LOAD_BACKLOGGED
    )
    async with scripted(first_frames=(report,), peer_quality=True) as s:
        await s.peer.send(stream(1, b"still open", fin=True))
        _, recv = await s.session.accept_bi()
        assert await recv.read_to_end() == b"still open"
        assert s.session.stats().peer_quality_discards == 1
        assert receive(s.pipe).last_accepted_batch_sequence == 0
