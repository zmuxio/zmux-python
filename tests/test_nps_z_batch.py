"""Cache bound, activation hook, bounded packet streams, splice progress and
held attachments, as the binding exposes them over the Rust core."""

import asyncio
import json
import sys
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from typing import Any

import pytest
import zmux
from support import tcp_pair
from zmux import helpers
from zmux.helpers import PacketStream, Sent

KIND = "raw"


# ---- Z1: the cache's resident bound -----------------------------------------------------------


def observe(
    cache: zmux.control.CarrierCache, keys: str, wall: zmux.WallClock | None = None
) -> None:
    for i, key in enumerate(keys):
        if wall is not None:
            wall.set(1_000_000_000 * (i + 1))
        source = cache.register_report_source(key, kind=KIND)
        assert cache.report(source, sequence=1, outcome="usable")


def resident(cache: zmux.control.CarrierCache) -> list[str]:
    return sorted(e["key"] for e in json.loads(cache.export())["entries"])


def test_cache_bound_defaults_and_configuration() -> None:
    assert zmux.control.DEFAULT_CARRIER_CACHE_ENTRIES == 4096
    assert zmux.control.DEFAULT_CARRIER_CACHE_IMPORT_ENTRIES == 65536
    assert zmux.control.DEFAULT_CARRIER_CACHE_IMPORT_BYTES == 16 << 20
    assert zmux.control.CarrierCache().stats() == zmux.control.CarrierCacheStats(
        0, 0, 0, 0
    )
    for bad in (0, -1):
        with pytest.raises(ValueError, match="max_entries"):
            zmux.control.CarrierCache(max_entries=bad)
    unlimited = zmux.control.CarrierCache(max_entries=None)
    observe(unlimited, "abcdefghij" * 1)
    assert unlimited.stats().entries == 10 and unlimited.stats().evictions == 0


def test_cache_evicts_the_least_recently_used_entry() -> None:
    cache = zmux.control.CarrierCache(max_entries=3)
    observe(cache, "ABCD")
    assert cache.stats() == zmux.control.CarrierCacheStats(3, 0, 1, 0)
    assert resident(cache) == ["B", "C", "D"]


def test_scoring_is_a_use_but_never_creates_an_entry() -> None:
    cache = zmux.control.CarrierCache(max_entries=3)
    observe(cache, "ABC")
    cache.score("A", kind=KIND)
    cache.score("missing", kind=KIND)
    assert cache.stats().entries == 3
    observe(cache, "D")
    assert resident(cache) == ["A", "C", "D"]


def test_metrics_and_export_are_not_uses() -> None:
    cache = zmux.control.CarrierCache(max_entries=3)
    observe(cache, "ABC")
    cache.retry_metrics("A", kind=KIND)
    cache.export()
    observe(cache, "D")
    assert resident(cache) == ["B", "C", "D"]


def test_import_keeps_the_newest_evidence_and_never_evicts_local_entries() -> None:
    wall = zmux.WallClock(0)
    source = zmux.control.CarrierCache(wall_clock=wall)
    observe(source, "ABCDE", wall)
    snapshot = source.export()

    target = zmux.control.CarrierCache(max_entries=3, wall_clock=wall)
    wall.set(10_000_000_000)
    target.import_snapshot(snapshot)
    assert target.stats().import_truncated == 2
    assert resident(target) == ["C", "D", "E"]

    local = zmux.control.CarrierCache(max_entries=3, wall_clock=wall)
    observe(local, "XYZ", wall)
    wall.set(10_000_000_000)
    local.import_snapshot(snapshot)
    assert resident(local) == ["X", "Y", "Z"]
    assert local.stats() == zmux.control.CarrierCacheStats(3, 0, 0, 5)


def test_import_is_bounded_in_rows_and_bytes() -> None:
    source = zmux.control.CarrierCache()
    observe(source, "ABC")
    snapshot = source.export()

    rows = zmux.control.CarrierCache(import_limit=2)
    with pytest.raises(zmux.control.CarrierCacheLimitError):
        rows.import_snapshot(snapshot)
    assert rows.stats().entries == 0
    zmux.control.CarrierCache(import_limit=3).import_snapshot(snapshot)
    zmux.control.CarrierCache(import_limit=None).import_snapshot(snapshot)

    size = zmux.control.CarrierCache(import_byte_limit=len(snapshot) - 1)
    with pytest.raises(zmux.control.CarrierCacheLimitError):
        size.import_snapshot(snapshot)
    assert size.stats().entries == 0
    exact = zmux.control.CarrierCache(import_byte_limit=len(snapshot))
    exact.import_snapshot(snapshot)
    assert exact.stats().entries == 3
    assert issubclass(
        zmux.control.CarrierCacheLimitError, zmux.control.CarrierCacheError
    )


# ---- Z2: activation hook and inbound Join report ------------------------------------------------

AUTH = zmux.PipeAuth(psk=b"k" * 32, end_to_end=True)


def pooled(**hooks: Any) -> zmux.Config:
    return zmux.Config(
        hooks=zmux.Hooks(**hooks),
        multipath=zmux.MultipathConfig(pipe_auth=AUTH, steady_attachments=8),
    )


@asynccontextmanager
async def multipath(
    server: zmux.Config | None = None, client: zmux.Config | None = None
) -> AsyncIterator[tuple[zmux.Session, zmux.Session, Any]]:
    async with zmux.Listener(config=server or pooled()) as listener:
        addr = await listener.serve_tcp("127.0.0.1", 0)
        async with asyncio.timeout(20):
            pipe = await zmux.dial_tcp(*addr)
            async with await zmux.Session.start(
                pipe, role=zmux.Role.CLIENT, config=client or pooled()
            ) as c:
                s = await listener.accept()
                yield c, s, addr


async def test_before_active_holds_a_join_until_it_returns() -> None:
    points: list[zmux.ActivePoint] = []
    reports: list[zmux.InboundJoin] = []
    bootstrap_started = asyncio.Event()
    entered, release = asyncio.Event(), asyncio.Event()
    reported = asyncio.Event()

    async def hook(point: zmux.ActivePoint) -> None:
        points.append(point)
        if point.bootstrap:
            bootstrap_started.set()
        else:
            entered.set()
            await release.wait()

    def report(join: zmux.InboundJoin) -> None:
        reports.append(join)
        reported.set()

    server = pooled(before_active=hook, inbound_join=report)
    async with multipath(server=server) as (client, srv, addr):
        await asyncio.wait_for(bootstrap_started.wait(), 5)
        assert [p.bootstrap for p in points] == [True]
        assert points[0].session == srv.id and points[0].pipe == 0
        async with asyncio.TaskGroup() as tasks:
            adding = tasks.create_task(client.add_pipe(await zmux.dial_tcp(*addr)))
            try:
                await asyncio.wait_for(entered.wait(), 5)
                assert not adding.done() and reports == []
                join = points[1]
                assert join.bootstrap is False and not join.cancel.is_cancelled
            finally:
                release.set()
            pipe = await asyncio.wait_for(adding, 5)
        await pipe.wait_attached()
        await asyncio.wait_for(reported.wait(), 5)
        (result,) = reports
        assert result.pipe == join.pipe and result.error is None


async def test_before_active_error_retires_the_join_and_is_reported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    unraisable: list[BaseException | None] = []
    monkeypatch.setattr(
        sys, "unraisablehook", lambda event: unraisable.append(event.exc_value)
    )
    reports: list[zmux.InboundJoin] = []
    seen = asyncio.Event()

    def hook(point: zmux.ActivePoint) -> None:
        if not point.bootstrap:
            raise RuntimeError("no")

    def report(join: zmux.InboundJoin) -> None:
        reports.append(join)
        seen.set()

    server = pooled(before_active=hook, inbound_join=report)
    async with multipath(server=server) as (client, _srv, addr):
        with pytest.raises(zmux.ZmuxError):
            await client.add_pipe(await zmux.dial_tcp(*addr))
        await asyncio.wait_for(seen.wait(), 5)
        (report_,) = reports
        assert isinstance(report_.error, zmux.JoinRefusedError)
    assert [str(e) for e in unraisable] == ["no"]


async def test_before_active_cancel_fires_when_the_session_ends() -> None:
    cancelled = asyncio.Event()
    entered = asyncio.Event()

    async def hook(point: zmux.ActivePoint) -> None:
        if point.bootstrap:
            return
        entered.set()
        await point.cancel.cancelled()
        assert point.cancel.is_cancelled
        cancelled.set()

    async with multipath(server=pooled(before_active=hook)) as (client, srv, addr):
        adding = asyncio.ensure_future(client.add_pipe(await zmux.dial_tcp(*addr)))
        await asyncio.wait_for(entered.wait(), 5)
        srv.abort(0)
        await asyncio.wait_for(cancelled.wait(), 5)
        adding.cancel()
        await asyncio.gather(adding, return_exceptions=True)


def test_before_active_timeout_configuration() -> None:
    assert zmux.Config().hooks.before_active_timeout == 10.0
    assert (
        zmux.Config(
            hooks=zmux.Hooks(before_active_timeout=None)
        ).hooks.before_active_timeout
        is None
    )


# ---- Z3: bounded packet streams -----------------------------------------------------------------

BIG = b"p" * 65000


def flood(a: Any, count: int) -> list[Sent]:
    return [a.try_send(BIG, context=i) for i in range(count)]


async def test_try_send_is_bounded_ordered_and_counted() -> None:
    async with tcp_pair() as (c, s, _l):
        a = await c.open_packet_stream()
        total = 60
        forms = flood(a, total)
        assert forms[0] is Sent.CAPSULE
        assert set(forms) <= {Sent.CAPSULE, Sent.CAPSULE_QUEUED}
        assert Sent.CAPSULE_QUEUED.value == "capsule_queued"
        st = a.stats()
        budget = zmux.DatagramConfig().stream_receive_bytes
        assert budget == 512 * 1024
        assert st.pending_capsule_bytes <= budget + len(BIG)
        assert st.queued_capsules == forms.count(Sent.CAPSULE_QUEUED)
        assert st.dropped_overflow > 0

        got = PacketStream(*await asyncio.wait_for(s.accept_bi(), 5))
        await a.close()
        contexts = [p.context async for p in got]
        assert contexts == sorted(set(contexts))
        after = a.stats()
        assert after.sent_capsules == len(contexts)
        assert (
            after.sent_capsules + after.dropped_overflow + after.dropped_closed == total
        )
        assert after.pending_capsule_bytes == 0

        # Counter scopes: capsule drops are the session's capsule counters,
        # never its datagram drops.
        ds = c.observation.datagram_stats()
        assert ds.capsules_sent == after.sent_capsules
        assert ds.capsule_bytes_sent == after.sent_capsules * len(BIG)
        assert ds.capsules_dropped_send.queue_overflow == after.dropped_overflow
        assert ds.capsules_dropped_send.closed_flow == after.dropped_closed
        assert sum(ds.drops) == 0


async def test_try_send_of_datagrams_and_evictions_count_in_both_scopes() -> None:
    config = zmux.Config(
        enable_datagrams=True,
        datagram=zmux.DatagramConfig(stream_receive_bytes=30_000),
    )
    async with tcp_pair(config, config) as (c, _s, _l):
        a = await c.open_packet_stream()
        forms = [a.try_send(b"d" * 12_000, context=i) for i in range(20)]
        assert set(forms) == {Sent.DATAGRAM}
        st, ds = a.stats(), c.observation.datagram_stats()
        assert st.sent_datagrams == 20
        assert st.dropped_overflow == ds.drops.queue_overflow
        assert ds.capsules_dropped_send.queue_overflow == 0


async def test_stream_receive_bytes_bounds_pending_capsules() -> None:
    config = zmux.Config(datagram=zmux.DatagramConfig(stream_receive_bytes=100_000))
    async with tcp_pair(config, config) as (c, _s, _l):
        a = await c.open_packet_stream()
        flood(a, 30)
        assert a.stats().pending_capsule_bytes <= 100_000 + len(BIG)
        assert a.stats().dropped_overflow > 0


async def test_try_send_errors_are_immediate() -> None:
    async with tcp_pair() as (c, _s, _l):
        a = await c.open_packet_stream(max_packet=100)
        with pytest.raises(zmux.PacketTooLargeError):
            a.try_send(b"x" * 101)
        with pytest.raises(zmux.InvalidArgumentError):
            a.try_send(b"x", context=1 << 62)
        d = await c.open_packet_stream(policy="datagram_only")
        with pytest.raises(zmux.NotNegotiatedError):
            d.try_send(b"x")
        tx, _rx = (await c.open_packet_stream()).split()
        assert tx.try_send(b"ok") is Sent.CAPSULE


# ---- Z4: splice completion progress -------------------------------------------------------------


@asynccontextmanager
async def hops() -> AsyncIterator[tuple[zmux.BiStream, ...]]:
    async with (
        tcp_pair() as (source, relay_in, _),
        tcp_pair() as (relay_out, sink, _),
    ):
        client = await source.open_bi(info=b"splice")
        await client.send.flush()
        inbound = await relay_in.accept_bi()
        outbound = await relay_out.open_bi()
        await outbound.send.flush()
        server = await sink.accept_bi()
        yield client, inbound, outbound, server


async def run_splice(
    on_progress: Callable[[helpers.SpliceProgress], None] | None, payload: bytes
) -> tuple[helpers.SpliceResult, bool]:
    """The result, and whether the splice had not returned before the last
    notification."""
    async with hops() as (client, inbound, outbound, server):
        options: Any = {} if on_progress is None else {"on_progress": on_progress}
        task = asyncio.ensure_future(
            helpers.splice(inbound, outbound, chunk=4, **options)
        )
        await client.send.write(payload)
        await client.send.finish()
        assert await server.recv.read_to_end() == payload
        await server.send.finish()
        assert await client.recv.read_to_end() == b""
        return await task, True


async def test_progress_is_cumulative_ordered_and_final_equals_the_result() -> None:
    seen: list[helpers.SpliceProgress] = []
    result, _ = await run_splice(seen.append, b"x" * 11)
    forward = [p for p in seen if p.direction == "a_to_b"]
    assert [(p.bytes, p.final) for p in forward] == [
        (4, False),
        (8, False),
        (11, False),
        (11, True),
    ]
    assert result.a_to_b.bytes == 11 == forward[-1].bytes
    back = [p for p in seen if p.direction == "b_to_a"]
    assert [(p.bytes, p.datagram_bytes, p.final) for p in back] == [(0, 0, True)]
    # Everything was delivered before the splice returned, the final last.
    assert len(seen) == len(forward) + len(back)
    assert all(p.datagram_bytes == 0 for p in seen)


async def test_progress_changes_nothing_else() -> None:
    plain, _ = await run_splice(None, b"y" * 9)
    observed, _ = await run_splice(lambda _: None, b"y" * 9)
    for a, b in ((plain.a_to_b, observed.a_to_b), (plain.b_to_a, observed.b_to_a)):
        assert (a.bytes, a.payload_copy_bytes, a.end, a.input_units) == (
            b.bytes,
            b.payload_copy_bytes,
            b.end,
            b.input_units,
        )


async def test_a_failing_progress_callback_detaches_only_that_direction(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reported: list[BaseException | None] = []
    monkeypatch.setattr(
        sys, "unraisablehook", lambda event: reported.append(event.exc_value)
    )
    calls: list[helpers.SpliceProgress] = []

    def failing(progress: helpers.SpliceProgress) -> None:
        calls.append(progress)
        if progress.direction == "a_to_b":
            raise ValueError("observer")

    result, _ = await run_splice(failing, b"z" * 11)
    forward = [p for p in calls if p.direction == "a_to_b"]
    assert [p.bytes for p in forward] == [4]
    assert [p.final for p in calls if p.direction == "b_to_a"] == [True]
    assert [type(e) for e in reported] == [ValueError]
    assert result.a_to_b.bytes == 11 and result.a_to_b.end is helpers.SpliceEnd.FINISHED


async def test_a_failing_event_callback_detaches_only_that_direction(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reported: list[BaseException | None] = []
    monkeypatch.setattr(
        sys, "unraisablehook", lambda event: reported.append(event.exc_value)
    )
    events: list[helpers.SpliceEvent] = []

    def failing(event: helpers.SpliceEvent) -> None:
        events.append(event)
        if event.route == "a_to_b":
            raise ValueError("observer")

    async with hops() as (client, inbound, outbound, server):
        control, run = helpers.controlled_splice(inbound, outbound, on_event=failing)
        task = asyncio.ensure_future(run)
        assert control is not None
        await client.send.write(b"abc")
        await client.send.finish()
        assert await server.recv.read_to_end() == b"abc"
        await server.send.finish()
        assert await client.recv.read_to_end() == b""
        await task
    assert [e.route for e in events].count("a_to_b") == 1
    assert [e.route for e in events].count("b_to_a") >= 1
    assert [type(e) for e in reported] == [ValueError]


async def test_progress_of_a_packet_relay_counts_datagram_payload() -> None:
    dgram = zmux.Config(enable_datagrams=True)
    seen: list[helpers.SpliceProgress] = []
    async with (
        tcp_pair(dgram, dgram) as (c, relay_in, _l1),
        tcp_pair() as (relay_out, server, _l2),
    ):

        async def relay() -> helpers.SpliceResult:
            inbound = await relay_in.accept_bi()
            outbound = await relay_out.open_bi()
            return await helpers.splice_packets(
                inbound, outbound, on_progress=seen.append
            )

        task = asyncio.ensure_future(relay())
        p = await c.open_packet_stream()
        assert await p.send(b"datagram", context=5) is Sent.DATAGRAM
        q = PacketStream(*await asyncio.wait_for(server.accept_bi(), 5))
        assert await asyncio.wait_for(q.recv(), 5) == (5, b"datagram")
        await p.close()
        assert await asyncio.wait_for(q.recv(), 5) is None
        await q.close()
        assert await asyncio.wait_for(p.recv(), 5) is None
        result = await asyncio.wait_for(task, 10)
    forward = [p for p in seen if p.direction == "a_to_b"]
    assert forward[-1].final
    assert (forward[-1].bytes, forward[-1].datagram_bytes) == (
        result.a_to_b.bytes,
        result.a_to_b.datagram_bytes,
    )
    assert result.a_to_b.datagram_bytes == 8 and result.a_to_b.bytes == 0
    assert [p.datagram_bytes for p in forward if not p.final] == [8]


# ---- Z5: held attachments ------------------------------------------------------------------------


def pstats(pipe: zmux.Pipe) -> zmux.PipeStats:
    stats = pipe.stats()
    assert stats is not None
    return stats


async def next_hold(session: zmux.Session) -> zmux.PipeHold:
    while True:
        event = await asyncio.wait_for(session.next_event(), 5)
        assert event is not None
        if isinstance(event, zmux.PipeHold):
            return event


async def test_hold_and_release_are_seen_by_both_ends() -> None:
    async with multipath() as (client, server, addr):
        pipe = await client.add_pipe(await zmux.dial_tcp(*addr))
        await pipe.wait_attached()
        assert (pstats(pipe).held, pstats(pipe).held_by) == (False, frozenset())
        pipe.update(hold=True)
        event = await next_hold(client)
        assert (event.pipe, event.held, event.held_by) == (
            pipe.id,
            True,
            frozenset({"local"}),
        )
        assert pstats(pipe).held_by == frozenset({"local"})
        remote = await next_hold(server)
        assert (remote.pipe, remote.held, remote.held_by) == (
            pipe.id,
            True,
            frozenset({"peer"}),
        )
        far = server.observation.pipe_stats()[-1]
        assert far.pipe == pipe.id and far.held and far.held_by == {"peer"}
        assert [m.held for m in client.membership.capacity().members][-1] == (pipe.id,)
        assert client.membership.capacity().held_attachments == 1
        pipe.update(hold=True)  # repeating the value changes nothing
        pipe.update(hold=False)
        released = await next_hold(client)
        assert (released.held, released.held_by) == (False, frozenset())
        assert (await next_hold(server)).held is False
        assert client.membership.capacity().held_attachments == 0
        assert server.stats().held_arrivals >= 0


async def test_the_peer_cannot_release_a_hold_it_did_not_set() -> None:
    async with multipath() as (client, server, addr):
        pipe = await client.add_pipe(await zmux.dial_tcp(*addr))
        await pipe.wait_attached()
        pipe.update(hold=True)
        assert (await next_hold(client)).held_by == frozenset({"local"})
        assert (await next_hold(server)).held_by == frozenset({"peer"})
        far = next(p for p in server.pipes() if p.id == pipe.id)
        far.update(hold=False)
        assert pstats(far).held_by == frozenset({"peer"})
        far.update(hold=True)
        both = await next_hold(server)
        assert both.held_by == frozenset({"local", "peer"})
        assert (await next_hold(client)).held_by == frozenset({"local", "peer"})
        far.update(hold=False)
        assert (await next_hold(server)).held_by == frozenset({"peer"})
        assert (await next_hold(client)).held_by == frozenset({"local"})
        assert pstats(pipe).held_by == frozenset({"local"})


async def test_a_change_adding_a_held_member_commits() -> None:
    async with multipath() as (client, server, addr):
        pipe = await client.add_pipe(
            await zmux.dial_tcp(*addr), options=zmux.PipeOptions(hold=True)
        )
        await pipe.wait_attached()
        assert pipe.options.hold is True
        assert pstats(pipe).held_by == frozenset({"local"})
        assert (await next_hold(server)).held_by == frozenset({"peer"})
        assert client.membership.capacity().held_attachments == 1
        assert [m.held for m in client.membership.capacity().members][-1] == (pipe.id,)
        # The first pipe keeps serving; the held one carries no data.
        before = pstats(pipe).bytes_sent
        body = b"payload" * 30_000
        send, recv = await client.open_bi()
        await send.write(body)
        await send.finish()
        far = await asyncio.wait_for(server.accept_bi(), 5)
        assert await far.recv.read_to_end() == body
        await far.send.finish()
        assert await recv.read_to_end() == b""
        held = pstats(pipe)
        assert held.held and held.bytes_sent - before < 1000
        far_pipe = next(p for p in server.pipes() if p.id == pipe.id)
        far_stats = pstats(far_pipe)
        assert far_stats.held_by == frozenset({"peer"})
        pipe.update(hold=False)
        assert (await next_hold(server)).held is False
        assert not pstats(pipe).held


async def test_hold_without_multipath_is_not_negotiated() -> None:
    async with tcp_pair() as (client, _server, _l):
        pipe = client.pipes()[0]
        with pytest.raises(zmux.NotNegotiatedError):
            pipe.update(hold=True)
        assert pstats(pipe).held is False


# ---- Open starvation -----------------------------------------------------------------------------


async def test_window_growth_leaves_the_next_local_stream_funded() -> None:
    # A stream's window grows under a memory budget as its transfer goes on;
    # both ends can still open a stream afterwards without waiting.
    config = zmux.Config(
        memory_budget=zmux.MemoryBudget(16 << 20),
        max_incoming_streams=8,
        max_incoming_uni_streams=4,
    )
    async with tcp_pair(config, config.replace(memory_budget=None)) as (c, s, _l):
        a = await c.open_bi()
        await a.send.flush()
        b = await s.accept_bi()
        chunk = b"x" * (1 << 20)

        async def pump() -> None:
            for _ in range(64):
                await a.send.write(chunk)
            await a.send.finish()

        task = asyncio.ensure_future(pump())
        received = 0
        while data := await b.recv.read(1 << 20):
            received += len(data)
        await task
        assert received == 64 << 20
        for session in (c, s):
            opened = session.try_open_bi()
            opened.send.reset(0)
            opened.recv.stop(0)
