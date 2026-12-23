"""The stream, session and helper calls of the API and their statistics."""

import native_hooks
import asyncio
import threading
import contextlib
import dataclasses
import datetime
import logging
import math
import sys
from typing import Any, cast

import pytest
import zmux
from support import CallbackSignal
from support import (
    QUIET_LIVENESS,
    TEST_HOOKS,
    WATCHDOG,
    manual_clock,
    start_pending,
    until,
)
from support import tcp_pair as pair


def test_config_fields() -> None:
    budget = zmux.MemoryBudget(None)
    c = zmux.Config(
        enable_datagrams=True,
        memory_budget=budget,
        max_incoming_uni_streams=0,
        timeouts=zmux.Timeouts(max_idle_timeout=20),
        scheduling=zmux.Scheduling(
            liveness=zmux.Liveness(keep_alive_period=None, standby_probe=None),
            scheduler="spread-eta",
            spread_chunk=8192,
            overflow_delay=0.5,
            redundancy="off",
        ),
        windows=zmux.Windows(max_stream_receive_window=1 << 20, latency_budget=0.001),
        multipath=zmux.MultipathConfig(
            steady_attachments=4,
            join_headroom=2,
            max_lanes=1,
            pipe_auth=zmux.PipeAuth(exporter=True, psk=b"k" * 32),
        ),
        security=zmux.SecurityConfig(
            early_data=zmux.EarlyData(carrier_early_data=False)
        ),
    )
    updated = c.replace(
        multipath=dataclasses.replace(c.multipath, steady_attachments=2)
    )
    assert updated.multipath.steady_attachments == 2
    assert c.memory_budget is updated.memory_budget is budget
    assert budget.limit() is None and c.scheduling.liveness.keep_alive_period is None
    with pytest.raises(TypeError):
        zmux.Config(idle_timeout=5)  # type: ignore[call-arg]
    with pytest.raises(ValueError):
        zmux.Config(scheduling=zmux.Scheduling(scheduler="fastest"))
    with pytest.raises(ValueError):
        zmux.Config(scheduling=zmux.Scheduling(redundancy="always"))


async def test_explicit_config_defaults_match_omitted_config() -> None:
    config = zmux.Config()
    async with (
        pair() as (implicit, _, _),
        pair(config, config) as (explicit, _, _),
    ):
        assert (
            implicit.tuning.liveness
            == explicit.tuning.liveness
            == config.scheduling.liveness
        )
        assert (
            implicit.shaping.limits
            == explicit.shaping.limits
            == zmux.shaping.ShapingLimits()
        )
        assert (
            implicit.tuning.scheduler("send")
            == explicit.tuning.scheduler("send")
            == config.scheduling.scheduler
        )
        assert implicit.max_datagram_payload == explicit.max_datagram_payload
        assert implicit.pipes()[0].options == explicit.pipes()[0].options


async def test_keep_alive_and_standby_probe_values() -> None:
    # The timers default to their values; None is no timeout, off or
    # unlimited where the field has such a setting and ValueError elsewhere.
    c = zmux.Config()
    assert (c.timeouts.handshake_timeout, c.timeouts.max_idle_timeout) == (10, 30)
    lv = c.scheduling.liveness
    assert (lv.keep_alive_period, lv.standby_probe) == (15, 1)
    assert lv.probe_interval is zmux.AUTO
    assert lv.dead_timeout is zmux.AUTO
    assert c.windows.max_stream_receive_window is zmux.AUTO
    assert c.max_incoming_uni_streams is zmux.STAGED
    assert c.memory_budget is None and zmux.ListenerConfig().memory_budget is None
    off: dict[str, Any] = {
        "timeouts": zmux.Timeouts(handshake_timeout=None, max_idle_timeout=None),
        "memory_budget": zmux.MemoryBudget(None),
        "scheduling": zmux.Scheduling(
            liveness=zmux.Liveness(
                keep_alive_period=None, standby_probe=None, probe_interval=None
            )
        ),
    }
    async with pair(client=zmux.Config(**off)) as (client, server, _):
        # Only the server has an idle timeout.
        assert client.info.idle_timeout == server.info.idle_timeout == 30
        assert client.tuning.liveness.probe_interval is None
        assert server.tuning.liveness.probe_interval is zmux.AUTO
    endless = zmux.Config(timeouts=zmux.Timeouts(max_idle_timeout=None))
    async with pair(client=endless, server=endless) as (client, _, _listener):
        assert client.info.idle_timeout is None
    minimum = zmux.Config(
        scheduling=zmux.Scheduling(liveness=zmux.Liveness(keep_alive_period=1))
    )
    async with pair(client=minimum):
        pass
    with pytest.raises(zmux.MemoryBudgetError):
        async with pair(client=minimum.replace(memory_budget=zmux.MemoryBudget(0))):
            pytest.fail("a zero budget cannot fund session setup")
    bad: dict[str, Any]
    for bad in (
        {"liveness": zmux.Liveness(standby_probe=0.5)},
        {"liveness": zmux.Liveness(standby_probe=0)},
        {"liveness": zmux.Liveness(probe_interval=0)},
        {"liveness": zmux.Liveness(keep_alive_period=0)},
        {"liveness": zmux.Liveness(keep_alive_period=0.999)},
        {"liveness": zmux.Liveness(keep_alive_period=-1)},
        {"liveness": zmux.Liveness(standby_probe=-1)},
        {"liveness": zmux.Liveness(keep_alive_period=math.inf)},
        {"max_idle_timeout": 0},
        {"max_idle_timeout": 0.0005},
        {"handshake_timeout": math.inf},
        {"handshake_timeout": -math.inf},
    ):
        with pytest.raises((ValueError, zmux.ZmuxError)):
            async with pair(
                client=zmux.Config(scheduling=zmux.Scheduling(**bad))
                if "liveness" in bad
                else zmux.Config(timeouts=zmux.Timeouts(**bad))
            ):
                pass


def test_none_only_where_a_field_has_an_off_setting() -> None:
    for group, cls, field in (
        ("timeouts", zmux.Timeouts, "join_timeout"),
        ("windows", zmux.Windows, "latency_budget"),
        ("scheduling", zmux.Scheduling, "scheduler"),
    ):
        with pytest.raises(ValueError):
            zmux.Config(**{group: cast(Any, cls)(**{field: None})})
    zmux.Config(
        multipath=zmux.MultipathConfig(join_early_hello=None, resume_timeout=None),
        scheduling=zmux.Scheduling(probation=None),
    )
    zmux.Config(scheduling=zmux.Scheduling(probation=zmux.AUTO))
    with pytest.raises((TypeError, ValueError)):
        zmux.Config(
            timeouts=zmux.Timeouts(
                max_idle_timeout=cast(Any, datetime.timedelta(seconds=20))
            )
        )
    # The removed fields moved into `liveness`.
    for gone in (
        "keep_alive_period",
        "standby_probe",
        "probe_interval",
        "dead_timeout",
    ):
        with pytest.raises(TypeError):
            zmux.Config(**cast("dict[str, Any]", {gone: 1}))


async def test_listener_set_limits() -> None:
    lc = zmux.ListenerConfig(
        limits=zmux.ListenerLimits(max_suspended=3, max_pending=None)
    )
    async with zmux.Listener(listener_config=lc) as listener:
        lim = listener.limits
        # Unset source prefixes read back as their defaults.
        assert lim == zmux.ListenerLimits(
            max_suspended=3, max_pending=None, source_prefix_v4=32, source_prefix_v6=64
        )
        with pytest.raises(zmux.InvalidArgumentError):
            listener.limits = dataclasses.replace(lim, max_pending_per_source=1)
        assert listener.limits == lim
        new = dataclasses.replace(
            lim,
            max_pending=7,
            first_record_timeout=0.5,
            session_receive_growth_limit=65536,
        )
        listener.limits = new
        assert listener.limits == new


def test_memory_budget_arguments() -> None:
    assert "MemoryBudget" in zmux.__all__
    with pytest.raises(ValueError):
        zmux.MemoryBudget(-1)
    with pytest.raises(zmux.InvalidArgumentError, match="memory_budget") as error:
        zmux.Config(**cast("dict[str, Any]", {"memory_budget": 1024}))
    assert isinstance(error.value.__cause__, TypeError)
    budget = zmux.MemoryBudget(None)
    with pytest.raises(ValueError):
        budget.set_limit(1 << 64)
    assert budget.limit() is None
    with pytest.raises(zmux.NoRunningLoopError):
        budget.on_pressure(lambda event: None)
    budget.on_pressure(None)
    assert budget.snapshot().sequence == 0


async def test_memory_budget_shared_by_outgoing_and_accepted_sessions() -> None:
    clock = manual_clock()
    cfg = zmux.Config(
        runtime=zmux.RuntimeConfig(clock_domain=clock.domain),
        scheduling=zmux.Scheduling(liveness=QUIET_LIVENESS),
    )
    budget = zmux.MemoryBudget(1 << 30)
    assert budget.used() == 0
    async with pair(cfg.replace(memory_budget=budget), cfg) as (outgoing, _, _):
        # Retire transient handshake buffers before sampling the shared budget.
        await native_hooks.session(outgoing).wait_quiescent()
        first = budget.used()
        assert first > 0
        listener = zmux.ListenerConfig(memory_budget=budget)
        async with pair(cfg, cfg, listener_config=listener) as (_, accepted, _):
            await native_hooks.session(accepted).wait_quiescent()
            both = budget.used()
            assert both > first
            with pytest.raises(zmux.InvalidArgumentError, match="memory_budget"):
                budget.set_limit(both - 1)
            assert budget.limit() == 1 << 30
            assert budget.used() == both
            assert not budget.pressure()

            changes: asyncio.Queue[zmux.PressureEvent] = asyncio.Queue()

            def relieve(event: zmux.PressureEvent) -> None:
                changes.put_nowait(event)
                if event.pressure:
                    budget.set_limit(None)

            budget.on_pressure(relieve)
            try:
                funded = budget.used()
                budget.set_limit(funded)
                assert await changes.get() == zmux.PressureEvent(
                    1, True, funded, funded
                )
                assert await changes.get() == zmux.PressureEvent(2, False, funded, None)
                assert not budget.pressure()
            finally:
                budget.on_pressure(None)


async def test_pressure_hook_fits_at_zero_but_listener_queue_needs_funding() -> None:
    budget = zmux.MemoryBudget(0)
    budget.on_pressure(lambda event: None)
    try:
        assert budget.used() == 0
        config = zmux.ListenerConfig(
            memory_budget=budget, logger=logging.getLogger(__name__)
        )
        with pytest.raises(zmux.MemoryBudgetError) as denied:
            zmux.Listener(listener_config=config)
        assert denied.value.permanent
        assert budget.snapshot().committed == 0
    finally:
        budget.on_pressure(None)


async def test_memory_budget_pressure_snapshots() -> None:
    budget = zmux.MemoryBudget(None)
    loop = asyncio.get_running_loop()
    snapshots: list[zmux.PressureEvent] = []
    entered, release, done = asyncio.Event(), asyncio.Event(), asyncio.Event()

    async def observe(event: zmux.PressureEvent) -> None:
        assert asyncio.get_running_loop() is loop
        if event.sequence == 1:
            entered.set()
            await release.wait()
        snapshots.append(event)
        if not event.pressure:
            done.set()

    budget.on_pressure(observe)
    try:
        async with asyncio.timeout(WATCHDOG):
            used = budget.used()
            budget.set_limit(used)
            await entered.wait()
            first = budget.snapshot()
            assert first.pressure and first.sequence == 1
            for _ in range(8):
                budget.set_limit(None)
                budget.set_limit(used)
            budget.set_limit(None)
            last = budget.snapshot()
            assert not last.pressure and last.sequence == 18
            assert last.pressure_coalesced == 16
            assert first.pressure and first.sequence == 1
            release.set()
            await done.wait()
            assert snapshots == [
                zmux.PressureEvent(1, True, used, used),
                zmux.PressureEvent(18, False, used, None),
            ]
    finally:
        release.set()
        budget.on_pressure(None)


async def test_connect_memory_budget_error() -> None:
    carrier, other = zmux.adapter.pipe_pair()
    with pytest.raises(zmux.MemoryBudgetError) as denied:
        await zmux.Session.start(
            carrier,
            role=zmux.Role.CLIENT,
            config=zmux.Config(memory_budget=zmux.MemoryBudget(1)),
        )
    assert denied.value.kind is zmux.ErrorKind.MEMORY_BUDGET
    assert await other.read() == b""


def test_pipe_auth_is_immutable() -> None:
    a = zmux.PipeAuth(psk=b"k" * 32, end_to_end=True)
    b = dataclasses.replace(a, psk=b"j" * 32)
    assert a != b and b == zmux.PipeAuth(psk=b"j" * 32, end_to_end=True)
    assert zmux.PipeAuth(exporter=True, psk=b"k" * 32) != a
    with pytest.raises(AttributeError):
        cast(Any, a).psk = None
    assert "kkkk" not in repr(a)


@pytest.mark.parametrize("retain", [False, True])
async def test_ended_handles_return_stream_credit(retain: bool) -> None:
    async with (
        asyncio.timeout(WATCHDOG),
        pair(server=zmux.Config(max_incoming_streams=1)) as (client, server, _),
    ):
        held = []
        for i in range(12):
            send, recv = await client.open_bi()
            data = bytes([i]) * (i + 1)
            await send.write(data)
            await send.finish()
            reply, request = await server.accept_bi()
            assert await request.read_to_end() == data
            await reply.finish()
            assert await recv.read_to_end() == b""
            if retain:
                held.append((send, recv, reply, request))
        for i, (send, recv, reply, request) in enumerate(held):
            assert send.stats().bytes_written == request.stats().bytes_read == i + 1
            assert reply.stats().bytes_written == recv.stats().bytes_read == 0
            assert await request.read() == await recv.read() == b""


async def test_try_open_bi_without_credit_raises() -> None:
    async with pair(server=zmux.Config(max_incoming_streams=0)) as (c, _s, _l):
        await c.observation.ping()
        with pytest.raises(zmux.StreamError) as blocked:
            c.try_open_bi()
        assert blocked.value.kind == zmux.ErrorKind.BLOCKED and blocked.value.retryable
    async with pair() as (c, s, _l):
        send, _recv = c.try_open_bi(info=b"i", priority=(1, True))
        await send.write(b"x")
        _ss, sr = await s.accept_bi()
        assert sr.preamble.info == b"i" and not sr.preamble.pipe_carrier


@pytest.mark.skipif(not TEST_HOOKS, reason="requires observing pending stream credit")
@pytest.mark.parametrize("unidirectional", [False, True])
async def test_async_preamble_open_waits_for_credit(unidirectional: bool) -> None:
    limits = zmux.Config(max_incoming_streams=0, max_incoming_uni_streams=0)
    tlv = zmux.Tlv(0x1000, b"route")
    async with pair(server=limits) as (client, server, _):

        async def open_with_info(
            info: bytes,
        ) -> tuple[zmux.SendStream, zmux.RecvStream | None]:
            if unidirectional:
                return await client.open_uni(info=info, tlvs=[tlv]), None
            return await client.open_bi(info=info, tlvs=[tlv])

        withdrawn = await start_pending(lambda: open_with_info(b"withdrawn"))
        withdrawn.cancel()
        with pytest.raises(asyncio.CancelledError):
            await withdrawn

        waiting = await start_pending(lambda: open_with_info(b"survivor"))
        try:
            server.tuning.raise_incoming_streams(
                bidi=int(not unidirectional), uni=int(unidirectional)
            )
            send, reply = await waiting
        finally:
            if not waiting.done():
                waiting.cancel()
                await asyncio.gather(waiting, return_exceptions=True)

        await send.write(b"payload")
        await send.finish()
        if unidirectional:
            recv = await server.accept_uni()
        else:
            peer_send, recv = await server.accept_bi()
            await peer_send.finish()
        assert recv.preamble == zmux.Preamble(info=b"survivor", tlvs=(tlv,))
        assert await recv.read_to_end() == b"payload"
        if reply is not None:
            assert await reply.read_to_end() == b""


async def test_chunks_without_copying() -> None:
    async with pair() as (c, s, _l):
        send, _recv = await c.open_bi()
        await send.write(bytearray(b"ab"))
        await send.write(memoryview(b"xcdx")[1:3])
        await send.finish()
        _ss, recv = await s.accept_bi()
        got = b""
        while True:
            chunk = await recv.read_chunk(n=3)
            assert isinstance(chunk, memoryview) and chunk.readonly and len(chunk) <= 3
            if not chunk:
                break
            got += chunk.tobytes()
        assert got == b"abcd"


@pytest.mark.skipif(not TEST_HOOKS, reason="requires read allocation fault injection")
@pytest.mark.parametrize("chunk", [False, True])
@pytest.mark.parametrize("returned", [False, True])
async def test_read_allocation_failure_preserves_data(
    chunk: bool, returned: bool
) -> None:
    async with pair() as (client, server, _):
        native_hooks.session(server)._test_read_loan_slots(1)
        send = await client.open_uni()
        await send.write(b"payload")
        await send.finish()
        recv = await server.accept_uni()
        await recv.wait_readable()
        if returned:
            recv._put_back([b"returned"])
        read = recv.read_chunk if chunk else recv.read
        payload = b"returned" if returned else b"payload"
        native_hooks.receive(recv)._test_fail_read_allocation()
        with pytest.raises(MemoryError):
            await read(len(payload))
        assert bytes(await read(len(payload))) == payload
        if returned:
            assert await recv.read_exact(7) == b"payload"
        assert await recv.read() == b""


@pytest.mark.skipif(not TEST_HOOKS, reason="requires a constrained read lease budget")
async def test_derived_views_hold_the_lease_and_copying_read_can_progress() -> None:
    async with pair() as (client, server, _):
        native_hooks.session(server)._test_read_loan_slots(1)
        send = await client.open_uni()
        await send.write(b"abc")
        await send.finish()
        recv = await server.accept_uni()
        await recv.wait_readable()
        first = recv.try_read_chunk(1)
        assert first is not None
        with first:
            derived = first[:]
        with derived:
            assert derived.tobytes() == b"a"
            with pytest.raises(zmux.BorrowLimitError) as limited:
                await recv.read_chunk(1)
            assert limited.value.kind == zmux.ErrorKind.BORROW_LIMIT
            assert await recv.read(1) == b"b"
        last = await recv.read_chunk(1)
    with last:
        assert last.readonly and last.tobytes() == b"c"


async def test_send_capacity_and_stream_settings() -> None:
    small = zmux.Config(windows=zmux.Windows(initial_stream_receive_window=4096))
    async with pair(server=small) as (c, s, _l):
        send, recv = await c.open_bi()
        await send.write(b"x")
        await c.observation.ping()
        cap = send.send_capacity()
        assert 0 < cap <= 4096
        assert await asyncio.wait_for(send.wait_send_capacity(minimum=1), 5) >= 1
        send.send_buffer = 1 << 16
        send.scheduler = "spread-round-robin"
        send.scheduler = None
        with pytest.raises(ValueError):
            send.scheduler = "fastest"
        send.redundant = True
        send.redundant = False
        # None follows the session's `redundancy` again.
        send.redundant = None
        send.set_reliable_boundary()
        recv.receive_window = (1 << 16, 1 << 20)
        recv.peer_priority = zmux.Priority(1, False)
        with pytest.raises(ValueError):
            await send.wait_send_capacity(minimum=0)
        # The peer's window bounds the capacity: 4096 minus what is unsent.
        _ss, sr = await s.accept_bi()
        assert await sr.read(1) == b"x"


async def test_stream_datagrams_and_their_counts() -> None:
    config = zmux.Config(enable_datagrams=True)
    async with pair(config, config) as (c, s, _l):
        send, _recv = await c.open_bi()
        await send.write(b"open")
        _ss, sr = await s.accept_bi()
        send.try_send_datagram(b"payload", context=3)
        assert await asyncio.wait_for(sr.receive_datagram(), 5) == (3, b"payload")
        st = send.stats()
        assert (st.datagrams_sent, st.datagram_bytes_sent) == (1, 7)
        rt = sr.stats()
        assert (rt.datagrams_received, rt.datagram_bytes_received) == (1, 7)
        assert c.stats().datagram_bytes_sent == 7
        assert s.stats().datagram_bytes_received == 7


async def test_stream_and_session_byte_counts() -> None:
    async with pair() as (c, s, _l):
        send, recv = await c.open_bi()
        await send.write(b"hello")
        await send.finish()
        _ss, sr = await s.accept_bi()
        assert await sr.read_to_end() == b"hello"
        st = send.stats()
        assert isinstance(st, zmux.StreamStats)
        assert st.bytes_written == 5 and st.bytes_sent >= 5
        assert recv.stats() == st  # both parts: one snapshot of the stream
        rt = sr.stats()
        assert (rt.bytes_received, rt.bytes_read) == (5, 5)
        cs, ssn = c.stats(), s.stats()
        assert (cs.bytes_written, ssn.bytes_read) == (5, 5)
        assert cs.bytes_sent > cs.bytes_written and cs.records_sent > 0
        assert cs.mean_deviation is None or cs.mean_deviation >= 0


async def test_reject_and_final_stream_stats() -> None:
    async with pair() as (c, s, _l):
        send, recv = await c.open_bi()
        await send.write(b"abc")
        await send.finish()
        keep, sr = await s.accept_bi()
        await until(s, lambda: keep.stats().bytes_received == 3)
        sr.reject()
        with pytest.raises(zmux.StreamError):
            await sr.read()
        with pytest.raises(zmux.StreamError):
            sr.reject()
        await until(s, lambda: s.stats().streams_active == 0)
        # The session released the stream; the handle keeps its last values.
        assert keep.stats().bytes_received == 3
        with pytest.raises(zmux.StreamError):
            await recv.read_to_end()


async def test_pipe_and_listener_stats() -> None:
    async with pair() as (c, _s, listener):
        await c.observation.ping()
        (st,) = c.observation.pipe_stats()
        assert (
            st.pipe == 0
            and st.lanes == ()
            and isinstance(st.send_priority_source, zmux.PrioritySource)
        )
        assert st.bytes_sent > 0 and st.records_sent > 0 and st.request_seq == 0
        assert st.rtt_source is None or isinstance(st.rtt_source, zmux.RttSource)
        assert st.since_last_traffic is not None
        ls = listener.stats()
        assert isinstance(ls, zmux.ListenerStats)
        assert (ls.sessions, ls.joins, ls.rejected) == (1, 0, 0)
        assert ls.peak_pending == 1
        # Each direction's state is of its own type.
        assert st.outbound is zmux.OutboundState.ACTIVE
        assert st.inbound is zmux.InboundState.OPEN
        pipe = c.pipes()[0]
        assert pipe.state is zmux.OutboundState.ACTIVE
        # Linux and Android expose TCP_INFO's unsent byte count.
        if sys.platform in {"linux", "android"}:
            assert st.queued_bytes is not None and st.queued_bytes >= 0
            assert st.queue_delay is not None and st.queue_delay >= 0
        else:
            assert st.queued_bytes is None and st.queue_delay is None


def test_pipe_state_events_are_six_kinds() -> None:
    failed = zmux._types._event(
        "PipeFailed", {"pipe": 2, "failure": "x", "carrier": "websocket"}
    )
    assert failed == zmux.PipeFailed(zmux.PipeId(2), "x", zmux.CarrierKind.WEBSOCKET)
    assert failed.kind is zmux.EventKind.PIPE_FAILED
    closed = zmux._types._event("PipeClosed", {"pipe": 2, "half": "Inbound"})
    assert closed == zmux.PipeClosed(zmux.PipeId(2), zmux.PipeHalf.INBOUND)
    for kind, cls in (
        ("PipeAdded", zmux.PipeAdded),
        ("PipeJoined", zmux.PipeJoined),
        ("PipeSuspect", zmux.PipeSuspect),
        ("PipeRecovered", zmux.PipeRecovered),
    ):
        assert zmux._types._event(kind, {"pipe": 4}) == cls(zmux.PipeId(4))
    goaway = zmux._types._event(
        "GoAwayReceived", {"max_bidi": 1, "max_uni": 2, "code": 3}
    )
    assert goaway == zmux.GoAwayReceived(1, 2, 3)
    assert "RETIRED" not in zmux.OutboundState.__members__
    assert "ACTIVE" not in zmux.InboundState.__members__


async def test_negotiation_results() -> None:
    async with pair(client=zmux.Config(enable_datagrams=True)) as (c, s, _l):
        assert c.info.is_established and s.info.is_established
        assert c.info.qmux_version == "draft-02"
        assert c.info.tls is None
        assert c.info.datagram_support == zmux.Support(local=True, peer=False)
        assert s.info.datagram_support == zmux.Support(local=False, peer=True)
        assert isinstance(c.info.reset_stream_at_support, zmux.Support)
        assert c.info.multipath is zmux.Multipath.OFF
        assert not c.info.resume_in_use and isinstance(c.info.pipe_ack_in_use, bool)
        assert c.info.goaway is None
        send, _recv = await c.open_bi()
        assert send.max_datagram_payload() is None
        closing = asyncio.ensure_future(c.shutdown())
        await until(s, lambda: s.info.goaway is not None)
        assert isinstance(s.info.goaway, zmux.GoAwayReceived)
        closing.cancel()
        with contextlib.suppress(asyncio.CancelledError, zmux.ZmuxError):
            await closing


async def test_datagram_queue_sizes() -> None:
    zmux.Config(
        datagram=zmux.DatagramConfig(
            send_queue=8, stream_queue=4, receive_bytes=1 << 16
        )
    )
    server = zmux.Config(
        enable_datagrams=True, datagram=zmux.DatagramConfig(receive_queue=2)
    )
    async with pair(client=zmux.Config(enable_datagrams=True), server=server) as (
        c,
        s,
        _l,
    ):
        for i in range(3):
            c.try_send_datagram(bytes([i]))
        await until(s, lambda: s.stats().datagrams_dropped_recv == 1)
        # The receive queue keeps the newest two.
        assert await asyncio.wait_for(s.receive_datagram(), 5) == b"\x01"
        assert await asyncio.wait_for(s.receive_datagram(), 5) == b"\x02"
        assert s.stats().datagrams_dropped_recv == 1
        assert s.observation.datagram_stats().receive_drops.queue_overflow == 1
        assert s.observation.datagram_stats().drops.queue_overflow == 0
    with pytest.raises(ValueError):
        async with pair(
            client=zmux.Config(
                enable_datagrams=True, datagram=zmux.DatagramConfig(send_queue=0)
            )
        ):
            pass


async def test_quality_band_and_capacity_floor() -> None:
    async with pair() as (c, _s, _l):
        band = zmux.QualityBand(rtt=0.05, rate_ratio=2.0, min_interval=1.0)
        c.observation.quality_band = band
        assert c.observation.quality_band == band
        c.observation.quality_band = None
        c.observation.capacity_floor = zmux.CapacityFloor(rate=1000)
        c.observation.capacity_floor = None
        with contextlib.suppress(zmux.NotNegotiatedError):
            c.pipes()[0].update(quality_band=zmux.QualityBand(rtt=0.01))
    # `min_interval=None` is no minimum, and survives the session's band.
    async with pair() as (c, _s, _l):
        c.observation.quality_band = zmux.QualityBand(rate_ratio=1.0, min_interval=None)
        assert c.observation.quality_band == zmux.QualityBand(
            rate_ratio=1.0, min_interval=None
        )
        assert (
            c.observation.quality_band is not None
            and c.observation.quality_band.min_interval is None
        )
        c.observation.quality_band = zmux.QualityBand(rtt=0.1)
        assert c.observation.quality_band is not None
        assert (
            c.observation.quality_band.min_interval == zmux.DEFAULT_MIN_INTERVAL == 1.0
        )
    for ok in (1.0, 1.5, 2.0, None):
        zmux.QualityBand(rate_ratio=ok, rtt=0.1)
    bad_ratios = (0, 0.5, 0.999, -1.0, float("nan"), math.inf)
    for ratio in bad_ratios:
        with pytest.raises(ValueError):
            zmux.QualityBand(rate_ratio=ratio)
    for bad in (0, -1.0, float("nan"), math.inf, 1e30):
        with pytest.raises(ValueError):
            zmux.QualityBand(rtt=bad)
        with pytest.raises(ValueError):
            zmux.QualityBand(rate_ratio=2, min_interval=bad)
    with pytest.raises(ValueError, match="both halves off"):
        zmux.QualityBand()
    with pytest.raises(ValueError, match="both halves off"):
        zmux.QualityBand(min_interval=None)
    assert zmux.CapacityFloor(rate=1).recovery_ratio == zmux.DEFAULT_RECOVERY_RATIO
    assert zmux.DEFAULT_RECOVERY_RATIO == 1.25
    for bad in (0, 0.5, -1.0, float("nan"), math.inf):
        with pytest.raises(ValueError):
            zmux.CapacityFloor(rate=1, recovery_ratio=bad)
    assert zmux.CapacityFloor(rate=1, recovery_ratio=1).recovery_ratio == 1
    with pytest.raises(ValueError):
        zmux.CapacityFloor(rate=0)


@pytest.mark.skipif(not TEST_HOOKS, reason="requires the test-hooks build")
async def test_quality_band_every_change_reports_every_change() -> None:
    """A `rate_ratio` of 1 with no minimum interval reports every change of
    the delivery rate."""
    clock, peer_clock = manual_clock(), manual_clock()
    release_ack = asyncio.Event()
    release_ack.set()

    async with asyncio.timeout(WATCHDOG), asyncio.TaskGroup() as tasks:
        client, near = zmux.adapter.pipe_pair()
        server, far = zmux.adapter.pipe_pair()

        async def pump(
            source: zmux.adapter.PipeEnd,
            target: zmux.adapter.PipeEnd,
            *,
            gate: asyncio.Event | None = None,
        ) -> None:
            while data := await source.read():
                if gate is not None:
                    await gate.wait()
                await target.write(data)

        up = tasks.create_task(pump(near, far))
        down = tasks.create_task(pump(far, near, gate=release_ack))
        accept = tasks.create_task(
            zmux.Session.start(
                server,
                role=zmux.Role.SERVER,
                config=zmux.Config(
                    runtime=zmux.RuntimeConfig(clock_domain=peer_clock.domain),
                    scheduling=zmux.Scheduling(liveness=QUIET_LIVENESS),
                ),
            )
        )
        c = await zmux.Session.start(
            client,
            role=zmux.Role.CLIENT,
            config=zmux.Config(
                runtime=zmux.RuntimeConfig(clock_domain=clock.domain),
                scheduling=zmux.Scheduling(liveness=QUIET_LIVENESS),
            ),
        )
        s = await accept
        try:
            assert (
                await c.observation.ping(),
                c.observation.pipe_stats()[0].latest_rtt,
            ) == (0, 0)
            assert c.stats().latest_rtt == c.stats().min_rtt == 0.0
            c.observation.quality_band = zmux.QualityBand(
                rate_ratio=1.0, min_interval=None
            )
            send, _ = await c.open_bi()
            await send.flush()
            _, recv = await s.accept_bi()

            async def sample(delay: float) -> None:
                data = b"x" * 8192
                release_ack.clear()
                await send.write(data)
                assert await recv.read_exact(len(data)) == data
                clock.advance(delay)
                # The peer's default delayed ACK is now due on its own clock.
                peer_clock.advance(0.025)
                release_ack.set()
                await c.observation.ping()

            await sample(0.001)
            baseline = c.observation.pipe_stats()[0].delivery_rate
            assert baseline is not None
            # The second short round makes both intervals used by the rate
            # estimator shorter than they were in the slow round.
            await sample(0.000001)
            await sample(0.000001)
            async for event in c.events():
                if isinstance(event, zmux.PipeQualityChanged):
                    assert event.pipe == 0
                    assert event.delivery_rate is not None
                    assert event.delivery_rate > baseline
                    break
            else:
                pytest.fail("the session ended before reporting the changed rate")
        finally:
            c.abort(0)
            s.abort(0)
            up.cancel()
            down.cancel()
            await near.write(b"")
            await far.write(b"")
            await asyncio.gather(c.wait_closed(), s.wait_closed())


async def test_nested_session_over_a_carrier_stream() -> None:
    async with pair() as (c, s, _l):

        async def inner_server() -> zmux.Session:
            carrier_send, carrier_recv = await s.accept_bi()
            assert carrier_recv.preamble.pipe_carrier
            assert carrier_recv.preamble.tlvs == (zmux.Tlv(0x1000, b"route"),)
            nested = await zmux.Session.start(
                zmux.adapter.stream_pipe(carrier_send, carrier_recv),
                role=zmux.Role.SERVER,
            )
            with pytest.raises(zmux.StreamError):
                carrier_send.send_capacity()  # used up by stream_pipe
            a, b = await nested.accept_bi()
            await a.write(await b.read_to_end())
            await a.finish()
            return nested

        task = asyncio.create_task(inner_server())
        carrier = await c.open_pipe_stream(tlvs=[(0x1000, b"route")])
        # A stream of an outer session reports its own failure.
        assert carrier.reports_failure
        carrier.reports_failure = False
        assert not carrier.reports_failure
        carrier.reports_failure = True
        inner = await zmux.Session.start(carrier, role=zmux.Role.CLIENT)
        send, recv = await inner.open_bi()
        await send.write(b"nested")
        await send.finish()
        assert await recv.read_to_end() == b"nested"
        (await task).abort(0)
        inner.abort(0)


class Counting:
    """A limiter that allows everything and counts what it handed out and
    got back."""

    max_burst_bytes = (1 << 64) - 1

    def __init__(self) -> None:
        self.taken = 0
        self.released = 0
        self.waits = 0

    async def acquire(self, least: int, most: int, /) -> int:
        self.waits += 1
        self.taken += most
        return most

    def try_acquire(self, least: int, most: int, /) -> int:
        self.taken += most
        return most

    def refund(self, n: int, /) -> None:
        self.released += n

    @property
    def used(self) -> int:
        return self.taken - self.released


async def test_splice_forwards_and_takes_what_it_forwards() -> None:
    async with pair() as (c, relay_in, _l1), pair() as (relay_out, server, _l2):

        async def relay() -> tuple[zmux.helpers.SpliceResult, Counting]:
            a = await relay_in.accept_bi()
            b = await relay_out.open_bi()
            budget = Counting()
            with pytest.raises(ValueError):
                await zmux.helpers.splice(a, a)
            result = await zmux.helpers.splice(a, b, chunk=4096, a_to_b=budget)
            return result, budget

        async def echo() -> None:
            reply, request = await server.accept_bi()
            await reply.write(await request.read_to_end())
            await reply.finish()

        tasks = asyncio.gather(relay(), echo())
        send, recv = await c.open_bi()
        await send.write(b"spliced" * 100)
        await send.finish()
        assert await recv.read_to_end() == b"spliced" * 100
        (done, limiter), _ = await asyncio.wait_for(tasks, 10)
        assert isinstance(done, zmux.helpers.SpliceResult)
        assert (
            done.a_to_b.end is zmux.helpers.SpliceEnd.FINISHED
            and done.a_to_b.code is None
        )
        assert done.a_to_b.bytes == 700 == limiter.used
        assert done.b_to_a.bytes == 700


async def test_resolve_duplicate() -> None:
    async with zmux.Listener() as lx, zmux.Listener() as ly:
        ax, ay = await lx.serve_tcp("127.0.0.1", 0), await ly.serve_tcp("127.0.0.1", 0)
        x1 = await zmux.Session.start(
            await zmux.dial_tcp(*ay), role=zmux.Role.CLIENT
        )  # X dialed
        y1 = await ly.accept()
        y2 = await zmux.Session.start(
            await zmux.dial_tcp(*ax), role=zmux.Role.CLIENT
        )  # Y dialed
        x2 = await lx.accept()
        with pytest.raises(zmux.DuplicateUndecidedError) as undecided:
            zmux.helpers.resolve_duplicate(x1, x2)  # nothing decides
        assert isinstance(undecided.value, ValueError)
        assert isinstance(undecided.value, zmux.ZmuxError)
        with pytest.raises(zmux.DuplicateUndecidedError):
            zmux.helpers.resolve_duplicate(
                x1, x1, local_identity=b"x", peer_identity=b"y"
            )
        r = zmux.helpers.resolve_duplicate(
            x1, x2, local_identity=b"x", peer_identity=b"y"
        )
        assert (
            isinstance(r, zmux.helpers.Resolved)
            and r.rule is zmux.helpers.DuplicateRule.IDENTITY
        )
        assert not r.rejoin_started
        assert {r.survivor.info.role, r.loser.info.role} <= {
            zmux.Role.CLIENT,
            zmux.Role.SERVER,
        }
        for sess in (x1, x2, y1, y2):
            sess.abort(0)
        await asyncio.gather(*(x.wait_closed() for x in (x1, x2, y1, y2)))


def test_negative_durations_raise() -> None:
    for make in (
        lambda: zmux.Listener(
            listener_config=zmux.ListenerConfig(
                limits=zmux.ListenerLimits(handshake_timeout=-1)
            )
        ),
        lambda: zmux.Listener(
            listener_config=zmux.ListenerConfig(
                limits=zmux.ListenerLimits(first_record_timeout=float("nan"))
            )
        ),
        lambda: zmux.control.CarrierCache(half_life=-1),
        lambda: zmux.ExchangeOptions(idle_timeout=-1),
        lambda: zmux.Admission.prefix_auth(
            zmux.MemoryPrefixStore([], window=zmux.PrefixWindow(30)), peek_timeout=-1
        ),
        lambda: zmux.Admission.prefix_auth(
            zmux.MemoryPrefixStore([], window=zmux.PrefixWindow(30)), peek_timeout=0
        ),
    ):
        with pytest.raises(ValueError):
            make()


def test_admission_peek_timeout_auto_fixed_or_none() -> None:
    store = zmux.MemoryPrefixStore([], window=zmux.PrefixWindow(30))
    drawn = zmux.Admission.prefix_auth(store).peek_timeout
    assert drawn is not None and drawn > 0
    assert (
        zmux.Admission.prefix_auth(store, peek_timeout=zmux.AUTO).peek_timeout
        is not None
    )
    assert zmux.Admission.prefix_auth(store, peek_timeout=2.5).peek_timeout == 2.5
    assert zmux.Admission.prefix_auth(store, peek_timeout=None).peek_timeout is None


def test_admission_stall_auto_or_fixed_never_none() -> None:
    store = zmux.MemoryPrefixStore([], window=zmux.PrefixWindow(30))
    low, high = zmux.Admission.prefix_auth(store).stall
    assert 0 <= low <= high and high > 0
    _, high = zmux.Admission.prefix_auth(store, stall=zmux.AUTO).stall
    assert high > 0
    assert zmux.Admission.prefix_auth(store, stall=(1.0, 2.0)).stall == (1.0, 2.0)
    with pytest.raises(TypeError, match="bounded"):
        zmux.Admission.prefix_auth(store, stall=None)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        zmux.Admission.prefix_auth(store, stall=(2.0, 1.0))


def test_pipe_options_defaults_and_sentinels() -> None:
    o = zmux.PipeOptions()
    assert (o.record_mode, o.key_group, o.probation) == (
        zmux.INHERIT,
        zmux.INHERIT,
        zmux.INHERIT,
    )
    assert (o.send_priority, o.send_standby, o.receive_priority, o.weight) == (
        zmux.INHERIT,
        zmux.INHERIT,
        zmux.INHERIT,
        zmux.INHERIT,
    )
    assert o.liveness is zmux.INHERIT and o.quality_band is zmux.INHERIT
    assert zmux.PipeLiveness().dead_timeout is zmux.INHERIT and o.fate_group == 0
    assert zmux.shaping.ShapingSizeLimits().max_slots == zmux.shaping.DEFAULT_MAX_SLOTS
    with pytest.raises(ValueError):
        zmux.QualityBand(rtt=-1)
    with pytest.raises(ValueError):
        zmux.adapter.ReplayFilter(1.0, 0)


async def test_stream_credit_maximum_and_datagram_stream_bytes() -> None:
    assert zmux.MAX_STREAM_CREDIT == 1 << 60
    assert zmux.DatagramConfig().stream_receive_bytes == 512 * 1024
    big = zmux.Config(
        memory_budget=zmux.MemoryBudget(None),
        max_incoming_streams=zmux.MAX_STREAM_CREDIT,
        max_incoming_uni_streams=zmux.MAX_STREAM_CREDIT,
        enable_datagrams=True,
        datagram=zmux.DatagramConfig(stream_receive_bytes=None),
    )
    async with pair(client=big, server=zmux.Config(enable_datagrams=True)) as (
        client,
        server,
        _,
    ):
        client.tuning.raise_incoming_streams(bidi=zmux.MAX_STREAM_CREDIT)
        with pytest.raises(ValueError):
            client.tuning.raise_incoming_streams(bidi=zmux.MAX_STREAM_CREDIT + 1)
        send, _ = await server.open_bi()
        await send.write(b"x")
        await send.finish()
        _, receive = await client.accept_bi()
        assert await receive.read_to_end() == b"x"
    # Zero is the default (512 KiB stream bytes, 32 stream entries); None is unlimited.
    for stream in (
        {
            "datagram": zmux.DatagramConfig(stream_receive_bytes=0, stream_queue=0),
        },
        {"datagram": zmux.DatagramConfig(stream_queue=None)},
    ):
        cfg = zmux.Config(enable_datagrams=True, datagram=stream["datagram"])
        async with pair(client=cfg, server=cfg) as (client, server, _):
            send, _ = await client.open_bi()
            await send.write(b"x")
            _, recv = await server.accept_bi()
            assert await recv.read_exact(1) == b"x"
    invalid: list[dict[str, Any]] = [
        {"max_incoming_streams": zmux.MAX_STREAM_CREDIT + 1},
        {"max_incoming_uni_streams": zmux.MAX_STREAM_CREDIT + 1},
    ]
    for bad in invalid:
        with pytest.raises((ValueError, zmux.ZmuxError)):
            async with pair(client=zmux.Config(**bad)):
                pass
    with pytest.raises(ValueError):
        zmux.Config(datagram=zmux.DatagramConfig(stream_receive_bytes=-1))


async def test_the_stream_datagram_queue_is_bounded_by_its_bytes() -> None:
    # This test isolates byte eviction from the send and receive delay policy.
    cfg = zmux.Config(
        enable_datagrams=True,
        datagram=zmux.DatagramConfig(queue_delay=None, stream_receive_bytes=4096),
    )
    async with pair(client=cfg, server=cfg) as (client, server, _):
        send, _ = await client.open_bi()
        await send.write(b"x")
        _, recv = await server.accept_bi()
        await recv.read_exact(1)
        for received in range(1, 9):
            send.try_send_datagram(bytes([received - 1]) * 1500)

            # The byte budget applies on send too. Confirm delivery before
            # sending the next packet, without draining the receive queue.
            def delivered(count: int = received) -> bool:
                return recv.stats().datagrams_received == count

            await until(server, delivered)
        assert server.observation.datagram_stats().receive_drops.queue_overflow == 6
        assert recv.stats().datagrams_dropped_recv == 6
        assert recv.stats().datagrams_expired_recv == 0
        # The queue can hold only the last two 1500-byte datagrams.
        got = [await recv.receive_datagram(), await recv.receive_datagram()]
        assert [body for _, body in got] == [bytes([i]) * 1500 for i in (6, 7)]
        empty = await start_pending(recv.receive_datagram)
        empty.cancel()
        with pytest.raises(asyncio.CancelledError):
            await empty


async def test_listener_source_prefixes() -> None:
    good: list[dict[str, Any]] = [
        {"source_prefix_v4": 24, "source_prefix_v6": 56},
        {"source_prefix_v4": 0, "source_prefix_v6": 128},
        {"source_prefix_v4": 32, "source_prefix_v6": 0},
        {},
    ]
    for kw in good:
        lc = zmux.ListenerConfig(limits=zmux.ListenerLimits(**kw))
        async with zmux.Listener(listener_config=lc) as listener:
            addr = await listener.serve_tcp("127.0.0.1", 0)
            session = await zmux.Session.start(
                await zmux.dial_tcp(*addr), role=zmux.Role.CLIENT
            )
            await asyncio.wait_for(listener.accept(), 5)
            session.abort(0)
            await session.wait_closed()
    refused: list[dict[str, Any]] = [
        {"source_prefix_v4": 33},
        {"source_prefix_v4": -1},
        {"source_prefix_v6": 129},
    ]
    for bad in refused:
        with pytest.raises(ValueError):
            zmux.Listener(
                listener_config=zmux.ListenerConfig(limits=zmux.ListenerLimits(**bad))
            )


async def test_listener_source_prefixes_hot() -> None:
    async with zmux.Listener() as listener:
        before = listener.limits
        assert (before.source_prefix_v4, before.source_prefix_v6) == (32, 64)
        listener.limits = dataclasses.replace(
            before, source_prefix_v4=0, source_prefix_v6=48
        )
        now = listener.limits
        assert (now.source_prefix_v4, now.source_prefix_v6) == (0, 48)
        bad_prefixes: list[dict[str, Any]] = [
            {"source_prefix_v4": 33},
            {"source_prefix_v6": 129},
        ]
        for bad in bad_prefixes:
            with pytest.raises(ValueError):
                listener.limits = dataclasses.replace(now, max_suspended=1, **bad)
            assert listener.limits == now
        listener.limits = dataclasses.replace(
            now, source_prefix_v4=None, source_prefix_v6=None
        )
        reset = listener.limits
        assert (reset.source_prefix_v4, reset.source_prefix_v6) == (32, 64)
        addr = await listener.serve_tcp("127.0.0.1", 0)
        session = await zmux.Session.start(
            await zmux.dial_tcp(*addr), role=zmux.Role.CLIENT
        )
        await asyncio.wait_for(listener.accept(), 5)
        session.abort(0)
        await session.wait_closed()


async def test_resolve_duplicate_returns_the_given_objects() -> None:
    async with zmux.Listener() as lx, zmux.Listener() as ly:
        ax, ay = await lx.serve_tcp("127.0.0.1", 0), await ly.serve_tcp("127.0.0.1", 0)
        x1 = await zmux.Session.start(await zmux.dial_tcp(*ay), role=zmux.Role.CLIENT)
        y1 = await ly.accept()
        y2 = await zmux.Session.start(await zmux.dial_tcp(*ax), role=zmux.Role.CLIENT)
        x2 = await lx.accept()
        r = zmux.helpers.resolve_duplicate(
            x1, x2, local_identity=b"x", peer_identity=b"y"
        )
        assert {id(r.survivor), id(r.loser)} == {id(x1), id(x2)}
        assert r.survivor is x1 or r.survivor is x2
        assert r.loser is (x2 if r.survivor is x1 else x1)
        for sess in (x1, x2, y1, y2):
            sess.abort(0)
        await asyncio.gather(*(x.wait_closed() for x in (x1, x2, y1, y2)))


async def _abort_relay(
    relay_in: zmux.Session,
    relay_out: zmux.Session,
    abort: zmux.helpers.SpliceAbort,
    *,
    packets: bool = False,
) -> zmux.helpers.SpliceResult:
    a = await relay_in.accept_bi()
    b = await relay_out.open_bi()
    run = zmux.helpers.splice_packets if packets else zmux.helpers.splice
    return await run(a, b, abort=abort)


@pytest.mark.parametrize("packets", [False, True])
async def test_splice_abort_ends_with_the_code(packets: bool) -> None:
    async with pair() as (c, relay_in, _l1), pair() as (relay_out, server, _l2):
        abort = zmux.helpers.SpliceAbort()
        assert abort.code is None
        task = asyncio.ensure_future(
            _abort_relay(relay_in, relay_out, abort, packets=packets)
        )
        send, recv = await c.open_bi()
        await send.write(b"hello")
        _s_send, s_recv = await server.accept_bi()
        assert await s_recv.read_exact(5) == b"hello"
        abort.abort(0x77)
        abort.abort(0x99)  # the first code stays
        assert abort.code == 0x77
        done = await asyncio.wait_for(task, 10)
        for d in (done.a_to_b, done.b_to_a):
            assert d.end is zmux.helpers.SpliceEnd.CANCELLED and d.code == 0x77
        with pytest.raises(zmux.StreamResetError) as r:
            await asyncio.wait_for(recv.read_to_end(), 5)
        assert r.value.code == 0x77
        with pytest.raises(zmux.StreamResetError) as r:
            await asyncio.wait_for(s_recv.read_to_end(), 5)
        assert r.value.code == 0x77
        assert await send.stopped() == 0x77
        with pytest.raises(zmux.StreamStoppedError) as w:
            await send.write(b"x")
        assert w.value.code == 0x77


async def test_splice_abort_before_start_ends_at_once() -> None:
    async with pair() as (c, relay_in, _l1), pair() as (relay_out, _server, _l2):
        abort = zmux.helpers.SpliceAbort()
        abort.abort(0)
        assert abort.code == 0
        task = asyncio.ensure_future(_abort_relay(relay_in, relay_out, abort))
        send, _recv = await c.open_bi()
        await send.flush()
        done = await asyncio.wait_for(task, 5)
        assert done.a_to_b.end is zmux.helpers.SpliceEnd.CANCELLED
        assert done.b_to_a.code == 0
        with pytest.raises(ValueError):
            abort.abort(-1)
        with pytest.raises(ValueError):
            abort.abort(2**62)


async def test_an_opened_stream_stays_invisible_until_its_first_frame() -> None:
    async with pair() as (c, s, _l):
        # A ping round trip is the sync point: whatever `c` sent before it
        # has reached `s`.
        flushed, _ = await c.open_bi()
        accept = asyncio.ensure_future(s.accept_bi())
        await c.observation.ping()
        assert not accept.done()
        await flushed.flush()  # the opening frame goes with nothing written
        await asyncio.wait_for(accept, WATCHDOG)

        written, _ = await c.open_bi()
        accept = asyncio.ensure_future(s.accept_bi())
        await c.observation.ping()
        assert not accept.done()
        await written.write(b"x")
        await asyncio.wait_for(accept, WATCHDOG)

        finished, _ = await c.open_bi()
        accept = asyncio.ensure_future(s.accept_bi())
        await c.observation.ping()
        assert not accept.done()
        await finished.finish()
        await asyncio.wait_for(accept, WATCHDOG)


async def test_flush_succeeds_once_data_left_and_the_stop_comes_after() -> None:
    async with pair() as (c, s, _l):
        send, _recv = await c.open_bi()
        await send.write(b"data")
        await asyncio.wait_for(send.flush(), 5)
        _s_send, s_recv = await s.accept_bi()
        assert await s_recv.read_exact(4) == b"data"
        s_recv.stop(0x55)
        assert await asyncio.wait_for(send.stopped(), 5) == 0x55
        await asyncio.wait_for(send.flush(), 5)
        with pytest.raises(zmux.StreamStoppedError) as w:
            await send.write(b"more")
        assert w.value.code == 0x55


def test_hooks_bind_to_the_loop_of_first_use() -> None:
    seen: list[tuple[int, int]] = []
    notifications = CallbackSignal()

    class Trace(zmux.Tracer):
        def established(self, session: int) -> None:
            seen.append((session, threading.get_ident()))
            notifications.notify()

    # Made with no loop running: bound when the connect uses it.
    config = zmux.Config(hooks=zmux.Hooks(tracer=Trace()))

    async def main() -> tuple[int, int]:
        async with zmux.Listener() as listener:
            addr = await listener.serve_tcp("127.0.0.1", 0)
            async with await zmux.Session.start(
                await zmux.dial_tcp(*addr), role=zmux.Role.CLIENT, config=config
            ) as c:
                await until(notifications, lambda: bool(seen))
                return c.id, threading.get_ident()

    assert seen == [asyncio.run(main())]


def test_record_policy_and_budget_are_data() -> None:
    with pytest.raises(ValueError):
        zmux.Config(
            security=zmux.SecurityConfig(
                record_policy=zmux.RecordPolicy(default=zmux.RecordMode.UNMANAGED)
            )
        )
    with pytest.raises(ValueError):
        zmux.Config(
            security=zmux.SecurityConfig(
                record_policy=zmux.RecordPolicy(by_label={"x": "nonsense"})
            )
        )
    zmux.Config(
        security=zmux.SecurityConfig(
            record_policy=zmux.RecordPolicy(secure="bound", by_label={"lan": "trusted"})
        ),
        shaping=zmux.ShapingConfig(
            budget=dataclasses.replace(
                zmux.shaping.ShapingBudget.lightweight(), no_injection=True
            )
        ),
    )


async def test_datagram_queue_delay_and_path_datagram_size() -> None:
    c = zmux.Config()
    assert c.datagram.queue_delay == pytest.approx(0.02)
    assert (
        zmux.Config(datagram=zmux.DatagramConfig(queue_delay=None)).datagram.queue_delay
        is None
    )
    with pytest.raises((ValueError, zmux.ZmuxError)):
        async with pair(
            client=zmux.Config(datagram=zmux.DatagramConfig(queue_delay=0))
        ):
            pass
    cfg = zmux.Config(enable_datagrams=True)
    async with pair(client=cfg, server=cfg) as (client, _server, _):
        # No carrier datagram channel: every datagram rides the records.
        assert client.datagram_path().path_payload == client.max_datagram_payload
        send, _ = await client.open_bi()
        assert send.datagram_path(context=3).path_payload == send.max_datagram_payload(
            3
        )
    ev = zmux.DatagramPathChanged(zmux.DatagramPath(1200, 1200, 1100))
    assert (
        ev.kind is zmux.EventKind.DATAGRAM_PATH_CHANGED and ev.path.path_payload == 1200
    )
