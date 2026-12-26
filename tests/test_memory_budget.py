"""Ownership at the Python and native write boundary."""

import native_hooks
import asyncio
import gc
import secrets
import sys
import weakref
from collections.abc import Iterator
from typing import Any, cast

import pytest
import zmux
from support import (
    QUIET_LIVENESS,
    TEST_HOOKS,
    WATCHDOG,
    manual_clock,
    quiesce,
    start_pending,
    take_send_space,
    tcp_pair,
    until,
)


def check_cut(cut: zmux.SessionMemory) -> None:
    """Check both disjoint decompositions on one snapshot."""
    assert not cut.overflow
    assert cut.committed == (
        cut.live_unique_backing
        + cut.unfulfilled_credit_reserve
        + cut.metadata_reserve
        + cut.unspent_progress_workspace
    )
    assert cut.committed == (
        cut.core_committed + cut.carrier_committed + cut.asyncio_committed
    )


async def test_funded_fifo_and_refusal() -> None:
    budget = zmux.MemoryBudget(None)
    cfg = zmux.Config(
        memory_budget=budget,
        runtime=zmux.RuntimeConfig(clock_domain=manual_clock().domain),
        scheduling=zmux.Scheduling(liveness=QUIET_LIVENESS),
    )
    async with tcp_pair(cfg) as (client, peer, _):
        _, writer = await client.open_stream_pair(high_water=1)
        before = client.stats().memory
        check_cut(before)
        source = bytearray(b"first")
        writer.write(source)
        source.clear()
        task = writer._task
        writer.write(b"second")
        assert writer._task is task
        queued = budget.snapshot()
        check_cut(queued)
        assert queued.asyncio_queued == 11
        assert queued.asyncio_flushing == 0
        assert queued.asyncio_committed > queued.asyncio_queued
        assert client.stats().memory.send_buffered == before.send_buffered
        budget.set_limit(queued.committed)
        with pytest.raises(zmux.MemoryBudgetError) as refused:
            writer.write(bytearray(1 << 20))
        assert isinstance(refused.value.permanent, bool)
        assert budget.snapshot().asyncio_queued == 11
        assert budget.used() <= queued.committed
        await writer.drain()
        assert budget.snapshot().asyncio_committed == 0
        budget.set_limit(None)
        writer.write(b"third")
        writer.close()
        await writer.wait_closed()
        _, recv = await peer.accept_bi()
        assert await recv.read_to_end() == b"firstsecondthird"
        assert queued.asyncio_queued == 11
        check_cut(client.stats().memory)


async def test_abort_before_drain_returns_every_ticket() -> None:
    budget = zmux.MemoryBudget(None)
    cfg = zmux.Config(
        memory_budget=budget,
        runtime=zmux.RuntimeConfig(clock_domain=manual_clock().domain),
        scheduling=zmux.Scheduling(liveness=QUIET_LIVENESS),
    )
    async with tcp_pair(cfg) as (client, _, _):
        _, writer = await client.open_stream_pair()
        for _ in range(8):
            writer.write(b"x")
        assert budget.snapshot().asyncio_queued == 8
        writer.abort(0)
        await writer.wait_closed()
        assert budget.snapshot().asyncio_committed == 0
        with pytest.raises(zmux.StreamClosedError):
            writer.write(b"x")


@pytest.mark.parametrize("vectored", [False, True])
async def test_prefix_does_not_traverse_the_tail(vectored: bool) -> None:
    clock = manual_clock()
    cfg = zmux.Config(
        runtime=zmux.RuntimeConfig(clock_domain=clock.domain),
        scheduling=zmux.Scheduling(liveness=QUIET_LIVENESS),
        windows=zmux.Windows(send_buffer=16384),
    )
    async with tcp_pair(cfg) as (client, peer, _):
        send, _ = await client.open_bi()
        source = bytearray(b"x" * (1 << 20))
        visited: list[int] = []

        def buffers() -> Iterator[bytearray]:
            yield source
            visited.append(1)
            yield source

        n = (
            await send.write_vectored(buffers())
            if vectored
            else send.try_write_vectored(buffers())
        )
        assert 0 < n < len(source)
        assert not visited
        source.clear()
        await send.finish()
        _, recv = await peer.accept_bi()
        assert await recv.read_to_end() == b"x" * n


async def test_pressure_cycle_and_unregister() -> None:
    class Observer:
        def __init__(self) -> None:
            self.budget = zmux.MemoryBudget(None)
            self.budget.on_pressure(self.observe)

        def observe(self, event: zmux.PressureEvent) -> None:
            raise AssertionError(event)

    observer = Observer()
    ref = weakref.ref(observer)
    del observer
    gc.collect()
    assert ref() is None

    observer = Observer()
    budget = observer.budget
    ref = weakref.ref(observer)
    budget.on_pressure(None)
    del observer
    gc.collect()
    assert ref() is None


@pytest.mark.parametrize("without_reader", [False, True])
def test_closed_loop_releases_hook(
    monkeypatch: pytest.MonkeyPatch, without_reader: bool
) -> None:
    budget = zmux.MemoryBudget(None)

    async def register() -> weakref.ReferenceType[Any]:
        def observe(event: zmux.PressureEvent) -> None:
            raise AssertionError(event)

        budget.on_pressure(observe)
        return weakref.ref(observe)

    with asyncio.Runner() as runner:
        loop = runner.get_loop()
        if without_reader:
            # Exercise the Proactor fallback even on selector platforms.
            monkeypatch.setattr(
                loop, "add_reader", asyncio.AbstractEventLoop.add_reader.__get__(loop)
            )
        close = loop.close
        ref = runner.run(register())
        assert loop.close == close
        assert ref() is not None
    assert loop.is_closed()
    gc.collect()
    assert ref() is None
    budget.on_pressure(None)


class Ticket:
    """A single-use handoff for deterministic asyncio scheduling tests."""

    def __init__(self, data: bytes, sent: list[bytes]) -> None:
        self.data = data
        self.sent = sent
        self.pending = True

    def mark_queued(self) -> None:
        assert self.pending

    def begin_flush(self) -> None:
        assert self.pending

    def commit(self) -> int:
        assert self.pending
        self.pending = False
        self.sent.append(self.data)
        return len(self.data)

    def discard(self) -> None:
        self.pending = False


async def test_cancelled_drain_keeps_one_ordered_handoff() -> None:
    sent: list[bytes] = []

    class Sender:
        def _reserve_batch(self, data: bytes, *, overhead: int) -> Ticket:
            assert overhead > 0
            if data == b"refused":
                raise zmux.MemoryBudgetError()
            return Ticket(data, sent)

    writer = zmux.StreamPairWriter(cast(zmux.SendStream, Sender()), high_water=0)
    started = asyncio.Event()

    async def producer() -> None:
        writer.write(b"a")
        with pytest.raises(zmux.MemoryBudgetError):
            writer.write(b"refused")
        writer.write(b"b")
        started.set()
        await writer.drain()

    # Cancel the observer while the handoff completes.
    task = asyncio.create_task(producer())
    await started.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    await writer.drain()
    assert sent == [b"a", b"b"]


async def test_immutable_vector_is_lazy_and_releases_the_root() -> None:
    clock = manual_clock()
    cfg = zmux.Config(
        runtime=zmux.RuntimeConfig(clock_domain=clock.domain),
        scheduling=zmux.Scheduling(liveness=QUIET_LIVENESS),
        windows=zmux.Windows(send_buffer=16384),
    )
    async with tcp_pair(cfg, cfg) as (client, peer, _):
        send, _ = await client.open_bi()
        await send.flush()
        _, recv = await peer.accept_bi()
        source = bytes(16 << 20)
        visited: list[int] = []

        def buffers() -> Iterator[bytes]:
            yield source
            visited.append(1)
            yield source

        before = zmux._zmux._native_peak_bytes(reset=True)
        n = send.try_write_vectored(buffers())
        growth = zmux._zmux._native_peak_bytes() - before
        assert 0 < n < len(source)
        assert not visited
        assert growth < len(source)
        await send.finish()
        assert await recv.read_to_end() == source[:n]


async def test_one_shot_vector_replays_only_the_blocked_head() -> None:
    from zmux._streams import _writev

    ready = False
    calls: list[bytes] = []

    class Sender:
        def try_write_vectored(self, parts: Iterator[bytes]) -> int:
            calls.append(next(parts))
            return 1 if ready else 0

        async def _wait_write_input(self, data: bytes) -> None:
            nonlocal ready
            assert data == b"ab"
            ready = True

    def parts() -> Iterator[bytes]:
        yield b""
        yield b"ab"
        pytest.fail("traversed the ungranted tail")

    assert await _writev(cast(zmux.SendStream, Sender()), parts()) == 1
    assert calls == [b"ab", b"ab"]


async def test_handoff_failure_discards_tail() -> None:
    class Failure(Ticket):
        def commit(self) -> int:
            raise zmux.StreamClosedError()

    tickets: list[Ticket] = []

    class Sender:
        def _reserve_batch(self, data: bytes, *, overhead: int) -> Ticket:
            assert overhead > 0
            ticket = Failure(data, [])
            tickets.append(ticket)
            return ticket

    writer = zmux.StreamPairWriter(cast(zmux.SendStream, Sender()), high_water=0)
    writer.writelines([b"first", b"second"])
    with pytest.raises(zmux.StreamClosedError) as failed:
        await writer.drain()
    assert all(not ticket.pending for ticket in tickets)
    with pytest.raises(zmux.StreamClosedError) as repeated:
        writer.write(b"third")
    assert repeated.value is failed.value


async def test_datagram_grant_precedes_mutable_copy() -> None:
    cfg = zmux.Config(
        enable_datagrams=True,
        runtime=zmux.RuntimeConfig(clock_domain=manual_clock().domain),
        scheduling=zmux.Scheduling(liveness=QUIET_LIVENESS),
    )
    async with tcp_pair(cfg, cfg) as (client, peer, _):
        send, _ = await client.open_bi()
        await send.flush()
        _, recv = await peer.accept_bi()
        oversized = bytearray(16 << 20)
        before = zmux._zmux._native_peak_bytes(reset=True)
        with pytest.raises(zmux.DatagramError) as failure:
            send.try_send_datagram(oversized, context=64)
        assert failure.value.kind == "TooLarge"
        assert zmux._zmux._native_peak_bytes() - before < len(oversized)
        oversized.clear()
        source = bytearray(b"abcdef")
        send.try_send_datagram(source, context=63)
        source[:] = b"reused"
        assert await recv.receive_datagram() == zmux.StreamDatagram(63, b"abcdef")
        send.try_send_datagram(memoryview(source)[::2], context=64)
        source.clear()
        assert await recv.receive_datagram() == zmux.StreamDatagram(64, b"rue")


@pytest.mark.parametrize("mutable", [False, True])
async def test_divisible_write_exceeds_unsent_room(mutable: bool) -> None:
    budget = zmux.MemoryBudget(None)
    # TCP carriers without a kernel low-water mark can need pacing timers
    # to drain these writes. Keep the native clock running for the transfer.
    cfg = zmux.Config(
        memory_budget=budget,
        scheduling=zmux.Scheduling(liveness=QUIET_LIVENESS),
        windows=zmux.Windows(send_buffer=16384),
    )
    async with tcp_pair(cfg, cfg.replace(memory_budget=None)) as (client, peer, _):
        send, _ = await client.open_bi()
        await send.flush()
        _, recv = await peer.accept_bi()
        message = bytes(range(256)) * 257
        data = bytearray(message) if mutable else message
        async with asyncio.TaskGroup() as tasks:
            received = tasks.create_task(recv.read_exact(len(message)))
            await send.write(data)
        assert received.result() == message
        assert budget.snapshot().reserved_uncommitted == 0
        await send.finish()
        assert await recv.read() == b""


async def test_cancelled_owner_applies_pending_reset_before_waking_waiter() -> None:
    clock = manual_clock()
    cfg = zmux.Config(
        runtime=zmux.RuntimeConfig(clock_domain=clock.domain),
        scheduling=zmux.Scheduling(liveness=QUIET_LIVENESS),
        windows=zmux.Windows(
            initial_stream_receive_window=4096,
            max_stream_receive_window=4096,
            send_buffer=16384,
        ),
    )
    async with tcp_pair(cfg, cfg) as (client, peer, _):
        send, _ = await client.open_bi()
        await send.flush()
        _, recv = await peer.accept_bi()
        owner = await start_pending(lambda: send.write(bytes(65536)))
        try:
            waiter = await start_pending(send.wait_writable)
            try:
                with pytest.raises(zmux.StreamBusyError):
                    send.try_write(b"later")
                send.reset(7)
                owner.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await owner
                with pytest.raises(zmux.StreamClosedError):
                    await waiter
                with pytest.raises(zmux.StreamResetError) as reset:
                    await recv.read_to_end()
                assert reset.value.code == 7
            finally:
                waiter.cancel()
                await asyncio.gather(waiter, return_exceptions=True)
        finally:
            owner.cancel()
            await asyncio.gather(owner, return_exceptions=True)


async def test_writer_hands_off_the_only_snapshot() -> None:
    length = 4 << 20
    clock = manual_clock()
    cfg = zmux.Config(
        runtime=zmux.RuntimeConfig(clock_domain=clock.domain),
        scheduling=zmux.Scheduling(liveness=QUIET_LIVENESS),
        windows=zmux.Windows(
            send_buffer=2 * length,
            initial_stream_receive_window=4096,
            max_stream_receive_window=4096,
        ),
    )
    async with tcp_pair(cfg, cfg) as (client, peer, _):
        _, writer = await client.open_stream_pair(high_water=0)
        await writer.flush()
        _, peer_recv = await peer.accept_bi()
        data = bytearray(b"xy") * length
        adopted, copied = native_hooks.session(client)._test_write_bytes()
        before = zmux._zmux._native_peak_bytes(reset=True)
        writer.write(memoryview(data)[::2])
        data.clear()
        assert client.stats().memory.asyncio_queued == length
        await writer.drain()
        peak = zmux._zmux._native_peak_bytes() - before
        # A copy of the queued root on handoff would need two full payloads.
        assert length <= peak < 2 * length
        assert native_hooks.session(client)._test_write_bytes() == (
            adopted + length,
            copied,
        )
        assert client.stats().memory.asyncio_committed == 0
        assert await peer_recv.read_exact(32) == b"x" * 32
        writer.abort(7)
        await writer.wait_closed()
        # Observe the ordered reset before the session tears down both TCP
        # directions. The clock stays frozen while the peer reads it.
        with pytest.raises(zmux.StreamResetError) as reset:
            await peer_recv.read_to_end()
        assert reset.value.code == 7
        client.abort(0)
        peer.abort(0)
        clock.advance(60)


async def test_strided_datagrams_and_options_use_the_grant() -> None:
    cfg = zmux.Config(
        enable_datagrams=True,
        runtime=zmux.RuntimeConfig(clock_domain=manual_clock().domain),
        scheduling=zmux.Scheduling(liveness=QUIET_LIVENESS),
    )
    options = zmux.DatagramSendOptions(copies="single")
    async with tcp_pair(cfg, cfg) as (client, peer, _):
        send, _ = await client.open_bi()
        await send.flush()
        _, recv = await peer.accept_bi()
        source = bytearray(b"abcdef")
        client.try_send_datagram(memoryview(source)[::2], options=options)
        source[:] = b"123456"
        assert await peer.receive_datagram() == b"ace"
        await client.send_datagram_wait(memoryview(source)[::-2])
        assert await peer.receive_datagram() == b"642"
        send.try_send_datagram(memoryview(source)[::2], options=options, context=64)
        source.clear()
        assert await recv.receive_datagram() == zmux.StreamDatagram(64, b"135")
        oversized = bytearray(16 << 20)
        before = zmux._zmux._native_peak_bytes(reset=True)
        with pytest.raises(zmux.DatagramError) as error:
            client.try_send_datagram(oversized, options=options)
        assert error.value.kind == "TooLarge"
        assert zmux._zmux._native_peak_bytes() - before < len(oversized)


async def test_strided_stream_prefix_copy() -> None:
    cfg = zmux.Config(
        scheduling=zmux.Scheduling(liveness=QUIET_LIVENESS),
        windows=zmux.Windows(send_buffer=16384),
    )
    async with tcp_pair(cfg, cfg) as (client, peer, _):
        send, _ = await client.open_bi()
        data = bytearray(b"xyz") * 65536
        await send.write(memoryview(data)[::-3])
        data.clear()
        await send.finish()
        _, recv = await peer.accept_bi()
        assert await recv.read_to_end() == b"z" * 65536


@pytest.mark.skipif(not TEST_HOOKS, reason="requires native write accounting")
async def test_shared_bytes_and_readonly_mutable_views() -> None:
    cfg = zmux.Config(scheduling=zmux.Scheduling(liveness=QUIET_LIVENESS))
    async with tcp_pair(cfg, cfg) as (client, peer, _):
        send, _ = await client.open_bi()
        await send.flush()
        _, recv = await peer.accept_bi()
        immutable = bytes(range(256)) * 64
        adopted, copied = native_hooks.session(client)._test_write_bytes()
        await send.write(immutable)
        assert native_hooks.session(client)._test_write_bytes() == (
            adopted + len(immutable),
            copied,
        )
        assert await recv.read_exact(len(immutable)) == immutable
        source = bytearray(immutable)
        await send.write(memoryview(source).toreadonly())
        source[:] = bytes(len(immutable))
        assert native_hooks.session(client)._test_write_bytes() == (
            adopted + len(immutable),
            copied + len(immutable),
        )
        assert await recv.read_exact(len(immutable)) == immutable
        await send.finish()
        assert await recv.read() == b""


async def test_local_send_slot_refuses_one_byte_short() -> None:
    budget = zmux.MemoryBudget(None)
    cfg = zmux.Config(
        memory_budget=budget,
        runtime=zmux.RuntimeConfig(clock_domain=manual_clock().domain),
        scheduling=zmux.Scheduling(liveness=QUIET_LIVENESS),
    )
    async with tcp_pair(cfg) as (client, peer, _):
        base = budget.snapshot().metadata_reserve
        first = client.try_open_uni()
        slot = budget.snapshot().metadata_reserve - base
        # Let handshake and carrier work retire before fixing the limit.
        await first.flush()
        remote = await peer.accept_uni()
        await quiesce(client, peer)
        used = budget.used()
        assert slot > 0
        budget.set_limit(used + slot - 1)
        try:
            with pytest.raises(zmux.MemoryBudgetError):
                client.try_open_uni()
            assert budget.used() == used
            budget.set_limit(used + slot)
            second = client.try_open_uni()
            assert budget.used() == used + slot
        finally:
            budget.set_limit(None)
        del first, second, remote


async def test_broadcast_charges_one_live_bytes_object_once() -> None:
    clock = manual_clock()
    count, size = 1000, 1 << 20
    budget = zmux.MemoryBudget(None)
    cfg = zmux.Config(
        memory_budget=budget,
        enable_datagrams=True,
        max_incoming_streams=0,
        max_incoming_uni_streams=0,
        runtime=zmux.RuntimeConfig(clock_domain=clock.domain),
        scheduling=zmux.Scheduling(liveness=QUIET_LIVENESS),
        windows=zmux.Windows(
            initial_connection_receive_window=16 << 10, send_buffer=count * size
        ),
    )
    receiver = zmux.Config(
        memory_budget=zmux.MemoryBudget(None),
        enable_datagrams=True,
        max_incoming_uni_streams=count,
        runtime=zmux.RuntimeConfig(clock_domain=clock.domain),
        scheduling=zmux.Scheduling(liveness=QUIET_LIVENESS),
        windows=zmux.Windows(
            initial_stream_receive_window=4096, max_stream_receive_window=4096
        ),
    )
    async with tcp_pair(cfg, receiver.replace(memory_budget=None)) as (client, peer, _):
        streams = []
        remotes = []
        slot = 0
        for _ in range(count):
            base = budget.snapshot().metadata_reserve
            stream = await client.open_uni()
            charge = budget.snapshot().metadata_reserve - base
            if not slot:
                slot = charge
            assert slot == charge > 0
            await stream.flush()
            streams.append(stream)
            remotes.append(await peer.accept_uni())
        await quiesce(client, peer)
        original = bytes(range(256)) * (size // 256)
        independent = memoryview(original).tobytes()
        assert original == independent and original is not independent
        before = budget.snapshot()
        # Read the native prices from the public ledger. The fixed part
        # includes progress and transport. Two cancelled tickets isolate
        # the shared owner from the directory needed by each alias.
        slots = slot * count
        assert before.metadata_reserve >= slots
        fixed = before.committed - slots
        first = native_hooks.send(streams[0])._test_reserve_chunk(original)
        one = budget.used()
        alias = native_hooks.send(streams[1])._test_reserve_chunk(original)
        directory = budget.used() - one
        root = sys.getsizeof(original)
        owner = one - before.committed - directory - root
        del alias, first
        assert budget.used() == before.committed
        limit = fixed + slots + root + owner + count * directory
        budget.set_limit(limit)
        try:
            # Measure the core tickets directly. A real StreamPairWriter
            # also reserves its own task, queue and cancellation metadata.
            adopted, copied = native_hooks.session(client)._test_write_bytes()
            grants = [native_hooks.send(streams[0])._test_reserve_chunk(original)]
            with pytest.raises(zmux.MemoryBudgetError):
                native_hooks.send(streams[1])._test_reserve_chunk(independent)
            for index, send in enumerate(streams[1:]):
                data = original if index % 2 == 0 else memoryview(original)
                grants.append(native_hooks.send(send)._test_reserve_chunk(data))
            peak = budget.snapshot()
            check_cut(peak)
            metadata = peak.metadata_reserve - before.metadata_reserve
            print(
                f"broadcast fixed={before.committed} root={sys.getsizeof(original)} "
                f"metadata={metadata} committed={peak.committed} "
                f"queued={peak.asyncio_queued}"
            )
            assert peak.committed == limit
            assert (
                peak.committed - before.committed == sys.getsizeof(original) + metadata
            )
            assert peak.asyncio_queued == count * size
            assert peak.asyncio_committed == sys.getsizeof(original)
            budget.set_limit(peak.committed)
            for grant in grants:
                assert grant.commit() == size
            assert grants[0].alive()
            after = budget.snapshot()
            assert after.committed <= peak.committed
            assert after.asyncio_committed == after.asyncio_queued == 0
            assert native_hooks.session(client)._test_write_bytes() == (
                adopted + count * size,
                copied,
            )
            # Discard the blocked suffixes before closing the carriers.
            # The peer must actually observe the resets before the manual
            # clock can skip over linger, even with concurrent driver work.
            budget.set_limit(None)
            for send in streams:
                send.reset(7)
            for remote in remotes:
                with pytest.raises(zmux.StreamResetError):
                    await remote.read_to_end()
            await quiesce(client, peer)
        finally:
            budget.set_limit(None)
            client.abort(0)
            peer.abort(0)
            clock.advance(60)
    # The bytes object itself is still live. The transport root is gone.
    assert not grants[0].alive()


@pytest.mark.parametrize("limit", [0, 1, 1 << 20])
async def test_open_streams_transfer_with_the_limit_below_use(limit: int) -> None:
    size = 2 << 20
    budget = zmux.MemoryBudget(None)
    cfg = zmux.Config(memory_budget=budget)
    async with (
        asyncio.timeout(WATCHDOG),
        tcp_pair(cfg, cfg.replace(memory_budget=None)) as (client, peer, _),
    ):
        send, recv = await client.open_bi()
        await send.write(b".")
        peer_send, peer_recv = await peer.accept_bi()
        assert await peer_recv.read_exact(1) == b"."
        assert budget.used() > limit
        budget.set_limit(limit)
        assert budget.limit() == limit and budget.pressure()

        async def fill(stream: zmux.SendStream) -> None:
            for _ in range(size // 65536):
                await stream.write(bytes(65536))
            await stream.finish()

        async def drain(stream: zmux.RecvStream) -> None:
            total = 0
            while data := await stream.read():
                total += len(data)
            assert total == size

        async with asyncio.TaskGroup() as tasks:
            tasks.create_task(fill(send))
            tasks.create_task(fill(peer_send))
            tasks.create_task(drain(recv))
            tasks.create_task(drain(peer_recv))
        assert budget.snapshot().sequence == 1
        budget.set_limit(None)


@pytest.mark.parametrize("count", [1, 8])
@pytest.mark.parametrize("piece", [217, 4681])
async def test_unread_streams_leave_the_send_space_to_others(
    count: int, piece: int
) -> None:
    window = 1 << 16
    # The empty preamble and a first byte use two bytes of the window, and
    # the pieces use up the rest.
    pieces = (window - 2) // piece
    assert pieces * piece == window - 2
    budget = zmux.MemoryBudget(None)
    windows = zmux.Windows(initial_stream_receive_window=window)
    async with (
        asyncio.timeout(WATCHDOG),
        tcp_pair(
            zmux.Config(memory_budget=budget), zmux.Config(windows=windows)
        ) as pair,
    ):
        client, peer, _ = pair
        streams = []
        for _ in range(count + 1):
            send = await client.open_uni()
            await send.write(b".")
            recv = await peer.accept_uni()
            assert await recv.read_exact(1) == b"."
            streams.append((send, recv))
        budget.set_limit(0)
        # The first preamble of a session has a random length.
        (busy, reader), *unread = streams
        taken = [0] * count
        full = [asyncio.Event() for _ in range(count)]

        async def fill(at: int) -> None:
            while True:
                await unread[at][0].write(bytes(piece))
                taken[at] += 1
                if taken[at] == pieces:
                    full[at].set()

        writers = [asyncio.create_task(fill(at)) for at in range(count)]
        for event in full:
            await event.wait()

        async def send_all() -> None:
            for _ in range(256):
                await busy.write(bytes(4096))
            await busy.finish()

        async with asyncio.TaskGroup() as tasks:
            tasks.create_task(send_all())
            total = 0
            while data := await reader.read():
                total += len(data)
            assert total == 1 << 20
        assert taken == [pieces] * count
        for writer in writers:
            writer.cancel()
        await asyncio.gather(*writers, return_exceptions=True)
        budget.set_limit(None)


@pytest.mark.skipif(not TEST_HOOKS, reason="requires Session.wait_quiescent")
async def test_datagram_grants_reuse_queued_stream_root() -> None:
    budget = zmux.MemoryBudget(None)
    size = 1 << 20
    cfg = zmux.Config(
        memory_budget=budget,
        enable_datagrams=True,
        scheduling=zmux.Scheduling(liveness=QUIET_LIVENESS),
        windows=zmux.Windows(
            send_buffer=2 * size,
            initial_stream_receive_window=4096,
            max_stream_receive_window=4096,
        ),
    )
    async with tcp_pair(cfg, cfg.replace(memory_budget=None)) as (client, peer, _):
        send, _ = await client.open_bi()
        await send.write(b".")
        await send.flush()
        _, recv = await peer.accept_bi()
        original = bytes(range(256)) * (size // 256)
        view = memoryview(original)[101:140]
        other = memoryview(original).tobytes()
        options = zmux.DatagramSendOptions(copies="single")
        await quiesce(client, peer)
        budget.set_limit(budget.used() + size + size // 2)
        try:
            writer = zmux.StreamPairWriter(send, high_water=0)
            writer.write(original)
            # The root is only in the asyncio queue at admission.
            client.try_send_datagram(view, options=options)
            await writer.drain()
            assert await peer.receive_datagram() == view
            # Remaining views now share the core's unsent root.
            send.try_send_datagram(view, context=64, options=options)
            assert await recv.receive_datagram() == zmux.StreamDatagram(64, bytes(view))
            await client.send_datagram_wait(view)
            assert await peer.receive_datagram() == view
            # The unrelated root is too large. Rust can fund just its compact slice.
            client.try_send_datagram(memoryview(other)[101:140])
            assert await peer.receive_datagram() == view
            writer.abort(7)
            await writer.wait_closed()
        finally:
            budget.set_limit(None)


async def test_add_pipe_preserves_pending_root_and_releases_last_view() -> None:
    clock = manual_clock()
    budget = zmux.MemoryBudget(None)
    cfg = zmux.Config(
        memory_budget=budget,
        enable_datagrams=True,
        runtime=zmux.RuntimeConfig(clock_domain=clock.domain),
        scheduling=zmux.Scheduling(liveness=QUIET_LIVENESS),
        multipath=zmux.MultipathConfig(
            steady_attachments=4,
            pipe_auth=zmux.PipeAuth(psk=secrets.token_bytes(32), end_to_end=True),
        ),
        windows=zmux.Windows(
            initial_stream_receive_window=4096, max_stream_receive_window=4096
        ),
    )
    async with tcp_pair(cfg, cfg.replace(memory_budget=None)) as (
        client,
        peer,
        listener,
    ):
        send = await client.open_uni()
        await send.flush()
        recv = await peer.accept_uni()
        root = bytes(range(256)) * 4096
        adopted, copied = native_hooks.session(client)._test_write_bytes()
        grant = native_hooks.send(send)._test_reserve_chunk(root)
        try:
            outgoing, incoming = zmux._zmux._footprint_pair()
            async with asyncio.TaskGroup() as tasks:
                tasks.create_task(listener.handle_pipe(incoming))
                pipe = await client.add_pipe(
                    outgoing,
                    options=zmux.PipeOptions(send_standby=True, receive_standby=True),
                )
                await pipe.wait_joined()
            assert pipe.session is client and pipe.id != 0
            assert budget.snapshot().asyncio_committed == sys.getsizeof(root)
            # A second root cannot fit. The new attachment must still see
            # the session's existing payment for both streams and packets.
            budget.set_limit(budget.used() + len(root) // 2)
            view = memoryview(root)[16:48]
            client.try_send_datagram(view)
            assert await peer.receive_datagram() == view
            assert grant.commit() == len(root)
            assert send.try_write(view) == len(view)
            assert native_hooks.session(client)._test_write_bytes() == (
                adopted + len(root) + len(view),
                copied,
            )
            assert grant.alive()
            assert await recv.read_exact(32) == root[:32]
            send.reset(7)
            with pytest.raises(zmux.StreamResetError):
                await recv.read_to_end()
        finally:
            budget.set_limit(None)
            client.abort(0)
            peer.abort(0)
            clock.advance(60)
    assert not grant.alive()


@pytest.mark.parametrize("vector", [False, True])
async def test_atomic_copy_prefix_matches_quote(vector: bool) -> None:
    clock = manual_clock()
    cfg = zmux.Config(
        runtime=zmux.RuntimeConfig(clock_domain=clock.domain),
        scheduling=zmux.Scheduling(liveness=QUIET_LIVENESS),
        windows=zmux.Windows(
            send_buffer=16384,
            initial_stream_receive_window=4096,
            max_stream_receive_window=4096,
        ),
    )
    async with tcp_pair(cfg, cfg) as (client, peer, _):
        send = await client.open_uni()
        await send.flush()
        recv = await peer.accept_uni()
        # Consuming the preamble restores its credit asynchronously.
        # Fill the entire payload window and wait for that restoration.
        padding = bytes(cfg.windows.initial_stream_receive_window)
        await send.write(padding)
        await until(client, lambda: send.stats().send_buffered == 0)
        await native_hooks.session(client).wait_quiescent()
        fill = bytes((await send.wait_writable()) - 6)
        await send.write(fill)
        assert await send.wait_writable() == 6
        data = memoryview(bytearray(range(20)))[::2]
        accepted = send.try_write_vectored([data]) if vector else send.try_write(data)
        assert accepted == 6
        assert send.try_write(data) == 0
        assert (
            await recv.read_exact(len(padding) + len(fill) + 6)
            == padding + fill + data[:6].tobytes()
        )
        await send.finish()
        assert await recv.read() == b""


async def test_shared_head_can_progress_without_copy_room() -> None:
    clock = manual_clock()
    budget = zmux.MemoryBudget(None)
    cfg = zmux.Config(
        memory_budget=budget,
        runtime=zmux.RuntimeConfig(clock_domain=clock.domain),
        scheduling=zmux.Scheduling(liveness=QUIET_LIVENESS),
        windows=zmux.Windows(send_buffer=16384),
    )
    async with tcp_pair(cfg, cfg.replace(memory_budget=None)) as (client, peer, _):
        send = await client.open_uni()
        await send.flush()
        recv = await peer.accept_uni()
        others = [await client.open_uni() for _ in range(3)]
        await quiesce(client, peer)
        root = bytes(range(256)) * 32
        held = native_hooks.send(send)._test_reserve_chunk(root)
        head = memoryview(root)[5:15]
        budget.set_limit(budget.used())
        space = take_send_space(*others)
        try:
            assert send.try_write(bytearray(1)) == 0
            waiter = await start_pending(send.wait_writable)
            try:
                await send._wait_write_input(head)
                assert not waiter.done()
                assert await send.write_some(head) == len(head)
            finally:
                waiter.cancel()
                await asyncio.gather(waiter, return_exceptions=True)
        finally:
            budget.set_limit(None)
            space.clear()
        assert held.commit() == len(root)
        await send.finish()
        assert await recv.read_to_end() == bytes(head) + root
