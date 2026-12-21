"""Packet streams and the packet relay of `zmux.helpers`."""

import asyncio
from collections.abc import Awaitable

import pytest
import zmux
from zmux.helpers import Packet, PacketStream, SendPolicy, Sent

from support import ORDERS, cancelled_as_it_completes
from support import tcp_pair as pair

DGRAM = zmux.Config(enable_datagrams=True)


async def accept_packets(s: zmux.Session, max_packet: int = 65535) -> PacketStream:
    send, recv = await s.accept_bi()
    return PacketStream(send, recv, max_packet=max_packet)


async def test_policies_and_context_ids() -> None:
    async with pair(DGRAM, DGRAM) as (c, s, _l):
        a = await c.open_packet_stream(info=b"packets")
        sent = await a.send(b"first", context=7)
        assert sent is Sent.DATAGRAM
        b = await asyncio.wait_for(accept_packets(s), 5)
        assert await asyncio.wait_for(b.recv(), 5) == Packet(7, b"first")

        assert await b.send(b"reliable") is Sent.DATAGRAM
        assert await asyncio.wait_for(a.recv(), 5) == (0, b"reliable")
        st = b.stats()
        assert (st.sent_datagrams, st.received_datagrams) == (1, 1)

        with pytest.raises(zmux.InvalidArgumentError):
            await a.send(b"x", context=1 << 62)
        assert await a.send(b"top", context=(1 << 62) - 1) is Sent.DATAGRAM
        assert await asyncio.wait_for(b.recv(), 5) == ((1 << 62) - 1, b"top")

        tx, rx = a.split()
        with pytest.raises(zmux.StreamClosedError):
            await a.send(b"gone")
        await tx.close()
        await b.close()
        assert await asyncio.wait_for(rx.recv(), 5) is None
        assert [p async for p in b] == []


async def test_packet_datagram_drop_is_an_error() -> None:
    async with pair(DGRAM, DGRAM) as (client, _, _):
        net = await client.open_packet_stream(policy=SendPolicy.DATAGRAM_ONLY)
        with pytest.raises(zmux.DatagramDroppedError) as dropped:
            await net.send_with(
                b"expired", options=zmux.DatagramSendOptions(deadline=0.0)
            )
        assert dropped.value.reason is zmux.DatagramDrop.DEADLINE
        await net.close()


async def test_stream_only_in_order_and_iteration_ends() -> None:
    async with pair(DGRAM, DGRAM) as (c, s, _l):
        a = await c.open_packet_stream(policy=SendPolicy.STREAM_ONLY)
        for i in range(5):
            assert await a.send(bytes([i]) * 10, context=i) is Sent.CAPSULE
        await a.close()
        b = await asyncio.wait_for(accept_packets(s), 5)
        got = [p async for p in b]
        assert got == [Packet(i, bytes([i]) * 10) for i in range(5)]
        assert b.stats().received_capsules == 5 == a.stats().sent_capsules


async def test_fallback_to_capsules() -> None:
    # No datagrams on the session: PreferDatagram sends capsules,
    # DatagramOnly fails.
    async with pair() as (c, s, _l):
        a = await c.open_packet_stream()
        assert await a.send(b"no datagrams") is Sent.CAPSULE
        b = await asyncio.wait_for(accept_packets(s), 5)
        assert await asyncio.wait_for(b.recv(), 5) == (0, b"no datagrams")
        d = await c.open_packet_stream(policy="datagram_only")
        with pytest.raises(zmux.NotNegotiatedError):
            await d.send(b"x")
    # Larger than the stream's largest datagram now: a capsule, or a failure
    # for DatagramOnly.
    async with pair(DGRAM, DGRAM) as (c, s, _l):
        send, recv = await c.open_bi()
        limit = send.max_datagram_payload()
        assert limit is not None
        a = PacketStream(send, recv)
        big = b"z" * (limit + 1)
        assert await a.send(big, context=3) is Sent.CAPSULE
        assert await a.send(b"small") is Sent.DATAGRAM
        b = await asyncio.wait_for(accept_packets(s), 5)
        got = {await asyncio.wait_for(b.recv(), 5) for _ in range(2)}
        assert got == {Packet(3, big), Packet(0, b"small")}
        st = b.stats()
        assert (st.received_capsules, st.received_datagrams) == (1, 1)
        d = await c.open_packet_stream(policy=SendPolicy.DATAGRAM_ONLY)
        with pytest.raises(zmux.PacketTooLargeError) as e:
            await d.send(big)
        assert e.value.max <= limit and isinstance(e.value, zmux.PacketError)


async def test_oversize_is_a_packet_error() -> None:
    async with pair() as (c, s, _l):
        a = await c.open_packet_stream(max_packet=100)
        with pytest.raises(zmux.PacketTooLargeError) as e:
            await a.send(b"x" * 101)
        assert e.value.max == 100 and isinstance(e.value, ValueError)

        big = await c.open_packet_stream(max_packet=4096)
        await big.send(b"x" * 1000)
        b = await asyncio.wait_for(accept_packets(s, max_packet=100), 5)
        with pytest.raises(zmux.MalformedPacketError) as m:
            await asyncio.wait_for(b.recv(), 5)
        assert m.value.code == zmux.ApplicationErrorCode.ZMUX_PACKET_ERROR
        assert isinstance(m.value, zmux.PacketError)
        with pytest.raises(zmux.MalformedPacketError):
            await b.recv()
        with pytest.raises(zmux.StreamResetError) as r:
            async with asyncio.timeout(5):
                async for _ in big:
                    pass
        assert r.value.code == zmux.ApplicationErrorCode.ZMUX_PACKET_ERROR


@pytest.mark.parametrize("order", ORDERS)
async def test_cancelled_receive_keeps_the_packet(order: str) -> None:
    async with pair() as (c, s, _l):
        a = await c.open_packet_stream()
        await a.send(b"hello")
        b = await accept_packets(s)
        await cancelled_as_it_completes(b.recv, order)
        assert await b.recv() == (0, b"hello")


@pytest.mark.parametrize("order", ORDERS)
async def test_receive_cancelled_across_split_keeps_the_packet(order: str) -> None:
    async with pair() as (c, s, _l):
        a = await c.open_packet_stream()
        await a.send(b"hello")
        b = await accept_packets(s)

        def split() -> Awaitable[Packet | None]:
            _tx, rx = b.split()
            return rx.recv()

        waiting = await cancelled_as_it_completes(b.recv, order, split)
        assert waiting is not None
        assert await waiting == (0, b"hello")


async def test_relay_turns_datagrams_into_capsules() -> None:
    # Datagrams on the first hop, none on the second: each datagram goes on
    # as a capsule.
    async with (
        pair(DGRAM, DGRAM) as (c, relay_in, _l1),
        pair() as (relay_out, server, _l2),
    ):

        async def relay() -> zmux.helpers.SpliceResult:
            a = await relay_in.accept_bi()
            b = await relay_out.open_bi()
            return await zmux.helpers.splice_packets(a, b, chunk=1024)

        task = asyncio.ensure_future(relay())
        p = await c.open_packet_stream()
        assert await p.send(b"datagram", context=5) is Sent.DATAGRAM
        q = await asyncio.wait_for(accept_packets(server), 5)
        assert await asyncio.wait_for(q.recv(), 5) == (5, b"datagram")
        assert q.stats().received_capsules == 1
        await p.close()
        assert await asyncio.wait_for(q.recv(), 5) is None
        await q.close()
        assert await asyncio.wait_for(p.recv(), 5) is None
        done = await asyncio.wait_for(task, 10)
        f = done.a_to_b
        assert f.datagrams_as_capsules == 1 and f.datagram_bytes == 8
        assert (f.drops.total, f.drops.dropped_too_large) == (0, 0)
        assert f.drops.dropped_limiter == 0
        assert f.end is zmux.helpers.SpliceEnd.FINISHED
        assert done.b_to_a.datagrams_as_capsules == 0


async def test_splice_counts_dropped_datagrams() -> None:
    # A plain splice drops what the downstream stream cannot take: a stream
    # without datagrams counts in `datagrams_dropped` only, not as too large.
    async with (
        pair(DGRAM, DGRAM) as (c, relay_in, _l1),
        pair() as (relay_out, server, _l2),
    ):

        async def relay() -> zmux.helpers.SpliceResult:
            a = await relay_in.accept_bi()
            b = await relay_out.open_bi()
            return await zmux.helpers.splice(a, b)

        task = asyncio.ensure_future(relay())
        p = await c.open_packet_stream()
        assert await p.send(b"lost") is Sent.DATAGRAM
        assert await p.send(b"kept", context=1) is Sent.DATAGRAM
        await p.close()
        q = await asyncio.wait_for(accept_packets(server), 5)
        assert await asyncio.wait_for(q.recv(), 5) is None
        await q.close()
        done = await asyncio.wait_for(task, 10)
        f = done.a_to_b
        assert (f.drops.total, f.drops.dropped_too_large) == (2, 0)
        assert f.datagrams_as_capsules == 0


async def test_splice_counts_a_datagram_too_large_for_the_downstream() -> None:
    # `datagrams_too_large` counts only the drops for size.
    async with (
        pair(DGRAM, DGRAM) as (c, relay_in, _l1),
        pair(DGRAM, DGRAM, max_record=8192) as (relay_out, server, _l2),
    ):
        send_out, recv_out = await relay_out.open_bi()
        await send_out.flush()
        down = send_out.max_datagram_payload(0)
        assert down is not None

        async def relay() -> zmux.helpers.SpliceResult:
            a = await relay_in.accept_bi()
            return await zmux.helpers.splice(a, (send_out, recv_out))

        task = asyncio.ensure_future(relay())
        (send, _recv), up = await upstream_stream(c)
        assert down < up
        q = await accept_relayed(server)
        send.try_send_datagram(b"s" * down, context=0)
        send.try_send_datagram(b"L" * (down + 1), context=0)
        assert await asyncio.wait_for(q.recv(), 5) == Packet(0, b"s" * down)
        await send.finish()
        assert await asyncio.wait_for(q.recv(), 5) is None
        await q.close()
        f = (await asyncio.wait_for(task, 10)).a_to_b
        assert (f.drops.total, f.drops.dropped_too_large) == (1, 1)
        assert f.datagram_bytes == down and f.datagrams_as_capsules == 0


def capsule(payload: bytes) -> bytes:
    """A DATAGRAM capsule of Context ID 0 (one-byte varints)."""
    body = b"\x00" + payload
    assert len(body) < 64
    return b"\x00" + bytes([len(body)]) + body


async def relayed(
    upstream: zmux.Session,
    downstream: zmux.Session,
    *,
    tasks: asyncio.TaskGroup,
    limits: zmux.helpers.SpliceLimits | None = None,
    a_to_b_packets: str = "prefer_datagram",
) -> tuple[asyncio.Task[zmux.helpers.SpliceResult], int]:
    """A packet relay of the next stream `upstream` accepts onto a new
    stream of `downstream`, and the largest datagram payload with Context
    ID 0 there."""
    send, recv = await downstream.open_bi()
    await send.flush()
    down = send.max_datagram_payload(0)
    assert down is not None

    async def relay() -> zmux.helpers.SpliceResult:
        a = await upstream.accept_bi()
        if limits is None:
            return await zmux.helpers.splice_packets(
                a, (send, recv), chunk=1024, a_to_b_packets=a_to_b_packets
            )
        _, run = zmux.helpers.controlled_splice_packets(
            a, (send, recv), chunk=1024, limits=limits
        )
        return await run

    return tasks.create_task(relay()), down


async def accept_relayed(s: zmux.Session) -> PacketStream:
    """The stream of `relayed` on the far side."""
    return await asyncio.wait_for(accept_packets(s), 5)


async def upstream_stream(c: zmux.Session) -> tuple[zmux.BiStream, int]:
    """The session's first stream, opened, and its largest datagram payload
    with Context ID 0."""
    stream = await c.open_bi()
    await stream.send.flush()
    assert stream.send.id == 0
    up = stream.send.max_datagram_payload(0)
    assert up is not None
    return stream, up


async def test_datagram_only_relay_drops_what_exceeds_the_record_limit() -> None:
    # `a_to_b_packets="datagram_only"` drops instead of converting.
    async with (
        pair(DGRAM, DGRAM) as (c, relay_in, _l1),
        pair(DGRAM, DGRAM, max_record=8192) as (relay_out, server, _l2),
        asyncio.TaskGroup() as tasks,
    ):
        task, down = await relayed(
            relay_in, relay_out, tasks=tasks, a_to_b_packets="datagram_only"
        )
        (send, recv), _up = await upstream_stream(c)
        q = await accept_relayed(server)
        send.try_send_datagram(b"L" * (down + 1), context=0)
        send.try_send_datagram(b"s" * down, context=0)
        assert await asyncio.wait_for(q.recv(), 5) == Packet(0, b"s" * down)
        await send.finish()
        assert await asyncio.wait_for(q.recv(), 5) is None
        await q.close()
        assert await asyncio.wait_for(recv.read_to_end(), 5) == b""
        f = (await asyncio.wait_for(task, 10)).a_to_b
        assert f.datagrams_as_capsules == 0
        assert (f.drops.total, f.drops.dropped_too_large) == (1, 1)


async def test_relay_converts_what_exceeds_only_the_record_limit() -> None:
    # The second hop's carrier takes records of at most 8192 bytes, but its
    # peer announced no such limit: a datagram above the path's limit cannot
    # be sent as a datagram there, so it arrives as a capsule (Z17).
    async with (
        pair(DGRAM, DGRAM) as (c, relay_in, _l1),
        pair(DGRAM, DGRAM, max_record=8192) as (relay_out, server, _l2),
        asyncio.TaskGroup() as tasks,
    ):
        task, down = await relayed(relay_in, relay_out, tasks=tasks)
        (send, recv), up = await upstream_stream(c)
        assert down < up
        q = await accept_relayed(server)
        send.try_send_datagram(b"s" * down, context=0)
        assert await asyncio.wait_for(q.recv(), 5) == Packet(0, b"s" * down)
        send.try_send_datagram(b"L" * (down + 1), context=0)
        assert await asyncio.wait_for(q.recv(), 5) == Packet(0, b"L" * (down + 1))
        await send.finish()
        assert await asyncio.wait_for(q.recv(), 5) is None
        st = q.stats()
        assert (st.received_datagrams, st.received_capsules) == (1, 1)
        await q.close()
        assert await asyncio.wait_for(recv.read_to_end(), 5) == b""
        f = (await asyncio.wait_for(task, 10)).a_to_b
        assert f.datagrams_as_capsules == 1 and f.datagram_bytes == 2 * down + 1
        assert (f.drops.total, f.drops.dropped_too_large) == (0, 0)
        assert f.end is zmux.helpers.SpliceEnd.FINISHED
