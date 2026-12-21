"""A stream open drives cover injection with no timer in the definition."""

import asyncio

import pytest
from support import with_cover, with_ongoing

import zmux

# State 0 moves to 1 on stream_open; entering 1 asks for 200 bytes of cover
# at once and returns on its outcome. The definition has no timer.
STREAM_OPEN_COVER = (
    '{"machines":[{"start":0,"states":['
    '{"next":[{"on":"stream_open","to":1}]},'
    '{"enter":[{"op":"inject","after":0,"len":200,"place":"merge_stream_first_frame"}],'
    '"next":[{"on":"injection_accepted","to":0},{"on":"injection_rejected","to":0}]}'
    "]}]}"
)


def cover_budget(
    ceiling: int, ongoing: zmux.shaping.ShapingWindow | None = None
) -> zmux.shaping.ShapingBudget:
    """The built-in budget with a full balance `cover` of `ceiling` bytes for
    cover, which also passes the window `ongoing` (the built-in one unless
    given)."""
    budget = zmux.shaping.ShapingBudget.lightweight()
    if ongoing is not None:
        budget = with_ongoing(budget, ongoing)
    return with_cover(budget, ceiling)


def cover_spent(st: zmux.shaping.ShapingStats) -> int:
    """The proved bytes the cover balance paid."""
    return st["accounts"]["cover"]["consumed_bytes"]


async def cover_after_open(
    ceiling: int, ongoing: zmux.shaping.ShapingWindow | None = None
) -> zmux.shaping.ShapingStats:
    async with zmux.Listener() as listener:
        addr = await listener.serve_tcp("127.0.0.1", 0)
        async with (
            await zmux.Session.start(
                await zmux.dial_tcp(*addr), role=zmux.Role.CLIENT
            ) as client,
            await listener.accept() as server,
        ):
            client.shaping.shaper = zmux.shaping.Shaper(
                definition=STREAM_OPEN_COVER,
                budget=cover_budget(ceiling, ongoing),
            )
            send, _recv = await client.open_bi()
            await send.write(b"x" * 10)
            await send.finish()
            _, s_recv = await server.accept_bi()
            assert await s_recv.read_to_end() == b"x" * 10
            for _ in range(200):
                st = client.shaping.stats()
                if (
                    st["injection_accepted_requests"]
                    + st["injection_rejected_requests"]
                ):
                    # nothing follows the outcome
                    await asyncio.sleep(0.05)
                    return client.shaping.stats()
                await asyncio.sleep(0.01)
            return client.shaping.stats()


async def test_stream_open_injects() -> None:
    st = await cover_after_open(10_000)
    assert st["injection_accepted_requests"] == 1, st
    assert st["injection_accepted_bytes"] == 200, st
    assert 200 < cover_spent(st) <= 210, st


async def test_stream_open_rejected_costs_nothing() -> None:
    st = await cover_after_open(1)
    assert st["injection_rejected_requests"] == 1, st
    assert st["injection_accepted_requests"] == 0, st
    assert cover_spent(st) == 0, st
    assert st["injection_rejected_insufficient_credit"] == 1, st


async def test_stream_open_cover_that_does_not_fit_is_rejected() -> None:
    # The overhead allowance leaves the first frame's record no room for it.
    ongoing = zmux.shaping.ShapingWindow(extra_bytes_ppm=1, floor_bytes=1)
    st = await cover_after_open(10_000, ongoing)
    assert st["injection_rejected_requests"] == 1, st
    assert st["injection_accepted_requests"] == 0, st
    assert st["injection_accepted_bytes"] == 0, st
    assert cover_spent(st) == 0, st
    assert st["injection_rejected_overhead_limit"] == 1, st


async def peer_opened(bidi: bool) -> zmux.shaping.ShapingStats:
    """The client's stats after the server opens a stream to it and the
    client, on a bidirectional one, replies."""
    async with zmux.Listener() as listener:
        addr = await listener.serve_tcp("127.0.0.1", 0)
        async with (
            await zmux.Session.start(
                await zmux.dial_tcp(*addr), role=zmux.Role.CLIENT
            ) as client,
            await listener.accept() as server,
        ):
            client.shaping.shaper = zmux.shaping.Shaper(
                definition=STREAM_OPEN_COVER,
                budget=cover_budget(10_000),
            )
            if bidi:
                s_send, s_recv = await server.open_bi()
                await s_send.write(b"hi")
                c_send, c_recv = await client.accept_bi()
                assert await c_recv.read(2) == b"hi"
                await asyncio.sleep(0.05)
                st = client.shaping.stats()
                assert st["injection_accepted_requests"] == 0, st
                assert st["injection_rejected_requests"] == 0, st
                await c_send.write(b"reply")
                await c_send.finish()
                assert await s_recv.read_to_end() == b"reply"
            else:
                s_send = await server.open_uni()
                await s_send.write(b"hi")
                await s_send.finish()
                c_recv = await client.accept_uni()
                assert await c_recv.read_to_end() == b"hi"
            await asyncio.sleep(0.05)
            return client.shaping.stats()


async def test_peer_bidi_stream_open_cover_rides_our_first_frame() -> None:
    st = await peer_opened(True)
    assert st["injection_accepted_requests"] == 1, st
    assert st["injection_accepted_bytes"] == 200, st
    assert st["injection_rejected_requests"] == 0, st
    # merged: only the record's growth, never a record of its own (202)
    assert 200 <= cover_spent(st) <= 201, st


async def test_peer_uni_stream_open_creates_no_intent() -> None:
    st = await peer_opened(False)
    assert st["injection_accepted_requests"] == 0, st
    assert st["injection_rejected_requests"] == 0, st
    assert cover_spent(st) == 0, st


def funded_shaper(definition: str = STREAM_OPEN_COVER) -> zmux.shaping.Shaper:
    return zmux.shaping.Shaper(
        definition=definition,
        budget=cover_budget(10_000),
    )


async def test_peer_bidi_stream_open_cover_rejected_on_close_before_write() -> None:
    async with zmux.Listener() as listener:
        addr = await listener.serve_tcp("127.0.0.1", 0)
        async with (
            await zmux.Session.start(
                await zmux.dial_tcp(*addr), role=zmux.Role.CLIENT
            ) as client,
            await listener.accept() as server,
        ):
            client.shaping.shaper = funded_shaper()
            s_send, s_recv = await server.open_bi()
            await s_send.write(b"hi")
            c_send, c_recv = await client.accept_bi()
            assert await c_recv.read_exact(2) == b"hi"

            c_send.reset(1)
            with pytest.raises(zmux.StreamResetError) as reset:
                await s_recv.read_to_end()
            assert reset.value.code == 1

            st = client.shaping.stats()
            assert st["injection_rejected_requests"] == 1, st
            assert st["injection_rejected_clipped_room"] == 1, st
            assert st["injection_accepted_requests"] == 0, st
            assert st["injection_sent_bytes"] == 0, st
            assert cover_spent(st) == 0, st


async def test_stream_open_cover_replacement_rejects_first() -> None:
    definition = STREAM_OPEN_COVER.replace(
        '"next":[{"on":"injection_accepted"',
        '"next":[{"on":"stream_open","to":1},{"on":"injection_accepted"',
    )
    async with zmux.Listener() as listener:
        addr = await listener.serve_tcp("127.0.0.1", 0)
        async with (
            await zmux.Session.start(
                await zmux.dial_tcp(*addr), role=zmux.Role.CLIENT
            ) as client,
            await listener.accept() as server,
        ):
            client.shaping.shaper = funded_shaper(definition)
            s_first, s_first_recv = await server.open_bi()
            await s_first.write(b"hi")
            c_first, c_first_recv = await client.accept_bi()
            assert await c_first_recv.read_exact(2) == b"hi"
            s_second, s_second_recv = await server.open_bi()
            await s_second.write(b"hi")
            c_second, c_second_recv = await client.accept_bi()
            assert await c_second_recv.read_exact(2) == b"hi"

            st = client.shaping.stats()
            assert st["injection_rejected_requests"] == 1, st
            assert st["injection_rejected_clipped_room"] == 1, st
            assert cover_spent(st) == 0, st

            for send, recv, accepted in (
                (c_first, s_first_recv, 0),
                (c_second, s_second_recv, 1),
            ):
                await send.write(b"reply")
                await send.finish()
                assert await recv.read_to_end() == b"reply"
                st = client.shaping.stats()
                assert st["injection_accepted_requests"] == accepted, st
                assert st["injection_rejected_requests"] == 1, st
            assert st["injection_accepted_bytes"] == 200, st
