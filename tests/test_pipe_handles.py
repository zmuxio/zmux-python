"""Pipe handles from a listener and the listener's accept queue."""

import asyncio
import sys
from typing import Any

import pytest
import zmux
from scripted_peer import ScriptedPeer, pipe_ack, transport_parameters
from support import WATCHDOG, Tls, connected_carriers

PSK = bytes(32)


def multipath(psk: bytes = PSK) -> zmux.Config:
    return zmux.Config(
        multipath=zmux.MultipathConfig(
            steady_attachments=4, pipe_auth=zmux.PipeAuth(psk=psk, end_to_end=True)
        )
    )


def attachments(
    **options: Any,
) -> tuple[asyncio.Queue[tuple[zmux.Session, zmux.Pipe]], zmux.ListenerConfig]:
    """A listener configuration that queues every attachment it announces."""
    queue: asyncio.Queue[tuple[zmux.Session, zmux.Pipe]] = asyncio.Queue()
    return queue, zmux.ListenerConfig(
        on_pipe_attached=lambda session, pipe: queue.put_nowait((session, pipe)),
        **options,
    )


async def publish(
    listener: zmux.Listener, config: zmux.Config | None = None
) -> tuple[zmux.Session | zmux.SessionClosedError, asyncio.Future[None]]:
    """Presents a bootstrap carrier to the listener. A client that the
    listener refuses learns it from `connect` or, once connected, from the
    end of its session."""
    near, far = await connected_carriers()
    handling = asyncio.ensure_future(listener.handle_pipe(far))
    try:
        return await zmux.Session.start(
            near, role=zmux.Role.CLIENT, config=config
        ), handling
    except zmux.SessionClosedError as refused:
        return refused, handling


async def refusal(client: zmux.Session | zmux.SessionClosedError) -> None:
    """The client of a refused session reports `CONNECTION_REFUSED`."""
    error = client
    if isinstance(client, zmux.Session):
        error = await client.wait_closed()
    assert isinstance(error, zmux.ConnectionRefusedError)
    assert error.kind == zmux.ErrorKind.CONNECTION_REFUSED and error.remote


async def test_a_session_offers_its_bootstrap_pipe_by_id() -> None:
    async with asyncio.timeout(WATCHDOG), zmux.Listener() as listener:
        client, handling = await publish(listener)
        assert isinstance(client, zmux.Session)
        async with client, await listener.accept() as server:
            await handling
            for session in (client, server):
                pipe = session.pipe(0)
                assert pipe is not None and pipe.id == 0
                assert pipe.session is session
                assert [p.id for p in session.pipes()] == [0]
                assert session.pipe(1) is None and session.pipe(2**40) is None
            with pytest.raises(ValueError, match="out of range"):
                client.pipe(-1)


def test_pipe_attached_is_a_plain_callable() -> None:
    async def attached(session: zmux.Session, pipe: zmux.Pipe) -> None:
        pass

    for bad in (attached, 3):
        config = zmux.ListenerConfig(on_pipe_attached=bad)  # type: ignore[arg-type]
        with pytest.raises(TypeError, match="on_pipe_attached"):
            zmux.Listener(listener_config=config)


async def test_pipe_attached_announces_every_bootstrap_and_join_once() -> None:
    attached, config = attachments()
    async with (
        asyncio.timeout(WATCHDOG),
        zmux.Listener(config=multipath(), listener_config=config) as listener,
    ):
        client, handling = await publish(listener, multipath())
        assert isinstance(client, zmux.Session)
        server = await listener.accept()
        await handling
        session, bootstrap = await attached.get()
        # The handle is the session's own: what `accept` returned names the
        # same session, and the pipe is the one its pipe list holds.
        assert session.id == server.id and bootstrap.session is session
        assert bootstrap.id == 0
        assert [p.id for p in session.pipes()] == [0]
        near, far = await connected_carriers()
        joining = asyncio.ensure_future(listener.handle_pipe(far))
        joined = await client.add_pipe(near)
        await joining
        again, extra = await attached.get()
        assert again.id == server.id
        assert extra.id == joined.id and extra.id != bootstrap.id
        assert sorted(p.id for p in server.pipes()) == [0, extra.id]
        assert attached.empty()
        async with client, server:
            pass


async def test_a_refused_join_announces_no_pipe() -> None:
    attached, config = attachments()
    async with (
        asyncio.timeout(WATCHDOG),
        zmux.Listener(
            config=multipath(b"\x01" * 32), listener_config=config
        ) as listener,
    ):
        client, handling = await publish(listener, multipath())
        assert isinstance(client, zmux.Session)
        async with client, await listener.accept():
            await handling
            await attached.get()
            near, far = await connected_carriers()
            joining = asyncio.ensure_future(listener.handle_pipe(far))
            with pytest.raises(zmux.ZmuxError):
                await client.add_pipe(near)
            with pytest.raises(zmux.ZmuxError):
                await joining
            assert attached.empty()


async def test_pipe_attached_can_wait_for_the_first_rtt_without_blocking() -> None:
    first_rtt: asyncio.Queue[asyncio.Task[None]] = asyncio.Queue()

    def attached(session: zmux.Session, pipe: zmux.Pipe) -> None:
        first_rtt.put_nowait(asyncio.ensure_future(pipe.wait_first_rtt()))

    config = zmux.ListenerConfig(on_pipe_attached=attached)
    async with (
        asyncio.timeout(WATCHDOG),
        zmux.Listener(listener_config=config) as listener,
    ):
        # A live peer can acknowledge the bootstrap before accept() returns.
        # Hold back all PIPE_ACKs until the attachment callback has run.
        carrier, end = zmux.adapter.pipe_pair()
        peer = ScriptedPeer(end)
        await peer.send(transport_parameters())
        await listener.handle_pipe(carrier)
        async with await listener.accept() as server:
            waiting = await first_rtt.get()
            send, _ = await server.open_bi()
            await send.write(b"sample")
            await peer.record_with(b"sample")
            assert not waiting.done()
            await peer.send(pipe_ack(peer.received))
            await waiting
            await end.write(b"")


async def test_a_failing_pipe_attached_callback_leaves_the_session_alone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reported: asyncio.Queue[BaseException | None] = asyncio.Queue()
    loop = asyncio.get_running_loop()

    def hook(unraisable: Any) -> None:
        loop.call_soon_threadsafe(reported.put_nowait, unraisable.exc_value)

    monkeypatch.setattr(sys, "unraisablehook", hook)

    def attached(session: zmux.Session, pipe: zmux.Pipe) -> None:
        raise RuntimeError("callback failed")

    config = zmux.ListenerConfig(on_pipe_attached=attached)
    async with (
        asyncio.timeout(WATCHDOG),
        zmux.Listener(listener_config=config) as listener,
    ):
        client, handling = await publish(listener)
        assert isinstance(client, zmux.Session)
        async with client, await listener.accept():
            await handling
            error = await reported.get()
            assert isinstance(error, RuntimeError)
            await client.observation.ping()


async def test_pipe_attached_covers_quic_connections(tls: Tls) -> None:
    server_tls, client_tls = tls
    attached, config = attachments()
    async with (
        asyncio.timeout(WATCHDOG),
        zmux.Listener(listener_config=config) as listener,
    ):
        address = await listener.serve_quic("127.0.0.1", 0, tls=server_tls)
        client = await zmux.QuicClient(client_tls).connect(
            *address, server_name="localhost"
        )
        async with client, await listener.accept() as server:
            session, pipe = await attached.get()
            assert session.id == server.id and pipe.id == 0
            assert attached.empty()
            pipe0 = client.pipe(0)
            assert pipe0 is not None and pipe0.id == 0


async def test_the_accept_queue_defaults_to_1024_and_is_validated() -> None:
    assert zmux.ListenerConfig().max_unaccepted == 1024
    max_native_count = 2 * sys.maxsize + 1
    for limit in (None, 0, 1, max_native_count):
        zmux.Listener(listener_config=zmux.ListenerConfig(max_unaccepted=limit)).close()
    for limit in (-1, max_native_count + 1):
        with pytest.raises(ValueError, match="max_unaccepted"):
            zmux.Listener(listener_config=zmux.ListenerConfig(max_unaccepted=limit))
    with pytest.raises(ValueError, match="max_unaccepted"):
        zmux.Listener(
            listener_config=zmux.ListenerConfig(max_unaccepted=1.5)  # type: ignore[arg-type]
        )


async def test_established_sessions_beyond_max_unaccepted_are_refused() -> None:
    config = zmux.ListenerConfig(max_unaccepted=1)
    async with (
        asyncio.timeout(WATCHDOG),
        zmux.Listener(listener_config=config) as listener,
    ):
        first, first_handling = await publish(listener)
        assert isinstance(first, zmux.Session)
        await first_handling
        # A second session finds the queue full.
        second, second_handling = await publish(listener)
        await refusal(second)
        with pytest.raises(zmux.ConnectError):
            await second_handling
        assert listener.stats().refused == 1
        # Accepting frees the place at once.
        accepted = await listener.accept()
        third, third_handling = await publish(listener)
        assert isinstance(third, zmux.Session)
        await third_handling
        assert (await listener.accept()).id != accepted.id
        assert listener.stats().refused == 1
        for session in (first, third):
            session.abort(0)


async def test_a_zero_accept_queue_refuses_every_session() -> None:
    config = zmux.ListenerConfig(max_unaccepted=0)
    async with (
        asyncio.timeout(WATCHDOG),
        zmux.Listener(listener_config=config) as listener,
    ):
        client, handling = await publish(listener)
        await refusal(client)
        with pytest.raises(zmux.ConnectError):
            await handling
        assert listener.stats().refused == 1


async def test_only_established_sessions_count_toward_max_unaccepted() -> None:
    config = zmux.ListenerConfig(max_unaccepted=1)
    async with (
        asyncio.timeout(WATCHDOG),
        zmux.Listener(listener_config=config) as listener,
    ):
        # A carrier the listener cannot classify yet holds no place.
        silent, far = await connected_carriers()
        unclassified = asyncio.ensure_future(listener.handle_pipe(far))
        try:
            client, handling = await publish(listener)
            assert isinstance(client, zmux.Session)
            await handling
            assert not unclassified.done()
            assert listener.stats().refused == 0
            async with client, await listener.accept():
                pass
        finally:
            unclassified.cancel()
            await asyncio.gather(unclassified, return_exceptions=True)
            del silent


async def test_accept_releases_the_pending_slot_before_the_next_carrier() -> None:
    limits = zmux.ListenerLimits(max_pending=1)
    config = zmux.ListenerConfig(limits=limits)
    async with (
        asyncio.timeout(WATCHDOG),
        zmux.Listener(config=multipath(), listener_config=config) as listener,
    ):
        near, far = await connected_carriers()
        handling = asyncio.ensure_future(listener.handle_pipe(far))
        client = await zmux.Session.start(
            near, role=zmux.Role.CLIENT, config=multipath()
        )
        # `accept` returns only once the bootstrap carrier gave its slots
        # back, whether or not its own setup call has returned yet, so a
        # carrier of the same session can take the one slot at once.
        server = await listener.accept()
        near, far = await connected_carriers()
        joining = asyncio.ensure_future(listener.handle_pipe(far))
        joined = await client.add_pipe(near)
        await asyncio.gather(handling, joining)
        assert sorted(p.id for p in server.pipes()) == [0, joined.id]
        assert listener.stats().joins == 1
        client.abort(0)
        server.abort(0)
