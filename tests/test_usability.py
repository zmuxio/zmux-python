"""Binding contracts for grouped settings, live views and cancellation."""

import native_hooks
import asyncio
import dataclasses
import secrets

import pytest
import zmux
from support import (
    QUIET_LIVENESS,
    TEST_HOOKS,
    manual_clock,
    quiesce,
    start_pending,
    take_send_space,
    tcp_pair,
    LOOPBACK,
)


def test_public_owners() -> None:
    names: set[str] = set()
    for module in (
        zmux,
        zmux.control,
        zmux.adapter,
        zmux.sched,
        zmux.shaping,
        zmux.helpers,
    ):
        assert names.isdisjoint(module.__all__)
        names.update(module.__all__)
    assert names.isdisjoint(
        {
            "dial_quic",
            "dial_http2",
            "dial_http3",
            "connect_tcp",
            "connect_tls",
            "join_split",
        }
    )
    for name in (
        "connect",
        "symmetric",
        "accept",
        "send_datagram",
        "members",
        "set_session_policy",
        "state",
        "scheduler",
    ):
        assert not hasattr(zmux.Session, name)
    assert not hasattr(zmux.Pipe, "set_datagram_source_generation")
    assert not hasattr(zmux.MultipathConfig, "revoke_join_authorization")


def test_group_errors() -> None:
    with pytest.raises(zmux.InvalidArgumentError, match="timeouts") as error:
        zmux.Config(timeouts=None)  # type: ignore[arg-type]
    assert error.value.kind is zmux.ErrorKind.INVALID_CONFIG
    with pytest.raises(zmux.InvalidArgumentError, match=r"multipath.local_carriers=0"):
        zmux.Config(multipath=zmux.MultipathConfig(local_carriers=0))
    with pytest.raises(zmux.InvalidArgumentError, match=r"windows.send_buffer=-1"):
        zmux.Config(windows=zmux.Windows(send_buffer=-1))
    with pytest.raises(zmux.InvalidArgumentError, match=r"datagram.copy_limit=0"):
        zmux.Config(datagram=zmux.DatagramConfig(copy_limit=0))


async def test_policy_change_and_reply() -> None:
    def allow(_: zmux.JoinAuthorization) -> bool:
        return True

    cfg = zmux.Config(
        multipath=zmux.MultipathConfig(
            steady_attachments=2,
            pipe_auth=zmux.PipeAuth(psk=secrets.token_bytes(32), end_to_end=True),
        )
    )
    async with tcp_pair(cfg, cfg) as (client, peer, listener):
        for name in ("membership", "observation", "shaping", "security", "tuning"):
            assert getattr(client, name) is getattr(client, name)
        m = peer.membership
        view = m.capacity()
        updated = dataclasses.replace(
            m.session_policy, revision=1, authorize_join=allow
        )
        m.session_policy = updated
        assert (await m.capacity_changed(view.observed)).policy_revision == 1
        with pytest.raises(zmux.SessionPolicyError):
            m.session_policy = dataclasses.replace(updated, authorize_join=None)
        assert m.session_policy.authorize_join is allow
        assert m.session_policy.limits.local_carriers is None
        assert m.capacity().local_carrier_limit == view.local_carrier_limit
        addr = await listener.serve_tcp(LOOPBACK, 0)
        await client.add_pipe(
            await zmux.dial_tcp(*addr), options=zmux.PipeOptions(return_on_reply=True)
        )
        send = await client.open_uni()
        await send.write(b"ok")
        await send.finish()
        assert await (await peer.accept_uni()).read_to_end() == b"ok"


@pytest.mark.skipif(not TEST_HOOKS, reason="requires pending-operation notification")
async def test_cancel_memory_waits() -> None:
    budget = zmux.MemoryBudget(None)
    cfg = zmux.Config(
        enable_datagrams=True,
        runtime=zmux.RuntimeConfig(clock_domain=manual_clock().domain),
        scheduling=zmux.Scheduling(liveness=QUIET_LIVENESS),
    )
    async with tcp_pair(cfg.replace(memory_budget=budget), cfg) as (client, peer, _):
        send, _ = await client.open_bi()
        await send.flush()
        _, recv = await peer.accept_bi()
        await quiesce(client, peer)
        other = await client.open_uni()
        held = native_hooks.send(other)._test_reserve_chunk(bytes(32768))
        before = budget.used()
        budget.set_limit(before)
        space = take_send_space(other)
        try:
            for operation in (
                client.send_datagram_wait,
                client.send_datagram_wait_memory,
                send.send_datagram_wait,
                send.send_datagram_wait_memory,
            ):
                task = asyncio.create_task(operation(b"blocked"))
                await asyncio.sleep(0)
                if task.done():
                    task.result()
                    pytest.fail("admitted without funding")
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task
                assert budget.used() <= before
            task = await start_pending(lambda: send._wait_write_input(b"blocked"))
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        finally:
            budget.set_limit(None)
            space.clear()
            del held
            await other.finish()
        await send.send_datagram_wait_memory(bytearray(b"flow"))
        assert await recv.receive_datagram() == zmux.StreamDatagram(0, b"flow")
        await client.send_datagram_wait(b"session")
        assert await peer.receive_datagram() == b"session"
        assert await send.write_vectored(iter([b"a", b"b"])) > 0
        await send.finish()
        assert (await recv.read_to_end()).startswith(b"a")


async def test_listener_checks_every_drain() -> None:
    async with tcp_pair() as (client, server, listener):
        address = await listener.serve_tcp(LOOPBACK, 0)
        async with (
            await zmux.Session.start(
                await zmux.dial_tcp(*address), role=zmux.Role.CLIENT
            ) as second,
            await listener.accept() as accepted,
        ):
            first = await server.open_uni()
            last = await accepted.open_uni()
            await first.write(b"first")
            await last.write(b"last")
            receiver = await client.accept_uni()
            other = await second.accept_uni()
            task = asyncio.create_task(listener.shutdown(0, b"done"))
            try:
                with pytest.raises(zmux.ListenerClosedError):
                    await listener.accept()
                assert await receiver.read_exact(5) == b"first"
                client.close(0)
                await server.wait_closed()
                assert not task.done()
                await last.finish()
                assert await other.read_to_end() == b"last"
                second.close(0)
                with pytest.raises(zmux.DrainIncompleteError):
                    await task
                with pytest.raises(zmux.DrainIncompleteError):
                    await server.shutdown()
                assert accepted.stats().drain_outcome == "handed_off"
            finally:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)


def test_listener_owns_the_budget() -> None:
    budget = zmux.MemoryBudget(None)
    with pytest.raises(
        zmux.InvalidArgumentError, match=r"ListenerConfig\.memory_budget"
    ):
        zmux.Listener(config=zmux.Config(memory_budget=budget))
    assert budget.used() == 0


async def test_private_request_and_credential_failure() -> None:
    class Refusal:
        def prefix(self, info: zmux.CarrierInfo) -> bytes:
            raise LookupError("credential unavailable")

        def header(self, info: zmux.CarrierInfo) -> tuple[str, str]:
            raise LookupError("credential unavailable")

    async with asyncio.timeout(10), zmux.Listener() as listener:
        address = await listener.serve_http(LOOPBACK, 0)
        conn = await zmux.Http2Connection.dial(*address)
        try:
            with pytest.raises(LookupError, match="credential unavailable"):
                await conn.open_pipe(zmux.OpenRequest(credential=Refusal()))
            pipe = await conn.open_pipe(zmux.OpenRequest(private=True))
            with pytest.raises(zmux.PipeUsedError):
                await conn.open_pipe(zmux.OpenRequest())
            async with (
                await zmux.Session.start(pipe, role=zmux.Role.CLIENT) as client,
                await listener.accept() as server,
            ):
                send = await client.open_uni()
                await send.write(b"private")
                await send.finish()
                assert await (await server.accept_uni()).read_to_end() == b"private"
        finally:
            conn.close()


@pytest.mark.skipif(not TEST_HOOKS, reason="requires pending-operation notification")
async def test_cancel_listener_shutdown() -> None:
    async with tcp_pair() as (client, server, listener):
        outgoing = await server.open_uni()
        await outgoing.write(b"pending")
        incoming = await client.accept_uni()
        task = await start_pending(lambda: listener.shutdown(0, b"stop"))
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        with pytest.raises(zmux.ListenerClosedError):
            await listener.accept()
        assert await incoming.read_exact(7) == b"pending"
        await asyncio.gather(client.wait_closed(), server.wait_closed())
        assert server.stats().drain_outcome != "handed_off"
        assert incoming.id is not None


def test_instrumentation_build_boundary() -> None:
    """Only instrumented builds expose native synchronization."""
    assert hasattr(zmux.Session, "wait_quiescent") == hasattr(
        zmux._zmux, "_native_live_bytes"
    )
    for handle, name in (
        (zmux.Session, "_test_revision"),
        (zmux.Session, "_test_read_loan_slots"),
        (zmux.Listener, "_test_revision"),
        (zmux.SendStream, "_test_reserve_chunk"),
        (zmux.RecvStream, "_test_fail_read_allocation"),
        (zmux.PrefixAuth, "_fixture_token"),
        (zmux.Admission, "_fixture_first_message_ticket"),
        (zmux.control.SessionControl, "_test_revision"),
        (zmux.helpers.SpliceControl, "_test_datagram_drops"),
    ):
        assert hasattr(handle, name) == TEST_HOOKS
