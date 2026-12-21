"""Exercise the public splice bindings with live streams and datagrams."""

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from typing import Literal

import pytest
import zmux
from zmux.helpers import (
    SpliceDecision,
    SpliceEnd,
    SpliceHandoffStats,
    SpliceHooks,
    SpliceLimits,
    SpliceMirror,
    SpliceSignal,
    SpliceUnit,
    controlled_splice,
    splice,
)

from support import LOOPBACK, QUIET_LIVENESS, WATCHDOG, tcp_pair
from test_limiter import Recording
from test_packet import DGRAM


@asynccontextmanager
async def hops(
    config: zmux.Config | None = None,
) -> AsyncIterator[tuple[zmux.BiStream, zmux.BiStream, zmux.BiStream, zmux.BiStream]]:
    async with (
        tcp_pair(config, config) as (source, relay_in, _),
        tcp_pair(config, config) as (relay_out, sink, _),
    ):
        client = await source.open_bi(info=b"splice")
        await client.send.flush()
        inbound = await relay_in.accept_bi()
        outbound = await relay_out.open_bi()
        await outbound.send.flush()
        server = await sink.accept_bi()
        yield client, inbound, outbound, server


async def finish(client: zmux.BiStream, server: zmux.BiStream) -> None:
    await client.send.finish()
    await server.send.finish()


@pytest.mark.parametrize("mode", ["copy", "lease"])
async def test_replacement_chain_and_bounded_mirror(
    mode: Literal["copy", "lease"],
) -> None:
    mirror = SpliceMirror(1, prefix=1, mode=mode, backing_bytes=16)
    seen: list[tuple[int, int]] = []

    def split(unit: SpliceUnit) -> SpliceDecision:
        seen.append((unit.meta.sequence, unit.meta.generation))
        unit.append_slice(0, stop=1)
        unit.append_slice(1)
        return SpliceDecision.replace()

    def reorder(unit: SpliceUnit) -> SpliceDecision:
        assert (unit.meta.sequence, unit.meta.generation) == seen[-1]
        assert len(unit) == 2
        unit.append_slice(item=1)
        unit.append_slice(item=0)
        return SpliceDecision.replace()

    async with hops() as (a, left, right, b), asyncio.TaskGroup() as tasks:
        ctl, run = controlled_splice(
            left,
            right,
            a_to_b_hooks=SpliceHooks(stream=(split, reorder)),
            a_to_b_mirror=mirror,
        )
        relay = tasks.create_task(run)
        first = await ctl.a_to_b.inject(bytearray(b"ab"))
        second = await ctl.a_to_b.inject(b"cd")
        first_result = await first.disposition()
        assert first_result.status == "submitted"
        assert first_result.sequence == first.sequence
        assert first_result.generation == first.generation
        assert first_result.accepted_bytes == first_result.enqueued_items == 2
        assert first_result == await first.disposition()
        assert (await second.disposition()).enqueued_items == 2
        sample = await mirror.recv()
        assert (
            sample is not None
            and sample.prefix == b"a"
            and sample.sequence == first.sequence
        )
        if mode == "lease":
            assert isinstance(sample.prefix, memoryview) and sample.prefix.readonly
            sample.prefix.release()
        else:
            assert isinstance(sample.prefix, bytes)
        await finish(a, b)
        assert await b.recv.read_to_end() == b"badc"
        assert await a.recv.read_to_end() == b""
        done = await relay
        assert await mirror.recv() is None
    assert done.a_to_b.mirror_misses == 1


async def test_hook_chain_and_replacement_group_can_exceed_sixteen() -> None:
    calls = 0
    replacement = bytes(range(17))

    def inspect(_: SpliceUnit) -> SpliceDecision:
        nonlocal calls
        calls += 1
        return SpliceDecision.pass_()

    def split(unit: SpliceUnit) -> SpliceDecision:
        for byte in replacement:
            unit.append(bytes([byte]))
        return SpliceDecision.replace()

    async with (
        asyncio.timeout(WATCHDOG),
        hops() as (a, left, right, b),
        asyncio.TaskGroup() as tasks,
    ):
        _, run = controlled_splice(
            left, right, a_to_b_hooks=SpliceHooks(stream=(inspect,) * 16 + (split,))
        )
        relay = tasks.create_task(run)
        await a.send.write(b"trigger")
        await finish(a, b)
        assert await b.recv.read_to_end() == replacement
        assert await a.recv.read_to_end() == b""
        result = await relay
    assert calls == 16
    assert result.a_to_b.enqueued_items == len(replacement)


@pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")
@pytest.mark.parametrize("action", ["reset", "budget", "raise"])
async def test_hook_failure_and_reset_finish_only_one_direction(action: str) -> None:
    def hook(unit: SpliceUnit) -> SpliceDecision:
        if action == "reset":
            return SpliceDecision.reset(0)
        if action == "budget":
            unit.append(b"x")
            with pytest.raises(ValueError):
                unit.append(b"y")
            return SpliceDecision.pass_()
        raise LookupError("hook failed")

    async with hops() as (a, left, right, b), asyncio.TaskGroup() as tasks:
        _, run = controlled_splice(
            left,
            right,
            a_to_b_hooks=SpliceHooks(stream=(hook,)),
            limits=SpliceLimits(descriptors=1),
        )
        relay = tasks.create_task(run)
        await a.send.write(b"trigger")
        code = 0 if action == "reset" else zmux.ApplicationErrorCode.ZMUX_CANCELLED
        with pytest.raises(zmux.StreamResetError) as error:
            await b.recv.read_to_end()
        assert error.value.code == code
        assert await a.send.stopped() == code
        await b.send.write(b"reverse")
        await b.send.finish()
        assert await a.recv.read_to_end() == b"reverse"
        result = await relay
    want = SpliceEnd.HOOK_RESET if action == "reset" else SpliceEnd.HOOK_FAILED
    assert (result.a_to_b.end, result.a_to_b.code) == (
        want,
        code if action == "reset" else None,
    )


@pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")
@pytest.mark.parametrize("refund_raises", [False, True])
async def test_cancel_splice_refunds_a_late_limiter_grant(refund_raises: bool) -> None:
    asked = asyncio.Event()
    refunded = asyncio.Event()

    class Late(Recording):
        async def acquire(self, lo: int, hi: int, /) -> int:
            asked.set()
            with suppress(asyncio.CancelledError):
                await asyncio.Future[None]()
            return await super().acquire(lo, hi)

        def refund(self, n: int, /) -> None:
            super().refund(n)
            refunded.set()
            if refund_raises:
                raise RuntimeError("refund callback failed")

    limiter = Late()
    async with (
        asyncio.timeout(WATCHDOG),
        hops() as (a, left, right, b),
        asyncio.TaskGroup() as tasks,
    ):
        relay = tasks.create_task(splice(left, right, a_to_b=limiter))
        await a.send.write(b"grant")
        await asked.wait()
        relay.cancel()
        with pytest.raises(asyncio.CancelledError):
            await relay
        await refunded.wait()
        with pytest.raises(zmux.StreamResetError):
            await b.recv.read_to_end()
        assert limiter.used == 0


async def test_controlled_splice_counts_late_grant_before_admission() -> None:
    entered = asyncio.Event()
    release = asyncio.Event()

    class Late(Recording):
        async def acquire(self, lo: int, hi: int, /) -> int:
            entered.set()
            with suppress(asyncio.CancelledError):
                await asyncio.Future[None]()
            await release.wait()
            return await super().acquire(lo, hi)

    limiter = Late()
    async with hops() as (a, left, right, _), asyncio.TaskGroup() as tasks:
        control, run = controlled_splice(left, right, a_to_b=limiter)
        relay = tasks.create_task(run)
        try:
            await a.send.write(b"grant")
            await entered.wait()
            control.abort(0)
            result = await relay
            assert result.a_to_b.pre_admission_refunded_bytes == 0
            assert control.a_to_b.pre_admission_refunded_bytes == 0
            release.set()
            await limiter.wait_for(lambda: limiter.refunded == 5)
            assert limiter.granted == 5 and limiter.used == 0
            assert control.a_to_b.pre_admission_refunded_bytes == 5
            assert result.a_to_b.pre_admission_refunded_bytes == 0
            assert control.a_to_b.handoffs.snapshot() == SpliceHandoffStats(
                0, 0, 0, 0, 0, 0, 0
            )
        finally:
            release.set()


async def test_splice_refunds_accepted_bytes_before_first_handoff() -> None:
    config = zmux.Config(
        multipath=zmux.MultipathConfig(
            pipe_auth=zmux.PipeAuth(psk=bytes(32), end_to_end=True), resume_timeout=60
        ),
        scheduling=zmux.Scheduling(liveness=QUIET_LIVENESS),
    )
    limiter = Recording()
    async with (
        tcp_pair() as (source, relay_in, _),
        zmux.Listener(config=config) as listener,
        asyncio.TaskGroup() as tasks,
    ):
        address = await listener.serve_tcp(LOOPBACK, 0)
        async with (
            await zmux.Session.start(
                await zmux.dial_tcp(*address), role=zmux.Role.CLIENT, config=config
            ) as relay_out,
            await listener.accept() as sink,
        ):
            try:
                client = await source.open_bi()
                await client.send.flush()
                inbound = await relay_in.accept_bi()
                outbound = await relay_out.open_bi()
                await outbound.send.flush()
                server = await sink.accept_bi()
                assert server.recv.id == outbound.send.id
                await relay_out.observation.ping()
                relay_out.pipes()[0].abort()
                async for event in relay_out.events():
                    if isinstance(event, zmux.SessionSuspended):
                        break
                else:
                    pytest.fail("target did not suspend")

                control, run = controlled_splice(inbound, outbound, a_to_b=limiter)
                relay = tasks.create_task(run)
                receipt = await control.a_to_b.inject(b"prepaid")
                disposition = await receipt.disposition()
                assert (disposition.status, disposition.accepted_bytes) == (
                    "submitted",
                    7,
                )
                handoffs = control.a_to_b.handoffs
                assert handoffs.snapshot() == SpliceHandoffStats(7, 0, 0, 7, 0, 0, 0)

                control.abort(0)
                result = await relay
                await limiter.wait_for(lambda: limiter.refunded == 7)
                assert limiter.used == 0
                result_handoffs = result.a_to_b.handoffs
                assert result_handoffs is not None
                assert result_handoffs.snapshot() == handoffs.snapshot()
                assert handoffs.snapshot() == SpliceHandoffStats(7, 0, 7, 0, 7, 0, 0)
                assert control.a_to_b.pre_admission_refunded_bytes == 0
            finally:
                relay_out.abort(0)
                sink.abort(0)


async def test_invalid_splice_leaves_all_halves_available() -> None:
    async with hops() as (a, left, right, b), asyncio.TaskGroup() as tasks:
        with pytest.raises(ValueError, match="different streams"):
            await splice(left, (right.send, b.recv))
        relay = tasks.create_task(splice(left, right))
        await a.send.write(b"left")
        await b.send.write(b"right")
        await finish(a, b)
        assert await b.recv.read_to_end() == b"left"
        assert await a.recv.read_to_end() == b"right"
        await relay


async def test_splice_limiter_must_declare_a_whole_group_burst() -> None:
    limiter = Recording()
    limiter.max_burst_bytes = 1
    async with hops() as (_, left, right, _):
        with pytest.raises(ValueError, match="invalid_parameter"):
            await splice(left, right, a_to_b=limiter)
    assert not limiter.calls


async def test_dropping_pause_token_releases_admission() -> None:
    async with hops() as (a, left, right, b), asyncio.TaskGroup() as tasks:
        ctl, run = controlled_splice(left, right)
        relay = tasks.create_task(run)
        pause = await ctl.a_to_b.pause()
        await pause.acknowledged()
        del pause
        receipt = await ctl.a_to_b.inject(b"released")
        assert (await receipt.disposition()).enqueued_items == 1
        await finish(a, b)
        assert await b.recv.read_to_end() == b"released"
        assert await a.recv.read_to_end() == b""
        await relay


async def test_unready_datagram_can_be_overtaken() -> None:
    resume = SpliceSignal()

    def defer_first(unit: SpliceUnit) -> SpliceDecision:
        if unit.meta.context == 1:
            return SpliceDecision.pass_(resume=resume)
        return SpliceDecision.pass_()

    async with hops(DGRAM) as (a, left, right, b), asyncio.TaskGroup() as tasks:
        ctl, run = controlled_splice(
            left,
            right,
            a_to_b_hooks=SpliceHooks(datagram=(defer_first,)),
            limits=SpliceLimits(datagram_delay=True),
        )
        relay = tasks.create_task(run)
        first = await ctl.a_to_b.inject(b"first", kind="datagram", context=1)
        second = await ctl.a_to_b.inject(b"second", kind="datagram", context=2)
        assert (await second.disposition()).enqueued_items == 1
        assert await b.recv.receive_datagram() == (2, b"second")
        resume.resume()
        assert (await first.disposition()).enqueued_items == 1
        assert await b.recv.receive_datagram() == (1, b"first")
        await finish(a, b)
        assert await a.recv.read_to_end() == await b.recv.read_to_end() == b""
        await relay


async def test_cancelled_pause_before_admission_does_not_pause_direction() -> None:
    async with hops() as (a, left, right, b), asyncio.TaskGroup() as tasks:
        ctl, run = controlled_splice(left, right)
        try:
            pause = tasks.create_task(ctl.a_to_b.pause())
            next_turn = asyncio.Event()
            asyncio.get_running_loop().call_soon(next_turn.set)
            await next_turn.wait()
            pause.cancel()
            with pytest.raises(asyncio.CancelledError):
                await pause
        except BaseException:
            run.close()
            raise
        relay = tasks.create_task(run)
        receipt = await ctl.a_to_b.inject(b"still running")
        assert (await receipt.disposition()).enqueued_items == 1
        await finish(a, b)
        assert await b.recv.read_to_end() == b"still running"
        assert await a.recv.read_to_end() == b""
        await relay


async def test_immediate_wait_expiry_ends_only_reliable_direction() -> None:
    resume = SpliceSignal()

    def expire(_: SpliceUnit) -> SpliceDecision:
        return SpliceDecision.pass_(resume=resume, timeout=0)

    async with hops() as (a, left, right, b), asyncio.TaskGroup() as tasks:
        _, run = controlled_splice(
            left, right, a_to_b_hooks=SpliceHooks(stream=(expire,))
        )
        relay = tasks.create_task(run)
        await a.send.write(b"blocked")
        code = zmux.ApplicationErrorCode.ZMUX_CANCELLED
        with pytest.raises(zmux.StreamResetError) as error:
            await b.recv.read_to_end()
        assert error.value.code == code
        assert await a.send.stopped() == code
        await b.send.finish()
        assert await a.recv.read_to_end() == b""
        assert (await relay).a_to_b.end is SpliceEnd.WAIT_TIMEOUT
