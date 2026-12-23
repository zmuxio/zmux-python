"""Step the Python write-admission contract on the actual asyncio queue."""

import native_hooks
import asyncio
import json
from pathlib import Path
from typing import Any

import zmux
from zmux import _zmux
from zmux._streams import _ENTRY_COST

from support import QUIET_LIVENESS, manual_clock, tcp_pair, until

SELECTOR = "python-convenience-handoff"


class SteppedWriter(zmux.StreamPairWriter):
    """Pause before acceptance and during the production drain task."""

    def __init__(self, stream: zmux.SendStream, segments: int) -> None:
        super().__init__(stream, high_water=0)
        self.segments = segments
        self.pending: tuple[_zmux._WriteBatch, int, bool] | None = None
        self.release = asyncio.Event()
        self.flushing = asyncio.Event()
        self.pieces: asyncio.Queue[int | None] = asyncio.Queue()
        self.committed = asyncio.Event()

    def _reserve(self, data: bytes | bytearray | memoryview) -> _zmux._WriteBatch:
        return self.stream._reserve_batch(
            data, overhead=_ENTRY_COST, segments=self.segments
        )

    def _accept(self, batch: _zmux._WriteBatch, size: int, *, start: bool) -> None:
        assert self.pending is None
        self.pending = batch, size, start

    def accept(self) -> None:
        assert self.pending is not None
        batch, size, start = self.pending
        self.pending = None
        super()._accept(batch, size, start=start)

    async def _flush(self) -> None:
        await self.release.wait()
        await super()._flush()

    async def _handoff(self, batch: _zmux._WriteBatch) -> int:
        self.flushing.set()
        while (n := await self.pieces.get()) is not None:
            self._queued -= native_hooks.batch(batch)._commit_prefix(n)
            self.committed.set()
        return await super()._handoff(batch)


async def run_handoff(path: Path) -> None:
    """Check every specified cut while the peer withholds stream credit."""
    doc = json.loads(path.read_bytes())
    assert doc["feature"] == "write-admission"
    case = next(item for item in doc["cases"] if item["id"] == SELECTOR)
    setup = case["setup"]
    assert setup["binding"] == "python" and setup["dispatch"] == "held"
    assert setup["handoff"] == "stepped" and setup["budget"] == "ample"
    steps = case["steps"]
    segments = 1 + sum(step.get("action") == "admit_prefix" for step in steps)
    clock = manual_clock()
    config = zmux.Config(
        memory_budget=zmux.MemoryBudget(None),
        runtime=zmux.RuntimeConfig(clock_domain=clock.domain),
        scheduling=zmux.Scheduling(liveness=QUIET_LIVENESS),
        windows=zmux.Windows(
            send_buffer=16384,
            initial_stream_receive_window=4096,
            max_stream_receive_window=4096,
        ),
    )
    async with tcp_pair(
        config,
        config.replace(memory_budget=None),
        listener_config=zmux.ListenerConfig(memory_budget=zmux.MemoryBudget(None)),
    ) as (client, peer, _):
        send = await client.open_uni()
        await send.flush()
        recv = await peer.accept_uni()
        # Consume peer credit without consuming any local unsent room.
        # Consuming the preamble restores its credit asynchronously.
        # Fill the entire payload window and wait for that restoration.
        padding = bytes(config.windows.initial_stream_receive_window)
        await send.write(padding)
        await until(client, lambda: send.stats().send_buffered == 0)
        await send.flush()
        await native_hooks.session(client).wait_quiescent()
        assert send.send_capacity() == send.stats().send_buffered == 0
        before = send.stats().bytes_written
        room = await send.wait_writable()
        writer = SteppedWriter(send, segments)
        drain: asyncio.Task[None] | None = None
        payload = b""
        try:
            for step in steps:
                action, args = step.get("action"), step.get("args", {})
                if step["op"] == "expect":
                    observed: dict[str, int]
                    if step["target"] == "memory":
                        cut = client.stats().memory
                        observed = {
                            "reserved_uncommitted": cut.reserved_uncommitted,
                            "asyncio_queued": cut.asyncio_queued,
                            "asyncio_flushing": cut.asyncio_flushing,
                            "send_buffered": cut.send_buffered,
                            "direction_held": room - await send.wait_writable(),
                            "session_held": cut.reserved_uncommitted
                            + cut.asyncio_queued
                            + cut.asyncio_flushing
                            + cut.send_buffered,
                        }
                    else:
                        assert step["target"] == setup["stream"]
                        observed = {
                            "bytes_written": send.stats().bytes_written - before
                        }
                    for key, expected in step["values"].items():
                        assert observed[key] == expected, (key, observed, step)
                elif step["op"] == "barrier" and action == "quiesce":
                    await native_hooks.session(client).wait_quiescent()
                elif step["op"] == "call" and step["target"] == setup["writer"]:
                    if action == "start_write":
                        payload = bytes(i % 256 for i in range(args["bytes"]))
                        writer.write(payload)
                    elif action == "accept":
                        writer.accept()
                    elif action == "start_flush":
                        drain = asyncio.create_task(writer.drain())
                        # The drain task enters its production wait before the
                        # flush task is allowed to take the queued entry.
                        asyncio.get_running_loop().call_soon(writer.release.set)
                        await writer.flushing.wait()
                        assert not drain.done()
                    elif action == "admit_prefix":
                        writer.committed.clear()
                        writer.pieces.put_nowait(args["max"])
                        await writer.committed.wait()
                    elif action == "resume_flush":
                        assert drain is not None
                        writer.pieces.put_nowait(None)
                        await drain
                    else:
                        raise ValueError(step)
                else:
                    raise ValueError(step)
            assert drain is not None and drain.done() and writer._queued == 0
            writer.close()
            assert await recv.read_to_end() == padding + payload
            await writer.wait_closed()
        finally:
            if writer.pending is not None:
                writer.pending[0].discard()
            if not writer.is_closing():
                writer.abort(1)
            if drain is not None:
                await asyncio.gather(drain, return_exceptions=True)
            client.abort(0)
            peer.abort(0)
            clock.advance(60)


async def handoff_outcome(case: dict[str, Any]) -> dict[str, str]:
    """Execute the binding-scoped vector and keep failures local to the case."""
    try:
        await run_handoff(Path(case["file"]))
    except Exception as error:
        return {"status": "fail", "error": repr(error)}
    return {"status": "pass"}
