"""asyncio stream conveniences: a stream as an asyncio-style reader and
writer pair (`Session.open_stream_pair`), and an asyncio stream pair as a
pipe input (`pipe_from_streams`)."""

from __future__ import annotations

import asyncio
import contextvars
import sys
import types
from collections.abc import Awaitable, Callable, Iterable
from itertools import chain
from typing import TYPE_CHECKING, Any

from ._errors import (
    IncompleteReadError,
    LimitExceededError,
    MemoryBudgetError,
    StreamBusyError,
    StreamClosedError,
    ZmuxError,
)
from ._types import ErrorKind
from ._zmux import PipeIo, RecvStream, SendStream, UnsentCount, pipe_pair

if TYPE_CHECKING:
    from ._layer import LayerWriter
    from ._zmux import _WriteBatch


_DEFAULT_LIMIT = 1 << 16

# The native ticket includes its Vec header and payload. Python owns the
# list slot and one drain task shared by all outstanding writes.
_ENTRY_COST = sys.getsizeof([None]) - sys.getsizeof([])
_DRAIN_COST = sum(
    cls.__basicsize__
    for cls in (
        asyncio.Task,
        asyncio.Handle,
        types.CoroutineType,
        types.MethodType,
        contextvars.Context,
    )
)


class StreamPairReader:
    """The receiving part of a stream with the reads of
    `asyncio.StreamReader`: `read`, `readexactly`, `readline`, `readuntil`,
    `at_eof` and line iteration. `readexactly` and `readuntil`
    raise `IncompleteReadError`, an `asyncio.IncompleteReadError`, and
    `readuntil` `asyncio.LimitOverrunError`, as `asyncio.StreamReader` does; a reset by the peer raises
    `StreamResetError`, a `ConnectionError`. Every read is
    cancellation-safe: a cancelled read loses no byte."""

    def __init__(self, stream: RecvStream, *, limit: int = _DEFAULT_LIMIT) -> None:
        if limit <= 0:
            raise ValueError("limit is positive")
        self.stream = stream
        """The underlying `RecvStream`."""
        self._limit = limit
        self._buf = bytearray()
        self._eof = False

    async def _fill(self) -> bool:
        """Reads one chunk into the buffer; `False` at the end."""
        if self._eof:
            return False
        data = await self.stream.read(_DEFAULT_LIMIT)
        if not data:
            self._eof = True
            return False
        self._buf += data
        return True

    def _take(self, n: int) -> bytes:
        data = bytes(self._buf[:n])
        del self._buf[:n]
        return data

    async def read(self, n: int = -1) -> bytes:
        """Up to `n` bytes, at least one unless at the end; with `n` -1
        (the default), everything up to the end."""
        if n == 0:
            return b""
        if n < 0:
            while await self._fill():
                pass
            return self._take(len(self._buf))
        if not self._buf:
            await self._fill()
        return self._take(n)

    async def readexactly(self, n: int) -> bytes:
        """Exactly `n` bytes; `IncompleteReadError` (with the bytes read as
        `partial`) when the stream ends first."""
        if n < 0:
            raise ValueError("readexactly size can not be less than zero")
        while len(self._buf) < n:
            if not await self._fill():
                partial = self._take(len(self._buf))
                raise IncompleteReadError(partial, n)
        return self._take(n)

    async def readuntil(self, separator: bytes = b"\n") -> bytes:
        """The bytes up to and including `separator`.
        `IncompleteReadError` when the stream ends first (the bytes read as
        `partial`); `asyncio.LimitOverrunError` when the separator is
        not within the reader's limit (the bytes stay)."""
        if not separator:
            raise ValueError("Separator should be at least one-byte string")
        start = 0
        while True:
            i = self._buf.find(separator, start)
            if i >= 0:
                if i > self._limit:
                    raise asyncio.LimitOverrunError(
                        "Separator is found, but chunk is longer than limit", i
                    )
                return self._take(i + len(separator))
            start = max(0, len(self._buf) + 1 - len(separator))
            if start > self._limit:
                raise asyncio.LimitOverrunError(
                    "Separator is not found, and chunk exceed the limit", start
                )
            if not await self._fill():
                partial = self._take(len(self._buf))
                raise IncompleteReadError(partial, None)

    async def readline(self) -> bytes:
        """One line ending with `b"\\n"`, or what remains at the end;
        `ValueError` for a line beyond the reader's limit."""
        try:
            return await self.readuntil(b"\n")
        except IncompleteReadError as e:
            return e.partial
        except asyncio.LimitOverrunError as e:
            if self._buf.startswith(b"\n", e.consumed):
                del self._buf[: e.consumed + 1]
            else:
                self._buf.clear()
            raise ValueError(e.args[0]) from e

    def at_eof(self) -> bool:
        """Whether the stream ended and every byte was read."""
        return self._eof and not self._buf

    def __aiter__(self) -> StreamPairReader:
        return self

    async def __anext__(self) -> bytes:
        line = await self.readline()
        if not line:
            raise StopAsyncIteration
        return line


class StreamPairWriter:
    """The sending part of a stream with the writes of
    `asyncio.StreamWriter`. `write` never blocks: data is queued and sent in
    the background; `drain` waits while more than `high_water` bytes are
    queued. The first failed send is kept: `drain`, `flush` and every later
    `write` raise it. `close` and `write_eof` finish the stream once the
    queue is sent; `abort` resets it at once. It has no asyncio transport."""

    def __init__(self, stream: SendStream, *, high_water: int = _DEFAULT_LIMIT) -> None:
        self.stream = stream
        """The underlying `SendStream`."""
        self._high_water = high_water
        self._batches: list[_WriteBatch] = []
        self._drain_grant: _WriteBatch | None = None
        self._queued = 0
        self._task: asyncio.Future[None] | None = None
        self._closing: asyncio.Future[None] | None = None
        self._error: BaseException | None = None
        self._aborted = False

    def _check(self) -> None:
        if self._error is not None:
            raise self._error

    def write(self, data: bytes | bytearray | memoryview) -> None:
        """Fund and queue all of `data` or raise `MemoryBudgetError`
        synchronously without accepting a prefix. Mutable inputs may be
        reused immediately after return. Use `stream.write` for large inputs."""
        self._check()
        if self.is_closing():
            raise StreamClosedError("write after close or abort")
        with memoryview(data) as view:
            size = view.nbytes
            if not size:
                return
            try:
                start = self._task is None or self._task.done()
                # The task outlives the first payload. Its metadata-only
                # ticket stays live until the entire FIFO settles.
                if start:
                    self._drain_grant = self.stream._reserve_batch(
                        b"", overhead=_DRAIN_COST
                    )
                try:
                    batch = self._reserve(data)
                except BaseException:
                    if start:
                        self._discard()
                    raise
            except MemoryBudgetError:
                raise
            except ZmuxError as error:
                self._error = error
                raise
        self._accept(batch, size, start=start)

    def _reserve(self, data: bytes | bytearray | memoryview) -> _WriteBatch:
        return self.stream._reserve_batch(data, overhead=_ENTRY_COST)

    def _accept(self, batch: _WriteBatch, size: int, *, start: bool) -> None:
        try:
            self._batches.append(batch)
            self._queued += size
            batch.mark_queued()
            if start:
                coroutine = self._flush()
                try:
                    task = asyncio.create_task(coroutine)
                except BaseException:
                    coroutine.close()
                    raise
                self._task = task
                task.add_done_callback(self._completed)
        except BaseException:
            batch.discard()
            if start:
                self._discard()
            elif self._batches and self._batches[-1] is batch:
                self._batches.pop()
                self._queued -= size
            raise

    def writelines(self, data: Iterable[bytes | bytearray | memoryview]) -> None:
        """Queues each item of `data`."""
        for d in data:
            self.write(d)

    def _discard(self) -> None:
        for batch in self._batches:
            batch.discard()
        self._batches.clear()
        self._queued = 0
        if self._drain_grant is not None:
            self._drain_grant.discard()
            self._drain_grant = None

    def _completed(self, task: asyncio.Future[None]) -> None:
        # A loop can cancel a task before its coroutine starts.
        if task is self._task and task.cancelled():
            self._discard()
        _retrieve(task)

    async def _flush(self) -> None:
        # Room and dispatch progress were already granted. Handoff itself
        # needs no wait, so cancellation cannot split a commit and its debit.
        try:
            # Pop completed entries immediately in FIFO order.
            self._batches.reverse()
            while self._batches:
                batch = self._batches[-1]
                batch.begin_flush()
                self._queued -= await self._handoff(batch)
                self._batches.pop()
        except BaseException as error:
            self._error = error
            raise
        finally:
            self._discard()

    async def _handoff(self, batch: _WriteBatch) -> int:
        return batch.commit()

    async def _settled(self) -> None:
        task = self._task
        if task is not None:
            await asyncio.wait({task})
        self._check()

    async def flush(self) -> None:
        """Sends the queue, then opens the stream now if it is not open
        (`SendStream.flush`); raises the error of a failed send."""
        await self._settled()
        await self.stream.flush()

    async def drain(self) -> None:
        """Waits while more than `high_water` bytes are queued; raises the
        error of a failed send."""
        task = self._task
        if task is not None and not task.done() and self._queued > self._high_water:
            await asyncio.wait({task})
        self._check()

    # Part of the `asyncio.StreamWriter` interface: callers use an instance.
    # noinspection PyMethodMayBeStatic
    def can_write_eof(self) -> bool:
        """Always true: a stream can be finished."""
        return True

    def write_eof(self) -> None:
        """Finishes the stream once the queue is sent."""
        self._finishing()

    def _finishing(self) -> asyncio.Future[None]:
        closing = self._closing
        if closing is None:
            closing = asyncio.ensure_future(self._finish())
            closing.add_done_callback(_retrieve)
            self._closing = closing
        return closing

    async def _finish(self) -> None:
        await self._settled()
        if self._aborted:
            return
        try:
            await self.stream.finish()
        except ZmuxError:
            # An abort during the finish ends the stream as asked.
            if not self._aborted:
                raise

    def close(self) -> None:
        """Finishes the stream once the queue is sent (`write_eof`)."""
        self.write_eof()

    def abort(self, code: int) -> None:
        """Resets the stream with the application error `code` at once; the
        queue is dropped."""
        self._aborted = True
        self._discard()
        if self._task is not None:
            self._task.cancel()
        self.stream.reset(code)

    def is_closing(self) -> bool:
        """Whether `close`, `write_eof` or `abort` was called."""
        return self._closing is not None or self._aborted

    async def wait_closed(self) -> None:
        """Waits until the stream is finished, or returns once it was
        aborted; raises the error of a failed send."""
        if self._aborted:
            return
        await asyncio.shield(self._finishing())

    def get_extra_info(self, name: str, default: Any = None) -> Any:
        """`stream_id` (the stream's ID, or `None` before it has one) and
        `send_stream` (the `SendStream`); `default` otherwise."""
        if name == "stream_id":
            return self.stream.id
        if name == "send_stream":
            return self.stream
        return default


async def _read(recv: RecvStream, n: int, view: bool) -> bytes | memoryview:
    """`RecvStream.read` and `read_chunk`: the only await waits for
    readiness and takes nothing, and the take is synchronous, so a
    cancellation never lands after bytes were taken."""
    while True:
        b = recv._take(n, view)
        if b is not None:
            return b
        await recv.wait_readable()


async def _collect(recv: RecvStream, want: int) -> list[bytes]:
    """Chunks until they hold `want` bytes or the stream ends. On a
    cancellation or an error what they took goes back to the stream."""
    parts: list[bytes] = []
    have = 0
    try:
        while have < want:
            b = recv._take(want - have, False)
            if b is None:
                await recv.wait_readable()
                continue
            if not b:
                break
            parts.append(bytes(b))
            have += len(b)
    except BaseException:
        recv._put_back(parts)
        raise
    return parts


async def _read_exact(recv: RecvStream, n: int) -> bytes:
    """`RecvStream.read_exact`."""
    data = b"".join(await _collect(recv, n))
    if len(data) < n:
        e = IncompleteReadError(data, n)
        e.kind = ErrorKind.FINISHED_EARLY
        raise e
    return data


async def _read_to_end(recv: RecvStream, limit: int) -> bytes:
    """`RecvStream.read_to_end`; what it read stays in the stream when the
    stream is longer than `limit`."""
    parts = await _collect(recv, limit + 1)
    if sum(map(len, parts)) > limit:
        recv._put_back(parts)
        e = LimitExceededError("stream longer than the limit")
        e.kind = ErrorKind.TOO_LONG
        raise e
    return b"".join(parts)


async def _anext(recv: RecvStream) -> bytes:
    """`RecvStream.__anext__`."""
    b = await _read(recv, 65536, False)
    if not b:
        raise StopAsyncIteration
    return bytes(b)


async def _write_some(send: SendStream, data: Any) -> int:
    if not memoryview(data).nbytes:
        return 0
    return await _write_ready(send, data, lambda: send.try_write(data))


async def _writev(send: SendStream, buffers: Iterable[Any]) -> int:
    it = iter(buffers)
    first = next((b for b in it if memoryview(b).nbytes), None)
    if first is None:
        return 0
    # On zero progress only this item was visited. Replay it on retry,
    # even for one-shot iterators.
    return await _write_ready(
        send, first, lambda: send.try_write_vectored(chain((first,), it))
    )


async def _write_ready(send: SendStream, head: Any, write: Callable[[], int]) -> int:
    """Await readiness without taking bytes, then write synchronously."""
    while True:
        try:
            n = write()
        except StreamBusyError:
            n = 0
        if n:
            return n
        await send._wait_write_input(head)


def _retrieve(task: asyncio.Future[None]) -> None:
    if not task.cancelled():
        task.exception()


def _stream_pair(
    send: SendStream, recv: RecvStream, high_water: int, limit: int
) -> tuple[StreamPairReader, StreamPairWriter]:
    return StreamPairReader(recv, limit=limit), StreamPairWriter(
        send, high_water=high_water
    )


_BRIDGE_FLUSH_TIMEOUT = 2.0
_bridges: set[asyncio.Future[None]] = set()


def pipe_from_streams(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    *,
    max_record: int | None = None,
    exporter: Callable[[str, bytes, int], Awaitable[bytes | None] | bytes | None]
    | None = None,
) -> PipeIo:
    """A pipe input over an asyncio stream pair. Bytes cross into Python and
    back, so this is slower than the built-in carriers; use it for
    transports the binding has no carrier for. The bridge lives as long as
    the pipe: it ends, and closes `writer`, once the session lets the pipe
    go; the end of `reader` ends only the inbound direction. Outbound EOF half-closes
    the writer where supported. Carrier release bounds the last flush and transport close. The
    transport's `get_write_buffer_size()`, where it has one, is the
    carrier's unsent count, taken at each write and drain. `max_record` is
    the largest record plaintext the carrier takes (`PipeIo.set_max_record`:
    at least 8192, no upper bound); `exporter(label, context, length)`
    is the exporter of the carrier's innermost end-to-end handshake (see
    `pipe_pair`)."""
    size = getattr(writer.transport, "get_write_buffer_size", None)
    count = UnsentCount() if size is not None else None
    pipe, end = pipe_pair(unsent=count, max_record=max_record, exporter=exporter)

    end._track_bridge(pipe)

    def note() -> None:
        if count is not None and size is not None:
            # The inspection does not narrow `size` inside the closure.
            # noinspection PyCallingNonCallable
            count.set(size())

    async def inbound(revoked: asyncio.Event) -> None:
        await _pump_inbound(reader.read, end.write, revoked)
        if not revoked.is_set():
            await end.write(b"")

    _start_bridge(
        inbound,
        lambda revoked: _pump_outbound(
            end.read, writer, revoked, note if count is not None else None
        ),
        end._released,
        writer.close,
        writer.wait_closed,
        writer.transport.abort,
        end._bridge_done,
    )
    return pipe


async def _pump_inbound(
    read: Callable[[int], Awaitable[bytes]],
    write: Callable[[bytes], Awaitable[None]],
    revoked: asyncio.Event,
) -> None:
    while not revoked.is_set():
        data = await read(_DEFAULT_LIMIT)
        if not data or revoked.is_set():
            break
        await write(data)


async def _pump_outbound(
    read: Callable[[], Awaitable[bytes]],
    writer: LayerWriter,
    revoked: asyncio.Event,
    note: Callable[[], None] | None = None,
) -> None:
    while data := await read():
        if revoked.is_set():
            return
        writer.write(data)
        if note is not None:
            note()
        await writer.drain()
        if revoked.is_set():
            return
        if note is not None:
            note()

    if revoked.is_set():
        return
    can_write_eof = getattr(writer, "can_write_eof", None)
    write_eof = getattr(writer, "write_eof", None)
    if write_eof is not None and can_write_eof is not None and can_write_eof():
        write_eof()


def _start_bridge(
    inbound: Callable[[asyncio.Event], Awaitable[None]],
    outbound: Callable[[asyncio.Event], Awaitable[None]],
    release: Callable[[], Awaitable[None]],
    close: Callable[[], None],
    wait_closed: Callable[[], Awaitable[None]],
    abort: Callable[[], None],
    done: Callable[[], None],
    finish: Callable[[], Awaitable[None]] | None = None,
) -> None:
    def cancel(task: asyncio.Future[None]) -> None:
        # The host can suppress cancellation. Observe its eventual result
        # without tying carrier release to when that result arrives.
        task.add_done_callback(_retrieve)
        task.cancel()

    async def bridge() -> None:
        read_revoked = asyncio.Event()
        write_revoked = asyncio.Event()
        reading = asyncio.ensure_future(inbound(read_revoked))
        writing = asyncio.ensure_future(outbound(write_revoked))
        released = asyncio.ensure_future(release())
        pumps = {reading, writing}
        aborted = False

        def revoke_writer() -> None:
            if not write_revoked.is_set():
                write_revoked.set()
                cancel(writing)

        def abort_once() -> None:
            nonlocal aborted
            if not aborted:
                aborted = True
                revoke_writer()
                abort()

        try:
            while not released.done():
                completed, _ = await asyncio.wait(
                    pumps | {released}, return_when=asyncio.FIRST_COMPLETED
                )
                for task in completed & pumps:
                    task.result()
                    pumps.remove(task)
            released.result()
        finally:
            read_revoked.set()
            cancel(reading)
            cancel(released)
            loop = asyncio.get_running_loop()
            deadline = loop.time() + _BRIDGE_FLUSH_TIMEOUT
            try:
                async with asyncio.timeout_at(deadline):
                    await asyncio.shield(writing)
            except (TimeoutError, asyncio.CancelledError):
                abort_once()
            finally:
                revoke_writer()
                try:
                    close()
                    closing = asyncio.ensure_future(wait_closed())
                    try:
                        async with asyncio.timeout_at(deadline):
                            await asyncio.shield(closing)
                    except (TimeoutError, asyncio.CancelledError):
                        cancel(closing)
                        abort_once()
                finally:
                    if finish is not None:
                        await finish()

    def settled(task: asyncio.Future[None]) -> None:
        _settle(task)
        done()

    bridge_task = asyncio.ensure_future(bridge())
    _bridges.add(bridge_task)
    bridge_task.add_done_callback(settled)


def _settle(task: asyncio.Future[None]) -> None:
    # A carrier's failure ends the bridge; the session reports it.
    _bridges.discard(task)
    _retrieve(task)
