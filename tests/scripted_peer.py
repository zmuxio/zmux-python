"""A scripted peer for deterministic wire-level tests.

The session under test runs over `zmux.adapter.pipe_pair()`; this module
plays the other end with hand-built records, so that every frame the session
receives, and the moment it receives it, is the test's. Combined with a
manually advanced clock domain, nothing in a scenario depends on real time.
"""

from __future__ import annotations

import asyncio

import zmux
from zmux.adapter import PipeEnd

TYPE_PREFIX = 0xC000_0000_0000_0000
QX_TRANSPORT_PARAMETERS = 0x3F51_5330_0D0A_0D0A
QX_PING_REQUEST = 0x348C_6752_9EF8_C7BD
QX_PING_RESPONSE = 0x348C_6752_9EF8_C7BE
PIPE_ACK = 0x0B2B_3EEB
PIPE_QUALITY = 0x0D86_9ED8

MAX_DATA = 0x04
MAX_STREAM_DATA_BIDI_REMOTE = 0x06
MAX_STREAMS_BIDI = 0x08
ZMUX_FAMILY = 0x27E7_A042
ZMUX_PIPE_ACK = 0x34B4_7621
ZMUX_ACK_TIME = 0x3746_BE20
ZMUX_PEER_QUALITY = 0x1E5E_EECE

# `PIPE_QUALITY` load values as the wire carries them.
LOAD_APPLICATION_LIMITED = 1
LOAD_BACKLOGGED = 4


def varint(value: int) -> bytes:
    """The shortest variable-length integer of `value`."""
    for width, bits, tag in ((1, 6, 0), (2, 14, 1), (4, 30, 2), (8, 62, 3)):
        if value < 1 << bits:
            return ((tag << (8 * width - 2)) | value).to_bytes(width, "big")
    raise ValueError("a variable-length integer is below 2**62")


def read_varint(data: bytes, at: int) -> tuple[int, int]:
    """The variable-length integer at `at`, and the offset after it."""
    width = 1 << (data[at] >> 6)
    value = int.from_bytes(data[at : at + width], "big") & ((1 << (8 * width - 2)) - 1)
    return value, at + width


def transport_parameters(
    *, pipe_acks: bool = True, ack_time: bool = False, peer_quality: bool = False
) -> bytes:
    """A QX_TRANSPORT_PARAMETERS frame of a scripted peer."""
    parameters = [
        (ZMUX_FAMILY, b""),
        (MAX_DATA, varint(16384)),
        (MAX_STREAM_DATA_BIDI_REMOTE, varint(4096)),
        (MAX_STREAMS_BIDI, varint(4)),
    ]
    if pipe_acks:
        parameters.append((ZMUX_PIPE_ACK, b""))
    if ack_time:
        parameters.append((ZMUX_ACK_TIME, b""))
    if peer_quality:
        parameters.append((ZMUX_PEER_QUALITY, b""))
    block = b"".join(varint(i) + varint(len(v)) + v for i, v in parameters)
    return (
        (QX_TRANSPORT_PARAMETERS | TYPE_PREFIX).to_bytes(8, "big")
        + varint(len(block))
        + block
    )


def qx_ping_response(sequence: int) -> bytes:
    return (QX_PING_RESPONSE | TYPE_PREFIX).to_bytes(8, "big") + varint(sequence)


def stream(stream_id: int, data: bytes, *, fin: bool = False) -> bytes:
    """A STREAM frame of offset 0 with an explicit length."""
    return (
        varint(0x08 | 0x04 | 0x02 | int(fin))
        + varint(stream_id)
        + varint(0)
        + varint(len(data))
        + data
    )


def pipe_ack(position: int, *, ack_time: int | None = None) -> bytes:
    """A PIPE_ACK of pipe 0, lane 0, with ACK Time (microseconds) if given."""
    return (
        varint(PIPE_ACK)
        + (varint(ack_time) if ack_time is not None else b"")
        + varint(1)
        + varint(0)
        + varint(0)
        + varint(position)
        + varint(0)
    )


def pipe_quality(
    sequence: int,
    *,
    interval: int,
    report_delay: int,
    delivered: int,
    load: int,
    loss: tuple[int, int, int, int] | None = None,
) -> bytes:
    """A PIPE_QUALITY report of one delivery entry, the peer's outbound pipe 0.
    `loss` adds an entry to the table of carrier losses, as `(interval, delay,
    sent, lost)` in µs and units: independent of the delivery's interval."""
    delivery = [0, interval, report_delay, delivered, load]
    losses = [0] if loss is None else [1, 0, *loss]
    return (
        varint(PIPE_QUALITY)
        + varint(sequence)
        + b"".join(varint(f) for f in (1, *delivery, *losses))
    )


class ScriptedPeer:
    """The far end of a session's `pipe_pair()`, speaking whole records."""

    def __init__(self, end: PipeEnd) -> None:
        self.end = end
        self.buffer = b""
        self.received = 0
        """Bytes of records the session has written so far: the receive
        position a PIPE_ACK of the peer reports."""

    async def send(self, *frames: bytes) -> None:
        """Delivers `frames` as one record."""
        body = b"".join(frames)
        await self.end.write(varint(len(body)) + body)

    async def _take(self, size: int) -> bytes:
        while len(self.buffer) < size:
            chunk = await self.end.read()
            if not chunk:
                raise EOFError("the session closed the pipe")
            self.buffer += chunk
        data, self.buffer = self.buffer[:size], self.buffer[size:]
        return data

    async def record(self) -> bytes:
        """The body of the next record the session wrote."""
        first = await self._take(1)
        width = 1 << (first[0] >> 6)
        size, _ = read_varint(first + await self._take(width - 1), 0)
        self.received += width + size
        return await self._take(size)

    async def record_with(self, needle: bytes) -> bytes:
        """The first record from here on that holds `needle`."""
        while True:
            body = await self.record()
            if needle in body:
                return body

    async def drain(self) -> None:
        """Reads what the session still writes, up to its end of the pipe."""
        while await self.end.read():
            pass

    async def bootstrap(
        self,
        parameters: bytes,
        connect: asyncio.Future[zmux.Session],
        *,
        first_frames: tuple[bytes, ...] = (),
    ) -> tuple[zmux.Session, int]:
        """Completes the session's setup: sends `parameters`, reads the
        session's first record, and returns the session with the sequence of
        its QX_PING request."""
        ping = (QX_PING_REQUEST | TYPE_PREFIX).to_bytes(8, "big")
        await self.send(parameters, *first_frames)
        body = await self.record_with(ping)
        sequence, _ = read_varint(body, body.index(ping) + 8)
        return await connect, sequence
